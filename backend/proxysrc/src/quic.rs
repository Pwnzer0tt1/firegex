//! QUIC, terminated by the engine.
//!
//! TLS over TCP could in principle be left alone: the bytes on the wire are framed by a
//! transport the kernel understands, and a layer that only forwards still has packets to
//! count. QUIC does not leave even that. After the Initial packet every frame, every
//! stream boundary and the packet number itself are encrypted, so a layer that forwards
//! has nothing a filter could be shown — the choice is to terminate it or to admit that
//! nothing is being inspected. That is why QUIC lives here and on no other layer.
//!
//! On the wire it is UDP, which is what the rules match and what the relay map is made
//! of: one endpoint per protected address, exactly as [`crate::udp`] binds one socket
//! per address and for the same reason — `SO_ORIGINAL_DST` is TCP and SCTP only, so a
//! single listener could not recover where a datagram was headed.
//!
//! **The ALPN is mirrored, exactly as over TLS.** The client's ClientHello travels inside
//! an Initial packet, but Initial keys come from a connection ID the client sends in the
//! clear, so [`crate::quic_hello`] reads the list the client offered off the socket before
//! the handshake is answered. The service is dialled offering exactly that list, and the
//! client is told the one protocol the service chose. It used to be a candidate list the
//! operator wrote down per service, `h3` unless told otherwise, because the Initial was
//! taken to be unreadable: a QUIC service speaking anything but HTTP/3 was unreachable
//! until somebody found the setting. When a hello cannot be read — a QUIC version this
//! does not know, say — `h3` is offered and the log says so.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, Incoming, VarInt};

use crate::capture::Capture;
use crate::exchange::Carriage;
use crate::quic_hello::{Hellos, SniffingSocket};
use crate::filter::{ChainHandle, ChainSessions, Direction, OpenConnection, Verdict, L4};
use crate::proxy::{silence, within, Dial, Onward, ProxyStats, Pump};
use crate::transparent::unmap;

/// What the client is told when a rule refuses one of its streams.
///
/// An application error code, because by then the connection is established and QUIC has
/// no other way to say anything: `0x1f3` is in the application range and firegex is the
/// application here. The reason travels with it, so a developer who blocks themselves out
/// of their own service reads why in their client rather than guessing from a reset.
const REFUSED_CODE: u32 = 0x1f3;

/// How long an idle QUIC connection is kept.
///
/// Longer than the datagram relay's flow timeout, and for the opposite reason: a QUIC
/// connection *does* have a close to observe, so this is a backstop for a peer that
/// vanished rather than the only thing that ends it.
const IDLE: Duration = Duration::from_secs(60);

/// How long a connection is kept once there is nothing left to carry on it, for what was
/// last sent to be acknowledged: closing one throws away whatever has not been.
pub(crate) const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// How much unread datagram traffic one connection may have waiting.
///
/// Bounded on purpose, and small: datagrams are dropped when it is full, which is what
/// unreliable means and exactly what the sender already has to handle. Unbounded, a peer
/// that sends faster than the chain judges would be buying memory in this process.
const DATAGRAM_BUFFER: usize = 256 * 1024;

/// How long a client's hello may take to arrive whole, when it spans more than one
/// datagram. Past it, `h3` is offered and the log says the hello could not be read.
const HELLO_WAIT: Duration = Duration::from_millis(1500);

/// What is offered to a service when the client's own list could not be read.
const FALLBACK_ALPN: &[u8] = b"h3";

/// Everything a QUIC service needs decided once, before any client arrives.
///
/// No protocols among it: those are each client's own, and each connection's accepting
/// and dialling configurations are built from them — a clone of a rustls config and a
/// cipher-suite lookup, which is nothing beside the two handshakes they are for, and the
/// same trade the TLS path makes per connection for the same reason.
pub struct QuicSetup {
    /// The service's certificate, answering. Cloned per connection to advertise the one
    /// protocol the service chose.
    server: Arc<rustls::ServerConfig>,
    /// Towards the service. Cloned per connection to offer what the client offered.
    client: rustls::ClientConfig,
    /// Without datagrams, for HTTP/3; with them, for everything else. See `build`.
    streams_only: Arc<quinn::TransportConfig>,
    with_datagrams: Arc<quinn::TransportConfig>,
    /// What the endpoint answers with before a service has been asked: only ever used
    /// for connections this relay turns away, which need a configuration to be turned
    /// away *by*. It advertises nothing, so nothing is agreed on it.
    silent: Arc<quinn::ServerConfig>,
}

impl QuicSetup {
    /// Build both edges from the service's certificate.
    pub fn build(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        // Two of them, differing in one advertisement. **HTTP/3 connections do not carry
        // datagrams here**, and the honest way to say that is not to advertise the
        // extension on them: a peer then knows from the handshake and falls back, instead
        // of sending datagrams that vanish. The reason is the one thing a datagram would
        // need that this engine cannot give it — an HTTP/3 datagram names the stream it
        // belongs to, and the request streams this proxy opens towards the service are
        // not the ones the client opened, so the name would point somewhere else on the
        // far side. Everything that is not h3 has no such coupling and carries them.
        let streams_only = transport_config(false);
        let with_datagrams = transport_config(true);
        let server = crate::tls::server_config(cert_pem, key_pem)?;
        let silent = Arc::new(server_config(&server, &[], &streams_only)?);
        Ok(Self {
            server,
            client: crate::tls::quic_client_config()?,
            streams_only,
            with_datagrams,
            silent,
        })
    }

    fn transport_for(&self, protocols: &[Vec<u8>]) -> &Arc<quinn::TransportConfig> {
        if protocols.iter().all(|p| p == b"h3") {
            &self.streams_only
        } else {
            &self.with_datagrams
        }
    }

    /// The configuration that advertises the one protocol the service agreed to — or
    /// nothing, when it agreed to nothing, so the refusal is the handshake's with a reason.
    fn answering_with(&self, agreed: Option<&[u8]>) -> Result<Arc<quinn::ServerConfig>, String> {
        let alpn: Vec<Vec<u8>> = agreed.map(|p| vec![p.to_vec()]).unwrap_or_default();
        if alpn.is_empty() {
            return Ok(Arc::clone(&self.silent));
        }
        Ok(Arc::new(server_config(&self.server, &alpn, self.transport_for(&alpn))?))
    }

    /// Towards the service, offering exactly what the client offered. The service is
    /// dialled before it has said which protocol it speaks, so the datagram extension is
    /// decided by the list rather than by the answer: with nothing but h3 on it there is
    /// nothing a datagram could be for, and advertising it upstream would invite what this
    /// end would then have to drop.
    fn client_for(&self, offered: &[Vec<u8>]) -> Result<quinn::ClientConfig, String> {
        let mut rustls_client = self.client.clone();
        rustls_client.alpn_protocols = offered.to_vec();
        let crypto = QuicClientConfig::try_from(rustls_client)
            .map_err(|e| format!("cannot configure QUIC towards the service: {e}"))?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        client.transport_config(Arc::clone(self.transport_for(offered)));
        Ok(client)
    }

    fn default_server(&self) -> Arc<quinn::ServerConfig> {
        Arc::clone(&self.silent)
    }
}

fn server_config(
    base: &Arc<rustls::ServerConfig>,
    alpn: &[Vec<u8>],
    transport: &Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig, String> {
    let mut rustls_config = (**base).clone();
    rustls_config.alpn_protocols = alpn.to_vec();
    // Left at zero deliberately. 0-RTT data is replayable by anyone who watched it go
    // past, and a filter that refused a request has no way to un-deliver the copy of it
    // the service already acted on. A round trip is the price of that not being true.
    rustls_config.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(rustls_config)
        .map_err(|e| format!("the certificate cannot carry QUIC: {e}"))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::clone(transport));
    Ok(config)
}

/// The transport parameters an edge is built with.
fn transport_config(datagrams: bool) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        IDLE.try_into().expect("the idle timeout fits in a VarInt"),
    ));
    // Advertised only where they are carried, because a peer that finds the extension
    // announced and then watches its datagrams disappear is worse off than one that knows
    // from the handshake to do without. What a filter is shown for one is a `RawPacket`
    // and nothing more, which is the same answer the datagram relay gives on plain UDP —
    // there is no stream, so there is nothing for the stream models to be built on.
    transport.datagram_receive_buffer_size(datagrams.then_some(DATAGRAM_BUFFER));
    Arc::new(transport)
}

/// The settings a relay is built with, shared by every address of one service.
#[derive(Clone)]
pub struct QuicConfig {
    pub setup: Arc<QuicSetup>,
    /// Where a reconstruction of each stream is written, when anything is listening.
    /// `None` is the ordinary case — no capture interface — and never a failure.
    pub capture: Option<Arc<Capture>>,
    pub self_mark: Option<u32>,
    pub spoof_source: bool,
    pub max_connections: usize,
    pub over_limit_forwards: bool,
    pub first_byte_timeout: Option<Duration>,
    pub connect_timeout: Duration,
    /// What the service behind this *relay* speaks — QUIC unless it says otherwise.
    ///
    /// One per relay rather than one per process, because a relay is one protected
    /// address and the question belongs to the address: two ports of one service can
    /// be reached differently. The other two values put an ordinary HTTP/1.1 service
    /// behind an HTTP/3 edge, with firegex terminating QUIC on its behalf.
    pub upstream: Onward,
}

/// One protected address, terminated.
pub struct QuicRelay {
    endpoint: Endpoint,
    upstream: SocketAddr,
    chain: ChainHandle,
    cfg: QuicConfig,
    stats: Arc<ProxyStats>,
    /// The hellos read off this endpoint's socket, for each client's own ALPN list.
    hellos: Arc<Hellos>,
    /// Whether a hello that could not be read has been said once already.
    warned_hello: AtomicBool,
}

impl QuicRelay {
    pub fn bind(
        listen: SocketAddr,
        upstream: SocketAddr,
        chain: ChainHandle,
        cfg: QuicConfig,
        stats: Arc<ProxyStats>,
    ) -> io::Result<Self> {
        // Unmarked, exactly as the datagram relay's listener is. The mark is what tells
        // the intercept rules to leave *our own dial* alone; this socket is the one the
        // rules are pointing at, and its answers go back the way conntrack sends them.
        let socket = std::net::UdpSocket::bind(listen)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the QUIC endpoint"))?;
        // Everything quinn receives passes by the hello reader first.
        let hellos = Arc::new(Hellos::new());
        let sniffing = SniffingSocket::new(runtime.wrap_udp_socket(socket)?, Arc::clone(&hellos));
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some((*cfg.setup.default_server()).clone()),
            Arc::new(sniffing),
            runtime,
        )?;
        Ok(Self {
            endpoint,
            upstream,
            chain,
            cfg,
            stats,
            hellos,
            warned_hello: AtomicBool::new(false),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Accept forever. Nothing one connection does may end this loop.
    pub async fn serve(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let relay = Arc::clone(&self);
            tokio::spawn(async move { relay.admit(incoming).await });
        }
        crate::diag!("[warn] [quic] the endpoint for {} closed", self.upstream);
    }

    /// Decide whether this connection is carried at all, and on what terms.
    async fn admit(self: Arc<Self>, incoming: Incoming) {
        let client = unmap(incoming.remote_address());

        // Before anything at all is opened towards the service. An Initial packet is one
        // datagram carrying no proof that its source address is real, and answering it by
        // opening a connection to the protected service is how a spoofed source turns
        // this relay into the amplifier — the same shape as the datagram flood the flow
        // cap exists for, but with a handshake in front of it. A Retry costs the honest
        // client one round trip and costs the forged one everything, because the token
        // has to come back from an address that can receive it.
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                // Only possible if it was validated after all, which this branch has
                // just established it was not. Refuse rather than assume.
                e.into_incoming().refuse();
            }
            return;
        }

        self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        let Some(place) =
            self.stats
                .admit(self.cfg.max_connections, self.cfg.over_limit_forwards, "quic")
        else {
            // A refusal the client can read, rather than a silence it has to time out on:
            // this connection reached a working service that chose not to carry it.
            incoming.refuse();
            return;
        };
        // Carrying one past the limit unfiltered is not free here the way it is on TCP — it
        // is still terminated, decrypted and re-encrypted, because there is no such thing as
        // forwarding a QUIC connection unopened.
        let chain = place.chain(&self.chain);
        if let Err(e) = self.serve_connection(incoming, client, chain).await {
            crate::diag_throttled!("[info] [quic] connections that ended with an error", 20, 10, "[info] [quic] connection from {client} ended: {e}");
        }
    }

    /// Both handshakes, in the order that lets the service decide the protocol.
    async fn serve_connection(
        &self,
        incoming: Incoming,
        client: SocketAddr,
        chain: ChainHandle,
    ) -> io::Result<()> {
        // Two shapes, decided by what the service speaks. With QUIC behind, the service
        // is dialled *first* and asked which protocol it wants — that ordering is the
        // whole reason the client can be told something the service actually chose.
        // With HTTP/1.1 behind there is nobody to ask: firegex is the thing speaking
        // HTTP/3, so it answers `h3` for itself and nothing is dialled until there is a
        // request to send.
        let (endpoint, behind, agreed) = match self.cfg.upstream {
            Onward::Same => {
                let (offered, sni) = self.offered(&incoming, client).await;
                // The endpoint is held for as long as the connection is: it owns the
                // socket the connection speaks through, and dropping it would take the
                // connection with it.
                let (endpoint, service) =
                    self.dial_upstream(client, &offered, sni.as_deref()).await?;
                let agreed = negotiated_protocol(&service);
                (Some(endpoint), Behind::Quic(service), agreed)
            }
            protocol => (
                None,
                Behind::Http1(crate::h1up::H1Upstream {
                    dial: Dial {
                        upstream: self.upstream,
                        client,
                        spoof_source: self.cfg.spoof_source,
                        timeout: self.cfg.connect_timeout,
                        self_mark: self.cfg.self_mark,
                        stats: Arc::clone(&self.stats),
                    },
                    tls: match protocol {
                        Onward::Tls => Some(
                            crate::tls::client_config().map_err(io::Error::other)?,
                        ),
                        _ => None,
                    },
                    // Known only once the client's handshake is done, below.
                    server_name: None,
                }),
                Some(b"h3".to_vec()),
            ),
        };

        let answering = self
            .cfg
            .setup
            .answering_with(agreed.as_deref())
            .map_err(io::Error::other)?;
        let accepting = incoming.accept_with(answering).map_err(io::Error::other)?;
        let handshake = async { accepting.await.map_err(io::Error::other) };
        let peer = match within(
            self.cfg.connect_timeout,
            "the client's QUIC handshake timed out",
            handshake,
        )
        .await
        {
            Ok(connection) => connection,
            Err(e) => {
                // Nearly always the one mismatch this ordering can produce, so it is
                // named rather than left as a handshake error the operator has to decode.
                // Which end chose it differs: with QUIC behind it is the service's pick,
                // and with HTTP/1.1 behind it is `h3`, which is what firegex itself is
                // offering to speak on the service's behalf.
                let chooser = match &behind {
                    Behind::Quic(service) => {
                        service.close(VarInt::from_u32(0), b"client handshake failed");
                        self.upstream.to_string()
                    }
                    Behind::Http1(_) => "firegex, for a service that speaks HTTP/1.1".to_string(),
                };
                if let (Some(protocol), false) = (&agreed, e.kind() == io::ErrorKind::TimedOut) {
                    crate::diag_throttled!("[warn] [quic] clients that refused the protocol the service chose", 5, 30,
                        "[warn] [quic] {client} would not take `{}`, which is what {chooser} chose: {e}",
                        String::from_utf8_lossy(protocol),
                    );
                }
                return Err(e);
            }
        };

        // The name the client asked for, now that its handshake has said it, for an
        // upstream that re-encrypts: a service choosing its certificate or virtual host by
        // SNI must not be handed the bare address instead. A QUIC upstream is dialled
        // before the client's handshake (see `dial_upstream`) and cannot be told.
        let mut behind = behind;
        if let Behind::Http1(upstream) = &mut behind {
            upstream.server_name = peer
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.server_name);
        }
        self.relay(peer, behind, client, chain, agreed.as_deref()).await;
        drop(endpoint);
        Ok(())
    }

    /// The protocols and SNI this client offered, read off its hello; `h3` if it could not be.
    async fn offered(
        &self,
        incoming: &Incoming,
        client: SocketAddr,
    ) -> (Vec<Vec<u8>>, Option<String>) {
        match self
            .hellos
            .offered_hello(incoming.remote_address(), HELLO_WAIT)
            .await
        {
            Some(hello) if !hello.alpn.is_empty() => (hello.alpn, hello.sni),
            other => {
                if !self.warned_hello.swap(true, Ordering::Relaxed) {
                    crate::diag!(
                        "[warn] [quic] could not read which protocols {client} offered; \
                         offering {} to {} instead. A client speaking something else is \
                         refused by the handshake.",
                        String::from_utf8_lossy(FALLBACK_ALPN),
                        self.upstream,
                    );
                }
                (vec![FALLBACK_ALPN.to_vec()], other.and_then(|h| h.sni))
            }
        }
    }

    /// Open the connection to the service, from the client's own address where we can,
    /// offering what the client offered.
    async fn dial_upstream(
        &self,
        client: SocketAddr,
        offered: &[Vec<u8>],
        sni: Option<&str>,
    ) -> io::Result<(Endpoint, Connection)> {
        let endpoint = match self.endpoint_as(client) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                self.stats
                    .lost_the_client_address("quic", self.upstream, client, &e.to_string());
                self.endpoint_plain()?
            }
        };

        // Present the client's SNI when read from its Initial packet so an upstream
        // routing by server name sees the name the client asked for; fall back to the
        // upstream IP literal otherwise.
        let fallback = self.upstream.ip().to_string();
        let name = sni
            .filter(|s| rustls::pki_types::ServerName::try_from(*s).is_ok())
            .unwrap_or(&fallback);
        let connecting = endpoint
            .connect_with(
                self.cfg.setup.client_for(offered).map_err(io::Error::other)?,
                self.upstream,
                name,
            )
            .map_err(io::Error::other)?;
        let connection = within(
            self.cfg.connect_timeout,
            "the service did not complete a QUIC handshake",
            async { connecting.await.map_err(io::Error::other) },
        )
        .await?;
        Ok((endpoint, connection))
    }

    /// An endpoint wearing the client's address.
    fn endpoint_as(&self, client: SocketAddr) -> io::Result<Endpoint> {
        if !self.cfg.spoof_source {
            return self.endpoint_plain();
        }
        let socket =
            crate::transparent::bind_as_udp(client.ip(), self.upstream, self.cfg.self_mark)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the QUIC endpoint"))?;
        Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
    }

    fn endpoint_plain(&self) -> io::Result<Endpoint> {
        let bind: SocketAddr = if self.upstream.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket = std::net::UdpSocket::bind(bind)?;
        if let Some(mark) = self.cfg.self_mark {
            use std::os::fd::AsRawFd;
            crate::transparent::set_self_mark(socket.as_raw_fd(), mark)?;
        }
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the QUIC endpoint"))?;
        Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
    }

    /// Carry one connection until either end is done with it.
    async fn relay(
        &self,
        peer: Connection,
        service: Behind,
        client: SocketAddr,
        chain: ChainHandle,
        agreed: Option<&[u8]>,
    ) {
        // One flag for the whole connection, not one per stream. The question the
        // deadline asks is whether this peer has said anything at all, and a connection
        // that opens a hundred streams and speaks on none is exactly the shape it is
        // there to catch.
        let carrier = Carrier {
            peer: peer.clone(),
            service,
            on: Carriage {
                client,
                upstream: self.upstream,
                capture: self.cfg.capture.clone(),
                chain,
                stats: Arc::clone(&self.stats),
            },
            spoken: Arc::new(AtomicBool::new(false)),
        };

        let carrying = async {
            match &carrier.service {
                // HTTP/3 is carried by something that understands it, and everything else
                // by something that does not have to. The difference is not an
                // optimisation: h3 puts a request's method, path and headers in a
                // QPACK-compressed HEADERS frame, so a filter shown the raw stream would be
                // shown a compression format. Ending the protocol here is what lets the
                // chain be shown a request.
                _ if agreed == Some(b"h3") => crate::h3::carry(&carrier).await,
                // Together, because a connection carrying both must not have one wait for
                // the other: each ends when the connection does.
                Behind::Quic(service) => {
                    tokio::join!(carrier.carry_streams(service), carrier.carry_datagrams(service));
                }
                // Everything that is not HTTP/3 is opaque bytes on a stream, and opaque
                // bytes have no HTTP/1.1 form to be sent in. Refused here, once, with a
                // reason the client can read — rather than carried into a translation
                // nobody could describe, or dropped silently.
                Behind::Http1(_) => {
                    crate::diag_throttled!("[warn] [quic] connections that agreed on something other than HTTP/3", 5, 30,
                        "[warn] [quic] {client}: this service is reached over HTTP/1.1, so only \
                         HTTP/3 can be carried to it — the connection agreed on something else.",
                    );
                    peer.close(
                        VarInt::from_u32(REFUSED_CODE),
                        b"this endpoint carries HTTP/3 only",
                    );
                }
            }
        };
        tokio::pin!(carrying);
        tokio::select! {
            _ = &mut carrying => return,
            _ = silence(self.cfg.first_byte_timeout) => {
                if !carrier.spoken.load(Ordering::Relaxed) {
                    self.stats.no_first_byte.fetch_add(1, Ordering::Relaxed);
                    carrier.close(0, b"nothing was ever said");
                }
            }
        }
        carrying.await;
    }
}

/// What is behind this connection, and therefore what its exchanges are forwarded to.
///
/// It was always a QUIC connection: the engine dialled the service before accepting the
/// client, so that the protocol the client is told is the one the service chose. That is
/// still the default and still the only thing a *raw* QUIC stream can be relayed to — a
/// stream of opaque bytes has nowhere else to go.
///
/// The second arm is for the service that does not speak QUIC at all. An HTTP/3 exchange
/// is already rendered to the chain as HTTP/1.1, so it can be sent to a service that
/// speaks HTTP/1.1 and nothing else, which is what puts firegex in front of an ordinary
/// web service as the thing that terminates QUIC for it. Two things follow and are worth
/// stating where they are decided:
///
/// * **it is HTTP/3 or nothing.** A raw QUIC stream has no HTTP/1.1 form, so a connection
///   that agrees on anything else is refused rather than carried into a translation
///   nobody could describe;
/// * **the ALPN stops being mirrored**, because there is no longer a service to ask. The
///   invariant everywhere else — never tell the client something the service did not say
///   — changes meaning here rather than being broken: the service does not speak QUIC,
///   firegex does, and `h3` is what firegex is speaking.
#[derive(Clone)]
pub(crate) enum Behind {
    /// The service speaks QUIC. Streams are opened on this connection.
    Quic(Connection),
    /// The service speaks HTTP/1.1, dialled once per exchange.
    Http1(crate::h1up::H1Upstream),
}

/// What one established connection's streams are carried with.
///
/// Cloned per stream rather than shared behind a lock: everything in it is a handle
/// already, so a clone is a few reference counts and the streams need nothing from each
/// other.
#[derive(Clone)]
pub(crate) struct Carrier {
    pub(crate) peer: Connection,
    pub(crate) service: Behind,
    pub(crate) on: Carriage,
    pub(crate) spoken: Arc<AtomicBool>,
}

/// Which end opened a stream, and so which one is still to be asked for its twin.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Client,
    Service,
}

impl Carrier {
    /// End this connection because a rule said so.
    ///
    /// The connection and not the stream: killing one stream of many would leave the client
    /// free to ask again on the next one, which is not what a block means anywhere else in
    /// firegex.
    pub(crate) fn refuse(&self) {
        self.close(REFUSED_CODE, b"blocked by firegex");
    }

    /// Close both ends with the same reason: a client reading why it was cut off and a
    /// service reading why its peer went away are the same event. An HTTP/1.1 service has
    /// no connection of its own to end — the socket under each exchange is dropped with it.
    fn close(&self, code: u32, reason: &[u8]) {
        self.peer.close(VarInt::from_u32(code), reason);
        if let Behind::Quic(service) = &self.service {
            service.close(VarInt::from_u32(code), reason);
        }
    }

    /// Relay whatever streams either end opens, as byte streams and nothing more.
    async fn carry_streams(&self, service: &Connection) {
        let mut streams = tokio::task::JoinSet::new();
        let (gone, why) = loop {
            // A stream only the opener writes to has nothing to send back on. Which end
            // opened it is most often the client; outside HTTP/3's control streams the
            // service rarely does, but a protocol nobody here has heard of may at any time.
            let (origin, opened) = tokio::select! {
                s = self.peer.accept_bi() => (Origin::Client, s.map(|(send, recv)| (recv, Some(send)))),
                s = self.peer.accept_uni() => (Origin::Client, s.map(|recv| (recv, None))),
                s = service.accept_bi() => (Origin::Service, s.map(|(send, recv)| (recv, Some(send)))),
                s = service.accept_uni() => (Origin::Service, s.map(|recv| (recv, None))),
                Some(_) = streams.join_next() => continue,
            };
            match opened {
                // In a task of its own from here: opening the twin can wait on the far
                // end's flow control, and waiting must cost this stream and no other.
                Ok((recv, send)) => {
                    streams.spawn(self.clone().carry_stream(service.clone(), recv, send, origin));
                }
                Err(why) => break (origin, why),
            }
        };
        let (side, other): (_, &[u8]) = match gone {
            Origin::Client => ("client", b"the client is gone"),
            Origin::Service => ("service", b"the service is gone"),
        };
        match why {
            quinn::ConnectionError::ApplicationClosed(_)
            | quinn::ConnectionError::LocallyClosed
            | quinn::ConnectionError::ConnectionClosed(_) => {}
            why => crate::diag_throttled!("[info] [quic] connections ended by one side", 20, 10, "[info] [quic] {}: the {side} ended the connection: {why}", self.on.client),
        }
        // What the end that is gone had already said is still on its way through here, and
        // closing the other one throws away whatever it has not acknowledged — which a peer
        // that sends its last message, sees it acknowledged and leaves would lose.
        let _ = tokio::time::timeout(CLOSE_GRACE, async {
            while streams.join_next().await.is_some() {}
        })
        .await;
        self.close(0, other);
    }

    /// One stream and its twin on the other side, inspected in whichever directions it has.
    async fn carry_stream(
        self,
        service: Connection,
        near_recv: quinn::RecvStream,
        near_send: Option<quinn::SendStream>,
        origin: Origin,
    ) {
        let connection = self.on.open(L4::Quic);
        let far = match origin {
            Origin::Client => &service,
            Origin::Service => &self.peer,
        };
        let twin = match near_send {
            Some(near_send) => far.open_bi().await.map(|(send, recv)| (send, Some((near_send, recv)))),
            None => far.open_uni().await.map(|send| (send, None)),
        };
        let (far_send, back) = match twin {
            Ok(twin) => twin,
            Err(e) => {
                crate::diag_throttled!("[info] [quic] streams that could not be carried", 20, 10, "[info] [quic] cannot carry a stream through: {e}");
                return;
            }
        };
        let far_send = Delivering::new(far_send);

        // The deadline is the connection's, and is being kept already.
        let carrier = self.clone();
        let pump = Pump::new(&self.on, connection.id(), self.on.tap(), Arc::clone(&self.spoken))
            .refusing_with(move || carrier.refuse());
        // Which end the bytes came *from* is what names the direction, whoever opened the
        // stream: the service answering on a stream it opened itself is still the service
        // talking.
        match (back, origin) {
            (Some((near_send, far_recv)), _) => {
                let near = (near_recv, Delivering::new(near_send));
                let far = (far_recv, far_send);
                let (client, service) = match origin {
                    Origin::Client => (near, far),
                    Origin::Service => (far, near),
                };
                pump.both(client, service, None).await
            }
            (None, Origin::Client) => {
                pump.one(near_recv, far_send, Direction::ClientToServer).await
            }
            (None, Origin::Service) => {
                pump.one(near_recv, far_send, Direction::ServerToClient).await
            }
        }
    }

    /// This connection's datagrams, in both directions.
    ///
    /// A refused datagram is **dropped, and the connection carries on**. That is a block
    /// meaning something different from what it means one function up, and the difference
    /// belongs to the traffic rather than to a preference: a stream is a conversation that
    /// can be ended, and a datagram is already complete by the time it is judged — ending
    /// the connection over one would cost every stream riding on it. The plain UDP relay
    /// answers the same way.
    ///
    /// What a datagram does *not* lose is the filter's memory of the ones before it: the
    /// flow keeps its sessions, so a pattern split across two datagrams a millisecond
    /// apart is still found, which is the relay's rule again. What it loses is everything
    /// built on a stream, and that is [`L4::QuicDatagram`]'s doing rather than this
    /// function's.
    async fn carry_datagrams(&self, service: &Connection) {
        if self.peer.max_datagram_size().is_none() && service.max_datagram_size().is_none() {
            return;
        }
        // One flow for the connection and not one per datagram: a datagram carries no
        // identity a flow could be keyed on beyond the connection it arrived in, which is
        // the answer the plain UDP relay reaches from the other direction, where the flow is
        // the client address. Both directions share it, and it is opened by the first
        // datagram rather than here, so a connection that negotiates the extension and never
        // uses it costs a filter nothing.
        let flow = tokio::sync::OnceCell::new();
        let refused = AtomicBool::new(false);
        tokio::join!(
            self.datagrams(service, Direction::ClientToServer, &flow, &refused),
            self.datagrams(service, Direction::ServerToClient, &flow, &refused),
        );
    }

    /// One direction of the datagram flow.
    async fn datagrams(
        &self,
        service: &Connection,
        direction: Direction,
        flow: &tokio::sync::OnceCell<OpenConnection>,
        refused: &AtomicBool,
    ) {
        let (from, to) = match direction {
            Direction::ClientToServer => (&self.peer, service),
            Direction::ServerToClient => (service, &self.peer),
        };
        let mut sessions: Option<ChainSessions> = None;
        let mut complained = false;
        loop {
            // The error is the connection ending, which the stream carrier is already
            // watching and reporting; saying it twice would put two lines in the log for
            // one event.
            let Ok(datagram) = from.read_datagram().await else {
                return;
            };
            // A datagram is something said, exactly as a byte on a stream is.
            self.spoken.store(true, Ordering::Relaxed);
            let connection = flow.get_or_init(|| async { self.on.open(L4::QuicDatagram) }).await;
            let sessions = sessions.get_or_insert_with(|| ChainSessions::new(connection.id()));
            // Re-read every time, so a ruleset pushed mid-flow takes effect without
            // anybody losing a connection.
            if let Verdict::Reject(_) = self
                .on
                .chain
                .current()
                .run(direction, &datagram, sessions)
                .await
            {
                if !refused.swap(true, Ordering::Relaxed) {
                    self.on.stats.closed_by_filter.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }
            if let Err(e) = to.send_datagram(datagram) {
                // Once per direction per connection: a datagram too large for the far end
                // is a property of the two peers, so the second one fails for the same
                // reason as the first and the thousandth would too.
                if !complained {
                    complained = true;
                    crate::diag_throttled!("[info] [quic] connections whose datagrams could not be carried", 20, 10, "[info] [quic] {}: cannot carry a datagram: {e}", self.on.client);
                }
            }
        }
    }
}

/// A stream that counts as shut down once everything on it has been acknowledged.
///
/// quinn's own shutdown only marks the end, and a connection closed on the strength of that
/// takes whatever was still in flight with it.
struct Delivering {
    stream: quinn::SendStream,
    delivered: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

impl Delivering {
    fn new(stream: quinn::SendStream) -> Self {
        Self { stream, delivered: None }
    }
}

impl tokio::io::AsyncWrite for Delivering {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.stream), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = &mut *self;
        let delivered = this.delivered.get_or_insert_with(|| {
            let _ = this.stream.finish();
            let stopped = this.stream.stopped();
            Box::pin(async move {
                let _ = stopped.await;
            })
        });
        delivered.as_mut().poll(cx).map(Ok)
    }
}

/// What the service agreed to speak.
fn negotiated_protocol(connection: &Connection) -> Option<Vec<u8>> {
    let data = connection.handshake_data()?;
    let data = data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    data.protocol
}

/// Binds and tracks the QUIC endpoints of one service, one per protected address.
///
/// The same shape as [`crate::udp::UdpManager`] and answering the same question, because
/// the backend asks it in the same words: a QUIC service is UDP as far as the rules are
/// concerned, so what it wants back is a port per address to point them at.
#[derive(Clone)]
pub struct QuicManager {
    chain: ChainHandle,
    cfg: QuicConfig,
    stats: Arc<ProxyStats>,
    /// One relay per service **and** per what that service speaks. Keyed on the service
    /// alone, a second address sending to the same port with a different answer — HTTP/3
    /// relayed as QUIC to `udp/443` beside HTTP/3 turned into HTTPS on `tcp/443`, both
    /// perfectly real — was handed the first one's relay, and so was an address whose
    /// answer was edited on a running service: the new choice reached nothing until a
    /// restart, while the interface said it was in force.
    relays: Arc<tokio::sync::Mutex<HashMap<(SocketAddr, Onward), u16>>>,
}

impl QuicManager {
    pub fn new(chain: ChainHandle, cfg: QuicConfig, stats: Arc<ProxyStats>) -> Self {
        Self {
            chain,
            cfg,
            stats,
            relays: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    pub async fn add_relay(&self, upstream: SocketAddr, onward: Onward) -> io::Result<u16> {
        let mut map = self.relays.lock().await;
        if let Some(&port) = map.get(&(upstream, onward)) {
            return Ok(port);
        }
        let bind: SocketAddr = if upstream.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        // The relay's own copy, because what the service behind it speaks is this
        // address's answer and not the process's.
        let mut cfg = self.cfg.clone();
        cfg.upstream = onward;
        let relay = QuicRelay::bind(
            bind,
            upstream,
            self.chain.clone(),
            cfg,
            Arc::clone(&self.stats),
        )?;
        let port = relay.local_addr()?.port();
        map.insert((upstream, onward), port);
        tokio::spawn(Arc::new(relay).serve());
        Ok(port)
    }
}
