//! The datapath: accept, dial the real service, relay both halves through the chain.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::capture::{Capture, Tap};
use crate::exchange::Carriage;
use crate::filter::{
    ChainHandle, ChainSessions, ConnectionId, Direction, FilterChain, Verdict, L4,
};
use crate::tls;
use crate::transparent::{
    bind_listener, connect_as, connect_plain, original_destination, unmap,
};

/// Either half of a connection, whether or not TLS is in the way.
///
/// Boxed only when TLS is on: a plain connection keeps the concrete types the
/// benchmark was run against, and a TLS one is paying for cryptography anyway, so a
/// virtual call per read is not what it will notice.
type Duplex = Box<dyn AsyncReadWrite + Unpin + Send>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

/// What the engine does about TLS for one service.
#[derive(Clone, Default)]
pub struct TlsSetup {
    /// Terminate the client's TLS here, with this certificate.
    pub server: Option<std::sync::Arc<rustls::ServerConfig>>,
    /// Re-encrypt towards the service, the way nginx's `proxy_ssl on` does.
    pub upstream: Option<std::sync::Arc<rustls::ClientConfig>>,
    /// Terminate it **only if the client actually starts a handshake**.
    ///
    /// What an `http` service is: one chain in front of a daemon that answers in the
    /// clear on one port and under TLS on another, with one certificate and one set of
    /// filters. The alternative was one service per edge with the chain copied between
    /// them by hand, which is the failure several addresses under one service already
    /// exist to prevent.
    ///
    /// It is a per-connection question because that is the only place it has an answer,
    /// and answering it from what the client sent is the same rule the ALPN mirroring
    /// follows: firegex carries what the two ends are doing rather than deciding it for
    /// them. The upstream leg mirrors it too — a connection that arrived in the clear is
    /// forwarded in the clear, one that arrived under TLS is re-encrypted — because the
    /// service is being dialled on the port the client chose, and that port's edge is the
    /// one the client just demonstrated.
    pub optional: bool,
}

impl TlsSetup {
    pub fn is_off(&self) -> bool {
        self.server.is_none() && self.upstream.is_none()
    }
}

/// What a connection turned out to be, from the bytes the client opened it with.
///
/// **Peeked, never read.** Everything stays in the socket, so a connection this tells
/// apart is handed on exactly as it arrived — there is nothing buffered to replay, and no
/// way for the question to lose a byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Opening {
    /// A TLS record: `0x16` handshake, major version 3. Nothing else begins that way.
    Tls,
    /// The HTTP/2 connection preface, which is what "prior knowledge" looks like.
    Http2,
    /// Anything else, including a service that spoke before its client did.
    Other,
}

const RELAY_BUF: usize = 64 * 1024;

/// Backstop for a direction that will not wind down — one blocked writing to a peer
/// that has stopped reading, say. The normal path is the stop signal below, which is
/// prompt.
const REJECT_GRACE: Duration = Duration::from_secs(2);

/// What an address was said to speak to its clients.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Edge {
    /// Whatever the client turns out to be speaking. The default and the ordinary case:
    /// one listener fronts a whole service, a cleartext port and an encrypted one are
    /// the same listener, and which a connection is cannot be known before it starts.
    ///
    /// There is deliberately no "cleartext only" beside this. Refusing a client that
    /// brings TLS to a port nobody promised would be a rule with nothing behind it, and
    /// the permissive answer is what an `http` service has always given.
    #[default]
    Whatever,
    /// This address is the encrypted one, and was said to be. A client that opens it in
    /// the clear is refused rather than carried, because "this port is HTTPS" is a
    /// promise about the port rather than a guess about the connection — and a service
    /// expecting HTTPS being handed a cleartext request is the kind of surprise an
    /// operator would rather have at the door.
    Tls,
}

/// What is spoken at one published address, and where it goes.
///
/// Firegex is transparent by default and was transparent only, for as long as there was
/// one answer to "where is the service": the address the client dialled. The engine
/// recovers that from conntrack and dials it as the client, so the service goes on
/// seeing connections to the port it listens on from the addresses they came from. An
/// address with no entry here behaves exactly that way, which is why the empty map is
/// the default and why every field below is optional.
///
/// An entry is the operator saying something about one address in particular:
///
/// * **where the service is**, when it is not on this port — one daemon answering on
///   `:80` reached over TLS on `:443`, without being moved or reconfigured;
/// * **what is spoken here**, when the service is reached in more than one way at once.
///   Only `http` services have that, and only there is the question asked.
///
/// Only the TCP path needs any of it. A UDP or QUIC address already has a relay of its
/// own, bound to the service it fronts and terminating what it was built to terminate.
#[derive(Clone, Copy, Default)]
pub struct Published {
    pub target: Option<SocketAddr>,
    pub edge: Edge,
    /// What the service behind *this* address speaks. Per address rather than per
    /// process because that is where it has an answer: one daemon reached over TLS on
    /// one port and in the clear on another is re-encrypted for the first and handed
    /// the plaintext for the second, and what firegex does on the way out is a property
    /// of the way in.
    pub upstream: Onward,
}

/// What this engine speaks onward, to the service behind one address.
///
/// Not to be confused with [`Upstream`] beside it, which is *where* to forward. This is
/// what is spoken when it gets there.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
pub enum Onward {
    /// Whatever arrived: a connection terminated here goes back out encrypted, one that
    /// arrived in the clear is forwarded in the clear. The default, and what every
    /// address did before there was a choice.
    #[default]
    Same,
    /// The service speaks in the clear, whatever the client used to get here.
    Plain,
    /// The service speaks TLS, whatever the client used to get here.
    Tls,
}

impl Onward {
    /// The word the backend uses for it, on `FGEX_PROXY_UDP`, `ADD_UDP` and `PUBLISH`, and
    /// the one this engine answers with on a `UDP` line.
    pub fn word(self) -> &'static str {
        match self {
            Onward::Same => "same",
            Onward::Plain => "plain",
            Onward::Tls => "tls",
        }
    }

    /// The other way round, with `None` for an address that did not say. A word nobody
    /// defined is an error, so each caller can decide whether that is fatal (at startup) or
    /// a refused command (on the control channel).
    pub fn from_word(word: Option<&str>) -> Result<Onward, String> {
        match word {
            None | Some("same") => Ok(Onward::Same),
            Some("plain") => Ok(Onward::Plain),
            Some("tls") => Ok(Onward::Tls),
            Some(other) => Err(format!("unknown upstream '{other}'")),
        }
    }
}

impl Published {
    /// Read what one address says about itself: what is spoken at it, what is spoken to the
    /// service behind it, and where that service is. Any of them may be left out, and the
    /// answer is then the one every address gave before there was a question.
    pub fn parse(
        edge: Option<&str>,
        upstream: Option<&str>,
        target: Option<&str>,
    ) -> Result<Self, String> {
        Ok(Self {
            edge: match edge {
                None | Some("any" | "clear") => Edge::Whatever,
                Some("tls") => Edge::Tls,
                Some(other) => return Err(format!("unknown edge '{other}'")),
            },
            upstream: Onward::from_word(upstream)?,
            target: match target {
                // The address *is* the service.
                None | Some("-") => None,
                Some(raw) => {
                    Some(raw.parse().map_err(|e| format!("'{raw}' is not a valid address: {e}"))?)
                }
            },
        })
    }
}

/// Said out loud wherever one is taken in, because everything else about an address is
/// visible in the rules and this is not: it lives in this process and nowhere else, so an
/// operator wondering why a port behaves the way it does has nothing to read.
impl std::fmt::Display for Published {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.edge {
            Edge::Tls => "carries TLS only to ",
            Edge::Whatever => "carries whatever arrives to ",
        })?;
        match self.target {
            Some(target) => write!(f, "{target}")?,
            None => f.write_str("the service")?,
        }
        f.write_str(match self.upstream {
            Onward::Same => " as it arrived",
            Onward::Plain => " in the clear",
            Onward::Tls => " on TLS",
        })
    }
}

#[derive(Default)]
pub struct Targets(std::sync::RwLock<std::collections::HashMap<SocketAddr, Published>>);

impl Targets {
    /// Say something about one address. Replaces any previous answer for it.
    pub fn publish(&self, public: SocketAddr, what: Published) {
        if let Ok(mut map) = self.0.write() {
            map.insert(public, what);
        }
    }

    /// Forget one published address. A stale entry could only ever be consulted by
    /// traffic the rules no longer send here, but an engine whose map disagrees with the
    /// rules is a thing somebody will one day read and believe.
    pub fn withdraw(&self, public: &SocketAddr) {
        if let Ok(mut map) = self.0.write() {
            map.remove(public);
        }
    }

    /// What was said about the address this connection was dialled at, if anything.
    pub fn resolve(&self, original: SocketAddr) -> Published {
        self.0
            .read()
            .ok()
            .and_then(|map| map.get(&original).copied())
            .unwrap_or_default()
    }
}

/// Where a connection should be forwarded.
#[derive(Clone, Copy, Debug)]
pub enum Upstream {
    /// One service behind one listener.
    Fixed(SocketAddr),
    /// Wherever the client was originally headed — one listener in front of many
    /// services, which is the point of a central proxy.
    Original,
}

pub struct ProxyConfig {
    pub listen: SocketAddr,
    pub upstream: Upstream,
    /// Dial the service as the client, so it sees the real source address.
    ///
    /// Not a setting the operator sees: the proxy is supposed to be invisible, and a
    /// service that suddenly sees one address for every client is the opposite of
    /// that. It is here only so the fallback below has something to turn off.
    pub spoof_source: bool,
    /// Cap on the upstream handshake. A spoofed connect whose return path is not
    /// diverted does not fail, it hangs — this turns that into a visible fallback.
    pub connect_timeout: Duration,
    /// TLS on either edge. Rules always see plaintext.
    pub tls: TlsSetup,
    /// Where the decrypted stream is written out, when TLS is terminated here and the
    /// capture interface exists. `None` is the ordinary case, not a failure.
    pub capture: Option<std::sync::Arc<Capture>>,
    /// How many connections may be in flight at once. `0` means no limit.
    ///
    /// There was none, and the cost of that was measured rather than argued: roughly 505
    /// connections that are opened and then say nothing take a service down, because each
    /// one holds two descriptors — one from the client, one to the service, since the
    /// upstream is dialled on accept — against a 1024 limit. No data has to be sent.
    pub max_connections: usize,
    /// What happens to a connection that arrives while the limit is reached.
    ///
    /// Refusing keeps the promise that everything reaching the service was inspected,
    /// and costs reachability under attack. Forwarding keeps the service reachable and
    /// admits traffic nothing looked at. Neither is right in general, which is why it is
    /// the operator's to choose; refusing is the default because a filter that quietly
    /// stops filtering is the worse surprise.
    pub over_limit_forwards: bool,
    /// Where published addresses send their traffic, when it is not where they were
    /// dialled. Empty is the transparent case and the default.
    pub targets: Arc<Targets>,
    /// How long a connection may carry no bytes at all before it is closed. `None` is
    /// off, which is what it was before.
    ///
    /// Until the **first** byte moves, and never afterwards: this is not an idle
    /// timeout. A connection that has said something and then goes quiet is a session,
    /// and sessions are allowed to think. One that has said nothing in either direction
    /// since it was accepted is the shape of the attack the limit only contains — it
    /// holds a descriptor here and one on the service, having asked for nothing.
    ///
    /// Either direction counts, which is what makes it safe for the protocols where the
    /// *server* speaks first. A banner from SMTP or SSH satisfies the deadline exactly as
    /// a request would; requiring the client to speak would have hung every one of them.
    pub first_byte_timeout: Option<Duration>,
    /// Stamped on the connections the engine opens, so the intercept rules can skip
    /// them. `None` only where nothing could loop back.
    pub self_mark: Option<u32>,
}

impl ProxyConfig {
    pub fn fixed(listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            listen,
            upstream: Upstream::Fixed(upstream),
            spoof_source: false,
            connect_timeout: Duration::from_secs(5),
            tls: TlsSetup::default(),
            capture: None,
            max_connections: 0,
            over_limit_forwards: false,
            first_byte_timeout: None,
            self_mark: None,
            targets: Arc::new(Targets::default()),
        }
    }
}

#[derive(Debug, Default)]
pub struct ProxyStats {
    pub accepted: AtomicU64,
    pub upstream_failures: AtomicU64,
    pub closed_by_filter: AtomicU64,
    /// Connections that reached the service under the proxy's own address because
    /// the transparent dial did not work. Traffic flows, identity is lost.
    pub source_spoof_failures: AtomicU64,
    /// Connections dropped because their original destination could not be recovered.
    pub origin_lookup_failures: AtomicU64,
    /// How many connections are being carried right now. The number the limit is about.
    pub live: AtomicU64,
    /// How many were closed for never saying anything. Cumulative, like the rest.
    pub no_first_byte: AtomicU64,
    /// How many arrived while the limit was reached — refused or forwarded unfiltered,
    /// whichever the operator chose. Cumulative, so a service that hit the wall once an
    /// hour ago still says so.
    pub over_limit: AtomicU64,
    /// Whether the limit has already been announced. Shared by every path, so a service
    /// carrying TCP and UDP says it once rather than twice.
    pub warned_limit: AtomicBool,
}

/// A place among what the service is carrying, and whether the filters are asked about it.
pub(crate) struct Admitted {
    /// Held for the side effect of dropping it.
    _slot: Slot,
    filtered: bool,
}

impl Admitted {
    /// The chain this is carried through: the service's, or none at all past the limit.
    /// That is the operator's choice made literal — the traffic reaches the service, and
    /// nothing claims to have looked at it.
    pub(crate) fn chain(&self, service: &ChainHandle) -> ChainHandle {
        if self.filtered {
            service.clone()
        } else {
            ChainHandle::new(FilterChain::empty())
        }
    }
}

impl ProxyStats {
    /// Take one place in what the service may carry at once, or `None` when it is full and
    /// the operator chose to refuse what does not fit. `limit` is `0` for none.
    ///
    /// One count for connections and UDP flows alike, because they spend the same
    /// descriptors and the limit is one budget.
    pub(crate) fn admit(
        self: &Arc<Self>,
        limit: usize,
        over_limit_forwards: bool,
        layer: &str,
    ) -> Option<Admitted> {
        let live = self.live.fetch_add(1, Ordering::Relaxed) + 1;
        let slot = Slot(Arc::clone(self));
        let limit = limit as u64;
        if limit == 0 || live <= limit {
            // Armed again once there is real room, so the *next* time the wall is hit is
            // reported too. Halfway rather than at the limit, or a service sitting exactly
            // at it would log on every connection.
            if live * 2 <= limit {
                self.warned_limit.store(false, Ordering::Relaxed);
            }
            return Some(Admitted { _slot: slot, filtered: true });
        }
        self.over_limit.fetch_add(1, Ordering::Relaxed);
        // Once, not once per connection: the whole point of being at the limit is that they
        // are arriving faster than they leave, and a line each would be the flood arriving
        // twice.
        if !self.warned_limit.swap(true, Ordering::Relaxed) {
            crate::diag!(
                "[warn] [{layer}] {limit} concurrent connections reached; further ones are \
                 being {} until it clears",
                if over_limit_forwards { "carried unfiltered" } else { "refused" },
            );
        }
        over_limit_forwards.then_some(Admitted { _slot: slot, filtered: false })
    }

    /// The service could not be reached as the client, and is about to be as ourselves.
    ///
    /// Losing the client's address is bad; losing the connection is worse. So the engine
    /// falls back, and is loud about it — a service silently seeing one source address for
    /// everyone is exactly the kind of thing nobody notices in time.
    pub(crate) fn lost_the_client_address(
        &self,
        layer: &str,
        upstream: SocketAddr,
        client: SocketAddr,
        why: &str,
    ) {
        self.source_spoof_failures.fetch_add(1, Ordering::Relaxed);
        crate::diag_throttled!("[warn] [proxy] dials that could not keep the client's address", 1, 60,
            "[warn] [{layer}] cannot reach {upstream} as {}: {why}. Falling back to our own \
             address — the service will not see real client IPs.",
            client.ip()
        );
    }
}

/// Holds a slot in the connection count for as long as the connection lives.
///
/// A guard rather than a decrement at the end of `handle_connection`: that function has
/// a dozen ways out — a refused chain, a dial that fails, a handshake that times out, a
/// panic — and a counter that leaks on any one of them is a limit that tightens until it
/// refuses everything.
pub(crate) struct Slot(pub(crate) Arc<ProxyStats>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How long to wait after an accept that failed before trying again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(20);

pub struct Proxy {
    listener: TcpListener,
    cfg: Arc<ProxyConfig>,
    chain: ChainHandle,
    pub stats: Arc<ProxyStats>,
}

impl Proxy {
    pub async fn bind(cfg: ProxyConfig, chain: ChainHandle) -> io::Result<Self> {
        let listener = bind_listener(cfg.listen)?;
        Ok(Self {
            listener,
            cfg: Arc::new(cfg),
            chain,
            stats: Arc::new(ProxyStats::default()),
        })
    }

    /// The address actually bound, so a caller passing port 0 can find it.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn stats(&self) -> Arc<ProxyStats> {
        Arc::clone(&self.stats)
    }

    /// Accept forever.
    ///
    /// Nothing a single connection does may end this loop: each one is handled in
    /// its own task, so even an outright panic in there costs that connection and
    /// nothing else. The listener outliving its connections is the whole point.
    pub async fn serve(self) -> io::Result<()> {
        loop {
            let (client, peer) = match self.listener.accept().await {
                // Unmapped here and nowhere else: past this line the rest of the engine
                // only ever sees the address the client really had, whether it arrived
                // on a v4 listener or on the v4 half of a dual-stack one.
                Ok((client, peer)) => (client, unmap(peer)),
                // Per-connection accept errors (fd limits, a client gone between
                // SYN and accept) must not be fatal.
                Err(e) => {
                    crate::diag_throttled!("[warn] [proxy] failed accepts", 5, 10, "[warn] [proxy] accept failed: {e}");
                    // Out of descriptors, the condition does not clear by trying again
                    // immediately: the loop spins on `accept` → `EMFILE` → print →
                    // `accept`, which was measured burning about 40% of a core with four
                    // clients knocking, and writing a log line per attempt into the pipe
                    // the backend reads. A pause costs a few milliseconds of latency when
                    // accepting was going to fail anyway.
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            };
            self.stats.accepted.fetch_add(1, Ordering::Relaxed);

            // Claimed before the connection is spawned and released when it ends,
            // whichever way it ends.
            let cfg = Arc::clone(&self.cfg);
            let Some(place) = self.stats.admit(cfg.max_connections, cfg.over_limit_forwards, "proxy")
            else {
                // Dropped here, which closes it: refusing costs the client a connection and
                // costs the service nothing.
                continue;
            };
            let chain = place.chain(&self.chain);
            let stats = Arc::clone(&self.stats);
            tokio::spawn(async move {
                let _place = place;
                if let Err(e) = handle_connection(client, peer, cfg, chain, stats).await {
                    crate::diag_throttled!("[info] [proxy] connections that ended with an error", 20, 10, "[info] [proxy] connection from {peer} ended: {e}");
                }
            });
        }
    }
}

/// How this engine reaches a service over TCP, whatever it then speaks to it.
#[derive(Clone)]
pub(crate) struct Dial {
    pub(crate) upstream: SocketAddr,
    /// Dialled as this address, so the service sees the real client.
    pub(crate) client: SocketAddr,
    /// Off, the service is dialled as ourselves from the start.
    pub(crate) spoof_source: bool,
    pub(crate) timeout: Duration,
    pub(crate) self_mark: Option<u32>,
    pub(crate) stats: Arc<ProxyStats>,
}

impl Dial {
    pub(crate) async fn tcp(&self) -> io::Result<TcpStream> {
        if self.spoof_source {
            let why = match self
                .within("", connect_as(self.client.ip(), self.upstream, self.self_mark))
                .await
            {
                Ok(stream) => return Ok(stream),
                // The service answered, and the answer was no: nothing is listening there.
                // That says nothing about impersonating the client, so it is not a reason to
                // try again as ourselves — the second attempt would be refused the same way,
                // and the warning would blame source preservation for a service that is
                // simply down.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Err(e),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    "timed out (is the return path diverted?)".to_string()
                }
                Err(e) => e.to_string(),
            };
            self.stats
                .lost_the_client_address("proxy", self.upstream, self.client, &why);
        }
        self.within("upstream connect timed out", connect_plain(self.upstream, self.self_mark))
            .await
    }

    /// Encrypt towards the service, under the name the client asked for.
    ///
    /// The name is carried on for the reason the protocol list is: a service choosing its
    /// certificate or its virtual host by SNI would otherwise be handed the bare address —
    /// which TLS does not even send — and answer as its default host.
    pub(crate) async fn tls<S>(
        &self,
        config: Arc<rustls::ClientConfig>,
        sni: Option<&str>,
        io: S,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let name = match sni.map(tls::server_name) {
            Some(Ok(name)) => name,
            _ => tls::server_name(&self.upstream.ip().to_string())?,
        };
        self.within("upstream TLS handshake timed out", tls::connector(config).connect(name, io))
            .await
    }

    async fn within<T>(
        &self,
        late: &'static str,
        attempt: impl std::future::Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        within(self.timeout, late, attempt).await
    }
}

/// Give something a deadline, and say what was late when it passes.
pub(crate) async fn within<T>(
    deadline: Duration,
    late: &'static str,
    attempt: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(deadline, attempt)
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, late)))
}

/// Resolves when a connection that has said nothing has had long enough to; never, with no
/// deadline set.
pub(crate) async fn silence(deadline: Option<Duration>) {
    match deadline {
        Some(deadline) => tokio::time::sleep(deadline).await,
        None => std::future::pending().await,
    }
}

/// Whether a connection was dialled straight at this engine instead of being steered here.
///
/// Every connection the engine should carry arrives through a `redirect`, so conntrack
/// remembers a destination that is somebody else's: the service's own address and port.
/// A client that dials the listener itself — its port is an ephemeral one on every
/// address of the host, and a port scan finds it — leaves conntrack nothing to translate,
/// and `SO_ORIGINAL_DST` then answers with the very address the connection was accepted
/// on. Forwarding there is dialling ourselves, and the new connection asks the same
/// question and gets the same answer: measured, one such client grew into as many
/// connections as the limit allowed within two seconds, and with no limit (the default) it
/// grows until the process runs out of descriptors and the service stops answering anyone.
///
/// The configured listen address could not catch it, because that is the wildcard the
/// listener was bound to (`[::]:0`) and never the address a connection is accepted on.
fn dialled_at_ourselves(destination: SocketAddr, accepted_on: SocketAddr, listen: SocketAddr) -> bool {
    destination == accepted_on || destination == listen
}

async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ProxyConfig>,
    chain: ChainHandle,
    stats: Arc<ProxyStats>,
) -> io::Result<()> {
    let original = match cfg.upstream {
        Upstream::Fixed(addr) => addr,
        Upstream::Original => match original_destination(&client) {
            Ok(addr) => addr,
            Err(e) => {
                stats.origin_lookup_failures.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        },
    };
    // What the operator said about the address this was dialled at: nothing, for every
    // address that is simply the service, which is the transparent case and the default.
    let published = cfg.targets.resolve(original);
    let upstream = published.target.unwrap_or(original);

    // Something that would have this engine dial itself: a client connecting straight to
    // the listener, or a rule or a publication that points back at it. Either would spin
    // for as long as there are descriptors to spend — see `dialled_at_ourselves`.
    let accepted_on = unmap(client.local_addr()?);
    if dialled_at_ourselves(original, accepted_on, cfg.listen)
        || dialled_at_ourselves(upstream, accepted_on, cfg.listen)
    {
        stats.origin_lookup_failures.fetch_add(1, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to forward {upstream} to ourselves: this connection was dialled \
                 at the engine's own port rather than steered here by a rule"
            ),
        ));
    }

    let dial = Dial {
        upstream,
        client: peer,
        spoof_source: cfg.spoof_source,
        timeout: cfg.connect_timeout,
        self_mark: cfg.self_mark,
        stats: Arc::clone(&stats),
    };
    let server = match dial.tcp().await {
        Ok(s) => s,
        Err(e) => {
            stats.upstream_failures.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);

    // What the client opened with, asked only where the answer decides something.
    //
    // On a listener that terminates TLS **optionally** — an `http` service — it always
    // does, whatever the chain: whether this connection is decrypted is what makes an
    // address declared as the encrypted one keep its promise, and what lets a service
    // that answers in the clear be reached over TLS at all (`Onward::Plain`). This was
    // skipped for a chain with nothing to say, on the reasoning that a bypassed service
    // is a byte pump either way — and every connection to a TLS address of such a service
    // was then refused as "not TLS", which is what a brand new HTTPS service with no
    // filter yet did, and what one did the moment its filters were switched off or lost
    // their say. The opposite of failing open.
    //
    // On a plain listener the only question is HTTP/2 in the clear, which matters only to
    // a chain that renders it — so there, and only there, a bypassed chain skips the peek.
    // A listener that always terminates TLS has no question to ask.
    let opening = if cfg.tls.optional && published.edge == Edge::Tls {
        // TLS is the one thing this address speaks and its client is the one to start it,
        // so nothing the service says first can settle the question — and a client that
        // never starts is on the same deadline every other handshake is.
        let peeked = async { Ok(opening(&client).await) };
        within(cfg.connect_timeout, "TLS handshake timed out", peeked).await?
    } else if cfg.tls.optional || (cfg.tls.is_off() && !chain.current().is_bypassed()) {
        tokio::select! {
            opening = sniff(&client, &server, cfg.connect_timeout) => opening,
            // Both ends silent since the start, which is what the deadline is about: the
            // pumps, which would have noticed, are not running yet.
            _ = silence(cfg.first_byte_timeout) => {
                stats.no_first_byte.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
    } else {
        Opening::Other
    };

    // An address declared to be the encrypted one keeps that promise: a client opening
    // it in the clear is refused rather than carried to a service expecting HTTPS. Every
    // other address is `Whatever`, where the sniff is the only answer there can be —
    // one listener fronts both a cleartext port and an encrypted one, and which a
    // connection is cannot be known before it starts.
    if published.edge == Edge::Tls && opening != Opening::Tls && !cfg.tls.is_off() {
        stats.closed_by_filter.fetch_add(1, Ordering::Relaxed);
        // Said out loud, and at `warn`, because the operator on the other end of this has
        // no way to guess it. What a cleartext client gets back is either nothing or a
        // TLS alert — seven bytes a browser offers to save as a file — and neither says
        // which of the two ends is wrong. It is nearly always the address: a port carrying
        // the cleartext site declared as the encrypted one. Naming the address and what
        // was expected turns an afternoon into a sentence.
        crate::diag_throttled!("[warn] [proxy] clients that spoke something other than TLS at an encrypted address", 1, 30,
            "[warn] [proxy] {peer} spoke something that is not TLS to {original}, which \
             this service declares as its encrypted address. The connection is refused \
             rather than carried to a service expecting HTTPS. If that address is meant \
             to carry the site in the clear, it is the one to change."
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{original} is published as TLS and this connection did not start one"),
        ));
    }

    // Everything a connection is carried with from here on, whatever turns out to be
    // spoken on it. The capture is dropped below where there is nothing to reconstruct.
    let on = Carriage {
        client: peer,
        upstream,
        chain,
        stats,
        capture: cfg.capture.clone(),
    };
    if cfg.tls.is_off() || (cfg.tls.optional && opening != Opening::Tls) {
        // HTTP/2 in the clear, which a client announces by opening with a fixed 24-byte
        // preface. It is worth catching for the same reason the TLS path catches `h2`:
        // without it a gRPC service that speaks plaintext — which is most of them behind
        // a load balancer — is carried as HPACK nobody can read. Not for a chain with
        // nothing to say, which is a byte pump whatever the client speaks: the peek is
        // only taken on its behalf here because an optional TLS listener needed it anyway.
        //
        // It is also the one plaintext connection worth reconstructing on the capture
        // interface: what is on the wire is a compression format, so that is the only
        // place the exchange can be read as the filters saw it.
        if opening == Opening::Http2 && !on.chain.current().is_bypassed() {
            return crate::h2::carry(client, server, on, cfg.first_byte_timeout).await;
        }
        // Not here: the bytes on the wire *are* the plaintext, and anybody wanting them can
        // capture the interface they are already crossing.
        relay(client, server, &on, None, cfg.first_byte_timeout).await;
        return Ok(());
    }

    let Terminated { client, server, agreed } =
        terminate(client, server, &cfg.tls, published.upstream, &dial, &on.chain).await?;

    // Both ends agreed to speak HTTP/2, so the engine speaks it: terminated here, each
    // exchange rendered to the chain as the HTTP/1.1 it would have been, and re-encoded
    // on the way to the service. Without this the connection was forwarded as frames,
    // and a pattern written against a request line matched nothing while an
    // `HttpRequest` filter was never called — switched on, reporting nothing, running
    // never.
    //
    // Not when the chain is bypassed. Rendering for a chain that has nothing to say is
    // work paid for no answer, and this is the path a service with no filters and the
    // `over_limit_forwards` fallback both take. The cost is that a connection carried
    // while the chain was empty stays a byte pump for its whole life, even if a filter
    // is pushed a moment later — the same trade the fallback itself makes, and the
    // reason it is written down here.
    if agreed.as_deref() == Some(b"h2") && !on.chain.current().is_bypassed() {
        // Which version leaves is the address's answer, not the client's. `Plain` is the
        // operator saying the service speaks HTTP/1.1 whatever arrives, so what leaves is
        // the HTTP/1.1 the chain was already shown — the same bargain the QUIC edge makes,
        // and the reason `h2.rs` takes its upstream as an `Outbound` rather than a
        // connection of its own kind.
        if published.upstream == Onward::Plain {
            // Each exchange dials a connection of its own, so the one opened before
            // anything was known about the client goes now — held, it sat idle towards the
            // service for as long as the client stayed.
            drop(server);
            let upstream = crate::h1up::H1Upstream { dial, tls: None, server_name: None };
            return crate::h2::carry_to_h1(client, upstream, on, cfg.first_byte_timeout).await;
        }
        return crate::h2::carry(client, server, on, cfg.first_byte_timeout).await;
    }

    let tap = Tap::open(cfg.capture.clone(), peer, upstream);
    relay(client, server, &on, tap, cfg.first_byte_timeout).await;
    Ok(())
}

/// A connection whose TLS ends here: both halves in the clear, and what was agreed on them.
struct Terminated {
    client: Duplex,
    server: Duplex,
    agreed: Option<Vec<u8>>,
}

/// Both handshakes, and all of them on the deadline: a peer that opens a connection and
/// then says nothing must not tie up a task.
///
/// The order is the interesting part. The client's handshake is *started* and then held
/// open at the ClientHello, because that message carries the protocols the client is
/// willing to speak and this proxy has no business deciding them. The upstream handshake
/// goes next, offering the service exactly that list; what the service picks is what the
/// client is then told. Terminating in the middle of a connection means answering for a
/// service, and answering something the service did not say is how a proxy breaks a
/// protocol it was only supposed to carry — a client told `h2` while the service speaks
/// HTTP/1.1 sends frames to something that cannot read them.
async fn terminate(
    client: TcpStream,
    server: TcpStream,
    tls: &TlsSetup,
    onward: Onward,
    dial: &Dial,
    chain: &ChainHandle,
) -> io::Result<Terminated> {
    let config = tls
        .server
        .as_ref()
        .ok_or_else(|| io::Error::other("TLS is on and there is no certificate to answer with"))?;
    let start = within(
        dial.timeout,
        "TLS handshake timed out",
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client),
    )
    .await?;
    let hello = start.client_hello();
    let wanted: Vec<Vec<u8>> = hello
        .alpn()
        .map(|it| it.map(|p| p.to_vec()).collect())
        .unwrap_or_default();
    let sni = hello.server_name().map(str::to_owned);

    // Per address: the configuration is built once, and whether this connection uses it
    // is the address's answer. `Tls` and `Same` coincide here and that is not an
    // oversight: this point is only reached for a connection whose TLS *was* terminated, so
    // "what arrived" and "TLS" are the same answer. They differ on the QUIC edge, where
    // there is no arriving TLS to mirror and the choice decides the whole upstream leg.
    let upstream_tls = match onward {
        Onward::Plain => None,
        Onward::Tls | Onward::Same => tls.upstream.as_ref(),
    };
    let (server, agreed): (Duplex, Option<Vec<u8>>) = match upstream_tls {
        Some(config) => {
            let connected = dial
                .tls(tls::with_alpn(config, &wanted), sni.as_deref(), server)
                .await?;
            let agreed = connected.get_ref().1.alpn_protocol().map(|p| p.to_vec());
            (Box::new(connected), agreed)
        }
        // Nobody upstream to *ask*. Where the address says the service speaks HTTP/1.1
        // whatever arrives (`Onward::Plain`), firegex is not carrying somebody else's
        // protocol — it **is** the far end — so it answers for itself.
        //
        // **`h2` is promised only while the chain will render it.** A bypassed chain is a
        // byte pump, and a byte pump between an HTTP/2 client and an HTTP/1.1 service
        // carries frames nothing at the far end can read — the exact breakage the
        // mirroring rule exists to prevent, arriving from the other direction. The trade
        // is the one the bypass already documents: a connection admitted while the chain
        // was empty keeps the protocol it was admitted with.
        None => {
            let offers = |name: &[u8]| onward == Onward::Plain && wanted.iter().any(|p| p == name);
            let agreed: Option<&[u8]> = if offers(b"h2") && !chain.current().is_bypassed() {
                Some(b"h2")
            } else if offers(b"http/1.1") {
                Some(b"http/1.1")
            } else {
                None
            };
            (Box::new(server), agreed.map(<[u8]>::to_vec))
        }
    };

    let answering = tls::answering_with(config, agreed.as_deref());
    let client =
        within(dial.timeout, "TLS handshake timed out", start.into_stream(answering)).await?;
    Ok(Terminated { client: Box::new(client), server, agreed })
}

/// What a client opening an HTTP/2 connection in the clear sends before anything else.
///
/// RFC 9113's connection preface: a fixed 24 bytes, written as one piece, that no other
/// protocol begins with. It is what "prior knowledge" means — the client has been told the
/// service speaks HTTP/2 and does not negotiate.
const H2C_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// How long the rest of an opening is waited for once it has begun.
///
/// Short, because what is being waited for is the other half of one segment. What a client
/// has sent so far can also be the start of something else entirely — somebody typing `P`
/// at a service that echoes — and a connection cannot be held for good on that.
const SNIFF_WAIT: Duration = Duration::from_millis(250);

/// What this client opens with, without taking anything out of the socket.
///
/// Waits for as long as the client says nothing. It gave up after a quarter of a second,
/// and took the silence for an answer: a client that waited a little longer before opening
/// HTTP/2 was then carried as bytes, its requests a compression format to every filter —
/// which is not a slow client's problem but a way past all of them, for the price of a
/// pause.
async fn opening(client: &TcpStream) -> Opening {
    let mut buf = [0u8; H2C_PREFACE.len()];
    let mut begun = None;
    loop {
        let n = match client.peek(&mut buf).await {
            Ok(0) | Err(_) => return Opening::Other,
            Ok(n) => n,
        };
        // Decided from three bytes, which arrive in the first segment of every TLS
        // connection there has ever been: a handshake record, major version 3. Not from
        // one — an opening byte on its own says nothing, and guessing from it would send a
        // connection down the wrong edge for good.
        if buf[0] == 0x16 && n >= 3 {
            return if buf[1] == 0x03 { Opening::Tls } else { Opening::Other };
        }
        if n == H2C_PREFACE.len() && buf == H2C_PREFACE {
            return Opening::Http2;
        }
        // Fewer bytes than it takes to say, but so far they *are* one of the two: the
        // segment boundary fell inside the opening. Peeking again costs nothing.
        let undecided = buf[0] == 0x16 || H2C_PREFACE.starts_with(&buf[..n]);
        let begun = *begun.get_or_insert_with(tokio::time::Instant::now);
        if !undecided || begun.elapsed() > SNIFF_WAIT {
            return Opening::Other;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// What this connection opens with, asked of both ends.
///
/// It races the service, and that is the part that matters: a protocol where the *server*
/// speaks first — SMTP, SSH, most game protocols — would otherwise be held here waiting for
/// a client that is correctly waiting for a banner, and firegex would look like it was
/// breaking them at random.
async fn sniff(client: &TcpStream, server: &TcpStream, patience: Duration) -> Opening {
    tokio::select! {
        biased;
        opening = opening(client) => opening,
        _ = banner(server, patience) => Opening::Other,
    }
}

/// Resolves once the service has spoken first, and said something other than HTTP/2.
///
/// An HTTP/2 server need not wait for its client: its own opening is a SETTINGS frame, and
/// grpc-go among others sends it the moment it accepts. That says nothing about the client
/// not having spoken *yet*, so it is waited for a while longer — bounded, because a service
/// speaking something else could begin with the same few bytes.
async fn banner(server: &TcpStream, patience: Duration) {
    /// A frame of up to 255 bytes, type SETTINGS, no flags, on the connection itself.
    const SETTINGS: [Option<u8>; 9] = [
        Some(0), Some(0), None, Some(4), Some(0), Some(0), Some(0), Some(0), Some(0),
    ];
    let mut first = [0u8; SETTINGS.len()];
    let spoken = server.peek(&mut first).await;
    let settings = matches!(spoken, Ok(n) if n > 0
        && first[..n].iter().zip(SETTINGS).all(|(byte, want)| want.is_none_or(|w| w == *byte)));
    if settings {
        tokio::time::sleep(patience).await;
    }
}

/// Carry one connection as two streams of bytes, which is every case HTTP/2 is not.
async fn relay<C, S>(
    client: C,
    server: S,
    on: &Carriage,
    tap: Option<Arc<Tap>>,
    first_byte_timeout: Option<Duration>,
) where
    C: AsyncRead + AsyncWrite + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    // Told once, up front. These are the real addresses — this proxy knows both ends,
    // which is more than the header on the wire could say once the connection has been
    // terminated and reopened. Both directions share it: to a filter this is one stream.
    let connection = on.open(L4::Tcp);
    let pump = Pump {
        watch_for_http2: true,
        ..Pump::new(on, connection.id(), tap, Arc::default())
    };
    pump.both(tokio::io::split(client), tokio::io::split(server), first_byte_timeout)
        .await;
}

/// What the bytes of one stream are moved with, in one direction or in both.
#[derive(Clone)]
pub(crate) struct Pump {
    chain: ChainHandle,
    stats: Arc<ProxyStats>,
    client: SocketAddr,
    connection: ConnectionId,
    tap: Option<Arc<Tap>>,
    /// Set by whichever direction moves a byte first, so a server that speaks before its
    /// client satisfies the first-byte deadline just as a request would.
    ///
    /// Passed in rather than made here: on QUIC one connection carries many streams, and
    /// the question the deadline asks — has this peer said anything at all — is about the
    /// connection. A flag per stream would answer it once per stream and never for the
    /// connection that opened a hundred of them and spoke on none.
    spoken: Arc<AtomicBool>,
    /// Tells both directions to wind down.
    ///
    /// Aborting the other direction's task would drop its socket mid-stream, which over TLS
    /// reaches the peer as a truncation error instead of a close. Told to stop, it forwards
    /// nothing more and still shuts down properly.
    stop: tokio::sync::watch::Sender<bool>,
    /// What else a refusal ends, called before either direction is wound down. Nothing on
    /// TCP, where the connection *is* the stream; a QUIC stream is one of many, and the
    /// connection carrying it has to be closed on purpose — first, or the peer reads the
    /// stream's ordinary end and not that it was refused.
    refuse: Arc<dyn Fn() + Send + Sync>,
    /// Refuse a client that opens HTTP/2 here. See [`Preface`].
    watch_for_http2: bool,
}

impl Pump {
    pub(crate) fn new(
        on: &Carriage,
        connection: ConnectionId,
        tap: Option<Arc<Tap>>,
        spoken: Arc<AtomicBool>,
    ) -> Self {
        Self {
            chain: on.chain.clone(),
            stats: Arc::clone(&on.stats),
            client: on.client,
            connection,
            tap,
            spoken,
            stop: tokio::sync::watch::Sender::new(false),
            refuse: Arc::new(|| {}),
            watch_for_http2: false,
        }
    }

    pub(crate) fn refusing_with(self, refuse: impl Fn() + Send + Sync + 'static) -> Self {
        Self { refuse: Arc::new(refuse), ..self }
    }

    /// Move both directions until they are finished.
    ///
    /// A rule blocks a connection, not a direction. Half-closing would leave the other side
    /// free to answer anyway — a service that replies without waiting for the request would
    /// then still reach a client whose request was refused. The refused direction winds the
    /// other one down through the stop signal; the grace period is the backstop for one
    /// blocked writing to a peer that has stopped reading.
    pub(crate) async fn both<CR, CW, SR, SW>(
        self,
        (client_rd, client_wr): (CR, CW),
        (server_rd, server_wr): (SR, SW),
        first_byte_timeout: Option<Duration>,
    ) where
        CR: AsyncRead + Unpin + Send + 'static,
        CW: AsyncWrite + Unpin + Send + 'static,
        SR: AsyncRead + Unpin + Send + 'static,
        SW: AsyncWrite + Unpin + Send + 'static,
    {
        let mut running = tokio::task::JoinSet::new();
        running.spawn(self.clone().one(client_rd, server_wr, Direction::ClientToServer));
        running.spawn(self.clone().one(server_rd, client_wr, Direction::ServerToClient));

        let mut stop = self.stop.subscribe();
        let overdue = async {
            drop(stop.wait_for(|stopped| *stopped).await);
            tokio::time::sleep(REJECT_GRACE).await;
        };
        let silence = silence(first_byte_timeout);
        tokio::pin!(overdue, silence);
        let mut deadline_passed = false;
        loop {
            tokio::select! {
                ended = running.join_next() => if ended.is_none() { return },
                // Whatever is still running goes with the set.
                _ = &mut overdue => return,
                _ = &mut silence, if !deadline_passed => {
                    deadline_passed = true;
                    if !self.spoken.load(Ordering::Relaxed) {
                        self.stats.no_first_byte.fetch_add(1, Ordering::Relaxed);
                        // The way a refusal ends one, so both directions are shut down
                        // rather than dropped: a peer dropped mid-stream reads a
                        // truncation, and this connection has done nothing to deserve one.
                        self.stop.send_replace(true);
                    }
                }
            }
        }
    }

    /// Move one direction of the stream, asking the chain about every chunk.
    pub(crate) async fn one<R, W>(self, mut rd: R, mut wr: W, dir: Direction)
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // An end that went away is not news: the other one finds out below.
        let _ = self.forward(&mut rd, &mut wr, dir).await;
        // However badly the other end went away, this end is closed properly: dropping it
        // leaves a TLS peer reading a truncated stream instead of a close, which is the
        // peer having to guess.
        let _ = wr.shutdown().await;
    }

    async fn forward<R, W>(&self, rd: &mut R, wr: &mut W, dir: Direction) -> io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // This direction's filter state, opened on the first chunk and dropped with the
        // connection. Nothing here is shared with any other connection.
        let mut sessions = ChainSessions::new(self.connection);
        let mut preface = (self.watch_for_http2 && dir == Direction::ClientToServer)
            .then(Preface::default);
        let mut stop = self.stop.subscribe();
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            let n = tokio::select! {
                read = rd.read(&mut buf) => read?,
                // The other direction refused the connection, so nothing more is forwarded.
                _ = stop.wait_for(|stopped| *stopped) => return Ok(()),
            };
            if n == 0 {
                return Ok(());
            }
            let chunk = &buf[..n];

            // Before the chain has a say: a chunk a filter goes on to refuse is still a
            // connection that said something, and the deadline is about silence.
            self.spoken.store(true, Ordering::Relaxed);

            // Re-read the handle every chunk so a chain swapped in mid-connection takes
            // effect without dropping anyone.
            let chain = self.chain.current();
            let unreadable = preface.as_mut().is_some_and(|preface| preface.completed_by(chunk))
                && !chain.is_bypassed();
            if unreadable {
                crate::diag_throttled!("[warn] [proxy] clients that opened HTTP/2 where it could not be read", 1, 30,
                    "[warn] [proxy] {} opened HTTP/2 without agreeing on it first, too late for \
                     its requests to be shown to the filters. The connection is refused rather \
                     than carried unread.",
                    self.client
                );
            }
            if unreadable || matches!(chain.run(dir, chunk, &mut sessions).await, Verdict::Reject(_)) {
                self.stats.closed_by_filter.fetch_add(1, Ordering::Relaxed);
                // Owning the connection means we can close it cleanly, instead of dropping
                // packets and leaving the peer to guess.
                (self.refuse)();
                self.stop.send_replace(true);
                return Ok(());
            }

            wr.write_all(chunk).await?;
            // After the write, and only what was written: a reconstruction that showed
            // bytes the peer never received would disagree with the one thing it exists to
            // report.
            if let Some(tap) = &self.tap {
                tap.wrote(dir == Direction::ClientToServer, chunk);
            }
        }
    }
}

/// Notices a client that opens HTTP/2 on a connection being carried as bytes.
///
/// HTTP/2 is recognised before the pumps start, and there are ways to begin it afterwards:
/// a preface sent in two halves with a pause between them, one sent once the service has
/// spoken, one inside TLS that never agreed on `h2` — which plenty of servers take for what
/// it is all the same. From there on every request is HPACK, a filter reads nothing in it,
/// and nothing would say so. Rendering is no longer possible once bytes have gone past, so
/// the connection is refused instead.
#[derive(Default)]
struct Preface {
    /// How much of it the client has sent.
    matched: usize,
    /// Whether there is nothing left to notice: it was sent whole, or it was something else.
    over: bool,
}

impl Preface {
    fn completed_by(&mut self, chunk: &[u8]) -> bool {
        if self.over {
            return false;
        }
        let wanted = &H2C_PREFACE[self.matched..];
        let n = wanted.len().min(chunk.len());
        self.matched += n;
        self.over = chunk[..n] != wanted[..n] || self.matched == H2C_PREFACE.len();
        self.over && chunk[..n] == wanted[..n]
    }
}

#[cfg(test)]
mod tests {
    use super::{dialled_at_ourselves, Preface, H2C_PREFACE};

    #[test]
    fn an_http2_preface_is_noticed_however_it_is_cut() {
        for cut in 0..=H2C_PREFACE.len() {
            let mut preface = Preface::default();
            let early = preface.completed_by(&H2C_PREFACE[..cut]);
            let late = preface.completed_by(&H2C_PREFACE[cut..]);
            assert!(early || late, "cut at {cut}");
            assert!(!preface.completed_by(H2C_PREFACE), "it is only ever the first bytes");
        }
        let mut preface = Preface::default();
        assert!(!preface.completed_by(b"PRI * HTTP/1.1\r\n"));
        assert!(!preface.completed_by(H2C_PREFACE));
    }

    /// What `SO_ORIGINAL_DST` hands back for a connection dialled straight at the listener
    /// is the address it was accepted on, and forwarding there is dialling ourselves.
    #[test]
    fn a_connection_nothing_redirected_is_recognised() {
        let listen = "[::]:0".parse().unwrap();
        let accepted_on = "10.0.0.5:41234".parse().unwrap();
        assert!(dialled_at_ourselves(accepted_on, accepted_on, listen));
        // The configured address is the wildcard, which is why comparing with it alone
        // never caught this.
        assert!(!dialled_at_ourselves(accepted_on, "10.0.0.6:41234".parse().unwrap(), listen));
        // A redirected connection remembers the service it was headed for.
        assert!(!dialled_at_ourselves("10.0.0.5:80".parse().unwrap(), accepted_on, listen));
    }
}
