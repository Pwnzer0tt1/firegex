//! HTTP/3, terminated on top of QUIC — and shown to the filters as HTTP/1.1.
//!
//! The rendering itself lives in [`crate::http1`], which is where the reasoning about it
//! belongs now that HTTP/2 is shown to the chain the same way. What is left here is the
//! adapter: hyperium's `h3` parses and re-encodes the frames, this module decides when to
//! ask the chain and what to do with the answer.
//!
//! Terminating is not a choice on this layer the way it is on TCP. Past its Initial packet
//! QUIC encrypts the frames, the stream boundaries and the packet number, so a layer that
//! only forwards has nothing a filter could be shown. What goes on to the service is
//! HTTP/3 again, re-encoded — the rendering is a view, never a translation the service
//! sees. Unless the operator says the service speaks HTTP/1.1 and nothing else, which is
//! the one place that sentence stops being true and is written down where it is chosen:
//! see [`crate::h1up`].
//!
//! One request is one connection to the chain: a request stream carries exactly one
//! exchange, so a filter's per-connection state — for Python, a whole set of module
//! globals — lives exactly as long as the request it belongs to.

use std::io;
use std::sync::atomic::Ordering;

use bytes::{Buf, Bytes};
use h3::error::Code;

use crate::filter::L4;
use crate::http1::{Answer, Incoming, Outbound, OutboundBody, Reply, Unfit};
use crate::quic::{Behind, Carrier, CLOSE_GRACE};

/// The sending half of a request stream, and the connection it is on.
///
/// h3 does not say when the far end has stopped wanting a stream, so the connection is what
/// answers that: without it an exchange waiting on a service that has nothing to say went
/// on waiting, with that service's connection and the filters' state, after the client had
/// gone.
pub(crate) struct Sending<S> {
    stream: S,
    connection: quinn::Connection,
}

/// h3 has one request stream for each side of a connection, with the same methods on both
/// and no trait between them.
macro_rules! both_halves {
    ($side:ident) => {
        impl<S, B> Incoming for h3::$side::RequestStream<S, B>
        where
            S: h3::quic::RecvStream + Send,
            B: Buf + Send,
        {
            async fn data(&mut self) -> io::Result<Option<Bytes>> {
                let piece = self.recv_data().await.map_err(io::Error::other)?;
                Ok(piece.map(|mut piece| piece.copy_to_bytes(piece.remaining())))
            }

            async fn trailers(&mut self) -> io::Result<Option<http::HeaderMap>> {
                self.recv_trailers().await.map_err(io::Error::other)
            }
        }

        impl<S> OutboundBody for Sending<h3::$side::RequestStream<S, Bytes>>
        where
            S: h3::quic::SendStream<Bytes> + Send,
        {
            async fn data(&mut self, chunk: Bytes) -> io::Result<()> {
                self.stream.send_data(chunk).await.map_err(io::Error::other)
            }

            async fn trailers(&mut self, trailers: http::HeaderMap) -> io::Result<()> {
                self.stream.send_trailers(trailers).await.map_err(io::Error::other)
            }

            async fn finish(&mut self) -> io::Result<()> {
                self.stream.finish().await.map_err(io::Error::other)
            }

            async fn abandoned(&mut self) {
                self.connection.closed().await;
            }
        }
    };
}
both_halves!(server);
both_halves!(client);

type BidiStream = h3_quinn::BidiStream<Bytes>;
type SendHalf = <BidiStream as h3::quic::BidiStream<Bytes>>::SendStream;
type RecvHalf = <BidiStream as h3::quic::BidiStream<Bytes>>::RecvStream;

/// HTTP/3 towards the service, which is what every HTTP/3 client edge used to get.
#[derive(Clone)]
struct H3Upstream {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    service: quinn::Connection,
}

impl Outbound for H3Upstream {
    type Body = Sending<h3::client::RequestStream<SendHalf, Bytes>>;
    type Answer = h3::client::RequestStream<RecvHalf, Bytes>;

    async fn open(
        &mut self,
        request: http::Request<()>,
        // HTTP/3 frames the end of a message on the stream, so nothing has to be said on
        // the head: the body half is finished by the caller when there is none, exactly
        // as it is when there is one. The flag is HTTP/2's problem.
        _ends_it: bool,
    ) -> io::Result<(Self::Body, Self::Answer)> {
        // The parts travel as they arrived; only the version is restated, because what
        // goes out is HTTP/3 again.
        let (mut parts, _) = request.into_parts();
        parts.version = http::Version::HTTP_3;
        let stream = self
            .sender
            .send_request(http::Request::from_parts(parts, ()))
            .await
            .map_err(io::Error::other)?;
        let (stream, answer) = stream.split();
        Ok((Sending { stream, connection: self.service.clone() }, answer))
    }
}

impl Answer for h3::client::RequestStream<RecvHalf, Bytes> {
    async fn response(&mut self) -> io::Result<http::Response<()>> {
        self.recv_response().await.map_err(io::Error::other)
    }
}

impl Reply for Sending<h3::server::RequestStream<SendHalf, Bytes>> {
    type Body = Self;

    async fn send(mut self, response: http::Response<()>, _ends_it: bool) -> io::Result<Self> {
        let (mut parts, _) = response.into_parts();
        parts.version = http::Version::HTTP_3;
        self.stream
            .send_response(http::Response::from_parts(parts, ()))
            .await
            .map_err(io::Error::other)?;
        Ok(self)
    }

    fn turn_away(&mut self, why: Unfit) {
        self.stream.stop_stream(match why {
            Unfit::Tunnel => Code::H3_REQUEST_REJECTED,
            Unfit::Malformed => Code::H3_MESSAGE_ERROR,
        });
    }

    async fn abandoned(&mut self) {
        self.connection.closed().await;
    }
}

/// The connection towards an HTTP/3 service, run for as long as this is held.
type Driver = tokio::task::JoinSet<String>;

/// Carry one HTTP/3 connection: accept requests, and forward each one.
///
/// Where they are forwarded *to* is the operator's choice, and the only thing that
/// changes with it is which sender the exchanges are handed. Everything the chain is
/// shown is built by [`crate::http1`] either way — which is the whole reason the choice
/// could be offered at all.
pub(crate) async fn carry(carrier: &Carrier) {
    // **No GREASE, in either direction.** The reserved frame and stream types exist so
    // that implementations keep their handling of unknown extensions honest, which is a
    // worthy thing for a browser to do and is not firegex's to do on somebody's service.
    // Sending them means putting a frame on the wire that the client never sent, and the
    // first real server this was pointed at — aioquic — stopped answering requests
    // entirely because of it: the trailing grease frame left its end-of-stream
    // unreported, so the request was received and never completed. A firewall that
    // breaks the service it is protecting in order to exercise that service's protocol
    // handling has its priorities backwards.
    let server = match h3::server::builder()
        .send_grease(false)
        .max_field_section_size(u64::from(crate::http1::MAX_HEAD_BYTES))
        .build(h3_quinn::Connection::new(carrier.peer.clone()))
        .await
    {
        Ok(connection) => connection,
        Err(e) => {
            crate::diag_throttled!("[info] [h3] HTTP/3 connections that did not start", 20, 10, "[info] [h3] the client's HTTP/3 connection did not start: {e}");
            return;
        }
    };

    match carrier.service.clone() {
        Behind::Quic(service) => {
            let (mut driver, sender) = match h3::client::builder()
                .send_grease(false)
                .build(h3_quinn::Connection::new(service.clone()))
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    crate::diag_throttled!("[warn] [h3] connections to a service that did not speak HTTP/3", 1, 30, "[warn] [h3] {} does not speak HTTP/3: {e}", carrier.on.upstream);
                    carrier.peer.close(0u32.into(), b"the service did not speak HTTP/3");
                    return;
                }
            };
            // The client half of h3 needs something to run its connection: control
            // streams, settings, and the QPACK streams underneath every header block.
            // Without this task nothing upstream ever completes.
            let mut driving = Driver::new();
            driving.spawn(async move { driver.wait_idle().await.to_string() });
            accept_loop(carrier, server, H3Upstream { sender, service }, driving).await;
        }
        // A service that speaks HTTP/1.1 has no connection to run and nothing to keep
        // alive between exchanges: each one dials its own.
        Behind::Http1(upstream) => accept_loop(carrier, server, upstream, Driver::new()).await,
    }
}

/// Take requests until either end is done, and let each one run on its own.
async fn accept_loop<O>(
    carrier: &Carrier,
    mut server: h3::server::Connection<h3_quinn::Connection, Bytes>,
    upstream: O,
    mut driving: Driver,
) where
    O: Outbound + Clone + 'static,
{
    let mut inflight = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = server.accept() => match accepted {
                Ok(Some(resolver)) => {
                    let carrier = carrier.clone();
                    let mut upstream = upstream.clone();
                    inflight.spawn(async move {
                        if let Err(e) = exchange(&carrier, resolver, &mut upstream).await {
                            crate::diag_throttled!("[info] [h3] requests that ended with an error", 20, 10, "[info] [h3] request ended: {e}");
                        }
                    });
                }
                // The client is done with the connection, which is the ordinary way out.
                Ok(None) => break,
                Err(e) => {
                    crate::diag_throttled!("[info] [h3] client connections that ended with an error", 20, 10, "[info] [h3] the client's connection ended: {e}");
                    break;
                }
            },
            // Taken out as they end: a finished task stays in the set until somebody asks
            // for it, and one connection may carry requests for days.
            Some(_) = inflight.join_next() => {}
            // The service ended its side, so nothing more can be asked of it. Waiting for
            // the client to notice would mean waiting out the idle timeout with a
            // connection that has nowhere to go, so it is told with a GOAWAY.
            Some(ended) = driving.join_next() => {
                if let Ok(reason) = ended {
                    crate::diag_throttled!("[info] [h3] connections the service ended", 20, 10, "[info] [h3] the service ended the connection: {reason}");
                }
                let _ = server.shutdown(0).await;
                break;
            }
        }
    }
    // Answers still owed are still delivered — a client that says it will ask for nothing
    // more is waiting for the ones it has asked for, and so is one whose service has just
    // answered and gone. An exchange nobody is waiting for any more ends by itself.
    while inflight.join_next().await.is_some() {}
    // And delivered means acknowledged: closing throws away whatever is not, which was the
    // last answer of every client that had it still on its way.
    let _ = tokio::time::timeout(CLOSE_GRACE, carrier.peer.closed()).await;
}

/// One request and its answer.
async fn exchange<O: Outbound>(
    carrier: &Carrier,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    upstream: &mut O,
) -> io::Result<()> {
    let (request, stream) = resolver.resolve_request().await.map_err(io::Error::other)?;
    carrier.spoken.store(true, Ordering::Relaxed);
    let (stream, from_client) = stream.split();
    let reply = Sending { stream, connection: carrier.peer.clone() };
    carrier
        .on
        .exchange(L4::Quic, "h3", &|| carrier.refuse(), request, from_client, reply, upstream)
        .await
}
