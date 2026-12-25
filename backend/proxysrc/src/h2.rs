//! HTTP/2, terminated by the engine — and shown to the filters as HTTP/1.1.
//!
//! The rendering lives in [`crate::http1`]; what is here is the adapter, and the reason it
//! exists is the same one that put [`crate::h3`] there. HTTP/2 puts the method, the path
//! and the headers in an **HPACK-compressed** HEADERS frame, so a connection that
//! negotiated `h2` and was only forwarded showed a filter a compression format: a pattern
//! written against a request line matched nothing, and a filter asking for an
//! `HttpRequest` was handed the `PRI * HTTP/2.0` preface — parsed as one fictitious
//! request — and then frames it could not read, so it was never called again. No block, no
//! log, no counter: the exact failure everything else in this engine is arranged against.
//! Only a body travelled in the clear. Since gRPC *is* HTTP/2, that also meant gRPC could
//! not be filtered at all.
//!
//! Unlike QUIC, terminating was never forced here — the bytes are framed by a transport
//! the kernel understands, and firegex could have gone on forwarding them. It is forced by
//! the promise instead: a filter written once has to work everywhere, and there is no way
//! to keep that promise over HPACK without decompressing it, which is what parsing HTTP/2
//! means.
//!
//! Three things differ from h3 and are worth stating, because each of them is a way to get
//! this wrong:
//!
//! * **Flow control is ours to run.** `h2` hands received bytes over and waits for them to
//!   be released; a proxy that releases on read has no backpressure and buffers whatever
//!   the faster side sends, and one that never releases stalls after the first window. So
//!   capacity is released **after the piece has been forwarded**, which is what makes the
//!   window follow the service rather than this process, and outbound writes reserve
//!   capacity first rather than queueing in memory.
//! * **The end of a message rides on its last frame**, not on a separate close. A response
//!   of head-and-nothing-else must be sent with `end_of_stream` **on the head**: send it
//!   open and then close it with an empty DATA frame and a *trailers-only* answer stops
//!   being one — which is precisely the shape of a gRPC status-only reply, and gRPC
//!   clients refuse it. [`crate::exchange`] decides it, once, for both directions.
//! * **A stream is a connection to the chain**, which on HTTP/1.1 it is not. There a
//!   keep-alive connection carries many requests through one set of filter state; here the
//!   streams are concurrent and interleaved, and sharing state between them is exactly
//!   "one client's bytes deciding another client's verdict" — the thing
//!   [`crate::filter::ChainSessions`] exists to prevent. So an h2 stream gets its own, as an h3 request stream does.
//!
//! **Server push is not carried, and the service is told so in the handshake**
//! (`enable_push(false)`) rather than having its pushes dropped — the same courtesy the
//! QUIC edge pays about datagrams. **Extended CONNECT is not advertised**, and a plain
//! `CONNECT` stream is refused rather than rendered: a tunnel is opaque bytes, and
//! inventing an HTTP/1.1 request for one would be the fabrication this module exists to
//! avoid.

use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::exchange::Carriage;
use crate::filter::L4;
use crate::http1::{Answer, Incoming, Outbound, OutboundBody, Reply, Unfit};

/// How many streams one client connection may have open at once.
///
/// The h2 crate's default is none at all, and on this edge every stream is an exchange of
/// its own — towards an HTTP/1.1 service, a connection of its own to the service. So one
/// client connection, which `max_connections` counts once, could open as many connections
/// to the protected service as it liked, and a Python filter's state with each. A hundred
/// is what the QUIC edge already allows (quinn's default), so the two versions of one
/// service answer the same, and it is what RFC 9113 recommends as a floor.
const MAX_CONCURRENT_STREAMS: u32 = 100;

/// How long a refused connection is given to put its GOAWAY on the wire.
///
/// A refusal that simply dropped the socket would reach the client as a truncated TLS
/// stream, which is the peer having to guess — the same reason the byte pumps shut down
/// rather than abort. Bounded, because a peer that has stopped reading must not be able to
/// hold the task open.
const GOAWAY_GRACE: Duration = Duration::from_secs(2);

impl Incoming for h2::RecvStream {
    async fn data(&mut self) -> io::Result<Option<Bytes>> {
        // Named through the type's own path rather than `self.data()`: the trait's method
        // has the same name, and which one a bare call resolves to is not something this
        // file should depend on.
        h2::RecvStream::data(self).await.transpose().map_err(io::Error::other)
    }

    async fn trailers(&mut self) -> io::Result<Option<http::HeaderMap>> {
        h2::RecvStream::trailers(self).await.map_err(io::Error::other)
    }

    fn release(&mut self, taken: usize) -> io::Result<()> {
        self.flow_control().release_capacity(taken).map_err(io::Error::other)
    }

    fn ended(&self) -> bool {
        self.is_end_stream()
    }
}

/// HTTP/2 towards the service, which is what an HTTP/2 client edge used to always get.
///
/// A handle to the connection `carry` opened, cloned per stream — which is what HTTP/2
/// multiplexing is, and why this is a clone rather than a dial.
#[derive(Clone)]
pub(crate) struct H2Upstream(h2::client::SendRequest<Bytes>);

impl Outbound for H2Upstream {
    type Body = H2Send;
    type Answer = H2Recv;

    async fn open(
        &mut self,
        request: http::Request<()>,
        ends_it: bool,
    ) -> io::Result<(Self::Body, Self::Answer)> {
        // The parts travel as they arrived; only the version is restated, because what
        // goes out is HTTP/2 again.
        let (mut parts, _) = request.into_parts();
        parts.version = http::Version::HTTP_2;
        let (response, to_service) = self
            .0
            .send_request(http::Request::from_parts(parts, ()), ends_it)
            .map_err(io::Error::other)?;
        Ok((
            H2Send { inner: to_service, done: ends_it },
            H2Recv { pending: Some(response), body: None },
        ))
    }
}

/// A body on its way out over HTTP/2, to either end.
pub(crate) struct H2Send {
    inner: h2::SendStream<Bytes>,
    /// Whether the end of the stream has already gone out. Writing past it is a user
    /// error `h2` reports rather than ignores, and the end can leave on the head, on a
    /// trailer section, or on an empty final frame — three ways to get here once.
    done: bool,
}

impl OutboundBody for H2Send {
    async fn data(&mut self, chunk: Bytes) -> io::Result<()> {
        send_body(&mut self.inner, chunk).await.map_err(io::Error::other)
    }

    async fn trailers(&mut self, trailers: http::HeaderMap) -> io::Result<()> {
        self.done = true;
        self.inner.send_trailers(trailers).map_err(io::Error::other)
    }

    async fn finish(&mut self) -> io::Result<()> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        self.inner.send_data(Bytes::new(), true).map_err(io::Error::other)
    }

    async fn abandoned(&mut self) {
        // An error is the connection under the stream having ended, which is the same news.
        let _ = std::future::poll_fn(|cx| self.inner.poll_reset(cx)).await;
    }
}

impl Reply for h2::server::SendResponse<Bytes> {
    type Body = H2Send;

    async fn send(mut self, response: http::Response<()>, ends_it: bool) -> io::Result<H2Send> {
        let (mut parts, _) = response.into_parts();
        parts.version = http::Version::HTTP_2;
        let inner = self
            .send_response(http::Response::from_parts(parts, ()), ends_it)
            .map_err(io::Error::other)?;
        Ok(H2Send { inner, done: ends_it })
    }

    fn turn_away(&mut self, why: Unfit) {
        self.send_reset(match why {
            Unfit::Tunnel => h2::Reason::REFUSED_STREAM,
            Unfit::Malformed => h2::Reason::PROTOCOL_ERROR,
        });
    }

    async fn abandoned(&mut self) {
        let _ = std::future::poll_fn(|cx| self.poll_reset(cx)).await;
    }
}

/// The service's answer over HTTP/2, read the way every other answer in this engine is.
pub(crate) struct H2Recv {
    pending: Option<h2::client::ResponseFuture>,
    body: Option<h2::RecvStream>,
}

impl Answer for H2Recv {
    async fn response(&mut self) -> io::Result<http::Response<()>> {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| io::Error::other("the answer was already taken"))?;
        let response = pending.await.map_err(io::Error::other)?;
        let (parts, body) = response.into_parts();
        self.body = Some(body);
        Ok(http::Response::from_parts(parts, ()))
    }
}

impl Incoming for H2Recv {
    async fn data(&mut self) -> io::Result<Option<Bytes>> {
        match self.body.as_mut() {
            Some(body) => Incoming::data(body).await,
            None => Ok(None),
        }
    }

    async fn trailers(&mut self) -> io::Result<Option<http::HeaderMap>> {
        match self.body.as_mut() {
            Some(body) => Incoming::trailers(body).await,
            None => Ok(None),
        }
    }

    fn release(&mut self, taken: usize) -> io::Result<()> {
        match self.body.as_mut() {
            Some(body) => body.release(taken),
            None => Ok(()),
        }
    }

    fn ended(&self) -> bool {
        self.body.as_ref().is_some_and(|body| body.is_end_stream())
    }
}

/// The connection towards an HTTP/2 service, run for as long as this is held.
type Driver = tokio::task::JoinSet<Result<(), h2::Error>>;

/// Carry one connection that both ends agreed to speak HTTP/2 on.
pub(crate) async fn carry<C, S>(
    client_io: C,
    service_io: S,
    on: Carriage,
    first_byte_timeout: Option<Duration>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, driver) = h2::client::Builder::new()
        // Said in the handshake rather than by dropping what arrives: a pushed response
        // this proxy cannot render is one the service should not spend a stream on, and a
        // peer that learns from SETTINGS is better off than one that watches pushes
        // vanish. The same answer the QUIC edge gives about datagrams on h3.
        .enable_push(false)
        .handshake::<_, Bytes>(service_io)
        .await
        .map_err(io::Error::other)?;
    let mut driving = Driver::new();
    driving.spawn(driver);
    carry_with(client_io, H2Upstream(sender), driving, on, first_byte_timeout).await
}

/// Carry an HTTP/2 client in front of a service that speaks **HTTP/1.1**.
///
/// The edge the QUIC side has had all along, arriving here: what the filters are shown is
/// the same HTTP/1.1 rendering either way, so sending that rendering on to the service
/// invents nothing. It is what lets an ordinary cleartext web service be reached over
/// HTTP/2 with only firegex holding a certificate — the deployment that could already be
/// reached over HTTP/3 and, until this existed, not over HTTP/2, for no reason an operator
/// could see.
///
/// No connection to drive: `H1Upstream` dials once per exchange, which is also what keeps
/// two clients' requests off one socket.
pub(crate) async fn carry_to_h1<C>(
    client_io: C,
    upstream: crate::h1up::H1Upstream,
    on: Carriage,
    first_byte_timeout: Option<Duration>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    carry_with(client_io, upstream, Driver::new(), on, first_byte_timeout).await
}

async fn carry_with<C, U>(
    client_io: C,
    upstream: U,
    mut driving: Driver,
    on: Carriage,
    first_byte_timeout: Option<Duration>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: Outbound + Clone + 'static,
{
    // Extended CONNECT is left unadvertised, which is the default: a service that wants
    // WebTransport over HTTP/2 needs a session model this proxy has not got, and
    // advertising it would invite streams whose rendering would be a fabrication. Push is
    // turned off towards the service above, in the same spirit.
    let mut server = h2::server::Builder::new()
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .max_header_list_size(crate::http1::MAX_HEAD_BYTES)
        .handshake::<_, Bytes>(client_io)
        .await
        .map_err(io::Error::other)?;

    // A refusal ends the connection, not the stream: resetting one stream of many would
    // leave the client free to ask again on the next, which is not what a block means
    // anywhere else in firegex.
    let refused = Arc::new(tokio::sync::Notify::new());
    // The question is the *connection's*, exactly as it is on QUIC: a peer that opens a
    // connection and asks for nothing on it is the shape the deadline is there to catch.
    let silence = crate::proxy::silence(first_byte_timeout);
    tokio::pin!(silence);
    let mut spoken = false;

    let mut inflight = tokio::task::JoinSet::new();
    // Set once the service has ended its side: nothing new is taken, and what it had
    // already answered is still delivered.
    let mut leaving = false;

    while !(leaving && inflight.is_empty()) {
        tokio::select! {
            accepted = server.accept() => match accepted {
                Some(Ok((_, mut reply))) if leaving => {
                    // Never acted on, so the client may ask again on another connection —
                    // the one case where that is the truth.
                    reply.send_reset(h2::Reason::REFUSED_STREAM);
                }
                Some(Ok((request, reply))) => {
                    spoken = true;
                    let on = on.clone();
                    let refused = Arc::clone(&refused);
                    let mut upstream = upstream.clone();
                    inflight.spawn(async move {
                        let (parts, from_client) = request.into_parts();
                        let outcome = on
                            .exchange(
                                L4::Tcp,
                                "h2",
                                &|| refused.notify_one(),
                                http::Request::from_parts(parts, ()),
                                from_client,
                                reply,
                                &mut upstream,
                            )
                            .await;
                        if let Err(e) = outcome {
                            crate::diag_throttled!("[info] [h2] streams that ended with an error", 20, 10, "[info] [h2] stream ended: {e}");
                        }
                    });
                }
                Some(Err(e)) => {
                    crate::diag_throttled!("[info] [h2] client connections that ended with an error", 20, 10, "[info] [h2] the client's connection ended: {e}");
                    break;
                }
                // The connection is over, every answer on it delivered or given up on.
                None => break,
            },
            // Taken out as they end: a finished task stays in the set until somebody asks
            // for it, and one connection may carry streams for days.
            Some(_) = inflight.join_next() => {}
            // The service ended its side, so nothing more can be asked of it. The client is
            // told so with a GOAWAY and the connection is kept until what the service had
            // already said has been delivered: a service that answers and closes — nginx
            // after its last keep-alive request, any service being restarted — used to take
            // its last answers down with it, because nothing wrote them out any more.
            Some(ended) = driving.join_next() => {
                if let Ok(Err(e)) = ended {
                    crate::diag_throttled!("[info] [h2] connections the service ended", 20, 10, "[info] [h2] the service ended the connection: {e}");
                }
                leaving = true;
                server.graceful_shutdown();
            }
            // CANCEL rather than REFUSED_STREAM: the latter tells a client the request was
            // never acted on and may be retried, and a block a client retries past is not a
            // block. The reason reaches the operator through the service log, which is where
            // the filter that refused it is already named.
            _ = refused.notified() => {
                server.abrupt_shutdown(h2::Reason::CANCEL);
                break;
            }
            // The same way out, so a silent peer is told rather than dropped: one dropped
            // reads a truncation, and it has done nothing to deserve that.
            _ = &mut silence, if !spoken => {
                on.stats.no_first_byte.fetch_add(1, Ordering::Relaxed);
                server.abrupt_shutdown(h2::Reason::CANCEL);
                break;
            }
        }
    }

    // Polled rather than dropped, so the last frames are actually written before the socket
    // goes. Bounded: a peer that has stopped reading must not hold this open.
    let _ = tokio::time::timeout(
        GOAWAY_GRACE,
        std::future::poll_fn(|cx| server.poll_closed(cx)),
    )
    .await;
    // With the connection gone every exchange still running has nobody to answer, and ends
    // by itself once the verdict it is waiting for is in. What is stuck past the grace is
    // cancelled with the set.
    drop(server);
    drop(driving);
    let _ = tokio::time::timeout(GOAWAY_GRACE, async { while inflight.join_next().await.is_some() {} }).await;
    Ok(())
}

/// Write one piece of a body, taking the window as it opens.
///
/// `send_data` on its own queues whatever it is given inside the connection, so a client
/// that uploads faster than the service reads would be buying memory in this process —
/// which is the resource the connection limit exists to defend. Reserving first and
/// writing what is granted is what turns the far end's window into backpressure on the
/// near one, and it is the other half of releasing capacity only after a forward.
async fn send_body(to: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        to.reserve_capacity(data.len());
        match std::future::poll_fn(|cx| to.poll_capacity(cx)).await {
            Some(granted) => {
                let piece = data.split_to(granted?.min(data.len()));
                if !piece.is_empty() {
                    to.send_data(piece, false)?;
                }
            }
            // The far end is gone, and writing to it is how `h2` says what happened.
            None => return to.send_data(data, false),
        }
    }
    Ok(())
}
