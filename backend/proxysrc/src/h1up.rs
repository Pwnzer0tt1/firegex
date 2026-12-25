//! Speaking HTTP/1.1 to the service, under an edge that is not HTTP/1.1.
//!
//! Everything else in this engine forwards to the service in the version the client
//! arrived in: the rendering is a view shown to the filters, never a translation the
//! service sees. This module is the one exception, and it is the operator's to ask for
//! (an address's `upstream`, [`crate::proxy::Onward`]): an ordinary web service that speaks
//! HTTP/1.1 and nothing else can be put behind an HTTP/2 or HTTP/3 edge, with firegex
//! terminating it in front.
//!
//! **Half of it is free and half of it needed a crate.** The request direction is already
//! done by the time it gets here — [`crate::http1`] renders every exchange as the HTTP/1.1
//! it would have been, because that is what the chain has to be shown, so putting those
//! same bytes on a socket invents nothing. The *answer* is what could not be done: HTTP/1.1
//! is the one version this engine has never parsed. An HTTP/1.1 connection elsewhere is a
//! byte pump — the filters look at bytes, and what parses them is the library on the Python
//! side — so there was no response parser to reach for, and writing one beside hyper's is
//! exactly what `AGENTS.md` forbids. So the answer comes back through hyper's client, and
//! this module is a binding: framing, chunked encoding and keep-alive are the crate's
//! problem.
//!
//! **One connection per exchange.** HTTP/1.1 has no multiplexing, and the edge above does:
//! a QUIC stream is one request, so it gets one upstream connection of its own, dialled
//! from the client's own address like every other dial this engine makes. Pooling would
//! put two clients' requests on one socket, and with it the thing `ChainSessions` exists
//! to prevent — one client's bytes deciding another's verdict — at a layer where nobody
//! would think to look for it.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::Body;
use http_body_util::BodyExt;

use crate::http1::{Answer, Incoming, Outbound, OutboundBody};

/// The body of a request being written piece by piece into hyper.
///
/// hyper takes a body as one value and pulls from it; the chain produces pieces as it
/// accepts them. A channel is the join between the two, and its bound is what keeps a
/// fast client from buying memory in this process while a slow service reads.
struct Streamed {
    /// `None` for a request that has no body, which hyper has to be told before it writes
    /// the head: a body it learns is empty only by reading it has already been announced.
    rx: Option<tokio::sync::mpsc::Receiver<http_body::Frame<Bytes>>>,
}

impl http_body::Body for Streamed {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        match &mut self.get_mut().rx {
            Some(rx) => rx.poll_recv(cx).map(|frame| frame.map(Ok)),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
}

/// How many pieces of one request may be waiting for the service at once.
const IN_FLIGHT: usize = 8;

/// How this engine reaches a service that speaks HTTP/1.1.
///
/// Dial parameters and nothing else: there is no connection here, because each exchange
/// opens its own. Cloned per exchange the way the HTTP/3 sender beside it is.
#[derive(Clone)]
pub(crate) struct H1Upstream {
    pub(crate) dial: crate::proxy::Dial,
    /// Present when the service speaks TLS: the client half of the handshake.
    pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
    /// The name the client asked for, presented to the service in turn.
    pub(crate) server_name: Option<String>,
}

impl Outbound for H1Upstream {
    type Body = H1Body;
    type Answer = H1Answer;

    async fn open(
        &mut self,
        request: http::Request<()>,
        ends_it: bool,
    ) -> io::Result<(Self::Body, Self::Answer)> {
        let socket = self.dial.tcp().await?;
        let _ = socket.set_nodelay(true);
        let (tx, rx) = tokio::sync::mpsc::channel(IN_FLIGHT);
        let body = Streamed { rx: (!ends_it).then_some(rx) };
        // The head goes out as HTTP/1.1 whatever it arrived as, and that is more than
        // restating the version. HTTP/2 and HTTP/3 carry the target split across
        // `:scheme`, `:authority` and `:path`, which `http::Uri` holds as one absolute
        // URI — and written to a socket unchanged that is the *proxy* form of a request
        // line, `GET https://host/path`, which an origin server is entitled to refuse and
        // which every service reading the path back gets wrong. So the target is reduced
        // to its origin form and the authority moves to `host`, which is exactly the
        // decision `http1::render_request` already makes for the chain: what the filters
        // were shown and what the service receives are the same message, and the two
        // deciding it differently is the drift this engine is arranged against.
        let (mut parts, _) = request.into_parts();
        parts.version = http::Version::HTTP_11;
        if let Some(authority) = parts.uri.authority().map(|a| a.to_string()) {
            if !parts.headers.contains_key(http::header::HOST) {
                if let Ok(value) = http::HeaderValue::from_str(&authority) {
                    parts.headers.insert(http::header::HOST, value);
                }
            }
        }
        parts.uri = parts
            .uri
            .path_and_query()
            .map(|target| target.as_str())
            .unwrap_or("/")
            .parse()
            .map_err(|e| io::Error::other(format!("cannot render the request target: {e}")))?;
        // A body of unknown length is chunked, and said to be: left to work it out, hyper
        // assumes a `GET` has none and drops it — after the chain was shown it.
        if !ends_it && !parts.headers.contains_key(http::header::CONTENT_LENGTH) {
            parts.headers.insert(
                http::header::TRANSFER_ENCODING,
                http::HeaderValue::from_static("chunked"),
            );
        }
        let request = http::Request::from_parts(parts, body);

        let answer = match &self.tls {
            Some(config) => {
                let stream = self
                    .dial
                    .tls(Arc::clone(config), self.server_name.as_deref(), socket)
                    .await?;
                Self::handshake(stream, request).await?
            }
            None => Self::handshake(socket, request).await?,
        };
        Ok((H1Body { tx: (!ends_it).then_some(tx) }, answer))
    }
}

impl H1Upstream {
    /// The hyper side of opening one exchange, shared by the two kinds of socket.
    async fn handshake<S>(io: S, request: http::Request<Streamed>) -> io::Result<H1Answer>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
        // hyper drives the socket from here; without this task nothing is ever written.
        let driving = tokio::spawn(async move {
            if let Err(e) = connection.await {
                crate::diag_throttled!("[info] [h1] connections to the service that ended with an error", 20, 10, "[info] [h1] the connection to the service ended: {e}");
            }
        });
        // Not awaited here: the service is allowed to answer before it has read the whole
        // request — a refusal, a redirect, a `413` — and the body is still being written
        // into the channel above by the other half of this exchange. Awaiting it now is a
        // deadlock with a name.
        let pending = Box::pin(sender.send_request(request));
        Ok(H1Answer {
            pending: Some(pending),
            body: None,
            trailers: None,
            over: false,
            driving,
        })
    }
}

/// The request body's writing half.
pub(crate) struct H1Body {
    /// Taken by `finish`, because dropping the sender is what ends the body: hyper reads
    /// the close as the last frame and writes the terminating chunk. Waiting on the
    /// channel instead — for the *receiver* to go — is waiting for the service to answer
    /// a request this end has not finished sending, which is a deadlock with a name.
    tx: Option<tokio::sync::mpsc::Sender<http_body::Frame<Bytes>>>,
}

impl H1Body {
    async fn send(&mut self, frame: http_body::Frame<Bytes>) -> io::Result<()> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(io::Error::other("this request body has already ended"));
        };
        tx.send(frame)
            .await
            .map_err(|_| io::Error::other("the service stopped reading the request"))
    }
}

impl OutboundBody for H1Body {
    async fn data(&mut self, chunk: Bytes) -> io::Result<()> {
        self.send(http_body::Frame::data(chunk)).await
    }

    async fn trailers(&mut self, trailers: http::HeaderMap) -> io::Result<()> {
        self.send(http_body::Frame::trailers(trailers)).await
    }

    async fn finish(&mut self) -> io::Result<()> {
        self.tx.take();
        Ok(())
    }

    async fn abandoned(&mut self) {
        // hyper lets go of the other end once it has no use for more: the service answered
        // and closed, or went away.
        match &self.tx {
            Some(tx) => tx.closed().await,
            None => std::future::pending().await,
        }
    }
}

type Pending = Pin<
    Box<dyn std::future::Future<Output = hyper::Result<http::Response<hyper::body::Incoming>>> + Send>,
>;

/// The service's answer, read the way every other answer in this engine is.
pub(crate) struct H1Answer {
    /// Taken by `response()`, which is the first thing the reading half does.
    pending: Option<Pending>,
    body: Option<hyper::body::Incoming>,
    /// A trailer section arrives as a frame among the body's, so it is kept here until
    /// the body is done and somebody asks for it — which is the order the rendering
    /// wants it in.
    trailers: Option<http::HeaderMap>,
    /// Whether the answer has been read to its end.
    over: bool,
    driving: tokio::task::JoinHandle<()>,
}

/// An answer given up on takes its connection with it — the client is gone, or a rule
/// refused it. One read to its end does not: the service may have answered before the
/// request was all sent, and what is left of it is still on its way.
impl Drop for H1Answer {
    fn drop(&mut self) {
        if !self.ended() {
            self.driving.abort();
        }
    }
}

impl Answer for H1Answer {
    async fn response(&mut self) -> io::Result<http::Response<()>> {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| io::Error::other("the answer was already taken"))?;
        let response = pending.await.map_err(io::Error::other)?;
        let (mut parts, body) = response.into_parts();
        // This answer goes on in HTTP/2 or HTTP/3, where what an HTTP/1.1 connection says
        // about itself has no place — and the rendering the chain is shown settles its own
        // framing from what is left.
        crate::http1::drop_connection_headers(&mut parts.headers);
        self.body = Some(body);
        Ok(http::Response::from_parts(parts, ()))
    }
}

impl Incoming for H1Answer {
    fn ended(&self) -> bool {
        // hyper knows: a response framed with no body at all — `204`, `304`, a declared
        // length of zero — is over before anybody reads it.
        self.over || self.body.as_ref().is_some_and(|body| body.is_end_stream())
    }

    async fn data(&mut self) -> io::Result<Option<Bytes>> {
        let Some(body) = self.body.as_mut() else {
            return Ok(None);
        };
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(io::Error::other)?;
            match frame.into_data() {
                Ok(data) => return Ok(Some(data)),
                // Not data, so it is the trailer section, and it is the last thing the
                // body will produce. Kept for whoever asks next rather than dropped.
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        self.trailers = Some(trailers);
                    }
                }
            }
        }
        self.over = true;
        Ok(None)
    }

    async fn trailers(&mut self) -> io::Result<Option<http::HeaderMap>> {
        Ok(self.trailers.take())
    }
}
