//! One request and its answer, carried past the filters — whichever version of HTTP either
//! end speaks.
//!
//! [`crate::http1`] says what the chain is shown; this decides *when* it is asked and what
//! happens to the message then. HTTP/2 and HTTP/3 each had a copy of it, line for line, and
//! what one of them learnt the other did not: a tunnel refused over HTTP/2 was carried over
//! HTTP/3. So it is written once, over the traits [`crate::http1`] defines, and
//! [`crate::h2`] and [`crate::h3`] are left with their connections and their crates' types.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;

use crate::capture::{Capture, Tap};
use crate::filter::{ChainHandle, ChainSessions, ConnectionMeta, Direction, OpenConnection, L4};
use crate::http1::{
    carried, close_body, conflicting_authority, connection_specific, head_framing, join_cookies,
    judge, push_body, render_request, render_response, Answer, Framing, Incoming, Outbound,
    OutboundBody, Rendered, Reply, Unfit,
};
use crate::proxy::ProxyStats;

/// Who is being carried, and what every stream of theirs is carried with.
///
/// Cloned per stream: every field is a handle already, so a clone is a few reference
/// counts and the streams need nothing from each other.
#[derive(Clone)]
pub struct Carriage {
    pub client: SocketAddr,
    pub upstream: SocketAddr,
    pub chain: ChainHandle,
    pub stats: Arc<ProxyStats>,
    /// Where a reconstruction of each stream is written, when anything is listening.
    pub capture: Option<Arc<Capture>>,
}

impl Carriage {
    /// Tell the chain about a stream, in the words the rest of the engine uses.
    ///
    /// **One stream is one connection to a filter.** A filter's state — for Python, a whole
    /// set of module globals — follows a stream of bytes from its start to its end, and the
    /// streams of one connection are concurrent and interleaved: sharing state between them
    /// would be one client's bytes deciding another's verdict, which is what
    /// [`ChainSessions`] exists to prevent. The addresses are the connection's, because
    /// they are the same for every stream on it.
    pub(crate) fn open(&self, l4: L4) -> OpenConnection {
        self.chain.open(&ConnectionMeta { client: self.client, server: self.upstream, l4 })
    }

    /// A reconstruction of one stream, for whoever is watching the capture interface.
    ///
    /// Per stream and not per connection, because a stream is the thing that has a
    /// beginning, an order and an end. What it does not have is a port of its own, so
    /// [`Tap::open_stream`] invents one; the documentation says so wherever this interface
    /// is offered.
    pub(crate) fn tap(&self) -> Option<Arc<Tap>> {
        Tap::open_stream(self.capture.clone(), self.client, self.upstream)
    }

    /// Carry one request and its answer, on a stream of their own.
    ///
    /// `refuse` ends the whole connection, and is called the moment a rule refuses either
    /// half: a refusal ends the connection rather than the stream, because resetting one
    /// stream of many would leave the client free to ask again on the next.
    pub(crate) async fn exchange<I, R, O>(
        &self,
        l4: L4,
        layer: &'static str,
        refuse: &(dyn Fn() + Send + Sync),
        request: http::Request<()>,
        from_client: I,
        reply: R,
        upstream: &mut O,
    ) -> io::Result<()>
    where
        I: Incoming,
        R: Reply,
        O: Outbound,
    {
        let exchange = Exchange {
            rendered: Rendered {
                chain: &self.chain,
                stats: &self.stats,
                client: self.client,
                layer,
            },
            connection: self.open(l4),
            // One reconstruction for the exchange, not one per direction: a request and its
            // response are one conversation, which is what they would have been on HTTP/1.1.
            tap: self.tap(),
            refuse,
        };
        exchange.carry(request, from_client, reply, upstream).await
    }
}

/// One exchange being carried.
struct Exchange<'a> {
    rendered: Rendered<'a>,
    /// Released with the exchange, whichever way it ends.
    connection: OpenConnection,
    tap: Option<Arc<Tap>>,
    refuse: &'a (dyn Fn() + Send + Sync),
}

/// One half of an exchange whose head the chain has agreed to, and what is left of it.
struct Half {
    direction: Direction,
    /// This half's own position in the filters. The two halves share a connection id and
    /// not a session, so each keeps its own place in a pattern.
    sessions: ChainSessions,
    framing: Framing,
    /// The piece of body that settled the framing, already judged and not yet forwarded.
    first: Option<Bytes>,
    /// `Some` when the body was over before the head was rendered: its trailer section has
    /// been taken, and judged with the head. Neither may be read again.
    early: Option<Option<http::HeaderMap>>,
    /// Whether the head **is** the message, which HTTP/2 has to say on the head itself: a
    /// status-only gRPC answer closed with an empty DATA frame instead is a message with a
    /// body, and gRPC clients refuse it. It is also what keeps a `content-length: 0`
    /// request headers-only on its way through.
    head_only: bool,
}

impl Exchange<'_> {
    /// Ask the chain about one piece, and end the connection if it says no.
    async fn passes(&self, direction: Direction, view: &[u8], sessions: &mut ChainSessions) -> bool {
        let agreed = judge(&self.rendered, direction, view, sessions, self.tap.as_ref()).await;
        if !agreed {
            (self.refuse)();
        }
        agreed
    }

    /// The request, then both directions **at the same time**, for the reason the byte
    /// pumps run together: a service may answer before it has read the whole request — a
    /// refusal, a redirect, a `413` — and a proxy that insists on finishing the upload
    /// first turns that into a stall neither end can explain.
    async fn carry<I, R, O>(
        &self,
        mut request: http::Request<()>,
        mut from_client: I,
        mut reply: R,
        upstream: &mut O,
    ) -> io::Result<()>
    where
        I: Incoming,
        R: Reply,
        O: Outbound,
    {
        if let Some(why) = self.unfit(&request) {
            reply.turn_away(why);
            return Ok(());
        }
        join_cookies(request.headers_mut());

        let head = |framing: &Framing| render_request(&request, framing);
        let Some(asked) = self
            .begin(Direction::ClientToServer, &mut from_client, request.headers(), head)
            .await?
        else {
            return Ok(());
        };

        // Only now does the service hear about it, in whatever version it speaks.
        let (to_service, from_service) = upstream.open(request, asked.head_only).await?;
        let (asked, answered) = tokio::join!(
            self.finish(asked, from_client, to_service),
            self.answer(from_service, reply),
        );
        asked?;
        answered
    }

    /// Why a request cannot be shown to the chain as what it is, if it cannot. Said in the
    /// log here, because nothing else will: the client is told only that it was refused.
    fn unfit(&self, request: &http::Request<()>) -> Option<Unfit> {
        let (layer, client) = (self.rendered.layer, self.rendered.client);
        // A tunnel is opaque bytes with no HTTP/1.1 message to render, so it is refused
        // rather than shown to the chain as something it is not.
        if request.method() == http::Method::CONNECT {
            crate::diag_throttled!("[warn] [http] CONNECT streams refused", 5, 30,
                "[warn] [{layer}] {client}: a CONNECT stream arrived. The filters are shown \
                 each exchange as HTTP/1.1, and a tunnel has no such exchange in it, so the \
                 stream is refused rather than carried unread."
            );
            return Some(Unfit::Tunnel);
        }
        let why = conflicting_authority(request).or_else(|| connection_specific(request.headers()))?;
        crate::diag_throttled!("[warn] [http] malformed requests", 5, 30,
            "[warn] [{layer}] {client}: {why}. The stream is refused as malformed."
        );
        Some(Unfit::Malformed)
    }

    /// Settle how a message is framed, and show the chain its head. `None` if it was
    /// refused.
    ///
    /// The framing comes first because a message that carries no body must not be shown a
    /// `transfer-encoding: chunked` it never had — a filter looking for that header is
    /// usually looking for smuggling, and one invented by the proxy in front of it is the
    /// worst possible answer.
    async fn begin<I: Incoming>(
        &self,
        direction: Direction,
        from: &mut I,
        headers: &http::HeaderMap,
        head: impl FnOnce(&Framing) -> Vec<u8>,
    ) -> io::Result<Option<Half>> {
        let (framing, first, early) = head_framing(from, headers).await?;
        let mut view = head(&framing);
        if let Some(chunk) = &first {
            push_body(&mut view, chunk, &framing);
        }
        // A message that ended with a trailer section and no body is rendered whole here,
        // terminator and trailers included: there is no later chunk to hang them off, and a
        // trailer section shown to nobody is a piece of the message that travelled unread.
        if let Some(trailers) = &early {
            close_body(&mut view, &framing, trailers.as_ref());
        }
        let mut sessions = ChainSessions::new(self.connection.id());
        if !self.passes(direction, &view, &mut sessions).await {
            return Ok(None);
        }
        let head_only = first.is_none()
            && match &early {
                Some(trailers) => trailers.is_none(),
                None => from.ended(),
            };
        Ok(Some(Half { direction, sessions, framing, first, early, head_only }))
    }

    /// The rest of a message, judged piece by piece and forwarded.
    async fn finish<I, B>(&self, half: Half, mut from: I, mut to: B) -> io::Result<()>
    where
        I: Incoming,
        B: OutboundBody,
    {
        let Half { direction, mut sessions, framing, first, early, head_only } = half;
        if head_only {
            return to.finish().await;
        }
        if let Some(chunk) = first {
            forward(chunk, &mut from, &mut to).await?;
        }
        let trailers = match early {
            Some(trailers) => trailers,
            None => {
                loop {
                    let chunk = tokio::select! {
                        chunk = from.data() => chunk?,
                        // Whoever this was for has stopped wanting it. Without this the
                        // half waited on a sender that may never speak again — a service
                        // thinking about an answer nobody is there for, holding its
                        // connection and the filters' state for the stream.
                        _ = to.abandoned() => return Ok(()),
                    };
                    let Some(chunk) = chunk else { break };
                    // An empty frame carries nothing to judge, but its window is still owed.
                    if !chunk.is_empty() {
                        let mut view = Vec::new();
                        push_body(&mut view, &chunk, &framing);
                        // A pattern split across two frames is still a pattern, so the
                        // session carries on from the head.
                        if !self.passes(direction, &view, &mut sessions).await {
                            return Ok(());
                        }
                    }
                    forward(chunk, &mut from, &mut to).await?;
                }
                let trailers = from.trailers().await?;
                let mut tail = Vec::new();
                close_body(&mut tail, &framing, trailers.as_ref());
                if !tail.is_empty() && !self.passes(direction, &tail, &mut sessions).await {
                    return Ok(());
                }
                carried(&self.rendered, framing, trailers)
            }
        };
        if let Some(trailers) = trailers {
            to.trailers(trailers).await?;
        }
        to.finish().await
    }

    /// The answer, rendered and judged the same way.
    async fn answer<A: Answer, R: Reply>(&self, mut from_service: A, mut reply: R) -> io::Result<()> {
        let response = tokio::select! {
            response = from_service.response() => response?,
            _ = reply.abandoned() => return Ok(()),
        };
        // Settled the way the request's framing was, and for a second reason: a service
        // that sends its head and then waits — a streaming RPC, a long poll — must not have
        // that head held here for good, or the client is waiting for something that is
        // waiting for the client.
        let head = |framing: &Framing| render_response(&response, framing);
        let Some(half) = self
            .begin(Direction::ServerToClient, &mut from_service, response.headers(), head)
            .await?
        else {
            return Ok(());
        };
        let to_client = reply.send(response, half.head_only).await?;
        self.finish(half, from_service, to_client).await
    }
}

/// Send one piece on, and only then give back the window it took: what reopens is the room
/// the far end has made, which is what backpressure means here.
async fn forward<I: Incoming, B: OutboundBody>(chunk: Bytes, from: &mut I, to: &mut B) -> io::Result<()> {
    let taken = chunk.len();
    if taken > 0 {
        to.data(chunk).await?;
    }
    from.release(taken)
}
