from collections import deque
from dataclasses import dataclass, field
import zlib

import brotli
from websockets.exceptions import PayloadTooBig
from websockets.extensions.permessage_deflate import PerMessageDeflate
from websockets.frames import Frame

from firegex import _llhttp
from firegex._llhttp import PAUSED_H2_UPGRADE, PAUSED_UPGRADE
from firegex.pyfilters.internals import zstd_compat
from firegex.pyfilters.internals.data import DEFAULT_STREAM_MAX_SIZE, DataStreamCtx
from firegex.pyfilters.internals.exceptions import (
    DropPacket,
    NotReadyToRun,
    RejectConnection,
)
from firegex.pyfilters.internals.models import ExceptionAction


#: Whether this process has said that it met connections in the middle of a message.
#: Once per process rather than per connection: a filter taking over from another meets
#: every connection that was open at that moment, and a line each would bury the log.
_told_met_mid_message = False


def _met_mid_message() -> None:
    global _told_met_mid_message
    if _told_met_mid_message:
        return
    _told_met_mid_message = True
    print(
        "[info] [http] connections already open when this filter took over were met in "
        "the middle of a message; whatever could not be read from where it came in is "
        "carried without its HTTP filters until that connection closes. Connections "
        "opened from now on are filtered from their first byte.",
        flush=True,
    )


@dataclass
class InternalHTTPMessage:
    """Internal class to handle HTTP messages"""

    url: str | None = field(default=None)
    headers: dict[str, str] = field(default_factory=dict)
    lheaders: dict[str, str] = field(
        default_factory=dict
    )  # lowercase copy of the headers
    body: bytes | None = field(default=None)
    body_decoded: bool = field(default=False)
    headers_complete: bool = field(default=False)
    message_complete: bool = field(default=False)
    #: The reason phrase, as the server wrote it. Free text.
    status: str | None = field(default=None)
    #: The numeric status. Separate from the phrase because they are different things,
    #: and because for a long time only the phrase was reachable at all: the binding
    #: never exposed `llhttp`'s status code, so `status_code` on the public model handed
    #: back the phrase while the documentation promised an int.
    status_code: int | None = field(default=None)
    total_size: int = field(default=0)
    user_agent: str = field(default_factory=str)
    content_encoding: str = field(default="")
    content_type: str = field(default="")
    keep_alive: bool = field(default=False)
    should_upgrade: bool = field(default=False)
    http_version: str = field(default="")
    method: str = field(default="")
    content_length: int = field(default=0)
    stream: bytes = field(default_factory=bytes)
    ws_stream: list[Frame] = field(default_factory=list)  # Decoded websocket stream
    upgrading_to_h2: bool = field(default=False)
    upgrading_to_ws: bool = field(default=False)
    added_to_history: bool = field(default=False)
    headers_emitted: bool = field(default=False)
    #: How much of `body` has already been handed to a model that consumes it.
    #:
    #: On the message rather than beside it because that is what it belongs to: a
    #: keep-alive connection carries many messages through one parser, and a cursor kept
    #: per connection would start the second message part-way in.
    grpc_consumed: int = field(default=0)
    #: How much of a gRPC frame that was flushed for being larger than the cap is still
    #: to arrive. Passed over when it does, so the frame after it is found where it
    #: starts rather than read out of the middle of the one before.
    grpc_skip: int = field(default=0)


@dataclass
class InternalHttpBuffer:
    """Internal class to handle HTTP messages"""

    _url_buffer: bytes = field(default_factory=bytes)
    _raw_header_fields: dict[str, str | list[str]] = field(default_factory=dict)
    _header_fields: dict[str, str] = field(default_factory=dict)
    _body_buffer: bytes = field(default_factory=bytes)
    _status_buffer: bytes = field(default_factory=bytes)
    _current_header_field: bytes = field(default_factory=bytes)
    _current_header_value: bytes = field(default_factory=bytes)


class _TooLarge(Exception):
    """A body that would decode to more than the limit it was decoded under."""


def _inflate(data: bytes, wbits: int, limit: int) -> bytes:
    decoder = zlib.decompressobj(wbits)
    out = decoder.decompress(data, limit + 1)
    if len(out) > limit or decoder.unconsumed_tail:
        raise _TooLarge()
    out += decoder.flush(limit + 1 - len(out))
    if len(out) > limit:
        raise _TooLarge()
    return out


def _undeflate(data: bytes, limit: int) -> bytes:
    # Both spellings, because both are on the wire. RFC 7230 defines `deflate` as the zlib
    # format of RFC 1950, and plenty of servers send the raw stream instead — browsers accept
    # either, and a decoder that takes only one lets half the compressed traffic reach a
    # filter still compressed, where a pattern finds nothing.
    for wbits in (-zlib.MAX_WBITS, zlib.MAX_WBITS):
        try:
            return _inflate(data, wbits, limit)
        except zlib.error:
            continue
    raise zlib.error("neither raw nor zlib-wrapped")


def _gunzip(data: bytes, limit: int) -> bytes:
    """Every member of a gzip body, one after the other.

    Whatever follows the last one is ignored, as `gzip` and most clients do: refusing the
    whole body for it handed a filter the compressed bytes of something the other end reads.
    """
    out = b""
    while True:
        decoder = zlib.decompressobj(zlib.MAX_WBITS | 16)
        out += decoder.decompress(data, limit + 1 - len(out))
        if len(out) > limit:
            raise _TooLarge()
        if not decoder.eof:
            raise EOFError("the gzip stream ends before it is finished")
        data = decoder.unused_data.lstrip(b"\0")
        if not data.startswith(b"\x1f\x8b"):
            return out


def _unbrotli(data: bytes, limit: int) -> bytes:
    decoder = brotli.Decompressor()
    out = decoder.process(data, output_buffer_limit=limit + 1)
    if len(out) > limit:
        raise _TooLarge()
    if not decoder.is_finished():
        # What `brotli.decompress` says about a truncated stream, said here too: the
        # incremental decoder just stops, and half a body is not the body.
        raise brotli.error("the brotli stream ends before it is finished")
    return out


def _unzstd(data: bytes, limit: int) -> bytes:
    out = zstd_compat.decompress(data, max_length=limit + 1)
    if len(out) > limit:
        raise _TooLarge()
    return out


_DECODERS = {
    "gzip": _gunzip,
    "x-gzip": _gunzip,
    "deflate": _undeflate,
    "br": _unbrotli,
    "zstd": _unzstd,
    "identity": lambda data, _limit: data,
}


def _decode_body(body: bytes, content_encoding: str, limit: int) -> bytes | None:
    """`body` with every encoding undone, or `None` for one that cannot be.

    Every step is held to `limit`, so a stack of encodings cannot multiply past it.
    """
    for encoding in reversed(content_encoding.lower().split(",")):
        encoding = encoding.strip()
        if not encoding or not body:
            continue
        decode = _DECODERS.get(encoding)
        if decode is None:
            return None
        try:
            body = decode(body, limit)
        except _TooLarge:
            raise
        except Exception as e:
            print(f"Error decompressing {encoding}: {e}: skipping", flush=True)
            return None
    return body


def _ws_frame_size(data: bytes) -> int | None:
    """How long the WebSocket frame at the start of `data` is, header included, or `None`
    until enough of the header is there to say."""
    if len(data) < 2:
        return None
    length = data[1] & 0x7F
    header = 2 + {126: 2, 127: 8}.get(length, 0)
    if len(data) < header:
        return None
    if header > 2:
        length = int.from_bytes(data[2:header], "big")
    return header + (4 if data[1] & 0x80 else 0) + length


def _read_ws_frame(data: bytes, deflate: PerMessageDeflate, limit: int) -> Frame:
    """The one WebSocket frame `data` is, unmasked and decompressed.

    Masked or not is read off the frame, and compression is undone whether or not it was
    negotiated: a service lenient about either would be reading what a filter was not shown.
    """
    at = 0

    def read_exact(n: int):
        nonlocal at
        at += n
        return data[at - n : at]
        yield  # what makes this the generator `Frame.parse` drives

    parsing = Frame.parse(
        read_exact, mask=bool(data[1] & 0x80), max_size=limit, extensions=[deflate]
    )
    try:
        next(parsing)
    except StopIteration as done:
        return done.value
    raise RuntimeError("a whole frame was not enough to read one")


def _may_be_a_request(data: bytes) -> bool:
    """Whether `data`, at the start of a message, could still be an HTTP one.

    A letter, or the blank line some clients leave between requests, and then more text. A
    WebSocket frame can begin with a letter too, but a client masks what it sends and the
    bit that says so makes the second byte something no HTTP method contains.
    """
    return (data[:1].isalpha() or data[0] in b"\r\n") and data[1:2] < b"\x80"


class _Exchange:
    """What the two directions of one connection have to tell each other.

    Each direction has a parser of its own, and two things only the other one knows. How a
    response is framed depends on the request: an answer to `HEAD` states the length of a
    body it does not carry, and reading that as a body swallowed the next response on the
    connection whole. And whether a connection leaves HTTP depends on the answer: `Upgrade`
    is a question any client can ask and most services ignore, and taking the question for
    the answer put every later request on that connection past the filters.
    """

    def __init__(self):
        #: The method of every request whose answer has not begun, oldest first.
        self.unanswered: deque[str] = deque()
        #: The last request that asked to leave HTTP, until its answer has been acted on.
        self.asked: InternalHTTPMessage | None = None
        #: What the service said to the last request to leave HTTP: `None` until it does.
        self.switched: bool | None = None
        #: The `Upgrade` header of the answer that switched, which names the protocol.
        self.protocol = ""


def _flush_body(parser: "InternalCallbackHandler") -> None:
    """Throw away the body in hand: the buffer it grows in, and not only the view of it.

    Only the view used to be cleared, and the size it counted taken off the total — so on
    a gRPC stream, whose body is handed over as it grows, the buffer went on growing past
    every flush while the count went negative and stopped triggering one at all.
    """
    msg = parser.msg
    buffered = parser.buffers._body_buffer
    if parser.release_body_chunks:
        # What has been framed is gone already. Of the rest, a header that has fully
        # arrived says how long its frame is, and what is still to come of that frame is
        # skipped; a partial header is a few bytes, and kept.
        tail = buffered[msg.grpc_consumed:]
        keep = tail
        if len(tail) >= GRPC_HEADER_SIZE:
            length = int.from_bytes(tail[1:GRPC_HEADER_SIZE], "big")
            msg.grpc_skip = max(0, GRPC_HEADER_SIZE + length - len(tail))
            keep = b""
        msg.total_size -= len(buffered) - len(keep)
        parser.buffers._body_buffer = keep
        msg.body = keep
        msg.grpc_consumed = 0
        return
    msg.total_size -= len(buffered) + len(msg.body or b"")
    parser.buffers._body_buffer = b""
    if msg.body is not None:
        msg.body = b""


class InternalCallbackHandler:
    save_body = True
    raised_error = False
    release_message_headers = True
    #: Hand the message over as its body arrives, not only when it is finished.
    #:
    #: Off everywhere but the gRPC models, and each model gets a parser of its own
    #: (`_parser_class`), so `HttpRequest` keeps its contract exactly: called twice, once
    #: with the headers and once with the whole message. It exists because a gRPC stream
    #: that is answered message by message — a server-streaming or bidirectional RPC —
    #: has a body that does not finish until the stream does, so a filter shown only
    #: finished bodies would be called once, at the end, which is too late to be a
    #: firewall.
    release_body_chunks = False
    #: The most a body may decode to, and a WebSocket message decompress to. Set from
    #: `stream_max_size` before every parse, because what a filter may hold is the
    #: operator's number: a body arrives under that cap compressed, and a megabyte of
    #: gzip is a gigabyte of zeroes — or of anything else that compresses as well.
    max_decoded_size = DEFAULT_STREAM_MAX_SIZE

    def __init__(self, exchange: _Exchange):
        super().__init__()
        self.exchange = exchange
        self.buffers = InternalHttpBuffer()
        self.msg = InternalHTTPMessage()
        #: Finished messages nobody has taken yet.
        self.messages: deque[InternalHTTPMessage] = deque()
        #: Whether a message has begun and not finished.
        self.has_begun = False
        #: Whether the headers of `msg` were already in when the packet at hand arrived.
        self.headers_were_set = False
        #: Whether a body chunk has arrived that has not been handed over yet.
        self._body_chunk_pending = False
        #: Whether this packet carried something larger than a filter may hold once decoded.
        #: It is left as it arrived, and the full-stream action decides what happens.
        self.too_large = False
        #: Whether what travels in this direction has stopped being HTTP/1.
        self.left_http = False
        self._ws_deflate: PerMessageDeflate | None = None
        self._ws_unreadable = False
        #: The start of a WebSocket frame whose rest has not arrived.
        self._ws_partial = b""
        #: How much of a frame larger than the cap is still to be passed over.
        self._ws_skip = 0

    def reset_data(self):
        self.msg = InternalHTTPMessage()
        self.buffers = InternalHttpBuffer()
        self.messages.clear()

    def flush(self, incoming: int, limit: int):
        """Let go of everything held, to make room for `incoming` more bytes under `limit`."""
        self.messages.clear()
        msg = self.msg
        msg.total_size -= len(msg.stream) + sum(len(frame.data) for frame in msg.ws_stream)
        msg.stream = b""
        msg.ws_stream = []
        # Whatever the body is at: none yet for a message still in its headers — where
        # `len(body)` used to raise, so headers past the cap were an exception rather than
        # a flush and the packet failed open.
        _flush_body(self)
        # Not once the connection has left HTTP: what is left is the request that opened
        # it, which every frame after is shown with and which will not come again.
        if self.total_size + incoming > limit and not self.left_http:
            self.reset_data()

    def on_message_begin(self):
        self.buffers = InternalHttpBuffer()
        self.msg = InternalHTTPMessage()
        self.has_begun = True
        self._body_chunk_pending = False

    def on_url(self, url):
        self.buffers._url_buffer += url
        self.msg.total_size += len(url)

    def on_url_complete(self):
        self.msg.url = self.buffers._url_buffer.decode(errors="ignore")
        self.buffers._url_buffer = b""

    def on_status(self, status: bytes):
        self.msg.total_size += len(status)
        self.buffers._status_buffer += status

    def on_status_complete(self):
        self.msg.status = self.buffers._status_buffer.decode(errors="ignore")
        self.buffers._status_buffer = b""

    def on_header_field(self, field):
        self.msg.total_size += len(field)
        self.buffers._current_header_field += field

    def on_header_field_complete(self):
        pass  # Nothing to do

    def on_header_value(self, value):
        self.msg.total_size += len(value)
        self.buffers._current_header_value += value

    def on_header_value_complete(self):
        if self.buffers._current_header_field:
            k, v = (
                self.buffers._current_header_field.decode(errors="ignore"),
                self.buffers._current_header_value.decode(errors="ignore"),
            )
            old_value = self.buffers._raw_header_fields.get(k, None)

            # raw headers are stored as thay were, considering to check changes between headers encoding
            if isinstance(old_value, list):
                old_value.append(v)
            elif isinstance(old_value, str):
                self.buffers._raw_header_fields[k] = [old_value, v]
            else:
                self.buffers._raw_header_fields[k] = v

            # Decoding headers normally
            kl = k.lower()
            if kl in self.buffers._header_fields:
                self.buffers._header_fields[kl] += (
                    f", {v}"  # Should be considered as a single list separated by commas as said in the RFC
                )
            else:
                self.buffers._header_fields[kl] = v

        self.buffers._current_header_field = b""
        self.buffers._current_header_value = b""

    def on_headers_complete(self):
        self.msg.headers = self.buffers._raw_header_fields
        self.msg.lheaders = self.buffers._header_fields
        self.buffers._raw_header_fields = {}
        self.buffers._current_header_field = b""
        self.buffers._current_header_value = b""
        self.msg.headers_complete = True
        self.msg.method = self.method
        self.msg.status_code = self.status_code
        self.msg.content_length = self.content_length
        self.msg.keep_alive = self.should_keep_alive
        self.msg.http_version = self.http_version
        self.msg.content_type = self.content_type
        self.msg.content_encoding = self.content_encoding
        self.msg.user_agent = self.user_agent

    def on_body(self, body: bytes):
        if self.save_body:
            self.msg.total_size += len(body)
            self.buffers._body_buffer += body
            if self.release_body_chunks:
                # Visible as it arrives rather than only at the end. **Undecoded**, and
                # that is not an oversight: `content-encoding` is undone once, in
                # `on_message_complete`, and half a gzip stream is not half a body. The
                # models that read this decline while an encoding is in the way.
                self.msg.body = self.buffers._body_buffer
                self._body_chunk_pending = True

    def on_message_complete(self):
        self.msg.body = self.buffers._body_buffer
        self.buffers._body_buffer = b""
        if self.save_body:
            try:
                decoded = _decode_body(
                    self.msg.body, self.content_encoding, self.max_decoded_size
                )
            except _TooLarge:
                print(f"[WARNING] The body decodes to more than {self.max_decoded_size} bytes "
                      f"(FGEX_STREAM_MAX_SIZE): left as it arrived", flush=True)
                self.too_large = True
                decoded = None
            if decoded is not None:
                self.msg.body = decoded
                self.msg.body_decoded = True

        self.msg.message_complete = True
        self.has_begun = False
        self.messages.append(self.msg)

    @property
    def user_agent(self) -> str:
        return self.msg.lheaders.get("user-agent", "")

    @property
    def content_encoding(self) -> str:
        return self.msg.lheaders.get("content-encoding", "")

    @property
    def content_type(self) -> str:
        return self.msg.lheaders.get("content-type", "")

    @property
    def http_version(self) -> str:
        """`"1.1"`, `"1.0"`, `""` if the parser has not read a version yet.

        Written `if self.major and self.minor` before — so a minor of zero is falsy and
        HTTP/1.0, and HTTP/2.0, both reported the empty string. A filter keying on the
        version never saw either, and nothing said why.
        """
        if self.major is None or self.minor is None:
            return ""
        return f"{self.major}.{self.minor}"

    @property
    def total_size(self) -> int:
        """Total size used by the parser"""
        tot = self.msg.total_size
        for msg in self.messages:
            tot += msg.total_size
        return tot

    def _is_input(self) -> bool:
        raise NotImplementedError()

    def _on_leaving_http(self, h2_preface: bool):
        """The parser stopped where a message says that HTTP/1 ends."""
        raise NotImplementedError()

    def _has_left_http(self, data: bytes) -> bool:
        """Whether `data`, which comes next in this direction, is something else than HTTP/1."""
        return self.left_http

    def _packet_to_stream(self):
        return self.left_http and self.save_body

    def _leave_http(self, protocol: str):
        protocol = protocol.lower()
        self.left_http = True
        self.msg.upgrading_to_ws = "websocket" in protocol
        self.msg.upgrading_to_h2 = "h2" in protocol
        # Whatever is neither is carried as it is, in `stream`.
        self._ws_unreadable = not self.msg.upgrading_to_ws
        self._ws_deflate = PerMessageDeflate(False, False, 15, 15)
        self._ws_partial = b""
        self._ws_skip = 0

    def _to_stream(self, data: bytes):
        self.msg.stream += data
        self.msg.total_size += len(data)

    def _stream_parser(self, data: bytes):
        if not self.save_body:
            return
        if self._ws_unreadable:
            return self._to_stream(data)
        data = self._ws_partial + data
        while True:
            passed, self._ws_skip = data[: self._ws_skip], max(0, self._ws_skip - len(data))
            data = data[len(passed) :]
            size = _ws_frame_size(data)
            if size is None:
                break
            if size > self.max_decoded_size:
                # Passed over to its end, so that the frame after it is found where it
                # starts. One frame past the cap used to be the last one ever read.
                print(f"[WARNING] A WebSocket frame of {size} bytes is larger than "
                      f"FGEX_STREAM_MAX_SIZE: passed over", flush=True)
                self.too_large = True
                self._ws_skip = size
                continue
            if len(data) < size:
                break
            try:
                frame = _read_ws_frame(data[:size], self._ws_deflate, self.max_decoded_size)
            except Exception as e:
                # The compression window is shared by every message of a direction, so one
                # that could not be decoded takes the ones after it along.
                print(f"[WARNING] A WebSocket frame could not be read ({e or type(e).__name__}): "
                      f"the rest of this direction is in `stream`, as it arrives", flush=True)
                self.too_large |= isinstance(e, PayloadTooBig)
                self._ws_unreadable = True
                self._ws_partial = b""
                return self._to_stream(data)
            data = data[size:]
            self.msg.ws_stream.append(frame)
            self.msg.total_size += len(frame.data)
        self._ws_partial = data

    def parse_data(self, data: bytes):
        self.too_large = False
        while data and not self._has_left_http(data):
            try:
                reason, consumed = self.execute(data)
            except Exception:
                self.raised_error = True
                raise
            if reason not in (PAUSED_UPGRADE, PAUSED_H2_UPGRADE):
                return
            data = data[consumed:]
            self.reset()
            self._on_leaving_http(reason == PAUSED_H2_UPGRADE)
        if data:
            self._stream_parser(data)

    def pop_all_messages(self):
        tmp = self.messages
        self.messages = deque()
        return tmp


class InternalHttpRequest(InternalCallbackHandler, _llhttp.Request):
    def _is_input(self):
        return True

    def on_headers_complete(self):
        super().on_headers_complete()
        self.exchange.unanswered.append(self.msg.method)

    def _on_leaving_http(self, h2_preface: bool):
        # Asked, not agreed: the service may ignore it and go on reading requests, and so
        # does this until it says otherwise.
        self.msg.should_upgrade = True
        self.exchange.asked = self.msg
        self.exchange.switched = None
        if h2_preface:
            self._leave_http("h2")

    def _has_left_http(self, data: bytes) -> bool:
        exchange, asked = self.exchange, self.exchange.asked
        if exchange.switched is False:
            # Refused: whatever was taken for another protocol meanwhile, this is HTTP.
            exchange.asked, self.left_http = None, False
        elif exchange.switched:
            if asked:
                self.msg, exchange.asked = asked, None
            if not self.left_http:
                self._leave_http(exchange.protocol)
        elif (
            asked
            and not self.left_http
            and not self.has_begun
            and not _may_be_a_request(data)
        ):
            # Not waiting for the answer. If the service agrees it reads this as what was
            # asked for, and if it does not, as a malformed request.
            self.msg = asked
            self._leave_http(asked.lheaders.get("upgrade", ""))
        return self.left_http


class InternalHttpResponse(InternalCallbackHandler, _llhttp.Response):
    def _is_input(self):
        return False

    def on_headers_complete(self):
        super().on_headers_complete()
        status = self.msg.status_code or 0
        if 100 <= status < 200 and status != 101:
            return 0  # on the way to an answer, not the answer
        exchange = self.exchange
        method = exchange.unanswered.popleft() if exchange.unanswered else ""
        if status == 101 or (method == "CONNECT" and 200 <= status < 300):
            exchange.switched = True
            asked = exchange.asked.lheaders if exchange.asked else {}
            exchange.protocol = self.msg.lheaders.get("upgrade") or asked.get("upgrade", "")
            return 2
        if not exchange.unanswered:
            # The last thing asked has been answered, and with an ordinary response.
            exchange.switched = False
        return 1 if method == "HEAD" else 0

    def _on_leaving_http(self, h2_preface: bool):
        self.msg.should_upgrade = True
        self._leave_http(self.exchange.protocol)


class HttpHistory:
    """
    HTTP History handler for pyfilters.
    Provides access to completed previous requests and responses in the current TCP stream.
    """

    def __init__(
        self,
        requests: list["HttpFullRequest"] | None = None,
        responses: list["HttpFullResponse"] | None = None,
    ):
        self._requests = list(requests) if requests is not None else []
        self._responses = list(responses) if responses is not None else []

    @property
    def requests(self) -> list["HttpFullRequest"]:
        """List of previous completed HTTP requests"""
        return self._requests.copy()

    @property
    def responses(self) -> list["HttpFullResponse"]:
        """List of previous completed HTTP responses"""
        return self._responses.copy()

    @classmethod
    def _fetch_packet(cls, internal_data: DataStreamCtx):
        if internal_data.current_pkt is None or not internal_data.current_pkt.is_stream:
            raise NotReadyToRun()

        for key in ("http_module", "http_full", "http_header"):
            obj = internal_data.call_mem.get(f"_fetched_obj_{key}")
            if obj is not None:
                if isinstance(obj, list) and obj:
                    return [item.history for item in obj]
                elif hasattr(obj, "history"):
                    return obj.history

        for key in ("http_module", "http_full", "http_header"):
            if (
                f"{key}_in" in internal_data.data_handler_context
                or f"{key}_out" in internal_data.data_handler_context
            ):
                if not internal_data.call_mem.get(key, False):
                    _flush_pending_history(internal_data, key)
                req_history_deque, resp_history_deque = _get_history_deques(
                    internal_data, key
                )
                return HttpHistory(list(req_history_deque), list(resp_history_deque))

        req_history_deque = internal_data.data_handler_context.get(
            "http_history_requests", deque()
        )
        resp_history_deque = internal_data.data_handler_context.get(
            "http_history_responses", deque()
        )
        return HttpHistory(list(req_history_deque), list(resp_history_deque))

    def __repr__(self):
        return f"<HttpHistory requests={len(self._requests)} responses={len(self._responses)}>"


HttpStreamHistory = HttpHistory


def _held(entry: "InternalBasicHttpMetaClass") -> int:
    msg = entry._message
    return max(msg.total_size, len(msg.body or b"")) + len(msg.stream)


def _trim_history(history: deque, budget: int) -> None:
    """Keep a direction's history under the byte budget a stream is held to.

    `FGEX_MAX_HISTORY_SIZE` counts messages, and each of them can be as large as the cap
    on the stream — so a keep-alive connection could hold a hundred bodies of a megabyte
    each, per direction, for as long as it stayed open. The oldest go first; the newest
    is always kept, since it fitted under the cap on its own.
    """
    total = sum(_held(entry) for entry in history)
    while len(history) > 1 and total > budget:
        total -= _held(history.popleft())


def _get_history_deques(
    internal_data: DataStreamCtx, parser_class: str
) -> tuple[deque, deque]:
    raw_max = internal_data.filter_glob.get("FGEX_MAX_HISTORY_SIZE", 100)
    try:
        max_history = max(0, int(raw_max))
    except (ValueError, TypeError):
        max_history = 100

    req_key = f"{parser_class}_history_requests"
    req_history_deque: deque = internal_data.data_handler_context.setdefault(
        req_key, deque(maxlen=max_history)
    )
    if req_history_deque.maxlen != max_history:
        req_history_deque = deque(req_history_deque, maxlen=max_history)
        internal_data.data_handler_context[req_key] = req_history_deque

    resp_key = f"{parser_class}_history_responses"
    resp_history_deque: deque = internal_data.data_handler_context.setdefault(
        resp_key, deque(maxlen=max_history)
    )
    if resp_history_deque.maxlen != max_history:
        resp_history_deque = deque(resp_history_deque, maxlen=max_history)
        internal_data.data_handler_context[resp_key] = resp_history_deque

    internal_data.data_handler_context["http_history_requests"] = req_history_deque
    internal_data.data_handler_context["http_history_responses"] = resp_history_deque
    return req_history_deque, resp_history_deque


def _record_in_history(
    internal_data: DataStreamCtx,
    parser_class: str,
    parser: InternalHttpRequest | InternalHttpResponse,
    msg: InternalHTTPMessage,
    is_input: bool,
) -> None:
    if not msg.message_complete or msg.added_to_history:
        return
    req_history_deque, resp_history_deque = _get_history_deques(
        internal_data, parser_class
    )
    msg.added_to_history = True
    if is_input:
        req_history_deque.append(HttpFullRequest(parser, msg))
        _trim_history(req_history_deque, internal_data.stream_max_size)
    else:
        resp_history_deque.append(HttpFullResponse(parser, msg))
        _trim_history(resp_history_deque, internal_data.stream_max_size)


def _flush_pending_history(
    internal_data: DataStreamCtx, parser_class: str
) -> tuple[deque, deque]:
    """Move any completed messages still waiting in `parser_class`'s queues into its
    history before a new packet clears them.
    """
    req_history_deque, resp_history_deque = _get_history_deques(
        internal_data, parser_class
    )
    for suffix, is_req in (("in", True), ("out", False)):
        p = internal_data.data_handler_context.get(f"{parser_class}_{suffix}")
        if p is None:
            continue
        for msg in p.pop_all_messages():
            _record_in_history(internal_data, parser_class, p, msg, is_req)
    return req_history_deque, resp_history_deque


class InternalBasicHttpMetaClass:
    """Internal class to handle HTTP requests and responses"""

    #: What `__repr__` says before what every message has.
    _repr_first: tuple[str, ...] = ()

    def __init__(
        self,
        parser: InternalHttpRequest | InternalHttpResponse,
        msg: InternalHTTPMessage,
    ):
        self._parser = parser
        self._message: InternalHTTPMessage = msg
        self._history: HttpHistory | None = None

    def __repr__(self):
        shown = {name: getattr(self, name) for name in (*self._repr_first, "url", "headers")}
        shown["body"] = f"[{len(self.body or b'')} bytes]"
        for name in ("http_version", "keep_alive", "should_upgrade", "headers_complete",
                     "message_complete", "content_length", "stream", "ws_stream"):
            shown[name] = getattr(self, name)
        return f"<{type(self).__name__} {' '.join(f'{k}={v}' for k, v in shown.items())}>"

    @property
    def history(self) -> HttpHistory:
        """HTTP History for the current stream connection"""
        if self._history is None:
            return HttpHistory([], [])
        return self._history

    @property
    def total_size(self) -> int:
        """Total size of the message"""
        return self._message.total_size

    @property
    def url(self) -> str | None:
        """URL of the message"""
        return self._message.url

    @property
    def headers(self) -> dict[str, str]:
        """Headers of the message"""
        return self._message.headers

    @property
    def user_agent(self) -> str:
        """User agent of the message"""
        return self._message.user_agent

    @property
    def content_encoding(self) -> str:
        """Content encoding of the message"""
        return self._message.content_encoding

    @property
    def body(self) -> bytes:
        """Body of the message"""
        return self._message.body

    @property
    def headers_complete(self) -> bool:
        """If the headers are complete"""
        return self._message.headers_complete

    @property
    def message_complete(self) -> bool:
        """If the message is complete"""
        return self._message.message_complete

    @property
    def http_version(self) -> str:
        """HTTP version of the message"""
        return self._message.http_version

    @property
    def keep_alive(self) -> bool:
        """If the message should keep alive"""
        return self._message.keep_alive

    @property
    def should_upgrade(self) -> bool:
        """If the message should upgrade"""
        return self._message.should_upgrade

    @property
    def content_length(self) -> int | None:
        """Content length of the message"""
        return self._message.content_length

    @property
    def upgrading_to_h2(self) -> bool:
        """If the message is upgrading to HTTP/2"""
        return self._message.upgrading_to_h2

    @property
    def upgrading_to_ws(self) -> bool:
        """If the message is upgrading to Websocket"""
        return self._message.upgrading_to_ws

    @property
    def ws_stream(self) -> list[Frame]:
        """Websocket stream"""
        return self._message.ws_stream

    @property
    def stream(self) -> bytes:
        """Stream of the message"""
        return self._message.stream

    def get_header(self, header: str, default=None) -> str:
        """Get a header from the message without caring about the case"""
        return self._message.lheaders.get(header.lower(), default)

    @classmethod
    def _should_release_message_headers(cls) -> bool:
        return True

    @classmethod
    def _should_release_body_chunks(cls) -> bool:
        return False

    @classmethod
    def _save_body(cls) -> bool:
        return True

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx) -> bool:
        raise NotImplementedError()

    @staticmethod
    def _parser_class() -> str:
        raise NotImplementedError()

    @classmethod
    def _fetch_packet(cls, internal_data: DataStreamCtx):
        packet = internal_data.current_pkt
        if packet is None or not packet.is_stream:
            raise NotReadyToRun()

        name = cls._parser_class()
        context = internal_data.data_handler_context
        parser_key = f"{name}_{'in' if packet.is_input else 'out'}"

        # A direction these filters have stopped reading: met in the middle of a message,
        # or past the cap with `FullStreamAction.ACCEPT`.
        if context.get(f"{parser_key}_carried"):
            raise NotReadyToRun()

        parser = context.get(parser_key)
        if parser is None or parser.raised_error:
            exchange = context.setdefault(f"{name}_exchange", _Exchange())
            parser = (InternalHttpRequest if packet.is_input else InternalHttpResponse)(exchange)
            context[parser_key] = parser

        # What the model asks of its parser, set before parsing because that happens before
        # any instance of the model exists.
        parser.release_message_headers = cls._should_release_message_headers()
        parser.release_body_chunks = cls._should_release_body_chunks()
        parser.save_body = cls._save_body()
        parser.max_decoded_size = internal_data.stream_max_size

        if name not in internal_data.call_mem:
            internal_data.call_mem[name] = True
            cls._parse(internal_data, parser, parser_key)

        # Once the parsers has been triggered, we can return the object if needed
        if not cls._before_fetch_callable_checks(internal_data):
            raise NotReadyToRun()

        ready = cls._take_ready(internal_data, parser)
        if not ready:
            raise NotReadyToRun()

        requests, responses = _get_history_deques(internal_data, name)
        built = []
        for msg in ready:
            instance = cls(parser, msg)
            instance._history = HttpHistory(requests, responses)
            built.append(instance)
            _record_in_history(internal_data, name, parser, msg, packet.is_input)

        result = built[0] if len(built) == 1 else built
        internal_data.call_mem[f"_fetched_obj_{name}"] = result
        return result

    @classmethod
    def _parse(cls, internal_data: DataStreamCtx, parser: InternalCallbackHandler, parser_key: str):
        """Give the parser the packet at hand, once per packet however many models share it."""
        _flush_pending_history(internal_data, cls._parser_class())
        parser.headers_were_set = (
            parser.msg.headers_complete and not parser.msg.message_complete
        )

        data = internal_data.current_pkt.data
        if parser.total_size + len(data) > internal_data.stream_max_size:
            internal_data.stream_is_full(give_up=f"{parser_key}_carried")
            print("[WARNING] Flushing stream", flush=True)
            parser.flush(len(data), internal_data.stream_max_size)

        try:
            parser.parse_data(data)
        except Exception as e:
            cls._could_not_read(internal_data, parser_key, e)

        # Read cleanly once: from here on this direction is a stream like any other.
        internal_data.data_handler_context[f"{parser_key}_in_step"] = True

        if parser.too_large:
            # Too large once decoded is too large: the operator's answer to a stream past
            # the cap is the answer here too, rather than a second policy nobody chose.
            # Flushing has nothing left to throw away, so the message goes on as it
            # arrived — still encoded, as an encoding this cannot undo would.
            internal_data.stream_is_full()

    @staticmethod
    def _could_not_read(internal_data: DataStreamCtx, parser_key: str, error: Exception):
        """Raise what is to be done with a packet the parser could not read."""
        context = internal_data.data_handler_context
        # **Met already open, and not yet read a single thing cleanly.** The datapath says
        # when this filter's state began after its connection did: a queued filter that
        # started, or was rebuilt, with the connection open, or new code taking over one.
        # Its first bytes here can be the middle of a request — the rest of an upload — and
        # llhttp reads that as a malformed message. It is not one, and judging it as one
        # refused valid uploads in flight whenever a filter changed (with REJECT), or
        # reported a working client as "not HTTP" (without). That direction is carried
        # unfiltered until the connection closes instead. A connection met at the start of
        # a message parses, is in step from then on, and is judged as usual.
        if internal_data.filter_glob.get("__firegex_joined_late") and not context.get(
            f"{parser_key}_in_step"
        ):
            context[f"{parser_key}_carried"] = True
            _met_mid_message()
            raise NotReadyToRun()

        action = internal_data.invalid_encoding_action
        # Said once per connection and direction, and in one line: the parser is started
        # afresh on the next packet, so traffic it cannot read fails on every packet — and a
        # traceback each was the whole log, several hundred times, saying less than this does.
        told = f"{parser_key}_unreadable_told"
        if not context.get(told):
            context[told] = True
            what = "requests" if internal_data.current_pkt.is_input else "responses"
            then = {
                ExceptionAction.ACCEPT: "they are carried without its HTTP filters seeing "
                "them. FGEX_INVALID_ENCODING_ACTION = ExceptionAction.REJECT refuses such "
                "connections instead.",
                ExceptionAction.REJECT: "the connection is refused "
                "(FGEX_INVALID_ENCODING_ACTION).",
                ExceptionAction.DROP: "the packet is dropped (FGEX_INVALID_ENCODING_ACTION).",
            }.get(action, "reported as the filter raising.")
            print(f"[warn] [http] this connection's {what} are not HTTP this filter can read "
                  f"({error}): {then}", flush=True)
        match action:
            case ExceptionAction.REJECT:
                raise RejectConnection()
            case ExceptionAction.DROP:
                raise DropPacket()
            case ExceptionAction.NOACTION:
                raise error
            case _:
                raise NotReadyToRun()

    @classmethod
    def _take_ready(
        cls, internal_data: DataStreamCtx, parser: InternalCallbackHandler
    ) -> list[InternalHTTPMessage]:
        """The messages there is something new to show about, oldest first."""
        ready: list[InternalHTTPMessage] = []
        finished = parser.pop_all_messages()
        for msg in finished:
            if not cls._save_body() and msg.headers_emitted:
                # Shown at its headers already, which is all this model is about.
                _record_in_history(
                    internal_data, cls._parser_class(), parser, msg,
                    internal_data.current_pkt.is_input,
                )
            else:
                ready.append(msg)
        if finished:
            # The message being read now is a later one than the packet found.
            parser.headers_were_set = False

        # The message still being read. `on_message_complete` leaves `parser.msg` pointing at
        # the one it finished, so each of the first two asks whether it is still going —
        # without which a packet carrying two pipelined messages delivered the second twice.
        # Blocking is idempotent and survived that; anything that counts did not.
        current = parser.msg
        arriving = current.headers_complete and not current.message_complete
        if arriving and parser.release_message_headers and not parser.headers_were_set:
            # Handed over early because its headers are already known, which is what lets a
            # filter act before a body arrives.
            current.headers_emitted = True
            ready.append(current)
        elif arriving and parser._body_chunk_pending and parser.release_body_chunks:
            ready.append(current)
        elif parser._packet_to_stream() and not any(msg is current for msg in ready):
            # Identity rather than equality: `InternalHTTPMessage` is a dataclass, so `in`
            # would compare every field of every message.
            ready.append(current)
        parser._body_chunk_pending = False
        return ready


class HttpRequest(InternalBasicHttpMetaClass):
    """
    HTTP Request handler
    This data handler will be called twice, first with the headers complete, and second with the body complete
    """

    _repr_first = ("method",)

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx):
        return internal_data.current_pkt.is_input

    @property
    def method(self) -> str:
        """Method of the request"""
        return self._message.method

    @staticmethod
    def _parser_class() -> str:
        return "http_module"


class HttpResponse(InternalBasicHttpMetaClass):
    """
    HTTP Response handler
    This data handler will be called twice, first with the headers complete, and second with the body complete
    """

    _repr_first = ("status_code", "status_phrase")

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx):
        return not internal_data.current_pkt.is_input

    @property
    def status_code(self) -> int | None:
        """The numeric status, e.g. `404`.

        This used to hand back the reason phrase while being documented and annotated as
        an int, so `if res.status_code == 500` never matched and nothing said why. It was
        not carelessness: the binding did not expose llhttp's status code, and there was
        no way to reach it. The binding ships with this package now and does.
        """
        return self._message.status_code

    @property
    def status_phrase(self) -> str | None:
        """The reason phrase, e.g. `"Not Found"`.

        Free text — a server may write anything here — so read it and decide on the code
        above, a header, or the body.
        """
        return self._message.status


    @staticmethod
    def _parser_class() -> str:
        return "http_module"


class HttpFullRequest(HttpRequest):
    """
    HTTP Request handler
    This data handler will be called when the request data is complete
    """

    @classmethod
    def _should_release_message_headers(cls) -> bool:
        return False

    @staticmethod
    def _parser_class() -> str:
        return "http_full"


class HttpFullResponse(HttpResponse):
    """
    HTTP Response handler
    This data handler will be called when the response data is complete
    """

    @classmethod
    def _should_release_message_headers(cls) -> bool:
        return False

    @staticmethod
    def _parser_class() -> str:
        return "http_full"



class HttpRequestHeader(HttpRequest):
    """
    HTTP Request Header handler
    This data handler will be called only once, the headers are complete, the body will be empty and not buffered
    """

    @classmethod
    def _save_body(cls) -> bool:
        return False

    @staticmethod
    def _parser_class() -> str:
        return "http_header"


class HttpResponseHeader(HttpResponse):
    """
    HTTP Response Header handler
    This data handler will be called only once, the headers are complete, the body will be empty and not buffered
    """

    @classmethod
    def _save_body(cls) -> bool:
        return False

    @staticmethod
    def _parser_class() -> str:
        return "http_header"


#: The header in front of every gRPC message: one flag byte, then a big-endian length.
GRPC_HEADER_SIZE = 5


@dataclass
class GrpcFrame:
    """One length-prefixed message out of a gRPC body."""

    #: Whether this message is compressed, which its own flag byte says. What it is
    #: compressed *with* is `grpc-encoding` on the message that carried it.
    compressed: bool
    #: The bytes between the length prefix and the next one — a protobuf message, in
    #: whatever schema the two ends agreed on out of band.
    payload: bytes


def _grpc_frames(msg: InternalHTTPMessage) -> list[GrpcFrame]:
    """Take every complete message the body has grown since the last look.

    Nothing is allocated on a claimed length: a frame is taken only once the bytes behind
    it have actually arrived, so a header claiming four gigabytes costs nothing but the
    wait — and the wait is already bounded by `FGEX_STREAM_MAX_SIZE`, which is what stops
    a sender buying memory in this process.
    """
    body = msg.body or b""
    taken: list[GrpcFrame] = []
    at = msg.grpc_consumed
    if msg.grpc_skip:
        passed = min(msg.grpc_skip, len(body) - at)
        at += passed
        msg.grpc_skip -= passed
    while len(body) - at >= GRPC_HEADER_SIZE:
        length = int.from_bytes(body[at + 1 : at + GRPC_HEADER_SIZE], "big")
        end = at + GRPC_HEADER_SIZE + length
        if len(body) < end:
            break
        taken.append(
            GrpcFrame(compressed=body[at] != 0, payload=body[at + GRPC_HEADER_SIZE : end])
        )
        at = end
    msg.grpc_consumed = at
    return taken


def _forget_framed(parser: InternalCallbackHandler, msg: InternalHTTPMessage) -> None:
    """Drop what has been framed from a body that is still arriving.

    A streaming RPC's body ends only when the stream does, and every frame in it had been
    handed over already — so keeping it bought nothing but memory, one frame at a time,
    for as long as the stream stayed open.
    """
    if msg is not parser.msg or msg.message_complete or not msg.grpc_consumed:
        return
    done = msg.grpc_consumed
    parser.buffers._body_buffer = parser.buffers._body_buffer[done:]
    msg.body = parser.buffers._body_buffer
    msg.total_size -= done
    msg.grpc_consumed = 0


def _speaks_grpc(msg: InternalHTTPMessage) -> bool:
    return (msg.content_type or "").lower().startswith("application/grpc")


def _body_can_be_framed(msg: InternalHTTPMessage) -> bool:
    """Whether the body as it stands can be read as gRPC frames at all.

    A `content-encoding` is undone once, when the message finishes, so while one is in
    the way the bytes in hand are compressed and the framing is not in them. gRPC does not
    use it — it compresses each message on its own and says so in the frame's flag byte —
    so in practice this only ever declines for traffic that was never gRPC to begin with.
    """
    if msg.message_complete:
        return True
    encodings = {e.strip() for e in (msg.content_encoding or "").lower().split(",")}
    return not (encodings - {"", "identity"})


class GrpcMessage(InternalBasicHttpMetaClass):
    """One gRPC message, in either direction.

    gRPC is HTTP/2, so everything a filter could already ask about the exchange — the
    method in the path, the headers, the trailer section carrying `grpc-status` — arrives
    through `HttpRequest` and `HttpResponse`, because the engine renders every version of
    HTTP as HTTP/1.1 before the chain sees it. What did not arrive was the *body*: a gRPC
    body is a sequence of length-prefixed messages, so a filter reading `request.body` was
    reading a five-byte header glued to a protobuf blob, and a pattern written against the
    payload had to know to skip it.

    This hands over one message at a time, as each one completes. It is called **per
    message and not per body**, which is what makes it usable on a streaming RPC: a
    server-streaming or bidirectional call has a body that does not finish until the
    stream does, and a filter shown only finished bodies would be called once, at the end.

    What it does **not** do is decompress a message whose own flag byte says it is
    compressed, or decode the protobuf inside it. The first because what it is compressed
    with is the peers' agreement (`grpc-encoding`) and guessing is how a filter comes to
    read something that is not there; the second because without the `.proto` there is no
    schema, and a pattern against the raw payload is what a ruleset has today.
    """

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx) -> bool:
        return True

    @staticmethod
    def _parser_class() -> str:
        return "http_grpc"

    @classmethod
    def _should_release_message_headers(cls) -> bool:
        # There is no message to show at the head: a gRPC exchange is its messages, and
        # what is in the headers is what `HttpRequest` is for.
        return False

    @classmethod
    def _should_release_body_chunks(cls) -> bool:
        return True

    _frame: GrpcFrame | None = None
    _is_input: bool = True

    @classmethod
    def _fetch_packet(cls, internal_data: DataStreamCtx):
        # The base drives the parser and decides which messages are ready; this only
        # takes the gRPC framing out of the ones that have it. Written that way round so
        # there is still exactly one HTTP parser in this library and this is not a second.
        carried = super()._fetch_packet(internal_data)
        if not isinstance(carried, list):
            carried = [carried]

        pieces = []
        for one in carried:
            msg = one._message
            if not _speaks_grpc(msg) or not _body_can_be_framed(msg):
                continue
            for frame in _grpc_frames(msg):
                piece = cls(one._parser, msg)
                piece._history = one._history
                piece._frame = frame
                piece._is_input = internal_data.current_pkt.is_input
                pieces.append(piece)
            _forget_framed(one._parser, msg)

        if not pieces:
            # Not "nothing matched" but "there is nothing to show yet" — a body half-way
            # through a message, or an exchange that is not gRPC at all. The filter is not
            # called, which is what `NotReadyToRun` means everywhere else.
            raise NotReadyToRun()

        result = pieces[0] if len(pieces) == 1 else pieces
        internal_data.call_mem[f"_fetched_obj_{cls._parser_class()}"] = result
        return result

    @property
    def payload(self) -> bytes:
        """This message's bytes: the protobuf, without the length prefix."""
        return self._frame.payload if self._frame else b""

    @property
    def compressed(self) -> bool:
        """Whether this message's own flag byte says it is compressed.

        What with is `grpc-encoding` on the message that carried it. Nothing here
        decompresses it, so `payload` is the compressed bytes when this is true.
        """
        return bool(self._frame and self._frame.compressed)

    @property
    def is_request(self) -> bool:
        """Whether this went from the client towards the service."""
        return self._is_input

    @property
    def method(self) -> str | None:
        """The gRPC method, which is the HTTP path: `/package.Service/Method`.

        Present on both directions, because both halves of an exchange belong to the same
        stream and the engine renders the request that opened it.
        """
        return self.url

    @property
    def grpc_status(self) -> str | None:
        """The status, where the message carrying this frame stated one.

        A gRPC status lives in the trailer section, and on a reply that refuses before
        sending anything it lives in the headers instead — the *trailers-only* shape. Read
        it where it is; on a reply that is still streaming it is not there yet, and this
        is `None` rather than a guess.
        """
        return self.get_header("grpc-status")

    def __repr__(self):
        return (
            f"<GrpcMessage method={self.method} "
            f"{'request' if self.is_request else 'response'} "
            f"payload=[{len(self.payload)} bytes] compressed={self.compressed} "
            f"grpc_status={self.grpc_status}>"
        )


class GrpcRequest(GrpcMessage):
    """A gRPC message on its way to the service, and nothing coming back."""

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx) -> bool:
        return internal_data.current_pkt.is_input

    @staticmethod
    def _parser_class() -> str:
        # Its own parser, as `HttpFullRequest` has one beside `HttpRequest`. Not tidiness:
        # taking a frame *consumes* it, so two models sharing one parser would mean the
        # second one is handed nothing and silently never runs.
        return "http_grpc_req"


class GrpcResponse(GrpcMessage):
    """A gRPC message on its way back to the client."""

    @staticmethod
    def _before_fetch_callable_checks(internal_data: DataStreamCtx) -> bool:
        return not internal_data.current_pkt.is_input

    @staticmethod
    def _parser_class() -> str:
        return "http_grpc_res"
