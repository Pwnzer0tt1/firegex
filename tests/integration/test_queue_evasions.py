"""Clients that write their own packets, against the queued layer.

The filters there read the packets the service gets, and a client free to choose them can
send some that the two take differently: a decoy the service throws away and the filter
reads, a reset that resets nothing, the pattern put aside until the filter has forgotten
what it was waiting for. All but one of these delivered `NEEDLE` unread while the filters
followed a connection with libtins. The proxy layer has no such question to answer: this
host's own TCP is what reads the client.
"""

import contextlib
import socket
import threading
import time
from pathlib import Path

import pytest

from helpers import rawtcp
from helpers.host import as_root
from integration.conftest import (CLIENT_IP, CLIENT_IP6, CLIENT_SIDE, HOST_IP, HOST_IP6,
                                  HOST_SIDE, NETNS, POOR_LINK, add_python_filter,
                                  add_regex_filter, start_and_settle, transfers)

pytestmark = [pytest.mark.instance, pytest.mark.root]

NEEDLE = "NEEDLE"

#: The filter's own memory of the connection, so that it is the connection that is judged.
#: Silent, so the service is still there to be sent the rest.
DROPS = """from firegex.pyfilters import pyfilter, ACCEPT, DROP
from firegex.pyfilters.models import RawPacket

seen = b""


@pyfilter
def drop_needle(packet: RawPacket):
    global seen
    if packet.is_input:
        seen += packet.data
    return DROP if b"NEEDLE" in seen else ACCEPT
"""

#: What each one sends, with `p` a `rawtcp.Peer` that has not connected yet.
EVASIONS = {
    "a SYN the service never saw": """
        p.send(0x31000000, flags=SYN, ack=0, corrupted=True)
        p.connect(0x30000000)
        p.say(b"NEEDLE")""",
    "data in the SYN": """
        p.connect(data=b"NEE")
        p.say(b"NEE"); p.say(b"DLE")""",
    "a reset out of the window": """
        p.connect(); p.say(b"NEE")
        p.send(p.seq + 2**29, flags=RST, ack=0)
        p.say(b"DLE")""",
    "a reset the service throws away": """
        p.connect(); p.say(b"NEE")
        p.send(p.seq, flags=RST, ack=0, corrupted=True)
        p.say(b"DLE")""",
    "an end the service throws away": """
        p.connect(); p.say(b"NEE")
        p.send(p.seq, flags=FIN | ACK, corrupted=True)
        p.say(b"DLE")""",
    "a corrupted decoy": """
        p.connect()
        p.send(p.seq, b"xxxxxx", corrupted=True)
        p.say(b"NEEDLE")""",
    "a decoy acknowledging nothing": """
        p.connect()
        p.send(p.seq, b"xxxxxx", flags=PSH, ack=0)
        p.say(b"NEEDLE")""",
    "a decoy acknowledging what was never sent": """
        p.connect()
        p.send(p.seq, b"xxxxxx", ack=p.ack + 2**28)
        p.say(b"NEEDLE")""",
    "more put aside than is kept": """
        p.connect(); p.say(b"-")
        rest = b"NEEDLE" + b"y" * 594
        for i in range(600):
            p.send(p.seq + 1 + i, rest[i:i + 1])
        p.say(b"x")""",
    "an urgent byte in the middle": """
        p.connect()
        p.send(p.seq, b"NEEx", flags=ACK | PSH | URG, urgent=4)
        p.seq += 4
        p.say(b"DLE")""",
}


class Recorder:
    """A service keeping what each connection sends, that answers `go` with the pattern."""

    def __init__(self, host: str):
        self.received = []
        self.listener = socket.create_server(
            (host, 0), family=socket.AF_INET6 if ":" in host else socket.AF_INET)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        with contextlib.suppress(OSError):
            while True:
                connection = self.listener.accept()[0]
                self.received.append(bytearray())
                threading.Thread(target=self._read, args=(connection, self.received[-1]),
                                 daemon=True).start()

    @staticmethod
    def _read(connection, into: bytearray):
        with contextlib.suppress(OSError), connection:
            while data := connection.recv(1 << 16):
                into += data
                if data == b"go":
                    connection.sendall(b"the NEEDLE")


@pytest.fixture
def raw(elsewhere):
    """Send packets from another host, `p` being its `Peer` to a port of this one."""
    # That host's kernel resets connections it has not opened itself.
    if as_root("ip", "netns", "exec", NETNS, "nft",
               "add table inet quiet; add chain inet quiet output { type filter hook output "
               f"priority 0; }}; add rule inet quiet output meta mark != {rawtcp.MARK} "
               "tcp flags & rst == rst drop") is None:
        pytest.skip("cannot keep the client's kernel quiet here")

    def _run(port: int, packets: str, ipv6: bool = False) -> str:
        source, host = (CLIENT_IP6, HOST_IP6) if ipv6 else (CLIENT_IP, HOST_IP)
        lines = "\n".join(line.strip() if not line.startswith(" " * 12) else line[8:]
                          for line in packets.splitlines())
        return elsewhere(Path(rawtcp.__file__).read_text()
                         + f"\np = Peer({source!r}, {host!r}, {port})\n{lines}\n")
    return _run


@pytest.fixture
def protected_by(api, service):
    """A recording service behind the queue, with the pattern or a Python filter ahead of it."""
    def _build(code: str | None = None, host: str = HOST_IP, start: bool = True):
        recorder = Recorder(host)
        service_id = service(f"evasions-{recorder.port}", host, recorder.port, "nfqueue")
        if code is None:
            add_regex_filter(api, service_id, NEEDLE)
        else:
            add_python_filter(api, service_id, code)
        if start:
            start_and_settle(api, service_id)
        return recorder, service_id
    return _build


def _delivered(recorder: Recorder) -> list[bytes]:
    time.sleep(0.3)
    return [bytes(data) for data in recorder.received]


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
def test_packets_the_service_takes_otherwise_do_not_carry_a_pattern_past(
        raw, protected_by, ipv6):
    recorder, _ = protected_by(host=HOST_IP6 if ipv6 else HOST_IP)
    # The same client, when it has nothing to hide: it does reach the service.
    raw(recorder.port, "p.connect(); p.say(b'hello '); p.say(b'world')", ipv6)
    # And what a bad link damaged was never sent: what replaces it is what is read.
    raw(recorder.port, "p.connect(); p.send(p.seq, b'NEEDLE', corrupted=True); p.say(b'hello')",
        ipv6)
    assert _delivered(recorder) == [b"hello world", b"hello"]

    through = []
    for name, packets in EVASIONS.items():
        before = len(recorder.received)
        raw(recorder.port, packets, ipv6)
        delivered = _delivered(recorder)[before:]
        assert delivered, f"{name}: the client never connected"
        if any(NEEDLE.encode() in data for data in delivered):
            through.append(name)
    assert not through, f"the pattern was delivered by: {', '.join(through)}"


def test_what_a_filter_dropped_is_not_delivered_after_a_reset(raw, protected_by):
    """The refusal went with the connection, and any reset ended that."""
    recorder, _ = protected_by(DROPS)
    raw(recorder.port, """
        p.connect(); p.say(b"NEE")
        p.send(p.seq, b"DLE")
        p.send(p.seq + 2**29, flags=RST, ack=0)
        p.send(p.seq, flags=RST, ack=0, corrupted=True)
        p.say(b"DLE")""")
    assert _delivered(recorder) == [b"NEE"]


def test_an_answer_is_read_whatever_the_client_says_it_has(raw, protected_by):
    """An acknowledgement of what was not sent yet is not a reason to skip it."""
    recorder, _ = protected_by()
    got = raw(recorder.port, """
        p.connect()
        p.send(p.seq, flags=ACK, ack=p.ack + 1000)
        p.say(b"go")
        while got := p.receive(1): print(got[3])""")
    assert _delivered(recorder) == [b"go"]
    assert NEEDLE not in got, "the refused answer reached the client"


def test_a_connection_met_halfway_is_read_from_where_the_service_is(
        api, raw, protected_by, tmp_path):
    """Its first packet need not be the next one: past it, the rest was read from there."""
    recorder, service_id = protected_by(start=False)
    ready = tmp_path / "protected"
    tmp_path.chmod(0o755)

    def protect():
        time.sleep(1)
        start_and_settle(api, service_id)
        ready.touch()

    threading.Thread(target=protect).start()
    raw(recorder.port, f"""
        p.connect(); p.say(b"hello ")
        wait_for({str(ready)!r})
        p.send(p.seq + 6, b"tail")
        time.sleep(0.1)
        p.say(b"NEEDLE")""")
    assert _delivered(recorder) == [b"hello "]


@pytest.mark.parametrize("code", [None, DROPS], ids=["regex", "python"])
def test_a_poor_network_costs_a_connection_nothing(api, service, elsewhere, code):
    """What is refused above is what a bad link does by itself: segments lost, late, twice,
    damaged, and sent again cut in other places. None of it may stall or change a connection."""
    listener = socket.create_server((HOST_IP, 0), backlog=32)

    def echo(connection):
        with contextlib.suppress(OSError), connection:
            while data := connection.recv(1 << 16):
                connection.sendall(data)
            connection.shutdown(socket.SHUT_WR)

    def accept():
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=echo, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    port = listener.getsockname()[1]
    if as_root("tc", "qdisc", "add", "dev", HOST_SIDE, "root", *POOR_LINK) is None \
            or as_root("ip", "netns", "exec", NETNS, "tc", "qdisc", "add", "dev", CLIENT_SIDE,
                       "root", *POOR_LINK) is None:
        pytest.skip("cannot make a link lose packets here: no tc, or no netem")

    service_id = service(f"poor-{port}", HOST_IP, port, "nfqueue")
    if code is None:
        add_regex_filter(api, service_id, NEEDLE)
    else:
        add_python_filter(api, service_id, code)
    start_and_settle(api, service_id)
    try:
        assert transfers(elsewhere, port, 8) == 8
    finally:
        listener.close()
