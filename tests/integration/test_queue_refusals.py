"""What a refusal on the queued layer is worth once the connection goes on.

That layer judges packets and terminates nothing, so what it refused is still in the
sender's kernel, unacknowledged, and is sent again. These are about the second time.
"""

import contextlib
import os
import resource
import signal
import socket
import subprocess
import threading
import time

import pytest

from integration.conftest import add_python_filter, add_regex_filter, start_and_settle
from helpers.host import as_root

pytestmark = pytest.mark.instance

NEEDLE = b"NEEDLE"
#: More than half a loopback segment each, so the kernel cannot merge them into one when it
#: sends them again — which hides the case: the merged segment holds something new.
PARTS = [NEEDLE + b"a" * 40000, b"b" * 40000, b"c" * 40000]

DROPS = """from firegex.pyfilters import pyfilter, ACCEPT, DROP
from firegex.pyfilters.models import RawPacket


@pyfilter
def drop_needle(packet: RawPacket):
    return DROP if b"NEEDLE" in packet.data else ACCEPT
"""

RAISES_ONCE = """from firegex.pyfilters import pyfilter, ACCEPT, REJECT
from firegex.pyfilters.models import RawPacket


@pyfilter
def fragile(packet: RawPacket):
    if b"RAISE" in packet.data:
        raise ValueError("as asked")
    return REJECT if b"NEEDLE" in packet.data else ACCEPT
"""


class Recorder:
    """A service that keeps what it is sent, and says `answer` to the first of it."""

    def __init__(self, answer=()):
        self.answer = answer
        self.received = b""
        self.over = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        with contextlib.suppress(OSError):
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(10)
                while data := connection.recv(1 << 20):
                    if not self.received:
                        send_apart(connection, self.answer)
                    self.received += data
        self.over.set()


def send_apart(sock, parts):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for part in parts:
        sock.sendall(part)
        time.sleep(0.05)


def received(sock, seconds: float) -> bytes:
    """Whatever arrives in this long, however the connection ends."""
    got, until = b"", time.monotonic() + seconds
    with contextlib.suppress(OSError):
        while (left := until - time.monotonic()) > 0:
            sock.settimeout(left)
            if not (data := sock.recv(1 << 20)):
                break
            got += data
    return got


@pytest.fixture
def queued(api, service):
    def _build(recorder, code=None):
        service_id = service("refusals", "127.0.0.1", recorder.port, "nfqueue")
        if code is None:
            add_regex_filter(api, service_id, NEEDLE.decode())
        else:
            add_python_filter(api, service_id, code)
        start_and_settle(api, service_id)
        return socket.create_connection(("127.0.0.1", recorder.port), timeout=5)
    return _build


def test_a_dropped_request_is_not_delivered_when_it_is_sent_again(queued):
    """`DROP` used to be a delay: the request was refused, and arrived with the first
    retransmission, a fifth of a second later."""
    recorder = Recorder()
    with queued(recorder, DROPS) as client:
        with contextlib.suppress(OSError):
            send_apart(client, PARTS)
        time.sleep(2)
        assert recorder.received == b"", f"{len(recorder.received)} bytes got through"


def test_a_refused_answer_does_not_reach_a_client_that_ignores_resets(queued):
    """An answer is refused by resetting the client, which it is free not to notice."""
    recorder = Recorder(answer=PARTS)
    with queued(recorder) as client:
        port = client.getsockname()[1]
        table = f"fgex_test_{port}"
        rule = f"add rule inet {table} input tcp dport {port} tcp flags & rst == rst drop"
        if as_root("nft", f"add table inet {table}; add chain inet {table} input "
                          "{ type filter hook input priority 100; }; " + rule) is None:
            pytest.skip("needs root to have the client ignore a reset")
        try:
            client.sendall(b"go on")
            assert NEEDLE not in received(client, 3), "the refused answer was delivered"
        finally:
            as_root("nft", "delete", "table", "inet", table)


def test_a_refused_client_is_told(queued):
    """Resetting the service left the client waiting for an answer until it gave up."""
    recorder = Recorder()
    with queued(recorder) as client:
        client.sendall(NEEDLE)
        asked = time.monotonic()
        assert received(client, 5) == b""
        assert time.monotonic() - asked < 4, "the client was never told"
        assert recorder.over.wait(1), "and neither was the service"


def test_a_filter_that_raised_is_asked_again_on_the_same_connection(queued):
    """One exception cost the connection its filter for good, on this layer alone: raise
    it on purpose, and the rest of the connection was carried unread."""
    recorder = Recorder()
    with queued(recorder, RAISES_ONCE) as client:
        client.sendall(b"RAISE")
        time.sleep(0.5)
        assert recorder.received == b"RAISE", "the traffic was held instead of failing open"
        client.sendall(NEEDLE)
        time.sleep(1)
        assert recorder.received == b"RAISE", "the filter was not asked again"


@pytest.mark.parametrize("fail_open", [True, False], ids=["fail-open", "fail-closed"])
def test_a_full_loopback_segment_is_inspected(api, service, fail_open):
    """The kernel hands over four bytes less than a full loopback segment, and a packet cut
    short is not inspected. A large write went through unread, or not at all."""
    recorder = Recorder()
    service_id = service("large", "127.0.0.1", recorder.port, "nfqueue", fail_open=fail_open)
    add_regex_filter(api, service_id, NEEDLE.decode())
    start_and_settle(api, service_id)
    clean, half = b"x" * (2 << 20), b"x" * (1 << 20)

    with socket.create_connection(("127.0.0.1", recorder.port), timeout=5) as client:
        client.sendall(clean)
        client.shutdown(socket.SHUT_WR)
        assert recorder.over.wait(5) and len(recorder.received) == len(clean), \
            f"only {len(recorder.received)} bytes of a clean write arrived"

    again = Recorder()
    address_id = api.services_addresses(service_id)[0]["address_id"]
    assert api.services_edit_address(service_id, address_id, "127.0.0.1", again.port)
    time.sleep(1)
    with socket.create_connection(("127.0.0.1", again.port), timeout=5) as client:
        with contextlib.suppress(OSError):
            client.sendall(half + NEEDLE + half)
        assert again.over.wait(5)
        assert NEEDLE not in again.received, "the pattern went through in a large write"


@pytest.mark.root
def test_a_connection_is_read_again_after_a_packet_went_past(queued):
    """With the queue full and fail-open on, the kernel lets packets past without asking.
    That is a round trip's worth: the filter went on waiting for it, and never read the rest
    of the connection."""
    recorder = Recorder()
    with queued(recorder) as client:
        pids = [int(pid) for pid in subprocess.run(
            ["pgrep", "-x", "cppregex"], capture_output=True, text=True).stdout.split()]
        if not pids:
            pytest.skip("no cppregex process to hold still; is this instance elsewhere?")
        crowd, limits = [], resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(4096, limits[1]), limits[1]))
        for pid in pids:
            os.kill(pid, signal.SIGSTOP)
        try:
            # More packets than a queue holds: each is the first of a connection.
            for _ in range(1100):
                crowd.append(socket.socket())
                crowd[-1].setblocking(False)
                crowd[-1].connect_ex(("127.0.0.1", recorder.port))
            client.sendall(b"past")
            time.sleep(0.5)
            assert recorder.received == b"past", "the queue was not full"
        finally:
            for pid in pids:
                os.kill(pid, signal.SIGCONT)
            for sock in crowd:
                sock.close()
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)
        time.sleep(1)
        client.sendall(b"-and-on")
        time.sleep(0.5)
        client.sendall(NEEDLE)
        time.sleep(1)
        assert recorder.received == b"past-and-on", "the rest was never read"
