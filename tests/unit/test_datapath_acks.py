"""What a datapath process's answer to a configuration push leaves running.

Both NFQUEUE binaries answer `ACK FAIL` with the filters they had still in force, so a
refusal is an error for the operator and nothing more. A push that is not answered at all
is different: whatever the process ends up doing is unknown, and its answer, if it comes,
would be read as the answer to the next command.
"""

import asyncio

import pytest

from modules.services import transports
from modules.services.models import KIND, Filter, Service, TRANSPORT
from modules.services.transports import ChainLink, NfqueueTransport, _QueueStage


class _Stdin:
    def write(self, data: bytes) -> None:
        self.data = data

    async def drain(self) -> None:
        pass


class _Process:
    def __init__(self):
        self.returncode = None
        self.stdin = _Stdin()
        self.killed = False

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def _stage() -> tuple[_QueueStage, _Process, list[str]]:
    said: list[str] = []
    srv = Service(service_id="s", name="n", status="active", proto="tcp",
                  transport=TRANSPORT.NFQUEUE)
    owner = NfqueueTransport(srv, on_engine=said.append)
    flt = Filter(filter_id="f1", service_id="s", position=0, kind=KIND.REGEX, name="p",
                 active=True)
    stage = _QueueStage(srv, ChainLink(flt), owner)
    stage.process = _Process()
    stage._control = stage.process.stdin
    return stage, stage.process, said


def test_a_refused_push_leaves_the_binary_running():
    """It used to be stopped, and stopped *on purpose*, so its watchdog said nothing: the
    service went on reading active with no process behind its queue."""
    stage, process, _ = _stage()

    async def run():
        pushing = asyncio.create_task(stage.reload(stage.link))
        await asyncio.sleep(0)
        stage._ack.set_result((False, "Failed to compile hyperscan db"))
        with pytest.raises(Exception, match="rejected the filters"):
            await pushing

    asyncio.run(run())
    assert not process.killed
    assert stage.process is process and not stage._stopped


def test_an_unanswered_push_hands_the_binary_to_its_watchdog(monkeypatch):
    """Killed, and **not** marked stopped: its watchdog is what rebuilds the service from
    the saved configuration, and what the process had applied cannot be known."""
    monkeypatch.setattr(transports, "LOAD_TIMEOUT", 0.05)
    stage, process, said = _stage()

    async def run():
        with pytest.raises(Exception, match="did not acknowledge"):
            await stage.reload(stage.link)

    asyncio.run(run())
    assert process.killed
    assert not stage._stopped
    assert any("restarting it" in line for line in said), said


# --- reading what a process says ------------------------------------------------


def _read(data: list[bytes], limit: int | None = None) -> list[str]:
    async def run():
        stream = asyncio.StreamReader()
        for piece in data:
            stream.feed_data(piece)
        stream.feed_eof()
        return [line async for line in transports._lines(stream, limit)]

    return asyncio.run(run())


def test_a_line_longer_than_asyncio_reads_does_not_end_the_reading():
    """`readline()` raises past 64 KiB: a filter printing one large body ended the pump,
    the pipe filled behind it, and the engine stopped at its next write."""
    lines = _read([b"x" * 200_000, b"y\n", b"[warn] still here\n"], limit=100)
    assert lines == ["x" * 100 + " … (199901 more characters)", "[warn] still here"]


def test_a_line_and_a_character_cut_between_two_reads_are_whole():
    text = "perché\nno\nlast"
    data = text.encode()
    assert _read([data[:6], data[6:]]) == ["perché", "no", "last"]


def test_a_push_to_a_process_that_exits_fails_at_once():
    """It used to wait for an answer from a process that was no longer there."""
    stage, _, _ = _stage()

    async def run():
        stream = asyncio.StreamReader()
        pushing = asyncio.create_task(stage.reload(stage.link))
        await asyncio.sleep(0)
        stream.feed_eof()
        await stage._read_events(stream)
        with pytest.raises(Exception, match="exited"):
            await asyncio.wait_for(pushing, timeout=1)

    asyncio.run(run())
