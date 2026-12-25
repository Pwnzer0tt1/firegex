"""The TCP proxy both simulators run their filters in.

`fgex pyfilters` and `fgex regex proxy` differ in what they ask about a chunk and not in
how they carry it, so the carrying is here once.
"""

import asyncio
import socket
from contextlib import suppress
from typing import Callable

from rich.markup import escape

FORWARD = "forward"
#: Say nothing to either end and carry no more of this direction.
SWALLOW = "swallow"
REFUSE = "refuse"

#: What becomes of a chunk: `(data, is_input) -> FORWARD | SWALLOW | REFUSE`.
Judge = Callable[[bytes, bool], str]


class _Refused(Exception):
    """The connection is over, for both directions."""


async def _carry(reader, writer, is_input: bool, judge: Judge) -> None:
    swallowing = False
    while data := await reader.read(4096):
        if swallowing:
            continue
        verdict = judge(data, is_input)
        if verdict == REFUSE:
            raise _Refused()
        if verdict == SWALLOW:
            swallowing = True
            continue
        writer.write(data)
        await writer.drain()
    # One end has finished sending, which is not the end of the connection: the other may
    # still be answering.
    if writer.can_write_eof():
        writer.write_eof()


async def serve(
    target_ip: str, target_port: int, local_ip: str, local_port: int, ipv6: bool,
    new_judge: Callable[[dict], Judge], log: Callable[..., None],
) -> None:
    """Listen, and carry each connection to the target under a judge of its own.

    `new_judge` is given both ends of the connection, and `log` takes
    `(module, message, level="INFO")`.
    """
    family = socket.AF_INET6 if ipv6 else socket.AF_INET

    async def handle(reader, writer):
        client_ip, client_port = writer.get_extra_info("peername")[:2]
        log("listener", f"Accepted connection from {escape(client_ip)}:{client_port}")
        writers, flows = [writer], []
        try:
            try:
                remote_reader, remote_writer = await asyncio.open_connection(
                    target_ip, target_port, family=family)
            except OSError as e:
                log("listener", f"Cannot reach {escape(target_ip)}:{target_port}: "
                                f"{escape(str(e))}", "ERROR")
                return
            writers.append(remote_writer)
            judge = new_judge({
                "client_ip": client_ip, "client_port": client_port,
                "server_ip": target_ip, "server_port": target_port,
            })
            flows = [
                asyncio.create_task(_carry(reader, remote_writer, True, judge)),
                asyncio.create_task(_carry(remote_reader, writer, False, judge)),
            ]
            with suppress(_Refused, OSError):
                await asyncio.gather(*flows)
        finally:
            for flow in flows:
                flow.cancel()
            for end in writers:
                end.close()
            for end in writers:
                with suppress(OSError):
                    await end.wait_closed()

    server = await asyncio.start_server(handle, local_ip, local_port, family=family)
    log("listener", f"Listening on [bold]{escape(local_ip)}:{local_port}[/] and forwarding "
                    f"to [bold]{escape(target_ip)}:{target_port}[/]")
    async with server:
        await server.serve_forever()
