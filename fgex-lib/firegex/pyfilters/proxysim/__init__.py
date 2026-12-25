import asyncio
import os
import traceback
from multiprocessing import Process

from rich import print
from rich.markup import escape
from watchfiles import awatch

from firegex import simproxy
from firegex.pyfilters import ACCEPT, DROP, REJECT
from firegex.pyfilters.internals import FilterModule, handle_packet

_LEVEL_COLOUR = {"INFO": "chartreuse4", "WARNING": "yellow", "ERROR": "red"}


def _log(module: str, message: str, level: str = "INFO"):
    print(f"[{_LEVEL_COLOUR[level]} bold]\\[{level}][/][deep_pink4 bold]\\[pyfilters][/]"
          f"[medium_orchid3 bold]\\[{escape(module)}][/] {message}")


def _read_filter(path: str) -> FilterModule:
    with open(path) as f:
        return FilterModule(f.read(), path)


def _judge(module: FilterModule, endpoints: dict, ipv6: bool) -> simproxy.Judge:
    """What the filter file says about each chunk of one connection.

    A filter that raises has the chunk forwarded and is asked about the next one, which is
    what firegex does with it.
    """
    try:
        context = module.connection()
    except Exception as e:
        _log("filter", f"The file did not load for this connection: {escape(str(e))}, "
                       f"forwarding it unfiltered", "ERROR")
        traceback.print_exc()
        return lambda _data, _is_input: simproxy.FORWARD

    def judge(data: bytes, is_input: bool) -> str:
        src, dst = ("client", "server") if is_input else ("server", "client")
        context["__firegex_packet_info"] = {
            "data": data, "is_input": is_input, "is_ipv6": ipv6, "is_tcp": True,
            "src_ip": endpoints[f"{src}_ip"], "src_port": endpoints[f"{src}_port"],
            "dst_ip": endpoints[f"{dst}_ip"], "dst_port": endpoints[f"{dst}_port"],
        }
        try:
            handle_packet(context)
        except Exception as e:
            _log("filter", f"The filter raised: {escape(str(e))}, forwarding this chunk "
                           f"unfiltered", "ERROR")
            traceback.print_exc()
            return simproxy.FORWARD

        result = context.pop("__firegex_pyfilter_result")
        if result["action"] == ACCEPT.value:
            return simproxy.FORWARD
        name = escape(str(result["matched_by"]))
        if result["action"] == DROP.value:
            _log("drop", f"Dropping what follows, because of {name}")
            return simproxy.SWALLOW
        assert result["action"] == REJECT.value, result
        _log("reject", f"Rejecting the connection, because of {name}")
        return simproxy.REFUSE

    return judge


def _run_proxy(filter_file: str, target_ip: str, target_port: int, local_ip: str,
               local_port: int, ipv6: bool):
    module = _read_filter(filter_file)
    try:
        asyncio.run(simproxy.serve(
            target_ip, target_port, local_ip, local_port, ipv6,
            lambda endpoints: _judge(module, endpoints, ipv6), _log))
    except KeyboardInterrupt:
        _log("listener", "Proxy server stopped", "WARNING")


async def _on_every_change(path: str, reload):
    """Call `reload` now and whenever `path` changes, however its editor saves it: some
    write the file in place, and some put a new one where it was."""
    reload()
    _log("observer", f"Listening for changes on {escape(path)}")
    async for changes in awatch(os.path.dirname(path), recursive=False):
        if any(os.path.realpath(changed) == path for _event, changed in changes):
            reload()


def run_proxy_simulation(filter_file: str, target_ip: str, target_port: int,
                         local_ip: str, local_port: int, ipv6: bool = False):
    filter_file = os.path.realpath(filter_file)
    proxy: Process | None = None

    def stop():
        nonlocal proxy
        if proxy is not None:
            proxy.kill()
            proxy.join()
            proxy = None

    def reload():
        nonlocal proxy
        if proxy is not None:
            _log("reloader", "Proxy reload triggered", "WARNING")
        stop()
        try:
            _read_filter(filter_file)
        except Exception:
            _log("reloader", f"Failed to build filter {escape(filter_file)}!", "ERROR")
            traceback.print_exc()
            return
        proxy = Process(target=_run_proxy, args=(
            filter_file, target_ip, target_port, local_ip, local_port, ipv6))
        proxy.start()

    try:
        asyncio.run(_on_every_change(filter_file, reload))
    except KeyboardInterrupt:
        pass
    finally:
        stop()
