"""A local proxy that applies a regex ruleset, for trying one before it goes live.

The counterpart of `firegex.pyfilters.proxysim` for patterns: point it at your service,
send traffic through it, and see what a ruleset would do. It matches with the same
hyperscan the datapath matches with, so a pattern that blocks here blocks there.

One difference it cannot paper over, and says out loud: a *blocking* rule on a real
service matches across the whole stream, while this matches each chunk on its own. A
pattern split over two reads is caught in production and not here — never the other way
round, so this errs towards showing you less than will actually happen.
"""

import asyncio
from collections import Counter

from rich import print
from rich.markup import escape

from firegex import simproxy
from firegex.regex import Ruleset


def _log(module: str, message: str, level: str = "INFO"):
    colour = {"INFO": "blue", "WARNING": "yellow", "ERROR": "red"}[level]
    print(f"[bold {colour}]\\[{level}][/] [bold]\\[{escape(module)}][/] {message}")


def run_regex_simulation(rules: Ruleset, target_ip: str, target_port: int,
                         local_ip: str, local_port: int, ipv6: bool = False):
    refused: Counter[str] = Counter()

    def judge(data: bytes, is_input: bool) -> str:
        try:
            blocked_by = rules.apply(data, is_input)
        except Exception as e:
            # A ruleset that blows up mid-connection must not take the traffic with
            # it; the real datapath fails open too, and so does this.
            _log("filter", f"failed on this chunk ({escape(str(e))}), forwarding it", "ERROR")
            return simproxy.FORWARD
        if blocked_by is None:
            return simproxy.FORWARD
        refused[blocked_by] += 1
        _log("block", f"connection refused by [bold]{escape(blocked_by)}[/]", "WARNING")
        return simproxy.REFUSE

    try:
        asyncio.run(simproxy.serve(
            target_ip, target_port, local_ip, local_port, ipv6, lambda _ends: judge, _log))
    except KeyboardInterrupt:
        _log("listener", "stopped", "WARNING")
        if refused:
            print()
            for rule_id, count in refused.most_common():
                print(f"  [bold]{escape(rule_id)}[/] refused {count} connection(s)")
