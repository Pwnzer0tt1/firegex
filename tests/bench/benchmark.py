#!/usr/bin/env python3
"""Bulk throughput of one network layer, against how many patterns its filter holds."""

import argparse
import csv
import json
import secrets
import subprocess
from time import sleep

import _path  # noqa: F401
from helpers.colors import colors, puts, sep
from helpers.firegexapi import FiregexAPI

parser = argparse.ArgumentParser()
parser.add_argument("--address", "-a", type=str , required=False, help='Address of firegex backend', default="http://127.0.0.1:4444/")
parser.add_argument("--port", "-P", type=int , required=False, help='Port of the Benchmark service', default=1337)
parser.add_argument("--service-name", "-n", type=str , required=False, help='Name of the Benchmark service', default="Benchmark Service")
parser.add_argument("--password", "-p", type=str, required=True, help='Firegex password')
parser.add_argument("--num-of-regexes", "-r", type=int, required=True, help='Number of regexes to benchmark with')
parser.add_argument("--duration", "-d", type=int, required=False, help='Duration of the Benchmark in seconds', default=5)
parser.add_argument("--output-file", "-o", type=str, required=False, help='Output results csv file', default="benchmark.csv")
parser.add_argument("--num-of-streams", "-s", type=int, required=False, help='Number of concurrent streams', default=1)
parser.add_argument("--transport", "-t", type=str, required=False, choices=["proxy", "nfqueue"],
                    help='Which network layer to benchmark', default="nfqueue")
args = parser.parse_args()


class Failed(Exception):
    pass


# iperf3 is driven as a **subprocess**, not through the `iperf3` python binding, and
# that is not a style preference — the binding cannot run the shape this benchmark is
# built around.
#
# It captures libiperf's output by `dup2`-ing stdout onto an `os.pipe()` and reading it
# only *after* the test returns. A Linux pipe holds 64 KiB. Measured on this host, the
# JSON one test produces is:
#
#     50 streams,  1s   55 KB    fits
#     50 streams,  2s   74 KB    over
#     50 streams,  5s  130 KB    over
#
# Past 64 KiB libiperf blocks in `write()`, so the test never returns, so the read that
# would drain the pipe never happens. The benchmark hangs for good — observed at two
# hours and 45 seconds of CPU, with no output and no error. It only ever worked because
# `--num-of-streams` defaults to 1; at the fifty streams this benchmark is *about*, it
# could not complete at any duration above one second.
#
# The binary writes to a pipe somebody is draining, so none of that can happen, and it
# is the same iperf3 an operator would run by hand. It also takes the fork/multiprocessing
# workaround with it: there is no python object to keep alive in a child any more.
def start_server():
    return subprocess.Popen(
        ["iperf3", "--server", "--bind", "127.0.0.1", "--port", str(args.port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def reading() -> float:
    """MB/s, as the receiving end counted them."""
    out = subprocess.run(
        ["iperf3", "--client", "127.0.0.1", "--port", str(args.port),
         "--time", str(args.duration), "--parallel", str(args.num_of_streams),
         "--zerocopy", "--json"],
        capture_output=True, text=True,
    )
    try:
        report = json.loads(out.stdout)
    except json.JSONDecodeError:
        raise Failed(f"iperf3 said nothing usable: {out.stderr.strip()[:200]}")
    if "error" in report:
        raise Failed(f"iperf3: {report['error']}")
    return round(report["end"]["sum_received"]["bits_per_second"] / 8e+6, 3)


def measure(firegex: FiregexAPI, service_id: str) -> list[float]:
    """The throughput with no pattern, then with one more each time."""
    # One regex filter holds every pattern: they are compiled into a single hyperscan
    # database, which is exactly the property this benchmark measures. Adding a pattern
    # rebuilds that database rather than adding a second pass.
    if not firegex.services_add_filter(service_id, "regex", "patterns"):
        raise Failed("could not attach the regex filter")
    filter_id = firegex.services_filters(service_id)[0]["filter_id"]

    puts("Baseline without firegex: ", color=colors.blue, end="")
    print(f"{reading()} MB/s")
    if not firegex.services_start(service_id):
        raise Failed("could not start the service")

    results = []
    for count in range(args.num_of_regexes + 1):
        if count and not firegex.services_add_regex(
                service_id, filter_id, secrets.token_hex(20), "B", case_sensitive=False):
            raise Failed("could not add a pattern")
        results.append(reading())
        puts(f"With {count} pattern(s): ", color=colors.yellow, end="")
        print(f"{results[-1]} MB/s")
    return results


def main():
    sep()
    puts(f"Benchmarking the {args.transport} layer with {args.num_of_regexes} regexes on ", color=colors.cyan, end="")
    puts(args.address, color=colors.yellow)

    firegex = FiregexAPI(args.address)
    if not firegex.login(args.password):
        raise Failed("unknown response or wrong password")
    for service in firegex.services_list():
        if service["name"] == args.service_name:
            firegex.services_delete(service["service_id"])

    # `fail_open=False`, explicitly, and it is the single most important line in this file.
    # With it on, the nft rule carries `bypass` and the queue is configured
    # NFQA_CFG_F_FAIL_OPEN: when the queue fills — which under fifty iperf3 streams it does
    # constantly — the kernel accepts packets *without inspecting them*. The throughput then
    # measured is mostly traffic that was never filtered, which is a different question and
    # an order of magnitude higher. A benchmark of the filter has to make every packet go
    # through the filter.
    service_id = firegex.services_add(args.service_name, "127.0.0.1", args.port, args.transport,
                                      fail_open=False)
    if not service_id:
        raise Failed("could not create the service")
    server = None
    try:
        server = start_server()
        sleep(1)
        results = measure(firegex, service_id)
    finally:
        if server:
            server.kill()
        if not firegex.services_delete(service_id):
            puts("The benchmark service could not be deleted ✗", color=colors.red)

    with open(args.output_file, "w", newline="") as f:
        csv.writer(f).writerows(enumerate(results))
    puts(f"Results written to {args.output_file} ✔", color=colors.green)


if __name__ == "__main__":
    try:
        main()
    except Failed as why:
        puts(f"Benchmark failed: {why} ✗", color=colors.red)
        raise SystemExit(1)
