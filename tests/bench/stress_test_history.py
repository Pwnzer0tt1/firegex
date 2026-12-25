#!/usr/bin/env python3
"""What a filter that keeps an `HttpHistory` costs in memory, for as long as you watch.

Puts a service with such a filter in front of a small HTTP server, sends requests down a
few keep-alive connections, and prints the request rate beside the memory of the process
running the filter: `cpproxy` on NFQUEUE, the Python worker on the proxy layer. Stop it
with Ctrl+C.

A history is bounded, so the memory should level off. A line that keeps climbing is what
this is for.
"""

import argparse
import socket
import socketserver
import threading
import time

import _path  # noqa: F401
import psutil
from helpers.colors import colors, puts, sep
from helpers.firegexapi import FiregexAPI

FILTER = """
from firegex.pyfilters.models import HttpFullRequest, HttpFullResponse, HttpHistory
from firegex.pyfilters import pyfilter, ACCEPT

@pyfilter
def on_request(req: HttpFullRequest, history: HttpHistory):
    len(history.requests), len(history.responses)
    return ACCEPT

@pyfilter
def on_response(resp: HttpFullResponse, history: HttpHistory):
    len(history.requests), len(history.responses)
    return ACCEPT
"""

REPLY = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nHello World!"

#: What runs the filter on each layer, as it appears on its command line.
RUNS_THE_FILTER = {"nfqueue": "cpproxy", "proxy": "pyworker.py"}

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("--address", "-a", default="http://127.0.0.1:4444/", help="Address of firegex backend")
parser.add_argument("--password", "-p", required=True, help="Firegex password")
parser.add_argument("--service-name", "-n", default="stress-history", help="Name of the service")
parser.add_argument("--port", "-P", type=int, default=1337, help="Port of the service")
parser.add_argument("--ipv6", "-6", action="store_true", help="Use IPv6")
parser.add_argument("--transport", "-t", default="nfqueue", choices=list(RUNS_THE_FILTER),
                    help="Network layer to run the filter on")
parser.add_argument("--connections", "-c", type=int, default=4, help="Connections kept open at once")


class Answer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while self.request.recv(4096):
                self.request.sendall(REPLY)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def filter_memory(transport: str) -> float:
    """MB held by the processes running filters on this layer, every service's together."""
    total = 0
    for proc in psutil.process_iter(["cmdline", "memory_info"]):
        if any(RUNS_THE_FILTER[transport] in part for part in proc.info["cmdline"] or []):
            total += proc.info["memory_info"].rss if proc.info["memory_info"] else 0
    return total / 2**20


def exchange(connections: list, at: int, address: tuple, number: int) -> bool:
    """One request on this connection, opened again if the last one on it failed."""
    try:
        if connections[at] is None:
            connections[at] = socket.create_connection(address, timeout=2)
        connections[at].sendall(f"GET /{number} HTTP/1.1\r\nHost: stress\r\n\r\n".encode())
        if b"200 OK" in connections[at].recv(4096):
            return True
    except OSError:
        pass
    if connections[at] is not None:
        connections[at].close()
        connections[at] = None
    return False


def watch(address: tuple, transport: str, count: int):
    """Send requests until interrupted, saying once a second how it is going."""
    connections = [None] * count
    sent = answered = peak = 0
    started = told = time.monotonic()
    told_answered = 0
    try:
        while True:
            for at in range(count):
                sent += 1
                answered += exchange(connections, at, address, sent)
            now = time.monotonic()
            if now - told < 1:
                continue
            memory = filter_memory(transport)
            peak = max(peak, memory)
            print(f"\r\033[K{now - started:.0f}s | {answered:,} of {sent:,} answered | "
                  f"{(answered - told_answered) / (now - told):,.0f} req/s | "
                  f"filter memory {memory:.1f} MB (peak {peak:.1f})", end="", flush=True)
            told, told_answered = now, answered
    except KeyboardInterrupt:
        print()
        puts(f"{answered:,} requests in {time.monotonic() - started:.0f}s, "
             f"peak filter memory {peak:.1f} MB", color=colors.cyan, is_bold=True)
    finally:
        for connection in filter(None, connections):
            connection.close()


def main():
    args = parser.parse_args()
    host = "::1" if args.ipv6 else "127.0.0.1"
    Server.address_family = socket.AF_INET6 if args.ipv6 else socket.AF_INET

    firegex = FiregexAPI(args.address)
    if not firegex.login(args.password):
        raise SystemExit("Login failed: wrong address or password")
    for service in firegex.services_list():
        if service["name"] == args.service_name:
            firegex.services_delete(service["service_id"])
    service_id = firegex.services_add(args.service_name, host, args.port, args.transport)
    if not service_id:
        raise SystemExit("Could not create the service")

    sep()
    try:
        # No protocol is passed: the file asks for an HttpHistory, and that is what makes
        # it an HTTP filter.
        if not (firegex.services_add_filter(service_id, "pyfilter", "history")
                and firegex.services_set_code(
                    service_id, firegex.services_filters(service_id)[0]["filter_id"], FILTER)
                and firegex.services_start(service_id)):
            raise SystemExit("Could not start the service with its filter")
        with Server((host, args.port), Answer) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            puts(f"Sending requests through the {args.transport} layer, Ctrl+C to stop", color=colors.cyan)
            watch((host, args.port), args.transport, args.connections)
            server.shutdown()
    finally:
        firegex.services_delete(service_id)
    sep()


if __name__ == "__main__":
    main()
