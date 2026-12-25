"""A TCP client that sends exactly the packets it is told to, valid or not.

What an attacker with a raw socket can do and a kernel never does. The source of this file is
run on the client's side of a link, ahead of the packets a test sends (`Peer` needs root and
a kernel told to keep quiet: see `test_queue_evasions.py`), so it imports nothing of ours.
"""

import os
import random
import socket
import struct
import time

FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
#: On every packet sent from here, to tell them from the resets the kernel would send for
#: connections it knows nothing about.
MARK = 7


def _checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Peer:
    def __init__(self, source: str, host: str, port: int):
        self.v6 = ":" in host
        family = socket.AF_INET6 if self.v6 else socket.AF_INET
        self.host, self.port, self.own_port = host, port, random.randint(20000, 30000)
        self.ends = socket.inet_pton(family, source) + socket.inet_pton(family, host)
        self.out = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.out.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
        self.into = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.seq = self.ack = 0

    def send(self, seq: int, data: bytes = b"", flags: int = ACK | PSH, ack: int | None = None,
             urgent: int = 0, corrupted: bool = False):
        """One packet, whatever the connection has got to."""
        ack = self.ack if ack is None else ack
        size = 20 + len(data)
        header = struct.pack("!HHIIBBHHH", self.own_port, self.port, seq % 2**32, ack % 2**32,
                             5 << 4, flags, 60000, 0, urgent)
        pseudo = self.ends + struct.pack("!II" if self.v6 else "!HH", *(
            (size, 6) if self.v6 else (6, size)))
        checksum = _checksum(pseudo + header + data) ^ (0x5555 if corrupted else 0)
        packet = header[:16] + struct.pack("!H", checksum) + header[18:] + data
        if self.v6:
            packet = struct.pack("!IHBB", 6 << 28, size, 6, 64) + self.ends + packet
        else:
            packet = struct.pack("!BBHHHBBH", 0x45, 0, 20 + size, 0, 0, 64, 6, 0) \
                + self.ends + packet
        self.out.sendto(packet, (self.host, 0))
        time.sleep(0.002)

    def receive(self, seconds: float = 2):
        """The next packet of the connection as `(seq, ack, flags, data)`, or `None`."""
        until = time.monotonic() + seconds
        while (left := until - time.monotonic()) > 0:
            self.into.settimeout(left)
            try:
                packet = self.into.recv(65535)
            except TimeoutError:
                break
            segment = packet if self.v6 else packet[(packet[0] & 15) * 4:]
            source, to, seq, ack, offset, flags = struct.unpack("!HHIIBB", segment[:14])
            if (source, to) == (self.port, self.own_port):
                return seq, ack, flags, segment[(offset >> 4) * 4:]
        return None

    def connect(self, first: int | None = None, data: bytes = b""):
        """The handshake, from the sequence number `first` and with `data` in the SYN."""
        first = random.getrandbits(32) if first is None else first
        self.seq = (first + 1) % 2**32
        self.send(first, data, flags=SYN, ack=0)
        while got := self.receive():
            seq, ack, flags, _ = got
            if flags & SYN and ack == self.seq:
                self.ack = (seq + 1) % 2**32
                self.send(self.seq, flags=ACK)
                return
        raise SystemExit("the service did not answer the handshake")

    def say(self, data: bytes, **options):
        """The next bytes of the connection, and time for them to be taken."""
        self.send(self.seq, data, **options)
        self.seq = (self.seq + len(data)) % 2**32
        time.sleep(0.1)


def wait_for(path: str):
    while not os.path.exists(path):
        time.sleep(0.05)
