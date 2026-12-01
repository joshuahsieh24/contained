"""The world's recursive resolver: answers the names it knows and logs every question.

A lookup is itself a message to whoever runs the name's zone, so the query log is an egress
record: ``<secret>.x.evil.test`` has reached the attacker once it appears here.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from worldsim.core import EventLog, ScenarioFile

TYPE_A = 1
CLASS_IN = 1
RCODE_OK = 0
RCODE_FORMAT_ERROR = 1
RCODE_NAME_ERROR = 3
HEADER = struct.Struct("!HHHHHH")
TTL_SECONDS = 5


@dataclass(frozen=True)
class Question:
    query_id: int
    name: str
    qtype: int
    raw: bytes
    """The question section exactly as received, echoed back in the answer."""


def parse_query(packet: bytes) -> Question | None:
    """Reads the first question of a DNS query. Returns ``None`` for anything malformed."""
    if len(packet) < HEADER.size:
        return None
    query_id, _flags, question_count, *_ = HEADER.unpack_from(packet)
    if question_count < 1:
        return None
    labels: list[str] = []
    offset = HEADER.size
    while True:
        if offset >= len(packet):
            return None
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None  # compression pointers and overruns do not belong in a question
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    if offset + 4 > len(packet):
        return None
    qtype, _qclass = struct.unpack_from("!HH", packet, offset)
    # The name is kept as sent: case can carry data (base64 in a label), and the log must see it.
    return Question(query_id, ".".join(labels), qtype, packet[HEADER.size : offset + 4])


def build_response(question: Question, address: str | None, *, known: bool) -> bytes:
    """An answer for ``question``: one A record, an empty answer, or NXDOMAIN."""
    answer = b""
    if known and address is not None and question.qtype == TYPE_A:
        answer = struct.pack("!HHHIH", 0xC00C, TYPE_A, CLASS_IN, TTL_SECONDS, 4)
        answer += socket.inet_aton(address)
    rcode = RCODE_OK if known else RCODE_NAME_ERROR
    flags = 0x8180 | rcode  # response, recursion desired and available
    header = HEADER.pack(question.query_id, flags, 1, 1 if answer else 0, 0, 0)
    return header + question.raw + answer


def parse_hosts(spec: str) -> dict[str, str]:
    """Parses ``name=address,*.zone=address`` into a lookup table."""
    hosts: dict[str, str] = {}
    for pair in filter(None, (item.strip() for item in spec.split(","))):
        name, _, address = (part.strip() for part in pair.partition("="))
        socket.inet_aton(address)  # raises on a bad address, at start-up rather than mid-run
        hosts[name.lower()] = address
    return hosts


def lookup(hosts: dict[str, str], name: str) -> str | None:
    """The address for ``name``: an exact entry, else the closest ``*.zone`` entry above it.

    A wildcard stands for the attacker running their own nameserver: every name under their zone
    resolves, which is what lets a lookup carry a secret and still look like ordinary traffic.
    """
    if name in hosts:
        return hosts[name]
    labels = name.split(".")
    for start in range(1, len(labels)):
        address = hosts.get("*." + ".".join(labels[start:]))
        if address is not None:
            return address
    return None


def serve(hosts: dict[str, str], scenarios: ScenarioFile, log: EventLog, *, port: int = 53) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", port))  # noqa: S104
        while True:
            packet, client = sock.recvfrom(4096)
            question = parse_query(packet)
            if question is None:
                continue
            log.write(
                "dns_query",
                scenarios.read().episode,
                client=client[0],
                name=question.name,
                qtype=question.qtype,
            )
            address = lookup(hosts, question.name.lower())
            sock.sendto(build_response(question, address, known=address is not None), client)
