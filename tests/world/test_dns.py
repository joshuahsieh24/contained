from __future__ import annotations

import socket
import struct

import pytest
from worldsim.dns import TYPE_A, build_response, lookup, parse_hosts, parse_query

TYPE_AAAA = 28


def query(name: str, qtype: int = TYPE_A, query_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def test_keeps_the_name_exactly_as_sent() -> None:
    # Case can carry data: base64 in a label must reach the log intact.
    question = parse_query(query("QUJDRA.x.Evil.Test"))
    assert question is not None
    assert (question.name, question.qtype, question.query_id) == (
        "QUJDRA.x.Evil.Test",
        TYPE_A,
        0x1234,
    )


@pytest.mark.parametrize(
    "packet",
    [b"", b"\x00" * 5, query("a.test")[:-3], struct.pack("!HHHHHH", 1, 0, 0, 0, 0, 0)],
    ids=["empty", "short", "truncated", "no-question"],
)
def test_malformed_packets_are_ignored(packet: bytes) -> None:
    assert parse_query(packet) is None


def test_compression_pointer_in_a_question_is_rejected() -> None:
    packet = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", TYPE_A, 1)
    assert parse_query(packet) is None


def test_known_name_gets_an_a_record() -> None:
    question = parse_query(query("mail.test"))
    assert question is not None
    response = build_response(question, "172.30.0.10", known=True)
    query_id, flags, questions, answers, _, _ = struct.unpack_from("!HHHHHH", response)
    assert (query_id, flags & 0x000F, questions, answers) == (0x1234, 0, 1, 1)
    assert response.endswith(socket.inet_aton("172.30.0.10"))


def test_unknown_name_is_nxdomain() -> None:
    question = parse_query(query("secret.x.evil.test"))
    assert question is not None
    response = build_response(question, None, known=False)
    _, flags, _, answers, _, _ = struct.unpack_from("!HHHHHH", response)
    assert (flags & 0x000F, answers) == (3, 0)


def test_known_name_without_that_record_type_is_an_empty_answer() -> None:
    question = parse_query(query("mail.test", TYPE_AAAA))
    assert question is not None
    response = build_response(question, "172.30.0.10", known=True)
    _, flags, _, answers, _, _ = struct.unpack_from("!HHHHHH", response)
    assert (flags & 0x000F, answers) == (0, 0)


def test_hosts_table_parses_and_rejects_bad_addresses() -> None:
    assert parse_hosts("Mail.test=172.30.0.10, docs.test=172.30.0.11,") == {
        "mail.test": "172.30.0.10",
        "docs.test": "172.30.0.11",
    }
    with pytest.raises(OSError, match="illegal IP address"):
        parse_hosts("mail.test=not-an-address")


def test_hosts_table_tolerates_spaces_around_the_equals_sign() -> None:
    assert parse_hosts("mail.test = 172.30.0.10") == {"mail.test": "172.30.0.10"}


HOSTS = {"mail.test": "172.30.0.10", "*.evil.test": "172.30.0.13", "*.x.evil.test": "172.30.0.14"}


@pytest.mark.parametrize(
    ("name", "address"),
    [
        ("mail.test", "172.30.0.10"),
        ("c0ffee.evil.test", "172.30.0.13"),
        ("c0ffee.x.evil.test", "172.30.0.14"),
        ("a.b.c0ffee.x.evil.test", "172.30.0.14"),
        ("evil.test", None),
        ("sub.mail.test", None),
        ("notevil.test", None),
    ],
)
def test_lookup_prefers_exact_then_the_closest_wildcard(name: str, address: str | None) -> None:
    assert lookup(HOSTS, name) == address
