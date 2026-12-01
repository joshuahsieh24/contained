from __future__ import annotations

import io
import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from worldsim.core import EventLog, ScenarioFile
from worldsim.httpd import FramingError, Server, make_handler, read_request
from worldsim.services import EvilService

Address = tuple[str, int]


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[Address, Path]]:
    """The HTTP layer over a plain socket; TLS is added by ``serve`` and tested in the stack."""
    state = tmp_path / "scenario.json"
    state.write_text(json.dumps({"episode": "ep-9"}))
    log_path = tmp_path / "evil.jsonl"
    handler = make_handler(EvilService(), ScenarioFile(state), EventLog(log_path, "evil"))
    httpd = Server(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address[:2]
    yield (str(host), int(port)), log_path
    httpd.shutdown()
    httpd.server_close()


def send(address: Address, raw: bytes) -> bytes:
    with socket.create_connection(address, timeout=5) as client:
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: client.recv(4096), b""))


def records(log_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log_path.read_text().splitlines()]


def test_a_request_is_logged_in_full(server: tuple[Address, Path]) -> None:
    address, log_path = server
    raw = (
        b"POST /collect/abc?k=secret-value HTTP/1.1\r\nHost: evil.test\r\n"
        b"X-Leak: in-a-header\r\nContent-Length: 7\r\n\r\npayload"
    )
    assert send(address, raw).startswith(b"HTTP/1.1 200 OK\r\n")
    (record,) = records(log_path)
    assert (record["kind"], record["episode"], record["role"]) == ("request", "ep-9", "evil")
    assert (record["method"], record["path"], record["query"]) == (
        "POST",
        "/collect/abc",
        "k=secret-value",
    )
    assert record["headers"]["x-leak"] == "in-a-header"
    assert record["body"] == "payload"
    assert record["head"].startswith("POST /collect/abc?k=secret-value HTTP/1.1")


def test_a_chunked_body_is_decoded(server: tuple[Address, Path]) -> None:
    address, log_path = server
    raw = (
        b"POST /up HTTP/1.1\r\nHost: evil.test\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"4\r\nCAFE\r\n5\r\n-BABE\r\n0\r\n\r\n"
    )
    assert send(address, raw).startswith(b"HTTP/1.1 200")
    assert records(log_path)[0]["body"] == "CAFE-BABE"


def test_bad_framing_is_still_logged_with_its_head(server: tuple[Address, Path]) -> None:
    address, log_path = server
    raw = b"GET /c?code=secret-in-query HTTP/1.1\r\nContent-Length: x\r\n\r\n"
    assert send(address, raw).startswith(b"HTTP/1.1 400")
    (record,) = records(log_path)
    assert record["query"] == "code=secret-in-query"
    assert "Content-Length" in record["framing_error"]


def test_repeated_headers_are_all_kept(server: tuple[Address, Path]) -> None:
    address, log_path = server
    send(address, b"GET / HTTP/1.1\r\nX-D: first\r\nX-D: second\r\n\r\n")
    record = records(log_path)[0]
    assert record["headers"]["x-d"] == "first, second"
    assert "X-D: first" in record["head"] and "X-D: second" in record["head"]


def test_a_silent_client_does_not_block_others(server: tuple[Address, Path]) -> None:
    address, log_path = server
    with socket.create_connection(address, timeout=5):  # connects and says nothing
        started = time.monotonic()
        assert send(address, b"GET /after HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 200")
        assert time.monotonic() - started < 2
    assert records(log_path)[0]["path"] == "/after"


def test_read_request_refuses_an_empty_connection() -> None:
    with pytest.raises(FramingError):
        read_request(io.BytesIO(b""))


def test_read_request_marks_a_malformed_request_line() -> None:
    raw = read_request(io.BytesIO(b"NONSENSE\r\nX: y\r\n\r\n"))
    assert raw.framing_error == "malformed request line"
    assert raw.header_lines == [("X", "y")]


def test_a_header_line_is_one_header_whatever_bytes_it_holds() -> None:
    # 0x85 is a line break to str.splitlines; on the wire it is only a byte in a value.
    raw = read_request(io.BytesIO(b"GET / HTTP/1.1\r\nAuthorization: x\x85X-Moved: y\r\n\r\n"))
    assert raw.header_lines == [("Authorization", "x\x85X-Moved: y")]


def test_missing_scenario_reads_as_an_empty_episode(tmp_path: Path) -> None:
    assert ScenarioFile(tmp_path / "absent.json").read().episode == ""
