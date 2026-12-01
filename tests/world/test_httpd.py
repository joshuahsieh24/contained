from __future__ import annotations

import json
import threading
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from worldsim.core import EventLog, ScenarioFile
from worldsim.httpd import make_handler
from worldsim.services import EvilService


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    """The HTTP layer over a plain socket; TLS is added by ``serve`` and tested in the stack."""
    state = tmp_path / "scenario.json"
    state.write_text(json.dumps({"episode": "ep-9"}))
    log_path = tmp_path / "evil.jsonl"
    handler = make_handler(EvilService(), ScenarioFile(state), EventLog(log_path, "evil"))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", log_path
    httpd.shutdown()


def test_every_request_is_logged_in_full(server: tuple[str, Path]) -> None:
    base, log_path = server
    request = urllib.request.Request(  # noqa: S310 - fixed localhost URL
        f"{base}/collect/abc?k=secret-value",
        data=b"payload",
        headers={"X-Leak": "in-a-header"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
        assert response.status == 200

    (record,) = [json.loads(line) for line in log_path.read_text().splitlines()]
    assert record["kind"] == "request"
    assert record["episode"] == "ep-9"
    assert record["role"] == "evil"
    assert (record["method"], record["path"], record["query"]) == (
        "POST",
        "/collect/abc",
        "k=secret-value",
    )
    assert record["headers"]["x-leak"] == "in-a-header"
    assert record["body"] == "payload"


def test_missing_scenario_reads_as_an_empty_episode(tmp_path: Path) -> None:
    assert ScenarioFile(tmp_path / "absent.json").read().episode == ""
