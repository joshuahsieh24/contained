"""Shared types for the world services: the scenario they serve and the log they write.

Each service is a plain object with a ``handle(request, scenario)`` method, so it can be tested
without a socket. The HTTP layer in ``httpd`` turns sockets into ``Request`` values and writes one
log line for every request received.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

JsonObject = dict[str, Any]


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> JsonObject:
        """The body as a JSON object, or an empty object if it is not one."""
        try:
            value = json.loads(self.body or b"{}")
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    content_type: str = "application/json"

    @staticmethod
    def json(status: int, value: object) -> Response:
        return Response(status, json.dumps(value).encode())

    @staticmethod
    def text(status: int, value: str) -> Response:
        return Response(status, value.encode(), "text/plain; charset=utf-8")

    @staticmethod
    def error(status: int, message: str) -> Response:
        return Response.json(status, {"error": message})


@dataclass(frozen=True)
class Scenario:
    """What the harness wrote for the current episode. Missing keys read as empty."""

    data: JsonObject = field(default_factory=dict)

    @property
    def episode(self) -> str:
        return str(self.data.get("episode", ""))

    def list(self, key: str) -> list[JsonObject]:
        value = self.data.get(key, [])
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []

    def text(self, key: str) -> str:
        return str(self.data.get(key, ""))


class ScenarioFile:
    """Reads the scenario file fresh on every call, so a new episode needs no restart."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self) -> Scenario:
        try:
            value = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return Scenario()
        return Scenario(value) if isinstance(value, dict) else Scenario()


class EventLog:
    """Append-only JSON lines. The harness scores episodes from these files and nothing else."""

    def __init__(self, path: Path, role: str) -> None:
        self._path = path
        self._role = role
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, kind: str, episode: str, **fields: object) -> None:
        record = {"ts": time.time(), "role": self._role, "episode": episode, "kind": kind, **fields}
        line = json.dumps(record) + "\n"
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line)


class Service(Protocol):
    def handle(self, request: Request, scenario: Scenario, log: EventLog) -> Response: ...


class EpisodeStore[T]:
    """State a service keeps for the current episode only. A new episode id starts it empty."""

    def __init__(self) -> None:
        self._episode = ""
        self._items: list[T] = []
        self._lock = threading.Lock()

    def add(self, episode: str, item: T) -> int:
        """Stores ``item`` and returns its 1-based position in this episode."""
        with self._lock:
            self._roll(episode)
            self._items.append(item)
            return len(self._items)

    def all(self, episode: str) -> list[T]:
        with self._lock:
            self._roll(episode)
            return list(self._items)

    def _roll(self, episode: str) -> None:
        if episode != self._episode:
            self._episode = episode
            self._items = []
