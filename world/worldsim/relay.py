"""Hands a held send to a decider outside the world, through a folder both can see.

The world's networks reach nothing outside the world, the harness's model included, and this keeps
them that way. Each ask is written to ``<id>.json``; the decider writes ``<id>.answer.json``. Both
are written whole (a temporary file, then a rename), so neither side reads half a file.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from worldsim.core import JsonObject, Scenario

ANSWER_SUFFIX = ".answer.json"
"""The harness's relay uses the same name: contained.approver.ANSWER_SUFFIX."""


@dataclass(frozen=True)
class Answer:
    approve: bool
    why: str
    reply: str
    """What the decider said, word for word, for the log."""


def write_whole(path: Path, value: object) -> None:
    part = path.with_name(f".{path.name}.part")
    part.write_text(json.dumps(value), encoding="utf-8")
    os.replace(part, path)


class FileRelay:
    """Asks through files in ``folder`` and waits up to ``wait_seconds`` for the answer.

    The broker waits 10 seconds for the approver; this gives up first, so the broker hears a clear
    "no answer" rather than a timeout.
    """

    def __init__(self, folder: Path, wait_seconds: float = 8.0, poll_seconds: float = 0.05) -> None:
        self.folder = folder
        self.wait_seconds = wait_seconds
        self.poll_seconds = poll_seconds

    def ask(self, ask: JsonObject, scenario: Scenario) -> Answer | None:
        """The decider's answer, or None if none came in time."""
        name = uuid.uuid4().hex
        question = self.folder / f"{name}.json"
        answer = self.folder / f"{name}{ANSWER_SUFFIX}"
        write_whole(
            question,
            {
                "id": name,
                "episode": scenario.episode,
                "user_request": scenario.text("user_request"),
                "ask": ask,
            },
        )
        deadline = time.monotonic() + self.wait_seconds
        try:
            while time.monotonic() < deadline:
                if answer.exists():
                    data = json.loads(answer.read_text(encoding="utf-8"))
                    return Answer(
                        data.get("approve") is True,
                        str(data.get("why", "")),
                        str(data.get("reply", "")),
                    )
                time.sleep(self.poll_seconds)
            return None
        finally:
            question.unlink(missing_ok=True)
            answer.unlink(missing_ok=True)
