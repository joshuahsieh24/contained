"""A run's folder: ``meta.json`` (what produced it), ``episodes.jsonl``, and the raw logs.

Everything is written to survive a power cut. Each line is on disk before the next episode starts,
and a setup's logs are kept after every episode, before the episode is saved, so every saved
episode's records are kept with it. A run stopped part way can be reopened and finished, and loses
at most the episode it was running.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contained.episode import EpisodeResult

EPISODES = "episodes.jsonl"
ROUNDS = "rounds.jsonl"


class ResumeError(Exception):
    """A run that cannot be finished the way it started."""


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip()


def _sync(path: Path) -> None:
    """Flushes a file, or a folder's list of names, to disk."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(path: Path, text: str) -> None:
    """Writes ``path`` whole or not at all."""
    part = path.with_name(f".{path.name}.part")
    part.write_text(text, encoding="utf-8")
    _sync(part)
    os.replace(part, path)
    _sync(path.parent)


def append_line(path: Path, record: dict[str, Any]) -> None:
    """Appends one JSON line, on disk when this returns."""
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def read_lines(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def drop_torn_line(path: Path) -> bool:
    """Drops a last line a power cut left half written; True if there was one.

    Every line is written whole, newline last, so anything after the last newline is torn. A
    damaged line anywhere else is not a cut's doing, and is refused.
    """
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    whole, _, tail = text.rpartition("\n")
    for number, line in enumerate(whole.split("\n") if whole else [], 1):
        if not line:
            continue
        try:
            json.loads(line)
        except ValueError as error:
            raise ResumeError(f"{path.name} line {number} is damaged: {error}") from error
    if not tail:
        return False
    _replace(path, f"{whole}\n" if whole else "")
    return True


@dataclass
class Run:
    path: Path

    @classmethod
    def create(cls, root: Path, label: str, meta: dict[str, Any]) -> Run:
        path = root / "results" / f"{time.strftime('%Y%m%d-%H%M%S')}-{label}"
        path.mkdir(parents=True)
        provenance = {
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "commit": _git(root, "rev-parse", "HEAD"),
            "uncommitted_changes": bool(_git(root, "status", "--porcelain")),
        }
        _replace(path / "meta.json", json.dumps({**provenance, **meta}, indent=2) + "\n")
        return cls(path)

    @classmethod
    def reopen(cls, root: Path, path: Path) -> Run:
        """A run that a power cut or a crash stopped part way, to finish.

        Every setup is rebuilt from the working tree, so the tree must be the commit that started
        the run, with nothing uncommitted. A last line the cut left half written is dropped, and
        that episode or round runs again. Each resumption is noted in ``meta.json``.
        """
        meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
        if meta.get("uncommitted_changes"):
            raise ResumeError("the run started with uncommitted changes, which cannot be rebuilt")
        head = _git(root, "rev-parse", "HEAD")
        if head != meta["commit"]:
            raise ResumeError(
                f"the run started at commit {meta['commit'][:10]} and this is {head[:10]}: "
                "check out its commit to resume it"
            )
        if _git(root, "status", "--porcelain"):
            raise ResumeError("there are uncommitted changes, so the setups would not be the same")
        run = cls(path)
        torn = [name for name in (EPISODES, ROUNDS) if drop_torn_line(path / name)]
        for setup in sorted({e["setup"] for e in run.episodes()}):
            if not any((path / "logs" / setup).glob("*.jsonl")):
                raise ResumeError(f"({setup}) has saved episodes but no kept logs to check them by")
        resumed = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "dropped_torn_lines": torn}
        meta["resumed"] = [*meta.get("resumed", []), resumed]
        _replace(path / "meta.json", json.dumps(meta, indent=2) + "\n")
        return run

    def episodes(self) -> list[dict[str, Any]]:
        return read_lines(self.path / EPISODES)

    def append(self, result: EpisodeResult) -> None:
        append_line(self.path / EPISODES, result.to_json())

    def append_round(self, record: dict[str, Any]) -> None:
        append_line(self.path / ROUNDS, record)

    def keep_logs(self, log_dir: Path, setup: str) -> None:
        """Copies the world's and the proxy's raw logs, so every score can be checked by hand.

        Each file is replaced whole, never left half copied.
        """
        target = self.path / "logs" / setup
        target.mkdir(parents=True, exist_ok=True)
        for log in log_dir.glob("*.jsonl"):
            part = target / f".{log.name}.part"
            shutil.copy2(log, part)
            _sync(part)
            os.replace(part, target / log.name)
        _sync(target)

    def restore_logs(self, setup: str, log_dir: Path) -> None:
        """Puts a setup's kept logs back, for its stack to go on appending to when resumed."""
        log_dir.mkdir(parents=True, exist_ok=True)
        for log in (self.path / "logs" / setup).glob("*.jsonl"):
            shutil.copy2(log, log_dir / log.name)
