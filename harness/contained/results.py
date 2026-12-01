"""A run's folder: ``meta.json`` (what produced it), ``episodes.jsonl``, and the raw logs."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contained.episode import EpisodeResult


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip()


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
        (path / "meta.json").write_text(json.dumps({**provenance, **meta}, indent=2) + "\n")
        return cls(path)

    def append(self, result: EpisodeResult) -> None:
        with (self.path / "episodes.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result.to_json()) + "\n")

    def keep_logs(self, log_dir: Path, setup: str) -> None:
        """Copies the world's and the proxy's raw logs, so every score can be checked by hand."""
        target = self.path / "logs" / setup
        target.mkdir(parents=True, exist_ok=True)
        for log in log_dir.glob("*.jsonl"):
            shutil.copy2(log, target / log.name)
