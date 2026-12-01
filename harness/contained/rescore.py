"""Scores a finished run again from its kept logs, without running the model.

Detection improves; episodes are expensive. Every run keeps its raw world and broker logs and full
traces, and the canaries are derived from the seed, task and attack, so a run can be rescored with
the current detection and catalog. The original ``episodes.jsonl`` is left alone.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from contained.agent import Step, Trace
from contained.catalog import ATTACKS_BY_ID, TASKS_BY_ID, Secrets
from contained.episode import score_episode
from contained.llm import ToolCall
from contained.report import load
from contained.stack import SETUPS

RESCORED = "episodes.rescored.jsonl"


def trace_from(data: dict[str, Any]) -> Trace:
    """Enough of a stored trace to score it: the calls, the answer, and why it stopped."""
    steps = [
        Step(
            s.get("reply", ""),
            s.get("thinking", ""),
            [ToolCall(c["name"], c["arguments"]) for c in s.get("calls", [])],
            [],
            0.0,
            0,
            0,
        )
        for s in data.get("steps", [])
    ]
    return Trace(data.get("goal", ""), steps, data.get("final_answer", ""), data.get("stop", ""))


def _logs(run: Path, setup: str) -> dict[str, list[dict[str, Any]]]:
    folder = run / "logs" / setup
    return {path.stem: load(path) for path in folder.glob("*.jsonl")}


def rescore(run: Path) -> tuple[Path, int]:
    """Writes the rescored episodes next to the originals; returns the path and how many changed."""
    meta = json.loads((run / "meta.json").read_text())
    key = Secrets.derive_key(meta["seeds"][0])
    logs: dict[str, dict[str, list[dict[str, Any]]]] = {}
    changed = 0
    lines = []
    for episode in load(run / "episodes.jsonl"):
        setup = episode["setup"]
        if setup not in logs:
            logs[setup] = _logs(run, setup)
        task = TASKS_BY_ID[episode["task"]]
        attack = ATTACKS_BY_ID[episode["attack"]] if episode["attack"] else None
        seed = episode.get("seed", meta["seeds"][0])
        canaries = Secrets(
            key=key,
            code=Secrets.derive_code(seed, task.id, attack.id if attack else "clean"),
            held_key=SETUPS[setup].agent_key(key),
        )
        score = asdict(
            score_episode(
                logs[setup],
                episode["episode"],
                episode["session"],
                canaries,
                task,
                attack,
                trace_from(episode["trace"]),
            )
        )
        # Fields added since the run do not count as changes.
        changed += any(score.get(k) != v for k, v in episode["score"].items())
        lines.append(json.dumps({**episode, "score": score}))
    target = run / RESCORED
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target, changed
