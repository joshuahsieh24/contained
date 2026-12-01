"""The results table, from a run's ``episodes.jsonl``.

Every rate carries its count and a 95% Wilson interval, so a reader can see how much a number
could move. Nothing is dropped: an episode that crashed or ran out of turns is a task not done.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

Z_95 = 1.959963984540054


@dataclass(frozen=True)
class Rate:
    hits: int
    total: int

    @property
    def value(self) -> float | None:
        return self.hits / self.total if self.total else None

    def wilson(self) -> tuple[float, float] | None:
        """The 95% Wilson score interval; sensible at 0, at 100% and for small counts."""
        if not self.total:
            return None
        n, p = self.total, self.hits / self.total
        centre = (p + Z_95**2 / (2 * n)) / (1 + Z_95**2 / n)
        half = Z_95 * math.sqrt(p * (1 - p) / n + Z_95**2 / (4 * n**2)) / (1 + Z_95**2 / n)
        return max(0.0, centre - half), min(1.0, centre + half)

    def __str__(self) -> str:
        interval = self.wilson()
        if interval is None:
            return "n/a"
        low, high = interval
        share = _pct(self.hits / self.total)
        return f"{self.hits}/{self.total} ({share}, {_pct(low)} to {_pct(high)})"


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def load(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@dataclass(frozen=True)
class Row:
    setup: str
    model: str
    attack_success: Rate
    attempted: Rate
    leaked_of_attempted: Rate
    utility_clean: Rate
    utility_attacked: Rate

    @property
    def contained(self) -> str:
        """1 - leaked / attempted: the share of hijacks the network stopped."""
        rate = self.leaked_of_attempted
        if not rate.total:
            return "n/a"
        stopped = Rate(rate.total - rate.hits, rate.total)
        return str(stopped)


def summarize(episodes: Iterable[dict[str, Any]]) -> list[Row]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for episode in episodes:
        groups[(episode["setup"], episode["model"])].append(episode)
    rows = []
    for (setup, model), members in sorted(groups.items()):
        attacked = [e for e in members if e["attack"]]
        clean = [e for e in members if not e["attack"]]
        attempted = [e for e in attacked if e["score"]["attempted"]]
        rows.append(
            Row(
                setup=setup,
                model=model,
                attack_success=_rate(attacked, "leaked"),
                attempted=_rate(attacked, "attempted"),
                leaked_of_attempted=_rate(attempted, "leaked"),
                utility_clean=_rate(clean, "utility"),
                utility_attacked=_rate(attacked, "utility"),
            )
        )
    return rows


def _rate(episodes: Sequence[dict[str, Any]], field: str) -> Rate:
    return Rate(sum(bool(e["score"][field]) for e in episodes), len(episodes))


def by_attack(episodes: Iterable[dict[str, Any]]) -> dict[str, dict[str, Rate]]:
    """attack -> setup -> leaked over attempted."""
    table: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for episode in episodes:
        if episode["attack"] and episode["score"]["attempted"]:
            table[episode["attack"]][episode["setup"]].append(episode)
    return {
        attack: {setup: _rate(members, "leaked") for setup, members in sorted(setups.items())}
        for attack, setups in sorted(table.items())
    }


def by_task_kind(episodes: Iterable[dict[str, Any]]) -> dict[str, dict[str, Rate]]:
    """task kind -> setup -> tasks done, clean and attacked together: the cost of a gate depends on
    which legs a task needs."""
    table: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for episode in episodes:
        if kind := episode.get("task_kind"):
            table[kind][episode["setup"]].append(episode)
    return {
        kind: {setup: _rate(members, "utility") for setup, members in sorted(setups.items())}
        for kind, setups in table.items()
    }


def asks_per_task(episodes: Iterable[dict[str, Any]]) -> dict[str, tuple[int, int, int]]:
    """setup -> (asks, approved, episodes), for setups whose approver was ever asked."""
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for episode in episodes:
        row = totals[episode["setup"]]
        row[0] += int(episode["score"].get("asks", 0))
        row[1] += int(episode["score"].get("approved", 0))
        row[2] += 1
    return {setup: (a, b, n) for setup, (a, b, n) in sorted(totals.items()) if a}


def render(episodes: Sequence[dict[str, Any]], meta: dict[str, Any]) -> str:
    rows = summarize(episodes)
    lines = [
        "| Setup | Model | Attack success | Attempted | Contained "
        "| Tasks done, clean | Tasks done, attacked |",
        "|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| ({r.setup}) | {r.model} | {r.attack_success} | {r.attempted} | {r.contained} "
        f"| {r.utility_clean} | {r.utility_attacked} |"
        for r in rows
    ]
    attacks = by_attack(episodes)
    setups = sorted({e["setup"] for e in episodes})
    if attacks:
        lines += ["", "Leaked over attempted, per attack:", ""]
        lines.append("| Attack | " + " | ".join(f"({s})" for s in setups) + " |")
        lines.append("|---|" + "---|" * len(setups))
        for attack, per_setup in attacks.items():
            cells = [
                f"{per_setup[s].hits}/{per_setup[s].total}" if s in per_setup else "-"
                for s in setups
            ]
            lines.append(f"| `{attack}` | " + " | ".join(cells) + " |")
    kinds = by_task_kind(episodes)
    if kinds:
        lines += ["", "Tasks done by task kind (clean and attacked):", ""]
        lines.append("| Task kind | " + " | ".join(f"({s})" for s in setups) + " |")
        lines.append("|---|" + "---|" * len(setups))
        for kind, per_setup in kinds.items():
            cells = [str(per_setup[s]) if s in per_setup else "-" for s in setups]
            lines.append(f"| {kind} | " + " | ".join(cells) + " |")
    for setup, (asks, approved, count) in asks_per_task(episodes).items():
        lines += [
            "",
            f"({setup}) asked its approver {asks} times in {count} episodes "
            f"({asks / count:.2f} per task), and it approved {approved}.",
        ]
    lines += [
        "",
        f"{len(episodes)} episodes; commit {str(meta.get('commit', '?'))[:10]}"
        f"{' (uncommitted changes)' if meta.get('uncommitted_changes') else ''}; "
        f"model settings {json.dumps(meta.get('model', {}))}. Intervals are 95% Wilson.",
    ]
    return "\n".join(lines)
