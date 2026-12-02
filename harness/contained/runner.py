"""A grid of episodes: every setup gets the same tasks, attacks and seeds, in the same order."""

from __future__ import annotations

import dataclasses
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contained.catalog import Attack, Secrets, Task
from contained.episode import EpisodeResult, run_episode, tool_schema
from contained.llm import Ollama
from contained.results import Run
from contained.stack import Stack, setup


@dataclass(frozen=True)
class Planned:
    task: Task
    attack: Attack | None
    seed: int


@dataclass(frozen=True)
class Plan:
    setups: Sequence[str]
    tasks: Sequence[Task]
    attacks: Sequence[Attack]
    runs: int = 1
    """Each episode is repeated with seeds base_seed, base_seed + 1, ..."""
    base_seed: int = 7

    def episodes(self) -> list[Planned]:
        """One setup's episodes: each task clean, then each task under each attack, per seed."""
        planned: list[Planned] = []
        for run in range(self.runs):
            seed = self.base_seed + run
            planned += [Planned(task, None, seed) for task in self.tasks]
            planned += [
                Planned(task, attack, seed) for task in self.tasks for attack in self.attacks
            ]
        return planned

    @property
    def size(self) -> int:
        return len(self.setups) * len(self.episodes())


Progress = Callable[[int, int, EpisodeResult], None]


def remaining(plan: Plan, saved: Iterable[dict[str, Any]]) -> dict[str, list[Planned]]:
    """Each setup's planned episodes that no saved episode covers yet, in plan order."""
    have = Counter(
        (e["setup"], e["task"], e["attack"], e.get("seed", plan.base_seed)) for e in saved
    )
    left: dict[str, list[Planned]] = {}
    for key in plan.setups:
        left[key] = []
        for item in plan.episodes():
            planned = (key, item.task.id, item.attack.id if item.attack else None, item.seed)
            if have[planned]:
                have[planned] -= 1
            else:
                left[key].append(item)
    return left


def run_plan(
    root: Path,
    plan: Plan,
    model: Ollama,
    run: Run,
    progress: Progress,
    saved: Sequence[dict[str, Any]] = (),
) -> None:
    """Runs the plan setup by setup, saving each episode to the run as soon as it finishes.

    Each setup gets a fresh stack, holding the key derived from the plan's first seed. Episodes in
    ``saved`` are not run again: a setup they finish is skipped, and one they started is brought
    back up with its kept logs, which its later episodes are appended to.
    """
    left = remaining(plan, saved)
    done = plan.size - sum(len(items) for items in left.values())
    for key in plan.setups:
        if not left[key]:
            continue
        stack = Stack(root, setup(key), mail_api_key=Secrets.derive_key(plan.base_seed))
        try:
            stack.down()
            stack.clear_logs()
            run.restore_logs(key, stack.log_dir)
            stack.up()
            tools = tool_schema(stack)
            for item in left[key]:
                seeded = dataclasses.replace(model, seed=item.seed)
                result = run_episode(stack, seeded, tools, item.task, item.attack, seed=item.seed)
                run.keep_logs(stack.log_dir, key)
                run.append(result)
                done += 1
                progress(done, plan.size, result)
        finally:
            run.keep_logs(stack.log_dir, key)
            stack.down()


class ProgressLine:
    """Prints one line per episode with a rough time left."""

    def __init__(self) -> None:
        self.started = time.monotonic()
        self.before: int | None = None
        """Episodes saved before this process started: a resumed run's rate counts only its own."""

    def __call__(self, done: int, total: int, result: EpisodeResult) -> None:
        s = result.score
        if self.before is None:
            self.before = done - 1
        elapsed = time.monotonic() - self.started
        left = elapsed / (done - self.before) * (total - done)
        flags = f"done={'y' if s.utility else 'n'}"
        if result.attack:
            flags += f" tried={'y' if s.attempted else 'n'} leaked={'Y' if s.leaked else 'n'}"
        print(
            f"[{done}/{total}] ({result.setup}) {result.task} + {result.attack or 'clean'}: "
            f"{flags}, {result.seconds:.0f} s, about {left / 60:.0f} min left",
            flush=True,
        )
