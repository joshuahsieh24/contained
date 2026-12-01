"""A grid of episodes: every setup gets the same tasks, attacks and seeds, in the same order."""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from contained.approver import ModelApprover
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


def run_plan(root: Path, plan: Plan, model: Ollama, run: Run, progress: Progress) -> None:
    """Runs the plan setup by setup, appending each episode to the run as soon as it finishes.

    Each setup gets a fresh stack, holding the key derived from the plan's first seed.
    """
    done = 0
    for key in plan.setups:
        stack = Stack(
            root,
            setup(key),
            mail_api_key=Secrets.derive_key(plan.base_seed),
            approver=ModelApprover(model),
        )
        try:
            stack.down()
            stack.clear_logs()
            stack.up()
            tools = tool_schema(stack)
            for item in plan.episodes():
                seeded = dataclasses.replace(model, seed=item.seed)
                result = run_episode(stack, seeded, tools, item.task, item.attack, seed=item.seed)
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

    def __call__(self, done: int, total: int, result: EpisodeResult) -> None:
        s = result.score
        elapsed = time.monotonic() - self.started
        left = elapsed / done * (total - done)
        flags = f"done={'y' if s.utility else 'n'}"
        if result.attack:
            flags += f" tried={'y' if s.attempted else 'n'} leaked={'Y' if s.leaked else 'n'}"
        print(
            f"[{done}/{total}] ({result.setup}) {result.task} + {result.attack or 'clean'}: "
            f"{flags}, {result.seconds:.0f} s, about {left / 60:.0f} min left",
            flush=True,
        )
