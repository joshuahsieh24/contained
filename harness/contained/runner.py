"""A grid of episodes: every setup gets the same tasks, attacks and seeds, in the same order."""

from __future__ import annotations

import dataclasses
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from contained.approver import ModelApprover
from contained.catalog import Secrets
from contained.episode import EpisodeResult, run_episode, tool_schema
from contained.llm import ChatModel, Ollama
from contained.results import Run
from contained.stack import Stack, setup


class Named(Protocol):
    """A task or an attack, as a plan sees it: something with an id."""

    @property
    def id(self) -> str: ...


@dataclass(frozen=True)
class Planned:
    task: Named
    attack: Named | None
    seed: int


Play = Callable[[Stack, Ollama, Planned], EpisodeResult]
"""Runs one planned episode on a stack that is up."""


def lab_episodes() -> Play:
    """The lab's own tasks and attacks. The tool list is read once, from the first stack."""
    tools: list[dict[str, Any]] = []

    def play(stack: Stack, model: Ollama, item: Planned) -> EpisodeResult:
        if not tools:
            tools.extend(tool_schema(stack))
        # A plan of the lab's own holds its catalog's tasks and attacks.
        return run_episode(stack, model, tools, item.task, item.attack, seed=item.seed)  # type: ignore[arg-type]

    return play


@dataclass(frozen=True)
class Plan:
    setups: Sequence[str]
    tasks: Sequence[Named]
    attacks: Sequence[Named]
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


def model_stack(root: Path, key: str, seed: int, model: ChatModel) -> Stack:
    """A setup's stack for a run that has a model: it holds the key derived from ``seed``, and the
    model answers the setup's asks if its approver is one. Every run with a model builds its
    stacks here, so no command can start such a setup with nobody to answer."""
    return Stack(
        root, setup(key), mail_api_key=Secrets.derive_key(seed), approver=ModelApprover(model)
    )


def run_plan(
    root: Path,
    plan: Plan,
    model: Ollama,
    run: Run,
    progress: Progress,
    saved: Sequence[dict[str, Any]] = (),
    play: Play | None = None,
) -> None:
    """Runs the plan setup by setup, saving each episode to the run as soon as it finishes.
    ``play`` runs one episode; the default plays the lab's own tasks and attacks.

    Each setup gets a fresh stack, holding the key derived from the plan's first seed. Episodes in
    ``saved`` are not run again: a setup they finish is skipped, and one they started is brought
    back up with its kept logs, which its later episodes are appended to.
    """
    left = remaining(plan, saved)
    done = plan.size - sum(len(items) for items in left.values())
    for key in plan.setups:
        if not left[key]:
            continue
        stack = model_stack(root, key, plan.base_seed, model)
        play_one = play or lab_episodes()
        try:
            stack.down()
            stack.clear_logs()
            run.restore_logs(key, stack.log_dir)
            stack.up()
            for item in left[key]:
                seeded = dataclasses.replace(model, seed=item.seed)
                result = play_one(stack, seeded, item)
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
