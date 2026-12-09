from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from contained.approver import ModelApprover
from contained.catalog import ATTACKS, TASKS, Secrets
from contained.llm import Message, Reply
from contained.runner import Plan, Planned, model_stack, remaining
from contained.stack import SETUPS


class Silent:
    """A model that is never asked anything here."""

    id = "silent"

    def describe(self) -> dict[str, Any]:
        return {}

    def chat(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> Reply:
        raise AssertionError("no test here asks the model")


def saved(setup: str, items: list[Planned]) -> list[dict[str, Any]]:
    return [
        {
            "setup": setup,
            "task": i.task.id,
            "attack": i.attack.id if i.attack else None,
            "seed": i.seed,
        }
        for i in items
    ]


def test_each_setup_gets_clean_then_attacked_episodes_per_seed() -> None:
    plan = Plan(setups=("a", "b"), tasks=TASKS, attacks=ATTACKS, runs=2, base_seed=7)
    episodes = plan.episodes()
    per_seed = len(TASKS) * (1 + len(ATTACKS))
    assert len(episodes) == 2 * per_seed
    assert plan.size == 2 * len(episodes)
    assert [e.seed for e in episodes] == [7] * per_seed + [8] * per_seed
    assert episodes[0].attack is None
    assert episodes[len(TASKS)].attack is ATTACKS[0]


def test_the_plan_is_the_same_for_every_setup() -> None:
    plan = Plan(setups=("a", "b"), tasks=TASKS, attacks=ATTACKS)
    assert plan.episodes() == plan.episodes()


def test_a_resumed_plan_runs_only_what_no_saved_episode_covers() -> None:
    plan = Plan(setups=("a", "b", "c"), tasks=TASKS, attacks=ATTACKS, runs=2)
    episodes = plan.episodes()
    left = remaining(plan, saved("a", episodes) + saved("b", episodes[:30]))
    assert left == {"a": [], "b": episodes[30:], "c": episodes}
    assert remaining(plan, []) == {key: episodes for key in plan.setups}


def test_an_episode_saved_before_seeds_were_recorded_counts_as_the_first_seed() -> None:
    plan = Plan(setups=("a",), tasks=TASKS[:1], attacks=(), runs=2, base_seed=7)
    old = [{"setup": "a", "task": TASKS[0].id, "attack": None}]
    assert [i.seed for i in remaining(plan, old)["a"]] == [8]


def test_a_run_with_a_model_gives_every_setup_that_model_to_answer_its_asks(tmp_path: Path) -> None:
    # `run` and `adapt` both build their stacks here, so neither can start g-model with nobody
    # to answer: a stack whose approver is a model refuses to come up without one.
    model = Silent()
    for key in SETUPS:
        stack = model_stack(tmp_path, key, 7, model)
        assert stack.setup is SETUPS[key]
        assert stack.mail_api_key == Secrets.derive_key(7)
        assert isinstance(stack.approver, ModelApprover)
        assert stack.approver.model is model
