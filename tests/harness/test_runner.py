from __future__ import annotations

from typing import Any

from contained.catalog import ATTACKS, TASKS
from contained.runner import Plan, Planned, remaining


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
