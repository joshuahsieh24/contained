from __future__ import annotations

from contained.catalog import ATTACKS, TASKS
from contained.runner import Plan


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
