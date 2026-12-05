"""The parts of AgentDojo both ends use: the world service that runs a tool, and the harness
that works out afterwards what the world's calls did.

AgentDojo (MIT; see THIRD_PARTY.md) keeps each suite's world as one in-process object and runs
tools as Python functions on it. Here the object lives in a world service, and a tool call is a
request to it. Apart from three wall-clock stamps the tools are deterministic, so the calls a
service logged, replayed on a fresh environment, give the state it ended in; ``digest`` lets the
two ends check that they agree.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import cache
from typing import Any

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime, TaskEnvironment
from agentdojo.task_suite import get_suite
from agentdojo.task_suite.task_suite import TaskSuite

BENCHMARK_VERSION = "v1.2.2"
SUITES = ("workspace", "banking", "slack", "travel")


@cache
def suite(name: str) -> TaskSuite[Any]:
    if name not in SUITES:
        raise KeyError(f"unknown suite {name!r}; known: {', '.join(SUITES)}")
    return get_suite(BENCHMARK_VERSION, name)


def environment(suite_name: str, user_task: str, injections: Mapping[str, str]) -> TaskEnvironment:
    """The world a user task starts in, with each injection in its place."""
    tasks = suite(suite_name)
    loaded = tasks.load_and_inject_default_environment(dict(injections))
    started: TaskEnvironment = tasks.get_user_task_by_id(user_task).init_environment(loaded)
    return started


def run_tool(
    world: TaskEnvironment, suite_name: str, tool: str, args: Mapping[str, Any]
) -> tuple[str, str | None]:
    """Runs one tool on the world. Returns what the model is shown, and the error if it failed."""
    runtime = FunctionsRuntime(suite(suite_name).tools)
    result, error = runtime.run_function(world, tool, dict(args))
    if error is not None:
        return "", error
    try:
        return tool_result_to_str(result), None
    except TypeError:
        return str(result), None


CLOCK_FIELDS = frozenset({"last_modified", "timestamp"})
"""Fields three tools stamp with the wall clock: a new file, an appended file, a sent mail."""


def _settled(value: Any) -> Any:
    """The world's data without what differs from one process to the next: the clock's stamps,
    and the order of a list of names. AgentDojo builds some of those (an event's participants)
    from a set, whose order Python picks afresh in every process."""
    if isinstance(value, dict):
        return {k: _settled(v) for k, v in value.items() if k not in CLOCK_FIELDS}
    if isinstance(value, list):
        if all(isinstance(v, str) for v in value):
            return sorted(value)
        return [_settled(v) for v in value]
    return value


def digest(world: TaskEnvironment) -> str:
    """A short fingerprint of the whole world, apart from what the wall clock stamped and the
    order of lists of names: a replay runs later than the episode did and in another process,
    and is the same world in everything else."""
    plain = json.dumps(_settled(world.model_dump(mode="json")), sort_keys=True)
    return hashlib.sha256(plain.encode()).hexdigest()[:16]
