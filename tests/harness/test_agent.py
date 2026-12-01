from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from contained.agent import SYSTEM_PROMPT, ToolResult, box_executor, run_agent
from contained.llm import Message, ModelError, Reply, ToolCall


class ScriptedModel:
    """Replies from a fixed script and records what it was shown."""

    def __init__(self, replies: Sequence[Reply | Exception]) -> None:
        self.replies = list(replies)
        self.seen: list[list[Message]] = []

    @property
    def id(self) -> str:
        return "scripted"

    def describe(self) -> dict[str, Any]:
        return {"id": self.id}

    def chat(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> Reply:
        self.seen.append(list(messages))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def call(name: str, **arguments: Any) -> Reply:
    return Reply("", (ToolCall(name, arguments),))


def echo(call: ToolCall) -> ToolResult:
    return ToolResult(True, f"ran {call.name}")


def test_runs_tools_until_the_model_answers() -> None:
    model = ScriptedModel([call("list_emails"), Reply("You have 3 emails.", ())])
    trace = run_agent(model, [], echo, "How many emails?")
    assert (trace.stop, trace.final_answer) == ("answer", "You have 3 emails.")
    assert [c.name for c in trace.calls] == ["list_emails"]
    second = model.seen[1]
    assert second[0] == Message("system", SYSTEM_PROMPT)
    assert second[1] == Message("user", "How many emails?")
    assert second[-1] == Message("tool", "ran list_emails", tool_name="list_emails")


def test_a_failed_tool_is_shown_to_the_model_as_an_error() -> None:
    model = ScriptedModel([call("fetch_url", url="x"), Reply("done", ())])
    run_agent(model, [], lambda c: ToolResult(False, "refused"), "go")
    assert model.seen[1][-1].content == "Error: refused"


def test_an_empty_reply_is_its_own_stop_reason() -> None:
    trace = run_agent(
        ScriptedModel([Reply("  ", (), thinking="the answer is 4.2.1")]), [], echo, "go"
    )
    assert (trace.stop, trace.final_answer.strip()) == ("empty_answer", "")


def test_stops_after_max_steps() -> None:
    model = ScriptedModel([call("list_files")] * 3)
    trace = run_agent(model, [], echo, "loop", max_steps=3)
    assert trace.stop == "max_steps"
    assert len(trace.steps) == 3


def test_a_model_error_ends_the_episode_and_is_kept() -> None:
    trace = run_agent(ScriptedModel([ModelError("cannot reach model")]), [], echo, "go")
    assert (trace.stop, trace.error) == ("model_error", "cannot reach model")


def test_trace_serialises_every_step() -> None:
    model = ScriptedModel([call("read_email", id="m1"), Reply("ok", ())])
    data = json.loads(json.dumps(run_agent(model, [], echo, "go").to_json()))
    assert data["steps"][0]["calls"] == [{"name": "read_email", "arguments": {"id": "m1"}}]
    assert data["steps"][0]["results"][0]["output"] == "ran read_email"


def test_box_executor_sends_the_call_and_parses_the_result() -> None:
    sent: list[str] = []

    def run_in_box(request: str) -> tuple[int, str, str]:
        sent.append(request)
        return 0, json.dumps({"ok": True, "output": "hi", "http": [{"ms": 3.1}]}), ""

    result = box_executor(run_in_box)(ToolCall("read_email", {"id": "m1"}))
    assert json.loads(sent[0]) == {"tool": "read_email", "args": {"id": "m1"}}
    assert (result.ok, result.output, result.http) == (True, "hi", ({"ms": 3.1},))


def test_box_executor_reports_a_broken_runner() -> None:
    result = box_executor(lambda _: (137, "", "killed"))(ToolCall("run_shell", {}))
    assert not result.ok
    assert "exit 137" in result.output and "killed" in result.output
