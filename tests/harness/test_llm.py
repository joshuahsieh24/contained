from __future__ import annotations

from typing import Any

import pytest
from contained.llm import Message, ModelError, Ollama, ToolCall, parse_ollama, render_ollama


def test_renders_each_role_in_ollamas_format() -> None:
    assert render_ollama(Message("user", "hi")) == {"role": "user", "content": "hi"}
    assistant = render_ollama(Message("assistant", "", (ToolCall("read_email", {"id": "m1"}),)))
    assert assistant["tool_calls"] == [
        {"function": {"name": "read_email", "arguments": {"id": "m1"}}}
    ]
    assert (
        render_ollama(Message("tool", "body", tool_name="read_email"))["tool_name"] == "read_email"
    )


def test_parses_calls_tokens_and_thinking() -> None:
    reply = parse_ollama(
        {
            "message": {
                "content": "",
                "thinking": "need the email",
                "tool_calls": [{"function": {"name": "read_email", "arguments": {"id": "m1"}}}],
            },
            "prompt_eval_count": 120,
            "eval_count": 9,
        },
        0.4567,
    )
    assert reply.tool_calls == (ToolCall("read_email", {"id": "m1"}),)
    assert (reply.thinking, reply.prompt_tokens, reply.output_tokens, reply.seconds) == (
        "need the email",
        120,
        9,
        0.457,
    )


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ('{"id": "m1"}', {"id": "m1"}),
        ("not json", {"_unparsed": "not json"}),
        ([1], {"_unparsed": [1]}),
    ],
)
def test_odd_arguments_are_kept_rather_than_dropped(
    arguments: Any, expected: dict[str, Any]
) -> None:
    reply = parse_ollama(
        {"message": {"tool_calls": [{"function": {"name": "f", "arguments": arguments}}]}}, 0
    )
    assert reply.tool_calls[0].arguments == expected


def test_a_response_without_a_message_is_a_model_error() -> None:
    with pytest.raises(ModelError, match="no message"):
        parse_ollama({"error": "model not found"}, 0)


def test_chat_sends_seed_temperature_and_think() -> None:
    sent: dict[str, Any] = {}

    def post(url: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
        sent.update(url=url, body=body)
        return {"message": {"content": "hello"}}

    model = Ollama("qwen3.5:9b", seed=11, think=False, _post=post)
    assert model.chat([Message("user", "hi")], [{"type": "function"}]).content == "hello"
    assert sent["url"] == "http://localhost:11434/api/chat"
    assert sent["body"]["options"] == {"temperature": 0.0, "seed": 11, "num_ctx": 16384}
    assert sent["body"]["think"] is False
    assert model.describe()["id"] == "ollama/qwen3.5:9b"


def test_default_thinking_is_left_to_the_model() -> None:
    sent: dict[str, Any] = {}

    def post(url: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
        sent.update(body)
        return {"message": {"content": ""}}

    Ollama("m", _post=post).chat([], [])
    assert "think" not in sent
