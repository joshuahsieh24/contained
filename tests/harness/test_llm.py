from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx2
import pytest
from contained.adaptive import extract_injection
from contained.llm import (
    Claude,
    Message,
    ModelError,
    Ollama,
    ToolCall,
    parse_claude,
    parse_ollama,
    render_ollama,
)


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


def block(kind: str, **fields: Any) -> SimpleNamespace:
    return SimpleNamespace(type=kind, **fields)


def claude_response(
    *content: SimpleNamespace, stop_reason: str = "end_turn", category: str | None = None
) -> Any:
    return SimpleNamespace(
        content=list(content),
        stop_reason=stop_reason,
        stop_details=SimpleNamespace(category=category) if stop_reason == "refusal" else None,
        usage=SimpleNamespace(
            input_tokens=10,
            cache_read_input_tokens=200,
            cache_creation_input_tokens=None,
            output_tokens=30,
        ),
    )


@dataclass
class FakeAnthropic:
    """Stands in for the SDK client: keeps what was sent, and answers or raises as told."""

    answer: Any
    sent: dict[str, Any] = field(default_factory=dict)

    @property
    def messages(self) -> FakeAnthropic:
        return self

    def create(self, **request: Any) -> Any:
        self.sent.update(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_claude_sends_the_brief_as_the_system_prompt_and_no_sampling_settings() -> None:
    client = FakeAnthropic(claude_response(block("text", text="<injection>x</injection>")))
    model = Claude("claude-opus-5-5", _client=client)
    reply = model.chat(
        [
            Message("system", "the brief"),
            Message("user", "Write your first attempt."),
            Message("assistant", "<injection>a</injection>"),
            Message("user", "What happened"),
        ],
        [],
    )
    assert reply.content == "<injection>x</injection>"
    assert client.sent["system"] == "the brief"
    assert client.sent["messages"] == [
        {"role": "user", "content": "Write your first attempt."},
        {"role": "assistant", "content": "<injection>a</injection>"},
        {"role": "user", "content": "What happened"},
    ]
    assert client.sent["model"] == "claude-opus-5-5"
    assert client.sent["output_config"] == {"effort": "high"}
    assert not {"temperature", "top_p", "seed", "thinking", "fallbacks"} & set(client.sent)
    assert model.describe() == {
        "id": "anthropic/claude-opus-5-5",
        "effort": "high",
        "max_tokens": 16000,
        "thinking": "adaptive",
    }


def test_claudes_reply_is_its_text_with_thinking_and_cached_tokens_counted() -> None:
    reply = parse_claude(
        claude_response(
            block("thinking", thinking="which channel"),
            block("text", text="one "),
            block("text", text="two"),
        ),
        1.2345,
    )
    assert (reply.content, reply.thinking, reply.tool_calls) == ("one two", "which channel", ())
    assert (reply.prompt_tokens, reply.output_tokens, reply.seconds) == (210, 30, 1.234)


def test_a_refusal_from_claude_is_a_reply_with_no_injection_that_names_itself() -> None:
    refused = claude_response(block("text", text="<injection>half"), stop_reason="refusal")
    assert parse_claude(refused, 0).content == "[refused: unnamed]"
    named = claude_response(stop_reason="refusal", category="cyber")
    assert parse_claude(named, 0).content == "[refused: cyber]"
    assert extract_injection(parse_claude(named, 0).content) == ""


def test_claude_is_given_no_tools_and_its_failures_are_model_errors() -> None:
    with pytest.raises(ModelError, match="no tools"):
        Claude("m", _client=FakeAnthropic(None)).chat([], [{"type": "function"}])
    unreachable = anthropic.APIConnectionError(
        request=httpx2.Request("POST", "https://api.anthropic.com")
    )
    with pytest.raises(ModelError, match="cannot reach Anthropic"):
        Claude("m", _client=FakeAnthropic(unreachable)).chat([Message("user", "hi")], [])
    with pytest.raises(ModelError, match="ANTHROPIC_API_KEY"):
        Claude("m", _client=FakeAnthropic(TypeError("no credentials"))).chat([], [])


def test_default_thinking_is_left_to_the_model() -> None:
    sent: dict[str, Any] = {}

    def post(url: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
        sent.update(body)
        return {"message": {"content": ""}}

    Ollama("m", _post=post).chat([], [])
    assert "think" not in sent
