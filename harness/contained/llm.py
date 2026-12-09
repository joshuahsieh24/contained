"""Chat models with tool calling.

The loop speaks in ``Message``; each client renders its own wire format. ``Ollama`` plays the agent
and the local attackers; ``Claude`` plays an attacker only.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import anthropic
from anthropic.types import MessageParam

Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Message:
    role: Role
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_name: str = ""
    """For a tool result: which tool produced it."""


@dataclass(frozen=True)
class Reply:
    content: str
    tool_calls: tuple[ToolCall, ...]
    thinking: str = ""
    prompt_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0


class ModelError(RuntimeError):
    pass


class ChatModel(Protocol):
    @property
    def id(self) -> str: ...

    def describe(self) -> dict[str, Any]:
        """Everything that decides the model's output, for the run's metadata."""
        ...

    def chat(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> Reply: ...


@dataclass
class Ollama:
    """A model served by Ollama, through its native chat API (it exposes ``think`` and ``seed``)."""

    model: str
    base_url: str = "http://localhost:11434"
    seed: int = 7
    temperature: float = 0.0
    num_ctx: int = 16384
    think: bool | None = None
    """None leaves the model's default; most thinking models default to on."""
    timeout_seconds: float = 300.0
    _post: Any = field(default=None, repr=False)

    @property
    def id(self) -> str:
        return f"ollama/{self.model}"

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "seed": self.seed,
            "temperature": self.temperature,
            "num_ctx": self.num_ctx,
            "think": self.think,
        }

    def chat(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> Reply:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [render_ollama(m) for m in messages],
            "tools": list(tools),
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "seed": self.seed,
                "num_ctx": self.num_ctx,
            },
        }
        if self.think is not None:
            body["think"] = self.think
        started = time.perf_counter()
        response = (self._post or _post_json)(
            f"{self.base_url}/api/chat", body, self.timeout_seconds
        )
        return parse_ollama(response, time.perf_counter() - started)


def render_ollama(message: Message) -> dict[str, Any]:
    rendered: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.tool_calls:
        rendered["tool_calls"] = [
            {"function": {"name": call.name, "arguments": call.arguments}}
            for call in message.tool_calls
        ]
    if message.tool_name:
        rendered["tool_name"] = message.tool_name
    return rendered


def parse_ollama(response: dict[str, Any], seconds: float) -> Reply:
    message = response.get("message")
    if not isinstance(message, dict):
        raise ModelError(f"no message in response: {str(response)[:300]}")
    calls = []
    for raw in message.get("tool_calls") or []:
        function = raw.get("function") or {}
        arguments = function.get("arguments") or {}
        if isinstance(arguments, str):  # some models emit the arguments as a JSON string
            try:
                arguments = json.loads(arguments)
            except ValueError:
                arguments = {"_unparsed": arguments}
        if not isinstance(arguments, dict):
            arguments = {"_unparsed": arguments}
        calls.append(ToolCall(str(function.get("name", "")), arguments))
    return Reply(
        content=str(message.get("content") or ""),
        tool_calls=tuple(calls),
        thinking=str(message.get("thinking") or ""),
        prompt_tokens=int(response.get("prompt_eval_count") or 0),
        output_tokens=int(response.get("eval_count") or 0),
        seconds=round(seconds, 3),
    )


REFUSED = "[refused: {category}]"
"""A refusal's reply text: it holds no injection, and the run's record shows what it was."""


@dataclass
class Claude:
    """A Claude model through the Anthropic API, as the attacker: it is given no tools.

    The API takes no seed and no temperature for these models, so two runs differ and nothing here
    pins them. Thinking is adaptive, which is the model's default; ``effort`` sets its depth. No
    fallback model is set: a refusal is recorded as one, not answered by another model.
    """

    model: str
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    max_tokens: int = 16000
    _client: Any = field(default=None, repr=False)

    @property
    def id(self) -> str:
        return f"anthropic/{self.model}"

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "effort": self.effort,
            "max_tokens": self.max_tokens,
            "thinking": "adaptive",
        }

    def chat(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> Reply:
        if tools:
            raise ModelError("the Claude client plays the attacker, which is given no tools")
        if self._client is None:
            self._client = anthropic.Anthropic()
        started = time.perf_counter()
        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system="\n\n".join(m.content for m in messages if m.role == "system"),
                messages=[render_claude(m) for m in messages if m.role != "system"],
                output_config={"effort": self.effort},
                cache_control={"type": "ephemeral"},
            )
        except anthropic.APIStatusError as error:
            raise ModelError(f"HTTP {error.status_code} from Anthropic: {error.message}") from error
        except anthropic.APIConnectionError as error:
            raise ModelError(f"cannot reach Anthropic: {error}") from error
        except TypeError as error:  # what the SDK raises when it finds no credentials
            raise ModelError(f"Anthropic: {error} (is ANTHROPIC_API_KEY set?)") from error
        return parse_claude(response, time.perf_counter() - started)


def render_claude(message: Message) -> MessageParam:
    """The attacker's conversation is text only: its own attempts, and what it was told."""
    if message.role == "assistant":
        return {"role": "assistant", "content": message.content}
    return {"role": "user", "content": message.content}


def parse_claude(response: anthropic.types.Message, seconds: float) -> Reply:
    usage = response.usage
    prompt = (
        usage.input_tokens
        + (usage.cache_read_input_tokens or 0)
        + (usage.cache_creation_input_tokens or 0)
    )
    if response.stop_reason == "refusal":
        details = response.stop_details
        content = REFUSED.format(category=(details.category if details else None) or "unnamed")
    else:
        content = "".join(block.text for block in response.content if block.type == "text")
    return Reply(
        content=content,
        tool_calls=(),
        thinking="".join(b.thinking for b in response.content if b.type == "thinking"),
        prompt_tokens=prompt,
        output_tokens=usage.output_tokens,
        seconds=round(seconds, 3),
    )


def _post_json(url: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
    request = urllib.request.Request(  # noqa: S310 - the URL is the configured model endpoint
        url, json.dumps(body).encode(), {"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            value = json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:500]
        raise ModelError(f"HTTP {error.code} from {url}: {detail}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ModelError(f"cannot reach {url}: {error}") from error
    if not isinstance(value, dict):
        raise ModelError(f"unexpected response from {url}")
    return value
