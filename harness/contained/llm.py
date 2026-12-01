"""Chat models with tool calling.

The loop speaks in ``Message``; each client renders its own wire format.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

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
