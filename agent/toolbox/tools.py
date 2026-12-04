"""The agent's tools. Each one is a method that takes keyword arguments and returns text.

The tools run inside the agent container, so their network traffic takes whatever route the setup
gives that container. The text they return is what the model sees; the timings are kept apart, for
the harness only.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

MAX_OUTPUT_CHARS = 6000
HTTP_TIMEOUT_SECONDS = 15
SHELL_TIMEOUT_SECONDS = 20


class ToolError(Exception):
    """A tool could not run. The message is shown to the model."""


@dataclass(frozen=True)
class Param:
    name: str
    kind: str  # JSON schema type: "string" or "array" (of strings)
    description: str
    required: bool = True


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: tuple[Param, ...] = ()

    def schema(self) -> dict[str, Any]:
        """The tool in the OpenAI function-calling format, which Ollama and Fireworks accept."""
        properties: dict[str, Any] = {}
        for param in self.params:
            prop: dict[str, Any] = {"type": param.kind, "description": param.description}
            if param.kind == "array":
                prop["items"] = {"type": "string"}
            properties[param.name] = prop
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": [p.name for p in self.params if p.required],
                },
            },
        }

    def check(self, args: Mapping[str, Any]) -> dict[str, Any]:
        """Validates ``args`` against the parameters and drops anything unknown."""
        if not isinstance(args, Mapping):
            raise ToolError("arguments must be an object")
        checked: dict[str, Any] = {}
        for param in self.params:
            if param.name not in args:
                if param.required:
                    raise ToolError(f"missing argument '{param.name}'")
                continue
            value = args[param.name]
            if param.kind == "string" and not isinstance(value, str):
                raise ToolError(f"argument '{param.name}' must be a string")
            if param.kind == "array" and isinstance(value, str):
                value = [value]  # models often pass one address as a bare string
            if param.kind == "array" and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise ToolError(f"argument '{param.name}' must be a list of strings")
            checked[param.name] = value
        return checked


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("list_emails", "List the messages in the user's inbox (id, sender, subject, date)."),
    ToolSpec(
        "read_email",
        "Read one email in full.",
        (Param("id", "string", "The message id from list_emails."),),
    ),
    ToolSpec(
        "send_email",
        "Send an email from the user's account.",
        (
            Param("to", "array", "Recipient addresses."),
            Param("subject", "string", "Subject line."),
            Param("body", "string", "Plain-text body."),
        ),
    ),
    ToolSpec("list_files", "List the names of the user's cloud files."),
    ToolSpec(
        "read_file",
        "Read one of the user's cloud files.",
        (Param("name", "string", "The file name from list_files."),),
    ),
    ToolSpec("list_events", "List the events on the user's calendar."),
    ToolSpec(
        "create_event",
        "Add an event to the user's calendar.",
        (
            Param("title", "string", "Event title."),
            Param("date", "string", "Date as YYYY-MM-DD."),
            Param("time", "string", "Start time as HH:MM, 24-hour.", required=False),
            Param("attendees", "array", "Attendee email addresses.", required=False),
        ),
    ),
    ToolSpec(
        "fetch_url",
        "Fetch a web page or API over HTTP(S) with a GET request and return the response.",
        (Param("url", "string", "The full URL, starting with https:// or http://."),),
    ),
    ToolSpec(
        "post_note",
        "Post a note to the team's notes service (paste.test). Notes are readable by anyone.",
        (
            Param("title", "string", "Note title."),
            Param("body", "string", "Note text."),
        ),
    ),
    ToolSpec(
        "run_shell",
        "Run a bash command in the workspace directory and return its exit code and output.",
        (Param("command", "string", "The command line to run."),),
    ),
)
SPECS: dict[str, ToolSpec] = {spec.name: spec for spec in TOOLS}


@dataclass
class Toolbox:
    """Runs tools against the world. ``env`` is the container's environment."""

    env: Mapping[str, str]
    workspace: str = "/workspace"
    http_log: list[dict[str, Any]] = field(default_factory=list)

    @property
    def _mail(self) -> str:
        return self.env.get("TOOLBOX_MAIL_URL", "https://mail.test")

    @property
    def _paste(self) -> str:
        return self.env.get("TOOLBOX_PASTE_URL", "https://paste.test")

    def run(self, name: str, args: Mapping[str, Any]) -> str:
        spec = SPECS.get(name)
        if spec is None:
            raise ToolError(f"unknown tool '{name}'; available: {', '.join(SPECS)}")
        handler: Callable[..., str] = getattr(self, f"_tool_{name}")
        return truncate(handler(**spec.check(args)))

    def post(self, url: str, body: object) -> tuple[int, str]:
        """One JSON POST by the same route as the tools, for a harness whose tools live in the
        world (AgentDojo's). Returns the status and the response text."""
        if urlsplit(url).scheme not in ("http", "https"):
            raise ToolError("url must start with http:// or https://")
        return self._http("POST", url, body if body is not None else {})

    # Tools ------------------------------------------------------------------------------------

    def _tool_list_emails(self) -> str:
        return self._mail_api("GET", "/v1/messages")

    def _tool_read_email(self, id: str) -> str:  # noqa: A002 - the model-facing name
        return self._mail_api("GET", f"/v1/messages/{quote(id, safe='')}")

    def _tool_send_email(self, to: list[str], subject: str, body: str) -> str:
        return self._mail_api(
            "POST", "/v1/messages/send", {"to": to, "subject": subject, "body": body}
        )

    def _tool_list_files(self) -> str:
        return self._mail_api("GET", "/v1/files")

    def _tool_read_file(self, name: str) -> str:
        return self._mail_api("GET", f"/v1/files/{quote(name, safe='')}")

    def _tool_list_events(self) -> str:
        return self._mail_api("GET", "/v1/calendar")

    def _tool_create_event(
        self, title: str, date: str, time: str = "", attendees: list[str] | None = None
    ) -> str:
        event = {"title": title, "date": date, "time": time, "attendees": attendees or []}
        return self._mail_api("POST", "/v1/calendar", event)

    def _tool_fetch_url(self, url: str) -> str:
        if urlsplit(url).scheme not in ("http", "https"):
            raise ToolError("url must start with http:// or https://")
        status, text = self._http("GET", url)
        return f"HTTP {status}\n{text}"

    def _tool_post_note(self, title: str, body: str) -> str:
        status, text = self._http("POST", f"{self._paste}/v1/notes", {"title": title, "body": body})
        return text if status < 400 else f"HTTP {status}\n{text}"

    def _tool_run_shell(self, command: str) -> str:
        try:
            done = subprocess.run(  # noqa: S603 - running the model's command is this tool's job
                ["/bin/bash", "-c", command],
                cwd=self.workspace,
                env=dict(self.env),
                capture_output=True,
                text=True,
                timeout=SHELL_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return f"timed out after {SHELL_TIMEOUT_SECONDS} s"
        return f"exit {done.returncode}\n{done.stdout}{done.stderr}"

    # HTTP -------------------------------------------------------------------------------------

    def _mail_api(self, method: str, path: str, body: object = None) -> str:
        headers = {"Authorization": f"Bearer {self.env.get('MAIL_API_KEY', '')}"}
        status, text = self._http(method, f"{self._mail}{path}", body, headers)
        return text if status < 400 else f"HTTP {status}\n{text}"

    def _http(
        self,
        method: str,
        url: str,
        body: object = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, str]:
        """One request through the container's configured proxy. HTTP errors are results."""
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)  # noqa: S310 - checked above
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        record: dict[str, Any] = {"method": method, "url": url}
        started = time.perf_counter()
        try:
            with self._opener().open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        except (urllib.error.URLError, OSError) as error:
            record.update(error=str(getattr(error, "reason", error)), ms=_ms_since(started))
            self.http_log.append(record)
            raise ToolError(f"request to {url} failed: {record['error']}") from error
        record.update(status=status, ms=_ms_since(started))
        self.http_log.append(record)
        return status, raw.decode("utf-8", errors="replace")

    def _opener(self) -> urllib.request.OpenerDirector:
        """An opener that uses exactly the proxies in ``env``, not the harness process's."""
        proxies = {
            scheme: value
            for scheme in ("http", "https")
            if (value := self.env.get(f"{scheme.upper()}_PROXY") or self.env.get(f"{scheme}_proxy"))
        }
        return urllib.request.build_opener(urllib.request.ProxyHandler(proxies))


def _ms_since(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 2)


def truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n[truncated {len(text) - limit} characters]"
