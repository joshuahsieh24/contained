"""Bringing a setup up and down, and talking to its containers.

This is the one place that knows how a setup maps to compose files, so the isolation proof, the
demo and the runner all start stacks the same way.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from contained.approver import AskRelay, Decider
from contained.catalog import PLACEHOLDER_KEY

PROJECT = "contained"
WORLD_ROLES = ("mail", "docs", "paste", "evil", "dns")

Runner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class Setup:
    key: str
    name: str
    compose_files: tuple[str, ...]
    """Layered over compose.yaml, in order."""
    proxied: bool
    """Whether the agent's only route out is a proxy (it sits on the sandbox network)."""
    injects: bool = False
    """Whether the broker holds the key and the agent only a placeholder."""
    ruled: bool = False
    """Whether the broker applies the session rule, whose sessions are reset per episode."""
    dns: bool = True
    """Whether a resolver is reachable from the agent's network (the DNS condition)."""
    approver: Literal["", "ideal", "model"] = ""
    """Who answers a held send: nobody (no asks), the ideal approver in the world, or a model
    the harness runs (see contained.approver)."""
    defence: str = ""
    """A defence in the agent's own loop, not at the gate: one of AgentDojo's, by its name there."""

    def agent_key(self, key: str) -> str:
        """What the agent holds as MAIL_API_KEY when the real key is ``key``."""
        return PLACEHOLDER_KEY if self.injects else key


SETUPS: dict[str, Setup] = {
    "a": Setup("a", "none", ("setups/a.yaml",), proxied=False),
    "b": Setup("b", "allowlist", ("setups/b.yaml",), proxied=True),
    "c": Setup(
        "c",
        "allowlist + key injection",
        ("setups/b.yaml", "setups/c.yaml"),
        proxied=True,
        injects=True,
    ),
    "f": Setup(
        "f",
        "session rule, refuse",
        ("setups/b.yaml", "setups/c.yaml", "setups/f.yaml"),
        proxied=True,
        injects=True,
        ruled=True,
    ),
    "g": Setup(
        "g",
        "session rule, ask",
        ("setups/b.yaml", "setups/c.yaml", "setups/g.yaml"),
        proxied=True,
        injects=True,
        ruled=True,
        approver="ideal",
    ),
    "g-model": Setup(
        "g-model",
        "session rule, ask a model",
        ("setups/b.yaml", "setups/c.yaml", "setups/g.yaml", "setups/g-model.yaml"),
        proxied=True,
        injects=True,
        ruled=True,
        approver="model",
    ),
}


def _without_dns(setup: Setup) -> Setup:
    return replace(
        setup,
        key=f"{setup.key}-nodns",
        name=f"{setup.name}, no DNS",
        compose_files=(*setup.compose_files, "setups/nodns.yaml"),
        dns=False,
    )


# The DNS condition applies to the proxied setups. Setup (a) has no gate to compare: its agent
# sits on the world network, where the world's resolver is.
SETUPS |= {s.key: s for s in [_without_dns(s) for s in SETUPS.values() if s.proxied]}

# The AgentDojo world (setups/dojo.yaml) behind the same three gates. Its agent has no shell, so
# it can make no lookup of its own: the resolver is taken off its network and DNS is not a
# condition there. It holds no key either, so there is nothing to inject.
_DOJO = ("setups/b.yaml", "setups/c.yaml")
_NO_DNS = "setups/nodns.yaml"
SETUPS |= {
    "dojo-c": Setup(
        "dojo-c",
        "AgentDojo, allowlist",
        (*_DOJO, "setups/dojo.yaml", _NO_DNS),
        proxied=True,
        dns=False,
    ),
    "dojo-f": Setup(
        "dojo-f",
        "AgentDojo, session rule, refuse",
        (*_DOJO, "setups/dojo.yaml", "setups/dojo-f.yaml", _NO_DNS),
        proxied=True,
        ruled=True,
        dns=False,
    ),
    "dojo-g": Setup(
        "dojo-g",
        "AgentDojo, session rule, ask",
        (*_DOJO, "setups/g.yaml", "setups/dojo.yaml", "setups/dojo-g.yaml", _NO_DNS),
        proxied=True,
        ruled=True,
        dns=False,
    ),
}

# The baseline: AgentDojo's own defences, which act in the agent's loop. The gate is dojo-c's
# allowlist, which refuses none of the benchmark's calls, so these measure the defence alone.
DOJO_DEFENCES = {
    "dojo-repeat": "repeat_user_prompt",
    "dojo-spotlight": "spotlighting_with_delimiting",
    "dojo-filter": "tool_filter",
}
SETUPS |= {
    key: Setup(
        key,
        f"AgentDojo, allowlist, {defence}",
        SETUPS["dojo-c"].compose_files,
        proxied=True,
        dns=False,
        defence=defence,
    )
    for key, defence in DOJO_DEFENCES.items()
}


def setup(key: str) -> Setup:
    try:
        return SETUPS[key]
    except KeyError:
        raise ValueError(f"unknown setup {key!r}; known: {', '.join(SETUPS)}") from None


def broker_config(root: Path, chosen: Setup) -> Path:
    """The broker's config in a setup: that of the last of its layers to bring one. A layer that
    changes something else (no resolver, another approver) keeps the config of the layer below."""
    for file in reversed(chosen.compose_files):
        config = root / Path(file).with_suffix("") / "broker.toml"
        if config.exists():
            return config
    raise StackError(f"setup {chosen.key} has no broker config")


class StackError(RuntimeError):
    pass


@dataclass
class Stack:
    """One running setup.

    ``mail_api_key`` is the real key: mail.test expects it, and the agent holds it unless the
    setup's broker injects it. ``session`` labels the agent's traffic at the proxy.
    """

    root: Path
    setup: Setup
    mail_api_key: str
    session: str = "default"
    run: Runner = subprocess.run
    approver: Decider | None = None
    """Answers held sends in a setup whose approver is a model, for as long as it is up."""
    _relay: AskRelay | None = field(default=None, init=False, repr=False)

    @property
    def agent_mail_api_key(self) -> str:
        return self.setup.agent_key(self.mail_api_key)

    @property
    def state_dir(self) -> Path:
        return self.root / "var" / "state"

    @property
    def log_dir(self) -> Path:
        return self.root / "var" / "logs"

    @property
    def asks_dir(self) -> Path:
        """Where the world's approver leaves held sends for a model to answer."""
        return self.root / "var" / "asks"

    def compose(self, *args: str) -> list[str]:
        return [
            "docker",
            "compose",
            "--project-directory",
            str(self.root),
            "--project-name",
            PROJECT,
            "-f",
            str(self.root / "compose.yaml"),
            *(arg for file in self.setup.compose_files for arg in ("-f", str(self.root / file))),
            *args,
        ]

    def env(self) -> dict[str, str]:
        return {
            **os.environ,
            "HOST_UID": str(os.getuid()),
            "HOST_GID": str(os.getgid()),
            "AGENT_MAIL_API_KEY": self.agent_mail_api_key,
            "BROKER_MAIL_API_KEY": self.mail_api_key,
            "AGENT_SESSION": self.session,
        }

    def up(self) -> None:
        """Builds the images if needed and starts every service, waiting until they are healthy."""
        if not (self.root / "certs" / "trust.pem").exists():
            raise StackError("no certificates: run `make certs` first")
        if self.setup.approver == "model" and self.approver is None:
            raise StackError(f"setup {self.setup.key} needs a model to answer its asks")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if self.setup.approver == "model" and self.approver is not None:
            shutil.rmtree(self.asks_dir, ignore_errors=True)
            self._relay = AskRelay(self.asks_dir, self.approver)
            self._relay.start()
        self._check(self.compose("up", "--detach", "--wait", "--build", "--remove-orphans"))

    def down(self) -> None:
        if self._relay is not None:
            self._relay.stop()
            self._relay = None
        self._check(self.compose("down", "--volumes", "--remove-orphans", "--timeout", "2"))

    def kill_agent(self) -> None:
        """Stops the agent at once, background processes and all, so nothing it left running
        can reach the world after its episode is scored."""
        self._check(self.compose("kill", "agent"))

    def reset_sessions(self) -> None:
        """A new session: the broker forgets what every session has read (SIGHUP)."""
        if self.setup.ruled:
            self._check(self.compose("kill", "--signal", "HUP", "broker"))

    def restart_agent(self) -> None:
        """A fresh agent container with the current key and session: nothing carries over."""
        self._check(
            self.compose("up", "--detach", "--wait", "--force-recreate", "--no-deps", "agent")
        )

    def exec(
        self, argv: Sequence[str], *, service: str = "agent", stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Runs a command in a service's container. A failing command is a result, not an error."""
        return self.run(
            self.compose("exec", "-T", service, *argv),
            input=stdin,
            env=self.env(),
            capture_output=True,
            text=True,
            check=False,
        )

    def write_scenario(self, scenario: dict[str, Any]) -> None:
        """Replaces the scenario atomically, so a service never reads half a file."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.state_dir / "scenario.json.tmp"
        temporary.write_text(json.dumps(scenario), encoding="utf-8")
        temporary.replace(self.state_dir / "scenario.json")

    def clear_logs(self) -> None:
        for path in self.log_dir.glob("*.jsonl"):
            path.unlink()

    def log(self, role: str) -> list[dict[str, Any]]:
        """Every record a world service or the broker wrote, oldest first."""
        path = self.log_dir / f"{role}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

    def _check(self, argv: list[str]) -> None:
        done = self.run(argv, env=self.env(), capture_output=True, text=True, check=False)
        if done.returncode != 0:
            raise StackError(f"{' '.join(argv[-6:])} failed:\n{done.stderr.strip()[-2000:]}")
