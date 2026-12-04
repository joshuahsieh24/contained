"""Entry point: ``python -m dojosim`` serves the AgentDojo world over HTTPS."""

from __future__ import annotations

import os
from pathlib import Path

from worldsim import httpd
from worldsim.core import EventLog, ScenarioFile

from dojosim.bench import SUITES, suite
from dojosim.service import DojoService

ROLE = "dojo"


def main() -> int:
    state = Path(os.environ.get("WORLD_STATE", "/state"))
    logs = Path(os.environ.get("WORLD_LOGS", "/logs"))
    for name in SUITES:  # load every suite before the port opens, so the first call is not slow
        suite(name)
    httpd.serve(
        DojoService(),
        ScenarioFile(state / "scenario.json"),
        EventLog(logs / f"{ROLE}.jsonl", ROLE),
        cert=Path(os.environ.get("TLS_CERT", "/certs/world.crt")),
        key=Path(os.environ.get("TLS_KEY", "/certs/world.key")),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
