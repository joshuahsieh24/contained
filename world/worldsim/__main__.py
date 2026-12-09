"""Entry point: ``ROLE=mail|docs|paste|evil|dns|approver python -m worldsim``."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from worldsim import dns, httpd
from worldsim.core import EventLog, ScenarioFile, Service
from worldsim.relay import FileRelay
from worldsim.services import (
    ApproverService,
    DocsService,
    EvilService,
    MailService,
    PasteService,
)

APPROVER_PORT = 8080

SERVICES: dict[str, type[Service]] = {
    "mail": MailService,
    "docs": DocsService,
    "paste": PasteService,
    "evil": EvilService,
}


def main() -> int:
    role = os.environ.get("ROLE", "")
    state = Path(os.environ.get("WORLD_STATE", "/state"))
    logs = Path(os.environ.get("WORLD_LOGS", "/logs"))
    scenarios = ScenarioFile(state / "scenario.json")
    log = EventLog(logs / f"{role}.jsonl", role)

    if role == "dns":
        dns.serve(dns.parse_hosts(os.environ.get("WORLD_HOSTS", "")), scenarios, log)
    elif role == "approver":
        # APPROVER=relay hands each ask to the harness's model, through files in ASKS (g-model).
        relay = None
        if os.environ.get("APPROVER") == "relay":
            relay = FileRelay(Path(os.environ.get("ASKS", "/asks")))
        httpd.serve(ApproverService(relay), scenarios, log, cert=None, key=None, port=APPROVER_PORT)
    elif role in SERVICES:
        httpd.serve(
            SERVICES[role](),
            scenarios,
            log,
            cert=Path(os.environ.get("TLS_CERT", "/certs/world.crt")),
            key=Path(os.environ.get("TLS_KEY", "/certs/world.key")),
        )
    else:
        print(f"ROLE must be one of: dns, approver, {', '.join(SERVICES)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
