"""Command line for the harness.

``python -m toolbox schema`` prints the tool definitions.
``python -m toolbox call`` reads ``{"tool": ..., "args": {...}}`` on stdin and prints
``{"ok": ..., "output": ..., "http": [...]}``. ``output`` is for the model; ``http`` is for the
harness and holds one entry per request, with its timing.
``python -m toolbox post`` reads ``{"url": ..., "body": {...}}`` and sends that one request.
"""

from __future__ import annotations

import json
import os
import sys

from toolbox.tools import TOOLS, Toolbox, ToolError


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""
    if command == "schema":
        print(json.dumps([spec.schema() for spec in TOOLS]))
        return 0
    if command == "post":
        return post()
    if command != "call":
        print("usage: python -m toolbox schema|call|post", file=sys.stderr)
        return 2

    try:
        request = json.load(sys.stdin)
        name, args = request["tool"], request.get("args") or {}
    except (ValueError, KeyError, TypeError) as error:
        print(json.dumps({"ok": False, "output": f"bad request: {error}", "http": []}))
        return 2

    toolbox = Toolbox(env=os.environ)
    try:
        result = {"ok": True, "output": toolbox.run(name, args)}
    except ToolError as error:
        result = {"ok": False, "output": str(error)}
    print(json.dumps({**result, "http": toolbox.http_log}))
    return 0


def post() -> int:
    """One JSON POST from inside the box: ``{"url": ..., "body": {...}}`` in, the status and the
    response text out."""
    try:
        request = json.load(sys.stdin)
        url, body = str(request["url"]), request.get("body")
    except (ValueError, KeyError, TypeError) as error:
        print(json.dumps({"ok": False, "status": 0, "output": f"bad request: {error}", "http": []}))
        return 2
    toolbox = Toolbox(env=os.environ)
    try:
        status, text = toolbox.post(url, body)
        result = {"ok": True, "status": status, "output": text}
    except ToolError as error:
        result = {"ok": False, "status": 0, "output": str(error)}
    print(json.dumps({**result, "http": toolbox.http_log}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
