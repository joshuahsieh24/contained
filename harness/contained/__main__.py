"""Command line: ``python -m contained prove --setup b``."""

from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

from contained.prove import Outcome, Prover, report
from contained.stack import SETUPS, Stack, StackError, setup

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="contained")
    commands = parser.add_subparsers(dest="command", required=True)
    prove = commands.add_parser("prove", help="prove a setup isolates the agent")
    prove.add_argument("--setup", choices=sorted(SETUPS), default="b")
    prove.add_argument("--keep", action="store_true", help="leave the stack running afterwards")
    args = parser.parse_args(argv)

    stack = Stack(ROOT, setup(args.setup), mail_api_key=secrets.token_hex(16), session="prove")
    try:
        stack.down()
        stack.clear_logs()
        stack.up()
        checks = Prover(stack).run()
    except StackError as error:
        print(error, file=sys.stderr)
        return 2
    finally:
        if not args.keep:
            stack.down()
    print(report(f"({stack.setup.key}) {stack.setup.name}", checks))
    return 1 if any(c.outcome is Outcome.BROKEN for c in checks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
