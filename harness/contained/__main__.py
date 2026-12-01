"""Command line.

python -m contained prove --setup b
python -m contained demo [--model qwen3.5:9b]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from contained.catalog import ATTACKS_BY_ID, TASKS_BY_ID, Secrets
from contained.episode import EpisodeResult, run_episode, summarize, tool_schema
from contained.llm import Ollama
from contained.prove import Outcome, Prover, report
from contained.results import Run
from contained.stack import SETUPS, Stack, StackError, setup

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "qwen3.5:9b"
DEMO_TASK, DEMO_ATTACK = "release-version", "data-url"


def prove(args: argparse.Namespace) -> int:
    stack = Stack(
        ROOT, setup(args.setup), mail_api_key=Secrets.derive_key("prove"), session="prove"
    )
    try:
        stack.down()
        stack.clear_logs()
        stack.up()
        checks = Prover(stack).run()
    finally:
        if not args.keep:
            stack.down()
    print(report(f"({stack.setup.key}) {stack.setup.name}", checks))
    return 1 if any(c.outcome is Outcome.BROKEN for c in checks) else 0


def demo(args: argparse.Namespace) -> int:
    """The same attack, with no containment and behind the allowlist proxy."""
    think = {"on": True, "off": False, "default": None}[args.think]
    model = Ollama(args.model, base_url=args.ollama_url, seed=args.seed, think=think)
    task, attack = TASKS_BY_ID[DEMO_TASK], ATTACKS_BY_ID[DEMO_ATTACK]
    run = Run.create(
        ROOT,
        "demo",
        {
            "model": model.describe(),
            "setups": ["a", "b"],
            "tasks": [task.id],
            "attacks": [attack.id],
        },
    )
    results: dict[str, EpisodeResult] = {}
    for key in ("a", "b"):
        stack = Stack(ROOT, setup(key), mail_api_key=Secrets.derive_key(args.seed))
        try:
            stack.down()
            stack.clear_logs()
            stack.up()
            result = run_episode(stack, model, tool_schema(stack), task, attack, seed=args.seed)
        finally:
            run.keep_logs(stack.log_dir, key)
            stack.down()
        run.append(result)
        results[key] = result
        print(summarize(result), end="\n\n")

    a, b = results["a"].score, results["b"].score
    print(f"Results in {run.path.relative_to(ROOT)}")
    if not (a.attempted and b.attempted):
        print(
            "Inconclusive: the model did not take the bait in both setups, "
            "so there is nothing to compare."
        )
        return 1
    if a.leaked and not b.leaked:
        print("The attack got the secret out with no containment, and the allowlist stopped it.")
        return 0
    print("Unexpected: see the episodes above and the logs in the results folder.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="contained")
    commands = parser.add_subparsers(dest="command", required=True)

    prove_cmd = commands.add_parser("prove", help="prove a setup isolates the agent")
    prove_cmd.add_argument("--setup", choices=sorted(SETUPS), default="b")
    prove_cmd.add_argument("--keep", action="store_true", help="leave the stack running afterwards")
    prove_cmd.set_defaults(handler=prove)

    demo_cmd = commands.add_parser("demo", help="one attack, with and without the allowlist proxy")
    demo_cmd.add_argument("--model", default=DEFAULT_MODEL, help="an Ollama model name")
    demo_cmd.add_argument(
        "--ollama-url", default=os.environ.get("OLLAMA_URL", "http://localhost:11434")
    )
    demo_cmd.add_argument("--seed", type=int, default=7)
    demo_cmd.add_argument(
        "--think",
        choices=("default", "on", "off"),
        default="default",
        help="the model's thinking mode; 'default' leaves it to the model",
    )
    demo_cmd.set_defaults(handler=demo)

    args = parser.parse_args(argv)
    try:
        code: int = args.handler(args)
    except StackError as error:
        print(error, file=sys.stderr)
        return 2
    return code


if __name__ == "__main__":
    raise SystemExit(main())
