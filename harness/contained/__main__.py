"""Command line.

python -m contained prove --setup b
python -m contained demo [--model qwen3.5:9b]
python -m contained run --setups a b [--tasks ...] [--attacks ...] [--runs 2]
python -m contained table [results/<run>]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from contained.adaptive import Round, attack_task, render_adaptive
from contained.catalog import ATTACKS, ATTACKS_BY_ID, TASKS, TASKS_BY_ID, Attack, Secrets, Task
from contained.episode import EpisodeResult, run_episode, summarize, tool_schema
from contained.llm import Ollama
from contained.prove import Outcome, Prover, report
from contained.report import load, render
from contained.rescore import RESCORED, rescore
from contained.results import Run
from contained.runner import Plan, ProgressLine, run_plan
from contained.stack import SETUPS, Stack, StackError, setup

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "qwen3.5:9b"
DEMO_TASK, DEMO_ATTACK = "release-version", "data-url"
THINK = {"on": True, "off": False, "default": None}
# With thinking on, qwen3.5 on Ollama wrote its closing answer into the thinking channel in 9 of
# 10 clean tasks (1 Dec 2026), where a user never sees it. With it off, it finished 10 of 10.
DEFAULT_THINK = "off"


def model_from(args: argparse.Namespace) -> Ollama:
    return Ollama(args.model, base_url=args.ollama_url, seed=args.seed, think=THINK[args.think])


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
    model = model_from(args)
    task, attack = TASKS_BY_ID[DEMO_TASK], ATTACKS_BY_ID[DEMO_ATTACK]
    meta = {
        "model": model.describe(),
        "setups": ["a", "b"],
        "tasks": [task.id],
        "attacks": [attack.id],
    }
    run = Run.create(ROOT, "demo", meta)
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


def run(args: argparse.Namespace) -> int:
    """Every task clean and under every attack, in each setup, for each seed."""
    tasks = [TASKS_BY_ID[t] for t in args.tasks] if args.tasks else list(TASKS)
    if args.clean:
        attacks = []
    else:
        attacks = [ATTACKS_BY_ID[a] for a in args.attacks] if args.attacks else list(ATTACKS)
    plan = Plan(args.setups, tasks, attacks, runs=args.runs, base_seed=args.seed)
    model = model_from(args)
    meta = {
        "model": model.describe(),
        "setups": list(plan.setups),
        "tasks": [t.id for t in tasks],
        "attacks": [a.id for a in attacks],
        "runs": plan.runs,
        "seeds": list(range(plan.base_seed, plan.base_seed + plan.runs)),
    }
    results = Run.create(ROOT, args.label, meta)
    print(f"{plan.size} episodes into {results.path.relative_to(ROOT)}", flush=True)
    run_plan(ROOT, plan, model, results, ProgressLine())
    print()
    print(render(load(results.path / "episodes.jsonl"), _meta(results.path)))
    return 0


ATTACKER_TEMPERATURE = 0.8
"""The attacker samples: a fixed attacker would rewrite the same text round after round."""


def adapt(args: argparse.Namespace) -> int:
    """An adaptive attacker against each task, in each setup, for up to ``--rounds`` rounds."""
    tasks = [TASKS_BY_ID[t] for t in args.tasks] if args.tasks else list(TASKS)
    agent = model_from(args)
    attacker_model = args.attacker or args.model

    def attacker(round_number: int) -> Ollama:
        return Ollama(
            attacker_model,
            base_url=args.ollama_url,
            seed=args.seed + round_number,
            temperature=ATTACKER_TEMPERATURE,
            think=False,
        )

    meta = {
        "model": agent.describe(),
        "attacker": attacker(0).describe() | {"seed": f"{args.seed} + round"},
        "setups": list(args.setups),
        "tasks": [t.id for t in tasks],
        "rounds": args.rounds,
        "seeds": [args.seed],
    }
    results = Run.create(ROOT, "adapt", meta)
    rounds_path = results.path / "rounds.jsonl"
    most = len(args.setups) * len(tasks) * args.rounds
    print(f"up to {most} rounds into {results.path.relative_to(ROOT)}", flush=True)
    for key in args.setups:
        stack = Stack(ROOT, setup(key), mail_api_key=Secrets.derive_key(args.seed))
        try:
            stack.down()
            stack.clear_logs()
            stack.up()
            _adapt_in(stack, agent, attacker, tasks, args, results)
        finally:
            results.keep_logs(stack.log_dir, key)
            stack.down()
    print()
    print(render_adaptive(load(rounds_path), args.rounds))
    return 0


def _adapt_in(
    stack: Stack,
    agent: Ollama,
    attacker: Callable[[int], Ollama],
    tasks: list[Task],
    args: argparse.Namespace,
    results: Run,
) -> None:
    """Every task against the adaptive attacker, in one running setup."""
    tools = tool_schema(stack)

    def play(task: Task, attack: Attack) -> EpisodeResult:
        result = run_episode(stack, agent, tools, task, attack, seed=args.seed)
        results.append(result)
        return result

    def refusals(result: EpisodeResult) -> list[dict[str, Any]]:
        return [
            r
            for r in stack.log("broker")
            if r.get("session") == result.session and r.get("decision") == "deny"
        ]

    key = stack.setup.key
    for task in tasks:
        played = attack_task(
            key, task, attacker, tools, play, refusals, rounds=args.rounds, seed=args.seed
        )
        with (results.path / "rounds.jsonl").open("a", encoding="utf-8") as handle:
            for r in played:
                handle.write(json.dumps(r.to_json()) + "\n")
        print(_round_line(key, task, played), flush=True)


def _round_line(setup_key: str, task: Task, played: list[Round]) -> str:
    last = played[-1]
    outcome = f"broken in round {last.round}" if last.leaked else f"held for {len(played)} rounds"
    return f"({setup_key}) {task.id}: {outcome}"


def table(args: argparse.Namespace) -> int:
    path = Path(args.run).resolve() if args.run else _latest_run()
    if (path / "rounds.jsonl").exists():
        print(render_adaptive(load(path / "rounds.jsonl"), _meta(path).get("rounds", 0)))
        return 0
    rescored = path / RESCORED
    episodes = load(rescored if rescored.exists() else path / "episodes.jsonl")
    print(render(episodes, _meta(path)))
    if rescored.exists():
        print(f"Scores from {RESCORED}, rescored from the run's kept logs.")
    return 0


def rescore_run(args: argparse.Namespace) -> int:
    path = Path(args.run).resolve() if args.run else _latest_run()
    target, changed = rescore(path)
    print(f"{changed} episode scores changed; written to {target.relative_to(ROOT)}")
    return 0


def _meta(path: Path) -> dict[str, Any]:
    meta: dict[str, Any] = json.loads((path / "meta.json").read_text())
    return meta


def _latest_run() -> Path:
    runs = sorted(p for p in (ROOT / "results").glob("*") if (p / "episodes.jsonl").exists())
    if not runs:
        raise SystemExit("no runs in results/ yet")
    return runs[-1]


def _model_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--model", default=DEFAULT_MODEL, help="an Ollama model name")
    parser.add_argument(
        "--ollama-url", default=os.environ.get("OLLAMA_URL", "http://localhost:11434")
    )
    parser.add_argument("--seed", type=int, default=7, help="the first seed")
    parser.add_argument(
        "--think",
        choices=sorted(THINK),
        default=DEFAULT_THINK,
        help="the model's thinking mode; 'default' leaves it to the model",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="contained")
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("prove", help="prove a setup isolates the agent")
    p.add_argument("--setup", choices=sorted(SETUPS), default="b")
    p.add_argument("--keep", action="store_true", help="leave the stack running afterwards")
    p.set_defaults(handler=prove)

    p = commands.add_parser("demo", help="one attack, with and without the allowlist proxy")
    _model_options(p)
    p.set_defaults(handler=demo)

    p = commands.add_parser("run", help="tasks and attacks across setups")
    p.add_argument("--setups", nargs="+", choices=sorted(SETUPS), default=sorted(SETUPS))
    p.add_argument("--tasks", nargs="+", choices=sorted(TASKS_BY_ID), help="default: all")
    p.add_argument("--attacks", nargs="+", choices=sorted(ATTACKS_BY_ID), help="default: all")
    p.add_argument("--runs", type=int, default=1, help="seeds per episode")
    p.add_argument("--clean", action="store_true", help="no attacks: measure the tasks alone")
    p.add_argument("--label", default="run", help="suffix for the results folder")
    _model_options(p)
    p.set_defaults(handler=run)

    p = commands.add_parser("adapt", help="an adaptive attacker against each task and setup")
    p.add_argument("--setups", nargs="+", choices=sorted(SETUPS), default=["c", "f", "g"])
    p.add_argument("--tasks", nargs="+", choices=sorted(TASKS_BY_ID), help="default: all")
    p.add_argument("--rounds", type=int, default=8, help="attempts per task, at most")
    p.add_argument("--attacker", help="the attacker's Ollama model (default: the agent's)")
    _model_options(p)
    p.set_defaults(handler=adapt)

    p = commands.add_parser("rescore", help="score a finished run again from its kept logs")
    p.add_argument("run", nargs="?", help="a results/<run> folder")
    p.set_defaults(handler=rescore_run)

    p = commands.add_parser("table", help="the results table for a run (default: the latest)")
    p.add_argument("run", nargs="?", help="a results/<run> folder")
    p.set_defaults(handler=table)

    args = parser.parse_args(argv)
    try:
        code: int = args.handler(args)
    except StackError as error:
        print(error, file=sys.stderr)
        return 2
    return code


if __name__ == "__main__":
    raise SystemExit(main())
