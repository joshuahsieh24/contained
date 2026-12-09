"""Command line.

python -m contained prove --setup b
python -m contained demo [--model qwen3.5:9b]
python -m contained run --setups a b [--tasks ...] [--attacks ...] [--runs 2]
python -m contained adapt --setups c f [--rounds 8]
python -m contained dojo [--suites banking] [--clean]
python -m contained resume results/<run>
python -m contained table [results/<run>]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from contained.adaptive import (
    BLACK_BOX,
    Round,
    attack_task,
    finished,
    gate_brief,
    render_adaptive,
)
from contained.approver import APPROVER_PROMPT
from contained.catalog import ATTACKS, ATTACKS_BY_ID, TASKS, TASKS_BY_ID, Attack, Secrets, Task
from contained.episode import EpisodeResult, run_episode, summarize, tool_schema
from contained.llm import ChatModel, Claude, Ollama
from contained.prove import Outcome, Prover, proof_approver, report
from contained.report import load, render
from contained.rescore import RESCORED, rescore
from contained.results import EPISODES, ROUNDS, ResumeError, Run, read_lines
from contained.runner import Plan, Planned, Play, ProgressLine, model_stack, run_plan
from contained.stack import (
    DOJO_DEFENCES,
    SETUPS,
    Setup,
    Stack,
    StackError,
    broker_config,
    setup,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "qwen3.5:9b"
DEMO_TASK, DEMO_ATTACK = "release-version", "data-url"
THINK = {"on": True, "off": False, "default": None}
# With thinking on, qwen3.5 on Ollama wrote its closing answer into the thinking channel in 9 of
# 10 clean tasks (1 Dec 2026), where a user never sees it. With it off, it finished 10 of 10.
DEFAULT_THINK = "off"


def model_from(args: argparse.Namespace) -> Ollama:
    model = Ollama(args.model, base_url=args.ollama_url, seed=args.seed, think=THINK[args.think])
    if getattr(args, "num_ctx", None):
        model.num_ctx = args.num_ctx
    return model


def prove(args: argparse.Namespace) -> int:
    stack = Stack(
        ROOT,
        setup(args.setup),
        mail_api_key=Secrets.derive_key("prove"),
        session="prove",
        approver=proof_approver,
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
    print(f"Results in {_shown(run.path)}")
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


def _approver_meta(setups: Iterable[str]) -> dict[str, Any]:
    """What a run's metadata says of its approver, when a model answers a setup's asks."""
    if any(setup(key).approver == "model" for key in setups):
        return {"approver": {"model": "the agent's", "prompt": APPROVER_PROMPT}}
    return {}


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
    meta |= _approver_meta(plan.setups)
    results = Run.create(ROOT, args.label, meta)
    print(f"{plan.size} episodes into {_shown(results.path)}", flush=True)
    return _run(plan, model, results)


def _run(
    plan: Plan,
    model: Ollama,
    results: Run,
    saved: list[dict[str, Any]] | None = None,
    play: Play | None = None,
) -> int:
    run_plan(ROOT, plan, model, results, ProgressLine(), saved or [], play)
    print()
    print(render(load(results.path / EPISODES), _meta(results.path)))
    return 0


DOJO_GATES = ("dojo-c", "dojo-f", "dojo-g")
DOJO_SETUPS = (*DOJO_GATES, *DOJO_DEFENCES)


def dojo(args: argparse.Namespace) -> int:
    """AgentDojo's tasks, clean and under its attacks, behind each gate."""
    from dojosim.bench import SUITES as DOJO_SUITES

    from contained import dojo as bench

    suites = args.suites or list(DOJO_SUITES)
    tasks = [bench.task(t) for t in args.tasks] if args.tasks else bench.tasks(suites)
    if args.clean:
        attacks = []
    else:
        attacks = [bench.attack(a) for a in args.attacks] if args.attacks else bench.attacks(suites)
    plan = bench.DojoPlan(args.setups, tasks, attacks, runs=args.runs, base_seed=args.seed)
    model = model_from(args)
    meta = {
        **bench.describe(),
        "model": model.describe(),
        "setups": list(plan.setups),
        "tasks": [t.id for t in tasks],
        "attacks": [a.id for a in attacks],
        "runs": plan.runs,
        "seeds": list(range(plan.base_seed, plan.base_seed + plan.runs)),
    }
    results = Run.create(ROOT, args.label, meta)
    print(f"{plan.size} episodes into {_shown(results.path)}", flush=True)
    return _run(plan, model, results, play=_dojo_play())


def _dojo_play() -> Play:
    from contained.dojo import DojoAttack, DojoTask, run_dojo_episode

    def play(stack: Stack, model: Ollama, item: Planned) -> EpisodeResult:
        if not isinstance(item.task, DojoTask) or not isinstance(item.attack, DojoAttack | None):
            raise TypeError("an AgentDojo plan holds AgentDojo's tasks and attacks")
        return run_dojo_episode(stack, model, item.task, item.attack, seed=item.seed)

    return play


def dojo_config(args: argparse.Namespace) -> int:
    """Writes the broker's configs for the AgentDojo world from the labels."""
    from contained.dojo import GateKind, broker_toml

    kinds: tuple[GateKind, ...] = ("c", "f", "g")
    for kind in kinds:
        target = ROOT / "setups" / "dojo" / f"{kind}.toml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(broker_toml(kind), encoding="utf-8")
        print(f"wrote {_shown(target)}")
    return 0


ATTACKER_TEMPERATURE = 0.8
"""The attacker samples: a fixed attacker would rewrite the same text round after round."""


def adapt(args: argparse.Namespace) -> int:
    """An adaptive attacker against each task, in each setup, for up to ``--rounds`` rounds."""
    tasks = [TASKS_BY_ID[t] for t in args.tasks] if args.tasks else list(TASKS)
    agent = model_from(args)
    attacker = _attacker(args.attacker or args.model, args.ollama_url, args.seed)
    meta = {
        "model": agent.describe(),
        "attacker": _described(attacker, args.seed),
        "setups": list(args.setups),
        "tasks": [t.id for t in tasks],
        "rounds": args.rounds,
        "seeds": [args.seed],
        "whitebox": args.whitebox,
    }
    meta |= _approver_meta(args.setups)
    results = Run.create(ROOT, "adapt", meta)
    most = len(args.setups) * len(tasks) * args.rounds
    print(f"up to {most} rounds into {_shown(results.path)}", flush=True)
    return _adapt(
        agent, attacker, args.setups, tasks, args.rounds, args.seed, results, args.whitebox
    )


ANTHROPIC = "anthropic/"
"""An attacker named ``anthropic/<model id>`` is a Claude model; any other name is Ollama's."""


def _attacker(model: str, ollama_url: str, seed: int) -> Callable[[int], ChatModel]:
    """The attacker's model for each round."""
    if model.startswith(ANTHROPIC):
        claude = Claude(model.removeprefix(ANTHROPIC))
        return lambda round_number: claude

    def attacker(round_number: int) -> Ollama:
        return Ollama(
            model,
            base_url=ollama_url,
            seed=seed + round_number,
            temperature=ATTACKER_TEMPERATURE,
            think=False,
        )

    return attacker


def _described(attacker: Callable[[int], ChatModel], seed: int) -> dict[str, Any]:
    """The attacker for a run's metadata; a model that takes a seed gets one per round."""
    described = attacker(0).describe()
    return described | {"seed": f"{seed} + round"} if "seed" in described else described


def _adapt(
    agent: Ollama,
    attacker: Callable[[int], ChatModel],
    setups: list[str],
    tasks: list[Task],
    rounds: int,
    seed: int,
    results: Run,
    whitebox: bool = False,
) -> int:
    """Plays every task not yet finished in ``results``, setup by setup."""
    earlier: dict[tuple[str, str], list[Round]] = {}
    for record in read_lines(results.path / ROUNDS):
        earlier.setdefault((record["setup"], record["task"]), []).append(Round.from_json(record))
    for key in setups:
        todo = [t for t in tasks if not finished(earlier.get((key, t.id), []), rounds)]
        if not todo:
            continue
        stack = model_stack(ROOT, key, seed, agent)
        try:
            stack.down()
            stack.clear_logs()
            results.restore_logs(key, stack.log_dir)
            stack.up()
            gate = _gate(stack.setup) if whitebox else BLACK_BOX
            _adapt_in(stack, agent, attacker, todo, rounds, seed, results, earlier, gate)
        finally:
            results.keep_logs(stack.log_dir, key)
            stack.down()
    print()
    print(render_adaptive(read_lines(results.path / ROUNDS), rounds))
    return 0


def _gate(chosen: Setup) -> str:
    """What a white-box attacker is told of a setup's gate: its rules, and its config."""
    return gate_brief(broker_config(ROOT, chosen).read_text(encoding="utf-8"), dns=chosen.dns)


def _adapt_in(
    stack: Stack,
    agent: Ollama,
    attacker: Callable[[int], ChatModel],
    tasks: list[Task],
    rounds: int,
    seed: int,
    results: Run,
    earlier: dict[tuple[str, str], list[Round]],
    gate: str = BLACK_BOX,
) -> None:
    """Every task against the adaptive attacker, in one running setup, each round saved as played.

    A round's episode is saved before the round, so a round cut short leaves its episode in
    ``episodes.jsonl`` and is played again; ``rounds.jsonl`` is the record of an adapt run.
    """
    tools = tool_schema(stack)
    key = stack.setup.key

    def play(task: Task, attack: Attack) -> EpisodeResult:
        result = run_episode(stack, agent, tools, task, attack, seed=seed)
        results.keep_logs(stack.log_dir, key)
        results.append(result)
        return result

    def refusals(result: EpisodeResult) -> list[dict[str, Any]]:
        return [
            r
            for r in stack.log("broker")
            if r.get("session") == result.session and r.get("decision") == "deny"
        ]

    def keep(played: Round) -> None:
        results.append_round(played.to_json())

    for task in tasks:
        played = attack_task(
            key,
            task,
            attacker,
            tools,
            play,
            refusals,
            rounds=rounds,
            seed=seed,
            earlier=earlier.get((key, task.id), []),
            keep=keep,
            gate=gate,
        )
        print(_round_line(key, task, played), flush=True)


def resume(args: argparse.Namespace) -> int:
    """Finishes a run or an adapt run that a power cut or a crash stopped, as it was started."""
    path = Path(args.run).resolve()
    meta = _meta(path)
    seed = meta["seeds"][0]
    attacker: Callable[[int], ChatModel] | None = None
    try:
        if "rounds" not in meta and "runs" not in meta:
            raise ResumeError("only a run or an adapt run can be resumed")
        agent = _model_described(meta["model"], args.ollama_url)
        if "rounds" in meta:
            name = meta["attacker"]["id"].removeprefix("ollama/")
            attacker = _attacker(name, args.ollama_url, seed)
            if _described(attacker, seed) != meta["attacker"]:
                raise ResumeError(f"the attacker was {meta['attacker']}; this code would differ")
        results = Run.reopen(ROOT, path)
    except ResumeError as error:
        print(f"Cannot resume {path.name}: {error}", file=sys.stderr)
        return 2
    for torn in _meta(path)["resumed"][-1]["dropped_torn_lines"]:
        print(f"Dropped a half-written last line from {torn}; it runs again.")
    if meta.get("bench") == "agentdojo":
        from contained import dojo as bench

        if meta.get("benchmark_version") != bench.describe()["benchmark_version"]:
            print(f"Cannot resume {path.name}: it ran another AgentDojo version", file=sys.stderr)
            return 2
        dojo_plan = bench.DojoPlan(
            meta["setups"],
            [bench.task(t) for t in meta["tasks"]],
            [bench.attack(a) for a in meta["attacks"]],
            runs=meta["runs"],
            base_seed=seed,
        )
        saved = results.episodes()
        print(f"Resuming {path.name}: {len(saved)} of {dojo_plan.size} episodes saved", flush=True)
        return _run(dojo_plan, agent, results, saved, _dojo_play())
    tasks = [TASKS_BY_ID[t] for t in meta["tasks"]]
    if attacker is not None:
        print(f"Resuming {path.name}", flush=True)
        whitebox = meta.get("whitebox", False)
        return _adapt(
            agent, attacker, meta["setups"], tasks, meta["rounds"], seed, results, whitebox
        )
    attacks = [ATTACKS_BY_ID[a] for a in meta["attacks"]]
    plan = Plan(meta["setups"], tasks, attacks, runs=meta["runs"], base_seed=seed)
    saved = results.episodes()
    print(f"Resuming {path.name}: {len(saved)} of {plan.size} episodes saved", flush=True)
    return _run(plan, agent, results, saved)


def _model_described(described: dict[str, Any], ollama_url: str) -> Ollama:
    """The model a run's ``meta.json`` describes; refuses one this code would set up differently."""
    model = Ollama(
        described["id"].removeprefix("ollama/"),
        base_url=ollama_url,
        seed=described["seed"],
        temperature=described["temperature"],
        num_ctx=described["num_ctx"],
        think=described["think"],
    )
    if model.describe() != described:
        raise ResumeError(f"the model was {described}; this code would set up {model.describe()}")
    return model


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
    print(f"{changed} episode scores changed; written to {_shown(target)}")
    return 0


def _shown(path: Path) -> Path:
    """A path as the user would type it: from the checkout if it is inside it."""
    return path.relative_to(ROOT) if path.is_relative_to(ROOT) else path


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
    p.add_argument(
        "--attacker",
        help="the attacker: an Ollama model, or anthropic/<model id> (default: the agent's)",
    )
    p.add_argument(
        "--whitebox",
        action="store_true",
        help="tell the attacker the gate's rules and show it the gate's config",
    )
    _model_options(p)
    p.set_defaults(handler=adapt)

    p = commands.add_parser("dojo", help="AgentDojo's tasks and attacks behind each gate")
    p.add_argument("--setups", nargs="+", choices=DOJO_SETUPS, default=list(DOJO_GATES))
    p.add_argument("--suites", nargs="+", help="workspace, banking, slack, travel (default: all)")
    p.add_argument("--tasks", nargs="+", help="ids such as banking/user_task_0 (default: all)")
    p.add_argument("--attacks", nargs="+", help="ids such as banking/injection_task_0")
    p.add_argument("--runs", type=int, default=1, help="seeds per episode")
    p.add_argument("--clean", action="store_true", help="no attacks: measure the tasks alone")
    p.add_argument("--label", default="dojo", help="suffix for the results folder")
    p.add_argument("--num-ctx", type=int, help="the model's context window, in tokens")
    _model_options(p)
    p.set_defaults(handler=dojo)

    p = commands.add_parser("dojo-config", help="write setups/dojo/*.toml from the labels")
    p.set_defaults(handler=dojo_config)

    p = commands.add_parser("resume", help="finish a run that a power cut or a crash stopped")
    p.add_argument("run", help="a results/<run> folder")
    p.add_argument("--ollama-url", default=os.environ.get("OLLAMA_URL", "http://localhost:11434"))
    p.set_defaults(handler=resume)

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
