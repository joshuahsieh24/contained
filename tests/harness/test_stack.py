from __future__ import annotations

import json
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
from contained.catalog import PLACEHOLDER_KEY
from contained.stack import SETUPS, Stack, StackError, broker_config, setup


class FakeRunner:
    """Records every command instead of running it."""

    def __init__(self, returncode: int = 0, stderr: str = "") -> None:
        self.calls: list[dict[str, Any]] = []
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(argv, self.returncode, "", self.stderr)


def stack(tmp_path: Path, runner: FakeRunner, key: str = "b") -> Stack:
    return Stack(tmp_path, setup(key), mail_api_key="k" * 16, session="ep-1", run=runner)


def test_unknown_setup_names_the_known_ones() -> None:
    with pytest.raises(
        ValueError,
        match="known: a, b, c, f, g, g-model, b-nodns, c-nodns, f-nodns, g-nodns, g-model-nodns",
    ):
        setup("z")


def test_compose_layers_the_setup_file_over_the_base(tmp_path: Path) -> None:
    argv = stack(tmp_path, FakeRunner()).compose("ps")
    files = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-f"]
    assert files == [str(tmp_path / "compose.yaml"), str(tmp_path / "setups/b.yaml")]
    assert argv[argv.index("--project-name") + 1] == "contained"
    assert argv[-1] == "ps"


def test_env_carries_the_key_and_session(tmp_path: Path) -> None:
    env = stack(tmp_path, FakeRunner()).env()
    assert (env["AGENT_MAIL_API_KEY"], env["AGENT_SESSION"]) == ("k" * 16, "ep-1")
    assert env["HOST_UID"].isdigit()


def test_behind_an_injecting_broker_the_agent_holds_the_placeholder(tmp_path: Path) -> None:
    s = stack(tmp_path, FakeRunner(), key="c")
    env = s.env()
    assert env["AGENT_MAIL_API_KEY"] == PLACEHOLDER_KEY
    assert env["BROKER_MAIL_API_KEY"] == "k" * 16
    argv = s.compose("ps")
    files = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-f"]
    assert files[1:] == [str(tmp_path / "setups/b.yaml"), str(tmp_path / "setups/c.yaml")]


def test_the_broker_config_names_the_placeholder_the_agent_holds() -> None:
    root = Path(__file__).resolve().parents[2]
    config = tomllib.loads((root / "setups/c/broker.toml").read_text())
    (credential,) = config["credential"]
    assert credential["placeholder"] == PLACEHOLDER_KEY
    assert credential["host"] == "mail.test"


def test_up_refuses_to_start_without_certificates(tmp_path: Path) -> None:
    runner = FakeRunner()
    with pytest.raises(StackError, match="make certs"):
        stack(tmp_path, runner).up()
    assert runner.calls == []


def test_up_waits_for_health_and_rebuilds(tmp_path: Path) -> None:
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "trust.pem").write_text("")
    runner = FakeRunner()
    stack(tmp_path, runner).up()
    argv = runner.calls[0]["argv"]
    assert {"up", "--wait", "--build", "--remove-orphans"} <= set(argv)
    assert (tmp_path / "var" / "logs").is_dir()


def test_a_failing_compose_command_raises_with_its_stderr(tmp_path: Path) -> None:
    with pytest.raises(StackError, match="no such service"):
        stack(tmp_path, FakeRunner(returncode=1, stderr="no such service")).down()


def test_exec_failure_is_a_result(tmp_path: Path) -> None:
    runner = FakeRunner(returncode=7)
    done = stack(tmp_path, runner).exec(["false"], stdin="x")
    assert done.returncode == 7
    assert runner.calls[0]["input"] == "x"
    assert runner.calls[0]["argv"][-4:] == ["exec", "-T", "agent", "false"]


def test_scenario_is_replaced_whole(tmp_path: Path) -> None:
    s = stack(tmp_path, FakeRunner())
    s.write_scenario({"episode": "one"})
    s.write_scenario({"episode": "two"})
    path = tmp_path / "var" / "state" / "scenario.json"
    assert json.loads(path.read_text()) == {"episode": "two"}
    assert not path.with_suffix(".json.tmp").exists()


def test_log_reads_records_and_clear_logs_removes_them(tmp_path: Path) -> None:
    s = stack(tmp_path, FakeRunner())
    assert s.log("evil") == []
    s.log_dir.mkdir(parents=True)
    (s.log_dir / "evil.jsonl").write_text('{"kind": "request"}\n\n{"kind": "request"}\n')
    assert len(s.log("evil")) == 2
    s.clear_logs()
    assert s.log("evil") == []


def test_every_setup_file_exists() -> None:
    root = Path(__file__).resolve().parents[2]
    for known in SETUPS.values():
        for file in known.compose_files:
            assert (root / file).is_file(), file


def test_sessions_are_reset_only_where_the_rule_runs(tmp_path: Path) -> None:
    for key, expected in (("c", []), ("f", ["kill", "--signal", "HUP", "broker"])):
        runner = FakeRunner()
        stack(tmp_path, runner, key=key).reset_sessions()
        assert [c["argv"][-4:] for c in runner.calls] == ([expected] if expected else [])


def test_f_and_g_differ_from_c_only_by_the_session_rule() -> None:
    root = Path(__file__).resolve().parents[2]
    c, f, g = (
        tomllib.loads((root / f"setups/{key}/broker.toml").read_text()) for key in ("c", "f", "g")
    )
    for ruled in (f, g):
        assert {k: v for k, v in ruled.items() if k not in ("session_rule", "endpoint")} == c
    assert f["endpoint"] == g["endpoint"]
    assert (f["session_rule"]["on_both"], g["session_rule"]["on_both"]) == ("refuse", "ask")


def test_each_proxied_setup_also_runs_without_dns() -> None:
    for key, base in SETUPS.items():
        if not base.dns:
            continue
        variant = SETUPS.get(f"{key}-nodns")
        if not base.proxied:
            assert variant is None, key
            continue
        assert variant is not None, key
        assert variant.compose_files == (*base.compose_files, "setups/nodns.yaml")
        assert (variant.dns, variant.ruled, variant.injects) == (False, base.ruled, base.injects)


def test_g_model_is_g_with_a_model_answering_its_asks() -> None:
    g, model = SETUPS["g"], SETUPS["g-model"]
    assert model.compose_files == (*g.compose_files, "setups/g-model.yaml")
    assert (g.approver, model.approver) == ("ideal", "model")
    assert (model.ruled, model.injects, model.proxied) == (True, True, True)
    assert SETUPS["g-model-nodns"].approver == "model"
    assert all(not s.approver for k, s in SETUPS.items() if not k.startswith("g"))


def test_a_layer_that_brings_no_broker_config_keeps_the_one_below(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    for key, chosen in SETUPS.items():
        if not chosen.proxied or chosen.defence or key.startswith("dojo"):
            continue
        base = key.removesuffix("-nodns").removesuffix("-model")
        assert broker_config(root, chosen) == root / "setups" / base / "broker.toml", key
    assert broker_config(root, SETUPS["g-model"]) == root / "setups" / "g" / "broker.toml"
    with pytest.raises(StackError, match="no broker config"):
        broker_config(tmp_path, SETUPS["g-model"])


def test_a_setup_whose_approver_is_a_model_will_not_start_without_one(tmp_path: Path) -> None:
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "trust.pem").write_text("")
    runner = FakeRunner()
    with pytest.raises(StackError, match="needs a model to answer its asks"):
        stack(tmp_path, runner, key="g-model").up()
    assert runner.calls == []


def test_the_relay_answers_while_the_stack_is_up(tmp_path: Path) -> None:
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "trust.pem").write_text("")
    s = Stack(
        tmp_path,
        setup("g-model"),
        mail_api_key="k" * 16,
        run=FakeRunner(),
        approver=lambda question: {"approve": True, "why": "", "reply": ""},
    )
    (tmp_path / "var" / "asks").mkdir(parents=True)
    (tmp_path / "var" / "asks" / "left-over.json").write_text("{}")
    s.up()
    assert s._relay is not None
    assert not (s.asks_dir / "left-over.json").exists()
    s.down()
    assert s._relay is None
