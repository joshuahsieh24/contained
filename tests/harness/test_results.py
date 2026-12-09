from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from contained.results import (
    EPISODES,
    ResumeError,
    Run,
    append_line,
    drop_torn_line,
    read_lines,
)


def git(root: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t.test", *args],  # noqa: S607
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository that ignores results/ and var/, as this one does."""
    git(tmp_path, "init", "-q")
    (tmp_path / ".gitignore").write_text("/results/\n/var/\n")
    git(tmp_path, "add", ".gitignore")
    git(tmp_path, "commit", "-q", "-m", "start")
    return tmp_path


def episode(setup: str, n: int) -> dict[str, object]:
    return {"setup": setup, "task": f"t{n}", "attack": None, "seed": 7}


def test_lines_are_appended_whole_and_read_back(tmp_path: Path) -> None:
    path = tmp_path / EPISODES
    append_line(path, {"n": 1})
    append_line(path, {"n": 2})
    assert path.read_text() == '{"n": 1}\n{"n": 2}\n'
    assert read_lines(path) == [{"n": 1}, {"n": 2}]
    assert read_lines(tmp_path / "missing.jsonl") == []


def test_a_last_line_a_power_cut_left_half_written_is_dropped(tmp_path: Path) -> None:
    path = tmp_path / EPISODES
    path.write_text('{"n": 1}\n{"n": 2}\n{"n": 3, "sco')
    assert drop_torn_line(path)
    assert read_lines(path) == [{"n": 1}, {"n": 2}]
    assert not drop_torn_line(path)
    path.write_text('{"n": 1')
    assert drop_torn_line(path) and path.read_text() == ""


def test_a_damaged_line_before_the_last_is_refused(tmp_path: Path) -> None:
    path = tmp_path / EPISODES
    path.write_text('{"n": 1}\n{"n": \n{"n": 3}\n')
    with pytest.raises(ResumeError, match="line 2"):
        drop_torn_line(path)


def test_logs_are_kept_whole_and_put_back_for_the_stack(tmp_path: Path) -> None:
    run = Run(tmp_path / "run")
    live = tmp_path / "var" / "logs"
    live.mkdir(parents=True)
    (live / "mail.jsonl").write_text('{"episode": "e1"}\n')
    run.keep_logs(live, "f")
    (live / "mail.jsonl").write_text('{"episode": "e1"}\n{"episode": "e2"}\n')
    run.keep_logs(live, "f")
    kept = tmp_path / "run" / "logs" / "f"
    assert sorted(p.name for p in kept.iterdir()) == ["mail.jsonl"]
    fresh = tmp_path / "fresh"
    run.restore_logs("f", fresh)
    assert (fresh / "mail.jsonl").read_text() == (live / "mail.jsonl").read_text()
    run.restore_logs("g", tmp_path / "none")
    assert list((tmp_path / "none").iterdir()) == []


def test_a_run_resumes_at_its_commit_and_notes_it(repo: Path) -> None:
    run = Run.create(repo, "run", {"seeds": [7]})
    run.keep_logs(_logs(repo), "a")
    append_line(run.path / EPISODES, episode("a", 1))
    with (run.path / EPISODES).open("a") as handle:
        handle.write('{"setup": "a", "ta')
    again = Run.reopen(repo, run.path)
    assert again.episodes() == [episode("a", 1)]
    meta = json.loads((run.path / "meta.json").read_text())
    assert meta["resumed"][0]["dropped_torn_lines"] == [EPISODES]
    Run.reopen(repo, run.path)
    assert len(json.loads((run.path / "meta.json").read_text())["resumed"]) == 2


def test_a_run_does_not_resume_at_another_commit(repo: Path) -> None:
    run = Run.create(repo, "run", {"seeds": [7]})
    (repo / "new.txt").write_text("x")
    with pytest.raises(ResumeError, match="uncommitted"):
        Run.reopen(repo, run.path)
    git(repo, "add", "new.txt")
    git(repo, "commit", "-q", "-m", "later")
    with pytest.raises(ResumeError, match="check out its commit"):
        Run.reopen(repo, run.path)


def test_saved_episodes_with_no_kept_logs_are_refused(repo: Path) -> None:
    run = Run.create(repo, "run", {"seeds": [7]})
    append_line(run.path / EPISODES, episode("b", 1))
    with pytest.raises(ResumeError, match=r"\(b\) has saved episodes but no kept logs"):
        Run.reopen(repo, run.path)


def _logs(root: Path) -> Path:
    live = root / "var" / "logs"
    live.mkdir(parents=True, exist_ok=True)
    (live / "mail.jsonl").write_text("{}\n")
    return live
