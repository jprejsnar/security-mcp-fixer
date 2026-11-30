"""Verify that a run cut off by an IDE shutdown or crash can be resumed or aborted."""

import logging
import os
from unittest.mock import Mock

import pytest

from gitlab_security_mcp import run_recovery, server, workflow
from gitlab_security_mcp.engine import Engine
from tests.conftest import commit_all, git

BRANCH = "security-fixes-2026-11-30"
BASE = "base\n"
FINISHED_EDIT = "finished job edit\n"


@pytest.fixture
def interrupted(repo):
    """Leave a run stopped in job 3, with one finished-job edit and half-done edits."""
    (repo / "pkg.txt").write_text(BASE, encoding="utf-8")
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    git(repo, "checkout", "-b", BRANCH)
    first = Engine(repo, gitlab=Mock(), advisory=Mock())
    workflow.start(first)
    first.state.branch_name = BRANCH
    first.state.status = "FINDINGS_LISTED"
    workflow.advance(first)
    (repo / "pkg.txt").write_text(FINISHED_EDIT, encoding="utf-8")
    workflow.advance(first)
    (repo / "pkg.txt").write_text("half-done\n", encoding="utf-8")
    (repo / "app.txt").write_text("half-done\n", encoding="utf-8")
    (repo / "new.txt").write_text("half-done\n", encoding="utf-8")
    # A crashed process holds no lock; closing the engine releases it the same way.
    first.close()
    yield repo
    run_recovery.release_run(repo)


def test_resume_restarts_only_the_interrupted_job(interrupted):
    """Continue keeps finished jobs and their edits and undoes the half-done job."""
    # Arrange
    engine = Engine(interrupted, gitlab=Mock(), advisory=Mock())
    found = run_recovery.interrupted_run(interrupted)

    # Act
    result = run_recovery.resume_run(engine)

    # Assert
    assert found["status"] == "PRIOR_RUN_INTERRUPTED"
    assert found["interrupted_job"] == 3
    assert result["status"] == "RUN_RESUMED"
    assert result["next_tool"] == "complete_security_run"
    assert (interrupted / "pkg.txt").read_text(encoding="utf-8") == FINISHED_EDIT
    assert (interrupted / "app.txt").read_text(encoding="utf-8") == BASE
    assert not (interrupted / "new.txt").exists()
    jobs = engine.state.workflow["jobs"]
    assert [job["status"] for job in jobs[:3]] == ["FINISHED", "FINISHED", "RUNNING"]
    assert engine.state.branch_name == BRANCH
    assert run_recovery.interrupted_run(interrupted) is None
    engine.close()


def test_abort_stashes_edits_and_leaves_a_clean_main(interrupted):
    """Abort keeps the edits recoverable and lets a new run pass prechecks."""
    # Arrange
    engine = Engine(interrupted, gitlab=Mock(), advisory=Mock())

    # Act
    result = run_recovery.abort_run(engine)

    # Assert
    assert result["status"] == "PRIOR_RUN_ABORTED"
    assert result["branch"] == "main"
    assert result["branch_deleted"] is True
    assert git(interrupted, "branch", "--show-current").stdout.strip() == "main"
    assert engine.git.changed_paths() == {}
    assert result["stash"] in git(interrupted, "stash", "list").stdout
    assert BRANCH not in git(interrupted, "branch", "--list").stdout
    assert engine.state.status == "NOT_STARTED"
    assert run_recovery.interrupted_run(interrupted) is None
    engine.close()


def test_a_run_owned_by_another_live_server_is_not_offered(interrupted):
    """Another editor window's active run must not be resumed or aborted from here."""
    # Arrange
    lock_path = interrupted / run_recovery.RESUME_DIRECTORY / "owner.lock"
    handle = os.open(lock_path, os.O_RDWR)
    run_recovery._lock(handle)

    # Act
    try:
        found = run_recovery.interrupted_run(interrupted)
    finally:
        run_recovery._unlock(handle)
        os.close(handle)

    # Assert
    assert found is None


def test_tool_calls_ask_for_a_decision_before_running(interrupted):
    """Every tool except the resolver and status waits for continue or abort."""
    # Arrange
    arguments = {"repo_root": str(interrupted)}

    # Act
    blocked = server._recovery_notice("run_prechecks", arguments)
    status = server._recovery_notice("get_run_status", arguments)
    resolver = server._recovery_notice("resolve_interrupted_run", arguments)

    # Assert
    assert blocked["status"] == "PRIOR_RUN_INTERRUPTED"
    assert blocked["next_tool"] == "resolve_interrupted_run"
    assert "ask the user" in blocked["message"].lower()
    assert status is None
    assert resolver is None


def test_resume_refuses_and_logs_when_the_checkout_moved(interrupted, caplog):
    """A newer commit must not be overwritten, and the refusal must be diagnosable."""
    # Arrange
    commit_all(interrupted, "user work after the crash")
    engine = Engine(interrupted, gitlab=Mock(), advisory=Mock())

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        result = run_recovery.resume_run(engine)

    # Assert
    assert result["status"] == "RESUME_BLOCKED"
    assert "abort" in result["reason"]
    warning = next(
        record
        for record in caplog.records
        if record.levelno == logging.WARNING
        and "interrupted-run resume" in record.getMessage()
    )
    assert warning.exc_info is not None
    assert not run_recovery.owns_run(interrupted)
    engine.close()


def test_a_finished_run_leaves_nothing_to_resume(repo):
    """Completing the last job clears the checkpoint and releases ownership."""
    # Arrange
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())
    workflow.start(engine)

    # Act
    for _ in range(workflow.JOB_COUNT):
        workflow.advance(engine)
    owned = run_recovery.owns_run(repo)
    engine.close()

    # Assert
    assert owned is False
    assert run_recovery.interrupted_run(repo) is None
