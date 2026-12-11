"""Verify that a run cut off by an IDE shutdown or crash can be resumed or aborted."""

import errno
import json
import logging
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from gitlab_security_mcp import server, workflow
from gitlab_security_mcp.engine import Engine
from tests.conftest import commit_all, git

BRANCH = "security-fixes-2026-11-30"
BASE = "base\n"
FINISHED_EDIT = "finished job edit\n"
OFFICE_OWNER_FILE = "~$Report.xlsx"
OWNER_LOCK_FILENAME = "gitlab-security-mcp.owner.lock"
LEGACY_OWNER_LOCK_FILENAME = "owner.lock"
ERRNO_LOG_FIELD = "errno="
_RUN_CONTEXT_LOG_PREFIX = "Run context "
_PRECHECK_FAILED_STATUS = "PRECHECK_FAILED"
_WORKFLOW_BLOCKER_LOG_PREFIX = "Workflow blocked "
_DIRTY_CHECKOUT_BLOCKER = "Working tree not clean."


def test_claim_logs_runtime_context_once_inside_the_run_boundary(repo, caplog):
    """The archived run has its own version and resource scope, not only startup logs."""
    # Arrange
    from gitlab_security_mcp import __version__

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        first = workflow.claim_run(repo)
        repeated = workflow.claim_run(repo)
    workflow.release_run(repo)
    contexts = [
        json.loads(record.message.removeprefix(_RUN_CONTEXT_LOG_PREFIX))
        for record in caplog.records
        if record.message.startswith(_RUN_CONTEXT_LOG_PREFIX)
    ]

    # Assert
    assert first is repeated is None
    assert len(contexts) == 1
    assert contexts[0]["server_version"] == __version__
    assert contexts[0]["python_version"]
    assert contexts[0]["repo_root"] == str(repo.resolve())
    assert (
        contexts[0]["child_resource_scope"] == workflow._RUN_CHILD_RESOURCES_UNMEASURED
    )


@pytest.fixture
def interrupted(repo):
    """Leave a run stopped in job 3, with one finished-job edit and half-done edits."""
    (repo / "pkg.txt").write_text(BASE, encoding="utf-8")
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    git(repo, "checkout", "-b", BRANCH)
    first = Engine(repo, gitlab=Mock(), advisory=Mock())
    assert workflow.claim_run(repo, first.git) is None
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
    workflow.release_run(repo)


def test_resume_restarts_only_the_interrupted_job(interrupted):
    """Continue keeps finished jobs and their edits and undoes the half-done job."""
    # Arrange
    engine = Engine(interrupted, gitlab=Mock(), advisory=Mock())
    found = workflow.interrupted_run(interrupted)

    # Act
    result = workflow.resume_run(engine)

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
    assert workflow.interrupted_run(interrupted) is None
    engine.close()


def test_checkpoint_preserves_a_file_another_program_holds_open(repo, monkeypatch):
    """An open Office owner file must not stop the checkpoint or be deleted on resume."""
    # Arrange
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    git(repo, "checkout", "-b", BRANCH)
    first = Engine(repo, gitlab=Mock(), advisory=Mock())
    assert workflow.claim_run(repo, first.git) is None
    workflow.start(first)
    first.state.branch_name = BRANCH
    first.state.status = "FINDINGS_LISTED"
    (repo / "app.txt").write_text(FINISHED_EDIT, encoding="utf-8")
    held = repo / OFFICE_OWNER_FILE
    held.write_text("owner", encoding="utf-8")
    read_bytes = Path.read_bytes

    def held_open(path):
        """Model Excel holding its owner file open."""
        if path.name == OFFICE_OWNER_FILE:
            raise PermissionError(errno.EACCES, "held open", str(path))
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", held_open)

    # Act
    workflow.advance(first)
    first.close()
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())
    result = workflow.resume_run(engine)

    # Assert
    try:
        assert result["status"] == "RUN_RESUMED"
        assert result["preserved_files"] == [OFFICE_OWNER_FILE]
        assert held.exists()
        assert (repo / "app.txt").read_text(encoding="utf-8") == FINISHED_EDIT
    finally:
        engine.close()


def test_abort_stashes_edits_and_leaves_a_clean_main(interrupted):
    """Abort keeps the edits recoverable and lets a new run pass prechecks."""
    # Arrange
    engine = Engine(interrupted, gitlab=Mock(), advisory=Mock())

    # Act
    result = workflow.abort_run(engine)

    # Assert
    assert result["status"] == "PRIOR_RUN_ABORTED"
    assert result["branch"] == "main"
    assert result["branch_deleted"] is True
    assert git(interrupted, "branch", "--show-current").stdout.strip() == "main"
    assert engine.git.changed_paths() == {}
    assert result["stash"] in git(interrupted, "stash", "list").stdout
    assert BRANCH not in git(interrupted, "branch", "--list").stdout
    assert engine.state.status == "NOT_STARTED"
    assert workflow.interrupted_run(interrupted) is None
    engine.close()


@pytest.mark.parametrize("legacy", [False, True])
def test_a_run_owned_by_another_live_server_is_not_offered(interrupted, legacy, caplog):
    """Another editor window's active run must not be resumed or aborted from here."""
    # Arrange
    if legacy:
        lock_path = interrupted / workflow.RESUME_DIRECTORY / LEGACY_OWNER_LOCK_FILENAME
    else:
        lock_path = interrupted / ".git" / OWNER_LOCK_FILENAME
    handle = os.open(lock_path, os.O_RDWR | os.O_CREAT)
    workflow._lock(handle)

    # Act
    try:
        found = workflow.interrupted_run(interrupted)
    finally:
        os.close(handle)

    # Assert
    assert found["status"] == "RUN_ACTIVE_ELSEWHERE"
    assert found["lock_path"] == str(lock_path)
    assert str(lock_path) in caplog.text
    assert ERRNO_LOG_FIELD in caplog.text


def test_precheck_blocker_logs_the_reason_before_retry_replaces_state(
    repo, monkeypatch, caplog
):
    """A dirty checkout refusal must explain the archived PRECHECK_FAILED receipt."""
    # Arrange
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(engine.git, "branch_exists_on_origin", Mock(return_value=False))
    (repo / "dirty.txt").write_text("uncommitted data\n", encoding="utf-8")

    # Act
    try:
        result = server.run_prechecks(str(repo))
    finally:
        engine.close()
    blockers = [
        record.message
        for record in caplog.records
        if record.message.startswith(_WORKFLOW_BLOCKER_LOG_PREFIX)
    ]

    # Assert
    assert result["status"] == _PRECHECK_FAILED_STATUS
    assert result["no_changes_attempted"] is True
    assert len(blockers) == 1
    assert result["reason"] == _DIRTY_CHECKOUT_BLOCKER
    assert result["reason"] in blockers[0]
    assert str(repo) in blockers[0]
    assert engine.state.workflow["blocked"] == result["reason"]


def test_prechecks_do_not_replace_state_if_lock_fails(repo, monkeypatch, caplog):
    """Lock I/O errors stop the new run instead of impersonating a live owner."""
    # Arrange
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())
    prechecks = Mock()
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(engine, "run_prechecks", prechecks)

    def failed_lock(handle):
        """Model an OS lock failure unrelated to contention."""
        raise OSError(errno.EIO, "simulated lock I/O error")

    monkeypatch.setattr(workflow, "_lock", failed_lock)

    # Act
    result = server.run_prechecks(str(repo))

    # Assert
    assert result["status"] == "RUN_OWNER_LOCK_ERROR"
    assert result["operation"] == "open and acquire lock"
    assert result["no_changes_attempted"] is True
    assert not engine.state.workflow
    prechecks.assert_not_called()
    assert any(ERRNO_LOG_FIELD in r.message and r.exc_info for r in caplog.records)
    engine.close()


def test_linked_worktree_lock_is_outside_git_clean_scope(repo, tmp_path):
    """Git metadata is isolated per worktree and never appears in untracked files."""
    # Arrange
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    worktree = tmp_path / "linked"
    git(repo, "worktree", "add", "--detach", str(worktree))
    engine = Engine(worktree, gitlab=Mock(), advisory=Mock())

    # Act
    try:
        assert workflow.claim_run(worktree, engine.git) is None
        lock_path = engine.git.git_directory() / OWNER_LOCK_FILENAME
        untracked = git(worktree, "ls-files", "--others", "--exclude-standard").stdout

        # Assert
        assert lock_path.is_file()
        assert not lock_path.is_relative_to(worktree)
        assert OWNER_LOCK_FILENAME not in untracked
    finally:
        engine.close()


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
        result = workflow.resume_run(engine)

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
    assert not workflow.owns_run(interrupted)
    engine.close()


def test_a_finished_run_leaves_nothing_to_resume(repo):
    """Completing the last job clears the checkpoint and releases ownership."""
    # Arrange
    (repo / "app.txt").write_text(BASE, encoding="utf-8")
    commit_all(repo)
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())
    assert workflow.claim_run(repo, engine.git) is None
    workflow.start(engine)

    # Act
    for _ in range(workflow.JOB_COUNT):
        workflow.advance(engine)
    owned = workflow.owns_run(repo)
    engine.close()

    # Assert
    assert owned is False
    assert workflow.interrupted_run(repo) is None


def test_abort_does_not_stash_work_after_checkpoint_disappears(repo):
    """A stale recovery prompt cannot stash changes without a live checkpoint."""
    # Arrange
    pending = repo / "unsaved.txt"
    pending.write_text("user work\n", encoding="utf-8")
    engine = Engine(repo, gitlab=Mock(), advisory=Mock())

    # Act
    try:
        result = workflow.abort_run(engine)

        # Assert
        assert result["status"] == "NO_INTERRUPTED_RUN"
        assert pending.read_text(encoding="utf-8") == "user work\n"
        assert not workflow.owns_run(repo)
    finally:
        engine.close()
