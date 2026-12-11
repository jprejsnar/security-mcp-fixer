"""Verify editor progress snapshots are truthful inspection data."""

import json
import os
import time
from pathlib import Path

import pytest

from gitlab_security_mcp.progress import publish as progress
from gitlab_security_mcp.util import atomic_write_text


def test_shared_file_lock_has_a_bounded_wait(tmp_path, monkeypatch):
    """A competing process cannot make a shared diagnostics lock wait indefinitely."""
    # Arrange
    from gitlab_security_mcp import util

    name = tmp_path / "contended.lock"
    tick = iter((0.0, 1.0))
    monkeypatch.setattr(util, "_FILE_LOCK_TIMEOUT_SECONDS", 0.5)
    with util.cross_process_lock(name):
        monkeypatch.setattr(util, "perf_counter", lambda: next(tick))

        # Act
        with pytest.raises(TimeoutError, match="contended"):
            with util.cross_process_lock(name):
                # Assert
                pytest.fail("A second independent handle acquired the occupied lock")


def test_atomic_write_replaces_long_file_name(tmp_path):
    """Do not enlarge a legal destination name with a temporary-file suffix."""
    # Arrange
    name = "x" * 250
    path = tmp_path / name
    path.write_text("before", encoding="utf-8")

    # Act
    atomic_write_text(path, "after")

    # Assert
    assert path.read_text(encoding="utf-8") == "after"
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("failure", ["transient", "persistent", "unrelated"])
def test_atomic_progress_write_handles_windows_reader_locks(
    tmp_path, monkeypatch, failure
):
    """Retry transient Windows locks without losing old data or hiding persistent errors."""
    # Arrange
    from gitlab_security_mcp import util

    path = tmp_path / "progress.json"
    path.write_text("before", encoding="utf-8")
    replace = os.replace
    attempts = []
    waits = []

    def locked_replace(source, target):
        """Model an editor briefly opening the progress file without delete sharing."""
        attempts.append(target)
        if failure != "transient" or len(attempts) == 1:
            error = PermissionError("reader holds the file")
            if failure != "unrelated":
                error.winerror = 5
            raise error
        replace(source, target)

    monkeypatch.setattr(util.os, "replace", locked_replace)
    monkeypatch.setattr(util, "sleep", waits.append)

    # Act
    if failure == "transient":
        atomic_write_text(path, "after")
        assert path.read_text(encoding="utf-8") == "after"
        assert len(attempts) == 2
        assert waits
    else:
        with pytest.raises(PermissionError, match="reader holds"):
            atomic_write_text(path, "after")
        assert path.read_text(encoding="utf-8") == "before"
        assert bool(waits) is (failure == "persistent")
    # Assert
    assert sorted(tmp_path.iterdir()) == [path]


def test_background_activity_is_persisted_after_the_initiating_tool_finishes(tmp_path):
    """Keep distinct task owners so a returned request cannot complete its worker."""
    # Arrange
    progress.publish(tmp_path, "request", "Select fixes", "Opening")
    progress.publish(tmp_path, "worker", "Build", "Resolving dependencies")

    # Act
    progress.publish(
        tmp_path, "request", "Select fixes", "Window shown", status="FINISHED"
    )
    snapshot = json.loads(
        (tmp_path / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )

    # Assert
    tasks = {item["id"]: item for item in snapshot["tasks"]}
    assert tasks["worker"]["status"] == "RUNNING"
    assert tasks["worker"]["total"] is None
    assert tasks["request"]["status"] == "FINISHED"


def test_progress_snapshot_carries_host_model_usage(tmp_path, monkeypatch):
    """The progress file keeps the host's billed and reasoning counts."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import record_model_usage
    from gitlab_security_mcp.util import mark_server_log_start

    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )
    checkout = tmp_path / "checkout"
    mark_server_log_start(checkout)
    record_model_usage(
        {
            "input_tokens": 10,
            "output_tokens": 2,
            "reasoning_tokens": 1,
            "cwd": str(checkout),
        }
    )

    # Act
    progress.publish(checkout, "request", "Select fixes", "Opening")
    snapshot = json.loads(
        (tmp_path / "checkout" / ".security-mcp" / "progress.json").read_text(
            encoding="utf-8"
        )
    )

    # Assert
    assert snapshot["model_usage"]["billed_tokens"] == 12
    assert snapshot["model_usage"]["reasoning_tokens"] == 1


def test_another_checkout_usage_stays_off_this_progress(tmp_path, monkeypatch):
    """Two editors keep their token counts on their own checkouts."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import record_model_usage

    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )
    first = tmp_path / "one"
    second = tmp_path / "two"
    record_model_usage({"input_tokens": 10, "output_tokens": 1, "cwd": str(first)})
    record_model_usage({"input_tokens": 50, "output_tokens": 5, "cwd": str(second)})

    # Act
    progress.publish(first, "request", "Select fixes", "Opening")
    progress.publish(second, "request", "Select fixes", "Opening")
    first_snapshot = json.loads(
        (first / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )
    second_snapshot = json.loads(
        (second / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )

    # Assert
    assert first_snapshot["model_usage"]["billed_tokens"] == 11
    assert second_snapshot["model_usage"]["billed_tokens"] == 55
    assert first_snapshot["repo_root"] != second_snapshot["repo_root"]


def test_invalid_progress_does_not_replace_valid_coverage(tmp_path):
    """Refuse impossible percentages without losing the last valid receipt."""
    # Arrange
    progress.publish(tmp_path, "audit", "Audit", "Read caller", completed=1, total=3)

    # Act
    with pytest.raises(ValueError, match="counts"):
        progress.publish(tmp_path, "audit", "Audit", "Invalid", completed=4, total=3)
    snapshot = json.loads(
        (tmp_path / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )

    # Assert
    assert snapshot["tasks"][0]["completed"] == 1
    assert snapshot["tasks"][0]["total"] == 3


def test_final_workflow_receipt_survives_more_than_ten_finished_tool_calls(tmp_path):
    """Keep the newly completed workflow even though its owner was inserted first."""
    # Arrange
    progress.publish(tmp_path, "workflow", "Seven jobs", "Starting")
    for index in range(15):
        progress.publish(tmp_path, str(index), "Tool", "Finished", status="FINISHED")

    # Act
    progress.publish(
        tmp_path,
        "workflow",
        "Seven jobs",
        "Final report ready",
        status="FINISHED",
        completed=7,
        total=7,
        unit="jobs finished",
        final_report=True,
    )
    snapshot = json.loads(
        (tmp_path / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )

    # Assert
    assert len(snapshot["tasks"]) == 10
    task = next(item for item in snapshot["tasks"] if item["id"] == "workflow")
    assert task["final_report"] is True
    assert task["completed"] == 7
    progress.publish(
        tmp_path, "workflow", "Seven jobs", "Late cleanup", status="FINISHED"
    )
    repeated = json.loads(
        (tmp_path / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )
    assert (
        next(item for item in repeated["tasks"] if item["id"] == "workflow")[
            "started_at"
        ]
        == task["started_at"]
    )


def test_progress_is_mirrored_for_editors_that_did_not_open_the_checkout(
    tmp_path, isolated_progress_mirror
):
    """The GUI must find a run even when the audited checkout is not a workspace folder."""
    # Arrange
    first, second = tmp_path / "one", tmp_path / "two"

    # Act
    progress.publish(first, "audit", "Audit", "Reading", completed=1, total=4)
    progress.publish(second, "audit", "Audit", "Reading")

    # Assert
    local = (first / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    mirrored = progress.mirror_path(first)
    assert mirrored.parent == isolated_progress_mirror
    assert mirrored.read_text(encoding="utf-8") == local
    assert json.loads(local)["repo_root"] == str(first)
    assert progress.mirror_path(second) != mirrored
    assert len(list(isolated_progress_mirror.glob("*.json"))) == 2


_EDITOR_PROGRESS = (".security-mcp", "progress.json")


def _messages(root: Path) -> dict[str, str]:
    """Return each task's message from a checkout's editor progress file."""
    snapshot = json.loads(root.joinpath(*_EDITOR_PROGRESS).read_text(encoding="utf-8"))
    return {task["id"]: task["message"] for task in snapshot["tasks"]}


def test_rapid_running_updates_are_coalesced_but_status_changes_are_immediate(
    tmp_path, monkeypatch
):
    """Fewer replaces collide with the editor's read; final states are never delayed."""
    # Arrange
    monkeypatch.setattr(progress, "_MIN_REWRITE_SECONDS", 60)
    progress.publish(tmp_path, "job", "Job", "first")

    # Act
    progress.publish(tmp_path, "job", "Job", "second")
    deferred = _messages(tmp_path)
    progress.flush_pending()
    flushed = _messages(tmp_path)
    progress.publish(tmp_path, "job", "Job", "third")
    progress.publish(tmp_path, "job", "Job", "done", status="FINISHED")
    finished = _messages(tmp_path)

    # Assert
    assert deferred == {"job": "first"}
    assert flushed == {"job": "second"}
    assert finished == {"job": "done"}
    assert progress._pending == {}


def test_unchanged_progress_is_not_rewritten(tmp_path):
    """A snapshot whose only change is its timestamp is not replaced again."""
    # Arrange
    progress.publish(tmp_path, "job", "Job", "same", status="WAITING_FOR_AI")
    path = tmp_path.joinpath(*_EDITOR_PROGRESS)
    before = path.read_text(encoding="utf-8")

    # Act
    progress.publish(tmp_path, "job", "Job", "same", status="WAITING_FOR_AI")

    # Assert
    assert path.read_text(encoding="utf-8") == before


def test_closing_a_checkout_writes_its_coalesced_update(tmp_path, monkeypatch):
    """The last running message is not lost when the engine closes."""
    # Arrange
    monkeypatch.setattr(progress, "_MIN_REWRITE_SECONDS", 60)
    progress.publish(tmp_path, "job", "Job", "first")
    progress.publish(tmp_path, "job", "Job", "last")

    # Act
    progress.drop_checkout(tmp_path)

    # Assert
    assert _messages(tmp_path) == {"job": "last"}


def test_expired_progress_mirrors_are_deleted(tmp_path, isolated_progress_mirror):
    """Drop mirrors the editor already ignores so later polls do not grow."""
    # Arrange
    old = tmp_path / "old"
    current = tmp_path / "current"
    progress.publish(old, "audit", "Audit", "Done", completed=1, total=1)
    expired = progress.mirror_path(old)
    expired_stamp = time.time() - progress._MIRROR_MAX_AGE_SECONDS - 60
    os.utime(expired, (expired_stamp, expired_stamp))
    # Pruning runs at most once per interval; let this publish be the next one.
    progress._last_prune = None

    # Act
    progress.publish(current, "audit", "Audit", "Reading", completed=0, total=1)

    # Assert
    assert not expired.exists()
    assert progress.mirror_path(current).is_file()
    assert list(isolated_progress_mirror.glob("*.json")) == [
        progress.mirror_path(current)
    ]


def test_mirror_prune_waits_for_a_concurrent_publish(
    tmp_path, isolated_progress_mirror, monkeypatch
):
    """A refresh that starts while prune is checking age is still on disk afterward."""
    # Arrange
    import threading

    root = tmp_path / "checkout"
    progress.publish(root, "audit", "Audit", "Reading")
    mirror = progress.mirror_path(root)
    expired = time.time() - progress._MIRROR_MAX_AGE_SECONDS - 60
    os.utime(mirror, (expired, expired))
    entered = threading.Event()
    real_stat = progress.Path.stat

    def slow_stat(self, *args, **kwargs):
        """Hold the prune lock on the mirror age check without slowing other files."""
        if self == mirror:
            entered.set()
            time.sleep(0.3)
        return real_stat(self, *args, **kwargs)

    def republish() -> None:
        """Publish again once prune is inside the age check."""
        assert entered.wait(2)
        progress.publish(root, "audit", "Audit", "Still reading", status="FINISHED")

    monkeypatch.setattr(progress.Path, "stat", slow_stat)
    worker = threading.Thread(target=republish)

    # Act
    worker.start()
    progress._prune_expired_mirrors()
    worker.join(5)

    # Assert
    assert mirror.is_file()
    assert "Still reading" in mirror.read_text(encoding="utf-8")


_DEVICE_CHECKOUT = "\\\\?\\C:\\Repo"
_DEVICE_SHARE = "\\\\?\\UNC\\server\\share\\repo"
_OPEN_CHECKOUT = "C:\\Repo"
_OPEN_SHARE = "\\\\server\\share\\repo"


@pytest.mark.skipif(os.name != "nt", reason="Windows device prefixes")
def test_closed_checkout_forgets_in_memory_progress(tmp_path, isolated_progress_mirror):
    """Closing a checkout must not keep its task receipts in the server process."""
    # Arrange
    progress.publish(tmp_path, "audit", "Audit", "Reading", completed=1, total=2)

    # Act
    progress.drop_checkout(tmp_path)
    progress.publish(tmp_path, "other", "Other", "Next")
    snapshot = json.loads(
        (tmp_path / ".security-mcp" / "progress.json").read_text(encoding="utf-8")
    )

    # Assert
    assert {item["id"] for item in snapshot["tasks"]} == {"other"}
    assert progress.mirror_path(tmp_path).read_text(encoding="utf-8") == (
        tmp_path / ".security-mcp" / "progress.json"
    ).read_text(encoding="utf-8")


def test_editor_progress_path_drops_the_windows_device_prefix():
    """Editors open normal paths, not the Windows \\\\?\\ device form."""
    # Arrange
    checkout = Path(_DEVICE_CHECKOUT)
    share = Path(_DEVICE_SHARE)

    # Act
    checkout_text = progress.editor_repo_root(checkout)
    share_text = progress.editor_repo_root(share)

    # Assert
    assert checkout_text == _OPEN_CHECKOUT
    assert share_text == _OPEN_SHARE
