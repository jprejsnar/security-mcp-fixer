"""Verify command boundaries, child cleanup, pipe readers, and audit hashes."""

import gc
import json
import logging
import os
import threading
from datetime import date
from unittest.mock import Mock

import pytest

from gitlab_security_mcp.commands import (
    DOTNET_RESTORE,
    CommandRunner,
    _child_env,
    assert_allowed,
)
from gitlab_security_mcp.git_ops import branch_name_for, meaningful_status

DOCKER_BUILD_CHECK = ["docker", "build", "--check", "-f", "Dockerfile", "."]
# These tests time real child processes; one xdist worker runs them in order so
# parallel workers cannot starve their startup and cleanup deadlines.
pytestmark = pytest.mark.xdist_group("real_process_timing")
_FORCED_TIMEOUT_SECONDS = 5
_CHILD_RUN_TIMEOUT_SECONDS = 10
_SHORT_CPU_INTERVAL_DIVISOR = 100
_WINDOWS_CPU_TICK_SECONDS = 0.015625


def test_git_blob_storage_is_allowlisted_without_a_path(tmp_path):
    """A checkpoint may store and read one blob, and may not hash an arbitrary path."""
    # Arrange
    store = ["git", "hash-object", "-w", "--stdin"]
    read = ["git", "cat-file", "blob", "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"]
    arbitrary = ["git", "hash-object", "-w", "--", "secret.txt"]

    # Act
    assert_allowed(store, tmp_path)
    assert_allowed(read, tmp_path)

    # Assert
    with pytest.raises(PermissionError):
        assert_allowed(arbitrary, tmp_path)


def test_docker_build_check_is_not_allowlisted(tmp_path):
    """Do not permit the server's command runner to launch Docker builds."""
    # Arrange
    argv = DOCKER_BUILD_CHECK

    # Act
    with pytest.raises(PermissionError) as error:
        assert_allowed(argv, tmp_path)

    # Assert
    assert error.value


def test_dotnet_project_restore_rejects_unscoped_targets_and_extra_args(tmp_path):
    """Project restore accepts neither alternate command options nor external paths."""
    # Arrange
    root = tmp_path / "checkout"
    root.mkdir()
    project = root / "App.csproj"
    rejected = (
        [str(root / ".." / project.name)],
        [project.name],
        [str(root / "App.sln")],
        [str(project), "--source", "other-feed"],
    )
    errors = []

    # Act
    for args in rejected:
        with pytest.raises(PermissionError) as error:
            assert_allowed(["dotnet", DOTNET_RESTORE, *args], root)
        errors.append(str(error.value))

    # Assert
    assert all("not on the allowlist" in detail for detail in errors)


@pytest.mark.parametrize(
    "argv",
    [
        ["dotnet", "format", "--verify-no-changes", "--no-restore"],
        [
            "mvn",
            "--batch-mode",
            "checkstyle:check",
            "-Dcheckstyle.includeTestSourceDirectory=true",
        ],
        ["gradle", "--no-daemon", "checkstyleMain", "checkstyleTest"],
    ],
)
def test_read_only_package_lint_commands_are_allowlisted(tmp_path, argv):
    """Read-only package lint commands are allowlisted."""
    # Arrange
    # The command under test is the argv parameter.

    # Act
    assert_allowed(argv, tmp_path)

    # Assert
    with pytest.raises(PermissionError):
        assert_allowed([*argv, "--fix"], tmp_path)


@pytest.mark.parametrize("step", ["clean", "install"])
def test_unnecessary_pnpm_preparation_cannot_run_hooks(tmp_path, step):
    """Reject unguarded clean/install lifecycle commands during remediation."""
    # Arrange
    argv = ["pnpm", step]

    # Act
    with pytest.raises(PermissionError):
        assert_allowed(argv, tmp_path)

    # Assert
    with pytest.raises(PermissionError):
        assert_allowed([*argv, "--force"], tmp_path)


@pytest.mark.parametrize("failed_start", [1, 2])
@pytest.mark.parametrize("after_start", [False, True])
def test_reader_start_failure_cleans_up_process(
    tmp_path, monkeypatch, failed_start, after_start
):
    """Reap children and join readers even if start raises after launching a thread."""
    # Arrange
    import time

    from gitlab_security_mcp import commands

    processes = []
    started_threads = []
    real_popen = commands.subprocess.Popen
    real_start = commands.threading.Thread.start
    real_read = commands._read_capped
    attempts = 0

    def recording_popen(*args, **kwargs):
        """Track the tested Git child separately from taskkill helpers."""
        process = real_popen(*args, **kwargs)
        if args[0][0] == "git":
            processes.append(process)
        return process

    def failing_start(thread):
        """Fail one reader start while tracking successfully started threads."""
        nonlocal attempts
        attempts += 1
        if attempts == failed_start and not after_start:
            raise RuntimeError("Cannot start reader")
        real_start(thread)
        started_threads.append(thread)
        if attempts == failed_start:
            raise RuntimeError("Cannot start reader")

    def delayed_read(pipe, limit, stop, **kwargs):
        """Keep launched readers alive long enough to expose missing joins."""
        stop.wait(timeout=2)
        time.sleep(0.1)
        return real_read(pipe, limit, stop, **kwargs)

    monkeypatch.setattr(commands.subprocess, "Popen", recording_popen)
    monkeypatch.setattr(commands.threading.Thread, "start", failing_start)
    if after_start:
        monkeypatch.setattr(commands, "_read_capped", delayed_read)
    runner = CommandRunner(tmp_path)

    # Act
    with pytest.raises(RuntimeError, match="Cannot start reader"):
        runner.run(["git", "rev-parse", "--is-inside-work-tree"], timeout=30)

    # Assert
    try:
        assert len(processes) == 1
        assert processes[0].poll() is not None
        assert processes[0].stdout.closed
        assert processes[0].stderr.closed
        assert all(not thread.is_alive() for thread in started_threads)
    finally:
        for thread in started_threads:
            thread.join(timeout=3)


def test_progress_cancellation_reaps_child_before_readers_start(tmp_path, monkeypatch):
    """Cancel initial progress without leaving a live child or open pipes."""
    # Arrange
    import sys

    from gitlab_security_mcp import commands

    children = []
    real_popen = commands.subprocess.Popen

    def launch(argv, **kwargs):
        """Substitute a long-lived real process for the Git probe."""
        if argv[0] != "git":
            return real_popen(argv, **kwargs)
        child = real_popen(
            [sys.executable, "-c", "import time; time.sleep(60)"], **kwargs
        )
        children.append(child)
        return child

    def cancel(text):
        """Interrupt the command before output readers have been constructed."""
        raise KeyboardInterrupt("cancel progress")

    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    runner = CommandRunner(tmp_path, progress_callback=cancel)

    # Act
    try:
        with pytest.raises(KeyboardInterrupt, match="cancel progress"):
            runner.run(["git", "rev-parse", "HEAD"], timeout=30)

        # Assert
        assert children[0].poll() is not None
        assert children[0].stdout.closed
        assert children[0].stderr.closed
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            commands._close_pipes(child)


@pytest.mark.parametrize("failure", ["disk", "cancel"])
def test_reader_failure_stops_child_without_waiting_for_timeout(
    tmp_path, monkeypatch, failure
):
    """Reader exceptions and cancellation stop the producer before its timeout."""
    # Arrange
    import sys
    import time

    from gitlab_security_mcp import commands

    children = []
    real_popen = commands.subprocess.Popen
    real_open = commands.Path.open
    log_handles = []

    def launch(argv, **kwargs):
        """Run a real child which would otherwise remain alive for a minute."""
        if argv[0] != "pnpm":
            return real_popen(argv, **kwargs)
        output = (
            "time.sleep(0.4); print('Build output', flush=True); "
            if failure == "cancel"
            else ""
        )
        child = real_popen(
            [sys.executable, "-c", f"import time; {output}time.sleep(60)"],
            **kwargs,
        )
        children.append(child)
        return child

    def fail_log(path, *args, **kwargs):
        """Reproduce a disk failure in an output reader."""
        if path.suffix == ".log" and failure == "disk":
            raise OSError("log disk unavailable")
        handle = real_open(path, *args, **kwargs)
        if path.suffix == ".log":
            log_handles.append(handle)
        return handle

    def cancel_progress(text):
        """Reproduce cancellation raised by a reader's progress callback."""
        if failure == "cancel" and "output bytes received" in text:
            raise KeyboardInterrupt("cancel reader")

    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    monkeypatch.setattr(commands.Path, "open", fail_log)
    runner = CommandRunner(tmp_path, progress_callback=cancel_progress)
    started = time.monotonic()

    # Act
    with pytest.raises(RuntimeError, match="Could not read command output"):
        runner.run(["pnpm", "run", "build"], timeout=4)

    # Assert
    assert time.monotonic() - started < 3
    assert children[0].poll() is not None
    assert children[0].stdout.closed
    assert children[0].stderr.closed
    assert all(handle.closed for handle in log_handles)


def _test_pid_running(pid):
    """Inspect a descendant without sending Windows' destructive signal zero."""
    import os

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x00100000, False, pid)
        if not handle:
            return False
        try:
            return kernel.WaitForSingleObject(handle, 0) == 258
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    from pathlib import Path

    stat = Path(f"/proc/{pid}/stat")
    return (
        not stat.exists()
        or stat.read_text(encoding="utf-8").split(") ", 1)[1][0] != "Z"
    )


@pytest.mark.parametrize("outcome", ["exit", "immediate-exit", "timeout", "cancel"])
def test_command_cleanup_stops_inherited_pipe_descendants(
    tmp_path, monkeypatch, outcome
):
    """Stop a real descendant even when its direct parent exits successfully."""
    # Arrange
    import os
    import signal
    import sys
    import time

    from gitlab_security_mcp import commands

    gate = tmp_path / "start"
    pid_file = tmp_path / "descendant"
    wait_for_gate = (
        "\nwhile not gate.exists(): time.sleep(0.01)\n"
        if outcome != "immediate-exit"
        else "\n"
    )
    script = (
        "import pathlib, subprocess, sys, time; "
        f"gate = pathlib.Path({str(gate)!r}); {wait_for_gate}"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"path = pathlib.Path({str(pid_file)!r}); pending = path.with_suffix('.pending'); "
        "pending.write_text(str(child.pid)); pending.replace(path); "
        + ("time.sleep(60)" if outcome in {"timeout", "cancel"} else "")
    )
    real_popen = commands.subprocess.Popen
    real_wait = commands.subprocess.Popen.wait
    children = []
    cancelled = False

    def launch(argv, **kwargs):
        """Launch a parent which waits until the runner has established ownership."""
        if argv[0] != "git":
            return real_popen(argv, **kwargs)
        child = real_popen([sys.executable, "-c", script], **kwargs)
        children.append(child)
        return child

    def wait(process, *args, **kwargs):
        """Interrupt only the main wait after the descendant is demonstrably alive."""
        nonlocal cancelled
        if outcome == "cancel" and process in children and not cancelled:
            deadline = time.monotonic() + 5
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            cancelled = True
            raise KeyboardInterrupt("cancel wait")
        return real_wait(process, *args, **kwargs)

    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    monkeypatch.setattr(real_popen, "wait", wait)
    if os.name == "nt" and outcome == "immediate-exit":
        real_attach = commands._WindowsJob.attach

        def delayed_attach(job, process):
            """Expose children escaping the job if the root starts unsuspended."""
            time.sleep(0.25)
            real_attach(job, process)

        monkeypatch.setattr(commands._WindowsJob, "attach", delayed_attach)
    runner = CommandRunner(tmp_path, progress_callback=lambda text: gate.touch())

    # Act
    try:
        if outcome == "cancel":
            with pytest.raises(KeyboardInterrupt, match="cancel wait"):
                runner.run(["git", "rev-parse", "HEAD"], timeout=10)
        else:
            result = runner.run(
                ["git", "rev-parse", "HEAD"],
                timeout=(
                    _FORCED_TIMEOUT_SECONDS
                    if outcome == "timeout"
                    else _CHILD_RUN_TIMEOUT_SECONDS
                ),
                check=False,
            )
            assert result.exit_code == (124 if outcome == "timeout" else 0)
        descendant = int(pid_file.read_text(encoding="utf-8"))
        deadline = time.monotonic() + 3
        while _test_pid_running(descendant) and time.monotonic() < deadline:
            time.sleep(0.01)

        # Assert
        assert not _test_pid_running(descendant)
        assert children[0].poll() is not None
        assert children[0].stdout.closed
        assert children[0].stderr.closed
    finally:
        if pid_file.exists():
            descendant = int(pid_file.read_text(encoding="utf-8"))
            if _test_pid_running(descendant):
                os.kill(descendant, signal.SIGTERM)
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            commands._close_pipes(child)


def test_negative_output_cap_is_rejected(tmp_path):
    """Reject negative caps which otherwise grow the tail buffer without bound."""
    # Arrange
    limit = -2

    # Act
    with pytest.raises(ValueError, match="max_output"):
        CommandRunner(tmp_path, max_output=limit)

    # Assert
    assert not (tmp_path / ".security-mcp").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows job ownership")
def test_job_resume_failure_closes_job_and_child_handles(tmp_path, monkeypatch):
    """Release the Windows job and suspended child when resuming fails."""
    # Arrange
    import ctypes
    import sys
    from ctypes import wintypes

    from gitlab_security_mcp import commands

    real_popen = commands.subprocess.Popen
    children = []
    jobs = []
    handles = []

    def launch(argv, **kwargs):
        """Track the real suspended child without replacing taskkill helpers."""
        if argv[0] != "git":
            return real_popen(argv, **kwargs)
        child = real_popen(
            [sys.executable, "-c", "import time; time.sleep(60)"], **kwargs
        )
        children.append(child)
        return child

    def fail_resume(job, pid):
        """Fail after assignment while the child remains suspended."""
        jobs.append(job)
        handles.append(job._handle)
        raise OSError("resume failed")

    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    monkeypatch.setattr(commands._WindowsJob, "_resume", fail_resume)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetHandleInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.GetHandleInformation.restype = wintypes.BOOL
    flags = wintypes.DWORD()

    # Act
    with pytest.raises(OSError, match="resume failed"):
        CommandRunner(tmp_path).run(["git", "rev-parse", "HEAD"], timeout=30)

    # Assert
    assert jobs[0]._handle is None
    assert not kernel.GetHandleInformation(handles[0], ctypes.byref(flags))
    assert ctypes.get_last_error() == 6  # ERROR_INVALID_HANDLE
    assert children[0].poll() is not None
    assert children[0].stdout.closed
    assert children[0].stderr.closed


@pytest.mark.skipif(os.name != "nt", reason="Windows job ownership")
@pytest.mark.parametrize("status", [0, -1073741823])
def test_job_resume_uses_one_call_and_falls_back_to_the_thread_scan(
    monkeypatch, caplog, status
):
    """A failed NtResumeProcess falls back to the documented scan with a warning."""
    # Arrange
    from gitlab_security_mcp import commands

    calls = []
    scanned = []
    monkeypatch.setattr(
        commands,
        "_nt_resume_process",
        lambda: lambda handle: calls.append(handle) or status,
    )
    monkeypatch.setattr(
        commands._WindowsJob,
        "_resume_by_thread_scan",
        lambda job, pid: scanned.append(pid),
    )
    job = commands._WindowsJob()

    # Act
    try:
        job._resume(os.getpid())
    finally:
        job.close()

    # Assert
    assert len(calls) == 1
    assert scanned == ([] if status == 0 else [os.getpid()])
    assert ("NtResumeProcess failed" in caplog.text) is (status != 0)


@pytest.mark.skipif(os.name != "nt", reason="Windows job ownership")
def test_job_assignment_denial_reaps_suspended_child_and_releases_handles(
    tmp_path, monkeypatch
):
    """Fail closed on assignment denial, releasing the job and assignment handles."""
    # Arrange
    import ctypes
    import sys
    from ctypes import wintypes

    from gitlab_security_mcp import commands

    real_popen = commands.subprocess.Popen
    real_init = commands._WindowsJob.__init__
    real_resume = commands._WindowsJob._resume
    children = []
    jobs = []
    handles = []
    resumed = []
    executed = tmp_path / "executed"
    script = (
        f"from pathlib import Path; Path({str(executed)!r}).touch(); "
        "import time; time.sleep(60)"
    )

    def launch(argv, **kwargs):
        """Track the suspended command, leaving PID-specific cleanup unchanged."""
        if argv[0] != "git":
            return real_popen(argv, **kwargs)
        assert kwargs["creationflags"] & 0x00000004  # CREATE_SUSPENDED
        child = real_popen([sys.executable, "-c", script], **kwargs)
        children.append(child)
        return child

    def deny_assignment(job_handle, process_handle):
        """Simulate a restrictive host job refusing nested containment."""
        handles.extend([job_handle, process_handle])
        ctypes.set_last_error(5)  # ERROR_ACCESS_DENIED
        return False

    def initialize(job):
        """Use a real native job and process handle, denying only assignment."""
        real_init(job)
        jobs.append(job)
        monkeypatch.setattr(job._kernel, "AssignProcessToJobObject", deny_assignment)

    def resume(job, pid):
        """Record any attempt to run an uncontained child."""
        resumed.append(pid)
        real_resume(job, pid)

    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    monkeypatch.setattr(commands._WindowsJob, "__init__", initialize)
    monkeypatch.setattr(commands._WindowsJob, "_resume", resume)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetHandleInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.GetHandleInformation.restype = wintypes.BOOL
    flags = wintypes.DWORD()

    # Act
    with pytest.raises(OSError) as raised:
        CommandRunner(tmp_path).run(["git", "rev-parse", "HEAD"], timeout=1)

    # Assert
    assert raised.value.winerror == 5
    assert len(children) == len(jobs) == 1
    assert resumed == []
    assert not executed.exists()
    assert jobs[0]._handle is None
    assert children[0].poll() is not None
    assert children[0].stdout.closed
    assert children[0].stderr.closed
    assert len(handles) == 2
    for handle in handles:
        assert not kernel.GetHandleInformation(handle, ctypes.byref(flags))
        assert ctypes.get_last_error() == 6  # ERROR_INVALID_HANDLE


def test_fixture_git_processes_have_timeouts(tmp_path, monkeypatch):
    """Bound disposable Git setup processes as well as production commands."""
    # Arrange
    from unittest.mock import Mock

    from tests import conftest

    run = Mock()
    monkeypatch.setattr(conftest.subprocess, "run", run)

    # Act
    conftest.git(tmp_path, "status")
    conftest.commit_all(tmp_path)

    # Assert
    assert run.call_count == 3
    assert all(call.kwargs["timeout"] == 30 for call in run.call_args_list)


def test_pipe_reader_stops_when_descendant_keeps_pipe_open():
    """Pipe reader stops when descendant keeps pipe open."""
    # Arrange
    import os
    import threading

    from gitlab_security_mcp.commands import _read_capped

    read_descriptor, write_descriptor = os.pipe()
    pipe = os.fdopen(read_descriptor, "r", encoding="utf-8")
    os.write(write_descriptor, "output caf\u00e9".encode())
    stop = threading.Event()
    captured = []
    errors = []

    def read():
        """Record reader results without losing thread exceptions."""
        try:
            captured.append(_read_capped(pipe, 100, stop))
        except Exception as exc:
            errors.append(exc)

    reader = threading.Thread(target=read, daemon=True)

    # Act
    reader.start()
    stop.set()
    reader.join(timeout=2)
    finished = not reader.is_alive()
    try:
        # Assert
        assert finished
        assert errors == []
        assert captured == [("output caf\u00e9", False)]
        assert pipe.closed
    finally:
        os.close(write_descriptor)
        reader.join(timeout=2)
        pipe.close()


@pytest.mark.parametrize(
    "argv",
    [["yarn", "up", "-R", "lodash"], ["yarn", "install", "--mode=update-lockfile"]],
)
def test_modern_yarn_remediation_disables_scripts_and_allows_lock_changes(argv):
    """Modern yarn remediation disables scripts and allows lock changes."""
    # Arrange
    from gitlab_security_mcp.commands import _child_env

    # Act
    environment = _child_env(argv)

    # Assert
    assert environment["YARN_ENABLE_SCRIPTS"] == "false"
    assert environment["YARN_ENABLE_IMMUTABLE_INSTALLS"] == "false"


def test_server_notes_do_not_count_as_a_dirty_tree():
    """Server notes do not count as a dirty tree."""
    # Arrange
    metadata = "?? .security-mcp/audit.jsonl"
    source = "?? package.json"

    # Act
    ignored = meaningful_status(metadata)
    dirty = meaningful_status(source)

    # Assert
    assert ignored == []
    assert dirty == ["?? package.json"]


def test_modified_tracked_security_files_are_not_ignored():
    """Preserve the clean-branch gate for tracked policies and generated files."""
    # Arrange
    status = (
        " M .security-mcp/package-update-policy.json\nM  .security-mcp/run-state.json"
    )

    # Act
    dirty = meaningful_status(status)

    # Assert
    assert dirty == status.splitlines()


def test_branch_name_uses_an_iso_date():
    """Name the security branch with an ISO 8601 calendar date."""
    # Arrange
    day = date(2026, 11, 1)

    # Act
    name = branch_name_for(day)

    # Assert
    assert name == "security-fixes-2026-11-01"


def test_git_mutations_are_rejected(repo):
    """Git mutations are rejected."""
    # Arrange
    (repo / "note.txt").write_text("local\n", encoding="utf-8")
    runner = CommandRunner(repo)

    # Act
    with pytest.raises(PermissionError):
        runner.run(["git", "add", "note.txt"], timeout=30)
    with pytest.raises(PermissionError):
        runner.run(["git", "commit", "-m", "nope"], timeout=30)
    with pytest.raises(PermissionError):
        runner.run(["git", "push"], timeout=30)
    with pytest.raises(PermissionError):
        runner.run(["git", "reset", "--hard"], timeout=30)
    with pytest.raises(PermissionError):
        runner.run(["git", "checkout", "-b", "feature"], timeout=30)
    status = runner.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"], timeout=30
    )

    # Assert
    assert "note.txt" in status.stdout
    assert "A " not in status.stdout


@pytest.mark.parametrize(
    "argv",
    [
        ["git", "push", "origin", "HEAD"],
        ["git", "push", "--tags"],
        ["git", "push", "origin", "--delete", "main"],
        ["git", "commit", "-m", "forbidden"],
        ["git", "tag", "release"],
        ["git", "notes", "add", "-m", "forbidden"],
        ["git", "branch", "-D", "main"],
    ],
)
def test_commits_pushes_tags_notes_and_branch_deletion_are_forbidden(repo, argv):
    """Reject publishing or attribute changes before launching any subprocess."""
    # Arrange
    from unittest.mock import patch

    runner = CommandRunner(repo)

    # Act
    with patch("gitlab_security_mcp.commands.subprocess.Popen") as popen:
        with pytest.raises(PermissionError):
            runner.run(argv, timeout=30)

    # Assert
    popen.assert_not_called()


def test_security_branch_checkout_is_allowed(repo):
    """Security branch checkout is allowed."""
    # Arrange
    checkout = ["git", "checkout", "-b", "security-fixes-2026-11-01"]
    refresh = [
        "npm",
        "install",
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    ]

    # Act
    assert_allowed(checkout, repo)
    assert_allowed(refresh, repo)

    # Assert
    assert checkout[0] == "git"
    assert refresh[0] == "npm"


def test_shell_metacharacters_are_rejected(repo):
    """Shell metacharacters are rejected."""
    # Arrange
    argv = ["npm", "ci;calc"]

    # Act
    with pytest.raises(PermissionError) as raised:
        assert_allowed(argv, repo)

    # Assert
    assert isinstance(raised.value, PermissionError)


def test_relative_executable_paths_are_rejected(repo):
    """Relative executable paths are rejected."""
    # Arrange
    argv = ["node_modules/.bin/npm", "ci"]

    # Act
    with pytest.raises(PermissionError, match="Relative executable") as raised:
        assert_allowed(argv, repo)

    # Assert
    assert "Relative executable" in str(raised.value)


def test_children_get_an_empty_stdin_and_no_git_prompt(repo, monkeypatch):
    """Children get an empty stdin and no git prompt."""
    # Arrange
    import subprocess

    from gitlab_security_mcp import commands

    seen: dict = {}
    real_popen = subprocess.Popen

    def recording_popen(*args, **kwargs):
        """Capture child-launch options while running a real Git probe."""
        seen.update(kwargs)
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(commands.subprocess, "Popen", recording_popen)
    runner = CommandRunner(repo)

    # Act
    runner.run(["git", "rev-parse", "--is-inside-work-tree"], timeout=30)

    # Assert
    assert seen["stdin"] is subprocess.DEVNULL
    assert seen["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen["shell"] is False


def test_timeout_kills_the_command_and_reports_124(repo):
    """Timeout kills the command and reports 124."""
    # Arrange
    runner = CommandRunner(repo)

    # Act
    result = runner.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        timeout=0,
        check=False,
    )

    # Assert
    assert result.exit_code == 124
    assert "Timed out after 0s" in result.stderr


@pytest.mark.parametrize("code", [0, 1])
@pytest.mark.parametrize(
    "tool,operation",
    [
        ("pnpm", ["run", "build"]),
        ("pnpm", ["audit", "--json"]),
        ("gradle", ["--no-daemon", "dependencies"]),
        (
            "gradle",
            ["--no-daemon", "--warning-mode=all", "dependencies"],
        ),
        ("gradle", ["--no-daemon", "assemble", "-x", "test"]),
        ("java", ["-version"]),
    ],
)
def test_product_logs_preserve_all_output_and_final_summary(
    tmp_path, monkeypatch, caplog, code, tool, operation
):
    """Keep complete disk logs and final diagnostics without unbounded RAM previews."""
    # Arrange
    import sys

    from gitlab_security_mcp import commands
    from gitlab_security_mcp.util import redact_log_text

    real_popen = commands.subprocess.Popen
    summary = "Tests: 4910 passed, 4910 total\n"
    diagnostic = "AssertionError: expected updated dependency API\n"
    script = f"import sys; sys.stdout.write('a'*200000+{summary!r}); sys.stderr.write('b'*200000+{diagnostic!r}); sys.exit({code})"

    def product_process(argv, **kwargs):
        """Replace only the test's pnpm command with a deterministic noisy child."""
        if tool == "gradle":
            assert argv[:3] == [tool, "--no-daemon", "--init-script"]
            assert argv[4:] == operation[1:]
        else:
            assert argv == [tool, *operation]
        return real_popen([sys.executable, "-c", script], **kwargs)

    monkeypatch.setattr(commands.subprocess, "Popen", product_process)
    updates = []
    runner = CommandRunner(tmp_path, max_output=128, progress_callback=updates.append)

    # Act
    with caplog.at_level(logging.INFO, logger=commands._LOGGER_NAME):
        result = runner.run([tool, *operation], timeout=30, check=False)
    record = json.loads(runner.audit_path.read_text(encoding="utf-8").splitlines()[-1])
    timing_prefix = "Task performance "
    reader_tasks = {
        commands._COMMAND_READER_TASK.format(name) for name in ("stdout", "stderr")
    }
    timings = (
        json.loads(entry.message.removeprefix(timing_prefix))
        for entry in caplog.records
        if entry.message.startswith(timing_prefix)
    )

    # Assert
    assert result.exit_code == code
    assert result.truncated is True
    assert len(result.stdout) <= 128
    assert len(result.stderr) <= 128
    assert result.stdout.replace("\r\n", "\n").endswith(summary)
    assert result.stderr.replace("\r\n", "\n").endswith(diagnostic)
    assert (
        commands.Path(result.stdout_log_path).read_text(encoding="utf-8")
        == "a" * 200000 + summary
    )
    assert (
        commands.Path(result.stderr_log_path).read_text(encoding="utf-8")
        == "b" * 200000 + diagnostic
    )
    assert record["stdout_log_path"] == redact_log_text(result.stdout_log_path)
    assert record["stderr_log_path"] == redact_log_text(result.stderr_log_path)
    assert {
        timing["task"]
        for timing in timings
        if timing["task"] in reader_tasks and timing["thread_cpu_seconds"] >= 0
    } == reader_tasks
    assert not any("4910/4910 tests" in text for text in updates)
    assert updates[-1].endswith(f"command finished; exit {code}")
    assert ("!" * 20 if code else "#" * 20) in updates[-1]


def test_build_progress_is_emitted_before_command_finishes(tmp_path, monkeypatch):
    """Publish live build output without inventing executed-test counts."""
    # Arrange
    import sys
    import weakref

    from gitlab_security_mcp import commands

    real_popen = commands.subprocess.Popen
    children = []
    updates = []
    acknowledged = False
    script = (
        "import sys, time; time.sleep(0.4); print('Compiled sources', flush=True); "
        "sys.stdin.readline(); print('Build complete', flush=True)"
    )

    def product_process(argv, **kwargs):
        """Let only this synthetic child wait for acknowledgement of live progress."""
        kwargs["stdin"] = commands.subprocess.PIPE
        child = real_popen([sys.executable, "-c", script], **kwargs)
        children.append(child)
        return child

    def record_progress(text):
        """Release the child only after live output was reported."""
        nonlocal acknowledged
        updates.append(text)
        if "output bytes received" in text and not acknowledged:
            acknowledged = True
            assert children[0].poll() is None
            children[0].stdin.write("\n")
            children[0].stdin.flush()

    monkeypatch.setattr(commands.subprocess, "Popen", product_process)
    runner = CommandRunner(tmp_path, progress_callback=record_progress)

    def sink(_text):
        """Stand in for a host call's progress delivery callback."""

    sink_ref = weakref.ref(sink)

    # Act
    token = commands.progress_sink.set(sink)
    try:
        result = runner.run(["pnpm", "run", "build"], timeout=10, check=False)
    finally:
        commands.progress_sink.reset(token)
    del sink
    children[0].stdin.close()

    # Assert
    assert sink_ref() is None
    assert result.exit_code == 0
    assert acknowledged
    assert not any("tests (" in text for text in updates)


@pytest.mark.parametrize(
    "argv",
    [
        ["pnpm", "test"],
        ["npm", "test"],
        ["yarn", "test"],
        ["dotnet", "test", "--configuration", "Release", "--nologo"],
        ["gradle", "--no-daemon", "test"],
        ["gradle", "--no-daemon", "assemble", "test", "--rerun"],
        ["mvn", "--batch-mode", "test"],
        ["mvn", "--batch-mode", "clean", "verify"],
    ],
)
def test_test_commands_never_start_children(tmp_path, monkeypatch, argv):
    """Reject test commands before spawning a runner."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp import commands

    launch = Mock()
    monkeypatch.setattr(commands.subprocess, "Popen", launch)

    # Act
    with pytest.raises(PermissionError):
        CommandRunner(tmp_path).run(argv, timeout=10)

    # Assert
    launch.assert_not_called()


@pytest.mark.parametrize(
    "scripts",
    [
        {"test": "jest && jest"},
        {"test": "jest; another-command"},
        {"test": "jest", "pretest": "npm run build"},
        {"test": "jest", "posttest": "npm run build"},
    ],
)
def test_jest_discovery_does_not_repeat_hooks_or_compound_scripts(
    tmp_path, monkeypatch, scripts
):
    """Never add hidden work by listing a compound or lifecycle-managed script."""
    # Arrange
    import sys

    from gitlab_security_mcp import commands

    (tmp_path / "package.json").write_text(
        json.dumps({"scripts": scripts}), encoding="utf-8"
    )
    real_popen = commands.subprocess.Popen
    calls = []

    def product_process(argv, **kwargs):
        """Record commands without running fixture-owned package scripts."""
        calls.append(argv)
        return real_popen(
            [sys.executable, "-c", "print('Tests: 1 passed, 1 total')"], **kwargs
        )

    monkeypatch.setattr(commands.subprocess, "Popen", product_process)

    # Act
    with pytest.raises(PermissionError):
        CommandRunner(tmp_path).run(["pnpm", "test"], timeout=10, check=False)

    # Assert
    assert calls == []


def test_documentation_progress_counts_completed_requests():
    """Publish live completion counts for every concurrently fetched document."""
    # Arrange
    import httpx

    from gitlab_security_mcp.commands import progress_sink
    from gitlab_security_mcp.review.official_docs import REQUIRED_DOCS, OfficialDocs

    updates = []
    body = " ".join(marker for _name, _url, marker in REQUIRED_DOCS)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=body))
    token = progress_sink.set(updates.append)

    # Act
    try:
        with httpx.Client(transport=transport) as http:
            with OfficialDocs(http=http) as docs:
                review = docs.read_before_fix({"location": {"file": "widget.py"}})
    finally:
        progress_sink.reset(token)

    # Assert
    total = len(review.sources)
    assert review.complete is True
    assert f"0/{total} requests completed" in updates[0]
    assert f"{total}/{total} requests completed" in updates[-1]
    assert len(updates) == total + 1


def test_audit_log_stores_hashes_and_truncates(repo):
    """Audit log stores hashes and truncates."""
    # Arrange
    from tests.conftest import commit_all

    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    commit_all(repo)
    runner = CommandRunner(repo, max_output=8)
    retained_preview_scope = "retained_preview"

    # Act
    result = runner.run(["git", "rev-parse", "HEAD"], timeout=30)
    record = json.loads(runner.audit_path.read_text(encoding="utf-8").splitlines()[-1])

    # Assert
    assert result.truncated is True
    assert len(result.stdout) == 8
    assert record["output_hash_scope"] == retained_preview_scope
    assert record["stdout_sha256"] == result.stdout_sha256
    assert "stdout" not in record
    assert record["truncated"] is True


def test_child_environment_drops_server_credentials(monkeypatch):
    """Keep registry credentials and drop the tokens this server uses."""
    # Arrange
    monkeypatch.setenv("GITLAB_TOKEN", "glpat-server-token")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-server-token")
    monkeypatch.setenv("GH_TOKEN", "ghp-alias-token")
    monkeypatch.setenv("NVD_API_KEY", "nvd-server-key")
    monkeypatch.setenv("GITLAB_PERSONAL_ACCESS_TOKEN", "glpat-alias")
    monkeypatch.setenv("NPM_TOKEN", "npm-registry-token")

    # Act
    env = _child_env(["npm", "ci", "--ignore-scripts"])

    # Assert
    assert "GITLAB_TOKEN" not in env
    assert "GITHUB_TOKEN" not in env
    assert "GH_TOKEN" not in env
    assert "NVD_API_KEY" not in env
    assert "GITLAB_PERSONAL_ACCESS_TOKEN" not in env
    assert env["NPM_TOKEN"] == "npm-registry-token"
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_redact_removes_percent_encoded_secrets():
    """Remove a token both as stored and as it appears in an encoded URL."""
    # Arrange
    from gitlab_security_mcp.util import redact

    secret = "glpat-abc/def"

    # Act
    text = redact("token=glpat-abc/def url=glpat-abc%2Fdef", [secret])

    # Assert
    assert "glpat-abc/def" not in text
    assert "glpat-abc%2Fdef" not in text
    assert text.count("[REDACTED]") == 2


def test_log_text_removes_personal_and_health_identifiers(monkeypatch, tmp_path):
    """Logs keep a checkout path without emails, phones, or patient identifiers."""
    # Arrange
    import os
    from pathlib import Path

    from gitlab_security_mcp.util import redact_log_text

    home = tmp_path / "Home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    email = "ada@hospital.example"
    phone = "202-555-0100"
    ssn = "123-45-6789"
    patient = "MRN-9"
    text = (
        f"checkout {home}{os.sep}repo author {email} phone {phone} "
        f"ssn {ssn} patient_id={patient} git@gitlab.com:group/repo.git"
    )

    # Act
    redacted = redact_log_text(text)

    # Assert
    assert email not in redacted
    assert phone not in redacted
    assert ssn not in redacted
    assert patient not in redacted
    assert str(home) not in redacted
    assert "[redacted-email]" in redacted
    assert "[redacted-phone]" in redacted
    assert "[redacted-ssn]" in redacted
    assert "patient_id=[redacted-identifier]" in redacted
    assert "git@gitlab.com:group/repo.git" in redacted
    assert f"{os.sep}repo" in redacted


def test_command_log_redacts_an_identifier_split_across_reads():
    """A contact address broken across two reads is still removed from the log."""
    # Arrange
    from io import StringIO

    from gitlab_security_mcp.commands import _RedactedLog

    log = StringIO()
    writer = _RedactedLog(log)
    prefix = "x" * 300

    # Act
    writer.write(prefix + " ada@hos")
    writer.write("pital.example ok")
    writer.close()

    # Assert
    text = log.getvalue()
    assert "ada@hospital.example" not in text
    assert "[redacted-email]" in text
    assert prefix in text
    assert text.endswith(" ok")


def test_command_log_redacts_an_identifier_across_the_flush_boundary():
    """A value that crosses the flush cut is removed whole, not as two fragments."""
    # Arrange
    from io import StringIO

    from gitlab_security_mcp.commands import _MAX_LOG_IDENTIFIER_CHARS, _RedactedLog

    email = "ada@hospital.example"
    held = len(email) // 2
    prefix = "p" * 300
    suffix = "z" * (_MAX_LOG_IDENTIFIER_CHARS - held)
    log = StringIO()
    writer = _RedactedLog(log)

    # Act
    writer.write(f"{prefix} {email} {suffix}")
    writer.close()

    # Assert
    text = log.getvalue()
    assert email not in text
    assert email[:held] not in text
    assert email[held:] not in text
    assert "[redacted-email]" in text
    assert prefix in text
    assert suffix in text


def test_command_log_redacts_sso_url_across_the_flush_boundary():
    """Keep the sign-in endpoint but never write the URL's secret suffix."""
    # Arrange
    from io import StringIO

    from gitlab_security_mcp.commands import _MAX_LOG_IDENTIFIER_CHARS, _RedactedLog
    from gitlab_security_mcp.util import redact_log_text

    endpoint = "https://gitlab.example/groups/example/-/saml/sso"
    secret = "synthetic-ticket"
    query = f"?token={secret}#fragment"
    suffix = "x" * (_MAX_LOG_IDENTIFIER_CHARS - len(query) // 2)
    log = StringIO()
    writer = _RedactedLog(log)

    # Act
    writer.write(f"Sign in: {endpoint}{query} {suffix}")
    writer.close()

    # Assert
    assert log.getvalue() == f"Sign in: {endpoint} {suffix}"
    assert redact_log_text(f'"{endpoint}{query}"') == f'"{endpoint}"'


def test_ai_token_log_splits_each_task_and_omits_billed_usage(
    caplog, monkeypatch, tmp_path
):
    """Estimate host tokens by area without copying text or inventing model usage."""
    # Arrange
    from types import SimpleNamespace

    from gitlab_security_mcp.util import log_ai_tokens

    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "missing-usage.json")
    )

    payload = {
        "status": "AUDIT_IN_PROGRESS",
        "next_sources": "1|secret-line",
        "message": "continue",
        "software_audit": {"audit_prompt": "x" * 8, "fix_rules": "yyyy"},
    }

    class _Listed:
        """Stand in for one advertised tool."""

        def model_dump(self, mode="json"):
            """Return the catalog fields the host would receive."""
            return {"name": "run_prechecks", "description": "abcd"}

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        log_ai_tokens(
            "choose_software_audit_action",
            payload,
            arguments={"repo_root": "C:/secret-checkout"},
        )
        log_ai_tokens("tools/list", [_Listed()])
        log_ai_tokens(
            "list_security_findings",
            SimpleNamespace(
                content=[SimpleNamespace(text="## Execution Progress\nline")]
            ),
        )
    records = [
        json.loads(record.message.removeprefix("AI tokens "))
        for record in caplog.records
        if record.message.startswith("AI tokens ")
    ]

    # Assert
    task = records[0]
    areas = {item["area"]: item for item in task["areas"]}
    assert task["task"] == "choose_software_audit_action"
    assert task["estimate"] == "characters_divided_by_4"
    assert task["billed_tokens"] is None
    assert task["reasoning_tokens"] is None
    assert task["cache_read_tokens"] is None
    assert "has not been reported" in task["reasoning"]
    assert areas["next_sources"]["characters"] == len("1|secret-line")
    assert areas["next_sources"]["estimated_tokens"] == 4
    assert areas["audit_prompt"]["estimated_tokens"] == 2
    assert areas["fix_rules"]["characters"] == 4
    assert areas["message"]["characters"] == len("continue")
    assert areas["tool_arguments"]["characters"] > 0
    assert "tool_result" in areas
    assert records[1]["areas"][0]["area"] == "tool_catalog"
    assert records[2]["areas"][0]["area"] == "progress"
    assert "secret-line" not in caplog.text
    assert "secret-checkout" not in caplog.text


def test_ai_token_log_uses_host_reported_counts(caplog, monkeypatch, tmp_path):
    """A hook receipt supplies billed and cache counts and leaves omitted reasoning null."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import record_model_usage
    from gitlab_security_mcp.util import log_ai_tokens

    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )
    record_model_usage(
        {
            "input_tokens": 1000,
            "output_tokens": 40,
            "cache_read_tokens": 800,
            "cache_write_tokens": 100,
            "cwd": str(tmp_path),
            "prompt": "must not be stored",
        }
    )

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        log_ai_tokens(
            "run_prechecks",
            {"status": "OK"},
            arguments={"repo_root": str(tmp_path)},
        )
    record = json.loads(
        next(
            item.message.removeprefix("AI tokens ")
            for item in caplog.records
            if item.message.startswith("AI tokens ")
        )
    )
    stored = (tmp_path / "model-usage.json").read_text(encoding="utf-8")

    # Assert
    assert record["billed_tokens"] == 1040
    assert record["input_tokens"] == 1000
    assert record["cache_read_tokens"] == 800
    assert record["cache_write_tokens"] == 100
    assert record["reasoning_tokens"] is None
    assert "input_tokens plus output_tokens" in record["reasoning"]
    assert "must not be stored" not in stored


def test_vscode_stop_reads_billed_cache_and_reasoning_from_the_session_log(
    monkeypatch, tmp_path
):
    """VS Code has no token fields on Stop, so the session log supplies the last turn."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import record_model_usage

    session = "11111111-2222-3333-4444-555555555555"
    log = (
        tmp_path
        / "globalStorage"
        / "github.copilot-chat"
        / "debug-logs"
        / session
        / "main.jsonl"
    )
    log.parent.mkdir(parents=True)
    earlier = {
        "type": "llm_request",
        "spanId": "old",
        "attrs": {
            "inputTokens": 5,
            "outputTokens": 5,
            "cachedTokens": 1,
            "reasoningTokens": 1,
        },
    }
    current = {
        "type": "llm_request",
        "spanId": "new",
        "attrs": {
            "inputTokens": 1000,
            "outputTokens": 40,
            "cachedTokens": 800,
            "cacheWriteTokens": 20,
            "reasoningTokens": 12,
            "userRequest": "secret prompt",
        },
    }
    duplicate = {**current, "attrs": {**current["attrs"], "userRequest": "again"}}
    thought = {
        "type": "agent_response",
        "attrs": {"reasoning": "secret chain of thought"},
    }
    log.write_text(
        "\n".join(
            json.dumps(item)
            for item in (
                earlier,
                {"type": "user_message", "attrs": {"text": "secret prompt"}},
                current,
                duplicate,
                thought,
            )
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GITLAB_SECURITY_COPILOT_LOG_ROOT", str(tmp_path))
    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )

    # Act
    recorded = record_model_usage(
        {"hook_event_name": "Stop", "session_id": session, "cwd": str(tmp_path)}
    )
    stored = (tmp_path / "model-usage.json").read_text(encoding="utf-8")

    # Assert
    assert recorded["billed_tokens"] == 1040
    assert recorded["input_tokens"] == 1000
    assert recorded["cache_read_tokens"] == 800
    assert recorded["cache_write_tokens"] == 20
    assert recorded["reasoning_tokens"] == 12
    assert "secret prompt" not in stored
    assert "secret chain of thought" not in stored


@pytest.mark.parametrize("last_output", [2, None])
def test_sdk_stop_reads_usage_records_for_only_the_last_turn(
    monkeypatch, tmp_path, last_output
):
    """The SDK supplies structured usage records even without a Chat debug log."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import record_model_usage

    session = "11111111-2222-3333-4444-555555555555"
    log = tmp_path / "session-state" / session / "events.jsonl"
    log.parent.mkdir(parents=True)
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path))
    monkeypatch.setenv("GITLAB_SECURITY_COPILOT_LOG_ROOT", str(tmp_path))
    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )
    usage_event = "session.usage_record"
    usage = {
        "inputTokens": 20,
        "outputTokens": 5,
        "cacheReadTokens": 8,
        "reasoningTokens": 1,
    }
    current = {
        "type": usage_event,
        "data": {"apiCallIdFromUsageId": "current", "usage": usage},
    }
    final_usage = {"inputTokens": 6}
    if last_output is not None:
        final_usage["outputTokens"] = last_output
    events = (
        {"type": usage_event, "data": {"usage": {"inputTokens": 99}}},
        {"type": "user.message", "data": {"content": "not copied"}},
        current,
        current,
        {"type": usage_event, "data": {"usage": final_usage}},
    )
    log.write_text(
        "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
    )

    # Act
    recorded = record_model_usage(
        {
            "sessionId": session,
            "transcriptPath": str(log),
            "stopReason": "end_turn",
            "cwd": str(tmp_path),
        }
    )

    # Assert
    assert recorded is not None
    assert recorded["input_tokens"] == 26
    if last_output is None:
        assert "output_tokens" not in recorded
        assert "billed_tokens" not in recorded
    else:
        assert recorded["billed_tokens"] == 33
    assert recorded["cache_read_tokens"] == 8
    assert recorded["reasoning_tokens"] == 1
    assert "not copied" not in (tmp_path / "model-usage.json").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("includes_turn_start", [True, False])
def test_large_copilot_log_reports_only_a_complete_latest_turn(
    tmp_path, monkeypatch, caplog, includes_turn_start
):
    """Do not publish an older turn or a partial total when the log exceeds the cap."""
    # Arrange
    from gitlab_security_mcp.progress import model_usage

    byte_limit = 256
    monkeypatch.setattr(model_usage, "_MAX_COPILOT_LOG_BYTES", byte_limit)
    log = tmp_path / "events.jsonl"
    turn_start = {"type": model_usage._COPILOT_USER_MESSAGE}
    previous, latest, output = 99, 5, 1

    def usage_event(input_tokens):
        """Create one SDK usage event."""
        return {
            "type": model_usage._COPILOT_USAGE_EVENT,
            "data": {"usage": {"inputTokens": input_tokens, "outputTokens": output}},
        }

    padding = {"data": "x" * byte_limit}
    tail = (padding, turn_start) if includes_turn_start else (turn_start, padding)
    events = (turn_start, usage_event(previous), *tail, usage_event(latest))
    log.write_text(
        "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
    )

    # Act
    counts = model_usage._counts_from_log(log)

    # Assert
    if includes_turn_start:
        assert counts is not None and counts["billed_tokens"] == latest + output
    else:
        assert counts is None
    assert (
        model_usage._LOG_COPILOT_LOG_TRUNCATED % (log.name, byte_limit) in caplog.text
    )


def test_copilot_usage_withholds_total_for_damaged_latest_turn(tmp_path, caplog):
    """Do not treat counts following a damaged log line as a full turn."""
    # Arrange
    from gitlab_security_mcp.progress import model_usage

    log = tmp_path / "events.jsonl"
    event = {
        "type": model_usage._COPILOT_USAGE_EVENT,
        "data": {"usage": {"inputTokens": 20, "outputTokens": 5}},
    }
    turn_start = {"type": model_usage._COPILOT_USER_MESSAGE}
    log.write_text(
        f"{json.dumps(turn_start)}\n{{broken\n{json.dumps(event)}\n", encoding="utf-8"
    )

    # Act
    counts = model_usage._counts_from_log(log)

    # Assert
    assert counts is None
    assert "counts withheld" in caplog.text


def test_installed_model_usage_hook_runs_from_another_checkout(tmp_path, monkeypatch):
    """A source-checkout interpreter can record usage from the audited checkout."""
    # Arrange
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    from gitlab_security_mcp.progress.model_usage import (
        install_model_usage_hooks,
        latest_model_usage,
    )

    home, checkout = tmp_path / "home", tmp_path / "audited checkout"
    checkout.mkdir()
    (checkout / "gitlab_security_mcp.py").write_text(
        "raise RuntimeError('Imported from the audited checkout')", encoding="utf-8"
    )
    monkeypatch.setenv(
        "GITLAB_SECURITY_MODEL_USAGE", str(tmp_path / "model-usage.json")
    )
    install_model_usage_hooks(home, Path(sys.executable))
    config = json.loads((home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    command = config["hooks"]["stop"][0]["command"]
    if os.name == "nt":
        shell = shutil.which("pwsh")
        if shell is None:
            pytest.skip("PowerShell 7 is required for Windows editor hooks")
        argv = [shell, "-NoProfile", "-Command", f"$input | {command}"]
    else:
        argv = ["sh", "-c", command]
    input_tokens, output_tokens, reasoning_tokens = 40, 8, 3
    workspace = f"/{checkout.as_posix()}" if os.name == "nt" else str(checkout)
    payload = {
        "workspace_roots": [workspace],
        "inputTokens": input_tokens,
        "outputTokens": output_tokens,
        "reasoningTokens": reasoning_tokens,
    }
    timeout = 30

    # Act
    result = subprocess.run(
        argv,
        cwd=checkout,
        input=json.dumps(payload) + "\n",
        capture_output=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )
    receipt = latest_model_usage(checkout)

    # Assert
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {}
    assert receipt is not None
    assert receipt["billed_tokens"] == input_tokens + output_tokens
    assert receipt["reasoning_tokens"] == reasoning_tokens


def test_model_usage_hook_install_keeps_an_existing_command(tmp_path):
    """The usage hook is added beside an audit hook and replaces only its own command."""
    # Arrange
    from gitlab_security_mcp.progress.model_usage import install_model_usage_hooks

    home = tmp_path / "home"
    hook = home / ".cursor" / "hooks.json"
    hook.parent.mkdir(parents=True)
    hook.write_text(
        json.dumps(
            {
                "version": 1,
                "hooks": {
                    "stop": [{"command": "python -m gitlab_security_mcp.audit.host"}]
                },
            }
        ),
        encoding="utf-8",
    )

    # Act
    written = install_model_usage_hooks(home, tmp_path / "python.exe")
    config = json.loads(hook.read_text(encoding="utf-8"))
    install_model_usage_hooks(home, tmp_path / "python.exe")
    again = json.loads(hook.read_text(encoding="utf-8"))

    # Assert
    commands = [item["command"] for item in config["hooks"]["stop"]]
    assert hook in written
    assert any("gitlab_security_mcp.audit.host" in command for command in commands)
    assert any(
        "gitlab_security_mcp.progress.model_usage" in command for command in commands
    )
    assert [item["command"] for item in again["hooks"]["stop"]] == commands
    assert "afterAgentResponse" in config["hooks"]


def test_hook_install_waits_for_the_other_editor_process(tmp_path):
    """Two editor processes do not replace hooks.json while the other holds it."""
    # Arrange
    import threading
    import time

    from gitlab_security_mcp.progress.model_usage import install_model_usage_hooks
    from gitlab_security_mcp.util import cross_process_lock

    home = tmp_path / "home"
    hook = home / ".cursor" / "hooks.json"
    hook.parent.mkdir(parents=True)
    lock_path = hook.with_name(hook.name + ".lock")
    started = threading.Event()

    def install() -> None:
        """Install after the test has taken the hook file's lock."""
        started.set()
        install_model_usage_hooks(home, tmp_path / "python.exe")

    worker = threading.Thread(target=install)

    # Act
    with cross_process_lock(lock_path):
        worker.start()
        assert started.wait(2)
        deadline = time.monotonic() + 0.4
        while time.monotonic() < deadline:
            assert not hook.is_file()
            time.sleep(0.05)
    worker.join(5)

    # Assert
    assert hook.is_file()
    saved = json.loads(hook.read_text(encoding="utf-8"))
    commands = [item["command"] for item in saved["hooks"]["stop"]]
    assert any(
        "gitlab_security_mcp.progress.model_usage" in command for command in commands
    )


def test_lifetime_helper_returns_output_and_enforces_check_and_timeout():
    """The contained runner behaves like subprocess.run for the server's helpers."""
    # Arrange
    import subprocess
    import sys

    from gitlab_security_mcp.commands import run_for_lifetime

    echo = [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"]
    failing = [sys.executable, "-c", "raise SystemExit(3)"]
    slow = [sys.executable, "-c", "import time; time.sleep(30)"]

    # Act
    completed = run_for_lifetime(echo, input="ok", timeout=30)

    # Assert
    assert completed.returncode == 0
    assert completed.stdout.strip() == "OK"
    with pytest.raises(subprocess.CalledProcessError):
        run_for_lifetime(failing, check=True, timeout=30)
    with pytest.raises(subprocess.TimeoutExpired):
        run_for_lifetime(slow, timeout=0.5)


@pytest.mark.skipif(os.name != "nt", reason="Windows job objects")
def test_helpers_die_when_the_server_is_force_killed():
    """TerminateProcess runs no Python cleanup, so the job must end the helper."""
    # Arrange
    import subprocess
    import sys
    import time

    owner = (
        "import subprocess, sys, time\n"
        "from gitlab_security_mcp.commands import (\n"
        "    contain_for_lifetime, lifetime_creationflags)\n"
        "helper = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(120)'],\n"
        "    creationflags=lifetime_creationflags())\n"
        "contain_for_lifetime(helper)\n"
        "print(helper.pid, flush=True)\n"
        "time.sleep(120)\n"
    )
    server = subprocess.Popen(
        [sys.executable, "-c", owner],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    helper_pid = int(server.stdout.readline())

    # Act
    server.kill()
    server.wait(timeout=30)
    server.stdout.close()
    deadline = time.monotonic() + 10
    alive = True
    while alive and time.monotonic() < deadline:
        alive = (
            str(helper_pid)
            in subprocess.run(
                ["tasklist", "/FI", f"PID eq {helper_pid}", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            ).stdout
        )
        if alive:
            time.sleep(0.2)

    # Assert
    assert not alive


@pytest.mark.parametrize(
    ("args", "allowed"),
    [
        (
            [
                "stash",
                "push",
                "--include-untracked",
                "--message",
                "gitlab-security-mcp aborted run 2026-11-30T153000Z",
                "--",
                ".",
                ":(exclude).security-mcp",
            ],
            True,
        ),
        (["stash", "push", "--include-untracked"], False),
        (
            [
                "stash",
                "push",
                "--include-untracked",
                "--message",
                "anything",
                "--",
                ".",
                ":(exclude).security-mcp",
            ],
            False,
        ),
        (["restore", "--source=HEAD", "--staged", "--worktree", "--", "a.txt"], True),
        (["restore", "--source=HEAD", "--staged", "--worktree", "--", "*.txt"], False),
        (
            [
                "restore",
                "--source=HEAD",
                "--staged",
                "--worktree",
                "--",
                ".security-mcp/run-state.json",
            ],
            False,
        ),
        (["restore", "--source=HEAD", "--staged", "--worktree", "--", "../x"], False),
        (["branch", "-d", "security-fixes-2026-11-30"], True),
        (["branch", "-D", "security-fixes-2026-11-30"], False),
        (["branch", "-d", "main"], False),
    ],
)
def test_recovery_git_forms_are_exact(tmp_path, args, allowed):
    """Recovery may stash, restore one literal file, and safely delete its branch only."""
    # Arrange
    argv = ["git", *args]

    # Act
    if allowed:
        assert_allowed(argv, tmp_path)
        refused = False
    else:
        with pytest.raises(PermissionError):
            assert_allowed(argv, tmp_path)
        refused = True

    # Assert
    assert refused is not allowed


def test_repeated_identical_tool_catalog_is_not_charged_again(caplog, monkeypatch):
    """A host that lists tools before every call must not inflate the token log."""
    # Arrange
    from gitlab_security_mcp import util

    monkeypatch.setattr(util, "_logged_catalogs", set())
    catalog = [{"name": "run_prechecks", "description": "abcd" * 50}]
    changed = [{"name": "run_prechecks", "description": "efgh" * 50}]

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        util.log_tool_catalog(catalog)
        util.log_tool_catalog(catalog)
        util.log_tool_catalog(changed)
    records = [
        json.loads(record.message.removeprefix("AI tokens "))
        for record in caplog.records
        if record.message.startswith("AI tokens ")
    ]

    # Assert
    assert [record["task"] for record in records] == ["tools/list"] * 3
    assert records[0]["estimated_tokens"] > 0
    assert records[1]["estimated_tokens"] == 0
    assert records[1]["areas"][0]["area"] == "tool_catalog_repeat"
    assert records[2]["estimated_tokens"] == records[0]["estimated_tokens"]


def test_task_performance_logs_cpu_memory_time_and_gc(caplog):
    """Record wall time, process CPU, working set and collection counts."""
    # Arrange
    from gitlab_security_mcp.util import log_task

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        with log_task("sample-task"):
            gc.collect()
    record = json.loads(caplog.records[-1].message.removeprefix("Task performance "))

    # Assert
    assert record["event"] == "task_performance"
    assert record["task"] == "sample-task"
    assert record["duration_ms"] >= 0
    assert record["cpu_seconds"] >= 0
    assert (
        record["cpu_percent"] is None and record["cpu_percent_unavailable_reason"]
    ) or record["cpu_percent"] >= 0
    assert isinstance(record["memory_bytes"], int)
    assert isinstance(record["memory_delta_bytes"], int)
    assert sum(record["gc_collections"]) >= 1
    assert len(record["gc_collected"]) == 3
    assert len(record["gc_uncollectable"]) == 3
    assert record["thread"]
    assert record["worker"] == record["thread"]
    assert record["error"] is None


@pytest.mark.parametrize("short_interval", [True, False])
def test_short_cpu_intervals_do_not_report_clock_quantization_as_runaway_cpu(
    short_interval,
):
    """A tiny task retains CPU counts but cannot publish a reliable percentage."""
    # Arrange
    from gitlab_security_mcp import util

    before = {
        "cpu": 0.0,
        "thread_cpu": 0.0,
        "memory_bytes": 100,
        "gc_collections": [0, 0, 0],
        "gc_collected": [0, 0, 0],
        "gc_uncollectable": [0, 0, 0],
    }
    cpu_tick = _WINDOWS_CPU_TICK_SECONDS
    after = {**before, "cpu": cpu_tick}
    wall = (
        util._MIN_CPU_SAMPLE_SECONDS / _SHORT_CPU_INTERVAL_DIVISOR
        if short_interval
        else util._MIN_CPU_SAMPLE_SECONDS
    )

    # Act
    record = util._resource_interval(before, after, wall)

    # Assert
    assert record["cpu_seconds"] == cpu_tick
    assert record["child_resource_scope"] == util._CHILD_RESOURCES_UNMEASURED
    if short_interval:
        assert record["cpu_percent"] is None
        assert record["cpu_percent_unavailable_reason"] == util._CPU_SAMPLE_TOO_SHORT
    else:
        assert record["cpu_percent"] == round(
            cpu_tick / wall * util._CPU_PERCENT_SCALE,
            util._CPU_PERCENT_DECIMAL_PLACES,
        )
        assert record["cpu_percent_unavailable_reason"] is None


def test_task_performance_keeps_the_original_exception(caplog, monkeypatch):
    """Log the exception message, cause, and stack, and still raise it."""
    # Arrange
    from gitlab_security_mcp.util import log_task

    monkeypatch.setenv("GITLAB_TOKEN", "glpat-hidden")

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        with pytest.raises(ValueError):
            with log_task("failing-task"):
                raise ValueError("token glpat-hidden") from OSError("disk offline")
    record = json.loads(caplog.records[-1].message.removeprefix("Task performance "))

    # Assert
    assert record["task"] == "failing-task"
    assert record["error"] == "ValueError"
    assert record["error_message"] == "token [REDACTED]"
    assert record["error_cause"] == [{"type": "OSError", "message": "disk offline"}]
    assert record["error_stack"]
    assert "glpat-hidden" not in caplog.records[-1].message


def test_contended_lock_logs_the_wait(caplog):
    """Log a lock wait only after another thread has released it."""
    # Arrange
    import time

    from gitlab_security_mcp.util import logged_lock

    lock = threading.Lock()
    lock.acquire()
    started = threading.Event()

    def wait_for_lock():
        """Block until the test releases the lock."""
        started.set()
        with logged_lock(lock, "engine"):
            return

    thread = threading.Thread(target=wait_for_lock)
    thread.start()
    assert started.wait(2)
    time.sleep(0.02)

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        lock.release()
        thread.join(2)
    record = json.loads(caplog.records[-1].message.removeprefix("Concurrency "))

    # Assert
    assert not thread.is_alive()
    assert record["kind"] == "lock_wait"
    assert record["name"] == "engine"
    assert record["wait_ms"] >= 1


def test_uncaught_thread_exception_is_logged(caplog):
    """Record the class of an exception that escaped a worker thread."""
    # Arrange
    from types import SimpleNamespace

    from gitlab_security_mcp.server import _thread_exception

    exc = RuntimeError("secret glpat-hidden")
    args = SimpleNamespace(
        exc_type=type(exc),
        exc_value=exc,
        exc_traceback=exc.__traceback__,
        thread=threading.current_thread(),
    )

    # Act
    target = logging.getLogger("gitlab_security_mcp")
    previous = target.propagate
    target.propagate = True
    try:
        with caplog.at_level(logging.ERROR, logger="gitlab_security_mcp"):
            _thread_exception(args)
    finally:
        target.propagate = previous

    # Assert
    assert "RuntimeError" in caplog.records[-1].message
    assert caplog.records[-1].exc_info[0] is RuntimeError


def test_progress_console_close_survives_a_child_that_ignores_kill():
    """Release the console child when both the wait and the kill wait time out."""
    # Arrange
    import subprocess

    from gitlab_security_mcp.server import _ProgressConsole

    class Pipe:
        """Record whether cleanup closed this stream."""

        def __init__(self):
            """Start the stream open."""
            self.closed = False

        def close(self):
            """Mark the stream closed."""
            self.closed = True

    class Child:
        """Ignore both waits and record the kill."""

        def __init__(self):
            """Provide streams and start unkilled."""
            self.pid = 123456
            self.stdin = Pipe()
            self.stdout = Pipe()
            self.stderr = None
            self.killed = False

        def wait(self, timeout):
            """Time out so cleanup must not raise."""
            raise subprocess.TimeoutExpired("console", timeout)

        def kill(self):
            """Record the forced stop."""
            self.killed = True

    child = Child()
    console = _ProgressConsole(child)

    # Act
    console.close()

    # Assert
    assert child.killed
    assert child.stdin.closed
    assert child.stdout.closed


_BROKEN_PROGRESS_PIPE = "broken pipe"
_WARNING_TEST_TIMEOUT_SECONDS = 30
_WARNING_TEST_SECRET = "sqe-test-secret"
_OWNER_LOCK_WARNING = "failed to remove owner.lock: Invalid argument"


def test_progress_console_write_failure_records_the_cause(caplog):
    """Keep the pipe error when the Windows progress console stops accepting text."""
    # Arrange
    from gitlab_security_mcp.server import _ProgressConsole, logger

    process = Mock()
    process.stdin.write.side_effect = OSError(_BROKEN_PROGRESS_PIPE)
    console = _ProgressConsole(process)
    previous = logger.propagate
    logger.propagate = True

    # Act
    try:
        with caplog.at_level(logging.WARNING, logger="gitlab_security_mcp"):
            console.write("hello")
            console.write("again")
    finally:
        logger.propagate = previous

    # Assert
    assert _BROKEN_PROGRESS_PIPE in caplog.text
    assert (
        len(
            {
                id(record)
                for record in caplog.records
                if "Progress console closed" in record.message
            }
        )
        == 1
    )
    assert caplog.records[-1].exc_info[0] is OSError


def test_unreaped_command_is_an_explicit_cleanup_failure(monkeypatch, caplog):
    """Do not publish successful cleanup while the owned command is still alive."""
    # Arrange
    import subprocess
    from unittest.mock import Mock

    from gitlab_security_mcp import commands

    process = Mock(pid=123456)
    process.poll.return_value = None
    process.wait.side_effect = subprocess.TimeoutExpired("synthetic", 10)
    monkeypatch.setattr(commands.subprocess, "run", Mock())
    monkeypatch.setattr(commands.os, "killpg", Mock(), raising=False)

    # Act
    with pytest.raises(RuntimeError, match="cleanup is incomplete"):
        commands._kill_tree(process)

    # Assert
    process.kill.assert_called_once()
    assert "not reaped" in caplog.text


def test_failed_command_logs_the_exit_and_checkout(tmp_path, caplog):
    """A non-zero command leaves its tool, exit code and checkout on stderr."""
    # Arrange
    runner = CommandRunner(tmp_path)

    # Act
    with caplog.at_level(logging.WARNING, logger="gitlab_security_mcp"):
        with pytest.raises(RuntimeError, match="rev-parse"):
            runner.run(["git", "rev-parse", "HEAD"], timeout=30)

    # Assert
    record = next(
        row for row in caplog.records if row.message.startswith("Command failed")
    )
    assert "tool=git" in record.message
    assert "exit=128" in record.message
    assert str(tmp_path) in record.message


def test_successful_git_command_logs_redacted_stderr_warnings(
    tmp_path, monkeypatch, caplog
):
    """Keep warnings that would otherwise be missed when Git exits zero."""
    # Arrange
    import sys

    from gitlab_security_mcp import commands

    monkeypatch.setenv("GITLAB_TOKEN", _WARNING_TEST_SECRET)
    real_popen = commands.subprocess.Popen
    message = f"warning: {_OWNER_LOCK_WARNING} ({_WARNING_TEST_SECRET})"

    def launch(argv, **kwargs):
        """Run a successful process with one Git-style warning on stderr."""
        return real_popen(
            [sys.executable, "-c", f"import sys; print({message!r}, file=sys.stderr)"],
            **kwargs,
        )

    monkeypatch.setattr(commands.subprocess, "Popen", launch)

    # Act
    result = CommandRunner(tmp_path).run(
        ["git", "rev-parse", "HEAD"], timeout=_WARNING_TEST_TIMEOUT_SECONDS
    )

    # Assert
    assert result.exit_code == 0
    assert "Git warning operation=rev-parse exit=0" in caplog.text
    assert _OWNER_LOCK_WARNING in caplog.text
    assert str(tmp_path) in caplog.text
    assert "duration_ms=" in caplog.text
    assert _WARNING_TEST_SECRET not in caplog.text


def test_git_line_ending_notice_is_informational(tmp_path, caplog):
    """core.autocrlf notices are routine on Windows and must not read as failures."""
    # Arrange
    from gitlab_security_mcp.commands import CommandResult, _log_git_warnings

    notice = (
        "warning: in the working copy of 'frontend/pnpm-lock.yaml', "
        "LF will be replaced by CRLF the next time Git touches it"
    )
    result = CommandResult(["git", "diff", "--stat"], 0, "", notice, 1, False, "", "")

    # Act
    with caplog.at_level(logging.INFO, logger="gitlab_security_mcp"):
        _log_git_warnings(result, tmp_path)

    # Assert
    (record,) = [row for row in caplog.records if "Git warning" in row.message]
    assert record.levelno == logging.INFO
    assert "pnpm-lock.yaml" in record.message


def test_command_start_failure_has_diagnostic_context(tmp_path, monkeypatch, caplog):
    """Log the safe tool, checkout and traceback when no result can be produced."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp import commands

    monkeypatch.setattr(commands, "_WindowsJob", Mock())
    monkeypatch.setattr(
        commands.subprocess,
        "Popen",
        Mock(side_effect=OSError("synthetic spawn failure")),
    )
    runner = CommandRunner(tmp_path)

    # Act
    with pytest.raises(OSError, match="synthetic spawn"):
        runner.run(["git", "rev-parse", "HEAD"], timeout=1)

    # Assert
    record = next(row for row in caplog.records if "before a result" in row.message)
    assert "tool=git" in record.message
    assert str(tmp_path) in record.message
    assert record.exc_info[0] is OSError


def test_stderr_formatter_adds_context_and_redacts_tracebacks(monkeypatch):
    """Preserve UTC, thread, and source-line context without leaking credentials."""
    # Arrange
    import sys

    from gitlab_security_mcp import util
    from gitlab_security_mcp.server import _stderr_handler

    secret = "fixture/token"
    monkeypatch.setenv("GITLAB_TOKEN", secret)
    monkeypatch.setattr(util, "_last_http", None)
    try:
        raise ValueError(f"Synthetic credential {secret}")
    except ValueError:
        record = logging.LogRecord(
            "gitlab_security_mcp",
            logging.ERROR,
            __file__,
            1,
            "Synthetic URL fixture%%2Ftoken and %s",
            (secret,),
            sys.exc_info(),
        )
    record.created = 0

    # Act
    formatted = _stderr_handler().format(record)

    # Assert
    assert formatted.startswith("1970-01-01T00:00:00Z ERROR")
    assert record.threadName in formatted
    assert f"{record.filename}:{record.lineno}:" in formatted
    assert "ValueError" in formatted
    assert secret not in formatted
    assert "fixture%2Ftoken" not in formatted
    assert formatted.count("[REDACTED]") == 3


def test_parse_xml_rejects_entity_expansion():
    """Keep a declared entity from expanding into the parsed document."""
    # Arrange
    from xml.etree.ElementTree import ParseError

    from gitlab_security_mcp.util import parse_xml

    document = """<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>
<r>&lol2;</r>
"""

    # Act
    with pytest.raises(ParseError, match="entity declarations") as raised:
        parse_xml(document)

    # Assert
    assert "lol" not in str(raised.value)


def test_parse_xml_keeps_elementtree_names_without_entities():
    """Read a namespaced document and a document type that declares no entities."""
    # Arrange
    import xml.etree.ElementTree as ET

    from gitlab_security_mcp.util import parse_xml

    namespaced = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<dependencies><dependency><artifactId>commons-text</artifactId>"
        "</dependency></dependencies></project>"
    )
    typed = (
        '<?xml version="1.0"?><!DOCTYPE project>'
        "<project><artifactId>ok</artifactId></project>"
    )

    # Act
    parsed = parse_xml(namespaced)
    standard = ET.fromstring(namespaced)
    declared = parse_xml(typed)

    # Assert
    assert parsed.tag == standard.tag
    assert parsed.find(".//{http://maven.apache.org/POM/4.0.0}artifactId").text == (
        "commons-text"
    )
    assert declared.find("artifactId").text == "ok"


def test_utc_now_iso_is_the_shared_timestamp():
    """Produce one UTC ISO 8601 string for every log timestamp."""
    # Arrange
    from datetime import UTC, datetime

    from gitlab_security_mcp.util import utc_now_iso

    before = datetime.now(UTC)

    # Act
    text = utc_now_iso()

    # Assert
    parsed = datetime.fromisoformat(text)
    assert before <= parsed <= datetime.now(UTC)
    assert parsed.utcoffset() == before.utcoffset()


@pytest.mark.parametrize(
    "error,logged",
    [
        (KeyError("missing"), True),
        (AttributeError("absent"), True),
        (OSError("disk"), True),
        (ValueError("bad value"), True),
    ],
)
def test_converted_programming_errors_keep_a_traceback(error, logged, caplog):
    """Keep a traceback for every failure converted into a result."""
    # Arrange
    from gitlab_security_mcp.review.advisory import AdvisoryClient

    client = AdvisoryClient(http=Mock())
    client._get_json = Mock(side_effect=error)

    # Act
    with caplog.at_level(logging.WARNING, logger="gitlab_security_mcp"):
        ident, payload, message = client._osv_record("CVE-2026-0001")

    # Assert
    assert (ident, payload) == ("CVE-2026-0001", None)
    assert message.startswith("osv:CVE-2026-0001:")
    records = [row for row in caplog.records if "Converted" in row.message]
    assert bool(records) is logged
    if logged:
        assert "OSV advisory read CVE-2026-0001" in records[0].message
        assert records[0].exc_info[1] is error
