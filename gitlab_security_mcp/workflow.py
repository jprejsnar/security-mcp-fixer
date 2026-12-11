"""Own the seven-job workflow, checkout ownership, and interrupted-run recovery.

A run claims an operating-system file lock for as long as its server process
owns it. The OS releases that lock when the process ends for any reason, so a
later server that can take the lock while a checkpoint exists knows the run
was interrupted rather than still active in another editor window.

When a job finishes, the server saves a checkpoint: the complete in-memory run
state plus a git blob id for every changed checkout file. Resuming reads those
blobs back into the worktree, which undoes only the half-done job's edits,
and restarts that job. Aborting moves every change into one named git stash,
returns to main, deletes the run's own merged branch, and resets the run state.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import sys
import threading
from copy import deepcopy
from dataclasses import fields
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from gitlab_security_mcp import __version__
from gitlab_security_mcp.commands import CommandRunner
from gitlab_security_mcp.git_ops import GitOps, is_metadata_path
from gitlab_security_mcp.progress.publish import publish
from gitlab_security_mcp.state import RunState
from gitlab_security_mcp.util import (
    GIT_OPERATION_FAILURES,
    atomic_write_text,
    log_unexpected,
    mark_server_log_start,
)

if TYPE_CHECKING:
    from gitlab_security_mcp.engine import Engine

logger = logging.getLogger("gitlab_security_mcp")

RESUME_DIRECTORY = Path(".security-mcp") / "resume"
_CHECKPOINT_NAME = "checkpoint.json"
_LEGACY_OWNER_LOCK_NAME = "owner.lock"
_OWNER_LOCK_NAME = "gitlab-security-mcp.owner.lock"
_LOCK_BUSY_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}
RUN_ACTIVE_ELSEWHERE = "RUN_ACTIVE_ELSEWHERE"
RUN_OWNER_LOCK_ERROR = "RUN_OWNER_LOCK_ERROR"
PRIOR_RUN_INTERRUPTED = "PRIOR_RUN_INTERRUPTED"
LOCK_RESOLVE_GIT_DIRECTORY = "resolve Git directory"
LOCK_ACQUIRE = "open and acquire lock"
_LOCK_PROBE_LEGACY = "probe legacy lock"
_LOCK_CLOSE_PROBE = "close ownership probe"
_LOCK_RELEASE = "release lock"
_WINDOWS_ERROR_ATTRIBUTE = "winerror"
_CHECKPOINT_FORMAT = 2
_LOCK_BYTES = 1
_MAIN_BRANCH = "main"
_ABORT_STASH_MESSAGE = "gitlab-security-mcp aborted run {}"
_WORKFLOW_TASK = "workflow"
_JOB_LABEL = "Job {}/{}: {}"
_JOB_PROGRESS_UNIT = "jobs finished"
_JOB_RUNNING = "RUNNING"
_JOB_PENDING = "PENDING"
_JOB_FINISHED = "FINISHED"
_DONE_JOB_STATUSES = {_JOB_FINISHED, "SKIPPED", "FAILED"}
CONTAINER_APPLIED_UNVERIFIED = "applied_unverified"

JOB_LABELS = (
    "Pre-checks",
    "Download GitLab security findings",
    "Select and apply package updates",
    "Review and upload false positives",
    "Select and fix GitLab source findings",
    "Optional deep-dive software audit and selected fixes",
    "Display unresolved remediation report",
)
(
    JOB_PRECHECKS,
    JOB_DOWNLOAD,
    JOB_PACKAGES,
    JOB_FALSE_POSITIVES,
    JOB_SOURCE,
    JOB_AUDIT,
    JOB_REPORT,
) = range(1, len(JOB_LABELS) + 1)
JOB_COUNT = len(JOB_LABELS)

_STATUS_NOT_STARTED = "NOT_STARTED"
_STATUS_PRECHECK_PASSED = "PRECHECK_PASSED"
_TOOL_RUN_PRECHECKS = "run_prechecks"
_REASON_PRECHECK_NOT_PASSED = "Precheck not passed"
_REASON_PULLS_NOT_SUCCEEDED = "Pulls not succeeded"
_REASON_BRANCH_NOT_CREATED = "Branch not created yet"
_PRECHECK_NEXT_TOOL = {
    _STATUS_PRECHECK_PASSED: "pull_main_twice",
    "PULLS_SUCCEEDED": "create_security_branch",
}
_JOB_ORDER_STATUS = "JOB_ORDER_REQUIRED"
_JOB_ORDER_MESSAGE = (
    "Finish the current job before starting another. Call {} to continue."
)
_JOB_START_MESSAGE = "Checking checkout, branch and prerequisites."
_NEXT_JOB_MESSAGE = "Starting next job."
_LOG_OUT_OF_ORDER_WORKFLOW_CALL_CURRENT_JOB = (
    "Out-of-order workflow call: current job %s, expected %s"
)
_LOG_RUN_CONTEXT = "Run context %s"
_RUN_CONTEXT_EVENT = "run_context"
_RUN_RESOURCE_SCOPE = "process"
_RUN_CHILD_RESOURCES_UNMEASURED = "not_measured"
_LOG_COULD_NOT_PUBLISH_WORKFLOW_PROGRESS = "Could not publish workflow progress"
_AUDIT_REVIEW_STATUSES = {
    "GENERATE_AUDIT_REPORT",
    "AUDIT_IN_PROGRESS",
    "AUDIT_INCOMPLETE",
}
_AUDIT_REPORT_STATUSES = {
    "AUDIT_REPORT_GENERATED",
    "SELECTION_REQUIRED",
    "FIX_FROM_AUDIT_REPORT",
    "ITEMS_REQUIRED",
}
# Resume drops every delivery flag audit/delivery.py sets.
_AUDIT_FIX_KEYS = ("selected_items", "report_hash", "choice")
_NEXT_TOOL = {
    JOB_DOWNLOAD: "list_security_findings",
    JOB_AUDIT: "choose_software_audit_action",
}
_DEFAULT_NEXT_TOOL = "complete_security_run"
_RESUMED_JOB_MESSAGE = (
    "Resumed after the IDE closed or crashed; this job restarts from its beginning."
)
_RESUMED_MESSAGE = (
    "The interrupted run was resumed at job {job} ({label}). Files the half-done "
    "job changed were put back to the end of the previous job, and that job "
    "restarts. Call {tool} with this repo_root to continue. Earlier jobs and "
    "their human approvals are kept."
)
_ABORTED_MESSAGE = (
    "The interrupted run was aborted and the checkout is clean on {branch}. Say "
    "'run gitlab-security on this repo' to start a new run."
)
_STASHED_MESSAGE = (
    " The prior run's file changes were saved in the git stash '{stash}'; "
    "use 'git stash list' and 'git stash pop' to recover them."
)
_ASK_MESSAGE = (
    "A gitlab-security run on this checkout was interrupted at job {job} "
    "({label}), probably because the IDE closed or crashed. Ask the user whether "
    "to continue that run or abort it, in one question, and do not call any "
    "other tool first. Then call resolve_interrupted_run(action='continue' or "
    "'abort', repo_root=...). Continue restarts only the interrupted job; abort "
    "stashes the run's edits and leaves a clean checkout on main."
)
_RAISE_CHECKOUT_MOVED = (
    "The checkout changed after the interruption (branch {branch}, HEAD {head}; "
    "the run was on {saved_branch} at {saved_head}). Resume is refused so no "
    "newer work is overwritten; abort the run instead."
)
_RAISE_GIT_OPERATION = (
    "A git {operation} is in progress. Finish or abort it, then try again."
)
_RAISE_NOT_RESTORABLE = (
    "The checkpoint could not store its changed files in git, so the run "
    "cannot be resumed; abort it instead."
)
_RAISE_UNSAFE_PATH = "Refusing to restore a path outside the checkout: {}"
_LOG_CHECKPOINT_FAILED = (
    "Could not save the interrupted-run checkpoint for %s; resume will use the "
    "previous checkpoint: %s"
)
_LOG_CHECKPOINT_UNREADABLE = "Ignoring an unreadable interrupted-run checkpoint %s: %s"
_LOG_CHECKPOINT_BLOB_FAILED = (
    "Checkpoint for %s could not store %s in git; this checkpoint can be "
    "aborted but not resumed: %s"
)
_LOG_CHECKPOINT_FILE_PRESERVED = (
    "Checkpoint for %s cannot read %s, probably held open by another program; "
    "resume will leave it untouched: %s"
)
_LOG_OWNER_LOCK_FAILED = "Run-owner lock failed operation=%s checkout=%s lock=%s pid=%s errno=%s winerror=%s: %s"
_LOG_RUN_ACTIVE_ELSEWHERE = (
    "Run-owner lock busy checkout=%s lock=%s pid=%s errno=%s winerror=%s"
)
_LOG_OWNER_LOCK_ACQUIRED = "Run-owner lock acquired checkout=%s lock=%s pid=%s"
_LOG_OWNER_LOCK_RELEASED = "Run-owner lock released checkout=%s lock=%s pid=%s"
_LOCK_BUSY_MESSAGE = (
    "Another server owns this checkout. Finish its run or close that editor window "
    "before retrying. Do not delete the lock file."
)
_LOCK_ERROR_MESSAGE = (
    "Could not take ownership of this checkout. Verify the Git checkout and its "
    "metadata permissions, then check server stderr for the failing operation."
)
_LOG_CHECKPOINT_SAVED = (
    "Saved interrupted-run checkpoint for %s at job %s (%s changed file(s), "
    "restorable=%s)"
)
_LOG_CHECKPOINT_CLEAR_FAILED = (
    "Could not remove the interrupted-run checkpoint for %s; a later server may "
    "offer to resume a finished run: %s"
)
_LOG_INTERRUPTED_FOUND = (
    "Interrupted run found on %s at job %s (%s); saved %s; waiting for the "
    "user's continue or abort decision"
)
_LOG_RESUME_BLOCKED = "interrupted-run resume on {}"
_LOG_ABORT_BLOCKED = "interrupted-run abort on {}"
_LOG_RECOVERY_PUBLISH_FAILED = (
    "Could not publish the interrupted-run outcome for %s to the progress view: %s"
)
_LOG_NO_CHECKPOINT = "No interrupted-run checkpoint for %s; %s refused"
_LOG_RESUME_UNDONE = "Resume on %s put %s file(s) back to the last finished job: %s"
_LOG_RESUMED = "Resumed interrupted run on %s at job %s; restored %s file(s)"
_LOG_ABORTED = "Aborted interrupted run on %s; stash=%s branch_deleted=%s"
_LOG_BRANCH_KEPT = "Kept security branch %s because Git reports unmerged work on it"

_owned: dict[Path, tuple[int, Path]] = {}
_owned_lock = threading.Lock()
OWNER_MANAGED = "owner_managed"


def _resume_directory(root: Path) -> Path:
    """Return the checkout's recovery folder."""
    return root / RESUME_DIRECTORY


def _lock(handle: int) -> None:
    """Take an exclusive lock without waiting; raise OSError when another holds it."""
    os.lseek(handle, 0, os.SEEK_SET)
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle, msvcrt.LK_NBLCK, _LOCK_BYTES)
        return
    import fcntl

    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _lock_file(root: Path, path: Path, *, create: bool) -> int | None:
    """Open and lock a file, distinguishing contention from open or lock errors."""
    handle = os.open(path, os.O_RDWR | (os.O_CREAT if create else 0))
    try:
        _lock(handle)
    except OSError as exc:
        os.close(handle)
        if exc.errno not in _LOCK_BUSY_ERRNOS:
            raise
        logger.warning(
            _LOG_RUN_ACTIVE_ELSEWHERE,
            root,
            path,
            os.getpid(),
            exc.errno,
            getattr(exc, _WINDOWS_ERROR_ATTRIBUTE, None),
        )
        return None
    return handle


def _log_lock_failure(
    operation: str, root: Path, path: Path | None, exc: BaseException
) -> None:
    """Include the OS codes when the failure comes from an OS call."""
    logger.warning(
        _LOG_OWNER_LOCK_FAILED,
        operation,
        root,
        path,
        os.getpid(),
        exc.errno if isinstance(exc, OSError) else None,
        getattr(exc, _WINDOWS_ERROR_ATTRIBUTE, None),
        exc,
        exc_info=exc,
    )


def claim_run(
    root: Path, git: GitOps | None = None, *, probe: bool = False
) -> dict[str, Any] | None:
    """Own this checkout's run until release or process exit.

    Return a structured blocker or None on success. A probe does not retain
    ownership. Never unlink the lock.
    """
    root = root.resolve()
    if owns_run(root):
        return None
    path: Path | None = None
    operation = LOCK_RESOLVE_GIT_DIRECTORY
    try:
        directory = (git or GitOps(root, CommandRunner(root))).git_directory()
        with _owned_lock:
            if root in _owned:
                return None
            path = _resume_directory(root) / _LEGACY_OWNER_LOCK_NAME
            operation = _LOCK_PROBE_LEGACY
            try:
                legacy = _lock_file(root, path, create=False)
            except FileNotFoundError:
                pass
            else:
                if legacy is None:
                    return _busy_result(root, path)
                os.close(legacy)
            path = directory / _OWNER_LOCK_NAME
            operation = LOCK_ACQUIRE
            handle = _lock_file(root, path, create=True)
            if handle is None:
                return _busy_result(root, path)
            if probe:
                operation = _LOCK_CLOSE_PROBE
                os.close(handle)
            else:
                _owned[root] = (handle, path)
                mark_server_log_start(root)
                logger.info(
                    _LOG_RUN_CONTEXT,
                    json.dumps(
                        {
                            "event": _RUN_CONTEXT_EVENT,
                            "server_version": __version__,
                            "python_version": sys.version.split()[0],
                            "pid": os.getpid(),
                            "repo_root": str(root),
                            "resource_scope": _RUN_RESOURCE_SCOPE,
                            "child_resource_scope": _RUN_CHILD_RESOURCES_UNMEASURED,
                        }
                    ),
                )
                logger.info(_LOG_OWNER_LOCK_ACQUIRED, root, path, os.getpid())
    except GIT_OPERATION_FAILURES as exc:
        _log_lock_failure(operation, root, path, exc)
        return {
            "status": RUN_OWNER_LOCK_ERROR,
            "repo_root": str(root),
            "lock_path": str(path) if path is not None else None,
            "operation": operation,
            "reason": str(exc),
            "message": _LOCK_ERROR_MESSAGE,
        }
    return None


def _busy_result(root: Path, path: Path) -> dict[str, Any]:
    """Tell the caller to wait without treating contention as a crashed run."""
    return {
        "status": RUN_ACTIVE_ELSEWHERE,
        "repo_root": str(root),
        "lock_path": str(path),
        "message": _LOCK_BUSY_MESSAGE,
    }


def release_run(root: Path) -> None:
    """Give up ownership of this checkout's run, if this process holds it."""
    with _owned_lock:
        ownership = _owned.pop(root.resolve(), None)
        if ownership is None:
            return
        handle, path = ownership
        try:
            os.close(handle)
        except OSError as exc:
            _log_lock_failure(_LOCK_RELEASE, root, path, exc)
        else:
            logger.info(_LOG_OWNER_LOCK_RELEASED, root, path, os.getpid())


def owns_run(root: Path) -> bool:
    """Return whether this process currently owns the checkout's run."""
    with _owned_lock:
        return root.resolve() in _owned


def _json_default(value: object) -> object:
    """Encode the few non-JSON values the run state can hold."""
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, set | frozenset | tuple):
        return list(value)
    if isinstance(value, Path):
        return str(value)
    raise TypeError(type(value).__name__)


def _changed_file_contents(
    engine: Engine,
) -> tuple[dict[str, str | None], bool, list[str]]:
    """Store a git blob id for every changed file; None marks a deletion.

    A file another program holds open, such as an Office ``~$`` owner file,
    is listed as preserved: resume leaves it untouched instead of failing the
    whole checkpoint. The checkpoint JSON keeps the blob id, not the bytes.
    """
    contents: dict[str, str | None] = {}
    preserved: list[str] = []
    for path in engine.git.changed_paths():
        target = engine.repo_root / path
        if not target.is_file():
            contents[path] = None
            continue
        try:
            data = target.read_bytes()
        except OSError as exc:
            logger.warning(
                _LOG_CHECKPOINT_FILE_PRESERVED,
                engine.repo_root,
                path,
                exc,
                exc_info=exc,
            )
            preserved.append(path)
            continue
        try:
            contents[path] = engine.git.store_blob(data)
        except GIT_OPERATION_FAILURES as exc:
            logger.warning(
                _LOG_CHECKPOINT_BLOB_FAILED,
                engine.repo_root,
                path,
                exc,
                exc_info=exc,
            )
            return {}, False, preserved
    return contents, True, preserved


def write_checkpoint(engine: Engine) -> None:
    """Save the state and changed files at a job boundary. Failure keeps the last one."""
    try:
        files, restorable, preserved = _changed_file_contents(engine)
        checkpoint = {
            "format": _CHECKPOINT_FORMAT,
            "server_version": __version__,
            "saved_at": datetime.now(UTC).isoformat(),
            "state": {
                item.name: getattr(engine.state, item.name)
                for item in fields(RunState)
                if item.init
            },
            "engine": {
                "run_day": engine._run_day,
                "reuse_branch_name": engine._reuse_branch_name,
                "product_baseline": engine._product_baseline,
            },
            "git": {
                "branch": engine.git.current_branch(),
                "head": engine.git.head(),
                "files": files,
                "restorable": restorable,
                "preserved": preserved,
            },
        }
        text = json.dumps(checkpoint, default=_json_default, ensure_ascii=False)
        directory = _resume_directory(engine.repo_root)
        directory.mkdir(parents=True, exist_ok=True)
        atomic_write_text(directory / _CHECKPOINT_NAME, text)
        logger.info(
            _LOG_CHECKPOINT_SAVED,
            engine.repo_root,
            (engine.state.workflow or {}).get("current"),
            len(files),
            restorable,
        )
    except (*GIT_OPERATION_FAILURES, TypeError) as exc:
        logger.warning(_LOG_CHECKPOINT_FAILED, engine.repo_root, exc, exc_info=exc)


def clear_checkpoint(root: Path) -> None:
    """Forget the checkpoint of a run that finished, was aborted, or was replaced.

    A failure is logged, not raised, so it cannot fail the job that just ended.
    """
    try:
        (_resume_directory(root) / _CHECKPOINT_NAME).unlink(missing_ok=True)
    except OSError as exc:
        logger.warning(_LOG_CHECKPOINT_CLEAR_FAILED, root, exc, exc_info=exc)


def _read_checkpoint(root: Path) -> dict | None:
    """Return the saved checkpoint, or None when there is none or it is unusable."""
    path = _resume_directory(root) / _CHECKPOINT_NAME
    try:
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logger.warning(_LOG_CHECKPOINT_UNREADABLE, path, exc, exc_info=exc)
        return None
    if not isinstance(data, dict) or data.get("format") != _CHECKPOINT_FORMAT:
        found = data.get("format") if isinstance(data, dict) else type(data).__name__
        logger.warning(_LOG_CHECKPOINT_UNREADABLE, path, f"format {found}")
        return None
    return data


def _job(checkpoint: dict) -> tuple[int, str]:
    """Return the interrupted job number and label."""
    workflow = checkpoint["state"].get("workflow") or {}
    number = int(workflow.get("current") or JOB_DOWNLOAD)
    jobs = workflow.get("jobs") or []
    label = jobs[number - 1]["label"] if len(jobs) >= number else str(number)
    return number, label


def interrupted_run(root: Path) -> dict | None:
    """Describe an interrupted run on this checkout, or None.

    A live owner or failed lock operation returns a blocker, not a recovery prompt.
    """
    root = root.resolve()
    if owns_run(root):
        return None
    checkpoint = _read_checkpoint(root)
    if checkpoint is None:
        return None
    if blocker := claim_run(root, probe=True):
        return blocker
    if owns_run(root):
        return None
    number, label = _job(checkpoint)
    logger.info(_LOG_INTERRUPTED_FOUND, root, number, label, checkpoint.get("saved_at"))
    return {
        "status": PRIOR_RUN_INTERRUPTED,
        "repo_root": str(root),
        "interrupted_job": number,
        "job": label,
        "saved_at": checkpoint.get("saved_at"),
        "branch": checkpoint["git"].get("branch"),
        "resumable": bool(checkpoint["git"].get("restorable")),
        "choices": ["continue", "abort"],
        "next_tool": "resolve_interrupted_run",
        "message": _ASK_MESSAGE.format(job=number, label=label),
    }


def _safe_target(root: Path, relative: str) -> Path:
    """Resolve a checkout-relative file, refusing metadata and escapes."""
    target = (root / relative).resolve()
    if not target.is_relative_to(root) or is_metadata_path(relative):
        raise ValueError(_RAISE_UNSAFE_PATH.format(relative))
    return target


def _restore_files(
    engine: Engine, saved: dict[str, str | None], preserved: list[str]
) -> list[str]:
    """Put the checkout back to the checkpoint and return the paths undone.

    Preserved paths were held open by another program at checkpoint time and
    are never deleted or rewritten here.
    """
    root = engine.repo_root.resolve()
    undone = []
    for path, untracked in engine.git.changed_paths().items():
        if path in saved or path in preserved:
            continue
        undone.append(path)
        if untracked:
            _safe_target(root, path).unlink(missing_ok=True)
        else:
            engine.git.restore_from_head(path)
    for path, encoded in saved.items():
        target = _safe_target(root, path)
        if encoded is None:
            target.unlink(missing_ok=True)
            continue
        data = engine.git.read_blob(encoded)
        if target.is_file() and target.read_bytes() == data:
            continue
        undone.append(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return sorted(set(undone))


def _resumed_audit(root: Path, saved: dict, current_job: int) -> dict:
    """Keep the latest audit receipts and report, and resend what a new AI lacks.

    Audit review is read-only, so its receipts are taken from the newer
    inspection file. Selected audit fixes restart, so the human chooses again.
    """
    from gitlab_security_mcp.audit.delivery import _AUDIT_DELIVERY_KEYS

    audit = dict(saved)
    if current_job == JOB_AUDIT:
        try:
            latest = (
                json.loads(
                    (root / ".security-mcp" / "run-state.json").read_text(
                        encoding="utf-8"
                    )
                ).get("software_audit")
                or {}
            )
        except (OSError, ValueError) as exc:
            logger.warning(_LOG_CHECKPOINT_UNREADABLE, root, exc, exc_info=exc)
            latest = {}
        status = latest.get("status")
        if status in _AUDIT_REVIEW_STATUSES:
            audit = dict(latest)
        elif status in _AUDIT_REPORT_STATUSES and latest.get("report_complete"):
            audit = {
                key: value
                for key, value in latest.items()
                if key not in _AUDIT_FIX_KEYS
            }
            audit["status"] = "AUDIT_REPORT_GENERATED"
    for key in _AUDIT_DELIVERY_KEYS:
        audit.pop(key, None)
    return audit


def resume_run(engine: Engine) -> dict[str, Any]:
    """Continue an interrupted run at the job it was in."""
    with engine._tool_access():
        return _resume_run_locked(engine)


def _resume_run_locked(engine: Engine) -> dict[str, Any]:
    """Read the recovery checkpoint only after taking checkout ownership."""
    root = engine.repo_root.resolve()
    if owns_run(root):
        return {"status": "NO_INTERRUPTED_RUN", "repo_root": str(root)}
    if blocker := claim_run(root, engine.git):
        return blocker
    checkpoint = _read_checkpoint(root)
    if checkpoint is None:
        logger.info(_LOG_NO_CHECKPOINT, root, "resume")
        release_run(root)
        return {"status": "NO_INTERRUPTED_RUN", "repo_root": str(root)}
    try:
        saved_git = checkpoint["git"]
        if not saved_git.get("restorable"):
            raise ValueError(_RAISE_NOT_RESTORABLE)
        operation = engine.git.in_progress_operation()
        if operation:
            raise ValueError(_RAISE_GIT_OPERATION.format(operation=operation))
        branch, head = engine.git.current_branch(), engine.git.head()
        if branch != saved_git["branch"] or head != saved_git["head"]:
            raise ValueError(
                _RAISE_CHECKOUT_MOVED.format(
                    branch=branch or "detached",
                    head=head,
                    saved_branch=saved_git["branch"],
                    saved_head=saved_git["head"],
                )
            )
        with engine._lock:
            preserved = saved_git.get("preserved") or []
            undone = _restore_files(engine, saved_git["files"], preserved)
            known = {item.name for item in fields(RunState) if item.init}
            state = RunState(
                **{
                    key: value
                    for key, value in checkpoint["state"].items()
                    if key in known and key != "server_version"
                }
            )
            state.workflow[OWNER_MANAGED] = True
            number, label = _job(checkpoint)
            state.software_audit = _resumed_audit(root, state.software_audit, number)
            jobs = state.workflow.get("jobs") or []
            if len(jobs) >= number:
                jobs[number - 1].update(status="RUNNING", message=_RESUMED_JOB_MESSAGE)
            extras = checkpoint.get("engine") or {}
            run_day = extras.get("run_day")
            engine.state = state
            engine._run_day = date.fromisoformat(run_day) if run_day else None
            engine._reuse_branch_name = extras.get("reuse_branch_name")
            engine._product_baseline = extras.get("product_baseline")
            engine._fix_selection_snapshot = None
            engine._source_documentation_key = object()
            engine._remember()
    except (*GIT_OPERATION_FAILURES, KeyError, TypeError) as exc:
        log_unexpected(exc, _LOG_RESUME_BLOCKED.format(root))
        release_run(root)
        return {
            "status": "RESUME_BLOCKED",
            "repo_root": str(root),
            "reason": str(exc),
            "next_tool": "resolve_interrupted_run",
            "message": "Offer the user to abort the interrupted run instead.",
        }
    tool = _NEXT_TOOL.get(number, _DEFAULT_NEXT_TOOL)
    _publish(engine, number, label, _RESUMED_JOB_MESSAGE, _JOB_RUNNING)
    logger.info(_LOG_RESUMED, root, number, len(saved_git["files"]))
    if undone:
        logger.info(_LOG_RESUME_UNDONE, root, len(undone), ", ".join(undone))
    return {
        "status": "RUN_RESUMED",
        "repo_root": str(root),
        "current_job": number,
        "job": label,
        "next_tool": tool,
        "undone_files": undone,
        "preserved_files": preserved,
        "message": _RESUMED_MESSAGE.format(job=number, label=label, tool=tool),
    }


def abort_run(engine: Engine) -> dict[str, Any]:
    """Stash the interrupted run's edits, return to main, and reset the run."""
    with engine._tool_access():
        return _abort_run_locked(engine)


def _abort_run_locked(engine: Engine) -> dict[str, Any]:
    """Do not touch the worktree without a checkpoint read under ownership."""
    root = engine.repo_root.resolve()
    if owns_run(root):
        return {"status": "NO_INTERRUPTED_RUN", "repo_root": str(root)}
    if blocker := claim_run(root, engine.git):
        return blocker
    checkpoint = _read_checkpoint(root)
    if checkpoint is None:
        logger.info(_LOG_NO_CHECKPOINT, root, "abort")
        release_run(root)
        return {"status": "NO_INTERRUPTED_RUN", "repo_root": str(root)}
    try:
        operation = engine.git.in_progress_operation()
        if operation:
            raise ValueError(_RAISE_GIT_OPERATION.format(operation=operation))
        stash = None
        if engine.git.changed_paths():
            stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
            stash = _ABORT_STASH_MESSAGE.format(stamp)
            engine.git.stash_aborted_run(stash)
        saved_state = (checkpoint or {}).get("state") or {}
        run_branch = saved_state.get("branch_name")
        created = not ((checkpoint or {}).get("engine") or {}).get("reuse_branch_name")
        branch = engine.git.current_branch()
        if run_branch and branch == run_branch:
            engine.git.checkout_main()
            branch = _MAIN_BRANCH
        deleted = False
        if run_branch and created and branch != run_branch:
            deleted = engine.git.delete_merged_branch(run_branch)
            if not deleted:
                logger.info(_LOG_BRANCH_KEPT, run_branch)
        with engine._lock:
            engine.state = RunState()
            engine._run_day = None
            engine._reuse_branch_name = None
            engine._product_baseline = None
            engine._fix_selection_snapshot = None
            engine._remember()
        clear_checkpoint(root)
    except GIT_OPERATION_FAILURES as exc:
        log_unexpected(exc, _LOG_ABORT_BLOCKED.format(root))
        release_run(root)
        return {
            "status": "ABORT_BLOCKED",
            "repo_root": str(root),
            "reason": str(exc),
        }
    message = _ABORTED_MESSAGE.format(branch=branch or _MAIN_BRANCH)
    if stash:
        message += _STASHED_MESSAGE.format(stash=stash)
    _publish(engine, JOB_PRECHECKS, "Prior run aborted", message, _JOB_FINISHED)
    release_run(root)
    logger.info(_LOG_ABORTED, root, stash, deleted)
    return {
        "status": "PRIOR_RUN_ABORTED",
        "repo_root": str(root),
        "stash": stash,
        "branch": branch,
        "branch_deleted": deleted,
        "message": message,
    }


def precheck_next_tool(status: str) -> str | None:
    """Name the job 1 step that follows a successful precheck or pull."""
    return _PRECHECK_NEXT_TOOL.get(status)


def refusal_next_tool(status: str, reason: str) -> str | None:
    """Name the precheck tool a call made before that step should use."""
    if status == _STATUS_NOT_STARTED:
        return _TOOL_RUN_PRECHECKS
    if reason == _REASON_PULLS_NOT_SUCCEEDED and status == _STATUS_PRECHECK_PASSED:
        return _PRECHECK_NEXT_TOOL[_STATUS_PRECHECK_PASSED]
    return None


def start(engine: Engine) -> None:
    """Create one sequential run; disk receipts are never loaded as permission."""
    with engine._lock:
        owned = owns_run(engine.repo_root)
        if owned:
            clear_checkpoint(engine.repo_root)
        engine.state.workflow = {
            **({OWNER_MANAGED: True} if owned else {}),
            "current": JOB_PRECHECKS,
            "jobs": [
                {
                    "number": index,
                    "label": label,
                    "status": _JOB_RUNNING if index == JOB_PRECHECKS else _JOB_PENDING,
                }
                for index, label in enumerate(JOB_LABELS, JOB_PRECHECKS)
            ],
            "code_results": {},
        }
        engine._remember()
        activity(engine, _JOB_START_MESSAGE)


def activity(engine: Engine, message: str, *, status: str = _JOB_RUNNING) -> None:
    """Expose the current job and actual completed-job count, not a time estimate."""
    workflow = engine.state.workflow
    if not workflow:
        return
    number = workflow["current"]
    if workflow.get("final_report") and workflow["jobs"][-1]["status"] == _JOB_FINISHED:
        status = _JOB_FINISHED
        message = workflow["final_result"]["message"]
    _publish(
        engine,
        number,
        JOB_LABELS[number - 1],
        message,
        status,
        jobs=workflow["jobs"],
        final_report=workflow.get("final_report", False),
    )


def advance(
    engine: Engine,
    *,
    status: str = _JOB_FINISHED,
    message: str = "",
    release_owner: bool = True,
) -> None:
    """Finish one job; the report caller can retain ownership through archiving."""
    with engine._lock:
        workflow = engine.state.workflow
        workflow["jobs"][workflow["current"] - 1].update(status=status, message=message)
        if workflow["current"] < JOB_COUNT:
            workflow["current"] += 1
            workflow["jobs"][workflow["current"] - 1]["status"] = _JOB_RUNNING
        engine._remember()
        pending = workflow["jobs"][-1]["status"] in {_JOB_RUNNING, _JOB_PENDING}
        if pending:
            write_checkpoint(engine)
        elif release_owner:
            clear_checkpoint(engine.repo_root)
        activity(engine, message or _NEXT_JOB_MESSAGE)
        if release_owner and not pending:
            release_run(engine.repo_root)


def require(engine: Engine, *numbers: int) -> dict | None:
    """Reject out-of-order work without creating edit or dismissal permission."""
    workflow = engine.state.workflow
    if not workflow or workflow["current"] in numbers:
        return None
    current = workflow["current"]
    logger.warning(_LOG_OUT_OF_ORDER_WORKFLOW_CALL_CURRENT_JOB, current, numbers)
    next_tool = (
        _PRECHECK_NEXT_TOOL.get(engine.state.status, _DEFAULT_NEXT_TOOL)
        if current == JOB_PRECHECKS
        else _NEXT_TOOL.get(current, _DEFAULT_NEXT_TOOL)
    )
    return {
        "status": _JOB_ORDER_STATUS,
        "current_job": current,
        "job": JOB_LABELS[current - 1],
        "message": _JOB_ORDER_MESSAGE.format(next_tool),
        "next_tool": next_tool,
    }


def _publish(
    engine: Engine,
    number: int,
    label: str,
    message: str,
    status: str,
    *,
    jobs: list[dict] | None = None,
    final_report: bool | None = None,
) -> None:
    """Publish the same job counts for live transitions and recovered runs."""
    if jobs is None:
        jobs = (engine.state.workflow or {}).get("jobs")
    finished = sum(job["status"] in _DONE_JOB_STATUSES for job in jobs or [])
    try:
        publish(
            engine.repo_root,
            _WORKFLOW_TASK,
            _JOB_LABEL.format(number, JOB_COUNT, label),
            message,
            status=status,
            completed=finished,
            total=JOB_COUNT,
            unit=_JOB_PROGRESS_UNIT,
            jobs=deepcopy(jobs) if final_report is not None else jobs,
            **({"final_report": final_report} if final_report is not None else {}),
        )
    except (OSError, ValueError) as exc:
        if final_report is None:
            logger.warning(
                _LOG_RECOVERY_PUBLISH_FAILED, engine.repo_root, exc, exc_info=exc
            )
        else:
            logger.warning(_LOG_COULD_NOT_PUBLISH_WORKFLOW_PROGRESS, exc_info=True)
