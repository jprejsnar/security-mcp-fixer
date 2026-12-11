"""Publish inspection-only task activity for the optional editor extension."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

from gitlab_security_mcp import __version__
from gitlab_security_mcp.util import (
    atomic_write_text,
    cross_process_lock,
    environment_secrets,
    log_unexpected,
    redact,
)

logger = logging.getLogger("gitlab_security_mcp")

_RAISE_PROGRESS_NEEDS_VALID_PAIRED_COMPLETION_COUNTS = (
    "Progress needs valid paired completion counts."
)
_WINDOWS_UNC_DEVICE_PREFIX = "\\\\?\\UNC\\"
_WINDOWS_DEVICE_PREFIX = "\\\\?\\"
_MIRROR_KEY_LENGTH = 32
_MAX_MESSAGE_LENGTH = 1000
_MAX_FINISHED_TASKS = 10
# The editor ignores mirrors older than this and must not keep stating them.
_MIRROR_MAX_AGE_SECONDS = 12 * 60 * 60
_MIRROR_PRUNE_INTERVAL_SECONDS = 10 * 60
# The editor re-reads the file on every change; a Windows replace that lands
# during that read is refused. Running-message updates are coalesced instead.
_MIN_REWRITE_SECONDS = 0.25
_RUNNING = "RUNNING"
_TIMESTAMP_FIELDS = ("updated_at",)
_LOG_DEFERRED_PROGRESS_WRITE_FAILED = "Deferred editor progress write failed for %s"
_PROGRESS_MIRROR_LIST = "listing progress mirrors"
_PROGRESS_MIRROR_DELETE = "deleting an expired progress mirror"
_PROGRESS_MIRROR_LOCK = "locking the progress mirror directory"
_MIRROR_LOCK_NAME = ".mirror.lock"

_lock = threading.Lock()
_tasks: dict[Path, dict[str, dict]] = {}
_written: dict[Path, tuple[float, str]] = {}
_pending: dict[Path, threading.Timer] = {}
_last_prune: float | None = None
ACTIVE = {"RUNNING", "WAITING_FOR_HUMAN", "WAITING_FOR_AI"}


def mirror_directory() -> Path:
    """Return the per-user folder the editor reads when the checkout is not open."""
    override = os.environ.get("GITLAB_SECURITY_PROGRESS_DIR")
    if override:
        return Path(override)
    return Path.home() / ".cache" / "gitlab-security-mcp" / "progress"


def editor_repo_root(root: Path) -> str:
    """Return a checkout path VS Code and Cursor can match on every supported OS.

    Windows may store a long path with a device prefix. The editors report the
    same directory without that prefix, including a network share.
    """
    text = str(root)
    if os.name != "nt":
        return text
    if text.startswith(_WINDOWS_UNC_DEVICE_PREFIX):
        return "\\\\" + text[len(_WINDOWS_UNC_DEVICE_PREFIX) :]
    if text.startswith(_WINDOWS_DEVICE_PREFIX):
        return text[len(_WINDOWS_DEVICE_PREFIX) :]
    return text


def drop_checkout(root: Path) -> None:
    """Write any coalesced update, then forget one checkout's in-memory progress."""
    with _lock:
        timer = _pending.pop(root, None)
    if timer is not None:
        timer.cancel()
        _flush_now(root)
    with _lock:
        _tasks.pop(root, None)
        _written.pop(root, None)
        timer = _pending.pop(root, None)
    if timer is not None:
        timer.cancel()


def mirror_path(root: Path) -> Path:
    """Name each checkout's mirror by a stable hash of its normalized path."""
    key = hashlib.sha256(os.path.normcase(str(root)).encode()).hexdigest()[
        :_MIRROR_KEY_LENGTH
    ]
    return mirror_directory() / f"{key}.json"


def publish(
    root: Path,
    task_id: str,
    label: str,
    message: str,
    *,
    status: str = "RUNNING",
    completed: int | None = None,
    total: int | None = None,
    unit: str = "files reviewed",
    jobs: list[dict] | None = None,
    final_report: bool = False,
) -> None:
    """Atomically expose real activity; never reload this file as execution permission."""
    if (completed is None) != (total is None) or (
        completed is not None and total is not None and not 0 <= completed <= total
    ):
        raise ValueError(_RAISE_PROGRESS_NEEDS_VALID_PAIRED_COMPLETION_COUNTS)
    now = datetime.now(UTC).isoformat()
    prune = False
    with _lock:
        tasks = _tasks.setdefault(root, {})
        previous = tasks.get(task_id) or {}
        tasks[task_id] = {
            "id": task_id,
            "label": label,
            "status": status,
            "message": redact(" ".join(str(message).split()), environment_secrets())[
                :_MAX_MESSAGE_LENGTH
            ],
            "completed": completed,
            "total": total,
            "unit": unit,
            "jobs": jobs or [],
            "final_report": final_report,
            "started_at": previous.get("started_at", now)
            if previous.get("status") in ACTIVE or status not in ACTIVE
            else now,
            "updated_at": now,
        }
        finished = sorted(
            (key for key, value in tasks.items() if value["status"] not in ACTIVE),
            key=lambda key: (tasks[key]["updated_at"], key == task_id),
        )
        for key in finished[:-_MAX_FINISHED_TASKS]:
            del tasks[key]
        urgent = status != _RUNNING or previous.get("status") != status
        if _write_or_defer(root, urgent=urgent):
            prune = _prune_due()
    if prune:
        _prune_expired_mirrors()


def _write_or_defer(root: Path, *, urgent: bool) -> bool:
    """Write now, skip an unchanged snapshot, or coalesce a rapid running update.

    The caller holds ``_lock``. Returns whether a file was written.
    """
    tasks = list(_tasks[root].values())
    body = json.dumps(
        [
            {key: value for key, value in task.items() if key not in _TIMESTAMP_FIELDS}
            for task in tasks
        ],
        ensure_ascii=False,
        sort_keys=True,
    )
    last_time, last_body = _written.get(root, (None, None))
    from gitlab_security_mcp.progress.model_usage import current_run_model_usage

    usage = current_run_model_usage(root)
    signature = body if usage is None else body + json.dumps(usage, sort_keys=True)
    if signature == last_body:
        return False
    now = monotonic()
    if not urgent and last_time is not None and now - last_time < _MIN_REWRITE_SECONDS:
        if root not in _pending:
            timer = threading.Timer(
                _MIN_REWRITE_SECONDS - (now - last_time), _flush, (root,)
            )
            timer.daemon = True
            _pending[root] = timer
            timer.start()
        return False
    timer = _pending.pop(root, None)
    if timer is not None:
        timer.cancel()
    stamp = datetime.now(UTC).isoformat()
    snapshot = {
        "server_version": __version__,
        "pid": os.getpid(),
        "repo_root": editor_repo_root(root),
        "updated_at": stamp,
        "tasks": tasks,
    }
    if usage is not None:
        snapshot["model_usage"] = usage
    text = json.dumps(snapshot, ensure_ascii=False)
    path = root / ".security-mcp" / "progress.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, text)
    _write_mirror(mirror_path(root), text)
    _written[root] = (monotonic(), signature)
    return True


def _flush(root: Path) -> None:
    """Write the newest coalesced snapshot on the timer thread."""
    with _lock:
        _pending.pop(root, None)
    _flush_now(root)


def _flush_now(root: Path) -> None:
    """Write a checkout's current snapshot; a timer or shutdown failure is logged."""
    try:
        with _lock:
            if root in _tasks:
                _write_or_defer(root, urgent=True)
    except OSError:
        logger.warning(_LOG_DEFERRED_PROGRESS_WRITE_FAILED, root, exc_info=True)


def flush_pending(root: Path | None = None) -> None:
    """Flush one checkout before archiving, or every checkout during cleanup."""
    with _lock:
        roots = list(_pending) if root is None else [root] if root in _pending else []
        timers = [_pending.pop(checkout) for checkout in roots]
    for timer in timers:
        timer.cancel()
    for checkout in roots:
        _flush_now(checkout)


def _prune_due() -> bool:
    """Return whether the mirror folder is due for pruning; caller holds ``_lock``."""
    global _last_prune
    now = monotonic()
    if _last_prune is not None and now - _last_prune < _MIRROR_PRUNE_INTERVAL_SECONDS:
        return False
    _last_prune = now
    return True


def _write_mirror(mirror: Path, text: str) -> None:
    """Publish one checkout mirror while another process cannot prune it."""
    mirror.parent.mkdir(parents=True, exist_ok=True)
    with cross_process_lock(mirror.parent / _MIRROR_LOCK_NAME):
        atomic_write_text(mirror, text)


def _prune_expired_mirrors() -> None:
    """Delete mirrors the editor already ignores so the poll set cannot grow forever.

    The directory lock is the same one a publish holds while replacing a
    mirror, so a refresh cannot land between the age check and the delete.
    """
    directory = mirror_directory()
    if not directory.is_dir():
        return
    try:
        with cross_process_lock(directory / _MIRROR_LOCK_NAME):
            try:
                paths = list(directory.glob("*.json"))
            except OSError as exc:
                log_unexpected(exc, _PROGRESS_MIRROR_LIST)
                return
            cutoff = datetime.now(UTC).timestamp() - _MIRROR_MAX_AGE_SECONDS
            for path in paths:
                try:
                    if path.stat().st_mtime < cutoff:
                        path.unlink()
                except OSError as exc:
                    log_unexpected(exc, f"{_PROGRESS_MIRROR_DELETE} {path}")
    except OSError as exc:
        log_unexpected(exc, _PROGRESS_MIRROR_LOCK)
