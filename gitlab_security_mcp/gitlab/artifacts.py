"""Review old security logs before removing known generated, untracked artifacts."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from gitlab_security_mcp.progress.publish import flush_pending
from gitlab_security_mcp.report import REMEDIATION_REPORT_STEM, UNRESOLVED_REPORT_NAME
from gitlab_security_mcp.util import (
    checkout_file_id,
    log_unexpected,
    server_log_snapshot,
    server_log_start,
)

_RAISE_SECURITY_ARTIFACTS_CONTAIN_A_LINK_REPARSE_POINT = (
    "Security artifacts contain a link/reparse point: {}"
)
_RAISE_SECURITY_ARTIFACTS_CHANGED_DURING_LOG_REVIEW_RETRY_WHEN = (
    "Security artifacts changed during log review; retry when no other run is writing"
)
_RAISE_UNSUPPORTED_SECURITY_ARTIFACT_TYPE = "Unsupported security artifact type: {}"
_RAISE_THE_SECURITY_ARTIFACT_ROOT_IS_NOT_A_DIRECTORY = (
    "The security artifact root is not a directory"
)
_RAISE_A_SECURITY_ARTIFACT_CHANGED_BEFORE_CLEANUP_NO_FURTHER = (
    "A security artifact changed before cleanup; no further files were removed"
)
_RAISE_SECURITY_ARTIFACT_DIRECTORIES_CHANGED_BEFORE_CLEANUP = (
    "Security artifact directories changed before cleanup"
)
_RAISE_RUN_STATE_IS_NOT_AN_OBJECT = "Run state is not an object"
_RAISE_DISMISSAL_RECORDS_ARE_MALFORMED = "Dismissal records are malformed"
_RAISE_JSON_LOG_ENTRY_IS_NOT_AN_OBJECT = "JSON log entry is not an object"
_RAISE_ARCHIVE_TIMESTAMP_IS_NOT_ISO_8601 = (
    "Archive timestamp is not ISO 8601 basic time: {}"
)

logger = logging.getLogger("gitlab_security_mcp")
_LOG_ARTIFACT_CLEANUP = "Security log review/cleanup could not complete: %s"
_MALFORMED_RUN_STATE = "Prior run state is malformed or unreadable ({})"
_MALFORMED_LOG_ENTRY = "Log entry is malformed or unreadable ({})"
_MAX_PARSE_FAILURE_CHARS = 200
_OPERATION_PRIOR_RUN_STATE = "reading prior run state {}"
_OPERATION_SECURITY_LOG_ENTRY = "reading security log {} line {}"
_OPERATION_ORDINARY_FILE = "checking whether {} is an ordinary file"


def _parse_failure(exc: BaseException) -> str:
    """Return a capped exception identity for a recorded artifact diagnostic."""
    text = f"{type(exc).__name__}: {exc}"
    if len(text) <= _MAX_PARSE_FAILURE_CHARS:
        return text
    return text[:_MAX_PARSE_FAILURE_CHARS]


_SERVER_LOG_MEMBER = "server.log"
_SERVER_LOG_COPY_BYTES = 64 * 1024
_HTTP_NOT_FOUND = 404
_HTTP_GET = "GET"
_HTTP_ADVISORY_SOURCE = "advisory"
_HTTP_ERROR_STATUS = 400
_GRAPHQL_FAILURE = "GraphQL response reported errors"
_MAX_RECORDED_ERRORS = 100
_MAX_RUN_STATE_BYTES = 20_000_000
_MAX_LOG_LINE_BYTES = 1024 * 1024
_RAISE_SERVER_LOG_TRUNCATED = "Server diagnostic spool was truncated during archival; checkout logs were preserved"
LOG_ARCHIVE_DIRECTORY = "softwareSecurityAuditReports"
_LOG_SUFFIXES = {".log", ".jsonl"}
_RAISE_LOGS_CHANGED_DURING_ARCHIVE = (
    "Run logs changed during archival; checkout copies were preserved"
)
_RAISE_UNSAFE_LOG_ARCHIVE = "The existing log archive is not an ordinary file"
_ARCHIVE_GENERATED_NAMES = {
    "progress.json",
    "no-tests-v1.init.gradle",
}
_REPORTS_DIRECTORY = "reports"
_LOG_STALE_REPORTS_SKIPPED = (
    "Left %s report(s) from an earlier run out of the log archive: %s"
)
_AUDIT_REPORT_DIRECTORY = "software-audit"
_RAISE_UNSAFE_AUDIT_REPORT = "The software audit report is not an ordinary file"
_LOG_STARTING_A_CLEAN_REUSED_BRANCH_AFTER_PRIOR = "Starting a clean reused branch after %s prior log errors; removing only generated untracked artifacts."
_ARCHIVE_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{6}Z$")
_REPARSE_POINT = 0x400

GENERATED_NAMES = {
    "audit.jsonl",
    "http-timings.jsonl",
    "run-state.json",
    "lint-issues.json",
    "lint-rules.json",
}
RUNTIME_ERROR = re.compile(
    r"^\s*(?:\d{4}-\d{2}-\d{2}[T ][\d:.,+Z-]+\s+)?"
    r"(?:Traceback \(most recent call last\):|Exception in thread\b|"
    r"Unhandled exception\b|(?:uncaught|unhandled)\s+(?:\w+\s+)?(?:exception|error)\b|"
    r"(?:\[\s*ERROR\s*\]|ERROR\b|FATAL\b)|"
    r"(?:\w+\.)*(?:TypeError|ReferenceError|SyntaxError|RuntimeError|OSError|"
    r"PermissionError|FileNotFoundError|ValueError|AssertionError):|"
    r"(?:[\w.$]+\.)*\w+Exception:|fail:|"
    r"Error:\s+\S|Caused by:\s+\S|npm ERR!|ERR_PNPM_|"
    r"error (?:TS|CS)\d+:|Build FAILED|Timed out after \d+)",
    re.IGNORECASE,
)


def _snapshot(root: Path) -> dict[Path, tuple[int, int, int]]:
    """List metadata files without following symlinks or Windows reparse points."""
    try:
        root.lstat()
    except FileNotFoundError:
        return {}
    found = {}
    paths = [root]
    while paths:
        path = paths.pop()
        info = path.lstat()
        if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(
                _RAISE_SECURITY_ARTIFACTS_CONTAIN_A_LINK_REPARSE_POINT.format(path.name)
            )
        if path.is_dir():
            paths.extend(path.iterdir())
        elif path.is_file():
            if path == root:
                raise ValueError(_RAISE_THE_SECURITY_ARTIFACT_ROOT_IS_NOT_A_DIRECTORY)
            found[path] = (info.st_size, info.st_mtime_ns, info.st_ino)
        else:
            raise ValueError(
                _RAISE_UNSUPPORTED_SECURITY_ARTIFACT_TYPE.format(path.name)
            )
    return found


def _record_failure(record: dict) -> str | None:
    """Recognize execution failures, not advisory absence or assessment prose."""
    for key in ("exit_code", "returncode"):
        if isinstance(record.get(key), int) and record[key] != 0:
            return f"Command exited with code {record[key]}"
    status = record.get("status_code")
    advisory_miss = (
        record.get("source") == _HTTP_ADVISORY_SOURCE
        and record.get("method", _HTTP_GET) == _HTTP_GET
        and status == _HTTP_NOT_FOUND
    )
    if record.get("error"):
        return "Recorded execution/HTTP error"
    if record.get("graphql_errors"):
        return _GRAPHQL_FAILURE
    if not advisory_miss and isinstance(status, int) and status >= _HTTP_ERROR_STATUS:
        return f"HTTP request failed with status {status}"
    if str(record.get("level", "")).upper() in {"ERROR", "FATAL", "CRITICAL"}:
        return "Error-level log entry"
    if isinstance(record.get("status"), str) and record["status"] in {
        "ERROR",
        "FAILED",
        "TIMED_OUT",
    }:
        return "Recorded failed operation"
    return None


def _generated(relative: str) -> bool:
    """Own only documented outputs, leaving policies/configuration and unknown files."""
    path = Path(relative)
    if len(path.parts) == 1:
        return path.name in GENERATED_NAMES
    if len(path.parts) == 2 and path.parts[0] == "command-logs":
        return path.name.endswith((".stdout.log", ".stderr.log"))
    return (
        len(path.parts) == 2
        and path.parts[0] == _REPORTS_DIRECTORY
        and REMEDIATION_REPORT_STEM in path.name
        and path.suffix in {".json", ".md"}
    )


def review_security_artifacts(
    repo_root: Path, tracked: set[str] | None = None, *, fresh_start: bool = False
) -> dict:
    """Scan every log; only a stable, error-free snapshot may be cleaned.

    With no tracked-file inventory, this performs an inspection only. Cleanup
    deletes individual owned files and empty directories, never recursively.
    A fresh start may discard prior execution errors, but not unsafe filesystem state.
    Keep logs until final archival: startup commands already appended to those files.
    """
    root = repo_root / ".security-mcp"
    errors = []
    deleted = []
    logs_scanned = 0
    error_count = 0
    prior_errors = []
    prior_error_count = 0
    deleted_directories = []
    filesystem_safe = False

    def record(path: Path, line: int, reason: str) -> None:
        """Bound returned diagnostics without stopping the complete log scan."""
        nonlocal error_count
        error_count += 1
        if len(errors) < _MAX_RECORDED_ERRORS:
            errors.append(
                {
                    "file": str(path.relative_to(repo_root)),
                    "line": line,
                    "reason": reason,
                }
            )

    try:
        snapshot = _snapshot(root)
        for path in sorted(snapshot):
            if path == root / "run-state.json":
                if snapshot[path][0] > _MAX_RUN_STATE_BYTES:
                    record(path, 0, "Prior run state is too large to verify safely")
                    continue
                try:
                    state = json.loads(path.read_text(encoding="utf-8"))
                    if not isinstance(state, dict):
                        raise ValueError(_RAISE_RUN_STATE_IS_NOT_AN_OBJECT)
                    if any(
                        isinstance(state.get(key), str)
                        and state[key].endswith(("_FAILED", "_INCOMPLETE"))
                        for key in ("status", "validation_status")
                    ) or state.get("manual_cleanup_required"):
                        record(
                            path,
                            0,
                            "Prior run records a failure or incomplete recovery",
                        )
                    dismissals = state.get("gitlab_dismissals", [])
                    if not isinstance(dismissals, list) or not all(
                        isinstance(item, dict) for item in dismissals
                    ):
                        raise ValueError(_RAISE_DISMISSAL_RECORDS_ARE_MALFORMED)
                    if any(item.get("status") != "DISMISSED" for item in dismissals):
                        record(
                            path,
                            0,
                            "Prior run has an unsuccessful or uncertain GitLab dismissal",
                        )
                except (UnicodeError, ValueError, TypeError) as exc:
                    record(path, 0, _MALFORMED_RUN_STATE.format(_parse_failure(exc)))
                    log_unexpected(exc, _OPERATION_PRIOR_RUN_STATE.format(path.name))
                continue
            if path.suffix.lower() not in {".log", ".jsonl"}:
                continue
            logs_scanned += 1
            logged_entry = False
            with path.open("rb") as stream:
                number = 0
                while raw := stream.readline(_MAX_LOG_LINE_BYTES + 1):
                    number += 1
                    if len(raw) > _MAX_LOG_LINE_BYTES:
                        record(path, number, "Log entry is too large to verify safely")
                        break
                    try:
                        text = raw.decode("utf-8")
                        if path.suffix.lower() == ".jsonl" and text.strip():
                            entry = json.loads(text)
                            if not isinstance(entry, dict):
                                raise ValueError(_RAISE_JSON_LOG_ENTRY_IS_NOT_AN_OBJECT)
                            failure = _record_failure(entry)
                        else:
                            failure = (
                                "Runtime error/exception in command output"
                                if RUNTIME_ERROR.search(text)
                                else None
                            )
                        if failure:
                            record(path, number, failure)
                    except (UnicodeError, ValueError) as exc:
                        record(
                            path,
                            number,
                            _MALFORMED_LOG_ENTRY.format(_parse_failure(exc)),
                        )
                        if not logged_entry:
                            log_unexpected(
                                exc,
                                _OPERATION_SECURITY_LOG_ENTRY.format(path.name, number),
                            )
                            logged_entry = True
        if _snapshot(root) != snapshot:
            raise ValueError(
                _RAISE_SECURITY_ARTIFACTS_CHANGED_DURING_LOG_REVIEW_RETRY_WHEN
            )
        filesystem_safe = True
        if fresh_start and tracked is not None and error_count:
            prior_errors, prior_error_count = errors, error_count
            errors, error_count = [], 0
            logger.warning(
                _LOG_STARTING_A_CLEAN_REUSED_BRANCH_AFTER_PRIOR,
                prior_error_count,
            )
        if not error_count and tracked is not None:
            candidates = [
                path
                for path in sorted(snapshot)
                if _generated(str(path.relative_to(root)))
                and path.relative_to(repo_root).as_posix() not in tracked
                and (not fresh_start or path.suffix.lower() not in _LOG_SUFFIXES)
            ]
            for path in candidates:
                info = path.lstat()
                if (
                    path.is_symlink()
                    or getattr(info, "st_file_attributes", 0) & 0x400
                    or (info.st_size, info.st_mtime_ns, info.st_ino) != snapshot[path]
                ):
                    raise ValueError(
                        _RAISE_A_SECURITY_ARTIFACT_CHANGED_BEFORE_CLEANUP_NO_FURTHER
                    )
                path.unlink()
                deleted.append(str(path.relative_to(repo_root)))
            directories = {root, root / "command-logs", root / _REPORTS_DIRECTORY}
            for path in snapshot:
                directories.update(
                    parent for parent in path.parents if parent.is_relative_to(root)
                )
            for directory in sorted(
                directories, key=lambda path: len(path.parts), reverse=True
            ):
                if not directory.exists():
                    continue
                info = directory.lstat()
                if (
                    directory.is_symlink()
                    or getattr(info, "st_file_attributes", 0) & 0x400
                    or not directory.resolve().is_relative_to(root)
                ):
                    raise ValueError(
                        _RAISE_SECURITY_ARTIFACT_DIRECTORIES_CHANGED_BEFORE_CLEANUP
                    )
                if not any(directory.iterdir()):
                    directory.rmdir()
                    deleted_directories.append(str(directory.relative_to(repo_root)))
    except (OSError, ValueError) as exc:
        logger.warning(_LOG_ARTIFACT_CLEANUP, exc, exc_info=True)
        filesystem_safe = False
        record(root, 0, f"Security log review/cleanup could not complete: {exc}")
    return {
        "status": "ERROR" if error_count else "OK",
        "filesystem_safe": filesystem_safe,
        "logs_scanned": logs_scanned,
        "error_count": error_count,
        "errors": errors,
        "deleted_files": deleted,
        "deleted_directories": deleted_directories,
        "previous_run_error_count": prior_error_count,
        "previous_run_errors": prior_errors,
        "cleanup_performed": tracked is not None and not error_count,
    }


def _ordinary_file(path: Path) -> bool:
    """Return whether a path is a regular file, not a link or reparse point."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        log_unexpected(exc, _OPERATION_ORDINARY_FILE.format(path))
        return False
    return (
        path.is_file()
        and not path.is_symlink()
        and not (getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)
    )


def _run_log_snapshot(repo_root: Path) -> dict[Path, tuple[int, int, int]]:
    """Capture stable log identities without following artifact-directory links."""
    root = repo_root / ".security-mcp"
    return {
        path: info
        for path, info in sorted(_snapshot(root).items())
        if path.suffix.lower() in _LOG_SUFFIXES
    }


def run_log_files(repo_root: Path) -> list[Path]:
    """Return every log beneath the artifact root without following links."""
    return list(_run_log_snapshot(repo_root))


def _is_unresolved_report(relative: Path) -> bool:
    """Match the final report with or without its GitLab project-name prefix."""
    return (
        len(relative.parts) == 2
        and relative.parts[0] == _REPORTS_DIRECTORY
        and relative.name.endswith(UNRESOLVED_REPORT_NAME)
    )


def _archive_snapshot(
    repo_root: Path, reports: set[str] | None = None, *, log_stale: bool = False
) -> dict[Path, tuple[int, int, int]]:
    """Include generated evidence and all logs, but not user policies or unknown files.

    With ``reports``, only those report names are archived; a report left by an
    earlier run, branch, or naming scheme stays in the checkout but out of the ZIP.
    """
    root = repo_root / ".security-mcp"
    selected = {}
    stale = []
    for path, info in sorted(_snapshot(root).items()):
        relative = path.relative_to(root)
        if (
            reports is not None
            and len(relative.parts) == 2
            and relative.parts[0] == _REPORTS_DIRECTORY
            and relative.name not in reports
        ):
            stale.append(relative.name)
            continue
        if (
            _generated(relative.as_posix())
            or path.suffix.lower() in _LOG_SUFFIXES
            or _is_unresolved_report(relative)
            or relative.as_posix() in _ARCHIVE_GENERATED_NAMES
        ):
            selected[path] = info
    if stale and log_stale:
        logger.info(_LOG_STALE_REPORTS_SKIPPED, len(stale), ", ".join(stale))
    return selected


def _logs_only(
    snapshot: dict[Path, tuple[int, int, int]],
) -> dict[Path, tuple[int, int, int]]:
    """Keep the logs that archival removes; kept files are point-in-time copies.

    progress.json and run-state.json are atomically replaced while other
    background work finishes. They stay in the checkout, so a newer version
    does not lose evidence, and only removed logs must be unchanged.
    """
    return {
        path: info
        for path, info in snapshot.items()
        if path.suffix.lower() in _LOG_SUFFIXES
    }


def archive_run_logs(
    repo_root: Path,
    project_name: str,
    when: datetime,
    *,
    audit_report: Path | None = None,
    reports: set[str] | None = None,
) -> dict:
    """Zip generated evidence and server diagnostics, then remove checkout logs only.

    Reports, run state, progress, the no-tests helper, and lint evidence are
    archived and stay in the checkout. ``reports`` names this run's report
    files; other files in the reports folder are earlier runs' and are skipped.
    User policies are not generated evidence. The
    server log is the redacted stderr text this process wrote since the
    checkout's run claimed its owner lock, so another checkout's earlier run
    served by the same process is not copied in. The archive name
    uses an ISO 8601 basic timestamp because a colon is not a legal Windows
    file name. A checkout token keeps another repository with the same project
    name from replacing this archive. Retry with the same timestamp to merge
    late logs into the same ZIP without losing already archived members.
    """
    root = repo_root / ".security-mcp"
    # A coalesced progress write landing mid-archive would change a hashed file.
    flush_pending(repo_root)
    snapshot = _archive_snapshot(repo_root, reports, log_stale=True)
    audit_info = None
    if audit_report is not None:
        if not _ordinary_file(audit_report):
            raise ValueError(_RAISE_UNSAFE_AUDIT_REPORT)
        info = audit_report.stat()
        audit_info = (info.st_size, info.st_mtime_ns, info.st_ino)
    server_log = server_log_snapshot()
    server_log_from = 0
    if server_log is not None:
        server_log_from = server_log_start(repo_root)
        if server_log_from > server_log[1]:
            server_log_from = 0
    has_server_log = server_log is not None and server_log[1] > server_log_from
    if not snapshot and not has_server_log and audit_report is None:
        return {"status": "NO_LOGS", "path": None, "removed": []}
    destination = Path.home() / LOG_ARCHIVE_DIRECTORY
    destination.mkdir(parents=True, exist_ok=True)
    stamp = when.astimezone(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    if _ARCHIVE_STAMP.fullmatch(stamp) is None:
        raise ValueError(_RAISE_ARCHIVE_TIMESTAMP_IS_NOT_ISO_8601.format(stamp))
    identity = checkout_file_id(repo_root)
    target = destination / f"{project_name}_{stamp}_{identity}.zip"
    if target.exists() and not _ordinary_file(target):
        raise ValueError(_RAISE_UNSAFE_LOG_ARCHIVE)
    descriptor, temporary = tempfile.mkstemp(dir=destination, suffix=".zip.tmp")
    os.close(descriptor)
    published = False
    try:
        with zipfile.ZipFile(
            temporary, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            replaced = {path.relative_to(root).as_posix() for path in snapshot}
            audit_member = (
                f"{_AUDIT_REPORT_DIRECTORY}/{audit_report.name}"
                if audit_report is not None
                else None
            )
            if audit_member is not None:
                replaced.add(audit_member)
            if has_server_log:
                replaced.add(_SERVER_LOG_MEMBER)
            if target.exists():
                with zipfile.ZipFile(target) as previous:
                    for member in previous.infolist():
                        if member.filename not in replaced:
                            with (
                                previous.open(member) as source,
                                archive.open(member, "w") as output,
                            ):
                                shutil.copyfileobj(source, output)
            for path in snapshot:
                archive.write(
                    path,
                    arcname=path.relative_to(root).as_posix(),
                )
            if server_log is not None and has_server_log:
                path, end = server_log
                remaining = end - server_log_from
                with (
                    path.open("rb") as source,
                    archive.open(_SERVER_LOG_MEMBER, "w", force_zip64=True) as output,
                ):
                    source.seek(server_log_from)
                    while remaining:
                        chunk = source.read(min(remaining, _SERVER_LOG_COPY_BYTES))
                        if not chunk:
                            raise OSError(_RAISE_SERVER_LOG_TRUNCATED)
                        output.write(chunk)
                        remaining -= len(chunk)
            if audit_report is not None:
                archive.write(audit_report, arcname=audit_member)
        if _logs_only(_archive_snapshot(repo_root, reports)) != _logs_only(snapshot):
            raise ValueError(_RAISE_LOGS_CHANGED_DURING_ARCHIVE)
        if audit_report is not None:
            info = audit_report.lstat()
            if (
                not _ordinary_file(audit_report)
                or (info.st_size, info.st_mtime_ns, info.st_ino) != audit_info
            ):
                raise ValueError(_RAISE_LOGS_CHANGED_DURING_ARCHIVE)
        os.replace(temporary, target)
        published = True
    finally:
        if not published:
            Path(temporary).unlink(missing_ok=True)
    removed = []
    for path, info in snapshot.items():
        if path.suffix.lower() not in _LOG_SUFFIXES:
            continue
        current = path.lstat()
        if (
            not _ordinary_file(path)
            or (current.st_size, current.st_mtime_ns, current.st_ino) != info
        ):
            raise ValueError(_RAISE_LOGS_CHANGED_DURING_ARCHIVE)
        path.unlink()
        removed.append(path.relative_to(repo_root).as_posix())
    directories = {
        parent
        for path in snapshot
        for parent in path.parents
        if parent != root and parent.is_relative_to(root)
    }
    for directory in sorted(
        directories, key=lambda path: len(path.parts), reverse=True
    ):
        if not any(directory.iterdir()):
            directory.rmdir()
    return {"status": "ARCHIVED", "path": str(target), "removed": removed}
