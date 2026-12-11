"""Validate metadata, redact secrets, bound paths, and publish local text."""

from __future__ import annotations

import atexit
import errno
import gc
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from subprocess import SubprocessError
from time import perf_counter, process_time, sleep, thread_time
from urllib.parse import quote

import httpx

_RAISE_EXPECTED_A_JSON_OBJECT = "Expected a JSON object"
_RAISE_XML_ENTITY_DECLARATIONS_ARE_NOT_ALLOWED = (
    "XML entity declarations are not allowed"
)
_RAISE_EXTERNAL_XML_ENTITIES_ARE_NOT_ALLOWED = "External XML entities are not allowed"
_RAISE_MISSING = "Missing {}"
_RAISE_UNSAFE = "Unsafe {}"

_HTTP_LOG_LOCK = threading.Lock()
_LOG_PROCESS_MEMORY_UNAVAILABLE = "Could not read process memory: %s"
_LOG_HTTP_TIMING_WRITE = "Could not write HTTP timing log %s: %s"
_RESOURCE_SCOPE = "process"
_MIN_CPU_SAMPLE_SECONDS = 0.1
_CPU_PERCENT_SCALE = 100
_CPU_PERCENT_DECIMAL_PLACES = 2
_CPU_SAMPLE_TOO_SHORT = "Interval is too short for a reliable process CPU percentage"
_CHILD_RESOURCES_UNMEASURED = "not_measured"
_LOG_CONVERTED_FAILURE = (
    "Converted %s into a failed result during %s: %s; cause: %s; traceback follows"
)
_LOG_DIAGNOSTICS = "diagnostics {}"
_LOG_DIAGNOSTICS_UNAVAILABLE = "Could not collect exception diagnostics: %s"
_NO_CAUSE = "-"
_MAX_EXCEPTION_MESSAGE_CHARS = 500
_MAX_CAUSE_DEPTH = 8
_MAX_STACK_FRAMES = 20
_MAX_GRAPHQL_ERRORS = 5
_MAX_GRAPHQL_ERROR_CHARS = 300
_GRAPHQL_ERRORS_MALFORMED = "malformed GraphQL error"
_GRAPHQL_ERROR_UNKNOWN = "unknown GraphQL error"
_MIN_LOGGED_LOCK_WAIT_SECONDS = 0.001
_EMAIL_MARKER = "@"
_MEMORY_KIND = "working_set" if os.name == "nt" else "peak_rss"
_URL_WITH_USERINFO = re.compile(r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@")
_URL_QUERY_OR_FRAGMENT = re.compile(r"(?i)(https?://[^\s?#]+)[?#][^\s]*")
_SAML_SSO_URL_QUERY = re.compile(
    r"""(?i)(https?://[^\s?#"'<>]+/-/saml/sso)[?#][^\s"'<>]*"""
)
_KEEP_URL_PATH = r"\1"
_REDACTED_EMAIL = "[redacted-email]"
_REDACTED_PHONE = "[redacted-phone]"
_REDACTED_SSN = "[redacted-ssn]"
_REDACTED_IDENTIFIER = "[redacted-identifier]"
_REDACTED_HOME = "~"
_MIN_HOME_PREFIX_LENGTH = 4
_EMAIL_ADDRESS = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])(?!git@)"
    r"[A-Za-z0-9._%+-]+@[A-Za-z][A-Za-z0-9.-]*\.[A-Za-z]{2,}"
)
_PHONE_NUMBER = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
)
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_LABELED_IDENTIFIER = re.compile(
    r"(?i)\b(patient[ _-]?id|mrn|ssn|npi|date[ _-]?of[ _-]?birth|dob|"
    r"member[ _-]?id|subscriber[ _-]?id)\b(\s*[:=]\s*)[\"']?[^\s,\"']+"
)
_LOG_RESOLVE_INSIDE = "Could not resolve %s inside %s: %s"
_SERVER_LOG_DIRECTORY = "gitlab-security-mcp"
_ATOMIC_REPLACE_ATTEMPTS = 10
_ATOMIC_WRITE_PREFIX = ".mcp-"
_ATOMIC_WRITE_SUFFIX = ".tmp"
_MAX_SAFE_TOKEN_LENGTH = 300
_ATOMIC_REPLACE_RETRY_SECONDS = 0.02
_ATOMIC_REPLACE_MAX_RETRY_SECONDS = 0.25
_WINDOWS_TRANSIENT_FILE_ERRORS = {5, 32, 33}
_LOG_ATOMIC_REPLACE_RETRY = (
    "Retrying atomic replacement of %s after a Windows file lock: %s"
)
_server_log_handler: logging.Handler | None = None
# One process can serve several checkouts; each archive copies only its run's lines.
_server_log_starts: dict[Path, tuple[int, datetime]] = {}
_server_log_starts_lock = threading.Lock()
_OPERATION_MARK_SERVER_LOG_START = (
    "marking a run's start in the server diagnostic spool"
)
_WINDOWS_MEMORY_QUERY_FAILED = "Windows process memory query failed"
_memory_log_lock = threading.Lock()
_last_http_lock = threading.Lock()
_diagnostic_guard = threading.local()
_memory_unavailable_logged = False
_last_http: dict | None = None
_graphql_error_note: ContextVar[list[str] | None] = ContextVar(
    "gitlab_security_mcp_graphql_errors", default=None
)
logger = logging.getLogger("gitlab_security_mcp")
_LOG_TASK_PERFORMANCE = "Task performance %s"
_LOG_CONCURRENCY = "Concurrency %s"
_LOG_HTTP_TIMING = "HTTP timing %s"
_LOG_COULD_NOT_WRITE_TASK_PERFORMANCE_LOG = "Could not write task performance log: %s"
_LOG_COULD_NOT_WRITE_CONCURRENCY_LOG = "Could not write concurrency log: %s"
_LOG_AI_TOKENS = "AI tokens %s"
_LOG_COULD_NOT_WRITE_AI_TOKEN_LOG = "Could not write AI token log: %s"
_TOOLS_LIST_TASK = "tools/list"
_REASON_CATALOG_REPEAT = (
    "Same catalog as an earlier tools/list in this process; the estimate is "
    "not repeated here. Host prompt inclusion and caching are not known."
)
_catalog_lock = threading.Lock()
_logged_catalogs: set[str] = set()
_CHARS_PER_ESTIMATED_TOKEN = 4
_AI_TOKEN_ESTIMATE = "characters_divided_by_4"
_AI_TOKEN_REASONING_UNREPORTED = (
    "Host model usage has not been reported. billed_tokens and reasoning_tokens "
    "stay null until the editor hook writes input, output, cache, and any "
    "reasoning counts."
)
_AI_TOKEN_REASONING_REPORTED = (
    "The legacy billed_tokens field uses input_tokens plus output_tokens unless "
    "supplied explicitly. It is not a billing receipt. Cache and reasoning "
    "counts are reported separately, or null when absent."
)
_PROGRESS_TEXT_PREFIX = "## Execution Progress"
_REASON_INSTRUCTIONS = (
    "Static instructions sent on MCP initialization. Host prompt inclusion "
    "and caching are not known."
)
_REASON_CATALOG = (
    "Advertised tool names, descriptions, and schemas, logged once per distinct "
    "catalog. Host prompt inclusion and caching are not known."
)
_REASON_PROGRESS = (
    "Progress transcript prepended to the tool result. It repeats lines the "
    "host may already have as progress notifications."
)
_REASON_PROSE = "Host-facing prose that is not a structured tool result."
_REASON_REMAINDER = (
    "Remaining structured fields for this task. A large remainder is the next "
    "place to stop repeating unchanged evidence."
)
_REASON_ARGUMENTS = (
    "Arguments the host sent with this tool call. They are already in the "
    "host transcript, so a large value was paid for twice."
)
_AI_TOKEN_AREA_REASONS = {
    "audit_prompt": (
        "Software-audit review prompt. Send it once, then point later "
        "handoffs at the copy already in context."
    ),
    "fix_rules": (
        "Audit fix rules. Send them once with the first selected-item response."
    ),
    "next_sources": (
        "Numbered source for this batch. The host should not read those files again."
    ),
    "next_files": "Paths for the current batch.",
    "cited_source": "Cited source returned so the host does not reopen that file.",
    "candidate_notes": "Candidates collected for the audit report.",
    "rejected_leads": (
        "Rejected leads collected for the audit report. Sent with candidate_notes."
    ),
    "generator_sources": (
        "Numbered generator-configuration text for the preflight. The host should "
        "not open those files again."
    ),
    "report_guide": (
        "Report-writing prompt sections, sent once with candidate_notes so the "
        "host does not recover the whole prompt."
    ),
    "message": "Instruction telling the host what to do next.",
    "progress_output": (
        "Progress lines copied into the structured result as well as the transcript."
    ),
    "final_summary_markdown": "Final remediation report markdown.",
    "human_report": "Human-readable report returned to the host.",
    "coverage": "Audit coverage receipts. Routine progress should keep these compact.",
    "package_reviews": (
        "Stored package qualification evidence. Do not send it again on routine status."
    ),
    "ai_source_review": "Cited source-review evidence returned to the host.",
}
_TASK_TOKEN_AREAS = {
    "server_instructions": ("server_instructions", _REASON_INSTRUCTIONS),
    "tools/list": ("tool_catalog", _REASON_CATALOG),
}
GIT_OPERATION_FAILURES = (OSError, RuntimeError, ValueError, SubprocessError)
CONVERTED_DEFECTS = (AttributeError, LookupError, TypeError)
ADVISORY_READ_FAILURES = (
    OSError,
    RuntimeError,
    ValueError,
    json.JSONDecodeError,
    httpx.HTTPError,
    *CONVERTED_DEFECTS,
)
PROGRESS_PUBLISH_FAILURES = (OSError, RuntimeError, ValueError, TypeError)


class _ServerLogHandler(logging.Handler):
    """Append redacted server diagnostics for the end-of-run archive."""

    def __init__(self, path: Path):
        """Open the process spool. It is not a home log file."""
        super().__init__()
        self.path = path
        self._stream = path.open("a", encoding="utf-8", newline="\n")

    def emit(self, record: logging.LogRecord) -> None:
        """Write one formatted line and flush it before the next record."""
        try:
            self._stream.write(self.format(record) + "\n")
            self._stream.flush()
        except OSError:
            self.handleError(record)

    def flush(self) -> None:
        """Push buffered lines to disk so the archive reads a complete log."""
        self.acquire()
        try:
            self._stream.flush()
        except OSError:
            pass
        finally:
            self.release()

    def close(self) -> None:
        """Close the spool. The archive already holds its own copy."""
        self.acquire()
        try:
            self._stream.close()
        except OSError:
            pass
        finally:
            self.release()
            super().close()


def attach_server_log(formatter: logging.Formatter) -> None:
    """Copy server diagnostics into a process spool and keep writing stderr.

    The package logger does not propagate, so the spool has to sit on that
    logger and on the root logger. One handler instance receives each record
    once. The file lives in the temp directory and is removed when the
    process exits.
    """
    global _server_log_handler
    if _server_log_handler is None:
        directory = Path(tempfile.gettempdir()) / _SERVER_LOG_DIRECTORY
        directory.mkdir(parents=True, exist_ok=True)
        handler = _ServerLogHandler(directory / f"{os.getpid()}.log")
        handler.setFormatter(formatter)
        handler.setLevel(logging.INFO)
        _server_log_handler = handler
        atexit.register(_close_server_log)
    handler = _server_log_handler
    for target in (logging.getLogger("gitlab_security_mcp"), logging.getLogger()):
        if handler not in target.handlers:
            target.addHandler(handler)


def server_log_snapshot() -> tuple[Path, int] | None:
    """Capture a flushed byte boundary without loading the process spool into memory."""
    handler = _server_log_handler
    if not isinstance(handler, _ServerLogHandler):
        return None
    handler.acquire()
    try:
        handler._stream.flush()
        return handler.path, handler.path.stat().st_size
    finally:
        handler.release()


def mark_server_log_start(root: Path) -> None:
    """Remember the checkout's run boundary for the spool and host receipts."""
    started = datetime.now(UTC)
    try:
        snapshot = server_log_snapshot()
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MARK_SERVER_LOG_START)
        snapshot = None
    key = root.resolve()
    with _server_log_starts_lock:
        previous = _server_log_starts.get(key)
        offset = snapshot[1] if snapshot is not None else previous[0] if previous else 0
        _server_log_starts[key] = (offset, started)


def server_log_start(root: Path) -> int:
    """Return the spool byte offset where this checkout's latest run began."""
    with _server_log_starts_lock:
        boundary = _server_log_starts.get(root.resolve())
        return boundary[0] if boundary else 0


def run_started_at(root: Path) -> datetime | None:
    """Return when this process most recently claimed a run for the checkout."""
    with _server_log_starts_lock:
        boundary = _server_log_starts.get(root.resolve())
        return boundary[1] if boundary else None


def _close_server_log() -> None:
    """Drop the process spool after the archive has copied what it needs."""
    handler = _server_log_handler
    if not isinstance(handler, _ServerLogHandler):
        return
    path = handler.path
    handler.close()
    path.unlink(missing_ok=True)


_FILE_LOCK_BYTES = 1
_FILE_LOCK_TIMEOUT_SECONDS = 2
_FILE_LOCK_POLL_SECONDS = 0.025
_FILE_LOCK_BUSY_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}
_FILE_LOCK_TIMEOUT_MESSAGE = "Timed out acquiring shared file lock: {}"


@contextmanager
def cross_process_lock(path: Path) -> Generator[None]:
    """Hold an exclusive OS lock on ``path`` shared by every server process.

    Retry contention for a bounded interval on every platform.
    """
    handle = os.open(path, os.O_CREAT | os.O_RDWR)
    try:
        deadline = perf_counter() + _FILE_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                _lock_handle(handle)
                break
            except OSError as exc:
                if exc.errno not in _FILE_LOCK_BUSY_ERRNOS:
                    raise
                remaining = deadline - perf_counter()
                if remaining <= 0:
                    raise TimeoutError(_FILE_LOCK_TIMEOUT_MESSAGE.format(path)) from exc
                sleep(min(_FILE_LOCK_POLL_SECONDS, remaining))
        try:
            yield
        finally:
            _unlock_handle(handle)
    finally:
        os.close(handle)


def _lock_handle(handle: int) -> None:
    """Attempt the OS lock once without a platform-specific wait."""
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle, msvcrt.LK_NBLCK, _FILE_LOCK_BYTES)
        return
    import fcntl

    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_handle(handle: int) -> None:
    """Release a lock this process acquired."""
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle, msvcrt.LK_UNLCK, _FILE_LOCK_BYTES)
        return
    import fcntl

    fcntl.flock(handle, fcntl.LOCK_UN)


CHECKOUT_FILE_ID_LENGTH = 12


def checkout_file_id(root: Path) -> str:
    """Return a stable file-name token for one checkout, not its folder name.

    Two repositories can share a folder name. Home reports and log archives
    include this token so those checkouts do not write the same file.
    """
    text = os.path.normcase(str(root.resolve()))
    return hashlib.sha256(text.encode()).hexdigest()[:CHECKOUT_FILE_ID_LENGTH]


def utc_now_iso() -> str:
    """Return the current UTC time as one ISO 8601 string."""
    return datetime.now(UTC).isoformat()


def _log_memory_unavailable(exc: BaseException) -> None:
    """Record the first memory-probe failure without repeating it on every task."""
    global _memory_unavailable_logged
    with _memory_log_lock:
        if _memory_unavailable_logged:
            return
        _memory_unavailable_logged = True
    logger.warning(_LOG_PROCESS_MEMORY_UNAVAILABLE, exc, exc_info=exc)


def _memory_bytes() -> int | None:
    """Return the Windows working set or Unix peak RSS, if available."""
    try:
        if os.name == "nt":
            return _windows_working_set()
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(rss) if sys.platform == "darwin" else int(rss) * 1024
    except (OSError, AttributeError, ValueError, OverflowError) as exc:
        _log_memory_unavailable(exc)
        return None


def _windows_working_set() -> int | None:
    """Read the Windows working set without failing the task when the API is absent."""
    import ctypes
    from ctypes import wintypes

    class _Counters(ctypes.Structure):
        """Windows process-memory counters used only for the working-set field."""

        _fields_ = (
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        )

    counters = _Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    query = getattr(kernel, "K32GetProcessMemoryInfo", None)
    if query is None:
        query = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    query.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD]
    query.restype = wintypes.BOOL
    if not query(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise OSError(_WINDOWS_MEMORY_QUERY_FAILED)
    return int(counters.WorkingSetSize)


def _resource_counters() -> dict:
    """Capture process CPU, memory and per-generation collection counts."""
    stats = gc.get_stats()
    return {
        "cpu": process_time(),
        "thread_cpu": thread_time(),
        "memory_bytes": _memory_bytes(),
        "gc_collections": [int(item["collections"]) for item in stats],
        "gc_collected": [int(item["collected"]) for item in stats],
        "gc_uncollectable": [int(item["uncollectable"]) for item in stats],
    }


def _performance_sample() -> dict:
    """Capture wall time together with the process resource counters."""
    return {"wall": perf_counter(), **_resource_counters()}


def _counter_delta(before: dict, after: dict, key: str) -> list[int]:
    """Return one generation series as an interval, not a process lifetime total."""
    return [end - start for start, end in zip(before[key], after[key], strict=False)]


def _resource_interval(before: dict, after: dict, wall_seconds: float) -> dict:
    """Describe CPU, memory, GC and the thread that recorded the interval.

    Process CPU can exceed one core when several threads run. Overlapping
    intervals share that process total, so their deltas must not be added.
    Short intervals cannot resolve Windows' coarse process CPU clock reliably.
    """
    cpu = after["cpu"] - before["cpu"]
    memory = after["memory_bytes"]
    previous = before["memory_bytes"]
    return {
        "resource_scope": _RESOURCE_SCOPE,
        "child_resource_scope": _CHILD_RESOURCES_UNMEASURED,
        "cpu_seconds": round(cpu, 6),
        "thread_cpu_seconds": round(after["thread_cpu"] - before["thread_cpu"], 6),
        "cpu_percent": (
            round(
                (cpu / wall_seconds) * _CPU_PERCENT_SCALE, _CPU_PERCENT_DECIMAL_PLACES
            )
            if wall_seconds >= _MIN_CPU_SAMPLE_SECONDS
            else None
        ),
        "cpu_percent_unavailable_reason": (
            _CPU_SAMPLE_TOO_SHORT if wall_seconds < _MIN_CPU_SAMPLE_SECONDS else None
        ),
        "memory_kind": _MEMORY_KIND,
        "memory_bytes": memory,
        "memory_delta_bytes": (
            None if memory is None or previous is None else memory - previous
        ),
        "gc_collections": _counter_delta(before, after, "gc_collections"),
        "gc_collected": _counter_delta(before, after, "gc_collected"),
        "gc_uncollectable": _counter_delta(before, after, "gc_uncollectable"),
        "thread": threading.current_thread().name,
    }


def _safe_log_text(text: str) -> str:
    """Redact credentials, personal identifiers, and URL userinfo, queries, and fragments."""
    cleaned = _URL_QUERY_OR_FRAGMENT.sub(r"\1", text)
    cleaned = _URL_WITH_USERINFO.sub(r"\1", cleaned)
    return redact_log_text(cleaned)


def _exception_message(exc: BaseException) -> str:
    """Return one redacted exception message, capped for a log record."""
    return _safe_log_text(str(exc))[:_MAX_EXCEPTION_MESSAGE_CHARS]


def _cause_chain(exc: BaseException) -> list[dict[str, str]] | None:
    """Walk __cause__, then an unsuppressed context, without repeating an exception."""
    current = exc.__cause__
    if current is None and not exc.__suppress_context__:
        current = exc.__context__
    causes = []
    seen = {id(exc)}
    while (
        current is not None
        and id(current) not in seen
        and len(causes) < _MAX_CAUSE_DEPTH
    ):
        seen.add(id(current))
        causes.append(
            {"type": type(current).__name__, "message": _exception_message(current)}
        )
        nxt = current.__cause__
        if nxt is None and not current.__suppress_context__:
            nxt = current.__context__
        current = nxt
    return causes or None


def _cause_summary(exc: BaseException) -> str:
    """Return the cause chain as one log clause, or a dash when there is none."""
    causes = _cause_chain(exc)
    if not causes:
        return _NO_CAUSE
    return "; ".join(f"{item['type']}: {item['message']}" for item in causes)


def _stack_frames(exc: BaseException) -> list[str] | None:
    """Return file, line, and function frames without copying source lines."""
    frames = traceback.extract_tb(exc.__traceback__)[-_MAX_STACK_FRAMES:]
    rendered = [f"{frame.filename}:{frame.lineno} in {frame.name}" for frame in frames]
    return rendered or None


def exception_record(exc: BaseException | None) -> dict:
    """Describe an exception with its message, cause chain, and stack frames.

    A missing exception is recorded as nulls so a successful span stays explicit.
    Source lines are omitted because a call site can contain a credential.
    """
    if exc is None:
        return {
            "error": None,
            "error_message": None,
            "error_cause": None,
            "error_stack": None,
        }
    return {
        "error": type(exc).__name__,
        "error_message": _exception_message(exc),
        "error_cause": _cause_chain(exc),
        "error_stack": _stack_frames(exc),
    }


def note_graphql_errors(errors: object) -> None:
    """Remember this request's GraphQL errors until its HTTP timing record is written."""
    if errors is None:
        return
    if not isinstance(errors, list):
        _graphql_error_note.set([_GRAPHQL_ERRORS_MALFORMED])
        return
    messages = []
    for error in errors[:_MAX_GRAPHQL_ERRORS]:
        if not isinstance(error, dict):
            messages.append(_GRAPHQL_ERRORS_MALFORMED)
            continue
        message = error.get("message")
        text = (
            _GRAPHQL_ERROR_UNKNOWN
            if not isinstance(message, str) or not message
            else message
        )
        messages.append(_safe_log_text(text)[:_MAX_GRAPHQL_ERROR_CHARS])
    if messages:
        _graphql_error_note.set(messages)


def _remember_http(record: dict) -> None:
    """Keep the latest HTTP call so a later exception log can name it."""
    global _last_http
    summary = {
        "source": record.get("source"),
        "method": record.get("method"),
        "url": record.get("url"),
        "status_code": record.get("status_code"),
        "duration_ms": record.get("duration_ms"),
        "operation": record.get("operation"),
        "error": record.get("error"),
        "error_message": record.get("error_message"),
    }
    errors = record.get("graphql_errors")
    if errors:
        summary["graphql_errors"] = errors
    with _last_http_lock:
        _last_http = summary


def _last_http_summary() -> dict | None:
    """Return a copy of the latest HTTP call, if this process has made one."""
    with _last_http_lock:
        return None if _last_http is None else dict(_last_http)


def diagnostic_line() -> str:
    """Return CPU, memory, GC, and the latest HTTP or GraphQL call.

    The line is empty when diagnostics themselves fail. The guard stops that
    failure from collecting diagnostics again while its own warning is formatted.
    """
    if getattr(_diagnostic_guard, "active", False):
        return ""
    _diagnostic_guard.active = True
    try:
        counters = _resource_counters()
        payload = {
            "process_cpu_seconds": round(counters["cpu"], 6),
            "memory_kind": _MEMORY_KIND,
            "memory_bytes": counters["memory_bytes"],
            "gc_collections": counters["gc_collections"],
            "gc_collected": counters["gc_collected"],
            "gc_uncollectable": counters["gc_uncollectable"],
        }
        http = _last_http_summary()
        if http is not None:
            payload["http"] = http
        return _LOG_DIAGNOSTICS.format(json.dumps(payload, ensure_ascii=True))
    except Exception as exc:
        logger.warning(_LOG_DIAGNOSTICS_UNAVAILABLE, exc, exc_info=exc)
        return ""
    finally:
        _diagnostic_guard.active = False


def _log_performance(name: str, before: dict) -> None:
    """Write one performance record. A logging failure must not fail the task."""
    try:
        after = _performance_sample()
        wall = after["wall"] - before["wall"]
        failure = sys.exc_info()[1]
        record = {
            "event": "task_performance",
            "task": name,
            "duration_ms": round(wall * 1000, 3),
            **_resource_interval(before, after, wall),
            **exception_record(failure if isinstance(failure, BaseException) else None),
            "worker": threading.current_thread().name,
        }
        logger.info(_LOG_TASK_PERFORMANCE, json.dumps(record, ensure_ascii=True))
    except Exception as exc:
        logger.warning(_LOG_COULD_NOT_WRITE_TASK_PERFORMANCE_LOG, exc, exc_info=exc)


def log_unexpected(exc: BaseException, context: str) -> None:
    """Record every failure a handler converts into a result, with its stack.

    The returned result keeps the message. The warning adds the operation, the
    exception message, the cause chain, and the traceback. Malformed external
    data can raise the same types as a defect, so the record is a warning
    rather than an error.
    """
    logger.warning(
        _LOG_CONVERTED_FAILURE,
        type(exc).__name__,
        context,
        _exception_message(exc),
        _cause_summary(exc),
        exc_info=exc,
    )


def log_concurrency(kind: str, name: str, **fields: object) -> None:
    """Record one lock, fan-out, or worker event without payloads or secrets."""
    record = {
        "event": "concurrency",
        "kind": kind,
        "name": name,
        "thread": threading.current_thread().name,
    }
    record.update(fields)
    try:
        logger.info(_LOG_CONCURRENCY, json.dumps(record, ensure_ascii=True))
    except Exception as exc:
        logger.warning(_LOG_COULD_NOT_WRITE_CONCURRENCY_LOG, exc, exc_info=exc)


@contextmanager
def logged_lock(lock: threading.Lock | threading.RLock, name: str) -> Generator[None]:
    """Acquire a lock and log only when another thread already held it.

    The wait is measured before the critical section. The record is written
    after release so logging cannot extend the hold.
    """
    before = _resource_counters()
    started = perf_counter()
    interval = None
    try:
        with lock:
            waited = perf_counter() - started
            if waited >= _MIN_LOGGED_LOCK_WAIT_SECONDS:
                interval = _resource_interval(before, _resource_counters(), waited)
            yield
    finally:
        if interval is not None:
            log_concurrency(
                "lock_wait",
                name,
                wait_ms=round(waited * 1000, 3),
                **interval,
            )


def read_bounded_response(response: httpx.Response, limit: int, *, error: str) -> bytes:
    """Read a response body and reject one that exceeds ``limit``."""
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > limit:
            raise ValueError(error)
        chunks.append(chunk)
    return b"".join(chunks)


def share_in_flight(
    condition: threading.Condition,
    pending: set,
    cache: dict,
    key: object,
    fetch: Callable[[], object],
    *,
    max_entries: int,
    reject: Callable[[], None] | None = None,
) -> object:
    """Run one fetch per key and let later callers reuse the stored result.

    ``reject`` runs under the condition after a cache miss and before the key
    is marked in flight. A fetch that raises is not stored. The cache drops
    its oldest entry when it grows past ``max_entries``.
    """
    with condition:
        condition.wait_for(lambda: key not in pending)
        if key in cache:
            return cache[key]
        if reject is not None:
            reject()
        pending.add(key)
    try:
        value = fetch()
        with condition:
            cache[key] = value
            while len(cache) > max_entries:
                cache.pop(next(iter(cache)))
        return value
    finally:
        with condition:
            pending.discard(key)
            condition.notify_all()


@contextmanager
def log_task(name: str) -> Generator[None]:
    """Log how long a task took and the CPU, memory and GC it used.

    The record is one stderr JSON line. It has no arguments, source, or secrets.
    Process CPU can exceed one core when several threads run. Child-process CPU
    is not included; the wall-clock duration still covers a waited-for command.
    """
    before = _performance_sample()
    try:
        yield
    finally:
        _log_performance(name, before)


def estimate_tokens(characters: int) -> int:
    """Estimate host tokens from a character count. This is not a billed count."""
    if characters <= 0:
        return 0
    return (characters + _CHARS_PER_ESTIMATED_TOKEN - 1) // _CHARS_PER_ESTIMATED_TOKEN


def _json_ready(value: object) -> object:
    """Return a JSON-ready copy without stringifying an unknown object."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            return dump(mode="json")
        except TypeError:
            return dump()
    if isinstance(value, list):
        return [_json_ready(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _json_ready(item) for key, item in value.items()}
    return None


def _measure(value: object) -> int:
    """Return the compact JSON size of a host-facing value."""
    ready = _json_ready(value)
    if isinstance(ready, str):
        return len(ready)
    if ready is None:
        return 0
    try:
        return len(json.dumps(ready, ensure_ascii=False, separators=(",", ":")))
    except TypeError, ValueError:
        return 0


def _token_area(name: str, characters: int, reason: str) -> dict:
    """Describe one host-facing area without copying its text."""
    return {
        "area": name,
        "characters": characters,
        "estimated_tokens": estimate_tokens(characters),
        "reason": reason,
    }


def _areas_from_mapping(payload: dict) -> list[dict]:
    """Split a structured result into the areas that dominate host context."""
    areas = []
    remainder = {}
    for key, value in payload.items():
        if key == "software_audit" and isinstance(value, dict):
            areas.extend(_areas_from_mapping(value))
            continue
        reason = _AI_TOKEN_AREA_REASONS.get(str(key))
        if reason is None:
            remainder[key] = value
            continue
        areas.append(_token_area(str(key), _measure(value), reason))
    if remainder:
        areas.append(_token_area("tool_result", _measure(remainder), _REASON_REMAINDER))
    return areas


def _host_texts(payload: object) -> list[str] | None:
    """Return MCP text blocks when the payload carries them."""
    content = getattr(payload, "content", None)
    if not isinstance(content, list):
        return None
    texts = [
        item.text for item in content if isinstance(getattr(item, "text", None), str)
    ]
    return texts or None


def _json_object(text: str) -> dict | None:
    """Parse one compact JSON object, or return None when the text is prose."""
    if not text.lstrip().startswith("{"):
        return None
    try:
        parsed = json.loads(text)
    except ValueError, RecursionError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _token_areas(task: str, payload: object) -> list[dict]:
    """Classify one task's host-facing payload."""
    named = _TASK_TOKEN_AREAS.get(task)
    if named is not None:
        area, reason = named
        return [_token_area(area, _measure(payload), reason)]
    texts = _host_texts(payload)
    if texts is not None:
        areas = []
        for text in texts:
            if text.startswith(_PROGRESS_TEXT_PREFIX):
                areas.append(_token_area("progress", len(text), _REASON_PROGRESS))
                continue
            parsed = _json_object(text)
            if parsed is None:
                areas.append(_token_area("tool_result", len(text), _REASON_PROSE))
            else:
                areas.extend(_areas_from_mapping(parsed))
        return areas
    structured = getattr(payload, "structured_content", None)
    if isinstance(structured, dict):
        return _areas_from_mapping(structured)
    if isinstance(payload, dict):
        return _areas_from_mapping(payload)
    return [_token_area("tool_result", _measure(payload), _REASON_REMAINDER)]


def _merge_token_areas(areas: list[dict]) -> list[dict]:
    """Sum repeated areas so the estimate is rounded once per area."""
    merged: dict[str, dict] = {}
    order: list[str] = []
    for area in areas:
        name = str(area["area"])
        current = merged.get(name)
        if current is None:
            current = {**area, "characters": 0}
            merged[name] = current
            order.append(name)
        current["characters"] = int(current["characters"]) + int(area["characters"])
        current["estimated_tokens"] = estimate_tokens(int(current["characters"]))
    return [merged[name] for name in order]


def log_ai_tokens(
    task: str,
    payload: object,
    *,
    arguments: object = None,
    areas: list[dict] | None = None,
    usage_root: Path | None = None,
) -> None:
    """Log estimated host tokens for one task, plus host-reported usage when present.

    The line has counts and fixed reasons only. It does not copy the payload.
    Billed and reasoning counts stay null until the editor hook reports them.
    A caller that already classified the payload passes ``areas``.
    """
    try:
        if areas is None:
            areas = _merge_token_areas(_token_areas(task, payload))
        if arguments is not None:
            areas = _merge_token_areas(
                [
                    *areas,
                    _token_area(
                        "tool_arguments", _measure(arguments), _REASON_ARGUMENTS
                    ),
                ]
            )
        if not areas:
            areas = [_token_area("tool_result", 0, _REASON_REMAINDER)]
        characters = sum(int(area["characters"]) for area in areas)
        from gitlab_security_mcp.progress.model_usage import (
            host_usage_for_log,
            usage_root_from_arguments,
        )

        usage = host_usage_for_log(usage_root or usage_root_from_arguments(arguments))
        record = {
            "event": "ai_tokens",
            "task": task,
            "estimate": _AI_TOKEN_ESTIMATE,
            **usage,
            "reasoning": (
                _AI_TOKEN_REASONING_REPORTED
                if any(value is not None for value in usage.values())
                else _AI_TOKEN_REASONING_UNREPORTED
            ),
            "areas": areas,
            "characters": characters,
            "estimated_tokens": estimate_tokens(characters),
        }
        logger.info(_LOG_AI_TOKENS, json.dumps(record, ensure_ascii=True))
    except Exception as exc:
        logger.warning(_LOG_COULD_NOT_WRITE_AI_TOKEN_LOG, exc, exc_info=exc)


def log_tool_catalog(payload: object) -> None:
    """Log the tool catalog's size once per distinct catalog in this process.

    An identical listing is counted once for payload accounting. This does not
    measure whether the host resent or cached the catalog in a model request.
    """
    try:
        digest = hashlib.sha256(
            json.dumps(
                _json_ready(payload), sort_keys=True, ensure_ascii=False, default=str
            ).encode("utf-8")
        ).hexdigest()
    except (TypeError, ValueError) as exc:
        logger.warning(_LOG_COULD_NOT_WRITE_AI_TOKEN_LOG, exc, exc_info=exc)
        log_ai_tokens(_TOOLS_LIST_TASK, payload)
        return
    with _catalog_lock:
        repeat = digest in _logged_catalogs
        _logged_catalogs.add(digest)
    if repeat:
        log_ai_tokens(
            _TOOLS_LIST_TASK,
            None,
            areas=[_token_area("tool_catalog_repeat", 0, _REASON_CATALOG_REPEAT)],
        )
    else:
        log_ai_tokens(_TOOLS_LIST_TASK, payload)


def _request_bytes(response: httpx.Response | None) -> int | None:
    """Return the request body size. The body itself is not logged.

    A followed redirect re-sends the original stream, so that request has no
    read content; its first request in the history does.
    """
    if response is None:
        return None
    for request in (
        response.request,
        *(item.request for item in response.history),
    ):
        try:
            return len(request.content)
        except httpx.RequestNotRead, httpx.StreamConsumed, httpx.HTTPError:
            continue
    return None


def _response_bytes(response: httpx.Response | None) -> int | None:
    """Return the response body size. The body itself is not logged.

    A streaming read records the downloaded count. A body that was already
    loaded, then had that count cleared, uses the loaded content length.
    """
    if response is None:
        return None
    downloaded = response.num_bytes_downloaded
    if downloaded:
        return downloaded
    try:
        return len(response.content)
    except httpx.ResponseNotRead, httpx.StreamConsumed, httpx.HTTPError:
        return None


def _http_log_url(url: str | httpx.URL) -> str:
    """Keep the endpoint without user credentials, query values or fragments."""
    try:
        return str(
            httpx.URL(url).copy_with(
                username="", password="", query=None, fragment=None
            )
        )
    except httpx.InvalidURL, ValueError:
        return "[invalid URL]"


@contextmanager
def timed_http_stream(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    source: str,
    log_path: Path | None = None,
    operation: str | None = None,
    **kwargs,
) -> Generator[httpx.Response]:
    """Time a request through body consumption and log safe concurrent spans.

    Only the final append is serialized. Network and body work stay concurrent.
    A failure keeps its message, cause, and stack frames. URL userinfo, query
    strings, fragments, request headers, payloads, and response bodies are not
    copied into the record.
    """
    before = _resource_counters()
    started_at = utc_now_iso()
    started = perf_counter()
    response = None
    failure = None
    graphql_scope = _graphql_error_note.set(None)
    try:
        with client.stream(method, url, **kwargs) as response:
            yield response
    except BaseException as exc:
        failure = exc
        raise
    finally:
        graphql_errors = _graphql_error_note.get()
        _graphql_error_note.reset(graphql_scope)
        duration_ms = round((perf_counter() - started) * 1000, 3)
        record = {
            "event": "http_request",
            "source": source,
            "method": method.upper(),
            "url": _http_log_url(url),
            "final_url": _http_log_url(response.url) if response is not None else None,
            "started_at": started_at,
            "finished_at": utc_now_iso(),
            "duration_ms": duration_ms,
            "status_code": response.status_code if response is not None else None,
            "request_bytes": _request_bytes(response),
            "response_bytes": _response_bytes(response),
            **exception_record(failure),
            **_resource_interval(before, _resource_counters(), duration_ms / 1000),
        }
        if graphql_errors:
            record["graphql_errors"] = graphql_errors
        record["worker"] = record["thread"]
        if operation is not None:
            record["operation"] = operation
        text = redact_log_text(json.dumps(record, ensure_ascii=True))
        _remember_http(record)
        logger.info(_LOG_HTTP_TIMING, text)
        if log_path is not None:
            try:
                with _HTTP_LOG_LOCK:
                    log_path.parent.mkdir(parents=True, exist_ok=True)
                    with log_path.open("a", encoding="utf-8") as handle:
                        handle.write(text + "\n")
            except OSError as exc:
                logger.warning(_LOG_HTTP_TIMING_WRITE, log_path, exc, exc_info=True)


def json_object(text: str) -> dict:
    """Parse JSON metadata and reject null, array, and scalar roots."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(_RAISE_EXPECTED_A_JSON_OBJECT)
    return data


def atomic_write_text(path: Path, text: str, *, exclusive: bool = False) -> None:
    """Publish UTF-8 text atomically without translating line endings.

    The parent directory must exist. Normal writes preserve existing file
    permissions; exclusive writes use a hard link and raise FileExistsError
    rather than replacing a user's file. Temporary storage is cleaned up
    on exit. Filesystem errors propagate; this is a per-file operation,
    not a multi-file transaction or cross-process editing lock.
    """
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=_ATOMIC_WRITE_PREFIX, suffix=_ATOMIC_WRITE_SUFFIX
    )
    try:
        try:
            stream = os.fdopen(descriptor, "w", encoding="utf-8", newline="")
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            stream.write(text)
        if not exclusive and path.exists():
            shutil.copymode(path, temporary)
        if exclusive:
            os.link(temporary, path)
        else:
            for attempt in range(_ATOMIC_REPLACE_ATTEMPTS):
                try:
                    os.replace(temporary, path)
                    break
                except PermissionError as exc:
                    if (
                        getattr(exc, "winerror", None)
                        not in _WINDOWS_TRANSIENT_FILE_ERRORS
                        or attempt == _ATOMIC_REPLACE_ATTEMPTS - 1
                    ):
                        raise
                    if attempt == 0:
                        logger.info(_LOG_ATOMIC_REPLACE_RETRY, path, exc)
                    sleep(
                        min(
                            _ATOMIC_REPLACE_RETRY_SECONDS * 2**attempt,
                            _ATOMIC_REPLACE_MAX_RETRY_SECONDS,
                        )
                    )
    finally:
        Path(temporary).unlink(missing_ok=True)


def environment_secrets() -> list[str | None]:
    """Share environment credential redaction between logs and editor progress."""
    return [
        os.environ.get(name)
        for name in (
            "GITLAB_TOKEN",
            "GITLAB_PERSONAL_ACCESS_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NVD_API_KEY",
        )
    ]


def redact(text: str, secrets: list[str | None]) -> str:
    """Remove known secrets from text that may be logged or returned."""
    redacted = text
    for secret in secrets:
        if not secret:
            continue
        redacted = redacted.replace(secret, "[REDACTED]")
        encoded = quote(secret, safe="")
        if encoded != secret:
            redacted = redacted.replace(encoded, "[REDACTED]")
    return redacted


def _home_prefixes() -> tuple[str, ...]:
    """Return the local home path in the forms a log line can contain."""
    raw = str(Path.home())
    if len(raw) < _MIN_HOME_PREFIX_LENGTH:
        return ()
    escaped = raw.replace("\\", "\\\\")
    forward = raw.replace("\\", "/")
    prefixes = [raw]
    if escaped != raw:
        prefixes.append(escaped)
    if forward != raw:
        prefixes.append(forward)
    return tuple(prefixes)


def _replace_home(text: str) -> str:
    """Replace the local account directory so a checkout path stays usable."""
    flags = re.IGNORECASE if os.name == "nt" else 0
    for prefix in _home_prefixes():
        text = re.sub(
            re.escape(prefix) + r"(?=[\\/]|$)",
            _REDACTED_HOME,
            text,
            flags=flags,
        )
    return text


def _redact_labeled_identifier(match: re.Match[str]) -> str:
    """Keep the field name and remove the identifier value."""
    return f"{match.group(1)}{match.group(2)}{_REDACTED_IDENTIFIER}"


def redact_log_text(text: str) -> str:
    """Remove secrets and personal or health identifiers from one log line.

    Git SSH locations that start with ``git@`` stay. A date written as ISO 8601
    stays, including a date of birth that has no field label. Clinical prose
    has no reliable pattern and is not detected here.
    """
    cleaned = redact(
        _SAML_SSO_URL_QUERY.sub(_KEEP_URL_PATH, text), environment_secrets()
    )
    if _EMAIL_MARKER in cleaned:
        cleaned = _EMAIL_ADDRESS.sub(_REDACTED_EMAIL, cleaned)
    cleaned = _PHONE_NUMBER.sub(_REDACTED_PHONE, cleaned)
    cleaned = _LABELED_IDENTIFIER.sub(_redact_labeled_identifier, cleaned)
    cleaned = _SSN.sub(_REDACTED_SSN, cleaned)
    return _replace_home(cleaned)


def _literal_spans(text: str, value: str) -> list[tuple[int, int]]:
    """Return non-overlapping spans of one exact secret in a log line."""
    if not value:
        return []
    spans = []
    start = 0
    while True:
        found = text.find(value, start)
        if found < 0:
            return spans
        spans.append((found, found + len(value)))
        start = found + len(value)


def _sensitive_spans(text: str) -> list[tuple[int, int]]:
    """Return spans redact_log_text would replace, including those not yet flushed."""
    spans = [
        match.span()
        for pattern in (_PHONE_NUMBER, _SSN, _LABELED_IDENTIFIER, _SAML_SSO_URL_QUERY)
        for match in pattern.finditer(text)
    ]
    if _EMAIL_MARKER in text:
        spans.extend(match.span() for match in _EMAIL_ADDRESS.finditer(text))
    for secret in environment_secrets():
        if not secret:
            continue
        spans.extend(_literal_spans(text, secret))
        encoded = quote(secret, safe="")
        if encoded != secret:
            spans.extend(_literal_spans(text, encoded))
    flags = re.IGNORECASE if os.name == "nt" else 0
    for prefix in _home_prefixes():
        spans.extend(
            match.span()
            for match in re.finditer(
                re.escape(prefix) + r"(?=[\\/]|$)", text, flags=flags
            )
        )
    return spans


def redact_log_head(text: str, emit_end: int) -> tuple[str, str]:
    """Redact a complete prefix and return the unredacted remainder.

    ``emit_end`` is the first index that may start a value whose ending is not
    yet known. A value that begins before that index and is fully present in
    ``text`` is removed with the prefix. The remainder starts after that value,
    so a later flush does not log its tail.
    """
    cut = emit_end
    spans = _sensitive_spans(text)
    moved = True
    while moved:
        moved = False
        for start, end in spans:
            if start < cut < end:
                cut = end
                moved = True
    return redact_log_text(text[:cut]), text[cut:]


def parse_xml(source: str | bytes | bytearray) -> ET.Element:
    """Parse XML without expanding entity declarations.

    The standard parser expands internal entities, so a short document can
    become a very large tree. Maven files, release catalogs, and JUnit reports
    use this parser. A document type that declares no entities is still read.
    """
    data = source.encode("utf-8") if isinstance(source, str) else bytes(source)
    parser = expat.ParserCreate(None, "}")
    builder = ET.TreeBuilder()
    names: dict[str, str] = {}

    def fixname(key: str) -> str:
        """Return the ElementTree form of one Expat name."""
        name = names.get(key)
        if name is None:
            name = "{" + key if "}" in key else key
            names[key] = name
        return name

    def start(tag: str, attributes: list[str]) -> None:
        """Record one opening tag and its attributes."""
        fields = {
            fixname(attributes[index]): attributes[index + 1]
            for index in range(0, len(attributes), 2)
        }
        builder.start(fixname(tag), fields)

    def reject_entity(*_args: object) -> None:
        """Stop parsing when the document declares an entity."""
        raise expat.ExpatError(_RAISE_XML_ENTITY_DECLARATIONS_ARE_NOT_ALLOWED)

    def reject_external(*_args: object) -> None:
        """Stop parsing when the document requests an external entity."""
        raise expat.ExpatError(_RAISE_EXTERNAL_XML_ENTITIES_ARE_NOT_ALLOWED)

    parser.ordered_attributes = 1
    parser.buffer_text = 1
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda tag: builder.end(fixname(tag))
    parser.CharacterDataHandler = builder.data
    parser.EntityDeclHandler = reject_entity
    parser.UnparsedEntityDeclHandler = reject_entity
    parser.ExternalEntityRefHandler = reject_external
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise ET.ParseError(str(exc)) from exc
    return builder.close()


def read_bounded(path: Path, limit: int) -> bytes | None:
    """Read a file that must fit in ``limit`` bytes, or return None when it does not.

    The extra byte distinguishes a file at the limit from a file past it.
    The caller keeps its own error text. The file is closed before that check.
    """
    with path.open("rb") as stream:
        contents = stream.read(limit + 1)
    if len(contents) > limit:
        return None
    return contents


def resolve_inside(root: Path, raw: str | Path) -> Path | None:
    """Resolve ``raw`` and return it only when it stays inside ``root``.

    Symlinks are resolved before the check, so a link that points outside
    the repository is rejected.
    """
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    except OSError as exc:
        logger.warning(_LOG_RESOLVE_INSIDE, raw, root, exc, exc_info=True)
        return None
    return resolved


def safe_token(value: str, *, label: str) -> str:
    """Reject values that must never be interpolated into a command line."""
    if not value or not isinstance(value, str):
        raise ValueError(_RAISE_MISSING.format(label))
    if len(value) > _MAX_SAFE_TOKEN_LENGTH or any(
        char in value for char in "\r\n\t|&;<>`$\\\"'"
    ):
        raise ValueError(_RAISE_UNSAFE.format(label))
    if value.startswith("-") or ".." in value:
        raise ValueError(_RAISE_UNSAFE.format(label))
    if not re.fullmatch(r"[A-Za-z0-9_@./+:-]{1,300}", value):
        raise ValueError(_RAISE_UNSAFE.format(label))
    return value
