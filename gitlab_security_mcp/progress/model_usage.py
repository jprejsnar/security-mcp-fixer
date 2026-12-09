"""Record host-reported model usage and show it on the progress snapshot.

MCP does not carry the editor model's token usage. Cursor's stop and
afterAgentResponse hooks report input, output, cache read, and cache write,
and reasoning when that payload includes it. VS Code's Stop hook does not
report counts; those come from Copilot SDK events or the Copilot Chat debug
log for the turn that just ended. The counts are the host's. This module does not
estimate them and does not store prompt text.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path

from gitlab_security_mcp.host_permissions import copilot_home
from gitlab_security_mcp.util import (
    atomic_write_text,
    cross_process_lock,
    log_unexpected,
    run_started_at,
)

logger = logging.getLogger("gitlab_security_mcp")

_USAGE_FILE_NAME = "model-usage.json"
_USAGE_ENV = "GITLAB_SECURITY_MODEL_USAGE"
_CACHE_DIR = Path.home() / ".cache" / "gitlab-security-mcp"
_INPUT_TOKENS = "input_tokens"
_OUTPUT_TOKENS = "output_tokens"
_CACHE_READ_TOKENS = "cache_read_tokens"
_CACHE_WRITE_TOKENS = "cache_write_tokens"
_REASONING_TOKENS = "reasoning_tokens"
_BILLED_TOKENS = "billed_tokens"
_RECORDED_AT = "recorded_at"
_COUNT_FIELDS = (
    _INPUT_TOKENS,
    _OUTPUT_TOKENS,
    _CACHE_READ_TOKENS,
    _CACHE_WRITE_TOKENS,
    _REASONING_TOKENS,
    _BILLED_TOKENS,
)
_TURN_TOTAL_FIELDS = (_INPUT_TOKENS, _OUTPUT_TOKENS)
_FIELD_ALIASES = {
    _INPUT_TOKENS: (_INPUT_TOKENS, "inputTokens"),
    _OUTPUT_TOKENS: (_OUTPUT_TOKENS, "outputTokens"),
    _CACHE_READ_TOKENS: (
        _CACHE_READ_TOKENS,
        "cacheReadTokens",
        "cached_tokens",
    ),
    _CACHE_WRITE_TOKENS: (_CACHE_WRITE_TOKENS, "cacheWriteTokens"),
    _REASONING_TOKENS: (
        _REASONING_TOKENS,
        "reasoningTokens",
        "thought_tokens",
        "thoughtTokens",
    ),
    _BILLED_TOKENS: (_BILLED_TOKENS,),
}
_USAGE_MODULE = "gitlab_security_mcp.progress.model_usage"
_PYTHON_ISOLATED = "-I"
_PYTHON_COMMAND = "-c"
_HOOK_BOOTSTRAP = "import sys; sys.path.insert(0, {!r}); from {} import main; main()"
_HOOK_TIMEOUT_SECONDS = 15
_HOOK_VERSION = 1
_CURSOR_HOOK = (".cursor", "hooks.json")
_CURSOR_EVENTS = ("stop", "afterAgentResponse")
_COPILOT_HOOK = (".copilot", "hooks", "gitlab-security-model-usage.json")
_COPILOT_EVENTS = ("Stop",)
_EMPTY_HOOK_RESPONSE = "{}\n"
_OPERATION_MODEL_USAGE = "reading host model usage"
_OPERATION_MODEL_USAGE_HOOKS = "installing the host model-usage hook"
_LOCK_SUFFIX = ".lock"
_CHECKOUTS = "checkouts"
_UNSCOPED_CHECKOUT = ""
_WINDOWS_EDITOR_DRIVE_PATH = re.compile(r"^/[A-Za-z]:/")
_LOG_USAGE_WITHOUT_CHECKOUT = (
    "Host model usage had no workspace path, so it was not stored for a checkout"
)
_LOG_RUN_MODEL_USAGE = "Run model usage %s"
_HOST_USAGE_REPORTED = "HOST_RECEIPT_AVAILABLE"
_HOST_USAGE_UNAVAILABLE = "HOST_RECEIPT_NOT_AVAILABLE"
_HOST_USAGE_SCOPE = "latest_reported_host_turn"
_LOG_MODEL_USAGE_HOOKS = "Could not install the host model-usage hook: %s"
_LOG_UNSUPPORTED_USAGE_HOOK = (
    "Host model-usage hook was not installed because %s is not hook version %s"
)
_LOG_COPILOT_LOG_TRUNCATED = (
    "Copilot usage log %s exceeded %s bytes; usage requires a turn start in the tail"
)
_LOG_COPILOT_LOG_LINES = "Copilot usage log %s skipped %s unreadable line(s)"
_LOG_COPILOT_TURN_DAMAGED = (
    "Copilot usage log %s has an incomplete or unreadable latest turn; counts withheld"
)
_COPILOT_LOG_ROOT_ENV = "GITLAB_SECURITY_COPILOT_LOG_ROOT"
_MAX_COPILOT_LOG_BYTES = 32 * 1024 * 1024
_COPILOT_LOG_NAME = "main.jsonl"
_COPILOT_SESSION_DIRECTORY = "session-state"
_COPILOT_EVENTS_LOG = "events.jsonl"
_COPILOT_USAGE_EVENT = "session.usage_record"
_COPILOT_USER_MESSAGE = "user.message"
_COPILOT_STOP_EVENTS = frozenset({"Stop", "agentStop"})
_TURN_RESET_TYPES = frozenset({"user_message", "userMessage", _COPILOT_USER_MESSAGE})
_REQUEST_TYPES = frozenset({"llm_request", "model_turn"})
_EDITOR_DIR_NAMES = ("Code", "Code - Insiders")
_COPILOT_STORAGE_NAMES = ("github.copilot-chat", "GitHub.copilot-chat")
_ATTR_FIELDS = (
    (_INPUT_TOKENS, ("inputTokens", "promptTokens", "prompt_tokens")),
    (_OUTPUT_TOKENS, ("outputTokens", "completionTokens", "completion_tokens")),
    (_CACHE_READ_TOKENS, ("cachedTokens", "cacheReadTokens", "cached_tokens")),
    (
        _CACHE_WRITE_TOKENS,
        ("cacheWriteTokens", "cache_creation_input_tokens", "cachedWriteTokens"),
    ),
    (_REASONING_TOKENS, ("reasoningTokens", "reasoning_tokens")),
)


def usage_path() -> Path:
    """Return the receipt path, or the test override when one is set."""
    override = os.environ.get(_USAGE_ENV, "").strip()
    if override:
        return Path(override)
    return _CACHE_DIR / _USAGE_FILE_NAME


def _count(payload: dict, names: tuple[str, ...]) -> int | None:
    """Return the first non-negative integer a host used for this count."""
    for name in names:
        value = payload.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        return value
    return None


def usage_from_payload(payload: dict) -> dict | None:
    """Copy host token counts. Missing reasoning stays absent, never zero."""
    counts = {
        field: _count(payload, _FIELD_ALIASES[field])
        for field in _COUNT_FIELDS
        if field != _BILLED_TOKENS
    }
    present = {field: value for field, value in counts.items() if value is not None}
    if not present:
        return None
    billed = _count(payload, _FIELD_ALIASES[_BILLED_TOKENS])
    if billed is None and _INPUT_TOKENS in present and _OUTPUT_TOKENS in present:
        billed = present[_INPUT_TOKENS] + present[_OUTPUT_TOKENS]
    if billed is not None:
        present[_BILLED_TOKENS] = billed
    present[_RECORDED_AT] = datetime.now(UTC).isoformat()
    return present


def _session_ids(payload: dict) -> list[str]:
    """Return the Copilot session id, plus its dash-free form, when it is one path segment."""
    raw = payload.get("session_id") or payload.get("sessionId")
    if not isinstance(raw, str):
        return []
    text = raw.strip()
    if not text or text in {".", ".."} or "/" in text or "\\" in text:
        return []
    folded = text.replace("-", "")
    if folded and folded != text:
        return [text, folded]
    return [text]


def _editor_user_dirs() -> list[Path]:
    """Return VS Code user directories, or the test root when one is set."""
    override = os.environ.get(_COPILOT_LOG_ROOT_ENV, "").strip()
    if override:
        return [Path(override)]
    home = Path.home()
    roots = []
    appdata = os.environ.get("APPDATA", "").strip()
    bases = [Path(appdata)] if appdata else []
    bases.append(home / "AppData" / "Roaming")
    bases.append(home / "Library" / "Application Support")
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    bases.append(Path(config) if config else home / ".config")
    for base in bases:
        for name in _EDITOR_DIR_NAMES:
            roots.append(base / name / "User")
    return roots


def _copilot_logs(session_ids: list[str]) -> list[Path]:
    """Find one session's SDK event log or its Copilot Chat debug log."""
    sessions = copilot_home() / _COPILOT_SESSION_DIRECTORY
    found = []
    for session_id in session_ids:
        path = sessions / session_id / _COPILOT_EVENTS_LOG
        if path.is_file():
            found.append(path)
    for user in _editor_user_dirs():
        if not user.is_dir():
            continue
        for storage in _COPILOT_STORAGE_NAMES:
            global_logs = user / "globalStorage" / storage / "debug-logs"
            for session_id in session_ids:
                path = global_logs / session_id / _COPILOT_LOG_NAME
                if path.is_file():
                    found.append(path)
        workspace = user / "workspaceStorage"
        if not workspace.is_dir():
            continue
        for child in workspace.iterdir():
            if not child.is_dir():
                continue
            for storage in _COPILOT_STORAGE_NAMES:
                for session_id in session_ids:
                    path = (
                        child / storage / "debug-logs" / session_id / _COPILOT_LOG_NAME
                    )
                    if path.is_file():
                        found.append(path)
    return found


def _usage_details(usage: dict) -> dict[str, int]:
    """Read token counts from a model usage object, including its detail groups."""
    found = {}
    mapping = (
        (_INPUT_TOKENS, ("prompt_tokens", "input_tokens", "inputTokens")),
        (_OUTPUT_TOKENS, ("completion_tokens", "output_tokens", "outputTokens")),
        (_CACHE_WRITE_TOKENS, ("cache_creation_input_tokens",)),
        (_REASONING_TOKENS, ("reasoning_tokens", "reasoningTokens")),
    )
    for field, names in mapping:
        value = _count(usage, names)
        if value is not None:
            found[field] = value
    prompt_details = usage.get("prompt_tokens_details") or usage.get(
        "input_tokens_details"
    )
    if isinstance(prompt_details, dict):
        cached = _count(prompt_details, ("cached_tokens", "cache_read_tokens"))
        if cached is not None:
            found[_CACHE_READ_TOKENS] = cached
    output_details = usage.get("completion_tokens_details") or usage.get(
        "output_tokens_details"
    )
    if isinstance(output_details, dict):
        reasoning = _count(output_details, ("reasoning_tokens",))
        if reasoning is not None:
            found[_REASONING_TOKENS] = reasoning
    return found


def _event_counts(event: dict) -> dict[str, int] | None:
    """Return token counts for one model call. Other log events contribute nothing."""
    kind = event.get("type")
    if kind == _COPILOT_USAGE_EVENT:
        data = event.get("data")
        usage = data.get("usage") if isinstance(data, dict) else None
        if not isinstance(usage, dict):
            return None
        counts = {
            field: value
            for field, names in _ATTR_FIELDS
            if (value := _count(usage, names)) is not None
        }
        return counts if _INPUT_TOKENS in counts or _OUTPUT_TOKENS in counts else None
    if isinstance(kind, str) and kind not in _REQUEST_TYPES:
        return None
    attrs = event.get("attrs") if isinstance(event.get("attrs"), dict) else {}
    found: dict[str, int] = {}
    source = attrs if attrs else event
    if kind in _REQUEST_TYPES or attrs:
        for field, names in _ATTR_FIELDS:
            value = _count(source, names)
            if value is not None:
                found[field] = value
    for container in (attrs, event):
        usage = container.get("usage") if isinstance(container, dict) else None
        if not isinstance(usage, dict):
            continue
        for field, value in _usage_details(usage).items():
            found.setdefault(field, value)
    if _INPUT_TOKENS not in found and _OUTPUT_TOKENS not in found:
        return None
    return found


def _counts_from_log(path: Path) -> dict[str, int] | None:
    """Sum the last turn's model calls. A repeated span is counted once."""
    totals: dict[str, int] = {}
    incomplete: set[str] = set()
    seen: set[str] = set()
    skipped = 0
    damaged_turn = False
    try:
        with path.open("rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            start = max(0, size - _MAX_COPILOT_LOG_BYTES)
            turn_started = not start
            if start:
                logger.warning(
                    _LOG_COPILOT_LOG_TRUNCATED, path.name, _MAX_COPILOT_LOG_BYTES
                )
                handle.seek(start - 1)
                if handle.read(1) != b"\n":
                    handle.readline(size - start)
            else:
                handle.seek(0)
            remaining = size - handle.tell()
            while remaining > 0 and (line := handle.readline(remaining)):
                remaining -= len(line)
                if not line.strip():
                    continue
                try:
                    event = json.loads(line.decode("utf-8"))
                except json.JSONDecodeError, UnicodeDecodeError:
                    if line.endswith(b"\n"):
                        skipped += 1
                    damaged_turn = True
                    continue
                if not isinstance(event, dict):
                    continue
                kind = event.get("type")
                if isinstance(kind, str) and kind in _TURN_RESET_TYPES:
                    turn_started = True
                    damaged_turn = False
                    totals.clear()
                    incomplete.clear()
                    seen.clear()
                    continue
                if not turn_started:
                    continue
                counts = _event_counts(event)
                if counts is None:
                    continue
                if kind == _COPILOT_USAGE_EVENT:
                    data = event["data"]
                    span = data.get("apiCallIdFromUsageId") or event.get("id")
                else:
                    span = event.get("spanId") or event.get("span_id")
                if isinstance(span, str) and span in seen:
                    continue
                if isinstance(span, str):
                    seen.add(span)
                incomplete.update(
                    field for field in _TURN_TOTAL_FIELDS if field not in counts
                )
                for field in _COUNT_FIELDS:
                    if (value := counts.get(field)) is not None:
                        totals[field] = totals.get(field, 0) + value
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    if skipped:
        logger.warning(_LOG_COPILOT_LOG_LINES, path.name, skipped)
    if damaged_turn:
        logger.warning(_LOG_COPILOT_TURN_DAMAGED, path.name)
        return None
    if _INPUT_TOKENS not in totals and _OUTPUT_TOKENS not in totals:
        return None
    for field in incomplete:
        totals.pop(field, None)
    if not totals:
        return None
    if _INPUT_TOKENS in totals and _OUTPUT_TOKENS in totals:
        totals[_BILLED_TOKENS] = totals[_INPUT_TOKENS] + totals[_OUTPUT_TOKENS]
    totals[_RECORDED_AT] = datetime.now(UTC).isoformat()
    return totals


def usage_from_copilot_session(payload: dict) -> dict | None:
    """Read billed, cache, and reasoning counts from the Copilot session log."""
    event = payload.get("hook_event_name") or payload.get("hookEventName")
    stop_reason = payload.get("stopReason") or payload.get("stop_reason")
    if event not in _COPILOT_STOP_EVENTS and not (
        event is None and isinstance(stop_reason, str) and stop_reason
    ):
        return None
    for path in _copilot_logs(_session_ids(payload)):
        usage = _counts_from_log(path)
        if usage is not None:
            return usage
    return None


def record_model_usage(payload: dict) -> dict | None:
    """Persist one host usage payload. A payload with no counts changes nothing."""
    usage = usage_from_payload(payload)
    if usage is None:
        usage = usage_from_copilot_session(payload)
    if usage is None:
        return None
    keys = _checkout_keys(payload)
    if not keys:
        logger.warning(_LOG_USAGE_WITHOUT_CHECKOUT)
        return usage
    path = usage_path()
    try:
        with _usage_lock(path):
            try:
                store = _load_store(path)
            except json.JSONDecodeError as exc:
                log_unexpected(exc, _OPERATION_MODEL_USAGE)
                return usage
            store.pop(_UNSCOPED_CHECKOUT, None)
            for key in keys:
                store[key] = usage
            atomic_write_text(
                path,
                json.dumps({_CHECKOUTS: store}, ensure_ascii=True),
            )
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return usage
    return usage


def host_usage_for_log(root: Path | None = None) -> dict[str, int | None]:
    """Return one checkout's host counts, with nulls when that checkout has not reported."""
    usage = current_run_model_usage(root) or {}
    return {field: usage.get(field) for field in _COUNT_FIELDS}


def log_run_model_usage(root: Path) -> None:
    """Archive the latest attributed receipt, or explicitly mark missing counts."""
    usage = current_run_model_usage(root) or {}
    logger.info(
        _LOG_RUN_MODEL_USAGE,
        json.dumps(
            {
                "status": _HOST_USAGE_REPORTED if usage else _HOST_USAGE_UNAVAILABLE,
                "scope": _HOST_USAGE_SCOPE,
                **{field: usage.get(field) for field in _COUNT_FIELDS},
                _RECORDED_AT: usage.get(_RECORDED_AT),
            },
            ensure_ascii=True,
        ),
    )


def usage_root_from_arguments(arguments: object) -> Path | None:
    """Return the checkout named by a tool call, when the call names one."""
    if not isinstance(arguments, dict):
        return None
    raw = arguments.get("repo_root")
    if not isinstance(raw, str) or not raw.strip() or "${" in raw:
        return None
    try:
        return Path(raw).expanduser().resolve()
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None


def latest_model_usage(root: Path | None = None) -> dict | None:
    """Return one checkout's host usage receipt.

    A call without a checkout reads only a receipt that named no workspace.
    It does not return another checkout's counts.
    """
    path = usage_path()
    if not path.is_file():
        return None
    try:
        with _usage_lock(path):
            store = _load_store(path)
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError) as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    if root is None:
        return store.get(_UNSCOPED_CHECKOUT)
    try:
        resolved = root.expanduser().resolve()
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    return store.get(_path_key(resolved))


def current_run_model_usage(root: Path | None) -> dict | None:
    """Exclude receipts recorded before the checkout's current run."""
    usage = latest_model_usage(root)
    started = run_started_at(root) if root is not None else None
    if usage is None or started is None:
        return usage
    recorded = usage.get(_RECORDED_AT)
    if not isinstance(recorded, str):
        return None
    try:
        stamp = datetime.fromisoformat(recorded)
    except ValueError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    if stamp.tzinfo is None or stamp < started:
        return None
    return usage


def _stored_usage(payload: dict) -> dict | None:
    """Accept a receipt this module wrote, including a sum already stored."""
    counts = {
        field: value
        for field in _COUNT_FIELDS
        if isinstance((value := payload.get(field)), int)
        and not isinstance(value, bool)
        and value >= 0
    }
    if not counts:
        return None
    recorded = payload.get(_RECORDED_AT)
    if isinstance(recorded, str):
        counts[_RECORDED_AT] = recorded
    return counts


def _hook_command(python: Path) -> str:
    """Import the server's package without changing the editor's working directory."""
    executable = str(python)
    package_root = str(Path(__file__).resolve().parents[2])
    code = _HOOK_BOOTSTRAP.format(package_root, _USAGE_MODULE)
    args = [_PYTHON_ISOLATED, _PYTHON_COMMAND]
    if os.name == "nt":
        quoted_executable = executable.replace("'", "''")
        quoted_code = code.replace("'", "''")
        return f"& '{quoted_executable}' {' '.join(args)} '{quoted_code}'"
    return shlex.join([executable, *args, code])


def _cursor_entry(command: str) -> dict:
    """One Cursor command hook. It returns immediately and does not loop."""
    return {"command": command, "timeout": _HOOK_TIMEOUT_SECONDS}


def _copilot_entry(command: str) -> dict:
    """One Copilot command hook."""
    shell = "powershell" if os.name == "nt" else "bash"
    return {"type": "command", shell: command, "timeoutSec": _HOOK_TIMEOUT_SECONDS}


def _path_key(root: Path) -> str:
    """Return the checkout key shared by a hook path and an engine root."""
    from gitlab_security_mcp.progress.publish import editor_repo_root

    return os.path.normcase(editor_repo_root(root))


def _keys_for_path(raw: str) -> list[str]:
    """Key a workspace path and the Git checkout that contains it."""
    if os.name == "nt" and _WINDOWS_EDITOR_DRIVE_PATH.match(raw):
        raw = raw[1:]
    try:
        path = Path(raw).expanduser().resolve()
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return []
    keys = [_path_key(path)]
    for parent in path.parents:
        if (parent / ".git").exists():
            git_key = _path_key(parent)
            if git_key not in keys:
                keys.append(git_key)
            break
        if parent.parent == parent:
            break
    return keys


def _checkout_keys(payload: dict) -> list[str]:
    """Collect the workspaces this hook event named."""
    roots = payload.get("workspace_roots")
    if roots is None:
        roots = payload.get("workspaceRoots")
    if isinstance(roots, str):
        roots = [roots]
    candidates = []
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        candidates.append(cwd)
    if isinstance(roots, list):
        candidates.extend(
            item for item in roots if isinstance(item, str) and item.strip()
        )
    keys = []
    for raw in candidates:
        for key in _keys_for_path(raw):
            if key not in keys:
                keys.append(key)
    return keys


def _load_store(path: Path) -> dict[str, dict]:
    """Return checkout receipts. A legacy single receipt stays unscoped."""
    if not path.is_file():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        return {}
    nested = payload.get(_CHECKOUTS)
    if isinstance(nested, dict):
        store = {}
        for key, value in nested.items():
            if not isinstance(key, str) or not isinstance(value, dict):
                continue
            usage = _stored_usage(value)
            if usage is not None:
                store[key] = usage
        return store
    usage = _stored_usage(payload)
    if usage is None:
        return {}
    return {_UNSCOPED_CHECKOUT: usage}


def _usage_lock(path: Path):
    """Return the exclusive lock shared by every editor process for one receipt."""
    path.parent.mkdir(parents=True, exist_ok=True)
    return cross_process_lock(path.with_name(path.name + _LOCK_SUFFIX))


def _merge_hook_file(path: Path, events: tuple[str, ...], entry: dict) -> Path | None:
    """Add this usage command to each event without removing another hook."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with cross_process_lock(path.with_name(path.name + _LOCK_SUFFIX)):
        return _write_hook_file(path, events, entry)


def _write_hook_file(path: Path, events: tuple[str, ...], entry: dict) -> Path | None:
    """Replace one hook file. The caller holds that file's process lock."""
    config = (
        json.loads(path.read_text(encoding="utf-8"))
        if path.is_file()
        else {"version": _HOOK_VERSION, "hooks": {}}
    )
    if (
        not isinstance(config, dict)
        or config.get("version", _HOOK_VERSION) != _HOOK_VERSION
    ):
        logger.warning(_LOG_UNSUPPORTED_USAGE_HOOK, path, _HOOK_VERSION)
        return None
    hooks = config.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return None
    for name in events:
        previous = hooks.setdefault(name, [])
        if not isinstance(previous, list):
            return None
        kept = [
            item
            for item in previous
            if not (isinstance(item, dict) and _USAGE_MODULE in json.dumps(item))
        ]
        kept.append(entry)
        hooks[name] = kept
    atomic_write_text(path, json.dumps(config, indent=2) + "\n")
    return path


def install_model_usage_hooks(home: Path, python: Path) -> list[Path]:
    """Install the usage hook beside any audit hook. Existing commands stay."""
    command = _hook_command(python)
    written = []
    for path, events, entry in (
        (home.joinpath(*_CURSOR_HOOK), _CURSOR_EVENTS, _cursor_entry(command)),
        (home.joinpath(*_COPILOT_HOOK), _COPILOT_EVENTS, _copilot_entry(command)),
    ):
        try:
            result = _merge_hook_file(path, events, entry)
        except (OSError, json.JSONDecodeError) as exc:
            log_unexpected(exc, _OPERATION_MODEL_USAGE_HOOKS)
            continue
        if result is not None:
            written.append(result)
    return written


def install_model_usage_hooks_for_this_process() -> None:
    """Install the usage hook for a real editor session. A unit test does nothing."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    try:
        install_model_usage_hooks(Path.home(), Path(sys.executable))
    except (OSError, ValueError, RuntimeError) as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE_HOOKS)


def main() -> None:
    """Read one editor hook payload and store its token counts."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        payload = {}
    if isinstance(payload, dict):
        try:
            record_model_usage(payload)
        except OSError as exc:
            log_unexpected(exc, _OPERATION_MODEL_USAGE)
    sys.stdout.write(_EMPTY_HOOK_RESPONSE)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
