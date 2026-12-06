"""Record host-reported model usage and show it on the progress snapshot.

MCP does not carry the editor model's token usage. Cursor's stop and
afterAgentResponse hooks report input, output, cache read, and cache write,
and reasoning when that payload includes it. VS Code's Stop hook does not
report counts; those come from the Copilot Chat session debug log for the
turn that just ended. The counts are the host's. This module does not
estimate them and does not store prompt text.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path

from gitlab_security_mcp.util import atomic_write_text, log_unexpected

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
_FIELD_ALIASES = {
    _INPUT_TOKENS: (_INPUT_TOKENS, "inputTokens"),
    _OUTPUT_TOKENS: (_OUTPUT_TOKENS, "outputTokens"),
    _CACHE_READ_TOKENS: (
        _CACHE_READ_TOKENS,
        "cacheReadTokens",
        "cached_tokens",
    ),
    _CACHE_WRITE_TOKENS: (_CACHE_WRITE_TOKENS, "cacheWriteTokens"),
    _REASONING_TOKENS: (_REASONING_TOKENS, "thought_tokens", "thoughtTokens"),
    _BILLED_TOKENS: (_BILLED_TOKENS,),
}
_USAGE_MODULE = "gitlab_security_mcp.progress.model_usage"
_HOOK_TIMEOUT_SECONDS = 15
_HOOK_VERSION = 1
_CURSOR_HOOK = (".cursor", "hooks.json")
_CURSOR_EVENTS = ("stop", "afterAgentResponse")
_COPILOT_HOOK = (".copilot", "hooks", "gitlab-security-model-usage.json")
_COPILOT_EVENTS = ("Stop",)
_EMPTY_HOOK_RESPONSE = "{}\n"
_OPERATION_MODEL_USAGE = "reading host model usage"
_OPERATION_MODEL_USAGE_HOOKS = "installing the host model-usage hook"
_LOG_MODEL_USAGE_HOOKS = "Could not install the host model-usage hook: %s"
_LOG_UNSUPPORTED_USAGE_HOOK = (
    "Host model-usage hook was not installed because %s is not hook version %s"
)
_LOG_COPILOT_LOG_TRUNCATED = (
    "Copilot usage log %s exceeded %s bytes; counts include only the part read"
)
_COPILOT_LOG_ROOT_ENV = "GITLAB_SECURITY_COPILOT_LOG_ROOT"
_MAX_COPILOT_LOG_BYTES = 32 * 1024 * 1024
_COPILOT_LOG_NAME = "main.jsonl"
_COPILOT_STOP_EVENTS = frozenset({"Stop", "agentStop"})
_TURN_RESET_TYPES = frozenset({"user_message", "userMessage"})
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
    """Find one session's main debug log without reading other sessions."""
    found = []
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
    seen: set[str] = set()
    read = 0
    truncated = False
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                read += len(line.encode("utf-8"))
                if read > _MAX_COPILOT_LOG_BYTES:
                    truncated = True
                    break
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                if event.get("type") in _TURN_RESET_TYPES:
                    totals = {}
                    seen = set()
                    continue
                counts = _event_counts(event)
                if counts is None:
                    continue
                span = event.get("spanId") or event.get("span_id")
                if isinstance(span, str) and span in seen:
                    continue
                if isinstance(span, str):
                    seen.add(span)
                for field, value in counts.items():
                    totals[field] = totals.get(field, 0) + value
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    if truncated:
        logger.warning(_LOG_COPILOT_LOG_TRUNCATED, path.name, _MAX_COPILOT_LOG_BYTES)
    if _INPUT_TOKENS not in totals and _OUTPUT_TOKENS not in totals:
        return None
    if _INPUT_TOKENS in totals and _OUTPUT_TOKENS in totals:
        totals[_BILLED_TOKENS] = totals[_INPUT_TOKENS] + totals[_OUTPUT_TOKENS]
    totals[_RECORDED_AT] = datetime.now(UTC).isoformat()
    return totals


def usage_from_copilot_session(payload: dict) -> dict | None:
    """Read billed, cache, and reasoning counts from the Copilot session log."""
    event = payload.get("hook_event_name") or payload.get("hookEventName")
    if event not in _COPILOT_STOP_EVENTS:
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
    path = usage_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(usage, ensure_ascii=True))
    return usage


def host_usage_for_log() -> dict[str, int | None]:
    """Return the latest host counts, with nulls when the host has not reported."""
    usage = latest_model_usage() or {}
    return {field: usage.get(field) for field in _COUNT_FIELDS}


def latest_model_usage() -> dict | None:
    """Return the newest host usage receipt, or None when the host has not reported."""
    path = usage_path()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        log_unexpected(exc, _OPERATION_MODEL_USAGE)
        return None
    if not isinstance(payload, dict):
        return None
    return _stored_usage(payload)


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
    """Quote this interpreter for the editor hook shell."""
    executable = str(python)
    args = ["-m", _USAGE_MODULE]
    if os.name == "nt":
        return "& '" + executable.replace("'", "''") + "' " + " ".join(args)
    return shlex.join([executable, *args])


def _cursor_entry(command: str) -> dict:
    """One Cursor command hook. It returns immediately and does not loop."""
    return {"command": command, "timeout": _HOOK_TIMEOUT_SECONDS}


def _copilot_entry(command: str) -> dict:
    """One Copilot command hook."""
    shell = "powershell" if os.name == "nt" else "bash"
    return {"type": "command", shell: command, "timeoutSec": _HOOK_TIMEOUT_SECONDS}


def _merge_hook_file(path: Path, events: tuple[str, ...], entry: dict) -> Path | None:
    """Add this usage command to each event without removing another hook."""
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
    path.parent.mkdir(parents=True, exist_ok=True)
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
    except json.JSONDecodeError:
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
