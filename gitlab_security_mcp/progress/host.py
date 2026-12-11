"""Progress console, editor publish, and the MCP progress middleware.

Process state stays on the MCP server module so a test patch of that
module still applies. This module does not install the progress extension.
"""

from __future__ import annotations

import asyncio
import subprocess
from collections import deque
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Any

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext

if TYPE_CHECKING:
    from gitlab_security_mcp.engine import Engine

_AUDIT_REVIEW_TOOL = "choose_software_audit_action"
_FINALIZING_CHECKOUTS: ContextVar[dict[Path, Engine] | None] = ContextVar(
    "finalizing_checkouts", default=None
)
_SELECTION_PROGRESS_STATUSES = frozenset({"AWAITING_HUMAN", "SKIPPED"})
_SUMMARY_PROGRESS_BY_TOOL = {
    "run_prechecks": {"PRECHECK_PASSED"},
    "pull_main_twice": {"PULLS_SUCCEEDED"},
    "create_security_branch": {"BRANCH_CREATED"},
    "list_security_findings": {"OK", *_SELECTION_PROGRESS_STATUSES},
    "select_security_fixes": _SELECTION_PROGRESS_STATUSES,
    "qualify_package_update": {"QUALIFIED"},
    "apply_minimal_fix": {"APPLIED"},
    "run_validation_matrix": {"VALIDATION_COMPLETE"},
    "complete_security_run": {
        "PACKAGE_SELECTION_REQUIRED",
        "SOURCE_SELECTION_REQUIRED",
        "AWAITING_HUMAN",
        "WORKFLOW_COMPLETE",
    },
}
_COMPLETED_WORKFLOW_STATUS = "WORKFLOW_COMPLETE"
_FINAL_TOOL_ARCHIVE_ERROR = "Final tool log archival failed: {}"
_FAILED_PROGRESS_STATUS = "FAILED"


class _ProgressConsole:
    """Own an isolated Windows console without inheriting MCP's stdio handles."""

    def __init__(self, process: subprocess.Popen[str]):
        """Serialize short writes and retain only the child owned by this server."""
        from gitlab_security_mcp import server as mcp_server

        self.process = process
        self._lock = mcp_server.threading.Lock()
        self._closed = False

    def write(self, text: str) -> None:
        """Flush a live message; a closed console must not interrupt a tool."""
        from gitlab_security_mcp import server as mcp_server

        with self._lock:
            if self._closed:
                return
            try:
                self.process.stdin.write(text + "\n")
                self.process.stdin.flush()
            except (OSError, ValueError) as exc:
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_CONSOLE_CLOSED, exc, exc_info=True
                )
                self._closed = True

    def close(self) -> None:
        """Close stdin to end the reader and reap the owned child on shutdown."""
        from gitlab_security_mcp import server as mcp_server

        with self._lock:
            self._closed = True
            process = self.process
        if process.stdin is not None:
            try:
                process.stdin.close()
            except ValueError:
                pass
            except OSError as exc:
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_CONSOLE_STDIN_CLOSE_FAILED,
                    process.pid,
                    exc,
                    exc_info=exc,
                )
        try:
            process.wait(timeout=mcp_server._PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS)
        except mcp_server.subprocess.TimeoutExpired:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            except OSError as exc:
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_CONSOLE_KILL_FAILED,
                    process.pid,
                    exc,
                    exc_info=exc,
                )
            try:
                process.wait(timeout=mcp_server._PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS)
            except mcp_server.subprocess.TimeoutExpired:
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_CONSOLE_NOT_REAPED,
                    process.pid,
                    exc_info=True,
                )
        for pipe in (process.stdout, process.stderr):
            if pipe is None or pipe.closed:
                continue
            try:
                pipe.close()
            except OSError as exc:
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_CONSOLE_PIPE_CLOSE_FAILED,
                    process.pid,
                    exc,
                    exc_info=exc,
                )


def _open_progress_console() -> _ProgressConsole | None:
    """Open visible output for a Windows stdio host unless explicitly disabled."""
    from gitlab_security_mcp import server as mcp_server

    mode = mcp_server.os.environ.get("PROGRESS_CONSOLE", "auto").lower()
    if mcp_server.sys.platform != "win32" or mode in {"0", "off", "false"}:
        return None
    if mode == "auto" and mcp_server.sys.stderr.isatty():
        return None
    try:
        process = mcp_server.subprocess.Popen(
            [mcp_server.sys.executable, "-u", "-c", mcp_server._CONSOLE_READER],
            stdin=mcp_server.subprocess.PIPE,
            stdout=mcp_server.subprocess.DEVNULL,
            stderr=mcp_server.subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=mcp_server.lifetime_creationflags(
                getattr(
                    mcp_server.subprocess,
                    "CREATE_NEW_CONSOLE",
                    mcp_server._CREATE_NEW_CONSOLE,
                )
            ),
        )
    except OSError as exc:
        mcp_server.logger.warning(
            mcp_server._LOG_PROGRESS_CONSOLE_OPEN_FAILED, exc, exc_info=True
        )
        return None
    mcp_server.contain_for_lifetime(process)
    console = mcp_server._ProgressConsole(process)
    console.write("GitLab Security Progress: waiting for tool calls.")
    return console


def _console_for_progress() -> _ProgressConsole | None:
    """Lazily open one owned console per run, including after an earlier run ended."""
    from gitlab_security_mcp import server as mcp_server

    with mcp_server._progress_console_lock:
        if not mcp_server._progress_console_enabled:
            return mcp_server._progress_console
        if (
            mcp_server._progress_console is None
            and not mcp_server._progress_console_attempted
        ):
            mcp_server._progress_console_attempted = True
            mcp_server._progress_console = mcp_server._open_progress_console()
        return mcp_server._progress_console


def _finish_progress_call(terminal: bool) -> _ProgressConsole | None:
    """Detach the owned console when a run ends and active writers have drained."""
    from gitlab_security_mcp import server as mcp_server

    with mcp_server._progress_console_lock:
        mcp_server._progress_calls -= 1
        mcp_server._progress_close_pending |= terminal
        if (
            mcp_server._progress_calls
            or mcp_server._audit_progress_roots
            or not mcp_server._progress_close_pending
        ):
            return None
        console = mcp_server._progress_console
        mcp_server._progress_console = None
        mcp_server._progress_console_attempted = False
        mcp_server._progress_console_enabled = False
        mcp_server._progress_close_pending = False
        return console


def _editor_progress(
    root: Path, task_id: str, label: str, message: str, **details
) -> None:
    """Make editor-delivery failures explicit without cancelling approved remediation."""
    from gitlab_security_mcp import server as mcp_server

    try:
        mcp_server.publish_editor_progress(root, task_id, label, message, **details)
        mcp_server._publish_extension_reload_notice(root)
    except OSError, ValueError:
        mcp_server.logger.warning(
            mcp_server._LOG_EDITOR_PROGRESS_FAILED, root, exc_info=True
        )


def _publish_extension_reload_notice(root: Path) -> None:
    """Tell each checkout once that a newly installed progress extension needs a reload."""
    from gitlab_security_mcp import server as mcp_server

    version = mcp_server.reload_required_version()
    if version is None or root in mcp_server._extension_reload_notified:
        return
    mcp_server._extension_reload_notified.add(root)
    mcp_server.publish_editor_progress(
        root,
        mcp_server._EXTENSION_RELOAD_TASK_ID,
        mcp_server._EXTENSION_RELOAD_LABEL,
        mcp_server._EXTENSION_RELOAD_MESSAGE.format(version=version),
        status="FINISHED",
    )


async def _progress_middleware(
    context: ServerRequestContext, call_next: CallNext
) -> HandlerResult:
    """Keep checkout ownership until the final middleware record is archived."""
    from gitlab_security_mcp import workflow

    finalizing: dict[Path, Engine] = {}
    token = _FINALIZING_CHECKOUTS.set(finalizing)
    try:
        return await _deliver_progress(context, call_next)
    finally:
        _FINALIZING_CHECKOUTS.reset(token)
        for root, engine in finalizing.items():
            try:
                archive = engine.state.workflow.get("final_result", {}).get(
                    "log_archive", {}
                )
                if archive.get("status") in {"ARCHIVED", "NO_LOGS"}:
                    workflow.clear_checkpoint(root)
                    workflow.release_run(root)
            finally:
                engine._report_finalizing.clear()


async def _deliver_progress(
    context: ServerRequestContext[Any, Any], call_next: CallNext
) -> HandlerResult:
    """Deliver live text bars to the active MCP request without crossing checkouts."""
    from gitlab_security_mcp import server as mcp_server
    from gitlab_security_mcp.tool_commands import _failed

    if context.method == "tools/list":
        listed = await call_next(context)
        mcp_server.log_tool_catalog(listed)
        return listed
    if context.method != "tools/call":
        return await call_next(context)
    params = getattr(context, "params", None) or {}
    notice = await mcp_server.asyncio.to_thread(
        mcp_server._recovery_notice, params.get("name"), params.get("arguments")
    )
    if notice is not None:
        # An interrupted run needs the human's decision before any other tool runs.
        recovery = mcp_server.CallToolResult(
            content=[
                mcp_server.TextContent(
                    text=mcp_server.json.dumps(notice, ensure_ascii=False)
                )
            ],
            structured_content=notice,
        )
        mcp_server.log_ai_tokens(
            str(params.get("name") or "tools/call"),
            recovery,
            arguments=params.get("arguments"),
        )
        return recovery
    arguments = params.get("arguments")
    raw_root = arguments.get("repo_root") if isinstance(arguments, dict) else None
    root = raw_root if isinstance(raw_root, str) and raw_root else None
    with mcp_server._progress_console_lock:
        mcp_server._progress_calls += 1
        name = (getattr(context, "params", None) or {}).get("name")
        if name is not None and name not in {
            "get_run_status",
            "review_false_positives",
            "complete_security_run",
            "generate_local_report",
            "submit_false_positive_approvals",
        }:
            mcp_server._progress_console_enabled = True
    loop = mcp_server.asyncio.get_running_loop()
    editor_io = asyncio.Lock()
    editor_root: Path | None = None
    messages: asyncio.Queue[str] = mcp_server.asyncio.Queue(
        maxsize=mcp_server._MAX_QUEUED_PROGRESS_MESSAGES
    )
    transcript: deque[str] = mcp_server.deque(maxlen=mcp_server._TRANSCRIPT_LINES)
    delivered: deque[str] = mcp_server.deque(maxlen=mcp_server._TRANSCRIPT_LINES)
    progress_requested = (
        getattr(getattr(context, "meta", None), "progress_token", None) is not None
    )
    finished = mcp_server.threading.Event()
    editor_task = mcp_server.uuid4().hex
    latest = "Starting " + str(name or "MCP task")

    def editor_update(text: str, status: str = "RUNNING") -> None:
        """Resolve registered checkouts without constructing an engine for UI output."""
        from gitlab_security_mcp import server as mcp_server

        nonlocal editor_root
        if editor_root is None and root:
            editor_root = mcp_server.Path(root).expanduser().resolve()
        with mcp_server._registry_lock:
            selected = (
                mcp_server._engines.get(editor_root)
                if editor_root is not None
                else next(iter(mcp_server._engines.values()))
                if len(mcp_server._engines) == 1
                else None
            )
        if selected is not None and name != "get_run_status":
            editor_root = selected.repo_root
            if selected.state.workflow.get(
                mcp_server.workflow.OWNER_MANAGED
            ) and not mcp_server.workflow.owns_run(selected.repo_root):
                return
            mcp_server._editor_progress(
                selected.repo_root, editor_task, str(name), text, status=status
            )
            if status == "RUNNING":
                if not mcp_server._publish_audit_activity(selected):
                    mcp_server.workflow.activity(selected, text)

    def enqueue(text: str) -> None:
        """Keep the most recent updates if a client consumes notifications slowly."""
        from gitlab_security_mcp import server as mcp_server

        if finished.is_set():
            return
        line = text[: mcp_server._TRANSCRIPT_CHARS]
        if not transcript or transcript[-1] != line:
            transcript.append(line)
        if messages.full():
            messages.get_nowait()
            messages.task_done()
        messages.put_nowait(text)

    def publish(text: str) -> None:
        """Return promptly from a command reader, including during disk or console I/O."""
        if finished.is_set():
            return
        text = str(text)[: mcp_server._MAX_PROGRESS_TEXT]
        try:
            loop.call_soon_threadsafe(enqueue, text)
        except RuntimeError as exc:
            mcp_server.logger.warning(
                mcp_server._LOG_PROGRESS_LOOP_CLOSED, exc, exc_info=True
            )

    async def emit(text: str) -> None:
        """Update slow editor sinks off the event loop and off the pipe readers."""
        nonlocal latest
        latest = text

        def write() -> None:
            """Keep the editor and console updates in one worker operation."""
            editor_update(text)
            console = mcp_server._console_for_progress()
            if console is not None:
                console.write(text)

        async with editor_io:
            await mcp_server._report_worker(write)

    async def deliver() -> None:
        """Send monotonic notification sequence numbers with count-based text bars."""
        from gitlab_security_mcp import server as mcp_server

        sequence = 0
        while True:
            text = await messages.get()
            try:
                await emit(text)
                sequence += 1
                await context.session.report_progress(sequence, None, text)
                if progress_requested:
                    delivered.append(text[: mcp_server._TRANSCRIPT_CHARS])
            except (*mcp_server.PROGRESS_PUBLISH_FAILURES, mcp_server.MCPError):
                mcp_server.logger.warning(
                    mcp_server._LOG_PROGRESS_SEND_FAILED, exc_info=True
                )
            finally:
                messages.task_done()

    token = mcp_server.progress_sink.set(publish)
    sender = mcp_server.asyncio.create_task(deliver())

    async def pulse() -> None:
        """Keep silent tool calls visible without elapsed-time completion estimates."""
        from gitlab_security_mcp import server as mcp_server

        while True:
            await mcp_server.asyncio.sleep(mcp_server._BACKGROUND_HEARTBEAT_SECONDS)
            async with editor_io:
                await mcp_server._report_worker(editor_update, latest)

    ticker = mcp_server.asyncio.create_task(pulse())
    terminal = True
    tool_outcome = _FAILED_PROGRESS_STATUS
    result = None
    payload = None
    status = None
    try:
        result = await call_next(context)
        if (
            isinstance(result, dict)
            and "content" in result
            and result.get("resultType", "complete") == "complete"
        ):
            result = mcp_server.CallToolResult.model_validate(result)
        if isinstance(result, mcp_server.CallToolResult):
            mcp_server._compact_tool_text(result)
        payload = (
            result.structured_content
            if isinstance(result, mcp_server.CallToolResult)
            else result
        )
        status = payload.get("status", "") if isinstance(payload, dict) else ""
        failed_result = isinstance(payload, dict) and _failed(payload)
        if (
            isinstance(result, mcp_server.CallToolResult)
            and failed_result
            and not result.is_error
        ):
            # Structured failures must not look successful to the model.
            result.is_error = True
        ownership_blocked = status in (
            mcp_server.workflow.RUN_ACTIVE_ELSEWHERE,
            mcp_server.workflow.RUN_OWNER_LOCK_ERROR,
        )
        tool_outcome = (
            _FAILED_PROGRESS_STATUS
            if failed_result
            or ownership_blocked
            or (isinstance(result, mcp_server.CallToolResult) and result.is_error)
            else mcp_server._PROGRESS_FINISHED
        )
        terminal = (
            ownership_blocked
            or (isinstance(result, mcp_server.CallToolResult) and result.is_error)
            or (
                isinstance(status, str)
                and (
                    status in {mcp_server.REPORT_GENERATED, mcp_server._STATUS_ERROR}
                    or status.endswith(mcp_server._TERMINAL_STATUS_SUFFIXES)
                )
            )
        )
        if isinstance(payload, dict):
            if (
                status == _COMPLETED_WORKFLOW_STATUS
                and isinstance(summary := payload.get("message"), str)
                and summary
            ):
                latest = summary
            audit = payload.get("software_audit") or {}
            review = payload.get("false_positive_review") or {}
            if (
                audit.get("status") in mcp_server._AUDIT_PENDING
                or review.get("status") == "AWAITING_HUMAN"
            ):
                terminal = False
            if name == _AUDIT_REVIEW_TOOL and status in {
                "DONE",
                "NONE_SELECTED",
                "NO_FINDINGS",
                "AUDIT_REPORT_GENERATED",
            }:
                terminal = True
    except mcp_server.asyncio.CancelledError:
        tool_outcome = "CANCELLED"
        raise
    finally:
        ticker.cancel()
        with mcp_server.contextlib.suppress(mcp_server.asyncio.CancelledError):
            await ticker
        mcp_server.progress_sink.reset(token)
        try:
            async with mcp_server.asyncio.timeout(
                mcp_server._PROGRESS_DELIVERY_TIMEOUT_SECONDS
            ):
                await mcp_server.asyncio.sleep(0)
                await messages.join()
        except TimeoutError:
            mcp_server.logger.warning(
                mcp_server._LOG_PROGRESS_DELIVERY_TIMEOUT,
                exc_info=True,
            )
        finally:
            finished.set()
            sender.cancel()
            with mcp_server.contextlib.suppress(mcp_server.asyncio.CancelledError):
                await sender
            if status not in (
                mcp_server.workflow.RUN_ACTIVE_ELSEWHERE,
                mcp_server.workflow.RUN_OWNER_LOCK_ERROR,
            ):
                if (
                    status == _COMPLETED_WORKFLOW_STATUS
                    and isinstance(summary := payload.get("message"), str)
                    and summary
                ):
                    latest = summary
                await asyncio.to_thread(editor_update, latest, tool_outcome)
            console = mcp_server._finish_progress_call(terminal)
            if console is not None:
                await mcp_server.asyncio.to_thread(console.close)
    # The audit transcript repeats progress lines already in the chat.
    if transcript and name != _AUDIT_REVIEW_TOOL:
        completed_package_selection = (
            name == mcp_server._TOOL_SELECT_PACKAGE_VERSION
            and isinstance(payload, dict)
            and (
                payload.get("decision")
                or (
                    isinstance(status, str)
                    and status in mcp_server._PACKAGE_SELECTION_COMPLETED_STATUSES
                )
                or (
                    status == mcp_server._STATUS_RELEASE_REVIEW_REQUIRED
                    and isinstance(payload.get("catalog"), dict)
                )
            )
        )
        if progress_requested and tool_outcome == mcp_server._PROGRESS_FINISHED:
            output = [line for line in transcript if line not in delivered]
        elif (
            (
                name == mcp_server._TOOL_VERIFY_SECURITY_FINDING
                and isinstance(payload, dict)
                and payload.get("decision")
            )
            or completed_package_selection
            or (
                isinstance(status, str)
                and status in _SUMMARY_PROGRESS_BY_TOOL.get(name, ())
            )
        ) and tool_outcome == mcp_server._PROGRESS_FINISHED:
            output = [transcript[-1]]
        else:
            output = list(transcript)
        if output and isinstance(result, dict):
            result["progress_output"] = output
        elif output and isinstance(result, mcp_server.CallToolResult):
            if isinstance(result.structured_content, dict):
                result.structured_content["progress_output"] = output
            result.content.insert(
                0,
                mcp_server.TextContent(
                    text="## Execution Progress\n```text\n"
                    + "\n".join(output)
                    + "\n```"
                ),
            )
    if result is not None:
        usage_root = None
        if arguments is None or (isinstance(arguments, dict) and root is None):
            with mcp_server._registry_lock:
                if len(mcp_server._engines) == 1:
                    usage_root = next(iter(mcp_server._engines))
        mcp_server.log_ai_tokens(
            str(name or "tools/call"),
            result,
            arguments=arguments,
            usage_root=usage_root,
        )
        archive = payload.get("log_archive") if isinstance(payload, dict) else None
        if (
            status == _COMPLETED_WORKFLOW_STATUS
            and isinstance(archive, dict)
            and archive.get("status") == mcp_server._ARCHIVED_LOG_STATUS
        ):
            refreshed = await mcp_server._report_worker(
                mcp_server._refresh_final_tool_archive,
                root,
                archive,
            )
            payload["log_archive"] = refreshed
            if refreshed.get("status") == mcp_server._STATUS_ERROR:
                await mcp_server._report_worker(
                    editor_update, latest, _FAILED_PROGRESS_STATUS
                )
                if isinstance(result, mcp_server.CallToolResult):
                    result.is_error = True
                    result.content.append(
                        mcp_server.TextContent(
                            text=_FINAL_TOOL_ARCHIVE_ERROR.format(
                                refreshed.get("error")
                            )
                        )
                    )
    return result
