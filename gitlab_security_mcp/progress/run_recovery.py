"""Interrupted-run notice and the continue or abort decision.

Checkpoint restore and abort stay in workflow.py. These functions are the
server's notice and desktop prompt beside that recovery.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def _resolve_recovery(
    repo_root: str | None, action: str, source: str | None = None
) -> dict[str, Any]:
    """Apply the human's continue or abort decision to one checkout."""
    from gitlab_security_mcp import server as mcp_server

    if source is None:
        source = mcp_server._SOURCE_TOOL
    if action not in mcp_server._RECOVERY_ACTIONS:
        raise ValueError(mcp_server._RAISE_UNKNOWN_RECOVERY_ACTION)
    selected = mcp_server._engine_for(repo_root)
    with mcp_server._resume_notices_lock:
        mcp_server._resume_notices.pop(selected.repo_root, None)
    notice = mcp_server.workflow.interrupted_run(selected.repo_root)
    if notice is None:
        result = {
            **mcp_server._NO_INTERRUPTED_RUN,
            "repo_root": str(selected.repo_root),
        }
    elif notice["status"] != mcp_server.workflow.PRIOR_RUN_INTERRUPTED:
        result = notice
    elif action == "continue":
        result = mcp_server.workflow.resume_run(selected)
    else:
        result = mcp_server.workflow.abort_run(selected)
    mcp_server.logger.info(
        mcp_server._LOG_RECOVERY_DECISION,
        selected.repo_root,
        source,
        action,
        result["status"],
    )
    return result


def _recovery_root(arguments: object) -> Path | None:
    """Name the checkout a tool call targets, without creating an engine."""
    from gitlab_security_mcp import server as mcp_server

    root = arguments.get("repo_root") if isinstance(arguments, dict) else None
    if isinstance(root, str) and root and "${" not in root:
        return mcp_server.Path(root).expanduser().resolve()
    with mcp_server._registry_lock:
        if len(mcp_server._engines) == 1:
            return next(iter(mcp_server._engines))
        if mcp_server._engines:
            return None
    return mcp_server._workspace_checkout()


def _recovery_notice(name: object, arguments: object) -> dict[str, Any] | None:
    """Return a decision the AI must act on before this tool runs, if any.

    A failure of this check is logged and lets the tool run, so recovery can
    never block normal work.
    """
    from gitlab_security_mcp import server as mcp_server

    if name in mcp_server._RECOVERY_EXEMPT_TOOLS:
        return None
    try:
        root = mcp_server._recovery_root(arguments)
        if root is None:
            return None
        with mcp_server._resume_notices_lock:
            notice = mcp_server._resume_notices.pop(root, None)
        if (
            notice is not None
            and notice["status"] == mcp_server.workflow.PRIOR_RUN_INTERRUPTED
        ):
            mcp_server.logger.info(
                mcp_server._LOG_RECOVERY_NOTICE_DELIVERED, root, name
            )
            return notice
        notice = mcp_server.workflow.interrupted_run(root)
    except (OSError, ValueError, RuntimeError) as exc:
        mcp_server.log_unexpected(exc, mcp_server._RECOVERY_CHECK.format(name))
        return None
    if notice is not None:
        mcp_server.logger.info(mcp_server._LOG_RECOVERY_HELD_TOOL, name, root)
    return notice


def _offer_recovery_window() -> None:
    """Ask in a native window, at server start, about an interrupted run here.

    Runs on a daemon thread so the MCP handshake is never blocked. Without a
    Windows desktop the AI asks on the next request instead.
    """
    from gitlab_security_mcp import server as mcp_server

    root = mcp_server._workspace_checkout()
    try:
        if root is None or not mcp_server.desktop_approval.available():
            return
        info = mcp_server.workflow.interrupted_run(root)
        if info is None or info["status"] != mcp_server.workflow.PRIOR_RUN_INTERRUPTED:
            return
        choices = [
            choice
            for choice in mcp_server._RECOVERY_CHOICES
            if info["resumable"] or choice["id"] != "continue"
        ]
        action = mcp_server.desktop_approval.ask_choice(
            mcp_server._RECOVERY_WINDOW_TITLE,
            mcp_server._RECOVERY_WINDOW_MESSAGE.format(
                root=root, job=info["interrupted_job"], label=info["job"]
            ),
            choices,
        )
        if action not in mcp_server._RECOVERY_ACTIONS:
            mcp_server.logger.info(
                mcp_server._LOG_RECOVERY_WINDOW_DEFERRED, root, action
            )
            return
        result = mcp_server._resolve_recovery(
            str(root), action, mcp_server._SOURCE_WINDOW
        )
        if result["status"] == "RUN_RESUMED":
            with mcp_server._resume_notices_lock:
                mcp_server._resume_notices[root] = result
    except Exception:
        mcp_server.logger.exception(mcp_server._LOG_RECOVERY_WINDOW_FAILED, root)
