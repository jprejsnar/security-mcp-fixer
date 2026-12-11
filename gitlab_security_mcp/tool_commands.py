"""Closed command table for the synchronous MCP tools.

Each tool names the jobs it may run, the engine call, and its own follow-up.
The table is written in this module. Nothing loads it from an entry point.
Tools that await a human form stay in server.py.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from gitlab_security_mcp.workflow import (
    JOB_DOWNLOAD,
    JOB_FALSE_POSITIVES,
    JOB_PACKAGES,
    JOB_PRECHECKS,
    JOB_REPORT,
    JOB_SOURCE,
)

_BEFORE_PRECHECK_WINDOW = "precheck_window"
_BEFORE_CLAIM_RUN = "claim_run"
_BEFORE_VERIFY_DEPENDENCY = "verify_unassessed_dependency"
_CALL_ENGINE = "engine"
_CALL_APPROVED = "approved_fix"
_CALL_STATUS = "live_status"
_AFTER_PRECHECK_NEXT = "precheck_next"
_AFTER_PRECHECK_START = "precheck_start"
_AFTER_BRANCH = "branch_result"
_AFTER_LIST = "list_result"
_AFTER_PULL_FAILURE = "pull_failure"
_STATUS_PRECHECK_PASSED = "PRECHECK_PASSED"
_STATUS_FAILED_SUFFIX = "_FAILED"
_FAILED_RESULT_STATUSES = {"ERROR", "FAILED"}
_LOG_WORKFLOW_BLOCKED = "Workflow blocked status=%s checkout=%s reason=%s"
_STAGE_CONFIGURATION = "configuration"
_FINALIZING_PRECHECK = "Wait for the current run to finish archiving its evidence."
_NO_CHANGES_ATTEMPTED = "no_changes_attempted"
_TOOL_CREATE_SECURITY_BRANCH = "create_security_branch"
_TOOL_QUALIFY_PACKAGE_UPDATE = "qualify_package_update"
_TOOL_APPLY_MINIMAL_FIX = "apply_minimal_fix"
_TOOL_GENERATE_AAA_TEST = "generate_aaa_test"
_TOOL_RUN_VALIDATION_MATRIX = "run_validation_matrix"
_TOOL_GET_RUN_STATUS = "get_run_status"
_TOOL_FAILURE_ACTION = (
    "Call the tool with repo_root=<absolute application checkout path>. "
    "Each checkout keeps its own run. Check server stderr for diagnostic details."
)


@dataclass(frozen=True)
class ToolCommand:
    """One synchronous tool: its job gate, call, and the follow-up only it runs."""

    name: str
    jobs: tuple[str, ...]
    before: tuple[str, ...]
    call: str
    after: tuple[str, ...]


def dispatch_tool(
    tool_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    repo_root: str | None,
) -> dict[str, Any]:
    """Resolve the checkout, run one command, and keep its follow-up with it."""
    from gitlab_security_mcp import server as mcp_server

    selected = None
    try:
        selected = mcp_server._engine_for(repo_root)
        command = _table(mcp_server)[tool_name]
        if command.call == _CALL_STATUS:
            return mcp_server._live_run_status(selected, **kwargs)
        if command.after:
            with selected._tool_access():
                return _execute(mcp_server, selected, command, args, kwargs)
        return _execute(mcp_server, selected, command, args, kwargs)
    except Exception as exc:
        mcp_server.logger.exception(mcp_server._LOG_TOOL_FAILED, tool_name)
        mcp_server._log_run_receipt(
            mcp_server._STATUS_ERROR,
            selected.state.workflow if selected is not None else None,
        )
        return {
            "status": mcp_server._STATUS_ERROR,
            "stage": _STAGE_CONFIGURATION if selected is None else tool_name,
            "error": str(exc),
            "repo_root": str(selected.repo_root) if selected is not None else None,
            "server_cwd": os.getcwd(),
            "action": _TOOL_FAILURE_ACTION,
        }


def _execute(mcp_server, selected, command: ToolCommand, args, kwargs) -> dict:
    """Keep job gates and transitions inside the same transaction as the command."""
    if command.jobs and (blocked := _workflow().require(selected, *command.jobs)):
        return blocked
    for step in command.before:
        early = _BEFORE[step](mcp_server, selected, args)
        if early is not None:
            return early
    if command.call == _CALL_APPROVED:
        return selected.run_approved_fix(command.name, *args, **kwargs)
    result = getattr(selected, command.name)(*args, **kwargs)
    for step in command.after:
        result = _AFTER[step](mcp_server, selected, result)
    return result


def _workflow():
    """Import workflow at call time so this module never loads the server."""
    from gitlab_security_mcp import workflow

    return workflow


def _table(mcp_server: Any) -> dict[str, ToolCommand]:
    """Return the closed tool table keyed by the server's tool names."""
    prechecks = mcp_server._TOOL_RUN_PRECHECKS
    pull = mcp_server._TOOL_PULL_MAIN_TWICE
    listing = mcp_server._TOOL_LIST_SECURITY_FINDINGS
    verify = mcp_server._TOOL_VERIFY_SECURITY_FINDING
    select_version = mcp_server._TOOL_SELECT_PACKAGE_VERSION
    commands = (
        ToolCommand(
            prechecks,
            (),
            (_BEFORE_PRECHECK_WINDOW, _BEFORE_CLAIM_RUN),
            _CALL_ENGINE,
            (_AFTER_PRECHECK_NEXT, _AFTER_PRECHECK_START),
        ),
        ToolCommand(
            pull,
            (JOB_PRECHECKS,),
            (),
            _CALL_ENGINE,
            (_AFTER_PRECHECK_NEXT, _AFTER_PULL_FAILURE),
        ),
        ToolCommand(
            _TOOL_CREATE_SECURITY_BRANCH,
            (JOB_PRECHECKS,),
            (),
            _CALL_ENGINE,
            (_AFTER_BRANCH,),
        ),
        ToolCommand(listing, (JOB_DOWNLOAD,), (), _CALL_ENGINE, (_AFTER_LIST,)),
        ToolCommand(
            verify,
            (JOB_PACKAGES, JOB_FALSE_POSITIVES),
            (),
            _CALL_ENGINE,
            (),
        ),
        ToolCommand(
            select_version,
            (JOB_PACKAGES,),
            (_BEFORE_VERIFY_DEPENDENCY,),
            _CALL_ENGINE,
            (),
        ),
        ToolCommand(
            _TOOL_QUALIFY_PACKAGE_UPDATE,
            (JOB_PACKAGES,),
            (),
            _CALL_APPROVED,
            (),
        ),
        ToolCommand(
            _TOOL_APPLY_MINIMAL_FIX,
            (JOB_PACKAGES, JOB_SOURCE),
            (),
            _CALL_APPROVED,
            (),
        ),
        ToolCommand(
            _TOOL_GENERATE_AAA_TEST,
            (JOB_SOURCE,),
            (),
            _CALL_APPROVED,
            (),
        ),
        ToolCommand(
            _TOOL_RUN_VALIDATION_MATRIX,
            (JOB_PACKAGES, JOB_SOURCE),
            (),
            _CALL_APPROVED,
            (),
        ),
        ToolCommand(_TOOL_GET_RUN_STATUS, (), (), _CALL_STATUS, ()),
        ToolCommand(mcp_server._TOOL_GENERATE_LOCAL_REPORT, (), (), _CALL_ENGINE, ()),
    )
    return {command.name: command for command in commands}


def _block(mcp_server: Any, selected: Any, result: dict[str, Any]) -> None:
    """Record a failed precheck, pull, branch, or listing on the open workflow."""
    selected.state.workflow["blocked"] = (
        result.get("reason") or result.get("error") or result["status"]
    )
    mcp_server.logger.warning(
        _LOG_WORKFLOW_BLOCKED,
        result["status"],
        selected.repo_root,
        selected.state.workflow["blocked"],
    )
    selected._remember()
    mcp_server._log_run_receipt(result["status"], selected.state.workflow)


def _failed(result: dict[str, Any]) -> bool:
    """Report whether this tool result is the error the workflow records."""
    status = result.get("status")
    return isinstance(status, str) and (
        status in _FAILED_RESULT_STATUSES or status.endswith(_STATUS_FAILED_SUFFIX)
    )


def _precheck_window(mcp_server: Any, selected: Any, args: tuple[Any, ...]):
    """Reject a precheck that is not the open job or the final report."""
    del args
    if selected._report_finalizing.is_set():
        return {
            "status": mcp_server._STATUS_REMEDIATION_RUNNING,
            "message": _FINALIZING_PRECHECK,
            _NO_CHANGES_ATTEMPTED: True,
        }
    if selected.state.workflow and selected.state.workflow["current"] not in {
        JOB_PRECHECKS,
        JOB_REPORT,
    }:
        return _workflow().require(selected, JOB_PRECHECKS, JOB_REPORT)
    return None


def _claim_run(mcp_server: Any, selected: Any, args: tuple[Any, ...]):
    """Claim the Git-directory owner lock before the precheck result is stored."""
    del args
    blocker = _workflow().claim_run(selected.repo_root, selected.git)
    if blocker:
        mcp_server._log_run_receipt(blocker["status"], selected.state.workflow)
        return {**blocker, _NO_CHANGES_ATTEMPTED: True}
    return None


def _verify_dependency(mcp_server: Any, selected: Any, args: tuple[Any, ...]):
    """Verify an unassessed dependency before its release catalog is read."""
    finding_id = args[0]
    with selected._lock:
        finding = selected._finding(finding_id)
        needs_verification = (
            finding is not None
            and finding.get("category") == mcp_server._CATEGORY_DEPENDENCY_SCANNING
            and finding_id not in selected.state.decisions
        )
    if not needs_verification:
        return None
    assessment = selected.verify_security_finding(finding_id, _only_if_unassessed=True)
    if assessment.get("status") == mcp_server._STATUS_ERROR:
        return assessment
    if assessment.get("decision") != mcp_server._DECISION_CHANGE_REQUIRED:
        return {
            **assessment,
            "status": assessment["decision"],
            "next_tool": mcp_server._TOOL_SELECT_SECURITY_FIXES,
        }
    return None


def _precheck_next(mcp_server: Any, selected: Any, result: dict[str, Any]):
    """Attach the next precheck tool when this result names one."""
    del mcp_server, selected
    next_step = _workflow().precheck_next_tool(result.get("status", ""))
    if next_step is not None:
        result["next_tool"] = next_step
    return result


def _precheck_start(mcp_server: Any, selected: Any, result: dict[str, Any]):
    """Open the seven-job workflow after a precheck that is not already running."""
    if result["status"] == mcp_server._STATUS_REMEDIATION_RUNNING:
        return result
    _workflow().start(selected)
    if result["status"] != _STATUS_PRECHECK_PASSED:
        _block(mcp_server, selected, result)
        _workflow().activity(
            selected, selected.state.workflow["blocked"], status="FAILED"
        )
    return result


def _branch_result(mcp_server: Any, selected: Any, result: dict[str, Any]):
    """Advance after the branch is created, or record a branch failure."""
    if not selected.state.workflow:
        return result
    if result["status"] == mcp_server._STATUS_BRANCH_CREATED:
        _workflow().advance(selected)
        result["next_tool"] = mcp_server._TOOL_LIST_SECURITY_FINDINGS
    elif _failed(result):
        _block(mcp_server, selected, result)
    return result


def _list_result(mcp_server: Any, selected: Any, result: dict[str, Any]):
    """Advance and index a downloaded report, or record a listing failure."""
    if not selected.state.workflow:
        return result
    if result["status"] == mcp_server._STATUS_OK:
        _workflow().advance(selected)
        return {
            **mcp_server._index_listed_findings(result),
            "repo_root": str(selected.repo_root),
            "next_tool": mcp_server._TOOL_SELECT_SECURITY_FIXES,
        }
    if _failed(result):
        _block(mcp_server, selected, result)
    return result


def _pull_failure(mcp_server: Any, selected: Any, result: dict[str, Any]):
    """Record a failed second pull without advancing the job."""
    if selected.state.workflow and _failed(result):
        _block(mcp_server, selected, result)
    return result


_BEFORE = {
    _BEFORE_PRECHECK_WINDOW: _precheck_window,
    _BEFORE_CLAIM_RUN: _claim_run,
    _BEFORE_VERIFY_DEPENDENCY: _verify_dependency,
}
_AFTER = {
    _AFTER_PRECHECK_NEXT: _precheck_next,
    _AFTER_PRECHECK_START: _precheck_start,
    _AFTER_BRANCH: _branch_result,
    _AFTER_LIST: _list_result,
    _AFTER_PULL_FAILURE: _pull_failure,
}
