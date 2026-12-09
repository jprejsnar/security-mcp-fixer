"""Human forms and desktop windows for fix selection, false-positive approval, and audit consent.

Runtime names that stay on the MCP server are read from that module so a patch of the server global still applies.
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from mcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
    ElicitationResult,
    render_elicitation_schema,
)
from mcp.server.mcpserver import Context
from mcp.types import (
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitResult,
    InputRequiredResult,
)
from pydantic import BaseModel, Field, create_model

from gitlab_security_mcp.approval import windows as desktop_approval
from gitlab_security_mcp.dependencies.versions import is_major_upgrade
from gitlab_security_mcp.engine import Engine
from gitlab_security_mcp.session.fix_selection import PACKAGE_SHORTLISTED
from gitlab_security_mcp.state import RunState

_MODERN_ELICITATION_PROTOCOL = "2026-07-28"
_FORM_FIX_SELECTION = "fix_selection"
_FORM_FALSE_POSITIVE = "false_positive_approval"
_FORM_AUDIT_CONSENT = "audit_consent"
_FORM_AUDIT_CHOICE = "audit_choice"
_FORM_AUDIT_ITEMS = "audit_items"
_LEGACY_FORM_REQUEST = "legacy"
_SHORTLIST_DIALOG_MESSAGE = (
    "Choose which package updates the host should review. All boxes start unchecked. "
    "This does not authorize edits. After review, eligible choices will appear in a "
    "separate approval window. Cancel or leave all boxes unchecked to skip package updates."
)
_SHORTLIST_SUBMIT_LABEL = "Review checked packages"
_SHORTLIST_OPEN_MESSAGE = (
    "The Windows package shortlist is open without timeout. No edits are authorized."
)
_NO_SHORTLISTED_PACKAGES = "The human did not shortlist any package updates."
_LOG_PACKAGE_SHORTLIST = "Desktop package shortlist finished: %s; %s shortlisted."
_MAJOR_UPDATE_WARNING_LABEL = "SEVERE WARNING: MAJOR UPDATE"
_MAJOR_UPDATE_WARNING = (
    "Major-version change. After the update, you must rebuild production code "
    "and all unit-test projects and rerun the full existing unit-test suite. "
    "Do not keep or merge the update unless both builds succeed and every unit "
    "test passes. Automated package validation does not run those tests."
)
_MAJOR_UPDATE_REVIEW = "API/caller compatibility review is still required."


def _checkbox_model(name: str, candidates: list[dict], text) -> type[BaseModel]:
    """Build one unchecked box per finding. ``text`` returns its title and description."""
    from gitlab_security_mcp import server as mcp_server

    fields = {}
    for index, item in enumerate(candidates):
        title, description = text(item)
        fields[f"finding_{index}"] = (
            bool,
            mcp_server.Field(
                default=False, strict=True, title=title, description=description
            ),
        )
    return create_model(name, **fields)


def _checked(candidates: list[dict], values: dict) -> list[dict]:
    """Return the findings whose boxes were explicitly checked."""
    return [
        item
        for index, item in enumerate(candidates)
        if values.get(f"finding_{index}") is True
    ]


def _form_supported(ctx: Context) -> bool:
    """Return whether this host can display an MCP checkbox form."""
    capabilities = ctx.session.client_capabilities
    if capabilities is None or capabilities.elicitation is None:
        return False
    elicitation = capabilities.elicitation
    return elicitation.form is not None or not elicitation.model_dump(exclude_none=True)


def _modern_protocol(ctx: Context) -> bool:
    """Return whether this connection refuses the server-request back-channel."""
    try:
        protocol = ctx.protocol_version
    except AttributeError:
        return False
    return isinstance(protocol, str) and protocol >= _MODERN_ELICITATION_PROTOCOL


def _bound_form_request(ctx: Context, stored: dict, slot: str) -> str | None:
    """Return the live modern request id, or None when a new form must open."""
    from gitlab_security_mcp import server as mcp_server

    if not _modern_protocol(ctx):
        return None
    state = ctx.request_state
    if not isinstance(state, str):
        return None
    if stored.get("form_request_id") != state or stored.get("form_slot") != slot:
        raise ValueError(mcp_server._RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH)
    return state


def _minted_form(ctx: Context, slot: str) -> tuple[str, dict[str, str]]:
    """Return a new form request id and the fields that bind the next response.

    An empty field mapping is the legacy elicitation back-channel. A modern
    host gets a request id and slot stored on the pending decision.
    """
    from gitlab_security_mcp import server as mcp_server

    if not _modern_protocol(ctx):
        return _LEGACY_FORM_REQUEST, {}
    request_id = mcp_server.uuid4().hex
    return request_id, {"form_request_id": request_id, "form_slot": slot}


async def _fix_form_response(
    ctx: Context,
    message: str,
    schema: type[BaseModel],
    request_id: str,
    slot: str = _FORM_FIX_SELECTION,
) -> ElicitationResult[BaseModel] | InputRequiredResult:
    """Use modern input rounds or the legacy back-channel without AI consent inputs."""
    from gitlab_security_mcp import server as mcp_server

    if not _modern_protocol(ctx):
        return await ctx.elicit(message, schema)
    if ctx.input_responses is None:
        return mcp_server.InputRequiredResult(
            input_requests={
                slot: ElicitRequest(
                    params=ElicitRequestFormParams(
                        message=message,
                        requested_schema=render_elicitation_schema(schema),
                    )
                )
            },
            request_state=request_id,
        )
    if (
        ctx.request_state != request_id
        or set(ctx.input_responses) != {slot}
        or not isinstance(response := ctx.input_responses[slot], ElicitResult)
    ):
        raise ValueError(
            mcp_server._RAISE_THE_HUMAN_FIX_SELECTION_RESPONSE_DOES_NOT_MATCH
            if slot == _FORM_FIX_SELECTION
            else mcp_server._RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH
        )
    if response.action == "accept":
        return AcceptedElicitation(data=schema.model_validate(response.content))
    if response.action == "decline":
        return DeclinedElicitation()
    return CancelledElicitation()


def _fix_choice_text(item: dict) -> tuple[str, str]:
    """Present decision facts without exposing Python dictionaries as form text."""
    from gitlab_security_mcp import server as mcp_server

    plan = item["proposed_fix"]
    location = item["location"]
    path = (
        location.get("file")
        or location.get("path")
        or location.get("image")
        or "Not provided"
    )
    line = location.get("start_line") or location.get("line")
    where = f"{path}:{line}" if line else str(path)
    scope = ", ".join(str(path) for path in plan.get("files") or []) or where
    title = f"{str(item.get('severity') or 'unknown').upper()} | {item.get('title') or item['id']}"
    facts = [f"Finding: {item['id']}", f"Location: {where}"]
    if mcp_server.CONTAINER_PACKAGE_IDENTITY in item.get("identity", {}):
        current = item.get("current_version") or "Not established"
        target = plan.get("target") or mcp_server._CONTAINER_TARGET_UNCONFIRMED
        title += (
            f" | {plan['package']}: {current} -> {target} | "
            f"{mcp_server._CONTAINER_CNA_CHOICE_WARNING}"
        )
        facts.extend(
            [
                f"Distribution: {location.get('operatingSystem')}",
                f"Change: {plan.get('description')}",
                mcp_server._CONTAINER_CHOICE_GUIDANCE,
            ]
        )
    elif plan.get("package") and plan.get("target"):
        current = item.get("current_version") or "Not established"
        title += f" | {plan['package']}: {current} -> {plan['target']}"
        major = plan.get("major_upgrade") or is_major_upgrade(
            item.get("current_version"), plan["target"]
        )
        if major:
            title = f"{_MAJOR_UPDATE_WARNING_LABEL} | {title}"
            facts[:0] = [
                f"{_MAJOR_UPDATE_WARNING_LABEL}: {_MAJOR_UPDATE_WARNING}",
                _MAJOR_UPDATE_REVIEW,
            ]
        facts.extend(
            [
                f"Package: {plan['package']} ({plan.get('ecosystem') or 'unknown ecosystem'})",
                f"Current version: {current} ({item['current_version_source']})",
                f"Proposed version: {plan['target']}",
                f"Change: {plan.get('description') or plan.get('strategy') or 'Version update'}",
                f"Scope: {scope}",
                "Keep only if production builds, resolution and test-free policy checks pass; unit/integration tests are disabled. "
                "Isolate and revert offending updates; retain passing updates. Do not adapt source or tests to force acceptance.",
            ]
        )
        if not major:
            facts.append(
                "Risk: Compatibility and license review still required; a version number alone does not prove safety."
            )
        warning = (plan.get("release_selection") or {}).get("advisory_warning")
        if warning:
            facts.append(warning)
    else:
        facts.extend(
            [
                f"Proposed code change: {plan.get('description') or 'No verified edit plan yet; source review or local reproduction is still required.'}",
                f"Scope: {scope}",
                "Approve a scoped, evidence-backed security fix for this issue only. "
                "An annotation must enforce security, not suppress a warning. No invented fixes, major rewrites or API adaptations.",
            ]
        )
    facts.append(
        f"Why address this: {item.get('reason') or 'Assessment details are not established.'}"
    )
    return title, "\n".join(facts)


async def _resume_desktop_workflow(
    ctx: Context, selected: Engine, owner_state: RunState
) -> None:
    """Consume native completion handoffs without waiting for another host request."""
    from gitlab_security_mcp import server as mcp_server

    if selected.state is not owner_state:
        raise RuntimeError(
            mcp_server._RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN
        )
    completion = await mcp_server.complete_security_run(ctx, str(selected.repo_root))
    if isinstance(completion, mcp_server.InputRequiredResult):
        mcp_server.logger.warning(mcp_server._LOG_MODERN_FORM_HAS_NO_BACKGROUND_CHANNEL)
        return
    if selected.state is not owner_state:
        raise RuntimeError(
            mcp_server._RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN
        )
    if (
        completion.structured_content
        and completion.structured_content.get("status") == "SOURCE_SELECTION_REQUIRED"
    ):
        selection = await mcp_server.select_security_fixes(ctx, str(selected.repo_root))
        if selected.state is not owner_state:
            raise RuntimeError(
                mcp_server._RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN
            )
        if (
            isinstance(selection, dict)
            and selection.get("status") == "SKIPPED"
            and owner_state.workflow.get("current") == mcp_server.JOB_SOURCE
        ):
            await mcp_server.complete_security_run(ctx, str(selected.repo_root))


async def _finish_desktop_fix_selection(
    ctx: Context,
    selected: Engine,
    request_id: str,
    candidates: list[dict],
    schema: type[BaseModel],
    dialog: desktop_approval.DesktopApproval,
    started: asyncio.Event,
    prepared: dict,
) -> None:
    """Execute reviewed package and configuration choices after physical approval."""
    from gitlab_security_mcp import server as mcp_server

    closed = False
    work = None
    owner_state = selected.state
    cancelled = mcp_server.threading.Event()
    try:
        started.set()
        response = await dialog.wait()
        await dialog.close()
        closed = True
        values = (
            schema.model_validate(response.get("content")).model_dump()
            if response["action"] == "accept"
            else {}
        )
        chosen = _checked(candidates, values)
        if prepared.get("status") == mcp_server._STATUS_PACKAGE_REVIEW_REQUIRED:
            ids = [item["id"] for item in chosen]
            result = await mcp_server.asyncio.to_thread(
                selected.record_fix_selection,
                candidates,
                ids,
                PACKAGE_SHORTLISTED if ids else "SKIPPED",
                "" if ids else _NO_SHORTLISTED_PACKAGES,
                request_id=request_id,
                presentation="WINDOWS_DIALOG",
                package_review_request=(
                    mcp_server._package_review_handoff(selected, prepared, ids)
                    if ids
                    else None
                ),
            )
            mcp_server.logger.info(
                _LOG_PACKAGE_SHORTLIST,
                result["status"],
                len(ids) if result["status"] == PACKAGE_SHORTLISTED else 0,
            )
            if result["status"] == "SKIPPED":
                await mcp_server._resume_desktop_workflow(ctx, selected, owner_state)
            return
        if any(
            prepared["reviews"].get(item["id"], {}).get("blocked_reason")
            for item in chosen
        ):
            raise ValueError(
                mcp_server._RAISE_A_BLOCKED_UPDATE_CANNOT_BE_SELECTED_OBTAIN_A
            )
        ids = [item["id"] for item in chosen]
        result = await mcp_server.asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            ids,
            "APPROVED" if ids else "SKIPPED",
            "" if ids else "The human did not approve any code fixes.",
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
        mcp_server.logger.info(
            mcp_server._LOG_FIX_SELECTION_FINISHED,
            result["status"],
            len(result.get("selected_ids", [])),
        )
        if result["status"] == "SKIPPED":
            await mcp_server._resume_desktop_workflow(ctx, selected, owner_state)
        if result["status"] == "APPROVED" and result.get("server_execution_queued"):
            work = mcp_server.asyncio.create_task(
                mcp_server.asyncio.to_thread(
                    selected.execute_selected_package_updates,
                    request_id,
                    prepared["reviews"],
                    prepared["tree"],
                    cancelled,
                ),
            )
            execution = await mcp_server.asyncio.shield(work)
            mcp_server.logger.info(
                mcp_server._LOG_PACKAGE_EXECUTION_FINISHED, execution["status"]
            )
            if (
                selected.state is owner_state
                and selected.state.fix_selection.get("request_id") == request_id
                and (execution.get("finish_run") is True or owner_state.workflow)
            ):
                await mcp_server._resume_desktop_workflow(ctx, selected, owner_state)
        elif result["status"] == "APPROVED" and owner_state.workflow:
            await mcp_server._resume_desktop_workflow(ctx, selected, owner_state)
    except mcp_server.asyncio.CancelledError:
        if work is not None:
            cancelled.set()
            await work
        await mcp_server.asyncio.shield(
            mcp_server.asyncio.to_thread(
                selected.record_fix_selection,
                candidates,
                [],
                "UNAVAILABLE",
                "The server stopped before a human response. No edits were authorized.",
                request_id=request_id,
                presentation="WINDOWS_DIALOG",
            )
        )
        raise
    except Exception as exc:
        mcp_server.logger.exception(
            mcp_server._LOG_FIX_SELECTION_FAILED,
            selected.repo_root,
            request_id,
        )
        await mcp_server.asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "INVALID",
            str(exc),
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
    finally:
        if not closed:
            await dialog.close()


def _native_selection_handoff(
    result: dict[str, Any], selected: Engine
) -> dict[str, Any]:
    """Keep ordered native selection attached to its eventual host-owned work."""
    from gitlab_security_mcp import server as mcp_server

    if result.get("status") != "AWAITING_HUMAN" or not selected.state.workflow:
        return result
    return {
        **result,
        "repo_root": str(selected.repo_root),
        "next_tool": mcp_server._NATIVE_SELECTION_HANDOFF_TOOL,
        "message": f"{result.get('message') or ''} {mcp_server._NATIVE_SELECTION_HANDOFF_MESSAGE}".strip(),
    }


async def _open_fix_selection(
    ctx: Context,
    selected: Engine,
    candidates: list[dict],
    schema: type[BaseModel],
    prepared: dict,
) -> dict:
    """Reserve one owned Windows window and return before the human finishes reading."""
    from gitlab_security_mcp import server as mcp_server

    pending = await mcp_server.asyncio.to_thread(
        selected.record_fix_selection,
        candidates,
        [],
        "REQUESTED",
        presentation="WINDOWS_DIALOG",
        guardrails=prepared.get("guardrails"),
    )
    if pending.get("created") is not True:
        return pending
    request_id = pending["request_id"]
    dialog = None
    task = None
    started = mcp_server.asyncio.Event()
    shortlisting = prepared.get("status") == mcp_server._STATUS_PACKAGE_REVIEW_REQUIRED
    try:
        properties = schema.model_json_schema()["properties"]
        for index, item in enumerate(candidates):
            field = properties[f"finding_{index}"]
            warnings = prepared.get("warnings", {}).get(item["id"], [])
            if warnings:
                field["description"] = (
                    "\n".join(warnings) + "\n\n" + field["description"]
                )
            blocked = prepared["reviews"].get(item["id"], {}).get("blocked_reason")
            if blocked:
                field["enabled"] = False
                field["title"] = "BLOCKED | " + field["title"]
                field["description"] = (
                    f"No automatic update: {blocked}\n\n" + field["description"]
                )
            elif (
                prepared["reviews"].get(item["id"], {}).get("validation_mode")
                == "build_only"
            ):
                review = prepared["reviews"][item["id"]]
                field["title"] = "BUILD-ONLY TRIAL | " + field["title"]
                field["description"] = (
                    "Compatibility is not proven. Retain only after production build and exact-version resolution pass; runtime/test compatibility remains unverified.\n"
                    + review["compatibility_limitations"]
                    + "\n\n"
                    + field["description"]
                )
            field["summary"] = field["description"]
        dialog = await mcp_server.desktop_approval.open_dialog(
            f"Repository: {selected.repo_root}\r\n"
            + (
                f"Job {mcp_server.JOB_PACKAGES}/{mcp_server.JOB_COUNT} - PACKAGE UPDATES ONLY (frontend and backend). Source fixes have a separate later selection.\r\n"
                if selected.state.workflow.get("current") == mcp_server.JOB_PACKAGES
                else f"Job {mcp_server.JOB_SOURCE}/{mcp_server.JOB_COUNT} - SOURCE/CONFIG FIXES ONLY. Package selection and false-positive review are finished.\r\n"
                if selected.state.workflow.get("current") == mcp_server.JOB_SOURCE
                else ""
            )
            + (
                _SHORTLIST_DIALOG_MESSAGE
                if shortlisting
                else "Select only the package updates or scoped code fixes you authorize. All boxes start unchecked. "
                "Review current/proposed versions, file scope, risk and acceptance requirements. "
                "There is no selection deadline. Cancel or close authorizes nothing. "
                "After submission, the server applies checked package updates and documented Dockerfile, nginx or GitLab CI line fixes, "
                "then runs production builds/dependency checks, never unit/integration tests. "
                "Keep the server running; no second continue request is needed for these. Other source-code fixes still require your IDE agent."
            ),
            properties,
            title=(
                "GitLab security: choose package updates"
                if selected.state.workflow.get("current") == mcp_server.JOB_PACKAGES
                else "GitLab security: choose source fixes"
                if selected.state.workflow.get("current") == mcp_server.JOB_SOURCE
                else "GitLab security: choose updates and code fixes"
            ),
            detail_header="Proposed change and decision details",
            submit_label=_SHORTLIST_SUBMIT_LABEL
            if shortlisting
            else "Approve checked fixes",
        )
        result = await mcp_server.asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "AWAITING_HUMAN",
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
        if result["status"] != "AWAITING_HUMAN":
            return result
        task = mcp_server.desktop_approval.start_owned_task(
            mcp_server._desktop_fix_selection_tasks,
            selected.repo_root,
            request_id,
            _finish_desktop_fix_selection(
                ctx, selected, request_id, candidates, schema, dialog, started, prepared
            ),
        )
        await started.wait()
        return {
            **result,
            "blocked_updates": [
                {
                    "finding_id": item["id"],
                    "reason": prepared["reviews"][item["id"]]["blocked_reason"],
                }
                for item in candidates
                if prepared["reviews"].get(item["id"], {}).get("blocked_reason")
            ],
            "message": _SHORTLIST_OPEN_MESSAGE
            if shortlisting
            else "- Windows selection is open without timeout; this call is complete. Keep MCP running. "
            "Do not poll, reopen selection, start fixes or complete the run.\n"
            "- After submission the server qualifies, edits and validates checked packages; applies and validates "
            "checked documented Dockerfile, nginx or GitLab CI line fixes; saves reports and offers separate false-positive approvals.\n"
            "- The IDE agent handles other checked source fixes.",
        }
    except mcp_server.asyncio.CancelledError:
        if task is not None:
            task.cancel()
            with mcp_server.contextlib.suppress(mcp_server.asyncio.CancelledError):
                await task
        await mcp_server.asyncio.shield(
            mcp_server.asyncio.to_thread(
                selected.record_fix_selection,
                candidates,
                [],
                "UNAVAILABLE",
                "The host interrupted window startup. No edits were authorized.",
                request_id=request_id,
                presentation="WINDOWS_DIALOG",
            )
        )
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        mcp_server.logger.warning(
            mcp_server._LOG_FIX_WINDOW_UNAVAILABLE, exc, exc_info=True
        )
        return await mcp_server.asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "UNAVAILABLE",
            str(exc),
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
    finally:
        if dialog is not None and not started.is_set():
            await dialog.close()


async def _approval_result(selected: Engine, receipt: dict, result: dict) -> dict:
    """Keep observable form outcomes without treating diagnostics as consent."""
    from gitlab_security_mcp import server as mcp_server

    recorded = await mcp_server.asyncio.to_thread(
        selected.record_false_positive_approval_form,
        {
            **receipt,
            "status": result["status"],
            **({"reason": result["reason"]} if result.get("reason") else {}),
        },
    )
    return result if recorded["status"] == "OK" else recorded


async def _interrupt_desktop_startup(selected: Engine, receipt: dict) -> None:
    """Persist interrupted startup only if it still belongs to this live run."""
    from gitlab_security_mcp import server as mcp_server

    await mcp_server.asyncio.to_thread(
        selected.resolve_desktop_approval,
        receipt["request_id"],
        None,
        status="APPROVAL_INTERRUPTED",
        reason="The host cancelled during approval-window startup. No dismissal was authorized.",
    )


async def _finish_desktop_approval(
    ctx: Context,
    selected: Engine,
    request_id: str,
    candidates: list[dict],
    schema: type,
    dialog: desktop_approval.DesktopApproval,
) -> None:
    """Wait outside the tool request; only physical checkbox selections authorize writes."""
    from gitlab_security_mcp import server as mcp_server

    owner_state = selected.state
    try:
        response = await dialog.wait()
        approved = None
        if response["action"] == "accept":
            values = schema.model_validate(response.get("content")).model_dump()
            approved = _checked(candidates, values)
        result = await mcp_server.asyncio.to_thread(
            selected.resolve_desktop_approval, request_id, approved
        )
        mcp_server.logger.info(
            mcp_server._LOG_FALSE_POSITIVE_FINISHED,
            result["status"],
            result.get("confirmed_dismissals", 0),
            result.get("selected_count", 0),
        )
    except mcp_server.asyncio.CancelledError:
        await mcp_server.asyncio.shield(
            mcp_server.asyncio.to_thread(
                selected.resolve_desktop_approval,
                request_id,
                None,
                status="APPROVAL_INTERRUPTED",
                reason="The server stopped before a human response. No new dismissal was authorized.",
            )
        )
        raise
    except Exception as exc:
        mcp_server.logger.exception(
            mcp_server._LOG_FALSE_POSITIVE_FAILED,
            selected.repo_root,
            request_id,
        )
        await mcp_server.asyncio.to_thread(
            selected.resolve_desktop_approval,
            request_id,
            None,
            status="APPROVAL_INVALID",
            reason=str(exc),
        )
    finally:
        await dialog.close()
    if selected.state is not owner_state:
        return
    if selected.state.workflow:
        if selected.state.false_positive_approval_form.get("request_id") == request_id:
            await mcp_server._resume_desktop_workflow(ctx, selected, owner_state)
    elif (
        selected.state.false_positive_approval_form.get("request_id") == request_id
        and mcp_server._software_audit_blocked(selected) is None
    ):
        await mcp_server._offer_software_audit(ctx, selected)


class SoftwareAuditChoice(BaseModel):
    """One closing action chosen by the human."""

    action: Literal["fix_from_report", "done"] = Field(
        description=(
            "fix_from_report selects issues from the completed report. "
            "done stops without code changes."
        )
    )


class SoftwareAuditConsent(BaseModel):
    """Ask before performing the optional read-only deep dive."""

    run_audit: bool = Field(
        default=False,
        strict=True,
        description="Run the deep-dive software audit? No skips to the final unresolved report.",
    )


def _audit_request_is_current(
    selected: Engine, state: RunState, request_id: str
) -> bool:
    """Report whether this approval still belongs to the run that opened it."""
    return (
        selected.state is state and state.software_audit.get("request_id") == request_id
    )


async def _finish_audit_approval(
    ctx: Context,
    selected: Engine,
    request_id: str,
    stage: str,
    dialog: desktop_approval.DesktopApproval,
    prepared: dict,
    schema: type[BaseModel] | None,
) -> None:
    """Keep human approval alive when the initiating host request ends or times out."""
    from gitlab_security_mcp import server as mcp_server

    state = selected.state
    try:
        response = await dialog.wait()
        if not _audit_request_is_current(selected, state, request_id):
            raise ValueError(
                mcp_server._RAISE_THIS_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN
            )
        if stage == "CONSENT":
            await mcp_server.asyncio.to_thread(
                mcp_server._software_audit_result,
                selected,
                response["choice"],
                deliver=False,
            )
            if response["choice"] == "done":
                await mcp_server.complete_security_run(ctx, str(selected.repo_root))
        else:
            if schema is None:
                raise ValueError(
                    mcp_server._RAISE_THE_AUDIT_FIX_APPROVAL_SCHEMA_IS_MISSING
                )
            values = (
                schema.model_validate(response.get("content")).model_dump()
                if response["action"] == "accept"
                else {}
            )
            checked = [item["id"] for item in _checked(prepared["items"], values)]
            result = await mcp_server.asyncio.to_thread(
                mcp_server._software_audit_fix,
                selected,
                checked,
                expected_report_hash=prepared["report_hash"],
            )
            # This background result never reaches the host; its next poll gets the rules.
            await mcp_server._finish_empty_audit(ctx, selected, result, deliver=False)
    except mcp_server.asyncio.CancelledError:
        if _audit_request_is_current(selected, state, request_id):
            mcp_server._record_audit_result(
                selected,
                {
                    "status": "CONSENT_UNAVAILABLE"
                    if stage == "CONSENT"
                    else "SELECTION_REQUIRED",
                    "message": "The server interrupted the audit approval. No new permission was recorded.",
                },
            )
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        mcp_server.logger.exception(mcp_server._LOG_AUDIT_APPROVAL_FAILED)
        if _audit_request_is_current(selected, state, request_id):
            mcp_server._record_audit_result(
                selected,
                {
                    "status": "CONSENT_UNAVAILABLE"
                    if stage == "CONSENT"
                    else "SELECTION_REQUIRED",
                    "reason": str(exc),
                    "message": "No new audit permission was recorded; review the error and retry approval.",
                },
            )
    finally:
        await dialog.close()
        mcp_server._keep_audit_visible(selected)


async def _open_audit_approval(
    ctx: Context,
    selected: Engine,
    stage: str,
    prepared: dict | None = None,
) -> dict:
    """Reserve and show one owned native window, returning before the human decides."""
    from gitlab_security_mcp import server as mcp_server

    if stage not in {"CONSENT", "FIX_SELECTION"} or (
        stage == "FIX_SELECTION" and prepared is None
    ):
        raise ValueError(mcp_server._RAISE_AUDIT_APPROVAL_NEEDS_A_KNOWN_STAGE_AND_THE)
    state = selected.state
    request_id = mcp_server.uuid4().hex
    pending = {
        "status": "AWAITING_HUMAN",
        "request_id": request_id,
        "approval_stage": stage,
        "message": "The audit approval window is open with no selection deadline. No AI scan or fix starts without human approval. Call choose_software_audit_action once with repo_root only to collect its handoff; do not reopen the window.",
    }
    mcp_server._record_audit_result(selected, pending)
    dialog = None
    try:
        schema = None
        if stage == "CONSENT":
            dialog = await mcp_server.desktop_approval.open_choice(
                "Run software audit?",
                "Run a deep-dive software audit now? Yes generates the complete report before unchecked fix choices. No skips to the final unresolved report.",
                [
                    {"id": "generate_report", "label": "Yes - run software audit"},
                    {"id": "done", "label": "No - final report"},
                ],
            )
        else:
            if prepared is None:
                raise ValueError(
                    mcp_server._RAISE_AUDIT_FINDINGS_ARE_REQUIRED_FOR_FIX_SELECTION
                )
            schema = _checkbox_model(
                "SoftwareAuditFixes",
                prepared["items"],
                lambda item: (
                    f"{item['id']}: {item['problem']}",
                    f"{item['severity']} at {item['location']}",
                ),
            )
            properties = schema.model_json_schema()["properties"]
            for value in properties.values():
                value["summary"] = value["description"]
            dialog = await mcp_server.desktop_approval.open_dialog(
                "Check only the audit items to fix. Every box starts unchecked. Cancel fixes nothing.",
                properties,
                title="Software audit fixes",
                detail_header="Finding",
                submit_label="Fix checked items",
            )
        if not _audit_request_is_current(selected, state, request_id):
            raise ValueError(
                mcp_server._RAISE_THE_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN
            )
        mcp_server.desktop_approval.start_owned_task(
            mcp_server._desktop_audit_tasks,
            selected.repo_root,
            request_id,
            _finish_audit_approval(
                ctx, selected, request_id, stage, dialog, prepared or {}, schema
            ),
        )
        return pending
    except BaseException:
        if dialog is not None:
            await dialog.close()
        if _audit_request_is_current(selected, state, request_id):
            mcp_server._record_audit_result(
                selected,
                {
                    "status": "CONSENT_UNAVAILABLE"
                    if stage == "CONSENT"
                    else "SELECTION_REQUIRED",
                    "message": "Audit approval startup was interrupted. No new scan or fix was authorized.",
                },
            )
        raise


async def _ask_software_audit_choice(
    ctx: Context, engine: Engine
) -> str | None | InputRequiredResult:
    """Ask the human for one closing action. Cancel means stop."""
    from gitlab_security_mcp import server as mcp_server

    sink = mcp_server.progress_sink.get()
    if sink is not None:
        sink("WAITING_FOR_HUMAN | Choose the software audit action.")
    if mcp_server.desktop_approval.available():
        selected = await mcp_server.asyncio.to_thread(
            mcp_server.desktop_approval.ask_choice,
            "Software audit",
            "The audit report is complete. Select findings to fix, or exit and keep the report.",
            mcp_server.choice_labels(),
        )
        choice = mcp_server.normalize_choice(selected)
        if choice is None:
            raise ValueError(
                mcp_server._RAISE_THE_SOFTWARE_AUDIT_WINDOW_RETURNED_AN_UNKNOWN_CHOICE.format(
                    selected
                )
            )
        return choice
    if not _form_supported(ctx):
        return None
    message = (
        "The audit report is complete. Select findings to fix, or exit. "
        "Cancel stops without code changes. Nothing is committed or pushed."
    )
    request_id = _bound_form_request(
        ctx, engine.state.software_audit, _FORM_AUDIT_CHOICE
    )
    if request_id is None:
        request_id, minted = _minted_form(ctx, _FORM_AUDIT_CHOICE)
        if minted:
            stored = dict(engine.state.software_audit)
            stored.update(minted)
            engine.record_software_audit(stored)
    response = await _fix_form_response(
        ctx, message, SoftwareAuditChoice, request_id, _FORM_AUDIT_CHOICE
    )
    if isinstance(response, mcp_server.InputRequiredResult):
        return response
    if response.action != "accept" or response.data is None:
        return "done"
    return mcp_server.normalize_choice(response.data.action)


async def _ask_audit_items(
    ctx: Context, engine: Engine, items: list[dict[str, str]]
) -> list[str] | None | InputRequiredResult:
    """Show one unchecked box per audit item. None means the host must show them."""
    from gitlab_security_mcp import server as mcp_server

    sink = mcp_server.progress_sink.get()
    if sink is not None:
        sink(
            f"WAITING_FOR_HUMAN | Software audit findings: {len(items)} unchecked items; no fixes authorized yet."
        )
    schema = _checkbox_model(
        "SoftwareAuditFixes",
        items,
        lambda item: (
            f"{item['id']}: {item['problem']}",
            f"{item['severity']} at {item['location']}",
        ),
    )
    if mcp_server.desktop_approval.available():
        properties = schema.model_json_schema()["properties"]
        for index, item in enumerate(items):
            properties[f"finding_{index}"]["summary"] = (
                f"{item['severity']} at {item['location']}"
            )
        response = await mcp_server.asyncio.to_thread(
            mcp_server.desktop_approval.ask_checkboxes,
            "Check only the audit items to fix. Every box starts unchecked. "
            "Fix checked items changes only those items. Cancel fixes nothing.",
            properties,
            title="Software audit fixes",
            detail_header="Finding",
            submit_label="Fix checked items",
        )
        if response.get("action") != "accept":
            return []
        return [item["id"] for item in _checked(items, response.get("content") or {})]
    if not _form_supported(ctx):
        return None
    message = (
        "Check only the audit items to fix. Every box starts unchecked. "
        "Submit fixes only the checked items. Cancel fixes nothing."
    )
    request_id = _bound_form_request(
        ctx, engine.state.software_audit, _FORM_AUDIT_ITEMS
    )
    if request_id is None:
        request_id, minted = _minted_form(ctx, _FORM_AUDIT_ITEMS)
        if minted:
            stored = dict(engine.state.software_audit)
            stored.update(minted)
            engine.record_software_audit(stored)
    response = await _fix_form_response(
        ctx, message, schema, request_id, _FORM_AUDIT_ITEMS
    )
    if isinstance(response, mcp_server.InputRequiredResult):
        return response
    if response.action != "accept" or response.data is None:
        return []
    return [item["id"] for item in _checked(items, response.data.model_dump())]
