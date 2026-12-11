"""Verify the closing software-audit choice writes nothing until the host is told to."""

import asyncio
import hashlib
import json
import logging
import re
import time
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from mcp.types import ClientCapabilities

from gitlab_security_mcp import server, workflow
from gitlab_security_mcp.audit.delivery import (
    AuditReviewContext,
    record_review_context,
    remember_audit_sources,
    review_context_current,
)
from gitlab_security_mcp.audit.software_audit import (
    CHECKLIST_CATEGORIES,
    REQUIRED_REPORT_SECTIONS,
    REVIEW_PHASES,
    append_coverage_appendix,
    audit_coverage_gaps,
    audit_fix_rules,
    audit_format_issues,
    audit_inventory,
    audit_items,
    audit_report_path,
    project_file_name,
    record_audit_coverage,
    render_audit_prompt,
)
from gitlab_security_mcp.engine import Engine
from gitlab_security_mcp.util import checkout_file_id

_NOT_APPLICABLE = {
    phase: "The fixture checkout has no file for this phase."
    for phase in sorted(REVIEW_PHASES)
}
_STRICT_JSON_FIX_RULE = (
    "Do not add comments to strict JSON or hand-edit generated lockfiles"
)
_NO_LOCAL_IMAGE_BUILD_RULE = "never build a container image locally"
_DOCKER_BUILD_COMMAND = "docker build"
_POTENTIAL_SOLUTION_COLUMN = "Potential Solution"


def _receipt(
    path, assessment="Read the file and traced its callers.", phases=(), **extra
):
    """Return a structured per-file receipt: every checklist category, leads, phases."""
    return {
        "path": path,
        "assessment": assessment,
        "checklist": {category: "none" for category in CHECKLIST_CATEGORIES},
        "rejected_leads": "security: no external input reaches a sink in this file.",
        "risk": "standard",
        "phases": list(phases),
        **extra,
    }


def _compliant_report(selectable: str) -> str:
    """Wrap a section-7 body in the prompt's required sections with linked locations."""
    linked = re.sub(
        r"^(- \w+ \| [^|]+ \| )([^|\[\s][^|]*?):(\d+)( \|)",
        r"\1[\2:\3](./\2#L\3)\4",
        selectable,
        flags=re.MULTILINE,
    )
    sections = REQUIRED_REPORT_SECTIONS
    head = "".join(f"### {n}. {title}\n\n" for n, title in enumerate(sections[:6], 1))
    tail = f"\n### 8. {sections[7]}\n\n### 9. {sections[8]}\n"
    return head + linked + tail


@pytest.fixture(autouse=True)
def isolate_native_choices_and_home(tmp_path, monkeypatch):
    """Keep simulated native flows from opening real windows or writing real home reports."""
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: tmp_path
    )
    monkeypatch.setattr(
        server.desktop_approval, "ask_choice", Mock(return_value="fix_from_report")
    )


def _engine(tmp_path, report=None):
    """Return one checkout with a known GitLab project path."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    engine = Engine(tmp_path, gitlab=Mock(), advisory=Mock(), docs=Mock())
    engine.state.status = "FINDINGS_LISTED"
    engine.state.gitlab_project_path = "group/patient-web"
    if report is not None:
        engine.state.software_audit = {
            "status": "AUDIT_REPORT_GENERATED",
            "output_path": str(report),
            "report_complete": True,
        }
    return engine


def _context():
    """Return a host context whose form is not consulted when a choice is supplied."""
    context = Mock()
    context.elicit = AsyncMock()
    context.session.client_capabilities = None
    return context


def _empty_review_context():
    """Provide an explicit limitation for fixtures without declared stack versions."""
    return {
        "guidance": [],
        "documentation": [],
        "stack_limitation": "Fixture has no declared stack version.",
    }


def _record_human_audit(engine, choice="generate_report"):
    """Store a consent result the human form already collected."""
    return server._software_audit_result(engine, choice)


_HEARTBEAT_OBSERVATION_SECONDS = 2.0
_HEARTBEAT_POLL_SECONDS = 0.01
# Upper bound for server calls that should finish; a loaded parallel run needs headroom.
_SERVER_CALL_TIMEOUT_SECONDS = 10.0


def test_native_audit_consent_survives_cancelled_host_wait_and_keeps_editor_alive(
    tmp_path, monkeypatch
):
    """Keep the one approval and its eventual audit handoff outside host request deadlines."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: True)
    monkeypatch.setattr(server, "_BACKGROUND_HEARTBEAT_SECONDS", 0.01)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    async def exercise():
        """Cancel a waiting request, approve later, and observe independent heartbeat snapshots."""
        release = asyncio.Event()

        async def wait():
            """Model a human who takes longer than the original request."""
            await release.wait()
            return {"choice": "generate_report"}

        dialog = SimpleNamespace(wait=wait, close=AsyncMock())
        opened = AsyncMock(return_value=dialog)
        monkeypatch.setattr(server.desktop_approval, "open_choice", opened)
        result = await asyncio.wait_for(
            server.complete_security_run(_context(), str(engine.repo_root)),
            _SERVER_CALL_TIMEOUT_SECONDS,
        )
        assert result.structured_content["status"] == "AWAITING_HUMAN"
        request_id = result.structured_content["request_id"]
        owned = server._desktop_audit_tasks[request_id]
        handoff = asyncio.create_task(
            server.choose_software_audit_action(_context(), str(engine.repo_root))
        )
        await asyncio.sleep(0.02)
        handoff.cancel()
        with pytest.raises(asyncio.CancelledError):
            await handoff
        assert not owned.done()
        repeated = await server.complete_security_run(_context(), str(engine.repo_root))
        assert repeated.structured_content["request_id"] == request_id
        opened.assert_awaited_once()
        release.set()
        audit = await asyncio.wait_for(
            server.choose_software_audit_action(_context(), str(engine.repo_root)),
            _SERVER_CALL_TIMEOUT_SECONDS,
        )
        assert audit["status"] == "GENERATE_AUDIT_REPORT"
        assert audit["coverage"]["files"] == ["app.java"]
        path = engine.repo_root / ".security-mcp" / "progress.json"
        first = json.loads(await asyncio.to_thread(path.read_text, encoding="utf-8"))
        deadline = time.monotonic() + _HEARTBEAT_OBSERVATION_SECONDS
        second = first
        while (
            second["updated_at"] == first["updated_at"] and time.monotonic() < deadline
        ):
            await asyncio.sleep(_HEARTBEAT_POLL_SECONDS)
            second = json.loads(
                await asyncio.to_thread(path.read_text, encoding="utf-8")
            )
        assert second["updated_at"] != first["updated_at"]
        task = next(item for item in second["tasks"] if item["id"] == "software-audit")
        assert task["status"] == "WAITING_FOR_AI"
        assert (task["completed"], task["total"]) == (0, 1)
        assert "MCP server responsive" in task["message"]
        assert "Last AI update" in task["message"]
        dialog.close.assert_awaited_once()
        return audit

    # Act
    result = asyncio.run(exercise())
    # Assert
    assert result["status"] == "GENERATE_AUDIT_REPORT"
    assert engine.state.software_audit["status"] == "GENERATE_AUDIT_REPORT"


def test_live_audit_status_routes_to_preflight_and_shows_unresolved_finding(
    tmp_path, monkeypatch
):
    """A status check after consent exposes the open finding and next action."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    workflow.start(engine)
    while engine.state.workflow["current"] < workflow.JOB_AUDIT:
        workflow.advance(engine)
    (engine.repo_root / "app.py").write_text("value = 1\n", encoding="utf-8")
    _record_human_audit(engine)
    finding_id = "blocked-dependency"
    reason = "No verified fixed release."
    engine.state.findings = [
        {"id": finding_id, "severity": "medium", "component": "example"}
    ]
    engine.state.no_solution = [{"id": finding_id, "reason": reason}]
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    status = server.get_run_status(str(engine.repo_root))
    deferral = asyncio.run(
        server.complete_security_run(
            _context(), str(engine.repo_root), defer_package_updates=True
        )
    ).structured_content

    # Assert
    assert status["next_tool"] == "choose_software_audit_action"
    assert deferral["status"] == "PACKAGE_DEFERRAL_UNAVAILABLE"
    assert deferral["next_tool"] == status["next_tool"]
    assert "repo_root only" in status["next_action"]
    assert "audit_prompt" not in status["software_audit"]
    assert status["unresolved_gitlab"]["count"] == 1
    (finding,) = status["unresolved_gitlab"]["findings"]
    assert (finding["id"], finding["severity"], finding["reason"]) == (
        finding_id,
        "medium",
        reason,
    )
    assert "progress" not in engine.state.software_audit


def test_undelivered_audit_prompt_tells_the_developer_how_to_resume(tmp_path):
    """An approval that finished after the AI's turn ended asks for a chat message."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    workflow.start(engine)
    stale = datetime(2026, 11, 24, 21, 16, 35, tzinfo=UTC).isoformat()
    engine.state.software_audit = {
        "status": "GENERATE_AUDIT_REPORT",
        "audit_prompt": "prompt",
        "coverage": {"files": ["app.java"], "reviews": {}},
        "requested_at": stale,
    }

    # Act
    active = server._publish_audit_activity(engine)

    # Assert
    progress = json.loads(
        (engine.repo_root / ".security-mcp" / "progress.json").read_text(
            encoding="utf-8"
        )
    )
    task = next(item for item in progress["tasks"] if item["id"] == "software-audit")
    assert active is True
    assert task["status"] == "WAITING_FOR_HUMAN"
    assert "continue the gitlab-security run" in task["message"]
    assert "choose_software_audit_action" in task["message"]


def test_interrupted_host_audit_consent_records_no_scan_instead_of_running(
    tmp_path, monkeypatch
):
    """Make cancellation explicit rather than leaving a generic running job behind."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    ctx = _context()
    ctx.session.client_capabilities = ClientCapabilities.model_validate(
        {"elicitation": {}}
    )
    ctx.elicit.side_effect = asyncio.CancelledError

    # Act
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(server.complete_security_run(ctx, str(engine.repo_root)))
    snapshot = json.loads(
        (engine.repo_root / ".security-mcp" / "progress.json").read_text(
            encoding="utf-8"
        )
    )

    # Assert
    assert engine.state.software_audit["status"] == "CONSENT_UNAVAILABLE"
    assert not engine.state.software_audit.get("output_path")
    task = next(item for item in snapshot["tasks"] if item["id"] == "workflow")
    assert task["status"] == "INTERRUPTED"
    assert "no audit is running" in task["message"]


def test_modern_protocol_audit_consent_uses_human_input_rounds(tmp_path, monkeypatch):
    """Refuse the back-channel and keep a declined audit from starting a scan."""
    # Arrange
    from mcp.types import ElicitResult, InputRequiredResult

    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    ctx = Mock()
    ctx.protocol_version = "2026-07-28"
    ctx.request_state = None
    ctx.input_responses = None
    ctx.session.client_capabilities = ClientCapabilities.model_validate(
        {"elicitation": {"form": {}}}
    )
    ctx.elicit = AsyncMock()

    async def exercise():
        """Open the modern consent round, then decline it on the retry."""
        pending = await server._offer_software_audit(ctx, engine)
        assert isinstance(pending, InputRequiredResult)
        ctx.request_state = pending.request_state
        ctx.input_responses = {
            "audit_consent": ElicitResult(action="decline", content=None)
        }
        return await server._offer_software_audit(ctx, engine)

    # Act
    result = asyncio.run(exercise())

    # Assert
    ctx.elicit.assert_not_called()
    assert result["status"] != "GENERATE_AUDIT_REPORT"
    assert not engine.state.software_audit.get("output_path")


def test_native_audit_fix_checklist_hands_back_checked_items_without_reopening(
    tmp_path, monkeypatch
):
    """Return checked audit work once after the detached native checklist completes."""
    # Arrange
    report = tmp_path / "audit.md"
    report.write_text(
        _compliant_report(
            "### 7. Selectable findings\n- S01 | Medium | app.java:1 | Wrong result\n"
        ),
        encoding="utf-8",
    )
    engine = _engine(tmp_path / "checkout", report)
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    (engine.repo_root / "other.java").write_text("class Other {}", encoding="utf-8")
    engine.state.software_audit.update(
        status="AUDIT_IN_PROGRESS",
        report_complete=False,
        coverage=audit_inventory(engine.repo_root),
    )
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: True)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    async def exercise():
        """Approve the native checkbox after the initiating request has already returned."""
        release = asyncio.Event()

        async def wait():
            """Return only the physically checked item."""
            await release.wait()
            return {"action": "accept", "content": {"finding_0": True}}

        dialog = SimpleNamespace(wait=wait, close=AsyncMock())
        opened = AsyncMock(return_value=dialog)
        monkeypatch.setattr(server.desktop_approval, "open_dialog", opened)
        partial = await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Read the implemented app path.",
                "files": [
                    _receipt(
                        "app.java",
                        "Read the application entry.",
                        sha256=hashlib.sha256(b"class App {}").hexdigest(),
                    )
                ],
            },
        )
        assert partial["continue_review"] is True
        assert partial["remaining_file_count"] == 1
        assert partial["next_files"] == ["other.java"]
        assert set(partial["remaining_phases"]) == REVIEW_PHASES
        assert "do not end the turn" in partial["next_action"]
        incomplete = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        assert incomplete["status"] == "AUDIT_INCOMPLETE"
        opened.assert_not_awaited()
        await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Finished the remaining implementation and five phases.",
                "files": [
                    _receipt(
                        "other.java",
                        "Read the remaining implementation.",
                        phases=REVIEW_PHASES,
                        sha256=hashlib.sha256(b"class Other {}").hexdigest(),
                    )
                ],
                "completed_phases": list(REVIEW_PHASES),
            },
        )
        pending = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        assert pending["status"] == "AWAITING_HUMAN"
        assert engine.state.software_audit["report_complete"] is True
        assert opened.call_args.args[1]["finding_0"]["default"] is False
        release.set()
        selected = await asyncio.wait_for(
            server.choose_software_audit_action(_context(), str(engine.repo_root)),
            _SERVER_CALL_TIMEOUT_SECONDS,
        )
        repeated = await server.choose_software_audit_action(
            _context(), str(engine.repo_root)
        )
        opened.assert_awaited_once()
        assert repeated["selected_items"] == selected["selected_items"]
        return selected

    # Act
    result = asyncio.run(exercise())
    # Assert
    assert result["status"] == "FIX_FROM_AUDIT_REPORT"
    assert [item["id"] for item in result["selected_items"]] == ["S01"]


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        ("failed", "Required database contract cannot be verified."),
        ("fixed", "Scoped fix passed production validation."),
    ],
)
def test_ordered_audit_consent_report_checkboxes_and_recorded_fix_report(
    tmp_path, monkeypatch, outcome, reason
):
    """Require consent before scanning and outcomes before final reporting."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    ctx = _context()
    ctx.session.client_capabilities = ClientCapabilities.model_validate(
        {"elicitation": {}}
    )
    calls = []

    async def elicit(message, schema):
        """Accept scanning first, then approve only one completed-report item."""
        if schema is server.SoftwareAuditConsent:
            assert not engine.state.software_audit.get("output_path")
            calls.append("consent")
            return SimpleNamespace(action="accept", data=schema(run_audit=True))
        assert engine.state.software_audit["report_complete"] is True
        assert all(field.default is False for field in schema.model_fields.values())
        calls.append("audit fixes")
        return SimpleNamespace(action="accept", data=schema(finding_0=True))

    ctx.elicit.side_effect = elicit

    async def exercise():
        """Run audit consent, review completion, human selection and outcome reporting."""
        denied = await server.choose_software_audit_action(
            ctx, str(engine.repo_root), choice="fix_from_report"
        )
        assert denied["status"] == "HUMAN_FORM_REQUIRED"
        assert not engine.state.software_audit
        request = await server.complete_security_run(ctx, str(engine.repo_root))
        audit = request.structured_content
        assert audit["status"] == "GENERATE_AUDIT_REPORT"
        report = Path(audit["output_path"])
        await asyncio.to_thread(
            report.write_text,
            _compliant_report(
                "### 7. Selectable findings\n- S01 | Medium | src/App.java:12 | Wrong result\n- S02 | Low | src/Other.java:5 | Local defect\n"
            ),
            encoding="utf-8",
        )
        await server.choose_software_audit_action(
            ctx,
            str(engine.repo_root),
            progress={
                "message": "All five review phases completed.",
                "not_applicable_phases": _NOT_APPLICABLE,
                "review_context": _empty_review_context(),
            },
        )
        selected = await server.choose_software_audit_action(
            ctx, str(engine.repo_root), report_ready=True
        )
        assert [item["id"] for item in selected["selected_items"]] == ["S01"]
        missing = await server.complete_security_run(ctx, str(engine.repo_root))
        assert missing.structured_content["status"] == "CODE_FIX_RESULTS_REQUIRED"
        assert engine.state.workflow["current"] == 6
        assert engine.state.software_audit["status"] == "FIX_FROM_AUDIT_REPORT"
        heartbeat = server._audit_activity_tasks[engine.repo_root][1]
        assert not heartbeat.done()
        completed = await server.complete_security_run(
            ctx,
            str(engine.repo_root),
            code_results=[
                {
                    "id": "S01",
                    "status": outcome,
                    "reason": reason,
                    "validation": "gradlew assemble: exit 0",
                }
            ],
        )
        assert engine.repo_root not in server._audit_activity_tasks
        await asyncio.gather(heartbeat, return_exceptions=True)
        return completed

    # Act
    delivered = asyncio.run(exercise())
    result = delivered.structured_content
    report_text = delivered.content[-1].text
    # Assert
    assert calls == ["consent", "audit fixes"]
    assert result["status"] == "WORKFLOW_COMPLETE"
    if outcome == "failed":
        assert reason in report_text
    assert "S02" in report_text
    assert "Not selected" in report_text
    assert engine.state.software_audit["status"] == "DONE"
    assert engine.state.workflow["code_results"]["audit:S01"]["status"] == outcome
    persisted = json.loads(
        (engine.repo_root / ".security-mcp" / "run-state.json").read_text(
            encoding="utf-8"
        )
    )
    assert persisted["software_audit"]["status"] == "DONE"
    progress = json.loads(
        (engine.repo_root / ".security-mcp" / "progress.json").read_text(
            encoding="utf-8"
        )
    )
    audit_task = next(
        item for item in progress["tasks"] if item["id"] == "software-audit"
    )
    assert audit_task["status"] == "FINISHED"


@pytest.mark.parametrize("status", ["DONE", "NONE_SELECTED", "NO_FINDINGS"])
def test_terminal_audit_stops_its_heartbeat_and_replaces_waiting_progress(
    tmp_path, monkeypatch, status
):
    """Remove naturally finished heartbeat ownership and persist terminal progress."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    engine.state.software_audit = {"status": "AUDIT_IN_PROGRESS"}
    monkeypatch.setattr(server, "_BACKGROUND_HEARTBEAT_SECONDS", 0.001)

    async def exercise():
        """Finish between requests so the pulse must release itself."""
        server._keep_audit_visible(engine)
        heartbeat = server._audit_activity_tasks[engine.repo_root][1]
        engine.state.software_audit["status"] = status
        await asyncio.wait_for(heartbeat, timeout=_SERVER_CALL_TIMEOUT_SECONDS)
        assert engine.repo_root not in server._audit_activity_tasks

    # Act
    asyncio.run(exercise())

    # Assert
    progress = json.loads(
        (engine.repo_root / ".security-mcp" / "progress.json").read_text(
            encoding="utf-8"
        )
    )
    audit_task = next(
        item for item in progress["tasks"] if item["id"] == "software-audit"
    )
    assert audit_task["status"] == "FINISHED"


def test_report_path_uses_the_project_and_a_windows_safe_utc_stamp(
    tmp_path, monkeypatch
):
    """Name the home-directory report from the GitLab project and a basic ISO stamp."""
    # Arrange
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: tmp_path
    )
    moment = datetime(2026, 11, 18, 19, 56, 7, tzinfo=UTC)

    # Act
    path = audit_report_path(
        project_file_name("group/patient-web", "fallback"), moment, tmp_path
    )

    # Assert
    assert path == tmp_path / (
        "patient-web_2026-11-18T195607Z_"
        f"{checkout_file_id(tmp_path)}_software_audit_report.md"
    )
    assert ":" not in path.name


def test_long_project_names_produce_distinct_writable_reports(tmp_path, monkeypatch):
    """Leave room for the timestamp, checkout identity, and suffix in a component."""
    # Arrange
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    moment = datetime(2026, 11, 18, tzinfo=UTC)
    prefix = "\u6e2c" * 200

    # Act
    paths = [
        audit_report_path(project_file_name(None, prefix + ending), moment, tmp_path)
        for ending in ("first", "second")
    ]
    for path in paths:
        path.write_text(path.name, encoding="utf-8")

    # Assert
    assert len(set(paths)) == len(paths)
    assert all(path.read_text(encoding="utf-8") == path.name for path in paths)


@pytest.mark.parametrize(
    "heading",
    ["### 7. Selectable findings", "### Selectable findings"],
)
@pytest.mark.parametrize(
    "location",
    [
        "src/App.cs:12",
        "[src/App.cs:12](./source/My%20Project/src/App.cs#L12)",
    ],
)
def test_audit_items_reads_the_prompt_heading(heading, location):
    """Collect findings under the numbered heading the prompt tells the model to write."""
    # Arrange
    report = "\n".join(
        [
            heading,
            f"- R01 | High | {location} | Null on startup",
            "### 8. Unfinished work",
            "- R02 | Low | src/Other.cs:1 | No production caller",
            "### 9. Investigated and rejected",
            "- R03 | Low | tests/App.cs:1 | Test-only pattern hit",
        ]
    )

    # Act
    items = audit_items(report)

    # Assert
    assert [item["id"] for item in items] == ["R01"]
    assert items[0]["location"] == location


def test_render_audit_prompt_fills_the_date_and_revision():
    """Replace the prompt placeholders and keep the no-edit instruction."""
    # Arrange
    moment = datetime(2026, 11, 18, tzinfo=UTC)
    target_guardrails = "existing AI guardrail files in the target checkout"

    # Act
    text = render_audit_prompt(moment, "security-fixes-2026-11-18 abc123")
    rules = " ".join(audit_fix_rules().split())

    # Assert
    assert "{{CURRENT_DATE}}" not in text
    assert "{{GIT_COMMIT_SHA_OR_BRANCH}}" not in text
    assert "2026-11-18" in text
    assert "abc123" in text
    assert "Do **not** apply the fix" in text
    assert "Fixing human-selected items" in text
    # Fix-phase rules are sent with the selection, not carried through the review.
    assert "## Fixing human-selected items" not in text
    assert "## Usage notes" in text and "Paste this prompt" not in text
    assert "show the human one unchecked box per false positive" in rules
    assert target_guardrails in rules
    assert "what defect the change corrects and why" in rules
    assert _STRICT_JSON_FIX_RULE in rules
    assert "Do not call `submit_false_positive_approvals` from this audit job" in rules
    assert "the check is a command that exercises the changed line" in rules
    assert _NO_LOCAL_IMAGE_BUILD_RULE in rules
    assert _DOCKER_BUILD_COMMAND not in rules
    assert "complete_security_run(code_results=" in rules
    assert "## Language contracts" in text
    assert "Do not ask for that Yes/No consent again" in text
    assert "## File and line links" in text
    assert "#L12" in text
    assert "## Evidence required before a finding" in text
    assert "## Review phases" in text
    assert "### 8. Unfinished work" in text
    assert "## Build dependencies and official documentation" in text
    assert text.index("## Build dependencies") < text.index("## Review phases")
    flat = " ".join(text.split())
    # Every receipt key the server requires is defined by a checklist item.
    for key in CHECKLIST_CATEGORIES:
        assert f"(`{key}`" in text or f"part of `{key}`" in text
    assert "| ID | Severity | Issue Type |" in text
    assert "use `Conditional` as the severity in section 7" in flat
    assert "A headline alone is not enough." in text
    assert "The last field is the same Problem text as the findings table" in text
    assert "The server serves batches folder by folder, not in phase order." in flat
    assert "The server rejects text that names no receipt key." in flat
    assert "including the test or template showing intended behavior" not in flat
    assert (
        "Never compact, paraphrase, or drop this prompt's evidence requirements" in flat
    )
    assert "A passing test does not disprove a defect, in any category." in flat
    assert "limit GitLab's scanner jobs only" in flat
    assert "Open any caller, template, test, or configuration outside the batch" in flat
    assert (
        "Apply this prompt's sections from context; do not copy them into the reply"
        in flat
    )
    assert "read relevant official documentation for the declared version" in flat
    assert "`rejected_leads`" in text and "`candidate_notes`" in text
    assert "Do not review those CI-excluded" not in flat
    assert "review from it instead of opening" not in flat
    assert "include_audit_details=True" in text
    assert "### 9. Investigated and rejected" in text
    # No stale, colliding, repeated, duplicated, or irrelevant rules.
    assert "in review order" not in flat
    assert set(REVIEW_PHASES).isdisjoint(CHECKLIST_CATEGORIES)
    assert flat.count("Review every") == 1
    assert "Audit categories to cover" not in text
    assert "Python 3.11" not in text
    assert "## Risk triage" in text and "## Examples" in text
    assert text.index("## Risk triage") < text.index("## Per-file review checklist")
    assert "When unsure, choose `high`." in flat
    assert "an epoch field that the API schema or message contract defines" in flat
    assert "`Dockerfile.*`, `*.dockerfile`, `Containerfile`" in text
    # Examples follow the report's own table and link rules.
    assert "](...#L" not in text
    assert "| R03 | Medium | ISO 8601 date-time |" in text
    assert "| S02 | Conditional | Security |" in text
    assert "If the code proves no caller exists, the lead belongs in section 9" in flat
    assert "The server also forces `high`" in flat


def test_audit_prompt_omits_language_contracts_the_checkout_does_not_use():
    """A Python file does not receive the Java, JavaScript, TypeScript, or C# rules."""
    # Arrange
    moment = datetime(2026, 12, 8, tzinfo=UTC)

    # Act
    python_only = render_audit_prompt(
        moment, "abc123", ["gitlab_security_mcp/server.py"]
    )
    java_and_docker = render_audit_prompt(
        moment, "abc123", ["src/App.java", "deploy/Dockerfile"]
    )

    # Assert
    assert "## Language contracts" in python_only
    assert "- **Other languages," in python_only
    assert "- **Java " not in python_only
    assert "- **JavaScript:" not in python_only
    assert "- **TypeScript:" not in python_only
    assert "- **C# and .NET:" not in python_only
    assert "- **Dockerfile and nginx:" not in python_only
    assert "- **Java " in java_and_docker
    assert "- **Dockerfile and nginx:" in java_and_docker
    assert "- **C# and .NET:" not in java_and_docker
    assert "- **TypeScript:" not in java_and_docker


def test_audit_fixed_outcome_keeps_the_hosts_check(tmp_path, monkeypatch):
    """An audit fix cannot borrow the source-job production build as its proof."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    engine.state.software_audit = {
        "status": "FIX_FROM_AUDIT_REPORT",
        "choice": "fix_from_report",
        "selected_items": [
            {"id": "R01", "severity": "Medium", "location": "a:1", "problem": "x"}
        ],
    }
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.complete_security_run(
            _context(),
            str(engine.repo_root),
            code_results=[
                {"id": "R01", "status": "fixed", "reason": "Changed formatter."}
            ],
        )
    )

    # Assert
    assert result.structured_content["status"] == "ERROR"
    assert "validation" in result.structured_content["reason"]
    assert engine.state.software_audit["status"] == "FIX_FROM_AUDIT_REPORT"
    assert "audit:R01" not in engine.state.workflow["code_results"]


def test_pre_rename_phase_name_is_still_accepted(tmp_path):
    """Audits saved before bounded_work was renamed keep their recorded phase."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    coverage = {**audit_inventory(tmp_path), "completed_phases": ["resource_lifetime"]}

    # Act
    updated = record_audit_coverage(
        tmp_path,
        coverage,
        [_receipt("app.py", phases=["resource_lifetime"])],
        ["resource_lifetime"],
    )
    gaps = audit_coverage_gaps(tmp_path, updated)

    # Assert
    assert updated["completed_phases"] == ["bounded_work"]
    assert updated["reviews"]["app.py"]["phases"] == ["bounded_work"]
    assert "bounded_work" not in gaps["remaining_phases"]


def test_audit_start_prints_the_exact_prompt_to_the_console(tmp_path, monkeypatch):
    """The developer sees the full prompt; it is not echoed back into AI context."""
    # Arrange
    import hashlib as digest

    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    console = Mock()
    monkeypatch.setattr(server, "_console_for_progress", lambda: console)

    # Act
    result = _record_human_audit(engine)

    # Assert
    prompt = result["audit_prompt"]
    shown = [
        call.args[0]
        for call in console.write.call_args_list
        if "Software audit prompt" in call.args[0]
    ]
    assert len(shown) == 1
    assert prompt in shown[0]
    assert f"{len(prompt)} characters" in shown[0]
    assert digest.sha256(prompt.encode("utf-8")).hexdigest() in shown[0]
    assert "Software audit prompt" not in json.dumps(result)


def test_generate_report_returns_the_prompt_and_home_path(tmp_path, monkeypatch):
    """Create an honest incomplete report immediately after audit consent."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    context = _context()

    # Act
    result = _record_human_audit(engine)

    # Assert
    assert result["status"] == "GENERATE_AUDIT_REPORT"
    assert result["repo_root"] == str(engine.repo_root)
    assert result["output_path"].startswith(str(home))
    assert result["output_path"].endswith("_software_audit_report.md")
    assert "patient-web_" in result["output_path"]
    assert "Do **not** apply the fix" in result["audit_prompt"]
    assert "Do not commit or push." in result["message"]
    report = Path(result["output_path"])
    assert report.is_file()
    assert "INCOMPLETE" in report.read_text(encoding="utf-8")
    assert engine.state.software_audit["choice"] == "generate_report"
    context.elicit.assert_not_called()


@pytest.mark.parametrize("status", ["AUDIT_IN_PROGRESS", "AUDIT_INCOMPLETE"])
def test_audit_continuation_bounds_context_without_losing_recovery(
    tmp_path, monkeypatch, status
):
    """Keep large review histories recoverable without repeating them each turn."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    paths = [
        f"backend/src/main/java/example/Service{index:03}.java" for index in range(495)
    ]
    for relative in (paths[0], *paths[140 : 140 + server._AUDIT_BATCH_MAX_FILES]):
        source = engine.repo_root / relative
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("class Service {}\n", encoding="utf-8")
    coverage = {
        "files": paths,
        "reviews": {
            path: {
                "path": path,
                "sha256": f"{index:064x}",
                "assessment": "Read implementation, caller and handwritten test; traced authorization, persistence, exception output and resource lifetime.",
            }
            for index, path in enumerate(paths[:140])
        },
        "completed_phases": ["entry_points"],
        "generation_preflight_done": True,
        "generated_exclusions": [],
        "truncated": False,
    }
    original = {
        "status": status,
        "choice": "generate_report",
        "repo_root": str(engine.repo_root),
        "output_path": str(tmp_path / "audit.md"),
        "audit_prompt": render_audit_prompt(datetime.now(UTC), "abc123"),
        "prompt_delivered": True,
        "coverage": coverage,
    }
    remaining = paths[140:]
    if status == "AUDIT_INCOMPLETE":
        remaining = [paths[0], *remaining]
        original["coverage_gaps"] = {
            "remaining_files": remaining,
            "total_files": 495,
            "reviewed_files": 139,
            "remaining_phases": [
                "data_access",
                "errors_logs",
                "bounded_work",
                "ui_siblings",
            ],
            "truncated": False,
        }
    engine.record_software_audit(original)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    resumed = asyncio.run(
        server.choose_software_audit_action(_context(), str(engine.repo_root))
    )
    recovered = server.get_run_status(str(engine.repo_root), include_audit_details=True)
    default_status = server.get_run_status(str(engine.repo_root))

    # Assert
    assert "audit_prompt" not in resumed
    assert "coverage" not in resumed
    assert resumed["continue_review"] is True
    assert resumed["next_files"] == remaining[: server._AUDIT_BATCH_MAX_FILES]
    assert "submit receipts via next_tool" in resumed["next_action"]
    assert "rejected_leads" not in resumed["next_action"]
    assert "report_ready" not in resumed["next_action"]
    assert set(resumed["next_sources"]) == set(resumed["next_files"])
    assert resumed["remaining_file_count"] == len(remaining)
    assert set(resumed["remaining_phases"]) == REVIEW_PHASES - {"entry_points"}
    assert resumed["context_recovery_tool"] == "get_run_status"
    if status == "AUDIT_INCOMPLETE":
        gaps = resumed["coverage_gaps"]
        assert gaps["remaining_files"] == remaining[: server._AUDIT_BATCH_MAX_FILES]
        assert gaps["remaining_file_count"] == len(remaining)
        assert gaps["remaining_files_truncated"] is True
    assert engine.state.software_audit == original
    restored = recovered["software_audit"]
    assert restored["audit_prompt"] == original["audit_prompt"]
    assert restored["coverage"]["files"] == paths
    assert restored["coverage"]["reviewed_file_count"] == 140
    assert "reviews" not in restored["coverage"]
    compact = default_status["software_audit"]
    assert "audit_prompt" not in compact and "coverage" not in compact
    assert compact["coverage_summary"]["reviewed_files"] == 140
    assert compact["coverage_summary"]["total_files"] == 495
    assert "include_audit_details=True" in compact["full_details"]
    assert len(json.dumps(default_status)) < 5000
    size = len(json.dumps(resumed, separators=(",", ":")))
    batch_size = len(json.dumps(resumed["next_files"], separators=(",", ":")))
    assert size < 5000 + 2 * batch_size
    assert size < len(json.dumps(original, separators=(",", ":"))) * 0.1


def test_audit_batches_are_sized_by_source_bytes(tmp_path, monkeypatch):
    """Small files share a large batch; a big file is returned alone."""
    # Arrange
    monkeypatch.setattr(server, "_AUDIT_BATCH_MAX_BYTES", 1000)
    monkeypatch.setattr(server, "_AUDIT_BATCH_MAX_FILES", 5)
    for name, size in [("a.py", 100), ("b.py", 100), ("big.py", 5000), ("c.py", 1)]:
        (tmp_path / name).write_text("x" * size, encoding="utf-8")
    small = [f"s{index}.py" for index in range(7)]
    for name in small:
        (tmp_path / name).write_text("x", encoding="utf-8")

    # Act
    first = server._audit_batch(tmp_path, ["a.py", "b.py", "big.py", "c.py"])
    alone = server._audit_batch(tmp_path, ["big.py", "c.py"])
    capped = server._audit_batch(tmp_path, small)

    # Assert
    assert first == ["a.py", "b.py"]
    assert alone == ["big.py"]
    assert capped == small[:5]


def test_audit_batches_keep_related_files_together(tmp_path):
    """A batch stays in one folder; a small folder may join the next in its module."""
    # Arrange
    paths = [
        "api/a/One.java",
        "api/a/Two.java",
        "api/b/Three.java",
        "web/Four.ts",
        *[f"svc/x/F{index}.java" for index in range(5)],
        "svc/y/G.java",
    ]
    for name in paths:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x", encoding="utf-8")

    # Act
    small_folders = server._audit_batch(tmp_path, paths)
    full_folder = server._audit_batch(tmp_path, paths[4:])

    # Assert
    assert small_folders == ["api/a/One.java", "api/a/Two.java", "api/b/Three.java"]
    assert full_folder == paths[4:9]


def test_audit_batch_sources_are_numbered_and_skip_unreadable_files(tmp_path):
    """The host reviews numbered text; a non-UTF-8 file is left for the host to open."""
    # Arrange
    (tmp_path / "a.py").write_text("first\nsecond\n", encoding="utf-8")
    (tmp_path / "bin.dat").write_bytes(b"\xff\xfe\x00")

    # Act
    handoff = server._audit_batch_handoff(
        tmp_path, ["a.py", "bin.dat", "gone.py"], preflight_done=True
    )

    # Assert
    assert handoff["next_files"] == ["a.py", "bin.dat", "gone.py"]
    assert handoff["next_sources"] == {"a.py": "1|first\n2|second"}
    assert handoff["read_source_locally"] == ["bin.dat", "gone.py"]


@pytest.mark.parametrize("text", ["x" * 25, "x\n" * 10])
def test_audit_oversized_numbered_source_requires_full_local_read(
    tmp_path, monkeypatch, text
):
    """Raw size or numbering overhead can exceed the budget, even for the first file."""
    # Arrange
    inline_budget = 24
    monkeypatch.setattr(server, "_AUDIT_BATCH_MAX_BYTES", inline_budget)
    (tmp_path / "large.py").write_bytes(text.encode("utf-8"))

    # Act
    result = server._audit_batch_handoff(tmp_path, ["large.py"], preflight_done=True)

    # Assert
    assert result["next_files"] == result["read_source_locally"] == ["large.py"]
    assert result["next_sources"] == {}


def test_audit_batch_source_waits_for_preflight_and_skips_generated_files(tmp_path):
    """No source is sent before the preflight, and generated files are never sent."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "client.py").write_text(
        "# Code generated by openapi. DO NOT EDIT.\nx = 2\n", encoding="utf-8"
    )

    # Act
    before = server._audit_batch_handoff(
        tmp_path, ["app.py", "client.py"], preflight_done=False
    )
    after = server._audit_batch_handoff(
        tmp_path, ["app.py", "client.py"], preflight_done=True
    )

    # Assert
    assert "next_sources" not in before
    assert "generation_preflight_done=true" in before["generation_preflight"]
    assert "generator_sources" not in before
    assert after["next_files"] == ["app.py"]
    assert after["next_sources"] == {"app.py": "1|x = 1"}


def test_preflight_sends_generator_configuration_and_does_not_resend_it(tmp_path):
    """Generator configuration arrives as numbered text, then is reused."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    root = engine.repo_root
    (root / "package.json").write_text(
        '{"scripts":{"gen":"openapi"}}\n', encoding="utf-8"
    )
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    report = "report.md"
    paths = ["app.py", "package.json"]

    # Act
    preflight = server._audit_batch_handoff(root, paths, preflight_done=False)
    remembered = remember_audit_sources(
        engine,
        {**preflight, "output_path": report, "next_action": "preflight"},
        allow_reuse=False,
    )
    review = server._audit_batch_handoff(root, paths, preflight_done=True)
    reused = remember_audit_sources(
        engine,
        {**review, "output_path": report, "next_action": "review"},
        allow_reuse=True,
    )

    # Assert
    assert "next_sources" not in remembered
    assert remembered["generator_sources"] == {
        "package.json": '1|{"scripts":{"gen":"openapi"}}'
    }
    assert "app.py" not in remembered["generator_sources"]
    assert reused["reuse_sources"] == ["package.json"]
    assert "package.json" not in reused["next_sources"]
    assert reused["next_sources"]["app.py"] == "1|x = 1"


def test_audit_batch_names_forced_high_risk_files_before_the_receipt(tmp_path):
    """A host learns a path-forced risk from the handoff, not from a rejected receipt."""
    # Arrange
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "proxy.conf.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "src" / "styles.css").write_text("a {}\n", encoding="utf-8")
    (tmp_path / "plain.py").write_text("x = 1\n", encoding="utf-8")

    # Act
    forced = server._audit_batch_handoff(
        tmp_path, ["src/proxy.conf.json", "src/styles.css"], preflight_done=True
    )
    plain = server._audit_batch_handoff(tmp_path, ["plain.py"], preflight_done=True)

    # Assert
    assert forced["required_high_risk"] == {"src/proxy.conf.json": "proxy"}
    assert "path:line" in forced["high_risk_receipt_guidance"]
    assert "required_high_risk" not in plain


@pytest.mark.parametrize(
    ("relative", "text"),
    [
        ("src/Api.AssemblyInfo.cs", "class A {}"),
        ("src/client_generated.ts", "export {}"),
        ("src/app.bundle.js", "x()"),
        ("src/out/app.js", "x()"),
        ("src/thrift.java", "// Autogenerated by Thrift Compiler\nclass T {}"),
        ("src/Parser.java", "// Generated from Expr.g4 by ANTLR 4.13\nclass P {}"),
        ("src/model.ts", "/* DO NOT EDIT: generated by tooling */\nexport {}"),
        ("src/schema.py", "# This file is machine-generated\nx = 1"),
        ("Api/Migrations/20261130_Init.cs", "class Init {}"),
        ("Api/bin/Debug/Api.cs", "class A {}"),
        ("Api/obj/Api.cs", "class A {}"),
        ("Api/publish/appsettings.json", "{}"),
        ("web/node_modules/lib/index.js", "x()"),
        ("web/dist/main.js", "x()"),
        ("web/coverage/lcov-report/app.js", "x()"),
        ("Api/Forms/Main.Designer.cs", "class M {}"),
        ("Api/Data/AppDbContextModelSnapshot.cs", "class S {}"),
        ("api/.openapi-generator/FILES", "x"),
        ("api/.openapi-generator/client.ts", "export {}"),
        ("api/generated-sources/Client.java", "class C {}"),
        ("api/gen/client.ts", "export {}"),
        ("web/build/main.js", "x()"),
        ("web/.angular/cache/app.js", "x()"),
    ],
)
def test_audit_inventory_excludes_more_generated_sources(tmp_path, relative, text):
    """Common generator names, folders, and headers never reach the audit prompt."""
    # Arrange
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Handwritten.java").write_text("class H {}", encoding="utf-8")

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    assert inventory["files"] == ["src/Handwritten.java"]


def test_audit_inventory_excludes_untracked_gitignored_files(repo):
    """Git decides what .gitignore hides; a committed file stays in scope."""
    # Arrange
    from tests.conftest import commit_all, git

    (repo / ".gitignore").write_text(
        "local/\n*.secret.ts\n!keep.secret.ts\n", encoding="utf-8"
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.ts").write_text("export {}", encoding="utf-8")
    (repo / "src" / "keep.secret.ts").write_text("export {}", encoding="utf-8")
    (repo / "src" / "committed.secret.ts").write_text("export {}", encoding="utf-8")
    commit_all(repo)
    git(repo, "add", "-f", "src/committed.secret.ts")
    commit_all(repo, "force-add")
    (repo / "src" / "draft.secret.ts").write_text("export {}", encoding="utf-8")
    (repo / "local").mkdir()
    (repo / "local" / "tool.ts").write_text("export {}", encoding="utf-8")

    # Act
    inventory = audit_inventory(repo)

    # Assert
    assert inventory["files"] == [
        "src/app.ts",
        "src/committed.secret.ts",
        "src/keep.secret.ts",
    ]
    assert inventory["gitignored_file_count"] == 2


def test_audit_inventory_excludes_linguist_generated_attributes(tmp_path):
    """Paths .gitattributes marks linguist-generated are excluded; unset rules keep them."""
    # Arrange
    (tmp_path / ".gitattributes").write_text(
        "api/** linguist-generated=true\n*.gen.ts linguist-generated\n",
        encoding="utf-8",
    )
    api = tmp_path / "api"
    api.mkdir()
    (api / "Client.java").write_text("class C {}", encoding="utf-8")
    (api / "Keep.java").write_text("class K {}", encoding="utf-8")
    (api / ".gitattributes").write_text(
        "Keep.java -linguist-generated\n", encoding="utf-8"
    )
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "types.gen.ts").write_text("export {}", encoding="utf-8")
    (tmp_path / "web" / "app.ts").write_text("export {}", encoding="utf-8")

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    # Git's api/** rule also covers api/.gitattributes.
    assert inventory["files"] == [
        ".gitattributes",
        "api/Keep.java",
        "web/app.ts",
    ]


def test_gitlab_ci_scanner_exclusions_stay_in_the_audit(tmp_path, caplog):
    """DS_EXCLUDED_PATHS and SAST_EXCLUDED_PATHS are reported but never hide files."""
    # Arrange
    (tmp_path / ".gitlab-ci.yml").write_text(
        "include:\n  - template: Jobs/SAST.gitlab-ci.yml\n"
        "variables:\n"
        '  SAST_EXCLUDED_PATHS: "docs, **/*.spec.ts, scripts/tool.py, $EXTRA"\n'
        "dependency_scanning:\n"
        "  variables:\n"
        "    DS_EXCLUDED_PATHS:\n"
        "      value: e2e/**\n"
        "      description: Skip end-to-end suites\n"
        "sast:\n"
        "  variables:\n"
        '    SAST_EXCLUDED_PATHS: "docs, **/*.spec.ts, scripts/tool.py, docs"\n'
        "build:\n  script: [!reference [.setup, script]]\n",
        encoding="utf-8",
    )
    service = tmp_path / "service"
    service.mkdir()
    (service / ".gitlab-ci.yml").write_text(
        "variables:\n  SAST_EXCLUDED_PATHS: fixtures\n", encoding="utf-8"
    )
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / ".gitlab-ci.yml").write_text("variables: [\n", encoding="utf-8")
    for relative in [
        "docs/guide/setup.py",
        "web/app.spec.ts",
        "web/app.ts",
        "scripts/tool.py",
        "scripts/keep.py",
        "e2e/login/flow.ts",
        "service/fixtures/data.json",
        "service/main.py",
        "fixtures/root.json",
    ]:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n", encoding="utf-8")

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    # Scanner-only variables never remove handwritten files from the audit.
    assert inventory["files"] == [
        ".gitlab-ci.yml",
        "broken/.gitlab-ci.yml",
        "docs/guide/setup.py",
        "e2e/login/flow.ts",
        "fixtures/root.json",
        "scripts/keep.py",
        "scripts/tool.py",
        "service/.gitlab-ci.yml",
        "service/fixtures/data.json",
        "service/main.py",
        "web/app.spec.ts",
        "web/app.ts",
    ]
    assert [
        (
            item["path"],
            item["variable"],
            item["patterns"],
            item["scanner_skipped_files"],
        )
        for item in inventory["ci_exclusions"]
    ] == [
        (
            ".gitlab-ci.yml",
            "SAST_EXCLUDED_PATHS",
            ["docs", "**/*.spec.ts", "scripts/tool.py"],
            3,
        ),
        (".gitlab-ci.yml", "DS_EXCLUDED_PATHS", ["e2e/**"], 1),
        ("service/.gitlab-ci.yml", "SAST_EXCLUDED_PATHS", ["fixtures"], 1),
    ]
    assert "broken/.gitlab-ci.yml" in caplog.text


@pytest.mark.parametrize(
    "ci_text",
    [
        "",
        "# comments only\n",
        "- top\n- level\n",
        "variables:\n",
        "variables: [a, b]\n",
        "variables:\n  SAST_EXCLUDED_PATHS:\n  DS_EXCLUDED_PATHS: ~\n",
        "variables:\n  SAST_EXCLUDED_PATHS: ''\n  DS_EXCLUDED_PATHS: '   '\n",
        "variables:\n  SAST_EXCLUDED_PATHS: ' , ,, '\n",
        "variables:\n  SAST_EXCLUDED_PATHS: 5\n  DS_EXCLUDED_PATHS: true\n",
        "variables:\n  SAST_EXCLUDED_PATHS: [a, b]\n",
        "variables:\n  SAST_EXCLUDED_PATHS:\n    value:\n",
        "variables:\n  DS_EXCLUDED_PATHS:\n    description: no value\n",
        "variables:\n  SAST_EXCLUDED_PATHS: !reference [.base, variables, P]\n",
        "sast:\n",
        "sast:\n  variables:\n",
        "variables:\n  SAST_EXCLUDED_PATHS: a\n  SAST_EXCLUDED_PATHS: b\n",
        "variables:\n  SAST_EXCLUDED_PATHS: '/, $EXTRA, src/[z-a]*'\n",
    ],
)
def test_missing_null_or_empty_ci_exclusions_change_nothing(tmp_path, ci_text):
    """Absent, null, empty, non-text, or invalid CI exclusion values never fail the inventory."""
    # Arrange
    (tmp_path / ".gitlab-ci.yml").write_text(ci_text, encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    assert inventory["files"] == [".gitlab-ci.yml", "app.py"]
    assert inventory["ci_exclusions"] == []


def test_audit_consent_withholds_source_until_the_generation_preflight(
    tmp_path, monkeypatch
):
    """The consent response lists the first batch but sends no source yet."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    result = server._software_audit_result(engine, "generate_report")

    # Assert
    assert result["next_files"] == ["app.java"]
    assert "next_sources" not in result
    assert "generation_preflight" in result
    assert "generation_preflight" not in engine.state.software_audit


def test_review_context_discovers_guidance_and_invalidates_changed_sources(tmp_path):
    """Keep guidance and documentation attestations tied to current project files."""
    # Arrange
    for name in (
        "AGENTS.md",
        ".github/copilot-instructions.md",
        ".cursor/rules/review.mdc",
        ".github/skills/review/SKILL.md",
        ".agents/skills/review/SKILL.md",
        "pyproject.toml",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("project guidance or version\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    guidance = coverage["guidance_files"]
    context = AuditReviewContext.model_validate(
        {
            "guidance": [
                {"path": name, "assessment": "Applies to this checkout."}
                for name in guidance
            ],
            "documentation": [
                {
                    "component": "Python",
                    "version": "3.15",
                    "source_path": "pyproject.toml",
                    "url": "https://docs.python.org/3/",
                    "status": "unavailable",
                    "assessment": "Publisher page could not be reached.",
                }
            ],
        }
    )

    # Act
    coverage["review_context"] = record_review_context(tmp_path, coverage, context)
    report = tmp_path / "report.md"
    report.write_text("# Report\n", encoding="utf-8")
    append_coverage_appendix(report, coverage)

    # Assert
    assert set(guidance) == {
        "AGENTS.md",
        ".github/copilot-instructions.md",
        ".cursor/rules/review.mdc",
        ".github/skills/review/SKILL.md",
        ".agents/skills/review/SKILL.md",
    }
    assert review_context_current(tmp_path, coverage)
    assert "unavailable https://docs.python.org/3/" in report.read_text(
        encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text("changed\n", encoding="utf-8")
    assert not review_context_current(tmp_path, coverage)
    (tmp_path / "pyproject.toml").write_text(
        "project guidance or version\n", encoding="utf-8"
    )
    (tmp_path / "CLAUDE.md").write_text("New guidance\n", encoding="utf-8")
    assert not review_context_current(tmp_path, coverage)


def test_review_context_rejects_missing_guidance_and_unsafe_documentation(tmp_path):
    """Do not accept an incomplete guidance list or non-HTTPS publisher URL."""
    # Arrange
    (tmp_path / "AGENTS.md").write_text("Rules\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    missing = AuditReviewContext.model_validate(_empty_review_context())

    # Act
    with pytest.raises(ValueError, match="every discovered project guidance"):
        record_review_context(tmp_path, coverage, missing)
    # Assert
    with pytest.raises(ValueError, match="HTTPS"):
        AuditReviewContext.model_validate(
            {
                "guidance": [],
                "documentation": [
                    {
                        "component": "Python",
                        "version": "3.15",
                        "source_path": "AGENTS.md",
                        "url": "http://example.org/docs",
                        "status": "read",
                        "assessment": "Contract.",
                    }
                ],
            }
        )


def test_audit_requires_review_context_before_source_and_completion(
    tmp_path, monkeypatch
):
    """Do not release the batch or accept a stale context for a new audit."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "AGENTS.md").write_text("Rules\n", encoding="utf-8")
    (engine.repo_root / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    initial = _record_human_audit(engine)
    review_context = {
        "guidance": [{"path": "AGENTS.md", "assessment": "Applies."}],
        "documentation": [
            {
                "component": "Python",
                "version": "unknown",
                "source_path": "pyproject.toml",
                "url": "https://docs.python.org/3/",
                "status": "unavailable",
                "assessment": "Publisher page unavailable.",
            }
        ],
        "stack_limitation": "Runtime version is not declared.",
    }

    async def exercise():
        """Submit missing, complete, and then stale context."""
        missing = await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={"generation_preflight_done": True},
        )
        accepted = await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "generation_preflight_done": True,
                "review_context": review_context,
            },
        )
        (engine.repo_root / "AGENTS.md").write_text("Changed rules\n", encoding="utf-8")
        stale = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        return missing, accepted, stale

    # Act
    missing, accepted, stale = asyncio.run(exercise())

    # Assert
    assert initial["guidance_files"] == ["AGENTS.md"]
    assert missing["status"] == "ERROR" and "review_context" in missing["reason"]
    assert accepted["status"] == "AUDIT_IN_PROGRESS" and "next_sources" in accepted
    assert stale["status"] == "ERROR" and "changed" in stale["reason"]


@pytest.mark.parametrize(
    "progress, accepted",
    [
        (
            {
                "generation_preflight_done": True,
                "generated_exclusions": [],
                "review_context": _empty_review_context(),
            },
            True,
        ),
        ({"generated_exclusions": []}, False),
        ({"generation_preflight_done": True, "message": ""}, False),
    ],
)
def test_message_is_optional_only_for_preflight_completion(
    tmp_path, monkeypatch, progress, accepted
):
    """Release reviewed source for the documented preflight payload only."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    _record_human_audit(engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(), str(engine.repo_root), progress=progress
        )
    )

    # Assert
    if accepted:
        assert result["status"] == "AUDIT_IN_PROGRESS"
        assert result["progress"]["message"]
        assert "app.py" in result["next_sources"]
    else:
        assert result["status"] == "ERROR"
        assert "message" in result["reason"]
        assert "next_sources" not in result
    assert (
        engine.state.software_audit["coverage"].get("generation_preflight_done", False)
        is accepted
    )


@pytest.mark.parametrize("status", ["FIX_FROM_AUDIT_REPORT", "ERROR", "DONE"])
def test_repeated_audit_polls_do_not_resend_saved_receipts(
    tmp_path, monkeypatch, status
):
    """A host waiting on selected fixes must not receive the full review history each poll."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    paths = [f"src/Service{index:03}.java" for index in range(495)]
    saved = {
        "status": status,
        "choice": "fix_from_report" if status != "DONE" else "done",
        "output_path": str(tmp_path / "audit.md"),
        "report_complete": True,
        "audit_prompt": render_audit_prompt(datetime.now(UTC), "abc123"),
        # The one-time fix rules were already sent with the selection.
        "fix_rules_delivered": True,
        "selected_items": [
            {"id": "R01", "severity": "High", "location": "a:1", "problem": "x"}
        ],
        "coverage": {
            "files": paths,
            "reviews": {
                path: {"path": path, "sha256": "a" * 64, "assessment": "x" * 300}
                for path in paths
            },
            "completed_phases": sorted(REVIEW_PHASES),
            "truncated": False,
        },
    }
    engine.record_software_audit(saved)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    polls = [
        asyncio.run(
            server.choose_software_audit_action(_context(), str(engine.repo_root))
        )
        for _ in range(3)
    ]

    # Assert
    for poll in polls:
        assert poll["status"] == status
        assert "coverage" not in poll and "audit_prompt" not in poll
        assert "fix_rules" not in poll
        assert poll["coverage_summary"]["reviewed_files"] == 495
        assert poll["selected_items"] == saved["selected_items"]
        assert len(json.dumps(poll)) < 3000
    assert engine.state.software_audit == saved


def test_fix_rules_are_sent_once_with_the_selected_items(tmp_path, monkeypatch):
    """The review prompt omits fix rules; the first selection response carries them."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    engine.record_software_audit(
        {
            "status": "FIX_FROM_AUDIT_REPORT",
            "choice": "fix_from_report",
            "selected_items": [
                {"id": "R01", "severity": "Low", "location": "a:1", "problem": "x"}
            ],
        }
    )
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    first, second = (
        asyncio.run(
            server.choose_software_audit_action(_context(), str(engine.repo_root))
        )
        for _ in range(2)
    )

    # Assert
    assert first["fix_rules"] == audit_fix_rules()
    assert "fix_rules" not in second
    assert "fix_rules_delivered" not in second
    assert engine.state.software_audit["fix_rules_delivered"] is True


def test_first_audit_response_keeps_the_prompt_and_later_reads_omit_it(
    tmp_path, monkeypatch
):
    """Deliver the prompt once. A status poll must not send it again."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    first = _record_human_audit(engine)
    again = asyncio.run(
        server.choose_software_audit_action(_context(), str(engine.repo_root))
    )
    audit = server.get_run_status(str(engine.repo_root))["software_audit"]
    recovered = server.get_run_status(
        str(engine.repo_root), include_audit_details=True
    )["software_audit"]

    # Assert
    assert first["status"] == "GENERATE_AUDIT_REPORT"
    assert "Follow audit_prompt exactly" in first["message"]
    assert "## Evidence required before a finding" in first["audit_prompt"]
    assert first["coverage"]["files"] == ["app.java"]
    assert "audit_prompt" not in again and "coverage" not in again
    assert again["next_files"] == ["app.java"]
    assert again["next_tool"] == first["next_tool"] == "choose_software_audit_action"
    assert "generation_preflight" in again["next_action"]
    assert "next_sources" not in again["next_action"] and "next_sources" not in again
    assert "audit_prompt" not in audit and "coverage" not in audit
    assert "already delivered" in audit["message"]
    assert recovered["audit_prompt"] == first["audit_prompt"]
    assert recovered["coverage"]["files"] == ["app.java"]


def test_status_poll_does_not_consume_the_first_prompt_delivery(tmp_path, monkeypatch):
    """A status read before the handoff must not claim the prompt was already sent."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    workflow.start(engine)
    while engine.state.workflow["current"] < 6:
        workflow.advance(engine)
    prompt = render_audit_prompt(datetime.now(UTC), "abc123")
    engine.record_software_audit(
        {
            "status": "GENERATE_AUDIT_REPORT",
            "choice": "generate_report",
            "repo_root": str(engine.repo_root),
            "output_path": str(tmp_path / "audit.md"),
            "audit_prompt": prompt,
            "coverage": {
                "files": ["app.java"],
                "reviews": {},
                "completed_phases": [],
                "truncated": False,
            },
            "message": "Follow audit_prompt exactly. Inventory paths are in coverage.files.",
        }
    )
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    status = server.get_run_status(str(engine.repo_root))["software_audit"]
    pending_after_poll = engine.state.software_audit.get("prompt_delivered")
    first = asyncio.run(server.complete_security_run(_context(), str(engine.repo_root)))
    second = asyncio.run(
        server.generate_local_report(_context(), str(engine.repo_root))
    )

    # Assert
    assert "audit_prompt" not in status and "coverage" not in status
    assert "not been delivered" in status["message"]
    assert "already delivered" not in status["message"]
    assert pending_after_poll is not True
    assert first.structured_content["audit_prompt"] == prompt
    assert first.structured_content["coverage"]["files"] == ["app.java"]
    assert "full_details" not in first.structured_content
    assert "not been delivered" not in first.structured_content["message"]
    assert "Follow audit_prompt exactly" in first.structured_content["message"]
    assert engine.state.software_audit["prompt_delivered"] is True
    assert "audit_prompt" not in second.structured_content
    assert second.structured_content["next_tool"] == "choose_software_audit_action"
    assert "repo_root only" in second.structured_content["next_action"]


def test_failed_prompt_delivery_save_can_be_retried(tmp_path, monkeypatch):
    """A failed state save must not consume the one prompt delivery."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    remembers = {"count": 0}
    original = engine._remember

    def flaky_remember():
        """Fail the save that records delivery, after the audit itself is stored."""
        remembers["count"] += 1
        if remembers["count"] == 2:
            raise OSError("disk full")
        original()

    monkeypatch.setattr(engine, "_remember", flaky_remember)

    # Act
    with pytest.raises(OSError, match="disk full"):
        _record_human_audit(engine)
    pending_after_failure = engine.state.software_audit.get("prompt_delivered")
    monkeypatch.setattr(engine, "_remember", original)
    delivered = asyncio.run(
        server.choose_software_audit_action(_context(), str(engine.repo_root))
    )

    # Assert
    assert pending_after_failure is not True
    assert "## Evidence required before a finding" in delivered["audit_prompt"]
    assert engine.state.software_audit["prompt_delivered"] is True


def _pending_prompt(engine, prompt, report: Path):
    """Store a generated audit whose prompt has not been sent to the host."""
    engine.record_software_audit(
        {
            "status": "GENERATE_AUDIT_REPORT",
            "choice": "generate_report",
            "repo_root": str(engine.repo_root),
            "output_path": str(report),
            "audit_prompt": prompt,
            "coverage": audit_inventory(engine.repo_root),
            "message": "Follow audit_prompt exactly. Inventory paths are in coverage.files.",
        }
    )


def test_first_progress_receipt_delivers_the_prompt_once(tmp_path, monkeypatch):
    """Send the prompt with the first progress receipt when no earlier result carried it."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    source = engine.repo_root / "app.java"
    source.write_text("class App {}", encoding="utf-8")
    (engine.repo_root / "other.java").write_text("class Other {}", encoding="utf-8")
    report = tmp_path / "audit.md"
    report.write_text("INCOMPLETE draft\n", encoding="utf-8")
    prompt = render_audit_prompt(datetime.now(UTC), "abc123")
    _pending_prompt(engine, prompt, report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    async def exercise():
        """Submit one reviewed file, then continue without another prompt."""
        first = await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Read the application entry.",
                "generation_preflight_done": True,
                "files": [
                    _receipt(
                        "app.java",
                        "Read the application entry.",
                        sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                    )
                ],
            },
        )
        second = await server.choose_software_audit_action(
            _context(), str(engine.repo_root)
        )
        return first, second

    # Act
    first, second = asyncio.run(exercise())

    # Assert
    assert first["audit_prompt"] == prompt
    assert "app.java" in first["coverage"]["files"]
    assert first["next_files"] == ["other.java"]
    assert first["next_sources"] == {"other.java": "1|class Other {}"}
    assert "next_sources" not in engine.state.software_audit
    assert "included in this response" in first["next_action"]
    assert "audit_prompt" not in second and "coverage" not in second
    assert "submit receipts via next_tool" in second["next_action"]
    assert "rejected_leads" not in second["next_action"]
    assert engine.state.software_audit["prompt_delivered"] is True


def test_failed_progress_delivery_save_can_be_retried(tmp_path, monkeypatch):
    """A failed delivery save after a progress receipt must leave the prompt available."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    source = engine.repo_root / "app.java"
    source.write_text("class App {}", encoding="utf-8")
    report = tmp_path / "audit.md"
    report.write_text("INCOMPLETE draft\n", encoding="utf-8")
    prompt = render_audit_prompt(datetime.now(UTC), "abc123")
    _pending_prompt(engine, prompt, report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    original = engine._remember

    def fail_delivery_save():
        """Reject only the save that marks the prompt delivered."""
        if engine.state.software_audit.get("prompt_delivered"):
            raise OSError("disk full")
        original()

    monkeypatch.setattr(engine, "_remember", fail_delivery_save)

    # Act
    with pytest.raises(OSError, match="disk full"):
        asyncio.run(
            server.choose_software_audit_action(
                _context(),
                str(engine.repo_root),
                progress={
                    "message": "Read the application entry.",
                    "files": [
                        _receipt(
                            "app.java",
                            "Read the application entry.",
                            sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                        )
                    ],
                },
            )
        )
    pending_after_failure = engine.state.software_audit.get("prompt_delivered")
    monkeypatch.setattr(engine, "_remember", original)
    delivered = asyncio.run(
        server.choose_software_audit_action(_context(), str(engine.repo_root))
    )

    # Assert
    assert pending_after_failure is not True
    assert engine.state.software_audit["status"] == "AUDIT_IN_PROGRESS"
    assert delivered["audit_prompt"] == prompt
    assert engine.state.software_audit["prompt_delivered"] is True


def test_audit_receipt_hash_is_computed_by_the_server(tmp_path):
    """A progress receipt names the file and the assessment. The server hashes it."""
    # Arrange
    root = tmp_path / "checkout"
    root.mkdir()
    source = root / "app.java"
    source.write_text("class App {}", encoding="utf-8")
    coverage = audit_inventory(root)

    # Act
    updated = record_audit_coverage(
        root,
        coverage,
        [_receipt("app.java", "Read the application entry.")],
        [],
    )

    # Assert
    assert (
        updated["reviews"]["app.java"]["sha256"]
        == hashlib.sha256(source.read_bytes()).hexdigest()
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"checklist": None}, "every checklist category"),
        ({"checklist": {"security": "none"}}, "performance"),
        ({"checklist_extra": {"performance": []}}, "performance"),
        (
            {"checklist_extra": {"locking": [{"line": 3, "note": "held across I/O"}]}},
            "line from 1 to 2",
        ),
        (
            {"checklist_extra": {"locking": [{"line": 1, "note": " "}]}},
            "invalid locking candidate",
        ),
        (
            {"checklist_extra": {"locking": [{"line": 1, "note": "held across I/O"}]}},
            "does not cite a caller",
        ),
        ({"rejected_leads": "Looked fine."}, "rejected_leads"),
        ({"risk": None}, 'needs risk "high" or "standard"'),
        (
            {"risk": "high"},
            'gives "none" for concurrency, resource_lifetime, exception_handling, error_handling',
        ),
        ({"phases": ["guesswork"]}, "unknown review phase"),
    ],
)
def test_summary_only_or_malformed_receipts_are_rejected(tmp_path, change, message):
    """A one-line assessment is not a review; every category needs a verdict."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt("app.py")
    if "checklist_extra" in change:
        receipt["checklist"].update(change.pop("checklist_extra"))
    receipt.update(change)

    # Act
    with pytest.raises(ValueError) as raised:
        record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert message in str(raised.value)


def test_high_risk_receipt_accepts_explained_none_or_candidates(tmp_path):
    """A deep-review "none" on a high-risk file passes once its guard is named."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt(
        "app.py",
        risk="high",
        rejected_leads=(
            "security: input is validated at line 1. concurrency: no shared state. "
            "exception_handling: the only call cannot raise. error_handling: no I/O."
        ),
    )
    receipt["checklist"]["resource_lifetime"] = [
        {"line": 2, "note": "file opened without a with block; caller app.py:1"}
    ]

    # Act
    updated = record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert updated["reviews"]["app.py"]["risk"] == "high"


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("src/api/UserController.java", "controller"),
        ("src/auth/login.service.ts", "auth, login"),
        ("db/schema.sql", ".sql"),
        ("deploy/Dockerfile.prod", "Dockerfile.prod"),
        ("frontend/.docker/nginx.conf", "nginx"),
        ("src/report/Formatter.java", None),
        ("src/api/UserControllerTest.java", None),
        ("src/core/mocks/mock_queries.json", None),
        ("src/latest.ts", None),
        ("src/features/patient-activities/list.component.ts", "patient"),
        ("src/features/patient-activities/list.component.scss", None),
    ],
)
def test_high_risk_paths_are_forced_and_tests_are_exempt(path, reason):
    """Trust-boundary, data, and deployment paths cannot be marked standard."""
    # Arrange
    from gitlab_security_mcp.audit.software_audit import forced_high_risk

    # Act
    result = forced_high_risk(path)

    # Assert
    assert result == reason


@pytest.mark.parametrize(
    ("risk", "leads", "message"),
    [
        ("standard", "security: no input.", 'must use risk "high"'),
        (
            "high",
            "security, concurrency, resource_lifetime, exception_handling, "
            "error_handling: nothing here.",
            "without citing the guard",
        ),
        (
            "high",
            "security, concurrency, resource_lifetime, exception_handling, "
            "error_handling: guarded at line 9.",
            "cites line 9",
        ),
        (
            "high",
            "security, concurrency, resource_lifetime, exception_handling, "
            "error_handling: guarded by Missing.java:3.",
            "cites Missing.java:3",
        ),
    ],
)
def test_high_risk_receipts_need_real_guard_citations(tmp_path, risk, leads, message):
    """A deep-review none must cite a guard line that exists in the checkout."""
    # Arrange
    (tmp_path / "AuthService.java").write_text("class A {\n}\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt("AuthService.java", risk=risk, rejected_leads=leads)

    # Act
    with pytest.raises(ValueError) as raised:
        record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert message in str(raised.value)


def test_guard_citations_in_other_files_and_host_ports_are_accepted(tmp_path):
    """A cited guard in another file passes; a host:port is not a file citation."""
    # Arrange
    (tmp_path / "AuthService.java").write_text("class A {\n}\n", encoding="utf-8")
    (tmp_path / "log").mkdir()
    (tmp_path / "log" / "Sanitizer.java").write_text("a\nb\nc\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt(
        "AuthService.java",
        risk="high",
        rejected_leads=(
            "security, concurrency, resource_lifetime, exception_handling, "
            "error_handling: redacted by Sanitizer.java:3 before api.example.com:443."
        ),
    )

    # Act
    updated = record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert updated["reviews"]["AuthService.java"]["risk"] == "high"


@pytest.mark.parametrize(
    ("name", "cited"),
    [
        (".gitlab-ci.yml", ".gitlab-ci.yml"),
        (".gitlab-ci.yml", "./.gitlab-ci.yml"),
        ("frontend/.docker/Dockerfile", "frontend/.docker/Dockerfile"),
    ],
)
def test_high_risk_receipts_accept_ci_and_dockerfile_path_citations(
    tmp_path, name, cited
):
    """Accept a real line in a dotfile or extensionless Dockerfile, not a fake one."""
    # Arrange
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# Work limit\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    leads = (
        "security, concurrency, resource_lifetime, exception_handling, "
        "error_handling: guard at "
    )
    receipt = _receipt(name, risk="high", rejected_leads=f"{leads}{cited}:1")

    # Act
    accepted = record_audit_coverage(tmp_path, coverage, [receipt], [])
    receipt["rejected_leads"] = f"{leads}{cited}:2"
    with pytest.raises(ValueError, match="not a line"):
        record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert name in accepted["reviews"]


def test_empty_high_risk_file_requires_citation_from_a_real_caller(tmp_path):
    """Reject a fabricated line in an empty file and accept a real reference."""
    # Arrange
    name = "proxy.conf.json"
    (tmp_path / name).touch()
    (tmp_path / "config.json").write_text(
        '{"proxyConfig": "proxy.conf.json"}\n', encoding="utf-8"
    )
    coverage = audit_inventory(tmp_path)
    leads = (
        "security, concurrency, resource_lifetime, exception_handling, "
        "error_handling: empty proxy configuration referenced at "
    )
    receipt = _receipt(name, risk="high", rejected_leads=leads + "line 1.")

    # Act
    with pytest.raises(ValueError, match="file has no lines"):
        record_audit_coverage(tmp_path, coverage, [receipt], [])
    receipt["rejected_leads"] = leads + "config.json:1."
    result = record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Assert
    assert name in result["reviews"]


@pytest.mark.parametrize(
    ("name", "kept"),
    [
        ("Dockerfile", True),
        ("Dockerfile.prod", True),
        ("api.dockerfile", True),
        ("Containerfile", True),
        ("dockerfile-notes.txt", False),
    ],
)
def test_container_file_variants_are_inventoried(tmp_path, name, kept):
    """Dockerfile variants are reviewed, not just a file named exactly Dockerfile."""
    # Arrange
    (tmp_path / name).write_text("FROM alpine:3\n", encoding="utf-8")

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    assert (name in inventory["files"]) is kept


def test_phase_needs_a_recording_receipt_or_a_reason(tmp_path):
    """Phases are accepted from per-file evidence, never as a bare list of names."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)

    # Act
    with pytest.raises(ValueError, match="data_access cannot be completed"):
        record_audit_coverage(tmp_path, coverage, [_receipt("app.py")], ["data_access"])
    updated = record_audit_coverage(
        tmp_path,
        coverage,
        [_receipt("app.py", phases=["entry_points"])],
        ["entry_points"],
        not_applicable_phases={"ui_siblings": "No UI in this checkout."},
    )

    # Assert
    assert updated["completed_phases"] == ["entry_points", "ui_siblings"]
    assert updated["not_applicable_phases"] == {
        "ui_siblings": "No UI in this checkout."
    }


def test_last_handoff_returns_every_candidate_line(tmp_path):
    """The report is built from server-held notes, not from compacted context."""
    # Arrange
    (tmp_path / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt("app.py")
    receipt["checklist"]["iso8601_datetime"] = [
        {
            "line": 2,
            "note": "startFrom uses a space-separated timestamp; caller app.py:1",
        }
    ]
    coverage = record_audit_coverage(tmp_path, coverage, [receipt], [])

    # Act
    handoff = server._audit_review_handoff(
        tmp_path, {"status": "AUDIT_IN_PROGRESS"}, coverage
    )

    # Assert
    assert handoff["remaining_file_count"] == 0
    assert handoff["candidate_notes"] == [
        {
            "path": "app.py",
            "category": "iso8601_datetime",
            "line": 2,
            "note": "startFrom uses a space-separated timestamp; caller app.py:1",
        }
    ]
    assert handoff["rejected_leads"] == [
        {
            "path": "app.py",
            "rejected_leads": "security: no external input reaches a sink in this file.",
        }
    ]


def test_routine_handoff_is_short_and_last_handoff_carries_the_report_guide(
    tmp_path,
):
    """Repeat full instructions only when the host may need them; end with the report rules."""
    # Arrange
    for name in ("a.py", "Dockerfile"):
        (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
    prompt = render_audit_prompt(datetime.now(UTC), "abc123")
    exclusion = {"path": "gen.py", "evidence": {}}
    coverage = record_audit_coverage(
        tmp_path, audit_inventory(tmp_path), [_receipt("a.py")], []
    )
    leads = ", ".join(CHECKLIST_CATEGORIES) + ": line 1 is a constant."
    finished = record_audit_coverage(
        tmp_path,
        deepcopy(coverage),
        [_receipt("Dockerfile", risk="high", rejected_leads=leads)],
        [],
    )
    coverage["generated_exclusions"] = [exclusion]
    coverage["generation_preflight_done"] = True
    status = {"status": "AUDIT_IN_PROGRESS"}

    # Act
    routine = server._audit_review_handoff(
        tmp_path, status, coverage, routine=True, audit_prompt=prompt
    )
    resumed = server._audit_review_handoff(
        tmp_path, status, coverage, audit_prompt=prompt
    )
    last = server._audit_review_handoff(
        tmp_path, status, finished, routine=True, audit_prompt=prompt
    )

    # Assert
    assert routine["next_action"] == server._AUDIT_ROUTINE_ACTION
    assert "do not end the turn" in routine["next_action"]
    assert routine["generated_exclusion_count"] == 1
    assert "generated_exclusions" not in routine
    assert "report_guide" not in routine
    assert "Dockerfile" in routine["required_high_risk"]
    assert routine["required_high_risk"] == resumed["required_high_risk"]
    assert "high_risk_receipt_guidance" not in routine
    assert "path:line" in resumed["high_risk_receipt_guidance"]
    assert resumed["generated_exclusions"] == [exclusion]
    assert "Do not read the output_path draft." in resumed["next_action"]
    assert len(routine["next_action"]) < len(resumed["next_action"]) / 2
    guide = last["report_guide"]
    assert guide.startswith("## Severity")
    assert "### 7. Selectable findings" in guide
    assert "### 9. Investigated and rejected" in guide
    assert "## Per-file review checklist" not in guide
    assert "## Guidelines for the auditor" not in guide
    assert len(guide) < len(prompt) / 3
    assert "report_guide" in last["next_action"]
    assert "report_ready=True" in last["next_action"]
    assert "one receipt per file" not in last["next_action"]


def test_audit_recovery_returns_candidate_notes_instead_of_every_receipt(
    tmp_path, monkeypatch
):
    """Context recovery must not resend receipts the server already validated."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    receipt = _receipt("app.py")
    receipt["checklist"]["general_defect"] = [
        {"line": 2, "note": "y is unused; caller app.py:1"}
    ]
    coverage = record_audit_coverage(
        engine.repo_root, audit_inventory(engine.repo_root), [receipt], []
    )
    engine.state.software_audit = {
        "status": "AUDIT_IN_PROGRESS",
        "output_path": str(tmp_path / "report.md"),
        "audit_prompt": "prompt",
        "prompt_delivered": True,
        "coverage": coverage,
    }
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    recovered = server.get_run_status(
        str(engine.repo_root), include_audit_details=True
    )["software_audit"]

    # Assert
    assert recovered["audit_prompt"] == "prompt"
    assert "reviews" not in recovered["coverage"]
    assert recovered["coverage"]["reviewed_file_count"] == 1
    assert recovered["coverage"]["candidate_notes"] == [
        {
            "path": "app.py",
            "category": "general_defect",
            "line": 2,
            "note": "y is unused; caller app.py:1",
        }
    ]
    assert recovered["coverage"]["rejected_leads"] == [
        {
            "path": "app.py",
            "rejected_leads": "security: no external input reaches a sink in this file.",
        }
    ]
    assert "reviews" in engine.state.software_audit["coverage"]


def test_rejected_receipt_keeps_valid_ones_and_resends_no_source(tmp_path, monkeypatch):
    """One bad receipt must not discard the batch or resend source the host already has."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    for name in ("a.py", "b.py", "c.py", "d.py"):
        (engine.repo_root / name).write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    _record_human_audit(engine)
    asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "preflight",
                "generation_preflight_done": True,
                "review_context": _empty_review_context(),
            },
        )
    )
    unexplained = _receipt("b.py", risk="high")
    malformed = _receipt("c.py")
    malformed["checklist"]["iso8601_datetime"] = "startFrom has no offset."
    wrong_shape = _receipt("d.py")
    invalid_lead = "Do not echo this invalid input."
    wrong_shape["rejected_leads"] = [invalid_lead]
    wrong_shape["risk"] = "medium"
    compact = {**_receipt("a.py"), "checklist": "all_none"}

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "batch",
                "files": [compact, unexplained, malformed, wrong_shape],
                "completed_phases": ["data_access"],
            },
        )
    )

    # Assert
    assert result["status"] == "ERROR"
    assert [item.get("path") for item in result["rejected_receipts"]] == [
        "d.py",
        "b.py",
        "c.py",
        None,
    ]
    assert "rejected_leads" in result["rejected_receipts"][0]["reason"]
    assert "risk" in result["rejected_receipts"][0]["reason"]
    assert invalid_lead not in json.dumps(result)
    assert "iso8601_datetime" in result["rejected_receipts"][2]["reason"]
    assert result["rejected_receipts"][3]["phase"] == "data_access"
    assert "next_sources" not in result and "next_files" not in result
    assert "resend only" in result["message"]
    saved = engine.state.software_audit["coverage"]
    assert set(saved["reviews"]) == {"a.py"}
    assert saved["reviews"]["a.py"]["checklist"] == _receipt("a.py")["checklist"]
    assert "data_access" not in saved["completed_phases"]
    assert result["progress"]["reviewed_files"] == 1


def test_audit_batch_counts_a_shared_caller_once(tmp_path, monkeypatch):
    """Check real citations without reading the same caller for every receipt."""
    # Arrange
    from gitlab_security_mcp.audit import software_audit

    caller = "caller.py"
    paths = ("a.py", "b.py")
    for name in (*paths, caller):
        (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipts = [
        {**_receipt(path), "rejected_leads": f"security: constants at {caller}:1"}
        for path in paths
    ]
    count_lines = software_audit._line_count
    reads = []

    def counted(path):
        """Record each file opened for line counting."""
        reads.append(path.name)
        return count_lines(path)

    monkeypatch.setattr(software_audit, "_line_count", counted)

    # Act
    saved = record_audit_coverage(tmp_path, coverage, receipts, [])

    # Assert
    assert set(saved["reviews"]) == set(paths)
    assert reads == [caller]


def test_audit_partial_receipts_reuse_source_but_changes_and_resume_replay_it(
    tmp_path, monkeypatch
):
    """Keep overlap out of routine payloads without hiding changed source."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    paths = ["a.py", "b.py", "c.py", "d.py"]
    for name in paths:
        (engine.repo_root / name).write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    _record_human_audit(engine)
    root = str(engine.repo_root)

    async def audit():
        """Run preflight, partial submissions, and explicit recovery."""
        first = await server.choose_software_audit_action(
            _context(),
            root,
            progress={
                "message": "preflight",
                "generation_preflight_done": True,
                "review_context": _empty_review_context(),
            },
        )
        partial = await server.choose_software_audit_action(
            _context(), root, progress={"message": "batch", "files": [_receipt("a.py")]}
        )
        (engine.repo_root / "c.py").write_text("x = 2\n", encoding="utf-8")
        changed = await server.choose_software_audit_action(
            _context(), root, progress={"message": "batch", "files": [_receipt("b.py")]}
        )
        resumed = await server.choose_software_audit_action(_context(), root)
        return first, partial, changed, resumed

    # Act
    first, partial, changed, resumed = asyncio.run(audit())

    # Assert
    assert list(first["next_sources"]) == paths
    assert partial["next_files"] == partial["reuse_sources"] == paths[1:]
    assert partial["next_sources"] == {}
    assert changed["reuse_sources"] == ["d.py"]
    assert changed["next_sources"] == {"c.py": "1|x = 2"}
    assert "reuse_sources" not in resumed
    assert resumed["next_sources"] == {"c.py": "1|x = 2", "d.py": "1|x = 1"}


def test_report_guide_is_sent_once_and_notes_only_when_changed(tmp_path, monkeypatch):
    """A resume after the last batch must not resend the unchanged report material."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")
    _record_human_audit(engine)
    root = str(engine.repo_root)

    def progress(receipt):
        """Submit one receipt through the tool."""
        return asyncio.run(
            server.choose_software_audit_action(
                _context(),
                root,
                progress={
                    "message": "batch",
                    "generation_preflight_done": True,
                    "review_context": _empty_review_context(),
                    "files": [receipt],
                },
            )
        )

    changed = _receipt("app.py")
    changed["checklist"]["general_defect"] = [
        {"line": 2, "note": "y is unused; caller app.py:1"}
    ]

    # Act
    final = progress(_receipt("app.py"))
    resumed = asyncio.run(server.choose_software_audit_action(_context(), root))
    updated = progress(changed)

    # Assert
    assert final["report_guide"].startswith("## Severity")
    assert final["candidate_notes"] == []
    assert "report_guide" not in resumed and "candidate_notes" not in resumed
    assert "already in context" in resumed["report_notes"]
    assert "report_guide" not in updated
    assert updated["candidate_notes"] == [
        {
            "path": "app.py",
            "category": "general_defect",
            "line": 2,
            "note": "y is unused; caller app.py:1",
        }
    ]
    assert "rejected_leads" not in resumed
    assert updated["rejected_leads"] == [
        {
            "path": "app.py",
            "rejected_leads": "security: no external input reaches a sink in this file.",
        }
    ]


def test_coverage_appendix_reports_scanner_only_paths_and_phase_reasons(tmp_path):
    """The appendix shows what GitLab scanners skip and why a phase did not apply."""
    # Arrange
    report = tmp_path / "report.md"
    report.write_text("# Report\n", encoding="utf-8")
    coverage = {
        "files": ["a.py"],
        "reviews": {"a.py": {}},
        "completed_phases": ["ui_siblings"],
        "not_applicable_phases": {"ui_siblings": "No UI in this checkout."},
        "ci_exclusions": [
            {
                "path": ".gitlab-ci.yml",
                "variable": "SAST_EXCLUDED_PATHS",
                "patterns": ["spec"],
                "scanner_skipped_files": 2,
            }
        ],
    }

    # Act
    append_coverage_appendix(report, coverage)

    # Assert
    text = report.read_text(encoding="utf-8")
    assert "Skipped by GitLab scanners only (SAST_EXCLUDED_PATHS" in text
    assert "still reviewed here: spec (2 files)" in text
    assert "Phase ui_siblings not applicable: No UI in this checkout." in text


def test_early_report_ready_delivers_the_prompt_once(tmp_path, monkeypatch):
    """Send the prompt with an early report_ready result, then omit it."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    (engine.repo_root / "app.java").write_text("class App {}", encoding="utf-8")
    report = tmp_path / "audit.md"
    report.write_text("INCOMPLETE draft\n", encoding="utf-8")
    prompt = render_audit_prompt(datetime.now(UTC), "abc123")
    _pending_prompt(engine, prompt, report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    async def exercise():
        """Reject the unfinished report, then continue the same scan."""
        first = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        second = await server.choose_software_audit_action(
            _context(), str(engine.repo_root)
        )
        return first, second

    # Act
    first, second = asyncio.run(exercise())

    # Assert
    assert first["status"] == "AUDIT_INCOMPLETE"
    assert first["audit_prompt"] == prompt
    assert first["next_files"] == ["app.java"]
    assert "included in this response" in first["next_action"]
    assert "audit_prompt" not in second and "coverage" not in second
    assert "Do not request audit_prompt again" in second["next_action"]
    assert engine.state.software_audit["prompt_delivered"] is True


def test_progress_draft_is_persisted_but_cannot_be_accepted_as_a_finished_report(
    tmp_path, monkeypatch
):
    """Full file coverage does not turn a progress-only draft into findings."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    source = engine.repo_root / "app.java"
    source.write_text("class App {}", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    context = _context()
    initial = _record_human_audit(engine)
    report = Path(initial["output_path"])
    asyncio.run(
        server.choose_software_audit_action(
            context,
            str(engine.repo_root),
            progress={
                "message": "Read the entry and caller.",
                "review_context": _empty_review_context(),
                "files": [
                    _receipt(
                        "app.java",
                        "Read implemented behavior and callers.",
                        phases=REVIEW_PHASES,
                        sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                    )
                ],
                "completed_phases": sorted(REVIEW_PHASES),
                "not_applicable_phases": [],
            },
        )
    )
    draft = report.read_text(encoding="utf-8")
    assert "1/1" in draft
    with report.open("a", encoding="utf-8") as stream:
        stream.write("\n### 7. Selectable findings\nNo selectable findings.\n")

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            context, str(engine.repo_root), report_ready=True
        )
    )

    # Assert
    assert result["status"] == "ITEMS_REQUIRED"
    assert "draft" in result["message"].lower()
    assert not engine.state.software_audit.get("report_complete")
    context.elicit.assert_not_called()


def test_progress_persistence_never_replaces_host_written_findings(
    tmp_path, monkeypatch
):
    """Keep the AI's report intact when a later progress receipt arrives."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    initial = _record_human_audit(engine)
    report = Path(initial["output_path"])
    findings = (
        "# Actual audit findings\n### 7. Selectable findings\nNo selectable findings.\n"
    )
    report.write_text(findings, encoding="utf-8")

    # Act
    asyncio.run(
        server.choose_software_audit_action(
            _context(), str(engine.repo_root), progress={"message": "Review complete."}
        )
    )

    # Assert
    assert report.read_text(encoding="utf-8") == findings


def test_fix_choice_argument_does_not_start_a_scan(tmp_path, monkeypatch):
    """A host-supplied fix choice is not consent to scan."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(), str(engine.repo_root), choice="fix_from_report"
        )
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit == {}


def test_scan_progress_then_report_ready_opens_the_exact_report(tmp_path, monkeypatch):
    """Finish the requested scan before offering unchecked native audit findings."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    boxes = Mock(return_value={"action": "accept", "content": {"finding_0": True}})
    monkeypatch.setattr(server.desktop_approval, "available", lambda: True)
    monkeypatch.setattr(server.desktop_approval, "ask_checkboxes", boxes)

    async def exercise():
        """Drive the same continuation the host AI receives after the scan choice."""
        initial = await asyncio.to_thread(
            server._software_audit_result,
            engine,
            "fix_from_report",
            select_after_report=True,
        )
        pending = await server.choose_software_audit_action(
            _context(), str(engine.repo_root)
        )
        assert pending["output_path"] == initial["output_path"]
        progress = await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Read controller and caller",
                "reviewed_files": 2,
                "total_files": 4,
                "generation_preflight_done": True,
                "review_context": _empty_review_context(),
            },
        )
        assert progress["progress"]["reviewed_files"] == 2
        assert progress["progress"]["total_files"] == 4
        assert progress["continue_review"] is True
        assert "report_ready=True" in progress["next_action"]
        assert not boxes.called
        await asyncio.to_thread(
            Path(initial["output_path"]).write_text,
            _compliant_report(
                "### 7. Selectable findings\n"
                "- R01 | High | [App.cs:12](./checkout/App.cs#L12) | Null on startup\n"
            ),
            encoding="utf-8",
        )
        return await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )

    # Act
    result = asyncio.run(exercise())

    # Assert
    assert result["status"] == "FIX_FROM_AUDIT_REPORT"
    assert [item["id"] for item in result["selected_items"]] == ["R01"]
    assert boxes.call_count == 1
    assert boxes.call_args.args[1]["finding_0"]["default"] is False


@pytest.mark.parametrize(
    "body,expected",
    [
        (None, "ERROR"),
        ("# Incomplete audit\n", "ITEMS_REQUIRED"),
        (
            _compliant_report("### 7. Selectable findings\nNo selectable findings.\n"),
            "CHOICE_REQUIRED",
        ),
    ],
)
def test_report_ready_never_uses_an_unrelated_report(
    tmp_path, monkeypatch, body, expected
):
    """Require the reserved report and distinguish an empty audit from malformed output."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    boxes = AsyncMock()
    monkeypatch.setattr(server, "_ask_audit_items", boxes)

    async def exercise():
        """Create a pending scan, then add a differently named report as a distraction."""
        initial = await asyncio.to_thread(
            server._software_audit_result,
            engine,
            "fix_from_report",
            select_after_report=True,
        )
        await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Context reviewed.",
                "review_context": _empty_review_context(),
            },
        )
        _report(
            home, "### 7. Selectable findings\n- R99 | Low | old.cs:1 | Old finding\n"
        )
        if body is not None:
            await asyncio.to_thread(
                Path(initial["output_path"]).write_text, body, encoding="utf-8"
            )
        else:
            await asyncio.to_thread(Path(initial["output_path"]).unlink)
        return await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )

    # Act
    result = asyncio.run(exercise())

    # Assert
    assert result["status"] == expected
    boxes.assert_not_called()


def test_format_issues_name_missing_sections_and_unlinked_locations():
    """A report with its own headings and bare path:line locations is flagged."""
    # Arrange
    nonconforming = (
        "## 1. Documentation read\n## 2. Confirmed findings\n"
        "### Selectable findings\n- F1 | Medium | src/Auth.java:212 | Null audience\n"
    )
    compliant = _compliant_report(
        "### 7. Selectable findings\n- F1 | Medium | src/Auth.java:212 | Null audience\n"
    )

    # Act
    issues = audit_format_issues(nonconforming)

    # Assert
    assert "Missing required section: Scope summary" in issues
    assert "Missing required section: Investigated and rejected" in issues
    assert any("F1 location is not a Markdown link" in issue for issue in issues)
    assert audit_format_issues(compliant) == []


def test_report_guide_examples_supply_potential_solutions_for_both_finding_tables():
    """Keep proposals in the finding tables, separate from fix authorization."""
    # Arrange
    prompt = render_audit_prompt(datetime(2026, 12, 11, tzinfo=UTC), "abc123")
    quality, security = [
        block
        for block in prompt.split("\n\n")
        if block.startswith("| ID ") and len(block.splitlines()) == 3
    ]
    report = _compliant_report("### 7. Selectable findings\nNo selectable findings.\n")
    for section, table in zip(
        REQUIRED_REPORT_SECTIONS[1:3], (quality, security), strict=True
    ):
        report = report.replace(f"{section}\n\n", f"{section}\n\n{table}\n\n")
    security_header, _, security_row = security.splitlines()
    proposal_column = security_header.split("|").index(
        f" {_POTENTIAL_SOLUTION_COLUMN} "
    )
    proposal = security_row.split("|")[proposal_column]
    without_column = report.replace(
        security_header, security_header.replace(f" {_POTENTIAL_SOLUTION_COLUMN} |", "")
    )
    blank_proposal = report.replace(security_row, security_row.replace(proposal, " "))

    # Act
    complete_issues = audit_format_issues(report)
    missing_issues = audit_format_issues(without_column)
    blank_issues = audit_format_issues(blank_proposal)

    # Assert
    assert complete_issues == []
    assert (
        f"Missing {_POTENTIAL_SOLUTION_COLUMN} column in findings table: {REQUIRED_REPORT_SECTIONS[2]}"
        in missing_issues
    )
    assert f"Finding S02 has no {_POTENTIAL_SOLUTION_COLUMN}" in blank_issues
    assert audit_items(report) == []


def test_report_ready_requests_the_required_format_once(tmp_path, monkeypatch):
    """A nonconforming report gets one restructuring request, then proceeds."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server, "_ask_audit_items", AsyncMock())

    async def exercise():
        """Submit the same nonconforming report twice."""
        initial = await asyncio.to_thread(
            server._software_audit_result,
            engine,
            "fix_from_report",
            select_after_report=True,
        )
        await server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress={
                "message": "Context reviewed.",
                "review_context": _empty_review_context(),
            },
        )
        await asyncio.to_thread(
            Path(initial["output_path"]).write_text,
            "### Selectable findings\nNo selectable findings.\n",
            encoding="utf-8",
        )
        first = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        second = await server.choose_software_audit_action(
            _context(), str(engine.repo_root), report_ready=True
        )
        return first, second

    # Act
    first, second = asyncio.run(exercise())

    # Assert
    assert first["status"] == "ITEMS_REQUIRED"
    assert "Missing required section: Scope summary" in first["format_issues"]
    assert "runs once" in first["message"]
    assert second["status"] == "CHOICE_REQUIRED"
    assert engine.state.software_audit["format_issues"]


def _report(home, body):
    """Write one project audit report and return its path."""
    report = home / "patient-web_2026-11-18T195607Z_software_audit_report.md"
    report.write_text(body, encoding="utf-8")
    return report


def test_background_handoff_stays_visible_after_the_starting_request(
    tmp_path, monkeypatch
):
    """Deliver worker activity and the scan instruction after the initial tool has returned."""
    # Arrange
    from gitlab_security_mcp.commands import progress_sink

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    engine.state.fix_selection = {"request_id": "owned", "status": "AWAITING_HUMAN"}
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server, "_background_status", {})
    monkeypatch.setattr(server, "_audit_progress_roots", set())
    monkeypatch.setattr(server, "_desktop_fix_selection_tasks", {})
    monkeypatch.setattr(server, "_progress_calls", 0)
    monkeypatch.setattr(server, "_progress_close_pending", False)
    monkeypatch.setattr(server, "_progress_console_enabled", False)
    monkeypatch.setattr(server, "_progress_console_attempted", False)
    monkeypatch.setattr(server, "_progress_console", None)
    monkeypatch.setattr(server, "_BACKGROUND_HEARTBEAT_SECONDS", 0.01)
    console = Mock()
    monkeypatch.setattr(server, "_open_progress_console", Mock(return_value=console))
    engine_status = Mock(
        side_effect=AssertionError("Must not block behind the engine lock")
    )
    monkeypatch.setattr(engine, "get_run_status", engine_status)

    async def exercise():
        """Return the initiating request, keep the worker alive, then collect its handoff."""
        release, started = asyncio.Event(), asyncio.Event()
        waiting = asyncio.Event()
        original_wait = server._wait_for_audit_handoff

        async def wait_for_handoff(selected):
            """Signal only after the handoff has selected its engine and reached the wait."""
            waiting.set()
            await original_wait(selected)

        monkeypatch.setattr(server, "_wait_for_audit_handoff", wait_for_handoff)

        @server._with_background_progress("Fixture background review")
        async def worker(ctx, selected, request_id):
            """Model a human approving work after its original request has returned."""
            started.set()
            await release.wait()
            await asyncio.to_thread(
                progress_sink.get(), "Worker output after original request ended"
            )
            return await asyncio.to_thread(
                server._software_audit_result,
                selected,
                "fix_from_report",
                select_after_report=True,
            )

        async def initiate(context):
            """Create the owned worker and return before the human responds."""
            task = asyncio.create_task(worker(_context(), engine, "owned"))
            server._desktop_fix_selection_tasks["owned"] = task
            task.add_done_callback(
                lambda completed: server._desktop_fix_selection_tasks.pop("owned", None)
            )
            await started.wait()
            return {"status": "AWAITING_HUMAN"}

        request = SimpleNamespace(
            method="tools/call",
            params={"name": "select_security_fixes"},
            session=SimpleNamespace(report_progress=AsyncMock()),
        )
        await server._progress_middleware(request, initiate)
        console.close.assert_not_called()
        live = server.get_run_status(str(engine.repo_root))
        assert live["background_tasks"][0]["status"] == "WAITING_FOR_HUMAN"
        # A silent worker still has a status heartbeat, without a fake percentage.
        await asyncio.sleep(0.03)
        assert any(
            "overall total unknown" in call.args[0]
            for call in console.write.call_args_list
        )
        handoff = asyncio.create_task(
            server.choose_software_audit_action(_context(), str(engine.repo_root))
        )
        await asyncio.wait_for(waiting.wait(), _SERVER_CALL_TIMEOUT_SECONDS)
        assert not handoff.done()
        release.set()
        result = await asyncio.wait_for(handoff, _SERVER_CALL_TIMEOUT_SECONDS)
        console.close.assert_not_called()
        await asyncio.to_thread(
            Path(result["output_path"]).write_text,
            _compliant_report("### 7. Selectable findings\nNo selectable findings.\n"),
            encoding="utf-8",
        )

        async def finish(context):
            """Record a completed empty scan through the actual middleware."""
            await server.choose_software_audit_action(
                _context(),
                str(engine.repo_root),
                progress={
                    "message": "Context reviewed.",
                    "review_context": _empty_review_context(),
                },
            )
            ready = await server.choose_software_audit_action(
                _context(), str(engine.repo_root), report_ready=True
            )
            assert ready["status"] == "CHOICE_REQUIRED"
            return await server._apply_human_audit_choice(_context(), engine, "done")

        request.params = {"name": "choose_software_audit_action"}
        completed = await server._progress_middleware(request, finish)
        assert completed["status"] == "DONE"
        console.close.assert_called_once()
        assert not server._audit_progress_roots
        return result

    # Act
    result = asyncio.run(exercise())

    # Assert
    assert result["status"] == "GENERATE_AUDIT_REPORT"
    assert result["select_after_report"] is True
    assert any(
        "Worker output after original request ended" in call.args[0]
        for call in console.write.call_args_list
    )
    assert server._progress_calls == 0
    engine_status.assert_not_called()
    assert not server._desktop_fix_selection_tasks


@pytest.mark.parametrize(
    "progress",
    [
        {"message": "Read caller", "reviewed_files": 2, "total_files": 1},
        {"message": "Read caller", "reviewed_files": -1, "total_files": 1},
        {"message": "Read caller", "reviewed_files": True, "total_files": 1},
        {"message": "Read caller", "reviewed_files": 1},
        {"message": " "},
    ],
)
def test_invalid_audit_progress_does_not_change_the_pending_scan(
    tmp_path, monkeypatch, progress
):
    """Reject invented or malformed counts without losing the generation handoff."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    initial = server._software_audit_result(
        engine, "fix_from_report", select_after_report=True
    )

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            progress=progress,
        )
    )

    # Assert
    assert result["status"] == "ERROR"
    assert engine.state.software_audit["status"] == "GENERATE_AUDIT_REPORT"
    assert engine.state.software_audit["output_path"] == initial["output_path"]


def test_fix_choice_requires_selectable_findings(tmp_path, monkeypatch):
    """Do not invent checkbox rows when the report has no selectable section."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    report = _report(home, "# Audit\n")
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout", report=report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    refused = asyncio.run(
        server.choose_software_audit_action(
            _context(), str(engine.repo_root), choice="fix_from_report"
        )
    )
    unchanged = engine.state.software_audit["status"]
    listed = server._software_audit_fix(engine, None)

    # Assert
    assert refused["status"] == "HUMAN_FORM_REQUIRED"
    assert unchanged == "AUDIT_REPORT_GENERATED"
    assert listed["status"] == "ITEMS_REQUIRED"
    assert "`No selectable findings.`" in listed["message"]
    assert "Do not invent items" in listed["message"]


def test_fix_choice_lists_unchecked_items_before_any_edit(tmp_path, monkeypatch):
    """A tool argument cannot turn the report list into an authorized selection."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    report = _report(
        home,
        "\n".join(
            [
                "| R01 | already in a table |",
                "### 7. Selectable findings",
                "- R01 | High | src/App.cs:12 | Null on startup",
                "- S02 | Conditional | src/Log.cs:4 | Token may be logged",
            ]
        ),
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    engine = _engine(tmp_path / "checkout", report=report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    context = _context()
    context.session.client_capabilities = None

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            context, str(engine.repo_root), choice="fix_from_report"
        )
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit["status"] == "AUDIT_REPORT_GENERATED"
    context.elicit.assert_not_called()


def test_fix_choice_keeps_only_checked_items(tmp_path, monkeypatch):
    """A host-supplied id list does not authorize audit fixes."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    report = _report(
        home,
        "\n".join(
            [
                "### 7. Selectable findings",
                "- R01 | High | src/App.cs:12 | Null on startup",
                "- S02 | Conditional | src/Log.cs:4 | Token may be logged",
            ]
        ),
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout", report=report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            choice="fix_from_report",
            selected_ids=["R01"],
        )
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit["status"] == "AUDIT_REPORT_GENERATED"
    assert "selected_items" not in engine.state.software_audit
    authorized = server._software_audit_fix(engine, ["R01"])
    assert [item["id"] for item in authorized["selected_items"]] == ["R01"]


def test_empty_checkbox_selection_fixes_nothing(tmp_path, monkeypatch):
    """Treat a submitted form with no checks as a decision to change nothing."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    report = _report(
        home,
        "### 7. Selectable findings\n- R01 | High | src/App.cs:12 | Null on startup\n",
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout", report=report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            choice="fix_from_report",
            selected_ids=[],
        )
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit["status"] == "AUDIT_REPORT_GENERATED"


def test_unknown_audit_item_is_rejected(tmp_path, monkeypatch):
    """Reject a checked id that the report did not list."""
    # Arrange
    home = tmp_path / "home"
    home.mkdir()
    report = _report(
        home,
        "### 7. Selectable findings\n- R01 | High | src/App.cs:12 | Null on startup\n",
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.audit.software_audit.Path.home", lambda: home
    )
    engine = _engine(tmp_path / "checkout", report=report)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(engine.repo_root),
            choice="fix_from_report",
            selected_ids=["R99"],
        )
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit["status"] == "AUDIT_REPORT_GENERATED"


def test_done_choice_changes_nothing(tmp_path, monkeypatch):
    """Stop the run without a report path or a repository edit."""
    # Arrange
    engine = _engine(tmp_path)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(_context(), str(tmp_path), choice="done")
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit == {}


def test_unknown_choice_is_rejected(tmp_path, monkeypatch):
    """Reject a choice the human was not offered."""
    # Arrange
    engine = _engine(tmp_path)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(_context(), str(tmp_path), choice="rewrite")
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit == {}


def test_open_approval_window_defers_the_audit_choice(tmp_path, monkeypatch):
    """Wait until the false-positive window closes before asking the closing questions."""
    # Arrange
    engine = _engine(tmp_path)
    engine.state.false_positive_approval_form = {
        "presentation": "WINDOWS_DIALOG",
        "status": "AWAITING_HUMAN",
    }
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(
        server.choose_software_audit_action(
            _context(), str(tmp_path), choice="generate_report"
        )
    )

    # Assert
    assert result["status"] == "AWAITING_HUMAN"
    assert engine.state.software_audit == {}


def test_completion_automatically_offers_the_audit_once(tmp_path, monkeypatch):
    """Prompt after reports even when the security run has no eligible fixes."""
    # Arrange
    engine = _engine(tmp_path)
    engine.git.current_branch = Mock(return_value="security-fixes")
    engine.git.head = Mock(return_value="abc123")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    context = _context()
    context.session.client_capabilities = ClientCapabilities.model_validate(
        {"elicitation": {"form": {}}}
    )

    # Act
    first = asyncio.run(server.complete_security_run(context, str(tmp_path)))
    second = asyncio.run(server.complete_security_run(context, str(tmp_path)))

    # Assert
    audit = first.structured_content["software_audit"]
    assert audit["status"] == "GENERATE_AUDIT_REPORT"
    assert "## Evidence required before a finding" in audit["audit_prompt"]
    assert (
        second.structured_content["software_audit"]["output_path"]
        == audit["output_path"]
    )
    assert (
        engine.get_run_status()["software_audit"]["status"] == "GENERATE_AUDIT_REPORT"
    )
    context.elicit.assert_not_called()


def test_completion_keeps_audit_choice_available_without_host_forms(
    tmp_path, monkeypatch
):
    """Return actionable choices instead of silently omitting the audit on unsupported hosts."""
    # Arrange
    engine = _engine(tmp_path)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    context = _context()
    context.session.client_capabilities = ClientCapabilities.model_validate({})

    # Act
    result = asyncio.run(server.complete_security_run(context, str(tmp_path)))

    # Assert
    audit = result.structured_content["software_audit"]
    assert audit["status"] == "GENERATE_AUDIT_REPORT"
    assert "coverage" in audit
    context.elicit.assert_not_called()


@pytest.mark.parametrize("interrupted", [False, True])
def test_failed_audit_offer_is_explicit_and_does_not_authorize_an_action(
    tmp_path, monkeypatch, interrupted
):
    """Keep host errors and interruptions from stranding a reserved audit choice."""
    # Arrange
    engine = _engine(tmp_path)
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: False)
    context = _context()
    context.session.client_capabilities = ClientCapabilities.model_validate(
        {"elicitation": {"form": {}}}
    )
    context.elicit.side_effect = (
        asyncio.CancelledError() if interrupted else RuntimeError("Host form failed")
    )
    initial = asyncio.run(server.complete_security_run(context, str(tmp_path)))
    asyncio.run(
        server.choose_software_audit_action(
            context,
            str(tmp_path),
            progress={
                "message": "Context reviewed.",
                "review_context": _empty_review_context(),
            },
        )
    )
    Path(initial.structured_content["software_audit"]["output_path"]).write_text(
        _compliant_report(
            "### 7. Selectable findings\n- R01 | Low | App.cs:1 | Local defect\n"
        ),
        encoding="utf-8",
    )

    # Act
    if interrupted:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(
                server.choose_software_audit_action(
                    context, str(tmp_path), report_ready=True
                )
            )
    else:
        report = asyncio.run(
            server.choose_software_audit_action(
                context, str(tmp_path), report_ready=True
            )
        )
        assert report["status"] == "CHOICE_UNAVAILABLE"
    assert engine.state.software_audit["status"] == "CHOICE_UNAVAILABLE"
    assert engine.state.software_audit["choice"] is None
    result = asyncio.run(
        server.choose_software_audit_action(context, str(tmp_path), choice="done")
    )

    # Assert
    assert result["status"] == "HUMAN_FORM_REQUIRED"
    assert engine.state.software_audit["status"] == "CHOICE_UNAVAILABLE"
    context.elicit.assert_awaited_once()
    assert engine.state.changes == []


def test_desktop_approval_offers_audit_only_after_its_window_closes(
    tmp_path, monkeypatch
):
    """Continue the owned Windows workflow without needing another host tool call."""
    # Arrange
    engine = _engine(tmp_path)
    engine.state.false_positive_approval_form = {
        "request_id": "approval-1",
        "status": "AWAITING_HUMAN",
    }
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(
        server,
        "review_false_positives",
        AsyncMock(return_value={"status": "AWAITING_HUMAN"}),
    )
    monkeypatch.setattr(server.desktop_approval, "available", lambda: True)
    context = _context()
    dialog = Mock(wait=AsyncMock(return_value={"action": "cancel"}), close=AsyncMock())

    def choose(*_args):
        """Require the approval process to be closed before opening the next window."""
        dialog.close.assert_awaited_once()
        return "done"

    asked = Mock(side_effect=choose)
    monkeypatch.setattr(server.desktop_approval, "ask_choice", asked)

    async def exercise():
        """Finish a cancelled approval after completion has returned to the host."""
        report = await server.complete_security_run(context, str(tmp_path))
        asked.assert_not_called()
        assert report.structured_content["software_audit"] is None
        await server._finish_desktop_approval(
            context, engine, "approval-1", [], server.SoftwareAuditChoice, dialog
        )

    # Act
    asyncio.run(exercise())

    # Assert
    asked.assert_not_called()
    assert engine.state.software_audit["status"] == "GENERATE_AUDIT_REPORT"
    context.elicit.assert_not_called()


def test_all_blocked_packages_complete_and_offer_audit(tmp_path, monkeypatch):
    """A documented no-safe-release result must not loop back to package review."""
    # Arrange
    engine = _engine(tmp_path)
    plan = {"ecosystem": "Maven", "package": "example:api", "target": "1.67.0"}
    engine.state.findings = [
        {
            "id": "blocked",
            "proposedFix": plan,
            "packageVersionSelection": {
                "status": "BLOCKED",
                "target": None,
                "source": "https://repo.maven.apache.org/maven2/example/api/maven-metadata.xml",
                "review": {
                    "assessment": "All supported releases are incompatible with the installed SDK."
                },
            },
        }
    ]
    engine.state.decisions = {
        "blocked": {
            "decision": "CHANGE_REQUIRED",
            "reason": "A verified advisory floor exists.",
        }
    }
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(server.desktop_approval, "available", lambda: True)
    asked = Mock(return_value="done")
    monkeypatch.setattr(server.desktop_approval, "ask_choice", asked)
    opened = AsyncMock()
    monkeypatch.setattr(server.desktop_approval, "open_dialog", opened)

    # Act
    result = asyncio.run(server.select_security_fixes(_context(), str(tmp_path)))

    # Assert
    assert result["status"] == "SKIPPED"
    assert result["completion"]["status"] == "REPORT_GENERATED"
    assert result["completion"]["software_audit"]["status"] == "GENERATE_AUDIT_REPORT"
    assert result["blocked_updates"][0]["finding_id"] == "blocked"
    asked.assert_not_called()
    opened.assert_not_called()
    assert engine.state.changes == []


@pytest.mark.parametrize(
    ("name", "content", "encoding"),
    [
        ("src/__generated__/Client.ts", "export class Client {}", "utf-8"),
        ("src/generated-sources/Api.java", "class Api {}", "utf-8"),
        ("src/Model.g.cs", "class Model {}", "utf-8"),
        ("src/client.generated.ts", "export class Client {}", "utf-8"),
        ("src/messages_pb2.py", "DESCRIPTOR = None", "utf-8"),
        ("src/message.pb.go", "package message", "utf-8"),
        (
            "src/Client.java",
            "/*\n * NOTE: This class is auto generated by OpenAPI Generator.\n */\nclass Client {}",
            "utf-8",
        ),
        (
            "src/client.ts",
            "// This file was automatically generated. Do not edit.\nexport {};",
            "utf-8",
        ),
        ("src/Model.cs", "// <auto-generated />\nclass Model {}", "utf-16"),
        (
            "src/schema.sql",
            "-- Generated by schema tool. Do not edit.\nSELECT 1;",
            "utf-8",
        ),
    ],
)
def test_audit_inventory_excludes_generated_source(tmp_path, name, content, encoding):
    """Keep generated outputs out of review even beside handwritten source."""
    # Arrange
    generated = tmp_path / name
    generated.parent.mkdir(parents=True, exist_ok=True)
    generated.write_text(content, encoding=encoding)
    (tmp_path / "app.ts").write_text(
        "// Uses models generated by the schema tool.\n"
        'const note = "This file was automatically generated";\n'
        "// @generated marks an individual member, not this handwritten file.\n",
        encoding="utf-8",
    )

    # Act
    inventory = audit_inventory(tmp_path)

    # Assert
    assert inventory["files"] == ["app.ts"]
    assert not inventory["truncated"]


@pytest.mark.parametrize(
    ("manifest", "content"),
    [
        ("build.gradle", "openApiGenerate { outputDir = 'custom-client' }"),
        (
            "pom.xml",
            "<configuration><output>custom-client</output></configuration>",
        ),
        (
            "App.csproj",
            "<Project><PropertyGroup><CompilerGeneratedFilesOutputPath>"
            "custom-client</CompilerGeneratedFilesOutputPath></PropertyGroup></Project>",
        ),
        (
            "codegen.yml",
            "schema: schema.graphql\ngenerates:\n  custom-client/api.ts:\n    plugins: [typescript]",
        ),
    ],
)
def test_project_generated_outputs_are_excluded_with_current_config_evidence(
    tmp_path, manifest, content
):
    """Support custom output paths without hiding handwritten sibling projects."""
    # Arrange
    project = tmp_path / "backend"
    output = project / "custom-client"
    output.mkdir(parents=True)
    generated = output / "Api.java"
    generated.write_text("class Api {}", encoding="utf-8")
    config = project / manifest
    config.write_text(content, encoding="utf-8")
    handwritten = tmp_path / "frontend" / "custom-client" / "app.ts"
    handwritten.parent.mkdir(parents=True)
    handwritten.write_text("export const app = true;", encoding="utf-8")
    evidence = {
        "path": f"backend/{manifest}",
        "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "assessment": "The project generator writes its output to custom-client.",
    }
    exclusion = {"path": "backend/custom-client", "evidence": evidence}

    # Act
    updated = record_audit_coverage(
        tmp_path, audit_inventory(tmp_path), [], [], generated_exclusions=[exclusion]
    )
    gaps = audit_coverage_gaps(tmp_path, updated)

    # Assert
    assert updated["generated_exclusions"] == [exclusion]
    assert "backend/custom-client/Api.java" not in updated["files"]
    assert f"backend/{manifest}" in updated["files"]
    assert "frontend/custom-client/app.ts" in updated["files"]
    assert gaps["total_files"] == 2
    with pytest.raises(ValueError, match="outside the inventory"):
        record_audit_coverage(
            tmp_path,
            updated,
            [
                _receipt(
                    "backend/custom-client/Api.java",
                    "Must not accept a generated-source receipt.",
                    sha256=hashlib.sha256(generated.read_bytes()).hexdigest(),
                )
            ],
            [],
        )
    config.write_text(content + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="current.*evidence"):
        audit_coverage_gaps(tmp_path, updated)


@pytest.mark.parametrize("output", [".", "..", "build.gradle"])
def test_generated_exclusion_cannot_hide_checkout_or_its_evidence(tmp_path, output):
    """A declaration must be bounded and keep its handwritten evidence reviewable."""
    # Arrange
    config = tmp_path / "build.gradle"
    config.write_text(
        "openApiGenerate { outputDir = 'custom-client' }", encoding="utf-8"
    )
    exclusion = {
        "path": output,
        "evidence": {
            "path": "build.gradle",
            "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "assessment": "Generator output declaration.",
        },
    }

    # Act
    with pytest.raises(ValueError) as raised:
        record_audit_coverage(
            tmp_path,
            audit_inventory(tmp_path),
            [],
            [],
            generated_exclusions=[exclusion],
        )

    # Assert
    assert "generated exclusion" in str(raised.value)


def test_generated_exclusion_prunes_folder_before_opening_source(tmp_path, monkeypatch):
    """Inspect project configuration, not the contents of custom generated trees."""
    # Arrange
    output = tmp_path / "custom-client"
    output.mkdir()
    (output / "Api.java").write_text("class Api {}", encoding="utf-8")
    config = tmp_path / "build.gradle"
    config.write_text(
        "openApiGenerate { outputDir = 'custom-client' }", encoding="utf-8"
    )
    exclusion = {
        "path": "custom-client",
        "evidence": {
            "path": "build.gradle",
            "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "assessment": "Generator output declaration.",
        },
    }
    original_open = Path.open

    def checked_open(path, *args, **kwargs):
        """Fail if inventory opens anything inside the excluded output tree."""
        assert not path.is_relative_to(output)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", checked_open)

    # Act
    inventory = audit_inventory(tmp_path, generated_exclusions=[exclusion])

    # Assert
    assert inventory["files"] == ["build.gradle"]


def test_audit_progress_registers_and_retains_project_generated_file_exclusion(
    tmp_path, monkeypatch
):
    """Apply config-backed exclusions through the MCP handoff, not just a local helper."""
    # Arrange
    engine = _engine(tmp_path / "checkout")
    root = engine.repo_root
    (root / "src").mkdir()
    (root / "src" / "Api.java").write_text("class Api {}", encoding="utf-8")
    (root / "src" / "Service.java").write_text("class Service {}", encoding="utf-8")
    config = root / "build.gradle"
    config.write_text(
        "openApiGenerate { outputDir = 'src/Api.java' }", encoding="utf-8"
    )
    exclusion = {
        "path": "src/Api.java",
        "evidence": {
            "path": "build.gradle",
            "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "assessment": "Resolved generator output is the single file src/Api.java.",
        },
    }
    engine.state.software_audit = {
        "status": "GENERATE_AUDIT_REPORT",
        "output_path": str(tmp_path / "report.md"),
        "coverage": audit_inventory(root),
    }
    monkeypatch.setattr(server, "_engine_for", lambda repo_root: engine)
    monkeypatch.setenv("PROGRESS_CONSOLE", "off")

    # Act
    first = asyncio.run(
        server.choose_software_audit_action(
            _context(),
            str(root),
            progress={
                "message": "Read project generation configuration.",
                "generated_exclusions": [exclusion],
            },
        )
    )
    second = asyncio.run(
        server.choose_software_audit_action(
            _context(), str(root), progress={"message": "Continue handwritten review."}
        )
    )

    # Assert
    for result in (first, second):
        assert result["generated_exclusions"] == [exclusion]
        assert result["next_files"] == ["build.gradle", "src/Service.java"]
        assert result["progress"]["total_files"] == 2
    assert engine.state.software_audit["coverage"]["generated_exclusions"] == [
        exclusion
    ]


def test_generated_source_is_removed_from_coverage_and_rejected_as_a_receipt(tmp_path):
    """Exclude regenerated files from both completion counts and review receipts."""
    # Arrange
    source = tmp_path / "Client.java"
    source.write_text("class Client {}", encoding="utf-8")
    coverage = audit_inventory(tmp_path)
    receipt = _receipt(
        "Client.java",
        "Read implementation and caller.",
        risk="high",
        rejected_leads=(
            "security, concurrency, resource_lifetime, exception_handling, "
            "error_handling: the class at line 1 is empty."
        ),
        sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )
    coverage = record_audit_coverage(tmp_path, coverage, [receipt], [])
    source.write_text("// @generated\nclass Client {}", encoding="utf-8")

    # Act
    gaps = audit_coverage_gaps(tmp_path, coverage)
    updated = record_audit_coverage(tmp_path, coverage, [], [])

    # Assert
    assert gaps["total_files"] == gaps["reviewed_files"] == 0
    assert gaps["remaining_files"] == []
    assert updated["files"] == []
    assert updated["reviews"] == {}
    with pytest.raises(ValueError, match="outside the inventory"):
        record_audit_coverage(tmp_path, updated, [receipt], [])


def test_partial_review_is_rejected_but_one_evidenced_finding_is_allowed(
    tmp_path, monkeypatch
):
    """Require actual coverage, not an arbitrary minimum number of defects."""
    # Arrange
    root = tmp_path / "checkout"
    engine = _engine(root)
    (root / "Controller.java").write_text("class Controller {}", encoding="utf-8")
    (root / "Repository.java").write_text("class Repository {}", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    context = _context()
    context.session.client_capabilities = None

    def receipt(name):
        """Bind each test assessment to the actual fixture source content."""
        return _receipt(
            name,
            "Read implementation and callers; evaluated the applicable audit categories.",
            phases=REVIEW_PHASES if name == "Repository.java" else ["entry_points"],
            risk="high",
            rejected_leads=(
                "security, concurrency, resource_lifetime, exception_handling, "
                "error_handling: the class at line 1 has no members, input, or I/O."
            ),
            sha256=hashlib.sha256((root / name).read_bytes()).hexdigest(),
        )

    async def exercise():
        """Reject the partial report, then accept the same finding after the review completes."""
        initial = await server.choose_software_audit_action(context, str(root))
        report = Path(initial["output_path"])
        await asyncio.to_thread(
            report.write_text,
            _compliant_report(
                "### 7. Selectable findings\n- R01 | Low | Controller.java:1 | Local defect\n"
            ),
            encoding="utf-8",
        )
        await server.choose_software_audit_action(
            context,
            str(root),
            progress={
                "message": "Read controller",
                "review_context": _empty_review_context(),
                "files": [receipt("Controller.java")],
                "completed_phases": ["entry_points"],
            },
        )
        partial = await server.choose_software_audit_action(
            context, str(root), report_ready=True
        )
        assert partial["status"] == "AUDIT_INCOMPLETE"
        assert partial["coverage_gaps"]["remaining_files"] == ["Repository.java"]
        assert partial["continue_review"] is True
        assert partial["next_files"] == ["Repository.java"]
        assert "audit_prompt" not in partial
        recovered = server.get_run_status(str(root), include_audit_details=True)[
            "software_audit"
        ]
        assert recovered["audit_prompt"] == initial["audit_prompt"]
        assert recovered["repo_root"] == str(root)
        assert recovered["coverage_gaps"]["remaining_files"] == ["Repository.java"]
        context.elicit.assert_not_called()
        await server.choose_software_audit_action(
            context,
            str(root),
            progress={
                "message": "Reviewed data flow and all remaining categories",
                "files": [receipt("Repository.java")],
                "completed_phases": sorted(REVIEW_PHASES),
            },
        )
        return await server.choose_software_audit_action(
            context, str(root), report_ready=True
        )

    # Act
    result = asyncio.run(exercise())

    # Assert
    assert result["status"] == "CHOICE_REQUIRED"
    assert [item["id"] for item in result["choices"]] == ["fix_from_report", "done"]
    assert engine.state.software_audit["report_complete"] is True
    assert len(engine.state.software_audit["coverage"]["reviews"]) == 2


def test_changed_files_invalidate_a_completed_review(tmp_path, monkeypatch):
    """Do not offer fixes based on stale file-review receipts."""
    # Arrange
    root = tmp_path / "checkout"
    engine = _engine(root)
    source = root / "Service.java"
    source.write_text("class Service {}", encoding="utf-8")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    context = _context()

    async def exercise():
        """Review the original file, change it, then request completion."""
        initial = await server.choose_software_audit_action(context, str(root))
        await server.choose_software_audit_action(
            context,
            str(root),
            progress={
                "message": "Read service and callers",
                "review_context": _empty_review_context(),
                "files": [
                    _receipt(
                        source.name,
                        "Reviewed implementation and integration contracts.",
                        phases=REVIEW_PHASES,
                        sha256=hashlib.sha256(b"class Service {}").hexdigest(),
                    )
                ],
                "completed_phases": sorted(REVIEW_PHASES),
            },
        )
        await asyncio.to_thread(
            source.write_text, "class Service { int added; }", encoding="utf-8"
        )
        await asyncio.to_thread(
            Path(initial["output_path"]).write_text,
            _compliant_report("### 7. Selectable findings\nNo selectable findings.\n"),
            encoding="utf-8",
        )
        return await server.choose_software_audit_action(
            context, str(root), report_ready=True
        )

    # Act
    result = asyncio.run(exercise())

    # Assert
    assert result["status"] == "AUDIT_INCOMPLETE"
    assert result["coverage_gaps"]["remaining_files"] == ["Service.java"]
    context.elicit.assert_not_called()


def test_mixed_selection_returns_approved_source_work_before_the_audit(
    tmp_path, monkeypatch
):
    """Finish the package phase without silently skipping the human's selected source fix."""
    # Arrange
    engine = _engine(tmp_path)
    engine.state.fix_selection = {
        "status": "APPROVED",
        "selected_ids": ["package", "source"],
        "approved_findings": {"package": {"package_update": {}}, "source": {}},
        "package_execution": {"status": "COMPLETED", "source_ids": ["source"]},
    }
    engine.state.findings = [
        {"id": "source", "title": "Selected source defect"},
        {"id": "unchecked", "title": "Leave this issue alone"},
    ]
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)

    # Act
    result = asyncio.run(server.choose_software_audit_action(_context(), str(tmp_path)))

    # Assert
    assert result["status"] == "SOURCE_FIXES_REQUIRED"
    assert result["selected_ids"] == ["source"]
    assert [item["id"] for item in result["findings"]] == ["source"]
    assert engine.state.software_audit == {}


def test_repeated_persistence_of_one_batch_adds_one_progress_section(tmp_path):
    """Server and editor hooks persist the same batch; the AI-read draft must not repeat it."""
    # Arrange
    from gitlab_security_mcp.audit.software_audit import persist_audit_draft

    report = tmp_path / "project_2026-11-20T000000Z_software_audit_report.md"
    coverage = {"files": ["a.py", "b.py"], "reviews": {"a.py": {}}}

    # Act
    for _ in range(3):
        persist_audit_draft(report, tmp_path, coverage, {"message": "Batch 1"})
    coverage["reviews"]["b.py"] = {}
    persist_audit_draft(report, tmp_path, coverage, {"message": "Batch 2"})

    # Assert
    text = report.read_text(encoding="utf-8")
    assert text.count("## Review progress") == 2
    assert "## Review progress: 2/2 files" in text
    assert text.count("Activity: Batch 1") == 1


def test_audit_age_treats_a_naive_stamp_as_utc():
    """A host timestamp without an offset still yields an age."""
    # Arrange
    stamp = datetime.now(UTC).replace(tzinfo=None).isoformat()

    # Act
    age = server._seconds_since(stamp)

    # Assert
    assert age is not None
    assert age >= 0


def test_audit_age_ignores_an_unreadable_stamp():
    """A bad timestamp does not stop the audit heartbeat."""
    # Arrange
    stamp = "not-a-time"

    # Act
    age = server._seconds_since(stamp)

    # Assert
    assert age is None


def test_unreadable_git_revision_is_logged(caplog):
    """An unread revision stays explicit and records why on stderr."""
    # Arrange
    engine = SimpleNamespace(git=SimpleNamespace())
    engine.git.current_branch = Mock(side_effect=RuntimeError("git dir missing"))

    # Act
    with caplog.at_level(logging.WARNING, logger="gitlab_security_mcp"):
        revision = server._audit_revision(engine)

    # Assert
    assert revision == "unverified"
    assert "git dir missing" in caplog.text
