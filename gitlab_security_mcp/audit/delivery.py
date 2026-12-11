"""Audit prompt delivery, coverage receipts, and the report-ready handoff.

Runtime names that stay on the MCP server are read from that module so a patch of the server global still applies.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    Field,
    ValidationError,
    WithJsonSchema,
    field_validator,
    model_validator,
)

from gitlab_security_mcp.audit.software_audit import (
    _NO_CANDIDATE,
    CHECKLIST_CATEGORIES,
    NO_SELECTABLE_FINDINGS,
    REVIEW_PHASES,
    _file_sha256,
    audit_fix_rules,
    audit_format_issues,
    audit_has_no_findings,
    audit_inventory,
    audit_items,
    audit_report_is_draft,
    audit_report_path,
    forced_high_risk,
    generated_paths,
    generator_config_paths,
    persist_audit_draft,
    render_audit_prompt,
)
from gitlab_security_mcp.engine import Engine
from gitlab_security_mcp.util import log_task, read_bounded, resolve_inside

_PROMPT_DELIVERED = "prompt_delivered"
_AUDIT_REVIEW_TOOL = "choose_software_audit_action"
_PHASE_REASON_FIELD = "not_applicable_phases"
_PREFLIGHT_PROGRESS_FIELD = "generation_preflight_done"
_PROGRESS_MESSAGE_FIELD = "message"
_RECEIPT_LIST_FIELD = "files"
_CHECKLIST_FIELD = "checklist"
_ALL_NONE: Literal["all_none"] = "all_none"
_INVALID_RECEIPT = "Receipt at files[{}]: {}"
_AUDIT_HANDOFF_TASK = "audit_review_handoff"
_PREFLIGHT_PROGRESS_MESSAGE = "Generation preflight complete."
_HIGH_RISK_CITATION_GUIDANCE = (
    'For high-risk "none" verdicts in deep-review categories, cite a real guard '
    "line in rejected_leads. If a file has no lines, cite the real caller or "
    "configuration reference as path:line, not a line in the empty file."
)
_AUDIT_REVIEW_STATUSES = {
    "GENERATE_AUDIT_REPORT",
    "AUDIT_IN_PROGRESS",
    "AUDIT_INCOMPLETE",
}
_FIX_RULES_DELIVERED = "fix_rules_delivered"
_REPORT_GUIDE_DELIVERED = "report_guide_delivered"
_CANDIDATE_NOTES_SHA256 = "candidate_notes_sha256"
_AUDIT_DELIVERY_KEYS = (
    _PROMPT_DELIVERED,
    _FIX_RULES_DELIVERED,
    _REPORT_GUIDE_DELIVERED,
    _CANDIDATE_NOTES_SHA256,
)
_NEXT_SOURCES = "next_sources"
_GENERATOR_SOURCES = "generator_sources"
_READ_GENERATOR_LOCALLY = "read_generator_locally"
_REUSE_SOURCES = "reuse_sources"
_REPORT_NOTE_KEYS = ("candidate_notes", "rejected_leads")
_READ_SOURCE_LOCALLY = "read_source_locally"
_BLOCKED_SOURCE_PATHS = "blocked_source_paths"
_REUSE_SOURCE_ACTION = "Use the unchanged numbered source in context for reuse_sources."
_LOCAL_SOURCE_ACTION = "Read each read_source_locally path in bounded sections until the whole file is covered."
_BLOCKED_SOURCE_ACTION = (
    "Do not follow blocked_source_paths outside the checkout or submit receipts for "
    "them. Report the blocker and continue reviewing safe paths."
)
_UNSAFE_AUDIT_SOURCE = "Audit source is not a regular file inside the checkout."
_REVIEW_CONTEXT_REQUIRED = "review_context_required"
_REVIEW_CONTEXT = "review_context"
_CONTEXT_MISSING = (
    "Submit progress.review_context with all discovered guidance and stack "
    "documentation before completing the audit."
)
_CONTEXT_CHANGED = (
    "Project guidance or a documentation source file changed; review and submit "
    "progress.review_context again."
)
_CONTEXT_GUIDANCE_MISMATCH = (
    "Review context must list every discovered project guidance file exactly once."
)
_CONTEXT_SOURCE_INVALID = "Review context source is not a regular checkout file: {}"
_CONTEXT_DOCUMENTATION_REQUIRED = (
    "Review context needs documentation for the detected stack or a stack limitation."
)
_CONTEXT_HTTPS_REQUIRED = "Documentation URL must be an HTTPS URL without credentials."
_CONTEXT_BLANK = "Review context fields must not be blank."
_DOCUMENTATION_STATUSES = frozenset({"read", "unavailable"})
_CONTEXT_STATUS_INVALID = "Documentation status must be read or unavailable."
_CONTEXT_OPERATION = "software audit review context"
_CONTEXT_VALIDATION_OPERATION = "software audit review context validation"


class AuditGuidanceReceipt(BaseModel):
    """Host attestation for a discovered project guidance file."""

    path: str = Field(min_length=1)
    assessment: str = Field(
        min_length=1, description="What applies, or why it does not."
    )

    @field_validator("path", "assessment")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        """Reject whitespace-only guidance attestations."""
        if not value.strip():
            raise ValueError(_CONTEXT_BLANK)
        return value


class AuditDocumentationReceipt(BaseModel):
    """Host attestation for a version-specific official documentation page."""

    component: str = Field(min_length=1)
    version: str = Field(min_length=1)
    source_path: str = Field(min_length=1)
    url: str = Field(min_length=1)
    status: str = Field(description="Use read or unavailable.")
    assessment: str = Field(
        min_length=1,
        description="Relevant contract and version, or the reason the page was unavailable.",
    )

    @field_validator("component", "version", "source_path", "assessment")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        """Reject whitespace-only documentation fields."""
        if not value.strip():
            raise ValueError(_CONTEXT_BLANK)
        return value

    @field_validator("url")
    @classmethod
    def _https_documentation(cls, value: str) -> str:
        """Require a credential-free HTTPS documentation URL."""
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError(_CONTEXT_HTTPS_REQUIRED)
        return value

    @field_validator("status")
    @classmethod
    def _known_status(cls, value: str) -> str:
        """Accept only a read receipt or an unavailable-page limitation."""
        if value not in _DOCUMENTATION_STATUSES:
            raise ValueError(_CONTEXT_STATUS_INVALID)
        return value


class AuditReviewContext(BaseModel):
    """Record the host's guidance and stack-documentation preflight."""

    guidance: list[AuditGuidanceReceipt]
    documentation: list[AuditDocumentationReceipt]
    stack_limitation: str = ""

    @model_validator(mode="after")
    def _documentation_or_limitation(self) -> AuditReviewContext:
        """Require documentation receipts or an explicit stack limitation."""
        if not self.documentation and not self.stack_limitation.strip():
            raise ValueError(_CONTEXT_DOCUMENTATION_REQUIRED)
        return self


def record_review_context(
    root: Path, coverage: dict, context: AuditReviewContext
) -> dict:
    """Validate discovered paths and bind host attestations to current checkout bytes."""
    data = context.model_dump()
    paths = [item["path"] for item in data["guidance"]]
    if len(paths) != len(set(paths)) or set(paths) != set(coverage["guidance_files"]):
        raise ValueError(_CONTEXT_GUIDANCE_MISMATCH)
    for item in [*data["guidance"], *data["documentation"]]:
        name = item.get("path") or item["source_path"]
        path = resolve_inside(root, name)
        if path is None or not path.is_file():
            raise ValueError(_CONTEXT_SOURCE_INVALID.format(name))
        item["sha256"] = _file_sha256(path)
    return data


def review_context_current(root: Path, coverage: dict) -> bool:
    """Detect guidance additions or changed inputs since the host's attestation."""
    context = coverage.get(_REVIEW_CONTEXT)
    if not context:
        return False
    current = audit_inventory(
        root, generated_exclusions=coverage.get("generated_exclusions")
    )
    if set(current["guidance_files"]) != {item["path"] for item in context["guidance"]}:
        return False
    for item in [*context["guidance"], *context["documentation"]]:
        path = resolve_inside(root, item.get("path") or item["source_path"])
        if path is None or not path.is_file() or _file_sha256(path) != item["sha256"]:
            return False
    return True


class AuditReviewedFile(BaseModel):
    """Bind a host review assessment to a named file and its actual content."""

    path: str = Field(min_length=1)
    sha256: str = Field(default="", pattern=r"^$|^[a-f0-9]{64}$")
    assessment: str = Field(min_length=1)


class AuditCandidateLine(BaseModel):
    """One candidate defect line the host found for a checklist category."""

    line: int = Field(ge=1, strict=True)
    note: str = Field(
        min_length=1,
        description=(
            "What happens on this line, for which input, and one caller cited as "
            "path:line or line N."
        ),
    )


class AuditFileReceipt(AuditReviewedFile):
    """A per-file review: every checklist category, rejected leads, and phases."""

    # The advertised schema is strict, but a malformed category value is checked
    # per receipt by record_audit_coverage, so one bad receipt does not discard
    # every other receipt in the same call.
    checklist: (
        dict[
            str,
            Annotated[
                Any,
                WithJsonSchema(
                    {
                        "anyOf": [
                            {"const": "none"},
                            {
                                "type": "array",
                                "items": AuditCandidateLine.model_json_schema(),
                            },
                        ]
                    }
                ),
            ],
        ]
        | Literal["all_none"]
    ) = Field(
        description=(
            "Every category in "
            + ", ".join(CHECKLIST_CATEGORIES)
            + ': "none" or the exact candidate lines. Use "all_none" only when '
            "every category was checked and has no candidate."
        )
    )
    rejected_leads: str = Field(
        min_length=1,
        description="Checklist categories whose leads were checked and rejected, and why.",
    )
    risk: Literal["high", "standard"] = Field(
        description='Review depth from "Risk triage" in the audit prompt.',
    )
    phases: list[str] = Field(
        default_factory=list,
        description="Review phases this file was examined under.",
    )

    @field_validator(_CHECKLIST_FIELD)
    @classmethod
    def _expand_all_none(
        cls, value: dict[str, Any] | Literal["all_none"]
    ) -> dict[str, Any]:
        """Normalize shorthand before coverage validates and saves the receipt."""
        return (
            dict.fromkeys(CHECKLIST_CATEGORIES, _NO_CANDIDATE)
            if value == _ALL_NONE
            else value
        )


class AuditGeneratedExclusion(BaseModel):
    """Bind a generated output path to the project's current generator evidence."""

    path: str = Field(min_length=1)
    evidence: AuditReviewedFile


class SoftwareAuditProgress(BaseModel):
    """Validate host file counts without coercing booleans or negative counts."""

    message: str = Field(min_length=1, strict=True)
    reviewed_files: int | None = Field(default=None, ge=0, strict=True)
    total_files: int | None = Field(default=None, ge=0, strict=True)
    files: list[AuditFileReceipt] = Field(default_factory=list)
    generated_exclusions: list[AuditGeneratedExclusion] = Field(default_factory=list)
    generation_preflight_done: bool = Field(
        default=False,
        strict=True,
        description="True once every project's generator configuration was read and its outputs registered.",
    )
    review_context: AuditReviewContext | None = Field(
        default=None,
        description="Project guidance and version-specific official documentation reviewed before source review.",
    )
    completed_phases: list[str] = Field(default_factory=list)
    not_applicable_phases: dict[str, str] = Field(
        default_factory=dict,
        description="Object mapping phase names to reasons; omit if every phase applies.",
    )

    @model_validator(mode="before")
    @classmethod
    def _preflight_progress_message(cls, value: object) -> object:
        """Supply the status text omitted by the documented preflight payload."""
        if (
            isinstance(value, dict)
            and value.get(_PREFLIGHT_PROGRESS_FIELD) is True
            and _PROGRESS_MESSAGE_FIELD not in value
        ):
            return {**value, _PROGRESS_MESSAGE_FIELD: _PREFLIGHT_PROGRESS_MESSAGE}
        return value

    @field_validator(_PHASE_REASON_FIELD, mode="before")
    @classmethod
    def _empty_phase_reasons(cls, value: object) -> object:
        """Treat an empty array as omission, not as a phase waiver."""
        return {} if value == [] else value


def progress_validation_reason(exc: ValidationError) -> str:
    """Report field errors without echoing the submitted evidence."""
    return "; ".join(
        f"{'.'.join(map(str, issue['loc']))}: {issue['msg']}"
        for issue in exc.errors(include_input=False, include_url=False)
    )


def validate_audit_progress(
    payload: dict[str, Any], rejected: list[dict]
) -> SoftwareAuditProgress:
    """Retain well-formed file receipts, but reject an invalid progress envelope."""
    try:
        return SoftwareAuditProgress.model_validate(payload)
    except ValidationError as exc:
        files = payload.get(_RECEIPT_LIST_FIELD)
        if not isinstance(files, list):
            raise
        by_index: dict[int, list[str]] = {}
        for issue in exc.errors(include_input=False, include_url=False):
            location = issue["loc"]
            if (
                len(location) < 2
                or location[0] != _RECEIPT_LIST_FIELD
                or not isinstance(location[1], int)
            ):
                raise
            index, parts = location[1], location[2:]
            name = ".".join(map(str, parts))
            by_index.setdefault(index, []).append(
                f"{name}: {issue['msg']}" if name else issue["msg"]
            )
        details = SoftwareAuditProgress.model_validate(
            {
                **payload,
                _RECEIPT_LIST_FIELD: [
                    item for index, item in enumerate(files) if index not in by_index
                ],
            }
        )
        for index, reasons in sorted(by_index.items()):
            item = files[index]
            path = item.get("path") if isinstance(item, dict) else None
            rejected.append(
                {
                    "index": index,
                    **({"path": path} if isinstance(path, str) and path else {}),
                    "reason": _INVALID_RECEIPT.format(index, "; ".join(reasons)),
                }
            )
        return details


def _audit_revision(engine: Engine) -> str:
    """Return the current branch and commit, or an explicit unverified marker."""
    from gitlab_security_mcp import server as mcp_server

    try:
        return f"{engine.git.current_branch()} {engine.git.head()}"
    except (
        OSError,
        RuntimeError,
        ValueError,
        mcp_server.subprocess.SubprocessError,
    ) as exc:
        mcp_server.logger.warning(
            mcp_server._LOG_GIT_REVISION_UNREADABLE,
            exc,
            exc_info=True,
        )
        return "unverified"


def _audit_project_name(engine: Engine) -> str:
    """Return the file-safe GitLab project name for the active checkout."""
    from gitlab_security_mcp import server as mcp_server

    return mcp_server.project_file_name(
        engine.state.gitlab_project_path, engine.repo_root.name
    )


def _compact_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Summarize saved audit state; resending its prompt and receipts multiplies AI tokens."""
    from gitlab_security_mcp import server as mcp_server

    compact = {
        key: mcp_server.deepcopy(value)
        for key, value in audit.items()
        if key
        not in {
            "audit_prompt",
            "coverage",
            "coverage_gaps",
            *_AUDIT_DELIVERY_KEYS,
        }
    }
    coverage = audit.get("coverage") or {}
    if coverage:
        compact["coverage_summary"] = {
            "reviewed_files": len(coverage.get("reviews", {})),
            "total_files": len(coverage.get("files", [])),
            "completed_phases": list(coverage.get("completed_phases", [])),
            "truncated": bool(coverage.get("truncated")),
        }
    gaps = audit.get("coverage_gaps") or {}
    if gaps:
        remaining = gaps.get("remaining_files") or []
        compact["coverage_gaps"] = {
            **mcp_server.deepcopy(gaps),
            "remaining_files": remaining[: mcp_server._AUDIT_FILES_PAGE_SIZE],
            "remaining_file_count": len(remaining),
            "remaining_files_truncated": len(remaining)
            > mcp_server._AUDIT_FILES_PAGE_SIZE,
        }
    if coverage or "audit_prompt" in audit:
        pending = _prompt_pending(audit)
        compact["full_details"] = (
            mcp_server._AUDIT_PROMPT_PENDING
            if pending
            else mcp_server._AUDIT_DETAILS_AFTER_LOSS
        )
        message = str(compact.get("message") or "")
        if pending:
            compact["message"] = mcp_server._AUDIT_PROMPT_PENDING
        elif audit.get(_PROMPT_DELIVERED) and (
            "audit_prompt" in message or "coverage.files" in message
        ):
            compact["message"] = mcp_server._AUDIT_PROMPT_ALREADY_DELIVERED
    return compact


def _prompt_pending(audit: dict[str, Any]) -> bool:
    """Return whether the host has not yet received this scan's prompt and inventory."""
    return (
        not audit.get(_PROMPT_DELIVERED)
        and audit.get("status") in _AUDIT_REVIEW_STATUSES
        and "audit_prompt" in audit
    )


def _mark_prompt_delivered(engine: Engine) -> None:
    """Remember that the host received the prompt. A failed save can retry."""
    saved = engine.state.software_audit
    saved[_PROMPT_DELIVERED] = True
    try:
        engine._remember()
    except OSError:
        saved[_PROMPT_DELIVERED] = False
        raise


def _include_saved_prompt(
    response: dict[str, Any], source: dict[str, Any], coverage: dict | None = None
) -> dict[str, Any]:
    """Attach the prompt and inventory that this response is delivering."""
    from gitlab_security_mcp import server as mcp_server

    delivered = {
        **response,
        "audit_prompt": source["audit_prompt"],
        "coverage": mcp_server.deepcopy(
            coverage if coverage is not None else source.get("coverage") or {}
        ),
        "message": source.get("message") or response.get("message"),
    }
    # Those fields describe an omitted prompt. This response includes it.
    delivered.pop("full_details", None)
    delivered.pop("coverage_summary", None)
    delivered.pop("report_guide", None)
    action = delivered.get("next_action")
    if isinstance(action, str):
        delivered["next_action"] = action.replace(
            mcp_server._REREAD_SAVED_PROMPT, mcp_server._FOLLOW_INCLUDED_PROMPT, 1
        )
    return delivered


def _first_prompt_delivery(engine: Engine, response: dict[str, Any]) -> dict[str, Any]:
    """Attach the saved prompt and inventory once, on the first host-visible result."""
    saved = engine.state.software_audit
    if not _prompt_pending(saved):
        return _deliver_report_notes_once(engine, response)
    _mark_prompt_delivered(engine)
    return _deliver_report_notes_once(engine, _include_saved_prompt(response, saved))


def _deliver_report_notes_once(
    engine: Engine, response: dict[str, Any]
) -> dict[str, Any]:
    """Send the report guide once and candidate notes only when they changed.

    A resume or an AUDIT_INCOMPLETE retry after the last batch would otherwise
    resend both unchanged. A failed save keeps them in the response.
    """
    from gitlab_security_mcp import server as mcp_server

    saved = engine.state.software_audit
    previous = {
        key: saved.get(key)
        for key in (_REPORT_GUIDE_DELIVERED, _CANDIDATE_NOTES_SHA256)
    }
    omitted = False
    if "report_guide" in response:
        if saved.get(_REPORT_GUIDE_DELIVERED):
            response = {k: v for k, v in response.items() if k != "report_guide"}
            omitted = True
        else:
            saved[_REPORT_GUIDE_DELIVERED] = True
    if any(key in response for key in _REPORT_NOTE_KEYS):
        payload = {key: response.get(key, []) for key in _REPORT_NOTE_KEYS}
        digest = hashlib.sha256(
            mcp_server.json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if saved.get(_CANDIDATE_NOTES_SHA256) == digest:
            response = {
                key: value
                for key, value in response.items()
                if key not in _REPORT_NOTE_KEYS
            }
            omitted = True
        else:
            saved[_CANDIDATE_NOTES_SHA256] = digest
    if any(saved.get(key) != value for key, value in previous.items()):
        try:
            engine._remember()
        except OSError:
            saved.update(previous)
            raise
    if omitted:
        response = {**response, "report_notes": mcp_server._REPORT_NOTES_ALREADY_SENT}
    return response


def audit_resume_route(audit: dict[str, Any]) -> dict[str, str]:
    """Point active read-only audits to the existing handoff without sending it."""
    from gitlab_security_mcp import server as mcp_server

    if audit.get("status") not in _AUDIT_REVIEW_STATUSES:
        return {}
    return {
        "next_tool": _AUDIT_REVIEW_TOOL,
        "next_action": mcp_server._AUDIT_REQUEST_HANDOFF,
    }


def _deliver_compact_audit(engine: Engine, audit: dict[str, Any]) -> dict[str, Any]:
    """Return a compact audit, including the prompt when the host has not received it."""
    compact = {**_compact_audit(audit), **audit_resume_route(audit)}
    return _deliver_fix_rules(engine, _first_prompt_delivery(engine, compact))


def _deliver_fix_rules(engine: Engine, response: dict[str, Any]) -> dict[str, Any]:
    """Attach the fix-phase rules once, on the first response carrying a selection.

    The review prompt omits them, so the host does not carry them through the audit.
    """
    saved = engine.state.software_audit
    if (
        response.get("status") != "FIX_FROM_AUDIT_REPORT"
        or saved.get("status") != "FIX_FROM_AUDIT_REPORT"
        or saved.get(_FIX_RULES_DELIVERED)
    ):
        return response
    from gitlab_security_mcp.review.project_guardrails import (
        candidate_targets,
        discover_project_guardrails,
    )

    guardrails = discover_project_guardrails(
        engine.repo_root, candidate_targets(response.get("selected_items") or [])
    )
    if "status" in guardrails:
        return guardrails
    saved[_FIX_RULES_DELIVERED] = True
    try:
        engine._remember()
    except OSError:
        saved[_FIX_RULES_DELIVERED] = False
        raise
    return {
        **response,
        "fix_rules": audit_fix_rules(),
        **({"project_guardrails": guardrails} if guardrails else {}),
    }


def _software_audit_blocked(engine: Engine) -> dict[str, Any] | None:
    """Return a wait result while a human window or package batch is still open."""
    from gitlab_security_mcp import server as mcp_server

    if engine.state.software_audit.get("status") == "AWAITING_HUMAN":
        return _compact_audit(engine.state.software_audit)
    selection = engine.state.fix_selection or {}
    if (selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    }:
        return {
            "status": mcp_server._STATUS_REMEDIATION_RUNNING,
            "message": "Wait until the approved package batch finishes. Do not start the software audit yet.",
        }
    if (
        engine.state.workflow or selection.get("presentation") == "WINDOWS_DIALOG"
    ) and selection.get("status") in {"REQUESTED", "AWAITING_HUMAN"}:
        return {
            "status": "AWAITING_HUMAN",
            "message": "Wait for the open fix-selection window before choosing a software audit action.",
        }
    approval = engine.state.false_positive_approval_form or {}
    if approval.get("presentation") == "WINDOWS_DIALOG" and approval.get("status") in {
        "REQUESTED",
        "AWAITING_HUMAN",
    }:
        return {
            "status": "AWAITING_HUMAN",
            "message": "Wait for the open false-positive window before choosing a software audit action.",
        }
    return None


def _audit_folder(name: str) -> str:
    """Return a path's folder; files in one folder are reviewed together."""
    return name.rpartition("/")[0]


def _audit_module(name: str) -> str:
    """Return a path's top-level folder, the widest grouping a batch may span."""
    return name.partition("/")[0] if "/" in name else ""


def _audit_batch(root: Path, remaining: list[str]) -> list[str]:
    """Return the next related paths that fit the batch budget; always at least one."""
    from gitlab_security_mcp import server as mcp_server

    batch: list[str] = []
    total = 0
    unsized: list[str] = []
    for name in remaining[: mcp_server._AUDIT_BATCH_MAX_FILES]:
        if batch and _audit_folder(name) != _audit_folder(batch[-1]):
            # Root files (build manifests) may join the first module they precede.
            related = _audit_module(batch[0]) in {"", _audit_module(name)}
            if len(batch) >= mcp_server._AUDIT_BATCH_MIN_FILES or not related:
                break
        try:
            size = (root / name).stat().st_size
        except OSError as exc:
            unsized.append(f"{name}: {type(exc).__name__}: {exc}")
            size = 0
        if batch and total + size > mcp_server._AUDIT_BATCH_MAX_BYTES:
            break
        batch.append(name)
        total += size
    if unsized:
        mcp_server.logger.warning(
            mcp_server._LOG_AUDIT_BATCH_UNSIZED,
            len(unsized),
            root,
            "; ".join(unsized),
        )
    return batch


def _audit_sources(root: Path, batch: list[str]) -> tuple[dict[str, str], list[str]]:
    """Return numbered UTF-8 source within the total inline byte budget."""
    from gitlab_security_mcp import server as mcp_server

    sources: dict[str, str] = {}
    blocked: list[str] = []
    unreadable: list[str] = []
    remaining_bytes = mcp_server._AUDIT_BATCH_MAX_BYTES
    for name in batch:
        try:
            path = resolve_inside(root, name)
            if path is None or (path.exists() and not path.is_file()):
                blocked.append(name)
                raise ValueError(_UNSAFE_AUDIT_SOURCE)
            raw = read_bounded(path, remaining_bytes)
            if raw is None:
                continue
            text = raw.decode("utf-8")
        except (OSError, ValueError) as exc:
            unreadable.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        numbered = "\n".join(
            f"{number}{mcp_server._AUDIT_SOURCE_LINE_SEPARATOR}{line}"
            for number, line in enumerate(text.splitlines(), start=1)
        )
        size = len(numbered.encode("utf-8"))
        if size <= remaining_bytes:
            sources[name] = numbered
            remaining_bytes -= size
    if unreadable:
        mcp_server.logger.warning(
            mcp_server._LOG_AUDIT_SOURCES_UNREADABLE,
            len(unreadable),
            root,
            "; ".join(unreadable),
        )
    return sources, blocked


def _audit_batch_handoff(
    root: Path, remaining: list[str], *, preflight_done: bool
) -> dict[str, Any]:
    """Return the next batch and, after the generation preflight, its numbered source."""
    from gitlab_security_mcp import server as mcp_server

    # Recheck at send time: a file can become generated after the inventory was taken.
    candidates: list[str] = []
    for start in range(0, len(remaining), mcp_server._AUDIT_BATCH_MAX_FILES):
        window = remaining[start : start + mcp_server._AUDIT_BATCH_MAX_FILES]
        generated = generated_paths(
            root, [name for name in window if resolve_inside(root, name) is not None]
        )
        candidates = [name for name in window if name not in generated]
        if candidates:
            break
    batch = _audit_batch(root, candidates)
    if not preflight_done:
        configs = generator_config_paths(remaining)
        sources, blocked = _audit_sources(root, configs)
        handoff: dict[str, Any] = {
            "next_files": batch,
            "generation_preflight": mcp_server._AUDIT_PREFLIGHT_REQUIRED,
        }
        if sources:
            handoff[_GENERATOR_SOURCES] = sources
        if local := [
            name for name in configs if name not in sources and name not in blocked
        ]:
            handoff[_READ_GENERATOR_LOCALLY] = local
        if blocked:
            handoff[_BLOCKED_SOURCE_PATHS] = blocked
        return handoff
    sources, blocked = _audit_sources(root, batch)
    handoff: dict[str, Any] = {
        "next_files": batch,
        _NEXT_SOURCES: sources,
    }
    if local := [name for name in batch if name not in sources and name not in blocked]:
        handoff[_READ_SOURCE_LOCALLY] = local
    if blocked:
        handoff[_BLOCKED_SOURCE_PATHS] = blocked
    # Name forced high-risk paths up front so a receipt is not rejected for its risk.
    forced = {
        name: reason for name in batch if (reason := forced_high_risk(name)) is not None
    }
    if forced:
        handoff["required_high_risk"] = forced
        handoff["high_risk_receipt_guidance"] = _HIGH_RISK_CITATION_GUIDANCE
    return handoff


def remember_audit_sources(
    engine: Engine, handoff: dict[str, Any], *, allow_reuse: bool
) -> dict[str, Any]:
    """Replace unchanged overlap with paths except during recovery."""
    sources = handoff.get(_NEXT_SOURCES)
    generator = handoff.get(_GENERATOR_SOURCES) or {}
    if sources is None and not generator:
        return handoff
    destination = handoff.get("output_path")
    previous_destination, previous = engine._audit_inline_source_digests
    digests = {
        name: hashlib.sha256(text.encode("utf-8")).hexdigest()
        for name, text in {**(sources or {}), **generator}.items()
    }
    stored = {**previous, **digests} if destination == previous_destination else digests
    engine._audit_inline_source_digests = (destination, stored)
    if sources is None:
        return handoff
    reused = [
        name
        for name, digest in digests.items()
        if name in sources
        and allow_reuse
        and destination == previous_destination
        and previous.get(name) == digest
    ]
    actions = [
        action
        for include, action in (
            (reused, _REUSE_SOURCE_ACTION),
            (handoff.get(_READ_SOURCE_LOCALLY), _LOCAL_SOURCE_ACTION),
            (handoff.get(_BLOCKED_SOURCE_PATHS), _BLOCKED_SOURCE_ACTION),
        )
        if include
    ]
    if not actions:
        return handoff
    reused_paths = set(reused)
    return {
        **handoff,
        _NEXT_SOURCES: {
            name: text for name, text in sources.items() if name not in reused_paths
        },
        **({_REUSE_SOURCES: reused} if reused else {}),
        "next_action": " ".join((handoff["next_action"], *actions)),
    }


def _audit_report_guide(prompt: str | None) -> str | None:
    """Return the prompt's report-writing sections, from Severity through Output format."""
    from gitlab_security_mcp import server as mcp_server

    if not prompt:
        return None
    start = prompt.find(mcp_server._AUDIT_REPORT_GUIDE_START)
    end = prompt.find(mcp_server._AUDIT_REPORT_GUIDE_END, start)
    if start < 0 or end < 0:
        return None
    return prompt[start:end].rstrip().removesuffix("---").rstrip()


@log_task(_AUDIT_HANDOFF_TASK)
def _audit_review_handoff(
    root: Path,
    result: dict[str, Any],
    coverage: dict,
    *,
    routine: bool = False,
    audit_prompt: str | None = None,
) -> dict[str, Any]:
    """Return bounded continuation context without discarding recoverable evidence.

    Routine batches and live resumes point to the audit rules already delivered.
    The last handoff carries the report-writing sections, not the receipt rules.
    """
    from gitlab_security_mcp import server as mcp_server

    gaps = (
        result.get("coverage_gaps") if result["status"] == "AUDIT_INCOMPLETE" else None
    )
    remaining = (
        gaps["remaining_files"]
        if gaps is not None
        else [
            path
            for path in coverage.get("files", [])
            if path not in coverage.get("reviews", {})
        ]
    )
    response = {
        key: value
        for key, value in result.items()
        if key not in {"audit_prompt", "coverage", "coverage_gaps", _PROMPT_DELIVERED}
    }
    handoff = _audit_batch_handoff(
        root,
        remaining,
        preflight_done=bool(coverage.get(mcp_server._AUDIT_PREFLIGHT_KEY)),
    )
    if coverage.get(_REVIEW_CONTEXT_REQUIRED) and not coverage.get(_REVIEW_CONTEXT):
        handoff["guidance_files"] = coverage.get("guidance_files", [])
    batch = handoff["next_files"]
    if gaps is not None:
        response["coverage_gaps"] = {
            **gaps,
            "remaining_files": batch,
            "remaining_file_count": len(remaining),
            "remaining_files_truncated": len(remaining) > len(batch),
        }
    finished = not remaining and (
        bool(coverage.get("files"))
        or bool(coverage.get(mcp_server._AUDIT_PREFLIGHT_KEY))
    )
    routine = routine and not finished and "generation_preflight" not in handoff
    if routine:
        handoff.pop("high_risk_receipt_guidance", None)
    exclusions = coverage.get("generated_exclusions", [])
    report_guide = _audit_report_guide(audit_prompt) if finished else None
    return {
        **mcp_server.deepcopy(
            {
                **response,
                "continue_review": True,
                **(
                    {"generated_exclusion_count": len(exclusions)}
                    if routine
                    else {"generated_exclusions": exclusions}
                ),
                "remaining_file_count": len(remaining),
                "next_files": batch,
                "remaining_phases": gaps["remaining_phases"]
                if gaps is not None
                else sorted(REVIEW_PHASES - set(coverage.get("completed_phases", [])))
                if coverage.get("files")
                else [],
                "context_recovery_tool": "get_run_status",
                "next_tool": _AUDIT_REVIEW_TOOL,
                "next_action": (
                    f"{mcp_server._AUDIT_START_PREFLIGHT} {mcp_server._REREAD_SAVED_PROMPT}."
                    if "generation_preflight" in handoff and not finished
                    else mcp_server._AUDIT_REPORT_ACTION
                    if finished
                    else mcp_server._AUDIT_ROUTINE_ACTION
                    if routine
                    else mcp_server._AUDIT_HANDOFF_ACTION.format(
                        reread=mcp_server._REREAD_SAVED_PROMPT
                    )
                ),
            }
        ),
        **{key: value for key, value in handoff.items() if key != "next_files"},
        # Durable per-file notes: the report is written from these, not from memory.
        **(
            {
                "candidate_notes": mcp_server.audit_candidate_notes(coverage),
                "rejected_leads": mcp_server.audit_rejected_leads(coverage),
            }
            if finished
            else {}
        ),
        **({"report_guide": report_guide} if report_guide else {}),
    }


def _show_audit_prompt(engine: Engine, prompt: str) -> None:
    """Show the exact prompt to the developer; console and log never enter AI context."""
    from gitlab_security_mcp import server as mcp_server

    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    header = (
        f"===== Software audit prompt for {engine.repo_root} "
        f"({len(prompt)} characters, sha256 {digest}) ====="
    )
    text = f"{header}\n{prompt}\n===== End of software audit prompt ====="
    mcp_server.logger.info("%s", text)
    console = mcp_server._console_for_progress()
    if console is not None:
        console.write(text)


def _software_audit_result(
    engine: Engine,
    choice: str,
    *,
    select_after_report: bool = False,
    deliver: bool = True,
) -> dict[str, Any]:
    """Prepare the automatic read-only audit or retain the human's exit choice."""
    from gitlab_security_mcp import server as mcp_server

    when = mcp_server.datetime.now(mcp_server.UTC)
    project_name = _audit_project_name(engine)
    if choice == "generate_report" or select_after_report:
        destination = audit_report_path(project_name, when, engine.repo_root)
        coverage = mcp_server.audit_inventory(engine.repo_root)
        coverage[_REVIEW_CONTEXT_REQUIRED] = True
        result = {
            "status": "GENERATE_AUDIT_REPORT",
            "choice": choice,
            "select_after_report": select_after_report,
            "repo_root": str(engine.repo_root),
            "output_path": str(destination),
            "audit_prompt": render_audit_prompt(
                when, _audit_revision(engine), coverage["files"]
            ),
            "coverage": coverage,
            "requested_at": when.isoformat(),
            "message": (
                "- Follow audit_prompt exactly, including selectable findings. Write only to output_path. Do not commit or push.\n"
                "- Send progress.generation_preflight_done=true before source delivery. Use next_sources for next_files; no duplicate reads.\n"
                "- After the last batch, write output_path once from candidate_notes; call "
                "choose_software_audit_action(repo_root=..., report_ready=True)."
            ),
        }
        _show_audit_prompt(engine, result["audit_prompt"])
    else:
        result = {
            "status": "DONE",
            "choice": "done",
            "message": "No further action. Do not change code, commit, or push.",
        }
    recorded = _record_audit_result(engine, result)
    if deliver and _prompt_pending(engine.state.software_audit):
        _mark_prompt_delivered(engine)
    if result["status"] == "GENERATE_AUDIT_REPORT":
        # The batch source is returned, never saved in run state.
        return remember_audit_sources(
            engine,
            {
                **recorded,
                "next_tool": _AUDIT_REVIEW_TOOL,
                "next_action": mcp_server._AUDIT_START_PREFLIGHT,
                **_audit_batch_handoff(
                    engine.repo_root,
                    result["coverage"]["files"],
                    preflight_done=False,
                ),
                "guidance_files": coverage["guidance_files"],
            },
            allow_reuse=False,
        )
    return recorded


def _audit_fix_from_report(
    report: Path,
    selected_ids: list[str] | None,
    expected_report_hash: str | None = None,
) -> dict[str, Any]:
    """Return the human-checked audit items, or ask for that selection first."""
    from gitlab_security_mcp import server as mcp_server

    try:
        text = report.read_text(encoding="utf-8")
        if audit_report_is_draft(text):
            return {
                "status": "ITEMS_REQUIRED",
                "choice": "fix_from_report",
                "report_path": str(report),
                "message": "Replace the incomplete progress draft with the complete audit findings report before report_ready. No fixes are authorized by a draft.",
            }
        report_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if expected_report_hash is not None and report_hash != expected_report_hash:
            return {
                "status": "ERROR",
                "reason": "The audit report changed while the selection window was open. No fixes were authorized; review the new report first.",
            }
        items = audit_items(text)
    except (OSError, UnicodeError) as exc:
        mcp_server.log_unexpected(exc, "software audit report read")
        return {
            "status": "ERROR",
            "choice": "fix_from_report",
            "reason": f"The software audit report could not be read: {exc}",
        }
    if not items and audit_has_no_findings(text):
        return {
            "status": "NO_FINDINGS",
            "choice": "fix_from_report",
            "report_path": str(report),
            "selected_items": [],
            "message": "The report explicitly lists no selectable findings. No fixes were authorized.",
        }
    if not items:
        return {
            "status": "ITEMS_REQUIRED",
            "choice": "fix_from_report",
            "report_path": str(report),
            "message": (
                "Correct only the selectable-findings section: use one "
                "`- ID | severity | location | problem` line per finding, or exactly "
                f"`{NO_SELECTABLE_FINDINGS}` if none were confirmed. "
                "Do not invent items and do not change code."
            ),
        }
    if selected_ids is None:
        return {
            "status": "SELECTION_REQUIRED",
            "choice": "fix_from_report",
            "report_path": str(report),
            "items": items,
            "report_hash": report_hash,
            "message": (
                "The human form shows one unchecked checkbox per item. "
                "A tool argument cannot select items. An empty form fixes nothing."
            ),
        }
    known = {item["id"] for item in items}
    unknown = [item_id for item_id in selected_ids if item_id not in known]
    if unknown:
        return {
            "status": "ERROR",
            "choice": "fix_from_report",
            "reason": "selected_ids includes an id that is not in the audit report: "
            + ", ".join(unknown),
        }
    selected = [item for item in items if item["id"] in set(selected_ids)]
    if not selected:
        return {
            "status": "NONE_SELECTED",
            "choice": "fix_from_report",
            "report_path": str(report),
            "selected_items": [],
            "message": "No audit items were checked. Do not change code, commit, or push.",
        }
    return {
        "status": "FIX_FROM_AUDIT_REPORT",
        "choice": "fix_from_report",
        "report_path": str(report),
        "selected_items": selected,
        "message": (
            "- Fix only selected_items per fix_rules: reproduce the root cause, record the before-fail/after-pass check, "
            "and add a why-comment to each changed line.\n"
            "- Unknown reachability is not a false positive. Show the human one unchecked box per false positive; record checked IDs as failed.\n"
            "- No submit_false_positive_approvals, commits, pushes or merge requests."
        ),
    }


def _software_audit_fix(
    engine: Engine,
    selected_ids: list[str] | None,
    *,
    expected_report_hash: str | None = None,
) -> dict[str, Any]:
    """Resolve a fix choice to checked report items. This writes no repository file."""
    from gitlab_security_mcp import server as mcp_server

    pending = engine.state.software_audit
    destination = pending.get("output_path")
    existing = mcp_server.Path(destination) if destination else None
    if existing is None:
        return _software_audit_result(
            engine, "fix_from_report", select_after_report=True
        )
    if not pending.get("report_complete"):
        return _deliver_compact_audit(engine, pending)
    result = _audit_fix_from_report(existing, selected_ids, expected_report_hash)
    if destination:
        result.update(
            output_path=destination,
            select_after_report=pending.get("select_after_report", False),
        )
    return _record_audit_result(engine, result)


def _report_format_issues(report: Path) -> list[str]:
    """Read the finished audit report and list its departures from the required format."""
    return audit_format_issues(report.read_text(encoding="utf-8"))


def _record_audit_result(engine: Engine, result: dict[str, Any]) -> dict[str, Any]:
    """Store the closing choice and return the same result."""
    from gitlab_security_mcp import server as mcp_server

    previous = engine.state.software_audit
    details = dict(result)
    if result["status"] != "GENERATE_AUDIT_REPORT" and previous.get("output_path"):
        details = {
            **{
                key: previous[key]
                for key in (
                    "repo_root",
                    "audit_prompt",
                    _PROMPT_DELIVERED,
                    "output_path",
                    "coverage",
                    "report_complete",
                    "items",
                    "requested_at",
                    "format_checked",
                    "format_issues",
                    _REPORT_GUIDE_DELIVERED,
                    _CANDIDATE_NOTES_SHA256,
                )
                if key in previous
            },
            **details,
        }
    if details.get("output_path") and result["status"] in {
        "GENERATE_AUDIT_REPORT",
        "AUDIT_IN_PROGRESS",
        "AUDIT_INCOMPLETE",
    }:
        persist_audit_draft(
            mcp_server.Path(details["output_path"]),
            engine.repo_root,
            details.get("coverage") or {},
            details.get("progress"),
        )
    engine.record_software_audit(
        {
            **details,
            "choice": result.get("choice"),
            "status": result["status"],
            "report_path": details.get("report_path") or details.get("output_path"),
        }
    )
    progress = result.get("progress") or {}
    status = result["status"]
    mcp_server._editor_progress(
        engine.repo_root,
        "software-audit",
        "Software audit",
        progress.get("message") or result.get("message") or status,
        status="WAITING_FOR_AI"
        if status
        in {
            "GENERATE_AUDIT_REPORT",
            "AUDIT_IN_PROGRESS",
            "AUDIT_INCOMPLETE",
            "FIX_FROM_AUDIT_REPORT",
        }
        else "WAITING_FOR_HUMAN"
        if status
        in {
            "AUDIT_REPORT_GENERATED",
            "CHOICE_REQUIRED",
            "CHOICE_UNAVAILABLE",
            "SELECTION_REQUIRED",
        }
        else status,
        completed=progress.get("reviewed_files"),
        total=progress.get("total_files"),
    )
    with mcp_server._progress_console_lock:
        if result["status"] in mcp_server._AUDIT_PENDING:
            if mcp_server._progress_console_enabled:
                mcp_server._audit_progress_roots.add(engine.repo_root)
        else:
            mcp_server._audit_progress_roots.discard(engine.repo_root)
    if result["status"] in {
        "GENERATE_AUDIT_REPORT",
        "SELECTION_REQUIRED",
        "ITEMS_REQUIRED",
    }:
        sink = mcp_server.progress_sink.get()
        if sink is not None:
            sink(
                f"WAITING_FOR_AI | Software audit: {result['status']} | {result.get('message', '')}"
            )
    if not mcp_server._publish_audit_activity(engine) and status in {
        "ERROR",
        "CONSENT_UNAVAILABLE",
    }:
        mcp_server.workflow.activity(
            engine,
            result.get("reason") or result.get("message") or status,
            status="INTERRUPTED" if status == "CONSENT_UNAVAILABLE" else "FAILED",
        )
    return result
