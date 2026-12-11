"""MCP tools for the local GitLab security remediation workflow."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import hashlib
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import zipfile
from collections import deque
from collections.abc import AsyncGenerator, Callable
from copy import deepcopy
from datetime import UTC, datetime
from functools import partial, wraps
from pathlib import Path
from time import gmtime, monotonic
from typing import Any, Literal
from uuid import uuid4

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolResult,
    InputRequiredResult,
    TextContent,
    ToolAnnotations,
)
from mcp.types import Tool as MCPTool
from pydantic import BaseModel, Field, ValidationError

import gitlab_security_mcp.approval.forms as approval_forms
import gitlab_security_mcp.audit.delivery as audit_delivery
import gitlab_security_mcp.progress.host as progress_host
import gitlab_security_mcp.progress.run_recovery as run_recovery
from gitlab_security_mcp import __version__, workflow
from gitlab_security_mcp.approval import windows as desktop_approval
from gitlab_security_mcp.audit.software_audit import (
    append_coverage_appendix,
    audit_candidate_notes,
    audit_coverage_gaps,
    audit_inventory,
    audit_rejected_leads,
    choice_labels,
    normalize_choice,
    project_file_name,
    record_audit_coverage,
)
from gitlab_security_mcp.commands import (
    contain_for_lifetime,
    lifetime_creationflags,
    progress_sink,
)
from gitlab_security_mcp.engine import (
    CONTAINER_PACKAGE_IDENTITY,
    NOT_FALSE_POSITIVE,
    Engine,
    _workspace_checkout,
)
from gitlab_security_mcp.fanout import map_ordered
from gitlab_security_mcp.gitlab.artifacts import archive_run_logs, run_log_files
from gitlab_security_mcp.progress.extension import (
    leave_owning_editor_directory,
    reload_required_version,
)
from gitlab_security_mcp.progress.publish import publish as publish_editor_progress
from gitlab_security_mcp.report import (
    current_report_names,
    has_unresolved_package_updates,
    unresolved_preview,
    write_unresolved_report,
)
from gitlab_security_mcp.review.project_guardrails import (
    REVIEW_REQUIRED as PROJECT_GUARDRAILS_REQUIRED,
)
from gitlab_security_mcp.review.project_guardrails import (
    candidate_targets,
    discover_project_guardrails,
    require_project_guardrails,
)
from gitlab_security_mcp.review.source_findings import (
    _CITED_WINDOW_BODY,
    _CITED_WINDOW_INSTRUCTION,
    FALSE_POSITIVE_REASON_GUIDANCE,
    SourceEvidence,
    SourceReview,
    cited_lines,
)
from gitlab_security_mcp.session.fix_selection import PACKAGE_SHORTLISTED
from gitlab_security_mcp.state import REPORT_GENERATED, RunState
from gitlab_security_mcp.util import (
    PROGRESS_PUBLISH_FAILURES,
    attach_server_log,
    diagnostic_line,
    log_ai_tokens,
    log_tool_catalog,
    log_unexpected,
    logged_lock,
    redact_log_text,
)
from gitlab_security_mcp.workflow import (
    JOB_AUDIT,
    JOB_COUNT,
    JOB_DOWNLOAD,
    JOB_FALSE_POSITIVES,
    JOB_PACKAGES,
    JOB_PRECHECKS,
    JOB_REPORT,
    JOB_SOURCE,
)

# progress/host.py, progress/run_recovery.py, and the other moved modules read these
# bindings from this module. The tuple keeps an import a test patches here.
_SERVER_BRIDGE = (
    CONTAINER_PACKAGE_IDENTITY,
    CallToolResult,
    Field,
    InputRequiredResult,
    JOB_COUNT,
    JOB_PACKAGES,
    JOB_PRECHECKS,
    JOB_SOURCE,
    MCPError,
    PROGRESS_PUBLISH_FAILURES,
    Path,
    REPORT_GENERATED,
    TextContent,
    UTC,
    _workspace_checkout,
    asyncio,
    audit_candidate_notes,
    audit_rejected_leads,
    audit_inventory,
    choice_labels,
    contain_for_lifetime,
    contextlib,
    datetime,
    deepcopy,
    deque,
    desktop_approval,
    json,
    lifetime_creationflags,
    log_ai_tokens,
    log_tool_catalog,
    log_unexpected,
    normalize_choice,
    os,
    progress_sink,
    project_file_name,
    publish_editor_progress,
    reload_required_version,
    subprocess,
    sys,
    threading,
    uuid4,
    workflow,
)

_MODERN_ELICITATION_PROTOCOL = approval_forms._MODERN_ELICITATION_PROTOCOL
_FORM_FIX_SELECTION = approval_forms._FORM_FIX_SELECTION
_FORM_FALSE_POSITIVE = approval_forms._FORM_FALSE_POSITIVE
_FORM_AUDIT_CONSENT = approval_forms._FORM_AUDIT_CONSENT
_FORM_AUDIT_CHOICE = approval_forms._FORM_AUDIT_CHOICE
_FORM_AUDIT_ITEMS = approval_forms._FORM_AUDIT_ITEMS
_LEGACY_FORM_REQUEST = approval_forms._LEGACY_FORM_REQUEST
_checkbox_model = approval_forms._checkbox_model
_checked = approval_forms._checked
_form_supported = approval_forms._form_supported
_modern_protocol = approval_forms._modern_protocol
_bound_form_request = approval_forms._bound_form_request
_minted_form = approval_forms._minted_form
_fix_form_response = approval_forms._fix_form_response
_fix_choice_text = approval_forms._fix_choice_text
_resume_desktop_workflow = approval_forms._resume_desktop_workflow
_finish_desktop_fix_selection = approval_forms._finish_desktop_fix_selection
_native_selection_handoff = approval_forms._native_selection_handoff
_open_fix_selection = approval_forms._open_fix_selection
_approval_result = approval_forms._approval_result
_interrupt_desktop_startup = approval_forms._interrupt_desktop_startup
_finish_desktop_approval = approval_forms._finish_desktop_approval
_finish_audit_approval = approval_forms._finish_audit_approval
_open_audit_approval = approval_forms._open_audit_approval
_ask_software_audit_choice = approval_forms._ask_software_audit_choice
_ask_audit_items = approval_forms._ask_audit_items
_audit_request_is_current = approval_forms._audit_request_is_current
SoftwareAuditChoice = approval_forms.SoftwareAuditChoice
SoftwareAuditConsent = approval_forms.SoftwareAuditConsent
AuditReviewedFile = audit_delivery.AuditReviewedFile
AuditCandidateLine = audit_delivery.AuditCandidateLine
AuditFileReceipt = audit_delivery.AuditFileReceipt
AuditGeneratedExclusion = audit_delivery.AuditGeneratedExclusion
SoftwareAuditProgress = audit_delivery.SoftwareAuditProgress
_audit_revision = audit_delivery._audit_revision
_audit_project_name = audit_delivery._audit_project_name
_compact_audit = audit_delivery._compact_audit
_prompt_pending = audit_delivery._prompt_pending
_mark_prompt_delivered = audit_delivery._mark_prompt_delivered
_include_saved_prompt = audit_delivery._include_saved_prompt
_first_prompt_delivery = audit_delivery._first_prompt_delivery
_deliver_report_notes_once = audit_delivery._deliver_report_notes_once
_deliver_compact_audit = audit_delivery._deliver_compact_audit
_deliver_fix_rules = audit_delivery._deliver_fix_rules
_software_audit_blocked = audit_delivery._software_audit_blocked
_audit_folder = audit_delivery._audit_folder
_audit_module = audit_delivery._audit_module
_audit_batch = audit_delivery._audit_batch
_audit_sources = audit_delivery._audit_sources
_audit_batch_handoff = audit_delivery._audit_batch_handoff
_audit_report_guide = audit_delivery._audit_report_guide
_audit_review_handoff = audit_delivery._audit_review_handoff
_show_audit_prompt = audit_delivery._show_audit_prompt
_software_audit_result = audit_delivery._software_audit_result
_audit_fix_from_report = audit_delivery._audit_fix_from_report
_software_audit_fix = audit_delivery._software_audit_fix
_report_format_issues = audit_delivery._report_format_issues
_record_audit_result = audit_delivery._record_audit_result


_RAISE_UNEXPECTED_WORKFLOW_JOB = "Unexpected workflow job"
_RAISE_THE_HUMAN_FIX_SELECTION_RESPONSE_DOES_NOT_MATCH = (
    "The human fix-selection response does not match the live request."
)
_RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH = (
    "The human form response does not match the live request."
)
_REASON_AUDIT_ARGUMENTS_ARE_NOT_HUMAN_CONSENT = (
    "Audit consent and finding selection come only from the human form. "
    "A tool argument cannot start a scan or authorize a fix."
)
_LOG_MODERN_FORM_HAS_NO_BACKGROUND_CHANNEL = (
    "A modern human form cannot be delivered from a finished desktop handoff"
)
_RAISE_THE_LOCAL_REPORT_DID_NOT_RETURN_STRUCTURED_REPORT = (
    "The local report did not return structured report data"
)
_RAISE_AUDIT_APPROVAL_NEEDS_A_KNOWN_STAGE_AND_THE = (
    "Audit approval needs a known stage and the prepared findings."
)
_RAISE_A_BLOCKED_UPDATE_CANNOT_BE_SELECTED_OBTAIN_A = (
    "A blocked update cannot be selected; obtain a new review before approval."
)
_RAISE_DUPLICATE_CODE_FIX_OUTCOME_IDS = "Duplicate code-fix outcome IDs."
_RAISE_THIS_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN = (
    "This audit approval belongs to a replaced run or request."
)
_RAISE_THE_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN = (
    "The audit approval belongs to a replaced run."
)
_RAISE_THE_SOFTWARE_AUDIT_WINDOW_RETURNED_AN_UNKNOWN_CHOICE = (
    "The software-audit window returned an unknown choice: {!r}"
)
_RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN = (
    "The audit handoff belonged to a replaced run. No audit action was authorized."
)
_RAISE_MORE_THAN_ONE_REPOSITORY_IS_ACTIVE_PASS_REPO = (
    "More than one repository is active. Pass repo_root to select the checkout."
)
_RAISE_NOT_A_SELECTED_CODE_FIX = "{} is not a selected fix."
_RAISE_MISSING_CODE_FIX_REASON = "{} needs a nonblank outcome reason."
_CODE_OUTCOME_RETRY_MESSAGE = (
    "{} No outcomes from this submission were recorded. Correct the submission "
    "and call complete_security_run again in this turn with the same repo_root. "
    "Copy the exact IDs from pending_ids; do not reopen approval or repeat completed edits."
)
_RAISE_NEEDS_THE_ACTUAL_VALIDATION_COMMAND_RESULT_BEFORE_REPORTING = (
    "{} needs the actual validation command/result before reporting fixed."
)
_RAISE_UNVERIFIED_CONTAINER_ONLY = (
    "{} can use applied_unverified only for an approved container-package fix."
)
_CODE_FIX_FIXED = "fixed"
_CODE_FIX_FAILED = "failed"
_VALIDATION_COMPLETE_STATUS = "VALIDATION_COMPLETE"
_CONTAINER_UNVERIFIED_NOTICE = (
    "Recipe update applied; the built image and vulnerability status remain "
    "unverified. A separate image build and scan are still needed."
)
_CONTAINER_CNA_CHOICE_WARNING = "WARNING: CVE CNA data gap"
_CONTAINER_CHOICE_GUIDANCE = (
    "Host-led container package fix: use GitLab's recommended target when available "
    "and identify the image recipe. Do not build an image locally. The recipe "
    "update remains unverified until a separate image build and scan."
)
_CONTAINER_TARGET_UNCONFIRMED = "Requires distribution review"
_CONTAINER_RESULT_GUIDANCE = (
    " For a container-package recipe update, report status=applied_unverified "
    "and supply validation describing the recipe checks. Do not build an image "
    "locally. A separate image build and scan must verify remediation."
)
_SOURCE_FIX_HANDOFF_MESSAGE = (
    "- Fix only human-selected GitLab issues. Before editing any file, read applicable "
    "existing AI guardrail files in the target checkout: scoped rules and instructions, "
    "relevant skills and agent files. Check new edit paths; reuse only unchanged files.\n"
    "- Reuse verify_security_finding source/review; open callers or changed code as needed.\n"
    "- Report progress via complete_security_run(progress={id,message}); submit "
    "complete_security_run(code_results=[{id,status:fixed|failed,reason}]) "
    "for every selected host fix; copy IDs exactly from selected_ids.\n"
    "- Leave validation empty: the server runs and records the production build regardless of host text. "
    "Do not run it or paste its log. Container recipes: use status=applied_unverified "
    "with recipe checks; no local image build.\n"
    "- Completing this step offers audit consent, not a scan. Do not commit or push."
)
_SOURCE_HANDOFF_FINDING_KEYS = (
    "id",
    "title",
    "severity",
    "category",
    "location",
    "component",
    "installedVersion",
    "proposedFix",
    "solution",
)
_SOURCE_BUILD_PREFIX = "Server production build; unit tests were not run. "
_SOURCE_BUILD_FAILED = " Server production build did not pass."
_SOURCE_FIX_FALLBACK_REASON = "Source fix"
_SOURCE_BUILD_EVIDENCE = "Host-reported edits; production build verified by MCP"
_HOST_CODE_EVIDENCE = "Host-reported; not independently verified by MCP"
_STATUS_BRANCH_CREATED = "BRANCH_CREATED"
_STATUS_NO_FALSE_POSITIVES = "NO_FALSE_POSITIVES"
_EMPTY_FINDINGS_APPROVAL_MESSAGE = (
    "GitLab returned no security findings. No false-positive assessment or "
    "approval is required. No GitLab changes were made by this call."
)
_MISSING_FINDINGS_APPROVAL_MESSAGE = (
    "No findings are loaded. List and verify findings in this process "
    "before requesting approval. No GitLab changes were made by this call."
)
_TRUNCATED_FINDINGS_APPROVAL_MESSAGE = (
    "GitLab findings download is incomplete. Retrieve complete findings before "
    "requesting false-positive approval. No GitLab changes were made by this call."
)
_ARCHIVED_LOG_STATUS = "ARCHIVED"
_LOG_FINAL_TOOL_ARCHIVE_FAILED = "Could not archive the final tool's token record"
_LOG_FINAL_TOOL_ARCHIVE_STALE = (
    "Skipped final tool log archival because the checkout run changed: %s"
)
_RAISE_THE_REFRESHED_REPORT_DID_NOT_RETURN_STRUCTURED_REPORT = (
    "The refreshed report did not return structured report data"
)
_RAISE_THE_AUDIT_FIX_APPROVAL_SCHEMA_IS_MISSING = (
    "The audit-fix approval schema is missing."
)
_RAISE_AUDIT_FINDINGS_ARE_REQUIRED_FOR_FIX_SELECTION = (
    "Audit findings are required for fix selection."
)

logger = logging.getLogger("gitlab_security_mcp")

INSTRUCTIONS = """
Workflow
- One checkout per run. Pass the same absolute repo_root, not ${workspaceFolder}.
  Never create another Engine or resume from saved JSON.
- Follow next_tool or status/message. Do not overlap jobs or mix package and source selections.
  Retry only with new evidence, corrected inputs or explicit human action.
- Follow actionable job handoffs in the same turn; do not end with a progress summary
  or ask the user to say "resume". On package review, finish the requested shortlist
  reviews or record specific blockers, then return to selection for human approval.
- PRIOR_RUN_INTERRUPTED: ask once, then call resolve_interrupted_run. RUN_RESUMED:
  follow next_tool. PRIOR_RUN_ABORTED: the user may restart.
- DNS failure: ask the user to connect to VPN and stop. Precheck, branch or execution
  blockers stop edits, not reports. Report blockers, leave unsafe updates unresolved,
  continue independent findings and offer the audit.
- Never invent evidence, versions, approvals or patches. No unauthorized staging or
  publishing. Do not commit, push, open MRs or change GitLab tags, notes, labels or remote branches.

Finding review and approval
- verify_security_finding only the IDs in FINDING_REVIEW_REQUIRED; the server reviews
  packages. Open the cited file when the caller, function or input is outside the returned window.
- Explain a false positive in <=2 everyday sentences. Unknown reachability or a
  missing CVE does not prove safety. Keep fuzzing reproduction local, never remote.
- Only humans select and submit; never infer approval or open forms during verification.
  Windows forms have no deadline and disable blocked packages.
- AWAITING_HUMAN or REMEDIATION_RUNNING after selection: call
  choose_software_audit_action(repo_root only) once and follow its handoff in this turn.
  Do not poll, edit, validate, complete, reopen forms or replay server work while waiting.
- False-positive approval follows package validation and precedes source selection.
  Only checked human approvals submit the displayed reason to GitLab's audit.
  Require independent read-back of DISMISSED with FALSE_POSITIVE; never retry uncertain writes.

Package selection and review (npm, NuGet/.NET 10, Maven/Gradle Java)
- Call select_package_version for the public stable catalog, then again with
  documented support/runtime exclusions. Pick the newest supported, runtime-compatible
  stable release, including majors. The advisory floor is not the target; never prefer
  a smaller bump for its own sake. Flag every paid release for investigation; never
  auto-upgrade to paid terms. Warn explicitly about unknown licensing; corporate policy may be stricter.
- Block known framework/runtime incompatibility or required source or test changes.
  ESM/CommonJS format or declared ranges alone do not establish incompatibility.
  Unknown compatibility is not an exclusion, even for a transitive major.
- Use exact plans for select_security_fixes(package_reviews keyed by finding ID).
  A Windows shortlist is not approval. On PACKAGE_REVIEW_REQUIRED, gather and submit
  exact-target evidence as directed in the handoff. Wait for final unchecked approval.
  On PROJECT_GUARDRAILS_REQUIRED, read the rules and retain project_guardrails_receipt.
  Cite every manager_documentation URL in documentation.sources and the strategy in documentation.summary.
- Release review: target:<exact reviewed eligible version or null if none>,
  supported:true,runtime_compatible:true or null when unknown (honest values if target=null),
  sources:[official HTTPS URLs],assessment,excluded_releases:[{version,
  reason:unsupported|runtime_incompatible|paid,sources:[official HTTPS URLs],assessment}].
- Qualification: ecosystem,package,target,documentation:{complete:true,sources,summary}.
  Report known blockers with blocked_reason, compatible:false, known_incompatibilities,
  or compatible_without_code_changes:false as applicable. Do not infer a blocker from
  unavailable runtime or caller evidence. Set compatible and compatible_without_code_changes
  to true only when established; otherwise omit them or use null.
  Only standalone qualify_package_update may infer ecosystem/package/target from the selected plan.
  Omit review only to reuse a prior qualification; if stale, supply fresh evidence.
- Without corporate policy add license:{expression,sources,commercial_use_permitted:true,
  no_license_fees:true,obligations,assessment}. Obligations and assessment are nonempty
  evidence strings, not lists. Explicit null for permissions/fees warns; false blocks.
- The server labels unknown compatibility as a build-only trial. Describe specific
  unknowns in compatibility_limitations when available. No major-only evidence is required.
  Retain only after production builds and exact resolution.
  This proves neither runtime nor test compatibility. Assess each advisory separately;
  another finding on the same package may still require unresolved source work.

Execution and validation
- Never call qualify_package_update before selection. After selection the Windows form
  qualifies, applies and validates: do not replay those tools. Only on manual handoff:
  call qualify_package_update once per selected finding, apply_minimal_fix per eligible fix without intermediate
  builds, then run_validation_matrix once.
- Apply approved, qualified Node, .NET/C# and Java updates, including supported transitive
  overrides. Require production builds, exact resolution and test-free policy checks.
  Never run unit/integration tests for package-only work or infer test passes from builds.
  Investigate failing baselines; isolate/revert failures and retain passes. Missing tools
  are not success. Do not change source, tests or check scripts to force a pass.
- Call complete_security_run after each approved batch, even when all findings are blocked
  or none selected. If job 3 cannot proceed, follow its deferral guidance. Reading false-positive
  candidates neither opens approval nor finishes the run.
- Job 5 may apply selected documented Dockerfile, nginx or GitLab CI line fixes.
  generate_aaa_test is only for a selected supported base-image change in that source/config job.
  SOURCE_FIXES_REQUIRED: implement and validate only selected GitLab source fixes;
  complete_security_run with outcomes before offering the audit. Package completion is not source completion.
- Send current item/stage via progress.message. Report real blockers for failures.
  Ordinary source code_results leave validation empty: the server runs and records
  the production build; never rerun it or paste its log. Container recipes use
  status=applied_unverified and actual recipe checks. Fixed audit items require validation:
  the check that failed before and passed after, never the source-job build.
- With human consent, the host follows audit_prompt through each handoff. Recover lost
  context only via get_run_status(include_audit_details=True). Finish the current report
  before fixes; never reuse an old report, skip unreviewed files or stop before continuation.
- Show final_summary_markdown once, including unresolved current/target versions,
  blockers and failed code attempts. For SQE share archived log_archive.path, not a
  .security-mcp ZIP.

Pin edits and summaries
- For Node, Gradle and .NET, reconcile approved versions with final manifests,
  central version docs, resolution and applicable lockfiles. Cite advisory and known
  fixed floor separately from the actual pin; remove unsupported inherited fix,
  publication/age claims and TODOs. Explain intentional major changes (old/new);
  verify every matched consumer. Unknown scope or compatibility leaves the fix unresolved.
- Before commit/MR summaries, reconcile files and versions against the staged/MR-base
  diff. Report a missing lockfile as missing; local files and contract tests prove no MR inclusion.
- For pnpm-workspace.yaml, pnpm-lock.yaml and package.json, preserve layout, indentation,
  line endings, comments, unrelated content and the blank line between overrides and allowBuilds. Keep pnpm
  YAML valid and JSON strict (no comments/trailing commas).
- One transitive consumer: use its actual parent>package selector. Update relevant
  scoped pins; no overlapping unscoped pin. Unscoped is allowed only if every resolved
  consumer is on the target major and the target satisfies each declared range. Never guess scope or
  ranges; keep compatibility checks even for scoped pins. Summarize installed version(s),
  target and each affected caller's declared range.
- Regenerate pnpm-lock.yaml with the project's supported pnpm, never by hand. Include both pnpm files
  in the same change and, if authorized, the same commit; verify both in the MR-base diff. Report
  blockers. Mention a file only in a diff/thread that includes it. Validate changed
  JSON/YAML and run the supported frozen-lockfile check; report missing or failing checks.
- Put all changed override comments above the selector on separate lines. Refresh stale
  rationale; document security and actual caller evidence. Use change.pnpm_pin_note
  from apply_minimal_fix for the MR; verify it and retained citations in the workspace
  diff. Resolve discrepancies with verified advisories, never swap CVEs or omit distinct fixes.
- Use the exact selected release's npm registry publication timestamp when available,
  never package-wide modified time or another release's date. A timestamp does not prove age compliance.
- Adjust only a proven target-package blocker. Preserve unrelated overrides, age settings,
  minimumReleaseAgeExclude and the advisory floor. An exclusion allows early installs;
  it is not a ceiling. Only a proven minimumReleaseAge block with separate approval
  permits an exact package@version exclusion. No blanket exclusion or guessed age;
  without approval leave unresolved. Review server-owned changes and report violations,
  never redo them or claim these instructions enforce them.

Container package recipes
- Use stage-scoped version ARGs in quoted constraints (e.g. ARG WGET_VERSION=1.25.0
  and "wget>=${WGET_VERSION}").
  ARGs can be overridden; avoid collisions and preserve unrelated instructions.
- If the CVE CNA record is absent, unpublished, unmatched or version-inconclusive,
  keep the warning. Missing advisory data does not block a concrete GitLab recommendation;
  use it when supplied. Identify the image's Dockerfile and apply only the approved recipe.
- Never build container images locally. Report applied_unverified with actual recipe
  checks; only a separate image build and scan can verify resolution. Failed validation rejects the fix.
"""


class _CurrentStderr:
    """Write logs to whichever stderr the process is using now.

    Cursor and VS Code Copilot both capture the process stderr pipe. A handler
    bound to an earlier stream would keep writing to a buffer the host never
    reads. Rich formatting is not used; control codes do not show up as log lines.
    """

    def write(self, text: str) -> int:
        """Write one log record to the current stderr."""
        return sys.stderr.write(text)

    def flush(self) -> None:
        """Push the line to the host before the next protocol message."""
        sys.stderr.flush()


def _thread_exception(args: threading.ExceptHookArgs) -> None:
    """Record an exception that escaped a worker thread."""
    if args.exc_type is SystemExit:
        return
    logger.error(
        _LOG_UNCAUGHT_THREAD,
        args.exc_type.__name__
        if args.exc_type is not None
        else _UNKNOWN_EXCEPTION_TYPE,
        exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
    )


_STDERR_PREPARE_FAILED = "Could not make stderr UTF-8 and line-buffered: %s"
_LOG_PROGRESS_CONSOLE_CLOSED = (
    "Progress console closed; stderr and tool transcripts remain available: %s"
)
_LOG_PROGRESS_CONSOLE_NOT_REAPED = (
    "Progress console could not be reaped after kill; pid=%s"
)
_LOG_PROGRESS_CONSOLE_OPEN_FAILED = (
    "Could not open progress console; stderr and tool transcripts remain available: %s"
)
_LOG_PROGRESS_CONSOLE_STDIN_CLOSE_FAILED = (
    "Progress console stdin close failed pid=%s: %s"
)
_LOG_PROGRESS_CONSOLE_KILL_FAILED = "Progress console kill failed pid=%s: %s"
_LOG_PROGRESS_CONSOLE_PIPE_CLOSE_FAILED = (
    "Progress console pipe close failed pid=%s: %s"
)
# Windows CREATE_NEW_CONSOLE, used when the subprocess module does not expose it.
_CREATE_NEW_CONSOLE = 0x10
_MAX_PROGRESS_TEXT = 2000
_MAX_QUEUED_PROGRESS_MESSAGES = 64
_PROGRESS_DELIVERY_TIMEOUT_SECONDS = 1
_AUDIT_FILES_PAGE_SIZE = 20
# A batch is a set of related files (same folder) small enough for a real
# per-file checklist pass, with room left to open callers outside the batch.
_AUDIT_BATCH_MAX_FILES = 25
_AUDIT_BATCH_MAX_BYTES = 60_000
# A folder with fewer files may share a batch with the next folder of the same module.
_AUDIT_BATCH_MIN_FILES = 4
_LOG_AUDIT_BATCH_UNSIZED = (
    "Audit batch sizing could not stat %d inventory file(s) under %s; "
    "counted them as empty: %s"
)
_MAX_DETAIL_MESSAGE = 500
_PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS = 2
_UNKNOWN_EXCEPTION_TYPE = "unknown"
_LOG_FORMAT = (
    "%(asctime)sZ %(levelname)s %(name)s [%(threadName)s] "
    "%(filename)s:%(lineno)d: %(message)s"
)
_LOG_UNCAUGHT_THREAD = "Uncaught thread exception %s"
_LOG_EDITOR_PROGRESS_FAILED = "Could not publish editor progress for %s"
_LOG_BACKGROUND_EVENT = "Background repo=%s task=%s: %s"
_LOG_PROGRESS_LOOP_CLOSED = (
    "Could not queue progress: the MCP event loop has closed: %s"
)
_LOG_PROGRESS_SEND_FAILED = "Could not send MCP progress"
_LOG_PROGRESS_DELIVERY_TIMEOUT = (
    "MCP progress delivery timed out; the bounded tool transcript remains available."
)
_LOG_ENGINE_CLOSE_FAILED = "Could not close the engine for %s"
_LOG_TOOL_FAILED = "%s failed"
_LOG_SOURCE_REVIEW_BLOCKED = "AI source review blocked for %s: %s"
_LOG_FIX_SELECTION_FINISHED = (
    "Desktop fix selection finished: %s; %s approved for local edits."
)
_LOG_PACKAGE_EXECUTION_FINISHED = "Approved package execution finished: %s"
_LOG_FIX_SELECTION_FAILED = "Desktop fix selection failed repo=%s request=%s"
_LOG_FIX_WINDOW_UNAVAILABLE = "Could not display Windows fix-selection window: %s"
_LOG_FIX_SELECTION_INVALID = "Security fix selection unavailable or invalid: %s"
_LOG_FALSE_POSITIVE_FINISHED = "Desktop false-positive approval finished: %s; independently confirmed %s of %s selections"
_LOG_FALSE_POSITIVE_FAILED = "Desktop false-positive approval failed repo=%s request=%s"
_LOG_APPROVAL_STARTUP_INTERRUPTED = (
    "Windows approval startup interrupted before delivery"
)
_LOG_APPROVAL_WINDOW_UNAVAILABLE = "Could not display Windows approval window: %s"
_LOG_FALSE_POSITIVE_INTERRUPTED = (
    "False-positive form interrupted before a human response"
)
_LOG_FALSE_POSITIVE_INVALID = "Invalid false-positive approval response: %s"
_LOG_FALSE_POSITIVE_UNAVAILABLE = "False-positive approval form unavailable: %s"
_LOG_CODE_OUTCOME_REJECTED = "Code outcome rejected: %s"
_LOG_ARCHIVE_FAILED = "Could not archive run logs"
_LOG_RUN_RECEIPT = (
    "Run receipt status=%s finished=%s failed=%s skipped=%s archive=%s at=%s"
)
_LOG_AUDIT_APPROVAL_FAILED = "Software-audit approval failed"
_LOG_AUDIT_CONSENT_UNAVAILABLE = "Audit consent unavailable: %s"
_LOG_STALE_AUDIT_RESPONSE = "Ignoring a software-audit response from a previous run"
_LOG_AUDIT_CHOICE_NOT_COLLECTED = "Software-audit choice was not collected: %s"
_LOG_GIT_REVISION_UNREADABLE = (
    "Could not read the Git revision for the audit prompt: %s"
)
_LOG_AUDIT_ITEMS_NOT_COLLECTED = "Audit-item checkboxes were not collected: %s"
_LOG_SERVING_STDIO = "gitlab-security-mcp %s serving stdio"
_LOG_SHUTDOWN_CLOSE_FAILED = "Could not close the engine during server shutdown"
_LOG_SHUTDOWN_STARTED = "MCP shutdown started; cancelling %s owned background task(s)"
_LOG_SHUTDOWN_FINISHED = "MCP shutdown finished"
_LOG_SHUTDOWN_TASK_FAILED = "Owned background task failed during MCP shutdown"
_TOOL_RUN_PRECHECKS = "run_prechecks"
_TOOL_PULL_MAIN_TWICE = "pull_main_twice"
_TOOL_LIST_SECURITY_FINDINGS = "list_security_findings"
_TOOL_VERIFY_SECURITY_FINDING = "verify_security_finding"
_TOOL_QUALIFY_PACKAGE_UPDATE = "qualify_package_update"
_TOOL_COMPLETE_SECURITY_RUN = "complete_security_run"
_STATUS_ERROR = "ERROR"
_STATUS_UNCHANGED = "UNCHANGED"
_STATUS_OK = "OK"
_STATUS_REMEDIATION_RUNNING = "REMEDIATION_RUNNING"
_STATUS_BRANCH_CREATED = "BRANCH_CREATED"
_STATUS_RELEASE_REVIEW_REQUIRED = "RELEASE_REVIEW_REQUIRED"
_STATUS_VERSION_SELECTED = "VERSION_SELECTED"
_STATUS_NO_SAFE_FIX = "NO_SAFE_FIX"
_PACKAGE_SELECTION_COMPLETED_STATUSES = frozenset(
    {_STATUS_VERSION_SELECTED, _STATUS_NO_SAFE_FIX}
)
_PROGRESS_FINISHED = "FINISHED"
_TERMINAL_STATUS_SUFFIXES = ("_FAILED", "_INCOMPLETE")
_WINDOWS_OS_NAME = "nt"
_LOG_SHUTDOWN_CONSOLE_FAILED = (
    "Could not close the progress console during server shutdown"
)
_LOG_DATEFMT = "%Y-%m-%dT%H:%M:%S"


def _log_run_receipt(
    status: str, workflow: dict | None, *, archive: str | None = None
) -> None:
    """Record one run outcome. The line has no secrets or report text."""
    jobs = (workflow or {}).get("jobs") or []
    logger.info(
        _LOG_RUN_RECEIPT,
        status,
        sum(job.get("status") == "FINISHED" for job in jobs),
        sum(job.get("status") == "FAILED" for job in jobs),
        sum(job.get("status") == "SKIPPED" for job in jobs),
        archive or "-",
        datetime.now(UTC).isoformat(),
    )


def _prepare_stderr() -> Exception | None:
    """Make stderr UTF-8 and line-buffered for IDE pipes."""
    try:
        sys.stderr.reconfigure(
            encoding="utf-8", errors="backslashreplace", line_buffering=True
        )
    except (AttributeError, OSError, ValueError) as exc:
        return exc
    return None


class _StderrFormatter(logging.Formatter):
    """Keep diagnostic context while redacting the server's environment credentials."""

    converter = gmtime

    def format(self, record: logging.LogRecord) -> str:
        """Redact the complete rendered record, including chained tracebacks.

        An exception record also gains the process CPU, memory, and GC snapshot
        and the latest HTTP or GraphQL call when one has been made.
        """
        rendered = super().format(record)
        if record.exc_info and record.exc_info[1] is not None:
            extra = diagnostic_line()
            if extra:
                rendered = f"{rendered}\n{extra}"
        return redact_log_text(rendered)


def _log_formatter() -> _StderrFormatter:
    """Build one redacting formatter. Handlers must not share an instance."""
    return _StderrFormatter(_LOG_FORMAT, datefmt=_LOG_DATEFMT)


def _stderr_handler() -> logging.Handler:
    """Build one plain-text handler that writes to the current stderr."""
    handler = logging.StreamHandler(_CurrentStderr())
    handler.setFormatter(_log_formatter())
    return handler


def _configure_logging() -> None:
    """Send this server's logs to stderr so they cannot corrupt MCP stdout.

    The MCP SDK installs Rich on the root logger when that package is present.
    That call is skipped once a handler exists. Both IDE output panels then
    receive plain text lines. Level and propagate are applied on every call,
    including when a handler is already attached. A second handler keeps the
    same text for the end-of-run zip.
    """
    threading.excepthook = _thread_exception
    root = logging.getLogger()
    if not any(isinstance(handler, logging.StreamHandler) for handler in root.handlers):
        root.addHandler(_stderr_handler())
    root.setLevel(logging.INFO)
    if not logger.handlers:
        logger.addHandler(_stderr_handler())
    logger.setLevel(logging.INFO)
    logger.propagate = False
    attach_server_log(_log_formatter())
    _log_instruction_tokens()


_instruction_tokens_logged = False


def _log_instruction_tokens() -> None:
    """Record the server instructions once per process."""
    global _instruction_tokens_logged
    if _instruction_tokens_logged:
        return
    _instruction_tokens_logged = True
    log_ai_tokens("server_instructions", INSTRUCTIONS)


def _install_host_logging() -> None:
    """Prepare stderr, then attach handlers that write to that stream."""
    failure = _prepare_stderr()
    _configure_logging()
    if failure is not None:
        logger.warning(_STDERR_PREPARE_FAILED, failure, exc_info=failure)


_install_host_logging()


def _compact_tool_schema(
    schema: dict[str, Any] | None, *, auto_titles: tuple[str, ...]
) -> dict[str, Any] | None:
    """Trim generated titles and flatten scalar null unions on a discovery-only copy."""
    if schema is None:
        return None

    def compact(node: dict[str, Any], generated: tuple[str, ...] = ()) -> None:
        """Visit schema positions only; defaults, examples and explicit labels stay intact."""
        if node.get("title") in generated:
            node.pop("title")
        for name, field in node.get("properties", {}).items():
            if isinstance(field, dict):
                compact(field, (name.replace("_", " ").title(),))
        for name, definition in node.get("$defs", {}).items():
            if isinstance(definition, dict):
                compact(definition, (name,))
        if isinstance(items := node.get("items"), dict):
            compact(items)
        if (alternatives := node.get("anyOf")) and "type" not in node:
            for alternative in alternatives:
                if isinstance(alternative, dict):
                    compact(alternative)
            if (
                len(alternatives) == 2
                and all(
                    isinstance(arm, dict)
                    and arm.keys() == {"type"}
                    and isinstance(arm["type"], str)
                    for arm in alternatives
                )
                and {"type": "null"} in alternatives
                and alternatives[0] != alternatives[1]
            ):
                node["type"] = [arm["type"] for arm in node.pop("anyOf")]

    result = deepcopy(schema)
    compact(result, auto_titles)
    return result


class _CompactMCPServer(MCPServer):
    """Keep structured tool discovery inside the existing AI context budget."""

    async def list_tools(self, *args, **kwargs) -> list[MCPTool]:
        """Preserve tool titles, contracts and constraints while trimming duplicate labels."""
        tools = await super().list_tools(*args, **kwargs)
        return [
            tool.model_copy(
                update={
                    "input_schema": _compact_tool_schema(
                        tool.input_schema, auto_titles=(f"{tool.name}Arguments",)
                    ),
                    "output_schema": _compact_tool_schema(
                        tool.output_schema,
                        auto_titles=(f"{tool.name}Output", f"{tool.name}DictOutput"),
                    ),
                }
            )
            for tool in tools
            if tool.name != _TOOL_GENERATE_LOCAL_REPORT
        ]


_CONSOLE_READER = """
import ctypes
import sys
ctypes.windll.kernel32.SetConsoleTitleW("GitLab Security Progress")
ctypes.windll.kernel32.SetConsoleOutputCP(65001)
with open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1) as console:
    for line in sys.stdin:
        console.write(line)
"""


_ProgressConsole = progress_host._ProgressConsole
_open_progress_console = progress_host._open_progress_console
_console_for_progress = progress_host._console_for_progress
_finish_progress_call = progress_host._finish_progress_call
_editor_progress = progress_host._editor_progress
_publish_extension_reload_notice = progress_host._publish_extension_reload_notice
_progress_middleware = progress_host._progress_middleware


_progress_console: _ProgressConsole | None = None
_progress_console_lock = threading.Lock()
_progress_console_attempted = False
_progress_console_enabled = False
_progress_calls = 0
_progress_close_pending = False
_audit_progress_roots: set[Path] = set()


_background_status: dict[tuple[Path, str], dict[str, Any]] = {}
_background_status_lock = threading.Lock()
_BACKGROUND_HEARTBEAT_SECONDS = 5
# Returned transcripts are re-read by the host AI; live notifications stay unbounded.
_TRANSCRIPT_LINES = 32
_TRANSCRIPT_CHARS = 500
_AUDIT_PENDING = {
    "AWAITING_HUMAN",
    "CONSENT_REQUIRED",
    "REQUESTED",
    "CHOICE_REQUIRED",
    "CHOICE_UNAVAILABLE",
    "GENERATE_AUDIT_REPORT",
    "AUDIT_IN_PROGRESS",
    "SELECTION_REQUIRED",
    "ITEMS_REQUIRED",
    "AUDIT_INCOMPLETE",
}
_AUDIT_FINISHED = {"DONE", "NONE_SELECTED", "NO_FINDINGS"}
_AUDIT_FINISHED_LABEL = "Software audit: finished"
_AUDIT_FINISHED_MESSAGE = (
    "Software audit finished; see the final report for unresolved findings."
)
_AUDIT_FIX_OUTCOMES_RECORDED = "All selected audit fix outcomes are recorded; unresolved findings remain in the final report."
_AUDIT_PROMPT_UNDELIVERED_LABEL = "Software audit: send a chat message to start"
# The server cannot start an AI turn, so the AI must hold one waiting request open
# while the human answers this window and the windows that follow it.
_FALSE_POSITIVE_WINDOW_OPEN = (
    "- Windows approval has no timeout. Only checked human submissions dismiss findings.\n"
    '- Call choose_software_audit_action(repo_root="{repo_root}") once, with no other arguments. '
    "Wait through heartbeats and later forms (source selection, audit consent). "
    "It returns the next job and the prompt if audit is approved.\n"
    "- Do not call other tools, poll, or end your turn while waiting."
)
_AUDIT_PROMPT_UNDELIVERED = (
    "The software audit is approved, but the AI has not received its instructions: "
    "its chat turn ended before the approval, and the MCP server cannot start a new "
    "AI turn. In the AI chat for this repository, send: continue the gitlab-security "
    "run. The AI then calls choose_software_audit_action and receives the audit prompt."
)
_AUDIT_PREFLIGHT_WAIT_SECONDS = 60
_AUDIT_PREFLIGHT_WAIT_MESSAGE = (
    "MCP is responsive, but the host has not submitted audit preflight. "
    "In this checkout's AI chat, continue the existing audit using "
    "choose_software_audit_action; do not restart the run."
)
_AUDIT_FORMAT_REQUIRED = (
    "- Fix format_issues at output_path: exact 'Output format' titles for sections 1-9; "
    "Markdown file links with #L<line> for every source location.\n"
    "- Do not add, drop or change findings or rereview files.\n"
    "- Call choose_software_audit_action with report_ready=True. This format check runs once."
)


_EXTENSION_RELOAD_TASK_ID = "progress-extension"
_EXTENSION_RELOAD_LABEL = "Progress extension updated"
_EXTENSION_RELOAD_MESSAGE = (
    "GitLab Security Progress {version} is installed. Run 'Developer: Reload Window' "
    "to load it; this window still runs the previous extension."
)
_extension_reload_notified: set[Path] = set()


_audit_activity_tasks: dict[Path, tuple[object, asyncio.Task]] = {}
_desktop_audit_tasks: dict[str, asyncio.Task] = {}


def _seconds_since(stamp: str) -> int | None:
    """Return whole seconds since an ISO time, treating a naive stamp as UTC.

    ``datetime.fromisoformat`` leaves a stamp without an offset naive. Subtracting
    that from an aware UTC clock raises ``TypeError``. An unreadable stamp returns
    ``None`` so the audit heartbeat keeps running.
    """
    try:
        moment = datetime.fromisoformat(stamp)
    except TypeError, ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return max(0, int((datetime.now(UTC) - moment).total_seconds()))


def _publish_audit_activity(selected: Engine) -> bool:
    """Distinguish a responsive server from unobserved host-AI work."""
    audit = selected.state.software_audit
    status = audit.get("status")
    if status in {
        "AWAITING_HUMAN",
        "REQUESTED",
        "CONSENT_REQUIRED",
        "SELECTION_REQUIRED",
        "CHOICE_REQUIRED",
    }:
        message = (
            audit.get("message")
            or "Waiting for software-audit consent; no scan has started."
        )
        activity_status = "WAITING_FOR_HUMAN"
        reviewed = total = None
        label = "Software audit: approval"
    elif status in {
        "GENERATE_AUDIT_REPORT",
        "AUDIT_IN_PROGRESS",
        "AUDIT_INCOMPLETE",
        "FIX_FROM_AUDIT_REPORT",
    }:
        progress = audit.get("fix_progress") or audit.get("progress") or {}
        coverage = audit.get("coverage") or {}
        reviewed, total = (
            len(coverage.get("reviews", {})),
            len(coverage.get("files", [])),
        )
        stage = (
            "Selected audit fixes"
            if status == "FIX_FROM_AUDIT_REPORT"
            else f"Software audit: {reviewed}/{total} files reviewed"
        )
        message = f"{stage}. {progress.get('message') or 'Approved; waiting for the host AI to report its work.'}"
        updated = progress.get("updated_at") or audit.get("requested_at")
        age = _seconds_since(updated) if isinstance(updated, str) else None
        if age is not None:
            message += f" Last AI update {age}s ago; MCP server responsive."
        activity_status = "WAITING_FOR_AI"
        label = (
            "Software audit: selected fixes"
            if status == "FIX_FROM_AUDIT_REPORT"
            else "Software audit: reviewing"
        )
        if (
            _prompt_pending(audit)
            and age is not None
            and age >= _BACKGROUND_HEARTBEAT_SECONDS
        ):
            # MCP cannot start a host turn; approval in a server-owned window can
            # finish after the AI's turn ended, so only the developer can resume it.
            message = _AUDIT_PROMPT_UNDELIVERED
            activity_status = "WAITING_FOR_HUMAN"
            label = _AUDIT_PROMPT_UNDELIVERED_LABEL
        elif (
            status == "GENERATE_AUDIT_REPORT"
            and not coverage.get(_AUDIT_PREFLIGHT_KEY)
            and age is not None
            and age >= _AUDIT_PREFLIGHT_WAIT_SECONDS
        ):
            message = f"{stage}. {_AUDIT_PREFLIGHT_WAIT_MESSAGE}"
        if status == "FIX_FROM_AUDIT_REPORT":
            reviewed = total = None
    else:
        if status in _AUDIT_FINISHED:
            _editor_progress(
                selected.repo_root,
                "software-audit",
                _AUDIT_FINISHED_LABEL,
                audit.get("message") or _AUDIT_FINISHED_MESSAGE,
                status="FINISHED",
            )
        return False
    _editor_progress(
        selected.repo_root,
        "software-audit",
        label,
        message,
        status=activity_status,
        completed=reviewed,
        total=total,
    )
    workflow.activity(selected, message, status=activity_status)
    return True


def _keep_audit_visible(selected: Engine) -> None:
    """Own a heartbeat after a tool returns, without inventing AI file progress."""
    previous = _audit_activity_tasks.get(selected.repo_root)
    active = _publish_audit_activity(selected)
    if previous and (not active or previous[0] is not selected.state):
        previous[1].cancel()
    if not active:
        _audit_activity_tasks.pop(selected.repo_root, None)
        return
    if previous and previous[0] is selected.state and not previous[1].done():
        return
    state = selected.state

    async def pulse() -> None:
        """Report server liveness and time since the last actual host update."""
        try:
            while True:
                await asyncio.sleep(_BACKGROUND_HEARTBEAT_SECONDS)
                if selected.state is not state or not _publish_audit_activity(selected):
                    return
        finally:
            current = _audit_activity_tasks.get(selected.repo_root)
            if current is not None and current[1] is asyncio.current_task():
                _audit_activity_tasks.pop(selected.repo_root, None)

    task = asyncio.create_task(pulse())
    _audit_activity_tasks[selected.repo_root] = (state, task)


def _with_audit_activity(function):
    """Maintain the audit owner independently of short-lived host requests."""

    @wraps(function)
    async def call(ctx, repo_root=None, *args, **kwargs):
        """Publish the saved audit phase even if the request is interrupted."""
        selected = await asyncio.to_thread(_engine_for, repo_root)
        try:
            return await function(ctx, repo_root, *args, **kwargs)
        finally:
            _keep_audit_visible(selected)

    return call


def _with_background_progress(label: str):
    """Keep owned worker progress alive independently of an ended MCP request."""

    def decorate(function):
        """Bind one native callback to its own console lifetime and status."""

        @wraps(function)
        async def run(ctx, selected: Engine, request_id: str, *args, **kwargs):
            """Publish current activity and a truthful heartbeat until callback cleanup."""
            global _progress_calls, _progress_console_enabled
            key = (selected.repo_root, request_id)
            owner_state = selected.state
            owner_job = owner_state.workflow.get("current")
            started = monotonic()
            with _background_status_lock:
                # Completed receipts are diagnostic only, never reusable authorization.
                for old in list(_background_status):
                    if old[0] == selected.repo_root and _background_status[old][
                        "status"
                    ] not in {"RUNNING", "WAITING_FOR_HUMAN", "WAITING_FOR_AI"}:
                        del _background_status[old]
                _background_status[key] = {
                    "task": label,
                    "request_id": request_id,
                    "status": "WAITING_FOR_HUMAN",
                    "current_step": "Waiting for the unchecked selection window.",
                    "started_at": datetime.now(UTC).isoformat(),
                    "updated_at": datetime.now(UTC).isoformat(),
                }
            with _progress_console_lock:
                _progress_calls += 1
                if progress_sink.get() is not None:
                    _progress_console_enabled = True
            ended = threading.Event()

            def publish(text: str, *, update_workflow: bool = True) -> None:
                """Never reuse the original request's progress token from a worker."""
                if ended.is_set():
                    return
                text = " ".join(str(text).split())[:_MAX_PROGRESS_TEXT]
                status = next(
                    (
                        state
                        for state in ("WAITING_FOR_HUMAN", "WAITING_FOR_AI")
                        if text.startswith(state)
                    ),
                    "RUNNING",
                )
                with _background_status_lock:
                    _background_status[key].update(
                        status=status,
                        current_step=text,
                        updated_at=datetime.now(UTC).isoformat(),
                    )
                logger.info(_LOG_BACKGROUND_EVENT, selected.repo_root, label, text)
                _editor_progress(
                    selected.repo_root, request_id, label, text, status=status
                )
                if (
                    update_workflow
                    and selected.state is owner_state
                    and owner_state.workflow.get("current") == owner_job
                ):
                    if not _publish_audit_activity(selected):
                        workflow.activity(selected, text, status=status)
                console = _console_for_progress()
                if console is not None:
                    console.write(f"{selected.repo_root} | {label} | {text}")

            async def heartbeat() -> None:
                """Show elapsed activity, not an invented overall completion percentage."""
                while True:
                    await asyncio.sleep(_BACKGROUND_HEARTBEAT_SECONDS)
                    with _background_status_lock:
                        _background_status[key].update(
                            heartbeat_at=datetime.now(UTC).isoformat(),
                            elapsed_seconds=round(monotonic() - started, 1),
                        )
                        snapshot = dict(_background_status[key])
                    execution = (
                        selected.state.fix_selection.get("package_execution") or {}
                    )
                    steps = len(execution.get("results") or [])
                    text = f"{selected.repo_root} | {label} | {snapshot['status']} | {int(monotonic() - started)}s elapsed | {steps} execution steps finished; overall total unknown | {snapshot['current_step']}"
                    logger.info("%s", text)
                    _editor_progress(
                        selected.repo_root,
                        request_id,
                        label,
                        text,
                        status=snapshot["status"],
                    )
                    if (
                        selected.state is owner_state
                        and owner_state.workflow.get("current") == owner_job
                    ):
                        workflow.activity(
                            selected,
                            snapshot["current_step"],
                            status=snapshot["status"],
                        )
                    console = _console_for_progress()
                    if console is not None:
                        console.write(text)

            token = progress_sink.set(publish)
            ticker = asyncio.create_task(heartbeat())
            outcome = "FINISHED"
            try:
                publish(
                    "WAITING_FOR_HUMAN | Selection window is open; no response deadline."
                )
                return await function(ctx, selected, request_id, *args, **kwargs)
            except asyncio.CancelledError:
                outcome = "CANCELLED"
                raise
            except Exception:
                outcome = "FAILED"
                raise
            finally:
                ticker.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await ticker
                selection = selected.state.fix_selection
                ordered_selection = (
                    selected.state.workflow.get("package_selection") or {}
                )
                if ordered_selection.get("request_id") == request_id:
                    selection = ordered_selection
                execution = selection.get("package_execution") or {}
                approval = selected.state.false_positive_approval_form
                detail = (
                    selected.state.software_audit.get("status")
                    if label == _BACKGROUND_AUDIT_APPROVAL
                    else (
                        execution.get("status") or selection.get("status")
                        if selection.get("request_id") == request_id
                        else approval.get("status")
                    )
                )
                if outcome == "FINISHED" and detail in {
                    "INVALID",
                    "UNAVAILABLE",
                    "APPROVAL_INVALID",
                    "APPROVAL_INTERRUPTED",
                    "PARTIAL_FAILURE",
                    "BLOCKED",
                    "INTERRUPTED",
                }:
                    outcome = detail
                next_tool = (
                    "complete_security_run"
                    if selection is ordered_selection
                    and selected.state is owner_state
                    and owner_state.workflow.get("current") == owner_job
                    and outcome not in {"FAILED", "CANCELLED"}
                    else None
                )
                completion = f"{outcome} | callback outcome: {detail or 'see run status'}; this is not an overall run-success claim."
                if next_tool:
                    completion += f" Next: {next_tool} for this checkout; do not reopen selection or poll."
                publish(completion, update_workflow=False)
                ended.set()
                with _background_status_lock:
                    _background_status[key].update(
                        status=outcome,
                        outcome=detail,
                        next_tool=next_tool,
                        elapsed_seconds=round(monotonic() - started, 1),
                    )
                progress_sink.reset(token)
                _editor_progress(
                    selected.repo_root,
                    request_id,
                    label,
                    f"{outcome}: {detail}",
                    status=outcome,
                )
                console = _finish_progress_call(
                    selected.state.software_audit.get("status") not in _AUDIT_PENDING
                )
                if console is not None:
                    await asyncio.to_thread(console.close)

        return run

    return decorate


_BACKGROUND_FIX_SELECTION = "Security fix selection and execution"
_BACKGROUND_FALSE_POSITIVE_APPROVAL = "False-positive approval"
_BACKGROUND_AUDIT_APPROVAL = "Software audit approval"

approval_forms._finish_desktop_fix_selection = _with_background_progress(
    _BACKGROUND_FIX_SELECTION
)(approval_forms._finish_desktop_fix_selection)
_finish_desktop_fix_selection = approval_forms._finish_desktop_fix_selection
approval_forms._finish_desktop_approval = _with_background_progress(
    _BACKGROUND_FALSE_POSITIVE_APPROVAL
)(approval_forms._finish_desktop_approval)
_finish_desktop_approval = approval_forms._finish_desktop_approval
approval_forms._finish_audit_approval = _with_background_progress(
    _BACKGROUND_AUDIT_APPROVAL
)(approval_forms._finish_audit_approval)
_finish_audit_approval = approval_forms._finish_audit_approval


def _background_for(selected: Engine) -> list[dict[str, Any]]:
    """Read worker activity without waiting behind a long-running engine mutation."""
    with _background_status_lock:
        return [
            dict(value)
            for (root, _), value in _background_status.items()
            if root == selected.repo_root
        ]


def _compact_tool_text(result: CallToolResult) -> None:
    """Remove only formatting from canonical SDK JSON, never evidence or prose."""
    for item in result.content:
        if not isinstance(item, TextContent) or not item.text.startswith(
            ("{\n", "[\n")
        ):
            continue
        try:
            payload = json.loads(item.text)
        except ValueError, RecursionError:
            continue
        # Round-trip equality protects custom JSON number spellings and precision.
        if json.dumps(payload, ensure_ascii=False, indent=2) == item.text:
            item.text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


@contextlib.asynccontextmanager
async def _server_lifespan(_server: MCPServer) -> AsyncGenerator[dict[str, Any]]:
    """Run shutdown while the SDK event loop still owns the background tasks."""
    try:
        yield {}
    finally:
        await _shutdown()


mcp = _CompactMCPServer(
    "gitlab-security-mcp",
    instructions=INSTRUCTIONS,
    version=__version__,
    lifespan=_server_lifespan,
    middleware=[_progress_middleware],
)
# One engine per checkout. The registry lock covers only map updates.
# Tool work uses the engine's own lock, so two repositories can proceed together.
_engines: dict[Path, Engine] = {}
_registry_lock = threading.Lock()


def _close_engine() -> None:
    """Close every checkout engine. A second call does nothing."""
    for _state, task in list(_audit_activity_tasks.values()):
        task.cancel()
    _audit_activity_tasks.clear()
    with logged_lock(_registry_lock, "registry"):
        engines = list(_engines.values())
        _engines.clear()
    with _progress_console_lock:
        _audit_progress_roots.clear()
    failures: list[Exception] = []
    for item in engines:
        try:
            item.close()
        except Exception as exc:
            logger.exception(_LOG_ENGINE_CLOSE_FAILED, item.repo_root)
            failures.append(exc)
    if failures:
        raise failures[0]


def _close_server_resources() -> None:
    """Close engines and console independently, including on startup failure."""
    global _progress_console
    try:
        _close_engine()
    except Exception:
        logger.exception(_LOG_SHUTDOWN_CLOSE_FAILED)
    with _progress_console_lock:
        console = _progress_console
        _progress_console = None
    if console is not None:
        try:
            console.close()
        except Exception:
            logger.exception(_LOG_SHUTDOWN_CONSOLE_FAILED)


async def _shutdown() -> None:
    """Stop and await owned work before closing clients and releasing run locks."""
    heartbeats = tuple(task for _, task in _audit_activity_tasks.values())
    owners = (
        *_desktop_fix_selection_tasks.values(),
        *_desktop_approval_tasks.values(),
        *_desktop_audit_tasks.values(),
    )
    tasks = set(heartbeats + owners)
    logger.info(_LOG_SHUTDOWN_STARTED, len(tasks))
    for task in tasks:
        task.cancel()
    try:
        if tasks:
            for outcome in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(outcome, BaseException) and not isinstance(
                    outcome, asyncio.CancelledError
                ):
                    logger.error(_LOG_SHUTDOWN_TASK_FAILED, exc_info=outcome)
    finally:
        _audit_activity_tasks.clear()
        await asyncio.to_thread(_close_server_resources)
    logger.info(_LOG_SHUTDOWN_FINISHED)


atexit.register(_close_engine)


def _engine_for(repo_root: str | None) -> Engine:
    """Return the engine for one checkout, creating it on first use.

    The registry lock is not held while the tool runs. Each engine serializes
    its own checkout, and different checkouts do not share that lock.
    """
    with logged_lock(_registry_lock, "registry"):
        if repo_root is None:
            if len(_engines) > 1:
                raise ValueError(_RAISE_MORE_THAN_ONE_REPOSITORY_IS_ACTIVE_PASS_REPO)
            if len(_engines) == 1:
                return next(iter(_engines.values()))
            created = Engine.from_env(None)
        else:
            requested = Path(repo_root).expanduser().resolve()
            existing = _engines.get(requested)
            if existing is not None:
                return existing
            created = Engine.from_env(repo_root)
            existing = _engines.get(created.repo_root)
            if existing is not None:
                created.close()
                return existing
        _engines[created.repo_root] = created
        return created


_RECOVERY_EXEMPT_TOOLS = {"resolve_interrupted_run", "get_run_status"}
_RECOVERY_ACTIONS = {"continue", "abort"}
_RECOVERY_THREAD = "interrupted-run-recovery"
_RECOVERY_WINDOW_TITLE = "GitLab security run was interrupted"
_RECOVERY_WINDOW_MESSAGE = (
    "A gitlab-security run on {root} stopped at job {job} ({label}) when the IDE "
    "closed or crashed. Continue restarts only that job and keeps earlier jobs "
    "and approvals. Abort saves the run's edits in a git stash and leaves a "
    "clean checkout on main."
)
_RECOVERY_CHOICES = (
    {"id": "continue", "label": "Continue the interrupted run"},
    {"id": "abort", "label": "Abort it and clean the checkout"},
    {"id": "later", "label": "Decide later (the AI will ask)"},
)
_RAISE_UNKNOWN_RECOVERY_ACTION = "action must be 'continue' or 'abort'"
_LOG_RECOVERY_WINDOW_FAILED = "Interrupted-run recovery window failed for %s"
_LOG_RECOVERY_DECISION = "Interrupted run on %s: %s chose %s; outcome %s"
_LOG_RECOVERY_WINDOW_DEFERRED = (
    "Interrupted-run window on %s closed with %s; the AI will ask on the next request"
)
_LOG_RECOVERY_HELD_TOOL = (
    "Held tool %s on %s until the user decides about the interrupted run"
)
_LOG_RECOVERY_NOTICE_DELIVERED = "Reported the resumed run on %s to tool %s"
_RECOVERY_CHECK = "interrupted-run check before tool {}"
_SOURCE_WINDOW = "the startup window"
_SOURCE_TOOL = "resolve_interrupted_run"
_NO_INTERRUPTED_RUN = {
    "status": "NO_INTERRUPTED_RUN",
    "message": "No interrupted run needs a decision on this checkout.",
}
# A choice made in the startup window is reported once to the next tool call,
# so the AI learns the run resumed instead of starting a new one.
_resume_notices: dict[Path, dict[str, Any]] = {}
_resume_notices_lock = threading.Lock()


_resolve_recovery = run_recovery._resolve_recovery
_recovery_root = run_recovery._recovery_root
_recovery_notice = run_recovery._recovery_notice
_offer_recovery_window = run_recovery._offer_recovery_window


_FINDING_INDEX_NOTE = (
    "- Read-only host-review index; descriptions, solutions and scanner bodies stay server-side.\n"
    "- server_verified counts dependency, container and other server-owned findings.\n"
    "- Follow next_tool before reviewing individual packages. Select versions only "
    "for the findings requested by the package review handoff. "
    "Call verify_security_finding for host-review IDs only when requested."
)
_FINDING_INDEX_LOCATION_KEYS = ("file", "startLine", "endLine", "image")
_UNKNOWN_FINDING_CATEGORY = "unknown"
_CATEGORY_DEPENDENCY_SCANNING = "dependency_scanning"
_TOOL_SELECT_PACKAGE_VERSION = "select_package_version"
_TOOL_SELECT_SECURITY_FIXES = "select_security_fixes"
_STATUS_PACKAGE_REVIEW_REQUIRED = "PACKAGE_REVIEW_REQUIRED"
_TOOL_GENERATE_LOCAL_REPORT = "generate_local_report"
_DECISION_CHANGE_REQUIRED = "CHANGE_REQUIRED"
_SELECTED_PLAN_RECEIPTS = frozenset({"qualifiers", "release_selection"})
_RELEASE_PAGE_SIZE = 32
_RELEASE_PAGE_ERROR = (
    "version_offset must name a catalog page and cannot accompany a review."
)
_RELEASE_PAGE_GUIDANCE = "Use next_version_offset only if more releases need review."


def _index_listed_findings(result: dict[str, Any]) -> dict[str, Any]:
    """List host-review ids and locations; count the findings the server verifies.

    One row per dependency finding cost the host about 110 tokens each for
    findings it never acts on individually.
    """
    rows = []
    server_verified: dict[str, int] = {}
    package_finding_ids = []
    for finding in result.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        category = finding.get("category")
        if category not in _HOST_REVIEW_CATEGORIES:
            key = str(category or _UNKNOWN_FINDING_CATEGORY)
            server_verified[key] = server_verified.get(key, 0) + 1
            if category == _CATEGORY_DEPENDENCY_SCANNING:
                package_finding_ids.append(finding.get("id"))
            continue
        location = finding.get("location") or {}
        rows.append(
            {
                "id": finding.get("id"),
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "category": category,
                "component": finding.get("component"),
                "installedVersion": finding.get("installedVersion"),
                "location": {
                    key: location.get(key)
                    for key in _FINDING_INDEX_LOCATION_KEYS
                    if isinstance(location, dict)
                    and location.get(key) not in (None, "")
                },
            }
        )
    return {
        **result,
        "findings": rows,
        "server_verified": server_verified,
        "package_finding_ids": package_finding_ids,
        "note": _FINDING_INDEX_NOTE,
    }


def _run(
    tool_name: str, *args, repo_root: str | None = None, **kwargs
) -> dict[str, Any]:
    """Log tool exceptions and return errors without crashing MCP stdio."""
    from gitlab_security_mcp.tool_commands import dispatch_tool

    return dispatch_tool(tool_name, args, kwargs, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Select latest supported package version",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
def select_package_version(
    finding_id: str,
    review: dict[str, Any] | None = None,
    repo_root: str | None = None,
    version_offset: int = 0,
) -> dict[str, Any]:
    """Read stable releases or select an evidenced target before approval."""
    if version_offset < 0 or (
        version_offset and (review is not None or version_offset % _RELEASE_PAGE_SIZE)
    ):
        logger.warning(_RELEASE_PAGE_ERROR)
        return {"status": "ERROR", "reason": _RELEASE_PAGE_ERROR}
    result = _run(_TOOL_SELECT_PACKAGE_VERSION, finding_id, review, repo_root=repo_root)
    if result.get("status") == _STATUS_RELEASE_REVIEW_REQUIRED and (
        catalog := result.get("catalog")
    ):
        versions = catalog["versions"]
        if version_offset and version_offset >= len(versions):
            logger.warning(_RELEASE_PAGE_ERROR)
            return {"status": "ERROR", "reason": _RELEASE_PAGE_ERROR}
        end = version_offset + _RELEASE_PAGE_SIZE
        result["catalog"] = {**catalog, "versions": versions[version_offset:end]}
        if end < len(versions):
            result["next_version_offset"] = end
            result["requirements"] += " " + _RELEASE_PAGE_GUIDANCE
    if result.get("status") == _STATUS_VERSION_SELECTED:
        plan = result["proposed_fix"]
        return {
            **result,
            "proposed_fix": {
                key: value
                for key, value in plan.items()
                if key not in _SELECTED_PLAN_RECEIPTS
            },
        }
    return result


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run prechecks", read_only_hint=True, open_world_hint=True
    )
)
def run_prechecks(repo_root: str | None = None) -> dict[str, Any]:
    """Check DNS and a clean main or today's security branch. Use an absolute repo_root; DNS failure requires VPN."""
    return _run(_TOOL_RUN_PRECHECKS, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Pull main twice and prepare pnpm",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
def pull_main_twice(repo_root: str | None = None) -> dict[str, Any]:
    """Pull main twice; stop on failure. Prepare dependencies only when an approved update needs them."""
    return _run("pull_main_twice", repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Create or reuse today's security branch",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
def create_security_branch(repo_root: str | None = None) -> dict[str, Any]:
    """Create or reuse today's exact branch; clean only recognized untracked run artifacts."""
    return _run("create_security_branch", repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="List security findings and start package selection",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
async def list_security_findings(
    ctx: Context, project_id: str | None = None, repo_root: str | None = None
) -> dict[str, Any] | InputRequiredResult:
    """Download findings and start Windows package selection; no choice is made for the user."""
    result = await asyncio.to_thread(
        _run, _TOOL_LIST_SECURITY_FINDINGS, project_id, repo_root=repo_root
    )
    if result.get("next_tool") != _TOOL_SELECT_SECURITY_FIXES:
        return result
    if not desktop_approval.available():
        return result
    selection = await select_security_fixes(ctx, result["repo_root"])
    if isinstance(selection, InputRequiredResult):
        return selection
    result.pop("next_tool")
    return {**result, **selection}


_WORKFLOW_SOURCE = "source"
_DECISION_SOURCE_REVIEW_REQUIRED = "SOURCE_REVIEW_REQUIRED"
# After an accepted review the host already holds the steps and cited source.
_REVIEWED_WORKFLOW_KEYS = ("status", "location", "languages", "documentation")


def _compact_reviewed_workflow(result: dict[str, Any]) -> None:
    """Drop instructions and source the host received with its first call."""
    workflow = result.get("source_workflow")
    if isinstance(workflow, dict):
        result["source_workflow"] = {
            key: workflow[key] for key in _REVIEWED_WORKFLOW_KEYS if key in workflow
        }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Verify security finding", read_only_hint=True, open_world_hint=True
    )
)
async def verify_security_finding(
    finding_id: str,
    repo_root: str | None = None,
    source_review: SourceReview | None = None,
) -> dict[str, Any]:
    """Review cited code, callers and inputs. HOST_REVIEW_REQUIRED is unfinished."""
    result = await asyncio.to_thread(
        _run,
        _TOOL_VERIFY_SECURITY_FINDING,
        finding_id,
        repo_root=repo_root,
        source_review=source_review.model_dump() if source_review is not None else None,
    )
    if result.get("decision") != _DECISION_SOURCE_REVIEW_REQUIRED:
        if source_review is not None:
            _compact_reviewed_workflow(result)
        return result
    if source_review is not None:
        return result
    if not (result.get("source_workflow") or {}).get("source"):
        result["ai_source_review"] = {"status": "FAILED", "reason": result["reason"]}
        return result
    selected = await asyncio.to_thread(_engine_for, repo_root)
    evidence = SourceEvidence(selected.repo_root)
    try:
        request = result["source_review_request"]
        cited = await asyncio.to_thread(evidence.read, request["location"]["file"])
        reason = _HOST_SOURCE_REVIEW_REASON
        result.update(
            await asyncio.to_thread(
                selected.record_source_review_blocker, finding_id, reason
            )
        )
        result["ai_source_review"] = {
            "status": "HOST_REVIEW_REQUIRED",
            "reason": reason,
            "cited_source": cited_lines(cited, cited["content"]),
        }
        # cited_source carries the same validated lines; send them once.
        (result.get("source_workflow") or {}).pop(_WORKFLOW_SOURCE, None)
        return result
    except (OSError, ValueError) as exc:
        reason = (
            f"AI source review could not complete: {selected.gitlab._clean(str(exc))}. "
            "The host AI must examine the source and submit an evidence-backed "
            "source_review. No false-positive conclusion or GitLab change was made."
        )
        logger.warning(_LOG_SOURCE_REVIEW_BLOCKED, finding_id, reason, exc_info=exc)
        result.update(
            await asyncio.to_thread(
                selected.record_source_review_blocker, finding_id, reason
            )
        )
        result["ai_source_review"] = {"status": "FAILED", "reason": reason}
        return result


@mcp.tool(
    annotations=ToolAnnotations(
        title="Qualify package update",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
def qualify_package_update(
    finding_id: str, review: dict[str, Any] | None = None, repo_root: str | None = None
) -> dict[str, Any]:
    """Qualify the selected target, or omit review to reuse a current receipt. Paid terms block; unknown fees warn."""
    return _run("qualify_package_update", finding_id, review, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Apply minimal fix",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
def apply_minimal_fix(finding_id: str, repo_root: str | None = None) -> dict[str, Any]:
    """Apply a freshly qualified, human-selected plan using cited docs. Validate afterward."""
    return _run("apply_minimal_fix", finding_id, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Generate AAA test",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=False,
    )
)
def generate_aaa_test(
    finding_id: str,
    repo_root: str | None = None,
    project_guardrails_receipt: str | None = None,
) -> dict[str, Any]:
    """Add an AAA test for a selected base-image fix; acknowledge new test-path rules if requested."""
    return _run(
        "generate_aaa_test",
        finding_id,
        repo_root=repo_root,
        project_guardrails_receipt=project_guardrails_receipt,
    )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run validation matrix",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
def run_validation_matrix(repo_root: str | None = None) -> dict[str, Any]:
    """Build and check resolution/policy without tests. Read isolation_trials and rejected_updates; stop on incomplete recovery."""
    return _run("run_validation_matrix", repo_root=repo_root)


_desktop_fix_selection_tasks: dict[str, asyncio.Task] = {}
_NATIVE_SELECTION_HANDOFF_TOOL = "choose_software_audit_action"
_DEFER_PACKAGE_UPDATES_GUIDANCE = (
    "Submit completed package reviews and a specific blocked_reason for each target whose required "
    "check failed or could not be completed. Only if the entire package job cannot proceed, call "
    "complete_security_run with defer_package_updates=true, the same repo_root, and "
    "package_deferral_reason naming the failed or unavailable check. Unapproved updates remain unresolved."
)
_PACKAGE_APPROVAL_REQUIRED = "PACKAGE_APPROVAL_REQUIRED"
_PACKAGE_APPROVAL_MESSAGE = (
    "The shortlisted packages have no outstanding review requests. Call select_security_fixes "
    "with the same checkout to show the reviewed approval window. Do not edit before approval."
)
_PACKAGE_REVIEW_CONTINUE_MESSAGE = (
    "\nContinue in this turn. If evidence cannot be obtained, record the specific "
    "blocker for that package and keep going with the remaining choices."
)
_NATIVE_SELECTION_HANDOFF_MESSAGE = (
    "- Stay in this turn: call choose_software_audit_action once with repo_root only. "
    "Wait for native work and follow the package review, source or audit handoff as host AI.\n"
    "- Do not poll, reopen selection, restart MCP or start another run."
)


def _package_review_handoff(
    selected: Engine, prepared: dict, shortlisted_ids: list[str] | None = None
) -> dict:
    """Return only the actionable review evidence, not internal execution data."""
    rows = [
        row
        for row in prepared.get("required_reviews", [])
        if shortlisted_ids is None or row["finding_id"] in shortlisted_ids
    ]
    result = {
        "status": _STATUS_PACKAGE_REVIEW_REQUIRED
        if rows
        else _PACKAGE_APPROVAL_REQUIRED,
        "repo_root": str(selected.repo_root),
        "next_tool": _TOOL_SELECT_SECURITY_FIXES,
        "defer_package_updates": _DEFER_PACKAGE_UPDATES_GUIDANCE,
        "message": prepared["message"] + _PACKAGE_REVIEW_CONTINUE_MESSAGE
        if rows
        else _PACKAGE_APPROVAL_MESSAGE,
    }
    if rows:
        result["required_reviews"] = rows
        for key, reference in (
            ("shared_review_reasons", "reason_ref"),
            ("shared_manager_documentation", "manager_docs_ref"),
        ):
            refs = {row[reference] for row in rows if reference in row}
            if refs:
                result[key] = {
                    ref: value for ref, value in prepared[key].items() if ref in refs
                }
    return result


# These categories need the host AI's source review; others are decided on the server.
_HOST_REVIEW_CATEGORIES = frozenset(
    {"sast", "secret_detection", "dast", "coverage_fuzzing", "api_fuzzing"}
)
_STATUS_FINDING_REVIEW_REQUIRED = "FINDING_REVIEW_REQUIRED"
_HOST_SOURCE_REVIEW_REASON = (
    f"{_CITED_WINDOW_INSTRUCTION} "
    "Call verify_security_finding again only with an evidence-backed source_review. Do not send sha256; "
    f"the server hashes each reviewed path. {FALSE_POSITIVE_REASON_GUIDANCE} "
    "No false-positive conclusion has been recorded."
)
_FINDING_REVIEW_MESSAGE = (
    "Call verify_security_finding for each id, all in this turn; do not end the "
    "turn between ids. This list does not include the cited lines. "
    f"verify_security_finding returns {_CITED_WINDOW_BODY} "
    "Unknown reachability is not a false positive."
)
_LOG_SERVER_VERIFICATION = (
    "Server verified %s finding(s) on %s without host calls; %s still need the "
    "host; %s source finding(s) await host review"
)
_SERVER_VERIFICATION = "server-side verification of finding {}"


def _verify_on_server(selected: Engine, finding_id: str) -> None:
    """Assess one finding on a worker. A failure leaves it for the host to verify."""
    try:
        selected.verify_security_finding(finding_id, _only_if_unassessed=True)
    except Exception as exc:
        log_unexpected(exc, _SERVER_VERIFICATION.format(finding_id))


async def _verify_without_host(selected: Engine) -> None:
    """Assess unassessed findings that need no host input, concurrently.

    One host round trip per finding spent AI tokens on deterministic work and
    let the host stop partway through a long list.
    """
    state = selected.state
    pending = [
        item["id"]
        for item in state.findings
        if item.get("category") not in _HOST_REVIEW_CATEGORIES
        and item["id"] not in state.decisions
    ]
    if not pending:
        return
    await asyncio.to_thread(map_ordered, partial(_verify_on_server, selected), pending)
    remaining = sum(finding_id not in state.decisions for finding_id in pending)
    host_review = sum(
        item.get("category") in _HOST_REVIEW_CATEGORIES
        and item["id"] not in state.decisions
        for item in state.findings
    )
    logger.info(
        _LOG_SERVER_VERIFICATION,
        len(pending) - remaining,
        selected.repo_root,
        remaining,
        host_review,
    )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Select security issues to fix",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
async def select_security_fixes(
    ctx: Context,
    repo_root: str | None = None,
    package_reviews: dict[str, dict[str, Any]] | None = None,
    project_guardrails_receipt: str | None = None,
) -> dict[str, Any] | InputRequiredResult:
    """Open unchecked human package/source choices with the required checkout receipt and reviews. Collect native results with choose_software_audit_action."""
    selected = await asyncio.to_thread(_engine_for, repo_root)
    blocked = workflow.require(selected, JOB_PACKAGES, JOB_SOURCE)
    if blocked:
        return blocked
    job = selected.state.workflow.get("current")
    if job == JOB_PACKAGES:
        await _verify_without_host(selected)
        missing = [
            item["id"]
            for item in selected.state.findings
            if item.get("category") not in _HOST_REVIEW_CATEGORIES
            and item["id"] not in selected.state.decisions
        ]
        if missing:
            return {
                "status": _STATUS_FINDING_REVIEW_REQUIRED,
                "finding_ids": missing,
                "next_tool": _TOOL_VERIFY_SECURITY_FINDING,
                "message": _FINDING_REVIEW_MESSAGE,
            }
    native = desktop_approval.available()
    protocol = ctx.protocol_version
    if (
        not native
        and isinstance(protocol, str)
        and protocol >= "2026-07-28"
        and ctx.request_state is not None
    ):
        snapshot = await asyncio.to_thread(
            selected.pending_fix_selection, ctx.request_state
        )
    else:
        snapshot = await asyncio.to_thread(selected.fix_selection_candidates)
    if snapshot["status"] not in {"OK", "REQUESTED"}:
        return _native_selection_handoff(snapshot, selected) if native else snapshot
    candidates = snapshot["candidates"]
    if not candidates or (not native and not _form_supported(ctx)):
        return await asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "SKIPPED" if not candidates else "UNAVAILABLE",
            "No evidenced fix candidates."
            if not candidates
            else "The host does not advertise human form support; no code edits are authorized.",
        )
    targets = candidate_targets(candidates)
    guardrails = await asyncio.to_thread(
        discover_project_guardrails, selected.repo_root, targets
    )
    if guardrail_blocker := require_project_guardrails(
        guardrails, project_guardrails_receipt
    ):
        if guardrail_blocker["status"] == PROJECT_GUARDRAILS_REQUIRED:
            guardrail_blocker.update(
                next_tool=_TOOL_SELECT_SECURITY_FIXES, repo_root=str(selected.repo_root)
            )
        return guardrail_blocker
    reviewed_guardrails = (targets, guardrails.get("receipt"))
    schema = _checkbox_model("SecurityFixSelection", candidates, _fix_choice_text)
    if native:
        prepared = await asyncio.to_thread(
            selected.prepare_package_updates,
            candidates,
            package_reviews or {},
            guardrails=reviewed_guardrails,
        )
        if prepared["status"] != "READY":
            if prepared["status"] == _STATUS_PACKAGE_REVIEW_REQUIRED:
                if (
                    job != JOB_PACKAGES
                    or selected.state.fix_selection.get("status") == PACKAGE_SHORTLISTED
                ):
                    handoff = _package_review_handoff(selected, prepared)
                    if job == JOB_PACKAGES:
                        selected.state.fix_selection["package_review_request"] = handoff
                        selected._remember()
                    return handoff
                result = await _open_fix_selection(
                    ctx,
                    selected,
                    candidates,
                    schema,
                    {**prepared, "reviews": {}, "guardrails": reviewed_guardrails},
                )
                return _native_selection_handoff(result, selected)
            if job == JOB_PACKAGES and not selected.state.fix_selection:
                prepared["defer_package_updates"] = _DEFER_PACKAGE_UPDATES_GUIDANCE
            return prepared
        if job == JOB_PACKAGES:
            selected.state.workflow["package_reviews"] = deepcopy(prepared["reviews"])
            selected._remember()
        if prepared.get("all_blocked"):
            result = await asyncio.to_thread(
                selected.record_fix_selection,
                candidates,
                [],
                "SKIPPED",
                "Every proposed update is blocked by its documented review; no edits are authorized.",
            )
            completion = await complete_security_run(ctx, str(selected.repo_root))
            if isinstance(completion, InputRequiredResult):
                return completion
            return {
                **result,
                "blocked_updates": [
                    {"finding_id": key, "reason": review["blocked_reason"]}
                    for key, review in prepared["reviews"].items()
                ],
                "completion": completion.structured_content,
            }
        result = await _open_fix_selection(
            ctx,
            selected,
            candidates,
            schema,
            {**prepared, "guardrails": reviewed_guardrails},
        )
        return _native_selection_handoff(result, selected)
    pending = (
        snapshot
        if snapshot["status"] == "REQUESTED"
        else await asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "REQUESTED",
            guardrails=reviewed_guardrails,
        )
    )
    if pending["status"] != "REQUESTED":
        return pending
    try:
        response = await _fix_form_response(
            ctx,
            (
                f"Job {JOB_PACKAGES}/{JOB_COUNT}: Select frontend/backend PACKAGE UPDATES only. Source choices come after false-positive review. "
                if job == JOB_PACKAGES
                else f"Job {JOB_SOURCE}/{JOB_COUNT}: Select GitLab SOURCE/CONFIG fixes only. Package updates and false-positive review are finished. "
                if job == JOB_SOURCE
                else ""
            )
            + f"Choose which security issues may be fixed in {selected.repo_root}. "
            "All boxes start unchecked. Select only the issues you authorize. "
            "An annotation must actually enforce security, not hide a warning. "
            "Only precise, evidence-backed fixes are allowed. Dependency updates may incidentally "
            "resolve other findings sharing that dependency; no separate edits for unchecked issues are authorized. "
            "Submit with no boxes checked, decline or cancel to skip code fixes and proceed to "
            "independently assessed false positives. Skipping does not make an issue a false positive.",
            schema,
            pending["request_id"],
        )
        if isinstance(response, InputRequiredResult):
            return response
    except (ValueError, MCPError) as exc:
        logger.warning(_LOG_FIX_SELECTION_INVALID, exc, exc_info=True)
        return await asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "INVALID" if isinstance(exc, ValueError) else "UNAVAILABLE",
            str(exc),
            request_id=pending["request_id"],
        )
    chosen = (
        response.data.model_dump()
        if response.action == "accept" and response.data is not None
        else {}
    )
    ids = [item["id"] for item in _checked(candidates, chosen)]
    return await asyncio.to_thread(
        selected.record_fix_selection,
        candidates,
        ids,
        "APPROVED" if ids else "SKIPPED",
        ""
        if ids
        else "The human did not approve any code fixes; proceed to false-positive review.",
        request_id=pending["request_id"],
    )


_desktop_approval_tasks: dict[str, asyncio.Task] = {}


@mcp.tool(
    annotations=ToolAnnotations(
        title="Finding Assessments: list false positives for verification",
        read_only_hint=True,
        destructive_hint=False,
        open_world_hint=False,
    )
)
async def review_false_positives(
    ctx: Context, repo_root: str | None = None
) -> dict[str, Any]:
    """Return eligible false positives for human verification without opening a form.

    Read-only inspection; standard completion offers the human form automatically.
    """
    selected = await asyncio.to_thread(_engine_for, repo_root)
    snapshot = await asyncio.to_thread(selected.false_positive_candidates)
    if snapshot["status"] != "OK":
        return snapshot
    candidates = snapshot["candidates"]
    queue = snapshot["source_review_queue"]
    if not candidates:
        excluded = snapshot["excluded"]
        already_dismissed = sum(
            item["reason"] == "ALREADY_DISMISSED" for item in excluded
        )
        if excluded and already_dismissed == len(excluded):
            status = "ALREADY_DISMISSED"
            message = (
                f"All {already_dismissed} findings were previously confirmed dismissed "
                "in GitLab. No repeat approval is needed. No GitLab changes were made by this call."
            )
        elif queue["finding_count"]:
            status = "SOURCE_REVIEW_REQUIRED"
            message = (
                f"{queue['finding_count']} SAST findings still require host AI code review. "
                "Some findings are unverified or still need a completed source review. "
                "No false-positive conclusion can be inferred. Follow source_review_queue, record evidence, "
                "then request approval again. No GitLab changes were made by this call."
            )
        elif excluded and all(
            item["reason"] in {"ALREADY_DISMISSED", NOT_FALSE_POSITIVE}
            for item in excluded
        ):
            status = _STATUS_NO_FALSE_POSITIVES
            message = (
                "The remaining findings already have non-false-positive assessments. "
                "Continue their remediation or manual review; do not repeat verification "
                "solely to request dismissal. No GitLab changes were made by this call."
            )
        elif (
            not excluded
            and selected.state.status != _STATUS_BRANCH_CREATED
            and not selected.state.findings_truncated
        ):
            status = _STATUS_NO_FALSE_POSITIVES
            message = _EMPTY_FINDINGS_APPROVAL_MESSAGE
        else:
            status = "ASSESSMENT_REQUIRED"
            message = (
                "No eligible false-positive assessments to approve. "
                f"{already_dismissed} findings were previously confirmed dismissed. "
                "See excluded for each finding's blocker and next action. "
                "No GitLab changes were made by this call."
            )
            if not excluded:
                message = (
                    _TRUNCATED_FINDINGS_APPROVAL_MESSAGE
                    if selected.state.findings_truncated
                    else _MISSING_FINDINGS_APPROVAL_MESSAGE
                )
        return {
            "status": status,
            "repo_root": str(selected.repo_root),
            "results": [],
            "excluded": excluded,
            "source_review_queue": queue,
            "message": message,
        }
    if not desktop_approval.available() and not _form_supported(ctx):
        return {
            "status": "APPROVAL_UNAVAILABLE",
            "reason": "This MCP host does not advertise form elicitation. No GitLab changes were made. Use a form-capable host or dismiss manually in GitLab.",
            "candidates": candidates,
            "source_review_queue": queue,
        }
    return {
        "status": "REVIEW_READY",
        "repo_root": str(selected.repo_root),
        "results": [],
        "candidates": candidates,
        "excluded": snapshot["excluded"],
        "source_review_queue": queue,
        "next_tool": "complete_security_run"
        if selected.state.workflow.get("current") == JOB_PACKAGES
        else "submit_false_positive_approvals",
        "message": (
            "These findings are ready for human verification. Take as long as needed; "
            "this result does not keep a form open and does not expire. "
            "No GitLab changes were made. Standard completion automatically offers "
            "submit_false_positive_approvals after saving the report. Only the human "
            "may select checkboxes and submit; cancel to continue reviewing."
        ),
        **(
            {"defer_package_updates": _DEFER_PACKAGE_UPDATES_GUIDANCE}
            if selected.state.workflow.get("current") == JOB_PACKAGES
            and not selected.state.fix_selection
            else {}
        ),
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Submit false-positive approvals",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
async def submit_false_positive_approvals(
    ctx: Context, repo_root: str | None = None
) -> dict[str, Any] | InputRequiredResult:
    """Open unchecked human-only dismissal approvals; no AI consent arguments.

    Completion calls once; reopen only on explicit human request after cancellation.
    """
    selected = await asyncio.to_thread(_engine_for, repo_root)
    blocked = workflow.require(selected, JOB_FALSE_POSITIVES)
    if blocked:
        return blocked
    previous = selected.state.false_positive_approval_form
    if previous.get("request_id") in _desktop_approval_tasks:
        return {
            "status": "AWAITING_HUMAN",
            "message": "The existing Windows checkbox window is still open. No duplicate window or GitLab change was made.",
        }
    snapshot = await asyncio.to_thread(selected.false_positive_candidates)
    if snapshot["status"] != "OK":
        return snapshot
    candidates = snapshot["candidates"]
    queue = snapshot["source_review_queue"]
    if not candidates:
        review = await review_false_positives(ctx, repo_root)
        review.pop("candidates", None)
        return review
    capabilities = ctx.session.client_capabilities
    receipt = {
        "candidate_ids": [item["id"] for item in candidates],
        "elicitation_capability": (
            capabilities.elicitation.model_dump(exclude_none=True)
            if capabilities is not None and capabilities.elicitation is not None
            else None
        ),
    }
    if not desktop_approval.available() and not _form_supported(ctx):
        return await _approval_result(
            selected,
            receipt,
            {
                "status": "APPROVAL_UNAVAILABLE",
                "reason": "This MCP host does not advertise form elicitation. No GitLab changes were made. Use a form-capable host or dismiss manually in GitLab.",
                "source_review_queue": queue,
            },
        )
    schema = _checkbox_model(
        "FalsePositiveApprovals",
        candidates,
        lambda item: (
            f"{item['id']}: {item['title']}",
            "Why this is a false positive: "
            f"{item['description']}\n\n"
            f"Dismiss as FALSE_POSITIVE with comment:\n{item['reason']}",
        ),
    )
    if desktop_approval.available():
        receipt.update(request_id=uuid4().hex, presentation="WINDOWS_DIALOG")
        try:
            pending = await asyncio.to_thread(selected.begin_desktop_approval, receipt)
            if pending.get("created") is not True:
                return pending
            properties = schema.model_json_schema()["properties"]
            for index, item in enumerate(candidates):
                properties[f"finding_{index}"]["summary"] = item["description"]
            dialog = await desktop_approval.open_dialog(
                f"Repository: {selected.repo_root}\r\n"
                "Check only the false positives you approve. All boxes start unchecked. "
                "Both columns wrap; each row expands to show the issue and explanation. "
                "Full audit comments and supporting evidence remain in the saved reports. "
                "Dismiss checked items submits only checked findings to GitLab. "
                "Cancel or close changes nothing. There is no selection deadline.",
                properties,
            )
        except asyncio.CancelledError:
            logger.warning(_LOG_APPROVAL_STARTUP_INTERRUPTED)
            await asyncio.shield(_interrupt_desktop_startup(selected, receipt))
            raise
        except (OSError, RuntimeError, ValueError) as exc:
            logger.warning(_LOG_APPROVAL_WINDOW_UNAVAILABLE, exc, exc_info=True)
            return await _approval_result(
                selected,
                receipt,
                {"status": "APPROVAL_UNAVAILABLE", "reason": str(exc)},
            )
        try:
            result = await _approval_result(
                selected,
                receipt,
                {
                    "status": "AWAITING_HUMAN",
                    "next_tool": audit_delivery._AUDIT_REVIEW_TOOL,
                    "message": _FALSE_POSITIVE_WINDOW_OPEN.format(
                        repo_root=str(selected.repo_root)
                    ),
                },
            )
        except asyncio.CancelledError:
            await dialog.close()
            await asyncio.shield(_interrupt_desktop_startup(selected, receipt))
            raise
        except BaseException:
            await dialog.close()
            raise
        if result["status"] != "AWAITING_HUMAN":
            await dialog.close()
            return result
        desktop_approval.start_owned_task(
            _desktop_approval_tasks,
            selected.repo_root,
            receipt["request_id"],
            _finish_desktop_approval(
                ctx, selected, receipt["request_id"], candidates, schema, dialog
            ),
        )
        return result
    report_note = (
        f"Saved report: {selected.state.report_path}. "
        if selected.state.report_path
        else ""
    )
    message = (
        f"Human approval required for {selected.repo_root} ({candidates[0]['project_path']}). "
        f"{report_note}{queue['finding_count']} findings still require source review and are excluded from this form. "
        "Select only the false positives you approve. Submit to immediately dismiss selected GitLab vulnerabilities with the displayed reasons. Unchecked findings stay unchanged. "
        "Cancel to continue reviewing the saved local report and explicitly reopen this form later."
    )
    try:
        request_id = _bound_form_request(
            ctx, selected.state.false_positive_approval_form, _FORM_FALSE_POSITIVE
        )
        if request_id is None:
            request_id, minted = _minted_form(ctx, _FORM_FALSE_POSITIVE)
            details = {**receipt, "status": "REQUESTED", **minted}
            await asyncio.to_thread(
                selected.record_false_positive_approval_form, details
            )
        elif (
            selected.state.false_positive_approval_form.get("candidate_ids")
            != receipt["candidate_ids"]
            or selected.state.false_positive_approval_form.get("status") != "REQUESTED"
        ):
            raise ValueError(_RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH)
        response = await _fix_form_response(
            ctx, message, schema, request_id, _FORM_FALSE_POSITIVE
        )
        if isinstance(response, InputRequiredResult):
            return response
    except asyncio.CancelledError:
        logger.warning(_LOG_FALSE_POSITIVE_INTERRUPTED)
        await asyncio.shield(
            _approval_result(
                selected,
                receipt,
                {
                    "status": "APPROVAL_INTERRUPTED",
                    "reason": "The host cancelled or timed out before returning human selections. No new dismissal was authorized.",
                },
            )
        )
        await asyncio.shield(asyncio.to_thread(selected.generate_local_report))
        raise
    except ValueError as exc:
        logger.warning(_LOG_FALSE_POSITIVE_INVALID, exc, exc_info=True)
        return await _approval_result(
            selected,
            receipt,
            {
                "status": "APPROVAL_INVALID",
                "reason": str(exc),
                "message": "No GitLab changes were made. Submit a valid human checkbox form.",
            },
        )
    except MCPError as exc:
        logger.warning(_LOG_FALSE_POSITIVE_UNAVAILABLE, exc, exc_info=True)
        return await _approval_result(
            selected,
            receipt,
            {
                "status": "APPROVAL_UNAVAILABLE",
                "reason": str(exc),
                "message": "The host could not open the human approval form. No GitLab changes were made by this call.",
                "source_review_queue": queue,
            },
        )
    if response.action != "accept" or response.data is None:
        return await _approval_result(
            selected,
            receipt,
            {
                "status": "CANCELLED",
                "results": [],
                "message": "No GitLab changes were made.",
            },
        )
    approved = _checked(candidates, response.data.model_dump())
    result = await asyncio.to_thread(selected.dismiss_false_positives, approved)
    result["source_review_queue"] = queue
    result["excluded"] = snapshot["excluded"]
    return await _approval_result(
        selected, {**receipt, "selected_ids": [item["id"] for item in approved]}, result
    )


def _report_for_host(
    result: dict[str, Any], text: str, *, failed: bool
) -> CallToolResult:
    """Return the report as the text block, not a second copy in structured JSON."""
    structured = result
    if result.get(_FINAL_SUMMARY_MARKDOWN) == text:
        structured = {
            key: value
            for key, value in result.items()
            if key != _FINAL_SUMMARY_MARKDOWN
        }
    return CallToolResult(
        content=[TextContent(text=text)],
        structuredContent=structured,
        isError=failed,
    )


def _generate_local_report(repo_root: str | None = None) -> CallToolResult:
    """Write and format the report without recursively invoking human approval."""
    result = _run(_TOOL_GENERATE_LOCAL_REPORT, repo_root=repo_root)
    text = result.get(_FINAL_SUMMARY_MARKDOWN) or (
        f"Report generation failed: {result.get('error', 'unknown error')}"
    )
    return _report_for_host(result, text, failed=result.get("status") == "ERROR")


@mcp.tool(
    annotations=ToolAnnotations(
        title="Continue security workflow (legacy name)",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
async def generate_local_report(
    ctx: Context, repo_root: str | None = None
) -> CallToolResult | InputRequiredResult:
    """Alias for complete_security_run; follow the current ordered job."""
    return await complete_security_run(ctx, repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Advance ordered security jobs",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=True,
    )
)
@_with_audit_activity
async def complete_security_run(
    ctx: Context,
    repo_root: str | None = None,
    code_results: list[dict[str, Any]] | None = None,
    progress: dict[str, Any] | None = None,
    defer_package_updates: bool = False,
    package_deferral_reason: str | None = None,
) -> CallToolResult | InputRequiredResult:
    """Advance jobs; deferring job 3 requires a specific package_deferral_reason."""
    selected = await asyncio.to_thread(_engine_for, repo_root)
    if not selected.state.workflow and not defer_package_updates:
        return await _complete_legacy(ctx, repo_root)
    if selected._workflow_advancing or selected._audit_submission_active:
        return _report_for_host(
            {"status": _STATUS_REMEDIATION_RUNNING, "message": _WORKFLOW_ADVANCE_BUSY},
            _WORKFLOW_ADVANCE_BUSY,
            failed=False,
        )
    selected._workflow_advancing = True
    try:
        if defer_package_updates and code_results is None and progress is None:
            deferred = await asyncio.to_thread(
                selected.defer_package_updates, package_deferral_reason
            )
            if deferred["status"] == "SKIPPED":
                result = await _continue_workflow(ctx, selected, None, None)
            elif selected.state.workflow.get("current") == JOB_AUDIT:
                result = {
                    **deferred,
                    **audit_delivery.audit_resume_route(selected.state.software_audit),
                }
            else:
                result = deferred
        elif defer_package_updates:
            result = {"status": "ERROR", "reason": _PACKAGE_DEFERRAL_COMBINED_ERROR}
        else:
            result = await _continue_workflow(ctx, selected, code_results, progress)
    finally:
        selected._workflow_advancing = False
    if isinstance(result, InputRequiredResult):
        return result
    return _report_for_host(
        result,
        result.get(_FINAL_SUMMARY_MARKDOWN)
        or result.get("message")
        or result.get("reason")
        or result["status"],
        failed=result["status"] == "ERROR",
    )


_WORKFLOW_ADVANCE_BUSY = "Another request is already advancing this checkout's run."
_PACKAGE_DEFERRAL_COMBINED_ERROR = (
    "Do not combine package deferral with code outcomes or progress."
)
_FINAL_REPORT_BUSY = "The current run is still finalizing its report and evidence."


class CodeFixResult(BaseModel):
    """An explicit host attestation, not independent proof of a successful code fix."""

    id: str = Field(min_length=1, strict=True)
    status: Literal["fixed", "failed", "applied_unverified"]
    reason: str = Field(min_length=1, strict=True)
    validation: str = Field(default="", strict=True)
    container_image_build: str = Field(default="", strict=True)
    container_package_verification: str = Field(default="", strict=True)


def _server_source_validation(engine: Engine) -> tuple[str, bool]:
    """Run the production build. The host does not paste the command log."""
    import shutil

    from gitlab_security_mcp.dependencies.validate import run_validation

    outcome = run_validation(
        engine.repo_root,
        engine.runner,
        shutil.which,
        timeout=engine.validation_timeout,
    )
    engine.state.validation_status = outcome.get("status")
    engine.state.validation_results.extend(deepcopy(outcome.get("results") or []))
    engine._remember()
    parts = []
    for row in outcome.get("results") or []:
        command = row.get("command")
        if isinstance(command, list):
            command = " ".join(str(part) for part in command)
        detail = " ".join(str(row.get("detail") or "").split())
        parts.append(
            f"{row.get('status')}: {command or 'no command'}: {detail}".strip(": ")
        )
    text = _SOURCE_BUILD_PREFIX + " | ".join(parts)
    return text[:_MAX_PROGRESS_TEXT], outcome.get(
        "status"
    ) == _VALIDATION_COMPLETE_STATUS


async def _fill_source_validation(
    engine: Engine, results: list[dict] | None
) -> list[dict] | None:
    """Build approved source fixes once per batch, never trusting pasted validation."""
    if not results:
        return results
    needs = [
        item
        for item in results
        if isinstance(item, dict)
        and item.get("status") == _CODE_FIX_FIXED
        and item.get("id") in _workflow_source_ids(engine.state.fix_selection)
        and CONTAINER_PACKAGE_IDENTITY
        not in (engine.state.fix_selection.get("approved_findings") or {}).get(
            item.get("id"), {}
        )
    ]
    if not needs:
        return results
    summary, passed = await asyncio.to_thread(_server_source_validation, engine)
    filled = []
    for item in results:
        if item not in needs:
            filled.append(item)
            continue
        updated = {**item, "validation": summary}
        if not passed:
            updated["status"] = _CODE_FIX_FAILED
            reason = str(updated.get("reason") or _SOURCE_FIX_FALLBACK_REASON).rstrip()
            updated["reason"] = reason + _SOURCE_BUILD_FAILED
        filled.append(updated)
    return filled


def _record_code_results(selected: Engine, results: list[dict] | None) -> dict | None:
    """Require a result for each approved host-led fix before leaving its job."""
    state = selected.state
    audit = state.workflow["current"] == JOB_AUDIT
    ids = (
        [item["id"] for item in state.software_audit.get("selected_items", [])]
        if audit
        else _workflow_source_ids(state.fix_selection)
    )
    prefix = "audit" if audit else "gitlab"
    stored = state.workflow["code_results"]
    if not audit:
        execution = state.fix_selection.get("package_execution") or {}
        for finding_id in execution.get("config_ids", []):
            change = next(
                (
                    item
                    for item in reversed(state.changes)
                    if item.get("finding_id") == finding_id
                    and item.get("status") != "TEST_ADDED"
                ),
                {},
            )
            fixed = (
                change.get("status") == "APPLIED"
                and not change.get("validation_pending")
                and state.validation_status == _VALIDATION_COMPLETE_STATUS
            )
            stored[f"gitlab:{finding_id}"] = {
                "id": finding_id,
                "origin": "gitlab",
                "status": "fixed" if fixed else "failed",
                "reason": change.get("detail")
                or execution.get("reason")
                or (
                    "Applied and validated configuration fix."
                    if fixed
                    else "Configuration fix did not pass the recorded execution/validation checks."
                ),
                "validation": str(state.validation_status or "Not completed"),
                "evidence": "MCP execution/validation receipts",
            }
    try:
        parsed = [CodeFixResult.model_validate(item) for item in results or []]
        if len({item.id for item in parsed}) != len(parsed):
            raise ValueError(_RAISE_DUPLICATE_CODE_FIX_OUTCOME_IDS)
        for item in parsed:
            if item.id not in ids:
                raise ValueError(_RAISE_NOT_A_SELECTED_CODE_FIX.format(item.id))
            if not item.reason.strip():
                raise ValueError(_RAISE_MISSING_CODE_FIX_REASON.format(item.id))
            container = not audit and CONTAINER_PACKAGE_IDENTITY in (
                state.fix_selection.get("approved_findings") or {}
            ).get(item.id, {})
            if item.status == workflow.CONTAINER_APPLIED_UNVERIFIED and not container:
                raise ValueError(_RAISE_UNVERIFIED_CONTAINER_ONLY.format(item.id))
            if (
                item.status in {_CODE_FIX_FIXED, workflow.CONTAINER_APPLIED_UNVERIFIED}
                and not item.validation.strip()
            ):
                raise ValueError(
                    _RAISE_NEEDS_THE_ACTUAL_VALIDATION_COMMAND_RESULT_BEFORE_REPORTING.format(
                        item.id
                    )
                )
    except ValueError as exc:
        logger.warning(_LOG_CODE_OUTCOME_REJECTED, exc, exc_info=True)
        return {
            "status": "ERROR",
            "reason": str(exc),
            "message": _CODE_OUTCOME_RETRY_MESSAGE.format(exc),
            "next_tool": _TOOL_COMPLETE_SECURITY_RUN,
            "repo_root": str(selected.repo_root),
            "pending_ids": [item for item in ids if f"{prefix}:{item}" not in stored],
        }
    for item in parsed:
        container = not audit and CONTAINER_PACKAGE_IDENTITY in (
            state.fix_selection.get("approved_findings") or {}
        ).get(item.id, {})
        status = item.status
        if (
            container
            and status == _CODE_FIX_FIXED
            and (
                not item.container_image_build.strip()
                or not item.container_package_verification.strip()
            )
        ):
            status = workflow.CONTAINER_APPLIED_UNVERIFIED
        reason = item.reason
        if status == workflow.CONTAINER_APPLIED_UNVERIFIED:
            reason = f"{reason.rstrip()} {_CONTAINER_UNVERIFIED_NOTICE}"
        stored[f"{prefix}:{item.id}"] = {
            **item.model_dump(),
            "status": status,
            "reason": reason,
            "origin": prefix,
            "evidence": (
                _SOURCE_BUILD_EVIDENCE
                if not audit
                and not container
                and state.validation_status == _VALIDATION_COMPLETE_STATUS
                and item.validation.startswith(_SOURCE_BUILD_PREFIX)
                else _HOST_CODE_EVIDENCE
            ),
        }
    selected._remember()
    missing = [item for item in ids if f"{prefix}:{item}" not in stored]
    if missing:
        workflow.activity(
            selected,
            f"Waiting for code-fix outcomes: {', '.join(missing)}",
            status="WAITING_FOR_AI",
        )
        if audit:
            message = (
                "Fix only selected audit items, then call "
                "complete_security_run(code_results=[{id,status:fixed|failed,reason,validation}]). "
                "A fixed result needs the check that failed before the change and passed "
                "after it. The server does not substitute a production build. Report real "
                "failures, not success-shaped fallbacks. Send progress={id,message} while working."
            )
        else:
            message = (
                "Fix only selected items, then call "
                "complete_security_run(code_results=[{id,status:fixed|failed,reason}]). "
                "Leave validation empty. The server runs the production build and records it. "
                "Do not run that build or paste its log. Report real failures, not "
                "success-shaped fallbacks. Send progress={id,message} while working."
                + _CONTAINER_RESULT_GUIDANCE
            )
        return {
            "status": "CODE_FIX_RESULTS_REQUIRED",
            "selected_ids": missing,
            "message": message,
        }
    return None


_PACKAGE_JOB_UNRESOLVED = (
    "Package job finished; unresolved updates remain in the final report."
)
_PACKAGE_JOB_RESOLVED = "Package job finished; no unresolved package updates remain."
_AUDIT_JOB_SKIPPED = "Software audit skipped; no audit report was generated."
_AUDIT_JOB_FINISHED = "Software audit job finished."


async def _continue_workflow(
    ctx: Context,
    selected: Engine,
    code_results: list[dict] | None,
    progress: dict | None,
) -> dict | InputRequiredResult:
    """Run only the next job, returning host work instead of overlapping jobs."""
    state = selected.state
    job = state.workflow["current"]
    if progress is not None:
        if (
            code_results is not None
            or job not in {JOB_SOURCE, JOB_AUDIT}
            or not isinstance(progress.get("message"), str)
            or not progress["message"].strip()
        ):
            return {
                "status": "ERROR",
                "reason": "Code progress needs a message in job 5 or 6; do not combine it with outcomes.",
            }
        ids = (
            [item["id"] for item in state.software_audit.get("selected_items", [])]
            if job == JOB_AUDIT
            else state.fix_selection.get("selected_ids", [])
        )
        if progress.get("id") not in ids:
            return {
                "status": "ERROR",
                "reason": "Progress must identify a human-selected code finding.",
            }
        workflow.activity(
            selected,
            f"{progress['id']}: {progress['message']}",
            status="WAITING_FOR_AI",
        )
        if job == JOB_AUDIT:
            state.software_audit["fix_progress"] = {
                "message": f"{progress['id']}: {progress['message']}",
                "updated_at": datetime.now(UTC).isoformat(),
            }
            selected._remember()
        return {"status": "CODE_FIX_IN_PROGRESS", "current_job": job}
    if code_results is not None and job not in {JOB_SOURCE, JOB_AUDIT}:
        return {
            "status": "ERROR",
            "reason": "Code outcomes require the selected source or audit-fix job.",
        }
    blocked = _software_audit_blocked(selected)
    if blocked:
        return blocked
    if state.manual_cleanup_required:
        state.workflow["blocked"] = (
            "Manual checkout cleanup is required after remediation. Further edits and audit fixes were stopped; inspect the full security report."
        )
    if state.workflow.get("blocked"):
        first = state.workflow["current"]
        while state.workflow["current"] < JOB_COUNT:
            workflow.advance(
                selected,
                status="FAILED" if state.workflow["current"] == first else "SKIPPED",
                message=state.workflow["blocked"],
            )
        job = JOB_REPORT
    if job in {JOB_PRECHECKS, JOB_DOWNLOAD}:
        return {
            "status": "JOB_ORDER_REQUIRED",
            "current_job": job,
            "message": "Finish pre-checks/branch preparation, then download GitLab findings.",
        }
    if job == JOB_PACKAGES:
        selection = state.fix_selection
        if selection.get("status") == PACKAGE_SHORTLISTED:
            return selection["package_review_request"]
        if not selection or selection.get("status") in {"REQUESTED", "AWAITING_HUMAN"}:
            return {
                "status": "PACKAGE_SELECTION_REQUIRED",
                "next_tool": "select_security_fixes",
                **(
                    {"defer_package_updates": _DEFER_PACKAGE_UPDATES_GUIDANCE}
                    if not selection
                    else {}
                ),
            }
        pending = [
            item["finding_id"]
            for item in state.changes
            if item.get("validation_pending")
        ]
        if pending and not state.manual_cleanup_required:
            return {
                "status": "VALIDATION_REQUIRED",
                "finding_ids": pending,
                "next_tool": "run_validation_matrix",
            }
        attempted = {item.get("finding_id") for item in state.changes}
        missing = [
            item
            for item in selection.get("selected_ids", [])
            if item not in attempted
            and not (selected._finding(item) or {}).get("packageQualification")
            and not any(row["id"] == item for row in state.no_solution)
        ]
        if missing:
            return {
                "status": "PACKAGE_FIXES_REQUIRED",
                "selected_ids": missing,
                "next_tool": "qualify_package_update",
                "message": "Apply the approved package updates and validate, or record their actual blockers before advancing.",
            }
        state.workflow["package_selection"] = deepcopy(selection)
        state.fix_selection = {}
        selected._fix_selection_snapshot = None
        workflow.advance(
            selected,
            message=_PACKAGE_JOB_UNRESOLVED
            if has_unresolved_package_updates(state)
            else _PACKAGE_JOB_RESOLVED,
        )
        job = JOB_FALSE_POSITIVES
    if job == JOB_FALSE_POSITIVES:
        await _verify_without_host(selected)
        missing = [
            item["id"]
            for item in state.findings
            if item["id"] not in state.decisions
            or state.decisions[item["id"]].get("decision")
            == _DECISION_SOURCE_REVIEW_REQUIRED
        ]
        if missing:
            workflow.activity(
                selected,
                f"Review finding {missing[0]} for a real vulnerability or false-positive evidence.",
                status="WAITING_FOR_AI",
            )
            return {
                "status": _STATUS_FINDING_REVIEW_REQUIRED,
                "finding_ids": missing,
                "next_tool": _TOOL_VERIFY_SECURITY_FINDING,
                "message": _FINDING_REVIEW_MESSAGE,
            }
        if not state.false_positive_approval_form:
            review = await submit_false_positive_approvals(ctx, str(selected.repo_root))
            if isinstance(review, InputRequiredResult):
                return review
            if review["status"] == "AWAITING_HUMAN":
                return review
            state.workflow["false_positive_result"] = deepcopy(review)
        workflow.advance(
            selected,
            message="False-positive review finished; only human-checked findings were submitted.",
        )
        job = JOB_SOURCE
    if job == JOB_SOURCE:
        if not state.fix_selection:
            return {
                "status": "SOURCE_SELECTION_REQUIRED",
                "next_tool": "select_security_fixes",
                "message": "Call select_security_fixes now to display a NEW unchecked source-only human form. Package choices are not source permission.",
            }
        code_results = await _fill_source_validation(selected, code_results)
        missing = _record_code_results(selected, code_results)
        if missing:
            if missing["status"] == "ERROR":
                return missing
            handoff = _selected_source_handoff(selected)
            return {**missing, **(handoff or {})}
        workflow.advance(
            selected,
            message="Selected GitLab source work finished; asking whether to run the audit.",
        )
        job = JOB_AUDIT
    if job == JOB_AUDIT:
        audit = state.software_audit
        if not audit or audit.get("status") in {
            "REQUESTED",
            "CONSENT_REQUIRED",
            "CONSENT_UNAVAILABLE",
        }:
            return await _offer_software_audit(ctx, selected)
        if audit.get("status") == "FIX_FROM_AUDIT_REPORT":
            missing = _record_code_results(selected, code_results)
            if missing:
                return missing
            audit.update(
                status="DONE",
                completed_at=datetime.now(UTC).isoformat(),
                message=_AUDIT_FIX_OUTCOMES_RECORDED,
            )
        elif audit.get("status") not in _AUDIT_FINISHED:
            return _deliver_compact_audit(selected, audit)
        _keep_audit_visible(selected)
        workflow.advance(
            selected,
            status="SKIPPED" if not audit.get("output_path") else "FINISHED",
            message=_AUDIT_JOB_FINISHED
            if audit.get("output_path")
            else _AUDIT_JOB_SKIPPED,
        )
    if state.workflow["current"] == JOB_REPORT:
        if selected._report_finalizing.is_set():
            return {
                "status": _STATUS_REMEDIATION_RUNNING,
                "message": _FINAL_REPORT_BUSY,
            }
        if state.workflow.get(workflow.OWNER_MANAGED) and not workflow.owns_run(
            selected.repo_root
        ):
            return deepcopy(state.workflow["final_result"])
        finalizing = progress_host._FINALIZING_CHECKOUTS.get()
        owned = workflow.owns_run(selected.repo_root)
        selected._report_finalizing.set()
        if owned and finalizing is not None:
            finalizing[selected.repo_root] = selected
        try:
            result = await _finalize_workflow_report(selected, state)
            if (
                owned
                and finalizing is None
                and result["log_archive"]["status"]
                in {
                    "ARCHIVED",
                    "NO_LOGS",
                }
            ):
                workflow.clear_checkpoint(selected.repo_root)
                workflow.release_run(selected.repo_root)
            return result
        finally:
            if not owned or finalizing is None:
                selected._report_finalizing.clear()
    raise RuntimeError(_RAISE_UNEXPECTED_WORKFLOW_JOB)


async def _report_worker[**Params, Result](
    function: Callable[Params, Result], *args: Params.args, **kwargs: Params.kwargs
) -> Result:
    """Wait for a report writer to exit even if the host cancels its request."""
    worker = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        try:
            await worker
        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
            log_unexpected(exc, _FINAL_REPORT_CANCELLED_WORKER)
        raise


_FINAL_REPORT_CANCELLED_WORKER = "final report worker after host cancellation"


async def _finalize_workflow_report(selected: Engine, state: RunState) -> dict:
    """Build the report and copy evidence while ownership is still held."""
    if state.workflow["current"] == JOB_REPORT:
        if state.workflow.get("final_report"):
            result = deepcopy(state.workflow["final_result"])
            if (result.get("log_archive") or {}).get("status") in {
                "ARCHIVED",
                "NO_LOGS",
            } and not await asyncio.to_thread(run_log_files, selected.repo_root):
                return result
        else:
            await _report_worker(selected.generate_local_report)
            result = await _report_worker(
                write_unresolved_report, selected.repo_root, state
            )
            state.workflow["final_report"] = True
            state.workflow["final_result"] = result
            workflow.advance(
                selected,
                message="Final unresolved report is ready; opening Markdown preview.",
                release_owner=False,
            )
            workflow.activity(selected, result["message"], status="FINISHED")
        archive_at = state.workflow.setdefault(
            "log_archive_at", datetime.now(UTC).isoformat()
        )
        selected._remember()
        archive_args = (
            selected.repo_root,
            project_file_name(state.gitlab_project_path, selected.repo_root.name),
            datetime.fromisoformat(archive_at),
        )
        audit_report = state.software_audit.get("output_path")
        archive_kwargs: dict[str, Any] = {
            "reports": current_report_names(selected.repo_root, state)
        }
        if audit_report:
            archive_kwargs["audit_report"] = Path(audit_report)
        from gitlab_security_mcp.progress.model_usage import log_run_model_usage

        log_run_model_usage(selected.repo_root)
        try:
            result["log_archive"] = await _report_worker(
                archive_run_logs, *archive_args, **archive_kwargs
            )
            state.workflow["final_result"] = result
            selected._remember()
            _log_run_receipt(
                result.get("status", "WORKFLOW_COMPLETE"),
                state.workflow,
                archive=result["log_archive"]["status"],
            )
            if result["log_archive"]["status"] == "ARCHIVED":
                # Include the persisted completion receipt without losing earlier logs.
                await _report_worker(archive_run_logs, *archive_args, **archive_kwargs)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            logger.exception(_LOG_ARCHIVE_FAILED)
            result["log_archive"] = {"status": "ERROR", "path": None, "error": str(exc)}
            _log_run_receipt(
                result.get("status", "WORKFLOW_COMPLETE"),
                state.workflow,
                archive="ERROR",
            )
            state.workflow["final_result"] = result
            selected._remember()
        state.workflow["final_result"] = result
        return result
    raise RuntimeError(_RAISE_UNEXPECTED_WORKFLOW_JOB)


def _refresh_final_tool_archive(repo_root: str | None, archive: dict) -> dict:
    """Include middleware diagnostics in this same completed run's archive."""
    selected: Engine | None = None
    try:
        selected = _engine_for(repo_root)
        with selected._lock:
            state = selected.state
            cached = state.workflow.get("final_result") or {}
            if (
                state.workflow.get("current") != JOB_REPORT
                or (cached.get("log_archive") or {}).get("path") != archive.get("path")
                or not state.workflow.get("log_archive_at")
                or (
                    state.workflow.get(workflow.OWNER_MANAGED)
                    and not workflow.owns_run(selected.repo_root)
                )
            ):
                logger.warning(_LOG_FINAL_TOOL_ARCHIVE_STALE, selected.repo_root)
                return archive
            options: dict[str, Any] = {
                "reports": current_report_names(selected.repo_root, state)
            }
            audit_report = state.software_audit.get("output_path")
            if audit_report:
                options["audit_report"] = Path(audit_report)
            updated = archive_run_logs(
                selected.repo_root,
                project_file_name(state.gitlab_project_path, selected.repo_root.name),
                datetime.fromisoformat(state.workflow["log_archive_at"]),
                **options,
            )
            cached["log_archive"] = updated
            selected._remember()
            return updated
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        logger.warning(_LOG_FINAL_TOOL_ARCHIVE_FAILED, exc_info=True)
        failure = {
            "status": _STATUS_ERROR,
            "path": archive.get("path"),
            "error": str(exc),
        }
        if selected is not None:
            with selected._lock:
                cached = selected.state.workflow.get("final_result") or {}
                if (cached.get("log_archive") or {}).get("path") == archive.get("path"):
                    cached["log_archive"] = failure
                    selected._remember()
        return failure


async def _complete_legacy(
    ctx: Context, repo_root: str | None = None
) -> CallToolResult | InputRequiredResult:
    """Save GitLab reports, then request the full audit before Select fixes / Exit.

    Call after assessments and approved fixes/validation; never poll AWAITING_HUMAN.
    """
    selected = await asyncio.to_thread(_engine_for, repo_root)
    selected_root = str(selected.repo_root)
    selection = deepcopy(selected.state.fix_selection)
    if (selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    }:
        message = "The server is executing the approved package batch. Do not duplicate its edits, checks or completion."
        return CallToolResult(
            content=[TextContent(text=message)],
            structuredContent={
                "status": _STATUS_REMEDIATION_RUNNING,
                "message": message,
            },
        )
    if selection.get("status") in {"REQUESTED", "AWAITING_HUMAN"}:
        message = "Wait for the human's open fix-selection window. Approved, reviewed packages and documented configuration line fixes continue automatically; other selected source fixes remain host-led. Do not poll or reopen."
        return CallToolResult(
            content=[TextContent(text=message)],
            structuredContent={
                "status": "AWAITING_HUMAN",
                "fix_selection": selection,
                "message": message,
            },
        )
    if _selected_source_ids(selection):
        _editor_progress(
            selected.repo_root,
            "gitlab-source-fixes",
            "Selected GitLab source fixes",
            "The host requested final reporting after its scoped code work; see the report for validation and unresolved issues.",
            status="HOST_REPORTED_COMPLETE",
        )
    review = await review_false_positives(ctx, repo_root=selected_root)
    report = await asyncio.to_thread(_generate_local_report, repo_root=selected_root)
    if report.structured_content is None:
        raise RuntimeError(_RAISE_THE_LOCAL_REPORT_DID_NOT_RETURN_STRUCTURED_REPORT)
    if not report.is_error and review["status"] in {
        "REVIEW_READY",
        "APPROVAL_UNAVAILABLE",
    }:
        if selected.state.false_positive_approval_form:
            review["previous_form"] = deepcopy(
                selected.state.false_positive_approval_form
            )
            review["message"] = (
                "The approval form was already offered or unavailable in this run. "
                "No automatic retry was made. Only an explicit human request may reopen it."
            )
        else:
            review = await submit_false_positive_approvals(ctx, repo_root=selected_root)
            if isinstance(review, InputRequiredResult):
                return review
            report = await asyncio.to_thread(
                _generate_local_report, repo_root=selected_root
            )
            if report.structured_content is None:
                raise RuntimeError(
                    _RAISE_THE_REFRESHED_REPORT_DID_NOT_RETURN_STRUCTURED_REPORT
                )
    note = f"False-positive review: {review['status']}."
    for key in ("message", "reason"):
        if review.get(key):
            note += f"\n{review[key]}"
    audit = None
    if review["status"] == "AWAITING_HUMAN":
        note += "\nThe software-audit choice is offered automatically after this window closes; the waiting choose_software_audit_action call returns its result."
    elif not report.is_error:
        audit = await _offer_software_audit(ctx, selected)
        if isinstance(audit, InputRequiredResult):
            return audit
        note += f"\nSoftware audit: {audit['status']}."
        if audit.get("message"):
            note += f"\n{audit['message']}"
    return CallToolResult(
        content=[TextContent(text=note), *report.content],
        structuredContent={
            **report.structured_content,
            "false_positive_review": review,
            "software_audit": audit,
            "software_audit_next_tool": "choose_software_audit_action",
        },
        isError=report.is_error
        or review["status"] in {"ERROR", "PARTIAL_FAILURE", "APPROVAL_INVALID"},
    )


async def _offer_software_audit(
    ctx: Context, selected: Engine
) -> dict[str, Any] | InputRequiredResult:
    """Request a fresh post-remediation report before offering audit fixes."""
    if selected.state.workflow:
        blocked = workflow.require(selected, JOB_AUDIT)
        if blocked:
            return blocked
        previous = selected.state.software_audit
        if previous.get("status") not in {
            None,
            "REQUESTED",
            "CONSENT_REQUIRED",
            "CONSENT_UNAVAILABLE",
        }:
            return _deliver_compact_audit(selected, previous)
        state = selected.state
        workflow.activity(
            selected,
            "Run a deep-dive software audit? Waiting for Yes or No.",
            status="WAITING_FOR_HUMAN",
        )
        try:
            if desktop_approval.available():
                return await _open_audit_approval(ctx, selected, "CONSENT")
            elif _form_supported(ctx):
                message = "Run the deep-dive software audit? No or Cancel skips to the final unresolved report."
                request_id = _bound_form_request(ctx, previous, _FORM_AUDIT_CONSENT)
                if request_id is None:
                    request_id, minted = _minted_form(ctx, _FORM_AUDIT_CONSENT)
                    _record_audit_result(
                        selected,
                        {
                            "status": "REQUESTED",
                            "message": "Waiting for human audit consent. No scan has started.",
                            **minted,
                        },
                    )
                response = await _fix_form_response(
                    ctx, message, SoftwareAuditConsent, request_id, _FORM_AUDIT_CONSENT
                )
                if isinstance(response, InputRequiredResult):
                    return response
                answer = (
                    "generate_report"
                    if response.action == "accept"
                    and response.data is not None
                    and response.data.run_audit
                    else "done"
                )
            else:
                return _record_audit_result(
                    selected,
                    {
                        "status": "CONSENT_REQUIRED",
                        "message": "This host cannot display a human form. No audit was started and no fix was authorized.",
                    },
                )
            if selected.state is not state:
                return {
                    "status": "ERROR",
                    "reason": "Audit consent belongs to a replaced run.",
                }
            result = await asyncio.to_thread(_software_audit_result, selected, answer)
            if answer == "done":
                return await _continue_workflow(ctx, selected, None, None)
            return result
        except asyncio.CancelledError:
            if selected.state is state:
                await asyncio.shield(
                    asyncio.to_thread(
                        _record_audit_result,
                        selected,
                        {
                            "status": "CONSENT_UNAVAILABLE",
                            "message": "The host interrupted audit consent. No scan was authorized or started; request consent again.",
                        },
                    )
                )
                workflow.activity(
                    selected,
                    "Audit consent was interrupted; no audit is running.",
                    status="INTERRUPTED",
                )
            raise
        except (OSError, RuntimeError, ValueError, MCPError) as exc:
            logger.warning(_LOG_AUDIT_CONSENT_UNAVAILABLE, exc, exc_info=True)
            return _record_audit_result(
                selected,
                {
                    "status": "CONSENT_UNAVAILABLE",
                    "reason": str(exc),
                    "message": "No audit started. Ask the human for audit consent before retrying.",
                },
            )
    pending = await asyncio.to_thread(selected.begin_software_audit)
    if not pending.pop("created"):
        return _deliver_compact_audit(selected, pending)
    return await asyncio.to_thread(_software_audit_result, selected, "generate_report")


async def _offer_audit_choices(
    ctx: Context, selected: Engine
) -> dict[str, Any] | InputRequiredResult:
    """Offer only select-fixes or exit after the current report passed coverage checks."""
    state = selected.state
    try:
        choice = await _ask_software_audit_choice(ctx, selected)
        if isinstance(choice, InputRequiredResult):
            return choice
        if selected.state is not state:
            logger.warning(_LOG_STALE_AUDIT_RESPONSE)
            return {
                "status": "CHOICE_UNAVAILABLE",
                "reason": "The software-audit choice belonged to a previous run. No action was authorized for the current run.",
            }
        if choice is not None:
            return await _apply_human_audit_choice(ctx, selected, choice)
        result = {
            "status": "CHOICE_REQUIRED",
            "choices": choice_labels(),
            "message": (
                "The report is complete. Select fixes or exit on the human form. "
                "A tool argument cannot make that choice."
            ),
        }
    except asyncio.CancelledError:
        if selected.state is state:
            await asyncio.shield(
                asyncio.to_thread(
                    _record_audit_result,
                    selected,
                    {
                        "status": "CHOICE_UNAVAILABLE",
                        "choices": choice_labels(),
                        "reason": "The host interrupted the software-audit choice. No audit action was authorized.",
                    },
                )
            )
        raise
    except (OSError, RuntimeError, ValueError, MCPError) as exc:
        logger.warning(_LOG_AUDIT_CHOICE_NOT_COLLECTED, exc, exc_info=True)
        result = {
            "status": "CHOICE_UNAVAILABLE",
            "choices": choice_labels(),
            "reason": str(exc),
            "message": (
                "No code was changed. This host could not show the human form, so "
                "nothing was authorized. Do not send choice or selected_ids."
            ),
        }
    return await asyncio.to_thread(_record_audit_result, selected, result)


_AUDIT_PROMPT_ALREADY_DELIVERED = (
    "The audit prompt and file inventory were already delivered. "
    "Do not request or reread them. Continue with next_files from the audit handoff. "
    "Only after context loss call "
    "get_run_status(repo_root=..., include_audit_details=True)."
)
_AUDIT_PROMPT_PENDING = (
    "The audit prompt and file inventory have not been delivered yet. "
    "Call choose_software_audit_action with repo_root only to receive them once. "
    "Do not use include_audit_details for that first copy."
)
_AUDIT_DETAILS_AFTER_LOSS = (
    "Omitted to save tokens. Only after context loss call "
    "get_run_status(repo_root=..., include_audit_details=True)."
)
_REREAD_SAVED_PROMPT = (
    "Do not request audit_prompt again. Apply its sections from context; do not "
    "copy them into the reply. Do not read the output_path draft"
)
_FOLLOW_INCLUDED_PROMPT = (
    "Follow the audit_prompt included in this response. Apply its sections from "
    "context; do not copy them into the reply or request it again. Do not read "
    "the output_path draft"
)
_AUDIT_SOURCE_LINE_SEPARATOR = "|"
_AUDIT_PREFLIGHT_KEY = "generation_preflight_done"
_AUDIT_REQUEST_HANDOFF = (
    "Audit is already approved. Call next_tool with repo_root only now; "
    "follow its handoff instead of calling a report tool again."
)
_AUDIT_START_PREFLIGHT = (
    "Continue now with generation_preflight, then call next_tool with the same "
    "repo_root and the preflight result in progress; do not end the turn or "
    "call a report tool before review is complete."
)
_AUDIT_REVIEW_CONTRACT = (
    "- Candidate note: reachable path, input and one caller (path:line or line N). "
    'High-risk deep-review "none": cite a real ruling-out line in rejected_leads.'
)
_AUDIT_PREFLIGHT_REQUIRED = (
    "- Before source review, use generator_sources (<line>|<code>); read only "
    "read_generator_locally paths in bounded sections. No duplicate reads or tree walk.\n"
    "- Review guidance_files and primary-stack official documentation; submit "
    "progress.review_context as specified in audit_prompt, including unavailable-page limitations.\n"
    "- Call choose_software_audit_action with progress.generation_preflight_done=true "
    "and all generated outputs in progress.generated_exclusions.\n"
    "- Next: next_sources excludes generated code; reuse_sources names already sent files."
)
_LOG_AUDIT_SOURCES_UNREADABLE = (
    "Audit batch could not read %d inventory file(s) under %s as UTF-8; "
    "the host reads them: %s"
)
_AUDIT_HANDOFF_ACTION = (
    "- Continue read-only now; do not end the turn or ask the developer to continue.\n"
    "- Review next_files from next_sources (<line>|<code>) where supplied; do not read those paths again. "
    "Open outside callers/templates/tests/contracts when needed. Reopen files a new caller depends on; "
    "replace the receipt with revised risk for security/failure decisions.\n"
    + _AUDIT_REVIEW_CONTRACT
    + " Cite source for rejected high-risk deep-review leads.\n"
    "- Submit progress.message and one receipt per file in one call: path, assessment, checklist, "
    'risk ("high" or "standard"), rejected_leads (one string), and phases. '
    "Checklist keys are not phases. Complete phases only with receipts naming them or a not_applicable_phases reason.\n"
    "- {reread}.\n"
    "- After context loss, recover via get_run_status(include_audit_details=True) "
    "and request the current batch with choose_software_audit_action(repo_root only)."
)
_AUDIT_ROUTINE_ACTION = "Continue now; do not end the turn. Review next_files under the saved audit rules; submit receipts via next_tool."
_AUDIT_REPORT_ACTION = (
    "Finish remaining_phases per audit_prompt. Write output_path once using candidate_notes, "
    "rejected_leads and report_guide (or the audit prompt's report rules). Do not read the draft. "
    "Call next_tool with the same repo_root and report_ready=True."
)
_AUDIT_RECEIPTS_REJECTED = (
    "Accepted receipts are saved. Correct and resend only rejected receipts or phases "
    "using context. Never retry unchanged, reread supplied source or restart. "
    "If you cannot correct the evidence, report the blocker."
)
_LOG_AUDIT_RECEIPTS_REJECTED = (
    "Software audit coverage rejected %d receipt(s) or phase(s) and saved %d: %s"
)
_INVALID_AUDIT_PROGRESS = "Invalid audit progress: {}"
# Prompt sections the host needs to write the report from candidate_notes.
_AUDIT_REPORT_GUIDE_START = "## Severity"
_AUDIT_REPORT_GUIDE_END = "## Guidelines for the auditor"


_REPORT_NOTES_ALREADY_SENT = (
    "Use the report_guide, candidate_notes, and rejected_leads already in context; "
    "they were sent earlier and have not changed. Only after context loss call "
    "get_run_status(repo_root=..., include_audit_details=True)."
)


async def _wait_for_audit_handoff(selected: Engine) -> None:
    """Keep an active host request attached until owned native work hands back control."""
    state = selected.state
    while True:
        tasks = {
            task
            for task in (
                _desktop_fix_selection_tasks.get(state.fix_selection.get("request_id")),
                _desktop_approval_tasks.get(
                    state.false_positive_approval_form.get("request_id")
                ),
                _desktop_audit_tasks.get(state.software_audit.get("request_id")),
            )
            if task is not None
            and task is not asyncio.current_task()
            and not task.done()
        }
        if not tasks:
            return
        done, _ = await asyncio.wait(tasks, timeout=_BACKGROUND_HEARTBEAT_SECONDS)
        for task in done:
            task.result()
        if selected.state is not state:
            raise RuntimeError(_RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN)
        if not done:
            sink = progress_sink.get()
            if sink is not None:
                sink(
                    "Waiting for owned background work/human approval; the host AI will receive the audit handoff when it finishes."
                )
        # Done callbacks normally release these entries on the next loop iteration.
        await asyncio.sleep(0)


def _selected_source_ids(selection: dict) -> list[str]:
    """Separate human-approved host code work from server-owned package/config edits."""
    identities = selection.get("approved_findings") or {}
    return [
        item
        for item in selection.get("selected_ids", [])
        if item in identities
        and not any(
            key in identities[item] for key in ("package_update", "config_edit")
        )
    ]


def _workflow_source_ids(selection: dict) -> list[str]:
    """Include configuration code fixes in job five, never package updates."""
    identities = selection.get("approved_findings") or {}
    return [
        item
        for item in selection.get("selected_ids", [])
        if item in identities and "package_update" not in identities[item]
    ]


def _selected_source_handoff(selected: Engine) -> dict[str, Any] | None:
    """Do not lose human-selected source fixes when a mixed package batch ends."""
    selection = selected.state.fix_selection
    ids = (
        _workflow_source_ids(selection)
        if selected.state.workflow
        else _selected_source_ids(selection)
    )
    ids = [
        item
        for item in ids
        if f"gitlab:{item}" not in selected.state.workflow.get("code_results", {})
    ]
    if not ids or selection.get("status") != "APPROVED":
        return None
    result = {
        "status": "SOURCE_FIXES_REQUIRED",
        "selected_ids": ids,
        "findings": [
            {
                key: deepcopy(item[key])
                for key in _SOURCE_HANDOFF_FINDING_KEYS
                if key in item
            }
            for item in selected.state.findings
            if item["id"] in ids
        ],
        "message": _SOURCE_FIX_HANDOFF_MESSAGE,
    }
    guardrails = discover_project_guardrails(
        selected.repo_root, candidate_targets(result["findings"])
    )
    if "status" in guardrails:
        return guardrails
    if guardrails:
        result["project_guardrails"] = guardrails
    _editor_progress(
        selected.repo_root,
        "gitlab-source-fixes",
        "Selected GitLab source fixes",
        result["message"],
        status="WAITING_FOR_AI",
    )
    return result


def _human_form_required() -> dict[str, str]:
    """Refuse a host argument that would otherwise act as human consent."""
    return {
        "status": "HUMAN_FORM_REQUIRED",
        "reason": _REASON_AUDIT_ARGUMENTS_ARE_NOT_HUMAN_CONSENT,
    }


async def _apply_human_audit_choice(
    ctx: Context,
    selected: Engine,
    choice: str,
    selected_ids: list[str] | None = None,
) -> dict[str, Any] | InputRequiredResult:
    """Apply a choice a Windows dialog or MCP form already collected."""
    selected_choice = normalize_choice(choice)
    if selected_choice is None:
        return {
            "status": "ERROR",
            "reason": "choice must be generate_report, fix_from_report, or done.",
        }
    if selected_choice != "fix_from_report" or selected_ids is not None:
        if selected_choice == "fix_from_report":
            result = await asyncio.to_thread(
                _software_audit_fix, selected, selected_ids
            )
            return await _finish_empty_audit(ctx, selected, result)
        result = await asyncio.to_thread(
            _software_audit_result, selected, selected_choice
        )
        if selected.state.workflow and result["status"] == "DONE":
            completed = await complete_security_run(ctx, str(selected.repo_root))
            if isinstance(completed, InputRequiredResult):
                return completed
            return completed.structured_content
        return result
    return await _collect_audit_fix_selection(ctx, selected)


async def _collect_audit_fix_selection(
    ctx: Context, selected: Engine
) -> dict[str, Any] | InputRequiredResult:
    """Show the unchecked audit-fix form. A missing form authorizes nothing."""
    prepared = await asyncio.to_thread(_software_audit_fix, selected, None)
    if prepared["status"] != "SELECTION_REQUIRED":
        return await _finish_empty_audit(ctx, selected, prepared)
    if selected.state.workflow and desktop_approval.available():
        return await _open_audit_approval(ctx, selected, "FIX_SELECTION", prepared)
    audit_state = selected.state
    try:
        checked = await _ask_audit_items(ctx, selected, prepared["items"])
        if isinstance(checked, InputRequiredResult):
            return checked
    except (OSError, RuntimeError, ValueError, MCPError) as exc:
        logger.warning(_LOG_AUDIT_ITEMS_NOT_COLLECTED, exc, exc_info=True)
        return prepared
    if checked is None:
        return prepared
    if (
        selected.state is not audit_state
        or selected.state.software_audit.get("output_path") != prepared["report_path"]
    ):
        return {
            "status": "ERROR",
            "reason": "The audit selection belongs to a replaced run. No fixes were authorized.",
        }
    result = await asyncio.to_thread(
        _software_audit_fix,
        selected,
        checked,
        expected_report_hash=prepared["report_hash"],
    )
    return await _finish_empty_audit(ctx, selected, result)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Continue jobs or choose software audit action",
        read_only_hint=False,
        open_world_hint=False,
    )
)
@_with_audit_activity
async def choose_software_audit_action(
    ctx: Context,
    repo_root: str | None = None,
    choice: str | None = None,
    selected_ids: list[str] | None = None,
    report_ready: bool = False,
    progress: dict[str, Any] | None = None,
) -> dict[str, Any] | InputRequiredResult:
    """Await the next job. choice and selected_ids do not consent or authorize fixes."""
    selected = await asyncio.to_thread(_engine_for, repo_root)
    if (
        choice is None
        and selected_ids is None
        and not report_ready
        and progress is None
    ):
        await _wait_for_audit_handoff(selected)
    if progress is None and not report_ready:
        return await _choose_audit_action(
            ctx, selected, choice, selected_ids, report_ready, progress
        )
    if selected._audit_submission_active or selected._workflow_advancing:
        return {
            "status": _STATUS_REMEDIATION_RUNNING,
            "message": _AUDIT_SUBMISSION_BUSY,
        }
    selected._audit_submission_active = True
    try:
        return await _choose_audit_action(
            ctx, selected, choice, selected_ids, report_ready, progress
        )
    finally:
        selected._audit_submission_active = False


_AUDIT_SUBMISSION_BUSY = "Another audit submission for this checkout is still running."


async def _choose_audit_action(
    ctx: Context,
    selected: Engine,
    choice: str | None,
    selected_ids: list[str] | None,
    report_ready: bool,
    progress: dict[str, Any] | None,
) -> dict[str, Any] | InputRequiredResult:
    """Handle one audit submission or a read of the current handoff."""
    blocked = _software_audit_blocked(selected)
    if blocked is not None:
        return blocked
    if selected.state.workflow:
        job = selected.state.workflow["current"]
        if job != JOB_AUDIT:
            if (
                choice is not None
                or selected_ids is not None
                or report_ready
                or progress is not None
            ):
                return workflow.require(selected, JOB_AUDIT) or {"status": "ERROR"}
            result = await complete_security_run(ctx, str(selected.repo_root))
            if isinstance(result, InputRequiredResult):
                return result
            return result.structured_content
    if choice is not None or selected_ids is not None:
        return _human_form_required()
    previous = selected.state.software_audit
    if (
        choice is None
        and selected_ids is None
        and not report_ready
        and progress is None
        and previous.get("status") in {"FIX_FROM_AUDIT_REPORT", "ERROR"}
    ):
        return _deliver_fix_rules(selected, _compact_audit(previous))
    if (
        selected.state.workflow
        and normalize_choice(choice) == "fix_from_report"
        and not previous.get("report_complete")
    ):
        return {
            "status": "AUDIT_REPORT_REQUIRED",
            "message": "Obtain human audit consent, generate the complete report, then select findings. A fix choice cannot authorize a scan.",
        }
    if progress is not None:
        rejected: list[dict] = []
        try:
            details = audit_delivery.validate_audit_progress(progress, rejected)
        except ValidationError as exc:
            reason = _INVALID_AUDIT_PROGRESS.format(
                audit_delivery.progress_validation_reason(exc)
            )
            logger.warning("%s", reason)
            return {"status": "ERROR", "reason": reason}
        reviewed_files, total_files = details.reviewed_files, details.total_files
        if (
            report_ready
            or choice is not None
            or selected_ids is not None
            or not previous.get("output_path")
            or previous.get("status")
            not in {"GENERATE_AUDIT_REPORT", "AUDIT_IN_PROGRESS", "AUDIT_INCOMPLETE"}
            or not details.message.strip()
            or (reviewed_files is None) != (total_files is None)
            or (
                reviewed_files is not None
                and total_files is not None
                and total_files < reviewed_files
            )
        ):
            return {
                "status": "ERROR",
                "reason": "Audit progress requires an active scan, a message, and valid paired file counts; do not combine it with a choice or report_ready.",
            }
        schema_rejections = len(rejected)
        try:
            coverage = await asyncio.to_thread(
                record_audit_coverage,
                selected.repo_root,
                previous.get("coverage") or audit_inventory(selected.repo_root),
                [item.model_dump() for item in details.files],
                details.completed_phases,
                generated_exclusions=[
                    item.model_dump() for item in details.generated_exclusions
                ],
                not_applicable_phases=details.not_applicable_phases,
                rejected=rejected,
            )
        except (OSError, ValueError) as exc:
            log_unexpected(exc, "software audit coverage")
            return {"status": "ERROR", "reason": str(exc)}
        if details.review_context is not None:
            try:
                coverage[audit_delivery._REVIEW_CONTEXT] = await asyncio.to_thread(
                    audit_delivery.record_review_context,
                    selected.repo_root,
                    coverage,
                    details.review_context,
                )
            except (OSError, ValueError) as exc:
                log_unexpected(exc, audit_delivery._CONTEXT_OPERATION)
                return {"status": _STATUS_ERROR, "reason": str(exc)}
        if details.generation_preflight_done and coverage.get(
            audit_delivery._REVIEW_CONTEXT_REQUIRED
        ):
            try:
                context_current = await asyncio.to_thread(
                    audit_delivery.review_context_current, selected.repo_root, coverage
                )
            except OSError as exc:
                log_unexpected(exc, audit_delivery._CONTEXT_VALIDATION_OPERATION)
                return {"status": _STATUS_ERROR, "reason": str(exc)}
            if not context_current:
                return {
                    "status": _STATUS_ERROR,
                    "reason": audit_delivery._CONTEXT_CHANGED
                    if coverage.get(audit_delivery._REVIEW_CONTEXT)
                    else audit_delivery._CONTEXT_MISSING,
                    "guidance_files": coverage["guidance_files"],
                }
        if details.generation_preflight_done:
            coverage[_AUDIT_PREFLIGHT_KEY] = True
        if coverage["files"]:
            reviewed_files, total_files = (
                len(coverage["reviews"]),
                len(coverage["files"]),
            )
        progress = {
            "message": " ".join(details.message.split())[:_MAX_DETAIL_MESSAGE],
            "reviewed_files": reviewed_files,
            "total_files": total_files,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        result = await asyncio.to_thread(
            _record_audit_result,
            selected,
            {
                **previous,
                "status": "AUDIT_IN_PROGRESS",
                "progress": progress,
                "coverage": coverage,
            },
        )
        _publish_audit_progress(result)
        if rejected:
            logger.warning(
                _LOG_AUDIT_RECEIPTS_REJECTED,
                len(rejected),
                len(details.files)
                - sum("path" in item for item in rejected[schema_rejections:]),
                "; ".join(item["reason"] for item in rejected),
            )
            return _first_prompt_delivery(
                selected,
                {
                    "status": "ERROR",
                    "reason": "; ".join(item["reason"] for item in rejected),
                    "rejected_receipts": rejected,
                    "progress": progress,
                    "message": _AUDIT_RECEIPTS_REJECTED,
                },
            )
        return _first_prompt_delivery(
            selected,
            audit_delivery.remember_audit_sources(
                selected,
                await asyncio.to_thread(
                    _audit_review_handoff,
                    selected.repo_root,
                    {key: result[key] for key in ("status", "output_path", "progress")},
                    coverage,
                    routine=bool(
                        (previous.get("coverage") or {}).get(_AUDIT_PREFLIGHT_KEY)
                    )
                    and not _prompt_pending(selected.state.software_audit),
                    audit_prompt=previous.get("audit_prompt"),
                ),
                allow_reuse=bool(details.files)
                or bool(details.generation_preflight_done),
            ),
        )
    if report_ready:
        if (
            choice is not None
            or selected_ids is not None
            or not previous.get("output_path")
            or previous.get("status")
            not in {
                "GENERATE_AUDIT_REPORT",
                "AUDIT_IN_PROGRESS",
                "ITEMS_REQUIRED",
                "ERROR",
                "AUDIT_INCOMPLETE",
            }
        ):
            return {
                "status": "ERROR",
                "reason": "report_ready requires a pending generated report; it cannot authorize selected_ids or another choice.",
            }
        report = Path(previous["output_path"])
        if not await asyncio.to_thread(report.is_file):
            return {
                "status": "ERROR",
                "reason": f"Write the requested report before report_ready: {report}",
            }
        coverage = previous.get("coverage") or await asyncio.to_thread(
            audit_inventory, selected.repo_root
        )
        if coverage.get(audit_delivery._REVIEW_CONTEXT_REQUIRED):
            try:
                context_current = await asyncio.to_thread(
                    audit_delivery.review_context_current, selected.repo_root, coverage
                )
            except OSError as exc:
                log_unexpected(exc, audit_delivery._CONTEXT_VALIDATION_OPERATION)
                return {"status": _STATUS_ERROR, "reason": str(exc)}
            if not context_current:
                return {
                    "status": _STATUS_ERROR,
                    "reason": audit_delivery._CONTEXT_CHANGED
                    if coverage.get(audit_delivery._REVIEW_CONTEXT)
                    else audit_delivery._CONTEXT_MISSING,
                    "guidance_files": (
                        await asyncio.to_thread(audit_inventory, selected.repo_root)
                    )["guidance_files"],
                    "next_tool": "choose_software_audit_action",
                }
        gaps = await asyncio.to_thread(
            audit_coverage_gaps, selected.repo_root, coverage
        )
        if gaps["remaining_files"] or gaps["remaining_phases"] or gaps["truncated"]:
            incomplete = await asyncio.to_thread(
                _record_audit_result,
                selected,
                {
                    "status": "AUDIT_INCOMPLETE",
                    "choice": "generate_report",
                    "coverage_gaps": gaps,
                    "message": "Continue the read-only audit: review every remaining file and phase, refresh changed-file receipts, and update the report before report_ready. Do not add speculative findings to fill a quota.",
                },
            )
            return _first_prompt_delivery(
                selected,
                audit_delivery.remember_audit_sources(
                    selected,
                    await asyncio.to_thread(
                        _audit_review_handoff,
                        selected.repo_root,
                        incomplete,
                        coverage,
                        audit_prompt=previous.get("audit_prompt"),
                    ),
                    allow_reuse=False,
                ),
            )
        result = await asyncio.to_thread(_audit_fix_from_report, report, None)
        if result["status"] in {"ERROR", "ITEMS_REQUIRED"}:
            return await asyncio.to_thread(_record_audit_result, selected, result)
        format_issues = await asyncio.to_thread(_report_format_issues, report)
        if format_issues and not previous.get("format_checked"):
            # One restructuring request only; a second report_ready proceeds.
            return await asyncio.to_thread(
                _record_audit_result,
                selected,
                {
                    "status": "ITEMS_REQUIRED",
                    "choice": "generate_report",
                    "report_path": str(report),
                    "format_checked": True,
                    "format_issues": format_issues,
                    "message": _AUDIT_FORMAT_REQUIRED,
                },
            )
        await asyncio.to_thread(append_coverage_appendix, report, coverage)
        await asyncio.to_thread(
            _record_audit_result,
            selected,
            {
                "status": "AUDIT_REPORT_GENERATED",
                "choice": None,
                "report_path": str(report),
                "report_complete": True,
                "format_issues": format_issues,
            },
        )
        if selected.state.workflow:
            return await _collect_audit_fix_selection(ctx, selected)
        return await _offer_audit_choices(ctx, selected)
    elif previous.get("status") in {
        "GENERATE_AUDIT_REPORT",
        "AUDIT_IN_PROGRESS",
        "AUDIT_INCOMPLETE",
    } and (choice is None or normalize_choice(choice) == previous.get("choice")):
        return _first_prompt_delivery(
            selected,
            audit_delivery.remember_audit_sources(
                selected,
                await asyncio.to_thread(
                    _audit_review_handoff,
                    selected.repo_root,
                    previous,
                    previous.get("coverage") or {},
                    routine=not _prompt_pending(previous),
                    audit_prompt=previous.get("audit_prompt"),
                ),
                allow_reuse=False,
            ),
        )
    previous = selected.state.software_audit
    if selected.state.workflow and not previous:
        return await _offer_software_audit(ctx, selected)
    if previous and previous.get("choice") != "fix_from_report":
        return _compact_audit(previous)
    if not previous:
        source_work = _selected_source_handoff(selected)
        if source_work is not None:
            return source_work
        return await _offer_software_audit(ctx, selected)
    return await _collect_audit_fix_selection(ctx, selected)


async def _finish_empty_audit(
    ctx: Context, selected: Engine, result: dict, *, deliver: bool = True
) -> dict | InputRequiredResult:
    """Skipping audit fixes still produces the final unresolved report."""
    if selected.state.workflow and result["status"] in {"NONE_SELECTED", "NO_FINDINGS"}:
        completed = await complete_security_run(ctx, str(selected.repo_root))
        if isinstance(completed, InputRequiredResult):
            return completed
        return completed.structured_content
    return _deliver_fix_rules(selected, result) if deliver else result


def _publish_audit_progress(result: dict[str, Any]) -> None:
    """Label actual reviewed-file counts separately from the unfinished audit."""
    progress = result.get("progress") or {}
    completed, total = progress.get("reviewed_files"), progress.get("total_files")
    counts = (
        f"{completed}/{total} planned files reviewed"
        if total is not None
        else "file total unknown"
    )
    text = f"Software audit | {counts} | {progress.get('message') or result['status']} | report/selection still pending"
    logger.info("%s", text)
    sink = progress_sink.get()
    if sink is not None:
        sink(text)


_FINAL_SUMMARY_MARKDOWN = "final_summary_markdown"
_WORKFLOW_RECEIPT_OMISSIONS = {
    "package_selection": frozenset({"approved_findings"}),
    "false_positive_result": frozenset({"excluded"}),
    "final_result": frozenset({_FINAL_SUMMARY_MARKDOWN}),
}
_STATUS_FIX_SELECTION_OMISSIONS = frozenset(
    {"approved_findings", "package_review_request"}
)
_ACTIVE_BACKGROUND_STATUS = frozenset(
    {"RUNNING", "WAITING_FOR_HUMAN", "WAITING_FOR_AI"}
)
_PACKAGE_EXECUTION_PREVIEW_LIMIT = 5


def _package_execution_preview(execution: dict[str, Any]) -> dict[str, Any]:
    """Keep live state and the latest outcomes; earlier rows stay in run state."""
    results = execution.get("results") or []
    return {
        **execution,
        "results": results[-_PACKAGE_EXECUTION_PREVIEW_LIMIT:],
        "result_count": len(results),
    }


def _status_fix_selection(selection: dict[str, Any]) -> dict[str, Any]:
    """Keep actionable selection state without copying review or approval evidence."""
    result = {
        key: value
        for key, value in selection.items()
        if key not in _STATUS_FIX_SELECTION_OMISSIONS
    }
    if "package_execution" in result:
        result["package_execution"] = _package_execution_preview(
            result["package_execution"]
        )
    return result


def _compact_workflow(receipt: dict[str, Any]) -> dict[str, Any]:
    """Keep live jobs and outcomes without resending saved review evidence."""
    compact = {
        key: deepcopy(value)
        for key, value in receipt.items()
        if key != "package_reviews" and key not in _WORKFLOW_RECEIPT_OMISSIONS
    }
    if "package_reviews" in receipt:
        compact["package_review_count"] = len(receipt["package_reviews"])
    for name, omitted in _WORKFLOW_RECEIPT_OMISSIONS.items():
        if name in receipt:
            compact[name] = {
                key: deepcopy(value)
                for key, value in receipt[name].items()
                if key not in omitted
            }
    return compact


def _recovered_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Return the prompt and inventory after context loss, without every receipt.

    Receipts are already validated and saved; the report is written from
    candidate_notes, and the next handoff names the files still to review.
    """
    recovered = deepcopy(audit)
    coverage = recovered.get("coverage")
    if isinstance(coverage, dict) and "reviews" in coverage:
        notes = audit_candidate_notes(coverage)
        rejected = audit_rejected_leads(coverage)
        coverage["reviewed_file_count"] = len(coverage.pop("reviews"))
        coverage["candidate_notes"] = notes
        coverage["rejected_leads"] = rejected
    return recovered


def _live_run_status(
    selected: Engine, *, include_audit_details: bool = False
) -> dict[str, Any]:
    """Return live activity without waiting behind long engine mutations."""
    state = selected.state
    saved_audit = state.software_audit
    audit = (
        _recovered_audit(saved_audit)
        if include_audit_details
        else _compact_audit(saved_audit)
    )
    audit_status = (
        {
            **audit_delivery.audit_resume_route(saved_audit),
            "unresolved_gitlab": unresolved_preview(state),
        }
        if state.workflow.get("current") == JOB_AUDIT
        else {}
    )
    background = _background_for(selected)
    if any(item["status"] in _ACTIVE_BACKGROUND_STATUS for item in background):
        execution = state.fix_selection.get("package_execution") or {}
        return {
            **audit_status,
            "status": "BACKGROUND_ACTIVE",
            "server_version": __version__,
            "repo_root": str(selected.repo_root),
            "background_tasks": background,
            "software_audit": audit,
            "workflow": deepcopy(state.workflow)
            if include_audit_details
            else _compact_workflow(state.workflow),
            "package_execution": _package_execution_preview(
                {"status": execution.get("status"), "results": execution.get("results")}
            ),
            "message": "Live activity snapshot; the engine is still working or waiting. Completed steps are not a successful-validation claim.",
        }
    result = selected.get_run_status()
    result["fix_selection"] = _status_fix_selection(result["fix_selection"])
    if "package_review_request" in state.fix_selection:
        result.update(
            next_tool=_NATIVE_SELECTION_HANDOFF_TOOL, repo_root=str(selected.repo_root)
        )
    elif state.workflow.get("current") == JOB_PACKAGES and not state.workflow.get(
        "final_result"
    ):
        result.update(
            next_tool=_NATIVE_SELECTION_HANDOFF_TOOL
            if state.fix_selection
            else _TOOL_SELECT_SECURITY_FIXES,
            repo_root=str(selected.repo_root),
        )
    elif state.workflow.get("current") in {
        JOB_FALSE_POSITIVES,
        JOB_SOURCE,
    } and not state.workflow.get("final_result"):
        result.update(
            next_tool=_NATIVE_SELECTION_HANDOFF_TOOL,
            repo_root=str(selected.repo_root),
            message=_NATIVE_SELECTION_HANDOFF_MESSAGE,
        )
    if not include_audit_details:
        result["workflow"] = _compact_workflow(selected.state.workflow)
    return {
        **result,
        **audit_status,
        "software_audit": audit,
        "background_tasks": background,
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get run status", read_only_hint=True, open_world_hint=False
    )
)
def get_run_status(
    repo_root: str | None = None,
    include_audit_details: bool = False,
    previous_revision: str | None = None,
) -> dict[str, Any]:
    """Return run status; reuse its revision to skip unchanged detail. Request audit details only for recovery."""
    result = _run(
        "get_run_status",
        repo_root=repo_root,
        include_audit_details=include_audit_details,
    )
    if "server_version" not in result:
        return result
    revision = hashlib.sha256(
        json.dumps(
            result, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    if revision == previous_revision:
        return {"status": _STATUS_UNCHANGED, "status_revision": revision}
    return {**result, "status_revision": revision}


_EDITOR_DIRECTORY_THREAD = "editor-directory"
_LOG_SERVER_INTERRUPTED = (
    "Server stopped by SIGTERM or Ctrl+C; closing engines, windows and the console"
)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Resolve interrupted run",
        read_only_hint=False,
        destructive_hint=True,
        open_world_hint=False,
    )
)
def resolve_interrupted_run(
    action: Literal["continue", "abort"], repo_root: str | None = None
) -> dict[str, Any]:
    """Apply the user's continue/abort answer to PRIOR_RUN_INTERRUPTED."""
    try:
        return _resolve_recovery(repo_root, action)
    except Exception as exc:
        logger.exception(_LOG_TOOL_FAILED, "resolve_interrupted_run")
        return {
            "status": "ERROR",
            "stage": "resolve_interrupted_run",
            "error": str(exc),
            "server_cwd": os.getcwd(),
        }


def _prepare_editor_host() -> None:
    """Leave the editor install folder, then install the model-usage hook.

    Neither step installs the progress extension or delays the MCP handshake.
    """
    leave_owning_editor_directory()
    from gitlab_security_mcp.progress.model_usage import (
        install_model_usage_hooks_for_this_process,
    )

    install_model_usage_hooks_for_this_process()


def main() -> None:
    """Serve MCP tools over stdio until the client disconnects."""
    _install_host_logging()
    logger.info(_LOG_SERVING_STDIO, __version__)
    # Leave the editor install folder without delaying the MCP handshake.
    # The Windows installer installs the progress extension.
    threading.Thread(
        target=_prepare_editor_host,
        name=_EDITOR_DIRECTORY_THREAD,
        daemon=True,
    ).start()
    # Ask about a run the last IDE session left unfinished, without blocking MCP.
    threading.Thread(
        target=_offer_recovery_window,
        name=_RECOVERY_THREAD,
        daemon=True,
    ).start()
    # MCP has no shutdown message. A stdio client closes stdin, then sends
    # SIGTERM; run the same cleanup as Ctrl+C instead of dying mid-write. On
    # Windows termination cannot be caught, so the server-lifetime job object
    # ends helper windows and children instead.
    previous_sigterm = None
    if (
        os.name != _WINDOWS_OS_NAME
        and threading.current_thread() is threading.main_thread()
    ):
        previous_sigterm = signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        mcp.run(transport="stdio")
    except KeyboardInterrupt:
        logger.info(_LOG_SERVER_INTERRUPTED)
    finally:
        try:
            _close_server_resources()
        finally:
            if previous_sigterm is not None:
                signal.signal(signal.SIGTERM, previous_sigterm)


if __name__ == "__main__":
    main()
