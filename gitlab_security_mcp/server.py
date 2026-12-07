"""MCP tools for the local GitLab security remediation workflow."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import zipfile
from collections import deque
from collections.abc import AsyncGenerator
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
from pydantic import BaseModel, Field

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
    candidate_targets,
    discover_project_guardrails,
    require_project_guardrails,
)
from gitlab_security_mcp.review.source_findings import (
    _CITED_WINDOW_BODY,
    _CITED_WINDOW_INSTRUCTION,
    SourceEvidence,
    SourceReview,
    cited_lines,
)
from gitlab_security_mcp.state import REPORT_GENERATED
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
_RAISE_IS_NOT_A_SELECTED_FIX_OR_LACKS_ITS = (
    "{} is not a selected fix or lacks its outcome reason."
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
    "Implement only these human-selected GitLab source fixes. Leave unchecked "
    "issues unchanged. Before editing production code, read and follow any "
    "existing AI guardrail files in the target checkout that apply to the "
    "files you will change (for example AGENTS.md, .github/copilot-instructions.md, "
    "and .cursor/rules). Reuse rules already read for this checkout. "
    "Reuse the source and review already returned by "
    "verify_security_finding; open callers or changed code when needed. Report "
    "the current finding with complete_security_run(progress={id,message}). Call "
    "complete_security_run(code_results=[{id,status:fixed|failed,reason}]) "
    "for every selected host fix. Leave validation empty: the server runs and "
    "records the production build even if a host supplies validation text. "
    "Do not run that build or paste its log. For an applied container-package recipe update, "
    "use status=applied_unverified and describe recipe validation; never build "
    "an image locally. This offers audit "
    "consent, not an automatic scan. Do not commit or push."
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
Local-only GitLab security remediation. One checkout per run. Pass the same
absolute repo_root when more than one checkout is active. ${workspaceFolder}
is not a path. Do not construct a separate Engine or resume from saved JSON.
If any tool returns PRIOR_RUN_INTERRUPTED, a run was cut off when the IDE
closed or crashed: ask the user once whether to continue or abort it, then call
resolve_interrupted_run with that answer. After RUN_RESUMED call its next_tool;
after PRIOR_RUN_ABORTED the user can start a new run.
Follow each tool result's next_tool. When next_tool is present it is one
registered tool. When it is absent, do the work named by that result's status
and message.
Do not start a later job before it, combine package and source selections, or
overlap jobs. Source-fix code_results leave validation empty. The server runs
the production build and records it. Do not run that build or paste its log.
A container-package recipe update uses status=applied_unverified and describes
recipe validation. Failed attempts need
the real blocker. Empty validation is only for that source job.
A fixed audit item's code_results include validation: the check that failed
before the change and passed after it. Do not leave that validation empty, and
do not substitute the source-job production build. Send the current item or
stage via progress.message.
The final handoff displays the unresolved-remediation Markdown, including
package current/target versions, blockers, and unsuccessful code attempts.
For SQE diagnostics, share the generated log_archive.path if archived, not
a ZIP of the checkout's .security-mcp folder.
A precheck, branch,
or execution blocker stops edits, not reporting. A package with no safe release
stays unresolved; continue other findings, save reports, and offer the audit.
Each tool description is the procedure for that step.
Call verify_security_finding only for ids a FINDING_REVIEW_REQUIRED result
   lists; the server verifies package findings itself. That list does not include
   the cited lines. verify_security_finding returns the cited line and a
   surrounding window, not the whole file. Open the cited file when the caller,
   the rest of the enclosing function, or the input is outside that window.
   A false-positive reason is at most
   2 everyday sentences about why the warning does not apply.
For every npm, NuGet (.NET 10), or Maven/Gradle Java package fix, call
   select_package_version to read the public stable-release catalog, then again
   with documented support/runtime exclusions. Choose the latest supported stable
   release compatible with the actual project runtime, including major upgrades.
   The advisory's minimum fix is not the final target. Never skip a newer release
   merely to minimize the version bump. Flag all paid releases for user
   investigation; never automatically upgrade to paid terms. Unverified licensing
   is allowed only with an explicit warning; configured corporate policy may be stricter.
   Do not assume an ESM package is incompatible with a CommonJS caller solely
   from its module format or declared version range. Check the project's actual
   Node runtimes, module-loading support and synchronous module graph, and review
   the real production, test and installed dependency callers and APIs. Block
   a target when the evidence shows incompatibility or does not establish safety.
   Then call select_security_fixes with package_reviews keyed by finding ID: one
   qualification review (schema below), including ecosystem, package, and target,
   for every proposed package update. It
   opens the unchecked selection form only when every review is present. If
   select_security_fixes returns PROJECT_GUARDRAILS_REQUIRED, read the listed
   checkout rules first and resend with project_guardrails_receipt; keep that
   receipt on subsequent retries for the same selection. Build
   the reviews from the selected plans; do not call with an empty batch to get
   a checklist. For transitive npm major upgrades, cite the actual installed
   dependency callers under this checkout's node_modules, not copies extracted
   elsewhere. On retry, submit only the requested findings. Do not
   just read manager_documentation: include every returned URL in
   documentation.sources and explain the update strategy in documentation.summary.
   Do not call qualify_package_update before the human selects; it is refused until then.
   After the human selects, the Windows form qualifies, applies, and validates
   the selected updates itself. Do not call qualify_package_update,
   apply_minimal_fix, or run_validation_matrix for that batch. When the result
   hands off manual package editing, call qualify_package_update once for each
   selected finding, apply_minimal_fix for each selected eligible fix with no
   build between package edits, and run_validation_matrix once for that batch.
   generate_aaa_test applies only to a selected supported base-image change in
   the source/config job. Do not invent evidence or approval.
   Release review schema: target:<exact reviewed eligible version or null if none>,
   supported:true,runtime_compatible:true (honest values when target is null),
   sources:[official
   HTTPS URLs],assessment,excluded_releases:[{version,reason:unsupported|
   runtime_incompatible|paid,sources:[official HTTPS URLs],assessment}].
   Qualification review schema: ecosystem,package,target,documentation
   {complete:true,sources,summary},compatible:true,
   compatible_without_code_changes:true,api_changes,frameworks
   [{name,version,source_url,assessment}],source_fixes:[].
   Without corporate policy, license:{expression,sources,
   commercial_use_permitted:true,no_license_fees:true,obligations,assessment};
   obligations and assessment must each be a nonempty evidence string, not a list.
   Explicit null permits unknown license permissions/fees with warnings; false blocks.
   For proposed major_upgrade=true also provide major_upgrade:
   {scan_id:proposed_fix.caller_scan.scan_id,compatible_without_code_changes:true,
   caller_breakages_found:false,migration_sources:[official HTTPS URLs],
   api_comparison,caller_assessment,dependency_assessment,
   reviewed_files:[{path,assessment}]}. Do not send sha256; the server hashes
   each path. Only the standalone qualify_package_update tool may omit ecosystem,
   package, and target; it fills them from the selected plan.
Call complete_security_run after each approved batch, even when every finding
    is blocked or no fix is selected. Source selection follows false-positive
    review. Audit generation needs human consent.
If you cannot complete package review and no selection exists, call
    complete_security_run with defer_package_updates=true. Report the package
    blockers and continue to job 4; reading false-positive candidates does not
    open the human form or finish the run.
If the human accepts the audit, the host scans the checkout; the server does
   not. Follow the audit_prompt from that response, including on later handoffs.
   Generate the complete report before its fixes. Do not reuse a previous run's
   report, skip unreviewed files, or stop before that continuation.
If select_security_fixes returns AWAITING_HUMAN or REMEDIATION_RUNNING, do not
edit or poll. Call choose_software_audit_action with repo_root only: it waits for
the owned background work and returns its audit handoff to this active AI turn.
Follow that result; otherwise a background choice cannot start a host AI scan.
The Windows windows have no review deadline. After the selected package updates
are validated, the server offers separate false-positive approvals. Job 5 can apply selected
documented Dockerfile, nginx, or GitLab CI line fixes. Other source fixes are
host-led. Do not repeat that server-owned work while the handoff waits.
SOURCE_FIXES_REQUIRED returns only human-selected GitLab source findings.
The host AI must implement those scoped code fixes, validate and call
complete_security_run with outcomes before offering the general audit. Never treat a completed
package batch as completion of selected source work.
Do not reopen approved selections or start completion, edits or validation while
selection or server-owned package execution is pending.
Apply all human-approved, qualified package security updates for Node, .NET/C#
and Java, including supported transitive dependency overrides. Retain updates
only after production builds, resolved-version proof and test-free configured
policy checks pass. Never run unit/integration tests for package-only remediation.
If a batch fails, isolate
and revert offending updates while retaining passing updates. Missing tools are not success;
an already-failing baseline requires explicit investigation, not a green claim.
Do not modify source, unit tests, or check scripts, and do not weaken code or
tests, to make an update pass.
For Node, Gradle, and .NET edits, compare the approved versions with the final
manifest, central version docs, resolved versions, and any applicable lockfile.
Keep comments tied to the actual pin: cite the advisory and documented fixed
floor when known, distinguish that floor from the selected target, and remove
unverified carry-forward fix, publication-time, or release-age claims and TODOs.
For an intentional major jump, explain the old and new versions and verify
every consumer matched by the selector, constraint, or central pin. If scope
or caller compatibility cannot be established, leave the update unresolved.
Do not claim tests passed when only a production build ran.
Before drafting a commit or MR summary, read the actual proposed diff against
its base (staged diff for a commit) and reconcile every listed version and file.
If an expected lockfile is absent from that diff, report it as missing rather
than updated; never stage, commit, or publish without authorization.
When the host AI edits pnpm-workspace.yaml, pnpm-lock.yaml or package.json:
  Keep the existing layout, indentation, line endings, comments and unrelated
  content; do not reflow the file. Keep the blank line between overrides and
  allowBuilds when both sections are present. package.json must remain strict
  JSON: no comments or trailing commas. YAML must remain valid for pnpm.
  For a new transitive override needed by one consumer, use its actual
  parent>package selector. Use an unscoped override only after verifying every
  resolved consumer is already on the target major and the target satisfies
  each consumer's declared range. Do not guess parents, versions or ranges;
  when the necessary evidence is unavailable, leave the change unresolved.
  Preserve supported compatibility checks even for scoped overrides. State the
  installed version or versions, target, and each affected consumer's declared
  range in the change summary.
  For a workspace override change, regenerate pnpm-lock.yaml with the project's
  supported pnpm, not by hand. Both files must be part of the same change and,
  if a commit is separately authorized, the same commit. If the lockfile cannot
  be updated, report the blocker rather than claiming it changed. Describe each
  file only in a diff or review thread that actually includes that file.
  Validate changed JSON and YAML and use the project's supported pnpm frozen
  lockfile check. Report unavailable or failed checks; never claim they passed.
  Remove or adjust only an identified target-package restriction that actually
  blocks the approved update. Preserve unrelated overrides, release-age settings
  and minimumReleaseAgeExclude entries. An exclusion permits earlier installs;
  it is not itself a version ceiling. Do not remove the advisory security floor.
  Update existing relevant scoped overrides rather than adding an overlapping
  unscoped pin. Check existing override comments for stale versions or claims,
  and document the security reason and actual caller-compatibility evidence.
  Use the selected version's exact npm registry publication timestamp when
  available; never use the package-wide modified date or an older release's
  timestamp. A timestamp alone does not prove the checkout's age policy passed.
  Check the actual MR-base diff for both the workspace and regenerated lockfile;
  a local file or passing contract test does not establish MR inclusion.
  If the target is proven blocked by minimumReleaseAge, request separate human
  approval before adding an exact package@version exclusion; approval of the
  package update alone does not authorize bypassing the age policy. If approval
  is unavailable or declined, leave that update unresolved. Do not add a blanket
  package exclusion or guess that a release is too young.
  Do not duplicate server-owned work: review its resulting changes and report
  any violation rather than claiming these host instructions enforce them.
For Dockerfile package edits, use a stage-scoped version ARG and reference it
in the quoted package constraint, for example ARG WGET_VERSION=1.25.0 followed by
"wget>=${WGET_VERSION}". Avoid variable collisions and preserve unrelated
instructions. Build arguments can be overridden. Never build container images
locally; a separate image build and scan are needed to verify the result.
For an approved container-package finding with a missing, unpublished,
package-unmatched or version-inconclusive CVE CNA record, preserve the warning,
use GitLab's recommended target when supplied and identify the image's Dockerfile. Apply the approved
recipe update without a local image build. Report status=applied_unverified with
the actual recipe validation; do not claim the vulnerability is resolved until
a separately built image has been checked.
For a non-major update, unknown transitive caller behavior is not a proven
incompatibility. After reading current package/manager docs and license terms,
use review.validation_mode="build_only", compatible=null,
compatible_without_code_changes=null, known_incompatibilities=[] and
compatibility_limitations describing what remains unverified. Keep all normal
documentation, api_changes, frameworks, license and source_fixes=[] evidence.
Disclose the trial before human approval; retain only after production builds
and exact dependency checks pass. This does not verify runtime/test compatibility.
Never use this mode for a known incompatibility, required source changes or a
major upgrade. Assess the exact finding: an unrelated advisory on the same
package may still need code changes and must remain unresolved independently.
Blocked packages are disabled in the form, not selectable promises of an update.
Do not open an approval form during finding verification. Only the human may
select or submit. Do not infer approval, poll AWAITING_HUMAN, or commit, push,
or open a merge request. When a response names a single waiting call as
next_tool (for example after the false-positive window opens), make that one
call and wait for it; it is not polling. Only the human form may dismiss a finding. Unknown
reachability is not a false positive, and a missing CVE does not prove safety.
Do not invent a version, a corporate approval, or a source patch. Missing advisory data does not block a
concrete GitLab package recommendation; failed validation rejects that fix.
Fuzzing needs local reproduction and must not be replayed against the remote
host. Copy final_summary_markdown once. Completed source review is not a
GitLab dismissal. Count a dismissal as confirmed only after independent GitLab
read-back verifies DISMISSED with FALSE_POSITIVE reason. A mutation acknowledgement
alone is not proof; do not retry an uncertain write automatically. Do not change
GitLab project tags, notes, labels or remote branches. The approved vulnerability
dismissal still records its displayed reason in GitLab's vulnerability audit.
On corporate DNS failure, ask the user to connect to VPN
and stop.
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
    """Drop redundant generated titles without mutating SDK-owned validation schemas."""
    if schema is None:
        return None
    compact = deepcopy(schema)
    if compact.get("title") in auto_titles:
        compact.pop("title")
    for name, field in compact.get("properties", {}).items():
        if (
            isinstance(field, dict)
            and field.get("title") == name.replace("_", " ").title()
        ):
            field.pop("title")
    return compact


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
    "The Windows checkbox approval window is open and has no selection timeout. Only "
    "checked human submissions can dismiss findings. Now call "
    'choose_software_audit_action(repo_root="{repo_root}") once, with no other '
    "arguments, and wait for it. That call stays open with heartbeats while the human "
    "answers this window and any window that follows, such as source-fix selection and "
    "software-audit consent. It then returns the next job's work, including the audit "
    "prompt when the human accepts the audit. Do not call other tools, poll, or end "
    "your turn before it returns."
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
    "The report does not follow the prompt's required output format; see format_issues. "
    "Rewrite the same report at output_path into sections 1-9 with the exact titles from "
    "'Output format', and make every source location a Markdown link to the file with "
    "#L<line>. Do not add, drop, or change findings, and do not review files again. Then "
    "call choose_software_audit_action with report_ready=True. This format check runs once."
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
    "Read-only index of findings that need host source review. Descriptions, "
    "solutions, and scanner bodies stay on the server. Dependency, container, "
    "and other scanner findings are counted in server_verified. Dependency ids "
    "are also in package_finding_ids for select_package_version, which verifies "
    "each unassessed dependency on the server. select_security_fixes verifies "
    "remaining findings on the server and names any id it "
    "could not decide. Call verify_security_finding for a host-review id when "
    "requested to load that record."
)
_FINDING_INDEX_LOCATION_KEYS = ("file", "startLine", "endLine", "image")
_UNKNOWN_FINDING_CATEGORY = "unknown"
_CATEGORY_DEPENDENCY_SCANNING = "dependency_scanning"
_TOOL_SELECT_PACKAGE_VERSION = "select_package_version"
_TOOL_SELECT_SECURITY_FIXES = "select_security_fixes"
_TOOL_GENERATE_LOCAL_REPORT = "generate_local_report"
_DECISION_CHANGE_REQUIRED = "CHANGE_REQUIRED"
_SELECTED_PLAN_RECEIPTS = frozenset({"qualifiers", "release_selection"})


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
    finding_id: str, review: dict[str, Any] | None = None, repo_root: str | None = None
) -> dict[str, Any]:
    """Verify an unassessed dependency, then read releases or select a reviewed target before approval."""
    result = _run(_TOOL_SELECT_PACKAGE_VERSION, finding_id, review, repo_root=repo_root)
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
    """Require corporate DNS and clean main or today's exact security branch.

    Pass the absolute application repo_root. On DNS failure, connect to VPN and retry.
    """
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
    """Pull main twice and prepare pnpm projects; failures stop this run.

    Dependency preparation is deferred until an approved update requires it.
    """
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
    """Create today's branch or safely reuse its exact dated name.

    Clean only recognized untracked run artifacts; preserve policies and user files.
    """
    return _run("create_security_branch", repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="List security findings", read_only_hint=True, open_world_hint=True
    )
)
def list_security_findings(
    project_id: str | None = None, repo_root: str | None = None
) -> dict[str, Any]:
    """Job 2: download GitLab findings; infer project from origin. Verify branch-resolution claims locally."""
    return _run(_TOOL_LIST_SECURITY_FINDINGS, project_id, repo_root=repo_root)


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
    """Return a finding decision, evidence and pending-review instructions. Read cited code, callers and inputs. source_review.reason: <=2 everyday sentences, <=400 chars. HOST_REVIEW_REQUIRED is unfinished."""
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
            "next_tool": _TOOL_VERIFY_SECURITY_FINDING,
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
    finding_id: str, review: dict[str, Any], repo_root: str | None = None
) -> dict[str, Any]:
    """Qualify the selected latest target using the workflow schema. Paid terms block; unknown fees warn."""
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
    """Apply a human-selected, fresh qualified plan; resolution needs post-checks.

    Reads cited language/manifest and named CVE/CWE docs.
    """
    return _run("apply_minimal_fix", finding_id, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Generate AAA test",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=False,
    )
)
def generate_aaa_test(finding_id: str, repo_root: str | None = None) -> dict[str, Any]:
    """Add an Arrange-Act-Assert test for a supported human-selected base-image fix."""
    return _run("generate_aaa_test", finding_id, repo_root=repo_root)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run validation matrix",
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=True,
    )
)
def run_validation_matrix(repo_root: str | None = None) -> dict[str, Any]:
    """Validate pending updates with production builds, resolution and test-free policy checks.

    Read isolation_trials/rejected_updates; stop on incomplete recovery or cleanup.
    """
    return _run("run_validation_matrix", repo_root=repo_root)


_desktop_fix_selection_tasks: dict[str, asyncio.Task] = {}
_NATIVE_SELECTION_HANDOFF_TOOL = "choose_software_audit_action"
_DEFER_PACKAGE_UPDATES_GUIDANCE = (
    "If package reviews cannot be completed, call "
    "complete_security_run with defer_package_updates=true and the same repo_root "
    "to leave unapproved updates unresolved and continue to false-positive approval."
)
_NATIVE_SELECTION_HANDOFF_MESSAGE = (
    "Do not end the host AI turn here. Call choose_software_audit_action once "
    "with repo_root only to await the owned native work and collect the live "
    "source/audit handoff. Follow the returned instructions: source fixes and "
    "an approved software audit require the host AI, not the MCP server. "
    "Do not poll, reopen selection, restart MCP, or create another run."
)


# These categories need the host AI's source review; others are decided on the server.
_HOST_REVIEW_CATEGORIES = frozenset(
    {"sast", "secret_detection", "dast", "coverage_fuzzing", "api_fuzzing"}
)
_STATUS_FINDING_REVIEW_REQUIRED = "FINDING_REVIEW_REQUIRED"
_HOST_SOURCE_REVIEW_REASON = (
    f"{_CITED_WINDOW_INSTRUCTION} "
    "Call verify_security_finding with source_review. Do not send sha256; "
    "the server hashes each reviewed path. Write reason in everyday words, "
    "at most 2 sentences and 400 characters: what was flagged and what the "
    "review established. No false-positive conclusion has been recorded."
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
    """Unchecked human GUI: job 3 packages, job 5 source. Read listed checkout rules before submitting project_guardrails_receipt. Use package_reviews[id] for evidence. Collect native results with choose_software_audit_action(repo_root only)."""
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
        return guardrail_blocker
    selected._reviewed_project_guardrails = (targets, guardrails.get("receipt"))
    schema = _checkbox_model("SecurityFixSelection", candidates, _fix_choice_text)
    if native:
        prepared = await asyncio.to_thread(
            selected.prepare_package_updates, candidates, package_reviews or {}
        )
        if prepared["status"] != "READY":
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
        result = await _open_fix_selection(ctx, selected, candidates, schema, prepared)
        return _native_selection_handoff(result, selected)
    pending = (
        snapshot
        if snapshot["status"] == "REQUESTED"
        else await asyncio.to_thread(
            selected.record_fix_selection, candidates, [], "REQUESTED"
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
                    "next_tool": "choose_software_audit_action",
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


def _generate_local_report(repo_root: str | None = None) -> CallToolResult:
    """Write and format the report without recursively invoking human approval."""
    result = _run(_TOOL_GENERATE_LOCAL_REPORT, repo_root=repo_root)
    return CallToolResult(
        content=[
            TextContent(
                text=result.get("final_summary_markdown")
                or (f"Report generation failed: {result.get('error', 'unknown error')}")
            )
        ],
        structuredContent=result,
        isError=result.get("status") == "ERROR",
    )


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
) -> CallToolResult | InputRequiredResult:
    """Advance jobs; defer_package_updates leaves job 3 updates unresolved when no selection exists."""
    selected = await asyncio.to_thread(_engine_for, repo_root)
    if not selected.state.workflow and not defer_package_updates:
        return await _complete_legacy(ctx, repo_root)
    lock = _workflow_locks.setdefault(selected.repo_root, asyncio.Lock())
    async with lock:
        if defer_package_updates and code_results is None and progress is None:
            deferred = await asyncio.to_thread(selected.defer_package_updates)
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
    if isinstance(result, InputRequiredResult):
        return result
    return CallToolResult(
        content=[
            TextContent(
                text=result.get("final_summary_markdown")
                or result.get("message")
                or result.get("reason")
                or result["status"]
            )
        ],
        structuredContent=result,
        isError=result["status"] == "ERROR",
    )


_workflow_locks: dict[Path, asyncio.Lock] = {}
_PACKAGE_DEFERRAL_COMBINED_ERROR = (
    "Do not combine package deferral with code outcomes or progress."
)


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
            if item.id not in ids or not item.reason.strip():
                raise ValueError(
                    _RAISE_IS_NOT_A_SELECTED_FIX_OR_LACKS_ITS.format(item.id)
                )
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
        return {"status": "ERROR", "reason": str(exc)}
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
        if state.workflow.get("final_report"):
            result = deepcopy(state.workflow["final_result"])
            if (result.get("log_archive") or {}).get("status") in {
                "ARCHIVED",
                "NO_LOGS",
            } and not await asyncio.to_thread(run_log_files, selected.repo_root):
                return result
        else:
            await asyncio.to_thread(selected.generate_local_report)
            result = await asyncio.to_thread(
                write_unresolved_report, selected.repo_root, state
            )
            state.workflow["final_report"] = True
            state.workflow["final_result"] = result
            workflow.advance(
                selected,
                message="Final unresolved report is ready; opening Markdown preview.",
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
        try:
            result["log_archive"] = await asyncio.to_thread(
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
                await asyncio.to_thread(
                    archive_run_logs, *archive_args, **archive_kwargs
                )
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
    "A candidate note names the reachable path, the input, and one caller as "
    'path:line or line N. A high-risk "none" in a deep-review category cites '
    "a real line in rejected_leads that rules it out."
)
_AUDIT_PREFLIGHT_REQUIRED = (
    "Source is withheld until the generation preflight is done, so generated code "
    "never enters the prompt. Read generator configuration from generator_sources "
    "(numbered <line>|<code>). Read each read_generator_locally path in bounded "
    "sections. Do not open a file whose text is already there, and do not walk the "
    "tree. Then call choose_software_audit_action with "
    "progress.generation_preflight_done=true and every generated output in "
    "progress.generated_exclusions. The next handoff returns next_sources without "
    "generated files. A file already sent in generator_sources is listed in "
    "reuse_sources instead of being sent again."
)
_LOG_AUDIT_SOURCES_UNREADABLE = (
    "Audit batch could not read %d inventory file(s) under %s as UTF-8; "
    "the host reads them: %s"
)
_AUDIT_HANDOFF_ACTION = (
    "Continue the read-only audit now; do not end the turn or ask the developer to "
    "type continue. Review next_files from next_sources (<line>|<code>) where supplied "
    "and do not read those paths again. Those paths are the next_files whose text "
    "is already in next_sources. Open a caller, template, test, or contract outside "
    "that text when evidence needs it, and reopen a reviewed file when a new caller "
    "depends on it. "
    + _AUDIT_REVIEW_CONTRACT
    + " When a later caller depends on a reviewed file for a security or failure "
    "decision, replace that file's receipt with the revised risk. Submit one "
    "receipt per file in one call, using the audit prompt's checklist, risk, "
    "rejected_leads, and phases. Checklist keys are not phases. "
    "Cite source lines for rejected deep-review leads on high-risk files. "
    "{reread}. The server returns "
    "candidate_notes and report_guide when remaining_file_count is zero. Complete a "
    "phase only with receipts that record it or a not_applicable_phases reason. Then "
    "write output_path once from candidate_notes and report_guide and call "
    "choose_software_audit_action with the same repo_root and report_ready=True. "
    "After context loss, recover the prompt with get_run_status(include_audit_details=True) "
    "and request the current batch with choose_software_audit_action(repo_root only)."
)
# Sent after each accepted receipt batch; the full action above arrives on the
# first source batch, every resume, and the final handoff.
_AUDIT_ROUTINE_ACTION = (
    "Continue now; do not end the turn. Review next_files under the audit rules and use next_tool "
    "to submit all batch receipts together. "
    + _AUDIT_REVIEW_CONTRACT
    + " When a later caller depends on a reviewed file for a security or failure "
    "decision, replace that file's receipt with the revised risk. After context "
    "loss, recover the prompt with get_run_status(include_audit_details=True), then "
    "call next_tool with repo_root only."
)
_AUDIT_RECEIPTS_REJECTED = (
    "The other receipts in this call were saved. Fix and resend only "
    "rejected_receipts (and any listed phase) from the source already in context; "
    "do not reread those files or resend accepted receipts. The next batch follows "
    "once they are accepted."
)
_LOG_AUDIT_RECEIPTS_REJECTED = (
    "Software audit coverage rejected %d receipt(s) or phase(s) and saved %d: %s"
)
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
        try:
            details = SoftwareAuditProgress.model_validate(progress)
        except ValueError as exc:
            log_unexpected(exc, "software audit progress")
            return {"status": "ERROR", "reason": f"Invalid audit progress: {exc}"}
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
        rejected: list[dict] = []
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
                len(details.files) - sum("path" in item for item in rejected),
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
                    routine=bool(details.files)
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


_WORKFLOW_RECEIPT_OMISSIONS = {
    "package_selection": frozenset({"approved_findings"}),
    "false_positive_result": frozenset({"excluded"}),
    "final_result": frozenset({"final_summary_markdown"}),
}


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
    if any(
        item["status"] in {"RUNNING", "WAITING_FOR_HUMAN", "WAITING_FOR_AI"}
        for item in background
    ):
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
            "package_execution": {
                "status": execution.get("status"),
                "results": list(execution.get("results") or []),
            },
            "message": "Live activity snapshot; the engine is still working or waiting. Completed steps are not a successful-validation claim.",
        }
    result = selected.get_run_status()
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
    repo_root: str | None = None, include_audit_details: bool = False
) -> dict[str, Any]:
    """Return phase, branch and counts; audit prompt and candidate notes only on explicit recovery."""
    return _run(
        "get_run_status",
        repo_root=repo_root,
        include_audit_details=include_audit_details,
    )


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
