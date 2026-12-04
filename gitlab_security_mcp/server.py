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
from collections.abc import AsyncGenerator
from copy import deepcopy
from datetime import UTC, datetime
from functools import partial, wraps
from pathlib import Path
from time import gmtime, monotonic
from typing import Annotated, Any, Literal
from uuid import uuid4

from mcp.server import MCPServer
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
    ElicitationResult,
    render_elicitation_schema,
)
from mcp.server.mcpserver import Context
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolResult,
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitResult,
    InputRequiredResult,
    TextContent,
    ToolAnnotations,
)
from mcp.types import Tool as MCPTool
from pydantic import BaseModel, Field, WithJsonSchema, create_model

from gitlab_security_mcp import __version__, desktop_approval, run_recovery, workflow
from gitlab_security_mcp.ai_source_review import SourceEvidence, cited_lines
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
from gitlab_security_mcp.progress import publish as publish_editor_progress
from gitlab_security_mcp.progress_extension import (
    install_progress_extension,
    reload_required_version,
)
from gitlab_security_mcp.report import (
    current_report_names,
    has_unresolved_package_updates,
    write_unresolved_report,
)
from gitlab_security_mcp.security_artifacts import archive_run_logs, run_log_files
from gitlab_security_mcp.software_audit import (
    CHECKLIST_CATEGORIES,
    REVIEW_PHASES,
    append_coverage_appendix,
    audit_candidate_notes,
    audit_coverage_gaps,
    audit_fix_rules,
    audit_format_issues,
    audit_has_no_findings,
    audit_inventory,
    audit_items,
    audit_report_is_draft,
    audit_report_path,
    choice_labels,
    forced_high_risk,
    generated_paths,
    normalize_choice,
    persist_audit_draft,
    project_file_name,
    record_audit_coverage,
    render_audit_prompt,
)
from gitlab_security_mcp.source_findings import SourceReview
from gitlab_security_mcp.state import REPORT_GENERATED, RunState
from gitlab_security_mcp.util import (
    PROGRESS_PUBLISH_FAILURES,
    attach_server_log,
    diagnostic_line,
    environment_secrets,
    log_ai_tokens,
    log_tool_catalog,
    log_unexpected,
    logged_lock,
    redact,
)
from gitlab_security_mcp.versions import is_major_upgrade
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
_MODERN_ELICITATION_PROTOCOL = "2026-07-28"
_FORM_FIX_SELECTION = "fix_selection"
_FORM_FALSE_POSITIVE = "false_positive_approval"
_FORM_AUDIT_CONSENT = "audit_consent"
_FORM_AUDIT_CHOICE = "audit_choice"
_FORM_AUDIT_ITEMS = "audit_items"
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
    "issues unchanged. Report the current finding with "
    "complete_security_run(progress={id,message}). Validate, then call "
    "complete_security_run(code_results=[{id,status:fixed|failed,reason,validation}]) "
    "for every selected host fix. For an applied container-package recipe update, "
    "use status=applied_unverified and describe recipe validation; never build "
    "an image locally. This offers audit "
    "consent, not an automatic scan. Do not commit or push."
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
A request to run gitlab-security on this repo uses seven sequential jobs:
1. Pre-checks: run_prechecks, pull_main_twice, create_security_branch.
2. Download: call list_security_findings only after create_security_branch
   returns BRANCH_CREATED.
3. Package updates: call select_package_version for each package_finding_ids
   entry; send the initial calls in parallel when the host supports it. The
   server bounds verification concurrency and assesses unverified dependency
   findings, then
   select_security_fixes shows only frontend/backend package updates. Execute
   only human selections and validate before complete_security_run.
4. False positives: finish source/finding verification, then offer separate
   unchecked dismissal boxes with the evidence-backed reasons uploaded to GitLab.
5. GitLab source fixes: a NEW unchecked select_security_fixes form shows only
   source/config findings. Fix only selected IDs, then complete_security_run with
   code_results=[{id,status:fixed|failed,reason}]. Leave validation empty. The
   server runs the production build and records it. Do not run that build or
   paste its log. For a container-package recipe update use status=applied_unverified
   and describe recipe validation instead. Never build container images locally.
   Failed attempts need the real blocker. Empty validation is only for this job.
6. Ask the human YES/NO before a deep-dive software audit. No means skip the
   audit, not the final report. Yes generates the complete coverage-checked report,
   THEN opens unchecked audit-fix boxes. Follow audit_prompt for the review.
   A fixed audit item needs code_results validation: the check that failed before
   the change and passed after it. Do not leave that validation empty, and do not
   substitute the job 5 production build. Send current item/stage via progress.message.
7. Generate and display the final unresolved-remediation Markdown, including
   package current/target versions and blockers, plus unsuccessful code attempts.
   For SQE diagnostics, share the generated log_archive.path if archived, not
   a ZIP of the checkout's .security-mcp folder.
Use complete_security_run to advance one job at a time; it returns the next
handoff. Never combine package and source selections or overlap jobs.
A precheck, branch,
or execution blocker stops edits, not reporting. A package with no safe release
stays unresolved; continue other findings, save reports, and offer the audit.
Each tool description is the procedure for that step.
Call verify_security_finding only for ids a FINDING_REVIEW_REQUIRED result
   lists; the server verifies package findings itself. The cited file is in that
   result. Do not open it again. Open a caller only when the result does not
   include it. A false-positive reason is at most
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
   qualification review (schema below) for every proposed package update. It
   opens the unchecked selection form only when every review is present. Do not
   just read manager_documentation: include every returned URL in
   documentation.sources and explain the update strategy in documentation.summary.
   Do not call qualify_package_update before the human selects; it is refused until then.
   After the human selects, the Windows form qualifies, applies, and validates
   the selected updates itself. Otherwise call qualify_package_update once for
   each human-selected finding, then select_security_fixes again with repo_root
   only; the server reuses the stored qualification. Do not invent evidence or approval.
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
   each path.
After the human selects, call qualify_package_update for each selected package
update, apply_minimal_fix for each selected eligible fix with no build between
package edits, and run_validation_matrix once for that package batch, only
when the server has handed off manual package editing. The Windows form runs
all three steps itself; never call them for that batch. generate_aaa_test applies
only to a selected supported base-image change in the source/config job.
Call complete_security_run after each approved batch, even when every finding
    is blocked or no fix is selected. Follow the seven jobs above; source
    selection follows false-positive review. Audit generation needs human consent.
If you cannot complete package review and no selection exists, call
    complete_security_run with defer_package_updates=true. Report the package
    blockers and continue to job 4; reading false-positive candidates does not
    open the human form or finish the run.
If the human accepts the audit, generate the complete report BEFORE its fixes.
   Never reuse a previous run's report or skip unreviewed application areas.
   Follow audit_prompt: review every inventory file from its next_sources text,
   do not read those paths again, and open a caller, template, test, or contract
   outside the batch when the evidence section requires it. Submit the prompt's
   per-file receipt. Do not send sha256. AUDIT_INCOMPLETE means continue the
   read-only review. Do not read the draft. Write the report once from
   candidate_notes and report_guide, then choose_software_audit_action(report_ready=True).
   Fix only checked items. Do not choose for the human. Do not commit, push,
   or open a merge request. GENERATE_AUDIT_REPORT and AUDIT_IN_PROGRESS require
   the host AI to scan repo_root now; the server cannot run that AI scan itself.
   Send progress.generation_preflight_done=true with generated_exclusions before
   review; never open generated code. Do not stop at a generation request or
   skip that continuation.
If select_security_fixes returns AWAITING_HUMAN or REMEDIATION_RUNNING, do not
edit or poll. Call choose_software_audit_action with repo_root only: it waits for
the owned background work and returns its audit handoff to this active AI turn.
Follow that result; otherwise a background choice cannot start a host AI scan.
The Windows windows have no review deadline. In job 3 the server qualifies,
applies and production-build validates selected package updates, then offers
separate false-positive approvals. In job 5 it can apply selected documented
Dockerfile, nginx or GitLab CI line fixes. Other source fixes are host-led.
Never duplicate server-owned work while that handoff call waits.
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
Do not modify source, unit tests or check scripts to make a package update pass.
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
Do not invent a version, a corporate approval, or a source patch. Do not weaken
code or tests to make an update pass. Missing advisory data does not block a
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
_LOG_AUDIT_BATCH_UNSIZED = "Audit batch sizing could not stat %d inventory file(s) under %s; counted them as empty"
_MAX_DETAIL_MESSAGE = 500
_PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS = 2
_UNKNOWN_EXCEPTION_TYPE = "unknown"
_LOG_FORMAT = "%(asctime)sZ %(levelname)s %(name)s [%(threadName)s]: %(message)s"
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
_LOG_DESKTOP_TASK_FAILED = "Desktop task failed repo=%s request=%s"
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
_PRECHECK_STEP_TOOLS = frozenset({_TOOL_RUN_PRECHECKS, _TOOL_PULL_MAIN_TWICE})
_TOOL_LIST_SECURITY_FINDINGS = "list_security_findings"
_TOOL_VERIFY_SECURITY_FINDING = "verify_security_finding"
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
        return redact(rendered, environment_secrets())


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
    if isinstance(failure, (OSError, ValueError)):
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


class _ProgressConsole:
    """Own an isolated Windows console without inheriting MCP's stdio handles."""

    def __init__(self, process: subprocess.Popen[str]):
        """Serialize short writes and retain only the child owned by this server."""
        self.process = process
        self._lock = threading.Lock()
        self._closed = False

    def write(self, text: str) -> None:
        """Flush a live message; a closed console must not interrupt a tool."""
        with self._lock:
            if self._closed:
                return
            try:
                self.process.stdin.write(text + "\n")
                self.process.stdin.flush()
            except (OSError, ValueError) as exc:
                logger.warning(_LOG_PROGRESS_CONSOLE_CLOSED, exc, exc_info=True)
                self._closed = True

    def close(self) -> None:
        """Close stdin to end the reader and reap the owned child on shutdown."""
        with self._lock:
            self._closed = True
            process = self.process
        if process.stdin is not None:
            with contextlib.suppress(OSError, ValueError):
                process.stdin.close()
        try:
            process.wait(timeout=_PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                process.kill()
            try:
                process.wait(timeout=_PROGRESS_CONSOLE_REAP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                logger.warning(
                    _LOG_PROGRESS_CONSOLE_NOT_REAPED, process.pid, exc_info=True
                )
        for pipe in (process.stdout, process.stderr):
            if pipe is not None and not pipe.closed:
                with contextlib.suppress(OSError):
                    pipe.close()


def _open_progress_console() -> _ProgressConsole | None:
    """Open visible output for a Windows stdio host unless explicitly disabled."""
    mode = os.environ.get("PROGRESS_CONSOLE", "auto").lower()
    if sys.platform != "win32" or mode in {"0", "off", "false"}:
        return None
    if mode == "auto" and sys.stderr.isatty():
        return None
    try:
        process = subprocess.Popen(
            [sys.executable, "-u", "-c", _CONSOLE_READER],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=lifetime_creationflags(
                getattr(subprocess, "CREATE_NEW_CONSOLE", _CREATE_NEW_CONSOLE)
            ),
        )
    except OSError as exc:
        logger.warning(_LOG_PROGRESS_CONSOLE_OPEN_FAILED, exc, exc_info=True)
        return None
    contain_for_lifetime(process)
    console = _ProgressConsole(process)
    console.write("GitLab Security Progress: waiting for tool calls.")
    return console


_progress_console: _ProgressConsole | None = None
_progress_console_lock = threading.Lock()
_progress_console_attempted = False
_progress_console_enabled = False
_progress_calls = 0
_progress_close_pending = False
_audit_progress_roots: set[Path] = set()


def _console_for_progress() -> _ProgressConsole | None:
    """Lazily open one owned console per run, including after an earlier run ended."""
    global _progress_console, _progress_console_attempted
    with _progress_console_lock:
        if not _progress_console_enabled:
            return _progress_console
        if _progress_console is None and not _progress_console_attempted:
            _progress_console_attempted = True
            _progress_console = _open_progress_console()
        return _progress_console


def _finish_progress_call(terminal: bool) -> _ProgressConsole | None:
    """Detach the owned console when a run ends and active writers have drained."""
    global _progress_console, _progress_console_attempted
    global _progress_console_enabled
    global _progress_calls, _progress_close_pending
    with _progress_console_lock:
        _progress_calls -= 1
        _progress_close_pending |= terminal
        if _progress_calls or _audit_progress_roots or not _progress_close_pending:
            return None
        console = _progress_console
        _progress_console = None
        _progress_console_attempted = False
        _progress_console_enabled = False
        _progress_close_pending = False
        return console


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
    "run. The AI then calls complete_security_run and receives the audit prompt."
)
_AUDIT_FORMAT_REQUIRED = (
    "The report does not follow the prompt's required output format; see format_issues. "
    "Rewrite the same report at output_path into sections 1-9 with the exact titles from "
    "'Output format', and make every source location a Markdown link to the file with "
    "#L<line>. Do not add, drop, or change findings, and do not review files again. Then "
    "call choose_software_audit_action with report_ready=True. This format check runs once."
)


def _editor_progress(
    root: Path, task_id: str, label: str, message: str, **details
) -> None:
    """Make editor-delivery failures explicit without cancelling approved remediation."""
    try:
        publish_editor_progress(root, task_id, label, message, **details)
        _publish_extension_reload_notice(root)
    except (OSError, ValueError):
        logger.warning(_LOG_EDITOR_PROGRESS_FAILED, root, exc_info=True)


_EXTENSION_RELOAD_TASK_ID = "progress-extension"
_EXTENSION_RELOAD_LABEL = "Progress extension updated"
_EXTENSION_RELOAD_MESSAGE = (
    "GitLab Security Progress {version} is installed. Run 'Developer: Reload Window' "
    "to load it; this window still runs the previous extension."
)
_extension_reload_notified: set[Path] = set()


def _publish_extension_reload_notice(root: Path) -> None:
    """Tell each checkout once that a newly installed progress extension needs a reload."""
    version = reload_required_version()
    if version is None or root in _extension_reload_notified:
        return
    _extension_reload_notified.add(root)
    publish_editor_progress(
        root,
        _EXTENSION_RELOAD_TASK_ID,
        _EXTENSION_RELOAD_LABEL,
        _EXTENSION_RELOAD_MESSAGE.format(version=version),
        status="FINISHED",
    )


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
    except (TypeError, ValueError):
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
                    if label == "Software audit approval"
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
        except (ValueError, RecursionError):
            continue
        # Round-trip equality protects custom JSON number spellings and precision.
        if json.dumps(payload, ensure_ascii=False, indent=2) == item.text:
            item.text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


async def _progress_middleware(
    context: ServerRequestContext[Any, Any], call_next: CallNext
) -> HandlerResult:
    """Deliver live text bars to the active MCP request without crossing checkouts."""
    if context.method == "tools/list":
        listed = await call_next(context)
        log_tool_catalog(listed)
        return listed
    if context.method != "tools/call":
        return await call_next(context)
    params = getattr(context, "params", None) or {}
    notice = await asyncio.to_thread(
        _recovery_notice, params.get("name"), params.get("arguments")
    )
    if notice is not None:
        # An interrupted run needs the human's decision before any other tool runs.
        recovery = CallToolResult(
            content=[TextContent(text=json.dumps(notice, ensure_ascii=False))],
            structured_content=notice,
        )
        log_ai_tokens(
            str(params.get("name") or "tools/call"),
            recovery,
            arguments=params.get("arguments"),
        )
        return recovery
    global _progress_calls, _progress_console_enabled
    with _progress_console_lock:
        _progress_calls += 1
        name = (getattr(context, "params", None) or {}).get("name")
        if name is not None and name not in {
            "get_run_status",
            "review_false_positives",
            "complete_security_run",
            "generate_local_report",
            "submit_false_positive_approvals",
        }:
            _progress_console_enabled = True
    loop = asyncio.get_running_loop()
    messages: asyncio.Queue[str] = asyncio.Queue(maxsize=_MAX_QUEUED_PROGRESS_MESSAGES)
    transcript: deque[str] = deque(maxlen=_TRANSCRIPT_LINES)
    finished = threading.Event()
    editor_task = uuid4().hex
    latest = "Starting " + str(name or "MCP task")

    def editor_update(text: str, status: str = "RUNNING") -> None:
        """Resolve registered checkouts without constructing an engine for UI output."""
        arguments = (getattr(context, "params", None) or {}).get("arguments") or {}
        root = arguments.get("repo_root")
        with _registry_lock:
            selected = (
                _engines.get(Path(root).expanduser().resolve())
                if root
                else next(iter(_engines.values()))
                if len(_engines) == 1
                else None
            )
        if selected is not None and name != "get_run_status":
            _editor_progress(
                selected.repo_root, editor_task, str(name), text, status=status
            )
            if status == "RUNNING":
                if not _publish_audit_activity(selected):
                    workflow.activity(selected, text)
        elif root and name == _TOOL_RUN_PRECHECKS:
            _editor_progress(
                Path(root).expanduser().resolve(),
                editor_task,
                f"Job {JOB_PRECHECKS}/{JOB_COUNT}: Pre-checks",
                text,
                status=status,
            )

    def enqueue(text: str) -> None:
        """Keep the most recent updates if a client consumes notifications slowly."""
        if finished.is_set():
            return
        line = text[:_TRANSCRIPT_CHARS]
        if not transcript or transcript[-1] != line:
            transcript.append(line)
        if messages.full():
            messages.get_nowait()
            messages.task_done()
        messages.put_nowait(text)

    def publish(text: str) -> None:
        """Schedule updates from either command reader thread onto the MCP loop."""
        nonlocal latest
        if finished.is_set():
            return
        text = str(text)[:_MAX_PROGRESS_TEXT]
        latest = text
        editor_update(text)
        console = _console_for_progress()
        if console is not None:
            console.write(text)
        try:
            loop.call_soon_threadsafe(enqueue, text)
        except RuntimeError as exc:
            logger.warning(
                _LOG_PROGRESS_LOOP_CLOSED,
                exc,
                exc_info=True,
            )

    async def deliver() -> None:
        """Send monotonic notification sequence numbers with count-based text bars."""
        sequence = 0
        while True:
            text = await messages.get()
            try:
                sequence += 1
                await context.session.report_progress(sequence, None, text)
            except (*PROGRESS_PUBLISH_FAILURES, MCPError):
                logger.warning(_LOG_PROGRESS_SEND_FAILED, exc_info=True)
            finally:
                messages.task_done()

    token = progress_sink.set(publish)
    sender = asyncio.create_task(deliver())

    async def pulse() -> None:
        """Keep silent tool calls visible without elapsed-time completion estimates."""
        while True:
            await asyncio.sleep(_BACKGROUND_HEARTBEAT_SECONDS)
            editor_update(latest)

    ticker = asyncio.create_task(pulse())
    terminal = True
    tool_outcome = "FAILED"
    result = None
    try:
        result = await call_next(context)
        if (
            isinstance(result, dict)
            and "content" in result
            and result.get("resultType", "complete") == "complete"
        ):
            result = CallToolResult.model_validate(result)
        if isinstance(result, CallToolResult):
            _compact_tool_text(result)
        payload = (
            result.structured_content if isinstance(result, CallToolResult) else result
        )
        status = payload.get("status", "") if isinstance(payload, dict) else ""
        ownership_blocked = status in (
            run_recovery.RUN_ACTIVE_ELSEWHERE,
            run_recovery.RUN_OWNER_LOCK_ERROR,
        )
        tool_outcome = (
            "FAILED"
            if status == _STATUS_ERROR
            or ownership_blocked
            or (isinstance(result, CallToolResult) and result.is_error)
            else _PROGRESS_FINISHED
        )
        terminal = (
            ownership_blocked
            or (isinstance(result, CallToolResult) and result.is_error)
            or (
                isinstance(status, str)
                and (
                    status in {REPORT_GENERATED, _STATUS_ERROR}
                    or status.endswith(_TERMINAL_STATUS_SUFFIXES)
                )
            )
        )
        if isinstance(payload, dict):
            audit = payload.get("software_audit") or {}
            review = payload.get("false_positive_review") or {}
            if (
                audit.get("status") in _AUDIT_PENDING
                or review.get("status") == "AWAITING_HUMAN"
            ):
                terminal = False
            if name == "choose_software_audit_action" and status in {
                "DONE",
                "NONE_SELECTED",
                "NO_FINDINGS",
                "AUDIT_REPORT_GENERATED",
            }:
                terminal = True
    except asyncio.CancelledError:
        tool_outcome = "CANCELLED"
        raise
    finally:
        ticker.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await ticker
        editor_update(latest, tool_outcome)
        progress_sink.reset(token)
        try:
            async with asyncio.timeout(_PROGRESS_DELIVERY_TIMEOUT_SECONDS):
                await asyncio.sleep(0)
                await messages.join()
        except TimeoutError:
            logger.warning(
                _LOG_PROGRESS_DELIVERY_TIMEOUT,
                exc_info=True,
            )
        finally:
            finished.set()
            sender.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sender
            console = _finish_progress_call(terminal)
            if console is not None:
                await asyncio.to_thread(console.close)
    if transcript:
        completed_package_selection = (
            name == _TOOL_SELECT_PACKAGE_VERSION
            and isinstance(payload, dict)
            and (
                payload.get("decision")
                or (
                    isinstance(status, str)
                    and status in _PACKAGE_SELECTION_COMPLETED_STATUSES
                )
                or (
                    status == _STATUS_RELEASE_REVIEW_REQUIRED
                    and isinstance(payload.get("catalog"), dict)
                )
            )
        )
        if (
            (
                name == _TOOL_VERIFY_SECURITY_FINDING
                and isinstance(payload, dict)
                and payload.get("decision")
            )
            or completed_package_selection
        ) and tool_outcome == _PROGRESS_FINISHED:
            output = [transcript[-1]]
        else:
            output = list(transcript)
        if isinstance(result, dict):
            result["progress_output"] = output
        elif isinstance(result, CallToolResult):
            if isinstance(result.structured_content, dict):
                result.structured_content["progress_output"] = output
            result.content.insert(
                0,
                TextContent(
                    text="## Execution Progress\n```text\n"
                    + "\n".join(output)
                    + "\n```"
                ),
            )
    if result is not None:
        arguments = (getattr(context, "params", None) or {}).get("arguments")
        log_ai_tokens(str(name or "tools/call"), result, arguments=arguments)
    return result


@contextlib.asynccontextmanager
async def _server_lifespan(_server: MCPServer) -> AsyncGenerator[dict[str, Any], None]:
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


def _resolve_recovery(
    repo_root: str | None, action: str, source: str = _SOURCE_TOOL
) -> dict[str, Any]:
    """Apply the human's continue or abort decision to one checkout."""
    if action not in _RECOVERY_ACTIONS:
        raise ValueError(_RAISE_UNKNOWN_RECOVERY_ACTION)
    selected = _engine_for(repo_root)
    with _resume_notices_lock:
        _resume_notices.pop(selected.repo_root, None)
    notice = run_recovery.interrupted_run(selected.repo_root)
    if notice is None:
        result = {**_NO_INTERRUPTED_RUN, "repo_root": str(selected.repo_root)}
    elif notice["status"] != run_recovery.PRIOR_RUN_INTERRUPTED:
        result = notice
    elif action == "continue":
        result = run_recovery.resume_run(selected)
    else:
        result = run_recovery.abort_run(selected)
    logger.info(
        _LOG_RECOVERY_DECISION, selected.repo_root, source, action, result["status"]
    )
    return result


def _recovery_root(arguments: object) -> Path | None:
    """Name the checkout a tool call targets, without creating an engine."""
    root = arguments.get("repo_root") if isinstance(arguments, dict) else None
    if isinstance(root, str) and root and "${" not in root:
        return Path(root).expanduser().resolve()
    with _registry_lock:
        if len(_engines) == 1:
            return next(iter(_engines))
    return _workspace_checkout()


def _recovery_notice(name: object, arguments: object) -> dict[str, Any] | None:
    """Return a decision the AI must act on before this tool runs, if any.

    A failure of this check is logged and lets the tool run, so recovery can
    never block normal work.
    """
    if name in _RECOVERY_EXEMPT_TOOLS:
        return None
    try:
        root = _recovery_root(arguments)
        if root is None:
            return None
        with _resume_notices_lock:
            notice = _resume_notices.pop(root, None)
        if (
            notice is not None
            and notice["status"] == run_recovery.PRIOR_RUN_INTERRUPTED
        ):
            logger.info(_LOG_RECOVERY_NOTICE_DELIVERED, root, name)
            return notice
        notice = run_recovery.interrupted_run(root)
    except (OSError, ValueError, RuntimeError) as exc:
        log_unexpected(exc, _RECOVERY_CHECK.format(name))
        return None
    if notice is not None:
        logger.info(_LOG_RECOVERY_HELD_TOOL, name, root)
    return notice


def _offer_recovery_window() -> None:
    """Ask in a native window, at server start, about an interrupted run here.

    Runs on a daemon thread so the MCP handshake is never blocked. Without a
    Windows desktop the AI asks on the next request instead.
    """
    root = _workspace_checkout()
    try:
        if root is None or not desktop_approval.available():
            return
        info = run_recovery.interrupted_run(root)
        if info is None or info["status"] != run_recovery.PRIOR_RUN_INTERRUPTED:
            return
        choices = [
            choice
            for choice in _RECOVERY_CHOICES
            if info["resumable"] or choice["id"] != "continue"
        ]
        action = desktop_approval.ask_choice(
            _RECOVERY_WINDOW_TITLE,
            _RECOVERY_WINDOW_MESSAGE.format(
                root=root, job=info["interrupted_job"], label=info["job"]
            ),
            choices,
        )
        if action not in _RECOVERY_ACTIONS:
            logger.info(_LOG_RECOVERY_WINDOW_DEFERRED, root, action)
            return
        result = _resolve_recovery(str(root), action, _SOURCE_WINDOW)
        if result["status"] == "RUN_RESUMED":
            with _resume_notices_lock:
                _resume_notices[root] = result
    except Exception:
        logger.exception(_LOG_RECOVERY_WINDOW_FAILED, root)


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
_DECISION_CHANGE_REQUIRED = "CHANGE_REQUIRED"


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
    selected: Engine | None = None
    try:
        selected = _engine_for(repo_root)
        if tool_name == "get_run_status":
            return _live_run_status(selected, **kwargs)
        stages = {
            "pull_main_twice": (JOB_PRECHECKS,),
            "create_security_branch": (JOB_PRECHECKS,),
            _TOOL_LIST_SECURITY_FINDINGS: (JOB_DOWNLOAD,),
            _TOOL_VERIFY_SECURITY_FINDING: (JOB_PACKAGES, JOB_FALSE_POSITIVES),
            "select_package_version": (JOB_PACKAGES,),
            "qualify_package_update": (JOB_PACKAGES,),
            "apply_minimal_fix": (JOB_PACKAGES, JOB_SOURCE),
            "generate_aaa_test": (JOB_SOURCE,),
            "run_validation_matrix": (JOB_PACKAGES, JOB_SOURCE),
        }
        blocked = (
            workflow.require(selected, *stages[tool_name])
            if tool_name in stages
            else None
        )
        if blocked:
            return blocked
        if tool_name == _TOOL_SELECT_PACKAGE_VERSION:
            finding_id = args[0]
            with selected._lock:
                finding = selected._finding(finding_id)
                needs_verification = (
                    finding is not None
                    and finding.get("category") == _CATEGORY_DEPENDENCY_SCANNING
                    and finding_id not in selected.state.decisions
                )
            if needs_verification:
                assessment = selected.verify_security_finding(
                    finding_id, _only_if_unassessed=True
                )
                if assessment.get("status") == _STATUS_ERROR:
                    return assessment
                if assessment.get("decision") != _DECISION_CHANGE_REQUIRED:
                    return {
                        **assessment,
                        "status": assessment["decision"],
                        "next_tool": _TOOL_SELECT_SECURITY_FIXES,
                    }
        if (
            tool_name == _TOOL_RUN_PRECHECKS
            and selected.state.workflow
            and selected.state.workflow["current"] not in {JOB_PRECHECKS, JOB_REPORT}
        ):
            return workflow.require(selected, JOB_PRECHECKS, JOB_REPORT)
        if tool_name in {
            "qualify_package_update",
            "apply_minimal_fix",
            "generate_aaa_test",
            "run_validation_matrix",
        }:
            return selected.run_approved_fix(tool_name, *args, **kwargs)
        if tool_name == _TOOL_RUN_PRECHECKS:
            owner_blocker = run_recovery.claim_run(selected.repo_root, selected.git)
            if owner_blocker:
                _log_run_receipt(owner_blocker["status"], selected.state.workflow)
                return {**owner_blocker, "no_changes_attempted": True}
        result = getattr(selected, tool_name)(*args, **kwargs)
        next_step = workflow.precheck_next_tool(result.get("status", ""))
        if next_step is not None and tool_name in _PRECHECK_STEP_TOOLS:
            result["next_tool"] = next_step
        if (
            tool_name == _TOOL_RUN_PRECHECKS
            and result["status"] != _STATUS_REMEDIATION_RUNNING
        ):
            workflow.start(selected)
            if result["status"] != "PRECHECK_PASSED":
                selected.state.workflow["blocked"] = (
                    result.get("reason") or result.get("error") or result["status"]
                )
                selected._remember()
                workflow.activity(
                    selected, selected.state.workflow["blocked"], status="FAILED"
                )
                _log_run_receipt(result["status"], selected.state.workflow)
        elif selected.state.workflow:
            if (
                tool_name == "create_security_branch"
                and result["status"] == _STATUS_BRANCH_CREATED
            ):
                workflow.advance(selected)
                result["next_tool"] = _TOOL_LIST_SECURITY_FINDINGS
            elif (
                tool_name == _TOOL_LIST_SECURITY_FINDINGS
                and result["status"] == _STATUS_OK
            ):
                workflow.advance(selected)
                result = _index_listed_findings(result)
            elif tool_name in {
                "pull_main_twice",
                "create_security_branch",
                _TOOL_LIST_SECURITY_FINDINGS,
            } and (result["status"] == "ERROR" or result["status"].endswith("_FAILED")):
                selected.state.workflow["blocked"] = (
                    result.get("reason") or result.get("error") or result["status"]
                )
                selected._remember()
                _log_run_receipt(result["status"], selected.state.workflow)
        return result
    except Exception as exc:
        logger.exception(_LOG_TOOL_FAILED, tool_name)
        _log_run_receipt(
            "ERROR", selected.state.workflow if selected is not None else None
        )
        return {
            "status": "ERROR",
            "stage": "configuration" if selected is None else tool_name,
            "error": str(exc),
            "repo_root": str(selected.repo_root) if selected is not None else None,
            "server_cwd": os.getcwd(),
            "action": "Call the tool with repo_root=<absolute application checkout path>. "
            "Each checkout keeps its own run. Check server stderr for diagnostic details.",
        }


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
    return _run("select_package_version", finding_id, review, repo_root=repo_root)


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
    if source_review is not None:
        if result.get("decision") != _DECISION_SOURCE_REVIEW_REQUIRED:
            _compact_reviewed_workflow(result)
        return result
    if result.get("decision") != _DECISION_SOURCE_REVIEW_REQUIRED:
        return result
    if not (result.get("source_workflow") or {}).get("source"):
        result["ai_source_review"] = {"status": "FAILED", "reason": result["reason"]}
        return result
    selected = await asyncio.to_thread(_engine_for, repo_root)
    evidence = SourceEvidence(selected.repo_root)
    try:
        request = result["source_review_request"]
        cited = await asyncio.to_thread(evidence.read, request["location"]["file"])
        reason = (
            "The cited file is already in cited_source. Do not open that file again. "
            "Open a caller only when this result does not include it. "
            "Call verify_security_finding with source_review. Do not send sha256; "
            "the server hashes each reviewed path. Write reason in everyday words, "
            "at most 2 sentences and 400 characters: what was flagged and what the "
            "review established. No false-positive conclusion has been recorded."
        )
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


def _checkbox_model(name: str, candidates: list[dict], text) -> type[BaseModel]:
    """Build one unchecked box per finding. ``text`` returns its title and description."""
    fields = {}
    for index, item in enumerate(candidates):
        title, description = text(item)
        fields[f"finding_{index}"] = (
            bool,
            Field(default=False, strict=True, title=title, description=description),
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
    if not _modern_protocol(ctx):
        return None
    state = ctx.request_state
    if not isinstance(state, str):
        return None
    if stored.get("form_request_id") != state or stored.get("form_slot") != slot:
        raise ValueError(_RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH)
    return state


async def _fix_form_response(
    ctx: Context,
    message: str,
    schema: type[BaseModel],
    request_id: str,
    slot: str = _FORM_FIX_SELECTION,
) -> ElicitationResult[BaseModel] | InputRequiredResult:
    """Use modern input rounds or the legacy back-channel without AI consent inputs."""
    if not _modern_protocol(ctx):
        return await ctx.elicit(message, schema)
    if ctx.input_responses is None:
        return InputRequiredResult(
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
            _RAISE_THE_HUMAN_FIX_SELECTION_RESPONSE_DOES_NOT_MATCH
            if slot == _FORM_FIX_SELECTION
            else _RAISE_THE_HUMAN_FORM_RESPONSE_DOES_NOT_MATCH
        )
    if response.action == "accept":
        return AcceptedElicitation(data=schema.model_validate(response.content))
    if response.action == "decline":
        return DeclinedElicitation()
    return CancelledElicitation()


def _fix_choice_text(item: dict) -> tuple[str, str]:
    """Present decision facts without exposing Python dictionaries as form text."""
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
    if CONTAINER_PACKAGE_IDENTITY in item.get("identity", {}):
        current = item.get("current_version") or "Not established"
        target = plan.get("target") or _CONTAINER_TARGET_UNCONFIRMED
        title += (
            f" | {plan['package']}: {current} -> {target} | "
            f"{_CONTAINER_CNA_CHOICE_WARNING}"
        )
        facts.extend(
            [
                f"Distribution: {location.get('operatingSystem')}",
                f"Change: {plan.get('description')}",
                _CONTAINER_CHOICE_GUIDANCE,
            ]
        )
    elif plan.get("package") and plan.get("target"):
        current = item.get("current_version") or "Not established"
        title += f" | {plan['package']}: {current} -> {plan['target']}"
        facts.extend(
            [
                f"Package: {plan['package']} ({plan.get('ecosystem') or 'unknown ecosystem'})",
                f"Current version: {current} ({item['current_version_source']})",
                f"Proposed version: {plan['target']}",
                f"Change: {plan.get('description') or plan.get('strategy') or 'Version update'}",
                f"Scope: {scope}",
                "Risk: Major-version change; requires API/caller compatibility review."
                if plan.get("major_upgrade")
                or is_major_upgrade(item.get("current_version"), plan["target"])
                else "Risk: Compatibility and license review still required; a version number alone does not prove safety.",
                "Keep only if production builds, resolution and test-free policy checks pass; unit/integration tests are disabled. "
                "Isolate and revert offending updates; retain passing updates. Do not adapt source or tests to force acceptance.",
            ]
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


def _desktop_task_done(
    task: asyncio.Task,
    *,
    tasks: dict[str, asyncio.Task],
    request_id: str,
    repo_root: Path,
) -> None:
    """Release ownership and retrieve failures that escaped background cleanup."""
    if tasks.get(request_id) is task:
        tasks.pop(request_id)
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        logger.error(
            _LOG_DESKTOP_TASK_FAILED,
            repo_root,
            request_id,
            exc_info=(type(error), error, error.__traceback__),
        )


async def _resume_desktop_workflow(
    ctx: Context, selected: Engine, owner_state: RunState
) -> None:
    """Consume native completion handoffs without waiting for another host request."""
    if selected.state is not owner_state:
        raise RuntimeError(_RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN)
    completion = await complete_security_run(ctx, str(selected.repo_root))
    if isinstance(completion, InputRequiredResult):
        logger.warning(_LOG_MODERN_FORM_HAS_NO_BACKGROUND_CHANNEL)
        return
    if selected.state is not owner_state:
        raise RuntimeError(_RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN)
    if (
        completion.structured_content
        and completion.structured_content.get("status") == "SOURCE_SELECTION_REQUIRED"
    ):
        selection = await select_security_fixes(ctx, str(selected.repo_root))
        if selected.state is not owner_state:
            raise RuntimeError(_RAISE_THE_AUDIT_HANDOFF_BELONGED_TO_A_REPLACED_RUN)
        if (
            isinstance(selection, dict)
            and selection.get("status") == "SKIPPED"
            and owner_state.workflow.get("current") == JOB_SOURCE
        ):
            await complete_security_run(ctx, str(selected.repo_root))


@_with_background_progress("Security fix selection and execution")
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
    closed = False
    work = None
    owner_state = selected.state
    cancelled = threading.Event()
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
        if any(
            prepared["reviews"].get(item["id"], {}).get("blocked_reason")
            for item in chosen
        ):
            raise ValueError(_RAISE_A_BLOCKED_UPDATE_CANNOT_BE_SELECTED_OBTAIN_A)
        ids = [item["id"] for item in chosen]
        result = await asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            ids,
            "APPROVED" if ids else "SKIPPED",
            "" if ids else "The human did not approve any code fixes.",
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
        logger.info(
            _LOG_FIX_SELECTION_FINISHED,
            result["status"],
            len(result.get("selected_ids", [])),
        )
        if result["status"] == "SKIPPED":
            await _resume_desktop_workflow(ctx, selected, owner_state)
        if result["status"] == "APPROVED" and result.get("server_execution_queued"):
            work = asyncio.create_task(
                asyncio.to_thread(
                    selected.execute_selected_package_updates,
                    request_id,
                    prepared["reviews"],
                    prepared["tree"],
                    cancelled,
                ),
            )
            execution = await asyncio.shield(work)
            logger.info(_LOG_PACKAGE_EXECUTION_FINISHED, execution["status"])
            if (
                selected.state is owner_state
                and selected.state.fix_selection.get("request_id") == request_id
                and (execution.get("finish_run") is True or owner_state.workflow)
            ):
                await _resume_desktop_workflow(ctx, selected, owner_state)
        elif result["status"] == "APPROVED" and owner_state.workflow:
            await _resume_desktop_workflow(ctx, selected, owner_state)
    except asyncio.CancelledError:
        if work is not None:
            cancelled.set()
            await work
        await asyncio.shield(
            asyncio.to_thread(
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
        logger.exception(
            _LOG_FIX_SELECTION_FAILED,
            selected.repo_root,
            request_id,
        )
        await asyncio.to_thread(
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
    if result.get("status") != "AWAITING_HUMAN" or not selected.state.workflow:
        return result
    return {
        **result,
        "repo_root": str(selected.repo_root),
        "next_tool": _NATIVE_SELECTION_HANDOFF_TOOL,
        "message": f"{result.get('message') or ''} {_NATIVE_SELECTION_HANDOFF_MESSAGE}".strip(),
    }


async def _open_fix_selection(
    ctx: Context,
    selected: Engine,
    candidates: list[dict],
    schema: type[BaseModel],
    prepared: dict,
) -> dict:
    """Reserve one owned Windows window and return before the human finishes reading."""
    pending = await asyncio.to_thread(
        selected.record_fix_selection,
        candidates,
        [],
        "REQUESTED",
        presentation="WINDOWS_DIALOG",
    )
    if pending.get("created") is not True:
        return pending
    request_id = pending["request_id"]
    dialog = None
    task = None
    started = asyncio.Event()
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
        dialog = await desktop_approval.open_dialog(
            f"Repository: {selected.repo_root}\r\n"
            + (
                f"Job {JOB_PACKAGES}/{JOB_COUNT} - PACKAGE UPDATES ONLY (frontend and backend). Source fixes have a separate later selection.\r\n"
                if selected.state.workflow.get("current") == JOB_PACKAGES
                else f"Job {JOB_SOURCE}/{JOB_COUNT} - SOURCE/CONFIG FIXES ONLY. Package selection and false-positive review are finished.\r\n"
                if selected.state.workflow.get("current") == JOB_SOURCE
                else ""
            )
            + "Select only the package updates or scoped code fixes you authorize. All boxes start unchecked. "
            "Review current/proposed versions, file scope, risk and acceptance requirements. "
            "There is no selection deadline. Cancel or close authorizes nothing. "
            "After submission, the server applies checked package updates and documented Dockerfile, nginx or GitLab CI line fixes, "
            "            then runs production builds/dependency checks, never unit/integration tests. "
            "Keep the server running; no second continue request is needed for these. Other source-code fixes still require your IDE agent.",
            properties,
            title=(
                "GitLab security: choose package updates"
                if selected.state.workflow.get("current") == JOB_PACKAGES
                else "GitLab security: choose source fixes"
                if selected.state.workflow.get("current") == JOB_SOURCE
                else "GitLab security: choose updates and code fixes"
            ),
            detail_header="Proposed change and decision details",
            submit_label="Approve checked fixes",
        )
        result = await asyncio.to_thread(
            selected.record_fix_selection,
            candidates,
            [],
            "AWAITING_HUMAN",
            request_id=request_id,
            presentation="WINDOWS_DIALOG",
        )
        if result["status"] != "AWAITING_HUMAN":
            return result
        task = asyncio.create_task(
            _finish_desktop_fix_selection(
                ctx, selected, request_id, candidates, schema, dialog, started, prepared
            )
        )
        _desktop_fix_selection_tasks[request_id] = task
        task.add_done_callback(
            partial(
                _desktop_task_done,
                tasks=_desktop_fix_selection_tasks,
                request_id=request_id,
                repo_root=selected.repo_root,
            )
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
            "message": "The Windows selection window is open with no review timeout. "
            "This tool call is complete. Do not poll, reopen selection, start fixes or complete the run. "
            "After submission the server automatically qualifies, edits and validates selected package updates, applies and validates "
            "selected documented Dockerfile, nginx or GitLab CI line fixes, then saves reports and offers separate false-positive approvals. "
            "Keep the server running. Other selected source-code fixes require the IDE agent to continue.",
        }
    except asyncio.CancelledError:
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await asyncio.shield(
            asyncio.to_thread(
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
        logger.warning(_LOG_FIX_WINDOW_UNAVAILABLE, exc, exc_info=True)
        return await asyncio.to_thread(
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


# These categories need the host AI's source review; others are decided on the server.
_HOST_REVIEW_CATEGORIES = frozenset(
    {"sast", "secret_detection", "dast", "coverage_fuzzing", "api_fuzzing"}
)
_STATUS_FINDING_REVIEW_REQUIRED = "FINDING_REVIEW_REQUIRED"
_FINDING_REVIEW_MESSAGE = (
    "Call verify_security_finding for each id, all in this turn; do not end the "
    "turn between ids. The cited file is in that result. Do not open it again. "
    "Open a caller only when the result does not include it. Unknown "
    "reachability is not a false positive."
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
) -> dict[str, Any] | InputRequiredResult:
    """Unchecked human GUI: job 3 packages, job 5 source. package_reviews[id] uses workflow evidence; blocked_reason disables unsafe updates. Collect native results with choose_software_audit_action(repo_root only)."""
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


async def _approval_result(selected: Engine, receipt: dict, result: dict) -> dict:
    """Keep observable form outcomes without treating diagnostics as consent."""
    recorded = await asyncio.to_thread(
        selected.record_false_positive_approval_form,
        {
            **receipt,
            "status": result["status"],
            **({"reason": result["reason"]} if result.get("reason") else {}),
        },
    )
    return result if recorded["status"] == "OK" else recorded


_desktop_approval_tasks: dict[str, asyncio.Task] = {}


async def _interrupt_desktop_startup(selected: Engine, receipt: dict) -> None:
    """Persist interrupted startup only if it still belongs to this live run."""
    await asyncio.to_thread(
        selected.resolve_desktop_approval,
        receipt["request_id"],
        None,
        status="APPROVAL_INTERRUPTED",
        reason="The host cancelled during approval-window startup. No dismissal was authorized.",
    )


@_with_background_progress("False-positive approval")
async def _finish_desktop_approval(
    ctx: Context,
    selected: Engine,
    request_id: str,
    candidates: list[dict],
    schema: type,
    dialog: desktop_approval.DesktopApproval,
) -> None:
    """Wait outside the tool request; only physical checkbox selections authorize writes."""
    owner_state = selected.state
    try:
        response = await dialog.wait()
        approved = None
        if response["action"] == "accept":
            values = schema.model_validate(response.get("content")).model_dump()
            approved = _checked(candidates, values)
        result = await asyncio.to_thread(
            selected.resolve_desktop_approval, request_id, approved
        )
        logger.info(
            _LOG_FALSE_POSITIVE_FINISHED,
            result["status"],
            result.get("confirmed_dismissals", 0),
            result.get("selected_count", 0),
        )
    except asyncio.CancelledError:
        await asyncio.shield(
            asyncio.to_thread(
                selected.resolve_desktop_approval,
                request_id,
                None,
                status="APPROVAL_INTERRUPTED",
                reason="The server stopped before a human response. No new dismissal was authorized.",
            )
        )
        raise
    except Exception as exc:
        logger.exception(
            _LOG_FALSE_POSITIVE_FAILED,
            selected.repo_root,
            request_id,
        )
        await asyncio.to_thread(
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
            await _resume_desktop_workflow(ctx, selected, owner_state)
    elif (
        selected.state.false_positive_approval_form.get("request_id") == request_id
        and _software_audit_blocked(selected) is None
    ):
        await _offer_software_audit(ctx, selected)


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
            status = "NO_FALSE_POSITIVES"
            message = (
                "The remaining findings already have non-false-positive assessments. "
                "Continue their remediation or manual review; do not repeat verification "
                "solely to request dismissal. No GitLab changes were made by this call."
            )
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
                    "No findings are loaded. List and verify findings in this process "
                    "before requesting approval. No GitLab changes were made by this call."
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
        task = asyncio.create_task(
            _finish_desktop_approval(
                ctx, selected, receipt["request_id"], candidates, schema, dialog
            )
        )
        _desktop_approval_tasks[receipt["request_id"]] = task
        task.add_done_callback(
            partial(
                _desktop_task_done,
                tasks=_desktop_approval_tasks,
                request_id=receipt["request_id"],
                repo_root=selected.repo_root,
            )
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
            details = {**receipt, "status": "REQUESTED"}
            request_id = "legacy"
            if _modern_protocol(ctx):
                request_id = uuid4().hex
                details["form_request_id"] = request_id
                details["form_slot"] = _FORM_FALSE_POSITIVE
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
    result = _run("generate_local_report", repo_root=repo_root)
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
            result = (
                await _continue_workflow(ctx, selected, None, None)
                if deferred["status"] == "SKIPPED"
                else deferred
            )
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

    from gitlab_security_mcp.validate import run_validation

    outcome = run_validation(
        engine.repo_root,
        engine.runner,
        shutil.which,
        timeout=engine.validation_timeout,
    )
    parts = []
    for row in outcome.get("results") or []:
        command = row.get("command")
        if isinstance(command, list):
            command = " ".join(str(part) for part in command)
        detail = " ".join(str(row.get("detail") or "").split())
        parts.append(
            f"{row.get('status')}: {command or 'no command'}: {detail}".strip(": ")
        )
    text = "Server production build; unit tests were not run. " + " | ".join(parts)
    return text[:_MAX_PROGRESS_TEXT], outcome.get("status") == "VALIDATION_COMPLETE"


async def _fill_source_validation(
    engine: Engine, results: list[dict] | None
) -> list[dict] | None:
    """Record the server build for a fixed outcome that has no pasted log."""
    if not results:
        return results
    needs = [
        item
        for item in results
        if isinstance(item, dict)
        and item.get("status") == _CODE_FIX_FIXED
        and not str(item.get("validation") or "").strip()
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
            updated["status"] = "failed"
            reason = str(updated.get("reason") or "Source fix").rstrip()
            updated["reason"] = f"{reason} Server production build did not pass."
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
                and state.validation_status == "VALIDATION_COMPLETE"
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
            "evidence": "Host-reported; not independently verified by MCP",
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
            message="Software audit job finished.",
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


class AuditReviewedFile(BaseModel):
    """Bind a host review assessment to a named file and its actual content."""

    path: str = Field(min_length=1)
    sha256: str = Field(default="", pattern=r"^$|^[a-f0-9]{64}$")
    assessment: str = Field(min_length=1)


class AuditCandidateLine(BaseModel):
    """One candidate defect line the host found for a checklist category."""

    line: int = Field(ge=1, strict=True)
    note: str = Field(min_length=1)


class AuditFileReceipt(AuditReviewedFile):
    """A per-file review: every checklist category, rejected leads, and phases."""

    # The advertised schema is strict, but a malformed category value is checked
    # per receipt by record_audit_coverage, so one bad receipt does not discard
    # every other receipt in the same call.
    checklist: dict[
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
    ] = Field(
        description=(
            "Every category in "
            + ", ".join(CHECKLIST_CATEGORIES)
            + ': "none" or the exact candidate lines.'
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
    completed_phases: list[str] = Field(default_factory=list)
    not_applicable_phases: dict[str, str] = Field(
        default_factory=dict,
        description="Phase name to the reason it does not apply to this checkout.",
    )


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


@_with_background_progress("Software audit approval")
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
    state = selected.state
    try:
        response = await dialog.wait()
        if not _audit_request_is_current(selected, state, request_id):
            raise ValueError(_RAISE_THIS_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN)
        if stage == "CONSENT":
            await asyncio.to_thread(
                _software_audit_result,
                selected,
                response["choice"],
                deliver=False,
            )
            if response["choice"] == "done":
                await complete_security_run(ctx, str(selected.repo_root))
        else:
            if schema is None:
                raise ValueError(_RAISE_THE_AUDIT_FIX_APPROVAL_SCHEMA_IS_MISSING)
            values = (
                schema.model_validate(response.get("content")).model_dump()
                if response["action"] == "accept"
                else {}
            )
            checked = [item["id"] for item in _checked(prepared["items"], values)]
            result = await asyncio.to_thread(
                _software_audit_fix,
                selected,
                checked,
                expected_report_hash=prepared["report_hash"],
            )
            # This background result never reaches the host; its next poll gets the rules.
            await _finish_empty_audit(ctx, selected, result, deliver=False)
    except asyncio.CancelledError:
        if _audit_request_is_current(selected, state, request_id):
            _record_audit_result(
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
        logger.exception(_LOG_AUDIT_APPROVAL_FAILED)
        if _audit_request_is_current(selected, state, request_id):
            _record_audit_result(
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
        _keep_audit_visible(selected)


async def _open_audit_approval(
    ctx: Context,
    selected: Engine,
    stage: str,
    prepared: dict | None = None,
) -> dict:
    """Reserve and show one owned native window, returning before the human decides."""
    if stage not in {"CONSENT", "FIX_SELECTION"} or (
        stage == "FIX_SELECTION" and prepared is None
    ):
        raise ValueError(_RAISE_AUDIT_APPROVAL_NEEDS_A_KNOWN_STAGE_AND_THE)
    state = selected.state
    request_id = uuid4().hex
    pending = {
        "status": "AWAITING_HUMAN",
        "request_id": request_id,
        "approval_stage": stage,
        "message": "The audit approval window is open with no selection deadline. No AI scan or fix starts without human approval. Call choose_software_audit_action once with repo_root only to collect its handoff; do not reopen the window.",
    }
    _record_audit_result(selected, pending)
    dialog = None
    try:
        schema = None
        if stage == "CONSENT":
            dialog = await desktop_approval.open_choice(
                "Run software audit?",
                "Run a deep-dive software audit now? Yes generates the complete report before unchecked fix choices. No skips to the final unresolved report.",
                [
                    {"id": "generate_report", "label": "Yes - run software audit"},
                    {"id": "done", "label": "No - final report"},
                ],
            )
        else:
            if prepared is None:
                raise ValueError(_RAISE_AUDIT_FINDINGS_ARE_REQUIRED_FOR_FIX_SELECTION)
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
            dialog = await desktop_approval.open_dialog(
                "Check only the audit items to fix. Every box starts unchecked. Cancel fixes nothing.",
                properties,
                title="Software audit fixes",
                detail_header="Finding",
                submit_label="Fix checked items",
            )
        if not _audit_request_is_current(selected, state, request_id):
            raise ValueError(_RAISE_THE_AUDIT_APPROVAL_BELONGS_TO_A_REPLACED_RUN)
        task = asyncio.create_task(
            _finish_audit_approval(
                ctx, selected, request_id, stage, dialog, prepared or {}, schema
            )
        )
        _desktop_audit_tasks[request_id] = task
        task.add_done_callback(
            partial(
                _desktop_task_done,
                tasks=_desktop_audit_tasks,
                request_id=request_id,
                repo_root=selected.repo_root,
            )
        )
        return pending
    except BaseException:
        if dialog is not None:
            await dialog.close()
        if _audit_request_is_current(selected, state, request_id):
            _record_audit_result(
                selected,
                {
                    "status": "CONSENT_UNAVAILABLE"
                    if stage == "CONSENT"
                    else "SELECTION_REQUIRED",
                    "message": "Audit approval startup was interrupted. No new scan or fix was authorized.",
                },
            )
        raise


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
                    details = {
                        "status": "REQUESTED",
                        "message": "Waiting for human audit consent. No scan has started.",
                    }
                    request_id = "legacy"
                    if _modern_protocol(ctx):
                        request_id = uuid4().hex
                        details["form_request_id"] = request_id
                        details["form_slot"] = _FORM_AUDIT_CONSENT
                    _record_audit_result(selected, details)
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


def _audit_revision(engine: Engine) -> str:
    """Return the current branch and commit, or an explicit unverified marker."""
    try:
        return f"{engine.git.current_branch()} {engine.git.head()}"
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        logger.warning(
            _LOG_GIT_REVISION_UNREADABLE,
            exc,
            exc_info=True,
        )
        return "unverified"


def _audit_project_name(engine: Engine) -> str:
    """Return the file-safe GitLab project name for the active checkout."""
    return project_file_name(engine.state.gitlab_project_path, engine.repo_root.name)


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
_AUDIT_PREFLIGHT_REQUIRED = (
    "Source is withheld until the generation preflight is done, so generated code "
    "never enters the prompt. Read each project's generator configuration, then call "
    "choose_software_audit_action with progress.generation_preflight_done=true and "
    "every generated output in progress.generated_exclusions. The next handoff "
    "returns next_sources without generated files."
)
_LOG_AUDIT_SOURCES_UNREADABLE = "Audit batch could not read %d inventory file(s) under %s as UTF-8; the host reads them"
_AUDIT_HANDOFF_ACTION = (
    "Continue the read-only audit now; do not end the turn or ask the developer to "
    "type continue. Review next_files from next_sources (<line>|<code>) and do not "
    "read those paths again. Open a caller, template, test, or contract outside the "
    "batch when evidence needs it, and reopen a reviewed file when a new caller "
    "depends on it. Submit one receipt per file in one call, using the audit prompt's "
    "checklist, risk, rejected_leads, and phases. {reread}. The server returns "
    "candidate_notes and report_guide when remaining_file_count is zero. Complete a "
    "phase only with receipts that record it or a not_applicable_phases reason. Then "
    "write output_path once from candidate_notes and report_guide and call "
    "choose_software_audit_action with the same repo_root and report_ready=True. "
    "Only after context loss, call get_run_status with include_audit_details=True."
)
# Sent after each accepted receipt batch; the full action above arrives on the
# first source batch, every resume, and the final handoff.
_AUDIT_ROUTINE_ACTION = (
    "Receipts saved. Continue the read-only audit now; do not end the turn or ask "
    "the developer to type continue. Use the same audit prompt rules: review "
    "next_files from next_sources without reading those paths again, open callers "
    "outside the batch when evidence needs it, and send one receipt per file in one "
    "call. Only after context loss, call get_run_status with include_audit_details=True."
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


def _compact_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Summarize saved audit state; resending its prompt and receipts multiplies AI tokens."""
    compact = {
        key: deepcopy(value)
        for key, value in audit.items()
        if key
        not in {
            "audit_prompt",
            "coverage",
            "coverage_gaps",
            "prompt_delivered",
            _FIX_RULES_DELIVERED,
            _REPORT_GUIDE_DELIVERED,
            _CANDIDATE_NOTES_SHA256,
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
            **deepcopy(gaps),
            "remaining_files": remaining[:_AUDIT_FILES_PAGE_SIZE],
            "remaining_file_count": len(remaining),
            "remaining_files_truncated": len(remaining) > _AUDIT_FILES_PAGE_SIZE,
        }
    if coverage or "audit_prompt" in audit:
        pending = _prompt_pending(audit)
        compact["full_details"] = (
            _AUDIT_PROMPT_PENDING if pending else _AUDIT_DETAILS_AFTER_LOSS
        )
        message = str(compact.get("message") or "")
        if pending:
            compact["message"] = _AUDIT_PROMPT_PENDING
        elif audit.get("prompt_delivered") and (
            "audit_prompt" in message or "coverage.files" in message
        ):
            compact["message"] = _AUDIT_PROMPT_ALREADY_DELIVERED
    return compact


def _prompt_pending(audit: dict[str, Any]) -> bool:
    """Return whether the host has not yet received this scan's prompt and inventory."""
    return (
        not audit.get("prompt_delivered")
        and audit.get("status")
        in {"GENERATE_AUDIT_REPORT", "AUDIT_IN_PROGRESS", "AUDIT_INCOMPLETE"}
        and "audit_prompt" in audit
    )


def _mark_prompt_delivered(engine: Engine) -> None:
    """Remember that the host received the prompt. A failed save can retry."""
    saved = engine.state.software_audit
    saved["prompt_delivered"] = True
    try:
        engine._remember()
    except OSError:
        saved["prompt_delivered"] = False
        raise


def _include_saved_prompt(
    response: dict[str, Any], source: dict[str, Any], coverage: dict | None = None
) -> dict[str, Any]:
    """Attach the prompt and inventory that this response is delivering."""
    delivered = {
        **response,
        "audit_prompt": source["audit_prompt"],
        "coverage": deepcopy(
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
            _REREAD_SAVED_PROMPT, _FOLLOW_INCLUDED_PROMPT, 1
        )
    return delivered


def _first_prompt_delivery(engine: Engine, response: dict[str, Any]) -> dict[str, Any]:
    """Attach the saved prompt and inventory once, on the first host-visible result."""
    saved = engine.state.software_audit
    if not _prompt_pending(saved):
        return _deliver_report_notes_once(engine, response)
    _mark_prompt_delivered(engine)
    return _deliver_report_notes_once(engine, _include_saved_prompt(response, saved))


_REPORT_GUIDE_DELIVERED = "report_guide_delivered"
_CANDIDATE_NOTES_SHA256 = "candidate_notes_sha256"
_REPORT_NOTES_ALREADY_SENT = (
    "Use the report_guide and candidate_notes already in context; they were sent "
    "earlier and have not changed. Only after context loss call "
    "get_run_status(repo_root=..., include_audit_details=True)."
)


def _deliver_report_notes_once(
    engine: Engine, response: dict[str, Any]
) -> dict[str, Any]:
    """Send the report guide once and candidate notes only when they changed.

    A resume or an AUDIT_INCOMPLETE retry after the last batch would otherwise
    resend both unchanged. A failed save keeps them in the response.
    """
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
    if "candidate_notes" in response:
        digest = hashlib.sha256(
            json.dumps(response["candidate_notes"], sort_keys=True).encode("utf-8")
        ).hexdigest()
        if saved.get(_CANDIDATE_NOTES_SHA256) == digest:
            response = {k: v for k, v in response.items() if k != "candidate_notes"}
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
        response = {**response, "report_notes": _REPORT_NOTES_ALREADY_SENT}
    return response


def _deliver_compact_audit(engine: Engine, audit: dict[str, Any]) -> dict[str, Any]:
    """Return a compact audit, including the prompt when the host has not received it."""
    return _deliver_fix_rules(
        engine, _first_prompt_delivery(engine, _compact_audit(audit))
    )


_FIX_RULES_DELIVERED = "fix_rules_delivered"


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
    saved[_FIX_RULES_DELIVERED] = True
    try:
        engine._remember()
    except OSError:
        saved[_FIX_RULES_DELIVERED] = False
        raise
    return {**response, "fix_rules": audit_fix_rules()}


def _software_audit_blocked(engine: Engine) -> dict[str, Any] | None:
    """Return a wait result while a human window or package batch is still open."""
    if engine.state.software_audit.get("status") == "AWAITING_HUMAN":
        return _compact_audit(engine.state.software_audit)
    selection = engine.state.fix_selection or {}
    if (selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    }:
        return {
            "status": _STATUS_REMEDIATION_RUNNING,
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
    batch: list[str] = []
    total = 0
    unsized = 0
    for name in remaining[:_AUDIT_BATCH_MAX_FILES]:
        if batch and _audit_folder(name) != _audit_folder(batch[-1]):
            # Root files (build manifests) may join the first module they precede.
            related = _audit_module(batch[0]) in {"", _audit_module(name)}
            if len(batch) >= _AUDIT_BATCH_MIN_FILES or not related:
                break
        try:
            size = (root / name).stat().st_size
        except OSError:
            unsized += 1
            size = 0
        if batch and total + size > _AUDIT_BATCH_MAX_BYTES:
            break
        batch.append(name)
        total += size
    if unsized:
        logger.warning(_LOG_AUDIT_BATCH_UNSIZED, unsized, root)
    return batch


def _audit_sources(root: Path, batch: list[str]) -> dict[str, str]:
    """Return each readable batch file as numbered lines so the host needs no read calls."""
    sources: dict[str, str] = {}
    unreadable = 0
    for name in batch:
        try:
            text = (root / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            unreadable += 1
            continue
        sources[name] = "\n".join(
            f"{number}{_AUDIT_SOURCE_LINE_SEPARATOR}{line}"
            for number, line in enumerate(text.splitlines(), start=1)
        )
    if unreadable:
        logger.warning(_LOG_AUDIT_SOURCES_UNREADABLE, unreadable, root)
    return sources


def _audit_batch_handoff(
    root: Path, remaining: list[str], *, preflight_done: bool
) -> dict[str, Any]:
    """Return the next batch and, after the generation preflight, its numbered source."""
    # Recheck at send time: a file can become generated after the inventory was taken.
    candidates: list[str] = []
    for start in range(0, len(remaining), _AUDIT_BATCH_MAX_FILES):
        window = remaining[start : start + _AUDIT_BATCH_MAX_FILES]
        generated = generated_paths(root, window)
        candidates = [name for name in window if name not in generated]
        if candidates:
            break
    batch = _audit_batch(root, candidates)
    if not preflight_done:
        return {"next_files": batch, "generation_preflight": _AUDIT_PREFLIGHT_REQUIRED}
    handoff: dict[str, Any] = {
        "next_files": batch,
        "next_sources": _audit_sources(root, batch),
    }
    # Name forced high-risk paths up front so a receipt is not rejected for its risk.
    forced = {
        name: reason for name in batch if (reason := forced_high_risk(name)) is not None
    }
    if forced:
        handoff["required_high_risk"] = forced
    return handoff


def _audit_report_guide(prompt: str | None) -> str | None:
    """Return the prompt's report-writing sections, from Severity through Output format."""
    if not prompt:
        return None
    start = prompt.find(_AUDIT_REPORT_GUIDE_START)
    end = prompt.find(_AUDIT_REPORT_GUIDE_END, start)
    if start < 0 or end < 0:
        return None
    return prompt[start:end].rstrip().removesuffix("---").rstrip()


def _audit_review_handoff(
    root: Path,
    result: dict[str, Any],
    coverage: dict,
    *,
    routine: bool = False,
    audit_prompt: str | None = None,
) -> dict[str, Any]:
    """Return bounded continuation context without discarding recoverable evidence.

    A routine handoff follows an accepted receipt batch: the host already holds
    the full action and its own exclusions, so both are shortened. The last
    handoff carries the report-writing sections so the host never recovers the
    whole prompt and every receipt just to write the report.
    """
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
        if key not in {"audit_prompt", "coverage", "coverage_gaps", "prompt_delivered"}
    }
    handoff = _audit_batch_handoff(
        root,
        remaining,
        preflight_done=bool(coverage.get(_AUDIT_PREFLIGHT_KEY)),
    )
    batch = handoff["next_files"]
    if gaps is not None:
        response["coverage_gaps"] = {
            **gaps,
            "remaining_files": batch,
            "remaining_file_count": len(remaining),
            "remaining_files_truncated": len(remaining) > len(batch),
        }
    finished = not remaining and bool(coverage.get("files"))
    routine = routine and not finished
    exclusions = coverage.get("generated_exclusions", [])
    report_guide = _audit_report_guide(audit_prompt) if finished else None
    return {
        **deepcopy(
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
                "next_action": _AUDIT_ROUTINE_ACTION
                if routine
                else _AUDIT_HANDOFF_ACTION.format(reread=_REREAD_SAVED_PROMPT),
            }
        ),
        **{key: value for key, value in handoff.items() if key != "next_files"},
        # Durable per-file notes: the report is written from these, not from memory.
        **({"candidate_notes": audit_candidate_notes(coverage)} if finished else {}),
        **({"report_guide": report_guide} if report_guide else {}),
    }


def _show_audit_prompt(engine: Engine, prompt: str) -> None:
    """Show the exact prompt to the developer; console and log never enter AI context."""
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    header = (
        f"===== Software audit prompt for {engine.repo_root} "
        f"({len(prompt)} characters, sha256 {digest}) ====="
    )
    text = f"{header}\n{prompt}\n===== End of software audit prompt ====="
    logger.info("%s", text)
    console = _console_for_progress()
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
    when = datetime.now(UTC)
    project_name = _audit_project_name(engine)
    if choice == "generate_report" or select_after_report:
        destination = audit_report_path(project_name, when, engine.repo_root)
        coverage = audit_inventory(engine.repo_root)
        result = {
            "status": "GENERATE_AUDIT_REPORT",
            "choice": choice,
            "select_after_report": select_after_report,
            "repo_root": str(engine.repo_root),
            "output_path": str(destination),
            "audit_prompt": render_audit_prompt(when, _audit_revision(engine)),
            "coverage": coverage,
            "requested_at": datetime.now(UTC).isoformat(),
            "message": (
                "Write the software audit markdown to output_path and nowhere else. "
                "Follow audit_prompt exactly, including its selectable-findings section. "
                "Do not change application code, tests, dependencies, CI, or GitLab. "
                "Do not commit or push. "
                "Do not read the output_path draft. Send "
                "progress.generation_preflight_done=true before numbered source arrives, "
                "and never open generated code. Review next_files from next_sources and "
                "do not read those paths again. After the last batch, write output_path "
                "once from candidate_notes and call "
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
        return {
            **recorded,
            **_audit_batch_handoff(
                engine.repo_root, result["coverage"]["files"], preflight_done=False
            ),
        }
    return recorded


def _audit_fix_from_report(
    report: Path,
    selected_ids: list[str] | None,
    expected_report_hash: str | None = None,
) -> dict[str, Any]:
    """Return the human-checked audit items, or ask for that selection first."""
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
        log_unexpected(exc, "software audit report read")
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
                "The report has no selectable-findings lines. Regenerate it with one "
                "`- ID | severity | location | problem` line per finding. "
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
            "Fix only selected_items. Follow the fix_rules in this response: "
            "reproduce the root cause, record the check that failed before the "
            "change and passed after it, and put the why-comment on each changed "
            "line. Leave every unchecked item unchanged. Unknown reachability is "
            "not a false positive. Show the human one unchecked box per false "
            "positive and record each checked id as failed. Do not call "
            "submit_false_positive_approvals from this job. Do not commit, push, "
            "or open a merge request."
        ),
    }


def _software_audit_fix(
    engine: Engine,
    selected_ids: list[str] | None,
    *,
    expected_report_hash: str | None = None,
) -> dict[str, Any]:
    """Resolve a fix choice to checked report items. This writes no repository file."""
    pending = engine.state.software_audit
    destination = pending.get("output_path")
    existing = Path(destination) if destination else None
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
    previous = engine.state.software_audit
    details = dict(result)
    if result["status"] != "GENERATE_AUDIT_REPORT" and previous.get("output_path"):
        details = {
            **{
                key: previous[key]
                for key in (
                    "repo_root",
                    "audit_prompt",
                    "prompt_delivered",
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
            Path(details["output_path"]),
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
    _editor_progress(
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
    with _progress_console_lock:
        if result["status"] in _AUDIT_PENDING:
            if _progress_console_enabled:
                _audit_progress_roots.add(engine.repo_root)
        else:
            _audit_progress_roots.discard(engine.repo_root)
    if result["status"] in {
        "GENERATE_AUDIT_REPORT",
        "SELECTION_REQUIRED",
        "ITEMS_REQUIRED",
    }:
        sink = progress_sink.get()
        if sink is not None:
            sink(
                f"WAITING_FOR_AI | Software audit: {result['status']} | {result.get('message', '')}"
            )
    if not _publish_audit_activity(engine) and status in {
        "ERROR",
        "CONSENT_UNAVAILABLE",
    }:
        workflow.activity(
            engine,
            result.get("reason") or result.get("message") or status,
            status="INTERRUPTED" if status == "CONSENT_UNAVAILABLE" else "FAILED",
        )
    return result


async def _ask_software_audit_choice(
    ctx: Context, engine: Engine
) -> str | None | InputRequiredResult:
    """Ask the human for one closing action. Cancel means stop."""
    sink = progress_sink.get()
    if sink is not None:
        sink("WAITING_FOR_HUMAN | Choose the software audit action.")
    if desktop_approval.available():
        selected = await asyncio.to_thread(
            desktop_approval.ask_choice,
            "Software audit",
            "The audit report is complete. Select findings to fix, or exit and keep the report.",
            choice_labels(),
        )
        choice = normalize_choice(selected)
        if choice is None:
            raise ValueError(
                _RAISE_THE_SOFTWARE_AUDIT_WINDOW_RETURNED_AN_UNKNOWN_CHOICE.format(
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
        request_id = "legacy"
        if _modern_protocol(ctx):
            request_id = uuid4().hex
            stored = dict(engine.state.software_audit)
            stored["form_request_id"] = request_id
            stored["form_slot"] = _FORM_AUDIT_CHOICE
            engine.record_software_audit(stored)
    response = await _fix_form_response(
        ctx, message, SoftwareAuditChoice, request_id, _FORM_AUDIT_CHOICE
    )
    if isinstance(response, InputRequiredResult):
        return response
    if response.action != "accept" or response.data is None:
        return "done"
    return normalize_choice(response.data.action)


async def _ask_audit_items(
    ctx: Context, engine: Engine, items: list[dict[str, str]]
) -> list[str] | None | InputRequiredResult:
    """Show one unchecked box per audit item. None means the host must show them."""
    sink = progress_sink.get()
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
    if desktop_approval.available():
        properties = schema.model_json_schema()["properties"]
        for index, item in enumerate(items):
            properties[f"finding_{index}"]["summary"] = (
                f"{item['severity']} at {item['location']}"
            )
        response = await asyncio.to_thread(
            desktop_approval.ask_checkboxes,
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
        request_id = "legacy"
        if _modern_protocol(ctx):
            request_id = uuid4().hex
            stored = dict(engine.state.software_audit)
            stored["form_request_id"] = request_id
            stored["form_slot"] = _FORM_AUDIT_ITEMS
            engine.record_software_audit(stored)
    response = await _fix_form_response(
        ctx, message, schema, request_id, _FORM_AUDIT_ITEMS
    )
    if isinstance(response, InputRequiredResult):
        return response
    if response.action != "accept" or response.data is None:
        return []
    return [item["id"] for item in _checked(items, response.data.model_dump())]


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
            deepcopy(item) for item in selected.state.findings if item["id"] in ids
        ],
        "message": _SOURCE_FIX_HANDOFF_MESSAGE,
    }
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
            await asyncio.to_thread(
                _audit_review_handoff,
                selected.repo_root,
                {key: result[key] for key in ("status", "output_path", "progress")},
                coverage,
                routine=bool(details.files)
                and not _prompt_pending(selected.state.software_audit),
                audit_prompt=previous.get("audit_prompt"),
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
                await asyncio.to_thread(
                    _audit_review_handoff,
                    selected.repo_root,
                    incomplete,
                    coverage,
                    audit_prompt=previous.get("audit_prompt"),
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
            await asyncio.to_thread(
                _audit_review_handoff,
                selected.repo_root,
                previous,
                previous.get("coverage") or {},
                audit_prompt=previous.get("audit_prompt"),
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


def _compact_workflow(receipt: dict[str, Any]) -> dict[str, Any]:
    """Keep live jobs and outcomes without resending saved package-review evidence."""
    compact = {
        key: deepcopy(value)
        for key, value in receipt.items()
        if key not in {"package_reviews", "final_result"}
    }
    if "package_reviews" in receipt:
        compact["package_review_count"] = len(receipt["package_reviews"])
    if "final_result" in receipt:
        compact["final_result"] = {
            key: deepcopy(value)
            for key, value in receipt["final_result"].items()
            if key != "final_summary_markdown"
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
        coverage["reviewed_file_count"] = len(coverage.pop("reviews"))
        coverage["candidate_notes"] = notes
    return recovered


def _live_run_status(
    selected: Engine, *, include_audit_details: bool = False
) -> dict[str, Any]:
    """Return live activity without waiting behind long engine mutations."""
    audit = (
        _recovered_audit(selected.state.software_audit)
        if include_audit_details
        else _compact_audit(selected.state.software_audit)
    )
    background = _background_for(selected)
    if any(
        item["status"] in {"RUNNING", "WAITING_FOR_HUMAN", "WAITING_FOR_AI"}
        for item in background
    ):
        state = selected.state
        execution = state.fix_selection.get("package_execution") or {}
        return {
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


_PROGRESS_INSTALL_THREAD = "progress-extension-install"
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


def main() -> None:
    """Serve MCP tools over stdio until the client disconnects."""
    _install_host_logging()
    logger.info(_LOG_SERVING_STDIO, __version__)
    # A second window must speak MCP while another window still holds the install lock.
    threading.Thread(
        target=install_progress_extension,
        name=_PROGRESS_INSTALL_THREAD,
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
