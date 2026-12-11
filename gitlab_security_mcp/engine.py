"""Phase machine for one local remediation run."""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import shutil
import threading
from collections.abc import Callable, Generator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import date
from inspect import signature
from pathlib import Path
from socket import getaddrinfo
from time import monotonic
from urllib.parse import urlsplit

import httpx

from gitlab_security_mcp.commands import (
    CommandRunner,
    progress_sink,
)
from gitlab_security_mcp.dependencies.aaa import generate_aaa_test
from gitlab_security_mcp.dependencies.alpine import AlpinePackages, ApkPins
from gitlab_security_mcp.dependencies.manifests import (
    GradleReport,
    PackageHit,
    iter_files,
    parse_gradle_report,
)
from gitlab_security_mcp.dependencies.releases import release_catalog
from gitlab_security_mcp.dependencies.remediate import apply_plan
from gitlab_security_mcp.dependencies.validate import (
    lint_rule_inventory,
    run_validation,
)
from gitlab_security_mcp.dependencies.versions import (
    parse_version,
)
from gitlab_security_mcp.fanout import MAX_WORKERS
from gitlab_security_mcp.git_ops import GitOps
from gitlab_security_mcp.gitlab.client import (
    DEFAULT_GITLAB_API_URL,
    GitLabClient,
    dismissal_is_confirmed,
)
from gitlab_security_mcp.progress.publish import drop_checkout
from gitlab_security_mcp.report import write_report
from gitlab_security_mcp.review.advisory import (
    CNA_PACKAGE_UNMATCHED,
    CNA_RECORD_MISSING,
    CNA_RECORD_UNPUBLISHED,
    CNA_VERSION_UNRESOLVED,
    PACKAGE_MISMATCH,
    AdvisoryClient,
    AdvisoryLookup,
)
from gitlab_security_mcp.review.official_docs import (
    OfficialDocs,
    manager_documentation,
)
from gitlab_security_mcp.review.qualification import (
    PACKAGE_ECOSYSTEMS,
    changed_dependency_files,
    license_review_problems,
    load_policy,
    review_manager_guidance,
    review_package,
    reviewed_license_policy,
    tree_snapshot,
)
from gitlab_security_mcp.review.source_findings import (
    assess_source,
    pending_source_reviews,
    source_review_matches,
)
from gitlab_security_mcp.state import REPORT_GENERATED, RunState
from gitlab_security_mcp.util import (
    PROGRESS_PUBLISH_FAILURES,
    atomic_write_text,
    log_task,
    log_unexpected,
    logged_lock,
    resolve_inside,
)
from gitlab_security_mcp.workflow import release_run

# Moved modules and tests read these names from this module. The tuple keeps
# the imports when this file no longer calls them directly.
_DELEGATED_IMPORTS = (
    PACKAGE_ECOSYSTEMS,
    PACKAGE_MISMATCH,
    RunState,
    apply_plan,
    assess_source,
    atomic_write_text,
    deepcopy,
    getaddrinfo,
    httpx,
    json,
    lint_rule_inventory,
    log_unexpected,
    manager_documentation,
    monotonic,
    os,
    parse_gradle_report,
    parse_version,
    re,
    resolve_inside,
    review_package,
    run_validation,
    tree_snapshot,
)

CONTAINER_PACKAGE_IDENTITY = "container_package"
_CONTAINER_SCANNING_CATEGORY = "container_scanning"
_CONTAINER_PACKAGE_ECOSYSTEM = "container"
_CONTAINER_PACKAGE_STRATEGY = "container_package_review"
_CONTAINER_CNA_WARNINGS = {
    CNA_RECORD_MISSING: (
        "WARNING: The CVE CNA security site does not yet have a record for this "
        "GitLab finding."
    ),
    CNA_RECORD_UNPUBLISHED: "WARNING: The CVE CNA record is not published.",
    CNA_PACKAGE_UNMATCHED: (
        "WARNING: The CVE CNA record does not identify this distribution package."
    ),
    CNA_VERSION_UNRESOLVED: (
        "WARNING: The CVE CNA record does not establish this package version's status."
    ),
}
_CONTAINER_PACKAGE_INSTRUCTIONS = (
    "\n- Identify the image's Dockerfile. Prefer GitLab's recommendation; otherwise verify the distribution target.\n"
    "- After approval, use overridable stage-scoped version ARGs in quoted constraints; "
    "avoid collisions and preserve unrelated instructions.\n"
    "- No local image build. Record unverified until a separate build and scan."
)
_RELEASE_RUNTIME_REVIEW_GUIDANCE = (
    " Check supported runtimes, module loading and production and test callers. "
    "Do not infer incompatibility solely from ESM/CommonJS or declared ranges. "
    "Document known exclusions; disclose unknown compatibility."
)
_VALIDATION_NOT_RUN_APPLICATION_FAILED = "NOT_RUN_FIX_APPLICATION_FAILED"
_ROLLBACK_RESTORED = "ROLLED_BACK"
_CHECK_PASSED = "PASSED"
_PACKAGE_APPLICATION_FAILED = "The planned fix could not be applied."
_PACKAGE_STEP_SUCCESS_STATUSES = frozenset(
    {"QUALIFIED", "APPLIED", "VALIDATION_COMPLETE"}
)
_PACKAGE_BATCH_FAILURE_REASON = "One or more approved updates were not accepted; see the per-finding outcomes in the final report."
_DEPENDENCY_EDIT_PROGRESS = "Dependency/configuration edit and lockfile refresh finished in {:.1f} ms with status={}; {}"
_DEPENDENCY_EDIT_VALIDATION_FOLLOWS = (
    "production build/dependency verification follows without tests."
)
_DEPENDENCY_EDIT_VALIDATION_NOT_STARTED = (
    "the edit was not applied; production validation of this edit was not started."
)

_RAISE_REPO_ROOT_CONTAINS_AN_UNRESOLVED_HOST_PLACEHOLDER_SET = "REPO_ROOT contains an unresolved host placeholder. Set REPO_ROOT to the absolute application checkout path, or call run_prechecks(repo_root=<absolute checkout path>). Restart the MCP server after changing its configuration."
_RAISE_REPOSITORY_DIRECTORY_DOES_NOT_EXIST_SET_REPO_ROOT = "Repository directory does not exist: {}. Set REPO_ROOT or call run_prechecks(repo_root=<absolute checkout path>)."
_RAISE_CALL_SELECT_PACKAGE_VERSION_BEFORE_APPROVAL_THE_ADVISORY = "Call select_package_version before approval: the advisory fix is only a minimum, not proof of the latest supported runtime-compatible stable release"
_RAISE_PAID_OR_RESTRICTED_LICENSE_AUTOMATIC_UPGRADE_BLOCKED_FLAG = "PAID OR RESTRICTED LICENSE: automatic upgrade blocked; flag this target for user investigation even when an older version or corporate approval is free."
_RAISE_SOURCE_REVIEW_IS_ONLY_SUPPORTED_FOR_SOURCE_CONFIGURATION = (
    "source_review is only supported for source/configuration SAST or IaC findings"
)
_RAISE_NO_DNS_ADDRESSES_RETURNED = "No DNS addresses returned"
_RAISE_CHECKOUT_VERIFICATION_FAILED_CURRENT_BRANCH_IS = (
    "Checkout verification failed. Current branch is {}."
)
_RAISE_SERVER_SHUTDOWN_INTERRUPTED_THE_APPROVED_PACKAGE_BATCH = (
    "Server shutdown interrupted the approved package batch."
)
_LATEST_ELIGIBLE_TARGET_MISMATCH = "The latest eligible target is {!r}, but the release review does not identify that exact target."
_RAISE_LATEST_ELIGIBLE_TARGET_IS_AFFECTED = "Latest eligible target {} is affected by public advisory evidence; manual investigation required"
_RAISE_TARGET_ADVISORY_PACKAGE_MISMATCH = "Target advisory evidence does not match the requested package; manual investigation required"
_PNPM_BATCH_RESOLUTION_MISSING = (
    "The approved pnpm override plan has no lockfile or selector evidence."
)
_PNPM_BATCH_RESOLUTION_PASSED = "Approved pnpm overrides still resolve in the batch."
_PNPM_BATCH_RESOLUTION_OPERATION = "checking final pnpm batch resolution"
_PNPM_PHYSICAL_OVERRIDE_KEYS = (
    "manager",
    "strategy",
    "package",
    "installed",
    "target",
    "files",
    "pnpm_override_selectors",
    "gradle_alignment_members",
)
_LOG_PNPM_OVERRIDE_REUSED = "Reusing verified pnpm edit for %s from finding %s"
_GRADLE_ALIGNMENT_MISMATCH = (
    "Shared Gradle property did not align {package} to {target}; "
    "resolved {versions}, unresolved: {unresolved}."
)
_REUSED_PACKAGE_EDIT_DETAIL = (
    "Shares the verified dependency edit from {finding_id}; no files rewritten or "
    "package commands rerun. Final validation is still required."
)
_STATUS_PACKAGE_DEFERRAL_UNAVAILABLE = "PACKAGE_DEFERRAL_UNAVAILABLE"
_PACKAGE_DEFERRAL_UNAVAILABLE_REASON = "Only job 3 without a pending approval window or an approved selection can be deferred."
_STATUS_PACKAGE_DEFERRAL_REASON_REQUIRED = "PACKAGE_DEFERRAL_REASON_REQUIRED"
_PACKAGE_DEFERRAL_REASON_REQUIRED = (
    "Continue gathering exact-target evidence. To defer the package job, provide "
    "package_deferral_reason naming the required check that failed or could not be completed."
)
_PACKAGE_DEFERRAL_REASON = (
    "Unapproved package updates were deferred and remain unresolved. Blocker: {}"
)
# qualify_package_update is refused until the human selects, so reviews must travel
# with select_security_fixes; a stored review from an earlier call is still reused.
# A retry needs only what the review must match; the host already holds the rest.
_REVIEW_RETRY_PLAN_KEYS = (
    "ecosystem",
    "manager",
    "package",
    "installed",
    "target",
    "major_upgrade",
    "files",
)
_PROBLEM_SEPARATOR = " "
# A review that passed in a batch with other rejected reviews; reused on retry.
_ACCEPTED_PACKAGE_REVIEW = "acceptedPackageReview"
_PACKAGE_REVIEW_REQUIRED_MESSAGE = (
    "- For rows with a version_selection_tool, call it with that finding ID first. "
    "Review the selected target, not the advisory minimum. "
    "For every exact target, include upstream release and license documentation; "
    "license evidence fields such as obligations must be nonempty strings, not lists. "
    "Cite any "
    "shared_manager_documentation[manager_docs_ref].\n"
    "- Resolve reason or shared_review_reasons[reason_ref]. Missing runtime or caller evidence "
    "allows a disclosed build-only trial, including for major updates.\n"
    "- Retry with package_reviews keyed by finding ID. If review_id is returned, send "
    "{review_id, corrections:{changed top-level fields only}}; objects and lists replace whole fields. "
    "Otherwise send the exact-target review.\n"
    "- Submit identity and a specific blocked_reason for known framework/runtime, source adaptation, "
    "or licensing blockers; submit reviews for the others. Do not invent evidence.\n"
    "- No unchanged retries. Wait for final native human approval before editing. "
    "Do not call qualify_package_update now; the Windows form handles selected updates."
)
_UNVERIFIED_TARGET_WARNING = (
    "Public advisory bounds could not verify target {target} as unaffected. "
    "Human-approved compatibility validation may retain this update, but passing "
    "builds do not prove vulnerability resolution. Unit/integration tests are not run."
)
_RAISE_LATEST_ELIGIBLE_RELEASE_CANNOT_BE_PLANNED = (
    "Latest eligible release cannot be planned: {}"
)
_RAISE_DOCUMENTATION_REVIEW_MUST_IDENTIFY_THE_EXACT_ECOSYSTEM_PACKAGE = (
    "Documentation review must identify the exact ecosystem, package, and target"
)
_RAISE_MAVEN_WRAPPER_AND_MVN_ARE_UNAVAILABLE_DEPENDENCY_TREE = (
    "Maven wrapper and mvn are unavailable; dependency tree not inspected"
)
_RAISE_MAVEN_DID_NOT_REPORT_THIS_COORDINATE_AS_RESOLVED = (
    "Maven did not report this coordinate as resolved; absence is not a false positive"
)
_RAISE_MAVEN_REPORTED_AN_UNSUPPORTED_RESOLVED_VERSION = (
    "Maven reported an unsupported resolved version"
)
_RAISE_CHECKOUT_CHANGED_DURING_GRADLE_DEPENDENCY_INSPECTION_RETRY_AGAINST = (
    "Checkout changed during Gradle dependency inspection; retry against a stable tree."
)
_RAISE_GRADLE_CONFIGURATION_MUST_BE_AN_EXACT_SCANNER_SUPPLIED = (
    "Gradle configuration must be an exact scanner-supplied configuration name"
)
_RAISE_GRADLE_WRAPPER_AND_GRADLE_ARE_UNAVAILABLE_DEPENDENCY_TREE = (
    "Gradle wrapper and gradle are unavailable; dependency tree not inspected."
)
_RAISE_CANNOT_REUSE_A_BRANCH_WITH_A_DIRTY_WORKING = (
    "Cannot reuse a branch with a dirty working tree or Git operation in progress"
)
_RAISE_PROVIDE_THE_COMPLETE_COMPATIBILITY_LICENSE_REVIEW_FOR_THIS = "Provide the complete compatibility/license review for this exact package and target."
_RAISE_THE_APPROVED_PACKAGE_BATCH_BELONGS_TO_A_REPLACED = (
    "The approved package batch belongs to a replaced run."
)
_RAISE_CHECKOUT_CHANGED_OUTSIDE_THE_APPROVED_BATCH_REVIEW_THE = "Checkout changed outside the approved batch. Review the changes and obtain fresh documentation evidence."
_RAISE_CALL_QUALIFY_PACKAGE_UPDATE_WITH_DOCUMENTATION_LICENSE_REVIEW = "Call qualify_package_update with documentation, license review or configured policy, and passing checks before this edit"
_RAISE_CHECKOUT_OR_QUALIFICATION_POLICY_CHANGED_REQUALIFY_THE_EXACT = (
    "Checkout or qualification policy changed; requalify the exact plan"
)
_RAISE_QUALIFICATION_POLICY_CHANGED_ISOLATION_REQUIRES_A_FRESH_REVIEW = (
    "Qualification policy changed; isolation requires a fresh review"
)
_RAISE_VERSION_ALIGNMENT_DOCUMENT_MOVED_OUTSIDE_THE_CHECKOUT = (
    "Version-alignment document moved outside the checkout"
)
_RAISE_PACKAGE_QUALIFICATION_IS_MISSING = "Package qualification is missing"
_RAISE_PACKAGE_QUALIFICATION_PREDATES_BUILD_ONLY_NO_CODE_CHECKS = "Package qualification predates build-only/no-code checks; requalification is required"
_RAISE_QUALIFICATION_POLICY_CHANGED_AFTER_APPLICATION_RE_REVIEW_REQUIRED = (
    "Qualification policy changed after application; re-review required"
)
_RAISE_PRODUCTION_BUILD_VALIDATION_FAILED_OR_IS_INCOMPLETE_CANDIDATE = (
    "Production build validation failed or is incomplete; candidate cannot be accepted"
)
_RAISE_POST_UPDATE_CONFIGURED_PRODUCT_CHECKS_DID_NOT_PASS = (
    "Post-update configured product checks did not pass"
)
_RAISE_GITLAB_DISMISSAL_HAS_NO_MATCHING_INDEPENDENT_READ_BACK = (
    "GitLab dismissal has no matching independent read-back proof"
)
_RAISE_A_BLOCKED_PACKAGE_REQUIRES_AN_EXPLICIT_EVIDENCE_BASED = (
    "A blocked package requires an explicit evidence-based reason."
)
_RAISE_GRADLE_DID_NOT_RESOLVE_THE_EXACT_FIXED_VERSION = "Gradle did not resolve the exact fixed version in every required configuration; a missing dependency/configuration or a declaration/pin alone is not remediation"
_RAISE_MAVEN_DEPENDENCY_TREE_DID_NOT_CONFIRM_THE_EXACT = (
    "Maven dependency tree did not confirm the exact overridden fixed version"
)
_RAISE_MAVEN_DEPENDENCY_INSPECTION_EXITED = "Maven dependency inspection exited {}: {}"
_RAISE_CHECKOUT_CHANGED_DURING_MAVEN_DEPENDENCY_INSPECTION = (
    "Checkout changed during Maven dependency inspection"
)
_RAISE_TRUNCATED_MAVEN_DEPENDENCY_OUTPUT_HAS_NO_COMPLETE_LOCAL = (
    "Truncated Maven dependency output has no complete local log"
)
_RAISE_MAVEN_DEPENDENCY_LOG_EXCEEDS_THE_8_MIB_INSPECTION = (
    "Maven dependency log exceeds the 8 MiB inspection limit"
)

_LOG_CORPORATE_DNS_FAILED = "Corporate DNS check failed: %s"
_LOG_PULL_CHECKOUT_FAILED = "Could not check out main before pull: %s"
_LOG_PULL_FAILED = "Pull %s of main failed: %s"
_LOG_PNPM_PREPARATION_FAILED = "pnpm preparation failed: %s"
_LOG_GIT_DIFF_FAILED = "Could not read the git diff for the local report: %s"
_LOG_WORK_TREE_FAILED = "Git work-tree verification failed: %s"
_LOG_BRANCH_PREPARATION_FAILED = "Security branch preparation failed for %s: %s"
_LOG_PROJECT_DISCOVERY_FAILED = "GitLab project discovery failed: %s"
_LOG_MAVEN_INSPECTION_FAILED = "Maven dependency inspection unavailable: %s"
_LOG_GRADLE_INSPECTION_FAILED = "Gradle dependency inspection unavailable: %s"
_DEPENDENCY_RESOLUTION_CHECK = "dependency_resolution"
NOT_FALSE_POSITIVE = "NOT_FALSE_POSITIVE"
_CHECK_NOT_RUN = "NOT_RUN"
_TESTS_DISABLED_REASON = (
    "Unit/integration tests are disabled during package remediation."
)
_BUILD_SKIPPED_RESOLUTION = (
    "Production builds were not run because required dependency resolution failed."
)
_LOG_GRADLE_TARGET_REJECTED = "Gradle target verification rejected an update: %s"
_CHECK_DIAGNOSTIC_FIELDS = (
    "kind",
    "status",
    "command",
    "cwd",
    "exit_code",
    "detail",
    "stdout_log_path",
    "stderr_log_path",
    "finding_id",
    "package",
    "expected_version",
    "required_configurations",
    "observed_configuration_versions",
)

logger = logging.getLogger("gitlab_security_mcp")
_LOG_SECURITY_LOG_REVIEW_BLOCKED_BRANCH_REUSE_ERROR = (
    "Security log review blocked branch reuse: %s error(s)"
)
_LOG_SKIPPING_POST_PULL_CLEAN_INSTALL_DISCOVERY_MUST = "Skipping post-pull clean/install; discovery must not run repository lifecycle hooks."
_LOG_PROGRESS = "Progress repo=%s finding=%s package=%s: %s"
_LOG_FIX_SELECTION_RETRY_REJECTED_REQUEST_OR_EVIDENCE = (
    "Fix selection retry rejected: request or evidence changed"
)
_LOG_FIX_SELECTION_REJECTED_FINDING_EVIDENCE_CHANGED = (
    "Fix selection rejected: finding evidence changed"
)
_LOG_REMEDIATION_BLOCKED_WITHOUT_CURRENT_HUMAN_PERMISSION = (
    "Remediation blocked without current human permission: %s"
)
_LOG_IGNORING_A_STALE_DESKTOP_APPROVAL_RESPONSE = (
    "Ignoring a stale desktop approval response"
)
_LOG_PRECHECK_FAILED = "precheck failed"
_LOG_MESSAGE = "%s"
_LOG_APPROVED_PACKAGE_EXECUTION_BLOCKED = "Approved package execution blocked"
_LOG_SKIPPING_INFORMATIONAL_PRE_EDIT_LINT_REMEDIATION_RUNS = "Skipping informational pre-edit lint; remediation runs only required production builds and dependency checks."
_LOG_IGNORING_A_STALE_DESKTOP_APPROVAL_STATUS_UPDATE = (
    "Ignoring a stale desktop approval status update"
)
_LOG_GIT_ORIGIN_DID_NOT_NAME_A_PROJECT = (
    "Git origin did not name a project; using GITLAB_PROJECT_ID"
)
_LOG_GITLAB_FALSE_POSITIVE_DISMISSAL_FAILED_FOR = (
    "GitLab false-positive dismissal failed for %s: %s"
)
_LOG_COULD_NOT_PUBLISH_STEP_PROGRESS = "Could not publish step progress"
_LOG_COULD_NOT_CLOSE_GITLAB_CLIENT_AFTER_INITIALIZATION = (
    "Could not close GitLab client after initialization failure"
)
_LOG_COULD_NOT_CLOSE_ADVISORY_CLIENT_AFTER_INITIALIZATION = (
    "Could not close advisory client after initialization failure"
)
_DEFAULT_VALIDATION_TIMEOUT_SECONDS = 600
_CORPORATE_HOST = "nexus.ert.com"
_HTTPS_PORT = 443
_PROGRESS_CHECKING_CORPORATE_DNS = f"Checking corporate DNS for {_CORPORATE_HOST}"
_CORPORATE_DNS_ACTION = "Connect to corporate VPN first, then rerun run_prechecks."
_CORPORATE_DNS_REASON = f"Cannot resolve {_CORPORATE_HOST}. {_CORPORATE_DNS_ACTION}"
_DEPENDENCY_TREE_TIMEOUT_SECONDS = 120
_ORIGIN_BRANCH_CHECK_TTL_SECONDS = 120
_RELEASE_CATALOG_TTL_SECONDS = 15 * 60
_LOG_RELEASE_CATALOG_REUSED = (
    "Reused the %s release catalog for %s read %s seconds ago; no download"
)
_MAX_DEPENDENCY_LOG_BYTES = 8 * 1024 * 1024
_MAX_PROGRESS_LABEL_LENGTH = 200
_MAX_PROGRESS_STEP_LENGTH = 500
_PROGRESS_BAR_WIDTH = 20

AFTER_BRANCH = {
    "BRANCH_CREATED",
    "FINDINGS_LISTED",
    "FIXES_IN_PROGRESS",
    "VALIDATION_COMPLETE",
    "VALIDATION_INCOMPLETE",
    "VALIDATION_FAILED",
    REPORT_GENERATED,
}

PROGRESS_SEVERITIES = {
    "critical": "criticals",
    "high": "highs",
    "medium": "mediums",
    "low": "lows",
    "info": "infos",
    "unknown": "unknown-severity findings",
}


def _workspace_checkout() -> Path | None:
    """Return the Git checkout that contains this process, if one is open."""
    current = Path.cwd()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
        if candidate.parent == candidate:
            return None
    return None


def _package_review_problems(
    plan: dict, review: dict, *, license_required: bool
) -> list[str]:
    """Report every independent review gap at once so the host needs one retry.

    Without a corporate policy file the review's license terms are the approval,
    so their gaps are reported here too, not discovered on a later retry.
    """
    problems = []
    for check in (review_package, functools.partial(review_manager_guidance, plan)):
        try:
            check(review)
        except (ValueError, TypeError) as exc:
            problems.append(str(exc))
    if license_required:
        problems.extend(license_review_problems(review))
    return problems


def _review_retry_plan(plan: dict) -> dict:
    """Return the plan identity a review must match, not evidence the host already has."""
    return {key: deepcopy(plan[key]) for key in _REVIEW_RETRY_PLAN_KEYS if key in plan}


def _progress_severity(finding: dict) -> str:
    """Group display counts without changing the scanner's severity."""
    severity = str(finding.get("severity") or "unknown").strip().lower()
    if severity == "informational":
        severity = "info"
    return severity if severity in PROGRESS_SEVERITIES else "unknown"


def _serialized(method):
    """Serialize mutations while allowing independent finding evidence reads.

    Verification reserves its finding until its detached assessment is committed.
    Other tools retain exclusive access, including re-entrant nested calls.
    """
    parameters = signature(method)

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        """Reject calls after close and return detached results."""
        finding_id = parameters.bind(self, *args, **kwargs).arguments.get("finding_id")
        with self._tool_access(
            finding_id, verification=method.__name__ == "verify_security_finding"
        ):
            if self._closed:
                return {"status": "ERROR", "reason": "Engine is closed"}
            started = monotonic()
            self._progress(finding_id, f"{method.__name__} started")
            try:
                with log_task(method.__name__):
                    result = method(self, *args, **kwargs)
            except BaseException as exc:
                self._progress(
                    finding_id, f"{method.__name__} failed ({type(exc).__name__})"
                )
                raise
            result = deepcopy(result)
            outcome = result.get("decision") or result.get("status") or "complete"
            self._progress(
                finding_id,
                f"{method.__name__} finished: {outcome} ({monotonic() - started:.2f}s)",
            )
            return result

    return wrapper


class _ValidationRunner:
    """Share exact command evidence across detected checks and corporate policy."""

    def __init__(self, runner, root: Path):
        """Limit cached results to one validation of one checkout state."""
        self.runner = runner
        self.root = root
        self.results = {}

    def run(self, argv, **kwargs):
        """Execute each exact command once per working directory."""
        key = (tuple(argv), Path(kwargs.get("cwd", self.root)).resolve())
        if key not in self.results:
            self.results[key] = self.runner.run(argv, **kwargs)
        return self.results[key]


def _required_validation_failures(rows: list[dict]) -> list[dict]:
    """Keep only failures that can block the update."""
    return [
        row for row in rows if row.get("required") and row["status"] != _CHECK_PASSED
    ]


def _validation_diagnostics(result: dict) -> dict:
    """Keep actual build outcomes and compact failure evidence across rollback."""
    builds = [
        {key: row[key] for key in _CHECK_DIAGNOSTIC_FIELDS if key in row}
        for row in result.get("results", [])
        if row.get("kind") == "build"
    ]
    build_status = (
        _CHECK_NOT_RUN
        if not builds
        else "FAILED"
        if any(row["status"] == "FAILED" for row in builds)
        else "PASSED"
        if all(row["status"] == "PASSED" for row in builds)
        else "INCOMPLETE"
    )
    failures = [
        {key: row[key] for key in _CHECK_DIAGNOSTIC_FIELDS if key in row}
        for row in _required_validation_failures(result.get("results", []))
    ]
    return {
        "build_status": build_status,
        "build_checks": builds,
        "unit_tests": {"status": _CHECK_NOT_RUN, "reason": _TESTS_DISABLED_REASON},
        "failed_checks": failures,
        "summary": (
            f"Production build: {build_status}. {_TESTS_DISABLED_REASON} "
            + (
                result.get("build_skipped", "") + " "
                if result.get("build_skipped")
                else ""
            )
            + "; ".join(
                f"{row.get('kind') or 'validation'}: {row.get('detail') or row.get('command') or row['status']}"
                for row in failures
            )
        ),
    }


class Engine:
    """Coordinate one local run with exclusive edits and concurrent evidence reads.

    The state attribute holds active decisions, changes, and validation.
    Call prechecks, branch creation, retrieval, verification, remediation,
    validation, and reporting in phase order. Close ends the run and
    releases owned HTTP clients, but never injected dependencies.
    """

    def __init__(
        self,
        repo_root: Path,
        *,
        gitlab: GitLabClient | None = None,
        advisory: AdvisoryClient | None = None,
        docs: OfficialDocs | None = None,
        alpine: AlpinePackages | None = None,
        runner: CommandRunner | None = None,
        which: Callable[[str], str | None] | None = None,
        today: date | None = None,
        project_id: str | None = None,
        validation_timeout: int = _DEFAULT_VALIDATION_TIMEOUT_SECONDS,
        gitlab_token: str | None = None,
        gitlab_api_url: str = DEFAULT_GITLAB_API_URL,
        github_token: str | None = None,
        nvd_api_key: str | None = None,
    ):
        """Initialize state and optionally create HTTP clients and a runner.

        repo_root bounds all local operations. Callers retain ownership of
        injected clients; close releases only clients created here.
        which and today can replace environment-dependent lookup and time.
        Initialization errors propagate after owned-client cleanup.
        """
        self.repo_root = Path(repo_root).resolve()
        self.http_log_path = self.repo_root / ".security-mcp" / "http-timings.jsonl"
        self._package_policy_required = bool(os.environ.get("PACKAGE_UPDATE_POLICY"))
        self.package_policy_path = Path(
            os.environ.get("PACKAGE_UPDATE_POLICY")
            or self.repo_root / ".security-mcp" / "package-update-policy.json"
        ).resolve()
        self._lock = threading.RLock()
        self._verification_done = threading.Condition(self._lock)
        self._verifying: set[str | None] = set()
        self._waiting_for_exclusive = 0
        self._exclusive_owner: int | None = None
        self._report_finalizing = threading.Event()
        self._audit_submission_active = False
        self._workflow_advancing = False
        self.runner = runner if runner is not None else CommandRunner(self.repo_root)
        self.git = GitOps(self.repo_root, self.runner)
        self._owns_gitlab = gitlab is None
        self._owns_advisory = advisory is None
        self._owns_docs = docs is None
        self._owns_alpine = alpine is None
        self._alpine = alpine
        self.gitlab = (
            gitlab
            if gitlab is not None
            else GitLabClient(
                gitlab_token, gitlab_api_url, http_log_path=self.http_log_path
            )
        )
        try:
            self.advisory = (
                advisory
                if advisory is not None
                else AdvisoryClient(
                    github_token=github_token,
                    nvd_api_key=nvd_api_key,
                    http_log_path=self.http_log_path,
                )
            )
            # The documentation client opens on the first publisher-page read,
            # so a run that never asks for those pages does not keep a connection.
            self.docs = docs
        except BaseException:
            if self._owns_gitlab:
                try:
                    self.gitlab.close()
                except Exception:
                    logger.exception(
                        _LOG_COULD_NOT_CLOSE_GITLAB_CLIENT_AFTER_INITIALIZATION
                    )
            if self._owns_advisory and hasattr(self, "advisory"):
                try:
                    self.advisory.close()
                except Exception:
                    logger.exception(
                        _LOG_COULD_NOT_CLOSE_ADVISORY_CLIENT_AFTER_INITIALIZATION
                    )
            raise
        self.which = which if which is not None else shutil.which
        self._today_override = today
        self._run_day: date | None = None
        self.project_id = project_id
        self.validation_timeout = validation_timeout
        self.state = RunState()
        self._source_documentation_key = object()
        self._fix_selection_snapshot: list[dict] | None = None
        self._finding_progress: dict[str, tuple[str, int]] = {}
        self._files: list[Path] | None = None
        self._files_truncated = False
        # Maven and Gradle dependency trees share one checkout. One lock keeps
        # those commands from running together.
        self._dependency_tree_lock = threading.Lock()
        self._gradle_reports: dict[
            tuple[Path, str, str | None], tuple[dict, GradleReport, dict, set[str]]
        ] = {}
        self._product_baseline: dict | None = None
        self._audit_inline_source_digests: tuple[str | None, dict[str, str]] = (
            None,
            {},
        )
        self._reviewed_project_guardrails: tuple[tuple[str, ...], str | None] = (
            (),
            None,
        )
        self._closed = False
        self._reuse_branch_name: str | None = None
        # (branch, exists on origin, monotonic time) from the prechecks ls-remote.
        self._origin_branch_check: tuple[str, bool, float] | None = None
        # (ecosystem, package, include_publish_times) -> (catalog, monotonic time). The release review
        # step re-reads the catalog the host was just shown instead of
        # downloading the full registry document again.
        self._release_catalogs: dict[tuple[str, str, bool], tuple[dict, float]] = {}

    def _release_catalog(
        self, ecosystem: str, package: str, *, include_publish_times: bool = False
    ) -> dict:
        """Return a recent public release catalog, fetching it only when stale.

        Concurrent verifications share the cache. The network read stays
        outside the engine lock; only the lookup and the store take it.
        """
        key = (ecosystem, package, include_publish_times)
        cached = self._stored_release_catalog(key)
        if cached is not None:
            return cached
        options = {"include_publish_times": True} if include_publish_times else {}
        catalog = release_catalog(
            ecosystem, package, log_path=self.http_log_path, **options
        )
        with self._lock:
            cached = self._stored_release_catalog(key)
            if cached is not None:
                return cached
            now = monotonic()
            self._release_catalogs = {
                name: entry
                for name, entry in self._release_catalogs.items()
                if now - entry[1] < _RELEASE_CATALOG_TTL_SECONDS
            }
            stored = deepcopy(catalog)
            self._release_catalogs[key] = (stored, now)
        return catalog

    def _stored_release_catalog(self, key: tuple[str, str, bool]) -> dict | None:
        """Return a copy of a fresh catalog, or None when this key must be fetched."""
        with self._lock:
            now = monotonic()
            cached = self._release_catalogs.get(key)
            if cached is None or now - cached[1] >= _RELEASE_CATALOG_TTL_SECONDS:
                return None
            ecosystem, package, _include_publish_times = key
            logger.info(
                _LOG_RELEASE_CATALOG_REUSED,
                ecosystem,
                package,
                round(now - cached[1]),
            )
            return deepcopy(cached[0])

    def _documentation(self) -> OfficialDocs:
        """Return the injected documentation client or open one on first use."""
        with self._lock:
            if self.docs is None:
                self.docs = OfficialDocs(http_log_path=self.http_log_path)
            return self.docs

    def _alpine_packages(self) -> AlpinePackages:
        """Return the injected Alpine index reader or open one on first use."""
        with self._lock:
            if self._alpine is None:
                self._alpine = AlpinePackages(http_log_path=self.http_log_path)
            return self._alpine

    def _apk_versions(
        self, image: str | None, pinned: dict[str, str], names: list[str]
    ) -> ApkPins:
        """Look up current Alpine versions for a Dockerfile apk pinning plan."""
        return self._alpine_packages().latest(image, pinned, names)

    @contextmanager
    def _tool_access(
        self, finding_id: str | None = None, *, verification: bool = False
    ) -> Generator[None]:
        """Exclude mutations until all reserved finding assessments finish."""
        with logged_lock(self._lock, "engine"):
            caller = threading.get_ident()
            if self._exclusive_owner == caller:
                yield
                return
            if verification:
                self._verification_done.wait_for(
                    lambda: (
                        not self._waiting_for_exclusive
                        and finding_id not in self._verifying
                        and len(self._verifying) < MAX_WORKERS
                    )
                )
            else:
                self._waiting_for_exclusive += 1
                try:
                    self._verification_done.wait_for(lambda: not self._verifying)
                finally:
                    self._waiting_for_exclusive -= 1
                    self._verification_done.notify_all()
                self._exclusive_owner = caller
                try:
                    yield
                finally:
                    self._exclusive_owner = None
                return
            self._verifying.add(finding_id)
        try:
            yield
        finally:
            with self._verification_done:
                self._verifying.remove(finding_id)
                self._verification_done.notify_all()

    @property
    def today(self) -> date:
        """Use the current local date, including after a long-lived server crosses midnight."""
        return self._today_override or date.today()

    def close(self) -> None:
        """Wait for active tools and close each owned HTTP client once.

        Injected clients stay open. Cleanup failures propagate after every
        owned client is attempted; later tool calls return an error.
        """
        with self._tool_access():
            if self._closed:
                return
            self._closed = True
            try:
                try:
                    if self._owns_gitlab:
                        self.gitlab.close()
                finally:
                    try:
                        if self._owns_advisory:
                            self.advisory.close()
                    finally:
                        try:
                            if self._owns_docs and self.docs is not None:
                                self.docs.close()
                        finally:
                            if self._owns_alpine and self._alpine is not None:
                                self._alpine.close()
            finally:
                self._gradle_reports.clear()
                self._release_catalogs.clear()
                drop_checkout(self.repo_root)
                release_run(self.repo_root)

    @classmethod
    def from_env(cls, repo_root: str | None = None) -> Engine:
        """Build an engine from repository, API, and credential settings.

        An explicit repository wins. Otherwise the Git checkout that contains
        this process is used, so each VS Code or Cursor window keeps its own
        repository even when user settings pin ``REPO_ROOT``. That setting is
        the fallback when the process was not started inside a checkout.
        ``GITLAB_PROJECT_ID`` is not applied here; each checkout selects its
        own project from Git origin.
        Unexpanded host placeholders and missing directories are rejected.
        GitLab and advisory
        credentials are optional until their services are needed.
        VALIDATION_TIMEOUT_SEC defaults to 600 and must parse as an integer.
        """
        if repo_root is not None:
            configured = repo_root
        else:
            workspace = _workspace_checkout()
            configured = (
                str(workspace) if workspace is not None else os.environ.get("REPO_ROOT")
            )
            configured = configured or os.getcwd()
        if "${" in configured:
            raise ValueError(
                _RAISE_REPO_ROOT_CONTAINS_AN_UNRESOLVED_HOST_PLACEHOLDER_SET
            )
        root = Path(configured).expanduser().resolve()
        if not root.is_dir():
            raise ValueError(
                _RAISE_REPOSITORY_DIRECTORY_DOES_NOT_EXIST_SET_REPO_ROOT.format(root)
            )
        timeout = int(
            os.environ.get(
                "VALIDATION_TIMEOUT_SEC", str(_DEFAULT_VALIDATION_TIMEOUT_SECONDS)
            )
        )
        return cls(
            root,
            gitlab_token=os.environ.get("GITLAB_TOKEN")
            or os.environ.get("GITLAB_PERSONAL_ACCESS_TOKEN"),
            gitlab_api_url=os.environ.get("GITLAB_API_URL", DEFAULT_GITLAB_API_URL),
            github_token=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
            nvd_api_key=os.environ.get("NVD_API_KEY"),
            validation_timeout=timeout,
        )

    def _remember(self) -> None:
        """Persist the current run snapshot; let storage failures propagate."""
        self.state.save(self.repo_root)

    def _snapshot(self) -> tuple[list[Path], bool]:
        """Reuse one pruned file list until a fix changes the tree."""
        with self._lock:
            if self._files is None:
                self._files, self._files_truncated = iter_files(self.repo_root)
            return self._files, self._files_truncated

    def _drop_snapshot(self) -> None:
        """Invalidate cached file discovery after local changes."""
        self._files = None

    def _check_corporate_dns(self, failure_status: str) -> dict | None:
        """Stop in memory if corporate DNS is unavailable, without changing files."""
        from gitlab_security_mcp.session.prechecks import (
            _check_corporate_dns as _check_corporate_dns_body,
        )

        return _check_corporate_dns_body(self, failure_status)

    @_serialized
    def run_prechecks(self) -> dict:
        """Require DNS and a clean main/today branch before a guarded fresh start."""
        from gitlab_security_mcp.session.prechecks import (
            run_prechecks as run_prechecks_body,
        )

        return run_prechecks_body(self)

    @_serialized
    def pull_main_twice(self) -> dict:
        """Fast-forward main twice, then clean/install pnpm before security checks."""
        from gitlab_security_mcp.session.prechecks import (
            pull_main_twice as pull_main_twice_body,
        )

        return pull_main_twice_body(self)

    def _security_log_failure(self, status: str, review: dict) -> dict:
        """Stop in memory without overwriting prior artifacts that explain failure."""
        from gitlab_security_mcp.session.prechecks import (
            _security_log_failure as _security_log_failure_body,
        )

        return _security_log_failure_body(self, status, review)

    def _prepare_pnpm(self) -> list[dict]:
        """Defer installation until an approved update needs a production build."""
        from gitlab_security_mcp.session.prechecks import (
            _prepare_pnpm as _prepare_pnpm_body,
        )

        return _prepare_pnpm_body(self)

    def _branch_on_origin(self, name: str) -> bool:
        """Reuse this run's recent prechecks ls-remote answer instead of a second network call."""
        from gitlab_security_mcp.session.prechecks import (
            _branch_on_origin as _branch_on_origin_body,
        )

        return _branch_on_origin_body(self, name)

    @_serialized
    def create_security_branch(self) -> dict:
        """Create today's branch, or reuse it after guarded generated-artifact cleanup."""
        from gitlab_security_mcp.session.prechecks import (
            create_security_branch as create_security_branch_body,
        )

        return create_security_branch_body(self)

    @_serialized
    def list_security_findings(self, project_id: str | None = None) -> dict:
        """Read findings once. A second list after decisions would drop them."""
        from gitlab_security_mcp.session.findings import (
            list_security_findings as list_security_findings_body,
        )

        return list_security_findings_body(self, project_id)

    @_serialized
    def verify_security_finding(
        self,
        finding_id: str,
        *,
        source_review: dict | None = None,
        _only_if_unassessed: bool = False,
    ) -> dict:
        """Assess source findings locally, or compare dependencies with advisories."""
        from gitlab_security_mcp.session.findings import (
            verify_security_finding as verify_security_finding_body,
        )

        return verify_security_finding_body(
            self,
            finding_id,
            source_review=source_review,
            _only_if_unassessed=_only_if_unassessed,
        )

    @_serialized
    def record_source_review_blocker(self, finding_id: str, reason: str) -> dict:
        """Persist why AI review is incomplete instead of reporting a verdict."""
        from gitlab_security_mcp.session.findings import (
            record_source_review_blocker as record_source_review_blocker_body,
        )

        return record_source_review_blocker_body(self, finding_id, reason)

    @_serialized
    def fix_selection_candidates(self) -> dict:
        """List real assessed issues without inventing edit plans or authorizing writes."""
        from gitlab_security_mcp.session.fix_selection import (
            fix_selection_candidates as fix_selection_candidates_body,
        )

        return fix_selection_candidates_body(self)

    @staticmethod
    def _fix_identity(finding: dict) -> dict:
        """Bind permission to the actual issue, not mutable qualification receipts."""
        from gitlab_security_mcp.session.fix_selection import (
            _fix_identity as _fix_identity_body,
        )

        return _fix_identity_body(finding)

    @_serialized
    def pending_fix_selection(self, request_id: str) -> dict:
        """Resume only the live human question against its original evidence."""
        from gitlab_security_mcp.session.fix_selection import (
            pending_fix_selection as pending_fix_selection_body,
        )

        return pending_fix_selection_body(self, request_id)

    @_serialized
    def defer_package_updates(self, reason: str | None) -> dict:
        """Close a package job that has no selection without authorizing edits."""
        from gitlab_security_mcp.session.fix_selection import (
            defer_package_updates as defer_package_updates_body,
        )

        return defer_package_updates_body(self, reason)

    @_serialized
    def record_fix_selection(
        self,
        candidates: list[dict],
        selected_ids: list[str],
        status: str,
        reason: str = "",
        *,
        request_id: str | None = None,
        presentation: str = "HOST_FORM",
        guardrails: tuple[tuple[str, ...], str | None] | None = None,
        package_review_request: dict | None = None,
    ) -> dict:
        """Record only host-form selections against an unchanged candidate snapshot."""
        from gitlab_security_mcp.session.fix_selection import (
            record_fix_selection as record_fix_selection_body,
        )

        return record_fix_selection_body(
            self,
            candidates,
            selected_ids,
            status,
            reason,
            request_id=request_id,
            presentation=presentation,
            guardrails=guardrails,
            package_review_request=package_review_request,
        )

    @_serialized
    def run_approved_fix(
        self, operation: str, *args, _selection_request_id: str | None = None, **kwargs
    ) -> dict:
        """Atomically guard MCP editing and validation entry points with human selection."""
        from gitlab_security_mcp.session.fix_selection import (
            run_approved_fix as run_approved_fix_body,
        )

        return run_approved_fix_body(
            self,
            operation,
            *args,
            _selection_request_id=_selection_request_id,
            **kwargs,
        )

    @_serialized
    def prepare_package_updates(
        self,
        candidates: list[dict],
        reviews: dict,
        *,
        guardrails: tuple[tuple[str, ...], str | None] | None = None,
    ) -> dict:
        """Require target-specific AI evidence before opening an autonomous package form."""
        from gitlab_security_mcp.session.fix_selection import (
            prepare_package_updates as prepare_package_updates_body,
        )

        return prepare_package_updates_body(
            self, candidates, reviews, guardrails=guardrails
        )

    def execute_selected_package_updates(
        self,
        request_id: str,
        reviews: dict,
        expected_tree: dict,
        cancelled: threading.Event,
    ) -> dict:
        """Qualify, edit and validate the live human-selected batch without another AI turn.

        Reviewed package updates are qualified, applied and validated together.
        Approved documented configuration line edits (Dockerfile, nginx, GitLab
        CI) are then applied one at a time, each followed by validation, because
        only one pending non-package fix is allowed. Other selected fixes remain
        host-led, so the run is finished automatically only when none remain.
        """
        from gitlab_security_mcp.session.fix_selection import (
            execute_selected_package_updates as execute_selected_package_updates_body,
        )

        return execute_selected_package_updates_body(
            self, request_id, reviews, expected_tree, cancelled
        )

    @_serialized
    def select_package_version(
        self, finding_id: str, review: dict | None = None
    ) -> dict:
        """Select the latest supported stable release before human fix approval."""
        from gitlab_security_mcp.session.packages import (
            select_package_version as select_package_version_body,
        )

        return select_package_version_body(self, finding_id, review)

    @staticmethod
    def _require_package_version(plan: dict) -> None:
        """Keep advisory-floor candidates out of the automatic editing path."""
        selection = plan.get("release_selection") or {}
        if (
            selection.get("target") != plan.get("target")
            or selection.get("status") != "SELECTED"
        ):
            raise ValueError(
                _RAISE_CALL_SELECT_PACKAGE_VERSION_BEFORE_APPROVAL_THE_ADVISORY
            )

    @_serialized
    def qualify_package_update(self, finding_id: str, review: dict | None) -> dict:
        """Check known compatibility and license blockers; defer builds to the batch."""
        from gitlab_security_mcp.session.packages import (
            qualify_package_update as qualify_package_update_body,
        )

        return qualify_package_update_body(self, finding_id, review)

    @_serialized
    def apply_minimal_fix(self, finding_id: str) -> dict:
        """Apply a verified plan only after package qualification passes."""
        from gitlab_security_mcp.session.packages import (
            apply_minimal_fix as apply_minimal_fix_body,
        )

        return apply_minimal_fix_body(self, finding_id)

    @_serialized
    def generate_aaa_test(
        self, finding_id: str, *, project_guardrails_receipt: str | None = None
    ) -> dict:
        """Add an AAA test only when the change has an oracle and a known framework."""
        from gitlab_security_mcp.review.project_guardrails import (
            discover_project_guardrails,
            require_project_guardrails,
        )

        finding = self._finding(finding_id)
        if finding is None:
            return {"status": "ERROR", "reason": "Finding not found"}
        if (finding.get("proposedFix") or {}).get("ecosystem") in PACKAGE_ECOSYSTEMS:
            return {
                "status": "NOT_REQUIRED",
                "finding_id": finding_id,
                "reason": "Package version updates cannot add or modify production code or unit tests, including generated AAA tests.",
            }
        change = next(
            (
                item
                for item in reversed(self.state.changes)
                if item.get("finding_id") == finding_id
                and item.get("status") == "APPLIED"
            ),
            None,
        )
        targets, approved_receipt = self._reviewed_project_guardrails

        def check_test_path(path: str) -> dict | None:
            """Check the actual generated path before creating files or directories."""
            inventory = discover_project_guardrails(self.repo_root, (*targets, path))
            if (
                "status" not in inventory
                and inventory.get("receipt") == approved_receipt
            ):
                return None
            return require_project_guardrails(
                inventory, project_guardrails_receipt, for_generated_test=True
            )

        result = generate_aaa_test(
            self.repo_root, finding, change, before_write=check_test_path
        )
        self._drop_snapshot()
        if result.get("status") == "GENERATED":
            self.state.changes.append(
                {
                    "finding_id": finding_id,
                    "status": "TEST_ADDED",
                    "files": [result["path"]],
                    "type": "aaa_test",
                    "strategy": "aaa_test",
                    "description": f"Added an AAA test asserting {result.get('oracle')}.",
                }
            )
        self._remember()
        return result

    @_serialized
    def run_validation_matrix(self) -> dict:
        """Validate the batch once; isolate failed updates only after a failure."""
        from gitlab_security_mcp.session.packages import (
            run_validation_matrix as run_validation_matrix_body,
        )

        return run_validation_matrix_body(self)

    def _restored_tree_matches(self, rollback: dict, expected: dict) -> bool:
        """Require complete restoration, not merely a successful dependency write."""
        from gitlab_security_mcp.session.packages import (
            _restored_tree_matches as _restored_tree_matches_body,
        )

        return _restored_tree_matches_body(self, rollback, expected)

    def _isolate_package_batch(self, changes: list[dict], initial: dict) -> dict:
        """Split failed groups, retain passing combinations, and guard every restore."""
        from gitlab_security_mcp.session.packages import (
            _isolate_package_batch as _isolate_package_batch_body,
        )

        return _isolate_package_batch_body(self, changes, initial)

    def _gradle_target_check(self, finding: dict, plan: dict) -> dict:
        """Reject an ineffective Gradle edit before spending time on a production build."""
        from gitlab_security_mcp.review.package_resolvers import (
            _gradle_target_check as _gradle_target_check_body,
        )

        return _gradle_target_check_body(self, finding, plan)

    def _pnpm_target_check(self, finding: dict, plan: dict) -> dict:
        """Check that later package edits did not invalidate an earlier pnpm update."""
        from gitlab_security_mcp.review.package_resolvers import (
            _pnpm_target_check as _pnpm_target_check_body,
        )

        return _pnpm_target_check_body(self, finding, plan)

    def _validate_current_batch(
        self,
        *,
        require_package_checks: bool = False,
        baseline_policies: list[dict] | None = None,
    ) -> dict:
        """Run the detected stack's checks. A missing branch blocks this."""
        from gitlab_security_mcp.session.packages import (
            _validate_current_batch as _validate_current_batch_body,
        )

        return _validate_current_batch_body(
            self,
            require_package_checks=require_package_checks,
            baseline_policies=baseline_policies,
        )

    @_serialized
    def false_positive_candidates(self) -> dict:
        """Snapshot current, evidenced false positives for human approval."""
        from gitlab_security_mcp.session.false_positives import (
            false_positive_candidates as false_positive_candidates_body,
        )

        return false_positive_candidates_body(self)

    @_serialized
    def dismiss_false_positives(self, approved: list[dict]) -> dict:
        """Apply only unchanged, individually approved assessment snapshots."""
        from gitlab_security_mcp.session.false_positives import (
            dismiss_false_positives as dismiss_false_positives_body,
        )

        return dismiss_false_positives_body(self, approved)

    @_serialized
    def begin_desktop_approval(self, details: dict) -> dict:
        """Reserve one window for this checkout before asynchronous native startup."""
        previous = self.state.false_positive_approval_form
        if previous.get("presentation") == "WINDOWS_DIALOG" and previous.get(
            "status"
        ) in {"REQUESTED", "AWAITING_HUMAN"}:
            return {
                "status": previous["status"],
                "request_id": previous["request_id"],
                "message": "A Windows approval window is already starting or open for this run. No duplicate window was launched.",
            }
        self.record_false_positive_approval_form({**details, "status": "REQUESTED"})
        return {"status": "REQUESTED", "created": True}

    @_serialized
    def record_false_positive_approval_form(self, details: dict) -> dict:
        """Persist form diagnostics, never reusable authorization for a mutation."""
        if (
            details.get("presentation") == "WINDOWS_DIALOG"
            and details.get("status") != "REQUESTED"
        ):
            previous = self.state.false_positive_approval_form
            if previous.get("request_id") != details.get("request_id") or previous.get(
                "status"
            ) not in {"REQUESTED", "AWAITING_HUMAN"}:
                logger.warning(_LOG_IGNORING_A_STALE_DESKTOP_APPROVAL_STATUS_UPDATE)
                return {
                    "status": "ERROR",
                    "reason": "The approval window belongs to a different or completed run.",
                }
        self.state.false_positive_approval_form = deepcopy(details)
        self._remember()
        return {"status": "OK"}

    @_serialized
    def begin_software_audit(self) -> dict:
        """Reserve the one automatic audit offer without authorizing any action."""
        if self.state.software_audit:
            return {**deepcopy(self.state.software_audit), "created": False}
        self.state.software_audit = {"status": "REQUESTED", "choice": None}
        self._remember()
        return {**deepcopy(self.state.software_audit), "created": True}

    @_serialized
    def record_software_audit(self, details: dict) -> dict:
        """Remember the human's closing audit choice. It authorizes no Git write."""
        self.state.software_audit = deepcopy(details)
        self._remember()
        return {"status": "OK"}

    @_serialized
    def resolve_desktop_approval(
        self,
        request_id: str,
        approved: list[dict] | None,
        *,
        status: str = "CANCELLED",
        reason: str = "",
    ) -> dict:
        """Resolve only this live run's owned window, then refresh saved outcomes."""
        receipt = self.state.false_positive_approval_form
        if receipt.get("request_id") != request_id or receipt.get("status") not in {
            "REQUESTED",
            "AWAITING_HUMAN",
        }:
            logger.warning(_LOG_IGNORING_A_STALE_DESKTOP_APPROVAL_RESPONSE)
            return {
                "status": "ERROR",
                "reason": "The approval window belongs to a different or completed run.",
            }
        result = (
            self.dismiss_false_positives(approved)
            if approved is not None
            else {"status": status, "reason": reason, "results": []}
        )
        self.record_false_positive_approval_form(
            {
                **receipt,
                "status": result["status"],
                "selected_ids": [item["id"] for item in approved or []],
                **({"reason": result["reason"]} if result.get("reason") else {}),
            }
        )
        self.generate_local_report()
        return result

    @_serialized
    def generate_local_report(self) -> dict:
        """Write the markdown and JSON reports under .security-mcp/reports."""
        self._refresh_source_reviews()
        self._refresh_package_validation()
        staged: list[str] | None = None
        diff_stat = ""
        diff_files = ""
        try:
            self.git.ensure_work_tree()
            staged = self.git.staged_names()
            summary = self.git.diff_summary()
            diff_stat = summary["stat"]
            diff_files = summary["files"]
        except (OSError, RuntimeError, PermissionError) as exc:
            logger.warning(_LOG_GIT_DIFF_FAILED, exc, exc_info=True)
            diff_stat = f"Could not read git diff: {exc}"
        written = write_report(
            self.repo_root,
            replace(self.state, status=REPORT_GENERATED),
            staged=staged,
            diff_stat=diff_stat,
            diff_files=diff_files,
        )
        self.state.report_path = written["human_report"]
        self.state.json_report_path = written["json_report"]
        self.state.status = written["status"]
        self._remember()
        return written

    @_serialized
    def get_run_status(self) -> dict:
        """Return current counts and retract stale package-validation results."""
        self._refresh_source_reviews()
        self._refresh_package_validation()
        review_queue = pending_source_reviews(self.state.findings, self.state.decisions)
        attempted = {item["id"] for item in self.state.gitlab_dismissals}
        confirmed = {
            item["id"]
            for item in self.state.gitlab_dismissals
            if dismissal_is_confirmed(item)
        }
        return {
            "status": self.state.status,
            "server_version": self.state.server_version,
            "stop_stage": self.state.stop_stage,
            "manual_cleanup_required": self.state.manual_cleanup_required,
            "branch": self.state.branch_name,
            "findings_count": len(self.state.findings),
            "changes_count": len(self.state.changes),
            "false_positives_count": len(self.state.false_positives),
            "no_solution_count": len(self.state.no_solution),
            "skipped_user_prompt_count": len(self.state.skipped_user_prompt),
            "source_review_required_count": review_queue["finding_count"],
            "source_review_queue": review_queue,
            "gitlab_dismissal_counts": {
                "attempted": len(attempted),
                "confirmed": len(confirmed),
                "not_confirmed": len(attempted - confirmed),
            },
            "false_positive_approval_form": deepcopy(
                self.state.false_positive_approval_form
            ),
            "fix_selection": deepcopy(self.state.fix_selection),
            "software_audit": deepcopy(self.state.software_audit),
            "workflow": deepcopy(self.state.workflow),
            "report_path": self.state.report_path,
            "lint_issues_path": str(
                self.repo_root / ".security-mcp" / "lint-issues.json"
            )
            if self.state.lint_baseline is not None
            else None,
            "lint_rules_path": str(self.repo_root / ".security-mcp" / "lint-rules.json")
            if self.state.lint_baseline is not None
            else None,
            "package_updates": [
                {
                    "finding_id": change["finding_id"],
                    "package": change["package"],
                    "target": change["target"],
                    "qualification_status": change["qualification_status"],
                }
                for change in self._package_changes()
            ],
        }

    def _refresh_source_reviews(self) -> None:
        """Retract source conclusions when reviewed files change or disappear."""
        for finding in self.state.findings:
            review = finding.get("sourceReview")
            if review and not source_review_matches(self.repo_root, review):
                self.verify_security_finding(finding["id"], source_review=review)

    def _capture_lint_baseline(
        self, finding_id: str | None, results: list[dict], *, applicable: bool = True
    ) -> None:
        """Publish best-effort pre-change lint evidence without gating security fixes."""
        rows = [deepcopy(row) for row in results if row.get("kind") == "lint"]
        baseline = {
            "schema_version": 1,
            "phase": "before_changes",
            "tree": tree_snapshot(self.repo_root),
            "finding_id": finding_id,
            "complete": not applicable
            or (bool(rows) and all(row.get("output_complete") for row in rows)),
            "applicable": applicable,
            "results": rows,
        }
        atomic_write_text(
            self.repo_root / ".security-mcp" / "lint-issues.json",
            json.dumps(baseline, indent=2),
        )
        atomic_write_text(
            self.repo_root / ".security-mcp" / "lint-rules.json",
            json.dumps(lint_rule_inventory(rows), indent=2),
        )
        self.state.lint_baseline = baseline

    def _package_changes(self) -> list[dict]:
        """Return applied package changes whose product guarantees need checks."""
        return [
            change
            for change in self.state.changes
            if change.get("package_update") and change.get("status") == "APPLIED"
        ]

    def _matching_package_change(self, proposed: dict) -> dict | None:
        """Reuse an owned physical edit without sharing finding-specific approval."""
        changes = self._package_changes()
        latest_hashes = {}
        applied = []
        for change in changes:
            receipt = (self._finding(change["finding_id"]) or {}).get(
                "packageQualification"
            ) or {}
            hashes = receipt.get("applied_dependency_hashes") or {}
            latest_hashes.update(hashes)
            applied.append((change, receipt.get("plan") or {}, hashes))
        pnpm_override = (
            proposed.get("manager") == "pnpm" and proposed.get("strategy") == "override"
        )
        for change, plan, expected in applied:
            if (
                not pnpm_override
                and plan == proposed
                and expected
                and not changed_dependency_files(self.repo_root, expected)
            ):
                return change
            if (
                pnpm_override
                and all(
                    plan.get(key) == proposed.get(key)
                    for key in _PNPM_PHYSICAL_OVERRIDE_KEYS
                )
                and expected
                and not changed_dependency_files(
                    self.repo_root, {path: latest_hashes[path] for path in expected}
                )
                and self._pnpm_target_check(
                    self._finding(change["finding_id"]), proposed
                )["status"]
                == "PASSED"
            ):
                logger.info(
                    _LOG_PNPM_OVERRIDE_REUSED, proposed["package"], change["finding_id"]
                )
                return change
        return None

    def _license_review_required(self) -> bool:
        """Without a corporate policy file, the review's own license terms are the approval."""
        return not (self._package_policy_required or self.package_policy_path.exists())

    def _package_policy(self, plan: dict, review: dict) -> dict:
        """Enforce configured/existing policy, otherwise require license review."""
        review_manager_guidance(plan, review)
        license_review = review.get("license")
        if isinstance(license_review, dict) and (
            license_review.get("no_license_fees") is False
            or license_review.get("commercial_use_permitted") is False
        ):
            for finding in self.state.findings:
                proposed = finding.get("proposedFix") or {}
                if all(
                    proposed.get(key) == plan.get(key)
                    for key in ("ecosystem", "package", "target")
                ):
                    finding["licenseInvestigation"] = {
                        "package": plan.get("package"),
                        "target": plan.get("target"),
                        "sources": license_review.get("sources", []),
                        "assessment": license_review.get("assessment"),
                        "reason": "PAID OR RESTRICTED LICENSE: automatic upgrade blocked; user investigation required.",
                    }
            raise ValueError(
                _RAISE_PAID_OR_RESTRICTED_LICENSE_AUTOMATIC_UPGRADE_BLOCKED_FLAG
            )
        if not self._license_review_required():
            policy = load_policy(self.repo_root, self.package_policy_path, plan)
        else:
            policy = reviewed_license_policy(self.repo_root, plan, review)
        warning = (plan.get("release_selection") or {}).get("advisory_warning")
        if warning:
            policy.setdefault("warnings", []).append(warning)
        return policy

    def _refresh_package_validation(self) -> None:
        """Invalidate green evidence when the checkout or approval policy moves."""
        if any(
            change.get("qualification_status") == "PENDING_VALIDATION"
            for change in self._package_changes()
        ) or any(
            change.get("validation_pending")
            for change in self.state.changes
            if change.get("status") == "APPLIED"
        ):
            return
        snapshot = None
        snapshot_checked = False
        for change in self._package_changes():
            if change.get("qualification_status") != "VALIDATED":
                continue
            receipt = (self._finding(change["finding_id"]) or {}).get(
                "packageQualification"
            ) or {}
            try:
                if not snapshot_checked:
                    snapshot_checked = True
                    snapshot = tree_snapshot(self.repo_root)
                policy = self._package_policy(
                    receipt.get("plan") or {}, receipt.get("review") or {}
                )
                valid = (
                    snapshot is not None
                    and receipt.get("check_contract")
                    == "production-build-resolution-no-tests-v6"
                    and receipt.get("validated_tree") == snapshot
                    and receipt.get("policy_sha256") == policy["policy_sha256"]
                )
            except (
                OSError,
                ValueError,
                TypeError,
                AttributeError,
                RuntimeError,
                KeyError,
            ) as exc:
                log_unexpected(exc, "package validation freshness check")
                valid = False
            if not valid:
                change["qualification_status"] = receipt["status"] = (
                    "PENDING_VALIDATION"
                )
                change["detail"] = (
                    "Checkout or approval changed after validation; rerun/review required"
                )
                self.state.validation_status = "VALIDATION_INCOMPLETE"
                self.state.status = "VALIDATION_INCOMPLETE"

    def _resolve_maven_package(
        self, finding: dict, files: list[Path]
    ) -> PackageHit | None:
        """Resolve Maven transitives from a complete, checkout-bound dependency tree."""
        from gitlab_security_mcp.review.package_resolvers import (
            _MANAGER_MAVEN,
            resolve_package,
        )

        return resolve_package(self, _MANAGER_MAVEN, finding, files)

    def _gradle_dependency_report(
        self,
        manifest: Path,
        tool: str,
        configuration: str | None,
        finding_id: str,
    ) -> tuple[GradleReport, dict]:
        """Cache scoped or all-configuration reports against the current checkout."""
        from gitlab_security_mcp.review.package_resolvers import (
            _gradle_dependency_report as _gradle_dependency_report_body,
        )

        return _gradle_dependency_report_body(
            self, manifest, tool, configuration, finding_id
        )

    def _resolve_gradle_package(
        self,
        finding: dict,
        files: list[Path],
        *,
        configurations: tuple[str, ...] = (),
        alignment: dict[str, str] | None = None,
    ) -> PackageHit | None:
        """Find the actual classpaths before choosing a configuration-specific edit."""
        from gitlab_security_mcp.review.package_resolvers import (
            _MANAGER_GRADLE,
            resolve_package,
        )

        return resolve_package(
            self,
            _MANAGER_GRADLE,
            finding,
            files,
            configurations=configurations,
            alignment=alignment,
        )

    def _decide(
        self,
        finding: dict,
        source_review: dict | None = None,
        *,
        package_target: str | None = None,
    ) -> tuple[str, str, list[str], dict | None, str | None]:
        """Combine local evidence and advisories without guessing safe edits.

        Return a decision, reason, evidence, optional plan, and optional
        review prompt. Unknown reachability never proves a false positive.
        Major upgrades and unresolved transitive dependencies need review.
        """
        from gitlab_security_mcp.review.finding_assessment import assess_finding

        return assess_finding(
            self, finding, source_review, package_target=package_target
        )

    def _decide_config(
        self, finding: dict, evidence: list[str]
    ) -> tuple[str, str, list[str], dict | None, str | None]:
        """Decide a Dockerfile, nginx, or GitLab CI finding from its cited line.

        A matching directive is only proposed after the current publisher
        pages still document it. Other cited lines stay on manual review.
        """
        from gitlab_security_mcp.review.finding_assessment import (
            _decide_config as _decide_config_body,
        )

        return _decide_config_body(self, finding, evidence)

    def _record_validation_sites(self, finding: dict, urls: list[str]) -> None:
        """Keep the distinct sites actually used to assess this finding."""
        sites = set(finding.get("securityValidationSites") or [])
        for url in urls:
            parsed = urlsplit(url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                sites.add(f"{parsed.scheme}://{parsed.netloc}")
        finding["securityValidationSites"] = sorted(sites)

    def _prompt(
        self, finding: dict, looked_up: AdvisoryLookup | None, reason: str
    ) -> str:
        """Explain why human review is needed without endorsing GitLab hints."""
        solution = finding.get("solution") or "none"
        mentioned = ", ".join(finding.get("fixedVersions") or []) or "none"
        return (
            f"Finding {finding.get('id')} ({finding.get('component') or 'unknown component'}) needs your decision. {reason} "
            f"GitLab solution: {solution}. Versions mentioned by GitLab: {mentioned}. "
            + (
                f"Public advisory fixed target: {looked_up.lowest_fixed_version}. "
                if looked_up and looked_up.lowest_fixed_version
                else ""
            )
            + "Tell the agent the fixed version to apply, or confirm that this is a false positive. "
            "This finding is skipped and the remaining findings continue."
        )

    def _progress(self, finding_id: str | None, step: str) -> None:
        """Emit bounded, single-line progress without scanner payloads or review contents."""
        with self._lock:
            self._progress_locked(finding_id, step)

    def _progress_locked(self, finding_id: str | None, step: str) -> None:
        """Assign progress ordinals while holding the engine's state lock."""
        finding = self._finding(finding_id) if finding_id else None
        label = " ".join(str(finding_id or "run").split())[:_MAX_PROGRESS_LABEL_LENGTH]
        package = " ".join(str((finding or {}).get("component") or "N/A").split())[
            :_MAX_PROGRESS_LABEL_LENGTH
        ]
        repository = " ".join(str(self.repo_root).split())[:_MAX_PROGRESS_STEP_LENGTH]
        step = " ".join(step.split())[:_MAX_PROGRESS_STEP_LENGTH]
        if (
            finding_id is not None
            and finding is not None
            and self.state.status in AFTER_BRANCH
        ):
            severity = _progress_severity(finding)
            if finding_id not in self._finding_progress:
                ordinal = 1 + sum(
                    group == severity for group, _ in self._finding_progress.values()
                )
                self._finding_progress[finding_id] = (severity, ordinal)
            severity, ordinal = self._finding_progress[finding_id]
            total = sum(
                _progress_severity(item) == severity for item in self.state.findings
            )
            step = f"Processing {ordinal} of {total} {PROGRESS_SEVERITIES[severity]} | {step}"
        logger.info(
            _LOG_PROGRESS,
            repository,
            label,
            package,
            step,
        )
        sink = progress_sink.get()
        if sink is not None:
            bar = (
                "#" * _PROGRESS_BAR_WIDTH
                if " finished:" in step
                else "?" * _PROGRESS_BAR_WIDTH
            )
            try:
                sink(f"[{bar}] {package} / {label}: {step}")
            except PROGRESS_PUBLISH_FAILURES:
                logger.warning(_LOG_COULD_NOT_PUBLISH_STEP_PROGRESS, exc_info=True)

    def _finding(self, finding_id: str) -> dict | None:
        """Return the active finding matching an id, or None if absent."""
        return next(
            (item for item in self.state.findings if item.get("id") == finding_id), None
        )

    def _stop(self, status: str, stage: str, payload: dict) -> dict:
        """Record and persist the failed phase before returning its details."""
        self.state.status = status
        self.state.stop_stage = stage
        self._remember()
        return payload
