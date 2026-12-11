"""Human fix-selection records and the selected package batch.

The engine method holds the lock when the original method did. A moved
body does not take that lock again.
"""

from __future__ import annotations

import hashlib
import json
import threading
from copy import deepcopy
from subprocess import SubprocessError
from uuid import uuid4

from gitlab_security_mcp.review.official_docs import (
    BatchDocumentation,
    manager_documentation,
    reuse_batch_documentation,
)
from gitlab_security_mcp.review.project_guardrails import (
    candidate_targets,
    discover_project_guardrails,
    stale_project_guardrails,
)
from gitlab_security_mcp.review.qualification import (
    PACKAGE_ECOSYSTEMS,
    PACKAGE_REVIEW_IDENTITY,
    disclose_package_compatibility,
)
from gitlab_security_mcp.session.packages import _require_current_qualification
from gitlab_security_mcp.state import PackageReviewDraft
from gitlab_security_mcp.util import log_unexpected, utc_now_iso
from gitlab_security_mcp.workflow import JOB_PACKAGES, JOB_SOURCE

_SELECTION_WAITING = frozenset({"REQUESTED", "AWAITING_HUMAN"})
PACKAGE_SHORTLISTED = "PACKAGE_SHORTLISTED"
_LOG_PACKAGE_REVIEWS_MISSING_OR_MISMATCHED = (
    "Package review preparation needs exact-target evidence for %s finding(s)"
)
_REVIEW_ID = "review_id"
_REVIEW_CORRECTIONS = "corrections"
_STALE_REVIEW_DRAFT = (
    "Review draft is stale or unknown. Submit a full review for the current plan."
)
_INVALID_REVIEW_CORRECTIONS = (
    "Send only review_id and a nonempty corrections object; replace changed "
    "top-level fields without changing ecosystem, package or target."
)
_UNCHANGED_REVIEW_DRAFT = (
    "No review fields changed. Correct the reported gaps before retrying."
)
_REVIEW_DRAFT_SNAPSHOT = "binding a package review draft to the checkout"
_STALE_ACCEPTED_REVIEW = (
    "The saved review no longer matches checkout or policy. Submit current evidence."
)
_CHECKING_SAVED_QUALIFICATION = "checking a saved package qualification"
_SELECTION_AUTHORIZATION_MESSAGE = (
    "Only selected issues authorize remediation edits. Authorization is not proof of a safe fix. "
    "Skipped issues remain unresolved, not false positives. False-positive dismissal requires separate human approval."
)


def _desktop_wait_tool() -> str:
    """Return the tool that waits for a Windows selection window or package batch."""
    from gitlab_security_mcp import server as mcp_server

    return mcp_server._NATIVE_SELECTION_HANDOFF_TOOL


def _recorded_handoff(self, status: str, selected_ids: list[str]) -> dict[str, str]:
    """Name one registered tool, or the host-edit message when code must change."""
    from gitlab_security_mcp import server as mcp_server

    if status in _SELECTION_WAITING:
        return {
            "next_tool": mcp_server._NATIVE_SELECTION_HANDOFF_TOOL,
            "message": _SELECTION_AUTHORIZATION_MESSAGE,
        }
    job = (self.state.workflow or {}).get("current")
    if selected_ids and job == JOB_PACKAGES:
        return {
            "next_tool": mcp_server._TOOL_QUALIFY_PACKAGE_UPDATE,
            "message": _SELECTION_AUTHORIZATION_MESSAGE,
        }
    if selected_ids and job == JOB_SOURCE:
        return {"message": mcp_server._SOURCE_FIX_HANDOFF_MESSAGE}
    return {
        "next_tool": mcp_server._TOOL_COMPLETE_SECURITY_RUN,
        "message": _SELECTION_AUTHORIZATION_MESSAGE,
    }


def fix_selection_candidates(self) -> dict:
    """List real assessed issues without inventing edit plans or authorizing writes."""
    from gitlab_security_mcp import engine as engine_module

    if (self.state.fix_selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    }:
        return {
            "status": "REMEDIATION_RUNNING",
            "message": "The approved package batch is queued or running. Do not reopen selection, duplicate edits or poll.",
            "next_tool": _desktop_wait_tool(),
        }
    if self.state.status not in engine_module.AFTER_BRANCH:
        return {"status": "ERROR", "reason": "Verify findings in this run first"}
    job = self.state.workflow.get("current")
    if self.state.changes and job != JOB_SOURCE:
        return {
            "status": "SELECTION_LOCKED",
            "reason": "Edits already exist. Validate this authorized batch before starting a fresh clean run.",
        }
    candidates = []
    for finding in self.state.findings:
        package = "package_update" in self._fix_identity(finding)
        if (job == JOB_PACKAGES and not package) or (job == JOB_SOURCE and package):
            continue
        assessment = self.state.decisions.get(finding["id"]) or {}
        if assessment.get("decision") not in {
            "CHANGE_REQUIRED",
            "CONFIRMED_VULNERABILITY",
            "REPRODUCTION_REQUIRED",
        }:
            continue
        plan = finding.get("proposedFix") or {}
        resolved = finding.get("dependencyResolution") or {}
        current_version = (
            plan.get("installed")
            or (
                resolved.get("version")
                if resolved.get("status") == "RESOLVED"
                else None
            )
            or finding.get("installedVersion")
        )
        candidates.append(
            {
                "identity": self._fix_identity(finding),
                "id": finding["id"],
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "location": deepcopy(finding.get("location") or {}),
                "decision": assessment["decision"],
                "reason": assessment.get("reason"),
                "current_version": current_version,
                "current_version_source": (
                    "Verified local plan"
                    if plan.get("installed")
                    else "Resolved dependency"
                    if resolved.get("status") == "RESOLVED" and resolved.get("version")
                    else "Finding reports"
                    if finding.get("installedVersion")
                    else "Not established"
                ),
                "proposed_fix": {
                    key: value
                    for key, value in (finding.get("proposedFix") or {}).items()
                    if key
                    in {
                        "ecosystem",
                        "package",
                        "target",
                        "installed",
                        "strategy",
                        "description",
                        "file",
                        "files",
                        "manager",
                        "major_upgrade",
                        "pnpm_override_selectors",
                        "gradle_alignment_members",
                    }
                },
            }
        )
    shortlist = self.state.fix_selection.get("shortlisted_ids")
    if shortlist is not None:
        candidates = [item for item in candidates if item["id"] in shortlist]
    return {"status": "OK", "candidates": candidates}


def _fix_identity(finding: dict) -> dict:
    """Bind permission to the actual issue, not mutable qualification receipts."""
    from gitlab_security_mcp import engine as engine_module

    identity = {
        key: deepcopy(finding.get(key))
        for key in (
            "id",
            "vulnerabilityId",
            "findingUuid",
            "title",
            "category",
            "identifiers",
            "location",
            "trackedRef",
            "mainBranchResolution",
            "installedVersion",
        )
    }
    plan = finding.get("proposedFix") or {}
    if plan.get("ecosystem") in PACKAGE_ECOSYSTEMS:
        identity["package_update"] = {
            key: deepcopy(plan.get(key))
            for key in (
                "ecosystem",
                "package",
                "installed",
                "target",
                "strategy",
                "files",
                "manager",
                "pnpm_override_selectors",
            )
        }
    elif plan.get("strategy") == "config_line":
        identity["config_edit"] = {
            key: deepcopy(plan.get(key))
            for key in (
                "strategy",
                "files",
                "target",
                "line",
                "expected_line",
                "replacement_line",
                "line_edits",
            )
        }
    elif plan.get("strategy") == engine_module._CONTAINER_PACKAGE_STRATEGY:
        identity[engine_module.CONTAINER_PACKAGE_IDENTITY] = {
            key: deepcopy(plan.get(key))
            for key in ("strategy", "package", "installed", "target")
        }
    return identity


def pending_fix_selection(self, request_id: str) -> dict:
    """Resume only the live human question against its original evidence."""
    from gitlab_security_mcp import engine as engine_module

    snapshot = self._fix_selection_snapshot
    current = self.fix_selection_candidates()
    if (
        self.state.fix_selection.get("request_id") != request_id
        or self.state.fix_selection.get("status") not in {"REQUESTED", "AWAITING_HUMAN"}
        or snapshot is None
        or current.get("status") != "OK"
        or current["candidates"] != snapshot
    ):
        engine_module.logger.warning(
            engine_module._LOG_FIX_SELECTION_RETRY_REJECTED_REQUEST_OR_EVIDENCE
        )
        return {
            "status": "SELECTION_CHANGED",
            "reason": "The original live selection request or its evidence changed. No edit permission was recorded.",
            "next_tool": "get_run_status",
        }
    return {
        "status": "REQUESTED",
        "request_id": request_id,
        "candidates": snapshot,
    }


def defer_package_updates(self, reason: str | None) -> dict:
    """Close a package job that has no approval without authorizing edits."""
    from gitlab_security_mcp import engine as engine_module

    selection = self.state.fix_selection
    if self.state.workflow.get("current") != JOB_PACKAGES or (
        selection and selection.get("status") != PACKAGE_SHORTLISTED
    ):
        return {
            "status": engine_module._STATUS_PACKAGE_DEFERRAL_UNAVAILABLE,
            "reason": engine_module._PACKAGE_DEFERRAL_UNAVAILABLE_REASON,
        }
    if not reason or not (blocker := reason.strip()):
        from gitlab_security_mcp import server as mcp_server

        engine_module.logger.warning(engine_module._PACKAGE_DEFERRAL_REASON_REQUIRED)
        return {
            "status": engine_module._STATUS_PACKAGE_DEFERRAL_REASON_REQUIRED,
            "reason": engine_module._PACKAGE_DEFERRAL_REASON_REQUIRED,
            "next_tool": mcp_server._TOOL_SELECT_SECURITY_FIXES,
        }
    snapshot = self.fix_selection_candidates()
    if snapshot["status"] != "OK":
        return snapshot
    return self.record_fix_selection(
        snapshot["candidates"],
        [],
        "SKIPPED",
        engine_module._PACKAGE_DEFERRAL_REASON.format(blocker),
    )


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
    from gitlab_security_mcp import engine as engine_module

    current = self.fix_selection_candidates()
    if current["status"] != "OK":
        return current
    previous = self.state.fix_selection
    if (
        status == "REQUESTED"
        and presentation == "WINDOWS_DIALOG"
        and previous.get("presentation") == "WINDOWS_DIALOG"
        and previous.get("status") in {"REQUESTED", "AWAITING_HUMAN"}
    ):
        return {
            "status": previous["status"],
            "request_id": previous["request_id"],
            "created": False,
            "next_tool": _desktop_wait_tool(),
            "message": "The selection window is starting or open. Wait for the human; do not reopen or poll.",
        }
    stale_request = request_id is not None and (
        self.state.fix_selection.get("request_id") != request_id
        or self.state.fix_selection.get("status") not in {"REQUESTED", "AWAITING_HUMAN"}
    )
    if (
        stale_request
        or (
            (status in {"REQUESTED", "AWAITING_HUMAN"} or selected_ids)
            and current["candidates"] != candidates
        )
        or not set(selected_ids).issubset(item["id"] for item in candidates)
    ):
        engine_module.logger.warning(
            engine_module._LOG_FIX_SELECTION_REJECTED_FINDING_EVIDENCE_CHANGED
        )
        if request_id is not None and not stale_request:
            self.state.fix_selection = {
                **self.state.fix_selection,
                "status": "INVALID",
                "selected_ids": [],
                "approved_findings": [],
                "reason": "The reviewed findings or proposed versions changed. No edits are authorized; request a fresh selection.",
            }
            self._fix_selection_snapshot = None
            self._remember()
        return {
            "status": "SELECTION_CHANGED",
            "reason": "Findings changed while the form was open. No new edit permission was recorded.",
            "next_tool": "get_run_status" if stale_request else "select_security_fixes",
        }
    candidates = current["candidates"]
    approved = {
        item["id"]: item["identity"]
        for item in candidates
        if status != PACKAGE_SHORTLISTED and item["id"] in selected_ids
    }
    shortlist = (
        selected_ids
        if status == PACKAGE_SHORTLISTED
        else previous.get("shortlisted_ids")
    )
    candidate_ids = (
        previous["candidate_ids"]
        if previous.get("shortlisted_ids") is not None
        else [item["id"] for item in candidates]
    )
    if status == "REQUESTED" and guardrails is not None:
        self._reviewed_project_guardrails = guardrails
    self.state.fix_selection = {
        "request_id": uuid4().hex if status == "REQUESTED" else request_id,
        "status": status,
        "presentation": presentation,
        "candidate_ids": candidate_ids,
        "selected_ids": [] if status == PACKAGE_SHORTLISTED else selected_ids,
        "approved_findings": approved,
        "reason": reason,
    }
    if shortlist is not None:
        self.state.fix_selection["shortlisted_ids"] = shortlist
    if package_review_request is not None:
        self.state.fix_selection["package_review_request"] = package_review_request
    if (
        status == "APPROVED"
        and presentation == "WINDOWS_DIALOG"
        and any(
            "package_update" in identity or "config_edit" in identity
            for identity in approved.values()
        )
    ):
        self.state.fix_selection["package_execution"] = {"status": "QUEUED"}
    self._fix_selection_snapshot = (
        deepcopy(candidates) if status in {"REQUESTED", "AWAITING_HUMAN"} else None
    )
    if not self.state.validation_results and not self.state.changes:
        self.state.validation_status = (
            "NOT_RUN_NO_APPROVED_FIXES"
            if status in {"SKIPPED", "UNAVAILABLE", "INVALID"}
            else None
        )
    self._remember()
    return {
        "status": status,
        "created": status == "REQUESTED",
        "request_id": self.state.fix_selection["request_id"],
        "selected_ids": self.state.fix_selection["selected_ids"],
        "server_execution_queued": "package_execution" in self.state.fix_selection,
        "skipped_ids": [item for item in candidate_ids if item not in approved],
        "reason": reason,
        **_recorded_handoff(self, status, self.state.fix_selection["selected_ids"]),
    }


def run_approved_fix(
    self, operation: str, *args, _selection_request_id: str | None = None, **kwargs
) -> dict:
    """Atomically guard MCP editing and validation entry points with human selection."""
    from gitlab_security_mcp import engine as engine_module

    if operation not in {
        "qualify_package_update",
        "apply_minimal_fix",
        "generate_aaa_test",
        "run_validation_matrix",
    }:
        return {
            "status": "ERROR",
            "reason": "Not a supported remediation operation",
        }
    selection = self.state.fix_selection
    if (selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    } and _selection_request_id != selection.get("request_id"):
        return {
            "status": "REMEDIATION_RUNNING",
            "reason": "The server owns the approved package batch. Do not duplicate its edits or checks.",
            "next_tool": _desktop_wait_tool(),
        }
    if selection.get("presentation") == "WINDOWS_DIALOG" and selection.get(
        "status"
    ) in {"REQUESTED", "AWAITING_HUMAN"}:
        return {
            "status": "AWAITING_HUMAN",
            "message": "Wait for the human selection. No edits or builds are authorized; do not poll or reopen the form.",
            "next_tool": _desktop_wait_tool(),
        }
    approved = selection.get("approved_findings") or {}
    if operation == "run_validation_matrix":
        if self.state.workflow.get("current") == JOB_SOURCE:
            approved = {
                **self.state.workflow.get("package_selection", {}).get(
                    "approved_findings", {}
                ),
                **approved,
            }
        if (
            not approved
            and not self.state.changes
            and selection.get("status")
            in {
                "SKIPPED",
                "UNAVAILABLE",
                "INVALID",
            }
        ):
            return {
                "status": "SKIPPED_NO_APPROVED_FIXES",
                "reason": "No code fixes were approved. Continue to independently assessed false positives.",
                "next_tool": "complete_security_run",
            }
        ids = {item["finding_id"] for item in self.state.changes} or set(approved)
    else:
        ids = {args[0]} if args else set()
    authorized = selection.get("status") == "APPROVED" and bool(ids)
    for finding_id in ids:
        finding = self._finding(finding_id)
        if finding is None or self._fix_identity(finding) != approved.get(finding_id):
            authorized = False
            break
    if not authorized:
        engine_module.logger.warning(
            engine_module._LOG_REMEDIATION_BLOCKED_WITHOUT_CURRENT_HUMAN_PERMISSION,
            operation,
        )
        return {
            "status": "FIX_APPROVAL_REQUIRED",
            "reason": "The human has not approved these exact findings for edits in this run.",
            "next_tool": "select_security_fixes",
            "operation": operation,
        }
    if operation in {"apply_minimal_fix", "generate_aaa_test"}:
        targets, receipt = self._reviewed_project_guardrails
        finding = self._finding(args[0]) or {}
        current_targets = candidate_targets(
            [
                {
                    "location": finding.get("location"),
                    "proposed_fix": finding.get("proposedFix"),
                }
            ]
        )
        inventory = discover_project_guardrails(
            self.repo_root, tuple(sorted(set(targets) | set(current_targets)))
        )
        if blocker := stale_project_guardrails(inventory, receipt):
            return blocker
    return getattr(self, operation)(*args, **kwargs)


def prepare_package_updates(
    self,
    candidates: list[dict],
    reviews: dict,
    *,
    guardrails: tuple[tuple[str, ...], str | None] | None = None,
) -> dict:
    """Require target-specific AI evidence before opening an autonomous package form."""
    from gitlab_security_mcp import engine as engine_module
    from gitlab_security_mcp import server as mcp_server

    current = self.fix_selection_candidates()
    if current["status"] != "OK":
        return current
    previous = self.state.fix_selection
    if previous.get("presentation") == "WINDOWS_DIALOG" and previous.get("status") in {
        "REQUESTED",
        "AWAITING_HUMAN",
    }:
        return {
            "status": previous["status"],
            "request_id": previous["request_id"],
            "next_tool": _desktop_wait_tool(),
            "message": "The selection window is starting or open. Wait for the human; do not reopen or poll.",
        }
    if current.get("candidates") != candidates:
        return {"status": "SELECTION_CHANGED", "next_tool": "get_run_status"}
    prepared = {}
    warnings = {}
    required = []
    missing_exact_review = []
    license_required = self._license_review_required()
    drafts = self.state.package_review_drafts
    scope = guardrails if guardrails is not None else self._reviewed_project_guardrails
    scope_record = [list(scope[0]), scope[1]] if scope is not None else None
    digest: str | None = None
    review_tree: dict[str, str] | None = None
    snapshot_failed = False

    def checkout_digest() -> str | None:
        """Hash the bounded checkout snapshot at most once, including on failure."""
        nonlocal digest, review_tree, snapshot_failed
        if digest is None and not snapshot_failed:
            try:
                review_tree = engine_module.tree_snapshot(self.repo_root)
            except (OSError, ValueError, RuntimeError) as exc:
                snapshot_failed = True
                log_unexpected(exc, _REVIEW_DRAFT_SNAPSHOT)
                return None
            canonical = json.dumps(review_tree, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return digest

    for item in candidates:
        finding_id = item["id"]
        finding = self._finding(finding_id) or {}
        plan = finding.get("proposedFix") or {}
        if plan.get("ecosystem") not in PACKAGE_ECOSYSTEMS:
            continue
        selection = finding.get("packageVersionSelection") or {}
        if selection.get("status") == "BLOCKED" and selection.get("target") is None:
            drafts.pop(finding_id, None)
            prepared[item["id"]] = {
                **{key: plan.get(key) for key in ("ecosystem", "package", "target")},
                "blocked_reason": (
                    "No supported, runtime-compatible release remains. "
                    + selection["review"]["assessment"]
                ),
            }
            continue
        review = reviews.get(finding_id)
        accepted = None
        retry = {
            "finding_id": finding_id,
            "plan": engine_module._review_retry_plan(plan),
            "manager_documentation": manager_documentation(plan),
        }
        try:
            self._require_package_version(plan)
        except ValueError:
            retry["version_selection_tool"] = mcp_server._TOOL_SELECT_PACKAGE_VERSION
        draft = drafts.get(finding_id)
        is_correction = isinstance(review, dict) and (
            _REVIEW_ID in review or _REVIEW_CORRECTIONS in review
        )
        if is_correction or (review is None and draft is not None):
            current_draft = (
                draft is not None
                and draft.plan == plan
                and draft.guardrails == scope
                and draft.tree_digest == checkout_digest()
            )
            if draft is None or not current_draft:
                drafts.pop(finding_id, None)
                required.append({**retry, "reason": _STALE_REVIEW_DRAFT})
                continue
            if review is None:
                required.append(
                    {**retry, "reason": draft.reason, _REVIEW_ID: draft.review_id}
                )
                continue
            if review.get(_REVIEW_ID) != draft.review_id:
                required.append({**retry, "reason": _STALE_REVIEW_DRAFT})
                continue
            corrections = review.get(_REVIEW_CORRECTIONS)
            if (
                review.keys() != {_REVIEW_ID, _REVIEW_CORRECTIONS}
                or not isinstance(corrections, dict)
                or not corrections
                or corrections.keys()
                & {*PACKAGE_REVIEW_IDENTITY, _REVIEW_ID, _REVIEW_CORRECTIONS}
            ):
                required.append(
                    {
                        **retry,
                        "reason": _INVALID_REVIEW_CORRECTIONS,
                        _REVIEW_ID: draft.review_id,
                    }
                )
                continue
            review = {**draft.review, **corrections}
            if review == draft.review:
                required.append(
                    {
                        **retry,
                        "reason": _UNCHANGED_REVIEW_DRAFT,
                        _REVIEW_ID: draft.review_id,
                    }
                )
                continue
        elif not isinstance(review, dict):
            qualification = finding.get("packageQualification") or {}
            stored = finding.get(engine_module._ACCEPTED_PACKAGE_REVIEW)
            if (
                isinstance(stored, dict)
                and stored.get("plan") == plan
                and stored.get("guardrails") == scope_record
                and (tree_digest := checkout_digest()) is not None
                and stored.get("tree_digest") == tree_digest
            ):
                accepted = stored
                review = stored["review"]
            elif qualification.get("status") == "QUALIFIED":
                try:
                    _require_current_qualification(self, plan, qualification)
                except (OSError, ValueError, TypeError, RuntimeError) as exc:
                    log_unexpected(exc, _CHECKING_SAVED_QUALIFICATION)
                else:
                    review = qualification["review"]
        if not isinstance(review, dict) or any(
            review.get(key) != plan.get(key) for key in PACKAGE_REVIEW_IDENTITY
        ):
            required.append(retry)
            missing_exact_review.append((retry, plan))
            continue
        try:
            policy_sha256 = None
            if "blocked_reason" in review:
                if (
                    not isinstance(review["blocked_reason"], str)
                    or not review["blocked_reason"].strip()
                ):
                    raise ValueError(
                        engine_module._RAISE_A_BLOCKED_PACKAGE_REQUIRES_AN_EXPLICIT_EVIDENCE_BASED
                    )
            else:
                problems = engine_module._package_review_problems(
                    plan, review, license_required=license_required
                )
                if problems:
                    raise ValueError(engine_module._PROBLEM_SEPARATOR.join(problems))
                policy = self._package_policy(plan, review)
                self._require_package_version(plan)
                policy_sha256 = policy["policy_sha256"]
                if (
                    accepted is not None
                    and accepted.get("policy_sha256") != policy_sha256
                ):
                    raise ValueError(_STALE_ACCEPTED_REVIEW)
                warnings[item["id"]] = policy.get("warnings", [])
        except (OSError, ValueError, TypeError, RuntimeError) as exc:
            log_unexpected(exc, f"package review preparation {item['id']}")
            retry["reason"] = str(exc)
            if isinstance(reviews.get(finding_id), dict):
                drafts.pop(finding_id, None)
                if (snapshot_digest := checkout_digest()) is not None:
                    draft = PackageReviewDraft(
                        uuid4().hex,
                        deepcopy(review),
                        deepcopy(plan),
                        snapshot_digest,
                        scope,
                        retry["reason"],
                    )
                    drafts[finding_id] = draft
                    retry[_REVIEW_ID] = draft.review_id
            required.append(retry)
        else:
            if "blocked_reason" not in review:
                review = disclose_package_compatibility(review)
            drafts.pop(finding_id, None)
            prepared[item["id"]] = deepcopy(review)
            if (snapshot_digest := checkout_digest()) is not None:
                finding[engine_module._ACCEPTED_PACKAGE_REVIEW] = {
                    "review": deepcopy(review),
                    "plan": deepcopy(plan),
                    "tree_digest": snapshot_digest,
                    "guardrails": scope_record,
                    "policy_sha256": policy_sha256,
                }
    if required:
        grouped = {}
        if missing_exact_review:
            for retry, plan in missing_exact_review:
                retry["reason"] = engine_module._PROBLEM_SEPARATOR.join(
                    [
                        engine_module._RAISE_PROVIDE_THE_COMPLETE_COMPATIBILITY_LICENSE_REVIEW_FOR_THIS,
                        *engine_module._package_review_problems(
                            plan, {}, license_required=license_required
                        ),
                    ]
                )
            engine_module.logger.warning(
                _LOG_PACKAGE_REVIEWS_MISSING_OR_MISMATCHED, len(missing_exact_review)
            )
        shared = {}
        docs_groups = {}
        shared_docs = {}
        for retry in required:
            grouped.setdefault(retry["reason"], []).append(retry)
            if retry["manager_documentation"]:
                docs_groups.setdefault(
                    tuple(retry["manager_documentation"]), []
                ).append(retry)
        for reason, rows in grouped.items():
            if len(rows) > 1:
                key = str(len(shared) + 1)
                shared[key] = reason
                for retry in rows:
                    retry.pop("reason")
                    retry["reason_ref"] = key
        for urls, rows in docs_groups.items():
            if len(rows) > 1:
                key = str(len(shared_docs) + 1)
                shared_docs[key] = list(urls)
                for retry in rows:
                    retry.pop("manager_documentation")
                    retry["manager_docs_ref"] = key
        self._remember()
        return {
            "status": "PACKAGE_REVIEW_REQUIRED",
            "required_reviews": required,
            **({"shared_review_reasons": shared} if shared else {}),
            **({"shared_manager_documentation": shared_docs} if shared_docs else {}),
            "message": engine_module._PACKAGE_REVIEW_REQUIRED_MESSAGE,
        }
    return {
        "status": "READY",
        "reviews": prepared,
        "warnings": warnings,
        "all_blocked": bool(candidates)
        and all(
            prepared.get(item["id"], {}).get("blocked_reason") for item in candidates
        ),
        "tree": (
            review_tree
            if review_tree is not None
            else engine_module.tree_snapshot(self.repo_root)
        ),
    }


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
    from gitlab_security_mcp import engine as engine_module

    with self._lock:
        selection = self.state.fix_selection
        if (
            selection.get("request_id") != request_id
            or selection.get("status") != "APPROVED"
        ):
            return {"status": "STALE_SELECTION"}
        execution = selection.get("package_execution") or {}
        if execution.get("status") != "QUEUED":
            return {"status": "ALREADY_EXECUTED"}
        selected_ids = selection["selected_ids"]
        approved = selection.get("approved_findings") or {}
        package_ids = [
            finding_id for finding_id in selected_ids if finding_id in reviews
        ]
        config_ids = [
            finding_id
            for finding_id in selected_ids
            if finding_id not in reviews
            and "config_edit" in (approved.get(finding_id) or {})
        ]
        source_ids = [
            finding_id
            for finding_id in selected_ids
            if finding_id not in reviews and finding_id not in config_ids
        ]
        execution.update(
            status="RUNNING",
            results=[],
            config_ids=config_ids,
            source_ids=source_ids,
        )
        selection["package_execution"] = execution
        self._remember()

    documentation_receipts: BatchDocumentation = {}

    def step(operation: str, *args) -> dict:
        """Bind each serialized step to this run and the last owned checkout snapshot."""
        from gitlab_security_mcp import engine as engine_module

        nonlocal expected_tree
        with self._lock:
            if cancelled.is_set():
                raise InterruptedError(
                    engine_module._RAISE_SERVER_SHUTDOWN_INTERRUPTED_THE_APPROVED_PACKAGE_BATCH
                )
            if self.state.fix_selection.get("request_id") != request_id:
                raise RuntimeError(
                    engine_module._RAISE_THE_APPROVED_PACKAGE_BATCH_BELONGS_TO_A_REPLACED
                )
            if engine_module.tree_snapshot(self.repo_root) != expected_tree:
                raise ValueError(
                    engine_module._RAISE_CHECKOUT_CHANGED_OUTSIDE_THE_APPROVED_BATCH_REVIEW_THE
                )
            started_at = utc_now_iso()
            started = engine_module.monotonic()
            with reuse_batch_documentation(documentation_receipts):
                result = self.run_approved_fix(
                    operation, *args, _selection_request_id=request_id
                )
            expected_tree = engine_module.tree_snapshot(self.repo_root)
            execution["results"].append(
                {
                    "finding_id": args[0] if args else None,
                    "stage": operation,
                    "status": result["status"],
                    "reason": result.get("reason") or result.get("detail"),
                    "started_at": started_at,
                    "duration_ms": round(
                        (engine_module.monotonic() - started) * 1000, 3
                    ),
                }
            )
            self._remember()
            return result

    failed = False
    reason = ""
    try:
        for finding_id in package_ids:
            if reviews[finding_id].get("blocked_reason"):
                with self._lock:
                    execution["results"].append(
                        {
                            "finding_id": finding_id,
                            "stage": "documentation_review",
                            "status": "BLOCKED",
                            "reason": reviews[finding_id]["blocked_reason"],
                        }
                    )
                failed = True
                continue
            qualified = step("qualify_package_update", finding_id, reviews[finding_id])
            if qualified["status"] != "QUALIFIED":
                failed = True
                continue
            applied = step("apply_minimal_fix", finding_id)
            if applied["status"] != "APPLIED":
                failed = True
                if (
                    applied.get("continue_with_next_finding") is False
                    or self.state.manual_cleanup_required
                ):
                    break
        with self._lock:
            pending = any(
                change.get("validation_pending") for change in self._package_changes()
            )
        validation = step("run_validation_matrix") if pending else None
        if validation is not None:
            failed |= validation["status"] != "VALIDATION_COMPLETE" or bool(
                validation.get("rejected_updates")
            )
        for finding_id in config_ids:
            if self.state.manual_cleanup_required:
                failed = True
                break
            applied = step("apply_minimal_fix", finding_id)
            if applied["status"] != "APPLIED":
                failed = True
                continue
            validation = step("run_validation_matrix")
            failed |= validation["status"] != "VALIDATION_COMPLETE"
        if cancelled.is_set():
            raise InterruptedError(
                engine_module._RAISE_SERVER_SHUTDOWN_INTERRUPTED_THE_APPROVED_PACKAGE_BATCH
            )
        status = "PARTIAL_FAILURE" if failed else "COMPLETED"
        if failed:
            reason = next(
                (
                    result["reason"]
                    for result in execution["results"]
                    if result["status"]
                    not in engine_module._PACKAGE_STEP_SUCCESS_STATUSES
                    and result.get("reason")
                ),
                engine_module._PACKAGE_BATCH_FAILURE_REASON,
            )
    except InterruptedError as exc:
        status, reason = "INTERRUPTED", str(exc)
        engine_module.logger.warning(engine_module._LOG_MESSAGE, reason, exc_info=True)
    except (OSError, ValueError, TypeError, RuntimeError, SubprocessError) as exc:
        status, reason = "BLOCKED", str(exc)
        engine_module.logger.exception(
            engine_module._LOG_APPROVED_PACKAGE_EXECUTION_BLOCKED
        )
    with self._lock:
        if self.state.fix_selection.get("request_id") != request_id:
            return {"status": "STALE_SELECTION"}
        if status in {"INTERRUPTED", "BLOCKED"} and any(
            change.get("validation_pending")
            for change in self.state.changes
            if change.get("status") == "APPLIED"
        ):
            self.state.manual_cleanup_required = True
        execution.update(
            status=status,
            reason=reason,
            validation_status=self.state.validation_status,
        )
        self._remember()
        self.generate_local_report()
        return {
            **deepcopy(execution),
            "finish_run": not source_ids and status not in {"INTERRUPTED", "BLOCKED"},
        }
