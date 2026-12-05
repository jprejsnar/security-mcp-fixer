"""Finding download and verification for one checkout.

Engine methods hold the checkout lock and delegate here. Names that tests
patch stay on the engine module and are read from there at call time.
"""

from __future__ import annotations

import os
from copy import deepcopy

from gitlab_security_mcp.review.qualification import PACKAGE_ECOSYSTEMS
from gitlab_security_mcp.util import log_unexpected


def list_security_findings(self, project_id: str | None = None) -> dict:
    """Read findings once. A second list after decisions would drop them."""
    from gitlab_security_mcp import engine as engine_module
    from gitlab_security_mcp import workflow as workflow_module

    if self.state.status not in {"BRANCH_CREATED", "FINDINGS_LISTED"}:
        reason = workflow_module._REASON_BRANCH_NOT_CREATED
        result = {"status": "ERROR", "reason": reason}
        next_tool = workflow_module.refusal_next_tool(self.state.status, reason)
        if next_tool is not None:
            result["next_tool"] = next_tool
        return result
    if self.state.decisions or self.state.changes:
        return {
            "status": "ERROR",
            "reason": "Findings were already verified or changed. Listing again would discard those decisions.",
        }
    supplied = project_id if project_id is not None else self.project_id
    explicit = supplied.strip() if isinstance(supplied, str) else ""
    if explicit:
        pid = explicit
        project_source = "explicit"
    else:
        try:
            pid = self.git.gitlab_project_path(self.gitlab.api_url)
            project_source = "git_origin"
        except (OSError, RuntimeError, ValueError) as exc:
            pinned = os.environ.get("GITLAB_PROJECT_ID", "").strip()
            if not pinned:
                engine_module.logger.warning(
                    engine_module._LOG_PROJECT_DISCOVERY_FAILED, exc, exc_info=True
                )
                return {
                    "status": "ERROR",
                    "stage": "project_discovery",
                    "reason": str(exc),
                    "action": "Check the selected repo_root and Git origin. For automatic per-repository selection, leave GITLAB_PROJECT_ID unset and configure only the trusted GitLab API host and your own token.",
                }
            engine_module.logger.info(
                engine_module._LOG_GIT_ORIGIN_DID_NOT_NAME_A_PROJECT
            )
            pid = pinned
            project_source = "GITLAB_PROJECT_ID"
    fetched = self.gitlab.fetch(pid)
    if not fetched.ok:
        return {"status": "ERROR", "reason": fetched.error}
    self.state.findings = fetched.findings
    self._finding_progress.clear()
    self.state.gitlab_project_path = fetched.project_path
    self.state.findings_truncated = fetched.truncated
    self.state.pipeline = fetched.pipeline
    self.state.excluded_findings = fetched.excluded or {}
    self.state.decisions = {}
    self.state.false_positives = []
    self.state.no_solution = []
    self.state.skipped_user_prompt = []
    self.state.status = "FINDINGS_LISTED"
    self._remember()
    return {
        "status": "OK",
        "count": len(fetched.findings),
        "truncated": fetched.truncated,
        "excluded": fetched.excluded or {},
        "project_path": fetched.project_path,
        "project_source": project_source,
        "pipeline": fetched.pipeline,
        "findings": fetched.findings,
        "note": "Read-only project vulnerability reports: active main findings plus non-main branch findings explicitly reported resolved on default main. Branch-resolution candidates require verification against the pulled main commit and human checkbox approval.",
    }


def verify_security_finding(
    self,
    finding_id: str,
    *,
    source_review: dict | None = None,
    _only_if_unassessed: bool = False,
) -> dict:
    """Assess source findings locally, or compare dependencies with advisories."""
    from gitlab_security_mcp import engine as engine_module

    with self._lock:
        if self.state.status not in engine_module.AFTER_BRANCH:
            return {
                "status": "ERROR",
                "reason": "Findings have not been listed yet",
            }
        current = self._finding(finding_id)
        if current is None:
            return {"status": "ERROR", "reason": "Finding not found"}
        if _only_if_unassessed and finding_id in self.state.decisions:
            return {
                "finding_id": finding_id,
                **deepcopy(self.state.decisions[finding_id]),
            }
        if any(
            change["finding_id"] == finding_id for change in self._package_changes()
        ):
            return {
                "status": "ERROR",
                "reason": "Retain the applied package's original evidence; run post-update validation instead",
            }
        finding = deepcopy(current)
    finding.pop("sourceWorkflow", None)
    finding.pop("falsePositiveAudit", None)
    finding.pop("dependencyResolution", None)
    try:
        self._progress(finding_id, "Assessing scanner category and local evidence")
        decision, reason, evidence, proposed, prompt = self._decide(
            finding, source_review
        )
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        log_unexpected(exc, f"finding verification {finding_id}")
        reason = f"Finding evidence could not be read safely: {exc}"
        decision, evidence, proposed = "MANUAL_REVIEW", [reason], None
        prompt = self._prompt(finding, None, reason)
    assessment = {"decision": decision, "reason": reason, "evidence": evidence}
    finding["remediationDecision"] = decision
    finding["assessment"] = assessment
    finding["proposedFix"] = proposed
    finding.pop("packageQualification", None)
    finding.pop(engine_module._ACCEPTED_PACKAGE_REVIEW, None)
    finding["evidence"] = evidence
    finding.pop("sourceReview", None)
    if isinstance(source_review, dict) and (finding.get("sourceWorkflow") or {}).get(
        "status"
    ) == source_review.get("decision"):
        finding["sourceReview"] = deepcopy(source_review)
    component = finding.get("component")
    with self._lock:
        current.clear()
        current.update(finding)
        self.state.forget(finding_id)
        self.state.decisions[finding_id] = assessment
        if decision == "FALSE_POSITIVE":
            self.state.false_positives.append(
                {
                    "id": finding_id,
                    "component": component,
                    "reason": reason,
                    "evidence": evidence,
                }
            )
        elif decision == "NO_SAFE_FIX":
            self.state.no_solution.append(
                {"id": finding_id, "component": component, "reason": reason}
            )
        elif decision in {"MANUAL_REVIEW", "CONFIRMED_VULNERABILITY"}:
            self.state.skipped_user_prompt.append(
                {
                    "id": finding_id,
                    "component": component,
                    "reason": reason,
                    "prompt": prompt,
                }
            )
        self._remember()
    return {
        "finding_id": finding_id,
        "decision": decision,
        "reason": reason,
        "evidence": evidence,
        "security_validation_sites": list(finding.get("securityValidationSites") or []),
        "eligible_for_auto_fix": decision == "CHANGE_REQUIRED"
        and not (proposed and proposed.get("ecosystem") in PACKAGE_ECOSYSTEMS),
        "qualification_required": bool(
            proposed and proposed.get("ecosystem") in PACKAGE_ECOSYSTEMS
        ),
        "proposed_fix": proposed,
        "user_prompt": prompt,
        "fuzzing_workflow": finding.get("fuzzingWorkflow"),
        "source_workflow": finding.get("sourceWorkflow"),
        "source_review_request": {
            key: deepcopy(finding.get(key))
            for key in ("id", "title", "description", "identifiers", "location")
        }
        if decision == "SOURCE_REVIEW_REQUIRED"
        else None,
    }


def record_source_review_blocker(self, finding_id: str, reason: str) -> dict:
    """Persist why AI review is incomplete instead of reporting a verdict."""
    finding = self._finding(finding_id)
    assessment = self.state.decisions.get(finding_id)
    if (
        finding is None
        or not assessment
        or assessment["decision"] != "SOURCE_REVIEW_REQUIRED"
    ):
        return {
            "status": "ERROR",
            "reason": "Source assessment changed while AI review was running",
        }
    assessment["reason"] = reason
    assessment["evidence"].append(reason)
    finding["assessment"] = deepcopy(assessment)
    self._remember()
    return {
        "decision": assessment["decision"],
        "reason": reason,
        "evidence": deepcopy(assessment["evidence"]),
    }
