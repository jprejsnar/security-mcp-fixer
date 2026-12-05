"""False-positive candidate snapshots and GitLab dismissal of approved rows.

Dismissal still requires the human-approved snapshot. This module does not
open the approval form.
"""

from __future__ import annotations

from copy import deepcopy

import httpx

from gitlab_security_mcp.fanout import MAX_WORKERS, map_ordered
from gitlab_security_mcp.gitlab.client import (
    MAX_DISMISSAL_REASON_LENGTH,
    dismissal_is_confirmed,
)
from gitlab_security_mcp.review.source_findings import (
    assessment_false_positive_comment,
    pending_source_reviews,
)
from gitlab_security_mcp.util import utc_now_iso


def false_positive_candidates(self) -> dict:
    """Snapshot current, evidenced false positives for human approval."""
    from gitlab_security_mcp import engine as engine_module

    self._refresh_source_reviews()
    if (
        self.state.status not in engine_module.AFTER_BRANCH
        or not self.state.gitlab_project_path
    ):
        return {
            "status": "ERROR",
            "reason": "List and verify findings in this process before requesting approval",
        }
    dismissed = {
        item["id"]
        for item in self.state.gitlab_dismissals
        if dismissal_is_confirmed(item)
    }
    candidates = []
    excluded = []
    for finding in self.state.findings:
        assessment = self.state.decisions.get(finding["id"]) or {}
        reason = assessment.get("reason")
        if finding["id"] in dismissed:
            exclusion = "ALREADY_DISMISSED"
            action = "Previously confirmed dismissed in GitLab; no repeat approval is needed."
        elif assessment.get("decision") == "SOURCE_REVIEW_REQUIRED":
            exclusion = "SOURCE_REVIEW_REQUIRED"
            action = "The host AI must complete the local code review and submit source_review through verify_security_finding; reading an excerpt alone is not an assessment."
        elif not assessment.get("decision"):
            exclusion = "ASSESSMENT_REQUIRED"
            action = (
                "Call verify_security_finding for this finding in this process. "
                "Only an evidenced FALSE_POSITIVE assessment is eligible."
            )
        elif assessment["decision"] != "FALSE_POSITIVE":
            exclusion = engine_module.NOT_FALSE_POSITIVE
            action = (
                f"The recorded assessment is {assessment['decision']}, not FALSE_POSITIVE. "
                "Follow its remediation or manual-review blocker. Do not repeat verification "
                "solely to request dismissal; no false-positive approval is appropriate."
            )
        elif (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > MAX_DISMISSAL_REASON_LENGTH
        ):
            exclusion = "INVALID_REASON"
            action = "Reassess with a nonempty reason of at most 50,000 characters."
        elif not finding.get("vulnerabilityId"):
            exclusion = "MISSING_VULNERABILITY_ID"
            action = (
                "This finding lacks its GitLab vulnerability global ID. "
                "Retrieve and verify findings in a fresh run with the updated server."
            )
        else:
            description = reason.strip()
            source_review = finding.get("sourceReview")
            resolution = finding.get("mainBranchResolution")
            if resolution:
                description = (
                    f"GitLab confirms this finding on branch {resolution['branch']} "
                    f"is already resolved on main at {resolution['main_sha']}. "
                    "It is stale for this main-branch review; this does not prove "
                    "the older branch is safe."
                )
            elif isinstance(source_review, dict):
                description = source_review["reason"].strip()
            candidates.append(
                {
                    "id": finding["id"],
                    "vulnerability_id": finding["vulnerabilityId"],
                    "project_path": self.state.gitlab_project_path,
                    "title": finding.get("title"),
                    "location": finding.get("location") or {},
                    "description": description,
                    "reason": finding.get("falsePositiveAudit")
                    or (
                        reason
                        if resolution
                        else assessment_false_positive_comment(finding, assessment)
                    ),
                    "assessment": deepcopy(assessment),
                    "source_review": deepcopy(finding.get("sourceReview")),
                    **(
                        {
                            "main_resolution": deepcopy(
                                finding["mainBranchResolution"]
                            ),
                            "finding_uuid": finding.get("findingUuid"),
                        }
                        if finding.get("mainBranchResolution")
                        else {}
                    ),
                }
            )
            continue
        excluded.append(
            {
                "id": finding["id"],
                "reason": exclusion,
                "decision": assessment.get("decision"),
                "action": action,
            }
        )
    return {
        "status": "OK",
        "candidates": candidates,
        "excluded": excluded,
        "source_review_queue": pending_source_reviews(
            self.state.findings, self.state.decisions
        ),
    }


def dismiss_false_positives(self, approved: list[dict]) -> dict:
    """Apply only unchanged, individually approved assessment snapshots."""
    from gitlab_security_mcp import engine as engine_module

    current = self.false_positive_candidates()
    if current["status"] != "OK":
        return current
    candidates = {item["id"]: item for item in current["candidates"]}
    if len({item["id"] for item in approved}) != len(approved) or any(
        candidates.get(item["id"]) != item for item in approved
    ):
        return {
            "status": "ERROR",
            "reason": "Assessments changed while approval was open; request a fresh approval form",
        }
    records = []
    findings_by_id = {finding["id"]: finding for finding in self.state.findings}
    for item in approved:
        record = {
            "id": item["id"],
            "vulnerability_id": item["vulnerability_id"],
            "project_path": item["project_path"],
            "reason": item["reason"],
            "dismissal_reason": "FALSE_POSITIVE",
            "tracked_ref": findings_by_id[item["id"]].get("trackedRef"),
            "status": "PENDING",
            "requested_at": utc_now_iso(),
        }
        self.state.gitlab_dismissals.append(record)
        records.append(record)
    self._remember()
    self._progress(
        None,
        f"Verifying {len(approved)} approved GitLab dismissals with up to {MAX_WORKERS} workers",
    )

    def dismiss(item: dict) -> dict:
        """Keep HTTP work detached from the caller-owned run state."""
        started = engine_module.monotonic()
        try:
            outcome = self.gitlab.dismiss_false_positive(
                item["vulnerability_id"],
                item.get("finding_uuid") or item["id"],
                item["project_path"],
                item["reason"],
                **(
                    {"main_resolution": item["main_resolution"]}
                    if item.get("main_resolution")
                    else {}
                ),
            )
            if (
                not dismissal_is_confirmed(outcome)
                or outcome.get("vulnerability_id") != item["vulnerability_id"]
            ):
                raise RuntimeError(
                    engine_module._RAISE_GITLAB_DISMISSAL_HAS_NO_MATCHING_INDEPENDENT_READ_BACK
                )
        except (
            httpx.HTTPError,
            RuntimeError,
            ValueError,
            TypeError,
            AttributeError,
        ) as exc:
            outcome = {
                "status": "ERROR",
                "error": self.gitlab._clean(str(exc)),
                "action": "Check GitLab before retrying; a failed response does not prove no remote change occurred.",
            }
            engine_module.logger.warning(
                engine_module._LOG_GITLAB_FALSE_POSITIVE_DISMISSAL_FAILED_FOR,
                item["id"],
                outcome["error"],
                exc_info=True,
            )
        return {
            **outcome,
            "finished_at": utc_now_iso(),
            "duration_ms": round((engine_module.monotonic() - started) * 1000, 3),
        }

    completed = 0

    def record_result(index: int, outcome: dict) -> None:
        """Persist each completed result on the serialized caller thread."""
        nonlocal completed
        record = records[index]
        record.update(outcome)
        if dismissal_is_confirmed(record):
            findings_by_id[record["id"]]["status"] = "dismissed"
        self._remember()
        completed += 1
        self._progress(
            record["id"],
            f"GitLab dismissal completed {completed} of {len(approved)}: {record['status']}",
        )

    map_ordered(dismiss, approved, on_result=record_result)
    results = deepcopy(records)
    return {
        "status": "PARTIAL_FAILURE"
        if any(item["status"] != "DISMISSED" for item in results)
        else "OK",
        "results": results,
        "selected_count": len(approved),
        "confirmed_dismissals": sum(dismissal_is_confirmed(item) for item in results),
        "unconfirmed_dismissals": sum(
            not dismissal_is_confirmed(item) for item in results
        ),
    }
