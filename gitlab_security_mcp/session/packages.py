"""Package version selection, qualification, application, and batch validation.

Each function reads checkout globals from the engine module so a patch of that global still applies. The engine method holds the lock.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import fields

from gitlab_security_mcp.dependencies.manifests import detect_stack, java_project_root
from gitlab_security_mcp.dependencies.releases import (
    release_published_at,
    reviewed_selection,
)
from gitlab_security_mcp.dependencies.remediate import Plan, safe_version
from gitlab_security_mcp.dependencies.versions import is_major_upgrade
from gitlab_security_mcp.review.package_resolvers import check_resolved_target
from gitlab_security_mcp.review.qualification import (
    PACKAGE_REVIEW_IDENTITY,
    backup_dependency_files,
    capture_version_alignment,
    changed_dependency_files,
    dependency_file_hashes,
    disclose_package_compatibility,
    identify_package_review,
    package_script_hashes,
    render_version_alignment,
    rollback_dependency_files,
    run_checks,
    validate_edits,
)

_LOG_RELEASE_REVIEW_TARGET_MISMATCH = (
    "Package release review target mismatch for %s: %s"
)
_RELEASE_REVIEW_REQUIRED = "RELEASE_REVIEW_REQUIRED"
_SELECT_PACKAGE_VERSION_TOOL = "select_package_version"
_RELEASE_REVIEW_REQUIREMENTS = (
    "Send review with target (exact version or null if none eligible), supported "
    "(true for an eligible target), runtime_compatible (true if confirmed, null if "
    "unknown), sources (official HTTPS URLs), and assessment (nonempty text covering "
    "support, runtime and fees). List exclusions in excluded_releases with version, "
    "reason (unsupported, runtime_incompatible, or paid), sources and assessment. "
    "A major alone is not an exclusion."
)
_SELECTED_TARGET_REVIEW = (
    "Review exact target; prior qualification is invalid. Obtain fresh human approval."
)
_SELECTED_MANAGER_REVIEW = " Cite manager_documentation; explain the strategy."
_SELECTED_RELEASE_EVIDENCE = "Latest eligible stable target: {}; {}."
_REVIEW_TARGET_RETRY = (
    "Retry only with evidence for required_target. Never resend the prior assessment. "
    "Reopen the catalog only to check other versions."
)
_PIN_ADVISORY_ID = re.compile(
    r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4})", re.IGNORECASE
)
_PIN_TARGET_NOTE = "Security pin: {}."
_PIN_ADVISORY_NOTE = "{}: advisory floor {}; pinned to {}."
_PIN_ADVISORY_WITHOUT_FLOOR_NOTE = "{}: pinned to {}; fixed-version bound not verified."
_PIN_MAJOR_NOTE = " Intentional major upgrade from {}."
_PIN_PUBLICATION_NOTE = " Published at {} (npm registry)."
_MISSING_PNPM_PUBLICATION_WARNING = (
    "The npm registry did not provide a valid publication time for {}. "
    "Do not claim a publication date or release age; pnpm still checks the configured policy."
)
_QUALIFICATION_CONTRACT = "production-build-resolution-no-tests-v6"
_QUALIFIED = "QUALIFIED"
_QUALIFICATION_REQUIRED = "QUALIFICATION_REQUIRED"
_REVIEWING_PACKAGE_BLOCKERS = "Checking exact-target compatibility and license blockers"


def _package_pin_note(finding: dict, proposed: dict) -> str:
    """Render only recorded advisory identity, floor, and approved pin facts."""
    target = proposed["target"]
    installed = proposed.get("installed")
    floor = proposed.get("advisory_floor")
    identifiers = sorted(
        {
            identifier
            for identifier in finding.get("identifiers") or ()
            if isinstance(identifier, str) and _PIN_ADVISORY_ID.fullmatch(identifier)
        }
    )
    if identifiers:
        advisory = ", ".join(identifiers)
        note = (
            _PIN_ADVISORY_NOTE.format(advisory, floor, target)
            if safe_version(floor)
            else _PIN_ADVISORY_WITHOUT_FLOOR_NOTE.format(advisory, target)
        )
    else:
        note = _PIN_TARGET_NOTE.format(target)
    if safe_version(installed) and is_major_upgrade(installed, target):
        note += _PIN_MAJOR_NOTE.format(installed)
    selection = proposed.get("release_selection") or {}
    stamp = selection.get("published_at")
    if stamp:
        note += _PIN_PUBLICATION_NOTE.format(stamp)
    return note


def _invalidate_release_review(engine, finding: dict, plan: dict) -> None:
    """Persist a rejected review without leaving earlier qualification usable."""
    engine.state.package_review_drafts.pop(finding["id"], None)
    finding.pop("packageQualification", None)
    plan.pop("release_selection", None)
    if finding.get("packageVersionSelection"):
        finding["packageVersionSelection"]["status"] = "BLOCKED"
    engine._remember()


def select_package_version(self, finding_id: str, review: dict | None = None) -> dict:
    """Select the latest supported stable release before human fix approval."""
    from gitlab_security_mcp import engine as engine_module

    requirements = (
        _RELEASE_REVIEW_REQUIREMENTS + engine_module._RELEASE_RUNTIME_REVIEW_GUIDANCE
    )
    finding = self._finding(finding_id)
    plan = (finding or {}).get("proposedFix") or {}
    if (
        self.state.status not in engine_module.AFTER_BRANCH
        or finding is None
        or finding.get("remediationDecision") != "CHANGE_REQUIRED"
        or plan.get("ecosystem") not in engine_module.PACKAGE_ECOSYSTEMS
    ):
        return {
            "status": "ERROR",
            "reason": "Verify a package finding before release selection",
        }
    if self._package_changes():
        return {
            "status": "ERROR",
            "reason": "Select package releases before applying any package updates",
        }
    if self.state.fix_selection.get("status") in {"REQUESTED", "AWAITING_HUMAN"}:
        return {
            "status": "ERROR",
            "reason": "Close the pending approval form before changing package targets",
        }
    try:
        include_publish_times = (
            plan.get("manager") == "pnpm" and plan.get("strategy") == "override"
        )
        options = {"include_publish_times": True} if include_publish_times else {}
        catalog = self._release_catalog(plan["ecosystem"], plan["package"], **options)
        self._record_validation_sites(finding, [catalog["source"]])
        if review is None:
            floor = plan.get("advisory_floor", plan["target"])
            minimum = engine_module.parse_version(floor)
            eligible = [
                raw
                for raw in catalog["versions"]
                if minimum is None
                or (engine_module.parse_version(raw) or minimum) >= minimum
            ]
            return {
                "status": _RELEASE_REVIEW_REQUIRED,
                "finding_id": finding_id,
                "catalog": {
                    "source": catalog["source"],
                    "versions": eligible,
                    "omitted_below_floor": len(catalog["versions"]) - len(eligible),
                },
                "advisory_floor": floor,
                "manager_documentation": engine_module.manager_documentation(plan),
                "requirements": requirements,
            }
        selection = reviewed_selection(
            catalog, plan.get("advisory_floor", plan["target"]), review
        )
        selection["status"] = "PENDING"
        finding["packageVersionSelection"] = engine_module.deepcopy(selection)
        for paid in selection["paid_releases"]:
            warning = (
                f"PAID VERSION: {plan['package']} {paid['version']}; "
                f"blocked from automatic upgrade; investigate licensing: {paid['assessment']}"
            )
            if warning not in finding.setdefault("evidence", []):
                finding["evidence"].append(warning)
        if selection["target"] is not None and (
            "target" not in review or review["target"] != selection["target"]
        ):
            target = selection["target"]
            reason = engine_module._LATEST_ELIGIBLE_TARGET_MISMATCH.format(target)
            engine_module.logger.warning(
                _LOG_RELEASE_REVIEW_TARGET_MISMATCH, finding_id, reason
            )
            _invalidate_release_review(self, finding, plan)
            return {
                "status": _RELEASE_REVIEW_REQUIRED,
                "finding_id": finding_id,
                "reason": reason,
                "required_target": target,
                "eligible_for_auto_fix": False,
                "requirements": requirements,
                "next_tool": _SELECT_PACKAGE_VERSION_TOOL,
                "message": _REVIEW_TARGET_RETRY,
            }
        if selection["target"] is None:
            selection["status"] = "BLOCKED"
            finding["packageVersionSelection"] = engine_module.deepcopy(selection)
            self.state.package_review_drafts.pop(finding_id, None)
            finding.pop("packageQualification", None)
            plan.pop("release_selection", None)
            self._remember()
            return {
                "status": "NO_SAFE_FIX",
                "reason": "No supported, runtime-compatible stable release at or above the fix floor remains.",
                "selection": selection,
                "next_tool": "select_security_fixes",
                "message": (
                    "Keep this finding unresolved; do not retry the same release review. "
                    "Continue reviewing the remaining findings, then call select_security_fixes. "
                    "Blocked packages do not prevent completion: complete_security_run saves "
                    "the unresolved findings and offers the human the software-audit choice."
                ),
            }
        target = selection["target"]
        target_advisory = self.advisory.lookup(
            finding, plan["ecosystem"], plan["package"], target
        )
        self._record_validation_sites(finding, target_advisory.validation_sites)
        if target_advisory.affected is True:
            raise ValueError(
                engine_module._RAISE_LATEST_ELIGIBLE_TARGET_IS_AFFECTED.format(target)
            )
        if target_advisory.outcome == engine_module.PACKAGE_MISMATCH:
            raise ValueError(engine_module._RAISE_TARGET_ADVISORY_PACKAGE_MISMATCH)
        selection["advisory_verified"] = target_advisory.affected is False
        warnings = []
        if not selection["advisory_verified"]:
            selection["advisory_warning"] = (
                engine_module._UNVERIFIED_TARGET_WARNING.format(target=target)
            )
            warnings.append(selection["advisory_warning"])
        if include_publish_times:
            if stamp := release_published_at(catalog, target):
                selection["published_at"] = stamp
            else:
                warnings.append(_MISSING_PNPM_PUBLICATION_WARNING.format(target))
        decision, reason, evidence, proposed, _prompt = self._decide(
            finding, package_target=target
        )
        if decision != "CHANGE_REQUIRED" or proposed is None:
            raise ValueError(
                engine_module._RAISE_LATEST_ELIGIBLE_RELEASE_CANNOT_BE_PLANNED.format(
                    reason
                )
            )
        selection["status"] = "SELECTED"
        finding["packageVersionSelection"] = engine_module.deepcopy(selection)
        proposed["release_selection"] = selection
        finding["proposedFix"] = proposed
        self.state.package_review_drafts.pop(finding_id, None)
        finding.pop("packageQualification", None)
        evidence.extend(
            item
            for item in finding.get("evidence", [])
            if item.startswith("PAID VERSION:")
        )
        evidence.append(_SELECTED_RELEASE_EVIDENCE.format(target, catalog["source"]))
        if selection.get("advisory_warning"):
            evidence.append(selection["advisory_warning"])
        finding["evidence"] = evidence
        finding["assessment"] = {
            "decision": decision,
            "reason": reason,
            "evidence": evidence,
        }
        if finding_id in self.state.decisions:
            self.state.decisions[finding_id] = engine_module.deepcopy(
                finding["assessment"]
            )
        self._remember()
        manager_docs = engine_module.manager_documentation(proposed)
        return {
            "status": "VERSION_SELECTED",
            "finding_id": finding_id,
            "proposed_fix": engine_module.deepcopy(proposed),
            "manager_documentation": manager_docs,
            "paid_releases": selection["paid_releases"],
            "warnings": warnings,
            **(
                {
                    "publication": {
                        "published_at": selection["published_at"],
                        "source": selection["source"],
                    }
                }
                if "published_at" in selection
                else {}
            ),
            "next_tool": "select_security_fixes",
            "message": (
                _SELECTED_TARGET_REVIEW
                + (_SELECTED_MANAGER_REVIEW if manager_docs else "")
            ),
        }
    except (engine_module.httpx.HTTPError, OSError, ValueError, TypeError) as exc:
        engine_module.log_unexpected(exc, f"package release selection {finding_id}")
        _invalidate_release_review(self, finding, plan)
        return {
            "status": _RELEASE_REVIEW_REQUIRED,
            "finding_id": finding_id,
            "reason": str(exc),
            "eligible_for_auto_fix": False,
            **(
                {
                    "requirements": requirements,
                    "next_tool": _SELECT_PACKAGE_VERSION_TOOL,
                }
                if review is not None
                else {}
            ),
        }


def _require_current_qualification(self, plan: dict, receipt: dict) -> None:
    """Recheck the same eligibility, policy and checkout bindings for reuse and edits."""
    from gitlab_security_mcp import engine as engine_module

    if (
        receipt.get("status") != _QUALIFIED
        or receipt.get("plan") != plan
        or receipt.get("check_contract") != _QUALIFICATION_CONTRACT
    ):
        raise ValueError(
            engine_module._RAISE_CALL_QUALIFY_PACKAGE_UPDATE_WITH_DOCUMENTATION_LICENSE_REVIEW
        )
    policy = self._package_policy(plan, receipt["review"])
    self._require_package_version(plan)
    if receipt["policy_sha256"] != policy["policy_sha256"] or receipt[
        "tree"
    ] != engine_module.tree_snapshot(self.repo_root):
        raise ValueError(
            engine_module._RAISE_CHECKOUT_OR_QUALIFICATION_POLICY_CHANGED_REQUALIFY_THE_EXACT
        )


def qualify_package_update(self, finding_id: str, review: dict | None) -> dict:
    """Check for explicit blockers; defer product checks to the batch.

    Unknown compatibility is disclosed as a build-only trial.
    Configured/existing corporate policies remain mandatory; otherwise documented license review is
    used without inventing corporate approval. Requalify after changes.
    """
    from gitlab_security_mcp import engine as engine_module

    if self.state.manual_cleanup_required:
        return {
            "status": "MANUAL_REVIEW_REQUIRED",
            "reason": "Restore or review preserved edits, then run validation before continuing",
        }
    finding = self._finding(finding_id)
    if (
        self.state.status not in engine_module.AFTER_BRANCH
        or finding is None
        or finding.get("remediationDecision") != "CHANGE_REQUIRED"
    ):
        return {
            "status": "ERROR",
            "reason": "Verify a supported package finding before qualification",
        }
    plan = finding.get("proposedFix") or {}
    if plan.get("ecosystem") not in engine_module.PACKAGE_ECOSYSTEMS:
        return {
            "status": "ERROR",
            "reason": "This plan is not a supported package update",
        }
    if any(
        change.get("finding_id") == finding_id for change in self._package_changes()
    ):
        return {
            "status": "ERROR",
            "reason": "An applied update must retain its original qualification; run post-update validation",
        }
    previous = finding.get("packageQualification") or {}
    baseline = {"results": []}
    try:
        if isinstance(review, dict):
            review = identify_package_review(review, plan)
        if review is None or (
            previous.get("status") == _QUALIFIED and previous.get("review") == review
        ):
            try:
                _require_current_qualification(self, plan, previous)
            except (
                OSError,
                ValueError,
                TypeError,
                AttributeError,
                RuntimeError,
            ) as exc:
                if review is None:
                    raise
                engine_module.log_unexpected(
                    exc, f"rechecking package qualification {finding_id}"
                )
            else:
                if review is None:
                    return {
                        "status": _QUALIFIED,
                        "finding_id": finding_id,
                        "eligible_for_auto_fix": True,
                        "reused_qualification": True,
                    }
                return _qualification_response(self, finding_id, previous)
        if not isinstance(review, dict) or any(
            review.get(key) != plan.get(key) for key in PACKAGE_REVIEW_IDENTITY
        ):
            raise ValueError(
                engine_module._RAISE_DOCUMENTATION_REVIEW_MUST_IDENTIFY_THE_EXACT_ECOSYSTEM_PACKAGE
            )
        self._progress(finding_id, _REVIEWING_PACKAGE_BLOCKERS)
        engine_module.review_package(review)
        review = disclose_package_compatibility(review)
        policy = self._package_policy(plan, review)
        self._require_package_version(plan)
        tree = engine_module.tree_snapshot(self.repo_root)
        alignment_before = capture_version_alignment(self.repo_root, tree)
        scripts = package_script_hashes(self.repo_root, tree)
        lint_recorded = self.state.lint_baseline is not None
        if not lint_recorded:
            baseline = {"results": []}
            engine_module.logger.info(
                engine_module._LOG_SKIPPING_INFORMATIONAL_PRE_EDIT_LINT_REMEDIATION_RUNS
            )
            self._capture_lint_baseline(finding_id, [])
        self._progress(
            finding_id,
            "Configured product checks are deferred to final batch validation",
        )
        validate_edits(
            self.repo_root,
            {"tree": tree, "package_script_hashes": scripts},
            [],
        )
        receipt = {
            "check_contract": _QUALIFICATION_CONTRACT,
            "status": _QUALIFIED,
            "plan": engine_module.deepcopy(plan),
            "review": engine_module.deepcopy(review),
            **policy,
            "tree": tree,
            "version_alignment_before": alignment_before,
            "package_script_hashes": scripts,
            "baseline_results": baseline["results"],
        }
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as exc:
        engine_module.log_unexpected(exc, f"package qualification {finding_id}")
        finding["packageQualification"] = {
            "status": "BLOCKED",
            "reason": str(exc),
            "plan": engine_module.deepcopy(plan),
            "baseline_results": baseline["results"],
        }
        if plan.get("major_upgrade") and isinstance(review, dict):
            finding["packageQualification"].update(
                plan=engine_module.deepcopy(plan), review=engine_module.deepcopy(review)
            )
        self._remember()
        return {
            "status": _QUALIFICATION_REQUIRED,
            "finding_id": finding_id,
            "reason": str(exc),
            "eligible_for_auto_fix": False,
            "baseline_results": baseline["results"],
        }
    finding["packageQualification"] = receipt
    self._remember()
    return _qualification_response(self, finding_id, receipt)


def _qualification_response(self, finding_id: str, receipt: dict) -> dict:
    """Return the normal qualification outcome without echoing the submitted review."""
    review = receipt["review"]
    return {
        "status": _QUALIFIED,
        "finding_id": finding_id,
        "eligible_for_auto_fix": True,
        "approval": receipt["approval"],
        "policy_mode": receipt["policy_mode"],
        "warnings": receipt.get("warnings", []),
        "validation_mode": review.get("validation_mode", "reviewed"),
        "compatibility_limitations": review.get("compatibility_limitations"),
        "baseline_results": receipt["baseline_results"],
        "lint_issues_path": str(self.repo_root / ".security-mcp" / "lint-issues.json"),
        "lint_rules_path": str(self.repo_root / ".security-mcp" / "lint-rules.json"),
        "note": "Apply reviewed updates; require production builds, exact dependency resolution and test-free policy checks. Unit/integration tests are disabled. Revert offending updates; retain passing updates.",
    }


def apply_minimal_fix(self, finding_id: str) -> dict:
    """Apply a verified plan only after package qualification passes."""
    from gitlab_security_mcp import engine as engine_module

    if self.state.manual_cleanup_required:
        return {
            "status": "MANUAL_REVIEW_REQUIRED",
            "reason": "Manual cleanup and validation are required before another edit",
        }
    finding = self._finding(finding_id)
    if finding is None:
        return {"status": "ERROR", "reason": "Finding not found"}
    if finding.get("category") in {"api_fuzzing", "coverage_fuzzing"}:
        return {
            "status": "REPRODUCTION_REQUIRED",
            "finding_id": finding_id,
            "reason": "Fuzzing requires reviewed local reproduction and host-applied source fixes, not an automatic package edit.",
            "fuzzing_workflow": finding.get("fuzzingWorkflow"),
        }
    reviewed_config_fix = (
        (finding.get("sourceReview") or {}).get("decision") == "CONFIRMED_VULNERABILITY"
        and (finding.get("sourceWorkflow") or {}).get("status")
        == "CONFIRMED_VULNERABILITY"
        and finding.get("remediationDecision") == "CHANGE_REQUIRED"
        and (finding.get("proposedFix") or {}).get("strategy") == "config_line"
    )
    if finding.get("sourceWorkflow") and not reviewed_config_fix:
        return {
            "status": "SKIPPED"
            if finding.get("remediationDecision") == "FALSE_POSITIVE"
            else "SOURCE_REVIEW_REQUIRED",
            "finding_id": finding_id,
            "reason": (finding.get("assessment") or {}).get("reason"),
            "source_workflow": finding["sourceWorkflow"],
        }
    if any(item["id"] == finding_id for item in self.state.skipped_user_prompt):
        prompt = next(
            item["prompt"]
            for item in self.state.skipped_user_prompt
            if item["id"] == finding_id
        )
        return {
            "status": "SKIPPED_USER_PROMPT",
            "finding_id": finding_id,
            "reason": "Requires user input because online lookups did not produce a fix. Skipped; continuing with other findings.",
            "user_prompt": prompt,
        }
    if finding.get("remediationDecision") != "CHANGE_REQUIRED":
        return {
            "status": "SKIPPED",
            "reason": "Not eligible for automated fix",
            "finding_id": finding_id,
        }
    proposed = finding.get("proposedFix") or {}
    if any(
        change.get("validation_pending") and not change.get("package_update")
        for change in self.state.changes
        if change.get("status") == "APPLIED"
    ):
        return {
            "status": "VALIDATION_REQUIRED",
            "reason": "Validate the single pending security fix before applying another",
            "finding_id": finding_id,
        }
    required = ("strategy", "score", "ecosystem", "package", "target")
    if any(key not in proposed for key in required):
        return {
            "status": "ERROR",
            "reason": "Proposed fix is incomplete.",
            "finding_id": finding_id,
        }
    package_update = proposed["ecosystem"] in engine_module.PACKAGE_ECOSYSTEMS
    reused_change = None
    if package_update:
        self._refresh_package_validation()
        receipt = finding.get("packageQualification") or {}
        try:
            _require_current_qualification(self, proposed, receipt)
            receipt["dependency_before"] = backup_dependency_files(
                self.repo_root, proposed
            )
            reused_change = self._matching_package_change(proposed)
        except (
            OSError,
            ValueError,
            TypeError,
            AttributeError,
            RuntimeError,
        ) as exc:
            engine_module.log_unexpected(exc, f"applying qualified fix {finding_id}")
            return {
                "status": "QUALIFICATION_REQUIRED",
                "finding_id": finding_id,
                "reason": str(exc),
            }
    self._progress(finding_id, "Reading required official documentation before editing")
    if self.state.lint_baseline is None:
        files, _truncated = self._snapshot()
        stack = detect_stack(self.repo_root, files)
        applicable = bool(stack.node or stack.dotnet or stack.java)
        baseline = (
            engine_module.run_validation(
                self.repo_root,
                self.runner,
                self.which,
                timeout=self.validation_timeout,
                package_checks=True,
                record_lint=True,
                lint_only=True,
            )
            if applicable
            else {"status": "VALIDATION_COMPLETE", "results": []}
        )
        self._capture_lint_baseline(
            finding_id, baseline["results"], applicable=applicable
        )
    engine_module.atomic_write_text(
        self.repo_root / ".security-mcp" / "lint-issues.json",
        engine_module.json.dumps(self.state.lint_baseline, indent=2),
    )
    engine_module.atomic_write_text(
        self.repo_root / ".security-mcp" / "lint-rules.json",
        engine_module.json.dumps(
            engine_module.lint_rule_inventory(self.state.lint_baseline["results"]),
            indent=2,
        ),
    )
    review = (
        self._documentation().read_for_existing_fix(
            finding, reused_change["documentation"], proposed.get("doc_pages") or []
        )
        if reused_change
        else self._documentation().read_before_fix(
            finding, proposed.get("doc_pages") or []
        )
    )
    self._record_validation_sites(finding, [item["url"] for item in review.as_list()])
    if not review.complete or (
        proposed.get("strategy") == "config_line" and not proposed.get("doc_pages")
    ):
        return {
            "status": "DOCS_REQUIRED",
            "finding_id": finding_id,
            "reason": review.reason(),
            "documentation": review.as_list(),
        }
    plan = Plan(
        strategy=proposed["strategy"],
        score=proposed["score"],
        ecosystem=proposed["ecosystem"],
        package=proposed["package"],
        installed=proposed.get("installed"),
        target=proposed["target"],
        files=list(proposed.get("files") or []),
        manager=proposed.get("manager"),
        description=proposed.get("description") or "",
        oracle=proposed.get("oracle"),
        line=proposed.get("line"),
        expected_line=proposed.get("expected_line"),
        replacement_line=proposed.get("replacement_line"),
        line_edits=tuple(proposed.get("line_edits") or ()),
        doc_pages=tuple(proposed.get("doc_pages") or ()),
        gradle_configurations=tuple(proposed.get("gradle_configurations") or ()),
        gradle_force=bool(proposed.get("gradle_force", False)),
        gradle_alignment_members=tuple(proposed.get("gradle_alignment_members") or ()),
        pnpm_override_selectors=proposed.get("pnpm_override_selectors"),
        pin_note=_package_pin_note(finding, proposed) if package_update else None,
    )
    self._progress(
        finding_id,
        "Applying reviewed dependency/configuration edit and lockfile refresh",
    )
    if reviewed_config_fix:
        source_review = finding["sourceReview"]
        if (
            engine_module.assess_source(self.repo_root, finding, source_review)[
                "decision"
            ]
            != "CONFIRMED_VULNERABILITY"
        ):
            refreshed = self.verify_security_finding(
                finding_id, source_review=source_review
            )
            return {
                "status": "SOURCE_REVIEW_REQUIRED",
                "finding_id": finding_id,
                "reason": refreshed["reason"],
                "source_workflow": refreshed["source_workflow"],
            }
    if not package_update:
        finding["localFixAttempt"] = {
            "tree": engine_module.tree_snapshot(self.repo_root),
            "dependency_before": backup_dependency_files(self.repo_root, proposed),
        }
    edit_started = engine_module.monotonic()
    outcome = (
        {
            "status": "APPLIED",
            "files": list(reused_change["files"]),
            "commands": [],
            "description": plan.description,
            "detail": engine_module._REUSED_PACKAGE_EDIT_DETAIL.format(
                finding_id=reused_change["finding_id"]
            ),
        }
        if reused_change
        else engine_module.apply_plan(self.repo_root, plan, self.runner, self.which)
    )
    edit_duration_ms = round((engine_module.monotonic() - edit_started) * 1000, 3)
    self._progress(
        finding_id,
        engine_module._DEPENDENCY_EDIT_PROGRESS.format(
            edit_duration_ms,
            outcome["status"],
            engine_module._DEPENDENCY_EDIT_VALIDATION_FOLLOWS
            if outcome["status"] == "APPLIED"
            else engine_module._DEPENDENCY_EDIT_VALIDATION_NOT_STARTED,
        ),
    )
    if package_update:
        receipt["applied_dependency_hashes"] = dependency_file_hashes(
            self.repo_root, receipt["dependency_before"]
        )
        if not reused_change and outcome["status"] == "APPLIED":
            originals = {
                path: hashlib.sha256(original.encode("utf-8")).hexdigest()
                if original is not None
                else None
                for path, original in receipt["dependency_before"].items()
            }
            outcome["files"] = changed_dependency_files(self.repo_root, originals)
    change = {
        "finding_id": finding_id,
        "status": outcome["status"],
        "edit_duration_ms": edit_duration_ms,
        "files": outcome.get("files") or [],
        "type": plan.strategy,
        "strategy": plan.strategy,
        "description": outcome.get("description"),
        "commands": outcome.get("commands") or [],
        "oracle": plan.oracle,
        "detail": outcome.get("detail"),
        "documentation": review.as_list(),
        "package_update": package_update,
        "ecosystem": plan.ecosystem,
        "package": plan.package,
        "target": plan.target,
        "qualification_status": "PENDING_VALIDATION" if package_update else None,
        "validation_pending": outcome["status"] == "APPLIED",
    }
    if reused_change:
        change["reused_from"] = reused_change["finding_id"]
    elif (
        outcome["status"] == "APPLIED"
        and plan.pnpm_override_selectors
        and plan.pin_note
    ):
        change["pnpm_pin_note"] = plan.pin_note
    if not package_update:
        finding["localFixAttempt"]["applied_dependency_hashes"] = (
            dependency_file_hashes(
                self.repo_root, finding["localFixAttempt"]["dependency_before"]
            )
        )
    self.state.changes.append(change)
    self._drop_snapshot()
    if outcome["status"] == "APPLIED":
        if reviewed_config_fix:
            change["source_review"] = finding.pop("sourceReview")
            change["source_workflow"] = finding.pop("sourceWorkflow")
        self.state.status = "FIXES_IN_PROGRESS"
        self.state.validation_status = None
        if package_update:
            finding["packageQualification"]["status"] = "PENDING_VALIDATION"
    elif outcome["status"] in {"FIX_FAILED", "FIX_FAILED_LOCKFILE"}:
        attempt = receipt if package_update else finding["localFixAttempt"]
        rollback = change["rollback"] = rollback_dependency_files(
            self.repo_root, attempt
        )
        safe = self._restored_tree_matches(rollback, attempt["tree"])
        outcome["continue_with_next_finding"] = safe
        self.state.manual_cleanup_required = not safe
        self._product_baseline = None
        if package_update:
            receipt["status"] = change["qualification_status"] = "REJECTED"
        detail = outcome.get("detail") or engine_module._PACKAGE_APPLICATION_FAILED
        change["detail"] = detail + " " + rollback["detail"]
        if not self.state.validation_results and not any(
            item.get("validation_pending") for item in self.state.changes
        ):
            self.state.validation_status = (
                engine_module._VALIDATION_NOT_RUN_APPLICATION_FAILED
            )
        self.state.no_solution.append(
            {
                "id": finding_id,
                "component": finding.get("component"),
                "reason": detail,
            }
        )
    self._remember()
    return {
        "status": outcome["status"],
        "finding_id": finding_id,
        "change": change,
        **({"reason": change["detail"]} if outcome["status"] != "APPLIED" else {}),
        "continue_with_next_finding": outcome.get("continue_with_next_finding"),
        "note": "Require production builds, exact dependency resolution and test-free policy checks. Do not run unit/integration tests. Revert offending updates; retain passing updates. Source and check scripts remain unchanged.",
    }


def run_validation_matrix(self) -> dict:
    """Validate the batch once; isolate failed updates only after a failure."""
    from gitlab_security_mcp import engine as engine_module

    self._refresh_package_validation()
    pending = [
        change
        for change in self._package_changes()
        if change.get("qualification_status") != "VALIDATED"
    ]
    if (
        not pending
        and self._product_baseline is not None
        and not any(
            change.get("validation_pending")
            for change in self.state.changes
            if change.get("status") == "APPLIED"
        )
        and self._product_baseline["tree"]
        == engine_module.tree_snapshot(self.repo_root)
    ):
        return {
            **engine_module.deepcopy(self._product_baseline["validation"]),
            "cached": True,
        }
    outcome = self._validate_current_batch()
    if outcome["status"] == "VALIDATION_COMPLETE":
        self._product_baseline = {
            "tree": engine_module.tree_snapshot(self.repo_root),
            "validation": engine_module.deepcopy(outcome),
        }
        return outcome
    if not pending:
        return outcome
    try:
        return self._isolate_package_batch(pending, outcome)
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        engine_module.log_unexpected(exc, "failed package batch isolation")
        self.state.manual_cleanup_required = True
        self.state.status = self.state.validation_status = "VALIDATION_FAILED"
        self.state.stop_stage = "batch_isolation"
        for change in pending:
            change["qualification_status"] = "REJECTED"
            self._finding(change["finding_id"])["packageQualification"].update(
                status="REJECTED", reason=str(exc)
            )
        outcome.update(
            status="VALIDATION_FAILED",
            reason="Package updates are not accepted: " + str(exc),
            continue_with_next_finding=False,
            rollbacks=[
                {"finding_id": change["finding_id"], **change["rollback"]}
                for change in pending
                if change.get("rollback")
            ],
        )
        self._remember()
        return outcome


def _restored_tree_matches(self, rollback: dict, expected: dict) -> bool:
    """Require complete restoration, not merely a successful dependency write."""
    from gitlab_security_mcp import engine as engine_module

    return (
        rollback["status"] == engine_module._ROLLBACK_RESTORED
        and engine_module.tree_snapshot(self.repo_root) == expected
    )


def _isolate_package_batch(self, changes: list[dict], initial: dict) -> dict:
    """Split failed groups, retain passing combinations, and guard every restore."""
    from gitlab_security_mcp import engine as engine_module

    templates = {
        change["finding_id"]: engine_module.deepcopy(
            self._finding(change["finding_id"])["packageQualification"]
        )
        for change in changes
    }
    by_id = {change["finding_id"]: change for change in changes}
    identifiers = list(by_id)
    groups: list[list[str]] = []
    for finding_id in identifiers:
        matching = next(
            (
                group
                for group in groups
                if by_id[finding_id].get("reused_from") in group
                or (
                    templates[group[0]]["plan"] == templates[finding_id]["plan"]
                    and templates[group[0]]["policy_sha256"]
                    == templates[finding_id]["policy_sha256"]
                )
            ),
            None,
        )
        if matching is None:
            groups.append([finding_id])
        else:
            matching.append(finding_id)
    baseline_tree = templates[identifiers[0]]["tree"]
    originals = {}
    expected = {}
    for receipt in templates.values():
        for path, text in receipt["dependency_before"].items():
            originals.setdefault(path, text)
        expected.update(receipt["applied_dependency_hashes"])
    alignment = {}
    for receipt in templates.values():
        for path, change in receipt.get("version_alignment", {}).items():
            alignment.setdefault(path, change)
    for path, change in alignment.items():
        originals.setdefault(path, change["before"])
        expected[path] = hashlib.sha256(change["after"].encode("utf-8")).hexdigest()
    active = tuple(identifiers)
    cache = {active: engine_module.deepcopy(initial)}
    trials = []
    self.state.batch_isolation = trials
    rejected = {}
    rejection_diagnostics = {}

    def record(selected: tuple[str, ...], result: dict) -> None:
        """Retain failed commands and log paths without losing final green evidence."""
        trials.append(
            {
                "finding_ids": list(selected),
                "status": result["status"],
                "validation": engine_module._validation_diagnostics(result),
                "failures": [
                    engine_module.deepcopy(row)
                    for row in engine_module._required_validation_failures(
                        result.get("results", [])
                    )
                ],
            }
        )

    record(active, initial)

    def activate(selected: tuple[str, ...]) -> None:
        """Restore the baseline, then replay only previously reviewed dependency plans."""
        nonlocal expected, active
        for receipt in templates.values():
            policy = self._package_policy(receipt["plan"], receipt["review"])
            if policy["policy_sha256"] != receipt["policy_sha256"]:
                raise ValueError(
                    engine_module._RAISE_QUALIFICATION_POLICY_CHANGED_ISOLATION_REQUIRES_A_FRESH_REVIEW
                )
        rollback = rollback_dependency_files(
            self.repo_root,
            {"dependency_before": originals, "applied_dependency_hashes": expected},
        )
        for change in changes:
            change["rollback"] = engine_module.deepcopy(rollback)
            if rollback["status"] == engine_module._ROLLBACK_RESTORED:
                change.update(
                    status=engine_module._ROLLBACK_RESTORED, validation_pending=False
                )
        if not self._restored_tree_matches(rollback, baseline_tree):
            raise ValueError(
                "Batch isolation stopped: later edits were preserved; manual cleanup is required. "
                + rollback["detail"]
            )
        for finding_id, change in by_id.items():
            receipt = engine_module.deepcopy(templates[finding_id])
            receipt.pop("validated_tree", None)
            receipt["status"] = "REJECTED"
            self._finding(finding_id)["packageQualification"] = receipt
            change.update(
                status="ROLLED_BACK",
                qualification_status="REJECTED",
                validation_pending=False,
            )
        expected = dependency_file_hashes(self.repo_root, originals)
        active = ()
        for finding_id in selected:
            receipt = self._finding(finding_id)["packageQualification"]
            proposed = receipt["plan"]
            reused_from = by_id[finding_id].get("reused_from")
            reuse = reused_from in active
            if not reuse:
                review = self._documentation().read_before_fix(
                    self._finding(finding_id), proposed.get("doc_pages") or []
                )
                if not review.complete:
                    raise ValueError(review.reason())
            receipt["tree"] = engine_module.tree_snapshot(self.repo_root)
            receipt["version_alignment_before"] = capture_version_alignment(
                self.repo_root, receipt["tree"]
            )
            receipt.pop("version_alignment", None)
            receipt.pop("version_alignment_files", None)
            receipt["dependency_before"] = backup_dependency_files(
                self.repo_root, proposed
            )
            plan = Plan(
                **{
                    item.name: proposed[item.name]
                    for item in fields(Plan)
                    if item.name in proposed
                }
            )
            outcome = (
                {"status": "APPLIED"}
                if reuse
                else engine_module.apply_plan(
                    self.repo_root, plan, self.runner, self.which
                )
            )
            expected = dependency_file_hashes(self.repo_root, originals)
            receipt["applied_dependency_hashes"] = dependency_file_hashes(
                self.repo_root, receipt["dependency_before"]
            )
            if outcome["status"] != "APPLIED":
                raise ValueError(
                    "Reviewed subset could not be reapplied: "
                    + str(outcome.get("detail") or outcome["status"])
                )
            receipt["status"] = "PENDING_VALIDATION"
            by_id[finding_id].update(
                status="APPLIED",
                qualification_status="PENDING_VALIDATION",
                validation_pending=True,
            )
            active += (finding_id,)
        selected_plans = [
            self._finding(finding_id)["packageQualification"]["plan"]
            for finding_id in selected
        ]
        for path, change in alignment.items():
            destination = engine_module.resolve_inside(self.repo_root, path)
            if destination is None:
                raise ValueError(
                    engine_module._RAISE_VERSION_ALIGNMENT_DOCUMENT_MOVED_OUTSIDE_THE_CHECKOUT
                )
            engine_module.atomic_write_text(
                destination,
                render_version_alignment(change, selected_plans),
            )
        expected = dependency_file_hashes(self.repo_root, originals)
        active = selected
        self._drop_snapshot()

    def trial(selected: tuple[str, ...], *, force: bool = False) -> dict:
        """Avoid duplicate diagnostic selections; always validate the final active tree."""
        if not force and selected in cache:
            return cache[selected]
        self._progress(
            None,
            "Diagnosing failed batch: testing subset "
            + ", ".join(selected or ("original baseline",)),
        )
        activate(selected)
        result = self._validate_current_batch(
            require_package_checks=True,
            baseline_policies=list(templates.values()) if not selected else None,
        )
        cache[selected] = engine_module.deepcopy(result)
        record(selected, result)
        return result

    accepted = []

    def retain(group: list[list[str]]) -> None:
        """Try a whole group before splitting so one offender costs logarithmic probes."""
        candidates = set(accepted)
        candidates.update(finding_id for unit in group for finding_id in unit)
        selected = tuple(
            finding_id for finding_id in identifiers if finding_id in candidates
        )
        result = trial(selected)
        if result["status"] == "VALIDATION_COMPLETE":
            accepted.extend(finding_id for unit in group for finding_id in unit)
        elif len(group) > 1:
            middle = len(group) // 2
            retain(group[:middle])
            retain(group[middle:])
        else:
            diagnostics = engine_module._validation_diagnostics(result)
            reason = diagnostics["summary"] + " Retained updates: " + repr(accepted)
            for finding_id in group[0]:
                rejected[finding_id] = reason
                rejection_diagnostics[finding_id] = engine_module.deepcopy(diagnostics)

    retain(groups)
    accepted = [finding_id for finding_id in identifiers if finding_id in accepted]
    selected = tuple(accepted)
    final = trial(
        selected,
        force=active != selected
        or cache.get(selected, {}).get("status") != "VALIDATION_COMPLETE",
    )
    for finding_id, reason in rejected.items():
        change = by_id[finding_id]
        change.update(
            status="ROLLED_BACK",
            qualification_status="REJECTED",
            validation_pending=False,
            detail="Package update rejected: " + reason,
            rejection_diagnostics=rejection_diagnostics[finding_id],
        )
        receipt = self._finding(finding_id)["packageQualification"]
        receipt.update(
            status="REJECTED",
            reason=reason,
            rollback=engine_module.deepcopy(change.get("rollback")),
            rejection_diagnostics=engine_module.deepcopy(
                rejection_diagnostics[finding_id]
            ),
        )
    self.state.batch_isolation = trials
    final.update(
        isolation_trials=trials,
        retained_updates=accepted,
        rejected_updates=[
            {
                "finding_id": finding_id,
                "reason": reason,
                "validation": rejection_diagnostics[finding_id],
            }
            for finding_id, reason in rejected.items()
        ],
        rollbacks=[
            {"finding_id": finding_id, **by_id[finding_id]["rollback"]}
            for finding_id in rejected
            if by_id[finding_id].get("rollback")
        ],
    )
    if final["status"] == "VALIDATION_COMPLETE":
        self.state.manual_cleanup_required = False
        self._product_baseline = {
            "tree": engine_module.tree_snapshot(self.repo_root),
            "validation": engine_module.deepcopy(final),
        }
        if not accepted:
            final.update(
                status="FIX_REJECTED",
                continue_with_next_finding=True,
                reason="All candidates rejected; restored baseline production build and test-free policy checks passed.",
            )
            self.state.status = "FIXES_IN_PROGRESS"
    else:
        final.update(
            reason="The restored subset or original baseline still fails; no green checkout is claimed.",
            continue_with_next_finding=False,
        )
        self.state.manual_cleanup_required = True
    self._remember()
    return final


def _validate_current_batch(
    self,
    *,
    require_package_checks: bool = False,
    baseline_policies: list[dict] | None = None,
) -> dict:
    """Run the detected stack's checks. A missing branch blocks this."""
    from gitlab_security_mcp import engine as engine_module

    if self.state.status not in engine_module.AFTER_BRANCH:
        return {
            "status": "ERROR",
            "reason": "Create the security branch before validation.",
        }
    package_changes = self._package_changes()
    local_changes = [
        change
        for change in self.state.changes
        if change.get("status") == "APPLIED"
        and change.get("validation_pending")
        and not change.get("package_update")
    ]
    pending = [
        change
        for change in package_changes
        if change.get("qualification_status") != "VALIDATED"
    ]
    accepted_before = {
        change["finding_id"]: (
            engine_module.deepcopy(change),
            engine_module.deepcopy(
                self._finding(change["finding_id"])["packageQualification"]
            ),
        )
        for change in package_changes
        if change not in pending
    }
    for change in package_changes:
        self._progress(
            change["finding_id"],
            "Checking resolved dependencies before production builds; tests are disabled",
        )
    validation_runner = engine_module._ValidationRunner(self.runner, self.repo_root)
    resolution_checks = []
    for change in package_changes:
        finding = self._finding(change["finding_id"]) or {}
        plan = (finding.get("packageQualification") or {}).get("plan") or {}
        resolved_target = check_resolved_target(self, finding, plan)
        if resolved_target is not None:
            resolution_checks.append(resolved_target)
    resolution_failed = any(row["status"] != "PASSED" for row in resolution_checks)
    if resolution_failed:
        outcome = {
            "status": "VALIDATION_FAILED",
            "results": resolution_checks,
            "build_skipped": engine_module._BUILD_SKIPPED_RESOLUTION,
            "test_execution": engine_module._TESTS_DISABLED_REASON,
        }
    else:
        outcome = engine_module.run_validation(
            self.repo_root,
            validation_runner,
            self.which,
            timeout=self.validation_timeout,
            package_checks=bool(package_changes) or require_package_checks,
            skip_lint=True,
        )
        outcome["results"].extend(resolution_checks)
    allowed_files = [
        path for change in self.state.changes for path in change.get("files") or []
    ]
    package_receipts = [
        (self._finding(change["finding_id"]) or {}).get("packageQualification") or {}
        for change in package_changes
    ]
    version_updates = [receipt.get("plan") or {} for receipt in package_receipts]
    expected_dependencies = {
        path: digest
        for receipt in package_receipts
        for path, digest in receipt.get("applied_dependency_hashes", {}).items()
    }

    def verify_batch_tree(receipt: dict) -> dict:
        """Use the same approved write set before and after custom checks."""
        return validate_edits(
            self.repo_root,
            receipt,
            allowed_files,
            expected_dependencies=expected_dependencies,
            version_updates=version_updates,
        )

    for receipt in () if resolution_failed else baseline_policies or []:
        checks = run_checks(
            self.repo_root,
            receipt["checks"],
            validation_runner,
            self.which,
            self.validation_timeout,
            plan=receipt["plan"],
        )
        outcome["results"].extend(checks)
        if any(
            row["status"] != "PASSED" and row.get("required", True) for row in checks
        ):
            outcome["status"] = "VALIDATION_FAILED"
    product_validation_status = outcome["status"]
    product_validation_results = engine_module.deepcopy(outcome["results"])
    for change in package_changes:
        finding = self._finding(change["finding_id"])
        receipt = (finding or {}).get("packageQualification") or {}
        try:
            if not receipt.get("plan"):
                raise ValueError(engine_module._RAISE_PACKAGE_QUALIFICATION_IS_MISSING)
            if receipt.get("check_contract") != _QUALIFICATION_CONTRACT:
                raise ValueError(
                    engine_module._RAISE_PACKAGE_QUALIFICATION_PREDATES_BUILD_ONLY_NO_CODE_CHECKS
                )
            receipt["post_results"] = engine_module.deepcopy(product_validation_results)
            policy = self._package_policy(receipt["plan"], receipt["review"])
            if policy["policy_sha256"] != receipt["policy_sha256"]:
                raise ValueError(
                    engine_module._RAISE_QUALIFICATION_POLICY_CHANGED_AFTER_APPLICATION_RE_REVIEW_REQUIRED
                )
            verify_batch_tree(receipt)
            if resolution_failed:
                continue
            if product_validation_status != "VALIDATION_COMPLETE":
                raise ValueError(
                    engine_module._RAISE_PRODUCTION_BUILD_VALIDATION_FAILED_OR_IS_INCOMPLETE_CANDIDATE
                )
            plan = receipt["plan"]
            if plan.get("manager") == "gradle" and ":" in plan.get("package", ""):
                check = check_resolved_target(self, finding, plan)
                if check["status"] != "PASSED":
                    outcome["results"].append(check)
                    outcome["status"] = "VALIDATION_FAILED"
                    continue
            if plan.get("strategy") == "override" and plan.get("manager") == "maven":
                component = java_project_root(self.repo_root, plan["files"][0], "maven")
                trees = [
                    row
                    for row in outcome["results"]
                    if row.get("kind") == "dependency_tree"
                    and row.get("cwd") == str(component)
                ]
                versions = {
                    match[1]
                    for row in trees
                    for match in engine_module.re.finditer(
                        rf"(?<![\w.-]){engine_module.re.escape(plan['package'])}:[^:\s]+:(?:[^:\s]+:)?([^:\s]+):(?:compile|runtime|test|provided|system)\b",
                        row.get("stdout", "") + row.get("stderr", ""),
                    )
                }
                if versions != {plan["target"]}:
                    raise ValueError(
                        engine_module._RAISE_MAVEN_DEPENDENCY_TREE_DID_NOT_CONFIRM_THE_EXACT
                    )
            checks = run_checks(
                self.repo_root,
                policy["checks"],
                validation_runner,
                self.which,
                self.validation_timeout,
                plan=receipt["plan"],
            )
            receipt["post_results"].extend(checks)
            outcome["results"].extend(checks)
            if any(
                row["status"] != "PASSED" and row.get("required", True)
                for row in checks
            ):
                raise ValueError(
                    engine_module._RAISE_POST_UPDATE_CONFIGURED_PRODUCT_CHECKS_DID_NOT_PASS
                )
            validated_tree = verify_batch_tree(receipt)
            if outcome["status"] == "VALIDATION_COMPLETE":
                receipt["validated_tree"] = validated_tree
        except (
            OSError,
            ValueError,
            TypeError,
            AttributeError,
            RuntimeError,
        ) as exc:
            engine_module.log_unexpected(exc, "package batch validation")
            change["detail"] = str(exc)
            outcome["status"] = "VALIDATION_FAILED"
            outcome["results"].append(
                {
                    "status": "FAILED",
                    "required": True,
                    "kind": "package_qualification",
                    "detail": str(exc),
                    "finding_id": change["finding_id"],
                }
            )
    for change in package_changes:
        receipt = self._finding(change["finding_id"])["packageQualification"]
        status = (
            "VALIDATED"
            if outcome["status"] == "VALIDATION_COMPLETE"
            else "PENDING_VALIDATION"
        )
        change["qualification_status"] = receipt["status"] = status
        change["validation_pending"] = status != "VALIDATED"
        self._progress(change["finding_id"], f"Post-update validation: {status}")
        if status == "VALIDATED":
            change["detail"] = (
                "Accepted: source/check scripts unchanged; production builds, exact dependency resolution and test-free policy checks passed. Unit/integration tests were not run."
            )
        else:
            failures = engine_module._required_validation_failures(outcome["results"])
            change["detail"] = "Package update rejected: " + "; ".join(
                f"{row.get('kind') or row.get('command') or 'validation'}: {row.get('detail', row['status'])}"
                for row in failures
            )
    self.state.validation_results = outcome["results"]
    for change in local_changes:
        if outcome["status"] == "VALIDATION_COMPLETE":
            change["validation_pending"] = False
            continue
        attempt = self._finding(change["finding_id"])["localFixAttempt"]
        rollback = change["rollback"] = rollback_dependency_files(
            self.repo_root, attempt
        )
        failures = engine_module._required_validation_failures(outcome["results"])
        change["detail"] = (
            "Security fix rejected: "
            + "; ".join(
                str(row.get("detail") or row.get("command")) for row in failures
            )
            + " "
            + rollback["detail"]
        )
        safe = self._restored_tree_matches(rollback, attempt["tree"])
        if rollback["status"] == engine_module._ROLLBACK_RESTORED:
            change["status"] = engine_module._ROLLBACK_RESTORED
            change["validation_pending"] = False
        outcome["continue_with_next_finding"] = safe
        outcome.setdefault("rollbacks", []).append(
            {"finding_id": change["finding_id"], **rollback}
        )
        if safe:
            for package_change in package_changes:
                if package_change["finding_id"] in accepted_before:
                    previous_change, previous_receipt = accepted_before[
                        package_change["finding_id"]
                    ]
                    package_change.clear()
                    package_change.update(previous_change)
                    self._finding(package_change["finding_id"])[
                        "packageQualification"
                    ] = previous_receipt
            self._refresh_package_validation()
            safe = all(
                item.get("qualification_status") == "VALIDATED"
                for item in self._package_changes()
            )
            outcome["continue_with_next_finding"] = safe
        if safe:
            outcome["status"] = "FIX_REJECTED"
    if outcome.get("continue_with_next_finding") is False:
        self.state.manual_cleanup_required = True
    elif outcome["status"] == "VALIDATION_COMPLETE":
        self.state.manual_cleanup_required = False
    self.state.validation_status = (
        "VALIDATION_FAILED"
        if outcome["status"] == "FIX_REJECTED"
        else outcome["status"]
    )
    if outcome["status"] == "FIX_REJECTED":
        self.state.status = "FIXES_IN_PROGRESS"
        self.state.stop_stage = None
    elif outcome["status"] == "VALIDATION_FAILED":
        self.state.status = "VALIDATION_FAILED"
        self.state.stop_stage = "validation"
    else:
        self.state.status = outcome["status"]
        self.state.stop_stage = None
    self._remember()
    return outcome
