"""Template for one finding decision, then one hook for the scanner category.

Resolved-on-main evidence and unknown reachability run before the hook.
A hook cannot turn unknown reachability alone into a false positive.
"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from gitlab_security_mcp.dependencies.manifests import (
    NUGET_LOCKFILE,
    locate_package,
    manifests_were_parsed,
)
from gitlab_security_mcp.dependencies.remediate import plan_remediation
from gitlab_security_mcp.dependencies.versions import (
    is_major_upgrade,
    lowest_fixed,
    parse_fixed_versions,
    parse_version,
)
from gitlab_security_mcp.review.advisory import PACKAGE_MISMATCH, AdvisoryLookup
from gitlab_security_mcp.review.config_findings import assess_config, config_kind
from gitlab_security_mcp.review.official_docs import DocReview, cited_security_pages_ok
from gitlab_security_mcp.review.package_resolvers import review_container_package
from gitlab_security_mcp.review.qualification import (
    PACKAGE_ECOSYSTEMS,
    scan_package_callers,
)
from gitlab_security_mcp.review.source_findings import (
    assess_source,
    audit_false_positive_comment,
)
from gitlab_security_mcp.util import resolve_inside

_UNKNOWN_REACHABILITY_EVIDENCE = (
    "Reachability of the vulnerable code path was not determined. "
    "Unknown reachability is not treated as a false positive."
)
_DECISION_FALSE_POSITIVE = "FALSE_POSITIVE"
_DECISION_MANUAL_REVIEW = "MANUAL_REVIEW"
_FALSE_POSITIVE_WITHOUT_REASON = (
    "Unknown reachability is not a false positive. The category assessment "
    "did not supply an independent reason."
)
_CATEGORY_SAST = "sast"
_CATEGORY_IAC = "iac_scanning"
_CATEGORY_SECRET = "secret_detection"
_CATEGORY_DAST = "dast"
_FUZZING_CATEGORIES = frozenset({"api_fuzzing", "coverage_fuzzing"})
_SECRET_AND_DAST = frozenset({_CATEGORY_SECRET, _CATEGORY_DAST})
_CITED_FILE_CATEGORIES = frozenset({_CATEGORY_SAST, _CATEGORY_SECRET})
_NUGET_LOCATION_UNRESOLVED = (
    "Could not resolve {} in the cited NuGet lockfile {}. "
    "No other project's package evidence was substituted."
)


def _accept_category_decision(
    result: tuple[str, str, list[str], dict | None, str | None],
) -> tuple[str, str, list[str], dict | None, str | None]:
    """Keep a false positive only when the hook gave a reason of its own."""
    decision, reason, evidence, proposed, prompt = result
    if (
        decision == _DECISION_FALSE_POSITIVE
        and reason == _UNKNOWN_REACHABILITY_EVIDENCE
    ):
        rejected = _FALSE_POSITIVE_WITHOUT_REASON
        return (
            _DECISION_MANUAL_REVIEW,
            rejected,
            [*evidence, rejected],
            None,
            rejected,
        )
    return result


def _resolved_on_main(self, finding: dict):
    """Return the resolved-on-main decision, or None when this finding is on the run."""
    resolution = finding.get("mainBranchResolution")
    if resolution is None:
        return None
    pulled_sha = (self.state.pulls or [{}])[-1].get("end_head")
    if (
        resolution.get("verified") is not True
        or not pulled_sha
        or resolution.get("main_sha") != pulled_sha
    ):
        reason = (
            "The non-main finding is not proven resolved on the current pulled main: "
            "GitLab resolution/ref evidence is incomplete, conflicts with main, or main changed. "
            "No local fix or false-positive dismissal is authorized."
        )
        return "MANUAL_REVIEW", reason, [reason], None, reason
    reason = (
        f"Finding {finding['id']} ({finding.get('title')}) was reported on "
        f"non-main branch {resolution['branch']} (tracked ref {resolution['tracked_ref_id']}). "
        f"GitLab explicitly reports resolvedOnDefaultBranch=true; its default branch was "
        f"verified as main at {pulled_sha}, matching this run's pulled main commit. "
        f"Location: {finding.get('location')}; identifiers: {finding.get('identifiers') or []}. "
        "This is an already-resolved-on-main finding for this main remediation run, "
        "not proof that the older branch is safe. No code change is proposed. "
        "Dismiss as FALSE_POSITIVE only if a human approves this exact branch-scoped description; "
        "GitLab main/ref/resolution evidence is rechecked immediately before dismissal."
    )
    return "FALSE_POSITIVE", reason, [reason], None, None


def _assess_source(self, finding, source_review, kind):
    """Assess a SAST finding, or an IaC finding whose file is configuration."""
    self._progress(finding.get("id"), "Reading cited source/configuration evidence")
    assessment = assess_source(self.repo_root, finding, source_review)
    config_confirm = bool(kind and assessment["decision"] == "CONFIRMED_VULNERABILITY")
    if (
        source_review is not None
        and assessment["decision"] == source_review.get("decision")
        and not config_confirm
    ):
        doc_review = self._documentation().read_for_source(
            finding, run_key=self._source_documentation_key
        )
        publishers_ok = isinstance(doc_review, DocReview) and doc_review.complete
        cited_ok = isinstance(doc_review, DocReview) and cited_security_pages_ok(
            doc_review, finding
        )
        assessment["evidence"].append(
            doc_review.reason()
            if isinstance(doc_review, DocReview)
            else "Official documentation was not read."
        )
        block = not publishers_ok or (
            assessment["decision"] == "FALSE_POSITIVE" and not cited_ok
        )
        if block:
            assessment["decision"] = "SOURCE_REVIEW_REQUIRED"
            assessment["reason"] = (
                "Language, Dockerfile, nginx, CVE, or CWE documentation "
                "was not read, so the source conclusion was not accepted."
                if not publishers_ok
                else "CVE/CWE record documentation is incomplete: a required record "
                "receipt is missing, failed, or outside the bounded fetch limit. "
                "The source conclusion was not accepted."
            )
            assessment["workflow"] = {
                **assessment["workflow"],
                "status": "SOURCE_REVIEW_REQUIRED",
            }
        assessment["workflow"]["documentation"] = (
            doc_review.as_list() if isinstance(doc_review, DocReview) else []
        )
        if assessment["decision"] == "FALSE_POSITIVE":
            try:
                finding["falsePositiveAudit"] = audit_false_positive_comment(
                    finding,
                    source_review,
                    assessment["workflow"]["documentation"],
                )
            except ValueError as exc:
                assessment["decision"] = "SOURCE_REVIEW_REQUIRED"
                assessment["reason"] = f"{exc}. The source conclusion was not accepted."
                assessment["workflow"] = {
                    **assessment["workflow"],
                    "status": "SOURCE_REVIEW_REQUIRED",
                }
    finding["sourceWorkflow"] = assessment["workflow"]
    if kind and assessment["decision"] == "CONFIRMED_VULNERABILITY":
        return self._decide_config(finding, assessment["evidence"])
    return (
        assessment["decision"],
        assessment["reason"],
        assessment["evidence"],
        None,
        "Follow source_workflow.steps for this finding."
        if assessment["decision"]
        in {
            "SOURCE_REVIEW_REQUIRED",
            "MANUAL_REVIEW",
            "CONFIRMED_VULNERABILITY",
        }
        else None,
    )


def _assess_fuzzing(finding, evidence, category):
    """Record the local reproduction steps for an API or coverage fuzzing finding."""
    reason = (
        "Fuzzing describes observed application behavior, not a package advisory. "
        "Reproduce the scanner case locally and review the responsible code; "
        "missing CVE or advisory records do not justify skipping or dismissing it. "
        "No application defect or safe source fix has been verified yet."
    )
    steps = [
        "Obtain the original scanner artifact: affected operation or fuzz target, "
        "mutator, original and mutated input, request/response or crash evidence, "
        "and the expected API or target contract. Keep credentials out of reports.",
        "Inspect the matching local handler, parser, validation and error handling. "
        "An API URL path is not a source-file path. Do not infer SQL injection or "
        "a false positive solely from a scanner title, status code or missing file.",
        "Use only an explicitly approved local test environment and synthetic data. "
        "Do not replay fuzz payloads against the reported remote hostname. "
        "Add a focused regression test that fails for the same security behavior "
        "before the fix; a setup failure does not count as reproduction.",
        "After reproduction and review, propose a minimal source fix tied to the "
        "documented input/response contract. Preserve valid requests, authentication "
        "and authorization; do not suppress the scanner or mask the defect.",
        "Apply reviewed source and regression-test edits through the host only in "
        "the approved checkout, separately from dependency updates. This server's "
        "apply_minimal_fix cannot apply arbitrary application-code patches.",
        "Rerun the identical reproduction, the new regression test, and the "
        "boundary and valid-input cases. Retain before/after evidence. "
        "Keep the finding unresolved until those checks have passed; do not "
        "fabricate evidence, dismiss GitLab findings, commit, or push.",
    ]
    finding["fuzzingWorkflow"] = {
        "status": "REPRODUCTION_REQUIRED",
        "category": category,
        "location": finding.get("location") or {},
        "scanner_evidence": finding.get("scannerEvidence"),
        "scanner_details": finding.get("scannerDetails") or [],
        "steps": steps,
        "source_edits_applied_by": "host_after_reproduction_and_review",
    }
    scanner = finding.get("scannerEvidence") or {}
    request = scanner.get("request") or {}
    response = scanner.get("response") or {}
    evidence.append(
        "GraphQL scanner evidence: "
        f"request body {'captured' if request.get('body') is not None else 'missing'}, "
        f"response body {'captured' if response.get('body') is not None else 'missing'}. "
        "Read scanner_evidence and scanner_details in fuzzing_workflow; "
        "HTTP errors or missing evidence alone do not prove a real defect or a false positive."
    )
    evidence.append(reason)
    prompt = (
        f"Finding {finding.get('id')} requires local fuzzing reproduction. "
        "Follow fuzzing_workflow.steps. Do not replay payloads against the remote host."
    )
    return "REPRODUCTION_REQUIRED", reason, evidence, None, prompt


def _cited_file(self, finding, evidence, location_file):
    """Reject a cited path outside the checkout or missing from the worktree."""
    resolved = resolve_inside(self.repo_root, location_file)
    if resolved is None:
        reason = f"{location_file} is outside the repository, so it was not treated as a false positive."
        evidence.append(reason)
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, None, reason),
        )
    if not resolved.is_file():
        evidence.append(f"{location_file} is not in the working tree.")
        return (
            "MANUAL_REVIEW",
            f"{location_file} is not present in the repository. Missing source alone does not establish a false positive.",
            evidence,
            None,
            self._prompt(
                finding,
                None,
                "The cited source is missing; the finding remains unresolved.",
            ),
        )

    return None


def _assess_secret_or_dast(self, finding, evidence):
    """Leave secret and DAST findings for a reviewer."""
    reason = "Secret and DAST findings are not safe to rewrite automatically. Rotate the credential or fix the request with a reviewer."
    return (
        "MANUAL_REVIEW",
        reason,
        evidence,
        None,
        self._prompt(finding, None, reason),
    )


def _assess_manifest(
    self, finding, evidence, category, component, location_file, package_target
):
    """Inspect manifests, advisories, and the minimal package or image plan."""
    self._progress(
        finding.get("id"), "Inspecting local dependency manifests and lockfiles"
    )
    files, files_truncated = self._snapshot()
    cited_nuget_lock = bool(
        location_file and Path(location_file).name == NUGET_LOCKFILE
    )
    hit, truncated = locate_package(
        self.repo_root,
        component,
        finding.get("installedVersion"),
        files,
        truncated=files_truncated,
        location_file=location_file,
    )
    declared_gradle = hit is not None and hit.manager == "gradle" and ":" in hit.name
    if hit is not None and declared_gradle:
        declared = hit
        resolved = self._resolve_gradle_package(finding, files)
        hit = (
            replace(
                declared,
                version=resolved.version,
                configuration_versions=resolved.configuration_versions,
            )
            if resolved
            else None
        )
    if (
        hit is None
        and category == "dependency_scanning"
        and component
        and not declared_gradle
        and not cited_nuget_lock
    ):
        self._progress(
            finding.get("id"), "Inspecting the resolved Gradle dependency tree"
        )
        hit = self._resolve_gradle_package(finding, files)
        if (
            hit is None
            and (finding.get("dependencyResolution") or {}).get("manager") != "gradle"
        ):
            hit = self._resolve_maven_package(finding, files)
        if resolution := finding.get("dependencyResolution"):
            evidence.append(
                f"{'Maven' if resolution['manager'] == 'maven' else 'Gradle'} dependency inspection: {resolution['status']}. "
                + (
                    resolution.get("detail")
                    or f"Selected version {resolution.get('version')}."
                )
            )
    local_review_reason = (
        (finding.get("dependencyResolution") or {}).get("detail")
        if hit is None
        and (finding.get("dependencyResolution") or {}).get("manager") == "gradle"
        else None
    )
    if hit:
        evidence.append(
            f"Local {hit.ecosystem} {hit.manager} package {hit.name} version {hit.version or 'unknown'} "
            f"in {hit.manifest or hit.lockfile}; direct={hit.direct}."
        )
        if hit.version and not finding.get("installedVersion"):
            finding["installedVersion"] = hit.version
        finding["dependencyPath"] = ["direct" if hit.direct else "transitive"]
    elif cited_nuget_lock and component:
        local_review_reason = _NUGET_LOCATION_UNRESOLVED.format(
            component, location_file
        )
        evidence.append(local_review_reason)
    elif truncated:
        evidence.append(
            "Manifest search hit the file cap, so absence is not evidence of a false positive."
        )
    elif (
        category == "dependency_scanning"
        and component
        and manifests_were_parsed(self.repo_root, files)
    ):
        if any(
            path.suffix.lower() in {".csproj", ".fsproj", ".vbproj"}
            or path.name
            in {
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
                "libs.versions.toml",
                "Directory.Packages.props",
            }
            for path in files
        ):
            local_review_reason = (
                local_review_reason
                or "The package was not resolved locally. Java and NuGet manifests do not enumerate every transitive dependency; manual dependency-tree review is required."
            )
        else:
            evidence.append(
                f"{component} was not found in the parsed manifests or lockfiles."
            )
            return (
                "FALSE_POSITIVE",
                f"{component} is not present in the parsed dependency files.",
                evidence,
                None,
                None,
            )

    installed = (hit.version if hit else None) or finding.get("installedVersion")
    ecosystem = hit.ecosystem if hit else None
    package_name = hit.name if hit else component
    if local_review_reason and component:
        if cited_nuget_lock or Path(str(location_file or "")).suffix.lower() in {
            ".csproj",
            ".fsproj",
            ".vbproj",
        }:
            ecosystem = "NuGet"
        elif (
            ":" in component or ("/" in component and not component.startswith("@"))
        ) and any(
            path.name in {"build.gradle", "build.gradle.kts", "pom.xml"}
            for path in files
        ):
            ecosystem, package_name = "Maven", component.replace("/", ":")
        elif any(
            path.suffix.lower() in {".csproj", ".fsproj", ".vbproj"} for path in files
        ):
            ecosystem = "NuGet"
    self._progress(finding.get("id"), "Checking public advisory evidence")
    operating_system = str(
        (finding.get("location") or {}).get("operatingSystem") or ""
    ).strip()
    distribution = (
        {"distribution": operating_system}
        if operating_system and category == "container_scanning" and hit is None
        else {}
    )
    looked_up = self.advisory.lookup(
        finding,
        ecosystem or (hit.manager if hit else None),
        package_name,
        installed,
        **distribution,
    )
    self._record_validation_sites(finding, looked_up.validation_sites)
    evidence.append(looked_up.summary or "No advisory summary.")
    if looked_up.ranges:
        finding["affectedRange"] = ", ".join(looked_up.ranges)
        evidence.append("Affected range: " + finding["affectedRange"])
    if looked_up.sources:
        evidence.append("Sources: " + ", ".join(looked_up.sources))
    if looked_up.errors:
        evidence.append("Lookup errors: " + "; ".join(looked_up.errors))

    if re.search(
        r"\bupgrad(?:e|ing)\s+alone\s+(?:does\s+not|will\s+not|won't)\s+(?:fix|resolve|remediate)\b",
        " ".join((finding.get("description") or "", finding.get("solution") or "")),
        flags=re.IGNORECASE,
    ):
        reason = "The advisory explicitly warns that upgrading alone does not fix affected code. Review actual callers and required source changes; a version-only update cannot establish remediation."
        return (
            "MANUAL_REVIEW",
            reason,
            [*evidence, reason],
            None,
            self._prompt(finding, looked_up, reason),
        )
    if local_review_reason:
        return (
            "MANUAL_REVIEW",
            local_review_reason,
            [*evidence, local_review_reason],
            None,
            self._prompt(finding, looked_up, local_review_reason),
        )

    container_decision = review_container_package(
        self,
        finding,
        evidence,
        category,
        component,
        hit,
        installed,
        looked_up,
        operating_system,
    )
    if container_decision is not None:
        return container_decision

    if (
        category == "dependency_scanning"
        and hit is not None
        and (component.replace("/", ":") if ecosystem == "Maven" else component)
        == hit.name
        and parse_version(installed) is not None
        and (
            not finding.get("installedVersion")
            or parse_version(finding["installedVersion"]) == parse_version(installed)
        )
        and looked_up.affected is not False
        and (
            looked_up.outcome != "resolved"
            or looked_up.affected is None
            or not looked_up.lowest_fixed_version
        )
    ):
        gitlab_fixed = lowest_fixed(
            installed,
            finding.get("fixedVersions")
            or parse_fixed_versions(finding.get("solution")),
        )
        if gitlab_fixed:
            self._progress(
                finding.get("id"),
                f"Checking GitLab-recommended target {gitlab_fixed} against public advisories",
            )
            target_lookup = self.advisory.lookup(
                finding, ecosystem or hit.manager, package_name, gitlab_fixed
            )
            self._record_validation_sites(finding, target_lookup.validation_sites)
            evidence.append(
                f"GitLab recommends {package_name} {gitlab_fixed}; the finding matches "
                f"the local dependency at {installed}. Target advisory check: "
                + (target_lookup.summary or target_lookup.outcome)
            )
            if target_lookup.sources:
                evidence.append("Target sources: " + ", ".join(target_lookup.sources))
            if target_lookup.errors:
                evidence.append(
                    "Target lookup errors: " + "; ".join(target_lookup.errors)
                )
            if target_lookup.affected is True:
                reason = (
                    f"GitLab recommends {gitlab_fixed}, but public advisory evidence "
                    "marks that target as affected."
                )
                return (
                    "MANUAL_REVIEW",
                    reason,
                    evidence,
                    None,
                    self._prompt(finding, target_lookup, reason),
                )
            looked_up = AdvisoryLookup(
                outcome="resolved",
                affected=True,
                fixed_versions=[gitlab_fixed],
                lowest_fixed_version=gitlab_fixed,
                summary=f"Using GitLab's explicit fix {gitlab_fixed}; public advisory metadata is incomplete.",
            )
            evidence.append(looked_up.summary)

    if (
        looked_up.affected is False
        and hit is not None
        and len(
            {
                version
                for versions in (hit.configuration_versions or {}).values()
                for version in versions
            }
        )
        > 1
    ):
        reason = "The scanner version is reported unaffected, but other configuration versions have not been assessed. Review every resolved classpath before dismissing this package finding."
        return (
            "MANUAL_REVIEW",
            reason,
            [*evidence, reason],
            None,
            self._prompt(finding, looked_up, reason),
        )
    if looked_up.outcome in {"lookup_failed", "not_found", PACKAGE_MISMATCH}:
        reason = looked_up.summary
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, looked_up, reason),
        )
    if looked_up.affected is False:
        return "FALSE_POSITIVE", looked_up.summary, evidence, None, None
    if looked_up.outcome == "no_fix_published" or not looked_up.lowest_fixed_version:
        reason = (
            looked_up.summary
            if looked_up.outcome == "no_fix_published"
            else "No fixed version is newer than the installed version."
        )
        if looked_up.affected is None:
            reason = "Online records were found, but the installed version could not be compared to the affected range."
            return (
                "MANUAL_REVIEW",
                reason,
                evidence,
                None,
                self._prompt(finding, looked_up, reason),
            )
        return "NO_SAFE_FIX", reason, evidence, None, None
    if looked_up.affected is None:
        reason = "Online records were found, but the installed version could not be compared to the affected range."
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, looked_up, reason),
        )

    image_only = category == "container_scanning" and hit is None
    fixed = package_target or looked_up.lowest_fixed_version
    self._progress(finding.get("id"), f"Planning minimal dependency change to {fixed}")
    plan, plan_reason = plan_remediation(
        self.repo_root, finding, None if image_only else hit, fixed, files
    )
    if plan is None and category == "container_scanning":
        plan, plan_reason = plan_remediation(
            self.repo_root, finding, None, fixed, files
        )
    if plan is None and "already at or above" in plan_reason:
        return "FALSE_POSITIVE", plan_reason, evidence, None, None
    if plan is None:
        if category == "container_scanning":
            reason = (
                f"{package_name} has advisory fix {fixed}, but no supported automatic "
                "manifest or image edit was found. Review the container recipe, update "
                "the affected package or choose a verified rebuilt base image, then "
                "verify it through a separate image scan without building locally. "
                "A package version must not be used as an unrelated image tag."
            )
            return (
                "MANUAL_REVIEW",
                reason,
                [*evidence, plan_reason],
                None,
                self._prompt(finding, looked_up, reason),
            )
        if hit and hit.manager == "gradle" and not hit.direct:
            reason = f"The resolved transitive dependency {hit.name} at {installed} has fixed target {fixed}, but no supported coordinate-specific edit could be planned."
            return (
                "MANUAL_REVIEW",
                reason,
                [*evidence, reason],
                None,
                self._prompt(finding, looked_up, reason),
            )
        if category == "sast":
            reason = "SAST findings do not get a guessed source edit. " + plan_reason
            return (
                "MANUAL_REVIEW",
                reason,
                evidence,
                None,
                self._prompt(finding, looked_up, reason),
            )
        return "NO_SAFE_FIX", plan_reason, evidence, None, None
    evidence.append(f"Minimal fix score {plan.score}: {plan.description}")
    major_upgrade = is_major_upgrade(plan.installed or installed, plan.target)
    if major_upgrade and plan.ecosystem not in PACKAGE_ECOSYSTEMS:
        reason = (
            f"The lowest fixed version {plan.target} is a major upgrade from {plan.installed or installed}. "
            "That can break callers, so it was not applied automatically."
        )
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, looked_up, reason),
        )
    if parse_version(installed) is None and plan.strategy != "image_tag":
        reason = "The installed version could not be parsed, so the fix was not applied automatically."
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, looked_up, reason),
        )
    if plan.ecosystem in PACKAGE_ECOSYSTEMS:
        evidence.append(
            "Candidate only: version numbering does not establish framework/API compatibility or license suitability. qualify_package_update requires documented license review or a configured corporate policy. Apply reviewed updates, then require production builds, dependency resolution and test-free policy checks. Never execute unit/integration tests. Isolate offending updates; retain passing updates."
        )
        if major_upgrade:
            evidence.append(
                "Major-version candidate: review target APIs and actual callers before deciding compatibility. No source/test adjustments are permitted for an automatic major update."
            )
    proposed = plan.as_dict()
    if plan.ecosystem in PACKAGE_ECOSYSTEMS:
        proposed["version_policy"] = "latest-supported-stable"
        proposed["advisory_floor"] = looked_up.lowest_fixed_version
        evidence.append(
            "Advisory-floor candidate only. Call select_package_version before human approval "
            "to select the latest supported stable release compatible with the project's runtime, "
            "including major upgrades. Paid releases require investigation; unknown fees require a warning."
        )
    if major_upgrade and plan.ecosystem in PACKAGE_ECOSYSTEMS:
        proposed["major_upgrade"] = True
        proposed["caller_scan"] = scan_package_callers(self.repo_root, proposed)
    return "CHANGE_REQUIRED", plan.description, evidence, proposed, None


def _dispatch_category(
    self,
    finding: dict,
    evidence: list[str],
    source_review: dict | None = None,
    *,
    package_target: str | None = None,
):
    """Call the category hook after the shared file and flag checks."""
    from gitlab_security_mcp import engine as engine_module

    category = finding.get("category") or ""
    component = finding.get("component")
    location_file = (finding.get("location") or {}).get("file")
    kind = config_kind(location_file if isinstance(location_file, str) else None)
    if category == _CATEGORY_SAST or (kind and category == _CATEGORY_IAC):
        return _CATEGORY_HOOKS[category](self, finding, source_review, kind)
    if source_review is not None:
        raise ValueError(
            engine_module._RAISE_SOURCE_REVIEW_IS_ONLY_SUPPORTED_FOR_SOURCE_CONFIGURATION
        )
    if category in _FUZZING_CATEGORIES:
        return _CATEGORY_HOOKS[category](finding, evidence, category)
    if finding.get("falsePositiveFlag") is True:
        evidence.append(
            "GitLab marked falsePositive=true. That flag alone is not sufficient; local evidence is required."
        )
    if location_file and category in _CITED_FILE_CATEGORIES:
        cited = _cited_file(self, finding, evidence, location_file)
        if cited is not None:
            return cited
    if category in _SECRET_AND_DAST:
        return _CATEGORY_HOOKS[category](self, finding, evidence)
    if kind and category != "container_scanning":
        return self._decide_config(finding, evidence)
    if kind == "dockerfile":
        evidence.append(
            "Dockerfile container findings keep the image-tag plan. Writing it still requires a fresh read of the official documentation."
        )

    return _CATEGORY_HOOKS.get(category, _assess_manifest)(
        self, finding, evidence, category, component, location_file, package_target
    )


def assess_finding(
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
    gated = _resolved_on_main(self, finding)
    if gated is not None:
        return _accept_category_decision(gated)
    evidence = [_UNKNOWN_REACHABILITY_EVIDENCE]
    return _accept_category_decision(
        _dispatch_category(
            self,
            finding,
            evidence,
            source_review,
            package_target=package_target,
        )
    )


def _decide_config(
    self, finding: dict, evidence: list[str]
) -> tuple[str, str, list[str], dict | None, str | None]:
    """Decide a Dockerfile, nginx, or GitLab CI finding from its cited line.

    A matching directive is only proposed after the current publisher
    pages still document it. Other cited lines stay on manual review.
    """
    assessment = assess_config(self.repo_root, finding, apk_versions=self._apk_versions)
    evidence.append(assessment.reason)
    if assessment.sources:
        self._record_validation_sites(finding, list(assessment.sources))
        evidence.extend(
            f"Read official Alpine package data {url}" for url in assessment.sources
        )
    if assessment.decision == "missing":
        return (
            "MANUAL_REVIEW",
            assessment.reason
            + " A missing configuration file alone does not establish a false positive.",
            evidence,
            None,
            self._prompt(finding, None, assessment.reason),
        )
    if assessment.decision != "plan" or assessment.plan is None:
        return (
            "MANUAL_REVIEW",
            assessment.reason,
            evidence,
            None,
            self._prompt(finding, None, assessment.reason),
        )
    proposed = assessment.plan.as_dict()
    review = self._documentation().read_before_fix(finding, proposed["doc_pages"])
    self._record_validation_sites(finding, [item["url"] for item in review.as_list()])
    evidence.append(review.reason())
    evidence.extend(
        f"Read {item['name']} {item['url']}"
        + (f" sha256={item['sha256']}" if item.get("sha256") else "")
        for item in review.as_list()
    )
    if not review.complete:
        reason = review.reason()
        return (
            "MANUAL_REVIEW",
            reason,
            evidence,
            None,
            self._prompt(finding, None, reason),
        )
    evidence.append(
        f"Minimal fix score {assessment.plan.score}: {assessment.plan.description}"
    )
    return "CHANGE_REQUIRED", assessment.plan.description, evidence, proposed, None


_CATEGORY_HOOKS = {
    _CATEGORY_SAST: _assess_source,
    _CATEGORY_IAC: _assess_source,
    "api_fuzzing": _assess_fuzzing,
    "coverage_fuzzing": _assess_fuzzing,
    _CATEGORY_SECRET: _assess_secret_or_dast,
    _CATEGORY_DAST: _assess_secret_or_dast,
    "dependency_scanning": _assess_manifest,
    "container_scanning": _assess_manifest,
}
