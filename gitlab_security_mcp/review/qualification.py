"""Enforce reviewed compatibility, license evidence, and configured policies.

The hosting AI reads official documentation; this module validates its
attestation and executes repository-owned checks. Documented license review
is not corporate approval; configured corporate policies remain mandatory.
An SPDX identifier alone is not legal approval.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path
from subprocess import SubprocessError
from urllib.parse import urlparse

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from gitlab_security_mcp.commands import assert_allowed, resolve_tool, tool_name
from gitlab_security_mcp.dependencies.manifests import iter_files, java_project_root
from gitlab_security_mcp.dependencies.validate import (
    _run_result,
    java_wrapper,
)
from gitlab_security_mcp.dependencies.versions import is_major_upgrade, parse_version
from gitlab_security_mcp.review.official_docs import manager_documentation
from gitlab_security_mcp.util import (
    atomic_write_text,
    json_object,
    log_unexpected,
    read_bounded,
    resolve_inside,
)

logger = logging.getLogger("gitlab_security_mcp")
_LOG_DEPENDENCY_ROLLBACK_FAILED = "Could not restore dependency file %s: %s"

_RAISE_PACKAGE_MANAGER_DOES_NOT_SUPPORT_QUALIFICATION_CHECKS = (
    "Package manager does not support qualification checks"
)
_RAISE_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT = "{} exceeds the qualification size limit"
_RAISE_MUST_BE_A_NONEMPTY_EVIDENCE_STRING = "{} must be a nonempty evidence string"
_RAISE_REQUIRES_REVIEWED_OFFICIAL_HTTPS_SOURCES = (
    "{} requires reviewed official HTTPS sources"
)
_RAISE_PACKAGE_REVIEW_MUST_BE_AN_OBJECT = "Package review must be an object"
_RAISE_REVIEW_THE_COMPLETE_OFFICIAL_PACKAGE_DOCUMENTATION_BEFORE_QUALIFICATION = (
    "Review the complete official package documentation before qualification"
)
_RAISE_VALIDATION_MODE_MUST_BE_REVIEWED_OR_BUILD_ONLY = (
    "validation_mode must be reviewed or build_only"
)
_RAISE_UNSUPPORTED_OR_UNCERTAIN_FRAMEWORK_RUNTIME_COMPATIBILITY_REQUIRES_MANUAL = (
    "Unsupported or uncertain framework/runtime compatibility requires manual review"
)
_RAISE_PACKAGE_UPDATE_REQUIRES_EXPLICIT_CONFIRMATION_THAT_NEITHER_PRODUCTION = "Package update requires explicit confirmation that neither production nor unit-test callers need API changes"
_RAISE_REVIEW_THE_PRODUCT_S_ACTUAL_RUNTIME_FRAMEWORK_AND = (
    "Review the product's actual runtime, framework, and BOM versions"
)
_RAISE_PACKAGE_VERSION_UPDATES_CANNOT_REQUIRE_PRODUCTION_OR_UNIT = "Package version updates cannot require production or unit-test code changes; source_fixes must be []"
_RAISE_AUTOMATIC_MAJOR_UPDATES_CANNOT_ADJUST_SOURCE_OR_TEST = (
    "Automatic major updates cannot adjust source or test code"
)
_RAISE_MAJOR_UPDATE_REQUIRES_API_COMPARISON_AND_CALLER_REVIEW = (
    "Major update requires API comparison and caller review evidence"
)
_RAISE_CALLER_SCAN_CHANGED_OR_IS_MISSING_REVERIFY_AND = (
    "Caller scan changed or is missing; set major_upgrade.scan_id={} and review "
    "the current callers: {}"
)
_NO_REFERENCES = "none"
_RAISE_CALLER_BREAKAGES_OR_UNCERTAIN_API_COMPATIBILITY_REQUIRE_REVIEW = "Caller breakages or uncertain API compatibility require review, not an automatic major update"
_RAISE_REVIEW_ACTUAL_CALLER_SOURCE_FILES_INCLUDING_DEPENDENCY_CALLERS = "Review actual caller source files, including dependency callers for transitive packages"
_RAISE_REVIEW_EVERY_SOURCE_REFERENCE_IDENTIFIED_BY_THE_CALLER = (
    "Review every source reference identified by the caller scan; add reviewed_files "
    "for: {}"
)
_RAISE_TRANSITIVE_NPM_MAJOR_UPDATES_REQUIRE_INSTALLED_DEPENDENCY_CALLER = (
    "Transitive npm major updates require installed dependency caller source "
    "review: cite installed files under this checkout's node_modules that "
    "reference {}; copies extracted outside the checkout are not accepted"
)
_RAISE_NO_CORPORATE_POLICY_IS_CONFIGURED_PROVIDE_REVIEW_LICENSE = "No corporate policy is configured. Provide review.license with expression, official sources, commercial_use_permitted and no_license_fees (true or explicit null when unverified), obligations, and assessment. No corporate approval file is required."
_RAISE_UNLICENSED_TERMS_CANNOT_QUALIFY_A_PACKAGE_UPDATE = (
    "Unlicensed terms cannot qualify a package update"
)
_LICENSE_TEXT_FIELDS = ("expression", "obligations", "assessment")
_LICENSE_PERMISSION_FIELDS = ("commercial_use_permitted", "no_license_fees")
_LICENSE_SOURCES_LABEL = "Official target-version license terms"
_LICENSE_FIELD_LABEL = "License {}"
_UNLICENSED_EXPRESSIONS = frozenset({"UNLICENSED"})
_PROBLEM_SEPARATOR = " "
_RAISE_PACKAGE_APPROVAL_POLICY_REQUIRES_SCHEMA_VERSION_1 = (
    "Package approval policy requires schema_version 1"
)
_RAISE_PACKAGE_APPROVAL_POLICY_REQUIRES_AN_APPROVALS_LIST = (
    "Package approval policy requires an approvals list"
)
_RAISE_EXACTLY_ONE_CORPORATE_APPROVAL_FOR_THIS_PACKAGE_AND = (
    "Exactly one corporate approval for this package and target version is required"
)
_RAISE_CORPORATE_APPROVAL_MUST_PERMIT_COMMERCIAL_DISTRIBUTION_WITHOUT_LICENSE = (
    "Corporate approval must permit commercial distribution without license fees"
)
_RAISE_MISSING_OR_UNLICENSED_TERMS_CANNOT_AUTHORIZE_COMMERCIAL_DISTRIBUTION = (
    "Missing or unlicensed terms cannot authorize commercial distribution"
)
_RAISE_POLICY_MUST_REQUIRE_BUILD_RUNTIME_AND_LICENSE_AUDIT = (
    "Policy must require build, runtime, and license_audit checks"
)
_RAISE_QUALIFICATION_WORKING_DIRECTORY_MUST_STAY_INSIDE_THE_REPOSITORY = (
    "Qualification working directory must stay inside the repository"
)
_RAISE_CHECKOUT_SNAPSHOT_IS_TRUNCATED_MANUAL_QUALIFICATION_IS_REQUIRED = (
    "Checkout snapshot is truncated; manual qualification is required"
)
_RAISE_PACKAGE_VERSION_UPDATES_CANNOT_CHANGE_PACKAGE_BUILD_TEST = "Package version updates cannot change package build/test scripts; requalification is required"
_RAISE_PACKAGE_VERSION_UPDATES_CANNOT_AUTHORIZE_PRODUCTION_OR_UNIT = "Package version updates cannot authorize production or unit-test code adaptations; requalify without source fixes"
_RAISE_PACKAGE_VERSION_UPDATE_REJECTED_PRODUCTION_OR_UNIT_TEST = "Package version update rejected: production or unit-test code changed; API adaptations are not permitted for any version increment"
_RAISE_DEPENDENCY_FILES_CHANGED_BEYOND_THE_APPLIED_VERSION_EDIT = "Dependency files changed beyond the applied version edit; production/test settings cannot be adapted to support an update"
_CHANGED_DEPENDENCY_FILES_SUFFIX = " (changed: {})"
_CHANGED_DEPENDENCY_FILES_SEPARATOR = ", "
# Package managers rewrite these YAML manifests in their own layout during
# install, so their fingerprint covers the parsed settings, not the bytes.
_LAYOUT_INSENSITIVE_MANIFESTS = frozenset({"pnpm-workspace.yaml"})
_PARSED_YAML_DIGEST_PREFIX = "yaml-sha256:"
_RAISE_VERSION_ALIGNMENT_DOCUMENTATION_MUST_STAY_INSIDE_THE_CHECKOUT = (
    "Version-alignment documentation must stay inside the checkout"
)
_RAISE_VERSION_ALIGNMENT_DOCUMENTATION_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT = (
    "Version-alignment documentation exceeds the qualification size limit"
)
_RAISE_AI_DOCUMENTATION_CHANGED_DURING_QUALIFICATION_RETRY_AGAINST_A = (
    "AI documentation changed during qualification; retry against a stable tree"
)
_RAISE_VERSION_ALIGNMENT_DOCUMENT_MOVED_REQUALIFICATION_IS_REQUIRED = (
    "Version-alignment document moved; requalification is required"
)
_RAISE_AI_DOCUMENTATION_CHANGED_DURING_VALIDATION_RETRY_AGAINST_A = (
    "AI documentation changed during validation; retry against a stable tree"
)
_RAISE_REQUIRES_HTTPS_URLS_WITHOUT_CREDENTIALS = (
    "{} requires HTTPS URLs without credentials"
)
_RAISE_A_BUILD_ONLY_TRIAL_REQUIRES_KNOWN_INCOMPATIBILITIES = (
    "A build-only trial requires known_incompatibilities: []"
)
_RAISE_FRAMEWORK_EVIDENCE_MUST_BE_AN_OBJECT = "Framework evidence must be an object"
_RAISE_BUILD_ONLY_TRIALS_REQUIRE_COMPARABLE_INSTALLED_AND_TARGET = (
    "Build-only trials require comparable installed and target versions"
)
_RAISE_MAJOR_UPGRADES_REQUIRE_CONFIRMED_API_CALLER_COMPATIBILITY_NOT = (
    "Major upgrades require confirmed API/caller compatibility, not a build-only trial"
)
_RAISE_CALLER_EVIDENCE_MUST_NAME_A_SOURCE_PATH_SHA256 = (
    "Caller evidence must be an object with a source path and assessment"
)
_RAISE_REVIEWED_CALLER_MUST_BE_AN_EXISTING_SOURCE_FILE = (
    "Reviewed caller {} must be an existing file inside the checkout"
)
_RAISE_REVIEWED_CALLER_SOURCE_CHANGED_OR_ITS_SHA256_IS = (
    "Reviewed caller {} changed after review; read it again. Omit sha256; the "
    "server hashes each path"
)
_MAJOR_MIGRATION_SOURCES_LABEL = "Major-version API/migration references"
_MAJOR_EVIDENCE_TEXT_FIELDS = (
    "api_comparison",
    "caller_assessment",
    "dependency_assessment",
)
_CALLER_ASSESSMENT_LABEL = "Caller API assessment"
_PATH_SEPARATOR = ", "
_RAISE_LICENSE_MUST_BE_TRUE_OR_EXPLICITLY_NULL_WHEN = (
    "License {} must be true or explicitly null when unverified"
)
_RAISE_PAID_OR_RESTRICTED_LICENSE_AUTOMATIC_UPGRADE_BLOCKED_USER = "PAID OR RESTRICTED LICENSE: automatic upgrade blocked; user investigation required. Reviewed license terms must permit commercial use without license fees."
_RAISE_PACKAGE_CHECKS_MUST_STAY_INSIDE_THE_CHECKOUT = (
    "Package checks must stay inside the checkout"
)
_RAISE_PACKAGE_MANIFEST_MUST_STAY_INSIDE_THE_CHECKOUT = (
    "Package manifest must stay inside the checkout"
)
_RAISE_PACKAGE_UPDATES_REQUIRE_AN_EXISTING_BUILD_SCRIPT_MISSING = "Package updates require an existing build script; missing checks cannot count as passing"
_RAISE_QUALIFICATION_CHECKS_MUST_BE_OBJECTS = "Qualification checks must be objects"
_RAISE_QUALIFICATION_COMMANDS_MUST_BE_STRING_ARRAYS = (
    "Qualification commands must be string arrays"
)
_RAISE_MUST_USE_THE_PACKAGE_MANAGER_S_DEDICATED_ALLOWLISTED = (
    "{} must use the package manager's dedicated allowlisted check"
)
_RAISE_PACKAGE_ROLLBACK_BACKUPS_MUST_CONTAIN_DEPENDENCY_FILES_INSIDE = "Package rollback backups must contain dependency files inside the repository, not production/unit-test code"
_RAISE_DEPENDENCY_ROLLBACK_BACKUP_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT = (
    "Dependency rollback backup exceeds the qualification size limit"
)
_RAISE_DEPENDENCY_FILE_MOVED_OUTSIDE_THE_REPOSITORY = (
    "Dependency file moved outside the repository"
)
_RAISE_AI_DOCUMENTATION_MUST_CHANGE_ONLY_EXACT_REVIEWED_PACKAGE = "AI documentation {} must change only exact reviewed package versions; unknown or ambiguous version ownership requires review"
_RAISE_BUILD_ONLY_REVIEW_MUST_EXPLICITLY_SUPPLY_USING_NULL = (
    "Build-only review must explicitly supply {}, using null when unknown"
)
_RAISE_KNOWN_INCOMPATIBILITY_CANNOT_BE_BYPASSED_WITH_A_BUILD = (
    "Known incompatibility cannot be bypassed with a build-only trial"
)
_RAISE_CALLER_REFERENCE_SCAN_EXCEEDS_ITS_EVIDENCE_LIMIT = (
    "Caller reference scan exceeds its evidence limit"
)
_RAISE_DEPENDENCY_PATH_MOVED_OUTSIDE_THE_REPOSITORY = (
    "Dependency path moved outside the repository"
)
_RAISE_CHECKOUT_SNAPSHOT_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT = (
    "Checkout snapshot exceeds the qualification size limit"
)

PACKAGE_ECOSYSTEMS = {"npm", "NuGet", "Maven"}
CHECK_KINDS = ("build", "unit_tests", "runtime", "license_audit")
ARTIFACT_DIRS = {
    ".gradle",
    ".angular",
    ".cache",
    "coverage",
    ".pytest_cache",
    ".ruff_cache",
    "TestResults",
    "test-results",
    ".nyc_output",
}
MAX_TREE_BYTES = 100 * 1024 * 1024
# A file modified this recently could change again within the timestamp's
# resolution without a size change, so its digest is not reused next time.
_SNAPSHOT_RACY_WINDOW_NS = 2_000_000_000
_SNAPSHOT_CACHED_CHECKOUTS = 8
_snapshot_digests: dict[str, dict[str, tuple[int, int, str]]] = {}
_snapshot_digests_lock = threading.Lock()
MAX_SOURCE_BYTES = 512 * 1024
MAX_POLICY_BYTES = 1024 * 1024
_MAX_EVIDENCE_TEXT = 32768
_MAX_EVIDENCE_SOURCES = 50
_MAX_REFERENCE_LINES = 100
_MAX_REVIEWED_FILES = 100
_HASH_BLOCK_BYTES = 65536
_MAX_REPORTED_CHANGES = 10
_RAISE_UNDECLARED_CHECKOUT_CHANGES = "Undeclared checkout changes require re-review: "
_ALIGNMENT_VERSION = re.compile(r"(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?)")


def _alignment_document(relative: str) -> bool:
    """Recognize AI documentation, never executable rules or arbitrary Markdown."""
    path = Path(relative)
    if path.name.lower() in {
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
    }:
        return True
    if path.suffix.lower() not in {".md", ".mdc"}:
        return False
    parts = tuple(part.lower() for part in path.parts)
    sections = {
        (".github", "instructions"),
        (".github", "skills"),
        (".github", "prompts"),
        (".cursor", "rules"),
        (".cursor", "skills"),
        (".claude", "rules"),
        (".claude", "skills"),
        (".agents", "skills"),
        (".windsurf", "rules"),
        (".windsurf", "skills"),
    }
    return any(pair in sections for pair in pairwise(parts)) or (
        len(parts) >= 2
        and parts[-2] == ".github"
        and parts[-1]
        in {"versions.md", "copilot-instructions.md", "git-commit-instructions.md"}
    )


def capture_version_alignment(root: Path, snapshot: dict[str, str]) -> dict[str, str]:
    """Retain bounded original AI documents to prove later edits change versions only."""
    documents = {}
    total = 0
    for relative in snapshot:
        if not _alignment_document(relative):
            continue
        path = resolve_inside(root, relative)
        if path is None:
            raise ValueError(
                _RAISE_VERSION_ALIGNMENT_DOCUMENTATION_MUST_STAY_INSIDE_THE_CHECKOUT
            )
        canonical = path.relative_to(root.resolve()).as_posix()
        if canonical in documents or not _alignment_document(canonical):
            continue
        raw = _read_bounded(path, MAX_SOURCE_BYTES)
        total += len(raw)
        if total > MAX_TREE_BYTES:
            raise ValueError(
                _RAISE_VERSION_ALIGNMENT_DOCUMENTATION_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT
            )
        if hashlib.sha256(raw).hexdigest() != snapshot[relative]:
            raise ValueError(
                _RAISE_AI_DOCUMENTATION_CHANGED_DURING_QUALIFICATION_RETRY_AGAINST_A
            )
        documents[canonical] = raw.decode("utf-8")
    return documents


def _version_alignment_changes(
    root: Path,
    receipt: dict,
    after: dict[str, str],
    plans: list[dict],
    excluded: set[str],
) -> dict:
    """Permit only exact reviewed version substitutions, with unambiguous ownership."""
    updates: dict[tuple[str, str], set[tuple[str, str, str]]] = {}
    for plan in plans:
        old, target = plan.get("installed"), plan.get("target")
        manager, package = plan.get("manager"), plan.get("package")
        if (
            isinstance(old, str)
            and bool(old)
            and isinstance(target, str)
            and bool(target)
            and isinstance(manager, str)
            and bool(manager)
            and isinstance(package, str)
            and bool(package)
            and old != target
        ):
            updates.setdefault((old, target), set()).add((manager, package, target))
    changes = {}
    for relative, original in receipt.get("version_alignment_before", {}).items():
        if (
            relative in excluded
            or relative not in after
            or receipt["tree"].get(relative) == after[relative]
        ):
            continue
        path = resolve_inside(root, relative)
        if path is None or path.relative_to(root.resolve()).as_posix() != relative:
            raise ValueError(
                _RAISE_VERSION_ALIGNMENT_DOCUMENT_MOVED_REQUALIFICATION_IS_REQUIRED
            )
        current = _read_bounded(path, MAX_SOURCE_BYTES).decode("utf-8")
        if hashlib.sha256(current.encode("utf-8")).hexdigest() != after[relative]:
            raise ValueError(
                _RAISE_AI_DOCUMENTATION_CHANGED_DURING_VALIDATION_RETRY_AGAINST_A
            )
        before_parts, after_parts = (
            _ALIGNMENT_VERSION.split(original),
            _ALIGNMENT_VERSION.split(current),
        )
        if (
            len(before_parts) != len(after_parts)
            or before_parts[::2] != after_parts[::2]
        ):
            continue
        replacements = []
        for index in range(1, len(before_parts), 2):
            old, target = before_parts[index], after_parts[index]
            if old == target:
                continue
            owners = updates.get((old, target), set())
            if len(owners) != 1:
                raise ValueError(
                    _RAISE_AI_DOCUMENTATION_MUST_CHANGE_ONLY_EXACT_REVIEWED_PACKAGE.format(
                        relative
                    )
                )
            manager, package, _target = next(iter(owners))
            replacements.append(
                {
                    "index": index,
                    "installed": old,
                    "target": target,
                    "manager": manager,
                    "package": package,
                }
            )
        if replacements:
            changes[relative] = {
                "before": original,
                "after": current,
                "replacements": replacements,
            }
    return changes


def render_version_alignment(change: dict, plans: list[dict]) -> str:
    """Replay only the already-validated version substitutions for retained updates."""
    selected = {
        (plan.get("manager"), plan.get("package"), plan.get("target")) for plan in plans
    }
    parts = _ALIGNMENT_VERSION.split(change["before"])
    for replacement in change["replacements"]:
        identity = (
            replacement["manager"],
            replacement["package"],
            replacement["target"],
        )
        if identity in selected:
            parts[replacement["index"]] = replacement["target"]
    return "".join(parts)


def review_manager_guidance(plan: dict, review: dict) -> None:
    """Require the AI's current manager-specific citations in addition to package docs."""
    documentation = review.get("documentation")
    sources = documentation.get("sources") if isinstance(documentation, dict) else None
    citations = sources if isinstance(sources, list) else []
    missing = [url for url in manager_documentation(plan) if url not in citations]
    if missing:
        raise ValueError(
            "Read the current official manager docs and explain the chosen update/override "
            "strategy in documentation.summary; fetching pages alone is not review. "
            "Add these documentation.sources: " + ", ".join(missing)
        )


SOURCE_SUFFIXES = {
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".cs",
    ".fs",
    ".vb",
    ".java",
    ".kt",
}


def _read_bounded(path: Path, limit: int) -> bytes:
    """Read at most limit plus one bytes and close before rejecting growth.

    Bound the actual read rather than trusting a preceding stat result.
    Read and decoding errors propagate to the qualification boundary.
    """
    contents = read_bounded(path, limit)
    if contents is None:
        raise ValueError(_RAISE_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT.format(path.name))
    return contents


def _text(value: object, label: str) -> str:
    """Require bounded, nonempty evidence rather than truthy placeholders."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > _MAX_EVIDENCE_TEXT
    ):
        raise ValueError(_RAISE_MUST_BE_A_NONEMPTY_EVIDENCE_STRING.format(label))
    return value


def _sources(value: object, label: str) -> list[str]:
    """Require reviewed HTTPS references without embedded credentials."""
    if not isinstance(value, list) or not value or len(value) > _MAX_EVIDENCE_SOURCES:
        raise ValueError(_RAISE_REQUIRES_REVIEWED_OFFICIAL_HTTPS_SOURCES.format(label))
    for source in value:
        parsed = urlparse(_text(source, label))
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError(
                _RAISE_REQUIRES_HTTPS_URLS_WITHOUT_CREDENTIALS.format(label)
            )
    return value


PACKAGE_REVIEW_IDENTITY = ("ecosystem", "package", "target")


def identify_package_review(review: dict, plan: dict) -> dict:
    """Copy the selected plan's identity when the host omits those fields.

    A supplied value is left unchanged so a contradiction can be rejected.
    The caller's mapping is not modified.
    """
    identified = dict(review)
    for key in PACKAGE_REVIEW_IDENTITY:
        if identified.get(key) in (None, ""):
            identified[key] = plan.get(key)
    return identified


def review_package(review: dict) -> None:
    """Require reviewed compatibility or an explicitly disclosed build-only trial."""
    if not isinstance(review, dict):
        raise ValueError(_RAISE_PACKAGE_REVIEW_MUST_BE_AN_OBJECT)
    documentation = review.get("documentation")
    if not isinstance(documentation, dict) or documentation.get("complete") is not True:
        raise ValueError(
            _RAISE_REVIEW_THE_COMPLETE_OFFICIAL_PACKAGE_DOCUMENTATION_BEFORE_QUALIFICATION
        )
    _sources(documentation.get("sources"), "Documentation")
    _text(documentation.get("summary"), "Documentation summary")
    mode = review.get("validation_mode", "reviewed")
    if mode not in {"reviewed", "build_only"}:
        raise ValueError(_RAISE_VALIDATION_MODE_MUST_BE_REVIEWED_OR_BUILD_ONLY)
    trial = mode == "build_only"
    if trial:
        if review.get("known_incompatibilities") != []:
            raise ValueError(_RAISE_A_BUILD_ONLY_TRIAL_REQUIRES_KNOWN_INCOMPATIBILITIES)
        _text(
            review.get("compatibility_limitations"),
            "Build-only compatibility limitations",
        )
        for field in ("compatible", "compatible_without_code_changes"):
            if field not in review:
                raise ValueError(
                    _RAISE_BUILD_ONLY_REVIEW_MUST_EXPLICITLY_SUPPLY_USING_NULL.format(
                        field
                    )
                )
            if review.get(field) is not None and review[field] is not True:
                raise ValueError(
                    _RAISE_KNOWN_INCOMPATIBILITY_CANNOT_BE_BYPASSED_WITH_A_BUILD
                )
    if not trial and review.get("compatible") is not True:
        raise ValueError(
            _RAISE_UNSUPPORTED_OR_UNCERTAIN_FRAMEWORK_RUNTIME_COMPATIBILITY_REQUIRES_MANUAL
        )
    _text(review.get("api_changes"), "API-change analysis")
    if not trial and review.get("compatible_without_code_changes") is not True:
        raise ValueError(
            _RAISE_PACKAGE_UPDATE_REQUIRES_EXPLICIT_CONFIRMATION_THAT_NEITHER_PRODUCTION
        )
    frameworks = review.get("frameworks")
    if not isinstance(frameworks, list) or not frameworks:
        raise ValueError(_RAISE_REVIEW_THE_PRODUCT_S_ACTUAL_RUNTIME_FRAMEWORK_AND)
    for framework in frameworks:
        if not isinstance(framework, dict):
            raise ValueError(_RAISE_FRAMEWORK_EVIDENCE_MUST_BE_AN_OBJECT)
        for key in ("name", "version", "assessment"):
            _text(framework.get(key), f"Framework {key}")
        _sources([framework.get("source_url")], "Framework compatibility")
    fixes = review.get("source_fixes")
    if fixes != []:
        raise ValueError(
            _RAISE_PACKAGE_VERSION_UPDATES_CANNOT_REQUIRE_PRODUCTION_OR_UNIT
        )


def _package_reference(package: str) -> re.Pattern[str]:
    """Match package tokens without treating names such as global as glob."""
    return re.compile(rf"(?<![\w@/-]){re.escape(package)}(?![\w-])")


def _package_scripts_hash(path: Path) -> str:
    """Fingerprint command definitions without exposing their contents."""
    data = json_object(_read_bounded(path, MAX_SOURCE_BYTES).decode("utf-8"))
    return hashlib.sha256(
        json.dumps(data.get("scripts", {}), sort_keys=True).encode()
    ).hexdigest()


def package_script_hashes(root: Path, snapshot: dict[str, str]) -> dict[str, str]:
    """Protect every existing build/test script from package-update adaptations."""
    return {
        relative: _package_scripts_hash(root / relative)
        for relative in snapshot
        if Path(relative).name == "package.json"
    }


def scan_package_callers(root: Path, plan: dict) -> dict:
    """Record bounded lexical caller hints, not a proof of runtime reachability."""
    snapshot = tree_snapshot(root)
    script_hashes = package_script_hashes(root, snapshot)
    sources = {
        path: digest
        for path, digest in snapshot.items()
        if Path(path).suffix.lower() in SOURCE_SUFFIXES
    }
    references = []
    package = plan["package"]
    reference = _package_reference(package)
    for relative in sorted(sources):
        text = _read_bounded(root / relative, MAX_SOURCE_BYTES).decode("utf-8")
        lines = [
            number
            for number, line in enumerate(text.splitlines(), 1)
            if reference.search(line)
        ]
        if lines:
            if (
                len(references) >= _MAX_REFERENCE_LINES
                or len(lines) > _MAX_REFERENCE_LINES
            ):
                raise ValueError(
                    _RAISE_CALLER_REFERENCE_SCAN_EXCEEDS_ITS_EVIDENCE_LIMIT
                )
            references.append({"path": relative, "lines": lines})
    fingerprint = {
        "package": package,
        "installed": plan.get("installed"),
        "target": plan["target"],
        "sources": sources,
        "package_script_hashes": script_hashes,
        "dependency_files": {
            path: snapshot.get(path) for path in plan.get("files", [])
        },
    }
    return {
        "scan_id": hashlib.sha256(
            json.dumps(fingerprint, sort_keys=True).encode()
        ).hexdigest(),
        "source_files_scanned": len(sources),
        "package_script_hashes": script_hashes,
        "references": references,
        "limitations": "Lexical references are hints only. Review wrappers, dynamic calls, runtime requirements, and installed dependency callers; no direct imports does not prove compatibility.",
    }


def review_major_upgrade(root: Path, plan: dict, review: dict) -> dict | None:
    """Require fresh, explicit API/caller evidence without source adaptations."""
    if review.get("validation_mode") == "build_only":
        if (
            parse_version(plan.get("installed")) is None
            or parse_version(plan.get("target")) is None
        ):
            raise ValueError(
                _RAISE_BUILD_ONLY_TRIALS_REQUIRE_COMPARABLE_INSTALLED_AND_TARGET
            )
        if plan.get("major_upgrade") or is_major_upgrade(
            plan["installed"], plan["target"]
        ):
            raise ValueError(
                _RAISE_MAJOR_UPGRADES_REQUIRE_CONFIRMED_API_CALLER_COMPATIBILITY_NOT
            )
    if not plan.get("major_upgrade"):
        return None
    problems = []

    def check(validate: Callable[[], object]) -> None:
        """Record one independent evidence gap instead of stopping at it."""
        try:
            validate()
        except ValueError as exc:
            problems.append(str(exc))

    if review.get("source_fixes") != []:
        problems.append(_RAISE_AUTOMATIC_MAJOR_UPDATES_CANNOT_ADJUST_SOURCE_OR_TEST)
    evidence = review.get("major_upgrade")
    if not isinstance(evidence, dict):
        problems.append(_RAISE_MAJOR_UPDATE_REQUIRES_API_COMPARISON_AND_CALLER_REVIEW)
        raise ValueError(_PROBLEM_SEPARATOR.join(problems))
    scan = scan_package_callers(root, plan)
    if evidence.get("scan_id") != scan["scan_id"] or scan != plan.get("caller_scan"):
        # Adopt the current scan so the host can review it without re-verifying.
        plan["caller_scan"] = scan
        problems.append(
            _RAISE_CALLER_SCAN_CHANGED_OR_IS_MISSING_REVERIFY_AND.format(
                scan["scan_id"],
                _PATH_SEPARATOR.join(item["path"] for item in scan["references"])
                or _NO_REFERENCES,
            )
        )
    if (
        evidence.get("compatible_without_code_changes") is not True
        or evidence.get("caller_breakages_found") is not False
    ):
        problems.append(
            _RAISE_CALLER_BREAKAGES_OR_UNCERTAIN_API_COMPATIBILITY_REQUIRE_REVIEW
        )
    check(
        lambda: _sources(
            evidence.get("migration_sources"),
            _MAJOR_MIGRATION_SOURCES_LABEL,
        )
    )
    for key in _MAJOR_EVIDENCE_TEXT_FIELDS:
        check(lambda key=key: _text(evidence.get(key), key))
    reviewed = evidence.get("reviewed_files")
    if (
        not isinstance(reviewed, list)
        or not reviewed
        or len(reviewed) > _MAX_REVIEWED_FILES
    ):
        problems.append(
            _RAISE_REVIEW_ACTUAL_CALLER_SOURCE_FILES_INCLUDING_DEPENDENCY_CALLERS
        )
        reviewed = []
    reviewed_paths = set()
    dependency_callers = set()
    for item in reviewed:
        if not isinstance(item, dict):
            problems.append(_RAISE_CALLER_EVIDENCE_MUST_NAME_A_SOURCE_PATH_SHA256)
            continue
        relative = item.get("path")
        path = (
            resolve_inside(root, relative)
            if isinstance(relative, str) and relative.strip()
            else None
        )
        if path is None or not path.is_file():
            problems.append(
                _RAISE_REVIEWED_CALLER_MUST_BE_AN_EXISTING_SOURCE_FILE.format(relative)
            )
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            # A manifest or lockfile read for context is not a caller; it neither
            # counts toward caller coverage nor fails the review.
            continue
        contents = _read_bounded(path, MAX_SOURCE_BYTES)
        # The server hashes each reviewed path; a supplied hash only detects drift.
        digest = hashlib.sha256(contents).hexdigest()
        supplied = item.get("sha256") or ""
        if supplied and supplied != digest:
            problems.append(
                _RAISE_REVIEWED_CALLER_SOURCE_CHANGED_OR_ITS_SHA256_IS.format(relative)
            )
            continue
        item["sha256"] = digest
        check(lambda item=item: _text(item.get("assessment"), _CALLER_ASSESSMENT_LABEL))
        canonical = path.relative_to(root.resolve()).as_posix()
        reviewed_paths.add(canonical)
        if "node_modules" in path.parts and _package_reference(plan["package"]).search(
            contents.decode("utf-8")
        ):
            dependency_callers.add(canonical)
    unreviewed = sorted({item["path"] for item in scan["references"]} - reviewed_paths)
    if unreviewed:
        problems.append(
            _RAISE_REVIEW_EVERY_SOURCE_REFERENCE_IDENTIFIED_BY_THE_CALLER.format(
                _PATH_SEPARATOR.join(unreviewed)
            )
        )
    if (
        plan.get("ecosystem") == "npm"
        and plan.get("strategy") == "override"
        and not dependency_callers
    ):
        problems.append(
            _RAISE_TRANSITIVE_NPM_MAJOR_UPDATES_REQUIRE_INSTALLED_DEPENDENCY_CALLER.format(
                plan["package"]
            )
        )
    if problems:
        raise ValueError(_PROBLEM_SEPARATOR.join(problems))
    return {"scan": scan, "evidence": evidence}


def _check_args(manager: str, kind: str) -> list[str]:
    """Select fixed command shapes rather than arbitrary policy scripts."""
    if manager in {"npm", "pnpm", "yarn"}:
        return {
            "build": ["run", "build"],
            "unit_tests": ["test"],
            "runtime": ["run", "security:smoke"],
            "license_audit": ["run", "security:licenses"],
        }[kind]
    if manager == "nuget":
        args = [
            "build" if kind == "build" else "test",
            "--configuration",
            "Release",
            "--nologo",
        ]
        if kind in {"runtime", "license_audit"}:
            args += [
                "--filter",
                "Category=SecurityRuntimeSmoke"
                if kind == "runtime"
                else "Category=LicenseCompliance",
            ]
        return args
    if manager == "maven":
        return {
            "build": ["--batch-mode", "clean", "package", "-Dmaven.test.skip=true"],
            "unit_tests": ["--batch-mode", "test"],
            "runtime": ["--batch-mode", "-Psecurity-smoke", "verify"],
            "license_audit": ["--batch-mode", "-Psecurity-licenses", "verify"],
        }[kind]
    if manager == "gradle":
        if kind == "unit_tests":
            return ["--no-daemon", "test", "--rerun-tasks"]
        return [
            "--no-daemon",
            {
                "build": "assemble",
                "unit_tests": "test",
                "runtime": "securitySmoke",
                "license_audit": "securityLicenses",
            }[kind],
        ] + (["-x", "test"] if kind == "build" else [])
    raise ValueError(_RAISE_PACKAGE_MANAGER_DOES_NOT_SUPPORT_QUALIFICATION_CHECKS)


def _check_variants(manager: str, kind: str) -> list[list[str]]:
    """Permit fixed .NET category filters for VSTest and native MTP."""
    if manager == "gradle" and kind == "unit_tests":
        return [_check_args(manager, kind), ["--no-daemon", "test"]]
    if manager != "nuget" or kind not in {"runtime", "license_audit"}:
        return [_check_args(manager, kind)]
    category = "SecurityRuntimeSmoke" if kind == "runtime" else "LicenseCompliance"
    prefix = ["test", "--configuration", "Release", "--nologo"]
    return [
        [*prefix, flag, value]
        for flag, value in (
            ("--filter", f"Category={category}"),
            ("--filter", f"TestCategory={category}"),
            ("--filter-trait", f"Category={category}"),
            ("--treenode-filter", f"/*/*/*/*[Category={category}]"),
        )
    ]


def license_review_problems(review: object) -> list[str]:
    """Return every gap in ``review.license`` so one corrected review can satisfy it.

    Paid, restricted, or unlicensed terms are decisions rather than gaps;
    ``reviewed_license_policy`` enforces them.
    """
    license_review = review.get("license") if isinstance(review, dict) else None
    if not isinstance(license_review, dict):
        return [_RAISE_NO_CORPORATE_POLICY_IS_CONFIGURED_PROVIDE_REVIEW_LICENSE]
    problems = []
    for key in _LICENSE_TEXT_FIELDS:
        try:
            _text(license_review.get(key), _LICENSE_FIELD_LABEL.format(key))
        except ValueError as exc:
            problems.append(str(exc))
    try:
        _sources(license_review.get("sources"), _LICENSE_SOURCES_LABEL)
    except ValueError as exc:
        problems.append(str(exc))
    for field in _LICENSE_PERMISSION_FIELDS:
        if field not in license_review or (
            license_review[field] is not None
            and not isinstance(license_review[field], bool)
        ):
            problems.append(
                _RAISE_LICENSE_MUST_BE_TRUE_OR_EXPLICITLY_NULL_WHEN.format(field)
            )
    return problems


def reviewed_license_policy(root: Path, plan: dict, review: dict) -> dict:
    """Use documented license terms without inventing corporate approval."""
    problems = license_review_problems(review)
    if problems:
        raise ValueError(_PROBLEM_SEPARATOR.join(problems))
    license_review = review["license"]
    if license_review["expression"].strip().upper() in _UNLICENSED_EXPRESSIONS:
        raise ValueError(_RAISE_UNLICENSED_TERMS_CANNOT_QUALIFY_A_PACKAGE_UPDATE)
    warnings = []
    for field in _LICENSE_PERMISSION_FIELDS:
        if license_review[field] is False:
            raise ValueError(
                _RAISE_PAID_OR_RESTRICTED_LICENSE_AUTOMATIC_UPGRADE_BLOCKED_USER
            )
        if license_review[field] is None:
            warnings.append(
                f"UNVERIFIED LICENSE: {plan.get('package')} {plan.get('target')}: "
                f"{field} is unknown; investigate target-version terms before distribution."
            )
    if license_review["expression"].strip().upper() in {
        "UNKNOWN",
        "NOASSERTION",
        "NONE",
    }:
        warnings.append(
            f"UNVERIFIED LICENSE: {plan.get('package')} {plan.get('target')}: license expression is unknown."
        )
    if plan.get("manager") in {"npm", "pnpm", "yarn"}:
        entry = next(
            (
                path
                for path in plan.get("files", [])
                if Path(path).name
                in {"pnpm-lock.yaml", "yarn.lock", "package-lock.json"}
            ),
            next(iter(plan.get("files", [])), "package.json"),
        )
        resolved = resolve_inside(root, entry)
        if resolved is None:
            raise ValueError(_RAISE_PACKAGE_CHECKS_MUST_STAY_INSIDE_THE_CHECKOUT)
        manifest = resolve_inside(root, resolved.parent / "package.json")
        if manifest is None:
            raise ValueError(_RAISE_PACKAGE_MANIFEST_MUST_STAY_INSIDE_THE_CHECKOUT)
        scripts = json_object(
            _read_bounded(manifest, MAX_SOURCE_BYTES).decode("utf-8")
        ).get("scripts", {})
        if not isinstance(scripts, dict) or any(
            not isinstance(scripts.get(kind), str) or not scripts[kind].strip()
            for kind in ("build",)
        ):
            raise ValueError(
                _RAISE_PACKAGE_UPDATES_REQUIRE_AN_EXISTING_BUILD_SCRIPT_MISSING
            )
    fingerprint = {
        "mode": "documentation_review",
        "license": license_review,
        "package": plan.get("package"),
        "target": plan.get("target"),
        "ecosystem": plan.get("ecosystem"),
    }
    return {
        "approval": None,
        "policy_mode": "documentation_review",
        "license_review": license_review,
        "warnings": warnings,
        "checks": {},
        "policy_sha256": hashlib.sha256(
            json.dumps(fingerprint, sort_keys=True).encode()
        ).hexdigest(),
    }


def load_policy(root: Path, policy_path: Path, plan: dict) -> dict:
    """Require exact-version corporate approval and all product checks.

    Read the corporation-managed file without changing it. Its authenticity
    requires corporate access controls, not an AI-provided approval flag.
    Return a content hash so policy changes invalidate prior evidence.
    """
    raw = _read_bounded(policy_path, MAX_POLICY_BYTES)
    policy = json_object(raw.decode("utf-8"))
    if type(policy.get("schema_version")) is not int or policy["schema_version"] != 1:
        raise ValueError(_RAISE_PACKAGE_APPROVAL_POLICY_REQUIRES_SCHEMA_VERSION_1)
    approvals = policy.get("approvals")
    if not isinstance(approvals, list):
        raise ValueError(_RAISE_PACKAGE_APPROVAL_POLICY_REQUIRES_AN_APPROVALS_LIST)
    matching = [
        item
        for item in approvals
        if isinstance(item, dict)
        and all(
            item.get(key) == plan.get(key) for key in ("ecosystem", "package", "target")
        )
    ]
    if len(matching) != 1:
        raise ValueError(_RAISE_EXACTLY_ONE_CORPORATE_APPROVAL_FOR_THIS_PACKAGE_AND)
    approval = matching[0]
    if (
        approval.get("commercial_distribution_approved") is not True
        or approval.get("no_license_fees") is not True
    ):
        raise ValueError(
            _RAISE_CORPORATE_APPROVAL_MUST_PERMIT_COMMERCIAL_DISTRIBUTION_WITHOUT_LICENSE
        )
    for key in (
        "license_expression",
        "approved_by",
        "approval_reference",
        "obligations",
    ):
        _text(approval.get(key), key)
    if approval["license_expression"].strip().upper() in {
        "UNLICENSED",
        "UNKNOWN",
        "NOASSERTION",
        "NONE",
    }:
        raise ValueError(
            _RAISE_MISSING_OR_UNLICENSED_TERMS_CANNOT_AUTHORIZE_COMMERCIAL_DISTRIBUTION
        )
    _sources(approval.get("license_sources"), "License terms")
    all_checks = policy.get("checks")
    checks = all_checks.get(plan["ecosystem"]) if isinstance(all_checks, dict) else None
    if not isinstance(checks, dict) or not (
        {"build", "runtime", "license_audit"} <= set(checks) <= set(CHECK_KINDS)
    ):
        raise ValueError(_RAISE_POLICY_MUST_REQUIRE_BUILD_RUNTIME_AND_LICENSE_AUDIT)
    manager = plan.get("manager")
    tools = {
        "npm": {"npm"},
        "pnpm": {"pnpm"},
        "yarn": {"yarn"},
        "nuget": {"dotnet"},
        "maven": {"mvn", "mvnw"},
        "gradle": {"gradle", "gradlew"},
    }.get(manager, set())
    for kind, check in checks.items():
        if kind == "unit_tests":
            continue
        if not isinstance(check, dict):
            raise ValueError(_RAISE_QUALIFICATION_CHECKS_MUST_BE_OBJECTS)
        argv = check.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or any(not isinstance(arg, str) for arg in argv)
        ):
            raise ValueError(_RAISE_QUALIFICATION_COMMANDS_MUST_BE_STRING_ARRAYS)
        if tool_name(argv[0]) not in tools or argv[1:] not in _check_variants(
            manager, kind
        ):
            raise ValueError(
                _RAISE_MUST_USE_THE_PACKAGE_MANAGER_S_DEDICATED_ALLOWLISTED.format(kind)
            )
        _text(check.get("success_marker"), f"{kind} success marker")
        assert_allowed(argv, root)
    return {
        "approval": approval,
        "policy_mode": "corporate_policy",
        "checks": {
            kind: check for kind, check in checks.items() if kind != "unit_tests"
        },
        "disabled_checks": ["unit_tests"] if "unit_tests" in checks else [],
        "policy_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _check_workdir(root: Path, plan: dict | None) -> Path:
    """Resolve checks to the owning component or Java reactor."""
    if plan and plan.get("manager") in {"gradle", "maven"}:
        filename = "build.gradle" if plan["manager"] == "gradle" else "pom.xml"
        return java_project_root(
            root, next(iter(plan.get("files", [])), filename), plan["manager"]
        )
    if not plan or plan.get("manager") not in {"npm", "pnpm", "yarn"}:
        return root
    entry = next(
        (
            path
            for path in plan.get("files", [])
            if Path(path).name in {"pnpm-lock.yaml", "yarn.lock", "package-lock.json"}
        ),
        next(iter(plan.get("files", [])), "package.json"),
    )
    resolved = resolve_inside(root, entry)
    if resolved is None:
        raise ValueError(
            _RAISE_QUALIFICATION_WORKING_DIRECTORY_MUST_STAY_INSIDE_THE_REPOSITORY
        )
    return resolved.parent


def run_checks(
    root: Path, checks: dict, runner, which, timeout: int, *, plan: dict | None = None
) -> list[dict]:
    """Require positive, untruncated success evidence from every check.

    Smoke checks must terminate and exercise product behavior. License
    checks must inspect the complete resolved dependency graph, including
    transitive packages and distribution obligations. Configure markers
    that prove actual checks ran rather than accepting empty test runs.
    Record expected execution errors per check; interrupts still propagate.
    """
    workdir = _check_workdir(root, plan)
    rows = []
    for kind in CHECK_KINDS:
        if kind not in checks:
            continue
        if kind == "unit_tests":
            rows.append(
                {
                    "kind": kind,
                    "status": "SKIPPED",
                    "required": False,
                    "detail": "Unit/integration test execution is disabled during remediation.",
                }
            )
            continue
        check = checks[kind]
        executable = check["argv"][0]
        try:
            if tool_name(executable) in {"mvnw", "gradlew"}:
                tool = java_wrapper(workdir, root, tool_name(executable))
            else:
                tool = resolve_tool(executable, which)
            if not tool:
                rows.append(
                    {
                        "status": "SKIPPED",
                        "required": True,
                        "kind": kind,
                        "detail": f"{executable} is unavailable",
                    }
                )
                continue
            argv = [tool, *check["argv"][1:]]
            result = runner.run(
                argv,
                timeout=timeout,
                check=False,
                **({"cwd": workdir} if workdir != root.resolve() else {}),
            )
        except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
            log_unexpected(exc, f"qualification check {kind}")
            rows.append(
                {
                    "command": check["argv"],
                    "status": "FAILED",
                    "required": True,
                    "kind": kind,
                    "detail": f"Check could not execute: {exc}",
                }
            )
            continue
        row = _run_result(result, required=True)
        row["kind"] = kind
        if (
            result.truncated
            or check["success_marker"] not in result.stdout + result.stderr
        ):
            row["status"] = "FAILED"
            row["detail"] = "Positive check evidence is missing or output was truncated"
        rows.append(row)
    return rows


def tree_snapshot(root: Path) -> dict[str, str]:
    """Hash a bounded, pruned checkout to invalidate stale qualification.

    The byte budget is the running total of file bytes. The next file is not
    opened after that total crosses the limit, and no partial snapshot is returned.
    A file whose size and modification time match the previous snapshot of this
    checkout reuses its digest instead of being read again; recently modified
    files are always reread.
    """
    files, truncated = iter_files(root)
    if truncated:
        raise ValueError(
            _RAISE_CHECKOUT_SNAPSHOT_IS_TRUNCATED_MANUAL_QUALIFICATION_IS_REQUIRED
        )
    checkout = os.path.normcase(str(root))
    with _snapshot_digests_lock:
        previous = _snapshot_digests.get(checkout, {})
    started_ns = time.time_ns()
    current: dict[str, tuple[int, int, str]] = {}
    hashes = {}
    total = 0
    for path in files:
        relative = path.relative_to(root)
        if any(part in ARTIFACT_DIRS for part in relative.parts):
            continue
        key = relative.as_posix()
        stat = path.stat()
        known = previous.get(key)
        if known is not None and known[:2] == (stat.st_size, stat.st_mtime_ns):
            total += stat.st_size
            if total > MAX_TREE_BYTES:
                raise ValueError(
                    _RAISE_CHECKOUT_SNAPSHOT_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT
                )
            hexdigest = known[2]
        else:
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while block := stream.read(_HASH_BLOCK_BYTES):
                    total += len(block)
                    if total > MAX_TREE_BYTES:
                        raise ValueError(
                            _RAISE_CHECKOUT_SNAPSHOT_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT
                        )
                    digest.update(block)
            hexdigest = digest.hexdigest()
        hashes[key] = hexdigest
        if started_ns - stat.st_mtime_ns > _SNAPSHOT_RACY_WINDOW_NS:
            current[key] = (stat.st_size, stat.st_mtime_ns, hexdigest)
    with _snapshot_digests_lock:
        _snapshot_digests.pop(checkout, None)
        _snapshot_digests[checkout] = current
        while len(_snapshot_digests) > _SNAPSHOT_CACHED_CHECKOUTS:
            _snapshot_digests.pop(next(iter(_snapshot_digests)))
    return hashes


def backup_dependency_files(root: Path, plan: dict) -> dict[str, str | None]:
    """Retain bounded original dependency text, including possibly new lockfiles."""
    paths = set(plan.get("files") or [])
    manager = plan.get("manager")
    if manager in {"npm", "pnpm", "yarn"}:
        entry = next(
            (
                path
                for path in sorted(paths)
                if Path(path).name
                in {"pnpm-lock.yaml", "package-lock.json", "yarn.lock"}
            ),
            next(iter(sorted(paths)), "package.json"),
        )
        parent = Path(entry).parent
        paths.add((parent / "package.json").as_posix())
        paths.add(
            (
                parent
                / {
                    "npm": "package-lock.json",
                    "pnpm": "pnpm-lock.yaml",
                    "yarn": "yarn.lock",
                }[manager]
            ).as_posix()
        )
    originals = {}
    total = 0
    for relative in sorted(paths):
        path = resolve_inside(root, relative)
        if path is None or path.suffix.lower() in SOURCE_SUFFIXES:
            raise ValueError(
                _RAISE_PACKAGE_ROLLBACK_BACKUPS_MUST_CONTAIN_DEPENDENCY_FILES_INSIDE
            )
        raw = _read_bounded(path, MAX_TREE_BYTES) if path.exists() else None
        total += len(raw) if raw is not None else 0
        if total > MAX_TREE_BYTES:
            raise ValueError(
                _RAISE_DEPENDENCY_ROLLBACK_BACKUP_EXCEEDS_THE_QUALIFICATION_SIZE_LIMIT
            )
        originals[relative] = raw.decode("utf-8") if raw is not None else None
    return originals


def _parsed_yaml_digest(raw: bytes) -> str | None:
    """Hash parsed YAML settings, or return None when the bytes are not YAML."""
    try:
        data = YAML(typ="safe", pure=True).load(raw.decode("utf-8"))
    except YAMLError, UnicodeDecodeError:
        return None
    canonical = json.dumps(data, sort_keys=True, default=str, ensure_ascii=False)
    return (
        _PARSED_YAML_DIGEST_PREFIX
        + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    )


def _dependency_digest(relative: str, raw: bytes) -> str:
    """Fingerprint a dependency file, ignoring a package manager's YAML relayout."""
    if Path(relative).name in _LAYOUT_INSENSITIVE_MANIFESTS:
        digest = _parsed_yaml_digest(raw)
        if digest is not None:
            return digest
    return hashlib.sha256(raw).hexdigest()


def _read_dependency(root: Path, relative: str) -> bytes | None:
    """Read one updater-owned file inside the checkout, or None when it is absent."""
    path = resolve_inside(root, relative)
    if path is None:
        raise ValueError(_RAISE_DEPENDENCY_FILE_MOVED_OUTSIDE_THE_REPOSITORY)
    return _read_bounded(path, MAX_TREE_BYTES) if path.exists() else None


def _digest_matches(relative: str, raw: bytes | None, expected: str | None) -> bool:
    """Compare with the stored digest; a raw SHA-256 from an older receipt still counts."""
    if raw is None or expected is None:
        return raw is None and expected is None
    if expected.startswith(_PARSED_YAML_DIGEST_PREFIX):
        return _dependency_digest(relative, raw) == expected
    return hashlib.sha256(raw).hexdigest() == expected


def dependency_file_hashes(root: Path, paths: dict) -> dict[str, str | None]:
    """Fingerprint updater-owned files so rollback never overwrites later edits."""
    hashes = {}
    for relative in paths:
        raw = _read_dependency(root, relative)
        hashes[relative] = (
            _dependency_digest(relative, raw) if raw is not None else None
        )
    return hashes


def changed_dependency_files(root: Path, expected: dict) -> list[str]:
    """Return the updater-owned files whose content no longer matches the stored digest."""
    return [
        relative
        for relative, digest in expected.items()
        if not _digest_matches(relative, _read_dependency(root, relative), digest)
    ]


def rollback_dependency_files(root: Path, receipt: dict) -> dict:
    """Restore only updater-owned dependency edits that still match their hashes."""
    restored, preserved = [], []
    originals = receipt.get("dependency_before")
    expected = receipt.get("applied_dependency_hashes")
    if not isinstance(originals, dict) or not isinstance(expected, dict):
        return {
            "status": "MANUAL_REVIEW_REQUIRED",
            "detail": "Rollback evidence is missing; dependency files were left untouched for manual review.",
        }
    for relative, original in originals.items():
        try:
            raw = _read_dependency(root, relative)
            if relative not in expected or not _digest_matches(
                relative, raw, expected[relative]
            ):
                preserved.append(relative)
                continue
            if raw == (original.encode("utf-8") if original is not None else None):
                continue
            path = resolve_inside(root, relative)
            if path is None:
                raise ValueError(_RAISE_DEPENDENCY_PATH_MOVED_OUTSIDE_THE_REPOSITORY)
            if original is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write_text(path, original)
            restored.append(relative)
        except (OSError, ValueError, TypeError) as exc:
            logger.warning(
                _LOG_DEPENDENCY_ROLLBACK_FAILED, relative, exc, exc_info=True
            )
            preserved.append(relative)
    return {
        "status": "MANUAL_REVIEW_REQUIRED" if preserved else "ROLLED_BACK",
        "restored_files": restored,
        "preserved_files": preserved,
        "detail": "Package update rejected. Restored unchanged updater-owned dependency edits; production/unit-test and unrelated edits were not touched."
        + (
            " Later dependency edits were preserved; manual cleanup is required."
            if preserved
            else ""
        ),
    }


def validate_edits(
    root: Path,
    receipt: dict,
    allowed_files: list[str],
    *,
    expected_dependencies: dict | None = None,
    version_updates: list[dict] | None = None,
) -> dict[str, str]:
    """Reject source adaptations and changes outside reviewed dependency files."""
    after = tree_snapshot(root)
    before = receipt["tree"]
    script_hashes = receipt.get(
        "package_script_hashes",
        receipt.get("plan", {}).get("caller_scan", {}).get("package_script_hashes", {}),
    )
    if package_script_hashes(root, after) != script_hashes and (
        script_hashes or any(Path(path).name == "package.json" for path in after)
    ):
        raise ValueError(
            _RAISE_PACKAGE_VERSION_UPDATES_CANNOT_CHANGE_PACKAGE_BUILD_TEST
        )
    if receipt.get("source_before"):
        raise ValueError(
            _RAISE_PACKAGE_VERSION_UPDATES_CANNOT_AUTHORIZE_PRODUCTION_OR_UNIT
        )
    changed = {
        path
        for path in before.keys() | after.keys()
        if before.get(path) != after.get(path)
    }
    if any(Path(path).suffix.lower() in SOURCE_SUFFIXES for path in changed):
        raise ValueError(_RAISE_PACKAGE_VERSION_UPDATE_REJECTED_PRODUCTION_OR_UNIT_TEST)
    expected = (
        receipt.get("applied_dependency_hashes", {})
        if expected_dependencies is None
        else expected_dependencies
    )
    changed_dependencies = changed_dependency_files(root, expected or {})
    if changed_dependencies:
        raise ValueError(
            _RAISE_DEPENDENCY_FILES_CHANGED_BEYOND_THE_APPLIED_VERSION_EDIT
            + _CHANGED_DEPENDENCY_FILES_SUFFIX.format(
                _CHANGED_DEPENDENCY_FILES_SEPARATOR.join(changed_dependencies)
            )
        )
    allowed = set(allowed_files)
    canonical_allowed = {
        path.relative_to(root.resolve()).as_posix()
        for relative in allowed
        if (path := resolve_inside(root, relative)) is not None
    }
    alignment = _version_alignment_changes(
        root,
        receipt,
        after,
        version_updates if version_updates is not None else [receipt.get("plan") or {}],
        canonical_allowed,
    )
    allowed.update(alignment)
    canonical_allowed.update(alignment)
    for relative in changed - allowed:
        path = resolve_inside(root, relative)
        if path is None:
            continue
        canonical = path.relative_to(root.resolve()).as_posix()
        if (
            canonical in canonical_allowed
            and relative in before
            and relative in after
            and before.get(relative) == before.get(canonical)
            and after.get(relative) == after.get(canonical)
        ):
            allowed.add(relative)
    if changed - allowed:
        raise ValueError(
            _RAISE_UNDECLARED_CHECKOUT_CHANGES
            + ", ".join(sorted(changed - allowed)[:_MAX_REPORTED_CHANGES])
        )
    receipt["version_alignment"] = alignment
    receipt["version_alignment_files"] = sorted(alignment)
    return after
