"""Package ecosystem resolvers for Maven, Gradle, pnpm, and container packages.

Each resolver is a function in a closed map. Manifest file location stays in
dependencies/manifests.py. The plan dict keeps its existing strategy string.
"""

from __future__ import annotations

import json
import re
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from subprocess import SubprocessError

from gitlab_security_mcp.commands import (
    GRADLE_DEPENDENCIES,
    GRADLE_NO_DAEMON,
    GRADLE_SHOW_ALL_WARNINGS,
    resolve_tool,
)
from gitlab_security_mcp.dependencies.manifests import (
    GradleReport,
    PackageHit,
    gradle_deprecation_warnings,
    gradle_report_package,
    verify_pnpm_lock_overrides,
)
from gitlab_security_mcp.dependencies.validate import java_wrapper
from gitlab_security_mcp.dependencies.versions import (
    lowest_fixed,
    parse_fixed_versions,
    parse_version,
)
from gitlab_security_mcp.fanout import MAX_WORKERS
from gitlab_security_mcp.util import (
    log_unexpected,
    logged_lock,
    read_bounded,
    resolve_inside,
)

_DEPENDENCY_TREE_LOCK_NAME = "dependency-tree"
_LOG_DEPENDENCY_CACHE = "Dependency report cache manager=%s configuration=%s outcome=%s"
_DEPENDENCY_CACHE_HIT = "hit"
_DEPENDENCY_CACHE_MISS = "miss"
_ALL_CONFIGURATIONS = "all"


def _gradle_target_check(self, finding: dict, plan: dict) -> dict:
    """Reject an ineffective Gradle edit before spending time on a production build."""
    from gitlab_security_mcp import engine as engine_module

    finding["packageQualification"].pop("resolved_dependency", None)
    required = set(plan.get("gradle_configurations") or ())
    members = plan.get("gradle_alignment_members") or ()
    alignment = dict.fromkeys(members, plan["target"])
    resolved = self._resolve_gradle_package(
        finding,
        self._snapshot()[0],
        configurations=tuple(sorted(required)),
        **({"alignment": alignment} if alignment else {}),
    )
    observed = (resolved.configuration_versions or {}) if resolved else {}
    versions = {version for values in observed.values() for version in values}
    inspection = finding.get("dependencyResolution") or {}
    passed = (
        resolved is not None
        and resolved.version == plan["target"]
        and versions == {plan["target"]}
        and required.issubset(observed)
    )
    row = {
        "kind": engine_module._DEPENDENCY_RESOLUTION_CHECK,
        "status": "PASSED" if passed else "FAILED",
        "required": True,
        "finding_id": finding["id"],
        "package": plan["package"],
        "expected_version": plan["target"],
        "required_configurations": sorted(required),
        "observed_configuration_versions": observed,
        **{
            key: inspection[key]
            for key in (
                "command",
                "exit_code",
                "stdout_log_path",
                "stderr_log_path",
            )
            if key in inspection
        },
    }
    if passed:
        finding["packageQualification"]["resolved_dependency"] = {
            "package": plan["package"],
            "expected": plan["target"],
            "configuration_versions": observed,
            "verified": True,
            "inspection": deepcopy(inspection),
        }
    else:
        row["detail"] = (
            f"{plan['package']}: expected {plan['target']} in "
            f"{', '.join(sorted(required)) or 'all observed configurations'}; "
            f"observed {json.dumps(observed, sort_keys=True)}. "
            + engine_module._RAISE_GRADLE_DID_NOT_RESOLVE_THE_EXACT_FIXED_VERSION
        )
        if alignment and inspection.get("detail"):
            row["detail"] += " " + inspection["detail"]
        engine_module.logger.warning(
            engine_module._LOG_GRADLE_TARGET_REJECTED, row["detail"]
        )
    return row


def _pnpm_target_check(self, finding: dict, plan: dict) -> dict:
    """Check that later package edits did not invalidate an earlier pnpm update."""
    from gitlab_security_mcp import engine as engine_module

    lockfile = next(
        (path for path in plan["files"] if Path(path).name == "pnpm-lock.yaml"),
        None,
    )
    selectors = plan.get("pnpm_override_selectors")
    status = "PASSED"
    detail = engine_module._PNPM_BATCH_RESOLUTION_PASSED
    try:
        if lockfile is None or not selectors:
            raise ValueError(engine_module._PNPM_BATCH_RESOLUTION_MISSING)
        verify_pnpm_lock_overrides(
            self.repo_root,
            lockfile,
            plan["package"],
            selectors,
            plan["target"],
            plan["installed"],
        )
    except (OSError, ValueError) as exc:
        log_unexpected(exc, engine_module._PNPM_BATCH_RESOLUTION_OPERATION)
        status, detail = "FAILED", str(exc)
    return {
        "kind": engine_module._DEPENDENCY_RESOLUTION_CHECK,
        "status": status,
        "required": True,
        "finding_id": finding["id"],
        "package": plan["package"],
        "expected_version": plan["target"],
        "detail": detail,
    }


def _resolve_maven_package(self, finding: dict, files: list[Path]) -> PackageHit | None:
    """Resolve Maven transitives from a complete, checkout-bound dependency tree."""
    from gitlab_security_mcp import engine as engine_module

    location = (finding.get("location") or {}).get("file")
    builds = [path for path in files if path.name == "pom.xml"]
    manifest = (
        resolve_inside(self.repo_root, location) if isinstance(location, str) else None
    )
    if manifest not in builds:
        manifest = builds[0] if not location and len(builds) == 1 else None
    if manifest is None:
        return None
    row = {
        "manager": "maven",
        "manifest": manifest.relative_to(self.repo_root).as_posix(),
        "status": "UNRESOLVED",
    }
    try:
        tool = java_wrapper(manifest.parent, self.repo_root, "mvnw") or resolve_tool(
            "mvn", self.which
        )
        if not tool:
            raise ValueError(
                engine_module._RAISE_MAVEN_WRAPPER_AND_MVN_ARE_UNAVAILABLE_DEPENDENCY_TREE
            )
        with logged_lock(self._dependency_tree_lock, _DEPENDENCY_TREE_LOCK_NAME):
            before = engine_module.tree_snapshot(self.repo_root)
            key = (manifest.parent, tool, "maven")
            cached = self._gradle_reports.get(key)
            engine_module.logger.info(
                _LOG_DEPENDENCY_CACHE,
                "maven",
                _ALL_CONFIGURATIONS,
                _DEPENDENCY_CACHE_HIT
                if cached and cached[0] == before
                else _DEPENDENCY_CACHE_MISS,
            )
            if cached and cached[0] == before:
                parsed, row = cached[1], dict(cached[2])
            else:
                result = self.runner.run(
                    [tool, "--batch-mode", "dependency:tree"],
                    timeout=min(
                        self.validation_timeout,
                        engine_module._DEPENDENCY_TREE_TIMEOUT_SECONDS,
                    ),
                    check=False,
                    cwd=manifest.parent,
                )
                row.update(
                    command=result.display(),
                    stdout_log_path=result.stdout_log_path,
                    stderr_log_path=result.stderr_log_path,
                )
                if result.exit_code:
                    raise ValueError(
                        engine_module._RAISE_MAVEN_DEPENDENCY_INSPECTION_EXITED.format(
                            result.exit_code,
                            (result.stderr or result.stdout)[-500:],
                        )
                    )
                output = result.stdout
                if result.truncated:
                    log = (
                        resolve_inside(self.repo_root, result.stdout_log_path)
                        if result.stdout_log_path
                        else None
                    )
                    if log is None or not log.is_relative_to(
                        self.repo_root / ".security-mcp" / "command-logs"
                    ):
                        raise ValueError(
                            engine_module._RAISE_TRUNCATED_MAVEN_DEPENDENCY_OUTPUT_HAS_NO_COMPLETE_LOCAL
                        )
                    raw = read_bounded(log, engine_module._MAX_DEPENDENCY_LOG_BYTES)
                    if raw is None:
                        raise ValueError(
                            engine_module._RAISE_MAVEN_DEPENDENCY_LOG_EXCEEDS_THE_8_MIB_INSPECTION
                        )
                    output = raw.decode("utf-8")
                parsed = GradleReport()
                for match in re.finditer(
                    r"(?<![\w.-])([\w.+-]+:[\w.+-]+):[^:\s]+:(?:[^:\s]+:)?([^:\s]+):(compile|runtime|test|provided|system)\b",
                    output,
                ):
                    parsed.versions.setdefault(match[1], {}).setdefault(
                        match[3], set()
                    ).add(match[2])
                if engine_module.tree_snapshot(self.repo_root) != before:
                    raise ValueError(
                        engine_module._RAISE_CHECKOUT_CHANGED_DURING_MAVEN_DEPENDENCY_INSPECTION
                    )
                self._gradle_reports[key] = (before, parsed, dict(row), set())
                if len(self._gradle_reports) > MAX_WORKERS:
                    self._gradle_reports.pop(next(iter(self._gradle_reports)))
        package = finding["component"].replace("/", ":")
        configurations = parsed.versions.get(package, {})
        versions = {version for values in configurations.values() for version in values}
        if not versions:
            raise ValueError(
                engine_module._RAISE_MAVEN_DID_NOT_REPORT_THIS_COORDINATE_AS_RESOLVED
            )
        known = {
            version: parsed
            for version in versions
            if (parsed := parse_version(version)) is not None
        }
        if len(known) != len(versions):
            raise ValueError(
                engine_module._RAISE_MAVEN_REPORTED_AN_UNSUPPORTED_RESOLVED_VERSION
            )
        version = finding.get("installedVersion")
        if version not in versions:
            version = min(known, key=known.__getitem__)
        row.update(
            status="RESOLVED",
            version=version,
            configuration_versions={
                key: sorted(values) for key, values in configurations.items()
            },
        )
        finding["dependencyResolution"] = row
        return PackageHit(
            "Maven",
            "maven",
            package,
            version,
            None,
            row["manifest"],
            None,
            False,
            configuration_versions=row["configuration_versions"],
        )
    except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
        row.update(status="FAILED", detail=str(exc))
        finding["dependencyResolution"] = row
        engine_module.logger.warning(
            engine_module._LOG_MAVEN_INSPECTION_FAILED, exc, exc_info=True
        )
        return None


def _gradle_dependency_report(
    self,
    manifest: Path,
    tool: str,
    configuration: str | None,
    finding_id: str,
) -> tuple[GradleReport, dict]:
    """Cache scoped or all-configuration reports against the current checkout."""
    from gitlab_security_mcp import engine as engine_module

    with logged_lock(self._dependency_tree_lock, _DEPENDENCY_TREE_LOCK_NAME):
        before = engine_module.tree_snapshot(self.repo_root)
        key = (manifest.parent, tool, configuration)
        cached = self._gradle_reports.get(key)
        hit = cached is not None and cached[0] == before and finding_id not in cached[3]
        engine_module.logger.info(
            _LOG_DEPENDENCY_CACHE,
            "gradle",
            configuration or _ALL_CONFIGURATIONS,
            _DEPENDENCY_CACHE_HIT if hit else _DEPENDENCY_CACHE_MISS,
        )
        if cached is not None and hit:
            if cached[2]["status"] == "FAILED":
                cached[3].add(finding_id)
            return cached[1], dict(cached[2])
        row: dict = {
            "manager": "gradle",
            "manifest": manifest.relative_to(self.repo_root).as_posix(),
            "configuration": configuration or "all",
            "status": "UNRESOLVED",
        }
        argv = [
            tool,
            GRADLE_NO_DAEMON,
            GRADLE_SHOW_ALL_WARNINGS,
            GRADLE_DEPENDENCIES,
        ]
        if configuration is not None:
            argv.extend(["--configuration", configuration])
        result = self.runner.run(
            argv,
            timeout=min(
                self.validation_timeout, engine_module._DEPENDENCY_TREE_TIMEOUT_SECONDS
            ),
            check=False,
            **({"cwd": manifest.parent} if manifest.parent != self.repo_root else {}),
        )
        row.update(
            command=result.display(),
            exit_code=result.exit_code,
            stdout_log_path=result.stdout_log_path,
            stderr_log_path=result.stderr_log_path,
        )
        report = result.stdout
        if result.exit_code:
            row.update(
                status="FAILED",
                detail=f"Gradle dependency inspection exited {result.exit_code}: "
                + (result.stderr or result.stdout)[-500:],
            )
        elif result.truncated:
            log = (
                resolve_inside(self.repo_root, result.stdout_log_path)
                if result.stdout_log_path
                else None
            )
            directory = self.repo_root / ".security-mcp" / "command-logs"
            if log is None or not log.is_relative_to(directory):
                row.update(
                    status="FAILED",
                    detail="Gradle dependency output is truncated and has no complete local log.",
                )
            else:
                raw = read_bounded(log, engine_module._MAX_DEPENDENCY_LOG_BYTES)
                if raw is None:
                    row.update(
                        status="FAILED",
                        detail="Gradle dependency log exceeds the 8 MiB inspection limit.",
                    )
                else:
                    report = raw.decode("utf-8")
        if engine_module.tree_snapshot(self.repo_root) != before:
            raise ValueError(
                engine_module._RAISE_CHECKOUT_CHANGED_DURING_GRADLE_DEPENDENCY_INSPECTION_RETRY_AGAINST
            )
        parsed = (
            engine_module.parse_gradle_report(report)
            if row["status"] != "FAILED"
            else GradleReport()
        )
        if configuration is not None:
            parsed.versions = {
                coordinate: {
                    scope: versions
                    for scope, versions in scopes.items()
                    if scope.rsplit(":", 1)[-1] == configuration
                }
                for coordinate, scopes in parsed.versions.items()
            }
        warnings = list(
            dict.fromkeys(
                [*parsed.warnings, *gradle_deprecation_warnings(result.stderr)]
            )
        )
        if warnings:
            row["warnings"] = warnings
        self._gradle_reports[key] = (
            before,
            parsed,
            dict(row),
            {finding_id} if row["status"] == "FAILED" else set(),
        )
        if len(self._gradle_reports) > MAX_WORKERS:
            self._gradle_reports.pop(next(iter(self._gradle_reports)))
        return parsed, row


def _resolve_gradle_package(
    self,
    finding: dict,
    files: list[Path],
    *,
    configurations: tuple[str, ...] = (),
    alignment: dict[str, str] | None = None,
) -> PackageHit | None:
    """Find the actual classpaths before choosing a configuration-specific edit."""
    from gitlab_security_mcp import engine as engine_module

    location = (finding.get("location") or {}).get("file")
    manifest = (
        resolve_inside(self.repo_root, location) if isinstance(location, str) else None
    )
    builds = [
        path for path in files if path.name in {"build.gradle", "build.gradle.kts"}
    ]
    if manifest not in builds:
        known_version_file = manifest is not None and manifest.name in {
            "libs.versions.toml",
            "gradle.properties",
        }
        manifest = (
            builds[0]
            if len(builds) == 1 and (not location or known_version_file)
            else None
        )
    if manifest is None:
        return None
    row = {
        "manager": "gradle",
        "manifest": manifest.relative_to(self.repo_root).as_posix(),
        "status": "UNRESOLVED",
    }
    try:
        configuration = (finding.get("location") or {}).get(
            "configuration"
        ) or "runtimeClasspath"
        if (
            not isinstance(configuration, str)
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,100}", configuration) is None
        ):
            raise ValueError(
                engine_module._RAISE_GRADLE_CONFIGURATION_MUST_BE_AN_EXACT_SCANNER_SUPPLIED
            )
        row["configuration"] = configuration
        tool = java_wrapper(manifest.parent, self.repo_root, "gradlew") or resolve_tool(
            "gradle", self.which
        )
        if not tool:
            raise ValueError(
                engine_module._RAISE_GRADLE_WRAPPER_AND_GRADLE_ARE_UNAVAILABLE_DEPENDENCY_TREE
            )
        scoped_inspection = None
        inspections = (configuration, None)
        if configurations:
            inspections = (
                (configurations[0], None)
                if len(configurations) == 1 and ":" not in configurations[0]
                else (None,)
            )
        if alignment:
            inspections = (None,)
        for scope in inspections:
            if scope is None and not configurations and not alignment:
                scoped_inspection = deepcopy(row)
                self._progress(
                    finding["id"],
                    f"{finding['component']} is absent from {configuration}; inspecting the project's other Gradle configurations",
                )
            parsed, row = self._gradle_dependency_report(
                manifest, tool, scope, finding["id"]
            )
            if scoped_inspection is not None:
                row["initial_inspection"] = scoped_inspection
            if row["status"] == "FAILED":
                raise ValueError(row["detail"])
            for member, target in (alignment or {}).items():
                versions = {
                    version
                    for selected in parsed.versions.get(member, {}).values()
                    for version in selected
                }
                unresolved = member in parsed.unresolved
                if unresolved or versions - {target}:
                    raise ValueError(
                        engine_module._GRADLE_ALIGNMENT_MISMATCH.format(
                            package=member,
                            target=target,
                            versions=sorted(versions),
                            unresolved=unresolved,
                        )
                    )
            if configurations:
                parsed = replace(
                    parsed,
                    versions={
                        coordinate: {
                            name: versions
                            for name, versions in scopes.items()
                            if name in configurations
                        }
                        for coordinate, scopes in parsed.versions.items()
                    },
                )
            hit = gradle_report_package(
                self.repo_root,
                manifest,
                finding["component"],
                parsed,
                hinted=finding.get("installedVersion"),
            )
            if hit:
                row.update(
                    status="RESOLVED",
                    version=hit.version,
                    configuration_versions=hit.configuration_versions,
                )
                finding["dependencyResolution"] = row
                return hit
        row["detail"] = (
            f"Update selection blocked for {finding['component']}: the dependency was not found "
            f"in '{configuration}' or the owning project's all-configuration dependency report. "
            "This does not mean the requested fixed version is unavailable or incompatible. "
            "Next: inspect the scanner's artifact, other subprojects or the buildscript classpath "
            "to locate the reported vulnerable version. No update was applied. "
            "A resolution override changes an existing dependency; it does not add a missing module "
            "or prove remediation when the dependency is absent. This does not establish a false positive."
        )
        finding["dependencyResolution"] = row
        return None
    except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
        row.update(status="FAILED", detail=str(exc))
        engine_module.logger.warning(
            engine_module._LOG_GRADLE_INSPECTION_FAILED, exc, exc_info=True
        )
        finding["dependencyResolution"] = row
        return None


_MANAGER_GRADLE = "gradle"
_MANAGER_MAVEN = "maven"
_MANAGER_PNPM = "pnpm"
_STRATEGY_OVERRIDE = "override"


def resolve_package(self, name: str, finding: dict, files: list, **kwargs):
    """Resolve one package with the named ecosystem resolver."""
    return _RESOLVERS[name](self, finding, files, **kwargs)


def check_resolved_target(self, finding: dict, plan: dict) -> dict | None:
    """Return the build's exact-target check, or None when this plan has none."""
    name = _target_check_name(plan)
    if name is None:
        return None
    return _TARGET_CHECKS[name](self, finding, plan)


def _target_check_name(plan: dict) -> str | None:
    """Choose the check already used for this manager and strategy string."""
    package = str(plan.get("package") or "")
    if plan.get("manager") == _MANAGER_GRADLE and ":" in package:
        return _MANAGER_GRADLE
    if (
        plan.get("manager") == _MANAGER_PNPM
        and plan.get("strategy") == _STRATEGY_OVERRIDE
    ):
        return _STRATEGY_OVERRIDE
    return None


_RESOLVERS = {
    _MANAGER_MAVEN: _resolve_maven_package,
    _MANAGER_GRADLE: _resolve_gradle_package,
}
_TARGET_CHECKS = {
    _MANAGER_GRADLE: _gradle_target_check,
    _STRATEGY_OVERRIDE: _pnpm_target_check,
}


def container_package_review(
    self,
    finding: dict,
    evidence: list[str],
    category: str,
    component: str | None,
    hit: object,
    installed: str | None,
    looked_up: object,
    operating_system: str,
):
    """Return a container package change when the CNA record leaves that package open."""
    from gitlab_security_mcp import engine as engine_module

    cna_warning = engine_module._CONTAINER_CNA_WARNINGS.get(looked_up.cna_status)
    if (
        category == engine_module._CONTAINER_SCANNING_CATEGORY
        and operating_system
        and (finding.get("location") or {}).get("image")
        and component
        and hit is None
        and cna_warning
        and looked_up.affected is not False
    ):
        target = lowest_fixed(
            installed,
            finding.get("fixedVersions")
            or parse_fixed_versions(finding.get("solution")),
        )
        reason = f"{cna_warning} {engine_module._CONTAINER_PACKAGE_INSTRUCTIONS}"
        return (
            "CHANGE_REQUIRED",
            reason,
            [*evidence, reason],
            {
                "strategy": engine_module._CONTAINER_PACKAGE_STRATEGY,
                "ecosystem": engine_module._CONTAINER_PACKAGE_ECOSYSTEM,
                "package": component,
                "installed": installed,
                "target": target,
                "files": [],
                "description": reason,
            },
            None,
        )
    return None


def review_container_package(
    self,
    finding: dict,
    evidence: list[str],
    category: str,
    component: str | None,
    hit: object,
    installed: str | None,
    looked_up: object,
    operating_system: str,
):
    """Run the container resolver named by the stored container strategy."""
    from gitlab_security_mcp import engine as engine_module

    strategies = {
        engine_module._CONTAINER_PACKAGE_STRATEGY: container_package_review,
    }
    review = strategies[engine_module._CONTAINER_PACKAGE_STRATEGY]
    return review(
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
