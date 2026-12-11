"""Find installed packages and apply the smallest manifest edit."""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from io import StringIO
from pathlib import Path
from xml.etree.ElementTree import Element, ParseError

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap
from ruamel.yaml.error import YAMLError
from ruamel.yaml.tokens import CommentToken

from gitlab_security_mcp.dependencies.versions import (
    bump_npm_spec,
    parse_version,
    range_allows,
)
from gitlab_security_mcp.util import (
    atomic_write_text,
    json_object,
    parse_xml,
    resolve_inside,
)

logger = logging.getLogger("gitlab_security_mcp")
_LOG_TOML_PLUGIN_CATALOG = "Could not read Gradle plugin catalog %s: %s"
# ruamel.yaml keeps a key's end-of-line comment and following blank lines here.
_YAML_POST_VALUE_COMMENT = 2
_PNPM_YAML_MAPPING_INDENT = 2
_YAML_NEWLINE = "\n"
_YAML_CARRIAGE_RETURN = "\r"

_RAISE_UNRECOGNIZED_GITHUB_VERSIONS_MD_PINS_TABLE_MANUAL_POLICY = (
    "Unrecognized .github/versions.md pins table; manual policy mapping is required"
)
_RAISE_UNKNOWN_JAVA_BUILD_MANAGER = "Unknown Java build manager: {}"
_RAISE_MAVEN_REACTOR_MODULES_CONTAIN_A_CYCLE = "Maven reactor modules contain a cycle"
_RAISE_JAVA_PROJECT_MUST_STAY_INSIDE_THE_REPOSITORY = (
    "Java project must stay inside the repository"
)
_RAISE_PNPM_OVERRIDES_MUST_BE_A_JSON_OBJECT = "{}: pnpm overrides must be a JSON object"
_RAISE_GRADLE_DID_NOT_RESOLVE_A_CONCRETE_VERSION_OF = (
    "Gradle did not resolve a concrete version of {}"
)
_RAISE_GRADLE_SELECTED_CONFLICTING_VERSIONS_OF_WITHIN_A_CONFIGURATION = (
    "Gradle selected conflicting versions of {} within a configuration"
)
_RAISE_GRADLE_SELECTED_MULTIPLE_CONFIGURATION_VERSIONS_OF_SCANNER_VERSION = "Gradle selected multiple configuration versions of {}; scanner version {} was not observed"
_RAISE_VERSIONS_AND_LIBRARIES_MUST_BE_TOML_TABLES = (
    "{}: versions and libraries must be TOML tables"
)
_RAISE_REFUSING_TO_WRITE_OUTSIDE_THE_REPOSITORY = (
    "Refusing to write outside the repository: {}"
)
_RAISE_A_JAVA_OVERRIDE_REQUIRES_AN_EXACT_GROUP_ARTIFACT = (
    "A Java override requires an exact group:artifact coordinate"
)
_RAISE_JAVA_OVERRIDES_REQUIRE_A_BUILD_GRADLE_BUILD_GRADLE = (
    "Java overrides require a build.gradle, build.gradle.kts or pom.xml"
)
_RAISE_PROFILE_SPECIFIC_OR_PREFIXED_MAVEN_DEPENDENCY_MANAGEMENT_REQUIRES = (
    "Profile-specific or prefixed Maven dependency management requires review"
)
_RAISE_DUPLICATE_GRADLE_VERSION_PROPERTIES_REQUIRE_REVIEW = (
    "Duplicate Gradle version properties require review"
)
_RAISE_DUPLICATE_CENTRAL_VERSION_POLICY_ROWS_REQUIRE_REVIEW = (
    "Duplicate central version-policy rows require review"
)
_RAISE_JAVA_BUILD_DISCOVERY_WAS_TRUNCATED_MANUAL_REVIEW_IS = (
    "Java build discovery was truncated; manual review is required"
)
_RAISE_MUST_BE_A_JSON_OBJECT = "{}: {} must be a JSON object"
_RAISE_COULD_NOT_PARSE = "Could not parse {}"
_RAISE_AMBIGUOUS_EXISTING_GRADLE_SECURITY_PROPERTY_REQUIRES_REVIEW_IT = "Ambiguous/existing Gradle security property requires review; it will not be overwritten"
_RAISE_MAVEN_PROJECT_CLOSING_ELEMENT_IS_MISSING_OR_AMBIGUOUS = (
    "Maven project closing element is missing or ambiguous"
)
_RAISE_REPOSITORY_VERSION_POLICY_REQUIRES_AN_EXPLICIT_PROPERTY_CATALOG = "Repository version policy requires an explicit property/catalog mapping; do not guess a new literal version pin"
_RAISE_REFERENCED_GRADLE_VERSION_PROPERTY_WAS_NOT_FOUND_NO = (
    "Referenced Gradle version property was not found; no replacement was guessed"
)
_RAISE_PNPM_WORKSPACE_YAML_MUST_CONTAIN_A_MAPPING = (
    "pnpm-workspace.yaml must contain a mapping"
)
_RAISE_PNPM_WORKSPACE_OVERRIDES_MUST_CONTAIN_A_MAPPING = (
    "pnpm workspace overrides must contain a mapping"
)
_RAISE_LEGACY_PNPM_OVERRIDES_MUST_CONTAIN_A_MAPPING = (
    "Legacy pnpm overrides must contain a mapping"
)
_RAISE_COULD_NOT_PARSE_PNPM_WORKSPACE_YAML_SAFELY = (
    "Could not parse pnpm-workspace.yaml safely"
)
_RAISE_EXISTING_MANAGED_COORDINATE_REQUIRES_ITS_OWN_VERSION_PROPERTY = (
    "Existing managed coordinate requires its own version/property update"
)
_RAISE_CENTRAL_VERSION_POLICY_REQUIRES_AN_EXPLICIT_CATALOG_VERSION = (
    "Central version policy requires an explicit catalog version.ref"
)
_RAISE_MAVEN_MODULE_MUST_STAY_INSIDE_THE_REPOSITORY = (
    "Maven module must stay inside the repository"
)
_RAISE_CONFLICTING_LEGACY_WORKSPACE_PNPM_OVERRIDES_REQUIRE_REVIEW = (
    "Conflicting legacy/workspace pnpm overrides require review"
)
_RAISE_PNPM_SCOPE_REQUIRES_INSTALLED_VERSION = (
    "A pnpm override requires a known installed version to select a major scope."
)
_RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW = (
    "Existing pnpm overrides for {} cannot be safely scoped or updated automatically; "
    "review their selectors, comments, and affected consumers."
)
_RAISE_PNPM_OVERRIDE_PLAN_CHANGED = (
    "The reviewed pnpm override selectors or their existing values changed; "
    "select and approve the update again."
)
_RAISE_PNPM_LOCKFILE_OVERRIDE_MISMATCH = (
    "pnpm-lock.yaml does not record every approved override at the target version."
)
_RAISE_PNPM_LOCKFILE_DOCUMENTS = (
    "pnpm-lock.yaml must contain one workspace document, optionally preceded "
    "by a pnpm boot document with the same lockfile version."
)
_PNPM_BOOT_DEPENDENCY_KEYS = ("configDependencies", "packageManagerDependencies")
_RAISE_PNPM_LOCKFILE_TARGET_MISSING = (
    "pnpm-lock.yaml does not contain the approved {} version {}."
)
_RAISE_PNPM_LOCKFILE_INSTALLED_REMAINS = (
    "pnpm-lock.yaml still contains the reported {} version {}; "
    "the scoped override did not establish that the finding was resolved."
)
_RAISE_PNPM_FLOW_OVERRIDE_REVIEW = "Flow-style pnpm overrides require manual review to avoid reformatting the workspace."
_PNPM_FLOW_OVERRIDES = re.compile(r"""^(['"]?)overrides\1\s*:\s*\{""", re.MULTILINE)
_PNPM_REPLACEABLE_VERSION = re.compile(r"[~^]?\d+\.\d+\.\d+")
_PNPM_MAJOR_SELECTOR_SUFFIX = r"@\^?(\d+)"
_PNPM_BOUNDED_OVERRIDE_RANGE = re.compile(r"(?:>=\d+\.\d+\.\d+ )?<\d+\.\d+\.\d+")
_PNPM_EXACT_OVERRIDE_RANGE = re.compile(r"\d+\.\d+\.\d+")
_RAISE_PNPM_WORKSPACE_REFLOW = "The pnpm workspace edit would reformat unrelated content; manual review is required."
_OLD_PNPM_SECURITY_OVERRIDE_COMMENT = (
    "Security update; verify affected callers and release-age policy."
)
_PINNED_VERSION_NOTE = "Pinned to {}."
_PIN_PUBLICATION_CLAIM = re.compile(
    r"\b(?:was published|published at|minimumReleaseAge)\b", re.IGNORECASE
)
_PIN_PUBLICATION_CONTINUATION = re.compile(r"^[ \t]*\d{4}-\d{2}-\d{2}T")
_RAISE_A_GRADLE_RESOLUTION_OVERRIDE_REQUIRES_EXACT_CONFIGURATION_NAMES = (
    "A Gradle resolution override requires exact configuration names"
)

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    ".pnpm-store",
    ".angular",
    ".gradle",
    "bin",
    "obj",
    "target",
    "dist",
    "build",
    ".security-mcp",
    "__pycache__",
}
MAX_FILES = 5000
_MAX_GRADLE_WARNING_LENGTH = 500
_GRADLE_DEPRECATION_SUMMARY = "Deprecated Gradle features were used"
_GRADLE_DEPRECATION_DETAILS = (
    "This is scheduled to be removed in Gradle ",
    "This will fail with an error in Gradle ",
)
DEPENDENCY_SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)


@dataclass
class PackageHit:
    """Describe a located package and its manifest or lockfile evidence."""

    ecosystem: str
    manager: str
    name: str
    version: str | None
    spec: str | None
    manifest: str | None
    lockfile: str | None
    direct: bool | None
    search_truncated: bool = False
    override_manifest: str | None = None
    configuration_versions: dict[str, list[str]] | None = None


@dataclass
class GradleReport:
    """Index selected coordinates by project/configuration without retaining raw output."""

    versions: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    unresolved: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)


@dataclass
class StackInfo:
    """Describe detected build stacks, frameworks, and configuration files."""

    node: bool = False
    node_manager: str | None = None
    dotnet: bool = False
    target_frameworks: list[str] | None = None
    java: bool = False
    java_build: str | None = None
    java_builds: list[str] | None = None
    nginx_configs: list[str] | None = None
    dockerfiles: list[str] | None = None
    lockfiles: dict[str, str] | None = None


def _rel(root: Path, path: Path) -> str:
    """Return normalized relative paths after resolving repository files."""
    return path.resolve().relative_to(root.resolve()).as_posix()


def iter_files(
    root: Path,
    *,
    excluded_dirs: set[str] | None = None,
    excluded_paths: set[Path] | None = None,
    unbounded: bool = False,
) -> tuple[list[Path], bool]:
    """Walk the repo, pruning dependency and build directories in place.

    ``os.walk`` is used so ``node_modules`` is not descended into. A recursive
    glob would still open every file under those trees before filtering.
    Raise OSError on unreadable directories rather than proving absence
    from an incomplete walk.
    """

    def fail_walk(error: OSError) -> None:
        """Propagate filesystem errors into the caller's evidence boundary."""
        raise error

    omitted_paths = {path.resolve() for path in excluded_paths or ()}

    def omitted(path: Path) -> bool:
        """Prune exact project output paths without hiding same-named siblings."""
        return bool(omitted_paths) and any(
            path.resolve().is_relative_to(parent) for parent in omitted_paths
        )

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=fail_walk):
        dirnames[:] = [
            name
            for name in dirnames
            if name not in SKIP_DIRS
            and name.lower() not in (excluded_dirs or set())
            and not omitted(Path(dirpath) / name)
        ]
        for filename in filenames:
            path = Path(dirpath) / filename
            if omitted(path):
                continue
            # A symlink can sit inside the tree and point outside it.
            if path.is_symlink() and resolve_inside(root, path) is None:
                continue
            found.append(path)
            if not unbounded and len(found) > MAX_FILES:
                return found, True
    return found, False


def detect_stack(root: Path, files: list[Path] | None = None) -> StackInfo:
    """Detect Node, .NET, Java, NGINX, and Docker files from one file list."""
    if files is None:
        files, _truncated = iter_files(root)
    info = StackInfo(
        target_frameworks=[],
        nginx_configs=[],
        dockerfiles=[],
        lockfiles={},
        java_builds=[],
    )
    for path in files:
        name = path.name.lower()
        rel = _rel(root, path)
        if name == "package.json":
            info.node = True
        elif name == "pnpm-lock.yaml":
            info.lockfiles["pnpm"] = rel
        elif name == "yarn.lock":
            info.lockfiles["yarn"] = rel
        elif name == "package-lock.json":
            info.lockfiles["npm"] = rel
        elif name == "packages.lock.json" or name.endswith(
            (".csproj", ".fsproj", ".vbproj", ".sln", ".slnx")
        ):
            info.dotnet = True
            if name.endswith((".csproj", ".fsproj", ".vbproj")):
                info.target_frameworks.extend(
                    _target_frameworks(
                        path.read_text(encoding="utf-8", errors="replace")
                    )
                )
        elif name == "pom.xml":
            info.java = True
            if "maven" not in info.java_builds:
                info.java_builds.append("maven")
        elif name in {
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "libs.versions.toml",
        }:
            info.java = True
            if "gradle" not in info.java_builds:
                info.java_builds.append("gradle")
        elif name == "nginx.conf" or name.endswith(".nginx"):
            info.nginx_configs.append(rel)
        elif name == "dockerfile" or name.endswith(".dockerfile"):
            info.dockerfiles.append(rel)
    if info.node:
        package_json = _read_json(root / "package.json") or {}
        declared = str(package_json.get("packageManager") or "")
        if declared.startswith("pnpm") or "pnpm" in info.lockfiles:
            info.node_manager = "pnpm"
        elif declared.startswith("yarn") or (
            "yarn" in info.lockfiles and "npm" not in info.lockfiles
        ):
            info.node_manager = "yarn"
        else:
            info.node_manager = "npm"
    if info.java_builds:
        # A Gradle file used to hide a Maven build. Keep the last tool as the
        # single-build label and retain every detected build for validation.
        info.java_build = info.java_builds[-1]
    return info


def java_build_roots(
    root: Path, manager: str, files: list[Path] | None = None
) -> list[Path]:
    """Find independent Java builds without repeating declared reactor modules."""
    if files is None:
        files, truncated = iter_files(root)
        if truncated:
            raise ValueError(_RAISE_JAVA_BUILD_DISCOVERY_WAS_TRUNCATED_MANUAL_REVIEW_IS)
    if manager == "gradle":
        settings = {
            path.parent
            for path in files
            if path.name in {"settings.gradle", "settings.gradle.kts"}
        }
        directories = (
            settings
            | {
                path.parent
                for path in files
                if path.name in {"build.gradle", "build.gradle.kts"}
            }
            | {
                path.parent.parent if path.parent.name == "gradle" else path.parent
                for path in files
                if path.name == "libs.versions.toml"
            }
        )
        return sorted(
            {
                next(
                    (
                        parent
                        for parent in (directory, *directory.parents)
                        if parent in settings
                    ),
                    directory,
                )
                for directory in directories
            }
        )
    if manager != "maven":
        raise ValueError(_RAISE_UNKNOWN_JAVA_BUILD_MANAGER.format(manager))
    poms = {path.resolve() for path in files if path.name == "pom.xml"}
    included = set()
    members: dict[Path, set[Path]] = {}
    for path in poms:
        members[path] = set()
        try:
            project = parse_xml(path.read_bytes())
        except ParseError as exc:
            raise ValueError(_RAISE_COULD_NOT_PARSE.format(path)) from exc
        for modules in project:
            if _local(modules.tag) != "modules":
                continue
            for module in modules:
                if _local(module.tag) != "module" or not module.text:
                    continue
                directory = resolve_inside(root, path.parent / module.text.strip())
                if directory is None:
                    raise ValueError(
                        _RAISE_MAVEN_MODULE_MUST_STAY_INSIDE_THE_REPOSITORY
                    )
                pom = (
                    directory if directory.name == "pom.xml" else directory / "pom.xml"
                )
                if pom in poms:
                    included.add(pom)
                    members[path].add(pom)
    roots = sorted(path.parent for path in poms - included)
    pending = list(poms - included)
    visited = set()
    while pending:
        path = pending.pop()
        if path not in visited:
            visited.add(path)
            pending.extend(members[path] - visited)
    if poms - visited:
        raise ValueError(_RAISE_MAVEN_REACTOR_MODULES_CONTAIN_A_CYCLE)
    return roots


def java_project_root(
    root: Path, manifest: str | Path, manager: str, files: list[Path] | None = None
) -> Path:
    """Resolve a manifest or catalog to its owning Java build."""
    path = resolve_inside(root, manifest)
    if path is None:
        raise ValueError(_RAISE_JAVA_PROJECT_MUST_STAY_INSIDE_THE_REPOSITORY)
    candidates = [
        directory
        for directory in java_build_roots(root, manager, files)
        if path.is_relative_to(directory)
    ]
    if candidates:
        return max(candidates, key=lambda directory: len(directory.parts))
    if path.name == "libs.versions.toml" and path.parent.name == "gradle":
        return path.parent.parent
    return path.parent


def is_modern_yarn(root: Path) -> bool:
    """Distinguish Yarn Berry from Classic using declared or lockfile metadata."""
    declared = (_read_json(root / "package.json") or {}).get("packageManager", "")
    match = re.match(r"yarn@(\d+)(?:\.|$)", str(declared))
    if match:
        return int(match.group(1)) >= 2
    lock = root / "yarn.lock"
    return lock.exists() and bool(
        re.search(r"^__metadata:", lock.read_text(encoding="utf-8"), re.MULTILINE)
    )


def _target_frameworks(text: str) -> list[str]:
    """Split single or multitarget .NET framework declarations."""
    values = re.findall(
        r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", text, flags=re.IGNORECASE
    )
    return [
        framework.strip()
        for value in values
        for framework in value.split(";")
        if framework.strip()
    ]


def _read_json(path: Path) -> dict | None:
    """Read object-shaped metadata, returning None only for absent files.

    Validate known dependency and manager mappings. Read, decoding, and
    shape errors propagate so callers cannot infer safe package absence.
    """
    if not path.exists():
        return None
    data = json_object(path.read_text(encoding="utf-8"))
    for key in (
        *DEPENDENCY_SECTIONS,
        "packages",
        "scripts",
        "pnpm",
        "overrides",
        "resolutions",
    ):
        if key in data and not isinstance(data[key], dict):
            raise ValueError(_RAISE_MUST_BE_A_JSON_OBJECT.format(path, key))
    pnpm = data.get("pnpm", {})
    if "overrides" in pnpm and not isinstance(pnpm["overrides"], dict):
        raise ValueError(_RAISE_PNPM_OVERRIDES_MUST_BE_A_JSON_OBJECT.format(path))
    return data


def _package_json_spec(data: dict, name: str) -> tuple[str | None, bool]:
    """Find a string dependency spec and report whether it is direct."""
    for section in DEPENDENCY_SECTIONS:
        specs = data.get(section) or {}
        if isinstance(specs, dict) and name in specs and isinstance(specs[name], str):
            return specs[name], True
    return None, False


def _npm_lock_versions(data: dict, name: str) -> list[str]:
    """Read resolved versions from current and legacy npm lock layouts."""
    versions: list[str] = []
    packages = data.get("packages") or {}
    needle = f"node_modules/{name}"
    for key, meta in packages.items():
        if not isinstance(meta, dict):
            continue
        if key == needle or key.endswith("/" + needle):
            version = meta.get("version")
            if isinstance(version, str):
                versions.append(version)
    legacy = (data.get("dependencies") or {}).get(name) or {}
    if isinstance(legacy, dict) and isinstance(legacy.get("version"), str):
        versions.append(legacy["version"])
    return versions


def _yarn_versions(text: str, name: str) -> list[str]:
    # Yarn 1 keys may be quoted ("a@^1", "a@^1.2":) and Yarn 2+ writes
    # "version: 1.2.3" without quotes.
    pattern = re.compile(
        rf"^\"?{re.escape(name)}@[^\n]*:\r?\n(?:[ \t].*\r?\n)*?[ \t]+version:? \"?([^\"\s]+)\"?",
        re.MULTILINE,
    )
    return pattern.findall(text)


def _pnpm_versions(text: str, name: str) -> list[str]:
    # pnpm 6-8 keys look like "  /lodash@4.17.20:" and pnpm 9 like
    # "  lodash@4.17.20:". Anchoring on indentation keeps "@scope/lodash"
    # from matching "lodash".
    pattern = re.compile(
        rf"^[ \t]*['\"]?/?{re.escape(name)}@([0-9][^:\s'\"(]*)",
        re.MULTILINE,
    )
    return pattern.findall(text)


def _prefer(versions: list[str], hinted: str | None) -> str | None:
    """Prefer a matching scanner hint, otherwise the lowest parsed version."""
    if hinted and hinted in versions:
        return hinted
    parsed = [(parse_version(item), item) for item in versions]
    usable = [(version, raw) for version, raw in parsed if version is not None]
    if not usable:
        return versions[0] if versions else None
    usable.sort(key=lambda item: item[0])
    return usable[0][1]


def locate_npm(
    root: Path, name: str, hinted: str | None, files: list[Path]
) -> PackageHit | None:
    """Locate Node dependencies within each manifest/lockfile component."""
    components = sorted(
        {
            path.parent
            for path in files
            if path.name
            in {"package.json", "pnpm-lock.yaml", "yarn.lock", "package-lock.json"}
        }
    )
    hits = []
    for component in components:
        component_files = [path for path in files if path.parent == component]
        hit = _locate_npm_component(component, name, hinted, component_files)
        if hit is None:
            continue
        if hit.manifest:
            hit.manifest = _rel(root, component / hit.manifest)
        if hit.lockfile:
            hit.lockfile = _rel(root, component / hit.lockfile)
        if hit.override_manifest:
            hit.override_manifest = _rel(root, component / hit.override_manifest)
        hits.append(hit)
    for hit in hits:
        if not hit.direct or hit.lockfile or not hit.manifest:
            continue
        owners = [
            candidate
            for candidate in hits
            if candidate.lockfile
            and Path(hit.manifest).parent.is_relative_to(
                Path(candidate.lockfile).parent
            )
        ]
        if owners:
            owner = max(
                owners, key=lambda candidate: len(Path(candidate.lockfile).parts)
            )
            hit.lockfile = owner.lockfile
            hit.version = owner.version
            hit.manager = owner.manager
            hit.override_manifest = owner.override_manifest
    if hinted:
        matched = [hit for hit in hits if hit.version == hinted]
        if matched:
            return next((hit for hit in matched if hit.direct), matched[0])
    return next((hit for hit in hits if hit.direct), hits[0] if hits else None)


def _locate_npm_component(
    root: Path, name: str, hinted: str | None, files: list[Path]
) -> PackageHit | None:
    """Keep dependency specifications and lock evidence in one component."""
    manifests = [path for path in files if path.name == "package.json"]
    spec = None
    manifest = "package.json" if manifests else None
    direct = False
    for path in manifests:
        data = _read_json(path)
        if not data:
            continue
        found, is_direct = _package_json_spec(data, name)
        if is_direct:
            spec = found
            manifest = _rel(root, path)
            direct = True
            break
    lock_versions: list[str] = []
    lock_rel = None
    manager = detect_stack(root, files).node_manager
    if manager is None:
        manager = (
            "pnpm"
            if (root / "pnpm-lock.yaml").is_file()
            else "yarn"
            if (root / "yarn.lock").is_file()
            else "npm"
        )
    if manager == "pnpm":
        lock = root / "pnpm-lock.yaml"
        if lock.exists():
            lock_versions = _pnpm_versions(
                lock.read_text(encoding="utf-8", errors="replace"), name
            )
            lock_rel = "pnpm-lock.yaml"
    elif manager == "yarn":
        lock = root / "yarn.lock"
        if lock.exists():
            lock_versions = _yarn_versions(
                lock.read_text(encoding="utf-8", errors="replace"), name
            )
            lock_rel = "yarn.lock"
    else:
        lock = root / "package-lock.json"
        data = _read_json(lock)
        if data:
            lock_versions = _npm_lock_versions(data, name)
            lock_rel = "package-lock.json"
    if not direct and not lock_versions:
        return None
    return PackageHit(
        ecosystem="npm",
        manager=manager,
        name=name,
        version=_prefer(lock_versions, hinted)
        or (spec if spec and parse_version(spec) else None),
        spec=spec,
        manifest=manifest,
        lockfile=lock_rel,
        direct=direct,
        override_manifest="pnpm-workspace.yaml" if manager == "pnpm" else None,
    )


def _local(tag: str) -> str:
    """Strip an XML namespace so Maven tags can be compared by local name."""
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _pom_dependencies(path: Path) -> list[dict[str, str]]:
    """Read Maven dependency fields; reject malformed XML as unreadable."""
    try:
        root = parse_xml(path.read_bytes())
    except ParseError as exc:
        raise ValueError(_RAISE_COULD_NOT_PARSE.format(path)) from exc
    found: list[dict[str, str]] = []
    for node in root.iter():
        if _local(node.tag) != "dependency":
            continue
        item: dict[str, str] = {}
        for child in list(node):
            item[_local(child.tag)] = (child.text or "").strip()
        if item.get("artifactId"):
            found.append(item)
    return found


def _pom_properties(path: Path) -> dict[str, str]:
    """Read local Maven properties used to resolve dependency versions."""
    try:
        root = parse_xml(path.read_bytes())
    except ParseError as exc:
        raise ValueError(_RAISE_COULD_NOT_PARSE.format(path)) from exc
    props: dict[str, str] = {}
    for node in root.iter():
        if _local(node.tag) != "properties":
            continue
        for child in list(node):
            props[_local(child.tag)] = (child.text or "").strip()
    return props


def locate_maven(
    root: Path, name: str, hinted: str | None, files: list[Path]
) -> PackageHit | None:
    """Locate a Maven dependency, resolving version properties when available."""
    group, artifact = _split_maven_name(name)
    for path in files:
        if path.name != "pom.xml":
            continue
        for dep in _pom_dependencies(path):
            if dep.get("artifactId") != artifact:
                continue
            if group and dep.get("groupId") and dep.get("groupId") != group:
                continue
            version = dep.get("version")
            prop = None
            if version and version.startswith("${") and version.endswith("}"):
                prop = version[2:-1]
                version = _pom_properties(path).get(prop)
            coordinate = f"{dep.get('groupId', group or '')}:{dep.get('artifactId')}"
            return PackageHit(
                ecosystem="Maven",
                manager="maven",
                name=coordinate.strip(":"),
                version=version or hinted,
                spec=version,
                manifest=_rel(root, path),
                lockfile=None,
                direct=True,
            )
    return None


def _split_maven_name(name: str) -> tuple[str | None, str | None]:
    """Separate group and artifact when a full Maven coordinate is present."""
    if ":" in name:
        group, artifact = name.split(":", 1)
        return group, artifact
    if name.count("/") == 1 and not name.startswith("@"):
        group, artifact = name.split("/", 1)
        if group and artifact:
            return group, artifact
    return None, name


def locate_gradle(root: Path, name: str, files: list[Path]) -> PackageHit | None:
    """Locate a Gradle coordinate in build files or a version catalog."""
    group, artifact = _split_maven_name(name)
    coordinate = f"{group}:{artifact}" if group else None
    patterns = []
    if coordinate:
        patterns.append(
            re.compile(rf"""['\"]{re.escape(coordinate)}:([^'\"\s]+)['\"]""")
        )
    for path in files:
        if path.name not in {"build.gradle", "build.gradle.kts"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                return PackageHit(
                    ecosystem="Maven",
                    manager="gradle",
                    name=coordinate or name,
                    version=match.group(1),
                    spec=match.group(1),
                    manifest=_rel(root, path),
                    lockfile=None,
                    direct=True,
                )
        mapped = _gradle_map_version(text, coordinate or "")
        if mapped:
            return PackageHit(
                ecosystem="Maven",
                manager="gradle",
                name=coordinate or name,
                version=mapped,
                spec=mapped,
                manifest=_rel(root, path),
                lockfile=None,
                direct=True,
            )
        if not coordinate:
            plugin_version = _plugin_version(text, name)
            if plugin_version:
                return _gradle_hit(root, path, name, plugin_version)
    if coordinate:
        for path in files:
            if path.name != "libs.versions.toml":
                continue
            hit = _toml_library_version(path, coordinate)
            if hit:
                return PackageHit(
                    ecosystem="Maven",
                    manager="gradle",
                    name=coordinate,
                    version=hit[0],
                    spec=hit[0],
                    manifest=_rel(root, path),
                    lockfile=None,
                    direct=True,
                )
    if not coordinate:
        for path in files:
            if path.name not in {"settings.gradle", "settings.gradle.kts"}:
                continue
            plugin_version = _plugin_version(
                path.read_text(encoding="utf-8", errors="replace"), name
            )
            if plugin_version:
                return _gradle_hit(root, path, name, plugin_version)
        for path in files:
            if path.name != "libs.versions.toml":
                continue
            hit = _toml_plugin_version(path, name)
            if hit:
                return _gradle_hit(root, path, name, hit[0])
    return None


def _gradle_hit(root: Path, path: Path, name: str, version: str) -> PackageHit:
    """Return a direct Gradle hit for one coordinate or plugin id."""
    return PackageHit(
        ecosystem="Maven",
        manager="gradle",
        name=name,
        version=version,
        spec=version,
        manifest=_rel(root, path),
        lockfile=None,
        direct=True,
    )


def gradle_deprecation_warnings(output: str) -> list[str]:
    """Keep distinct Gradle summary or inline deprecation messages."""
    return list(
        dict.fromkeys(
            line.strip()[:_MAX_GRADLE_WARNING_LENGTH]
            for line in output.splitlines()
            if line.startswith(_GRADLE_DEPRECATION_SUMMARY)
            or any(detail in line for detail in _GRADLE_DEPRECATION_DETAILS)
        )
    )


def parse_gradle_report(report: str) -> GradleReport:
    """Index actual selections once, preserving independent Gradle classpaths."""
    parsed = GradleReport(warnings=gradle_deprecation_warnings(report))
    task = re.compile(r"^> Task ((?::[\w.-]+)*):dependencies(?:\s|$)")
    header = re.compile(r"^([A-Za-z][\w.-]*)(?: - .*)?(?: \(n\))?$")
    dependency = re.compile(r"^[ |+\\-]+([^:\s]+:[^:\s]+)(?::|\s+->\s+)(.+)$")
    arrow = re.compile(r"\s+->\s+")
    project, configuration, resolvable = "", "unscoped", True
    for line in report.splitlines():
        if match := task.match(line):
            project, configuration, resolvable = match.group(1), "unscoped", True
            continue
        if match := header.fullmatch(line):
            configuration, resolvable = match.group(1), not line.endswith("(n)")
            continue
        match = dependency.match(line)
        if match is None or not resolvable:
            continue
        coordinate, selection = match.groups()
        if "(c)" in selection or "(n)" in selection:
            continue
        version = arrow.split(selection, maxsplit=1)[-1].split()[0]
        if "FAILED" in selection or parse_version(version) is None:
            parsed.unresolved.add(coordinate)
            continue
        scope = f"{project}:{configuration}" if project else configuration
        parsed.versions.setdefault(coordinate, {}).setdefault(scope, set()).add(version)
    return parsed


def gradle_report_package(
    root: Path,
    manifest: Path,
    name: str,
    report: str | GradleReport,
    *,
    hinted: str | None = None,
) -> PackageHit | None:
    """Match observed scanner versions without merging independent classpaths."""
    group, artifact = _split_maven_name(name)
    if not group or not artifact:
        return None
    coordinate = f"{group}:{artifact}"
    parsed = parse_gradle_report(report) if isinstance(report, str) else report
    if coordinate in parsed.unresolved:
        raise ValueError(
            _RAISE_GRADLE_DID_NOT_RESOLVE_A_CONCRETE_VERSION_OF.format(coordinate)
        )
    configurations = parsed.versions.get(coordinate) or {}
    if any(len(versions) > 1 for versions in configurations.values()):
        raise ValueError(
            _RAISE_GRADLE_SELECTED_CONFLICTING_VERSIONS_OF_WITHIN_A_CONFIGURATION.format(
                coordinate
            )
        )
    versions = {version for selected in configurations.values() for version in selected}
    if not configurations:
        return None
    if len(versions) > 1 and hinted not in versions:
        raise ValueError(
            _RAISE_GRADLE_SELECTED_MULTIPLE_CONFIGURATION_VERSIONS_OF_SCANNER_VERSION.format(
                coordinate, hinted or "unknown"
            )
        )
    version = hinted if hinted in versions else next(iter(versions))
    return PackageHit(
        ecosystem="Maven",
        manager="gradle",
        name=coordinate,
        version=version,
        spec=None,
        manifest=_rel(root, manifest),
        lockfile=None,
        direct=False,
        configuration_versions={
            scope: sorted(selected) for scope, selected in configurations.items()
        },
    )


def _toml_library_version(path: Path, coordinate: str) -> tuple[str, str] | None:
    """Resolve supported inline or referenced Gradle catalog versions."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(_RAISE_COULD_NOT_PARSE.format(path)) from exc
    versions = data.get("versions") or {}
    libraries = data.get("libraries") or {}
    if not isinstance(versions, dict) or not isinstance(libraries, dict):
        raise ValueError(_RAISE_VERSIONS_AND_LIBRARIES_MUST_BE_TOML_TABLES.format(path))
    for library in libraries.values():
        if not isinstance(library, dict):
            continue
        module = library.get("module")
        if module is None and library.get("group") and library.get("name"):
            module = f"{library['group']}:{library['name']}"
        if module != coordinate:
            continue
        if isinstance(library.get("version"), str):
            return library["version"], "inline"
        ref = (
            (library.get("version") or {}).get("ref")
            if isinstance(library.get("version"), dict)
            else None
        )
        if ref and ref in versions:
            return str(versions[ref]), str(ref)
    return None


def _nested_nuget(name: str) -> str:
    r"""Match ``<PackageReference Include="x"><Version>`` inside one element only.

    A plain lazy ``[\s\S]*?`` would run past ``</PackageReference>`` and
    pick up the next package's version.
    """
    return (
        rf'(<PackageReference\s+Include="{re.escape(name)}"\s*>'
        r"(?:(?!</PackageReference>)[\s\S])*?<Version>)([^<]+)(</Version>)"
    )


NUGET_LOCKFILE = "packages.lock.json"
NUGET_PROJECT_SUFFIXES = {".csproj", ".fsproj", ".vbproj"}
NUGET_CENTRAL_MANIFEST = "Directory.Packages.props"
_NUGET_PROJECT_ELEMENT = "Project"
_NUGET_PROJECT_REFERENCE = "ProjectReference"
_NUGET_INCLUDE_ATTRIBUTE = "Include"
_NUGET_REFERENCE_ELEMENT = "PackageReference"
_NUGET_VERSION_ATTRIBUTE = "Version"
_NUGET_VERSION_OVERRIDE_ATTRIBUTE = "VersionOverride"
_NUGET_CENTRAL_PROPERTY = "ManagePackageVersionsCentrally"
_NUGET_AMBIGUOUS_DEPENDENT_LOCK = (
    "Could not identify a unique project for dependent NuGet lockfile {}."
)
_MSBUILD_PROPERTY_GROUP = "PropertyGroup"
_MSBUILD_CONDITION = "Condition"
_MSBUILD_TRUE = "true"
_NUGET_PROJECT_END = re.compile(r"</Project\s*>(?=\s*(?:<!--[\s\S]*?-->\s*)*\Z)")


def locate_nuget(root: Path, name: str, files: list[Path]) -> PackageHit | None:
    """Locate a NuGet reference in project or central package metadata."""
    patterns = _nuget_pin_patterns(name)
    for path in files:
        if (
            path.suffix.lower() not in NUGET_PROJECT_SUFFIXES
            and path.name != NUGET_CENTRAL_MANIFEST
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        match = _active_nuget_pin(text, patterns)
        if match is not None:
            found = match[2].strip()
            lock = path.parent / NUGET_LOCKFILE
            return PackageHit(
                ecosystem="NuGet",
                manager="nuget",
                name=name,
                version=found,
                spec=found,
                manifest=_rel(root, path),
                lockfile=_rel(root, lock) if lock.exists() else None,
                direct=True,
            )
    return None


def nuget_lock_versions(lock: Path, name: str) -> list[tuple[str, str | None]]:
    """Return each matching resolved entry, including unresolved entries."""
    data = _read_json(lock)
    return [
        (dep_name, meta.get("resolved"))
        for deps in ((data or {}).get("dependencies") or {}).values()
        if isinstance(deps, dict)
        for dep_name, meta in deps.items()
        if dep_name.lower() == name.lower() and isinstance(meta, dict)
    ]


def nuget_lock_owner(root: Path, lock: Path) -> Path | None:
    """Identify the sole in-checkout project beside a standard NuGet lockfile."""
    projects = [
        project
        for project in lock.parent.iterdir()
        if project.suffix.lower() in NUGET_PROJECT_SUFFIXES and project.is_file()
    ]
    owner = projects[0] if len(projects) == 1 else None
    return owner if owner is not None and resolve_inside(root, owner) == owner else None


def nuget_dependent_locks(root: Path, owner: Path, files: list[Path]) -> list[str]:
    """Find existing lockfiles of projects that transitively reference the owner."""
    referenced_by: dict[Path, set[Path]] = {}
    for path in files:
        if path.suffix.lower() not in NUGET_PROJECT_SUFFIXES or path.is_symlink():
            continue
        project = resolve_inside(root, path)
        if project is None:
            continue
        try:
            xml = parse_xml(_read(project))
        except ParseError as exc:
            raise ValueError(f"{project}: {exc}") from exc
        for item in xml.iter():
            if item.tag.rsplit("}", 1)[-1] != _NUGET_PROJECT_REFERENCE:
                continue
            include = item.get(_NUGET_INCLUDE_ATTRIBUTE)
            if include:
                reference = resolve_inside(
                    root, project.parent / include.replace("\\", "/")
                )
                if reference is not None:
                    referenced_by.setdefault(reference, set()).add(project)
    pending = [owner]
    seen = {owner}
    locks = []
    while pending:
        for project in sorted(referenced_by.get(pending.pop(), ())):
            if project in seen:
                continue
            seen.add(project)
            pending.append(project)
            lock = project.with_name(NUGET_LOCKFILE)
            if lock.is_file() and resolve_inside(root, lock) == lock:
                if nuget_lock_owner(root, lock) != project:
                    raise ValueError(_NUGET_AMBIGUOUS_DEPENDENT_LOCK.format(lock))
                locks.append(_rel(root, lock))
    return sorted(locks)


def locate_nuget_lock(root: Path, name: str, files: list[Path]) -> PackageHit | None:
    """Locate a resolved NuGet dependency in a packages.lock.json file."""
    for path in files:
        if path.name != NUGET_LOCKFILE:
            continue
        versions = nuget_lock_versions(path, name)
        if not versions:
            continue
        owner = nuget_lock_owner(root, path)
        dep_name, resolved = versions[0]
        hit = locate_nuget(root, dep_name, [owner]) if owner is not None else None
        if hit is not None:
            hit.version = resolved
            return hit
        return PackageHit(
            ecosystem="NuGet",
            manager="nuget",
            name=dep_name,
            version=resolved,
            spec=None,
            manifest=_rel(root, owner) if owner is not None else None,
            lockfile=_rel(root, path),
            direct=False,
        )
    return None


def locate_package(
    root: Path,
    name: str | None,
    hinted_version: str | None = None,
    files: list[Path] | None = None,
    truncated: bool | None = None,
    *,
    location_file: str | None = None,
) -> tuple[PackageHit | None, bool]:
    """Find one package in manifests and lockfiles.

    Pass a previously built ``files`` list to avoid walking the tree again
    for every finding.
    """
    if not name:
        return None, False
    if files is None:
        files, truncated = iter_files(root)
    elif truncated is None:
        truncated = False
    if location_file and Path(location_file).name == NUGET_LOCKFILE:
        lock = resolve_inside(root, location_file)
        hit = (
            locate_nuget_lock(root, name, [lock])
            if lock is not None and lock.is_file()
            else None
        )
    else:
        hit = (
            locate_npm(root, name, hinted_version, files)
            or locate_nuget(root, name, files)
            or locate_nuget_lock(root, name, files)
            or locate_maven(root, name, hinted_version, files)
            or locate_gradle(root, name, files)
        )
    search_truncated = bool(truncated)
    if hit is not None:
        hit.search_truncated = search_truncated
    return hit, search_truncated


def manifests_were_parsed(root: Path, files: list[Path] | None = None) -> bool:
    """Return whether this tree has a manifest we know how to parse."""
    if files is None:
        files, _truncated = iter_files(root)
    names = {path.name for path in files}
    return bool(
        names
        & {
            "package.json",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "Directory.Packages.props",
        }
    ) or any(path.suffix.lower() in {".csproj", ".fsproj"} for path in files)


def _destination(root: Path, relative: str) -> Path:
    """Resolve a repo-relative path and refuse anything that escapes the root."""
    resolved = resolve_inside(root, relative)
    if resolved is None:
        raise ValueError(
            _RAISE_REFUSING_TO_WRITE_OUTSIDE_THE_REPOSITORY.format(relative)
        )
    return resolved


def _read(path: Path) -> str:
    """Read text without translating line endings, so a write keeps CRLF files CRLF."""
    with path.open(encoding="utf-8", newline="") as stream:
        return stream.read()


def _write(path: Path, text: str) -> None:
    """Write text exactly as given. No newline translation."""
    atomic_write_text(path, text)


def _replace_groups(match: re.Match[str], value: str) -> str:
    """Keep groups 1 and the last group and put ``value`` between them.

    A function replacement is used so a value with a backslash cannot be
    read as a regex group reference.
    """
    return match.group(1) + value + match.group(match.re.groups)


def update_npm_spec(root: Path, manifest: str, package: str, new_spec: str) -> bool:
    """Replace one dependency spec without rewriting the rest of the file."""
    path = _destination(root, manifest)
    text = _read(path)
    data = json_object(text)
    old = None
    for section in DEPENDENCY_SECTIONS:
        specs = data.get(section) or {}
        if isinstance(specs, dict) and package in specs:
            old = specs[package]
            break
    if not isinstance(old, str):
        return False
    pattern = re.compile(rf'("{re.escape(package)}"\s*:\s*"){re.escape(old)}(")')
    updated, count = pattern.subn(
        lambda match: _replace_groups(match, new_spec), text, count=1
    )
    if count != 1:
        return False
    _write(path, updated)
    return True


def _json_layout(text: str) -> tuple[str | int, str]:
    """Return the indent and newline style a JSON file already uses."""
    newline = "\r\n" if "\r\n" in text else "\n"
    match = re.search(r"\n([ \t]+)\S", text)
    if match is None:
        return 2, newline
    indent = match.group(1)
    return (indent if "\t" in indent else len(indent)), newline


def _append_before_trailing_gap(
    mapping: dict, key: str, value: str, newline: str
) -> None:
    """Add a key at the end of a YAML block, before the blank lines that close it.

    ruamel.yaml stores those blank lines on the previous last key, so a plain
    append lands after them. pnpm then rewrites the file into its own layout,
    which changes the hash recorded for the reviewed edit.
    """
    keys = list(mapping)
    comments = getattr(mapping, "ca", None)
    previous = (
        comments.items.get(keys[-1])
        if comments is not None and keys and key not in mapping
        else None
    )
    mapping[key] = value
    token = previous[_YAML_POST_VALUE_COMMENT] if previous else None
    if token is None or _YAML_NEWLINE not in token.value:
        return
    line_end = token.value.index(_YAML_NEWLINE)
    gap = token.value[line_end + 1 :]
    if not gap:
        return
    comment = token.value[:line_end].rstrip(_YAML_CARRIAGE_RETURN)
    # A fresh mark at column 0 keeps ruamel from padding the new line out to the
    # inline comment's column; the shared original mark is left untouched.
    moved = CommentToken(newline + gap, copy.copy(token.start_mark))
    moved.column = 0
    if comment.strip():
        # A CRLF file leaves "\r" in the token; ruamel adds its own line break.
        token.value = comment + _YAML_NEWLINE
    else:
        previous[_YAML_POST_VALUE_COMMENT] = None
    comments.items[key] = [None, None, moved, None]


def pnpm_override_selectors(
    root: Path, package: str, installed: str | None, manifest: str
) -> dict[str, str | None]:
    """Choose existing overrides or a nonoverlapping installed-major selector."""
    parsed = parse_version(installed)
    if (
        installed is None
        or parsed is None
        or parsed.is_prerelease
        or len(parsed.release) < 3
    ):
        raise ValueError(_RAISE_PNPM_SCOPE_REQUIRES_INSTALLED_VERSION)
    path = _destination(root, manifest)
    text = _read(path) if path.exists() else ""
    try:
        data = YAML().load(text) if text.strip() else {}
    except YAMLError as exc:
        raise ValueError(_RAISE_COULD_NOT_PARSE_PNPM_WORKSPACE_YAML_SAFELY) from exc
    if not isinstance(data, dict):
        raise ValueError(_RAISE_PNPM_WORKSPACE_YAML_MUST_CONTAIN_A_MAPPING)
    if isinstance(data, CommentedMap) and data.fa.flow_style():
        raise ValueError(_RAISE_PNPM_FLOW_OVERRIDE_REVIEW)
    overrides = data.get("overrides")
    if overrides is None:
        overrides = {}
    if (
        isinstance(overrides, CommentedMap) and overrides.fa.flow_style()
    ) or _PNPM_FLOW_OVERRIDES.search(text):
        raise ValueError(_RAISE_PNPM_FLOW_OVERRIDE_REVIEW)
    package_data = _read_json(path.parent / "package.json") or {}
    legacy = (package_data.get("pnpm") or {}).get("overrides") or {}
    if not isinstance(overrides, dict):
        raise ValueError(_RAISE_PNPM_WORKSPACE_OVERRIDES_MUST_CONTAIN_A_MAPPING)
    if not isinstance(legacy, dict):
        raise ValueError(_RAISE_LEGACY_PNPM_OVERRIDES_MUST_CONTAIN_A_MAPPING)
    if isinstance(overrides.get("rules"), dict):
        raise ValueError(_RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW.format(package))
    if any(
        isinstance(key, str) and _pnpm_selector_matches(key, package) for key in legacy
    ):
        raise ValueError(_RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW.format(package))
    merged = dict(legacy)
    for key, value in overrides.items():
        if key in merged and merged[key] != value:
            raise ValueError(
                _RAISE_CONFLICTING_LEGACY_WORKSPACE_PNPM_OVERRIDES_REQUIRE_REVIEW
            )
        merged[key] = value
    related = {
        key: value
        for key, value in merged.items()
        if isinstance(key, str) and _pnpm_selector_matches(key, package)
    }
    if (package in related and len(related) > 1) or any(
        "*" in key or "?" in key for key in related
    ):
        raise ValueError(_RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW.format(package))
    selected = {
        key: value
        for key, value in related.items()
        if isinstance(value, str)
        and _PNPM_REPLACEABLE_VERSION.fullmatch(value)
        and range_allows(value, installed)
    }
    if len(selected) != len(related):
        majors = {}
        for key in related:
            scope = re.fullmatch(re.escape(package) + _PNPM_MAJOR_SELECTOR_SUFFIX, key)
            if scope is None:
                raise ValueError(
                    _RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW.format(package)
                )
            majors[key] = int(scope[1])
        untouched = {majors[key] for key in related.keys() - selected.keys()}
        changed = {majors[key] for key in selected} or {parsed.major}
        if untouched & changed or parsed.major in untouched:
            raise ValueError(_RAISE_PNPM_OVERRIDE_SCOPE_REQUIRES_REVIEW.format(package))
    if selected and selected.keys() == related.keys() and package not in selected:
        scopes = [key.removeprefix(f"{package}@") for key in selected]
        if (
            any(_PNPM_BOUNDED_OVERRIDE_RANGE.fullmatch(scope) for scope in scopes)
            and all(
                _PNPM_BOUNDED_OVERRIDE_RANGE.fullmatch(scope)
                or _PNPM_EXACT_OVERRIDE_RANGE.fullmatch(scope)
                for scope in scopes
            )
            and not any(range_allows(scope, installed) for scope in scopes)
        ):
            # A bounded override can force other requests onto the scanned version
            # without covering a consumer that requests that version directly.
            return {**selected, f"{package}@{installed}": None}
    return selected or {f"{package}@{parsed.major}": None}


def _pnpm_selector_matches(selector: str, package: str) -> bool:
    """Match the target name, including supported parent and wildcard selectors."""
    parts = re.split(r"(?<![ @|])>", selector.strip(), maxsplit=1)
    target = parts[-1].strip().split(":", 1)[0]
    separator = target.find("@", 1)
    name = target[:separator] if separator >= 0 else target
    return fnmatchcase(package, name)


def _pnpm_outside_overrides(text: str) -> str:
    """Keep the original bytes outside the top-level overrides block."""
    lines = text.splitlines(keepends=True)
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if re.match(r"""^(['"]?)overrides\1\s*:""", line)
        ),
        None,
    )
    if start is None:
        return text
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index].strip()
            and not lines[index][0].isspace()
            and not lines[index].startswith("#")
        ),
        len(lines),
    )
    while end > start + 1 and (
        not lines[end - 1].strip() or lines[end - 1].startswith("#")
    ):
        end -= 1
    return "".join(lines[:start] + lines[end:])


def _pnpm_unchanged_lines(
    text: str,
    selectors: dict[str, str | None],
    *,
    new_comments: dict[str, str] | None = None,
) -> list[int] | None:
    """Identify the lines the override edit must preserve byte for byte."""
    data = YAML().load(text) if text.strip() else {}
    overrides = data.get("overrides") if isinstance(data, dict) else None
    if not isinstance(overrides, CommentedMap):
        return None
    lines = text.splitlines(keepends=True)
    selected_lines = {
        overrides.lc.key(selector)[0] for selector in selectors if selector in overrides
    }
    for selector, note in (new_comments or {}).items():
        index, column = overrides.lc.key(selector)
        comment_lines = [f"{' ' * column}# {part}" for part in note.splitlines()]
        start = index - len(comment_lines)
        if (
            start < 0
            or [line.rstrip("\r\n") for line in lines[start:index]] != comment_lines
        ):
            raise ValueError(_RAISE_PNPM_WORKSPACE_REFLOW)
        selected_lines.update(range(start, index))
    return [index for index in range(len(lines)) if index not in selected_lines]


def _pnpm_update_override_comments(
    text: str,
    overrides: CommentedMap,
    selectors: dict[str, str | None],
    version: str,
    pin_note: str | None,
) -> str:
    """Refresh selected pin notes and move their inline comments above each key."""
    lines = text.splitlines(keepends=True)
    stale_continuations = set()
    added_notes = {}
    for selector, previous in selectors.items():
        if previous is None:
            continue
        rationale = _current_pin_comment(
            selector, previous.lstrip("^~"), version, pin_note
        )
        index, column = overrides.lc.key(selector)
        indent = " " * column
        start = index
        while (
            start > 0
            and lines[start - 1].startswith(indent)
            and lines[start - 1][column:].startswith("#")
        ):
            start -= 1
        if rationale is not None:
            stale_continuations.update(
                _refresh_pin_comment_lines(
                    lines, {i: column + 1 for i in range(start, index)}, rationale
                )
            )
        line = lines[index]
        content = line.rstrip("\r\n")
        ending = line[len(content) :]
        newline = ending or ("\r\n" if "\r\n" in text else _YAML_NEWLINE)
        comments = overrides.ca.items.get(selector)
        token = comments[_YAML_POST_VALUE_COMMENT] if comments else None
        notes = []
        if token is not None and token.start_mark.line == index:
            comment_start = token.start_mark.column
            body = content[comment_start + 1 :]
            notes.append(f"{indent}#{rationale(body) if rationale else body}{newline}")
            lines[index] = content[:comment_start].rstrip(" \t") + ending
        if (
            pin_note
            and rationale is not None
            and not any(
                pin_note in lines[i]
                for i in range(start, index)
                if i not in stale_continuations
            )
            and not any(pin_note in note for note in notes)
        ):
            notes.append(f"{indent}# {pin_note}{newline}")
        if notes:
            added_notes[index] = "".join(notes)
    return "".join(
        added_notes.get(index, "") + line
        for index, line in enumerate(lines)
        if index not in stale_continuations
    )


def verify_pnpm_lock_overrides(
    root: Path,
    lockfile: str,
    package: str,
    selectors: dict[str, str | None],
    version: str,
    installed: str | None,
) -> None:
    """Reject a successful refresh if the lockfile lacks the approved overrides."""
    path = _destination(root, lockfile)
    if not path.is_file():
        raise ValueError(_RAISE_PNPM_LOCKFILE_OVERRIDE_MISMATCH)
    text = _read(path)
    try:
        documents = list(YAML(typ="safe", pure=True).load_all(text))
    except YAMLError as exc:
        raise ValueError(_RAISE_PNPM_LOCKFILE_DOCUMENTS) from exc
    if (
        not documents
        or len(documents) > 2
        or not all(isinstance(document, dict) for document in documents)
    ):
        raise ValueError(_RAISE_PNPM_LOCKFILE_DOCUMENTS)
    if len(documents) == 2:
        boot = documents[0]
        importers = boot.get("importers")
        importer = importers.get(".") if isinstance(importers, dict) else None
        if (
            not isinstance(importer, dict)
            or not any(
                isinstance(importer.get(key), dict)
                for key in _PNPM_BOOT_DEPENDENCY_KEYS
            )
            or boot.get("overrides") is not None
            or not boot.get("lockfileVersion")
            or boot["lockfileVersion"] != documents[-1].get("lockfileVersion")
        ):
            raise ValueError(_RAISE_PNPM_LOCKFILE_DOCUMENTS)
    lock = documents[-1]
    overrides = lock.get("overrides")
    if not isinstance(overrides, dict) or any(
        str(overrides.get(selector)) != version for selector in selectors
    ):
        raise ValueError(_RAISE_PNPM_LOCKFILE_OVERRIDE_MISMATCH)

    def resolved_versions(document: dict) -> list[str]:
        """Find resolved versions of the target package in one lock document."""
        packages = document.get("packages")
        package_keys = (
            "\n".join(f"  {key}:" for key in packages if isinstance(key, str))
            if isinstance(packages, dict)
            else ""
        )
        return _pnpm_versions(package_keys, package)

    versions = resolved_versions(lock)
    if version not in versions:
        raise ValueError(_RAISE_PNPM_LOCKFILE_TARGET_MISSING.format(package, version))
    if not installed:
        raise ValueError(_RAISE_PNPM_SCOPE_REQUIRES_INSTALLED_VERSION)
    if installed != version and (
        installed in versions
        or any(installed in resolved_versions(doc) for doc in documents[:-1])
    ):
        raise ValueError(
            _RAISE_PNPM_LOCKFILE_INSTALLED_REMAINS.format(package, installed)
        )


def add_npm_override(
    root: Path,
    package: str,
    version: str,
    manager: str,
    manifest: str = "package.json",
    *,
    installed: str | None = None,
    selectors: dict[str, str | None] | None = None,
    pin_note: str | None = None,
) -> str:
    """Pin a transitive package with npm overrides, pnpm overrides, or yarn resolutions.

    The file is rewritten as JSON, keeping its indent, line endings, and
    non-ASCII text, so the diff is the new override block.
    """
    if manager == "pnpm" and Path(manifest).name == "package.json":
        manifest = (Path(manifest).parent / "pnpm-workspace.yaml").as_posix()
    path = _destination(root, manifest)
    text = "" if manager == "pnpm" and not path.exists() else _read(path)
    if manager == "pnpm" and path.name == "pnpm-workspace.yaml":
        chosen = pnpm_override_selectors(root, package, installed, manifest)
        if selectors is not None and chosen != selectors:
            raise ValueError(_RAISE_PNPM_OVERRIDE_PLAN_CHANGED)
        yaml = YAML()
        yaml.preserve_quotes = True
        yaml.indent(mapping=_PNPM_YAML_MAPPING_INDENT, sequence=4, offset=2)
        line_break = "\r\n" if "\r\n" in text else "\n"
        yaml.line_break = "\n"
        try:
            data = (
                yaml.load(text.replace("\r\n", "\n"))
                if text.strip()
                else CommentedMap()
            )
            if not isinstance(data, dict):
                raise ValueError(_RAISE_PNPM_WORKSPACE_YAML_MUST_CONTAIN_A_MAPPING)
            overrides = data.setdefault("overrides", CommentedMap())
            if not isinstance(overrides, dict):
                raise ValueError(_RAISE_PNPM_WORKSPACE_OVERRIDES_MUST_CONTAIN_A_MAPPING)
            if isinstance(overrides, CommentedMap):
                updated_comments = _pnpm_update_override_comments(
                    text, overrides, chosen, version, pin_note
                )
                if updated_comments != text:
                    text = updated_comments
                    data = yaml.load(text.replace("\r\n", "\n"))
                    overrides = data["overrides"]
            package_data = _read_json(path.parent / "package.json") or {}
            legacy = (package_data.get("pnpm") or {}).get("overrides") or {}
            if not isinstance(legacy, dict):
                raise ValueError(_RAISE_LEGACY_PNPM_OVERRIDES_MUST_CONTAIN_A_MAPPING)
            for name, value in legacy.items():
                if name != package and name in overrides and overrides[name] != value:
                    raise ValueError(
                        _RAISE_CONFLICTING_LEGACY_WORKSPACE_PNPM_OVERRIDES_REQUIRE_REVIEW
                    )
                overrides.setdefault(name, value)
            new_comments: dict[str, str] = {}
            for selector in chosen:
                is_new = selector not in overrides
                _append_before_trailing_gap(
                    overrides, selector, version, yaml.line_break
                )
                if is_new:
                    note = pin_note or _PINNED_VERSION_NOTE.format(version)
                    overrides.yaml_set_comment_before_after_key(
                        selector,
                        before=note,
                        indent=_PNPM_YAML_MAPPING_INDENT,
                    )
                    new_comments[selector] = note
            with StringIO() as stream:
                yaml.dump(data, stream)
                rendered = stream.getvalue().replace("\n", line_break)
            if _pnpm_outside_overrides(text).replace(
                "\r\n", "\n"
            ) != _pnpm_outside_overrides(rendered).replace("\r\n", "\n"):
                raise ValueError(_RAISE_PNPM_WORKSPACE_REFLOW)
            before = _pnpm_unchanged_lines(text, chosen)
            after = _pnpm_unchanged_lines(rendered, chosen, new_comments=new_comments)
            if before is None:
                if _pnpm_outside_overrides(text) != _pnpm_outside_overrides(rendered):
                    raise ValueError(_RAISE_PNPM_WORKSPACE_REFLOW)
            else:
                if after is None or len(before) != len(after):
                    raise ValueError(_RAISE_PNPM_WORKSPACE_REFLOW)
                original_lines = text.splitlines(keepends=True)
                rendered_lines = rendered.splitlines(keepends=True)
                for source, target in zip(before, after, strict=True):
                    original = original_lines[source]
                    if original.rstrip("\r\n") != rendered_lines[target].rstrip("\r\n"):
                        raise ValueError(_RAISE_PNPM_WORKSPACE_REFLOW)
                    if (
                        original.endswith(("\r", "\n"))
                        or target == len(rendered_lines) - 1
                    ):
                        rendered_lines[target] = original
                rendered = "".join(rendered_lines)
        except YAMLError as exc:
            raise ValueError(_RAISE_COULD_NOT_PARSE_PNPM_WORKSPACE_YAML_SAFELY) from exc
        _write(path, rendered)
        return manifest
    data = _read_json(path)
    if manager == "pnpm":
        data.setdefault("pnpm", {}).setdefault("overrides", {})[package] = version
    elif manager == "yarn":
        data.setdefault("resolutions", {})[package] = version
    else:
        data.setdefault("overrides", {})[package] = version
    indent, newline = _json_layout(text)
    rendered = json.dumps(data, indent=indent, ensure_ascii=False) + "\n"
    _write(path, rendered.replace("\n", newline))
    return manifest


def update_csproj_version(
    root: Path,
    manifest: str,
    package: str,
    version: str,
    *,
    pin_note: str | None = None,
) -> bool:
    """Bump one NuGet pin and update its adjacent current-version rationale."""
    path = _destination(root, manifest)
    text = _read(path)
    match = _active_nuget_pin(text, _nuget_pin_patterns(package))
    if match is None:
        return False
    prefix = text[: match.start()]
    rationale = _current_pin_comment(package, match[2].strip(), version, pin_note)
    if rationale is not None:
        prefix = _nuget_pin_comment_prefix(
            prefix, list(_XML_COMMENT.finditer(prefix)), rationale
        )
    _write(
        path,
        prefix + text[match.start() : match.start(2)] + version + text[match.end(2) :],
    )
    return True


def _nuget_pin_patterns(package: str) -> tuple[re.Pattern[str], ...]:
    """Match supported NuGet declarations in discovery and update order."""
    return (
        re.compile(
            rf'(<PackageReference\s+Include="{re.escape(package)}"'
            rf'\s+(?:{_NUGET_VERSION_ATTRIBUTE}|{_NUGET_VERSION_OVERRIDE_ATTRIBUTE})=")([^"]+)(")',
            re.IGNORECASE,
        ),
        re.compile(_nested_nuget(package), re.IGNORECASE),
        re.compile(
            rf'(<PackageVersion\s+Include="{re.escape(package)}"\s+Version=")([^"]+)(")',
            re.IGNORECASE,
        ),
    )


def _active_nuget_pin(
    text: str, patterns: tuple[re.Pattern[str], ...]
) -> re.Match[str] | None:
    """Find the same uncommented pin for discovery and editing."""
    active = _XML_COMMENT.sub(lambda match: " " * len(match[0]), text)
    for pattern in patterns:
        for match in pattern.finditer(active):
            if match[2].strip() and text[match.start(2) : match.end(2)] == match[2]:
                return match
    return None


_XML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_XML_COMMENT_PIN_GAP = re.compile(r"[ \t]*\r?\n[ \t]*")


def _nuget_pin_comment_prefix(
    prefix: str, comments: list[re.Match[str]], update: Callable[[str], str]
) -> str:
    """Rewrite only standalone comments directly above the selected XML element."""
    boundary = len(prefix)
    for comment in reversed(comments):
        if comment.end() > boundary:
            continue
        line_start = prefix.rfind("\n", 0, comment.start()) + 1
        if prefix[
            line_start : comment.start()
        ].strip() or not _XML_COMMENT_PIN_GAP.fullmatch(
            prefix[comment.end() : boundary]
        ):
            break
        lines = comment[1].splitlines(keepends=True)
        dropped = _refresh_pin_comment_lines(
            lines, dict.fromkeys(range(len(lines)), 0), update
        )
        body = "".join(line for i, line in enumerate(lines) if i not in dropped)
        prefix = prefix[: comment.start(1)] + body + prefix[comment.end(1) :]
        boundary = comment.start()
    return prefix


_NUGET_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")


def _nuget_central_setting(project: Element) -> str | None:
    """Read an unconditional project-level setting without evaluating MSBuild."""
    settings = (
        (prop.text or "").strip().casefold()
        for group in project
        if group.tag.rsplit("}", 1)[-1] == _MSBUILD_PROPERTY_GROUP
        and group.get(_MSBUILD_CONDITION) is None
        for prop in group
        if prop.tag.rsplit("}", 1)[-1] == _NUGET_CENTRAL_PROPERTY
        and prop.get(_MSBUILD_CONDITION) is None
    )
    return next(reversed(list(settings)), None)


def _nuget_version_attribute(root: Path, path: Path, project: Element) -> str:
    """Use a project-scoped override instead of changing a shared central pin."""
    setting = _nuget_central_setting(project)
    if setting is None:
        for parent in path.parents:
            if not parent.is_relative_to(root):
                break
            props = parent / NUGET_CENTRAL_MANIFEST
            if props.is_file():
                central = _destination(root, str(props))
                try:
                    setting = _nuget_central_setting(parse_xml(_read(central)))
                except ParseError as exc:
                    raise ValueError(f"{central}: {exc}") from exc
                break
    return (
        _NUGET_VERSION_OVERRIDE_ATTRIBUTE
        if setting == _MSBUILD_TRUE
        else _NUGET_VERSION_ATTRIBUTE
    )


def add_nuget_reference(
    root: Path,
    manifest: str,
    package: str,
    version: str,
    *,
    pin_note: str | None = None,
) -> bool:
    """Add an unconditional direct reference to the planned NuGet project."""
    # Both values land inside an XML attribute, so they are checked rather
    # than escaped: a valid NuGet id or version never needs escaping.
    if not _NUGET_ID.fullmatch(package) or not re.fullmatch(
        r"[0-9A-Za-z.+-]{1,64}", version
    ):
        return False
    path = _destination(root, manifest)
    if path.suffix.lower() not in NUGET_PROJECT_SUFFIXES:
        return False
    text = _read(path)
    try:
        project = parse_xml(text)
    except ParseError as exc:
        raise ValueError(f"{manifest}: {exc}") from exc
    if project.tag.rsplit("}", 1)[-1] != _NUGET_PROJECT_ELEMENT or any(
        element.tag.rsplit("}", 1)[-1] == _NUGET_REFERENCE_ELEMENT
        and element.get("Include", "").casefold() == package.casefold()
        for element in project.iter()
    ):
        return False
    end = _NUGET_PROJECT_END.search(text)
    if end is None:
        return False
    newline = "\r\n" if "\r\n" in text else "\n"
    attribute = _nuget_version_attribute(root.resolve(), path, project)
    reference = f'<PackageReference Include="{package}" {attribute}="{version}" />'
    position = end.start()
    line_start = text.rfind("\n", 0, position) + 1
    indent = text[line_start:position]
    if indent.strip():
        indent = ""
        insertion = newline
    else:
        position = line_start
        insertion = ""
    insertion += f"{indent}  <ItemGroup>{newline}"
    if pin_note:
        insertion += f"{indent}    <!-- {pin_note} -->{newline}"
    insertion += f"{indent}    {reference}{newline}{indent}  </ItemGroup>{newline}"
    updated = text[:position] + insertion + text[position:]
    _write(path, updated)
    return True


def add_java_override(
    root: Path,
    manifest: str,
    package: str,
    version: str,
    *,
    configurations: tuple[str, ...] = (),
    force: bool = False,
    pin_note: str | None = None,
) -> None:
    """Pin one resolved Java coordinate without changing the enclosing BOM."""
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+", package):
        raise ValueError(_RAISE_A_JAVA_OVERRIDE_REQUIRES_AN_EXACT_GROUP_ARTIFACT)
    path = _destination(root, manifest)
    text = _read(path)
    if path.name in {"build.gradle", "build.gradle.kts"}:
        if gradle_alignment_property(root, manifest, package):
            raise ValueError(_GRADLE_ALIGNMENT_OVERRIDE)
        key = _gradle_floor_key(package)
        properties = java_project_root(root, manifest, "gradle") / "gradle.properties"
        start, end = (
            f"// security-mcp:start {package}",
            f"// security-mcp:end {package}",
        )
        owned = re.compile(
            rf"(?m)^{re.escape(start)}\r?\n.*?^{re.escape(end)}[ \t]*(?=\r?$)",
            re.DOTALL,
        )
        matches = list(owned.finditer(text))
        existing = _read(properties) if properties.exists() else ""
        if len(matches) > 1 or (
            not matches and re.search(rf"(?m)^{re.escape(key)}[ \t]*=", existing)
        ):
            raise ValueError(
                _RAISE_AMBIGUOUS_EXISTING_GRADLE_SECURITY_PROPERTY_REQUIRES_REVIEW_IT
            )
        block = (
            f"{start}\ndependencies {{\n    constraints {{\n"
            f'        add("implementation", "{package}") {{\n'
            f'            version {{ strictly(project.providers.gradleProperty("{key}").get()) }}\n'
            '            because("Reviewed security remediation; preserve the existing dependency graph.")\n'
            f"        }}\n    }}\n}}\n{end}"
        )
        # Gradle evaluates eachDependency rules after force, in declaration order.
        if force or configurations:
            group, artifact = package.split(":")
            if path.name.endswith(".kts"):
                rule = (
                    "    resolutionStrategy.eachDependency {\n"
                    f'        if (requested.group == "{group}" && requested.name == "{artifact}") {{\n'
                    f'            useVersion(project.providers.gradleProperty("{key}").get())\n'
                    "        }\n"
                    "    }\n"
                )
            else:
                rule = (
                    "    resolutionStrategy.eachDependency { details ->\n"
                    f'        if (details.requested.group == "{group}" && details.requested.name == "{artifact}") {{\n'
                    f'            details.useVersion(project.providers.gradleProperty("{key}").get())\n'
                    "        }\n"
                    "    }\n"
                )
            names = sorted({scope.rsplit(":", 1)[-1] for scope in configurations})
            if any(
                re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,100}", name) is None
                for name in names
            ):
                raise ValueError(
                    _RAISE_A_GRADLE_RESOLUTION_OVERRIDE_REQUIRES_EXACT_CONFIGURATION_NAMES
                )
            selectors = (
                ["configurations.configureEach"]
                if force
                else [f'configurations.named("{name}")' for name in names]
            )
            rules = "\n".join(
                f"{selector} {{\n"
                f'    resolutionStrategy.force("{package}:" + project.providers.gradleProperty("{key}").get())\n'
                + rule
                + "}"
                for selector in selectors
            )
            block = f"{start}\n{rules}\n{end}"
        newline = "\r\n" if "\r\n" in text else "\n"
        block = block.replace("\n", newline)
        updated = (
            owned.sub(lambda _match: block, text, count=1)
            if matches
            else text.rstrip() + newline * 2 + block + newline
        )
        property_text = _gradle_property_text(existing, key, version, pin_note)
        documentation = _gradle_version_documentation(
            root, key, version, _rel(root, properties)
        )
        _write(path, updated)
        _write(properties, property_text)
        if documentation is not None:
            _write(root / ".github" / "versions.md", documentation)
        return
    if path.name != "pom.xml":
        raise ValueError(_RAISE_JAVA_OVERRIDES_REQUIRE_A_BUILD_GRADLE_BUILD_GRADLE)
    group, artifact = package.split(":")
    entry = (
        "\n      <dependency>\n"
        f"        <groupId>{group}</groupId>\n"
        f"        <artifactId>{artifact}</artifactId>\n"
        f"        <version>{version}</version>\n"
        "      </dependency>\n"
    )
    management = list(
        re.finditer(
            r"<dependencyManagement>\s*.*?</dependencyManagement>", text, re.DOTALL
        )
    )
    # Ambiguous profile-specific management requires a narrower reviewed edit.
    if len(management) > 1 or re.search(r"<\w+:project\b|<profiles\b", text):
        raise ValueError(
            _RAISE_PROFILE_SPECIFIC_OR_PREFIXED_MAVEN_DEPENDENCY_MANAGEMENT_REQUIRES
        )
    if management:
        match = management[0]
        body = match[0]
        for dependency in re.finditer(
            r"<dependency>\s*.*?</dependency>", body, re.DOTALL
        ):
            if re.search(
                rf"<groupId>\s*{re.escape(group)}\s*</groupId>", dependency[0]
            ) and re.search(
                rf"<artifactId>\s*{re.escape(artifact)}\s*</artifactId>", dependency[0]
            ):
                raise ValueError(
                    _RAISE_EXISTING_MANAGED_COORDINATE_REQUIRES_ITS_OWN_VERSION_PROPERTY
                )
        if "</dependencies>" in body:
            replacement = body.replace(
                "</dependencies>", entry + "    </dependencies>", 1
            )
        else:
            replacement = body.replace(
                "</dependencyManagement>",
                (
                    "  <dependencies>"
                    + entry
                    + "    </dependencies>\n  </dependencyManagement>"
                ),
                1,
            )
        updated = text[: match.start()] + replacement + text[match.end() :]
    else:
        if text.count("</project>") != 1:
            raise ValueError(
                _RAISE_MAVEN_PROJECT_CLOSING_ELEMENT_IS_MISSING_OR_AMBIGUOUS
            )
        updated = text.replace(
            "</project>",
            (
                "  <dependencyManagement>\n    <dependencies>"
                + entry
                + "    </dependencies>\n  </dependencyManagement>\n</project>"
            ),
            1,
        )
    parse_xml(updated)
    _write(path, updated)


def update_pom_version(root: Path, manifest: str, package: str, version: str) -> bool:
    """Bump one Maven dependency, or the property its version references."""
    path = _destination(root, manifest)
    text = _read(path)
    group, artifact = _split_maven_name(package)
    if not artifact:
        return False
    for match in re.finditer(
        r"<dependency>\s*.*?</dependency>", text, flags=re.IGNORECASE | re.DOTALL
    ):
        body = match.group(0)
        if not re.search(
            rf"<artifactId>\s*{re.escape(artifact)}\s*</artifactId>",
            body,
            flags=re.IGNORECASE,
        ):
            continue
        if group and not re.search(
            rf"<groupId>\s*{re.escape(group)}\s*</groupId>", body, flags=re.IGNORECASE
        ):
            continue
        prop = re.search(r"<version>\s*\$\{([^}]+)\}\s*</version>", body)
        if prop:
            prop_name = prop.group(1)
            prop_pattern = re.compile(
                rf"(<(?:[A-Za-z0-9_.-]+:)?{re.escape(prop_name)}>\s*)[^<]+(\s*</(?:[A-Za-z0-9_.-]+:)?{re.escape(prop_name)}>)"
            )
            updated, count = prop_pattern.subn(
                lambda found: _replace_groups(found, version), text, count=1
            )
            if count != 1:
                return False
            _write(path, updated)
            return True
        version_pattern = re.compile(r"(<version>\s*)[^<$\s]+(\s*</version>)")
        replaced, count = version_pattern.subn(
            lambda found: _replace_groups(found, version), body, count=1
        )
        if count != 1:
            return False
        _write(path, text[: match.start()] + replaced + text[match.end() :])
        return True
    return False


def _gradle_floor_key(package: str) -> str:
    """Use a new explicit namespace rather than guessing an existing policy key."""
    return "securityMcp." + package.replace(":", ".") + ".version"


_GRADLE_RULE_COMMENTS = re.compile(r"/\*[\s\S]*?\*/|//[^\r\n]*")
_GRADLE_EACH_DEPENDENCY = re.compile(
    r"\beachDependency\s*\{\s*(?:(?:DependencyResolveDetails\s+)?"
    r"(?P<receiver>[A-Za-z_]\w*)\s*->\s*)?"
)
_GRADLE_DEPENDENCY_IF = re.compile(
    r"""\s*if\s*\((?P<condition>(?:[^(){}]|\([^(){}]*\))*)\)\s*\{"""
    r"""(?P<body>(?:[^{}'"]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')*)\}"""
)
_GRADLE_ALIGNMENT_CONDITION = re.compile(
    r"""\s*(?P<prefix>(?:[A-Za-z_]\w*\.)?)requested\.group\s*==\s*"""
    r"""(?P<quote>['"])(?P<group>[\w.+-]+)(?P=quote)\s*&&\s*"""
    r"""(?P<names>\([^()]*\)|[^(){}]+?)\s*"""
)
_GRADLE_ALIGNMENT_AMBIGUOUS = (
    "Multiple Gradle version properties match this dependency alignment rule; "
    "review the owning build before updating it."
)
_GRADLE_ALIGNMENT_SHADOWED = (
    "An existing security-mcp pin overlaps this shared Gradle version property; "
    "remove the superseded override before retrying from a clean baseline."
)
_GRADLE_ALIGNMENT_OVERRIDE = (
    "Update the shared Gradle version property instead of adding a coordinate pin."
)


def gradle_alignment_property(
    root: Path, manifest: str, package: str
) -> tuple[str, tuple[str, ...]] | None:
    """Recognize a literal coordinate list controlled by one existing Gradle property."""
    path = _destination(root, manifest)
    if path.name not in {"build.gradle", "build.gradle.kts"}:
        return None
    group, artifact = _split_maven_name(package)
    text = _read(path)
    properties = java_project_root(root, manifest, "gradle") / "gradle.properties"
    if not properties.is_file():
        return None
    property_text = _read(properties)
    keys: dict[str, set[str]] = {}
    code = _GRADLE_RULE_COMMENTS.sub(" ", text)
    for closure in _GRADLE_EACH_DEPENDENCY.finditer(code):
        receiver = f"{closure['receiver']}." if closure["receiver"] else ""
        prefix = re.escape(receiver)
        name_test = rf"""{prefix}requested\.name\s*==\s*(['"])([\w.+-]+)\1"""
        position = closure.end()
        while branch := _GRADLE_DEPENDENCY_IF.match(code, position):
            position = branch.end()
            rule = _GRADLE_ALIGNMENT_CONDITION.fullmatch(branch["condition"])
            version = re.match(
                rf"\s*{prefix}useVersion\(\s*([A-Za-z_]\w*)\s*\)", branch["body"]
            )
            if (
                not rule
                or rule["group"] != group
                or rule["prefix"] != receiver
                or not version
            ):
                continue
            names = [
                re.fullmatch(name_test, part.strip())
                for part in rule["names"]
                .strip()
                .removeprefix("(")
                .removesuffix(")")
                .split("||")
            ]
            key = version[1]
            if all(names) and re.search(
                rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=", property_text
            ):
                keys.setdefault(key, set()).update(
                    match[2] for match in names if match is not None
                )
    matching = [(key, names) for key, names in keys.items() if artifact in names]
    if not matching:
        return None
    if len(matching) != 1:
        raise ValueError(_GRADLE_ALIGNMENT_AMBIGUOUS)
    key, names = matching[0]
    members = tuple(f"{group}:{name}" for name in sorted(names))
    if any(
        re.search(
            rf"(?m)^[ \t]*{re.escape(_gradle_floor_key(member))}[ \t]*=", property_text
        )
        or f"// security-mcp:start {member}\n" in text.replace("\r\n", "\n")
        for member in members
    ):
        raise ValueError(_GRADLE_ALIGNMENT_SHADOWED)
    return key, members


def _gradle_property_reference(root: Path, manifest: str, package: str) -> str | None:
    """Find an explicit shared rule or interpolated version for this coordinate."""
    if alignment := gradle_alignment_property(root, manifest, package):
        return alignment[0]
    text = _read(_destination(root, manifest))
    match = re.search(
        rf'"{re.escape(package)}:\$(?:\{{([A-Za-z_][\w.-]*)\}}|([A-Za-z_]\w*))"', text
    )
    return (match[1] or match[2]) if match else None


def gradle_uses_enforced_platform(root: Path, manifest: str) -> bool:
    """Detect explicit enforcedPlatform calls, excluding comments and quoted examples."""
    path = _destination(root, manifest)
    if path.name not in {"build.gradle", "build.gradle.kts"}:
        return False
    code = re.sub(
        r"""(?s)/\*.*?\*/|//[^\r\n]*|(['"])\1\1.*?\1\1\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""",
        " ",
        _read(path),
    )
    return re.search(r"\benforcedPlatform\s*\(", code) is not None


def gradle_version_files(
    root: Path, manifest: str, package: str, *, override: bool
) -> list[str]:
    """Declare every property/policy edit before human approval and backup."""
    files = [manifest]
    if not override and Path(manifest).name == "libs.versions.toml":
        hit = _toml_library_version(_destination(root, manifest), package)
        if (root / ".github" / "versions.md").is_file():
            if hit is None or hit[1] == "inline":
                raise ValueError(
                    _RAISE_CENTRAL_VERSION_POLICY_REQUIRES_AN_EXPLICIT_CATALOG_VERSION
                )
            _gradle_version_documentation(root, hit[1], "0.0.0", manifest)
            files.append(".github/versions.md")
        return files
    key = (
        _gradle_floor_key(package)
        if override
        else _gradle_property_reference(root, manifest, package)
    )
    if key:
        properties = java_project_root(root, manifest, "gradle") / "gradle.properties"
        files.append(_rel(root, properties))
        if (root / ".github" / "versions.md").is_file():
            _gradle_version_documentation(root, key, "0.0.0", _rel(root, properties))
            files.append(".github/versions.md")
    elif (root / ".github" / "versions.md").is_file():
        raise ValueError(
            _RAISE_REPOSITORY_VERSION_POLICY_REQUIRES_AN_EXPLICIT_PROPERTY_CATALOG
        )
    return files


_GRADLE_PROPERTY_COMMENT = re.compile(r"^[ \t]*[#!]")
_CURRENT_PIN_COMMENT = (
    r"^[ \t]*"
    r"(?:(?:(?:(?i:current version|pinned version)|{key})[ \t]*[:=][ \t]*"
    r"|(?i:pinned to|requested minimum is)[ \t]+){old}(?![\w+-]|\.[\w.])"
    r"|{old}(?=[ \t]+(?i:keeps|retains|preserves|includes|carries|contains|was published|published)\b))"
)
_GENERATED_PIN_COMMENT = (
    r"^[ \t]*(?:Security pin: |(?:CVE|GHSA)-[^:\r\n]+: "
    r"(?:advisory floor [^;\r\n]+; )?pinned to ){old}(?!\.[\w.])(?=[.;])"
)


def _current_pin_comment(
    key: str, old: str, version: str, pin_note: str | None = None
) -> Callable[[str], str] | None:
    """Return a rewriter for explicit current-pin wording, not historical versions."""
    if old == version or parse_version(old) is None:
        return None
    pattern = re.compile(
        _CURRENT_PIN_COMMENT.format(key=re.escape(key), old=re.escape(old))
    )
    generated = re.compile(_GENERATED_PIN_COMMENT.format(old=re.escape(old)))

    def update(body: str) -> str:
        """Refresh the pin without transferring publication or unverified fix claims."""
        stripped = body.strip()
        match = pattern.match(body)
        generated_match = generated.match(body)
        date_claim = bool(
            (match or generated_match) and _PIN_PUBLICATION_CLAIM.search(body)
        )
        if (
            stripped == _OLD_PNPM_SECURITY_OVERRIDE_COMMENT
            or date_claim
            or (pin_note and (generated_match or (match and match[0].lstrip() == old)))
        ):
            leading = body[: len(body) - len(body.lstrip(" \t"))]
            return (
                leading
                + (pin_note or _PINNED_VERSION_NOTE.format(version))
                + body[len(body.rstrip()) :]
            )
        return (generated if generated_match else pattern).sub(
            lambda match: match[0][: -len(old)] + version, body, count=1
        )

    return update


def _refresh_pin_comment_lines(
    lines: list[str], offsets: dict[int, int], update: Callable[[str], str]
) -> set[int]:
    """Refresh adjacent comments and identify continuations of stale dates."""
    dropped = set()
    for index, offset in offsets.items():
        if index in dropped:
            continue
        line = lines[index]
        body = line[offset:]
        updated = update(body)
        following = index + 1
        if (
            updated != body
            and _PIN_PUBLICATION_CLAIM.search(body)
            and following in offsets
            and _PIN_PUBLICATION_CONTINUATION.match(
                lines[following][offsets[following] :]
            )
        ):
            dropped.add(following)
        lines[index] = line[:offset] + updated
    return dropped


def _gradle_property_text(
    text: str, key: str, version: str, pin_note: str | None = None
) -> str:
    """Update an exact property and the current pin in its adjacent rationale."""
    key_pattern = re.escape(key)
    pattern = re.compile(
        rf"(?m)^([ \t]*{key_pattern}[ \t]*=[ \t]*)([^\r\n]*?)([ \t]*\r?)$"
    )
    matches = list(pattern.finditer(text))
    if len(matches) > 1:
        raise ValueError(_RAISE_DUPLICATE_GRADLE_VERSION_PROPERTIES_REQUIRE_REVIEW)
    if matches:
        match = matches[0]
        old = match[2]
        before = text[: match.start()]
        if rationale := _current_pin_comment(key, old, version, pin_note):
            before = _gradle_pin_comment_prefix(before, rationale)
        return before + match[1] + version + match[3] + text[match.end() :]
    newline = "\r\n" if "\r\n" in text else "\n"
    note = f"# {pin_note}{newline}" if pin_note else ""
    return text.rstrip("\r\n") + newline + note + key + "=" + version + newline


def _gradle_pin_comment_prefix(text: str, update: Callable[[str], str]) -> str:
    """Refresh the contiguous comment block before a Gradle property or catalog pin."""
    lines = text.splitlines(keepends=True)
    offsets = {}
    for index in range(len(lines) - 1, -1, -1):
        if not (comment := _GRADLE_PROPERTY_COMMENT.match(lines[index])):
            break
        offsets[index] = comment.end()
    dropped = _refresh_pin_comment_lines(lines, dict(sorted(offsets.items())), update)
    return "".join(line for i, line in enumerate(lines) if i not in dropped)


def _gradle_version_documentation(
    root: Path, key: str, version: str, source: str
) -> str | None:
    """Update the matching central pin row, or add it to a recognized pins table."""
    path = root / ".github" / "versions.md"
    if not path.is_file():
        return None
    text = _read(path)
    lines = text.splitlines(keepends=True)
    matching = [
        index
        for index, line in enumerate(lines)
        if line.startswith("|") and line.split("|")[1].strip().strip("`") == key
    ]
    if len(matching) > 1:
        raise ValueError(_RAISE_DUPLICATE_CENTRAL_VERSION_POLICY_ROWS_REQUIRE_REVIEW)
    newline = "\r\n" if "\r\n" in text else "\n"
    row = f"| {key} | `{version}` | `{source}` |{newline}"
    if matching:
        lines[matching[0]] = row
        return "".join(lines)
    for index, line in enumerate(lines[:-1]):
        columns = [column.strip().casefold() for column in line.split("|")[1:-1]]
        if (
            len(columns) == 3
            and columns[1] in {"version", "value"}
            and columns[2] == "source"
            and re.fullmatch(r"[|\s:-]+", lines[index + 1])
        ):
            lines.insert(index + 2, row)
            return "".join(lines)
    raise ValueError(_RAISE_UNRECOGNIZED_GITHUB_VERSIONS_MD_PINS_TABLE_MANUAL_POLICY)


def update_gradle_version(
    root: Path,
    manifest: str,
    package: str,
    version: str,
    *,
    pin_note: str | None = None,
) -> bool:
    """Bump one Gradle coordinate or version-catalog entry."""
    path = _destination(root, manifest)
    if path.name == "libs.versions.toml":
        hit = _toml_library_version(path, package)
        documentation = None
        if (root / ".github" / "versions.md").is_file():
            if hit is None or hit[1] == "inline":
                raise ValueError(
                    _RAISE_CENTRAL_VERSION_POLICY_REQUIRES_AN_EXPLICIT_CATALOG_VERSION
                )
            documentation = _gradle_version_documentation(
                root, hit[1], version, manifest
            )
        updated = _update_toml_version(path, package, version, pin_note)
        if updated and documentation is not None:
            _write(root / ".github" / "versions.md", documentation)
        return updated
    if key := _gradle_property_reference(root, manifest, package):
        properties = java_project_root(root, manifest, "gradle") / "gradle.properties"
        if not properties.is_file() or not re.search(
            rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=", _read(properties)
        ):
            raise ValueError(_RAISE_REFERENCED_GRADLE_VERSION_PROPERTY_WAS_NOT_FOUND_NO)
        updated = _gradle_property_text(_read(properties), key, version, pin_note)
        documentation = _gradle_version_documentation(
            root, key, version, _rel(root, properties)
        )
        _write(properties, updated)
        if documentation is not None:
            _write(root / ".github" / "versions.md", documentation)
        return True
    text = _read(path)
    pattern = re.compile(rf"""(['\"]{re.escape(package)}:)[^'\"\s]+(['\"])""")
    updated, count = pattern.subn(
        lambda match: _replace_groups(match, version), text, count=1
    )
    if count != 1:
        updated, count = _replace_gradle_map(text, package, version)
        if count != 1:
            updated, count = _replace_plugin(text, package, version)
        if count != 1:
            return False
    _write(path, updated)
    return True


def _update_toml_version(
    path: Path, coordinate: str, version: str, pin_note: str | None = None
) -> bool:
    """Replace only a supported catalog entry or its version reference."""
    hit = _toml_library_version(path, coordinate) or _toml_plugin_version(
        path, coordinate
    )
    if hit is None:
        return False
    current, ref = hit
    text = _read(path)
    if ref == "inline":
        group, artifact = _split_maven_name(coordinate)
        patterns = [
            re.compile(
                rf'(module\s*=\s*"{re.escape(coordinate)}"\s*,\s*version\s*=\s*")[^"]+(")'
            )
        ]
        if group and artifact:
            patterns.append(
                re.compile(
                    rf'(group\s*=\s*"{re.escape(group)}"\s*,\s*'
                    rf'name\s*=\s*"{re.escape(artifact)}"\s*,\s*version\s*=\s*")[^"]+(")'
                )
            )
        patterns.append(
            re.compile(
                rf'(id\s*=\s*"{re.escape(coordinate)}"\s*,\s*version\s*=\s*")[^"]+(")'
            )
        )
    else:
        patterns = [re.compile(rf'(?m)^({re.escape(ref)}\s*=\s*")[^"]+(")')]
    for pattern in patterns:
        match = pattern.search(text)
        if match is not None:
            line_start = text.rfind("\n", 0, match.start()) + 1
            prefix = text[:line_start]
            key = coordinate if ref == "inline" else ref
            if rationale := _current_pin_comment(key, current, version, pin_note):
                prefix = _gradle_pin_comment_prefix(prefix, rationale)
            _write(
                path,
                prefix
                + text[line_start : match.start()]
                + _replace_groups(match, version)
                + text[match.end() :],
            )
            return True
    return False


def _gradle_map_pattern(package: str) -> re.Pattern[str] | None:
    """Match one Gradle map declaration for a ``group:artifact`` coordinate.

    Group 1 is the text through the version quote. Group 5 is the version.
    """
    group, artifact = _split_maven_name(package)
    if not group or not artifact:
        return None
    return re.compile(
        rf"""(group\s*[:=]\s*(['\"]){re.escape(group)}\2\s*,\s*"""
        rf"""name\s*[:=]\s*(['\"]){re.escape(artifact)}\3\s*,\s*"""
        rf"""version\s*[:=]\s*(['\"]))([^'\"]+)"""
    )


def _gradle_map_version(text: str, package: str) -> str | None:
    """Return the version from a Gradle map declaration, when one exists."""
    pattern = _gradle_map_pattern(package)
    if pattern is None:
        return None
    match = pattern.search(text)
    return match.group(5) if match else None


def _plugin_pattern(plugin_id: str) -> re.Pattern[str]:
    """Match one Gradle ``plugins`` id and the quote that opens its version."""
    return re.compile(
        rf"""(id\s*(?:\(\s*)?(['\"]){re.escape(plugin_id)}\2(?:\s*\))?\s+"""
        rf"""version\s+(['\"]))([^'\"]+)"""
    )


def _plugin_version(text: str, plugin_id: str) -> str | None:
    """Return the version from a Gradle plugins declaration, when one exists."""
    match = _plugin_pattern(plugin_id).search(text)
    return match.group(4) if match else None


def _replace_plugin(text: str, plugin_id: str, version: str) -> tuple[str, int]:
    """Replace one Gradle plugin version and leave every other plugin alone."""
    return _plugin_pattern(plugin_id).subn(
        lambda match: f"{match.group(1)}{version}", text, count=1
    )


def _toml_plugin_version(path: Path, plugin_id: str) -> tuple[str, str] | None:
    """Return a catalog plugin version and ``inline`` or its version ref."""
    try:
        data = tomllib.loads(_read(path))
    except tomllib.TOMLDecodeError as exc:
        logger.warning(_LOG_TOML_PLUGIN_CATALOG, path, exc, exc_info=True)
        return None
    for library in (data.get("plugins") or {}).values():
        if not isinstance(library, dict) or library.get("id") != plugin_id:
            continue
        declared = library.get("version")
        if isinstance(declared, str):
            return declared, "inline"
        ref = declared.get("ref") if isinstance(declared, dict) else None
        versions = data.get("versions") or {}
        if isinstance(ref, str) and isinstance(versions.get(ref), str):
            return versions[ref], ref
    return None


def _replace_gradle_map(text: str, package: str, version: str) -> tuple[str, int]:
    """Replace one Gradle ``group``/``name``/``version`` declaration."""
    pattern = _gradle_map_pattern(package)
    if pattern is None:
        return text, 0
    return pattern.subn(lambda match: f"{match.group(1)}{version}", text, count=1)


def _is_dockerfile(path: Path) -> bool:
    """Recognize Dockerfile names without treating arbitrary files as images."""
    name = path.name.lower()
    return name == "dockerfile" or name.endswith(".dockerfile")


def update_dockerfile_tag(
    root: Path, image: str, new_tag: str, files: list[Path] | None = None
) -> list[str]:
    """Move every unpinned ``FROM name:current`` line to ``new_tag``.

    Every Dockerfile and every stage is updated, so a multi-stage build is
    not left half on the vulnerable tag. Digest pins are left alone.
    Return the repo-relative paths that changed.
    """
    name, current = image_name_tag(image)
    if not name or not current:
        return []
    if files is None:
        files, _truncated = iter_files(root)
    pattern = re.compile(
        rf"^(FROM[ \t]+){re.escape(name)}:{re.escape(current)}(?![@\w.-])([ \t]+AS[ \t]+\S+)?(?=[ \t]*\r?$)",
        re.IGNORECASE | re.MULTILINE,
    )
    changed: list[str] = []
    for path in (item for item in files if _is_dockerfile(item)):
        text = _read(path)
        updated, count = pattern.subn(
            lambda match: f"{match.group(1)}{name}:{new_tag}{match.group(2) or ''}",
            text,
        )
        if count:
            _write(path, updated)
            changed.append(_rel(root, path))
    return changed


def image_name_tag(image: str) -> tuple[str | None, str | None]:
    """Split an image tag and reject digest-pinned or untagged references."""
    if "@" in image:
        return None, None
    if ":" not in image:
        return image, None
    name, tag = image.rsplit(":", 1)
    return name, tag


def spec_already_allows(hit: PackageHit, fixed: str) -> bool:
    """Return whether the declared npm range already accepts the fixed version."""
    if hit.ecosystem != "npm" or not hit.spec:
        return False
    return range_allows(hit.spec, fixed)


def bumped_spec(hit: PackageHit, fixed: str) -> str | None:
    """Return the npm spec raised to ``fixed``, keeping ^ or ~."""
    if hit.ecosystem != "npm" or not hit.spec:
        return None
    return bump_npm_spec(hit.spec, fixed)


def dockerfile_images(root: Path, files: list[Path] | None = None) -> list[str]:
    """Return every base image named on a FROM line."""
    if files is None:
        files, _truncated = iter_files(root)
    images: list[str] = []
    pattern = re.compile(
        r"^FROM[ \t]+(?:--\S+[ \t]+)*(\S+)", re.IGNORECASE | re.MULTILINE
    )
    for path in (item for item in files if _is_dockerfile(item)):
        images.extend(
            pattern.findall(path.read_text(encoding="utf-8", errors="replace"))
        )
    return images
