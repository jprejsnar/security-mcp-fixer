"""Prepare the closing software-audit choice without changing the checkout."""

from __future__ import annotations

import hashlib
import logging
import re
import shutil
import subprocess
import threading
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from gitlab_security_mcp.commands import resolve_tool
from gitlab_security_mcp.dependencies.manifests import SKIP_DIRS, iter_files
from gitlab_security_mcp.util import (
    atomic_write_text,
    checkout_file_id,
    log_task,
    resolve_inside,
)

logger = logging.getLogger("gitlab_security_mcp")

_RAISE_THE_SOFTWARE_AUDIT_REPORT_MUST_BE_WRITTEN_IN = (
    "The software audit report must be written in the home directory."
)
_RAISE_UNKNOWN_AUDIT_REVIEW_PHASE = "Unknown audit review phase."
_AUDIT_COVERAGE_TASK = "record_audit_coverage"
_RAISE_AUDIT_TIMESTAMP_IS_NOT_USABLE_IN_A_FILE = (
    "Audit timestamp is not usable in a file name: {}"
)
_RAISE_INVALID_GENERATED_EXCLUSION = "Invalid generated exclusion: {}"
_RAISE_INVALID_GENERATED_EXCLUSION_EVIDENCE = "Invalid generated exclusion evidence: {}"
_RAISE_GENERATED_EXCLUSION_NEEDS_CURRENT_CONFIGURATION_EVIDENCE = (
    "Generated exclusion needs current configuration evidence: {}"
)
_RAISE_AUDIT_REVIEW_IS_OUTSIDE_THE_INVENTORY = (
    "Audit review is outside the inventory: {}"
)
_RAISE_AUDIT_REVIEW_NEEDS_THE_CURRENT_FILE_HASH_AND = (
    "Audit review needs the current file hash and an assessment: {}"
)
_RAISE_RECEIPT_CHECKLIST = (
    'Audit receipt for {} must give every checklist category as "none" or a list '
    "of candidate lines; missing or invalid: {}. A summary sentence is not a review."
)
_RAISE_RECEIPT_CANDIDATE = (
    "Audit receipt for {} has an invalid {} candidate: each needs a line from 1 to "
    "{} and a note naming the behavior."
)
_RAISE_CANDIDATE_NEEDS_CALLER = (
    "Audit receipt for {} has a {} candidate at line {} whose note does not cite "
    "a caller. Name the reachable path, the input, and one caller as path:line "
    "or as line N in this file."
)
_RAISE_RECEIPT_REJECTED_LEADS = (
    "Audit receipt for {} needs rejected_leads naming at least one checklist "
    "category and why its lead was rejected, or why none applied."
)
_RAISE_RECEIPT_PHASES = "Audit receipt for {} names an unknown review phase: {}"
_RAISE_RECEIPT_RISK = (
    'Audit receipt for {} needs risk "high" or "standard" (see "Risk triage").'
)
_RAISE_HIGH_RISK_UNEXPLAINED = (
    'High-risk receipt for {} gives "none" for {} without naming it in '
    "rejected_leads with the guard or line that rules it out."
)
_RISK_LEVELS = ("high", "standard")
_HIGH_RISK = "high"
_RAISE_FORCED_HIGH_RISK = (
    'Audit receipt for {} must use risk "high": its path names {} (see "Risk triage").'
)
_RAISE_UNCITED_GUARD = (
    'High-risk receipt for {} leaves a deep-review category as "none" without '
    'citing the guard: name a line in this file ("line 40") or another file '
    '("Log.cs:12") in rejected_leads.'
)
_RAISE_BAD_CITATION = (
    "Audit receipt for {} cites {}, which is not a line in this checkout. Cite "
    "only lines you read."
)
_RAISE_EMPTY_FILE_CITATION = (
    "Audit receipt for {} cites {}, but this file has no lines. Cite an "
    "actual caller or configuration reference as path:line in rejected_leads."
)
NO_SELECTABLE_FINDINGS = "No selectable findings."
# Path words that mark trust boundaries, data access, shared state, or PHI.
HIGH_RISK_WORDS = frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "cache",
        "client",
        "clients",
        "consumer",
        "consumers",
        "controller",
        "controllers",
        "crypto",
        "dao",
        "database",
        "db",
        "gateway",
        "guard",
        "guards",
        "handler",
        "handlers",
        "interceptor",
        "job",
        "jobs",
        "listener",
        "listeners",
        "lock",
        "login",
        "middleware",
        "password",
        "patient",
        "phi",
        "pii",
        "proxy",
        "queries",
        "query",
        "queue",
        "queues",
        "repositories",
        "repository",
        "scheduler",
        "security",
        "session",
        "sessions",
        "sql",
        "subscriber",
        "token",
        "tokens",
        "upload",
        "worker",
        "workers",
    }
)
_PATH_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|e2e|mocks?|__mocks__|fixtures?)/|"
    r"[._-](?:spec|test)s?\.[^/]+$|"
    r"(?:^|/)test_[^/]+$",
    re.IGNORECASE,
)
# Case-sensitive, so UserServiceTest.java matches but latest.ts does not.
_TEST_CLASS = re.compile(r"[a-z0-9]Tests?\.[^/.]+$")
_CI_FILE_NAMES = {".gitlab-ci.yml", ".gitlab-ci.yaml"}
_SQL_SUFFIX = ".sql"
# Stylesheets hold no input, I/O, or shared state, so a path word such as a
# "patient-*" feature folder does not make them high risk ("Risk triage").
_STYLE_SUFFIXES = (".css", ".scss", ".sass", ".less")
# Build and generator manifests the preflight sends as numbered text.
_GENERATOR_CONFIG_FILE_NAMES = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "libs.versions.toml",
        "package.json",
        "global.json",
        "pyproject.toml",
        "buf.yaml",
        "buf.gen.yaml",
        "buf.gen.yml",
        "nswag.json",
        "directory.build.props",
        "directory.packages.props",
        "directory.build.targets",
        "openapi.yaml",
        "openapi.yml",
        "openapi.json",
        "schema.graphql",
        "schema.graphqls",
    }
)
_GENERATOR_CONFIG_SUFFIXES = (".csproj", ".proto", ".graphql", ".graphqls")
_GENERATOR_CONFIG_NAME_PREFIXES = ("openapi.", "openapi-")
_NGINX = "nginx"
_CONF_SUFFIX = ".conf"
_LINE_CITATION = re.compile(r"\blines? (\d+)\b", re.IGNORECASE)
_FILE_CITATION = re.compile(r"([\w./-]+):(\d+)\b")
_CITATION_CHECKOUT_PREFIX = "./"
# On a high-risk file, "none" in these categories must be justified, not assumed.
DEEP_REVIEW_CATEGORIES = (
    "security",
    "concurrency",
    "resource_lifetime",
    "exception_handling",
    "error_handling",
)
_RAISE_PHASE_WITHOUT_EVIDENCE = (
    "Review phase {} cannot be completed: no file receipt records it and no "
    "not_applicable_phases reason was given."
)
CHECKLIST_CATEGORIES = (
    "security",
    "performance",
    "scalability",
    "concurrency",
    "locking",
    "memory_cpu_growth",
    "resource_lifetime",
    "exception_handling",
    "error_handling",
    "deprecated_api",
    "iso8601_datetime",
    "general_defect",
    "language_quality",
)
_NO_CANDIDATE = "none"
_GENERATED_PREFIX_BYTES = 8192

_CHOICES = {
    "fix_from_report": (
        "1. Select which findings from the completed audit report to fix."
    ),
    "done": "2. Exit. Keep the report without fixing audit findings.",
}
REVIEW_PHASES = {
    "entry_points",
    "data_access",
    "errors_logs",
    "bounded_work",
    "ui_siblings",
}
# The bounded_work phase was named like the resource_lifetime checklist key.
# Audits saved before the rename still carry the old phase name.
_LEGACY_PHASES = {"resource_lifetime": "bounded_work"}


def _phases(names) -> list[str]:
    """Return phase names with any pre-rename name mapped to its current name."""
    return [_LEGACY_PHASES.get(name, name) for name in names or []]


_SOURCE_SUFFIXES = {
    ".java",
    ".kt",
    ".kts",
    ".cs",
    ".fs",
    ".vb",
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".sql",
    ".html",
    ".cshtml",
    ".razor",
    ".json",
    ".yaml",
    ".yml",
    ".xml",
    ".toml",
    ".gradle",
    ".props",
    ".targets",
    ".csproj",
    ".fsproj",
    ".vbproj",
    ".config",
    ".conf",
    ".sh",
    ".ps1",
    ".css",
    ".scss",
}
_GUIDANCE_NAMES = frozenset({"agents.md", "claude.md", ".cursorrules"})
_GUIDANCE_DIRECTORIES = frozenset(
    {
        ".agents/agents",
        ".agents/skills",
        ".agents/rules",
        ".github/instructions",
        ".github/agents",
        ".github/skills",
        ".github/prompts",
        ".cursor/rules",
        ".cursor/agents",
        ".cursor/skills",
        ".claude/rules",
        ".claude/agents",
        ".claude/skills",
        ".gemini/rules",
        ".gemini/agents",
        ".gemini/skills",
    }
)
_GUIDANCE_SUFFIXES = (".md", ".mdc")
_GUIDANCE_FILE_SUFFIXES = (".instructions.md", ".agent.md")
_SKILL_FILE = "skill.md"
_SKILLS_DIRECTORY = "skills"
_COPILOT_INSTRUCTIONS = ".github/copilot-instructions.md"
_AUDIT_SKIP = SKIP_DIRS | {
    "coverage",
    "vendor",
    "vendors",
    "generated",
    "gen",
    "_generated",
    "__generated__",
    "generated-sources",
    "generated-test-sources",
    "generated-src",
    "generated-resources",
    "__snapshots__",
    "out",
    ".next",
    ".nuxt",
    ".output",
    ".svelte-kit",
    ".nx",
    ".turbo",
    ".cache",
    ".parcel-cache",
    ".docusaurus",
    ".expo",
    ".dart_tool",
    "storybook-static",
    "bower_components",
    "jspm_packages",
    "pods",
    "deriveddata",
    ".idea",
    ".vscode",
    # EF Core migrations and dotnet publish output are generated, not handwritten.
    "migrations",
    "publish",
    # OpenAPI Generator writes its file manifest and metadata here.
    ".openapi-generator",
}
_GENERATED_NAME = re.compile(
    r"(?:[._-]generated\.[^.]+|\.g(?:\.i)?\.cs|\.designer\.cs|modelsnapshot\.cs|"
    r"\.assemblyinfo\.cs|\.assemblyattributes\.cs|"
    r"_pb2(?:_grpc)?\.pyi?|\.pb\.(?:go|h|gw\.go)|_pb\.(?:js|ts)|"
    r"\.(?:min|bundle|chunk)\.(?:js|mjs|cjs|css))$",
    re.IGNORECASE,
)
_HEADER_COMMENT = re.compile(
    r"\s*(?://[^\n]*(?:\n|$)|\#[^\n]*(?:\n|$)|--[^\n]*(?:\n|$)|"
    r"/\*.*?(?:\*/|\Z)|<!--.*?(?:-->|\Z))",
    re.DOTALL,
)
_GENERATED_HEADER = re.compile(
    r"^[ \t]*(?://|/\*+|\*|\#|<!--|--)[ \t]*(?:NOTE:[ \t]*)?"
    r"(?:<auto-generated\b|@generated\b|autogenerated\b|"
    r"code generated\b[^\n]*\bdo not edit\b|"
    r"do not (?:edit|modify)\b[^\n]*\bgenerated\b|"
    r"this (?:file|class|code) (?:was |is |has been )?"
    r"(?:automatically |auto[- ]?|machine[- ]|tool[- ])?generated\b|"
    r"(?:auto[- ]?|automatically |machine[- ])?generated (?:by|from|with|using)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_GITATTRIBUTES = ".gitattributes"
_GITIGNORE = ".gitignore"
_GIT = "git"
_GIT_INFO_EXCLUDE = Path(".git") / "info" / "exclude"
_GIT_CHECK_IGNORE = ("check-ignore", "-z", "--stdin")
# check-ignore exits 0 when some path is ignored and 1 when none is.
_GIT_CHECK_IGNORE_ANSWERED = {0, 1}
_GIT_CHECK_IGNORE_TIMEOUT_SECONDS = 30
_GIT_NOT_FOUND = "git was not found on PATH"
_GITIGNORE_CACHE_LIMIT = 32
_LOG_GITIGNORE_UNAVAILABLE = (
    "Could not apply .gitignore to the software audit inventory under %s; "
    "no file was excluded on that basis: %s"
)
_LOG_GITIGNORE_EXCLUDED = (
    "Excluded %s untracked file(s) that .gitignore ignores from the software "
    "audit under %s"
)
_gitignore_lock = threading.Lock()
_gitignore_cache: dict[tuple, frozenset[str]] = {}
# Dockerfile, Dockerfile.prod, app.dockerfile, and Containerfile variants.
_CONTAINER_FILE = re.compile(
    r"(?:dockerfile|containerfile)(?:\.[\w.-]+)?|[\w.-]+\.(?:dockerfile|containerfile)",
    re.IGNORECASE,
)
_LINGUIST_GENERATED = "linguist-generated"
_ATTRIBUTE_FALSE = "false"
_CI_FILES = {".gitlab-ci.yml", ".gitlab-ci.yaml"}
_CI_EXCLUSION_VARIABLES = ("DS_EXCLUDED_PATHS", "SAST_EXCLUDED_PATHS")
_CI_VARIABLES_KEY = "variables"
_CI_VALUE_KEY = "value"
_CI_PATTERN_SEPARATOR = ","
_CI_VARIABLE_REFERENCE = "$"
_LOG_CI_EXCLUSIONS_UNREADABLE = (
    "Audit inventory could not read GitLab CI path exclusions from %s: %s"
)
_LOG_CI_PATTERN_INVALID = "Audit inventory skipped invalid pattern %r in %s from %s: %s"
_LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "packages.lock.json",
    "poetry.lock",
}
_DRAFT_MARKER = "<!-- gitlab-security-mcp:incomplete-audit -->"


def audit_report_is_draft(text: str) -> bool:
    """Distinguish persisted progress from a completed, host-written audit."""
    return text.startswith(_DRAFT_MARKER)


def persist_audit_draft(
    report: Path, root: Path, coverage: dict, progress: dict | None = None
) -> None:
    """Create the home report and append progress without replacing host findings."""
    if report.parent.resolve() != Path.home().resolve():
        raise ValueError(_RAISE_THE_SOFTWARE_AUDIT_REPORT_MUST_BE_WRITTEN_IN)
    reviewed = len(coverage.get("reviews", {}))
    total = len(coverage.get("files", []))
    message = " ".join((progress or {}).get("message", "Audit started.").split())
    receipt = (
        f"\n## Review progress: {reviewed}/{total} files\n"
        f"- Updated: {datetime.now(UTC).isoformat()}\n"
        f"- Activity: {message}\n"
        f"- Completed phases: {', '.join(coverage.get('completed_phases', [])) or 'None yet'}\n"
    )
    try:
        if _draft_has_new_progress(report, receipt):
            _append_draft_progress(report, receipt)
        return
    except FileNotFoundError:
        pass
    initial = (
        f"{_DRAFT_MARKER}\n# Software audit report - INCOMPLETE\n\n"
        "**This is a progress draft, not a completed audit or a clean bill of health.**\n\n"
        f"Checkout: `{root}`\n\n"
        "Only non-generated first-party inputs are review targets. Generated source "
        "must not be reviewed, including as supporting evidence.\n\n"
        "The host AI must replace this draft with the findings report. "
        "Do not list the inventory or phases; the server appends that appendix "
        "when the report is accepted. Do not open this draft.\n" + receipt
    )
    try:
        atomic_write_text(report, initial, exclusive=True)
    except FileExistsError:
        if _draft_has_new_progress(report, receipt):
            _append_draft_progress(report, receipt)


def _draft_has_new_progress(report: Path, receipt: str) -> bool:
    """Check for a changed receipt without reading completed findings."""
    with report.open(encoding="utf-8") as stream:
        if not audit_report_is_draft(stream.read(len(_DRAFT_MARKER))):
            return False
        # The server and editor hooks can persist the same batch.
        return _progress_body(stream.read()) != _progress_body(receipt)


def _append_draft_progress(report: Path, receipt: str) -> None:
    """Append one receipt using the same line endings as the initial draft."""
    with report.open("a", encoding="utf-8", newline="") as stream:
        stream.write(receipt)


_COVERAGE_APPENDIX = "## Server coverage appendix"


def append_coverage_appendix(report: Path, coverage: dict) -> None:
    """Record inventory counts on the finished report so the host does not restate them."""
    if not report.is_file():
        return
    text = report.read_text(encoding="utf-8")
    if audit_report_is_draft(text) or _COVERAGE_APPENDIX in text:
        return
    reviewed = len(coverage.get("reviews") or {})
    total = len(coverage.get("files") or [])
    phases = ", ".join(coverage.get("completed_phases") or []) or "none"
    appendix = (
        f"\n{_COVERAGE_APPENDIX}\n\n"
        f"Reviewed files: {reviewed} of {total}.\n"
        f"Completed phases: {phases}.\n"
    )
    for exclusion in coverage.get("ci_exclusions") or []:
        appendix += (
            f"Skipped by GitLab scanners only ({exclusion['variable']} in "
            f"`{exclusion['path']}`), still reviewed here: "
            f"{', '.join(exclusion['patterns'])} "
            f"({exclusion.get('scanner_skipped_files', 0)} files).\n"
        )
    for phase, reason in sorted((coverage.get("not_applicable_phases") or {}).items()):
        appendix += f"Phase {phase} not applicable: {reason}\n"
    context = coverage.get("review_context")
    if context:
        appendix += "\nProject guidance and documentation (host attestations):\n"
        for item in context["guidance"]:
            appendix += f"- Guidance `{item['path']}`: {item['assessment']}\n"
        for item in context["documentation"]:
            appendix += (
                f"- {item['component']} {item['version']} "
                f"(`{item['source_path']}`): {item['status']} {item['url']} "
                f"- {item['assessment']}\n"
            )
        if context["stack_limitation"]:
            appendix += f"- Stack limitation: {context['stack_limitation']}\n"
    if coverage.get("gitignored_file_count"):
        appendix += (
            f"Excluded by .gitignore (untracked and ignored by Git): "
            f"{coverage['gitignored_file_count']} files.\n"
        )
    with report.open("a", encoding="utf-8", newline="") as stream:
        stream.write(appendix)


def _progress_body(text: str) -> list[str]:
    """Return the last progress section's counts, activity and phases, not timestamp."""
    section = text.rsplit("\n## Review progress", 1)[-1]
    return [
        line
        for line in section.strip().splitlines()
        if not line.startswith("- Updated:")
    ]


def _generated_source(path: Path) -> bool:
    """Classify generated outputs using names and bounded leading comment metadata."""
    if _GENERATED_NAME.search(path.name):
        return True
    with path.open("rb") as stream:
        prefix = stream.read(_GENERATED_PREFIX_BYTES)
    encoding = (
        "utf-16" if prefix.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    )
    header = prefix.decode(encoding, errors="replace")
    offset = 0
    while comment := _HEADER_COMMENT.match(header, offset):
        if _GENERATED_HEADER.search(comment.group()):
            return True
        offset = comment.end()
    return False


def generated_paths(root: Path, paths: list[str]) -> set[str]:
    """Return the inventory paths now generated or ignored by name, header, or Git."""
    generated = {
        relative
        for relative in paths
        if (root / relative).is_file() and _generated_source(root / relative)
    }
    attribute_files, _ = iter_files(root, excluded_dirs=_AUDIT_SKIP, unbounded=True)
    return (
        generated
        | _gitattributes_generated(root, paths, attribute_files)
        | _gitignored(root, paths, attribute_files)
    )


def _gitignore_signature(root: Path, files: list[Path]) -> tuple:
    """Fingerprint every ignore file Git reads for this checkout."""
    sources = [path for path in files if path.name == _GITIGNORE]
    sources.append(root / _GIT_INFO_EXCLUDE)
    signature = []
    for path in sorted(sources):
        try:
            signature.append((str(path), path.stat().st_mtime_ns))
        except FileNotFoundError:
            continue
    return tuple(signature)


def _gitignored(root: Path, paths: list[str], files: list[Path]) -> set[str]:
    """Return the untracked paths Git ignores, using every .gitignore rule.

    Git evaluates nested .gitignore files, negations, .git/info/exclude, and
    the user's global excludes, so its answer is used instead of re-parsing.
    Tracked files stay in scope because Git does not ignore them. Without a
    .gitignore the walk is skipped; when Git cannot answer, a warning names
    the checkout and no file is excluded on that basis.
    """
    if not paths or not any(path.name == _GITIGNORE for path in files):
        return set()
    listing = "\0".join(paths)
    key = (
        str(root.resolve()),
        hashlib.sha256(listing.encode("utf-8")).hexdigest(),
        _gitignore_signature(root, files),
    )
    with _gitignore_lock:
        cached = _gitignore_cache.get(key)
    if cached is not None:
        return set(cached)
    ignored: frozenset[str] = frozenset()
    git = resolve_tool(_GIT, shutil.which)
    if git is None:
        logger.warning(_LOG_GITIGNORE_UNAVAILABLE, root, _GIT_NOT_FOUND)
    else:
        try:
            result = subprocess.run(
                [git, "-C", str(root), *_GIT_CHECK_IGNORE],
                input=listing,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=_GIT_CHECK_IGNORE_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning(_LOG_GITIGNORE_UNAVAILABLE, root, exc, exc_info=exc)
        else:
            if result.returncode in _GIT_CHECK_IGNORE_ANSWERED:
                ignored = frozenset(
                    name for name in result.stdout.split("\0") if name
                ) & frozenset(paths)
                if ignored:
                    logger.info(_LOG_GITIGNORE_EXCLUDED, len(ignored), root)
            else:
                logger.warning(
                    _LOG_GITIGNORE_UNAVAILABLE,
                    root,
                    result.stderr.strip() or f"exit {result.returncode}",
                )
    with _gitignore_lock:
        if len(_gitignore_cache) >= _GITIGNORE_CACHE_LIMIT:
            _gitignore_cache.clear()
        _gitignore_cache[key] = ignored
    return set(ignored)


def _attribute_rules(root: Path, attributes: Path) -> list[tuple[str, str, bool]]:
    """Return (base directory, pattern, generated) rules from one .gitattributes file."""
    base = attributes.parent.relative_to(root).as_posix()
    base = "" if base == "." else base
    rules = []
    with attributes.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            fields = line.split()
            if not fields or fields[0].startswith("#"):
                continue
            for attribute in fields[1:]:
                name, _, value = attribute.partition("=")
                if name.lstrip("-!") != _LINGUIST_GENERATED:
                    continue
                generated = not name.startswith(("-", "!")) and (
                    value.lower() != _ATTRIBUTE_FALSE
                )
                rules.append((base, fields[0], generated))
    return rules


def _attribute_matches(base: str, pattern: str, relative: str) -> bool:
    """Match one gitattributes pattern relative to its file's directory."""
    if base:
        if not relative.startswith(base + "/"):
            return False
        relative = relative[len(base) + 1 :]
    if "/" not in pattern.strip("/"):
        return fnmatchcase(relative.rsplit("/", 1)[-1], pattern)
    pattern = pattern.lstrip("/")
    if pattern.endswith("/**"):
        return relative.startswith(pattern[:-2]) or fnmatchcase(relative, pattern)
    return fnmatchcase(relative, pattern)


def _gitattributes_generated(
    root: Path, paths: list[str], files_found: list[Path]
) -> set[str]:
    """Return the paths a checkout marks linguist-generated in its .gitattributes files."""
    rules = [
        rule
        for attributes in sorted(
            (path for path in files_found if path.name == _GITATTRIBUTES),
            key=lambda path: len(path.relative_to(root).parts),
        )
        for rule in _attribute_rules(root, attributes)
    ]
    if not rules:
        return set()
    generated = set()
    for relative in paths:
        marked = False
        # Later and deeper rules override earlier ones, as in Git.
        for base, pattern, value in rules:
            if _attribute_matches(base, pattern, relative):
                marked = value
        if marked:
            generated.add(relative)
    return generated


def _file_sha256(path: Path) -> str:
    """Hash a file in chunks. The digest matches a full-file SHA-256."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _generated_output_paths(root: Path, exclusions: list[dict]) -> set[Path]:
    """Validate host-attested generator configuration before pruning its outputs."""
    outputs = set()
    for exclusion in exclusions:
        output = resolve_inside(root, exclusion["path"])
        if output is None or output == root.resolve() or not output.exists():
            raise ValueError(
                _RAISE_INVALID_GENERATED_EXCLUSION.format(exclusion["path"])
            )
        outputs.add(output)
    for exclusion in exclusions:
        evidence = exclusion["evidence"]
        config = resolve_inside(root, evidence["path"])
        if (
            config is None
            or not config.is_file()
            or any(config.is_relative_to(output) for output in outputs)
        ):
            raise ValueError(
                _RAISE_INVALID_GENERATED_EXCLUSION_EVIDENCE.format(evidence["path"])
            )
        supplied = evidence.get("sha256") or ""
        digest = _file_sha256(config)
        if not evidence["assessment"].strip() or (supplied and supplied != digest):
            raise ValueError(
                _RAISE_GENERATED_EXCLUSION_NEEDS_CURRENT_CONFIGURATION_EVIDENCE.format(
                    evidence["path"]
                )
            )
        evidence["sha256"] = digest
    return outputs


def _doublestar_regex(pattern: str) -> str:
    """Translate a GitLab analyzer (doublestar) glob into a regular expression."""
    out = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            out.append("(?:.*/)?")
            index += 3
            continue
        if pattern.startswith("**", index):
            out.append(".*")
            index += 2
            continue
        char = pattern[index]
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[" and (end := pattern.find("]", index + 1)) > index + 1:
            body = pattern[index + 1 : end]
            body = "^" + body[1:] if body.startswith(("!", "^")) else body
            out.append(f"[{body.replace(chr(92), chr(92) * 2)}]")
            index = end
        elif char == "{" and (end := pattern.find("}", index + 1)) > index:
            options = pattern[index + 1 : end].split(_CI_PATTERN_SEPARATOR)
            out.append(
                "(?:" + "|".join(_doublestar_regex(option) for option in options) + ")"
            )
            index = end
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out)


def _ci_exclusion_values(data: object) -> list[tuple[str, str]]:
    """Return (variable, value) pairs set globally or on any job in one CI file."""
    if not isinstance(data, dict):
        return []
    scopes = [data.get(_CI_VARIABLES_KEY)] + [
        job.get(_CI_VARIABLES_KEY)
        for key, job in data.items()
        if key != _CI_VARIABLES_KEY and isinstance(job, dict)
    ]
    found = []
    for variables in scopes:
        if not isinstance(variables, dict):
            continue
        for name in _CI_EXCLUSION_VARIABLES:
            value = variables.get(name)
            if isinstance(value, dict):
                value = value.get(_CI_VALUE_KEY)
            if isinstance(value, str) and value.strip():
                found.append((name, value))
    return found


def _ci_pattern_compiles(ci_file: str, variable: str, pattern: str) -> bool:
    """Return whether a CI glob is usable; an invalid one is skipped with a warning."""
    try:
        re.compile(_doublestar_regex(pattern))
    except re.error as exc:
        logger.warning(
            _LOG_CI_PATTERN_INVALID, pattern, variable, ci_file, exc, exc_info=exc
        )
        return False
    return True


def _ci_exclusions(root: Path, files_found: list[Path]) -> list[dict]:
    """Read DS_EXCLUDED_PATHS and SAST_EXCLUDED_PATHS from every GitLab CI file."""
    exclusions = []
    for ci_file in sorted(path for path in files_found if path.name in _CI_FILES):
        relative = ci_file.relative_to(root).as_posix()
        try:
            with ci_file.open(encoding="utf-8") as stream:
                data = YAML().load(stream)
        except (OSError, UnicodeDecodeError, YAMLError) as exc:
            logger.warning(_LOG_CI_EXCLUSIONS_UNREADABLE, relative, exc, exc_info=exc)
            continue
        base = ci_file.parent.relative_to(root).as_posix()
        for variable, value in _ci_exclusion_values(data):
            patterns = [
                pattern.strip().removeprefix("./").strip("/")
                for pattern in value.split(_CI_PATTERN_SEPARATOR)
            ]
            patterns = list(
                dict.fromkeys(
                    pattern
                    for pattern in patterns
                    if pattern
                    and _CI_VARIABLE_REFERENCE not in pattern
                    and _ci_pattern_compiles(relative, variable, pattern)
                )
            )
            entry = {
                "path": relative,
                "base": "" if base == "." else base,
                "variable": variable,
                "patterns": patterns,
            }
            # The same value is often set globally and again on the scanner job.
            if patterns and entry not in exclusions:
                exclusions.append(entry)
    return exclusions


def _ci_excluded(paths: list[str], exclusions: list[dict]) -> dict[int, set[str]]:
    """Return the paths each CI variable hides from GitLab scanners; parents match too."""
    removed: dict[int, set[str]] = {}
    for number, exclusion in enumerate(exclusions):
        expressions = [
            re.compile(_doublestar_regex(pattern)) for pattern in exclusion["patterns"]
        ]
        base = exclusion["base"]
        for relative in paths:
            if base and not relative.startswith(base + "/"):
                continue
            parts = (
                relative[len(base) + 1 :].split("/") if base else relative.split("/")
            )
            candidates = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
            if any(
                expression.fullmatch(candidate)
                for expression in expressions
                for candidate in candidates
            ):
                removed.setdefault(number, set()).add(relative)
    return removed


def audit_inventory(
    root: Path, *, generated_exclusions: list[dict] | None = None
) -> dict:
    """Inventory first-party review inputs without imposing a finding-count quota."""
    exclusions = generated_exclusions or []
    files, truncated = iter_files(
        root,
        excluded_dirs=_AUDIT_SKIP,
        excluded_paths=_generated_output_paths(root, exclusions),
        unbounded=True,
    )
    paths = []
    for path in files:
        relative = path.relative_to(root)
        if any(part.lower() in _AUDIT_SKIP for part in relative.parts[:-1]):
            continue
        if path.name in _LOCKFILES or path.name.endswith(
            (".min.js", ".min.css", ".lock")
        ):
            continue
        if (
            path.suffix.lower() in _SOURCE_SUFFIXES
            or path.name.lower()
            in {
                "agents.md",
                ".cursorrules",
                ".gitattributes",
            }
            or _CONTAINER_FILE.fullmatch(path.name)
        ):
            if not _generated_source(path):
                paths.append(relative.as_posix())
    paths = sorted(set(paths) - _gitattributes_generated(root, paths, files))
    gitignored = _gitignored(root, paths, files)
    paths = [path for path in paths if path not in gitignored]
    # DS_/SAST_EXCLUDED_PATHS limit GitLab's scanner jobs only. Those paths stay
    # in this audit, because no scanner covers them; they are reported as such.
    ci_exclusions = _ci_exclusions(root, files)
    skipped = _ci_excluded(paths, ci_exclusions)
    for number, exclusion in enumerate(ci_exclusions):
        exclusion["scanner_skipped_files"] = len(skipped.get(number, ()))
    return {
        "files": paths,
        "guidance_files": sorted(
            path.relative_to(root).as_posix()
            for path in files
            if _is_project_guidance(path.relative_to(root).as_posix())
        ),
        "truncated": truncated,
        "reviews": {},
        "completed_phases": [],
        "generated_exclusions": exclusions,
        "ci_exclusions": ci_exclusions,
        "gitignored_file_count": len(gitignored),
    }


def _is_project_guidance(relative: str) -> bool:
    """Identify project AI instruction and skill files, not their executable helpers."""
    lowered = relative.lower()
    name = lowered.rsplit("/", 1)[-1]
    return (
        name in _GUIDANCE_NAMES
        or lowered.endswith(_GUIDANCE_FILE_SUFFIXES)
        or lowered == _COPILOT_INSTRUCTIONS
        or lowered.endswith("/" + _COPILOT_INSTRUCTIONS)
        or (name == _SKILL_FILE and _SKILLS_DIRECTORY in lowered.split("/")[:-1])
        or (
            lowered.endswith(_GUIDANCE_SUFFIXES)
            and any(
                ("/" + directory + "/") in ("/" + lowered)
                for directory in _GUIDANCE_DIRECTORIES
            )
        )
    )


def forced_high_risk(relative: str) -> str | None:
    """Return why a path must be reviewed at high risk, or None; tests are exempt."""
    if _TEST_PATH.search(relative) or _TEST_CLASS.search(relative):
        return None
    name = relative.rsplit("/", 1)[-1]
    lowered = name.lower()
    if _CONTAINER_FILE.fullmatch(name) or lowered in _CI_FILE_NAMES:
        return name
    if lowered.endswith(_SQL_SUFFIX):
        return _SQL_SUFFIX
    if lowered.endswith(_STYLE_SUFFIXES):
        return None
    words = {word.lower() for word in _PATH_WORD.findall(relative)}
    if _NGINX in words and lowered.endswith(_CONF_SUFFIX):
        return _NGINX
    matched = sorted(words & HIGH_RISK_WORDS)
    return ", ".join(matched) if matched else None


def _line_count(path: Path) -> int:
    """Return the number of lines a reviewer could cite in a text file."""
    with path.open(encoding="utf-8", errors="replace") as stream:
        return sum(1 for _ in stream)


def _receipt_line_count(path: Path, line_counts: dict[Path, int]) -> int:
    """Share one line count per cited path within the current receipt batch."""
    if path not in line_counts:
        line_counts[path] = _line_count(path)
    return line_counts[path]


def _check_citations(
    root: Path,
    name: str,
    reviewed_path: Path,
    text: str,
    inventory: list[str],
    line_counts: dict[Path, int],
) -> int:
    """Reject cited lines that do not exist; return how many citations were found."""
    found = 0
    for match in _LINE_CITATION.finditer(text):
        found += 1
        own_lines = _receipt_line_count(reviewed_path, line_counts)
        if not 1 <= int(match.group(1)) <= own_lines:
            error = _RAISE_BAD_CITATION if own_lines else _RAISE_EMPTY_FILE_CITATION
            raise ValueError(error.format(name, match.group(0)))
    for match in _FILE_CITATION.finditer(text):
        cited = match.group(1).removeprefix(_CITATION_CHECKOUT_PREFIX)
        line = int(match.group(2))
        # Skip host:port and other dotted names that are not source files.
        if Path(cited).suffix.lower() not in _SOURCE_SUFFIXES and not (
            _CONTAINER_FILE.fullmatch(cited.rsplit("/", 1)[-1])
        ):
            continue
        found += 1
        if cited == name:
            if 1 <= line <= _receipt_line_count(reviewed_path, line_counts):
                continue
            raise ValueError(_RAISE_BAD_CITATION.format(name, match.group(0)))
        direct = resolve_inside(root, cited)
        if direct is None:
            raise ValueError(_RAISE_BAD_CITATION.format(name, match.group(0)))
        paths = (
            (direct,)
            if direct.is_file()
            else (
                resolve_inside(root, candidate)
                for candidate in inventory
                if candidate.endswith("/" + cited)
            )
        )
        for path in paths:
            if path is None or not path.is_file():
                continue
            if 1 <= line <= _receipt_line_count(path, line_counts):
                break
        else:
            raise ValueError(_RAISE_BAD_CITATION.format(name, match.group(0)))
    return found


def _validate_receipt(
    root: Path,
    path: Path,
    review: dict,
    inventory: list[str],
    line_counts: dict[Path, int],
) -> None:
    """Require a per-category checklist, rejected leads, risk, and known phases."""
    name = review["path"]
    checklist = review.get("checklist")
    if not isinstance(checklist, dict):
        raise ValueError(
            _RAISE_RECEIPT_CHECKLIST.format(name, ", ".join(CHECKLIST_CATEGORIES))
        )
    invalid = [
        category
        for category in CHECKLIST_CATEGORIES
        if not (
            checklist.get(category) == _NO_CANDIDATE
            or (isinstance(checklist.get(category), list) and checklist[category])
        )
    ]
    if invalid:
        raise ValueError(_RAISE_RECEIPT_CHECKLIST.format(name, ", ".join(invalid)))
    for category in CHECKLIST_CATEGORIES:
        if checklist[category] == _NO_CANDIDATE:
            continue
        line_count = _receipt_line_count(path, line_counts)
        for candidate in checklist[category]:
            line = candidate.get("line") if isinstance(candidate, dict) else None
            note = candidate.get("note") if isinstance(candidate, dict) else None
            if (
                not isinstance(line, int)
                or isinstance(line, bool)
                or not 1 <= line <= line_count
                or not isinstance(note, str)
                or not note.strip()
            ):
                raise ValueError(
                    _RAISE_RECEIPT_CANDIDATE.format(name, category, line_count)
                )
            if not _check_citations(root, name, path, note, inventory, line_counts):
                raise ValueError(
                    _RAISE_CANDIDATE_NEEDS_CALLER.format(name, category, line)
                )
    rejected = str(review.get("rejected_leads") or "").lower()
    if not any(
        category in rejected or category.replace("_", " ") in rejected
        for category in CHECKLIST_CATEGORIES
    ):
        raise ValueError(_RAISE_RECEIPT_REJECTED_LEADS.format(name))
    risk = review.get("risk")
    if risk not in _RISK_LEVELS:
        raise ValueError(_RAISE_RECEIPT_RISK.format(name))
    reason = forced_high_risk(name)
    if reason is not None and risk != _HIGH_RISK:
        raise ValueError(_RAISE_FORCED_HIGH_RISK.format(name, reason))
    citations = _check_citations(
        root,
        name,
        path,
        str(review.get("rejected_leads") or ""),
        inventory,
        line_counts,
    )
    if risk == _HIGH_RISK:
        unexplained = [
            category
            for category in DEEP_REVIEW_CATEGORIES
            if checklist[category] == _NO_CANDIDATE
            and category not in rejected
            and category.replace("_", " ") not in rejected
        ]
        if unexplained:
            raise ValueError(
                _RAISE_HIGH_RISK_UNEXPLAINED.format(name, ", ".join(unexplained))
            )
        if not citations and any(
            checklist[category] == _NO_CANDIDATE for category in DEEP_REVIEW_CATEGORIES
        ):
            raise ValueError(_RAISE_UNCITED_GUARD.format(name))
    unknown = set(_phases(review.get("phases"))) - REVIEW_PHASES
    if unknown:
        raise ValueError(_RAISE_RECEIPT_PHASES.format(name, ", ".join(sorted(unknown))))


def _accept_receipt(
    root: Path,
    review: dict,
    updated: dict,
    inventory_paths: set[str],
    line_counts: dict[Path, int],
) -> None:
    """Validate one receipt against the current file and store it in updated."""
    path = resolve_inside(root, review["path"])
    if path is None or review["path"] not in inventory_paths:
        raise ValueError(
            _RAISE_AUDIT_REVIEW_IS_OUTSIDE_THE_INVENTORY.format(review["path"])
        )
    digest = _file_sha256(path)
    supplied = review.get("sha256") or ""
    if supplied and supplied != digest:
        raise ValueError(
            _RAISE_AUDIT_REVIEW_NEEDS_THE_CURRENT_FILE_HASH_AND.format(review["path"])
        )
    if not review["assessment"].strip():
        raise ValueError(
            _RAISE_AUDIT_REVIEW_NEEDS_THE_CURRENT_FILE_HASH_AND.format(review["path"])
        )
    _validate_receipt(root, path, review, updated["files"], line_counts)
    updated["reviews"][review["path"]] = {
        **review,
        "phases": _phases(review.get("phases")),
        "sha256": digest,
    }


@log_task(_AUDIT_COVERAGE_TASK)
def record_audit_coverage(
    root: Path,
    coverage: dict,
    reviews: list[dict],
    phases: list[str],
    *,
    generated_exclusions: list[dict] | None = None,
    not_applicable_phases: dict[str, str] | None = None,
    rejected: list[dict] | None = None,
) -> dict:
    """Validate host attestations against actual files and their current content.

    Without ``rejected`` the first invalid receipt or unsupported phase raises.
    With it, valid receipts are kept, and each invalid receipt or phase is
    appended as ``{"path"|"phase", "reason"}`` so the host resends only those.
    """
    phases = _phases(phases)
    not_applicable = {
        _LEGACY_PHASES.get(phase, phase): reason
        for phase, reason in {
            **(coverage.get("not_applicable_phases") or {}),
            **{
                phase: reason.strip()
                for phase, reason in (not_applicable_phases or {}).items()
                if reason.strip()
            },
        }.items()
    }
    if not set(phases) | set(not_applicable) <= REVIEW_PHASES:
        raise ValueError(_RAISE_UNKNOWN_AUDIT_REVIEW_PHASE)
    exclusions = {
        item["path"]: item for item in coverage.get("generated_exclusions", [])
    }
    exclusions.update({item["path"]: item for item in generated_exclusions or []})
    current = audit_inventory(root, generated_exclusions=list(exclusions.values()))
    inventory_paths = set(current["files"])
    updated = {
        **coverage,
        "files": current["files"],
        "guidance_files": current["guidance_files"],
        "truncated": current["truncated"],
        "generated_exclusions": current["generated_exclusions"],
        "ci_exclusions": current["ci_exclusions"],
        "gitignored_file_count": current["gitignored_file_count"],
        "not_applicable_phases": not_applicable,
        "reviews": {
            key: value
            for key, value in coverage["reviews"].items()
            if key in inventory_paths
        },
    }
    line_counts: dict[Path, int] = {}
    for review in reviews:
        if rejected is None:
            _accept_receipt(root, review, updated, inventory_paths, line_counts)
            continue
        try:
            _accept_receipt(root, review, updated, inventory_paths, line_counts)
        except ValueError as exc:
            rejected.append({"path": review["path"], "reason": str(exc)})
    # A phase is complete only with file evidence or an explicit reason it does not apply.
    recorded = {
        phase
        for review in updated["reviews"].values()
        for phase in _phases(review.get("phases"))
    }
    supported = []
    for phase in phases:
        if phase in recorded or phase in not_applicable:
            supported.append(phase)
        elif rejected is None:
            raise ValueError(_RAISE_PHASE_WITHOUT_EVIDENCE.format(phase))
        else:
            rejected.append(
                {"phase": phase, "reason": _RAISE_PHASE_WITHOUT_EVIDENCE.format(phase)}
            )
    updated["completed_phases"] = sorted(
        set(_phases(coverage["completed_phases"]))
        | set(supported)
        | set(not_applicable)
    )
    return updated


def audit_candidate_notes(coverage: dict) -> list[dict]:
    """Return every receipt's candidate lines so the report is built from durable notes."""
    return [
        {"path": path, "category": category, **candidate}
        for path, review in sorted((coverage.get("reviews") or {}).items())
        for category in CHECKLIST_CATEGORIES
        if isinstance((review.get("checklist") or {}).get(category), list)
        for candidate in review["checklist"][category]
    ]


def audit_rejected_leads(coverage: dict) -> list[dict]:
    """Return each file's rejected leads so section 9 is not rebuilt from memory."""
    return [
        {"path": path, "rejected_leads": review["rejected_leads"]}
        for path, review in sorted((coverage.get("reviews") or {}).items())
        if str(review.get("rejected_leads") or "").strip()
    ]


def generator_config_paths(paths: list[str]) -> list[str]:
    """Return inventory paths whose names are build or generator configuration."""
    selected = []
    for relative in paths:
        name = relative.rsplit("/", 1)[-1].lower()
        if (
            name in _GENERATOR_CONFIG_FILE_NAMES
            or name.endswith(_GENERATOR_CONFIG_SUFFIXES)
            or name.startswith(_GENERATOR_CONFIG_NAME_PREFIXES)
        ):
            selected.append(relative)
    return selected


def audit_coverage_gaps(root: Path, coverage: dict) -> dict:
    """Reject partial, changed, or truncated scans instead of presenting them as complete."""
    current = audit_inventory(
        root, generated_exclusions=coverage.get("generated_exclusions", [])
    )
    missing = []
    for name in current["files"]:
        review = coverage["reviews"].get(name)
        path = resolve_inside(root, name)
        if review is None or path is None or review["sha256"] != _file_sha256(path):
            missing.append(name)
    return {
        "remaining_files": missing,
        "total_files": len(current["files"]),
        "reviewed_files": len(current["files"]) - len(missing),
        "remaining_phases": sorted(
            REVIEW_PHASES - set(_phases(coverage["completed_phases"]))
        )
        if current["files"]
        else [],
        "truncated": current["truncated"] or coverage["truncated"],
    }


_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{6}Z$")
_UNSAFE_NAME = re.compile(r'[<>:"/\\|?*\[\]\x00-\x1f]')
_MAX_PROJECT_NAME_BYTES = 96
_PROJECT_NAME_DIGEST_LENGTH = 12
_FALLBACK_PROJECT_NAME = "gitlab-project"
_SELECTABLE = re.compile(r"^###\s+(?:\d+\.\s+)?selectable findings$", re.IGNORECASE)
_ITEM = re.compile(
    r"^-\s+([A-Z][A-Z0-9]{1,8})\s+\|\s+([^|]+?)\s+\|\s+([^|]+?)\s+\|\s+(.+?)\s*$"
)
_QUALITY_FINDINGS_SECTION = "Functional, reliability, performance, and quality findings"
_SECURITY_FINDINGS_SECTION = "Security findings"
# Section titles from the prompt's "Output format"; numbering and heading level may vary.
REQUIRED_REPORT_SECTIONS = (
    "Scope summary",
    _QUALITY_FINDINGS_SECTION,
    _SECURITY_FINDINGS_SECTION,
    "Verification performed",
    "Recommended fix order",
    "Limitations",
    "Selectable findings",
    "Unfinished work",
    "Investigated and rejected",
)
_HEADING = re.compile(r"^#{2,4}\s+(?:\d+\.\s+)?(.+?)\s*$")
_LINKED_LOCATION = re.compile(r"^\[[^\]]+\]\([^)\s]+#L\d+\)$")
_MISSING_SECTION = "Missing required section: {}"
_UNLINKED_LOCATION = (
    "Selectable finding {} location is not a Markdown link with a #L line: {}"
)
_FINDINGS_TABLE_HEADER_PREFIX = ["ID", "Severity", "Issue Type"]
_POTENTIAL_SOLUTION_COLUMN = "Potential Solution"
_FINDINGS_TABLE_SECTIONS = tuple(
    title.lower() for title in (_QUALITY_FINDINGS_SECTION, _SECURITY_FINDINGS_SECTION)
)
_TABLE_CELL_SEPARATOR = re.compile(r"(?<!\\)\|")
_TABLE_DIVIDER = re.compile(r":?-{3,}:?")
_MISSING_POTENTIAL_SOLUTION_COLUMN = "Missing {} column in findings table: {}"
_EMPTY_POTENTIAL_SOLUTION = "Finding {} has no {}"


def _potential_solution_issues(lines: list[str]) -> list[str]:
    """Check finding tables without interpreting proposals as selectable items."""
    issues = []
    section = ""
    column = None
    for raw in lines:
        line = raw.strip()
        if heading := _HEADING.fullmatch(line):
            section = heading[1]
        if not (
            section.lower().startswith(_FINDINGS_TABLE_SECTIONS)
            and line.startswith("|")
            and line.endswith("|")
        ):
            column = None
            continue
        cells = [cell.strip() for cell in _TABLE_CELL_SEPARATOR.split(line[1:-1])]
        if cells[: len(_FINDINGS_TABLE_HEADER_PREFIX)] == _FINDINGS_TABLE_HEADER_PREFIX:
            if _POTENTIAL_SOLUTION_COLUMN in cells:
                column = cells.index(_POTENTIAL_SOLUTION_COLUMN)
            else:
                column = None
                issues.append(
                    _MISSING_POTENTIAL_SOLUTION_COLUMN.format(
                        _POTENTIAL_SOLUTION_COLUMN, section
                    )
                )
        elif column is not None and not _TABLE_DIVIDER.fullmatch(cells[0]):
            if column >= len(cells) or not cells[column]:
                issues.append(
                    _EMPTY_POTENTIAL_SOLUTION.format(
                        cells[0], _POTENTIAL_SOLUTION_COLUMN
                    )
                )
    return issues


def audit_format_issues(text: str) -> list[str]:
    """List departures from the prompt's report structure, links, and finding tables."""
    lines = text.splitlines()
    headings = [
        matched.group(1).lower()
        for line in lines
        if (matched := _HEADING.match(line.strip()))
    ]
    issues = [
        _MISSING_SECTION.format(section)
        for section in REQUIRED_REPORT_SECTIONS
        if not any(heading.startswith(section.lower()) for heading in headings)
    ]
    issues.extend(
        _UNLINKED_LOCATION.format(item["id"], item["location"])
        for item in audit_items(text)
        if not _LINKED_LOCATION.fullmatch(item["location"])
    )
    return issues + _potential_solution_issues(lines)


_AUDIT_PROMPT_TEXT: str | None = None
_AUDIT_FIX_RULES_TEXT: str | None = None


def audit_fix_rules() -> str:
    """Return the fix-phase rules, sent only once a human has selected audit items."""
    global _AUDIT_FIX_RULES_TEXT
    if _AUDIT_FIX_RULES_TEXT is None:
        _AUDIT_FIX_RULES_TEXT = (
            files("gitlab_security_mcp.audit")
            .joinpath("software_audit_fix_rules.md")
            .read_text(encoding="utf-8")
        )
    return _AUDIT_FIX_RULES_TEXT


def audit_prompt() -> str:
    """Return the shipped meta-audit prompt, including its placeholders.

    The file is read once per process. Later renders reuse that text so a
    continuation does not open the prompt again.
    """
    global _AUDIT_PROMPT_TEXT
    if _AUDIT_PROMPT_TEXT is None:
        _AUDIT_PROMPT_TEXT = (
            files("gitlab_security_mcp.audit")
            .joinpath("software_audit_prompt.md")
            .read_text(encoding="utf-8")
        )
    return _AUDIT_PROMPT_TEXT


_LANGUAGE_CONTRACT_HEADING = "## Language contracts"
_LANGUAGE_CONTRACT_NEXT = "## Risk triage"
_JAVA_CONTRACT = "- **Java "
_JAVASCRIPT_CONTRACT = "- **JavaScript:"
_TYPESCRIPT_CONTRACT = "- **TypeScript:"
_DOTNET_CONTRACT = "- **C# and .NET:"
_CONTAINER_CONTRACT = "- **Dockerfile and nginx:"
_OTHER_LANGUAGE_CONTRACT = "- **Other languages,"
_ALL_LANGUAGE_CONTRACTS = frozenset(
    {
        _JAVA_CONTRACT,
        _JAVASCRIPT_CONTRACT,
        _TYPESCRIPT_CONTRACT,
        _DOTNET_CONTRACT,
        _CONTAINER_CONTRACT,
        _OTHER_LANGUAGE_CONTRACT,
    }
)
_JAVA_BUILD_NAMES = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    }
)
_JAVASCRIPT_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte"})
_TYPESCRIPT_SUFFIXES = frozenset({".ts", ".tsx"})
_DOTNET_SUFFIXES = frozenset({".cs", ".fs", ".vb", ".cshtml", ".razor"})
_DOTNET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
_DOTNET_NAMES = frozenset({"global.json"})
_NODE_MANIFEST = "package.json"
_OTHER_LANGUAGE_SUFFIXES = frozenset(
    {
        ".py",
        ".cr",
        ".kt",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".sql",
    }
)


def _kept_language_contracts(paths: list[str]) -> frozenset[str]:
    """Return the language bullets the inventory can exercise."""
    if not paths:
        return _ALL_LANGUAGE_CONTRACTS
    kept: set[str] = set()
    for relative in paths:
        base = relative.replace("\\", "/").rsplit("/", 1)[-1]
        lowered = base.lower()
        suffix = Path(lowered).suffix
        if suffix == ".java" or lowered in _JAVA_BUILD_NAMES:
            kept.add(_JAVA_CONTRACT)
        elif suffix in _TYPESCRIPT_SUFFIXES:
            kept.add(_TYPESCRIPT_CONTRACT)
        elif suffix in _JAVASCRIPT_SUFFIXES or lowered == _NODE_MANIFEST:
            kept.add(_JAVASCRIPT_CONTRACT)
        elif (
            suffix in _DOTNET_SUFFIXES
            or lowered.endswith(_DOTNET_PROJECT_SUFFIXES)
            or lowered in _DOTNET_NAMES
        ):
            kept.add(_DOTNET_CONTRACT)
        elif _CONTAINER_FILE.fullmatch(base) or "nginx" in lowered:
            kept.add(_CONTAINER_CONTRACT)
        elif suffix in _OTHER_LANGUAGE_SUFFIXES:
            kept.add(_OTHER_LANGUAGE_CONTRACT)
    return frozenset(kept) if kept else _ALL_LANGUAGE_CONTRACTS


def _limit_language_contracts(text: str, paths: list[str]) -> str:
    """Drop language-contract bullets the checkout inventory does not use."""
    kept = _kept_language_contracts(paths)
    if kept == _ALL_LANGUAGE_CONTRACTS:
        return text
    start = text.find(_LANGUAGE_CONTRACT_HEADING)
    end = text.find(_LANGUAGE_CONTRACT_NEXT, start)
    if start < 0 or end < 0:
        return text
    lines = [
        line
        for line in text[start:end].splitlines(keepends=True)
        if not line.startswith("- **")
        or any(line.startswith(prefix) for prefix in kept)
    ]
    return text[:start] + "".join(lines) + text[end:]


def render_audit_prompt(
    when: datetime, revision: str, paths: list[str] | None = None
) -> str:
    """Fill the prompt's date and revision, and keep only applicable language rules."""
    text = audit_prompt()
    rendered = text.replace(
        "{{CURRENT_DATE}}", when.astimezone(UTC).date().isoformat()
    ).replace("{{GIT_COMMIT_SHA_OR_BRANCH}}", revision)
    if paths is None:
        return rendered
    return _limit_language_contracts(rendered, paths)


def project_file_name(project_path: str | None, fallback: str) -> str:
    """Return a bounded project stem with room for report and archive suffixes."""
    raw = (project_path or "").strip().replace("\\", "/").strip("/")
    segment = raw.rsplit("/", 1)[-1] if raw else fallback
    cleaned = _UNSAFE_NAME.sub("-", segment).strip(" .")
    if not cleaned:
        return _FALLBACK_PROJECT_NAME
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= _MAX_PROJECT_NAME_BYTES:
        return cleaned
    digest = hashlib.sha256(encoded).hexdigest()[:_PROJECT_NAME_DIGEST_LENGTH]
    prefix = encoded[: _MAX_PROJECT_NAME_BYTES - len(digest) - len("-")]
    return f"{prefix.decode('utf-8', errors='ignore').rstrip(' .')}-{digest}"


def audit_report_path(project_name: str, when: datetime, root: Path) -> Path:
    """Return the home-directory report path for one checkout and UTC moment.

    The clock portion uses ``YYYY-MM-DDTHHMMSSZ``. That is ISO 8601 basic time,
    and it is a legal Windows file name because it contains no colons. The
    checkout token keeps two repositories that share a project name apart.
    """
    stamp = when.astimezone(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    if _STAMP.fullmatch(stamp) is None:
        raise ValueError(_RAISE_AUDIT_TIMESTAMP_IS_NOT_USABLE_IN_A_FILE.format(stamp))
    identity = checkout_file_id(root)
    return Path.home() / f"{project_name}_{stamp}_{identity}_software_audit_report.md"


def audit_items(text: str) -> list[dict[str, str]]:
    """Return the checkbox rows from the report's selectable-findings section.

    Lines outside that section are ignored, so prose and tables cannot add a fix.
    """
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    collecting = False
    for raw in text.splitlines():
        line = raw.strip()
        if _SELECTABLE.fullmatch(line):
            collecting = True
            continue
        if not collecting:
            continue
        if line.startswith("### "):
            break
        matched = _ITEM.match(line)
        if matched is None:
            continue
        item_id, severity, location, problem = (
            part.strip() for part in matched.groups()
        )
        if item_id in seen:
            continue
        seen.add(item_id)
        items.append(
            {
                "id": item_id,
                "severity": severity,
                "location": location,
                "problem": problem,
            }
        )
    return items


def audit_has_no_findings(text: str) -> bool:
    """Recognize an explicit empty selectable section, not missing report content."""
    collecting = False
    content = []
    for raw in text.splitlines():
        line = raw.strip()
        if _SELECTABLE.fullmatch(line):
            collecting = True
            continue
        if collecting:
            if line.startswith("### "):
                break
            if line:
                content.append(line)
    return content == [NO_SELECTABLE_FINDINGS]


def choice_labels() -> list[dict[str, str]]:
    """Return the three closing questions in display order."""
    return [{"id": key, "label": label} for key, label in _CHOICES.items()]


def normalize_choice(value: str | None) -> str | None:
    """Return a known choice id, or None when the value is absent or unknown."""
    if value in _CHOICES or value == "generate_report":
        return value
    return None
