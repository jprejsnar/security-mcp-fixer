"""Read the cited publisher pages before a local security edit.

A fix is authorized only after this run retrieves the pages for the cited
language, manifest, or configuration. Cached or remembered publisher guidance
is not enough. Named CVE and CWE record pages are informational and cannot
block a code edit; a failed named record still blocks a false positive.
Bodies are hashed and discarded on the engine.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path

import httpx

from gitlab_security_mcp.commands import progress_sink
from gitlab_security_mcp.fanout import map_ordered
from gitlab_security_mcp.util import PROGRESS_PUBLISH_FAILURES, timed_http_stream

# Publishers named by the remediation contract. Each marker must appear in
# the live page, which rejects an empty or unrelated response.
REQUIRED_DOCS = (
    ("docker", "https://docs.docker.com/reference/dockerfile/", "Dockerfile"),
    ("nginx", "https://nginx.org/en/docs/", "nginx"),
    (
        "gitlab",
        "https://docs.gitlab.com/user/application_security/",
        "Application security",
    ),
    ("java", "https://docs.oracle.com/en/java/javase/", "Java"),
    ("node", "https://nodejs.org/docs/latest/api/", "Node.js"),
    ("angular", "https://angular.dev/overview", "Angular"),
    ("crystal", "https://crystal-lang.org/reference/", "Crystal"),
    ("microsoft", "https://learn.microsoft.com/en-us/", "Microsoft"),
    (
        "dotnet",
        "https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/overview",
        ".NET 10",
    ),
    ("typescript", "https://www.typescriptlang.org/docs/", "TypeScript"),
    (
        "typescript_build",
        "https://www.typescriptlang.org/docs/handbook/project-references.html",
        "Project References",
    ),
    ("pnpm", "https://pnpm.io/settings/dependency-resolution", "overrides"),
    ("npm", "https://docs.npmjs.com/cli/v11/configuring-npm/package-json", "overrides"),
    ("yarn", "https://yarnpkg.com/configuration/manifest", "resolutions"),
    (
        "gradle_constraints",
        "https://docs.gradle.org/current/userguide/dependency_constraints.html",
        "constraint",
    ),
    (
        "gradle_resolution",
        "https://docs.gradle.org/current/userguide/resolution_rules.html",
        "Forcing Dependency Versions",
    ),
    (
        "gradle_inspection",
        "https://docs.gradle.org/current/userguide/viewing_debugging_dependencies.html",
        "dependencyInsight",
    ),
    (
        "gradle_properties",
        "https://docs.gradle.org/current/userguide/build_environment.html",
        "gradle.properties",
    ),
    (
        "maven",
        "https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html",
        "Dependency Management",
    ),
    (
        "vscode_nuget",
        "https://code.visualstudio.com/docs/csharp/package-management",
        "NuGet",
    ),
    ("rider_nuget", "https://www.jetbrains.com/help/rider/Using_NuGet.html", "NuGet"),
    (
        "nuget_central",
        "https://learn.microsoft.com/en-us/nuget/consume-packages/central-package-management",
        "Directory.Packages.props",
    ),
    (
        "nuget_references",
        "https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files",
        "PackageReference",
    ),
    (
        "javascript",
        "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
        "JavaScript",
    ),
    ("python", "https://docs.python.org/3/", "Python"),
    ("csharp", "https://learn.microsoft.com/en-us/dotnet/csharp/", "C#"),
    ("cve", "https://www.cve.org/", "CVE"),
    ("cwe", "https://cwe.mitre.org/", "CWE"),
    ("nsa", "https://www.nsa.gov/Cybersecurity/", "Cybersecurity"),
    ("nist", "https://nvd.nist.gov/", "NVD"),
)
ALLOWED_HOSTS = frozenset(
    {
        "docs.docker.com",
        "docs.kics.io",
        "alpinelinux.org",
        "nginx.org",
        "docs.gitlab.com",
        "docs.oracle.com",
        "nodejs.org",
        "developer.mozilla.org",
        "docs.python.org",
        "angular.dev",
        "crystal-lang.org",
        "learn.microsoft.com",
        "www.typescriptlang.org",
        "pnpm.io",
        "docs.npmjs.com",
        "yarnpkg.com",
        "docs.gradle.org",
        "maven.apache.org",
        "code.visualstudio.com",
        "www.jetbrains.com",
        "www.cve.org",
        "cwe.mitre.org",
        "www.nsa.gov",
        "nvd.nist.gov",
    }
)
logger = logging.getLogger("gitlab_security_mcp")
_LOG_DOC_URL_REJECTED = "Official documentation URL was rejected for %s: %s"
_LOG_DOC_READ_FAILED = "Official documentation page could not be read for %s: %s"
_LOG_COULD_NOT_READ_OFFICIAL_DOCUMENTATION_PAGE = (
    "Could not read official documentation page %s"
)
_LOG_COULD_NOT_PUBLISH_DOCUMENTATION_PROGRESS = (
    "Could not publish documentation progress"
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE = re.compile(r"CWE-(\d{1,5})", re.IGNORECASE)
_MAX_BODY = 1_000_000
_MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
_DOCUMENT_TOO_LARGE = (
    "Documentation response exceeds the full-page digest limit ({} bytes)"
)
_MAX_IDENTIFIERS = 4
_MAX_SOURCE_CACHE = 128
_HTTP_TIMEOUT_SECONDS = 20.0
_HTTP_OK = 200
_PROGRESS_BAR_WIDTH = 20
INFORMATIONAL_SECURITY_DOCS = frozenset({"cve", "cwe", "nsa", "nist"})


class _DocumentTooLarge(ValueError):
    """A response cannot be hashed completely within the document budget."""


@dataclass(frozen=True)
class DocSource:
    """One retrieved page, without its body."""

    name: str
    url: str
    ok: bool
    status_code: int | None
    sha256: str | None
    error: str | None
    required: bool = True
    reused: bool = False

    def as_dict(self) -> dict:
        """Return the page result for evidence and reports."""
        result = {
            "name": self.name,
            "url": self.url,
            "ok": self.ok,
            "status_code": self.status_code,
            "sha256": self.sha256,
            "error": self.error,
            "required": self.required,
        }
        if self.reused:
            result["reused"] = True
        return result


@dataclass(frozen=True)
class DocReview:
    """Receipts for every required page, including explicitly marked source-review reuse."""

    sources: tuple[DocSource, ...]

    @property
    def complete(self) -> bool:
        """Require publisher checks without gating on security-reference availability."""
        return bool(self.sources) and all(
            item.ok or not item.required for item in self.sources
        )

    def reason(self) -> str:
        """Explain a complete read or name the pages that blocked the edit."""
        failed = [
            f"{item.name} ({item.error or item.status_code})"
            for item in self.sources
            if not item.ok and item.required
        ]
        if not failed:
            missing = [
                item.name for item in self.sources if not item.ok and not item.required
            ]
            if missing:
                return (
                    "Required publisher documentation was read. Security-reference data unavailable (informational): "
                    + ", ".join(missing)
                )
            return "Current official documentation was read before the edit."
        return (
            "Official documentation was not read completely, so nothing was changed: "
            + ", ".join(failed)
        )

    def as_list(self) -> list[dict]:
        """Return page results without response bodies."""
        return [item.as_dict() for item in self.sources]


type BatchDocumentation = dict[tuple[str, str, tuple[str, ...]], DocSource]
_batch_documentation: ContextVar[BatchDocumentation | None] = ContextVar(
    "batch_documentation", default=None
)


@contextmanager
def reuse_batch_documentation(receipts: BatchDocumentation):
    """Share successful standard-page receipts only within this approved batch."""
    token = _batch_documentation.set(receipts)
    try:
        yield
    finally:
        _batch_documentation.reset(token)


class OfficialDocs:
    """Fetch the required publisher pages with one owned or injected client.

    Independent pages are requested together. The lock is held for the whole
    read, so close waits until those requests finish and cannot retire the
    client underneath them. Read-only source reviews share bounded receipts
    within one run; physical edits always fetch fresh pages. Bodies are discarded
    after hashing, and an injected client stays open.
    """

    def __init__(
        self, *, http: httpx.Client | None = None, http_log_path: Path | None = None
    ):
        """Retain a caller-owned client, or open one with redirects enabled."""
        self._owns_http = http is None
        self.http_log_path = http_log_path
        self.http = (
            http
            if http is not None
            else httpx.Client(timeout=_HTTP_TIMEOUT_SECONDS, follow_redirects=True)
        )
        self._lock = threading.RLock()
        self._closed = False
        self._source_run: object | None = None
        self._source_cache: dict[tuple[str, str, tuple[str, ...]], DocSource] = {}

    def close(self) -> None:
        """Close the owned HTTP client once. An injected client stays open."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._source_cache.clear()
            self._source_run = None
            if self._owns_http:
                self.http.close()

    def __enter__(self) -> OfficialDocs:
        """Return this client for a context manager."""
        return self

    def __exit__(self, *_exc: object) -> None:
        """Close the owned HTTP client when the context ends."""
        self.close()

    def read_before_fix(
        self, finding: dict, doc_pages: list[dict] | None = None
    ) -> DocReview:
        """Read every required publisher page and any rule-specific page.

        ``doc_pages`` entries supply a name, an https URL, and the phrases
        that must still appear before that rule can change a line. Network
        and response failures block required publisher reads only; failed
        security-reference pages are retained as informational evidence.
        """
        batch = _batch_documentation.get()
        if batch is None:
            return self._review(finding, doc_pages or [], {})
        custom_pages = doc_pages or []
        with self._lock:
            if self._closed:
                return self._review(finding, custom_pages, {})
            review = self._review(
                finding,
                custom_pages,
                batch,
                reuse_label="approved batch",
                reuse_records=True,
            )
            for page, source in zip(
                _pages_for(finding, custom_pages), review.sources, strict=True
            ):
                if (
                    (page.get("catalog") or not page.get("required", True))
                    and source.ok
                    and source.status_code == _HTTP_OK
                    and source.sha256
                ):
                    key = (page["name"], page["url"], tuple(page["markers"]))
                    batch[key] = source
                    if len(batch) > _MAX_SOURCE_CACHE:
                        batch.pop(next(iter(batch)))
            return review

    def read_for_source(self, finding: dict, *, run_key: object) -> DocReview:
        """Share bounded read-only receipts within one live run, never across edits."""
        with self._lock:
            if self._closed:
                return self._review(finding, [], {})
            if self._source_run is not run_key:
                self._source_run = run_key
                self._source_cache.clear()
            review = self._review(
                finding,
                [],
                self._source_cache,
                reuse_label="shared source review",
                reuse_records=True,
            )
            for page, source in zip(
                _pages_for(finding, []), review.sources, strict=True
            ):
                if not (
                    (source.ok and source.status_code == _HTTP_OK and source.sha256)
                    or (page.get("catalog") and not page["required"])
                ):
                    continue
                key = (page["name"], page["url"], tuple(page["markers"]))
                self._source_cache.pop(key, None)
                self._source_cache[key] = replace(source, reused=False)
                while len(self._source_cache) > _MAX_SOURCE_CACHE:
                    self._source_cache.pop(next(iter(self._source_cache)))
            return review

    def read_for_existing_fix(
        self,
        finding: dict,
        prior_sources: list[dict],
        doc_pages: list[dict] | None = None,
    ) -> DocReview:
        """Reuse successful exact-page evidence for an unchanged, already-applied edit.

        New issue references and rule pages are still fetched for this finding.
        This must not authorize another physical write; read_before_fix stays fresh.
        """
        prior = {
            (source.get("name"), source.get("url")): source
            for source in prior_sources
            if source.get("ok")
            and source.get("status_code") == _HTTP_OK
            and source.get("sha256")
        }
        reusable = {}
        for page in _pages_for(finding, []):
            identity = (page["name"], page["url"])
            if identity in prior:
                reusable[(*identity, tuple(page["markers"]))] = DocSource(
                    **prior[identity]
                )
        return self._review(finding, doc_pages or [], reusable, reuse_records=True)

    def _review(
        self,
        finding: dict,
        doc_pages: list[dict],
        reusable: dict,
        *,
        reuse_label: str = "shared edit",
        reuse_records: bool = False,
    ) -> DocReview:
        """Read current requirements without inventing requests for reused metadata."""
        with self._lock:
            if self._closed:
                return DocReview(
                    (
                        DocSource(
                            "documentation",
                            "",
                            False,
                            None,
                            None,
                            "Documentation client is closed",
                        ),
                    )
                )
            pages = _pages_for(finding, doc_pages)
            sink = progress_sink.get()
            results: dict[int, DocSource] = {}
            pending = []
            for index, page in enumerate(pages):
                cached = (
                    reusable.get((page["name"], page["url"], tuple(page["markers"])))
                    if page.get("catalog")
                    or (reuse_records and not page.get("required", True))
                    else None
                )
                if cached is None:
                    pending.append((index, page))
                else:
                    results[index] = replace(cached, reused=True)
            completed = len(results)
            progress_lock = threading.Lock()

            def notify() -> None:
                """Report completed requests, not whether optional sources had records."""
                total = len(pages)
                filled = (
                    completed * _PROGRESS_BAR_WIDTH // total
                    if total
                    else _PROGRESS_BAR_WIDTH
                )
                message = (
                    f"Documentation [{'#' * filled}{'.' * (_PROGRESS_BAR_WIDTH - filled)}] "
                    f"{completed}/{total} "
                    + (
                        f"pages checked ({reuse_label})"
                        if reusable
                        else "requests completed"
                    )
                )
                logger.info(message)
                if sink is not None:
                    try:
                        sink(message)
                    except PROGRESS_PUBLISH_FAILURES:
                        logger.warning(
                            _LOG_COULD_NOT_PUBLISH_DOCUMENTATION_PROGRESS, exc_info=True
                        )

            def read(item: tuple[int, dict]) -> tuple[int, DocSource]:
                """Advance the live bar as each concurrent documentation request ends."""
                nonlocal completed
                index, page = item
                result = self._read_guarded(page)
                with progress_lock:
                    completed += 1
                    notify()
                return index, result

            notify()
            # The lock stays held so close cannot drop the client mid-request.
            # Each page is still fetched on its own worker.
            results.update(map_ordered(read, pending))
            return DocReview(tuple(results[index] for index in range(len(pages))))

    def _read_guarded(self, page: dict) -> DocSource:
        """Keep one page failure from discarding the other page results."""
        try:
            return replace(self._read_page(page), required=page.get("required", True))
        except Exception as exc:
            logger.exception(
                _LOG_COULD_NOT_READ_OFFICIAL_DOCUMENTATION_PAGE, page.get("url")
            )
            return DocSource(
                str(page.get("name") or "documentation"),
                str(page.get("url") or ""),
                False,
                None,
                None,
                type(exc).__name__,
                required=page.get("required", True),
            )

    def _read_page(self, page: dict) -> DocSource:
        """Fetch one allowlisted page and require each marker in its body."""
        name = str(page["name"])
        url = str(page["url"])
        markers = tuple(str(marker) for marker in page["markers"] if str(marker))
        if not markers:
            return DocSource(
                name, url, False, None, None, "The page has no required phrases"
            )
        try:
            parsed = httpx.URL(url)
        except httpx.HTTPError as exc:
            logger.warning(_LOG_DOC_URL_REJECTED, name, exc, exc_info=True)
            return DocSource(
                name, url, False, None, None, "URL is not an allowlisted https document"
            )
        if parsed.scheme != "https" or parsed.host not in ALLOWED_HOSTS:
            return DocSource(
                name, url, False, None, None, "URL is not an allowlisted https document"
            )
        try:
            with timed_http_stream(
                self.http,
                "GET",
                url,
                source="documentation",
                log_path=self.http_log_path,
                headers={
                    "User-Agent": "gitlab-security-mcp",
                    "Accept": "text/html,application/json",
                },
            ) as response:
                status_code = response.status_code
                final_host = response.url.host
                digest, body = _hashed_prefix(response)
        except _DocumentTooLarge as exc:
            logger.warning(_LOG_DOC_READ_FAILED, name, exc, exc_info=True)
            return DocSource(name, url, False, status_code, None, str(exc))
        except httpx.HTTPError as exc:
            logger.warning(_LOG_DOC_READ_FAILED, name, exc, exc_info=True)
            return DocSource(name, url, False, None, None, type(exc).__name__)
        if status_code != _HTTP_OK:
            return DocSource(
                name,
                url,
                False,
                status_code,
                digest,
                f"HTTP {status_code}",
            )
        if final_host not in ALLOWED_HOSTS:
            return DocSource(
                name,
                url,
                False,
                status_code,
                digest,
                "Redirect left the allowlisted hosts",
            )
        folded = body.casefold()
        missing = [marker for marker in markers if marker.casefold() not in folded]
        if missing:
            return DocSource(
                name,
                url,
                False,
                status_code,
                digest,
                "Page no longer contains: " + ", ".join(missing),
            )
        return DocSource(name, url, True, status_code, digest, None)


def _hashed_prefix(response: httpx.Response) -> tuple[str, str]:
    """Hash every response byte and retain only the marker-search prefix.

    The digest is the change record for the page that authorized an edit.
    Bytes after the retained prefix are included in the digest and dropped.
    An oversized page fails instead of yielding an apparently complete digest.
    """
    hasher = hashlib.sha256()
    prefix = bytearray()
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > _MAX_DOCUMENT_BYTES:
            raise _DocumentTooLarge(_DOCUMENT_TOO_LARGE.format(_MAX_DOCUMENT_BYTES))
        hasher.update(chunk)
        if len(prefix) < _MAX_BODY:
            prefix.extend(chunk[: _MAX_BODY - len(prefix)])
    encoding = response.encoding or "utf-8"
    return hasher.hexdigest(), bytes(prefix).decode(encoding, errors="replace")


_MANIFEST_PUBLISHERS = {
    "package.json": ("node",),
    "package-lock.json": ("node",),
    "pnpm-lock.yaml": ("node",),
    "yarn.lock": ("node",),
    "pom.xml": ("java",),
    "build.gradle": ("java",),
    "build.gradle.kts": ("java",),
    "settings.gradle": ("java",),
    "settings.gradle.kts": ("java",),
    "libs.versions.toml": ("java",),
    "nuget.config": ("csharp", "dotnet"),
    "directory.packages.props": ("csharp", "dotnet"),
    "packages.lock.json": ("csharp", "dotnet"),
}
_ECOSYSTEM_PUBLISHERS = {
    "npm": ("node", "typescript_build", "pnpm"),
    "nuget": (
        "csharp",
        "dotnet",
        "vscode_nuget",
        "rider_nuget",
        "nuget_central",
        "nuget_references",
    ),
    "maven": ("java",),
}
MANAGER_PUBLISHERS = {
    "gradle": (
        "gradle_constraints",
        "gradle_resolution",
        "gradle_inspection",
        "gradle_properties",
    ),
    "maven": ("maven",),
    "npm": ("typescript_build", "pnpm", "npm"),
    "pnpm": ("typescript_build", "pnpm"),
    "yarn": ("typescript_build", "pnpm", "yarn"),
    "nuget": ("vscode_nuget", "rider_nuget", "nuget_central", "nuget_references"),
}


def manager_documentation(plan: dict) -> list[str]:
    """Name the live manager guidance the hosting AI must review, not merely fetch."""
    wanted = MANAGER_PUBLISHERS.get(str(plan.get("manager") or ""), ())
    return [url for name, url, _marker in REQUIRED_DOCS if name in wanted]


def publisher_names_for(finding: dict) -> tuple[str, ...]:
    """Select the publisher pages that match the cited file.

    Import the language map here so documentation loading does not cycle
    through the source-review module that already imports this one.
    """
    from gitlab_security_mcp.review.source_findings import config_kind, source_languages

    selected: set[str] = set()
    for relative in _cited_paths(finding):
        selected.update(source_languages(relative))
        if config_kind(relative) == "gitlab_ci":
            selected.add("gitlab")
        name = Path(relative).name.lower()
        selected.update(_MANIFEST_PUBLISHERS.get(name, ()))
        if name.endswith((".csproj", ".fsproj", ".vbproj")):
            selected.update(("csharp", "dotnet"))
    proposed = finding.get("proposedFix")
    ecosystem = ""
    if isinstance(proposed, dict):
        ecosystem = str(proposed.get("ecosystem") or "")
        selected.update(MANAGER_PUBLISHERS.get(str(proposed.get("manager") or ""), ()))
    if any(
        Path(path).name
        in {
            "build.gradle",
            "build.gradle.kts",
            "gradle.properties",
            "libs.versions.toml",
        }
        for path in _cited_paths(finding)
    ):
        selected.update(MANAGER_PUBLISHERS["gradle"])
    selected.update(_ECOSYSTEM_PUBLISHERS.get(ecosystem.lower(), ()))
    return tuple(name for name, _url, _marker in REQUIRED_DOCS if name in selected)


def _cited_paths(finding: dict) -> list[str]:
    """Collect the cited file and the manifest paths a package plan will edit."""
    paths: list[str] = []
    location = finding.get("location")
    if isinstance(location, dict) and location.get("file"):
        paths.append(str(location["file"]))
    proposed = finding.get("proposedFix")
    if isinstance(proposed, dict):
        paths.extend(str(item) for item in proposed.get("files") or [] if str(item))
    return paths


def _pages_for(finding: dict, doc_pages: list[dict]) -> list[dict]:
    """Build the cited publisher pages plus named CVE or CWE records."""
    wanted = set(publisher_names_for(finding))
    pages = [
        {
            "name": name,
            "url": url,
            "markers": (marker,),
            "required": name not in INFORMATIONAL_SECURITY_DOCS,
            "catalog": True,
        }
        for name, url, marker in REQUIRED_DOCS
        if name in wanted
    ]
    pages.extend(cited_security_pages(finding))
    for page in doc_pages:
        markers = tuple(str(item) for item in page.get("markers") or () if str(item))
        pages.append(
            {
                "name": str(page.get("name") or "rule"),
                "url": str(page.get("url") or ""),
                "markers": markers or ("",),
            }
        )
    return pages


def cited_security_pages(finding: dict) -> list[dict]:
    """Return the CVE and CWE record pages named in one GitLab finding.

    A finding with no CVE or CWE identifier has no issue-specific record page.
    Catalog home pages are not a substitute for that record.
    """
    return _security_pages(finding, _MAX_IDENTIFIERS)


def _security_pages(finding: dict, limit: int | None) -> list[dict]:
    """Bound network targets without dropping requirements from coverage validation."""
    text = " ".join(
        str(part)
        for part in (
            finding.get("identifiers") or [],
            finding.get("title"),
            finding.get("description"),
        )
    )
    pages = []
    for ident in _unique(_CVE.findall(text))[:limit]:
        cve = ident.upper()
        pages.append(
            {
                "name": f"cve:{cve}",
                "required": False,
                "url": f"https://www.cve.org/CVERecord?id={cve}",
                "markers": (cve,),
            }
        )
        pages.append(
            {
                "name": f"nist:{cve}",
                "required": False,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "markers": (cve,),
            }
        )
    for number in _unique(_CWE.findall(text))[:limit]:
        cwe = f"CWE-{int(number)}"
        pages.append(
            {
                "name": f"cwe:{cwe}",
                "required": False,
                "url": f"https://cwe.mitre.org/data/definitions/{int(number)}.html",
                "markers": (cwe,),
            }
        )
    return pages


def cited_security_pages_ok(review: DocReview, finding: dict) -> bool:
    """Require each CVE or CWE named by the finding to have been read."""
    successful = {(item.name, item.url) for item in review.sources if item.ok}
    return all(
        (page["name"], page["url"]) in successful
        for page in _security_pages(finding, None)
    )


def _unique(values: list[str]) -> list[str]:
    """Keep the first copy of each identifier."""
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        key = value.upper()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(value)
    return ordered
