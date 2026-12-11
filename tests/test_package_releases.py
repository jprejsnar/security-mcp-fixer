"""Verify latest-supported targeting and paid/unknown licensing boundaries."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Event
from unittest.mock import Mock

import httpx
import pytest

from gitlab_security_mcp import server
from gitlab_security_mcp.dependencies.releases import (
    release_catalog,
    release_published_at,
    reviewed_selection,
    stable_versions,
)
from gitlab_security_mcp.engine import Engine
from gitlab_security_mcp.report import render
from gitlab_security_mcp.review.advisory import AdvisoryLookup
from gitlab_security_mcp.review.qualification import reviewed_license_policy
from tests.conftest import documentation_client, manager_doc_sources

_TEST_WAIT_SECONDS = 5
_TEST_WORKER_COUNT = 2
_MANUAL_REVIEW = "MANUAL_REVIEW"
_RELEASE_REVIEW_REQUIRED = "RELEASE_REVIEW_REQUIRED"
_RELEASE_SELECTION_TOOL = "select_package_version"
_NPM_COMPACT_MEDIA_TYPE = "application/vnd.npm.install-v1+json"
_CATALOG_TEST_LIMIT_BYTES = 1024


def _support(**changes):
    """Provide explicit fixture support/runtime evidence."""
    return {
        "target": "3.0.0",
        "supported": True,
        "runtime_compatible": True,
        "assessment": "Publisher supports this release on the actual project runtime",
        "sources": ["https://publisher.example/support"],
        "excluded_releases": [],
        **changes,
    }


@pytest.mark.parametrize(
    "ecosystem,package,path,payload",
    [
        (
            "npm",
            "@example/library",
            "/%40example%2Flibrary",
            b'{"name":"@example/library","versions":{"1.0.1":{},"3.0.0":{},'
            b'"4.0.0-beta.1":{},"4.0.0-ci-123":{},"5.0.0":{"deprecated":"unsupported"}}}',
        ),
        (
            "NuGet",
            "Example.Library",
            "/v3-flatcontainer/example.library/index.json",
            b'{"versions":["1.0.1","3.0.0","4.0.0-preview.1","11.0.0-preview.1.26104.118"]}',
        ),
        (
            "Maven",
            "example:library",
            "/maven2/example/library/maven-metadata.xml",
            b"<metadata><groupId>example</groupId><artifactId>library</artifactId>"
            b"<versioning><versions><version>1.0.1</version><version>3.0.0</version>"
            b"<version>4.0.0-rc.1</version></versions></versioning></metadata>",
        ),
    ],
)
def test_catalogs_select_latest_stable_across_major_versions(
    monkeypatch, ecosystem, package, path, payload
):
    """Choose the newest stable release, ignoring deprecated and preview entries."""
    # Arrange
    requests = []

    def respond(request):
        """Serve the public catalog fixture and retain the request."""
        requests.append(request)
        return httpx.Response(200, content=payload)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(
        "gitlab_security_mcp.dependencies.releases.httpx.Client", lambda **_: client
    )

    # Act
    catalog = release_catalog(ecosystem, package)
    selected = reviewed_selection(catalog, "1.0.1", _support())

    # Assert
    assert selected["target"] == "3.0.0"
    assert catalog["versions"] == ["3.0.0", "1.0.1"]
    assert requests[0].url.raw_path.decode() == path
    assert client.is_closed


@pytest.mark.parametrize("failure", ["http", "malformed", "coordinate", "oversize"])
def test_registry_failure_never_falls_back_to_an_advisory_floor(monkeypatch, failure):
    """Keep failed or malformed public catalogs out of release selection."""
    # Arrange
    payload = b'{"name":"wrong","versions":{"1.0.1":{}}}'
    if failure == "malformed":
        payload = b"not-json"
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(503 if failure == "http" else 200, content=payload)
        )
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.dependencies.releases.httpx.Client", lambda **_: client
    )
    if failure == "oversize":
        monkeypatch.setattr(
            "gitlab_security_mcp.dependencies.releases.MAX_RELEASE_BYTES", 1
        )

    # Act
    with pytest.raises((ValueError, httpx.HTTPStatusError)):
        release_catalog("npm", "example")

    # Assert
    assert client.is_closed


def test_large_npm_history_uses_compact_catalog_without_dropping_stable_versions(
    monkeypatch,
):
    """Keep the same size bound and still evaluate all comparable releases."""
    # Arrange
    package = "example"

    def respond(request):
        """Return full metadata only when the compact media type is not requested."""
        versions = {"1.0.1": {}, "3.0.0": {}, "4.0.0": {"deprecated": "Unsupported"}}
        payload = {"name": package, "versions": versions}
        if request.headers.get("Accept") != _NPM_COMPACT_MEDIA_TYPE:
            payload["readme"] = "x" * _CATALOG_TEST_LIMIT_BYTES
        return httpx.Response(200, json=payload)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(
        "gitlab_security_mcp.dependencies.releases.httpx.Client", lambda **_: client
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.dependencies.releases.MAX_RELEASE_BYTES",
        _CATALOG_TEST_LIMIT_BYTES,
    )

    # Act
    catalog = release_catalog("npm", package)

    # Assert
    assert catalog["versions"] == ["3.0.0", "1.0.1"]


@pytest.mark.parametrize("full_available", [True, False])
def test_npm_publication_uses_exact_version_time_or_falls_back(
    monkeypatch, caplog, full_available
):
    """Never use the package modified date or an older release's publication time."""
    # Arrange
    package = "example"
    target = "3.0.0"
    stamp = "2026-12-04T12:39:21.143Z"
    headers = []

    def respond(request):
        """Return the time table only on the bounded full-metadata request."""
        accept = request.headers["Accept"]
        headers.append(accept)
        payload = {"name": package, "versions": {target: {}, "2.0.0": {}}}
        if accept != _NPM_COMPACT_MEDIA_TYPE:
            if not full_available:
                return httpx.Response(503)
            payload["time"] = {
                "modified": "2026-12-06T00:00:00.000Z",
                "2.0.0": "2026-11-04T00:00:00.000Z",
                target: stamp,
            }
        return httpx.Response(200, json=payload)

    new_client = httpx.Client
    monkeypatch.setattr(
        "gitlab_security_mcp.dependencies.releases.httpx.Client",
        lambda **_: new_client(transport=httpx.MockTransport(respond)),
    )

    # Act
    catalog = release_catalog("npm", package, include_publish_times=True)

    # Assert
    assert catalog["versions"][0] == target
    assert release_published_at(catalog, target) == (stamp if full_available else None)
    assert release_published_at(catalog, "4.0.0") is None
    if not full_available:
        assert headers[-1] == _NPM_COMPACT_MEDIA_TYPE
        assert "reading npm publication metadata" in caplog.text


def test_supported_runtime_and_paid_exclusions_choose_latest_free_eligible_release():
    """Honor documented support/runtime/fee exclusions without minimizing the bump."""
    # Arrange
    exclusions = [
        {
            "version": version,
            "reason": reason,
            "assessment": assessment,
            "sources": ["https://publisher.example/releases"],
        }
        for version, reason, assessment in [
            (
                "5.0.0",
                "runtime_incompatible",
                "Requires .NET 11; this project uses .NET 10",
            ),
            ("4.0.0", "paid", "Publisher requires a commercial subscription"),
            ("3.0.0", "unsupported", "Publisher ended support for this release"),
        ]
    ]
    catalog = {
        "source": "https://registry.example/releases",
        "versions": ["5.0.0", "4.0.0", "3.0.0", "2.0.0", "1.0.1"],
    }

    # Act
    selected = reviewed_selection(
        catalog, "1.0.1", _support(excluded_releases=exclusions)
    )

    # Assert
    assert selected["target"] == "2.0.0"
    assert selected["paid_releases"] == [exclusions[1]]
    assert (
        reviewed_selection(catalog, "5.0.0", _support(excluded_releases=exclusions))[
            "target"
        ]
        is None
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"supported": None},
        {"runtime_compatible": False},
        {"sources": []},
        {"excluded_releases": [{"version": "2.0.0", "reason": "major_upgrade"}]},
    ],
)
def test_missing_support_or_arbitrary_major_exclusions_are_rejected(changes):
    """Require real support evidence and reject avoiding a version just for its major."""
    # Arrange
    review = _support(**changes)
    # Act
    # Assert
    with pytest.raises(ValueError):
        reviewed_selection(
            {"source": "https://registry.example/releases", "versions": ["2.0.0"]},
            "1.0.1",
            review,
        )


def test_unknown_runtime_does_not_exclude_newest_major():
    """Only a known runtime incompatibility excludes the newest supported major."""
    # Arrange
    catalog = {
        "source": "https://registry.example/releases",
        "versions": ["3.0.0", "2.0.1"],
    }

    # Act
    result = reviewed_selection(catalog, "2.0.1", _support(runtime_compatible=None))

    # Assert
    assert result["target"] == "3.0.0"


def test_uncomparable_stable_release_never_silently_selects_an_older_version():
    """Report uncomparable stable versions instead of silently choosing older ones."""
    # Arrange
    versions = ["3.0.0.vendor-custom", "2.0.0"]
    # Act
    # Assert
    with pytest.raises(ValueError, match="manual version investigation"):
        stable_versions(versions)
    assert stable_versions(["3.0.0-SNAPSHOT", "2.0.0"]) == ["2.0.0"]


def test_maven_final_releases_remain_eligible_catalog_targets():
    """Do not reject the stable Maven spelling that Gradle actually resolves."""
    # Arrange
    versions = ["4.2.20.Final", "4.2.19.Final", "4.3.0.CR1"]

    # Act
    releases = stable_versions(versions, ecosystem="Maven")

    # Assert
    assert releases == ["4.2.20.Final", "4.2.19.Final"]


@pytest.fixture
def release_engine(tmp_path, monkeypatch, request):
    """Verify an isolated real manifest using offline advisory/catalog fixtures."""
    ecosystem = getattr(request, "param", "npm")
    package, filename, content = {
        "npm": (
            "example",
            "package.json",
            '{"dependencies":{"example":"1.0.0"},"scripts":{"build":"fixture"}}',
        ),
        "NuGet": (
            "Example.Library",
            "App.csproj",
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            "<TargetFramework>net10.0</TargetFramework></PropertyGroup>"
            '<ItemGroup><PackageReference Include="Example.Library" Version="1.0.0" />'
            "</ItemGroup></Project>",
        ),
        "Maven": (
            "example:library",
            "pom.xml",
            "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>"
            "<artifactId>app</artifactId><version>1.0.0</version><dependencies>"
            "<dependency><groupId>example</groupId><artifactId>library</artifactId>"
            "<version>1.0.0</version></dependency></dependencies></project>",
        ),
    }[ecosystem]
    (tmp_path / filename).write_text(content, encoding="utf-8")
    advisory = Mock()
    advisory.lookup.side_effect = lambda finding, ecosystem, package, version: (
        AdvisoryLookup(
            outcome="resolved",
            affected=version == "1.0.0",
            fixed_versions=["1.0.1"],
            lowest_fixed_version="1.0.1",
        )
    )
    engine = Engine(
        tmp_path,
        gitlab=Mock(),
        advisory=advisory,
        docs=documentation_client(),
        runner=Mock(),
    )
    engine.state.status = "FINDINGS_LISTED"
    engine.state.findings = [
        {
            "id": "one",
            "category": "dependency_scanning",
            "component": package,
            "installedVersion": "1.0.0",
            "identifiers": ["CVE-TEST"],
            "location": {"file": filename},
        }
    ]
    assert engine.verify_security_finding("one")["decision"] == "CHANGE_REQUIRED"
    monkeypatch.setattr(
        "gitlab_security_mcp.engine.release_catalog",
        lambda *args, **kwargs: {
            "source": "https://registry.npmjs.org/example",
            "versions": ["3.0.0", "2.0.0", "1.0.1"],
        },
    )
    yield engine
    engine.close()


def test_release_selection_verifies_unassessed_dependency_on_server(
    release_engine, monkeypatch
):
    """Release review can begin before the selection form runs verification."""
    # Arrange
    engine = release_engine
    engine.state.decisions.pop("one")
    engine.state.findings[0].pop("remediationDecision")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    engine.advisory.lookup.reset_mock()

    # Act
    result = server.select_package_version("one")

    # Assert
    assert result["status"] == _RELEASE_REVIEW_REQUIRED
    assert engine.state.decisions["one"]["decision"] == server._DECISION_CHANGE_REQUIRED
    engine.advisory.lookup.assert_called_once()


def test_release_selection_shares_an_inflight_server_assessment(
    release_engine, monkeypatch
):
    """A concurrent background verification must not reassess the same finding."""
    # Arrange
    engine = release_engine
    engine.state.decisions.pop("one")
    engine.state.findings[0].pop("remediationDecision")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    started = Event()
    release = Event()
    second_attempt = Event()
    original_decide = engine._decide
    original_verify = engine.verify_security_finding
    calls = []

    def decide(*args, **kwargs):
        """Hold the first assessment until the other call reaches verification."""
        started.set()
        assert release.wait(_TEST_WAIT_SECONDS)
        return original_decide(*args, **kwargs)

    def verify(*args, **kwargs):
        """Signal when both calls have requested the same assessment."""
        calls.append(args[0])
        if len(calls) == _TEST_WORKER_COUNT:
            second_attempt.set()
        return original_verify(*args, **kwargs)

    monkeypatch.setattr(engine, "_decide", decide)
    monkeypatch.setattr(engine, "verify_security_finding", verify)
    engine.advisory.lookup.reset_mock()

    # Act
    with ThreadPoolExecutor(max_workers=_TEST_WORKER_COUNT) as pool:
        first = pool.submit(server._verify_on_server, engine, "one")
        try:
            assert started.wait(_TEST_WAIT_SECONDS)
            second = pool.submit(server.select_package_version, "one")
            assert second_attempt.wait(_TEST_WAIT_SECONDS)
        finally:
            release.set()
        first.result()
        result = second.result()

    # Assert
    assert result["status"] == _RELEASE_REVIEW_REQUIRED
    engine.advisory.lookup.assert_called_once()


def test_release_selection_reports_nonfixable_assessment_without_catalog(
    release_engine, monkeypatch
):
    """A manual-review outcome is returned rather than treated as a package fix."""
    # Arrange
    engine = release_engine
    engine.state.decisions.pop("one")
    engine.state.findings[0].pop("remediationDecision")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    monkeypatch.setattr(
        engine,
        "_decide",
        lambda *args: (_MANUAL_REVIEW, "Unresolved evidence", [], None, None),
    )
    catalog = Mock()
    monkeypatch.setattr(engine, "_release_catalog", catalog)

    # Act
    result = server.select_package_version("one")

    # Assert
    assert result["status"] == _MANUAL_REVIEW
    assert result["reason"] == "Unresolved evidence"
    assert result["next_tool"] == server._TOOL_SELECT_SECURITY_FIXES
    catalog.assert_not_called()


def test_release_selection_reports_unexpected_verification_failure(
    release_engine, monkeypatch, caplog
):
    """A failed assessment never proceeds to release selection."""
    # Arrange
    engine = release_engine
    engine.state.decisions.pop("one")
    engine.state.findings[0].pop("remediationDecision")
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    engine.advisory.lookup.side_effect = RuntimeError("Synthetic advisory failure")
    catalog = Mock()
    monkeypatch.setattr(engine, "_release_catalog", catalog)

    # Act
    result = server.select_package_version("one")

    # Assert
    assert result["status"] == server._STATUS_ERROR
    assert "Synthetic advisory failure" in result["error"]
    assert "Synthetic advisory failure" in caplog.text
    assert "one" not in engine.state.decisions
    catalog.assert_not_called()


@pytest.mark.parametrize("release_engine", ["npm", "NuGet", "Maven"], indirect=True)
def test_selection_replans_latest_target_and_invalidates_old_qualification(
    release_engine,
):
    """Replan across ecosystems and prevent prior-target consent from authorizing it."""
    # Arrange
    engine = release_engine
    finding = engine.state.findings[0]
    manifest = engine.repo_root / finding["location"]["file"]
    original_content = manifest.read_bytes()
    original = deepcopy(finding["proposedFix"])
    with pytest.raises(ValueError, match="select_package_version"):
        engine._require_package_version(original)
    assert engine.select_package_version("one")["status"] == "RELEASE_REVIEW_REQUIRED"
    assert finding["proposedFix"] == original
    engine.record_fix_selection(
        engine.fix_selection_candidates()["candidates"], ["one"], "APPROVED"
    )
    finding["packageQualification"] = {"status": "QUALIFIED", "plan": original}

    # Act
    selected = engine.select_package_version("one", _support())

    # Assert
    assert selected["status"] == "VERSION_SELECTED", selected
    assert selected["proposed_fix"]["target"] == "3.0.0"
    assert selected["proposed_fix"]["advisory_floor"] == "1.0.1"
    assert selected["proposed_fix"]["major_upgrade"] is True
    assert "packageQualification" not in finding
    assert (
        engine.run_approved_fix("apply_minimal_fix", "one")["status"]
        == "FIX_APPROVAL_REQUIRED"
    )
    engine._require_package_version(finding["proposedFix"])
    assert manifest.read_bytes() == original_content


def test_paid_releases_are_reported_without_selecting_them(release_engine):
    """Choose a free eligible release while preserving the paid release for investigation."""
    # Arrange
    paid = {
        "version": "3.0.0",
        "reason": "paid",
        "assessment": "Requires a paid license unlike the installed free version",
        "sources": ["https://publisher.example/pricing"],
    }
    # Act
    selected = release_engine.select_package_version(
        "one", _support(target="2.0.0", excluded_releases=[paid])
    )

    # Assert
    assert selected["status"] == "VERSION_SELECTED", selected
    assert selected["proposed_fix"]["target"] == "2.0.0"
    assert selected["paid_releases"] == [paid]
    payload, report = render(
        release_engine.state, staged=[], diff_stat="", diff_files=""
    )
    assert "PAID VERSION 3.0.0: blocked; user investigation required" in report
    assert payload["package_version_selections"]["one"]["paid_releases"] == [paid]


@pytest.mark.parametrize(
    "affected,outcome", [(True, "resolved"), (None, "package_mismatch")]
)
def test_affected_or_mismatched_target_blocks_automatic_fix(
    release_engine, affected, outcome
):
    """Known affected targets and evidence for another package cannot authorize edits."""
    # Arrange
    engine = release_engine
    assert (
        engine.select_package_version("one", _support())["status"] == "VERSION_SELECTED"
    )
    engine.advisory.lookup.side_effect = None
    engine.advisory.lookup.return_value = AdvisoryLookup(
        outcome=outcome, affected=affected
    )

    # Act
    blocked = engine.select_package_version("one", _support())

    # Assert
    assert blocked["status"] == "RELEASE_REVIEW_REQUIRED"
    with pytest.raises(ValueError, match="select_package_version"):
        engine._require_package_version(engine.state.findings[0]["proposedFix"])


@pytest.mark.parametrize("release_engine", ["npm", "NuGet", "Maven"], indirect=True)
@pytest.mark.parametrize("target_outcome", ["lookup_failed", "no_fix_published"])
def test_unknown_target_advisory_allows_reviewed_update_but_stays_unresolved(
    release_engine, target_outcome
):
    """Advisory gaps do not block build validation or become a claim of remediation."""
    # Arrange
    engine = release_engine
    original_lookup = engine.advisory.lookup.side_effect
    engine.advisory.lookup.side_effect = lambda finding, ecosystem, package, version: (
        AdvisoryLookup(outcome=target_outcome, affected=None)
        if version == "3.0.0"
        else original_lookup(finding, ecosystem, package, version)
    )
    finding = engine.state.findings[0]
    original_bytes = (engine.repo_root / finding["location"]["file"]).read_bytes()

    # Act
    selected = engine.select_package_version("one", _support())

    # Assert
    assert selected["status"] == "VERSION_SELECTED", selected
    plan = selected["proposed_fix"]
    assert plan["release_selection"]["advisory_verified"] is False
    assert "do not prove vulnerability resolution" in selected["warnings"][0]
    engine._require_package_version(plan)
    assert (
        engine.repo_root / finding["location"]["file"]
    ).read_bytes() == original_bytes
    assert (
        engine.run_approved_fix("apply_minimal_fix", "one")["status"]
        == "FIX_APPROVAL_REQUIRED"
    )
    engine.state.changes = [
        {
            "finding_id": "one",
            "status": "APPLIED",
            "package_update": True,
            "qualification_status": "VALIDATED",
            "validation_pending": False,
        }
    ]
    payload, markdown = render(engine.state, staged=[], diff_stat="", diff_files="")
    assert payload["unresolved_issues"][0]["id"] == "one"
    assert (
        "do not prove vulnerability resolution"
        in payload["unresolved_issues"][0]["reason"]
    )
    assert selected["warnings"][0] in markdown


@pytest.mark.parametrize("release_engine", ["Maven"], indirect=True)
def test_mongodb_gitlab_fix_remains_selectable_without_public_bounds(
    release_engine, monkeypatch
):
    """Reproduce the reported MongoDB 5.14.0 to 5.15.0 advisory-metadata gap."""
    # Arrange
    engine = release_engine
    (engine.repo_root / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>"
        "<artifactId>app</artifactId><version>1.0.0</version><dependencies>"
        "<dependency><groupId>org.mongodb</groupId><artifactId>mongodb-driver-sync</artifactId>"
        "<version>5.14.0</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    finding = engine.state.findings[0]
    finding.update(
        component="org.mongodb:mongodb-driver-sync",
        installedVersion="5.14.0",
        fixedVersions=["5.15.0"],
    )
    engine.advisory.lookup.side_effect = None
    engine.advisory.lookup.return_value = AdvisoryLookup(
        outcome="no_fix_published",
        affected=None,
        summary="Public affected-version bounds are missing.",
    )
    monkeypatch.setattr(
        "gitlab_security_mcp.engine.release_catalog",
        lambda *args, **kwargs: {
            "source": "https://repo.maven.apache.org/maven2/org/mongodb/mongodb-driver-sync/maven-metadata.xml",
            "versions": ["5.15.0", "5.14.0"],
        },
    )

    # Act
    verified = engine.verify_security_finding("one")
    selected = engine.select_package_version("one", _support(target="5.15.0"))

    # Assert
    assert verified["decision"] == "CHANGE_REQUIRED"
    assert selected["status"] == "VERSION_SELECTED", selected
    assert selected["proposed_fix"]["target"] == "5.15.0"
    assert selected["proposed_fix"]["release_selection"]["advisory_verified"] is False
    assert "5.15.0" in selected["warnings"][0]


def test_no_free_supported_release_blocks_a_previously_selected_plan(release_engine):
    """Block an earlier plan when all otherwise eligible releases require payment."""
    # Arrange
    engine = release_engine
    assert (
        engine.select_package_version("one", _support())["status"] == "VERSION_SELECTED"
    )
    exclusions = [
        {
            "version": version,
            "reason": "paid",
            "sources": ["https://publisher.example/pricing"],
            "assessment": "Requires a paid license",
        }
        for version in ("3.0.0", "2.0.0", "1.0.1")
    ]

    # Act
    blocked = engine.select_package_version(
        "one", _support(target=None, excluded_releases=exclusions)
    )

    # Assert
    assert blocked["status"] == "NO_SAFE_FIX"
    assert blocked["next_tool"] == "select_security_fixes"
    assert "complete_security_run" in blocked["message"]
    assert len(blocked["selection"]["paid_releases"]) == 3
    with pytest.raises(ValueError, match="select_package_version"):
        engine._require_package_version(engine.state.findings[0]["proposedFix"])


def test_review_excluding_every_release_blocks_in_one_call(release_engine):
    """An honest "nothing is compatible" review blocks without extra resubmissions."""
    # Arrange
    exclusions = [
        {
            "version": version,
            "reason": "runtime_incompatible",
            "sources": ["https://publisher.example/platform-bom"],
            "assessment": "The platform BOM pins the SDK; forcing the API splits them",
        }
        for version in ("3.0.0", "2.0.0", "1.0.1")
    ]
    review = _support(
        target="3.0.0", runtime_compatible=False, excluded_releases=exclusions
    )

    # Act
    blocked = release_engine.select_package_version("one", review)

    # Assert
    assert blocked["status"] == "NO_SAFE_FIX"
    assert blocked["selection"]["target"] is None


def _license(**changes):
    """Provide target-specific fixture license evidence with explicit uncertainty overrides."""
    return {
        "expression": "MIT",
        "sources": ["https://publisher.example/license"],
        "commercial_use_permitted": True,
        "no_license_fees": True,
        "obligations": "Retain notices",
        "assessment": "Reviewed target-version terms",
        **changes,
    }


def test_explicit_unknown_license_is_allowed_with_persistent_warnings(release_engine):
    """Allow explicit license uncertainty without calling it free or dropping warnings."""
    # Arrange
    engine = release_engine
    license_review = _license(
        expression="UNKNOWN", no_license_fees=None, commercial_use_permitted=None
    )
    # Act
    policy = reviewed_license_policy(
        engine.repo_root,
        engine.state.findings[0]["proposedFix"],
        {"license": license_review},
    )

    # Assert
    assert len(policy["warnings"]) == 3
    assert all("UNVERIFIED LICENSE" in warning for warning in policy["warnings"])
    plan = engine.state.findings[0]["proposedFix"]
    engine.state.findings[0]["packageQualification"] = {
        "status": "QUALIFIED",
        "plan": plan,
        **policy,
    }
    payload, report = render(engine.state, staged=[], diff_stat="", diff_files="")
    assert "WARNING: UNVERIFIED LICENSE" in report
    assert payload["package_qualifications"]["one"]["warnings"] == policy["warnings"]


def test_unknown_fee_warning_is_present_before_approval_and_after_qualification(
    release_engine,
):
    """Expose unknown fees before selection and retain warnings after qualification."""
    # Arrange
    engine = release_engine
    exclusions = [
        {
            "version": version,
            "reason": "runtime_incompatible",
            "sources": ["https://publisher.example/runtime"],
            "assessment": "Requires a newer runtime than this fixture project",
        }
        for version in ("3.0.0", "2.0.0")
    ]
    assert (
        engine.select_package_version(
            "one", _support(target="1.0.1", excluded_releases=exclusions)
        )["status"]
        == "VERSION_SELECTED"
    )
    review = {
        "ecosystem": "npm",
        "package": "example",
        "target": "1.0.1",
        "documentation": {
            "complete": True,
            "sources": manager_doc_sources(),
            "summary": "Reviewed complete target documentation",
        },
        "compatible": True,
        "compatible_without_code_changes": True,
        "api_changes": "No caller changes",
        "frameworks": [
            {
                "name": "Node.js",
                "version": "24",
                "source_url": "https://publisher.example/support",
                "assessment": "Supported",
            }
        ],
        "source_fixes": [],
        "license": _license(no_license_fees=None),
    }

    # Act
    prepared = engine.prepare_package_updates(
        engine.fix_selection_candidates()["candidates"], {"one": review}
    )
    qualified = engine.qualify_package_update("one", review)

    # Assert
    assert prepared["status"] == "READY", prepared
    assert prepared["warnings"]["one"] == qualified["warnings"]
    assert qualified["status"] == "QUALIFIED", qualified
    assert "UNVERIFIED LICENSE" in qualified["warnings"][0]


def test_new_release_cannot_inherit_an_older_targets_review(release_engine, caplog):
    """Require a new review if the catalog changes the latest eligible target."""
    # Arrange
    engine = release_engine
    review = _support(target="2.0.0")
    # Act
    result = engine.select_package_version("one", review)
    # Assert
    assert result["status"] == _RELEASE_REVIEW_REQUIRED
    assert "latest eligible target is '3.0.0'" in result["reason"]
    assert result["required_target"] == _support()["target"]
    assert any(
        "target mismatch" in record.message and record.exc_info is None
        for record in caplog.records
    )
    with pytest.raises(ValueError, match="select_package_version"):
        engine._require_package_version(engine.state.findings[0]["proposedFix"])


def test_rejected_release_review_tells_host_how_to_submit_unknown_runtime(
    release_engine,
):
    """Return a self-contained correction without approving an invalid review."""
    # Arrange
    review = _support(runtime_compatible=False)

    # Act
    rejected = release_engine.select_package_version("one", review)
    review["runtime_compatible"] = None
    corrected = release_engine.select_package_version("one", review)

    # Assert
    assert rejected["status"] == _RELEASE_REVIEW_REQUIRED
    assert rejected["eligible_for_auto_fix"] is False
    assert rejected["next_tool"] == _RELEASE_SELECTION_TOOL
    assert "null if unknown" in rejected["requirements"]
    assert "sources (official HTTPS URLs), and assessment" in rejected["requirements"]
    assert corrected["status"] == "VERSION_SELECTED"


def test_selected_release_omits_saved_review_from_mcp_receipt(
    release_engine, monkeypatch
):
    """Send the edit and docs while keeping the reviewed evidence on the server."""
    # Arrange
    engine = release_engine
    monkeypatch.setattr(server, "_engine_for", lambda root: engine)
    review = _support()

    # Act
    result = server.select_package_version("one", review)

    # Assert
    stored = engine.state.findings[0]["proposedFix"]
    assert result["status"] == server._STATUS_VERSION_SELECTED
    assert result["proposed_fix"]["target"] == review["target"]
    assert result["proposed_fix"]["files"] == stored["files"]
    assert result["manager_documentation"]
    assert "Cite manager_documentation" in result["message"]
    assert "qualifiers" not in result["proposed_fix"]
    assert "release_selection" not in result["proposed_fix"]
    assert stored["release_selection"]["review"] == review
    engine._require_package_version(stored)


def test_mcp_catalog_pages_versions_without_dropping_older_releases(monkeypatch):
    """Defer older candidates and return a usable offset for the next page."""
    # Arrange
    page_size = server._RELEASE_PAGE_SIZE
    versions = [f"3.0.{index}" for index in range(page_size, -1, -1)]
    monkeypatch.setattr(
        server,
        "_run",
        lambda *args, **kwargs: {
            "status": server._STATUS_RELEASE_REVIEW_REQUIRED,
            "catalog": {"versions": versions},
            "requirements": "",
        },
    )

    # Act
    first = server.select_package_version("one")
    second = server.select_package_version(
        "one", version_offset=first["next_version_offset"]
    )

    # Assert
    assert len(first["catalog"]["versions"]) == page_size
    assert first["catalog"]["versions"] + second["catalog"]["versions"] == versions
    assert "next_version_offset" not in second
    assert (
        server.select_package_version("one", {}, version_offset=page_size)["status"]
        == "ERROR"
    )


@pytest.mark.parametrize("corporate", [False, True])
def test_known_paid_target_is_blocked_even_with_corporate_policy(
    release_engine, corporate
):
    """Block known paid terms even when corporate policy is enabled."""
    # Arrange
    engine = release_engine
    if corporate:
        engine._package_policy_required = True
    review = {
        "documentation": {"sources": manager_doc_sources()},
        "license": _license(no_license_fees=False),
    }

    # Act
    with pytest.raises(ValueError, match="PAID OR RESTRICTED LICENSE"):
        engine._package_policy(engine.state.findings[0]["proposedFix"], review)
    # Assert
    payload, report = render(engine.state, staged=[], diff_stat="", diff_files="")
    assert payload["license_investigations"]["one"]["target"] == "1.0.1"
    assert "PAID OR RESTRICTED LICENSE" in report


def test_release_review_sends_only_selectable_versions(release_engine, monkeypatch):
    """Releases below the advisory floor can never be selected, so do not spend tokens on them."""
    # Arrange
    old = [f"0.{index}.0" for index in range(300)]
    monkeypatch.setattr(
        "gitlab_security_mcp.engine.release_catalog",
        lambda *args, **kwargs: {
            "source": "https://registry.npmjs.org/example",
            "versions": ["3.0.0", "2.0.0", "1.0.1", "1.0.0", *old],
        },
    )

    # Act
    result = release_engine.select_package_version("one")

    # Assert
    assert result["status"] == "RELEASE_REVIEW_REQUIRED"
    assert result["advisory_floor"] == "1.0.1"
    assert result["catalog"]["versions"] == ["3.0.0", "2.0.0", "1.0.1"]
    assert result["catalog"]["omitted_below_floor"] == 301
    assert (
        "Do not infer incompatibility solely from ESM/CommonJS"
        in result["requirements"]
    )
    assert "production and test callers" in result["requirements"]
    assert release_engine.select_package_version("one", _support())["status"] == (
        "VERSION_SELECTED"
    )


def test_release_catalog_caller_cannot_change_the_cached_copy(
    release_engine, monkeypatch
):
    """Editing the catalog just fetched leaves the copy kept for the next read."""
    # Arrange
    calls = []

    def fetch(*_args, **_kwargs):
        """Return one catalog and count the download."""
        calls.append(1)
        return {
            "source": "https://registry.npmjs.org/example",
            "versions": ["1.0.1"],
        }

    monkeypatch.setattr("gitlab_security_mcp.engine.release_catalog", fetch)

    # Act
    first = release_engine._release_catalog("npm", "example")
    first["versions"].append("9.9.9")
    second = release_engine._release_catalog("npm", "example")

    # Assert
    assert first["versions"] == ["1.0.1", "9.9.9"]
    assert second["versions"] == ["1.0.1"]
    assert first is not second
    assert calls == [1]


def test_concurrent_release_catalog_reads_keep_the_stored_catalog(
    release_engine, monkeypatch
):
    """Overlapping catalog fetches leave a catalog the next read can reuse."""
    # Arrange
    import threading

    started = threading.Barrier(2)
    calls = []

    def fetch(*_args, **_kwargs):
        """Let both readers miss the cache, then return one catalog."""
        calls.append(1)
        started.wait(5)
        return {
            "source": "https://registry.npmjs.org/example",
            "versions": ["1.0.1"],
        }

    monkeypatch.setattr("gitlab_security_mcp.engine.release_catalog", fetch)
    results = []

    def read() -> None:
        """Read the shared catalog from one verification thread."""
        results.append(release_engine._release_catalog("npm", "example"))

    workers = [threading.Thread(target=read) for _ in range(2)]

    # Act
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(5)
    before = len(calls)
    reused = release_engine._release_catalog("npm", "example")

    # Assert
    assert len(results) == 2
    assert all(item["versions"] == ["1.0.1"] for item in results)
    assert reused["versions"] == ["1.0.1"]
    assert len(calls) == before


def test_release_review_reuses_the_catalog_until_it_is_stale(
    release_engine, monkeypatch
):
    """The review step must not download the catalog the host was just shown."""
    # Arrange
    clock = [0.0]
    catalog = Mock(
        return_value={
            "source": "https://registry.npmjs.org/example",
            "versions": ["3.0.0", "2.0.0", "1.0.1"],
        }
    )
    monkeypatch.setattr("gitlab_security_mcp.engine.release_catalog", catalog)
    monkeypatch.setattr("gitlab_security_mcp.engine.monotonic", lambda: clock[0])

    # Act
    release_engine.select_package_version("one")
    selected = release_engine.select_package_version("one", _support())
    reads_while_fresh = catalog.call_count
    clock[0] = 24 * 60 * 60.0
    release_engine.select_package_version("one")

    # Assert
    assert selected["status"] == "VERSION_SELECTED"
    assert reads_while_fresh == 1
    assert catalog.call_count == 2
