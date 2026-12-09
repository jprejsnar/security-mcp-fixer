"""Check corporate approval, compatibility attestations, and bounded edits."""

import hashlib
import json
import logging
import threading
from copy import deepcopy
from subprocess import TimeoutExpired
from unittest.mock import Mock

import pytest

from gitlab_security_mcp.commands import CommandResult, assert_allowed
from gitlab_security_mcp.dependencies.validate import _lint_result, _product_result
from gitlab_security_mcp.engine import Engine
from gitlab_security_mcp.review.advisory import AdvisoryLookup
from gitlab_security_mcp.review.qualification import (
    capture_version_alignment,
    dependency_file_hashes,
    identify_package_review,
    load_policy,
    review_major_upgrade,
    review_package,
    rollback_dependency_files,
    run_checks,
    scan_package_callers,
    tree_snapshot,
    validate_edits,
)
from tests.conftest import manager_doc_sources, select_release_for_test


@pytest.mark.parametrize("truncated,code", [(False, 0), (False, 1), (True, 0)])
def test_lint_records_warnings_information_and_unknowns(truncated, code):
    """Lint records warnings information and unknowns."""
    # Arrange
    result = CommandResult(
        ["npm", "run", "lint"],
        code,
        "warning: existing issue\ninfo: rule disabled\nunrecognized diagnostic\n",
        "",
        0,
        truncated,
        "out",
        "err",
    )

    # Act
    row = _lint_result(result)

    # Assert
    assert row["status"] == ("PASSED" if not truncated and code == 0 else "FAILED")
    assert row["diagnostics"] == {
        "errors": [],
        "warnings": ["warning: existing issue"],
        "info": ["info: rule disabled"],
        "unknown": ["unrecognized diagnostic"],
    }
    assert row["stdout"] == result.stdout


@pytest.mark.parametrize("kind", ["build", "unit_tests", "build_and_unit_tests"])
@pytest.mark.parametrize("code", [0, 1, 124])
def test_product_exit_is_not_overridden_by_clipped_verbose_output(kind, code):
    """Accept verbose successful checks and retain exact diagnostics for failed exits."""
    # Arrange
    result = CommandResult(
        ["pnpm", "test"],
        code,
        "Tests: 4910 passed, 4910 total",
        "fixture diagnostic at the end",
        100,
        True,
        "out",
        "err",
        "command.stdout.log",
        "command.stderr.log",
    )

    # Act
    row = _product_result(result, kind)

    # Assert
    assert row["status"] == ("PASSED" if code == 0 else "FAILED")
    assert row["stdout_log_path"] == "command.stdout.log"
    assert row["stderr_log_path"] == "command.stderr.log"
    if code:
        assert f"exited {code}" in row["detail"]
        assert "fixture diagnostic at the end" in row["detail"]
        assert "pnpm test" in row["detail"]


@pytest.mark.parametrize(
    "failed_check, code, output, truncated",
    [
        ("lint", 1, "lint failed", False),
        ("lint", 0, '[{"messages":[{"severity":2,"message":"lint error"}]}]', False),
        ("lint", 0, "0 errors, 2 warnings", True),
        ("build", 1, "build failed", False),
        (None, 0, "0 errors, 2 warnings", False),
    ],
)
def test_node_validation_stops_after_required_check_fails(
    tmp_path, failed_check, code, output, truncated
):
    """Avoid expensive downstream checks once the package update is already blocked."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp.dependencies.manifests import detect_stack
    from gitlab_security_mcp.dependencies.validate import _node

    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps(
            {
                "packageManager": "pnpm@10.0.0",
                "scripts": {
                    "lint": "eslint .",
                    "build": "vite build",
                    "test": "vitest run",
                },
            }
        ),
        encoding="utf-8",
    )
    runner = Mock()

    def execute(argv, **kwargs):
        """Return deterministic lint/build outcomes without launching product tools."""
        failed = argv[1:] == ["run", failed_check]
        lint = argv[1:] == ["run", "lint"]
        return CommandResult(
            argv,
            code if failed else 0,
            output if failed or lint else "Tests: 1 passed",
            "",
            0,
            truncated if failed else False,
            "out",
            "err",
        )

    runner.run.side_effect = execute

    # Act
    rows = _node(
        tmp_path,
        detect_stack(tmp_path, [manifest]),
        runner,
        lambda name: name,
        600,
        package_checks=True,
    )

    # Assert
    calls = [call.args[0][1:] for call in runner.run.call_args_list]
    if failed_check is None:
        assert ["run", "build"] in calls
        assert ["test"] not in calls
        assert all(row["status"] == "PASSED" for row in rows if row.get("kind"))
        return
    assert ["run", failed_check] in calls
    assert ["test"] not in calls
    if failed_check == "lint":
        assert ["run", "build"] not in calls
    assert (
        next(row for row in rows if row.get("kind") == failed_check)["status"]
        == "FAILED"
    )
    assert not any(
        row.get("kind") == "unit_tests" and row["status"] == "PASSED" for row in rows
    )


def test_node_validation_stops_when_required_lint_script_is_missing(tmp_path):
    """Do not spend time on builds or tests when mandatory baseline lint cannot run."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp.dependencies.manifests import detect_stack
    from gitlab_security_mcp.dependencies.validate import _node

    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps({"scripts": {"build": "vite build", "test": "vitest run"}}),
        encoding="utf-8",
    )
    runner = Mock()
    runner.run.return_value = CommandResult(
        ["npm", "ci"], 0, "installed", "", 0, False, "out", "err"
    )

    # Act
    rows = _node(
        tmp_path,
        detect_stack(tmp_path, [manifest]),
        runner,
        lambda name: name,
        600,
        package_checks=True,
    )

    # Assert
    assert all(
        call.args[0][1:] not in (["run", "build"], ["test"])
        for call in runner.run.call_args_list
    )
    assert {row["kind"] for row in rows if row.get("kind")} == {
        "lint",
        "build",
    }
    assert all(
        row["status"] == "SKIPPED" and row["required"]
        for row in rows
        if row.get("kind")
    )


def test_lint_json_errors_fail_even_with_exit_zero():
    """Lint json errors fail even with exit zero."""
    # Arrange
    result = CommandResult(
        ["npm", "run", "lint"],
        0,
        json.dumps(
            [
                {
                    "filePath": "app.ts",
                    "messages": [{"severity": 2, "message": "API error"}],
                }
            ]
        ),
        "",
        0,
        False,
        "out",
        "err",
    )

    # Act
    row = _lint_result(result)

    # Assert
    assert row["status"] == "FAILED"
    assert len(row["diagnostics"]["errors"]) == 1


@pytest.mark.parametrize(
    "output,expected",
    [
        ("0 errors, 2 warnings", "PASSED"),
        ("/src/error.ts\n1:2 warning unused import", "PASSED"),
        ("2 errors, 0 warnings", "FAILED"),
    ],
)
def test_lint_summaries_do_not_confuse_zero_errors_or_source_filenames(
    output, expected
):
    """Lint summaries do not confuse zero errors or source filenames."""
    # Arrange
    result = CommandResult(
        ["npm", "run", "lint"], 0, output, "", 0, False, "out", "err"
    )

    # Act
    row = _lint_result(result)

    # Assert
    assert row["status"] == expected
    assert row["stdout"] == output


@pytest.mark.parametrize(
    "output,expected",
    [
        ("No tests found, exiting with code 0", "FAILED"),
        ("Tests run: 0", "FAILED"),
        ("> Task :test NO-SOURCE", "FAILED"),
        ("Tests run: 0\nTests run: 5, Failures: 0", "PASSED"),
        ("CHECK_PASSED", "FAILED"),
        ("Tests: 5 skipped, 5 total", "FAILED"),
        ("Tests run: 5, Failures: 0, Errors: 0, Skipped: 5", "FAILED"),
        ("Tests  3 passed (3)", "PASSED"),
        ("Passed! - Failed: 0, Passed: 3, Skipped: 0, Total: 3", "PASSED"),
    ],
)
def test_unit_test_checks_require_executed_tests_without_rejecting_empty_modules(
    output, expected
):
    """Unit test checks require executed tests without rejecting empty modules."""
    # Arrange
    result = CommandResult(["npm", "test"], 0, output, "", 0, False, "out", "err")

    # Act
    row = _product_result(result, "unit_tests")

    # Assert
    assert row["status"] == expected


@pytest.fixture
def package_policy(tmp_path):
    """Supply a test-only policy, never an actual corporate license approval."""
    policy = {
        "schema_version": 1,
        "approvals": [
            {
                "ecosystem": "npm",
                "package": "example",
                "target": "1.0.1",
                "license_expression": "MIT",
                "approved_by": "Test Legal",
                "approval_reference": "TEST-ONLY",
                "obligations": "Retain notices",
                "commercial_distribution_approved": True,
                "no_license_fees": True,
                "license_sources": ["https://example.test/license"],
            }
        ],
        "checks": {
            "npm": {
                "build": {
                    "argv": ["npm", "run", "build"],
                    "success_marker": "CHECK_PASSED",
                },
                "runtime": {
                    "argv": ["npm", "run", "security:smoke"],
                    "success_marker": "CHECK_PASSED",
                },
                "license_audit": {
                    "argv": ["npm", "run", "security:licenses"],
                    "success_marker": "CHECK_PASSED",
                },
            }
        },
    }
    path = tmp_path / ".security-mcp" / "package-update-policy.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(policy), encoding="utf-8")
    plan = {
        "ecosystem": "npm",
        "package": "example",
        "target": "1.0.1",
        "manager": "npm",
    }
    return path, policy, plan


def test_nested_node_qualification_checks_use_component_directory(
    tmp_path, package_policy
):
    """Nested node qualification checks use component directory."""
    # Arrange
    from unittest.mock import Mock

    frontend = tmp_path / "frontend"
    frontend.mkdir()
    checks = package_policy[1]["checks"]["npm"]
    runner = Mock()
    runner.run.return_value = CommandResult([], 0, "CHECK_PASSED", "", 0, False, "", "")
    plan = {
        "manager": "npm",
        "files": ["frontend/package.json", "frontend/package-lock.json"],
    }

    # Act
    rows = run_checks(tmp_path, checks, runner, lambda name: name, 30, plan=plan)

    # Assert
    assert len(rows) == 3
    assert all(row["status"] == "PASSED" for row in rows)
    assert all(
        call.kwargs["cwd"] == frontend.resolve() for call in runner.run.call_args_list
    )


def test_unit_test_policy_runs_without_rewriting_checks(tmp_path, package_policy):
    """Honor corporate test requirements without rewriting the policy."""
    # Arrange
    from unittest.mock import Mock

    path, policy, plan = package_policy
    checks = policy["checks"]["npm"]
    checks["unit_tests"] = {
        "argv": ["npm", "test"],
        "success_marker": "CHECK_PASSED",
    }
    path.write_text(json.dumps(policy), encoding="utf-8")
    original = path.read_bytes()
    runner = Mock()
    runner.run.return_value = CommandResult(
        [], 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "", ""
    )

    # Act
    loaded = load_policy(tmp_path, path, plan)
    rows = run_checks(tmp_path, checks, runner, lambda name: name, 30)

    # Assert
    assert runner.run.call_count == 3
    assert loaded["checks"] == {
        kind: value for kind, value in checks.items() if kind != "unit_tests"
    }
    assert path.read_bytes() == original
    assert checks["unit_tests"]["argv"] == ["npm", "test"]
    assert len(rows) == 4
    assert all(row["status"] == "PASSED" for row in rows if row["required"])
    skipped = next(row for row in rows if row["kind"] == "unit_tests")
    assert skipped["status"] == "SKIPPED" and skipped["required"] is False


@pytest.mark.parametrize("script", ["security:smoke", "postbuild"])
def test_policy_script_test_runner_is_allowed(tmp_path, package_policy, script):
    """Allow existing scripts that include tests without changing their definitions."""
    # Arrange
    from unittest.mock import Mock

    path, policy, plan = package_policy
    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps(
            {
                "scripts": {
                    "build": "vite build",
                    "test": "vitest run",
                    "security:smoke": "node smoke.js",
                    "security:licenses": "node licenses.js",
                    script: "npm test",
                }
            }
        ),
        encoding="utf-8",
    )
    original_manifest = manifest.read_bytes()
    original_policy = path.read_bytes()
    runner = Mock()
    runner.run.return_value = CommandResult(
        [], 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "", ""
    )

    # Act
    load_policy(tmp_path, path, plan)
    rows = run_checks(
        tmp_path, policy["checks"]["npm"], runner, lambda name: name, 30, plan=plan
    )

    # Assert
    assert len(rows) == 3
    assert all(row["status"] == "PASSED" for row in rows)
    assert runner.run.call_count == 3
    assert manifest.read_bytes() == original_manifest
    assert path.read_bytes() == original_policy


@pytest.fixture
def package_engine(tmp_path, package_policy):
    """Use real local edits with mocked product commands and advisory evidence."""
    from unittest.mock import Mock

    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"example": "1.0.0"},
                "scripts": {
                    name: "fixture"
                    for name in (
                        "lint",
                        "build",
                        "test",
                        "security:smoke",
                        "security:licenses",
                    )
                },
            }
        ),
        encoding="utf-8",
    )
    finding = {
        "id": "package",
        "category": "dependency_scanning",
        "component": "example",
        "installedVersion": "1.0.0",
        "identifiers": ["CVE-TEST"],
    }
    runner = Mock()
    runner.run.return_value = CommandResult(
        [], 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "out", "err"
    )
    advisory = Mock()
    advisory.lookup.return_value = AdvisoryLookup(
        outcome="resolved",
        affected=True,
        fixed_versions=["1.0.1"],
        lowest_fixed_version="1.0.1",
    )
    from tests.conftest import documentation_client

    engine = Engine(
        tmp_path,
        advisory=advisory,
        gitlab=Mock(),
        docs=documentation_client(),
        runner=runner,
        which=lambda name: name,
    )
    engine.package_policy_path = package_policy[0]
    engine.state.status = "FINDINGS_LISTED"
    engine.state.findings = [finding]
    engine.verify_security_finding("package")
    select_release_for_test(engine, "package")
    return engine


def test_test_requiring_policy_allows_qualification_and_package_edits(
    package_engine, package_policy, package_review
):
    """Permit qualified edits under a test mandate, with checks deferred to the batch."""
    # Arrange
    path, policy, _plan = package_policy
    policy["checks"]["npm"]["unit_tests"] = {
        "argv": ["npm", "test"],
        "success_marker": "CHECK_PASSED",
    }
    path.write_text(json.dumps(policy), encoding="utf-8")
    original_policy = path.read_bytes()
    manifest = package_engine.repo_root / "package.json"
    original_manifest = manifest.read_bytes()
    package_engine.runner.run.reset_mock()

    # Act
    qualified = package_engine.qualify_package_update("package", package_review)
    applied = package_engine.apply_minimal_fix("package")

    # Assert
    assert qualified["status"] == "QUALIFIED"
    assert applied["status"] == "APPLIED"
    assert path.read_bytes() == original_policy
    assert manifest.read_bytes() != original_manifest
    assert package_engine.state.changes[0]["validation_pending"]


def test_failed_lockfile_batch_preserves_its_reason_and_skipped_validation(
    package_engine, package_review, monkeypatch
):
    """Keep the real rejection and rollback visible after a later selection is skipped."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp import workflow

    engine = package_engine
    manifest = engine.repo_root / "package.json"
    original = manifest.read_bytes()
    failure = "Lockfile refresh failed: ERR_PNPM_TARBALL_URL_MISMATCH"

    def reject_lockfile(root, plan, runner, which):
        """Model a package manager rejecting provenance after the manifest edit."""
        contents = json.loads(manifest.read_text(encoding="utf-8"))
        contents["dependencies"]["example"] = plan.target
        manifest.write_text(json.dumps(contents), encoding="utf-8")
        return {
            "status": "FIX_FAILED_LOCKFILE",
            "files": ["package.json"],
            "detail": failure,
        }

    monkeypatch.setattr("gitlab_security_mcp.engine.apply_plan", reject_lockfile)
    validation = Mock(wraps=engine.run_validation_matrix)
    progress = Mock(wraps=engine._progress)
    monkeypatch.setattr(engine, "run_validation_matrix", validation)
    monkeypatch.setattr(engine, "_progress", progress)
    workflow.start(engine)
    while engine.state.workflow["current"] < workflow.JOB_PACKAGES:
        workflow.advance(engine)
    candidates = engine.fix_selection_candidates()["candidates"]
    pending = engine.record_fix_selection(
        candidates, [], "REQUESTED", presentation="WINDOWS_DIALOG"
    )
    engine.record_fix_selection(
        candidates,
        ["package"],
        "APPROVED",
        request_id=pending["request_id"],
        presentation="WINDOWS_DIALOG",
    )

    # Act
    batch = engine.execute_selected_package_updates(
        pending["request_id"],
        {"package": package_review},
        tree_snapshot(engine.repo_root),
        threading.Event(),
    )
    assert batch["status"] == "PARTIAL_FAILURE", batch
    while engine.state.workflow["current"] < workflow.JOB_SOURCE:
        workflow.advance(engine)
    later_selection = engine.fix_selection_candidates()
    assert "candidates" in later_selection, later_selection
    engine.record_fix_selection(later_selection["candidates"], [], "SKIPPED")

    # Assert
    assert batch["status"] == "PARTIAL_FAILURE"
    assert failure in batch["reason"]
    failed = next(
        row for row in batch["results"] if row["stage"] == "apply_minimal_fix"
    )
    assert failure in failed["reason"]
    assert batch["validation_status"] == "NOT_RUN_FIX_APPLICATION_FAILED"
    assert engine.state.validation_status == batch["validation_status"]
    assert manifest.read_bytes() == original
    assert engine.state.changes[0]["rollback"]["status"] == "ROLLED_BACK"
    assert engine.state.changes[0]["rollback"]["detail"] in batch["reason"]
    assert not engine.state.manual_cleanup_required
    validation.assert_not_called()
    messages = [call.args[1] for call in progress.call_args_list]
    assert any(
        "production validation of this edit was not started" in text
        for text in messages
    )
    assert not any(
        "production build/dependency verification follows" in text for text in messages
    )
    saved = json.loads(
        (engine.repo_root / ".security-mcp" / "run-state.json").read_text(
            encoding="utf-8"
        )
    )
    assert saved["validation_status"] == batch["validation_status"]


@pytest.fixture
def pending_package_batch(package_engine, package_review, request):
    """Prepare independently reviewed version updates without product validation."""
    # Arrange
    package_engine.package_policy_path.unlink()
    manifest = package_engine.repo_root / "package.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    packages = [("package", "example"), ("other", "other")]
    packages.extend(
        (f"extra{index}", f"extra{index}")
        for index in range(2, getattr(request, "param", 2))
    )
    data["dependencies"].update({package: "1.0.0" for _, package in packages})
    manifest.write_text(json.dumps(data), encoding="utf-8")
    for finding_id, package in packages[1:]:
        second = deepcopy(package_engine.state.findings[0])
        second.update(id=finding_id, component=package)
        package_engine.state.findings.append(second)
    license_review = {
        "expression": "MIT",
        "sources": ["https://example.com/LICENSE"],
        "commercial_use_permitted": True,
        "no_license_fees": True,
        "obligations": "Retain license notice",
        "assessment": "Commercial use permitted",
    }

    # Act
    for finding_id, package in packages:
        package_engine.verify_security_finding(finding_id)
        select_release_for_test(package_engine, finding_id)
        review = {
            **deepcopy(package_review),
            "package": package,
            "license": license_review,
        }
        assert (
            package_engine.qualify_package_update(finding_id, review)["status"]
            == "QUALIFIED"
        )
        assert package_engine.apply_minimal_fix(finding_id)["status"] == "APPLIED"
    return package_engine


@pytest.fixture
def duplicate_package_update(package_engine, package_review):
    """Verify six findings before applying their identical physical update."""
    root = package_engine.repo_root
    (root / "package-lock.json").write_text(
        '{"packages":{"node_modules/example":{"version":"1.0.0"}}}', encoding="utf-8"
    )
    for index in range(1, 6):
        extra = deepcopy(package_engine.state.findings[0])
        extra["id"] = "same-package" if index == 1 else f"same-package-{index}"
        package_engine.state.findings.append(extra)
    for finding in package_engine.state.findings:
        package_engine.verify_security_finding(finding["id"])
        select_release_for_test(package_engine, finding["id"])
    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    first = package_engine.apply_minimal_fix("package")
    assert first["status"] == "APPLIED"
    return package_engine, package_review, first


def test_identical_package_fix_reuses_edit_only_after_own_qualification(
    duplicate_package_update,
):
    """Associate another CVE without another write, install, or catalog download."""
    # Arrange
    engine, review, first = duplicate_package_update
    manifest = engine.repo_root / "package.json"
    original = manifest.read_bytes()

    # Act
    blocked = engine.apply_minimal_fix("same-package")
    qualified = []
    associated = []
    for finding in engine.state.findings[1:]:
        finding_id = finding["id"]
        qualified.append(engine.qualify_package_update(finding_id, review))
        associated.append(engine.apply_minimal_fix(finding_id))
    pending = [
        finding["packageQualification"]["status"] for finding in engine.state.findings
    ]
    validation = engine.run_validation_matrix()
    installs = [
        call for call in engine.runner.run.call_args_list if "install" in call.args[0]
    ]

    # Assert
    assert blocked["status"] == "QUALIFICATION_REQUIRED"
    assert all(result["status"] == "QUALIFIED" for result in qualified)
    assert all(result["status"] == "APPLIED" for result in associated)
    assert all(
        result["change"]["reused_from"] == first["finding_id"] for result in associated
    )
    assert all(result["change"]["commands"] == [] for result in associated)
    assert len(installs) == 1
    assert manifest.read_bytes() == original
    assert pending == ["PENDING_VALIDATION"] * 6
    assert validation["status"] == "VALIDATION_COMPLETE", validation
    assert all(
        finding["packageQualification"]["status"] == "VALIDATED"
        for finding in engine.state.findings
    )


def test_changed_dependency_files_prevent_edit_reuse(duplicate_package_update):
    """An earlier updater receipt never masks later dependency edits."""
    # Arrange
    engine, review, _first = duplicate_package_update
    manifest = engine.repo_root / "package.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["dependencies"]["example"] = "1.0.0"
    manifest.write_text(json.dumps(data), encoding="utf-8")

    # Act
    qualified = engine.qualify_package_update("same-package", review)
    second = engine.apply_minimal_fix("same-package")
    installs = [
        call for call in engine.runner.run.call_args_list if "install" in call.args[0]
    ]

    # Assert
    assert qualified["status"] == "QUALIFIED"
    assert second["status"] == "APPLIED"
    assert not second["change"].get("reused_from")
    assert len(installs) == 2


@pytest.mark.parametrize("old_version_returns", [False, True])
def test_pnpm_reuse_after_owned_lockfile_refresh(package_engine, old_version_returns):
    """A later approved edit allows reuse only if the original fix still holds."""
    # Arrange
    lockfile_name = "pnpm-lock.yaml"
    lockfile = package_engine.repo_root / lockfile_name
    plan = {
        "manager": "pnpm",
        "strategy": "override",
        "package": "example",
        "installed": "1.0.0",
        "target": "1.0.1",
        "files": [lockfile_name],
        "pnpm_override_selectors": {"example@1": None},
    }
    fixed_lock = "overrides:\n  example@1: 1.0.1\npackages:\n  example@1.0.1: {}\n"
    primary = package_engine.state.findings[0]
    later = {**primary, "id": "later-approved-update"}
    package_engine.state.findings.append(later)
    for finding, text in (
        (primary, fixed_lock),
        (
            later,
            fixed_lock
            + "  another@2.0.0: {}\n"
            + ("  example@1.0.0: {}\n" if old_version_returns else ""),
        ),
    ):
        lockfile.write_text(text, encoding="utf-8")
        finding["packageQualification"] = {
            "plan": plan if finding is primary else {**plan, "package": "another"},
            "applied_dependency_hashes": dependency_file_hashes(
                package_engine.repo_root, {lockfile_name: None}
            ),
        }
        package_engine.state.changes.append(
            {"finding_id": finding["id"], "package_update": True, "status": "APPLIED"}
        )

    # Act
    match = package_engine._matching_package_change(
        {**plan, "description": "Finding-specific advisory evidence"}
    )

    # Assert
    assert match == (None if old_version_returns else package_engine.state.changes[0])


def test_shared_update_failure_restores_original_dependency(duplicate_package_update):
    """Shared finding associations keep the physical edit's guarded rollback."""
    # Arrange
    engine, review, _first = duplicate_package_update
    manifest = engine.repo_root / "package.json"
    assert (
        engine.qualify_package_update("same-package", review)["status"] == "QUALIFIED"
    )
    assert engine.apply_minimal_fix("same-package")["status"] == "APPLIED"

    def execute(argv, **_kwargs):
        """Reject the target but permit all checks on the restored baseline."""
        updated = (
            json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]["example"]
            == "1.0.1"
        )
        failed = updated and argv[1:] == ["run", "build"]
        return CommandResult(
            argv,
            int(failed),
            "CHECK_PASSED\nTests: 1 passed",
            "incompatible update" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    engine.runner.run.side_effect = execute

    # Act
    result = engine.run_validation_matrix()

    # Assert
    assert result["status"] == "FIX_REJECTED", result
    assert (
        json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]["example"]
        == "1.0.0"
    )
    assert all(change["status"] == "ROLLED_BACK" for change in engine.state.changes)
    assert not engine.state.manual_cleanup_required


def test_package_batch_builds_and_tests_once(pending_package_batch):
    """Apply independent updates before one final production build and test run."""
    # Arrange
    package_engine = pending_package_batch
    before = [call.args[0][1:] for call in package_engine.runner.run.call_args_list]

    # Act
    result = package_engine.run_validation_matrix()
    cached = package_engine.run_validation_matrix()
    calls = [call.args[0][1:] for call in package_engine.runner.run.call_args_list]

    # Assert
    assert ["run", "build"] not in before
    assert ["test"] not in before
    assert result["status"] == "VALIDATION_COMPLETE", result
    assert cached["cached"] is True
    assert calls.count(["run", "build"]) == 1
    assert calls.count(["test"]) == 0
    tests = [row for row in result["results"] if row.get("kind") == "unit_tests"]
    assert tests == []
    assert all(
        change["qualification_status"] == "VALIDATED"
        for change in package_engine.state.changes
    )


@pytest.mark.parametrize("failed_kind", ["build"])
@pytest.mark.parametrize("bad", ["example", "other", "interaction"])
def test_failed_batch_retains_green_subset(pending_package_batch, failed_kind, bad):
    """Isolate bad updates or interacting pairs and retain a build-validated subset."""
    # Arrange
    engine = pending_package_batch
    manifest = engine.repo_root / "package.json"
    from gitlab_security_mcp.report import render

    def execute(argv, **kwargs):
        """Fail only the selected update or the combination of both updates."""
        installed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]
        affected = (
            all(value == "1.0.1" for value in installed.values())
            if bad == "interaction"
            else installed[bad] == "1.0.1"
        )
        failed = affected and argv[1:] in (["run", failed_kind], [failed_kind])
        return CommandResult(
            argv,
            int(failed),
            "Tests: 1 passed",
            "incompatible update" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    engine.runner.run.side_effect = execute

    # Act
    result = engine.run_validation_matrix()
    installed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]
    payload, markdown = render(engine.state, staged=[], diff_stat="", diff_files="")

    # Assert
    assert result["status"] == "VALIDATION_COMPLETE", result
    assert engine.state.validation_status == "VALIDATION_COMPLETE"
    assert sorted(installed.values()) == ["1.0.0", "1.0.1"]
    if bad != "interaction":
        assert installed[bad] == "1.0.0"
    assert len(result["rejected_updates"]) == 1
    assert result["isolation_trials"]
    assert payload["batch_isolation"] == result["isolation_trials"]
    assert "## Batch Isolation" in markdown
    assert all(
        row["status"] == "PASSED" for row in result["results"] if row.get("required")
    )


def test_corporate_checks_share_the_final_build_and_tests(
    package_engine, package_review
):
    """Honor policy markers without executing the same product commands twice."""
    # Arrange
    runner = package_engine.runner

    # Act
    qualified = package_engine.qualify_package_update("package", package_review)
    before = [call.args[0][1:] for call in runner.run.call_args_list]
    applied = package_engine.apply_minimal_fix("package")
    result = package_engine.run_validation_matrix()
    calls = [call.args[0][1:] for call in runner.run.call_args_list]

    # Assert
    assert qualified["status"] == "QUALIFIED"
    assert applied["status"] == "APPLIED"
    assert result["status"] == "VALIDATION_COMPLETE", result
    assert ["run", "build"] not in before and ["test"] not in before
    assert calls.count(["run", "build"]) == 1
    assert calls.count(["test"]) == 0
    assert (
        calls.count(["run", "security:smoke"])
        == calls.count(["run", "security:licenses"])
        == 1
    )


@pytest.mark.parametrize("broken_baseline", [False, True])
def test_failed_batch_verifies_the_restored_baseline(
    pending_package_batch, broken_baseline
):
    """Reject every bad update but never claim an already-broken baseline is green."""
    # Arrange
    engine = pending_package_batch
    manifest = engine.repo_root / "package.json"

    def execute(argv, **kwargs):
        """Fail builds for any updated dependency, optionally also on the baseline."""
        installed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]
        failed = (broken_baseline or "1.0.1" in installed.values()) and argv[1:] == [
            "run",
            "build",
        ]
        return CommandResult(
            argv,
            int(failed),
            "Tests: 1 passed",
            "bad dependency or baseline" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    engine.runner.run.side_effect = execute

    # Act
    result = engine.run_validation_matrix()

    # Assert
    assert result["status"] == (
        "VALIDATION_FAILED" if broken_baseline else "FIX_REJECTED"
    ), result
    assert len(result["rejected_updates"]) == 2
    assert set(
        json.loads(manifest.read_text(encoding="utf-8"))["dependencies"].values()
    ) == {"1.0.0"}
    assert result["isolation_trials"][-1]["finding_ids"] == []
    assert engine.state.manual_cleanup_required is broken_baseline
    assert (
        engine.state.validation_status == "VALIDATION_COMPLETE"
    ) is not broken_baseline


@pytest.mark.parametrize("pending_package_batch", [4], indirect=True)
def test_failed_group_is_split_without_discarding_compatible_updates(
    pending_package_batch,
):
    """Keep a passing group and isolate one bad package without exhaustive subsets."""
    # Arrange
    engine = pending_package_batch
    manifest = engine.repo_root / "package.json"

    def execute(argv, **kwargs):
        """Fail the production build only while the third package is updated."""
        failed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"][
            "extra2"
        ] == "1.0.1" and argv[1:] == ["run", "build"]
        return CommandResult(
            argv,
            int(failed),
            "Tests: 1 passed",
            "extra2 is incompatible" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    engine.runner.run.side_effect = execute

    # Act
    result = engine.run_validation_matrix()

    # Assert
    assert result["status"] == "VALIDATION_COMPLETE", result
    assert result["rejected_updates"][0]["finding_id"] == "extra2"
    assert len(result["retained_updates"]) == 3
    assert len(result["isolation_trials"]) <= 5
    assert (
        list(
            json.loads(manifest.read_text(encoding="utf-8"))["dependencies"].values()
        ).count("1.0.1")
        == 3
    )


@pytest.mark.parametrize("failed_script", [None, "build", "security:smoke"])
def test_missing_security_metadata_defers_to_product_validation(
    package_engine, package_review, failed_script
):
    """Apply GitLab fixes without public records, then accept or roll back on product checks."""
    # Arrange
    finding = package_engine.state.findings[0]
    finding["fixedVersions"] = ["1.0.1"]
    sites = ["https://api.osv.dev", "https://services.nvd.nist.gov"]
    package_engine.advisory.lookup.return_value = AdvisoryLookup(
        outcome="lookup_failed",
        summary="No public security data is available.",
        errors=["Providers unavailable"],
        validation_sites=sites,
    )
    manifest = package_engine.repo_root / "package.json"

    def execute(argv, **kwargs):
        """Fail only the selected check after the target version has been applied."""
        installed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"][
            "example"
        ]
        failed = (
            failed_script is not None
            and installed == "1.0.1"
            and argv[1:] in (["run", failed_script], [failed_script])
        )
        return CommandResult(
            argv,
            1 if failed else 0,
            "CHECK_PASSED\nTests: 1 passed",
            "fixture product failure" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = execute

    # Act
    verified = package_engine.verify_security_finding("package")
    select_release_for_test(package_engine, "package")
    qualified = package_engine.qualify_package_update("package", package_review)
    applied = package_engine.apply_minimal_fix("package")
    validated = package_engine.run_validation_matrix()

    # Assert
    assert verified["decision"] == "CHANGE_REQUIRED"
    assert verified["security_validation_sites"] == sites
    assert qualified["status"] == "QUALIFIED"
    assert applied["status"] == "APPLIED"
    assert validated["status"] == (
        "FIX_REJECTED" if failed_script else "VALIDATION_COMPLETE"
    )
    assert json.loads(manifest.read_text(encoding="utf-8"))["dependencies"][
        "example"
    ] == ("1.0.0" if failed_script else "1.0.1")
    assert set(sites).issubset(finding["securityValidationSites"])
    if failed_script:
        assert validated["continue_with_next_finding"] is True
        assert "fixture product failure" in package_engine.state.changes[0]["detail"]


@pytest.mark.parametrize("lint_problem", ["missing", "truncated", "timeout", "crash"])
def test_informational_lint_never_blocks_build_and_runtime_gates(
    package_engine, package_review, lint_problem
):
    """Keep lint capture informational even when it is unavailable or incomplete."""
    # Arrange
    manifest = package_engine.repo_root / "package.json"
    if lint_problem == "missing":
        data = json.loads(manifest.read_text(encoding="utf-8"))
        del data["scripts"]["lint"]
        manifest.write_text(json.dumps(data), encoding="utf-8")

    def execute(argv, **kwargs):
        """Provide valid product checks and the requested lint capture failure."""
        if argv[1:] == ["run", "lint"]:
            if lint_problem == "crash":
                raise RuntimeError("Lint could not start")
            return CommandResult(
                argv,
                124 if lint_problem == "timeout" else 1,
                "lint output",
                "lint failed",
                0,
                lint_problem == "truncated",
                "out",
                "err",
            )
        return CommandResult(
            argv, 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "out", "err"
        )

    package_engine.runner.run.side_effect = execute

    # Act
    qualified = package_engine.qualify_package_update("package", package_review)
    retried = package_engine.qualify_package_update("package", package_review)
    applied = package_engine.apply_minimal_fix("package")
    validated = package_engine.run_validation_matrix()

    # Assert
    assert qualified["status"] == "QUALIFIED"
    assert retried["status"] == "QUALIFIED"
    assert applied["status"] == "APPLIED"
    assert validated["status"] == "VALIDATION_COMPLETE"
    assert package_engine.state.lint_baseline["complete"] is False
    assert all(
        not row["required"] for row in package_engine.state.lint_baseline["results"]
    )
    assert (
        sum(
            call.args[0][1:] == ["run", "lint"]
            for call in package_engine.runner.run.call_args_list
        )
        == 0
    )


@pytest.mark.parametrize("change", ["none", "checkout", "policy", "target", "review"])
def test_qualification_reuse_requires_current_evidence(
    package_engine, package_review, monkeypatch, change
):
    """Reuse an unchanged receipt without redoing the review; reject or rebuild changes."""
    # Arrange
    from gitlab_security_mcp import engine as engine_module

    finding_id = "package"
    first = package_engine.qualify_package_update(finding_id, package_review)
    finding = package_engine.state.findings[0]
    original = finding["packageQualification"]
    validate_review = Mock(wraps=engine_module.review_package)
    monkeypatch.setattr(engine_module, "review_package", validate_review)
    supplied = None
    if change == "checkout":
        (package_engine.repo_root / "changed.txt").write_text("new", encoding="utf-8")
    elif change == "policy":
        policy = package_engine.package_policy_path
        policy.write_text(policy.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    elif change == "target":
        finding["proposedFix"]["target"] = "9.0.1"
    elif change == "review":
        supplied = {**package_review, "api_changes": "Rechecked the caller API."}

    # Act
    result = package_engine.qualify_package_update(finding_id, supplied)

    # Assert
    assert first["status"] == "QUALIFIED"
    if change == "none":
        assert result == {
            "status": "QUALIFIED",
            "finding_id": finding_id,
            "eligible_for_auto_fix": True,
            "reused_qualification": True,
        }
        assert finding["packageQualification"] is original
        validate_review.assert_not_called()
    elif change == "review":
        assert result["status"] == "QUALIFIED"
        assert finding["packageQualification"] is not original
        validate_review.assert_called_once()
    else:
        assert result["status"] == "QUALIFICATION_REQUIRED"
        assert not result["eligible_for_auto_fix"]
        validate_review.assert_not_called()


def test_validation_matrix_never_runs_lint_before_qualification(package_engine):
    """Keep matrix validation limited to product checks even before lint capture."""
    # Arrange
    package_engine.runner.run.reset_mock()

    # Act
    result = package_engine.run_validation_matrix()

    # Assert
    assert result["status"] == "VALIDATION_COMPLETE"
    assert package_engine.state.lint_baseline is None
    assert all(
        call.args[0][1:] != ["run", "lint"]
        for call in package_engine.runner.run.call_args_list
    )
    assert any(row.get("kind") == "build" for row in result["results"])
    assert not any(row.get("kind") == "unit_tests" for row in result["results"])


def test_lint_rule_inventory_preserves_unique_structured_and_text_rule_names():
    """Export exact rule IDs across supported lint formats without losing raw issues."""
    # Arrange
    from gitlab_security_mcp.dependencies.validate import (
        _lint_result,
        lint_rule_inventory,
    )

    structured = json.dumps(
        [
            {
                "filePath": "app.ts",
                "messages": [
                    {
                        "severity": 2,
                        "ruleId": "@typescript-eslint/no-explicit-any",
                        "message": "Unexpected any",
                    },
                    {
                        "severity": 1,
                        "ruleId": "@typescript-eslint/no-explicit-any",
                        "message": "Repeated rule",
                    },
                    {"severity": 2, "ruleId": None, "message": "Parsing error"},
                ],
            }
        ]
    )
    text = "  1:4  error  Unused value  no-unused-vars\napp.cs(1,2): warning IDE0005: Unused import\n[WARN] app.java:2:1: Missing docs [MissingJavadocType]\napp.ts:1:4: Unused value [Error/no-unused-vars]"
    rows = [
        _lint_result(CommandResult([], 1, value, "", 0, False, "out", "err"))
        for value in (structured, text)
    ]

    # Act
    inventory = lint_rule_inventory(rows)

    # Assert
    assert inventory["rule_names"] == [
        "@typescript-eslint/no-explicit-any",
        "IDE0005",
        "MissingJavadocType",
        "no-unused-vars",
    ]
    assert inventory["rules"]["@typescript-eslint/no-explicit-any"]["occurrences"] == 2
    assert inventory["rules"]["no-unused-vars"]["occurrences"] == 2
    assert inventory["informational_only"] is True
    assert inventory["complete"] is True
    assert rows[0]["stdout"] == structured


@pytest.fixture
def package_review():
    """Provide explicit documentation and runtime compatibility attestations."""
    return {
        "ecosystem": "npm",
        "package": "example",
        "target": "1.0.1",
        "documentation": {
            "complete": True,
            "sources": ["https://example.test/docs", *manager_doc_sources()],
            "summary": "Reviewed API and release notes",
        },
        "compatible": True,
        "compatible_without_code_changes": True,
        "api_changes": "No caller changes required",
        "frameworks": [
            {
                "name": "Node",
                "version": "24",
                "source_url": "https://example.test/support",
                "assessment": "Supported",
            }
        ],
        "source_fixes": [],
    }


@pytest.mark.parametrize("failed_script", ["build", "security:smoke"])
def test_security_loop_retains_good_fixes_and_continues_after_rejection(
    package_engine, package_review, failed_script
):
    """Keep successful updates, rollback the failing candidate, and report its reason."""
    # Arrange
    from gitlab_security_mcp.report import render

    policy_path = package_engine.package_policy_path
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    for target in ("1.0.2", "1.0.3"):
        approval = deepcopy(policy["approvals"][0])
        approval["target"] = target
        policy["approvals"].append(approval)
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    manifest = package_engine.repo_root / "package.json"

    def execute(argv, **kwargs):
        """Fail builds only for the deliberately incompatible middle version."""
        installed = json.loads(manifest.read_text(encoding="utf-8"))["dependencies"][
            "example"
        ]
        failed = installed == "1.0.2" and argv[1:] in (
            ["run", failed_script],
            [failed_script],
        )
        if installed != "1.0.0":
            assert (
                package_engine.repo_root / ".security-mcp" / "lint-issues.json"
            ).is_file()
        return CommandResult(
            argv,
            1 if failed else 0,
            "CHECK_PASSED\nTests: 1 passed",
            "error: incompatible target API" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = execute
    results = []

    # Act
    for finding_id, target in (("good", "1.0.1"), ("bad", "1.0.2"), ("next", "1.0.3")):
        finding = {
            "id": finding_id,
            "category": "dependency_scanning",
            "component": "example",
            "installedVersion": json.loads(manifest.read_text(encoding="utf-8"))[
                "dependencies"
            ]["example"],
            "identifiers": ["CVE-TEST"],
        }
        package_engine.state.findings.append(finding)
        package_engine.advisory.lookup.return_value = AdvisoryLookup(
            outcome="resolved",
            affected=True,
            fixed_versions=[target],
            lowest_fixed_version=target,
        )
        package_engine.verify_security_finding(finding_id)
        select_release_for_test(package_engine, finding_id)
        review = {**deepcopy(package_review), "target": target}
        assert (
            package_engine.qualify_package_update(finding_id, review)["status"]
            == "QUALIFIED"
        )
        assert package_engine.apply_minimal_fix(finding_id)["status"] == "APPLIED"
        results.append(package_engine.run_validation_matrix())
        if finding_id == "bad":
            assert results[-1]["status"] == "FIX_REJECTED", {
                "rollbacks": results[-1].get("rollbacks"),
                "reason": results[-1].get("reason"),
                "changes": [
                    (row["finding_id"], row["status"], row.get("qualification_status"))
                    for row in package_engine.state.changes
                ],
                "failed_checks": [
                    row.get("detail")
                    for row in results[-1]["results"]
                    if row["status"] == "FAILED"
                ],
            }
            assert results[-1]["continue_with_next_finding"] is True
            assert (
                json.loads(manifest.read_text(encoding="utf-8"))["dependencies"][
                    "example"
                ]
                == "1.0.1"
            )
            assert (
                next(
                    row
                    for row in package_engine.state.changes
                    if row["finding_id"] == "good"
                )["qualification_status"]
                == "VALIDATED"
            )
    payload, markdown = render(
        package_engine.state, staged=[], diff_stat="", diff_files=""
    )

    # Assert
    assert results[0]["status"] == results[2]["status"] == "VALIDATION_COMPLETE"
    assert (
        json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]["example"]
        == "1.0.3"
    )
    rejected = next(row for row in payload["unresolved_issues"] if row["id"] == "bad")
    assert "incompatible target API" in rejected["reason"]
    assert "bad" in markdown
    assert (
        sum(
            call.args[0][1:] == ["run", "lint"]
            for call in package_engine.runner.run.call_args_list
        )
        == 0
    )


def test_qualification_defers_product_timeouts_to_final_validation(
    package_engine, package_review
):
    """Record lint timeouts without running product checks before updates."""
    # Arrange
    original = (package_engine.repo_root / "package.json").read_bytes()
    package_engine.runner.run.return_value = CommandResult(
        ["npm", "run", "lint"], 124, "", "Timed out after 600s", 0, False, "out", "err"
    )

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert package_engine.state.lint_baseline["complete"] is False
    assert result["status"] == "QUALIFIED"
    assert all(
        call.args[0][1:] == ["run", "lint"]
        for call in package_engine.runner.run.call_args_list
    )
    assert (package_engine.repo_root / "package.json").read_bytes() == original


def test_qualification_defers_build_and_unit_tests_until_after_fix(
    package_engine, package_review
):
    """Capture lint before edits without running a duplicate product suite."""
    # Arrange
    package_engine.package_policy_path.unlink()
    package_review["license"] = {
        "expression": "MIT",
        "sources": ["https://example.test/license/1.0.1"],
        "commercial_use_permitted": True,
        "no_license_fees": True,
        "obligations": "Retain copyright and license notices",
        "assessment": "Reviewed target-version terms; no license fee required",
    }
    original = (package_engine.repo_root / "package.json").read_bytes()

    # Act
    result = package_engine.qualify_package_update("package", package_review)
    commands = [call.args[0][1:] for call in package_engine.runner.run.call_args_list]

    # Assert
    assert result["status"] == "QUALIFIED"
    assert ["run", "lint"] not in commands
    assert ["run", "build"] not in commands
    assert ["test"] not in commands
    assert commands == []
    assert (package_engine.repo_root / "package.json").read_bytes() == original
    assert package_engine.apply_minimal_fix("package")["status"] == "APPLIED"
    assert package_engine.run_validation_matrix()["status"] == "VALIDATION_COMPLETE"
    commands = [call.args[0][1:] for call in package_engine.runner.run.call_args_list]
    assert commands.count(["run", "build"]) == 1
    assert commands.count(["test"]) == 0


@pytest.mark.parametrize("exit_code", [0, 124])
@pytest.mark.parametrize(
    "filename,source,expected",
    [
        ("package.json", '{"scripts":{"lint":"eslint ."}}', ["npm", "run", "lint"]),
        (
            "App.csproj",
            "<Project><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
            ["dotnet", "format", "--verify-no-changes", "--no-restore"],
        ),
        (
            "pom.xml",
            "<project />",
            [
                "mvn",
                "--batch-mode",
                "checkstyle:check",
                "-Dcheckstyle.includeTestSourceDirectory=true",
            ],
        ),
        (
            "build.gradle",
            "plugins { id 'java' }",
            ["gradle", "--no-daemon", "checkstyleMain", "checkstyleTest"],
        ),
    ],
)
def test_lint_only_mode_never_launches_product_work(
    tmp_path, filename, source, expected, exit_code
):
    """All stacks collect only informational lint before the first edit."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp.dependencies.validate import run_validation

    (tmp_path / filename).write_text(source, encoding="utf-8")
    runner = Mock()
    runner.run.return_value = CommandResult(
        expected, exit_code, "lint output", "", 0, False, "out", "err"
    )

    # Act
    result = run_validation(
        tmp_path,
        runner,
        lambda name: name,
        timeout=30,
        package_checks=True,
        record_lint=True,
        lint_only=True,
    )

    # Assert
    assert result["status"] == "VALIDATION_COMPLETE"
    assert runner.run.call_count == 1
    assert runner.run.call_args.args[0] == expected
    assert all(row["required"] is False for row in result["results"])
    assert all(row["kind"] == "lint" for row in result["results"])


def test_existing_lint_issues_are_saved_before_security_updates(
    package_engine, package_review
):
    """Record baseline lint errors without rejecting an otherwise buildable security fix."""
    # Arrange
    original = (package_engine.repo_root / "package.json").read_bytes()

    def execute(argv, **kwargs):
        """Expose existing lint errors while baseline product checks remain successful."""
        lint = argv[1:] == ["run", "lint"]
        return CommandResult(
            argv,
            1 if lint else 0,
            "error: existing issue\nwarning: existing warning\n"
            if lint
            else "CHECK_PASSED",
            "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = execute

    # Act
    result = package_engine.qualify_package_update("package", package_review)
    path = package_engine.repo_root / ".security-mcp" / "lint-issues.json"

    # Assert
    assert path.is_file()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["phase"] == "before_changes"
    assert payload["results"] == []
    package_engine.runner.run.assert_not_called()
    assert result["status"] == "QUALIFIED"
    assert (package_engine.repo_root / "package.json").read_bytes() == original


@pytest.mark.parametrize("target", ["2.0.0", "1.1.0", "1.0.1", "1.0.0.1"])
@pytest.mark.parametrize("source_path", ["app.ts", "app.test.ts"])
def test_every_package_increment_rejects_code_adaptations(
    package_review, target, source_path
):
    """Every package increment rejects code adaptations."""
    # Arrange
    package_review["target"] = target
    package_review["source_fixes"] = [
        {"path": source_path, "reason": "Adapt changed API"}
    ]

    # Act
    with pytest.raises(
        ValueError, match="cannot require production or unit-test code changes"
    ) as raised:
        review_package(package_review)

    # Assert
    assert "cannot require production or unit-test code changes" in str(raised.value)


@pytest.mark.parametrize("missing_script", [None, "lint", "build", "test"])
def test_missing_default_policy_uses_documented_license_review(
    package_engine, package_review, missing_script
):
    """Missing default policy uses documented license review."""
    # Arrange
    from gitlab_security_mcp.report import render

    package_engine.package_policy_path.unlink()
    package_review["license"] = {
        "expression": "MIT",
        "sources": ["https://example.test/license/1.0.1"],
        "commercial_use_permitted": True,
        "no_license_fees": True,
        "obligations": "Retain copyright and license notices",
        "assessment": "Reviewed target-version terms; no license fee required",
    }
    if missing_script:
        path = package_engine.repo_root / "package.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["scripts"].pop(missing_script)
        path.write_text(json.dumps(data), encoding="utf-8")

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    if missing_script == "build":
        assert result["status"] == "QUALIFICATION_REQUIRED"
        assert "existing build script" in result["reason"]
        package_engine.runner.run.assert_not_called()
        return
    assert result["status"] == "QUALIFIED", result
    receipt = package_engine.state.findings[0]["packageQualification"]
    assert receipt["policy_mode"] == "documentation_review"
    assert receipt["approval"] is None
    assert not package_engine.package_policy_path.exists()
    applied = package_engine.apply_minimal_fix("package")
    validated = package_engine.run_validation_matrix()
    refreshed = package_engine.get_run_status()
    assert applied["status"] == "APPLIED", applied
    assert validated["status"] == "VALIDATION_COMPLETE", validated
    assert package_engine.state.changes[0]["qualification_status"] == "VALIDATED"
    assert refreshed["package_updates"][0]["qualification_status"] == "VALIDATED"
    assert package_engine.state.validation_status == "VALIDATION_COMPLETE"
    assert not package_engine.package_policy_path.exists()
    payload, markdown = render(
        package_engine.state, staged=[], diff_stat="", diff_files=""
    )
    qualification = payload["package_qualifications"]["package"]
    assert qualification["policy_mode"] == "documentation_review"
    assert qualification["approval"] is None
    assert "documented license review, not corporate approval" in markdown


def test_lint_diagnostics_are_retained_once_before_updates(
    package_engine, package_review
):
    """Retain the initial lint snapshot without rerunning lint after a package edit."""

    # Arrange
    def run(argv, **kwargs):
        """Return nonblocking lint messages and passing product-check evidence."""
        output = (
            "warning: existing issue\ninfo: checked rules\nunknown diagnostic\n"
            if argv[1:] == ["run", "lint"]
            else "CHECK_PASSED\nTests: 1 passed"
        )
        return CommandResult(argv, 0, output, "", 0, False, "out", "err")

    package_engine.runner.run.side_effect = run

    # Act
    qualified = package_engine.qualify_package_update("package", package_review)
    applied = package_engine.apply_minimal_fix("package")
    validated = package_engine.run_validation_matrix()

    # Assert
    assert qualified["status"] == "QUALIFIED", qualified
    assert applied["status"] == "APPLIED", applied
    assert validated["status"] == "VALIDATION_COMPLETE", validated
    receipt = package_engine.state.findings[0]["packageQualification"]
    assert receipt["baseline_results"] == []
    assert all(
        call.args[0][1:] != ["run", "lint"]
        for call in package_engine.runner.run.call_args_list
    )


def test_lint_baseline_is_retained_when_build_cannot_start(
    package_engine, package_review
):
    """Lint baseline is retained when build cannot start."""

    # Arrange
    def run(argv, **kwargs):
        """Emit lint evidence then fail starting the build command."""
        if argv[1:] == ["run", "build"]:
            raise OSError("Build executable unavailable")
        return CommandResult(
            argv,
            0,
            "warning: existing issue\n"
            if argv[1:] == ["run", "lint"]
            else "CHECK_PASSED",
            "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = run

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["status"] == "QUALIFIED"
    assert all(
        call.args[0][1:] != ["run", "build"]
        for call in package_engine.runner.run.call_args_list
    )
    assert result["baseline_results"] == []
    package_engine.runner.run.assert_not_called()


@pytest.mark.parametrize("stage", ["build", "security:smoke"])
def test_preexisting_product_failures_are_detected_only_after_updates(
    package_engine, package_review, stage
):
    """Do not claim recovery when the original baseline also fails."""
    # Arrange
    before = (package_engine.repo_root / "package.json").read_bytes()

    def run(argv, **kwargs):
        """Fail only the selected product check."""
        failed = argv[1:] == ["run", stage]
        return CommandResult(
            argv,
            1 if failed else 0,
            "CHECK_PASSED",
            "error: fixture failure" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = run

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["status"] == "QUALIFIED"
    assert not any(
        row.get("kind") in {"build", "unit_tests"} for row in result["baseline_results"]
    )
    assert (
        package_engine.state.findings[0]["packageQualification"]["baseline_results"]
        == result["baseline_results"]
    )
    assert (package_engine.repo_root / "package.json").read_bytes() == before


@pytest.mark.parametrize("confirmation", [None, False, "true"])
def test_api_changes_or_uncertain_no_code_compatibility_blocks_qualification(
    package_engine, package_review, confirmation
):
    """Api changes or uncertain no code compatibility blocks qualification."""
    # Arrange
    package_review["compatible_without_code_changes"] = confirmation

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["status"] == "QUALIFICATION_REQUIRED"
    assert (
        "neither production nor unit-test callers need API changes" in result["reason"]
    )
    package_engine.runner.run.assert_not_called()


@pytest.mark.parametrize("stage", ["build", "security:smoke", "source", "scripts"])
def test_failed_post_checks_reject_and_restore_only_dependency_edits(
    package_engine, package_review, stage
):
    """Failed post checks reject and restore only dependency edits."""
    # Arrange
    manifest = package_engine.repo_root / "package.json"
    before = manifest.read_bytes()
    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    assert package_engine.apply_minimal_fix("package")["status"] == "APPLIED"
    source = package_engine.repo_root / "app.test.ts"
    if stage == "source":
        source.write_text("adaptedApi();\n", encoding="utf-8")
    if stage == "scripts":
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["scripts"]["test"] = "echo bypass tests"
        manifest.write_text(json.dumps(data), encoding="utf-8")

    def run(argv, **kwargs):
        """Fail the selected post-update check without modifying files."""
        failed = argv[1:] == ["run", stage]
        return CommandResult(
            argv,
            1 if failed else 0,
            "CHECK_PASSED",
            "error: fixture failure" if failed else "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = run

    # Act
    result = package_engine.run_validation_matrix()

    # Assert
    assert result["status"] == "VALIDATION_FAILED", result
    assert "not accepted" in result["reason"] or "no green checkout" in result["reason"]
    assert result["continue_with_next_finding"] is False
    change = package_engine.state.changes[0]
    assert change["qualification_status"] == "REJECTED"
    assert "Package update rejected" in change["detail"]
    if stage == "scripts":
        assert result["rollbacks"][0]["status"] == "MANUAL_REVIEW_REQUIRED"
        assert (
            json.loads(manifest.read_text(encoding="utf-8"))["scripts"]["test"]
            == "echo bypass tests"
        )
    else:
        assert result["rollbacks"][0]["status"] == "ROLLED_BACK"
        assert manifest.read_bytes() == before
    if stage == "source":
        assert source.read_text(encoding="utf-8") == "adaptedApi();\n"


def test_missing_explicit_policy_does_not_fall_back(
    tmp_path, monkeypatch, package_review
):
    """Missing explicit policy does not fall back."""
    # Arrange
    from unittest.mock import Mock

    missing = tmp_path / "corporate-policy.json"
    monkeypatch.setenv("PACKAGE_UPDATE_POLICY", str(missing))
    engine = Engine(tmp_path, gitlab=Mock(), advisory=Mock())
    plan = {"ecosystem": "npm", "package": "example", "target": "1.0.1"}

    # Act
    with pytest.raises(FileNotFoundError):
        engine._package_policy(plan, package_review)
    # Assert
    assert not missing.exists()


def test_missing_default_policy_does_not_fabricate_license_review(
    package_engine, package_review
):
    """Missing default policy does not fabricate license review."""
    # Arrange
    package_engine.package_policy_path.unlink()

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["status"] == "QUALIFICATION_REQUIRED"
    assert "review.license" in result["reason"]
    assert "No corporate approval file is required" in result["reason"]
    package_engine.runner.run.assert_not_called()


def test_existing_invalid_policy_does_not_fall_back(package_engine, package_review):
    """Existing invalid policy does not fall back."""
    # Arrange
    package_engine.package_policy_path.write_text("{}", encoding="utf-8")

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["status"] == "QUALIFICATION_REQUIRED"
    assert "schema_version" in result["reason"]
    package_engine.runner.run.assert_not_called()


def test_major_review_requires_hashed_callers_and_no_code_changes(
    tmp_path, package_review
):
    """Major review requires hashed callers and no code changes."""
    # Arrange
    import hashlib

    source = tmp_path / "app.ts"
    source.write_text('import example from "example";\nexample();\n', encoding="utf-8")
    plan = {
        "major_upgrade": True,
        "ecosystem": "npm",
        "package": "example",
        "installed": "1.0.0",
        "target": "2.0.0",
        "strategy": "manifest_bump",
        "files": ["package.json"],
    }
    plan["caller_scan"] = scan_package_callers(tmp_path, plan)
    package_review["major_upgrade"] = {
        "scan_id": plan["caller_scan"]["scan_id"],
        "compatible_without_code_changes": True,
        "caller_breakages_found": False,
        "migration_sources": ["https://example.test/migration/2"],
        "api_comparison": "The used default export is unchanged across versions",
        "caller_assessment": "The app call uses the unchanged signature",
        "dependency_assessment": "No transitive consumer uses this direct dependency",
        "reviewed_files": [
            {
                "path": "app.ts",
                "assessment": "Unchanged call signature",
            }
        ],
    }

    # Act
    accepted = review_major_upgrade(tmp_path, plan, package_review)

    # Assert
    assert accepted["scan"]["source_files_scanned"] == 1
    assert accepted["scan"]["references"] == [{"path": "app.ts", "lines": [1, 2]}]
    reviewed = package_review["major_upgrade"]["reviewed_files"][0]
    assert reviewed["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    package_review["source_fixes"] = [{"path": "app.ts", "reason": "Adapt API"}]
    with pytest.raises(ValueError, match="cannot adjust"):
        review_major_upgrade(tmp_path, plan, package_review)
    package_review["source_fixes"] = []
    source.write_text("changed();", encoding="utf-8")
    with pytest.raises(ValueError, match="scan changed"):
        review_major_upgrade(tmp_path, plan, package_review)


def test_major_upgrade_review_reports_every_gap_in_one_error(tmp_path, package_review):
    """A host following one error at a time paid for a full resend per gap."""
    # Arrange
    source = tmp_path / "app.ts"
    source.write_text('import example from "example";\n', encoding="utf-8")
    plan = {
        "major_upgrade": True,
        "ecosystem": "npm",
        "package": "example",
        "installed": "1.0.0",
        "target": "2.0.0",
        "strategy": "manifest_bump",
        "files": ["package.json"],
    }
    plan["caller_scan"] = scan_package_callers(tmp_path, plan)
    package_review["major_upgrade"] = {
        "scan_id": plan["caller_scan"]["scan_id"],
        "compatible_without_code_changes": True,
        "caller_breakages_found": False,
        "migration_sources": ["https://example.test/migration/2"],
        "caller_assessment": "Reviewed",
        "dependency_assessment": "Reviewed",
        "reviewed_files": [{"path": "missing.ts", "assessment": "Reviewed"}],
    }

    # Act
    with pytest.raises(ValueError) as raised:
        review_major_upgrade(tmp_path, plan, package_review)

    # Assert
    message = str(raised.value)
    assert "api_comparison" in message
    assert "missing.ts" in message
    assert "add reviewed_files for: app.ts" in message


def test_major_upgrade_ignores_manifests_and_adopts_a_changed_scan(
    tmp_path, package_review
):
    """A reviewed manifest is context, and a changed scan is returned, not re-verified."""
    # Arrange
    source = tmp_path / "app.ts"
    source.write_text('import example from "example";\n', encoding="utf-8")
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    plan = {
        "major_upgrade": True,
        "ecosystem": "npm",
        "package": "example",
        "installed": "1.0.0",
        "target": "2.0.0",
        "strategy": "manifest_bump",
        "files": ["package.json"],
    }
    plan["caller_scan"] = scan_package_callers(tmp_path, plan)
    package_review["major_upgrade"] = {
        "scan_id": plan["caller_scan"]["scan_id"],
        "compatible_without_code_changes": True,
        "caller_breakages_found": False,
        "migration_sources": ["https://example.test/migration/2"],
        "api_comparison": "Reviewed",
        "caller_assessment": "Reviewed",
        "dependency_assessment": "Reviewed",
        "reviewed_files": [
            {"path": "package.json", "assessment": "Manifest context"},
            {"path": "app.ts", "assessment": "Default import unchanged"},
        ],
    }
    accepted = review_major_upgrade(tmp_path, plan, package_review)
    source.write_text('import example from "example";\nexample();\n', encoding="utf-8")

    # Act
    with pytest.raises(ValueError) as raised:
        review_major_upgrade(tmp_path, plan, package_review)
    package_review["major_upgrade"]["scan_id"] = plan["caller_scan"]["scan_id"]
    package_review["major_upgrade"]["reviewed_files"][1].pop("sha256")
    readopted = review_major_upgrade(tmp_path, plan, package_review)

    # Assert
    assert accepted is not None
    assert plan["caller_scan"]["scan_id"] in str(raised.value)
    assert readopted["scan"] == plan["caller_scan"]


def test_caller_scan_does_not_confuse_glob_with_global(tmp_path):
    """Caller scan does not confuse glob with global."""
    # Arrange
    (tmp_path / "app.ts").write_text(
        'globalThis.name;\nconst globalValue = true;\nimport {glob} from "glob";\n',
        encoding="utf-8",
    )

    # Act
    scan = scan_package_callers(tmp_path, {"package": "glob", "target": "14.0.2"})

    # Assert
    assert scan["references"] == [{"path": "app.ts", "lines": [3]}]


@pytest.fixture
def major_package_update(tmp_path, package_engine, package_policy, package_review):
    # Arrange
    import hashlib

    source = tmp_path / "app.ts"
    source.write_text('import example from "example";\nexample();\n', encoding="utf-8")
    package_engine.advisory.lookup.return_value = AdvisoryLookup(
        outcome="resolved",
        affected=True,
        lowest_fixed_version="2.0.0",
        fixed_versions=["2.0.0"],
    )
    path, policy, _plan = package_policy
    policy["approvals"][0]["target"] = "2.0.0"
    path.write_text(json.dumps(policy), encoding="utf-8")
    verified = package_engine.verify_security_finding("package")
    select_release_for_test(package_engine, "package")
    package_review["target"] = "2.0.0"
    package_review["major_upgrade"] = {
        "scan_id": verified["proposed_fix"]["caller_scan"]["scan_id"],
        "compatible_without_code_changes": True,
        "caller_breakages_found": False,
        "migration_sources": ["https://example.test/migration/2"],
        "api_comparison": "Used default-export API is unchanged",
        "caller_assessment": "Application call uses the unchanged signature",
        "dependency_assessment": "Direct dependency; no additional callers",
        "reviewed_files": [
            {
                "path": "app.ts",
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                "assessment": "Used API remains supported",
            }
        ],
    }
    return package_engine, package_review, source


@pytest.mark.parametrize("stale", [False, True])
def test_approved_batch_attempts_major_before_other_dependency_edits(
    major_package_update, monkeypatch, stale
):
    """Keep earlier minor edits from invalidating major review without bypassing freshness."""
    # Arrange
    engine, review, source = major_package_update
    engine.state.findings.append({"id": "minor", "proposedFix": {}})
    engine.state.fix_selection = {
        "request_id": "batch",
        "status": "APPROVED",
        "selected_ids": ["minor", "package"],
        "package_execution": {"status": "QUEUED"},
    }
    if stale:
        source.write_text(
            'import example from "example";\nexample("changed");\n', encoding="utf-8"
        )
    calls = []

    def run_step(operation, *args, **kwargs):
        """Qualify the major review and simulate the other dependency edit."""
        calls.append((operation, args[0]))
        if operation == "qualify_package_update" and args[0] == "package":
            return engine.qualify_package_update(*args)
        if operation == "apply_minimal_fix" and args[0] == "minor":
            manifest = engine.repo_root / "package.json"
            data = json.loads(manifest.read_text(encoding="utf-8"))
            data["dependencies"]["other"] = "1.0.1"
            manifest.write_text(json.dumps(data), encoding="utf-8")
        return {
            "status": "QUALIFIED"
            if operation == "qualify_package_update"
            else "APPLIED"
        }

    monkeypatch.setattr(engine, "run_approved_fix", run_step)
    monkeypatch.setattr(engine, "generate_local_report", lambda: None)

    # Act
    result = engine.execute_selected_package_updates(
        "batch",
        {"minor": {}, "package": review},
        tree_snapshot(engine.repo_root),
        threading.Event(),
    )

    # Assert
    assert calls[0] == ("qualify_package_update", "package")
    assert result["status"] == ("PARTIAL_FAILURE" if stale else "COMPLETED")
    assert (("apply_minimal_fix", "package") in calls) is not stale
    assert ("apply_minimal_fix", "minor") in calls
    if stale:
        assert "Caller scan changed" in result["reason"]


@pytest.mark.parametrize(
    "failure", [None, "build", "runtime", "source_edit", "script_edit"]
)
def test_major_update_requires_passing_checks_without_code_adjustments(
    major_package_update, failure
):
    """Major update requires passing checks without code adjustments."""
    # Arrange
    engine, review, source = major_package_update
    original = source.read_bytes()
    qualified = engine.qualify_package_update("package", review)
    assert qualified["status"] == "QUALIFIED", qualified

    # Act
    applied = engine.apply_minimal_fix("package")
    assert applied["status"] == "APPLIED", applied
    if failure == "source_edit":
        source.write_text("adapted();\n", encoding="utf-8")
    elif failure == "script_edit":
        manifest = engine.repo_root / "package.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["scripts"]["test"] = "echo bypassed"
        manifest.write_text(json.dumps(data), encoding="utf-8")
    elif failure:

        def fail_check(argv, **kwargs):
            """Simulate product failures after an otherwise passing baseline."""
            failed = argv[1:] == [
                "run",
                "build" if failure == "build" else "security:smoke",
            ]
            return CommandResult(
                argv, 1 if failed else 0, "CHECK_PASSED", "", 0, False, "", ""
            )

        engine.runner.run.side_effect = fail_check
    result = engine.run_validation_matrix()

    # Assert
    if failure:
        assert result["status"] == "VALIDATION_FAILED"
        assert engine.state.changes[0]["qualification_status"] == "REJECTED"
    else:
        assert result["status"] == "VALIDATION_COMPLETE"
        assert engine.state.changes[0]["qualification_status"] == "VALIDATED"
    if failure != "source_edit":
        assert source.read_bytes() == original


@pytest.mark.parametrize(
    "field, value",
    [
        ("compatible_without_code_changes", False),
        ("caller_breakages_found", True),
        ("migration_sources", []),
        ("reviewed_files", []),
        ("api_comparison", ""),
    ],
)
def test_major_update_refuses_missing_or_breaking_review(
    major_package_update, field, value
):
    """Major update refuses missing or breaking review."""
    # Arrange
    engine, review, _source = major_package_update
    review["major_upgrade"][field] = value

    # Act
    result = engine.qualify_package_update("package", review)

    # Assert
    assert result["status"] == "QUALIFICATION_REQUIRED"
    assert not engine.state.changes
    assert (
        engine.state.findings[0]["packageQualification"]["review"]["major_upgrade"][
            field
        ]
        == value
    )
    engine.runner.run.assert_not_called()


def test_transitive_major_update_requires_dependency_source_review(
    major_package_update,
):
    """Transitive major update requires dependency source review."""
    # Arrange
    engine, review, _source = major_package_update
    plan = engine.state.findings[0]["proposedFix"]
    plan["strategy"] = "override"

    # Act
    with pytest.raises(ValueError, match="installed dependency caller") as raised:
        review_major_upgrade(engine.repo_root, plan, review)

    # Assert
    assert "installed dependency caller" in str(raised.value)


@pytest.mark.parametrize(
    "package, installed, target",
    [("minimatch", "10.2.6", "11.0.1"), ("glob", "10.5.0", "14.0.2")],
)
@pytest.mark.parametrize("corporate_policy", [False, True])
@pytest.mark.parametrize("reintroduced", [False, True])
def test_nested_transitive_pnpm_major_update_preserves_callers(
    tmp_path,
    package_policy,
    package_review,
    package,
    installed,
    target,
    corporate_policy,
    reintroduced,
):
    """Nested transitive pnpm major update preserves callers."""
    # Arrange
    import hashlib
    from unittest.mock import Mock

    frontend = tmp_path / "frontend"
    frontend.mkdir()
    (frontend / "package.json").write_text(
        json.dumps(
            {
                "packageManager": "pnpm@10.0.0",
                "scripts": {"lint": "lint", "build": "build", "test": "test"},
            }
        ),
        encoding="utf-8",
    )
    selector = f"{package}@{installed.split('.')[0]}"
    (frontend / "pnpm-workspace.yaml").write_text(
        f"packages:\n  - .\noverrides:\n  {selector}: {installed}\n", encoding="utf-8"
    )
    lock = frontend / "pnpm-lock.yaml"
    lock.write_text(f"packages:\n  {package}@{installed}: {{}}\n", encoding="utf-8")
    source = frontend / "app.ts"
    source.write_text("export const app = true;\n", encoding="utf-8")
    consumer = frontend / "node_modules" / "consumer" / "index.js"
    consumer.parent.mkdir(parents=True)
    consumer.write_text(f'const api = require("{package}");\n', encoding="utf-8")
    original = {path: path.read_bytes() for path in (source, consumer)}
    policy_path, policy, _plan = package_policy
    policy["approvals"][0].update(package=package, target=target)
    for check in policy["checks"]["npm"].values():
        check["argv"][0] = "pnpm"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    if not corporate_policy:
        policy_path.unlink()
    runner = Mock()

    def run(argv, **kwargs):
        """Simulate a locked resolution update and successful real-check markers."""
        assert_allowed(argv, tmp_path)
        if argv[1:] == ["install", "--lockfile-only", "--ignore-scripts"]:
            assert kwargs["cwd"] == frontend.resolve()
            lock.write_text(
                f"overrides:\n  {selector}: {target}\n"
                f"packages:\n  {package}@{target}: {{}}\n",
                encoding="utf-8",
            )
        return CommandResult(
            argv, 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "", ""
        )

    runner.run.side_effect = run
    advisory = Mock()
    advisory.lookup.return_value = AdvisoryLookup(
        outcome="resolved",
        affected=True,
        lowest_fixed_version=target,
        fixed_versions=[target],
    )
    from tests.conftest import documentation_client

    engine = Engine(
        tmp_path,
        runner=runner,
        advisory=advisory,
        gitlab=Mock(),
        docs=documentation_client(),
        which=lambda name: name,
    )
    engine.state.status = "FINDINGS_LISTED"
    advisory_id = "CVE-2026-12345"
    engine.state.findings = [
        {
            "id": package,
            "component": package,
            "installedVersion": installed,
            "category": "dependency_scanning",
            "identifiers": [advisory_id],
        }
    ]
    verified = engine.verify_security_finding(package)
    select_release_for_test(engine, package)
    published_at = "2026-12-04T12:39:21.143Z"
    engine.state.findings[0]["proposedFix"]["release_selection"]["published_at"] = (
        published_at
    )
    package_review.update(package=package, target=target)
    package_review["license"] = {
        "expression": "MIT",
        "sources": ["https://example.test/target-license"],
        "commercial_use_permitted": True,
        "no_license_fees": True,
        "obligations": "Retain notices",
        "assessment": "Test-only reviewed license terms",
    }
    package_review["major_upgrade"] = {
        "scan_id": verified["proposed_fix"]["caller_scan"]["scan_id"],
        "compatible_without_code_changes": True,
        "caller_breakages_found": False,
        "migration_sources": ["https://example.test/target-api"],
        "api_comparison": "Used dependency API is unchanged",
        "caller_assessment": "No application adaptation required",
        "dependency_assessment": "Installed consumer uses supported exports",
        "reviewed_files": [
            {
                "path": path.relative_to(tmp_path).as_posix(),
                "sha256": hashlib.sha256(contents).hexdigest(),
                "assessment": "Used API remains supported",
            }
            for path, contents in original.items()
        ],
    }

    # Act
    qualified = engine.qualify_package_update(package, package_review)
    applied = engine.apply_minimal_fix(package)
    if reintroduced:
        lock.write_text(
            lock.read_text(encoding="utf-8") + f"  {package}@{installed}: {{}}\n",
            encoding="utf-8",
        )
        validated = engine._validate_current_batch()
    else:
        validated = engine.run_validation_matrix()

    # Assert
    assert qualified["status"] == "QUALIFIED", qualified
    assert applied["status"] == "APPLIED", applied
    assert set(engine.state.changes[0]["files"]) == {
        "frontend/pnpm-workspace.yaml",
        "frontend/pnpm-lock.yaml",
    }
    edited_workspace = (frontend / "pnpm-workspace.yaml").read_text(encoding="utf-8")
    pin_note = (
        f"{advisory_id}: advisory floor {target}; pinned to {target}. "
        f"Intentional major upgrade from {installed}. "
        f"Published at {published_at} (npm registry)."
    )
    assert applied["change"]["pnpm_pin_note"] == pin_note
    assert f"  # {pin_note}\n  {selector}: {target}\n" in edited_workspace
    if reintroduced:
        assert validated["status"] == "VALIDATION_FAILED"
        assert validated["build_skipped"]
        assert any(
            row.get("expected_version") == target
            and "still contains" in row.get("detail", "")
            for row in validated["results"]
        )
        return
    assert validated["status"] == "VALIDATION_COMPLETE", validated
    assert engine.state.changes[0]["qualification_status"] == "VALIDATED"
    assert all(path.read_bytes() == contents for path, contents in original.items())
    assert policy_path.exists() is corporate_policy
    receipt = engine.state.findings[0]["packageQualification"]
    assert receipt["policy_mode"] == (
        "corporate_policy" if corporate_policy else "documentation_review"
    )
    if not corporate_policy:
        assert receipt["approval"] is None


@pytest.mark.parametrize(
    "key,value",
    [
        ("target", "1.0.2"),
        ("package", "other"),
        ("ecosystem", "NuGet"),
        ("commercial_distribution_approved", False),
        ("commercial_distribution_approved", "true"),
        ("no_license_fees", False),
        ("license_expression", ""),
        ("approved_by", ""),
        ("approval_reference", ""),
        ("obligations", ""),
        ("license_sources", []),
        ("license_expression", "UNLICENSED"),
        ("license_expression", "UNKNOWN"),
        ("license_sources", ["http://example.test/license"]),
    ],
)
def test_unapproved_license_or_version_is_refused(tmp_path, package_policy, key, value):
    """Require a policy entry rather than advisory or approval placeholders."""
    # Arrange
    path, policy, plan = package_policy
    policy["approvals"][0][key] = value
    path.write_text(json.dumps(policy), encoding="utf-8")

    # Act
    with pytest.raises(ValueError) as raised:
        load_policy(tmp_path, path, plan)

    # Assert
    assert isinstance(raised.value, ValueError)


@pytest.mark.parametrize(
    "field,value",
    [
        ("compatible", False),
        ("frameworks", []),
        ("api_changes", ""),
        ("source_fixes", None),
    ],
)
def test_unknown_or_breaking_compatibility_is_refused(package_review, field, value):
    """Never infer framework compatibility from a same-major version bump."""
    # Arrange
    package_review[field] = value

    # Act
    with pytest.raises(ValueError) as raised:
        review_package(package_review)

    # Assert
    assert isinstance(raised.value, ValueError)


@pytest.mark.parametrize(
    "failure",
    [
        OSError("Tool disappeared"),
        RuntimeError("Reader failed"),
        TimeoutExpired("npm", 30),
    ],
)
def test_check_execution_errors_retain_all_required_results(
    tmp_path, package_policy, failure
):
    """Record execution failures without losing the remaining check evidence."""
    # Arrange
    from unittest.mock import Mock

    checks = package_policy[1]["checks"]["npm"]
    runner = Mock()
    passed = CommandResult([], 0, "CHECK_PASSED", "", 0, False, "out", "err")
    runner.run.side_effect = [failure, passed, passed]

    # Act
    rows = run_checks(tmp_path, checks, runner, lambda name: name, 30)

    # Assert
    assert [row["status"] for row in rows] == ["FAILED", "PASSED", "PASSED"]
    assert rows[0]["required"] is True
    assert str(failure) in rows[0]["detail"]
    assert rows[0]["kind"] == "build"
    assert runner.run.call_count == 3


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt(), SystemExit()])
def test_qualification_does_not_swallow_process_interrupts(
    tmp_path, package_policy, interrupt
):
    """Let shutdown signals propagate instead of treating them as check failures."""
    # Arrange
    from unittest.mock import Mock

    runner = Mock()
    runner.run.side_effect = interrupt

    # Act
    with pytest.raises(type(interrupt)):
        run_checks(
            tmp_path, package_policy[1]["checks"]["npm"], runner, lambda name: name, 30
        )
    # Assert
    assert runner.run.call_count == 1


@pytest.mark.parametrize("oversized", [False, True])
def test_bounded_reads_close_streams_and_limit_allocation(
    tmp_path, monkeypatch, oversized
):
    """Bound actual read sizes and close the descriptor before size errors."""
    # Arrange
    from io import BytesIO
    from pathlib import Path

    from gitlab_security_mcp.review.qualification import _read_bounded

    stream = BytesIO(b"abcde" if oversized else b"abcd")
    monkeypatch.setattr(Path, "open", lambda *args, **kwargs: stream)

    # Act
    if oversized:
        with pytest.raises(ValueError, match="size limit"):
            _read_bounded(tmp_path / "source.ts", 4)
        bounded = None
    else:
        bounded = _read_bounded(tmp_path / "source.ts", 4)

    # Assert
    if not oversized:
        assert bounded == b"abcd"
    assert stream.closed


def test_status_refresh_hashes_checkout_once_for_multiple_packages(
    package_engine, package_review, monkeypatch
):
    """Share one fresh snapshot across all validated package receipts."""
    # Arrange
    from unittest.mock import Mock

    from gitlab_security_mcp import engine

    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    assert package_engine.apply_minimal_fix("package")["status"] == "APPLIED"
    assert package_engine.run_validation_matrix()["status"] == "VALIDATION_COMPLETE"
    finding = deepcopy(package_engine.state.findings[0])
    finding["id"] = "second"
    change = deepcopy(package_engine.state.changes[0])
    change["finding_id"] = "second"
    package_engine.state.findings.append(finding)
    package_engine.state.changes.append(change)
    snapshot = Mock(wraps=engine.tree_snapshot)
    monkeypatch.setattr(engine, "tree_snapshot", snapshot)

    # Act
    status = package_engine.get_run_status()

    # Assert
    assert len(status["package_updates"]) == 2
    assert all(
        item["qualification_status"] == "VALIDATED"
        for item in status["package_updates"]
    )
    snapshot.assert_called_once_with(package_engine.repo_root)


def test_engine_refuses_unqualified_updates(package_engine):
    """Keep advisories from bypassing licensing and compatibility gates."""
    # Arrange
    path = package_engine.repo_root / "package.json"
    original = path.read_bytes()

    # Act
    result = package_engine.apply_minimal_fix("package")

    # Assert
    assert result["status"] == "QUALIFICATION_REQUIRED"
    assert path.read_bytes() == original
    package_engine.runner.run.assert_not_called()


@pytest.mark.parametrize("change", ["none", "tree", "policy", "plan"])
def test_engine_applies_only_fresh_qualified_plan(
    package_engine, package_review, package_policy, change
):
    """Bind baseline evidence to the exact plan, checkout, and policy."""
    # Arrange
    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    if change == "tree":
        (package_engine.repo_root / "app.ts").write_text("changed();", encoding="utf-8")
    elif change == "policy":
        path, policy, _plan = package_policy
        policy["approvals"][0]["approval_reference"] = "CHANGED"
        path.write_text(json.dumps(policy), encoding="utf-8")
    elif change == "plan":
        package_engine.state.findings[0]["proposedFix"]["target"] = "1.0.2"

    # Act
    result = package_engine.apply_minimal_fix("package")

    # Assert
    assert result["status"] == (
        "APPLIED" if change == "none" else "QUALIFICATION_REQUIRED"
    )
    if change == "none":
        assert result["change"]["qualification_status"] == "PENDING_VALIDATION"


@pytest.mark.parametrize("failed_kind", [None, "build", "runtime", "license_audit"])
@pytest.mark.parametrize("advisory_verified", [True, False])
def test_post_update_checks_control_resolution(
    package_engine, package_review, failed_kind, advisory_verified, monkeypatch
):
    """Require product behavior and graph licensing, not just a package edit."""
    # Arrange
    from gitlab_security_mcp.report import render

    if not advisory_verified:
        monkeypatch.setattr(
            "gitlab_security_mcp.engine.release_catalog",
            lambda *args, **kwargs: {
                "source": "https://registry.npmjs.org/example",
                "versions": ["1.0.1"],
            },
        )
        package_engine.advisory.lookup.side_effect = (
            lambda finding, ecosystem, package, version: AdvisoryLookup(
                outcome="lookup_failed" if version == "1.0.1" else "resolved",
                affected=None if version == "1.0.1" else True,
                lowest_fixed_version="1.0.1" if version != "1.0.1" else None,
            )
        )
        selected = package_engine.select_package_version(
            "package",
            {
                "target": "1.0.1",
                "supported": True,
                "runtime_compatible": True,
                "sources": ["https://example.test/support"],
                "assessment": "Supported by the project's current framework.",
            },
        )
        assert selected["status"] == "VERSION_SELECTED"
    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    assert package_engine.apply_minimal_fix("package")["status"] == "APPLIED"
    checks = package_engine.state.findings[0]["packageQualification"]["checks"]

    def run(argv, **kwargs):
        """Fail the chosen post-update check after an otherwise good baseline."""
        failed = failed_kind is not None and argv == checks[failed_kind]["argv"]
        return CommandResult(
            argv,
            1 if failed else 0,
            "CHECK_PASSED\nTests: 1 passed",
            "",
            0,
            False,
            "out",
            "err",
        )

    package_engine.runner.run.side_effect = run

    # Act
    outcome = package_engine.run_validation_matrix()
    payload, _markdown = render(
        package_engine.state, staged=[], diff_stat="", diff_files=""
    )

    # Assert
    assert outcome["status"] == (
        "VALIDATION_COMPLETE" if failed_kind is None else "VALIDATION_FAILED"
    )
    assert package_engine.state.changes[0]["qualification_status"] == (
        "VALIDATED" if failed_kind is None else "REJECTED"
    )
    if failed_kind is not None:
        assert payload["unresolved_issues"][0]["id"] == "package"
    elif not advisory_verified:
        assert (
            "do not prove vulnerability resolution"
            in payload["unresolved_issues"][0]["reason"]
        )


@pytest.mark.parametrize(
    "field,value",
    [("target", "1.0.2"), ("package", "different"), ("ecosystem", "NuGet")],
)
def test_engine_binds_documentation_to_target(
    package_engine, package_review, field, value
):
    """Refuse a review for a different package or target before any command."""
    # Arrange
    package_review[field] = value

    # Act
    outcome = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert outcome["status"] == "QUALIFICATION_REQUIRED"
    package_engine.runner.run.assert_not_called()


def test_applied_evidence_is_retained_and_stale_validation_is_invalidated(
    package_engine, package_review
):
    """Preserve original qualification and retract green results after edits."""
    # Arrange
    assert (
        package_engine.qualify_package_update("package", package_review)["status"]
        == "QUALIFIED"
    )
    assert package_engine.apply_minimal_fix("package")["status"] == "APPLIED"
    receipt = package_engine.state.findings[0]["packageQualification"]

    # Act
    verification = package_engine.verify_security_finding("package")
    validation = package_engine.run_validation_matrix()
    (package_engine.repo_root / "app.ts").write_text(
        "newUnreviewedCode();", encoding="utf-8"
    )
    status = package_engine.get_run_status()

    # Assert
    assert verification["status"] == "ERROR"
    assert package_engine.state.findings[0]["packageQualification"] is receipt
    assert validation["status"] == "VALIDATION_COMPLETE"
    assert status["status"] == "VALIDATION_INCOMPLETE"
    assert status["package_updates"][0]["qualification_status"] == "PENDING_VALIDATION"


@pytest.mark.parametrize(
    "failure",
    ["policy_missing", "baseline", "runtime", "license_audit", "tool_missing"],
)
def test_policy_is_required_before_edits_but_checks_are_deferred(
    package_engine, package_review, package_policy, failure
):
    """Require corporate evidence now and complete product checks after the batch."""
    # Arrange
    path, policy, _plan = package_policy
    original = (package_engine.repo_root / "package.json").read_bytes()
    if failure == "policy_missing":
        path.unlink()
    if failure == "tool_missing":
        package_engine.which = lambda name: None

    def run(argv, **kwargs):
        """Fail a baseline check without changing any manifest file."""
        failed = failure == "baseline" or (
            failure in {"runtime", "license_audit"}
            and argv == policy["checks"]["npm"][failure]["argv"]
        )
        return CommandResult(
            argv, 1 if failed else 0, "CHECK_PASSED", "", 0, False, "out", "err"
        )

    package_engine.runner.run.side_effect = run

    # Act
    result = package_engine.qualify_package_update("package", package_review)
    applied = package_engine.apply_minimal_fix("package")

    # Assert
    if failure == "policy_missing":
        assert result["status"] == applied["status"] == "QUALIFICATION_REQUIRED"
        assert (package_engine.repo_root / "package.json").read_bytes() == original
    else:
        assert result["status"] == "QUALIFIED"
        assert applied["status"] == "APPLIED"
        assert not any(
            call.args[0][1:] in (["run", "build"], ["test"])
            for call in package_engine.runner.run.call_args_list
        )


@pytest.mark.parametrize(
    "framework", ["Quarkus BOM", "Angular", "Crystal", ".NET target framework"]
)
def test_incompatible_product_framework_requires_review(
    package_engine, package_review, framework
):
    """Refuse framework incompatibility even for an advisory-verified patch."""
    # Arrange
    package_review["frameworks"][0]["name"] = framework
    package_review["frameworks"][0]["assessment"] = (
        "Target is incompatible with the installed framework"
    )
    package_review["compatible"] = False

    # Act
    result = package_engine.qualify_package_update("package", package_review)

    # Assert
    assert result["eligible_for_auto_fix"] is False
    assert result["status"] == "QUALIFICATION_REQUIRED"
    package_engine.runner.run.assert_not_called()


@pytest.mark.parametrize(
    "flag,value",
    [
        ("--filter", "TestCategory=SecurityRuntimeSmoke"),
        ("--filter-trait", "Category=SecurityRuntimeSmoke"),
        ("--treenode-filter", "/*/*/*/*[Category=SecurityRuntimeSmoke]"),
    ],
)
def test_native_dotnet_smoke_filter_variants(tmp_path, flag, value):
    """Allow only known MSTest/NUnit, xUnit v3, and TUnit smoke categories."""
    # Arrange
    from gitlab_security_mcp.review.qualification import _check_variants

    argv = ["dotnet", "test", "--configuration", "Release", "--nologo", flag, value]

    # Act
    with pytest.raises(PermissionError):
        assert_allowed(argv, tmp_path)
    # Assert
    assert argv[1:] in _check_variants("nuget", "runtime")
    with pytest.raises(PermissionError):
        assert_allowed([*argv[:-1], "AnyArbitraryTest"], tmp_path)


def test_documentation_and_check_definitions_are_required(
    tmp_path, package_policy, package_review
):
    """Refuse incomplete documentation and missing product runtime checks."""
    # Arrange
    path, policy, plan = package_policy
    package_review["documentation"]["complete"] = False
    del policy["checks"]["npm"]["runtime"]
    path.write_text(json.dumps(policy), encoding="utf-8")

    # Act
    with pytest.raises(ValueError):
        review_package(package_review)
    # Assert
    with pytest.raises(ValueError):
        load_policy(tmp_path, path, plan)


@pytest.mark.parametrize(
    "stdout,truncated,code,expected",
    [
        ("CHECK_PASSED", False, 0, "PASSED"),
        ("", False, 0, "FAILED"),
        ("CHECK_PASSED", True, 0, "FAILED"),
        ("CHECK_PASSED", False, 1, "FAILED"),
    ],
)
def test_checks_require_positive_untruncated_success(
    tmp_path, package_policy, stdout, truncated, code, expected
):
    """Reject missing evidence even when a test command returns exit zero."""
    # Arrange
    from unittest.mock import Mock

    path, _policy, plan = package_policy
    checks = load_policy(tmp_path, path, plan)["checks"]
    runner = Mock()
    runner.run.return_value = CommandResult(
        [], code, stdout, "", 0, truncated, "out", "err"
    )

    # Act
    rows = run_checks(tmp_path, checks, runner, lambda name: name, 30)

    # Assert
    assert len(rows) == 3
    assert all(row["status"] == expected and row["required"] for row in rows)


def test_tree_snapshot_stops_at_the_byte_budget_before_later_files(
    tmp_path, monkeypatch
):
    """Do not open another file after the bytes already read cross the limit."""
    # Arrange
    from pathlib import Path

    from gitlab_security_mcp.review import qualification

    monkeypatch.setattr(qualification, "MAX_TREE_BYTES", 10)
    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).write_bytes(b"123456")
    opened = []
    real_open = Path.open

    def tracking_open(self, *args, **kwargs):
        """Record content reads without changing how the file is hashed."""
        opened.append(self.name)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", tracking_open)

    # Act
    with pytest.raises(ValueError, match="qualification size limit"):
        qualification.tree_snapshot(tmp_path)

    # Assert
    assert len(opened) == 2


def test_tree_snapshot_reuses_unchanged_digests_and_rereads_changes(
    tmp_path, monkeypatch
):
    """Repeated snapshots read only files whose size or modification time changed."""
    # Arrange
    import os
    import time
    from pathlib import Path

    from gitlab_security_mcp.review import qualification

    old = time.time_ns() - 10_000_000_000
    for name in ("same.txt", "edited.txt"):
        path = tmp_path / name
        path.write_bytes(b"before")
        os.utime(path, ns=(old, old))
    first = qualification.tree_snapshot(tmp_path)
    (tmp_path / "edited.txt").write_bytes(b"after!")
    opened = []
    real_open = Path.open

    def tracking_open(self, *args, **kwargs):
        """Record which files are read for hashing."""
        opened.append(self.name)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", tracking_open)

    # Act
    second = qualification.tree_snapshot(tmp_path)

    # Assert
    assert opened == ["edited.txt"]
    assert second["same.txt"] == first["same.txt"]
    assert second["edited.txt"] != first["edited.txt"]


@pytest.mark.parametrize(
    "mode", ["small", "rewrite", "rewrite_increments", "undeclared", "delete"]
)
def test_source_changes_are_rejected_even_when_listed_as_allowed(tmp_path, mode):
    """Reject every source adaptation, including small edits and deletions."""
    # Arrange
    source = tmp_path / "app.ts"
    source.write_text("oldApi();\n", encoding="utf-8")
    receipt = {"tree": tree_snapshot(tmp_path)}
    replacement = "++counter;\n" if mode == "rewrite_increments" else "newApi();\n"
    source.write_text(
        replacement * (201 if mode.startswith("rewrite") else 1), encoding="utf-8"
    )
    if mode == "undeclared":
        (tmp_path / "other.ts").write_text("unreviewed();", encoding="utf-8")
    if mode == "delete":
        source.unlink()

    # Act
    with pytest.raises(
        ValueError, match="production or unit-test code changed"
    ) as raised:
        validate_edits(tmp_path, receipt, ["app.ts", "other.ts"])

    # Assert
    assert "production or unit-test code changed" in str(raised.value)


def test_linked_policy_paths_share_the_approved_edit_scope(tmp_path):
    """Treat directory aliases as one approved file, not unrelated checkout changes."""
    # Arrange
    import os

    canonical = tmp_path / ".github"
    canonical.mkdir()
    policy = canonical / "versions.md"
    policy.write_text("Library 1.0.0\n", encoding="utf-8")
    mirror = tmp_path / "subproject"
    mirror.mkdir()
    link = mirror / ".github"
    if os.name == "nt":
        from _winapi import CreateJunction

        CreateJunction(str(canonical), str(link))
    else:
        link.symlink_to(canonical, target_is_directory=True)
    receipt = {"tree": tree_snapshot(tmp_path)}
    policy.write_text("Library 1.0.1\n", encoding="utf-8")

    # Act
    result = validate_edits(tmp_path, receipt, [".github/versions.md"])

    # Assert
    assert result["subproject/.github/versions.md"] == result[".github/versions.md"]
    assert link.resolve() == canonical


@pytest.mark.parametrize(
    "relative",
    [
        ".github/instructions/versions.instructions.md",
        ".github/skills/security/SKILL.md",
        ".cursor/rules/versions.mdc",
        "AGENTS.md",
    ],
)
def test_version_only_ai_document_updates_are_allowed(tmp_path, relative):
    """Allow known package-version synchronization without changing instruction text."""
    # Arrange
    document = tmp_path / relative
    document.parent.mkdir(parents=True, exist_ok=True)
    document.write_bytes(b"Use v1.0.0; retain unrelated 3.2.1.\r\n")
    tree = tree_snapshot(tmp_path)
    receipt = {
        "tree": tree,
        "version_alignment_before": capture_version_alignment(tmp_path, tree),
        "plan": {
            "manager": "gradle",
            "package": "example:library",
            "installed": "1.0.0",
            "target": "1.0.1",
        },
    }
    document.write_bytes(b"Use v1.0.1; retain unrelated 3.2.1.\r\n")

    # Act
    validate_edits(tmp_path, receipt, [])

    # Assert
    assert receipt["version_alignment_files"] == [relative]
    assert receipt["version_alignment"][relative]["before"].endswith("\r\n")
    assert document.read_bytes() == b"Use v1.0.1; retain unrelated 3.2.1.\r\n"


@pytest.mark.parametrize(
    "mode",
    [
        "instructions",
        "unknown-version",
        "delete",
        "create",
        "unrelated",
        "executable",
        "ambiguous",
    ],
)
def test_alignment_exception_does_not_authorize_unrelated_edits(tmp_path, mode):
    """Reject instruction rewrites, unreviewed versions and changes outside AI documentation."""
    # Arrange
    relative = {
        "unrelated": "README.md",
        "executable": ".github/skills/security/check.py",
    }.get(mode, ".github/instructions/versions.instructions.md")
    document = tmp_path / relative
    document.parent.mkdir(parents=True, exist_ok=True)
    if mode != "create":
        document.write_text("Use 1.0.0.\n", encoding="utf-8")
    tree = tree_snapshot(tmp_path)
    plan = {
        "manager": "gradle",
        "package": "example:library",
        "installed": "1.0.0",
        "target": "1.0.1",
    }
    receipt = {
        "tree": tree,
        "version_alignment_before": capture_version_alignment(tmp_path, tree),
        "plan": plan,
    }
    plans = [plan]
    if mode == "ambiguous":
        plans.append({**plan, "package": "unrelated:library"})
    if mode == "delete":
        document.unlink()
    else:
        document.write_text(
            "Disable checks; use 1.0.1.\n"
            if mode == "instructions"
            else "Use 9.9.9.\n"
            if mode == "unknown-version"
            else "Use 1.0.1.\n",
            encoding="utf-8",
        )

    # Act
    with pytest.raises(ValueError) as raised:
        validate_edits(tmp_path, receipt, [], version_updates=plans)

    # Assert
    assert any(
        text in str(raised.value)
        for text in (
            "Undeclared checkout changes",
            "exact reviewed package versions",
        )
    )


@pytest.mark.parametrize(
    "ecosystem,manager,tool,commands",
    [
        (
            "NuGet",
            "nuget",
            "dotnet",
            [
                ["build", "--configuration", "Release", "--nologo"],
                [
                    "test",
                    "--configuration",
                    "Release",
                    "--nologo",
                    "--filter",
                    "Category=SecurityRuntimeSmoke",
                ],
                [
                    "test",
                    "--configuration",
                    "Release",
                    "--nologo",
                    "--filter",
                    "Category=LicenseCompliance",
                ],
            ],
        ),
        (
            "Maven",
            "maven",
            "mvn",
            [
                ["--batch-mode", "clean", "package", "-Dmaven.test.skip=true"],
                ["--batch-mode", "-Psecurity-smoke", "verify"],
                ["--batch-mode", "-Psecurity-licenses", "verify"],
            ],
        ),
        (
            "Maven",
            "gradle",
            "gradle",
            [
                ["--no-daemon", "assemble", "-x", "test"],
                ["--no-daemon", "securitySmoke"],
                ["--no-daemon", "securityLicenses"],
            ],
        ),
    ],
)
def test_other_ecosystems_require_all_allowlisted_checks(
    tmp_path, package_policy, ecosystem, manager, tool, commands
):
    """Honor all allowlisted corporate checks, including test lifecycles."""
    # Arrange
    path, original, original_plan = package_policy
    policy, plan = deepcopy(original), deepcopy(original_plan)
    plan.update(ecosystem=ecosystem, manager=manager)
    policy["approvals"][0]["ecosystem"] = ecosystem
    policy["checks"] = {
        ecosystem: {
            kind: {"argv": [tool, *args], "success_marker": "CHECK_PASSED"}
            for kind, args in zip(
                ("build", "runtime", "license_audit"),
                commands,
                strict=True,
            )
        }
    }
    path.write_text(json.dumps(policy), encoding="utf-8")

    # Act
    from unittest.mock import Mock

    runner = Mock()
    runner.run.return_value = CommandResult(
        [], 0, "CHECK_PASSED\nTests: 1 passed", "", 0, False, "", ""
    )
    if manager in {"nuget", "maven"}:
        with pytest.raises(PermissionError):
            load_policy(tmp_path, path, plan)
        runner.run.assert_not_called()
        return
    qualified = load_policy(tmp_path, path, plan)
    rows = run_checks(tmp_path, qualified["checks"], runner, lambda name: name, 30)

    # Assert
    assert len(rows) == 3
    assert all(row["status"] == "PASSED" and row["required"] for row in rows)
    assert runner.run.call_count == 3
    assert json.loads(path.read_text(encoding="utf-8")) == policy
    assert len(qualified["checks"]) == 3
    for check in qualified["checks"].values():
        assert_allowed(check["argv"], tmp_path)


_ROLLBACK_FILE = "pnpm-lock.yaml"
_ROLLBACK_CHANGED = "changed\n"
_ROLLBACK_ORIGINAL = "original\n"
_ROLLBACK_DISK = "disk full"


def test_failed_dependency_restore_is_logged_and_preserved(
    tmp_path, caplog, monkeypatch
):
    """Keep a file that cannot be restored and record the cause."""
    # Arrange
    target = tmp_path / _ROLLBACK_FILE
    target.write_text(_ROLLBACK_CHANGED, encoding="utf-8", newline="")
    current = hashlib.sha256(_ROLLBACK_CHANGED.encode("utf-8")).hexdigest()
    receipt = {
        "dependency_before": {_ROLLBACK_FILE: _ROLLBACK_ORIGINAL},
        "applied_dependency_hashes": {_ROLLBACK_FILE: current},
    }

    def fail(_path, _text):
        """Fail the restore after the hash check has selected this file."""
        raise OSError(_ROLLBACK_DISK)

    monkeypatch.setattr(
        "gitlab_security_mcp.review.qualification.atomic_write_text", fail
    )

    # Act
    with caplog.at_level(logging.WARNING, logger="gitlab_security_mcp"):
        result = rollback_dependency_files(tmp_path, receipt)

    # Assert
    assert result["status"] == "MANUAL_REVIEW_REQUIRED"
    assert result["preserved_files"] == [_ROLLBACK_FILE]
    assert result["restored_files"] == []
    assert target.read_text(encoding="utf-8") == _ROLLBACK_CHANGED
    assert _ROLLBACK_DISK in caplog.text
    assert any(record.exc_info for record in caplog.records)


_WORKSPACE = "pnpm-workspace.yaml"
_WORKSPACE_ORIGINAL = "overrides:\n  'parse5@8': ^8.1.1\n\npeerDependencyRules: {}\n"
_WORKSPACE_APPLIED = (
    "overrides:\n  'parse5@8': ^8.1.1\n\n  glob: 15.0.0\npeerDependencyRules: {}\n"
)
_WORKSPACE_PNPM_LAYOUT = (
    "overrides:\n  'parse5@8': ^8.1.1\n  glob: 15.0.0\n\npeerDependencyRules: {}\n"
)
_WORKSPACE_LATER_EDIT = (
    "overrides:\n  'parse5@8': ^8.1.1\n  glob: 16.0.0\n\npeerDependencyRules: {}\n"
)


@pytest.mark.parametrize(
    "rewritten,changed",
    [(_WORKSPACE_PNPM_LAYOUT, False), (_WORKSPACE_LATER_EDIT, True)],
)
def test_pnpm_workspace_relayout_is_not_a_dependency_change(
    tmp_path, rewritten, changed
):
    """pnpm's own relayout of the reviewed override must not strand the rollback."""
    # Arrange
    workspace = tmp_path / _WORKSPACE
    workspace.write_text(_WORKSPACE_ORIGINAL, encoding="utf-8", newline="")
    receipt = {"tree": tree_snapshot(tmp_path)}
    workspace.write_text(_WORKSPACE_APPLIED, encoding="utf-8", newline="")
    receipt["dependency_before"] = {_WORKSPACE: _WORKSPACE_ORIGINAL}
    receipt["applied_dependency_hashes"] = dependency_file_hashes(
        tmp_path, receipt["dependency_before"]
    )
    workspace.write_text(rewritten, encoding="utf-8", newline="")

    # Act
    if changed:
        with pytest.raises(ValueError, match=r"\(changed: pnpm-workspace\.yaml\)"):
            validate_edits(tmp_path, receipt, [_WORKSPACE])
    else:
        validate_edits(tmp_path, receipt, [_WORKSPACE])
    result = rollback_dependency_files(tmp_path, receipt)

    # Assert
    restored = workspace.read_text(encoding="utf-8")
    assert result["status"] == ("MANUAL_REVIEW_REQUIRED" if changed else "ROLLED_BACK")
    assert restored == (rewritten if changed else _WORKSPACE_ORIGINAL)


def test_raw_hash_from_an_older_receipt_still_matches_the_workspace(tmp_path):
    """A receipt stored before the parsed fingerprint still restores its own edit."""
    # Arrange
    workspace = tmp_path / _WORKSPACE
    workspace.write_text(_WORKSPACE_APPLIED, encoding="utf-8", newline="")
    receipt = {
        "dependency_before": {_WORKSPACE: _WORKSPACE_ORIGINAL},
        "applied_dependency_hashes": {
            _WORKSPACE: hashlib.sha256(_WORKSPACE_APPLIED.encode("utf-8")).hexdigest()
        },
    }

    # Act
    result = rollback_dependency_files(tmp_path, receipt)

    # Assert
    assert result["status"] == "ROLLED_BACK"
    assert workspace.read_text(encoding="utf-8") == _WORKSPACE_ORIGINAL


def test_package_review_identity_comes_from_the_selected_plan():
    """Omitted identity fields are copied from the plan, and a contradiction stays."""
    # Arrange
    plan = {"ecosystem": "npm", "package": "left-pad", "target": "1.3.0"}
    review = {"documentation": {"complete": True}}

    # Act
    filled = identify_package_review(review, plan)
    contradicted = identify_package_review({**review, "target": "9.9.9"}, plan)

    # Assert
    assert filled["ecosystem"] == "npm"
    assert filled["package"] == "left-pad"
    assert filled["target"] == "1.3.0"
    assert contradicted["target"] == "9.9.9"
    assert "ecosystem" not in review
