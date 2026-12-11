"""Checkout prechecks, the second pull of main, and security-branch creation.

Each function reads checkout globals from the engine module so a patch of that global still applies. The engine method holds the lock.
"""

from __future__ import annotations

from socket import SOCK_STREAM, gaierror

from gitlab_security_mcp.git_ops import branch_name_for
from gitlab_security_mcp.gitlab.artifacts import review_security_artifacts
from gitlab_security_mcp.util import GIT_OPERATION_FAILURES, redact_log_text

_GITLAB_SSO_REQUIRED = "cannot find valid sso session"
_GITLAB_SSO_REASON = "GitLab rejected the pull because it requires a fresh SSO sign-in."
_GITLAB_SSO_ACTION = (
    "Sign in through your GitLab group's SSO page, then rerun the workflow."
)
_PULL_OUTPUT_TAIL_CHARS = 500


def _check_corporate_dns(self, failure_status: str) -> dict | None:
    """Stop in memory if corporate DNS is unavailable, without changing files."""
    from gitlab_security_mcp import engine as engine_module

    self._progress(None, engine_module._PROGRESS_CHECKING_CORPORATE_DNS)
    try:
        if not engine_module.getaddrinfo(
            engine_module._CORPORATE_HOST,
            engine_module._HTTPS_PORT,
            type=SOCK_STREAM,
        ):
            raise gaierror(engine_module._RAISE_NO_DNS_ADDRESSES_RETURNED)
    except OSError as exc:
        engine_module.logger.warning(
            engine_module._LOG_CORPORATE_DNS_FAILED, exc, exc_info=True
        )
        reason = engine_module._CORPORATE_DNS_REASON
        self._progress(None, reason)
        self.state.status = failure_status
        self.state.stop_stage = "corporate_dns"
        return {
            "status": failure_status,
            "reason": reason,
            "error": str(exc),
            "action": engine_module._CORPORATE_DNS_ACTION,
            "hostname": engine_module._CORPORATE_HOST,
        }
    return None


def run_prechecks(self) -> dict:
    """Require DNS and a clean main/today branch before a guarded fresh start."""
    from gitlab_security_mcp import engine as engine_module

    if (self.state.fix_selection.get("package_execution") or {}).get("status") in {
        "QUEUED",
        "RUNNING",
    }:
        return {
            "status": "REMEDIATION_RUNNING",
            "reason": "Wait for the server-owned approved package batch before starting another run.",
            "no_changes_attempted": True,
        }
    dns_failure = self._check_corporate_dns("PRECHECK_FAILED")
    if dns_failure is not None:
        return {**dns_failure, "no_changes_attempted": True}
    try:
        self.git.ensure_work_tree()
    except GIT_OPERATION_FAILURES as exc:
        engine_module.logger.warning(
            engine_module._LOG_WORK_TREE_FAILED, exc, exc_info=True
        )
        self.state.status = "PRECHECK_FAILED"
        self.state.stop_stage = "precheck"
        return {
            "status": "PRECHECK_FAILED",
            "error": str(exc),
            "repo_root": str(self.repo_root),
            "server_cwd": engine_module.os.getcwd(),
            "reason": "Git could not verify the configured application checkout. "
            "Check that Git is installed and REPO_ROOT points to the Git checkout, "
            "not the MCP installation or a literal ${workspaceFolder}.",
            "action": "Call run_prechecks(repo_root=<absolute application checkout path>) "
            "or update REPO_ROOT and restart the MCP server.",
            "no_changes_attempted": True,
        }
    try:
        branch = self.git.current_branch()
        run_day = self.today
        name = branch_name_for(run_day)
        if branch not in {"main", name}:
            return self._stop(
                "PRECHECK_FAILED",
                "precheck",
                {
                    "status": "PRECHECK_FAILED",
                    "reason": f"Not on main or today's security branch (current: {branch or 'detached'}). Switch to main first.",
                    "no_changes_attempted": True,
                },
            )
        self._origin_branch_check = None
        exists = branch == name or self.git.branch_exists_locally(name)
        if not exists:
            exists = self.git.branch_exists_on_origin(name)
            self._origin_branch_check = (name, exists, engine_module.monotonic())
        self._reuse_branch_name = name if exists else None
        if exists:
            review = review_security_artifacts(self.repo_root)
            if not review["filesystem_safe"]:
                return self._security_log_failure("PRECHECK_FAILED", review)
        in_progress = self.git.in_progress_operation()
        if in_progress:
            return self._stop(
                "PRECHECK_FAILED",
                "precheck",
                {
                    "status": "PRECHECK_FAILED",
                    "reason": f"A git {in_progress} operation is in progress.",
                    "no_changes_attempted": True,
                },
            )
        dirty = self.git.dirty_lines()
        if dirty:
            return self._stop(
                "PRECHECK_FAILED",
                "precheck",
                {
                    "status": "PRECHECK_FAILED",
                    "reason": "Working tree not clean.",
                    "dirty_paths": dirty,
                    "no_changes_attempted": True,
                },
            )
    except GIT_OPERATION_FAILURES as exc:
        engine_module.logger.exception(engine_module._LOG_PRECHECK_FAILED)
        return self._stop(
            "PRECHECK_FAILED",
            "precheck",
            {
                "status": "PRECHECK_FAILED",
                "error": str(exc),
                "no_changes_attempted": True,
            },
        )
    self.state = engine_module.RunState()
    self._source_documentation_key = object()
    self._fix_selection_snapshot = None
    self.state.status = "PRECHECK_PASSED"
    self._run_day = run_day
    self.state.stop_stage = None
    self._remember()
    return {
        "status": "PRECHECK_PASSED",
        "repo_root": str(self.repo_root),
        "branch": branch,
        "reuse_branch": self._reuse_branch_name,
        "clean": True,
    }


def pull_main_twice(self) -> dict:
    """Fast-forward main twice, then clean/install pnpm before security checks."""
    from gitlab_security_mcp import engine as engine_module
    from gitlab_security_mcp import workflow as workflow_module

    if self.state.status != workflow_module._STATUS_PRECHECK_PASSED:
        reason = workflow_module._REASON_PRECHECK_NOT_PASSED
        result = {"status": "PULL_FAILED", "reason": reason}
        next_tool = workflow_module.refusal_next_tool(self.state.status, reason)
        if next_tool is not None:
            result["next_tool"] = next_tool
        return result
    if self._run_day is not None and self._run_day != self.today:
        return self._stop(
            "PULL_FAILED",
            "run_date",
            {
                "status": "PULL_FAILED",
                "reason": "The local date changed after prechecks. Rerun run_prechecks before selecting a security branch.",
            },
        )
    if self._reuse_branch_name and self.git.current_branch() == self._reuse_branch_name:
        if self.git.dirty_lines() or self.git.in_progress_operation():
            return self._stop(
                "PULL_FAILED",
                "pull_clean",
                {
                    "status": "PULL_FAILED",
                    "reason": "Working tree or Git operation changed after prechecks; no branch switch was attempted.",
                },
            )
        try:
            self.git.run(["checkout", "main"])
        except (OSError, RuntimeError) as exc:
            engine_module.logger.warning(
                engine_module._LOG_PULL_CHECKOUT_FAILED, exc, exc_info=True
            )
            return self._stop(
                "PULL_FAILED",
                "pull_main",
                {"status": "PULL_FAILED", "error": str(exc)},
            )
    results = []
    end = None
    for number in (1, 2):
        dns_failure = self._check_corporate_dns("PULL_FAILED")
        if dns_failure is not None:
            return {**dns_failure, "results": results}
        try:
            if self.git.current_branch() != "main":
                return self._stop(
                    "PULL_FAILED",
                    f"pull_{number}",
                    {
                        "status": "PULL_FAILED",
                        "reason": "Branch changed away from main before the pull finished.",
                    },
                )
            # The second pull starts where the first ended; nothing ran between.
            start = end or self.git.head()
            result = self.git.run(["pull", "--ff-only"], check=False)
            end = self.git.head()
            results.append(
                {
                    "pull": number,
                    "exit_code": result.exit_code,
                    "stdout": redact_log_text(result.stdout)[-_PULL_OUTPUT_TAIL_CHARS:],
                    "stderr": redact_log_text(result.stderr)[-_PULL_OUTPUT_TAIL_CHARS:],
                    "start_head": start,
                    "end_head": end,
                }
            )
            if result.exit_code != 0:
                recovery = (
                    {"reason": _GITLAB_SSO_REASON, "action": _GITLAB_SSO_ACTION}
                    if _GITLAB_SSO_REQUIRED in result.stderr.lower()
                    else {}
                )
                return self._stop(
                    "PULL_FAILED",
                    f"pull_{number}",
                    {
                        "status": "PULL_FAILED",
                        "failed_pull": number,
                        "results": results,
                        **recovery,
                    },
                )
        except GIT_OPERATION_FAILURES as exc:
            engine_module.logger.warning(
                engine_module._LOG_PULL_FAILED, number, exc, exc_info=True
            )
            return self._stop(
                "PULL_FAILED",
                f"pull_{number}",
                {
                    "status": "PULL_FAILED",
                    "failed_pull": number,
                    "error": str(exc),
                    "results": results,
                },
            )
    dirty = self.git.dirty_lines()
    if dirty:
        return self._stop(
            "PULL_FAILED",
            "pull_clean",
            {
                "status": "PULL_FAILED",
                "reason": "Working tree dirty after pulls.",
                "dirty_paths": dirty,
                "results": results,
            },
        )
    self.state.pulls = results
    self._drop_snapshot()
    dns_failure = self._check_corporate_dns("PREPARATION_FAILED")
    if dns_failure is not None:
        return {**dns_failure, "results": results}
    try:
        preparation = [] if self._reuse_branch_name else self._prepare_pnpm()
    except (OSError, ValueError, RuntimeError) as exc:
        engine_module.logger.warning(
            engine_module._LOG_PNPM_PREPARATION_FAILED, exc, exc_info=True
        )
        self._drop_snapshot()
        return self._stop(
            "PREPARATION_FAILED",
            "pnpm_preparation",
            {
                "status": "PREPARATION_FAILED",
                "reason": str(exc),
                "results": results,
            },
        )
    self._drop_snapshot()
    if preparation and preparation[-1]["exit_code"] != 0:
        return self._stop(
            "PREPARATION_FAILED",
            "pnpm_preparation",
            {
                "status": "PREPARATION_FAILED",
                "reason": "pnpm preparation failed; security checks were not started.",
                "failed_command": preparation[-1]["argv"],
                "results": results,
                "preparation": preparation,
            },
        )
    self.state.status = "PULLS_SUCCEEDED"
    self._remember()
    return {
        "status": "PULLS_SUCCEEDED",
        "results": results,
        "preparation": preparation,
        "preparation_deferred_to_reused_branch": bool(self._reuse_branch_name),
    }


def _security_log_failure(self, status: str, review: dict) -> dict:
    """Stop in memory without overwriting prior artifacts that explain failure."""
    from gitlab_security_mcp import engine as engine_module

    self.state.status = status
    self.state.stop_stage = "security_log_review"
    engine_module.logger.error(
        engine_module._LOG_SECURITY_LOG_REVIEW_BLOCKED_BRANCH_REUSE_ERROR,
        review["error_count"],
    )
    return {
        "status": status,
        "reason": "Prior security artifacts could not be safely inspected or cleaned. All remaining artifacts were preserved.",
        "security_artifacts": review,
        "action": "Resolve the reported filesystem/snapshot safety errors before retrying cleanup.",
    }


def _prepare_pnpm(self) -> list[dict]:
    """Defer installation until an approved update needs a production build."""
    from gitlab_security_mcp import engine as engine_module

    engine_module.logger.info(
        engine_module._LOG_SKIPPING_POST_PULL_CLEAN_INSTALL_DISCOVERY_MUST
    )
    return []


def _branch_on_origin(self, name: str) -> bool:
    """Reuse this run's recent prechecks ls-remote answer instead of a second network call."""
    from gitlab_security_mcp import engine as engine_module

    cached = self._origin_branch_check
    if (
        cached is not None
        and cached[0] == name
        and engine_module.monotonic() - cached[2]
        < engine_module._ORIGIN_BRANCH_CHECK_TTL_SECONDS
    ):
        return cached[1]
    return self.git.branch_exists_on_origin(name)


def create_security_branch(self) -> dict:
    """Create today's branch, or reuse it after guarded generated-artifact cleanup."""
    from gitlab_security_mcp import engine as engine_module
    from gitlab_security_mcp import workflow as workflow_module

    if self.state.status == "BRANCH_CREATED" and self.state.branch_name:
        return {
            "status": "BRANCH_CREATED",
            "branch": self.state.branch_name,
            "note": "Branch was already created for this run.",
        }
    if self.state.status != "PULLS_SUCCEEDED":
        reason = workflow_module._REASON_PULLS_NOT_SUCCEEDED
        result = {"status": "BRANCH_CREATION_FAILED", "reason": reason}
        next_tool = workflow_module.refusal_next_tool(self.state.status, reason)
        if next_tool is not None:
            result["next_tool"] = next_tool
        return result
    if self._run_day is not None and self._run_day != self.today:
        return self._stop(
            "BRANCH_CREATION_FAILED",
            "run_date",
            {
                "status": "BRANCH_CREATION_FAILED",
                "reason": "The local date changed after prechecks. Rerun run_prechecks before selecting a security branch.",
            },
        )
    name = branch_name_for(self.today)
    reused = False
    cleanup = None
    preparation = []
    try:
        local = self.git.branch_exists_locally(name)
        remote = False if local else self._branch_on_origin(name)
        reused = local or remote
        if reused:
            if self.git.dirty_lines() or self.git.in_progress_operation():
                raise RuntimeError(
                    engine_module._RAISE_CANNOT_REUSE_A_BRANCH_WITH_A_DIRTY_WORKING
                )
            if local:
                self.git.run(["checkout", name])
            else:
                self.git.run(
                    [
                        "fetch",
                        "origin",
                        f"refs/heads/{name}:refs/remotes/origin/{name}",
                    ]
                )
                self.git.run(["checkout", "-b", name, "--track", f"origin/{name}"])
        else:
            self.git.run(["checkout", "-b", name])
        current = self.git.current_branch()
        if current != name:
            raise RuntimeError(
                engine_module._RAISE_CHECKOUT_VERIFICATION_FAILED_CURRENT_BRANCH_IS.format(
                    current
                )
            )
        if reused:
            tracked = self.git.tracked_security_paths()
            cleanup = review_security_artifacts(
                self.repo_root, tracked, fresh_start=True
            )
            if cleanup["status"] != "OK":
                return self._security_log_failure("BRANCH_CREATION_FAILED", cleanup)
            self._drop_snapshot()
            dns_failure = self._check_corporate_dns("PREPARATION_FAILED")
            if dns_failure is not None:
                return dns_failure
            preparation = self._prepare_pnpm()
            self._drop_snapshot()
            if preparation and preparation[-1]["exit_code"] != 0:
                return self._stop(
                    "PREPARATION_FAILED",
                    "pnpm_preparation",
                    {
                        "status": "PREPARATION_FAILED",
                        "reason": "pnpm preparation on the reused branch failed; security checks were not started.",
                        "preparation": preparation,
                        "failed_command": preparation[-1]["argv"],
                    },
                )
    except GIT_OPERATION_FAILURES as exc:
        engine_module.logger.warning(
            engine_module._LOG_BRANCH_PREPARATION_FAILED, name, exc, exc_info=True
        )
        return self._stop(
            "BRANCH_CREATION_FAILED",
            "branch",
            {"status": "BRANCH_CREATION_FAILED", "error": str(exc), "branch": name},
        )
    self.state.branch_name = name
    self.state.status = "BRANCH_CREATED"
    self._remember()
    return {
        "status": "BRANCH_CREATED",
        "branch": name,
        "reused": reused,
        "security_artifacts": cleanup,
        "preparation": preparation,
    }
