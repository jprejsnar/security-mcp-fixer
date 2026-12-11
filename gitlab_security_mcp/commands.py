"""Allowlisted command runner with timeouts, output caps, and hash audit logs."""

from __future__ import annotations

import atexit
import codecs
import functools
import hashlib
import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from gitlab_security_mcp.dependencies.manifests import NUGET_PROJECT_SUFFIXES
from gitlab_security_mcp.util import (
    PROGRESS_PUBLISH_FAILURES,
    atomic_write_text,
    exception_record,
    log_concurrency,
    log_task,
    logged_lock,
    redact_log_head,
    redact_log_text,
    safe_token,
    utc_now_iso,
)

DOTNET_RESTORE = "restore"
_RAISE_REFUSING_TO_RUN_AN_EMPTY_COMMAND = "Refusing to run an empty command"
_RAISE_REFUSING_COMMAND_ARGUMENTS_THAT_CONTAIN_SHELL_METACHARACTERS = (
    "Refusing command arguments that contain shell metacharacters"
)
_RAISE_RELATIVE_EXECUTABLE_PATHS_ARE_NOT_ALLOWED = (
    "Relative executable paths are not allowed: {}"
)
_RAISE_COMMAND_IS_NOT_ON_THE_ALLOWLIST = "Command is not on the allowlist: {}"
_RAISE_CANNOT_VERIFY_TEST_FREE_BUILD_SCRIPTS_PROJECT_DISCOVERY = (
    "Cannot verify test-free build scripts: project discovery was truncated"
)
_RAISE_ONLY_THE_OWNED_GRADLE_NO_TESTS_INITIALIZATION_SCRIPT = (
    "Only the owned Gradle no-tests initialization script is allowed"
)
_RAISE_WRAPPER_MUST_LIVE_IN_THE_REPOSITORY = "Wrapper must live in the repository: {}"
_RAISE_UNEXPECTED_EXECUTABLE = "Unexpected executable: {}"
_RAISE_CANNOT_VERIFY_OVERSIZED_PACKAGE_JSON_BUILD_SCRIPTS = (
    "Cannot verify oversized package.json build scripts"
)
_RAISE_SCRIPTS_MUST_BE_AN_OBJECT = "{}: scripts must be an object"
_RAISE_MAX_OUTPUT_MUST_BE_NON_NEGATIVE = "max_output must be non-negative"
_RAISE_COMMAND_OUTPUT_READERS_DID_NOT_STOP = "Command output readers did not stop"
_RAISE_COULD_NOT_READ_COMMAND_OUTPUT = "Could not read command output"
_RAISE_COULD_NOT_READ_COMMAND_OUTPUT_CAUSE = "{}: {}"
_RAISE_FAILED = "{} failed ({}): {}"
_COMMAND_EXCERPT_LIMIT = 500
_MAX_LOG_IDENTIFIER_CHARS = 254
_COMMAND_FAILURE_LOG = (
    "Command failed tool=%s exit=%s cwd=%s duration_ms=%s truncated=%s "
    "stdout_log=%s stderr_log=%s detail=%s"
)
_GIT_WARNING_LOG = (
    "Git warning operation=%s exit=%s cwd=%s duration_ms=%s truncated=%s "
    "stderr_log=%s detail=%s"
)
_GIT_WARNING_PREFIX = "warning:"
_GIT_WARNING_SEPARATOR = " | "
_GIT_LINE_ENDING_NOTICE = re.compile(r"\b(?:CR)?LF will be replaced by (?:CR)?LF\b")
_COMMAND_LOG_LOCATIONS = " stdout_log={} stderr_log={}"
_COMMAND_READER_FAILURE = "Command output reader failed stream=%s: %s"
_COMMAND_READER_TASK = "command-reader:{}"
_COMMAND_HASH_SCOPE = "retained_preview"
_RAISE_COMMAND_PIPES_WERE_NOT_OPENED = "Command pipes were not opened"
_RAISE_COULD_NOT_FIND_SUSPENDED_COMMAND_THREAD = (
    "Could not find suspended command thread"
)
_RAISE_COMMAND_PROCESS_WAS_NOT_REAPED_AFTER_TERMINATION_CLEANUP = (
    "Command process {} was not reaped after termination; cleanup is incomplete"
)
_RAISE_THE_OWNED_GRADLE_NO_TESTS_INITIALIZATION_SCRIPT_WAS = (
    "The owned Gradle no-tests initialization script was changed"
)
_RAISE_MUST_BE_A_COMMAND_STRING = "{}: {} must be a command string"
_RAISE_TESTS_ARE_DISABLED_SCRIPT_R_INVOKES_A_TEST = "Tests are disabled: {} script {!r} invokes a test runner. Provide a test-free build/check; scripts were not changed."
_RAISE_REFUSING_TO_RUN_OUTSIDE_THE_REPOSITORY = (
    "Refusing to run outside the repository: {}"
)
_RAISE_GRADLE_NO_TESTS_INITIALIZATION_MUST_STAY_INSIDE_THE = (
    "Gradle no-tests initialization must stay inside the checkout"
)
_RAISE_COMMAND_DESCENDANTS_CONTINUED_WRITING_AFTER_SHUTDOWN_OUTPUT_CAPTURE = (
    "Command descendants continued writing after shutdown; output capture is incomplete"
)
_LOG_COMMAND_PROCESS_WAS_NOT_REAPED_AFTER_TERMINATION = (
    "Command process was not reaped after termination pid=%s"
)
_LOG_HELPER_KILL_FAILED = "Could not kill helper pid=%s: %s"
_LOG_LIFETIME_CHILD_KILL_FAILED = (
    "Could not kill helper pid=%s still running at server exit: %s"
)
_LOG_HELPER_COMMUNICATE_FAILED = (
    "Could not finish helper communication after pid=%s stopped: %s"
)
_LOG_COMMAND_EXECUTION_FAILED_BEFORE_A_RESULT = (
    "Command execution failed before a result: tool=%s cwd=%s pid=%s"
)
_LOG_COULD_NOT_PUBLISH_COMMAND_PROGRESS = "Could not publish command progress"
_LOG_COMMAND_TREE_TERMINATION_FAILED_ATTEMPTING_DIRECT_KILL = (
    "Command tree termination failed; attempting direct kill pid=%s"
)
_LOG_COULD_NOT_TERMINATE_COMMAND_PROCESS_GROUP = (
    "Could not terminate command process group pid=%s"
)

FORBIDDEN_GIT = {
    "add",
    "commit",
    "push",
    "merge",
    "rebase",
    "reset",
    "tag",
    "clean",
    "stash",
    "cherry-pick",
    "revert",
    "am",
    "switch",
    "filter-branch",
    "update-ref",
    "gc",
    "prune",
}
PATH_TOOLS = {
    "git",
    "npm",
    "pnpm",
    "yarn",
    "dotnet",
    "mvn",
    "gradle",
    "java",
    "node",
    "nginx",
}
REPO_WRAPPERS = {"mvnw", "gradlew"}
ALLOWED_SCRIPTS = {
    "lint",
    "build",
    "check",
    "security:smoke",
    "security:licenses",
}
_SECURITY_BRANCH = re.compile(r"^security-fixes-\d{4}-\d{2}-\d{2}$")
_READ_SIZE = 8192
_LOGGER_NAME = "gitlab_security_mcp"
_PROGRESS_EMIT_INTERVAL_SECONDS = 0.25
_PROGRESS_BAR_WIDTH = 20
_MAX_TRACKED_SUITES = 20000
_MAX_PACKAGE_JSON_CHARS = 512 * 1024
_DEFAULT_MAX_OUTPUT = 65536
_READER_POLL_SECONDS = 0.1
_READER_JOIN_TIMEOUT_SECONDS = 5
# Matches the exit status GNU timeout reports for a command it stopped.
TIMEOUT_EXIT_CODE = 124
_PIPE_POLL_SECONDS = 0.02
_ERROR_BROKEN_PIPE = 109
_CREATE_SUSPENDED = 0x00000004
_IO_COUNTER_FIELDS = 6
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_SUSPEND_RESUME = 0x0800
_NTSTATUS_MASK = 0xFFFFFFFF
_LOG_FAST_RESUME_FAILED = (
    "NtResumeProcess failed for command pid=%s with NTSTATUS 0x%08X; "
    "resuming its thread from a snapshot instead"
)
_PROCESS_TERMINATE = 0x0001
_TH32CS_SNAPTHREAD = 0x00000004
_THREAD_SUSPEND_RESUME = 0x0002
_RESUME_THREAD_FAILED = 0xFFFFFFFF
_TASKKILL_TIMEOUT_SECONDS = 15
_REAP_TIMEOUT_SECONDS = 10
progress_sink: ContextVar[Callable[[str], None] | None] = ContextVar(
    "security_mcp_progress", default=None
)


def tool_name(argv0: str) -> str:
    """Return the executable name without a Windows extension."""
    name = Path(argv0).name.lower()
    for suffix in (".cmd", ".exe", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


_SHELL_CHARS = "\r\n|&;<>`$"
# Windows runs .cmd and .bat files through cmd.exe, which also expands these.
_CMD_CHARS = _SHELL_CHARS + '%^"!()'
GRADLE_SHOW_ALL_WARNINGS = "--warning-mode=all"
GRADLE_NO_DAEMON = "--no-daemon"
GRADLE_DEPENDENCIES = "dependencies"
GIT_DIRECTORY_FLAG = "--git-dir"
GIT_EXECUTABLE = "git"
GIT_REV_PARSE = "rev-parse"
_GRADLE_VERBOSE_DEPENDENCIES = [
    GRADLE_NO_DAEMON,
    GRADLE_SHOW_ALL_WARNINGS,
    GRADLE_DEPENDENCIES,
]
GRADLE_NO_TESTS_INIT = (
    "allprojects {\n"
    "    tasks.withType(org.gradle.api.tasks.testing.Test).configureEach {\n"
    "        onlyIf { false }\n"
    "    }\n"
    "}\n"
)


def _bad_argument(arg: str, *, batch: bool = False) -> bool:
    """Reject empty arguments and shell or batch expansion characters."""
    if arg == "":
        return True
    return any(char in arg for char in (_CMD_CHARS if batch else _SHELL_CHARS))


def _package_arg(value: str) -> bool:
    """Require a safe token before adding a package to command arguments."""
    try:
        safe_token(value, label="package")
    except ValueError:
        return False
    return True


def _version_spec(value: str) -> bool:
    """Validate a package name or name@version, including leading @ scopes."""
    if value.startswith("@") and value.count("@") == 1:
        return _package_arg(value)
    if "@" not in value:
        return _package_arg(value)
    name, version = value.rsplit("@", 1)
    return bool(name) and _package_arg(name) and _package_arg(version)


def _security_branch(name: str) -> bool:
    """Accept only the dated branch naming scheme owned by this server."""
    return bool(_SECURITY_BRANCH.fullmatch(name))


# Interrupted-run recovery needs three exact Git forms that the general list
# forbids: stash an aborted run's edits (never this server's metadata), put one
# file back to HEAD when a resumed job restarts, and delete the run's own branch
# only when it is fully merged.
_ABORT_STASH_MESSAGE = re.compile(
    r"^gitlab-security-mcp aborted run \d{4}-\d{2}-\d{2}T\d{6}Z$"
)
ABORT_STASH_PATHSPEC = ["--", ".", ":(exclude).security-mcp"]
_RESTORE_FROM_HEAD = ["restore", "--source=HEAD", "--staged", "--worktree", "--"]
_HASH_OBJECT_STDIN = ["hash-object", "-w", "--stdin"]
_CAT_FILE_BLOB = ["cat-file", "blob"]
BLOB_OBJECT_ID = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
_BLOB_STDERR_LIMIT = 200
_RAISE_GIT_BLOB_OPERATION_FAILED = "Git blob operation failed: {}"
_PATHSPEC_MAGIC = ":"
_PATHSPEC_GLOB_CHARS = "*?["


def _restorable_path(path: str) -> bool:
    """Accept one literal checkout-relative file, never metadata or pathspec magic."""
    parts = Path(path).parts
    return (
        bool(parts)
        and not Path(path).is_absolute()
        and not path.startswith(("-", _PATHSPEC_MAGIC))
        and not any(char in path for char in _PATHSPEC_GLOB_CHARS)
        and ".." not in parts
        and parts[0] != ".security-mcp"
    )


def _recovery_git(args: list[str]) -> bool:
    """Allow only the recovery forms described above."""
    if args[:4] == ["stash", "push", "--include-untracked", "--message"]:
        return (
            len(args) == 5 + len(ABORT_STASH_PATHSPEC)
            and bool(_ABORT_STASH_MESSAGE.fullmatch(args[4]))
            and args[5:] == ABORT_STASH_PATHSPEC
        )
    if args[: len(_RESTORE_FROM_HEAD)] == _RESTORE_FROM_HEAD:
        return len(args) == len(_RESTORE_FROM_HEAD) + 1 and _restorable_path(args[-1])
    return len(args) == 3 and args[:2] == ["branch", "-d"] and _security_branch(args[2])


def _blob_git(args: list[str]) -> bool:
    """Allow storing and reading one git blob without changing the index."""
    if args == _HASH_OBJECT_STDIN:
        return True
    return (
        len(args) == len(_CAT_FILE_BLOB) + 1
        and args[: len(_CAT_FILE_BLOB)] == _CAT_FILE_BLOB
        and BLOB_OBJECT_ID.fullmatch(args[-1]) is not None
    )


def _git_ok(args: list[str]) -> bool:
    """Allow exact Git operations without staging or publishing changes."""
    if args and (_recovery_git(args) or _blob_git(args)):
        return True
    if not args or args[0] in FORBIDDEN_GIT:
        return False
    command, rest = args[0], args[1:]
    if command == "remote":
        return rest == ["get-url", "--all", "origin"]
    if command == GIT_REV_PARSE:
        return rest in (
            ["--is-inside-work-tree"],
            ["HEAD"],
            ["--abbrev-ref", "HEAD"],
            ["--show-toplevel"],
            [GIT_DIRECTORY_FLAG],
        )
    if command == "status":
        return rest == ["--porcelain=v1", "--untracked-files=all"]
    if command == "branch":
        if rest == ["--show-current"]:
            return True
        return len(rest) == 2 and rest[0] == "--list" and _security_branch(rest[1])
    if command == "diff":
        return rest in (
            ["--stat"],
            ["--name-only"],
            ["--cached", "--name-only"],
            ["--cached", "--stat"],
        )
    if command == "pull":
        return rest == ["--ff-only"]
    if command == "checkout":
        return (
            (len(rest) == 1 and (rest[0] == "main" or _security_branch(rest[0])))
            or (len(rest) == 2 and rest[0] == "-b" and _security_branch(rest[1]))
            or (
                len(rest) == 4
                and rest[0] == "-b"
                and _security_branch(rest[1])
                and rest[2:] == ["--track", f"origin/{rest[1]}"]
            )
        )
    if command == "fetch":
        if len(rest) != 2 or rest[0] != "origin":
            return False
        source, separator, target = rest[1].partition(":")
        name = source.removeprefix("refs/heads/")
        return (
            bool(separator)
            and source == f"refs/heads/{name}"
            and _security_branch(name)
            and target == f"refs/remotes/origin/{name}"
        )
    if command == "ls-files":
        return rest == ["--cached", "-z", "--", ".security-mcp"]
    if command == "ls-remote":
        return (
            len(rest) == 3
            and rest[0] == "--heads"
            and rest[1] == "origin"
            and _security_branch(rest[2])
        )
    return False


def _script_run(args: list[str]) -> bool:
    """Allow only known project check scripts rather than arbitrary names."""
    return len(args) == 2 and args[0] == "run" and args[1] in ALLOWED_SCRIPTS


_VERSION_PROBE = frozenset({("-version",), ("--version",)})
# Fixed argument lists. A command whose argument is a package name, a path,
# or a git ref stays in its predicate below.
_EXACT_ARGUMENTS: dict[str, frozenset[tuple[str, ...]]] = {
    "npm": frozenset(
        {
            ("--version",),
            ("ci", "--ignore-scripts"),
            ("audit", "--json"),
            (
                "install",
                "--package-lock-only",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
            ),
        }
    ),
    "pnpm": frozenset(
        {
            ("--version",),
            ("install", "--frozen-lockfile", "--ignore-scripts"),
            ("install", "--lockfile-only", "--ignore-scripts"),
            ("audit", "--json"),
        }
    ),
    "yarn": frozenset(
        {
            ("--version",),
            ("install", "--frozen-lockfile", "--ignore-scripts"),
            ("install", "--immutable", "--mode=skip-build"),
            ("install", "--mode=update-lockfile"),
            ("install", "--ignore-scripts"),
            ("audit", "--json"),
            ("npm", "audit", "--json"),
        }
    ),
    "dotnet": frozenset(
        {
            ("--version",),
            (DOTNET_RESTORE,),
            (DOTNET_RESTORE, "--locked-mode"),
            ("format", "--verify-no-changes", "--no-restore"),
            ("build", "--configuration", "Release", "--nologo"),
        }
    ),
    "mvn": frozenset(
        {
            ("--version",),
            ("--batch-mode", "clean", "package", "-Dmaven.test.skip=true"),
            ("--batch-mode", "dependency:tree"),
            (
                "--batch-mode",
                "checkstyle:check",
                "-Dcheckstyle.includeTestSourceDirectory=true",
            ),
        }
    ),
    "gradle": frozenset(
        {
            ("--version",),
            ("--no-daemon", "dependencies"),
            ("--no-daemon", "checkstyleMain", "checkstyleTest"),
            ("--no-daemon", "assemble", "-x", "test"),
            ("--no-daemon", "securitySmoke"),
            ("--no-daemon", "securityLicenses"),
        }
    ),
    "java": _VERSION_PROBE,
    "node": _VERSION_PROBE,
}


def _exact(tool: str, args: list[str]) -> bool:
    """Return whether args are one fixed allowlisted invocation of tool."""
    return tuple(args) in _EXACT_ARGUMENTS[tool]


def _npm_ok(args: list[str]) -> bool:
    """Allow npm checks and bounded dependency refresh operations."""
    if _exact("npm", args):
        return True
    if _script_run(args):
        return True
    if (
        len(args) == 5
        and args[0] == "update"
        and args[2:] == ["--ignore-scripts", "--no-audit", "--no-fund"]
    ):
        return _package_arg(args[1])
    return False


def _pnpm_ok(args: list[str]) -> bool:
    """Allow pnpm checks and script-free dependency refresh operations."""
    if _exact("pnpm", args):
        return True
    if _script_run(args):
        return True
    if len(args) == 3 and args[0] == "update" and args[2] == "--ignore-scripts":
        return _package_arg(args[1])
    return False


def _yarn_ok(args: list[str]) -> bool:
    """Allow supported Classic and Berry checks and dependency refreshes."""
    if _exact("yarn", args):
        return True
    if _script_run(args):
        return True
    if len(args) == 3 and args[0] == "upgrade" and args[2] == "--ignore-scripts":
        return _version_spec(args[1])
    return False


def _dotnet_ok(args: list[str], repo_root: Path) -> bool:
    """Allow fixed SDK commands and restore of one project inside the checkout."""
    if _exact("dotnet", args):
        return True
    if len(args) != 2 or args[0] != DOTNET_RESTORE:
        return False
    project = Path(args[1])
    return (
        project.is_absolute()
        and project.suffix.lower() in NUGET_PROJECT_SUFFIXES
        and _inside_repo(args[1], repo_root)
    )


def _maven_ok(args: list[str]) -> bool:
    """Allow noninteractive Maven verification and dependency inspection."""
    return _exact("mvn", args)


def _gradle_ok(args: list[str]) -> bool:
    """Allow Gradle checks without leaving a build daemon running."""
    if args[: len(_GRADLE_VERBOSE_DEPENDENCIES)] == _GRADLE_VERBOSE_DEPENDENCIES:
        no_daemon, _, *dependency_args = args
        args = [no_daemon, *dependency_args]
    if len(args) == 4 and args[:3] == [
        "--no-daemon",
        "dependencies",
        "--configuration",
    ]:
        return re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,100}", args[3]) is not None
    return _exact("gradle", args)


def _java_node_ok(args: list[str]) -> bool:
    """Permit runtime version probes, not arbitrary source execution."""
    return _exact("java", args)


def _nginx_ok(args: list[str], repo_root: Path) -> bool:
    """Restrict NGINX validation to configurations inside the repository."""
    if args == ["-v"]:
        return True
    if len(args) == 3 and args[0] == "-t" and args[1] == "-c":
        return _inside_repo(args[2], repo_root)
    return False


def _inside_repo(raw: str, repo_root: Path) -> bool:
    """Resolve a path and reject traversal or external symlink targets."""
    try:
        path = Path(raw)
        if not path.is_absolute():
            path = repo_root / path
        path.resolve().relative_to(repo_root.resolve())
    except OSError, ValueError:
        return False
    return True


_CHECKERS = {
    "git": lambda args, _root: _git_ok(args),
    "npm": lambda args, _root: _npm_ok(args),
    "pnpm": lambda args, _root: _pnpm_ok(args),
    "yarn": lambda args, _root: _yarn_ok(args),
    "dotnet": _dotnet_ok,
    "mvn": lambda args, _root: _maven_ok(args),
    "mvnw": lambda args, _root: _maven_ok(args),
    "gradle": lambda args, _root: _gradle_ok(args),
    "gradlew": lambda args, _root: _gradle_ok(args),
    "java": lambda args, _root: _java_node_ok(args),
    "node": lambda args, _root: _java_node_ok(args),
    "nginx": _nginx_ok,
}


def assert_allowed(argv: list[str], repo_root: Path) -> None:
    """Raise PermissionError when argv is not an allowlisted command."""
    if len(argv) < 2:
        raise PermissionError(_RAISE_REFUSING_TO_RUN_AN_EMPTY_COMMAND)
    batch = Path(argv[0]).suffix.lower() in {".cmd", ".bat"}
    if any(_bad_argument(arg) for arg in argv[:1]) or any(
        _bad_argument(arg, batch=batch) for arg in argv[1:]
    ):
        raise PermissionError(
            _RAISE_REFUSING_COMMAND_ARGUMENTS_THAT_CONTAIN_SHELL_METACHARACTERS
        )
    name = tool_name(argv[0])
    path = Path(argv[0])
    if not path.is_absolute() and name not in REPO_WRAPPERS and len(path.parts) > 1:
        raise PermissionError(
            _RAISE_RELATIVE_EXECUTABLE_PATHS_ARE_NOT_ALLOWED.format(argv[0])
        )
    checked = argv[1:]
    if name in {"gradle", "gradlew"} and checked[:2] == [
        "--no-daemon",
        "--init-script",
    ]:
        script = repo_root / ".security-mcp" / "no-tests-v1.init.gradle"
        if (
            len(checked) < 4
            or Path(checked[2]).resolve() != script.resolve()
            or not _inside_repo(str(script), repo_root)
        ):
            raise PermissionError(
                _RAISE_ONLY_THE_OWNED_GRADLE_NO_TESTS_INITIALIZATION_SCRIPT
            )
        with script.open(encoding="utf-8") as stream:
            if stream.read(len(GRADLE_NO_TESTS_INIT) + 1) != GRADLE_NO_TESTS_INIT:
                raise PermissionError(
                    _RAISE_THE_OWNED_GRADLE_NO_TESTS_INITIALIZATION_SCRIPT_WAS
                )
        checked = [checked[0], *checked[3:]]
    checker = _CHECKERS.get(name)
    if checker is None or not checker(checked, repo_root):
        shown = " ".join(argv)
        raise PermissionError(_RAISE_COMMAND_IS_NOT_ON_THE_ALLOWLIST.format(shown))
    if path.is_absolute() or name in REPO_WRAPPERS:
        if name in REPO_WRAPPERS and not _inside_repo(argv[0], repo_root):
            raise PermissionError(
                _RAISE_WRAPPER_MUST_LIVE_IN_THE_REPOSITORY.format(argv[0])
            )
        if name in PATH_TOOLS and path.is_absolute():
            return
        if name in REPO_WRAPPERS:
            return
        if name not in PATH_TOOLS and name not in REPO_WRAPPERS:
            raise PermissionError(_RAISE_UNEXPECTED_EXECUTABLE.format(argv[0]))


@dataclass
class CommandResult:
    """Exit code and capped output of one finished command."""

    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool
    stdout_sha256: str
    stderr_sha256: str
    stdout_log_path: str | None = None
    stderr_log_path: str | None = None
    unit_tests_verified: bool = False

    def display(self) -> str:
        """Return the command as one quoted string for reports."""
        return subprocess.list2cmdline(self.argv)


class CommandProgress:
    """Publish bounded, output-driven progress without guessing test totals."""

    def __init__(
        self,
        label: str,
        callback: Callable[[str], None],
        *,
        total_suites: int | None = None,
        test_output: bool = True,
    ):
        """Keep separate stream fragments and serialize progress notifications."""
        self.label = label
        self.callback = callback
        self._lock = threading.Lock()
        self._buffers: dict[str, str] = {}
        self.completed = 0
        self.total: int | None = None
        self.suites: set[str] = set()
        self.total_suites = total_suites
        self.test_output = test_output
        self.output_bytes = 0
        self._last = ""
        self._last_emitted = 0.0
        self._emit("[....................] starting; total unavailable")
        if total_suites:
            self._tests(force=True)

    def _emit(self, detail: str, *, force: bool = False) -> None:
        """Publish only changed progress without exposing raw command output."""
        text = f"{self.label}: {detail}"
        now = time.monotonic()
        if text != self._last and (
            force or now - self._last_emitted >= _PROGRESS_EMIT_INTERVAL_SECONDS
        ):
            self._last = text
            self._last_emitted = now
            try:
                self.callback(text)
            except PROGRESS_PUBLISH_FAILURES:
                logging.getLogger(_LOGGER_NAME).warning(
                    _LOG_COULD_NOT_PUBLISH_COMMAND_PROGRESS, exc_info=True
                )

    def _tests(self, *, force: bool = False) -> None:
        """Render percentages only when the runner supplied a positive total."""
        if self.total:
            filled = min(
                _PROGRESS_BAR_WIDTH,
                self.completed * _PROGRESS_BAR_WIDTH // self.total,
            )
            self._emit(
                f"[{'#' * filled}{'.' * (_PROGRESS_BAR_WIDTH - filled)}] "
                f"{self.completed}/{self.total} tests "
                f"({min(100, self.completed * 100 // self.total)}%)",
                force=force,
            )
        elif self.total_suites:
            completed = len(self.suites)
            filled = min(
                _PROGRESS_BAR_WIDTH,
                completed * _PROGRESS_BAR_WIDTH // self.total_suites,
            )
            self._emit(
                f"[{'#' * filled}{'.' * (_PROGRESS_BAR_WIDTH - filled)}] "
                f"{completed}/{self.total_suites} test suites "
                f"({min(100, completed * 100 // self.total_suites)}%); "
                f"{self.completed} test cases reported; case total unavailable",
                force=force,
            )
        else:
            self._emit(
                f"[????????????????????] {self.completed}/? tests; total unavailable",
                force=force,
            )

    def feed(self, stream: str, block: str) -> None:
        """Consume live fragments before preview truncation can discard results."""
        with self._lock:
            self.output_bytes += len(block.encode("utf-8", errors="replace"))
            text = self._buffers.get(stream, "") + block.replace("\r", "\n")
            lines = text.split("\n")
            self._buffers[stream] = lines.pop()[-32768:]
            previous = self._last
            for line in lines:
                if not self.test_output:
                    continue
                line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line)
                summary = re.search(r"Tests:\s*(.*)", line)
                if summary:
                    total = re.search(r"([\d,]+)\s+total\b", summary[1])
                    counts = re.findall(
                        r"([\d,]+)\s+(?:passed|failed|skipped|pending|todo)\b",
                        summary[1],
                    )
                    if total and counts:
                        self.total = int(total[1].replace(",", ""))
                        self.completed = sum(
                            int(count.replace(",", "")) for count in counts
                        )
                        self._tests(force=True)
                elif re.match(r"^\s*[\u2713\u221a\u2714\u2715\u2716\u00d7]\s+", line):
                    self.completed += 1
                    self._tests()
                elif re.match(r"^\s*(?:PASS|FAIL)\s+", line):
                    if len(self.suites) < _MAX_TRACKED_SUITES:
                        self.suites.add(line.strip())
                    self._tests()
            if self._last == previous and block:
                if self.completed or self.suites or self.total_suites:
                    self._tests()
                else:
                    self._emit(
                        f"[????????????????????] running; {self.output_bytes} output bytes received; "
                        "total unavailable"
                    )

    def finish(self, exit_code: int) -> None:
        """Flush final partial lines and distinguish command exit from test success."""
        for stream in tuple(self._buffers):
            self.feed(stream, "\n")
        with self._lock:
            if self.completed or self.suites:
                self._tests(force=True)
            self._emit(
                f"[{'#' * _PROGRESS_BAR_WIDTH if exit_code == 0 else '!' * _PROGRESS_BAR_WIDTH}] "
                f"command finished; exit {exit_code}",
                force=True,
            )


def assert_test_free_scripts(argv: list[str], workdir: Path) -> None:
    """Reject test runners in requested Node scripts, nested scripts and lifecycle hooks."""
    if tool_name(argv[0]) not in {"npm", "pnpm", "yarn"} or argv[1:2] != ["run"]:
        return
    from gitlab_security_mcp.dependencies.manifests import iter_files

    files, truncated = iter_files(workdir)
    if truncated:
        raise PermissionError(
            _RAISE_CANNOT_VERIFY_TEST_FREE_BUILD_SCRIPTS_PROJECT_DISCOVERY
        )
    prohibited = re.compile(
        r"\b(?:jest|vitest|mocha|jasmine|karma|cypress|playwright|pytest|vstest)\b"
        r"|\b(?:npm|pnpm|yarn)\s+(?:run(?:-script)?\s+)?(?:test|tests|integration|e2e)(?=[:\s;&|]|$)"
        r"|\b(?:node\s+--test|dotnet\s+test|ng\s+test)\b",
        re.IGNORECASE,
    )
    requested = argv[2]
    for path in files:
        if path.name != "package.json":
            continue
        with path.open(encoding="utf-8") as stream:
            text = stream.read(_MAX_PACKAGE_JSON_CHARS + 1)
        if len(text) > _MAX_PACKAGE_JSON_CHARS:
            raise PermissionError(
                _RAISE_CANNOT_VERIFY_OVERSIZED_PACKAGE_JSON_BUILD_SCRIPTS
            )
        data = json.loads(text)
        scripts = data.get("scripts", {})
        if not isinstance(scripts, dict):
            raise ValueError(_RAISE_SCRIPTS_MUST_BE_AN_OBJECT.format(path))
        visited: set[str] = set()

        def inspect(name: str, declarations=scripts, seen=visited, source=path) -> None:
            """Follow named script calls without recursion cycles."""
            if name in seen or name not in declarations:
                return
            seen.add(name)
            body = declarations[name]
            if not isinstance(body, str):
                raise ValueError(_RAISE_MUST_BE_A_COMMAND_STRING.format(source, name))
            if prohibited.search(body):
                raise PermissionError(
                    _RAISE_TESTS_ARE_DISABLED_SCRIPT_R_INVOKES_A_TEST.format(
                        source, name
                    )
                )
            for nested in re.findall(
                r"\b(?:npm|pnpm|yarn)\s+(?:run(?:-script)?\s+)?([\w:.-]+)", body
            ):
                inspect(nested)
            for hook in ("pre" + name, "post" + name):
                inspect(hook)

        inspect(requested)


class CommandRunner:
    """Run one allowlisted command at a time and record a hash-only audit line.

    A lock serializes runs so audit lines cannot interleave. Stdout and stderr
    are read on two threads so a full pipe cannot deadlock the child, and each
    stream is capped so a noisy build cannot fill memory. Process groups and
    Windows jobs also stop descendants when their direct parent exits.
    """

    def __init__(
        self,
        repo_root: Path,
        *,
        max_output: int = _DEFAULT_MAX_OUTPUT,
        audit_path: Path | None = None,
        progress_callback: Callable[[str], None] | None = None,
    ):
        """Configure the repository boundary, output cap, and local audit path.

        Progress callbacks run on output readers and must return promptly to
        permit bounded reader shutdown.
        """
        if max_output < 0:
            raise ValueError(_RAISE_MAX_OUTPUT_MUST_BE_NON_NEGATIVE)
        self.repo_root = repo_root
        self.max_output = max_output
        self.audit_path = audit_path or (repo_root / ".security-mcp" / "audit.jsonl")
        self._lock = threading.Lock()
        self.progress_callback = progress_callback or self._print_progress

    @staticmethod
    def _print_progress(text: str) -> None:
        """Keep live text progress off the MCP JSON-RPC stdout stream."""
        print(text, file=sys.stderr, flush=True)

    def run(
        self,
        argv: list[str],
        *,
        timeout: int,
        check: bool = True,
        cwd: Path | None = None,
    ) -> CommandResult:
        """Run argv inside the repository and return capped output."""
        workdir = (cwd or self.repo_root).resolve()
        try:
            workdir.relative_to(self.repo_root.resolve())
        except ValueError as exc:
            raise PermissionError(
                _RAISE_REFUSING_TO_RUN_OUTSIDE_THE_REPOSITORY.format(workdir)
            ) from exc
        assert_allowed(argv, self.repo_root)
        assert_test_free_scripts(argv, workdir)
        with (
            logged_lock(self._lock, "command"),
            log_task(f"command:{tool_name(argv[0])}"),
        ):
            if tool_name(argv[0]) in {"gradle", "gradlew"} and argv[1:] != [
                "--version"
            ]:
                script = self.repo_root / ".security-mcp" / "no-tests-v1.init.gradle"
                if not _inside_repo(str(script), self.repo_root):
                    raise PermissionError(
                        _RAISE_GRADLE_NO_TESTS_INITIALIZATION_MUST_STAY_INSIDE_THE
                    )
                script.parent.mkdir(parents=True, exist_ok=True)
                if not script.exists():
                    atomic_write_text(script, GRADLE_NO_TESTS_INIT, exclusive=True)
                argv = [argv[0], "--no-daemon", "--init-script", str(script), *argv[2:]]
                assert_allowed(argv, self.repo_root)
            return self._run_locked(argv, timeout=timeout, check=check, workdir=workdir)

    def run_bytes(
        self,
        argv: list[str],
        *,
        stdin: bytes | None,
        timeout: int,
    ) -> bytes:
        """Run one allowlisted command and return its full stdout bytes.

        The text runner caps and decodes output. Blob bytes need neither.
        """
        assert_allowed(argv, self.repo_root)
        if os.name == "nt":
            platform = {"creationflags": lifetime_creationflags(0)}
        else:
            platform = {"start_new_session": True}
        process = subprocess.Popen(
            argv,
            cwd=self.repo_root,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_child_env(argv),
            **platform,
        )
        with _lifetime_lock:
            _lifetime_children.add(process)
        try:
            contain_for_lifetime(process)
            stdout, stderr = process.communicate(stdin, timeout=timeout)
        except BaseException:
            _abandon_helper(process)
            raise
        finally:
            with _lifetime_lock:
                _lifetime_children.discard(process)
        if process.returncode != 0 or stdout is None:
            detail = (stderr or b"").decode("utf-8", errors="replace")
            raise RuntimeError(
                _RAISE_GIT_BLOB_OPERATION_FAILED.format(
                    detail.strip()[:_BLOB_STDERR_LIMIT]
                )
            )
        return stdout

    def _run_locked(
        self, argv: list[str], *, timeout: int, check: bool, workdir: Path
    ) -> CommandResult:
        """Own child cleanup, cancellable readers, and audit publication."""
        started = time.monotonic()
        total_suites = None
        log_paths: dict[str, Path] = {}
        if tool_name(argv[0]) != "git":
            directory = self.repo_root / ".security-mcp" / "command-logs"
            directory.mkdir(parents=True, exist_ok=True)
            identifier = uuid4().hex
            log_paths = {
                name: directory / f"{identifier}.{name}.log"
                for name in ("stdout", "stderr")
            }
        sink = progress_sink.get()

        def notify(text: str) -> None:
            """Forward reader-thread updates to the request captured by this command."""
            self.progress_callback(text)
            if sink is not None:
                sink(text)

        captured: dict[str, tuple[str, bool]] = {}
        errors: list[BaseException] = []
        threads: list[threading.Thread] = []
        output_lock = threading.Lock()
        stop_readers = threading.Event()
        timed_out = False
        process = None
        job = None
        progress = None
        try:
            if os.name == "nt":
                job = _WindowsJob()
            # stdin is the MCP JSON-RPC stream, not input for child commands.
            process = subprocess.Popen(
                argv,
                cwd=workdir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                env=_child_env(argv),
                **_process_group_options(),
            )
            if job is not None:
                job.attach(process)
            progress = CommandProgress(
                subprocess.list2cmdline([tool_name(argv[0]), *argv[1:]]),
                notify,
                total_suites=total_suites,
                test_output=False,
            )
            self._start_readers(
                process,
                captured,
                errors,
                threads,
                stop_readers,
                output_lock,
                log_paths,
                progress,
            )
            deadline = time.monotonic() + timeout
            while True:
                try:
                    exit_code = process.wait(
                        timeout=max(
                            0, min(_READER_POLL_SECONDS, deadline - time.monotonic())
                        )
                    )
                    break
                except subprocess.TimeoutExpired:
                    with output_lock:
                        if errors:
                            raise RuntimeError(
                                _RAISE_COULD_NOT_READ_COMMAND_OUTPUT
                            ) from errors[0]
                    if time.monotonic() >= deadline:
                        raise
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = -1
        except BaseException:
            logging.getLogger(_LOGGER_NAME).exception(
                _LOG_COMMAND_EXECUTION_FAILED_BEFORE_A_RESULT,
                tool_name(argv[0]),
                workdir,
                process.pid if process is not None else None,
            )
            raise
        finally:
            try:
                try:
                    if job is not None:
                        job.close()
                finally:
                    if process is not None:
                        _kill_tree(process)
            finally:
                stop_readers.set()
                for thread in threads:
                    if thread.ident is not None:
                        thread.join(timeout=_READER_JOIN_TIMEOUT_SECONDS)
                if process is not None and not any(
                    thread.is_alive() for thread in threads
                ):
                    _close_pipes(process)
        if any(thread.is_alive() for thread in threads):
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_COMMAND_EXECUTION_FAILED_BEFORE_A_RESULT,
                tool_name(argv[0]),
                workdir,
                process.pid if process is not None else None,
            )
            raise RuntimeError(_RAISE_COMMAND_OUTPUT_READERS_DID_NOT_STOP)
        if errors:
            cause = errors[0]
            raise RuntimeError(
                _RAISE_COULD_NOT_READ_COMMAND_OUTPUT_CAUSE.format(
                    _RAISE_COULD_NOT_READ_COMMAND_OUTPUT, type(cause).__name__
                )
            ) from cause
        stdout, stdout_truncated = captured.get("stdout", ("", False))
        stderr, stderr_truncated = captured.get("stderr", ("", False))
        if timed_out:
            stderr = f"{stderr}\nTimed out after {timeout}s"
            exit_code = TIMEOUT_EXIT_CODE
        if progress is not None:
            progress.finish(exit_code)
        duration_ms = int((time.monotonic() - started) * 1000)
        truncated = stdout_truncated or stderr_truncated
        result = self._finish(argv, exit_code, stdout, stderr, duration_ms, truncated)
        result.stdout_log_path = str(log_paths["stdout"]) if log_paths else None
        result.stderr_log_path = str(log_paths["stderr"]) if log_paths else None
        if result.exit_code != 0:
            _log_failed_command(result, workdir)
        elif tool_name(argv[0]) == GIT_EXECUTABLE:
            _log_git_warnings(result, workdir)
        self._audit(result, workdir)
        if check and result.exit_code != 0:
            raise RuntimeError(
                _RAISE_FAILED.format(
                    result.display(),
                    result.exit_code,
                    _command_failure_text(result),
                )
            )
        return result

    def _start_readers(
        self,
        process: subprocess.Popen[str],
        captured: dict[str, tuple[str, bool]],
        errors: list[BaseException],
        started: list[threading.Thread],
        stop: threading.Event,
        output_lock: threading.Lock,
        log_paths: dict[str, Path],
        progress: CommandProgress,
    ) -> None:
        """Start one reader per pipe so a full buffer cannot stall the child.

        Readers are daemons so a reader that ignores the stop event cannot
        keep the process alive after its join times out. A finished join
        still happens-before the caller reads the captured output.
        """
        if process.stdout is None or process.stderr is None:
            raise RuntimeError(_RAISE_COMMAND_PIPES_WERE_NOT_OPENED)

        def read_stream(name: str, pipe) -> None:
            """Capture a capped stream or record its reader exception."""
            log_path = log_paths.get(name)
            task = _COMMAND_READER_TASK.format(name)
            try:
                with log_task(task) if log_path is not None else nullcontext():
                    result = _read_capped(
                        pipe,
                        self.max_output,
                        stop,
                        log_path=log_path,
                        on_output=lambda block: progress.feed(name, block),
                    )
            except (Exception, KeyboardInterrupt, SystemExit) as exc:
                log_concurrency(
                    "worker_error",
                    task,
                    **exception_record(exc),
                )
                logging.getLogger(_LOGGER_NAME).warning(
                    _COMMAND_READER_FAILURE, name, exc, exc_info=exc
                )
                with output_lock:
                    errors.append(exc)
                return
            with output_lock:
                captured[name] = result

        threads = [
            threading.Thread(
                target=read_stream, args=("stdout", process.stdout), daemon=True
            ),
            threading.Thread(
                target=read_stream, args=("stderr", process.stderr), daemon=True
            ),
        ]
        for thread in threads:
            started.append(thread)
            thread.start()

    def _finish(
        self,
        argv: list[str],
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_ms: int,
        truncated: bool,
    ) -> CommandResult:
        """Cap retained output and hash exactly the text returned to callers."""

        def preview(text: str) -> str:
            """Keep the command's start and final summary within the memory cap."""
            if len(text) <= self.max_output:
                return text
            tail = self.max_output // 2
            return text[: self.max_output - tail] + (text[-tail:] if tail else "")

        kept_out = preview(stdout)
        kept_err = preview(stderr)
        return CommandResult(
            argv=list(argv),
            exit_code=exit_code,
            stdout=kept_out,
            stderr=kept_err,
            duration_ms=duration_ms,
            truncated=truncated
            or len(stdout) > self.max_output
            or len(stderr) > self.max_output,
            stdout_sha256=hashlib.sha256(
                kept_out.encode("utf-8", errors="replace")
            ).hexdigest(),
            stderr_sha256=hashlib.sha256(
                kept_err.encode("utf-8", errors="replace")
            ).hexdigest(),
        )

    def _audit(self, result: CommandResult, cwd: Path) -> None:
        """Append command metadata and hashes without storing raw output."""
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": utc_now_iso(),
            "argv": [redact_log_text(arg) for arg in result.argv],
            "cwd": redact_log_text(str(cwd)),
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "output_hash_scope": _COMMAND_HASH_SCOPE,
            "stdout_sha256": result.stdout_sha256,
            "stderr_sha256": result.stderr_sha256,
            "truncated": result.truncated,
            "stdout_log_path": _redact_optional_log_text(result.stdout_log_path),
            "stderr_log_path": _redact_optional_log_text(result.stderr_log_path),
            "stdout_bytes_kept": len(result.stdout.encode("utf-8", errors="replace")),
            "stderr_bytes_kept": len(result.stderr.encode("utf-8", errors="replace")),
        }
        with self.audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")


def _redact_optional_log_text(value: str | None) -> str | None:
    """Redact one stored path, leaving an absent path absent."""
    if value is None:
        return None
    return redact_log_text(value)


def _command_excerpt(result: CommandResult) -> str:
    """Return a redacted tail of the stream that explains a non-zero exit."""
    return redact_log_text((result.stderr or result.stdout).strip())[
        :_COMMAND_EXCERPT_LIMIT
    ]


def _command_failure_text(result: CommandResult) -> str:
    """Include the log files so a truncated excerpt can be followed to the full output."""
    text = _command_excerpt(result)
    if result.stdout_log_path or result.stderr_log_path:
        text += _COMMAND_LOG_LOCATIONS.format(
            result.stdout_log_path or "",
            result.stderr_log_path or "",
        )
    return text


def _log_failed_command(result: CommandResult, cwd: Path) -> None:
    """Record a failed command without waiting for a later handler to keep the traceback."""
    logging.getLogger(_LOGGER_NAME).warning(
        _COMMAND_FAILURE_LOG,
        tool_name(result.argv[0]) if result.argv else "",
        result.exit_code,
        cwd,
        result.duration_ms,
        result.truncated,
        result.stdout_log_path,
        result.stderr_log_path,
        _command_excerpt(result),
    )


def _log_git_warnings(result: CommandResult, cwd: Path) -> None:
    """Keep warnings even when Git exits successfully.

    ``core.autocrlf`` line-ending notices are routine on Windows checkouts and
    are logged at INFO so they do not read as failures.
    """
    warnings = [
        line.strip()
        for line in result.stderr.splitlines()
        if line.lstrip().lower().startswith(_GIT_WARNING_PREFIX)
    ]
    if not warnings:
        return
    level = (
        logging.INFO
        if all(_GIT_LINE_ENDING_NOTICE.search(line) for line in warnings)
        else logging.WARNING
    )
    logging.getLogger(_LOGGER_NAME).log(
        level,
        _GIT_WARNING_LOG,
        result.argv[1],
        result.exit_code,
        cwd,
        result.duration_ms,
        result.truncated,
        result.stderr_log_path,
        redact_log_text(_GIT_WARNING_SEPARATOR.join(warnings))[:_COMMAND_EXCERPT_LIMIT],
    )


class _RedactedLog:
    """Write command output after removing personal and health identifiers.

    The last identifier-sized span stays buffered so a value split across two
    reads is removed once. Redaction of the flushed prefix can see that span,
    and a value that crosses the flush point is removed before the remainder
    is kept.
    """

    def __init__(self, log):
        """Hold the open command log and the unflushed tail."""
        self._log = log
        self._pending = ""

    def write(self, block: str) -> None:
        """Append one decoded block, flushing only text ahead of the held tail."""
        self._pending = self._emit(self._pending + block, final=False)

    def close(self) -> None:
        """Flush the held tail. The caller still closes the file."""
        self._emit(self._pending, final=True)
        self._pending = ""

    def _emit(self, text: str, *, final: bool) -> str:
        """Write redacted text and return the span that must wait for more input."""
        if final:
            if text:
                self._log.write(redact_log_text(text))
            return ""
        if len(text) <= _MAX_LOG_IDENTIFIER_CHARS:
            return text
        prefix, pending = redact_log_head(text, len(text) - _MAX_LOG_IDENTIFIER_CHARS)
        self._log.write(prefix)
        return pending


def _read_capped(
    pipe,
    limit: int,
    stop: threading.Event,
    *,
    log_path: Path | None = None,
    on_output: Callable[[str], None] | None = None,
) -> tuple[str, bool]:
    """Read a pipe while retaining at most ``limit`` characters.

    Drain excess output while the child runs to avoid pipe-buffer deadlock.
    After shutdown, retain ready data and stop without waiting for EOF from
    descendants that inherited the pipe. Always close the reader's pipe.
    """
    chunks: list[str] = []
    kept = 0
    truncated = False
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    tail = ""
    tail_limit = limit // 2
    shutdown_bytes = 0
    log = None
    redacted = None
    try:
        if log_path is not None:
            log = log_path.open("w", encoding="utf-8", newline="")
            redacted = _RedactedLog(log)
        while True:
            available = _pipe_available(pipe)
            if available is None:
                break
            if not available:
                if stop.is_set():
                    break
                stop.wait(_PIPE_POLL_SECONDS)
                continue
            raw = os.read(pipe.fileno(), min(available, _READ_SIZE))
            if not raw:
                break
            block = decoder.decode(raw)
            if on_output is not None:
                on_output(block)
            if redacted is not None:
                redacted.write(block)
            if tail_limit:
                tail = (tail + block)[-tail_limit:]
            if stop.is_set():
                shutdown_bytes += len(raw)
                if shutdown_bytes > 1024 * 1024:
                    raise RuntimeError(
                        _RAISE_COMMAND_DESCENDANTS_CONTINUED_WRITING_AFTER_SHUTDOWN_OUTPUT_CAPTURE
                    )
            if kept >= limit:
                truncated = True
                continue
            room = limit - kept
            if len(block) <= room:
                chunks.append(block)
                kept += len(block)
            else:
                chunks.append(block[:room])
                kept += room
                truncated = True
        final = decoder.decode(b"", final=True)
        if final:
            if on_output is not None:
                on_output(final)
            if redacted is not None:
                redacted.write(final)
            if tail_limit:
                tail = (tail + final)[-tail_limit:]
            chunks.append(final[: max(0, limit - kept)])
            truncated = truncated or kept + len(final) > limit
    finally:
        try:
            if redacted is not None:
                redacted.close()
        finally:
            try:
                if log is not None:
                    log.close()
            finally:
                pipe.close()
    prefix = "".join(chunks)
    return (
        prefix[: limit - tail_limit] + tail if truncated and tail_limit else prefix
    ), truncated


@functools.cache
def _nt_resume_process():
    """Return ntdll's NtResumeProcess, or None when this Windows build lacks it."""
    import ctypes
    from ctypes import wintypes

    try:
        resume = ctypes.WinDLL("ntdll").NtResumeProcess
    except AttributeError, OSError:
        return None
    resume.argtypes = [wintypes.HANDLE]
    resume.restype = wintypes.LONG
    return resume


@functools.cache
def _peek_named_pipe():
    """Return a PeekNamedPipe binding, configured once instead of on every poll."""
    import ctypes
    from ctypes import wintypes

    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    peek.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    peek.restype = wintypes.BOOL
    return peek


def _pipe_available(pipe) -> int | None:
    """Probe readable bytes without blocking; return None on Windows EOF."""
    if os.name != "nt":
        import select

        ready, _, _ = select.select([pipe], [], [], 0)
        return _READ_SIZE if ready else 0
    import ctypes
    import msvcrt
    from ctypes import wintypes

    peek = _peek_named_pipe()
    available = wintypes.DWORD()
    if not peek(
        msvcrt.get_osfhandle(pipe.fileno()),
        None,
        0,
        None,
        ctypes.byref(available),
        None,
    ):
        error = ctypes.get_last_error()
        if error == _ERROR_BROKEN_PIPE:
            return None
        raise ctypes.WinError(error)
    return available.value


def _close_pipes(process: subprocess.Popen[str]) -> None:
    """Close remaining process streams after their readers have stopped."""
    for pipe in (process.stdout, process.stderr, process.stdin):
        if pipe is not None and not pipe.closed:
            pipe.close()


def _abandon_helper(process: subprocess.Popen[str]) -> None:
    """Kill a helper communicate will not reap, then drain and close its pipes.

    A second communicate is how a timed-out Popen finishes the reader threads
    it already started. The original caller exception is left to propagate.
    """
    if process.poll() is None:
        try:
            process.kill()
        except OSError as exc:
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_HELPER_KILL_FAILED, process.pid, exc, exc_info=exc
            )
    try:
        process.communicate(timeout=_REAP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        logging.getLogger(_LOGGER_NAME).warning(
            _LOG_COMMAND_PROCESS_WAS_NOT_REAPED_AFTER_TERMINATION,
            process.pid,
            exc_info=True,
        )
        _close_pipes(process)
    except (OSError, ValueError) as exc:
        logging.getLogger(_LOGGER_NAME).warning(
            _LOG_HELPER_COMMUNICATE_FAILED, process.pid, exc, exc_info=exc
        )
        _close_pipes(process)


_SECRET_ENV = frozenset(
    {
        "GITLAB_TOKEN",
        "GITLAB_PERSONAL_ACCESS_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NVD_API_KEY",
    }
)


def _child_env(argv: list[str] | None = None) -> dict[str, str]:
    """Copy the environment and stop git or package managers from prompting.

    This server's GitLab, GitHub, and NVD credentials are removed. Package
    managers do not need them, and a build script must not receive them.
    """
    env = {key: value for key, value in os.environ.items() if key not in _SECRET_ENV}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["CI"] = env.get("CI") or "1"
    if (
        argv
        and tool_name(argv[0]) == "yarn"
        and (argv[1:3] == ["up", "-R"] or "--mode=update-lockfile" in argv)
    ):
        env["YARN_ENABLE_SCRIPTS"] = "false"
        env["YARN_ENABLE_IMMUTABLE_INSTALLS"] = "false"
    return env


def _process_group_options() -> dict:
    """Start the child in its own group so a timeout can stop its children too."""
    if os.name == "nt":
        # Assign the suspended process to its job before it can spawn children.
        return {
            "creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED
        }
    return {"start_new_session": True}


class _WindowsJob:
    """Own descendants after their parent exits, using kill-on-close containment."""

    def __init__(self) -> None:
        """Create a Windows job and close its handle if configuration fails."""
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            """Match JOBOBJECT_BASIC_LIMIT_INFORMATION on either pointer width."""

            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class ExtendedLimits(ctypes.Structure):
            """Match JOBOBJECT_EXTENDED_LIMIT_INFORMATION, including IO counters."""

            _fields_ = [
                ("BasicLimitInformation", BasicLimits),
                ("IoInfo", ctypes.c_ulonglong * _IO_COUNTER_FIELDS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        self._kernel.CreateJobObjectW.restype = wintypes.HANDLE
        self._kernel.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        self._kernel.SetInformationJobObject.restype = wintypes.BOOL
        self._kernel.AssignProcessToJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
        ]
        self._kernel.AssignProcessToJobObject.restype = wintypes.BOOL
        self._kernel.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        self._kernel.OpenProcess.restype = wintypes.HANDLE
        self._kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel.CloseHandle.restype = wintypes.BOOL
        self._handle = self._kernel.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            limits = ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = (
                _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )
            if not self._kernel.SetInformationJobObject(
                self._handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(limits),
                ctypes.sizeof(limits),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            self.close()
            raise

    def attach(self, process: subprocess.Popen[str]) -> None:
        """Contain the child with a temporary process handle, then resume it."""
        import ctypes

        # AssignProcessToJobObject requires PROCESS_SET_QUOTA | PROCESS_TERMINATE.
        handle = self._kernel.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, process.pid
        )
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not self._kernel.AssignProcessToJobObject(self._handle, handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self._kernel.CloseHandle(handle)
        self._resume(process.pid)

    def _resume(self, pid: int) -> None:
        """Resume the suspended child, using the scan only when the fast call fails."""
        if not self._resume_process(pid):
            self._resume_by_thread_scan(pid)

    def _resume_process(self, pid: int) -> bool:
        """Resume every thread with one call instead of scanning all system threads.

        Scanning Tool Help thread snapshots costs about 80 ms of CPU per command
        on a workstation with ~10,000 threads. Returns False to use that scan.
        """
        resume = _nt_resume_process()
        if resume is None:
            return False
        handle = self._kernel.OpenProcess(_PROCESS_SUSPEND_RESUME, False, pid)
        if not handle:
            return False
        try:
            status = resume(handle)
        finally:
            self._kernel.CloseHandle(handle)
        if status < 0:
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_FAST_RESUME_FAILED, pid, status & _NTSTATUS_MASK
            )
            return False
        return True

    def _resume_by_thread_scan(self, pid: int) -> None:
        """Resume the sole initial thread, releasing snapshot and thread handles."""
        import ctypes
        from ctypes import wintypes

        class ThreadEntry(ctypes.Structure):
            """Match THREADENTRY32 for the documented Tool Help thread iterator."""

            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ThreadID", wintypes.DWORD),
                ("th32OwnerProcessID", wintypes.DWORD),
                ("tpBasePri", wintypes.LONG),
                ("tpDeltaPri", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
            ]

        kernel = self._kernel
        kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        for name in ("Thread32First", "Thread32Next"):
            function = getattr(kernel, name)
            function.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry)]
            function.restype = wintypes.BOOL
        kernel.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenThread.restype = wintypes.HANDLE
        kernel.ResumeThread.argtypes = [wintypes.HANDLE]
        kernel.ResumeThread.restype = wintypes.DWORD
        snapshot = kernel.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            found = kernel.Thread32First(snapshot, ctypes.byref(entry))
            while found:
                if entry.th32OwnerProcessID == pid:
                    thread = kernel.OpenThread(
                        _THREAD_SUSPEND_RESUME, False, entry.th32ThreadID
                    )
                    if not thread:
                        raise ctypes.WinError(ctypes.get_last_error())
                    try:
                        if kernel.ResumeThread(thread) == _RESUME_THREAD_FAILED:
                            raise ctypes.WinError(ctypes.get_last_error())
                    finally:
                        kernel.CloseHandle(thread)
                    return
                found = kernel.Thread32Next(snapshot, ctypes.byref(entry))
            raise RuntimeError(_RAISE_COULD_NOT_FIND_SUSPENDED_COMMAND_THREAD)
        finally:
            kernel.CloseHandle(snapshot)

    def close(self) -> None:
        """Kill assigned processes and release the owned Windows handle once."""
        if self._handle is not None:
            self._kernel.CloseHandle(self._handle)
            self._handle = None


def _taskkill_executable() -> Path:
    """Return Windows taskkill by absolute path, not a PATH lookup."""
    return (
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
    )


def _kill_tree(process: subprocess.Popen[str]) -> None:
    """Stop the child and everything it started, then reap the child."""
    if os.name != "nt" or process.poll() is None:
        if os.name == "nt":
            # npm.cmd and gradlew.bat run under cmd.exe, so killing only the
            # direct child would leave node or java running.
            try:
                subprocess.run(
                    [
                        str(_taskkill_executable()),
                        "/F",
                        "/T",
                        "/PID",
                        str(process.pid),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=_TASKKILL_TIMEOUT_SECONDS,
                    check=False,
                    shell=False,
                )
            except OSError, subprocess.TimeoutExpired:
                logging.getLogger(_LOGGER_NAME).warning(
                    _LOG_COMMAND_TREE_TERMINATION_FAILED_ATTEMPTING_DIRECT_KILL,
                    process.pid,
                    exc_info=True,
                )
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                logging.getLogger(_LOGGER_NAME).exception(
                    _LOG_COULD_NOT_TERMINATE_COMMAND_PROCESS_GROUP, process.pid
                )
                raise
        if process.poll() is None:
            process.kill()
    try:
        process.wait(timeout=_REAP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        logging.getLogger(_LOGGER_NAME).exception(
            _LOG_COMMAND_PROCESS_WAS_NOT_REAPED_AFTER_TERMINATION, process.pid
        )
        raise RuntimeError(
            _RAISE_COMMAND_PROCESS_WAS_NOT_REAPED_AFTER_TERMINATION_CLEANUP.format(
                process.pid
            )
        ) from exc


def resolve_tool(name: str, which) -> str | None:
    """Find an executable on PATH, including Windows ``.cmd`` shims."""
    found = which(name)
    if found:
        return found
    if os.name == "nt":
        return which(f"{name}.cmd") or which(f"{name}.bat") or which(f"{name}.exe")
    return None


# One kill-on-close job lives as long as this server. MCP defines no shutdown
# message: a stdio client closes stdin, then terminates the server, and on
# Windows that termination runs no Python cleanup. Windows closes the job
# handle when the server dies, which ends every helper window and child in it.
_lifetime_job: _WindowsJob | None = None
_lifetime_job_failed = False
_lifetime_lock = threading.Lock()
_lifetime_children: set[subprocess.Popen] = set()
_LOG_LIFETIME_JOB_UNAVAILABLE = (
    "Could not create the server-lifetime process job; helper processes may "
    "outlive a forced server stop: %s"
)
_LOG_LIFETIME_ATTACH_FAILED = (
    "Could not tie helper pid=%s to the server lifetime; it runs uncontained: %s"
)
_LOG_LIFETIME_CHILD_STOPPED = "Stopping helper pid=%s left running at server exit"
_LOG_LIFETIME_RESUME_FAILED = (
    "Could not start suspended helper pid=%s after it failed to join the server "
    "lifetime job; it was killed: %s"
)
_LOG_LIFETIME_TIMEOUT = "Helper %s timed out after %s seconds; it was killed"


def _server_lifetime_job() -> _WindowsJob | None:
    """Return the shared kill-on-close job, creating it on first use."""
    global _lifetime_job, _lifetime_job_failed
    if os.name != "nt":
        return None
    with _lifetime_lock:
        if _lifetime_job is None and not _lifetime_job_failed:
            try:
                _lifetime_job = _WindowsJob()
            except OSError as exc:
                _lifetime_job_failed = True
                logging.getLogger(_LOGGER_NAME).warning(
                    _LOG_LIFETIME_JOB_UNAVAILABLE, exc, exc_info=exc
                )
        return _lifetime_job


def lifetime_creationflags(flags: int = 0) -> int:
    """Return creation flags that start a helper suspended when a job will own it."""
    if _server_lifetime_job() is None:
        return flags
    return flags | _CREATE_SUSPENDED


def contain_for_lifetime(process: object) -> None:
    """Tie a helper started with lifetime_creationflags to this server's life.

    The process is assigned to the job, then resumed. If assignment fails it is
    still resumed, so the helper works; a warning says it is not contained.
    """
    job = _server_lifetime_job()
    if job is None:
        return
    pid = process.pid
    try:
        job.attach(process)
    except (OSError, RuntimeError) as exc:
        logging.getLogger(_LOGGER_NAME).warning(
            _LOG_LIFETIME_ATTACH_FAILED, pid, exc, exc_info=exc
        )
        try:
            job._resume(pid)
        except (OSError, RuntimeError) as resume_failure:
            # A helper that cannot run must not stay suspended forever.
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_LIFETIME_RESUME_FAILED, pid, resume_failure, exc_info=True
            )
            try:
                process.kill()
            except ProcessLookupError:
                pass
            except OSError as exc:
                logging.getLogger(_LOGGER_NAME).warning(
                    _LOG_HELPER_KILL_FAILED, pid, exc, exc_info=exc
                )
            raise


def run_for_lifetime(
    args: list[str],
    *,
    input: str | None = None,
    timeout: float | None = None,
    check: bool = False,
    capture_output: bool = True,
    text: bool = True,
    encoding: str = "utf-8",
    errors: str = "replace",
    shell: bool = False,
    creationflags: int = 0,
    **options,
) -> subprocess.CompletedProcess[str]:
    """Run a short helper with ``subprocess.run`` arguments and results.

    The helper dies with this server even after a forced stop on Windows, and a
    normal exit stops one that is still running. A timeout kills it and raises
    ``subprocess.TimeoutExpired``; ``check`` raises ``CalledProcessError``.
    Output is always captured as text, and a shell is never used.
    """
    del capture_output, text, shell
    process = subprocess.Popen(
        args,
        stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding=encoding,
        errors=errors,
        shell=False,
        creationflags=lifetime_creationflags(creationflags),
        **options,
    )
    with _lifetime_lock:
        _lifetime_children.add(process)
    try:
        contain_for_lifetime(process)
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_LIFETIME_TIMEOUT, tool_name(args[0]), timeout
            )
            raise
    except BaseException:
        _abandon_helper(process)
        raise
    finally:
        with _lifetime_lock:
            _lifetime_children.discard(process)
    completed = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check:
        completed.check_returncode()
    return completed


def _stop_lifetime_children() -> None:
    """Kill helpers still running when the interpreter exits normally."""
    with _lifetime_lock:
        running = [child for child in _lifetime_children if child.poll() is None]
    for child in running:
        logging.getLogger(_LOGGER_NAME).info(_LOG_LIFETIME_CHILD_STOPPED, child.pid)
        try:
            child.kill()
        except ProcessLookupError:
            pass
        except OSError as exc:
            logging.getLogger(_LOGGER_NAME).warning(
                _LOG_LIFETIME_CHILD_KILL_FAILED, child.pid, exc, exc_info=exc
            )


atexit.register(_stop_lifetime_children)
