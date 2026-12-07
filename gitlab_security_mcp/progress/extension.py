"""Install the progress extension into VS Code and Cursor."""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from tempfile import TemporaryDirectory

from gitlab_security_mcp import __version__
from gitlab_security_mcp.commands import run_for_lifetime
from gitlab_security_mcp.util import cross_process_lock, read_bounded

logger = logging.getLogger("gitlab_security_mcp")

_INSTALL_SWITCH = "PROGRESS_EXTENSION_INSTALL"
_INSTALL_LOCK_ENV = "GITLAB_SECURITY_INSTALL_LOCK_DIR"
_INSTALL_LOCK_ID_LENGTH = 16
_DISABLED = frozenset({"0", "off", "false"})
_INSTALL_TIMEOUT_SECONDS = 60
_MAX_PARENT_PROCESSES = 8
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_MAX_PATH = 260
_MAX_IMAGE_PATH_CHARS = 32_768
_RAISE_PROCESS_SNAPSHOT_FAILED = "Process snapshot failed"
_RAISE_PROCESS_SNAPSHOT_EMPTY = "Process snapshot was empty"
_RAISE_PS_FAILED = "ps failed"
_CLI_JS = Path("resources") / "app" / "out" / "cli.js"
_MAC_CLI_JS = Path("Resources") / "app" / "out" / "cli.js"
_MAC_EXECUTABLE_MARKER = "Contents/MacOS/"
_PS_QUOTES = "\"'"
_PS_TIMEOUT_SECONDS = 5
_MAX_LAUNCHER_BYTES = 16 * 1024
_WINDOWS_LAUNCHER_DIRECTORY = "bin"
_NO_EDITOR_CLI_MESSAGE = (
    "Progress extension install skipped; no supported editor CLI was found in the process ancestry. "
    "The graphical progress bar requires GitLab Security Progress: use Extensions: Install from VSIX if this server was launched outside the editor."
)
_OVERSIZED_LAUNCHER_MESSAGE = "Editor CLI launcher exceeds %s bytes: %s"
_LOG_EXTENSION_CURRENT = "Progress extension %s is already installed in %s"
_LOG_EXTENSION_RELOAD_REQUIRED = (
    "Progress extension updated from %s to %s; open windows load it after a reload"
)
_LOG_EXTENSION_LIST_FAILED = "Could not list the editor's installed extensions"
_LOG_EXTENSION_LIST_EXIT = "Listing the editor's installed extensions exited %s"
_LOG_INSTALLED_THE_PROGRESS_EXTENSION_INTO = "Installed the progress extension into %s"
_LOG_PROGRESS_EXTENSION_INSTALL_EXITED = "Progress extension install exited %s: %s"
_LOG_EXTENSION_VERSION_UNVERIFIED = (
    "Progress extension version verification failed for %s: expected %s, found %s"
)
_LOG_COULD_NOT_IDENTIFY_THE_EDITOR_PROCESS = "Could not identify the editor process"
_MAC_APP_SUFFIX = ".app"
_GIT_DIRECTORY = ".git"
_LOG_LEFT_EDITOR_DIRECTORY = (
    "Server was started inside the editor installation %s; working directory "
    "moved to %s so an editor update can replace that folder"
)
_LOG_COULD_NOT_LEAVE_EDITOR_DIRECTORY = (
    "Server was started inside the editor installation %s and could not leave "
    "it; an editor update may report the folder as in use"
)
_LOG_COULD_NOT_INSTALL_THE_PROGRESS_EXTENSION = (
    "Could not install the progress extension"
)
_reload_required_version: str | None = None
_WINDOWS_LAUNCHERS = {
    "code.exe": "code.cmd",
    "code - insiders.exe": "code-insiders.cmd",
    "cursor.exe": "cursor.cmd",
}
_VERSIONED_CLI = re.compile(
    r'"%~dp0\.\.\\(?P<version>[0-9a-f]{7,40})\\resources\\app\\out\\cli\.js"',
    re.IGNORECASE,
)
_EDITOR_EXECUTABLES = frozenset(
    {
        "cursor.exe",
        "code.exe",
        "code - insiders.exe",
        "cursor",
        "code",
        "code - insiders",
        "code-insiders",
        "electron",
    }
)
# Longest match wins so "code" does not cut "code - insiders".
_MAC_EDITOR_BASENAMES = (
    "code - insiders",
    "code-insiders",
    "cursor",
    "electron",
    "code",
)
# User installs live under %LOCALAPPDATA%\Programs. Machine installs do not.
_USER_EDITOR_IMAGES = (
    ("Programs", "cursor", "Cursor.exe"),
    ("Programs", "Microsoft VS Code", "Code.exe"),
    ("Programs", "Microsoft VS Code Insiders", "Code - Insiders.exe"),
)
_MACHINE_EDITOR_IMAGES = (
    ("cursor", "Cursor.exe"),
    ("Microsoft VS Code", "Code.exe"),
    ("Microsoft VS Code Insiders", "Code - Insiders.exe"),
)
_MAC_EDITOR_IMAGES = (
    ("Cursor.app", "Contents", "MacOS", "Cursor"),
    ("Visual Studio Code.app", "Contents", "MacOS", "Electron"),
    ("Visual Studio Code - Insiders.app", "Contents", "MacOS", "Electron"),
)
_POSIX_EDITOR_BINARIES = (
    "/usr/bin/cursor",
    "/usr/bin/code",
    "/usr/bin/code-insiders",
    "/snap/bin/cursor",
    "/snap/bin/code",
)
_MAC_APPLICATIONS = "Applications"
_MAC_SYSTEM_APPLICATIONS = "/Applications"
_ENV_LOCAL_APP_DATA = "LOCALAPPDATA"
_ENV_PROGRAM_FILES = "ProgramFiles"
_ENV_PROGRAM_FILES_X86 = "ProgramFiles(x86)"
_PACKAGE_JSON = "package.json"
_EXTENSION_FILES = (
    _PACKAGE_JSON,
    "extension.js",
    "progress-model.js",
    "README.md",
)
_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
<Metadata>
<Identity Language="en-US" Id="{identifier}" Version="{version}" Publisher="{publisher}" />
<DisplayName>{display_name}</DisplayName>
<Description xml:space="preserve">{description}</Description>
<Tags></Tags>
<Categories>Other</Categories>
<GalleryFlags>Public</GalleryFlags>
<Properties>
<Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}" />
<Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />
<Property Id="Microsoft.VisualStudio.Code.ExecutesCode" Value="true" />
</Properties>
</Metadata>
<Installation>
<InstallationTarget Id="Microsoft.VisualStudio.Code"/>
</Installation>
<Dependencies/>
<Assets>
<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
<Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/readme.md" Addressable="true" />
</Assets>
</PackageManifest>
"""
_CONTENT_TYPES = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension=".js" ContentType="application/javascript"/><Default Extension=".json" ContentType="application/json"/><Default Extension=".md" ContentType="text/markdown"/><Default Extension=".vsixmanifest" ContentType="text/xml"/></Types>
"""


class _ProcessEntry(ctypes.Structure):
    """One Toolhelp process row, including its parent id and executable name."""

    _fields_ = (
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * _MAX_PATH),
    )


def extension_directory() -> Path:
    """Return the progress extension source, preferring the checkout copy."""
    package = Path(__file__).resolve().parents[1]
    checkout = package.parent / "editor-progress"
    if (checkout / "package.json").is_file():
        return checkout
    return package / "editor_progress"


def write_vsix(path: Path) -> None:
    """Write a VSIX from the current extension source, versioned as this server."""
    source = extension_directory()
    package = json.loads((source / "package.json").read_text(encoding="utf-8"))
    package["version"] = __version__
    manifest = _MANIFEST.format(
        identifier=package["name"],
        version=__version__,
        publisher=package["publisher"],
        display_name=package["displayName"],
        description=package["description"],
        engine=package["engines"]["vscode"],
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", _CONTENT_TYPES)
        archive.writestr("extension.vsixmanifest", manifest)
        for name in _EXTENSION_FILES:
            arcname = (
                "extension/readme.md" if name == "README.md" else f"extension/{name}"
            )
            if name == _PACKAGE_JSON:
                archive.writestr(arcname, json.dumps(package, indent=2) + "\n")
            else:
                archive.write(source / name, arcname)


def editor_command(
    start: int, parents: dict[int, tuple[int, str]], images: dict[int, Path]
) -> list[str] | None:
    """Return the editor CLI for the nearest Cursor or VS Code ancestor."""
    current = start
    for _ in range(_MAX_PARENT_PROCESSES):
        row = parents.get(current)
        if row is None:
            return None
        parent, name = row
        image = images.get(current)
        if name.lower() in _EDITOR_EXECUTABLES and image is not None:
            cli = _editor_cli(image)
            if cli is not None:
                return [str(image), str(cli)]
        if parent == current:
            return None
        current = parent
    return None


def _owning_editor_command() -> list[str] | None:
    """Return the editor CLI for this process's parent, if it is an editor."""
    if sys.platform == "win32":
        tree = _windows_process_tree()
    else:
        tree = _posix_process_tree()
    return editor_command(os.getppid(), *tree)


def leave_owning_editor_directory() -> None:
    """Move off the editor install folder without installing an extension.

    A unit test does nothing. Identification failure is logged and ignored.
    """
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    try:
        command = _owning_editor_command()
    except OSError, ValueError, subprocess.TimeoutExpired:
        logger.warning(_LOG_COULD_NOT_IDENTIFY_THE_EDITOR_PROCESS, exc_info=True)
        return
    if command is None:
        return
    leave_editor_directory(Path(command[0]))


def install_editor_progress_extensions() -> bool:
    """Return whether every detected VS Code and Cursor has the bundled version.

    The Windows installer calls this from a standalone shell, so the parent
    process is not an editor. A portable editor that launched this process is
    included as well. The MCP server does not call this. A unit test does
    nothing, and the explicit off switch skips only the install.
    """
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    if os.environ.get(_INSTALL_SWITCH, "on").lower() in _DISABLED:
        leave_owning_editor_directory()
        return False
    commands = _progress_install_commands()
    if not commands:
        logger.warning(_NO_EDITOR_CLI_MESSAGE)
        return False
    verified = True
    for command in commands:
        leave_editor_directory(Path(command[0]))
        try:
            if not _install_with_command(command):
                verified = False
        except Exception:
            logger.warning(_LOG_COULD_NOT_INSTALL_THE_PROGRESS_EXTENSION, exc_info=True)
            verified = False
    return verified


def _progress_install_commands() -> list[list[str]]:
    """Return the owning editor, then every other installed editor CLI."""
    commands: list[list[str]] = []
    seen: set[str] = set()

    def add(command: list[str] | None) -> None:
        """Keep the first command for each editor executable."""
        if command is None:
            return
        key = os.path.normcase(str(Path(command[0])))
        if key in seen:
            return
        seen.add(key)
        commands.append(command)

    try:
        add(_owning_editor_command())
    except OSError, ValueError, subprocess.TimeoutExpired:
        logger.warning(_LOG_COULD_NOT_IDENTIFY_THE_EDITOR_PROCESS, exc_info=True)
    for command in _editor_commands_for_images(_installed_editor_images()):
        add(command)
    return commands


def _installed_editor_images() -> list[Path]:
    """Return Cursor and VS Code executables in the usual install folders."""
    if sys.platform == "win32":
        found = []
        local = os.environ.get(_ENV_LOCAL_APP_DATA)
        if local:
            found.extend(_images_under(Path(local), _USER_EDITOR_IMAGES))
        for name in (_ENV_PROGRAM_FILES, _ENV_PROGRAM_FILES_X86):
            root = os.environ.get(name)
            if root:
                found.extend(_images_under(Path(root), _MACHINE_EDITOR_IMAGES))
        return found
    if sys.platform == "darwin":
        homes = (Path(_MAC_SYSTEM_APPLICATIONS), Path.home() / _MAC_APPLICATIONS)
        return [
            image for home in homes for image in _images_under(home, _MAC_EDITOR_IMAGES)
        ]
    return [Path(path) for path in _POSIX_EDITOR_BINARIES if Path(path).is_file()]


def _images_under(root: Path, relatives: tuple[tuple[str, ...], ...]) -> list[Path]:
    """Return the editor executables that exist under one install root."""
    images = []
    for relative in relatives:
        image = root.joinpath(*relative)
        if image.is_file():
            images.append(image)
    return images


def _editor_commands_for_images(images: list[Path]) -> list[list[str]]:
    """Pair each editor executable with the CLI beside it."""
    commands = []
    for image in images:
        cli = _editor_cli(image)
        if cli is not None:
            commands.append([str(image), str(cli)])
    return commands


def install_progress_extension() -> None:
    """Install the progress extension into the editor that owns this process.

    The MCP server does not call this. The process also leaves the editor's
    installation folder if it was started there, so an editor update can
    replace that folder. A unit test does nothing, and the explicit off
    switch skips only the install. Failure is logged.
    """
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    try:
        command = _owning_editor_command()
    except OSError, ValueError, subprocess.TimeoutExpired:
        logger.warning(_LOG_COULD_NOT_IDENTIFY_THE_EDITOR_PROCESS, exc_info=True)
        return
    if command is None:
        logger.warning(_NO_EDITOR_CLI_MESSAGE)
        return
    leave_editor_directory(Path(command[0]))
    if os.environ.get(_INSTALL_SWITCH, "on").lower() in _DISABLED:
        return
    try:
        _install_with_command(command)
    except Exception:
        logger.warning(_LOG_COULD_NOT_INSTALL_THE_PROGRESS_EXTENSION, exc_info=True)


def editor_install_root(image: Path) -> Path:
    """Return the folder an editor update replaces: the .app bundle or the exe's folder."""
    for parent in image.parents:
        if parent.suffix.lower() == _MAC_APP_SUFFIX:
            return parent
    return image.parent


def leave_editor_directory(image: Path, cwd: Path | None = None) -> Path | None:
    """Move this process out of the editor's installation folder, if it is inside.

    On Windows a process's working directory cannot be deleted or renamed, so a
    server started there would block the editor update. The new directory is
    that folder's parent, which keeps Git checkout discovery unchanged because
    the installation folder holds no checkout. Returns the new directory.
    """
    current = (cwd or Path.cwd()).resolve()
    root = editor_install_root(image.resolve())
    if not current.is_relative_to(root):
        return None
    if any(
        (folder / _GIT_DIRECTORY).exists()
        for folder in (current, *current.parents)
        if folder.is_relative_to(root)
    ):
        return None
    try:
        os.chdir(root.parent)
    except OSError:
        logger.warning(_LOG_COULD_NOT_LEAVE_EDITOR_DIRECTORY, root, exc_info=True)
        return None
    logger.info(_LOG_LEFT_EDITOR_DIRECTORY, root, root.parent)
    return root.parent


@contextmanager
def _editor_install_lock(editor: str) -> Generator[None]:
    """Serialize installs that share one editor's extension directory."""
    override = os.environ.get(_INSTALL_LOCK_ENV)
    directory = (
        Path(override) if override else Path.home() / ".cache" / "gitlab-security-mcp"
    )
    directory.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(os.path.normcase(editor).encode()).hexdigest()[
        :_INSTALL_LOCK_ID_LENGTH
    ]
    path = directory / f"progress-install-{digest}.lock"
    with cross_process_lock(path):
        yield


def _editor_cli(image: Path) -> Path | None:
    """Find cli.js beside a Linux or Windows binary, or inside a macOS app."""
    candidates = (
        image.parent / _CLI_JS,
        image.parent.parent / _MAC_CLI_JS,
        image.parent.parent / _CLI_JS,
    )
    for cli in candidates:
        if cli.is_file():
            return cli
    launcher_name = _WINDOWS_LAUNCHERS.get(image.name.lower())
    if launcher_name is None:
        return None
    launcher = image.parent / _WINDOWS_LAUNCHER_DIRECTORY / launcher_name
    if not launcher.is_file():
        return None
    raw = read_bounded(launcher, _MAX_LAUNCHER_BYTES)
    if raw is None:
        logger.warning(_OVERSIZED_LAUNCHER_MESSAGE, _MAX_LAUNCHER_BYTES, launcher)
        return None
    match = _VERSIONED_CLI.search(raw.decode("utf-8"))
    if match is not None:
        cli = image.parent / match["version"] / _CLI_JS
        if cli.is_file():
            return cli
    return None


def _install_with_command(command: list[str]) -> bool:
    """Install and verify the bundled VSIX unless it is already installed."""
    global _reload_required_version
    package = json.loads(
        (extension_directory() / _PACKAGE_JSON).read_text(encoding="utf-8")
    )
    identity = f"{package['publisher']}.{package['name']}"
    bundled = __version__
    with _editor_install_lock(command[0]), TemporaryDirectory() as directory:
        child_env = os.environ.copy()
        child_env.pop("VSCODE_DEV", None)
        child_env["ELECTRON_RUN_AS_NODE"] = "1"
        installed = _installed_version(command, child_env, identity)
        if installed == bundled:
            logger.info(_LOG_EXTENSION_CURRENT, bundled, command[0])
            return True
        vsix = Path(directory) / "gitlab-security-progress.vsix"
        write_vsix(vsix)
        try:
            completed = run_for_lifetime(
                [*command, "--install-extension", str(vsix), "--force"],
                check=False,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_INSTALL_TIMEOUT_SECONDS,
                env=child_env,
            )
        except OSError, subprocess.TimeoutExpired:
            logger.warning(_LOG_COULD_NOT_INSTALL_THE_PROGRESS_EXTENSION, exc_info=True)
            return False
        if completed.returncode != 0:
            logger.warning(
                _LOG_PROGRESS_EXTENSION_INSTALL_EXITED,
                completed.returncode,
                (completed.stderr or completed.stdout).strip(),
            )
            return False
        actual = _installed_version(command, child_env, identity)
        if actual != bundled:
            logger.warning(
                _LOG_EXTENSION_VERSION_UNVERIFIED, command[0], bundled, actual
            )
            return False
    logger.info(_LOG_INSTALLED_THE_PROGRESS_EXTENSION_INTO, command[0])
    if installed is not None:
        # An open window keeps running the older extension until it reloads.
        _reload_required_version = bundled
        logger.info(_LOG_EXTENSION_RELOAD_REQUIRED, installed, bundled)
    return True


def reload_required_version() -> str | None:
    """Return the progress extension version that needs a window reload, if any."""
    return _reload_required_version


def _installed_version(
    command: list[str], env: dict[str, str], identity: str
) -> str | None:
    """Ask the editor which version of this extension is installed, if any."""
    try:
        completed = run_for_lifetime(
            [*command, "--list-extensions", "--show-versions"],
            check=False,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_INSTALL_TIMEOUT_SECONDS,
            env=env,
        )
    except OSError, subprocess.TimeoutExpired:
        logger.warning(_LOG_EXTENSION_LIST_FAILED, exc_info=True)
        return None
    if completed.returncode != 0:
        logger.warning(_LOG_EXTENSION_LIST_EXIT, completed.returncode)
        return None
    for line in completed.stdout.splitlines():
        name, separator, version = line.strip().partition("@")
        if separator and name.lower() == identity.lower():
            return version
    return None


def _posix_process_tree() -> tuple[dict[int, tuple[int, str]], dict[int, Path]]:
    """Map processes from Linux /proc, or from ps on macOS."""
    proc = Path("/proc")
    if proc.is_dir():
        return _linux_process_tree(proc)
    completed = run_for_lifetime(
        ["ps", "-axww", "-o", "pid=,ppid=,command="],
        check=False,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_PS_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0:
        raise OSError(completed.stderr.strip() or _RAISE_PS_FAILED)
    return _process_tree_from_ps(completed.stdout)


def _linux_process_tree(
    proc: Path,
) -> tuple[dict[int, tuple[int, str]], dict[int, Path]]:
    """Read parent links and editor executable paths from a /proc tree."""
    parents: dict[int, tuple[int, str]] = {}
    images: dict[int, Path] = {}
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            parsed = _proc_stat((entry / "stat").read_text(encoding="utf-8"))
        except OSError, ValueError:
            continue
        if parsed is None:
            continue
        name, parent = parsed
        parents[pid] = (parent, name)
        if name.lower() not in _EDITOR_EXECUTABLES:
            continue
        try:
            images[pid] = _linked_executable(entry)
        except OSError:
            continue
    return parents, images


def _linked_executable(entry: Path) -> Path:
    """Return the executable a Linux /proc pid directory points at."""
    return Path(os.readlink(entry / "exe"))


def _proc_stat(text: str) -> tuple[str, int] | None:
    """Return the comm name and parent pid from one /proc stat record."""
    start = text.find("(")
    end = text.rfind(")")
    if start < 0 or end <= start:
        return None
    fields = text[end + 2 :].split()
    if len(fields) < 2:
        return None
    return text[start + 1 : end], int(fields[1])


def _process_tree_from_ps(
    text: str,
) -> tuple[dict[int, tuple[int, str]], dict[int, Path]]:
    """Parse `ps` pid, parent, and command columns into the editor walk."""
    parents: dict[int, tuple[int, str]] = {}
    images: dict[int, Path] = {}
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            parent = int(parts[1])
        except ValueError:
            continue
        command = parts[2].strip()
        image = _image_from_ps_command(command)
        name = image.name if image is not None else command.split(" ", 1)[0]
        if not name:
            continue
        parents[pid] = (parent, name)
        if image is not None and name.lower() in _EDITOR_EXECUTABLES:
            images[pid] = image
    return parents, images


def _unquote_ps_command(command: str) -> str:
    """Drop one pair of shell quotes around the executable in a ps command."""
    text = command.strip()
    if not text or text[0] not in _PS_QUOTES:
        return text
    quote = text[0]
    end = text.find(quote, 1)
    if end < 0:
        return text[1:]
    return text[1:end] + text[end + 1 :]


def _image_from_ps_command(command: str) -> Path | None:
    """Keep the executable path, including a macOS path that contains spaces."""
    command = _unquote_ps_command(command)
    marker = command.find(_MAC_EXECUTABLE_MARKER)
    if marker >= 0:
        start = 0 if command.startswith("/") else command.rfind(" ", 0, marker) + 1
        tail = command[marker + len(_MAC_EXECUTABLE_MARKER) :]
        name_length = _macos_editor_name_length(tail)
        if name_length is None:
            end = command.find(" ", marker + len(_MAC_EXECUTABLE_MARKER))
            text = command[start:] if end < 0 else command[start:end]
        else:
            text = command[start : marker + len(_MAC_EXECUTABLE_MARKER) + name_length]
        return Path(text) if text else None
    token = command.split(" ", 1)[0]
    if token.startswith("/"):
        if Path(token).is_file():
            return Path(token)
        spaced = _posix_executable_with_spaces(command)
        return spaced if spaced is not None else Path(token)
    return None


def _posix_executable_with_spaces(command: str) -> Path | None:
    """Return an absolute executable whose path contains spaces, when it exists."""
    end = 0
    while True:
        end = command.find(" ", end + 1)
        candidate = command if end < 0 else command[:end]
        if candidate.startswith("/") and Path(candidate).is_file():
            return Path(candidate)
        if end < 0:
            return None


def _macos_editor_name_length(tail: str) -> int | None:
    """Return the editor basename length, keeping spaces that belong to the name."""
    lowered = tail.lower()
    matches = [
        len(base)
        for base in _MAC_EDITOR_BASENAMES
        if lowered.startswith(base)
        and (len(tail) == len(base) or tail[len(base)] == " ")
    ]
    if not matches:
        return None
    return max(matches)


def _windows_process_tree() -> tuple[dict[int, tuple[int, str]], dict[int, Path]]:
    """Map each process to its parent and, for editors, its executable path."""
    kernel = _kernel32()
    snapshot = kernel.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        raise OSError(_RAISE_PROCESS_SNAPSHOT_FAILED)
    parents: dict[int, tuple[int, str]] = {}
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(entry)
        if not kernel.Process32FirstW(snapshot, ctypes.byref(entry)):
            raise OSError(_RAISE_PROCESS_SNAPSHOT_EMPTY)
        while True:
            parents[int(entry.th32ProcessID)] = (
                int(entry.th32ParentProcessID),
                entry.szExeFile,
            )
            if not kernel.Process32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel.CloseHandle(snapshot)
    images = {
        pid: image
        for pid, (_parent, name) in parents.items()
        if name.lower() in _EDITOR_EXECUTABLES
        and (image := _process_image(pid)) is not None
    }
    return parents, images


def _kernel32() -> ctypes.WinDLL:
    """Return kernel32 with the process APIs this installer calls."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
    kernel.Process32FirstW.restype = wintypes.BOOL
    kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
    kernel.Process32NextW.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
    return kernel


def _process_image(pid: int) -> Path | None:
    """Return one process executable path, or None when Windows will not say."""
    kernel = _kernel32()
    handle = kernel.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(_MAX_IMAGE_PATH_CHARS)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return None
        return Path(buffer.value)
    finally:
        kernel.CloseHandle(handle)
