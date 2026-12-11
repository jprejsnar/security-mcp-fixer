"""Verify Windows installer prechecks without changing an installed environment."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

INSTALLER = Path(__file__).resolve().parents[1] / "Install-GitLabSecurityMcp.ps1"
REGISTER_EDITORS = "Register-SelectedEditors"
REGISTER_EDITOR_MCP = "Register-EditorMcp"
UPDATE_PRODUCT_LAUNCHERS = "Update-PreviousProductLaunchers"
UPDATE_PRODUCT_CONFIGURATION = "Update-ProductLauncherConfiguration"
TEST_PRODUCT_LAUNCHER = "Test-ProductLauncher"
COPILOT_HOME_ENV = "COPILOT_HOME"
CONFIGURE_EDITORS_FLAG = "-ConfigureEditors"
RESTART_EDITORS_FLAG = "-RestartEditors"
ASSERT_PYTHON_FLOOR = "Assert-PythonFloorInstalled"
PYTHON_POPUP_MARKER = "Python prerequisite popup:"
PYTHON_FLOOR_ERROR = "Python 3.15.2 or newer is not installed"
CLOSE_EDITORS = "Close-EditorsForUpgrade"
EDITOR_EXIT_TIMEOUT = 30
EDITOR_WAIT_FAILURE = "Simulated editor exit failure."
EDITOR_GRACEFUL = "graceful"
EDITOR_FORCE_DECLINED = "declined"
EDITOR_FORCE_APPROVED = "approved"
EDITOR_WAIT_ERROR = "wait_error"
pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows installer")


def _shell(name):
    """Skip a PowerShell runtime only when it is unavailable on the test host."""
    executable = shutil.which(name)
    if executable is None:
        pytest.skip(f"{name} is not installed")
    return executable


def _quote(path):
    """Quote literal fixture paths for both supported PowerShell runtimes."""
    return "'" + str(path).replace("'", "''") + "'"


def _windows_powershell():
    """Return the Windows PowerShell 5.1 executable shipped with Windows."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    executable = (
        Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    )
    if not executable.is_file():
        pytest.skip("Windows PowerShell 5.1 is not installed")
    return str(executable)


def _skip_unless_powershell7_available(executable):
    """Success paths need PowerShell 7, either as the host or as pwsh on PATH."""
    if Path(executable).name.lower() == "pwsh.exe":
        return
    if shutil.which("pwsh") is None:
        pytest.skip("PowerShell 7 is not installed")


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
def test_installer_reports_locked_launcher_before_changing_files(tmp_path, shell):
    """A real Windows sharing violation must explain how to release the server."""
    # Arrange
    executable = _shell(shell)
    _skip_unless_powershell7_available(executable)
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    scripts = install / "Scripts"
    scripts.mkdir(parents=True)
    launcher = scripts / "gitlab-security-mcp.exe"
    launcher.write_bytes(b"Locked launcher fixture.")
    command = (
        f"$lock = [IO.File]::Open({_quote(launcher)}, "
        "[IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None); "
        f"try {{ & {_quote(INSTALLER)} -WheelPath {_quote(wheel)} "
        f"-InstallDirectory {_quote(install)} }} finally {{ $lock.Dispose() }}"
    )

    # Act
    result = subprocess.run(
        [executable, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    assert result.returncode != 0
    assert RESTART_EDITORS_FLAG in result.stdout + result.stderr
    assert "standalone PowerShell" in result.stdout + result.stderr
    assert launcher.read_bytes() == b"Locked launcher fixture."
    assert not (scripts / "python.exe").exists()


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
def test_installer_whatif_does_not_create_an_environment(tmp_path, shell):
    """An unlocked preflight preview must not create a venv or invoke pip."""
    # Arrange
    executable = _shell(shell)
    _skip_unless_powershell7_available(executable)
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"

    # Act
    result = subprocess.run(
        [
            executable,
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(INSTALLER),
            "-WheelPath",
            str(wheel),
            "-InstallDirectory",
            str(install),
            CONFIGURE_EDITORS_FLAG,
            "-WhatIf",
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    assert result.returncode == 0, result.stdout + result.stderr
    assert "What if:" in result.stdout
    assert not install.exists()


@pytest.mark.parametrize("answer", ["yes", ""])
def test_installer_adds_or_updates_local_registrations_only_with_consent(
    tmp_path, answer
):
    """Consent can add a server or switch its launcher without replacing other settings."""
    # Arrange
    appdata = tmp_path / "appdata"
    home = tmp_path / "home"
    vscode = appdata / "Code" / "User" / "mcp.json"
    cursor = home / ".cursor" / "mcp.json"
    vscode.parent.mkdir(parents=True)
    existing = '{"servers":{"other":{"command":"other launcher"}},"inputs":[]}'
    vscode.write_text(existing, encoding="utf-8")
    cursor.parent.mkdir(parents=True)
    original = (
        '{"mcpServers":{"gitlab-security":{"command":"old launcher",'
        '"args":["legacy module"],"env":{"EXAMPLE":"keep"}}}}'
    )
    cursor.write_text(original, encoding="utf-8")
    launcher = tmp_path / "tool folder" / "gitlab-security-mcp.exe"
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$env:APPDATA = {_quote(appdata)}; $env:USERPROFILE = {_quote(home)}; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile({_quote(INSTALLER)}, [ref]$null, [ref]$null); "
        "$ast.FindAll({param($node) "
        "$node -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        f"-and $node.Name -in '{REGISTER_EDITORS}', '{REGISTER_EDITOR_MCP}'"
        "}, $false) | ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }; "
        f"function Read-Host {{ param($Prompt); Write-Host $Prompt; return '{answer}' }}; "
        f"{REGISTER_EDITORS} -LauncherPath {_quote(launcher)}"
    )

    # Act
    result = subprocess.run(
        [_shell("pwsh"), "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    assert result.returncode == 0, result.stdout + result.stderr
    update_prompt = "Update gitlab-security in Cursor / Grok Build (local)"
    args_notice = "This removes its existing launch arguments."
    assert update_prompt in result.stdout
    assert args_notice in result.stdout
    if answer:
        assert json.loads(vscode.read_text(encoding="utf-8")) == {
            "servers": {
                "other": {"command": "other launcher"},
                "gitlab-security": {"command": str(launcher), "type": "stdio"},
            },
            "inputs": [],
        }
        assert json.loads(cursor.read_text(encoding="utf-8")) == {
            "mcpServers": {
                "gitlab-security": {
                    "command": str(launcher),
                    "env": {"EXAMPLE": "keep"},
                },
            },
        }
    else:
        assert vscode.read_text(encoding="utf-8") == existing
        assert cursor.read_text(encoding="utf-8") == original


@pytest.mark.parametrize("custom_home", [False, True])
def test_previous_product_launcher_is_replaced_without_a_prompt(
    tmp_path, monkeypatch, custom_home
):
    """All three editor registrations follow the installed server version."""
    # Arrange
    appdata = tmp_path / "appdata"
    home = tmp_path / "home"
    vscode = appdata / "Code" / "User" / "mcp.json"
    cursor = home / ".cursor" / "mcp.json"
    copilot_home = tmp_path / "custom Copilot" if custom_home else home / ".copilot"
    copilot = copilot_home / "mcp-config.json"
    if custom_home:
        monkeypatch.setenv(COPILOT_HOME_ENV, str(copilot_home))
    else:
        monkeypatch.delenv(COPILOT_HOME_ENV, raising=False)
    vscode.parent.mkdir(parents=True)
    cursor.parent.mkdir(parents=True)
    copilot_home.mkdir(parents=True)
    old = (
        tmp_path / "gitlab-security-mcp-1.0.121" / "Scripts" / "gitlab-security-mcp.exe"
    )
    installed = tmp_path / "gitlab-security-mcp" / "Scripts" / "gitlab-security-mcp.exe"
    vscode.write_text(
        json.dumps(
            {
                "servers": {
                    "gitlab-security": {
                        "type": "stdio",
                        "command": str(old),
                        "args": [],
                        "env": {"GITLAB_TOKEN": "${env:GITLAB_TOKEN}"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    existing = {
        "command": str(old),
        "args": [],
        "env": {"GITLAB_TOKEN": "${GITLAB_TOKEN}"},
        "tools": ["*"],
    }
    for path in (cursor, copilot):
        path.write_text(
            json.dumps({"mcpServers": {"gitlab-security": existing}}),
            encoding="utf-8",
        )
    names = (
        f"'{UPDATE_PRODUCT_LAUNCHERS}', '{UPDATE_PRODUCT_CONFIGURATION}', "
        f"'{TEST_PRODUCT_LAUNCHER}'"
    )
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$env:APPDATA = {_quote(appdata)}; $env:USERPROFILE = {_quote(home)}; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile({_quote(INSTALLER)}, [ref]$null, [ref]$null); "
        "$ast.FindAll({param($node) "
        "$node -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        f"-and $node.Name -in {names}"
        "}, $false) | ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }; "
        "function Read-Host { throw 'A previous product launcher does not need a prompt.' }; "
        f"{UPDATE_PRODUCT_LAUNCHERS} -LauncherPath {_quote(installed)}"
    )

    # Act
    result = subprocess.run(
        [_shell("pwsh"), "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(vscode.read_text(encoding="utf-8"))["servers"][
        "gitlab-security"
    ] == {
        "type": "stdio",
        "command": str(installed),
        "env": {"GITLAB_TOKEN": "${env:GITLAB_TOKEN}"},
    }
    for path in (cursor, copilot):
        assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"][
            "gitlab-security"
        ] == {
            "command": str(installed),
            "env": existing["env"],
            "tools": existing["tools"],
        }


@pytest.mark.parametrize(
    "outcome",
    [EDITOR_GRACEFUL, EDITOR_FORCE_DECLINED, EDITOR_FORCE_APPROVED, EDITOR_WAIT_ERROR],
)
def test_restart_editors_waits_before_returning_reopen_paths(tmp_path, outcome):
    """Gracefully close Windows editors; stop only consented remaining PIDs."""
    # Arrange
    editor = tmp_path / "Code - Insiders.exe"
    editor.touch()
    answer = "y" if outcome == EDITOR_FORCE_APPROVED else ""
    first_wait = (
        f"throw {_quote(EDITOR_WAIT_FAILURE)}"
        if outcome == EDITOR_WAIT_ERROR
        else "$window.HasExited = $true; $helper.HasExited = $true"
        if outcome == EDITOR_GRACEFUL
        else (
            "$window.HasExited = $true; "
            "throw [System.TimeoutException]::new('Mocked editor shutdown timeout')"
        )
    )
    command = (
        "$ErrorActionPreference = 'Stop'; $env:TERM_PROGRAM = ''; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile({_quote(INSTALLER)}, [ref]$null, [ref]$null); "
        "$definition = $ast.Find({param($node) "
        "$node -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        f"-and $node.Name -eq '{CLOSE_EDITORS}'"
        "}, $false); . ([scriptblock]::Create($definition.Extent.Text)); "
        "$script:closed = $false; "
        "$script:waited = $false; "
        "$window = [pscustomobject]@{SessionId = 1; Id = 100; MainWindowHandle = 1; "
        f"Path = {_quote(editor)}; HasExited = $false; ProcessName = 'Code - Insiders'}}; "
        "$helper = [pscustomobject]@{SessionId = 1; Id = 200; MainWindowHandle = 0; "
        "HasExited = $false; ProcessName = 'Cursor'}; "
        "$otherSession = [pscustomobject]@{SessionId = 2; Id = 300; MainWindowHandle = 1; "
        "HasExited = $false; ProcessName = 'Code'}; "
        "$window | Add-Member ScriptMethod CloseMainWindow "
        "{$script:closed = $true; return $false}; "
        "function Get-Process { param($Id, $ErrorAction) "
        "if ($Id) {[pscustomobject]@{SessionId = 1}} else { "
        "@($window, $helper, $otherSession) | Where-Object { -not $_.HasExited } "
        "} }; "
        "function Wait-Process { [CmdletBinding()] param("
        "[Parameter(ValueFromPipeline)] $InputObject, $Timeout) "
        "process { "
        f"if (-not $script:closed -or $Timeout -ne {EDITOR_EXIT_TIMEOUT} -or $InputObject.Id -eq 300) "
        "{ throw 'Invalid close order, timeout, or process' } "
        "} end { if (-not $script:waited) { $script:waited = $true; "
        f"{first_wait} }} }} }}; "
        "function Read-Host { param($Prompt) Write-Host $Prompt; "
        f"return '{answer}' }}; "
        "function Stop-Process { [CmdletBinding(SupportsShouldProcess)] param($Id, [switch]$Force) "
        "if ($Id -ne $helper.Id -or -not $Force) { throw 'Unexpected force-close' }; "
        '$helper.HasExited = $true; Write-Host "Stopped PID $Id" }; '
        f"{CLOSE_EDITORS}"
    )

    # Act
    result = subprocess.run(
        [_shell("pwsh"), "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    assert "Close it normally now; the installer will wait." in result.stdout
    assert ("Force-close the remaining editor processes" in result.stdout) == (
        outcome in {EDITOR_FORCE_APPROVED, EDITOR_FORCE_DECLINED}
    )
    assert ("Stopped PID 200" in result.stdout) == (outcome == EDITOR_FORCE_APPROVED)
    if outcome in {EDITOR_FORCE_DECLINED, EDITOR_WAIT_ERROR}:
        assert result.returncode != 0
        assert (
            EDITOR_WAIT_FAILURE
            if outcome == EDITOR_WAIT_ERROR
            else "Force-close declined"
        ) in result.stderr
        assert str(editor) not in result.stdout
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert str(editor) in result.stdout.splitlines()


def test_installer_stops_when_powershell_7_is_not_installed(tmp_path):
    """A Windows PowerShell 5.1 launch must not create an environment without pwsh."""
    # Arrange
    executable = _windows_powershell()
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    command = (
        f"$env:PATH = {_quote(str(Path(system_root) / 'System32'))}; "
        f"& {_quote(INSTALLER)} -WheelPath {_quote(wheel)} "
        f"-InstallDirectory {_quote(install)}"
    )

    # Act
    result = subprocess.run(
        [executable, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    # Assert
    combined = result.stdout + result.stderr
    assert result.returncode != 0
    assert "PowerShell 7 (pwsh) is not installed" in combined
    assert not install.exists()


def _restricted_command(path_dirs, wheel, install):
    """Build a launcher command whose PATH contains only the named directories."""
    path_value = ";".join(path_dirs)
    return (
        f"$env:PATH = {_quote(path_value)}; "
        f"& {_quote(INSTALLER)} -WheelPath {_quote(wheel)} "
        f"-InstallDirectory {_quote(install)}"
    )


def _run_restricted(executable, command):
    """Run one installer precheck with a narrowed PATH."""
    return subprocess.run(
        [executable, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


def test_installer_stops_when_the_python_floor_is_not_installed(tmp_path):
    """PowerShell 7 alone must not create an environment when Python is missing."""
    # Arrange
    executable = _shell("pwsh")
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    command = _restricted_command(
        [str(Path(executable).parent), str(system32)], wheel, install
    )

    # Act
    result = _run_restricted(executable, command)

    # Assert
    combined = result.stdout + result.stderr
    assert result.returncode != 0
    assert PYTHON_FLOOR_ERROR in combined
    assert not install.exists()


@pytest.mark.parametrize("version", [None, "3.15.1"])
def test_python_floor_requests_popup_for_missing_or_old_python(tmp_path, version):
    """Request a desktop error before failing, without opening a modal in tests."""
    # Arrange
    executable = _shell("pwsh")
    probe = "$null" if version is None else f"[version]{_quote(version)}"
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile({_quote(INSTALLER)}, [ref]$null, [ref]$null); "
        "$definition = $ast.Find({param($node) "
        "$node -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        f"-and $node.Name -eq '{ASSERT_PYTHON_FLOOR}'"
        "}, $false); . ([scriptblock]::Create($definition.Extent.Text)); "
        "function Get-Command { [pscustomobject]@{Source='fake-py.exe'} }; "
        f"function Get-PythonVersion {{ return {probe} }}; "
        "function Show-PythonPrerequisiteError { param($Message); "
        f'Write-Output "{PYTHON_POPUP_MARKER} $Message" }}; '
        f"{ASSERT_PYTHON_FLOOR} -ExistingPython {_quote(tmp_path / 'python.exe')}"
    )

    # Act
    result = _run_restricted(executable, command)

    # Assert
    assert result.returncode != 0
    assert f"{PYTHON_POPUP_MARKER} Installation blocked: {PYTHON_FLOOR_ERROR}" in (
        result.stdout
    )
    assert "python.org" in result.stdout
    assert PYTHON_FLOOR_ERROR in result.stderr


def _python_314(executable):
    """Skip when this host cannot build a Python 3.14 environment."""
    probe = subprocess.run(
        [executable, "-3.14", "-c", "import sys"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip("Python 3.14 is not installed")


def test_installer_whatif_keeps_an_environment_older_than_the_python_floor(tmp_path):
    """Previewing an upgrade must not delete a Python older than the floor."""
    # Arrange
    executable = _shell("pwsh")
    py = shutil.which("py")
    if py is None:
        pytest.skip("py launcher is not installed")
    _python_314(py)
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    created = subprocess.run(
        [py, "-3.14", "-m", "venv", str(install)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    if created.returncode != 0:
        pytest.skip(created.stderr or "Python 3.14 could not create an environment")
    python = install / "Scripts" / "python.exe"

    # Act
    result = subprocess.run(
        [
            executable,
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(INSTALLER),
            "-WheelPath",
            str(wheel),
            "-InstallDirectory",
            str(install),
            "-WhatIf",
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )

    # Assert
    assert result.returncode == 0, result.stdout + result.stderr
    assert "What if:" in result.stdout
    assert python.is_file()


def test_installer_keeps_an_old_environment_when_the_python_floor_is_missing(
    tmp_path,
):
    """An older environment stays in place when Python 3.15.2 is unavailable."""
    # Arrange
    executable = _shell("pwsh")
    py = shutil.which("py")
    if py is None:
        pytest.skip("py launcher is not installed")
    _python_314(py)
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    created = subprocess.run(
        [py, "-3.14", "-m", "venv", str(install)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    if created.returncode != 0:
        pytest.skip(created.stderr or "Python 3.14 could not create an environment")
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    command = _restricted_command(
        [str(Path(executable).parent), str(system32)], wheel, install
    )

    # Act
    result = _run_restricted(executable, command)

    # Assert
    combined = result.stdout + result.stderr
    assert result.returncode != 0
    assert "Python 3.15.2 or newer is not installed" in combined
    assert (install / "Scripts" / "python.exe").is_file()


def test_installer_stops_when_git_is_not_installed(tmp_path):
    """The Python floor must not create an environment when Git is missing."""
    # Arrange
    executable = _shell("pwsh")
    py = shutil.which("py")
    if py is None:
        pytest.skip("py launcher is not installed")
    wheel = tmp_path / "gitlab_security_mcp-1.0.2-py3-none-any.whl"
    wheel.write_bytes(b"Preflight fixture; not installed.")
    install = tmp_path / "install directory"
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    command = _restricted_command(
        [str(Path(executable).parent), str(Path(py).parent), str(system32)],
        wheel,
        install,
    )

    # Act
    result = _run_restricted(executable, command)

    # Assert
    combined = result.stdout + result.stderr
    assert result.returncode != 0
    assert "Git is not installed" in combined
    assert not install.exists()
