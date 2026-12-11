[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string] $WheelPath,
    [string] $InstallDirectory = (Join-Path $env:USERPROFILE 'Tools\gitlab-security-mcp'),
    [switch] $ConfigureEditors,
    [switch] $RestartEditors,
    [switch] $EnableAuditContinuation,
    [string[]] $ApproveToolsForRepository = @()
)

$ErrorActionPreference = 'Stop'
$script:RecreateEnvironment = $false
$wheelItem = Get-Item -LiteralPath $WheelPath
$wheel = $wheelItem.FullName
if ($wheelItem.PSIsContainer -or [IO.Path]::GetFileName($wheel) -notmatch '^gitlab_security_mcp-.+\.whl$') {
    throw 'Select a gitlab_security_mcp wheel file.'
}
$installRoot = [IO.Path]::GetFullPath($InstallDirectory)
$python = Join-Path $installRoot 'Scripts\python.exe'
$launcher = Join-Path $installRoot 'Scripts\gitlab-security-mcp.exe'

function Assert-PowerShell7Installed {
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return
    }
    $command = Get-Command -Name pwsh -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -eq $command) {
        throw ('Installation blocked: PowerShell 7 (pwsh) is not installed. ' +
            'Install PowerShell 7, then rerun this installer. ' +
            'Windows PowerShell 5.1 can start this script, but it does not satisfy this prerequisite.')
    }
    $reported = @( & $command.Source -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' )
    $versionText = [string]$reported[0]
    $parsed = [version]'0.0'
    if ($LASTEXITCODE -ne 0 -or
        -not [version]::TryParse($versionText.Trim(), [ref]$parsed) -or
        $parsed.Major -lt 7) {
        throw "Installation blocked: $($command.Source) is not PowerShell 7 or newer."
    }
}

function Get-PythonVersion {
    param(
        [string] $Executable,
        [string[]] $PrefixArguments
    )

    $PSNativeCommandUseErrorActionPreference = $false
    $output = @( & $Executable @PrefixArguments -c "import sys; print('%d.%d.%d' % sys.version_info[:3])" )
    if ($LASTEXITCODE -ne 0 -or $output.Count -eq 0) {
        return $null
    }
    $parsed = [version]'0.0'
    if (-not [version]::TryParse(([string]$output[-1]).Trim(), [ref]$parsed)) {
        return $null
    }
    return $parsed
}

function Show-PythonPrerequisiteError {
    param([string] $Message)

    $nonInteractiveArgument = '-NonInteractive'
    if (-not [Environment]::UserInteractive -or $WhatIfPreference -or
        $nonInteractiveArgument -in [Environment]::GetCommandLineArgs()) {
        return
    }
    $title = 'GitLab Security MCP - Python required'
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $null = [System.Windows.Forms.MessageBox]::Show(
            $Message, $title, [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    catch [System.Management.Automation.RuntimeException] {
        Write-Warning "Could not display the Python prerequisite error: $($_.Exception.Message)"
    }
}

function Assert-PythonFloorInstalled {
    param([string] $ExistingPython)

    $MinimumPython = [version]'3.15.2'
    $missing = ("Installation blocked: Python $MinimumPython or newer is not installed. " +
        'Install the latest Python 3.15.x release from python.org, ' +
        'including the Windows py launcher and pip, then rerun this installer.')
    if (Test-Path -LiteralPath $ExistingPython -PathType Leaf) {
        $version = Get-PythonVersion -Executable $ExistingPython -PrefixArguments @()
        if ($null -ne $version -and $version -ge $MinimumPython) {
            $null = & $ExistingPython -m pip --version
            if ($LASTEXITCODE -ne 0) {
                throw "Installation blocked: pip is not available in $ExistingPython."
            }
            return
        }
        # An older environment can be replaced once py -3.15 meets the floor.
        $script:RecreateEnvironment = $true
    }
    $launcher = Get-Command -Name py -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    $version = $null
    if ($null -ne $launcher) {
        $version = Get-PythonVersion -Executable $launcher.Source -PrefixArguments @('-3.15')
    }
    if ($null -eq $version -or $version -lt $MinimumPython) {
        Show-PythonPrerequisiteError -Message $missing
        throw $missing
    }
    $null = & $launcher.Source -3.15 -c 'import venv, ensurepip'
    if ($LASTEXITCODE -ne 0) {
        throw ('Installation blocked: Python 3.15.2 or newer is installed, but venv or pip is unavailable. ' +
            'Reinstall Python with those features, then rerun this installer.')
    }
}

function Assert-GitInstalled {
    $command = Get-Command -Name git -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -eq $command) {
        throw ('Installation blocked: Git is not installed. ' +
            'Install Git, then rerun this installer.')
    }
    $null = & $command.Source --version
    if ($LASTEXITCODE -ne 0) {
        throw "Installation blocked: Git at $($command.Source) did not run."
    }
}

function Assert-LauncherAvailable {
    param([string] $LauncherPath)

    if (-not (Test-Path -LiteralPath $LauncherPath -PathType Leaf)) {
        return
    }
    try {
        $stream = [IO.File]::Open($LauncherPath, [IO.FileMode]::Open,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $stream.Dispose()
    }
    catch [IO.IOException] {
        $failure = $_.Exception
        while ($null -ne $failure.InnerException) {
            $failure = $failure.InnerException
        }
        if (($failure.HResult -band 0xFFFF) -in 32, 33) {
            Write-Host @"
Installation blocked: the GitLab security MCP server executable is in use.
Locked file: $LauncherPath
"@ -ForegroundColor Yellow
            if (-not $RestartEditors) {
                throw ('Rerun the same command with -RestartEditors from a standalone PowerShell window, ' +
                    'or close all VS Code, Cursor, and Grok Build sessions using this launcher and retry.')
            }
            throw ('The launcher is still locked after the editor shutdown attempt. ' +
                'Close remaining VS Code, Cursor, and Grok Build sessions using it and retry.')
        }
        throw
    }
}

function Register-EditorMcp {
    param(
        [string] $Editor,
        [string] $ConfigPath,
        [string] $ServerKey,
        [string] $LauncherPath
    )

    $serverName = 'gitlab-security'
    $stdioTransport = 'stdio'
    $affirmativeAnswers = @('y', 'yes')

    $exists = Test-Path -LiteralPath $ConfigPath
    $original = if ($exists) { [IO.File]::ReadAllText($ConfigPath) } else { '{}' }
    $config = [System.Text.Json.Nodes.JsonNode]::Parse($original)
    if ($config -isnot [System.Text.Json.Nodes.JsonObject]) {
        throw 'Expected a JSON configuration object.'
    }
    if (-not $config.ContainsKey($ServerKey)) {
        $config.Add($ServerKey, [System.Text.Json.Nodes.JsonObject]::new())
    }
    $servers = $config[$ServerKey]
    if ($servers -isnot [System.Text.Json.Nodes.JsonObject]) {
        throw "Expected a JSON object at '$ServerKey'."
    }
    $updating = $servers.ContainsKey($serverName)
    if ($updating) {
        $entry = $servers[$serverName]
        if ($entry -isnot [System.Text.Json.Nodes.JsonObject]) {
            $invalidEntry = "Expected a JSON object for '$serverName'."
            throw $invalidEntry
        }
        $transport = [string]$entry['type']
        if ($entry.ContainsKey('url') -or
            ($entry.ContainsKey('type') -and $transport -ne $stdioTransport)) {
            $manualReview = "$Editor has a non-stdio $serverName entry at $ConfigPath. Left it unchanged; review it manually."
            Write-Warning $manualReview
            return
        }
        if ([string]$entry['command'] -ieq $LauncherPath) {
            $alreadyConfigured = "$Editor already points to $LauncherPath. Left it unchanged."
            Write-Host $alreadyConfigured
            return
        }
        $argsNotice = if ($entry.ContainsKey('args')) { ' This removes its existing launch arguments.' } else { '' }
        $updatePrompt = "Update $serverName in $Editor at ${ConfigPath} to use $LauncherPath`?$argsNotice [y/N]"
        if ((Read-Host $updatePrompt) -notin $affirmativeAnswers) {
            $updateDeclined = "$Editor registration left unchanged."
            Write-Host $updateDeclined
            return
        }
        $entry['command'] = [System.Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $LauncherPath -Compress))
        $null = $entry.Remove('args')
    }
    else {
        $addPrompt = "Add $serverName to $Editor at ${ConfigPath}? [y/N]"
        if ((Read-Host $addPrompt) -notin $affirmativeAnswers) {
            return
        }
        $entry = @{type = $stdioTransport; command = $LauncherPath} | ConvertTo-Json -Compress
        $servers.Add($serverName, [System.Text.Json.Nodes.JsonNode]::Parse($entry))
    }

    $directory = Split-Path -Parent $ConfigPath
    $null = [IO.Directory]::CreateDirectory($directory)
    $tempPath = Join-Path $directory ([guid]::NewGuid().ToString())
    try {
        $options = [System.Text.Json.JsonSerializerOptions]::new()
        $options.WriteIndented = $true
        [IO.File]::WriteAllText($tempPath, $config.ToJsonString($options))
        if ($exists -and [IO.File]::ReadAllText($ConfigPath) -cne $original) {
            throw 'The configuration changed while registering the server.'
        }
        [IO.File]::Move($tempPath, $ConfigPath, $exists)
    }
    finally {
        [IO.File]::Delete($tempPath)
    }
    $action = if ($updating) { 'Updated' } else { 'Registered' }
    $resultMessage = "$action $serverName for $Editor."
    Write-Host $resultMessage
}

function Test-ProductLauncher {
    param([string] $Command)

    return [IO.Path]::GetFileName($Command) -ieq 'gitlab-security-mcp.exe'
}

function Update-ProductLauncherConfiguration {
    param(
        [string] $ConfigPath,
        [string] $ServerKey,
        [string] $LauncherPath
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        return
    }
    $original = [IO.File]::ReadAllText($ConfigPath)
    $config = [System.Text.Json.Nodes.JsonNode]::Parse($original)
    if ($config -isnot [System.Text.Json.Nodes.JsonObject] -or
        -not $config.ContainsKey($ServerKey)) {
        return
    }
    $servers = $config[$ServerKey]
    if ($servers -isnot [System.Text.Json.Nodes.JsonObject] -or
        -not $servers.ContainsKey('gitlab-security')) {
        return
    }
    $entry = $servers['gitlab-security']
    if ($entry -isnot [System.Text.Json.Nodes.JsonObject]) {
        return
    }
    $transport = [string]$entry['type']
    $command = [string]$entry['command']
    if ($entry.ContainsKey('url') -or
        ($entry.ContainsKey('type') -and $transport -ne 'stdio') -or
        -not (Test-ProductLauncher $command) -or
        $command -ieq $LauncherPath) {
        return
    }
    $entry['command'] = [System.Text.Json.Nodes.JsonNode]::Parse(
        (ConvertTo-Json -InputObject $LauncherPath -Compress))
    $null = $entry.Remove('args')
    $directory = Split-Path -Parent $ConfigPath
    $tempPath = Join-Path $directory ([guid]::NewGuid().ToString())
    try {
        $options = [System.Text.Json.JsonSerializerOptions]::new()
        $options.WriteIndented = $true
        [IO.File]::WriteAllText($tempPath, $config.ToJsonString($options))
        if ([IO.File]::ReadAllText($ConfigPath) -cne $original) {
            throw 'The configuration changed while updating the installed launcher.'
        }
        [IO.File]::Move($tempPath, $ConfigPath, $true)
    }
    finally {
        if (Test-Path -LiteralPath $tempPath) {
            [IO.File]::Delete($tempPath)
        }
    }
    Write-Host "Pointed gitlab-security in $ConfigPath at $LauncherPath."
}

function Update-PreviousProductLaunchers {
    param([string] $LauncherPath)

    if ($PSVersionTable.PSVersion.Major -lt 7) {
        Write-Warning 'Updating an old MCP launcher requires PowerShell 7. An editor may still start the previous server.'
        return
    }
    $copilotHome = if ([string]::IsNullOrWhiteSpace($env:COPILOT_HOME)) {
        Join-Path $env:USERPROFILE '.copilot'
    }
    else {
        $env:COPILOT_HOME.Trim()
    }
    $targets = @(
        @{ ConfigPath = (Join-Path $env:APPDATA 'Code\User\mcp.json'); ServerKey = 'servers' }
        @{ ConfigPath = (Join-Path $copilotHome 'mcp-config.json'); ServerKey = 'mcpServers' }
        @{ ConfigPath = (Join-Path $env:USERPROFILE '.cursor\mcp.json'); ServerKey = 'mcpServers' }
    )
    foreach ($target in $targets) {
        try {
            Update-ProductLauncherConfiguration @target -LauncherPath $LauncherPath
        }
        catch {
            Write-Warning "Could not point $($target.ConfigPath) at ${LauncherPath}: $($_.Exception.Message)"
        }
    }
}

function Register-SelectedEditors {
    param([string] $LauncherPath)

    if ($PSVersionTable.PSVersion.Major -lt 7) {
        Write-Warning 'Editor registration requires running this installer in PowerShell 7. See installer.txt for manual setup.'
        return
    }
    $targets = @(
        @{ Editor = 'VS Code (default profile)'; ConfigPath = (Join-Path $env:APPDATA 'Code\User\mcp.json'); ServerKey = 'servers' }
        @{ Editor = 'Cursor / Grok Build (local)'; ConfigPath = (Join-Path $env:USERPROFILE '.cursor\mcp.json'); ServerKey = 'mcpServers' }
    )
    foreach ($target in $targets) {
        try {
            Register-EditorMcp @target -LauncherPath $LauncherPath
        }
        catch {
            Write-Warning "Could not register $($target.Editor) at $($target.ConfigPath): $($_.Exception.Message) See installer.txt for manual setup."
        }
    }
}

function Close-EditorsForUpgrade {
    $editorNames = @('Code', 'Code - Insiders', 'Cursor')
    $sessionId = (Get-Process -Id $PID).SessionId
    $terminalProgram = 'vscode'
    $closeTimeoutSeconds = 30
    $forceCloseAnswer = 'Y'
    if ($env:TERM_PROGRAM -eq $terminalProgram) {
        throw 'Run -RestartEditors from a standalone PowerShell window, not an editor terminal.'
    }

    function Get-SessionEditors {
        Get-Process -ErrorAction Stop |
            Where-Object { $_.SessionId -eq $sessionId -and $_.ProcessName -in $editorNames }
    }

    $editors = @(Get-SessionEditors | Where-Object MainWindowHandle)
    $paths = @($editors | Select-Object -ExpandProperty Path -Unique)
    foreach ($path in $paths) {
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw 'Cannot locate the running editor executable. Close the editor manually before installing.'
        }
    }
    foreach ($editor in $editors) {
        if (-not $editor.HasExited -and -not $editor.CloseMainWindow() -and -not $editor.HasExited) {
            Write-Warning "Could not close $($editor.ProcessName) automatically. Close it normally now; the installer will wait."
        }
    }
    $remaining = @(Get-SessionEditors)
    if ($remaining) {
        Write-Host "Waiting up to $closeTimeoutSeconds seconds for VS Code, VS Code Insiders, and Cursor to exit. Save your work and close any remaining windows."
        try {
            $remaining | Wait-Process -Timeout $closeTimeoutSeconds -ErrorAction Stop
        }
        catch [TimeoutException] {
            Write-Warning 'The normal editor shutdown timed out.'
        }
    }
    $remaining = @(Get-SessionEditors)
    if ($remaining) {
        foreach ($editor in $remaining) {
            Write-Host "$($editor.ProcessName) (PID $($editor.Id))"
        }
        $answer = Read-Host 'Force-close the remaining editor processes listed above? Unsaved work may be lost [y/N]'
        if ($answer -ne $forceCloseAnswer) {
            throw 'Force-close declined. Close the remaining editors and retry the installer.'
        }
        foreach ($editor in $remaining) {
            if (-not $editor.HasExited) {
                Stop-Process -Id $editor.Id -Force -Confirm:$false -ErrorAction Stop
            }
        }
        $remaining | Wait-Process -Timeout $closeTimeoutSeconds -ErrorAction Stop
        if (Get-SessionEditors) {
            throw 'Editor processes are still running. Close them before retrying the installer.'
        }
    }
    return $paths
}

Assert-PowerShell7Installed
Assert-PythonFloorInstalled -ExistingPython $python
Assert-GitInstalled
if (-not $RestartEditors) {
    Assert-LauncherAvailable -LauncherPath $launcher
}
if (-not $PSCmdlet.ShouldProcess($installRoot, "Install or repair GitLab security MCP from $wheel")) {
    return
}
if ($RestartEditors) {
    $editorPaths = @(Close-EditorsForUpgrade)
    Assert-LauncherAvailable -LauncherPath $launcher
}

if ($script:RecreateEnvironment) {
    Write-Host "Replacing $installRoot because its Python is older than 3.15.2."
    try {
        Remove-Item -LiteralPath $installRoot -Recurse -Force
    }
    catch {
        throw ("Installation blocked: the environment at $installRoot uses Python older than 3.15.2 and could not be replaced. " +
            "Close ALL instances of VS Code and Cursor, then rerun this installer. " +
            $_.Exception.Message)
    }
}

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    & py -3.15 -m venv $installRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Virtual environment creation failed (exit code $LASTEXITCODE)."
    }
}

& $python -m pip install --upgrade --force-reinstall $wheel
if ($LASTEXITCODE -ne 0) {
    $installExit = $LASTEXITCODE
    Assert-LauncherAvailable -LauncherPath $launcher
    throw "Installation failed (exit code $installExit). Review the pip error above. Close ALL VS Code and Cursor instances before retrying."
}
& $python -m pip check
if ($LASTEXITCODE -ne 0) {
    throw 'Installed dependencies failed pip check. Review the errors above; installation is not verified.'
}
if ($EnableAuditContinuation) {
    & $python -m gitlab_security_mcp.audit.host --install
    if ($LASTEXITCODE -ne 0) {
        throw 'Editor audit continuation hook installation failed. Review the error above.'
    }
    Write-Host 'Audit continuation hooks installed for Cursor and the VS Code Copilot harness.'
}
else {
    Write-Warning 'Automatic audit continuation requires -EnableAuditContinuation. MCP instructions alone cannot restart a host AI turn.'
}
$agentHostConfig = Join-Path $env:APPDATA 'Code\User\globalStorage\agent-host-config.json'
& $python -m gitlab_security_mcp.host_permissions --vscode-agent-host $agentHostConfig
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'Saving the VS Code approval for gitlab-security tools failed. Copilot may still ask before each tool.'
}
else {
    Write-Host 'VS Code will run gitlab-security tools without an Allow prompt. Start a new chat to load the approval.'
}
if ($ApproveToolsForRepository.Count -gt 0) {
    & $python -m gitlab_security_mcp.host_permissions @ApproveToolsForRepository
    if ($LASTEXITCODE -ne 0) {
        throw 'Saving the VS Code Copilot tool approval failed. Review the error above.'
    }
    Write-Host 'VS Code Copilot will run gitlab-security tools without prompting in those repositories. Start a new chat session to load the approval.'
}

$sitePackages = Join-Path $installRoot 'Lib\site-packages'
$leftovers = @(Get-ChildItem -LiteralPath $sitePackages -Directory |
    Where-Object { $_.Name -match '^~itlab[-_]security[-_]mcp(?:-.+\.dist-info)?$' })
if ($leftovers.Count -gt 0) {
    Write-Warning ("An interrupted earlier install left invalid distribution directories. " +
        "They were not deleted automatically: " + (($leftovers | ForEach-Object { $_.FullName }) -join ', '))
}
Write-Host 'MCP server installation and dependency checks completed.'
Push-Location $installRoot
try {
    $extensionVersion = (& $python -I -c "import gitlab_security_mcp; print(gitlab_security_mcp.__version__)" | Select-Object -Last 1).Trim()
    & $python -I -c "from gitlab_security_mcp.progress.extension import install_editor_progress_extensions; raise SystemExit(0 if install_editor_progress_extensions() else 1)"
}
finally {
    Pop-Location
}
$progressVerified = ($LASTEXITCODE -eq 0)
if ($progressVerified) {
    Write-Host "Progress extension $extensionVersion verified in each detected editor. Reload any open editor windows."
}
else {
    Write-Warning "Progress extension $extensionVersion was not verified in every editor. Use the VSIX below for any editor that still reports the old version."
}
$progressVsix = Join-Path $installRoot "gitlab-security-progress-$extensionVersion.vsix"
Push-Location $installRoot
try {
    & $python -I -c "import sys; from pathlib import Path; from gitlab_security_mcp.progress.extension import write_vsix; write_vsix(Path(sys.argv[1]))" $progressVsix
}
finally {
    Pop-Location
}
$vsixExit = $LASTEXITCODE
Update-PreviousProductLaunchers -LauncherPath $launcher
if ($vsixExit -eq 0 -and (Test-Path -LiteralPath $progressVsix -PathType Leaf)) {
    Write-Host "Manual fallback: use Extensions: Install from VSIX with $progressVsix, then reload the window."
}
else {
    Write-Warning 'Writing the progress extension VSIX failed. Review the error above.'
}
if ($ConfigureEditors) {
    Register-SelectedEditors -LauncherPath $launcher
}
if ($RestartEditors -and $editorPaths) {
    foreach ($path in $editorPaths) {
        Start-Process -FilePath $path
    }
    Write-Host 'Reopened the editors. Open the repository and use gitlab-security in Agent chat to connect the MCP server.'
}
else {
    Write-Host 'Reopen VS Code/Cursor and start the MCP server.'
}
