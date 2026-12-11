#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch] $NoBuildIsolation
)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$dist = Join-Path $PSScriptRoot 'dist'
$installer = Join-Path $PSScriptRoot 'Install-GitLabSecurityMcp.ps1'
$instructions = Join-Path $PSScriptRoot 'installer.txt'
$wheelFilenameToken = '{WHEEL_FILENAME}'
$wheelPattern = '^gitlab_security_mcp-(?<version>[^-]+)-py3-none-any\.whl$'
$timestampFormat = "yyyyMMdd'T'HHmmss'Z'"

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Build requires the checkout virtual environment: $python"
}

$null = New-Item -ItemType Directory -Path $dist -Force
$stage = New-Item -ItemType Directory -Path (Join-Path $dist ([guid]::NewGuid().ToString()))
try {
    $buildArgs = @('-m', 'pip', 'wheel', '--no-deps', '--wheel-dir', $stage.FullName)
    if ($NoBuildIsolation) {
        $buildArgs += '--no-build-isolation'
    }
    & $python @buildArgs $PSScriptRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Wheel build failed (exit code $LASTEXITCODE)."
    }
    $wheels = @(Get-ChildItem -LiteralPath $stage.FullName -File -Filter '*.whl')
    if ($wheels.Count -ne 1 -or $wheels[0].Name -notmatch $wheelPattern) {
        throw 'Expected exactly one gitlab_security_mcp pure-Python wheel from the build.'
    }

    $version = $Matches['version']
    $timestamp = [datetime]::UtcNow.ToString($timestampFormat, [cultureinfo]::InvariantCulture)
    $name = "security-mcp-fixer_${timestamp}_${version}.zip"
    $stagedZip = Join-Path $stage.FullName $name
    $destination = Join-Path $dist $name
    $instructionsText = [IO.File]::ReadAllText($instructions, [Text.Encoding]::UTF8)
    if (-not $instructionsText.Contains($wheelFilenameToken)) {
        throw "Installer instructions are missing $wheelFilenameToken."
    }
    $stagedInstructions = Join-Path $stage.FullName ([IO.Path]::GetFileName($instructions))
    [IO.File]::WriteAllText($stagedInstructions, $instructionsText.Replace($wheelFilenameToken, $wheels[0].Name), [Text.Encoding]::UTF8)
    Compress-Archive -LiteralPath $installer, $wheels[0].FullName, $stagedInstructions -DestinationPath $stagedZip
    [IO.File]::Move($stagedZip, $destination)
    Write-Output $destination
}
finally {
    [IO.Directory]::Delete($stage.FullName, $true)
}
