param(
    [string] $JadxJar,
    [ValidateSet('jadx', 'jadart', 'apktool', 'adb')]
    [string] $Only
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$venv = if ($env:ANDROID_APK_MCP_VENV) { $env:ANDROID_APK_MCP_VENV } else { Join-Path $project '.venv' }
$python = Join-Path $venv 'Scripts\python.exe'
$ready = $false
if (Test-Path -LiteralPath $python -PathType Leaf) {
    try {
        & $python -I -m android_apk_mcp.cli setup-engines --help *> $null
        $ready = $LASTEXITCODE -eq 0
    } catch { $ready = $false }
}
if (-not $ready) {
    & (Join-Path $PSScriptRoot 'setup.ps1') -CoreOnly
}

$engineArgs = @('setup-engines')
if ($Only) { $engineArgs += @('--only', $Only.ToLowerInvariant()) }
if ($JadxJar) { $engineArgs += @('--jadx-jar', $JadxJar) }
& $python -I -m android_apk_mcp.cli @engineArgs
exit $LASTEXITCODE
