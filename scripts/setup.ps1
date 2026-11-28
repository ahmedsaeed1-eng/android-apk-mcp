Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$project = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $project '.venv'
$python = Join-Path $venv 'Scripts\python.exe'
$arguments = @('-m', 'android_apk_mcp.cli', 'serve')

if (-not (Test-Path -LiteralPath $python)) {
    & python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the project Python environment.' }
}

& $python -m pip install --disable-pip-version-check -e $project
if ($LASTEXITCODE -ne 0) { throw 'Could not install Android APK MCP.' }

$configPath = Join-Path $project 'mcp.local.json'
$config = @{
    mcpServers = @{
        'android-apk-library' = @{ command = $python; args = $arguments }
    }
}
$config | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding utf8

$codexDirectory = Join-Path $project '.codex'
$codexPath = Join-Path $codexDirectory 'config.toml'
$commandToml = ConvertTo-Json -InputObject $python -Compress
$legacyArguments = ConvertTo-Json -InputObject @((Join-Path $project 'cli.py'), 'serve') -Compress
$oldGeneratedConfig = @(
    '[mcp_servers.android-apk-library]'
    "command = $commandToml"
    "args = $legacyArguments"
) -join [Environment]::NewLine
$writeCodex = -not (Test-Path -LiteralPath $codexPath)
if (-not $writeCodex) {
    $writeCodex = (Get-Content -LiteralPath $codexPath -Raw).Trim() -ceq $oldGeneratedConfig
}
if ($writeCodex) {
    New-Item -ItemType Directory -Path $codexDirectory -Force | Out-Null
    $argumentsToml = ConvertTo-Json -InputObject $arguments -Compress
    @(
        '[mcp_servers.android-apk-library]'
        "command = $commandToml"
        "args = $argumentsToml"
    ) | Set-Content -LiteralPath $codexPath -Encoding utf8
}

& $python -m android_apk_mcp.cli list --limit 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the local library.' }
Write-Output "Ready. Client configuration: $configPath"
