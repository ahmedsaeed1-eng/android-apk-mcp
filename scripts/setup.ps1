Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$project = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $project '.venv'
$python = Join-Path $venv 'Scripts\python.exe'
$entry = Join-Path $project 'cli.py'

if (-not (Test-Path -LiteralPath $python)) {
    & python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the project Python environment.' }
}

& $python -m pip install --disable-pip-version-check -r (Join-Path $project 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Could not install the MCP SDK.' }

$configPath = Join-Path $project 'mcp.local.json'
$config = @{
    mcpServers = @{
        'android-apk-library' = @{ command = $python; args = @($entry, 'serve') }
    }
}
$config | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding utf8

$codexDirectory = Join-Path $project '.codex'
$codexPath = Join-Path $codexDirectory 'config.toml'
if (-not (Test-Path -LiteralPath $codexPath)) {
    New-Item -ItemType Directory -Path $codexDirectory -Force | Out-Null
    $commandToml = ConvertTo-Json -InputObject $python -Compress
    $argumentsToml = ConvertTo-Json -InputObject @($entry, 'serve') -Compress
    @(
        '[mcp_servers.android-apk-library]'
        "command = $commandToml"
        "args = $argumentsToml"
    ) | Set-Content -LiteralPath $codexPath -Encoding utf8
}

& $python $entry list --limit 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the local library.' }
Write-Output "Ready. Client configuration: $configPath"
