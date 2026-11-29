param([switch] $CoreOnly)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$project = Split-Path -Parent $PSScriptRoot
$venv = if ($env:ANDROID_APK_MCP_VENV) { $env:ANDROID_APK_MCP_VENV } else { Join-Path $project '.venv' }
. (Join-Path $PSScriptRoot 'bootstrap-python.ps1')
$python = Initialize-ProjectPython -ProjectRoot $project -VenvPath $venv
$arguments = @('-m', 'android_apk_mcp.cli', 'serve')

& $python -m pip install --disable-pip-version-check -e $project
if ($LASTEXITCODE -ne 0) { throw 'Could not install Android APK MCP.' }

$configPath = Join-Path $project 'mcp.local.json'
$config = @{
    mcpServers = @{
        'android-apk-library' = @{ command = $python; args = $arguments }
    }
}
$utf8 = [System.Text.UTF8Encoding]::new($false)
$configJson = ($config | ConvertTo-Json -Depth 5) + [Environment]::NewLine
[IO.File]::WriteAllText($configPath, $configJson, $utf8)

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
    $content = @(
        '[mcp_servers.android-apk-library]'
        "command = $commandToml"
        "args = $argumentsToml"
    ) -join [Environment]::NewLine
    [IO.File]::WriteAllText($codexPath, $content + [Environment]::NewLine, $utf8)
}

& $python -m android_apk_mcp.cli list --limit 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the local library.' }
if (-not $CoreOnly) {
    & $python -I -m android_apk_mcp.cli setup-engines
    if ($LASTEXITCODE -ne 0) { throw 'Could not finish setting up the analysis engines.' }
}
Write-Output "Ready. Client configuration: $configPath"
Write-Output ('"{0}" --help' -f (Join-Path (Split-Path -Parent $python) 'android-apk-mcp.exe'))
