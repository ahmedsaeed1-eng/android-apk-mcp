param(
    [string] $JadxJar
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$python = Join-Path $project '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python) -or
    -not (Test-Path -LiteralPath (Join-Path $project 'src\android_apk_mcp.egg-info'))) {
    & (Join-Path $PSScriptRoot 'setup.ps1')
}

if ($JadxJar) {
    $source = Get-Item -LiteralPath $JadxJar
    if ($source.PSIsContainer -or $source.Extension -ne '.jar') {
        throw 'Select the official JADX distribution fat JAR.'
    }
    $folder = Join-Path $project '.tools\jadx'
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $destination = Join-Path $folder 'jadx.jar'
    if (Test-Path -LiteralPath $destination) {
        if ((Get-FileHash -LiteralPath $source.FullName).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) {
            throw 'A different local JADX is installed. Use MCP_JADX_JAR for another version.'
        }
    } else {
        Copy-Item -LiteralPath $source.FullName -Destination $destination
    }
}

$jadart = 'Jadart[disasm] @ git+https://github.com/IR0NBYTE/Jadart.git@ad51958555a3aea1c65315eaa883f30effccc40a#subdirectory=framework'
& $python -m pip install --disable-pip-version-check $jadart
if ($LASTEXITCODE -ne 0) {
    throw 'Could not install the pinned Jadart analysis engine.'
}
& $python -m android_apk_mcp.cli engines
exit $LASTEXITCODE
