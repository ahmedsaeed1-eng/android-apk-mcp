[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$fixture = Join-Path (Split-Path -Parent $PSScriptRoot) 'demo\flutter'
$flutter = Get-Command flutter -ErrorAction Stop

Push-Location -LiteralPath $fixture
try {
    & $flutter.Source pub get --offline
    if ($LASTEXITCODE -ne 0) {
        throw 'Flutter fixture dependencies are not cached. Run flutter pub get in demo/flutter first.'
    }
    & $flutter.Source build apk --release --target-platform android-arm64 --no-pub
    if ($LASTEXITCODE -ne 0) {
        throw "Flutter APK build returned exit code $LASTEXITCODE."
    }
    $output = Join-Path $fixture 'out'
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    $destination = Join-Path $output 'flutter-arm64.apk'
    Copy-Item -LiteralPath (Join-Path $fixture 'build\app\outputs\flutter-apk\app-release.apk') -Destination $destination
    Get-Item -LiteralPath $destination | Select-Object FullName, Length
}
finally {
    Pop-Location
}
