[CmdletBinding()]
param(
    [string]$SdkRoot,
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$BuildToolsVersion = '36.0.0',
    [ValidateRange(35, 99)]
    [int]$CompileSdk = 35
)

$ErrorActionPreference = 'Stop'
if (-not $SdkRoot) {
    $candidates = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT)
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
    }
    $adb = Get-Command adb.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($adb) {
        $candidates += (Split-Path -Parent (Split-Path -Parent $adb.Source))
    }
    $SdkRoot = $candidates | Where-Object {
        $_ -and (Test-Path -LiteralPath (Join-Path $_ 'build-tools') -PathType Container)
    } | Select-Object -First 1
    if (-not $SdkRoot) {
        throw 'Android SDK was not found. Pass its directory through -SdkRoot.'
    }
}

$project = Split-Path -Parent $PSScriptRoot
$demo = Join-Path $project 'demo'
$source = Join-Path $demo 'src\org\mcp\demo'
$buildTools = Join-Path $SdkRoot "build-tools\$BuildToolsVersion"
$androidJar = Join-Path $SdkRoot "platforms\android-$CompileSdk\android.jar"
$aapt2 = Join-Path $buildTools 'aapt2.exe'
$d8 = Join-Path $buildTools 'd8.bat'
$zipalign = Join-Path $buildTools 'zipalign.exe'
$signer = Join-Path $buildTools 'apksigner.bat'

foreach ($path in @($androidJar, $aapt2, $d8, $zipalign, $signer)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing Android SDK tool or platform: $path"
    }
}
$javac = (Get-Command javac.exe -ErrorAction Stop).Source
$jar = (Get-Command jar.exe -ErrorAction Stop).Source
$keytool = (Get-Command keytool.exe -ErrorAction Stop).Source

function Invoke-BuildTool([string]$Path, [string[]]$Arguments) {
    & $Path @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $Path) returned exit code $LASTEXITCODE"
    }
}

$output = Join-Path $demo 'out'
$buildRoot = Join-Path $demo '.build'
$stage = Join-Path $buildRoot ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output, $stage -Force | Out-Null
try {
    $fixtureKey = Join-Path $stage 'fixture.p12'
    # This one-time key signs only the two locally generated fixtures.
    $fixturePassword = [Guid]::NewGuid().ToString('N')
    Invoke-BuildTool $keytool @('-genkeypair', '-keystore', $fixtureKey, '-storetype', 'PKCS12',
        '-storepass', $fixturePassword, '-alias', 'mcp-demo', '-keyalg', 'RSA', '-keysize', '2048',
        '-validity', '3650', '-dname', 'CN=MCP Demo Fixture', '-noprompt')

    foreach ($version in 1, 2) {
        $versionDir = Join-Path $stage "v$version"
        $classes = Join-Path $versionDir 'classes'
        $dex = Join-Path $versionDir 'dex'
        New-Item -ItemType Directory -Path $classes, $dex -Force | Out-Null
        $sources = @((Join-Path $source 'MainActivity.java'))
        if ($version -eq 2) {
            $sources += (Join-Path $source 'AboutActivity.java')
        }
        Invoke-BuildTool $javac (@('--release', '8', '-encoding', 'UTF-8', '-cp', $androidJar, '-d', $classes) + $sources)
        $classFiles = @(Get-ChildItem -LiteralPath $classes -Filter '*.class' -File -Recurse | ForEach-Object FullName)
        Invoke-BuildTool $d8 (@('--lib', $androidJar, '--min-api', '23', '--output', $dex) + $classFiles)

        $unsigned = Join-Path $versionDir 'unsigned.apk'
        $aligned = Join-Path $versionDir 'aligned.apk'
        $signed = Join-Path $stage "demo-v$version.apk"
        Invoke-BuildTool $aapt2 @('link', '-I', $androidJar, '--manifest', (Join-Path $demo "manifest-v$version.xml"), '-o', $unsigned)
        Invoke-BuildTool $jar @('uMf', $unsigned, '-C', $dex, 'classes.dex')
        Invoke-BuildTool $zipalign @('-f', '4', $unsigned, $aligned)
        Invoke-BuildTool $signer @('sign', '--ks', $fixtureKey, '--ks-key-alias', 'mcp-demo',
            '--ks-pass', "pass:$fixturePassword", '--out', $signed, $aligned)
        Invoke-BuildTool $signer @('verify', $signed)
    }

    foreach ($version in 1, 2) {
        $file = "demo-v$version.apk"
        $destination = Join-Path $output $file
        Move-Item -LiteralPath (Join-Path $stage $file) -Destination $destination -Force
        Write-Output $destination
    }
}
finally {
    $actualStage = (Resolve-Path -LiteralPath $stage).ProviderPath
    $intendedRoot = (Resolve-Path -LiteralPath $buildRoot).ProviderPath
    if ((Split-Path -Parent $actualStage) -eq $intendedRoot -and (Split-Path -Leaf $actualStage) -match '^[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $actualStage -Recurse -Force
    }
}
