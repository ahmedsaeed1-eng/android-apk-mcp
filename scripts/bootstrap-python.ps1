# Called by setup.ps1. Keep downloaded runtimes private to this checkout.
function Get-ProjectUv {
    param([Parameter(Mandatory)][string] $ProjectRoot)

    $existing = Get-Command uv.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($existing) { return $existing.Path }

    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch {}
    switch ($arch) {
        { $_ -in 'AMD64', 'X64' } {
            $target = 'x86_64'
            $archiveHash = '297b3881fe1adfb922becc2c1613202abb41dc83ea5ff43d472aa087ca1f8683'
            $exeHash = '9f9f3631112f847c81b2063637ce01f4dd8d65e8ac2a8f4bb1c121f7effa5c76'
        }
        'ARM64' {
            $target = 'aarch64'
            $archiveHash = 'f223bcd3fa010174ffeeb885cc1d5334bb81388640c65baa5b8b42b47017337e'
            $exeHash = 'e37acaeb3d307a5d950e116aaebc068e06878e7fc91e76fd3cae8bbc2ad3ec87'
        }
        default { throw "Automatic Python download supports x64 and ARM64 Windows. Install Python 3.11+ for $arch." }
    }
    $version = '0.13.10'
    $directory = Join-Path $ProjectRoot ".tools\uv\$version-$target"
    $uv = Join-Path $directory 'uv.exe'
    if (-not (Test-Path -LiteralPath $uv)) {
        $stage = Join-Path $directory ([guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($stage) | Out-Null
        try {
            $archive = Join-Path $stage 'uv.zip'
            $url = "https://github.com/astral-sh/uv/releases/download/$version/uv-$target-pc-windows-msvc.zip"
            Write-Host "Downloading uv $version for Windows $target..."
            $previousTls = [Net.ServicePointManager]::SecurityProtocol
            try {
                [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive -ErrorAction Stop
            } finally {
                [Net.ServicePointManager]::SecurityProtocol = $previousTls
            }
            if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $archiveHash) {
                throw 'The uv download does not match the published SHA-256.'
            }
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $bundle = [IO.Compression.ZipFile]::OpenRead($archive)
            $stagedExe = Join-Path $stage 'uv.exe'
            try {
                $entries = @($bundle.Entries | Where-Object { $_.FullName -ceq 'uv.exe' })
                if ($entries.Count -ne 1) { throw 'Expected exactly one uv.exe in the verified uv archive.' }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $stagedExe)
            } finally {
                $bundle.Dispose()
            }
            if ((Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash -ne $exeHash) {
                throw 'The extracted uv.exe does not match the verified release.'
            }
            try { [IO.File]::Move($stagedExe, $uv) }
            catch [IO.IOException] { if (-not [IO.File]::Exists($uv)) { throw } }
        } finally {
            Remove-Item -LiteralPath $stage -Force -Recurse
        }
    }
    if ((Get-FileHash -LiteralPath $uv -Algorithm SHA256).Hash -ne $exeHash) {
        throw "The cached uv.exe checksum is incorrect. Remove the damaged file and retry: $uv"
    }
    return $uv
}

function Find-CompatiblePython {
    param([string] $Command, [string[]] $Options = @())
    if ([IO.Path]::IsPathRooted($Command)) {
        if (-not [IO.File]::Exists($Command)) { return }
        $program = $Command
    } else {
        $resolved = Get-Command -Name $Command -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $resolved) { return }
        $program = $resolved.Path
    }
    # The Store alias may open a UI on machines without Python.
    if ($program -match '\\Microsoft\\WindowsApps\\python\.exe$') { return }
    try {
        $path = & $program @Options -I -c 'import sys; print(sys.executable); sys.exit(sys.version_info < (3, 11))' 2>$null
        if ($LASTEXITCODE -eq 0 -and $path -and [IO.File]::Exists([string]$path)) {
            return [string]$path
        }
    } catch {}
}

function Initialize-ProjectPython {
    param(
        [Parameter(Mandatory)][string] $ProjectRoot,
        [Parameter(Mandatory)][string] $VenvPath
    )
    $ProjectRoot = [IO.Path]::GetFullPath($ProjectRoot)
    $VenvPath = [IO.Path]::GetFullPath($VenvPath)
    $python = Join-Path $VenvPath 'Scripts\python.exe'
    $recognized = Test-Path -LiteralPath (Join-Path $VenvPath 'pyvenv.cfg') -PathType Leaf
    if (Test-Path -LiteralPath $VenvPath) {
        $entry = Get-Item -LiteralPath $VenvPath -Force
        if (-not $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (-not $recognized -and (Get-ChildItem -LiteralPath $VenvPath -Force | Select-Object -First 1))) {
            throw "Choose an empty directory or an existing Python virtual environment: $VenvPath"
        }
    }
    if (-not $recognized -or -not (Find-CompatiblePython $python)) {
        if ($env:ANDROID_APK_MCP_PYTHON) {
            $installed = Find-CompatiblePython $env:ANDROID_APK_MCP_PYTHON
            if (-not $installed) { throw 'ANDROID_APK_MCP_PYTHON must identify a working Python 3.11+ executable.' }
        } else {
            $installed = Find-CompatiblePython 'python.exe'
            if (-not $installed) { $installed = Find-CompatiblePython 'py.exe' @('-3') }
        }
        if (-not $installed) { $uv = Get-ProjectUv -ProjectRoot $ProjectRoot }
        if ($recognized) {
            $backup = Join-Path $entry.Parent.FullName ($entry.Name + '.old-' + [guid]::NewGuid().ToString('N'))
            [IO.Directory]::Move($entry.FullName, $backup)
            Write-Host "Preserved the previous Python environment at $backup"
        }
        if ($installed) {
            & $installed -I -m venv $VenvPath | Out-Host
        } else {
            $priorInstall = $env:UV_PYTHON_INSTALL_DIR
            $priorCache = $env:UV_CACHE_DIR
            $priorRegistry = $env:UV_PYTHON_INSTALL_REGISTRY
            $priorBin = $env:UV_PYTHON_INSTALL_BIN
            try {
                $env:UV_PYTHON_INSTALL_DIR = Join-Path $ProjectRoot '.tools\python'
                $env:UV_CACHE_DIR = Join-Path $ProjectRoot '.tools\uv-cache'
                $env:UV_PYTHON_INSTALL_REGISTRY = 'false'
                $env:UV_PYTHON_INSTALL_BIN = 'false'
                Write-Host "Preparing project-local Python 3.11..."
                & $uv venv --no-config --managed-python --python 3.11 --allow-existing --seed $VenvPath | Out-Host
            } finally {
                $env:UV_PYTHON_INSTALL_DIR = $priorInstall
                $env:UV_CACHE_DIR = $priorCache
                $env:UV_PYTHON_INSTALL_REGISTRY = $priorRegistry
                $env:UV_PYTHON_INSTALL_BIN = $priorBin
            }
        }
        if ($LASTEXITCODE -ne 0 -or -not (Find-CompatiblePython $python)) {
            throw "Could not create the Python 3.11+ environment at $VenvPath."
        }
    }
    try { & $python -I -m pip --version 2>$null | Out-Null } catch {}
    if ($LASTEXITCODE -ne 0) {
        & $python -I -m ensurepip --upgrade | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not install pip in the project Python environment.' }
    }
    return $python
}
