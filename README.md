# Android APK MCP

[![CI](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ahmedsaeed1-eng/android-apk-mcp)](https://github.com/ahmedsaeed1-eng/android-apk-mcp/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio-804BC3)](https://modelcontextprotocol.io/)

Android APK MCP is a local library and static analyzer for Android release packages. It archives a base APK and its installed splits, verifies their SHA-256 hashes, and compares versions. The CLI and MCP server can copy APK installation files from an authorized Android device and run JADX and Jadart against them.

## Install

Requires Python 3.11+. Install the package from this repository or use the wheel from [GitHub Releases](https://github.com/ahmedsaeed1-eng/android-apk-mcp/releases).

```sh
git clone https://github.com/ahmedsaeed1-eng/android-apk-mcp.git
cd android-apk-mcp
python -m pip install .
android-apk-mcp --help
```

For a Windows source checkout, `scripts/setup.ps1` creates a project virtual environment and writes local MCP client configuration. The archive, comparison, and Manifest tools work with Python alone. The optional analysis engines and ADB are described below.

## Analyze an APK or a device

```sh
android-apk-mcp engines
android-apk-mcp analyze-apks base.apk split_config.arm64_v8a.apk
android-apk-mcp devices
android-apk-mcp analyze-device org.example.app --serial DEVICE_SERIAL
```

For direct import, connect the Android device, enable USB debugging, and approve the normal Android prompt. With one connected device, the serial is optional. The import copies the base APK and the splits Android reports as installed for the selected package. Use packages that you own or have permission to analyze.

Use `import`, `list`, `compare`, and `export` to work with archived versions. Set `--library` before the command to choose a storage directory. The environment variable `ANDROID_APK_MCP_LIBRARY` also sets the default. A checkout uses its `data/` directory. An installed command uses a per-user directory.

### Optional analysis engines

- **DEX** uses [JADX](https://github.com/skylot/jadx/releases/tag/v1.5.6) and Java 11 or newer. Set `MCP_JADX_JAR` to the absolute path of the release's bundled JAR. A source checkout also detects `.tools/jadx/jadx.jar`.
- **Flutter AOT** uses [Jadart](https://github.com/IR0NBYTE/Jadart). Install it in the same Python environment or configure `MCP_JADART_EXE` with its absolute executable path. The checked-in Windows installer pins the supported Jadart revision.
- **USB import** uses [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools). Put `adb` on PATH.

```powershell
& .\scripts\setup-analysis.ps1 -JadxJar 'C:\Tools\jadx\lib\jadx-all.jar'
```

The analysis directory contains `report.json`, an APK and Manifest inventory, and the local engine outputs. Reports link each input to its archive hash and identify the analysis status. JADX keeps Java and fallback output in separate folders. Jadart can produce approximate Dart from supported Flutter AOT snapshots. Decompiled output is a reconstruction. Runtime behavior and native libraries outside the supported stages are outside the report scope.

## Connect an MCP client

Install the package in the Python environment used by your client. The server uses local stdio and returns structured tool results.

```toml
[mcp_servers.android-apk-library]
command = "/absolute/path/to/python"
args = ["-m", "android_apk_mcp.cli", "serve"]
```

```json
{
  "mcpServers": {
    "android-apk-library": {
      "command": "android-apk-mcp-server",
      "args": []
    }
  }
}
```

| Tools | Purpose |
| --- | --- |
| `list_inbox`, `import_release`, `export_release` | Import APK sets and export verified copies |
| `list_releases`, `inspect_release`, `list_manifest`, `list_files` | Browse releases, declared components and package entries |
| `compare_releases` | Compare APK hashes, permissions, components, splits and entry metadata |
| `check_analysis_engines`, `list_android_devices` | Check local engine and device availability |
| `start_analysis`, `start_device_analysis`, `get_analysis`, `list_analyses` | Start and track analysis jobs |
| `record_behavior`, `implementation_brief` | Save developer observations and summarize a release |

Place APKs in the library's `inbox/` for MCP imports. An analysis start returns an ID. Read its progress with `get_analysis`; completed results include paths to generated artifacts.

## Development

The repository includes an original [Java sample](demo/README.md) with two versions and a [Flutter ARM64 sample](demo/flutter/README.md). They are built using the Android and Flutter SDKs.

```sh
python -m unittest discover -s tests -v
```

See [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md), [Security reporting](SECURITY.md), and [Third-party components](THIRD_PARTY.md).
