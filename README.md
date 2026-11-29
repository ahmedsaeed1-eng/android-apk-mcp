# Android APK MCP

<!-- mcp-name: io.github.ahmedsaeed1-eng/android-apk-mcp -->

[![CI](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ahmedsaeed1-eng/android-apk-mcp?style=flat-square)](https://github.com/ahmedsaeed1-eng/android-apk-mcp/releases)
[![GitHub stars](https://img.shields.io/github/stars/ahmedsaeed1-eng/android-apk-mcp?style=flat-square&logo=github)](https://github.com/ahmedsaeed1-eng/android-apk-mcp/stargazers)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![MCP stdio](https://img.shields.io/badge/MCP-stdio-7356BF?style=flat-square)](#connect-an-mcp-client)

[![Windows](https://img.shields.io/badge/Platform-Windows-1675C1?style=flat-square)](#windows)
[![Linux](https://img.shields.io/badge/Platform-Linux-C7921D?style=flat-square&logo=linux&logoColor=white)](#linux-and-macos)
[![macOS](https://img.shields.io/badge/Platform-macOS-5D6270?style=flat-square&logo=apple&logoColor=white)](#linux-and-macos)
[![Codex](https://img.shields.io/badge/Client-Codex-4B5464?style=flat-square)](#codex)
[![Claude Desktop](https://img.shields.io/badge/Client-Claude%20Desktop-C05E38?style=flat-square&logo=claude&logoColor=white)](#claude-desktop)

[![ADB import](https://img.shields.io/badge/Android-ADB%20import-247C56?style=flat-square&logo=android&logoColor=white)](#analyze-an-apk-or-a-device)
[![Split APKs](https://img.shields.io/badge/APK-split%20sets-247C56?style=flat-square)](#analyze-an-apk-or-a-device)
[![SHA-256 verification](https://img.shields.io/badge/Integrity-SHA--256-0B7784?style=flat-square)](#analyze-an-apk-or-a-device)
[![Built-in DEX reader](https://img.shields.io/badge/DEX-built--in%20reader-286B96?style=flat-square)](#unpack-a-portable-project)
[![Flutter AOT via Jadart](https://img.shields.io/badge/Flutter%20AOT-Jadart-096A9E?style=flat-square&logo=flutter&logoColor=white)](#optional-analysis-engines)
[![Android resources](https://img.shields.io/badge/Resources-compiled%20XML-276C82?style=flat-square)](#analysis-output)
[![Smali export](https://img.shields.io/badge/DEX-Smali%20export-286B96?style=flat-square)](#unpack-a-portable-project)
[![Native ELF](https://img.shields.io/badge/Native-ELF%20inventory-5C5484?style=flat-square)](#analysis-output)
[![JSON reports](https://img.shields.io/badge/Reports-JSON-546581?style=flat-square)](#analysis-output)
[![Ruff](https://img.shields.io/badge/Lint-Ruff-62479A?style=flat-square&logo=ruff&logoColor=white)](.github/workflows/ci.yml)
[![Black](https://img.shields.io/badge/Format-Black-343A46?style=flat-square)](.github/workflows/ci.yml)

Android APK MCP is a local reverse-engineering tool for Android apps. Give it a base APK and its installed splits to produce a self-contained project you can open on your computer, browse offline and copy. Explore DEX code by class, find the methods that refer to a declared target, inspect Android resources, and follow a launcher activity to its class listing. The project also includes native library symbols and a manifest security review. A CLI and a local MCP server expose the same readers.

## Install

Use Python 3.11 or newer. Install from this checkout for the features documented here. Tagged releases and their wheels are available in [GitHub Releases](https://github.com/ahmedsaeed1-eng/android-apk-mcp/releases).

```sh
git clone https://github.com/ahmedsaeed1-eng/android-apk-mcp.git
cd android-apk-mcp
python -m pip install .
android-apk-mcp --help
```

The setup scripts create a project virtual environment and write local MCP client configuration. The Python installation includes the portable project exporter and its DEX, manifest and resource readers.

### Windows

```powershell
& .\scripts\setup.ps1
& .\.venv\Scripts\Activate.ps1
android-apk-mcp --help
```

### Linux and macOS

Install Python 3.11+ with the `venv` module and Bash. On Ubuntu, install `python3-venv` if the system Python does not include it.

```bash
bash scripts/setup.sh
source .venv/bin/activate
android-apk-mcp --help
```

## Unpack a portable project

Supply a single APK, or the base APK and all splits from the same installation.
The portable exporter reads DEX and resources directly with the built-in Python engine.

```sh
android-apk-mcp unpack app.apk --out projects
# For a split installation:
android-apk-mcp unpack base.apk split_config.arm64_v8a.apk --out projects
# Resolve retained class, field and method definitions with the map from this build:
android-apk-mcp unpack base.apk split_config.arm64_v8a.apk --mapping mapping.txt --out projects
# Or export a release already in the library:
android-apk-mcp decompile RELEASE_ID --portable --out projects
```

Open the returned `entrypoint` (`index.html`) directly on the same computer. To share
or transfer the project, copy the entire generated directory. An MCP client can call `decompile` with
`{"release_id":"…","portable":true}`. To supply a mapping over MCP, put the build's
mapping file in the library inbox and pass `"mapping_filename":"mapping.txt"`.
Each export creates a fresh directory.

| Inside the project | Contents |
| --- | --- |
| `project.json` | Export, recovery and local navigation counts for this project |
| `raw/` | Original uncompressed file bytes by APK split, including DEX, assets and native libraries |
| `members.json` | Original member names, split identities, portable paths, sizes and verified SHA-256 hashes |
| `decoded/` | Built-in manifest and resource analysis, DEX definitions and register-level method IR |
| `calls.html` | Static DEX call sites from recovered methods, with declared targets and instruction offsets |
| `classes.html`, `classes.ndjson` | Browse and copy readable per-class DEX listings with fields, signatures and recovered method bodies |
| `sources.html`, `sources/index.ndjson` | Inspect structured pseudocode or a register listing, register SSA data and eligible standalone Java/Kotlin method reconstructions |
| `smali.html`, `smali-coverage.json` | Open built-in Smali output for supported classes and read the reasons for skipped classes |
| `names.html`, `names.ndjson` | With a supplied mapping, find the DEX and original names side by side, inspect ambiguous matches and open method artifacts |
| `debug-names.html` | Inspect parameter names and local register lifetimes preserved in DEX debug streams |
| `packaged-sources.html` | Browse source text included in the APK and retrieve its exact packaged bytes |
| `symbols.html` | Browse symbols available in native ELF libraries by ABI and split, including JNI exports and declared library dependencies |
| `audit.html`, `audit.sarif` | Review Android manifest security settings, their evidence and remediation guidance offline or in a SARIF viewer |
| `entrypoints.html` | Navigate manifest components and launcher aliases to matching class listings, with split provenance |
| `search.html` | Search locally by member name, class or method identifier, manifest declaration or resource name |
| `resources.html` | Inspect decoded Android resource values by ID, name and configuration |
| `flutter.html` | Explore packaged Flutter asset keys, variants and fonts in detected Flutter apps |
| `decoded/coverage.json` | Method recovery outcomes and analysis limits |

Files with names incompatible with portable paths have a deterministic alternate filename
under their split. Find their original names in the browser or in `members.json`.
The exporter verifies the bytes written to disk. A failure to extract any file stops
publication of that snapshot. The raw file set covers the supplied APKs. Code recovery
has separate format, instruction, size and time limits. A Flutter release preserves
the packaged assets and native binaries. The built-in DEX reader reconstructs Android
bytecode. AOT binaries contain compiled Dart, and the portable export preserves them
for separate analysis.

An APK can contain actual source files, compiled code, or both. The packaged-source
view links to exact bytes and hashes. Reconstructed Java/Kotlin describes supported
DEX method bodies. A compiler can discard comments, rewrite control flow, and merge
or remove methods. R8 can also rename surviving definitions. Supply the mapping from
the same build to recover those names. The mapping report records its SHA-256 and
shows which DEX signatures match. It cannot verify that the supplied mapping came
from this build. DEX debug names, when present, are available without a mapping.

Open `sources.html` for method-level results. The built-in control-flow pass recognizes
straight-line code, supported one- and two-arm branches and simple loops. Other shapes retain
a labeled register listing. Register SSA describes definitions and joins on supported
normal-flow paths. Protected ranges and typed or catch-all handlers come from the DEX
exception table. Their offsets refer to 16-bit code units in the method.

Standalone `.java` and `.kt` wrappers implement the computation of selected primitive
methods. Supported cases include integer arithmetic, proven conditional branches and
simple loops. An instance method qualifies when its body does not depend on the receiver.
The signature and operations must fit the supported integer, boolean or void cases.
Each wrapper uses `invoke`; the source index maps it to its original DEX method and split.
Other recovered methods remain available as pseudocode or register listings. The
built-in Smali writer handles packed and sparse switches, inline array data, typed
array construction, annotations and encoded static values. Each class record shows
whether it was emitted and flags debug-line positions that Smali directives cannot
express at their original offsets. Raw DEX files remain available for every supplied split.

## Analyze an APK or a device

Use this workflow for a separate analysis job with configured engines or ADB input.
Its reports and artifacts live in the analysis job directory.

```sh
android-apk-mcp engines
android-apk-mcp analyze-apks base.apk split_config.arm64_v8a.apk
android-apk-mcp devices
android-apk-mcp analyze-device org.example.app --serial DEVICE_SERIAL
android-apk-mcp analysis-inputs ANALYSIS_ID --limit 25
```

For direct import, connect the Android device, enable USB debugging, and approve the normal Android prompt. With one connected device, the serial is optional. Import verifies that every installed APK still belongs to the same installation and checks each copied file's length. Use packages that you own or have permission to analyze.

Use `import`, `list`, `compare`, and `export` to work with archived versions. Set `--library` before the command or set `ANDROID_APK_MCP_LIBRARY` to choose a storage directory. Editable installs use the checkout's `data/` directory. Wheels and other regular installs use a per-user directory.

### Optional analysis engines

- **Engine-assisted Java reconstruction** uses [JADX 1.5.6](https://github.com/skylot/jadx/releases/tag/v1.5.6) and Java 11 or newer. Set `MCP_JADX_JAR` to the absolute path of the release's bundled JAR. An editable install also detects `.tools/jadx/jadx.jar` in the checkout.
- **Flutter AOT** uses [Jadart](https://github.com/IR0NBYTE/Jadart) with its disassembly extra. The setup scripts pin the same [source revision](https://github.com/IR0NBYTE/Jadart/tree/ad51958555a3aea1c65315eaa883f30effccc40a/framework). The server uses Jadart from its Python environment or the absolute executable path in `MCP_JADART_EXE`.
- **USB import** uses [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools). Put `adb` on PATH.

On Linux and macOS, install Git, curl, and Java, then run:

```bash
bash scripts/setup-analysis.sh
.venv/bin/android-apk-mcp engines
```

The Bash installer checks the official JADX download against its pinned SHA-256 and verifies the installed Jadart and Capstone runtime. To install one engine, pass `--jadx-only` or `--jadart-only`.

On Windows, download the bundled JAR from the JADX CLI distribution and run:

```powershell
& .\scripts\setup-analysis.ps1 -JadxJar 'C:\Tools\jadx\lib\jadx-1.5.6-all.jar'
& .\.venv\Scripts\android-apk-mcp.exe engines
```

The engines process APK contents on your computer. See [Third-party components](THIRD_PARTY.md) for the projects and pinned sources.

### Analysis output

The analysis directory contains `report.json`, an inventory, and artifacts tied to the original APK hash, split, and member.

| Input | Output |
| --- | --- |
| DEX and ARM64, built in | Dalvik register operations and branch graphs, or ARM64 instructions and register effects |
| DEX with JADX configured | Reconstructed Java and separate low-level fallback files |
| DEX, optional | Smali output from the pinned Apktool release |
| Flutter AOT | Approximate Dart or verified class structure from Jadart |
| Compiled Android resources | Decoded manifests, resource tables and files by split, with a built-in XML fallback |
| Native libraries | ELF architecture, load segments, sections and shared-library dependencies |

Inspect each stage status to see which inputs were recovered and which hit format, tool, or resource limits. Static reconstruction cannot recover the original source exactly. Native reports describe ELF structure and dependencies.

Per-DEX reports can include a short-class-name signal from a bounded sample. Short names are a heuristic and do not identify the tool that produced them.

### Built-in code and XML readers

Use the release ID from `import` or `list`. These commands run locally with Python and report the SHA-256 of the APK containing the selected member.

```sh
android-apk-mcp decode-dex RELEASE_ID --class 'Lorg/mcp/demo/MainActivity;' --method onCreate --signature '(Landroid/os/Bundle;)V'
android-apk-mcp decode-arm64 RELEASE_ID lib/arm64-v8a/libapp.so --instructions 128
android-apk-mcp decode-xml RELEASE_ID AndroidManifest.xml
```

Use `--split` for a member in an installed split, `--member` for a different root DEX, or `--symbol` to select an exact ARM64 function. The corresponding MCP tools are `decode_dex_method`, `decode_arm64_function`, and `decode_android_xml`.

The DEX reader supports standard little-endian DEX versions 035–040. It preserves instruction offsets, register operations and unsupported instruction words in the recovered methods. The ARM64 reader labels an executable-section sample when a function boundary is unavailable. ARM64 coverage counts decoded and unknown instruction words. The XML reader preserves numeric resource references where names are unresolved. For a separate engine-assisted analysis, JADX supplies reconstructed Java and resource output, Apktool supplies its Smali output, and Jadart processes supported Flutter AOT snapshots.

### Optional Smali pass

Download the [official Apktool 3.0.3 JAR](https://github.com/iBotPeaches/Apktool/releases/tag/v3.0.3), set `MCP_APKTOOL_JAR` to its absolute path, and run:

```sh
android-apk-mcp analyze-apks --smali base.apk feature.apk
# Or analyze an existing release:
android-apk-mcp analyze RELEASE_ID --smali
```

The JAR must match the release SHA-256. Apktool receives staged DEX entries and publishes Smali by split. In Codex or Claude Desktop, set `MCP_APKTOOL_JAR` in the server's environment and pass `include_smali: true` to `start_analysis`.

### Review a release you maintain

```sh
android-apk-mcp review-manifest RELEASE_ID
android-apk-mcp review-source path/to/config.py
```

The manifest review reports the declared or default setting, its origin, and components that warrant review. A reference to Network Security Config identifies where to look for per-domain rules. Component findings describe declarations. Credential findings examine one source file at a time and return candidate types and line and column numbers with values redacted.

### Runtime measurements

For an app you can build and benchmark, run [Jetpack Macrobenchmark](https://developer.android.com/topic/performance/benchmarking/macrobenchmark-overview) and pass the exported benchmark JSON to the CLI:

```sh
android-apk-mcp runtime-report benchmarkData.json
```

The summary includes metric ranges and medians from recorded runs. You can also put the JSON in the local inbox and use `summarize_android_benchmark` through MCP.

## Cache a decoded release inventory

Import the base APK and every split for the release, then pass the returned release ID:

```sh
android-apk-mcp import base.apk split_config.arm64_v8a.apk
android-apk-mcp decompile RELEASE_ID
```

The MCP tool `decompile` takes the same release ID. Both entry points keep the project
on the local machine. Schema 2 bundles go in `<library>/projects-v2/<release-id>/`.
Schema 1 bundles are under `<library>/projects/<release-id>/`. The CLI accepts
`--out DIRECTORY` to select a new parent directory during an upgrade.

The project contains split-specific manifests and a merged view of their declarations,
decoded resource XML, copied binary resources and assets, and local native libraries
with bounded ELF metadata. The file names on disk are generated. `index.json` maps
them to the original APK member names and records DEX class, method, and field definitions.
For each supported `resources.arsc`, the table report lists resource IDs, qualified names,
and configuration fingerprints. Method rows link to local `dex_ir/` artifacts where the
built-in reader recovered a body. IR files describe recovered control flow and mark partial instruction or branch recovery. Methods without a DEX body and methods affected by a
budget or parse failure have explicit statuses.

`integrity.json` hashes the emitted files and both reports. A repeat request verifies
the archived APKs and the existing directory before reusing it. If the output was
edited, use a different output directory.

`coverage.json` reports known DEX definition totals, counts of inputs with unknown
totals, method outcomes, resource table outcomes, and outstanding stages. The portable export uses this inventory to build its browsable class, call-site and resource views. The separate `analyze` workflow provides additional engine output.

`unpack` and portable exports use the `large` profile by default. Pass
`--profile standard` for a smaller run. A cached inventory built with plain
`decompile RELEASE_ID` uses the standard limits. The following bounds apply to the
decoded inventory. Extraction of original member bytes has a separate release budget.

| Decoded inventory limit | Standard | Large |
| --- | ---: | ---: |
| Bytes per copied member | 128 MiB | 512 MiB |
| Combined artifact size | 384 MiB | 2 GiB |
| Artifact files | 8,192 | 100,000 |
| Index size | 128 MiB | 512 MiB |
| Method attempts per project | 4,096 | 65,536 |
| IR instruction records per project | 80,000 | 2,000,000 |
| Instructions per method | 4,096 | 32,768 |
| Project deadline | 5 minutes | 30 minutes |

`decoded/coverage.json` records the active profile, its limits and actual IR
instruction count. The call-site index uses an on-disk sort. The resource table index
accepts up to 25,000 definitions across the release, with 64 MiB per parsed table
and 192 MiB of parsed resource tables. Entries beyond a stage or artifact limit
receive an explicit reason. A fatal input or project-wide limit aborts publication.
Keep the output under a directory you control.

## Connect an MCP client

Install the package in the Python environment used by your client. The server uses local stdio and returns structured tool results.

### Codex

Add the server to your Codex configuration. Use the absolute path to `.venv/bin/python` or `.venv\Scripts\python.exe`.

```toml
[mcp_servers.android-apk-library]
command = "/absolute/path/to/python"
args = ["-m", "android_apk_mcp.cli", "serve"]
```

### Claude Desktop

Add the entry under `mcpServers` in the Claude Desktop configuration. An absolute Python path lets the client start the correct environment from the desktop.

```json
{
  "mcpServers": {
    "android-apk-library": {
      "command": "/absolute/path/to/python",
      "args": ["-m", "android_apk_mcp.cli", "serve"]
    }
  }
}
```

### Available tools

| Tools | Purpose |
| --- | --- |
| `list_inbox`, `import_release`, `export_release` | Import APK sets and export verified copies |
| `list_releases`, `inspect_release`, `list_manifest`, `list_files` | Browse releases, declared components and package entries |
| `compare_releases` | Compare APK hashes, permissions, components, splits and entry metadata |
| `check_analysis_engines`, `list_android_devices` | Check local engine and device availability |
| `start_analysis`, `start_device_analysis`, `get_analysis`, `list_analyses` | Start and track analysis jobs |
| `decompile` | Export a browsable offline project with `portable: true`. The default builds a verified, cached release inventory |
| `list_analysis_inputs` | Page through input provenance and stage results |
| `decode_dex_method`, `decode_arm64_function` | Read selected instructions with the built-in Dalvik or ARM64 reader |
| `decode_android_xml` | Decode an archived Android manifest or resource XML |
| `review_android_manifest` | Review archived application flags and component declarations |
| `review_source_credentials` | Locate redacted credential candidates in one source file placed in the inbox |
| `summarize_android_benchmark` | Read metrics from an AndroidX Benchmark JSON export |
| `record_behavior`, `implementation_brief` | Save developer observations and summarize a release |

Place APKs in the library's `inbox/` for MCP imports. An analysis start returns an ID. Read its progress with `get_analysis`; completed results include paths to generated artifacts.

## Development

The repository includes an original [Java sample](demo/README.md) with two versions and a [Flutter ARM64 sample](demo/flutter/README.md). They are built using the Android and Flutter SDKs.

```sh
python -m pip install -e '.[dev]'
python -m ruff check src tests
python -m black --check src tests
python -m unittest discover -s tests -v
```

Ubuntu CI builds the Java and Flutter APKs and runs the full suite with both analysis engines. macOS CI runs the same tests using those fixtures with its own engine installations. Windows CI builds the Java APKs and exercises JADX and the MCP lifecycle. Release checks also install and run the wheel outside the checkout.

See [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md), [Security reporting](SECURITY.md), and [Third-party components](THIRD_PARTY.md).
