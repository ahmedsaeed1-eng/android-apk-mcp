# Android APK MCP architecture

The CLI and MCP server share a content-addressed APK library and Python readers for
DEX, binary XML, compiled Android resources and ELF. The library also supports release
comparisons and verified exports of the original APK files.

## From APK bytes to a browsable project

```mermaid
flowchart TD
    APK["Base APK and supplied splits"] --> Archive["Verified release"]
    Device["Authorized ADB import"] --> Archive
    Archive --> Raw["Original member bytes by split"]
    Archive --> Decode["Built-in DEX, XML, ARSC and ELF readers"]
    Raw --> Project["Portable project"]
    Decode --> Project
    Archive --> Engines["Optional analysis engines"]
    Engines --> Report["Per-job report and engine artifacts"]
```

`unpack` imports the supplied APKs and calls the portable exporter.
`decompile RELEASE_ID --portable` and the MCP tool `decompile(portable=true)` use
the same exporter for an existing release. The exporter builds each project in a private
staging directory. The published directory contains an offline entry page, local
analysis results and the extracted files. Links and index paths are relative so the
project can be moved as a unit.

| Layer | Input and result |
| --- | --- |
| Release import | `apk_library.py` checks the ZIP directory and package/version declarations, hashes each APK, stores its bytes by SHA-256 and records the split set in SQLite. |
| File recovery | `portable_extract.py` checks each object against its archive hash and inventory, writes the uncompressed member into its split tree and verifies the stored bytes. `members.json` maps original names to safe local paths. |
| Built-in analysis | `project_decompile.py` connects APK members to decoded XML, resource definitions and configurations, ELF metadata, DEX classes, methods, fields and instruction artifacts. It records outcomes and limits per input. |
| DEX reconstruction | `dex_reader.py` decodes supported instruction formats. `dex_ir.py` groups instructions into basic blocks and represents register effects and branch targets. `dex_batch_ir.py` shares DEX tables across a bounded set of method definitions. |
| Method recovery | `dex_structure.py` recognizes bounded control-flow shapes. `dex_ssa.py` tracks register definitions, uses and joins across supported normal-flow paths. `portable_sources.py` emits structured pseudocode, register listings and restricted standalone Java/Kotlin method equivalents using the integer and receiver-independent primitive backends. DEX exception tables identify protected ranges and catch targets independently of normal edges. |
| Built-in Smali | `portable_smali.py` emits class files it can represent and records per-class omissions and per-DEX coverage. Optional Apktool output is produced through a separate analysis job. |
| Browsable code | Recovered method bodies feed split- and DEX-specific class listings and the declared-call index. Each standard invoke retains its original method-table index and code-unit offset. Manifest declarations can point to candidate class listings. |
| Asset and resource navigation | The portable resource view groups configuration-specific definitions. The Flutter view correlates packaged asset manifests with supplied files, including their split and path. |
| Offline browser | `portable_browser.py` renders local pages and links. The optional search page uses a bounded local name index. Static navigation and the raw file tree remain usable when scripting is disabled. |
| Independent analysis jobs | `release_analysis.py` stages verified inputs for configured engines, runs DEX/Flutter/resource/native stages and publishes a report per job. Engine artifacts live under the analysis job directory. |

## Reading coverage

An exported raw member has an original APK hash, member name, uncompressed size and
verified SHA-256. On an extraction failure, the new project does not publish. The
decoded inventory has separate statuses for recovered, partial, unsupported, bodyless
and budget-limited inputs, as applicable. A copied `.dex` or `.so` therefore provides
original bytes even when reconstruction of its code is partial.

A DEX method identifier contains the class descriptor, method name and prototype.
The same descriptor can appear in multiple APK parts or DEX files. The class and
component views retain those origins. An activity alias resolves its declared target
activity. The call-site index reports statically declared method targets. Runtime
dispatch, reflection and native execution can select code beyond those references.

`decompile RELEASE_ID` without `--portable` creates a cached decoded inventory.
`index.json` records per-item status and paths, `coverage.json` records denominators and
limits, and `integrity.json` hashes artifacts for reuse checks. The portable exporter
uses a freshly built inventory and returns a new directory for each request.

The default project builder caps the selected artifact data at 384 MiB, with an
8,192-file artifact budget and a five-minute deadline. Bounds for the original raw
files, XML, DEX input bytes, method and instruction counts, resource definitions,
search indexes and generated reports apply at their respective stages. See the
constants in the associated reader or writer for exact bounds. A per-stage budget
does not set a process-wide memory quota.

## Verification

The repository includes a Java demo with an independently readable source tree and a
signed Flutter ARM64 fixture workflow. Tests compare retrieved method identities,
declared calls, manifest declarations, resource configurations and file bytes against
those inputs. Moving the project and checking its local links exercises the portable
format independently of the archive directory. Sample-specific counts describe the
measured APK and tool revision.

### Portable export measurements

The signed repository fixtures below were run through `unpack` without configuring
an external engine. Assembly and compilation were separate verification steps.

| Fixture | Recovery and independent checks |
| --- | --- |
| Java demo v2 | Four of four classes emitted as Smali. Reassembly and canonical disassembly of every emitted class matched the original, including debug information. The source browser retained all 12 method bodies. |
| Flutter ARM64 demo | 588 Android DEX class listings, 138 classes emitted as Smali, and 2,238 recovered method bodies. All 138 emitted classes passed the same canonical reassembly check. Of the recovered bodies, 1,464 were structured and 774 kept their register listing. |
| Typed subset in Flutter's Android DEX | 44 method wrappers emitted in each language. All 44 Java files compiled together; all 44 Kotlin files compiled in a separate output directory. The source index maps each wrapper to its DEX method. |

Canonical Smali comparison checks the emitted class definitions and instructions.
Compiling the typed wrappers checks syntax and types. Execution tests separately cover
selected arithmetic, overflow and conditional behavior. These measurements apply to
the supplied fixtures and represent neither whole-APK reconstruction nor Dart AOT recovery.

The [v0.3.0 architecture baseline](https://github.com/ahmedsaeed1-eng/android-apk-mcp/blob/08afc88d0f82ae648ff35d4b5574c1772858aa9d/docs/ARCHITECTURE.md)
was recorded before portable project export. The historical [CI run](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/runs/46138388981)
covers that earlier code and its engine integrations.
