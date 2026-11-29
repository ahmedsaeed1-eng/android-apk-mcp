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
| Built-in Smali | `portable_smali.py` emits class bodies and records per-class omissions and per-DEX coverage. `smali_debug.py` renders line, local variable and source-file events in DEX order and reports debug data Smali cannot express at the original address. |
| Class-level Java | With `unpack --java`, the portable exporter feeds the verified DEX files to the managed JADX engine. The offline Java index retains the origin of each input and identifies low-level fallback output. |
| Original names and source text | `mapping_native.py` and `portable_names.py` match DEX signatures to a supplied R8/ProGuard mapping. `portable_debug_names.py` decodes packaged parameter names and scoped locals. `portable_source_evidence.py` links to the exact bytes of source files included in the APK. |
| Native library symbols | `portable_symbols.py` reads symbol and dependency evidence from the extracted ELF libraries, retaining ABI, APK member and split. |
| Manifest security audit | `portable_audit.py` publishes local HTML and SARIF with the declarations supporting each review finding. |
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

Portable exports default to the large profile, which permits up to 2 GiB of decoded
artifacts, 100,000 files and two million IR instruction records in 30 minutes.
The standard profile retains the cached inventory's 384 MiB, 8,192-file and
five-minute budgets. Larger DEX inputs are mapped from disk. The call-site writer
sorts its index using a temporary SQLite database. Archives, resource tables,
derived views and search each have their own bounds. The search page reports how
many items its local index includes and omits.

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
| Java libraries with local-variable debug data | A DEX compiled with Android dx from JUnit 4.13.2, Gson 2.8.9 and Commons IO 2.6 contained 672 classes and 4,291 methods. Version 0.8.0 emitted 88 classes. Version 0.9.0 emitted all 672. After Smali 2.5.2 reassembly, Baksmali 2.5.2 produced identical text for each original and rebuilt class with debug data enabled. |
| Flutter ARM64 demo | All 588 Android DEX classes reassembled, including 2,421 method definitions and 2,238 bodies. The source view structured 1,464 bodies and retained register listings for the other 774. All method texts and 54 annotations matched. With debug output disabled, 586 canonical class listings were identical to the original disassembly. For the other two the assembler normalized five explicit trailing static defaults. An independent Baksmali → Smali → Baksmali round trip produced the same result for all 588 classes. |
| Flutter DEX line positions | Reassembly preserved all 56,909 line entries located at instruction boundaries or the method end. The report marks 442 classes with additional positions inside instructions or beyond method ends. The extracted DEX retains the original debug streams. |
| Typed subset in Flutter's Android DEX | 44 method wrappers emitted in each language. All 44 Java files compiled together; all 44 Kotlin files compiled in a separate output directory. The source index maps each wrapper to its DEX method. |
| Large-method-count comparison | On the same generated APK with 100 methods of 1,024 instructions, standard wrote 80,000 IR records and completed 78 methods. Large wrote all 102,400 records and completed all 100. A 129 MiB uncompressed asset matched its SHA-256 in the raw tree of both runs and in the large profile's decoded copy. |
| R8 mapping | A Java fixture compiled with R8 8.13.25 and mapping format 2.2 matched all six surviving definitions, including overloaded methods and an array signature. |
| Native symbols in the Flutter ARM64 demo | Across two shared libraries, all 529 named function/data records matched GNU readelf by table, entry index and name. All eight dynamic dependency entries matched in order. |

Version 0.9.0 also exported the unmodified [BinaryEye 1.76.1 release APK](https://github.com/markusfisch/BinaryEye/releases/tag/1.76.1) (SHA-256 `9284134b892aba9939c7185acefd7858ba158e179d62f25c480eacf00b3a4b30`). The raw tree contained all 926 files with matching hashes and distinct portable paths. All 3,041 classes assembled from the built-in Smali output. Baksmali disassembly with debug disabled matched an independent Baksmali → Smali → Baksmali round trip for all 3,041 classes. The exporter reported partial debug metadata for 2,657 classes. With `--java`, JADX 1.5.6 emitted 2,896 Java files and reported decompilation errors. Its 2,898 low-level fallback files are counted separately.

Canonical Smali comparison checks the emitted class definitions and instructions.
Compiling the typed wrappers checks syntax and types. Execution tests separately cover
selected arithmetic, overflow and conditional behavior. These measurements apply to
the supplied fixtures and represent neither whole-APK reconstruction nor Dart AOT recovery.

The [v0.3.0 architecture baseline](https://github.com/ahmedsaeed1-eng/android-apk-mcp/blob/08afc88d0f82ae648ff35d4b5574c1772858aa9d/docs/ARCHITECTURE.md)
was recorded before portable project export. The historical [CI run](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/runs/46138388981)
covers that earlier code and its engine integrations.
