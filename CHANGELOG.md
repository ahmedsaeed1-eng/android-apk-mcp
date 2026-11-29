# Changelog

## 0.9.0

- Preserve DEX local variable scopes, generic signatures, source-file changes and debug markers in native Smali output. A debug stream that cannot be represented in full gets a diagnostic while the class instructions remain available.
- Decode long string constants, static initializers and annotation values under their own output budgets, preserving the original UTF-16 units.
- Show the coverage of each output in the offline project, including emitted Smali classes, method IR, standalone method reconstructions and source files packaged by the app developer.
- Add `unpack --java` and MCP `decompile(include_java=true)` to include class-level JADX output alongside the native Smali and resources in the same portable directory.
- On native Termux, prepare OpenJDK through the Termux package manager when the Java engine needs a runtime.
- Export APKs with distinct resource names that differ only by case. Both files keep their exact bytes and have separate paths even on case-insensitive filesystems.

## 0.8.0

- Inspect GNU ELF build IDs and display supported C++ symbols by namespace and parameter type in portable native reports.
- Correlate Android native backtraces with packaged libraries and matching developer-provided debug ELF files.
- Measure recent UI frame timings on an authorized Android device using the platform graphics service, or read a saved report offline.
- Summarize timing hotspots by thread from local Chrome Trace Event JSON recordings in the CLI and MCP.

## 0.7.0

- Add a per-user Windows Setup.exe and automatic Python bootstrap for source installs.
- Prepare Java, JADX, Apktool, Jadart and Android platform tools during full installation. Python package and MCP users acquire the engines required by their first engine-assisted analysis, with shared per-user caching and per-engine diagnostics.
- Fix portable artifact lookup under aliased temporary paths on Windows and macOS.

## 0.6.0

- Expand built-in Smali recovery to switch and array-data payloads, filled arrays, annotations and static initializers. Track R8 debug positions that cannot be represented by a Smali directive at the original address.
- Default portable projects to a large analysis profile with up to two million IR instruction records. Stream large DEX inputs to disk, map them read-only and sort call sites using SQLite.
- Match R8/ProGuard names to indexed definitions. Include the mapping digest, match outcomes, original and obfuscated names in offline search, and links to reconstructed method artifacts.
- Expose packaged source text and retained DEX debug parameter and local names with their provenance.
- Add an offline ELF symbol and dependency browser, and a manifest security configuration review in HTML and SARIF.
- Include the package version in the MCP handshake, portable project summary and SARIF producer metadata.

## 0.5.0

- Add a portable, offline APK project export with verified raw files per split, a browser for built-in decoding results, and declared DEX call-site references.
- Write readable DEX class listings, link manifest components and launcher aliases to matching listings, and add local search for code, resources and members.
- Decode scalar Android resource values per configuration and correlate declared Flutter asset keys, variants and fonts with packaged files.
- Read DEX protected regions and typed or catch-all handlers. Add bounded register SSA, structured pseudocode for supported control flow, standalone Java/Kotlin output for a supported receiver-independent primitive subset and built-in Smali listings for supported classes.

## 0.4.1

- Run the compiled resource table test against the Flutter APK shared with macOS by the Ubuntu build.

## 0.4.0

### Static project inventory

- Add `decompile` to the CLI and MCP. It builds a local project tree from a base APK and its splits, with an index, coverage report, and SHA-256 artifact manifest.
- Inventory compiled `resources.arsc` definitions by resource ID, qualified name, and configuration.
- Link DEX methods to register IR and normal control-flow graphs. Report bodyless methods, incomplete recovery, and analysis limits.
- Use the schema 2 project directory `<library>/projects-v2/<release-id>/` and verify the archived APKs and output hashes before reuse.
- Retry temporary Windows sharing violations when publishing project directories.
- Record the remaining coverage limits. Java and Smali reconciliation and exception control flow are outside the unified inventory.

### Publishing

- Compare the public PyPI wheel and source distribution with the GitHub release checksums before registering the server in the MCP Registry.

## 0.3.0

### Code and resource analysis

- Add independent DEX instruction decoding, register pseudocode, and normal control-flow graphs.
- Add a built-in ARM64 instruction reader with ELF symbol selection and explicit coverage.
- Decode selected Android XML resources and retain per-split XML output when external resource analysis is unavailable.
- Verify packaged binary resources against decoded artifacts with SHA-256. Record unresolved XML values and unverified path mappings.
- Expose the built-in readers through both the CLI and MCP.
- Add an optional pinned Apktool pass for per-split Smali output.

### Review and reporting

- Review debugging, backup, cleartext policy and component exposure from archived manifests.
- Locate likely hard-coded credentials in a named local source file and return only candidate types and source positions.
- Report class-name shortening signals from a bounded DEX sample.

## 0.2.0

### APK import and analysis

- Verify APK sizes and file identity before and after ADB import. A single deadline covers discovery, copy, and verification of the base and every installed split.
- Decode compiled Android resources per split. Inspect native ELF libraries for architecture, segments, sections, and shared-library dependencies.
- Preserve verified Flutter class structure when full AOT code recovery fails. Keep every split's origin when identical AOT libraries reuse one analysis.
- Page through original APK inputs and stage outcomes with `analysis-inputs` or the MCP `list_analysis_inputs` tool.
- Summarize measurements exported by AndroidX Benchmark as runtime evidence for development builds.

### Packaging and validation

- Move the Python package to `src/android_apk_mcp/` and accept MCP SDK versions from 1.30.0 up to the next major release.
- Add Bash setup and fixture builders for Linux and macOS. Verify JADX downloads and use a fixed Jadart revision.
- Build and analyze signed Java and Flutter fixtures in Ubuntu CI. Run the same analysis suite without skips on macOS. Check the minimum MCP SDK on Windows.
- Add Ruff and Black to CI and expand the README with platform, client, and feature badges.

## 0.1.0

- Archive the base APK and splits from local files or an authorized Android device, and verify copies with SHA-256.
- Inspect manifests, permissions, components and file inventories. Compare releases and export archived packages.
- Analyze Android DEX through JADX and compatible Flutter AOT snapshots through Jadart. Save reports and distinguish recovered output from incomplete analysis.
- Start and track analysis jobs through the stdio MCP server, or run analysis directly from the CLI.
- Provide buildable Java and Flutter fixtures and a test suite for the archive and analysis workflows.
