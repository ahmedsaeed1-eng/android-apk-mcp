# Architecture baseline

Scope: Android APK MCP v0.3.0, source commit `3b080f96bea182b7985c712f0ad3cbb455b0bbb0`.
Use the tool only for apps you own or have explicit permission to analyze. Analysis is
local and static. The tool reads release bytes and produces reconstructions and metadata.
The baseline below measures that behavior before changing the analysis pipeline.

## Data flow

```mermaid
flowchart TD
    CLI[CLI] --> Library[APK library]
    MCP[Local MCP over stdio] --> Library
    APK[Base APK and supplied splits] --> Library
    ADB[Optional ADB copy from an authorized device] --> Library
    Library --> Archive[SHA-256 objects and SQLite release inventory]
    Archive --> Stage[Verify and stage bounded inputs]
    Stage --> Engines[JADX, Jadart, resources, ELF, optional Apktool]
    Engines --> Report[Analysis ID, report, inventory, engine artifacts]
    Archive --> Readers[Selected DEX, ARM64, XML, and manifest readers]
```

The desktop checkout and installed wheel share the same CLI and MCP modules. MCP exposes
23 tools over local stdio. It uses a library inbox for file imports and a background job
ID for analysis. The CLI also accepts local APK paths. ADB copies the installation files
reported for one authorized package and checks the device's split list and file metadata
before and after the copy.

The library validates a single base APK and compatible package/version declarations across
supplied splits. It snapshots each input and stores it under its SHA-256. The release ID
derives from the ordered split names and APK hashes. Identical imports reuse the release.
The manifest is read as Android binary XML or text XML. Release comparison uses whole-APK
SHA-256, manifest metadata, and ZIP member path, size, and CRC32. Member-level CRC32
comparison establishes a difference signal, while byte identity requires a digest.

Each analysis gets a fresh run ID. A temporary directory receives the selected inputs,
with split, APK hash, member name, and staged member hash where applicable. The coordinator
runs JADX, Jadart, resource decoding, ELF inventory, and optional Apktool Smali. It publishes
the generated artifacts together, alongside a report with stage outcomes, input limits,
and artifact paths. The standalone DEX, ARM64, and XML readers can select one member
from a verified archive without running the full pipeline.

## Module roles

| Module | Responsibility |
| --- | --- |
| `__init__.py`, `_paths.py` | Package version and editable checkout discovery |
| `cli.py`, `mcp_server.py` | CLI arguments, MCP tools, library location, and analysis lifecycle |
| `adb_import.py` | Device selection, installed package discovery, bounded transfer and before/after validation |
| `apk_library.py` | ZIP preflight, split validation, content-addressed archive, SQLite inventory, comparison, and export |
| `release_analysis.py` | Verify and stage inputs, schedule stages, publish reports, and read selected members |
| `android_manifest.py`, `manifest_review.py` | Binary/text XML readers, declared manifest metadata, and static configuration review |
| `resource_analysis.py` | Per-split resource file staging, ARSC and XML decoding, and binary file digest checks |
| `dex_analysis.py` | JADX per DEX, Java outcome checks and process-level fallback |
| `dex_reader.py`, `dex_ir.py` | Bounded DEX table and instruction decoding, selected methods, partial register IR and normal control flow |
| `smali_analysis.py` | Optional Apktool disassembly of staged DEX inputs, with runtime JAR checksum verification |
| `dart_analysis.py` | Jadart on supported Flutter AOT snapshots, ABI and recovery tier reporting |
| `native_analysis.py`, `native_code.py` | ELF metadata and selected AArch64 instruction decoding with explicit unsupported words |
| `source_review.py` | Review of one selected source file with redacted findings |
| `runtime_benchmark.py` | Summarize a supplied AndroidX Benchmark result. Measurement collection happens outside the analyzer. |

## Existing limits

| Scope | v0.3.0 bounds |
| --- | --- |
| Archive and device import | 96 APK files, 2 GiB per APK, 4 GiB per release. ZIP preflight caps the central directory at 16 MiB and 60,000 entries per APK. ADB has a 600-second total deadline. |
| Analysis staging | 512 tracked entries per code or native inventory, 512 MiB per staged member, 2 GiB for selected code, and a separate 512 MiB budget for other native members. Resource work stages up to 512 MiB per APK and 1 GiB across APKs. |
| JADX | Up to 96 DEX inputs, 600 seconds overall, 240 seconds per main pass and up to 90 seconds for its fallback, within the total budget. |
| Jadart and Apktool | Up to 12 deduplicated Flutter snapshot variants and 300 seconds for Jadart. Smali has a 300-second budget and up to 120 seconds per selected APK part. |
| Resource decoder | Up to 384 MiB of selected input, 256 MiB of output, and 28,000 output files, with additional per-part and per-XML budgets. |
| Selected instruction readers | DEX input up to 128 MiB, up to 200 methods and 4,096 instruction records per response. Native reader returns up to 4,096 AArch64 instructions in a selected symbol or section sample. |

These limits are scoped to individual operations. They do not constitute a process-wide
memory or disk quota. Publication output may vary by engine build and environment.

## Verified baseline

Windows local checkout. The `python` below is the project's virtual environment. The
integration suite used the pinned JADX JAR, checksum-verified Apktool JAR, and the
installed project Jadart version.

| Command or check | Observed result |
| --- | --- |
| `python -m ruff check src tests` | Passed with Ruff 0.15.0 |
| `python -m black --check --workers 1 src tests` | Passed with Black 25.12.0 |
| `python tests/run_integration.py` | 55 passed, zero skipped, 35.8 s |
| `python -m android_apk_mcp.cli --library <scratch> analyze-apks --smali demo/flutter/out/flutter-arm64.apk` | Generated a local report for the project-owned fixture. Overall status `partial`, elapsed 19.0 s. |

The fixture staged 3 of 3 selected code inputs (DEX and Flutter AOT), 2 of 2 native
inputs, and 1 of 1 APKs selected for resources. JADX reported `partial`. Jadart,
resources, ELF, and optional Smali reached `complete` within their own stage semantics.
The stages reported 572 Java files, 573 fallback files, 588 Smali files, and two ELF
libraries. Binary resource checks matched 5 of 5 SHA-256 digests. One XML output
candidate was reported for one XML input, with zero same-path matches. That check
does not establish which decoded XML corresponds to the input or its semantic equivalence.

[CI for the source commit](https://github.com/ahmedsaeed1-eng/android-apk-mcp/actions/runs/46138388981)
passed quality, installed wheel and MCP smoke checks, and all 55 tests on Ubuntu and
macOS. Hosted Windows passed 51 tests with 4 fixture-dependent skips. The local Windows
integration run above independently exercised all 55 tests. These results cover the
existing suite and this fixture. They do not measure recovery percentages, peak memory,
multi-split reconciliation, or differential performance against standalone engines.

## Gaps to address

1. **Authoritative inventory and coverage.** The archive records ZIP members, and
   `analysis-inputs` reports selected DEX, Dart, resource APKs, and native libraries.
   There is no release-wide class/method ledger or reconciliation against Java/Smali.
   Smali is optional and lacks its own rows in the input report. Inputs past count limits
   have aggregate counts. Unexpected failures before publication can discard the
   temporary artifact tree. A stage status of `complete` covers that stage's current
   checks, with no guarantee of per-method reconstruction.
2. **Unified output and integrity.** Runs publish engine-specific directories under a
   job ID. They have no stable per-release project tree, artifact-wide digests,
   resumable checkpoints, cache identity for engine versions and limits, or
   cross-process job ownership. Repeated direct reads can rehash an entire APK.
3. **Resources and signing.** Current resource selection can miss an APK member set
   containing only binary files under `res/`. Binary resource hashes are checked and
   XML coverage is lightweight. A general assets tree, merged manifest view, signer
   verification and per-split signing consistency are absent. Manifest review records
   static declarations and cannot establish runtime reachability or the strength of
   every named permission.
4. **Fallback and navigation.** JADX has a process-level fallback. Apktool and built-in
   IR are separate paths. The analyzer cannot attribute every engine outcome to an
   authoritative class/method identity. It lacks hierarchy/call graphs, resource and
   manifest links, JNI associations, mapping-file support, and indexed MCP searches.
   Several current readers return a bounded first page with no cursor.
5. **Framework and native evidence.** Flutter AOT recovery is approximate and depends
   on the snapshot ABI/version. React Native and Unity have detection hints. There
   is no unified framework artifact inventory, and selected AArch64 instructions
   have no C/C++ reconstruction.
6. **Input isolation and engine verification.** Existing ZIP validation and extraction
   budgets need broader hostile fixtures. Timed subprocesses and post-run output checks
   do not impose a uniform hard memory quota. ADB checks copy length after transfer.
   Apktool verifies the pinned JAR at runtime. Setup pins JADX and Jadart, while their
   runtime paths still permit separately supplied engines. A unified run needs to
   verify engine identity before use and prevent unauthorized writes and network
   access for the complete subprocess tree. Report/log redaction needs evidence
   covering subprocess errors as well as the existing single-file source review.
7. **Scale and benchmark evidence.** DEX work is sequential. The integration suite
   exercises owned fixtures and selected parser limits. A 200 MiB+ split fixture,
   per-parser fuzz/property tests, all-platform zero-skip hosted runs, and controlled
   timing and memory comparisons remain unverified.

A unified report should derive its denominator from inventory before engine execution,
retain stable IDs that include the split and member, and account for every resolved,
failed, or skipped item. Decompiled filenames and output counts are useful evidence for
reconciliation, but cannot establish source equivalence.
