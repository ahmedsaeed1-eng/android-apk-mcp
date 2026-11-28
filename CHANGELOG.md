# Changelog

## 0.1.0

- Archive the base APK and splits from local files or an authorized Android device, and verify copies with SHA-256.
- Inspect manifests, permissions, components and file inventories. Compare releases and export archived packages.
- Analyze Android DEX through JADX and compatible Flutter AOT snapshots through Jadart. Save reports and distinguish recovered output from incomplete analysis.
- Start and track analysis jobs through the stdio MCP server, or run analysis directly from the CLI.
- Provide buildable Java and Flutter fixtures and a test suite for the archive and analysis workflows.
- Add Bash setup and fixture builders, validate both analysis engines in Linux and macOS CI, and check Python source with Ruff and Black.
