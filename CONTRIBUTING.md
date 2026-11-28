# Contributing

Use Python 3.11 or newer. Open issues for reproducible behavior and small pull requests that explain the affected workflow and how it was tested.

```sh
python -m venv .venv
python -m pip install -e .
python -m unittest discover -s tests -v
```

Activate the virtual environment before installing. Build the included [Java](demo/README.md) and [Flutter](demo/flutter/README.md) samples for the optional APK and decompiler integration tests. Prefer original fixtures for changes to Manifest parsing, ADB discovery, and analysis. Keep signing keys, device logs, private APKs, and recovered code out of issues and pull requests.

The CLI and MCP server use the same library and analysis code. Changes to storage need to preserve archived releases. Changes to tool results should retain existing field names and explicitly report unsupported or partial analysis.
