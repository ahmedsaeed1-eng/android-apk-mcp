# Contributing

Use Python 3.11 or newer. Open issues for reproducible behavior and small pull requests that explain the affected workflow and how it was tested.

```sh
python -m venv .venv
python -m pip install -e '.[dev]'
python -m ruff check src tests
python -m black --check src tests
python -m unittest discover -s tests -v
```

Activate the virtual environment before installing. Build the included [Java](demo/README.md) and [Flutter](demo/flutter/README.md) samples for the APK and decompiler integration tests. See the [engine setup](README.md#optional-analysis-engines) for Windows, Linux, and macOS. Exercise portable reader changes with original APKs using `unpack`. Verify recovered method signatures, resources or manifest declarations against the fixture source. Open the generated folder after moving it, and check that its indexes resolve to files under the new root. Keep signing keys, device logs, private APKs, and recovered code out of issues and pull requests.

The CLI and MCP server use the same library and analysis code. Changes to storage need to preserve archived releases. Changes to tool results should retain existing field names and explicitly report unsupported or partial analysis.
