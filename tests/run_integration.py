"""Run the full suite and fail if a test required on this host is skipped."""

import sys
import unittest
from pathlib import Path

if __name__ == "__main__":
    tests = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    missing = []
    for test, reason in result.skipped:
        if (
            not sys.platform.startswith("linux")
            and test.id()
            == "test_portable_symbols.PortableSymbolTests.test_compiled_shared_library_static_dynamic_and_stripped"
            and reason == "Linux ELF compiler and strip"
        ):
            continue
        print(f"Required test skipped: {test} ({reason})", file=sys.stderr)
        missing.append(test)
    raise SystemExit(not (result.wasSuccessful() and not missing))
