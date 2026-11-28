"""Run the full suite and fail if an integration test is skipped."""

import sys
import unittest
from pathlib import Path

if __name__ == "__main__":
    tests = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    for test, reason in result.skipped:
        print(f"Required test skipped: {test} ({reason})", file=sys.stderr)
    raise SystemExit(not (result.wasSuccessful() and not result.skipped))
