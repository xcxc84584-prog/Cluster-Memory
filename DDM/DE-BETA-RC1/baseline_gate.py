"""DDM baseline gate: fail on skipped tests or missing coverage.

Run from a clean checkout; each suite owns a fresh temporary CM_HOME.
This is a test harness, not a production Task or authorization interface.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SUITES = {
    "de": ("test_de_*.py", 115),
    "abc-contracts": ("test_abc_stage[12].py", 22),
    "abc-beta": ("test_abc_stage_beta.py", 4),
    "abc-rc3": ("test_abc_stage_rc3.py", 5),
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=SUITES)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    pattern, minimum = SUITES[args.suite]
    report = args.report.resolve()
    sys.path.insert(0, str(ROOT))
    os.chdir(ROOT)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cm-ddm-") as state:
        os.environ.update(CM_HOME=state, CM_TRANSPORT="oneshot",
                          CM_GF_CONTROL="oneshot", PYTHONUTF8="1")
        tests = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern)
        result = unittest.TextTestRunner(verbosity=2).run(tests)
        passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped) - len(result.expectedFailures) - len(result.unexpectedSuccesses)
        ok = (result.wasSuccessful() and passed >= minimum
              and not result.skipped and not result.expectedFailures
              and not result.unexpectedSuccesses)
        evidence = dict(suite=args.suite, pattern=pattern,
                        commit=os.getenv("GITHUB_SHA"), run_id=os.getenv("GITHUB_RUN_ID"),
                        expected_minimum=minimum, executed=result.testsRun,
                        passed=passed, failures=len(result.failures),
                        errors=len(result.errors), skipped=len(result.skipped),
                        expected_failures=len(result.expectedFailures),
                        unexpected_successes=len(result.unexpectedSuccesses),
                        elapsed_ms=round((time.monotonic()-started)*1000),
                        status="PASS" if ok else "FAIL")
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(evidence, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(evidence), flush=True)
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
