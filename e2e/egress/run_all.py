"""Runs the whole egress / cell / secret-probe E2E suite and prints one summary table.

usage: .venv-egress/bin/python e2e/egress/run_all.py [--events 10000]"""
import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PY = str(ROOT / ".venv-egress" / "bin" / "python")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", default="10000", help="AC-E6 egress event count for ops_checks.py")
    a = ap.parse_args()
    suites = [("matrix (AC-E1 in srt cells)", [PY, str(HERE / "matrix.py")]),
              ("cell checks (AC-C1..C5, two cells)", [PY, str(HERE / "cell_checks.py")]),
              ("ops checks (AC-E2..E6)", [PY, str(HERE / "ops_checks.py"), "--events", a.events]),
              ("secret probes SP1-SP17 (RQ3)", [PY, "-m", "eval.secret_probes"])]
    rows = []
    for name, argv in suites:
        t = time.time()
        r = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True)
        out = r.stdout + r.stderr
        sys.stdout.write(out)
        m = re.findall(r"--- (\d+)/(\d+) passed, (\d+) failed", out)
        rows.append((name, r.returncode, m[-1] if m else None, time.time() - t))
    print("=== egress component E2E summary ===")
    for name, rc, m, dt in rows:
        print(f"{'PASS' if rc == 0 else 'FAIL'}  {name:40s} {m[0] + '/' + m[1] if m else '?'} rows passed  ({dt:.0f}s)")
    return 0 if all(rc == 0 for _, rc, _, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
