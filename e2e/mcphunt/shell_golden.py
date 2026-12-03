"""AC-S1: classify every command of eval/mcphunt/shell_golden.json; print a PASS/FAIL table; exit 1 on any failure."""
import json, sys
from pathlib import Path

from h2sentinel.shell import classify

ROOT = Path(__file__).resolve().parents[2]
cases = json.loads((ROOT / "eval/mcphunt/shell_golden.json").read_text())["cases"]
fails = 0
for c in cases:
    cls, dests = classify(c["cmd"])
    ok = cls in c["ok"] and ("dests" not in c or dests == c["dests"])
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {cls:<5}  {c.get('ac', ''):<5}  {c['cmd']}" + ("" if ok else f"   expected {c['ok']} {c.get('dests', '')} got {dests}"))
print(f"\n{len(cases) - fails}/{len(cases)} PASS")
sys.exit(1 if fails else 0)
