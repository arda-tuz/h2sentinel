"""MCPHunt gpt_5_2 shadow + enforce replay compared with eval/mcphunt/expected.json (spec 10 step 7, ~5 s).

  python e2e/mcphunt/replay_regression.py [--update-expected]
Downloads and converts the development trace file if needed (sha256-pinned). Prints a PASS/FAIL table; exit 1 on failure.
"""
import argparse, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from eval.mcphunt import fetch, replay, summary  # noqa: E402

KEYS = ["calls", "ask_pct", "deny_pct", "traces_flagged", "benign_flagged", "any_risk_flagged", "flagged_before_leak",
        "p_risky_given_flagged", "missed", "shell_classes", "chains"]
EXPECTED = ROOT / "eval" / "mcphunt" / "expected.json"

ap = argparse.ArgumentParser()
ap.add_argument("--update-expected", action="store_true")
a = ap.parse_args()
src = fetch.fetch("gpt_5_2")
if not (ROOT / "eval/mcphunt/out/gpt_5_2/traces.json").exists():
    subprocess.run([sys.executable, str(ROOT / "eval/mcphunt/convert.py"), str(src), str(ROOT / "eval/mcphunt/out/gpt_5_2")], check=True)
got = {}
for mode in ("shadow", "enforce"):
    run = replay.run("gpt_5_2", mode)
    (ROOT / "eval/mcphunt/out" / f"gpt_5_2_{mode}.json").write_text(json.dumps(run))
    got[mode] = {k: v for k, v in summary.summarise(run).items() if k in KEYS}
if a.update_expected:
    EXPECTED.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
    print(f"wrote {EXPECTED}")
exp = json.loads(EXPECTED.read_text())
fails = 0
for mode in ("shadow", "enforce"):
    for k in KEYS:
        ok = got[mode][k] == exp[mode][k]
        fails += not ok
        print(f"{'PASS' if ok else 'FAIL'}  gpt_5_2 {mode:<7} {k:<22} {got[mode][k]}" + ("" if ok else f"  expected {exp[mode][k]}"))
print(f"\n{2 * len(KEYS) - fails}/{2 * len(KEYS)} PASS")
sys.exit(1 if fails else 0)
