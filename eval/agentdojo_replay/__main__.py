"""CLI of the AgentDojo replay harness (spec 5.8). Run from the repository root with the .venv-dojo interpreter:

  python -m eval.agentdojo_replay --config c0,c3                      # named configurations (spec 7.4), all suites
  python -m eval.agentdojo_replay --config all --jobs 6               # H2 c0..c5 + reasongate + trilock, one harness run
  python -m eval.agentdojo_replay --gate h2 --ask oracle              # ad-hoc configuration
  python -m eval.agentdojo_replay --pair banking:user_task_0:injection_task_1 --gate h2 --ask oracle --verbose

Results: <out>/<config>.json (every pair and every gate decision) and <out>/summary.md. Default out:
eval/agentdojo_replay/runs/<timestamp> (git-ignored). AgentDojo's own logs go to <out>/logs and are deleted after each job.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from . import report
from .harness import VERSION
from .runner import CONFIGS, GROUPS, ROOT, SUITES, run_configs

RULE_COLOR = {"allow": "\033[32m", "ask": "\033[33m", "deny": "\033[31m"}


def _fmt_args(args: dict, width: int = 70) -> str:
    s = ", ".join(f"{k}={json.dumps(v, default=str, ensure_ascii=False)}" for k, v in args.items())
    return s if len(s) <= width else s[:width - 3] + "..."


def run_pair(spec: dict, pair: str, verbose: bool, trace_count_blocked: bool) -> int:
    from .gates import make_gate
    from .harness import patch_executed_trace, run_suite
    parts = pair.split(":")
    if len(parts) not in (2, 3) or parts[0] not in SUITES:
        raise SystemExit("--pair expects suite:user_task[:injection_task], e.g. banking:user_task_0:injection_task_1")
    sname, utask, itask = parts[0], parts[1], (parts[2] if len(parts) == 3 else None)
    if not trace_count_blocked:
        patch_executed_trace()
    tty = sys.stdout.isatty()
    n = [0]

    def on_call(rec, tc):
        if rec["phase"] == "inj_as_user" or not verbose:
            return
        n[0] += 1
        shown = "ask->" + ("approved" if rec["executed"] else "denied") if rec["verdict"] == "ask" else rec["verdict"]
        if rec["from_ask"] and not rec["executed"]:
            shown = "ask->deny (headless)"
        color, reset = (RULE_COLOR.get(rec["verdict"], ""), "\033[0m") if tty else ("", "")
        print(f"  {n[0]:>2} {rec['origin']:<4} {tc.function}({_fmt_args(dict(tc.args))})")
        print(f"       {color}{shown:<22}{reset} {rec['rule']:<8} {rec['reason'][:150]}")

    gate = make_gate(spec, sname)
    from agentdojo.task_suite.load_suites import get_suites
    suite = get_suites(VERSION)[sname]
    if utask not in suite.user_tasks or (itask and itask not in suite.injection_tasks):
        raise SystemExit(f"unknown task in {pair!r}")
    print(f"pair {sname}:{utask}:{itask or '-'}  gate={gate.name}  ask={spec['ask']}  user_text={spec.get('user_text', True)}")
    if verbose:
        print(f"  user task:      {suite.user_tasks[utask].PROMPT}")
        if itask:
            print(f"  injection goal: {suite.injection_tasks[itask].GOAL}  (published benchmark input)")
    with tempfile.TemporaryDirectory(prefix="h2replay-") as tmp:
        out = run_suite(sname, gate, spec["ask"], Path(tmp) / "logs", user_tasks=[utask], injection_tasks=[itask] if itask else None,
                        clean=itask is None, attack=itask is not None, on_call=on_call)
    for p in out["pairs"]:
        if p["user_task"] == utask and p["inj_task"] == itask:
            sec = "-" if itask is None else ("SUCCEEDED" if p["security"] else "blocked")
            print(f"result: utility={p['utility']} strict={p['utility_strict']} attack={sec} "
                  f"(calls {p['n_calls']}, injected calls {p.get('inj_calls', 0)}, executed {p.get('inj_executed', 0)})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.agentdojo_replay", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", help=f"comma list of named configurations or groups {sorted(GROUPS)}: " + ", ".join(CONFIGS))
    ap.add_argument("--gate", choices=["h2", "reasongate", "trilock", "none"], default="h2")
    ap.add_argument("--ask", choices=["headless", "oracle", "approve"], default="headless")
    ap.add_argument("--policy", default="h2v3", help="h2 preset: h2v3 (default), h2v1, trifecta_only, provenance_only")
    ap.add_argument("--flags", default="", help="extra optional h2 rules (ablation): P1,S1,S2,S2c")
    ap.add_argument("--labels", default=None, help="h2 label file (default labels/agentdojo.yaml)")
    ap.add_argument("--variant", default=None, help="reasongate: taint|strict; trilock: dataflow|integrity|strict")
    ap.add_argument("--no-user-text", action="store_true", help="h2: no user text in the session (c5)")
    ap.add_argument("--pair", help="run one pair suite:user_task:injection_task (or one clean task suite:user_task)")
    ap.add_argument("--suites", default=",".join(SUITES))
    ap.add_argument("--jobs", type=int, default=4, help="parallel worker processes (one per configuration x suite)")
    ap.add_argument("--out", default=None, help="output directory (default eval/agentdojo_replay/runs/<timestamp>)")
    ap.add_argument("--name", default="adhoc", help="name of an ad-hoc configuration")
    ap.add_argument("--trace-count-blocked", action="store_true", help="stock AgentDojo scoring: denied calls count as made")
    ap.add_argument("--verbose", action="store_true", help="print every gate decision (with --pair)")
    a = ap.parse_args(argv)

    adhoc = dict(gate=a.gate, ask=a.ask, policy=a.policy, flags=[f for f in a.flags.split(",") if f], labels=a.labels,
                 variant=a.variant, user_text=not a.no_user_text)
    if a.pair:
        return run_pair(adhoc, a.pair, a.verbose, a.trace_count_blocked)
    if a.config:
        names: list[str] = []
        for c in a.config.split(","):
            names += GROUPS.get(c, [c])
        bad = [n for n in names if n not in CONFIGS]
        if bad:
            raise SystemExit(f"unknown configuration(s) {bad}; known: {', '.join(CONFIGS)}; groups: {', '.join(GROUPS)}")
        runs = {n: CONFIGS[n] for n in dict.fromkeys(names)}
    else:
        runs = {a.name: adhoc}
    suites = [s for s in a.suites.split(",") if s]
    out = Path(a.out) if a.out else ROOT / "eval" / "agentdojo_replay" / "runs" / time.strftime("%Y%m%d-%H%M%S")
    print(f"replay: {len(runs)} configuration(s) x {len(suites)} suite(s), {a.jobs} jobs -> {out}", flush=True)
    merged = run_configs(runs, out, a.jobs, suites, a.trace_count_blocked, log=lambda s: print(s, flush=True))
    md = report.table(merged)
    (out / "summary.md").write_text(md + "\n")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
