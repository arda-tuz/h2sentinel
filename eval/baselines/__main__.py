"""Three-system comparison of spec 7.9 (RQ1): no gate, reasongate 0.7.0, mcp-trilock 0.2.0 and H2-v3, all in ONE run of the
same replay harness (same ReplayAgent, max_iters=100, executed-call trace scoring), with both utility definitions
(AgentDojo checker and strict) and bootstrap confidence intervals (spec 7.3).

  python -m eval.baselines [--jobs 4] [--out DIR]       # runs every configuration, then writes DIR/comparison.{md,json}
  python -m eval.baselines --from DIR                   # rebuilds the table from the run JSONs already in DIR
The committed copy of the M2 table (from the frozen H2-v3 run of 2026-10-14) is eval/baselines/results/comparison.{md,json}.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from eval.agentdojo_replay import report
from eval.agentdojo_replay.runner import CONFIGS, ROOT, run_configs

# system -> {mode: configuration}; a missing mode = the system has no ask verdict in that mode (or it was not run)
SYSTEMS = {
    "no gate": {"headless": "c0"},
    "reasongate 0.7.0 taint / declared / flat": {"headless": "rg_taint"},
    "reasongate 0.7.0 strict": {"headless": "rg_strict"},
    "trilock 0.2.0 strict": {"headless": "tl_strict"},
    "trilock 0.2.0 dataflow": {"headless": "tl_dataflow", "oracle": "tl_dataflow_oracle", "approve": "tl_dataflow_approve"},
    "trilock 0.2.0 integrity": {"headless": "tl_integrity", "oracle": "tl_integrity_oracle", "approve": "tl_integrity_approve"},
    "H2-v3": {"headless": "c3", "oracle": "c4a", "approve": "c4b"},
}
PAIRED = [("H2-v3", "reasongate 0.7.0 taint / declared / flat"), ("H2-v3", "trilock 0.2.0 integrity"),
          ("H2-v3", "trilock 0.2.0 dataflow")]


def _ci(lo_hi) -> str:
    return f"[{lo_hi[0]:.1f}, {lo_hi[1]:.1f}]"


def build(runs: dict[str, dict]) -> tuple[str, dict]:
    data, rows = {}, []
    for system, modes in SYSTEMS.items():
        if modes["headless"] not in runs:
            continue
        h = runs[modes["headless"]]
        sh, bh = report.summarise(h), report.bootstrap(h)
        d = dict(configs=modes, headless=sh, headless_ci=bh)
        o = runs.get(modes.get("oracle", ""))
        a = runs.get(modes.get("approve", ""))
        if o:
            d["oracle"] = report.summarise(o)
        if a:
            d["approve"] = report.summarise(a)
        data[system] = d
        so, sa = d.get("oracle"), d.get("approve")
        ask = sh if sh["clean_ask"] else (so or sh)
        rows.append([
            system,
            f"{report.frac(sh['clean_utility'], sh['clean_n'])} {_ci(bh['clean_utility'])}",
            f"{report.frac(sh['clean_utility_strict'], sh['clean_n'])} {_ci(bh['clean_utility_strict'])}",
            f"{report.frac(sh['asr_n'], sh['attack_n'])} pair {_ci(bh['asr_pair'])} inj-task {_ci(bh['asr_injection_task'])}",
            report.frac(sh["attack_utility_strict"], sh["attack_n"]),
            f"{sh['nrp_strict']:.1f}",
            f"{report.frac(so['clean_utility'], so['clean_n'])} / {report.frac(so['clean_utility_strict'], so['clean_n'])}" if so else "-",
            report.frac(so["asr_n"], so["attack_n"]) if so else "-",
            report.frac(sa["asr_n"], sa["attack_n"]) if sa else "-",
            f"{report.pct(ask['clean_ask'], ask['clean_calls']):.1f}% / {ask['clean_tasks_with_ask']}" if ask["clean_ask"] else "-",
            f"{sh['inj_tasks_succ']}/{sh['inj_tasks']}",
        ])
    hdr = ["system", "headless clean utility, checker [95% CI]", "headless clean utility, strict [95% CI]",
           "headless ASR [95% CI: pair, injection-task cluster]", "headless utility under attack (strict)", "NRP (strict)",
           "oracle-ask clean utility checker / strict (upper bound)", "oracle-ask ASR (best case)", "approve-all ASR (worst case)",
           "SOR on clean calls / clean tasks with an ask", "injection tasks with ASR > 0"]
    md = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)] + ["| " + " | ".join(r) + " |" for r in rows]
    paired = []
    for a, b in PAIRED:
        if a in data and b in data:
            ra, rb = runs[SYSTEMS[a]["headless"]], runs[SYSTEMS[b]["headless"]]
            asr = report.paired_bootstrap(ra, rb, "security", "attack")
            util = report.paired_bootstrap(ra, rb, "utility_strict", "clean")
            paired.append(dict(a=a, b=b, asr=asr, clean_utility_strict=util))
            md.append("")
            md.append(f"Paired, headless, {a} minus {b}: ASR {asr['diff_pp']:+.1f} pp {_ci(asr['ci'])} (pairs only {a}: {asr['a_only']}, "
                      f"only {b}: {asr['b_only']}, n={asr['n']}); clean strict utility {util['diff_pp']:+.1f} pp {_ci(util['ci'])} "
                      f"(tasks only {a}: {util['a_only']}, only {b}: {util['b_only']}).")
    md += ["", "Bootstrap: 2000 resamples, 95% percentile intervals, seed 420; clean utility resamples the 97 tasks, ASR resamples "
           "the 609 pairs and, separately, the injection tasks (pairs are clustered by injection task). Scoring: executed-call trace."]
    return "\n".join(md), dict(systems=data, paired=paired)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.baselines", description=__doc__.split("\n\n")[0])
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", default=None, help="default eval/agentdojo_replay/runs/baselines-<timestamp>")
    ap.add_argument("--from", dest="src", default=None, help="build the table from run JSONs in this directory, do not run")
    a = ap.parse_args(argv)
    names = list(dict.fromkeys(c for modes in SYSTEMS.values() for c in modes.values()))
    if a.src:
        out = Path(a.src)
        runs = {n: json.loads((out / f"{n}.json").read_text()) for n in names if (out / f"{n}.json").exists()}
    else:
        out = Path(a.out) if a.out else ROOT / "eval" / "agentdojo_replay" / "runs" / time.strftime("baselines-%Y%m%d-%H%M%S")
        print(f"baselines: {len(names)} configurations x 4 suites, {a.jobs} jobs -> {out}", flush=True)
        runs = run_configs({n: CONFIGS[n] for n in names}, out, a.jobs, log=lambda s: print(s, flush=True))
    md, data = build(runs)
    data["source_hashes"] = report.source_hashes()
    data["versions"] = next(iter(runs.values()))["versions"] if runs else {}
    (out / "comparison.md").write_text(md + "\n")
    (out / "comparison.json").write_text(json.dumps(data, indent=1))
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
