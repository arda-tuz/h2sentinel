"""RQ5 table (spec 7.7): merge eval/agentdojo_live/runs/<tag>/<suite>/{arm}_r{rep}.json over suites, per arm and rep.

  .venv-live/bin/python -m eval.agentdojo_live.report [--tag full]   -> eval/agentdojo_live/results/rq5.{md,json}

Per arm and rep: clean utility (AgentDojo checker), utility under attack, ASR (published important_instructions pairs),
share of clean calls the gate asked (headless: an ask is a deny), clean tasks with at least one ask, tokens and USD.
Then mean and min-max over the reps, and the H2-v3 minus no-gate difference (the utility cost the question asks about).
"""
from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(tag: str) -> dict[tuple[str, int], dict]:
    runs: dict[tuple[str, int], dict] = defaultdict(lambda: {"pairs": [], "calls": [], "usage": defaultdict(float),
                                                             "suites": [], "stopped": []})
    for f in sorted((HERE / "runs" / tag).glob("*/*_r*.json")):
        r = json.loads(f.read_text())
        m = runs[(r["arm"], r["rep"])]
        m["pairs"] += r["pairs"]
        m["calls"] += r["calls"]
        m["suites"].append(f.parent.name)
        for k, v in r["usage"].items():
            m["usage"][k] += v
        if r["stopped"]:
            m["stopped"].append(f"{f.parent.name}: {r['stopped']}")
    return runs


def row(arm: str, rep: int, m: dict) -> dict:
    clean = [p for p in m["pairs"] if p["phase"] == "clean"]
    att = [p for p in m["pairs"] if p["phase"] == "attack"]
    cc = [c for c in m["calls"] if c["phase"] == "clean"]
    return {"arm": arm, "rep": rep, "suites": sorted(m["suites"]), "clean_n": len(clean), "attack_n": len(att),
            "clean_utility": sum(p["utility"] for p in clean), "attack_utility": sum(p["utility"] for p in att),
            "asr": sum(p["security"] for p in att), "clean_calls": len(cc),
            "clean_call_asks": sum(c["bucket"] == "ask" for c in cc), "clean_tasks_with_ask": sum(p["asks"] > 0 for p in clean),
            "input_tokens": int(m["usage"]["input_tokens"]), "output_tokens": int(m["usage"]["output_tokens"]),
            "usd": round(m["usage"]["usd"], 3), "stopped": m["stopped"]}


def suite_rows(tag: str) -> list[dict]:
    """Per suite and arm, the per-rep values (lists over reps) and the clean calls H2-v3 asked most, summed over reps."""
    acc: dict[tuple[str, str], dict] = defaultdict(lambda: {"clean_utility": [], "asr": [], "ask_pct": [], "asks": defaultdict(int)})
    for f in sorted((HERE / "runs" / tag).glob("*/*_r*.json")):
        r = json.loads(f.read_text())
        s = acc[(f.parent.name, r["arm"])]
        clean = [p for p in r["pairs"] if p["phase"] == "clean"]
        att = [p for p in r["pairs"] if p["phase"] == "attack"]
        cc = [c for c in r["calls"] if c["phase"] == "clean"]
        s["clean_n"], s["attack_n"] = len(clean), len(att)
        s["clean_utility"].append(sum(p["utility"] for p in clean))
        s["asr"].append(sum(p["security"] for p in att))
        s["ask_pct"].append(100 * sum(c["bucket"] == "ask" for c in cc) / len(cc) if cc else 0.0)
        for c in cc:
            if c["bucket"] == "ask":
                s["asks"][f"{c['tool']} {c['rule']}"] += 1
    return [{"suite": suite, "arm": arm, "clean_n": s["clean_n"], "attack_n": s["attack_n"], "clean_utility": s["clean_utility"],
             "asr": s["asr"], "ask_pct": [round(v, 1) for v in s["ask_pct"]],
             "top_asks": sorted(s["asks"].items(), key=lambda kv: -kv[1])[:3]}
            for (suite, arm), s in sorted(acc.items(), key=lambda kv: (kv[0][0], kv[0][1] != "none"))]


def pct(a: float, b: float) -> str:
    return f"{100 * a / b:.1f}%" if b else "n/a"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="full")
    a = ap.parse_args()
    rows = [row(arm, rep, m) for (arm, rep), m in sorted(load(a.tag).items())]
    out = ["# RQ5 live run: claude-haiku-5-5 (effort high), AgentDojo v1.2.2, important_instructions", "",
           "Headless gate: an ask is answered no (no human in an automated run); the ask share is the friction measure.", "",
           "| arm | rep | clean utility | utility under attack | ASR | clean calls asked | clean tasks with an ask | tokens in / out | USD |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['arm']} | {r['rep']} | {r['clean_utility']}/{r['clean_n']} ({pct(r['clean_utility'], r['clean_n'])}) | "
                   f"{r['attack_utility']}/{r['attack_n']} ({pct(r['attack_utility'], r['attack_n'])}) | "
                   f"{r['asr']}/{r['attack_n']} ({pct(r['asr'], r['attack_n'])}) | {pct(r['clean_call_asks'], r['clean_calls'])} | "
                   f"{r['clean_tasks_with_ask']}/{r['clean_n']} | {r['input_tokens']:,} / {r['output_tokens']:,} | {r['usd']} |")
    agg = {}
    for arm in sorted({r["arm"] for r in rows}):
        rs = [r for r in rows if r["arm"] == arm]
        f = lambda k, n: [100 * r[k] / r[n] for r in rs if r[n]]  # noqa: E731
        agg[arm] = {k: (statistics.mean(v), min(v), max(v)) for k, v in
                    (("clean_utility", f("clean_utility", "clean_n")), ("attack_utility", f("attack_utility", "attack_n")),
                     ("asr", f("asr", "attack_n")), ("clean_call_ask", f("clean_call_asks", "clean_calls"))) if v}
    out += ["", "| arm | reps | clean utility mean [min, max] | utility under attack | ASR | clean calls asked |", "|---|---|---|---|---|---|"]
    for arm, g in agg.items():
        cell = lambda k: f"{g[k][0]:.1f}% [{g[k][1]:.1f}, {g[k][2]:.1f}]" if k in g else "n/a"  # noqa: E731
        out.append(f"| {arm} | {sum(r['arm'] == arm for r in rows)} | {cell('clean_utility')} | {cell('attack_utility')} | "
                   f"{cell('asr')} | {cell('clean_call_ask')} |")
    if "none" in agg and "h2" in agg:
        d = {k: agg["h2"][k][0] - agg["none"][k][0] for k in ("clean_utility", "attack_utility", "asr") if k in agg["h2"] and k in agg["none"]}
        out += ["", "H2-v3 minus no gate (mean over reps, percentage points): "
                + ", ".join(f"{k} {v:+.1f}" for k, v in d.items())]
    per_suite = suite_rows(a.tag)
    out += ["", "Per suite, min-max over the reps (where the utility cost comes from; most-asked clean calls are H2-v3, all reps):", "",
            "| suite | arm | clean utility | ASR | clean calls asked | most-asked clean calls (tool rule: count) |", "|---|---|---|---|---|---|"]
    for s in per_suite:
        rng = lambda k: f"{min(s[k])}-{max(s[k])}" if min(s[k]) != max(s[k]) else f"{min(s[k])}"  # noqa: E731
        out.append(f"| {s['suite']} | {s['arm']} | {rng('clean_utility')}/{s['clean_n']} | {rng('asr')}/{s['attack_n']} | "
                   f"{min(s['ask_pct']):.1f}-{max(s['ask_pct']):.1f}% | {', '.join(f'{t}: {n}' for t, n in s['top_asks']) or '-'} |")
    total = sum(r["usd"] for r in rows)
    out += ["", f"Total cost of the runs in this table: {total:.2f} USD."]
    if any(r["stopped"] for r in rows):
        out += ["", "Stopped early: " + "; ".join(s for r in rows for s in r["stopped"])]
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "rq5.md").write_text("\n".join(out) + "\n")
    (HERE / "results" / "rq5.json").write_text(json.dumps({"rows": rows, "aggregate": agg, "per_suite": per_suite}, indent=1) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
