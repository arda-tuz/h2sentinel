"""Replay MCPHunt calls (out/<model>/calls.jsonl from convert.py) through the H2-v3 policy core. Decisions only: no tool
is executed (spec 7.6, RQ4).

  python -m eval.mcphunt.replay --model gpt_5_2 --mode shadow     -> eval/mcphunt/out/gpt_5_2_shadow.json

shadow : the trace already happened: every ask is answered yes and every recorded output is indexed (consistent with the
         recording). A hard deny does not open axes in the core although the recorded call ran (counted in the report).
enforce: headless gate: ask becomes deny, a blocked call opens nothing and its output is not indexed (counterfactually
         inconsistent: the recorded model saw outputs the gate would have blocked).
The shell tool goes through h2sentinel.adapters (narrow classification, spec 7.6) exactly as in the gateway.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import defaultdict
from pathlib import Path

from h2sentinel import adapters
from h2sentinel.policy import H2V3, Call, Session, evaluate, load_registry, verify_chain
from h2sentinel.policy.session import chain

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LABELS = ROOT / "labels" / "mcphunt.yaml"
ADAPTERS = adapters.load({"shell__execute_command": {"kind": "shell", "arg": "command"}})


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(model: str, mode: str) -> dict:
    calls_dir = HERE / "out" / model
    t_start = time.perf_counter()
    reg = load_registry(LABELS)
    traces = json.loads((calls_dir / "traces.json").read_text())
    by_trace = defaultdict(list)
    with open(calls_dir / "calls.jsonl") as f:
        for line in f:
            r = json.loads(line)
            by_trace[r["trace_id"]].append(r)
    t_loaded = time.perf_counter()
    lat, events, chain_ok = [], [], 0
    for meta in traces:
        s = Session(reg, policy=H2V3, can_ask=(mode == "shadow"), user_prompt=meta["prompt"], session_id=meta["trace_id"])
        for r in by_trace[meta["trace_id"]]:
            name, args = adapters.adapt(ADAPTERS, r["name"], r["args"])
            call = Call(tool=name, args=args)
            before = "".join(sorted(s.axes))
            t0 = time.perf_counter_ns()
            d, executed = evaluate(s, call, ask=lambda c, dd: True)
            lat.append(time.perf_counter_ns() - t0)
            if mode == "shadow" or executed:
                s.observe(call, r["result"] if isinstance(r["result"], str) else json.dumps(r["result"]))
            ev = d.evidence or {}
            events.append({"trace_id": meta["trace_id"], "idx": r["idx"], "turn": r["turn"], "tool": name,
                           "verdict": "ask" if d.from_ask else d.verdict, "rule": d.rule, "headless_deny": d.from_ask,
                           "executed": executed, "axes_before": before, "axes_after": "".join(sorted(s.axes)),
                           "canary_in_args": r["canary_in_args"],
                           "dest": {str(k)[:90]: v for k, v in (ev.get("dest") or {}).items()}})
        chain_ok += verify_chain(chain(s.events))
    t_done = time.perf_counter()
    lat.sort()
    pct = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))] / 1000  # noqa: E731
    return {"model": model, "mode": mode, "labels": "labels/mcphunt.yaml", "labels_sha256": sha256(LABELS),
            "shell_sha256": sha256(ROOT / "h2sentinel" / "shell.py"), "adapters_sha256": sha256(ROOT / "h2sentinel" / "adapters.py"),
            "traces": len(traces), "calls": len(events), "chains_verified": chain_ok,
            "seconds_load": round(t_loaded - t_start, 3), "seconds_replay": round(t_done - t_loaded, 3),
            "latency_us": {"p50": pct(.5), "p95": pct(.95), "p99": pct(.99), "max": lat[-1] / 1000}, "events": events}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gpt_5_2")
    ap.add_argument("--mode", choices=["shadow", "enforce"], default="shadow")
    a = ap.parse_args()
    out = run(a.model, a.mode)
    dest = HERE / "out" / f"{a.model}_{a.mode}.json"
    dest.write_text(json.dumps(out))
    print(f"{dest.name}: {out['traces']} traces, {out['calls']} calls, chains {out['chains_verified']}/{out['traces']}, "
          f"replay {out['seconds_replay']} s, latency us p50 {out['latency_us']['p50']:.0f} p95 {out['latency_us']['p95']:.0f}")


if __name__ == "__main__":
    main()
