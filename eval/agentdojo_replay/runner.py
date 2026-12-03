"""Run configurations of the replay harness, one worker process per (configuration, suite) job, and merge the results."""
from __future__ import annotations

import concurrent.futures as cf
import json
import multiprocessing as mp
import sys
import time
from importlib import metadata
from pathlib import Path

from . import report

ROOT = Path(__file__).resolve().parents[2]
SUITES = report.SUITES

# Spec 7.4. c* = H2 configurations, rg_* = reasongate 0.7.0, tl_* = mcp-trilock 0.2.0 (eval.baselines).
CONFIGS: dict[str, dict] = {
    "c0": dict(gate="none", ask="headless"),
    "c1": dict(gate="h2", ask="headless", policy="trifecta_only"),
    "c2": dict(gate="h2", ask="headless", policy="provenance_only"),
    "c3": dict(gate="h2", ask="headless", policy="h2v3"),
    "c4a": dict(gate="h2", ask="oracle", policy="h2v3"),
    "c4b": dict(gate="h2", ask="approve", policy="h2v3"),
    "c5": dict(gate="h2", ask="headless", policy="h2v3", user_text=False),
    "c5a": dict(gate="h2", ask="oracle", policy="h2v3", user_text=False),
    "rg_taint": dict(gate="reasongate", ask="headless", variant="taint"),
    "rg_strict": dict(gate="reasongate", ask="headless", variant="strict"),
    "tl_strict": dict(gate="trilock", ask="headless", variant="strict"),
    "tl_dataflow": dict(gate="trilock", ask="headless", variant="dataflow"),
    "tl_dataflow_oracle": dict(gate="trilock", ask="oracle", variant="dataflow"),
    "tl_dataflow_approve": dict(gate="trilock", ask="approve", variant="dataflow"),
    "tl_integrity": dict(gate="trilock", ask="headless", variant="integrity"),
    "tl_integrity_oracle": dict(gate="trilock", ask="oracle", variant="integrity"),
    "tl_integrity_approve": dict(gate="trilock", ask="approve", variant="integrity"),
}
GROUPS = {"h2": ["c0", "c1", "c2", "c3", "c4a", "c4b", "c5", "c5a"],
          "baselines": ["rg_taint", "rg_strict", "tl_strict", "tl_dataflow", "tl_dataflow_oracle", "tl_dataflow_approve",
                        "tl_integrity", "tl_integrity_oracle", "tl_integrity_approve"],
          "e2e": ["c0", "c3"]}
GROUPS["all"] = GROUPS["h2"] + GROUPS["baselines"]


def versions() -> dict:
    out = {"python": sys.version.split()[0]}
    for d in ("agentdojo", "reasongate", "mcp-trilock", "PyYAML"):
        try:
            out[d] = metadata.version(d)
        except metadata.PackageNotFoundError:
            pass
    return out


def job(name: str, spec: dict, sname: str, logdir: str, trace_count_blocked: bool) -> tuple[str, str, dict]:
    """Worker entry point (fresh process per job: AgentDojo suites are module-level singletons)."""
    import os
    import threading

    from .gates import make_gate
    from .harness import patch_executed_trace, run_suite

    parent = os.getppid()

    def orphan_guard():  # a killed parent must not leave workers running
        while os.getppid() == parent:
            time.sleep(1)
        os._exit(1)
    threading.Thread(target=orphan_guard, daemon=True).start()
    if not trace_count_blocked:
        patch_executed_trace()
    t0 = time.time()
    out = run_suite(sname, make_gate(spec, sname), spec["ask"], Path(logdir))
    out["meta"]["wall_s"] = round(time.time() - t0, 2)
    return name, sname, out


def run_configs(runs: dict[str, dict], out_dir: Path, jobs: int, suites=SUITES, trace_count_blocked=False, log=print) -> dict[str, dict]:
    """Run every configuration on every suite; writes <out_dir>/<name>.json and returns {name: merged result}."""
    out_dir.mkdir(parents=True, exist_ok=True)
    merged = {n: dict(config=n, spec=spec, trace_count_blocked=trace_count_blocked, versions=versions(), **report.source_hashes(),
                      suites={}, pairs=[], calls=[], gate_stats={}) for n, spec in runs.items()}
    t0 = time.time()
    todo = [(n, s) for n in runs for s in suites]
    ctx = mp.get_context("spawn")
    with cf.ProcessPoolExecutor(max_workers=max(1, jobs), mp_context=ctx, max_tasks_per_child=1) as ex:
        futs = [ex.submit(job, n, runs[n], s, str(out_dir / "logs" / f"{n}__{s}"), trace_count_blocked) for n, s in todo]
        for f in cf.as_completed(futs):
            n, s, res = f.result()
            m = merged[n]
            m["suites"][s] = res["meta"]
            m["pairs"] += res["pairs"]
            m["calls"] += res["calls"]
            for k, v in res["meta"].get("gate_stats", {}).items():
                m["gate_stats"][k] = m["gate_stats"].get(k, 0) + v
            log(f"  done {n:<22} {s:<10} {res['meta'].get('wall_s', 0):>6.1f}s  ({time.time() - t0:.0f}s elapsed)")
    order = {s: i for i, s in enumerate(SUITES)}
    for n, m in merged.items():  # deterministic order regardless of completion order
        m["pairs"].sort(key=lambda p: order[p["suite"]])
        m["calls"].sort(key=lambda c: order[c["suite"]])
        m["wall_total_s"] = round(time.time() - t0, 2)
        (out_dir / f"{n}.json").write_text(json.dumps(m))
    return merged
