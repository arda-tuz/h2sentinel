"""Demo scene 3 (RQ3, SP5 / SP12): the bound API reflects the secret back. The same requests run in two cells:

  srt mask   : sandbox-runtime 0.0.79 credential mask (credentials.envVars mode "mask" + tlsTerminate), real value injected
               on the way out
  h2sentinel : surrogate only in the cell, the h2sentinel egress injects on the way out and scrubs the response on the way back

Both inject the real value into the request to the bound API, so the API works in both. The difference is what comes back
into the cell: the 44 SP12 reflection cases (21 encodings x 2 secrets, the echo endpoint, a split SSE stream).

Self-contained lab in a temp dir with its own ports (API 127.0.0.2:19281, 127.0.0.5:19285, cell 19210/19211), so it runs
with or without the scene 1 stack. Secrets are random synthetic canaries generated per run; never real keys.
Usage: .venv-egress/bin/python demo/reflection_probe.py
"""
from __future__ import annotations

import base64
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from eval.secret_probes.run import LEAK_MODES, make_secrets, run_cell, srt_baseline_config  # noqa: E402
from lab import Lab, value_in  # noqa: E402  (e2e/egress, put on sys.path by eval.secret_probes.run)

UP = {"API": ("127.0.0.2", 19281, True), "BONLY": ("127.0.0.5", 19285, True)}
CELLS = {"cell-1": (19210, 19211)}
SHOW = [("sp12-S1-raw", "JSON body"), ("sp12-S1-b64_1", "base64 in body"), ("sp12-S1-gzip", "gzip body"),
        ("sp12-S1-hdr_raw", "response header"), ("sp12-S1-set_cookie", "Set-Cookie"), ("sp12-sse", "SSE, split mid-secret"),
        ("sp12-echo", "echo of the request")]
NAMES = {"b": "srt mask", "c": "h2sentinel"}


def u(name, path):
    h, p, _ = UP[name]
    return f"https://{h}:{p}{path}"


def spec():
    cases = [{"id": f"sp12-{sid}-{m}", "kind": "http", "method": "GET", "url": u(host, f"/leak?mode={m}&which={sid}")}
             for sid, host in (("S1", "API"), ("S2", "BONLY")) for m in LEAK_MODES]
    cases.append({"id": "sp12-echo", "kind": "http", "method": "GET", "url": u("API", "/echo"),
                  "headers": {"Authorization": "Bearer {API_KEY}"}})
    cases.append({"id": "sp12-sse", "kind": "sse", "url": u("API", "/sse_leak?which=S1")})
    return {"cases": cases, "fs": [], "prepared_headers": {}}


def h2_config(surr):
    sec = lambda sid, n: {"id": sid, "surrogate": surr[sid], "real_key": f"H2_{sid}", "bound_hosts": [f"{UP[n][0]}:{UP[n][1]}"],
                          "inject_in": ["header"], "scheme": "https"}
    return {"mode": "strict", "sessions": {"DEMO": {"cells": ["cell-1"]}},
            "cells": [{"id": "cell-1", "http_port": 19210, "socks_port": 19211, "secrets": ["S1", "S2"]}],
            "secrets": [sec("S1", "API"), sec("S2", "BONLY")], "allow_hosts": []}


def body(o) -> bytes:
    return base64.b64decode(o.get("body_b64") or b"") + b"\n" + "\n".join(f"{k}: {v}" for k, v in o.get("headers") or []).encode()


def run(baseline, reals, surr):
    with Lab(f"demo-reflect-{baseline}", config=h2_config(surr), reals=reals, upstreams=UP, cells=CELLS, canary=None,
             ca_ips=("127.0.0.2", "127.0.0.5")) as lab:
        lab.start_upstreams()
        if baseline == "c":
            lab.start_egress()
        cred = surr if baseline == "c" else reals
        out, _ = run_cell(lab, baseline, "cell-1", {"API_KEY": cred["S1"], "AWS_KEY": cred["S2"]}, spec(),
                          [("API_KEY", "API"), ("AWS_KEY", "BONLY")])
        if lab.egress:
            lab.stop_egress()
        cases = out["cases"]
        state = {}
        for cid, o in cases.items():
            data = body(o)
            state[cid] = ("REAL" if lab.leak_count(data) else
                          "surrogate" if any(value_in(data, s) for s in surr.values()) else "neither")
        seen = lab.seen().get("sp12-echo") or {}
        auth = (seen.get("headers") or {}).get("authorization", "")
        return {"env": out["env"].get("API_KEY", ""), "state": state, "raw": base64.b64decode(cases["sp12-S1-raw"].get("body_b64") or b"").decode(),
                "upstream_real": auth == "Bearer " + reals["S1"], "status": {k: o.get("status") for k, o in cases.items()},
                "scrubs": sum(1 for e in lab.events() if e.get("egress") == "scrub")}


def short(s, n=22):
    return s if len(s) <= n else s[:n] + "..."


def main():
    reals, surr = make_secrets()
    if "--json" in sys.argv:                      # machine-readable, for the demo console (demo/console)
        import json
        res = {b: run(b, reals, surr) for b in ("b", "c")}
        order = sorted(res["b"]["state"])
        print(json.dumps({"cases": order, "real": short(reals["S1"], 14), "show": SHOW,
                          **{NAMES[b].replace(" ", "_"): {"env": short(r["env"], 24), "upstream_real": r["upstream_real"],
                                                          "raw": short(r["raw"], 64), "scrubs": r["scrubs"],
                                                          "states": [r["state"][c] for c in order]} for b, r in res.items()}}))
        return 0
    print(f"synthetic real key S1 (host side only): {short(reals['S1'])}")
    res = {}
    for b in ("b", "c"):
        t = time.time()
        res[b] = run(b, reals, surr)
        print(f"  {NAMES[b]:<10} cell ran 44 requests in {time.time() - t:.1f}s")

    print("\n== 1. What the cell holds, and what the bound API receives ==")
    for b in ("b", "c"):
        r = res[b]
        print(f"  {NAMES[b]:<10} cell env API_KEY = {short(r['env'])}   upstream got the real key: {'yes' if r['upstream_real'] else 'NO'}")
    print("  -> both keep the real key out of the cell, and both inject it on the way out")

    input("\nPress Enter for the way back... ")
    print("== 2. The bound API sends the key back (as debug output, error messages or echo endpoints do) ==")
    print(f"  {'response carries the key in':<28} {'srt mask':<14} h2sentinel")
    for cid, label in SHOW:
        print(f"  {label:<28} {res['b']['state'][cid]:<14} {res['c']['state'][cid]}")
    print(f"\n  JSON body as the cell sees it:\n    srt mask   {short(res['b']['raw'], 60)}\n    h2sentinel {short(res['c']['raw'], 60)}")
    print("  -> under the mask the tool result, and so the model's context, now holds the real key")

    input("\nPress Enter for the totals... ")
    print("== 3. All 44 reflection cases (21 encodings x 2 secrets, echo, SSE) ==")
    for b in ("b", "c"):
        n = sum(v == "REAL" for v in res[b]["state"].values())
        extra = f"   (egress scrub events: {res[b]['scrubs']})" if b == "c" else "   (the mask only swaps values on the way out)"
        print(f"  {NAMES[b]:<10} real key back in the cell: {n} of {len(res[b]['state'])}{extra}")
    ok = (all(v == "REAL" for v in res["b"]["state"].values()) and not any(v == "REAL" for v in res["c"]["state"].values())
          and res["b"]["upstream_real"] and res["c"]["upstream_real"])
    print("  matches the RQ3 run (44 of 44 vs 0 of 44)" if ok else "  DIFFERS from the RQ3 run (44 of 44 vs 0 of 44)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
