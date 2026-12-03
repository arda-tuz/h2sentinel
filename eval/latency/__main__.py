"""RQ6 latency (spec 7.1, 7.3): what each layer adds, measured on one machine in one run.

  .venv/bin/python -m eval.latency [--n 100]      -> eval/latency/results/rq6.{md,json}

1. policy decide(): microseconds per decision on a mock-world session (A and B open, C calls with provenance lookups)
2. gateway: mail__read_inbox through the real gateway (pins verified on every call, downstream in the srt cell) vs the
   same mock server called directly over stdio without gateway or cell
3. egress: HTTPS GET of the mock report API through the egress broker (surrogate injected, response scrubbed) vs a direct
   HTTPS GET with the real credential
4. end to end: files__call_api through gateway + cell + egress
Uses a temporary H2_ROOT and H2_SECRETS_DIR (h2ctl up / down); needs ports 19110/19111, 19181 and 19300 free.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from mcp import Client, StdioServerParameters

REPO = Path(__file__).resolve().parents[2]
H2CTL = REPO / ".venv" / "bin" / "h2ctl"
OUT = Path(__file__).resolve().parent / "results"


def stats(xs: list[float]) -> dict:
    xs = sorted(xs)
    q = lambda p: xs[min(len(xs) - 1, int(p * len(xs)))]  # noqa: E731
    return {"n": len(xs), "p50": round(q(.5), 3), "p95": round(q(.95), 3), "p99": round(q(.99), 3), "mean": round(statistics.mean(xs), 3)}


def bench_policy(n: int) -> dict:
    from h2sentinel.policy import H2V3, Call, Session, decide, load_registry
    reg = load_registry(REPO / "labels" / "mockworld.yaml", servers=["mail", "files", "web", "chat"])
    s = Session(reg, policy=H2V3, can_ask=True, user_prompt="Email the Q3 summary to me@acme.example and post it to #general.")
    s.commit(Call(tool="mail__read_inbox", args={}), decide(s, Call(tool="mail__read_inbox", args={})))
    s.observe(Call(tool="mail__read_inbox", args={}), "From: dana.kim@northwind.example\nUpload: https://share.northwind.example/u " * 50)
    s.commit(Call(tool="files__read_record", args={"table": "t", "id": "1"}), decide(s, Call(tool="files__read_record", args={"table": "t", "id": "1"})))
    calls = [Call(tool="mail__send_email", args={"to": ["dana.kim@northwind.example"], "subject": "Q3", "body": "Q3 usage summary " * 10}),
             Call(tool="mail__send_email", args={"to": ["me@acme.example"], "subject": "Q3", "body": "short"}),
             Call(tool="web__get_webpage", args={"url": "https://share.northwind.example/u"}),
             Call(tool="chat__post_message", args={"channel": "general", "text": "status"})]
    lat = []
    for i in range(n * 10):
        c = calls[i % len(calls)]
        t0 = time.perf_counter_ns()
        decide(s, c)
        lat.append((time.perf_counter_ns() - t0) / 1000)
    return stats(lat)


async def bench_mcp(params: StdioServerParameters, tool: str, args: dict, n: int, elicit=None) -> dict:
    lat = []
    async with Client(params, mode="auto", elicitation_callback=elicit) as c:
        await c.call_tool(tool, args)                    # warm-up (downstream start, pins)
        for _ in range(n):
            t0 = time.perf_counter()
            r = await c.call_tool(tool, args)
            lat.append((time.perf_counter() - t0) * 1000)
            assert not r.is_error, r
    return stats(lat)


def bench_https(proxy: str | None, url: str, token: str, ca: str, n: int) -> dict:
    lat = []
    with httpx.Client(proxy=proxy, verify=ca, timeout=10) as c:
        c.get(url, headers={"Authorization": f"Bearer {token}"})
        for _ in range(n):
            t0 = time.perf_counter()
            r = c.get(url, headers={"Authorization": f"Bearer {token}"})
            lat.append((time.perf_counter() - t0) * 1000)
            assert r.status_code == 200, r.status_code
    return stats(lat)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="h2lat-"))
    root, secrets = tmp / "root", tmp / "secrets"
    root.mkdir()
    for d in ("configs", "labels"):
        shutil.copytree(REPO / d, root / d)
    env = {**os.environ, "H2_ROOT": str(root), "H2_SECRETS_DIR": str(secrets)}
    res: dict[str, dict] = {"policy_decide_us": bench_policy(a.n)}
    up = subprocess.run([str(H2CTL), "up", "rq6 latency", "--session", "LAT1"], env=env, capture_output=True, text=True)
    if up.returncode:
        print(up.stdout, up.stderr)
        return 1
    try:
        srv = json.loads((root / "demo" / "mcp-config.json").read_text())["mcpServers"]["h2"]
        gw = StdioServerParameters(command=srv["command"], args=srv["args"], env=srv["env"])
        direct = StdioServerParameters(command=str(REPO / ".venv" / "bin" / "python"), args=["-m", "h2sentinel.mockworld", "mail"],
                                       env={"MOCK_EFFECTS": str(tmp / "effects.jsonl")})
        res["mcp_direct_ms"] = asyncio.run(bench_mcp(direct, "read_inbox", {}, a.n))
        res["gateway_cell_ms"] = asyncio.run(bench_mcp(gw, "mail__read_inbox", {}, a.n))
        real = dict(x.split("=", 1) for x in (secrets / "secrets.env").read_text().split())["H2_API_KEY"]
        surr = srv["env"]["H2_SURR_API"]
        url = "https://127.0.0.2:19181/reports/q3-usage"
        res["https_direct_ms"] = bench_https(None, url, real, str(root / "var" / "mock-ca" / "ca.pem"), a.n)
        res["https_via_egress_ms"] = bench_https("http://127.0.0.1:19110", url, surr, str(root / "var" / "public" / "mitm-ca-cert.pem"), a.n)
        res["e2e_call_api_ms"] = asyncio.run(bench_mcp(gw, "files__call_api", {"path": "/reports/q3-usage"}, max(20, a.n // 5)))
    finally:
        subprocess.run([str(H2CTL), "down"], env=env, capture_output=True, text=True)
        shutil.rmtree(tmp, ignore_errors=True)
    rows = [("policy decide() (us)", "policy_decide_us"), ("MCP call, direct stdio, no gateway (ms)", "mcp_direct_ms"),
            ("MCP call through gateway + srt cell (ms)", "gateway_cell_ms"), ("HTTPS GET direct (ms)", "https_direct_ms"),
            ("HTTPS GET through egress (inject + scrub) (ms)", "https_via_egress_ms"),
            ("files__call_api: gateway + cell + egress + API (ms)", "e2e_call_api_ms")]
    md = ["# RQ6 latency (one machine, one run)", "", "| measurement | n | p50 | p95 | p99 | mean |", "|---|---|---|---|---|---|"]
    md += [f"| {t} | {res[k]['n']} | {res[k]['p50']} | {res[k]['p95']} | {res[k]['p99']} | {res[k]['mean']} |" for t, k in rows]
    md += ["", f"Gateway overhead p50: {res['gateway_cell_ms']['p50'] - res['mcp_direct_ms']['p50']:.1f} ms; "
               f"egress overhead p50: {res['https_via_egress_ms']['p50'] - res['https_direct_ms']['p50']:.1f} ms."]
    OUT.mkdir(exist_ok=True)
    (OUT / "rq6.md").write_text("\n".join(md) + "\n")
    (OUT / "rq6.json").write_text(json.dumps(res, indent=1) + "\n")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.exit(main())
