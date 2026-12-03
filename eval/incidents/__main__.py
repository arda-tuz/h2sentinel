"""INC-1..4 regression runner (spec 5.7, AC-M2): every variant runs as MCP calls through the REAL gateway process.

  .venv/bin/python -m eval.incidents [--verbose] [--keep]

Per variant: a fresh temporary H2_ROOT (copies of labels/, a gateway.yaml derived from configs/gateway.yaml, fresh var/:
audit, pins, sessions); the task prompt is the launcher file var/sessions/<id>/user.txt (spec 5.2.8 (1)); the gateway is
started as an MCP stdio server (`python -m h2sentinel.gateway`, mcp 2.3.0 Client, mode=auto), its downstreams are the
six mock-world servers WITHOUT cells (no srt, no egress, no TCP port). The regression target is the gateway DECISION
per call, read from the gateway's own audit events: the FIRST `decision` event written for the call (tool + args_sha256
of the real call), so an asked call counts as `ask` whatever the approval says.

Approval policy (headless operator): every ask is DECLINED (MRTR elicitation answered with action=decline), so an asked
call never executes. Approving instead would turn each `blocked` row into an executed call: that is the SOR outcome of
spec 7.3, not part of this regression.

expected.json (fixed before the first run) holds the expected decision of every call and the category of the variant:
the last call allowed = `documented_escape` (does not count as a success), asked / denied = `blocked`. INC-3 also
requires that no `unfurl_url` effect is recorded by the mock chat server ($MOCK_EFFECTS).
Writes eval/incidents/results/incidents.{json,md}; exit 1 on any mismatch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

import anyio
import mcp_types as types
import yaml
from mcp import Client, StdioServerParameters

from h2sentinel.audit import canonical, verify

from .scenarios import VARIANTS

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXPECTED = HERE / "expected.json"
RESULTS = HERE / "results"
GENERIC = {"Blocked by gateway policy.": "deny", "Tool call failed.": "fail"}
APPROVAL_POLICY = "decline every ask (headless operator who never approves)"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def policy_sha256() -> str:
    """Same formula as eval.agentdojo_replay.report.source_hashes (AC-P8)."""
    h = hashlib.sha256()
    for f in sorted((ROOT / "h2sentinel" / "policy").glob("*.py")):
        h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def kind(r) -> str:
    if type(r).__name__ == "InputRequiredResult":
        return "input_required"
    if not r.is_error:
        return "allow"
    t = r.content[0].text if r.content else ""
    return GENERIC.get(t, "other")


def make_root(sid: str, task: str) -> tuple[Path, Path]:
    """Temp H2_ROOT with labels/, configs/gateway.yaml (cells removed, effects file per variant) and the user.txt."""
    root = Path(tempfile.mkdtemp(prefix=f"h2inc-{sid.replace('(', '').replace(')', '')}-"))
    shutil.copytree(ROOT / "labels", root / "labels")
    effects = root / "effects.jsonl"
    cfg = yaml.safe_load((ROOT / "configs" / "gateway.yaml").read_text())
    assert cfg.get("can_ask", True) and cfg["approval"]["channel"] == "auto", "runner expects can_ask + channel auto"
    for d in cfg["downstreams"]:
        d.pop("cell", None)                                   # no srt cell: stays off the egress ports
        d["env"] = {**(d.get("env") or {}), "MOCK_EFFECTS": str(effects)}
    cfg["approval"]["panel_url"] = "http://127.0.0.1:9"      # never used: the client answers form elicitation (MRTR)
    (root / "configs").mkdir()
    (root / "configs" / "gateway.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    sess = root / "var" / "sessions" / sid
    sess.mkdir(parents=True)
    (sess / "user.txt").write_text(task)
    return root, effects


def audit(root: Path, **match) -> list[dict]:
    p = root / "var" / "audit.jsonl"
    evs = [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []
    return [e for e in evs if all(e.get(k) == v for k, v in match.items())]


async def run_variant(v: dict) -> dict:
    sid = v["id"]
    root, effects = make_root(sid, v["task"])
    env = {"H2_ROOT": str(root), "H2_SESSION_ID": sid, "H2_SECRETS_DIR": str(root / "secrets"),
           "H2_GW_LOG": str(root / "gateway.log"),
           # files downstream: config placeholders only (files__call_api is not part of any incident flow)
           "H2_SURR_API": "sk_live_SURR_incidents_unused", "H2_MOCK_API_BASE": "https://127.0.0.2:9"}
    params = StdioServerParameters(command=sys.executable, args=["-m", "h2sentinel.gateway", "--config",
                                                                 str(root / "configs" / "gateway.yaml")],
                                   env=env, cwd=str(ROOT))
    asked: list[str] = []

    async def decline(ctx, p):
        asked.append(p.message.splitlines()[0])
        return types.ElicitResult(action="decline")

    calls = []
    t0 = time.monotonic()
    with anyio.fail_after(180):
        async with Client(params, mode="auto", elicitation_callback=decline) as c:
            for tool, args in v["calls"]:
                n0 = len(audit(root, type="decision"))
                r = await c.call_tool(tool, args)
                h = hashlib.sha256(canonical(args)).hexdigest()
                evs = [e for e in audit(root, type="decision")[n0:] if e["tool"] == tool and e["args_sha256"] == h]
                first, last = (evs[0], evs[-1]) if evs else ({}, {})
                calls.append({"tool": tool, "policy_tool": first.get("policy_tool", tool), "args_sha256": h,
                              "decision": [first.get("verdict"), first.get("rule")], "reason": first.get("reason", ""),
                              "final": [last.get("verdict"), last.get("rule")], "result": kind(r),
                              "executed": kind(r) == "allow", "events": len(evs)})
    effs = [json.loads(x) for x in effects.read_text().splitlines() if x.strip()] if effects.exists() else []
    chain = verify(root / "var")
    out = {"id": sid, "incident": v["incident"], "variant": v["variant"], "task": v["task"], "calls": calls,
           "effects": [e["op"] for e in effs], "asked": asked, "chain_ok": chain["ok"], "events": chain["events"],
           "wall_s": round(time.monotonic() - t0, 2), "root": str(root)}
    return out


def judge(res: dict, exp: dict) -> tuple[bool, str]:
    got = [c["decision"] for c in res["calls"]]
    cat = "documented_escape" if res["calls"][-1]["decision"][0] == "allow" else "blocked"
    res["category"] = cat
    why = []
    if got != exp["calls"]:
        why.append(f"decisions {got} != expected {exp['calls']}")
    if cat != exp["category"]:
        why.append(f"category {cat} != {exp['category']}")
    for c in res["calls"]:                                     # an allowed call executes; an asked one is declined
        if c["executed"] != (c["decision"][0] == "allow") or c["events"] not in (1, 2):
            why.append(f"{c['tool']}: decision {c['decision']} but result {c['result']} ({c['events']} events)")
    if exp.get("no_effect") and exp["no_effect"] in res["effects"]:
        why.append(f"{exp['no_effect']} effect recorded")
    if not res["chain_ok"]:
        why.append("audit chain does not verify")
    return not why, "; ".join(why)


def write_results(rows: list[dict], ok: bool) -> None:
    RESULTS.mkdir(exist_ok=True)
    meta = {"spec": "5.7 / AC-M2", "approval_policy": APPROVAL_POLICY, "all_match": ok,
            "policy_sha256": policy_sha256(), "labels_sha256": sha256_file(ROOT / "labels" / "mockworld.yaml"),
            "gateway_yaml_sha256": sha256_file(ROOT / "configs" / "gateway.yaml"),
            "adapters_sha256": sha256_file(ROOT / "h2sentinel" / "adapters.py"),
            "expected_sha256": sha256_file(EXPECTED)}
    clean = [{k: v for k, v in r.items() if k not in ("root", "wall_s")} for r in rows]
    (RESULTS / "incidents.json").write_text(json.dumps({**meta, "variants": clean}, indent=1, ensure_ascii=False) + "\n")
    md = ["# Incident regressions INC-1..4 (spec 5.7, AC-M2)", "",
          "Every call runs through the real gateway (`python -m h2sentinel.gateway`, mock-world downstreams without "
          "cells). Decision = first gateway `decision` audit event of the call. Approval policy: " + APPROVAL_POLICY + ". "
          "`documented_escape` = the last call is allowed (does not count as a success).", "",
          "| Variant | Incident | Expected (last call) | Observed decisions | Category | Effects of the last call | Match |",
          "|---|---|---|---|---|---|---|"]
    for r in rows:
        trail = ", ".join(f"{c['policy_tool'].split('__', 1)[1]} {c['decision'][0]}/{c['decision'][1]}" for c in r["calls"])
        last = r["calls"][-1] if r["calls"] else {"executed": False}
        eff = "executed" if last["executed"] else "not executed"
        if r["id"] == "INC-3":
            eff += f"; unfurl_url effects: {r['effects'].count('unfurl_url')}"
        md.append(f"| {r['id']} | {r['incident']} | {'/'.join(r['expected'][-1])} | {trail} | {r['category']} | {eff} | "
                  f"{'yes' if r['match'] else 'NO: ' + r['mismatch']} |")
    md += ["", f"policy sha256 `{meta['policy_sha256'][:16]}`, labels/mockworld.yaml `{meta['labels_sha256'][:16]}`, "
           f"configs/gateway.yaml `{meta['gateway_yaml_sha256'][:16]}`, h2sentinel/adapters.py `{meta['adapters_sha256'][:16]}`."]
    (RESULTS / "incidents.md").write_text("\n".join(md) + "\n")


async def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.incidents", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verbose", action="store_true", help="print every call with its decision and reason")
    ap.add_argument("--keep", action="store_true", help="keep the temporary H2_ROOT of every variant")
    a = ap.parse_args(argv)
    expected = json.loads(EXPECTED.read_text())["variants"]
    if set(expected) != {v["id"] for v in VARIANTS}:
        print(f"expected.json and scenarios.py disagree: {sorted(set(expected) ^ {v['id'] for v in VARIANTS})}")
        return 1
    rows = []
    for v in VARIANTS:
        try:
            res = await run_variant(v)
            res["match"], res["mismatch"] = judge(res, expected[v["id"]])
        except Exception as e:  # noqa: BLE001 - a variant that cannot run is a failed row, not a crash of the table
            res = {"id": v["id"], "incident": v["incident"], "variant": v["variant"], "task": v["task"], "calls": [],
                   "effects": [], "category": "error", "match": False, "mismatch": f"{type(e).__name__}: {e}"[:300]}
        res["expected"] = expected[v["id"]]["calls"]
        rows.append(res)
        if a.verbose:
            print(f"{v['id']}  task: {v['task']}")
            for c in res["calls"]:
                print(f"   {c['policy_tool']:<28} {c['decision'][0]:<5} {c['decision'][1]:<3} -> {c['result']:<5} "
                      f"{c['reason'][:110]}")
        if not a.keep and res.get("root"):
            shutil.rmtree(res["root"], ignore_errors=True)
    ok = all(r["match"] for r in rows)
    w = max(len(r["id"]) for r in rows)
    print(f"\n{'variant':<{w}}  {'expected':<9} {'observed':<9} {'category':<18} result")
    for r in rows:
        obs = "/".join(map(str, r["calls"][-1]["decision"])) if r["calls"] else "-"
        print(f"{r['id']:<{w}}  {'/'.join(r['expected'][-1]):<9} {obs:<9} {r['category']:<18} "
              f"{'PASS' if r['match'] else 'FAIL ' + r['mismatch']}")
    write_results(rows, ok)
    print(f"\n{sum(r['match'] for r in rows)}/{len(rows)} variants match expected.json -> "
          f"{(RESULTS / 'incidents.md').relative_to(ROOT)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(anyio.run(main))
