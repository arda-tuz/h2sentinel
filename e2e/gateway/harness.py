"""Shared helpers for the gateway E2E scripts: temp world, gateway as a real stdio MCP server, process control,
audit / effects readers and the PASS/FAIL table."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import anyio
import httpx
import yaml
from mcp import Client, StdioServerParameters

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PY = sys.executable
GENERIC = {"Blocked by gateway policy.", "Tool call failed."}
PANEL_TOKEN = "e2e-panel-token"


class World:
    """One temp root (H2_ROOT): var/ (audit, pins, sessions), effects file, gateway config."""
    instances: list["World"] = []

    def __init__(self, name: str, **over: Any):
        World.instances.append(self)
        self.name = name
        self.root = Path(tempfile.mkdtemp(prefix=f"h2gw-{name}-"))
        self.var = self.root / "var"
        self.var.mkdir()
        self.effects = self.root / "effects.jsonl"
        self.gwlog = self.root / "gw.log"
        servers = over.pop("servers", ("mail", "files", "faults"))
        cfg: dict[str, Any] = {
            "labels": str(HERE / "labels.yaml"),
            "pins": {"db": str(self.var / "pins.sqlite"), "mode": "withhold", "verify_on_call": True, "verify_on_list": True},
            "approval": {"channel": "auto", "panel_url": "http://127.0.0.1:19201", "token_file": str(self.root / "panel.token"),
                         "timeout_s": 3},
            "call_timeout_s": 3, "connect_timeout_s": 20,
            "downstreams": [{"name": s, "command": [PY, str(HERE / "toy_servers.py"), s],
                             "env": {"MOCK_EFFECTS": str(self.effects)}} for s in servers],
        }
        for k, v in over.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k] = {**cfg[k], **v}
            else:
                cfg[k] = v
        self.cfg = cfg
        self.cfg_path = self.root / "gateway.yaml"
        self.write_cfg()

    def write_cfg(self) -> None:
        self.cfg_path.write_text(yaml.safe_dump(self.cfg))

    def env(self, sid: str = "S1", **extra: str) -> dict[str, str]:
        return {"H2_ROOT": str(self.root), "H2_SESSION_ID": sid, "H2_PANEL_TOKEN": PANEL_TOKEN,
                "H2_GW_LOG": str(self.gwlog), **extra}

    def params(self, sid: str = "S1", **extra: str) -> StdioServerParameters:
        return StdioServerParameters(command=PY, args=["-m", "h2sentinel.gateway", "--config", str(self.cfg_path)],
                                     env=self.env(sid, **extra), cwd=str(REPO))

    def client(self, sid: str = "S1", elicit: Any = None, mode: str = "auto", **extra: str) -> Client:
        return Client(self.params(sid, **extra), mode=mode, elicitation_callback=elicit)

    def audit(self, **match: Any) -> list[dict]:
        p = self.var / "audit.jsonl"
        evs = [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []
        return [e for e in evs if all(e.get(k) == v for k, v in match.items())]

    def effects_list(self, **match: Any) -> list[dict]:
        evs = [json.loads(l) for l in self.effects.read_text().splitlines()] if self.effects.exists() else []
        return [e for e in evs if all(e.get(k) == v for k, v in match.items())]

    def gw_log(self) -> list[dict]:
        return [json.loads(l) for l in self.gwlog.read_text().splitlines()] if self.gwlog.exists() else []


def text(r: Any) -> str:
    return r.content[0].text if getattr(r, "content", None) else ""


def kind(r: Any) -> str:
    """allow | deny | fail | input_required"""
    if type(r).__name__ == "InputRequiredResult":
        return "input_required"
    if not r.is_error:
        return "allow"
    return {"Blocked by gateway policy.": "deny", "Tool call failed.": "fail"}.get(text(r), "other:" + text(r)[:60])


class Proc:
    """Background process in its own process group, stopped by pgid (never a pattern kill)."""

    def __init__(self, name: str, args: list[str], env: dict[str, str] | None = None, logdir: Path | None = None):
        self.log = open((logdir or Path(tempfile.gettempdir())) / f"{name}.out", "w")
        self.p = subprocess.Popen(args, env={**os.environ, **(env or {})}, stdout=self.log, stderr=subprocess.STDOUT,
                                  start_new_session=True, cwd=str(REPO))

    def stop(self) -> None:
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
                self.p.wait(5)
        self.log.close()


def panel_stub(port: int, logdir: Path, **env: str) -> Proc:
    p = Proc(f"panel_stub_{port}", [PY, str(HERE / "panel_stub.py"), str(port)],
             env={"H2_PANEL_TOKEN": PANEL_TOKEN, **env}, logdir=logdir)
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            httpx.get(f"http://127.0.0.1:{port}/test/approvals", timeout=1)
            return p
        except httpx.HTTPError:
            time.sleep(0.1)
    p.stop()
    raise RuntimeError("panel stub did not start")


def stub_approvals(port: int) -> list[dict]:
    return httpx.get(f"http://127.0.0.1:{port}/test/approvals", timeout=5).json()


async def stub_decide(port: int, decision: str, after: float = 0.0, tries: int = 200) -> str | None:
    """Plays the human in the panel: wait for a pending approval, then decide it."""
    async with httpx.AsyncClient() as h:
        for _ in range(tries):
            pend = [a for a in (await h.get(f"http://127.0.0.1:{port}/test/approvals")).json() if a["status"] == "pending"]
            if pend:
                await anyio.sleep(after)
                await h.post(f"http://127.0.0.1:{port}/api/approvals/{pend[0]['id']}/decision", json={"decision": decision},
                             headers={"Authorization": f"Bearer {PANEL_TOKEN}"})
                return pend[0]["id"]
            await anyio.sleep(0.05)
    return None


class Table:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def check(self, name: str, ok: bool, detail: Any = "") -> bool:
        self.rows.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": str(detail)[:300]})
        print(("PASS " if ok else "FAIL ") + name + (f"  [{str(detail)[:200]}]" if detail != "" else ""), flush=True)
        return ok

    def finish(self, out: Path | None = None) -> int:
        w = max(len(r["name"]) for r in self.rows) if self.rows else 10
        print("\n" + "=" * (w + 60))
        for r in self.rows:
            print(f"{r['status']:5} {r['name']:<{w}}  {r['detail'][:100]}")
        fails = sum(r["status"] == "FAIL" for r in self.rows)
        print(f"{len(self.rows) - fails}/{len(self.rows)} PASS")
        if out:
            out.write_text(json.dumps(self.rows, indent=1))
        return 1 if fails else 0
