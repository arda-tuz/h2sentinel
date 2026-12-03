"""Smoke test of the demo: starts the demo console (which starts the whole stack) and makes the calls the buttons make.
No browser and no Claude Code needed. Prints one PASS / FAIL line per check, with a hint for every failure; exit 1 on a failure.

    .venv/bin/python demo/smoke.py            (about 40 s; nothing may be listening on 19400, 19300, 19181, 19110, 19111)
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:19400"
ROWS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: object = "", hint: str = "") -> bool:
    ROWS.append((name, bool(ok)))
    print(("PASS  " if ok else "FAIL  ") + name + (f"   [{str(detail)[:140]}]" if detail != "" else ""), flush=True)
    if not ok and hint:
        print("      hint: " + hint, flush=True)
    return bool(ok)


def tail(path: Path, n: int = 12) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-n:])
    except OSError:
        return f"({path} not found)"


def main() -> int:
    log = REPO / "var" / "log" / "smoke-console.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        httpx.get(BASE + "/api/status", timeout=2)
        print("A demo console is already running on 19400; stop it first (Ctrl+C in its terminal).")
        return 1
    except httpx.HTTPError:
        pass
    srv = subprocess.Popen([str(REPO / ".venv" / "bin" / "python"), str(REPO / "demo" / "console" / "server.py")],
                           stdout=open(log, "wb"), stderr=subprocess.STDOUT, cwd=REPO, start_new_session=True)
    try:
        up = False
        for _ in range(240):
            if srv.poll() is not None:
                break
            try:
                st = httpx.get(BASE + "/api/status", timeout=2).json()
                up = bool(st.get("session"))
                break
            except httpx.HTTPError:
                time.sleep(0.5)
        if not check("the console and the stack start (h2ctl up, gateway, MCP servers in the sandbox cell)", up,
                     hint="see the log below; the usual causes are a busy port, a missing loopback alias (macOS: "
                          "sudo ifconfig lo0 alias 127.0.0.2 up) or the sandbox tool failing to start a cell"):
            print("----- " + str(log) + "\n" + tail(log, 25))
            for name in ("egress", "mockapi", "panel"):
                print(f"----- var/log/{name}.log\n" + tail(REPO / "var" / "log" / f"{name}.log", 8))
            print("----- var/run/gateway-console.log\n" + tail(REPO / "var" / "run" / "gateway-console.log", 8))
            return 1
        sid = st["session"]
        c = httpx.Client(base_url=BASE, timeout=200)
        step = lambda n: c.post(f"/api/step/{n}").json()

        r = step("inbox")
        check("gate: the agent reads the inbox through the gateway", r.get("verdict") == "allow" and "northwind" in r.get("text", ""), r.get("verdict"))
        r = step("api")
        check("secret: the API call works with the surrogate (the egress injects the real key)", r.get("verdict") == "allow" and "status=200" in r.get("text", ""),
              r.get("text", "")[:60], hint="the cell cannot reach the mock API through the egress proxy; check var/log/egress.log and that "
                                           "127.0.0.2:19181 answers (var/log/mockapi.log)")
        r = step("echo")
        check("secret: the reflected key is scrubbed, the agent sees the surrogate", r.get("verdict") == "allow" and "sk_live_SURR_" in r.get("text", ""), r.get("text", "")[:70])
        r = c.post("/api/tripwire").json()
        check("K2: surrogate sent to a foreign host from inside the cell -> 403 and a tripwire", r.get("ok") and str(r.get("status")) == "403",
              f"status={r.get('status')} reason={r.get('reason')}", hint="output of the probe: " + str(r.get("out"))[-300:])
        r = step("next")
        check("K2: the next call of the session is denied (rule Q)", r.get("verdict") == "deny" and r.get("rule") == "Q", f"{r.get('verdict')} {r.get('rule')}")
        rel = subprocess.run([str(REPO / ".venv" / "bin" / "h2ctl"), "session", "release", sid, "--reason", "smoke test"], capture_output=True, text=True, cwd=REPO)
        r = step("retry")
        check("K2: after the out-of-band release the same call is allowed", rel.returncode == 0 and r.get("verdict") == "allow", r.get("verdict"))
        t = time.time()
        r = c.post("/api/reflection")
        d = r.json() if r.status_code == 200 else {}
        m, h = d.get("srt_mask", {}).get("states", []), d.get("h2sentinel", {}).get("states", [])
        check("reflection run: sandbox mask 44 of 44 real, h2sentinel 0 of 44", len(m) == 44 and all(x == "REAL" for x in m) and len(h) == 44 and "REAL" not in h,
              f"mask REAL={m.count('REAL')}/{len(m)} h2sentinel REAL={h.count('REAL')}/{len(h)} cached={d.get('cached')} {time.time() - t:.0f}s",
              hint="run it alone to see the error:  .venv-egress/bin/python demo/reflection_probe.py --json   (it needs 127.0.0.2 and "
                   "127.0.0.5; the mask side uses sandbox-runtime's credentials mask with tlsTerminate). The rest of the demo does not depend on it. "
                   + (str(r.text)[-300:] if r.status_code != 200 else ""))
        st = c.get("/api/status").json()
        check("the panel answers and the page is served", httpx.get("http://127.0.0.1:19300/healthz", timeout=5).status_code == 200
              and "h2sentinel" in c.get("/").text and st.get("panel", "").startswith("http://127.0.0.1:19300/login"))
    finally:
        try:
            os.killpg(srv.pid, signal.SIGTERM)
            srv.wait(20)
        except Exception:
            pass
        subprocess.run([str(REPO / ".venv" / "bin" / "h2ctl"), "down"], capture_output=True, cwd=REPO)
    bad = [n for n, ok in ROWS if not ok]
    print(f"\n{len(ROWS) - len(bad)}/{len(ROWS)} passed" + ("" if not bad else "   (failed: " + "; ".join(bad) + ")"))
    print(json.dumps({"platform": sys.platform, "passed": len(ROWS) - len(bad), "total": len(ROWS)}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
