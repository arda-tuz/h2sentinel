"""Panel E2E (spec 5.6, AC-A1..A4, panel side of AC-X): real `python -m h2sentinel.panel` processes, real HTTP / SSE
clients, real writer processes on a temporary audit directory.

  .venv/bin/python e2e/panel/e2e_panel.py        (ports 19301-19306)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import AUTH, COOKIE, PY, ROOT, SSE, Panel, Table, cleanup, read_events, stats_ms, tmpdir  # noqa: E402

from h2sentinel import audit  # noqa: E402
from h2sentinel.panel.gen_events import FakeGateway  # noqa: E402

T = Table("panel E2E")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
RES: dict = {}


def approval(base: str, session: str = "S1", tool: str = "mail__send_email", timeout_s: float = 60, **kw) -> httpx.Response:
    body = {"session": session, "tool": tool, "rules": ["R2"], "reason": "recipient only in untrusted output",
            "summary": "to=dana.kim@northwind.example", "timeout_s": timeout_s, **kw}
    return httpx.post(base + "/api/approvals", json=body, headers=AUTH, timeout=5)


def get(base: str, aid: str, wait: float = 0) -> dict:
    return httpx.get(f"{base}/api/approvals/{aid}", params={"wait": wait}, headers=AUTH, timeout=wait + 10).json()


def approval_events(d: Path, aid: str) -> list[dict]:
    return [e for e in read_events(d) if e.get("type") == "approval" and e.get("approval_id") == aid]


def wait_for(pred, timeout: float = 5, step: float = 0.02):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def listening_addresses(port: int) -> set[str]:
    out = subprocess.run(["ss", "-Hltn", f"sport = :{port}"], capture_output=True, text=True).stdout
    return {line.split()[3].rsplit(":", 1)[0] for line in out.splitlines() if line.strip()}


def security(p: Panel, secrets_dir: Path) -> None:
    T.check("bind: panel listens on 127.0.0.1 only", listening_addresses(p.port) == {"127.0.0.1"},
            listening_addresses(p.port))
    r = httpx.get(p.base + "/healthz", headers={"Host": "evil.example"})
    T.check("DNS rebinding: foreign Host header refused (TrustedHostMiddleware)", r.status_code == 400, r.status_code)
    r = httpx.get(p.base + "/login")
    T.check("headers: CSP, nosniff, no-referrer on every response",
            r.headers.get("content-security-policy") == CSP and r.headers.get("x-content-type-options") == "nosniff"
            and r.headers.get("referrer-policy") == "no-referrer", r.headers.get("content-security-policy"))
    T.check("API: missing bearer token is 401", httpx.get(p.base + "/api/state").status_code == 401)
    T.check("API: wrong bearer token is 401",
            httpx.get(p.base + "/api/state", headers={"Authorization": "Bearer nope"}).status_code == 401)

    # browser session (cookie) -----------------------------------------------------------------------------------
    r = httpx.get(p.base + "/")
    T.check("UI: GET / without the session cookie redirects to /login (no data)",
            r.status_code == 303 and r.headers["location"] == "/login" and "S1" not in r.text)
    T.check("UI: GET /stream without the session cookie is 403", httpx.get(p.base + "/stream").status_code == 403)
    T.check("UI: wrong cookie is refused", httpx.get(p.base + "/stream", cookies={"h2_panel": "x"}).status_code == 403)
    r = httpx.get(p.base + "/login", params={"key": "wrong"})
    T.check("login: wrong key is 403 and sets no cookie", r.status_code == 403 and "set-cookie" not in r.headers)
    r = httpx.get(p.base + "/login", params={"key": COOKIE})
    sc = r.headers.get("set-cookie", "")
    T.check("login: key link sets an HttpOnly SameSite=Strict session cookie",
            r.status_code == 200 and f"h2_panel={COOKIE}" in sc and "HttpOnly" in sc and "samesite=strict" in sc.lower()
            and 'http-equiv="refresh"' in r.text, sc)
    r = httpx.post(p.base + "/login", data={"key": COOKIE})
    T.check("login: form POST without Origin is 403", r.status_code == 403)
    r = httpx.post(p.base + "/login", data={"key": COOKIE}, headers={"Origin": p.base})
    T.check("login: same-origin form POST sets the cookie and redirects to /",
            r.status_code == 303 and r.headers["location"] == "/" and "HttpOnly" in r.headers.get("set-cookie", ""))
    page = httpx.get(p.base + "/", cookies={"h2_panel": COOKIE})
    T.check("UI: signed-in page carries a per-page CSRF token, local htmx with SRI, no CDN",
            page.status_code == 200 and '"X-CSRF-Token": "' in page.text and "cdn.jsdelivr" not in page.text
            and 'src="/static/vendor/htmx.min.js" integrity="sha384-' in page.text)
    t1 = p.browser().headers["X-CSRF-Token"]
    t2 = p.browser().headers["X-CSRF-Token"]
    T.check("CSRF: every page render gets a fresh token", t1 != t2)
    for f in ("htmx.min.js", "sse.min.js"):
        data = (ROOT / "h2sentinel/panel/static/vendor" / f).read_bytes()
        sri = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
        T.check(f"vendor: {f} matches the spec SRI hash", sri in page.text, sri[:24])

    # CSRF matrix on a UI action -----------------------------------------------------------------------------------
    b = p.browser()
    good = {"X-CSRF-Token": b.headers["X-CSRF-Token"]}
    base_h = {"HX-Request": "true", "Origin": p.base, "X-CSRF-Token": good["X-CSRF-Token"]}
    cases = {
        "no cookie (AC-A4)": ({}, base_h),
        "no CSRF token": ({"h2_panel": COOKIE}, {k: v for k, v in base_h.items() if k != "X-CSRF-Token"}),
        "forged CSRF token": ({"h2_panel": COOKIE}, {**base_h, "X-CSRF-Token": "abc." + "0" * 64}),
        "CSRF token of another key": ({"h2_panel": COOKIE}, {**base_h, "X-CSRF-Token": "n." + hmac.new(
            b"other", b"csrf:n", hashlib.sha256).hexdigest()}),
        "missing Origin": ({"h2_panel": COOKIE}, {k: v for k, v in base_h.items() if k != "Origin"}),
        "cross-site Origin": ({"h2_panel": COOKIE}, {**base_h, "Origin": "http://evil.example"}),
        "no HX-Request": ({"h2_panel": COOKIE}, {k: v for k, v in base_h.items() if k != "HX-Request"}),
    }
    for name, (cookies, headers) in cases.items():
        r = httpx.post(p.base + "/ui/verify", cookies=cookies, headers=headers)
        T.check(f"CSRF: /ui/verify with {name} is 403", r.status_code == 403, r.status_code)
    r = httpx.post(p.base + "/ui/verify", cookies={"h2_panel": COOKIE}, headers=base_h)
    T.check("CSRF: cookie + token + HX-Request + same Origin is accepted", r.status_code == 200 and "Hash chain" in r.text)
    curl = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "HX-Request: true",
                           "-H", f"Origin: {p.base}", p.base + "/ui/verify"], capture_output=True, text=True).stdout
    T.check("AC-A4: curl POST with HX-Request + matching Origin but no cookie gets 403", curl == "403", curl)
    r = httpx.post(p.base + "/api/approvals/x/decision", json={"decision": "approve"}, headers=AUTH)
    T.check("API: programmatic decision endpoint is off by default", r.status_code == 404)


def approvals(p: Panel) -> None:
    r = approval(p.base, timeout_s=121)
    T.check("approvals: timeout_s > 120 is rejected", r.status_code == 422)
    r = approval(p.base)
    a = r.json()
    T.check("approvals: POST -> 201 {id, status pending, expires_at}; id = token_urlsafe(16)",
            r.status_code == 201 and a["status"] == "pending" and len(a["id"]) == 22 and a["expires_at"] > time.time(), a)
    t0 = time.time()
    st = get(p.base, a["id"], wait=0.4)
    T.check("long-poll: wait shorter than the remaining time returns pending after the wait",
            st["status"] == "pending" and 0.35 < time.time() - t0 < 2, f"{time.time() - t0:.2f}s")

    # approve through the real UI endpoint while the gateway long-polls
    b = p.browser()
    out: dict = {}

    def poll():
        out["r"] = get(p.base, a["id"], wait=30)
        out["t"] = time.time()

    th = threading.Thread(target=poll)
    th.start()
    time.sleep(0.3)
    t_click = time.time()
    r = b.post(f"/ui/approvals/{a['id']}", data={"action": "approve"})
    th.join(10)
    lat = out["t"] - t_click
    RES["approve_to_longpoll_ms"] = round(lat * 1000, 1)
    T.check("AC-A3: UI Approve ends the gateway long-poll with approved",
            r.status_code == 200 and out["r"]["status"] == "approved" and out["r"]["by"] == "panel-ui" and lat < 1,
            f"{lat * 1000:.0f} ms")
    ev = approval_events(p.dir, a["id"])
    T.check("audit: one type=approval event, source panel, outcome approved, by panel-ui",
            len(ev) == 1 and ev[0]["source"] == "panel" and ev[0]["outcome"] == "approved" and ev[0]["by"] == "panel-ui"
            and ev[0]["tool"] == "mail__send_email" and ev[0]["session"] == "S1", ev)
    r = b.post(f"/ui/approvals/{a['id']}", data={"action": "deny"})
    T.check("approvals: a second decision on a decided approval changes nothing",
            get(p.base, a["id"])["status"] == "approved" and len(approval_events(p.dir, a["id"])) == 1)

    a = approval(p.base).json()
    b.post(f"/ui/approvals/{a['id']}", data={"action": "deny"})
    T.check("approvals: UI Deny -> denied", get(p.base, a["id"], 5)["status"] == "denied")

    # timeout
    a = approval(p.base, timeout_s=1).json()
    t0 = time.time()
    st = get(p.base, a["id"], wait=10)
    T.check("AC-A3: timeout -> long-poll answers timeout at the deadline (gateway denies)",
            st["status"] == "timeout" and time.time() - t0 < 1.6, f"{time.time() - t0:.2f}s")
    T.check("audit: timeout recorded once (outcome timeout, by panel-timeout)",
            [e["outcome"] for e in approval_events(p.dir, a["id"])] == ["timeout"])
    a = approval(p.base, timeout_s=1).json()
    time.sleep(1.6)
    T.check("timeout sweeper expires approvals nobody polls", get(p.base, a["id"])["status"] == "timeout")

    # abandon (DELETE) while a long-poll and a UI card exist
    sse = SSE(p.base, {"h2_panel": COOKIE})
    sse.wait(lambda f: f["name"] == "snapshot")
    a = approval(p.base).json()
    T.check("SSE: new approval card pushed", sse.wait(lambda f: f["name"] == "approvals" and a["id"] in f["data"], 3))
    th = threading.Thread(target=poll)
    th.start()
    time.sleep(0.2)
    n0 = len(sse.frames)
    t0 = time.time()
    r = httpx.delete(f"{p.base}/api/approvals/{a['id']}", headers=AUTH)
    th.join(10)
    T.check("DELETE: -> {id, status abandoned}; the pending long-poll returns abandoned at once",
            r.status_code == 200 and r.json()["status"] == "abandoned" and out["r"]["status"] == "abandoned"
            and out["t"] - t0 < 0.5, f"{(out['t'] - t0) * 1000:.0f} ms")
    T.check("DELETE: the card disappears from the UI (SSE approvals without the id)",
            sse.wait(lambda f: f["name"] == "approvals" and a["id"] not in f["data"], 3, start=n0))
    r = b.post(f"/ui/approvals/{a['id']}", data={"action": "approve"})
    T.check("AC-A3: a decision after abandon has no effect",
            get(p.base, a["id"])["status"] == "abandoned" and
            [e["outcome"] for e in approval_events(p.dir, a["id"])] == ["abandoned"], r.status_code)
    sse.close()
    T.check("DELETE: unknown id is 404", httpx.delete(f"{p.base}/api/approvals/nope", headers=AUTH).status_code == 404)
    a = approval(p.base).json()
    b.post(f"/ui/approvals/{a['id']}", data={"action": "approve"})
    r = httpx.delete(f"{p.base}/api/approvals/{a['id']}", headers=AUTH)
    T.check("DELETE: an already decided approval keeps its status", r.json()["status"] == "approved")
    T.check("GET: unknown approval is 404", httpx.get(f"{p.base}/api/approvals/nope", headers=AUTH).status_code == 404)


def quarantine(p: Panel) -> None:
    gw = FakeGateway(audit.AuditLog(p.dir))
    gw.run_start("Q1", "quarantine test")
    a = approval(p.base, session="Q1").json()
    sse = SSE(p.base, {"h2_panel": COOKIE})
    sse.wait(lambda f: f["name"] == "snapshot")
    n0 = len(sse.frames)
    trip = gw.egress("Q1", "tripwire", "collect.example:443", "unbound_host", ["REPORTS"], ["header:authorization"])
    gw.quarantine("Q1", f"egress_tripwire:{trip['seq']}")
    f = sse.wait(lambda f: f["name"] == "sessions" and "Quarantine" in f["data"], 3, start=n0)
    T.check("quarantine: session card gets the QUARANTINE label and release action (SSE)",
            f and 'class="sess lvl-0 quarantined"' in f["data"] and "/ui/release" in f["data"])
    T.check("quarantine: pending approvals of the session are withdrawn (abandoned, by panel-quarantine)",
            wait_for(lambda: get(p.base, a["id"])["status"] == "abandoned") and
            approval_events(p.dir, a["id"])[0]["by"] == "panel-quarantine")
    T.check("quarantine: no new approval for a quarantined session (409)", approval(p.base, session="Q1").status_code == 409)
    st = p.state()
    T.check("quarantine: /api/state lists the session and sorts it first",
            st["quarantined"] == ["Q1"] and st["sessions"][0]["id"] == "Q1", st["quarantined"])
    gw.run_start("Q1", "quarantine test")
    T.check("quarantine: a newer run_start clears it (spec 5.5)",
            wait_for(lambda: p.state()["quarantined"] == []))
    gw.quarantine("Q1", "egress_tripwire:manual")
    wait_for(lambda: p.state()["quarantined"] == ["Q1"])
    b = p.browser()
    r = b.post("/ui/release", data={"session": "Q2"})
    T.check("release: a session that is not quarantined is 409", r.status_code == 409)
    r = httpx.post(p.base + "/ui/release", data={"session": "Q1"}, cookies={"h2_panel": COOKIE},
                   headers={"HX-Request": "true", "Origin": p.base})
    T.check("release: without CSRF token is 403", r.status_code == 403)
    r = b.post("/ui/release", data={"session": "Q1"})
    rel = [e for e in read_events(p.dir) if e["type"] == "release"]
    T.check("release: operator release writes a release event (source panel, by panel-ui, reason)",
            r.status_code == 200 and rel and rel[-1]["session"] == "Q1" and rel[-1]["source"] == "panel"
            and rel[-1]["by"] == "panel-ui" and bool(rel[-1]["reason"]))
    T.check("release: session no longer quarantined", p.state()["quarantined"] == [])
    gw.quarantine("Q3", "egress_tripwire:9")
    gw.release("Q3", "checked")
    T.check("release: a launcher (h2ctl) release event is honoured too", wait_for(lambda: p.state()["quarantined"] == []))
    sse.close()


def feed_and_escaping(p: Panel) -> None:
    gw = FakeGateway(audit.AuditLog(p.dir))
    sse = SSE(p.base, {"h2_panel": COOKIE})
    sse.wait(lambda f: f["name"] == "snapshot")
    lat = []
    for i in range(40):
        ev = gw.decision("S9", "mail__read_inbox", "allow", "R0", "", f"n={i}", ["A"])
        f = sse.wait(lambda f, s=str(ev["seq"]): f["name"] == "feed" and f["id"] == s, 3, start=max(0, len(sse.frames) - 5))
        if f:
            lat.append(f["t"] - ev["ts"])
        time.sleep(0.01)
    RES["write_to_sse"] = stats_ms(lat)
    T.check("SSE: every event arrives as a feed frame with id = seq", len(lat) == 40, json.dumps(RES["write_to_sse"]))
    T.check("SSE: write -> SSE p95 under 100 ms", lat and RES["write_to_sse"]["p95"] < 100, json.dumps(RES["write_to_sse"]))
    n0 = len(sse.frames)
    ev = gw.decision("S9<b>", "<script>alert(1)</script>", "deny", "R2", "rec‮ipient", "to=x@y.example​")
    f = sse.wait(lambda f: f["name"] == "feed" and f["id"] == str(ev["seq"]), 3, start=n0)
    T.check("XSS: audit fields are HTML-escaped", f and "<script>" not in f["data"] and "&lt;script&gt;" in f["data"]
            and "S9&lt;b&gt;" in f["data"])
    T.check("bidi / zero-width characters are shown as \\u{XXXX}",
            f and "\\u{202E}" in f["data"] and "\\u{200B}" in f["data"] and "‮" not in f["data"])
    names = {fr["name"] for fr in sse.frames}
    T.check("SSE: snapshot, feed, counters, status, sessions frames", {"snapshot", "feed", "counters", "status", "sessions"} <= names,
            sorted(names))
    st = p.state()
    T.check("counters are namespaced (decision:<verdict>, egress:<kind>, approval:<outcome>)",
            all(":" in k for k in st["counters"] if k != "quarantine") and st["counters"].get("decision:allow", 0) >= 40,
            sorted(st["counters"]))
    sse.close()


WRITER = """
import sys
from h2sentinel.audit import AuditLog
d, src, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
log = AuditLog(d)
for i in range(n):
    log.append(source=src, session="W" + src[0], type="decision" if src == "gateway" else ("egress" if src == "egress" else "user_text"),
               tool="mail__read_inbox", verdict="allow", rule="R0", egress="inject", dest="api.local:443", i=i, pad="x" * (i % 50))
"""


def concurrency(p: Panel) -> None:
    """AC-A1: three writer processes + the panel's own approval writes, all at once, one valid chain."""
    n = 400
    before = audit.verify(p.dir)["events"]
    procs = [subprocess.Popen([PY, "-c", WRITER, str(p.dir), src, str(n)], cwd=ROOT) for src in ("gateway", "egress", "launcher")]
    b = p.browser()
    ids = []
    while any(x.poll() is None for x in procs):
        aid = approval(p.base, session="W" + "g").json()["id"]
        b.post(f"/ui/approvals/{aid}", data={"action": "approve"})
        ids.append(aid)
    for x in procs:
        x.wait(60)
    res = audit.verify(p.dir)
    expected = before + 3 * n + len(ids)
    T.check("AC-A1: 3 concurrent writer processes + panel approvals keep one valid chain (JSONL + SQLite)",
            res["ok"] and res["events"] == expected, f"{res['events']} events, {len(ids)} panel writes, {res['problems']}")
    evs = read_events(p.dir)
    T.check("AC-A1: seq is contiguous and every prev links to the previous hash",
            [e["seq"] for e in evs] == list(range(1, len(evs) + 1)) and
            all(evs[i]["prev"] == evs[i - 1]["hash"] for i in range(1, len(evs))))
    T.check("AC-A1: the panel's live chain status agrees (no problems, all events seen)",
            wait_for(lambda: (s := p.state())["chain"]["ok"] and s["chain"]["events"] == expected, 5), p.state()["chain"])


def tamper(port: int, secrets_dir: Path) -> None:
    """AC-A2 (in-place byte flip within 3 s) and AC-A4 (tail truncation caught by the SQLite mirror)."""
    d = tmpdir("h2-panel-tamper-")
    gw = FakeGateway(audit.AuditLog(d))
    for i in range(30):
        gw.decision("T1", "mail__read_inbox", "allow", "R0", "", f"row {i}", ["A"])
    p = Panel(d, port, secrets_dir, verify_s=1)
    try:
        T.check("tamper: clean log shows chain OK", p.state()["chain"]["ok"])
        data = bytearray((d / "audit.jsonl").read_bytes())
        lines = data.split(b"\n")
        off = sum(len(x) + 1 for x in lines[:14]) + lines[14].index(b"row 14") + 4
        data[off] = ord("X")  # 'row 14' -> 'row X4': same length, in place
        (d / "audit.jsonl").write_bytes(bytes(data))
        t0 = time.time()
        st = wait_for(lambda: (c := p.state()["chain"]) and (None if c["ok"] else c), 5)
        dt = time.time() - t0
        RES["tamper_detect_s"] = round(dt, 2)
        T.check("AC-A2: in-place one-byte change shows BROKEN within 3 s (PANEL_VERIFY_S=1), first bad seq 15",
                st and dt < 3 and st["first_bad"] == 15, f"{dt:.2f}s {st and st['problems'][:1]}")
        page = httpx.get(p.base + "/", cookies={"h2_panel": COOKIE}).text
        T.check("AC-A2: the page header shows 'Hash chain BROKEN' with the first bad seq",
                "Hash chain BROKEN" in page and "first bad seq 15" in page)
    finally:
        p.stop()

    d = tmpdir("h2-panel-trunc-")
    gw = FakeGateway(audit.AuditLog(d))
    for i in range(20):
        gw.decision("T2", "mail__read_inbox", "allow", "R0", "", f"row {i}", ["A"])
    raw = (d / "audit.jsonl").read_bytes().split(b"\n")
    (d / "audit.jsonl").write_bytes(b"\n".join(raw[:-4]) + b"\n")  # drop the last 3 lines
    p = Panel(d, port, secrets_dir, verify_s=1)
    try:
        v = httpx.get(p.base + "/api/verify", headers=AUTH).json()
        T.check("AC-A4: deleting the last 3 lines gives sqlite_mismatch_truncated_or_extra",
                not v["ok"] and any(x["reason"] == "sqlite_mismatch_truncated_or_extra" for x in v["problems"]), v["problems"])
        T.check("AC-A4: panel chain status is BROKEN", not p.state()["chain"]["ok"])
    finally:
        p.stop()

    # fail closed: an approval whose audit record cannot be written stays pending
    d = tmpdir("h2-panel-failclosed-")
    FakeGateway(audit.AuditLog(d)).decision("F1", "mail__read_inbox", "allow", "R0", "", "", ["A"])
    p = Panel(d, port, secrets_dir, verify_s=10)
    try:
        aid = approval(p.base, session="F1").json()["id"]
        with open(d / "audit.jsonl", "ab") as f:
            f.write(b'{"partial":')  # torn last line: AuditLog.append refuses to chain onto it
        r = p.browser().post(f"/ui/approvals/{aid}", data={"action": "approve"})
        T.check("fail closed: when the approval cannot be audited the UI gets 503 and it stays pending",
                r.status_code == 503 and get(p.base, aid)["status"] == "pending", r.status_code)
    finally:
        p.stop()


def no_token(port: int, secrets_dir: Path) -> None:
    d = tmpdir("h2-panel-notoken-")
    p = Panel(d, port, secrets_dir, token=None)
    try:
        r = httpx.post(p.base + "/api/approvals", json={"session": "S", "tool": "t"}, headers={"Authorization": "Bearer anything"})
        T.check("API: with no panel token configured the API stays closed", r.status_code == 401)
    finally:
        p.stop()
    tokfile = secrets_dir / "panel.token"
    tokfile.write_text("tok_from_file_FAKE\n")
    tokfile.chmod(0o600)
    p = Panel(d, port, secrets_dir, token=None)
    try:
        r = httpx.get(p.base + "/api/state", headers={"Authorization": "Bearer tok_from_file_FAKE"})
        T.check("API: token read from paths.PANEL_TOKEN_FILE (H2_SECRETS_DIR/panel.token)", r.status_code == 200)
    finally:
        p.stop()
        tokfile.unlink()


def restart(p: Panel, secrets_dir: Path) -> Panel:
    aid = approval(p.base, session="R1").json()["id"]
    b = p.browser()
    p.stop()
    p2 = Panel(p.dir, p.port, secrets_dir, verify_s=2)
    T.check("restart: pending approval survives a panel restart (SQLite)", get(p2.base, aid)["status"] == "pending")
    r = b.post(f"/ui/approvals/{aid}", data={"action": "approve"})
    T.check("restart: a page's CSRF token from before the restart still works (stateless HMAC)",
            r.status_code == 200 and get(p2.base, aid)["status"] == "approved", r.status_code)
    return p2


def main() -> int:
    secrets_dir = tmpdir("h2-panel-secrets-")
    d = tmpdir("h2-panel-main-")
    FakeGateway(audit.AuditLog(d)).run_start("S1", "panel e2e")
    p = Panel(d, 19301, secrets_dir, verify_s=2)
    try:
        security(p, secrets_dir)
        approvals(p)
        quarantine(p)
        feed_and_escaping(p)
        concurrency(p)
        p = restart(p, secrets_dir)
        tamper(19302, secrets_dir)
        no_token(19303, secrets_dir)
        log = "".join(f.read_text() for f in sorted(secrets_dir.glob("panel-*.log")))
        bad = [ln for ln in log.splitlines() if "Traceback" in ln or "raised exception" in ln or "ERROR" in ln]
        T.check("panel logs have no tracebacks, errors or writes into closed sockets", not bad, bad[:3])
    finally:
        p.stop()
    print("\nmeasured:", json.dumps(RES))
    rc = T.finish()
    if rc == 0:
        cleanup()
    return rc


if __name__ == "__main__":
    sys.exit(main())
