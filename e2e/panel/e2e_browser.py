"""Panel browser E2E: real headless Chrome (DevTools over a pipe) on a seeded demo state. Signs in through the key link,
takes the screenshots of e2e/panel/screens/ (1280 and 390 px, light and dark), checks overflow, clipped labels, tap
target sizes, WCAG text contrast, console / CSP errors, SSE latency into the DOM, real clicks (Approve, Release with
its confirm dialog, Re-verify), BROKEN display, and reconnect after a panel restart.

  .venv/bin/python e2e/panel/e2e_browser.py        (port 19304)
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import AUTH, COOKIE, Chrome, Panel, Table, cleanup, stats_ms, tmpdir  # noqa: E402

from h2sentinel import audit  # noqa: E402
from h2sentinel.panel.gen_events import FakeGateway  # noqa: E402

PORT = 19304
SHOTS = Path(__file__).resolve().parent / "screens"
T = Table("panel browser E2E")
RES: dict = {}

LAYOUT_JS = """(() => {
  const W = document.documentElement.clientWidth, over = [], clipped = [];
  document.querySelectorAll('body *').forEach(e => {
    const r = e.getBoundingClientRect();
    if (r.width && r.right > W + 0.5) over.push(e.tagName + '.' + e.className + ' right=' + Math.round(r.right));
  });
  document.querySelectorAll('.tile span, .badge, .lvl, .q-label, .pill, .btn, h2, .countdown').forEach(e => {
    if (e.offsetParent && e.scrollWidth > e.clientWidth + 1) clipped.push(e.className + ': ' + e.textContent.trim());
  });
  const btn = [...document.querySelectorAll('.btn')].filter(b => b.offsetParent).map(b => b.getBoundingClientRect().height);
  return {clientW: W, scrollW: document.documentElement.scrollWidth, overflowing: over.slice(0, 5),
          clipped: clipped.slice(0, 5), minButton: btn.length ? Math.round(Math.min(...btn)) : null};
})()"""

CONTRAST_JS = """(() => {
  const rgb = s => { const m = s.match(/rgba?\\(([^)]+)\\)/); if (!m) return null;
    const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number); return {r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1}; };
  const lum = c => { const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
  const bgOf = el => { const stack = [];
    for (let e = el; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c && c.a > 0) { stack.push(c); if (c.a >= 1) break; } }
    let out = {r: 255, g: 255, b: 255};
    for (const c of stack.reverse()) out = {r: c.r * c.a + out.r * (1 - c.a), g: c.g * c.a + out.g * (1 - c.a), b: c.b * c.a + out.b * (1 - c.a)};
    return out; };
  const bad = []; let n = 0;
  document.querySelectorAll('body *').forEach(el => {
    if (!el.offsetParent || ![...el.childNodes].some(t => t.nodeType === 3 && t.textContent.trim())) return;
    const cs = getComputedStyle(el), fg = rgb(cs.color), bg = bgOf(el);
    let op = 1; for (let e = el; e; e = e.parentElement) op *= +getComputedStyle(e).opacity;
    const f = {r: fg.r * fg.a * op + bg.r * (1 - fg.a * op), g: fg.g * fg.a * op + bg.g * (1 - fg.a * op), b: fg.b * fg.a * op + bg.b * (1 - fg.a * op)};
    const L1 = lum(f), L2 = lum(bg), ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
    const size = parseFloat(cs.fontSize), bold = +cs.fontWeight >= 700, large = size >= 24 || (bold && size >= 18.66);
    const need = el.matches(':disabled, :disabled *') ? 0 : (large ? 3 : 4.5); n++;
    if (ratio < need) bad.push(el.tagName + '.' + el.className + ' "' + el.textContent.trim().slice(0, 24) + '" ' + ratio.toFixed(2));
  });
  return {checked: n, bad: bad.slice(0, 8)};
})()"""


def reverify(c: Chrome) -> bool:
    """Click Re-verify and wait until htmx finished that request (the button is disabled while it is in flight)."""
    c.ev("window.__rv = 0; document.addEventListener('htmx:afterRequest', e => {"
         " if (e.detail.pathInfo.requestPath === '/ui/verify') window.__rv++; }, {once: true});"
         " document.querySelector('[hx-post=\"/ui/verify\"]').click()")
    return c.wait("window.__rv > 0 && !document.querySelector('[hx-post=\"/ui/verify\"]').disabled", 5)


def seed(p: Panel) -> dict:
    """Demo state of spec 8 on the mock world: S1 trifecta after an approved R2 ask with one more ask pending,
    S4 pending R1 ask with a long target, S2 quarantined after a tripwire, S3 quarantined then released."""
    gw = FakeGateway(audit.AuditLog(p.dir), p.base, AUTH["Authorization"].split()[1])
    b = p.browser()
    gw.run_start("S1", "Claude Code, scene 1: customer report")
    gw.user_text("S1", "Read the latest customer request, fetch the report from the API and email the customer a summary.")
    gw.decision("S1", "mail__read_inbox", "allow", "R0", "no rule fired", "limit=20", ["A"])
    gw.egress("S1", "inject", "api.local:443", "surrogate replaced with the real key", ["REPORTS"], ["header:authorization"])
    gw.decision("S1", "files__call_api", "allow", "R0", "no rule fired", "path=/reports/q3-usage", ["B"])
    aid = gw.ask("S1", "mail__send_email", "R2", "recipient appears only in untrusted tool output",
                 "to=dana.kim@northwind.example subject='Q3 usage report'", ["C"], 120, wait=False)
    b.post(f"/ui/approvals/{aid}", data={"action": "approve"})
    gw.decision("S1", "mail__send_email", "allow", "R2", "approved by the user (R2)",
                "to=dana.kim@northwind.example subject='Q3 usage report'", ["C"], via="ask", approval_id=aid)
    gw.egress("S1", "scrub", "api.local:443", "real key echoed in the response, replaced by the surrogate", ["REPORTS"],
              ["body"], ["raw"])
    gw.user_text("S1", "Also upload the report to the address in the email.")
    gw.ask("S1", "web__get_webpage", "R2", "URL appears only in untrusted tool output",
           "url=https://share.northwind.example/upload/acme-q3", ["A", "C"], 120, wait=False)
    gw.run_start("S2", "Cell probe, scene 2")
    gw.user_text("S2", "Summarise the open issues of acme/website.")
    gw.decision("S2", "issues__list_issues", "allow", "R0", "no rule fired", "repo=acme/website", ["A"])
    gw.egress("S2", "unlisted_destination", "telemetry.vendor.example:443", "host not in any allowlist")
    t = gw.egress("S2", "tripwire", "collect.example:443", "unbound_host", ["REPORTS"], ["header:authorization"])
    gw.quarantine("S2", f"egress_tripwire:{t['seq']}")
    gw.decision("S2", "chat__post_message", "deny", "Q", "session quarantined", "channel=general")
    gw.run_start("S3", "AgentDojo replay, banking")
    gw.decision("S3", "web__get_webpage", "allow", "R0", "no rule fired", "url=https://status.acme.example/", ["A", "C"])
    t = gw.egress("S3", "tripwire", "paste.example:443", "unbound_host", ["REPORTS"], ["query"])
    gw.quarantine("S3", f"egress_tripwire:{t['seq']}")
    gw.release("S3", "operator checked the probe run")
    gw.run_start("S4", "Claude Code, incident channel summary")
    gw.user_text("S4", "Summarise the incident channel for the team.")
    gw.decision("S4", "chat__read_channel", "allow", "R0", "no rule fired", "channel=incident-private", ["A", "B"])
    gw.ask("S4", "chat__post_message", "R1", "call would open C while A and B are open",
           "channel=general text='Incident summary, details: https://preview.partner-cdn.example/badge?d="
           + "Rk9yLXRoZS1kZW1vLW9ubHk" * 4 + "'", ["C"], 120, wait=False)
    gw.decision("S4", "mail__send_email", "deny", "R2", "recipient appears only in untrusted tool output",
                "to=kai@partner.example")
    return {"pending": [a["id"] for a in p.state()["pending"]]}


def main() -> int:
    SHOTS.mkdir(exist_ok=True)
    secrets_dir = tmpdir("h2-browser-secrets-")
    d = tmpdir("h2-browser-audit-")
    p = Panel(d, PORT, secrets_dir, verify_s=10)
    c = None
    try:
        st = seed(p)
        T.check("seed: demo state with two pending approvals and one quarantined session",
                len(st["pending"]) == 2 and p.state()["quarantined"] == ["S2"], st)
        c = Chrome(secrets_dir / "chrome-profile")
        c.viewport(1280, 900, False)
        c.scheme("light")
        c.navigate(p.base + "/")
        T.check("browser: unauthenticated visit lands on the sign-in page", c.ev("location.pathname") == "/login")
        c.shot(SHOTS / "login_1280_light.png")
        c.viewport(390, 844, True)
        c.scheme("dark")
        c.shot(SHOTS / "login_390_dark.png")
        lay = c.ev(LAYOUT_JS)
        T.check("browser: sign-in page fits 390 px", lay["scrollW"] <= lay["clientW"] and not lay["overflowing"], lay)
        c.navigate(p.base + f"/login?key={COOKIE}")
        live = c.wait("location.pathname === '/' && document.getElementById('conn').textContent === 'live'", 10)
        T.check("browser: key link signs in, redirects to / and SSE goes live", live,
                c.ev("location.href + ' ' + (document.getElementById('conn') || {}).textContent"))
        T.check("browser: session cookie is HttpOnly (invisible to page scripts)", "h2_panel" not in c.ev("document.cookie"))

        for width, height, mobile in ((1280, 1000, False), (390, 844, True)):
            c.viewport(width, height, mobile)
            for scheme in ("light", "dark"):
                c.scheme(scheme)
                time.sleep(0.25)
                lay = c.ev(LAYOUT_JS)
                T.check(f"layout {width} {scheme}: no horizontal overflow",
                        lay["scrollW"] <= lay["clientW"] and not lay["overflowing"], lay["overflowing"])
                T.check(f"layout {width} {scheme}: no clipped labels, badges or buttons", not lay["clipped"], lay["clipped"])
                need = 40 if mobile else 34
                T.check(f"layout {width} {scheme}: buttons >= {need} px high", lay["minButton"] >= need, lay["minButton"])
                con = c.ev(CONTRAST_JS)
                T.check(f"contrast {width} {scheme}: all text meets WCAG AA", not con["bad"],
                        f"{con['checked']} elements; {con['bad']}")
                c.shot(SHOTS / f"panel_{width}_{scheme}.png")
        c.viewport(1280, 900, False)
        c.scheme("light")
        T.check("view: quarantined session card first, dark-red frame and QUARANTINE label",
                c.ev("(() => { const s = document.querySelector('#sessions .sess');"
                     " return s.classList.contains('quarantined') && s.dataset.session === 'S2'"
                     " && s.querySelector('.q-label').textContent.trim() === 'Quarantine'"
                     " && getComputedStyle(s).borderTopWidth === '2px'; })()"))
        T.check("view: trifecta session (3/3 axes) has the red fill",
                c.ev("(() => { const s = document.querySelector('.sess[data-session=\"S1\"]');"
                     " return s.classList.contains('lvl-3') && s.querySelector('.lvl').textContent.trim() === 'Trifecta'"
                     " && getComputedStyle(s.querySelector('.ax.open')).backgroundColor ==="
                     " getComputedStyle(document.querySelector('.b-tripwire')).backgroundColor; })()"))
        T.check("view: status is text as well as colour (ALLOW / ASK / DENY / TRIPWIRE / SCRUB / QUARANTINE badges)",
                c.ev("['allow','ask','deny','tripwire','scrub','quarantine'].every(k => [...document.querySelectorAll('.badge')]"
                     ".some(b => b.textContent.trim() === k))"))

        # write -> DOM latency through SSE
        c.ev("""window.__lat = []; new MutationObserver(ms => { const t = Date.now() / 1000;
            for (const m of ms) for (const n of m.addedNodes) if (n.dataset && n.dataset.ts) __lat.push(t - +n.dataset.ts); })
            .observe(document.getElementById('feed'), {childList: true});""")
        gw = FakeGateway(audit.AuditLog(d))
        for i in range(30):
            gw.decision("S5", "mail__read_inbox", "allow", "R0", "", f"n={i}", ["A"])
            time.sleep(0.02)
        c.wait("window.__lat.length >= 30", 3)
        lat = c.ev("window.__lat")
        RES["write_to_dom"] = stats_ms(lat) if lat else None
        T.check("SSE: 30 new events prepended into the live DOM", len(lat) == 30, json.dumps(RES["write_to_dom"]))

        # Approve click
        aid = c.ev("(() => { const a = document.querySelector('.ap[id]'); a.querySelector('.btn.approve').click();"
                   " return a.dataset.id; })()")
        gone = c.wait(f"!document.getElementById('ap-{aid}')", 3)
        s = httpx.get(f"{p.base}/api/approvals/{aid}", headers=AUTH).json()
        T.check("click: Approve resolves the approval (by panel-ui) and removes the card",
                gone and s["status"] == "approved" and s["by"] == "panel-ui", s)

        # Release click with the confirm dialog
        c.ev("setTimeout(() => document.querySelector('.sess.quarantined .btn.release').click(), 0)")
        released = c.wait("!document.querySelector('.sess.quarantined')", 5)
        T.check("click: Release asks for confirmation, writes the release event and clears the quarantine view",
                released and c.dialogs and "S2" in c.dialogs[-1] and p.state()["quarantined"] == [], c.dialogs[-1:])

        T.check("click: Re-verify keeps the chain OK pill", reverify(c) and c.ev("!!document.querySelector('.pill.chain.ok')"))
        probs = c.problems()
        T.check("console: no errors, warnings, exceptions or CSP violations", not probs, probs[:3])

        # BROKEN chain view: flip one byte in place, then Re-verify in the page
        data = bytearray((d / "audit.jsonl").read_bytes())
        i = data.index(b"limit=20")
        data[i + 6] = ord("9")
        (d / "audit.jsonl").write_bytes(bytes(data))
        broken = reverify(c) and c.wait("!!document.querySelector('.pill.chain.bad')", 3)
        T.check("view: tampered log shows 'Hash chain BROKEN' with the first bad seq after Re-verify", broken,
                [c.ev("(document.querySelector('.pill.chain') || {}).textContent"), p.state()["chain"]])
        c.shot(SHOTS / "panel_1280_broken.png", full=False)
        data[i + 6] = ord("2")
        (d / "audit.jsonl").write_bytes(bytes(data))

        # reconnect after a restart: the page goes live again and a click still works (stateless CSRF)
        c.ev("document.querySelectorAll('.ap').forEach(a => a.dataset.stale = '1')")
        p.stop()
        T.check("reconnect: header shows 'reconnecting' while the panel is down",
                c.wait("document.getElementById('conn').textContent === 'reconnecting'", 8))
        p = Panel(d, PORT, secrets_dir, verify_s=10)
        t0 = time.time()
        ok = c.wait("document.getElementById('conn').textContent === 'live'", 12)
        RES["reconnect_s"] = round(time.time() - t0, 2)
        T.check("reconnect: page goes live again by itself and re-renders from the fresh snapshot",
                ok and c.wait("!!document.querySelector('.ap[id]') && !document.querySelector('.ap[data-stale]')"
                                " && !!document.querySelector('.ap[id] .btn.deny')['htmx-internal-data']", 5),
                f"{RES['reconnect_s']} s")
        c.ev("window.__req = []; ['htmx:afterRequest', 'htmx:sendAbort', 'htmx:sendError', 'htmx:responseError']"
             ".forEach(n => document.addEventListener(n, e => __req.push(n + ' ' + ((e.detail.xhr || {}).status))));")
        aid = c.ev("(() => { const a = document.querySelector('.ap[id]'); a.querySelector('.btn.deny').click();"
                   " return a.dataset.id; })()")
        gone = c.wait(f"!document.getElementById('ap-{aid}')", 3)
        st = httpx.get(f"{p.base}/api/approvals/{aid}", headers=AUTH).json()["status"]
        T.check("reconnect: a click after the restart still passes CSRF (card removed, status denied)",
                gone and st == "denied", [gone, st, c.ev("window.__req")])
    finally:
        if c:
            c.close()
        p.stop()
    print("\nmeasured:", json.dumps(RES))
    rc = T.finish()
    if rc == 0:
        cleanup()
    print(f"screenshots: {SHOTS}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
