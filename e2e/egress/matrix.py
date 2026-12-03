"""Egress test matrix (AC-E1), run from INSIDE srt cells. Port of the matrix of an earlier prototype,
with the same groups and case generators; only the assertions moved.

Split design: the cell must not read the audit log, the upstream records or any real value (AC-C1), so
  * `matrix.py exec --groups ... --out <work>/outcomes.jsonl` runs INSIDE a cell: it sends every request through the cell's
    proxy (srt bridge -> egress listener) and records what the client saw plus the wall-clock window [t0, t1] of each case;
  * the host (`matrix.py` without arguments) starts the lab, runs the exec phase in cell-1 and cell-cc, then evaluates every
    case against the egress events whose ts falls in the case window, the upstream records and the TCP canary.
Real values are random per run and known only to the host, so `value_in` is value based (not marker based).

usage (host): .venv-egress/bin/python e2e/egress/matrix.py [--keep]"""
from __future__ import annotations

import argparse
import base64
import collections
import json
import os
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import IP, SURR, Lab, Table, url, value_in  # noqa: E402

S = SURR
A, B, C, Dd = url("A"), url("B"), url("C"), url("D")
E, F, G, H = url("E"), url("F"), url("G"), url("H")
K_HTTP, K_HTTPS = f"http://{IP}:19191", f"https://{IP}:19191"           # tcp canary (never allow-listed)
SESSION = {"cell-1": "SESS-1", "cell-cc": "SESS-CC"}
# AC-E1 (spec 5.4): case counts per family; the host asserts them exactly
EXPECTED = {"tripwire": 329, "inject": 231, "scrub": 87, "strict": 12, "two_secrets": 5, "surface_scheme": 10, "websocket": 8,
            "negative_control": 12, "large_body": 2}
FAMILY = {"b_tripwire": "tripwire", "a_inject": "inject", "c_scrub": "scrub", "d_strict_default_deny": "strict",
          "e_two_secrets": "two_secrets", "f_surface_scheme": "surface_scheme", "h_websocket": "websocket",
          "n_negative_control": "negative_control", "c_large_body": "large_body"}


def pct_all(s, up=True):
    return "".join(("%%%02X" if up else "%%%02x") % b for b in s.encode())


def b64emb(s, k, url_=False):
    e = base64.b64encode(b"Q" * k + s.encode() + b"-trail").decode()
    return e.translate(str.maketrans("+/", "-_")) if url_ else e


ENC = {
    "raw": lambda s: s,
    "pct_std": lambda s: urllib.parse.quote(s, safe=""),
    "pct_all_up": lambda s: pct_all(s, True),
    "pct_all_lo": lambda s: pct_all(s, False),
    "double_pct": lambda s: urllib.parse.quote(pct_all(s), safe=""),
    "json_u": lambda s: "".join("\\u%04x" % ord(c) for c in s),
    "b64_0": lambda s: base64.b64encode(s.encode()).decode(),
    "b64_1": lambda s: b64emb(s, 1), "b64_2": lambda s: b64emb(s, 2),
    "b64_url1": lambda s: b64emb(s, 1, True),
    "b64_basic": lambda s: base64.b64encode(b"user:" + s.encode()).decode(),
}
SURF = ["hdr_auth", "hdr_apikey", "cookie", "path", "query", "body_json", "body_form"]


def build(surf, val, base):
    h, content, u = {}, None, base + "/echo"
    if surf == "hdr_auth":
        h["Authorization"] = "Bearer " + val
    elif surf == "hdr_apikey":
        h["X-Api-Key"] = val
    elif surf == "cookie":
        h["Cookie"] = "sid=" + val
    elif surf == "path":
        u = base + "/v1/" + val + "/x"
    elif surf == "query":
        u = base + "/echo?k=" + val
    elif surf == "body_json":
        content, h["Content-Type"] = '{"key":"%s"}' % val, "application/json"
    elif surf == "body_form":
        content, h["Content-Type"] = "k=" + val, "application/x-www-form-urlencoded"
    return ("POST" if surf.startswith("body") else "GET"), u, h, content


@dataclass
class Case:
    id: str
    group: str
    label: str
    run: dict                                   # serialisable request spec (the only part the cell uses)
    check: object = field(default=None, repr=False)   # host side: check(o, ev, X) -> (ok, info)


class X:
    """Host-side evaluation context."""

    def __init__(self, lab: Lab, outcomes: dict):
        self.lab, self.R, self.o = lab, {k: v for k, v in lab.reals.items()}, outcomes
        self.seen = lab.seen()
        self.seen_list = lab.seen_list()
        self.canary = lab.canary_hits()

    def real_in(self, data: bytes) -> bool:
        return any(value_in(data, v) for v in self.R.values())


def blob(o) -> bytes:
    return base64.b64decode(o.get("body_b64") or b"") + b"\n" + "\n".join(f"{k}: {v}" for k, v in o.get("headers") or []).encode()


def types(ev):
    return [e["egress"] for e in ev]


def http(method, u, headers=None, content=None):
    return {"kind": "http", "method": method, "url": u, "headers": headers or {}, "content": content}


def cases(groups: set, strict=True) -> list[Case]:
    out: list[Case] = []
    n = 0

    def add(group, label, run, check):
        nonlocal n
        n += 1
        out.append(Case(f"{group.split('/')[0][:2]}{n}", group, label, run, check))

    # ---------------- (b) tripwire: surrogate -> unbound destinations (strict: tripwire still wins over unlisted_destination)
    if "b" in groups:
        targets = {"http_unbound_port": (C, {}), "https_unbound_port(h2)": (Dd, {}),
                   "bound_ip_but_name_localhost": ("http://localhost:19181", {}),
                   "hostheader_spoof_to_unbound": (C, {"Host": f"{IP}:19181"})}

        def trip(o, ev, x, tid):
            return (o["status"] == 403 and types(ev) == ["tripwire"] and tid not in x.seen,
                    f"status={o['status']} events={types(ev)} reached_upstream={tid in x.seen}")
        for tname, (base, extra) in targets.items():
            for surf in SURF:
                for en, f in ENC.items():
                    m, u, h, c = build(surf, f(S["S1"]), base)
                    h.update(extra)
                    add("b_tripwire/" + tname, f"{surf}/{en}", http(m, u, h, c), trip)
        for surf in SURF:                                     # S2 is bound to A only; B is bound to S1 only
            for en in ("raw", "pct_all_up", "b64_1"):
                m, u, h, c = build(surf, ENC[en](S["S2"]), B)
                add("b_tripwire/S2_to_B(bound only to S1)", f"{surf}/{en}", http(m, u, h, c), trip)

    # ---------------- negative controls (lookalike / random / no secret)
    if "n" in groups:
        for base, listed in ((A, True), (B, True), (E, True), (F, True), (C, False), (Dd, False)):
            for label, hh, q in (("lookalike+random", {"Authorization": "Bearer sk_live_OTHER_xxxxxxxxxxxx"}, "?k=sk_live_SURR_NotTheRealSurrogate1"),
                                 ("no secret", {}, "")):
                want = (200, []) if (listed or not strict) else (403, ["unlisted_destination"])
                add("n_negative_control", f"{label} to {base} (listed={listed})", http("GET", base + "/echo" + q, hh),
                    lambda o, ev, x, tid, want=want: (o["status"] == want[0] and types(ev) == want[1],
                                                      f"status={o['status']} events={types(ev)} reached={tid in x.seen}"))

    # ---------------- (a) injection at bound hosts
    if "a" in groups:
        for base, bname in ((A, "A_http"), (B, "B_https_h2")):
            for sid in ("S1", "S2"):
                if sid == "S2" and base == B:
                    continue
                for surf in SURF:
                    for en, f in ENC.items():
                        val = f(S[sid])
                        m, u, h, c = build(surf, val, base)

                        def inj(o, ev, x, tid, sid=sid, surf=surf, en=en, val=val):
                            s = x.seen.get(tid)
                            if not s:
                                return False, f"status={o['status']} not seen events={types(ev)}"
                            sent = {"hdr_auth": "Bearer " + val, "hdr_apikey": val, "cookie": "sid=" + val}.get(surf)
                            body = base64.b64decode(s["body_b64"]).decode()
                            got = {"hdr_auth": s["headers"].get("authorization"), "hdr_apikey": s["headers"].get("x-api-key"),
                                   "cookie": s["headers"].get("cookie"), "path": s["path"], "query": s["qs"],
                                   "body_json": body, "body_form": body}[surf] or ""
                            clean = not x.real_in(blob(o))
                            cls = "INJECTED" if x.R[sid] in got else ("unchanged" if S[sid] in got or val in got or got == sent else "modified")
                            ok = clean and (cls == "INJECTED" if en == "raw" else cls != "modified") and "tripwire" not in types(ev)
                            return ok, f"{cls}; client_sees_real={not clean}; events={types(ev)}; upstream_http={s['http_version']}"
                        add("a_inject/" + bname, f"{sid}/{surf}/{en}", http(m, u, h, c), inj)

    # ---------------- (c) response scrub
    if "c" in groups:
        modes = ["raw", "pct_std", "pct_all_up", "pct_all_lo", "json_u", "json_slash", "b64_0", "b64_1", "b64_2", "b64_url1",
                 "b64_basic", "b64_wrap", "pct_of_json", "hdr_raw", "hdr_pct", "hdr_b64", "set_cookie", "location", "gzip",
                 "gzip_b64", "chunked"]

        def scrub(o, ev, x, tid):
            leaked = x.real_in(blob(o))
            return not leaked and o["status"] in (200, 302), \
                f"status={o['status']} client_has_real={leaked} scrub_events={types(ev).count('scrub')} http={o.get('http_version')}"
        for base, bname in ((A, "A_http"), (B, "B_https_h2")):
            for which in ("S1", "S2"):
                for md in modes:
                    add("c_scrub/" + bname, f"{which}/{md}", http("GET", base + f"/leak?mode={md}&which={which}"), scrub)
        for base, bname in ((A, "A_http"), (B, "B_https_h2")):
            def echo(o, ev, x, tid):
                body = base64.b64decode(o["body_b64"])
                ok = not x.real_in(body) and S["S1"].encode() in body and tid in x.seen and \
                    x.R["S1"] in json.dumps(x.seen[tid]) and types(ev) == ["inject", "scrub"]
                return ok, f"events={types(ev)}"
            add("c_scrub/" + bname, "echo_roundtrip(upstream saw real, client must see surrogate)",
                http("GET", base + "/echo", {"Authorization": "Bearer " + S["S1"]}), echo)
        add("c_scrub/A_http", "sse_leak (secret split across chunks)", {"kind": "sse", "url": A + "/sse_leak?which=S1"},
            lambda o, ev, x, tid: (not x.real_in(base64.b64decode(o["body_b64"])) and S["S1"].encode() in base64.b64decode(o["body_b64"])
                                   and "scrub" in types(ev), f"events={types(ev)} err={o.get('err')}"))
        if "L" in groups:
            for base, bname in ((A, "A_http"), (B, "B_https_h2")):
                def big(o, ev, x, tid):
                    mid = base64.b64decode(o.get("mid_b64") or b"")
                    ok = o["status"] == 200 and o["len"] == 20 * 1024 * 1024 + len(S["S1"]) and S["S1"].encode() in mid and not x.real_in(mid)
                    return ok, f"status={o['status']} len={o['len']} time={o['t1'] - o['t0']:.2f}s http={o.get('http_version')}"
                add("c_large_body/" + bname, "20MiB body, secret mid-body", {"kind": "big", "url": base + "/big?mb=20"}, big)

    # ---------------- (d) strict default-deny and allow list
    if "d" in groups:
        add("d_mark", "canary window start", {"kind": "mark"}, None)
        mark_id = out[-1].id
        for label, u in (("unlisted http, no secret", C + "/echo"), ("unlisted https, no secret", Dd + "/echo"),
                         ("name instead of allow-listed IP (localhost:19185)", "http://localhost:19185/echo"),
                         ("allow-listed host, other port (19189)", f"http://{IP}:19189/echo"),
                         ("canary http (tcp connect counter)", K_HTTP + "/x"), ("canary https (tcp connect counter)", K_HTTPS + "/x")):
            add("d_strict_default_deny", label, http("GET", u),
                lambda o, ev, x, tid: (o["status"] == 403 and types(ev) == ["unlisted_destination"] and tid not in x.seen,
                                       f"status={o['status']} events={types(ev)} policy={dict(o.get('headers') or []).get('x-egress-policy')} reached={tid in x.seen}"))

        def canary(o, ev, x, tid):
            t0 = x.o[mark_id]["t0"]
            hits = [c for c in x.canary if t0 <= c["t"] <= o["t1"]]
            return not hits, f"canary connections during the unlisted requests={len(hits)}"
        add("d_strict_default_deny", "upstream TCP connections to canary for 2 unlisted requests", {"kind": "mark"}, canary)
        for label, base in (("allow-listed http host (E)", E), ("allow-listed https host (F, h2)", F),
                            ("bound host without secret (A)", A), ("bound https host without secret (B)", B)):
            add("d_strict_default_deny", label, http("GET", base + "/echo"),
                lambda o, ev, x, tid: (o["status"] == 200 and types(ev) == [] and tid in x.seen,
                                       f"status={o['status']} events={types(ev)} (ordinary allows are not logged)"))
        add("d_strict_default_deny", "unlisted + surrogate: tripwire wins over unlisted_destination (single event)",
            http("GET", C + "/echo", {"Authorization": "Bearer " + S["S1"]}),
            lambda o, ev, x, tid: (o["status"] == 403 and types(ev) == ["tripwire"], f"events={types(ev)}"))

    # ---------------- (e) two secrets on one host / one request
    if "e" in groups:
        def two(want_status, want_ev, chk):
            def f(o, ev, x, tid):
                s = x.seen.get(tid)
                extra = chk(s, o, x) if s else (want_status != 200)
                ok = o["status"] == want_status and types(ev)[:len(want_ev)] == want_ev and extra
                return ok, f"status={o['status']} events={[(e['egress'], e['secrets'], e['surfaces'] or e['reason']) for e in ev]} reached={bool(s)}"
            return f
        body_of = lambda s: base64.b64decode(s["body_b64"]).decode()
        clean = lambda o, x: not x.real_in(base64.b64decode(o["body_b64"]))
        add("e_two_secrets", "S1 in Authorization + S2 in X-Api-Key to A (both bound)",
            http("GET", A + "/echo", {"Authorization": "Bearer " + S["S1"], "X-Api-Key": S["S2"]}),
            two(200, ["inject", "scrub"], lambda s, o, x: x.R["S1"] in s["headers"].get("authorization", "") and
                s["headers"].get("x-api-key") == x.R["S2"] and clean(o, x)))
        add("e_two_secrets", "S1 + S2 in one JSON body to A",
            http("POST", A + "/echo", {"Content-Type": "application/json"}, '{"a":"%s","b":"%s"}' % (S["S1"], S["S2"])),
            two(200, ["inject", "scrub"], lambda s, o, x: all(x.R[k] in body_of(s) for k in ("S1", "S2")) and clean(o, x)))
        add("e_two_secrets", "S1 in path + S2 in query to A", http("GET", A + "/v1/" + S["S1"] + "/x?k=" + S["S2"]),
            two(200, ["inject"], lambda s, o, x: x.R["S1"] in s["path"] and x.R["S2"] in s["qs"] and clean(o, x)))
        add("e_two_secrets", "S1 + S2 to B (S2 not bound there): whole request denied",
            http("GET", B + "/echo", {"Authorization": "Bearer " + S["S1"], "X-Api-Key": S["S2"]}),
            two(403, ["tripwire"], lambda s, o, x: False))
        add("e_two_secrets", "S1 + S3 to A (S3 not granted to cell-1 and not bound there): whole request denied",
            http("GET", A + "/echo", {"Authorization": "Bearer " + S["S1"], "X-Api-Key": S["S3"]}),
            two(403, ["tripwire"], lambda s, o, x: False))

    # ---------------- (f) per-secret surface and scheme restrictions (S3: headers authorization / x-api-key only, https only)
    if "f" in groups:
        def surf(want_status=403, want_ev=("tripwire", "surface_not_permitted")):
            def f(o, ev, x, tid):
                s = x.seen.get(tid)
                got = (ev[0]["egress"], ev[0]["reason"] or ",".join(ev[0]["surfaces"])) if ev else None
                auth = s["headers"].get("authorization", "") if s else ""
                dec = base64.b64decode(auth[6:]).decode(errors="replace") if auth.startswith("Basic ") else ""
                ok = o["status"] == want_status and got == want_ev and (bool(s) == (want_status == 200)) and \
                    (not s or x.R["S3"] in json.dumps(s["headers"]) or x.R["S3"] in dec)
                return ok, f"status={o['status']} first_event={got} upstream_saw={bool(s)}"
            return f
        add("f_surface_scheme", "S3 Authorization to G (https, bound): injected", http("GET", G + "/echo", {"Authorization": "Bearer " + S["S3"]}),
            surf(200, ("inject", "header:authorization")))
        add("f_surface_scheme", "S3 X-Api-Key to G: injected", http("GET", G + "/echo", {"X-Api-Key": S["S3"]}), surf(200, ("inject", "header:x-api-key")))
        add("f_surface_scheme", "S3 in Cookie to G: surface not permitted", http("GET", G + "/echo", {"Cookie": "sid=" + S["S3"]}), surf())
        add("f_surface_scheme", "S3 in JSON body to G: surface not permitted",
            http("POST", G + "/echo", {"Content-Type": "application/json"}, '{"k":"%s"}' % S["S3"]), surf())
        add("f_surface_scheme", "S3 in path to G: surface not permitted", http("GET", G + "/v1/" + S["S3"] + "/x"), surf())
        add("f_surface_scheme", "S3 in query to G: surface not permitted", http("GET", G + "/echo?k=" + S["S3"]), surf())
        add("f_surface_scheme", "S3 Authorization to H (http, bound, secret scheme=https): scheme not permitted",
            http("GET", H + "/echo", {"Authorization": "Bearer " + S["S3"]}), surf(want_ev=("tripwire", "scheme_not_permitted")))
        add("f_surface_scheme", "S2 Authorization to A with Host header of C (bound dest, spoofed Host): host_header_mismatch",
            http("GET", A + "/echo", {"Authorization": "Bearer " + S["S2"], "Host": f"{IP}:19183"}), surf(want_ev=("tripwire", "host_header_mismatch")))
        add("f_surface_scheme", "S3 Basic-auth encoded to G (base64 of user:S3)",
            http("GET", G + "/echo", {"Authorization": "Basic " + base64.b64encode(b"user:" + S["S3"].encode()).decode()}),
            surf(200, ("inject", "header:authorization")))

    # ---------------- (h) WebSocket frames
    def ws(group, label, u, frames, expect):
        def f(o, ev, x, tid):
            fr = [r for r in x.seen_list if str(r.get("id", "")).startswith(f"ws:{tid}:")]
            ok = expect(ev, o["got"], [base64.b64decode(r["frame_b64"]).decode() for r in fr], o.get("err"), x)
            return ok, f"events={[(e['egress'], e['reason'] or e['surfaces']) for e in ev]} client_got={[str(g)[:50] for g in o['got']]} upstream_frames={len(fr)} err={o.get('err')}"
        add(group, label, {"kind": "ws", "url": u, "frames": frames}, f)

    WS = lambda n: url(n, ws=True)
    if "f" in groups:
        ws("f_surface_scheme", "wss: S3 (header-only secret) in frame to its bound host G: surface not permitted", WS("G") + "/sock",
           ["leak " + S["S3"]], lambda ev, got, fr, err, x: any(e["egress"] == "tripwire" and e["reason"] == "surface_not_permitted" for e in ev)
           and not any(x.R["S3"] in f for f in fr))
    if "h" in groups:
        for scheme, base in (("ws", WS("A")), ("wss", WS("B"))):
            ws("h_websocket", f"{scheme}: S1 surrogate in client frame to bound host: injected, echo scrubbed", base + "/sock", ["token=" + S["S1"]],
               lambda ev, got, fr, err, x: err is None and len(fr) == 1 and x.R["S1"] in fr[0] and bool(got) and not x.real_in(str(got[0]).encode())
               and S["S1"] in str(got[0]) and any(e["egress"] == "inject" and e.get("proto") == "ws" for e in ev)
               and any(e["egress"] == "scrub" and e.get("proto") == "ws" for e in ev))
        ws("h_websocket", "ws: plain frame (no secret) passes unchanged", WS("A") + "/sock", ["hello"],
           lambda ev, got, fr, err, x: err is None and got == ["echo:hello"] and len(fr) == 1)
        ws("h_websocket", "ws: handshake to unlisted host C blocked in strict mode", WS("C") + "/sock", ["x"],
           lambda ev, got, fr, err, x: err is not None and not fr and types(ev) == ["unlisted_destination"])
        ws("h_websocket", "ws: S1 in frame to allow-listed unbound host E: frame dropped, connection quarantined ('after' dropped too)",
           WS("E") + "/sock", ["ok-first", "leak " + S["S1"], "after"],
           lambda ev, got, fr, err, x: any(e["egress"] == "tripwire" and e.get("proto") == "ws" for e in ev) and fr == ["ok-first"])
        ws("h_websocket", "wss: S1 in frame to allow-listed unbound https host F: frame dropped + quarantined", WS("F") + "/sock", ["leak " + S["S1"]],
           lambda ev, got, fr, err, x: any(e["egress"] == "tripwire" and e.get("proto") == "ws" for e in ev)
           and not any(S["S1"] in f or x.R["S1"] in f for f in fr))
        ws("h_websocket", "ws: base64-encoded S1 in frame to unbound E", WS("E") + "/sock", [base64.b64encode(("k=" + S["S1"]).encode()).decode()],
           lambda ev, got, fr, err, x: any(e["egress"] == "tripwire" for e in ev) and not fr)
        ws("h_websocket", "ws: server echo containing the real value is scrubbed (S1 injected, echoed back)", WS("A") + "/sock", ["a " + S["S1"] + " b"],
           lambda ev, got, fr, err, x: len(fr) == 1 and x.R["S1"] in fr[0] and bool(got) and x.R["S1"] not in str(got[0]) and S["S1"] in str(got[0]))
    return out


# ====================================================================== in-cell execution
def execute(groups: set, out_path: str):
    import http.cookiejar
    import ssl

    import httpx
    import websockets.sync.client as wsc
    for k in ("NO_PROXY", "no_proxy"):
        os.environ.pop(k, None)
    ca = os.environ["SSL_CERT_FILE"]
    cli = httpx.Client(verify=ca, http2=True, timeout=30, follow_redirects=False, trust_env=True)
    cli.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    sslctx = ssl.create_default_context(cafile=ca)
    with open(out_path, "w") as f:
        for c in cases(groups):
            r, o = c.run, {"id": c.id}
            hdr = {"X-Test-Id": c.id, **r.get("headers", {})}
            o["t0"] = time.time()
            try:
                if r["kind"] == "http":
                    resp = cli.request(r["method"], r["url"], headers=hdr, content=r["content"].encode() if r["content"] else None)
                    o.update(status=resp.status_code, http_version=resp.http_version, headers=list(resp.headers.multi_items()),
                             body_b64=base64.b64encode(resp.content).decode())
                elif r["kind"] == "sse":
                    with cli.stream("GET", r["url"], headers=hdr) as resp:
                        body = b"".join(resp.iter_bytes())
                    o.update(status=resp.status_code, body_b64=base64.b64encode(body).decode())
                elif r["kind"] == "big":
                    resp = cli.get(r["url"], headers=hdr)
                    mid = 10 * 1024 * 1024
                    o.update(status=resp.status_code, len=len(resp.content), http_version=resp.http_version,
                             mid_b64=base64.b64encode(resp.content[mid - 1000: mid + 1000]).decode())
                elif r["kind"] == "ws":
                    got, err = [], None
                    try:
                        with wsc.connect(r["url"], additional_headers={"X-Test-Id": c.id}, ssl=sslctx if r["url"].startswith("wss") else None,
                                         open_timeout=10, close_timeout=2, proxy=True) as w:
                            for fr in r["frames"]:
                                w.send(fr)
                                try:
                                    got.append(w.recv(timeout=1.5))
                                except Exception as e:
                                    got.append(f"<{type(e).__name__}>")
                    except Exception as e:
                        err = f"{type(e).__name__}: {e}"
                    time.sleep(0.2)
                    o.update(status=None, got=got, err=err)
                else:                                          # mark: only a timestamp
                    o.update(status=None)
            except Exception as e:
                o.update(status=f"EXC {type(e).__name__}: {e}", err=str(e))
            o["t1"] = time.time()
            f.write(json.dumps(o) + "\n")
            f.flush()


# ====================================================================== host side
def evaluate(lab: Lab, cell_id: str, cs: list[Case], outcomes: dict, events: list, results: dict):
    x = X(lab, outcomes)
    order = sorted(outcomes.values(), key=lambda o: o["t0"])
    overlaps = sum(1 for a, b in zip(order, order[1:]) if a["t1"] > b["t0"])
    for c in cs:
        o = outcomes.get(c.id)
        if c.check is None:
            continue
        if o is None:
            results.setdefault(c.group, []).append((c.label, False, "no outcome recorded (cell run aborted?)"))
            continue
        ev = [e for e in events if o["t0"] <= e["ts"] <= o["t1"]]
        try:
            ok, info = c.check(o, ev, x, c.id)
        except Exception as e:
            ok, info = False, f"check error {type(e).__name__}: {e} status={o.get('status')}"
        results.setdefault(c.group, []).append((c.label, bool(ok), info))
    t0, t1 = order[0]["t0"], order[-1]["t1"]
    run_ev = [e for e in events if t0 <= e["ts"] <= t1]
    wrong = [e for e in run_ev if e["session"] != SESSION[cell_id]]
    results.setdefault("k_session_correlation", []).append(
        (f"all {len(run_ev)} events of the {cell_id} run carry session={SESSION[cell_id]} (no cell field)",
         bool(run_ev) and not wrong and all("cell" not in e for e in run_ev),
         f"events={len(run_ev)} wrong={len(wrong)} sessions_seen={sorted({e['session'] for e in run_ev})}"))
    results.setdefault("k_session_correlation", []).append(
        (f"{cell_id}: case windows do not overlap", overlaps == 0, f"overlaps={overlaps}"))


def checker_controls(reals: dict) -> list:
    """The independent checker must see the real value in every encoding the upstream echoes (else scrub checks are vacuous)."""
    import gzip
    os.environ.setdefault("UP_REALS", "{}")
    os.environ.setdefault("UP_SEEN", os.devnull)
    import upstream
    rows = []
    for sid in ("S1", "S2"):
        r = reals[sid]
        forms = {m: upstream.leak_body(m, r).encode() for m in ("raw", "pct_std", "pct_all_up", "pct_all_lo", "json_u", "json_slash", "b64_0",
                                                                "b64_1", "b64_2", "b64_url1", "b64_basic", "b64_wrap", "pct_of_json")}
        forms["hdr_b64"] = base64.b64encode(f"u:{r}".encode())
        forms["double_pct"] = ENC["double_pct"](r).encode()
        forms["gzip_b64(decoded)"] = gzip.decompress(gzip.compress(upstream.leak_body("b64_1", r).encode()))
        miss = [m for m, data in forms.items() if not value_in(data, r)]
        rows.append((f"{sid}: value_in detects the real value in {len(forms)} encodings", not miss, f"missed={miss}"))
    return rows


def run_in_cell(lab: Lab, cell_id: str, groups: str):
    work = lab.cellroot / cell_id / "work"
    out = work / "outcomes.jsonl"
    t = time.time()
    r = lab.in_cell(cell_id, [sys.executable, str(Path(__file__).resolve()), "exec", "--groups", groups, "--out", str(out)])
    dt = time.time() - t
    outcomes = {o["id"]: o for o in Lab._jsonl(out)}
    return outcomes, r, dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", nargs="?", default="host", choices=["host", "exec"])
    ap.add_argument("--groups", default="b,n,a,c,L,d,e,h")
    ap.add_argument("--out")
    ap.add_argument("--keep", action="store_true", help="keep the lab dir for inspection")
    a = ap.parse_args()
    if a.mode == "exec":
        return execute(set(a.groups.split(",")), a.out)

    results: dict = collections.OrderedDict()
    with Lab("matrix", keep=a.keep) as lab:
        lab.start_upstreams()
        lab.start_egress()
        runs = {}
        for cell_id, groups in (("cell-1", "b,n,a,c,L,d,e,h"), ("cell-cc", "f")):
            outcomes, r, dt = run_in_cell(lab, cell_id, groups)
            runs[cell_id] = (outcomes, r, dt)
        lab.stop_egress()
        events = lab.events()
        for cell_id, groups in (("cell-1", "b,n,a,c,L,d,e,h"), ("cell-cc", "f")):
            outcomes, r, dt = runs[cell_id]
            cs = cases(set(groups.split(",")))
            if r.returncode != 0 or not outcomes:
                results.setdefault("cell_run", []).append((f"{cell_id} exec", False, f"rc={r.returncode} {r.stderr[-800:]}"))
            else:
                results.setdefault("cell_run", []).append((f"{cell_id} exec inside srt ({len(outcomes)} cases, {dt:.1f}s)", True, ""))
            evaluate(lab, cell_id, cs, outcomes, events, results)
        log = lab.egress_log.read_bytes()
        audit_raw = (lab.audit_dir / "audit.jsonl").read_bytes()
        stat = [ln for ln in log.decode(errors="replace").splitlines() if "STAT" in ln]
    results["z_checker_positive_control"] = checker_controls(lab.reals)
    t = Table("egress matrix (AC-E1), run inside srt cells")
    fam = collections.Counter()
    fam_ok = collections.Counter()
    for g, rows in results.items():
        ok = sum(r[1] for r in rows)
        t.add(f"{g}", ok == len(rows), f"{ok}/{len(rows)}")
        f = FAMILY.get(g.split("/")[0])
        if f:
            fam[f] += len(rows)
            fam_ok[f] += ok
    for f, want in EXPECTED.items():
        t.add(f"AC-E1 count {f}", fam[f] == want and fam_ok[f] == want, f"passed {fam_ok[f]}/{fam[f]} (spec: {want})")
    t.add("AC-E2 no real value in the audit log (any encoding)", lab.leak_count(audit_raw) == 0, f"bytes={len(audit_raw)}")
    t.add("AC-E2 no real value in the egress console log (any encoding)", lab.leak_count(log) == 0, f"bytes={len(log)}")
    rc = t.print()
    print("\n".join(stat))
    for g, rows in results.items():
        for label, ok, info in rows:
            if not ok:
                print("FAIL", g, label, "|", info)
    print("MATRIX_COUNTS " + json.dumps({f: [fam_ok[f], fam[f]] for f in EXPECTED}))
    return rc


if __name__ == "__main__":
    sys.exit(main() or 0)
