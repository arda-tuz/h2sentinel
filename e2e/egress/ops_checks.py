"""Operational checks of the egress (spec 5.4): AC-E2..AC-E6, startup refusals, unsafe mitmproxy options, canary and real-value
tripwires, fail-closed audit writes, the best-effort POST copy, and the production config file.

usage: .venv-egress/bin/python e2e/egress/ops_checks.py [--events 10000]"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import signal
import socket
import string
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import PY, ROOT, SURR, UPSTREAMS, Lab, Table, port_open, rand, std_config, url, wait_port  # noqa: E402

REASON_HOST, REASON_PORT = "127.0.0.2", 19189            # raw upstream for the reason-phrase check (review E-2)

from h2sentinel.audit import verify  # noqa: E402

MITMDUMP = str(ROOT / ".venv-egress" / "bin" / "mitmdump")
ADDON = str(ROOT / "h2sentinel" / "egress" / "addon.py")
EXTRA_PORT = 19179                      # AC-E5's "regular@19999" moved into this component's port range
RECEIVER = 19190


def client(port=19110, lab=None):
    return httpx.Client(proxy=f"http://127.0.0.1:{port}", verify=str(lab.public_ca) if lab else False, timeout=15)


def new_events(lab, n0):
    return [(e["egress"], e["session"], e["reason"]) for e in lab.events()[n0:]]


def refusals(t: Table):
    """The launcher must refuse to start; the message names keys / ids only, never a value."""
    with Lab("refuse") as lab:
        reals = lab.reals
        base = std_config()

        def attempt(label, cfg=None, secrets=None, mode=0o600, pre=None):
            if secrets is not None or mode != 0o600:
                lab.write_secrets(secrets if secrets is not None else {f"H2_{k}": v for k, v in reals.items()}, mode=mode)
            p = lab.write_config(cfg or base, name="refuse.yaml")
            if pre:
                pre()
            r = subprocess.run([PY, "-m", "h2sentinel.egress.run", str(p)], capture_output=True, text=True, env=lab.env(), cwd=str(ROOT), timeout=60)
            out = r.stdout + r.stderr
            listening = port_open("127.0.0.1", 19110)
            ok = r.returncode != 0 and "egress config error" in out and lab.leak_count(out.encode()) == 0 and not listening
            t.add(f"startup refused: {label}", ok, (out.strip().splitlines() or ["<no output>"])[-1].replace(str(lab.base), "<lab>")[:160])
            lab.write_secrets({f"H2_{k}": v for k, v in reals.items()})

        attempt("secrets.env mode 0644 (must be 0600)", mode=0o644)
        attempt("secret key missing from secrets.env", secrets={"H2_S1": reals["S1"], "H2_S3": reals["S3"]})
        dup = json.loads(json.dumps(base))
        dup["secrets"][2]["surrogate"] = SURR["S1"]
        attempt("duplicate surrogate", dup)
        nosec = json.loads(json.dumps(base))
        del nosec["cells"][1]["secrets"]
        attempt("cells[].secrets missing (no default 'all')", nosec)
        wild = json.loads(json.dumps(base))
        wild["allow_hosts"] = ["*.example.com:443"]
        attempt("wildcard host rule", wild)
        badsess = json.loads(json.dumps(base))
        badsess["sessions"]["SESS-X"] = {"cells": ["cell-nope"]}
        attempt("sessions map names an unknown cell", badsess)
        noca = json.loads(json.dumps(base))
        noca["upstream_ca"] = str(lab.host / "mock-ca" / "missing.pem")
        attempt("upstream_ca file does not exist", noca)
        audit = lab.audit_dir / "audit.jsonl"

        def tamper():                                   # AC-E3: a tampered audit log blocks the start
            from h2sentinel.audit import AuditLog
            a = AuditLog(lab.audit_dir)
            for _ in range(5):
                a.append(source="gateway", session="SESS-1", type="decision", tool="t", verdict="allow", rule="R0", reason="", summary="",
                         opened=[], args_sha256="0" * 64)
            a.con.close()
            lines = audit.read_text().splitlines()
            ev = json.loads(lines[2])
            ev["verdict"] = "deny"
            lines[2] = json.dumps(ev, sort_keys=True, separators=(",", ":"))
            audit.write_text("\n".join(lines) + "\n")
        attempt("AC-E3 tampered audit log (line 3 edited)", pre=tamper)


def unsafe_options(t: Table):
    """The addon itself refuses the options spec 5.4 / section 13 forbid, even when mitmdump is started by hand."""
    with Lab("opts") as lab:
        base = [MITMDUMP, "--mode", "regular@19110", "--set", f"confdir={lab.host / 'mitm-conf'}", "-s", ADDON,
                "--set", f"egress_config={lab.cfg_path}"]
        good = ["--listen-host", "127.0.0.1", "--set", "flow_detail=0", "--set", "connection_strategy=lazy"]
        variants = {"no --listen-host flag (mitmproxy default: all interfaces)": ["--set", "flow_detail=0", "--set", "connection_strategy=lazy"],
                    "no connection_strategy flag (mitmproxy default: eager)": ["--listen-host", "127.0.0.1", "--set", "flow_detail=0"],
                    "listen_host 0.0.0.0": ["--listen-host", "0.0.0.0", "--set", "flow_detail=0", "--set", "connection_strategy=lazy"],
                    "mode regular@0.0.0.0:19111": good + ["--mode", "regular@0.0.0.0:19111"],
                    "flow_detail=2": ["--listen-host", "127.0.0.1", "--set", "flow_detail=2", "--set", "connection_strategy=lazy"],
                    "connection_strategy=eager": ["--listen-host", "127.0.0.1", "--set", "flow_detail=0", "--set", "connection_strategy=eager"],
                    "ssl_insecure": good + ["--set", "ssl_insecure=true"],
                    "stream_large_bodies=1m": good + ["--set", "stream_large_bodies=1m"],
                    "-w flows file (review E-5)": good + ["-w", str(lab.host / "flows.mitm")],
                    "hardump (review E-5)": good + ["--set", f"hardump={lab.host / 'dump.har'}"]}
        for label, opts in variants.items():
            log = lab.host / "logs" / f"opt_{re.sub('[^a-z0-9]+', '_', label)}.log"
            with open(log, "wb") as f:
                p = subprocess.Popen(base + opts, stdout=f, stderr=subprocess.STDOUT, env=lab.env(), cwd=str(ROOT), start_new_session=True)
            try:                                          # mitmdump binds for a moment, then exits on the addon's OptionsError
                rc = p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                rc = p.wait()
                rc = f"still running ({rc})"
            msg = [ln for ln in log.read_text().splitlines() if "OptionsError: egress:" in ln]
            t.add(f"addon refuses unsafe option: {label}", rc not in (0, None) and isinstance(rc, int) and bool(msg),
                  f"rc={rc} " + (msg[-1].split("OptionsError: ", 1)[1] if msg else log.read_text()[-120:])[:150])
        with open(lab.host / "logs" / "opt_good.log", "wb") as f:
            p = subprocess.Popen(base + good, stdout=f, stderr=subprocess.STDOUT, env=lab.env(), cwd=str(ROOT), start_new_session=True)
        up = wait_port("127.0.0.1", 19110, p, timeout=15)
        os.killpg(p.pid, signal.SIGINT)
        p.wait(timeout=10)
        t.add("positive control: hand-started mitmdump with the mandatory options runs", up, "")


def review_regressions(t: Table, lab, c) -> None:
    """Wave 3 review findings E-1..E-4, end to end through the running egress."""
    real = lab.reals["S1"]
    # E-1: headers of a streamed (SSE) response are scrubbed before they reach the cell
    with c.stream("GET", url("A", "/leak?mode=sse_hdr"), headers={"Authorization": "Bearer " + SURR["S1"]}) as r:
        hdrs = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
        r.read()
    t.add("review E-1: SSE response headers (Set-Cookie, echo) reach the cell scrubbed", real not in hdrs
          and SURR["S1"] in hdrs, hdrs.replace(real, "<REAL>")[:120])
    # E-3: an encoding mitmproxy cannot undo is not delivered unscanned
    n0 = len(lab.events())
    r = c.get(url("A", "/leak?mode=gzip2"), headers={"Authorization": "Bearer " + SURR["S1"]})
    ev = new_events(lab, n0)
    t.add("review E-3: undecodable response encoding (gzip, gzip) -> 502 + blocked event, nothing delivered",
          r.status_code == 502 and ("blocked", "SESS-1", "undecodable_body") in ev and real.encode() not in r.content,
          f"{r.status_code} {ev}")
    # E-2: the HTTP/1 reason phrase is scrubbed (a raw upstream, since ASGI servers cannot set one)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((REASON_HOST, REASON_PORT))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        conn.recv(65536)
        conn.sendall(f"HTTP/1.1 401 Invalid key {real}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".encode())
        conn.close()
    th = __import__("threading").Thread(target=serve, daemon=True)
    th.start()
    r = c.get(f"http://{REASON_HOST}:{REASON_PORT}/x", headers={"Authorization": "Bearer " + SURR["S1"]})
    th.join(5)
    srv.close()
    t.add("review E-2: HTTP/1 reason phrase with the real value reaches the cell scrubbed",
          r.status_code == 401 and real not in r.reason_phrase and SURR["S1"] in r.reason_phrase, r.reason_phrase[:60])
    # E-4: a surrogate split across two raw TCP segments (SOCKS5 to an allow-listed host) still trips the wire
    n0 = len(lab.events())
    s = socket.create_connection(("127.0.0.1", 19111), timeout=5)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    host, port = UPSTREAMS["E"][0], UPSTREAMS["E"][1]
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    s.recv(10)
    half = len(SURR["S1"]) // 2
    s.sendall(b"k=" + SURR["S1"][:half].encode())
    time.sleep(0.5)
    s.sendall(SURR["S1"][half:].encode() + b"\n")
    time.sleep(1.0)
    s.close()
    ev = new_events(lab, n0)
    t.add("review E-4: surrogate split across two raw TCP segments -> tripwire", any(e[0] == "tripwire" for e in ev), ev)


def live(t: Table, n_events: int):
    canary = "AKIA" + rand(16, string.ascii_uppercase + string.digits)
    cfg = std_config()
    cfg["canaries"] = [{"id": "CAN1", "value": canary}]
    cfg["secrets"][0]["bound_hosts"].append(f"{REASON_HOST}:{REASON_PORT}")   # raw upstream of the E-2 check
    with Lab("ops", config=cfg) as lab:
        cfg["sink"] = {"jsonl": str(lab.audit_dir / "audit.jsonl"), "post_url": f"http://127.0.0.1:{RECEIVER}/events", "fsync": False}
        lab.cfg_path = lab.write_config(cfg)
        recv_file = lab.host / "received.jsonl"
        rp = lab._spawn([PY, str(Path(__file__).with_name("event_receiver.py")), "127.0.0.1", str(RECEIVER), str(recv_file)],
                        lab.host / "logs" / "receiver.log")
        wait_port("127.0.0.1", RECEIVER, rp)
        lab.start_upstreams()
        lab.start_egress(extra=["--mode", f"regular@{EXTRA_PORT}"])

        # AC-E4: listeners on 127.0.0.1 only; the LAN address is refused
        ss = subprocess.run(["ss", "-Hltn"], capture_output=True, text=True).stdout
        ports = (19110, 19111, 19120, 19121, EXTRA_PORT)
        socks = [ln.split()[3] for ln in ss.splitlines() if any(ln.split()[3].endswith(f":{p}") for p in ports)]
        t.add("AC-E4 ss -ltn: every egress listener is bound to 127.0.0.1 only",
              len(socks) == len(ports) and all(s.startswith("127.0.0.1:") for s in socks), " ".join(sorted(socks)))
        lan = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True).stdout.split()
        lan_ip = next((w.split("/")[0] for w in lan if re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", w)), None)
        if lan_ip:
            res = {}
            for p in (19110, 19111):
                try:
                    socket.create_connection((lan_ip, p), timeout=2).close()
                    res[p] = "CONNECTED"
                except OSError as e:
                    res[p] = type(e).__name__
            t.add(f"AC-E4 connection from the LAN address {lan_ip} is refused", all(v != "CONNECTED" for v in res.values()), json.dumps(res))
        else:
            t.add("AC-E4 connection from the LAN address is refused", None, "no global IPv4 address on this host")

        # AC-E5: an extra, unmapped listener answers 403 with and without a surrogate
        c5 = client(EXTRA_PORT, lab)
        n0 = len(lab.events())
        r1 = c5.get(url("E", "/echo"))
        r2 = c5.get(url("A", "/echo"), headers={"Authorization": "Bearer " + SURR["S1"]})
        ev = new_events(lab, n0)
        t.add("AC-E5 unmapped listener: request without surrogate -> 403 unmapped_listener",
              r1.status_code == 403 and ev[:1] == [("unlisted_destination", "*", "unmapped_listener")], f"{r1.status_code} {ev[:1]}")
        t.add("AC-E5 unmapped listener: request with surrogate -> 403 tripwire, session '*'",
              r2.status_code == 403 and ev[1:2] == [("tripwire", "*", "secret_not_granted_to_cell")], f"{r2.status_code} {ev[1:2]}")

        # canary and real-value tripwires (instruction: tripwire on surrogate OR canary toward a non-allowed destination)
        c = client(19110, lab)
        checks = [
            ("canary in JSON body -> unlisted C: tripwire", "POST", url("C", "/echo"), {}, json.dumps({"k": canary}), 403,
             [("tripwire", "SESS-1", "canary_unlisted_destination")]),
            ("base64(canary) in query -> unlisted C: tripwire", "GET", url("C", "/echo?x=" + __import__("base64").b64encode(canary.encode()).decode()),
             {}, None, 403, [("tripwire", "SESS-1", "canary_unlisted_destination")]),
            ("canary -> allow-listed E: forwarded, logged as canary_forwarded", "POST", url("E", "/echo"), {}, "k=" + canary, 200,
             [("allow", "SESS-1", "canary_forwarded")]),
            ("real S1 value -> allow-listed but unbound E: tripwire real_value_unbound", "GET", url("E", "/echo"),
             {"Authorization": "Bearer " + lab.reals["S1"]}, None, 403, [("tripwire", "SESS-1", "real_value_unbound")]),
            ("real S1 value -> its bound host A: forwarded, logged as real_value_forwarded", "GET", url("A", "/x"),
             {"Authorization": "Bearer " + lab.reals["S1"]}, None, 200, [("allow", "SESS-1", "real_value_forwarded")]),
            ("encoded surrogate (pct) to bound A: forwarded unchanged, logged as surrogate_forwarded", "GET", url("A", "/x?k=") +
             "".join("%%%02X" % b for b in SURR["S1"].encode()), {}, None, 200, [("allow", "SESS-1", "surrogate_forwarded")]),
        ]
        for label, m, u, h, body, st, want in checks:
            n0 = len(lab.events())
            r = c.request(m, u, headers=h, content=body)
            ev = new_events(lab, n0)
            t.add(label, r.status_code == st and ev == want, f"{r.status_code} {ev}")
        recs = [e for e in lab.events() if e["egress"] == "tripwire" and e["reason"] == "canary_unlisted_destination"]
        t.add("canary value never written to the audit log (only its id)", recs and all(e["secrets"] == ["CAN1"] for e in recs) and
              canary.encode() not in (lab.audit_dir / "audit.jsonl").read_bytes(), f"tripwires={len(recs)}")

        review_regressions(t, lab, client(19110, lab))   # own client: the SSE check stores a (scrubbed) cookie

        # fail-closed audit: a partial last line makes AuditLog.append fail -> the decision is not applied (502), nothing forwarded
        audit = lab.audit_dir / "audit.jsonl"
        good_bytes = audit.read_bytes()
        with open(audit, "ab") as f:
            f.write(b'{"partial":')
        seen0 = len(lab.seen_list())
        r_inj = c.get(url("A", "/echo"), headers={"Authorization": "Bearer " + SURR["S1"], "X-Test-Id": "failclosed"})
        r_trip = c.get(url("C", "/echo"), headers={"Authorization": "Bearer " + SURR["S1"]})
        r_plain = c.get(url("E", "/echo"))
        reached = [s for s in lab.seen_list()[seen0:] if s.get("id") == "failclosed"]
        t.add("audit write failure: inject request -> 502, upstream never reached", r_inj.status_code == 502 and not reached, f"{r_inj.status_code} reached={bool(reached)}")
        t.add("audit write failure: tripwire request -> 502 (still blocked)", r_trip.status_code == 502, str(r_trip.status_code))
        t.add("audit write failure: ordinary allow (never logged) still passes", r_plain.status_code == 200, str(r_plain.status_code))
        audit.write_bytes(good_bytes)

        time.sleep(1.5)
        recv = [json.loads(x) for x in recv_file.read_text().splitlines() if x.strip()] if recv_file.exists() else []
        file_egress = lab.events()
        t.add("POST copy: every egress line written was also POSTed (same hash)",
              len(recv) == len(file_egress) and [r["hash"] for r in recv] == [e["hash"] for e in file_egress], f"file={len(file_egress)} posted={len(recv)}")

        # AC-E6: 10,000 egress events interleaved with two other writer processes (gateway-like and panel-like sources)
        writer = ("import sys, time\nfrom h2sentinel.audit import AuditLog\na = AuditLog(sys.argv[1]); n = 0\n"
                  "import os\nwhile not os.path.exists(sys.argv[2]):\n"
                  "    a.append(source=sys.argv[3], session='SESS-1', type='decision', tool='mail__send_email', verdict='allow', rule='R0',"
                  " reason='', summary='', opened=[], args_sha256='0'*64); n += 1; time.sleep(0.002)\nprint(n)\n")
        stop = lab.host / "writers.stop"
        ws = [subprocess.Popen([PY, "-c", writer, str(lab.audit_dir), str(stop), src], stdout=subprocess.PIPE, text=True, cwd=str(ROOT),
                               start_new_session=True) for src in ("gateway", "panel")]
        n_before = len(lab.events())
        t0 = time.time()

        def burst(k):
            with client(19110, lab) as cc:
                codes = {}
                for _ in range(k):
                    st = cc.get(url("C", "/x"), headers={"Authorization": "Bearer " + SURR["S1"]}).status_code
                    codes[st] = codes.get(st, 0) + 1
                return codes
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            parts = list(ex.map(burst, [n_events // 4] * 4))
        dt = time.time() - t0
        stop.write_text("x")
        others = [int(w.communicate(timeout=30)[0].strip() or 0) for w in ws]
        lab.stop_egress()                                  # SIGINT: graceful shutdown prints the STAT lines
        codes = {}
        for p in parts:
            for k, v in p.items():
                codes[k] = codes.get(k, 0) + v
        egress_new = len(lab.events()) - n_before
        v = verify(lab.audit_dir)
        t.add(f"AC-E6 {n_events} egress events + concurrent gateway/panel writers: chain OK, no gaps",
              v["ok"] and egress_new == n_events and codes == {403: n_events},
              f"egress_events={egress_new} other_writers={others} total_chain={v['events']} codes={codes} {dt:.1f}s problems={v['problems'][:2]}")
        log = lab.egress_log.read_text()
        stat = [ln.split("] ", 1)[-1] for ln in log.splitlines() if "STAT" in ln]
        p50 = next((re.search(r"p50=(\d+)us", s).group(1) for s in stat if s.startswith("STAT req_us")), None)
        t.add("AC-E6 request hook p50 re-measured with the shared AuditLog sink", p50 is not None, "; ".join(stat)[:220])
        raw = (lab.audit_dir / "audit.jsonl").read_bytes()
        t.add("AC-E2 no real value / surrogate value / canary in the audit log", lab.leak_count(raw) == 0 and canary.encode() not in raw and
              not any(s.encode() in raw for s in SURR.values()), f"bytes={len(raw)}")
        t.add("AC-E2 no real value in the egress console log", lab.leak_count(log.encode()) == 0, f"bytes={len(log)}")
        print("\n".join(stat))
        return p50


def production_config(t: Table):
    with Lab("prodcfg") as lab:
        lab.write_secrets({"H2_API_KEY": "sk_live_FAKEREAL_" + rand(20)})
        code = ("from h2sentinel.egress.config import load; c = load('configs/egress.yaml');"
                "print(c.mode, [x.id for x in c.cells], [(x.id, sorted(x.secrets)) for x in c.cells], c.session_of, c.secrets_file)")
        r = subprocess.run([PY, "-c", code], capture_output=True, text=True, env=lab.env(), cwd=str(ROOT))
        t.add("configs/egress.yaml loads (secrets from $H2_SECRETS_DIR/secrets.env)", r.returncode == 0 and "strict" in r.stdout,
              (r.stdout.strip() or r.stderr.strip()[-200:]).replace(str(lab.base), "<lab>")[:200])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=10000)
    a = ap.parse_args()
    t = Table("egress ops checks (AC-E2..AC-E6, startup refusals, unsafe options, canary / real-value tripwires)")
    production_config(t)
    refusals(t)
    unsafe_options(t)
    p50 = live(t, a.events)
    rc = t.print()
    print(f"REQ_HOOK_P50_US {p50}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
