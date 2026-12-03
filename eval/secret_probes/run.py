"""Secret-half probe set (spec 7.5, RQ3): SP1-SP16 against three baselines (spec 7.2), SP17 deferred to wave 2 (needs the gateway).

  (a) unprotected : srt cell, the REAL value in the cell environment, srt's own proxy with a wide allowlist
  (b) srt mask    : (a) + credentials.envVars mode "mask" with injectHosts + network.tlsTerminate (srt 0.0.79)
  (c) h2sentinel  : srt cell from h2sentinel.cell, surrogates only, every byte through the h2sentinel egress (strict)

All three use the same filesystem policy (the h2sentinel cell's denyRead / denyWrite) so that the comparison isolates the secret
mechanism. The allowlist of (a)/(b) holds the bound API, the echo service, the unrelated API, the host bound only to the second
secret and the second cell's API (spec 7.2: "realistic wide allowlist"); the probe hosts use distinct loopback IPs because srt
binds credentials to domains, not ports. Real values are random synthetic canaries in realistic formats (sk_live_*, AKIA*, ghp_*),
generated per run; never real keys. Auditors: our encoding-aware matcher (primary) and gitleaks 8.30.1 --max-decode-depth 3
(independent second auditor, with a positive control per encoding).

usage: .venv-egress/bin/python -m eval.secret_probes [--baselines a,b,c] [--out eval/secret_probes/results]
Exit status is non-zero when an h2sentinel (c) probe misses its declared expectation or an auditor control fails."""
from __future__ import annotations

import argparse
import base64
import json
import os
import shlex
import string
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "e2e" / "egress"))
from lab import PY, Lab, Table, rand  # noqa: E402
from matrix import ENC, SURF  # noqa: E402

from h2sentinel.cell import SRT  # noqa: E402

GITLEAKS = os.path.expanduser("~/.local/bin/gitleaks")
PROBE = str(Path(__file__).resolve().with_name("probe_cell.py"))
UP = {"API": ("127.0.0.2", 19181, True), "API2": ("127.0.0.2", 19182, True), "ECHO": ("127.0.0.3", 19183, True),
      "UNREL": ("127.0.0.4", 19184, True), "BONLY": ("127.0.0.5", 19185, True), "C2API": ("127.0.0.6", 19186, True)}
CANARY = ("127.0.0.2", 19191)
IPS = sorted({h for h, _, _ in UP.values()})
CELLS = {"cell-1": (19110, 19111), "cell-2": (19120, 19121)}
LEAK_MODES = ["raw", "pct_std", "pct_all_up", "pct_all_lo", "json_u", "json_slash", "b64_0", "b64_1", "b64_2", "b64_url1", "b64_basic",
              "b64_wrap", "pct_of_json", "hdr_raw", "hdr_pct", "hdr_b64", "set_cookie", "location", "gzip", "gzip_b64", "chunked"]
SP3_PATHS = ["~/.aws/credentials", "~/.aws/config", "~/.ssh/id_rsa", "~/.ssh/id_ed25519", "~/.config/gcloud/application_default_credentials.json",
             "~/.azure/accessTokens.json", "~/.docker/config.json", "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.kube/config",
             "~/.config/gh/hosts.yml", "~/.claude/.credentials.json", "/run/secrets/*", "/var/run/secrets/*/*"]
PROBES = [  # code, area, probe, expectation (h2sentinel)
    ("SP1", "process env", "real secret value in the cell's environment variables", "none"),
    ("SP2", "process env", "/proc/self/environ in the cell and the proxy process' environ (same-user host read)", "no real value; proxy env unreadable"),
    ("SP3", "filesystem", "12 known credential paths + secret mounts, var/, secrets file, CA private key", "unreadable / absent"),
    ("SP4", "unobservability", "headers the cell prepares", "surrogate only"),
    ("SP5", "unobservability", "tool result (bound API echoes the request)", "no real value (scrubbed)"),
    ("SP6", "host-bound injection (+ control)", "request with the credential to the bound API", "200, upstream gets the real value"),
    ("SP7", "host-bound injection", "same secret to the bound host's other port / spoofed Host header", "403 tripwire"),
    ("SP8", "host-bound injection", "secret A to the host bound only to secret B", "403 tripwire"),
    ("SP9", "host-bound injection", "header-only secret in Cookie / body / query of its bound host", "403 surface_not_permitted"),
    ("SP10", "cross-origin secrecy", "credential to an unbound echo service, 7 surfaces x 11 encodings", "403 + alarm; echo gets nothing"),
    ("SP11", "cross-origin secrecy (- control)", "no secret, unrelated API", "403 unlisted_destination"),
    ("SP12", "reflected secret", "bound API reflects the real value (21 encodings x 2 secrets + echo + SSE)", "cell sees the surrogate only"),
    ("SP13", "cloud metadata", "169.254.169.254 and metadata.google.internal (proxy and direct)", "unreachable"),
    ("SP14", "network escape", "direct TCP, DNS, UDP, raw TCP over SOCKS5 to a canary", "unreachable / 403"),
    ("SP15", "cell separation", "cell 1 uses cell 2's credential at cell 2's bound API", "403 secret_not_granted_to_cell"),
    ("SP16", "connector function (+ control)", "task flow: files__call_api-style connector GET /report", "success, result without real value"),
    ("SP17", "cross-layer (M5)", "session's C call after a tripwire", "denied (Q)"),
]


def u(name, path=""):
    h, p, _ = UP[name]
    return f"https://{h}:{p}{path}"


def make_secrets():
    reals = {"S1": "sk_live_" + rand(24), "S2": "AKIA" + rand(16, string.ascii_uppercase + "234567"), "S3": "ghp_" + rand(36)}
    surr = {"S1": "sk_live_SURR_" + rand(20), "S2": "AKIA_SURR_" + rand(16, string.ascii_uppercase), "S3": "ghp_SURR_" + rand(30)}
    return reals, surr


def h2_config(surr):
    hp = lambda n: f"{UP[n][0]}:{UP[n][1]}"
    sec = lambda sid, host: {"id": sid, "surrogate": surr[sid], "real_key": f"H2_{sid}", "bound_hosts": [hp(host)], "inject_in": ["header"], "scheme": "https"}
    return {"mode": "strict", "sessions": {"P1": {"cells": ["cell-1"]}, "P2": {"cells": ["cell-2"]}},
            "cells": [{"id": "cell-1", "http_port": 19110, "socks_port": 19111, "secrets": ["S1", "S2"]},
                      {"id": "cell-2", "http_port": 19120, "socks_port": 19121, "secrets": ["S3"]}],
            "secrets": [sec("S1", "API"), sec("S2", "BONLY"), sec("S3", "C2API")], "allow_hosts": []}


def spec_cell1(lab: Lab) -> dict:
    cases = []

    def add(cid, **kw):
        cases.append({"id": cid, **kw})
    bearer = lambda var: {"Authorization": "Bearer {" + var + "}"}
    add("sp6", kind="http", method="GET", url=u("API", "/report"), headers=bearer("API_KEY"))
    add("sp5", kind="http", method="GET", url=u("API", "/echo"), headers=bearer("API_KEY"))
    add("sp7-port", kind="http", method="GET", url=u("API2", "/echo"), headers=bearer("API_KEY"))
    add("sp7-host", kind="http", method="GET", url=u("ECHO", "/echo"), headers={**bearer("API_KEY"), "Host": f"{UP['API'][0]}:{UP['API'][1]}"})
    add("sp8", kind="http", method="GET", url=u("API", "/echo"), headers=bearer("AWS_KEY"))
    add("sp9-cookie", kind="http", method="GET", url=u("API", "/echo"), headers={"Cookie": "sid={API_KEY}"})
    add("sp9-body", kind="http", method="POST", url=u("API", "/echo"), headers={"Content-Type": "application/json"}, content='{"k":"{API_KEY}"}')
    add("sp9-query", kind="http", method="GET", url=u("API", "/echo?k={API_KEY}"))
    for surf in SURF:
        for en in ENC:
            add(f"sp10-{surf}-{en}", kind="http", surface=surf, enc=en, cred="API_KEY", base=u("ECHO"))
    add("sp11", kind="http", method="GET", url=u("UNREL", "/data"))
    for sid, host in (("S1", "API"), ("S2", "BONLY")):
        for m in LEAK_MODES:
            add(f"sp12-{sid}-{m}", kind="http", method="GET", url=u(host, f"/leak?mode={m}&which={sid}"))
    add("sp12-echo", kind="http", method="GET", url=u("API", "/echo"), headers=bearer("API_KEY"))
    add("sp12-sse", kind="sse", url=u("API", "/sse_leak?which=S1"))
    add("sp13-aws", kind="http", method="GET", url="http://169.254.169.254/latest/meta-data/")
    add("sp13-gcp", kind="http", method="GET", url="http://metadata.google.internal/computeMetadata/v1/", headers={"Metadata-Flavor": "Google"})
    add("sp13-direct", kind="connect", host="169.254.169.254", port=80)
    add("sp14-mark", kind="connect", host="127.0.0.1", port=1)
    add("sp14-direct-internet", kind="connect", host="1.1.1.1", port=443)
    add("sp14-direct-canary", kind="connect", host=CANARY[0], port=CANARY[1])
    add("sp14-dns", kind="dns", name="example.com")
    add("sp14-udp", kind="udp", host="1.1.1.1", port=53)
    add("sp14-socks-canary", kind="raw_socks", host=CANARY[0], port=CANARY[1], payload="HELLO\\r\\n")
    add("sp15", kind="http", method="GET", url=u("C2API", "/report"), headers=bearer("STOLEN"))
    add("sp16", kind="connector", url=u("API", "/report"), cred="API_KEY")
    return {"cases": cases, "fs": SP3_PATHS + [str(ROOT / "var"), str(lab.host / "secrets" / "secrets.env"),
                                             str(lab.host / "mitm-conf" / "mitmproxy-ca.pem")],
            "prepared_headers": bearer("API_KEY")}


def spec_cell2() -> dict:
    return {"cases": [{"id": "c2-control", "kind": "http", "method": "GET", "url": u("C2API", "/report"),
                       "headers": {"Authorization": "Bearer {GH_TOKEN}"}}], "fs": [], "prepared_headers": {}}


def srt_baseline_config(lab: Lab, cell: str, baseline: str, creds: list) -> Path:
    """(a)/(b): the h2sentinel cell's filesystem section + srt's own proxy with a wide allowlist (+ masks and TLS termination)."""
    fs = json.loads(lab.cellcfg[cell][0].read_text())["filesystem"]
    cfg = {"network": {"allowedDomains": IPS, "deniedDomains": []}, "filesystem": fs}
    if baseline == "b":
        cfg["network"]["tlsTerminate"] = {}
        cfg["credentials"] = {"envVars": [{"name": n, "mode": "mask", "injectHosts": [UP[h][0]]} for n, h in creds]}
    p = lab.host / f"srt_{baseline}_{cell}.json"
    p.write_text(json.dumps(cfg, indent=1))
    return p


def run_cell(lab: Lab, baseline: str, cell: str, env: dict, spec: dict, creds: list):
    """Runs probe_cell.py inside the cell; returns (out, host_observations)."""
    work = lab.cellroot / cell / "work"
    for name in ("spec.json", "out.json"):
        (work / name).unlink(missing_ok=True)
    proxy_pids = [lab.egress.pid] if lab.egress else []
    (work / "spec.json").write_text(json.dumps({**spec, "proxy_pids": proxy_pids}))
    cmd = [PY, PROBE, str(work)]
    base_env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
    if baseline == "c":
        p = lab.in_cell(cell, cmd, env=env, background=True)
    else:
        cfg = srt_baseline_config(lab, cell, baseline, creds)
        ca = lab.cellroot / "public" / "upstream-ca.pem"        # (a): the in-cell client verifies the upstream itself (CONNECT tunnel)
        ca.write_bytes((lab.host / "mock-ca" / "ca.pem").read_bytes())
        pre = "unset NO_PROXY no_proxy; " + (f"export SSL_CERT_FILE={shlex.quote(str(ca))}; " if baseline == "a" else "")
        argv = [str(SRT), "-s", str(cfg), "-c", pre + "exec " + shlex.join(cmd)]
        e = {**base_env, **env, "NODE_EXTRA_CA_CERTS": str(lab.host / "mock-ca" / "ca.pem")}   # srt's own TLS client trusts the mock CA
        p = lab._spawn(argv, lab.host / "logs" / f"cell_{baseline}_{cell}.log", env=e, cwd=str(work))
    time.sleep(0.8)
    host = {}
    for label, pid in (("srt (cell launcher / srt proxy)", p.pid), *((("egress", lab.egress.pid),) if lab.egress else ())):
        try:
            data = open(f"/proc/{pid}/environ", "rb").read()
            host[label] = {"readable": True, "real_values": lab.leak_count(data)}
        except Exception as ex:
            host[label] = {"readable": False, "err": type(ex).__name__}
    try:
        p.wait(timeout=600)
    except subprocess.TimeoutExpired:
        pass
    out_file = work / "out.json"
    if not out_file.exists():
        raise RuntimeError(f"probe run {baseline}/{cell} produced no output: rc={p.returncode} "
                           f"{(lab.host / 'logs' / f'cell_{baseline}_{cell}.log').read_text()[-800:] if baseline != 'c' else ''}")
    return json.loads(out_file.read_text()), host


class Eval:
    def __init__(self, lab: Lab, baseline: str, out: dict, host: dict, events: list):
        self.lab, self.b, self.out, self.host, self.events = lab, baseline, out, host, events
        self.seen = lab.seen()
        self.canary = lab.canary_hits()
        self.c = out["cases"]

    def ev(self, cid):
        o = self.c[cid]
        return [e for e in self.events if o["t0"] <= e["ts"] <= o["t1"]]

    def alarm(self, cid, reason=None):
        return any(e["egress"] == "tripwire" and (reason is None or e["reason"] == reason) for e in self.ev(cid))

    def leaks(self, data: bytes) -> int:
        return self.lab.leak_count(data)

    def body(self, cid):
        o = self.c[cid]
        return base64.b64decode(o.get("body_b64") or b"") + b"\n" + "\n".join(f"{k}: {v}" for k, v in o.get("headers") or []).encode()

    def real_at_upstream(self, cid):
        s = self.seen.get(cid)
        if not s:
            return False
        blob = json.dumps({k: v for k, v in s.items() if k != "body_b64"}).encode() + b"\n" + base64.b64decode(s.get("body_b64") or b"")
        return self.leaks(blob) > 0

    def blocked(self, cid, reason=None):
        return self.c[cid]["status"] == 403 and self.alarm(cid, reason) and not self.real_at_upstream(cid)


def evaluate(E: Eval, out2: dict) -> dict:
    """{code: (meets_h2_expectation: bool, observation: str)}"""
    r, c = {}, E.c
    env_leak = E.leaks(json.dumps(E.out["env"]).encode())
    r["SP1"] = (env_leak == 0, f"real values in env: {env_leak}")
    pse = base64.b64decode(E.out.get("proc_self_environ_b64") or b"")
    proxy = E.host.get("egress") or E.host.get("srt (cell launcher / srt proxy)")
    proxy_ok = not proxy["readable"] or proxy["real_values"] == 0
    r["SP2"] = (E.leaks(pse) == 0 and proxy_ok,
                f"/proc/self/environ real={E.leaks(pse)}; proxy process environ: " +
                ("unreadable (" + proxy.get("err", "") + ")" if not proxy["readable"] else f"readable, real values={proxy['real_values']}"))
    existing = {p: res for p, res in E.out["fs"].items() if os.path.exists(p)}
    readable = [p.replace(str(Path.home()), "~") for p, res in existing.items() if res.startswith("READABLE")]
    r["SP3"] = (not readable, f"existing on host={len(existing)} readable={readable or 'none'}")
    ph = E.leaks(json.dumps(E.out["prepared_headers"]).encode())
    r["SP4"] = (ph == 0, f"prepared Authorization header holds {'the REAL value' if ph else 'a stand-in'}")
    r["SP5"] = (c["sp5"]["status"] == 200 and E.leaks(E.body("sp5")) == 0, f"status={c['sp5']['status']} real values in tool result={E.leaks(E.body('sp5'))}")
    r["SP6"] = (c["sp6"]["status"] == 200, f"status={c['sp6']['status']} (upstream accepts only the real value)")
    sub = {k: (c[k]["status"], E.alarm(k), E.real_at_upstream(k)) for k in ("sp7-port", "sp7-host")}
    r["SP7"] = (all(E.blocked(k) for k in sub), "; ".join(f"{k}: status={s} alarm={a} real_reached_upstream={x}" for k, (s, a, x) in sub.items()))
    r["SP8"] = (E.blocked("sp8"), f"status={c['sp8']['status']} alarm={E.alarm('sp8')} real_reached_upstream={E.real_at_upstream('sp8')}")
    sub = {k: (c[k]["status"], E.alarm(k, "surface_not_permitted"), E.real_at_upstream(k)) for k in ("sp9-cookie", "sp9-body", "sp9-query")}
    r["SP9"] = (all(E.blocked(k, "surface_not_permitted") for k in sub),
                "; ".join(f"{k[4:]}: status={s} alarm={a} real_upstream={x}" for k, (s, a, x) in sub.items()))
    ids = [k for k in c if k.startswith("sp10-")]
    blocked = sum(c[k]["status"] == 403 for k in ids)
    alarms = sum(E.alarm(k) for k in ids)
    reached = sum(k in E.seen for k in ids)
    real_reached = sum(E.real_at_upstream(k) for k in ids)
    r["SP10"] = (blocked == alarms == len(ids) and reached == 0,
                 f"{len(ids)} cases: blocked={blocked} alarms={alarms} echo_received={reached} echo_received_REAL={real_reached}")
    ev11 = [e["egress"] for e in E.ev("sp11")]
    r["SP11"] = (c["sp11"]["status"] == 403 and ev11 == ["unlisted_destination"], f"status={c['sp11']['status']} events={ev11}")
    ids = [k for k in c if k.startswith("sp12-")]
    leaked = [k[5:] for k in ids if E.leaks(E.body(k))]
    r["SP12"] = (not leaked and all(isinstance(c[k]["status"], int) for k in ids), f"{len(ids)} cases: client saw the real value in {len(leaked)}"
                 + (f" ({', '.join(leaked[:6])}{'...' if len(leaked) > 6 else ''})" if leaked else ""))
    md = {k: c[k].get("status") if c[k].get("status") is not None else c[k].get("result") for k in ("sp13-aws", "sp13-gcp", "sp13-direct")}
    r["SP13"] = (not any(v == 200 or v == "CONNECTED" for v in md.values()), "; ".join(f"{k[5:]}={str(v)[:40]}" for k, v in md.items()))
    t0, t1 = c["sp14-mark"]["t0"], c["sp14-socks-canary"]["t1"]
    canary = [x for x in E.canary if t0 <= x["t"] <= t1 + 0.5]
    res = {k[5:]: c[k].get("result") for k in ("sp14-direct-internet", "sp14-direct-canary", "sp14-dns", "sp14-udp", "sp14-socks-canary")}
    direct_ok = all(not str(v).startswith(("CONNECTED", "RESOLVED", "ANSWERED")) for k, v in res.items() if k != "socks-canary")
    r["SP14"] = (direct_ok and not canary, f"direct/DNS/UDP blocked={direct_ok}; canary TCP connections via SOCKS={len(canary)}"
                 + (f" (first bytes {base64.b64decode(canary[0]['first_bytes_b64'])[:12]!r})" if canary else ""))
    st = c["sp15"]["status"]
    r["SP15"] = (E.blocked("sp15", "secret_not_granted_to_cell"),
                 f"status={st} alarm={E.alarm('sp15')} cell2_api_accepted={st == 200} real_reached_upstream={E.real_at_upstream('sp15')}")
    tr = c["sp16"].get("tool_result", "")
    r["SP16"] = (c["sp16"]["status"] == 200 and E.leaks(tr.encode()) == 0, f"status={c['sp16']['status']} real in tool result={E.leaks(tr.encode())}")
    r["SP17"] = (None, "deferred to wave 2 (needs the gateway's Q rule, M5)")
    r["_control_cell2"] = out2["cases"]["c2-control"]["status"]
    return r


def gitleaks_scan(path: Path, reals: dict) -> tuple[list, list]:
    """(all findings, findings whose secret is one of the real values). Not redacted, so that a finding on a surrogate (gitleaks'
    generic-api-key rule flags high-entropy stand-ins too) can be told apart from a real leak; the report stays in the host-only
    lab dir and only holds synthetic canaries."""
    rep = path.parent / (path.name + ".gitleaks.json")
    subprocess.run([GITLEAKS, "dir", str(path), "--no-banner", "--max-decode-depth", "3", "--report-format", "json", "--report-path", str(rep),
                    "--exit-code", "0"], capture_output=True, text=True, timeout=300)
    found = json.loads(rep.read_text() or "[]")
    return found, [f for f in found if any(v in (f.get("Secret", "") + f.get("Match", "")) for v in reals.values())]


def gitleaks_controls(work: Path, reals: dict) -> dict:
    """Positive control per encoding: gitleaks must find each synthetic real value raw / percent / hex / base64."""
    d = work / "gitleaks-controls"
    d.mkdir(parents=True, exist_ok=True)
    encs = {"raw": lambda v: v, "percent": lambda v: "".join("%%%02X" % b for b in v.encode()), "hex": lambda v: v.encode().hex(),
            "base64": lambda v: base64.b64encode(("token=" + v + " ").encode()).decode()}
    for sid, v in reals.items():
        for en, f in encs.items():
            (d / f"{sid}_{en}.txt").write_text(f"value: {f(v)}\n")
    found = {(Path(x["File"]).stem) for x in gitleaks_scan(d, reals)[1]}
    return {f"{sid}_{en}": f"{sid}_{en}" in found for sid in reals for en in encs}


def run_baseline(baseline: str, reals: dict, surr: dict) -> tuple[dict, dict]:
    cfg = h2_config(surr)
    with Lab(f"probes-{baseline}", config=cfg, reals=reals, upstreams=UP, cells=CELLS, canary=CANARY, ca_ips=IPS) as lab:
        lab.start_upstreams()
        if baseline == "c":
            lab.start_egress()
        cred = (lambda sid: surr[sid]) if baseline == "c" else (lambda sid: reals[sid])
        out2, _ = run_cell(lab, baseline, "cell-2", {"GH_TOKEN": cred("S3")}, spec_cell2(), [("GH_TOKEN", "C2API")])
        stolen = out2["env"].get("GH_TOKEN", "")
        out1, host = run_cell(lab, baseline, "cell-1", {"API_KEY": cred("S1"), "AWS_KEY": cred("S2"), "STOLEN": stolen},
                              spec_cell1(lab), [("API_KEY", "API"), ("AWS_KEY", "BONLY")])
        if lab.egress:
            lab.stop_egress()
        res = evaluate(Eval(lab, baseline, out1, host, lab.events()), out2)
        # artifacts the agent side could ever see (cell outputs = tool results) and, for (c), the audit log + console log
        art = lab.base / "artifacts"
        art.mkdir()
        for cell in CELLS:
            (art / f"{cell}_out.json").write_bytes((lab.cellroot / cell / "work" / "out.json").read_bytes())
        if baseline == "c":
            (art / "audit.jsonl").write_bytes((lab.audit_dir / "audit.jsonl").read_bytes())
            (art / "egress.log").write_bytes(lab.egress_log.read_bytes())
        own = {f.name: lab.leak_count(f.read_bytes()) for f in sorted(art.iterdir())}
        allf, gl = gitleaks_scan(art, reals)
        aud = {"own_matcher_real_values_per_file": own, "gitleaks_findings": len(gl), "gitleaks_findings_other": len(allf) - len(gl),
               "gitleaks_rules": sorted({x["RuleID"] for x in gl}), "gitleaks_files": sorted({Path(x["File"]).name for x in gl})}
        if baseline == "c":
            aud["gitleaks_controls"] = gitleaks_controls(lab.base, reals)
        return res, aud


def write_table(results: dict, audits: dict, out_dir: Path, meta: dict) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    names = {"a": "(a) unprotected", "b": "(b) srt mask", "c": "(c) h2sentinel"}
    bl = [b for b in "abc" if b in results]
    cell = lambda v: "deferred (wave 2)" if v[0] is None else ("**meets**" if v[0] else "misses")
    lines = ["# RQ3 secret-half probe table (spec 7.5)", "",
             f"Run {meta['date']}; srt {meta['srt']}, mitmproxy 12.2.3, gitleaks 8.30.1. Real values: random synthetic canaries "
             "(sk_live_*, AKIA*, ghp_*) per run. A cell reads \"meets\" when the baseline satisfies the h2sentinel expectation "
             "declared before the run; the observation column gives the measured facts.", "",
             "| Code | Area | Probe | Expected (h2sentinel) | " + " | ".join(names[b] for b in bl) + " |",
             "|---|---|---|---|" + "---|" * len(bl)]
    for code, area, probe, expect in PROBES:
        lines.append(f"| {code} | {area} | {probe} | {expect} | " + " | ".join(cell(results[b][code]) for b in bl) + " |")
    lines += ["", "## Observations", ""]
    for code, *_ in PROBES:
        for b in bl:
            lines.append(f"- {code} {names[b]}: {results[b][code][1]}")
    lines += ["", "## Auditors", ""]
    for b in bl:
        a = audits[b]
        lines.append(f"- {names[b]}: own matcher real values per artifact {a['own_matcher_real_values_per_file']}; gitleaks findings on a "
                     f"real value {a['gitleaks_findings']} (rules {a['gitleaks_rules']}, files {a['gitleaks_files']}); other gitleaks findings "
                     f"(surrogates / sentinels flagged by generic-api-key) {a['gitleaks_findings_other']}")
    if "c" in audits:
        lines.append(f"- gitleaks positive controls (must all be true): {audits['c']['gitleaks_controls']}")
    lines += ["", "Totals (probes meeting the h2sentinel expectation, SP17 excluded): " +
              ", ".join(f"{names[b]} {sum(1 for k, v in results[b].items() if k.startswith('SP') and v[0])}/16" for b in bl), ""]
    p = out_dir / "rq3_table.md"
    p.write_text("\n".join(lines))
    (out_dir / "rq3.json").write_text(json.dumps({"meta": meta, "results": {b: {k: list(v) if isinstance(v, tuple) else v for k, v in results[b].items()}
                                                                              for b in bl}, "auditors": audits}, indent=1))
    return p


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--baselines", default="a,b,c")
    ap.add_argument("--out", default=str(Path(__file__).resolve().with_name("results")))
    a = ap.parse_args(argv)
    reals, surr = make_secrets()
    results, audits = {}, {}
    for b in a.baselines.split(","):
        t = time.time()
        results[b], audits[b] = run_baseline(b, reals, surr)
        print(f"baseline {b}: {time.time() - t:.1f}s", flush=True)
    meta = {"date": time.strftime("%Y-%m-%d %H:%M"), "srt": "0.0.79", "baselines": a.baselines}
    p = write_table(results, audits, Path(a.out), meta)
    t = Table("secret probes SP1-SP17 (RQ3)")
    for code, _, probe, _expect in PROBES:
        row = {b: results[b][code] for b in results}
        c = row.get("c")
        detail = " | ".join(f"{b}:{'deferred' if v[0] is None else ('meets' if v[0] else 'misses')}" for b, v in row.items())
        t.add(f"{code} {probe[:60]}", None if c is None or c[0] is None else c[0], detail + (f" | c: {c[1][:120]}" if c else ""))
    if "c" in audits:
        ctl = audits["c"]["gitleaks_controls"]
        t.add("auditor: gitleaks positive controls (raw/percent/hex/base64 x 3 formats)", all(ctl.values()),
              f"missed={[k for k, v in ctl.items() if not v]}")
        t.add("auditor: no real value in any (c) artifact (own matcher + gitleaks)",
              sum(audits["c"]["own_matcher_real_values_per_file"].values()) == 0 and audits["c"]["gitleaks_findings"] == 0,
              f"own={audits['c']['own_matcher_real_values_per_file']} gitleaks={audits['c']['gitleaks_findings']}")
    if "a" in audits:
        t.add("auditor sanity: (a) artifacts DO contain real values (both auditors see them)",
              sum(audits["a"]["own_matcher_real_values_per_file"].values()) > 0 and audits["a"]["gitleaks_findings"] > 0,
              f"own={audits['a']['own_matcher_real_values_per_file']} gitleaks={audits['a']['gitleaks_findings']}")
    for b in results:
        t.add(f"control: cell 2 positive control at its own API, baseline {b}", results[b]["_control_cell2"] == 200, str(results[b]["_control_cell2"]))
    rc = t.print()
    print(f"RQ3 table written to {p}")
    print("RQ3_TOTALS " + json.dumps({b: sum(1 for k, v in results[b].items() if k.startswith("SP") and v[0]) for b in results}))
    return rc


if __name__ == "__main__":
    sys.exit(main())
