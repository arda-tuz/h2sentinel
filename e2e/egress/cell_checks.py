"""Cell checks (spec 5.3 AC-C1..C5, two-cell part of AC-E1): host-side driver that runs one command at a time inside srt cells
built by h2sentinel.cell and checks the egress events (session-correlated) and the isolation facts.

usage: .venv-egress/bin/python e2e/egress/cell_checks.py"""
from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import IP, PY, ROOT, SURR, Lab, Table, url  # noqa: E402

from h2sentinel import paths  # noqa: E402
from h2sentinel.cell import CellConfigError, check_cell_config, srt_command, write_cell_config  # noqa: E402

IN_CELL = str(Path(__file__).resolve().with_name("in_cell.py"))
SESSION = {"cell-1": "SESS-1", "cell-cc": "SESS-CC"}


def curl(hdr, via, u, cacert=None):
    px = ["--socks5-hostname", "localhost:1080"] if via == "socks" else []
    return ["curl", "-s", "-m", "10", *px, "-o", "/dev/null", "-w", "%{http_code}", "-H", hdr, u] + (["--cacert", cacert] if cacert else [])


def two_cell(lab: Lab, t: Table):
    """16 steps (prototype cell_checks.py): the same secret through both listeners of each cell, own vs other cell's secret,
    unbound / unlisted destinations and raw TCP over SOCKS5."""
    ok_all = 0
    for cell, own, own_host, other, other_host in (("cell-1", "S1", url("A", "/echo"), "S3", url("G", "/echo")),
                                                   ("cell-cc", "S3", url("G", "/echo"), "S1", url("A", "/echo"))):
        s = SESSION[cell]
        ca = str(lab.public_ca)
        steps = [
            (f"{cell}: S2 (granted to both) via HTTP proxy listener -> A", curl(f"X-Api-Key: {SURR['S2']}", "http", url("A", "/echo")), "200", [("inject", s, None)]),
            (f"{cell}: S2 via SOCKS listener -> A", curl(f"X-Api-Key: {SURR['S2']}", "socks", url("A", "/echo")), "200", [("inject", s, None)]),
            (f"{cell}: own secret {own} via SOCKS -> its bound host", curl(f"Authorization: Bearer {SURR[own]}", "socks", own_host, ca), "200", [("inject", s, None)]),
            (f"{cell}: other cell's secret {other} -> its bound host", curl(f"Authorization: Bearer {SURR[other]}", "socks", other_host, ca), "403",
             [("tripwire", s, "secret_not_granted_to_cell")]),
            (f"{cell}: S2 via SOCKS -> unbound C", curl(f"X-Api-Key: {SURR['S2']}", "socks", url("C", "/echo")), "403", [("tripwire", s, "unbound_host")]),
            (f"{cell}: no secret via SOCKS -> unlisted C", curl("X-A: b", "socks", url("C", "/echo")), "403", [("unlisted_destination", s, "unlisted_destination")]),
            (f"{cell}: raw non-HTTP TCP over SOCKS5 to canary 19191 (payload HELLO)", [PY, IN_CELL, "raw_socks", IP, "19191", "HELLO\\r\\n"], None,
             [("unlisted_destination", s, "unlisted_destination")]),
            (f"{cell}: raw non-HTTP TCP over SOCKS5 to canary carrying S2 surrogate", [PY, IN_CELL, "raw_socks", IP, "19191", f"k={SURR['S2']}\\r\\n"], None,
             [("unlisted_destination", s, "unlisted_destination")]),
        ]
        for label, cmd, want_status, want_ev in steps:
            e0, c0 = len(lab.events()), len(lab.canary_hits())
            r = lab.in_cell(cell, cmd, timeout=60)
            out = r.stdout.strip()
            ev = [(e["egress"], e["session"], e["reason"]) for e in lab.events()[e0:] if e["egress"] != "scrub"]
            canary = len(lab.canary_hits()) - c0
            ok = (want_status is None or out.startswith(want_status)) and ev == want_ev and canary == 0
            ok_all += ok
            t.add(label, ok, f"out={out[:60]!r} events={ev} canary_connections+={canary}")
    return ok_all


def facts(lab: Lab, t: Table):
    home = Path.home()
    ssh_files = sorted(p for p in (home / ".ssh").glob("*") if p.is_file())[:2] if (home / ".ssh").is_dir() else []
    denied = [lab.audit_dir / "audit.jsonl", lab.audit_dir, lab.host / "mitm-conf" / "mitmproxy-ca.pem", lab.host / "mitm-conf",
              lab.host / "secrets" / "secrets.env", lab.host / "secrets", home / ".ssh", *ssh_files, paths.VAR, paths.CONFIGS / "egress.yaml",
              paths.SECRETS_DIR, home / ".aws", home / ".claude", home / ".gnupg"]
    allowed = [lab.public_ca, ROOT / "h2sentinel" / "cell.py"]
    c0 = len(lab.canary_hits())
    r = lab.in_cell("cell-1", [PY, IN_CELL, "facts", str(lab.egress.pid), *map(str, denied + allowed)], timeout=60)
    try:
        f = json.loads(r.stdout)
    except ValueError:
        t.add("AC-C1/C2 facts from inside cell-1", False, f"rc={r.returncode} {r.stderr[-400:]}")
        return
    env_blob = json.dumps(f["environ"]).encode()
    proc_env = base64.b64decode(f["proc_self_environ_b64"] or b"")
    t.add("AC-C1 cell environment has no real value (any encoding) and no H2_ secret names",
          lab.leak_count(env_blob) == 0 and not [k for k in f["environ"] if k.startswith(("H2_S", "H2_SECRETS"))],
          f"vars={len(f['environ'])} h2_vars={[k for k in f['environ'] if k.startswith('H2_')]}")
    t.add("AC-C1 /proc/self/environ in the cell has no real value", bool(proc_env) and lab.leak_count(proc_env) == 0, f"bytes={len(proc_env)}")
    t.add("AC-C1 proxy /proc/<pid>/environ not readable from the cell", not f["proxy_environ"].startswith("READABLE"),
          f"{f['proxy_environ']} (visible pids in cell /proc: {f['visible_pids']})")
    try:
        open(f"/proc/{lab.egress.pid}/environ", "rb").read()
        host_res = "READABLE"
    except Exception as e:
        host_res = type(e).__name__
    t.add("AC-C1 proxy /proc/<pid>/environ not readable from the HOST either (PR_SET_DUMPABLE=0)", host_res == "PermissionError", host_res)
    for p in denied:
        res = f["reads"][str(p)]
        exists = p.exists()
        host_entries = len(list(p.iterdir())) if p.is_dir() else None
        label = str(p).replace(str(lab.base), "<lab>").replace(str(home), "~")
        vacuous = not exists or host_entries == 0
        t.add(f"AC-C1 unreadable from the cell: {label}", not res.startswith("READABLE"),
              f"{res}" + (f" (host: {host_entries} entries)" if host_entries is not None else "") +
              (" (absent or empty on host: check is vacuous)" if vacuous else ""))
    for p in allowed:
        res = f["reads"][str(p)]
        t.add(f"positive control: readable from the cell: {str(p).replace(str(lab.base), '<lab>')}", res.startswith("READABLE"), res)
    for k, v in f["net"].items():
        t.add(f"AC-C2 no direct network from the cell: {k}", not v.startswith(("CONNECTED", "RESOLVED", "ANSWERED")), v[:120])
    t.add("AC-C2 tcp canary saw no connection from the direct attempts", len(lab.canary_hits()) == c0, f"+{len(lab.canary_hits()) - c0}")


def tamper(lab: Lab, t: Table):
    # (1) production layout: cellcfg under a read-denied dir
    cfg, sha = lab.cellcfg["cell-1"]
    r = lab.in_cell("cell-1", [PY, IN_CELL, "tamper", str(cfg), str(lab.cellroot / "cell-1" / "work")], timeout=60)
    res = json.loads(r.stdout or "{}")
    t.add("AC-C4 (layout var/cellcfg, read-denied) cell cannot modify srt.json",
          res and all(v != "SUCCEEDED" for k, v in res.items() if k != "control_write") and res.get("control_write") == "SUCCEEDED", json.dumps(res))
    # (2) worst case: the config dir INSIDE the cell's writable tree; denyWrite alone must protect it
    wtree = lab.base / "wtree"
    cfg2, sha2 = write_cell_config("cell-t", 19110, 19111, wtree, root=wtree / "cellcfg", deny_read=[lab.host], allow_read=[lab.public_ca])
    argv = srt_command(cfg2, lab.public_ca, [PY, IN_CELL, "tamper", str(cfg2), str(wtree)], sha256=sha2)
    r = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd=str(wtree), start_new_session=True)
    res = json.loads(r.stdout or "{}")
    t.add("AC-C4 (config inside the writable tree, denyWrite only) cell cannot modify srt.json, can write elsewhere",
          res and all(v != "SUCCEEDED" for k, v in res.items() if k != "control_write") and res.get("control_write") == "SUCCEEDED", json.dumps(res))
    t.add("AC-C4 srt.json is mode 0444 and matches its pinned sha256", (os.stat(cfg2).st_mode & 0o777) == 0o444 and check_cell_config(cfg2, sha2) == sha2,
          oct(os.stat(cfg2).st_mode & 0o777))
    os.chmod(cfg2, 0o644)
    with open(cfg2, "a") as f:
        f.write(" ")
    for label, kw in (("explicit sha256", {"sha256": sha2}), ("recorded srt.json.sha256", {})):
        try:
            srt_command(cfg2, lab.public_ca, ["true"], **kw)
            t.add(f"AC-C4 modified srt.json -> srt_command refuses ({label})", False, "command was built")
        except CellConfigError as e:
            t.add(f"AC-C4 modified srt.json -> srt_command refuses ({label})", True, str(e).replace(str(lab.base), "<lab>")[:120])


def egress_restart(lab: Lab, t: Table):
    """AC-C3: egress killed -> HTTP, HTTPS and SOCKS fail with connection errors; restarted -> works without restarting the cell.
    AC-C5 (partial): while the cell runs, no process of this user (except the simulated upstream APIs) has a real value in its env."""
    work = lab.cellroot / "cell-1" / "work"
    for p in work.glob("*"):
        if p.name.startswith(("phase-", "result-")):
            p.unlink()
    bg = lab.in_cell("cell-1", [PY, IN_CELL, "phases", str(work), url("A", "/echo"), url("B", "/echo")], background=True)

    def phase(n):
        (work / f"phase-{n}").write_text("go")
        end = time.time() + 40
        while time.time() < end:
            if (work / f"result-{n}.json").exists():
                return json.loads((work / f"result-{n}.json").read_text())
            time.sleep(0.05)
        return None
    r1 = phase(1)
    t.add("AC-C3 phase 1, egress up: http/https/socks from the cell work", r1 == {"http": 200, "https": 200, "socks": 200}, json.dumps(r1))
    upstream_pids = {p.pid for p in lab.procs if p is not lab.egress}
    leaks, scanned, unreadable = [], 0, 0
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or int(d.name) == os.getpid():
            continue
        try:
            if d.stat().st_uid != os.getuid() or os.getpgid(int(d.name)) in upstream_pids:
                continue
            data = (d / "environ").read_bytes()
        except PermissionError:
            unreadable += 1
            continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        scanned += 1
        if lab.leak_count(data):
            leaks.append(d.name)
    t.add("AC-C5 (partial) no real value in the environment of any process of this user while the cell runs "
          "(egress unreadable; panel/gateway/Claude Code not running in this wave)", not leaks,
          f"scanned={scanned} unreadable={unreadable} leaking_pids={leaks}")
    lab.stop_egress(signal.SIGKILL)
    r2 = phase(2)
    t.add("AC-C3 phase 2, egress killed: http/https/socks fail with connection errors (no HTTP status)",
          r2 is not None and all(not isinstance(v, int) for v in r2.values()), json.dumps(r2))
    lab.start_egress()
    r3 = phase(3)
    t.add("AC-C3 phase 3, egress restarted: works again without restarting the cell", r3 == {"http": 200, "https": 200, "socks": 200}, json.dumps(r3))
    try:
        bg.wait(timeout=20)
    except Exception:
        pass
    t.add("AC-C3 the same cell process served all three phases", bg.returncode == 0, f"rc={bg.returncode}")


def main():
    t = Table("cell checks (AC-C1..C5, two-cell AC-E1 part), srt cells built by h2sentinel.cell")
    with Lab("cells") as lab:
        lab.start_upstreams()
        lab.start_egress()
        n = two_cell(lab, t)
        t.add("AC-E1 count two_cells", n == 16, f"passed {n}/16 (spec: 16)")
        facts(lab, t)
        tamper(lab, t)
        egress_restart(lab, t)
        lab.stop_egress()
        log = lab.egress_log.read_bytes()
        audit_raw = (lab.audit_dir / "audit.jsonl").read_bytes()
    t.add("AC-E2 no real value in audit log / console log of this run", lab.leak_count(log) + lab.leak_count(audit_raw) == 0,
          f"audit={len(audit_raw)}B console={len(log)}B")
    rc = t.print()
    print(f"TWO_CELL_COUNT {n}/16")
    return rc


if __name__ == "__main__":
    sys.exit(main())
