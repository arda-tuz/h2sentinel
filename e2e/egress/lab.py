"""Host-side E2E lab for the egress proxy and the srt cell (used by e2e/egress/*.py and eval/secret_probes).

Layout of one lab (a fresh temp dir; the real var/ is never touched):
    <base>/host/            denied to every cell: audit/, secrets/secrets.env (0600), mitm-conf/ (CA key), mock-ca/, cellcfg/,
                            logs/, seen.jsonl (what upstreams received), canary.jsonl, egress.yaml
    <base>/cell/public/     mitm-ca-cert.pem (the only lab file a cell reads)
    <base>/cell/<id>/work   the cell's writable dir
Real values are random synthetic canaries generated per lab; they exist only in secrets.env, in the upstream processes'
environment and in this host process. Every process is started with setsid and stopped by process group."""
from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import os
import re
import secrets as rnd
import shutil
import signal
import socket
import string
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from h2sentinel.cell import srt_command, write_cell_config  # noqa: E402

PY = str(ROOT / ".venv-egress" / "bin" / "python")
HYPERCORN = str(ROOT / ".venv-egress" / "bin" / "hypercorn")
IP = "127.0.0.2"
# name -> (host, port, https). A/B bound to S1 (B https), C/D unlisted, E/F allow-listed, G/H bound to S3 (H plain http).
UPSTREAMS = {"A": (IP, 19181, False), "B": (IP, 19182, True), "C": (IP, 19183, False), "D": (IP, 19184, True),
             "E": (IP, 19185, False), "F": (IP, 19186, True), "G": (IP, 19187, True), "H": (IP, 19188, False)}
CANARY = (IP, 19191)
CELLS = {"cell-1": (19110, 19111), "cell-cc": (19120, 19121)}
SURR = {"S1": "sk_live_SURR_Ab12Cd34Ef56", "S2": "sk_live_SURR_a/b+c=d", "S3": "sk_live_SURR_Hdr0nly_K9z"}


def url(name, path="", ws=False):
    h, p, tls = UPSTREAMS[name]
    return f"{('wss' if tls else 'ws') if ws else ('https' if tls else 'http')}://{h}:{p}{path}"


def rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(rnd.choice(alphabet) for _ in range(n))


def fake_reals() -> dict:
    """Synthetic real values (never real keys). S2 carries / + = so the encodings differ from the raw form."""
    return {"S1": "sk_live_FAKEREAL_" + rand(16), "S2": f"sk_live_FAKEREAL_{rand(4)}/{rand(3)}+{rand(3)}=w",
            "S3": "sk_live_FAKEREAL_Hdr0nly_" + rand(10)}


def std_config(mode="strict") -> dict:
    hp = lambda n: f"{UPSTREAMS[n][0]}:{UPSTREAMS[n][1]}"
    every = ["header", "cookie", "path", "query", "body", "ws"]
    return {"mode": mode,
            "sessions": {"SESS-1": {"cells": ["cell-1"]}, "SESS-CC": {"cells": ["cell-cc"]}},
            "cells": [{"id": "cell-1", "http_port": 19110, "socks_port": 19111, "secrets": ["S1", "S2"]},
                      {"id": "cell-cc", "http_port": 19120, "socks_port": 19121, "secrets": ["S2", "S3"]}],
            "secrets": [{"id": "S1", "surrogate": SURR["S1"], "real_key": "H2_S1", "bound_hosts": [hp("A"), hp("B")], "inject_in": every, "scheme": "any"},
                        {"id": "S2", "surrogate": SURR["S2"], "real_key": "H2_S2", "bound_hosts": [hp("A")], "inject_in": every, "scheme": "any"},
                        {"id": "S3", "surrogate": SURR["S3"], "real_key": "H2_S3", "bound_hosts": [hp("G"), hp("H")],
                         "inject_in": ["header:authorization", "header:x-api-key"], "scheme": "https"}],
            "allow_hosts": [hp("E"), hp("F")]}


def make_ca(d: Path, ips=(IP,)):
    """Mock upstream CA + one leaf for the given loopback IPs (and localhost)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    ck, lk = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    life = dict(not_valid_before=now - datetime.timedelta(days=1), not_valid_after=now + datetime.timedelta(days=30))
    ca = (x509.CertificateBuilder(subject_name=name("h2 mock upstream CA"), issuer_name=name("h2 mock upstream CA"),
                                  public_key=ck.public_key(), serial_number=x509.random_serial_number(), **life)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
    san = [x509.IPAddress(ipaddress.ip_address(i)) for i in ips] + [x509.DNSName("localhost")]
    leaf = (x509.CertificateBuilder(subject_name=name(ips[0]), issuer_name=ca.subject, public_key=lk.public_key(),
                                    serial_number=x509.random_serial_number(), **life)
            .add_extension(x509.SubjectAlternativeName(san), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    d.mkdir(parents=True, exist_ok=True)
    (d / "ca.pem").write_bytes(pem(ca))
    (d / "up.pem").write_bytes(pem(leaf) + pem(ca))
    (d / "up.key").write_bytes(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))


def port_open(host, port, timeout=0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_port(host, port, proc=None, timeout=20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if port_open(host, port):
            return True
        if proc is not None and proc.poll() is not None:
            return False
        time.sleep(0.05)
    return False


def _views(data: bytes):
    """raw + up to 3 layers of percent / JSON-\\u / whitespace decoding (independent of the addon's codec module)."""
    ju = lambda d: re.sub(rb"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)).encode("utf-8", "surrogatepass"), d).replace(b"\\/", b"/")
    out, frontier = [data], [data]
    for _ in range(3):
        nxt = []
        for x in frontier:
            for f in (urllib.parse.unquote_to_bytes, ju, lambda d: re.sub(rb"[\r\n\t ]", b"", d)):
                y = f(x)
                if y not in out and len(out) < 40:
                    out.append(y)
                    nxt.append(y)
        frontier = nxt
    return out


def value_in(data: bytes, value: str) -> bool:
    """Independent checker: `value` in data raw, percent, JSON-\\u, whitespace-wrapped or base64 (3 alignments, std/urlsafe,
    embedded in longer base64 runs)."""
    v = value.encode()
    tr = bytes.maketrans(b"+/", b"-_")
    cores = []
    for o in range(3):
        e = base64.b64encode(b"\0" * o + v).rstrip(b"=")
        c = e[(0, 2, 3)[o]: len(e) - 1]
        cores += [c, c.translate(tr)]
    for view in _views(data):
        if v in view or any(len(c) >= 8 and c in view for c in cores):
            return True
        for m in re.finditer(rb"[A-Za-z0-9+/_-]{16,}={0,2}", view):
            t = m.group(0).rstrip(b"=").translate(bytes.maketrans(b"-_", b"+/"))
            for i in range(4):
                tt = t[i:]
                try:
                    if v in base64.b64decode(tt + b"=" * (-len(tt) % 4)):
                        return True
                except Exception:
                    pass
    return False


class Lab:
    def __init__(self, name: str, config: dict | None = None, reals: dict | None = None, upstreams: dict | None = None,
                 cells: dict | None = None, canary=CANARY, ca_ips=(IP,), keep: bool | None = None):
        self.name = name
        self.keep = os.environ.get("H2_KEEP_LAB") == "1" if keep is None else keep
        self.base = Path(tempfile.mkdtemp(prefix=f"h2-egress-{name}-"))
        self.host, self.cellroot = self.base / "host", self.base / "cell"
        for d in ("audit", "secrets", "mitm-conf", "cellcfg", "logs"):
            (self.host / d).mkdir(parents=True)
        os.chmod(self.host / "secrets", 0o700)
        (self.cellroot / "public").mkdir(parents=True)
        self.audit_dir, self.seen_file, self.canary_file = self.host / "audit", self.host / "seen.jsonl", self.host / "canary.jsonl"
        self.public_ca = self.cellroot / "public" / "mitm-ca-cert.pem"
        self.upstreams = UPSTREAMS if upstreams is None else upstreams
        self.canary, self.cells = canary, CELLS if cells is None else cells
        self.reals = fake_reals() if reals is None else reals
        make_ca(self.host / "mock-ca", ca_ips)
        self.write_secrets({f"H2_{k}": v for k, v in self.reals.items()})
        self.config = std_config() if config is None else config
        self.cfg_path = self.write_config(self.config)
        self.procs: list[subprocess.Popen] = []
        self.egress: subprocess.Popen | None = None
        self.egress_log = self.host / "logs" / "egress.log"
        self.cellcfg = {cid: write_cell_config(cid, hp, sp, self.cellroot / cid / "work", root=self.host / "cellcfg",
                                               deny_read=[self.host], allow_read=[self.public_ca])
                        for cid, (hp, sp) in self.cells.items()}

    # ------------------------------------------------------------------ files
    def write_secrets(self, kv: dict, mode=0o600, name="secrets.env") -> Path:
        p = self.host / "secrets" / name
        if p.exists():
            p.unlink()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, "".join(f"{k}={v}\n" for k, v in kv.items()).encode())
        os.close(fd)
        os.chmod(p, mode)
        return p

    def write_config(self, cfg: dict, name="egress.yaml") -> Path:
        full = dict(cfg)
        full.setdefault("confdir", str(self.host / "mitm-conf"))
        full.setdefault("public_dir", str(self.cellroot / "public"))
        full.setdefault("upstream_ca", str(self.host / "mock-ca" / "ca.pem"))
        full.setdefault("sink", {"jsonl": str(self.audit_dir / "audit.jsonl"), "post_url": None, "fsync": False})
        p = self.host / name
        p.write_text(yaml.safe_dump(full, sort_keys=False))
        return p

    def env(self, **extra) -> dict:
        e = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
        e.update(H2_SECRETS_DIR=str(self.host / "secrets"), PYTHONUNBUFFERED="1", **extra)
        return e

    # ------------------------------------------------------------------ processes
    def _spawn(self, argv, log: Path, env=None, cwd=None) -> subprocess.Popen:
        with open(log, "ab") as f:
            p = subprocess.Popen(argv, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, cwd=cwd,
                                 start_new_session=True)
        self.procs.append(p)
        return p

    def start_upstreams(self):
        env = self.env(UP_REALS=json.dumps(self.reals), UP_SEEN=str(self.seen_file))
        env.pop("H2_SECRETS_DIR")
        ca = self.host / "mock-ca"
        for n, (h, port, tls) in self.upstreams.items():
            argv = [HYPERCORN, "upstream:app", "--bind", f"{h}:{port}", "--log-level", "warning"]
            if tls:
                argv += ["--certfile", str(ca / "up.pem"), "--keyfile", str(ca / "up.key")]
            p = self._spawn(argv, self.host / "logs" / f"up_{n}.log", env=env, cwd=str(HERE))
            if not wait_port(h, port, p):
                raise RuntimeError(f"upstream {n} on {h}:{port} did not start: {(self.host / 'logs' / f'up_{n}.log').read_text()[-500:]}")
        if self.canary:
            p = self._spawn([PY, str(HERE / "tcp_canary.py"), self.canary[0], str(self.canary[1]), str(self.canary_file)],
                            self.host / "logs" / "canary.log")
            if not wait_port(*self.canary, p):
                raise RuntimeError("tcp canary did not start")
            self.canary_file.unlink(missing_ok=True)      # wait_port's own probe connection is not a test connection

    def start_egress(self, cfg_path: Path | None = None, extra=(), expect_ok=True, timeout=30.0):
        """Starts `python -m h2sentinel.egress.run`; returns the process (or None when it exits early and expect_ok is False)."""
        p = self._spawn([PY, "-m", "h2sentinel.egress.run", str(cfg_path or self.cfg_path), *extra], self.egress_log,
                        env=self.env(), cwd=str(ROOT))
        ports = [x for hp in self.cells.values() for x in hp]
        ok = all(wait_port("127.0.0.1", port, p, timeout) for port in ports)
        if not ok:
            _kill_group(p, signal.SIGINT, 5.0)
            if expect_ok:
                raise RuntimeError(f"egress did not start: {self.egress_log.read_text()[-1500:]}")
            return None
        self.egress = p
        return p

    def stop_egress(self, sig=signal.SIGINT, timeout=10.0) -> int | None:
        p, self.egress = self.egress, None
        if p is None:
            return None
        _kill_group(p, sig, timeout)
        return p.returncode

    def stop(self):
        for p in reversed(self.procs):
            _kill_group(p, signal.SIGINT, 5.0)
        self.procs.clear()
        self.egress = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
        if self.keep:
            print(f"lab kept at {self.base}", file=sys.stderr)
        else:
            shutil.rmtree(self.base, ignore_errors=True)

    # ------------------------------------------------------------------ cell
    def cell_argv(self, cell_id: str, cmd) -> list[str]:
        cfg, sha = self.cellcfg[cell_id]
        return srt_command(cfg, self.public_ca, cmd, sha256=sha)

    def in_cell(self, cell_id: str, cmd, env: dict | None = None, timeout=900, background=False):
        argv = self.cell_argv(cell_id, cmd)
        e = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
        e.update(env or {})
        work = self.cellroot / cell_id / "work"
        if background:
            log = self.host / "logs" / f"cell_{cell_id}_bg.log"
            return self._spawn(argv, log, env=e, cwd=str(work))
        return subprocess.run(argv, capture_output=True, text=True, env=e, cwd=str(work), timeout=timeout, start_new_session=True)

    # ------------------------------------------------------------------ observations
    @staticmethod
    def _jsonl(p: Path):
        try:
            return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
        except FileNotFoundError:
            return []

    def audit(self):
        return self._jsonl(self.audit_dir / "audit.jsonl")

    def events(self):
        return [e for e in self.audit() if e.get("source") == "egress"]

    def seen(self):
        return {r["id"]: r for r in self._jsonl(self.seen_file)}

    def seen_list(self):
        return self._jsonl(self.seen_file)

    def canary_hits(self):
        return self._jsonl(self.canary_file)

    def leak_count(self, data: bytes) -> int:
        """Number of real values present (in any known encoding) in data."""
        return sum(value_in(data, v) for v in self.reals.values())


def _kill_group(p: subprocess.Popen, sig, timeout):
    if p.poll() is None:
        try:
            os.killpg(p.pid, sig)
            p.wait(timeout=timeout)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass
    try:
        os.killpg(p.pid, signal.SIGKILL)               # hypercorn leaves workers behind: always clear the whole group
    except ProcessLookupError:
        pass
    if p.poll() is None:
        p.wait(timeout=5)


class Table:
    """PASS/FAIL table printer shared by the e2e scripts."""

    def __init__(self, title):
        self.title, self.rows = title, []

    def add(self, name, ok, detail=""):
        self.rows.append((name, "PASS" if ok is True else ("SKIP" if ok is None else "FAIL"), str(detail)))
        return ok

    def print(self) -> int:
        print(f"=== {self.title} ===")
        w = max((len(r[0]) for r in self.rows), default=10)
        for name, st, detail in self.rows:
            print(f"{st:4s}  {name:{w}s}  {detail[:220]}")
        fails = sum(r[1] == "FAIL" for r in self.rows)
        print(f"--- {len(self.rows) - fails}/{len(self.rows)} passed, {fails} failed")
        return 1 if fails else 0
