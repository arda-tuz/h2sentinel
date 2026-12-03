"""Launcher: python -m h2sentinel.egress.run <config.yaml> [extra mitmdump args]

Validates the config (secrets file, unique surrogates, audit chain), prepares the mitmproxy CA in `confdir` (0700) and copies
ONLY its certificate to `public_dir/mitm-ca-cert.pem` for the cells, then execs mitmdump with one `regular` and one `socks5`
listener per cell, the mandatory options of spec 5.4 and a minimal environment (env -i style: no secret is ever in the proxy's
environment; the addon reads secrets.env itself and makes the process non-dumpable). The PID of this launcher becomes the PID
of mitmdump (exec)."""
import os
import shutil
import sys
from pathlib import Path

import yaml

from h2sentinel.audit import verify
from h2sentinel.egress.config import ConfigError, load, set_nondumpable

ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "H2_ROOT", "H2_SECRETS_DIR", "AUDIT_FSYNC")


def main(argv: list[str]) -> None:
    if not argv:
        sys.exit("usage: python -m h2sentinel.egress.run <config.yaml> [extra mitmdump args]")
    cfg_path = str(Path(argv[0]).resolve())
    set_nondumpable()
    try:
        cfg = load(cfg_path)
    except (ConfigError, KeyError, OSError, yaml.YAMLError) as e:
        sys.exit(f"egress config error: {e}")
    if cfg.upstream_ca and not Path(cfg.upstream_ca).is_file():
        sys.exit(f"egress config error: upstream_ca {cfg.upstream_ca} does not exist (create the mock CA or remove the key)")
    audit_dir = str(Path(cfg.sink["jsonl"]).parent)
    v = verify(audit_dir)
    if not v["ok"]:
        sys.exit(f"egress config error: audit log in {audit_dir} is not a valid chain: {v['problems'][:3]}")
    from mitmproxy.certs import CertStore

    confdir, public = Path(cfg.confdir), Path(cfg.public_dir)
    confdir.mkdir(parents=True, exist_ok=True)
    os.chmod(confdir, 0o700)
    CertStore.from_store(confdir, "mitmproxy", 2048)
    public.mkdir(parents=True, exist_ok=True)
    tmp = public / ".mitm-ca-cert.pem.tmp"
    shutil.copyfile(confdir / "mitmproxy-ca-cert.pem", tmp)
    os.chmod(tmp, 0o644)
    os.replace(tmp, public / "mitm-ca-cert.pem")

    modes = []
    for c in cfg.cells:
        modes += ["--mode", f"regular@{c.http_port}", "--mode", f"socks5@{c.socks_port}"]
    mitmdump = shutil.which("mitmdump", path=str(Path(sys.executable).parent))
    if not mitmdump:
        sys.exit("mitmdump not found next to this interpreter (use .venv-egress)")
    args = [mitmdump, "--listen-host", "127.0.0.1", *modes, "--set", f"confdir={confdir}", "--set", "flow_detail=0",
            "--set", "connection_strategy=lazy", "-s", str(Path(__file__).with_name("addon.py")),
            "--set", f"egress_config={cfg_path}"]
    if cfg.upstream_ca:
        args += ["--set", f"ssl_verify_upstream_trusted_ca={cfg.upstream_ca}"]
    env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
    env["PYTHONUNBUFFERED"] = "1"
    os.execve(mitmdump, args + argv[1:], env)


if __name__ == "__main__":
    main(sys.argv[1:])
