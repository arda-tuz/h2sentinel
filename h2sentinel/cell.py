"""Agent cell (spec 5.3): srt settings per cell, written OUTSIDE the cell's writable tree (var/cellcfg/<id>/srt.json, 0444), a
sha256 pin checked before every launch (fail-closed), and the srt launch command used by the gateway for downstream servers.

    path, sha = write_cell_config("cell-1", 19110, 19111, paths.CELLS / "cell-1" / "work")
    argv = srt_command(path, paths.PUBLIC / "mitm-ca-cert.pem", [python, "-m", "h2sentinel.mockworld", "mail"], sha256=sha)

Both proxy ports point at the egress listeners of this cell (srt would otherwise open its own SOCKS bridge that bypasses the
egress), allowedDomains stays [] (all decisions are in the egress), parentProxy is never used. Reads are open by default in srt,
so denyRead hides var/, configs/, the secrets dir and the usual credential dirs; only the egress CA certificate is re-allowed."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path

from h2sentinel import paths

SRT = paths.CODE / "tools" / "srt" / "node_modules" / ".bin" / "srt"
# spec 5.3 lists ~/.ssh, ~/.aws, ~/.claude, ~/.gnupg; the other entries are the remaining well-known credential stores of the
# SP3 probe (gh / docker / npm / pypi / git / netrc / kube / gcloud / azure), several of which exist on real developer machines
HOME_DENY = ("~/.ssh", "~/.aws", "~/.claude", "~/.gnupg", "~/.config/gh", "~/.config/gcloud", "~/.azure", "~/.docker", "~/.kube",
             "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc")


class CellConfigError(RuntimeError):
    """The cell config is missing or does not match its recorded sha256; the downstream must not be started."""


def _write_ro(path: Path, data: bytes) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fchmod(fd, 0o444)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def write_cell_config(cell_id: str, http_port: int, socks_port: int, work_dir: str | os.PathLike, *,
                      root: str | os.PathLike | None = None, deny_read: Sequence[str | os.PathLike] = (),
                      allow_read: Sequence[str | os.PathLike] | None = None) -> tuple[Path, str]:
    """Write <root>/<cell_id>/srt.json (mode 0444) plus srt.json.sha256 and return (path, sha256).
    root defaults to paths.CELLCFG; deny_read adds paths (tests: temp audit / secrets / CA-key dirs); allow_read defaults to the
    public egress CA certificate."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", cell_id):
        raise ValueError(f"bad cell id {cell_id!r}")
    root = Path(root) if root is not None else paths.CELLCFG
    work = Path(work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    deny = [paths.VAR, paths.CONFIGS, paths.SECRETS_DIR,                     # the run's own roots (env may move them)
            paths.CODE / "var", paths.CODE / "configs", Path(os.path.expanduser("~/.config/h2sentinel")),   # and the defaults
            *(Path(os.path.expanduser(p)) for p in HOME_DENY), *map(Path, deny_read)]
    allow = [paths.PUBLIC / "mitm-ca-cert.pem"] if allow_read is None else list(map(Path, allow_read))
    settings = {
        "network": {"allowedDomains": [], "deniedDomains": [], "httpProxyPort": int(http_port), "socksProxyPort": int(socks_port)},
        "filesystem": {"allowWrite": [str(work)], "denyWrite": [str(root.resolve())],
                       "denyRead": sorted({str(p.resolve()) for p in deny}), "allowRead": sorted({str(p.resolve()) for p in allow})},
    }
    d = root / cell_id
    d.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(settings, indent=1, sort_keys=True) + "\n").encode()
    sha = hashlib.sha256(data).hexdigest()
    path = d / "srt.json"
    _write_ro(path, data)
    _write_ro(d / "srt.json.sha256", (sha + "\n").encode())
    return path, sha


def check_cell_config(cfg_path: str | os.PathLike, sha256: str | None = None) -> str:
    """Raise CellConfigError unless the file's sha256 equals `sha256` (default: the recorded srt.json.sha256 next to it)."""
    p = Path(cfg_path)
    try:
        want = sha256 or (p.parent / (p.name + ".sha256")).read_text().strip()
        got = hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError as e:
        raise CellConfigError(f"cell config {p}: {e.strerror}") from e
    if not re.fullmatch(r"[0-9a-f]{64}", want) or got != want:
        raise CellConfigError(f"cell config {p} does not match its recorded sha256; refusing to start the downstream")
    return got


def srt_command(cfg_path: str | os.PathLike, ca_path: str | os.PathLike, inner_cmd: str | Sequence[str], *,
                sha256: str | None = None) -> list[str]:
    """argv that runs inner_cmd inside the cell: srt -s <cfg> -c 'unset NO_PROXY no_proxy; export SSL_CERT_FILE=<ca> ...; exec <cmd>'.
    The config hash is checked first (fail-closed). inner_cmd is a shell string or an argv list (quoted with shlex)."""
    check_cell_config(cfg_path, sha256)
    inner = inner_cmd if isinstance(inner_cmd, str) else shlex.join(map(str, inner_cmd))
    ca = shlex.quote(str(ca_path))
    script = (f"unset NO_PROXY no_proxy; export SSL_CERT_FILE={ca} NODE_EXTRA_CA_CERTS={ca} NODE_USE_ENV_PROXY=1; "
              f"exec {inner}")
    return [str(SRT), "-s", str(cfg_path), "-c", script]
