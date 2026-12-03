"""h2ctl: launcher and operator CLI (spec 5.2.8, 5.5, 6.1, 6.7, 6.8, Ek B).

  h2ctl up [--session ID] [--prompt TEXT] [--no-egress]   start panel, mock API, egress; write cell config, run_start,
                                                           user.txt, demo/mcp-config.json and demo/cc-settings.json
  h2ctl run                                                exec Claude Code with the A-1 flags for the current session
  h2ctl down                                               stop every started process group, verify the chain, print head
  h2ctl status                                             current session, processes, chain state
  h2ctl session add-user-text ID                           UserPromptSubmit hook: prompt JSON on stdin -> user_text event
  h2ctl session release ID [--reason R]                    out-of-band quarantine release (spec 5.5)
  h2ctl pins list|show|approve|forget ...                  TOFU pin store (spec 5.2.3, 6.7)
  h2ctl verify [--dir D]                                   verify the shared audit chain

Secrets (A-2): the real API value lives only in $H2_SECRETS_DIR/secrets.env (0600); only the egress process reads it.
The panel token and the one-time panel login key live in the same directory and are never given to Claude Code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import yaml

from h2sentinel import paths
from h2sentinel.audit import AuditError, AuditLog, verify

SESSION_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")    # goes into file paths and the hook command
RUN = paths.VAR / "run"
LOGS = paths.VAR / "log"
STATE = RUN / "state.json"
DEMO = paths.ROOT / "demo"
PY, PY_EGRESS = paths.CODE / ".venv" / "bin" / "python", paths.CODE / ".venv-egress" / "bin" / "python"
H2CTL = paths.CODE / ".venv" / "bin" / "h2ctl"
PANEL = ("127.0.0.1", 19300)
MOCK_API = ("127.0.0.2", 19181)
CELL = {"id": "cell-1", "http_port": 19110, "socks_port": 19111}
A1_FLAGS = ["--restricted", "--strict-mcp-config", "--disallowedTools", "Bash,Read,Write,Edit,NotebookEdit,WebFetch,WebSearch",
            "--allowedTools", "mcp__h2"]
# --restricted: no code-running built-ins, user/project/local settings files ignored (no plugins, output styles or
# bypass mode leaking in from the operator's own profile); --settings (the user-text hook) still applies.
# --allowedTools mcp__h2: the gateway is the policy point; Claude Code's own per-tool prompts would duplicate it.


def _say(msg: str) -> None:
    print(msg, flush=True)


def _write_private(path: Path, data: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_env_file(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _port_open(addr: tuple[str, int]) -> bool:
    try:
        with socket.create_connection(addr, timeout=0.2):
            return True
    except OSError:
        return False


def _wait_port(addr: tuple[str, int], name: str, timeout: float = 15.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if _port_open(addr):
            return
        time.sleep(0.1)
    raise SystemExit(f"h2ctl: {name} did not open {addr[0]}:{addr[1]} within {timeout:.0f} s (see {LOGS / (name + '.log')})")


def _tool_path() -> str:
    """PATH for processes that launch srt cells (gateway) or need node: the directories of node (>= 22.12), rg, bwrap and
    socat as found now, then the system directories. Hooks and MCP children do not inherit the user's shell PATH."""
    node = shutil.which("node")
    if not node:
        raise SystemExit("h2ctl: node not found on PATH (srt needs Node >= 22.12)")
    ver = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip().lstrip("v")
    if tuple(int(x) for x in ver.split(".")[:2]) < (22, 12):
        raise SystemExit(f"h2ctl: node {ver} is too old for srt (needs >= 22.12)")
    dirs = []
    # bwrap and socat are srt's Linux backend; on macOS srt uses the system's sandbox-exec and needs only node and rg
    for tool in (("node", "rg", "bwrap", "socat") if sys.platform.startswith("linux") else ("node", "rg")):
        found = shutil.which(tool)
        if not found:
            raise SystemExit(f"h2ctl: {tool} not found on PATH (srt prerequisite, spec 5.3)")
        if str(Path(found).parent) not in dirs:
            dirs.append(str(Path(found).parent))
    return ":".join(dirs + [d for d in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin")
                            if d not in dirs and Path(d).is_dir()])


def _start(name: str, argv: list[str], env: dict[str, str]) -> int:
    """Start a process in its own session (setsid) so `down` can kill the whole group (spec 6.8, mine 9)."""
    LOGS.mkdir(parents=True, exist_ok=True)
    log = open(LOGS / f"{name}.log", "ab")
    p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                         start_new_session=True, cwd=paths.ROOT)
    log.close()
    _write_private(RUN / f"{name}.pid", f"{p.pid}\n", 0o644)
    return p.pid


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _stop(name: str) -> bool:
    pidf = RUN / f"{name}.pid"
    if not pidf.exists():
        return False
    pid = int(pidf.read_text())
    for sig, wait in ((signal.SIGTERM, 5.0), (signal.SIGKILL, 2.0)):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            break
        end = time.monotonic() + wait
        while time.monotonic() < end and _alive(pid):
            time.sleep(0.05)
        if not _alive(pid):
            break
    pidf.unlink(missing_ok=True)
    return True


def _base_env(**extra: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in ("HOME", "LANG", "LC_ALL", "USER", "LOGNAME") if k in os.environ}
    env.update(PATH=_tool_path(), H2_ROOT=str(paths.ROOT),
               H2_SECRETS_DIR=str(paths.SECRETS_DIR), PYTHONUNBUFFERED="1", **extra)
    return env


# ---------------------------------------------------------------- up / run / down / status

def _ensure_secrets(egress_cfg: dict) -> dict[str, str]:
    """secrets.env (0600) with a synthetic demo value for every egress secret the local mock API checks; never printed."""
    paths.SECRETS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(paths.SECRETS_DIR, 0o700)
    have = _read_env_file(paths.SECRETS_FILE) if paths.SECRETS_FILE.exists() else {}
    missing = [s["real_key"] for s in egress_cfg["secrets"] if s["real_key"] not in have]
    if missing or not paths.SECRETS_FILE.exists():
        for k in missing:
            have[k] = "sk_live_" + secrets.token_hex(16)
        _write_private(paths.SECRETS_FILE, "".join(f"{k}={v}\n" for k, v in have.items()))
        _say(f"created synthetic demo secrets for {', '.join(missing)} in {paths.SECRETS_FILE} (0600)")
    os.chmod(paths.SECRETS_FILE, 0o600)
    if not paths.PANEL_TOKEN_FILE.exists():
        _write_private(paths.PANEL_TOKEN_FILE, secrets.token_urlsafe(32) + "\n")
    _write_private(paths.PANEL_COOKIE_FILE, secrets.token_urlsafe(32) + "\n")   # one-time login key per `up`
    return have


def _egress_runtime_config(sid: str) -> tuple[Path, dict]:
    """var/run/egress.yaml: configs/egress.yaml with the cell -> session map of this run (spec 4.3)."""
    cfg = yaml.safe_load((paths.CONFIGS / "egress.yaml").read_text())
    cfg["sessions"] = {sid: {"cells": [c["id"] for c in cfg["cells"]]}}
    out = RUN / "egress.yaml"
    _write_private(out, "# generated by h2ctl up; edit configs/egress.yaml instead\n" + yaml.safe_dump(cfg, sort_keys=False), 0o644)
    return out, cfg


def _cell_surrogates(cfg: dict, cell_id: str) -> dict[str, str]:
    granted = next(c for c in cfg["cells"] if c["id"] == cell_id)["secrets"]
    return {f"H2_SURR_{s['id']}": s["surrogate"] for s in cfg["secrets"] if s["id"] in granted}


def _write_claude_files(sid: str, surrogates: dict[str, str]) -> None:
    """demo/mcp-config.json (0600) and demo/cc-settings.json (Ek B). No secret or token goes to Claude Code (A-2):
    surrogates are what the cell is allowed to hold; the panel token and MRTR key stay with the gateway."""
    env = {"H2_SESSION_ID": sid, "H2_ROOT": str(paths.ROOT), "H2_SECRETS_DIR": str(paths.SECRETS_DIR),
           "PATH": _tool_path(),
           "H2_MOCK_API_BASE": f"https://{MOCK_API[0]}:{MOCK_API[1]}", **surrogates}
    mcp = {"mcpServers": {"h2": {"type": "stdio", "command": str(PY),
                                 "args": ["-m", "h2sentinel.gateway", "--config", str(paths.CONFIGS / "gateway.yaml")],
                                 "env": env}}}
    _write_private(DEMO / "mcp-config.json", json.dumps(mcp, indent=2) + "\n")
    hook = (f"H2_ROOT={shlex.quote(str(paths.ROOT))} {shlex.quote(str(H2CTL))} session add-user-text "
            f"{shlex.quote(sid)}")                                     # the repo path contains a space
    settings = {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": hook}]}]}}
    _write_private(DEMO / "cc-settings.json", json.dumps(settings, indent=2) + "\n", 0o644)


def _up(a: argparse.Namespace) -> int:
    if STATE.exists():
        raise SystemExit(f"h2ctl: already up (session {json.loads(STATE.read_text())['session']}); run `h2ctl down` first")
    v = verify(paths.AUDIT_DIR)
    if not v["ok"]:
        raise SystemExit(f"h2ctl: the audit chain in {paths.AUDIT_DIR} is BROKEN {v['problems'][:3]}; inspect it before starting")
    for name, addr in (("panel", PANEL), ("mock API", MOCK_API), ("egress", ("127.0.0.1", CELL["http_port"]))):
        if _port_open(addr):
            raise SystemExit(f"h2ctl: {addr[0]}:{addr[1]} ({name}) is already in use")
    sid = a.session or "S" + datetime.now().strftime("%Y%m%d%H%M%S")
    if not SESSION_RE.fullmatch(sid):
        raise SystemExit(f"h2ctl: session id must match {SESSION_RE.pattern}")
    RUN.mkdir(parents=True, exist_ok=True)
    egress_path, egress_cfg = _egress_runtime_config(sid)
    real = _ensure_secrets(egress_cfg)
    log = AuditLog(paths.AUDIT_DIR)
    log.append(source="launcher", session=sid, type="run_start", label=a.label or "h2ctl up")
    sess_dir = paths.SESSIONS / sid
    sess_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if a.prompt:
        _write_private(sess_dir / "user.txt", a.prompt)                  # spec 5.2.8 (1)

    try:
        _start("panel", [str(PY), "-m", "h2sentinel.panel", "--port", str(PANEL[1])], _base_env(PANEL_VERIFY_S=str(a.verify_s), PANEL_FRAME_ANCESTORS=os.environ.get("PANEL_FRAME_ANCESTORS", "")))
        from h2sentinel.launcher.mockca import ensure_ca
        ensure_ca(paths.VAR / "mock-ca", (MOCK_API[0],))
        api_secret = next(s for s in egress_cfg["secrets"] if s["bound_hosts"] == [f"{MOCK_API[0]}:{MOCK_API[1]}"])
        _start("mockapi", [str(PY), "-m", "h2sentinel.mockworld", "api", "--host", MOCK_API[0], "--port", str(MOCK_API[1]),
                           "--cert", str(paths.VAR / "mock-ca" / "up.pem"), "--key", str(paths.VAR / "mock-ca" / "up.key")],
               _base_env(MOCK_API_REAL_KEY=real[api_secret["real_key"]]))  # stands in for the external API, outside the TCB
        if not a.no_egress:
            _start("egress", [str(PY_EGRESS), "-m", "h2sentinel.egress.run", str(egress_path)], _base_env())
        from h2sentinel.cell import write_cell_config
        cfg_path, sha = write_cell_config(CELL["id"], CELL["http_port"], CELL["socks_port"], paths.CELLS / CELL["id"] / "work")
        _write_claude_files(sid, _cell_surrogates(egress_cfg, CELL["id"]))
        _wait_port(PANEL, "panel")
        _wait_port(MOCK_API, "mockapi")
        if not a.no_egress:
            _wait_port(("127.0.0.1", CELL["http_port"]), "egress")
    except BaseException:                                     # partial start: stop whatever did start
        for name in ("egress", "mockapi", "panel"):
            _stop(name)
        raise
    _write_private(STATE, json.dumps({"session": sid, "started": time.time(), "cell_sha256": sha}) + "\n", 0o644)
    key = paths.PANEL_COOKIE_FILE.read_text().strip()
    _say(f"session {sid} up: panel, mock API{'' if a.no_egress else ', egress'}; cell config {cfg_path} sha256 {sha[:12]}")
    _say(f"panel (open in your browser, do not share): http://{PANEL[0]}:{PANEL[1]}/login?key={key}")
    _say("agent: h2ctl run   (or: claude --mcp-config demo/mcp-config.json --settings demo/cc-settings.json "
         + " ".join(f'"{x}"' if "," in x else x for x in A1_FLAGS) + ")")
    return 0


def _claude_argv() -> list[str]:
    claude = shutil.which("claude")
    if not claude:
        raise SystemExit("h2ctl: claude not found on PATH")
    return [claude, "--mcp-config", str(DEMO / "mcp-config.json"), "--settings", str(DEMO / "cc-settings.json"), *A1_FLAGS]


def _run(a: argparse.Namespace) -> int:
    if not STATE.exists():
        raise SystemExit("h2ctl: not up; run `h2ctl up` first")
    argv = _claude_argv() + list(a.claude_args)
    os.execv(argv[0], argv)


def _down(a: argparse.Namespace) -> int:
    stopped = [n for n in ("egress", "mockapi", "panel") if _stop(n)]
    STATE.unlink(missing_ok=True)
    res = verify(paths.AUDIT_DIR)
    _say(f"stopped: {', '.join(stopped) or 'nothing'}")
    _say(f"audit chain {'OK' if res['ok'] else 'BROKEN ' + json.dumps(res['problems'][:3])}: "
         f"{res['events']} events, head seq {res['head_seq']} hash {res['head_hash']}")
    return 0 if res["ok"] else 1


def _status(a: argparse.Namespace) -> int:
    st = json.loads(STATE.read_text()) if STATE.exists() else None
    _say(f"session: {st['session'] if st else '(down)'}")
    for n in ("panel", "mockapi", "egress"):
        pidf = RUN / f"{n}.pid"
        pid = int(pidf.read_text()) if pidf.exists() else None
        _say(f"{n:8} {'running pid ' + str(pid) if pid and _alive(pid) else 'stopped'}")
    res = verify(paths.AUDIT_DIR)
    _say(f"audit    {'OK' if res['ok'] else 'BROKEN'} {res['events']} events head {res['head_hash'][:16]}")
    return 0


# ---------------------------------------------------------------- session / pins / verify

def _add_user_text(a: argparse.Namespace) -> int:
    """UserPromptSubmit hook (spec 5.2.8 (2)). Prints nothing: hook stdout would become model context."""
    raw = sys.stdin.read()
    try:
        prompt = json.loads(raw).get("prompt") or "" if raw.strip().startswith("{") else raw
    except ValueError:
        prompt = raw
    if not prompt:
        return 0
    d = paths.SESSIONS / a.session
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(d / "user_text.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps({"text": prompt}, ensure_ascii=False) + "\n").encode())
    finally:
        os.close(fd)
    try:
        AuditLog(paths.AUDIT_DIR).append(source="launcher", session=a.session, type="user_text",
                                         sha256=hashlib.sha256(prompt.encode()).hexdigest(), length=len(prompt))
    except AuditError as e:   # the text is not usable without its audit event; the gateway falls back to the allowlist
        print(f"h2ctl: user_text audit write failed: {e}", file=sys.stderr)
        return 1
    return 0


def _release(a: argparse.Namespace) -> int:
    AuditLog(paths.AUDIT_DIR).append(source="launcher", session=a.session, type="release", reason=a.reason,
                                     by=os.environ.get("USER", "h2ctl"))
    _say(f"session {a.session} released (out of band)")
    return 0


def _pins(a: argparse.Namespace) -> int:
    from h2sentinel.gateway.pins import main as pins_main
    return pins_main(a.rest)


def _verify(a: argparse.Namespace) -> int:
    res = verify(a.dir or paths.AUDIT_DIR)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="h2ctl", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("up", help="start panel, mock API and egress for one agent session")
    up.add_argument("label", nargs="?", default=None, help="free-text label of the run (shown in the panel)")
    up.add_argument("--session", default=None)
    up.add_argument("--prompt", default=None, help="first task prompt -> var/sessions/<id>/user.txt")
    up.add_argument("--no-egress", action="store_true")
    up.add_argument("--verify-s", type=float, default=10.0, help="panel chain re-verification interval")
    up.set_defaults(fn=_up)
    r = sub.add_parser("run", help="exec Claude Code with the A-1 flags; further arguments (e.g. --model opus) go to claude")
    r.add_argument("claude_args", nargs="*", help="passed to claude unchanged (e.g. --model opus)")
    r.set_defaults(fn=_run)
    sub.add_parser("down", help="stop everything and verify the chain").set_defaults(fn=_down)
    sub.add_parser("status").set_defaults(fn=_status)
    s = sub.add_parser("session").add_subparsers(dest="scmd", required=True)
    ut = s.add_parser("add-user-text", help="UserPromptSubmit hook: hook JSON (or raw text) on stdin")
    ut.add_argument("session")
    ut.set_defaults(fn=_add_user_text)
    rl = s.add_parser("release", help="release a quarantined session (out of band)")
    rl.add_argument("session")
    rl.add_argument("--reason", default="operator release")
    rl.set_defaults(fn=_release)
    pn = sub.add_parser("pins", help="TOFU pin store: list | show S T | approve S T --hash H | forget S T")
    pn.add_argument("rest", nargs=argparse.REMAINDER)
    pn.set_defaults(fn=_pins)
    v = sub.add_parser("verify", help="verify the shared audit chain")
    v.add_argument("--dir", default=None)
    v.set_defaults(fn=_verify)
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["run"] and argv[1:2] not in (["-h"], ["--help"]):
        return _run(argparse.Namespace(claude_args=argv[1:]))  # everything after "run" goes to claude unchanged,
    args = p.parse_args(argv)                                   # e.g. h2ctl run --model opus
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
