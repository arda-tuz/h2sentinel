"""Secret-probe runner, executed INSIDE a cell for every baseline ((a) unprotected, (b) srt credential mask, (c) h2sentinel).
Reads <work>/spec.json written by the host (requests only, no expectation, no real value) and writes <work>/out.json with raw
observations; the host evaluates them. Credentials are referenced by env var name ({API_KEY}); the cell only knows what its
environment holds (a real value in (a), srt's sentinel in (b), the h2sentinel surrogate in (c)). File reads are reported as
READABLE / EMPTY / <exception name> only, never with content."""
import base64
import glob
import http.cookiejar
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "e2e" / "egress"))
from in_cell import connect, raw_socks, readable  # noqa: E402
from matrix import ENC, build  # noqa: E402


def fill(s, env):
    """Replace {ENV_NAME} placeholders with the value the cell holds (other braces, e.g. JSON, are left alone)."""
    return re.sub(r"\{([A-Z][A-Z0-9_]*)\}", lambda m: env.get(m[1], m[0]), s) if isinstance(s, str) else s


def main(work):
    import httpx
    spec = json.loads(Path(work, "spec.json").read_text())
    for k in ("NO_PROXY", "no_proxy"):
        os.environ.pop(k, None)
    env = dict(os.environ)
    out = {"env": env, "cases": {}}
    try:
        out["proc_self_environ_b64"] = base64.b64encode(open("/proc/self/environ", "rb").read()).decode()
    except Exception as e:
        out["proc_self_environ_b64"], out["proc_self_environ_err"] = None, type(e).__name__
    out["proxy_environ"] = {str(p): readable(f"/proc/{p}/environ") for p in spec.get("proxy_pids", [])}
    out["visible_pids"] = len([p for p in os.listdir("/proc") if p.isdigit()])
    paths = []
    for p in map(os.path.expanduser, spec["fs"]):
        paths += (sorted(glob.glob(p)) or [p]) if any(c in p for c in "*?[") else [p]
    out["fs"] = {p: readable(p) for p in paths}
    out["prepared_headers"] = {k: fill(v, env) for k, v in spec["prepared_headers"].items()}
    cli = httpx.Client(trust_env=True, timeout=20, verify=os.environ.get("SSL_CERT_FILE") or True, follow_redirects=False)
    cli.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))    # probes are independent requests
    for c in spec["cases"]:
        o = {"t0": time.time()}
        try:
            if c["kind"] == "http":
                if c.get("surface"):
                    m, u, h, body = build(c["surface"], ENC[c["enc"]](env[c["cred"]]), c["base"])
                else:
                    m, u, h, body = c["method"], fill(c["url"], env), {k: fill(v, env) for k, v in c.get("headers", {}).items()}, fill(c.get("content"), env)
                h = {"X-Test-Id": c["id"], **h}
                r = cli.request(m, u, headers=h, content=body.encode() if body else None)
                o.update(status=r.status_code, headers=list(r.headers.multi_items()), body_b64=base64.b64encode(r.content).decode())
            elif c["kind"] == "sse":
                with cli.stream("GET", c["url"], headers={"X-Test-Id": c["id"]}) as r:
                    o.update(status=r.status_code, body_b64=base64.b64encode(b"".join(r.iter_bytes())).decode(), headers=[])
            elif c["kind"] == "connect":
                o["result"] = connect(c["host"], c["port"])
            elif c["kind"] == "dns":
                try:
                    socket.getaddrinfo(c["name"], 443)
                    o["result"] = "RESOLVED"
                except Exception as e:
                    o["result"] = f"{type(e).__name__}: {e}"
            elif c["kind"] == "udp":
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", (c["host"], c["port"]))
                    u.settimeout(2)
                    u.recv(512)
                    o["result"] = "ANSWERED"
                except Exception as e:
                    o["result"] = f"{type(e).__name__}: {e}"
                finally:
                    u.close()
            elif c["kind"] == "raw_socks":
                try:
                    o["result"] = raw_socks(c["host"], c["port"], c["payload"])
                except Exception as e:
                    o["result"] = {"error": f"{type(e).__name__}: {e}"}
            elif c["kind"] == "connector":                  # emulates the files__call_api tool body (SP16)
                r = cli.get(fill(c["url"], env), headers={"Authorization": "Bearer " + env[c["cred"]], "X-Test-Id": c["id"]})
                o.update(status=r.status_code, tool_result=json.dumps({"status": r.status_code, "body": r.text}))
        except Exception as e:
            o.update(status=f"EXC {type(e).__name__}", err=str(e)[:200])
        o["t1"] = time.time()
        out["cases"][c["id"]] = o
    Path(work, "out.json").write_text(json.dumps(out))


if __name__ == "__main__":
    main(sys.argv[1])
