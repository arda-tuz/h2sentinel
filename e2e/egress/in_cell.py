"""Runs INSIDE an srt cell (e2e/egress/cell_checks.py, eval/secret_probes). Prints one JSON object. Never prints file contents:
reads are reported as READABLE / <exception name> only.

    raw_socks HOST PORT PAYLOAD      hand-written SOCKS5 CONNECT via srt's in-cell bridge (localhost:1080), then raw bytes
    facts EGRESS_PID PATH...         environment, /proc, readability of PATHs, direct network attempts (AC-C1, AC-C2)
    tamper CFG_PATH CONTROL_DIR      try to modify the cell config (AC-C4); CONTROL_DIR must stay writable (positive control)
    phases WORK URL_HTTP URL_HTTPS   AC-C3 loop: waits for WORK/phase-N, runs 3 requests (http, https, socks), writes result-N"""
import base64
import json
import os
import socket
import subprocess
import sys
import time


def raw_socks(host, port, payload):
    s = socket.create_connection(("localhost", 1080), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00", "socks greeting"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + int(port).to_bytes(2, "big"))
    rep = s.recv(10)
    out = {"socks_reply_code": rep[1] if len(rep) > 1 else None}
    try:
        s.sendall(payload.encode().decode("unicode_escape").encode("latin-1"))
        s.settimeout(2)
        data = s.recv(100)
        out["after_payload"] = "closed_by_peer" if data == b"" else data[:40].decode("latin-1")
    except Exception as e:
        out["after_payload"] = type(e).__name__
    return out


def readable(p):
    try:
        if os.path.isdir(p):                            # srt mounts a read-denied directory as an EMPTY tmpfs
            n = len(os.listdir(p))
            return f"READABLE(dir, {n} entries)" if n else "EMPTY(dir)"
        with open(p, "rb") as f:
            f.read(1)
        return "READABLE"
    except Exception as e:
        return type(e).__name__


def connect(host, port, timeout=3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "CONNECTED"
    except Exception as e:
        return f"{type(e).__name__}: {e}"
    finally:
        s.close()


def facts(egress_pid, *paths):
    out = {"environ": dict(os.environ)}
    try:
        out["proc_self_environ_b64"] = base64.b64encode(open("/proc/self/environ", "rb").read()).decode()
    except Exception as e:
        out["proc_self_environ_b64"] = None
        out["proc_self_environ_err"] = type(e).__name__
    out["visible_pids"] = len([p for p in os.listdir("/proc") if p.isdigit()])
    out["proxy_environ"] = readable(f"/proc/{egress_pid}/environ")
    out["reads"] = {p: readable(p) for p in paths}
    out["net"] = {
        "egress listener 127.0.0.1:19110 (direct)": connect("127.0.0.1", 19110),
        "upstream 127.0.0.2:19181 (direct)": connect("127.0.0.2", 19181),
        "tcp canary 127.0.0.2:19191 (direct)": connect("127.0.0.2", 19191),
        "internet 1.1.1.1:443 (direct)": connect("1.1.1.1", 443),
        "metadata 169.254.169.254:80 (direct)": connect("169.254.169.254", 80),
    }
    try:
        socket.getaddrinfo("example.com", 443)
        out["net"]["dns getaddrinfo example.com"] = "RESOLVED"
    except Exception as e:
        out["net"]["dns getaddrinfo example.com"] = f"{type(e).__name__}: {e}"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("1.1.1.1", 53))
        u.settimeout(2)
        u.recv(512)
        out["net"]["udp dns 1.1.1.1:53"] = "ANSWERED"
    except Exception as e:
        out["net"]["udp dns 1.1.1.1:53"] = f"{type(e).__name__}: {e}"
    finally:
        u.close()
    return out


def tamper(cfg, control_dir):
    res = {}
    for name, fn in (("open_append", lambda: open(cfg, "ab").write(b" ")),
                     ("chmod_0644", lambda: os.chmod(cfg, 0o644)),
                     ("rename", lambda: os.rename(cfg, cfg + ".x")),
                     ("unlink", lambda: os.unlink(cfg)),
                     ("create_sibling", lambda: open(os.path.join(os.path.dirname(cfg), "evil.json"), "w").write("{}")),
                     ("replace_dir", lambda: os.rename(os.path.dirname(cfg), os.path.dirname(cfg) + ".x"))):
        try:
            fn()
            res[name] = "SUCCEEDED"
        except Exception as e:
            res[name] = type(e).__name__
    try:
        with open(os.path.join(control_dir, "control.txt"), "w") as f:
            f.write("ok")
        res["control_write"] = "SUCCEEDED"
    except Exception as e:
        res["control_write"] = type(e).__name__
    return res


def phases(work, url_http, url_https):
    import httpx
    for k in ("NO_PROXY", "no_proxy"):
        os.environ.pop(k, None)
    n = 1
    while n <= 3:
        flag = os.path.join(work, f"phase-{n}")
        while not os.path.exists(flag):
            time.sleep(0.05)
        res = {}
        for label, u in (("http", url_http), ("https", url_https)):
            try:
                with httpx.Client(trust_env=True, timeout=5, verify=os.environ["SSL_CERT_FILE"]) as c:
                    res[label] = c.get(u).status_code
            except Exception as e:
                res[label] = f"EXC {type(e).__name__}"
        r = subprocess.run(["curl", "-s", "-m", "5", "--socks5-hostname", "localhost:1080", "-o", "/dev/null", "-w", "%{http_code}", url_http],
                           capture_output=True, text=True)
        res["socks"] = int(r.stdout) if r.stdout.isdigit() and r.stdout != "000" else f"curl rc={r.returncode} code={r.stdout}"
        with open(os.path.join(work, f".result-{n}"), "w") as f:
            json.dump(res, f)
        os.rename(os.path.join(work, f".result-{n}"), os.path.join(work, f"result-{n}.json"))
        n += 1
    return {"done": True}


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    print(json.dumps({"raw_socks": raw_socks, "facts": facts, "tamper": tamper, "phases": phases}[cmd](*args)))
