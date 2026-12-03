"""Shared helpers for the panel E2E scripts: real panel processes, an SSE client, a PASS/FAIL table and a Chrome
DevTools client over --remote-debugging-pipe (stdlib only, no websocket package needed)."""
from __future__ import annotations

import base64
import fcntl
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
PY = str(ROOT / ".venv" / "bin" / "python")
TOKEN = "tok_FAKE_panel_e2e_" + "x" * 8
COOKIE = "ck_FAKE_panel_e2e_" + "y" * 8
AUTH = {"Authorization": f"Bearer {TOKEN}"}
CHROME = shutil.which("google-chrome") or "google-chrome"


class Table:
    """Collects checks and prints the PASS/FAIL table; exit code is non-zero on any failure."""

    def __init__(self, title: str):
        self.title, self.rows = title, []

    def check(self, name: str, cond, detail: str = "") -> bool:
        ok = bool(cond)
        self.rows.append((name, "PASS" if ok else "FAIL", " ".join(str(detail).split())))
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)
        return ok

    def skip(self, name: str, detail: str = "") -> None:
        self.rows.append((name, "SKIP", " ".join(str(detail).split())))
        print("SKIP " + name + (f"  [{detail}]" if detail else ""), flush=True)

    def finish(self) -> int:
        w = max(len(r[0]) for r in self.rows) if self.rows else 10
        print(f"\n== {self.title} ==")
        print(f"{'check'.ljust(w)}  status  detail")
        for name, st, det in self.rows:
            print(f"{name.ljust(w)}  {st:6}  {det[:140]}")
        fails = [r for r in self.rows if r[1] == "FAIL"]
        skips = sum(1 for r in self.rows if r[1] == "SKIP")
        print(f"\n{len(self.rows) - len(fails) - skips}/{len(self.rows)} passed" + (f", {skips} skipped" if skips else "")
              + (f", {len(fails)} FAILED" if fails else ""))
        return 1 if fails else 0


def stats_ms(xs):
    xs = sorted(xs)
    pick = lambda p: xs[min(len(xs) - 1, int(len(xs) * p))]
    return {"n": len(xs), "p50": round(statistics.median(xs) * 1000, 1), "p95": round(pick(.95) * 1000, 1),
            "max": round(xs[-1] * 1000, 1)}


class Panel:
    """A real `python -m h2sentinel.panel` process in its own process group; stopped by pgid, never by pattern."""

    def __init__(self, audit_dir: Path, port: int, secrets_dir: Path, verify_s: float = 10, token: str | None = TOKEN,
                 cookie: str | None = COOKIE, extra_env: dict | None = None):
        self.dir, self.port, self.base = Path(audit_dir), port, f"http://127.0.0.1:{port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("H2_", "PANEL_"))}
        env.update({"PANEL_AUDIT_DIR": str(self.dir), "PANEL_VERIFY_S": str(verify_s), "H2_SECRETS_DIR": str(secrets_dir)})
        if token is not None:
            env["H2_PANEL_TOKEN"] = token
        if cookie is not None:
            env["H2_PANEL_COOKIE"] = cookie
        env.update(extra_env or {})
        self.logpath = Path(secrets_dir) / f"panel-{port}.log"
        self.log = open(self.logpath, "a")
        self.p = subprocess.Popen([PY, "-m", "h2sentinel.panel", "--port", str(port)], cwd=ROOT, env=env,
                                  stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        (Path(secrets_dir) / f"panel-{port}.pid").write_text(str(self.p.pid))
        for _ in range(150):
            try:
                if httpx.get(self.base + "/healthz", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if self.p.poll() is not None:
                break
            time.sleep(0.1)
        self.stop()
        raise RuntimeError(f"panel did not start: {self.logpath.read_text()[-800:]}")

    def stop(self) -> None:
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            try:
                self.p.wait(6)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
                self.p.wait(3)
        self.log.close()

    def state(self) -> dict:
        return httpx.get(self.base + "/api/state", headers=AUTH, timeout=5).json()

    def browser(self) -> httpx.Client:
        """An httpx client that behaves like the signed-in browser page: cookie, CSRF token from the page, htmx headers."""
        c = httpx.Client(base_url=self.base, timeout=10, cookies={"h2_panel": COOKIE})
        html = c.get("/").text
        csrf = html.split('"X-CSRF-Token": "', 1)[1].split('"', 1)[0]
        c.headers.update({"HX-Request": "true", "Origin": self.base, "X-CSRF-Token": csrf})
        return c


class SSE(threading.Thread):
    """Minimal SSE client: collects frames {name, id, data, t}."""

    def __init__(self, base: str, cookies: dict | None = None):
        super().__init__(daemon=True)
        self.base, self.frames, self.status = base, [], None
        self.client = httpx.Client(timeout=httpx.Timeout(None), cookies=cookies or {})
        self.start()

    def run(self):
        try:
            with self.client.stream("GET", self.base + "/stream") as r:
                self.status = r.status_code
                name, eid, data = None, None, []
                for line in r.iter_lines():
                    if line == "":
                        if name:
                            self.frames.append({"name": name, "id": eid, "data": "\n".join(data), "t": time.time()})
                        name, eid, data = None, None, []
                    elif line.startswith("event: "):
                        name = line[7:]
                    elif line.startswith("id: "):
                        eid = line[4:]
                    elif line.startswith("data: "):
                        data.append(line[6:])
        except Exception:
            pass

    def wait(self, pred, timeout: float = 5, start: int = 0):
        end = time.time() + timeout
        while time.time() < end:
            for f in self.frames[start:]:
                if pred(f):
                    return f
            time.sleep(0.005)
        return None

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass


def read_events(d: Path) -> list[dict]:
    return [json.loads(x) for x in (Path(d) / "audit.jsonl").read_text().splitlines() if x]


TMPDIRS: list[Path] = []


def tmpdir(prefix: str) -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix))
    TMPDIRS.append(d)
    return d


def cleanup() -> None:
    """Remove the temporary audit / secrets directories (kept when a check failed, for inspection)."""
    for d in TMPDIRS:
        shutil.rmtree(d, ignore_errors=True)


def _high_fd(fd: int) -> int:
    new = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 100)
    os.close(fd)
    return new


class Chrome:
    """Headless Chrome driven over the DevTools pipe (fd 3 = commands in, fd 4 = messages out, NUL-delimited JSON).
    JavaScript dialogs (hx-confirm) are accepted automatically and recorded in self.dialogs."""

    def __init__(self, profile: Path):
        r_cmd, self.w_cmd = map(_high_fd, os.pipe())
        self.r_out, w_out = map(_high_fd, os.pipe())

        def child():
            os.dup2(r_cmd, 3)
            os.dup2(w_out, 4)

        self.p = subprocess.Popen([CHROME, "--headless=new", "--remote-debugging-pipe", "--disable-gpu",
                                   "--hide-scrollbars", "--no-first-run", "--no-default-browser-check",
                                   "--disable-background-networking", "--disable-extensions", "--mute-audio",
                                   f"--user-data-dir={profile}", "about:blank"],
                                  preexec_fn=child, close_fds=False, start_new_session=True,  # fds are O_CLOEXEC (PEP 446)
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(r_cmd)
        os.close(w_out)
        self.n, self.lock, self.replies, self.events, self.dialogs = 0, threading.Lock(), {}, [], []
        self.cv = threading.Condition()
        threading.Thread(target=self._reader, daemon=True).start()
        targets = self.call("Target.getTargets", session=False)["targetInfos"]
        page = next(t for t in targets if t["type"] == "page")
        self.sid = self.call("Target.attachToTarget", targetId=page["targetId"], flatten=True, session=False)["sessionId"]
        for d in ("Page", "Runtime", "Log", "Network"):
            self.call(f"{d}.enable")

    def _send(self, msg: dict) -> None:
        with self.lock:
            os.write(self.w_cmd, json.dumps(msg).encode() + b"\0")

    def _reader(self) -> None:
        buf = b""
        while True:
            try:
                chunk = os.read(self.r_out, 1 << 16)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while b"\0" in buf:
                raw, buf = buf.split(b"\0", 1)
                m = json.loads(raw)
                if m.get("method") == "Page.javascriptDialogOpening":
                    self.dialogs.append(m["params"].get("message", ""))
                    self.n += 1
                    self._send({"id": 10_000_000 + self.n, "method": "Page.handleJavaScriptDialog",
                                "params": {"accept": True}, "sessionId": m.get("sessionId")})
                with self.cv:
                    if "id" in m:
                        self.replies[m["id"]] = m
                    else:
                        self.events.append(m)
                    self.cv.notify_all()

    def call(self, method: str, session: bool = True, timeout: float = 30, **params):
        with self.lock:
            self.n += 1
            mid = self.n
        msg = {"id": mid, "method": method, "params": params}
        if session:
            msg["sessionId"] = self.sid
        self._send(msg)
        with self.cv:
            if not self.cv.wait_for(lambda: mid in self.replies, timeout):
                raise TimeoutError(method)
            m = self.replies.pop(mid)
        if "error" in m:
            raise RuntimeError(f"{method}: {m['error']}")
        return m["result"]

    def ev(self, expr: str):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:400])
        return r["result"].get("value")

    def wait(self, expr: str, timeout: float = 5) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.ev(expr):
                    return True
            except RuntimeError:
                pass
            time.sleep(0.05)
        return False

    def navigate(self, url: str) -> None:
        self.call("Page.navigate", url=url)
        self.wait("document.readyState === 'complete'", 10)

    def viewport(self, width: int, height: int, mobile: bool) -> None:
        self.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=mobile)

    def scheme(self, value: str) -> None:
        self.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": value},
                                                          {"name": "prefers-reduced-motion", "value": "reduce"}])

    def shot(self, path: Path, full: bool = True) -> None:
        params = {"format": "png", "captureBeyondViewport": full}
        if full:
            m = self.call("Page.getLayoutMetrics")["cssContentSize"]
            params["clip"] = {"x": 0, "y": 0, "width": m["width"], "height": m["height"], "scale": 1}
        Path(path).write_bytes(base64.b64decode(self.call("Page.captureScreenshot", **params)["data"]))

    def problems(self) -> list:
        out = []
        for m in self.events:
            p = m.get("params", {})
            if m.get("method") == "Runtime.exceptionThrown":
                out.append(("exception", json.dumps(p["exceptionDetails"])[:300]))
            elif m.get("method") == "Log.entryAdded" and p["entry"]["level"] in ("error", "warning"):
                out.append((p["entry"]["source"], p["entry"]["text"][:300]))
            elif m.get("method") == "Runtime.consoleAPICalled" and p["type"] in ("error", "warning"):
                out.append(("console." + p["type"], str(p["args"])[:300]))
        return out

    def close(self) -> None:
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
        for fd in (self.w_cmd, self.r_out):
            try:
                os.close(fd)
            except OSError:
                pass


def die(msg: str) -> None:
    print("FATAL " + msg, file=sys.stderr)
    sys.exit(2)
