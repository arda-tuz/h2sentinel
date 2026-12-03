"""Draws the pictures the README uses.

    .venv/bin/python docs/img/src/render.py figures    the drawings in figures.html
    .venv/bin/python docs/img/src/render.py screens    the demo page, clicked through for real
    .venv/bin/python docs/img/src/render.py all

Every picture comes in a light and a dark version. Needs google-chrome, and pngquant if you want small files.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[3]
OUT = REPO / "docs" / "img"
PAGE = Path(__file__).with_name("figures.html").as_uri()
sys.path.insert(0, str(REPO / "e2e" / "panel"))
from _lib import Chrome  # noqa: E402

FIGURES = ["map", "part-gate", "part-secret", "part-link", "scoreboard"]
THEMES = ["light", "dark"]


def browser(width: int, height: int, scale: float) -> Chrome:
    c = Chrome(Path(tempfile.mkdtemp(prefix="h2readme-")))
    c.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=scale, mobile=False)
    return c


def snap(c: Chrome, selector: str, path: Path) -> None:
    """One element, with a see-through background around its rounded corners."""
    box = c.ev(f"(() => {{ const r = document.querySelector({json.dumps(selector)}).getBoundingClientRect();"
               f" return [r.x + scrollX, r.y + scrollY, r.width, r.height]; }})()")
    c.call("Emulation.setDefaultBackgroundColorOverride", color={"r": 0, "g": 0, "b": 0, "a": 0})
    data = c.call("Page.captureScreenshot", format="png", captureBeyondViewport=True,
                  clip={"x": box[0], "y": box[1], "width": box[2], "height": box[3], "scale": 1})["data"]
    import base64
    path.write_bytes(base64.b64decode(data))
    if shutil.which("pngquant"):
        subprocess.run(["pngquant", "--quality=80-98", "--speed", "1", "--strip", "--force", "--output", str(path), str(path)], check=False)
    print("wrote", path.relative_to(REPO), f"{path.stat().st_size // 1024} kB", flush=True)


def figures() -> None:
    c = browser(1010, 900, 2)
    try:
        for theme in THEMES:
            c.navigate(f"{PAGE}?theme={theme}")
            c.wait("document.fonts.status === 'loaded' && document.querySelectorAll('#tools rect').length > 0", 10)
            time.sleep(0.4)
            for name in FIGURES:
                snap(c, f"#{name}", OUT / f"{name}-{theme}.png")
    finally:
        c.close()


def frame(raw: Path, path: Path, theme: str) -> None:
    c = browser(1500, 900, 1.5)
    try:
        c.navigate(f"{PAGE}?theme={theme}&frame={raw.as_uri()}")
        c.wait("(() => { const i = document.querySelector('#frame img'); return i.complete && i.naturalWidth > 0; })()", 10)
        time.sleep(0.3)
        snap(c, "#frame", path)
    finally:
        c.close()


def screens() -> None:
    """Starts the demo, clicks through its stations and keeps five moments."""
    raw = Path(tempfile.mkdtemp(prefix="h2screens-"))
    for theme in THEMES:
        srv = subprocess.Popen([sys.executable, str(REPO / "demo/console/server.py")], cwd=REPO, start_new_session=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(120):
                try:
                    if httpx.get("http://127.0.0.1:19400/api/status", timeout=2).json().get("session"):
                        break
                except httpx.HTTPError:
                    time.sleep(0.5)
            time.sleep(12)                                   # the warm-up run of the reflection probe
            c = browser(1440, 810, 1.5)
            c.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
            c.navigate("http://127.0.0.1:19400/")
            time.sleep(2.5)

            def in_panel(expr: str):
                fid = c.call("Page.getFrameTree")["frameTree"]["childFrames"][0]["frame"]["id"]
                ctx = c.call("Page.createIsolatedWorld", frameId=fid)["executionContextId"]
                return c.call("Runtime.evaluate", expression=expr, returnByValue=True, contextId=ctx)["result"].get("value")

            def panel_has(expr: str, seconds: float = 15) -> bool:
                end = time.time() + seconds
                while time.time() < end:
                    try:
                        if in_panel(expr):
                            return True
                    except Exception:
                        pass
                    time.sleep(0.2)
                return False

            def click(selector: str) -> None:
                c.ev(f"document.querySelector({json.dumps(selector)}).click()")

            def idle(seconds: float = 30) -> None:
                c.wait("waiting === null && !document.querySelector('.act.busy')", seconds)

            def keep(name: str) -> None:
                c.shot(raw / f"{name}-{theme}.png", full=False)
                frame(raw / f"{name}-{theme}.png", OUT / f"screen-{name}-{theme}.png", theme)

            c.ev("go(1)"); time.sleep(0.3)
            click('[data-step="inbox"]'); idle(); click('[data-step="api"]'); idle(); click('[data-step="upload"]')
            assert panel_has("!!document.querySelector('#approvals .btn.deny')"), "the gateway did not ask"
            time.sleep(1.2); keep("gate")
            in_panel("document.querySelector('#approvals .btn.deny').click()"); idle()

            c.ev("go(2)"); time.sleep(0.3); click('[data-step="echo"]'); idle(); click('[data-run="reflection"]')
            assert c.wait("document.querySelector('[data-run=\"reflection\"]').classList.contains('ok')", 90), "the reflection run did not finish"
            time.sleep(2.3); keep("secret")

            c.ev("go(3)"); time.sleep(0.3); click('[data-run="tripwire"]')
            c.wait("document.querySelector('[data-run=\"tripwire\"]').classList.contains('ok')", 30)
            time.sleep(0.4); click('[data-step="next"]'); idle(); time.sleep(1.2); keep("link")

            c.ev("go(4)"); time.sleep(1.6); keep("results")
            click("#ev-btn"); time.sleep(0.4); c.ev("evShow('probes')"); time.sleep(0.5); keep("evidence")
            print("page problems:", c.problems()[:3], flush=True)
            c.close()
        finally:
            os.killpg(srv.pid, signal.SIGTERM)
            try:
                srv.wait(20)
            except Exception:
                pass
            subprocess.run([str(Path(sys.executable).with_name("h2ctl")), "down"], capture_output=True, cwd=REPO)
    shutil.rmtree(raw, ignore_errors=True)


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what not in ("figures", "screens", "all"):
        sys.exit(__doc__)
    if what in ("figures", "all"):
        figures()
    if what in ("screens", "all"):
        screens()
