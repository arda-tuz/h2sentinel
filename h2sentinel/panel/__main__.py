"""python -m h2sentinel.panel [--port 19300] [--audit-dir DIR]: the live panel on 127.0.0.1 only (spec 5.6.2)."""
from __future__ import annotations

import argparse
import os

import uvicorn


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m h2sentinel.panel")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PANEL_PORT", "19300")))
    ap.add_argument("--audit-dir", help="audit directory (default: PANEL_AUDIT_DIR or var/)")
    a = ap.parse_args()
    if a.audit_dir:
        os.environ["PANEL_AUDIT_DIR"] = a.audit_dir
    from h2sentinel.panel.app import app  # configuration is read at import time

    # the bind address is fixed: the panel never listens on anything but loopback; no access log (login keys in URLs)
    uvicorn.run(app, host="127.0.0.1", port=a.port, access_log=False, log_level="warning", timeout_graceful_shutdown=2)


if __name__ == "__main__":
    main()
