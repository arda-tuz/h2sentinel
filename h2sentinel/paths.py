"""Repository-relative locations shared by every component (spec 4.4)."""
from __future__ import annotations

import os
from pathlib import Path

CODE = Path(__file__).resolve().parent.parent  # checkout holding the code, venvs and tools/ (never moved by H2_ROOT)
ROOT = Path(os.environ.get("H2_ROOT", CODE))     # data root: var/, configs/, labels/, demo/ (tests point it at a temp dir)
VAR = ROOT / "var"
CONFIGS = ROOT / "configs"
LABELS = ROOT / "labels"
AUDIT_DIR = VAR                      # audit.jsonl, audit.sqlite, audit.lock
PINS_DB = VAR / "pins.sqlite"
MITM_CONF = VAR / "mitm-conf"        # mitmproxy CA (private key never readable from a cell)
PUBLIC = VAR / "public"              # CA certificate readable from cells
CELLCFG = VAR / "cellcfg"            # srt configs, outside the cells' writable trees (0444)
CELLS = VAR / "cells"                # per-cell writable work dirs
SESSIONS = VAR / "sessions"          # per-session launcher files (user.txt)
SECRETS_DIR = Path(os.environ.get("H2_SECRETS_DIR", Path.home() / ".config" / "h2sentinel"))
SECRETS_FILE = SECRETS_DIR / "secrets.env"
PANEL_TOKEN_FILE = SECRETS_DIR / "panel.token"
PANEL_COOKIE_FILE = SECRETS_DIR / "panel.cookie"  # one-time panel login key; printed only to the user's terminal
