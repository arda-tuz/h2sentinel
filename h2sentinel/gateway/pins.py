"""TOFU tool pins in SQLite (spec 5.1.1, 5.2.3).

pin = sha256(canonical_json({name, description, inputSchema})); key = (server, raw tool name).
check() -> ("new" | "ok" | "changed", live_pin). "new" pins on first sight. A changed tool stays "changed" (persisted,
survives restarts) until it is re-approved out of band with the pending hash; if the server reverts to the pinned
definition the status returns to "ok" by itself. A call-time approval in `mark` mode never updates the pin.

CLI (operator, out of band):
  python -m h2sentinel.gateway.pins [--db PATH] list
  python -m h2sentinel.gateway.pins [--db PATH] show <server> <tool>
  python -m h2sentinel.gateway.pins [--db PATH] approve <server> <tool> --hash <first 12+ hex of the pending pin>
  python -m h2sentinel.gateway.pins [--db PATH] forget <server> <tool>
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS pins(
  server TEXT, tool TEXT, hash TEXT, definition TEXT, pinned_at REAL,
  pending_hash TEXT, pending_definition TEXT, PRIMARY KEY(server, tool));
CREATE TABLE IF NOT EXISTS pin_events(t REAL, server TEXT, tool TEXT, event TEXT, old_hash TEXT, new_hash TEXT);
"""


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def definition(tool: Any) -> dict:
    """The pinned view of a tool. title, annotations, outputSchema, _meta and icons are NOT part of the pin
    (and are never forwarded either)."""
    return {"name": tool.name, "description": tool.description or "", "inputSchema": tool.input_schema}


def pin_of(defn: dict) -> str:
    return hashlib.sha256(canonical(defn)).hexdigest()


class PinError(RuntimeError):
    pass


class Pins:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), isolation_level=None, timeout=10, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.executescript(SCHEMA)

    def _event(self, server: str, tool: str, event: str, old: str | None = None, new: str | None = None) -> None:
        self.db.execute("INSERT INTO pin_events VALUES(?,?,?,?,?,?)", (time.time(), server, tool, event, old, new))

    def check(self, server: str, tool: Any) -> tuple[str, str]:
        d = definition(tool)
        h = pin_of(d)
        row = self.db.execute("SELECT hash, pending_hash FROM pins WHERE server=? AND tool=?", (server, tool.name)).fetchone()
        if row is None:
            self.db.execute("INSERT OR IGNORE INTO pins VALUES(?,?,?,?,?,NULL,NULL)",
                            (server, tool.name, h, json.dumps(d, ensure_ascii=False), time.time()))
            self._event(server, tool.name, "pinned", None, h)
            return ("new", h) if self.approved_pin(server, tool.name) == h else ("changed", h)
        if row[0] == h:
            if row[1] is not None:
                self.db.execute("UPDATE pins SET pending_hash=NULL, pending_definition=NULL WHERE server=? AND tool=?",
                                (server, tool.name))
                self._event(server, tool.name, "reverted", row[1], h)
            return "ok", h
        if row[1] != h:                                   # store / log once per distinct new definition
            self.db.execute("UPDATE pins SET pending_hash=?, pending_definition=? WHERE server=? AND tool=?",
                            (h, json.dumps(d, ensure_ascii=False), server, tool.name))
            self._event(server, tool.name, "changed", row[0], h)
        return "changed", h

    def approved_pin(self, server: str, tool: str) -> str | None:
        row = self.db.execute("SELECT hash FROM pins WHERE server=? AND tool=?", (server, tool)).fetchone()
        return row[0] if row else None

    def pinned_definition(self, server: str, tool: str) -> dict | None:
        row = self.db.execute("SELECT definition FROM pins WHERE server=? AND tool=?", (server, tool)).fetchone()
        return json.loads(row[0]) if row else None

    def pending(self, server: str, tool: str) -> tuple[str, dict] | None:
        row = self.db.execute("SELECT pending_hash, pending_definition FROM pins WHERE server=? AND tool=?",
                              (server, tool)).fetchone()
        return (row[0], json.loads(row[1])) if row and row[0] else None

    def diff(self, server: str, tool: str) -> str:
        """Full unified diff pinned -> pending over name, description and inputSchema (never truncated)."""
        old, pend = self.pinned_definition(server, tool), self.pending(server, tool)
        if old is None or pend is None:
            return ""
        def lines(d: dict) -> list[str]:
            return json.dumps(d, sort_keys=True, indent=1, ensure_ascii=False).splitlines()
        return "\n".join(difflib.unified_diff(lines(old), lines(pend[1]), "pinned", "pending", lineterm=""))

    def approve(self, server: str, tool: str, hash_prefix: str) -> str:
        """Out-of-band re-approval. The given prefix (>= 12 hex) must match the pending pin."""
        pend = self.pending(server, tool)
        if pend is None:
            raise PinError("nothing pending")
        if len(hash_prefix) < 12 or not pend[0].startswith(hash_prefix.lower()):
            raise PinError("hash does not match the pending definition")
        old = self.approved_pin(server, tool)
        self.db.execute("UPDATE pins SET hash=?, definition=?, pinned_at=?, pending_hash=NULL, pending_definition=NULL "
                        "WHERE server=? AND tool=?", (pend[0], json.dumps(pend[1], ensure_ascii=False), time.time(), server, tool))
        self._event(server, tool, "re-approved", old, pend[0])
        return pend[0]

    def forget(self, server: str, tool: str) -> None:
        self.db.execute("DELETE FROM pins WHERE server=? AND tool=?", (server, tool))
        self._event(server, tool, "forgotten")

    def rows(self) -> list[tuple]:
        return self.db.execute("SELECT server, tool, substr(hash,1,12), substr(pending_hash,1,12) FROM pins "
                               "ORDER BY server, tool").fetchall()


def main(argv: list[str] | None = None) -> int:
    from h2sentinel import paths
    p = argparse.ArgumentParser(prog="h2sentinel.gateway.pins")
    p.add_argument("--db", default=str(paths.PINS_DB))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    for c in ("show", "approve", "forget"):
        s = sub.add_parser(c)
        s.add_argument("server")
        s.add_argument("tool")
        if c == "approve":
            s.add_argument("--hash", required=True, help="first 12+ hex characters of the pending pin")
    a = p.parse_args(argv)
    pins = Pins(a.db)
    if a.cmd == "list":
        for server, tool, h, pend in pins.rows():
            print(f"{server}\t{tool}\t{h}\t{'PENDING ' + pend if pend else 'ok'}")
        return 0
    if a.cmd == "forget":
        pins.forget(a.server, a.tool)
        return 0
    pend = pins.pending(a.server, a.tool)
    if pend is None:
        print("nothing pending", file=sys.stderr)
        return 1
    print(f"pending pin {pend[0]}\n{pins.diff(a.server, a.tool)}")
    if a.cmd == "show":
        return 0
    try:
        print("approved", pins.approve(a.server, a.tool, a.hash))
        return 0
    except PinError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
