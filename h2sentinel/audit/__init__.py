"""Shared append-only, hash-chained audit log (spec 5.6.1).

One JSONL file is the source of truth; a SQLite file mirrors it for queries. Every writer (gateway, egress,
panel, launcher) calls AuditLog.append(); a flock on audit.lock serialises writers across processes, so a
single global chain covers all sources.

hash = sha256(canonical_json(event without "hash")); each event carries prev = hash of the previous event.
Canonical JSON: sort_keys, separators (",", ":"), ensure_ascii=False, UTF-8. A line is at most 8192 bytes.
append() raises AuditError on any failure, a failed SQLite mirror insert included (spec 5.6.1); callers MUST NOT apply a
decision whose audit write failed. Files are created 0600 and the directory 0700.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

GENESIS = "0" * 64
MAX_LINE = 8192
SOURCES = {"gateway", "egress", "panel", "launcher"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT, session TEXT, type TEXT,
  verdict TEXT, tool TEXT, egress TEXT, dest TEXT, hash TEXT NOT NULL, prev TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, session TEXT, tool TEXT, rules TEXT, reason TEXT, summary TEXT,
  created REAL, expires REAL, status TEXT, decided REAL, by TEXT);
"""


class AuditError(RuntimeError):
    """Raised when an event could not be durably appended; the caller must fail closed."""


def canonical(ev: dict) -> bytes:
    return json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_hash(ev: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in ev.items() if k != "hash"})).hexdigest()


def _private(path: Path) -> None:
    """Make `path` 0600 (the mirror holds every event body; the lock must not be holdable by others).

    An existing file is only chmod-ed, never opened: closing ANY descriptor of a file drops every POSIX lock this
    process holds on it, which would silently break the locks of another SQLite connection in the same process."""
    try:
        os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))   # new file: no connection can hold it yet
    except FileExistsError:
        os.chmod(path, 0o600)


def _connect(db_path: Path) -> sqlite3.Connection:
    _private(db_path)
    con = sqlite3.connect(db_path, timeout=5, check_same_thread=False)  # appends are serialised by the flock
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")  # WAL + NORMAL: no fsync per commit; the JSONL is the source of truth
    con.executescript(_SCHEMA)
    return con


def _mirror_row(ev: dict, line: str) -> tuple:
    return (ev["seq"], ev["ts"], ev.get("source"), ev.get("session"), ev.get("type"), ev.get("verdict"),
            ev.get("tool"), ev.get("egress"), ev.get("dest"), ev["hash"], ev["prev"], line)


class AuditLog:
    def __init__(self, directory: str | os.PathLike, fsync: bool | None = None):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.jsonl = self.dir / "audit.jsonl"
        self.db = self.dir / "audit.sqlite"
        self.lock = self.dir / "audit.lock"
        self.fsync = (os.environ.get("AUDIT_FSYNC") == "1") if fsync is None else fsync
        try:
            _private(self.lock)
            self.con = _connect(self.db)
        except (OSError, sqlite3.Error) as exc:
            raise AuditError(f"cannot open the audit store: {exc}") from exc

    def _head(self) -> tuple[int, str]:
        if not self.jsonl.exists() or self.jsonl.stat().st_size == 0:
            return 0, GENESIS
        with open(self.jsonl, "rb") as f:
            size = self.jsonl.stat().st_size
            f.seek(max(0, size - 2 * MAX_LINE))
            tail = f.read()
        if not tail.endswith(b"\n"):
            raise AuditError("audit log ends with a partial line")
        ev = json.loads(tail.rstrip(b"\n").split(b"\n")[-1])
        if not isinstance(ev, dict):
            raise AuditError("last audit line is not an event object")
        return ev["seq"], ev["hash"]

    def _repair_mirror(self, upto_seq: int) -> None:
        """Copy JSONL lines the SQLite mirror is missing (after an earlier failed INSERT)."""
        mx = self.con.execute("SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0]
        if mx >= upto_seq:
            return
        for raw in self.jsonl.read_bytes().split(b"\n"):
            if not raw:
                continue
            ev = json.loads(raw)
            if ev["seq"] > mx:
                self.con.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", _mirror_row(ev, raw.decode()))
        self.con.commit()

    def append(self, **fields) -> dict:
        if fields.get("source") not in SOURCES:
            raise AuditError(f"unknown source {fields.get('source')!r}")
        try:
            with open(self.lock, "a") as lk:
                fcntl.flock(lk, fcntl.LOCK_EX)
                seq, prev = self._head()
                self._repair_mirror(seq)
                ev = {"v": 1, "seq": seq + 1, "ts": round(time.time(), 6), **fields, "prev": prev}
                ev["hash"] = event_hash(ev)
                line = canonical(ev) + b"\n"
                if len(line) > MAX_LINE:
                    raise AuditError("audit event too large")
                fd = os.open(self.jsonl, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
                try:
                    os.write(fd, line)
                    if self.fsync:
                        os.fsync(fd)
                finally:
                    os.close(fd)
                try:
                    self.con.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                     _mirror_row(ev, line.decode().rstrip()))
                    self.con.commit()
                except sqlite3.Error as exc:  # spec 5.6.1: a SQLite error is an append failure (the caller fails
                    self.con.rollback()       # closed); the JSONL line stands and the next append repairs the mirror
                    raise AuditError(f"audit mirror insert failed (event {ev['seq']} is in the JSONL): {exc}") from exc
                return ev
        except AuditError:
            raise
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            raise AuditError(f"{type(exc).__name__}: {exc}") from exc


class ChainVerifier:
    """Incremental verifier: feed() one event at a time; collects problems, never raises."""

    def __init__(self):
        self.seq, self.hash, self.count, self.problems = 0, GENESIS, 0, []

    def feed(self, ev: dict) -> str | None:
        reason = None
        if not isinstance(ev, dict):
            reason = "not_an_event_object"
            if len(self.problems) < 20:
                self.problems.append({"seq": None, "session": None, "reason": reason})
            self.count += 1
            return reason
        if ev.get("seq") != self.seq + 1:
            reason = "seq_gap"
        elif ev.get("prev") != self.hash:
            reason = "prev_mismatch"
        elif ev.get("hash") != event_hash(ev):
            reason = "hash_mismatch"
        if reason and len(self.problems) < 20:
            self.problems.append({"seq": ev.get("seq"), "session": ev.get("session"), "reason": reason})
        self.seq, self.hash, self.count = ev.get("seq", self.seq), ev.get("hash", self.hash), self.count + 1
        return reason


def verify(directory: str | os.PathLike) -> dict:
    """Full pass over audit.jsonl plus a cross-check against the SQLite mirror (shared lock: no writer runs)."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "audit.lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_SH)
        return _verify(d)


def _verify(d: Path) -> dict:
    v = ChainVerifier()
    jsonl = d / "audit.jsonl"
    if jsonl.exists():
        data = jsonl.read_bytes()
        if data and not data.endswith(b"\n"):
            v.problems.append({"seq": None, "session": None, "reason": "partial_last_line"})
        for n, raw in enumerate(data.split(b"\n"), 1):
            if not raw:
                continue
            try:
                v.feed(json.loads(raw))
            except ValueError:
                v.problems.append({"seq": None, "session": None, "reason": f"bad_json_line_{n}"})
    db = d / "audit.sqlite"
    if db.exists():
        con = sqlite3.connect(db)
        try:
            rows, mx = con.execute("SELECT COUNT(*), COALESCE(MAX(seq),0) FROM events").fetchone()
            head = con.execute("SELECT hash FROM events WHERE seq=?", (v.seq,)).fetchone()
        except sqlite3.Error:
            rows, mx, head = -1, -1, None
        con.close()
        if mx != v.seq or rows != v.count:
            v.problems.append({"seq": mx, "session": None, "reason": "sqlite_mismatch_truncated_or_extra"})
        elif v.seq and (not head or head[0] != v.hash):
            v.problems.append({"seq": v.seq, "session": None, "reason": "sqlite_head_hash_mismatch"})
    return {"ok": not v.problems, "events": v.count, "head_seq": v.seq, "head_hash": v.hash, "problems": v.problems}


class Tail:
    """Synchronous incremental reader of audit.jsonl (used by the gateway before every B/C decision, spec 5.5).

    read_new() returns complete events appended since the last call and raises AuditError when the chain
    is broken (seq gap, prev mismatch, hash mismatch) so the caller can fail closed.
    """

    def __init__(self, directory: str | os.PathLike):
        self.path = Path(directory) / "audit.jsonl"
        self.offset = 0
        self.buf = b""
        self.v = ChainVerifier()

    def read_new(self) -> list[dict]:
        if not self.path.exists():
            return []
        size = self.path.stat().st_size
        if size < self.offset:
            raise AuditError("audit log shrank (truncated)")
        if size == self.offset:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            chunk = f.read(size - self.offset)
        self.offset = size
        data = self.buf + chunk
        lines = data.split(b"\n")
        self.buf = lines.pop()  # incomplete last line (or b"")
        out = []
        for raw in lines:
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except ValueError as exc:
                raise AuditError(f"unparseable audit line: {exc}") from exc
            if self.v.feed(ev):
                seq = ev.get("seq") if isinstance(ev, dict) else None
                raise AuditError(f"audit chain broken at seq {seq}: {self.v.problems[-1]['reason'] if self.v.problems else 'bad line'}")
            out.append(ev)
        return out
