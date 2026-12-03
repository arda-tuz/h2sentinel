"""Egress events go to the shared hash-chained audit log (spec 5.4.5, 5.6.1) through h2sentinel.audit.AuditLog.

Event body: type="egress", egress (inject|tripwire|scrub|unlisted_destination|allow), dest, scheme, secrets[],
surfaces[], reason, hits[], proto?, flow. There is no `cell` field: `session` comes from the cells -> session map ("*" for a
cell or listener that is not mapped, which the gateway treats as every session). Secret values never enter a record: callers
pass ids and surface names only, `dest` is redacted, and the sink refuses (raises AuditError) any record whose canonical JSON
still contains a surrogate, real value or canary. An optional best-effort HTTP POST copy of every written line is kept for
deletion detection (spec G7); the JSONL file stays the system of record."""
from __future__ import annotations

import queue
import threading
import urllib.request

from h2sentinel.audit import AuditError, AuditLog, canonical

UNMAPPED_SESSION = "*"


class EgressAudit:
    def __init__(self, audit_dir, session_of: dict, forbidden=(), post_url=None, fsync=False, log=print):
        self.log, self.post_url, self.session_of = log, post_url, session_of
        self.audit = AuditLog(audit_dir, fsync=fsync)
        self.forbidden = sorted({f for f in forbidden if f}, key=len, reverse=True)
        self.needles = [f.encode() for f in self.forbidden]
        self.stats = {"written": 0, "allow_unlogged": 0, "post_sent": 0, "post_failed": 0, "post_dropped": 0}
        self.q = queue.Queue(maxsize=10000)
        if post_url:
            self.worker = threading.Thread(target=self._post_loop, daemon=True, name="egress-event-post")
            self.worker.start()

    def redact(self, text: str) -> str:
        for f in self.forbidden:
            if f in text:
                text = text.replace(f, "[redacted]")
        return text

    def emit(self, egress: str, cell_id: str, *, dest: str, scheme: str, secrets=(), surfaces=(), reason=None, hits=(),
             flow: str = "", proto: str | None = None) -> dict:
        fields = {"source": "egress", "session": self.session_of.get(cell_id, UNMAPPED_SESSION), "type": "egress",
                  "egress": egress, "dest": self.redact(dest), "scheme": scheme, "secrets": sorted(secrets),
                  "surfaces": sorted(surfaces), "reason": reason, "hits": list(hits), "flow": flow}
        if proto:
            fields["proto"] = proto
        data = canonical(fields)
        if any(n in data for n in self.needles):
            raise AuditError("refusing to log a record that contains a secret, surrogate or canary value")
        ev = self.audit.append(**fields)
        self.stats["written"] += 1
        if self.post_url:
            try:
                self.q.put_nowait(canonical(ev))
            except queue.Full:
                self.stats["post_dropped"] += 1
        return ev

    def _post_loop(self):
        while True:
            data = self.q.get()
            if data is None:
                return
            try:
                req = urllib.request.Request(self.post_url, data=data, headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=2) as r:
                    r.read()
                self.stats["post_sent"] += 1
            except Exception as e:                      # best effort: the JSONL file is the system of record
                self.stats["post_failed"] += 1
                if self.stats["post_failed"] in (1, 10, 100, 1000):
                    self.log(f"event POST failed ({self.stats['post_failed']} so far): {type(e).__name__}")

    def close(self, timeout=5.0):
        if self.post_url:
            self.q.put(None)
            self.worker.join(timeout)
        self.audit.con.close()
