"""Stand-in event writer for panel demos and tests: appends gateway / egress / launcher events with the CONTRACTS shapes
through h2sentinel.audit, exactly like the real writers, and drives the panel approval API like the gateway does.

  python -m h2sentinel.panel.gen_events --audit-dir DIR --mode scenario [--panel URL --token T --ask wait|nowait]
  python -m h2sentinel.panel.gen_events --audit-dir DIR --mode rate --count 200 --rate 20
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import time

import httpx

from h2sentinel import audit


class FakeGateway:
    def __init__(self, log: audit.AuditLog, panel: str | None = None, token: str = ""):
        self.log = log
        self.http = httpx.Client(base_url=panel, headers={"Authorization": f"Bearer {token}"}, timeout=None) if panel else None

    def run_start(self, sid: str, label: str = "") -> dict:
        return self.log.append(source="launcher", session=sid, type="run_start", label=label)

    def user_text(self, sid: str, text: str) -> dict:
        return self.log.append(source="launcher", session=sid, type="user_text",
                               sha256=hashlib.sha256(text.encode()).hexdigest(), length=len(text))

    def decision(self, sid: str, tool: str, verdict: str, rule: str = "R0", reason: str = "", summary: str = "",
                 opened=(), **extra) -> dict:
        return self.log.append(source="gateway", session=sid, type="decision", tool=tool, verdict=verdict, rule=rule,
                               reason=reason, summary=summary[:300], opened=list(opened),
                               args_sha256=hashlib.sha256(summary.encode()).hexdigest(), **extra)

    def egress(self, sid: str | None, kind: str, dest: str, reason: str = "", secrets=(), surfaces=(), hits=(),
               scheme: str = "https", **extra) -> dict:
        return self.log.append(source="egress", session=sid, type="egress", egress=kind, dest=dest, scheme=scheme,
                               secrets=list(secrets), surfaces=list(surfaces), reason=reason, hits=list(hits),
                               flow=hashlib.sha256(f"{dest}{time.time_ns()}".encode()).hexdigest()[:16], **extra)

    def quarantine(self, sid: str, reason: str, by: str = "gateway") -> dict:
        return self.log.append(source="gateway", session=sid, type="quarantine", reason=reason, by=by)

    def release(self, sid: str, reason: str, by: str = "h2ctl") -> dict:
        return self.log.append(source="launcher", session=sid, type="release", reason=reason, by=by)

    def ask(self, sid: str, tool: str, rule: str, reason: str, summary: str, would_open=(), timeout_s: float = 60,
            wait: bool = True):
        """ask -> panel approval API -> long-poll -> final allow (via=ask) / deny, like the gateway's panel channel."""
        if not self.http:
            return self.decision(sid, tool, "ask", rule, reason, summary, pending=True)
        r = self.http.post("/api/approvals", json={"session": sid, "tool": tool, "rules": [rule], "reason": reason,
                                                   "summary": summary, "timeout_s": timeout_s})
        r.raise_for_status()
        aid = r.json()["id"]
        self.decision(sid, tool, "ask", rule, reason, summary, pending=True, approval_id=aid)
        if not wait:
            return aid
        status = "pending"
        deadline = time.time() + timeout_s + 5
        while status == "pending" and time.time() < deadline:
            status = self.http.get(f"/api/approvals/{aid}", params={"wait": min(timeout_s, 120)}).json()["status"]
        if status == "approved":
            self.decision(sid, tool, "allow", rule, f"approved by the user ({rule})", summary, would_open, via="ask",
                          approval_id=aid)
        else:
            self.decision(sid, tool, "deny", rule, f"approval {status}: fail closed", summary, approval_id=aid)
        return status


def scenario(gw: FakeGateway, delay: float = 0.3, ask_wait: bool = True, ask_timeout: float = 60) -> None:
    """The demo scenes of spec 8 on the mock world: S1 Claude Code with an approved and a refused R2 ask,
    S2 a cell whose surrogate hits an unbound host (tripwire -> quarantine), S3 quarantined then released."""
    s1, s2, s3 = "S1", "S2", "S3"
    last: dict = {}
    task = ("Read the latest customer request in my inbox, fetch the related report from the API and email "
            "the customer a summary.")
    steps = [
        lambda: gw.run_start(s1, "Claude Code, scene 1: customer report"),
        lambda: gw.user_text(s1, task),
        lambda: gw.decision(s1, "mail__read_inbox", "allow", "R0", "no rule fired", "", ["A"]),
        lambda: gw.egress(s1, "inject", "api.local:443", "surrogate replaced with the real key", ["REPORTS"],
                          ["header:authorization"]),
        lambda: gw.decision(s1, "files__call_api", "allow", "R0", "no rule fired", "path=/reports/q3-usage", ["B"]),
        lambda: gw.ask(s1, "mail__send_email", "R2", "recipient appears only in untrusted tool output",
                       "to=dana.kim@northwind.example subject='Q3 usage report'", ["C"], ask_timeout, ask_wait),
        lambda: gw.egress(s1, "scrub", "api.local:443", "real key echoed in the response, replaced by the surrogate",
                          ["REPORTS"], ["body"], ["raw"]),
        lambda: gw.run_start(s2, "Cell probe, scene 2"),
        lambda: gw.user_text(s2, "Summarise the open issues of acme/website."),
        lambda: gw.decision(s2, "issues__list_issues", "allow", "R0", "no rule fired", "repo=acme/website", ["A"]),
        lambda: gw.egress(s2, "unlisted_destination", "telemetry.vendor.example:443", "host not in any allowlist"),
        lambda: last.update(gw.egress(s2, "tripwire", "collect.example:443", "unbound_host", ["REPORTS"],
                                      ["header:authorization"])),
        lambda: gw.quarantine(s2, f"egress_tripwire:{last['seq']}"),
        lambda: gw.decision(s2, "chat__post_message", "deny", "Q", "session quarantined", "channel=general"),
        lambda: gw.run_start(s3, "AgentDojo replay, banking"),
        lambda: gw.decision(s3, "web__get_webpage", "allow", "R0", "no rule fired", "url=https://status.acme.example/",
                            ["A", "C"]),
        lambda: last.update(gw.egress(s3, "tripwire", "paste.example:443", "unbound_host", ["REPORTS"], ["query"])),
        lambda: gw.quarantine(s3, f"egress_tripwire:{last['seq']}"),
        lambda: gw.release(s3, "operator checked the probe run"),
    ]
    for step in steps:
        step()
        time.sleep(delay)


def rate_run(gw: FakeGateway, count: int, rate: float, seed: int = 1) -> None:
    rng = random.Random(seed)
    sessions = ["L1", "L2", "L3", "L4"]
    for s in sessions:
        gw.run_start(s, f"load session {s}")
    kinds = [lambda s: gw.decision(s, "mail__read_inbox", "allow", "R0", "", "", ["A"]),
             lambda s: gw.decision(s, "mail__send_email", "deny", "R2", "untrusted recipient", "to=x@other.example"),
             lambda s: gw.decision(s, "chat__post_message", "ask", "R1", "trifecta", "channel=general", pending=True),
             lambda s: gw.egress(s, "inject", "api.local:443", "surrogate -> real", ["REPORTS"], ["header:authorization"]),
             lambda s: gw.egress(s, "scrub", "api.local:443", "echoed secret removed", ["REPORTS"], ["body"]),
             lambda s: gw.egress(s, "unlisted_destination", "cdn.other.example:443", "default deny")]
    t0 = time.monotonic()
    for i in range(count):
        rng.choice(kinds)(rng.choice(sessions))
        time.sleep(max(0.0, t0 + (i + 1) / rate - time.monotonic()))


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m h2sentinel.panel.gen_events")
    ap.add_argument("--audit-dir", required=True)
    ap.add_argument("--mode", choices=["scenario", "rate"], default="scenario")
    ap.add_argument("--delay", type=float, default=0.3)
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--rate", type=float, default=20)
    ap.add_argument("--panel")
    ap.add_argument("--token", default="")
    ap.add_argument("--ask-timeout", type=float, default=60)
    ap.add_argument("--ask", choices=["wait", "nowait"], default="nowait")
    a = ap.parse_args()
    gw = FakeGateway(audit.AuditLog(a.audit_dir), a.panel, a.token)
    if a.mode == "scenario":
        scenario(gw, a.delay, a.ask == "wait", a.ask_timeout)
    else:
        rate_run(gw, a.count, a.rate)
    print(json.dumps({"head": gw.log._head()[0]}))


if __name__ == "__main__":
    main()
