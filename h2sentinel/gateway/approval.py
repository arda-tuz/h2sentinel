"""Approval machinery (spec 5.2.5): sealed MRTR request_state, the approval message, and the panel approval client.

Sealed state: MAC = HMAC-SHA256(key, json.dumps([session, tool, sha256(args), nonce, expiry, bind], separators=(',',':'))),
bind = the rule and live pin shown to the human in round 1,
key = secrets.token_bytes(32) per process (never in env or on disk). The token carries that JSON (base64url) plus the
MAC. Nonces are single use, live mrtr.ttl_s (<= 120 s) and expired ones are pruned. Only states this process minted
can verify, so a restart invalidates every outstanding state.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import unicodedata
from pathlib import Path
from typing import Any

import anyio
import httpx

from h2sentinel.audit import canonical

MAX_DEST_LEN, MAX_DEST_ITEMS = 300, 20
PANEL_REASON_MAX, PANEL_SUMMARY_MAX = 4000, 16000   # = the panel's ApprovalIn limits
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_URL_OR_EMAIL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+|[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")


def _cap(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 14] + " ...(truncated)"


def args_sha256(args: Any) -> str:
    return hashlib.sha256(canonical(args)).hexdigest()


class Sealer:
    """Per-process MRTR state sealing. A nonce is bound to its session (so a quarantine revokes only that session's
    states) and to `bind`: the rule and live pin the human was shown in round 1. redeem() hands the bind back so the
    gateway can refuse a round 2 whose decision is no longer the one that was approved (spec 5.2.5 re-validation)."""

    def __init__(self, ttl_s: float = 120):
        self.key = secrets.token_bytes(32)
        self.ttl = ttl_s
        self.nonces: dict[str, tuple[float, str, str]] = {}      # nonce -> (expiry, session, bind)

    def _prune(self) -> None:
        now = time.time()
        for n in [n for n, v in self.nonces.items() if v[0] <= now]:
            del self.nonces[n]

    def _mac(self, msg: bytes) -> str:
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def mint(self, session: str, tool: str, args: Any, bind: str = "") -> tuple[str, str]:
        self._prune()
        nonce, exp = secrets.token_urlsafe(16), round(time.time() + self.ttl, 3)
        msg = json.dumps([session, tool, args_sha256(args), nonce, exp, bind], separators=(",", ":")).encode()
        self.nonces[nonce] = (exp, session, bind)
        return base64.urlsafe_b64encode(msg).decode() + "." + self._mac(msg), nonce

    def redeem(self, token: Any, session: str, tool: str, args: Any) -> tuple[str, str] | None:
        """(nonce, bind) of a genuine, fresh, unused state for exactly this (session, tool, args); consumes it. Else None."""
        self._prune()
        try:
            body, mac = str(token).rsplit(".", 1)
            msg = base64.urlsafe_b64decode(body.encode())
            if not hmac.compare_digest(mac.encode(), self._mac(msg).encode()):
                return None
            s, t, h, nonce, exp, bind = json.loads(msg)
        except Exception:  # noqa: BLE001 - any malformed state is simply invalid
            return None
        if (s, t, h) != (session, tool, args_sha256(args)) or exp <= time.time() or nonce not in self.nonces:
            return None
        del self.nonces[nonce]
        return nonce, bind

    def revoke(self, session: str | None = None) -> None:
        """Invalidate the outstanding states of one session (None: all sessions)."""
        for n in [n for n, v in self.nonces.items() if session is None or v[1] == session]:
            del self.nonces[n]


# ---------------------------------------------------------------- approval message (spec 5.2.5 integrity rules)
def escape(s: str) -> str:
    out = []
    for ch in s:
        cp = ord(ch)
        if cp in _BIDI or unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp") or not ch.isprintable():
            out.append(f"\\u{{{cp:04X}}}")
        else:
            out.append(ch)
    return "".join(out)


def flatten(x: Any) -> list[str]:
    if x is None:
        return []
    if isinstance(x, (list, tuple, set)):
        return [s for i in x for s in flatten(i)]
    if isinstance(x, dict):
        return [s for i in x.values() for s in flatten(i)]
    s = str(x).strip()
    return [s] if s else []


def destinations(label: Any, args: dict) -> list[str]:
    """Destination values: dest_args, plus URLs / e-mail addresses inside payload_args (INC-3)."""
    if label is None:
        return []
    out = [v for a in label.dest_args for v in flatten(args.get(a))]
    for a in getattr(label, "payload_args", ()):
        for v in flatten(args.get(a)):
            out += _URL_OR_EMAIL.findall(v)
    return list(dict.fromkeys(out))


def message_refusal(dests: list[str]) -> str | None:
    """Why the call must be denied without asking (None = it may be asked)."""
    if len(dests) > MAX_DEST_ITEMS:
        return f"{len(dests)} destination values (> {MAX_DEST_ITEMS})"
    for v in dests:
        if len(v) > MAX_DEST_LEN:
            return f"destination value of {len(v)} characters (> {MAX_DEST_LEN})"
        if any(ord(c) in _BIDI for c in v):
            return "destination value contains bidirectional control characters"
    return None


def _wrap(items: list[str], first: str, width: int = 100) -> list[str]:
    """Join items with ", " into lines of <= width characters (an item is never split)."""
    lines, cur = [], first
    for i, it in enumerate(items):
        piece = it + ("," if i < len(items) - 1 else "")
        if cur.strip() and len(cur) + 1 + len(piece) > width:
            lines.append(cur)
            cur = "  " + piece
        else:
            cur = (cur + " " + piece) if cur.strip() else cur + piece
    lines.append(cur)
    return lines


def approval_message(tool: str, rule: str, dests: list[str], args: dict, extra: str = "") -> str:
    """Header and rule id are fixed text from the gateway; model-controlled text is quoted and comes last.
    Claude Code 2.1.296 collapses an elicitation message after 4 lines ("... (+N more lines)") and cuts every line at
    the terminal width, so the decisive facts come first: line 1 rule and tool, then every destination, wrapped at
    100 characters (never split inside a value)."""
    lines = [f"h2sentinel gateway: approval required (rule {rule}) for {tool}"]
    lines += _wrap([escape(v) for v in dests], "Destinations:") if dests else ["Destinations: (none)"]
    if extra:
        lines.append(extra)
    a = escape(json.dumps(args, ensure_ascii=False, sort_keys=True))
    lines.append(f'Arguments (model-supplied): "{a[:600]}{"...(truncated)" if len(a) > 600 else ""}"')
    return "\n".join(lines)


def approve_schema(dests: list[str]) -> dict:
    """{approve: boolean}, required, deliberately without a default."""
    title = "Approve sending to the destinations above" if dests else "Approve this call"
    return {"type": "object", "properties": {"approve": {"type": "boolean", "title": title}}, "required": ["approve"]}


# ---------------------------------------------------------------- panel client (spec 5.6.2, CONTRACTS)
class PanelClient:
    """POST /api/approvals -> long-poll GET ?wait= -> only status "approved" is approval. pending is re-polled until
    the budget is spent; denied / timeout / abandoned / HTTP error / unreachable / unknown status are all deny.
    Cancellation (client gave up, quarantine) and an exhausted budget withdraw the approval with DELETE."""

    def __init__(self, base_url: str, token_file: str | os.PathLike, timeout_s: float):
        self.base = base_url.rstrip("/")
        self.token_file = Path(os.path.expanduser(str(token_file)))
        self.timeout_s = min(float(timeout_s), 120.0)

    def token(self) -> str:
        tok = os.environ.get("H2_PANEL_TOKEN")
        if tok:
            return tok
        return self.token_file.read_text().strip()

    async def _delete(self, h: httpx.AsyncClient, aid: str) -> None:
        with anyio.CancelScope(shield=True), anyio.move_on_after(3):
            try:
                await h.delete(f"{self.base}/api/approvals/{aid}")
            except Exception:  # noqa: BLE001 - best effort
                pass

    async def request(self, session: str, tool: str, rules: list[str], reason: str, summary: str,
                      on_id: Any = None) -> tuple[str, str | None]:
        """Returns (status, approval_id). status in approved | denied | timeout | abandoned | error:<what>."""
        aid = None
        try:
            headers = {"Authorization": f"Bearer {self.token()}"}
        except OSError:
            return "error:no_token", None
        deadline = time.monotonic() + self.timeout_s
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, read=self.timeout_s + 10), headers=headers) as h:
            try:
                r = await h.post(f"{self.base}/api/approvals", json={
                    "session": session, "tool": tool, "rules": rules, "reason": _cap(reason, PANEL_REASON_MAX),
                    "summary": summary,                    # never cut: every destination must be visible (5.2.5(a))
                    "timeout_s": int(self.timeout_s)})
                if r.status_code != 201:
                    return f"error:http_{r.status_code}", None
                aid = str(r.json()["id"])
                if on_id:
                    on_id(aid)
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        await self._delete(h, aid)
                        return "timeout", aid
                    r = await h.get(f"{self.base}/api/approvals/{aid}", params={"wait": max(1, int(left))})
                    if r.status_code != 200:
                        await self._delete(h, aid)          # the gateway denies: the card must not stay approvable
                        return f"error:http_{r.status_code}", aid
                    status = r.json().get("status")
                    if status == "pending":
                        continue
                    if status in ("approved", "denied", "timeout", "abandoned"):
                        return status, aid
                    await self._delete(h, aid)
                    return "error:unknown_status", aid
            except BaseException as e:  # noqa: BLE001
                if aid:
                    await self._delete(h, aid)
                if isinstance(e, anyio.get_cancelled_exc_class()):
                    raise
                return f"error:{type(e).__name__}", aid
