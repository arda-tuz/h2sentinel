"""H2 live panel (spec 5.6.2): tails the shared audit log, serves a FastAPI + htmx (SSE) UI and the approval API.

Run: python -m h2sentinel.panel [--port 19300] [--audit-dir DIR]   (binds 127.0.0.1 only)

Environment:
  PANEL_AUDIT_DIR           audit directory (default paths.AUDIT_DIR)
  H2_PANEL_TOKEN            bearer token of the gateway-facing API (else paths.PANEL_TOKEN_FILE; empty = API disabled)
  H2_PANEL_COOKIE           browser session key (else <H2_SECRETS_DIR>/panel.cookie; else generated and printed to stderr)
  PANEL_VERIFY_S            full chain re-verification interval (default 10)
  PANEL_POLL_MS             audit tail poll interval (default 20)
  PANEL_ALLOW_API_DECISION  "1" enables POST /api/approvals/{id}/decision (tests only)
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import unicodedata
from collections import Counter, deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from h2sentinel import audit, paths

HERE = Path(__file__).parent
AUDIT_DIR = Path(os.environ.get("PANEL_AUDIT_DIR") or paths.AUDIT_DIR)
POLL_S = float(os.environ.get("PANEL_POLL_MS", "20")) / 1000
VERIFY_EVERY_S = float(os.environ.get("PANEL_VERIFY_S", "10"))
ALLOW_API_DECISION = os.environ.get("PANEL_ALLOW_API_DECISION") == "1"
FEED_MAX = 300
COOKIE = "h2_panel"
AXES = {"A": "untrusted", "B": "sensitive", "C": "external"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors ")
# The demo console (demo/console) shows the panel in a frame. Only a loopback origin can be named, and only by the operator's
# environment; without it the panel refuses every frame, as before.
_FRAME = os.environ.get("PANEL_FRAME_ANCESTORS", "")
CSP += _FRAME if re.fullmatch(r"http://(127\.0\.0\.1|localhost):\d{2,5}", _FRAME) else "'none'"
SRI = {"htmx": "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg",
       "sse": "sha384-A986SAtodyH8eg8x8irJnYUk7i9inVQqYigD6qZ9evobksGNIXfeFvDwLSHcp31N"}


def _secret(env: str, file: Path) -> str:
    v = os.environ.get(env, "").strip()
    if v:
        return v
    try:
        return file.read_text().strip()
    except OSError:
        return ""


TOKEN = _secret("H2_PANEL_TOKEN", paths.PANEL_TOKEN_FILE)
UI_KEY = _secret("H2_PANEL_COOKIE", paths.SECRETS_DIR / "panel.cookie")
if not UI_KEY:  # standalone run without h2ctl: generate a key and show it only on this terminal
    UI_KEY = secrets.token_urlsafe(24)
    print(f"h2sentinel panel: no panel.cookie found; open /login?key={UI_KEY} on this panel", file=sys.stderr, flush=True)

_HIDDEN = {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"}


def visible(s) -> str:
    """Control, format (bidi, zero-width) and private-use characters become \\u{XXXX}: what you approve is what you see."""
    return "".join(f"\\u{{{ord(ch):04X}}}" if unicodedata.category(ch) in _HIDDEN else ch for ch in str(s))


def hms(ts) -> str:
    ts = float(ts or 0)
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int(ts % 1 * 1000):03d}"


EGRESS_SEV = {"tripwire": "alarm", "unlisted_destination": "deny", "blocked": "deny", "inject": "inject", "scrub": "scrub",
              "allow": "allow"}
APPROVAL_SEV = {"approved": "allow", "denied": "deny", "timeout": "deny", "abandoned": "info"}


def tag(ev: dict) -> tuple[str, str, str]:
    """(badge class, label, row severity) for a feed row; tolerant of missing fields (events come from other processes)."""
    t = ev.get("type")
    if t == "decision":
        v = str(ev.get("verdict", "?"))
        return v, v, v if v in ("allow", "ask", "deny") else "info"
    if t == "egress":
        e = str(ev.get("egress", "?"))
        return e, {"unlisted_destination": "unlisted dest"}.get(e, e.replace("_", " ")), EGRESS_SEV.get(e, "info")
    if t == "approval":
        o = str(ev.get("outcome", "?"))
        return "ap-" + o, o, APPROVAL_SEV.get(o, "info")
    if t == "quarantine":
        return "quarantine", "quarantine", "quarantine"
    if t == "release":
        return "release", "release", "allow"
    return "info", str(t).replace("_", " "), "info"


def counter_key(ev: dict) -> str | None:
    """Namespaced counter an event bumps: decision:<verdict>, egress:<kind>, approval:<outcome>, quarantine."""
    t = ev.get("type")
    field = {"decision": "verdict", "egress": "egress", "approval": "outcome"}.get(t)
    if field:
        return f"{t}:{ev.get(field)}"
    return "quarantine" if t == "quarantine" else None


env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]))
env.filters.update(hms=hms, vis=visible)
env.globals.update(tag=tag, AXES=AXES, SRI=SRI)
parts = env.get_template("parts.html").module


class Hub:
    """Fan-out of (event, html, id) to SSE subscribers; a subscriber whose queue overflows is dropped (its stream ends,
    the browser reconnects and gets a fresh snapshot)."""

    def __init__(self):
        self.subs: set[asyncio.Queue] = set()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self.subs.add(q)
        return q

    def publish(self, name: str, data: str, eid=None) -> None:
        for q in list(self.subs):
            try:
                q.put_nowait((name, data, eid))
            except asyncio.QueueFull:
                self.subs.discard(q)


def new_session(sid: str, ts: float) -> dict:
    return {"id": sid, "label": "", "last": ts, "axes": dict.fromkeys(AXES), "n": Counter(), "quarantine": None,
            "released": None, "user_text": 0}


class State:
    """Everything the UI shows, derived from audit.jsonl (the only event input) plus the approvals table."""

    def __init__(self, log: audit.AuditLog):
        self.log = log
        self.hub = Hub()
        self.waiters: dict[str, asyncio.Event] = {}
        self.reset()

    def reset(self) -> None:
        self.feed: deque = deque(maxlen=FEED_MAX)
        self.sessions: dict[str, dict] = {}
        self.counters: Counter = Counter()
        self.chain = audit.ChainVerifier()
        self.offset, self.buf = 0, b""

    # ---- ingest -------------------------------------------------------------------------------------------------
    def ingest(self, ev: dict) -> None:
        self.chain.feed(ev)
        self.feed.append(ev)
        key = counter_key(ev)
        if key:
            self.counters[key] += 1
        sid = str(ev.get("session") or "-")
        s = self.sessions.get(sid) or self.sessions.setdefault(sid, new_session(sid, ev.get("ts", 0)))
        s["last"] = ev.get("ts", s["last"])
        t = ev.get("type")
        if t in ("session", "run_start"):
            s["label"] = str(ev.get("label") or s["label"])
            if t == "run_start":  # spec 5.5: only quarantine / release events after the last run_start count
                s["quarantine"], s["released"] = None, None
        elif t == "user_text":
            s["user_text"] += 1
        elif t == "decision":
            s["n"][ev.get("verdict")] += 1
            for ax in ev.get("opened") or []:
                if ax in AXES and not s["axes"][ax]:
                    s["axes"][ax] = {"seq": ev.get("seq"), "tool": ev.get("tool", "?")}
        elif t == "quarantine":
            s["quarantine"] = {"seq": ev.get("seq"), "reason": ev.get("reason", ""), "by": ev.get("by", "")}
        elif t == "release":
            if s["quarantine"]:
                s["released"] = {"seq": ev.get("seq"), "by": ev.get("by", "")}
            s["quarantine"] = None
        elif key == "egress:tripwire":
            s["n"]["alarm"] += 1

    def quarantined(self) -> list[str]:
        return [sid for sid, s in self.sessions.items() if s["quarantine"]]

    def sessions_view(self) -> list[dict]:
        bad = {p["session"]: p for p in reversed(self.chain.problems) if p.get("session")}
        out = []
        for s in self.sessions.values():
            if s["id"] == "-" and not any(s["axes"].values()) and not s["quarantine"]:
                continue  # session-less events (e.g. an unmapped egress cell) stay in the feed only
            n_open = sum(1 for v in s["axes"].values() if v)
            order: dict = {}  # opening order; axes opened by the same event are shown together ("A+C")
            for ax, o in sorted(((ax, o) for ax, o in s["axes"].items() if o), key=lambda x: x[1]["seq"] or 0):
                g = order.setdefault(o["seq"], {"seq": o["seq"], "tool": o["tool"], "axes": ""})
                g["axes"] += ("+" if g["axes"] else "") + ax
            decisions = sum(s["n"][v] for v in ("allow", "ask", "deny"))
            sev = 0 if s["quarantine"] else 1 if s["id"] in bad else 2 if n_open == 3 else 3
            out.append({**s, "n_open": n_open, "order": list(order.values()), "bad": bad.get(s["id"]), "sev": sev,
                        "no_user_text": decisions > 0 and not s["user_text"]})
        out.sort(key=lambda x: (x["sev"], -x["last"]))
        return out

    def chain_view(self) -> dict:
        c = self.chain
        first = c.problems[0]["seq"] if c.problems else None
        return {"ok": not c.problems, "events": c.count, "head": c.hash[:8], "first_bad": first, "problems": c.problems[:3]}

    def pending(self) -> list[dict]:
        rows = self.log.con.execute("SELECT id,session,tool,rules,reason,summary,expires FROM approvals "
                                    "WHERE status='pending' ORDER BY created").fetchall()
        cols = ("id", "session", "tool", "rules", "reason", "summary", "expires")
        return [{**dict(zip(cols, r, strict=True)), "rules": json.loads(r[3] or "[]")} for r in rows]

    # ---- rendering ----------------------------------------------------------------------------------------------
    def aggregates(self) -> dict:
        return {"counters": parts.counters(self.counters),
                "status": parts.status(self.counters, self.chain_view(), len(self.quarantined())),
                "sessions": parts.sessions(self.sessions_view())}

    def html(self) -> dict:
        return {**self.aggregates(), "approvals": parts.approvals(self.pending())}

    def snapshot(self) -> str:
        rows = "".join(parts.feed_row(e) for e in reversed(self.feed))
        return "".join(f'<div hx-swap-oob="innerHTML:#{k}">{v}</div>' for k, v in {"feed": rows, **self.html()}.items())

    def publish_aggregates(self) -> None:
        for k, v in self.aggregates().items():
            self.hub.publish(k, v)

    def publish_approvals(self) -> None:
        self.hub.publish("approvals", parts.approvals(self.pending()))

    # ---- tailer -------------------------------------------------------------------------------------------------
    def read_new(self) -> list[dict] | None:
        """Complete new lines of audit.jsonl as events; None when the file shrank (truncated or replaced)."""
        p = self.log.jsonl
        size = p.stat().st_size if p.exists() else 0
        if size < self.offset:
            return None
        if size == self.offset:
            return []
        with open(p, "rb") as f:
            f.seek(self.offset)
            data = self.buf + f.read(size - self.offset)
        self.offset = size
        *lines, self.buf = data.split(b"\n")
        out = []
        for raw in lines:
            if raw:
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    self.note_problem("bad_json_line")
        return out

    def apply(self, new: list[dict]) -> None:
        q_before = set(self.quarantined())
        for ev in new:
            self.ingest(ev)
            self.hub.publish("feed", parts.feed_row(ev, new=True), ev.get("seq"))
        if new:
            self.publish_aggregates()
        for sid in set(self.quarantined()) - q_before:
            try:
                self.abandon_session(sid)
            except audit.AuditError as exc:  # the gateway still DELETEs and re-checks quarantine after any approval
                print(f"h2sentinel panel: could not withdraw approvals of {sid}: {exc}", file=sys.stderr, flush=True)

    def note_problem(self, reason: str, seq: int | None = None) -> None:
        """Record a panel-side chain problem once per reason (a persistent fault must not grow the list without bound)."""
        if not any(p["reason"] == reason for p in self.chain.problems):
            self.chain.problems.append({"seq": seq, "session": None, "reason": reason})

    async def tail(self) -> None:
        last_verify, errors = time.monotonic(), 0
        while True:
            await asyncio.sleep(POLL_S * min(50, 2 ** errors))   # back off up to 1 s on repeated errors
            try:
                last_verify = await self.tail_once(last_verify)
                errors = 0
            except Exception as exc:  # never let one bad line or I/O error stop the live view
                self.note_problem(f"panel_tail_error:{type(exc).__name__}")
                if errors == 0:
                    print(f"h2sentinel panel: tail error: {exc!r}", file=sys.stderr, flush=True)
                errors = min(errors + 1, 6)

    async def tail_once(self, last_verify: float) -> float:
        new = self.read_new()
        if new is None:  # truncation: rebuild everything and resync all clients
            self.reset()
            for ev in self.read_new() or []:
                self.ingest(ev)
            self.chain.problems.append({"seq": self.chain.seq, "session": None, "reason": "file_truncated"})
            self.hub.publish("snapshot", self.snapshot())
            return last_verify
        self.apply(new)
        if time.monotonic() - last_verify >= VERIFY_EVERY_S:
            last_verify = time.monotonic()
            if await self.reverify():
                self.publish_aggregates()
        return last_verify

    async def reverify(self) -> bool:
        """Full re-verification (JSONL + SQLite cross-check) in a thread; True when the visible chain status changed."""
        before = self.chain.problems[:]
        res = await asyncio.to_thread(audit.verify, self.log.dir)
        keep = [p for p in self.chain.problems if p["seq"] and p["seq"] > res["head_seq"]]
        self.chain.problems = res["problems"] + keep
        return before != self.chain.problems

    # ---- approvals broker -----------------------------------------------------------------------------------------
    def create_approval(self, a: "ApprovalIn") -> dict:
        aid, now = secrets.token_urlsafe(16), time.time()
        self.log.con.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                             (aid, a.session, a.tool, json.dumps(a.rules), a.reason, a.summary, now, now + a.timeout_s,
                              "pending", None, None))
        self.log.con.commit()
        self.waiters[aid] = asyncio.Event()
        self.publish_approvals()
        return {"id": aid, "status": "pending", "expires_at": now + a.timeout_s}

    def resolve(self, aid: str, outcome: str, by: str) -> bool:
        """pending -> outcome. The audit event is written first, then the status (never act without a record).

        Lock order is audit flock -> SQLite write lock; no SQLite write transaction is open while append() runs.
        Nothing awaits in here and the panel is single-threaded asyncio, so check-then-write is atomic.
        Raises audit.AuditError when the record could not be written; the approval then stays pending (fail closed).
        """
        con = self.log.con
        row = con.execute("SELECT session, tool FROM approvals WHERE id=? AND status='pending'", (aid,)).fetchone()
        if row is None:
            return False
        self.log.append(source="panel", session=row[0], type="approval", approval_id=aid, tool=row[1],
                        outcome=outcome, by=by)
        con.execute("UPDATE approvals SET status=?, decided=?, by=? WHERE id=?", (outcome, time.time(), by, aid))
        con.commit()
        waiter = self.waiters.pop(aid, None)   # a decided approval needs no waiter any more (bounded memory)
        if waiter is not None:
            waiter.set()
        self.publish_approvals()
        return True

    def status_of(self, aid: str) -> dict | None:
        r = self.log.con.execute("SELECT status, by, expires FROM approvals WHERE id=?", (aid,)).fetchone()
        return None if r is None else {"id": aid, "status": r[0], "by": r[1], "expires_at": r[2]}

    def expire_due(self) -> None:
        for (aid,) in self.log.con.execute("SELECT id FROM approvals WHERE status='pending' AND expires<=?",
                                           (time.time(),)).fetchall():
            self.resolve(aid, "timeout", "panel-timeout")

    def abandon_session(self, sid: str) -> None:
        """A quarantined session's pending approvals are withdrawn so nobody approves them (the gateway also DELETEs)."""
        for (aid,) in self.log.con.execute("SELECT id FROM approvals WHERE status='pending' AND session=?",
                                           (sid,)).fetchall():
            self.resolve(aid, "abandoned", "panel-quarantine")

    async def sweep(self) -> None:
        while True:
            await asyncio.sleep(0.25)
            try:
                self.expire_due()
            except audit.AuditError as exc:
                print(f"h2sentinel panel: approval timeout not recorded: {exc}", file=sys.stderr, flush=True)


class ApprovalIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    session: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=256)
    rules: list[str] = Field(default_factory=list, max_length=8)
    reason: str = Field(default="", max_length=4000)
    summary: str = Field(default="", max_length=16000)  # 20 targets x 300 chars + args + a 4000-char pin diff, uncut (5.2.5)
    timeout_s: float = Field(default=60, gt=0, le=120)


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = app.state.p = State(audit.AuditLog(AUDIT_DIR))
    for ev in state.read_new() or []:  # replay history, then full verify incl. the SQLite cross-check
        state.ingest(ev)
    await state.reverify()
    tasks = [asyncio.create_task(state.tail()), asyncio.create_task(state.sweep())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])  # DNS-rebinding guard
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


class SecurityHeaders:
    """Pure ASGI middleware (BaseHTTPMiddleware interferes with SSE disconnects, spec 13.14)."""
    HEADERS = [(b"content-security-policy", CSP.encode()), (b"x-content-type-options", b"nosniff"),
               (b"referrer-policy", b"no-referrer"), (b"cross-origin-resource-policy", b"same-origin")]

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_with_headers(msg):
            if msg["type"] == "http.response.start":
                msg["headers"] = [*msg.get("headers", []), *self.HEADERS]
            await send(msg)
        await self.app(scope, receive, send_with_headers if scope["type"] == "http" else send)


app.add_middleware(SecurityHeaders)


def get_state(request: Request) -> State:
    return request.app.state.p


def api_auth(request: Request) -> None:
    got = request.headers.get("authorization", "")
    if not TOKEN or not secrets.compare_digest(got.encode(), f"Bearer {TOKEN}".encode()):
        raise HTTPException(401, "bad or missing bearer token")


def has_cookie(request: Request) -> bool:
    return secrets.compare_digest(request.cookies.get(COOKIE, "").encode(), UI_KEY.encode())


def csrf_token() -> str:
    """Per-page token, stateless (survives a panel restart): nonce + HMAC(session key, nonce)."""
    nonce = secrets.token_urlsafe(16)
    return nonce + "." + hmac.new(UI_KEY.encode(), b"csrf:" + nonce.encode(), hashlib.sha256).hexdigest()


def csrf_ok(token: str) -> bool:
    nonce, _, mac = token.partition(".")
    want = hmac.new(UI_KEY.encode(), b"csrf:" + nonce.encode(), hashlib.sha256).hexdigest()
    return bool(nonce) and secrets.compare_digest(mac.encode(), want.encode())


def same_origin(request: Request) -> bool:
    """Origin must be present and equal to Host (a missing Origin is refused, spec 13.14)."""
    origin = request.headers.get("origin")
    return bool(origin) and urlparse(origin).netloc == request.headers.get("host")


def ui_auth(request: Request) -> None:
    """Browser actions: session cookie + per-page CSRF token + HX-Request + same Origin; every failure is 403."""
    if not (has_cookie(request) and request.headers.get("hx-request") == "true" and same_origin(request)
            and csrf_ok(request.headers.get("x-csrf-token", ""))):
        raise HTTPException(403, "panel session, CSRF token or same-origin check failed")


def page(html: str, status: int = 200, **headers) -> HTMLResponse:
    return HTMLResponse(html, status, headers={"Cache-Control": "no-store", **headers})


def with_cookie(resp):
    resp.set_cookie(COOKIE, UI_KEY, httponly=True, samesite="strict", path="/")
    return resp


# ---- UI -----------------------------------------------------------------------------------------------------------
@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, key: str = ""):
    if key:
        if not secrets.compare_digest(key.encode(), UI_KEY.encode()):
            return page(env.get_template("login.html").render(error="That key is not valid for this panel."), 403)
        # meta refresh, not a redirect: the follow-up request is same-site, so the SameSite=Strict cookie is sent
        return with_cookie(page(env.get_template("login.html").render(entering=True)))
    return page(env.get_template("login.html").render())


@app.post("/login")
async def login_submit(request: Request, key: str = Form("")):
    if not same_origin(request):
        raise HTTPException(403, "cross-origin login refused")
    if not secrets.compare_digest(key.strip().encode(), UI_KEY.encode()):
        return page(env.get_template("login.html").render(error="That key is not valid for this panel."), 403)
    return with_cookie(RedirectResponse("/", 303, headers={"Cache-Control": "no-store"}))


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    if not has_cookie(request):
        return RedirectResponse("/login", 303)
    s = get_state(request)
    feed = list(reversed(s.feed))
    return page(env.get_template("index.html").render(feed=feed, **s.html(), csrf=csrf_token()))


@app.get("/stream")
async def stream(request: Request):
    if not has_cookie(request):
        raise HTTPException(403, "panel session required")
    s = get_state(request)
    q = s.hub.subscribe()  # subscribe + snapshot in one sync step: no event can fall between them
    first = s.snapshot()

    def frame(name, data, eid=None):
        body = "".join(f"data: {ln}\n" for ln in data.splitlines() or [""])
        return f"event: {name}\n" + (f"id: {eid}\n" if eid else "") + body + "\n"

    async def gen():
        try:
            yield "retry: 2000\n\n" + frame("snapshot", first)
            while q in s.hub.subs:  # an overflowed subscriber is dropped: end the stream so the browser reconnects
                try:
                    yield frame(*await asyncio.wait_for(q.get(), 15))
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                await asyncio.sleep(0)  # let connection_lost run, so a burst is not written into a closed socket
        finally:
            s.hub.subs.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/ui/approvals/{aid}", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
async def ui_decide(request: Request, aid: str, action: str = Form(...)):
    if action not in ("approve", "deny"):
        raise HTTPException(422, "action must be approve or deny")
    s = get_state(request)
    try:
        s.resolve(aid, "approved" if action == "approve" else "denied", "panel-ui")
    except audit.AuditError:
        raise HTTPException(503, "audit write failed; the approval stays pending") from None
    return parts.approvals(s.pending())


@app.post("/ui/release", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
async def ui_release(request: Request, session: str = Form(..., max_length=128)):
    """Operator lifts a session quarantine (out of band for the agent); writes a release event like h2ctl does."""
    s = get_state(request)
    if session not in s.quarantined():
        raise HTTPException(409, "session is not quarantined")
    try:
        s.log.append(source="panel", session=session, type="release", by="panel-ui",
                     reason="operator released the quarantine in the panel")
    except audit.AuditError:
        raise HTTPException(503, "audit write failed; the session stays quarantined") from None
    s.apply(s.read_new() or [])
    return parts.sessions(s.sessions_view())


@app.post("/ui/verify", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
async def ui_verify(request: Request):
    s = get_state(request)
    await s.reverify()
    s.publish_aggregates()
    return parts.status(s.counters, s.chain_view(), len(s.quarantined()))


# ---- JSON API (gateway / launcher / tests) -------------------------------------------------------------------------
@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/api/state", dependencies=[Depends(api_auth)])
async def api_state(request: Request):
    s = get_state(request)
    return {"counters": dict(s.counters), "chain": s.chain_view(), "pending": s.pending(),
            "quarantined": s.quarantined(), "feed_len": len(s.feed),
            "sessions": [{k: v for k, v in x.items() if k != "order"} | {"n": dict(x["n"])} for x in s.sessions_view()]}


@app.get("/api/verify", dependencies=[Depends(api_auth)])
async def api_verify(request: Request):
    return await asyncio.to_thread(audit.verify, get_state(request).log.dir)


@app.post("/api/approvals", status_code=201, dependencies=[Depends(api_auth)])
async def api_create(request: Request, a: ApprovalIn):
    s = get_state(request)
    if a.session in s.quarantined():  # a quarantined session gets no approvals (rule Q never asks)
        raise HTTPException(409, "session is quarantined")
    return s.create_approval(a)


@app.get("/api/approvals/{aid}", dependencies=[Depends(api_auth)])
async def api_get(request: Request, aid: str, wait: float = 0):
    """Long-poll: returns as soon as the approval leaves 'pending', or after `wait` seconds (max 120)."""
    s = get_state(request)
    r = s.status_of(aid)
    if r is None:
        raise HTTPException(404, "unknown approval")
    if r["status"] == "pending" and wait > 0:
        remaining = max(0.0, r["expires_at"] - time.time())
        try:
            await asyncio.wait_for(s.waiters.setdefault(aid, asyncio.Event()).wait(), min(wait, 120, remaining + 0.05))
        except asyncio.TimeoutError:
            pass
        try:
            s.expire_due()  # the long-poll answer is authoritative: an expired approval is 'timeout', never 'pending'
        except audit.AuditError:
            pass  # stays pending; the gateway treats pending at its deadline as deny
        r = s.status_of(aid)
    return r


@app.delete("/api/approvals/{aid}", dependencies=[Depends(api_auth)])
async def api_abandon(request: Request, aid: str):
    """The gateway gave up waiting: withdraw the approval (audit outcome 'abandoned', card removed). A decision that
    arrives afterwards finds no pending row and has no effect. An already final approval keeps its status."""
    s = get_state(request)
    if s.status_of(aid) is None:
        raise HTTPException(404, "unknown approval")
    try:
        s.resolve(aid, "abandoned", "gateway")
    except audit.AuditError:
        raise HTTPException(503, "audit write failed") from None
    return s.status_of(aid)


@app.post("/api/approvals/{aid}/decision", dependencies=[Depends(api_auth)])
async def api_decide(request: Request, aid: str, body: dict):
    if not ALLOW_API_DECISION:
        raise HTTPException(404, "programmatic decisions are disabled (PANEL_ALLOW_API_DECISION=1 enables them in tests)")
    d = body.get("decision")
    if d not in ("approve", "deny"):
        raise HTTPException(422, "decision must be approve or deny")
    s = get_state(request)
    if s.status_of(aid) is None:
        raise HTTPException(404, "unknown approval")
    s.resolve(aid, "approved" if d == "approve" else "denied", str(body.get("by", "api"))[:32])
    return s.status_of(aid)


@app.exception_handler(audit.AuditError)
async def audit_error(request: Request, exc: audit.AuditError):
    return JSONResponse({"detail": "audit write failed"}, status_code=503)
