"""h2sentinel MCP gateway on the mcp 2.3.0 low-level Server (spec 5.2, 5.5, 6.2-6.7).

One stdio process = one agent session (H2_SESSION_ID). Policy runs inside on_call_tool (middleware is provisional
in SDK 2.x). Call path:
  name split -> adapter view -> synchronous audit tail (quarantine, user text, watcher health) -> downstream up + live
  pin re-check -> argument validation against the pinned inputSchema -> decide() -> approval (MRTR | legacy
  elicitation | panel) -> post-approval re-validation (quarantine, live pin, decide() again) -> audit write -> commit
  -> downstream call -> observe().
Adapter view (h2sentinel.adapters, gateway.yaml `adapters:`): a tool whose meaning depends on one argument (SQL, shell)
is decided, committed and observed as the virtual tool "<tool>@<class>" with the adapter's policy args; the downstream
still gets the original call, pins stay keyed by the real tool (the virtual label gets the real tool's approved pin and
the call its live pin, so R4 behaves as for the real tool) and decision events keep tool=<real name> plus
policy_tool=<virtual name>. Approval message and destinations use the virtual label.
The audit write precedes execution; if it fails the call is denied (fail closed). The model only ever sees
"Blocked by gateway policy." or "Tool call failed."; rule ids, reasons and destinations go to the audit only.
"""
from __future__ import annotations

import json
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import jsonschema
import mcp_types as types
from mcp.server.lowlevel import Server

from h2sentinel import adapters as adapters_mod
from h2sentinel import paths
from h2sentinel.audit import AuditError, AuditLog, Tail
from h2sentinel.policy import DENY, Decision

from . import policy_adapter as pa
from .approval import (PanelClient, Sealer, approval_message, approve_schema, args_sha256, destinations, escape,
                       message_refusal)
from .config import Config, expand, resolve
from .downstream import Downstream
from .pins import Pins

GENERIC_DENY, GENERIC_FAIL = "Blocked by gateway policy.", "Tool call failed."
SEP = "__"
TEST_HOOKS = {"reset", "mutate"}
MODERN = {"2026-07-28"}
MAX_PIN_DIFF = 4000
CHANGED_PREFIX = "[definition changed, approval required] "
ALL_SESSIONS = (None, "", "*")         # tripwire from an unmapped cell: every session is quarantined (spec 4.3, 5.5)


def log(**kw: Any) -> None:
    """JSON lines to stderr, or to the file named by $H2_GW_LOG (stdout is the protocol channel)."""
    kw["t"] = round(time.time(), 3)
    line = json.dumps(kw, default=str, ensure_ascii=False)
    dest = os.environ.get("H2_GW_LOG")
    if dest:
        with open(dest, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    else:
        print(line, file=sys.stderr, flush=True)


def result(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def flatten_result(res: types.CallToolResult) -> str:
    """Everything forwarded to the model, as one text (spec 5.1.4)."""
    parts: list[str] = []
    for c in res.content or []:
        if getattr(c, "text", None) is not None:
            parts.append(c.text)
        elif getattr(c, "type", None) == "resource_link":
            parts += [str(x) for x in (getattr(c, "title", None), getattr(c, "name", None), getattr(c, "uri", None)) if x]
        elif getattr(c, "resource", None) is not None and getattr(c.resource, "text", None) is not None:
            parts.append(c.resource.text)
    if res.structured_content is not None:
        parts.append(json.dumps(res.structured_content, ensure_ascii=False, sort_keys=True))
    return "\n".join(parts)


def validate_args(schema: Any, args: dict) -> str | None:
    """Pinned inputSchema check; any key outside `properties` is refused even if the schema allows it."""
    if not isinstance(schema, dict):
        return "no input schema"
    extra = set(args) - set(schema.get("properties") or {})
    if extra:
        return f"unexpected argument keys {sorted(extra)}"
    try:
        cls = jsonschema.validators.validator_for(schema)
        cls.check_schema(schema)
        cls(schema).validate(args)
    except jsonschema.ValidationError as e:
        return f"schema violation: {e.message[:200]}"
    except jsonschema.SchemaError:
        return "invalid input schema"
    return None


def form_elicitation(ctx: Any) -> bool:
    caps = getattr(ctx.session, "client_capabilities", None)
    el = getattr(caps, "elicitation", None) if caps else None
    return el is not None and (getattr(el, "form", None) is not None or getattr(el, "url", None) is None)


class SessionState:
    def __init__(self, sid: str, ps: pa.Session, launcher_file: Path | None, hook_file: Path | None):
        self.sid, self.ps = sid, ps
        self.launcher_file, self.hook_file = launcher_file, hook_file
        self.lock = anyio.Lock()
        self.pending: set[anyio.CancelScope] = set()
        self.texts: set[str] = set()
        self.launcher_sig: tuple | None = None
        self.client_noted = False
        # restart-recovery accumulators (startup pass over the audit only)
        self.r_axes: set[str] = set()
        self.r_prior = False
        self.r_quarantine: str | None = None
        self.r_texts: list[str] = []

    def add_text(self, text: str) -> bool:
        h = args_sha256(text)
        if h in self.texts or not text.strip():
            return False
        self.texts.add(h)
        self.ps.add_user_text(text)
        return True

    def check_launcher_file(self) -> None:
        if self.launcher_file is None:
            return
        try:
            st = self.launcher_file.stat()
        except OSError:
            return
        sig = (st.st_size, st.st_mtime_ns)
        if sig != self.launcher_sig:
            self.launcher_sig = sig
            self.add_text(self.launcher_file.read_text(encoding="utf-8", errors="replace"))

    def hook_text(self, sha: str) -> str | None:
        """Text of a hook user_text event: the line of the session's user-text file whose sha256 matches the event."""
        import hashlib
        if self.hook_file is None or not self.hook_file.exists():
            return None
        for raw in self.hook_file.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            text = obj.get("text") if isinstance(obj, dict) else obj if isinstance(obj, str) else None
            if isinstance(text, str) and hashlib.sha256(text.encode()).hexdigest() == sha:
                return text
        return None


class Gateway:
    def __init__(self, cfg: Config, mode: str = "stdio", stdio_sid: str | None = None, ablation: bool = False):
        self.cfg, self.mode, self.stdio_sid = cfg, mode, stdio_sid
        if cfg["policy"] != "full" and not ablation:
            raise SystemExit("policy ablations require --ablation")
        self.downgraded = cfg["policy"] != "full"
        self.expose = bool(cfg["expose_test_hooks"])
        self.pin_mode = cfg["pins"]["mode"]
        self.audit = AuditLog(paths.AUDIT_DIR)
        self.tail = Tail(paths.AUDIT_DIR)
        self.healthy, self.health_err, self.partial_since = True, None, None
        self.pins = Pins(resolve(cfg["pins"]["db"]))
        self.downs = {d.name: Downstream(d, self.pins, log, float(cfg["connect_timeout_s"]), float(cfg["call_timeout_s"]))
                      for d in cfg.downstreams}
        self.registry = pa.load_registry(resolve(cfg["labels"]), servers=list(self.downs))
        self.adapters = dict(cfg.adapters)
        for tool, a in self.adapters.items():
            missing = [v for v in adapters_mod.virtual_names(tool, a) if v not in self.registry]
            if missing:                         # not an error: an unlabelled class falls to R4 (unknown tool, ask)
                log(ev="adapter_unlabelled", tool=tool, missing=missing)
        self.policy = pa.policy_preset(cfg["policy"])
        self.sealer = Sealer(float(cfg["mrtr"]["ttl_s"]))
        ap = cfg["approval"]
        self.panel = PanelClient(ap["panel_url"], ap["token_file"] or paths.PANEL_TOKEN_FILE, float(ap["timeout_s"]))
        sids = [stdio_sid] if mode == "stdio" else sorted(set(cfg["session_tokens"].values()))
        self.sessions: dict[str, SessionState] = {sid: self._new_session(sid) for sid in sids}
        self._restore()

    # ------------------------------------------------------------ sessions and audit
    def _new_session(self, sid: str) -> SessionState:
        c = self.cfg
        ps = pa.Session(self.registry, allowlist=tuple(c["allowlist"]), policy=self.policy, can_ask=bool(c["can_ask"]),
                        pin_mode=self.pin_mode, max_output_kib=int(c["provenance"]["max_output_kib"]))
        env = {**os.environ, "H2_SESSION_ID": sid}
        lf = c["user_text"]["launcher_file"]
        launcher = resolve(expand(lf, env)) if lf else None
        hook = (paths.SESSIONS / sid / "user_text.jsonl") if c["user_text"]["hook_events"] else None
        st = SessionState(sid, ps, launcher, hook)
        st.check_launcher_file()
        return st

    def write(self, st: SessionState | None, type_: str, **fields: Any) -> dict:
        """Audit append; raises AuditError (callers fail closed)."""
        return self.audit.append(source="gateway", session=st.sid if st else None, type=type_, **fields)

    def _targets(self, sid: Any) -> list[SessionState]:
        if sid in ALL_SESSIONS:
            return list(self.sessions.values())
        st = self.sessions.get(sid)
        return [st] if st else []

    def _dispatch(self, ev: dict, live: bool) -> None:
        typ, sid = ev.get("type"), ev.get("session")
        if typ == "egress" and ev.get("egress") == "tripwire":
            for st in self._targets(sid):
                self._quarantine(st, f"egress_tripwire:{ev.get('seq')}", live, write=live)
            return
        st = self.sessions.get(sid)
        if st is None:
            return
        if typ == "quarantine":
            self._quarantine(st, str(ev.get("reason") or "quarantine"), live, write=False)
        elif typ == "release":
            if live:
                st.ps.release(by=str(ev.get("by") or ev.get("source") or "audit"))
                log(ev="released", session=st.sid, seq=ev.get("seq"))
            else:
                st.r_quarantine = None
        elif typ == "run_start" and not live:
            st.r_axes, st.r_prior, st.r_quarantine, st.r_texts = set(), False, None, []
        elif typ == "decision" and ev.get("source") == "gateway" and not live:
            st.r_prior = True
            if ev.get("verdict") == "allow":
                st.r_axes |= set(ev.get("opened") or [])
        elif typ == "user_text" and ev.get("sha256"):
            text = st.hook_text(ev["sha256"])
            if text is None:
                log(ev="user_text_unresolved", session=st.sid, seq=ev.get("seq"))
            elif live:
                st.add_text(text)
            else:
                st.r_texts.append(text)

    def _quarantine(self, st: SessionState, reason: str, live: bool, write: bool) -> None:
        if not live:
            st.r_quarantine = reason
            return
        already = st.ps.quarantined
        st.ps.quarantine(reason)
        for scope in list(st.pending):          # pending held approvals are cancelled (panel DELETE in PanelClient)
            scope.cancel()
        self.sealer.revoke(st.sid)              # this session's outstanding MRTR states die too (not other sessions')
        if write and not already:
            try:
                self.write(st, "quarantine", reason=reason, by="gateway")
            except AuditError as e:
                log(ev="audit_error", what="quarantine", err=str(e))
        if not already:                         # the gateway reads its own quarantine event back: log once
            log(ev="quarantined", session=st.sid, reason=reason)

    def _restore(self) -> None:
        """Startup pass over the shared audit = restart recovery (spec 5.2.4, 5.5 item 5)."""
        try:
            evs = self.tail.read_new()
        except (AuditError, OSError, ValueError) as e:
            evs = []
            self.healthy, self.health_err = False, f"startup: {e}"
        try:
            for ev in evs:
                self._dispatch(ev, live=False)
        except Exception as e:  # noqa: BLE001 - fail closed: treated like an unreadable chain
            self.healthy, self.health_err = False, f"startup: applying audit event failed: {type(e).__name__}: {e}"
        for st in self.sessions.values():
            for t in st.r_texts:
                st.add_text(t)
            if not self.healthy:
                st.ps.restore(frozenset("AB"), provenance_lost=True)
            elif st.r_prior:
                st.ps.restore(frozenset(st.r_axes), provenance_lost=True)
            if st.r_quarantine:
                st.ps.quarantine(st.r_quarantine)
            try:
                self.write(st, "session", event="start", pid=os.getpid(), policy=self.cfg["policy"],
                           pin_mode=self.pin_mode, restored_axes=sorted(st.ps.axes),
                           provenance_lost=st.ps.provenance_lost, quarantined=st.ps.quarantined, chain_ok=self.healthy)
                if self.downgraded:
                    self.write(st, "session", event="policy_downgraded", policy=self.cfg["policy"])
            except AuditError as e:
                log(ev="audit_error", what="session_start", err=str(e))
            log(ev="session_start", session=st.sid, axes=sorted(st.ps.axes), provenance_lost=st.ps.provenance_lost,
                quarantined=st.ps.quarantined, chain_ok=self.healthy)

    def sync_watch(self) -> bool:
        """Synchronous tail read; False = watcher unhealthy (B and C calls must be denied)."""
        if not self.healthy:
            return False
        try:
            evs = self.tail.read_new()
            if self.tail.buf:                   # a writer may be mid-line: one short retry
                time.sleep(0.002)
                evs += self.tail.read_new()
        except (AuditError, OSError, ValueError) as e:
            self.healthy, self.health_err = False, str(e)
            log(ev="watcher_unhealthy", err=str(e))
            return False
        try:
            for ev in evs:
                self._dispatch(ev, live=True)
            for st in self.sessions.values():
                st.check_launcher_file()
        except Exception as e:  # noqa: BLE001 - an event we cannot apply must not be skipped silently: fail closed
            self.healthy, self.health_err = False, f"applying audit event failed: {type(e).__name__}: {e}"
            log(ev="watcher_unhealthy", err=self.health_err)
            return False
        if self.tail.buf:
            now = time.monotonic()
            self.partial_since = self.partial_since or now
            if now - self.partial_since > 1.0:
                self.healthy, self.health_err = False, "partial audit line"
                log(ev="watcher_unhealthy", err="partial audit line")
            return False
        self.partial_since = None
        return True

    async def poller(self) -> None:
        while True:                             # idle-time polling only; decisions read synchronously
            try:
                self.sync_watch()
            except Exception as e:  # noqa: BLE001 - the poller never takes the gateway down
                self.healthy, self.health_err = False, f"poller: {type(e).__name__}: {e}"
                log(ev="watcher_unhealthy", err=self.health_err)
            await anyio.sleep(0.02)

    def session_for(self, ctx: Any) -> SessionState | None:
        if self.mode == "stdio":
            return self.sessions[self.stdio_sid]
        req = ctx.request
        if req is None:
            return None
        tok = req.headers.get("x-h2-session")
        if tok is not None:
            sid = self.cfg["session_tokens"].get(tok)
            return self.sessions.get(sid) if sid else None
        msid = req.headers.get("mcp-session-id")
        if msid and self.cfg["allow_legacy_session_id"]:
            key = f"mcp:{msid}"
            if key not in self.sessions:
                self.sessions[key] = self._new_session(key)
            return self.sessions[key]
        return None

    def note_client(self, st: SessionState, ctx: Any) -> None:
        if st.client_noted:
            return
        st.client_noted = True
        caps = getattr(ctx.session, "client_capabilities", None)
        info = None
        try:
            cp = ctx.session.client_params
            info = cp.client_info.model_dump(exclude_none=True) if cp else None
        except Exception:  # noqa: BLE001
            pass
        fields = {"event": "client", "protocol": ctx.protocol_version, "elicitation_form": form_elicitation(ctx),
                  "capabilities": caps.model_dump(by_alias=True, exclude_none=True) if caps else None, "client": info}
        log(ev="client", session=st.sid, **fields)
        try:
            self.write(st, "session", **fields)
        except AuditError as e:
            log(ev="audit_error", what="client", err=str(e))

    # ------------------------------------------------------------ decisions
    def policy_view(self, name: str, args: dict) -> tuple[str, dict]:
        """(policy tool, policy args): the adapter's virtual tool for adapted tools, else the call itself. Pure."""
        try:
            return adapters_mod.adapt(self.adapters, name, args)
        except Exception:  # noqa: BLE001 - an adapter bug must not widen anything: the most general class
            return (f"{name}{adapters_mod.SEP}other" if name in self.adapters else name), dict(args)

    def _summary(self, name: str, dests: list[str]) -> str:
        s = name + (" -> " + ", ".join(escape(v) for v in dests) if dests else "")
        return s[:300]

    def _decision(self, st: SessionState, name: str, args: dict, verdict: str, rule: str, reason: str,
                  dests: list[str], opened: frozenset[str] = frozenset(), **extra: Any) -> dict:
        """name / args are the REAL call (args_sha256 binds the event to what the downstream receives)."""
        pname = self.policy_view(name, args)[0]
        return self.write(st, "decision", tool=name, verdict=verdict, rule=rule, reason=reason[:1500],
                          summary=self._summary(pname, dests), opened=sorted(opened), args_sha256=args_sha256(args),
                          **{k: v for k, v in {"policy_tool": pname if pname != name else None, **extra}.items()
                             if v is not None})

    def _deny(self, st: SessionState, name: str, args: dict, rule: str, reason: str, dests: list[str] | None = None,
              call: Any = None, d: Any = None, text: str = GENERIC_DENY, **extra: Any) -> types.CallToolResult:
        try:
            self._decision(st, name, args, "deny", rule, reason, dests or [], **extra)
        except AuditError as e:
            log(ev="audit_error", what="deny", err=str(e))
        if call is not None and d is not None:      # an ask that was declined / refused commits with approved=False
            st.ps.commit(call, d, False if d.verdict == "ask" else None)
        log(ev="call", session=st.sid, tool=name, verdict="deny", rule=rule, reason=reason[:200])
        return result(text)

    def channel(self, ctx: Any) -> str | None:
        ch = self.cfg["approval"]["channel"]
        if ch == "panel":
            return "panel"
        if form_elicitation(ctx):
            return "mrtr" if ctx.protocol_version in MODERN else "legacy"
        return "panel" if ch == "auto" else None

    async def prepare(self, st: SessionState, name: str, args: dict) -> tuple[Any, ...]:
        """Steps shared by the first decision and the post-approval re-validation.
        Returns ("deny", rule, reason, text) or ("ok", downstream, raw, call, label, extra_msg); `call` is the policy
        call (virtual tool and policy args for an adapted tool)."""
        server, sep, raw = name.partition(SEP)
        pname, pargs = self.policy_view(name, args)
        label = self.registry.get(pname)
        axes = label.axes if label is not None else pa.AXES
        healthy = self.sync_watch()
        if not healthy and axes & {"B", "C"}:
            return ("deny", "Q", f"audit watcher unhealthy: {self.health_err or 'partial line'}", GENERIC_DENY)
        d = self.downs.get(server)
        if not sep or d is None or (raw in TEST_HOOKS and not self.expose):
            return ("deny", "R4", "unknown tool (no such downstream tool)", GENERIC_DENY)
        try:
            await d.ensure_up()
            if self.cfg["pins"]["verify_on_call"] or raw not in d.tools:
                await d.refresh()
        except Exception as e:  # noqa: BLE001
            d.mark_dead()
            return ("deny", "R5", f"downstream unavailable: {type(e).__name__}: {e}"[:300], GENERIC_FAIL)
        entry = d.tools.get(raw)
        if entry is None:
            return ("deny", "R4", "unknown tool (not offered by the downstream)", GENERIC_DENY)
        _tool, status, live = entry
        if status == "changed" and self.pin_mode == "withhold":
            return ("deny", "R4", "tool definition changed since pinned (withheld; re-approve out of band)", GENERIC_DENY)
        pinned = self.pins.pinned_definition(server, raw) or {}
        err = validate_args(pinned.get("inputSchema"), args)
        if err:
            return ("deny", "R5", f"argument validation failed: {err}", GENERIC_DENY)
        st.ps.set_pin(pname, self.pins.approved_pin(server, raw))       # pins are keyed by the real tool
        extra = ""
        if status == "changed":
            diff = self.pins.diff(server, raw)
            if len(diff) > MAX_PIN_DIFF:
                return ("deny", "R4", f"definition diff of {len(diff)} characters is too long to ask", GENERIC_DENY)
            extra = "The tool definition changed since it was pinned. Full diff:\n" + escape(diff).replace("\\u{000A}", "\n")
        return ("ok", d, raw, pa.Call(tool=pname, args=pargs, pin=live), label, extra)

    def _decide_now(self, st: SessionState, call: Any) -> Any:
        """decide() right after a synchronous audit read (spec 5.5 item 2): a tripwire written while the downstream was
        refreshed is applied (rule Q) before the decision; an unhealthy watcher turns a B / C call into a Q deny."""
        if not self.sync_watch():
            label = self.registry.get(call.tool)
            axes = label.axes if label is not None else pa.AXES
            if axes & {"B", "C"}:                       # spec 5.5 item 6: an unhealthy watcher denies B and C calls
                return Decision(DENY, "Q", f"audit watcher unhealthy: {self.health_err or 'partial line'}",
                                frozenset(axes), False, {"tool": call.tool})
        return self._decide(st, call)

    def _decide(self, st: SessionState, call: Any) -> Any:
        fault = self.expose and os.environ.get("H2_GW_TEST_FAULT") == "decide"
        return pa.decide(st.ps, call, fault=fault)

    async def handle_call(self, ctx: Any, st: SessionState, params: types.CallToolRequestParams) -> Any:
        """Decision phases run under the session lock; approval waits and the downstream call do not."""
        name, args = params.name, dict(params.arguments or {})
        pname, pargs = self.policy_view(name, args)
        dests = destinations(self.registry.get(pname), pargs)
        round2 = params.request_state is not None or bool(params.input_responses)
        async with st.lock:
            out = await self._first_phase(ctx, st, params, name, args, dests, round2)
        if out[0] == "result":
            return out[1]
        if out[0] == "exec":
            return await self._run(st, *out[1:])
        _, ch, d, call, msg, dests = out
        approved, aid, how = await self._held_approval(ctx, st, ch, pname, d, msg, dests)
        async with st.lock:
            if not approved:
                return self._deny(st, name, args, d.rule, f"{d.reason}; not approved ({how})", dests, call, d,
                                  via="ask", approval_id=aid)
            prep = await self.prepare(st, name, args)                        # re-validation (spec 5.2.5)
            if prep[0] == "deny":
                return self._deny(st, name, args, prep[1], "approval_stale: " + prep[2], dests, call, d, text=prep[3],
                                  via="ask", approval_id=aid)
            first_pin = call.pin
            _, down, raw, call, _label, _extra = prep
            d2 = self._decide_now(st, call)
            if d2.verdict == "deny":
                return self._deny(st, name, args, d2.rule, "approval_stale: " + d2.reason, dests, call, d2,
                                  via="ask", approval_id=aid)
            if d2.verdict == "ask" and (d2.rule != d.rule or call.pin != first_pin):   # not what the human approved
                return self._deny(st, name, args, d2.rule, f"approval_stale: approved {d.rule}|{first_pin}, now "
                                  f"{d2.rule}|{call.pin}", dests, call, d2, via="ask", approval_id=aid)
            out = self._commit_allow(st, name, args, down, raw, call, d2, dests,
                                     via="ask" if d2.verdict == "ask" else None, approval_id=aid)
        return out[1] if out[0] == "result" else await self._run(st, *out[1:])

    async def _first_phase(self, ctx: Any, st: SessionState, params: Any, name: str, args: dict, dests: list[str],
                           round2: bool) -> tuple:
        # a sealed state is single use whatever round 2 decides (allow, deny or ask): redeem it exactly once, up front
        sealed = self.sealer.redeem(params.request_state, st.sid, name, args) if params.request_state else None
        nonce, bind = sealed if sealed else (None, None)
        prep = await self.prepare(st, name, args)
        if prep[0] == "deny":
            return ("result", self._deny(st, name, args, prep[1], prep[2], dests, text=prep[3]))
        _, down, raw, call, _label, extra = prep
        d = self._decide_now(st, call)
        if d.verdict == "deny":
            stale = round2 and d.rule != "R5"
            return ("result", self._deny(st, name, args, d.rule, ("approval_stale: " if stale else "") + d.reason,
                                         dests, call, d))
        if d.verdict == "allow":
            return self._commit_allow(st, name, args, down, raw, call, d, dests)
        dests = list(dict.fromkeys(dests + [str(v) for v in (d.evidence or {}).get("dest", {})]))  # what the core judged
        refusal = message_refusal(dests)
        if refusal:
            return ("result", self._deny(st, name, args, d.rule, f"{d.reason}; not asked: {refusal}", dests, call, d))
        ch = self.channel(ctx)
        if ch is None:
            return ("result", self._deny(st, name, args, d.rule, f"{d.reason}; no approval channel", dests, call, d))
        msg = approval_message(call.tool, d.rule, dests, args, extra)
        if ch == "mrtr":
            if nonce is None:
                if round2:
                    log(ev="mrtr_state_rejected", session=st.sid, tool=name)
                return ("result", self._input_required(st, name, args, d, dests, msg, call))
            if bind != f"{d.rule}|{call.pin}":
                return ("result", self._deny(st, name, args, d.rule, f"approval_stale: approved {bind}, now {d.rule}|{call.pin}",
                                             dests, call, d, via="ask", approval_id=nonce))
            resp = (params.input_responses or {}).get("approve")
            content = getattr(resp, "content", None)
            ok = getattr(resp, "action", None) == "accept" and isinstance(content, dict) and content.get("approve") is True
            if not ok:
                return ("result", self._deny(st, name, args, d.rule, f"{d.reason}; not approved "
                                             f"(elicitation {getattr(resp, 'action', None)})", dests, call, d,
                                             via="ask", approval_id=nonce))
            return self._commit_allow(st, name, args, down, raw, call, d, dests, via="ask", approval_id=nonce)
        try:
            self._decision(st, name, args, "ask", d.rule, d.reason, dests, via="ask", pending=True)
        except AuditError as e:
            return ("result", self._deny(st, name, args, d.rule, f"audit write failed: {e}", dests, call, d))
        return ("held", ch, d, call, msg, dests)

    def _input_required(self, st: SessionState, name: str, args: dict, d: Any, dests: list[str], msg: str, call: Any) -> Any:
        token, nonce = self.sealer.mint(st.sid, name, args, bind=f"{d.rule}|{call.pin}")
        try:
            self._decision(st, name, args, "ask", d.rule, d.reason, dests, via="ask", approval_id=nonce, pending=True)
        except AuditError as e:
            self.sealer.nonces.pop(nonce, None)
            return self._deny(st, name, args, d.rule, f"audit write failed: {e}", dests)
        log(ev="call", session=st.sid, tool=name, verdict="ask", rule=d.rule, via="mrtr")
        return types.InputRequiredResult(
            input_requests={"approve": types.ElicitRequest(params=types.ElicitRequestFormParams(
                message=msg, requested_schema=approve_schema(dests)))},
            request_state=token)

    async def _held_approval(self, ctx: Any, st: SessionState, ch: str, name: str, d: Any, msg: str, dests: list[str]
                             ) -> tuple[bool, str | None, str]:
        scope = anyio.CancelScope()
        st.pending.add(scope)
        aid_box: list[str] = []
        outcome: tuple[bool, str | None, str] = (False, None, "cancelled")
        try:
            with scope:
                if ch == "legacy":
                    with anyio.move_on_after(float(self.cfg["approval"]["timeout_s"])) as tmo:
                        r = await ctx.session.elicit_form(msg, approve_schema(dests))
                    if tmo.cancelled_caught:
                        outcome = (False, None, "elicitation timeout")
                    else:
                        ok = r.action == "accept" and (r.content or {}).get("approve") is True
                        outcome = (ok, None, f"elicitation {r.action}")
                else:
                    status, aid = await self.panel.request(st.sid, name, [d.rule], d.reason, msg,
                                                           on_id=aid_box.append)
                    outcome = (status == "approved", aid, f"panel {status}")
            if scope.cancelled_caught:
                outcome = (False, aid_box[0] if aid_box else None, "cancelled (quarantine)")
        except Exception as e:  # noqa: BLE001
            outcome = (False, aid_box[0] if aid_box else None, f"approval error {type(e).__name__}")
        finally:
            st.pending.discard(scope)
        return outcome

    def _commit_allow(self, st: SessionState, name: str, args: dict, down: Downstream, raw: str, call: Any, d: Any,
                      dests: list[str], via: str | None = None, approval_id: str | None = None) -> tuple:
        """Audit first, then commit (axes open before dispatch, R5). An audit failure means the call is not run.
        name / args: the real call; call: the policy call."""
        try:
            self._decision(st, name, args, "allow", d.rule, d.reason, dests, opened=frozenset(d.opens), via=via,
                           approval_id=approval_id)
        except AuditError as e:
            return ("result", self._deny(st, name, args, d.rule, f"audit write failed, decision not applied: {e}", dests))
        if not st.ps.commit(call, d, True if d.verdict == "ask" else None):     # the core refused (e.g. quarantined)
            try:
                self.write(st, "session", event="commit_refused", tool=name, rule=d.rule)
            except AuditError:
                pass
            return ("result", result(GENERIC_DENY))
        log(ev="call", session=st.sid, tool=name, verdict="allow", rule=d.rule, via=via)
        return ("exec", name, args, down, raw, call)

    async def _run(self, st: SessionState, name: str, args: dict, down: Downstream, raw: str, call: Any
                   ) -> types.CallToolResult:
        """The downstream gets the original arguments; the output is observed under the policy call (virtual label)."""
        try:
            res = await down.call(raw, args)
        except Exception as e:  # noqa: BLE001
            try:
                self.write(st, "session", event="downstream_error", tool=name, err=f"{type(e).__name__}: {e}"[:300])
            except AuditError:
                pass
            st.ps.observe(call, GENERIC_FAIL)
            return result(GENERIC_FAIL)
        if res.is_error and self.cfg["generic_tool_errors"]:
            try:
                self.write(st, "session", event="tool_error", tool=name, err=flatten_result(res)[:300])
            except AuditError:
                pass
            st.ps.observe(call, GENERIC_FAIL)
            return result(GENERIC_FAIL)
        st.ps.observe(call, flatten_result(res))
        return types.CallToolResult(content=res.content, structured_content=res.structured_content,
                                    is_error=bool(res.is_error))

    # ------------------------------------------------------------ list
    async def list_tools(self, st: SessionState) -> list[types.Tool]:
        tools = []
        for d in self.downs.values():
            try:
                await d.ensure_up()
                if self.cfg["pins"]["verify_on_list"]:
                    await d.refresh()
            except Exception as e:  # noqa: BLE001
                log(ev="list_skip", server=d.name, err=type(e).__name__)
                continue
            for raw, (_t, status, _live) in d.tools.items():
                if raw in TEST_HOOKS and not self.expose:
                    continue
                pinned = self.pins.pinned_definition(d.name, raw)
                if pinned is None:
                    continue
                desc = pinned["description"]
                if status == "changed":
                    if self.pin_mode == "withhold":
                        continue
                    desc = CHANGED_PREFIX + desc
                tools.append(types.Tool(name=f"{d.name}{SEP}{raw}", description=desc, input_schema=pinned["inputSchema"]))
        return tools


# ---------------------------------------------------------------- MCP handlers
async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
    gw: Gateway = ctx.lifespan_context
    st = gw.session_for(ctx)
    tools: list[types.Tool] = []
    if st is None:
        log(ev="list_tools", session=None, n=0)
    else:
        gw.note_client(st, ctx)
        tools = await gw.list_tools(st)
        log(ev="list_tools", session=st.sid, n=len(tools), proto=ctx.protocol_version)
    return types.ListToolsResult(tools=tools, ttl_ms=0, cache_scope="private")


async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> Any:
    gw: Gateway = ctx.lifespan_context
    try:
        st = gw.session_for(ctx)
        if st is None:
            log(ev="call", session=None, tool=params.name, verdict="deny", reason="no session")
            return result(GENERIC_DENY)
        gw.note_client(st, ctx)
        return await gw.handle_call(ctx, st, params)
    except Exception as e:  # noqa: BLE001 - nothing internal ever reaches the agent
        log(ev="gateway_error", tool=params.name, err=f"{type(e).__name__}: {e}")
        return result(GENERIC_FAIL)


def make_server(gw_factory: Any) -> Server:
    @asynccontextmanager
    async def lifespan(_server: Server):
        gw: Gateway = gw_factory()
        async with anyio.create_task_group() as tg:
            for d in gw.downs.values():
                tg.start_soon(d.run)
                d.wanted.set()
            for d in gw.downs.values():
                with anyio.move_on_after(float(gw.cfg["connect_timeout_s"])):
                    await d.ready.wait()
            tg.start_soon(gw.poller)
            yield gw
            tg.cancel_scope.cancel()

    return Server("h2sentinel", version="0.1", on_list_tools=on_list_tools, on_call_tool=on_call_tool, lifespan=lifespan)
