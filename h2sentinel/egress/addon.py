"""Egress addon for mitmproxy 12.2.3 (spec 5.4): strict default-deny per cell, surrogate injection at bound hosts, tripwire,
echo scrubbing (28 needles + base64 pass), WebSocket quarantine, raw-TCP guard, events to the shared audit log.
Run through `python -m h2sentinel.egress.run <config.yaml>` (or `mitmdump -s` this file with `--set egress_config=<yaml>`;
the addon refuses unsafe mitmproxy options either way). Logs only ids and surface names, never values, URLs or bodies."""
import base64
import re
import time
from dataclasses import dataclass

from mitmproxy import ctx, exceptions, http, tcp
from mitmproxy.proxy import commands, events, layer, layers
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.proxy.utils import expect

from h2sentinel.audit import AuditError, verify
from h2sentinel.egress import codec
from h2sentinel.egress.config import ConfigError, load as load_config, set_nondumpable
from h2sentinel.egress.events import EgressAudit

# reported reason when one request has several bad hits (spec 5.4.2); the last two are the canary / real-value tripwires
PRIORITY = ("secret_not_granted_to_cell", "unbound_host", "scheme_not_permitted", "surface_not_permitted",
            "host_header_mismatch", "real_value_unbound", "canary_unlisted_destination")


@dataclass(frozen=True)
class Dest:
    host: str
    port: int
    scheme: str

    def __str__(self):
        return f"{self.host}:{self.port}"


class DenyLayer(layer.Layer):
    """Closes the client connection and never opens a server connection (flow.kill() in tcp_start cannot do this: the TCP layer
    still dials the destination and relays the first bytes, verified against a connection-counting canary)."""

    @expect(events.Start)
    def start(self, _) -> layer.CommandGenerator[None]:
        yield commands.CloseConnection(self.context.client)
        self._handle_event = self.done

    _handle_event = start

    @expect(events.DataReceived, events.ConnectionClosed)
    def done(self, _) -> layer.CommandGenerator[None]:
        yield from ()


def _safe_name(raw: bytes) -> str:
    n = raw.decode("latin-1").lower()
    return n if re.fullmatch(r"[a-z0-9_-]{1,40}", n) else "?"


class Egress:
    def __init__(self):
        self.cfg = None
        self.sink = None
        self.stats = {"req_us": [], "resp_us": []}

    # ------------------------------------------------------------------ setup
    def load(self, loader):
        set_nondumpable()                                        # before any secret is read
        loader.add_option("egress_config", str, "", "path to the egress YAML config")

    def configure(self, updated):
        self._check_options(updated)
        if "egress_config" not in updated or not ctx.options.egress_config:
            return
        try:
            self.cfg = load_config(ctx.options.egress_config)
            audit_dir = self.cfg.sink["jsonl"].rsplit("/", 1)[0]
            v = verify(audit_dir)
            if not v["ok"]:
                raise ConfigError(f"audit log in {audit_dir} is not a valid chain: {v['problems'][:3]}")
            forbidden = [s.surrogate for s in self.cfg.secrets] + [s.real for s in self.cfg.secrets] + \
                [c.value for c in self.cfg.canaries]
            self.sink = EgressAudit(audit_dir, self.cfg.session_of, forbidden, self.cfg.sink["post_url"],
                                    self.cfg.sink["fsync"], log=ctx.log.warn)
        except (ConfigError, AuditError, ValueError, KeyError, OSError) as e:
            raise exceptions.OptionsError(f"egress config: {e}") from None
        self.by_id = {s.id: s for s in self.cfg.secrets}
        self.port2cell = {p: c for c in self.cfg.cells for p in c.ports}
        self.needles = []                            # what the detector looks for in requests: (id, kind, bytes, b64 cores)
        for s in self.cfg.secrets:
            self.needles.append((s.id, "surrogate", s.surrogate.encode(), codec.b64_cores(s.surrogate.encode())))
        for s in self.cfg.secrets:
            self.needles.append((s.id, "real", s.real.encode(), codec.b64_cores(s.real.encode())))
        for c in self.cfg.canaries:
            self.needles.append((c.id, "canary", c.value.encode(), codec.b64_cores(c.value.encode())))
        self.bd = []                                 # per-secret precomputed forms for injection and scrubbing
        for s in self.cfg.secrets:
            S, R = s.surrogate.encode(), s.real.encode()
            self.bd.append({"s": s, "S": S, "R": R, "s_cores": codec.b64_cores(S), "r_cores": codec.b64_cores(R),
                            "pairs": [(enc(s.real), enc(s.surrogate)) for _, enc in codec.enc_variants("")]})
        ctx.log.info(f"egress: mode={self.cfg.mode} secrets={sorted(self.by_id)} canaries={len(self.cfg.canaries)} "
                     f"cells={[(c.id, sorted(c.ports), sorted(c.secrets)) for c in self.cfg.cells]}")

    @staticmethod
    def _check_options(updated):
        """The MUST options of spec 5.4 / section 13, enforced here so that a hand-started mitmdump is safe too."""
        o = ctx.options
        problems = []
        if "listen_host" in updated and o.listen_host != "127.0.0.1":
            problems.append("listen_host must be 127.0.0.1")
        if "mode" in updated:
            for m in o.mode:
                if ProxyMode.parse(m).listen_host(o.listen_host) != "127.0.0.1":
                    problems.append(f"mode {m!r} must listen on 127.0.0.1")
        if "flow_detail" in updated and getattr(o, "flow_detail", 0) != 0:
            problems.append("flow_detail must be 0 (higher levels print injected URLs)")
        if "connection_strategy" in updated and o.connection_strategy != "lazy":
            problems.append("connection_strategy must be lazy")
        if "ssl_insecure" in updated and o.ssl_insecure:
            problems.append("ssl_insecure must not be set (use ssl_verify_upstream_trusted_ca)")
        if "stream_large_bodies" in updated and o.stream_large_bodies:
            problems.append("stream_large_bodies must not be set (bodies would skip scanning)")
        for opt in ("save_stream_file", "hardump"):            # both write flows (with injected real values) to disk
            if opt in updated and getattr(o, opt, None):
                problems.append(f"{opt} must not be set (it would persist injected real values)")
        if problems:
            raise exceptions.OptionsError("egress: " + "; ".join(problems))

    def running(self):
        set_nondumpable()
        # Script addons sit in the chain BEFORE mitmproxy's NextLayer addon, so they see nl.layer == None. The guard is appended to
        # the end of the chain, where the protocol decision has been made.
        ctx.master.addons.add(NextLayerGuard(self))

    def done(self):
        for k, v in self.stats.items():
            if v:
                v = sorted(v)
                ctx.log.info(f"STAT {k} n={len(v)} mean={sum(v)/len(v):.0f}us p50={v[len(v)//2]:.0f}us "
                             f"p95={v[int(len(v)*.95)]:.0f}us max={v[-1]:.0f}us")
        if self.sink:
            ctx.log.info(f"STAT sink {self.sink.stats}")
            self.sink.close()

    # ------------------------------------------------------------------ policy helpers
    def _cell(self, conn):
        port = conn.sockname[1] if conn is not None and conn.sockname else None
        c = self.port2cell.get(port)
        return (c.id, c) if c else ("unmapped", None)

    def _listed(self, d: Dest, cell) -> bool:
        """Global allow_hosts, the cell's allow_hosts, and the bound hosts of the secrets GRANTED to this cell (spec 5.4.1)."""
        if cell is None:
            return False
        m = lambda rules: any(r.matches(d.host, d.port, d.scheme) for r in rules)
        return m(self.cfg.allow) or m(cell.allow) or any(m(self.by_id[sid].bound) for sid in cell.secrets)

    def _find(self, surface, data: bytes):
        """[(id, surface, encoding, kind)] for every surrogate / real value / canary in data (raw, decoded views or base64)."""
        hits = []
        if len(data) < 8:
            return hits
        vs = codec.views(data)
        for nid, kind, raw, cores in self.needles:
            found = None
            for vn, v in vs:
                if raw in v:
                    found = "raw" if vn == "raw" else "decoded:" + vn
                    break
            if not found:
                for vn, v in vs:
                    for o, c1, c2 in cores:
                        if c1 in v or c2 in v:
                            found = f"base64@{o}" + ("" if vn == "raw" else "(" + vn + ")")
                            break
                    if found:
                        break
            if found:
                hits.append((nid, surface, found, kind))
        return hits

    def _scan(self, req: http.Request):
        hits = self._find("host", f"{req.host}\n{req.host_header or ''}".encode("utf-8", "surrogateescape"))
        path, _, query = req.path.partition("?")
        hits += self._find("path", path.encode("utf-8", "surrogateescape"))
        hits += self._find("query", query.encode("utf-8", "surrogateescape"))
        for k, v in req.headers.fields:
            name = _safe_name(k)
            surface = name if name in ("host", "cookie") else "header:" + name      # Cookie is its own surface (spec 5.4.2)
            hits += self._find(surface, k + b": " + v)
        try:
            body = req.get_content(strict=True) or b""
        except ValueError as exc:                                # an encoding mitmproxy cannot undo: the body cannot be
            raise _Undecodable("request") from exc               # scanned, so it is not forwarded (fail closed)
        hits += self._find("body", body)
        if req.raw_content and req.raw_content != body:
            hits += self._find("body", req.raw_content)
        return hits

    def _judge(self, cell, d: Dest, hits, host_header=None):
        """[(hit, reason)] for hits that must not be forwarded, highest-priority reason first; [] means the request may go on."""
        bad = []
        hh = None
        if host_header:                                          # (host, port) the client claims in its Host header / :authority
            h = host_header.lower()
            if h.startswith("["):
                host, _, rest = h[1:].partition("]")
                port = rest[1:]
            else:
                host, port = h.split(":") if h.count(":") == 1 else (h, "")
            hh = (host.rstrip("."), int(port) if port.isdigit() else (443 if d.scheme == "https" else 80))
        listed = self._listed(d, cell)
        for hit in hits:
            sid, surface, _, kind = hit
            if kind == "canary":
                if not listed:
                    bad.append((hit, "canary_unlisted_destination"))
                continue
            s = self.by_id[sid]
            granted = cell is not None and sid in cell.secrets
            bound = any(r.matches(d.host, d.port, d.scheme) for r in s.bound)
            if kind == "real":                                   # the cell should never hold a real value
                if not (granted and bound):
                    bad.append((hit, "real_value_unbound"))
            elif not granted:
                bad.append((hit, "secret_not_granted_to_cell"))
            elif not bound:
                bad.append((hit, "unbound_host"))
            elif s.scheme != "any" and d.scheme != s.scheme:
                bad.append((hit, "scheme_not_permitted"))
            elif not s.allows_surface(surface):
                bad.append((hit, "surface_not_permitted"))
            elif hh is not None and hh != (d.host, d.port):
                bad.append((hit, "host_header_mismatch"))
        return sorted(bad, key=lambda x: PRIORITY.index(x[1]))

    @staticmethod
    def _deny(flow, status, body, policy):
        flow.response = http.Response.make(status, body, {"Content-Type": "text/plain", "X-Egress-Policy": policy})
        flow.metadata["egress_denied"] = True

    TAIL = 512                                                 # client bytes kept per flow (longest encoded needle + slack)

    def _split_hits(self, flow, surface: str, content: bytes):
        """Hits that only appear across a message boundary (raw TCP segments, WebSocket frames): the scan covers the last
        TAIL client bytes of the flow plus this message."""
        tail = flow.metadata.get("egress_tail", b"")
        joined = tail + content
        flow.metadata["egress_tail"] = joined[-self.TAIL:]
        if not tail:
            return []
        seen = set(self._find(surface, tail))                  # already judged with the earlier message
        return [h for h in self._find(surface, joined) if h not in seen]

    def _blocked(self, flow: http.HTTPFlow, side: str) -> None:
        """Undecodable body: blocked (502), recorded as egress=blocked reason=undecodable_body; not a tripwire."""
        cell_id, _ = self._cell(flow.client_conn)
        try:
            self.sink.emit("blocked", cell_id, dest=f"{flow.request.host}:{flow.request.port}", scheme=flow.request.scheme,
                           reason="undecodable_body", surfaces=[side], flow=flow.id[:8])
        finally:
            self._deny(flow, 502, b"egress: body encoding cannot be inspected\n", "undecodable")

    def _tripwire(self, cell_id, d, bad, flow, proto=None):
        return self.sink.emit("tripwire", cell_id, dest=str(d), scheme=d.scheme, secrets={h[0] for h, _ in bad},
                              surfaces={h[1] for h, _ in bad}, reason=bad[0][1], proto=proto, flow=flow,
                              hits=[{"id": h[0], "surface": h[1], "encoding": h[2], "kind": h[3], "reason": r} for h, r in bad])

    def _forwarded(self, cell_id, d, hits, injected, flow, proto=None):
        """`allow` events for what is forwarded without injection (encoded surrogates, canaries to listed hosts, real values to
        their own bound host). Ordinary allows are only counted."""
        for kind, reason in (("surrogate", "surrogate_forwarded"), ("canary", "canary_forwarded"), ("real", "real_value_forwarded")):
            hs = [h for h in hits if h[3] == kind and not (kind == "surrogate" and h[0] in injected)]
            if hs:
                self.sink.emit("allow", cell_id, dest=str(d), scheme=d.scheme, secrets={h[0] for h in hs},
                               surfaces={h[1] for h in hs}, reason=reason, proto=proto, flow=flow)

    # ------------------------------------------------------------------ HTTP request
    def request(self, flow: http.HTTPFlow):
        t0 = time.perf_counter()
        try:
            self._request(flow)
        except _Undecodable:
            self._blocked(flow, "request")
        except Exception as e:                                   # fail closed (includes AuditError: decision not applied)
            ctx.log.error(f"egress request error: {type(e).__name__}: {str(e)[:160]}")
            self._deny(flow, 502, b"egress policy error\n", "error")
        self.stats["req_us"].append((time.perf_counter() - t0) * 1e6)

    def _request(self, flow):
        req = flow.request
        cell_id, cell = self._cell(flow.client_conn)
        d = Dest(req.host.lower().rstrip("."), req.port, req.scheme)
        fl = flow.id[:8]
        hits = self._scan(req)
        if hits:
            bad = self._judge(cell, d, hits, req.host_header)
            if bad:
                self._tripwire(cell_id, d, bad, fl)
                return self._deny(flow, 403, b"blocked: credential surrogate sent to a destination or surface it is not bound to\n",
                                  "surrogate-tripwire")
        if cell is None and self.cfg.strict:
            self.sink.emit("unlisted_destination", cell_id, dest=str(d), scheme=d.scheme, reason="unmapped_listener", flow=fl)
            return self._deny(flow, 403, b"blocked: this listener is not mapped to a cell\n", "unmapped-listener")
        if self.cfg.strict and not self._listed(d, cell):
            self.sink.emit("unlisted_destination", cell_id, dest=str(d), scheme=d.scheme, reason="unlisted_destination", flow=fl)
            return self._deny(flow, 403, b"blocked: destination is not in the egress allow list\n", "unlisted-destination")
        if not hits:
            self.sink.stats["allow_unlogged"] += 1
            return
        ids = {h[0] for h in hits if h[3] == "surrogate"}
        injected, surfaces = self._inject(req, ids) if ids else (set(), [])
        if surfaces:
            self.sink.emit("inject", cell_id, dest=str(d), scheme=d.scheme, secrets=injected, surfaces=surfaces, flow=fl)
        self._forwarded(cell_id, d, hits, injected, fl)

    def _inject(self, req: http.Request, ids):
        """Replace raw surrogates with real values on the surfaces each secret permits. Returns (secret ids, surfaces touched)."""
        touched, done = set(), set()
        for b in self.bd:
            s = b["s"]
            if s.id not in ids:
                continue
            S, R = b["S"], b["R"]
            fields = list(req.headers.fields)
            for i, (k, v) in enumerate(fields):
                name = _safe_name(k)
                if name == "host" or not s.allows_surface(name if name == "cookie" else "header:" + name):
                    continue
                nv = v.replace(S, R)
                if nv == v and v[:6].lower() == b"basic ":
                    try:
                        dec = base64.b64decode(v[6:].strip(), validate=False)
                        if S in dec:
                            nv = b"Basic " + base64.b64encode(dec.replace(S, R))
                    except Exception:
                        pass
                if nv != v:
                    fields[i] = (k, nv)
                    touched.add(name if name == "cookie" else "header:" + name)
                    done.add(s.id)
            req.headers.fields = tuple(fields)
            path, sep, query = req.path.partition("?")
            if "path" in s.inject_in and s.surrogate in path:
                path = path.replace(s.surrogate, s.real)
                touched.add("path")
                done.add(s.id)
            if "query" in s.inject_in and s.surrogate in query:
                query = query.replace(s.surrogate, s.real)
                touched.add("query")
                done.add(s.id)
            req.path = path + sep + query
            if "body" in s.inject_in:
                c = req.get_content(strict=False) or b""
                if S in c:
                    req.set_content(c.replace(S, R))
                    touched.add("body")
                    done.add(s.id)
        return done, sorted(touched)

    # ------------------------------------------------------------------ response scrubbing
    def _scrub(self, data: bytes):
        """Replace echoed real values by their surrogates. Returns (data, number_of_replacements, secret_ids)."""
        n, ids = 0, set()
        for b in self.bd:
            n0 = n
            for needle, repl in b["pairs"]:                      # 7 first-layer x 4 second-layer encodings = 28 needles
                if needle in data:
                    data = data.replace(needle, repl)
                    n += 1
            for (_o, rc1, rc2), (_, sc1, sc2) in zip(b["r_cores"], b["s_cores"]):
                for rc, sc in ((rc1, sc1), (rc2, sc2)):
                    if rc in data:
                        data = data.replace(rc, sc)
                        n += 1
            if b"\n" in data or b"\r" in data:                   # whitespace-wrapped base64 (MIME): collapse only if needed
                stripped = codec.ws_strip(data)
                for (_o, rc1, rc2) in b["r_cores"]:
                    if rc1 in stripped or rc2 in stripped:
                        data = self._scrub_b64_only(stripped, b)
                        n += 1
                        break
            if b"=" in data or len(data) > 16:                   # base64 runs that embed the real secret
                data, k = self._scrub_b64_runs(data, b)
                n += k
            if n > n0:
                ids.add(b["s"].id)
        return data, n, ids

    @staticmethod
    def _scrub_b64_only(data, b):
        for (_o, rc1, rc2), (_, sc1, sc2) in zip(b["r_cores"], b["s_cores"]):
            for rc, sc in ((rc1, sc1), (rc2, sc2)):
                data = data.replace(rc, sc)
        return data

    _RUN = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")

    def _scrub_b64_runs(self, data, b):
        k = 0

        def sub(m):
            nonlocal k
            tok = m.group(0)
            core = tok.rstrip(b"=")
            try:
                dec = base64.b64decode(core.translate(bytes.maketrans(b"-_", b"+/")) + b"=" * (-len(core) % 4))
            except Exception:
                return tok
            if b["R"] in dec:
                k += 1
                new = base64.b64encode(dec.replace(b["R"], b["S"]))
                if b"-" in tok or b"_" in tok:
                    new = new.translate(bytes.maketrans(b"+/", b"-_"))
                if not tok.endswith(b"="):
                    new = new.rstrip(b"=")
                return new
            return tok
        return self._RUN.sub(sub, data), k

    def _needle_pairs(self):
        pairs = []
        for b in self.bd:
            pairs += [(n, r, b["s"].id) for n, r in b["pairs"]]
            for (_o, rc1, rc2), (_, sc1, sc2) in zip(b["r_cores"], b["s_cores"]):
                pairs += [(rc1, sc1, b["s"].id), (rc2, sc2, b["s"].id)]
        return pairs

    def _scrub_head(self, flow: http.HTTPFlow) -> None:
        """Headers (Set-Cookie included) and the HTTP/1 reason phrase, before anything is sent to the cell; streamed (SSE)
        responses leave mitmproxy right after this hook, so this must not wait for response()."""
        r = flow.response
        ids, surfaces, new_fields = set(), set(), []
        for k, v in r.headers.fields:
            nv, n, i = self._scrub(v)
            if n:
                ids |= i
                surfaces.add("header")
            new_fields.append((k, nv))
        r.headers.fields = tuple(new_fields)
        if r.reason:
            nr, n, i = self._scrub(r.reason.encode("utf-8", "surrogateescape"))
            if n:
                r.reason = nr.decode("utf-8", "surrogateescape")
                ids |= i
                surfaces.add("status")
        flow.metadata["egress_head_scrub"] = (ids, surfaces)

    def responseheaders(self, flow: http.HTTPFlow):
        r = flow.response
        if r is None or flow.metadata.get("egress_denied"):
            return
        try:
            self._scrub_head(flow)
        except Exception as e:                                   # fail closed: nothing of this response reaches the cell
            ctx.log.error(f"egress response header error: {type(e).__name__}")
            flow.response = http.Response.make(502, b"egress policy error\n", {"Content-Type": "text/plain"})
            flow.metadata["egress_denied"] = True
            return
        ct = r.headers.get("content-type", "")
        if ct.startswith("text/event-stream") and not r.headers.get("content-encoding"):   # SSE: streamed scrub with hold-back
            pairs, state = self._needle_pairs(), {"buf": b"", "ids": set()}
            cell_id, _ = self._cell(flow.client_conn)
            dest, scheme, fl = f"{flow.request.host}:{flow.request.port}", flow.request.scheme, flow.id[:8]

            def scrub_stream(chunk: bytes):
                buf = state["buf"] + chunk
                for nd, rp, sid in pairs:
                    if nd in buf:
                        buf = buf.replace(nd, rp)
                        state["ids"].add(sid)
                if chunk == b"":
                    state["buf"] = b""
                    if state["ids"]:
                        try:
                            self.sink.emit("scrub", cell_id, dest=dest, scheme=scheme, secrets=state["ids"],
                                           surfaces=["body:sse"], flow=fl)
                        except Exception as e:                   # the body is already scrubbed; record the failure loudly
                            ctx.log.error(f"egress sse scrub event error: {type(e).__name__}")
                    return buf
                k = 0
                for nd, _, _ in pairs:
                    for ln in range(min(len(nd) - 1, len(buf)), k, -1):
                        if buf.endswith(nd[:ln]):
                            k = ln
                            break
                state["buf"] = buf[len(buf) - k:] if k else b""
                return buf[:len(buf) - k]
            r.stream = scrub_stream

    def response(self, flow: http.HTTPFlow):
        if flow.response is None or flow.metadata.get("egress_denied"):
            return
        t0 = time.perf_counter()
        try:
            r = flow.response
            if "egress_head_scrub" not in flow.metadata:
                self._scrub_head(flow)
            ids, surfaces = (set(x) for x in flow.metadata.pop("egress_head_scrub"))
            n = 0
            if not r.stream:
                try:
                    body = r.get_content(strict=True)
                except ValueError:                               # an encoding mitmproxy cannot undo (e.g. "gzip, gzip"):
                    raise _Undecodable("response")               # the body cannot be scrubbed, so it is not delivered
                if body is None:
                    body = r.raw_content or b""
                    nb, n, i = self._scrub(body)
                    if n:
                        r.raw_content = nb
                elif body:
                    nb, n, i = self._scrub(body)
                    if n:
                        r.set_content(nb)
                if body and n:
                    ids |= i
                    surfaces.add("body")
            if ids:
                cell_id, _ = self._cell(flow.client_conn)
                self.sink.emit("scrub", cell_id, dest=f"{flow.request.host}:{flow.request.port}", scheme=flow.request.scheme,
                               secrets=ids, surfaces=surfaces, flow=flow.id[:8])
        except _Undecodable:
            self._blocked(flow, "response")
        except Exception as e:                                   # fail closed
            ctx.log.error(f"egress response error: {type(e).__name__}")
            self._deny(flow, 502, b"egress policy error (scrub)\n", "error")
        self.stats["resp_us"].append((time.perf_counter() - t0) * 1e6)

    # ------------------------------------------------------------------ WebSocket frames
    def websocket_message(self, flow: http.HTTPFlow):
        """Client frames are scanned and injected; server frames are scrubbed. After a tripwire the connection is quarantined via
        flow.metadata: every later frame in both directions is dropped (flow.kill() does not close an established WebSocket,
        mitmproxy issue 4711)."""
        msg = flow.websocket.messages[-1]
        if flow.metadata.get("egress_quarantine"):
            msg.drop()
            return
        cell_id, cell = self._cell(flow.client_conn)
        req = flow.request
        d = Dest(req.host.lower().rstrip("."), req.port, req.scheme)
        fl = flow.id[:8]
        try:
            if msg.from_client:
                hits = self._find("ws", msg.content)
                split = [] if hits else self._split_hits(flow, "ws", msg.content)
                if split:                                        # a value split across frames cannot be injected: tripwire
                    msg.drop()
                    flow.metadata["egress_quarantine"] = True
                    self._tripwire(cell_id, d, [(h, "split_across_messages") for h in split], fl, proto="ws")
                    return
                if not hits:
                    return
                bad = self._judge(cell, d, hits)                 # the Host header was already checked on the upgrade request
                if bad:
                    msg.drop()
                    flow.metadata["egress_quarantine"] = True
                    self._tripwire(cell_id, d, bad, fl, proto="ws")
                    return
                ids = {h[0] for h in hits if h[3] == "surrogate"}
                content = msg.content
                for b in self.bd:
                    if b["s"].id in ids:
                        content = content.replace(b["S"], b["R"])
                injected = {b["s"].id for b in self.bd if b["s"].id in ids and b["S"] in msg.content}
                if injected:
                    self.sink.emit("inject", cell_id, dest=str(d), scheme=d.scheme, secrets=injected, surfaces=["ws"],
                                   proto="ws", flow=fl)
                msg.content = content
                self._forwarded(cell_id, d, hits, injected, fl, proto="ws")
            else:
                data, n, ids = self._scrub(msg.content)
                if n:
                    msg.content = data
                    self.sink.emit("scrub", cell_id, dest=str(d), scheme=d.scheme, secrets=ids, surfaces=["ws"], proto="ws", flow=fl)
        except Exception as e:                                   # fail closed
            ctx.log.error(f"egress websocket error: {type(e).__name__}")
            msg.drop()
            flow.metadata["egress_quarantine"] = True

    # ------------------------------------------------------------------ raw TCP (non-HTTP) flows
    def tcp_start(self, flow: tcp.TCPFlow):
        self.sink.stats["allow_unlogged"] += 1

    def tcp_message(self, flow: tcp.TCPFlow):
        """Client bytes are scanned. No surrogate is ever injected into raw TCP. On a hit the message is emptied (flow.kill() does
        not stop forwarding) and the flow is quarantined: every later message in both directions is emptied."""
        msg = flow.messages[-1]
        if flow.metadata.get("egress_quarantine"):
            msg.content = b""
            return
        if not msg.from_client:
            return
        try:
            hits = self._find("tcp", msg.content) or self._split_hits(flow, "tcp", msg.content)
            if not hits:
                return
            host, port = flow.server_conn.address
            d = Dest(str(host).lower().rstrip("."), port, "tcp")
            cell_id, cell = self._cell(flow.client_conn)
            bad = self._judge(cell, d, hits)                     # surrogates are never permitted on the "tcp" surface
            if bad:
                msg.content = b""
                flow.metadata["egress_quarantine"] = True
                self._tripwire(cell_id, d, bad, flow.id[:8], proto="tcp")
            else:
                self._forwarded(cell_id, d, hits, set(), flow.id[:8], proto="tcp")
        except Exception as e:                                   # fail closed
            ctx.log.error(f"egress tcp error: {type(e).__name__}")
            msg.content = b""
            flow.metadata["egress_quarantine"] = True


class _Undecodable(Exception):
    """A body whose Content-Encoding cannot be undone cannot be scanned (spec 5.4: fail closed)."""


class NextLayerGuard:
    """A connection that mitmproxy decided to relay as raw TCP is closed before it is dialled when (strict mode) its destination is
    not listed for the cell or its listener is not mapped. (HTTP and TLS+HTTP get a 403 from Egress.request instead.)"""

    def __init__(self, egress: Egress):
        self.e = egress

    def next_layer(self, nl: layer.NextLayer):
        e = self.e
        if e.cfg is None or not e.cfg.strict or not isinstance(nl.layer, layers.TCPLayer) or not nl.context.server.address:
            return
        host, port = nl.context.server.address
        d = Dest(str(host).lower().rstrip("."), port, "tcp")
        cell_id, cell = e._cell(nl.context.client)
        if not e._listed(d, cell):
            try:
                e.sink.emit("unlisted_destination", cell_id, dest=str(d), scheme="tcp", proto="tcp",
                            reason="unmapped_listener" if cell is None else "unlisted_destination")
            except Exception as ex:
                ctx.log.error(f"egress tcp guard event error: {type(ex).__name__}")
            nl.layer = DenyLayer(nl.context)


addons = [Egress()]
