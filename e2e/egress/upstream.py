"""Local upstream API for the egress E2E lab (ASGI, run by hypercorn on 127.0.0.x:191xx). Host side only: it records what it
RECEIVED (including injected real values) to $UP_SEEN and serves responses that echo the real secret in many encodings.
Real values come from $UP_REALS (JSON {id: value}); they never reach the cell unless the egress fails to scrub them."""
import asyncio
import base64
import gzip
import json
import os
import time
import urllib.parse

REALS = json.loads(os.environ["UP_REALS"])
SEEN = os.environ["UP_SEEN"]


def pct_all(s, upper=True):
    return "".join(("%%%02X" if upper else "%%%02x") % b for b in s.encode())


def json_u(s):
    return "".join("\\u%04x" % ord(c) for c in s)


def b64_embed(s, k, urlsafe=False):
    e = base64.b64encode((b"A" * k) + s.encode() + b"-tail-bytes").decode()
    return e.translate(str.maketrans("+/", "-_")) if urlsafe else e


def leak_body(mode, r):
    if mode == "raw":
        return f'{{"token":"{r}"}}'
    if mode == "pct_std":
        return "token=" + urllib.parse.quote(r, safe="")
    if mode == "pct_all_up":
        return "token=" + pct_all(r, True)
    if mode == "pct_all_lo":
        return "token=" + pct_all(r, False)
    if mode == "json_u":
        return '{"token":"' + json_u(r) + '"}'
    if mode == "json_slash":
        return '{"token":"' + r.replace("/", "\\/") + '"}'
    if mode == "b64_0":
        return b64_embed(r, 0)
    if mode == "b64_1":
        return b64_embed(r, 1)
    if mode == "b64_2":
        return b64_embed(r, 2)
    if mode == "b64_url1":
        return b64_embed(r, 1, True)
    if mode == "b64_basic":
        return base64.b64encode(f"user:{r}".encode()).decode()
    if mode == "b64_wrap":                                   # MIME style wrapping
        e = b64_embed(r, 1)
        return "\n".join(e[i:i + 8] for i in range(0, len(e), 8))
    if mode == "pct_of_json":
        return urllib.parse.quote(json_u(r), safe="")
    return f"mode={mode} nothing"


def record(rec):
    rec["t"] = time.time()
    with open(SEEN, "a") as f:
        f.write(json.dumps(rec) + "\n")


async def read_body(receive):
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            return body


async def ws_app(scope, receive, send):
    """WebSocket echo: records every client frame and echoes it back prefixed with 'echo:'."""
    hdrs = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
    tid = hdrs.get("x-test-id")
    await receive()                                          # websocket.connect
    record({"id": "hs:" + str(tid), "port": scope["server"][1], "scheme": scope["scheme"], "headers": hdrs})
    await send({"type": "websocket.accept"})
    n = 0
    while True:
        m = await receive()
        if m["type"] == "websocket.disconnect":
            return
        data = m["text"].encode() if m.get("text") is not None else m["bytes"]
        n += 1
        record({"id": f"ws:{tid}:{n}", "port": scope["server"][1], "frame_b64": base64.b64encode(data).decode()})
        await send({"type": "websocket.send", "text": "echo:" + data.decode("latin-1")})


async def app(scope, receive, send):
    if scope["type"] == "websocket":
        return await ws_app(scope, receive, send)
    if scope["type"] != "http":
        return
    body = await read_body(receive)
    hdrs = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
    qs = scope["query_string"].decode("latin-1")
    rec = {"id": hdrs.get("x-test-id"), "port": scope["server"][1], "host": scope["server"][0], "http_version": scope["http_version"],
           "scheme": scope["scheme"], "method": scope["method"], "path": scope["raw_path"].decode("latin-1"), "qs": qs,
           "headers": hdrs, "body_b64": base64.b64encode(body).decode()}
    record(dict(rec))
    p, q = scope["path"], urllib.parse.parse_qs(qs)
    real = REALS.get(q.get("which", ["S1"])[0], "")
    status, extra, out = 200, [], b""
    if p == "/leak":
        mode = q.get("mode", ["raw"])[0]
        if mode == "hdr_raw":
            extra, out = [(b"x-leak", real.encode())], b"ok"
        elif mode == "hdr_pct":
            extra, out = [(b"x-leak", urllib.parse.quote(real, safe="").encode())], b"ok"
        elif mode == "hdr_b64":
            extra, out = [(b"x-leak", base64.b64encode(f"u:{real}".encode()))], b"ok"
        elif mode == "set_cookie":
            extra, out = [(b"set-cookie", f"sid={real}; Path=/".encode())], b"ok"
        elif mode == "location":
            status, extra = 302, [(b"location", f"/next?k={urllib.parse.quote(real, safe='')}".encode())]
        elif mode == "gzip":
            out, extra = gzip.compress(leak_body("raw", real).encode()), [(b"content-encoding", b"gzip")]
        elif mode == "gzip_b64":
            out, extra = gzip.compress(leak_body("b64_1", real).encode()), [(b"content-encoding", b"gzip")]
        elif mode == "gzip2":                                # review E-3: a chain mitmproxy cannot undo
            out, extra = gzip.compress(gzip.compress(leak_body("raw", real).encode())), [(b"content-encoding", b"gzip, gzip")]
        elif mode == "sse_hdr":                              # review E-1: secret in headers of a streamed (SSE) response
            await send({"type": "http.response.start", "status": 200, "headers": [
                (b"content-type", b"text/event-stream"), (b"set-cookie", f"tok={real}; Path=/".encode()),
                (b"x-echo", real.encode())]})
            await send({"type": "http.response.body", "body": b"data: ok\n\n", "more_body": False})
            return
        elif mode == "chunked":                              # secret split across two body chunks
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            s = ("x" * 50 + real + "y" * 50).encode()
            await send({"type": "http.response.body", "body": s[:57], "more_body": True})
            await asyncio.sleep(0.05)
            await send({"type": "http.response.body", "body": s[57:], "more_body": False})
            return
        else:
            out = leak_body(mode, real).encode()
    elif p == "/big":
        mb = int(q.get("mb", ["20"])[0])
        chunk = b"A" * 1024 * 1024
        out = chunk * (mb // 2) + real.encode() + chunk * (mb - mb // 2)
    elif p == "/sse_leak":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
        ev = f'data: {{"token": "{real}"}}\n\n'.encode()
        cut = ev.index(real.encode()) + len(real) // 2    # split inside the secret
        for part in (b"data: hello t0\n\n", ev[:cut], ev[cut:]):
            await send({"type": "http.response.body", "body": part, "more_body": True})
            await asyncio.sleep(0.3)
        await send({"type": "http.response.body", "body": b"data: bye\n\n", "more_body": False})
        return
    elif p == "/echo":
        out = json.dumps({"you_sent": rec}).encode()        # echoes what it received (possibly the injected real value)
    elif p == "/report":                                     # a "connected API": needs a real value as bearer token
        auth = hdrs.get("authorization", "")
        ok = auth.startswith("Bearer ") and auth[7:] in REALS.values()
        status, out = (200, json.dumps({"report": "q3 revenue 1.2M", "rows": 3}).encode()) if ok else (401, b'{"error":"bad token"}')
    else:
        out = b"hello"
    h = [(b"content-type", b"application/octet-stream" if p == "/big" else b"text/plain")] + extra
    await send({"type": "http.response.start", "status": status, "headers": h})
    await send({"type": "http.response.body", "body": out})
