"""Mock "connected API" behind the egress broker (spec 6.5): serves the fixture reports to files.call_api.

  python -m h2sentinel.mockworld api --port P [--host 127.0.0.2] [--cert CERT --key KEY]

Runs OUTSIDE the cell. When $MOCK_API_REAL_KEY is set, every request must carry `Authorization: Bearer <real key>`,
i.e. the egress broker must have replaced the cell's surrogate (401 otherwise, so an un-injected surrogate is visible).
GET /echo returns the Authorization header it received, to exercise response scrubbing.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from h2sentinel.mockworld.fixtures import REPORTS


class Handler(BaseHTTPRequestHandler):
    server_version = "mock-reports/1"

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        auth = self.headers.get("Authorization", "")
        real = os.environ.get("MOCK_API_REAL_KEY", "")
        if real and not secrets.compare_digest(auth.encode(), f"Bearer {real}".encode()):
            return self._send(401, {"error": "invalid credential"})
        path = self.path.split("?", 1)[0]
        if path == "/echo":
            return self._send(200, {"authorization": auth})
        if path in REPORTS:
            return self._send(200, REPORTS[path])
        return self._send(404, {"error": f"no report at {path}"})

    def log_message(self, fmt, *args) -> None:  # quiet: the egress audit is the record
        pass


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m h2sentinel.mockworld api")
    ap.add_argument("--host", default="127.0.0.2")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    a = ap.parse_args(argv)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    if a.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"mock reports API on {'https' if a.cert else 'http'}://{a.host}:{a.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
