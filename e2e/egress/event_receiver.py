"""Receives the egress' best-effort POST copy of every audit line (spec G7) and appends each body to a JSONL file."""
import http.server
import sys

HOST, PORT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        with open(OUT, "ab") as f:
            f.write(body + b"\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer((HOST, PORT), H).serve_forever()
