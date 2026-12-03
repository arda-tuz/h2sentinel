"""python -m h2sentinel.egress.verify_chain <audit dir>  -> exit 0 if the shared audit chain (and its SQLite mirror) is intact."""
import json
import sys

from h2sentinel.audit import verify

if len(sys.argv) != 2:
    sys.exit("usage: python -m h2sentinel.egress.verify_chain <audit dir>")
r = verify(sys.argv[1])
print(("OK" if r["ok"] else "BROKEN") + f" events={r['events']} head_seq={r['head_seq']}" +
      ("" if r["ok"] else " problems=" + json.dumps(r["problems"][:5])))
sys.exit(0 if r["ok"] else 1)
