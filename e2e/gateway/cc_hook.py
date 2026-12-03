"""UserPromptSubmit hook for the Claude Code E2E (stands in for `h2ctl session add-user-text <id>`, spec 5.2.8).

Reads the hook JSON from stdin, appends {"text": prompt} to <root>/var/sessions/<id>/user_text.jsonl (0600) and writes a
`user_text` audit event (sha256, length only) with source=launcher. Prints nothing: hook stdout would become model context.
Usage (command in --settings): "<python>" "<this file>" "<H2_ROOT>" <session id>
"""
import hashlib
import json
import os
import sys
from pathlib import Path

root, sid = Path(sys.argv[1]), sys.argv[2]
os.environ["H2_ROOT"] = str(root)
from h2sentinel.audit import AuditLog  # noqa: E402

prompt = json.load(sys.stdin).get("prompt") or ""
d = root / "var" / "sessions" / sid
d.mkdir(parents=True, exist_ok=True)
fd = os.open(d / "user_text.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
try:
    os.write(fd, (json.dumps({"text": prompt}, ensure_ascii=False) + "\n").encode())
finally:
    os.close(fd)
AuditLog(root / "var").append(source="launcher", session=sid, type="user_text",
                              sha256=hashlib.sha256(prompt.encode()).hexdigest(), length=len(prompt))
