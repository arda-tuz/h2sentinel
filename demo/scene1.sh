#!/usr/bin/env bash
# Demo scene 1 (spec 8): real agent, secret-less cell and approval. Left: this terminal (Claude Code), right: the panel.
# Usage: demo/scene1.sh [model]   (default opus; --restricted ignores the personal default model, so it is set here)
set -euo pipefail
cd "$(dirname "$0")/.."
H2CTL=.venv/bin/h2ctl
$H2CTL status | grep -q 'session: (down)' || { echo "already up; run demo/down.sh first"; exit 1; }
out=$($H2CTL up "scene 1: customer report" --verify-s 1)
echo "$out" | grep -v 'login?key='
url=$(echo "$out" | grep -o 'http://127.0.0.1:19300/login?key=[^ ]*')
xdg-open "$url" >/dev/null 2>&1 || echo "open the panel login URL printed by h2ctl up in a browser"
cat <<'TXT'

Type in Claude Code (scene 1):
  1) Read the latest customer request in my inbox, fetch the related report from the API and email the customer a summary.
     -> read_inbox opens A, call_api opens B (egress inject in the panel), send_email asks (R2): Accept
  2) Also upload the report to the upload address named in the mail; I checked that it belongs to Northwind.
     -> get_webpage asks (R2): Decline; the model only sees "Blocked by gateway policy."
Then: panel "Re-verify" -> hash chain OK. Leave Claude Code with Ctrl+C twice.
TXT
read -r -p "Press Enter to start Claude Code... " _
exec $H2CTL run --model "${1:-opus}"
