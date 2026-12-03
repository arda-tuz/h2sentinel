#!/usr/bin/env bash
# Demo console (web): starts the stack and the console server, opens the page. Ctrl+C stops everything.
# Usage: demo/console.sh [model]     (model for the "Live Claude" mode; default haiku)
set -euo pipefail
cd "$(dirname "$0")/.."
old=$(lsof -ti tcp:19400 -sTCP:LISTEN 2>/dev/null || true)                 # an earlier console still running: stop it first
if [ -n "$old" ]; then kill $old 2>/dev/null || true; sleep 3; fi
if [ "$(uname -s)" = Darwin ]; then                           # the mock API and the reflection run bind 127.0.0.2 and 127.0.0.5
  for ip in 127.0.0.2 127.0.0.5; do
    ifconfig lo0 | grep -q "inet $ip " || { echo "loopback alias $ip is missing. Run:  sudo ifconfig lo0 alias $ip up"; exit 2; }
  done
fi
.venv/bin/h2ctl down >/dev/null 2>&1 || true
( for _ in $(seq 1 80); do
    if curl -s -o /dev/null http://127.0.0.1:19400/api/status; then
      if [ "$(uname -s)" = Darwin ]; then open http://127.0.0.1:19400/ || true
      elif command -v google-chrome >/dev/null; then google-chrome --new-window http://127.0.0.1:19400/ >/dev/null 2>&1 &
      else xdg-open http://127.0.0.1:19400/ >/dev/null 2>&1 || true; fi
      break
    fi
    sleep 0.5
  done ) &
exec .venv/bin/python demo/console/server.py --model "${1:-haiku}"
