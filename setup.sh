#!/usr/bin/env bash
# One-time setup for the h2sentinel demo (macOS or Linux). Safe to run again.
#   ./setup.sh            install what is missing, build the two Python environments, install the sandbox tool
# Exit 2 means: one command needs your password; it is printed, run it and start ./setup.sh again.
set -euo pipefail
cd "$(dirname "$0")"
os=$(uname -s)
have() { command -v "$1" >/dev/null 2>&1; }
step() { printf '\n== %s\n' "$*"; }

step "1/5 tools"
if [ "$os" = Darwin ]; then
  have brew || { echo "Homebrew is missing. Install it from https://brew.sh and run ./setup.sh again."; exit 1; }
  have uv   || brew install uv
  have node || brew install node
  have rg   || brew install ripgrep
else
  missing=""
  for t in uv node rg bwrap socat; do have "$t" || missing="$missing $t"; done
  if [ -n "$missing" ]; then
    echo "Missing:$missing"
    echo "Ubuntu / Debian:  sudo apt install -y bubblewrap socat ripgrep nodejs npm   and   curl -LsSf https://astral.sh/uv/install.sh | sh"
    exit 1
  fi
fi
nodev=$(node --version | sed 's/^v//'); major=${nodev%%.*}; rest=${nodev#*.}; minor=${rest%%.*}
if [ "$major" -lt 22 ] || { [ "$major" -eq 22 ] && [ "$minor" -lt 12 ]; }; then
  echo "node $nodev is too old: the sandbox tool needs node >= 22.12 (macOS: brew upgrade node)"; exit 1
fi
echo "uv $(uv --version | awk '{print $2}'), node $nodev, rg ok"

step "2/5 Python environments (uv downloads Python 3.12 if needed)"
uv venv -q -p 3.12 --allow-existing .venv
uv pip install -q --python .venv -r locks/venv.txt -e '.[gateway,panel]'
uv venv -q -p 3.12 --allow-existing .venv-egress
uv pip install -q --python .venv-egress -r locks/venv-egress.txt -e .
echo ".venv and .venv-egress ready"

step "3/5 sandbox tool (Anthropic sandbox-runtime 0.0.79)"
npm ci --prefix tools/srt --silent
tools/srt/node_modules/.bin/srt --version 2>/dev/null || echo "srt installed"

step "4/5 loopback addresses"
if [ "$os" = Darwin ]; then
  need=""
  for ip in 127.0.0.2 127.0.0.5; do ifconfig lo0 | grep -q "inet $ip " || need="$need $ip"; done
  if [ -n "$need" ]; then
    for ip in $need; do sudo -n ifconfig lo0 alias "$ip" up 2>/dev/null || true; done
    still=""
    for ip in $need; do ifconfig lo0 | grep -q "inet $ip " || still="$still $ip"; done
    if [ -n "$still" ]; then
      echo "macOS has only 127.0.0.1 on the loopback interface. The demo's mock API listens on 127.0.0.2 and 127.0.0.5."
      echo "Run this yourself (it asks for the Mac's password), then run ./setup.sh again:"
      echo
      for ip in $still; do printf '    sudo ifconfig lo0 alias %s up\n' "$ip"; done
      echo
      echo "(The aliases last until the next reboot.)"
      exit 2
    fi
  fi
  echo "127.0.0.2 and 127.0.0.5 are up"
else
  echo "Linux: 127.0.0.0/8 is local already"
fi

step "5/5 Claude Code (only for the two live modes)"
if have claude; then echo "claude $(claude --version 2>/dev/null | head -1)"; else
  echo "claude is not on PATH: the Scripted mode works without it; Live Claude and Full live need it (and a login)."; fi

echo
echo "Setup done. Next:  .venv/bin/python demo/smoke.py     (checks the whole stack, about 40 s)"
echo "Then:              demo/console.sh                    (opens http://127.0.0.1:19400)"
