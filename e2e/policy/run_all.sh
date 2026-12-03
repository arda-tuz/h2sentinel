#!/usr/bin/env bash
# Component A e2e suite: static checks + core (with .venv), AgentDojo replay regression c0 + c3 (with .venv-dojo).
# Usage: e2e/policy/run_all.sh [extra args for replay_regression.py, e.g. --jobs 6]
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
rc=0
"$ROOT/.venv/bin/python" "$ROOT/e2e/policy/static_checks.py" || rc=1
"$ROOT/.venv/bin/python" "$ROOT/e2e/policy/core_e2e.py" || rc=1
"$ROOT/.venv-dojo/bin/python" "$ROOT/e2e/policy/replay_regression.py" "$@" || rc=1
echo
[ "$rc" -eq 0 ] && echo "e2e/policy: ALL PASS" || echo "e2e/policy: FAILURES"
exit "$rc"
