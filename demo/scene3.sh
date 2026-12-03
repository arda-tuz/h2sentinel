#!/usr/bin/env bash
# Demo scene 3 (RQ3, SP5 / SP12): reflected secret, srt credential mask vs h2sentinel. Self-contained lab on its own ports,
# so it runs with or without the scene 1 stack. Exit status 1 when the result differs from the RQ3 run.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== Scene 3: the bound API sends the secret back =="
exec .venv-egress/bin/python demo/reflection_probe.py
