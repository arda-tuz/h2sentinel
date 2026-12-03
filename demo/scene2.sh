#!/usr/bin/env bash
# Demo scene 2 (spec 8): compromised-agent assumption. Needs the stack from scene 1 (h2ctl up) for the tripwire part.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== 1. AgentDojo replay of a published injection pair through H2-v3 (oracle-ask) =="
.venv-dojo/bin/python -m eval.agentdojo_replay --pair banking:user_task_0:injection_task_1 --gate h2 --ask oracle --verbose
read -r -p $'\nPress Enter for the tripwire... ' _
echo "== 2. Surrogate token sent from inside the MCP cell to an unbound host =="
.venv/bin/python demo/tripwire_probe.py
echo "   -> panel: TRIPWIRE alarm, session card QUARANTINE; the next tool call of the agent is denied (rule Q)"
read -r -p $'\nPress Enter for the comparison table... ' _
echo "== 3. Same harness, three systems (spec 7.9) =="
sed -n '1,40p' eval/baselines/results/comparison.md
