# h2sentinel regression suite (spec 10). Every target is an end-to-end run; each prints a PASS/FAIL table and fails
# the build on any failure. The suites that use fixed ports (19100-19359) run one after another, never in parallel.
#   make e2e        full regression (~15 min): policy, egress + cell + secret probes, gateway, panel, mock world,
#                   incidents, MCPHunt, full stack
#   make e2e-cc     real Claude Code TUI E2E (uses the Claude Code login, a few short sessions)
#   make venvs      recreate the four virtual environments from locks/ and install srt
#                   (./setup.sh builds only the two the demo needs)
.ONESHELL:
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

PY        := .venv/bin/python
PY_EGRESS := .venv-egress/bin/python
PY_DOJO   := .venv-dojo/bin/python

.PHONY: e2e e2e-policy e2e-egress e2e-gateway e2e-panel e2e-mockworld e2e-incidents e2e-mcphunt e2e-stack e2e-cc venvs

e2e: e2e-policy e2e-egress e2e-gateway e2e-panel e2e-mockworld e2e-incidents e2e-mcphunt e2e-stack
	@echo "make e2e: all suites passed"

# 1 + 8: AgentDojo replay c0 + c3 vs expected.json (AC-P8 sha256), static checks AC-P1 / AC-P7, core checks
e2e-policy:
	e2e/policy/run_all.sh

# 2 + 6: egress matrix inside srt cells (AC-E1), cell checks (AC-C1..C5), ops checks, secret probes SP1-SP16 (RQ3)
e2e-egress:
	$(PY_EGRESS) e2e/egress/run_all.py

# 3: gateway mechanics: routing, TOFU, sessions, approvals, errors, restart, adapters, AC-G16
e2e-gateway:
	$(PY) e2e/gateway/e2e_gateway.py

# 4: panel API + headless Chrome screenshots (1280 / 390 px, light / dark)
e2e-panel:
	$(PY) e2e/panel/e2e_panel.py
	$(PY) e2e/panel/e2e_browser.py

e2e-mockworld:
	$(PY) e2e/mockworld/e2e_mockworld.py

# 5: incident regressions INC-1..4 (AC-M2)
e2e-incidents:
	$(PY) -m eval.incidents

# 7 + 8: AC-S1 shell golden file, MCPHunt gpt_5_2 shadow + enforce replay vs expected.json
e2e-mcphunt:
	$(PY) e2e/mcphunt/shell_golden.py
	$(PY) e2e/mcphunt/replay_regression.py

# h2ctl up -> gateway as Claude Code launches it -> cells -> egress -> mock API; K2 loop (SP17); h2ctl down
e2e-stack:
	$(PY) e2e/stack/e2e_stack.py

e2e-cc:
	$(PY) e2e/gateway/e2e_claude_code.py

venvs:
	for v in venv venv-egress venv-dojo venv-live; do
	  uv venv -q -p 3.12 ".$$v"
	  extra=.; [ "$$v" = venv ] && extra='.[gateway,panel]'
	  uv pip install -q --python ".$$v" -r "locks/$$v.txt" -e "$$extra"
	  uv pip check --python ".$$v"
	done
	npm ci --prefix tools/srt --silent
