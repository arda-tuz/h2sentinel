# Demo

Two ways to see h2sentinel work. The web console is the one I use.

## Web console

```bash
demo/console.sh            # starts the stack and opens http://127.0.0.1:19400 ; Ctrl+C stops everything
demo/console.sh sonnet     # same, with another model for the live modes (default: haiku)
```

One page, five stations along the top: Problem, Gate, Secret, Link (K2), Results. The agent's calls are on the left,
the real operator panel is on the right in a frame. The next button to press always has a blue frame.

- **Scripted / Live Claude / Full live** (top right) picks who plays the agent. Scripted needs nothing. The two live
  modes run `claude -p`, so they need the Claude Code CLI, logged in.
- **Evidence** (purple button, key `E`) opens the tables and charts behind the results. It does not touch the demo's
  state, so you can go there in the middle of a step and come back.
- **Reset** starts a fresh session in about five seconds. The old audit log is moved to `var/archive/`.
- The timer starts on your first click. Click it to reset it.

In the Gate station the gateway asks a question: answer it in the panel (Approve or Deny). In the Link station, press
"Release quarantine" in the panel and confirm the browser's dialog.

What is real: the gateway, the rules, the approval flow, the sandbox cell with the tool servers in it, the egress proxy,
the tripwire, the quarantine and the 44-case comparison against sandbox-runtime's credential mask, which runs again
every time you press the button. What is staged: the mail, files and API are a small mock world on loopback, the
"attacker" host does not exist, and all keys are random values made at start.

`demo/smoke.py` makes the same calls as the buttons, without a browser, and prints PASS or FAIL per step:

```bash
.venv/bin/python demo/smoke.py
```

## Terminal scenes

The older way, with Claude Code's own terminal UI next to the panel.

```bash
demo/scene1.sh      # a real agent session: the secret-less cell and one approval
demo/scene2.sh      # a replayed AgentDojo attack, then the tripwire and the quarantine (needs make venvs)
demo/scene3.sh      # the reflected secret: sandbox-runtime's mask against h2sentinel
demo/down.sh        # stop the stack and verify the audit chain
```

## Ports

19400 console, 19300 panel, 19181 mock API, 19110 and 19111 egress. The reflection run uses 19210, 19211, 19281 and
19285 so that it can run next to the stack.
