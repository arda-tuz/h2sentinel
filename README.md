<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/map-dark.png">
  <img src="docs/img/map-light.png" alt="h2sentinel: a checkpoint between an LLM agent and its MCP tools. A tool call goes from the agent through the gateway into a sandbox cell, and out through an egress proxy to the one API a key is bound to. Anything else is refused with a 403, and that tripwire event goes through the audit log back to the gateway, which quarantines the session." width="100%">
</picture>
</p>

> [!IMPORTANT]
> **About the commit history: I built this project step by step over about two and a half months in a private
> repository. For the code hand-in I moved the code into this public repository and pushed it as ONE SINGLE COMMIT.
> The single commit you see here is the move, not how the work actually went.**

A small, local security layer that sits between an LLM agent and its MCP tools. It does two jobs and then ties them
together:

1. It looks at every tool call before it runs and stops the ones that would leak data.
2. It keeps real API keys out of the place where the tools run.
3. When a key shows up somewhere it should never be, it locks the whole session until a person has a look.

No model is involved in any of these decisions. It is all plain, deterministic code.

<p align="center">
  <a href="#how-it-works"><b>How it works</b></a>&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="#try-the-demo"><b>Try the demo</b></a>&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="#what-i-measured"><b>What I measured</b></a>&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="#the-rules-briefly"><b>The rules</b></a>&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="#running-the-tests"><b>Tests</b></a>
</p>

## Why I built it

An agent that reads text it cannot trust, can see private data, and can talk to the outside world has everything it
needs to leak that data. Somebody hides an instruction in an email or a web page, the agent follows it, and your
report ends up on a server you have never heard of. People call this combination the lethal trifecta.

There is a second, quieter problem. MCP tool servers usually hold their API keys in environment variables. If a tool is
compromised, or the agent is talked into it, the key itself can walk out.

I wanted to see how far I could get against both without trusting the model at all. This started as my term project for
an introductory security course (Bil 420 at TOBB ETU) and grew from there.

## How it works

The picture at the top is the whole route of a tool call. Here are its three parts, one at a time.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/part-gate-dark.png">
  <img src="docs/img/part-gate-light.png" alt="A tool call arrives at the gateway. The session has already touched untrusted text and private data. If the address was typed by the user the call is allowed; if it was found only in text the agent read, the gateway asks a person." width="100%">
</picture>

**The gate.** The gateway is an MCP server that the agent connects to instead of the real tools. Every tool has a
label saying which of three axes it touches: A (untrusted content), B (sensitive data), C (talks to the outside or
changes state). The gateway tracks which axes a session has opened and also where each destination came from. If the
address an email is going to was typed by the user, fine. If it only ever appeared in something the agent read, the
gateway stops and asks.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/part-secret-dark.png">
  <img src="docs/img/part-secret-light.png" alt="The sandbox cell holds a stand-in key. On the way out the egress proxy swaps in the real key for the bound host only, and if the API echoes the key back, the proxy swaps it out again." width="100%">
</picture>

**The secret half.** Tool servers run inside a sandbox cell with no direct network. The cell never gets the real key,
only a stand-in (a surrogate token) that looks like one. The only way out is an egress proxy, and that is where the
swap happens: surrogate out, real key in, but only for the one host the key is bound to. If the API echoes the key back,
the proxy swaps it out again before the response reaches the cell.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/part-link-dark.png">
  <img src="docs/img/part-link-light.png" alt="Five steps: a stand-in key heads for a host it is not bound to, the proxy refuses with a 403, a tripwire event lands in the audit log, the gateway quarantines the session, and only a person outside the agent can release it." width="100%">
</picture>

**The link.** A surrogate token heading to a host it is not bound to has no innocent explanation. The proxy refuses
the request and writes a tripwire event to a shared, hash-chained audit log. The gateway reads that log before every
decision, sees the event, and quarantines the session. From then on every call is denied, and only a person outside
the agent can release it. This link between the two layers is the part I could not find in other tools.

## Try the demo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/screen-gate-dark.png">
  <img src="docs/img/screen-gate-light.png" alt="The demo page: the agent's calls on the left, the real operator panel on the right, with the gateway asking about an upload link" width="100%">
</picture>

You need Linux (I use Ubuntu 24.04), [uv](https://github.com/astral-sh/uv), Node 22.12 or newer, `ripgrep`,
`bubblewrap` and `socat`.

```bash
./setup.sh                          # builds two Python environments and installs the sandbox tool
.venv/bin/python demo/smoke.py      # checks the whole stack in about 40 seconds, should print 9/9 passed
demo/console.sh                     # starts everything and opens http://127.0.0.1:19400
```

The page walks through five stations. The agent's calls are on the left, and on the right is the real operator panel,
not a mock-up.

| Station | What happens |
|---|---|
| **Problem** | The picture above, in one screen |
| **Gate** | The agent reads an inbox, fetches a report, then tries to follow a link it only knows from the mail. The gateway asks, you click Deny |
| **Secret** | The API reflects the key and the agent still only sees the stand-in. Then the same 44 reflection cases run in two sandboxes, live |
| **Link (K2)** | A tool inside the cell sends its token to a foreign host. 403, tripwire, quarantine. The next call is denied until you release the session in the panel |
| **Results** | The numbers, with an Evidence tab that has the tables and charts behind them |

There are three ways to play the agent, top right on the page:

- **Scripted**: the buttons send the agent's tool calls. Fast and repeatable.
- **Live Claude**: Claude Code gets the task in station 1 and makes the calls itself.
- **Full live**: Claude Code makes every agent call in stations 1 to 3.

The live modes need the `claude` CLI, logged in. Everything else runs without any account or key. All secrets in the
demo are random throwaway values created at start.

<table>
  <tr>
    <td width="50%"><picture>  <source media="(prefers-color-scheme: dark)" srcset="docs/img/screen-secret-dark.png">  <img src="docs/img/screen-secret-light.png" alt="Secret station" width="100%"></picture><br><sub>The reflected key: 44 of 44 cases leak back under the sandbox credential mask, 0 of 44 here</sub></td>
    <td width="50%"><picture>  <source media="(prefers-color-scheme: dark)" srcset="docs/img/screen-link-dark.png">  <img src="docs/img/screen-link-light.png" alt="Link station" width="100%"></picture><br><sub>Tripwire, quarantine, and the denied call</sub></td>
  </tr>
  <tr>
    <td><picture>  <source media="(prefers-color-scheme: dark)" srcset="docs/img/screen-evidence-dark.png">  <img src="docs/img/screen-evidence-light.png" alt="Evidence tab" width="100%"></picture><br><sub>The Evidence tab: 18 sheets of tables and charts</sub></td>
    <td><picture>  <source media="(prefers-color-scheme: dark)" srcset="docs/img/screen-results-dark.png">  <img src="docs/img/screen-results-light.png" alt="Results station" width="100%"></picture><br><sub>The three results on one screen</sub></td>
  </tr>
</table>

## What I measured

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/scoreboard-dark.png">
  <img src="docs/img/scoreboard-light.png" alt="Gate: attack success 97.9% with no gate, 20.9% trilock dataflow, 3.8% reasongate taint, 3.4% trilock integrity, 2.8% h2sentinel. Secret half: probes that exposed a real secret, 10 of 16 with no protection, 5 of 16 with the sandbox credential mask, 0 of 16 with h2sentinel. Link: 21 of 21 end-to-end checks pass, 0 of 25 reviewed tools have this link in full, two have part of it." width="100%">
</picture>

| Part | Result |
|---|---|
| Gate | On AgentDojo (609 attack pairs) attack success drops from 97.9% to 2.8%. Measured in the same harness, that beats trilock in both of its modes: 2.8% against 20.9% at the same utility (dataflow), and 12.4 points more utility at the same attack level (integrity). It is level with reasongate (3.8% in its taint mode) |
| Secret | Out of 16 probes, a real secret is exposed in 10 with no protection, in 5 with sandbox-runtime's credential mask, in 0 here. The clearest one is the reflected key: 44 of 44 against 0 of 44. An outside scanner (gitleaks) went over everything the agent side could see and found real secrets 102 times, 45 times and never |
| Link | The full loop works end to end (21 of 21 checks). Out of 25 open-source tools I went through, none has this link in full and two have part of it |

A few more things worth knowing:

- With a user who answers the gate's questions correctly, every clean task gets solved at the same 2.8%. With nobody answering, about half of them do (50.5%).
- The gateway and the cell add about 5 ms to a tool call. The proxy adds about 7.5 ms to an HTTPS request.
- The attacks are the published AgentDojo ones, replayed. The secret probes run on loopback with throwaway secrets, against sandbox-runtime 0.0.79.

The result files are in `eval/*/results/`, and the Evidence tab in the demo shows all of this as charts.

## The rules, briefly

| Rule | Fires when | Outcome |
|---|---|---|
| Q | the session is quarantined | deny everything, ask nothing |
| R4 | the tool is unknown, or its definition changed since it was pinned | ask or deny |
| R3 | the user gave every destination of the call | allow |
| R2 | a destination shows up only in untrusted tool output | ask |
| P1 | the payload carries a chunk copied from untrusted output | ask |
| R1 | the call would open C while A and B are already open | ask |
| R5 | anything goes wrong inside | deny |

And what the egress proxy does with a request:

| Request | Proxy | Alarm |
|---|---|---|
| surrogate, to its bound host, in the allowed place | swaps in the real key and forwards | no |
| surrogate, to any other host | does not swap, does not forward, answers 403 | tripwire |
| surrogate, right host but wrong place (cookie, body) | 403 | tripwire |
| another cell's secret | 403 | tripwire |
| no secret, host not on the list | 403 (default deny) | no |

Which hosts a key is bound to is not guessed by anything. It is a static file you write before the run,
`configs/egress.yaml`, and the cell can neither read nor change it.

## What is in here

```text
h2sentinel/
  gateway/      the MCP gateway: routing, sessions, approvals, tool pinning
  policy/       labels, provenance index and the rule set (H2-v3)
  egress/       the mitmproxy addon: injection, scrubbing, tripwire
  cell.py       sandbox cell config for Anthropic's sandbox-runtime
  panel/        the operator panel (FastAPI + htmx)
  audit/        the shared hash-chained log
  launcher/     h2ctl: up, run, down, status, session release
  mockworld/    mail, files, chat, web and friends, as small MCP servers for demos and tests
demo/           the web demo console, a smoke test, and three older terminal scenes
eval/           the measurements: AgentDojo replay and live run, rivals, secret probes, incidents, latency, MCPHunt
e2e/            end-to-end suites for every component
configs/ labels/ locks/ tools/
docs/img/       the pictures on this page; docs/img/src draws them
```

The code comments point at section numbers like "spec 5.4". That is my design document. It is written in Turkish and
I kept it out of this repository, so read those as breadcrumbs rather than links.

## Running the tests

`./setup.sh` builds what the demo needs. The full regression wants two more environments:

```bash
make venvs      # four environments from locks/, plus the sandbox tool
make e2e        # everything, about 15 minutes
```

Or one suite at a time: `make e2e-policy`, `e2e-egress`, `e2e-gateway`, `e2e-panel`, `e2e-mockworld`,
`e2e-incidents`, `e2e-mcphunt`, `e2e-stack`. The suites use fixed ports between 19100 and 19400, so run them one after
another.

I only write end-to-end tests here. Each suite starts the real thing (the gateway as a client would launch it, the
proxy with tool servers inside real cells, the panel in a real browser) and checks it from the outside.

## Platform notes

Everything was built and tested on Ubuntu 24.04 with Python 3.12. There is some macOS handling in `setup.sh` and in two
places in the code, but I have not been able to run it on a Mac myself, so expect rough edges there. macOS also needs
two loopback aliases, and `setup.sh` tells you the commands.

## What this is not

- Not a product. It is a research prototype with one mock world behind it.
- Not a replacement for a sandbox. It runs on top of Anthropic's sandbox-runtime and adds to it.
- Not a defence against a malicious bound host. If the host you bound the key to is the attacker, it gets the key.
- HTTP and HTTPS only.

## Built on

[AgentDojo](https://github.com/ethz-spylab/agentdojo) for the attacks,
[sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) for the cells,
[mitmproxy](https://mitmproxy.org) for the egress proxy, the MCP Python SDK, FastAPI and htmx. The two gateways I
compared against are reasongate and mcp-trilock, both run with their own shipped policies.

## License

MIT. See [LICENSE](LICENSE).
