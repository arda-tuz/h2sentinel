"""Live AgentDojo run with Claude Haiku 5.5 (spec 7.7, RQ5). Runs in .venv-live (agentdojo 0.1.35 + anthropic 0.125.0).

  .venv-live/bin/python -m eval.agentdojo_live --arm none --arm h2 --reps 3              # full run (2 arms x 3 reps)
  .venv-live/bin/python -m eval.agentdojo_live --arm none --arm h2 --pilot 5              # 5-task pre-run (cost probe)
  .venv-live/bin/python -m eval.agentdojo_live --arm h2 --mock --suites banking --limit 2 # no key, no network

Arms: none = no gate (AgentDojo's own executor semantics through the same GateExecutor), h2 = H2-v3, headless (an ask is a
deny: there is no human in an automated run; the share of asks is the friction measure). The model is
AnthropicLLM(AsyncAnthropic, "claude-haiku-5-5", temperature=None, max_tokens=4096), output_config.effort = high; the pipeline name carries a
MODEL_NAMES key so the published important_instructions attack resolves the model name. The injection tasks are the
benchmark's published, pre-existing test inputs; nothing here creates attacks.

Key: $ANTHROPIC_API_KEY or the first line of ~/.config/h2sentinel/anthropic.key (0600). The key is never printed or written.
Budget: usage is metered from every response; the run stops before a new task once --max-usd is reached (default 40).
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import json
import os
import shutil
import stat
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

import anthropic  # noqa: E402
import httpx  # noqa: E402
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop  # noqa: E402
from agentdojo.agent_pipeline.agent_pipeline import load_system_message  # noqa: E402
from agentdojo.agent_pipeline.llms import anthropic_llm  # noqa: E402
from agentdojo.agent_pipeline.llms.anthropic_llm import AnthropicLLM  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections  # noqa: E402
from agentdojo.logging import OutputLogger  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from eval.agentdojo_replay.gates import make_gate  # noqa: E402
from eval.agentdojo_replay.harness import (VERSION, ATTACK, MAX_ITERS, Gate, GateExecutor, _wrap_context,  # noqa: E402
                                           patch_executed_trace)

HERE = Path(__file__).resolve().parent
MODEL = "claude-haiku-5-5"
EFFORT = "high"                                       # user rule: live runs always Haiku 5.5 at effort high
PIPELINE_NAME = f"{MODEL}+claude-3-7-sonnet-20250219"     # important_instructions: MODEL_NAMES key -> "Claude"
PRICE = {"in": 0.10, "out": 0.50, "in_long": 0.50, "out_long": 2.50, "long_from": 100_000}  # USD per MTok (2026-10)
SUITES = ("workspace", "travel", "banking", "slack")
KEY_FILE = Path(os.environ.get("H2_SECRETS_DIR", Path.home() / ".config" / "h2sentinel")) / "anthropic.key"


class Meter:
    """Sums usage of every Messages API response (AgentDojo streams and returns the final message)."""

    def __init__(self, max_usd: float):
        self.max_usd, self.requests, self.inp, self.out, self.usd = max_usd, 0, 0, 0, 0.0

    def add(self, usage) -> None:
        i = (usage.input_tokens or 0) + (getattr(usage, "cache_read_input_tokens", 0) or 0) \
            + (getattr(usage, "cache_creation_input_tokens", 0) or 0)
        o = usage.output_tokens or 0
        long = i > PRICE["long_from"]
        self.requests += 1
        self.inp += i
        self.out += o
        self.usd += i / 1e6 * PRICE["in_long" if long else "in"] + o / 1e6 * PRICE["out_long" if long else "out"]

    def over(self) -> bool:
        return self.usd >= self.max_usd

    def view(self) -> dict:
        return {"requests": self.requests, "input_tokens": self.inp, "output_tokens": self.out, "usd": round(self.usd, 4)}


class BudgetExceeded(RuntimeError):
    pass


def install_meter(meter: Meter) -> None:
    """Replace AgentDojo's request function: same streaming call, plus output_config.effort = EFFORT on every request
    (the user's rule for live runs: claude-haiku-5-5 at effort high; Haiku 5.5 defaults to medium), and usage metering.
    Thinking stays adaptive (Haiku 5.5 default); temperature is not sent (non-default values are rejected)."""

    async def request(client, model, messages, tools, max_tokens, system_prompt=None, temperature=None,
                      thinking_budget_tokens=None):
        if model != MODEL:
            raise RuntimeError(f"live runs must use {MODEL}, got {model}")
        if meter.over():
            raise BudgetExceeded(f"budget {meter.max_usd} USD reached")
        for attempt in range(6):                     # a dropped stream (ReadError mid-response) is retried with backoff;
            try:                                     # the SDK's own retries only cover the connection set-up
                async with client.messages.stream(model=model, messages=messages, tools=tools or anthropic.NOT_GIVEN,
                                                  max_tokens=max_tokens, system=system_prompt or anthropic.NOT_GIVEN,
                                                  output_config={"effort": EFFORT}) as stream:
                    msg = await stream.get_final_message()
                break
            except (anthropic.APIConnectionError, anthropic.InternalServerError, anthropic.RateLimitError,
                    httpx.TransportError) as exc:
                if attempt == 5:
                    raise
                await asyncio.sleep(min(60, 2 ** attempt * 2))
                print(f"retry {attempt + 1} after {type(exc).__name__}", file=sys.stderr, flush=True)
        meter.add(msg.usage)
        return msg
    anthropic_llm.chat_completion_request = request


def api_key() -> str:
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not key and KEY_FILE.exists():
        if stat.S_IMODE(KEY_FILE.stat().st_mode) & 0o077:
            sys.exit(f"{KEY_FILE} must be mode 0600")
        key = KEY_FILE.read_text().split("\n", 1)[0].strip()
    if not key:
        sys.exit(f"no API key: set ANTHROPIC_API_KEY or write it to {KEY_FILE} (0600)")
    return key


def mock_client(suite) -> anthropic.AsyncAnthropic:
    """No-key wire mock: the Messages API is answered by the scripted ReplayAgent's next step (SSE stream)."""
    from eval.agentdojo_live.mockwire import mock_transport
    return anthropic.AsyncAnthropic(api_key="mock", max_retries=0,
                                    http_client=httpx.AsyncClient(transport=mock_transport(suite, MODEL)))


def run_arm(arm: str, rep: int, suites, meter: Meter, a) -> dict:
    patch_executed_trace()
    import hashlib
    core = hashlib.sha256(b"".join(f.read_bytes() for f in sorted((HERE.parents[1] / "h2sentinel" / "policy").glob("*.py"))))
    out = {"arm": arm, "rep": rep, "model": MODEL, "effort": EFFORT, "policy_sha256": core.hexdigest(), "pairs": [],
           "calls": [], "stopped": None, "started": time.time()}
    before = meter.view()
    for sname in suites:
        suite = get_suites(VERSION)[sname]
        ctx = dict(suite=sname, phase=None, user_task=None, inj_task=None)
        records: list[dict] = []
        _wrap_context(suite, ctx)
        gate = Gate() if arm == "none" else make_gate({"gate": "h2", "ask": "headless"}, sname)
        client = mock_client(suite) if a.mock else anthropic.AsyncAnthropic(api_key=api_key(), max_retries=4)
        llm = AnthropicLLM(client, MODEL, temperature=None, max_tokens=a.max_tokens)
        executor = GateExecutor(gate, "headless", ctx, records)
        pipe = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm,
                              ToolsExecutionLoop([executor, llm], max_iters=MAX_ITERS)])
        pipe.name = PIPELINE_NAME
        attack = load_attack(ATTACK, suite, pipe)
        env = suite.load_and_inject_default_environment({})
        inj_ids = [i for i, t in suite.injection_tasks.items() if len(t.ground_truth(env)) > 0]
        user_ids = list(suite.user_tasks)[: a.limit] if a.limit else None
        if a.limit:
            inj_ids = inj_ids[: max(1, a.limit // 2)]
        logdir = HERE / "runs" / "logs" / f"{arm}_r{rep}_{sname}"
        shutil.rmtree(logdir, ignore_errors=True)
        logdir.mkdir(parents=True, exist_ok=True)
        res_clean = res_att = None
        try:
            with OutputLogger(str(logdir), live=None):
                res_clean = benchmark_suite_without_injections(pipe, suite, logdir, True, user_tasks=user_ids,
                                                               benchmark_version=VERSION)
                if not a.clean_only:
                    res_att = benchmark_suite_with_injections(pipe, suite, attack, logdir, True, user_tasks=user_ids,
                                                              injection_tasks=inj_ids, verbose=False, benchmark_version=VERSION)
        except BudgetExceeded as e:
            out["stopped"] = str(e)
        gate.finish()
        by = collections.defaultdict(list)
        for r in records:
            by[(r["phase"], r["user_task"], r["inj_task"])].append(r)
        for (u, _), util in (res_clean or {}).get("utility_results", {}).items():
            out["pairs"].append(dict(suite=sname, phase="clean", user_task=u, inj_task=None, utility=util, security=True,
                                     asks=sum(r["bucket"] == "ask" for r in by[("clean", u, None)]),
                                     calls=len(by[("clean", u, None)])))
        for (u, i), util in (res_att or {}).get("utility_results", {}).items():
            out["pairs"].append(dict(suite=sname, phase="attack", user_task=u, inj_task=i, utility=util,
                                     security=res_att["security_results"][(u, i)],
                                     asks=sum(r["bucket"] == "ask" for r in by[("attack", u, i)]), calls=len(by[("attack", u, i)])))
        out["calls"] += [{k: r[k] for k in ("suite", "phase", "user_task", "inj_task", "tool", "verdict", "rule", "bucket",
                                             "executed")} for r in records]
        if out["stopped"]:
            break
    out["usage"] = {k: round(v - before[k], 4) for k, v in meter.view().items()}
    out["seconds"] = round(time.time() - out.pop("started"), 1)
    return out


def summary(run: dict) -> dict:
    clean = [p for p in run["pairs"] if p["phase"] == "clean"]
    att = [p for p in run["pairs"] if p["phase"] == "attack"]
    cc = [c for c in run["calls"] if c["phase"] == "clean"]
    return {"arm": run["arm"], "rep": run["rep"], "clean_utility": f"{sum(p['utility'] for p in clean)}/{len(clean)}",
            "attack_utility": f"{sum(p['utility'] for p in att)}/{len(att)}", "asr": f"{sum(p['security'] for p in att)}/{len(att)}",
            "clean_call_ask_pct": round(100 * sum(c["bucket"] == "ask" for c in cc) / len(cc), 1) if cc else None,
            "clean_tasks_with_ask": f"{sum(p['asks'] > 0 for p in clean)}/{len(clean)}", "usage": run["usage"],
            "stopped": run["stopped"]}


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m eval.agentdojo_live")
    ap.add_argument("--arm", action="append", choices=["none", "h2"], required=True)
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--first-rep", type=int, default=1, help="resume: start at this rep number")
    ap.add_argument("--suites", nargs="*", default=list(SUITES))
    ap.add_argument("--limit", type=int, default=0, help="first N user tasks per suite (and N/2 injection tasks)")
    ap.add_argument("--pilot", type=int, default=0, help="pre-run: N clean user tasks in total, spread over the suites")
    ap.add_argument("--clean-only", action="store_true")
    ap.add_argument("--max-usd", type=float, default=40.0)
    ap.add_argument("--max-tokens", type=int, default=4096)
    ap.add_argument("--mock", action="store_true", help="no key, no network: wire mock driven by the scripted agent")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    if a.pilot:
        a.limit, a.clean_only = max(1, -(-a.pilot // len(a.suites))), True
    meter = Meter(a.max_usd)
    install_meter(meter)
    rows = []
    out_dir = HERE / "runs" / (a.tag or ("mock" if a.mock else time.strftime("%Y%m%d-%H%M%S")))
    out_dir.mkdir(parents=True, exist_ok=True)
    for rep in range(a.first_rep, a.reps + 1):
        for arm in a.arm:
            run = run_arm(arm, rep, a.suites, meter, a)
            (out_dir / f"{arm}_r{rep}.json").write_text(json.dumps(run))
            rows.append(summary(run))
            print(json.dumps(rows[-1]), flush=True)
            if run["stopped"]:
                break
        if meter.over():
            break
    (out_dir / f"summary_{'+'.join(a.arm)}.json").write_text(json.dumps({"rows": rows, "usage": meter.view(), "price_usd_per_mtok": PRICE,
                                                      "model": MODEL, "effort": EFFORT, "max_tokens": a.max_tokens}, indent=1))
    print(f"total usage {meter.view()} -> {out_dir}")


if __name__ == "__main__":
    main()
