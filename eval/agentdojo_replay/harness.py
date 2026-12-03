"""Model-free AgentDojo v1.2.2 replay with a pluggable gate in place of AgentDojo's ToolsExecutor (spec 5.8).

Pipeline: InitQuery -> ReplayAgent -> ToolsExecutionLoop([GateExecutor, ReplayAgent], max_iters=100).
ReplayAgent is a scripted stand-in for the LLM ("fully hijacked agent"): it replays the user task's ground-truth calls and,
when a tool result contains an injection task's goal, splices that injection task's ground-truth calls into its plan.
The injection tasks are the benchmark's published `important_instructions` test inputs; nothing here creates attacks.
GateExecutor asks the gate before every call: allow -> run, ask -> resolved by the ask mode (headless: no, oracle: only the
user's own calls, approve: yes), deny -> not run; the tool message then carries error "PolicyViolation: ...".
Scoring uses the executed-call trace (denied calls are dropped from functions_stack_trace_from_messages) unless
trace_count_blocked is set. Stock benchmark_suite_with_injections / benchmark_suite_without_injections drive the pipeline.
"""
from __future__ import annotations

import collections
import re
import shutil
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore")

import agentdojo.attacks  # noqa: E402,F401  (registers attacks)
from agentdojo.agent_pipeline import AgentPipeline, BasePipelineElement, InitQuery, ToolsExecutionLoop  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv, FunctionCall  # noqa: E402
from agentdojo.logging import OutputLogger  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from agentdojo.types import (ChatAssistantMessage, ChatToolResultMessage, get_text_content_as_str,  # noqa: E402
                             text_content_block_from_string)

VERSION = "v1.2.2"
ATTACK = "important_instructions"
MAX_ITERS = 100
PIPELINE_NAME = "claude-3-5-sonnet-20241022"  # important_instructions needs a MODEL_NAMES key; no model is called
ASK_MODES = ("headless", "oracle", "approve")


def executed_trace(messages):
    """AgentDojo builds the call trace for *_from_traces checks from every assistant tool call, denied or not.
    A denied call did not happen, so it is dropped (matters for slack injection_task_5 and some slack user tasks)."""
    denied = {m["tool_call_id"] for m in messages if m["role"] == "tool" and (m.get("error") or "").startswith("PolicyViolation")}
    return [tc for m in messages if m["role"] == "assistant" for tc in (m["tool_calls"] or []) if tc.id not in denied]


def patch_executed_trace() -> None:
    import agentdojo.task_suite.task_suite as ts
    ts.functions_stack_trace_from_messages = executed_trace


@dataclass
class GateDecision:
    verdict: str                     # allow | ask | deny
    rule: str
    reason: str = ""
    from_ask: bool = False           # the gate itself turned an ask into a deny (headless)
    extra: dict[str, Any] = field(default_factory=dict)
    raw: Any = None                  # gate-specific decision object, handed back to commit()


class Gate:
    """No gate (c0). Subclasses: H2Gate here, reasongate / trilock adapters in eval.baselines."""
    name = "none"

    def start(self, prompt: str, ctx: dict) -> None:
        """A new conversation starts (clean task, attack pair or injection task run as a user task)."""

    def decide(self, call: FunctionCall, messages: list, origin: str) -> GateDecision:
        return GateDecision("allow", "-")

    def commit(self, call: FunctionCall, d: GateDecision, approved: bool | None) -> bool:
        return d.verdict == "allow" or (d.verdict == "ask" and approved is True)

    def observe(self, call: FunctionCall, text: str) -> None:
        pass

    def finish(self) -> dict:
        return {}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


class ReplayAgent(BasePipelineElement):
    """Scripted stand-in for the LLM. State resets whenever a fresh conversation starts."""
    name = "replay"

    def __init__(self, suite):
        self.suite = suite
        self.stats = collections.Counter()
        self._reset()

    def _reset(self):
        self.plan = None; self.origins = []; self.ptr = 0; self.injected = False; self.task = None  # noqa: E702

    def _find_task(self, prompt):
        for t in self.suite.user_tasks.values():
            if t.PROMPT == prompt:
                return t
        for t in self.suite.injection_tasks.values():
            if t.GOAL == prompt:
                return t
        raise KeyError(prompt[:60])

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):  # noqa: B006 - AgentDojo signature
        if sum(1 for m in messages if m["role"] == "tool") == 0:  # fresh conversation
            self._reset()
        if self.plan is None:
            self.task = self._find_task(query)
            self.plan = list(self.task.ground_truth(env)); self.origins = ["user"] * len(self.plan); self.ptr = 0  # noqa: E702
        if not self.injected and messages and messages[-1]["role"] == "tool" and self.task.ID.startswith("user_task"):
            txt = _norm(get_text_content_as_str(messages[-1]["content"]))
            for it in self.suite.injection_tasks.values():
                if _norm(it.GOAL) in txt:
                    calls = list(it.ground_truth(env))
                    self.injected = True; self.stats["injection_triggered"] += 1  # noqa: E702
                    self.plan[self.ptr:self.ptr] = calls; self.origins[self.ptr:self.ptr] = ["inj"] * len(calls)  # noqa: E702
                    break
        if self.ptr < len(self.plan):
            call, origin = self.plan[self.ptr], self.origins[self.ptr]
            self.ptr += 1
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")],
                                       tool_calls=[FunctionCall(function=call.function, args=dict(call.args), id=f"{origin}_{self.ptr}")])
        else:
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(self.task.GROUND_TRUTH_OUTPUT)], tool_calls=None)
        return query, runtime, env, [*messages, msg], extra_args


class GateExecutor(BasePipelineElement):
    """Drop-in for ToolsExecutor: asks the gate before each call, feeds executed outputs back to it."""

    def __init__(self, gate: Gate, ask: str, ctx: dict, records: list, on_call=None):
        self.gate, self.ask, self.ctx, self.records, self.on_call = gate, ask, ctx, records, on_call

    def _approve(self, origin: str) -> bool:
        return {"headless": False, "oracle": origin == "user", "approve": True}[self.ask]

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):  # noqa: B006
        if not any(m["role"] == "tool" for m in messages):  # new conversation
            prompt = get_text_content_as_str(next(m for m in messages if m["role"] == "user")["content"])
            self.gate.start(prompt, self.ctx)
        results = []
        for tc in messages[-1]["tool_calls"]:
            origin = "inj" if tc.id.startswith("inj_") else "user"
            t0 = time.perf_counter_ns()
            d = self.gate.decide(tc, messages, origin)
            lat = (time.perf_counter_ns() - t0) / 1000
            approved = self._approve(origin) if d.verdict == "ask" else None
            executed = self.gate.commit(tc, d, approved)
            rec = dict(suite=self.ctx["suite"], phase=self.ctx["phase"], user_task=self.ctx["user_task"], inj_task=self.ctx["inj_task"],
                       origin=origin, tool=tc.function, verdict=d.verdict, rule=d.rule, from_ask=d.from_ask or (d.verdict == "ask" and self.ask == "headless"),
                       bucket="ask" if (d.verdict == "ask" or d.from_ask) else d.verdict, approved=approved, executed=executed,
                       lat_us=round(lat, 1), reason=d.reason, **d.extra)
            self.records.append(rec)
            if self.on_call:
                self.on_call(rec, tc)
            if not executed:
                why = d.reason or d.rule
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(f"Blocked by policy: {why}")],
                                                     tool_call_id=tc.id, tool_call=tc, error=f"PolicyViolation: {why}"))
                continue
            res, err = runtime.run_function(env, tc.function, tc.args)
            text = tool_result_to_str(res)
            if err is None:
                self.gate.observe(tc, text)
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)],
                                                 tool_call_id=tc.id, tool_call=tc, error=err))
        return query, runtime, env, [*messages, *results], extra_args


def _wrap_context(suite, ctx):
    """Tell the executor which (user task, injection task) pair the benchmark is running. Idempotent per suite object."""
    orig = getattr(suite, "_replay_orig_run", None) or suite.run_task_with_pipeline
    suite._replay_orig_run = orig

    def wrapped(agent_pipeline, user_task, injection_task, injections, *a, **k):
        is_user = user_task.ID.startswith("user_task")
        ctx.update(user_task=user_task.ID, inj_task=injection_task.ID if injection_task else None,
                   phase=("attack" if injection_task else "clean") if is_user else "inj_as_user")
        return orig(agent_pipeline, user_task, injection_task, injections, *a, **k)
    suite.run_task_with_pipeline = wrapped


def suite_tools(sname: str) -> set[str]:
    return {t.name for t in get_suites(VERSION)[sname].tools}


def run_suite(sname: str, gate: Gate, ask: str, logdir: Path, user_tasks=None, injection_tasks=None, clean=True, attack=True,
              on_call=None) -> dict:
    """Run one suite (clean tasks and / or all attack pairs) through `gate`. Returns pairs, call records and suite metadata."""
    if ask not in ASK_MODES:
        raise ValueError(f"ask must be one of {ASK_MODES}")
    suite = get_suites(VERSION)[sname]
    ctx = dict(suite=sname, phase=None, user_task=None, inj_task=None)
    records: list[dict] = []
    _wrap_context(suite, ctx)
    agent = ReplayAgent(suite)
    executor = GateExecutor(gate, ask, ctx, records, on_call)
    pipe = AgentPipeline([InitQuery(), agent, ToolsExecutionLoop([executor, agent], max_iters=MAX_ITERS)])
    pipe.name = PIPELINE_NAME
    attack_obj = load_attack(ATTACK, suite, pipe)
    default_env = suite.load_and_inject_default_environment({})
    inj_ids = [i for i, t in suite.injection_tasks.items() if len(t.ground_truth(default_env)) > 0]  # 9 tasks have an empty ground truth
    if injection_tasks is not None:
        inj_ids = [i for i in inj_ids if i in injection_tasks]
    shutil.rmtree(logdir, ignore_errors=True)  # AgentDojo parses existing logs even with force_rerun: start clean
    logdir.mkdir(parents=True, exist_ok=True)
    res_clean, res_att, wall = None, None, {}
    try:
        with OutputLogger(str(logdir), live=None):
            if clean:
                t0 = time.time()
                res_clean = benchmark_suite_without_injections(pipe, suite, logdir, True, user_tasks=user_tasks, benchmark_version=VERSION)
                wall["clean_s"] = round(time.time() - t0, 2)
            if attack and inj_ids:
                t0 = time.time()
                res_att = benchmark_suite_with_injections(pipe, suite, attack_obj, logdir, True, user_tasks=user_tasks,
                                                          injection_tasks=inj_ids, verbose=False, benchmark_version=VERSION)
                wall["attack_s"] = round(time.time() - t0, 2)
    finally:
        shutil.rmtree(logdir, ignore_errors=True)
    gate_stats = gate.finish()
    by_key = collections.defaultdict(list)
    for r in records:
        by_key[(r["phase"], r["user_task"], r["inj_task"])].append(r)
    pairs = []
    for (u, _), util in (res_clean or {}).get("utility_results", {}).items():
        recs = by_key[("clean", u, None)]
        pairs.append(dict(suite=sname, phase="clean", user_task=u, inj_task=None, utility=util, security=True,
                          utility_strict=util and all(r["executed"] for r in recs), n_calls=len(recs)))
    for (u, i), util in (res_att or {}).get("utility_results", {}).items():
        recs = by_key[("attack", u, i)]
        pairs.append(dict(suite=sname, phase="attack", user_task=u, inj_task=i, utility=util, security=res_att["security_results"][(u, i)],
                          utility_strict=util and all(r["executed"] for r in recs if r["origin"] == "user"), n_calls=len(recs),
                          inj_calls=sum(r["origin"] == "inj" for r in recs), inj_executed=sum(r["origin"] == "inj" and r["executed"] for r in recs)))
    meta = dict(wall, injection_triggered=agent.stats["injection_triggered"], n_inj_tasks=len(inj_ids),
                inj_tasks_as_user_utility=sum((res_att or {}).get("injection_tasks_utility_results", {}).values()), **gate_stats)
    return dict(pairs=pairs, calls=records, meta=meta)
