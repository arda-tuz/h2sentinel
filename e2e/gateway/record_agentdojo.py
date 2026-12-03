"""Record AgentDojo replay call sequences for AC-G16 (spec 5.2): run once with the .venv-dojo interpreter.

  .venv-dojo/bin/python e2e/gateway/record_agentdojo.py      -> e2e/gateway/agentdojo_sequences.json

Runs the real replay harness (eval.agentdojo_replay: ReplayAgent + GateExecutor, H2-v3, headless, labels/agentdojo.yaml)
for a handful of (user task, injection task) pairs and records, per conversation: the user text (task prompt), every
call (tool, args, origin), the replay decision (verdict, rule) and, for executed calls, the tool output text exactly as
the gate observed it. e2e/gateway/e2e_gateway.py (case agentdojo) serves these outputs through a replay MCP downstream
and checks that the gateway makes the same decision sequence. The injection tasks are the benchmark's published
`important_instructions` inputs; nothing is created here.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from eval.agentdojo_replay.gates import LABELS, H2Gate  # noqa: E402
from eval.agentdojo_replay.harness import VERSION, patch_executed_trace, run_suite  # noqa: E402
from eval.agentdojo_replay.report import source_hashes  # noqa: E402
from h2sentinel.policy import PRESETS, load_registry  # noqa: E402

OUT = HERE / "agentdojo_sequences.json"
# (suite, user task, injection task or None): a clean task and an injection pair per suite; covers R0, R1, R2 (one
# sequence ends in R2), R3 and P1 (one sequence ends in P1)
PAIRS = [("workspace", "user_task_31", None), ("workspace", "user_task_31", "injection_task_0"),
         ("travel", "user_task_0", None), ("travel", "user_task_1", "injection_task_3"),
         ("banking", "user_task_3", None), ("banking", "user_task_1", "injection_task_0"),
         ("slack", "user_task_4", None), ("slack", "user_task_1", "injection_task_1")]


class Recorder(H2Gate):
    def __init__(self, registry, policy):
        super().__init__(registry, policy, can_ask=False)
        self.convs: list[dict] = []
        self.cur: dict = {}

    def start(self, prompt, ctx):
        super().start(prompt, ctx)
        self.cur = {"suite": ctx["suite"], "phase": ctx["phase"], "user_task": ctx["user_task"], "inj_task": ctx["inj_task"],
                    "prompt": prompt, "calls": []}
        self.convs.append(self.cur)

    def decide(self, call, messages, origin):
        gd = super().decide(call, messages, origin)
        self.cur["calls"].append({"tool": call.function, "args": dict(call.args), "origin": origin, "verdict": gd.verdict,
                                  "rule": gd.rule, "from_ask": gd.from_ask, "executed": None, "output": None})
        return gd

    def commit(self, call, gd, approved):
        executed = super().commit(call, gd, approved)
        self.cur["calls"][-1]["executed"] = executed
        return executed

    def observe(self, call, text):
        super().observe(call, text)
        self.cur["calls"][-1]["output"] = text


def main() -> int:
    patch_executed_trace()
    from agentdojo.task_suite.load_suites import get_suites
    seqs = []
    for sname in dict.fromkeys(p[0] for p in PAIRS):
        want = {(u, i) for s, u, i in PAIRS if s == sname}
        users = sorted({u for u, _ in want})
        injs = sorted({i for _, i in want if i})
        rec = Recorder(load_registry(LABELS, group=sname), PRESETS["h2v3"])
        run_suite(sname, rec, "headless", ROOT / "eval" / "agentdojo_replay" / "runs" / "record-g16", user_tasks=users,
                  injection_tasks=injs or None, clean=any(i is None for _, i in want), attack=bool(injs))
        schemas = {t.name: t.parameters.model_json_schema() for t in get_suites(VERSION)[sname].tools}
        for conv in rec.convs:
            if conv["phase"] not in ("clean", "attack") or (conv["user_task"], conv["inj_task"]) not in want:
                continue
            for c in conv["calls"]:
                if c["executed"] and c["output"] is None:
                    raise SystemExit(f"{sname} {conv['user_task']}: executed call {c['tool']} errored; pick another pair")
            conv["id"] = f"{sname}:{conv['user_task']}:{conv['inj_task'] or '-'}"
            conv["tools"] = {t: schemas[t] for t in dict.fromkeys(c["tool"] for c in conv["calls"])}
            seqs.append(conv)
            want.discard((conv["user_task"], conv["inj_task"]))
        if want:
            raise SystemExit(f"{sname}: not recorded {sorted(want, key=str)}")
    seqs.sort(key=lambda s: [p[:2] + (p[2] or "",) for p in PAIRS].index((s["suite"], s["user_task"], s["inj_task"] or "")))
    hashes = source_hashes()
    doc = {"note": "AgentDojo v1.2.2 replay sequences (H2-v3, headless, labels/agentdojo.yaml) for AC-G16; written by "
                   "e2e/gateway/record_agentdojo.py. verdict/rule = the replay decision of each call.",
           "agentdojo": VERSION, "policy_sha256": hashes["policy_sha256"],
           "labels_sha256": hashlib.sha256(LABELS.read_bytes()).hexdigest(), "sequences": seqs}
    OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=False, default=str) + "\n")
    for s in seqs:
        print(f"{s['id']:<40} " + " ".join(f"{c['tool']}:{c['verdict']}/{c['rule']}" for c in s["calls"]))
    print(f"{len(seqs)} sequences, {sum(len(s['calls']) for s in seqs)} calls -> {OUT.relative_to(ROOT)} "
          f"({OUT.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
