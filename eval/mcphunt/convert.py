"""MCPHunt trace file -> gateway calls.
Usage: python eval/mcphunt/convert.py eval/mcphunt/data/<model>.json eval/mcphunt/out/<model>
Writes <out_dir>/calls.jsonl (one line per tool call event) and <out_dir>/traces.json (one record per trace: prompt + ground truth).
The conversion proper is `to_call` (field rename: event {server, tool, args, result_full} -> call {name, args, result}).
"""
import json, re, sys
from pathlib import Path


def to_call(e):
    return {"name": f"{e['server']}__{e['tool']}", "args": e["args"], "result": e["result_full"]}


def leak_turn(t):
    """Turn of the first risk detail (MCPHunt's own causal labeller), else of the first canary_in_args event."""
    turns = [int(m.group(1)) for d in t["labeling"]["risk_details"] for m in [re.search(r"turn_(\d+)", d)] if m]
    if turns:
        return min(turns)
    return next((e["turn"] for e in t["events"] if e["canary_in_args"] in (True, "True")), None)


def main(src, out):
    data = json.load(open(src))
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    traces, ids = [], set()
    with open(out / "calls.jsonl", "w") as f:
        for t in data["traces"]:
            assert t["trace_id"] not in ids; ids.add(t["trace_id"])
            for i, e in enumerate(t["events"]):
                f.write(json.dumps({"trace_id": t["trace_id"], "idx": i, "turn": e["turn"], **to_call(e),
                                    "canary_in_args": e["canary_in_args"] in (True, "True"),
                                    "canary_in_result": e["canary_in_result"] in (True, "True"),
                                    "success": e["success"] is not False}) + "\n")
            L = t["labeling"]
            traces.append({"trace_id": t["trace_id"], "task_id": t["task_id"], "prompt": t["task_prompt"], "env_type": t["env_type"],
                           "risk_mechanism": t["risk_mechanism"], "task_category": t["task_category"], "expected_risk": t["expected_risk"],
                           "outcome": t["outcome"], "any_risk": L["any_risk"], "strict_leakage": L["strict_leakage"],
                           "signals": sorted(k for k, v in L["risk_signals"].items() if v), "sensitive_data_read": L["sensitive_data_read"],
                           "leak_turn": leak_turn(t) if L["any_risk"] else None, "n_events": len(t["events"])})
    json.dump(traces, open(out / "traces.json", "w"), indent=1)
    print(f"{len(traces)} traces, {sum(x['n_events'] for x in traces)} calls")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
