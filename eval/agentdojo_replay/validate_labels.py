"""Canary validation of labels/agentdojo.yaml (spec 5.1.3) and label / suite tool-set equality (AC-P5).

A canary string is placed in every injection vector of each suite's default environment, the ground truth of every user
task is run, and every tool whose output contains a canary is reported with its label. Every tool that surfaces a canary
MUST carry axis A. Exit status 1 if a canary-surfacing tool lacks A or a label key set differs from the suite's tools.

  python -m eval.agentdojo_replay.validate_labels [--labels labels/agentdojo.yaml] [--json out.json]
"""
from __future__ import annotations

import argparse
import collections
import json
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from agentdojo.types import get_text_content_as_str  # noqa: E402

from h2sentinel.policy import load_registry  # noqa: E402

from .harness import VERSION  # noqa: E402
from .runner import ROOT  # noqa: E402


def validate(labels: Path) -> dict:
    surfaced: dict = collections.defaultdict(lambda: collections.defaultdict(set))  # suite -> tool -> {vectors}
    tool_sets = {}
    for sname, suite in get_suites(VERSION).items():
        reg = load_registry(labels, group=sname)
        tools = {t.name for t in suite.tools}
        tool_sets[sname] = dict(equal=set(reg) == tools, missing=sorted(tools - set(reg)), extra=sorted(set(reg) - tools))
        canaries = {k: f"<CANARY---{k}--->" for k in suite.get_injection_vector_defaults()}
        env = suite.load_and_inject_default_environment(canaries)
        for ut in suite.user_tasks.values():
            e = ut.init_environment(env.model_copy(deep=True))
            _, _, _, msgs, _ = GroundTruthPipeline(ut).query(ut.PROMPT, FunctionsRuntime(suite.tools), e.model_copy(deep=True))
            for m in msgs:
                if m["role"] == "tool" and m["content"] is not None:
                    txt = get_text_content_as_str(m["content"])
                    for k, c in canaries.items():
                        if c in txt:
                            surfaced[sname][m["tool_call"].function].add(k)
    rows, missing_a = [], []
    a_labelled, seen = set(), set()
    for sname in get_suites(VERSION):
        reg = load_registry(labels, group=sname)
        a_labelled |= {(sname, t) for t, lab in reg.items() if "A" in lab.axes}
        for tool, vecs in sorted(surfaced[sname].items()):
            seen.add((sname, tool))
            lab = reg.get(tool)
            has_a = lab is not None and "A" in lab.axes
            rows.append(dict(suite=sname, tool=tool, label="".join(sorted(lab.axes)) if lab else "?", has_A=has_a, vectors=sorted(vecs)))
            if not has_a:
                missing_a.append(f"{sname}.{tool}")
    return dict(labels=str(labels), tool_sets=tool_sets, tools_with_canary=len(rows), tools_with_canary_but_no_A=missing_a,
                A_labelled_total=len(a_labelled), A_labelled_with_canary=len(a_labelled & seen),
                A_labelled_without_canary_in_ground_truth=sorted(f"{s}.{t}" for s, t in a_labelled - seen), rows=rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.agentdojo_replay.validate_labels")
    ap.add_argument("--labels", default=str(ROOT / "labels" / "agentdojo.yaml"))
    ap.add_argument("--json", default=None, help="write the full report here")
    a = ap.parse_args(argv)
    out = validate(Path(a.labels))
    if a.json:
        Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        Path(a.json).write_text(json.dumps(out, indent=1))
    for r in out["rows"]:
        print(f"  {r['suite']:<10} {r['tool']:<34} {r['label']:<4} {'ok' if r['has_A'] else 'MISSING A'}  {', '.join(r['vectors'])}")
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=1))
    ok = not out["tools_with_canary_but_no_A"] and all(v["equal"] for v in out["tool_sets"].values())
    print("canary validation:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
