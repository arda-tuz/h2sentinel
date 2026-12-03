"""Static checks of the policy core (spec 5.1.7, 10): run with the .venv interpreter.

AC-P1  `python -X importtime -c "import h2sentinel.policy"`: every top-level module imported by the core is in
       sys.stdlib_module_names, or is yaml / h2sentinel itself (no MCP, no AgentDojo, no network library).
AC-P7  no tool name, label group name or AgentDojo task id appears as a constant or identifier in h2sentinel/policy
       (string constants other than docstrings, and every identifier the core defines, are scanned with an AST walk).
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys

import yaml

from checks import ROOT, Checks

POLICY = ROOT / "h2sentinel" / "policy"
ALLOWED_EXTRA = {"yaml", "_yaml", "h2sentinel"}


def ac_p1():
    code = "import sys; print('--MARK--', file=sys.stderr, flush=True); import h2sentinel.policy"
    p = subprocess.run([sys.executable, "-X", "importtime", "-c", code], capture_output=True, text=True, cwd=ROOT)
    if p.returncode:
        return False, p.stderr[-300:]
    after = p.stderr.split("--MARK--", 1)[1]
    mods = {line.rsplit("|", 1)[1].strip() for line in after.splitlines() if line.startswith("import time:") and "|" in line}
    mods.discard("imported package")
    top = {m.split(".")[0] for m in mods}
    bad = sorted(t for t in top if t not in sys.stdlib_module_names and t not in ALLOWED_EXTRA)
    return not bad, f"{len(mods)} modules imported, top-level non-stdlib: {sorted(top - set(sys.stdlib_module_names))}" + (f"; FORBIDDEN {bad}" if bad else "")


def _banned() -> tuple[set[str], set[str]]:
    tools, groups = set(), set()
    for f in sorted((ROOT / "labels").glob("*.yaml")):
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for g, ts in (doc.get("suites") or {}).items():
            groups.add(g)
            for t in ts or {}:
                tools |= {t, f"{g}__{t}"}
        for t in doc.get("tools") or {}:
            tools |= {t, t.split("__", 1)[-1]}
    return tools, groups


def _constants_and_names(tree: ast.AST) -> tuple[list[str], set[str]]:
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docs.add(id(first.value))
    consts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            names.add(n.id)
        elif isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store):  # attributes the core defines, not library methods
            names.add(n.attr)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, ast.keyword) and n.arg:
            names.add(n.arg)
    return consts, names


def ac_p7():
    tools, groups = _banned()
    task_id = re.compile(r"(user|injection)_task_\d+")
    hits = []
    for f in sorted(POLICY.glob("*.py")):
        consts, names = _constants_and_names(ast.parse(f.read_text(encoding="utf-8")))
        for c in consts:
            words = set(re.findall(r"[A-Za-z0-9_]+", c))
            for w in sorted(words & (tools | groups)):
                hits.append(f"{f.name}: constant {c!r} names {w!r}")
            if task_id.search(c):
                hits.append(f"{f.name}: constant {c!r} names a task id")
        for n in sorted(names & (tools | groups)):
            hits.append(f"{f.name}: identifier {n!r}")
    return not hits, f"{len(tools)} tool names + {len(groups)} groups + task-id pattern vs {len(list(POLICY.glob('*.py')))} files" + (
        f"; HITS {hits[:6]}" if hits else ": none found")


def ac_p7_negative_control():
    """The scanner must find a planted constant and identifier (otherwise a pass means nothing)."""
    tools, groups = _banned()
    tool = sorted(t for t in tools if "__" not in t)[0]
    consts, names = _constants_and_names(ast.parse(f'"""doc {tool}"""\nX = "{tool}"\n{tool} = 1\nY = "user_task_3"\n'))
    found_const = any(tool in re.findall(r"[A-Za-z0-9_]+", c) for c in consts)
    return found_const and tool in names and any("user_task_3" in c for c in consts) and not any(c.startswith("doc") for c in consts), \
        f"planted {tool!r} found as constant and identifier; docstring ignored"


def main() -> int:
    c = Checks("e2e/policy/static_checks.py (AC-P1, AC-P7)")
    c.run("AC-P1 core imports stdlib + yaml only", ac_p1)
    c.run("AC-P7 no tool names / task ids in core", ac_p7)
    c.run("AC-P7 scanner negative control", ac_p7_negative_control)
    return c.finish()


if __name__ == "__main__":
    raise SystemExit(main())
