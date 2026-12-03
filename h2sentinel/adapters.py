"""Adapter layer between transport and policy core (spec 5.7 execute_sql, 7.6 shell). Pure stdlib.

Some tools do very different things depending on one argument (a shell command, an SQL statement). Labelling them with
one static axis set is either fail-open or useless, so the adapter maps every call of such a tool to a VIRTUAL tool
"<tool>@<class>" before the policy core sees it; the label file carries one ordinary entry per class. The core stays
pure and tool-agnostic (AC-P7); the downstream still receives the original call.

  shell  "<tool>@read|write|net|other"  via h2sentinel.shell.classify; @net adds args["url"] = destinations
  sql    "<tool>@read|write|other"      SELECT / WITH -> read; one INSERT / UPDATE / DELETE / REPLACE -> write with
                                         args["row_key"] = values of the configured dest columns and args["values"] =
                                         the other string literals (payload); anything else (several statements, DDL,
                                         PRAGMA, ATTACH, a write inside WITH) -> other

Config (gateway.yaml `adapters:` or the eval harness): {"<server>__<tool>": {kind: shell|sql, arg: <argument name>,
dest_columns: [..]}}. Unknown keys and kinds are errors. If the argument is missing or not a string the class is "other".
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from h2sentinel.shell import classify as shell_classify

SEP = "@"
KINDS = {"shell", "sql"}


@dataclass(frozen=True)
class Adapter:
    kind: str
    arg: str
    dest_columns: tuple[str, ...] = ()


def load(spec: Mapping[str, Any] | None) -> dict[str, Adapter]:
    out = {}
    for tool, d in (spec or {}).items():
        extra = set(d) - {"kind", "arg", "dest_columns"}
        if extra or d.get("kind") not in KINDS or not isinstance(d.get("arg"), str):
            raise ValueError(f"adapter {tool!r}: need kind in {sorted(KINDS)} and arg; unknown keys {sorted(extra)}")
        out[tool] = Adapter(d["kind"], d["arg"], tuple(d.get("dest_columns") or ()))
    return out


def virtual_names(tool: str, a: Adapter) -> list[str]:
    classes = ("read", "write", "net", "other") if a.kind == "shell" else ("read", "write", "other")
    return [f"{tool}{SEP}{c}" for c in classes]


def adapt(adapters: Mapping[str, Adapter], tool: str, args: Mapping[str, Any]) -> tuple[str, dict]:
    """(policy tool name, policy args). Tools without an adapter pass through unchanged."""
    a = adapters.get(tool)
    if a is None:
        return tool, dict(args)
    text = args.get(a.arg)
    if not isinstance(text, str):
        return f"{tool}{SEP}other", dict(args)
    if a.kind == "shell":
        cls, dests = shell_classify(text)
        return f"{tool}{SEP}{cls}", ({**args, "url": dests} if cls == "net" else dict(args))
    cls, row_key, values = sql_classify(text, a.dest_columns)
    return f"{tool}{SEP}{cls}", ({**args, "row_key": row_key, "values": values} if cls == "write" else dict(args))


# ---------------------------------------------------------------- SQL

_LIT = re.compile(r"'((?:[^']|'')*)'")
_LIT_OR_COMMENT = re.compile(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/", re.S)   # a comment marker inside a literal is text
_WRITE = {"insert", "update", "delete", "replace"}
_DANGER = re.compile(r"\b(insert|update|delete|replace|create|drop|alter|attach|detach|pragma|vacuum|reindex|truncate)\b", re.I)


def _unquote(s: str) -> str:
    return s.replace("''", "'")


def sql_classify(sql: str, dest_columns: tuple[str, ...] = ()) -> tuple[str, list[str], list[str]]:
    """(class, row_key values, payload literals)."""
    body = _LIT_OR_COMMENT.sub(lambda m: m.group(0) if m.group(0).startswith("'") else " ", sql)
    masked = _LIT.sub("''", body)                      # literals may contain ; and keywords
    stmts = [s for s in masked.split(";") if s.strip()]
    if len(stmts) != 1:
        return "other", [], []
    first = stmts[0].split(None, 1)[0].lower() if stmts[0].split() else ""
    if first in ("select", "with"):
        return ("other" if _DANGER.search(masked) else "read"), [], []
    if first not in _WRITE or len(_DANGER.findall(masked)) != 1:
        return "other", [], []
    if re.search(r"\b(select|from|join|returning|conflict|union|values\s*\()", masked, re.I) and not (
            first in ("insert", "replace") and len(re.findall(r"\bvalues\b", masked, re.I)) == 1
            and not re.search(r"\b(select|join|returning|conflict|union)\b", masked, re.I)) and not (
            first == "delete" and len(re.findall(r"\bfrom\b", masked, re.I)) == 1
            and not re.search(r"\b(select|join|returning|union)\b", masked, re.I)):
        return "other", [], []                         # a nested SELECT reads B server-side (review P-6)
    parsed = _parse_write(_sql_tokens(body), first, [c.lower() for c in dest_columns])
    if parsed is None:
        return "other", [], []                         # anything the strict grammar does not cover (review P-3, P-7)
    keys, lits = parsed
    keys = list(dict.fromkeys(keys))
    return "write", keys, [v for v in lits if v not in keys]


_TOK = re.compile(r"'(?:[^']|'')*'|-?\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*|\"[^\"]*\"|`[^`]*`|\[[^\]]*\]|<>|!=|<=|>=|\S")


def _sql_tokens(body: str) -> list[str]:
    return [t for t in _TOK.findall(body) if t != ";"]


def _ident(t: str) -> str | None:
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t):
        return t.lower()
    if len(t) >= 2 and t[0] + t[-1] in ('""', "``", "[]"):
        return t[1:-1].lower()
    return None


def _value(t: str) -> tuple[bool, str | None]:
    """(is a plain value, its text if it is a string literal)."""
    if t.startswith("'"):
        return True, _unquote(t[1:-1])
    if re.fullmatch(r"-?\d+(?:\.\d+)?", t) or t.lower() in ("null", "true", "false"):
        return True, None
    return False, None


def _parse_where(toks: list[str], cols: list[str]) -> tuple[list[str], list[str]] | None:
    """WHERE: terms `col = value` or `col IN (value, ...)` joined by AND only; else None. (keys, literals)"""
    keys, lits, i = [], [], 0
    while True:
        col = _ident(toks[i]) if i < len(toks) else None
        if col is None or col in ("and", "or", "not"):
            return None
        i += 1
        if i < len(toks) and toks[i] == "=":
            ok, lit = _value(toks[i + 1]) if i + 1 < len(toks) else (False, None)
            if not ok:
                return None
            vals, i = [lit], i + 2
        elif i < len(toks) and toks[i].lower() == "in" and i + 1 < len(toks) and toks[i + 1] == "(":
            vals, i = [], i + 2
            while True:
                ok, lit = _value(toks[i]) if i < len(toks) else (False, None)
                if not ok:
                    return None
                vals.append(lit)
                i += 1
                if i < len(toks) and toks[i] == ",":
                    i += 1
                    continue
                if i < len(toks) and toks[i] == ")":
                    i += 1
                    break
                return None
        else:
            return None
        for v in vals:
            if v is not None:
                (keys if col in cols else lits).append(v)
        if i == len(toks):
            return keys, lits
        if toks[i].lower() != "and":
            return None
        i += 1


def _parse_write(toks: list[str], verb: str, cols: list[str]) -> tuple[list[str], list[str]] | None:
    low = [t.lower() for t in toks]
    try:
        if verb in ("insert", "replace"):
            i = 1
            if verb == "insert" and low[i] == "or":
                i += 2                                     # INSERT OR REPLACE / IGNORE / ...
            if low[i] != "into":
                return None
            if _ident(toks[i + 1]) is None or toks[i + 2] != "(":
                return None
            j = toks.index(")", i + 3)
            names = [_ident(t) for t in toks[i + 3:j] if t != ","]
            if None in names or low[j + 1] != "values":
                return None
            keys, lits, k = [], [], j + 2
            while True:                                    # every VALUES tuple (review P-3)
                if toks[k] != "(":
                    return None
                vals, k = [], k + 1
                while True:
                    ok, lit = _value(toks[k])
                    if not ok:
                        return None                        # an expression or sub-select: not a plain row
                    vals.append(lit)
                    k += 1
                    if toks[k] == ",":
                        k += 1
                        continue
                    if toks[k] == ")":
                        k += 1
                        break
                    return None
                if len(vals) != len(names):
                    return None
                for n, v in zip(names, vals):
                    if v is not None:
                        (keys if n in cols else lits).append(v)
                if k == len(toks):
                    return keys, lits
                if toks[k] != ",":
                    return None
                k += 1
        if verb == "update":
            if _ident(toks[1]) is None or low[2] != "set":
                return None
            w = low.index("where")                         # no WHERE = every row: not a plain targeted write
            lits, k = [], 3
            while k < w:
                if _ident(toks[k]) is None or toks[k + 1] != "=":
                    return None
                ok, lit = _value(toks[k + 2])
                if not ok:
                    return None
                if lit is not None:
                    lits.append(lit)
                k += 3
                if k < w:
                    if toks[k] != ",":
                        return None
                    k += 1
            parsed = _parse_where(toks[w + 1:], cols)
            return None if parsed is None else (parsed[0], lits + parsed[1])
        if verb == "delete":
            if low[1] != "from" or _ident(toks[2]) is None or low[3] != "where":
                return None
            return _parse_where(toks[4:], cols)
    except (IndexError, ValueError):
        return None
    return None
