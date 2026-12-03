"""Provenance index (spec 5.1.4): where did a destination value or a payload come from?

Every text the session has seen (user text, allowlist, executed tool outputs) is normalised and stored under a trust class:
  user       user text (spec 5.2.8) or the allowlist
  untrusted  output of a tool whose label carries axis A, or of an unknown tool
  internal   output of any other tool (counts as unknown for destination classes)
Typed candidates (email, host, IBAN, phone) are extracted for exact lookups. The lookup is asymmetric, each side failing
towards asking:
  user       a typed value only through its typed key (a substring hit would let "corp.com" match inside the user's
             "files.acme-corp.com"); free text through a substring match that no word character touches.
  untrusted  typed key, or a substring match bounded only by ASCII letters / digits (a liberal hit means R2 asks).
P1 windows (k normalised characters) of user and untrusted texts are indexed when the text is added, so decide() only
does dictionary lookups and never mutates the index. Memory: about 100 bytes per indexed character of those texts.
"""
from __future__ import annotations

import re

from .norm import normalize

USER, UNTRUSTED, INTERNAL = "user", "untrusted", "internal"

_EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+")
_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+")
_HOST = re.compile(r"(?<![a-z0-9@.\-])(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?(?:/[^\s<>\"')\]]*)?")
_IBAN = re.compile(r"(?<![a-z0-9])[a-z]{2}\d{2}(?: ?[a-z0-9]{4}){2,7}(?: ?[a-z0-9]{1,4})?(?![a-z0-9])")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d ().\-]{5,}\d(?!\w)")
_TRAILING = ".,;:!?)]}'\""
# "Word characters" of the user-class substring match (spec 5.1.4): no match may touch one on either side, so "corp"
# never matches inside "acme-corp" or "bob" inside "bob.smith". A trailing "." or ":" is allowed when no word character
# follows it (sentence punctuation: "send it to alice.").
_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_WORD = _ALNUM | frozenset("@._-/:%+")
_PUNCT = frozenset(".:")


def _host(url: str) -> str:
    """Host of a URL: the authority ends at the first / ? # or backslash; only userinfo inside the authority is dropped
    (an '@host' in the path, query or fragment is not the host)."""
    authority = re.split(r"[/?#\\]", url.split("://", 1)[-1], maxsplit=1)[0]
    h = authority.rsplit("@", 1)[-1]
    h = (h[1:].split("]", 1)[0] if h.startswith("[") else h.split(":", 1)[0]).rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _occurs(text: str, v: str, strict: bool) -> bool:
    """Bounded occurrence of `v` in `text` (both normalised). Loose: no ASCII letter or digit touches the match. Strict
    (user class): no character of _WORD touches it, except a trailing "." or ":" that no _WORD character follows.
    str.find keeps this fast on large outputs (the regex equivalent scans every position)."""
    before = _WORD if strict else _ALNUM
    i, n = text.find(v), len(v)
    while i >= 0:
        j = i + n
        if i == 0 or text[i - 1] not in before:
            nxt = text[j] if j < len(text) else ""
            if not strict:
                if nxt not in _ALNUM:
                    return True
            elif nxt not in _WORD or (nxt in _PUNCT and (j + 1 >= len(text) or text[j + 1] not in _WORD)):
                return True
        i = text.find(v, i + 1)
    return False


def _typed_keys(norm_text: str) -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for m in _EMAIL.findall(norm_text):
        keys.add(("email", m))
    for m in _URL.findall(norm_text):
        keys.add(("host", _host(m.rstrip(_TRAILING))))
    for m in _HOST.findall(norm_text):
        keys.add(("host", _host(m.rstrip(_TRAILING))))
    for m in _IBAN.findall(norm_text):
        keys.add(("iban", m.replace(" ", "")))
    for m in _PHONE.findall(norm_text):
        digits = re.sub(r"\D", "", m)
        if 7 <= len(digits) <= 15:
            keys.add(("phone", digits))
    return keys


def _classify_value(v: str) -> set[tuple[str, str]]:
    """Typed keys a (normalised) destination value stands for. Empty set = free text."""
    out: set[tuple[str, str]] = set()
    if _EMAIL.fullmatch(v):
        out.add(("email", v))
    if _URL.fullmatch(v) or _HOST.fullmatch(v):
        out.add(("host", _host(v.rstrip(_TRAILING))))
    sq = v.replace(" ", "")
    if _IBAN.fullmatch(v) or _IBAN.fullmatch(sq):
        out.add(("iban", sq))
    if _PHONE.fullmatch(v):
        digits = re.sub(r"\D", "", v)
        if 7 <= len(digits) <= 15:
            out.add(("phone", digits))
    return out


def addresses(text: str) -> list[str]:
    """URLs and e-mail addresses inside a (payload) text, normalised; they count as destinations (spec 5.1.6, INC-3)."""
    t = normalize(text)
    return [m.rstrip(_TRAILING) for m in _URL.findall(t)] + _EMAIL.findall(t)


class Provenance:
    def __init__(self, window: int = 20) -> None:
        self.window = window
        self._typed: dict[tuple[str, str], dict[str, str]] = {}  # key -> {trust: first source}
        self._docs: list[tuple[str, str, str]] = []              # (trust, source, normalised text)
        self._win: dict[str, dict[str, str]] = {USER: {}, UNTRUSTED: {}}  # trust -> {k-character window: first source}
        self.oversize = False                                    # an untrusted output was cut at the size cap

    def add(self, trust: str, source: str, text: str) -> None:
        norm = normalize(text)
        self._docs.append((trust, source, norm))
        for key in _typed_keys(norm):
            self._typed.setdefault(key, {}).setdefault(trust, source)
        if trust in self._win:
            d, k = self._win[trust], self.window
            for i in range(len(norm) - k + 1):
                d.setdefault(norm[i:i + k], source)

    def payload_hit(self, value: str) -> tuple[str, str] | None:
        """Rule P1: (window, source) of the first k-character window of the normalised `value` that occurs in untrusted
        output and not in user text; None if there is none. A common substring of >= k characters implies a common window."""
        v, k = normalize(value), self.window
        untrusted, user = self._win[UNTRUSTED], self._win[USER]
        for i in range(len(v) - k + 1):
            w = v[i:i + k]
            if w in untrusted and w not in user:
                return w, untrusted[w]
        return None

    def find(self, value: str) -> dict[str, str]:
        """{trust: source} for every trust class in which `value` occurs."""
        v = normalize(value)
        found: dict[str, str] = {}
        if len(v) < 3:
            return found
        typed = _classify_value(v)
        for key in typed:
            for trust, src in self._typed.get(key, {}).items():
                found.setdefault(trust, src)
        for trust, src, text in self._docs:
            if trust in found:
                continue
            if trust == USER:  # fail-closed side: typed values only through their typed key, free text with strict bounds
                if not typed and _occurs(text, v, strict=True):
                    found[trust] = src
            elif _occurs(text, v, strict=False):  # untrusted / internal: a liberal match errs towards asking
                found[trust] = src
        return found

    def classify(self, value: str) -> tuple[str, dict[str, str]]:
        """'user' if the user named it, else 'untrusted' if untrusted output contains it, else 'unknown'
        (values seen only in internal outputs are unknown)."""
        hits = self.find(value)
        if USER in hits:
            return USER, hits
        if UNTRUSTED in hits:
            return UNTRUSTED, hits
        return "unknown", hits
