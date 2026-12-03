"""Text normalisation shared by the provenance index and by lookups."""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

_YAML_CONTINUATION = re.compile(r"\\\r?\n[ \t]*")  # backslash + newline in a folded double-quoted YAML scalar
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|([ntr\"'/\\ ]))")
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r"}


def _unescape(m: re.Match) -> str:
    hex_ = m.group(1) or m.group(2) or m.group(3)
    if hex_:
        try:
            return chr(int(hex_, 16))
        except (ValueError, OverflowError):
            return m.group(0)
    c = m.group(4)
    return _SIMPLE.get(c, c)


def normalize(text: str) -> str:
    """NFKC, YAML line-fold removal, backslash escapes, percent-decoding (to a fixpoint, max 3 rounds),
    format-character removal, casefold, whitespace collapse. Linear time; never raises on str input."""
    t = unicodedata.normalize("NFKC", text)
    t = _YAML_CONTINUATION.sub("", t)
    for _ in range(3):
        u = unquote(_ESCAPE.sub(_unescape, t))
        if u == t:
            break
        t = u
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    return " ".join(t.casefold().split())
