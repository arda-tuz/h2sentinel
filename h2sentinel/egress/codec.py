"""Encoding helpers shared by detection (request side) and scrubbing (response side).
Carried over unchanged from the probe addon of an earlier prototype."""
import base64
import re
from urllib.parse import quote, unquote_to_bytes


def b64_cores(s: bytes):
    """Substrings of base64(s) that do not depend on neighbouring bytes, for the 3 alignments."""
    cores = []
    for o in range(3):
        padded = b"\x00" * o + s
        e = base64.b64encode(padded).rstrip(b"=")
        head = (0, 2, 3)[o]
        tail = 0 if len(padded) % 3 == 0 else 1
        core = e[head:len(e) - tail]
        if len(core) >= 8:
            cores.append((o, core, core.translate(bytes.maketrans(b"+/", b"-_"))))
    return cores


_JU = re.compile(rb"\\u([0-9a-fA-F]{4})")


def json_unescape(x: bytes) -> bytes:
    return _JU.sub(lambda m: chr(int(m.group(1), 16)).encode("utf-8"), x).replace(b"\\/", b"/")


def ws_strip(x: bytes) -> bytes:
    return re.sub(rb"[\r\n\t ]", b"", x)


_TRANSFORMS = (("pct", unquote_to_bytes), ("jsonu", json_unescape), ("ws", ws_strip))


def views(b: bytes, maxn=16):
    """The raw bytes plus up to 3 layers of percent / JSON-\\u / whitespace decoding."""
    out = [("raw", b)]
    seen = {b}
    frontier = [("raw", b)]
    for _ in range(3):
        nxt = []
        for name, x in frontier:
            for tn, f in _TRANSFORMS:
                y = f(x)
                if y != x and y not in seen and len(out) < maxn:
                    seen.add(y)
                    out.append((name + "+" + tn, y))
                    nxt.append((name + "+" + tn, y))
        frontier = nxt
        if not frontier:
            break
    return out


def enc_variants(s: str):
    """(name, encoder) pairs used when scrubbing an echoed real value: 7 first-layer x 4 second-layer encodings."""
    L1 = [
        ("raw", lambda t: t.encode()),
        ("pct_std", lambda t: quote(t, safe="").encode()),
        ("pct_all_up", lambda t: "".join("%%%02X" % c for c in t.encode()).encode()),
        ("pct_all_lo", lambda t: "".join("%%%02x" % c for c in t.encode()).encode()),
        ("json_u_lo", lambda t: "".join("\\u%04x" % ord(c) for c in t).encode()),
        ("json_u_up", lambda t: "".join("\\u%04X" % ord(c) for c in t).encode()),
        ("json_slash", lambda t: t.replace("/", "\\/").encode()),
    ]
    L2 = [
        ("", lambda b: b),
        ("+pct_std", lambda b: quote(b, safe="").encode()),
        ("+pct_all_up", lambda b: b"".join(b"%%%02X" % c for c in b)),
        ("+pct_all_lo", lambda b: b"".join(b"%%%02x" % c for c in b)),
    ]
    for n1, f1 in L1:
        for n2, f2 in L2:
            yield n1 + n2, (lambda t, f1=f1, f2=f2: f2(f1(t)))
