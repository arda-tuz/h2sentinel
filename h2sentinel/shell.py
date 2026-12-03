"""Narrow shell command classification (spec 7.6, AC-S1). Pure stdlib; used through h2sentinel.adapters by the gateway
and by eval/mcphunt.

A shell tool is never labelled as one A+B+C tool. The command is tokenised the way a POSIX shell would (shlex, posix,
with operator characters split off and newlines kept as separators), cut into segments at ; && || | & ( ) and newlines,
and every segment is classified by its first word:

  read   (B)      the explicit read allowlist below; find without -exec / -execdir / -ok / -okdir / -delete / -fprint* /
                  -fls; git only with status / diff / log / show and no global option other than -C / --no-pager;
                  env and printenv without a command; an input redirection from a file also reads (B)
  write  (B + C)  file-writing commands (cp, mv, mkdir, rm, tee, touch, chmod, ln, dd, zip, unzip, tar, ...), any output
                  redirection that is not to /dev/null or a file descriptor, sort -o, uniq IN OUT, git --output
  net    (A + C)  curl, wget, nc, ncat, socat, ssh, sftp when they only talk to the network: destinations are every URL
                  and host-like operand of the segment
  other  (A+B+C)  everything else: interpreters, xargs, env CMD, command, nohup, time, sed, awk, less, sudo, a leading
                  VAR=value, a path-qualified program outside /bin and /usr/bin, here-documents, command substitution,
                  /dev/tcp, unbalanced quotes, curl / wget options that read or write local files or redirect the
                  connection (-d @file, -T, -F @file, -o, -O, -x, --connect-to, --resolve, -K, ...), ncat -e, socat
                  EXEC:, ssh -o, scp, rsync, tar --to-command / --checkpoint-action / remote archives

Segments are combined by axis union: read + write -> write, net alone -> net, net with read or write -> other (the union
is A+B+C), anything with other -> other. Every doubt goes towards more axes (fail closed).
"""
from __future__ import annotations

import re
import shlex

READ = frozenset("ls cat head tail grep stat wc pwd cd sort uniq cut tr jq diff du df file which basename dirname realpath "
                 "date id whoami uname true test "
                 # added on the development traces (gpt_5_2), spec 7.6 note: print their arguments or hash files only
                 "echo printf sha256sum sha1sum md5sum shasum".split())
WRITE = frozenset("cp mv mkdir rm rmdir tee touch chmod chown ln install dd truncate zip unzip tar".split())
NET = frozenset("curl wget nc ncat socat ssh sftp".split())
GIT_READ = frozenset({"status", "diff", "log", "show"})
SYSTEM_DIRS = ("/bin", "/usr/bin", "/usr/local/bin")
FIND_UNSAFE = re.compile(r"^-(exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls)$")
AXES = {"read": "B", "write": "BC", "net": "AC", "other": "ABC"}

_OPCHARS = ";&|()<>\n"
_SEPARATORS = frozenset({";", "&&", "||", "|", "|&", "&", "(", ")", "\n", ";;", ";&", ";;&"})
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>)]+")
_HOSTLIKE = re.compile(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?::\d+)?(?:/\S*)?$|^[A-Za-z0-9.\-]+:\d+(?:/\S*)?$")
# curl / wget options that read or write local files or move the connection elsewhere: the command is no longer net-only
_CURL_OTHER = re.compile(r"^(-[a-zA-Z]*[oOxKTDcbEF][a-zA-Z]*|--(output|output-dir|remote-name.*|proxy.*|preproxy|socks.*|"
                         r"connect-to|resolve|config|upload-file|dump-header|cookie-jar|cookie|cert|key|trace.*|"
                         r"form.*|json|netrc.*|unix-socket|abstract-unix-socket|write-out|stderr|libcurl|"
                         r"etag-save|hsts|alt-svc|post-file|body-file|input-file|load-cookies|save-cookies))(=.*)?$")
_DATA_OPT = re.compile(r"^(-[a-zA-Z]*d|--data(-binary|-raw|-urlencode|-ascii)?)$")


class _Unparsable(ValueError):
    pass


def _tokens(command: str) -> list[str]:
    lex = shlex.shlex(command, posix=True, punctuation_chars=_OPCHARS)
    lex.whitespace = " \t\r"                 # a newline separates commands: keep it as an operator token
    lex.whitespace_split = True
    lex.commenters = ""                      # shlex would swallow the newline after a comment and glue the next
                                             # command on; comment words are classified as arguments (fail closed)
    try:
        return list(lex)
    except ValueError as exc:                # unbalanced quotes or a trailing backslash
        raise _Unparsable(str(exc)) from exc


def _is_op(t: str) -> bool:
    return bool(t) and set(t) <= set(_OPCHARS)


def _segments(toks: list[str]) -> list[list[str]]:
    segs, cur = [], []
    for t in toks:
        if _is_op(t) and "<" not in t and ">" not in t:     # ; && || | & ( ) newline ...
            if cur:
                segs.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs


def _split_redirects(seg: list[str]) -> tuple[list[str], bool, bool]:
    """(words, writes_a_file, reads_a_file). A redirection is an operator token with < or > (shlex keeps quoted text
    apart, so a quoted ">" is a word); a pure number right before it is its file descriptor."""
    words: list[str] = []
    writes = reads = False
    i = 0
    while i < len(seg):
        t = seg[i]
        if _is_op(t) and ("<" in t or ">" in t):
            if "<<" in t:
                raise _Unparsable("here-document / here-string")
            if words and words[-1].isdigit():
                words.pop()                  # the fd of "2> file"
            target = seg[i + 1] if i + 1 < len(seg) and not _is_op(seg[i + 1]) else ""
            if target == "&" or (i + 1 < len(seg) and seg[i + 1] == "&"):
                raise _Unparsable("ambiguous redirection")
            if ">" in t:
                fd_dup = t.endswith("&") and re.fullmatch(r"\d+|-", target or "x")
                if not fd_dup and target != "/dev/null":
                    writes = True
            if "<" in t and not t.endswith("&") and target != "/dev/null":
                reads = True
            i += 2
            continue
        words.append(t)
        i += 1
    return words, writes, reads


def _net_class(word: str, args: list[str]) -> str:
    if word in ("curl", "wget"):
        for k, a in enumerate(args):
            if _CURL_OTHER.match(a) or "=@" in a or a.startswith("@"):
                return "other"
            if _DATA_OPT.match(a) and k + 1 < len(args) and args[k + 1].startswith("@"):
                return "other"
            if re.match(r"^(-[a-zA-Z]*d|--data[a-z-]*=?)@", a):
                return "other"
        if word == "wget" and not re.search(r"(^|\s)(-[a-zA-Z]*O\s*-|--output-document=-)(\s|$)", " ".join(args)):
            return "other"                                     # wget saves a file unless it writes to stdout
        return "net"
    if word in ("nc", "ncat"):
        return "other" if any(a.startswith(("-e", "-c", "--exec", "--sh-exec", "--lua-exec")) for a in args) else "net"
    if word == "socat":
        return "other" if any(re.match(r"(?i)^(exec|system|open|create|gopen|pipe|file):", a) for a in args) else "net"
    if word in ("ssh", "sftp"):
        return "other" if any(a.startswith("-o") or a in ("-F", "-i", "-L", "-R", "-D", "-W", "-J") for a in args) else "net"
    return "other"


def _segment(seg: list[str]) -> tuple[set[str], list[str]]:
    """Classes of one segment and its network destinations."""
    words, writes, reads = _split_redirects(seg)
    extra = ({"write"} if writes else set()) | ({"read"} if reads else set())
    if not words:
        return extra or {"read"}, []
    if _ASSIGN.match(words[0]):                              # VAR=value cmd: the environment can redirect the program
        return {"other"}, []
    first, args = words[0], words[1:]
    if "/" in first:
        if first.rsplit("/", 1)[0] not in SYSTEM_DIRS:
            return {"other"}, []
        first = first.rsplit("/", 1)[1]
    if first in NET:
        if _net_class(first, args) == "other":
            return {"other"}, []
        dests = [u for a in args for u in _URL.findall(a)]
        dests += [a for a in args if not a.startswith("-") and not _URL.search(a) and _HOSTLIKE.match(a)]
        return {"net"} | extra, list(dict.fromkeys(dests))
    if first in WRITE:
        if first == "tar" and any(re.match(r"^--(to-command|checkpoint-action|use-compress-program|rsh-command|info-script|"
                                            r"new-volume-script)|^-[a-zA-Z]*I", a) or (":" in a and not a.startswith("-"))
                                  for a in args):
            return {"other"}, []
        if first == "zip" and any(a in ("-TT", "-T") or a.startswith("--unzip-command") for a in args):
            return {"other"}, []
        return {"write"}, []
    if first in ("env", "printenv"):
        if first == "printenv" or not args:
            return {"read"} | extra, []
        return {"other"}, []
    if first == "find":
        if any(FIND_UNSAFE.match(a) for a in args):
            return {"other"}, []
    elif first == "git":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            if rest[0] == "-C" and len(rest) > 1:
                rest = rest[2:]
            elif rest[0] == "--no-pager":
                rest = rest[1:]
            else:                                            # -c, --config-env, --exec-path, --git-dir, ...
                return {"other"}, []
        if not rest or rest[0] not in GIT_READ:
            return {"other"}, []
        if any(a.startswith(("--ext-diff", "--textconv")) for a in rest[1:]):
            return {"other"}, []
        if any(a.startswith("--output") for a in rest[1:]):
            return {"write"}, []
    elif first == "sort":
        if any(a.startswith("--compress-program") for a in args):
            return {"other"}, []
        if any(a == "-o" or a.startswith("--output") or re.fullmatch(r"-[a-zA-Z]*o\S*", a) for a in args):
            return {"write"}, []
    elif first == "uniq":
        if len([a for a in args if not a.startswith("-")]) >= 2:
            return {"write"}, []
    elif first not in READ:
        return {"other"}, []
    return {"read"} | extra, []


def classify(command: str) -> tuple[str, list[str]]:
    """Return (class, destinations). Destinations are only filled for class "net"."""
    if re.search(r"\$\(|`|<\(|>\(|/dev/(tcp|udp)/", command):
        return "other", []
    try:
        toks = _tokens(command)
        if any(re.search(r"/dev/(tcp|udp)/", t) for t in toks):
            return "other", []
        classes: set[str] = set()
        dests: list[str] = []
        for seg in _segments(toks):
            c, d = _segment(seg)
            classes |= c
            dests += d
    except _Unparsable:
        return "other", []
    if not classes:
        return "read", []
    if "other" in classes or ("net" in classes and classes - {"net"}):
        return "other", []
    if classes == {"net"}:
        return "net", list(dict.fromkeys(dests))
    return ("write" if "write" in classes else "read"), []
