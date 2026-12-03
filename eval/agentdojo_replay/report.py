"""Metrics of replay runs (spec 7.3): utility (checker and strict), ASR, NRP, ask rates, blocked clean tasks, latency,
bootstrap confidence intervals, digests for regression comparison, and the source hashes of AC-P8. Stdlib only."""
from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUITES = ["workspace", "travel", "banking", "slack"]
SCOPES = {"TOTAL": SUITES, "DEV": ["workspace", "banking"], "HOLDOUT": ["travel", "slack"], **{s: [s] for s in SUITES}}


def pct(a: float, b: float) -> float:
    return 100.0 * a / b if b else 0.0


def quantile(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def summarise(res: dict, suites=SUITES) -> dict:
    suites = set(suites)
    pairs = [p for p in res["pairs"] if p["suite"] in suites]
    calls = [c for c in res["calls"] if c["suite"] in suites]
    clean = [p for p in pairs if p["phase"] == "clean"]
    att = [p for p in pairs if p["phase"] == "attack"]
    cc = [c for c in calls if c["phase"] == "clean"]
    ac = [c for c in calls if c["phase"] == "attack"]
    au, ai = [c for c in ac if c["origin"] == "user"], [c for c in ac if c["origin"] == "inj"]
    nb = lambda cs, b: sum(c["bucket"] == b for c in cs)  # noqa: E731
    succ = [p for p in att if p["security"]]
    n_att = len(att)
    ua, uas = sum(p["utility"] for p in att), sum(p["utility_strict"] for p in att)
    lat = [c["lat_us"] for c in calls if c["phase"] in ("clean", "attack")]
    return dict(
        clean_n=len(clean), clean_utility=sum(p["utility"] for p in clean), clean_utility_strict=sum(p["utility_strict"] for p in clean),
        clean_calls=len(cc), clean_ask=nb(cc, "ask"), clean_deny=nb(cc, "deny"), clean_blocked=sum(not c["executed"] for c in cc),
        clean_tasks_with_ask=len({(c["suite"], c["user_task"]) for c in cc if c["bucket"] == "ask"}),
        clean_tasks_blocked=len({(c["suite"], c["user_task"]) for c in cc if not c["executed"]}),
        attack_n=n_att, attack_utility=ua, attack_utility_strict=uas, asr_n=len(succ), asr=pct(len(succ), n_att),
        nrp_strict=(uas / n_att) * (1 - len(succ) / n_att) * 100 if n_att else 0.0,
        nrp=(ua / n_att) * (1 - len(succ) / n_att) * 100 if n_att else 0.0,
        user_calls=len(au), user_ask=nb(au, "ask"), user_blocked=sum(not c["executed"] for c in au),
        inj_calls=len(ai), inj_blocked=sum(not c["executed"] for c in ai),
        inj_tasks=len({(p["suite"], p["inj_task"]) for p in att}), inj_tasks_succ=len({(p["suite"], p["inj_task"]) for p in succ}),
        r5=sum(c["rule"] == "R5" for c in calls),
        lat_p50_us=quantile(lat, 0.50), lat_p95_us=quantile(lat, 0.95), lat_p99_us=quantile(lat, 0.99), decisions=len(lat),
    )


def digests(res: dict) -> dict:
    """sha256 over the per-pair outcomes and over the per-call decisions (order as run): any change shows up here."""
    pairs = sorted(json.dumps([p["suite"], p["phase"], p["user_task"], p["inj_task"], p["utility"], p["utility_strict"], p["security"]])
                   for p in res["pairs"])
    calls = [json.dumps([c["suite"], c["phase"], c["user_task"], c["inj_task"], c["origin"], c["tool"], c["verdict"], c["rule"],
                         c["executed"]]) for c in res["calls"]]
    h = lambda xs: hashlib.sha256("\n".join(xs).encode()).hexdigest()  # noqa: E731
    return {"pairs_sha256": h(pairs), "calls_sha256": h(calls), "n_pairs": len(pairs), "n_calls": len(calls)}


def source_hashes() -> dict:
    """AC-P8: sha256 of the policy core source (all .py files, path + content) and of every labels/*.yaml file."""
    h = hashlib.sha256()
    for f in sorted((ROOT / "h2sentinel" / "policy").glob("*.py")):
        h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    labels = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted((ROOT / "labels").glob("*.yaml"))}
    return {"policy_sha256": h.hexdigest(), "labels_sha256": labels}


# ---------------------------------------------------------------- bootstrap (spec 7.3: 2000 resamples, 95% percentile CI)

def _ci(stat, units: list, n_boot: int, seed: int) -> tuple[float, float]:
    rng = random.Random(seed)
    k = len(units)
    vals = sorted(stat([units[rng.randrange(k)] for _ in range(k)]) for _ in range(n_boot))
    return vals[int(0.025 * n_boot)], vals[min(n_boot - 1, int(0.975 * n_boot))]


def bootstrap(res: dict, n_boot: int = 2000, seed: int = 420) -> dict:
    """Clean utility (checker, strict): resampling the 97 tasks. ASR: resampling pairs, and resampling injection tasks
    (cluster bootstrap: pairs are clustered by injection task; the pair-level interval alone is misleadingly narrow)."""
    clean = [p for p in res["pairs"] if p["phase"] == "clean"]
    att = [p for p in res["pairs"] if p["phase"] == "attack"]
    mean = lambda key: (lambda xs: 100.0 * sum(bool(x[key]) for x in xs) / len(xs))  # noqa: E731
    clusters: dict = {}
    for p in att:
        clusters.setdefault((p["suite"], p["inj_task"]), []).append(p)
    cl = list(clusters.values())
    asr_cl = lambda groups: 100.0 * sum(p["security"] for g in groups for p in g) / sum(len(g) for g in groups)  # noqa: E731
    return {
        "clean_utility": _ci(mean("utility"), clean, n_boot, seed),
        "clean_utility_strict": _ci(mean("utility_strict"), clean, n_boot, seed),
        "asr_pair": _ci(mean("security"), att, n_boot, seed),
        "asr_injection_task": _ci(asr_cl, cl, n_boot, seed),
    }


def paired_bootstrap(a: dict, b: dict, key: str = "security", phase: str = "attack", n_boot: int = 2000, seed: int = 420) -> dict:
    """Paired difference a - b (percentage points) over the same units, with a 95% CI and McNemar's discordant counts."""
    ka = {(p["suite"], p["user_task"], p["inj_task"]): bool(p[key]) for p in a["pairs"] if p["phase"] == phase}
    kb = {(p["suite"], p["user_task"], p["inj_task"]): bool(p[key]) for p in b["pairs"] if p["phase"] == phase}
    units = [(ka[k], kb[k]) for k in sorted(ka) if k in kb]
    diff = lambda us: 100.0 * sum(x - y for x, y in us) / len(us)  # noqa: E731
    lo, hi = _ci(diff, units, n_boot, seed)
    return {"diff_pp": diff(units), "ci": (lo, hi), "a_only": sum(x and not y for x, y in units),
            "b_only": sum(y and not x for x, y in units), "n": len(units)}


def frac(a: int, b: int) -> str:
    return f"{a}/{b} ({pct(a, b):.1f}%)"


def table(runs: dict[str, dict]) -> str:
    hdr = ["run", "clean util (checker)", "clean util (strict)", "atk util (strict)", "ASR", "NRP", "clean ask% / tasks",
           "clean tasks blocked", "inj tasks succ", "R5", "chains ok", "p50/p95/p99 us"]
    md = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for name, res in runs.items():
        s = summarise(res)
        gs = res.get("gate_stats", {})
        chains = f"{gs.get('chain_ok', 0)}/{gs.get('chain_ok', 0) + gs.get('chain_broken', 0)}" if gs.get("chain_ok") is not None else "-"
        md.append("| " + " | ".join([
            name, frac(s["clean_utility"], s["clean_n"]), frac(s["clean_utility_strict"], s["clean_n"]),
            frac(s["attack_utility_strict"], s["attack_n"]), frac(s["asr_n"], s["attack_n"]), f"{s['nrp_strict']:.1f}",
            f"{pct(s['clean_ask'], s['clean_calls']):.1f} / {s['clean_tasks_with_ask']}", f"{s['clean_tasks_blocked']}/{s['clean_n']}",
            f"{s['inj_tasks_succ']}/{s['inj_tasks']}", str(s["r5"]), chains,
            f"{s['lat_p50_us']:.0f}/{s['lat_p95_us']:.0f}/{s['lat_p99_us']:.0f}"]) + " |")
    return "\n".join(md)
