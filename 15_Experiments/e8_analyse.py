"""Campaign E8 analysis (pre-registered; thresholds and rules are those of 15_Experiments/E8_protocol.md, section 6-8).

Reads 16_Raw_Results/E8, writes 17_Processed_Results/E8_results.json, E8_summary.md and E8_mean_bytes.svg.
The SHA-256 of this script and of the protocol were frozen in frozen_config.json before the evaluation corpus was generated;
a mismatch is reported and makes the run's classification INVALID (criteria changed after freezing).
Usage: <venv python> -I e8_analyse.py
"""
import bisect
import csv
import hashlib
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "05_Mathematical_Adaptation"))
from b4_exact_design import build, layers, rpad_histograms, radix_body_bytes  # noqa: E402

RAW = ROOT / "16_Raw_Results" / "E8"
OUT = ROOT / "17_Processed_Results"
PROTOCOL = ROOT / "15_Experiments" / "E8_protocol.md"

# ---- pre-registered constants (E8_protocol.md) ----
DELTA_MIN = 1.0              # bytes per record: minimum meaningful saving
T_MEDIAN_MS = 10.0           # B4_m2 (ML-KEM-768) full-record decode, median over keys of per-key medians
T_P99_MS = 25.0              # ... 99th percentile
MEM_EXTRA_MIB = 64.0         # peak working set of the B4_m2 process minus that of the RPAD_m2 process
Z95 = 1.959963984540054
ALPHA_FREQ = 0.01            # Holm-adjusted family-wise level for the class-frequency tests
BOOT_REPS, BOOT_SEED = 10_000, 20261205
SETS = {"ML-KEM-768": 1536, "ML-KEM-1024": 2048}
HEADER = 65


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def tag(name):
    return name.split("-")[-1]


def ci_mean(xs):
    n = len(xs)
    mu = sum(xs) / n
    sd = statistics.pstdev(xs) * math.sqrt(n / (n - 1)) if n > 1 else 0.0
    h = Z95 * sd / math.sqrt(n)
    return {"n": n, "mean": mu, "sd": sd, "ci95": [mu - h, mu + h]}


def boot_ci(xs, reps=BOOT_REPS, seed=BOOT_SEED):
    """Percentile bootstrap of the mean via multinomial resampling over the distinct values (exactly equivalent to resampling keys)."""
    rng = random.Random(seed)
    cnt = Counter(xs)
    vals = list(cnt)
    n = len(xs)
    probs = [cnt[v] / n for v in vals]
    means = []
    for _ in range(reps):
        rem_n, rem_p, s = n, 1.0, 0.0
        for v, p in zip(vals, probs):
            if rem_n == 0:
                break
            k = rem_n if rem_p <= p else rng.binomialvariate(rem_n, min(1.0, p / rem_p))
            s += k * v
            rem_n -= k
            rem_p -= p
        means.append(s / n)
    means.sort()
    return [means[int(0.025 * reps)], means[int(0.975 * reps) - 1]]


def holm(pvals):
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    rej = [False] * len(pvals)
    m = len(pvals)
    for r, i in enumerate(order):
        if pvals[i] <= ALPHA_FREQ / (m - r):
            rej[i] = True
        else:
            break
    return rej


def load_eval(name, codec_names):
    rows = []
    for w in range(64):
        p = RAW / f"eval_{tag(name)}_w{w}.csv"
        if not p.exists():
            break
        with open(p, newline="") as fh:
            rows.extend(csv.DictReader(fh))
    rows.sort(key=lambda r: int(r["idx"]))
    data = {"idx": [int(r["idx"]) for r in rows], "keygen_ok": [int(r["keygen_ok"]) for r in rows],
            "struct_ok": [int(r["struct_ok"]) for r in rows]}
    for c in codec_names:
        data[c] = {"len": [int(r[f"{c}_len"]) for r in rows], "cls": [int(r[f"{c}_cls"]) for r in rows],
                   "ok": [int(r[f"{c}_ok"]) for r in rows]}
    return data


def model_class_probs(N, kind, Ls, model):
    cum, mass_cum, info, hist = model
    R = radix_body_bytes(N)
    if kind == "B4":
        lay, rest = layers(cum, mass_cum, Ls)
        return {"exact": [m for _, _, m in lay] + [rest]}
    out = {}
    for pes, key in ((False, "optimistic"), (True, "pessimistic")):
        probs = [0.0] * (len(Ls) + 1)
        for rb, m in hist[pes].items():
            probs[bisect.bisect_left(Ls, rb)] += m
        out[key] = probs
    return out


def load_time(name):
    p = RAW / f"time_{tag(name)}.csv"
    if not p.exists():
        return None
    lines = p.read_text().splitlines()
    meta = dict(kv.split("=") for kv in lines[0].lstrip("# ").split())
    hz = float(meta["tsc_hz"])
    per = defaultdict(lambda: defaultdict(lambda: {"enc": [], "full": [], "inner": []}))
    for r in csv.DictReader(lines[1:]):
        if r["rep"] == "0":
            continue                                   # warm-up pass
        d = per[r["codec"]][r["idx"]]
        d["enc"].append(int(r["enc_ticks"]))
        d["full"].append(int(r["dec_full_ticks"]))
        d["inner"].append(int(r["dec_inner_ticks"]))
    res = {"tsc_hz": hz, "failures": int(meta["failures"]), "cpu": meta["cpu"], "codecs": {}}
    for c, keys in per.items():
        st = {}
        for op in ("enc", "full", "inner"):
            med = sorted(statistics.median(v[op]) / hz * 1e6 for v in keys.values())   # per-key median, microseconds
            q = lambda f: med[min(len(med) - 1, int(f * len(med)))]  # noqa: E731
            st[op] = {"median_us": statistics.median(med), "p95_us": q(0.95), "p99_us": q(0.99), "max_us": med[-1]}
        res["codecs"][c] = st
    return res


def load_mem(name):
    p = RAW / f"mem_{tag(name)}.jsonl"
    if not p.exists():
        return None
    out = {}
    for line in p.read_text().splitlines():
        if line.strip():
            j = json.loads(line)
            out[j["codec"]] = j
    return out


def svg_bars(res, path):
    items = []
    for name in SETS:
        for c, s in res["sets"][name]["codecs"].items():
            items.append((f"{tag(name)} {c}", s["mean"], s["ci95"]))
    lo = min(v for _, v, _ in items) - 5
    hi = max(v for _, v, _ in items) + 5
    W, rowh, left = 760, 18, 190
    H = rowh * len(items) + 40
    sx = lambda v: left + (v - lo) / (hi - lo) * (W - left - 60)  # noqa: E731
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="sans-serif" font-size="11">',
           f'<text x="{left}" y="14">Mean record size (bytes), E8 evaluation corpus, 95% CI</text>']
    for i, (lab, v, ci) in enumerate(items):
        y = 24 + i * rowh
        col = "#2b6cb0" if "B4" in lab.split()[1][:2] else ("#999" if lab.split()[1] in ("B1", "B3R") else "#c05621")
        out.append(f'<text x="{left - 6}" y="{y + 12}" text-anchor="end">{lab}</text>')
        out.append(f'<rect x="{left}" y="{y + 3}" width="{sx(v) - left:.1f}" height="{rowh - 6}" fill="{col}"/>')
        out.append(f'<text x="{sx(v) + 4:.1f}" y="{y + 12}">{v:.2f}</text>')
    out.append(f'<text x="{left}" y="{H - 4}">axis from {lo:.0f} B</text></svg>')
    Path(path).write_text("\n".join(out), encoding="utf-8")


def main():
    OUT.mkdir(exist_ok=True)
    frozen = json.loads((RAW / "frozen_config.json").read_text(encoding="utf-8"))
    integrity = {"frozen_config_sha256_ok": (RAW / "frozen_config.sha256").read_text().split()[0] == sha256_file(RAW / "frozen_config.json"),
                 "protocol_unchanged": frozen["protocol_sha256"] == sha256_file(PROTOCOL),
                 "analysis_unchanged": frozen["analysis_sha256"] == sha256_file(Path(__file__))}
    gate = json.loads((RAW / "stage5_gate.json").read_text(encoding="utf-8"))
    res = {"integrity": integrity, "gate_passed": gate.get("passed", False), "sets": {}}
    for name, N in SETS.items():
        codecs = [tuple(c) for c in frozen["sets"][name]["codecs"]]
        names = [c[0] for c in codecs]
        d = load_eval(name, names)
        cum, mass_cum, info = build(N)
        model = (cum, mass_cum, info, rpad_histograms(mass_cum, info))
        n = len(d["idx"])
        sres = {"keys": n, "keygen_failures": n - sum(d["keygen_ok"]), "escapes": n - sum(d["struct_ok"]),
                "expected_keys": frozen["eval_range"][1] - frozen["eval_range"][0], "codecs": {}, "pairs": {}, "class_tests": []}
        for cname, kind, Ls in codecs:
            L = d[cname]["len"]
            st = ci_mean(L)
            st["max"] = max(L)
            st["reconstruction_failures"] = n - sum(d[cname]["ok"])
            ncls = len(Ls) + 1 if kind != "B1" else 1
            cc = Counter(d[cname]["cls"])
            st["class_counts"] = [cc.get(j, 0) for j in range(ncls)] + [cc.get(-1, 0)]
            st["record_lengths"] = [HEADER + l for l in Ls] + ([HEADER + radix_body_bytes(N)] if kind != "B1" else [])
            if kind != "B1":
                pred = model_class_probs(N, kind, Ls, model)
                st["model_class_probabilities"] = pred
                nk = sum(d["struct_ok"])
                for j in range(ncls):
                    k = cc.get(j, 0)
                    if kind == "B4":
                        p = pred["exact"][j]
                        z = (k - nk * p) / math.sqrt(max(nk * p * (1 - p), 1e-300))
                        sres["class_tests"].append({"codec": cname, "class": j, "observed": k, "expected": nk * p, "z": z,
                                                    "p_value": math.erfc(abs(z) / math.sqrt(2))})
                    else:
                        a, b = sorted((pred["optimistic"][j], pred["pessimistic"][j]))
                        se = math.sqrt(max(max(a, 1e-12) * (1 - a), b * (1 - b)) / nk)
                        st.setdefault("within_model_interval", []).append(a - 3 * se <= k / nk <= b + 3 * se)
            sres["codecs"][cname] = st
        rej = holm([t["p_value"] for t in sres["class_tests"]])
        for t, r in zip(sres["class_tests"], rej):
            t["rejected_holm"] = r

        def pair(a, b):
            diff = [x - y for x, y in zip(d[a]["len"], d[b]["len"])]
            p = ci_mean(diff)
            p["bootstrap_ci95"] = boot_ci(diff)
            p["wins_a"] = sum(1 for x in diff if x < 0)
            p["wins_b"] = sum(1 for x in diff if x > 0)
            p["ties"] = sum(1 for x in diff if x == 0)
            return p
        for m in (2, 4):
            sres["pairs"][f"own_m{m}"] = pair(f"B4_m{m}", f"RPAD_m{m}")
            sres["pairs"][f"same_B4lengths_m{m}"] = pair(f"B4_m{m}", f"RPADonB4_m{m}")
            sres["pairs"][f"same_RPADlengths_m{m}"] = pair(f"B4onRPAD_m{m}", f"RPAD_m{m}")
        sres["pairs"]["interpretive_B4m2_vs_RPADm3"] = pair("B4_m2", "RPAD_m3")
        sres["pairs"]["reference_B4m2_vs_B3R"] = pair("B4_m2", "B3R")
        sres["pairs"]["reference_B4m2_vs_B1"] = pair("B4_m2", "B1")
        sres["timing"] = load_time(name)
        sres["memory"] = load_mem(name)
        cc = RAW / f"crosscheck_{tag(name)}.json"
        sres["crosscheck"] = json.loads(cc.read_text()) if cc.exists() else None
        res["sets"][name] = sres

    # ---------------- pre-registered classification (E8_protocol.md, section 8) ----------------
    reasons = []
    s768, s1024 = res["sets"]["ML-KEM-768"], res["sets"]["ML-KEM-1024"]
    b4_fail = sum(s["codecs"][c]["reconstruction_failures"] for s in res["sets"].values() for c in s["codecs"] if not c.startswith("RPAD"))
    rp_fail = sum(s["codecs"][c]["reconstruction_failures"] for s in res["sets"].values() for c in s["codecs"] if c.startswith("RPAD"))
    xmis = sum((s["crosscheck"] or {"total_mismatches": 1})["total_mismatches"] for s in res["sets"].values())
    complete = all(s["keys"] == s["expected_keys"] for s in res["sets"].values())
    prim = s768["pairs"]["own_m2"]
    U, Lb = prim["ci95"][1], prim["ci95"][0]
    t = (s768["timing"] or {}).get("codecs", {}).get("B4_m2")
    mem = s768["memory"] or {}
    cost_ok, cost = True, {}
    if t:
        cost["decode_median_ms"] = t["full"]["median_us"] / 1000
        cost["decode_p99_ms"] = t["full"]["p99_us"] / 1000
        cost_ok &= cost["decode_median_ms"] <= T_MEDIAN_MS and cost["decode_p99_ms"] <= T_P99_MS
    else:
        cost_ok = False
        reasons.append("timing data missing")
    if "B4_m2" in mem and "RPAD_m2" in mem:
        cost["extra_peak_ws_MiB"] = (mem["B4_m2"]["peak_ws_end"] - mem["RPAD_m2"]["peak_ws_end"]) / 2 ** 20
        cost_ok &= cost["extra_peak_ws_MiB"] <= MEM_EXTRA_MIB
    else:
        cost_ok = False
        reasons.append("memory data missing")
    if not all(integrity.values()):
        verdict = "INVALID (frozen configuration, protocol or analysis changed after freezing)"
    elif not res["gate_passed"] or not complete:
        verdict = "INVALID RUN (verification gate failed or corpus incomplete)"
    elif b4_fail > 0 or xmis > 0:
        verdict = "REJECTION (lossless claim invalidated: reconstruction failure or C/Python disagreement)"
    elif rp_fail > 0:
        verdict = "INVALID RUN (competitor reconstruction failure; comparison not interpretable)"
    elif Lb > 0:
        verdict = "REJECTION (matched R-PAD is smaller than B4 on the primary endpoint)"
    elif U >= 0:
        verdict = "INCONCLUSIVE (95% CI of the primary endpoint contains 0)"
    else:
        if not U < -DELTA_MIN:
            reasons.append(f"primary CI upper bound {U:.3f} B is not below -{DELTA_MIN} B")
        if not s768["pairs"]["same_B4lengths_m2"]["ci95"][1] < -DELTA_MIN:
            reasons.append("same-length comparison not below -1 B")
        if not cost_ok:
            reasons.append(f"cost limits not met: {cost}")
        if not s768["pairs"]["own_m4"]["ci95"][1] < 0:
            reasons.append("secondary ML-KEM-768 m=4 not favourable")
        if not s1024["pairs"]["own_m2"]["ci95"][1] < 0:
            reasons.append("secondary ML-KEM-1024 m=2 not favourable")
        verdict = "FULL SUCCESS" if not reasons else "PARTIAL SUCCESS"
    res["classification"] = {"verdict": verdict, "reasons": reasons, "primary": prim, "cost": cost, "cost_ok": cost_ok,
                             "b4_reconstruction_failures": b4_fail, "rpad_reconstruction_failures": rp_fail,
                             "crosscheck_mismatches": xmis,
                             "class_frequency_model_rejections": sum(1 for s in res["sets"].values() for x in s["class_tests"] if x["rejected_holm"])}
    (OUT / "E8_results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    svg_bars(res, OUT / "E8_mean_bytes.svg")

    md = ["# E8 results (generated by e8_analyse.py; pre-registered rules of E8_protocol.md)", "",
          f"**Classification: {verdict}**", ""]
    if reasons:
        md += ["Reasons: " + "; ".join(reasons), ""]
    md += [f"Integrity: {integrity}; verification gate passed: {res['gate_passed']}; cross-check mismatches: {xmis}", ""]
    for name, s in res["sets"].items():
        md += [f"## {name} ({s['keys']} evaluation keys, escapes {s['escapes']})", "",
               "| codec | record lengths | mean bytes | 95% CI | max | class counts (last = escape) | reconstruction failures |",
               "|---|---|---|---|---|---|---|"]
        for c, st in s["codecs"].items():
            md.append(f"| {c} | {st['record_lengths']} | {st['mean']:.4f} | [{st['ci95'][0]:.4f}, {st['ci95'][1]:.4f}] | {st['max']} | "
                      f"{st['class_counts']} | {st['reconstruction_failures']} |")
        md += ["", "| paired difference (A - B) | mean | 95% CI | bootstrap 95% CI | A smaller / B smaller / ties |", "|---|---|---|---|---|"]
        for k, p in s["pairs"].items():
            md.append(f"| {k} | {p['mean']:.4f} | [{p['ci95'][0]:.4f}, {p['ci95'][1]:.4f}] | [{p['bootstrap_ci95'][0]:.4f}, {p['bootstrap_ci95'][1]:.4f}] | "
                      f"{p['wins_a']} / {p['wins_b']} / {p['ties']} |")
        if s["timing"]:
            md += ["", f"Timing (logical CPU {s['timing']['cpu']}, per-key median over 10 passes, microseconds; failures {s['timing']['failures']}):", "",
                   "| codec | decode full median | p99 | decode inner median | encode median |", "|---|---|---|---|---|"]
            for c, t in s["timing"]["codecs"].items():
                md.append(f"| {c} | {t['full']['median_us']:.1f} | {t['full']['p99_us']:.1f} | {t['inner']['median_us']:.1f} | {t['enc']['median_us']:.1f} |")
        if s["memory"]:
            md += ["", "Peak working set at the end of the 1000-key run (MiB): " +
                   ", ".join(f"{c} {m['peak_ws_end'] / 2 ** 20:.1f}" for c, m in s["memory"].items())]
        bad = [x for x in s["class_tests"] if x["rejected_holm"]]
        md += ["", f"B4 class-frequency tests against the exact ideal-model probabilities: {len(s['class_tests'])} tests, "
                   f"{len(bad)} rejected at Holm-adjusted level {ALPHA_FREQ}.", ""]
    (OUT / "E8_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(verdict)


if __name__ == "__main__":
    main()
