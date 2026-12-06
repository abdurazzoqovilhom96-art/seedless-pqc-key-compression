"""Campaign E9 analysis (pre-registered; rules of 15_Experiments/E9_protocol.md, Sec. 5). Prepared 2026-12-05 under approval A4.

Reads 16_Raw_Results/E9, writes 17_Processed_Results/E9_results.json and E9_summary.md. The SHA-256 of this script and of the protocol were
frozen in frozen_config.json before the evaluation corpus was generated; a mismatch makes the verdicts INVALID.
Usage: <venv python> -I e9_analyse.py
"""
import csv
import hashlib
import json
import math
import statistics
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "16_Raw_Results" / "E9"
OUT = ROOT / "17_Processed_Results"
PROTOCOL = ROOT / "15_Experiments" / "E9_protocol.md"

# ---- pre-registered constants ----
RATIO_STD = 0.25          # (i) mean F_RPAD_m2 <= 0.25 x standard sk
ENTROPY_FACTOR = 1.02     # (iii) mean F_RPAD_m2 <= 1.02 x exact entropy record
T_THRESHOLD = 4.5         # dudect
CROPS = [None, 50, 60, 70, 80, 90, 95, 99]
CT_MEDIAN_MS = 10.0       # E8 cost limit, ML-KEM-768 full-record decode
Z95 = 1.959963984540054
FSETS = {"640": ("FrodoKEM-640", 640, 16, 19888, [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767]),
         "976": ("FrodoKEM-976", 976, 24, 31296, [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767]),
         "1344": ("FrodoKEM-1344", 1344, 32, 43088, [9142, 23462, 30338, 32361, 32725, 32765, 32767])}
KSETS = ["768", "1024"]


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def chi_probs(T):
    d = len(T) - 1
    p = [Fraction(0)] * (2 * d + 1)
    p[d] = Fraction(T[0] + 1, 1 << 15)
    for k in range(1, d + 1):
        p[d + k] = p[d - k] = Fraction(T[k] - T[k - 1], 1 << 16)
    return p


def ci(xs):
    n = len(xs)
    mu = sum(xs) / n
    sd = statistics.stdev(xs) if n > 1 else 0.0
    return {"n": n, "mean": mu, "sd": sd, "ci95": [mu - Z95 * sd / math.sqrt(n), mu + Z95 * sd / math.sqrt(n)], "min": min(xs), "max": max(xs)}


def gammaq(a, x):
    """regularised upper incomplete gamma Q(a, x) (series / continued fraction)"""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:
        s, term, ap = 1.0 / a, 1.0 / a, a
        for _ in range(10000):
            ap += 1
            term *= x / ap
            s += term
            if abs(term) < abs(s) * 1e-15:
                break
        return 1.0 - s * math.exp(-x + a * math.log(x) - gln)
    b, c, d = x + 1 - a, 1e300, 1 / (x + 1 - a)
    h = d
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        h *= d * c
        if abs(d * c - 1) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def welch(a, b):
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return 0.0
    ma, mb = sum(a) / na, sum(b) / nb
    va, vb = statistics.variance(a, ma), statistics.variance(b, mb)
    den = math.sqrt(va / na + vb / nb)
    return (ma - mb) / den if den > 0 else 0.0


def read_meta(lines):
    meta = {}
    for kv in lines[0].lstrip("# ").split():
        if "=" in kv:
            k, v = kv.split("=", 1)
            meta[k] = v
    return meta


def dudect(path):
    if not path.exists():
        return None
    lines = path.read_text().splitlines()
    meta = read_meta(lines)
    cls, tk = [], []
    for r in csv.DictReader(lines[1:]):
        cls.append(int(r["class"]))
        tk.append(int(r["ticks"]))
    srt = sorted(tk)
    res = []
    for c in CROPS:
        thr = srt[min(len(srt) - 1, int(len(srt) * c / 100))] if c else None
        a = [t for t, k in zip(tk, cls) if k == 0 and (thr is None or t <= thr)]
        b = [t for t, k in zip(tk, cls) if k == 1 and (thr is None or t <= thr)]
        res.append({"crop_percentile": c, "n_fixed": len(a), "n_random": len(b), "t": welch(a, b)})
    hz = float(meta.get("tsc_hz", "1"))
    return {"meta": meta, "max_abs_t": max(abs(x["t"]) for x in res), "versions": res,
            "median_us_fixed": statistics.median([t for t, k in zip(tk, cls) if k == 0]) / hz * 1e6,
            "median_us_random": statistics.median([t for t, k in zip(tk, cls) if k == 1]) / hz * 1e6}


def cttime(path):
    if not path.exists():
        return None
    lines = path.read_text().splitlines()
    meta = read_meta(lines)
    hz = float(meta["tsc_hz"])
    per = {}
    for r in csv.DictReader(lines[1:]):
        if r["rep"] == "0":
            continue
        d = per.setdefault(r["idx"], {k: [] for k in ("ref_dec", "ct_dec", "ct_full_dec", "ref_enc", "ct_enc")})
        for k in d:
            d[k].append(int(r[k]))
    out = {"failures": int(meta["failures"]), "tsc_hz": hz, "keys": len(per)}
    for k in ("ref_dec", "ct_dec", "ct_full_dec", "ref_enc", "ct_enc"):
        med = sorted(statistics.median(v[k]) / hz * 1e3 for v in per.values())
        out[k] = {"median_ms": statistics.median(med), "p99_ms": med[min(len(med) - 1, int(0.99 * len(med)))], "max_ms": med[-1]}
    return out


def ftime(path):
    if not path.exists():
        return None
    lines = [l for l in path.read_text().splitlines()]
    meta = read_meta(lines)
    hz = float(meta["tsc_hz"])
    fails = [int(l.split("=")[1]) for l in lines if l.startswith("# failures=")]
    per = {}
    for r in csv.DictReader([l for l in lines[1:] if not l.startswith("#")]):
        if r["rep"] == "0":
            continue
        d = per.setdefault(r["codec"], {}).setdefault(r["idx"], {"enc": [], "dec": []})
        d["enc"].append(int(r["enc_ticks"]))
        d["dec"].append(int(r["dec_ticks"]))
    out = {"failures": fails[0] if fails else None}
    for c, keys in per.items():
        out[c] = {op: statistics.median(sorted(statistics.median(v[op]) for v in keys.values())) / hz * 1e3 for op in ("enc", "dec")}
    return out


def main():
    OUT.mkdir(exist_ok=True)
    frozen = json.loads((RAW / "frozen_config.json").read_text(encoding="utf-8"))
    integrity = {"frozen_config_sha256_ok": (RAW / "frozen_config.sha256").read_text().split()[0] == sha256_file(RAW / "frozen_config.json"),
                 "protocol_unchanged": frozen["protocol_sha256"] == sha256_file(PROTOCOL),
                 "analysis_unchanged": frozen["analysis_sha256"] == sha256_file(Path(__file__))}
    gate = json.loads((RAW / "gate.json").read_text(encoding="utf-8"))
    res = {"integrity": integrity, "gate": gate, "F": {}, "C": {}}

    # ---------------- Part F ----------------
    f_reasons, f_fail, f_complete = [], 0, True
    f_ok_all = True
    for tag, (name, n, lensec, skb, T) in FSETS.items():
        rows = []
        for w in range(64):
            p = RAW / f"feval_{tag}_w{w}.csv"
            if not p.exists():
                break
            with open(p, newline="") as fh:
                rows.extend(csv.DictReader(fh))
        rows.sort(key=lambda r: int(r["idx"]))
        expected = frozen["eval_range"][1] - frozen["eval_range"][0]
        f_complete &= len(rows) == expected
        codecs = [c[:-4] for c in rows[0] if c.endswith("_len")]
        p = chi_probs(T)
        H = -sum(float(q) * math.log2(float(q)) for q in p)
        N = 2 * n * 8
        h = 1 + lensec + 16
        ent_rec = h + N * H / 8
        s = {"keys": len(rows), "expected_keys": expected, "standard_sk": skb, "entropy_record": ent_rec, "frozen": frozen["sets"][tag],
             "unstructured": sum(1 for r in rows if r["struct_ok"] != "1"), "codecs": {}}
        for c in codecs:
            L = [int(r[f"{c}_len"]) for r in rows]
            st = ci(L)
            st["reconstruction_failures"] = sum(1 for r in rows if r[f"{c}_ok"] != "1")
            st["class_counts"] = {k: sum(1 for r in rows if r[f"{c}_cls"] == k) for k in ("0", "1", "-1")}
            st["ratio_to_standard"] = st["mean"] / skb
            st["reduction_vs_standard"] = 1 - st["mean"] / skb
            st["excess_over_entropy_record"] = st["mean"] / ent_rec - 1
            s["codecs"][c] = st
            f_fail += st["reconstruction_failures"]
        # generic compressors vs F_RPAD_m2 on the dumped keys
        g = list(csv.DictReader(open(RAW / f"generic_{tag}.csv", newline=""))) if (RAW / f"generic_{tag}.csv").exists() else []
        gnames = [k[:-4] for k in (g[0] if g else {}) if k.endswith("_len")]
        rp = {r["idx"]: int(r["F_RPAD_m2_len"]) for r in rows}
        best, wins, gstats, gfail = [], 0, {}, 0
        for nm in gnames:
            gstats[nm] = ci([int(r[f"{nm}_len"]) for r in g])
            gfail += sum(1 for r in g if r[f"{nm}_ok"] != "1")
        for r in g:
            b = min(int(r[f"{nm}_len"]) for nm in gnames)
            best.append(b)
            wins += rp[r["idx"]] < b
        s["generic"] = {"keys": len(g), "compressors": gstats, "roundtrip_failures": gfail,
                        "best_generic_mean": statistics.mean(best) if best else None,
                        "F_RPAD_m2_shorter_than_best_generic": wins,
                        "F_RPAD_m2_mean_on_same_keys": statistics.mean(rp[r["idx"]] for r in g) if g else None}
        # digit histograms vs chi
        hp = RAW / f"ftune_{tag}.hist.json"
        if hp.exists():
            hist = json.loads(hp.read_text())
            gof = {}
            for part in ("S", "E"):
                cnt = hist[part]
                tot = sum(cnt)
                x2 = sum((o - tot * float(q)) ** 2 / (tot * float(q)) for o, q in zip(cnt, p) if q > 0)
                gof[part] = {"chi2": x2, "df": len(cnt) - 1, "p_value": gammaq((len(cnt) - 1) / 2, x2 / 2), "samples": tot}
            s["chi_goodness_of_fit"] = gof
        s["timing_ms"] = ftime(RAW / f"ftime_{tag}.csv")
        rpm = s["codecs"]["F_RPAD_m2"]["mean"]
        cond = {"i_ratio": rpm <= RATIO_STD * skb, "ii_beats_best_generic_every_key": bool(g) and wins == len(g) and len(g) >= 1000 and gfail == 0,
                "iii_entropy": rpm <= ENTROPY_FACTOR * ent_rec}
        s["conditions"] = cond
        if not all(cond.values()):
            f_ok_all = False
            f_reasons.append(f"{name}: " + ", ".join(k for k, v in cond.items() if not v))
        res["F"][tag] = s
    if not all(integrity.values()):
        fv = "INVALID (frozen configuration, protocol or analysis changed)"
    elif not gate.get("passed_F") or not f_complete:
        fv = "INVALID (KAT gate failed or corpus incomplete)"
    elif f_fail:
        fv = "REJECTION (reconstruction failure)"
    else:
        fv = "F-SUCCESS" if f_ok_all else "F-PARTIAL"
    res["F_verdict"] = {"verdict": fv, "reasons": f_reasons, "reconstruction_failures": f_fail}

    # ---------------- Part C ----------------
    c_reasons = []
    for t in KSETS:
        res["C"][t] = {"cttime": cttime(RAW / f"cttime_{t}.csv"),
                       "dudect": {impl: dudect(RAW / f"dudect_{t}_{impl}.csv") for impl in ("ct", "ref", "rpad")}}
    ct_leak = any((res["C"][t]["dudect"]["ct"] or {"max_abs_t": 99})["max_abs_t"] >= T_THRESHOLD for t in KSETS)
    ctrl = any((res["C"][t]["dudect"]["ref"] or {"max_abs_t": 0})["max_abs_t"] >= T_THRESHOLD for t in KSETS)
    tm = res["C"]["768"]["cttime"]
    cost_ok = bool(tm) and tm["failures"] == 0 and tm["ct_full_dec"]["median_ms"] <= CT_MEDIAN_MS
    if not all(integrity.values()):
        cv = "INVALID (frozen configuration, protocol or analysis changed)"
    elif not gate.get("passed_C"):
        cv = "INVALID (gate C failed)"
    elif ct_leak:
        cv = "LEAK DETECTED"
    elif not ctrl:
        cv = "INCONCLUSIVE (positive control not detected)"
    else:
        cv = "CT-SUCCESS" if cost_ok else "CT-PARTIAL"
        if not cost_ok:
            c_reasons.append("cost limit or timing failures")
    res["C_verdict"] = {"verdict": cv, "reasons": c_reasons}
    (OUT / "E9_results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")

    md = ["# E9 results (generated by e9_analyse.py; pre-registered rules of E9_protocol.md)", "",
          f"**Part F (FrodoKEM): {fv}**" + (f" — {'; '.join(f_reasons)}" if f_reasons else ""), "",
          f"**Part C (constant-time B4): {cv}**" + (f" — {'; '.join(c_reasons)}" if c_reasons else ""), "",
          f"Integrity: {integrity}; gates: C {gate.get('passed_C')}, F {gate.get('passed_F')}", ""]
    for tag, s in res["F"].items():
        md += [f"## {FSETS[tag][0]} ({s['keys']} keys; standard sk {s['standard_sk']} B; exact entropy record {s['entropy_record']:.1f} B; l1 = {s['frozen']['l1']})", "",
               "| codec | mean bytes | 95% CI | min / max | vs standard | over entropy | failures | classes 0/1/esc |", "|---|---|---|---|---|---|---|---|"]
        for c, st in s["codecs"].items():
            md.append(f"| {c} | {st['mean']:.2f} | [{st['ci95'][0]:.2f}, {st['ci95'][1]:.2f}] | {st['min']} / {st['max']} | {-100 * st['reduction_vs_standard']:+.2f}% | "
                      f"{100 * st['excess_over_entropy_record']:+.2f}% | {st['reconstruction_failures']} | {st['class_counts']['0']}/{st['class_counts']['1']}/{st['class_counts']['-1']} |")
        gq = s["generic"]
        md += ["", f"Generic compressors on {gq['keys']} raw sk (round-trip failures {gq['roundtrip_failures']}): " +
               ", ".join(f"{k} {v['mean']:.0f} B" for k, v in gq["compressors"].items()) +
               (f"; best per key mean {gq['best_generic_mean']:.0f} B vs F_RPAD_m2 {gq['F_RPAD_m2_mean_on_same_keys']:.0f} B; F_RPAD_m2 shorter on {gq['F_RPAD_m2_shorter_than_best_generic']} of {gq['keys']} keys" if gq["keys"] else ""), ""]
        if s.get("chi_goodness_of_fit"):
            md.append("Digit histograms vs chi: " + ", ".join(f"{k}: chi2 {v['chi2']:.1f} (df {v['df']}, p {v['p_value']:.3f})" for k, v in s["chi_goodness_of_fit"].items()))
        if s.get("timing_ms"):
            md.append("Timing (median ms; encode incl. structure test / decode incl. reconstruction): " +
                      ", ".join(f"{c} {v['enc']:.2f}/{v['dec']:.2f}" for c, v in s["timing_ms"].items() if isinstance(v, dict)) + f"; failures {s['timing_ms']['failures']}")
        md.append(f"Conditions: {s['conditions']}")
        md.append("")
    for t in KSETS:
        c = res["C"][t]
        md += [f"## ML-KEM-{t}: constant-time B4 (B4_m2)", ""]
        if c["cttime"]:
            ct = c["cttime"]
            md.append(f"Timing (median / p99 ms over {ct['keys']} keys, failures {ct['failures']}): " +
                      ", ".join(f"{k} {ct[k]['median_ms']:.3f} / {ct[k]['p99_ms']:.3f}" for k in ("ref_dec", "ct_dec", "ct_full_dec", "ref_enc", "ct_enc")))
        for impl, d in c["dudect"].items():
            if d:
                md.append(f"dudect {impl}: n = {d['meta'].get('n')}, max |t| = {d['max_abs_t']:.2f} (threshold {T_THRESHOLD}); median fixed {d['median_us_fixed']:.1f} us, random {d['median_us_random']:.1f} us")
        md.append("")
    (OUT / "E9_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(fv)
    print(cv)


if __name__ == "__main__":
    main()
