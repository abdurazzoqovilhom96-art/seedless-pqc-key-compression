"""Analysis of E3 (latency) and E4 (timing-leakage) raw CSV files produced by the C harnesses.
E3: per (set, op): per-key median over repetitions (rep 0 discarded), then median / IQR / p99 across keys and a bootstrap
95% CI of the median; paired per-key ratios decode/keygen (H3) and decode_ek/encaps, encode_ek/encaps (H7).
E4: Welch's t statistic between class 0 and class 1, computed on the full data and on dudect-style cropped subsets
(measurements below the p-th percentile, p in {50, 75, 90, 95, 99}); |t| > 4.5 is the conventional leakage threshold.
Usage: <venv python> -I analyse_e3_e4.py <e3_csv> <e4_csv> <out_json>
"""
import csv
import json
import math
import random
import statistics
import sys
from collections import defaultdict


def pct(v, p):
    s = sorted(v)
    return s[min(len(s) - 1, int(p * len(s)))]


def boot_ci_median(v, reps=2000, seed=1):
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(v, k=len(v))) for _ in range(reps))
    return meds[int(0.025 * reps)], meds[int(0.975 * reps)]


def welch(a, b):
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.pvariance(a), statistics.pvariance(b)
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b)) if va + vb > 0 else 0.0


def main():
    e3_path, e4_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
    res = {}
    if e3_path != "-":
        per = defaultdict(lambda: defaultdict(list))
        tsc = None
        with open(e3_path) as f:
            for row in f:
                if row.startswith("# tsc_hz"):
                    tsc = float(row.strip().split(",")[1])
                    continue
                if row.startswith("set,"):
                    continue
                s, op, key, rep, t = row.strip().split(",")
                if rep == "0":
                    continue
                per[(s, op)][int(key)].append(int(t))
        e3 = {"tsc_hz": tsc, "ops": {}, "ratios": {}}
        keymed = {}
        for (s, op), d in per.items():
            km = {k: statistics.median(v) for k, v in d.items()}
            keymed[(s, op)] = km
            vals = list(km.values())
            lo, hi = boot_ci_median(vals)
            us = (lambda x: round(x / tsc * 1e6, 2)) if tsc else (lambda x: None)
            e3["ops"][f"{s}|{op}"] = {"keys": len(vals), "median_ticks": statistics.median(vals), "p25": pct(vals, .25),
                                      "p75": pct(vals, .75), "p99": pct(vals, .99), "ci95_median": [lo, hi],
                                      "median_us": us(statistics.median(vals))}
        for s in {k[0] for k in keymed}:
            def ratio(a, b):
                if (s, a) in keymed and (s, b) in keymed:
                    r = [keymed[(s, a)][k] / keymed[(s, b)][k] for k in keymed[(s, a)]]
                    return {"median": round(statistics.median(r), 4), "p99": round(pct(r, .99), 4), "max": round(max(r), 4)}
                return None
            e3["ratios"][s] = {"decode_dk/keygen": ratio("decode_dk", "keygen"), "encode_dk/keygen": ratio("encode_dk", "keygen"),
                               "decode_sk/keygen": ratio("decode_sk", "keygen"), "encode_sk/keygen": ratio("encode_sk", "keygen"),
                               "decode_ek/encaps": ratio("decode_ek", "encaps"), "encode_ek/encaps": ratio("encode_ek", "encaps")}
        res["E3"] = e3
    if e4_path != "-":
        data = defaultdict(lambda: ([], []))
        with open(e4_path) as f:
            next(f)
            for row in f:
                tgt, cls, t = row.strip().split(",")
                data[tgt][int(cls)].append(int(t))
        e4 = {}
        for tgt, (a, b) in data.items():
            allv = a + b
            entry = {"n0": len(a), "n1": len(b), "median0": statistics.median(a), "median1": statistics.median(b),
                     "t_full": round(welch(a, b), 3), "t_cropped": {}}
            for p in (0.5, 0.75, 0.9, 0.95, 0.99):
                th = pct(allv, p)
                ca, cb = [x for x in a if x <= th], [x for x in b if x <= th]
                entry["t_cropped"][str(p)] = round(welch(ca, cb), 3)
            entry["max_abs_t"] = max(abs(entry["t_full"]), *(abs(v) for v in entry["t_cropped"].values()))
            entry["leak_flag_|t|>4.5"] = entry["max_abs_t"] > 4.5
            e4[tgt] = entry
        res["E4"] = e4
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    print(json.dumps(res, indent=1)[:6000])


if __name__ == "__main__":
    main()
