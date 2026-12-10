"""G2 statistical and arithmetic re-checks from frozen processed results (revision v2, 2026-12-09).
Inputs: 17_Processed_Results/{E8,E9,E10,E11}_results.json and 20_Ablation_Study/e6_ablation.json of the pinned repository
(commit 7b64949). Output: JSON with every recomputed quantity. Usage: python -I g2_stats.py <repo> <g2_exact.json> <out.json>
"""
import json
import math
import sys
from fractions import Fraction
from pathlib import Path

REPO, EXACT, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
PR = REPO / "17_Processed_Results"
E8 = json.loads((PR / "E8_results.json").read_text())
E9 = json.loads((PR / "E9_results.json").read_text())
E11 = json.loads((PR / "E11_results.json").read_text())
E6 = json.loads((REPO / "20_Ablation_Study" / "e6_ablation.json").read_text())
EX = json.loads(EXACT.read_text())
out = {}


def h2(p):
    return 0.0 if p <= 0 or p >= 1 else -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def log_binom_pmf(k, n, p):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(p) + (n - k) * math.log1p(-p)


def binom_cdf(k, n, p):          # P[X <= k]
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    m = max(log_binom_pmf(i, n, p) for i in (0, k))
    lp = [log_binom_pmf(i, n, p) for i in range(k + 1)]
    mx = max(lp)
    return min(1.0, math.exp(mx) * sum(math.exp(x - mx) for x in lp))


def clopper_pearson(k, n, alpha=0.05):
    def solve(target, upper):
        lo, hi = 0.0, 1.0
        for _ in range(200):
            mid = (lo + hi) / 2
            if upper:   # largest p with P[X <= k] >= alpha/2
                if binom_cdf(k, n, mid) > target:
                    lo = mid
                else:
                    hi = mid
            else:       # smallest p with P[X >= k] >= alpha/2, i.e. 1 - P[X <= k-1] >= alpha/2
                if 1 - binom_cdf(k - 1, n, mid) < target:
                    lo = mid
                else:
                    hi = mid
        return (lo + hi) / 2
    lower = 0.0 if k == 0 else solve(alpha / 2, False)
    upper = 1.0 if k == n else solve(alpha / 2, True)
    return lower, upper


# ---------- ML-KEM (E8) ----------
for tag, N, key in (("768", 1536, "ML-KEM-768"), ("1024", 2048, "ML-KEM-1024")):
    s = E8["sets"][key]
    b4 = s["codecs"]["B4_m2"]
    n = s["keys"]
    nlong = None
    for k in ("class_counts", "classes"):
        if k in b4:
            cc = b4[k]
            nlong = cc[1] if isinstance(cc, list) else cc.get("1")
    ex = EX[str(N)]
    ev = ex["scan"][str(ex["evaluated_l1"])]
    Ls, Ll = ev["record_short"], ev["record_long"]
    o = {"keys": n, "lengths": [Ls, Ll]}
    o["mean_reported"] = b4.get("mean")
    if nlong is not None:
        o["n_long"] = nlong
        o["mean_from_counts"] = Ls + (Ll - Ls) * nlong / n
        lo, hi = clopper_pearson(nlong, n)
        o["p_long_obs"] = nlong / n
        o["p_long_CP95"] = [lo, hi]
        o["H_J_obs_plugin"] = h2(nlong / n)
        o["H_J_obs_CP95"] = [h2(lo), h2(hi)]
        p0 = ev["P_long"]
        o["p_long_model"] = p0
        o["H_J_model"] = ev["H_J_bits"]
        o["z_obs_vs_model"] = (nlong - n * p0) / math.sqrt(n * p0 * (1 - p0))
        o["model_inside_CP95"] = lo <= p0 <= hi
    o["ideal_benchmark_B"] = ex["ideal_benchmark_record_B"]
    o["excess_pct_vs_benchmark"] = 100 * (o["mean_from_counts"] / o["ideal_benchmark_B"] - 1)
    o["excess_B"] = o["mean_from_counts"] - o["ideal_benchmark_B"]
    o["reduction_pct_vs_std"] = 100 * (1 - o["mean_from_counts"] / {"768": 2400, "1024": 3168}[tag])
    o["mean_model"] = ev["mean_record_B"]
    o["oto_unconstrained_record_B"] = ex["oto_unconstrained_record_B"]
    o["full_support_fixed_record_B"] = ex["full_support_fixed_record_B"]
    o["b3r_record_short"] = ex["scan"][str(ex["b3r_l"])]["record_short"]
    o["b3r_log2_P_long"] = ex["scan"][str(ex["b3r_l"])]["log2_P_long"]
    # timing (E8, full record decode, median of per-key medians in us)
    t = s["timing"]["codecs"]
    o["E8_full_decode_median_us"] = {c: t[c]["full"]["median_us"] for c in ("B4_m2", "RPAD_m2", "B1") if c in t}
    o["E8_full_decode_p99_us"] = {c: t[c]["full"]["p99_us"] for c in ("B4_m2", "RPAD_m2", "B1") if c in t}
    out["k" + tag] = o

# ---------- FrodoKEM (E9) ----------
FS = {"640": (640, 16, 19888, [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767]),
      "976": (976, 24, 31296, [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767]),
      "1344": (1344, 32, 43088, [9142, 23462, 30338, 32361, 32725, 32765, 32767])}
for tag, (n_, lens, skb, T) in FS.items():
    d = len(T) - 1
    p = [Fraction(T[0] + 1, 1 << 15)] + [Fraction(T[k] - T[k - 1], 1 << 16) for k in range(1, d + 1)] * 2
    assert sum(p) == 1
    Hchi = -sum(float(q) * math.log2(float(q)) for q in p if q > 0)
    std_parts = lens + 16 + n_ * 8 * (15 if tag == "640" else 16) // 8 + n_ * 8 * 2 + lens
    ent = 1 + lens + 16 + 2 * n_ * 8 * Hchi / 8
    fr = E9["F"][tag] if "F" in E9 else E9["sets"][tag]
    rp = fr["codecs"]["F_RPAD_m2"] if "codecs" in fr else fr["F_RPAD_m2"]
    cc = rp.get("class_counts", {})
    nlong = cc.get("1") if isinstance(cc, dict) else cc[1]
    n = fr.get("keys", 20000)
    lo, hi = clopper_pearson(nlong, n)
    o = {"H_chi_bits": Hchi, "std_sk_from_parts": std_parts, "std_sk_reported": skb, "ideal_benchmark_B": ent,
         "mean": rp["mean"], "excess_pct": 100 * (rp["mean"] / ent - 1), "reduction_pct": 100 * (1 - rp["mean"] / skb),
         "n_long": nlong, "keys": n, "p_long_obs": nlong / n, "p_long_CP95": [lo, hi], "H_J_plugin": h2(nlong / n),
         "H_J_CP95": [h2(lo), h2(hi)]}
    out["f" + tag] = o

# ---------- pooled correctness bound ----------
out["zero_failure_upper95"] = {"pooled_260000": 1 - 0.05 ** (1 / 260000), "per_100000": 1 - 0.05 ** (1 / 100000),
                                "per_20000": 1 - 0.05 ** (1 / 20000), "per_10000": 1 - 0.05 ** (1 / 10000)}

# ---------- E6 ablation (n = 200 keys per set; ML-KEM-512 included) ----------
ab = {}
for k in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
    e = E6[k]
    std = e["std"]["bytes"][0]
    ab[k] = {r: {"bytes": e[r]["bytes"][0], "saving_pct": 100 * (1 - e[r]["bytes"][0] / std), "roundtrip": f'{e[r]["roundtrip_ok"]}/{e[r]["n"]}'}
             for r in e}
out["E6"] = ab

# ---------- Table 7 ratios (E8 ref/R-PAD full decode, E9 b4ct full decode) ----------
r = {}
for tag, ct in (("768", 2.182), ("1024", 4.113)):
    m = out["k" + tag]["E8_full_decode_median_us"]
    r[tag] = {"ct_over_refB4": ct / (m["B4_m2"] / 1000), "ct_over_RPAD": ct / (m["RPAD_m2"] / 1000)}
out["table7_ratios_cross_campaign"] = r

# ---------- E11 ----------
out["E11_verdict"] = E11["verdict"]
out["E11_criteria"] = E11["criteria"]
res = E11["results"]
out["E11_variant_sets"] = len(res) if isinstance(res, (list, dict)) else None
out["E11_results_sample"] = (list(res.items())[:2] if isinstance(res, dict) else res[:2])

# ---------- Figure 4 moments ----------
N = 1536
pa, pb, pc = 2 / 16, 8 / 16, 6 / 16
out["fig4_moments_768"] = {"E_b": N * pb, "E_c": N * pc, "Var_b": N * pb * (1 - pb), "Var_c": N * pc * (1 - pc), "Cov_bc": -N * pb * pc}

OUT.write_text(json.dumps(out, indent=1, default=str))
print("wrote", OUT)
