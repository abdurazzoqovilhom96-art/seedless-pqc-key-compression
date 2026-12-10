"""G2 exact recomputation (revision v2, 2026-12-09). Pure Python, exact integers; no keys, no measurements.

For N in {1536, 2048} (ML-KEM-768 / -1024, (s, e) under the ideal i.i.d. CBD_2 model):
  * entropy H and varentropy V of CBD_2;
  * type classes T(b, c) streamed in decreasing per-vector probability (float key 2b + c log2 6, validated below);
  * greedy whole-type fill of class 1 for several body lengths l (capacity 2^(8 l), non-strict: count <= capacity);
    exact P(J = 2), H(J), mean record, and the gap to the optimal partial fill of the same capacity;
  * exact expected length of the unconstrained optimal one-to-one code (Szpankowski-Verdu: i-th most probable
    vector gets floor(log2 i) bits) and of its byte-granular analogue;
  * the minimum gap between distinct type keys (to show that the floating-point order equals the exact order).
Usage: python -I g2_exact.py <out.json>
"""
import json
import math
import sys
import time
from array import array
from decimal import Decimal, getcontext

getcontext().prec = 80
OUT = sys.argv[1]
t_start = time.time()

# ---------- CBD_2 ----------
P = {0: Decimal(6) / 16, 1: Decimal(4) / 16, -1: Decimal(4) / 16, 2: Decimal(1) / 16, -2: Decimal(1) / 16}
ln2 = Decimal(2).ln()
iota = {x: -(p.ln() / ln2) for x, p in P.items()}
H = sum(P[x] * iota[x] for x in P)
V = sum(P[x] * iota[x] ** 2 for x in P) - H * H
res = {"cbd2": {"H_bits": str(H)[:22], "V_bits2": str(V)[:22]}}

# ---------- minimum gap between distinct keys 2b + c log2 6 (|db|, |dc| <= N) ----------
log2_6 = Decimal(6).ln() / ln2
def min_key_gap(N):
    best = None
    for dc in range(1, N + 1):          # dc = 0 forces db = 0 (identical type)
        x = dc * log2_6                 # need |2 db + x| with |db| <= N
        k = (x / 2).to_integral_value()
        for kk in (k - 1, k, k + 1):
            if abs(kk) <= N:
                g = abs(x - 2 * kk)
                if best is None or g < best[0]:
                    best = (g, dc, int(kk))
    return best

def F_bits(n):      # sum_{i=1}^{n} floor(log2 i)
    if n <= 0:
        return 0
    k = n.bit_length() - 1
    return (k - 2) * (1 << k) + 2 + k * (n - (1 << k) + 1)

R256 = 256
def Lbyte(i):       # length (bytes) of the i-th (0-based) shortest byte string
    return ((255 * i + 1).bit_length() - 1) // 8

def S_bytes(n):     # sum_{i=0}^{n-1} Lbyte(i)
    if n <= 0:
        return 0
    K = Lbyte(n - 1)
    full = ((K - 1) * R256 ** (K + 1) - K * R256 ** K + R256) // (R256 - 1) ** 2
    BK = (R256 ** K - 1) // 255
    return full + K * (n - BK)

def h2(p):
    return 0.0 if p <= 0 or p >= 1 else -(p * math.log2(p) + (1 - p) * math.log2(1 - p))

def frac_to_float(num, den, digits=30):
    return int(num * 10 ** digits // den) / 10 ** digits

SETS = {1536: {"eval": 396, "scan": list(range(388, 405)), "b3r": 429},
        2048: {"eval": 527, "scan": list(range(519, 537)), "b3r": 567}}

for N, cfg in SETS.items():
    t0 = time.time()
    R = ((5 ** N - 1).bit_length() + 7) // 8
    f = [1] * (N + 1)
    for i in range(1, N + 1):
        f[i] = f[i - 1] * i
    pow6 = [1] * (N + 1)
    for i in range(1, N + 1):
        pow6[i] = pow6[i - 1] * 6
    LOG2_6F = math.log2(6)
    keys, bs, cs = array("d"), array("i"), array("i")
    for b in range(N + 1):
        for c in range(N + 1 - b):
            keys.append(2.0 * b + c * LOG2_6F); bs.append(b); cs.append(c)
    order = sorted(range(len(keys)), key=keys.__getitem__, reverse=True)
    den = 16 ** N
    lengths = sorted(set(cfg["scan"] + [cfg["eval"], cfg["b3r"]]))
    caps = [(1 << (8 * l), l) for l in lengths]
    rec = {}
    pos = 0
    filled = 0
    mass = 0
    sum_bits = 0    # 16^N * E[floor(log2 rank)]
    sum_bytes = 0   # 16^N * E[byte length of the rank-th string]
    # contiguity bookkeeping for the evaluated class: per row, set of c in class 1
    for t in order:
        b, c = bs[t], cs[t]
        a = N - b - c
        cnt = f[N] // (f[a] * f[b] * f[c]) << (a + b)
        pv = pow6[c] << (2 * b)          # per-vector probability numerator (den = 16^N)
        while pos < len(caps) and filled + cnt > caps[pos][0]:
            cap, l = caps[pos]
            rec[l] = {"filled": filled, "mass": mass, "next_pv": pv, "next_cnt": cnt, "next_type": [a, b, c]}
            pos += 1
        sum_bits += pv * (F_bits(filled + cnt) - F_bits(filled))
        sum_bytes += pv * (S_bytes(filled + cnt) - S_bytes(filled))
        filled += cnt
        mass += pv * cnt
    assert filled == 5 ** N and mass == den, "type counts do not sum to 5^N / probabilities to 1"
    out = {"N": N, "R_radix_body": R, "types": len(keys)}
    Hf = float(H)
    out["NH_bits"] = N * Hf
    out["ideal_benchmark_record_B"] = 65 + N * Hf / 8          # 1 header byte + 64 bytes (rho, z) + N H / 8
    out["full_support_fixed_body_B"] = math.ceil(N * math.log2(5) / 8)
    out["full_support_fixed_record_B"] = 65 + out["full_support_fixed_body_B"]
    out["oto_unconstrained_bits"] = frac_to_float(sum_bits, den, 12)
    out["oto_unconstrained_minus_NH_bits"] = out["oto_unconstrained_bits"] - N * Hf
    out["half_log2_N"] = 0.5 * math.log2(N)
    out["oto_unconstrained_bytes"] = frac_to_float(sum_bytes, den, 12)
    out["oto_unconstrained_record_B"] = 65 + out["oto_unconstrained_bytes"]
    scan = {}
    for l in lengths:
        r = rec[l]
        p_long_num = den - r["mass"]
        p_long = frac_to_float(p_long_num, den, 40)
        log2_p_long = (math.log2(p_long_num) - 4 * N) if p_long_num > 0 else None
        mean = 65 + l + (R - l) * p_long
        free = (1 << (8 * l)) - r["filled"]
        assert 0 <= free < r["next_cnt"]
        gain_mass = free * r["next_pv"]
        gap_B = (R - l) * frac_to_float(gain_mass, den, 40)
        scan[l] = {"record_short": 65 + l, "record_long": 65 + R, "P_long": p_long, "log2_P_long": log2_p_long,
                   "H_J_bits": h2(p_long), "mean_record_B": mean, "partial_fill_gain_B": gap_B,
                   "class1_count_log2": math.log2(r["filled"]), "capacity_used_fraction": frac_to_float(r["filled"], 1 << (8 * l), 12),
                   "first_excluded_type_abc": r["next_type"]}
    out["scan"] = scan
    best = min(cfg["scan"], key=lambda l: scan[l]["mean_record_B"])
    out["model_optimal_l1"] = best
    out["evaluated_l1"] = cfg["eval"]
    out["b3r_l"] = cfg["b3r"]
    g = min_key_gap(N)
    out["min_key_gap"] = {"gap": float(g[0]), "dc": g[1], "two_db": 2 * g[2],
                          "float_error_bound": 2 * (2 * N + N * math.log2(6)) * 2 ** -52}
    out["seconds"] = round(time.time() - t0, 1)
    res[str(N)] = out
    print(N, "done in", out["seconds"], "s", flush=True)

res["seconds_total"] = round(time.time() - t_start, 1)
with open(OUT, "w") as fh:
    json.dump(res, fh, indent=1)
print("wrote", OUT)
