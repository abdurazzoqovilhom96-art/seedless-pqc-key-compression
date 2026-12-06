"""T6/T7 numerical checks: rate-leakage with a mutual-information constraint, exact class leakage, batching.

Deterministic mathematics only (no keys, no timing, no new dependencies). Written 2026-12-06 under approval A6.
Sections:
  (a) Gaussian ceiling quantiser: lower bound sqrt(2 pi / e) 2^-H (Thm T6.2), uniform quantiser, Lagrangian-optimal quantiser by
      dynamic programming on a grid (Lemma T6.3: cells are intervals, the level of a cell is its upper end).
  (b) Uncertainty product (E L - nH) 2^{H(L)} / sqrt(nV) for the exact optimal m-length codes of T1 (read from t1_length_quantised.json)
      and for the B4 codes of E8 (b4_exact_design.log).
  (c) Exact finite-n threshold codes (blocks by information-density thresholds, Prop. T6.4) for CBD2 n = 1536 (ML-KEM-768 s||e) and
      Bernoulli(0.11) n = 16384, using type classes in the log domain.
  (d) Exact class leakage H(J) of B4 (ML-KEM-768/1024) and plug-in values for FrodoKEM F_RPAD_m2 (E9 counts).
  (e) Batching corollary T6.6 for ML-KEM-768 (Gaussian second-order formula).
Usage: <venv python> -I t6_rate_leakage.py   -> t6_rate_leakage.json / .log
"""
import json
import math
import time
from pathlib import Path

HERE = Path(__file__).parent
OUT = Path(__file__).with_suffix("")
LB_CONST = math.sqrt(2 * math.pi / math.e)          # 1.5203
UNIF_CONST = math.sqrt(2 * math.pi * math.e) / 2     # 2.0664
LOG = []


def say(msg):
    print(msg, flush=True)
    LOG.append(msg)


def Phi(z):
    return 0.5 * math.erfc(-z / math.sqrt(2))


def phi(z):
    return math.exp(-z * z / 2) / math.sqrt(2 * math.pi)


def Q(z):
    return 0.5 * math.erfc(z / math.sqrt(2))


def h2(p):
    return 0.0 if p <= 0 or p >= 1 else -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def ent(ps):
    return -sum(p * math.log2(p) for p in ps if p > 0)


# ---------------- (a) Gaussian ceiling quantiser ----------------
def cell_cost(a, b):
    """E[(b - W) 1{a < W <= b}] for W ~ N(0,1); a may be -inf"""
    Pa, pa = (0.0, 0.0) if a == -math.inf else (Phi(a), phi(a))
    return b * (Phi(b) - Pa) + phi(b) - pa


def uniform_quantiser(delta, offset=0.0, span=12.0):
    lo = math.floor((-span - offset) / delta)
    hi = math.ceil((span - offset) / delta)
    D, ps = 0.0, []
    for j in range(lo, hi + 1):
        b = offset + j * delta
        a = b - delta
        p = Phi(b) - Phi(a)
        ps.append(p)
        D += cell_cost(a, b)
    return D, ent(ps)


def dp_quantiser(beta, grid):
    """Lagrangian-optimal ceiling quantiser restricted to levels on the grid: min D + beta * H. Returns (D, H, cells)."""
    N = len(grid)
    P = [Phi(g) for g in grid]
    f = [phi(g) for g in grid]
    best = [0.0] * N
    arg = [-1] * N
    for k in range(N):                       # last cell ends at grid[k]
        b = grid[k]
        p0 = P[k]                            # first cell (-inf, b]
        c0 = b * p0 + f[k]
        bv, ba = c0 + (beta * -p0 * math.log2(p0) if p0 > 0 else 0.0), -1
        for i in range(k):
            p = P[k] - P[i]
            if p <= 0:
                continue
            c = best[i] + b * p + f[k] - f[i] - beta * p * math.log2(p)
            if c < bv:
                bv, ba = c, i
        best[k], arg[k] = bv, ba
    cells, k = [], N - 1
    while k >= 0:
        cells.append(k)
        k = arg[k]
    cells.reverse()
    D, ps, prev = 0.0, [], -math.inf
    for k in cells:
        D += cell_cost(prev, grid[k])
        ps.append(Phi(grid[k]) - (0.0 if prev == -math.inf else Phi(prev)))
        prev = grid[k]
    D += Q(grid[-1]) * 0.0                   # mass above the grid top (< 1e-9) ignored
    return D, ent(ps), len(cells)


def section_a(res):
    say("(a) Gaussian ceiling quantiser: lower bound 1.5203*2^-H, uniform 2.0664*2^-H (as delta -> 0)")
    rows = []
    for delta in (4.0, 2.0, 1.0, 0.5, 0.25, 0.125, 0.0625):
        best = min((uniform_quantiser(delta, delta * t / 16) + (t,) for t in range(16)), key=lambda r: r[0] * 2 ** r[1])
        D, H, _ = best
        rows.append({"delta": delta, "D": D, "H": H, "D_times_2H": D * 2 ** H, "lower_bound_D": LB_CONST * 2 ** -H})
        say(f"  uniform delta={delta:7.4f}: H = {H:7.4f} bits, D = {D:.6f}, D*2^H = {D * 2 ** H:.4f} "
            f"(LB const {LB_CONST:.4f}, high-res const {UNIF_CONST:.4f})")
    res["uniform"] = rows
    grid = [-6.0 + 0.02 * i for i in range(601)]
    drows = []
    for beta in (0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0):
        D, H, ncell = dp_quantiser(beta, grid)
        drows.append({"beta": beta, "D": D, "H": H, "cells": ncell, "D_times_2H": D * 2 ** H, "ratio_to_lower_bound": D / (LB_CONST * 2 ** -H)})
        say(f"  DP-optimal beta={beta:5.2f}: H = {H:7.4f} bits, D = {D:.6f}, D*2^H = {D * 2 ** H:.4f}, "
            f"D / LB = {D / (LB_CONST * 2 ** -H):.4f}, cells = {ncell}")
    res["dp_optimal"] = drows
    res["constants"] = {"lower_bound": LB_CONST, "uniform_high_resolution": UNIF_CONST, "ratio": UNIF_CONST / LB_CONST}


# ---------------- (b) uncertainty product for exact optimal m-length codes and B4 ----------------
def section_b(res):
    say("(b) uncertainty product (E L - nH) * 2^H(L) / sqrt(nV) (asymptotic lower bound 1.5203; finite-n slack O(n^1/4))")
    t1 = json.loads((HERE / "t1_length_quantised.json").read_text())
    rows = []
    for r in t1["results"]:
        prod = r["exact_redundancy_bits"] * 2 ** r["length_entropy_bits"] / r["sqrt_nV"]
        # one-to-one codes save about (1/2) log2 n bits (L*_inf - nH = -(1/2) log2 n + O(1)); T6.1 absorbs this in its O(log n) slack.
        prod_c = (r["exact_redundancy_bits"] + 0.5 * math.log2(r["n"])) * 2 ** r["length_entropy_bits"] / r["sqrt_nV"]
        rows.append({"source": r["source"], "n": r["n"], "m": r["m"], "redundancy_bits": r["exact_redundancy_bits"],
                     "H_L": r["length_entropy_bits"], "product": prod, "product_with_half_log2_n": prod_c})
        say(f"  T1 optimum {r['source']:16s} n={r['n']:6d} m={r['m']}: red = {r['exact_redundancy_bits']:8.3f} bits, "
            f"H(L) = {r['length_entropy_bits']:.4f}, product = {prod:.4f}, with +0.5 log2 n: {prod_c:.4f}")
    res["t1_codes"] = rows
    V = sum(p * (-math.log2(p) - 2.0306390622295662) ** 2 for p in (1 / 16, 4 / 16, 6 / 16, 4 / 16, 1 / 16))
    b4 = []
    for line in (HERE / "b4_exact_design.log").read_text(encoding="utf-8-sig").splitlines():
        d = json.loads(line)
        N, m2 = d["N"], d["m2"]["B4_best"]
        excess_bits = (m2["expected_total_bytes"] - float(d["entropy_plus_format_byte"])) * 8
        HJ = ent(m2["class_probabilities"])
        sd = math.sqrt(N * V)
        prod = excess_bits * 2 ** HJ / sd
        b4.append({"N": N, "excess_bits_over_entropy": excess_bits, "H_J": HJ, "sqrt_nV": sd, "product": prod,
                   "T6.1_bound_bits_leading_term": LB_CONST * sd * 2 ** -HJ})
        say(f"  B4 m=2 N={N}: excess = {excess_bits:.2f} bits, H(J) = {HJ:.4f} bit, sqrt(nV) = {sd:.2f}, product = {prod:.4f}, "
            f"T6.1 leading term = {LB_CONST * sd * 2 ** -HJ:.2f} bits")
    res["b4"] = b4
    res["V_cbd2"] = V


# ---------------- (c) exact finite-n threshold codes ----------------
def lgam2(x):
    return math.lgamma(x) / math.log(2)


def classes_cbd2_log(n):
    """(iota of one sequence, log2 count) for each type (a, b, c): a = #|x|=2, b = #|x|=1, c = #0"""
    L6 = math.log2(6)
    out = []
    ln = lgam2(n + 1)
    for b in range(n + 1):
        lb = ln - lgam2(b + 1)
        for c in range(n - b + 1):
            a = n - b - c
            lc = lb - lgam2(c + 1) - lgam2(a + 1) + (a + b)
            out.append((4 * n - 2 * b - c * L6, lc))
    return out


def classes_bern_log(n, p):
    lp, lq = -math.log2(p), -math.log2(1 - p)
    ln = lgam2(n + 1)
    return [(k * lp + (n - k) * lq, ln - lgam2(k + 1) - lgam2(n - k + 1)) for k in range(n + 1)]


def threshold_code(cls, nH, sd, lm, delta, offset, zmax):
    """blocks by iota thresholds l_j = ceil(nH + sd*(offset + j*delta)) for levels <= zmax, then the fallback lm."""
    levels = []
    j = math.floor((-8 - offset) / delta)
    while True:
        z = offset + j * delta
        if z > zmax:
            break
        levels.append(math.ceil(nH + sd * z))
        j += 1
    levels = sorted(set(l for l in levels if l < lm)) + [lm]
    mass = [0.0] * len(levels)
    import bisect
    for io, lc in cls:
        k = bisect.bisect_left(levels, io)        # smallest level >= iota (counting bound: capacity is sufficient)
        if k >= len(levels):
            k = len(levels) - 1
        mass[k] += 2.0 ** (lc - io)
    tot = sum(mass)
    EL = sum(l * p for l, p in zip(levels, mass)) / tot
    return EL, ent([p / tot for p in mass]), tot


def section_c(res):
    say("(c) exact finite-n threshold codes (Prop. T6.4); product compares with 1.5203 (converse) and 2.0664 (uniform, high res.)")
    rows = []
    for name, cls_fn, n, probs, A in (("CBD2", classes_cbd2_log, 1536, [1 / 16, 4 / 16, 6 / 16, 4 / 16, 1 / 16], 5),
                                      ("Bernoulli(0.11)", lambda n: classes_bern_log(n, 0.11), 16384, [0.11, 0.89], 2)):
        H = ent(probs)
        V = sum(p * (-math.log2(p) - H) ** 2 for p in probs)
        sd = math.sqrt(n * V)
        lm = math.ceil(n * math.log2(A))
        K = (math.log2(A) - H) * math.sqrt(n / V)
        cls = cls_fn(n)
        zmax = math.sqrt(2 * math.log(K)) + 1.0
        for delta in (2.0, 1.0, 0.5, 0.25, 0.125):
            best = None
            for t in range(8):
                EL, HL, tot = threshold_code(cls, n * H, sd, lm, delta, delta * t / 8, zmax)
                cand = (EL - n * H, HL, tot, t)
                if best is None or cand[0] * 2 ** cand[1] < best[0] * 2 ** best[1]:
                    best = cand
            red, HL, tot, t = best
            prod = red * 2 ** HL / sd
            rows.append({"source": name, "n": n, "delta": delta, "redundancy_bits": red, "H_L": HL, "product": prod,
                         "total_mass_check": tot, "sqrt_nV": sd})
            say(f"  {name:16s} n={n:6d} delta={delta:6.3f}: red = {red:9.3f} bits, H(L) = {HL:6.3f}, product = {prod:.4f}, "
                f"mass = {tot:.12f}")
    res["threshold_codes"] = rows


# ---------------- (d) class leakage ----------------
def section_d(res):
    say("(d) class leakage H(J)")
    out = {}
    for line in (HERE / "b4_exact_design.log").read_text(encoding="utf-8-sig").splitlines():
        d = json.loads(line)
        p = d["m2"]["B4_best"]["class_probabilities"]
        out[f"B4_m2_MLKEM_N{d['N']}"] = {"P": p, "H_J_bits": ent(p), "source": "exact type-class computation"}
        say(f"  B4 m=2 N={d['N']}: P = {p}, H(J) = {ent(p):.4f} bit")
    for name, k in (("640", 157), ("976", 34), ("1344", 21)):
        p = k / 20000
        out[f"F_RPAD_m2_FrodoKEM-{name}"] = {"P_long_class": p, "H_J_bits_plugin": h2(p), "source": "E9 counts (20000 keys), plug-in"}
        say(f"  F_RPAD_m2 FrodoKEM-{name}: P(long) = {p:.5f}, H(J) ~ {h2(p):.4f} bit (plug-in)")
    res["class_leakage"] = out


# ---------------- (e) batching ----------------
def g_obj(z, K):
    s, prev = 0.0, 0.0
    for zj in z:
        F = Phi(zj)
        s += zj * (F - prev)
        prev = F
    return s + K * Q(z[-1])


def psi2(K):
    a, b = -5.0, 40.0
    gr = (math.sqrt(5) - 1) / 2
    c, d = b - gr * (b - a), a + gr * (b - a)
    fc, fd = g_obj([c], K), g_obj([d], K)
    for _ in range(200):
        if fc < fd:
            b, d, fd = d, c, fc
            c = b - gr * (b - a)
            fc = g_obj([c], K)
        else:
            a, c, fc = c, d, fd
            d = a + gr * (b - a)
            fd = g_obj([d], K)
    return g_obj([(a + b) / 2], K)


def section_e(res, V):
    say("(e) batching k ML-KEM-768 keys (n = 1536 CBD2 digits each), m = 2 for the whole batch, Gaussian second-order term")
    n, H = 1536, ent([1 / 16, 4 / 16, 6 / 16, 4 / 16, 1 / 16])
    D = math.log2(5) - H
    rows = []
    for k in (1, 2, 10, 100, 1000):
        K = D * math.sqrt(k * n / V)
        per_key = math.sqrt(k * n * V) * psi2(K) / k
        rows.append({"k": k, "K": K, "psi2": psi2(K), "per_key_excess_bits": per_key, "per_key_excess_bytes": per_key / 8,
                     "batch_leakage_bound_bits": 1.0})
        say(f"  k = {k:5d}: K = {K:9.1f}, psi2 = {psi2(K):.4f}, per-key excess = {per_key:7.2f} bits ({per_key / 8:.2f} B); batch leaks <= 1 bit")
    res["batching_mlkem768"] = rows


def main():
    t0 = time.time()
    res = {"description": __doc__.split("\n")[0]}
    section_a(res)
    section_b(res)
    section_c(res)
    section_d(res)
    section_e(res, res["V_cbd2"])
    res["seconds"] = round(time.time() - t0, 1)
    OUT.with_suffix(".json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    OUT.with_suffix(".log").write_text("\n".join(LOG) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
