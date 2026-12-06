"""Deterministic design computations for the modernised B4 code and its matched competitor (padded rANS).

Mathematics only (no keys, no timing). Ideal model: s, e i.i.d. CBD_2 (N = 512k coefficients), rho and z independent
uniform 32-byte strings. Record = 1 format byte + rho (32) + z (32) + body. Decoder knows the record length externally.

B4 (type-class layered one-to-one code with m observable lengths on the structured domain K):
  vectors are ordered by decreasing per-vector probability 4^b 6^c / 16^N (classes (a, b, c) = #|x|=2, #|x|=1, #x=0);
  compact class j (body l_j bytes, j = 1..m-1) receives the next WHOLE type classes while its count <= 2^(8 l_j);
  every remaining vector is coded by the full mixed-radix code (body R = ceil(N log2 5 / 8) bytes) -> no fallback inside K.
  The partial-class variant (exact top-2^(8 l) fill) is computed for comparison only.
R-PAD (matched competitor): exact-model rANS (32-bit state, lower bound 2^23, byte renormalisation, frequencies 1,4,6,4,1 / 16),
  padded to the smallest permitted compact length >= its length, else full radix. Its length is NOT a function of the type class
  alone; the derivation below gives deterministic bounds: total rANS bits B satisfy I(x) + 23 < B <= I(x) + 32 (up to
  |delta| < 0.01 bit), hence rANS bytes in [lo(I), hi(I)] with lo = 4 + floor((I - 9)/8) + 1, hi = 4 + floor(I/8).
Usage: py -I b4_exact_design.py <out_dir>
"""
import bisect
import json
import math
import sys
from decimal import Decimal, getcontext
from pathlib import Path

getcontext().prec = 50
LOG2_6 = math.log2(6)
HEADER = 65  # format byte + rho + z


def radix_body_bytes(N):
    return ((5 ** N - 1).bit_length() + 7) // 8


def build(N):
    fact = [1] * (N + 1)
    for i in range(1, N + 1):
        fact[i] = fact[i - 1] * i
    cl = []
    for b in range(N + 1):
        for c in range(N + 1 - b):
            cl.append((2.0 * b + c * LOG2_6, b, c))
    cl.sort(reverse=True)  # decreasing per-vector probability; distinct (b, c) give distinct probabilities
    cum, mass_cum, info = [], [], []
    tot, m = 0, 0.0
    lf = [math.lgamma(i + 1) / math.log(2) for i in range(N + 1)]
    for key, b, c in cl:
        a = N - b - c
        tot += fact[N] // (fact[a] * fact[b] * fact[c]) << (a + b)
        cum.append(tot)
        log_cnt = lf[N] - lf[a] - lf[b] - lf[c] + a + b
        I = 4 * N - key                      # self-information (bits) of each vector of the class
        m += 2.0 ** (log_cnt - I)
        mass_cum.append(m)
        info.append(I)
    assert tot == 5 ** N
    return cum, mass_cum, info


def layers(cum, mass_cum, lengths):
    """Greedy whole-class fill. Returns list of (start, end_exclusive, mass) per compact class and the remaining mass."""
    out, start = [], 0
    for l in lengths:
        cap = 1 << (8 * l)
        base = cum[start - 1] if start else 0
        end = bisect.bisect_right(cum, base + cap, lo=start)   # classes start..end-1 fit
        m0 = mass_cum[start - 1] if start else 0.0
        m1 = mass_cum[end - 1] if end > start else m0
        out.append((start, end, m1 - m0))
        start = end
    rest = 1.0 - (mass_cum[start - 1] if start else 0.0)
    return out, rest


def b4_expected(cum, mass_cum, lengths, R):
    lay, rest = layers(cum, mass_cum, lengths)
    body = sum(l * m for l, (_, _, m) in zip(lengths, lay)) + R * rest
    return HEADER + body, [m for _, _, m in lay] + [rest]


def partial_expected(cum, mass_cum, info, lengths, R):
    """Exact top-2^(8 l) fill (partial boundary classes allowed): reference optimum for the same lengths."""
    used, prev_mass, body, probs = 0, 0.0, 0.0, []
    for l in lengths:
        target = used + (1 << (8 * l))
        i = bisect.bisect_left(cum, target)
        if i >= len(cum):
            mt = 1.0
        else:
            prev_cnt = cum[i - 1] if i else 0
            mt = (mass_cum[i - 1] if i else 0.0) + 2.0 ** (math.log2(target - prev_cnt) - info[i])
        body += l * (mt - prev_mass)
        probs.append(mt - prev_mass)
        prev_mass, used = mt, target
    body += R * (1.0 - prev_mass)
    probs.append(1.0 - prev_mass)
    return HEADER + body, probs


def rpad_histograms(mass_cum, info):
    """Mass of each rANS byte length (optimistic = lower bound, pessimistic = upper bound), from the class distribution."""
    hist = {False: {}, True: {}}
    prev = 0.0
    for i, I in enumerate(info):
        mcls = mass_cum[i] - prev
        prev = mass_cum[i]
        for pes in (False, True):
            rb = 4 + math.floor(I / 8) if pes else 4 + math.floor((I - 9) / 8) + 1
            hist[pes][rb] = hist[pes].get(rb, 0.0) + mcls
    return hist


def rpad_expected(hist, lengths, R, pessimistic):
    lens = sorted(lengths)
    body = 0.0
    probs = [0.0] * (len(lens) + 1)
    for rb, m in hist[pessimistic].items():
        j = bisect.bisect_left(lens, rb)
        body += m * (lens[j] if j < len(lens) else R)
        probs[j] += m
    return HEADER + body, probs

def search_m2(cum, mass_cum, hist, R, grid):
    best_b4 = min(((b4_expected(cum, mass_cum, [l], R)[0], l) for l in grid))
    best_rp_opt = min(((rpad_expected(hist, [l], R, False)[0], l) for l in grid))
    best_rp_pes = min(((rpad_expected(hist, [l], R, True)[0], l) for l in grid))
    return best_b4, best_rp_opt, best_rp_pes


def search_m4(cum, mass_cum, info, R, grid, fn):
    best = None
    for i in range(len(grid)):
        for j in range(i + 1, len(grid)):
            for k in range(j + 1, len(grid)):
                Ls = [grid[i], grid[j], grid[k]]
                v = fn(Ls)
                if best is None or v < best[0]:
                    best = (v, Ls)
    return best


def main(out):
    res = {}
    H2 = Decimal(0)
    for p in (Decimal(1) / 16, Decimal(4) / 16, Decimal(6) / 16, Decimal(4) / 16, Decimal(1) / 16):
        H2 -= p * (p.ln() / Decimal(2).ln())
    res["H_CBD2_bits"] = f"{H2:.10f}"
    for N in (1536, 2048):
        cum, mass_cum, info = build(N)
        hist = rpad_histograms(mass_cum, info)
        R = radix_body_bytes(N)
        ent = (N * H2 + 512) / 8
        r = {"N": N, "radix_body_bytes": R, "max_record_bytes": HEADER + R,
             "capacity_bound_record_bytes_without_header": math.ceil((N * math.log2(5) + 512) / 8),
             "entropy_bytes_rho_z_included": f"{ent:.4f}", "entropy_plus_format_byte": f"{ent + 1:.4f}"}
        grid = list(range(int(float(N * H2) / 8) - 6, R))
        (e_b4, l_b4), (e_ro, l_ro), (e_rp, l_rp) = search_m2(cum, mass_cum, hist, R, grid)
        e_b4_part, _ = partial_expected(cum, mass_cum, info, [l_b4], R)
        _, probs_b4 = b4_expected(cum, mass_cum, [l_b4], R)
        r["m2"] = {"B4_best": {"body_lengths": [l_b4, R], "record_lengths": [HEADER + l_b4, HEADER + R],
                               "expected_total_bytes": round(e_b4, 4), "class_probabilities": [round(x, 6) for x in probs_b4],
                               "partial_class_variant_expected": round(e_b4_part, 4)},
                   "RPAD_best_optimistic": {"body_length": l_ro, "expected_total_bytes": round(e_ro, 4)},
                   "RPAD_best_pessimistic": {"body_length": l_rp, "expected_total_bytes": round(e_rp, 4)},
                   "RPAD_on_B4_lengths": {"optimistic": round(rpad_expected(hist, [l_b4], R, False)[0], 4),
                                          "pessimistic": round(rpad_expected(hist, [l_b4], R, True)[0], 4)},
                   "predicted_delta_own_lengths_bytes": [round(e_b4 - e_ro, 4), round(e_b4 - e_rp, 4)]}
        g4 = list(range(int(float(N * H2) / 8) - 4, int(float(N * H2) / 8) + 30))
        b4m4 = search_m4(cum, mass_cum, info, R, g4, lambda Ls: b4_expected(cum, mass_cum, Ls, R)[0])
        rpo = search_m4(cum, mass_cum, info, R, g4, lambda Ls: rpad_expected(hist, Ls, R, False)[0])
        rpp = search_m4(cum, mass_cum, info, R, g4, lambda Ls: rpad_expected(hist, Ls, R, True)[0])
        r["m4"] = {"B4_best": {"body_lengths": b4m4[1] + [R], "expected_total_bytes": round(b4m4[0], 4),
                               "class_probabilities": [round(x, 6) for x in b4_expected(cum, mass_cum, b4m4[1], R)[1]]},
                   "RPAD_best_optimistic": {"body_lengths": rpo[1] + [R], "expected_total_bytes": round(rpo[0], 4)},
                   "RPAD_best_pessimistic": {"body_lengths": rpp[1] + [R], "expected_total_bytes": round(rpp[0], 4)},
                   "predicted_delta_own_lengths_bytes": [round(b4m4[0] - rpo[0], 4), round(b4m4[0] - rpp[0], 4)]}
        # B3 under the full-coverage rule: lengths {494-equivalent, radix}
        L3 = {1536: 429, 2048: 567}[N]
        e_b3, p_b3 = b4_expected(cum, mass_cum, [L3], R)
        r["B3_full_coverage"] = {"record_lengths": [HEADER + L3, HEADER + R], "expected_total_bytes": round(e_b3, 6),
                                 "probability_of_radix_class": p_b3[-1]}
        res[str(N)] = r
        print(json.dumps(r))
    Path(out, "b4_exact_design.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
