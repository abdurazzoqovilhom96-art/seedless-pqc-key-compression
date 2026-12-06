"""APPROXIMATE (floating-point) analysis of the rate-leakage trade-off for coding N i.i.d. CBD_2 coefficients
with codes that use at most m distinct (byte-aligned) code-word lengths and escape probability <= 2^-lambda.
Mathematics only: no keys, no timing. Exact big-integer evaluation is part of the proposed campaign.

Structure analysed (optimality to be proved in the campaign): order vectors by decreasing probability; bucket j
(length l_j bytes, l_1 < ... < l_m) receives the next 2^(8 l_j) vectors. Expected body length = sum_j l_j * P(bucket j);
the only information revealed by the length is the bucket index (<= log2 m bits).
Usage: py -I rate_leakage_estimate.py
"""
import bisect
import math

LOG2_6 = math.log2(6)


def cumulative(N):
    lf = [math.lgamma(i + 1) / math.log(2) for i in range(N + 1)]
    cl = []
    for b in range(N + 1):
        for c in range(N + 1 - b):
            a = N - b - c
            cl.append((2 * b + c * LOG2_6 - 4 * N, lf[N] - lf[a] - lf[b] - lf[c] + a + b))
    cl.sort(reverse=True)
    logcum, masscum, logp = [], [], []
    lc, m = -math.inf, 0.0
    for lp, lcnt in cl:
        lc = lcnt if lc == -math.inf else max(lc, lcnt) + math.log2(1 + 2.0 ** (-abs(lc - lcnt)))
        m += 2.0 ** (lcnt + lp)
        logcum.append(lc)
        masscum.append(m)
        logp.append(lp)
    return logcum, masscum, logp


def F(cum, L):
    """mass of the 2^L most probable vectors."""
    logcum, masscum, logp = cum
    i = bisect.bisect_left(logcum, L)           # first class whose cumulative count reaches 2^L
    if i >= len(logcum):
        return masscum[-1]
    prev_log = logcum[i - 1] if i else -math.inf
    prev_mass = masscum[i - 1] if i else 0.0
    lp = logp[i]  # log-domain to avoid overflow: take * p = 2^(L + lp) - 2^(prev_log + lp)
    return prev_mass + 2.0 ** (L + lp) - (2.0 ** (prev_log + lp) if prev_log > -math.inf else 0.0)


def analyse(N, lam=128):
    cum = cumulative(N)
    H = N * (0.5 + 1.0 + 0.375 * math.log2(16 / 6))
    # The fixed-length limit cannot be resolved in double precision (escape 2^-128 << machine epsilon);
    # use the EXACT big-integer values from exact_bounds.json (lambda = 128): L* = 3432 (N=1536), 4535 (N=2048) bits.
    lo = {1536: 3432, 2048: 4535}[N]
    lmax = math.ceil(lo / 8)
    grid = list(range(math.floor(H / 8) - 4, lmax + 1))
    Fv = {l: F(cum, 8 * l) for l in grid}
    out = {"N": N, "entropy_body_bytes": round(H / 8, 1), "fixed_L_bits_exact": lo, "fixed_body_bytes": lmax}
    for m in (2, 3, 4, 8):
        # dynamic programming: best[j][l] = minimal sum over the first buckets ending with length l
        best = {l: (l * Fv[l], [l]) for l in grid}
        for _ in range(m - 2):
            nxt = {}
            for l2 in grid:
                cand = min(((best[l1][0] + l2 * (Fv[l2] - Fv[l1]), best[l1][1] + [l2]) for l1 in best if l1 < l2),
                           default=None, key=lambda t: t[0])
                if cand:
                    nxt[l2] = cand
            best = nxt
        E, Ls = min(((v[0] + lmax * (1.0 - Fv[l]), v[1] + [lmax]) for l, v in best.items() if l < lmax), key=lambda t: t[0])
        out[f"m={m}"] = {"expected_body_bytes": round(E, 2), "lengths": Ls, "max_leak_bits": round(math.log2(m), 2)}
    return out


if __name__ == "__main__":
    for N in (1536, 2048):
        print(analyse(N))
