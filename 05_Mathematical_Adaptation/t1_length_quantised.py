"""T1: optimal one-to-one codes with m record lengths (length-quantised lossless coding) - exact optimum vs second-order theory.

Deterministic mathematics only (no keys, no timing). Written 2026-12-05 under approval A4.

Setting. X^n i.i.d. from P on a finite alphabet A. A code is an injective map into the union of {0,1}^{l_j}, j = 1..m, with
l_1 < ... < l_{m-1} free and l_m = ceil(n log2|A|) (full-radix fallback, always able to hold every sequence). The decoder is told
the record length, so the code is one-to-one (not prefix-free) and the length leaks at most H(L) <= log2 m bits.

Exact optimum (Proposition T1.1, exchange argument): for given lengths the optimal code puts the 2^{l_1} most probable sequences in
length l_1, the next 2^{l_2} in l_2, and so on. Sequences of one type are equiprobable, so the optimum is computed on type classes
with exact integer counts (a class may be split between two lengths).

Second-order prediction (Theorem T1.2, see t1_theory.md): with iota = -log2 P(X^n), H, V = Var(iota_1), D = log2|A| - H,
K = D * sqrt(n / V):
    L*_m(n) = nH + sqrt(nV) * psi_m(n) * (1 + o(1)) + O(log n),
    psi_m(n) = min_{z_1 < ... < z_{m-1}}  sum_{j<m} z_j (Phi(z_j) - Phi(z_{j-1}))  +  K * Q(z_{m-1}),   z_0 = -inf.
This script computes both sides for several sources, block lengths n and m = 2..5.
Usage: <venv python> -I t1_length_quantised.py   -> t1_length_quantised.json / .log
"""
import bisect
import json
import math
import time
from pathlib import Path

OUT = Path(__file__).with_suffix("")
LOG2_6 = math.log2(6)


# ---------------- sources: type classes (log2 probability of one sequence, exact count) ----------------
def classes_bernoulli(n, p):
    lp, lq = math.log2(p), math.log2(1 - p)
    out, c = [], 1
    for k in range(n + 1):
        out.append((k * lp + (n - k) * lq, c))
        c = c * (n - k) // (k + 1)
    return out


def classes_cbd2(n):
    """CBD_2 on {-2..2}: P(0) = 6/16, P(+-1) = 4/16, P(+-2) = 1/16. Type (a, b, c) = (#|x|=2, #|x|=1, #x=0)."""
    out = []
    row = 1                                       # C(n, b)
    for b in range(n + 1):
        cnt = row                                 # C(n,b) * C(n-b, c), c = 0
        for c in range(n - b + 1):
            a = n - b - c
            out.append((2 * b + c * LOG2_6 - 4 * n, cnt << (a + b)))
            if c < n - b:
                cnt = cnt * (n - b - c) // (c + 1)
        row = row * (n - b) // (b + 1)
    return out


def source_stats(probs):
    H = -sum(p * math.log2(p) for p in probs)
    V = sum(p * (-math.log2(p) - H) ** 2 for p in probs)
    return H, V


SOURCES = {
    "Bernoulli(0.11)": (lambda n: classes_bernoulli(n, 0.11), [0.11, 0.89], 2),
    "CBD2": (classes_cbd2, [1 / 16, 4 / 16, 6 / 16, 4 / 16, 1 / 16], 5),
}


# ---------------- exact optimum for given lengths ----------------
class Exact:
    def __init__(self, cls, A, n):
        cls = sorted(cls, key=lambda t: -t[0])    # most probable first
        self.cum_cnt, self.cum_mass, self.lp = [0], [0.0], []
        for lp, c in cls:
            self.lp.append(lp)
            self.cum_cnt.append(self.cum_cnt[-1] + c)
            self.cum_mass.append(self.cum_mass[-1] + math.exp2(lp + math.log2(c)))   # c may exceed the float range
        self.total = self.cum_cnt[-1]
        assert self.total == A ** n
        self.lm = math.ceil(n * math.log2(A))
        while (1 << self.lm) < self.total:
            self.lm += 1

    def mass_upto(self, B):
        """probability of the B most probable sequences"""
        if B >= self.total:
            return 1.0
        i = bisect.bisect_right(self.cum_cnt, B) - 1
        extra = B - self.cum_cnt[i]
        return self.cum_mass[i] + (math.exp2(self.lp[i] + math.log2(extra)) if extra > 0 else 0.0)

    def expected(self, ls):
        """ls = increasing compact lengths (bits); the fallback length lm is appended. Returns (E[L], H(L))."""
        lens = list(ls) + [self.lm]
        B, prev, E, probs = 0, 0.0, 0.0, []
        for l in lens:
            B += 1 << l
            mcur = self.mass_upto(B)
            probs.append(max(mcur - prev, 0.0))
            E += l * (mcur - prev)
            prev = mcur
            if mcur >= 1.0:
                break
        HL = -sum(p * math.log2(p) for p in probs if p > 0)
        return E, HL


def best_lengths(ex, m, lo, hi):
    """exact search: m=2 full scan; m=3 full 2-D scan; m>=4 coordinate descent from the m-1 solution plus local refinement"""
    if m == 2:
        return min((ex.expected([l])[0], (l,)) for l in range(lo, hi))
    if m == 3:
        best = None
        for l2 in range(lo + 1, hi):
            for l1 in range(lo, l2):
                e = ex.expected([l1, l2])[0]
                if best is None or e < best[0]:
                    best = (e, (l1, l2))
        return best
    prev = best_lengths(ex, m - 1, lo, hi)[1]
    cand = sorted(set([lo] + list(prev)))[: m - 1]
    while len(cand) < m - 1:
        cand = sorted(set(cand + [cand[-1] + 1]))
    cur = list(cand)
    e = ex.expected(cur)[0]
    improved = True
    while improved:
        improved = False
        for j in range(m - 1):
            lo_j = cur[j - 1] + 1 if j else lo
            hi_j = cur[j + 1] if j < m - 2 else hi
            for l in range(lo_j, hi_j):
                t = cur[:j] + [l] + cur[j + 1:]
                et = ex.expected(t)[0]
                if et < e - 1e-15:
                    e, cur, improved = et, t, True
    return e, tuple(cur)


# ---------------- Gaussian second-order prediction ----------------
def Phi(z):
    return 0.5 * math.erfc(-z / math.sqrt(2))


def Q(z):
    return 0.5 * math.erfc(z / math.sqrt(2))


def g_obj(z, K):
    s, prev = 0.0, 0.0
    for zj in z:
        F = Phi(zj)
        s += zj * (F - prev)
        prev = F
    return s + K * Q(z[-1])


def psi(m, K, iters=200):
    """minimise g over z_1 < ... < z_{m-1}: cyclic golden-section coordinate descent (g is smooth and unimodal per coordinate)"""
    zt = math.sqrt(max(2 * math.log(max(K, 1.0001)), 1e-9))
    z = [zt * (j + 1) / (m - 1) - 1.0 for j in range(m - 1)]
    z[-1] = zt
    gr = (math.sqrt(5) - 1) / 2
    for _ in range(iters):
        old = list(z)
        for j in range(m - 1):
            a = z[j - 1] + 1e-9 if j else -12.0
            b = z[j + 1] - 1e-9 if j < m - 2 else 40.0
            c, d = b - gr * (b - a), a + gr * (b - a)
            f = lambda t: g_obj(z[:j] + [t] + z[j + 1:], K)  # noqa: E731
            fc, fd = f(c), f(d)
            for _ in range(80):
                if fc < fd:
                    b, d, fd = d, c, fc
                    c = b - gr * (b - a)
                    fc = f(c)
                else:
                    a, c, fc = c, d, fd
                    d = a + gr * (b - a)
                    fd = f(d)
            z[j] = (a + b) / 2
        if max(abs(x - y) for x, y in zip(z, old)) < 1e-10:
            break
    return g_obj(z, K), z


def main():
    t0 = time.time()
    res = {"description": __doc__.split("\n")[0], "results": []}
    lines = []
    plan = {"Bernoulli(0.11)": [256, 1024, 4096, 16384], "CBD2": [64, 128, 256, 512]}
    for sname, (gen, probs, A) in SOURCES.items():
        H, V = source_stats(probs)
        D = math.log2(A) - H
        for n in plan[sname]:
            ex = Exact(gen(n), A, n)
            sd = math.sqrt(n * V)
            lo = max(1, int(n * H - 4 * sd))
            hi = min(ex.lm, int(n * H + sd * (2 + 2 * math.sqrt(math.log(n)))) + 2)
            K = D * math.sqrt(n / V)
            # unconstrained one-to-one optimum (all lengths 0, 1, 2, ...): rank r gets floor(log2(r + 1)) bits
            E1 = 0.0
            for l in range(0, ex.lm + 1):
                E1 += l * (ex.mass_upto((1 << (l + 1)) - 1) - ex.mass_upto((1 << l) - 1))
            for m in (2, 3, 4, 5):
                e, ls = best_lengths(ex, m, lo, hi)
                _, HL = ex.expected(list(ls))
                ps, z = psi(m, K)
                row = {"source": sname, "n": n, "m": m, "H": H, "V": V, "nH": n * H, "sqrt_nV": sd, "fallback_bits": ex.lm,
                       "exact_opt_lengths_bits": list(ls), "exact_opt_mean_bits": e, "exact_redundancy_bits": e - n * H,
                       "exact_redundancy_over_sqrt_nV": (e - n * H) / sd, "length_entropy_bits": HL, "log2_m": math.log2(m),
                       "psi_m": ps, "gaussian_z": z, "gaussian_redundancy_bits": sd * ps,
                       "difference_exact_minus_gaussian_bits": e - n * H - sd * ps, "half_log2_n": 0.5 * math.log2(n),
                       "unconstrained_one_to_one_mean_bits": E1, "unconstrained_redundancy_bits": E1 - n * H}
                res["results"].append(row)
                msg = (f"{sname:16s} n={n:6d} m={m}  exact red = {e - n * H:9.3f} bits ({(e - n * H) / sd:6.3f} sqrt(nV))  "
                       f"gauss = {sd * ps:9.3f} ({ps:6.3f})  diff = {e - n * H - sd * ps:8.3f}  H(L) = {HL:.3f} <= {math.log2(m):.3f}  "
                       f"[unconstrained {E1 - n * H:8.3f}]  lengths {ls}")
                print(msg, flush=True)
                lines.append(msg)
    # asymptotic growth of psi_m (iterated-logarithm behaviour), pure numerics
    growth = []
    for K in (1e1, 1e2, 1e3, 1e4, 1e6, 1e9, 1e12):
        growth.append({"K": K, **{f"psi_{m}": psi(m, K)[0] for m in (2, 3, 4, 5, 6)},
                       "sqrt_2lnK": math.sqrt(2 * math.log(K)), "sqrt_2ln_sqrt_2lnK": math.sqrt(2 * math.log(math.sqrt(2 * math.log(K))))})
        lines.append("psi growth " + json.dumps(growth[-1]))
        print(lines[-1], flush=True)
    res["psi_growth"] = growth
    res["seconds"] = round(time.time() - t0, 1)
    OUT.with_suffix(".json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    OUT.with_suffix(".log").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
