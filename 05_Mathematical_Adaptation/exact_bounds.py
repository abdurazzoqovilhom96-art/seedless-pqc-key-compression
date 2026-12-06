"""Exact theoretical representation bounds for post-quantum key formats (Stage 3).

This is a mathematical derivation script, NOT a codec and NOT an experiment:
it generates no keys, measures no performance, and uses only exact integer /
rational arithmetic (Python int, fractions) plus high-precision Decimal logarithms
for entropies (irrational quantities, reported to 6 decimals).

Parameters are those verified from FIPS 203 (Table 2/3, Alg. 13, 16) and
FIPS 204 (Table 1/2, Alg. 6, 15, 24); see 04_PQC_Key_Structure/key_structure_analysis.md.

Usage: py -I exact_bounds.py <output_dir>
"""
import json
import math
import sys
from decimal import Decimal, getcontext
from fractions import Fraction
from pathlib import Path

getcontext().prec = 60
LN2 = Decimal(2).ln()


def log2d(x) -> Decimal:
    return Decimal(x).ln() / LN2 if not isinstance(x, Fraction) else (Decimal(x.numerator).ln() - Decimal(x.denominator).ln()) / LN2


def ceil_log2_pow(q: int, n: int) -> int:
    """Exact ceil(n*log2 q) = ceil(log2(q^n)) for q >= 2 not a power of two (q^n - 1).bit_length()."""
    v = q ** n
    return (v - 1).bit_length()


def entropy(probs) -> Decimal:
    return sum((-Decimal(p.numerator) / Decimal(p.denominator)) * log2d(p) for p in probs if p)


def cbd_probs(eta: int):
    """Centered binomial distribution CBD_eta on {-eta..eta}: P(x) = C(2eta, eta+x) / 2^(2eta)."""
    return {x: Fraction(math.comb(2 * eta, eta + x), 2 ** (2 * eta)) for x in range(-eta, eta + 1)}


def topset_curve(eta: int, N: int, lambdas=(32, 64, 128)):
    """Exact optimal fixed-length code for N iid CBD_eta symbols (eta=2 only, exact type classes).

    For eta = 2 the per-sequence probability depends only on (a, b, c) = (#|x|=2, #|x|=1, #x=0):
    P(seq) = 4^b 6^c / 16^N and the class contains N!/(a! b! c!) * 2^(a+b) sequences.
    A fixed-length code of L bits that maps the 2^L most probable sequences injectively and escapes
    otherwise has the smallest possible escape probability for that L (any injective L-bit map covers
    at most 2^L sequences, and their total probability is maximised by the most probable ones).
    Returns, for each lambda, the minimal L with escape probability <= 2^-lambda, computed exactly.
    """
    assert eta == 2
    fact = [1] * (N + 1)
    for i in range(1, N + 1):
        fact[i] = fact[i - 1] * i
    classes = []
    for b in range(N + 1):
        for c in range(N + 1 - b):
            a = N - b - c
            logp = b * math.log2(4) + c * math.log2(6)  # ordering key only (monotone in exact prob)
            classes.append((logp, a, b, c))
    classes.sort(reverse=True)
    denom = 16 ** N
    res = {}
    for lam in lambdas:
        target_escape = Fraction(1, 2 ** lam)
        need_mass = 1 - target_escape  # mass that must be covered
        covered_cnt = 0
        covered_mass_num = 0  # numerator over denom
        need_num = need_mass * denom  # Fraction
        for _, a, b, c in classes:
            cnt = fact[N] // (fact[a] * fact[b] * fact[c]) * (2 ** (a + b))
            pnum = (4 ** b) * (6 ** c)  # per-sequence probability numerator
            class_mass = cnt * pnum
            if covered_mass_num + class_mass >= need_num:
                # take only as many sequences of this class as needed
                rem = need_num - covered_mass_num
                k = -(-rem.numerator // (rem.denominator * pnum)) if isinstance(rem, Fraction) else -(-rem // pnum)
                covered_cnt += k
                break
            covered_cnt += cnt
            covered_mass_num += class_mass
        L = (covered_cnt - 1).bit_length()  # smallest L with 2^L >= covered_cnt
        res[lam] = L
    return res


def chernoff_upper_L(probs, N: int, lam: int) -> int:
    """Rigorous upper bound on the optimal fixed-length L for N iid symbols with escape <= 2^-lam.

    Uses the code that covers all sequences with self-information I(x) <= T. Then
    count <= 2^T (each covered sequence has P >= 2^-T, total mass <= 1) and, by the Chernoff bound,
    P[I > T] <= min_{s>0} E[2^{s(I - T)}] = min_s 2^{-sT} (sum_x p(x)^{1-s})^N.
    Returns ceil(T) for the smallest T (on a grid) achieving escape <= 2^-lam.
    """
    ps = [float(p) for p in probs.values()]
    best = None
    for i in range(1, 400):
        s = i / 400.0
        mgf_log2 = N * math.log2(sum(p ** (1 - s) for p in ps))
        T = (mgf_log2 + lam) / s
        if best is None or T < best:
            best = T
    return math.ceil(best)


def main(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    R = {}
    # ---------------- ML-KEM (FIPS 203) ----------------
    q = 3329
    lq = log2d(q)
    R["log2_3329"] = f"{lq:.9f}"
    mlkem = {}
    for name, k, eta1 in [("ML-KEM-512", 2, 3), ("ML-KEM-768", 3, 2), ("ML-KEM-1024", 4, 2)]:
        n = 256 * k
        ek_std = 8 * (384 * k + 32)
        ek_min = ceil_log2_pow(q, n) + 256
        dk_std = 8 * (768 * k + 96)
        A = 2 * eta1 + 1
        P = cbd_probs(eta1)
        H = entropy(P.values())
        N = 2 * n  # s and e jointly
        mr_joint = ceil_log2_pow(A, N)
        mr_perpoly = 2 * k * ceil_log2_pow(A, 256)
        bitpack = N * (A - 1).bit_length()
        header = 8
        rho_z = 512
        d = {
            "k": k, "eta1": eta1,
            "ek_bits_standard": ek_std, "ek_bytes_standard": ek_std // 8,
            "ek_bits_min_valid_domain": ek_min, "ek_bytes_min": -(-ek_min // 8),
            "ek_overhead_bits": ek_std - ek_min,
            "ek_saving_percent_bytes": f"{100 * (ek_std // 8 - (-(-ek_min // 8))) / (ek_std // 8):.3f}",
            "dk_bits_standard": dk_std, "dk_bytes_standard": dk_std // 8,
            "H_CBD_bits": f"{H:.6f}", "log2_alphabet": f"{log2d(A):.6f}",
            "secret_coeffs_joint_N": N,
            "entropy_bits_s_e": f"{H * N:.2f}",
            "mixed_radix_joint_bits": mr_joint,
            "mixed_radix_perpoly_bits": mr_perpoly,
            "bitpack_bits": bitpack,
            "B0_structure_bitpack_bytes": 1 + 64 + (-(-bitpack // 8)),
            "B1_mixed_radix_joint_bytes": 1 + 64 + (-(-mr_joint // 8)),
            "B1_mixed_radix_perpoly_bytes": 1 + 64 + (-(-mr_perpoly // 8)),
            "entropy_bound_bytes_s_e_rho_z": f"{(H * N + rho_z) / 8:.1f}",
        }
        if eta1 == 2:
            curve = topset_curve(2, N, (32, 64, 128))
            d["B3_topset_L_bits"] = curve
            d["B3_topset_bytes_lambda128"] = 1 + 64 + (-(-curve[128] // 8))
            pc = topset_curve(2, 256, (64, 128, 192))
            d["B3_perpoly_L_bits_N256"] = pc
        else:
            d["B3_chernoff_upper_L_bits"] = {lam: chernoff_upper_L(P, N, lam) for lam in (32, 64, 128)}
            d["B3_chernoff_bytes_lambda128"] = 1 + 64 + (-(-d["B3_chernoff_upper_L_bits"][128] // 8))
        d["CR_B1_joint"] = f"{(dk_std // 8) / d['B1_mixed_radix_joint_bytes']:.3f}"
        mlkem[name] = d
    R["ML-KEM"] = mlkem
    # block-size rounding for radix packing of Z_q coefficients
    blocks = []
    for b in range(1, 41):
        bits = ceil_log2_pow(q, b)
        blocks.append({"b": b, "bits": bits, "overhead_per_coeff": f"{(Decimal(bits) / b - lq):.6f}",
                       "fits_u64": q ** b <= 2 ** 64, "fits_u128": q ** b <= 2 ** 128})
    R["ML-KEM_block_rounding_q3329"] = blocks
    small = {}
    for A in (5, 7, 9):
        rows = []
        for b in range(1, 65):
            bits = ceil_log2_pow(A, b)
            rows.append({"b": b, "bits": bits, "overhead_per_coeff": f"{(Decimal(bits) / b - log2d(A)):.6f}",
                         "fits_u32": A ** b <= 2 ** 32, "fits_u64": A ** b <= 2 ** 64})
        small[str(A)] = rows
    R["small_alphabet_block_rounding"] = small
    # ---------------- ML-DSA (FIPS 204) ----------------
    qd = 8380417
    mldsa = {}
    for name, k, l, eta, pk_b, sk_b in [("ML-DSA-44", 4, 4, 2, 1312, 2560), ("ML-DSA-65", 6, 5, 4, 1952, 4032), ("ML-DSA-87", 8, 7, 2, 2592, 4896)]:
        A = 2 * eta + 1
        N = 256 * (k + l)
        bl = (2 * eta).bit_length()
        sk_formula = 32 + 32 + 64 + 32 * ((k + l) * bl + 13 * k)
        assert sk_formula == sk_b, (name, sk_formula, sk_b)
        pk_formula = 32 + 32 * k * 10
        assert pk_formula == pk_b
        mr = ceil_log2_pow(A, N)
        d = {"k": k, "l": l, "eta": eta, "pk_bytes": pk_b, "sk_bytes": sk_b,
             "s1s2_coeffs": N, "bitpack_bits_s1s2": N * bl, "mixed_radix_bits_s1s2": mr,
             "entropy_bits_s1s2_uniform": f"{log2d(A) * N:.2f}",
             "t0_bytes_removed": 32 * 13 * k, "tr_bytes_removed": 64,
             "C0_structure_bitpack_bytes": 1 + 64 + N * bl // 8,
             "C1_mixed_radix_bytes": 1 + 64 + (-(-mr // 8)),
             "CR_C1": f"{sk_b / (1 + 64 + (-(-mr // 8))):.3f}"}
        mldsa[name] = d
    # t1 distribution under uniform t in Z_q (Power2Round, d = 13)
    counts = {0: 4097, 1023: 4096}
    assert 4097 + 4096 + 1022 * 8192 == qd
    probs = [Fraction(4097, qd), Fraction(4096, qd)] + [Fraction(8192, qd)] * 1022
    Ht1 = entropy(probs)
    R["ML-DSA"] = mldsa
    R["ML-DSA_t1"] = {"counts_edge": counts, "count_inner": 8192, "H_t1_bits_if_t_uniform": f"{Ht1:.6f}",
                      "stored_bits": 10, "max_saving_bits_per_coeff": f"{Decimal(10) - Ht1:.6f}"}
    # ---------------- Falcon (secondary; parameters from Falcon spec v1.2, pending FIPS 206) ----------------
    qf = 12289
    fal = {}
    for name, n, pk in [("Falcon-512", 512, 897), ("Falcon-1024", 1024, 1793)]:
        mn = ceil_log2_pow(qf, n)
        fal[name] = {"pk_bytes_standard": pk, "h_bits_standard": 14 * n, "h_bits_min": mn,
                     "pk_bytes_min_with_header": 1 + (-(-mn // 8)),
                     "saving_percent": f"{100 * (pk - 1 - (-(-mn // 8))) / pk:.3f}"}
    R["Falcon_secondary_unverified_params"] = fal
    R["log2_12289"] = f"{log2d(qf):.9f}"
    (out / "exact_bounds.json").write_text(json.dumps(R, indent=1), encoding="utf-8")
    # compact console summary
    for nm, d in mlkem.items():
        print(nm, {k2: d[k2] for k2 in d if not k2.startswith("B3_perpoly")})
    for nm, d in mldsa.items():
        print(nm, d)
    print("t1:", R["ML-DSA_t1"])
    print("Falcon:", fal)
    print("q=3329 blocks:", [(r["b"], r["bits"], r["overhead_per_coeff"], r["fits_u64"], r["fits_u128"]) for r in blocks[:12]])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
