"""Supplementary exact derivations (Stage 3): ablation sizes, block-packing variants, Chernoff check.
Mathematical computation only (no keys, no timing). Usage: py -I exact_bounds_supplement.py <out_dir>
"""
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exact_bounds import ceil_log2_pow, cbd_probs, chernoff_upper_L  # noqa: E402


def blocked_bits(q, N, b):
    full, rem = divmod(N, b)
    return full * ceil_log2_pow(q, b) + (ceil_log2_pow(q, rem) if rem else 0)


def main(out: Path):
    q = 3329
    res = {"ek_variants_bytes": {}, "dk_ablation_bytes": {}, "chernoff_check": {}, "small_alphabet_u64_blocked": {}}
    for name, k, eta in [("ML-KEM-512", 2, 3), ("ML-KEM-768", 3, 2), ("ML-KEM-1024", 4, 2)]:
        n = 256 * k
        v = {"standard_12bit": 384 * k + 32}
        for b, word in [(4, "u64"), (5, "u64"), (7, "u128"), (10, "u128")]:
            v[f"block_b{b}_{word}"] = -(-(blocked_bits(q, n, b) + 256) // 8)
        v["full_radix_bignum"] = -(-(ceil_log2_pow(q, n) + 256) // 8)
        res["ek_variants_bytes"][name] = v
        A = 2 * eta + 1
        N = 2 * n
        std = 768 * k + 96
        radix_only = 1 + 96 + (-(-ceil_log2_pow(q, 2 * n) // 8))           # M04 on s_hat,t_hat; rho,h,z raw
        radix_plus_hash = radix_only - 32                                    # + drop H(ek) (M09 partial)
        b0 = 1 + 64 + (-(-(N * (A - 1).bit_length()) // 8))                 # M06+M09+M08+M07, FIPS-style bitpack
        b1 = 1 + 64 + (-(-ceil_log2_pow(A, N) // 8))                        # + M04 joint radix
        bmax = max(b for b in range(1, 200) if A ** b <= 2 ** 64)
        best_b = min(range(1, bmax + 1), key=lambda b: (blocked_bits(A, N, b), b))
        b1u64 = 1 + 64 + (-(-blocked_bits(A, N, best_b) // 8))
        res["dk_ablation_bytes"][name] = {"standard": std, "hash_drop_only_M09": std - 32,
                                          "radix_only_M04": radix_only, "radix_plus_hash_drop": radix_plus_hash,
                                          "B0_structure_bitpack": b0, "B1_joint_radix": b1,
                                          f"B1_u64_blocked_b{best_b}": b1u64}
        res["small_alphabet_u64_blocked"][f"A{A}_N{N}"] = {"best_b": best_b, "bits": blocked_bits(A, N, best_b),
                                                          "joint_bits": ceil_log2_pow(A, N)}
    # Chernoff bound sanity check against the exact eta=2 results from exact_bounds.json
    P = cbd_probs(2)
    for N, lam in [(1536, 128), (2048, 128), (1536, 64)]:
        res["chernoff_check"][f"N{N}_lam{lam}"] = chernoff_upper_L(P, N, lam)
    # ML-DSA blocked variants
    for name, k, l, eta in [("ML-DSA-44", 4, 4, 2), ("ML-DSA-65", 6, 5, 4), ("ML-DSA-87", 8, 7, 2)]:
        A = 2 * eta + 1
        N = 256 * (k + l)
        bmax = max(b for b in range(1, 200) if A ** b <= 2 ** 64)
        best_b = min(range(1, bmax + 1), key=lambda b: (blocked_bits(A, N, b), b))
        res["small_alphabet_u64_blocked"][f"{name}_A{A}_N{N}"] = {"best_b": best_b, "bits": blocked_bits(A, N, best_b),
                                                                 "joint_bits": ceil_log2_pow(A, N),
                                                                 "C1_u64_bytes": 1 + 64 + (-(-blocked_bits(A, N, best_b) // 8))}
    (out / "exact_bounds_supplement.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
