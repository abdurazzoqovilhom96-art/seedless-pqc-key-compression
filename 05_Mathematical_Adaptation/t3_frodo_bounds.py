"""T3: exact size bounds for seedless FrodoKEM secret keys (residual principle, as B1 for ML-KEM). Deterministic mathematics only.

FrodoKEM sk = s || seedA || b || S^T || pkh (draft-longa-cfrg-frodokem-03, Sec. 7.1.1). From seedA and S, A*S is computable; the residual
E = B - A*S mod q is small (support [-d, d] of chi). Structured record: header || s || seedA || code(S^T, E); b and pkh are recomputed.

chi: Sample(r) = (-1)^{r0} * #{i < d : t > T(i)}, t = 15-bit magnitude part of a 16-bit word, so with T(-1) = -1:
  P(0) = (T(0) + 1) / 2^15,  P(+-k) = (T(k) - T(k-1)) / 2^16 (1 <= k <= d).  All probabilities are multiples of 2^-16.
Table values: draft-longa-cfrg-frodokem-03, Table 5 (obtained through a summarised fetch; they agree with the values of the FrodoKEM
reference implementation as remembered - must be confirmed against the official KAT in E9 stage 0 before any claim).
"""
import json
import math
from fractions import Fraction
from pathlib import Path

SETS = {  # name: (n, nbar, D = log2 q, lensec bits, sk bytes, T table)
    "FrodoKEM-640": (640, 8, 15, 128, 19888, [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767]),
    "FrodoKEM-976": (976, 8, 16, 192, 31296, [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767]),
    "FrodoKEM-1344": (1344, 8, 16, 256, 43088, [9142, 23462, 30338, 32361, 32725, 32765, 32767]),
}


def chi(T):
    d = len(T) - 1
    p = {0: Fraction(T[0] + 1, 1 << 15)}
    for k in range(1, d + 1):
        p[k] = p[-k] = Fraction(T[k] - T[k - 1], 1 << 16)
    assert sum(p.values()) == 1
    return d, p


def radix_block(base):
    b = 1
    while base ** (b + 1) < (1 << 64):
        b += 1
    return b, math.ceil(b * math.log2(base) - 1e-12)   # digits per 64-bit block, bits per block


def Phi(z):
    return 0.5 * math.erfc(-z / math.sqrt(2))


def main():
    out = {}
    for name, (n, nbar, D, lensec, sk, T) in SETS.items():
        d, p = chi(T)
        N = 2 * n * nbar                                  # S^T and E entries
        H = -sum(float(v) * math.log2(float(v)) for v in p.values())
        V = sum(float(v) * (-math.log2(float(v)) - H) ** 2 for v in p.values())
        base = 2 * d + 1
        hdr = 1 + lensec // 8 + 16                        # header || s || seedA
        b0 = math.ceil(N * math.ceil(math.log2(base)) / 8)
        bd, bits = radix_block(base)
        nb, rem = divmod(N, bd)
        b1 = math.ceil((nb * bits + (math.ceil(rem * math.log2(base)) if rem else 0)) / 8)
        joint = math.ceil(N * math.log2(base) / 8)
        ent = N * H / 8
        sd = math.sqrt(N * V) / 8
        # R-PAD m = 2 (Gaussian approximation; the fallback is the blocked radix code F-B1): optimal threshold z
        best = min(((ent + 4 + z * sd) * Phi(z) + b1 * (1 - Phi(z)), z) for z in [i / 100 for i in range(0, 600)])
        out[name] = {
            "n": n, "nbar": nbar, "entries_S_plus_E": N, "chi_support": [-d, d], "chi_probabilities_x2^16": {k: int(v * 65536) for k, v in sorted(p.items())},
            "H_bits_per_entry": H, "V": V, "standard_sk_bytes": sk,
            "F_B0_fixed_width_record": hdr + b0, "F_B1_blocked_radix_record": hdr + b1, "blocked_radix_digits_per_64bit_word": [bd, bits],
            "joint_radix_record": hdr + joint, "entropy_record_bytes": hdr + ent, "sqrt_NV_bytes": sd,
            "RPAD_m2_gaussian_estimate_record": round(hdr + best[0], 1), "RPAD_m2_threshold_z": best[1],
            "reduction_vs_standard_F_B1": 1 - (hdr + b1) / sk, "reduction_vs_standard_entropy": 1 - (hdr + ent) / sk,
            "note": "record = 1 header byte || s (lensec/8) || seedA (16) || code of S^T and E; b and pkh recomputed",
        }
        print(name, json.dumps({k: out[name][k] for k in ("H_bits_per_entry", "standard_sk_bytes", "F_B0_fixed_width_record", "F_B1_blocked_radix_record",
                                                         "joint_radix_record", "entropy_record_bytes", "RPAD_m2_gaussian_estimate_record")}))
    Path(__file__).with_suffix(".json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
