"""Exact (integer) probabilities of the B4 / B3R classes under the ideal model (mathematics only, no keys).

Motivation (audit 2026-12-05): b4_exact_design.py reports class probabilities as 1 - (floating cumulative mass); for the B3R
radix class this gives 9.04e-13 (N = 1536) and -1.56e-13 (N = 2048), i.e. pure rounding error. Here every class probability is
the exact rational sum_{(b,c) in class} |T(b,c)| 4^b 6^c / 16^N, with the same whole-class greedy fill as rrc/b4.py.
Usage: py -I b4_exact_tail.py <out_dir>
"""
import json
import math
import sys
from pathlib import Path

LOG2_6 = math.log2(6)
CASES = {1536: [[429], [396], [389, 393, 399], [400], [392, 397, 403]],
         2048: [[567], [528], [519, 524, 531], [531], [522, 527, 535]]}


def log2_int(x):
    if x <= 0:
        return float("-inf")
    s = max(0, x.bit_length() - 64)
    return math.log2(x >> s) + s


def main(out):
    res = {}
    for N, cases in CASES.items():
        fact = [1] * (N + 1)
        for i in range(1, N + 1):
            fact[i] = fact[i - 1] * i
        order = sorted(((2.0 * b + c * LOG2_6, b, c) for b in range(N + 1) for c in range(N + 1 - b)), reverse=True)
        p4 = [1] * (N + 1)
        p6 = [1] * (N + 1)
        for i in range(1, N + 1):
            p4[i] = p4[i - 1] * 4
            p6[i] = p6[i - 1] * 6
        total = 16 ** N
        R = ((5 ** N - 1).bit_length() + 7) // 8
        rn = {}
        for Ls in cases:
            idx, nums, sizes = 0, [], []
            for l in Ls:
                cap, filled, num = 1 << (8 * l), 0, 0
                while idx < len(order):
                    _, b, c = order[idx]
                    a = N - b - c
                    cnt = fact[N] // (fact[a] * fact[b] * fact[c]) << (a + b)
                    if filled + cnt > cap:
                        break
                    filled += cnt
                    num += cnt * p4[b] * p6[c]
                    idx += 1
                nums.append(num)
                sizes.append(filled)
            tail = total - sum(nums)
            assert tail >= 0
            probs = [n / total if n else 0.0 for n in nums]
            body = sum(l * n for l, n in zip(Ls, nums)) + R * tail
            rn["_".join(map(str, Ls))] = {
                "compact_body_lengths": Ls, "radix_body_bytes": R,
                "compact_class_probabilities": [float(f"{p:.9f}") for p in probs],
                "radix_class_probability_log2": round(log2_int(tail) - 4 * N, 4),
                "radix_class_probability": f"{2.0 ** (log2_int(tail) - 4 * N):.6e}" if tail else "0",
                "expected_record_bytes_exact": round(65 + body / total, 6),
                "compact_class_sizes_log2": [round(log2_int(s), 4) for s in sizes]}
        res[str(N)] = rn
        print(N, json.dumps(rn))
    Path(out, "b4_exact_tail.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
