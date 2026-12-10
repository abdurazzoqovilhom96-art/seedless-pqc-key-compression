"""Optimal three-length whole-type code under the exact type model (revision v2, 2026-12-09; check of review finding SP-09).

Model as in g2_exact.py: (s, e) i.i.d. CBD_2, N = 1536 / 2048 digits, types T(b, c) in decreasing per-vector probability.
A three-length code with body lengths l1 < l2 < R (R = radix body, covers everything) puts the most probable whole types in
class 1 while their count is <= 2^(8 l1), the next whole types in class 2 while their count is <= 2^(8 l2), and the rest in
class 3. Record = 65 + body bytes (as for B4). The script scans l1 and l2 and reports the optimum and the m = 2 optimum.
Runs at idle priority (Windows) so that it does not disturb timing measurements. Usage: python -I g2_m3.py <out.json>
"""
import ctypes
import heapq
import json
import math
import sys

try:
    ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x40)  # IDLE_PRIORITY_CLASS
except Exception:
    pass

SETS = {1536: (370, 400), 2048: (500, 532)}
res = {}
for N, (lo, hi) in SETS.items():
    R = ((5 ** N - 1).bit_length() + 7) // 8
    f = [1] * (N + 1)
    for i in range(1, N + 1):
        f[i] = f[i - 1] * i
    pow6 = [1] * (N + 1)
    for i in range(1, N + 1):
        pow6[i] = pow6[i - 1] * 6
    L6 = math.log2(6)
    types = [(2.0 * b + c * L6, b, c) for b in range(N + 1) for c in range(N + 1 - b)]
    types.sort(reverse=True)
    den = 16 ** N
    l1s = list(range(lo, hi + 1))
    # class-1 thresholds (count <= 2^(8 l1)); when reached, push class-2 thresholds for every l2
    pend1 = [(1 << (8 * l1), l1) for l1 in l1s]
    p1 = 0
    heap = []            # (threshold, l1, l2, mass1)
    b1 = {}              # l1 -> (count1, mass1)
    out = {}             # (l1, l2) -> (mass1, mass2)
    C = 0
    M = 0
    for _, b, c in types:
        a = N - b - c
        cnt = f[N] // (f[a] * f[b] * f[c]) << (a + b)
        pv = pow6[c] << (2 * b)
        while p1 < len(pend1) and C + cnt > pend1[p1][0]:
            cap, l1 = pend1[p1]
            b1[l1] = (C, M)
            for l2 in range(l1 + 1, R):
                heapq.heappush(heap, (C + (1 << (8 * l2)), l1, l2, M))
            p1 += 1
        while heap and C + cnt > heap[0][0]:
            thr, l1, l2, m1 = heapq.heappop(heap)
            out[(l1, l2)] = (m1, M - m1)
        C += cnt
        M += pv * cnt
    assert M == den
    for (thr, l1, l2, m1) in heap:          # class 2 never fills: everything after class 1 fits in class 2
        out[(l1, l2)] = (m1, den - m1)
    best3 = None
    for (l1, l2), (m1, m2) in out.items():
        mean = 65 + (l1 * m1 + l2 * m2 + R * (den - m1 - m2)) / den
        if best3 is None or mean < best3[0]:
            best3 = (mean, l1, l2, m1 / den, m2 / den)
    best2 = None
    for l1, (c1, m1) in b1.items():
        mean = 65 + (l1 * m1 + R * (den - m1)) / den
        if best2 is None or mean < best2[0]:
            best2 = (mean, l1, m1 / den)
    res[str(N)] = {"R": R, "m2_opt": {"mean_record_B": best2[0], "l1": best2[1], "P1": best2[2]},
                   "m3_opt": {"mean_record_B": best3[0], "l1": best3[1], "l2": best3[2], "P1": best3[3], "P2": best3[4]},
                   "m3_gain_B": best2[0] - best3[0], "l1_range_scanned": [lo, hi]}
    print(N, json.dumps(res[str(N)]))
json.dump(res, open(sys.argv[1], "w"), indent=1)
