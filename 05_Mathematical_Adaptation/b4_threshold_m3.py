"""Deterministic computation of the practical-significance anchor for E8 (mathematics only, no keys).
delta_min(set) = E[R-PAD, m = 2, own best lengths] - E[R-PAD, m = 3, own best lengths], i.e. the size gain the competitor obtains by
allowing ONE more observable length (log2 3 - 1 = 0.585 extra bits of length leakage). Also reports B4 at m = 3.
Usage: py -I b4_threshold_m3.py <out_dir>
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from b4_exact_design import build, rpad_histograms, rpad_expected, b4_expected, radix_body_bytes  # noqa: E402

res = {}
for N in (1536, 2048):
    cum, mass_cum, info = build(N)
    hist = rpad_histograms(mass_cum, info)
    R = radix_body_bytes(N)
    base = int(N * 2.0306390622 / 8)
    grid = list(range(base - 4, base + 30))
    out = {}
    for pes in (False, True):
        best2 = min((rpad_expected(hist, [l], R, pes)[0], [l]) for l in grid)
        best3 = min((rpad_expected(hist, [l1, l2], R, pes)[0], [l1, l2]) for l1 in grid for l2 in grid if l1 < l2)
        out["pessimistic" if pes else "optimistic"] = {"RPAD_m2": [round(best2[0], 4), best2[1]], "RPAD_m3": [round(best3[0], 4), best3[1]],
                                                     "delta_min_bytes": round(best2[0] - best3[0], 4)}
    b3 = min((b4_expected(cum, mass_cum, [l1, l2], R)[0], [l1, l2]) for l1 in grid for l2 in grid if l1 < l2)
    out["B4_m3"] = [round(b3[0], 4), b3[1]]
    res[str(N)] = out
    print(N, json.dumps(out))
Path(sys.argv[1], "b4_threshold_m3.json").write_text(json.dumps(res, indent=1))
