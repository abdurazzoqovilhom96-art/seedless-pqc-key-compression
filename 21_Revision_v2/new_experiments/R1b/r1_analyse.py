"""R1 analysis: Welch t on raw data and seven percentile crops, exactly as e9_analyse.py / e10_analyse.py (functions copied),
plus trace-count sensitivity (first 25 %, 50 %, 100 % of the measurements). Usage: python -I r1_analyse.py <dir> <out.json>"""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

T_THRESHOLD = 4.5
CROPS = [None, 50, 60, 70, 80, 90, 95, 99]


def welch(a, b):
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return 0.0
    ma, mb = sum(a) / na, sum(b) / nb
    va, vb = statistics.variance(a, ma), statistics.variance(b, mb)
    den = math.sqrt(va / na + vb / nb)
    return (ma - mb) / den if den > 0 else 0.0


def crops(cls, tk):
    srt = sorted(tk)
    res = []
    for c in CROPS:
        thr = srt[min(len(srt) - 1, int(len(srt) * c / 100))] if c else None
        a = [t for t, k in zip(tk, cls) if k == 0 and (thr is None or t <= thr)]
        b = [t for t, k in zip(tk, cls) if k == 1 and (thr is None or t <= thr)]
        res.append({"crop_percentile": c, "n_fixed": len(a), "n_random": len(b), "t": welch(a, b)})
    return res


D, OUT = Path(sys.argv[1]), Path(sys.argv[2])
summary = {}
for f in sorted(D.glob("r1_*.csv")):
    lines = f.read_text().splitlines()
    meta = dict(kv.split("=", 1) for kv in lines[0].lstrip("# ").split() if "=" in kv)
    cls, tk = [], []
    for r in csv.DictReader(lines[1:]):
        cls.append(int(r["class"])); tk.append(int(r["ticks"]))
    hz = float(meta["tsc_hz"])
    full = crops(cls, tk)
    sens = {}
    for frac in (0.25, 0.5, 1.0):
        n = int(len(tk) * frac)
        sens[str(frac)] = max(abs(x["t"]) for x in crops(cls[:n], tk[:n]))
    summary[f.stem] = {"meta": meta, "max_abs_t": max(abs(x["t"]) for x in full), "flag": max(abs(x["t"]) for x in full) >= T_THRESHOLD,
                       "crops": full, "max_abs_t_by_fraction": sens,
                       "median_us_fixed": statistics.median([t for t, k in zip(tk, cls) if k == 0]) / hz * 1e6,
                       "median_us_random": statistics.median([t for t, k in zip(tk, cls) if k == 1]) / hz * 1e6}
OUT.write_text(json.dumps(summary, indent=1))
for k, v in summary.items():
    print(f"{k}: n={v['meta']['n']} max|t|={v['max_abs_t']:.2f} flag={v['flag']} by-fraction={ {a: round(b, 2) for a, b in v['max_abs_t_by_fraction'].items()} } "
          f"median fixed/random us={v['median_us_fixed']:.1f}/{v['median_us_random']:.1f} unexpected={v['meta'].get('unexpected_results')}")
