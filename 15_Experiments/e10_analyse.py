"""Campaign E10 analysis (pre-registered; rules of 15_Experiments/E10_protocol.md, Sec. 4). Prepared 2026-12-06.

Reads 16_Raw_Results/E10, writes 17_Processed_Results/E10_results.json and E10_summary.md. The SHA-256 of this script and of the protocol
were frozen in frozen_config.json at stage 0; a mismatch makes the verdict INVALID. The dudect statistic is identical to E9.
Usage: <venv python> -I e10_analyse.py
"""
import csv
import hashlib
import json
import math
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "16_Raw_Results" / "E10"
OUT = ROOT / "17_Processed_Results"
PROTOCOL = ROOT / "15_Experiments" / "E10_protocol.md"

T_THRESHOLD = 4.5
CROPS = [None, 50, 60, 70, 80, 90, 95, 99]
CT_MEDIAN_MS = 10.0
BUILDS = ["O2", "O3", "Os"]
CORES = ["P", "E"]
KSETS = ["768", "1024"]
FSETS = ["640", "976", "1344"]


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def welch(a, b):
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return 0.0
    ma, mb = sum(a) / na, sum(b) / nb
    va, vb = statistics.variance(a, ma), statistics.variance(b, mb)
    den = math.sqrt(va / na + vb / nb)
    return (ma - mb) / den if den > 0 else 0.0


def read_meta(lines):
    meta = {}
    for kv in lines[0].lstrip("# ").split():
        if "=" in kv:
            k, v = kv.split("=", 1)
            meta[k] = v
    return meta


def dudect(path):
    if not path.exists():
        return None
    lines = path.read_text().splitlines()
    meta = read_meta(lines)
    cls, tk = [], []
    for r in csv.DictReader(lines[1:]):
        cls.append(int(r["class"]))
        tk.append(int(r["ticks"]))
    srt = sorted(tk)
    res = []
    for c in CROPS:
        thr = srt[min(len(srt) - 1, int(len(srt) * c / 100))] if c else None
        a = [t for t, k in zip(tk, cls) if k == 0 and (thr is None or t <= thr)]
        b = [t for t, k in zip(tk, cls) if k == 1 and (thr is None or t <= thr)]
        res.append({"crop_percentile": c, "n_fixed": len(a), "n_random": len(b), "t": welch(a, b)})
    hz = float(meta.get("tsc_hz", "1"))
    return {"meta": meta, "max_abs_t": max(abs(x["t"]) for x in res), "versions": res,
            "median_us_fixed": statistics.median([t for t, k in zip(tk, cls) if k == 0]) / hz * 1e6,
            "median_us_random": statistics.median([t for t, k in zip(tk, cls) if k == 1]) / hz * 1e6}


def cttime(path):
    if not path.exists():
        return None
    lines = path.read_text().splitlines()
    meta = read_meta(lines)
    hz = float(meta["tsc_hz"])
    per = {}
    for r in csv.DictReader(lines[1:]):
        if r["rep"] == "0":
            continue
        d = per.setdefault(r["idx"], {k: [] for k in ("ref_dec", "ct_dec", "ct_full_dec", "ref_enc", "ct_enc")})
        for k in d:
            d[k].append(int(r[k]))
    out = {"failures": int(meta["failures"]), "tsc_hz": hz, "keys": len(per)}
    for k in ("ref_dec", "ct_dec", "ct_full_dec", "ref_enc", "ct_enc"):
        med = sorted(statistics.median(v[k]) / hz * 1e3 for v in per.values())
        out[k] = {"median_ms": statistics.median(med), "p99_ms": med[min(len(med) - 1, int(0.99 * len(med)))], "max_ms": med[-1]}
    return out


def ftime(path):
    if not path.exists():
        return None
    lines = path.read_text().splitlines()
    meta = read_meta(lines)
    hz = float(meta["tsc_hz"])
    fails = [int(l.split("=")[1]) for l in lines if l.startswith("# failures=")]
    per = {}
    for r in csv.DictReader([l for l in lines[1:] if not l.startswith("#")]):
        if r["rep"] == "0":
            continue
        d = per.setdefault(r["codec"], {}).setdefault(r["idx"], {"enc": [], "dec": []})
        d["enc"].append(int(r["enc_ticks"]))
        d["dec"].append(int(r["dec_ticks"]))
    out = {"failures": fails[0] if fails else None}
    for c, keys in per.items():
        out[c] = {op: statistics.median(sorted(statistics.median(v[op]) for v in keys.values())) / hz * 1e3 for op in ("enc", "dec")}
    return out


def main():
    OUT.mkdir(exist_ok=True)
    frozen = json.loads((RAW / "frozen_config.json").read_text(encoding="utf-8"))
    gate = json.loads((RAW / "gate.json").read_text(encoding="utf-8"))
    integrity = {"frozen_config_sha256_ok": (RAW / "frozen_config.sha256").read_text().split()[0] == sha256_file(RAW / "frozen_config.json"),
                 "protocol_unchanged": frozen["protocol_sha256"] == sha256_file(PROTOCOL),
                 "analysis_unchanged": frozen["analysis_sha256"] == sha256_file(Path(__file__))}
    res = {"integrity": integrity, "gate_passed": gate.get("passed", False), "cpus": frozen["cpus"], "configs": {}}
    leaks, weak, costfail = [], [], []
    for b in BUILDS:
        for c in CORES:
            cfg = {"cttime": {t: cttime(RAW / f"cttime_{b}_{c}_{t}.csv") for t in KSETS},
                   "dudect": {t: {i: dudect(RAW / f"dudect_{b}_{c}_{t}_{i}.csv") for i in ("ct", "ref", "rpad")} for t in KSETS}}
            ct_t = [(cfg["dudect"][t]["ct"] or {"max_abs_t": 99})["max_abs_t"] for t in KSETS]   # missing file counts as failure, as in E9
            ref_t = [(cfg["dudect"][t]["ref"] or {"max_abs_t": 0})["max_abs_t"] for t in KSETS]
            tm = cfg["cttime"]["768"]
            cfg["LEAK"] = any(x >= T_THRESHOLD for x in ct_t)
            cfg["POWER"] = any(x >= T_THRESHOLD for x in ref_t)
            cfg["COST"] = bool(tm) and tm["failures"] == 0 and all((cfg["cttime"][t] or {"failures": 1})["failures"] == 0 for t in KSETS) \
                and tm["ct_full_dec"]["median_ms"] <= CT_MEDIAN_MS
            res["configs"][f"{b}/{c}"] = cfg
            if cfg["LEAK"]:
                leaks.append(f"{b}/{c}")
            if not cfg["POWER"]:
                weak.append(f"{b}/{c}")
            if not cfg["COST"]:
                costfail.append(f"{b}/{c}")
    if not all(integrity.values()):
        verdict = "INVALID (integrity check failed)"
    elif not res["gate_passed"]:
        verdict = "INVALID (gate failed)"
    elif leaks:
        verdict = "P-LEAK (" + ", ".join(leaks) + ")"
    elif weak or costfail:
        verdict = "P-PARTIAL (no power: " + (", ".join(weak) or "-") + "; cost: " + (", ".join(costfail) or "-") + ")"
    else:
        verdict = "P-SUCCESS"
    res["verdict"] = verdict
    res["frodokem_E"] = {t: ftime(RAW / f"ftime_E_{t}.csv") for t in FSETS}
    ratios = {}
    for b in BUILDS:
        for t in KSETS:
            p, e = res["configs"][f"{b}/P"]["cttime"][t], res["configs"][f"{b}/E"]["cttime"][t]
            if p and e:
                ratios[f"{b}/{t}"] = e["ct_full_dec"]["median_ms"] / p["ct_full_dec"]["median_ms"]
    res["E_over_P_ct_full_dec"] = ratios
    (OUT / "E10_results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")

    md = ["# E10 results (generated by e10_analyse.py; pre-registered rules of E10_protocol.md)", "",
          f"**Verdict: {verdict}**", "", f"Integrity: {integrity}; gate passed: {res['gate_passed']}; CPUs: {res['cpus']}", "",
          "| build / core | set | CT max \\|t\\| | ref max \\|t\\| | R-PAD max \\|t\\| | CT full decode median ms (p99) | ref decode median ms | failures |",
          "|---|---|---|---|---|---|---|---|"]
    for key, cfg in res["configs"].items():
        for t in KSETS:
            d, tm = cfg["dudect"][t], cfg["cttime"][t]
            f = lambda x: f"{x['max_abs_t']:.2f}" if x else "-"  # noqa: E731
            md.append(f"| {key} | {t} | {f(d['ct'])} | {f(d['ref'])} | {f(d['rpad'])} | "
                      + (f"{tm['ct_full_dec']['median_ms']:.3f} ({tm['ct_full_dec']['p99_ms']:.3f}) | {tm['ref_dec']['median_ms']:.3f} | {tm['failures']} |" if tm else "- | - | - |"))
    md += ["", "E-core / P-core cost ratio (CT full decode median): " + ", ".join(f"{k} {v:.2f}" for k, v in ratios.items()), "",
           "FrodoKEM on the E-core (median ms enc / dec): " + json.dumps(res["frodokem_E"]), ""]
    (OUT / "E10_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(verdict)


if __name__ == "__main__":
    main()
