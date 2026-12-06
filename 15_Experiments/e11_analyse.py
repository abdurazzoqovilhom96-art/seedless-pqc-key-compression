"""Campaign E11 analysis: applies the pre-registered criteria of E11_protocol.md section 4 to 16_Raw_Results/E11. Prepared 2026-12-06."""
import csv
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "16_Raw_Results" / "E11"
KSETS, FSETS = ["768", "1024"], ["640", "976", "1344"]
JUDGED = {"768": ["B1", "B4"], "1024": ["B1", "B4"], "640": ["F_RPAD_m2"], "976": ["F_RPAD_m2"], "1344": ["F_RPAD_m2"]}
MIN_RED, MAX_B4_MS = 0.70, 10.0


def main():
    if not (RAW / "manifest.json").exists():
        sys.exit("E11 is not complete (no manifest.json).")
    sz = json.loads((RAW / "sizes.json").read_text(encoding="utf-8"))
    res, total_fail = {}, 0
    for s in KSETS + FSETS:
        res[s] = {}
        raw_bpk = sz["sizes"][s]["raw"]["file_bytes"] / sz["sizes"][s]["raw"]["keys"]
        for v, d in sz["sizes"][s].items():
            if v == "ctstore":
                continue
            rows = list(csv.DictReader(open(RAW / f"load_{s}_{v}.csv", encoding="utf-8")))
            fails = sum(1 for r in rows if r["ok"] != "1")
            total_fail += fails
            rd = [int(r["read_decode_ns"]) / 1e6 for r in rows]
            fu = [int(r["full_ns"]) / 1e6 for r in rows]
            bpk = d["file_bytes"] / d["keys"]
            res[s][v] = {"keys": len(rows), "failures": fails, "db_bytes": d["file_bytes"], "db_bytes_per_key": round(bpk, 1),
                         "mean_record_bytes": round(d["record_bytes_total"] / d["keys"], 1), "record_min": d["record_min"],
                         "record_max": d["record_max"], "page_size": d["page_size"],
                         "overhead_per_key": round(bpk - d["record_bytes_total"] / d["keys"], 1),
                         "reduction_vs_raw": round(1 - bpk / raw_bpk, 4), "keys_per_MiB": round(2**20 / bpk, 1),
                         "read_decode_ms_median": round(statistics.median(rd), 4),
                         "read_decode_ms_p99": round(sorted(rd)[int(0.99 * len(rd)) - 1], 4),
                         "full_ms_median": round(statistics.median(fu), 4), "full_ms_p99": round(sorted(fu)[int(0.99 * len(fu)) - 1], 4)}
    c_corr = total_fail == 0
    store = {f"{s}_{v}": res[s][v]["reduction_vs_raw"] for s in JUDGED for v in JUDGED[s]}
    c_store = all(x >= MIN_RED for x in store.values())
    b4ms = res["768"]["B4"]["read_decode_ms_median"]
    c_cost = b4ms <= MAX_B4_MS
    verdict = "A-FAIL" if not c_corr else ("A-SUCCESS" if c_store and c_cost else "A-PARTIAL")
    summary = {"verdict": verdict, "criteria": {"correctness_failures": total_fail, "correctness_pass": c_corr,
                                               "storage_reductions": store, "storage_pass": c_store,
                                               "b4_768_read_decode_ms_median": b4ms, "cost_pass": c_cost},
               "results": res}
    (RAW / "e11_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    lines = [f"# E11 summary: verdict **{verdict}**", "",
             f"- Correctness: {total_fail} failures (required 0) -> {'pass' if c_corr else 'FAIL'}",
             f"- Storage (>= 70% vs raw): " + ", ".join(f"{k} {100 * x:.1f}%" for k, x in store.items()) + f" -> {'pass' if c_store else 'FAIL'}",
             f"- Cost: ML-KEM-768 B4 median read+decode {b4ms:.3f} ms (<= 10 ms) -> {'pass' if c_cost else 'FAIL'}", "",
             "| set | variant | DB B/key | mean record B | overhead B/key | reduction | keys/MiB | read+decode ms (median / p99) | +decaps ms (median / p99) | failures |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for s in KSETS + FSETS:
        for v, r in res[s].items():
            lines.append(f"| {s} | {v} | {r['db_bytes_per_key']} | {r['mean_record_bytes']} | {r['overhead_per_key']} | "
                         f"{100 * r['reduction_vs_raw']:.1f}% | {r['keys_per_MiB']} | {r['read_decode_ms_median']} / {r['read_decode_ms_p99']} | "
                         f"{r['full_ms_median']} / {r['full_ms_p99']} | {r['failures']} |")
    (RAW / "e11_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
