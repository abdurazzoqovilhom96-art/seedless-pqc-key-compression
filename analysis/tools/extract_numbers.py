"""Extract every number quoted in the manuscript from the processed result files (no hand-typed results).

Writes ../build/numbers.json (raw values + source) and ../build/numbers.tex (LaTeX macros \\val{key}).
Usage: <venv python> -I extract_numbers.py
"""
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parents[1] / "build"
OUT.mkdir(exist_ok=True)


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8-sig"))


E2 = load("16_Raw_Results/E2/e2_baselines.json")
E5 = load("16_Raw_Results/E5/e5b_rans.json")
E8 = load("17_Processed_Results/E8_results.json")
E9 = load("17_Processed_Results/E9_results.json")
E10 = load("17_Processed_Results/E10_results.json")
T6 = load("05_Mathematical_Adaptation/t6_rate_leakage.json")

vals = {}


def put(key, value, fmt, source):
    vals[key] = {"value": value, "text": fmt.format(value) if not isinstance(fmt, str) or "{" in fmt else fmt, "source": source}


def group(s):
    """same style as the hand-typed numbers of the text: no separator up to 4 integer digits, thin spaces from 5 digits on"""
    neg = s.startswith("-")
    s = s.lstrip("-")
    ip, _, fp = s.partition(".")
    if len(ip) >= 5:
        parts = []
        while ip:
            parts.insert(0, ip[-3:])
            ip = ip[:-3]
        ip = "\\,".join(parts)
    return ("\\ensuremath{-}" if neg else "") + ip + ("." + fp if fp else "")


def f(key, value, nd, source):
    vals[key] = {"value": value, "text": group(f"{value:.{nd}f}"), "source": source}


def i(key, value, source):
    vals[key] = {"value": value, "text": group(f"{int(value)}"), "source": source}


# exact CBD(eta=2) entropy per coefficient
P = [1 / 16, 4 / 16, 6 / 16, 4 / 16, 1 / 16]
H_CBD2 = -sum(p * math.log2(p) for p in P)
f("cbd.H", H_CBD2, 4, "exact: CBD eta=2 distribution")
f("cbd.V", T6["V_cbd2"], 4, "t6_rate_leakage.json V_cbd2")

MLKEM = {"768": ("ML-KEM-768", 1536, 2400), "1024": ("ML-KEM-1024", 2048, 3168)}
for t, (name, N, std) in MLKEM.items():
    s = E8["sets"][name]
    c = s["codecs"]
    src = f"E8_results.json sets/{name}"
    i(f"k{t}.std", std, "FIPS 203 Table 3")
    i(f"k{t}.N", N, "2 k 256 coefficients of (s, e)")
    i(f"k{t}.keys", s["keys"], src)
    ent = N * H_CBD2 / 8 + 65          # 1 header byte + rho (32) + z (32)
    f(f"k{t}.entropy", ent, 1, "exact entropy of (s, e) + 65-byte header/rho/z (E8 protocol Sec. 1)")
    b4 = c["B4_m2"]
    f(f"k{t}.b4.mean", b4["mean"], 2, src + "/codecs/B4_m2")
    f(f"k{t}.b4.cilo", b4["ci95"][0], 2, src)
    f(f"k{t}.b4.cihi", b4["ci95"][1], 2, src)
    i(f"k{t}.b4.Lshort", b4["record_lengths"][0], src)
    i(f"k{t}.b4.Llong", b4["record_lengths"][1], src)
    i(f"k{t}.b4.nlong", b4["class_counts"][1], src)
    f(f"k{t}.b4.plong.model", b4["model_class_probabilities"]["exact"][1], 4, src)
    f(f"k{t}.b4.plong.obs", b4["class_counts"][1] / b4["n"], 4, src)
    i(f"k{t}.b4.fail", b4["reconstruction_failures"], src)
    f(f"k{t}.b4.red", 100 * (1 - b4["mean"] / std), 1, "derived: 1 - mean/std")
    f(f"k{t}.b4.ratio", std / b4["mean"], 2, "derived: std/mean")
    f(f"k{t}.b4.excess", 100 * (b4["mean"] / ent - 1), 2, "derived: mean/entropy - 1")
    f(f"k{t}.b4.excessB", b4["mean"] - ent, 2, "derived: mean - entropy")
    for cod in ("RPAD_m2", "B4_m4", "RPAD_m4", "RPAD_m3", "B3R", "B1"):
        f(f"k{t}.{cod.replace('_', '')}.mean", c[cod]["mean"], 2, src + "/codecs/" + cod)
    pr = s["pairs"]
    for pk in ("own_m2", "same_B4lengths_m2", "interpretive_B4m2_vs_RPADm3", "own_m4"):
        d = pr[pk]
        f(f"k{t}.d.{pk.replace('_', '')}", d["mean"], 2, src + "/pairs/" + pk)
        f(f"k{t}.d.{pk.replace('_', '')}.lo", d["ci95"][0], 2, src)
        f(f"k{t}.d.{pk.replace('_', '')}.hi", d["ci95"][1], 2, src)
    tm = s["timing"]["codecs"]
    for cod in ("B4_m2", "RPAD_m2", "B1"):
        f(f"k{t}.time.{cod.replace('_', '')}", tm[cod]["full"]["median_us"] / 1000 if "median_us" in tm[cod]["full"] else tm[cod]["full"]["median"] / 1000, 3, src + "/timing")
    # generic compressors (E2, 1000 keys), best = max saving among non-transform methods
    meth = E2["results"][name]["priv"]["methods"]
    generic = {k: v for k, v in meth.items() if not k.startswith(("transform", "RRC"))}
    best = min(generic.items(), key=lambda kv: kv[1]["mean"])
    put(f"k{t}.generic.name", best[0], best[0], "e2_baselines.json")
    i(f"k{t}.generic.mean", best[1]["mean"], "e2_baselines.json")
    f(f"k{t}.generic.saving", best[1]["savings_percent_mean"], 2, "e2_baselines.json")
    f(f"k{t}.trbrotli.mean", meth["transform+digits-per-byte+brotli-11"]["mean"], 1, "e2_baselines.json")
    f(f"k{t}.rans.mean", E5[name]["uncapped_rans_size_bytes"]["mean"], 1, "e5b_rans.json")
    # length-class entropy of the EVALUATED (tuned) B4 code, from its exact class probabilities in E8.
    # (t6_rate_leakage.json class_leakage uses the model-optimal lengths; for ML-KEM-1024 the tuned body length differs by 1 byte.)
    p2 = b4["model_class_probabilities"]["exact"][1]
    hj = -p2 * math.log2(p2) - (1 - p2) * math.log2(1 - p2)
    f(f"k{t}.HJ", hj, 4, "E8_results.json exact class probabilities of the evaluated B4_m2 code")
    excess_bits = (b4["mean"] - ent) * 8
    f(f"k{t}.t6.product", excess_bits / math.sqrt(N * T6["V_cbd2"]) * 2 ** hj, 2, "derived: (mean - entropy) 2^H(J) / sqrt(N V)")
    f(f"k{t}.t6.excessbits", excess_bits, 1, "derived")
    # E9 constant-time
    cc = E9["C"][t]
    for op in ("ref_dec", "ct_dec", "ct_full_dec", "ct_enc"):
        f(f"k{t}.e9.{op.replace('_', '')}", cc["cttime"][op]["median_ms"], 3, f"E9_results.json C/{t}/cttime")
        f(f"k{t}.e9.{op.replace('_', '')}.p99", cc["cttime"][op]["p99_ms"], 3, f"E9_results.json C/{t}/cttime")
    for im in ("ct", "ref", "rpad"):
        f(f"k{t}.e9.t.{im}", cc["dudect"][im]["max_abs_t"], 2, f"E9_results.json C/{t}/dudect/{im}")
        i(f"k{t}.e9.n.{im}", int(cc["dudect"][im]["meta"]["n"]), "E9 dudect meta")
    i(f"k{t}.e9.bodylen", int(cc["dudect"]["ct"]["meta"]["body_len"]), "E9 dudect meta")

for t in ("768", "1024"):
    i(f"k{t}.B1.int", round(vals[f"k{t}.B1.mean"]["value"]), "E8 B1 fixed length")
f("k768.d.own.abs", abs(vals["k768.d.ownm2"]["value"]), 2, "derived")
f("k768.b4.vsB1", vals["k768.B1.mean"]["value"] - vals["k768.b4.mean"]["value"], 1, "derived")
for t in ("768", "1024"):
    i(f"k{t}.B3R.int", round(vals[f"k{t}.B3R.mean"]["value"]), "E8 B3R (optimal fixed length)")
f("tsc.ghz", E8["sets"]["ML-KEM-768"]["timing"]["tsc_hz"] / 1e9, 3, "E8_results.json timing tsc_hz")

# normalized excess D = (E L - nH)/sqrt(nV) of the evaluated B4 codes (rate-leakage plane)
for t, N in (("768", 1536), ("1024", 2048)):
    f(f"k{t}.D", vals[f"k{t}.t6.excessbits"]["value"] / math.sqrt(N * T6["V_cbd2"]), 2, "derived")

# fixed-length B1 code for ML-DSA (E2, 1000 keys) and ML-KEM-512
for name, tag in (("ML-DSA-44", "d44"), ("ML-DSA-65", "d65"), ("ML-DSA-87", "d87"), ("ML-KEM-512", "k512")):
    meth = E2["results"][name]["priv"]["methods"]
    i(f"{tag}.std", E2["results"][name]["priv"]["standard_bytes"], "e2_baselines.json")
    i(f"{tag}.B1", meth["RRC-B1"]["mean"], "e2_baselines.json")
    generic = {k: v for k, v in meth.items() if not k.startswith(("transform", "RRC"))}
    best = max(generic.values(), key=lambda v: v["savings_percent_mean"])
    f(f"{tag}.generic.saving", best["savings_percent_mean"], 2, "e2_baselines.json")
    f(f"{tag}.B1.red", 100 * (1 - meth["RRC-B1"]["mean"] / E2["results"][name]["priv"]["standard_bytes"]), 1, "derived")

f("k.HJ.min", min(vals["k768.HJ"]["value"], vals["k1024.HJ"]["value"]), 4, "derived")
f("k.HJ.max", max(vals["k768.HJ"]["value"], vals["k1024.HJ"]["value"]), 4, "derived")
f("t6.const", T6["constants"]["lower_bound"], 4, "t6_rate_leakage.json constants")
f("t6.uniform", T6["constants"]["uniform_high_resolution"], 4, "t6_rate_leakage.json constants")

# E9 gate
for t in ("768", "1024"):
    summ = E9["gate"][f"ctcheck_{t}"]["summary"]
    i(f"k{t}.ctcheck", int(summ.split(":")[1].split()[0]), "E9 gate")

# FrodoKEM
for t in ("640", "976", "1344"):
    F = E9["F"][t]
    src = f"E9_results.json F/{t}"
    r = F["codecs"]["F_RPAD_m2"]
    i(f"f{t}.std", F["standard_sk"], src)
    i(f"f{t}.keys", F["keys"], src)
    f(f"f{t}.entropy", F["entropy_record"], 1, src)
    f(f"f{t}.rpad.mean", r["mean"], 2, src)
    f(f"f{t}.rpad.cilo", r["ci95"][0], 2, src)
    f(f"f{t}.rpad.cihi", r["ci95"][1], 2, src)
    i(f"f{t}.rpad.min", r["min"], src)
    i(f"f{t}.rpad.max", r["max"], src)
    i(f"f{t}.rpad.nlong", r["class_counts"]["1"], src)
    i(f"f{t}.rpad.fail", r["reconstruction_failures"], src)
    f(f"f{t}.rpad.red", 100 * r["reduction_vs_standard"], 2, src)
    f(f"f{t}.rpad.ratio", F["standard_sk"] / r["mean"], 2, "derived")
    f(f"f{t}.rpad.excess", 100 * r["excess_over_entropy_record"], 2, src)
    f(f"f{t}.rans.mean", F["codecs"]["F_RANS"]["mean"], 2, src)
    f(f"f{t}.rans.excess", 100 * F["codecs"]["F_RANS"]["excess_over_entropy_record"], 2, src)
    i(f"f{t}.b1.size", int(F["codecs"]["F_B1"]["mean"]), src)
    i(f"f{t}.b0.size", int(F["codecs"]["F_B0"]["mean"]), src)
    f(f"f{t}.generic.mean", F["generic"]["best_generic_mean"], 0, src + "/generic")
    i(f"f{t}.generic.wins", F["generic"]["F_RPAD_m2_shorter_than_best_generic"], src)
    i(f"f{t}.generic.keys", F["generic"]["keys"], src)
    i(f"f{t}.header", F["frozen"]["header_bytes"], src)
    i(f"f{t}.l1", F["frozen"]["l1"], src)
    f(f"f{t}.time.enc", F["timing_ms"]["F_RPAD_m2"]["enc"], 2, src + "/timing_ms")
    f(f"f{t}.time.dec", F["timing_ms"]["F_RPAD_m2"]["dec"], 2, src + "/timing_ms")
    f(f"f{t}.chiS.p", F["chi_goodness_of_fit"]["S"]["p_value"], 3, src)
    f(f"f{t}.chiE.p", F["chi_goodness_of_fit"]["E"]["p_value"], 3, src)
    f(f"f{t}.HJ", T6["class_leakage"][f"F_RPAD_m2_FrodoKEM-{t}"]["H_J_bits_plugin"], 3, "t6_rate_leakage.json")

# E10
ct_t, ref_t, rp_t, full768, full1024, ratios = [], [], [], [], [], []
for key, cfg in E10["configs"].items():
    b, core = key.split("/")
    for t in ("768", "1024"):
        d = cfg["dudect"][t]
        ct_t.append(d["ct"]["max_abs_t"])
        ref_t.append(d["ref"]["max_abs_t"])
        if d.get("rpad"):
            rp_t.append(d["rpad"]["max_abs_t"])
        f(f"e10.{b}{core}.{t}.ct", d["ct"]["max_abs_t"], 2, f"E10_results.json configs/{key}")
        f(f"e10.{b}{core}.{t}.ref", d["ref"]["max_abs_t"], 2, f"E10_results.json configs/{key}")
        if d.get("rpad"):
            f(f"e10.{b}{core}.{t}.rpad", d["rpad"]["max_abs_t"], 2, f"E10_results.json configs/{key}")
        tm = cfg["cttime"][t]
        f(f"e10.{b}{core}.{t}.full", tm["ct_full_dec"]["median_ms"], 3, f"E10_results.json configs/{key}")
        f(f"e10.{b}{core}.{t}.fullp99", tm["ct_full_dec"]["p99_ms"], 3, f"E10_results.json configs/{key}")
        f(f"e10.{b}{core}.{t}.refdec", tm["ref_dec"]["median_ms"], 3, f"E10_results.json configs/{key}")
        (full768 if t == "768" else full1024).append(tm["ct_full_dec"]["median_ms"])
put("e10.verdict", E10["verdict"], E10["verdict"], "E10_results.json")
f("e10.ct.max", max(ct_t), 2, "E10 derived")
f("e10.ct.min", min(ct_t), 2, "E10 derived")
f("e10.ref.min", min(ref_t), 2, "E10 derived")
f("e10.ref.max", max(ref_t), 2, "E10 derived")
f("e10.rpad.min", min(rp_t), 2, "E10 derived")
f("e10.rpad.max", max(rp_t), 2, "E10 derived")
f("e10.full768.min", min(full768), 2, "E10 derived")
f("e10.full768.max", max(full768), 2, "E10 derived")
f("e10.full1024.min", min(full1024), 2, "E10 derived")
f("e10.full1024.max", max(full1024), 2, "E10 derived")
rv = list(E10["E_over_P_ct_full_dec"].values())
f("e10.ratio.min", min(rv), 2, "E10 derived")
f("e10.ratio.max", max(rv), 2, "E10 derived")
i("e10.configs", len(ct_t), "E10 derived")
put("e10.cpuP", E10["cpus"]["P"], "{}", "E10_results.json cpus")
put("e10.cpuE", E10["cpus"]["E"], "{}", "E10_results.json cpus")

# E11: end-to-end key store (SQLite), 10 000 keys per set
E11 = load("17_Processed_Results/E11_results.json")
put("e11.verdict", E11["verdict"], E11["verdict"], "E11_results.json")
loads, fails, judged_kem, judged_fr = 0, 0, [], []
for s, vs in E11["results"].items():
    for v, r in vs.items():
        tag = "FRPAD" if v == "F_RPAD_m2" else v
        src = f"E11_results.json results/{s}/{v}"
        loads += r["keys"]
        fails += r["failures"]
        f(f"e11.{s}.{tag}.bpk", r["db_bytes_per_key"], 1, src)
        f(f"e11.{s}.{tag}.rec", r["mean_record_bytes"], 1, src)
        f(f"e11.{s}.{tag}.red", 100 * r["reduction_vs_raw"], 1, src)
        f(f"e11.{s}.{tag}.rd", r["read_decode_ms_median"], 2, src)
        f(f"e11.{s}.{tag}.full", r["full_ms_median"], 2, src)
        i(f"e11.{s}.{tag}.kpm", round(r["keys_per_MiB"]), src)
        i(f"e11.{s}.{tag}.fail", r["failures"], src)
        if v in ("B1", "B4"):
            judged_kem.append(100 * r["reduction_vs_raw"])
        if v == "F_RPAD_m2":
            judged_fr.append(100 * r["reduction_vs_raw"])
    i(f"e11.{s}.keys", vs["raw"]["keys"], "E11_results.json")
i("e11.keys", E11["results"]["768"]["raw"]["keys"], "E11_results.json")
i("e11.loads", loads, "E11 derived: keys x variants")
i("e11.fail", fails, "E11 derived")
i("e11.page", E11["results"]["768"]["raw"]["page_size"], "E11_results.json page_size")
f("e11.red.kem.min", min(judged_kem), 1, "E11 derived")
f("e11.red.kem.max", max(judged_kem), 1, "E11 derived")
f("e11.red.fr.min", min(judged_fr), 1, "E11 derived")
f("e11.red.fr.max", max(judged_fr), 1, "E11 derived")
f("e11.red.min", min(judged_kem + judged_fr), 1, "E11 derived")
f("e11.red.max", max(judged_kem + judged_fr), 1, "E11 derived")
f("e11.768.b4vsb1", E11["results"]["768"]["B1"]["db_bytes_per_key"] - E11["results"]["768"]["B4"]["db_bytes_per_key"], 1, "E11 derived")
for s, std in (("768", 2400), ("1024", 3168)):
    f(f"e11.{s}.B4.recred", 100 * (1 - E11["results"][s]["B4"]["mean_record_bytes"] / std), 1, "E11 derived: record-level reduction")
    f(f"e11.{s}.raw.slack", E11["results"][s]["raw"]["db_bytes_per_key"] - std, 0, "E11 derived: page slack of a raw key")

# global ranges used in abstract / highlights
red = [vals[k]["value"] for k in ("k768.b4.red", "k1024.b4.red", "f640.rpad.red", "f976.rpad.red", "f1344.rpad.red")]
f("all.red.min", min(red), 1, "derived")
f("all.red.max", max(red), 1, "derived")
exc = [vals[k]["value"] for k in ("k768.b4.excess", "k1024.b4.excess", "f640.rpad.excess", "f976.rpad.excess", "f1344.rpad.excess")]
f("all.excess.min", min(exc), 2, "derived")
f("all.excess.max", max(exc), 2, "derived")
i("all.keys", sum(vals[k]["value"] for k in ("k768.keys", "k1024.keys", "f640.keys", "f976.keys", "f1344.keys")), "derived")

(OUT / "numbers.json").write_text(json.dumps(vals, indent=1), encoding="utf-8")
lines = ["% generated by tools/extract_numbers.py -- do not edit by hand",
         "\\makeatletter",
         "\\newcommand{\\val}[1]{\\ifcsname val@#1\\endcsname\\csname val@#1\\endcsname\\else"
         "\\PackageError{numbers}{Undefined value #1}{}\\fi}"]
for k, v in vals.items():
    lines.append("\\expandafter\\def\\csname val@%s\\endcsname{%s}" % (k, v["text"]))
lines.append("\\makeatother")
(OUT / "numbers.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(len(vals), "values written")
