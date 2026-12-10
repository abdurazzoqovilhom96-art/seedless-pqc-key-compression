"""R1c decision rules (see R1c_protocol.md). Usage: python -I r1c_decide.py <R1c_results.json> <out.json> > R1c_decision.txt"""
import json
import sys

PLAN_N = {"key": 100000, "rank0": 100000, "ranktop": 100000, "invalid": 100000, "full": 100000, "radix": 200000}
res = json.load(open(sys.argv[1], encoding="utf-8"))


def get(build, core, s, mode, impl):
    r = res.get(f"r1_{build}_{core}_{s}_{mode}_{impl}")
    if r is None:
        return None, "MISSING"
    m = r["meta"]
    if int(m.get("unexpected_results", "1")) != 0 or int(m["n"]) < PLAN_N[mode]:
        return r, "INVALID"
    return r, "FLAG" if r["flag"] else "NOFLAG"


def decide(ct, ctrl):
    (rc, sc), (rr, sr) = ct, ctrl
    if sc in ("MISSING", "INVALID"):
        return sc
    if sc == "FLAG":
        return "LEAK"
    if sr == "FLAG":
        return "NOT_DETECTED"
    return "UNINFORMATIVE"


rows, out = [], {"class1": {}, "radix": {}}
for b in ("O2", "O3", "Os"):
    for c in ("P", "E"):
        for s in ("768", "1024"):
            ct, ref = get(b, c, s, "key", "ct"), get(b, c, s, "key", "ref")
            d = decide(ct, ref)
            out["class1"][f"key {b} {c} {s}"] = d
            rows.append((f"key {b} {c} {s}", ct, ref, d))
for s in ("768", "1024"):
    ref = get("O2", "P", s, "key", "ref")
    for mode in ("rank0", "ranktop", "invalid", "full"):
        ct = get("O2", "P", s, mode, "ct")
        d = decide(ct, ref)
        out["class1"][f"{mode} O2 P {s}"] = d
        rows.append((f"{mode} O2 P {s}", ct, ref, d))
for s in ("768", "1024"):
    ct, ref = get("O2", "P", s, "radix", "ct"), get("O2", "P", s, "radix", "ref")
    d = decide(ct, ref)
    out["radix"][f"radix O2 P {s}"] = d
    rows.append((f"radix O2 P {s}", ct, ref, d))

c1 = list(out["class1"].values())
if all(v == "NOT_DETECTED" for v in c1):
    out["class1_summary"] = "SUPPORTED"
elif any(v == "LEAK" for v in c1):
    out["class1_summary"] = "LEAK_FOUND: " + ", ".join(k for k, v in out["class1"].items() if v == "LEAK")
else:
    out["class1_summary"] = "PARTIAL: " + ", ".join(k for k, v in out["class1"].items() if v != "NOT_DETECTED")
rv = list(out["radix"].values())
out["radix_summary"] = ("NOT_DETECTED" if all(v == "NOT_DETECTED" for v in rv)
                        else "LEAK_FOUND" if any(v == "LEAK" for v in rv) else "INCONCLUSIVE")


def fmt(x):
    r, st = x
    return st if r is None else f"{r['max_abs_t']:6.2f} {st:6s}"


print("entry | ct max|t| | control max|t| | decision")
for name, ct, ref, d in rows:
    print(f"{name:22s} | {fmt(ct)} | {fmt(ref)} | {d}")
print("class-1 summary:", out["class1_summary"])
print("radix summary:", out["radix_summary"])
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), indent=1)
