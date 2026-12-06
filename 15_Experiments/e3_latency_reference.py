"""E3 (preliminary, Python reference implementation): latency of KeyGen_internal vs RRC encode/decode in the SAME code base.

This tests H3 at the level of the transparent reference implementation only. Absolute times are interpreter-bound and
must not be compared with optimised C libraries. Single process, pinned to one logical CPU, after warm-up.
Usage: <venv python> -I e3_latency_reference.py <workspace_root> <keys_per_set> <repeats> <cpu_index>
"""
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1])
NK, REP, CPU = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
from rrc import fips203, fips204, rrc_kem, rrc_dsa  # noqa: E402

try:  # pin to one logical processor (Windows)
    import ctypes
    ctypes.windll.kernel32.SetThreadAffinityMask(ctypes.windll.kernel32.GetCurrentThread(), 1 << CPU)
    PINNED = True
except Exception:  # noqa: BLE001
    PINNED = False

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def timeit(f):
    t = time.perf_counter_ns()
    f()
    return time.perf_counter_ns() - t


def q(v, p):
    s = sorted(v)
    return s[min(len(s) - 1, int(p * len(s)))]


def summ(v):
    return {"median_us": round(statistics.median(v) / 1000, 1), "p25_us": round(q(v, 0.25) / 1000, 1),
            "p75_us": round(q(v, 0.75) / 1000, 1), "p99_us": round(q(v, 0.99) / 1000, 1), "n": len(v)}


res = {"platform": platform.platform(), "python": sys.version.split()[0], "processor": platform.processor(),
       "pinned_cpu": CPU if PINNED else None, "keys_per_set": NK, "repeats": REP, "sets": {}}
for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
    kem = name.startswith("ML-KEM")
    T = {"keygen": [], "encode_B1": [], "decode_B1": []}
    if kem:
        T.update({"encode_A_ek": [], "decode_A_ek": []})
    for i in range(NK):
        if kem:
            sd = key_seed(name, i, 64)
            kg = lambda: fips203.keygen_internal(sd[:32], sd[32:], name)  # noqa: E731
            ek, dk = kg()
            enc, dec, key = (lambda: rrc_kem.encode_dk(dk, name)), None, dk
            c = rrc_kem.encode_dk(dk, name)
            dec = lambda: rrc_kem.decode_dk(c, name)  # noqa: E731
            ce = rrc_kem.encode_ek(ek, name)
        else:
            sd = key_seed(name, i, 32)
            kg = lambda: fips204.keygen_internal(sd, name)  # noqa: E731
            pk, sk = kg()
            enc = lambda: rrc_dsa.encode_sk(sk, name)  # noqa: E731
            c = rrc_dsa.encode_sk(sk, name)
            dec = lambda: rrc_dsa.decode_sk(c, name)  # noqa: E731
        for r in range(REP + 1):  # first repetition = warm-up, discarded
            a, b, d = timeit(kg), timeit(enc), timeit(dec)
            if kem:
                e1 = timeit(lambda: rrc_kem.encode_ek(ek, name))
                e2 = timeit(lambda: rrc_kem.decode_ek(ce, name))
            if r:
                T["keygen"].append(a)
                T["encode_B1"].append(b)
                T["decode_B1"].append(d)
                if kem:
                    T["encode_A_ek"].append(e1)
                    T["decode_A_ek"].append(e2)
    res["sets"][name] = {k: summ(v) for k, v in T.items()}
    paired = [d / k for d, k in zip(T["decode_B1"], T["keygen"])]
    res["sets"][name]["decode_over_keygen_ratio_median"] = round(statistics.median(paired), 3)
    print(name, json.dumps(res["sets"][name]))
out = ROOT / "16_Raw_Results" / "E3"
out.mkdir(parents=True, exist_ok=True)
(out / "e3_latency_reference_python.json").write_text(json.dumps(res, indent=1))
