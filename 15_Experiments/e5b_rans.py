"""E5b: architecture B2 = residual transform + static rANS with the EXACT dyadic CBD table, capped to a fixed length.

Cap: the rANS output (32-bit state, byte renormalisation, lower bound 2^23) satisfies bits <= I(x) + 31 + eps, where
I(x) = -log2 P(x) and eps < 0.01 for N <= 2048 (per-step relative error <= M / 2^23). We choose the self-information threshold
T(lambda) with P[I(x) > T] <= 2^-lambda: exactly from the CBD_2 type classes (eta = 2), or the rigorous Chernoff bound (eta = 3).
B2 size = 65 + ceil((T + 32) / 8) bytes; keys whose rANS output exceeds the cap would be escaped.
Also reported: the UNCAPPED (variable-length) exact-model rANS size, i.e. the best variable-length coder after the transform.
Usage: <venv python> -I e5b_rans.py <workspace_root> <keys_per_set>
"""
import hashlib
import json
import math
import statistics
import sys
import time
from fractions import Fraction
from pathlib import Path

ROOT = Path(sys.argv[1])
NK = int(sys.argv[2])
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
sys.path.insert(0, str(ROOT / "05_Mathematical_Adaptation"))
from rrc import fips203, rrc_kem  # noqa: E402
from exact_bounds import cbd_probs, chernoff_upper_L  # noqa: E402

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)
LOW = 1 << 23


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def table(eta):
    M = 1 << (2 * eta)
    freqs = [math.comb(2 * eta, eta + (eta - d)) for d in range(2 * eta + 1)]  # digit d <-> x = eta - d
    cum = [sum(freqs[:i]) for i in range(len(freqs))]
    slot = [d for d in range(len(freqs)) for _ in range(freqs[d])]
    return M, freqs, cum, slot


def rans_encode(digits, eta):
    M, f, c, _ = table(eta)
    sbits = 2 * eta
    x, out = LOW, bytearray()
    for d in reversed(digits):
        xmax = ((LOW >> sbits) << 8) * f[d]
        while x >= xmax:
            out.append(x & 0xFF)
            x >>= 8
        x = ((x // f[d]) << sbits) + (x % f[d]) + c[d]
    return x.to_bytes(4, "little") + bytes(reversed(out))


def rans_decode(data, n, eta):
    M, f, c, slot = table(eta)
    sbits = 2 * eta
    x = int.from_bytes(data[:4], "little")
    pos, out = 4, []
    for _ in range(n):
        s = slot[x & (M - 1)]
        out.append(s)
        x = f[s] * (x >> sbits) + (x & (M - 1)) - c[s]
        while x < LOW:
            if pos >= len(data):
                return None, pos
            x = (x << 8) | data[pos]
            pos += 1
    return (out if x == LOW else None), pos


def threshold_eta2(N, lam):
    """Smallest class self-information T with P[I > T] <= 2^-lam (exact type classes, whole classes)."""
    fact = [1] * (N + 1)
    for i in range(1, N + 1):
        fact[i] = fact[i - 1] * i
    classes = sorted(((2 * b + c * math.log2(6), b, c) for b in range(N + 1) for c in range(N + 1 - b)), reverse=True)
    denom = 16 ** N
    need = denom - denom // (2 ** lam)
    mass = 0
    for _, b, c in classes:
        a = N - b - c
        mass += fact[N] // (fact[a] * fact[b] * fact[c]) * 2 ** (a + b) * 4 ** b * 6 ** c
        if mass >= need:
            return 4 * N - (2 * b + c * math.log2(6))  # self-information of the last included class
    return None


res = {}
for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
    k, eta = fips203.PARAMS[name][0], fips203.PARAMS[name][1]
    N = 512 * k
    T = threshold_eta2(N, 128) if eta == 2 else float(chernoff_upper_L(cbd_probs(3), N, 128))
    cap = math.ceil((T + 32) / 8)
    probs = {d: Fraction(math.comb(2 * eta, 2 * eta - d), 2 ** (2 * eta)) for d in range(2 * eta + 1)}
    lens, info, over_cap, ok, te, td = [], [], 0, 0, [], []
    for i in range(NK):
        sd = key_seed(name, i, 64)
        _, dk = fips203.keygen_internal(sd[:32], sd[32:], name)
        digits = rrc_kem.structure(dk, name)[2]
        a = time.perf_counter()
        code = rans_encode(digits, eta)
        b = time.perf_counter()
        dec, used = rans_decode(code, N, eta)
        c2 = time.perf_counter()
        te.append((b - a) * 1e3)
        td.append((c2 - b) * 1e3)
        ok += dec == digits and used == len(code)
        lens.append(len(code))
        info.append(sum(-math.log2(probs[d]) for d in digits))
        over_cap += len(code) > cap
    slack = [8 * L - I for L, I in zip(lens, info)]
    res[name] = {"T_threshold_bits": round(T, 3), "T_source": "exact type classes" if eta == 2 else "Chernoff upper bound",
                 "cap_bytes": cap, "B2_fixed_size_bytes": 65 + cap, "keys": NK, "roundtrip_ok": ok, "over_cap": over_cap,
                 "uncapped_rans_size_bytes": {"mean": round(65 + statistics.mean(lens), 2), "min": 65 + min(lens), "max": 65 + max(lens)},
                 "bits_minus_selfinfo": {"min": round(min(slack), 2), "max": round(max(slack), 2)},
                 "rans_encode_ms_median": round(statistics.median(te), 3), "rans_decode_ms_median": round(statistics.median(td), 3)}
    print(name, res[name])
out = ROOT / "16_Raw_Results" / "E5"
(out / "e5b_rans.json").write_text(json.dumps(res, indent=1))
