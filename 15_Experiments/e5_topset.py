"""E5: architecture B3 (optimal fixed-length top-set code) on real ML-KEM-768/1024 keys.
Checks: no honest key escaped; exact sizes 494 / 632 B; byte-exact round trip; coding cost relative to B1 (Python reference).
Usage: <venv python> -I e5_topset.py <workspace_root> <keys_per_set>
"""
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1])
NK = int(sys.argv[2])
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
from rrc import fips203, rrc_kem  # noqa: E402
from rrc.topset import TopSetCode  # noqa: E402

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)
L = {"ML-KEM-768": 3432, "ML-KEM-1024": 4535}  # exact lambda = 128 values from exact_bounds.json


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


res = {}
for name in ["ML-KEM-768", "ML-KEM-1024"]:
    k = fips203.PARAMS[name][0]
    N = 512 * k
    t0 = time.time()
    code = TopSetCode(N, L[name])
    pre = time.time() - t0
    nbytes = (L[name] + 7) // 8
    st = {"precompute_s": round(pre, 1), "classes_in_table": len(code.offsets), "keys": 0, "escaped": 0, "size_ok": 0,
          "roundtrip_ok": 0, "t_rank_ms": [], "t_unrank_ms": [], "t_B1_radix_pack_ms": [], "t_B1_radix_unpack_ms": []}
    from rrc import radix
    for i in range(NK):
        sd = key_seed(name, i, 64)
        _, dk = fips203.keygen_internal(sd[:32], sd[32:], name)
        rho, z, digits = rrc_kem.structure(dk, name)
        x = [2 - d for d in digits]
        a = time.perf_counter()
        cw = code.encode(x)
        b = time.perf_counter()
        st["keys"] += 1
        if cw is None:
            st["escaped"] += 1
            continue
        blob = bytes([(4 << 4) | rrc_kem.DK_SET[name]]) + rho + z + cw.to_bytes(nbytes, "little")
        st["size_ok"] += len(blob) == 65 + nbytes
        c = time.perf_counter()
        x2 = code.decode(int.from_bytes(blob[65:], "little"))
        d2 = time.perf_counter()
        dk2 = rrc_kem.rebuild_dk(blob[1:33], blob[33:65], [2 - v for v in x2], name)
        st["roundtrip_ok"] += dk2 == dk
        e = time.perf_counter()
        packed = radix.pack_blocked(digits, 5, 3)
        f = time.perf_counter()
        radix.unpack_blocked(packed, 5, 3, N)
        g = time.perf_counter()
        st["t_rank_ms"].append((b - a) * 1e3)
        st["t_unrank_ms"].append((d2 - c) * 1e3)
        st["t_B1_radix_pack_ms"].append((f - e) * 1e3)
        st["t_B1_radix_unpack_ms"].append((g - f) * 1e3)
    for key in [k2 for k2 in st if k2.startswith("t_")]:
        st[key] = round(statistics.median(st[key]), 3) if st[key] else None
    st["bytes"] = 65 + nbytes
    res[name] = st
    print(name, st)
(ROOT / "16_Raw_Results" / "E5").mkdir(parents=True, exist_ok=True)
(ROOT / "16_Raw_Results" / "E5" / "e5_topset.json").write_text(json.dumps(res, indent=1))
