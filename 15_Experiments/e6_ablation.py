"""E6: ablation ladder with REAL codecs for every rung (each rung is encoded AND decoded; round trip verified).

Rungs for ML-KEM dk:
  std                 : standard FIPS 203 encoding
  M09                 : drop H(ek) only (decoder recomputes SHA3-256)
  M04                 : radix-pack s_hat and t_hat in Z_q (blocked b=4 -> 47 bits); rho, H(ek), z raw  (no transform)
  M04+M09             : as M04 and drop H(ek)
  B0                  : residual transform (M06+M09+M08+M07) with fixed 3-bit fields
  B1 / B1joint        : B0 + bounded-domain radix (blocked / joint)
Rungs for ML-DSA sk: std, M09-only (drop tr and t0, keep s1,s2 in FIPS BitPack) = C0 (B0), B1, B1joint.
Usage: <venv python> -I e6_ablation.py <workspace_root> <keys_per_set>
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1])
NK = int(sys.argv[2])
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
from rrc import fips203, fips204, radix, rrc_kem, rrc_dsa  # noqa: E402

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def m09_enc(dk, k):
    return dk[:768 * k + 32] + dk[768 * k + 64:]


def m09_dec(c, k):
    return c[:768 * k + 32] + fips203.H(c[384 * k:768 * k + 32]) + c[768 * k + 32:]


def m04_enc(dk, k, drop_hash):
    S = fips203.byte_decode_raw(dk[:768 * k], 12)
    if max(S) >= fips203.Q:
        return None
    tail = dk[768 * k:768 * k + 32] + (b"" if drop_hash else dk[768 * k + 32:768 * k + 64]) + dk[768 * k + 64:]
    return tail + radix.pack_blocked(S, fips203.Q, 4)


def m04_dec(c, k, drop_hash):
    tl = 64 if drop_hash else 96
    S = radix.unpack_blocked(c[tl:], fips203.Q, 4, 512 * k)
    coeff_bytes = b"".join(fips203.byte_encode(S[256 * i:256 * (i + 1)], 12) for i in range(2 * k))
    rho = c[:32]
    ek = coeff_bytes[384 * k:] + rho
    h = fips203.H(ek) if drop_hash else c[32:64]
    return coeff_bytes + rho + h + c[tl - 32:tl]


res = {}
for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
    k = fips203.PARAMS[name][0]
    sizes, ok = {}, {}
    for i in range(NK):
        sd = key_seed(name, i, 64)
        _, dk = fips203.keygen_internal(sd[:32], sd[32:], name)
        rungs = {
            "std": (dk, lambda c: c),
            "M09": (b"\x00" + m09_enc(dk, k), lambda c: m09_dec(c[1:], k)),
            "M04": (b"\x00" + m04_enc(dk, k, False), lambda c: m04_dec(c[1:], k, False)),
            "M04+M09": (b"\x00" + m04_enc(dk, k, True), lambda c: m04_dec(c[1:], k, True)),
        }
        for v in ("B0", "B1", "B1joint"):
            c = rrc_kem.encode_dk(dk, name, v)
            rungs[v] = (c, lambda c: rrc_kem.decode_dk(c, name))
        for rn, (code, dec) in rungs.items():
            sizes.setdefault(rn, set()).add(len(code))
            ok[rn] = ok.get(rn, 0) + (dec(code) == dk)
    res[name] = {rn: {"bytes": sorted(sizes[rn]), "roundtrip_ok": ok[rn], "n": NK} for rn in sizes}
for name in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
    sizes, ok = {}, {}
    for i in range(NK):
        _, sk = fips204.keygen_internal(key_seed(name, i, 32), name)
        rungs = {"std": (sk, lambda c: c)}
        for v in ("B0", "B1", "B1joint"):
            c = rrc_dsa.encode_sk(sk, name, v)
            rungs["C0(M09+FIPS BitPack)" if v == "B0" else v] = (c, lambda c: rrc_dsa.decode_sk(c, name))
        for rn, (code, dec) in rungs.items():
            sizes.setdefault(rn, set()).add(len(code))
            ok[rn] = ok.get(rn, 0) + (dec(code) == sk)
    res[name] = {rn: {"bytes": sorted(sizes[rn]), "roundtrip_ok": ok[rn], "n": NK} for rn in sizes}
out = ROOT / "20_Ablation_Study"
(out / "e6_ablation.json").write_text(json.dumps(res, indent=1))
for n, r in res.items():
    print(n, {k: (v["bytes"], v["roundtrip_ok"]) for k, v in r.items()})
