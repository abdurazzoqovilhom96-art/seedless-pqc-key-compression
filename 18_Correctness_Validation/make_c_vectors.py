"""Generate differential-test vectors for the C implementation from the Python reference (+ kyber-py for encapsulation).
Usage: <venv python> -I make_c_vectors.py <workspace_root> <keys_per_set> <out_file>
Line formats (hex fields):
  KEM <set> d z ek dk code_dk code_ek
  DSA <set> xi pk sk code_sk
  ENC <set> ek m K ct
  MAL <set> input code             (structured-domain violations -> escape code)
"""
import hashlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
NK = int(sys.argv[2])
sys.path.insert(0, str(root / "11_Reference_Implementation"))
sys.path.insert(0, str(root / "18_Correctness_Validation"))
from rrc import fips203, fips204, rrc_kem, rrc_dsa  # noqa: E402
import oracle  # noqa: E402

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def set12(b, idx, val):
    acc = int.from_bytes(b, "little")
    acc &= ~(0xFFF << (12 * idx))
    acc |= val << (12 * idx)
    return acc.to_bytes(len(b), "little")


lines = []
for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
    k = fips203.PARAMS[name][0]
    for i in range(NK):
        sd = key_seed(name, i, 64)
        ek, dk = fips203.keygen_internal(sd[:32], sd[32:], name)
        lines.append(" ".join(["KEM", name, sd[:32].hex(), sd[32:].hex(), ek.hex(), dk.hex(),
                               rrc_kem.encode_dk(dk, name).hex(), rrc_kem.encode_ek(ek, name).hex()]))
        if i < 50:
            m = hashlib.shake_256(b"enc-m" + name.encode() + i.to_bytes(4, "little")).digest(32)
            K, ct = oracle.KEM[name]._encaps_internal(ek, m)
            lines.append(" ".join(["ENC", name, ek.hex(), m.hex(), K.hex(), ct.hex()]))
        if i < 20:
            mal = [hashlib.shake_256(b"mal-rand" + name.encode() + i.to_bytes(4, "little")).digest(len(dk)),
                   set12(dk[:384 * k], i % (256 * k), 3329 + i) + dk[384 * k:],
                   dk[:768 * k + 32] + bytes([dk[768 * k + 32] ^ 1]) + dk[768 * k + 33:]]
            T = fips203.byte_decode_raw(dk[384 * k:768 * k], 12)
            T[i] = (T[i] + 1) % 3329
            tb = b"".join(fips203.byte_encode(T[256 * j:256 * (j + 1)], 12) for j in range(k))
            ekb = tb + dk[768 * k:768 * k + 32]
            mal.append(dk[:384 * k] + ekb + fips203.H(ekb) + dk[768 * k + 64:])
            for x in mal:
                lines.append(" ".join(["MAL", name, x.hex(), rrc_kem.encode_dk(x, name).hex()]))
for name in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
    for i in range(NK):
        xi = key_seed(name, i, 32)
        pk, sk = fips204.keygen_internal(xi, name)
        lines.append(" ".join(["DSA", name, xi.hex(), pk.hex(), sk.hex(), rrc_dsa.encode_sk(sk, name).hex()]))
        if i < 20:
            for x in [sk[:-1] + bytes([sk[-1] ^ 1]), sk[:64] + bytes([sk[64] ^ 1]) + sk[65:]]:
                lines.append(" ".join(["MALD", name, x.hex(), rrc_dsa.encode_sk(x, name).hex()]))
Path(sys.argv[3]).write_text("\n".join(lines) + "\n")
print("lines:", len(lines))
