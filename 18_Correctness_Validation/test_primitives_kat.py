"""E1 part 1: validate the reference FIPS 203/204 key generation against
(a) official NIST ACVP keyGen vectors (internalProjection.json, 75 + 75 cases) and
(b) the independent pure-Python implementations kyber-py / dilithium-py on pseudorandom seeds.
Usage: <venv python> -I test_primitives_kat.py <workspace_root>
"""
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "11_Reference_Implementation"))
from rrc import fips203, fips204  # noqa: E402
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024  # noqa: E402
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87  # noqa: E402

KYB = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
DIL = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
res = {"acvp_kem": [0, 0], "acvp_dsa": [0, 0], "indep_kem": [0, 0], "indep_dsa": [0, 0]}

kem = json.loads((root / "14_Datasets/D2_NIST_ACVP/ML-KEM-keyGen-FIPS203_internalProjection.json").read_text())
for g in kem["testGroups"]:
    for t in g["tests"]:
        ek, dk = fips203.keygen_internal(bytes.fromhex(t["d"]), bytes.fromhex(t["z"]), g["parameterSet"])
        ok = ek.hex().upper() == t["ek"].upper() and dk.hex().upper() == t["dk"].upper()
        res["acvp_kem"][0 if ok else 1] += 1
dsa = json.loads((root / "14_Datasets/D2_NIST_ACVP/ML-DSA-keyGen-FIPS204_internalProjection.json").read_text())
for g in dsa["testGroups"]:
    for t in g["tests"]:
        pk, sk = fips204.keygen_internal(bytes.fromhex(t["seed"]), g["parameterSet"])
        ok = pk.hex().upper() == t["pk"].upper() and sk.hex().upper() == t["sk"].upper()
        res["acvp_dsa"][0 if ok else 1] += 1
for i in range(30):
    for name, impl in KYB.items():
        seed = hashlib.shake_256(b"kat-indep-kem" + name.encode() + i.to_bytes(4, "little")).digest(64)
        ek1, dk1 = fips203.keygen_internal(seed[:32], seed[32:], name)
        ek2, dk2 = impl._keygen_internal(seed[:32], seed[32:])
        res["indep_kem"][0 if (ek1, dk1) == (ek2, dk2) else 1] += 1
    for name, impl in DIL.items():
        xi = hashlib.shake_256(b"kat-indep-dsa" + name.encode() + i.to_bytes(4, "little")).digest(32)
        pk1, sk1 = fips204.keygen_internal(xi, name)
        pk2, sk2 = impl._keygen_internal(xi)
        res["indep_dsa"][0 if (pk1, sk1) == (pk2, sk2) else 1] += 1
print(json.dumps({k: {"pass": v[0], "fail": v[1]} for k, v in res.items()}))
out = root / "16_Raw_Results" / "E1"
out.mkdir(parents=True, exist_ok=True)
(out / "primitives_kat.json").write_text(json.dumps({k: {"pass": v[0], "fail": v[1]} for k, v in res.items()}, indent=1))
sys.exit(0 if all(v[1] == 0 for v in res.values()) else 1)
