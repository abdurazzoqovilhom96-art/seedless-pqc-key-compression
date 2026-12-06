"""E1 correctness campaign on dataset D1 (research keys from a published master seed).

For every key: KeyGen_internal -> encode (B1 blocked) -> decode -> byte comparison, size check, branch check.
Every 10th key additionally: B0 and B1-joint round trips and the independent sampler oracle (kyber-py / dilithium-py).
No key material is stored; a running SHA-256 over all generated keys is recorded so the dataset can be re-derived and checked.
Usage: <venv python> -I e1_campaign.py <workspace_root> <keys_per_set> <processes>
"""
import hashlib
import json
import sys
import time
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(sys.argv[1])
MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)
SETS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def key_seed(name: str, i: int, n: int) -> bytes:
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def work(args):
    name, start, stop = args
    sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
    sys.path.insert(0, str(ROOT / "18_Correctness_Validation"))
    from rrc import fips203, fips204, rrc_kem, rrc_dsa
    import oracle
    stats = {"keys": 0, "structured": 0, "roundtrip_B1_ok": 0, "size_ok": 0, "extra_checked": 0, "extra_ok": 0,
             "oracle_checked": 0, "oracle_ok": 0, "failures": []}
    h = hashlib.sha256()
    kem = name.startswith("ML-KEM")
    exp = (rrc_kem.encoded_size(name, "B1") if kem else rrc_dsa.encoded_size(name, "B1"))
    for i in range(start, stop):
        if kem:
            sd = key_seed(name, i, 64)
            _, key = fips203.keygen_internal(sd[:32], sd[32:], name)
            enc, dec, st = rrc_kem.encode_dk, rrc_kem.decode_dk, rrc_kem.structure
        else:
            sd = key_seed(name, i, 32)
            _, key = fips204.keygen_internal(sd, name)
            enc, dec, st = rrc_dsa.encode_sk, rrc_dsa.decode_sk, rrc_dsa.structure
        h.update(key)
        stats["keys"] += 1
        c = enc(key, name, "B1")
        if c[0] >> 4 == 2:
            stats["structured"] += 1
        if len(c) == exp:
            stats["size_ok"] += 1
        if dec(c, name) == key:
            stats["roundtrip_B1_ok"] += 1
        elif len(stats["failures"]) < 5:
            stats["failures"].append(f"{name} key {i}")
        if i % 10 == 0:
            stats["extra_checked"] += 1
            ok = all(dec(enc(key, name, v), name) == key for v in ("B0", "B1joint"))
            stats["extra_ok"] += ok
            stats["oracle_checked"] += 1
            digits = st(key, name)[2]
            ref = oracle.kem_secret_digits_from_seed(sd[:32], name) if kem else oracle.dsa_secret_digits_from_seed(sd, name)
            stats["oracle_ok"] += digits == ref
    return name, stats, h.hexdigest()


def main():
    nkeys, procs = int(sys.argv[2]), int(sys.argv[3])
    chunk = 1000
    tasks = [(n, s, min(s + chunk, nkeys)) for n in SETS for s in range(0, nkeys, chunk)]
    t0 = time.time()
    agg = {n: {} for n in SETS}
    digests = {n: [] for n in SETS}
    with Pool(procs) as pool:
        for name, st, dg in pool.imap_unordered(work, tasks):
            a = agg[name]
            for k, v in st.items():
                if k == "failures":
                    a.setdefault(k, []).extend(v)
                else:
                    a[k] = a.get(k, 0) + v
            digests[name].append(dg)
    out = ROOT / "16_Raw_Results" / "E1"
    out.mkdir(parents=True, exist_ok=True)
    res = {"master_seed_sha256": hashlib.sha256(MASTER).hexdigest(), "keys_per_set": nkeys, "seconds": round(time.time() - t0, 1),
           "per_set": agg, "chunk_digests_sorted": {n: sorted(d) for n, d in digests.items()}}
    (out / f"e1_campaign_{nkeys}.json").write_text(json.dumps(res, indent=1))
    for n in SETS:
        print(n, {k: v for k, v in agg[n].items()})
    print("seconds", res["seconds"])


if __name__ == "__main__":
    main()
