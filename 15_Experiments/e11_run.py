"""Campaign E11 orchestration (end-to-end key-vault benchmark). Prepared 2026-12-06.

Refuses to run unless approval A10 is recorded as APPROVED in 00_Research_Management/APPROVAL_RECORD.md.
Every parameter is fixed by 15_Experiments/E11_protocol.md. Usage: <venv python> -I e11_run.py
"""
import csv
import ctypes
import hashlib
import json
import os
import platform
import re
import sqlite3
import statistics
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e11_lib import DLL, E9RAW, FSETS, KSETS, ROOT, Lib  # noqa: E402

RAW = ROOT / "16_Raw_Results" / "E11"
WORK = RAW / "work"
APPROVAL = ROOT / "00_Research_Management" / "APPROVAL_RECORD.md"
PROTOCOL = ROOT / "15_Experiments" / "E11_protocol.md"
ANALYSIS = ROOT / "15_Experiments" / "e11_analyse.py"

N_KEYS, IDX0, REPS, CPU, CHUNK, WORKERS = 10_000, 5_000_000, 5, 2, 100, 6
GATE_KEM = 50
KAT = {640: "PQCkemKAT_19888_shake.rsp", 976: "PQCkemKAT_31296_shake.rsp", 1344: "PQCkemKAT_43088_shake.rsp"}
VARIANTS = {768: ["raw", "seed", "B1", "B4"], 1024: ["raw", "seed", "B1", "B4"], 640: ["raw", "F_RPAD_m2"],
            976: ["raw", "F_RPAD_m2"], 1344: ["raw", "F_RPAD_m2"]}
KVAR = {"B1": 1, "B4": 2}


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(RAW / "e11_run.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def enc_rand(s, i, n):
    return hashlib.shake_256(f"RRC-E11-encaps|{s}|{i}".encode()).digest(n)


# ---------------------------------------------------------------- worker side (process pool) ----------------------------------------------------------------
_L = None


def _winit():
    global _L
    _L = Lib()


def _gen_chunk(args):
    """returns, per key: (idx, {variant: record}, ct, shared key)"""
    s, start, count = args
    out = []
    for i in range(start, start + count):
        if s in KSETS:
            ek, dk, sd = _L.kem_keygen(s, i)
            K, ct = _L.kem_encaps(s, ek, enc_rand(s, i, 32))
            recs = {"raw": dk, "seed": sd, "B1": _L.kem_encode(s, 1, dk), "B4": _L.kem_encode(s, 2, dk)}
        else:
            pk, sk = _L.frodo_keygen(s, i)
            ct, K = _L.frodo_encaps(s, pk, enc_rand(s, i, 3 * _L.sz[s][3]))
            recs = {"raw": sk, "F_RPAD_m2": _L.frodo_encode(s, sk)}
        out.append((i, recs, ct, K))
    return out


# ---------------------------------------------------------------- stages ----------------------------------------------------------------
def gate(L):
    from kyber_py.ml_kem import ML_KEM_1024, ML_KEM_768
    kp = {768: ML_KEM_768, 1024: ML_KEM_1024}
    g = {}
    for s in FSETS:
        r = L.frodo_kat(s, E9RAW / "kat" / KAT[s])
        r["passed"] = r["entries"] == 100 and all(r[k] == 100 for k in ("pk", "sk", "ct", "ss_enc", "ss_dec"))
        g[f"frodo_kat_{s}"] = r
        log(f"gate FrodoKEM-{s} KAT: {r}")
    for s in KSETS:
        bad = {"keygen": 0, "decaps": 0, "decaps_vs_kyberpy": 0, "implicit_rejection": 0, "B1_roundtrip": 0, "B4_roundtrip": 0}
        for j in range(GATE_KEM):
            i = 9_000_000 + j
            ek, dk, sd = L.kem_keygen(s, i)
            pek, pdk = kp[s]._keygen_internal(sd[:32], sd[32:])
            bad["keygen"] += (pek != ek) or (pdk != dk)
            K, ct = L.kem_encaps(s, ek, enc_rand(s, i, 32))
            K2, rc = L.kem_decaps(s, dk, ct)
            bad["decaps"] += (K2 != K) or rc != 0
            bad["decaps_vs_kyberpy"] += kp[s].decaps(dk, ct) != K
            ct2 = bytearray(ct)
            ct2[j % len(ct)] ^= 1 << (j % 8)
            ct2 = bytes(ct2)
            K3, rc3 = L.kem_decaps(s, dk, ct2)
            bad["implicit_rejection"] += rc3 != 1 or K3 != kp[s].decaps(dk, ct2)
            for v, name in ((1, "B1_roundtrip"), (2, "B4_roundtrip")):
                bad[name] += L.kem_decode(s, v, L.kem_encode(s, v, dk)) != dk
        bad["keys"] = GATE_KEM
        bad["passed"] = all(v == 0 for k, v in bad.items() if k not in ("keys",))
        g[f"mlkem_{s}"] = bad
        log(f"gate ML-KEM-{s}: {bad}")
    g["passed"] = all(v["passed"] for v in g.values())
    return g


def build_store(s):
    """steps 1-2: generate, encode, encapsulate (process pool); one database per variant, one transaction each; VACUUM"""
    dbs = {}
    for v in VARIANTS[s] + ["ctstore"]:
        p = WORK / f"{s}_{v}.sqlite"
        con = sqlite3.connect(p, isolation_level=None)
        if v == "ctstore":
            con.execute("CREATE TABLE cts(id INTEGER PRIMARY KEY, ct BLOB NOT NULL, ss BLOB NOT NULL)")
        else:
            con.execute("CREATE TABLE keys(id INTEGER PRIMARY KEY, rec BLOB NOT NULL)")
        con.execute("BEGIN")
        dbs[v] = (p, con)
    reclen = {v: {} for v in VARIANTS[s]}
    jobs = [(s, IDX0 + a, min(CHUNK, N_KEYS - a)) for a in range(0, N_KEYS, CHUNK)]
    with ProcessPoolExecutor(max_workers=WORKERS, initializer=_winit) as ex:
        for res in ex.map(_gen_chunk, jobs):
            for i, recs, ct, K in res:
                for v in VARIANTS[s]:
                    dbs[v][1].execute("INSERT INTO keys(id, rec) VALUES (?, ?)", (i, recs[v]))
                    reclen[v][i] = len(recs[v])
                dbs["ctstore"][1].execute("INSERT INTO cts(id, ct, ss) VALUES (?, ?, ?)", (i, ct, K))
    sizes = {}
    for v, (p, con) in dbs.items():
        con.execute("COMMIT")
        page = con.execute("PRAGMA page_size").fetchone()[0]
        con.execute("VACUUM")
        con.close()
        sizes[v] = {"file_bytes": p.stat().st_size, "page_size": page}
    for v in VARIANTS[s]:
        L = reclen[v].values()
        sizes[v].update({"keys": len(reclen[v]), "record_bytes_total": sum(L), "record_min": min(L), "record_max": max(L)})
    return sizes, reclen


def load_phase(L, s, reclen):
    """step 3 on the pinned core: SELECT + decode, then decapsulate the stored ciphertext; per-key median of REPS"""
    cts = sqlite3.connect(WORK / f"{s}_ctstore.sqlite")
    ref = {i: (ct, K) for i, ct, K in cts.execute("SELECT id, ct, ss FROM cts")}
    cts.close()
    pc = time.perf_counter_ns
    fails = {}
    for v in VARIANTS[s]:
        con = sqlite3.connect(WORK / f"{s}_{v}.sqlite")
        cur = con.cursor()
        q = "SELECT rec FROM keys WHERE id = ?"
        rows, nf = [], 0
        for i in range(IDX0, IDX0 + N_KEYS):
            ct, K = ref[i]
            tr, tf, ok = [], [], True
            for _ in range(REPS):
                t0 = pc()
                rec = cur.execute(q, (i,)).fetchone()[0]
                if s in KSETS:
                    if v == "raw":
                        key = rec
                    elif v == "seed":
                        key = L.kem_keygen_seed(s, rec)[1]
                    else:
                        key = L.kem_decode(s, KVAR[v], rec)
                    t1 = pc()
                    K2 = L.kem_decaps(s, key, ct)[0] if key is not None else None
                else:
                    key = rec if v == "raw" else L.frodo_decode(s, rec)
                    t1 = pc()
                    K2 = L.frodo_decaps(s, key, ct)[0] if key is not None else None
                t2 = pc()
                tr.append(t1 - t0)
                tf.append(t2 - t0)
                ok = ok and K2 == K
            nf += not ok
            rows.append((i, reclen[v][i], int(statistics.median(tr)), int(statistics.median(tf)), int(ok)))
        con.close()
        out = RAW / f"load_{s}_{v}.csv"
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "rec_len", "read_decode_ns", "full_ns", "ok"])
            w.writerows(rows)
        fails[v] = nf
        log(f"  load {s} {v}: failures {nf}, median read+decode {statistics.median(r[2] for r in rows) / 1e6:.3f} ms, "
            f"median full {statistics.median(r[3] for r in rows) / 1e6:.3f} ms")
    return fails


def main():
    text = APPROVAL.read_text(encoding="utf-8")
    if not re.search(r"^\|\s*A10\s*\|.*\|\s*APPROVED\s*\|", text, re.M):
        sys.exit("E11 is not approved (A10 is not APPROVED in APPROVAL_RECORD.md). Nothing was run.")
    if RAW.exists() and any(RAW.iterdir()):
        sys.exit("16_Raw_Results/E11 already contains data; refusing to overwrite. Nothing was run.")
    WORK.mkdir(parents=True, exist_ok=True)
    t_all = time.time()
    log("E11 start")
    L = Lib()

    # stage 0: freeze
    frozen = {"campaign": "E11", "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"), "protocol_sha256": sha256_file(PROTOCOL),
              "analysis_sha256": sha256_file(ANALYSIS), "run_sha256": sha256_file(Path(__file__)),
              "lib_sha256": sha256_file(Path(__file__).with_name("e11_lib.py")), "dll_sha256": sha256_file(DLL),
              "harness_c_sha256": sha256_file(ROOT / "12_Optimized_Implementation" / "src" / "e11.c"),
              "n_keys": N_KEYS, "idx0": IDX0, "reps": REPS, "cpu": CPU, "variants": {str(k): v for k, v in VARIANTS.items()},
              "sqlite_version": sqlite3.sqlite_version, "python": sys.version}
    (RAW / "frozen_config.json").write_text(json.dumps(frozen, indent=1), encoding="utf-8")
    log(f"frozen_config SHA-256 {sha256_file(RAW / 'frozen_config.json')}")

    # stage 1: gate
    log("=== stage 1: gate")
    g = gate(L)
    (RAW / "gate.json").write_text(json.dumps(g, indent=1), encoding="utf-8")
    if not g["passed"]:
        log("GATE FAILED - nothing further is run. See gate.json.")
        sys.exit(4)
    log("gate passed")

    # stages 2-3 per set
    k32 = ctypes.WinDLL("kernel32")
    k32.GetCurrentThread.restype = ctypes.c_void_p
    k32.SetThreadAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    k32.SetThreadAffinityMask.restype = ctypes.c_size_t
    sizes, fails, removed = {}, {}, {}
    for s in KSETS + FSETS:
        log(f"=== set {s}: build store")
        k32.SetThreadAffinityMask(k32.GetCurrentThread(), (1 << os.cpu_count()) - 1)
        sz, reclen = build_store(s)
        sizes[str(s)] = sz
        log(f"  sizes {s}: " + ", ".join(f"{v} {d['file_bytes']} B" for v, d in sz.items()))
        log(f"=== set {s}: load phase pinned to cpu {CPU}")
        if not k32.SetThreadAffinityMask(k32.GetCurrentThread(), 1 << CPU):
            log("SetThreadAffinityMask failed - stopping.")
            sys.exit(6)
        fails[str(s)] = load_phase(L, s, reclen)
        for v in ("raw", "ctstore"):
            p = WORK / f"{s}_{v}.sqlite"
            removed[p.name] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}
            p.unlink()
        (RAW / "sizes.json").write_text(json.dumps({"sizes": sizes, "failures": fails, "removed_databases": removed}, indent=1),
                                        encoding="utf-8")

    # stage 4: manifest
    log("=== manifest")
    files = {str(p.relative_to(RAW)): sha256_file(p) for p in sorted(RAW.rglob("*")) if p.is_file() and p.name not in ("manifest.json", "e11_run.log")}
    manifest = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "wall_seconds": round(time.time() - t_all, 1), "python": sys.version,
                "platform": platform.platform(), "processor": platform.processor(), "cpu_count": os.cpu_count(), "files_sha256": files}
    (RAW / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log("E11 orchestration finished; run e11_analyse.py next")


if __name__ == "__main__":
    main()
