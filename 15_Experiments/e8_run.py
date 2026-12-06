"""Campaign E8 orchestration: B4 versus R-PAD on expanded ML-KEM-768 / ML-KEM-1024 decapsulation keys.

Prepared 2026-12-05. It refuses to run unless approval A3 is recorded as APPROVED in 00_Research_Management/APPROVAL_RECORD.md.
Every parameter below is fixed by 15_Experiments/E8_protocol.md; the protocol and the analysis script are hashed into the frozen
configuration before the evaluation corpus is touched.

Stages
  1  B1 regression: bin_e8/rrc_selftest.exe (refactored rrc.c) on the E1 C vectors + 1000 keys per set
  2  tuning corpus (keys [0, 20000)): per key b, c, rANS stream length       -> tune_<set>.csv
  3  tuning (identical rule for both codecs) and freezing                      -> frozen_config.json (+ .sha256)
  4  B4 tables from the Python reference (B4Code.write_table)                  -> tables/*.bin, cfg_<set>.txt
  5  verification gate: C self-test, Python unit tests, C/Python differential on 200 tuning keys
  6  evaluation corpus (keys [1000000, 1100000)), 8 worker processes            -> eval_<set>_w<k>.csv (+ summary json, dump)
  7  Python cross-check of the first 1000 evaluation records of every codec    -> crosscheck_<set>.json
  8  decode/encode timing: 1000 evaluation keys x (1 warm-up + 10) passes, one pinned logical CPU -> time_<set>.csv
  9  peak memory: one process per codec (and a no-codec baseline), 1000 keys   -> mem_<set>.jsonl
 10  manifest (SHA-256 of every raw file, machine description, stage times)    -> manifest.json
Usage: <venv python> -I e8_run.py [--from-stage N]
"""
import bisect
import hashlib
import json
import math
import os
import platform
import random
import re
import struct
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
sys.path.insert(0, str(ROOT / "05_Mathematical_Adaptation"))

from rrc import fips203, rrc_kem  # noqa: E402
from rrc.b4 import B4Code  # noqa: E402
from rrc.rpad import RPadCode  # noqa: E402
from b4_exact_design import build, layers, radix_body_bytes  # noqa: E402

BIN = ROOT / "12_Optimized_Implementation" / "bin_e8"
E8 = BIN / "e8.exe"
RAW = ROOT / "16_Raw_Results" / "E8"
TABLES = RAW / "tables"
APPROVAL = ROOT / "00_Research_Management" / "APPROVAL_RECORD.md"
PROTOCOL = ROOT / "15_Experiments" / "E8_protocol.md"
ANALYSIS = ROOT / "15_Experiments" / "e8_analyse.py"
C_VECTORS = ROOT / "18_Correctness_Validation" / "c_vectors.txt"

# ---- parameters fixed by E8_protocol.md ----
SETS = {"ML-KEM-768": 1536, "ML-KEM-1024": 2048}
DK_BYTES = {"ML-KEM-768": 2400, "ML-KEM-1024": 3168}
B3_BODY = {"ML-KEM-768": 429, "ML-KEM-1024": 567}      # ceil(L*/8), L* = 3432 / 4535 bits (E5)
TUNE_START, TUNE_COUNT = 0, 20_000
EVAL_START, EVAL_COUNT = 1_000_000, 100_000
WORKERS = 8
DUMP_COUNT = 1000
DIFF_COUNT = 200
TIME_KEYS, TIME_REPS, TIME_CPU = 1000, 10, 2
MEM_KEYS = 1000
H_CBD2 = 2.0306390622
MASTER_LABEL = b"RRC-E8-master-2026-12-05"
HEADER = 65


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(RAW / "e8_run.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, out=None, check=True):
    log("run: " + " ".join(str(a) for a in args))
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if out:
        Path(out).write_text(r.stdout + ("\n--- stderr ---\n" + r.stderr if r.stderr else ""), encoding="utf-8")
    if check and r.returncode != 0:
        raise RuntimeError(f"command failed ({r.returncode}): {args}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r


def approval_guard():
    text = APPROVAL.read_text(encoding="utf-8")
    if not re.search(r"^\|\s*A3\s*\|.*\|\s*APPROVED\s*\|", text, re.M):
        sys.exit("E8 is not approved (A3 is not APPROVED in APPROVAL_RECORD.md). Nothing was run.")


def set_tag(name):
    return name.split("-")[-1]


# ---------------- stage 3: tuning (identical rule for both codecs) ----------------
def grids(N, R):
    base = int(N * H_CBD2 / 8)
    return list(range(base - 6, R)), list(range(base - 4, base + 30))   # m = 2 grid; m = 3, 4 grid (as in b4_exact_design)


def read_tune(path):
    rows = [line.split(",") for line in Path(path).read_text().splitlines()[1:]]
    ok = [(int(b), int(c), int(rl)) for _, kg, st, b, c, rl in rows if kg == "1" and st == "1"]
    return ok, len(rows) - len(ok)


def tune_set(name):
    N = SETS[name]
    R = radix_body_bytes(N)
    keys, n_esc = read_tune(RAW / f"tune_{set_tag(name)}.csv")
    n = len(keys) + n_esc
    esc_bytes = n_esc * (1 + DK_BYTES[name])
    cum, mass_cum, _ = build(N)
    order = sorted(((2.0 * b + c * math.log2(6), b, c) for b in range(N + 1) for c in range(N + 1 - b)), reverse=True)
    pos = {(b, c): i for i, (_, b, c) in enumerate(order)}
    kpos = sorted(pos[(b, c)] for b, c, _ in keys)
    rhist = Counter(rl for _, _, rl in keys)

    def b4_mean(Ls):
        lay, _ = layers(cum, mass_cum, Ls)
        body, prev = 0, 0
        for l, (_, end, _) in zip(Ls, lay):
            k = bisect.bisect_left(kpos, end)
            body += l * (k - prev)
            prev = k
        body += R * (len(kpos) - prev)
        return (HEADER * len(kpos) + body + esc_bytes) / n

    def rpad_mean(Ls):
        body = 0
        for rl, cnt in rhist.items():
            j = bisect.bisect_left(Ls, rl)
            body += cnt * (Ls[j] if j < len(Ls) else R)
        return (HEADER * len(keys) + body + esc_bytes) / n

    g2, g4 = grids(N, R)
    cands = {2: [[l] for l in g2],
             3: [[a, b] for i, a in enumerate(g4) for b in g4[i + 1:]],
             4: [[a, b, c] for i, a in enumerate(g4) for j, b in enumerate(g4[i + 1:], i + 1) for c in g4[j + 1:]]}
    res = {}
    for m in (2, 3, 4):
        for kind, fn in (("B4", b4_mean), ("RPAD", rpad_mean)):
            if kind == "B4" and m == 3:
                continue
            best = min((fn(Ls), Ls) for Ls in cands[m])     # ties: lexicographically smallest tuple
            res[f"{kind}_m{m}"] = {"compact_body_lengths": best[1], "tuning_mean_record_bytes": round(best[0], 4)}
    res["B3R"] = {"compact_body_lengths": [B3_BODY[name]], "tuning_mean_record_bytes": round(b4_mean([B3_BODY[name]]), 4)}
    res["_tuning"] = {"keys": n, "escapes": n_esc, "grid_m2": [g2[0], g2[-1]], "grid_m3_m4": [g4[0], g4[-1]], "R": R}
    return res


def codec_list(name, tuned):
    """Codecs evaluated on every key of the set (name, kind, lengths)."""
    t = lambda k: tuned[k]["compact_body_lengths"]  # noqa: E731
    return [("B4_m2", "B4", t("B4_m2")), ("RPAD_m2", "RPAD", t("RPAD_m2")),
            ("RPADonB4_m2", "RPAD", t("B4_m2")), ("B4onRPAD_m2", "B4", t("RPAD_m2")),
            ("B4_m4", "B4", t("B4_m4")), ("RPAD_m4", "RPAD", t("RPAD_m4")),
            ("RPADonB4_m4", "RPAD", t("B4_m4")), ("B4onRPAD_m4", "B4", t("RPAD_m4")),
            ("RPAD_m3", "RPAD", t("RPAD_m3")), ("B3R", "B4", t("B3R")), ("B1", "B1", [])]


# ---------------- stage 4: tables ----------------
def _make_table(args):
    N, lengths, path = args
    code = B4Code(N, lengths)
    size = code.write_table(path)
    return path, size, code.sizes


def table_path(name, lengths):
    return TABLES / f"b4_{set_tag(name)}_{'_'.join(map(str, lengths))}.bin"


def write_cfg(name, codecs):
    lines = [f"# E8 frozen codec configuration for {name}", f"set {name}"]
    for cname, kind, Ls in codecs:
        if kind == "B4":
            lines.append(f"codec {cname} B4 {table_path(name, Ls)}")
        elif kind == "RPAD":
            lines.append(f"codec {cname} RPAD {','.join(map(str, Ls))}")
        else:
            lines.append(f"codec {cname} B1")
    p = RAW / f"cfg_{set_tag(name)}.txt"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


# ---------------- Python reference records and cross-check ----------------
def key_dk(name, idx):
    master = hashlib.shake_256(MASTER_LABEL).digest(32)
    sd = hashlib.shake_256(master + name.encode() + idx.to_bytes(8, "little")).digest(64)
    return fips203.keygen_internal(sd[:32], sd[32:], name)[1]


def read_dump(path):
    data = Path(path).read_bytes()
    assert data[:8] == b"E8DUMP01"
    nc = struct.unpack_from("<I", data, 8)[0]
    p, names = 12, []
    for _ in range(nc):
        L = data[p]
        names.append(data[p + 1:p + 1 + L].decode())
        p += 1 + L
    recs = []
    while p < len(data):
        idx = struct.unpack_from("<Q", data, p)[0]
        p += 8
        row = []
        for _ in range(nc):
            L = struct.unpack_from("<H", data, p)[0]
            row.append(data[p + 2:p + 2 + L])
            p += 2 + L
        recs.append((idx, row))
    return names, recs


def py_inner(N, kind, Ls, cache):
    key = (N, kind, tuple(Ls))
    if key not in cache:
        cache[key] = B4Code(N, Ls) if kind == "B4" else RPadCode(N, Ls)
    return cache[key]


def crosscheck(name, codecs, dump_path, limit, cache):
    """Byte-exact comparison of C records with Python reference records, and Python decoding of the C records."""
    N, sid = SETS[name], rrc_kem.DK_SET[name]
    names, recs = read_dump(dump_path)
    assert names == [c[0] for c in codecs]
    mism = Counter()
    checked = 0
    for idx, row in recs[:limit]:
        dk = key_dk(name, idx)
        st = rrc_kem.structure(dk, name)
        if st is not None:
            rho, z, digits = st
            if rrc_kem.rebuild_dk(rho, z, digits, name) != dk:
                mism["python_rebuild"] += 1
        for (cname, kind, Ls), rec in zip(codecs, row):
            if kind == "B1":
                if rrc_kem.encode_dk(dk, name, "B1") != rec:
                    mism[cname + ":encode"] += 1
                if rrc_kem.decode_dk(rec, name, True) != dk:
                    mism[cname + ":decode"] += 1
                continue
            inner = py_inner(N, kind, Ls, cache)
            variant = 5 if kind == "B4" else 6
            if st is None:
                ref = bytes([sid]) + dk
                if rec != ref or rrc_kem.decode_dk(rec, name, True) != dk:
                    mism[cname + ":escape"] += 1
                continue
            j, body = inner.encode(digits)
            if rec != bytes([(variant << 4) | sid]) + rho + z + body:
                mism[cname + ":encode"] += 1
            lens = [HEADER + l for l in inner.record_body_lengths()]
            if len(rec) not in lens or inner.decode(lens.index(len(rec)), rec[HEADER:], True) != digits:
                mism[cname + ":decode"] += 1
        checked += 1
    return {"keys_checked": checked, "codecs": len(codecs), "mismatches": dict(mism), "total_mismatches": sum(mism.values())}


def python_unit(name, codecs, cache, n=100):
    rng = random.Random(20261205)
    N = SETS[name]
    fails = Counter()
    for cname, kind, Ls in codecs:
        if kind == "B1":
            continue
        inner = py_inner(N, kind, Ls, cache)
        for t in range(n):
            x = [rng.getrandbits(1) + rng.getrandbits(1) - rng.getrandbits(1) - rng.getrandbits(1) for _ in range(N)]
            d = [2 - v for v in x] if t else [2] * N
            j, body = inner.encode(d)
            if inner.decode(j, body, True) != d:
                fails[cname] += 1
        if kind == "B4":   # the C table must be exactly the table of the Python reference code
            tmp = TABLES / f"_check_{cname}.bin"
            inner.write_table(tmp)
            if sha256_file(tmp) != sha256_file(table_path(name, Ls)):
                fails[cname + ":table"] += 1
            tmp.unlink()
    return dict(fails)


# ---------------- main ----------------
def main():
    approval_guard()
    start_stage = int(sys.argv[sys.argv.index("--from-stage") + 1]) if "--from-stage" in sys.argv else 1
    RAW.mkdir(parents=True, exist_ok=True)
    TABLES.mkdir(exist_ok=True)
    stage_t = {}
    t_all = time.time()
    log(f"E8 start (from stage {start_stage})")

    def stage(k, title):
        log(f"=== stage {k}: {title}")
        stage_t[k] = time.time()
        return k >= start_stage

    if stage(1, "B1 regression"):
        run([BIN / "rrc_selftest.exe", C_VECTORS, 1000], out=RAW / "stage1_b1_regression.log")

    if stage(2, "tuning corpus"):
        for name in SETS:
            run([E8, "tune", set_tag(name), TUNE_START, TUNE_COUNT, RAW / f"tune_{set_tag(name)}.csv"])

    frozen_path = RAW / "frozen_config.json"
    if stage(3, "tuning and freezing"):
        frozen = {"campaign": "E8", "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "rule": "per codec and m: compact body lengths on the grid minimising the mean record size on the tuning corpus "
                          "(keys [0, 20000)); last length = full radix R for every codec; ties -> lexicographically smallest",
                  "protocol_sha256": sha256_file(PROTOCOL), "analysis_sha256": sha256_file(ANALYSIS),
                  "e8_exe_sha256": sha256_file(E8), "eval_range": [EVAL_START, EVAL_START + EVAL_COUNT], "sets": {}}
        for name in SETS:
            tuned = tune_set(name)
            frozen["sets"][name] = {"tuned": tuned, "codecs": [list(c) for c in codec_list(name, tuned)]}
            log(f"{name}: " + json.dumps({k: v["compact_body_lengths"] for k, v in tuned.items() if not k.startswith("_")}))
        frozen_path.write_text(json.dumps(frozen, indent=1), encoding="utf-8")
        (RAW / "frozen_config.sha256").write_text(sha256_file(frozen_path) + "  frozen_config.json\n")
        log("frozen_config.json SHA-256 = " + sha256_file(frozen_path))
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    codecs = {name: [tuple(c) for c in frozen["sets"][name]["codecs"]] for name in SETS}
    cfgs = {name: RAW / f"cfg_{set_tag(name)}.txt" for name in SETS}

    if stage(4, "B4 tables"):
        jobs = sorted({(SETS[name], tuple(Ls), str(table_path(name, Ls))) for name in SETS for _, kind, Ls in codecs[name] if kind == "B4"})
        with ProcessPoolExecutor(max_workers=min(WORKERS, len(jobs))) as ex:
            for path, size, sizes in ex.map(_make_table, [(N, list(Ls), p) for N, Ls, p in jobs]):
                log(f"table {Path(path).name}: {size} bytes, layer sizes (bits) {[s.bit_length() for s in sizes]}")
        for name in SETS:
            write_cfg(name, codecs[name])

    cache = {}
    if stage(5, "verification gate"):
        gate = {}
        for name in SETS:
            tag = set_tag(name)
            r = run([E8, "selftest", cfgs[name]], out=RAW / f"stage5_selftest_{tag}.log", check=False)
            gate[f"c_selftest_{tag}"] = r.returncode == 0
            gate[f"python_unit_{tag}"] = python_unit(name, codecs[name], cache)
            r = run([E8, "eval", cfgs[name], TUNE_START, DIFF_COUNT, RAW / f"stage5_diff_{tag}.csv", RAW / f"stage5_diff_{tag}.bin", DIFF_COUNT], check=False)
            gate[f"c_diff_eval_exit_{tag}"] = r.returncode
            gate[f"c_python_diff_{tag}"] = crosscheck(name, codecs[name], RAW / f"stage5_diff_{tag}.bin", DIFF_COUNT, cache)
            cache.clear()
        passed = all(gate[f"c_selftest_{set_tag(n)}"] and not gate[f"python_unit_{set_tag(n)}"] and gate[f"c_diff_eval_exit_{set_tag(n)}"] == 0
                     and gate[f"c_python_diff_{set_tag(n)}"]["total_mismatches"] == 0 for n in SETS)
        gate["passed"] = passed
        (RAW / "stage5_gate.json").write_text(json.dumps(gate, indent=1), encoding="utf-8")
        if not passed:
            log("VERIFICATION GATE FAILED - evaluation not started. See stage5_gate.json.")
            sys.exit(4)
        log("verification gate passed")

    if stage(6, "evaluation corpus"):
        for name in SETS:
            tag = set_tag(name)
            step = EVAL_COUNT // WORKERS
            procs = []
            for w in range(WORKERS):
                s = EVAL_START + w * step
                cnt = step if w < WORKERS - 1 else EVAL_START + EVAL_COUNT - s
                args = [E8, "eval", cfgs[name], s, cnt, RAW / f"eval_{tag}_w{w}.csv"]
                if w == 0:
                    args += [RAW / f"eval_{tag}_dump.bin", DUMP_COUNT]
                log("start: " + " ".join(map(str, args)))
                procs.append(subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
            for w, p in enumerate(procs):
                out, err = p.communicate()
                (RAW / f"eval_{tag}_w{w}.log").write_text(out + err, encoding="utf-8")
                log(f"{name} worker {w}: exit {p.returncode} {err.strip()}")

    if stage(7, "Python cross-check of evaluation records"):
        for name in SETS:
            res = crosscheck(name, codecs[name], RAW / f"eval_{set_tag(name)}_dump.bin", DUMP_COUNT, cache)
            (RAW / f"crosscheck_{set_tag(name)}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
            log(f"{name} cross-check: {res['total_mismatches']} mismatches over {res['keys_checked']} keys")
            cache.clear()

    if stage(8, "timing"):
        for name in SETS:
            run([E8, "time", cfgs[name], TIME_CPU, EVAL_START, TIME_KEYS, TIME_REPS, RAW / f"time_{set_tag(name)}.csv"], check=False)

    if stage(9, "peak memory"):
        for name in SETS:
            with open(RAW / f"mem_{set_tag(name)}.jsonl", "w", encoding="utf-8") as fh:
                for cname in ["none"] + [c[0] for c in codecs[name]]:
                    r = run([E8, "mem", cfgs[name], cname, EVAL_START, MEM_KEYS], check=False)
                    fh.write(r.stdout.strip() + "\n")

    if stage(10, "manifest"):
        cpu = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "(Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors | ConvertTo-Json -Compress)"],
                             capture_output=True, text=True).stdout.strip()
        files = {str(p.relative_to(RAW)): sha256_file(p) for p in sorted(RAW.rglob("*")) if p.is_file() and p.name not in ("manifest.json", "e8_run.log")}
        manifest = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "wall_seconds": round(time.time() - t_all, 1),
                    "stage_start_epoch": stage_t, "python": sys.version, "platform": platform.platform(), "cpu": cpu,
                    "build_info": (BIN / "BUILD_INFO.txt").read_text(encoding="utf-8", errors="replace"), "files_sha256": files}
        (RAW / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log("E8 orchestration finished; run e8_analyse.py next")


if __name__ == "__main__":
    main()
