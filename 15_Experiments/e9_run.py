"""Campaign E9 orchestration (FrodoKEM seedless compression; constant-time B4). Prepared 2026-12-05 under approval A4.

Refuses to run unless approval A5 is recorded as APPROVED in 00_Research_Management/APPROVAL_RECORD.md.
Every parameter is fixed by 15_Experiments/E9_protocol.md. Usage: <venv python> -I e9_run.py [--from-stage N]
"""
import bz2
import hashlib
import json
import lzma
import platform
import re
import subprocess
import sys
import time
import urllib.request
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
E9 = ROOT / "12_Optimized_Implementation" / "bin_e9" / "e9.exe"
RAW = ROOT / "16_Raw_Results" / "E9"
E8RAW = ROOT / "16_Raw_Results" / "E8"
APPROVAL = ROOT / "00_Research_Management" / "APPROVAL_RECORD.md"
PROTOCOL = ROOT / "15_Experiments" / "E9_protocol.md"
ANALYSIS = ROOT / "15_Experiments" / "e9_analyse.py"

FSETS = {"640": ("FrodoKEM-640", 16, 19888, "PQCkemKAT_19888_shake.rsp", 7868412),
         "976": ("FrodoKEM-976", 24, 31296, "PQCkemKAT_31296_shake.rsp", 12562812),
         "1344": ("FrodoKEM-1344", 32, 43088, "PQCkemKAT_43088_shake.rsp", 17281213)}
FB1_LEN = {"640": 6007, "976": 8645, "1344": 9962}          # verified against e9 fselftest output (bytes of the F_B1 body)
KAT_URL = "https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/master/FrodoKEM/KAT/"
KSETS = ["768", "1024"]
TUNE_START, TUNE_COUNT = 0, 5000
EVAL_START, EVAL_COUNT = 1_000_000, 20_000
WORKERS = 8
RAW_DUMP = 1000
SYNTH = 2000
CT_START, CT_COUNT, CT_REPS, CPU = 2_000_000, 1000, 10, 2
DUDECT = {"ct": 200_000, "ref": 50_000, "rpad": 50_000}
POOL = 10_000
FT_COUNT, FT_REPS = 200, 3


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(RAW / "e9_run.log", "a", encoding="utf-8") as fh:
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


def parallel(argsets, logs):
    procs = [subprocess.Popen([str(a) for a in a_], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for a_ in argsets]
    codes = []
    for p, lg in zip(procs, logs):
        o, e = p.communicate()
        Path(lg).write_text(o + e, encoding="utf-8")
        codes.append(p.returncode)
        log(f"  exit {p.returncode}: {e.strip()[:200]}")
    return codes


def approval_guard(only):
    text = APPROVAL.read_text(encoding="utf-8")
    if only is not None:   # added 2026-12-05 after run 2: completing the dudect stage alone needs its own approval (A5c)
        if only != 9:
            sys.exit("--only-stage is defined for stage 9 (dudect) only. Nothing was run.")
        if not re.search(r"^\|\s*A5c\s*\|.*\|\s*APPROVED\s*\|", text, re.M):
            sys.exit("E9 stage-9 completion is not approved (A5c is not APPROVED in APPROVAL_RECORD.md). Nothing was run.")
        return
    if not re.search(r"^\|\s*A5b\s*\|.*\|\s*APPROVED\s*\|", text, re.M):
        sys.exit("E9 re-run is not approved (A5b is not APPROVED in APPROVAL_RECORD.md). Nothing was run.")


def split(start, count):
    step = count // WORKERS
    return [(start + w * step, step if w < WORKERS - 1 else start + count - (start + w * step)) for w in range(WORKERS)]


# ---------------- generic compressors (stage 7) ----------------
def generic_sizes(sk):
    import brotli
    import zstandard
    out = {}
    for name, comp, dec in (
            ("zstd19", lambda b: zstandard.ZstdCompressor(level=19).compress(b), lambda c: zstandard.ZstdDecompressor().decompress(c)),
            ("zstd22", lambda b: zstandard.ZstdCompressor(level=22).compress(b), lambda c: zstandard.ZstdDecompressor().decompress(c)),
            ("xz9e", lambda b: lzma.compress(b, preset=9 | lzma.PRESET_EXTREME), lzma.decompress),
            ("brotli11", lambda b: brotli.compress(b, quality=11, lgwin=24), brotli.decompress),
            ("bzip2_9", lambda b: bz2.compress(b, 9), bz2.decompress),
            ("zlib9", lambda b: zlib.compress(b, 9), zlib.decompress)):
        c = comp(sk)
        out[name] = (len(c), dec(c) == sk)
    return out


def generic_job(args):
    path, skb, start, count = args
    data = Path(path).read_bytes()
    rows = []
    rec = 8 + skb
    for k in range(start, min(start + count, len(data) // rec)):
        idx = int.from_bytes(data[k * rec:k * rec + 8], "little")
        rows.append((idx, generic_sizes(data[k * rec + 8:(k + 1) * rec])))
    return rows


def freeze_l1(tag):
    name, lensec, skb, _, _ = FSETS[tag]
    rows = [l.split(",") for l in Path(RAW / f"ftune_{tag}.csv").read_text().splitlines()[1:]]
    n = len(rows)
    rl = [int(r[2]) for r in rows if r[1] == "1"]
    esc = n - len(rl)
    h = 1 + lensec + 16
    fb1 = FB1_LEN[tag]
    best = None
    for l1 in range(min(rl) - 1, fb1):
        mean = (sum(h + (l1 if x <= l1 else fb1) for x in rl) + esc * (1 + skb)) / n
        if best is None or mean < best[0] - 1e-12:
            best = (mean, l1)
    return {"l1": best[1], "tuning_mean_record_bytes": round(best[0], 4), "tuning_keys": n, "escapes": esc,
            "grid": [min(rl) - 1, fb1 - 1], "F_B1_body": fb1, "header_bytes": h}


def main():
    only = int(sys.argv[sys.argv.index("--only-stage") + 1]) if "--only-stage" in sys.argv else None
    approval_guard(only)
    start_stage = int(sys.argv[sys.argv.index("--from-stage") + 1]) if "--from-stage" in sys.argv else 0
    if only is not None:
        start_stage = only
        if not (RAW / "gate.json").exists() or not json.loads((RAW / "gate.json").read_text()).get("passed_C"):
            sys.exit("--only-stage 9 needs the run-2 gate.json with passed_C = true. Nothing was run.")
        if any((RAW / f"dudect_{t}_{i}.csv").exists() for t in KSETS for i in DUDECT):
            sys.exit("dudect output files already exist; refusing to overwrite raw data. Nothing was run.")
    RAW.mkdir(parents=True, exist_ok=True)
    (RAW / "kat").mkdir(exist_ok=True)
    t_all = time.time()
    stage_t = {}
    log(f"E9 start (only stage {only})" if only is not None else f"E9 start (from stage {start_stage})")

    def stage(k, title):
        if only is not None and k != only:
            return False
        log(f"=== stage {k}: {title}")
        stage_t[k] = time.time()
        return k >= start_stage

    if stage(0, "KAT download"):
        kat = {}
        for tag, (_, _, _, fn, size) in FSETS.items():
            dst = RAW / "kat" / fn
            if not dst.exists():
                req = urllib.request.Request(KAT_URL + fn, headers={"User-Agent": "research-client"})
                with urllib.request.urlopen(req, timeout=300) as r, open(dst, "wb") as fh:
                    fh.write(r.read())
            kat[fn] = {"bytes": dst.stat().st_size, "expected_bytes": size, "sha256": sha256_file(dst), "url": KAT_URL + fn}
            log(f"{fn}: {kat[fn]['bytes']} bytes, sha256 {kat[fn]['sha256']}")
            if kat[fn]["bytes"] != size:
                sys.exit(f"KAT size mismatch for {fn}")
        (RAW / "kat_files.json").write_text(json.dumps(kat, indent=1), encoding="utf-8")

    if stage(1, "synthetic self-tests"):
        run([E9, "fselftest"], out=RAW / "stage1_fselftest.log")

    gate = json.loads((RAW / "gate.json").read_text()) if (RAW / "gate.json").exists() else {}
    if stage(2, "gate C: constant-time B4 equals reference B4"):
        for t in KSETS:
            r = run([E9, "ctcheck", E8RAW / f"cfg_{t}.txt", E8RAW / f"eval_{t}_dump.bin", SYNTH], out=RAW / f"stage2_ctcheck_{t}.log", check=False)
            gate[f"ctcheck_{t}"] = {"exit": r.returncode, "summary": r.stdout.strip()}
    if stage(3, "gate F: official FrodoKEM KAT"):
        for tag, (_, _, _, fn, _) in FSETS.items():
            r = run([E9, "fkat", tag, RAW / "kat" / fn], out=RAW / f"stage3_fkat_{tag}.log", check=False)
            gate[f"fkat_{tag}"] = {"exit": r.returncode, "summary": r.stdout.strip()}
    if start_stage <= 3 and only is None:
        gate["passed_C"] = all(gate.get(f"ctcheck_{t}", {}).get("exit") == 0 for t in KSETS)
        gate["passed_F"] = all(gate.get(f"fkat_{t}", {}).get("exit") == 0 for t in FSETS)
        (RAW / "gate.json").write_text(json.dumps(gate, indent=1), encoding="utf-8")
        if not (gate["passed_C"] and gate["passed_F"]):
            log("VERIFICATION GATE FAILED - nothing further is run. See gate.json.")
            sys.exit(4)
        log("verification gates passed")

    if stage(4, "FrodoKEM tuning corpus"):
        for tag in FSETS:
            parts = split(TUNE_START, TUNE_COUNT)
            parallel([[E9, "ftune", tag, s, c, RAW / f"ftune_{tag}_w{w}.csv"] for w, (s, c) in enumerate(parts)],
                     [RAW / f"ftune_{tag}_w{w}.log" for w in range(WORKERS)])
            lines, hist = ["idx,struct_ok,rans_len"], None
            for w in range(WORKERS):
                lines += Path(RAW / f"ftune_{tag}_w{w}.csv").read_text().splitlines()[1:]
                hw = json.loads(Path(RAW / f"ftune_{tag}_w{w}.csv.hist.json").read_text())
                hist = hw if hist is None else {**hist, "S": [a + b for a, b in zip(hist["S"], hw["S"])], "E": [a + b for a, b in zip(hist["E"], hw["E"])]}
            Path(RAW / f"ftune_{tag}.csv").write_text("\n".join(lines) + "\n")
            Path(RAW / f"ftune_{tag}.hist.json").write_text(json.dumps(hist))

    frozen_path = RAW / "frozen_config.json"
    if stage(5, "freeze"):
        frozen = {"campaign": "E9", "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"), "protocol_sha256": sha256_file(PROTOCOL),
                  "analysis_sha256": sha256_file(ANALYSIS), "e9_exe_sha256": sha256_file(E9), "eval_range": [EVAL_START, EVAL_START + EVAL_COUNT],
                  "rule": "l1 = argmin of the mean record size on the tuning corpus over [min rans_len - 1, |F_B1| - 1]; ties -> smallest", "sets": {}}
        for tag, (name, _, _, _, _) in FSETS.items():
            fz = freeze_l1(tag)
            frozen["sets"][tag] = fz
            cfg = [f"# E9 frozen FrodoKEM configuration ({name})", f"set {name}", "codec F_B0 FB0", "codec F_B1 FB1",
                   f"codec F_RPAD_m2 FRPAD {fz['l1']}", "codec F_RANS FRANS"]
            (RAW / f"fcfg_{tag}.txt").write_text("\n".join(cfg) + "\n", encoding="utf-8")
            log(f"{name}: l1 = {fz['l1']} (tuning mean {fz['tuning_mean_record_bytes']} B)")
        frozen_path.write_text(json.dumps(frozen, indent=1), encoding="utf-8")
        (RAW / "frozen_config.sha256").write_text(sha256_file(frozen_path) + "  frozen_config.json\n")
        log("frozen_config.json SHA-256 = " + sha256_file(frozen_path))

    if stage(6, "FrodoKEM evaluation corpus"):
        for tag in FSETS:
            parts = split(EVAL_START, EVAL_COUNT)
            args = []
            for w, (s, c) in enumerate(parts):
                a = [E9, "feval", RAW / f"fcfg_{tag}.txt", s, c, RAW / f"feval_{tag}_w{w}.csv"]
                if w == 0:
                    a += [RAW / f"rawsk_{tag}.bin", RAW_DUMP]
                args.append(a)
            parallel(args, [RAW / f"feval_{tag}_w{w}.log" for w in range(WORKERS)])

    if stage(7, "generic compressors on raw sk"):
        for tag, (_, _, skb, _, _) in FSETS.items():
            path = RAW / f"rawsk_{tag}.bin"
            jobs = [(str(path), skb, s, 125) for s in range(0, RAW_DUMP, 125)]
            with ProcessPoolExecutor(max_workers=WORKERS) as ex:
                rows = [r for part in ex.map(generic_job, jobs) for r in part]
            names = list(rows[0][1])
            with open(RAW / f"generic_{tag}.csv", "w", encoding="utf-8") as fh:
                fh.write("idx," + ",".join(f"{n}_len,{n}_ok" for n in names) + "\n")
                for idx, d in rows:
                    fh.write(f"{idx}," + ",".join(f"{d[n][0]},{int(d[n][1])}" for n in names) + "\n")
            log(f"generic {tag}: {len(rows)} keys")

    if stage(8, "constant-time B4 timing"):
        for t in KSETS:
            run([E9, "cttime", E8RAW / f"cfg_{t}.txt", "B4_m2", CPU, CT_START, CT_COUNT, CT_REPS, RAW / f"cttime_{t}.csv"], check=False)

    if stage(9, "dudect fixed-vs-random"):
        for t in KSETS:
            for impl, n in DUDECT.items():
                codec = "RPAD_m2" if impl == "rpad" else "B4_m2"
                out = RAW / f"dudect_{t}_{impl}.csv"
                r = run([E9, "dudect", E8RAW / f"cfg_{t}.txt", codec, impl, CPU, n, POOL, out], check=False)
                log(f"  exit {r.returncode}: {r.stderr.strip()[-200:]}")
                if not out.exists():   # added 2026-12-05: run 2 lost the whole stage silently (argument-count bug, exit 2)
                    log(f"dudect produced no output ({out.name}, exit {r.returncode}) - stopping.")
                    sys.exit(5)

    if stage(10, "FrodoKEM timing"):
        for tag in FSETS:
            run([E9, "ftime", RAW / f"fcfg_{tag}.txt", CPU, 3_000_000, FT_COUNT, FT_REPS, RAW / f"ftime_{tag}.csv"], check=False)

    if stage(11, "manifest"):
        cpu = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "(Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors | ConvertTo-Json -Compress)"],
                             capture_output=True, text=True).stdout.strip()
        files = {str(p.relative_to(RAW)): sha256_file(p) for p in sorted(RAW.rglob("*")) if p.is_file() and p.name not in ("manifest.json", "e9_run.log")}
        manifest = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "wall_seconds": round(time.time() - t_all, 1), "stage_start_epoch": stage_t,
                    "python": sys.version, "platform": platform.platform(), "cpu": cpu,
                    "build_info": (E9.parent / "BUILD_INFO.txt").read_text(encoding="utf-8", errors="replace"), "files_sha256": files}
        (RAW / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    if only is not None:   # stage-9 completion: separate manifest; the run-2 manifest.json is left untouched
        files = {str(p.relative_to(RAW)): sha256_file(p) for p in sorted(RAW.rglob("*"))
                 if p.is_file() and p.name not in ("manifest.json", "manifest_stage9.json", "e9_run.log")}
        manifest = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "wall_seconds": round(time.time() - t_all, 1), "only_stage": only,
                    "python": sys.version, "platform": platform.platform(), "e9_exe_sha256": sha256_file(E9),
                    "build_info": (E9.parent / "BUILD_INFO.txt").read_text(encoding="utf-8", errors="replace"), "files_sha256": files}
        (RAW / "manifest_stage9.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log("E9 orchestration finished; run e9_analyse.py next")


if __name__ == "__main__":
    main()
