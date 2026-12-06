"""Campaign E10 orchestration (second micro-architecture + compiler robustness of the constant-time B4 decoder). Prepared 2026-12-06.

Refuses to run unless approval A7 is recorded as APPROVED in 00_Research_Management/APPROVAL_RECORD.md.
Every parameter is fixed by 15_Experiments/E10_protocol.md. Usage: <venv python> -I e10_run.py
"""
import hashlib
import json
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "12_Optimized_Implementation" / "bin_e10"
RAW = ROOT / "16_Raw_Results" / "E10"
E8RAW = ROOT / "16_Raw_Results" / "E8"
E9RAW = ROOT / "16_Raw_Results" / "E9"
APPROVAL = ROOT / "00_Research_Management" / "APPROVAL_RECORD.md"
PROTOCOL = ROOT / "15_Experiments" / "E10_protocol.md"
ANALYSIS = ROOT / "15_Experiments" / "e10_analyse.py"

BUILDS = ["O2", "O3", "Os"]
KSETS = ["768", "1024"]
FSETS = ["640", "976", "1344"]
SYNTH = 2000
CT_START, CT_COUNT, CT_REPS = 2_000_000, 1000, 10
DUDECT_CT = {"O2": 200_000, "O3": 100_000, "Os": 100_000}
DUDECT_REF, DUDECT_RPAD, POOL = 50_000, 50_000, 10_000
FT_START, FT_COUNT, FT_REPS = 3_000_000, 200, 3


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(RAW / "e10_run.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, out=None, need=None):
    """run one command; stop the campaign if it fails or if the expected output file is missing"""
    log("run: " + " ".join(str(a) for a in args))
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if out:
        Path(out).write_text(r.stdout + ("\n--- stderr ---\n" + r.stderr if r.stderr else ""), encoding="utf-8")
    log(f"  exit {r.returncode}: {(r.stdout.strip() + ' ' + r.stderr.strip())[-200:]}")
    if need is not None and not Path(need).exists():
        log(f"expected output {Path(need).name} missing (exit {r.returncode}) - stopping.")
        sys.exit(5)
    return r


def main():
    text = APPROVAL.read_text(encoding="utf-8")
    if not re.search(r"^\|\s*A7\s*\|.*\|\s*APPROVED\s*\|", text, re.M):
        sys.exit("E10 is not approved (A7 is not APPROVED in APPROVAL_RECORD.md). Nothing was run.")
    if RAW.exists() and any(RAW.iterdir()):
        sys.exit("16_Raw_Results/E10 already contains data; refusing to overwrite. Nothing was run.")
    RAW.mkdir(parents=True, exist_ok=True)
    t_all = time.time()
    log("E10 start")

    # stage 0: core types, freeze
    log("=== stage 0: core probe and freeze")
    r = run([BIN / "coreprobe.exe"], out=RAW / "coreprobe.txt")
    cores = {}
    for line in r.stdout.splitlines():
        m = re.match(r"cpu=(\d+) hybrid=(\d) core_type=(\S+) kind=(\S+)", line)
        if m:
            cores[int(m.group(1))] = m.group(4)
    pc = 2 if cores.get(2) == "P" else next((c for c in sorted(cores) if cores[c] == "P"), None)
    ec = next((c for c in sorted(cores) if cores[c] == "E"), None)
    if pc is None or ec is None:
        log(f"core probe did not find both core types (P = {pc}, E = {ec}) - stopping.")
        sys.exit(6)
    CPU = {"P": pc, "E": ec}
    frozen = {"campaign": "E10", "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"), "protocol_sha256": sha256_file(PROTOCOL),
              "analysis_sha256": sha256_file(ANALYSIS), "cpus": CPU, "core_kinds": cores,
              "binaries": {p.name: sha256_file(p) for p in sorted(BIN.glob("*.exe"))}}
    (RAW / "frozen_config.json").write_text(json.dumps(frozen, indent=1), encoding="utf-8")
    (RAW / "frozen_config.sha256").write_text(sha256_file(RAW / "frozen_config.json") + "  frozen_config.json\n")
    log(f"P-core cpu {pc}, E-core cpu {ec}; frozen_config SHA-256 {sha256_file(RAW / 'frozen_config.json')}")

    # stage 1: gate
    log("=== stage 1: gate (bit-exactness of every build)")
    gate = {}
    for b in BUILDS:
        exe = BIN / f"e9_{b}.exe"
        r = run([exe, "fselftest"], out=RAW / f"gate_fselftest_{b}.log")
        gate[f"fselftest_{b}"] = {"exit": r.returncode, "summary": r.stdout.strip()}
        for t in KSETS:
            r = run([exe, "ctcheck", E8RAW / f"cfg_{t}.txt", E8RAW / f"eval_{t}_dump.bin", SYNTH], out=RAW / f"gate_ctcheck_{b}_{t}.log")
            gate[f"ctcheck_{b}_{t}"] = {"exit": r.returncode, "summary": r.stdout.strip()}
    gate["passed"] = all(v["exit"] == 0 for v in gate.values())
    (RAW / "gate.json").write_text(json.dumps(gate, indent=1), encoding="utf-8")
    if not gate["passed"]:
        log("GATE FAILED - nothing further is run. See gate.json.")
        sys.exit(4)
    log("gate passed")

    # stage 2: cost
    log("=== stage 2: cttime")
    for b in BUILDS:
        for cn, cpu in CPU.items():
            for t in KSETS:
                out = RAW / f"cttime_{b}_{cn}_{t}.csv"
                run([BIN / f"e9_{b}.exe", "cttime", E8RAW / f"cfg_{t}.txt", "B4_m2", cpu, CT_START, CT_COUNT, CT_REPS, out], need=out)

    # stage 3: dudect
    log("=== stage 3: dudect")
    for b in BUILDS:
        for cn, cpu in CPU.items():
            for t in KSETS:
                jobs = [("ct", "B4_m2", DUDECT_CT[b]), ("ref", "B4_m2", DUDECT_REF)] + ([("rpad", "RPAD_m2", DUDECT_RPAD)] if b == "O2" else [])
                for impl, codec, n in jobs:
                    out = RAW / f"dudect_{b}_{cn}_{t}_{impl}.csv"
                    run([BIN / f"e9_{b}.exe", "dudect", E8RAW / f"cfg_{t}.txt", codec, impl, cpu, n, POOL, out], need=out)

    # stage 4: FrodoKEM timing on the E-core
    log("=== stage 4: FrodoKEM timing on the E-core")
    for tag in FSETS:
        out = RAW / f"ftime_E_{tag}.csv"
        run([BIN / "e9_O2.exe", "ftime", E9RAW / f"fcfg_{tag}.txt", CPU["E"], FT_START, FT_COUNT, FT_REPS, out], need=out)

    # stage 5: manifest
    log("=== stage 5: manifest")
    files = {str(p.relative_to(RAW)): sha256_file(p) for p in sorted(RAW.rglob("*")) if p.is_file() and p.name not in ("manifest.json", "e10_run.log")}
    manifest = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "wall_seconds": round(time.time() - t_all, 1), "python": sys.version,
                "platform": platform.platform(), "build_info": (BIN / "BUILD_INFO.txt").read_text(encoding="utf-8", errors="replace"),
                "files_sha256": files}
    (RAW / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log("E10 orchestration finished; run e10_analyse.py next")


if __name__ == "__main__":
    main()
