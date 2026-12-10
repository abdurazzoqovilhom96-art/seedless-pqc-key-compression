# Reproducing the results

All experiments were run on an Intel Core i5-13400F (Golden Cove performance cores, Gracemont efficiency cores) under Windows 11,
with GCC 16.2.0 (WinLibs, MinGW-w64 UCRT) and Python 3.13. The timing harnesses use Win32 calls for thread pinning and the
time-stamp counter, so the timing campaigns run as published only on Windows/x86-64. Size and correctness results are
platform-independent.

## 0. Setup

```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
powershell -File 12_Optimized_Implementation/build.ps1     -Gcc <path to gcc.exe>
powershell -File 12_Optimized_Implementation/build_e8.ps1  -Gcc <path to gcc.exe>
powershell -File 12_Optimized_Implementation/build_e9.ps1  -Gcc <path to gcc.exe>
powershell -File 12_Optimized_Implementation/build_e10.ps1 -Gcc <path to gcc.exe>
powershell -File 12_Optimized_Implementation/build_e11.ps1 -Gcc <path to gcc.exe>   # writes bin_e11_rebuild/ (see section 4, point 6)
```

The build scripts write `BUILD_INFO.txt` and a static scan of the constant-time object code for `DIV`/`IDIV` instructions.
Compare them with the committed files and binary hashes.

## 1. Regenerating the headline numbers and figures from the committed data

```
.venv\Scripts\python -I analysis/tools/extract_numbers.py        # -> analysis/build/numbers.json (+ numbers.tex)
.venv\Scripts\python -I analysis/tools/make_figures.py <pdflatex>  # -> analysis/src/figs/Figure_1..9.pdf
```

Every value carries the path of its source file in `numbers.json`.

## 2. Correctness (E1, E1C)

```
.venv\Scripts\python -I 18_Correctness_Validation/test_primitives_kat.py .   # NIST ACVP vectors (14_Datasets/)
.venv\Scripts\python -I 18_Correctness_Validation/test_codec.py . 1000      # ≈ 10^6 unit/boundary/malformed-input checks
.venv\Scripts\python -I 15_Experiments/e1_campaign.py . 100000 12            # workspace root, keys per set, processes
.venv\Scripts\python -I 18_Correctness_Validation/make_c_vectors.py . 100 c_vectors.txt
12_Optimized_Implementation/bin/rrc_selftest.exe c_vectors.txt 100000
```

## 3. Baselines, latency, timing, fixed-length codes, ablation (E2–E7)

The scripts `15_Experiments/e2_baselines.py`, `e3_latency_reference.py`, `e5_topset.py`, `e5b_rans.py` and `e6_ablation.py`, and the C
harnesses `rrc_bench.exe` (E3) and `rrc_ctest.exe` (E4), document their arguments in their headers. `analyse_e3_e4.py` reproduces the
E3/E4 tables.

## 4. Frozen-protocol campaigns (E8, E9, E10, E11)

These campaigns were called "pre-registered" earlier. Their protocols were hashed locally before data collection but not deposited
with an external registry. Each campaign has a frozen protocol (`15_Experiments/E8_protocol.md`, `E9_protocol.md`, `E10_protocol.md`, `E11_protocol.md`), an
orchestrator (`e8_run.py`, `e9_run.py`, `e10_run.py`, `e11_run.py`) and an analysis script (`e*_analyse.py`). The analysis checks the SHA-256 of the protocol and
of itself against the frozen configuration and reports INVALID on any change.

Before re-running a campaign, note the following:

1. **Approval guard.** The orchestrators refuse to run unless the corresponding row is marked APPROVED in
   `00_Research_Management/APPROVAL_RECORD.md`. This is the research-governance mechanism used during the study. The file in this
   repository is a minimal re-run version that marks the campaigns as approved for replication.
2. **No overwriting.** The orchestrators refuse to overwrite existing results. Move the committed `16_Raw_Results/E8|E9|E10|E11` folders
   aside first. Keep them: they are the reference for comparison.
3. **Official FrodoKEM KAT files (E9).** The files `PQCkemKAT_19888_shake.rsp`, `PQCkemKAT_31296_shake.rsp` and
   `PQCkemKAT_43088_shake.rsp` are not redistributed here. `e9_run.py` downloads them from the official repository
   `https://github.com/microsoft/PQCrypto-LWEKE` (folder `FrodoKEM/KAT/`). Their SHA-256 hashes are recorded in
   `16_Raw_Results/E9/kat_files.json`.
4. **Raw FrodoKEM key dumps** (`16_Raw_Results/E9/rawsk_*.bin`, used for the generic-compressor comparison) are omitted because of
   their size. They are regenerated deterministically by the E9 orchestrator.
5. **Duration** (on the machine above): E8 about 1–2 h, E9 about 1 h plus 25 min for the dudect stage, E10 about 3 h, E11 about
   2 h. The launchers `run_E9.cmd`, `run_E10.cmd` and `run_E11.cmd` start the campaigns in a separate console window.
6. **E11 specifics.** Build the harness DLL with `12_Optimized_Implementation/build_e11.ps1 -Gcc <gcc> -Out bin_e11` (the committed
   `bin_e11/e11.dll` is the measured binary). `15_Experiments/e11_lib.py` loads it through `ctypes`; if Windows cannot find the
   MinGW runtime, put the MinGW `bin` folder on `PATH` or set `GCC_BIN` in that file. E11 reads the codec configurations
   `16_Raw_Results/E8/cfg_*.txt` and `16_Raw_Results/E9/fcfg_*.txt` (adjust the absolute table paths in `cfg_*.txt` to your
   checkout) and the official FrodoKEM KAT files in `16_Raw_Results/E9/kat/` (see point 3). It needs the Python package
   `kyber-py` (`requirements.txt`) for its gate. The SQLite databases it writes to `16_Raw_Results/E11/work/` (about 240 MB) are not
   committed.

## 5. Second verification round (`21_Revision_v2/`)

```
.venv\Scripts\python -I 21_Revision_v2/tools/make_numbers_rev.py                     # every number of the current version
.venv\Scripts\python -I 21_Revision_v2/tools/make_figures_rev.py <pdflatex>          # Figure_1..9 of the current version
.venv\Scripts\python -I 21_Revision_v2/checks/g2_exact.py <out.json>                 # exact type-class model (about 6 min)
.venv\Scripts\python -I 21_Revision_v2/checks/g2_stats.py . 21_Revision_v2/checks/g2_exact.json <out.json>
.venv\Scripts\python -I 21_Revision_v2/checks/g4_sqlite_pages.py 16_Raw_Results/E11 <scratch dir> <out.json>
```

- The timing tests R1, R1b and R1c have run scripts, frozen hash lists and decision rules in
  `21_Revision_v2/new_experiments/`.
- Their scripts are kept byte-identical to the versions that were run, so the paths at their top refer to the original working
  directory. See `21_Revision_v2/README.md` for how to adjust them.
- The regression tests, with their build commands and logs, are in `21_Revision_v2/regression/`.

## 6. Integrity

- Each campaign folder contains `manifest.json` with the SHA-256 of every output file. Files omitted from this repository
  (points 3, 4 and 6 of section 4) are listed in the manifests but not present; all other entries verify.
- `21_Revision_v2/MANIFEST.sha256` covers every file of the second verification round.
