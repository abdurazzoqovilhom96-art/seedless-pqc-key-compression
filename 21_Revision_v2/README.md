# 21_Revision_v2 — second verification round (2026-12-09/10)

This folder holds the evidence from a second verification round of the work. The round was run after an independent review.
It re-checked every claim against the data, corrected wording that the data did not support, and added new measurements.
The round was done by an AI agent (Claude) on the authors' instruction. **No human reviewer has verified it yet.**

The earlier campaigns E1–E11 are not changed. Their files elsewhere in this repository are kept exactly as they were measured.
Statements in their summaries that this round corrected are listed in [`CORRECTIONS.md`](CORRECTIONS.md).

## Contents

| Path | What it is |
|---|---|
| `new_experiments/R1/` | **R1**, a new timing campaign with a frozen protocol, a harness, the measured binary, raw CSVs, analysis and manifest. It tests the constant-time B4 decoder `b4ct` on input types not tested before: rank 0, top rank, invalid bodies, full-record decoding and radix-class (long) bodies. |
| `new_experiments/R1b/` | **R1b**, a post-hoc diagnostic of the R1 radix-class flag: the R1 harness compared with a staged harness. |
| `new_experiments/R1c/` | **R1c**, a post-hoc staged re-test of every class-1 result and of the radix class. It covers 3 builds × 2 core types × 2 parameter sets, the R1 input types and the radix class, with new keys, per-run seeds and a control in every configuration. Decision files: `data/R1c_decision.{json,txt}`. |
| `checks/` | Exact recomputations from the archived data: the type-class model, the one-to-one optimum, the B3R tails and the key gap (`g2_exact`); confidence intervals, H(J) intervals, zero-failure bounds and the ablation (`g2_stats`); a page-by-page rebuild of the E11 SQLite databases (`g4_sqlite_pages`); and the optimal three-length code (`g2_m3`). |
| `regression/` | Regression tests of the decoder: an exhaustive small-N differential test, division tests, a `DIV`/`IDIV` scan at -O2/-O3/-Os, gcov coverage, stack usage, ACVP vectors through the C library, and a sanitizer fuzz test. Logs are included. |
| `tools/make_numbers_rev.py` | Computes every number of the revised paper from the result files: `numbers_rev.tex`, with the source of each value in `numbers_rev_sources.json`. |
| `tools/make_figures_rev.py` | Generates the nine figures of the revised paper (TikZ/pgfplots) from the result files. |
| `numbers_original.json` | The frozen ledger of the numbers of the first version, read by `make_figures_rev.py`. |
| `numbers_rev.tex`, `numbers_rev_sources.json` | Output of `make_numbers_rev.py`: 674 values. |
| `CORRECTIONS.md` | Statements of the first version, and of the older summaries in this repository, that were corrected or narrowed. |
| `MANIFEST.sha256` | SHA-256 of every file in this folder. |

## Results of the new timing tests

All three tests use dudect-style fixed-versus-random Welch t-tests. Each test reports the largest |t| over the raw data and seven
upper crops, and |t| ≥ 4.5 counts as a flag. `b4ct` is the hardened build that was also measured in E10
(`12_Optimized_Implementation/src/b4ct.c`, SHA-256 `b63ffefa…`). "Class 1" means short records, the compact body used by about
96.5% of honest keys. The "radix class" means long records, used by about 3.5% of honest keys.

| Test | What | Result |
|---|---|---|
| R1 (frozen, Golden Cove, -O2) | class 1: rank 0, top rank, invalid body, full record | not flagged; largest \|t\| = 3.04. Invalid bodies took as long as valid ones. 1.3 million timed calls, all correct. R1 had no positive control for these tests. |
| R1 | radix class | **flagged**: 5.94 (ML-KEM-768) and 14.62 (ML-KEM-1024); the reference decoder was flagged too |
| R1b (post-hoc) | radix class, R1 harness vs staged harness | R1 harness: flag replicated (8.05, 17.82). Staged harness: not flagged (2.40, 2.03), but the staged positive control was too weak. **Inconclusive** under its frozen rules. |
| R1c (post-hoc, staged) | class 1: 12 build × core × set configurations + the four R1 input types per set | **not detected in 20 of 20 entries**; largest \|t\| = 2.31. The reference decoder was flagged in every configuration (14.41–440.90). |
| R1c | radix class | **flagged**: 10.85 (ML-KEM-768) and 5.34 (ML-KEM-1024); reference decoder 9.22 and 25.13 |

**What the R1c radix result means.** At the crop with the largest |t|, the class means differ by 2.1 ns (ML-KEM-768) and 1.8 ns
(ML-KEM-1024). That is about 5.3 and 4.5 clock cycles, against median decoding times of 45.2 and 79.5 µs.
- The flags appear only with the full sample of 200 000 measurements. On the first 25% and 50%, max |t| was 2.86 / 1.39 for
  ML-KEM-768 and 2.77 / 3.31 for ML-KEM-1024.
- For ML-KEM-768 the sign is the opposite of R1.
- We have not found the cause.
- R1 and R1c detected the difference with two different harness layouts, so it cannot be explained by the R1 memory layout alone.

**Consequence.** The constant-time claim for `b4ct` covers class-1 (short) bodies only. A deployment that needs constant-time
loading of every key must treat radix-class decoding as leaking until the cause is found and removed.

**Why R1c was needed.** The earlier harness (E9 dudect mode, E10, R1) read the fixed input from one cache-resident slot and the
random inputs from a pool of about 7 MB. R1 and R1b show that this asymmetry can produce a difference of either sign, so it can
also hide one. R1c therefore copies both input classes into one staging buffer outside the timed region.

## Integrity

- The frozen files of each test are hashed in `R1_frozen.sha256`, `R1b_frozen.sha256` and `R1c_frozen.sha256`. These files are the
  protocol, the harness source, the binaries, the run script and the analysis and decision scripts. They were hashed before the
  first measurement. The raw CSVs are covered by `data/manifest.sha256` in each folder.
- These files are kept **byte-identical** to the ones that were run. They therefore still contain the relative paths of the
  original working directory: this repository was at `../../../25_GitHub_Repository/seedless-pqc-key-compression` and the Python
  environment at `../../../.venv`, both relative to each test folder.
- The hash lists also cover three library files: `12_Optimized_Implementation/src/b4ct.c` and the two code tables in
  `16_Raw_Results/E8/tables/`. Their hashes match the files in this repository.
- To verify a test folder, run `sha256sum -c` there. The library entries will fail to open at the old path; check them with the
  repository paths instead.

## Reproducing

From the repository root (Python 3.13, run with `-I`):

```
python -I 21_Revision_v2/tools/make_numbers_rev.py                      # -> 21_Revision_v2/numbers_rev.tex (+ _sources.json)
python -I 21_Revision_v2/tools/make_figures_rev.py <path to pdflatex>    # -> 21_Revision_v2/figures/Figure_1..9.{tex,pdf}
python -I 21_Revision_v2/checks/g2_exact.py 21_Revision_v2/checks/g2_exact.json
```

- In these two tools only the path constants were adapted to the repository layout.
- On 2026-12-10 both were run in this repository. They reproduced the paper's `numbers_rev.tex`, `numbers_rev_sources.json` and
  all nine figure sources byte for byte.
- `g2_stats.py` and `g4_sqlite_pages.py` take their input paths as arguments (see their headers).
- The regression tests were built with gcc 16.2.0 (WinLibs, MinGW-w64 UCRT). The fuzz test was built with gcc 13.3 on Linux with
  AddressSanitizer and UndefinedBehaviorSanitizer. The exact commands are in the logs and in the headers of the `.c` files.

**Timing tests.** `run_R1.sh`, `run_R1b.sh` and `run_R1c.sh` were run in Git Bash on the machine described in
`docs/REPRODUCING.md`.
- R1 and R1b pin the measuring thread to logical CPU 2, a Golden Cove core.
- R1c uses CPU 2 and CPU 12 (a Gracemont core). It checks the core types with
  `12_Optimized_Implementation/bin_e10/coreprobe.exe` before measuring.
- To rerun a test here, adjust the paths at the top of its run script (`T=`, `PROBE=`, the venv path) to the repository layout.
  Timing results depend on the machine: a rerun elsewhere reproduces the procedure, not the numbers.

## Not included

- The manuscript and the review reports of this round. The protocols cite some of them, for example `reports/second_pass_review.md`.
  The corrections they led to are summarized in `CORRECTIONS.md`.
- `checks/lit/`, the fetched copies of FIPS 203 and three IACR ePrint papers that were used to check citations. These are
  third-party documents.
- Object files (`*.o`, ignored by `.gitignore`). The disassembly listings (`*.dis`) of the DIV scan are included.
