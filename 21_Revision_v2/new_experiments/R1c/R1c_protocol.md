# R1c — staged-harness re-test of the constant-time decoder (revision v2, 2026-12-09)

Status: **post-hoc check**, designed after the second-pass review (`reports/second_pass_review.md`, findings SP-03, SP-04, SP-05,
SP-08) and after the E9, E10, R1 and R1b results were known. It does not change any earlier outcome: E9, E10, R1 and R1b are
reported as they were measured. This protocol, the harness, the three binaries, the run script, the analysis script and the
decision script are hashed (`R1c_frozen.sha256`) before the first measurement; the smoke-test outputs in `smoke/` are not data.

## Why
1. Every class-1 non-detection reported so far (E9, E10, R1 rank0/ranktop/invalid/full) was measured with a harness in which the
   fixed input is read from one cache-resident slot and random inputs from a 7 MB pool (`e9.c` dudect mode and `r1.c`). R1b showed
   that this asymmetry can produce a flag of either sign (R1: +5.94 for ML-KEM-768, −14.62 for ML-KEM-1024; both disappeared when
   staged). An offset of this kind can also hide a real difference, so the earlier non-detections need a test without it.
2. R1 had no positive control for its class-1 tests (SP-04).
3. All earlier runs used the same coin sequence (fixed xorshift seed, SP-05).
4. The R1b positive control used one quarter of the sample size of the test it validated and was weak (SP-08).

## Harness
`r1c.c` = `../R1b/r1b.c` (both classes are copied into one 700-byte staging buffer outside the timed region; the decoder reads
the staging buffer) with three changes: a new key master string `RRC-R1c-revision-2026-12-09` (keys disjoint from all earlier
campaigns), a per-run seed argument for the coin sequence, and the seed in the CSV header. Mode `key`: fixed input = class-1 body
of the first suitable key, random inputs = class-1 bodies of the next 10 000 keys (the E9/E10 test design with new keys). Modes
`rank0`, `ranktop`, `invalid`, `full`, `radix`: as in R1. Library sources: commit 7b64949, b4ct.c SHA-256 B63FFEFA… (the version
measured in E10 and R1). Builds: gcc 16.2.0, the E10 flags at -O2, -O3 and -Os (`BUILD.txt`; 0 DIV/IDIV in b4ct at each level).
Timing: time-stamp counter with LFENCE, 2 000 warm-up iterations discarded, high priority, one pinned logical CPU.
Cores: logical CPU 2 (Golden Cove P-core) and logical CPU 12 (Gracemont E-core), as in E10, re-checked with `coreprobe.exe` at run
time; the run aborts if CPU 12 is not reported as an E-core.

## Runs (sequential, one pinned process at a time, in this order; seed = run number, starting at 101)
A. Key matrix, for build ∈ {O2, O3, Os} × core ∈ {P, E} × set ∈ {768, 1024}:
   A1 `key ct` (b4ct), n = 100 000; A2 `key ref` (reference B4 decoder, positive control), n = 100 000.
B. Class-1 special inputs, build O2, core P, set ∈ {768, 1024}: `rank0`, `ranktop`, `invalid`, `full`, all `ct`, n = 100 000.
C. Radix class, build O2, core P, set ∈ {768, 1024}: C1 `radix ct`, n = 200 000; C2 `radix ref`, n = 200 000 (equal size).
Pool 10 000 for every run. Output: `data/r1_<build>_<core>_<set>_<mode>_<impl>.csv`.

## Analysis (unchanged)
`r1_analyse.py` (byte-identical to the R1/R1b script): Welch t on the raw data and on crops at the 50, 60, 70, 80, 90, 95 and
99th percentiles; flag if max|t| ≥ 4.5; also |t| on the first 25 / 50 / 100 % of the data and medians.

## Decision rules (fixed before the first measurement; applied by `r1c_decide.py`)
A run is **invalid** if its CSV reports `unexpected_results` ≠ 0 or fewer measurements than planned; invalid runs are reported
and do not count as evidence either way.
* Key configuration c = (build, core, set): **LEAK** if A1 is flagged; otherwise **NOT_DETECTED** if A2 is flagged; otherwise
  **UNINFORMATIVE**.
* Special input (O2, P, set, mode): **LEAK** if the ct run is flagged; otherwise **NOT_DETECTED** if A2 of (O2, P, set) is
  flagged; otherwise **UNINFORMATIVE**.
* Radix (O2, P, set): **LEAK** if C1 is flagged; otherwise **NOT_DETECTED** if C2 is flagged; otherwise **UNINFORMATIVE**.
* Class-1 summary: **SUPPORTED** if all 20 class-1 entries (12 key, 8 special) are NOT_DETECTED; **LEAK_FOUND** if any is LEAK
  (the entries are listed); otherwise **PARTIAL** (the UNINFORMATIVE entries are listed).
* Radix summary: **NOT_DETECTED** if both sets are NOT_DETECTED; **LEAK_FOUND** if either set is LEAK; otherwise **INCONCLUSIVE**.

Wording in the paper: LEAK → "detected timing difference under the staged harness (post-hoc test R1c)"; NOT_DETECTED → "no
difference detected under the staged harness", never "constant time proven". A radix NOT_DETECTED does not remove the R1 flag; both
are reported. No correction for multiple testing (20 class-1 and 2 radix ct runs, 8 statistics each), as in E9/E10; the threshold
4.5 is kept so the results are comparable.

## Resources
Estimated wall time about 3 h; disk < 0.1 GB; research keys only; no downloads, no new dependencies.
