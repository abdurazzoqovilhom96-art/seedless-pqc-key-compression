# Campaign E10 — second micro-architecture and compiler-robustness of the constant-time B4 decoder (protocol, frozen before running)

Prepared 2026-12-06. **Runs only after approval A7** (row in `00_Research_Management/APPROVAL_RECORD.md`; checked by `e10_run.py`).

## 1. Purpose

E9 measured the constant-time B4 decoder (b4ct) on one core type (Golden Cove P-core of an Intel i5-13400F) and one build (gcc -O2).
A reviewer will ask whether (a) the constant-time property and (b) the cost hold on a different micro-architecture and with different
compiler optimisation. Preparing E10 already found one problem by static inspection: with gcc **-Os** the former b4ct compiled the
divisions by 5^13 and by 5 into **DIV instructions on secret data**. b4ct.c was hardened (explicit reciprocal multiplication; old
version in `12_Optimized_Implementation/archive_pre_E10/`). The hardened code has **0 DIV/IDIV at -O2, -O3 and -Os** and passes the
synthetic bit-exactness checks at all three levels (24 250 checks per set, 0 failures). E10 measures the hardened code.

Second micro-architecture: the i5-13400F is a hybrid part with 6 Golden Cove P-cores and 4 **Gracemont E-cores** (different
micro-architecture: different pipeline, multiplier and divider). The core type of each logical CPU is identified at run time with
CPUID leaf 0x1A (`coreprobe.exe`), not assumed. This gives a second micro-architecture without new hardware or new software. A
different vendor (AMD) or ISA (ARM) is not available on this machine; E10 does not claim them.

## 2. Configurations

builds B ∈ {O2, O3, Os} (`bin_e10/e9_<B>.exe`, flags in `bin_e10/BUILD_INFO.txt`, gcc 16.2.0, -march=x86-64-v2) ×
cores C ∈ {P, E} (P: logical CPU 2 if it is a P-core, else the first P-core; E: the first E-core reported by coreprobe) ×
sets ∈ {ML-KEM-768, ML-KEM-1024} (frozen E8 configuration files and tables, read-only).

## 3. Stages (`e10_run.py`)

0. Approval guard (A7). Run coreprobe; select P and E CPUs (abort if no E-core is found). Freeze `frozen_config.json` with the SHA-256
   of this protocol, `e10_analyse.py`, every binary and the selected CPUs.
1. **Gate** (per build): `fselftest`; `ctcheck` for 768 and 1024 on the 1000 E8 evaluation records plus 2000 synthetic vectors. Any
   failure stops E10 (nothing further runs).
2. **Cost** (per build × core × set): `cttime`, keys [2 000 000, 2 001 000), 10 repetitions (as E9).
3. **dudect** (per build × core × set): CT decoder, fixed key 3 000 000, pool 10 000, n = 200 000 for O2 and 100 000 for O3/Os.
   Positive controls on the same build and core: reference B4 decoder n = 50 000 (all builds), R-PAD decoder n = 50 000 (O2 only).
4. FrodoKEM codec timing on the E-core (O2 build, E9 frozen configs, keys [3 000 000, 3 000 200), 3 repetitions).
5. Manifest (SHA-256 of every raw file).
All timing runs are sequential and pinned to one logical CPU (no parallel jobs).

## 4. Pre-registered analysis and verdicts (`e10_analyse.py`)

dudect statistic exactly as in E9: Welch t between fixed and random classes, crops {none, 50, 60, 70, 80, 90, 95, 99}, max |t|,
threshold 4.5. For each configuration c = (build, core):
* LEAK(c): CT decoder max |t| ≥ 4.5 in either set.
* POWER(c): reference-decoder control max |t| ≥ 4.5 in at least one set (otherwise c is INCONCLUSIVE).
* COST(c): ML-KEM-768 full-record CT decode median ≤ 10 ms (E8/E9 limit) and 0 failures.
Overall: **P-SUCCESS** if no configuration leaks, every configuration has POWER and COST; **P-LEAK** if any configuration leaks (the
leaking configurations are listed; the result is reported, not hidden); **P-PARTIAL** otherwise. Also reported: E/P cost ratios and
the FrodoKEM E-core timings. No multiple-testing correction is applied, as in E9 (stated as a limitation). Criteria cannot be changed
after the run; raw data are preserved.

## 5. Resources

Estimated wall time 2.5–3.5 h (upper bound 5 h); disk < 0.2 GB; one pinned process at a time. Keys are research keys from the E8/E9
deterministic masters (no operational keys). No downloads, no new dependencies.
