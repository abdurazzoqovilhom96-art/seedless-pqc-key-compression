# R1 — supplementary timing tests for the revision (protocol, written 2026-12-09 before any R1 measurement)

**Status.** New, exploratory campaign added during the v2 revision. It is *not* one of the pre-registered campaigns E8–E11
and it is not externally time-stamped; this file, the harness and the analysis script were written and hashed before the
first measurement (see `R1_frozen.sha256`). Results are labelled `NEW_MEASUREMENT` and apply only to the R1 binary.

**Purpose.** Close gaps named in the review: (i) no timing test of class-2 (radix) bodies, the path in which `gcc -Os`
had introduced a division; (ii) only one fixed input per configuration; (iii) no test of invalid inputs; (iv) no test
of full-record reconstruction.

**Code.** Frozen library sources of commit 7b64949 (`12_Optimized_Implementation/src`, hardened `b4ct.c`,
SHA-256 B63FFEFA…, the version measured in E10). New harness `r1.c` only. Build: GCC 16.2.0 (WinLibs UCRT),
`-O2 -std=gnu11 -march=x86-64-v2`, the E9/E10 `-O2` flags. Tables: `16_Raw_Results/E8/tables/b4_768_396.bin`,
`b4_1024_527.bin` (the evaluated B4 codes).

**Keys.** ML-KEM.KeyGen_internal with (d ‖ z) = SHAKE256("RRC-R1-revision-2026-12-09" ‖ set ‖ i), i = 0, 1, …;
a new master string, so the keys are disjoint from all earlier campaigns. Fixed input = first suitable key (or the
boundary body named below); random pool = the next 10 000 suitable keys.

**Tests** (per set ML-KEM-768 and ML-KEM-1024; logical CPU 2 = Golden Cove core; random interleaving of fixed and random
inputs by a coin flip; 2 000 warm-up iterations discarded; time-stamp counter with LFENCE):

| id | decoder | fixed input | random inputs | measurements |
|---|---|---|---|---|
| radix-ct | b4ct, class 2 | radix body of a long-class key | radix bodies of long-class keys | 200 000 |
| radix-ref | reference B4 (positive control) | as radix-ct | as radix-ct | 50 000 |
| rank0-ct | b4ct, class 1 | rank 0 (boundary) | class-1 bodies of keys | 100 000 |
| ranktop-ct | b4ct, class 1 | rank \|C_1\| − 1 (boundary) | class-1 bodies of keys | 100 000 |
| invalid-ct | b4ct, class 1 | rank \|C_1\| (invalid, rejected) | valid class-1 bodies of keys | 100 000 |
| full-ct | b4ct + reconstruction of dk | class-1 record, fixed (rho, z) | class-1 bodies with the same (rho, z) | 100 000 |

The public part (rho, z) is held fixed in `full-ct` so that only secret data varies.

**Analysis** (unchanged from E9/E10, `r1_analyse.py`): Welch's t on the raw data and on crops at the 50, 60, 70, 80, 90, 95
and 99th percentile of all measurements; a configuration is flagged if |t| ≥ 4.5 for any crop. Additionally reported:
|t| on the first 25 %, 50 % and 100 % of the measurements (trace-count sensitivity), medians and decoder failures.

**Interpretation rules fixed in advance.** A flag in a ct test is reported as detected leakage of that configuration.
No flag is reported as "no leakage detected under these conditions", never as proof of absence. A positive control that is
not flagged makes the corresponding ct non-detection uninformative. In `invalid-ct` a flag would indicate that rejection
timing differs from valid decoding (the decoder is designed to finish the full computation before rejecting).
