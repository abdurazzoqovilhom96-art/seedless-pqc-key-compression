# R1b — post-hoc diagnostic of the R1 radix-class flag (revision v2, 2026-12-09)

Status: **post-hoc diagnostic**, designed after the R1 radix-class results were seen. It is not part of the frozen R1 protocol and
cannot change the R1 outcome. Its protocol, harness and analysis script are hashed (`R1b_frozen.sha256`) before the first measurement.

## Motivation
Under the frozen R1 protocol, the hardened constant-time decoder (b4ct, build B63FFEFA…) was flagged in the radix class:
max|t| = 5.94 (ML-KEM-768) and 14.62 (ML-KEM-1024), threshold 4.5; class-1 tests (rank 0, top rank, invalid, full record) were not
flagged (ML-KEM-768 complete; ML-KEM-1024 partly complete when this protocol was written).

The R1 harness (`../R1/r1.c`, line 84) decodes the *fixed* input from slot 0 of the input array and *random* inputs directly from a
pool of 10 000 slots of 700 bytes (7 MB). The fixed body therefore stays in the L1/L2 cache, whereas a random body is usually read
from L3 or memory. Radix-class decoding takes about 46 µs (768) and 79 µs (1024), against about 2 ms for class-1 decoding, so a
fixed cache-miss penalty is a much larger fraction of the run time there. This asymmetry is a property of the harness, not of
the decoder. The source code of the radix path (`ct_radix_decode`) contains no secret-dependent branch or memory index on inspection.

## Change
`r1b.c` is identical to `r1.c` except that, in every iteration and for both classes, the selected body is first copied with
`memcpy` into one staging buffer of 700 bytes, and the decoder reads the staging buffer. The copy is outside the timed region.
Build command, compiler, flags, library sources (commit 7b64949, b4ct.c SHA-256 b63ffefa…), tables, CPU (logical CPU 2, Golden
Cove), master string, pool size and analysis script are those of R1.

## Runs (sequential, in this order, per set 768 then 1024)
1. `r1b.exe … radix ct 2 200000 10000` — staged, constant-time decoder (`data/r1_staged_<set>_radix_ct.csv`).
2. `../R1/r1.exe … radix ct 2 200000 10000` — replication of the R1 condition, unstaged (`data/r1_unstaged_<set>_radix_ct.csv`).
3. `r1b.exe … radix ref 2 50000 10000` — staged positive control, reference decoder (`data/r1_staged_<set>_radix_ref.csv`).

## Decision rules (fixed before the first measurement)
Flag: max|t| ≥ 4.5 over raw data and the seven percentile crops (unchanged R1 analysis).
* D1. If (1) is not flagged in both sets, (2) is flagged in both sets and (3) is flagged in both sets: the R1 radix flag is
  attributed to the input-memory asymmetry of the R1 harness. This is supporting evidence, not proof.
* D2. If (1) is flagged in either set: radix-class decoding of b4ct shows statistically detectable timing differences under the
  tested conditions, and the constant-time claim of the paper is restricted to class-1 bodies.
* D3. If (2) is not flagged in a set: the R1 flag did not replicate in that set; both results are reported.
* D4. If (3) is not flagged in a set: the staged test is uninformative for that set.
* Any other combination is reported as inconclusive. The R1 outcome itself is reported unchanged in every case.
