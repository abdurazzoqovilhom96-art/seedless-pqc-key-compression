# E8 — post-hoc notes (written after the results; NOT part of the pre-registered analysis)

The pre-registered outputs `E8_results.json`, `E8_summary.md` and `E8_mean_bytes.svg` were produced by the frozen
`e8_analyse.py` and are left unchanged. Nothing below changes the classification (FULL SUCCESS); it explains and
qualifies results.

## 1. The two "rejected" class-frequency tests for ML-KEM-1024 are a numerical artefact of the analysis script

`E8_summary.md` reports "14 tests, 2 rejected" for ML-KEM-1024. Both rejected tests are for codec **B3R** (classes 0 and 1),
with z = ∓1.56·10^142. Cause: `b4_exact_design.layers` works in floating point. For the B3R layer (2^4535 most probable digit
vectors) the remaining probability mass is computed as 1 − (sum) = −1.56·10^−13 instead of the exact value 2^−129.5137
(≈ 1.03·10^−39, `05_Mathematical_Adaptation/b4_exact_tail.json`). The expected count becomes −1.6·10^−8, the binomial
variance is negative and is clamped to 10^−300 by the script, which produces the huge z. The observation (100 000 in class 0,
0 in class 1) agrees exactly with the exact probabilities. The same float artefact was recorded as [W] in
`09_Formal_Mathematical_Model/audit_2026-12-05.md`.
Class-frequency tests are descriptive in the protocol and do not enter the classification rule; all 26 other B4 tests
(both sets) are not rejected (smallest p = 0.085), and all R-PAD class frequencies lie inside the model intervals.

## 2. Reading of the main result

* B4 beats matched R-PAD on every configuration measured, by 3.83–3.89 B per key at equal m with each codec's own frozen
  lengths, 5.8–9.7 B at identical lengths. At m = 2, B4 is never longer than R-PAD on any of the 200 000 keys.
* The relative gain is small: 0.83% (ML-KEM-768, m = 2) and 0.65% (ML-KEM-1024, m = 2) of the record.
* R-PAD with one more length (m = 3) is smaller than B4 with m = 2 by 0.24 B (768) and 1.11 B (1024). Hence, in bytes
  alone, B4's m = 2 advantage can be bought back by R-PAD at the price of log2(3) − 1 ≈ 0.58 bit of extra length leakage.
* Cost: B4 decoding is 6.2× (768) / 6.7× (1024) slower than R-PAD (0.53 ms vs 0.084 ms; 0.91 ms vs 0.136 ms, full record
  including dk reconstruction), but far inside the pre-registered limits (10 ms median, 25 ms p99). Peak memory is
  +1.6 MiB (768, m = 2) / +2.4 MiB (1024, m = 2); m = 4 needs +4.8 / +7.3 MiB (three table layers).
* Measured means agree with the exact ideal-model predictions to within the CI: B4_m2 462.696 B (exact 462.7231),
  B4_m4 457.176 (457.1851), 1024: 594.385 (594.3574), 587.689 (587.6386).
* Scope: one machine (i5-13400F, Windows 11, GCC 16.2.0 -O2), deterministic research keys (no operational keys), timing
  is evidence only, B4 is not constant-time; no IND-CCA statement is derived from the length-leakage bound.
