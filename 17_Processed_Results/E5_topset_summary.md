# E5 — Coder alternatives after the residual transform: B3 (optimal fixed length), B2 (capped exact rANS), and the
# uncapped exact-model rANS (variable length), measured

Raw: `16_Raw_Results/E5/e5_topset.json`, `16_Raw_Results/E5/e5b_rans.json`. Python reference implementations.

## B3 — optimal fixed-length top-set code (200 keys per set)
| Set | L (bits, λ = 128) | Code size | Escaped | Round trip | Table classes | Precompute | rank / unrank (median) | B1 radix pack / unpack |
|---|---|---|---|---|---|---|---|---|
| ML-KEM-768 | 3432 | **494 B** | 0 | 200/200 | 535 159 | 41 s | 1.88 / 2.03 ms | 0.42 / 0.49 ms |
| ML-KEM-1024 | 4535 | **632 B** | 0 | 200/200 | 894 830 | 120 s | 2.88 / 3.06 ms | 0.60 / 0.68 ms |
(timed while E1 occupied 12 cores — preliminary.) 3.7% / 4.7% smaller than B1; coder cost ≈ 4–5× B1's radix step
(H5's ≥ 10× expectation not met → B3 is a practical candidate); needs a 0.5–0.9 M-entry big-integer table and is not constant-time.

## B2 — static rANS with the exact dyadic CBD table, capped to a fixed length (1 000 keys per set)
Cap from the self-information threshold T with P[I(x) > T] ≤ 2⁻¹²⁸ (exact type classes for η = 2; Chernoff bound for η = 3)
plus the measured rANS overhead (24.0–32.0 bits above I(x), matching the 31-bit analytical bound).

| Set | T (bits) | B2 fixed size | B1 | B3 | Round trip | Over cap |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 2830 (Chernoff, loose) | 423 B | 425 B | — | 1000/1000 | 0 |
| ML-KEM-768 | 3559.6 (exact) | **514 B** | 513 B | 494 B | 1000/1000 | 0 |
| ML-KEM-1024 | 4662.5 (exact) | 652 B | 663 B | 632 B | 1000/1000 | 0 |

**H6 falsified**: B2 is not within 1% of B3 (514 vs 494 B); for ML-KEM-768 it is even larger than B1. Reason (now understood):
a probability-threshold cap must cover every sequence with I(x) ≤ T, and T exceeds the counting length L of the top set by
≈ λ bits (3559.6 − 3432 ≈ 128), so capped entropy coding cannot approach the optimal fixed length. **B2 is rejected** as a
fixed-length design (Pareto-dominated by B1 and B3).

## Uncapped exact-model rANS (variable length) — the best variable-length coder after the transform
| Set | Mean size | Min–max | Model-entropy bound (incl. header) | brotli-11 after transform (E2) | B1 (fixed) |
|---|---|---|---|---|---|
| ML-KEM-512 | **367.0 B** | 355–378 | 363.7 | 381.3 | 425 |
| ML-KEM-768 | **458.3 B** | 445–472 | 454.9 | 482.6 | 513 |
| ML-KEM-1024 | **588.2 B** | 576–602 | 584.8 | 618.3 | 663 |
Within 0.6–0.9% of the entropy bound, 3.8–5.0% smaller than the best generic coder, 10.7–13.6% smaller than B1, ≈ 0.2–0.3 ms
encode/decode in Python. Its length varies with the secret (it reveals I(x) to within one byte), so it is **not** a
drop-in replacement for the fixed-length default; it is the right choice only where the compressed length is not observable
by an adversary or is padded by an outer layer.

## Resulting coder recommendation (evidence-based)
* Fixed-length, constant-time-friendly default: **B1** (simplest; 513 B for ML-KEM-768).
* Fixed-length minimum: **B3** (494 B), at higher cost and without a constant-time implementation.
* Variable-length minimum: **exact-model rANS** (458 B mean), with explicit length-leakage caveat.
* B2: rejected.
