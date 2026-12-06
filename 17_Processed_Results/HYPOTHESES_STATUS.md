# Status of the pre-registered hypotheses (after E1–E6, 2026-12-04)

| ID | Hypothesis (short) | Outcome | Evidence |
|---|---|---|---|
| H1 | Byte-exact reconstruction of every input; exact sizes for honest keys | **Supported** (Python: 600 000 keys + ≈ 980 000 test checks; C: 600 000 keys + differential tests; 0 failures) | E1, E1C |
| H2 | Generic/cross-domain compressors gain ≤ 2% on every key type | **Falsified for ML-DSA-65 sk** (brotli-11: 5.51%); holds for all other key types (≤ 0.58%; mostly expansion) | E2 |
| H3 | Decompression faster than KeyGen in the same code base (median) | **Supported** (ratio 0.80–0.93) | E3 |
| H4 | No secret-dependent timing in B1 (dudect + inspection) | **Supported within method limits** (max \|t\| 2.31 after removing a harness confound; no secret-dependent DIV) — not a proof | E4 |
| H5 | B3 sizes 494/632 B at ≥ 10× B1 coder cost | Sizes **confirmed**; cost expectation **not met** (≈ 4–5×) → B3 is a practical candidate | E5 |
| H6 | Capped rANS (B2) within 1% of B3, ≤ 3× B1 cost | **Falsified** (514 vs 494 B for ML-KEM-768); B2 rejected; uncapped variable-length rANS reaches 458 B mean (length leaks) | E5b |
| H7 | Public-key radix codec: exact sizes, decoding < 5% of Encaps | **Supported** (785/1161/1537 B incl. header; 2.0–2.7% of Encaps) | E2, E3 |

Negative/unexpected results are kept and reported (FAILED_EXPERIMENTS.md, E2/E5 summaries).
