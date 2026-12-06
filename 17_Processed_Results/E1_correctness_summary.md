# E1 — Correctness campaign (Python reference implementation), measured

Raw: `16_Raw_Results/E1/` (`primitives_kat.json`, `test_codec_summary.json`, `e1_campaign_1000.json`, `e1_campaign_100000.json`,
`e1_campaign_100000.log`).

## 1. Primitive validation
* NIST ACVP keyGen vectors (official, `14_Datasets/D2_NIST_ACVP`, SHA-256 recorded): ML-KEM 75/75, ML-DSA 75/75 exact.
* Independent implementations (kyber-py 1.2.0, dilithium-py 1.5.1): 90/90 ML-KEM and 90/90 ML-DSA key pairs identical.

## 2. Test suite (`18_Correctness_Validation/test_codec.py`) — 0 failures in ≈ 980 000 checks
Exhaustive radix layer on reduced domains (all digit vectors; canonical acceptance over all code words ≤ 2 bytes), honest
and ACVP keys for all codec variants, comparison with an independent oracle (kyber-py/dilithium-py arithmetic + bit-string
radix), boundary keys (s, e ∈ {all +η, all −η, all 0, alternating}), malformed inputs (random bytes, non-canonical ŝ and t̂
fields, corrupted H(ek), non-small s, non-small e with a consistent hash, out-of-range ML-DSA fields, corrupted t0/tr) — all
escaped and reproduced byte-exactly — rejection tests (truncation, extension, wrong set, unknown variant, out-of-range block,
strict-mode escape of a structured key) and interoperability (decapsulation and signing with decompressed keys in the independent
implementations). One defect was found in the *oracle* (not the codec) and fixed (`FAILED_EXPERIMENTS.md`).

## 3. D1 campaign: 100 000 research keys per parameter set (600 000 keys)
| Set | Keys | Structured branch | B1 round trip exact | B1 size exact | B0 + B1-joint round trip (every 10th key) | Secrets = independent sampler (every 10th key) |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 100 000 | 100 000 | 100 000 | 100 000 (425 B) | 10 000 / 10 000 | 10 000 / 10 000 |
| ML-KEM-768 | 100 000 | 100 000 | 100 000 | 100 000 (513 B) | 10 000 / 10 000 | 10 000 / 10 000 |
| ML-KEM-1024 | 100 000 | 100 000 | 100 000 | 100 000 (663 B) | 10 000 / 10 000 | 10 000 / 10 000 |
| ML-DSA-44 | 100 000 | 100 000 | 100 000 | 100 000 (663 B) | 10 000 / 10 000 | 10 000 / 10 000 |
| ML-DSA-65 | 100 000 | 100 000 | 100 000 | 100 000 (1184 B) | 10 000 / 10 000 | 10 000 / 10 000 |
| ML-DSA-87 | 100 000 | 100 000 | 100 000 | 100 000 (1185 B) | 10 000 / 10 000 | 10 000 / 10 000 |

Run time 1 453.5 s (12 processes). Zero failures. With 0 escapes in 100 000 honest keys per set, the 95% upper confidence bound
of the escape rate is 3.0·10⁻⁵ per set (rule of three), consistent with the theoretical 2⁻²⁶¹ / 2⁻²⁵⁶ bounds.

**H1 (correctness and exact sizes, Python reference): supported.** Universal correctness rests on Theorems 1–6; this campaign is
independent experimental evidence, not a proof. The optimised C implementation is validated separately (differential tests).
