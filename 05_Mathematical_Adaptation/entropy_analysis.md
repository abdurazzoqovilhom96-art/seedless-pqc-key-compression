# Stage 3 — Entropy Analysis of Post-Quantum Key Fields

All numbers are produced by `exact_bounds.py` / `exact_bounds_supplement.py` (exact integers; entropies with
60-digit Decimal logarithms, printed to 6 decimals). Raw output: `exact_bounds.json`,
`exact_bounds_supplement.json`.

## 1. Which notion of "information" applies to which field

| Notion | Definition used here | Where it matters |
|---|---|---|
| Ambient domain size | log2 of the number of byte strings of the field's length | trivial upper bound |
| Valid-domain cardinality | log2 \|S\| for the set of values the standard accepts | fixed-length lower bound for *all valid* inputs (e.g. Z_q^{256k} × B^32 for ek) |
| Shannon entropy (model) | H(X) of the *ideal* sampling distribution (uniform XOF/PRF/G outputs) | expected-length lower bound for prefix codes (Kraft) |
| Min-entropy | −log2 max_x P(x) | worst-case guessing; relevant to secret-key security, not to size |
| Marginal / joint / conditional entropy | per-coefficient H(X_i); H(X_1..X_N); H(t̂ \| ρ, ŝ) | explains why ŝ looks incompressible marginally while (ŝ, t̂) is compressible jointly |
| Empirical entropy | plug-in histogram estimate (as in L017, L025) | **not used for claims**: keys are too short for reliable estimates and the exact distributions are known |
| Computational pseudorandomness | indistinguishability from the ideal distribution for efficient tests | bridges model entropy to real keys (Prop. 3, 4 in `theoretical_compression_bounds.md`) |
| Kolmogorov / seed information | ≤ 512 bits for every ML-KEM key pair (d, z) | **not exploitable**: recovering (d, z) from an expanded key requires inverting G (hash) — infeasible; seed-based storage is a separate category |

The decisive observation: under the information-theoretic view every ML-KEM key has ≤ 512 bits of
information (its seed), but no efficient encoder can reach that without the seed. The meaningful bound for
*seedless* compression is the entropy of the ideal model in which ρ, z are uniform and s, e are i.i.d. CBD — the
real key distribution is computationally indistinguishable from it (PRF/XOF assumptions underlying FIPS 203).

## 2. Per-coefficient entropies (exact distributions from the standards)

| Distribution (source) | Alphabet size | Stored bits | log2(alphabet) | Shannon entropy H | Removable vs stored | Removable vs log2(alphabet) |
|---|---|---|---|---|---|---|
| Uniform Z_3329 (ML-KEM t̂, ŝ marginal) | 3329 | 12 | 11.700873 | 11.700873 | 0.299127 | 0 |
| CBD_2 on [−2,2] (ML-KEM-768/1024 s, e) P = (1,4,6,4,1)/16 | 5 | 12 (as ŝ) | 2.321928 | **2.030639** | 9.969361 | 0.291289 |
| CBD_3 on [−3,3] (ML-KEM-512 s, e) P = (1,6,15,20,15,6,1)/64 | 7 | 12 (as ŝ) | 2.807355 | **2.333362** | 9.666638 | 0.473993 |
| Uniform [−2,2] (ML-DSA-44/87 s1, s2) | 5 | 3 | 2.321928 | 2.321928 | 0.678072 | 0 |
| Uniform [−4,4] (ML-DSA-65 s1, s2) | 9 | 4 | 3.169925 | 3.169925 | 0.830075 | 0 |
| t1 under uniform t (ML-DSA pk) | 1024 | 10 | 10 | 9.999568 | 0.000432 | 0.000432 |
| Uniform Z_12289 (Falcon h; secondary) | 12289 | 14 | 13.585 | 13.585 | 0.415 | 0 |

Note on min-entropy (security, not size): CBD_2 has H_∞ = log2(16/6) = 1.415 bits per coefficient; the codec must not
reduce it (a lossless injective map cannot) and must not leak it through lengths or timing (Stage 4, RQ3).

## 3. Marginal vs joint entropy: why ŝ "looks" incompressible

Each coefficient of ŝ = NTT(s) is a Z_q-linear combination of 128 or more small coefficients and wraps modulo q;
marginally it is close to uniform on Z_q (≈ 11.70 bits). Coding ŝ coefficient-by-coefficient therefore saves only
the 0.299-bit rounding. The *joint* entropy of the 256 coefficients of one polynomial ŝ_i equals that of s_i
(NTT is a bijection): 256 × 2.030639 = 519.84 bits instead of 256 × 11.70 = 2995.4 bits. A general-purpose compressor
(LZ, Huffman, context models) sees only marginals and short contexts and cannot discover this algebraic bijection —
this is the formal reason why LZ/entropy baselines are expected to achieve ≈ 0 on dk, to be *measured* after approval.

Similarly H(t̂ | ρ, ŝ) = H(e) = 256k × H(CBD_η1), whereas H(t̂) marginally ≈ 256k × 11.70 bits.

## 4. Key-level information content (ideal model)

| Key | Standard size | Model information content | Bytes |
|---|---|---|---|
| ML-KEM-512 dk | 1632 B | 1024 × 2.333362 + 512 = 2901.4 bits | 362.7 B |
| ML-KEM-768 dk | 2400 B | 1536 × 2.030639 + 512 = 3631.1 bits | 453.9 B |
| ML-KEM-1024 dk | 3168 B | 2048 × 2.030639 + 512 = 4670.7 bits | 583.8 B |
| ML-DSA-44 sk | 2560 B | 2048 × 2.321928 + 512 = 5267.3 bits | 658.4 B |
| ML-DSA-65 sk | 4032 B | 2816 × 3.169925 + 512 = 9438.5 bits | 1179.8 B |
| ML-DSA-87 sk | 4896 B | 3840 × 2.321928 + 512 = 9428.2 bits | 1178.5 B |
| ML-KEM ek (all) | 800/1184/1568 B | ⌈256k·log2 3329⌉ + 256 bits | 781/1156/1530 B |

(ML-DSA: ρ is public but included because it is part of sk; K is a uniform secret.)
