# Stage 3 — Theoretical Compression Bounds

Every size below is an **exact theoretical value** (closed form evaluated with exact integers) — *not a measured
result*. Formal statements and proofs: `mathematical_derivations.tex`. Sources of numbers: `exact_bounds.json`,
`exact_bounds_supplement.json`.

## 1. Limits that no lossless compressor can beat

**Prop. 1 (counting).** No injective map E: {0,1}^m → ⋃_{j<m} {0,1}^j exists. Hence a lossless compressor that
shortens some inputs of length m must keep or lengthen others; our codecs shorten the structured domain K and
expand every other input by exactly one header byte (escape), Theorem 3.

**Prop. 2 (fixed length on a domain).** Any injective E: S → {0,1}^L requires L ≥ ⌈log2 |S|⌉.

**Prop. 3 (incompressibility of pseudorandom fields).** Let D be (T, ε)-indistinguishable from the uniform
distribution U_S on a finite set S and let E be an injective encoder computable within the time budget T. Then for
every t ≥ 1: Pr_{x←D}[ |E(x)| ≤ ⌈log2|S|⌉ − t − 1 ] < 2^{1−t} + ε.
*Consequence:* under the MLWE assumption that underlies FIPS 203, no efficient encoder shortens ML-KEM encapsulation
keys by more than a few bits below ⌈log2(q^{256k}·2^{256})⌉ except with negligible probability. The same holds for the
NTT-domain ŝ field **considered on its own**; it does not hold jointly with t̂ and ρ, because there the algebraic relation
t̂ = Â∘ŝ + ê is efficiently computable (Section 3).

**Prop. 4 (optimal fixed-length code with escape).** For any distribution P on S and any map that is injective on the
non-escaped inputs and emits exactly L bits for them, Pr[escape] ≥ 1 − (P-mass of the 2^L most probable elements).
The "top-set" code achieves equality. (Used for architecture B3; computed exactly for CBD_2.)

**Prop. 5 (uniform small alphabets).** If X is uniform on A^N, the optimal fixed-length code has ⌈N log2 A⌉ bits and the
mixed-radix map achieves it exactly; the expected length of any prefix code is ≥ N log2 A. Hence, under the ideal
model, **mixed-radix coding is optimal for ML-DSA s1, s2** (gap < 1 bit per key).

## 2. Public keys

| Key | Standard | Valid-domain bound ⌈log2\|S\|⌉ (B) | Block b=4, 64-bit words | Block b=7, 128-bit | Full radix (big integer) | Max saving |
|---|---|---|---|---|---|---|
| ML-KEM-512 ek | 800 | 781 | 784 | 782 | 781 | 2.375% |
| ML-KEM-768 ek | 1184 | 1156 | 1160 | 1157 | 1156 | 2.365% |
| ML-KEM-1024 ek | 1568 | 1530 | 1536 | 1532 | 1530 | 2.423% |
| ML-DSA-44/65/87 pk | 1312/1952/2592 | ≥ pk − 1 B | — | — | — | < 0.001% (t1 entropy 9.999568 of 10 bits) |
| Falcon-512/1024 pk (secondary) | 897/1793 | 871/1740 (incl. header byte) | — | — | — | 2.899% / 2.956% |

Radix-block rounding for q = 3329 (per-coefficient overhead ⌈b·log2 q⌉/b − log2 q): b = 1–3: 0.299127; **b = 4: 47 bits,
0.049127 (fits u64)**; b = 5: 0.099127 (u64); **b = 7: 82 bits, 0.013413 (fits u128)**; b = 11: 0.026400 (does not fit u128).
By Prop. 3 these sizes are within a few bits of the best any efficient lossless method can achieve on honestly
generated public keys. **Public-key compression is therefore capped at ≈2.4% (ML-KEM) and ≈0% (ML-DSA).**

## 3. Seedless expanded secret keys

Encoded layout of the structured branch: 1 header byte ‖ ρ (32 B) ‖ z or K (32 B) ‖ code of the small secret
coefficients (s, e for ML-KEM; s1, s2 for ML-DSA). All other fields are recomputed (Theorem 1).

### 3.1 ML-KEM dk — ablation ladder (exact sizes in bytes)

| Configuration (components) | 512 | 768 | 1024 |
|---|---|---|---|
| Standard FIPS 203 dk | 1632 | 2400 | 3168 |
| M09 only: drop H(ek) | 1600 | 2368 | 3136 |
| M04 only: radix-pack ŝ, t̂ in Z_q (no transform) | 1595 | 2344 | 3093 |
| M04 + drop H(ek) | 1563 | 2312 | 3061 |
| **B0** = M06+M09+M08+M07 (residual transform, 3-bit fields) | 449 | 641 | 833 |
| **B1** = B0 + mixed radix, 64-bit blocks (b = 21 for A=7; b = 3 for A=5) | 425 | 513 | 663 |
| **B1** = B0 + joint mixed radix (big integer) | 425 | 511 | 660 |
| **B3** = B0 + optimal fixed-length top-set code, escape ≤ 2^−128 | ≤ 419 (Chernoff upper bound; exact pending) | **494** (exact) | **632** (exact) |
| Model entropy (variable-length lower bound) | 362.7 | 453.9 | 583.8 |
| Seed form (different category; requires seed) | 64 | 64 | 64 |

> **Annotation 2026-12-05 (audit; values above unchanged).** (i) "Variable-length lower bound" holds for **prefix-free** codes.
> If the decoder receives the record length (one-to-one codes, as in B1/B3/B4 records), the minimum expected length of a code for
> N i.i.d. symbols is N·H − ½·log2 N + O(1) bits (Szpankowski–Verdú, IEEE TIT 57(7), 2011, Thm 4), i.e. a few bits below the
> entropy; the 1-byte format header must be added (454.9 / 584.8 B). (ii) The B3 row (494 / 632 B) is a fixed length only on the
> 2^3432 / 2^4535 most probable digit vectors; on the whole structured domain B3 needs a second record length (escape, or a
> 511 / 660 B radix record). See `09_Formal_Mathematical_Model/audit_2026-12-05.md`.

Compression ratios of B1 (joint): 3.840 (512), 4.697 (768), 4.800 (1024).

Key structural fact (ablation, exact): neither the bounded-domain coder alone (M04: −2.3%…−2.4%) nor the
residual transform alone with standard-style fixed-width fields (B0: −72.5%…−73.7%) reaches B1 (−74.0%…−79.2%):
the transform *creates* a small alphabet; the bounded-domain coder *exploits* it.
B1 (joint) is 20.3% smaller than B0 for ML-KEM-768, 20.8% for ML-KEM-1024 and 5.3% for ML-KEM-512.

### 3.2 Exact optimal fixed-length codes for CBD_2 secrets (Prop. 4)

| N (coefficients) | Entropy N·H | Mixed radix ⌈N log2 5⌉ | Top-set L, escape ≤ 2^−32 | ≤ 2^−64 | ≤ 2^−128 | Chernoff upper bound (λ = 128) |
|---|---|---|---|---|---|---|
| 1536 (ML-KEM-768 s‖e) | 3119.06 | 3567 | 3288 | 3354 | 3432 | 3570 |
| 2048 (ML-KEM-1024 s‖e) | 4158.75 | 4756 | 4357 | 4437 | 4535 | 4674 |

Interpretation: a constant-length code with negligible escape probability can be ≈ 135 bits (ML-KEM-768) to ≈ 221 bits
(ML-KEM-1024) shorter than mixed radix but stays ≈ 313–376 bits above the entropy because a fixed length must cover the
upper tail of −log2 P(s, e). The Chernoff bound is too loose to be useful here (it is above mixed radix), so the exact
type-class computation is necessary; for CBD_3 (ML-KEM-512) the exact computation is an open item (Q-OPEN-1).

### 3.3 ML-DSA sk

| Set | Standard | C0 = structure + FIPS BitPack | **C1 = structure + mixed radix** (joint / 64-bit blocks) | Model information | CR (C1 joint) |
|---|---|---|---|---|---|
| ML-DSA-44 | 2560 | 833 | **660** / 663 | 658.4 | 3.879 |
| ML-DSA-65 | 4032 | 1473 | **1181** / 1184 | 1179.8 | 3.414 |
| ML-DSA-87 | 4896 | 1505 | **1180** / 1185 | 1178.5 | 4.149 |

Because s1, s2 are uniform, C1 is within 2 bytes of the model information content (Prop. 5): **no entropy coder can do
better on these fields**; the remaining design freedom is purely computational (block size, word size).

## 4. Worst case and metadata
* Header: 1 byte (format/parameter-set identifier) is included in every figure above.
* No per-block descriptors, tables or models are stored: all alphabets and distributions are fixed by the standards
  (zero model cost, cf. L018/L032/L044 model-inclusive accounting).
* Worst-case output: standard size + 1 byte (escape branch), achieved only by inputs outside the structured domain.
* Padding: the code part is padded with zero bits to a whole byte; the decoder rejects non-zero padding (canonicity).
