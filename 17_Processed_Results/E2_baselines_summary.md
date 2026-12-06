# E2 — Strong-baseline size comparison (measured, 1 000 evaluation keys per parameter set)

Raw data: `16_Raw_Results/E2/e2_baselines.csv` and `.json`. Evaluation keys D1[0..999]; zstd dictionaries trained on the
disjoint tuning set D1[900000..901999] (dictionary bytes NOT charged — favourable to the baseline). Container overheads were
minimised for every baseline (raw deflate, raw LZMA2, zstd without checksum/size/dict-id, LZ4 block without stored size).

## 1. General-purpose and cross-domain compressors applied directly to the key bytes
Best mean saving over all generic methods (zstd 3/19/22, zstd+dictionary, raw LZMA2 9e, brotli 11, raw deflate 9, bzip2 9,
LZ4-HC 12, ZipNN-style byte grouping + Huffman, bitshuffle + LZ4):

| Key | Best generic method | Mean saving |
|---|---|---|
| ML-KEM-512/768/1024 ek | brotli-11 | −0.50% / −0.34% / −0.26% (expansion) |
| ML-KEM-512/768/1024 dk | brotli-11 | −0.25% / −0.17% / −0.13% (expansion) |
| ML-DSA-44/65/87 pk | brotli-11 | −0.31% / −0.21% / −0.15% (expansion) |
| ML-DSA-44 sk | brotli-11 | −0.16% |
| **ML-DSA-65 sk** | brotli-11 | **+5.51%** |
| ML-DSA-87 sk | brotli-11 | +0.58% |

**Hypothesis H2 is falsified for ML-DSA-65 private keys** (threshold 2.0%): the 4-bit BitPack fields for η = 4 take only 9 of
16 values, a byte-level skew that brotli's entropy stage partly captures. H2 holds for all other key types.

## 2. Our codecs vs structure-aware baselines (private keys, bytes; mean / max)
| Set | Standard | RRC-B0 | **RRC-B1** (fixed) | RRC-B1joint (fixed) | transform + digits-per-byte + brotli-11 (variable) | transform + zstd-22 (variable) |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 1632 | 449 | **425** | 425 | 381.3 / 395 | — see CSV |
| ML-KEM-768 | 2400 | 641 | **513** | 511 | 482.6 / 499 | 496.8 / 509 |
| ML-KEM-1024 | 3168 | 833 | **663** | 660 | 618.3 / 640 | — see CSV |
| ML-DSA-44 | 2560 | 833 | **663** | 660 | 686.6 / 702 | — |
| ML-DSA-65 | 4032 | 1473 | **1184** | 1181 | 1207.2 / 1216 | 1223.2 / 1237 |
| ML-DSA-87 | 4896 | 1505 | **1185** | 1180 | 1222.9 / 1239 | — |

## 3. Interpretation (honest)
1. Without the residual transform every compressor achieves ≈ 0% on ML-KEM keys and ML-DSA public keys (expansion in most
   cases). With the transform, *any* reasonable coder reaches 73–80%. **The transform is the decisive component.**
2. For ML-DSA (uniform secrets) the fixed-length radix code B1 is better than every variable-length coder, as Prop. 5 predicts.
3. **For ML-KEM, a generic entropy coder applied after our transform is smaller on average than our fixed-length B1**
   (ML-KEM-768: 482.6 vs 513 B, −5.9%; ML-KEM-512: 381.3 vs 425 B, −10.3%), because CBD secrets are non-uniform (entropy
   bound 453.9 B for ML-KEM-768). Its output length varies with the secret (467–499 B observed for ML-KEM-768, sd 3.8 B), so it leaks
   information about (s, e) through the length and requires data-dependent processing. Under the fixed-length constraint the
   best possible size is B3 = 494 B (Prop. 4), which is still above the variable-length mean.
4. Consequence for the design: the fixed-length B1 remains the default for security reasons, but the manuscript must present
   the size–leakage trade-off explicitly and should include an exact-model variable-length mode (static rANS with the dyadic
   CBD table, no adaptive headers) for settings where length leakage is acceptable (e.g. a public, non-secret field or an
   outer layer that pads). This is within the approved scope (architecture B2 and RQ3).
