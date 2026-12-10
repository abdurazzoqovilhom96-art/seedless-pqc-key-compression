# Seedless PQC key compression

Lossless, bit-exact compression of **expanded post-quantum private keys whose seed is not available**: ML-KEM (FIPS 203),
ML-DSA (FIPS 204) and FrodoKEM. The repository contains:

- the codecs, as a Python reference implementation and an optimized C implementation;
- an ML-KEM body decoder designed for constant-time execution (`b4ct`). The tests detected no timing leakage for short records,
  but they did detect a small timing difference for long records (see [3.5](#35-timing-side-channel));
- eleven experiment campaigns (E1–E11), most of them with frozen protocols;
- a second verification round ([`21_Revision_v2/`](21_Revision_v2/)) with three new timing tests (R1, R1b, R1c), exact
  recomputations, regression and fuzz tests, and a list of corrections ([`CORRECTIONS.md`](21_Revision_v2/CORRECTIONS.md));
- all raw measurements, with SHA-256 manifests;
- theory notes with full proofs.

> **Status:** research prototype. The code is not a hardened production library (see [Security notes](#8-security-notes-and-limitations)).
> A paper describing the work has been written; a citation will be added here when it is published.
>
> **Archived version.** Release v2.0.0 (commit `05c54d0`) is archived on Zenodo: [10.5281/zenodo.25037504](https://doi.org/10.5281/zenodo.25037504). The DOI [10.5281/zenodo.24947471](https://doi.org/10.5281/zenodo.24947471) always points to the latest version. Please cite the archived version if you use the code or data.
>
> **Update (2026-12-10).** A second verification round re-checked every claim against the data, and some earlier statements were
> narrowed or corrected. The main changes:
> - the constant-time claim now covers short (class-1) records only;
> - "entropy bound" is now called an *ideal-source benchmark*;
> - "pre-registered" is now *frozen protocols*;
> - B3/B3R is not a fixed-length code.
>
> This README states the current results. The older summaries in `17_Processed_Results/` are kept unchanged, as written at the
> time; see [`21_Revision_v2/CORRECTIONS.md`](21_Revision_v2/CORRECTIONS.md).

---

## 1. The problem

A post-quantum private key can be stored in two ways:

- **Seed form.** Store the 32–64-byte random seed and re-expand it when needed. This is always the smallest format.
- **Expanded form.** Store the key itself: 2,400 B for ML-KEM-768, 4,032 B for ML-DSA-65, up to 43,088 B for FrodoKEM-1344.

Expanded keys without a seed are common in practice:

- the expanded private-key format of RFC 9935 (ML-KEM in X.509);
- keys imported into PKCS#11 tokens and HSMs without the seed attribute;
- legacy keys whose seed was discarded;
- **every standard FrodoKEM secret key**, because the FrodoKEM secret key does not contain the seed of its noise matrices.

General-purpose compressors cannot shrink these keys: zstd, xz/LZMA, brotli, bzip2 and zlib give about 0% on ML-KEM keys, and the
output is usually even larger. The reason is that the secret is stored in the NTT domain, where it looks uniformly random.

## 2. The idea in one paragraph

An expanded key contains a **small independent secret** (the short vectors `s, e` and two seeds/values `ρ, z`) and a **large part that
can be recomputed** from it: `ŝ = NTT(s)`, `t̂ = Â∘ŝ + NTT(e)`, `H(ek)` for ML-KEM, and `B = AS + E` for FrodoKEM. The encoder
recovers the independent secret from the stored key (for example `e = NTT⁻¹(t̂ − Â∘ŝ)`) and codes it with an exact model of its
distribution. The decoder recomputes everything else and returns the original bytes. Inputs that do not have the expected structure
are stored verbatim in an *escape record*, so the codec is lossless on **every** input.

Because a variable record length can leak information about the secret, the main codes use a **fixed number of record lengths**
(one or two) for honestly generated keys. The leakage of the length is computed exactly. Escape records are a further length.
They occur for honest keys with probability at most 2^−257.2, and that event depends only on the public key.

## 3. Results at a glance

All numbers below come from the files in `17_Processed_Results/`, `16_Raw_Results/` and `21_Revision_v2/`. Sizes are bytes per key.

### 3.1 Compression

| Key | Standard | Best generic compressor | Fixed length (B1) | Two lengths (B4 / F_RPAD), mean | Ideal-source benchmark | Above benchmark |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 dk | 1,632 | ≈ 0% (expansion) | 425 | — | 363.7 | — |
| ML-KEM-768 dk | 2,400 | 2,404 | 513 | **462.70** (461 / 511) | 454.9 | 1.72% |
| ML-KEM-1024 dk | 3,168 | 3,172 | 663 | **594.38** (592 / 660) | 584.8 | 1.63% |
| ML-DSA-44 sk | 2,560 | −0.15% (expansion) | 663 (joint: 660) | — | — | — |
| ML-DSA-65 sk | 4,032 | +5.51% (brotli-11) | 1,184 (joint: 1,181) | — | — | — |
| ML-DSA-87 sk | 4,896 | +0.58% | 1,185 (joint: 1,180) | — | — | — |
| FrodoKEM-640 sk | 19,888 | 12,517 | 6,040 (F_B1) | **4,610.31** (−76.8%) | 4,564.2 | 1.01% |
| FrodoKEM-976 sk | 31,296 | 19,749 | 8,686 (F_B1) | **6,458.79** (−79.4%) | 6,404.2 | 0.85% |
| FrodoKEM-1344 sk | 43,088 | 26,157 | 10,011 (F_B1) | **6,998.17** (−83.8%) | 6,936.3 | 0.89% |

Notes:
- The **ideal-source benchmark** is the entropy of the independent secret under the ideal key distribution plus the fixed bytes.
  It is a reference point, **not a lower bound**: one-to-one codes can go below it (the exact one-to-one optimum is 6.98 / 7.18 bits
  lower for ML-KEM-768 / -1024). Earlier versions called it the "entropy bound".
- 95% confidence intervals of the means: 462.64–462.75 (ML-KEM-768) and 594.31–594.46 (ML-KEM-1024). The exact model predicts
  462.72 and 594.38.
- The fixed-length B1 code for ML-KEM saves 74–79% and reveals nothing through its length. Any code that gives every digit vector
  the same length needs at least 511 / 660 B for ML-KEM-768 / -1024.
- Earlier versions called B3 (E5) and B3R (E8) the optimal fixed-length code, because they gave 494 / 632 B on every evaluated
  key. That was wrong: each is a two-length code whose long class has probability about 2^−128 (B3R: long records of
  511 / 660 B).
- With a third length, the optimal whole-type code would be 4.09 / 4.98 B shorter than the optimal two-length code
  (`21_Revision_v2/checks/g2_m3.json`).
- An unconstrained variable-length rANS coder reaches 367.0 / 458.3 / 588.2 B for ML-KEM-512 / -768 / -1024. Its length is a
  deterministic function of the key that tracks its self-information, so it reveals a near-continuous statistic of the secret.
  It is reported for comparison only.
- Two-length and constant-time variants were built only for ML-KEM-768/1024; FrodoKEM has a two-length code but no constant-time
  decoder. ML-KEM-512 and ML-DSA have the fixed-length code (and, for ML-KEM-512, the rANS coder above for comparison).
- The FrodoKEM two-length code was shorter than the best general-purpose compressor on **1,000 of 1,000** keys of every parameter set.
- ML-KEM public keys (ek) are coded at 785 / 1,161 / 1,537 B instead of 800 / 1,184 / 1,568 B.

### 3.2 Information revealed by the record length (two-length codes)

| Set | P(long class) | H(length class) [bit] | Source |
|---|---:|---:|---|
| ML-KEM-768 (B4) | 0.0345 model / 0.0339 observed | 0.2163 | exact type-class computation |
| ML-KEM-1024 (B4) | 0.0349 model / 0.0351 observed | 0.2186 | exact type-class computation |
| FrodoKEM-640 / 976 / 1344 | 157 / 34 / 21 of 20,000 | 0.066 / 0.018 / 0.012 | empirical (plug-in) |

The observed ML-KEM frequencies agree with the exact model (z = −0.94 and 0.22).

**What this means for security.**
- For honestly generated keys, the length class reveals at most `log2 m` bits, i.e. 1 bit for two lengths.
- In search games (key recovery, one-wayness), observing the class raises the adversary's success probability by at most a
  factor `m`.
- For ML-KEM, this multiplies the search-game terms of a random-oracle IND-CCA bound by at most 2
  ([`09_Formal_Mathematical_Model/t7_leakage_security.md`](09_Formal_Mathematical_Model/t7_leakage_security.md), Sec. 2c). It is
  a factor on probabilities, not a loss of "bits of IND-CCA security".
- Still open: the quantum random-oracle case for the FIPS 203 transform, and any IND-CCA statement for FrodoKEM with an
  observable class.
- Malformed imported keys are stored verbatim and reveal that they are malformed.
- Fixed-length codes leak nothing.

### 3.3 Correctness

| Campaign | What was checked | Result |
|---|---|---|
| E1 (Python) | NIST ACVP keyGen vectors ML-KEM 75/75, ML-DSA 75/75; independent implementations 90/90 + 90/90; 600,000 keys (6 sets); ≈ 980,000 test checks incl. malformed inputs | 0 failures |
| E1C (C) | differential tests vs Python and an independent implementation; 600,000 keys | 0 failures |
| E8 | 11 codecs × 100,000 keys × 2 sets (ML-KEM-768/1024); C/Python byte identity | 0 reconstruction failures, 0 escapes |
| E9 | 20,000 keys × 3 FrodoKEM sets; official FrodoKEM KAT 3 × 100/100 (key generation and record round trip) | 0 failures |
| E9 / E10 | `b4ct` vs the reference decoder, bit-exact: 39,250 + 39,250 checks per build | 0 failures |
| E11 | SQLite key store: 10,000 keys × 5 sets, each key loaded in each of its two to four storage variants, decoded and used to decapsulate (140,000 variant-level loads) | 0 failures |
| v2 regression | exhaustive differential test of `b4ct` vs the reference decoder on small codes (N = 6, 8, 10, 11): all 5^N digit vectors, all compact bodies, 50,925,277 radix bodies at N = 11 | 0 mismatches |
| v2 regression | ⌊u/5⌋ by reciprocal multiplication for all u < 2^32; division by 5^13, exact divisions by public divisors and masked shifts vs exact arithmetic: 101,626,424 further checks | 0 failures |
| v2 regression | 75 NIST ACVP keyGen vectors of FIPS 203 through the C library; the 50 vectors of ML-KEM-768/1024 through the full codec path | all reproduced |
| v2 fuzz | AddressSanitizer + UBSan (gcc 13.3, Linux): 3,000 inputs per ML-KEM set to both B4 decoders, R-PAD and the B1 record decoder; 300 records per FrodoKEM set | no sanitizer error, no decoder disagreement, no rejected valid input |

Zero failures are statistical statements about the tested implementation. Zero failures in 10^5 keys bound the failure
probability per ML-KEM set by 3.0·10^−5, and zero in 2·10^4 keys bound it by 1.5·10^−4 per FrodoKEM set (one-sided 95%).
Fuzzing and differential tests are bounded tests, not proofs. Scripts and logs: `21_Revision_v2/regression/`.

### 3.4 Cost

| Operation | Time (median) |
|---|---|
| B1 decode, ML-KEM-512 / 768 / 1024 (E3) | 38.2 / 72.1 / 117.2 µs = 0.80–0.93 × KeyGen of the same code base |
| B1 decode, ML-DSA-44 / 65 / 87 (E3) | 139.5 / 247.4 / 433.4 µs |
| B4 decode (non-constant-time), ML-KEM-768 / 1024 (E8) | 0.525 / 0.913 ms (R-PAD: 0.084 / 0.136 ms) |
| `b4ct` full-record decode, hardened build, ML-KEM-768 / 1024, P-core, -O2 (E10) | 2.114 / 4.019 ms |
| `b4ct` full-record decode, build before the division hardening, P-core, -O2 (E9) | 2.18 / 4.11 ms |
| `b4ct`, all 6 build × core configurations (E10) | 1.81–4.89 ms (768), 3.37–8.66 ms (1024); E-core / P-core = 1.86–2.06 |
| FrodoKEM F_RPAD_m2 encode / decode, P-core (E9) | 5.62 / 6.00 ms (640), 13.20 / 13.78 ms (976), 22.45 / 23.17 ms (1344) |

Memory:
- The B4 code table occupies 698,304 / 1,236,202 B on disk and 1,008,272 / 1,344,144 B in memory (ML-KEM-768 / -1024).
- By static analysis (gcc `-fstack-usage`, -O2), the decoder module needs at most 17,280 B of stack (calls into the C library not counted).

The FrodoKEM time is dominated by the computation of `AS`. All C code is GNU C11 without SIMD (it uses `unsigned __int128` and
`__builtin_ctzll`), so absolute times are not comparable with AVX2-optimized libraries.

### 3.5 Timing side channel

**Method.** dudect-style fixed-versus-random Welch t-tests. Each test reports the largest |t| over the raw data and seven upper
crops, and |t| ≥ 4.5 counts as a flag. B4 bodies come in two classes:
- **class 1**: the compact body (short records), used by about 96.5% of honest ML-KEM keys;
- **radix class**: long records, used by about 3.5%.

| Target | max \|t\| | Verdict |
|---|---|---|
| B1 decode / encode, ML-KEM-768; B1 decode, ML-DSA-65 (E4, run 2) | 1.25 / 2.31 / 0.89 | not flagged |
| `b4ct`, class 1, build before the division hardening, P-core, -O2 (E9, 200,000 measurements) | 1.10 / 1.32 | not flagged |
| `b4ct`, class 1, hardened, E10: {gcc -O2, -O3, -Os} × {Golden Cove P-core, Gracemont E-core} × {768, 1024} = 12 configurations | 0.91–3.22 | not flagged in any configuration |
| `b4ct`, class 1, rank 0 / top rank / invalid body / full record, P-core, -O2 (R1, frozen protocol) | ≤ 3.04 | not flagged (R1 had no positive control for these tests) |
| `b4ct`, class 1, **staged harness and new keys** (R1c, post-hoc): the 12 E10 configurations + the 4 R1 input types per set | 0.68–2.31 | **not detected in 20 of 20 entries**; control flagged in every configuration |
| **`b4ct`, radix class**, P-core, -O2: R1 / R1c | 5.94, 14.62 / 10.85, 5.34 | **timing difference detected** |
| R1b (post-hoc diagnostic of the R1 radix flag) | — | inconclusive under its frozen rules |
| Positive control: reference (non-constant-time) B4 decoder, E9 / E10 / R1c | 47.73, 53.55 / 23.10–148.49 / 14.41–440.90 | flagged (as expected) |
| Positive control: R-PAD decoder, E9 / E10 (-O2) | 816.58, 1,426.98 / 418.55–1,347.40 | flagged (as expected) |

**Harness asymmetry.** The E9, E10 and R1 harnesses read the fixed input from one cache-resident slot and the random inputs from a 7 MB pool.
R1 and R1b showed that this asymmetry can produce a difference of either sign, so it can also hide one. R1c therefore repeated every
class-1 test with both input classes copied into one staging buffer, with new keys and a new class sequence in every run.

**Radix class.** In R1c the fixed input was faster:
- by 2.1 ns (ML-KEM-768) and 1.8 ns (ML-KEM-1024) in the class means, about 5.3 and 4.5 clock cycles;
- against median decoding times of 45.2 and 79.5 µs.

The flags appear only with the full sample of 200,000 measurements. For ML-KEM-768 the sign is the opposite of R1. We have not
found the cause. Because R1 and R1c detected the difference with two different harness layouts, it cannot be attributed to the
R1 memory layout alone.

**Scope of the constant-time claim.**
- `b4ct` is *designed* for constant-time execution. No timing leakage was detected for **class-1 (short) bodies** under the
  tested conditions.
- **Radix-class bodies are not covered.** A deployment that needs constant-time loading of every key must treat radix-class
  decoding as leaking until the cause is found and removed.
- Boundary inputs, invalid inputs and full-record decoding were tested on one core type at one optimization level only.
- dudect can detect leakage but cannot prove its absence.

Details, raw data and decision files: [`21_Revision_v2/`](21_Revision_v2/).

**A compiler lesson.** With `gcc -Os`, two divisions by public constants in the radix fallback of `b4ct` were
compiled into the `DIV` instruction on secret data, while `-O2` produced none. The code now uses a reciprocal multiplication with a
masked correction. A static scan finds no `DIV`/`IDIV` in `b4ct` at -O2, -O3 or -Os.
- Other modules linked into the decoder still contain division instructions, but only on public values, with two exceptions.
- At -Os, ciphertext compression divides secret-dependent values; this affects encapsulation and the re-encryption step of the
  E11 benchmark decapsulation.
- At -O3 and -Os, the B1 radix decoder contains divisions. B1 is not claimed to be constant time; E4 found no timing leakage only
  in the build it tested.
- Constant-time properties of C code must be checked for every compiler setting.

### 3.6 End-to-end key store (E11)

10,000 keys per set were stored in SQLite (default 4,096-byte pages, one BLOB per key, `VACUUM` before measuring). Every key was then
read, decoded and used to decapsulate a stored ciphertext on the pinned P-core (per-key median of 5 repetitions). Verdict under
the frozen protocol: **A-SUCCESS** (0 failures; ≥ 70% fewer database bytes per key; ML-KEM-768 B4 load ≤ 10 ms). The page counts
were confirmed by rebuilding the 14 databases page by page (`21_Revision_v2/checks/g4_sqlite_pages.json`).

| Set | Variant | Record [B] | Database [B/key] | vs raw | Read + decode [ms] | + decapsulation [ms] |
|---|---|---:|---:|---:|---:|---:|
| ML-KEM-768 | raw | 2,400 | 4,108.3 | — | 0.02 | 0.12 |
| | seed (reference) | 64 | 77.0 | −98.1% | 0.11 | 0.21 |
| | B1 | 513 | 587.8 | −85.7% | 0.11 | 0.21 |
| | B4 (`b4ct` decoder) | 462.6 | 514.5 | −87.5% | 2.16 | 2.26 |
| ML-KEM-1024 | raw | 3,168 | 4,108.3 | — | 0.02 | 0.18 |
| | seed (reference) | 64 | 77.0 | −98.1% | 0.16 | 0.31 |
| | B1 | 663 | 685.7 | −83.3% | 0.16 | 0.31 |
| | B4 (`b4ct` decoder) | 594.3 | 685.7 | −83.3% | 4.05 | 4.21 |
| FrodoKEM-640 | raw | 19,888 | 20,492.3 | — | 0.05 | 5.70 |
| | F_RPAD_m2 | 4,609.7 | 4,693.6 | −77.1% | 5.91 | 11.89 |
| FrodoKEM-976 | raw | 31,296 | 32,780.3 | — | 0.06 | 13.12 |
| | F_RPAD_m2 | 6,460.1 | 8,204.3 | −75.0% | 13.44 | 26.48 |
| FrodoKEM-1344 | raw | 43,088 | 45,068.3 | — | 0.09 | 24.18 |
| | F_RPAD_m2 | 6,997.1 | 8,207.2 | −81.8% | 23.99 | 47.81 |

What the store adds on top of the record size (reported, not hidden):
- A raw ML-KEM key fills a whole 4 KiB page, so the saving on disk (83–88%) is larger than the saving of the record (79–81%).
- **On ML-KEM-1024, B4 and B1 cost the same on disk**: six records fit on a page either way. There the fixed-length B1 is the better
  choice (no length leakage, 0.16 ms instead of 4.05 ms to load). On ML-KEM-768, B4 still saves 73.3 B per key over B1.
- FrodoKEM records are larger than the page payload limit (4,061 B) and use an overflow page; FrodoKEM-976 and -1344 therefore cost
  about two pages per key.

The decapsulation routines used here (`12_Optimized_Implementation/src/e11.c`) were added for this benchmark only. They reproduced the
official FrodoKEM KAT ciphertexts and shared keys (3 × 100/100) and agreed with kyber-py on 50 ML-KEM keys per set, including implicit
rejection, but they are **not** constant time. Details: `17_Processed_Results/E11_summary.md`.

## 4. Experiment index

| ID | Question | Outcome | Details |
|---|---|---|---|
| E1 | Byte-exact reconstruction, exact sizes (Python) | supported | `17_Processed_Results/E1_correctness_summary.md` |
| E1C | Same for the C implementation | supported | `17_Processed_Results/E3_E4_summary.md` |
| E2 | Generic and cross-domain compressors vs structure-aware codecs | generic ≈ 0% (ML-DSA-65: +5.51%) | `17_Processed_Results/E2_baselines_summary.md` |
| E3 | Decoding latency vs KeyGen | 0.80–0.93 × KeyGen | `17_Processed_Results/E3_E4_summary.md` |
| E4 | Timing leakage of B1 + static DIV scan | not flagged (after fixing a harness confound) | `17_Processed_Results/E3_E4_summary.md` |
| E5 / E5b | Top-set code B3 (called "optimal fixed length" at the time; it is a two-length code, see [CORRECTIONS](21_Revision_v2/CORRECTIONS.md)); capped and uncapped rANS | B3 494 / 632 B; capped rANS rejected | `17_Processed_Results/E5_topset_summary.md` |
| E6 | Ablation: which step gives the saving | removing H(ek) + base-q packing −3.0–3.9%; recovering (s, e) with 3-bit digits (B0) −72.5–73.7%; B1 −74.0–79.1% | `20_Ablation_Study/e6_ablation.json` |
| E7 | Break-even model for storage / transfer | model with measured inputs | `17_Processed_Results/E7_system_model.md` |
| E8 | B4 vs matched padded rANS (R-PAD), m = 2 and 4 | **FULL SUCCESS** (frozen protocol) | `17_Processed_Results/E8_summary.md`, `E8_post_hoc_notes.md` |
| E9 | FrodoKEM compression + constant-time B4 decoder (build before the division hardening) | **F-SUCCESS + CT-SUCCESS** (class-1 bodies) | `17_Processed_Results/E9_summary.md`, `E9_post_hoc_notes.md` |
| E10 | Hardened decoder on a second micro-architecture and three compiler levels | **P-SUCCESS** (class-1 bodies) | `17_Processed_Results/E10_summary.md` |
| E11 | End-to-end key store (SQLite): disk space, load cost, decapsulation of every loaded key | **A-SUCCESS** | `17_Processed_Results/E11_summary.md` |
| R1 | Timing of `b4ct` on untested inputs: rank 0, top rank, invalid, full record, radix class (frozen protocol) | class 1 not flagged; **radix class flagged** | `21_Revision_v2/new_experiments/R1/` |
| R1b | Post-hoc diagnostic of the R1 radix flag (R1 harness vs staged harness) | inconclusive | `21_Revision_v2/new_experiments/R1b/` |
| R1c | Post-hoc staged re-test: 3 builds × 2 core types × 2 sets, R1 input types, radix class; controls in every configuration | class 1 **SUPPORTED** (20/20 not detected); radix **LEAK_FOUND** | `21_Revision_v2/new_experiments/R1c/` |

"Frozen protocol" means that the protocol and scripts were hashed locally before data collection; they were not deposited with
an external registry. Earlier versions called this "pre-registered".

**Negative and unexpected results are kept:**
- **Radix-class timing (R1, R1c).** `b4ct` showed a timing difference of a few clock cycles on long records, cause unknown. The
  constant-time claim was narrowed to short records.
- **Harness asymmetry (R1, R1b).** The fixed-vs-random harness of E9/E10 can produce or hide a difference. The class-1 results were
  re-tested with a staged harness (R1c).
- **B3/B3R mislabelled.** The code called the optimal fixed-length code is a two-length code with a negligible long class.
- **Hypothesis H2 falsified for ML-DSA-65.** brotli-11 saves 5.51% there.
- **H6 falsified.** Capped rANS does not come within 1% of the top-set code B3.
- **E4 run 1.** It was confounded by a cache artefact of the harness.
- **E9 attempt 1.** It stopped at its correctness gate because of a bug, which was then fixed; its data are in `16_Raw_Results/E9_attempt1_gateF_failed/`.
- **E9 run 2.** Its dudect stage did not execute because of an argument check; it was completed separately.
- **E8 class-frequency tests.** Two tests of the reference code B3R were rejected by a floating-point artefact of the analysis script.
- **E11 page granularity.** In SQLite the two-length B4 code gave no space advantage over B1 for ML-KEM-1024.

The post-hoc notes document every case.

## 5. How others can use this repository

| You are… | What you can use |
|---|---|
| **HSM, key-vault or PKI developer** storing expanded ML-KEM/ML-DSA keys or FrodoKEM secret keys | The record formats and codecs, with a fixed-length (zero length leakage) or two-length option. The ML-KEM decoder `b4ct` is designed for constant-time execution; no leakage was detected for short records, but long records (≈ 3.5% of keys) showed a small timing difference (Sec. 3.5). In an SQLite key store (E11) the codecs fit 6–8× more ML-KEM keys and 4–5.5× more FrodoKEM keys per MiB, and every loaded key decapsulated correctly. |
| **Backup / escrow / migration** of many private keys | 74–84% smaller key archives; the break-even model (E7) tells when compression also shortens transfers. |
| **Library implementer** | A transparent Python reference implementation (exact integers) for test-vector generation, a GNU C11 implementation, the correctness test suite with malformed-input cases, and the regression and fuzz tests of `21_Revision_v2/regression/`. |
| **Side-channel researcher** | A dudect methodology with positive controls; raw timing data for 12 build × core configurations; a documented compiler-introduced leak; a harness asymmetry that can produce or hide a difference; and an unexplained few-cycle difference on radix-class bodies (R1, R1b, R1c). |
| **Information-theory / crypto researcher** | Exact optimum of codes with a fixed number of lengths, a second-order law, a rate–leakage converse, and a leakage-to-security transfer for Fujisaki–Okamoto KEMs in the random-oracle model (`09_Formal_Mathematical_Model/`). |
| **Reviewer or replicator** | Frozen protocols, analysis scripts, SHA-256 manifests, and scripts that regenerate every headline number and figure (`analysis/tools/` for the first version, `21_Revision_v2/tools/` for the current one). |

## 6. Quick start

### Python reference implementation (no dependencies beyond the standard library)
```python
import os, sys
sys.path.insert(0, "11_Reference_Implementation")
from rrc import fips203, rrc_kem

ek, dk = fips203.keygen_internal(os.urandom(32), os.urandom(32), "ML-KEM-768")   # a fresh expanded key (2400 B)
code = rrc_kem.encode_dk(dk, "ML-KEM-768", "B1")                                  # fixed-length record, 513 B
assert rrc_kem.decode_dk(code, "ML-KEM-768") == dk                                # bit-exact
```
The two-length B4 / R-PAD record codecs are in `rrc/rrc_e8.py` (`RecordCodec`), ML-DSA in `rrc/rrc_dsa.py`. See
[`docs/USAGE.md`](docs/USAGE.md).

### C implementation
Requires GCC (tested with GCC 16.2.0, MinGW-w64 UCRT, Windows 11). The code is GNU C11 (`-std=gnu11`; it uses `unsigned __int128`
and `__builtin_ctzll`), and the timing harnesses use the Win32 API for thread pinning.
```
powershell -File 12_Optimized_Implementation/build.ps1 -Gcc <path to gcc>        # B1 codec, self-tests, E3/E4 harnesses
powershell -File 12_Optimized_Implementation/build_e10.ps1 -Gcc <path to gcc>    # B4, constant-time B4, FrodoKEM; -O2/-O3/-Os
powershell -File 12_Optimized_Implementation/build_e11.ps1 -Gcc <path to gcc>    # E11 key-store harness DLL (ctypes)
```
The record formats are specified in [`12_Optimized_Implementation/FORMAT_B4_RPAD.md`](12_Optimized_Implementation/FORMAT_B4_RPAD.md).

### Reproducing the experiments
See [`docs/REPRODUCING.md`](docs/REPRODUCING.md).

## 7. Repository layout

| Path | Content |
|---|---|
| `11_Reference_Implementation/rrc/` | Python reference: FIPS 203/204 key generation, radix layer, B1/B3/B4/R-PAD codecs, record codecs |
| `12_Optimized_Implementation/` | C sources (`src/`), build scripts, measured binaries with `BUILD_INFO`, archived pre-hardening sources |
| `18_Correctness_Validation/` | test suite, independent oracle, test-vector generator |
| `14_Datasets/D2_NIST_ACVP/` | official NIST ACVP keyGen vectors used in E1 |
| `15_Experiments/` | protocols (`E8/E9/E10/E11_protocol.md`), orchestration and analysis scripts, launchers |
| `16_Raw_Results/` | raw outputs of E1–E11 with manifests |
| `17_Processed_Results/` | analysis outputs (`*_summary.md`, `*_results.json`, post-hoc notes) |
| `20_Ablation_Study/` | E6 ablation data |
| `05_Mathematical_Adaptation/` | exact computations: type classes, thresholds, rate–leakage numerics |
| `09_Formal_Mathematical_Model/` | theory notes with proofs (T1, T1.2, T5, T6, T7) and two independent audits |
| `analysis/tools/` | `extract_numbers.py` (every headline number of the first version from the result files), `make_figures.py` |
| `21_Revision_v2/` | second verification round: timing tests R1/R1b/R1c, recomputations, regression and fuzz tests, number and figure scripts of the current version, `CORRECTIONS.md` |
| `docs/` | usage and reproduction guides |

## 8. Security notes and limitations

- **Use the seed when you have it.** A 32–64-byte seed is always smaller than any record here.
- **Constant time.** Only the B4 body decoder (`b4ct`) is designed for constant-time execution, within a public length class.
  - No timing leakage was detected for **class-1 (short) bodies** (E9, E10, R1, and the staged re-test R1c).
  - For **radix-class (long) bodies**, used by about 3.5% of honest keys, a timing difference of a few clock cycles was detected
    (R1, R1c). They are **not covered** by the constant-time claim.
  - The B1 decoder showed no timing leakage in E4, but it is not claimed to be constant time, and at -O3/-Os it contains division
    instructions.
  - The reference B4 decoder, R-PAD, the FrodoKEM codec and the decapsulation routines of the E11 harness are **not** constant
    time.
- **Evidence.** The timing evidence is statistical (dudect) on one vendor (Intel, two micro-architectures) and one compiler (gcc).
  - Boundary inputs, invalid inputs and full-record decoding were tested on one core type at one optimization level.
  - No binary-level secret-taint analysis was performed.
  - Power and electromagnetic leakage, fault attacks and masking are out of scope.
- **Zeroization.** The code does not erase secret intermediate values (s, e, S, E, digits, ranks) after use. A deployment must add
  this.
- **Records are not encrypted.** The encoding provides no confidentiality; wrap the records if they leave the security boundary.
- **Keys in this repository.** All keys are deterministic research keys derived from public master strings. No operational key is
  included.
- **Omitted files.** The official FrodoKEM KAT files (`PQCkemKAT_*_shake.rsp`) and raw FrodoKEM key dumps are omitted; they are
  reproducible (see `docs/REPRODUCING.md`). Their hashes are kept in the manifests. The SQLite databases of E11 (`16_Raw_Results/E11/work/`,
  about 240 MB) are omitted for the same reason; `sizes.json` keeps their sizes, and the raw-variant databases were deleted after
  measurement as fixed in the protocol, with their SHA-256 recorded.

## 9. License

- Code: MIT ([`LICENSE`](LICENSE)).
- Data, results and documentation: CC BY 4.0 ([`LICENSE-DATA.md`](LICENSE-DATA.md)).
- The NIST ACVP vectors in `14_Datasets/` are NIST data and keep their original terms.
