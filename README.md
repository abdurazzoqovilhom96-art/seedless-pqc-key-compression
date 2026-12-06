# Seedless PQC key compression

Lossless, bit-exact compression of **expanded post-quantum private keys whose seed is not available**: ML-KEM (FIPS 203),
ML-DSA (FIPS 204) and FrodoKEM. The repository contains:

- the codecs, as a Python reference implementation and an optimized C implementation;
- a constant-time ML-KEM decoder;
- eleven experiment campaigns (E1–E11), most of them with pre-registered protocols;
- all raw measurements, with SHA-256 manifests;
- theory notes with full proofs.

> **Status:** research prototype. The code is not a hardened production library (see [Security notes](#security-notes-and-limitations)).
> A manuscript describing the work is in preparation; a citation will be added here.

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
(one or two). The leakage of the length is computed exactly.

## 3. Results at a glance

All numbers below come from the files in `17_Processed_Results/` and `16_Raw_Results/`. Sizes are bytes per key.

### 3.1 Compression

| Key | Standard | Best generic compressor | Fixed length (B1) | Two lengths (B4 / F_RPAD), mean | Entropy bound | Above bound |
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
- The fixed-length B1 code for ML-KEM saves 74–79% and reveals nothing through its length.
- The optimal fixed-length code B3 reaches 494 / 632 B for ML-KEM-768 / -1024.
- An unconstrained variable-length rANS coder reaches 367.0 / 458.3 / 588.2 B for ML-KEM-512 / -768 / -1024, but its length reveals
  the self-information of the key to within one byte. It is reported for comparison only.
- The FrodoKEM two-length code was shorter than the best general-purpose compressor on **1,000 of 1,000** keys of every parameter set.
- ML-KEM public keys (ek) are coded at 785 / 1,161 / 1,537 B instead of 800 / 1,184 / 1,568 B.

### 3.2 Information revealed by the record length (two-length codes)

| Set | P(long class) | H(length class) [bit] | Source |
|---|---:|---:|---|
| ML-KEM-768 (B4) | 0.0345 model / 0.0339 observed | 0.2163 | exact type-class computation |
| ML-KEM-1024 (B4) | 0.0349 model / 0.0351 observed | 0.2186 | exact type-class computation |
| FrodoKEM-640 / 976 / 1344 | 157 / 34 / 21 of 20,000 | 0.066 / 0.018 / 0.012 | empirical (plug-in) |

The length class can reveal at most `log2 m` bits (1 bit for two lengths). In search games (key recovery, one-wayness) this costs at
most a factor `m` in the adversary's success probability. The theory notes show how this transfers to the IND-CCA proof of ML-KEM in the
random-oracle model ([`09_Formal_Mathematical_Model/t7_leakage_security.md`](09_Formal_Mathematical_Model/t7_leakage_security.md),
Sec. 2c). Fixed-length codes leak nothing.

### 3.3 Correctness

| Campaign | What was checked | Result |
|---|---|---|
| E1 (Python) | NIST ACVP keyGen vectors ML-KEM 75/75, ML-DSA 75/75; independent implementations 90/90 + 90/90; 600,000 keys (6 sets); ≈ 980,000 test checks incl. malformed inputs | 0 failures |
| E1C (C) | differential tests vs Python and an independent implementation; 600,000 keys | 0 failures |
| E8 | 11 codecs × 100,000 keys × 2 sets (ML-KEM-768/1024); C/Python byte identity | 0 reconstruction failures, 0 escapes |
| E9 | 20,000 keys × 3 FrodoKEM sets; official FrodoKEM KAT 3 × 100/100 (key generation and record round trip) | 0 failures |
| E9 / E10 | constant-time decoder vs reference, bit-exact: 39,250 + 39,250 checks per build | 0 failures |
| E11 | SQLite key store: 10,000 keys × 5 sets, every stored key loaded, decoded and used to decapsulate (140,000 loads) | 0 failures |

### 3.4 Cost

| Operation | Time (median) |
|---|---|
| B1 decode, ML-KEM-512 / 768 / 1024 (E3) | 38.2 / 72.1 / 117.2 µs = 0.80–0.93 × KeyGen of the same code base |
| B1 decode, ML-DSA-44 / 65 / 87 (E3) | 139.5 / 247.4 / 433.4 µs |
| B4 decode (non-constant-time), ML-KEM-768 / 1024 (E8) | 0.525 / 0.913 ms (R-PAD: 0.084 / 0.136 ms) |
| Constant-time B4 full-record decode, ML-KEM-768 / 1024, P-core, -O2 (E9) | 2.18 / 4.11 ms |
| Constant-time B4, all 6 build × core configurations (E10) | 1.81–4.89 ms (768), 3.37–8.66 ms (1024); E-core / P-core = 1.86–2.06 |
| FrodoKEM F_RPAD_m2 encode / decode, P-core (E9) | 5.62 / 6.00 ms (640), 13.20 / 13.78 ms (976), 22.45 / 23.17 ms (1344) |

The FrodoKEM time is dominated by generating the matrix `A`. All C code is portable C without SIMD, so absolute times are not
comparable with AVX2-optimized libraries.

### 3.5 Timing side channel (dudect, fixed-vs-random Welch t-test, threshold |t| = 4.5)

| Target | max \|t\| | Verdict |
|---|---|---|
| B1 decode / encode, ML-KEM-768; B1 decode, ML-DSA-65 (E4, run 2) | 1.25 / 2.31 / 0.89 | no evidence of leakage |
| Constant-time B4 decoder, ML-KEM-768 / 1024, P-core, -O2 (E9, 200,000 measurements) | 1.10 / 1.32 | no evidence of leakage |
| same, E10: {gcc -O2, -O3, -Os} × {Golden Cove P-core, Gracemont E-core} × {768, 1024} = 12 configurations | 0.91–3.22 | no evidence of leakage in any configuration |
| Positive control: reference (non-constant-time) B4 decoder, E9 / E10 | 47.73, 53.55 / 23.10–148.49 | leakage detected (as expected) |
| Positive control: R-PAD decoder, E9 / E10 (-O2) | 816.58, 1,426.98 / 418.55–1,347.40 | leakage detected (as expected) |

**A compiler lesson.** With `gcc -Os`, two divisions by public constants in the radix fallback of the constant-time decoder were
compiled into the `DIV` instruction on secret data, while `-O2` produced none. The code now uses a reciprocal multiplication with a
masked correction. A static scan finds no `DIV`/`IDIV` in the -O2, -O3 or -Os builds. Constant-time properties of C code must be checked
for every compiler setting.

### 3.6 End-to-end key store (E11)

10,000 keys per set were stored in SQLite (default 4,096-byte pages, one BLOB per key, `VACUUM` before measuring). Every key was then
read, decoded and used to decapsulate a stored ciphertext on the pinned P-core (per-key median of 5 repetitions). Pre-registered
verdict: **A-SUCCESS** (0 failures; ≥ 70% fewer database bytes per key; ML-KEM-768 B4 load ≤ 10 ms).

| Set | Variant | Record [B] | Database [B/key] | vs raw | Read + decode [ms] | + decapsulation [ms] |
|---|---|---:|---:|---:|---:|---:|
| ML-KEM-768 | raw | 2,400 | 4,108.3 | — | 0.02 | 0.12 |
| | seed (reference) | 64 | 77.0 | −98.1% | 0.11 | 0.21 |
| | B1 | 513 | 587.8 | −85.7% | 0.11 | 0.21 |
| | B4 (constant-time decoder) | 462.6 | 514.5 | −87.5% | 2.16 | 2.26 |
| ML-KEM-1024 | raw | 3,168 | 4,108.3 | — | 0.02 | 0.18 |
| | seed (reference) | 64 | 77.0 | −98.1% | 0.16 | 0.31 |
| | B1 | 663 | 685.7 | −83.3% | 0.16 | 0.31 |
| | B4 (constant-time decoder) | 594.3 | 685.7 | −83.3% | 4.05 | 4.21 |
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
| E4 | Timing leakage of B1 + static DIV scan | no evidence of leakage (after fixing a harness confound) | `17_Processed_Results/E3_E4_summary.md` |
| E5 / E5b | Optimal fixed-length code B3; capped and uncapped rANS | B3 494 / 632 B; capped rANS rejected | `17_Processed_Results/E5_topset_summary.md` |
| E6 | Ablation: which step gives the saving | partial transforms −3.0–3.9%; residual transform −72.5–73.7%; B1 −74.0–79.1% | `20_Ablation_Study/e6_ablation.json` |
| E7 | Break-even model for storage / transfer | model with measured inputs | `17_Processed_Results/E7_system_model.md` |
| E8 | B4 vs matched padded rANS (R-PAD), m = 2 and 4 | **FULL SUCCESS** (pre-registered) | `17_Processed_Results/E8_summary.md`, `E8_post_hoc_notes.md` |
| E9 | FrodoKEM compression + constant-time B4 decoder | **F-SUCCESS + CT-SUCCESS** | `17_Processed_Results/E9_summary.md`, `E9_post_hoc_notes.md` |
| E10 | Constant-time decoder on a second micro-architecture and three compiler levels | **P-SUCCESS** | `17_Processed_Results/E10_summary.md` |
| E11 | End-to-end key store (SQLite): disk space, load cost, decapsulation of every loaded key | **A-SUCCESS** | `17_Processed_Results/E11_summary.md` |

**Negative and unexpected results are kept:**
- **Hypothesis H2 falsified for ML-DSA-65.** brotli-11 saves 5.51% there.
- **H6 falsified.** Capped rANS does not reach the optimal fixed length.
- **E4 run 1.** It was confounded by a cache artefact of the harness.
- **E9 attempt 1.** It stopped at its correctness gate because of a bug, which was then fixed; its data are in `16_Raw_Results/E9_attempt1_gateF_failed/`.
- **E9 run 2.** Its dudect stage did not execute because of an argument check; it was completed separately.
- **E8 class-frequency tests.** Two tests of the reference code B3R were rejected by a floating-point artefact of the analysis script.
- **E11 page granularity.** In SQLite the two-length B4 code gave no space advantage over B1 for ML-KEM-1024.

The post-hoc notes document every case.

## 5. How others can use this repository

| You are… | What you can use |
|---|---|
| **HSM, key-vault or PKI developer** storing expanded ML-KEM/ML-DSA keys or FrodoKEM secret keys | The record formats and codecs, with a fixed-length (zero length leakage) or two-length option and a constant-time ML-KEM decoder. In an SQLite key store (E11) they fit 6–8× more ML-KEM keys and 4–5.5× more FrodoKEM keys per MiB, and every loaded key decapsulated correctly. |
| **Backup / escrow / migration** of many private keys | 74–84% smaller key archives; the break-even model (E7) tells when compression also shortens transfers. |
| **Library implementer** | A transparent Python reference implementation (exact integers) for test-vector generation, a portable C implementation, and the correctness test suite with malformed-input cases. |
| **Side-channel researcher** | A complete dudect methodology with positive controls, raw timing data for 12 build × core configurations, and a documented compiler-introduced leak. |
| **Information-theory / crypto researcher** | Exact optimum of codes with a fixed number of lengths, a second-order law, a rate–leakage converse, and a leakage-to-security transfer for Fujisaki–Okamoto KEMs (`09_Formal_Mathematical_Model/`). |
| **Reviewer or replicator** | Frozen protocols, analysis scripts, SHA-256 manifests and scripts that regenerate every headline number and figure (`analysis/tools/`). |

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
Requires GCC (tested with GCC 16.2.0, MinGW-w64 UCRT, Windows 11; the code is portable C11, and the timing harnesses use the Win32
API for thread pinning).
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
| `analysis/tools/` | `extract_numbers.py` (every headline number from the result files), `make_figures.py` |
| `docs/` | usage and reproduction guides |

## 8. Security notes and limitations

- **Use the seed when you have it.** A 32–64-byte seed is always smaller than any record here.
- **Constant time.** Only the B4 body decoder (`b4ct`) is designed and tested to be constant time, within a public length class. The B1
  decoder showed no timing leakage in E4. The reference B4 decoder, R-PAD, the FrodoKEM codec and the decapsulation routines of the
  E11 harness are **not** constant time.
- **Evidence.** The timing evidence is statistical (dudect) on one vendor (Intel, two micro-architectures) and one compiler (gcc).
  Power and electromagnetic leakage and masking are out of scope.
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
