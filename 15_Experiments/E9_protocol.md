# Campaign E9 — protocol (frozen before any key is generated; prepared 2026-12-05 under approval A4)

E9 runs only after approval **A5** is recorded as APPROVED in `00_Research_Management/APPROVAL_RECORD.md`; the orchestrator checks this.
It is launched in a separate console window (`15_Experiments/run_E9.cmd`). Nothing in this file may change after the run starts:
its SHA-256 and that of `e9_analyse.py` are written into `16_Raw_Results/E9/frozen_config.json` before the evaluation corpus exists.

## 1. Questions

* **Part F (T3, generality).** Does seedless residual compression of FrodoKEM secret keys (recover E = B − A·S from sk; store
  s ‖ seedA ‖ code(Sᵀ, E); recompute b and pkh) reduce the stored size far below the standard sk and below strong general-purpose
  compressors, losslessly, and how close does it come to the exact entropy bound?
* **Part C (T2, security engineering).** Is the new constant-time B4 implementation (`b4ct.c`) bit-exact with the reference B4 of E8,
  free of detectable timing leakage in a fixed-versus-random test, and within the E8 cost limit?
T1 (theory) needs no experiment: it is settled by exact computation (`09_Formal_Mathematical_Model/t1_theory.md`).

## 2. Material

* Binary `12_Optimized_Implementation/bin_e9/e9.exe` (built by `build_e9.ps1`, GCC 16.2.0 -O2; source hashes in BUILD_INFO.txt;
  static scan: `b4ct.o` contains no DIV/IDIV instruction).
* **FrodoKEM keys** (SHAKE variants of FrodoKEM-640/976/1344, standard key generation): key i of set S has
  (s ‖ seedSE ‖ z) = SHAKE256(SHAKE256("RRC-E9-frodo-master-2026-12-05", 32) ‖ S.name ‖ le64(i), lensec + seedSE + 16 bytes).
  Research keys only, never operational.
* **Official FrodoKEM KAT files** (downloaded in stage 0 only after A5): from
  `https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/master/FrodoKEM/KAT/`
  `PQCkemKAT_19888_shake.rsp` (7 868 412 B), `PQCkemKAT_31296_shake.rsp` (12 562 812 B), `PQCkemKAT_43088_shake.rsp` (17 281 213 B);
  total 37.7 MB (sizes from the GitHub tree listing). SHA-256 recorded on download.
* **ML-KEM**: the frozen E8 configuration files and B4 tables (`16_Raw_Results/E8/cfg_768.txt`, `cfg_1024.txt`, `tables/`), read-only;
  ML-KEM keys from the E8 master label at **fresh** indices: timing [2 000 000, 2 001 000), dudect fixed key 3 000 000 and pool from
  3 000 001.

## 3. Codecs (Part F)

Record = header ((variant ≪ 4) | sid) ‖ s ‖ seedA ‖ body; escape = sid ‖ sk (never expected). Strict canonical decoders; every record is
decoded back to the full sk and compared byte for byte.

| name | body |
|---|---|
| F_B0 | fixed width ⌈log2(2d+1)⌉ bits per digit (5 / 5 / 4) |
| F_B1 | mixed radix in 64-bit blocks (13 / 14 / 17 digits per block), constant length |
| F_RPAD_m2 | exact-model rANS (16-bit precision; χ probabilities are multiples of 2⁻¹⁶), padded to one tuned length l₁, else F_B1 body (m = 2 lengths, length leakage ≤ 1 bit) |
| F_RANS | the same rANS stream unpadded (variable length; reference for the cost of padding — leaks the exact length) |
| generic | zstd −19 and −22 (ultra), xz −9e, brotli q11 lgwin 24, bzip2 −9, zlib −9 on the raw sk (1000 keys per set) |

## 4. Stages (orchestrator `e9_run.py`)

0. approval check; download and hash the three KAT files.
1. synthetic self-tests: `e9 fselftest`.
2. **gate C**: `e9 ctcheck` with the E8 configuration and the E8 evaluation dumps (1000 keys × all B4 codecs) + 2000 synthetic vectors + random
   bodies, both sets. Any mismatch → stop (exit 4).
3. **gate F**: `e9 fkat` on the 100 KAT entries per set: key generation from the KAT DRBG seed must reproduce pk and sk exactly; every KAT sk
   must be structured and round-trip through F_B0, F_B1, F_RANS. Any mismatch → stop (exit 4).
4. tuning corpus, keys [0, 5000) per set: rANS stream length per key (+ histograms of Sᵀ and E digits).
5. freeze: l₁ per set = argmin over the grid [min rans_len − 1, |F_B1| − 1] of the mean record size on the tuning corpus (ties → smallest);
   write `frozen_config.json` (+ SHA-256 of this protocol, `e9_analyse.py`, `e9.exe`) and `fcfg_<set>.txt`.
6. evaluation corpus, keys [1 000 000, 1 020 000) per set, 8 processes; raw sk of the first 1000 keys dumped for stage 7.
7. generic compressors on the 1000 dumped keys per set (round trip checked).
8. CT timing: `e9 cttime` B4_m2, 1000 keys × (1 warm-up + 10) passes, logical CPU 2: reference decode, CT decode, CT full record decode
   (incl. dk reconstruction), reference encode, CT encode.
9. dudect-style fixed-versus-random test, logical CPU 2, class-0 bodies of B4_m2 (fixed key vs pool of 10 000 fresh keys, random
   interleaving): CT decoder 200 000 measurements; **positive controls** reference B4 decoder 50 000 and R-PAD decoder (RPAD_m2) 50 000.
10. FrodoKEM timing: `e9 ftime`, keys [3 000 000, 3 000 200) × (1 + 3) passes per codec, logical CPU 2 (encode incl. structure test;
    decode incl. reconstruction).
11. manifest (SHA-256 of every raw file).

## 5. Statistics and pre-registered decision rules (`e9_analyse.py`)

**Part F.** For each set: mean record bytes per codec with 95% CI (normal, n = 20 000); reconstruction failures; class counts; exact entropy
record h + N·H(χ)/8 (h = 1 + lensec + 16, N = 2·n·n̄); paired comparison F_RPAD_m2 vs best generic compressor per key (1000 keys); digit
histograms vs χ (χ² goodness of fit, reported, not part of the verdict).
* INVALID — gate F failed, or corpus incomplete.
* REJECTION — any reconstruction failure of any codec on any key.
* F-SUCCESS — for **all three** sets: (i) mean F_RPAD_m2 ≤ 0.25 × standard sk; (ii) F_RPAD_m2 shorter than the best generic compressor on
  **every** dumped key; (iii) mean F_RPAD_m2 ≤ 1.02 × exact entropy record.
* F-PARTIAL — otherwise.

**Part C.** dudect statistic: Welch t between the two classes on the raw ticks and after cropping at the pooled percentiles
{50, 60, 70, 80, 90, 95, 99}; leakage statistic = max |t| over these 8 versions; threshold 4.5.
* INVALID — gate C failed.
* LEAK DETECTED — max |t| ≥ 4.5 for the CT decoder in either set.
* INCONCLUSIVE — no leak for CT, but the reference-decoder positive control stays below 4.5 in both sets (test not sensitive).
* CT-SUCCESS — no leak for CT, positive control detected, and median CT full-record decode (ML-KEM-768) ≤ 10 ms (E8 cost limit).
* CT-PARTIAL — otherwise (cost limit exceeded).
A dudect pass is evidence, not proof, of constant-time behaviour (one CPU, one compiler, one input-class pair).

## 6. Predictions (made before the run; exact or model-based)

* F_RPAD_m2 mean record ≈ 4 608 / 6 459 / 7 000 B (Gaussian model), exact entropy record 4 564.2 / 6 404.2 / 6 936.3 B,
  F_B1 6 040 / 8 686 / 10 011 B, F_B0 6 433 / 9 801 / 10 801 B; standard sk 19 888 / 31 296 / 43 088 B
  (`05_Mathematical_Adaptation/t3_frodo_bounds.json`); i.e. ≈ −76.8% / −79.4% / −83.8%.
* Generic compressors cannot compress b (pseudorandom, 9 600 / 15 616 / 21 504 B), so their output is expected to stay above b + the
  entropy of Sᵀ — far above F_RPAD_m2.
* CT decode: a few milliseconds (ML-KEM-768), i.e. several times the reference decoder (0.45 ms in E8) but below 10 ms.
* dudect: CT |t| < 4.5; reference B4 and R-PAD decoders |t| ≫ 4.5.

## 7. Security statements

Length leakage of F_RPAD_m2 ≤ 1 bit (H(L) ≤ log2 2); F_RANS leaks its exact length and is reported only as a reference. FrodoKEM codecs are
not constant-time; the CT claim concerns `b4ct.c` only. Masking is not implemented (no power/EM equipment); no IND-CCA statement is derived.

## 8. Resources

Estimated wall time 1.5–2.5 h (upper bound 4 h); disk < 0.3 GB; RAM < 2 GB; up to 8 processes during stages 4 and 6, one pinned process
during timing. Network: only the three KAT downloads. No installation of software.

## 9. Outputs

Raw: `16_Raw_Results/E9/` (logs, CSV, JSON, KAT files, dumps, manifest). Processed: `17_Processed_Results/E9_results.json`, `E9_summary.md`.
