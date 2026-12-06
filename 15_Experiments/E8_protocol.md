# E8 protocol — one decisive campaign: modernised B4 versus matched padded rANS (R-PAD)

Status: **prepared, not run** (2026-12-05). Running requires approval A3 in `00_Research_Management/APPROVAL_RECORD.md`; the
orchestrator `e8_run.py` refuses to start otherwise. The SHA-256 of this file and of `e8_analyse.py` are written into
`16_Raw_Results/E8/frozen_config.json` before the evaluation corpus is generated; the analysis reports any later change and then
classifies the run as INVALID. Criteria are not changed after results are seen.

## 1. Question

For expanded ML-KEM decapsulation keys (dk available, the (d, z) pair not available, byte-exact reconstruction), does the
modernised B4 code store fewer total bytes than a strong alternative — exact-model rANS on the same transformed digits, padded to
permitted lengths (R-PAD) — under the same limit m on the number of observable record lengths, the same maximum record size and
the same external information, and at what decoding time and memory cost?

Matched conditions (both codecs): same digits (B1 residual transform), same header/rho/z (65 bytes), same full-radix last class
(max record 511 / 660 B), same number m of record lengths on K, decoder receives the record length (one-to-one codes), same
escape record outside K, same strict canonical decoding, same tuning rule and tuning corpus.

## 2. Corpus

Key i of set S: (d ‖ z) = SHAKE256(SHAKE256("RRC-E8-master-2026-12-05", 32) ‖ S.name ‖ le64(i), 64), (ek, dk) =
ML-KEM.KeyGen_internal(d, z) (C implementation, NIST ACVP-checked in E1). Deterministic research keys, never operational keys.

| Corpus | Indices | Size per set | Use |
|---|---|---|---|
| tuning | [0, 20 000) | 20 000 | length tuning (both codecs), C/Python differential (first 200) |
| evaluation | [1 000 000, 1 100 000) | 100 000 | all endpoints; disjoint from tuning |
| timing / memory | first 1 000 evaluation keys | 1 000 | cost measurements |

## 3. Codecs evaluated on every key (per parameter set)

| Name | Role |
|---|---|
| B4_m2, RPAD_m2 | primary pair (own tuned lengths, m = 2) |
| RPADonB4_m2 | R-PAD on B4's lengths (comparison 1: identical lengths) |
| B4onRPAD_m2 | B4 on R-PAD's lengths (comparison 1, other direction) |
| B4_m4, RPAD_m4, RPADonB4_m4, B4onRPAD_m4 | the same for m = 4 |
| RPAD_m3 | interpretive: R-PAD with one more observable length |
| B3R | reference: B3 compact length (494 / 632 B) with full-radix fallback (lengths {494, 511} / {632, 660}) |
| B1 | reference: fixed-length blocked radix, 513 / 663 B |

## 4. Tuning and freezing (comparison 2: each codec's own best lengths)

For each codec family and m: compact body lengths on the grid (m = 2: [⌊N·H/8⌋ − 6, R); m = 3, 4: [⌊N·H/8⌋ − 4, ⌊N·H/8⌋ + 30),
H = 2.0306390622 bits) minimising the mean record size on the tuning corpus; last length = R; ties → lexicographically smallest.
The same rule, grid, corpus and maximum record apply to both codecs. The tuned lengths, the codec list, the hashes of this protocol,
of `e8_analyse.py` and of `e8.exe` are frozen in `frozen_config.json` (+ `.sha256`) before any evaluation key is generated.
Model-optimal lengths (exact computation, `b4_exact_design.json`): ML-KEM-768 B4 m2 [396], R-PAD m2 [400], B4 m4 [389, 393, 399],
R-PAD m4 [392, 397, 403], R-PAD m3 [395, 402]; ML-KEM-1024 B4 m2 [528], R-PAD m2 [531], B4 m4 [519, 524, 531], R-PAD m4
[522, 527, 535], R-PAD m3 [525, 534]. Differences between tuned and model-optimal lengths are reported, not corrected.

## 5. Verification gate (before the evaluation corpus)

1. B1 regression: `bin_e8/rrc_selftest.exe` (refactored `rrc.c`) on the E1 C vectors and 1 000 keys per set — 0 failures.
2. `e8 selftest` per set: radix round trips and rejection of V = 5^N; B4: 3 000 vectors (edge vectors, uniform, CBD), rank 0 and
   rank |C_j| − 1 decode and re-encode, rank |C_j| rejected, 1 000 random bodies per class rejected or canonical, compact vectors
   rejected in the radix class; R-PAD: round trips, non-zero padding rejected, class skipping rejected, random bodies rejected or
   canonical; records: 8 self-test keys, 2 arbitrary byte strings, 2 keys with corrupted H(ek), truncated records, wrong variant,
   non-canonical escape records — 0 failures.
3. Python unit tests (100 vectors per codec) and byte identity of every C table with the table of the Python reference code.
4. C/Python differential on tuning keys 0–199: every C record equals the Python reference record byte for byte, and the Python
   decoder reconstructs the same digits and dk.

Any failure stops the campaign before evaluation (`stage5_gate.json`).

## 6. Endpoints

* **Primary:** Δ_own = mean over the 100 000 ML-KEM-768 evaluation keys of (record bytes B4_m2 − record bytes RPAD_m2).
  Negative favours B4. Escape records (if any) count with their real length for both codecs.
* **Comparison 1 (identical lengths):** Δ_same = B4_m2 − RPADonB4_m2 (required for full success) and B4onRPAD_m2 − RPAD_m2
  (reported).
* **Secondary:** Δ_own for ML-KEM-768 m = 4 and for ML-KEM-1024 m = 2.
* **Exploratory:** ML-KEM-1024 m = 4; B4_m2 − RPAD_m3 (cost of one extra observable length); B4_m2 − B3R; B4_m2 − B1.
* **Measured per codec:** reconstruction (byte-exact, strict decoder), mean and maximum bytes, class frequencies, fallback
  (radix-class) frequency, escapes; encode and decode time; peak memory.

## 7. Statistics and sample size

* Paired per-key differences; 95% CI = mean ± 1.96 · s / √n (decision rule); percentile bootstrap (10 000 multinomial
  resamples, seed 20261205) reported as a sensitivity check.
* Sample size. Under the ideal model the record-length SDs are 9.1 B (B4_m2: 461/511 B, P(511) = 0.0345) and 8.2–8.4 B
  (RPAD_m2: 465/511 B, P(511) ≈ 0.032–0.035), so SD(Δ) ≤ 17.6 B. With n = 100 000 the CI half-width is ≤ 0.11 B; n ≈ 4 800
  would already give ±0.5 B. The larger n is chosen for (i) the class-frequency tests (rarest predicted class: B4_m4 radix class, P ≈ 0.004,
  ≈ 400 expected events) and (ii) the reconstruction claim: 0 failures in 100 000 keys bounds the per-key failure rate by
  3.0·10⁻⁵ (95%, rule of three) per codec and set.
* B4 class frequencies are tested against the exact ideal-model probabilities (two-sided binomial z tests, Holm-adjusted
  family-wise level 0.01). R-PAD class frequencies are checked against the deterministic interval given by the rANS length bounds
  (±3 SE). A rejection is reported as "ideal model not confirmed"; it does not change the classification.

## 8. Thresholds and classification (applied by `e8_analyse.py` exactly as written)

Constants: minimum meaningful saving δ_min = 1.0 byte per record (one storage unit; ≈ 0.2% of the R-PAD mean). Cost limits for
B4_m2 on ML-KEM-768 (single pinned logical CPU): median over keys of per-key median full-record decode time ≤ 10 ms, 99th
percentile ≤ 25 ms; peak working set of the B4_m2 process minus that of the RPAD_m2 process ≤ 64 MiB. (The cost limits are the
investigator's choice for loading one stored key; they are stated before the run and not tuned.)

With U, L = upper, lower bound of the 95% CI of Δ_own (ML-KEM-768, m = 2), in this order:

1. **INVALID** — protocol, analysis script or frozen configuration changed after freezing; verification gate failed; corpus
   incomplete; or an R-PAD reconstruction failure (comparison not interpretable).
2. **REJECTION** — any reconstruction failure of B4, B3R or B1 on the claimed domain, or any C/Python disagreement (the lossless
   claim is invalidated); or L > 0 (R-PAD smaller).
3. **INCONCLUSIVE** — U ≥ 0.
4. **FULL SUCCESS** — U < −δ_min, and Δ_same (B4 lengths) has CI upper bound < −δ_min, and both cost limits hold, and both
   secondary endpoints have CI upper bound < 0.
5. **PARTIAL SUCCESS** — U < 0 but at least one condition of 4 fails (the reasons are listed).

## 9. Predictions recorded before the run (ideal model, exact computation; labels as in the audit)

| Quantity | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| B4 m2 mean record (lengths) | 462.7231 B (461 / 511) | 594.3574 B (593 / 660) |
| R-PAD m2 mean record, own best | 466.49–466.59 B (465 / 511) | 598.14–598.27 B (596 / 660) |
| Δ_own m2 | −3.76 … −3.87 B | −3.78 … −3.91 B |
| Δ_same m2 (R-PAD on B4 lengths) | −8.34 … −8.78 B | −6.66 … −7.04 B |
| B4 on R-PAD lengths − R-PAD, m2 | −1.41 … −1.51 B | −1.95 … −2.09 B |
| B4 on R-PAD lengths − R-PAD, m4 | −2.65 … −2.77 B | −2.81 … −2.94 B |
| Δ_own m4 | −3.72 … −3.84 B | −3.73 … −3.86 B |
| R-PAD m3 mean (own best) | 462.38–462.49 B | 593.13–593.25 B |
| B4_m2 − RPAD_m3 | +0.24 … +0.35 B (R-PAD with one more length is slightly smaller) | +1.11 … +1.23 B |

R-PAD values are intervals because the rANS length is bounded, not computed per vector, by the model (I(x) + 23 < bits ≤ I(x) + 32).
The predicted primary saving (≈ 3.8 B, ≈ 0.8% of the R-PAD mean) exceeds δ_min but is smaller than the 4.1 B that R-PAD gains
by allowing a third length. If the predictions hold, the honest reading is: at equal length leakage B4 is ≈ 0.8% smaller and
provably optimal for its lengths; B4 at m = 2 is about as small as R-PAD at m = 3, i.e. it saves ≈ 0.58 bit of length leakage at
equal size.

## 10. Security statements tested or bounded

* Bound (proved, any key distribution): with K = (s, e, z), P = rho and record length L, L takes at most m values given P on D_KG,
  so I(K; L | P) ≤ H(L | P) ≤ log2 m (1 bit for m = 2, 2 bits for m = 4); identical for B4 and R-PAD at the same m. Keys whose
  rho fails bounded SampleNTT get the escape length, a function of P alone.
* Empirical length entropy Ĥ(L) (plug-in from class frequencies; e.g. ≈ 0.22 bit predicted for B4_m2) is an estimate under the
  KeyGen distribution and is reported separately; it is not a bound.
* Guessing: by the average-min-entropy chain rule (Dodis–Ostrovsky–Reyzin–Smith 2008, Lemma 2.2(b)), H̃∞(K | P, L) ≥ H∞(K | P) −
  log2 m, i.e. the one-guess success probability grows by at most a factor m. This is **not** transferred to IND-CCA security of
  ML-KEM; no such reduction is claimed.
* Timing: measured as cost only. B4 and R-PAD are not constant-time and no constant-time claim is made.

## 11. Resources and expected duration (estimates; nothing has been measured for B4 yet)

Machine: Intel Core i5-13400F (6 P + 4 E cores, 16 threads), 32 GB RAM, Windows 11, GCC 16.2.0 (-O2), Python 3.13 venv.
Estimated: tables 5–15 min; gate 5–15 min; evaluation (8 processes, 11 codecs × 100 000 keys × 2 sets) 10–30 min; Python
cross-check 10–30 min; timing (one pinned P-core thread, logical CPU 2) 10–30 min; memory 2 min. Total ≈ 1–2 h, upper bound 4 h.
Disk < 0.5 GB, RAM < 6 GB. No new dependencies, no network access.

## 12. Outputs

Raw: `16_Raw_Results/E8/` (tuning CSVs, frozen configuration, tables, gate report, evaluation CSVs + summaries + record dumps,
cross-check, timing CSVs, memory JSONL, logs, manifest with SHA-256 of every file). Processed: `17_Processed_Results/E8_results.json`,
`E8_summary.md`, `E8_mean_bytes.svg`. E1–E7 are not rerun.
