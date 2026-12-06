# E3 (latency) and E4 (timing leakage) — optimised C implementation, measured

Build: WinLibs GCC 16.2.0 (MinGW-w64 UCRT, r3), flags `-std=gnu11 -O2 -Wall -Wextra -march=x86-64-v2` (`12_Optimized_Implementation/bin/BUILD_INFO.txt`).
Portable C, no SIMD intrinsics. Platform: Intel Core i5-13400F (hybrid), 31.8 GB RAM, Windows 11 Pro 10.0.26300.
Measurement: thread pinned to logical CPU 2 (performance core), high priority; `lfence; rdtsc; lfence`; TSC ≈ 2.496 GHz
(calibrated against QueryPerformanceCounter). Turbo/power settings were not changed and are not controlled (limitation).

## Correctness of the C implementation (prerequisite)
* Differential tests against the Python reference and kyber-py: 600 ML-KEM key pairs (keygen, dk code, ek code, decoding),
  150 encapsulations (K and ciphertext identical to kyber-py), 600 ML-DSA key pairs, 360 malformed inputs → 0 failures.
* C campaign: 100 000 D1 keys per set (600 000) → all structured, all exact sizes, all byte-exact round trips; rejection tests pass.
  Raw: `16_Raw_Results/E1C/c_selftest_100000.log`.

## E3 — latency (1 000 keys per set, 31 timed repetitions after one warm-up; per-key medians, then median over keys)
Raw: `16_Raw_Results/E3/e3_bench_c.csv`; processed: `17_Processed_Results/E3_latency_c.json` (IQR, p99, bootstrap 95% CI).

| Set | KeyGen_internal | RRC encode | RRC decode | decode / KeyGen (median, p99) | Encaps | encode_ek | decode_ek | decode_ek / Encaps |
|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 47.5 µs | 38.3 µs | 38.2 µs | 0.804, 0.807 | 51.8 µs | 0.88 µs | 1.37 µs | 2.66% |
| ML-KEM-768 | 78.9 µs | 72.8 µs | 72.1 µs | 0.913, 0.923 | 86.3 µs | 1.34 µs | 2.02 µs | 2.32% |
| ML-KEM-1024 | 126.0 µs | 118.1 µs | 117.2 µs | 0.930, 0.945 | 134.4 µs | 1.75 µs | 2.67 µs | 1.98% |
| ML-DSA-44 | 170.1 µs | 140.2 µs | 139.5 µs | 0.820, 0.832 | — | — | — | — |
| ML-DSA-65 | 299.4 µs | 248.9 µs | 247.4 µs | 0.829, 0.848 | — | — | — | — |
| ML-DSA-87 | 492.1 µs | 434.6 µs | 433.4 µs | 0.881, 0.916 | — | — | — | — |

* **H3 supported**: median decompression time is 0.80–0.93 of KeyGen in the same code base (largest single-key ratio 0.998).
* **H7 supported** (cost part): ek decoding costs 2.0–2.7% of Encaps (threshold 5%); sizes 785/1161/1537 B incl. header (E2).
* Absolute times are those of a portable, non-vectorised implementation and are **not** comparable with AVX2-optimised libraries;
  the ratios are the meaningful quantities (codec cost is dominated by the same NTT/Keccak work as KeyGen).

## E4 — dudect-style fixed-vs-random test (300 000 measurements per target, public data fixed)
| Run | Target | median class 0 / class 1 (ticks) | t (full) | max \|t\| over cropped subsets | Verdict |
|---|---|---|---|---|---|
| 1 (design flaw) | ML-KEM-768 decode | 200 607 / 200 891 | −0.68 | 28.08 | confounded |
| 1 | ML-KEM-768 encode | 201 866 / 202 091 | −0.52 | 22.04 | confounded |
| 1 | ML-DSA-65 decode | 615 407 / 615 615 | −1.58 | 6.19 | confounded |
| **2 (memory control)** | ML-KEM-768 decode | 183 564 / 183 558 | −1.25 | **1.25** | no evidence of leakage |
| **2** | ML-KEM-768 encode | 184 066 / 184 045 | −0.51 | **2.31** | no evidence of leakage |
| **2** | ML-DSA-65 decode | 612 243 / 612 205 | −0.30 | **0.89** | no evidence of leakage |

Run 1 used one hot buffer for the fixed class and 4 096 cold buffers for the random class; the signal (class 1 slower by
≈ 0.14%) disappeared when both classes cycled through 4 096 buffers (run 2), i.e. it was a cache/memory-layout artefact of the
harness, not a secret dependence. Both runs are preserved (`16_Raw_Results/E4/`, `FAILED_EXPERIMENTS.md`).

Static check: objdump of the compiled objects shows DIV/IDIV only in `radix_bits` (public sizes); none in arithmetic on secrets.

**H4: supported within the limits of the method** — no secret-dependent timing detected (|t| < 4.5) and no secret-dependent
division instructions. This is statistical and code-inspection evidence on one CPU and one compiler, **not a proof of
constant-time behaviour** (protocol Sec. 14); microarchitectural channels other than total execution time were not assessed.
