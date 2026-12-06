# E9 post-hoc notes (2026-12-05; written after run 2, criteria unchanged)

## 1. Part F (FrodoKEM) — F-SUCCESS, valid
Gates C and F passed (official KAT: 3 x 100/100 for pk, sk, structure and codec round trip). 60 000 evaluation keys,
0 reconstruction failures, 0 unstructured keys. All three pre-registered conditions hold in all three sets
(see `E9_summary.md`). Integrity: frozen-config, protocol and analysis hashes unchanged; run-2 manifest re-checked
(177 files, 0 mismatches).

Reading of the numbers (no new criteria):
- F_RPAD_m2 (fixed two-length, <= 1 bit length leakage) is 1.01 / 0.85 / 0.89 % above the exact entropy record and
  37 / 33 / 27 % of the size of the best generic compressor (brotli-11).
- F_RANS (variable length, leaks the length) is 43-58 B smaller than F_RPAD_m2; this is the price of hiding the length.
- F_B0 / F_B1 (fixed length, no entropy coding) are 31-56 % above entropy: the entropy-coded layer is what matters.
- Escapes: 157 / 34 / 21 of 20 000 keys take the long class (l1 frozen on the tuning corpus); none escape to raw sk.
- Scope: compression of the **expanded** sk. When the generation seed is retained, a seed-only format is far smaller;
  the result is relevant where only expanded keys exist (imported keys, HSM exports, KAT-style storage).

## 2. Part C (constant-time B4) — verdict not yet determined
Stage 9 (dudect) **did not execute**. `e9 dudect` checked `argc < 10` while it is called with 9 argv entries, so all
six calls returned exit 2 before generating anything; the orchestrator ran them with `check=False` and did not
notice. The pre-registered `e9_analyse.py` substitutes max |t| = 99 for a missing CT file (fail-safe) and therefore
printed "LEAK DETECTED". **This is not a measurement**: no evidence of leakage or of its absence exists yet.

Measured parts of Part C: bit-exactness (gate C) and cost — full-record decode median 2.18 ms (ML-KEM-768,
limit 10 ms) and 4.11 ms (1024); 4.7x / 5.2x the reference decoder.

Fix (harness only, `b4ct.c` and `frodo.c` unchanged): correct argument check; stage 9 now stops if an output file is
missing; `--only-stage 9` mode with a separate manifest that refuses to overwrite data; launcher
`run_E9_stage9.cmd`. Completing stage 9 needs approval A5c. The Part C parameters and thresholds stay exactly as in
`E9_protocol.md`; the Part F outcome cannot influence them.

**Update 2026-12-06 (after A5c):** stage 9 was run alone (01:22–01:45; Part C parameters unchanged) and the
unchanged analysis was rerun. Verdict **CT-SUCCESS**: CT B4 max |t| = 1.10 (768) / 1.32 (1024), threshold 4.5;
the same test detects the reference B4 decoder (47.7 / 53.6) and R-PAD (817 / 1427), so it had the power to see
a leak of that size. Median decode, fixed vs random: 2057.8 vs 2057.7 us (768), 3903.4 vs 3900.9 us (1024).
Limits: one CPU and compiler, statistical evidence rather than proof, no power/EM analysis, no masking.

The output files of run 2 are preserved as `E9_results_run2_before_dudect.json` and `E9_summary_run2_before_dudect.md`.
