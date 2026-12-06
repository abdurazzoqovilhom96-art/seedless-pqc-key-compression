# E11 protocol (FROZEN 2026-12-06, approval A10): end-to-end key-vault benchmark

The approved text is `E11_protocol_DRAFT.md` (kept unchanged). This file repeats it and adds, in section 7, the implementation details
fixed before the run. Sections 1–6 (question, setup, procedure, endpoints, criteria) are unchanged in substance.

## 1. Question
In a key store of the kind used by key vaults and HSM backups, how much storage do the encodings save end to end (including
database page overhead), what does loading a key cost, and does every loaded key decapsulate correctly?

## 2. Setup
- **Store:** SQLite (Python standard library `sqlite3`), table `keys(id INTEGER PRIMARY KEY, rec BLOB NOT NULL)`, one database per set
  and variant, `VACUUM` before measuring the file size.
- **Variants per ML-KEM set (768, 1024):** raw expanded key (2400 / 3168 B); B1 fixed length; B4 two-length with the
  constant-time decoder; seed (64 B) as an "if the seed were available" reference only.
- **Variants per FrodoKEM set (640, 976, 1344):** raw secret key; F_RPAD_m2.
- **Code path:** the existing C sources compiled as a shared library (`gcc -O2 -shared`, same flags as E10; no algorithm change)
  and called from Python through `ctypes`.
- **Corpus:** 10,000 deterministic research keys per set, from a new master string and an index range disjoint from E1–E10.

## 3. Procedure (per set and variant)
1. Generate the keys; encode; insert all records in one transaction; `VACUUM`; record the file size.
2. For every key: encapsulate once with the public key and keep (ciphertext, shared key).
3. Load phase on the pinned P-core (logical CPU 2): for each key, read the record, decode, decapsulate the stored ciphertext and
   compare the shared key. Time read+decode and read+decode+decapsulate (per-key median of 5 repetitions).
4. Write raw CSVs and a SHA-256 manifest.

## 4. Endpoints and pre-registered criteria
- **Primary:** database bytes per key (file size / number of keys) for each variant.
- **Correctness:** number of keys whose loaded key does not decapsulate to the stored shared key. Required: **0**.
- **Storage:** reduction of database bytes per key against the raw variant. Required: ≥ 70% for ML-KEM B1 and B4, and ≥ 70% for
  FrodoKEM F_RPAD_m2.
- **Cost:** median read+decode time of B4 (constant time) for ML-KEM-768 ≤ 10 ms.
- **Verdict:** A-SUCCESS if all three hold; A-PARTIAL if correctness holds but storage or cost fails; A-FAIL on any correctness failure.
- Reported, not judged: seed variant sizes; read+decode+decapsulate times; keys per MiB.

## 5. Resources
Estimated in the draft as about 1 h. Revised after measuring per-operation costs (FrodoKEM-1344 decapsulation ≈ 25 ms, decode ≈ 25 ms):
about 2 h wall time, dominated by the pinned FrodoKEM load phase. Procedure and criteria are not changed to shorten it. No installs.

## 6. Approval
Approved by the owner on 2026-12-06 with the exact text "E11 ni boshlashga ruxsat beraman." (row A10 of
`00_Research_Management/APPROVAL_RECORD.md`). The orchestrator refuses to run unless A10 is APPROVED.

## 7. Implementation details fixed before the run
1. **Harness:** `12_Optimized_Implementation/src/e11.c`, built as `bin_e11/e11.dll` with
   `gcc -O2 -std=gnu11 -march=x86-64-v2 -shared` from the unchanged sources (b4.c, b4ct.c, bignum.c, keccak.c, mlkem.c, mldsa.c, rrc.c;
   frodo.c and e9.c are included textually). Codec configurations are the frozen E8 (`cfg_768.txt`, `cfg_1024.txt`, codec `B4_m2`)
   and E9 (`fcfg_*.txt`, codec `F_RPAD_m2`) files.
2. **Decapsulation code added for this campaign** (the codec code had none): ML-KEM decapsulation per FIPS 203 (Alg. 18) and FrodoKEM
   encapsulation/decapsulation (salted FO). Not constant time; used only to check correctness and to report decapsulation time.
   They must pass the gate (item 6) before any measurement.
3. **Keys:** ML-KEM key i is derived from (d‖z) = SHAKE256(SHAKE256("RRC-E11-master-2026-12-06", 32) ‖ set name ‖ le64(i), 64);
   FrodoKEM key i from SHAKE256(SHAKE256("RRC-E11-frodo-master-2026-12-06", 32) ‖ set name ‖ le64(i)) as in E9. Indices
   i = 5,000,000 … 5,009,999. Encapsulation randomness for key i: SHAKE256("RRC-E11-encaps|" ‖ set ‖ "|" ‖ i) (32 bytes for ML-KEM,
   3·lensec bytes μ‖salt for FrodoKEM). Research keys only.
4. **Records:** raw = the secret key bytes; seed = d‖z (64 B), loaded by re-running key generation; B1 = `rrc_kem_encode_dk`; B4 = header
   ‖ ρ ‖ z ‖ class-coded body, decoded by the constant-time decoder `b4ct_decode`; F_RPAD_m2 = `frec_encode` of E9.
5. **Timing:** `time.perf_counter_ns` (Windows QueryPerformanceCounter) around (SELECT + decode) and (SELECT + decode + decapsulate),
   five consecutive repetitions per key on the main thread pinned with `SetThreadAffinityMask` to logical CPU 2; per-key medians
   recorded. ("TSC" in the draft is replaced by QPC because timing is taken in Python.) Generation, encoding and encapsulation (steps
   1–2, not timed) run in a process pool, closed before the load phase.
6. **Gate (stage 1, stop on any failure):** FrodoKEM official KAT files (100 entries per set): key generation, encapsulation (ct and ss)
   and decapsulation must all match; ML-KEM, 50 keys per set: key generation and decapsulation equal kyber-py 1.2.0, implicit rejection
   of a modified ciphertext equal to kyber-py, and B1/B4 record round trip exact.
7. **Disk:** SQLite default page size (recorded). Databases of the raw variants and the ciphertext store are deleted after measurement
   (size and SHA-256 recorded in the results); all compressed-variant databases are kept.
8. **Outputs:** `16_Raw_Results/E11/`: `frozen_config.json`, `gate.json`, `sizes.json`, `load_<set>_<variant>.csv`
   (id, rec_len, read_decode_ns, full_ns, ok), `e11_run.log`, `manifest.json`; analysis writes `e11_summary.json` and `e11_summary.md`.
