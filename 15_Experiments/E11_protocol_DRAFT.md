# E11 protocol (DRAFT, not approved, nothing run): end-to-end key-vault benchmark

Purpose: close limitation (vi) of the manuscript ("not evaluated inside a deployed key-management system") with an application-level
measurement. The codecs and their outputs are unchanged.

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
   compare the shared key. Time read+decode and read+decode+decapsulate (TSC; per-key median of 5 repetitions).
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
About 1 h on the E10 machine. No installs: SQLite is in the Python standard library, GCC is already present. Disk < 1 GB.

## 6. Approval
Runs only after the owner writes exactly: **"E11 ni boshlashga ruxsat beraman."** The orchestrator will refuse to run unless row A10 of
`00_Research_Management/APPROVAL_RECORD.md` is APPROVED.

## Not included here (separate decisions)
- **B2 (other CPU vendor):** needs access to an AMD or ARM machine.
- **B3 (second constant-time check with Valgrind secret tainting):** needs WSL with Ubuntu and Valgrind, about 1–2 GB download.
