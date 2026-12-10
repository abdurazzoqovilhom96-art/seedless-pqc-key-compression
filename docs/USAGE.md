# Using the codecs

## Which codec should I use?

| Situation | Codec | Record size (ML-KEM-768) | Length leakage | Decoder |
|---|---|---|---|---|
| Seed is available | store the seed | 64 B | none | KeyGen |
| Seedless key, nothing about the key may leak through its size | **B1** (fixed length) | 513 B | none | B1; no timing leakage found in E4, but not claimed constant time |
| Seedless key, smaller record with a negligible long class | B3 / B3R (top-set code; *not* fixed length, see [`CORRECTIONS.md`](../21_Revision_v2/CORRECTIONS.md)) | 494 B (511 B with probability ≈ 2^−128) | ≈ 2^−121 bit | not constant time |
| Seedless key, smaller record acceptable with ≤ 1 bit of length information (honest keys) | **B4, m = 2** | 461 or 511 B (mean 462.7 B) | 0.2163 bit (exact, ideal source) | `b4ct`: designed for constant time; no leakage detected for 461-B (class-1) records, **a timing difference detected for 511-B (radix-class) records** |
| Length is hidden by an outer layer or is not observable | exact-model rANS | 445–472 B (mean 458.3 B) | reveals a near-continuous statistic of the secret | not constant time |
| FrodoKEM secret key | **F_RPAD_m2** | 4,599 or 6,040 B (FrodoKEM-640) | 0.066 bit (empirical) | not constant time |

If every key must load in constant time, note that no decoder in this repository is claimed constant time for all records. Treat
radix-class (511-B / 660-B) B4 records as leaking (README, Sec. 3.5).

## Python reference (`11_Reference_Implementation/rrc`)

```python
import os, sys
sys.path.insert(0, "11_Reference_Implementation")
from rrc import fips203, rrc_kem, rrc_dsa, rrc_e8

# ML-KEM: fixed-length B1 record
ek, dk = fips203.keygen_internal(os.urandom(32), os.urandom(32), "ML-KEM-768")
rec = rrc_kem.encode_dk(dk, "ML-KEM-768", "B1")     # 513 bytes; header byte = (variant << 4) | set id
assert rrc_kem.decode_dk(rec, "ML-KEM-768") == dk

# ML-KEM: two-length B4 record (compact body 396 B -> records of 461 or 511 B)
codec = rrc_e8.RecordCodec("ML-KEM-768", "B4", [396])
rec = codec.encode(dk)
assert codec.decode(rec) == dk

# ML-DSA: rrc_dsa.encode_sk(sk, "ML-DSA-65", "B1") / rrc_dsa.decode_sk(code, "ML-DSA-65")
```

Notes:
- Any input that is not a well-formed key of the stated parameter set is stored as an escape record (header + original bytes) and
  decoded byte-exactly.
- The decoder is strict: non-canonical records are rejected (`None`).
- The B4 constructor builds exact type-class tables with Python big integers; this takes some seconds for ML-KEM-1024.

## C implementation (`12_Optimized_Implementation/src`)

- `rrc.c / rrc.h`: B1 codec for ML-KEM dk and ML-DSA sk, codec A for ML-KEM ek, ML-KEM/ML-DSA key generation.
- `b4.c / b4.h`: B4 and R-PAD bodies (reference, not constant time).
- `b4ct.c / b4ct.h`: B4 encoder/decoder designed for constant-time execution, bit-exact with `b4.c`. `b4ct.h` states the threat
  model: the record length is public, digits and ranks are secret. Tested result: no timing leakage detected for class-1 (short)
  bodies; a timing difference of a few cycles detected for radix-class (long) bodies (`21_Revision_v2/`).
- `frodo.c / frodo.h`: FrodoKEM key generation (checked against the official KAT) and the seedless FrodoKEM record codecs.
- The record formats are specified byte by byte in `12_Optimized_Implementation/FORMAT_B4_RPAD.md`.

The code is GNU C11 (`-std=gnu11`; it uses `unsigned __int128` and `__builtin_ctzll`). The harnesses (`bench.c`, `ctest.c`, `e8.c`, `e9.c`, `coreprobe.c`) use Win32 calls for thread pinning
and timing.
