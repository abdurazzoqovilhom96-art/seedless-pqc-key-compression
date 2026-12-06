# E11 summary: verdict **A-SUCCESS**

- Correctness: 0 failures (required 0) -> pass
- Storage (>= 70% vs raw): 768_B1 85.7%, 768_B4 87.5%, 1024_B1 83.3%, 1024_B4 83.3%, 640_F_RPAD_m2 77.1%, 976_F_RPAD_m2 75.0%, 1344_F_RPAD_m2 81.8% -> pass
- Cost: ML-KEM-768 B4 median read+decode 2.158 ms (<= 10 ms) -> pass

| set | variant | DB B/key | mean record B | overhead B/key | reduction | keys/MiB | read+decode ms (median / p99) | +decaps ms (median / p99) | failures |
|---|---|---|---|---|---|---|---|---|---|
| 768 | raw | 4108.3 | 2400.0 | 1708.3 | 0.0% | 255.2 | 0.024 / 0.0357 | 0.1248 / 0.1937 | 0 |
| 768 | seed | 77.0 | 64.0 | 13.0 | 98.1% | 13617.0 | 0.106 / 0.1337 | 0.2057 / 0.278 | 0 |
| 768 | B1 | 587.8 | 513.0 | 74.8 | 85.7% | 1784.0 | 0.1057 / 0.1279 | 0.2054 / 0.2663 | 0 |
| 768 | B4 | 514.5 | 462.6 | 51.8 | 87.5% | 2038.2 | 2.1577 / 2.4677 | 2.26 / 2.5897 | 0 |
| 1024 | raw | 4108.3 | 3168.0 | 940.3 | 0.0% | 255.2 | 0.0244 / 0.0336 | 0.1768 / 0.2309 | 0 |
| 1024 | seed | 77.0 | 64.0 | 13.0 | 98.1% | 13617.0 | 0.1558 / 0.2017 | 0.3071 / 0.4577 | 0 |
| 1024 | B1 | 685.7 | 663.0 | 22.7 | 83.3% | 1529.3 | 0.1557 / 0.1893 | 0.3067 / 0.4532 | 0 |
| 1024 | B4 | 685.7 | 594.3 | 91.4 | 83.3% | 1529.3 | 4.0499 / 4.6631 | 4.2099 / 4.844 | 0 |
| 640 | raw | 20492.3 | 19888.0 | 604.3 | 0.0% | 51.2 | 0.0456 / 0.0931 | 5.6985 / 6.6816 | 0 |
| 640 | F_RPAD_m2 | 4693.6 | 4609.7 | 83.9 | 77.1% | 223.4 | 5.9099 / 7.4312 | 11.8879 / 14.5233 | 0 |
| 976 | raw | 32780.3 | 31296.0 | 1484.3 | 0.0% | 32.0 | 0.0626 / 0.1059 | 13.1198 / 14.2801 | 0 |
| 976 | F_RPAD_m2 | 8204.3 | 6460.1 | 1744.2 | 75.0% | 127.8 | 13.4352 / 16.3945 | 26.4819 / 32.4236 | 0 |
| 1344 | raw | 45068.3 | 43088.0 | 1980.3 | 0.0% | 23.3 | 0.0914 / 0.1482 | 24.1758 / 27.6434 | 0 |
| 1344 | F_RPAD_m2 | 8207.2 | 6997.1 | 1210.0 | 81.8% | 127.8 | 23.9851 / 27.9397 | 47.8098 / 55.4383 | 0 |

## Run
2026-12-06 19:51–21:52 (wall 7 296 s), launcher exit 0, approval A10. Gate passed: FrodoKEM official KAT 100/100 per set (pk, sk, ct,
ss on encapsulation and decapsulation); ML-KEM 50 keys per set equal to kyber-py 1.2.0 (key generation, decapsulation, implicit
rejection), B1/B4 round trip exact. 10 000 keys per set (indices 5 000 000–5 009 999), 5 repetitions per key, load phase pinned to
logical CPU 2; SQLite page size 4096. `manifest.json` 26 files re-checked, 0 mismatches; protocol and analysis hashes equal the frozen ones.
Raw-variant and ciphertext-store databases deleted after measurement (sizes and SHA-256 in `sizes.json`), as fixed in protocol §7.7.

## Observations (reported, not judged)
1. **Page granularity decides the end-to-end saving.** A raw ML-KEM key (2400 or 3168 B) takes one 4096-B page in both sets, so the raw
   store costs 4108 B/key for 768 and 1024 alike; the record codes therefore save more on disk (83–88%) than on the record itself (79–81%).
2. **ML-KEM-1024: B4 = B1 on disk (685.7 B/key).** Six records fit in a page whether they are 592/660 B (B4) or 663 B (B1); the 69-byte
   mean per-record advantage of B4 disappears in this store. For ML-KEM-768 B4 still saves 73 B/key over B1 (514.5 vs 587.8).
3. **FrodoKEM records exceed one page.** F_RPAD records (4.6–7.0 KB) use one overflow page; 976 and 1344 therefore cost the same
   (≈ 8.2 KB/key) and FrodoKEM-976 has the smallest saving (75.0%).
4. **Loading cost.** B4 constant-time read+decode median 2.16 ms (768) and 4.05 ms (1024); B1 0.11 / 0.16 ms. FrodoKEM F_RPAD load is
   dominated by rebuilding the public matrix product (5.9 / 13.4 / 24.0 ms), about the cost of one decapsulation.
5. **Seed reference.** If the 64-byte seed is available, 77 B/key (98.1%); this is the case the codes do not address (seedless keys).

