# E7 — System-level break-even model (model with measured inputs; not an end-to-end measurement)

Model (experimental plan Sec. 8): T_total = T_enc + S/R + T_dec versus S0/R for the uncompressed key. Compression pays off when
R < R* = (S0 − S) / (T_enc + T_dec). For data at rest that is compressed once and only read back, the read-path break-even is
R*_read = (S0 − S) / T_dec. Inputs: exact sizes (B1 / A codecs) and median C latencies of E3 (portable C, one P-core).

| Key | S0 → S (B) | Saved | T_enc + T_dec (µs) | R* (both ends) | R*_read (decode only) |
|---|---|---|---|---|---|
| ML-KEM-512 dk | 1632 → 425 | 1207 | 76.5 | 15.8 MB/s ≈ 126 Mbit/s | 31.6 MB/s ≈ 253 Mbit/s |
| ML-KEM-768 dk | 2400 → 513 | 1887 | 144.9 | 13.0 MB/s ≈ 104 Mbit/s | 26.2 MB/s ≈ 209 Mbit/s |
| ML-KEM-1024 dk | 3168 → 663 | 2505 | 235.2 | 10.6 MB/s ≈ 85 Mbit/s | 21.4 MB/s ≈ 171 Mbit/s |
| ML-DSA-44 sk | 2560 → 663 | 1897 | 279.7 | 6.8 MB/s ≈ 54 Mbit/s | 13.6 MB/s ≈ 109 Mbit/s |
| ML-DSA-65 sk | 4032 → 1184 | 2848 | 496.2 | 5.7 MB/s ≈ 46 Mbit/s | 11.5 MB/s ≈ 92 Mbit/s |
| ML-DSA-87 sk | 4896 → 1185 | 3711 | 868.0 | 4.3 MB/s ≈ 34 Mbit/s | 8.6 MB/s ≈ 69 Mbit/s |
| ML-KEM-512/768/1024 ek | 800/1184/1568 → 785/1161/1537 | 15/23/31 | 2.3/3.4/4.4 | ≈ 53–56 Mbit/s | — |

Interpretation (modelled, to be stated as such):
* For **storage** (HSM / smart-card flash, key databases, backups) the dominant benefit is capacity: 3.4–4.8× more private keys in the
  same space; the cost is a decompression comparable to one KeyGen (0.80–0.93×) when a key is loaded.
* For **transmission** of private keys (backup, escrow, migration) compression shortens total time on links below ≈ 34–126 Mbit/s
  (portable C). With SIMD-optimised NTT/Keccak the latencies would shrink and R* rise proportionally — not measured here.
* For **public keys** the 15–31-byte saving is only worthwhile on slow links (< ≈ 55 Mbit/s) and is small in absolute terms.
* Variable network conditions, I/O stacks and protocol framing were not modelled; no end-to-end claim is made.
