# Byte format of the modernised B4 code and of its matched competitor R-PAD (campaign E8)

Version 1, 2026-12-05. Implementations: `11_Reference_Implementation/rrc/{b4.py, rpad.py, rrc_e8.py}` (reference) and
`12_Optimized_Implementation/src/{b4.c, bignum.c, e8.c}` (C). Parameter sets: ML-KEM-768 (k = 3, N = 1536) and ML-KEM-1024
(k = 4, N = 2048), both eta1 = 2. The previous B1 format (variant 2) is unchanged; the pre-E8 sources are kept in
`12_Optimized_Implementation/archive_pre_E8/`.

## 1. What the decoder receives

1. The record bytes.
2. The record length, from the storage container (record boundary). The codes are **one-to-one, not prefix-free**: a record
   cannot be parsed out of a concatenation without this length.
3. The parameter set (also written in the low nibble of byte 0 and checked).
4. The public, key-independent codec tables (B4) and length lists (R-PAD). They are fixed per configuration, verified by
   SHA3-256, and contain no key material.

Nothing else is needed: (d, z) is not used, ek and H(ek) are recomputed.

## 2. Records

| Record | Bytes | Length |
|---|---|---|
| B4 / R-PAD | `hdr` ‖ rho (32) ‖ z (32) ‖ body | 65 + l_1, …, 65 + l_{m−1} (compact classes) or 65 + R (radix class) |
| escape | `set_id` ‖ dk | 1 + 2400 (ML-KEM-768), 1 + 3168 (ML-KEM-1024) |

* `hdr = (variant << 4) | set_id`, variant 5 = B4, 6 = R-PAD (2 = B1, 0 = escape); set_id 2 = ML-KEM-768, 3 = ML-KEM-1024.
* rho = dk[768k : 768k + 32], z = dk[768k + 64 : 768k + 96].
* R = ⌈⌈N log2 5⌉ / 8⌉ = 446 (N = 1536) or 595 (N = 2048) bytes; max record 511 / 660 B = capacity bound
  ⌈(N log2 5 + 512)/8⌉ = 510 / 659 B plus the 1-byte header.
* Body lengths satisfy l_1 < … < l_{m−1} < R. The class index is the position of the record length in this list, so all lengths
  are distinct; the escape length differs from every one of them.
* **Fallback accounting.** On the structured domain K (conditions K1–K5 of `formal_model.tex`) the record length takes exactly the
  m values above; the last one (radix) covers every vector not placed in a compact class, so there is no further fallback inside K.
  The escape record exists only for inputs outside K.

## 3. Digits

d_i = 2 − x_i ∈ {0, …, 4}, i = 0 … N−1, where x = (s_0, …, s_{k−1}, e_0, …, e_{k−1}) coefficient by coefficient,
s_i = NTT⁻¹(ByteDecode12(dk[384 i : 384 (i+1)])), e_i = NTT⁻¹(t̂_i − Σ_j Â_ij ∘ ŝ_j), centred into [−2, 2]
(identical to B1, `rrc_kem.structure`).

## 4. Radix body (class m, shared by B4 and R-PAD)

V = Σ_i d_i 5^i, written little-endian in R bytes. Valid iff V < 5^N (this also forces the unused high bits to zero).

## 5. B4 compact bodies

Type class of x: (a, b, c) = (#{|x_i| = 2}, #{|x_i| = 1}, #{x_i = 0}); |T(b, c)| = N! / (a! b! c!) · 2^(a+b); every vector of
T(b, c) has probability 4^b 6^c / 16^N under the ideal model.

**Classes.** Type classes are sorted by decreasing key 2b + c·log2 6 (= decreasing per-vector probability; distinct (b, c) give
distinct keys). Compact class j = 1 … m−1 receives the next whole type classes while its total count stays ≤ 2^(8 l_j). In every
row b, class j is a contiguous interval c ∈ [lo_j(b), hi_j(b)] (asserted when the table is built).

**Rank.** For x in class j with type (a, b, c):

r = P_j(b) + Σ_{c' = lo_j(b)}^{c−1} |T(b, c')| + μ(x) · 2^(a+b) + σ(x),

* P_j(b) = number of class-j vectors in rows b' < b;
* μ(x) = lexicographic rank of the magnitude sequence (|x_0|, …, |x_{N−1}|) among all sequences with c zeros, b ones and a twos
  (symbol order 0 < 1 < 2), computed by the standard multinomial ranking;
* σ(x) = sign bits: bit t = 1 iff the t-th non-zero coefficient (index order) is negative.

The body is r written little-endian in l_j bytes. Valid iff r < |C_j|. The map x ↦ r is a bijection from class j onto [0, |C_j|).

**Table file** (`B4Code.write_table`, read by `b4_load`): magic `RRCB4T01`; u32 N, u32 m_compact, u32 W, u32 R (W = bytes of 5^N);
per compact class: u32 l_j, W-byte |C_j|, then for b = 0 … N: i32 lo, i32 hi (empty row: lo = 1, hi = 0), W-byte P_j(b);
trailer SHA3-256 of all preceding bytes. Exact size 24 + m(4 + W + (N+1)(8 + W)) + 32 bytes (checked by the loader).

## 6. R-PAD compact bodies (matched competitor)

rANS with 32-bit state, lower bound 2^23, byte renormalisation, static frequencies (1, 4, 6, 4, 1)/16 for d = 0 … 4 (the exact
CBD_2 model), symbols encoded in reverse order. Stream = final state (4 bytes, little-endian) ‖ renormalisation bytes in decoding
order. Class j = the smallest j with stream length ≤ l_j; body = stream ‖ zero bytes up to l_j. Otherwise the radix class.

## 7. Canonical (strict) decoding rules

| Record | Accepted iff |
|---|---|
| B4 compact | length = 65 + l_j and r < \|C_j\| |
| R-PAD compact | the stream decodes with final state 2^23, padding bytes are zero, stream length > l_{j−1}, re-encoding gives the same stream |
| radix (both) | V < 5^N and the decoded vector would not be placed in a compact class |
| escape | payload length = \|dk\| and payload ∉ K |

Then dk is rebuilt from (rho, z, digits) by the B1 reconstruction path (`rrc_kem_rebuild_from_digits`). Under these rules each
dk has exactly one accepted record (no duplicate encodings).

## 8. Side channels

B4 and R-PAD are **not constant-time** (big-integer ranking, data-dependent loops, table look-ups, class-dependent work). The record
length reveals the class (at most log2 m bits, see the audit); timing may reveal more and is not covered by any claim. B1 keeps its
earlier status (statistical timing evidence only).
