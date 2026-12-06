"""B4: type-class layered one-to-one code with m observable record lengths (modernised B3/B4 design, eta = 2 sets).

Coefficient vector x in [-2, 2]^N (digits d = 2 - x in [0, 4]); type class (a, b, c) = (#|x|=2, #|x|=1, #x=0);
per-vector probability 4^b 6^c / 16^N. Classes are sorted by decreasing probability (key 2b + c log2 6; distinct (b, c) give
distinct exact probabilities). Compact class j = 1..m-1 (body l_j bytes, l_1 < ... < l_{m-1}) receives the next WHOLE type
classes in that order while its count stays <= 2^(8 l_j) (greedy fill; each compact class is a key interval, i.e. a contiguous
c-interval [lo_j(b), hi_j(b)] in every row b). Every other vector is coded by the full mixed-radix code (class m, body R bytes).
Hence on the structured domain the record length takes exactly m values, and no fallback length exists inside that domain.

Rank inside compact class j (one-to-one, the decoder knows the record length):
  rank = P_j(b) + sum_{c'=lo_j(b)}^{c-1} |T(b, c')| + rank_in_class(x),
  P_j(b) = number of class-j vectors in rows b' < b; |T(b, c)| = N!/(a! b! c!) 2^(a+b);
  rank_in_class = (multiset-permutation rank of the magnitude pattern over {0,1,2}) * 2^(a+b) + sign bits
  (bit i = 1 iff the i-th non-zero coefficient is negative).
Exact big-integer arithmetic; NOT constant-time. Table format for the C implementation: write_table().
"""
import bisect
import hashlib
import math
import struct

LOG2_6 = math.log2(6)


def _fact_table(N):
    f = [1] * (N + 1)
    for i in range(1, N + 1):
        f[i] = f[i - 1] * i
    return f


class B4Code:
    def __init__(self, N: int, compact_lengths):
        self.N = N
        self.lengths = list(compact_lengths)
        assert all(x < y for x, y in zip(self.lengths, self.lengths[1:]))
        self.R = ((5 ** N - 1).bit_length() + 7) // 8
        assert self.lengths[-1] < self.R
        self.f = _fact_table(N)
        f = self.f
        order = sorted(((2.0 * b + c * LOG2_6, b, c) for b in range(N + 1) for c in range(N + 1 - b)), reverse=True)
        self.layer_of = {}
        self.sizes = []
        idx = 0
        for j, l in enumerate(self.lengths):
            cap, filled = 1 << (8 * l), 0
            while idx < len(order):
                _, b, c = order[idx]
                cnt = self.count(b, c)
                if filled + cnt > cap:
                    break
                self.layer_of[(b, c)] = j
                filled += cnt
                idx += 1
            self.sizes.append(filled)
        # per-layer row intervals and prefix counts
        self.lo = [[N + 1] * (N + 1) for _ in self.lengths]
        self.hi = [[-1] * (N + 1) for _ in self.lengths]
        for (b, c), j in self.layer_of.items():
            self.lo[j][b] = min(self.lo[j][b], c)
            self.hi[j][b] = max(self.hi[j][b], c)
        self.prefix = []
        for j in range(len(self.lengths)):
            pre, acc = [], 0
            for b in range(N + 1):
                pre.append(acc)
                if self.lo[j][b] <= self.hi[j][b]:
                    for c in range(self.lo[j][b], self.hi[j][b] + 1):
                        assert self.layer_of.get((b, c)) == j, "layer is not a contiguous c-interval"
                        acc += self.count(b, c)
            assert acc == self.sizes[j]
            self.prefix.append(pre)

    # ---------------- combinatorics ----------------
    def count(self, b, c):
        a = self.N - b - c
        return self.f[self.N] // (self.f[a] * self.f[b] * self.f[c]) << (a + b)

    def _multinomial(self, cnt, n):
        return self.f[n] // (self.f[cnt[0]] * self.f[cnt[1]] * self.f[cnt[2]])

    def rank_in_class(self, x, a, b, c):
        mags = [abs(v) for v in x]
        cnt, n = [c, b, a], self.N
        M = self._multinomial(cnt, n)
        r = 0
        for m in mags:
            for s in range(m):
                if cnt[s]:
                    r += M * cnt[s] // n
            M = M * cnt[m] // n
            cnt[m] -= 1
            n -= 1
        signs, pos = 0, 0
        for v in x:
            if v:
                signs |= (v < 0) << pos
                pos += 1
        return (r << (a + b)) | signs

    def unrank_in_class(self, r, a, b, c):
        signs = r & ((1 << (a + b)) - 1)
        r >>= a + b
        cnt, n = [c, b, a], self.N
        M = self._multinomial(cnt, n)
        if r >= M:
            return None
        mags = []
        for _ in range(self.N):
            for s in range(3):
                if cnt[s]:
                    t = M * cnt[s] // n
                    if r < t:
                        mags.append(s)
                        M = t
                        cnt[s] -= 1
                        n -= 1
                        break
                    r -= t
        x, pos = [], 0
        for m in mags:
            if m:
                x.append(-m if (signs >> pos) & 1 else m)
                pos += 1
            else:
                x.append(0)
        return x

    # ---------------- code ----------------
    def classify(self, x):
        b = sum(1 for v in x if abs(v) == 1)
        c = sum(1 for v in x if v == 0)
        return self.N - b - c, b, c

    def encode(self, digits):
        """digits in [0, 4] -> (class index j in 0..m-1, body bytes). Class m-1 is the full radix code."""
        x = [2 - d for d in digits]
        a, b, c = self.classify(x)
        j = self.layer_of.get((b, c))
        if j is None:
            return len(self.lengths), _radix_pack(digits)
        r = self.prefix[j][b]
        cnt = self.count(b, self.lo[j][b])
        for cc in range(self.lo[j][b], c):
            r += cnt
            aa = self.N - b - cc
            cnt = cnt * aa // (2 * (cc + 1))          # |T(b, cc+1)| = |T(b, cc)| * a / (2 (cc + 1))
        r += self.rank_in_class(x, a, b, c)
        assert r < self.sizes[j]
        return j, r.to_bytes(self.lengths[j], "little")

    def decode(self, j, body, strict=True):
        if j == len(self.lengths):
            digits = _radix_unpack(body, self.N)
            if digits is None:
                return None
            if strict and self.layer_of.get(self.classify([2 - d for d in digits])[1:]) is not None:
                return None                              # canonical: this vector has a shorter record
            return digits
        if len(body) != self.lengths[j]:
            return None
        r = int.from_bytes(body, "little")
        if r >= self.sizes[j]:
            return None
        b = bisect.bisect_right(self.prefix[j], r) - 1
        rem = r - self.prefix[j][b]
        c = self.lo[j][b]
        cnt = self.count(b, c)
        while rem >= cnt:
            rem -= cnt
            cnt = cnt * (self.N - b - c) // (2 * (c + 1))
            c += 1
            if c > self.hi[j][b]:
                return None
        x = self.unrank_in_class(rem, self.N - b - c, b, c)
        return None if x is None else [2 - v for v in x]

    def record_body_lengths(self):
        return self.lengths + [self.R]

    # ---------------- table export for the C implementation ----------------
    def write_table(self, path):
        """Binary table (little-endian): magic 'RRCB4T01', u32 N, u32 m_compact, u32 W, u32 R;
        per compact class: u32 l_j, W-byte size_j, then for b = 0..N: i32 lo, i32 hi, W-byte prefix P_j(b);
        trailer: SHA3-256 of all preceding bytes. W = bytes needed for 5^N."""
        W = ((5 ** self.N).bit_length() + 7) // 8
        out = bytearray(b"RRCB4T01")
        out += struct.pack("<IIII", self.N, len(self.lengths), W, self.R)
        for j, l in enumerate(self.lengths):
            out += struct.pack("<I", l) + self.sizes[j].to_bytes(W, "little")
            for b in range(self.N + 1):
                lo, hi = self.lo[j][b], self.hi[j][b]
                if lo > hi:
                    lo, hi = 1, 0
                out += struct.pack("<ii", lo, hi) + self.prefix[j][b].to_bytes(W, "little")
        out += hashlib.sha3_256(bytes(out)).digest()
        with open(path, "wb") as fh:
            fh.write(out)
        return len(out)


def _radix_pack(digits):
    v = 0
    for d in reversed(digits):
        v = v * 5 + d
    L = ((5 ** len(digits) - 1).bit_length() + 7) // 8
    return v.to_bytes(L, "little")


def _radix_unpack(body, n):
    L = ((5 ** n - 1).bit_length() + 7) // 8
    if len(body) != L:
        return None
    v = int.from_bytes(body, "little")
    if v >= 5 ** n:
        return None
    out = []
    for _ in range(n):
        v, r = divmod(v, 5)
        out.append(r)
    return out
