"""Architecture B3: optimal fixed-length ("top-set") enumerative code for CBD_2 secret vectors (eta = 2 sets only).

Proposition 4 + Lemma (type classes) of 05_Mathematical_Adaptation/mathematical_derivations.tex:
vectors x in [-2,2]^N are ordered by class (a, b, c) = (#|x|=2, #|x|=1, #x=0) in decreasing per-vector probability
4^b 6^c / 16^N; the code word of x is (number of vectors in more probable classes) + (rank of x inside its class),
written in exactly L bits. Vectors whose code word would be >= 2^L are escaped (probability <= 2^-lambda in the ideal model).
Rank inside a class = rank of the magnitude pattern among multiset permutations, times 2^(a+b), plus the sign bits.
Exact big-integer arithmetic; NOT constant-time (reference / oracle implementation).
"""
import bisect
import math


class TopSetCode:
    def __init__(self, N: int, L: int):
        self.N, self.L = N, L
        fact = [1] * (N + 1)
        for i in range(1, N + 1):
            fact[i] = fact[i - 1] * i
        classes = []
        for b in range(N + 1):
            for c in range(N + 1 - b):
                classes.append((2.0 * b + c * math.log2(6), b, c))
        classes.sort(reverse=True)  # distinct (b, c) give distinct exact probabilities (Lemma)
        limit = 1 << L
        self.offsets, self.cls, self.index = [], [], {}
        off = 0
        for _, b, c in classes:
            if off >= limit:
                break
            a = N - b - c
            cnt = fact[N] // (fact[a] * fact[b] * fact[c]) << (a + b)
            self.index[(b, c)] = len(self.offsets)
            self.offsets.append(off)
            self.cls.append((a, b, c))
            off += cnt
        self.fact = fact

    def _multinomial(self, cnt, n):
        f = self.fact
        return f[n] // (f[cnt[0]] * f[cnt[1]] * f[cnt[2]])

    def encode(self, x):
        """x: list of N integers in [-2, 2]. Returns an int in [0, 2^L) or None (escape)."""
        mags = [abs(v) for v in x]
        a, b = mags.count(2), mags.count(1)
        c = self.N - a - b
        j = self.index.get((b, c))
        if j is None:
            return None
        cnt = [c, b, a]  # counts of magnitudes 0, 1, 2
        n = self.N
        M = self._multinomial(cnt, n)
        r = 0
        for m in mags:
            for s in range(m):
                if cnt[s]:
                    r += M * cnt[s] // n
            M = M * cnt[m] // n
            cnt[m] -= 1
            n -= 1
        signs = 0
        pos = 0
        for v in x:
            if v:
                signs |= (v < 0) << pos
                pos += 1
        code = self.offsets[j] + (r << (a + b)) + signs
        return code if code < (1 << self.L) else None

    def decode(self, code: int):
        if code < 0 or code >= (1 << self.L):
            return None
        j = bisect.bisect_right(self.offsets, code) - 1
        a, b, c = self.cls[j]
        r = code - self.offsets[j]
        signs = r & ((1 << (a + b)) - 1)
        r >>= a + b
        cnt = [c, b, a]
        n = self.N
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
