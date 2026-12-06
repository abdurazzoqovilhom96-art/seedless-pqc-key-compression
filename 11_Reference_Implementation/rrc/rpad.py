"""R-PAD: matched competitor of B4 — exact-model rANS on the same transformed digits, padded to permitted lengths.

rANS: 32-bit state x in [2^23, 2^32), byte renormalisation, frequencies of digits d = 0..4 (x = 2 - d) equal to (1, 4, 6, 4, 1)
with total 16 (exact CBD_2 model). Stream layout: 4-byte final state (little-endian) followed by the emitted bytes in decoding
order. Compact class j (body l_j bytes) holds every vector whose rANS stream length L_R satisfies l_{j-1} < L_R <= l_j (stream
followed by zero padding); vectors with L_R > l_{m-1} use the full mixed-radix code (body R bytes). The decoder knows the record
length; the canonical decoder rejects non-zero padding, trailing garbage and streams that would fit a shorter class.
NOT constant-time.
"""
import bisect

LOW = 1 << 23
FREQ = [1, 4, 6, 4, 1]
CUM = [0, 1, 5, 11, 15]
SLOT = [d for d in range(5) for _ in range(FREQ[d])]


def rans_encode(digits):
    x, out = LOW, bytearray()
    for d in reversed(digits):
        xmax = ((LOW >> 4) << 8) * FREQ[d]
        while x >= xmax:
            out.append(x & 0xFF)
            x >>= 8
        x = ((x // FREQ[d]) << 4) + (x % FREQ[d]) + CUM[d]
    return x.to_bytes(4, "little") + bytes(reversed(out))


def rans_decode(data, n):
    """Returns (digits, bytes_consumed) or (None, _)."""
    if len(data) < 4:
        return None, 0
    x = int.from_bytes(data[:4], "little")
    if not LOW <= x < (1 << 32):
        return None, 0
    pos, out = 4, []
    for _ in range(n):
        s = SLOT[x & 15]
        out.append(s)
        x = FREQ[s] * (x >> 4) + (x & 15) - CUM[s]
        while x < LOW:
            if pos >= len(data):
                return None, pos
            x = (x << 8) | data[pos]
            pos += 1
    return (out if x == LOW else None), pos


class RPadCode:
    def __init__(self, N, compact_lengths):
        self.N = N
        self.lengths = list(compact_lengths)
        assert all(x < y for x, y in zip(self.lengths, self.lengths[1:]))
        self.R = ((5 ** N - 1).bit_length() + 7) // 8
        assert self.lengths[-1] < self.R

    def encode(self, digits):
        s = rans_encode(digits)
        j = bisect.bisect_left(self.lengths, len(s))
        if j == len(self.lengths):
            from .b4 import _radix_pack
            return j, _radix_pack(digits)
        return j, s + bytes(self.lengths[j] - len(s))

    def decode(self, j, body, strict=True):
        from .b4 import _radix_unpack
        if j == len(self.lengths):
            digits = _radix_unpack(body, self.N)
            if digits is None:
                return None
            if strict and len(rans_encode(digits)) <= self.lengths[-1]:
                return None                  # canonical: this vector has a shorter record
            return digits
        if len(body) != self.lengths[j]:
            return None
        digits, used = rans_decode(body, self.N)
        if digits is None or any(body[used:]):
            return None
        if j > 0 and used <= self.lengths[j - 1]:
            return None                      # canonical: would fit the previous class
        if rans_encode(digits) != body[:used]:
            return None                      # canonical stream (guards against non-unique state encodings)
        return digits

    def record_body_lengths(self):
        return self.lengths + [self.R]
