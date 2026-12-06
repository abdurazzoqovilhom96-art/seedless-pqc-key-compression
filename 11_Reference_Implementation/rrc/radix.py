"""Bounded-domain radix layer (Lemma "mixed-radix bijection" and "block rounding" of the formal model).

All encoders are bijective onto their image; all decoders accept exactly the image (canonical) and return None otherwise.
Bit order: little-endian integers; block j occupies bits [offset_j, offset_j + L_j) of one little-endian bit string.
"""


def bits_for(A: int, n: int) -> int:
    """Exact ceil(n * log2 A) for n >= 1 (0 for n = 0)."""
    return (A ** n - 1).bit_length() if n > 0 else 0


def fixed_width(A: int) -> int:
    return (A - 1).bit_length()


# ---------------- joint (single big integer) ----------------
def pack_joint(digits, A: int) -> bytes:
    v = 0
    for d in reversed(digits):
        v = v * A + d
    L = bits_for(A, len(digits))
    return v.to_bytes((L + 7) // 8, "little")


def unpack_joint(data: bytes, A: int, n: int):
    L = bits_for(A, n)
    if len(data) != (L + 7) // 8:
        return None
    v = int.from_bytes(data, "little")
    if v >= A ** n:  # also guarantees that all padding bits are zero
        return None
    out = []
    for _ in range(n):
        v, r = divmod(v, A)
        out.append(r)
    return out


# ---------------- blocked (machine-word blocks) ----------------
def block_layout(n: int, b: int, A: int):
    sizes = [b] * (n // b) + ([n % b] if n % b else [])
    return sizes, [bits_for(A, s) for s in sizes]


def blocked_bits(n: int, b: int, A: int) -> int:
    return sum(block_layout(n, b, A)[1])


def pack_blocked(digits, A: int, b: int) -> bytes:
    sizes, lens = block_layout(len(digits), b, A)
    acc, off, pos = 0, 0, 0
    for s, L in zip(sizes, lens):
        v = 0
        for d in reversed(digits[pos:pos + s]):
            v = v * A + d
        acc |= v << off
        off += L
        pos += s
    return acc.to_bytes((off + 7) // 8, "little")


def unpack_blocked(data: bytes, A: int, b: int, n: int):
    sizes, lens = block_layout(n, b, A)
    total = sum(lens)
    if len(data) != (total + 7) // 8:
        return None
    acc = int.from_bytes(data, "little")
    if acc >> total:  # non-zero padding bits
        return None
    out, off = [], 0
    for s, L in zip(sizes, lens):
        v = (acc >> off) & ((1 << L) - 1)
        if v >= A ** s:
            return None
        for _ in range(s):
            v, r = divmod(v, A)
            out.append(r)
        off += L
    return out


# ---------------- fixed width (power-of-two fields; baseline B0) ----------------
def pack_fixed(digits, A: int) -> bytes:
    w = fixed_width(A)
    acc = 0
    for i, d in enumerate(digits):
        acc |= d << (i * w)
    return acc.to_bytes((len(digits) * w + 7) // 8, "little")


def unpack_fixed(data: bytes, A: int, n: int):
    w = fixed_width(A)
    if len(data) != (n * w + 7) // 8:
        return None
    acc = int.from_bytes(data, "little")
    if acc >> (n * w):
        return None
    out = [(acc >> (i * w)) & ((1 << w) - 1) for i in range(n)]
    return out if all(d < A for d in out) else None
