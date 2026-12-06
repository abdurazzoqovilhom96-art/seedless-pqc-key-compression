"""Transparent reference implementation of the FIPS 204 (ML-DSA) key-generation functions needed by the codec.

Written from FIPS 204 Alg. 6, 14-17, 22, 24, 30-35, 41-42. Exact integer arithmetic; not constant-time.
Rejection loops bounded per FIPS 204 Appendix C, Table 3 (RejNTTPoly: 894 XOF bytes; RejBoundedPoly: 481 XOF bytes).
"""
import hashlib

Q = 8380417
D = 13
PARAMS = {  # name: (k, l, eta)
    "ML-DSA-44": (4, 4, 2),
    "ML-DSA-65": (6, 5, 4),
    "ML-DSA-87": (8, 7, 2),
}
REJ_NTT_MAX_BYTES = 894
REJ_BOUNDED_MAX_BYTES = 481


class SamplingFailure(Exception):
    pass


def _bitrev8(i: int) -> int:
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(256)]
INV256 = pow(256, -1, Q)  # 8347681


def Hs(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def bitlen(x: int) -> int:
    return x.bit_length()


# ---------------- packing (Alg. 16, 17 and unpacking) ----------------
def simple_bit_pack(w, b: int) -> bytes:
    L = bitlen(b)
    acc = 0
    for i, c in enumerate(w):
        acc |= c << (i * L)
    return acc.to_bytes(32 * L, "little")


def bit_pack(w, a: int, b: int) -> bytes:
    L = bitlen(a + b)
    acc = 0
    for i, c in enumerate(w):
        acc |= (b - c) << (i * L)
    return acc.to_bytes(32 * L, "little")


def unpack_fields(B: bytes, L: int):
    acc = int.from_bytes(B, "little")
    m = (1 << L) - 1
    return [(acc >> (i * L)) & m for i in range(256)]


# ---------------- sampling (Alg. 14, 15, 30, 31, 32, 33) ----------------
def rej_ntt_poly(seed34: bytes):
    stream = hashlib.shake_128(seed34).digest(REJ_NTT_MAX_BYTES)
    a = []
    for p in range(0, REJ_NTT_MAX_BYTES - 2, 3):
        b0, b1, b2 = stream[p], stream[p + 1], stream[p + 2] & 0x7F
        z = (b2 << 16) | (b1 << 8) | b0
        if z < Q:
            a.append(z)
            if len(a) == 256:
                return a
    raise SamplingFailure("RejNTTPoly exceeded 894 XOF bytes")


def coeff_from_half_byte(b: int, eta: int):
    if eta == 2 and b < 15:
        return 2 - (b % 5)
    if eta == 4 and b < 9:
        return 4 - b
    return None


def rej_bounded_poly(seed66: bytes, eta: int):
    stream = hashlib.shake_256(seed66).digest(REJ_BOUNDED_MAX_BYTES)
    a = []
    for z in stream:
        for half in (z & 0x0F, z >> 4):
            c = coeff_from_half_byte(half, eta)
            if c is not None and len(a) < 256:
                a.append(c)
        if len(a) == 256:
            return a
    raise SamplingFailure("RejBoundedPoly exceeded 481 XOF bytes")


def expand_a(rho: bytes, k: int, l: int):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def expand_s(rho_p: bytes, k: int, l: int, eta: int):
    s1 = [rej_bounded_poly(rho_p + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [rej_bounded_poly(rho_p + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    return s1, s2


# ---------------- NTT (Alg. 41, 42) ----------------
def ntt(w):
    a = [x % Q for x in w]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = (z * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def ntt_inv(a):
    w = list(a)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-ZETAS[m]) % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (t - w[j + length]) % Q
                w[j + length] = (z * w[j + length]) % Q
            start += 2 * length
        length *= 2
    return [(x * INV256) % Q for x in w]


def power2round(r: int):
    rp = r % Q
    r0 = rp % (1 << D)
    if r0 > (1 << (D - 1)):
        r0 -= 1 << D
    return (rp - r0) >> D, r0


# ---------------- encodings (Alg. 22, 24) ----------------
def pk_encode(rho: bytes, t1) -> bytes:
    return rho + b"".join(simple_bit_pack(p, (1 << (bitlen(Q - 1) - D)) - 1) for p in t1)


def sk_encode(rho, K, tr, s1, s2, t0, eta) -> bytes:
    out = rho + K + tr
    out += b"".join(bit_pack(p, eta, eta) for p in s1)
    out += b"".join(bit_pack(p, eta, eta) for p in s2)
    out += b"".join(bit_pack(p, (1 << (D - 1)) - 1, 1 << (D - 1)) for p in t0)
    return out


def compute_t(A, s1, s2, k: int, l: int):
    s1h = [ntt(p) for p in s1]
    t = []
    for r in range(k):
        acc = [0] * 256
        for s in range(l):
            acc = [(x + y * z) % Q for x, y, z in zip(acc, A[r][s], s1h[s])]
        t.append([(x + y) % Q for x, y in zip(ntt_inv(acc), s2[r])])
    return t


def derive_public_parts(rho: bytes, s1, s2, name: str):
    """Recompute (pk, tr, t0) from (rho, s1, s2) exactly as in Alg. 6 lines 3-9."""
    k, l, _ = PARAMS[name]
    A = expand_a(rho, k, l)
    t = compute_t(A, s1, s2, k, l)
    t1, t0 = [], []
    for poly in t:
        hi, lo = zip(*(power2round(c) for c in poly))
        t1.append(list(hi))
        t0.append(list(lo))
    pk = pk_encode(rho, t1)
    tr = Hs(pk, 64)
    return pk, tr, t0


def keygen_internal(xi: bytes, name: str):
    k, l, eta = PARAMS[name]
    h = Hs(xi + bytes([k, l]), 128)
    rho, rho_p, K = h[:32], h[32:96], h[96:]
    s1, s2 = expand_s(rho_p, k, l, eta)
    pk, tr, t0 = derive_public_parts(rho, s1, s2, name)
    return pk, sk_encode(rho, K, tr, s1, s2, t0, eta)
