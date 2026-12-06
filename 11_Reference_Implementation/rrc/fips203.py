"""Transparent reference implementation of the FIPS 203 (ML-KEM) functions needed by the codec.

Written directly from the FIPS 203 pseudocode (Alg. 3-13, 16). Exact integer arithmetic only.
Not constant-time; not for production use. SampleNTT is bounded at 280 loop iterations (FIPS 203, App. B).
"""
import hashlib

Q = 3329
N = 256
PARAMS = {  # name: (k, eta1, eta2, du, dv)
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}
SAMPLE_NTT_MAX_ITER = 280


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
INV128 = pow(128, -1, Q)  # 3303


class SamplingFailure(Exception):
    """Raised when a bounded rejection-sampling loop reaches its limit."""


# ---------------- hash functions (Sec. 4.1) ----------------
def H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def G(c: bytes):
    d = hashlib.sha3_512(c).digest()
    return d[:32], d[32:]


def PRF(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ---------------- encodings (Alg. 3-6) ----------------
def byte_encode(F, d: int) -> bytes:
    """ByteEncode_d for a list of 256 integers in [0, 2^d) (or Z_q for d = 12). Little-endian bit order."""
    acc = 0
    for i, a in enumerate(F):
        acc |= (a & ((1 << d) - 1)) << (i * d)
    return acc.to_bytes(32 * d, "little")


def byte_decode_raw(B: bytes, d: int):
    """12-bit (or d-bit) fields WITHOUT reduction modulo q (used by the codec to see non-canonical values)."""
    acc = int.from_bytes(B, "little")
    m = (1 << d) - 1
    return [(acc >> (i * d)) & m for i in range(len(B) * 8 // d)]


def byte_decode(B: bytes, d: int):
    """FIPS 203 ByteDecode_d: for d = 12 the result is reduced modulo q."""
    F = byte_decode_raw(B, d)
    return [x % Q for x in F] if d == 12 else F


# ---------------- sampling (Alg. 7, 8) ----------------
def sample_ntt(B: bytes):
    """SampleNTT with the while-loop bounded at 280 iterations (3 XOF bytes per iteration)."""
    stream = hashlib.shake_128(B).digest(3 * SAMPLE_NTT_MAX_ITER)
    a = []
    pos = 0
    for _ in range(SAMPLE_NTT_MAX_ITER):
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = (c1 // 16) + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
        if len(a) == 256:
            return a
    raise SamplingFailure("SampleNTT exceeded 280 iterations")


def sample_poly_cbd(B: bytes, eta: int):
    bits = int.from_bytes(B, "little")
    f = []
    for i in range(256):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


# ---------------- NTT (Alg. 9-12) ----------------
def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length *= 2
    return [(x * INV128) % Q for x in f]


def multiply_ntts(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        gam = GAMMAS[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gam) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def expand_matrix(rho: bytes, k: int):
    """A_hat[i][j] = SampleNTT(rho || j || i) (Alg. 13 lines 3-7)."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def mat_vec_ntt(A, v):
    k = len(A)
    out = []
    for i in range(k):
        acc = [0] * 256
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[i][j], v[j]))
        out.append(acc)
    return out


# ---------------- key generation (Alg. 13, 16) ----------------
def kpke_keygen_with_secrets(d: bytes, k: int, eta1: int):
    rho, sigma = G(d + bytes([k]))
    A = expand_matrix(rho, k)
    nonce = 0
    s, e = [], []
    for _ in range(k):
        s.append(sample_poly_cbd(PRF(eta1, sigma, nonce), eta1))
        nonce += 1
    for _ in range(k):
        e.append(sample_poly_cbd(PRF(eta1, sigma, nonce), eta1))
        nonce += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = [poly_add(x, y) for x, y in zip(mat_vec_ntt(A, s_hat), e_hat)]
    ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(p, 12) for p in s_hat)
    return ek, dk_pke, s, e, rho


def keygen_internal(d: bytes, z: bytes, name: str):
    """ML-KEM.KeyGen_internal(d, z) -> (ek, dk)."""
    k, eta1, _, _, _ = PARAMS[name]
    ek, dk_pke, _, _, _ = kpke_keygen_with_secrets(d, k, eta1)
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def assemble_dk_from_secrets(s, e, rho: bytes, z: bytes, k: int):
    """Build an expanded dk from chosen small secrets (used for boundary-value tests and by the decoder)."""
    A = expand_matrix(rho, k)
    s_hat = [ntt(p) for p in s]
    t_hat = [poly_add(x, ntt(y)) for x, y in zip(mat_vec_ntt(A, s_hat), e)]
    ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
    return b"".join(byte_encode(p, 12) for p in s_hat) + ek + H(ek) + z
