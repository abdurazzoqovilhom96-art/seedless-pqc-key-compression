"""Independent correctness oracle.

Shares NO code with 11_Reference_Implementation/rrc:
* lattice arithmetic, sampling and encodings come from the independent packages kyber-py / dilithium-py;
* radix packing is re-implemented with bit-string concatenation (different algorithm from rrc.radix).
"""
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

KEM = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
DSA = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
Q_KEM, Q_DSA = 3329, 8380417


def _vec_coeffs(v):
    polys = [p for row in v._data for p in row]
    return [c for p in polys for c in p.coeffs]


def _centre(c, q):
    return c - q if c > q // 2 else c


# ---------------- secrets straight from the sampler (generated keys only) ----------------
def kem_secret_digits_from_seed(d: bytes, name: str):
    """Digits eta - s_i, eta - e_i obtained by re-running kyber-py's own sampler (not by any inversion)."""
    K = KEM[name]
    rho, sigma = K._G(d + bytes([K.k]))
    s, n = K._generate_error_vector(sigma, K.eta_1, 0)
    e, _ = K._generate_error_vector(sigma, K.eta_1, n)
    return [K.eta_1 - _centre(c, Q_KEM) for c in _vec_coeffs(s) + _vec_coeffs(e)]


def dsa_secret_digits_from_seed(xi: bytes, name: str):
    D = DSA[name]
    h = D._h(xi + bytes([D.k, D.l]), 128)
    s1, s2 = D._expand_vector_from_seed(h[32:96])
    return [D.eta - _centre(c, Q_DSA) for c in _vec_coeffs(s1) + _vec_coeffs(s2)]


# ---------------- residual extraction with kyber-py arithmetic (any canonical dk) ----------------
def kem_secret_digits_from_dk(dk: bytes, name: str):
    K = KEM[name]
    k = K.k
    # kyber-py's decoded vectors carry a transpose flag; to avoid shape ambiguity the residual is formed
    # polynomial by polynomial with kyber-py's own ring arithmetic (PolynomialNTT +, -, *, from_ntt).
    s_polys = [p for row in K.M.decode_vector(dk[:384 * k], k, 12, is_ntt=True)._data for p in row]
    t_polys = [p for row in K.M.decode_vector(dk[384 * k:768 * k], k, 12, is_ntt=True)._data for p in row]
    A_hat = K._generate_matrix_from_seed(dk[768 * k:768 * k + 32])
    e_polys = []
    for i in range(k):
        acc = t_polys[i]
        for j in range(k):
            acc = acc - A_hat._data[i][j] * s_polys[j]
        e_polys.append(acc.from_ntt())
    coeffs = [c for p in s_polys for c in p.from_ntt().coeffs] + [c for p in e_polys for c in p.coeffs]
    return [K.eta_1 - _centre(c, Q_KEM) for c in coeffs]


# ---------------- reconstruction with kyber-py / dilithium-py ----------------
def kem_rebuild(rho: bytes, z: bytes, digits, name: str) -> bytes:
    K = KEM[name]
    k, eta = K.k, K.eta_1
    coeffs = [(eta - d) % Q_KEM for d in digits]
    polys = [K.R(coeffs[256 * i:256 * (i + 1)]) for i in range(2 * k)]
    s = K.M.vector(polys[:k])
    e = K.M.vector(polys[k:])
    A_hat = K._generate_matrix_from_seed(rho)
    s_hat = s.to_ntt()
    t_hat = A_hat @ s_hat + e.to_ntt()
    ek = t_hat.encode(12) + rho
    return s_hat.encode(12) + ek + K._H(ek) + z


def dsa_rebuild(rho: bytes, Kseed: bytes, digits, name: str) -> bytes:
    D = DSA[name]
    k, l, eta = D.k, D.l, D.eta
    coeffs = [(eta - d) % Q_DSA for d in digits]
    polys = [D.R(coeffs[256 * i:256 * (i + 1)]) for i in range(k + l)]
    s1 = D.M.vector(polys[:l])
    s2 = D.M.vector(polys[l:])
    A_hat = D._expand_matrix_from_seed(rho)
    t = (A_hat @ s1.to_ntt()).from_ntt() + s2
    t1, t0 = t.power_2_round(D.d)
    pk = D._pack_pk(rho, t1)
    return D._pack_sk(rho, Kseed, D._h(pk, 64), s1, s2, t0)


# ---------------- radix via bit strings ----------------
def _bits_needed(A, n):
    return len(bin(A ** n - 1)) - 2 if n else 0


def radix_joint(digits, A):
    v = sum(d * A ** i for i, d in enumerate(digits))
    L = _bits_needed(A, len(digits))
    bits = format(v, "b").zfill(L)[::-1]  # little-endian bit string
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))


def radix_blocked(digits, A, b):
    bits = ""
    for start in range(0, len(digits), b):
        blk = digits[start:start + b]
        v = sum(d * A ** i for i, d in enumerate(blk))
        bits += format(v, "b").zfill(_bits_needed(A, len(blk)))[::-1]
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))
