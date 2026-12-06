"""Residual-Radix Codec for expanded ML-KEM decapsulation keys (architectures B0, B1-blocked, B1-joint)
and the radix codec for ML-KEM encapsulation keys (architecture A).

Follows 09_Formal_Mathematical_Model/formal_model.tex. Header byte = (variant << 4) | set_id.
Variants: 0 = escape (raw copy), 1 = B0 fixed width, 2 = B1 blocked radix, 3 = B1 joint radix.
Set ids: dk: ML-KEM-512/768/1024 -> 1/2/3; ek: 7/8/9.
"""
from . import fips203 as F
from . import radix as R

DK_SET = {"ML-KEM-512": 1, "ML-KEM-768": 2, "ML-KEM-1024": 3}
EK_SET = {"ML-KEM-512": 7, "ML-KEM-768": 8, "ML-KEM-1024": 9}
VARIANTS = {"escape": 0, "B0": 1, "B1": 2, "B1joint": 3}
BLOCK = {5: 3, 7: 21}  # digits per 64-bit-safe block, chosen in Stage 3 (exact Pareto tables)
EK_BLOCK = 4           # q = 3329: 4 coefficients -> 47 bits (fits u64)


def _dims(name):
    k, eta, _, _, _ = F.PARAMS[name]
    return k, eta, 2 * eta + 1, 2 * 256 * k


def _centred_digit(x: int, eta: int):
    """psi: C_eta -> [0, 2 eta], psi(x) = eta - cen(x); None if x is not in C_eta."""
    if x <= eta:
        return eta - x
    if x >= F.Q - eta:
        return eta - (x - F.Q)
    return None


def _digit_to_coeff(d: int, eta: int) -> int:
    return (eta - d) % F.Q


def structure(dk: bytes, name: str):
    """Membership test for the structured domain K (conditions K1-K5). Returns (rho, z, digits) or None."""
    k, eta, A, n = _dims(name)
    if len(dk) != 768 * k + 96:
        return None
    S = F.byte_decode_raw(dk[:384 * k], 12)
    T = F.byte_decode_raw(dk[384 * k:768 * k], 12)
    rho, h, z = dk[768 * k:768 * k + 32], dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    if max(S) >= F.Q or max(T) >= F.Q:                                     # K1
        return None
    try:
        Ah = F.expand_matrix(rho, k)                                       # K2
    except F.SamplingFailure:
        return None
    S_p = [S[256 * i:256 * (i + 1)] for i in range(k)]
    T_p = [T[256 * i:256 * (i + 1)] for i in range(k)]
    s = [F.ntt_inv(p) for p in S_p]
    e = [F.ntt_inv(F.poly_sub(t, a)) for t, a in zip(T_p, F.mat_vec_ntt(Ah, S_p))]
    digits = [_centred_digit(x, eta) for poly in s + e for x in poly]
    if any(d is None for d in digits):                                     # K3, K4
        return None
    if F.H(dk[384 * k:768 * k + 32]) != h:                                 # K5
        return None
    return rho, z, digits


def encode_dk(dk: bytes, name: str, variant: str = "B1") -> bytes:
    st = structure(dk, name)
    if st is None:
        return bytes([(VARIANTS["escape"] << 4) | DK_SET[name]]) + dk
    rho, z, digits = st
    _, _, A, _ = _dims(name)
    if variant == "B0":
        body = R.pack_fixed(digits, A)
    elif variant == "B1":
        body = R.pack_blocked(digits, A, BLOCK[A])
    elif variant == "B1joint":
        body = R.pack_joint(digits, A)
    else:
        raise ValueError(variant)
    return bytes([(VARIANTS[variant] << 4) | DK_SET[name]]) + rho + z + body


def rebuild_dk(rho: bytes, z: bytes, digits, name: str):
    k, eta, _, _ = _dims(name)
    coeffs = [_digit_to_coeff(d, eta) for d in digits]
    s = [coeffs[256 * i:256 * (i + 1)] for i in range(k)]
    e = [coeffs[256 * (k + i):256 * (k + i + 1)] for i in range(k)]
    try:
        return F.assemble_dk_from_secrets(s, e, rho, z, k)
    except F.SamplingFailure:
        return None


def decode_dk(code: bytes, name: str, strict: bool = True):
    """Returns the exact dk bytes, or None (reject)."""
    k, eta, A, n = _dims(name)
    if not code:
        return None
    variant, set_id = code[0] >> 4, code[0] & 0x0F
    if set_id != DK_SET[name]:
        return None
    if variant == VARIANTS["escape"]:
        payload = code[1:]
        if len(payload) != 768 * k + 96:
            return None
        if strict and structure(payload, name) is not None:
            return None  # canonical encoding of a structured key is never the escape form
        return payload
    if len(code) < 65:
        return None
    body = code[65:]
    if variant == VARIANTS["B0"]:
        digits = R.unpack_fixed(body, A, n)
    elif variant == VARIANTS["B1"]:
        digits = R.unpack_blocked(body, A, BLOCK[A], n)
    elif variant == VARIANTS["B1joint"]:
        digits = R.unpack_joint(body, A, n)
    else:
        return None
    if digits is None:
        return None
    return rebuild_dk(code[1:33], code[33:65], digits, name)


# ---------------- architecture A: encapsulation keys ----------------
def encode_ek(ek: bytes, name: str, b: int = EK_BLOCK) -> bytes:
    k = F.PARAMS[name][0]
    if len(ek) != 384 * k + 32:
        raise ValueError("wrong ek length")
    T = F.byte_decode_raw(ek[:384 * k], 12)
    if max(T) >= F.Q:  # fails the FIPS 203 modulus check -> escape (raw)
        return bytes([EK_SET[name]]) + ek
    return bytes([(1 << 4) | EK_SET[name]]) + ek[384 * k:] + R.pack_blocked(T, F.Q, b)


def decode_ek(code: bytes, name: str, b: int = EK_BLOCK):
    k = F.PARAMS[name][0]
    if not code or (code[0] & 0x0F) != EK_SET[name]:
        return None
    if code[0] >> 4 == 0:
        payload = code[1:]
        if len(payload) != 384 * k + 32:
            return None
        if max(F.byte_decode_raw(payload[:384 * k], 12)) < F.Q:
            return None  # strict canonicity
        return payload
    if code[0] >> 4 != 1:
        return None
    T = R.unpack_blocked(code[33:], F.Q, b, 256 * k)
    if T is None:
        return None
    return b"".join(F.byte_encode(T[256 * i:256 * (i + 1)], 12) for i in range(k)) + code[1:33]


def encoded_size(name: str, variant: str) -> int:
    """Exact structured-branch size in bytes (Theorem 3)."""
    _, _, A, n = _dims(name)
    if variant == "B0":
        bits = n * R.fixed_width(A)
    elif variant == "B1":
        bits = R.blocked_bits(n, BLOCK[A], A)
    else:
        bits = R.bits_for(A, n)
    return 65 + (bits + 7) // 8
