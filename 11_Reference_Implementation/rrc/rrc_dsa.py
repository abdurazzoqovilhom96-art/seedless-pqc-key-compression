"""Residual-Radix Codec for expanded ML-DSA private keys (architecture C).

Structured domain: (D1) s1, s2 fields in [0, 2 eta]; (D2) ExpandA succeeds within FIPS 204 bounds;
(D3) stored t0 bytes equal the recomputed BitPack(t0); (D4) tr = H(pkEncode(rho, t1), 64).
Header byte = (variant << 4) | set_id with set ids ML-DSA-44/65/87 -> 4/5/6; variants as in rrc_kem.
"""
from . import fips204 as F
from . import radix as R

SET = {"ML-DSA-44": 4, "ML-DSA-65": 5, "ML-DSA-87": 6}
VARIANTS = {"escape": 0, "B0": 1, "B1": 2, "B1joint": 3}
BLOCK = {5: 3, 9: 17}


def _dims(name):
    k, l, eta = F.PARAMS[name]
    return k, l, eta, 2 * eta + 1, 256 * (k + l), (2 * eta).bit_length()


def sk_len(name):
    k, l, eta, _, _, w = _dims(name)
    return 128 + 32 * ((k + l) * w + F.D * k)


def structure(sk: bytes, name: str):
    k, l, eta, A, n, w = _dims(name)
    if len(sk) != sk_len(name):
        return None
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128
    digits = []
    for _ in range(k + l):
        digits += F.unpack_fields(sk[off:off + 32 * w], w)
        off += 32 * w
    if max(digits) > 2 * eta:                                              # D1
        return None
    coeffs = [eta - v for v in digits]
    s1 = [coeffs[256 * i:256 * (i + 1)] for i in range(l)]
    s2 = [coeffs[256 * (l + i):256 * (l + i + 1)] for i in range(k)]
    try:
        _, tr2, t0 = F.derive_public_parts(rho, s1, s2, name)             # D2
    except F.SamplingFailure:
        return None
    t0_bytes = b"".join(F.bit_pack(p, (1 << (F.D - 1)) - 1, 1 << (F.D - 1)) for p in t0)
    if t0_bytes != sk[off:] or tr2 != tr:                                  # D3, D4
        return None
    return rho, K, digits


def encode_sk(sk: bytes, name: str, variant: str = "B1") -> bytes:
    st = structure(sk, name)
    if st is None:
        return bytes([SET[name]]) + sk
    rho, K, digits = st
    _, _, _, A, _, _ = _dims(name)
    body = {"B0": lambda: R.pack_fixed(digits, A), "B1": lambda: R.pack_blocked(digits, A, BLOCK[A]),
            "B1joint": lambda: R.pack_joint(digits, A)}[variant]()
    return bytes([(VARIANTS[variant] << 4) | SET[name]]) + rho + K + body


def decode_sk(code: bytes, name: str, strict: bool = True):
    k, l, eta, A, n, w = _dims(name)
    if not code or (code[0] & 0x0F) != SET[name]:
        return None
    variant = code[0] >> 4
    if variant == 0:
        payload = code[1:]
        if len(payload) != sk_len(name):
            return None
        if strict and structure(payload, name) is not None:
            return None
        return payload
    if len(code) < 65:
        return None
    body = code[65:]
    if variant == 1:
        digits = R.unpack_fixed(body, A, n)
    elif variant == 2:
        digits = R.unpack_blocked(body, A, BLOCK[A], n)
    elif variant == 3:
        digits = R.unpack_joint(body, A, n)
    else:
        return None
    if digits is None:
        return None
    rho, K = code[1:33], code[33:65]
    coeffs = [eta - v for v in digits]
    s1 = [coeffs[256 * i:256 * (i + 1)] for i in range(l)]
    s2 = [coeffs[256 * (l + i):256 * (l + i + 1)] for i in range(k)]
    try:
        _, tr, t0 = F.derive_public_parts(rho, s1, s2, name)
    except F.SamplingFailure:
        return None
    return F.sk_encode(rho, K, tr, s1, s2, t0, eta)


def encoded_size(name: str, variant: str) -> int:
    _, _, _, A, n, _ = _dims(name)
    bits = {"B0": n * R.fixed_width(A), "B1": R.blocked_bits(n, BLOCK[A], A), "B1joint": R.bits_for(A, n)}[variant]
    return 65 + (bits + 7) // 8
