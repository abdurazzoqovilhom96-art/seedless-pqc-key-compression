"""Full-record codecs for campaign E8 (ML-KEM-768 / ML-KEM-1024 expanded decapsulation keys).

Record = header byte (variant << 4 | set id) || rho (32) || z (32) || body, where body is produced by B4 or R-PAD.
Variants: 5 = B4, 6 = R-PAD; escape records (variant 0) are shared with rrc_kem: 1 + |dk| bytes for inputs outside the
structured domain K. The decoder receives the record and its length (record boundary) and the parameter set; the compact
class is identified by the record length (all lengths are distinct).
"""
from . import rrc_kem
from .b4 import B4Code
from .rpad import RPadCode

VARIANT = {"B4": 5, "RPAD": 6}


class RecordCodec:
    def __init__(self, name, kind, compact_lengths, inner=None):
        assert name in ("ML-KEM-768", "ML-KEM-1024")
        self.name, self.kind = name, kind
        N = 512 * {"ML-KEM-768": 3, "ML-KEM-1024": 4}[name]
        self.inner = inner or (B4Code(N, compact_lengths) if kind == "B4" else RPadCode(N, compact_lengths))
        self.body_lengths = self.inner.record_body_lengths()
        self.record_lengths = [65 + l for l in self.body_lengths]
        assert len(set(self.record_lengths)) == len(self.record_lengths)
        self.escape_length = 1 + {"ML-KEM-768": 2400, "ML-KEM-1024": 3168}[name]
        assert self.escape_length not in self.record_lengths

    def encode(self, dk):
        st = rrc_kem.structure(dk, self.name)
        if st is None:
            return bytes([rrc_kem.DK_SET[self.name]]) + dk
        rho, z, digits = st
        j, body = self.inner.encode(digits)
        return bytes([(VARIANT[self.kind] << 4) | rrc_kem.DK_SET[self.name]]) + rho + z + body

    def decode(self, code, strict=True):
        if not code or (code[0] & 0x0F) != rrc_kem.DK_SET[self.name]:
            return None
        if code[0] >> 4 == 0:
            return rrc_kem.decode_dk(code, self.name, strict)
        if code[0] >> 4 != VARIANT[self.kind] or len(code) not in self.record_lengths:
            return None
        j = self.record_lengths.index(len(code))
        digits = self.inner.decode(j, code[65:], strict)
        if digits is None:
            return None
        return rrc_kem.rebuild_dk(code[1:33], code[33:65], digits, self.name)

    def class_of_record(self, code):
        return self.record_lengths.index(len(code)) if len(code) in self.record_lengths else -1
