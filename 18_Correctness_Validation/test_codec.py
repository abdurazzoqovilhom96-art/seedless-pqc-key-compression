"""E1 part 2: unit, exhaustive, known-answer, boundary, malformed-input, rejection and interoperability tests of
the Residual-Radix Codec (architectures A, B0, B1, B1-joint, C). Writes a JSON summary to 16_Raw_Results/E1/.
Usage: <venv python> -I test_codec.py <workspace_root> [keys_per_set]
"""
import hashlib
import itertools
import json
import os
import sys
import time
from pathlib import Path

root = Path(sys.argv[1])
NKEYS = int(sys.argv[2]) if len(sys.argv) > 2 else 20
sys.path.insert(0, str(root / "11_Reference_Implementation"))
sys.path.insert(0, str(root / "18_Correctness_Validation"))
from rrc import fips203, fips204, radix, rrc_kem, rrc_dsa  # noqa: E402
import oracle  # noqa: E402

RESULTS = {}


def check(group, cond, detail=""):
    g = RESULTS.setdefault(group, {"pass": 0, "fail": 0, "failures": []})
    if cond:
        g["pass"] += 1
    else:
        g["fail"] += 1
        if len(g["failures"]) < 10:
            g["failures"].append(detail)


def seed(tag, i, n):
    return hashlib.shake_256(b"RRC-test|" + tag.encode() + b"|" + i.to_bytes(4, "little")).digest(n)


KEM_SETS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
DSA_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
EXPECT_DK = {"ML-KEM-512": {"B0": 449, "B1": 425, "B1joint": 425}, "ML-KEM-768": {"B0": 641, "B1": 513, "B1joint": 511},
             "ML-KEM-1024": {"B0": 833, "B1": 663, "B1joint": 660}}
EXPECT_SK = {"ML-DSA-44": {"B0": 833, "B1": 663, "B1joint": 660}, "ML-DSA-65": {"B0": 1473, "B1": 1184, "B1joint": 1181},
             "ML-DSA-87": {"B0": 1505, "B1": 1185, "B1joint": 1180}}
EXPECT_EK = {"ML-KEM-512": 1 + 784, "ML-KEM-768": 1 + 1160, "ML-KEM-1024": 1 + 1536}
t0 = time.time()

# ---------- T1: radix layer, exhaustive on reduced domains ----------
for A, n in [(5, 3), (5, 6), (7, 4), (7, 5), (9, 4), (9, 5)]:
    for digits in itertools.product(range(A), repeat=n):
        d = list(digits)
        for kind, pk, uk, opk in [("joint", lambda x: radix.pack_joint(x, A), lambda c: radix.unpack_joint(c, A, n),
                                   lambda x: oracle.radix_joint(x, A)),
                                  ("blocked3", lambda x: radix.pack_blocked(x, A, 3), lambda c: radix.unpack_blocked(c, A, 3, n),
                                   lambda x: oracle.radix_blocked(x, A, 3)),
                                  ("fixed", lambda x: radix.pack_fixed(x, A), lambda c: radix.unpack_fixed(c, A, n), None)]:
            c = pk(d)
            check(f"T1_radix_roundtrip_{kind}", uk(c) == d, f"A={A} n={n} d={d}")
            if opk:
                check(f"T1_radix_vs_oracle_{kind}", c == opk(d), f"A={A} n={n} d={d}")
# canonicity: decoder accepts exactly the image, for all code words up to 2 bytes
for A, n, kind in [(5, 3, "joint"), (5, 6, "joint"), (5, 6, "blocked3"), (7, 5, "joint"), (9, 5, "joint")]:
    clen = len(radix.pack_joint([0] * n, A)) if kind == "joint" else len(radix.pack_blocked([0] * n, A, 3))
    image = set()
    for digits in itertools.product(range(A), repeat=n):
        image.add(radix.pack_joint(list(digits), A) if kind == "joint" else radix.pack_blocked(list(digits), A, 3))
    for v in range(256 ** clen):
        c = v.to_bytes(clen, "little")
        dec = radix.unpack_joint(c, A, n) if kind == "joint" else radix.unpack_blocked(c, A, 3, n)
        check("T1_radix_canonical_acceptance", (dec is not None) == (c in image), f"A={A} n={n} {kind} c={c.hex()}")
        if dec is not None:
            re = radix.pack_joint(dec, A) if kind == "joint" else radix.pack_blocked(dec, A, 3)
            check("T1_radix_canonical_reencode", re == c, f"A={A} n={n} c={c.hex()}")

# ---------- T2/T3: ML-KEM dk honest keys (generated + ACVP) ----------
acvp_kem = json.loads((root / "14_Datasets/D2_NIST_ACVP/ML-KEM-keyGen-FIPS203_internalProjection.json").read_text())
for name in KEM_SETS:
    cases = [(seed("kem-d" + name, i, 32), seed("kem-z" + name, i, 32), True) for i in range(NKEYS)]
    for g in acvp_kem["testGroups"]:
        if g["parameterSet"] == name:
            cases += [(bytes.fromhex(t["d"]), bytes.fromhex(t["z"]), False) for t in g["tests"]]
    for d, z, generated in cases:
        ek, dk = fips203.keygen_internal(d, z, name)
        st = rrc_kem.structure(dk, name)
        check("T2_kem_honest_structured", st is not None, name)
        if st is None:
            continue
        digits = st[2]
        check("T2_kem_digits_vs_sampler_oracle", digits == oracle.kem_secret_digits_from_seed(d, name), name)
        check("T2_kem_digits_vs_kyberpy_inversion", digits == oracle.kem_secret_digits_from_dk(dk, name), name)
        check("T2_kem_oracle_rebuild", oracle.kem_rebuild(st[0], st[1], digits, name) == dk, name)
        for var in ("B0", "B1", "B1joint"):
            c = rrc_kem.encode_dk(dk, name, var)
            check(f"T2_kem_size_{var}", len(c) == EXPECT_DK[name][var] == rrc_kem.encoded_size(name, var), f"{name} {len(c)}")
            check(f"T2_kem_roundtrip_{var}", rrc_kem.decode_dk(c, name) == dk, name)
        A = 2 * fips203.PARAMS[name][1] + 1
        check("T2_kem_radix_vs_oracle", rrc_kem.encode_dk(dk, name, "B1")[65:] == oracle.radix_blocked(digits, A, rrc_kem.BLOCK[A]), name)
        check("T2_kem_radixjoint_vs_oracle", rrc_kem.encode_dk(dk, name, "B1joint")[65:] == oracle.radix_joint(digits, A), name)
        # T7: encapsulation-key codec (architecture A)
        ce = rrc_kem.encode_ek(ek, name)
        check("T7_ek_size", len(ce) == EXPECT_EK[name], f"{name} {len(ce)}")
        check("T7_ek_roundtrip", rrc_kem.decode_ek(ce, name) == ek, name)
        check("T7_ek_vs_oracle", ce[33:] == oracle.radix_blocked(fips203.byte_decode(ek[:-32], 12), 3329, 4), name)

# ---------- T4: boundary keys ----------
for name in KEM_SETS:
    k, eta = fips203.PARAMS[name][0], fips203.PARAMS[name][1]
    patterns = {"all_plus_eta": [eta] * 256, "all_minus_eta": [(-eta) % 3329] * 256, "all_zero": [0] * 256,
                "alternating": [(eta if i % 2 else -eta) % 3329 for i in range(256)]}
    for pn, poly in patterns.items():
        for epn, epoly in patterns.items():
            rho, z = seed("bnd-rho" + name + pn + epn, 0, 32), seed("bnd-z" + name + pn + epn, 0, 32)
            dk = fips203.assemble_dk_from_secrets([poly] * k, [epoly] * k, rho, z, k)
            for var in ("B0", "B1", "B1joint"):
                c = rrc_kem.encode_dk(dk, name, var)
                check("T4_kem_boundary_structured", c[0] >> 4 == rrc_kem.VARIANTS[var], f"{name} {pn}/{epn}")
                check("T4_kem_boundary_roundtrip", rrc_kem.decode_dk(c, name) == dk, f"{name} {pn}/{epn} {var}")

# ---------- T5: malformed / non-structured inputs (must round-trip via escape) ----------
def set12(b: bytes, idx: int, val: int) -> bytes:
    acc = int.from_bytes(b, "little")
    acc &= ~(0xFFF << (12 * idx))
    acc |= val << (12 * idx)
    return acc.to_bytes(len(b), "little")


for name in KEM_SETS:
    k = fips203.PARAMS[name][0]
    for i in range(max(3, NKEYS // 4)):
        _, dk = fips203.keygen_internal(seed("mal-d" + name, i, 32), seed("mal-z" + name, i, 32), name)
        ek_part = slice(384 * k, 768 * k + 32)
        variants = {
            "random_bytes": seed("rand" + name, i, len(dk)),
            "s_hat_noncanonical": set12(dk[:384 * k], i % (256 * k), 3329 + (i % 767)) + dk[384 * k:],
            "t_hat_noncanonical_hash_fixed": None,
            "hash_corrupted": dk[:768 * k + 32] + bytes([dk[768 * k + 32] ^ 1]) + dk[768 * k + 33:],
            "s_not_small": None,
            "e_not_small_hash_fixed": None,
        }
        # t_hat non-canonical with consistent hash
        tbytes = set12(dk[384 * k:768 * k], i % (256 * k), 4095)
        ekb = tbytes + dk[768 * k:768 * k + 32]
        variants["t_hat_noncanonical_hash_fixed"] = dk[:384 * k] + ekb + fips203.H(ekb) + dk[768 * k + 64:]
        # s not small: s coefficient eta+1 (canonical, valid hash) -> K3 fails
        eta = fips203.PARAMS[name][1]
        s_poly = [0] * 256
        s_poly[i % 256] = eta + 1
        variants["s_not_small"] = fips203.assemble_dk_from_secrets([s_poly] + [[0] * 256] * (k - 1), [[0] * 256] * k,
                                                                    seed("ns", i, 32), seed("nz", i, 32), k)
        # e not small: add 1 to one t_hat coefficient, recompute hash -> K4 fails
        T = fips203.byte_decode_raw(dk[384 * k:768 * k], 12)
        T[i % (256 * k)] = (T[i % (256 * k)] + 1) % 3329
        tb = b"".join(fips203.byte_encode(T[256 * j:256 * (j + 1)], 12) for j in range(k))
        ekb = tb + dk[768 * k:768 * k + 32]
        variants["e_not_small_hash_fixed"] = dk[:384 * k] + ekb + fips203.H(ekb) + dk[768 * k + 64:]
        for vn, x in variants.items():
            c = rrc_kem.encode_dk(x, name, "B1")
            check("T5_kem_malformed_escaped", c[0] >> 4 == 0 and len(c) == len(x) + 1, f"{name} {vn}")
            check("T5_kem_malformed_roundtrip", rrc_kem.decode_dk(c, name) == x, f"{name} {vn}")
        # non-canonical encapsulation key -> escape, exact round trip
        ekx = set12(dk[ek_part][:384 * k], i % (256 * k), 3329 + i % 700) + dk[768 * k:768 * k + 32]
        ce = rrc_kem.encode_ek(ekx, name)
        check("T5_ek_noncanonical_escaped", ce[0] >> 4 == 0 and rrc_kem.decode_ek(ce, name) == ekx, name)

# ---------- T6: decoder rejection (Theorem 6) ----------
for name in KEM_SETS:
    k = fips203.PARAMS[name][0]
    _, dk = fips203.keygen_internal(seed("rej-d" + name, 0, 32), seed("rej-z" + name, 0, 32), name)
    for var in ("B0", "B1", "B1joint"):
        c = rrc_kem.encode_dk(dk, name, var)
        check("T6_reject_truncated", rrc_kem.decode_dk(c[:-1], name) is None, f"{name} {var}")
        check("T6_reject_extended", rrc_kem.decode_dk(c + b"\x00", name) is None, f"{name} {var}")
        other = 1 if (c[0] & 0x0F) != 1 else 2
        check("T6_reject_wrong_set", rrc_kem.decode_dk(bytes([(c[0] & 0xF0) | other]) + c[1:], name) is None, f"{name} {var}")
        check("T6_reject_unknown_variant", rrc_kem.decode_dk(bytes([0x70 | (c[0] & 0x0F)]) + c[1:], name) is None, name)
        check("T6_reject_all_ones_body", rrc_kem.decode_dk(c[:65] + b"\xff" * (len(c) - 65), name) is None, f"{name} {var}")
        check("T6_reject_empty", rrc_kem.decode_dk(b"", name) is None, name)
    # strict escape: structured key wrapped as escape must be rejected (accepted in non-strict mode)
    esc = bytes([rrc_kem.DK_SET[name]]) + dk
    check("T6_strict_escape_rejected", rrc_kem.decode_dk(esc, name, strict=True) is None, name)
    check("T6_nonstrict_escape_accepted", rrc_kem.decode_dk(esc, name, strict=False) == dk, name)
    # out-of-range 7-bit group (A = 5) or block value >= A^b
    c = bytearray(rrc_kem.encode_dk(dk, name, "B1"))
    A = 2 * fips203.PARAMS[name][1] + 1
    c[65] |= 0x7F if A == 5 else 0
    if A == 5:
        check("T6_reject_block_value_ge_A^b", rrc_kem.decode_dk(bytes(c), name) is None, name)

# ---------- T8: ML-DSA sk (architecture C) ----------
acvp_dsa = json.loads((root / "14_Datasets/D2_NIST_ACVP/ML-DSA-keyGen-FIPS204_internalProjection.json").read_text())
for name in DSA_SETS:
    cases = [(seed("dsa-xi" + name, i, 32), True) for i in range(NKEYS)]
    for g in acvp_dsa["testGroups"]:
        if g["parameterSet"] == name:
            cases += [(bytes.fromhex(t["seed"]), False) for t in g["tests"]]
    for xi, generated in cases:
        pk, sk = fips204.keygen_internal(xi, name)
        st = rrc_dsa.structure(sk, name)
        check("T8_dsa_honest_structured", st is not None, name)
        if st is None:
            continue
        check("T8_dsa_digits_vs_sampler_oracle", st[2] == oracle.dsa_secret_digits_from_seed(xi, name), name)
        check("T8_dsa_oracle_rebuild", oracle.dsa_rebuild(st[0], st[1], st[2], name) == sk, name)
        for var in ("B0", "B1", "B1joint"):
            c = rrc_dsa.encode_sk(sk, name, var)
            check(f"T8_dsa_size_{var}", len(c) == EXPECT_SK[name][var] == rrc_dsa.encoded_size(name, var), f"{name} {len(c)}")
            check(f"T8_dsa_roundtrip_{var}", rrc_dsa.decode_sk(c, name) == sk, name)
    k, l, eta = fips204.PARAMS[name]
    _, sk = fips204.keygen_internal(seed("dsa-mal", 0, 32), name)
    w = (2 * eta).bit_length()
    bad_field = bytearray(sk)
    bad_field[128] |= (1 << w) - 1  # first s1 field := 2^w - 1 > 2 eta
    mal = {"random": seed("dsa-rand" + name, 0, len(sk)), "s1_out_of_range": bytes(bad_field),
           "t0_corrupted": sk[:-1] + bytes([sk[-1] ^ 1]), "tr_corrupted": sk[:64] + bytes([sk[64] ^ 1]) + sk[65:]}
    for vn, x in mal.items():
        c = rrc_dsa.encode_sk(x, name)
        check("T8_dsa_malformed_escaped", c[0] >> 4 == 0, f"{name} {vn}")
        check("T8_dsa_malformed_roundtrip", rrc_dsa.decode_sk(c, name) == x, f"{name} {vn}")
    c = rrc_dsa.encode_sk(sk, name)
    check("T8_dsa_reject_truncated", rrc_dsa.decode_sk(c[:-1], name) is None, name)
    check("T8_dsa_reject_strict_escape", rrc_dsa.decode_sk(bytes([rrc_dsa.SET[name]]) + sk, name) is None, name)
    for pn, val in {"plus": eta, "minus": -eta, "zero": 0}.items():
        s1 = [[val] * 256] * l
        s2 = [[val] * 256] * k
        rho, K = seed("dsab-rho" + pn, 0, 32), seed("dsab-K" + pn, 0, 32)
        _, tr, t0v = fips204.derive_public_parts(rho, s1, s2, name)
        skb = fips204.sk_encode(rho, K, tr, s1, s2, t0v, eta)
        cb = rrc_dsa.encode_sk(skb, name)
        check("T8_dsa_boundary_structured", cb[0] >> 4 == 2, f"{name} {pn}")
        check("T8_dsa_boundary_roundtrip", rrc_dsa.decode_sk(cb, name) == skb, f"{name} {pn}")

# ---------- T9: interoperability with independent implementations ----------
for name in KEM_SETS:
    K = oracle.KEM[name]
    ek, dk = fips203.keygen_internal(seed("io-d" + name, 0, 32), seed("io-z" + name, 0, 32), name)
    dk2 = rrc_kem.decode_dk(rrc_kem.encode_dk(dk, name), name)
    ek2 = rrc_kem.decode_ek(rrc_kem.encode_ek(ek, name), name)
    key, ct = K.encaps(ek2)
    check("T9_kem_decaps_with_decompressed_key", K.decaps(dk2, ct) == key, name)
for name in DSA_SETS:
    D = oracle.DSA[name]
    pk, sk = fips204.keygen_internal(seed("io-xi" + name, 0, 32), name)
    sk2 = rrc_dsa.decode_sk(rrc_dsa.encode_sk(sk, name), name)
    sig = D.sign(sk2, b"RRC interoperability test")
    check("T9_dsa_sign_with_decompressed_key", D.verify(pk, b"RRC interoperability test", sig), name)

summary = {g: {"pass": v["pass"], "fail": v["fail"], "failures": v["failures"]} for g, v in RESULTS.items()}
total_fail = sum(v["fail"] for v in RESULTS.values())
out = root / "16_Raw_Results" / "E1"
out.mkdir(parents=True, exist_ok=True)
(out / "test_codec_summary.json").write_text(json.dumps({"keys_per_set": NKEYS, "seconds": round(time.time() - t0, 1),
                                                          "total_checks": sum(v["pass"] + v["fail"] for v in RESULTS.values()),
                                                          "total_fail": total_fail, "groups": summary}, indent=1))
for g, v in summary.items():
    print(f"{g:45s} pass={v['pass']:8d} fail={v['fail']}" + (f"  e.g. {v['failures'][:2]}" if v["fail"] else ""))
print("TOTAL FAIL:", total_fail, " seconds:", round(time.time() - t0, 1))
sys.exit(1 if total_fail else 0)
