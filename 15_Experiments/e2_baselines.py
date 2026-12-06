"""E2: size comparison against strong baselines (all headers/metadata counted; settings chosen to favour baselines).

Evaluation keys: D1 indices 0..N-1 (same derivation as E1). Tuning keys for trained zstd dictionaries: D1 indices
900000..900000+T-1 (disjoint from evaluation; no tuning-data leakage). Dictionary bytes are NOT charged per key
(favourable to the baseline) and are reported separately.
Usage: <venv python> -I e2_baselines.py <workspace_root> <N_eval> <T_train>
"""
import bz2
import csv
import hashlib
import json
import lzma
import statistics
import sys
import zlib
from pathlib import Path

import brotli
import lz4.block
import zstandard

ROOT = Path(sys.argv[1])
NEVAL, NTRAIN = int(sys.argv[2]), int(sys.argv[3])
sys.path.insert(0, str(ROOT / "11_Reference_Implementation"))
from rrc import fips203, fips204, rrc_kem, rrc_dsa, radix  # noqa: E402

MASTER = hashlib.shake_256(b"RRC-D1-master-2026-12-04").digest(32)


def key_seed(name, i, n):
    return hashlib.shake_256(MASTER + name.encode() + i.to_bytes(8, "little")).digest(n)


def keys(name, start, count):
    out = []
    for i in range(start, start + count):
        if name.startswith("ML-KEM"):
            sd = key_seed(name, i, 64)
            ek, dk = fips203.keygen_internal(sd[:32], sd[32:], name)
            out.append({"pub": ek, "priv": dk})
        else:
            pk, sk = fips204.keygen_internal(key_seed(name, i, 32), name)
            out.append({"pub": pk, "priv": sk})
    return out


def deflate_raw(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
    return c.compress(b) + c.flush()


def huffman_only(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_HUFFMAN_ONLY)
    return c.compress(b) + c.flush()


def lzma_raw(b):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME}])


def zstd_min(level, d=None):
    c = zstandard.ZstdCompressor(level=level, dict_data=d, write_checksum=False, write_content_size=False, write_dict_id=False)
    return c.compress


def zipnn_style(b, stride=3):
    """Byte grouping (ZipNN, L008) with stride 3 (two 12-bit fields per 3 bytes) + Huffman-only coding per stream."""
    out = b""
    for g in range(stride):
        s = huffman_only(b[g::stride])
        out += len(s).to_bytes(2, "little") + s
    return out


def bitshuffle_lz4(b):
    """Bitshuffle (bit-plane transpose of bytes, L003 baseline) + LZ4-HC block without stored size."""
    n = len(b)
    planes = []
    for bit in range(8):
        acc = 0
        for i, x in enumerate(b):
            acc |= ((x >> bit) & 1) << i
        planes.append(acc.to_bytes((n + 7) // 8, "little"))
    return lz4.block.compress(b"".join(planes), mode="high_compression", compression=12, store_size=False)


GENERIC = {
    "deflate-raw-9": deflate_raw,
    "bzip2-9": lambda b: bz2.compress(b, 9),
    "lzma2-raw-9e": lzma_raw,
    "zstd-3": zstd_min(3),
    "zstd-19": zstd_min(19),
    "zstd-22": zstd_min(22),
    "brotli-11": lambda b: brotli.compress(b, quality=11, lgwin=24),
    "lz4hc-12": lambda b: lz4.block.compress(b, mode="high_compression", compression=12, store_size=False),
    "zipnn-style-bytegroup-huffman": zipnn_style,
    "bitshuffle-lz4": bitshuffle_lz4,
}


def structure_aware(name, priv):
    """Strong structure-aware baselines: our residual transform, then generic coders on the digit stream (variable length)."""
    if name.startswith("ML-KEM"):
        st = rrc_kem.structure(priv, name)
        A = 2 * fips203.PARAMS[name][1] + 1
    else:
        st = rrc_dsa.structure(priv, name)
        A = 2 * fips204.PARAMS[name][2] + 1
    rho, z, digits = st
    one_per_byte = bytes(digits)
    packed = radix.pack_fixed(digits, A)
    res = {}
    for cn, f in [("zstd-22", zstd_min(22)), ("lzma2-raw-9e", lzma_raw), ("brotli-11", lambda b: brotli.compress(b, quality=11)),
                  ("huffman-only", huffman_only)]:
        res[f"transform+digits-per-byte+{cn}"] = 65 + min(len(f(one_per_byte)), len(one_per_byte))
        res[f"transform+B0-packed+{cn}"] = 65 + min(len(f(packed)), len(packed))
    return res


def summarise(vals):
    return {"mean": round(statistics.mean(vals), 2), "sd": round(statistics.pstdev(vals), 2), "min": min(vals), "max": max(vals)}


def main():
    rows = []
    report = {}
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
        ev = keys(name, 0, NEVAL)
        tr = keys(name, 900000, NTRAIN)
        rep = {}
        for kind in ("pub", "priv"):
            std = len(ev[0][kind])
            sizes = {cn: [len(f(k[kind])) for k in ev] for cn, f in GENERIC.items()}
            dic = zstandard.train_dictionary(16384, [k[kind] for k in tr])
            dz = zstd_min(19, dic)
            sizes["zstd-19+trained-dict16K(dict not charged)"] = [len(dz(k[kind])) for k in ev]
            if kind == "priv":
                sa = [structure_aware(name, k[kind]) for k in ev]
                for key in sa[0]:
                    sizes[key] = [s[key] for s in sa]
                if name.startswith("ML-KEM"):
                    for v in ("B0", "B1", "B1joint"):
                        sizes[f"RRC-{v}"] = [len(rrc_kem.encode_dk(k[kind], name, v)) for k in ev]
                else:
                    for v in ("B0", "B1", "B1joint"):
                        sizes[f"RRC-{v}"] = [len(rrc_dsa.encode_sk(k[kind], name, v)) for k in ev]
            elif name.startswith("ML-KEM"):
                sizes["RRC-A(b=4,u64)"] = [len(rrc_kem.encode_ek(k[kind], name, 4)) for k in ev]
                sizes["RRC-A(b=7,u128)"] = [len(rrc_kem.encode_ek(k[kind], name, 7)) for k in ev]
            rep[kind] = {"standard_bytes": std, "dict_bytes": len(dic.as_bytes()), "methods": {}}
            for m, v in sizes.items():
                s = summarise(v)
                s["savings_percent_mean"] = round(100 * (std - s["mean"]) / std, 3)
                s["CR_mean"] = round(std / s["mean"], 4)
                rep[kind]["methods"][m] = s
                rows.append([name, kind, std, m, s["mean"], s["sd"], s["min"], s["max"], s["savings_percent_mean"], s["CR_mean"]])
        report[name] = rep
        print(name, "done")
    out = ROOT / "16_Raw_Results" / "E2"
    out.mkdir(parents=True, exist_ok=True)
    (out / "e2_baselines.json").write_text(json.dumps({"N_eval": NEVAL, "N_train": NTRAIN, "results": report}, indent=1))
    with open(out / "e2_baselines.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["set", "key", "standard_bytes", "method", "mean_bytes", "sd", "min", "max", "savings_percent", "CR"])
        w.writerows(rows)


if __name__ == "__main__":
    main()
