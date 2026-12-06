"""ctypes wrapper of the E11 harness DLL (12_Optimized_Implementation/bin_e11/e11.dll). Approval A10, 2026-12-06."""
import ctypes as C
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DLL = ROOT / "12_Optimized_Implementation" / "bin_e11" / "e11.dll"
GCC_BIN = Path(r"C:\Users\PC-14\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin")
E8RAW = ROOT / "16_Raw_Results" / "E8"
E9RAW = ROOT / "16_Raw_Results" / "E9"
KSETS = [768, 1024]
FSETS = [640, 976, 1344]
RECMAX = 64 * 1024


class Lib:
    def __init__(self):
        if GCC_BIN.exists():
            os.add_dll_directory(str(GCC_BIN))
        self.d = C.CDLL(str(DLL))
        d = self.d
        cp, ll, i, ul = C.c_char_p, C.c_long, C.c_int, C.c_ulonglong
        d.e11_init.argtypes = [cp] * 5
        d.e11_sizes.argtypes = [i, C.POINTER(ll)]
        for f, a, r in [("e11_kem_keygen", [i, ul, cp, cp, cp], i), ("e11_kem_keygen_seed", [i, cp, cp, cp], i),
                        ("e11_kem_encaps", [i, cp, cp, cp, cp], i), ("e11_kem_decaps", [i, cp, cp, cp], i),
                        ("e11_kem_encode", [i, i, cp, cp], ll), ("e11_kem_decode", [i, i, cp, ll, cp], i),
                        ("e11_frodo_keygen", [i, ul, cp, cp], None), ("e11_frodo_encaps", [i, cp, cp, cp, cp], i),
                        ("e11_frodo_decaps", [i, cp, cp, cp], i), ("e11_frodo_encode", [i, cp, cp], ll),
                        ("e11_frodo_decode", [i, cp, ll, cp], i), ("e11_frodo_kat", [i, cp, C.POINTER(ll)], i)]:
            getattr(d, f).argtypes = a
            getattr(d, f).restype = r
        rc = d.e11_init(*[str(p).encode("mbcs") for p in (E8RAW / "cfg_768.txt", E8RAW / "cfg_1024.txt", E9RAW / "fcfg_640.txt",
                                                          E9RAW / "fcfg_976.txt", E9RAW / "fcfg_1344.txt")])
        if rc != 0:
            raise RuntimeError(f"e11_init failed: {rc}")
        self.sz = {}
        for s in KSETS + FSETS:
            a = (C.c_long * 4)()
            d.e11_sizes(s, a)
            self.sz[s] = list(a)
        self.rec = C.create_string_buffer(RECMAX)

    # ML-KEM
    def kem_keygen(self, s, idx):
        ek, dk, sd = C.create_string_buffer(self.sz[s][0]), C.create_string_buffer(self.sz[s][1]), C.create_string_buffer(64)
        if self.d.e11_kem_keygen(s, idx, ek, dk, sd):
            raise RuntimeError("keygen")
        return ek.raw, dk.raw, sd.raw

    def kem_keygen_seed(self, s, seed):
        ek, dk = C.create_string_buffer(self.sz[s][0]), C.create_string_buffer(self.sz[s][1])
        if self.d.e11_kem_keygen_seed(s, seed, ek, dk):
            raise RuntimeError("keygen_seed")
        return ek.raw, dk.raw

    def kem_encaps(self, s, ek, m):
        K, ct = C.create_string_buffer(32), C.create_string_buffer(self.sz[s][2])
        if self.d.e11_kem_encaps(s, ek, m, K, ct):
            raise RuntimeError("encaps")
        return K.raw, ct.raw

    def kem_decaps(self, s, dk, ct):
        K = C.create_string_buffer(32)
        rc = self.d.e11_kem_decaps(s, dk, ct, K)
        if rc < 0:
            raise RuntimeError("decaps")
        return K.raw, rc

    def kem_encode(self, s, v, dk):
        n = self.d.e11_kem_encode(s, v, dk, self.rec)
        if n <= 0:
            raise RuntimeError("kem_encode")
        return self.rec.raw[:n]

    def kem_decode(self, s, v, rec):
        dk = C.create_string_buffer(self.sz[s][1])
        return dk.raw if self.d.e11_kem_decode(s, v, rec, len(rec), dk) == 0 else None

    # FrodoKEM
    def frodo_keygen(self, s, idx):
        pk, sk = C.create_string_buffer(self.sz[s][0]), C.create_string_buffer(self.sz[s][1])
        self.d.e11_frodo_keygen(s, idx, pk, sk)
        return pk.raw, sk.raw

    def frodo_encaps(self, s, pk, musalt):
        ct, ss = C.create_string_buffer(self.sz[s][2]), C.create_string_buffer(self.sz[s][3])
        if self.d.e11_frodo_encaps(s, pk, musalt, ct, ss):
            raise RuntimeError("frodo_encaps")
        return ct.raw, ss.raw

    def frodo_decaps(self, s, sk, ct):
        ss = C.create_string_buffer(self.sz[s][3])
        rc = self.d.e11_frodo_decaps(s, sk, ct, ss)
        if rc < 0:
            raise RuntimeError("frodo_decaps")
        return ss.raw, rc

    def frodo_encode(self, s, sk):
        n = self.d.e11_frodo_encode(s, sk, self.rec)
        if n <= 0:
            raise RuntimeError("frodo_encode")
        return self.rec.raw[:n]

    def frodo_decode(self, s, rec):
        sk = C.create_string_buffer(self.sz[s][1])
        return sk.raw if self.d.e11_frodo_decode(s, rec, len(rec), sk) == 0 else None

    def frodo_kat(self, s, path):
        a = (C.c_long * 6)()
        if self.d.e11_frodo_kat(s, str(path).encode("mbcs"), a):
            raise RuntimeError("kat file")
        return dict(zip(["entries", "pk", "sk", "ct", "ss_enc", "ss_dec"], list(a)))
