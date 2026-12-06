/* Residual-Radix Codec (RRC): RRC-B1 (64-bit blocked radix) for ML-KEM dk and ML-DSA sk, architecture A for ML-KEM ek.
 * Code-word layout and headers identical to the Python reference (11_Reference_Implementation/rrc).
 * Secret data (coefficients, digits, block values) are processed without secret-dependent branches or memory indices;
 * the only secret-dependent decision is the final structured/escape choice, which the header byte reveals anyway. */
#include <string.h>
#include "internal.h"
#include "keccak.h"

/* ---------------- blocked radix layer ---------------- */
typedef struct { uint32_t A; int b; int L; } radix_cfg; /* b digits per block, L = ceil(b log2 A) bits */
static radix_cfg cfg_for(uint32_t A) {
    radix_cfg c;
    c.A = A;
    if (A == 5) { c.b = 3; c.L = 7; }
    else if (A == 7) { c.b = 21; c.L = 59; }
    else if (A == 9) { c.b = 17; c.L = 54; }
    else { c.b = 4; c.L = 47; }  /* A = 3329: 4 coefficients -> 47 bits */
    return c;
}
static uint64_t upow(uint64_t a, int e) { uint64_t r = 1; while (e-- > 0) r *= a; return r; }
static int bits_for(uint64_t A, int n) { if (!n) return 0; uint64_t v = upow(A, n) - 1; int L = 0; while (v) { L++; v >>= 1; } return L; }
static size_t radix_bits(uint32_t A, int n) { radix_cfg c = cfg_for(A); return (size_t)(n / c.b) * c.L + bits_for(A, n % c.b); }

typedef struct { uint8_t *out; size_t o; unsigned __int128 acc; int nb; } bitw;
static void bw_put(bitw *w, uint64_t v, int L) {
    w->acc |= (unsigned __int128)v << w->nb;
    w->nb += L;
    while (w->nb >= 8) { w->out[w->o++] = (uint8_t)w->acc; w->acc >>= 8; w->nb -= 8; }
}
static void bw_flush(bitw *w) { if (w->nb) w->out[w->o++] = (uint8_t)w->acc; }
typedef struct { const uint8_t *in; size_t i, n; unsigned __int128 acc; int nb; } bitr;
static uint64_t br_get(bitr *r, int L) {
    while (r->nb < L) { r->acc |= (unsigned __int128)(r->i < r->n ? r->in[r->i] : 0) << r->nb; r->i++; r->nb += 8; }
    uint64_t v = (uint64_t)(r->acc & ((((unsigned __int128)1) << L) - 1));
    r->acc >>= L;
    r->nb -= L;
    return v;
}

static size_t radix_pack(uint8_t *out, const uint16_t *digits, int n, uint32_t A) {
    radix_cfg c = cfg_for(A);
    bitw w = {out, 0, 0, 0};
    for (int pos = 0; pos < n; pos += c.b) {
        int s = (n - pos < c.b) ? n - pos : c.b;
        uint64_t v = 0;
        for (int i = s - 1; i >= 0; i--) v = v * A + digits[pos + i];
        bw_put(&w, v, s == c.b ? c.L : bits_for(A, s));
    }
    bw_flush(&w);
    return w.o;
}

/* Digit extraction with compile-time-constant divisors: the compiler emits multiply-high sequences instead of a
 * DIV instruction, whose latency could depend on (secret) operand values. */
#define EXTRACT(AC)                                                     \
    static void extract_##AC(uint16_t *dst, uint64_t v, int s) {        \
        for (int i = 0; i < s; i++) { dst[i] = (uint16_t)(v % AC); v /= AC; } \
    }
EXTRACT(5)
EXTRACT(7)
EXTRACT(9)
EXTRACT(3329)

/* returns nonzero ("bad") if any block value is out of range or padding is non-zero; constant-time in the digit values */
static uint32_t radix_unpack(uint16_t *digits, const uint8_t *in, size_t inlen, int n, uint32_t A) {
    radix_cfg c = cfg_for(A);
    bitr r = {in, 0, inlen, 0, 0};
    uint64_t bad = 0;
    for (int pos = 0; pos < n; pos += c.b) {
        int s = (n - pos < c.b) ? n - pos : c.b;
        int L = s == c.b ? c.L : bits_for(A, s);
        uint64_t v = br_get(&r, L);
        bad |= 1 ^ ct_lt_u64(v, upow(A, s));
        switch (A) {
            case 5: extract_5(digits + pos, v, s); break;
            case 7: extract_7(digits + pos, v, s); break;
            case 9: extract_9(digits + pos, v, s); break;
            default: extract_3329(digits + pos, v, s); break;
        }
    }
    size_t used = radix_bits(A, n);
    int pad = (int)((8 - used % 8) % 8);
    if (pad) bad |= ct_is_nonzero_u32((uint32_t)br_get(&r, pad));
    return (uint32_t)bad;
}

/* ---------------- ML-KEM dk ---------------- */
static int kem_set_id(const mlkem_params *p) { return p->k - 1; } /* 512 -> 1, 768 -> 2, 1024 -> 3 */
size_t rrc_kem_code_bytes(const mlkem_params *p) { return 65 + (radix_bits(2 * p->eta1 + 1, 512 * p->k) + 7) / 8; }
size_t rrc_kem_max_code_bytes(const mlkem_params *p) { return 1 + mlkem_dk_bytes(p); }

/* centred digit of x in Z_q: d = eta - cen(x); *bad |= 1 if x is not in C_eta. Branch-free. */
static uint16_t centred_digit(uint16_t x, int eta, uint32_t *bad) {
    uint32_t low = 1 ^ ct_lt_u32((uint32_t)eta, x);          /* x <= eta      */
    uint32_t high = 1 ^ ct_lt_u32(x, (uint32_t)(KQ - eta));    /* x >= q - eta  */
    uint32_t d_low = (uint32_t)eta - x, d_high = (uint32_t)eta + KQ - x;
    *bad |= 1 ^ (low | high);
    uint32_t m = 0u - low;
    return (uint16_t)((d_low & m) | (d_high & ~m));
}

int rrc_kem_structure(const mlkem_params *p, const uint8_t *dk, uint8_t *digits8) {
    int k = p->k, eta = p->eta1;
    static kpoly A[KMAXK][KMAXK];
    kpoly S[KMAXK], T[KMAXK], acc;
    uint32_t bad = 0;
    for (int i = 0; i < k; i++) {
        kem_decode12_raw(&S[i], dk + 384 * i);
        kem_decode12_raw(&T[i], dk + 384 * (k + i));
        for (int j = 0; j < 256; j++) bad |= (1 ^ ct_lt_u32(S[i].c[j], KQ)) | (1 ^ ct_lt_u32(T[i].c[j], KQ));
    }
    if (kem_expand_matrix(A, dk + 768 * k, k)) return -1;   /* depends on public rho only */
    for (int i = 0; i < k; i++) {                           /* e_i = NTT^-1(T_i - sum_j A_ij o S_j) */
        memset(&acc, 0, sizeof acc);
        for (int j = 0; j < k; j++) kem_basemul_acc(&acc, &A[i][j], &S[j]);
        for (int c = 0; c < 256; c++) acc.c[c] = kem_modq((uint32_t)kem_modq(T[i].c[c]) + KQ - acc.c[c]);
        kem_invntt(&acc);
        for (int c = 0; c < 256; c++) digits8[256 * (k + i) + c] = (uint8_t)centred_digit(acc.c[c], eta, &bad);
    }
    for (int i = 0; i < k; i++) {
        kpoly s = S[i];
        for (int c = 0; c < 256; c++) s.c[c] = kem_modq(s.c[c]);
        kem_invntt(&s);
        for (int c = 0; c < 256; c++) digits8[256 * i + c] = (uint8_t)centred_digit(s.c[c], eta, &bad);
    }
    uint8_t h[32];
    sha3_256(h, dk + 384 * k, 384 * (size_t)k + 32);
    bad |= ct_memneq(h, dk + 768 * k + 32, 32);
    return bad ? -1 : 0;
}

size_t rrc_kem_code_from_digits(const mlkem_params *p, const uint8_t rho[32], const uint8_t z[32], const uint8_t *digits8, uint8_t *out) {
    uint16_t d[2048];
    int n = 512 * p->k;
    for (int i = 0; i < n; i++) d[i] = digits8[i];
    out[0] = (uint8_t)((2 << 4) | kem_set_id(p));
    memcpy(out + 1, rho, 32);
    memcpy(out + 33, z, 32);
    return 65 + radix_pack(out + 65, d, n, 2 * p->eta1 + 1);
}

size_t rrc_kem_encode_dk(const mlkem_params *p, const uint8_t *dk, uint8_t *out) {
    uint8_t digits[2048];
    int k = p->k;
    if (rrc_kem_structure(p, dk, digits)) {             /* escape: the header reveals this decision anyway */
        out[0] = (uint8_t)kem_set_id(p);
        memcpy(out + 1, dk, mlkem_dk_bytes(p));
        return 1 + mlkem_dk_bytes(p);
    }
    return rrc_kem_code_from_digits(p, dk + 768 * k, dk + 768 * k + 64, digits, out);
}

/* Rebuild dk = ByteEncode12(NTT(s)) || ByteEncode12(NTT(e) + A o NTT(s)) || rho || H(ek) || z from the digits.
 * Factored out of rrc_kem_decode_dk (campaign E8, 2026-12-05) without any change of computation, so that the B4 and
 * R-PAD decoders share exactly the B1 reconstruction path. Returns 0, or -1 if the public rho fails bounded SampleNTT. */
static int kem_rebuild(const mlkem_params *p, const uint8_t *rho, const uint8_t *z, const uint16_t *d, uint8_t *dk) {
    int k = p->k, eta = p->eta1;
    static kpoly A[KMAXK][KMAXK];
    kpoly s[KMAXK], t;
    if (kem_expand_matrix(A, rho, k)) return -1;
    for (int i = 0; i < k; i++) {
        for (int c = 0; c < 256; c++) s[i].c[c] = kem_modq((uint32_t)eta + KQ - d[256 * i + c]);
        kem_ntt(&s[i]);
        kem_encode12(dk + 384 * i, &s[i]);
    }
    for (int i = 0; i < k; i++) {
        for (int c = 0; c < 256; c++) t.c[c] = kem_modq((uint32_t)eta + KQ - d[256 * (k + i) + c]);
        kem_ntt(&t);
        for (int j = 0; j < k; j++) kem_basemul_acc(&t, &A[i][j], &s[j]);
        kem_encode12(dk + 384 * (k + i), &t);
    }
    memcpy(dk + 768 * k, rho, 32);
    sha3_256(dk + 768 * k + 32, dk + 384 * k, 384 * (size_t)k + 32);
    memcpy(dk + 768 * k + 64, z, 32);
    return 0;
}

int rrc_kem_rebuild_from_digits(const mlkem_params *p, const uint8_t rho[32], const uint8_t z[32], const uint8_t *digits8, uint8_t *dk) {
    uint16_t d[2048];
    uint32_t bad = 0;
    int n = 512 * p->k;
    for (int i = 0; i < n; i++) {                 /* range check without a secret-dependent branch */
        bad |= ct_lt_u32((uint32_t)(2 * p->eta1), digits8[i]);
        d[i] = digits8[i];
    }
    if (bad) return -1;
    return kem_rebuild(p, rho, z, d, dk);
}

long rrc_kem_decode_dk(const mlkem_params *p, const uint8_t *code, size_t len, uint8_t *dk, int strict) {
    int eta = p->eta1, n = 512 * p->k;
    if (len < 1 || (code[0] & 15) != kem_set_id(p)) return -1;
    if ((code[0] >> 4) == 0) {
        if (len != 1 + mlkem_dk_bytes(p)) return -1;
        if (strict) { uint8_t tmp[2048]; if (rrc_kem_structure(p, code + 1, tmp) == 0) return -1; }
        memcpy(dk, code + 1, mlkem_dk_bytes(p));
        return (long)mlkem_dk_bytes(p);
    }
    if ((code[0] >> 4) != 2 || len != rrc_kem_code_bytes(p)) return -1;
    uint16_t d[2048];
    if (radix_unpack(d, code + 65, len - 65, n, 2 * eta + 1)) return -1;
    if (kem_rebuild(p, code + 1, code + 33, d, dk)) return -1;
    return (long)mlkem_dk_bytes(p);
}

/* ---------------- ML-KEM ek (architecture A) ---------------- */
size_t rrc_ek_code_bytes(const mlkem_params *p) { return 33 + (radix_bits(KQ, 256 * p->k) + 7) / 8; }
size_t rrc_kem_encode_ek(const mlkem_params *p, const uint8_t *ek, uint8_t *out) {
    int k = p->k, n = 256 * k;
    uint16_t c[1024];
    uint32_t bad = 0;
    for (int i = 0; i < k; i++) {
        kpoly f;
        kem_decode12_raw(&f, ek + 384 * i);
        for (int j = 0; j < 256; j++) { c[256 * i + j] = f.c[j]; bad |= 1 ^ ct_lt_u32(f.c[j], KQ); }
    }
    if (bad) { out[0] = (uint8_t)(6 + k - 1); memcpy(out + 1, ek, mlkem_ek_bytes(p)); return 1 + mlkem_ek_bytes(p); }
    out[0] = (uint8_t)((1 << 4) | (6 + k - 1));
    memcpy(out + 1, ek + 384 * k, 32);
    return 33 + radix_pack(out + 33, c, n, KQ);
}
long rrc_kem_decode_ek(const mlkem_params *p, const uint8_t *code, size_t len, uint8_t *ek) {
    int k = p->k, n = 256 * k;
    if (len < 1 || (code[0] & 15) != 6 + k - 1) return -1;
    if ((code[0] >> 4) == 0) {
        if (len != 1 + mlkem_ek_bytes(p)) return -1;
        memcpy(ek, code + 1, mlkem_ek_bytes(p));
        return (long)mlkem_ek_bytes(p);      /* strict canonicity check of escaped ek is done by the test harness */
    }
    if ((code[0] >> 4) != 1 || len != rrc_ek_code_bytes(p)) return -1;
    uint16_t c[1024];
    if (radix_unpack(c, code + 33, len - 33, n, KQ)) return -1;
    for (int i = 0; i < k; i++) { kpoly f; memcpy(f.c, c + 256 * i, sizeof f.c); kem_encode12(ek + 384 * i, &f); }
    memcpy(ek + 384 * k, code + 1, 32);
    return (long)mlkem_ek_bytes(p);
}

/* ---------------- ML-DSA sk (architecture C) ---------------- */
static int dsa_set_id(const mldsa_params *p) { return p->k == 4 ? 4 : (p->k == 6 ? 5 : 6); }
static int wbits(int eta) { return eta == 2 ? 3 : 4; }
size_t rrc_dsa_code_bytes(const mldsa_params *p) { return 65 + (radix_bits(2 * p->eta + 1, 256 * (p->k + p->l)) + 7) / 8; }

static int dsa_rebuild(const mldsa_params *p, const uint8_t rho[32], const uint8_t K[32], const uint16_t *d, uint8_t *sk) {
    int k = p->k, l = p->l, eta = p->eta, w = wbits(eta);
    dpoly s1[DMAXL], s2[DMAXK];
    for (int r = 0; r < l + k; r++) {
        dpoly *s = r < l ? &s1[r] : &s2[r - l];
        for (int j = 0; j < 256; j++) s->c[j] = dsa_modq((int64_t)eta - d[256 * r + j]);
    }
    uint8_t pk[2592], tr[64];
    int fail;
    dsa_compute_t1_t0_pk_tr(p, rho, s1, s2, pk, tr, sk + 128 + 32 * (size_t)(k + l) * w, &fail);
    if (fail) return -1;
    memcpy(sk, rho, 32);
    memcpy(sk + 32, K, 32);
    memcpy(sk + 64, tr, 64);
    uint32_t v[256];
    for (int r = 0; r < l + k; r++) {
        for (int j = 0; j < 256; j++) v[j] = d[256 * r + j];
        bits_pack(sk + 128 + 32 * w * r, v, 256, w);
    }
    return 0;
}

int rrc_dsa_structure(const mldsa_params *p, const uint8_t *sk, uint8_t *digits8) {
    int k = p->k, l = p->l, eta = p->eta, w = wbits(eta);
    uint32_t v[256], bad = 0;
    uint16_t d[3840];
    for (int r = 0; r < l + k; r++) {
        bits_unpack(v, sk + 128 + 32 * w * r, 256, w);
        for (int j = 0; j < 256; j++) {
            bad |= ct_lt_u32((uint32_t)(2 * eta), v[j]);
            d[256 * r + j] = (uint16_t)(v[j] & 15);
            digits8[256 * r + j] = (uint8_t)d[256 * r + j];
        }
    }
    uint8_t rebuilt[4896];
    if (dsa_rebuild(p, sk, sk + 32, d, rebuilt)) return -1;
    bad |= ct_memneq(rebuilt, sk, (int)mldsa_sk_bytes(p));  /* checks tr and t0 (and everything else) */
    return bad ? -1 : 0;
}

size_t rrc_dsa_code_from_digits(const mldsa_params *p, const uint8_t rho[32], const uint8_t K[32], const uint8_t *digits8, uint8_t *out) {
    uint16_t d[3840];
    int n = 256 * (p->k + p->l);
    for (int i = 0; i < n; i++) d[i] = digits8[i];
    out[0] = (uint8_t)((2 << 4) | dsa_set_id(p));
    memcpy(out + 1, rho, 32);
    memcpy(out + 33, K, 32);
    return 65 + radix_pack(out + 65, d, n, 2 * p->eta + 1);
}

size_t rrc_dsa_encode_sk(const mldsa_params *p, const uint8_t *sk, uint8_t *out) {
    uint8_t digits[3840];
    uint16_t d[3840];
    int n = 256 * (p->k + p->l);
    if (rrc_dsa_structure(p, sk, digits)) {
        out[0] = (uint8_t)dsa_set_id(p);
        memcpy(out + 1, sk, mldsa_sk_bytes(p));
        return 1 + mldsa_sk_bytes(p);
    }
    for (int i = 0; i < n; i++) d[i] = digits[i];
    out[0] = (uint8_t)((2 << 4) | dsa_set_id(p));
    memcpy(out + 1, sk, 32);
    memcpy(out + 33, sk + 32, 32);
    return 65 + radix_pack(out + 65, d, n, 2 * p->eta + 1);
}

long rrc_dsa_decode_sk(const mldsa_params *p, const uint8_t *code, size_t len, uint8_t *sk, int strict) {
    int n = 256 * (p->k + p->l);
    if (len < 1 || (code[0] & 15) != dsa_set_id(p)) return -1;
    if ((code[0] >> 4) == 0) {
        if (len != 1 + mldsa_sk_bytes(p)) return -1;
        if (strict) { uint8_t tmp[3840]; if (rrc_dsa_structure(p, code + 1, tmp) == 0) return -1; }
        memcpy(sk, code + 1, mldsa_sk_bytes(p));
        return (long)mldsa_sk_bytes(p);
    }
    if ((code[0] >> 4) != 2 || len != rrc_dsa_code_bytes(p)) return -1;
    uint16_t d[3840];
    if (radix_unpack(d, code + 65, len - 65, n, 2 * p->eta + 1)) return -1;
    if (dsa_rebuild(p, code + 1, code + 33, d, sk)) return -1;
    return (long)mldsa_sk_bytes(p);
}
