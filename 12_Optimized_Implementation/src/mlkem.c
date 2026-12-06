/* ML-KEM (FIPS 203) key generation and encapsulation, written from the FIPS 203 pseudocode. */
#include <string.h>
#include "internal.h"
#include "keccak.h"

const mlkem_params MLKEM512 = {"ML-KEM-512", 2, 3, 2, 10, 4};
const mlkem_params MLKEM768 = {"ML-KEM-768", 3, 2, 2, 10, 4};
const mlkem_params MLKEM1024 = {"ML-KEM-1024", 4, 2, 2, 11, 5};

size_t mlkem_ek_bytes(const mlkem_params *p) { return 384 * (size_t)p->k + 32; }
size_t mlkem_dk_bytes(const mlkem_params *p) { return 768 * (size_t)p->k + 96; }
size_t mlkem_ct_bytes(const mlkem_params *p) { return 32 * ((size_t)p->du * p->k + p->dv); }

static uint16_t ZETAS[128], GAMMAS[128];
static int tables_ready = 0;

static int bitrev7(int i) { int r = 0; for (int b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b); return r; }
static uint32_t powmod(uint32_t b, uint32_t e) { uint64_t r = 1, x = b; while (e) { if (e & 1) r = r * x % KQ; x = x * x % KQ; e >>= 1; } return (uint32_t)r; }
static void init_tables(void) {
    if (tables_ready) return;
    for (int i = 0; i < 128; i++) { ZETAS[i] = (uint16_t)powmod(17, bitrev7(i)); GAMMAS[i] = (uint16_t)powmod(17, 2 * bitrev7(i) + 1); }
    tables_ready = 1;
}

uint16_t kem_modq(uint32_t x) {
    uint32_t t = (uint32_t)(((uint64_t)x * 1290167u) >> 32);
    uint32_t r = x - t * KQ;                 /* in [0, 2q) */
    r -= KQ;
    r += (uint32_t)((int32_t)r >> 31) & KQ;  /* add q back if negative */
    return (uint16_t)r;
}

void kem_ntt(kpoly *f) {
    init_tables();
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = ZETAS[i++];
            for (int j = start; j < start + len; j++) {
                uint16_t t = kem_modq(zeta * f->c[j + len]);
                f->c[j + len] = kem_modq((uint32_t)f->c[j] + KQ - t);
                f->c[j] = kem_modq((uint32_t)f->c[j] + t);
            }
        }
}

void kem_invntt(kpoly *f) {
    init_tables();
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = ZETAS[i--];
            for (int j = start; j < start + len; j++) {
                uint16_t t = f->c[j];
                f->c[j] = kem_modq((uint32_t)t + f->c[j + len]);
                f->c[j + len] = kem_modq(zeta * kem_modq((uint32_t)f->c[j + len] + KQ - t));
            }
        }
    for (int j = 0; j < 256; j++) f->c[j] = kem_modq((uint32_t)f->c[j] * 3303u);
}

void kem_basemul_acc(kpoly *acc, const kpoly *a, const kpoly *b) {
    init_tables();
    for (int i = 0; i < 128; i++) {
        uint32_t a0 = a->c[2 * i], a1 = a->c[2 * i + 1], b0 = b->c[2 * i], b1 = b->c[2 * i + 1];
        uint32_t c0 = kem_modq(a0 * b0 + (uint32_t)kem_modq(a1 * b1) * GAMMAS[i]);
        uint32_t c1 = kem_modq(a0 * b1 + a1 * b0);
        acc->c[2 * i] = kem_modq(acc->c[2 * i] + c0);
        acc->c[2 * i + 1] = kem_modq(acc->c[2 * i + 1] + c1);
    }
}

/* SampleNTT bounded at 280 iterations (FIPS 203, Appendix B). Operates on public data (rho). */
static int sample_ntt(kpoly *a, const uint8_t rho[32], uint8_t j, uint8_t i) {
    uint8_t seed[34], buf[840];
    memcpy(seed, rho, 32);
    seed[32] = j;
    seed[33] = i;
    shake128(buf, sizeof buf, seed, sizeof seed);
    int n = 0;
    for (int pos = 0; pos < 840 && n < 256; pos += 3) {
        uint32_t d1 = buf[pos] + 256u * (buf[pos + 1] & 15);
        uint32_t d2 = (buf[pos + 1] >> 4) + 16u * buf[pos + 2];
        if (d1 < KQ) a->c[n++] = (uint16_t)d1;
        if (d2 < KQ && n < 256) a->c[n++] = (uint16_t)d2;
    }
    return n == 256 ? 0 : -1;
}

int kem_expand_matrix(kpoly A[KMAXK][KMAXK], const uint8_t rho[32], int k) {
    for (int i = 0; i < k; i++)
        for (int j = 0; j < k; j++)
            if (sample_ntt(&A[i][j], rho, (uint8_t)j, (uint8_t)i)) return -1;
    return 0;
}

void kem_cbd(kpoly *f, const uint8_t *buf, int eta) {
    for (int i = 0; i < 256; i++) {
        uint32_t x = 0, y = 0;
        for (int j = 0; j < eta; j++) {
            int bx = 2 * i * eta + j, by = 2 * i * eta + eta + j;
            x += (buf[bx >> 3] >> (bx & 7)) & 1;
            y += (buf[by >> 3] >> (by & 7)) & 1;
        }
        f->c[i] = kem_modq(x + KQ - y);
    }
}

static void prf(uint8_t *out, int eta, const uint8_t s[32], uint8_t b) {
    uint8_t in[33];
    memcpy(in, s, 32);
    in[32] = b;
    shake256(out, 64 * (size_t)eta, in, 33);
}

void kem_encode12(uint8_t *out, const kpoly *f) {
    for (int i = 0; i < 128; i++) {
        uint16_t a = f->c[2 * i], b = f->c[2 * i + 1];
        out[3 * i] = (uint8_t)a;
        out[3 * i + 1] = (uint8_t)((a >> 8) | ((b & 15) << 4));
        out[3 * i + 2] = (uint8_t)(b >> 4);
    }
}

void kem_decode12_raw(kpoly *f, const uint8_t *in) {
    for (int i = 0; i < 128; i++) {
        f->c[2 * i] = (uint16_t)(in[3 * i] | ((in[3 * i + 1] & 15) << 8));
        f->c[2 * i + 1] = (uint16_t)((in[3 * i + 1] >> 4) | (in[3 * i + 2] << 4));
    }
}

int mlkem_keygen_internal(const mlkem_params *p, const uint8_t d[32], const uint8_t z[32], uint8_t *ek, uint8_t *dk) {
    int k = p->k;
    uint8_t g_in[33], g_out[64], buf[192];
    memcpy(g_in, d, 32);
    g_in[32] = (uint8_t)k;
    sha3_512(g_out, g_in, 33);
    const uint8_t *rho = g_out, *sigma = g_out + 32;
    kpoly A[KMAXK][KMAXK], s[KMAXK], e[KMAXK], t;
    if (kem_expand_matrix(A, rho, k)) return -1;
    uint8_t N = 0;
    for (int i = 0; i < k; i++) { prf(buf, p->eta1, sigma, N++); kem_cbd(&s[i], buf, p->eta1); kem_ntt(&s[i]); }
    for (int i = 0; i < k; i++) { prf(buf, p->eta1, sigma, N++); kem_cbd(&e[i], buf, p->eta1); kem_ntt(&e[i]); }
    for (int i = 0; i < k; i++) {
        t = e[i];
        for (int j = 0; j < k; j++) kem_basemul_acc(&t, &A[i][j], &s[j]);
        kem_encode12(ek + 384 * i, &t);
    }
    memcpy(ek + 384 * k, rho, 32);
    for (int i = 0; i < k; i++) kem_encode12(dk + 384 * i, &s[i]);
    memcpy(dk + 384 * k, ek, 384 * (size_t)k + 32);
    sha3_256(dk + 768 * k + 32, ek, 384 * (size_t)k + 32);
    memcpy(dk + 768 * k + 64, z, 32);
    return 0;
}

/* ---------- encapsulation (benchmark reference for hypothesis H7) ---------- */
static uint32_t compress_d(uint32_t x, int d) { return (uint32_t)((((uint64_t)x << d) + KQ / 2) / KQ) & ((1u << d) - 1); }
static void pack_d(uint8_t *out, const kpoly *f, int d) {
    uint32_t vals[256];
    for (int i = 0; i < 256; i++) vals[i] = compress_d(f->c[i], d);
    bits_pack(out, vals, 256, d);
}

int mlkem_encaps_internal(const mlkem_params *p, const uint8_t *ek, const uint8_t m[32], uint8_t K[32], uint8_t *ct) {
    int k = p->k;
    uint8_t gin[64], gout[64], buf[192];
    memcpy(gin, m, 32);
    sha3_256(gin + 32, ek, 384 * (size_t)k + 32);
    sha3_512(gout, gin, 64);
    memcpy(K, gout, 32);
    const uint8_t *r = gout + 32, *rho = ek + 384 * k;
    kpoly A[KMAXK][KMAXK], t[KMAXK], y[KMAXK], u, v, e;
    for (int i = 0; i < k; i++) kem_decode12_raw(&t[i], ek + 384 * i);
    for (int i = 0; i < k; i++) for (int j = 0; j < 256; j++) t[i].c[j] = kem_modq(t[i].c[j]);
    if (kem_expand_matrix(A, rho, k)) return -1;
    uint8_t N = 0;
    for (int i = 0; i < k; i++) { prf(buf, p->eta1, r, N++); kem_cbd(&y[i], buf, p->eta1); kem_ntt(&y[i]); }
    for (int i = 0; i < k; i++) {                       /* u_i = NTT^-1(sum_j A[j][i] o y_j) + e1_i */
        memset(&u, 0, sizeof u);
        for (int j = 0; j < k; j++) kem_basemul_acc(&u, &A[j][i], &y[j]);
        kem_invntt(&u);
        prf(buf, p->eta2, r, N++);
        kem_cbd(&e, buf, p->eta2);
        for (int c = 0; c < 256; c++) u.c[c] = kem_modq((uint32_t)u.c[c] + e.c[c]);
        pack_d(ct + 32 * p->du * i, &u, p->du);
    }
    memset(&v, 0, sizeof v);
    for (int j = 0; j < k; j++) kem_basemul_acc(&v, &t[j], &y[j]);
    kem_invntt(&v);
    prf(buf, p->eta2, r, N++);
    kem_cbd(&e, buf, p->eta2);
    for (int c = 0; c < 256; c++) {
        uint32_t mu = ((m[c >> 3] >> (c & 7)) & 1) * 1665u; /* Decompress_1 */
        v.c[c] = kem_modq((uint32_t)v.c[c] + e.c[c] + mu);
    }
    pack_d(ct + 32 * p->du * k, &v, p->dv);
    return 0;
}
