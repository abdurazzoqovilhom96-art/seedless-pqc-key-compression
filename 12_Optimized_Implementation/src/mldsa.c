/* ML-DSA (FIPS 204) key generation, written from FIPS 204 Alg. 6, 14-17, 22, 24, 30-35, 41-42.
 * Rejection loops bounded per FIPS 204 Appendix C, Table 3. */
#include <string.h>
#include "internal.h"
#include "keccak.h"

const mldsa_params MLDSA44 = {"ML-DSA-44", 4, 4, 2};
const mldsa_params MLDSA65 = {"ML-DSA-65", 6, 5, 4};
const mldsa_params MLDSA87 = {"ML-DSA-87", 8, 7, 2};

static int bitlen_u(int x) { int n = 0; while (x) { n++; x >>= 1; } return n; }
size_t mldsa_pk_bytes(const mldsa_params *p) { return 32 + 320 * (size_t)p->k; }
size_t mldsa_sk_bytes(const mldsa_params *p) {
    return 128 + 32 * ((size_t)(p->k + p->l) * bitlen_u(2 * p->eta) + 13 * (size_t)p->k);
}

static int32_t DZ[256];
static int dready = 0;
static int bitrev8(int i) { int r = 0; for (int b = 0; b < 8; b++) r |= ((i >> b) & 1) << (7 - b); return r; }
static void dinit(void) {
    if (dready) return;
    for (int i = 0; i < 256; i++) {
        uint64_t r = 1, x = 1753; int e = bitrev8(i);
        while (e) { if (e & 1) r = r * x % DQ; x = x * x % DQ; e >>= 1; }
        DZ[i] = (int32_t)r;
    }
    dready = 1;
}

int32_t dsa_modq(int64_t x) {
    int64_t r = x % DQ;              /* division by a constant: compiled to multiply-high, no data-dependent branch */
    r += DQ & (r >> 63);
    return (int32_t)r;
}

void dsa_ntt(dpoly *f) {
    dinit();
    int m = 0;
    for (int len = 128; len >= 1; len >>= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t z = DZ[++m];
            for (int j = start; j < start + len; j++) {
                int32_t t = dsa_modq(z * f->c[j + len]);
                f->c[j + len] = dsa_modq((int64_t)f->c[j] - t);
                f->c[j] = dsa_modq((int64_t)f->c[j] + t);
            }
        }
}

void dsa_invntt(dpoly *f) {
    dinit();
    int m = 256;
    for (int len = 1; len < 256; len <<= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t z = DQ - DZ[--m];
            for (int j = start; j < start + len; j++) {
                int32_t t = f->c[j];
                f->c[j] = dsa_modq((int64_t)t + f->c[j + len]);
                f->c[j + len] = dsa_modq(z * dsa_modq((int64_t)t - f->c[j + len]));
            }
        }
    for (int j = 0; j < 256; j++) f->c[j] = dsa_modq((int64_t)f->c[j] * 8347681);
}

void bits_pack(uint8_t *out, const uint32_t *vals, int n, int width) {
    uint64_t acc = 0; int nb = 0, o = 0;
    for (int i = 0; i < n; i++) {
        acc |= (uint64_t)vals[i] << nb;
        nb += width;
        while (nb >= 8) { out[o++] = (uint8_t)acc; acc >>= 8; nb -= 8; }
    }
    if (nb) out[o] = (uint8_t)acc;
}

void bits_unpack(uint32_t *vals, const uint8_t *in, int n, int width) {
    uint64_t acc = 0; int nb = 0, o = 0;
    for (int i = 0; i < n; i++) {
        while (nb < width) { acc |= (uint64_t)in[o++] << nb; nb += 8; }
        vals[i] = (uint32_t)(acc & ((1u << width) - 1));
        acc >>= width;
        nb -= width;
    }
}

static int rej_ntt_poly(dpoly *a, const uint8_t rho[32], uint8_t s, uint8_t r) {
    uint8_t seed[34], buf[894];
    memcpy(seed, rho, 32); seed[32] = s; seed[33] = r;
    shake128(buf, sizeof buf, seed, sizeof seed);
    int n = 0;
    for (int p = 0; p + 2 < 894 && n < 256; p += 3) {
        uint32_t z = buf[p] | ((uint32_t)buf[p + 1] << 8) | ((uint32_t)(buf[p + 2] & 0x7F) << 16);
        if (z < DQ) a->c[n++] = (int32_t)z;
    }
    return n == 256 ? 0 : -1;
}

static int rej_bounded_poly(dpoly *a, const uint8_t rho_p[64], uint16_t idx, int eta) {
    uint8_t seed[66], buf[481];
    memcpy(seed, rho_p, 64); seed[64] = (uint8_t)idx; seed[65] = (uint8_t)(idx >> 8);
    shake256(buf, sizeof buf, seed, sizeof seed);
    int n = 0;
    for (int p = 0; p < 481 && n < 256; p++) {
        int h[2] = {buf[p] & 15, buf[p] >> 4};
        for (int t = 0; t < 2 && n < 256; t++) {
            int b = h[t];
            if (eta == 2 && b < 15) a->c[n++] = dsa_modq(2 - (b % 5));
            else if (eta == 4 && b < 9) a->c[n++] = dsa_modq(4 - b);
        }
    }
    return n == 256 ? 0 : -1;
}

int dsa_expand_a(dpoly A[DMAXK][DMAXL], const uint8_t rho[32], int k, int l) {
    for (int r = 0; r < k; r++)
        for (int s = 0; s < l; s++)
            if (rej_ntt_poly(&A[r][s], rho, (uint8_t)s, (uint8_t)r)) return -1;
    return 0;
}

/* t = NTT^-1(A o NTT(s1)) + s2, Power2Round, pkEncode, tr = H(pk, 64), packed t0. Branch-free in the secret data. */
void dsa_compute_t1_t0_pk_tr(const mldsa_params *p, const uint8_t rho[32], const dpoly *s1, const dpoly *s2,
                             uint8_t *pk, uint8_t tr[64], uint8_t *t0_bytes, int *fail) {
    int k = p->k, l = p->l;
    static dpoly A[DMAXK][DMAXL];
    dpoly s1h[DMAXL], acc;
    uint32_t t1v[256], t0v[256];
    *fail = dsa_expand_a(A, rho, k, l);
    if (*fail) return;
    for (int s = 0; s < l; s++) { s1h[s] = s1[s]; dsa_ntt(&s1h[s]); }
    memcpy(pk, rho, 32);
    for (int r = 0; r < k; r++) {
        memset(&acc, 0, sizeof acc);
        for (int s = 0; s < l; s++)
            for (int j = 0; j < 256; j++) acc.c[j] = dsa_modq((int64_t)acc.c[j] + (int64_t)A[r][s].c[j] * s1h[s].c[j]);
        dsa_invntt(&acc);
        for (int j = 0; j < 256; j++) {
            int32_t t = dsa_modq((int64_t)acc.c[j] + s2[r].c[j]);
            int32_t r0 = t & 8191;
            r0 -= 8192 & (int32_t)((4096 - r0) >> 31);  /* r0 > 4096 -> r0 - 8192 (branch-free) */
            t1v[j] = (uint32_t)((t - r0) >> 13);
            t0v[j] = (uint32_t)(4096 - r0);              /* BitPack(t0, 2^12 - 1, 2^12): store 2^12 - t0 */
        }
        bits_pack(pk + 32 + 320 * r, t1v, 256, 10);
        bits_pack(t0_bytes + 416 * r, t0v, 256, 13);
    }
    shake256(tr, 64, pk, 32 + 320 * (size_t)k);
}

int mldsa_keygen_internal(const mldsa_params *p, const uint8_t xi[32], uint8_t *pk, uint8_t *sk) {
    int k = p->k, l = p->l, eta = p->eta, w = bitlen_u(2 * eta);
    uint8_t in[34], h[128];
    memcpy(in, xi, 32); in[32] = (uint8_t)k; in[33] = (uint8_t)l;
    shake256(h, 128, in, 34);
    dpoly s1[DMAXL], s2[DMAXK];
    for (int r = 0; r < l; r++) if (rej_bounded_poly(&s1[r], h + 32, (uint16_t)r, eta)) return -1;
    for (int r = 0; r < k; r++) if (rej_bounded_poly(&s2[r], h + 32, (uint16_t)(r + l), eta)) return -1;
    uint8_t tr[64];
    int fail;
    uint8_t *t0b = sk + 128 + 32 * (size_t)(k + l) * w;
    dsa_compute_t1_t0_pk_tr(p, h, s1, s2, pk, tr, t0b, &fail);
    if (fail) return -1;
    memcpy(sk, h, 32);
    memcpy(sk + 32, h + 96, 32);
    memcpy(sk + 64, tr, 64);
    uint32_t v[256];
    for (int r = 0; r < l + k; r++) {
        const dpoly *s = r < l ? &s1[r] : &s2[r - l];
        for (int j = 0; j < 256; j++) v[j] = (uint32_t)dsa_modq((int64_t)eta - s->c[j]);
        bits_pack(sk + 128 + 32 * w * r, v, 256, w);
    }
    return 0;
}
