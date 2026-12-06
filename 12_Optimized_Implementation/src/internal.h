/* Internal arithmetic shared by the ML-KEM / ML-DSA code and the codecs. */
#ifndef RRC_INTERNAL_H
#define RRC_INTERNAL_H
#include <stdint.h>
#include "rrc.h"

#define KQ 3329
#define DQ 8380417
#define KMAXK 4
#define DMAXK 8
#define DMAXL 7

typedef struct { uint16_t c[256]; } kpoly;   /* ML-KEM polynomial, coefficients canonical in [0, q) */
typedef struct { int32_t c[256]; } dpoly;    /* ML-DSA polynomial, coefficients canonical in [0, q) */

/* ---- ML-KEM ---- */
uint16_t kem_modq(uint32_t x);              /* x < 2^31 -> x mod q, branch-free */
void kem_ntt(kpoly *f);
void kem_invntt(kpoly *f);
void kem_basemul_acc(kpoly *acc, const kpoly *a, const kpoly *b); /* acc += a o b */
int  kem_expand_matrix(kpoly A[KMAXK][KMAXK], const uint8_t rho[32], int k); /* 0 ok, -1 sampling bound reached */
void kem_encode12(uint8_t *out, const kpoly *f);
void kem_decode12_raw(kpoly *f, const uint8_t *in);  /* no reduction mod q */
void kem_cbd(kpoly *f, const uint8_t *buf, int eta);

/* ---- ML-DSA ---- */
int32_t dsa_modq(int64_t x);                /* any |x| < 2^62 -> canonical, branch-free */
void dsa_ntt(dpoly *f);
void dsa_invntt(dpoly *f);
int  dsa_expand_a(dpoly A[DMAXK][DMAXL], const uint8_t rho[32], int k, int l);
void dsa_compute_t1_t0_pk_tr(const mldsa_params *p, const uint8_t rho[32], const dpoly *s1, const dpoly *s2,
                             uint8_t *pk, uint8_t tr[64], uint8_t *t0_bytes, int *fail);
void bits_pack(uint8_t *out, const uint32_t *vals, int n, int width);
void bits_unpack(uint32_t *vals, const uint8_t *in, int n, int width);

/* ---- constant-time helpers ---- */
static inline uint32_t ct_is_nonzero_u32(uint32_t x) { return (x | (0u - x)) >> 31; }
static inline uint32_t ct_lt_u32(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a - b) >> 63); } /* a < b */
static inline uint64_t ct_lt_u64(uint64_t x, uint64_t y) {                                               /* x < y */
    uint64_t z = x - y; /* BearSSL-style GT(y, x) */
    return (z ^ ((y ^ x) & (y ^ z))) >> 63;
}
static inline uint32_t ct_memneq(const uint8_t *a, const uint8_t *b, int n) {
    uint8_t d = 0;
    for (int i = 0; i < n; i++) d |= a[i] ^ b[i];
    return ct_is_nonzero_u32(d);
}
#endif
