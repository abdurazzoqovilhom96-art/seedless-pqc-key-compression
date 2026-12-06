/* Minimal big-integer arithmetic (see bignum.h). Exact division uses the 2-adic (Hensel) method of GMP's mpn_divexact_1. */
#include "bignum.h"
#include <string.h>

typedef unsigned __int128 u128;

static void norm(bn *r) { while (r->n > 0 && r->v[r->n - 1] == 0) r->n--; }
void bn_zero(bn *r) { r->n = 0; }
void bn_from_u64(bn *r, uint64_t x) { r->v[0] = x; r->n = x ? 1 : 0; }

int bn_cmp(const bn *a, const bn *b) {
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    for (int i = a->n - 1; i >= 0; i--)
        if (a->v[i] != b->v[i]) return a->v[i] < b->v[i] ? -1 : 1;
    return 0;
}

void bn_add(bn *r, const bn *a, const bn *b) {
    int n = a->n > b->n ? a->n : b->n;
    uint64_t carry = 0;
    for (int i = 0; i < n; i++) {
        uint64_t x = i < a->n ? a->v[i] : 0, y = i < b->n ? b->v[i] : 0;
        u128 s = (u128)x + y + carry;
        r->v[i] = (uint64_t)s;
        carry = (uint64_t)(s >> 64);
    }
    r->n = n;
    if (carry && n < BN_LIMBS) r->v[r->n++] = carry;
}

void bn_sub(bn *r, const bn *a, const bn *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < a->n; i++) {
        uint64_t x = a->v[i], y = i < b->n ? b->v[i] : 0;
        uint64_t d = x - y - borrow;
        borrow = (x < y) || (x == y && borrow) || (x - y < borrow);
        r->v[i] = d;
    }
    r->n = a->n;
    norm(r);
}

void bn_mul_u64_add(bn *r, const bn *a, uint64_t m, uint64_t add) {
    uint64_t carry = add;
    int n = a->n;
    for (int i = 0; i < n; i++) {
        u128 p = (u128)a->v[i] * m + carry;
        r->v[i] = (uint64_t)p;
        carry = (uint64_t)(p >> 64);
    }
    r->n = n;
    if (carry && n < BN_LIMBS) r->v[r->n++] = carry;
    norm(r);
}
void bn_mul_u64(bn *r, const bn *a, uint64_t m) { bn_mul_u64_add(r, a, m, 0); }

static uint64_t inv64(uint64_t d) { /* d odd: inverse modulo 2^64 by Newton iteration */
    uint64_t x = d;
    for (int i = 0; i < 6; i++) x *= 2 - d * x;
    return x;
}

void bn_divexact_u32(bn *r, const bn *a, uint32_t d) {
    int tz = __builtin_ctz(d);
    bn t;
    if (tz) { bn_shr(&t, a, tz); a = &t; }
    uint64_t o = d >> tz, inv = inv64(o), c = 0;
    int n = a->n;
    for (int i = 0; i < n; i++) {
        uint64_t s = a->v[i];
        uint64_t b = s < c;
        s -= c;
        uint64_t q = s * inv;
        r->v[i] = q;
        c = (uint64_t)(((u128)q * o) >> 64) + b;
    }
    r->n = n;
    norm(r);
}

uint64_t bn_divmod_u64(bn *r, const bn *a, uint64_t d) {
    u128 rem = 0;
    int n = a->n;
    for (int i = n - 1; i >= 0; i--) {
        u128 cur = (rem << 64) | a->v[i];
        r->v[i] = (uint64_t)(cur / d);
        rem = cur % d;
    }
    r->n = n;
    norm(r);
    return (uint64_t)rem;
}

void bn_shl(bn *r, const bn *a, int bits) {
    int w = bits / 64, s = bits % 64, n = a->n;
    bn t;
    memset(t.v, 0, sizeof(uint64_t) * (size_t)(n + w + 1 <= BN_LIMBS ? n + w + 1 : BN_LIMBS));
    for (int i = n - 1; i >= 0; i--) {
        if (i + w + 1 < BN_LIMBS && s) t.v[i + w + 1] |= a->v[i] >> (64 - s);
        if (i + w < BN_LIMBS) t.v[i + w] |= a->v[i] << s;
    }
    t.n = n + w + 1 <= BN_LIMBS ? n + w + 1 : BN_LIMBS;
    norm(&t);
    *r = t;
}

void bn_shr(bn *r, const bn *a, int bits) {
    int w = bits / 64, s = bits % 64, n = a->n;
    bn t;
    t.n = n - w > 0 ? n - w : 0;
    for (int i = 0; i < t.n; i++) {
        uint64_t lo = a->v[i + w] >> s;
        uint64_t hi = (s && i + w + 1 < n) ? a->v[i + w + 1] << (64 - s) : 0;
        t.v[i] = lo | hi;
    }
    norm(&t);
    *r = t;
}

void bn_low_bits(bn *r, const bn *a, int bits) {
    int w = bits / 64, s = bits % 64;
    bn t = *a;
    if (w < t.n) {
        t.n = w + (s ? 1 : 0);
        if (s) t.v[w] &= (((uint64_t)1) << s) - 1;
    }
    norm(&t);
    *r = t;
}

int bn_bitlen(const bn *a) { return a->n ? 64 * (a->n - 1) + (64 - __builtin_clzll(a->v[a->n - 1])) : 0; }
uint64_t bn_get_bit(const bn *a, int i) { return (i / 64 < a->n) ? (a->v[i / 64] >> (i % 64)) & 1 : 0; }

int bn_from_bytes_le(bn *r, const uint8_t *buf, size_t len) {
    if ((len + 7) / 8 > BN_LIMBS) return -1;
    memset(r->v, 0, sizeof r->v);
    for (size_t i = 0; i < len; i++) r->v[i / 8] |= (uint64_t)buf[i] << (8 * (i % 8));
    r->n = (int)((len + 7) / 8);
    norm(r);
    return 0;
}

int bn_to_bytes_le(const bn *a, uint8_t *buf, size_t len) {
    if (bn_bitlen(a) > 8 * (int)len) return -1;
    for (size_t i = 0; i < len; i++) buf[i] = (i / 8 < (size_t)a->n) ? (uint8_t)(a->v[i / 8] >> (8 * (i % 8))) : 0;
    return 0;
}
