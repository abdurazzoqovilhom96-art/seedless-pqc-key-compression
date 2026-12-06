/* B4 (type-class layered one-to-one code), shared mixed-radix code and R-PAD (padded exact-model rANS). See b4.h. */
#include "b4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keccak.h"

/* ---------------- combinatorics ---------------- */
void digits_class(const uint8_t *digits, int n, int *b, int *c) {
    int bb = 0, cc = 0;
    for (int i = 0; i < n; i++) { bb += (digits[i] == 1) | (digits[i] == 3); cc += digits[i] == 2; }
    *b = bb; *c = cc;
}

/* r = n!/(k0! k1! (n-k0-k1)!) computed as C(n,k0) * C(n-k0,k1) with exact small-step divisions */
static void multinomial3(bn *r, int n, int k0, int k1) {
    bn_from_u64(r, 1);
    for (int i = 0; i < k0; i++) { bn_mul_u64(r, r, (uint64_t)(n - i)); bn_divexact_u32(r, r, (uint32_t)(i + 1)); }
    for (int i = 0; i < k1; i++) { bn_mul_u64(r, r, (uint64_t)(n - k0 - i)); bn_divexact_u32(r, r, (uint32_t)(i + 1)); }
}
/* |T(b,c)| = N!/(a! b! c!) 2^(a+b) */
static void class_count(bn *r, int N, int b, int c) {
    multinomial3(r, N, b, c);
    bn_shl(r, r, N - b - c + b);
}

static void rank_in_class(bn *rank, const uint8_t *digits, int N, int a, int b, int c) {
    int cnt[3] = {c, b, a}, n = N;
    bn M, t, r;
    multinomial3(&M, N, c, b);   /* N!/(c! b! a!) */
    bn_zero(&r);
    for (int i = 0; i < N; i++) {
        int d = digits[i], mag = d == 2 ? 0 : ((d == 1 || d == 3) ? 1 : 2);
        for (int s = 0; s < mag; s++)
            if (cnt[s]) { bn_mul_u64(&t, &M, (uint64_t)cnt[s]); bn_divexact_u32(&t, &t, (uint32_t)n); bn_add(&r, &r, &t); }
        bn_mul_u64(&M, &M, (uint64_t)cnt[mag]);
        bn_divexact_u32(&M, &M, (uint32_t)n);
        cnt[mag]--;
        n--;
    }
    bn_shl(rank, &r, a + b);
    /* sign bits: bit k = 1 iff the k-th non-zero coefficient is negative (x = 2 - d < 0 <=> d > 2) */
    int k = 0;
    for (int i = 0; i < N; i++) {
        int d = digits[i];
        if (d != 2) {
            if (d > 2) { int w = k / 64; if (w >= rank->n) { for (int z = rank->n; z <= w; z++) rank->v[z] = 0; rank->n = w + 1; } rank->v[w] |= (uint64_t)1 << (k % 64); }
            k++;
        }
    }
}

static int unrank_in_class(const bn *rank, uint8_t *digits, int N, int a, int b, int c) {
    int cnt[3] = {c, b, a}, n = N;
    bn r, M, t, signs;
    bn_low_bits(&signs, rank, a + b);
    bn_shr(&r, rank, a + b);
    multinomial3(&M, N, c, b);
    if (bn_cmp(&r, &M) >= 0) return -1;
    uint8_t mags[4096];
    for (int i = 0; i < N; i++) {
        int chosen = -1;
        for (int s = 0; s < 3; s++) {
            if (!cnt[s]) continue;
            bn_mul_u64(&t, &M, (uint64_t)cnt[s]);
            bn_divexact_u32(&t, &t, (uint32_t)n);
            if (bn_cmp(&r, &t) < 0) { chosen = s; M = t; break; }
            bn_sub(&r, &r, &t);
        }
        if (chosen < 0) return -1;
        mags[i] = (uint8_t)chosen;
        cnt[chosen]--;
        n--;
    }
    int k = 0;
    for (int i = 0; i < N; i++) {
        if (mags[i] == 0) { digits[i] = 2; continue; }
        int neg = (int)bn_get_bit(&signs, k++);
        int x = neg ? -mags[i] : mags[i];
        digits[i] = (uint8_t)(2 - x);
    }
    return 0;
}

/* ---------------- table ---------------- */
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

int b4_load(b4_table *t, const char *path) {
    memset(t, 0, sizeof *t);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return -1; }
    fclose(f);
    if (sz < 56 || memcmp(buf, "RRCB4T01", 8)) { free(buf); return -1; }
    uint8_t h[32];
    sha3_256(h, buf, (size_t)sz - 32);
    if (memcmp(h, buf + sz - 32, 32)) { free(buf); return -1; }
    const uint8_t *p = buf + 8;
    t->N = (int)rd32(p); t->m = (int)rd32(p + 4); t->W = (int)rd32(p + 8); t->R = (int)rd32(p + 12);
    p += 16;
    if (t->N < 1 || t->N > 4096 || t->m < 1 || t->m > B4_MAX_LAYERS || t->W < 1 || t->W > BN_LIMBS * 8) { free(buf); t->m = 0; return -1; }
    /* exact expected size: header 24 + per layer (4 + W + (N + 1)(8 + W)) + 32-byte trailer */
    long expect = 24 + (long)t->m * (4 + t->W + (long)(t->N + 1) * (8 + t->W)) + 32;
    if (sz != expect) { free(buf); t->m = 0; return -1; }
    t->table_bytes = 0;
    for (int j = 0; j < t->m; j++) {
        t->L[j] = (int)rd32(p); p += 4;
        bn_from_bytes_le(&t->size[j], p, (size_t)t->W); p += t->W;
        t->lo[j] = malloc(sizeof(int) * (size_t)(t->N + 1));
        t->hi[j] = malloc(sizeof(int) * (size_t)(t->N + 1));
        t->prefix[j] = malloc(sizeof(bn) * (size_t)(t->N + 1));
        t->table_bytes += (sizeof(int) * 2 + sizeof(bn)) * (size_t)(t->N + 1);
        for (int b = 0; b <= t->N; b++) {
            t->lo[j][b] = (int)rd32(p); t->hi[j][b] = (int)rd32(p + 4); p += 8;
            bn_from_bytes_le(&t->prefix[j][b], p, (size_t)t->W); p += t->W;
        }
    }
    int ok = (p == buf + sz - 32);
    free(buf);
    if (!ok) { b4_free(t); t->m = 0; return -1; }
    return 0;
}

void b4_free(b4_table *t) {
    for (int j = 0; j < t->m; j++) { free(t->lo[j]); free(t->hi[j]); free(t->prefix[j]); }
}

/* ---------------- shared mixed-radix code ---------------- */
#define P27 7450580596923828125ULL /* 5^27 < 2^63 */
size_t radix5_body_bytes(int n) {
    bn v; bn_from_u64(&v, 1);
    int k = n;
    while (k >= 27) { bn_mul_u64(&v, &v, P27); k -= 27; }
    while (k-- > 0) bn_mul_u64(&v, &v, 5);
    bn one; bn_from_u64(&one, 1);
    bn_sub(&v, &v, &one);
    return (size_t)((bn_bitlen(&v) + 7) / 8);
}
size_t radix5_pack(const uint8_t *digits, int n, uint8_t *body) {
    int K = (n + 26) / 27;
    bn v; bn_zero(&v);
    for (int k = K - 1; k >= 0; k--) {
        int s = (k == K - 1) ? n - 27 * k : 27;
        uint64_t u = 0;
        for (int i = s - 1; i >= 0; i--) u = u * 5 + digits[27 * k + i];
        bn_mul_u64_add(&v, &v, P27, u);
    }
    size_t R = radix5_body_bytes(n);
    bn_to_bytes_le(&v, body, R);
    return R;
}
int radix5_unpack(const uint8_t *body, size_t len, int n, uint8_t *digits) {
    if (len != radix5_body_bytes(n)) return -1;
    bn v, lim;
    bn_from_bytes_le(&v, body, len);
    bn_from_u64(&lim, 1);
    int k = n;
    while (k >= 27) { bn_mul_u64(&lim, &lim, P27); k -= 27; }
    while (k-- > 0) bn_mul_u64(&lim, &lim, 5);
    if (bn_cmp(&v, &lim) >= 0) return -1;      /* also implies zero padding bits */
    int K = (n + 26) / 27;
    for (int c = 0; c < K; c++) {
        uint64_t u = bn_divmod_u64(&v, &v, P27);
        int s = (c == K - 1) ? n - 27 * c : 27;
        for (int i = 0; i < s; i++) { digits[27 * c + i] = (uint8_t)(u % 5); u /= 5; }
    }
    return 0;
}

/* ---------------- B4 ---------------- */
static int layer_of(const b4_table *t, int b, int c) {
    for (int j = 0; j < t->m; j++) if (t->lo[j][b] <= c && c <= t->hi[j][b]) return j;
    return -1;
}

size_t b4_encode(const b4_table *t, const uint8_t *digits, uint8_t *body, int *cls) {
    int N = t->N, b, c;
    digits_class(digits, N, &b, &c);
    int a = N - b - c, j = layer_of(t, b, c);
    if (j < 0) { *cls = t->m; return radix5_pack(digits, N, body); }
    bn r, cnt, ric;
    r = t->prefix[j][b];
    class_count(&cnt, N, b, t->lo[j][b]);
    for (int cc = t->lo[j][b]; cc < c; cc++) {
        bn_add(&r, &r, &cnt);
        bn_mul_u64(&cnt, &cnt, (uint64_t)(N - b - cc));
        bn_divexact_u32(&cnt, &cnt, (uint32_t)(2 * (cc + 1)));
    }
    rank_in_class(&ric, digits, N, a, b, c);
    bn_add(&r, &r, &ric);
    *cls = j;
    bn_to_bytes_le(&r, body, (size_t)t->L[j]);
    return (size_t)t->L[j];
}

int b4_decode(const b4_table *t, int cls, const uint8_t *body, size_t len, uint8_t *digits, int strict) {
    int N = t->N;
    if (cls == t->m) {
        if (radix5_unpack(body, len, N, digits)) return -1;
        if (strict) { int b, c; digits_class(digits, N, &b, &c); if (layer_of(t, b, c) >= 0) return -1; }
        return 0;
    }
    if (cls < 0 || cls > t->m || len != (size_t)t->L[cls]) return -1;
    bn r, rem, cnt;
    bn_from_bytes_le(&r, body, len);
    if (bn_cmp(&r, &t->size[cls]) >= 0) return -1;
    int lo = 0, hi = N;                       /* largest b with prefix[b] <= r */
    while (lo < hi) { int mid = (lo + hi + 1) / 2; if (bn_cmp(&t->prefix[cls][mid], &r) <= 0) lo = mid; else hi = mid - 1; }
    int b = lo, c = t->lo[cls][b];
    if (c > t->hi[cls][b]) return -1;
    bn_sub(&rem, &r, &t->prefix[cls][b]);
    class_count(&cnt, N, b, c);
    while (bn_cmp(&rem, &cnt) >= 0) {
        bn_sub(&rem, &rem, &cnt);
        bn_mul_u64(&cnt, &cnt, (uint64_t)(N - b - c));
        bn_divexact_u32(&cnt, &cnt, (uint32_t)(2 * (c + 1)));
        c++;
        if (c > t->hi[cls][b]) return -1;
    }
    return unrank_in_class(&rem, digits, N, N - b - c, b, c);
}

/* ---------------- R-PAD ---------------- */
static const uint32_t FREQ[5] = {1, 4, 6, 4, 1}, CUM[5] = {0, 1, 5, 11, 15};
static const uint8_t SLOT[16] = {0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4};
#define RANS_LOW (1u << 23)

size_t rans_stream(const uint8_t *digits, int n, uint8_t *out) {
    uint8_t tmp[4096];
    int e = 0;
    uint32_t x = RANS_LOW;
    for (int i = n - 1; i >= 0; i--) {
        uint32_t f = FREQ[digits[i]], xmax = ((RANS_LOW >> 4) << 8) * f;
        while (x >= xmax) { tmp[e++] = (uint8_t)x; x >>= 8; }
        x = ((x / f) << 4) + (x % f) + CUM[digits[i]];
    }
    out[0] = (uint8_t)x; out[1] = (uint8_t)(x >> 8); out[2] = (uint8_t)(x >> 16); out[3] = (uint8_t)(x >> 24);
    for (int i = 0; i < e; i++) out[4 + i] = tmp[e - 1 - i];
    return (size_t)(4 + e);
}

static long rans_decode(const uint8_t *in, size_t len, int n, uint8_t *digits) {
    if (len < 4) return -1;
    uint32_t x = rd32(in);
    if (x < RANS_LOW) return -1;
    size_t pos = 4;
    for (int i = 0; i < n; i++) {
        uint8_t s = SLOT[x & 15];
        digits[i] = s;
        x = FREQ[s] * (x >> 4) + (x & 15) - CUM[s];
        while (x < RANS_LOW) { if (pos >= len) return -1; x = (x << 8) | in[pos++]; }
    }
    return x == RANS_LOW ? (long)pos : -1;
}

size_t rpad_encode(const rpad_cfg *c, const uint8_t *digits, uint8_t *body, int *cls) {
    uint8_t s[4200];
    size_t L = rans_stream(digits, c->N, s);
    for (int j = 0; j < c->m; j++)
        if (L <= (size_t)c->L[j]) { memcpy(body, s, L); memset(body + L, 0, (size_t)c->L[j] - L); *cls = j; return (size_t)c->L[j]; }
    *cls = c->m;
    return radix5_pack(digits, c->N, body);
}

int rpad_decode(const rpad_cfg *c, int cls, const uint8_t *body, size_t len, uint8_t *digits, int strict) {
    if (cls == c->m) {
        if (radix5_unpack(body, len, c->N, digits)) return -1;
        if (strict) { uint8_t s[4200]; if (rans_stream(digits, c->N, s) <= (size_t)c->L[c->m - 1]) return -1; }
        return 0;
    }
    if (cls < 0 || cls > c->m || len != (size_t)c->L[cls]) return -1;
    long used = rans_decode(body, len, c->N, digits);
    if (used < 0) return -1;
    for (size_t i = (size_t)used; i < len; i++) if (body[i]) return -1;
    if (cls > 0 && used <= c->L[cls - 1]) return -1;
    uint8_t s[4200];
    size_t L = rans_stream(digits, c->N, s);
    if (L != (size_t)used || memcmp(s, body, L)) return -1;
    return 0;
}
