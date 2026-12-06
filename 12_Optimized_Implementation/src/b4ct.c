/* Constant-time B4 encoder / decoder (T2). Bit-exact with b4.c. See b4ct.h for the threat model. */
#include "b4ct.h"
#include <stdlib.h>
#include <string.h>

typedef uint64_t u64;
typedef unsigned __int128 u128;
#define P13 1220703125ULL /* 5^13 < 2^31 */

/* ---- constant-time scalar helpers (operands are small: |x| < 2^62) ---- */
static inline u64 msk(u64 bit) { return (u64)0 - (bit & 1); }
static inline u64 lt_i(int64_t x, int64_t y) { return (u64)(x - y) >> 63; }                 /* 1 iff x < y */
static inline u64 eq_i(int64_t x, int64_t y) { u64 d = (u64)(x ^ y); return 1 ^ ((d | ((u64)0 - d)) >> 63); }
static inline u64 sel_u(u64 m, u64 a, u64 b) { return (a & m) | (b & ~m); }

/* floor(cur / 5^13) and cur mod 5^13 for cur < 2^63, without a DIV instruction at any optimisation level (hardening 2026-12-06:
 * gcc -Os compiled the former "cur / P13" into DIV on secret data). M = floor(2^64 / 5^13); the estimate mulhi(cur, M) is q or q - 1
 * because cur (2^64/d - M) / 2^64 < cur / 2^64 < 1/2; one masked correction step fixes it. */
#define P13_RECIP 15111572745ULL
static inline u64 ct_divmod_p13(u64 cur, u64 *rem) {
    u64 q = (u64)(((u128)cur * P13_RECIP) >> 64);
    u64 r = cur - q * P13;                               /* r < 2 * 5^13 < 2^32 */
    u64 ge = ((r - P13) >> 63) ^ 1;                      /* 1 iff r >= 5^13 */
    *rem = r - (P13 & msk(ge));
    return q + ge;
}

/* ---- fixed-width big integers (n limbs, little endian) ---- */
static void v_zero(u64 *r, int n) { for (int i = 0; i < n; i++) r[i] = 0; }
static void v_sel(u64 *r, u64 m, const u64 *a, const u64 *b, int n) { for (int i = 0; i < n; i++) r[i] = (a[i] & m) | (b[i] & ~m); }
static void v_add_m(u64 *r, const u64 *a, const u64 *b, u64 m, int n) {     /* r = a + (b & m) */
    u64 c = 0;
    for (int i = 0; i < n; i++) { u128 s = (u128)a[i] + (b[i] & m) + c; r[i] = (u64)s; c = (u64)(s >> 64); }
}
static u64 v_sub_m(u64 *r, const u64 *a, const u64 *b, u64 m, int n) {     /* r = a - (b & m), returns borrow */
    u64 br = 0;
    for (int i = 0; i < n; i++) {
        u64 ai = a[i], bi = b[i] & m, d = ai - bi, b1 = ai < bi, d2 = d - br, b2 = d < br;
        r[i] = d2; br = b1 | b2;
    }
    return br;
}
static u64 v_lt(const u64 *a, const u64 *b, int n) {                        /* 1 iff a < b */
    u64 br = 0;
    for (int i = 0; i < n; i++) { u64 ai = a[i], bi = b[i], d = ai - bi, b1 = ai < bi, b2 = d < br; br = b1 | b2; }
    return br;
}
static void v_mul_small(u64 *r, const u64 *a, u64 m, u64 add, int n) {     /* r = a * m + add (m may be secret) */
    u64 c = add;
    for (int i = 0; i < n; i++) { u128 p = (u128)a[i] * m + c; r[i] = (u64)p; c = (u64)(p >> 64); }
}
static void v_shr_pub(u64 *r, const u64 *a, int s, int n) {                /* public shift amount */
    int L = s >> 6, b = s & 63;
    for (int i = 0; i < n; i++) {
        u64 lo = (i + L < n) ? a[i + L] : 0, hi = (i + L + 1 < n) ? a[i + L + 1] : 0;
        r[i] = b ? (lo >> b) | (hi << (64 - b)) : lo;
    }
}
static void v_shl_pub(u64 *r, const u64 *a, int s, int n) {
    int L = s >> 6, b = s & 63;
    for (int i = n - 1; i >= 0; i--) {
        u64 hi = (i - L >= 0) ? a[i - L] : 0, lo = (i - L - 1 >= 0) ? a[i - L - 1] : 0;
        r[i] = b ? (hi << b) | (lo >> (64 - b)) : hi;
    }
}
/* secret shift amount s in [0, 8191]: fixed barrel shifter (13 stages, every stage always computed) */
static void v_shift_var(u64 *r, const u64 *a, u64 s, int left, int n) {
    u64 x[B4CT_MAXL], t[B4CT_MAXL];
    memcpy(x, a, 8 * (size_t)n);
    for (int k = 0; k < 13; k++) {
        if (left) v_shl_pub(t, x, 1 << k, n); else v_shr_pub(t, x, 1 << k, n);
        v_sel(x, msk(s >> k), t, x, n);
    }
    memcpy(r, x, 8 * (size_t)n);
}
/* exact division by a PUBLIC d >= 1 (requires d | a): shift out the power of two, then 2-adic inverse of the odd part */
static void v_divexact_pub(u64 *r, const u64 *a, u64 d, int n) {
    int t = __builtin_ctzll(d);
    u64 u = d >> t;
    u64 x[B4CT_MAXL];
    v_shr_pub(x, a, t, n);
    if (u != 1) {
        u64 inv = u;                                  /* Newton iteration: inv = u^-1 mod 2^64 */
        for (int i = 0; i < 6; i++) inv *= 2 - u * inv;
        u64 br = 0;
        for (int i = 0; i < n; i++) {
            u64 s = x[i], c = s < br;
            s -= br;
            u64 q = s * inv;
            x[i] = q;
            br = (u64)(((u128)q * u) >> 64) + c;
        }
    }
    memcpy(r, x, 8 * (size_t)n);
}
static void v_from_bytes(u64 *r, const uint8_t *b, size_t len, int n) {
    v_zero(r, n);
    for (size_t i = 0; i < len; i++) r[i >> 3] |= (u64)b[i] << (8 * (i & 7));
}
static void v_to_bytes(const u64 *a, uint8_t *b, size_t len) {
    for (size_t i = 0; i < len; i++) b[i] = (uint8_t)(a[i >> 3] >> (8 * (i & 7)));
}

/* ---- init ---- */
static void from_bn(u64 *r, const bn *x, int n) { for (int i = 0; i < n; i++) r[i] = i < x->n ? x->v[i] : 0; }

int b4ct_init(b4ct *c, const b4_table *t) {
    memset(c, 0, sizeof *c);
    c->t = t; c->N = t->N; c->m = t->m; c->R = t->R;
    c->NL = ((8 * t->R + 63) >> 6) + 1;                 /* public; shift instead of division so the object has no DIV at any -O level */
    if (c->NL > B4CT_MAXL || c->NL > BN_LIMBS) return -1;
    for (int j = 0; j < t->m; j++) {
        c->prefix[j] = malloc(8 * (size_t)c->NL * (size_t)(t->N + 1));
        if (!c->prefix[j]) return -1;
        for (int b = 0; b <= t->N; b++) from_bn(c->prefix[j] + (size_t)b * c->NL, &t->prefix[j][b], c->NL);
        from_bn(c->size[j], &t->size[j], c->NL);
    }
    v_zero(c->pow5N, c->NL);
    c->pow5N[0] = 1;
    for (int i = 0; i < t->N; i++) v_mul_small(c->pow5N, c->pow5N, 5, 0, c->NL);
    return 0;
}
void b4ct_free(b4ct *c) { for (int j = 0; j < c->m; j++) free(c->prefix[j]); }

/* digit classes: x = 2 - d; |x| = 1 <=> d in {1,3}; x = 0 <=> d = 2; |x| = 2 <=> d in {0,4} */
static void ct_counts(const uint8_t *dg, int N, u64 *b, u64 *c) {
    u64 bb = 0, cc = 0;
    for (int i = 0; i < N; i++) { int64_t d = dg[i]; bb += eq_i(d, 1) | eq_i(d, 3); cc += eq_i(d, 2); }
    *b = bb; *c = cc;
}
/* lo/hi of layer j at secret row b, by full scan */
static void ct_row(const b4ct *c, int j, u64 b, int64_t *lo, int64_t *hi) {
    u64 l = 0, h = 0;
    for (int bb = 0; bb <= c->N; bb++) {
        u64 e = msk(eq_i(bb, (int64_t)b));
        l = sel_u(e, (u64)(int64_t)c->t->lo[j][bb], l);
        h = sel_u(e, (u64)(int64_t)c->t->hi[j][bb], h);
    }
    *lo = (int64_t)l; *hi = (int64_t)h;
}
/* T = |T(b, 0)| = C(N, b) * 2^N for secret b */
static void ct_row_start(const b4ct *c, u64 b, u64 *T) {
    int N = c->N, n = c->NL;
    u64 C[B4CT_MAXL], S[B4CT_MAXL];
    v_zero(C, n); C[0] = 1; v_zero(S, n);
    for (int k = 0; k <= N; k++) {
        v_sel(S, msk(eq_i(k, (int64_t)b)), C, S, n);
        if (k < N) { v_mul_small(C, C, (u64)(N - k), 0, n); v_divexact_pub(C, C, (u64)(k + 1), n); }
    }
    v_shl_pub(T, S, N, n);
}
/* T(b, k+1) = T(b, k) * (N - b - k) / (2 (k + 1)); factor clamped at 0 beyond the row */
static void ct_row_step(const b4ct *c, u64 *T, u64 b, int k) {
    int64_t f = (int64_t)c->N - (int64_t)b - k;
    u64 fm = (u64)f & msk(1 ^ lt_i(f, 0));
    v_mul_small(T, T, fm, 0, c->NL);
    v_divexact_pub(T, T, (u64)(2 * (k + 1)), c->NL);
}
static u64 ct_in_any_layer(const b4ct *c, u64 b, u64 cc) {
    u64 any = 0;
    for (int j = 0; j < c->m; j++) {
        int64_t lo, hi;
        ct_row(c, j, b, &lo, &hi);
        any |= (1 ^ lt_i((int64_t)cc, lo)) & (1 ^ lt_i(hi, (int64_t)cc));
    }
    return any;
}

/* ---- encode ---- */
size_t b4ct_encode(const b4ct *c, const uint8_t *dg, uint8_t *body, int *cls) {
    int N = c->N, n = c->NL, m = c->m;
    u64 b, cc;
    ct_counts(dg, N, &b, &cc);
    u64 a = (u64)N - b - cc;
    u64 P[B4CT_MAXL], Pj[B4CT_MAXL], found = 0, jsel = (u64)m;
    int64_t losel = 0;
    v_zero(P, n);
    for (int j = 0; j < m; j++) {
        u64 l = 0, h = 0;
        v_zero(Pj, n);
        for (int bb = 0; bb <= N; bb++) {
            u64 e = msk(eq_i(bb, (int64_t)b));
            l = sel_u(e, (u64)(int64_t)c->t->lo[j][bb], l);
            h = sel_u(e, (u64)(int64_t)c->t->hi[j][bb], h);
            v_sel(Pj, e, c->prefix[j] + (size_t)bb * n, Pj, n);
        }
        u64 in = (1 ^ lt_i((int64_t)cc, (int64_t)l)) & (1 ^ lt_i((int64_t)h, (int64_t)cc));
        u64 take = in & (1 ^ found);
        jsel = sel_u(msk(take), (u64)j, jsel);
        losel = (int64_t)sel_u(msk(take), l, (u64)losel);
        v_sel(P, msk(take), Pj, P, n);
        found |= take;
    }
    int j = (int)jsel;   /* declassified: the class is revealed by the record length by design */
    *cls = j;
    if (j == m) {
        u64 v[B4CT_MAXL];
        v_zero(v, n);
        for (int i = N - 1; i >= 0; i--) v_mul_small(v, v, 5, dg[i], n);
        v_to_bytes(v, body, (size_t)c->R);
        return (size_t)c->R;
    }
    u64 T[B4CT_MAXL], Tc[B4CT_MAXL], rin[B4CT_MAXL], M[B4CT_MAXL];
    ct_row_start(c, b, T);
    v_zero(rin, n); v_zero(Tc, n);
    for (int k = 0; k <= N; k++) {
        u64 add = (1 ^ lt_i(k, losel)) & lt_i(k, (int64_t)cc);
        v_add_m(rin, rin, T, msk(add), n);
        v_sel(Tc, msk(eq_i(k, (int64_t)cc)), T, Tc, n);
        if (k < N) ct_row_step(c, T, b, k);
    }
    u64 s = a + b;
    v_shift_var(M, Tc, s, 0, n);                       /* multinomial N!/(a! b! c!) */
    u64 r[B4CT_MAXL], t0[B4CT_MAXL], t1[B4CT_MAXL], t2[B4CT_MAXL];
    v_zero(r, n);
    u64 cnt0 = cc, cnt1 = b;                           /* count of |x| = 2 is implicit: t2 = M - t0 - t1 */
    for (int i = 0; i < N; i++) {
        u64 nn = (u64)(N - i);
        int64_t d = dg[i];
        u64 g0 = eq_i(d, 2), g1 = eq_i(d, 1) | eq_i(d, 3), g2 = eq_i(d, 0) | eq_i(d, 4);
        v_mul_small(t0, M, cnt0, 0, n); v_divexact_pub(t0, t0, nn, n);
        v_mul_small(t1, M, cnt1, 0, n); v_divexact_pub(t1, t1, nn, n);
        v_sub_m(t2, M, t0, ~(u64)0, n); v_sub_m(t2, t2, t1, ~(u64)0, n);   /* t0 + t1 + t2 = M */
        v_add_m(r, r, t0, msk(g1 | g2), n);
        v_add_m(r, r, t1, msk(g2), n);
        v_sel(M, msk(g0), t0, M, n);
        v_sel(M, msk(g1), t1, M, n);
        v_sel(M, msk(g2), t2, M, n);
        cnt0 -= g0; cnt1 -= g1;
    }
    u64 S[B4CT_MAXL], tmp[B4CT_MAXL];
    v_zero(S, n);
    for (int i = N - 1; i >= 0; i--) {
        int64_t d = dg[i];
        u64 nz = 1 ^ eq_i(d, 2), neg = eq_i(d, 3) | eq_i(d, 4);
        v_shl_pub(tmp, S, 1, n);
        tmp[0] |= neg;
        v_sel(S, msk(nz), tmp, S, n);
    }
    v_shift_var(r, r, s, 1, n);
    v_add_m(r, r, S, ~(u64)0, n);
    v_add_m(r, r, rin, ~(u64)0, n);
    v_add_m(r, r, P, ~(u64)0, n);
    v_to_bytes(r, body, (size_t)c->t->L[j]);
    return (size_t)c->t->L[j];
}

/* ---- decode ---- */
static int ct_radix_decode(const b4ct *c, const uint8_t *body, size_t len, uint8_t *dg) {
    int N = c->N, n = c->NL;
    if (len != (size_t)c->R) return -1;
    u64 v[B4CT_MAXL];
    v_from_bytes(v, body, len, n);
    u64 valid = v_lt(v, c->pow5N, n);
    int chunks = 0;                                     /* public: ceil(N / 13), computed without a DIV instruction */
    while (13 * chunks < N) chunks++;
    for (int k = 0; k < chunks; k++) {
        u64 rem = 0;
        for (int i = n - 1; i >= 0; i--) {
            u64 q1 = ct_divmod_p13((rem << 32) | (v[i] >> 32), &rem);
            u64 q0 = ct_divmod_p13((rem << 32) | (v[i] & 0xffffffffULL), &rem);
            v[i] = (q1 << 32) | q0;
        }
        u64 u = rem;
        for (int t = 0; t < 13 && 13 * k + t < N; t++) {
            u64 q = (u * 0xCCCCCCCDULL) >> 34;             /* u < 2^31: exact floor(u / 5) without a DIV instruction */
            dg[13 * k + t] = (uint8_t)(u - 5 * q);
            u = q;
        }
    }
    u64 b, cc;
    ct_counts(dg, N, &b, &cc);
    valid &= 1 ^ ct_in_any_layer(c, b, cc);            /* canonical: a vector of a compact layer must not use the radix record */
    return valid ? 0 : -1;
}

int b4ct_decode(const b4ct *c, int cls, const uint8_t *body, size_t len, uint8_t *dg) {
    int N = c->N, n = c->NL;
    if (cls == c->m) return ct_radix_decode(c, body, len, dg);
    if (cls < 0 || cls > c->m || len != (size_t)c->t->L[cls]) return -1;
    u64 r[B4CT_MAXL], P[B4CT_MAXL];
    v_from_bytes(r, body, len, n);
    u64 valid = v_lt(r, c->size[cls], n);
    u64 b = 0, lo = 0, hi = 0;
    v_zero(P, n);
    for (int bb = 0; bb <= N; bb++) {                  /* largest b with prefix[b] <= r (prefixes are non-decreasing) */
        const u64 *pb = c->prefix[cls] + (size_t)bb * n;
        u64 e = msk(1 ^ v_lt(r, pb, n));
        v_sel(P, e, pb, P, n);
        b = sel_u(e, (u64)bb, b);
        lo = sel_u(e, (u64)(int64_t)c->t->lo[cls][bb], lo);
        hi = sel_u(e, (u64)(int64_t)c->t->hi[cls][bb], hi);
    }
    valid &= 1 ^ lt_i((int64_t)hi, (int64_t)lo);
    u64 rem[B4CT_MAXL], T[B4CT_MAXL], Tc[B4CT_MAXL];
    v_sub_m(rem, r, P, ~(u64)0, n);
    ct_row_start(c, b, T);
    v_zero(Tc, n);
    u64 found = 0, csel = 0;
    for (int k = 0; k <= N; k++) {
        u64 inr = (1 ^ lt_i(k, (int64_t)lo)) & (1 ^ lt_i((int64_t)hi, k)) & (1 ^ found);
        u64 ge = 1 ^ v_lt(rem, T, n);
        u64 take = inr & ge, nf = inr & (1 ^ ge);
        v_sub_m(rem, rem, T, msk(take), n);
        csel = sel_u(msk(nf), (u64)k, csel);
        v_sel(Tc, msk(nf), T, Tc, n);
        found |= nf;
        if (k < N) ct_row_step(c, T, b, k);
    }
    valid &= found;
    u64 a = (u64)N - b - csel, s = a + b;
    u64 q[B4CT_MAXL], S[B4CT_MAXL], M[B4CT_MAXL], tmp[B4CT_MAXL];
    v_shift_var(q, rem, s, 0, n);
    v_shift_var(tmp, q, s, 1, n);
    v_sub_m(S, rem, tmp, ~(u64)0, n);                 /* sign bits = rem mod 2^(a+b) */
    v_shift_var(M, Tc, s, 0, n);
    valid &= v_lt(q, M, n);
    u64 t0[B4CT_MAXL], t1[B4CT_MAXL], t2[B4CT_MAXL], q1[B4CT_MAXL], q2[B4CT_MAXL];
    u64 cnt0 = csel, cnt1 = b;                         /* count of |x| = 2 is implicit: t2 = M - t0 - t1 */
    uint8_t mags[4096];
    for (int i = 0; i < N; i++) {
        u64 nn = (u64)(N - i);
        v_mul_small(t0, M, cnt0, 0, n); v_divexact_pub(t0, t0, nn, n);
        v_mul_small(t1, M, cnt1, 0, n); v_divexact_pub(t1, t1, nn, n);
        v_sub_m(t2, M, t0, ~(u64)0, n); v_sub_m(t2, t2, t1, ~(u64)0, n);
        u64 l0 = v_lt(q, t0, n);
        v_sub_m(q1, q, t0, ~(u64)0, n);
        u64 l1 = v_lt(q1, t1, n);
        v_sub_m(q2, q1, t1, ~(u64)0, n);
        u64 l2 = v_lt(q2, t2, n);
        u64 ch0 = l0, ch1 = (1 ^ l0) & l1, ch2 = (1 ^ l0) & (1 ^ l1);
        valid &= 1 ^ (ch2 & (1 ^ l2));
        v_sel(q, msk(ch1), q1, q, n);
        v_sel(q, msk(ch2), q2, q, n);
        v_sel(M, msk(ch0), t0, M, n);
        v_sel(M, msk(ch1), t1, M, n);
        v_sel(M, msk(ch2), t2, M, n);
        cnt0 -= ch0; cnt1 -= ch1;
        mags[i] = (uint8_t)(ch1 | (ch2 << 1));
    }
    for (int i = 0; i < N; i++) {
        u64 mag = mags[i], nz = 1 ^ eq_i((int64_t)mag, 0);
        u64 neg = S[0] & 1 & nz;
        v_shr_pub(tmp, S, 1, n);
        v_sel(S, msk(nz), tmp, S, n);
        int64_t x = (int64_t)mag - 2 * (int64_t)(neg * mag);
        dg[i] = (uint8_t)(2 - x);
    }
    return valid ? 0 : -1;
}
