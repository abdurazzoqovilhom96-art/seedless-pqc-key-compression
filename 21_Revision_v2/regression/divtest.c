/* Revision v2 regression test R-DIV (2026-12-09): arithmetic helpers of the frozen b4ct.c (commit 7b64949), included verbatim.
 *  (a) the divide-by-5 identity floor(u/5) = (u * 0xCCCCCCCD) >> 34, exhaustively for all u < 2^32;
 *  (b) ct_divmod_p13 against exact 128-bit division: constants, every remainder boundary around 5^13 multiples, the decoder's
 *      input domain x = rem * 2^32 + w (rem < 5^13), the maximal operand 2^63 - 1, and 10^8 random operands below 2^63;
 *  (c) v_divexact_pub against exact division for odd and even public divisors on random multi-limb multiples, including the
 *      maximal width used by the decoder;
 *  (d) the barrel shifter v_shift_var for every shift amount 0..8191 against a reference shift.
 * Exit status 0 iff all checks pass. */
#include "../../25_GitHub_Repository/seedless-pqc-key-compression/12_Optimized_Implementation/src/b4ct.c"
#include <stdio.h>

static uint64_t s = 0x243F6A8885A308D3ULL;
static uint64_t xr(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
static long fails = 0, checks = 0;
#define CK(c) do { checks++; if (!(c)) { if (fails < 10) fprintf(stderr, "fail line %d\n", __LINE__); fails++; } } while (0)

static void check_p13(u64 x) {
    u64 rem, q = ct_divmod_p13(x, &rem);
    CK(q == x / P13 && rem == x % P13);
}

int main(void) {
    /* (a) */
    long bad5 = 0;
    for (u64 u = 0; u < (1ULL << 32); u++) if (((u * 0xCCCCCCCDULL) >> 34) != u / 5) bad5++;
    checks += 1; if (bad5) fails++;
    printf("(a) floor(u/5) identity for all u < 2^32: mismatches = %ld\n", bad5);
    /* (b) */
    CK(P13 == 1220703125ULL);
    { u128 two64 = (u128)1 << 64; CK((u64)(two64 / P13) == P13_RECIP); }
    long c0 = checks;
    for (u64 q = 0; q < (1ULL << 33); q += 1 + (xr() & 0xFFFF)) {           /* multiples of 5^13 below 2^63 */
        u64 base = q * P13;
        if (base > (1ULL << 63) - P13 - 2) break;
        check_p13(base); check_p13(base + 1); check_p13(base + P13 - 1); if (base) check_p13(base - 1);
    }
    for (u64 rem = 0; rem < P13; rem += 1 + (xr() & 0x3FFF)) {               /* decoder domain rem * 2^32 + w */
        check_p13((rem << 32)); check_p13((rem << 32) | 0xFFFFFFFFULL); check_p13((rem << 32) | (xr() & 0xFFFFFFFFULL));
    }
    check_p13(((P13 - 1) << 32) | 0xFFFFFFFFULL);
    check_p13((1ULL << 63) - 1);
    for (long i = 0; i < 100000000L; i++) check_p13(xr() >> 1);
    printf("(b) ct_divmod_p13: %ld operands checked, failures so far = %ld\n", checks - c0, fails);
    /* (c) */
    long c1 = checks;
    for (int n = 1; n <= 76; n += (n < 8 ? 1 : 17)) {
        for (int it = 0; it < 20000; it++) {
            u64 d = (it & 1) ? (xr() % 4096) + 1 : 2 * ((xr() % 2048) + 1);   /* odd/even public divisors up to 4096 */
            u64 qv[B4CT_MAXL], a[B4CT_MAXL], r[B4CT_MAXL];
            for (int i = 0; i < n; i++) qv[i] = xr();
            qv[n - 1] >>= 13;                                                  /* keep q * d inside n limbs */
            v_mul_small(a, qv, d, 0, n);
            v_divexact_pub(r, a, d, n);
            CK(!memcmp(r, qv, 8 * (size_t)n));
        }
    }
    printf("(c) v_divexact_pub: %ld exact divisions checked, failures so far = %ld\n", checks - c1, fails);
    /* (d) */
    long c2 = checks;
    for (u64 sh = 0; sh < 8192; sh++) {
        int n = 76; u64 a[B4CT_MAXL], r1[B4CT_MAXL], r2[B4CT_MAXL];
        for (int i = 0; i < n; i++) a[i] = xr();
        v_shift_var(r1, a, sh, 1, n); v_shl_pub(r2, a, (int)sh, n); CK(!memcmp(r1, r2, 8 * (size_t)n));
        v_shift_var(r1, a, sh, 0, n); v_shr_pub(r2, a, (int)sh, n); CK(!memcmp(r1, r2, 8 * (size_t)n));
    }
    printf("(d) v_shift_var: %ld shifts checked, failures so far = %ld\n", checks - c2, fails);
    printf("TOTAL checks = %ld, failures = %ld\n", checks, fails);
    return fails ? 1 : 0;
}
