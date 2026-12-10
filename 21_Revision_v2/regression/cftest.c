/* Revision v2 regression test R-CF (2026-12-09): control-flow differential test of b4ct_decode with gcov arc counters.
 * b4ct.c (frozen, commit 7b64949) is compiled with --coverage; this harness, b4.c, bignum.c and keccak.c are not.
 * One process decodes ONE body: counters are reset just before b4ct_decode and dumped just after, so the .gcda file holds
 * the execution count of every instrumented arc of the decoder for that input. Identical .gcda files for different secret
 * inputs mean identical source-level control flow (branch decisions and loop trip counts). This does not cover
 * compiler-introduced machine branches or memory addresses; those are addressed by inspection and by the timing tests.
 * Usage: cftest <table> <selector>   selectors: 0-9 random class-1 keys, 10 r=0, 11 r=size-1, 12 r=P(b*), 13 r=P(b*)-1,
 *        14 r=size (invalid), 15 r=2^(8L)-1 (invalid); 20-24 random radix-class vectors, 25 v=5^N-1, 26 v=5^N (invalid),
 *        27 all-0xFF (invalid), 28 radix body of a class-1 vector (non-canonical, invalid). Prints cls and validity. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "b4.h"
#include "b4ct.h"

extern void __gcov_reset(void);
extern void __gcov_dump(void);

static uint64_t s = 0x0123456789ABCDEFULL;
static uint64_t xr(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
static void cbd2_digits(uint8_t *d, int N) {
    for (int i = 0; i < N; i++) { uint64_t r = xr(); int x = (int)(r & 1) + (int)((r >> 1) & 1) - (int)((r >> 2) & 1) - (int)((r >> 3) & 1); d[i] = (uint8_t)(2 - x); }
}
static void limbs_to_bytes(const uint64_t *a, uint8_t *b, size_t len) { for (size_t i = 0; i < len; i++) b[i] = (uint8_t)(a[i >> 3] >> (8 * (i & 7))); }
static void limbs_dec(uint64_t *a, int n) { for (int i = 0; i < n; i++) { if (a[i]--) break; } }

int main(int argc, char **argv) {
    b4_table t; b4ct c;
    if (argc < 3 || b4_load(&t, argv[1]) || b4ct_init(&c, &t)) return 2;
    int sel = atoi(argv[2]), N = t.N, n = c.NL, cls;
    uint8_t dg[4096], out[4096], body[1024];
    uint64_t r[B4CT_MAXL];
    size_t len;
    for (int k = 0; k <= sel % 10; k++) xr();
    if (sel < 10) {                                   /* random class-1 key */
        do { cbd2_digits(dg, N); len = b4_encode(&t, dg, body, &cls); } while (cls != 0);
    } else if (sel < 20) {
        cls = 0; len = (size_t)t.L[0];
        memcpy(r, c.size[0], 8 * (size_t)n);
        if (sel == 10) memset(r, 0, sizeof r);
        if (sel == 11) limbs_dec(r, n);
        if (sel == 12 || sel == 13) {                 /* first row b* with a non-zero prefix count */
            int b = 0; while (b < N) { const uint64_t *p = c.prefix[0] + (size_t)b * n; int nz = 0; for (int i = 0; i < n; i++) nz |= p[i] != 0; if (nz) break; b++; }
            memcpy(r, c.prefix[0] + (size_t)b * n, 8 * (size_t)n);
            if (sel == 13) limbs_dec(r, n);
        }
        if (sel == 15) { memset(r, 0, sizeof r); memset(r, 0xFF, len); }
        limbs_to_bytes(r, body, len);
    } else {
        cls = t.m; len = (size_t)t.R;
        if (sel < 25) { do { for (int i = 0; i < N; i++) dg[i] = (uint8_t)(xr() % 5); radix5_pack(dg, N, body); int b, cc; digits_class(dg, N, &b, &cc); (void)b; (void)cc;
                           int k; b4_encode(&t, dg, out, &k); if (k == t.m) break; } while (1); }
        if (sel == 25 || sel == 26) { memcpy(r, c.pow5N, 8 * (size_t)n); if (sel == 25) limbs_dec(r, n); limbs_to_bytes(r, body, len); }
        if (sel == 27) memset(body, 0xFF, len);
        if (sel == 28) { do { cbd2_digits(dg, N); b4_encode(&t, dg, out, &cls); } while (cls != 0); cls = t.m; radix5_pack(dg, N, body); }
    }
    __gcov_reset();
    int rc = b4ct_decode(&c, cls, body, len, out);
    __gcov_dump();
    printf("sel=%d cls=%d len=%zu valid=%d\n", sel, cls, len, rc == 0);
    return 0;
}
