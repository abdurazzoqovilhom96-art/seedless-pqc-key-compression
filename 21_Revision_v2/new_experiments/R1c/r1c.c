/* R1c harness (revision v2, 2026-12-09): staged-harness re-test after the second-pass review, see R1c_protocol.md.
 * Identical to r1b.c except: (1) a new key master string (keys disjoint from R1/R1b), (2) an optional 9th argument <seed>
 * that changes the coin sequence per run, (3) the seed is written to the CSV header. Mode "key" (fixed = class-1 body of
 * the first suitable key, random = class-1 bodies of the next keys) needs no code change: it is the default class-1 path.
 * R1b header follows.
 * R1b harness (revision v2, 2026-12-09): post-hoc diagnostic of the R1 radix-class flag, see R1b_protocol.md.
 * Identical to r1.c except that the selected body (fixed or random) is copied into one staging buffer before the timed call.
 * Original R1 header follows.
 * R1 harness (revision v2, 2026-12-09): supplementary fixed-versus-random timing tests, see R1_protocol.md.
 * Links the frozen library sources of commit 7b64949 unchanged.
 * Usage: r1 <table> <768|1024> <radix|rank0|ranktop|invalid|full> <ct|ref> <cpu> <n> <pool> <out.csv>
 * R1c usage: r1c <table> <768|1024> <key|radix|rank0|ranktop|invalid|full> <ct|ref> <cpu> <n> <pool> <out.csv> [seed] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <x86intrin.h>
#include "rrc.h"
#include "b4.h"
#include "b4ct.h"
#include "keccak.h"

static inline uint64_t ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }
static uint64_t xs_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xs(void) { xs_state ^= xs_state >> 12; xs_state ^= xs_state << 25; xs_state ^= xs_state >> 27; return xs_state * 0x2545F4914F6CDD1DULL; }

static double pin_and_calibrate(int cpu) {
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << cpu);
    LARGE_INTEGER fq, c0, c1;
    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&c0);
    uint64_t t0 = ticks();
    Sleep(500);
    uint64_t t1 = ticks();
    QueryPerformanceCounter(&c1);
    return (double)(t1 - t0) / ((double)(c1.QuadPart - c0.QuadPart) / (double)fq.QuadPart);
}

static const char MASTER[] = "RRC-R1c-revision-2026-12-09";
static int make_key(const mlkem_params *p, uint64_t i, uint8_t *ek, uint8_t *dk) {
    uint8_t in[96], sd[64];
    size_t a = strlen(MASTER), b = strlen(p->name);
    memcpy(in, MASTER, a); memcpy(in + a, p->name, b);
    for (int k = 0; k < 8; k++) in[a + b + k] = (uint8_t)(i >> (8 * k));
    shake256(sd, 64, in, a + b + 8);
    return mlkem_keygen_internal(p, sd, sd + 32, ek, dk);
}
static void limbs_to_bytes(const uint64_t *v, uint8_t *b, size_t len) { for (size_t i = 0; i < len; i++) b[i] = (uint8_t)(v[i >> 3] >> (8 * (i & 7))); }
static void limbs_dec(uint64_t *a, int n) { for (int i = 0; i < n; i++) { if (a[i]--) break; } }

#define SLOT 700
int main(int argc, char **argv) {
    if (argc < 9) { fprintf(stderr, "usage: r1 <table> <768|1024> <mode> <ct|ref> <cpu> <n> <pool> <out.csv>\n"); return 2; }
    const mlkem_params *p = !strcmp(argv[2], "768") ? &MLKEM768 : &MLKEM1024;
    const char *mode = argv[3];
    int is_ct = !strcmp(argv[4], "ct"), cpu = atoi(argv[5]);
    long nmeas = atol(argv[6]), pool = atol(argv[7]);
    unsigned long long seed = argc > 9 ? strtoull(argv[9], NULL, 10) : 0ULL;   /* R1c: per-run coin sequence */
    xs_state ^= (uint64_t)seed * 0xD1B54A32D192ED03ULL;
    if (!xs_state) xs_state = 1;
    static b4_table t; static b4ct c;
    if (b4_load(&t, argv[1]) || b4ct_init(&c, &t)) { fprintf(stderr, "table load failed\n"); return 2; }
    int want_cls = !strcmp(mode, "radix") ? t.m : 0;
    size_t L = (size_t)(want_cls == t.m ? t.R : t.L[0]);
    uint8_t *bodies = malloc(SLOT * (size_t)(pool + 1));
    static uint8_t ek[1568], dk[3168], dk2[3168], dg[2048], out[2048], rho[32], z[32];
    long have = -1; uint64_t idx = 0, gen = 0;
    while (have < pool) {                                  /* slot 0 = fixed body, slots 1..pool = random pool */
        if (make_key(p, idx++, ek, dk) || rrc_kem_structure(p, dk, dg)) continue;
        gen++;
        int cls; uint8_t tmp[SLOT];
        size_t l = b4_encode(&t, dg, tmp, &cls);
        if (cls != want_cls || l != L) continue;
        if (have < 0) { size_t k = (size_t)p->k; memcpy(rho, dk + 768 * k, 32); memcpy(z, dk + 768 * k + 64, 32); }
        memcpy(bodies + SLOT * (size_t)(have + 1), tmp, L);
        have++;
    }
    if (!strcmp(mode, "rank0") || !strcmp(mode, "ranktop") || !strcmp(mode, "invalid")) {
        uint64_t r[B4CT_MAXL];
        memcpy(r, c.size[0], 8 * (size_t)c.NL);
        if (!strcmp(mode, "rank0")) memset(r, 0, sizeof r);
        if (!strcmp(mode, "ranktop")) limbs_dec(r, c.NL);
        limbs_to_bytes(r, bodies, L);
    }
    int full = !strcmp(mode, "full");
    int expect_fixed_ok = strcmp(mode, "invalid") != 0;
    double hz = pin_and_calibrate(cpu);
    uint8_t *cl = malloc((size_t)nmeas);
    uint64_t *tt = malloc(8 * (size_t)nmeas);
    long fail = 0, k = 0;
    static uint8_t stage[SLOT];
    for (long i = -2000; i < nmeas; i++) {
        int coin = (int)(xs() & 1);
        const uint8_t *src = coin ? bodies + SLOT * (size_t)(1 + (k++ % pool)) : bodies;
        memcpy(stage, src, L);                              /* R1b: both classes are decoded from the same staging buffer */
        const uint8_t *bd = stage;
        uint64_t a0 = ticks();
        int r = is_ct ? b4ct_decode(&c, want_cls, bd, L, out) : b4_decode(&t, want_cls, bd, L, out, 1);
        if (full) r |= rrc_kem_rebuild_from_digits(p, rho, z, out, dk2);
        uint64_t a1 = ticks();
        int ok = (r == 0);
        if (ok != (coin ? 1 : expect_fixed_ok)) fail++;
        if (i >= 0) { cl[i] = (uint8_t)coin; tt[i] = a1 - a0; }
    }
    FILE *o = fopen(argv[8], "w");
    if (!o) return 1;
    fprintf(o, "# tsc_hz=%.0f cpu=%d set=%s mode=%s impl=%s n=%ld pool=%ld body_len=%zu keys_generated=%llu unexpected_results=%ld seed=%llu harness=staged\n",
            hz, cpu, p->name, mode, argv[4], nmeas, pool, L, (unsigned long long)gen, fail, seed);
    fprintf(o, "class,ticks\n");
    for (long i = 0; i < nmeas; i++) fprintf(o, "%d,%llu\n", cl[i], (unsigned long long)tt[i]);
    fclose(o);
    fprintf(stderr, "r1c %s %s %s seed=%llu: n=%ld unexpected=%ld\n", p->name, mode, argv[4], seed, nmeas, fail);
    return fail ? 3 : 0;
}
