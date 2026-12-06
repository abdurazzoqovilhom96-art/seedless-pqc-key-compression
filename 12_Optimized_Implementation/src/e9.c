/* Campaign E9 harness (prepared 2026-12-05 under approval A4). MUST NOT be run on keys before approval A5 (APPROVAL_RECORD.md).
 *
 * Part T2 (ML-KEM, constant-time B4, uses the frozen E8 configuration files and tables, read-only):
 *   e9 ctcheck <e8 cfg> <e8 dump.bin | -> <n_synthetic>     CT B4 == reference B4 (records, synthetic vectors, random bodies)
 *   e9 cttime  <e8 cfg> <codec> <cpu> <start> <count> <reps> <out.csv>
 *   e9 dudect  <e8 cfg> <codec> <ct|ref|rpad> <cpu> <n_meas> <pool> <out.csv>   fixed-vs-random decode timing
 * Part T3 (FrodoKEM, SHAKE variants):
 *   e9 fselftest                                            AES-256 known answer, codec round trips on synthetic vectors (no keys)
 *   e9 fkat   <640|976|1344> <PQCkemKAT_*_shake.rsp>         official KAT: key generation, structure, codec round trips
 *   e9 ftune  <640|976|1344> <start> <count> <out.csv>      idx, struct_ok, rans_len (+ <out>.hist.json digit histogram)
 *   e9 feval  <fcfg> <start> <count> <out.csv> [<rawsk.bin> <raw_count>]
 *   e9 ftime  <fcfg> <cpu> <start> <count> <reps> <out.csv>
 * ML-KEM key i: as E8 (master "RRC-E8-master-2026-12-05"); E9 uses fresh index ranges (see E9_protocol.md).
 * FrodoKEM key i: (s || seedSE || z) = SHAKE256(SHAKE256("RRC-E9-frodo-master-2026-12-05", 32) || name || le64(i), lensec + seedSE + 16).
 * FrodoKEM record = ((variant << 4) | sid) || s || seedA || body; variants 1 FB0, 2 FB1, 3 FRPAD, 4 FRANS; escape = sid || sk.
 * Frodo config lines: "set FrodoKEM-640" | "codec <name> FB0" | "codec <name> FB1" | "codec <name> FRPAD <l1>" | "codec <name> FRANS". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <x86intrin.h>
#include "rrc.h"
#include "b4.h"
#include "b4ct.h"
#include "frodo.h"
#include "keccak.h"

static inline uint64_t ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }
static uint64_t xs_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xs(void) { xs_state ^= xs_state >> 12; xs_state ^= xs_state << 25; xs_state ^= xs_state >> 27; return xs_state * 0x2545F4914F6CDD1DULL; }

static void trim(char *s) { size_t n = strlen(s); while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0; }
static char *next_token(char **q) { char *t = *q; while (**q && **q != ' ') (*q)++; if (**q) *(*q)++ = 0; while (**q == ' ') (*q)++; return t; }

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

/* =====================================================================================================================
 * Part T2: ML-KEM constant-time B4
 * ===================================================================================================================== */
enum { K_B1 = 0, K_B4 = 1, K_RPAD = 2 };
#define MAXC 12
typedef struct { char name[48]; int kind; b4_table t; b4ct ct; rpad_cfg r; int ncls, rec_len[B4_MAX_LAYERS + 1]; } kcodec;
typedef struct { const mlkem_params *p; int N, k; size_t dkb; int nc; kcodec c[MAXC]; } kconfig;

static uint8_t MASTER[32];
static void master_init(void) { const char *ms = "RRC-E8-master-2026-12-05"; shake256(MASTER, 32, (const uint8_t *)ms, strlen(ms)); }
static int make_kem_key(const mlkem_params *p, uint64_t i, uint8_t *ek, uint8_t *dk) {
    uint8_t in[64], sd[64];
    size_t L = strlen(p->name);
    memcpy(in, MASTER, 32); memcpy(in + 32, p->name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(i >> (8 * b));
    shake256(sd, 64, in, 32 + L + 8);
    return mlkem_keygen_internal(p, sd, sd + 32, ek, dk);
}

static int kconfig_read(kconfig *cf, const char *path) {
    memset(cf, 0, sizeof *cf);
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return -1; }
    char line[1200];
    int bad = 0;
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *q = line, *kw = next_token(&q);
        if (!strcmp(kw, "set")) {
            if (!strcmp(q, "ML-KEM-768")) cf->p = &MLKEM768; else if (!strcmp(q, "ML-KEM-1024")) cf->p = &MLKEM1024; else bad = 1;
        } else if (!strcmp(kw, "codec") && cf->nc < MAXC && cf->p) {
            kcodec *c = &cf->c[cf->nc];
            char *nm = next_token(&q), *kind = next_token(&q);
            if (strlen(nm) >= sizeof c->name) { bad = 1; continue; }
            memcpy(c->name, nm, strlen(nm) + 1);
            int N = 512 * cf->p->k;
            if (!strcmp(kind, "B4")) {
                c->kind = K_B4;
                if (b4_load(&c->t, q) || c->t.N != N || b4ct_init(&c->ct, &c->t)) { fprintf(stderr, "B4 table %s failed\n", q); bad = 1; continue; }
                c->ncls = c->t.m + 1;
                for (int j = 0; j < c->t.m; j++) c->rec_len[j] = 65 + c->t.L[j];
                c->rec_len[c->t.m] = 65 + c->t.R;
            } else if (!strcmp(kind, "RPAD")) {
                c->kind = K_RPAD;
                c->r.N = N; c->r.R = (int)radix5_body_bytes(N); c->r.m = 0;
                char *s = q;
                while (*s && c->r.m < B4_MAX_LAYERS) { c->r.L[c->r.m++] = (int)strtol(s, &s, 10); if (*s == ',') s++; else break; }
                c->ncls = c->r.m + 1;
                for (int j = 0; j < c->r.m; j++) c->rec_len[j] = 65 + c->r.L[j];
                c->rec_len[c->r.m] = 65 + c->r.R;
            } else c->kind = K_B1;
            cf->nc++;
        }
    }
    fclose(f);
    if (bad || !cf->p) { fprintf(stderr, "bad config %s\n", path); return -1; }
    cf->k = cf->p->k; cf->N = 512 * cf->k; cf->dkb = mlkem_dk_bytes(cf->p);
    return 0;
}
static kcodec *kfind(kconfig *cf, const char *name) { for (int i = 0; i < cf->nc; i++) if (!strcmp(cf->c[i].name, name)) return &cf->c[i]; return NULL; }
static int kclass(const kcodec *c, size_t len) { for (int j = 0; j < c->ncls; j++) if ((size_t)c->rec_len[j] == len) return j; return -1; }

/* synthetic digit vector: CBD-like with a tunable zero weight, to reach every layer and the radix class */
static void synth_digits(uint8_t *dg, int N, int mode) {
    for (int i = 0; i < N; i++) {
        uint64_t r = xs();
        int x;
        if (mode == 0) x = (int)(r & 1) + (int)((r >> 1) & 1) - (int)((r >> 2) & 1) - (int)((r >> 3) & 1);   /* CBD_2 */
        else if (mode == 1) x = (int)(r % 5) - 2;                                                               /* uniform */
        else if (mode == 2) { int u = (int)(r % 100); x = u < 70 ? 0 : (u < 85 ? 1 : (u < 97 ? -1 : (u < 99 ? 2 : -2))); }
        else { int u = (int)(r % 100); x = u < 10 ? 0 : (u < 30 ? 1 : (u < 50 ? -1 : (u < 75 ? 2 : -2))); }
        dg[i] = (uint8_t)(2 - x);
    }
}

static long ct_fail = 0, ct_pass = 0;
#define CK(cond, ...) do { if (cond) ct_pass++; else { ct_fail++; if (ct_fail < 20) { fprintf(stderr, "FAIL: " __VA_ARGS__); fprintf(stderr, "\n"); } } } while (0)

static void ct_compare_digits(kcodec *c, const uint8_t *dg, const char *what) {
    uint8_t b1[700], b2[700], d1[2048], d2[2048];
    int c1, c2;
    size_t L1 = b4_encode(&c->t, dg, b1, &c1), L2 = b4ct_encode(&c->ct, dg, b2, &c2);
    CK(L1 == L2 && c1 == c2 && !memcmp(b1, b2, L1), "%s %s: CT encode differs (cls %d/%d)", c->name, what, c1, c2);
    int r1 = b4_decode(&c->t, c1, b1, L1, d1, 1), r2 = b4ct_decode(&c->ct, c1, b1, L1, d2);
    CK(r1 == 0 && r2 == 0 && !memcmp(d1, dg, (size_t)c->t.N) && !memcmp(d2, dg, (size_t)c->t.N), "%s %s: decode mismatch", c->name, what);
}

static int mode_ctcheck(int argc, char **argv) {
    if (argc < 5) return 2;
    static kconfig cf;
    if (kconfig_read(&cf, argv[2])) return 1;
    long nsyn = atol(argv[4]);
    int N = cf.N;
    static uint8_t dg[2048], d1[2048], d2[2048], body[700];
    /* (a) E8 evaluation records */
    if (strcmp(argv[3], "-")) {
        FILE *f = fopen(argv[3], "rb");
        if (!f) { fprintf(stderr, "cannot open dump\n"); return 1; }
        char magic[8];
        uint32_t nc = 0;
        if (fread(magic, 1, 8, f) != 8 || memcmp(magic, "E8DUMP01", 8) || fread(&nc, 4, 1, f) != 1 || nc > MAXC) { fclose(f); return 1; }
        kcodec *map[MAXC];
        for (uint32_t i = 0; i < nc; i++) {
            int L = fgetc(f);
            char nm[64] = {0};
            if (L < 0 || L > 63 || fread(nm, 1, (size_t)L, f) != (size_t)L) { fclose(f); return 1; }
            map[i] = kfind(&cf, nm);
        }
        static uint8_t rec[3300];
        long keys = 0;
        uint64_t idx;
        while (fread(&idx, 8, 1, f) == 1) {
            keys++;
            for (uint32_t i = 0; i < nc; i++) {
                uint16_t L;
                if (fread(&L, 2, 1, f) != 1 || L > sizeof rec || fread(rec, 1, L, f) != L) { fclose(f); return 1; }
                kcodec *c = map[i];
                if (!c || c->kind != K_B4 || (rec[0] >> 4) != 5) continue;
                int j = kclass(c, L);
                CK(j >= 0, "%s: record length %u unknown", c->name, L);
                if (j < 0) continue;
                int r1 = b4_decode(&c->t, j, rec + 65, L - 65u, d1, 1), r2 = b4ct_decode(&c->ct, j, rec + 65, L - 65u, d2);
                CK(r1 == 0 && r2 == 0 && !memcmp(d1, d2, (size_t)N), "%s key %llu: CT decode differs", c->name, (unsigned long long)idx);
                int cls;
                size_t Lb = b4ct_encode(&c->ct, d1, body, &cls);
                CK(cls == j && Lb == L - 65u && !memcmp(body, rec + 65, Lb), "%s key %llu: CT encode differs", c->name, (unsigned long long)idx);
            }
        }
        fclose(f);
        fprintf(stderr, "ctcheck %s: %ld dump keys\n", cf.p->name, keys);
    }
    /* (b) synthetic vectors and (c) random bodies, for every B4 codec */
    for (int ci = 0; ci < cf.nc; ci++) {
        kcodec *c = &cf.c[ci];
        if (c->kind != K_B4) continue;
        long cls_cnt[B4_MAX_LAYERS + 1] = {0};
        for (long t = 0; t < nsyn; t++) {
            synth_digits(dg, N, (int)(t % 4));
            int cls;
            b4_encode(&c->t, dg, body, &cls);
            cls_cnt[cls]++;
            ct_compare_digits(c, dg, "synthetic");
        }
        for (int v = 0; v < 5; v++) { memset(dg, v, (size_t)N); ct_compare_digits(c, dg, "constant"); }
        for (int j = 0; j <= c->t.m; j++) {
            size_t L = j < c->t.m ? (size_t)c->t.L[j] : (size_t)c->t.R;
            long acc = 0;
            for (int t = 0; t < 300; t++) {
                for (size_t i = 0; i < L; i++) body[i] = (uint8_t)xs();
                if (L >= 2 && t % 3 == 1) body[L - 1] = 0;
                if (L >= 2 && t % 3 == 2) { body[L - 1] = 0; body[L - 2] = 0; }
                int r1 = b4_decode(&c->t, j, body, L, d1, 1), r2 = b4ct_decode(&c->ct, j, body, L, d2);
                CK(r1 == r2 && (r1 != 0 || !memcmp(d1, d2, (size_t)N)), "%s class %d random body: ref %d ct %d", c->name, j, r1, r2);
                acc += r1 == 0;
            }
            fprintf(stderr, "  %s class %d: %ld of 300 random bodies valid (ref = CT)\n", c->name, j, acc);
        }
        fprintf(stderr, "  %s synthetic class counts:", c->name);
        for (int j = 0; j <= c->t.m; j++) fprintf(stderr, " %ld", cls_cnt[j]);
        fprintf(stderr, "\n");
    }
    printf("ctcheck %s: %ld checks passed, %ld failed\n", cf.p->name, ct_pass, ct_fail);
    return ct_fail ? 3 : 0;
}

static int mode_cttime(int argc, char **argv) {
    if (argc < 9) return 2;
    static kconfig cf;
    if (kconfig_read(&cf, argv[2])) return 1;
    kcodec *c = kfind(&cf, argv[3]);
    if (!c || c->kind != K_B4) return 2;
    int cpu = atoi(argv[4]), reps = atoi(argv[7]);
    long start = atol(argv[5]), count = atol(argv[6]);
    double hz = pin_and_calibrate(cpu);
    int N = cf.N;
    uint8_t *digs = malloc((size_t)N * count), *bodies = malloc(700 * (size_t)count), *rz = malloc(64 * (size_t)count);
    int *cls = malloc(sizeof(int) * count);
    size_t *lens = malloc(sizeof(size_t) * count);
    static uint8_t ek[1568], dk[3168], dk2[3168], d1[2048], b2[700];
    uint8_t **dks = malloc(sizeof(uint8_t *) * count);
    for (long i = 0; i < count; i++) {
        dks[i] = malloc(cf.dkb);
        if (make_kem_key(cf.p, (uint64_t)(start + i), ek, dks[i]) || rrc_kem_structure(cf.p, dks[i], digs + (size_t)N * i)) return 1;
        lens[i] = b4_encode(&c->t, digs + (size_t)N * i, bodies + 700 * (size_t)i, &cls[i]);
        memcpy(rz + 64 * i, dks[i] + 768 * cf.k, 32);
        memcpy(rz + 64 * i + 32, dks[i] + 768 * cf.k + 64, 32);
    }
    size_t nres = (size_t)(reps + 1) * count;
    uint64_t *t_ref_dec = malloc(8 * nres), *t_ct_dec = malloc(8 * nres), *t_ct_full = malloc(8 * nres), *t_ref_enc = malloc(8 * nres), *t_ct_enc = malloc(8 * nres);
    long fail = 0;
    for (int rep = 0; rep <= reps; rep++)
        for (long i = 0; i < count; i++) {
            size_t k = (size_t)rep * count + i;
            const uint8_t *bd = bodies + 700 * (size_t)i, *dg = digs + (size_t)N * i;
            int cc;
            uint64_t a0 = ticks();
            int r1 = b4_decode(&c->t, cls[i], bd, lens[i], d1, 1);
            uint64_t a1 = ticks();
            int r2 = b4ct_decode(&c->ct, cls[i], bd, lens[i], d1);
            uint64_t a2 = ticks();
            int r3 = b4ct_decode(&c->ct, cls[i], bd, lens[i], d1) || rrc_kem_rebuild_from_digits(cf.p, rz + 64 * i, rz + 64 * i + 32, d1, dk2);
            uint64_t a3 = ticks();
            size_t L4 = b4_encode(&c->t, dg, b2, &cc);
            uint64_t a4 = ticks();
            size_t L5 = b4ct_encode(&c->ct, dg, b2, &cc);
            uint64_t a5 = ticks();
            t_ref_dec[k] = a1 - a0; t_ct_dec[k] = a2 - a1; t_ct_full[k] = a3 - a2; t_ref_enc[k] = a4 - a3; t_ct_enc[k] = a5 - a4;
            if (r1 || r2 || r3 || memcmp(dk2, dks[i], cf.dkb) || L4 != lens[i] || L5 != lens[i] || memcmp(b2, bd, lens[i])) fail++;
        }
    FILE *o = fopen(argv[8], "w");
    if (!o) return 1;
    fprintf(o, "# tsc_hz=%.0f cpu=%d set=%s codec=%s start=%ld count=%ld reps=%d failures=%ld\n", hz, cpu, cf.p->name, c->name, start, count, reps, fail);
    fprintf(o, "rep,idx,cls,ref_dec,ct_dec,ct_full_dec,ref_enc,ct_enc\n");
    for (int rep = 0; rep <= reps; rep++)
        for (long i = 0; i < count; i++) {
            size_t k = (size_t)rep * count + i;
            fprintf(o, "%d,%ld,%d,%llu,%llu,%llu,%llu,%llu\n", rep, start + i, cls[i], (unsigned long long)t_ref_dec[k], (unsigned long long)t_ct_dec[k],
                    (unsigned long long)t_ct_full[k], (unsigned long long)t_ref_enc[k], (unsigned long long)t_ct_enc[k]);
        }
    fclose(o);
    (void)dk;
    fprintf(stderr, "cttime %s %s: failures = %ld\n", cf.p->name, c->name, fail);
    return fail ? 3 : 0;
}

static int mode_dudect(int argc, char **argv) {
    if (argc < 9) {   /* argv[0..8]: e9 dudect cfg codec impl cpu n pool out (fix 2026-12-05: was argc < 10, so E9 run 2 skipped every dudect call with exit 2) */
        fprintf(stderr, "dudect: expected 7 arguments after the mode, got %d\n", argc - 2);
        return 2;
    }
    static kconfig cf;
    if (kconfig_read(&cf, argv[2])) return 1;
    kcodec *c = kfind(&cf, argv[3]);
    const char *impl = argv[4];
    int is_ct = !strcmp(impl, "ct"), is_ref = !strcmp(impl, "ref"), is_rpad = !strcmp(impl, "rpad");
    if (!c || (!is_ct && !is_ref && !is_rpad) || ((is_ct || is_ref) && c->kind != K_B4) || (is_rpad && c->kind != K_RPAD)) return 2;
    int cpu = atoi(argv[5]);
    long nmeas = atol(argv[6]), pool = atol(argv[7]);
    int N = cf.N;
    static uint8_t ek[1568], dk[3168], dg[2048], out[2048];
    uint8_t *bodies = malloc(700 * (size_t)(pool + 1));
    size_t L0 = 0;
    long have = -1;
    uint64_t idx = 3000000;
    while (have < pool) {                       /* body 0 = fixed key (index 3,000,000); bodies 1..pool = class-0 records of fresh keys */
        if (make_kem_key(cf.p, idx++, ek, dk) || rrc_kem_structure(cf.p, dk, dg)) continue;
        int cls;
        size_t L = c->kind == K_B4 ? b4_encode(&c->t, dg, bodies + 700 * (size_t)(have + 1), &cls) : rpad_encode(&c->r, dg, bodies + 700 * (size_t)(have + 1), &cls);
        if (cls != 0) continue;
        L0 = L;
        have++;
    }
    double hz = pin_and_calibrate(cpu);
    uint8_t *cl = malloc((size_t)nmeas);
    uint64_t *tt = malloc(8 * (size_t)nmeas);
    long fail = 0, k = 0;
    for (long i = -2000; i < nmeas; i++) {
        int coin = (int)(xs() & 1);
        const uint8_t *bd = coin ? bodies + 700 * (size_t)(1 + (k++ % pool)) : bodies;
        uint64_t a0 = ticks();
        int r = is_ct ? b4ct_decode(&c->ct, 0, bd, L0, out) : is_ref ? b4_decode(&c->t, 0, bd, L0, out, 1) : rpad_decode(&c->r, 0, bd, L0, out, 1);
        uint64_t a1 = ticks();
        if (r) fail++;
        if (i >= 0) { cl[i] = (uint8_t)coin; tt[i] = a1 - a0; }
    }
    FILE *o = fopen(argv[8], "w");
    if (!o) return 1;
    fprintf(o, "# tsc_hz=%.0f cpu=%d set=%s codec=%s impl=%s n=%ld pool=%ld body_len=%zu failures=%ld\n", hz, cpu, cf.p->name, c->name, impl, nmeas, pool, L0, fail);
    fprintf(o, "class,ticks\n");
    for (long i = 0; i < nmeas; i++) fprintf(o, "%d,%llu\n", cl[i], (unsigned long long)tt[i]);
    fclose(o);
    (void)N;
    fprintf(stderr, "dudect %s %s %s: n = %ld, failures = %ld\n", cf.p->name, c->name, impl, nmeas, fail);
    return fail ? 3 : 0;
}

/* =====================================================================================================================
 * Part T3: FrodoKEM
 * ===================================================================================================================== */
enum { F_FB0 = 1, F_FB1 = 2, F_FRPAD = 3, F_FRANS = 4 };
typedef struct { char name[48]; int kind; long l1; } fcodec;
typedef struct { const frodo_params *p; int nc; fcodec c[8]; } fconfig;

static uint8_t FMASTER[32];
static void fmaster_init(void) { const char *ms = "RRC-E9-frodo-master-2026-12-05"; shake256(FMASTER, 32, (const uint8_t *)ms, strlen(ms)); }
static void make_frodo_key(const frodo_params *p, uint64_t i, uint8_t *pk, uint8_t *sk) {
    uint8_t in[80], r[32 + 64 + 16];
    size_t L = strlen(p->name);
    memcpy(in, FMASTER, 32); memcpy(in + 32, p->name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(i >> (8 * b));
    shake256(r, (size_t)(p->lensec + p->seedse + 16), in, 32 + L + 8);
    frodo_keygen(p, r, r + p->lensec, r + p->lensec + p->seedse, pk, sk);
}

static int fconfig_read(fconfig *cf, const char *path) {
    memset(cf, 0, sizeof *cf);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    int bad = 0;
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *q = line, *kw = next_token(&q);
        if (!strcmp(kw, "set")) { cf->p = frodo_by_name(q); if (!cf->p) bad = 1; }
        else if (!strcmp(kw, "codec") && cf->nc < 8 && cf->p) {
            fcodec *c = &cf->c[cf->nc];
            char *nm = next_token(&q), *kind = next_token(&q);
            if (strlen(nm) >= sizeof c->name) { bad = 1; continue; }
            memcpy(c->name, nm, strlen(nm) + 1);
            if (!strcmp(kind, "FB0")) c->kind = F_FB0;
            else if (!strcmp(kind, "FB1")) c->kind = F_FB1;
            else if (!strcmp(kind, "FRANS")) c->kind = F_FRANS;
            else if (!strcmp(kind, "FRPAD")) { c->kind = F_FRPAD; c->l1 = atol(q); if (c->l1 < 8 || (size_t)c->l1 >= fb1_len(cf->p)) bad = 1; }
            else bad = 1;
            cf->nc++;
        }
    }
    fclose(f);
    return (bad || !cf->p) ? -1 : 0;
}

#define FREC_MAX (FRODO_SK_MAX + 64)
static size_t frec_encode(const frodo_params *p, const fcodec *c, const uint8_t *sk, const uint8_t *dg, int st, uint8_t *out, int *cls) {
    if (!st) { out[0] = p->sid; memcpy(out + 1, sk, p->sk_bytes); *cls = -1; return 1 + p->sk_bytes; }
    size_t h = 1 + (size_t)p->lensec + 16;
    out[0] = (uint8_t)((c->kind << 4) | p->sid);
    memcpy(out + 1, sk, (size_t)p->lensec + 16);       /* s || seedA */
    uint8_t *b = out + h;
    *cls = 0;
    if (c->kind == F_FB0) return h + fb0_encode(p, dg, b);
    if (c->kind == F_FB1) return h + fb1_encode(p, dg, b);
    static uint8_t s[2 * FRODO_MAXN + 16];
    size_t L = frans_stream(p, dg, s);
    if (c->kind == F_FRANS) { memcpy(b, s, L); return h + L; }
    if (L <= (size_t)c->l1) { memcpy(b, s, L); memset(b + L, 0, (size_t)c->l1 - L); return h + (size_t)c->l1; }
    *cls = 1;
    return h + fb1_encode(p, dg, b);
}
static long frec_decode(const frodo_params *p, const fcodec *c, const uint8_t *rec, size_t len, uint8_t *sk) {
    static uint8_t dg[FRODO_MAXN], s[2 * FRODO_MAXN + 16], tmp[FRODO_SK_MAX];
    if (len < 1 || (rec[0] & 15) != p->sid) return -1;
    if ((rec[0] >> 4) == 0) {
        if (len != 1 + p->sk_bytes) return -1;
        if (frodo_structure(p, rec + 1, dg) == 0) return -1;            /* canonical: structured keys never use the escape */
        memcpy(sk, rec + 1, p->sk_bytes);
        return (long)p->sk_bytes;
    }
    if ((rec[0] >> 4) != c->kind) return -1;
    size_t h = 1 + (size_t)p->lensec + 16;
    if (len < h) return -1;
    const uint8_t *b = rec + h;
    size_t bl = len - h;
    long used;
    if (c->kind == F_FB0) { if (fb0_decode(p, b, bl, dg)) return -1; }
    else if (c->kind == F_FB1) { if (fb1_decode(p, b, bl, dg)) return -1; }
    else if (c->kind == F_FRANS) {
        if (frans_decode(p, b, bl, dg, &used) || (size_t)used != bl) return -1;
        if (frans_stream(p, dg, s) != bl || memcmp(s, b, bl)) return -1;
    } else {
        if (bl == (size_t)c->l1) {
            if (frans_decode(p, b, bl, dg, &used)) return -1;
            for (size_t i = (size_t)used; i < bl; i++) if (b[i]) return -1;
            size_t L = frans_stream(p, dg, s);
            if (L != (size_t)used || memcmp(s, b, L)) return -1;
        } else if (bl == fb1_len(p)) {
            if (fb1_decode(p, b, bl, dg)) return -1;
            if (frans_stream(p, dg, s) <= (size_t)c->l1) return -1;     /* canonical: it would have fitted the compact class */
        } else return -1;
    }
    if (frodo_rebuild(p, rec + 1, rec + 1 + p->lensec, dg, tmp)) return -1;
    memcpy(sk, tmp, p->sk_bytes);
    return (long)p->sk_bytes;
}

static int hexval(int ch) { return ch >= '0' && ch <= '9' ? ch - '0' : (ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : (ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1)); }
static long parse_hex(const char *s, uint8_t *out, size_t max) {
    size_t n = 0;
    while (s[0] && s[1] && n < max) { int a = hexval(s[0]), b = hexval(s[1]); if (a < 0 || b < 0) break; out[n++] = (uint8_t)(a * 16 + b); s += 2; }
    return (long)n;
}

static int mode_fselftest(void) {
    /* FIPS 197, Appendix C.3 (AES-256) */
    uint8_t key[32], pt[16], ct[16];
    const uint8_t exp[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (int i = 0; i < 16; i++) pt[i] = (uint8_t)(0x11 * i);
    aes256_ecb(key, pt, ct);
    CK(!memcmp(ct, exp, 16), "AES-256 FIPS-197 C.3 known answer");
    const frodo_params *ps[3] = {&FRODO640, &FRODO976, &FRODO1344};
    static uint8_t dg[FRODO_MAXN], d2[FRODO_MAXN], body[2 * FRODO_MAXN + 64], s2[2 * FRODO_MAXN + 64];
    for (int pi = 0; pi < 3; pi++) {
        const frodo_params *p = ps[pi];
        int N = frodo_ndigits(p), A = 2 * p->d + 1;
        double sumlen = 0;
        for (int t = 0; t < 400; t++) {
            for (int i = 0; i < N; i++) {
                if (t < 300) {           /* chi-distributed via the official sampling rule on random 16-bit words */
                    uint16_t r = (uint16_t)xs(), u = r >> 1;
                    int e = 0;
                    for (int k = 0; k < p->d; k++) e += u > p->T[k];
                    dg[i] = (uint8_t)(((r & 1) ? -e : e) + p->d);
                } else if (t < 390) dg[i] = (uint8_t)(xs() % (uint64_t)A);
                else dg[i] = (uint8_t)(t % 2 ? 0 : A - 1);
            }
            size_t L = fb0_encode(p, dg, body);
            CK(fb0_decode(p, body, L, d2) == 0 && !memcmp(dg, d2, (size_t)N), "%s FB0 round trip", p->name);
            L = fb1_encode(p, dg, body);
            CK(L == fb1_len(p) && fb1_decode(p, body, L, d2) == 0 && !memcmp(dg, d2, (size_t)N), "%s FB1 round trip", p->name);
            L = frans_stream(p, dg, body);
            long used;
            CK(frans_decode(p, body, L, d2, &used) == 0 && (size_t)used == L && !memcmp(dg, d2, (size_t)N), "%s rANS round trip", p->name);
            if (t < 300) sumlen += (double)L;
        }
        double ent = frodo_chi_entropy(p) * N / 8;
        fprintf(stderr, "  %s: mean rANS stream on chi vectors %.1f B, entropy %.1f B, FB0 %zu, FB1 %zu\n", p->name, sumlen / 300, ent, fb0_len(p), fb1_len(p));
        CK(sumlen / 300 < ent + 16 && sumlen / 300 > ent - 64, "%s rANS length near entropy", p->name);
        /* random FB1 bodies: decode ok => re-encode identical (canonical) */
        long acc = 0;
        for (int t = 0; t < 200; t++) {
            size_t L = fb1_len(p);
            for (size_t i = 0; i < L; i++) body[i] = (uint8_t)xs();
            if (fb1_decode(p, body, L, d2) == 0) { acc++; fb1_encode(p, d2, s2); CK(!memcmp(s2, body, L), "%s FB1 canonical", p->name); }
        }
        fprintf(stderr, "  %s: %ld of 200 random FB1 bodies valid\n", p->name, acc);
        /* record level without key generation: random s, seedA and chi digits -> rebuild an sk-shaped object -> structure test ->
         * every record codec -> full decode -> identical bytes (added after the E9 attempt-1 gate failure) */
        static uint8_t sk1[FRODO_SK_MAX], sk2[FRODO_SK_MAX], dg2[FRODO_MAXN], rec[FREC_MAX], sa[48];
        fcodec cods[4] = {{"FB0", F_FB0, 0}, {"FB1", F_FB1, 0}, {"FRANS", F_FRANS, 0}, {"FRPAD", F_FRPAD, 0}};
        cods[3].l1 = (long)(frodo_chi_entropy(p) * N / 8) + 40;
        for (int t = 0; t < 6; t++) {
            for (int i = 0; i < 48; i++) sa[i] = (uint8_t)xs();
            for (int i = 0; i < N; i++) { uint16_t r = (uint16_t)xs(), u = r >> 1; int e = 0; for (int k = 0; k < p->d; k++) e += u > p->T[k]; dg[i] = (uint8_t)(((r & 1) ? -e : e) + p->d); }
            CK(frodo_rebuild(p, sa, sa + 32, dg, sk1) == 0, "%s rebuild", p->name);
            CK(frodo_structure(p, sk1, dg2) == 0 && !memcmp(dg, dg2, (size_t)N), "%s structure of rebuilt sk", p->name);
            for (int ci = 0; ci < 4; ci++) {
                int cls;
                size_t L = frec_encode(p, &cods[ci], sk1, dg2, 1, rec, &cls);
                CK(frec_decode(p, &cods[ci], rec, L, sk2) == (long)p->sk_bytes && !memcmp(sk1, sk2, p->sk_bytes), "%s record round trip %s", p->name, cods[ci].name);
            }
        }
    }
    printf("fselftest: %ld checks passed, %ld failed\n", ct_pass, ct_fail);
    return ct_fail ? 3 : 0;
}

static int mode_fkat(int argc, char **argv) {
    if (argc < 4) return 2;
    const frodo_params *p = frodo_by_name(argv[2]);
    if (!p) return 2;
    FILE *f = fopen(argv[3], "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", argv[3]); return 1; }
    static char line[200000];
    static uint8_t seed[48], pk[FRODO_SK_MAX], sk[FRODO_SK_MAX], kpk[FRODO_SK_MAX], ksk[FRODO_SK_MAX], dg[FRODO_MAXN], rec[FREC_MAX], back[FRODO_SK_MAX];
    long entries = 0, pk_ok = 0, sk_ok = 0, st_ok = 0, rt_ok = 0;
    int have_seed = 0, have_pk = 0;
    fcodec cods[3] = {{"FB0", F_FB0, 0}, {"FB1", F_FB1, 0}, {"FRANS", F_FRANS, 0}};
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!strncmp(line, "seed = ", 7)) { have_seed = parse_hex(line + 7, seed, 48) == 48; have_pk = 0; }
        else if (!strncmp(line, "pk = ", 5)) have_pk = parse_hex(line + 5, kpk, sizeof kpk) == (long)p->pk_bytes;
        else if (!strncmp(line, "sk = ", 5) && have_seed && have_pk) {
            if (parse_hex(line + 5, ksk, sizeof ksk) != (long)p->sk_bytes) continue;
            entries++;
            uint8_t r[32 + 64 + 16];
            drbg_init(seed);
            drbg_randombytes(r, (size_t)(p->lensec + p->seedse + 16));
            frodo_keygen(p, r, r + p->lensec, r + p->lensec + p->seedse, pk, sk);
            pk_ok += !memcmp(pk, kpk, p->pk_bytes);
            sk_ok += !memcmp(sk, ksk, p->sk_bytes);
            int st = frodo_structure(p, ksk, dg) == 0;
            st_ok += st;
            int all = st;
            for (int ci = 0; ci < 3; ci++) {
                int cls;
                size_t L = frec_encode(p, &cods[ci], ksk, dg, st, rec, &cls);
                all &= frec_decode(p, &cods[ci], rec, L, back) == (long)p->sk_bytes && !memcmp(back, ksk, p->sk_bytes);
            }
            rt_ok += all;
            have_seed = have_pk = 0;
        }
    }
    fclose(f);
    printf("fkat %s: entries %ld, pk_match %ld, sk_match %ld, structured %ld, codec_roundtrip %ld\n", p->name, entries, pk_ok, sk_ok, st_ok, rt_ok);
    return (entries >= 100 && pk_ok == entries && sk_ok == entries && st_ok == entries && rt_ok == entries) ? 0 : 3;
}

static int mode_ftune(int argc, char **argv) {
    if (argc < 6) return 2;
    const frodo_params *p = frodo_by_name(argv[2]);
    if (!p) return 2;
    long start = atol(argv[3]), count = atol(argv[4]);
    FILE *o = fopen(argv[5], "w");
    if (!o) return 1;
    static uint8_t pk[FRODO_SK_MAX], sk[FRODO_SK_MAX], dg[FRODO_MAXN], s[2 * FRODO_MAXN + 16];
    long hist[2][32] = {{0}};
    int N = frodo_ndigits(p), nn = N / 2;
    fprintf(o, "idx,struct_ok,rans_len\n");
    for (long i = start; i < start + count; i++) {
        make_frodo_key(p, (uint64_t)i, pk, sk);
        int st = frodo_structure(p, sk, dg) == 0;
        long rl = -1;
        if (st) { rl = (long)frans_stream(p, dg, s); for (int t = 0; t < N; t++) hist[t >= nn][dg[t]]++; }
        fprintf(o, "%ld,%d,%ld\n", i, st, rl);
    }
    fclose(o);
    char hp[1200];
    snprintf(hp, sizeof hp, "%s.hist.json", argv[5]);
    FILE *h = fopen(hp, "w");
    if (!h) return 1;
    fprintf(h, "{\"set\": \"%s\", \"d\": %d, \"S\": [", p->name, p->d);
    for (int v = 0; v <= 2 * p->d; v++) fprintf(h, "%s%ld", v ? ", " : "", hist[0][v]);
    fprintf(h, "], \"E\": [");
    for (int v = 0; v <= 2 * p->d; v++) fprintf(h, "%s%ld", v ? ", " : "", hist[1][v]);
    fprintf(h, "]}\n");
    fclose(h);
    return 0;
}

static void hash_update(uint8_t hsh[32], const uint8_t *rec, size_t len) {
    uint8_t *buf = malloc(36 + len);
    memcpy(buf, hsh, 32);
    for (int b = 0; b < 4; b++) buf[32 + b] = (uint8_t)(len >> (8 * b));
    memcpy(buf + 36, rec, len);
    sha3_256(hsh, buf, 36 + len);
    free(buf);
}

static int mode_feval(int argc, char **argv) {
    if (argc < 6) return 2;
    static fconfig cf;
    if (fconfig_read(&cf, argv[2])) { fprintf(stderr, "bad frodo config\n"); return 1; }
    const frodo_params *p = cf.p;
    long start = atol(argv[3]), count = atol(argv[4]);
    FILE *o = fopen(argv[5], "w");
    if (!o) return 1;
    FILE *raw = NULL;
    long rawc = 0;
    if (argc >= 8) { raw = fopen(argv[6], "wb"); rawc = atol(argv[7]); if (!raw) return 1; }
    static uint8_t pk[FRODO_SK_MAX], sk[FRODO_SK_MAX], back[FRODO_SK_MAX], dg[FRODO_MAXN], rec[FREC_MAX];
    unsigned long long sum[8] = {0}, cnt[8][3] = {{0}};
    size_t mx[8] = {0};
    long fail[8] = {0}, st_fail = 0, total_fail = 0;
    uint8_t hsh[8][32];
    memset(hsh, 0, sizeof hsh);
    fprintf(o, "idx,struct_ok");
    for (int j = 0; j < cf.nc; j++) fprintf(o, ",%s_len,%s_cls,%s_ok", cf.c[j].name, cf.c[j].name, cf.c[j].name);
    fprintf(o, "\n");
    for (long i = start; i < start + count; i++) {
        make_frodo_key(p, (uint64_t)i, pk, sk);
        if (raw && i - start < rawc) { uint64_t ix = (uint64_t)i; fwrite(&ix, 8, 1, raw); fwrite(sk, 1, p->sk_bytes, raw); }
        int st = frodo_structure(p, sk, dg) == 0;
        if (!st) st_fail++;
        fprintf(o, "%ld,%d", i, st);
        for (int j = 0; j < cf.nc; j++) {
            int cls;
            size_t L = frec_encode(p, &cf.c[j], sk, dg, st, rec, &cls);
            long d = frec_decode(p, &cf.c[j], rec, L, back);
            int ok = d == (long)p->sk_bytes && !memcmp(back, sk, p->sk_bytes);
            if (!ok) { fail[j]++; total_fail++; }
            sum[j] += L;
            if (L > mx[j]) mx[j] = L;
            cnt[j][cls < 0 ? 2 : cls]++;
            hash_update(hsh[j], rec, L);
            fprintf(o, ",%zu,%d,%d", L, cls, ok);
        }
        fprintf(o, "\n");
    }
    fclose(o);
    if (raw) fclose(raw);
    char sp[1200];
    snprintf(sp, sizeof sp, "%s.summary.json", argv[5]);
    FILE *js = fopen(sp, "w");
    if (!js) return 1;
    fprintf(js, "{\"set\": \"%s\", \"start\": %ld, \"count\": %ld, \"struct_fail\": %ld, \"codecs\": [\n", p->name, start, count, st_fail);
    for (int j = 0; j < cf.nc; j++) {
        char hx[65];
        for (int b = 0; b < 32; b++) sprintf(hx + 2 * b, "%02x", hsh[j][b]);
        fprintf(js, "  {\"name\": \"%s\", \"class_counts\": [%llu, %llu, %llu], \"sum_bytes\": %llu, \"max_bytes\": %zu, \"reconstruction_failures\": %ld, \"record_hash_chain\": \"%s\"}%s\n",
                cf.c[j].name, cnt[j][0], cnt[j][1], cnt[j][2], sum[j], mx[j], fail[j], hx, j + 1 < cf.nc ? "," : "");
    }
    fprintf(js, "]}\n");
    fclose(js);
    fprintf(stderr, "feval %s [%ld, %ld): reconstruction failures = %ld, unstructured = %ld\n", p->name, start, start + count, total_fail, st_fail);
    return total_fail ? 3 : 0;
}

static int mode_ftime(int argc, char **argv) {
    if (argc < 8) return 2;
    static fconfig cf;
    if (fconfig_read(&cf, argv[2])) return 1;
    const frodo_params *p = cf.p;
    int cpu = atoi(argv[3]), reps = atoi(argv[6]);
    long start = atol(argv[4]), count = atol(argv[5]);
    double hz = pin_and_calibrate(cpu);
    static uint8_t pk[FRODO_SK_MAX], back[FRODO_SK_MAX], dg[FRODO_MAXN], rec[FREC_MAX];
    uint8_t **sks = malloc(sizeof(uint8_t *) * count);
    for (long i = 0; i < count; i++) { sks[i] = malloc(p->sk_bytes); make_frodo_key(p, (uint64_t)(start + i), pk, sks[i]); }
    FILE *o = fopen(argv[7], "w");
    if (!o) return 1;
    long fail = 0;
    fprintf(o, "# tsc_hz=%.0f cpu=%d set=%s start=%ld count=%ld reps=%d\n", hz, cpu, p->name, start, count, reps);
    fprintf(o, "rep,codec,idx,len,enc_ticks,dec_ticks\n");
    for (int rep = 0; rep <= reps; rep++)
        for (int j = 0; j < cf.nc; j++)
            for (long i = 0; i < count; i++) {
                int cls;
                uint64_t a0 = ticks();
                int st = frodo_structure(p, sks[i], dg) == 0;
                size_t L = frec_encode(p, &cf.c[j], sks[i], dg, st, rec, &cls);
                uint64_t a1 = ticks();
                long d = frec_decode(p, &cf.c[j], rec, L, back);
                uint64_t a2 = ticks();
                if (d != (long)p->sk_bytes || memcmp(back, sks[i], p->sk_bytes)) fail++;
                fprintf(o, "%d,%s,%ld,%zu,%llu,%llu\n", rep, cf.c[j].name, start + i, L, (unsigned long long)(a1 - a0), (unsigned long long)(a2 - a1));
            }
    fprintf(o, "# failures=%ld\n", fail);
    fclose(o);
    fprintf(stderr, "ftime %s: failures = %ld\n", p->name, fail);
    return fail ? 3 : 0;
}

int main(int argc, char **argv) {
    master_init();
    fmaster_init();
    if (argc < 2) { fprintf(stderr, "usage: see the header of e9.c\n"); return 2; }
    const char *m = argv[1];
    if (!strcmp(m, "ctcheck")) return mode_ctcheck(argc, argv);
    if (!strcmp(m, "cttime")) return mode_cttime(argc, argv);
    if (!strcmp(m, "dudect")) return mode_dudect(argc, argv);
    if (!strcmp(m, "fselftest")) return mode_fselftest();
    if (!strcmp(m, "fkat")) return mode_fkat(argc, argv);
    if (!strcmp(m, "ftune")) return mode_ftune(argc, argv);
    if (!strcmp(m, "feval")) return mode_feval(argc, argv);
    if (!strcmp(m, "ftime")) return mode_ftime(argc, argv);
    fprintf(stderr, "unknown mode\n");
    return 2;
}
