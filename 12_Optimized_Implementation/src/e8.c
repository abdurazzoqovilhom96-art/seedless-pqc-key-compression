/* Campaign E8 harness: B4 (type-class layered one-to-one code) versus R-PAD (padded exact-model rANS) on expanded
 * ML-KEM-768 / ML-KEM-1024 decapsulation keys. Prepared 2026-12-05. MUST NOT be run before approval A3 (APPROVAL_RECORD.md).
 *
 * Usage:
 *   e8 selftest <cfg>                                     unit, boundary, canonicity and record-level tests
 *   e8 tune  <768|1024> <start> <count> <out.csv>          per key: idx, keygen_ok, struct_ok, b, c, rans_len
 *   e8 eval  <cfg> <start> <count> <out.csv> [<dump.bin> <dump_count>]
 *   e8 time  <cfg> <cpu> <start> <count> <reps> <out.csv>  decode/encode ticks (rep 0 = warm-up)
 *   e8 mem   <cfg> <codec name | none> <start> <count>     peak working set of one codec in its own process (JSON on stdout)
 *
 * Key i of parameter set S (not an operational key; deterministic research corpus):
 *   (d || z) = SHAKE256( SHAKE256("RRC-E8-master-2026-12-05", 32) || S.name || le64(i), 64 ),  (ek, dk) = KeyGen_internal(d, z).
 * Config file lines: "set ML-KEM-768" | "codec <name> B4 <table path>" | "codec <name> RPAD <l1,l2,...>" | "codec <name> B1".
 * Record (B4 / R-PAD) = header ((variant << 4) | set id) || rho (32) || z (32) || body; variant 5 = B4, 6 = R-PAD;
 * escape record = set id || dk. The decoder is given the record and its length. NOT constant-time (B4, R-PAD). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <psapi.h>
#include <x86intrin.h>
#include "rrc.h"
#include "b4.h"
#include "keccak.h"

enum { K_B1 = 0, K_B4 = 1, K_RPAD = 2 };
#define MAXC 12
#define REC_MAX 3300

typedef struct {
    char name[48];
    int kind;
    char arg[1024];
    b4_table t;
    rpad_cfg r;
    int loaded, ncls;
    int rec_len[B4_MAX_LAYERS + 1];
} codec;

typedef struct { const mlkem_params *p; int N, k; size_t dkb; int nc; codec c[MAXC]; } config;

static inline uint64_t ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }

/* ---------------- deterministic key corpus ---------------- */
static uint8_t MASTER[32], MASTER_ST[32];
static void masters_init(void) {
    const char *ms = "RRC-E8-master-2026-12-05", *st = "RRC-E8-selftest-2026-12-05";
    shake256(MASTER, 32, (const uint8_t *)ms, strlen(ms));
    shake256(MASTER_ST, 32, (const uint8_t *)st, strlen(st));
}
static void key_seed(uint8_t out[64], const uint8_t master[32], const char *name, uint64_t i) {
    uint8_t in[64];
    size_t L = strlen(name);
    memcpy(in, master, 32);
    memcpy(in + 32, name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(i >> (8 * b));
    shake256(out, 64, in, 32 + L + 8);
}
static int make_key(const mlkem_params *p, const uint8_t master[32], uint64_t i, uint8_t *ek, uint8_t *dk) {
    uint8_t sd[64];
    key_seed(sd, master, p->name, i);
    return mlkem_keygen_internal(p, sd, sd + 32, ek, dk);
}

/* ---------------- configuration ---------------- */
static const mlkem_params *set_by_name(const char *s) {
    if (!strcmp(s, "ML-KEM-768") || !strcmp(s, "768")) return &MLKEM768;
    if (!strcmp(s, "ML-KEM-1024") || !strcmp(s, "1024")) return &MLKEM1024;
    return NULL;
}
static void trim(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
}
static char *next_token(char **q) {
    char *t = *q;
    while (**q && **q != ' ') (*q)++;
    if (**q) *(*q)++ = 0;
    while (**q == ' ') (*q)++;
    return t;
}

static int codec_load(config *cf, codec *c) {
    if (c->loaded) return 0;
    if (c->kind == K_B1) {
        c->ncls = 1;
        c->rec_len[0] = (int)rrc_kem_code_bytes(cf->p);
    } else if (c->kind == K_B4) {
        if (b4_load(&c->t, c->arg)) { fprintf(stderr, "cannot load or verify B4 table '%s'\n", c->arg); return -1; }
        if (c->t.N != cf->N || c->t.R != (int)radix5_body_bytes(cf->N)) { fprintf(stderr, "B4 table '%s' does not match the set\n", c->arg); return -1; }
        c->ncls = c->t.m + 1;
        for (int j = 0; j < c->t.m; j++) c->rec_len[j] = 65 + c->t.L[j];
        c->rec_len[c->t.m] = 65 + c->t.R;
    } else {
        char tmp[1024];
        c->r.N = cf->N;
        c->r.R = (int)radix5_body_bytes(cf->N);
        c->r.m = 0;
        strncpy(tmp, c->arg, sizeof tmp - 1);
        tmp[sizeof tmp - 1] = 0;
        for (char *tok = strtok(tmp, ","); tok; tok = strtok(NULL, ",")) {
            if (c->r.m >= B4_MAX_LAYERS) return -1;
            c->r.L[c->r.m++] = atoi(tok);
        }
        if (c->r.m < 1) return -1;
        c->ncls = c->r.m + 1;
        for (int j = 0; j < c->r.m; j++) c->rec_len[j] = 65 + c->r.L[j];
        c->rec_len[c->r.m] = 65 + c->r.R;
    }
    for (int j = 1; j < c->ncls; j++)
        if (c->rec_len[j] <= c->rec_len[j - 1]) { fprintf(stderr, "codec %s: lengths not increasing\n", c->name); return -1; }
    if (c->kind != K_B1 && c->rec_len[0] <= 65 + 4) { fprintf(stderr, "codec %s: length too small\n", c->name); return -1; }
    if (c->rec_len[c->ncls - 1] >= (int)(1 + cf->dkb)) { fprintf(stderr, "codec %s: collides with escape\n", c->name); return -1; }
    c->loaded = 1;
    return 0;
}

static int config_read(config *cf, const char *path, const char *only) {
    memset(cf, 0, sizeof *cf);
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cannot open config '%s'\n", path); return -1; }
    char line[1400];
    int bad = 0;
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        if (!strncmp(line, "set ", 4)) { cf->p = set_by_name(line + 4); if (!cf->p) bad = 1; continue; }
        if (!strncmp(line, "codec ", 6)) {
            if (cf->nc >= MAXC) { bad = 1; break; }
            char *q = line + 6;
            char *nm = next_token(&q), *kd = next_token(&q);
            codec *c = &cf->c[cf->nc];
            memset(c, 0, sizeof *c);
            if (strlen(nm) >= sizeof c->name || strlen(q) >= sizeof c->arg) { bad = 1; break; }   /* never truncate silently */
            memcpy(c->name, nm, strlen(nm) + 1);
            memcpy(c->arg, q, strlen(q) + 1);
            c->kind = !strcmp(kd, "B1") ? K_B1 : !strcmp(kd, "B4") ? K_B4 : !strcmp(kd, "RPAD") ? K_RPAD : -1;
            if (c->kind < 0) { bad = 1; break; }
            if (only && strcmp(only, c->name)) continue;
            cf->nc++;
            continue;
        }
        bad = 1;
        break;
    }
    fclose(f);
    if (bad || !cf->p) { fprintf(stderr, "bad config '%s'\n", path); return -1; }
    cf->k = cf->p->k;
    cf->N = 512 * cf->k;
    cf->dkb = mlkem_dk_bytes(cf->p);
    for (int i = 0; i < cf->nc; i++)
        if (codec_load(cf, &cf->c[i])) return -1;
    return 0;
}

/* ---------------- records ---------------- */
/* digits/struct_ok must come from rrc_kem_structure(dk). Returns record length; *cls = -1 for an escape record. */
static size_t rec_encode(const config *cf, const codec *c, const uint8_t *dk, const uint8_t *digits, int struct_ok, uint8_t *out, int *cls) {
    int k = cf->k;
    if (c->kind == K_B1) {
        size_t L = rrc_kem_encode_dk(cf->p, dk, out);
        *cls = (out[0] >> 4) ? 0 : -1;
        return L;
    }
    if (!struct_ok) {
        out[0] = (uint8_t)(k - 1);
        memcpy(out + 1, dk, cf->dkb);
        *cls = -1;
        return 1 + cf->dkb;
    }
    out[0] = (uint8_t)(((c->kind == K_B4 ? 5 : 6) << 4) | (k - 1));
    memcpy(out + 1, dk + 768 * k, 32);
    memcpy(out + 33, dk + 768 * k + 64, 32);
    size_t L = c->kind == K_B4 ? b4_encode(&c->t, digits, out + 65, cls) : rpad_encode(&c->r, digits, out + 65, cls);
    return 65 + L;
}

static int rec_class(const codec *c, size_t len) {
    for (int j = 0; j < c->ncls; j++) if ((size_t)c->rec_len[j] == len) return j;
    return -1;
}

/* inner decode only: body -> digits (strict / canonical). Returns 0 or -1. */
static int rec_decode_inner(const codec *c, const uint8_t *rec, size_t len, uint8_t *digits) {
    int j = rec_class(c, len);
    if (j < 0) return -1;
    return c->kind == K_B4 ? b4_decode(&c->t, j, rec + 65, len - 65, digits, 1) : rpad_decode(&c->r, j, rec + 65, len - 65, digits, 1);
}

/* full strict decode: record -> dk. Returns dk length or -1. */
static long rec_decode(const config *cf, const codec *c, const uint8_t *rec, size_t len, uint8_t *dk) {
    int k = cf->k;
    if (c->kind == K_B1) return rrc_kem_decode_dk(cf->p, rec, len, dk, 1);
    if (len < 1 || (rec[0] & 15) != k - 1) return -1;
    if ((rec[0] >> 4) == 0) {
        uint8_t tmp[2048];
        if (len != 1 + cf->dkb) return -1;
        if (rrc_kem_structure(cf->p, rec + 1, tmp) == 0) return -1;   /* canonical: structured dk has a shorter record */
        memcpy(dk, rec + 1, cf->dkb);
        return (long)cf->dkb;
    }
    if ((rec[0] >> 4) != (c->kind == K_B4 ? 5 : 6)) return -1;
    uint8_t digits[2048];
    if (rec_decode_inner(c, rec, len, digits)) return -1;
    if (rrc_kem_rebuild_from_digits(cf->p, rec + 1, rec + 33, digits, dk)) return -1;
    return (long)cf->dkb;
}

static void hash_update(uint8_t h[32], const uint8_t *rec, size_t len) {
    static uint8_t buf[34 + REC_MAX];
    memcpy(buf, h, 32);
    buf[32] = (uint8_t)len;
    buf[33] = (uint8_t)(len >> 8);
    memcpy(buf + 34, rec, len);
    sha3_256(h, buf, 34 + len);
}
static void hex(char *out, const uint8_t *h, int n) { for (int i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", h[i]); }

/* ---------------- tune ---------------- */
static int mode_tune(int argc, char **argv) {
    if (argc < 6) return 2;
    const mlkem_params *p = set_by_name(argv[2]);
    if (!p) return 2;
    long start = atol(argv[3]), count = atol(argv[4]);
    FILE *o = fopen(argv[5], "w");
    if (!o) return 1;
    int N = 512 * p->k;
    static uint8_t ek[1568], dk[3168], digits[2048], s[4200];
    fprintf(o, "idx,keygen_ok,struct_ok,b,c,rans_len\n");
    for (long i = start; i < start + count; i++) {
        int kg = make_key(p, MASTER, (uint64_t)i, ek, dk) == 0;
        int st = kg && rrc_kem_structure(p, dk, digits) == 0;
        int b = -1, c = -1;
        long rl = -1;
        if (st) { digits_class(digits, N, &b, &c); rl = (long)rans_stream(digits, N, s); }
        fprintf(o, "%ld,%d,%d,%d,%d,%ld\n", i, kg, st, b, c, rl);
    }
    fclose(o);
    return 0;
}

/* ---------------- eval ---------------- */
static int mode_eval(int argc, char **argv) {
    if (argc < 6) return 2;
    static config cf;
    if (config_read(&cf, argv[2], NULL)) return 1;
    long start = atol(argv[3]), count = atol(argv[4]);
    FILE *o = fopen(argv[5], "w");
    if (!o) return 1;
    FILE *dump = NULL;
    long dumpn = 0;
    if (argc >= 8) {
        dump = fopen(argv[6], "wb");
        dumpn = atol(argv[7]);
        if (!dump) return 1;
        fwrite("E8DUMP01", 1, 8, dump);
        uint32_t nc = (uint32_t)cf.nc;
        fwrite(&nc, 4, 1, dump);
        for (int j = 0; j < cf.nc; j++) { uint8_t L = (uint8_t)strlen(cf.c[j].name); fwrite(&L, 1, 1, dump); fwrite(cf.c[j].name, 1, L, dump); }
    }
    static uint8_t ek[1568], dk[3168], dk2[3168], digits[2048], s[4200], rec[REC_MAX];
    uint64_t sum[MAXC] = {0}, fails[MAXC] = {0}, cnt[MAXC][B4_MAX_LAYERS + 2];
    size_t maxlen[MAXC] = {0};
    uint8_t h[MAXC][32];
    memset(cnt, 0, sizeof cnt);
    memset(h, 0, sizeof h);
    long kg_fail = 0, struct_fail = 0;
    fprintf(o, "idx,keygen_ok,struct_ok,b,c,rans_len");
    for (int j = 0; j < cf.nc; j++) fprintf(o, ",%s_len,%s_cls,%s_ok", cf.c[j].name, cf.c[j].name, cf.c[j].name);
    fprintf(o, "\n");
    for (long i = start; i < start + count; i++) {
        int kg = make_key(cf.p, MASTER, (uint64_t)i, ek, dk) == 0;
        if (!kg) { kg_fail++; fprintf(o, "%ld,0,0,-1,-1,-1", i); for (int j = 0; j < cf.nc; j++) fprintf(o, ",0,-2,1"); fprintf(o, "\n"); continue; }
        int st = rrc_kem_structure(cf.p, dk, digits) == 0;
        int b = -1, c = -1;
        long rl = -1;
        if (st) { digits_class(digits, cf.N, &b, &c); rl = (long)rans_stream(digits, cf.N, s); } else struct_fail++;
        fprintf(o, "%ld,1,%d,%d,%d,%ld", i, st, b, c, rl);
        if (dump && i - start < dumpn) { uint64_t ii = (uint64_t)i; fwrite(&ii, 8, 1, dump); }
        for (int j = 0; j < cf.nc; j++) {
            int cls;
            size_t L = rec_encode(&cf, &cf.c[j], dk, digits, st, rec, &cls);
            long r = rec_decode(&cf, &cf.c[j], rec, L, dk2);
            int ok = r == (long)cf.dkb && memcmp(dk, dk2, cf.dkb) == 0;
            /* class must agree with the record length (the decoder's only class information) */
            if (cls >= 0 && rec_class(&cf.c[j], L) != cls) ok = 0;
            if (!ok) fails[j]++;
            sum[j] += L;
            if (L > maxlen[j]) maxlen[j] = L;
            cnt[j][cls < 0 ? cf.c[j].ncls : cls]++;
            hash_update(h[j], rec, L);
            if (dump && i - start < dumpn) { uint16_t L16 = (uint16_t)L; fwrite(&L16, 2, 1, dump); fwrite(rec, 1, L, dump); }
            fprintf(o, ",%zu,%d,%d", L, cls, ok);
        }
        fprintf(o, "\n");
    }
    fclose(o);
    if (dump) fclose(dump);
    char sp[1100];
    snprintf(sp, sizeof sp, "%s.summary.json", argv[5]);
    FILE *js = fopen(sp, "w");
    if (!js) return 1;
    fprintf(js, "{\"set\": \"%s\", \"start\": %ld, \"count\": %ld, \"keygen_fail\": %ld, \"struct_fail\": %ld, \"codecs\": [\n",
            cf.p->name, start, count, kg_fail, struct_fail);
    long total_fail = 0;
    for (int j = 0; j < cf.nc; j++) {
        char hx[65];
        hex(hx, h[j], 32);
        fprintf(js, "  {\"name\": \"%s\", \"record_lengths\": [", cf.c[j].name);
        for (int q = 0; q < cf.c[j].ncls; q++) fprintf(js, "%s%d", q ? ", " : "", cf.c[j].rec_len[q]);
        fprintf(js, "], \"class_counts\": [");
        for (int q = 0; q <= cf.c[j].ncls; q++) fprintf(js, "%s%llu", q ? ", " : "", (unsigned long long)cnt[j][q]);
        fprintf(js, "], \"sum_bytes\": %llu, \"max_bytes\": %zu, \"reconstruction_failures\": %llu, \"record_hash_chain\": \"%s\"}%s\n",
                (unsigned long long)sum[j], maxlen[j], (unsigned long long)fails[j], hx, j + 1 < cf.nc ? "," : "");
        total_fail += (long)fails[j];
    }
    fprintf(js, "]}\n");
    fclose(js);
    fprintf(stderr, "eval %s [%ld, %ld): reconstruction failures = %ld\n", cf.p->name, start, start + count, total_fail);
    return total_fail ? 3 : 0;
}

/* ---------------- time ---------------- */
static uint64_t xs_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xs(void) { xs_state ^= xs_state >> 12; xs_state ^= xs_state << 25; xs_state ^= xs_state >> 27; return xs_state * 0x2545F4914F6CDD1DULL; }

static int mode_time(int argc, char **argv) {
    if (argc < 8) return 2;
    static config cf;
    if (config_read(&cf, argv[2], NULL)) return 1;
    int cpu = atoi(argv[3]);
    long start = atol(argv[4]), count = atol(argv[5]);
    int reps = atoi(argv[6]);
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
    double tsc_hz = (double)(t1 - t0) / ((double)(c1.QuadPart - c0.QuadPart) / (double)fq.QuadPart);
    size_t dkb = cf.dkb;
    uint8_t *dks = malloc(dkb * (size_t)count), *recs = malloc((size_t)REC_MAX * cf.nc * (size_t)count);
    uint16_t *lens = malloc(sizeof(uint16_t) * cf.nc * (size_t)count);
    int8_t *clss = malloc((size_t)cf.nc * (size_t)count);
    size_t nres = (size_t)(reps + 1) * cf.nc * (size_t)count;
    uint64_t *te = malloc(8 * nres), *tf = malloc(8 * nres), *ti = malloc(8 * nres);
    if (!dks || !recs || !lens || !clss || !te || !tf || !ti) return 1;
    static uint8_t ek[1568], digits[2048], dk2[3168], rec[REC_MAX];
    for (long i = 0; i < count; i++) {
        uint8_t *dk = dks + dkb * (size_t)i;
        if (make_key(cf.p, MASTER, (uint64_t)(start + i), ek, dk)) return 1;
        int st = rrc_kem_structure(cf.p, dk, digits) == 0;
        for (int j = 0; j < cf.nc; j++) {
            int cls;
            size_t L = rec_encode(&cf, &cf.c[j], dk, digits, st, recs + ((size_t)i * cf.nc + j) * REC_MAX, &cls);
            lens[(size_t)i * cf.nc + j] = (uint16_t)L;
            clss[(size_t)i * cf.nc + j] = (int8_t)cls;
        }
    }
    long fail = 0;
    int order[MAXC];
    for (int rep = 0; rep <= reps; rep++) {
        for (int j = 0; j < cf.nc; j++) order[j] = j;
        for (int j = cf.nc - 1; j > 0; j--) { int q = (int)(xs() % (uint64_t)(j + 1)), tmp = order[j]; order[j] = order[q]; order[q] = tmp; }
        for (int oj = 0; oj < cf.nc; oj++) {
            int j = order[oj];
            codec *c = &cf.c[j];
            for (long i = 0; i < count; i++) {
                const uint8_t *dk = dks + dkb * (size_t)i;
                const uint8_t *r = recs + ((size_t)i * cf.nc + j) * REC_MAX;
                size_t L = lens[(size_t)i * cf.nc + j], idx = ((size_t)rep * cf.nc + j) * (size_t)count + (size_t)i;
                int cls;
                /* encode: dk -> record (includes the structure test, as in deployment) */
                uint64_t a0 = ticks();
                int st = rrc_kem_structure(cf.p, dk, digits) == 0;
                size_t L2 = rec_encode(&cf, c, dk, digits, st, rec, &cls);
                uint64_t a1 = ticks();
                long d = rec_decode(&cf, c, r, L, dk2);
                uint64_t a2 = ticks();
                uint64_t a3 = a2, a4 = a2;
                if (c->kind != K_B1 && (r[0] >> 4)) {
                    a3 = ticks();
                    rec_decode_inner(c, r, L, digits);
                    a4 = ticks();
                }
                te[idx] = a1 - a0;
                tf[idx] = a2 - a1;
                ti[idx] = a4 - a3;
                if (d != (long)dkb || memcmp(dk2, dk, dkb) || L2 != L || memcmp(rec, r, L)) fail++;
            }
        }
    }
    FILE *o = fopen(argv[7], "w");
    if (!o) return 1;
    fprintf(o, "# tsc_hz=%.0f cpu=%d set=%s start=%ld count=%ld reps=%d failures=%ld\n", tsc_hz, cpu, cf.p->name, start, count, reps, fail);
    fprintf(o, "rep,codec,idx,cls,len,enc_ticks,dec_full_ticks,dec_inner_ticks\n");
    for (int rep = 0; rep <= reps; rep++)
        for (int j = 0; j < cf.nc; j++)
            for (long i = 0; i < count; i++) {
                size_t idx = ((size_t)rep * cf.nc + j) * (size_t)count + (size_t)i;
                fprintf(o, "%d,%s,%ld,%d,%u,%llu,%llu,%llu\n", rep, cf.c[j].name, start + i, clss[(size_t)i * cf.nc + j], lens[(size_t)i * cf.nc + j],
                        (unsigned long long)te[idx], (unsigned long long)tf[idx], (unsigned long long)ti[idx]);
            }
    fclose(o);
    fprintf(stderr, "time %s: failures = %ld, TSC %.0f Hz\n", cf.p->name, fail, tsc_hz);
    return fail ? 3 : 0;
}

/* ---------------- mem ---------------- */
static void pmc_get(PROCESS_MEMORY_COUNTERS *m) { memset(m, 0, sizeof *m); GetProcessMemoryInfo(GetCurrentProcess(), m, sizeof *m); }

static int mode_mem(int argc, char **argv) {
    if (argc < 6) return 2;
    PROCESS_MEMORY_COUNTERS m0, m1, m2;
    pmc_get(&m0);
    static config cf;
    int none = !strcmp(argv[3], "none");
    if (config_read(&cf, argv[2], none ? "\x01" : argv[3])) return 1;
    if (!none && cf.nc != 1) { fprintf(stderr, "codec '%s' not found\n", argv[3]); return 1; }
    pmc_get(&m1);
    long start = atol(argv[4]), count = atol(argv[5]), fail = 0;
    static uint8_t ek[1568], dk[3168], dk2[3168], digits[2048], rec[REC_MAX];
    for (long i = start; i < start + count; i++) {
        if (make_key(cf.p, MASTER, (uint64_t)i, ek, dk)) continue;
        int st = rrc_kem_structure(cf.p, dk, digits) == 0;
        if (none) continue;
        int cls;
        size_t L = rec_encode(&cf, &cf.c[0], dk, digits, st, rec, &cls);
        long d = rec_decode(&cf, &cf.c[0], rec, L, dk2);
        if (d != (long)cf.dkb || memcmp(dk, dk2, cf.dkb)) fail++;
    }
    pmc_get(&m2);
    printf("{\"set\": \"%s\", \"codec\": \"%s\", \"count\": %ld, \"failures\": %ld, \"table_bytes\": %zu, "
           "\"peak_ws_start\": %zu, \"peak_ws_after_load\": %zu, \"peak_ws_end\": %zu, \"peak_pagefile_end\": %zu}\n",
           cf.p->name, argv[3], count, fail, none ? (size_t)0 : cf.c[0].t.table_bytes, (size_t)m0.PeakWorkingSetSize,
           (size_t)m1.PeakWorkingSetSize, (size_t)m2.PeakWorkingSetSize, (size_t)m2.PeakPagefileUsage);
    return fail ? 3 : 0;
}

/* ---------------- selftest ---------------- */
static long st_fail = 0, st_pass = 0;
#define CHECK(cond, ...) do { if (cond) st_pass++; else { st_fail++; fprintf(stderr, "FAIL: " __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static void cbd_digits(uint8_t *d, int n) {
    for (int i = 0; i < n; i++) {
        uint64_t r = xs();
        int x = (int)(r & 1) + (int)((r >> 1) & 1) - (int)((r >> 2) & 1) - (int)((r >> 3) & 1);
        d[i] = (uint8_t)(2 - x);
    }
}
static void unif_digits(uint8_t *d, int n) { for (int i = 0; i < n; i++) d[i] = (uint8_t)(xs() % 5); }

static void st_radix(int n) {
    static uint8_t d[2048], d2[2048], body[700];
    size_t R = radix5_body_bytes(n);
    for (int t = 0; t < 300; t++) {
        if (t == 0) memset(d, 4, (size_t)n); else if (t == 1) memset(d, 0, (size_t)n); else unif_digits(d, n);
        size_t L = radix5_pack(d, n, body);
        CHECK(L == R && radix5_unpack(body, L, n, d2) == 0 && !memcmp(d, d2, (size_t)n), "radix roundtrip n=%d t=%d", n, t);
    }
    bn lim; bn_from_u64(&lim, 1);
    for (int i = 0; i < n; i++) bn_mul_u64(&lim, &lim, 5);
    CHECK(bn_to_bytes_le(&lim, body, R) == 0 && radix5_unpack(body, R, n, d2) != 0, "radix rejects 5^n (n=%d)", n);
    CHECK(radix5_unpack(body, R - 1, n, d2) != 0, "radix rejects wrong length (n=%d)", n);
}

static void st_b4(const config *cf, const codec *c) {
    int N = cf->N, m = c->t.m;
    static uint8_t d[2048], d2[2048], body[700], body2[700];
    long cc[B4_MAX_LAYERS + 1] = {0};
    for (int t = 0; t < 3000; t++) {
        if (t == 0) memset(d, 2, (size_t)N);            /* all-zero coefficients: the most probable vector */
        else if (t == 1) memset(d, 0, (size_t)N);       /* all +2 */
        else if (t == 2) memset(d, 4, (size_t)N);       /* all -2 */
        else if (t == 3) for (int i = 0; i < N; i++) d[i] = (uint8_t)(i & 1 ? 1 : 3);
        else if (t < 40) unif_digits(d, N);
        else cbd_digits(d, N);
        int cls, cls2;
        size_t L = b4_encode(&c->t, d, body, &cls);
        cc[cls]++;
        CHECK(cls >= 0 && cls <= m && L == (size_t)(cls < m ? c->t.L[cls] : c->t.R), "%s: length/class t=%d", c->name, t);
        CHECK(b4_decode(&c->t, cls, body, L, d2, 1) == 0 && !memcmp(d, d2, (size_t)N), "%s: roundtrip t=%d cls=%d", c->name, t, cls);
        if (cls < m) {  /* the same vector must not be accepted in the radix class (canonicity) */
            size_t R = radix5_pack(d, N, body2);
            CHECK(b4_decode(&c->t, m, body2, R, d2, 1) != 0, "%s: radix class accepts compact vector", c->name);
        }
        (void)cls2;
    }
    fprintf(stderr, "  %s class counts (3000 test vectors):", c->name);
    for (int j = 0; j <= m; j++) fprintf(stderr, " %ld", cc[j]);
    fprintf(stderr, "\n");
    for (int j = 0; j < m; j++) {
        int L = c->t.L[j], cls;
        bn v;
        /* rank 0 and rank size-1 decode and re-encode to themselves; rank size is rejected */
        memset(body, 0, (size_t)L);
        CHECK(b4_decode(&c->t, j, body, (size_t)L, d2, 1) == 0 && b4_encode(&c->t, d2, body2, &cls) == (size_t)L && cls == j && !memcmp(body, body2, (size_t)L),
              "%s: rank 0 of class %d", c->name, j);
        bn one; bn_from_u64(&one, 1);
        bn_sub(&v, &c->t.size[j], &one);
        bn_to_bytes_le(&v, body, (size_t)L);
        CHECK(b4_decode(&c->t, j, body, (size_t)L, d2, 1) == 0 && b4_encode(&c->t, d2, body2, &cls) == (size_t)L && cls == j && !memcmp(body, body2, (size_t)L),
              "%s: rank size-1 of class %d", c->name, j);
        if (bn_to_bytes_le(&c->t.size[j], body, (size_t)L) == 0) CHECK(b4_decode(&c->t, j, body, (size_t)L, d2, 1) != 0, "%s: rank size accepted (class %d)", c->name, j);
        CHECK(b4_decode(&c->t, j, body, (size_t)L - 1, d2, 1) != 0, "%s: wrong length accepted (class %d)", c->name, j);
        long acc = 0;
        for (int t = 0; t < 1000; t++) {   /* random bodies: rejected, or decoded to a vector that re-encodes identically */
            for (int i = 0; i < L; i++) body[i] = (uint8_t)xs();
            if (b4_decode(&c->t, j, body, (size_t)L, d2, 1) == 0) {
                acc++;
                CHECK(b4_encode(&c->t, d2, body2, &cls) == (size_t)L && cls == j && !memcmp(body, body2, (size_t)L), "%s: random body not canonical (class %d)", c->name, j);
            }
        }
        fprintf(stderr, "  %s class %d: %ld of 1000 random bodies valid\n", c->name, j, acc);
    }
}

static void st_rpad(const config *cf, const codec *c) {
    int N = cf->N, m = c->r.m;
    static uint8_t d[2048], d2[2048], body[700], body2[700], s[4200];
    long cc[B4_MAX_LAYERS + 1] = {0};
    int did_pad = 0, did_skip = 0;
    for (int t = 0; t < 3000; t++) {
        if (t == 0) memset(d, 2, (size_t)N); else if (t < 20) unif_digits(d, N); else cbd_digits(d, N);
        int cls, cls2;
        size_t L = rpad_encode(&c->r, d, body, &cls);
        cc[cls]++;
        CHECK(rpad_decode(&c->r, cls, body, L, d2, 1) == 0 && !memcmp(d, d2, (size_t)N), "%s: roundtrip t=%d cls=%d", c->name, t, cls);
        if (cls < m) {
            size_t R = radix5_pack(d, N, body2);
            CHECK(rpad_decode(&c->r, m, body2, R, d2, 1) != 0, "%s: radix class accepts compact vector", c->name);
            size_t SL = rans_stream(d, N, s);
            if (SL < L && did_pad < 50) { body[L - 1] = 1; CHECK(rpad_decode(&c->r, cls, body, L, d2, 1) != 0, "%s: non-zero padding accepted", c->name); did_pad++; }
            if (cls + 1 < m && did_skip < 50) {   /* a stream that fits class cls must not be accepted in class cls+1 */
                size_t L1 = (size_t)c->r.L[cls + 1];
                memcpy(body2, s, SL);
                memset(body2 + SL, 0, L1 - SL);
                CHECK(rpad_decode(&c->r, cls + 1, body2, L1, d2, 1) != 0, "%s: class skip accepted", c->name);
                did_skip++;
            }
        }
        (void)cls2;
    }
    fprintf(stderr, "  %s class counts (3000 test vectors):", c->name);
    for (int j = 0; j <= m; j++) fprintf(stderr, " %ld", cc[j]);
    fprintf(stderr, "\n");
    for (int j = 0; j < m; j++) {
        int L = c->r.L[j], cls;
        long acc = 0;
        for (int t = 0; t < 1000; t++) {
            for (int i = 0; i < L; i++) body[i] = (uint8_t)xs();
            if (rpad_decode(&c->r, j, body, (size_t)L, d2, 1) == 0) {
                acc++;
                CHECK(rpad_encode(&c->r, d2, body2, &cls) == (size_t)L && cls == j && !memcmp(body, body2, (size_t)L), "%s: random body not canonical", c->name);
            }
        }
        fprintf(stderr, "  %s class %d: %ld of 1000 random bodies valid\n", c->name, j, acc);
    }
}

static void st_records(const config *cf) {
    static uint8_t ek[1568], dk[3168], dk2[3168], digits[2048], rec[REC_MAX];
    size_t dkb = cf->dkb;
    for (int t = 0; t < 12; t++) {
        int st;
        if (t < 8) { CHECK(make_key(cf->p, MASTER_ST, (uint64_t)t, ek, dk) == 0, "self-test keygen %d", t); }
        else if (t < 10) { for (size_t i = 0; i < dkb; i++) dk[i] = (uint8_t)xs(); }               /* arbitrary byte strings */
        else { make_key(cf->p, MASTER_ST, (uint64_t)t, ek, dk); dk[768 * cf->k + 40] ^= 1; }          /* wrong H(ek) */
        st = rrc_kem_structure(cf->p, dk, digits) == 0;
        CHECK(st == (t < 8), "structure decision t=%d", t);
        for (int j = 0; j < cf->nc; j++) {
            const codec *c = &cf->c[j];
            int cls;
            size_t L = rec_encode(cf, c, dk, digits, st, rec, &cls);
            CHECK(rec_decode(cf, c, rec, L, dk2) == (long)dkb && !memcmp(dk, dk2, dkb), "%s: record roundtrip t=%d", c->name, t);
            CHECK(st ? (L < 1 + dkb && rec_class(c, L) == cls) : (L == 1 + dkb && cls == -1), "%s: record length/class t=%d", c->name, t);
            if (st && c->kind != K_B1) {
                CHECK(rec_decode(cf, c, rec, L - 1, dk2) < 0, "%s: truncated record accepted", c->name);
                uint8_t h0 = rec[0];
                rec[0] = (uint8_t)((((c->kind == K_B4) ? 6 : 5) << 4) | (cf->k - 1));
                CHECK(rec_decode(cf, c, rec, L, dk2) < 0, "%s: wrong variant accepted", c->name);
                rec[0] = h0;
                uint8_t esc[REC_MAX];                       /* escape record of a structured dk is not canonical */
                esc[0] = (uint8_t)(cf->k - 1);
                memcpy(esc + 1, dk, dkb);
                CHECK(rec_decode(cf, c, esc, 1 + dkb, dk2) < 0, "%s: non-canonical escape accepted", c->name);
            }
        }
    }
}

static int mode_selftest(int argc, char **argv) {
    if (argc < 3) return 2;
    static config cf;
    if (config_read(&cf, argv[2], NULL)) return 1;
    st_radix(cf.N);
    for (int j = 0; j < cf.nc; j++) {
        if (cf.c[j].kind == K_B4) st_b4(&cf, &cf.c[j]);
        else if (cf.c[j].kind == K_RPAD) st_rpad(&cf, &cf.c[j]);
    }
    st_records(&cf);
    printf("selftest %s: %ld checks passed, %ld failed\n", cf.p->name, st_pass, st_fail);
    return st_fail ? 3 : 0;
}

int main(int argc, char **argv) {
    masters_init();
    if (argc < 2) goto usage;
    if (!strcmp(argv[1], "selftest")) return mode_selftest(argc, argv);
    if (!strcmp(argv[1], "tune")) return mode_tune(argc, argv);
    if (!strcmp(argv[1], "eval")) return mode_eval(argc, argv);
    if (!strcmp(argv[1], "time")) return mode_time(argc, argv);
    if (!strcmp(argv[1], "mem")) return mode_mem(argc, argv);
usage:
    fprintf(stderr, "usage: e8 selftest|tune|eval|time|mem ... (see the header of e8.c)\n");
    return 2;
}
