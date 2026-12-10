/* F05 (revision v2, 2026-12-09): sanitizer-instrumented robustness test of the record and body decoders.
 * Built with gcc -fsanitize=address,undefined (WSL, Linux) against the frozen library sources (commit 7b64949).
 * Inputs: random bodies, mutated valid bodies (bit flips), wrong lengths, boundary ranks, mutated headers, escape records.
 * Checks: (1) no sanitizer report; (2) reference B4 decoder and constant-time decoder agree on acceptance and digits;
 *         (3) canonicity: every accepted body or record re-encodes to exactly the same bytes.
 * Usage: fuzz <b4_768.bin> <b4_1024.bin> <iters_mlkem> <iters_frodo> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rrc.h"
#include "b4.h"
#include "b4ct.h"
#include "keccak.h"
#include "frodo.h"

static uint64_t xs_state = 0xD1B54A32D192ED03ULL;
static uint64_t xs(void) { xs_state ^= xs_state >> 12; xs_state ^= xs_state << 25; xs_state ^= xs_state >> 27; return xs_state * 0x2545F4914F6CDD1DULL; }
static const char MASTER[] = "RRC-F05-fuzz-2026-12-09";
static long fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; if (fails < 20) { fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } } while (0)

static void seed_bytes(const char *tag, uint64_t i, uint8_t *out, size_t len) {
    uint8_t in[128]; size_t a = strlen(MASTER), b = strlen(tag);
    memcpy(in, MASTER, a); memcpy(in + a, tag, b);
    for (int k = 0; k < 8; k++) in[a + b + k] = (uint8_t)(i >> (8 * k));
    shake256(out, len, in, a + b + 8);
}
static void mutate(uint8_t *x, size_t len) {
    int flips = 1 + (int)(xs() % 8);
    for (int f = 0; f < flips; f++) { size_t i = (size_t)(xs() % len); x[i] ^= (uint8_t)(1u << (xs() % 8)); }
}

/* ---------------------------------------------------------------- ML-KEM bodies (B4 / b4ct / R-PAD) and B1 records */
#define NK 64
static void fuzz_mlkem(const mlkem_params *p, const char *table, long iters) {
    static b4_table t; static b4ct c; rpad_cfg r;
    if (b4_load(&t, table) || b4ct_init(&c, &t)) { fprintf(stderr, "table load failed\n"); exit(2); }
    int N = t.N, m = t.m;
    memset(&r, 0, sizeof r); r.N = N; r.m = 1; r.R = (int)radix5_body_bytes(N); r.L[0] = (N == 1536) ? 400 : 531;   /* E8 cfg RPAD_m2 */
    static uint8_t ek[1568], dk[3168], dk2[3168], dg[NK][2048], d1[2048], d2[2048], b4b[NK][700], rpb[NK][700];
    static uint8_t b1rec[NK][800], body[800], body2[800], rec[800], rec2[800];
    int b4c[NK], rpc[NK]; size_t b4l[NK], rpl[NK], b1l[NK];
    uint64_t idx = 0;
    for (int k = 0; k < NK; k++) {
        uint8_t sd[64];
        do { seed_bytes(p->name, idx++, sd, 64); mlkem_keygen_internal(p, sd, sd + 32, ek, dk); } while (rrc_kem_structure(p, dk, dg[k]));
        if (k % 4 == 3) {                                   /* force some radix-class vectors: random digits outside class 1 */
            int cls; do { for (int i = 0; i < N; i++) dg[k][i] = (uint8_t)(xs() % 5); b4_encode(&t, dg[k], body, &cls); } while (cls != m);
        }
        b4l[k] = b4_encode(&t, dg[k], b4b[k], &b4c[k]);
        rpl[k] = rpad_encode(&r, dg[k], rpb[k], &rpc[k]);
        b1l[k] = rrc_kem_encode_dk(p, dk, b1rec[k]);
    }
    long acc_b4 = 0, acc_rp = 0, acc_b1 = 0, n_b4 = 0;
    for (long it = 0; it < iters; it++) {
        int k = (int)(xs() % NK), mode = (int)(xs() % 6), cls = (int)(xs() % (m + 1));
        size_t L = (size_t)(cls < m ? t.L[cls] : t.R);
        /* --- B4 body: reference vs constant-time decoder, canonicity --- */
        if (mode == 0) { for (size_t i = 0; i < L; i++) body[i] = (uint8_t)xs(); }
        else if (mode <= 2) { cls = b4c[k]; L = b4l[k]; memcpy(body, b4b[k], L); mutate(body, L); }
        else if (mode == 3) { cls = b4c[k]; L = b4l[k]; memcpy(body, b4b[k], L); }                     /* valid, unchanged */
        else if (mode == 4) {                                                                           /* boundary ranks of class 0 */
            cls = 0; L = (size_t)t.L[0];
            CHECK(bn_to_bytes_le(&t.size[0], body, L) == 0, "%s |C1| does not fit", p->name);         /* rank |C1| (invalid) */
            int which = (int)(xs() % 4);
            if (which == 1) { for (size_t i = 0; i < L; i++) { if (body[i]--) break; } }                /* |C1| - 1 (valid)  */
            if (which == 2) memset(body, 0, L);                                                          /* 0 (valid)         */
            if (which == 3) memset(body, 0xFF, L);                                                       /* 2^(8L) - 1        */
        } else { L = (size_t)(xs() % 700); for (size_t i = 0; i < L; i++) body[i] = (uint8_t)xs(); }   /* arbitrary length */
        int r1 = b4_decode(&t, cls, body, L, d1, 1);
        int r2 = b4ct_decode(&c, cls, body, L, d2);
        n_b4++;
        CHECK((r1 == 0) == (r2 == 0), "%s B4 ref/ct disagree cls=%d L=%zu mode=%d", p->name, cls, L, mode);
        if (r1 == 0 && r2 == 0) {
            acc_b4++;
            CHECK(!memcmp(d1, d2, (size_t)N), "%s B4 ref/ct digits differ", p->name);
            int c2; size_t L2 = b4_encode(&t, d1, body2, &c2);
            CHECK(c2 == cls && L2 == L && !memcmp(body, body2, L), "%s B4 accepted body not canonical (mode %d)", p->name, mode);
        }
        if (mode == 3) CHECK(r1 == 0 && !memcmp(d1, dg[k], (size_t)N), "%s B4 valid body rejected", p->name);
        /* --- R-PAD body --- */
        int rc = (int)(xs() % 2); size_t RL = (size_t)(rc == 0 ? r.L[0] : r.R);
        if (mode == 0 || mode == 5) { for (size_t i = 0; i < RL; i++) body[i] = (uint8_t)xs(); }
        else { rc = rpc[k]; RL = rpl[k]; memcpy(body, rpb[k], RL); if (mode != 3) mutate(body, RL); }
        if (rpad_decode(&r, rc, body, RL, d1, 1) == 0) {
            acc_rp++;
            int c2; size_t L2 = rpad_encode(&r, d1, body2, &c2);
            CHECK(c2 == rc && L2 == RL && !memcmp(body, body2, RL), "%s R-PAD accepted body not canonical (mode %d)", p->name, mode);
        } else CHECK(mode != 3, "%s R-PAD valid body rejected", p->name);
        /* --- B1 record (header, rho, z, radix of digits; escape on unstructured input) --- */
        size_t RLn = b1l[k]; memcpy(rec, b1rec[k], RLn);
        if (mode == 0) for (size_t i = 0; i < RLn; i++) rec[i] = (uint8_t)xs();
        else if (mode != 3) mutate(rec, RLn);
        long dl = rrc_kem_decode_dk(p, rec, RLn, dk2, 1);
        if (dl > 0) {
            acc_b1++;
            size_t L2 = rrc_kem_encode_dk(p, dk2, rec2);
            CHECK(L2 == RLn && !memcmp(rec, rec2, RLn), "%s B1 accepted record not canonical (mode %d)", p->name, mode);
        } else CHECK(mode != 3, "%s B1 valid record rejected", p->name);
    }
    printf("%s: iterations=%ld  B4 accepted=%ld/%ld  R-PAD accepted=%ld  B1 accepted=%ld\n", p->name, iters, acc_b4, n_b4, acc_rp, acc_b1);
    b4ct_free(&c); b4_free(&t);
}

/* ---------------------------------------------------------------- FrodoKEM records: copy of frec_encode / frec_decode (e9.c) */
enum { F_FB0 = 1, F_FB1 = 2, F_FRPAD = 3, F_FRANS = 4 };
typedef struct { char name[48]; int kind; long l1; } fcodec;
static size_t frec_encode(const frodo_params *p, const fcodec *c, const uint8_t *sk, const uint8_t *dg, int st, uint8_t *out, int *cls) {
    if (!st) { out[0] = p->sid; memcpy(out + 1, sk, p->sk_bytes); *cls = -1; return 1 + p->sk_bytes; }
    size_t h = 1 + (size_t)p->lensec + 16;
    out[0] = (uint8_t)((c->kind << 4) | p->sid);
    memcpy(out + 1, sk, (size_t)p->lensec + 16);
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
        if (frodo_structure(p, rec + 1, dg) == 0) return -1;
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
            if (frans_stream(p, dg, s) <= (size_t)c->l1) return -1;
        } else return -1;
    }
    if (frodo_rebuild(p, rec + 1, rec + 1 + p->lensec, dg, tmp)) return -1;
    memcpy(sk, tmp, p->sk_bytes);
    return (long)p->sk_bytes;
}

#define NF 6
static void fuzz_frodo(const frodo_params *p, long l1, long iters) {
    fcodec c = {"FRPAD", F_FRPAD, l1};
    static uint8_t pk[21520], sk[NF][FRODO_SK_MAX], sk2[FRODO_SK_MAX], dg[FRODO_MAXN], rec[NF][FRODO_SK_MAX + 64];
    static uint8_t x[FRODO_SK_MAX + 64], y[FRODO_SK_MAX + 64];
    size_t rl[NF];
    for (int k = 0; k < NF; k++) {
        uint8_t r[128]; seed_bytes(p->name, (uint64_t)k, r, sizeof r);
        frodo_keygen(p, r, r + p->lensec, r + p->lensec + p->seedse, pk, sk[k]);
        int cls, st = frodo_structure(p, sk[k], dg) == 0;
        CHECK(st, "%s honest key not structured", p->name);
        if (k == NF - 1) {                                  /* one long-class record: digits forced to the widest values */
            for (int i = 0; i < frodo_ndigits(p); i++) dg[i] = (uint8_t)(xs() % (2 * p->d + 1));
            CHECK(frodo_rebuild(p, sk[k], sk[k] + p->lensec, dg, sk2) == 0, "%s rebuild", p->name);
            memcpy(sk[k], sk2, p->sk_bytes);
        }
        rl[k] = frec_encode(p, &c, sk[k], dg, 1, rec[k], &cls);
        CHECK(frec_decode(p, &c, rec[k], rl[k], sk2) == (long)p->sk_bytes && !memcmp(sk2, sk[k], p->sk_bytes), "%s round trip", p->name);
    }
    long acc = 0, acc_esc = 0;
    for (long it = 0; it < iters; it++) {
        int k = (int)(xs() % NF), mode = (int)(xs() % 6);
        size_t L = rl[k];
        memcpy(x, rec[k], L);
        if (mode == 0) mutate(x + 1, L - 1);                                     /* body / copied fields */
        else if (mode == 1) x[0] ^= (uint8_t)(1u << (xs() % 8));                  /* header */
        else if (mode == 2) { L = (size_t)(xs() % (p->sk_bytes + 40)); for (size_t i = 1; i < L; i++) x[i] = (uint8_t)xs(); }
        else if (mode == 3) { x[0] = p->sid; memcpy(x + 1, sk[k], p->sk_bytes); L = 1 + p->sk_bytes; }   /* escape of a structured key */
        else if (mode == 4) { x[0] = p->sid; memcpy(x + 1, sk[k], p->sk_bytes); mutate(x + 1, p->sk_bytes); L = 1 + p->sk_bytes; }
        /* mode 5: valid record, unchanged */
        long r = frec_decode(p, &c, x, L, sk2);
        if (mode == 3) CHECK(r < 0, "%s escape of a structured key accepted", p->name);
        if (mode == 5) CHECK(r == (long)p->sk_bytes && !memcmp(sk2, sk[k], p->sk_bytes), "%s valid record rejected", p->name);
        if (r == (long)p->sk_bytes) {
            int cls, st = frodo_structure(p, sk2, dg) == 0;
            size_t L2 = frec_encode(p, &c, sk2, dg, st, y, &cls);
            CHECK(L2 == L && !memcmp(x, y, L), "%s accepted record not canonical (mode %d)", p->name, mode);
            if (st) acc++; else acc_esc++;
        }
    }
    printf("%s: iterations=%ld  accepted structured=%ld  accepted escape=%ld\n", p->name, iters, acc, acc_esc);
}

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: fuzz <b4_768.bin> <b4_1024.bin> <iters_mlkem> <iters_frodo>\n"); return 2; }
    long im = atol(argv[3]), iff = atol(argv[4]);
    fuzz_mlkem(&MLKEM768, argv[1], im);
    fuzz_mlkem(&MLKEM1024, argv[2], im);
    fuzz_frodo(&FRODO640, 4566, iff);
    fuzz_frodo(&FRODO976, 6414, iff);
    fuzz_frodo(&FRODO1344, 6946, iff);
    printf("TOTAL failures=%ld\n", fails);
    return fails ? 1 : 0;
}
