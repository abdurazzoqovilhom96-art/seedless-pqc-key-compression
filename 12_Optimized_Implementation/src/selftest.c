/* Differential tests (C vs Python reference / kyber-py) and C-only correctness campaign.
 * Usage: rrc_selftest <vectors_file> <keys_per_set_for_C_campaign> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rrc.h"
#include "keccak.h"

static long fails = 0, checks = 0;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; if (fails < 20) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } } } while (0)

static const mlkem_params *kem_by_name(const char *n) {
    if (!strcmp(n, "ML-KEM-512")) return &MLKEM512;
    if (!strcmp(n, "ML-KEM-768")) return &MLKEM768;
    if (!strcmp(n, "ML-KEM-1024")) return &MLKEM1024;
    return NULL;
}
static const mldsa_params *dsa_by_name(const char *n) {
    if (!strcmp(n, "ML-DSA-44")) return &MLDSA44;
    if (!strcmp(n, "ML-DSA-65")) return &MLDSA65;
    if (!strcmp(n, "ML-DSA-87")) return &MLDSA87;
    return NULL;
}
static size_t unhex(uint8_t *out, const char *h) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return n;
}

static uint8_t A[8192], B[8192], C[8192], D[8192], E[8192], F[8192], X[8192], Y[8192];

static void run_vectors(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { printf("cannot open %s\n", path); fails++; return; }
    static char line[200000];
    long nk = 0, nd = 0, ne = 0, nm = 0;
    while (fgets(line, sizeof line, f)) {
        char *tok[8]; int nt = 0;
        for (char *t = strtok(line, " \r\n"); t && nt < 8; t = strtok(NULL, " \r\n")) tok[nt++] = t;
        if (nt < 2) continue;
        if (!strcmp(tok[0], "KEM")) {
            const mlkem_params *p = kem_by_name(tok[1]);
            uint8_t d[32], z[32];
            unhex(d, tok[2]); unhex(z, tok[3]);
            size_t lek = unhex(A, tok[4]), ldk = unhex(B, tok[5]), lc = unhex(C, tok[6]), lce = unhex(D, tok[7]);
            mlkem_keygen_internal(p, d, z, X, Y);
            CHECK(!memcmp(X, A, lek) && !memcmp(Y, B, ldk), "keygen %s", tok[1]);
            size_t l = rrc_kem_encode_dk(p, B, E);
            CHECK(l == lc && !memcmp(E, C, lc), "encode_dk %s", tok[1]);
            CHECK(rrc_kem_decode_dk(p, C, lc, F, 1) == (long)ldk && !memcmp(F, B, ldk), "decode_dk %s", tok[1]);
            l = rrc_kem_encode_ek(p, A, E);
            CHECK(l == lce && !memcmp(E, D, lce), "encode_ek %s", tok[1]);
            CHECK(rrc_kem_decode_ek(p, D, lce, F) == (long)lek && !memcmp(F, A, lek), "decode_ek %s", tok[1]);
            nk++;
        } else if (!strcmp(tok[0], "ENC")) {
            const mlkem_params *p = kem_by_name(tok[1]);
            uint8_t m[32], K[32], K2[32];
            unhex(A, tok[2]); unhex(m, tok[3]); unhex(K, tok[4]);
            size_t lct = unhex(B, tok[5]);
            mlkem_encaps_internal(p, A, m, K2, C);
            CHECK(!memcmp(K, K2, 32) && !memcmp(B, C, lct) && lct == mlkem_ct_bytes(p), "encaps %s", tok[1]);
            ne++;
        } else if (!strcmp(tok[0], "DSA")) {
            const mldsa_params *p = dsa_by_name(tok[1]);
            uint8_t xi[32];
            unhex(xi, tok[2]);
            size_t lpk = unhex(A, tok[3]), lsk = unhex(B, tok[4]), lc = unhex(C, tok[5]);
            mldsa_keygen_internal(p, xi, X, Y);
            CHECK(!memcmp(X, A, lpk) && !memcmp(Y, B, lsk), "dsa keygen %s", tok[1]);
            size_t l = rrc_dsa_encode_sk(p, B, E);
            CHECK(l == lc && !memcmp(E, C, lc), "encode_sk %s", tok[1]);
            CHECK(rrc_dsa_decode_sk(p, C, lc, F, 1) == (long)lsk && !memcmp(F, B, lsk), "decode_sk %s", tok[1]);
            nd++;
        } else if (!strcmp(tok[0], "MAL")) {
            const mlkem_params *p = kem_by_name(tok[1]);
            size_t lx = unhex(A, tok[2]), lc = unhex(C, tok[3]);
            size_t l = rrc_kem_encode_dk(p, A, E);
            CHECK(l == lc && !memcmp(E, C, lc) && (E[0] >> 4) == 0, "malformed escape %s", tok[1]);
            CHECK(rrc_kem_decode_dk(p, C, lc, F, 1) == (long)lx && !memcmp(F, A, lx), "malformed roundtrip %s", tok[1]);
            nm++;
        } else if (!strcmp(tok[0], "MALD")) {
            const mldsa_params *p = dsa_by_name(tok[1]);
            size_t lx = unhex(A, tok[2]), lc = unhex(C, tok[3]);
            size_t l = rrc_dsa_encode_sk(p, A, E);
            CHECK(l == lc && !memcmp(E, C, lc) && (E[0] >> 4) == 0, "dsa malformed escape %s", tok[1]);
            CHECK(rrc_dsa_decode_sk(p, C, lc, F, 1) == (long)lx && !memcmp(F, A, lx), "dsa malformed roundtrip %s", tok[1]);
            nm++;
        }
    }
    fclose(f);
    printf("vectors: KEM %ld, ENC %ld, DSA %ld, malformed %ld\n", nk, ne, nd, nm);
}

static void master_seed(uint8_t out[32]) { const char *s = "RRC-D1-master-2026-12-04"; shake256(out, 32, (const uint8_t *)s, strlen(s)); }
static void key_seed(uint8_t *out, size_t n, const uint8_t master[32], const char *name, uint64_t i) {
    uint8_t in[64]; size_t L = strlen(name);
    memcpy(in, master, 32); memcpy(in + 32, name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(i >> (8 * b));
    shake256(out, n, in, 32 + L + 8);
}

static void c_campaign(long nkeys, const uint8_t master[32]) {
    const mlkem_params *kp[3] = {&MLKEM512, &MLKEM768, &MLKEM1024};
    const mldsa_params *dp[3] = {&MLDSA44, &MLDSA65, &MLDSA87};
    for (int s = 0; s < 3; s++) {
        const mlkem_params *p = kp[s];
        long ok = 0, structured = 0;
        for (long i = 0; i < nkeys; i++) {
            uint8_t sd[64];
            key_seed(sd, 64, master, p->name, (uint64_t)i);
            mlkem_keygen_internal(p, sd, sd + 32, X, Y);
            size_t l = rrc_kem_encode_dk(p, Y, E);
            structured += (E[0] >> 4) == 2 && l == rrc_kem_code_bytes(p);
            ok += rrc_kem_decode_dk(p, E, l, F, 1) == (long)mlkem_dk_bytes(p) && !memcmp(F, Y, mlkem_dk_bytes(p));
            /* rejection checks on a few keys */
            if (i < 50) {
                CHECK(rrc_kem_decode_dk(p, E, l - 1, F, 1) == -1, "reject truncated");
                E[l] = 0; CHECK(rrc_kem_decode_dk(p, E, l + 1, F, 1) == -1, "reject extended");
                uint8_t h = E[0]; E[0] = (uint8_t)((h & 0xF0) | ((h & 15) == 1 ? 2 : 1)); CHECK(rrc_kem_decode_dk(p, E, l, F, 1) == -1, "reject set"); E[0] = h;
                memset(E + 65, 0xFF, l - 65); CHECK(rrc_kem_decode_dk(p, E, l, F, 1) == -1, "reject body");
                uint8_t esc[4000]; esc[0] = (uint8_t)(p->k - 1); memcpy(esc + 1, Y, mlkem_dk_bytes(p));
                CHECK(rrc_kem_decode_dk(p, esc, 1 + mlkem_dk_bytes(p), F, 1) == -1, "reject strict escape");
                CHECK(rrc_kem_decode_dk(p, esc, 1 + mlkem_dk_bytes(p), F, 0) == (long)mlkem_dk_bytes(p), "accept non-strict escape");
                shake256(Y, mlkem_dk_bytes(p), sd, 64);        /* random bytes -> escape round trip */
                l = rrc_kem_encode_dk(p, Y, E);
                CHECK((E[0] >> 4) == 0 && rrc_kem_decode_dk(p, E, l, F, 1) == (long)mlkem_dk_bytes(p) && !memcmp(F, Y, mlkem_dk_bytes(p)), "random escape");
            }
        }
        CHECK(ok == nkeys && structured == nkeys, "C campaign %s", p->name);
        printf("C campaign %-11s keys %ld structured %ld roundtrip %ld\n", p->name, nkeys, structured, ok);
    }
    for (int s = 0; s < 3; s++) {
        const mldsa_params *p = dp[s];
        long ok = 0, structured = 0;
        for (long i = 0; i < nkeys; i++) {
            uint8_t sd[32];
            key_seed(sd, 32, master, p->name, (uint64_t)i);
            mldsa_keygen_internal(p, sd, X, Y);
            size_t l = rrc_dsa_encode_sk(p, Y, E);
            structured += (E[0] >> 4) == 2 && l == rrc_dsa_code_bytes(p);
            ok += rrc_dsa_decode_sk(p, E, l, F, 1) == (long)mldsa_sk_bytes(p) && !memcmp(F, Y, mldsa_sk_bytes(p));
            if (i < 50) {
                CHECK(rrc_dsa_decode_sk(p, E, l - 1, F, 1) == -1, "dsa reject truncated");
                memset(E + 65, 0xFF, l - 65); CHECK(rrc_dsa_decode_sk(p, E, l, F, 1) == -1, "dsa reject body");
            }
        }
        CHECK(ok == nkeys && structured == nkeys, "C campaign %s", p->name);
        printf("C campaign %-11s keys %ld structured %ld roundtrip %ld\n", p->name, nkeys, structured, ok);
    }
}

int main(int argc, char **argv) {
    if (argc < 3) { printf("usage: %s vectors keys_per_set\n", argv[0]); return 2; }
    run_vectors(argv[1]);
    uint8_t master[32];
    master_seed(master);
    c_campaign(atol(argv[2]), master);
    printf("checks %ld, failures %ld\n", checks, fails);
    return fails ? 1 : 0;
}
