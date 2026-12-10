/* Regression R-ACVP (revision v2): C key generation of the frozen library against the official NIST ACVP ML-KEM keyGen vectors,
 * and for ML-KEM-768/1024 the full codec path on the official keys: structure test, constant-time B4 encode/decode (b4ct),
 * reference B4 decode, rebuild of dk from (rho, z, digits), and the B1 record round trip.
 * Usage: acvp <vectors.txt> <b4_768.bin> <b4_1024.bin> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rrc.h"
#include "b4.h"
#include "b4ct.h"

static long fails = 0, checks = 0;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; if (fails < 20) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } } } while (0)
static int hv(int c) { return c >= '0' && c <= '9' ? c - '0' : (c >= 'A' && c <= 'F' ? c - 'A' + 10 : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1)); }
static size_t unhex(const char *s, uint8_t *o) { size_t n = 0; while (s[0] && s[1] && hv(s[0]) >= 0 && hv(s[1]) >= 0) { o[n++] = (uint8_t)(hv(s[0]) * 16 + hv(s[1])); s += 2; } return n; }

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: acvp <vectors.txt> <b4_768.bin> <b4_1024.bin>\n"); return 2; }
    static b4_table t768, t1024; static b4ct c768, c1024;
    if (b4_load(&t768, argv[2]) || b4_load(&t1024, argv[3]) || b4ct_init(&c768, &t768) || b4ct_init(&c1024, &t1024)) { fprintf(stderr, "tables\n"); return 2; }
    FILE *f = fopen(argv[1], "r"); if (!f) return 2;
    static char line[20000], set[32], ds[80], zs[80], eks[4000], dks[8000];
    static uint8_t d[32], z[32], ek[1568], dk[3168], ek2[1568], dk2[3168], dg[2048], dg2[2048], dg3[2048], body[800], rec[3300];
    long nvec = 0, ncodec = 0;
    while (fgets(line, sizeof line, f)) {
        int tc;
        if (sscanf(line, "%31s %d %79s %79s %3999s %7999s", set, &tc, ds, zs, eks, dks) != 6) continue;
        const mlkem_params *p = !strcmp(set, "ML-KEM-512") ? &MLKEM512 : !strcmp(set, "ML-KEM-768") ? &MLKEM768 : !strcmp(set, "ML-KEM-1024") ? &MLKEM1024 : NULL;
        if (!p) continue;
        unhex(ds, d); unhex(zs, z); size_t el = unhex(eks, ek), dl = unhex(dks, dk);
        CHECK(el == mlkem_ek_bytes(p) && dl == mlkem_dk_bytes(p), "%s tc %d lengths", set, tc);
        mlkem_keygen_internal(p, d, z, ek2, dk2);
        CHECK(!memcmp(ek, ek2, el) && !memcmp(dk, dk2, dl), "%s tc %d keygen", set, tc);
        nvec++;
        if (p == &MLKEM512) continue;
        b4_table *t = p == &MLKEM768 ? &t768 : &t1024; b4ct *c = p == &MLKEM768 ? &c768 : &c1024;
        int k = p->k, N = 512 * k, cls, cls2;
        const uint8_t *rho = dk + 768 * k, *zz = dk + 768 * k + 64;
        CHECK(rrc_kem_structure(p, dk, dg) == 0, "%s tc %d structure", set, tc);
        size_t L = b4ct_encode(c, dg, body, &cls);
        size_t L2 = b4_encode(t, dg, rec, &cls2);
        CHECK(L == L2 && cls == cls2 && !memcmp(body, rec, L), "%s tc %d b4ct_encode != b4_encode", set, tc);
        CHECK(b4ct_decode(c, cls, body, L, dg2) == 0 && !memcmp(dg, dg2, (size_t)N), "%s tc %d b4ct_decode", set, tc);
        CHECK(b4_decode(t, cls, body, L, dg3, 1) == 0 && !memcmp(dg, dg3, (size_t)N), "%s tc %d b4_decode", set, tc);
        memset(dk2, 0, sizeof dk2);
        CHECK(rrc_kem_rebuild_from_digits(p, rho, zz, dg2, dk2) == 0 && !memcmp(dk, dk2, dl), "%s tc %d rebuild", set, tc);
        size_t RL = rrc_kem_encode_dk(p, dk, rec);
        memset(dk2, 0, sizeof dk2);
        CHECK(rrc_kem_decode_dk(p, rec, RL, dk2, 1) == (long)dl && !memcmp(dk, dk2, dl), "%s tc %d B1 record", set, tc);
        printf("%s tc %d class=%d body=%zu B1record=%zu\n", set, tc, cls, L, RL);
        ncodec++;
    }
    fclose(f);
    printf("ACVP keyGen vectors=%ld  codec-path vectors=%ld  checks=%ld  failures=%ld\n", nvec, ncodec, checks, fails);
    return fails ? 1 : 0;
}
