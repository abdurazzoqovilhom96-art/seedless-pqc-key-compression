/* Campaign E11 harness, built as a DLL (approval A10, 2026-12-06): end-to-end key-vault benchmark.
 *
 * Reuses the unchanged sources by inclusion: frodo.c (its static helpers) and e9.c (configuration readers and the record codecs
 * frec_encode / frec_decode). Adds, for the end-to-end check only:
 *   - ML-KEM decapsulation (FIPS 203, Alg. 18 with K-PKE.Decrypt, Alg. 15), cross-checked against kyber-py in the E11 gate;
 *   - FrodoKEM encapsulation / decapsulation (salted FO, draft-longa-cfrg-frodokem-03), checked against the official KAT files.
 * These added functions are NOT constant time. The codecs themselves are not modified.
 * Key i of E11: ML-KEM (d || z) = SHAKE256(SHAKE256("RRC-E11-master-2026-12-06", 32) || name || le64(i), 64);
 *               FrodoKEM (s || seedSE || z) = SHAKE256(SHAKE256("RRC-E11-frodo-master-2026-12-06", 32) || name || le64(i), ...). */
#include "frodo.c"
#include "e9.c"
#include "internal.h"

#define EXPORT __declspec(dllexport)

static kconfig KC[2];          /* 0: ML-KEM-768, 1: ML-KEM-1024 */
static fconfig FC[3];          /* 0: 640, 1: 976, 2: 1344 */
static kcodec *KB4[2];
static fcodec *FRPAD[3];

static int kidx(int set) { return set == 768 ? 0 : (set == 1024 ? 1 : -1); }
static int fidx(int set) { return set == 640 ? 0 : (set == 976 ? 1 : (set == 1344 ? 2 : -1)); }
static const mlkem_params *kp(int set) { return set == 768 ? &MLKEM768 : &MLKEM1024; }
static const frodo_params *fp(int set) { return set == 640 ? &FRODO640 : (set == 976 ? &FRODO976 : &FRODO1344); }

EXPORT int e11_init(const char *k768, const char *k1024, const char *f640, const char *f976, const char *f1344) {
    const char *ms = "RRC-E11-master-2026-12-06", *fms = "RRC-E11-frodo-master-2026-12-06";
    shake256(MASTER, 32, (const uint8_t *)ms, strlen(ms));
    shake256(FMASTER, 32, (const uint8_t *)fms, strlen(fms));
    const char *kc[2] = {k768, k1024}, *fc[3] = {f640, f976, f1344};
    for (int i = 0; i < 2; i++) {
        if (kconfig_read(&KC[i], kc[i])) return -1;
        KB4[i] = kfind(&KC[i], "B4_m2");
        if (!KB4[i] || KB4[i]->kind != K_B4) return -2;
    }
    for (int i = 0; i < 3; i++) {
        if (fconfig_read(&FC[i], fc[i])) return -3;
        FRPAD[i] = NULL;
        for (int j = 0; j < FC[i].nc; j++) if (FC[i].c[j].kind == F_FRPAD) FRPAD[i] = &FC[i].c[j];
        if (!FRPAD[i]) return -4;
    }
    return 0;
}

/* sizes: ML-KEM -> ek, dk, ct; FrodoKEM -> pk, sk, ct, ss */
EXPORT int e11_sizes(int set, long *out) {
    if (kidx(set) >= 0) { const mlkem_params *p = kp(set); out[0] = (long)mlkem_ek_bytes(p); out[1] = (long)mlkem_dk_bytes(p); out[2] = (long)mlkem_ct_bytes(p); out[3] = 32; return 0; }
    if (fidx(set) >= 0) {
        const frodo_params *p = fp(set);
        int nn = p->n * p->nbar;
        out[0] = (long)p->pk_bytes; out[1] = (long)p->sk_bytes;
        out[2] = (long)((size_t)p->D * nn / 8 + (size_t)p->D * 64 / 8 + 2 * (size_t)p->lensec); out[3] = p->lensec;
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------------ ML-KEM ------------------------------------------------------------------ */
EXPORT int e11_kem_keygen(int set, unsigned long long idx, uint8_t *ek, uint8_t *dk, uint8_t *seed64) {
    const mlkem_params *p = kp(set);
    uint8_t in[64];
    size_t L = strlen(p->name);
    memcpy(in, MASTER, 32); memcpy(in + 32, p->name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(idx >> (8 * b));
    shake256(seed64, 64, in, 32 + L + 8);
    return mlkem_keygen_internal(p, seed64, seed64 + 32, ek, dk);
}
EXPORT int e11_kem_keygen_seed(int set, const uint8_t *seed64, uint8_t *ek, uint8_t *dk) {
    return mlkem_keygen_internal(kp(set), seed64, seed64 + 32, ek, dk);
}
EXPORT int e11_kem_encaps(int set, const uint8_t *ek, const uint8_t *m, uint8_t *K, uint8_t *ct) {
    return mlkem_encaps_internal(kp(set), ek, m, K, ct);
}
static void unpack_decompress(kpoly *f, const uint8_t *in, int d) {
    uint32_t v[256];
    bits_unpack(v, in, 256, d);
    for (int i = 0; i < 256; i++) f->c[i] = (uint16_t)(((uint32_t)v[i] * KQ + (1u << (d - 1))) >> d);
}
/* FIPS 203 ML-KEM.Decaps_internal: m' = K-PKE.Decrypt(dk_PKE, c); (K', r') = G(m' || h); c' = K-PKE.Encrypt(ek, m', r');
 * K = K' if c' = c, else J(z || c). mlkem_encaps_internal recomputes h = H(ek), equal to the stored h for structured keys. */
EXPORT int e11_kem_decaps(int set, const uint8_t *dk, const uint8_t *ct, uint8_t *K) {
    const mlkem_params *p = kp(set);
    int k = p->k;
    size_t ctb = mlkem_ct_bytes(p);
    kpoly s, u, v, w;
    memset(&w, 0, sizeof w);
    for (int i = 0; i < k; i++) {
        kem_decode12_raw(&s, dk + 384 * i);
        unpack_decompress(&u, ct + 32 * p->du * i, p->du);
        kem_ntt(&u);
        kem_basemul_acc(&w, &s, &u);
    }
    kem_invntt(&w);
    unpack_decompress(&v, ct + 32 * p->du * k, p->dv);
    uint8_t m[32] = {0};
    for (int c = 0; c < 256; c++) {
        uint32_t x = kem_modq((uint32_t)v.c[c] + KQ - w.c[c]);
        uint32_t bit = (uint32_t)((((uint64_t)x << 1) + KQ / 2) / KQ) & 1;     /* Compress_1 */
        m[c >> 3] |= (uint8_t)(bit << (c & 7));
    }
    const uint8_t *ek = dk + 384 * k, *z = dk + 768 * k + 64;
    uint8_t Kp[32], ct2[1600], jin[32 + 1600];
    if (mlkem_encaps_internal(p, ek, m, Kp, ct2)) return -1;
    if (!memcmp(ct, ct2, ctb)) { memcpy(K, Kp, 32); return 0; }
    memcpy(jin, z, 32); memcpy(jin + 32, ct, ctb);
    shake256(K, 32, jin, 32 + ctb);
    return 1;    /* implicit rejection */
}
/* records: 1 = B1 (rrc.c), 2 = B4 with the constant-time decoder (header (5 << 4) | set id, rho, z, body; escape = set id || dk) */
EXPORT long e11_kem_encode(int set, int variant, const uint8_t *dk, uint8_t *rec) {
    int ki = kidx(set);
    const mlkem_params *p = kp(set);
    if (variant == 1) return (long)rrc_kem_encode_dk(p, dk, rec);
    uint8_t dg[2048];
    int k = p->k;
    uint8_t sid = (uint8_t)(set == 768 ? 2 : 3);
    if (rrc_kem_structure(p, dk, dg)) { rec[0] = sid; memcpy(rec + 1, dk, mlkem_dk_bytes(p)); return (long)(1 + mlkem_dk_bytes(p)); }
    rec[0] = (uint8_t)((5 << 4) | sid);
    memcpy(rec + 1, dk + 768 * k, 32);
    memcpy(rec + 33, dk + 768 * k + 64, 32);
    int cls;
    size_t L = b4ct_encode(&KB4[ki]->ct, dg, rec + 65, &cls);
    return (long)(65 + L);
}
EXPORT int e11_kem_decode(int set, int variant, const uint8_t *rec, long len, uint8_t *dk) {
    int ki = kidx(set);
    const mlkem_params *p = kp(set);
    if (variant == 1) return rrc_kem_decode_dk(p, rec, (size_t)len, dk, 1) == (long)mlkem_dk_bytes(p) ? 0 : -1;
    uint8_t dg[2048];
    uint8_t sid = (uint8_t)(set == 768 ? 2 : 3);
    if (len < 1 || (rec[0] & 15) != sid) return -1;
    if ((rec[0] >> 4) == 0) {
        if ((size_t)len != 1 + mlkem_dk_bytes(p) || rrc_kem_structure(p, rec + 1, dg) == 0) return -1;
        memcpy(dk, rec + 1, mlkem_dk_bytes(p));
        return 0;
    }
    if ((rec[0] >> 4) != 5) return -1;
    int j = kclass(KB4[ki], (size_t)len);
    if (j < 0) return -1;
    if (b4ct_decode(&KB4[ki]->ct, j, rec + 65, (size_t)len - 65, dg)) return -1;
    return rrc_kem_rebuild_from_digits(p, rec + 1, rec + 33, dg, dk) ? -1 : 0;
}

/* ----------------------------------------------------------------- FrodoKEM ----------------------------------------------------------------- */
EXPORT void e11_frodo_keygen(int set, unsigned long long idx, uint8_t *pk, uint8_t *sk) { make_frodo_key(fp(set), (uint64_t)idx, pk, sk); }

static void frodo_encode_mu(const frodo_params *p, const uint8_t *mu, uint16_t *out) {
    int B = p->lensec / 8;
    for (int i = 0; i < 8; i++) {
        uint64_t t = 0;
        for (int j = 0; j < B; j++) t |= (uint64_t)mu[i * B + j] << (8 * j);
        for (int j = 0; j < 8; j++) { out[i * 8 + j] = (uint16_t)((t & ((1u << B) - 1)) << (p->D - B)); t >>= B; }
    }
}
static void frodo_decode_mu(const frodo_params *p, const uint16_t *in, uint8_t *mu) {
    int B = p->lensec / 8, D = p->D;
    uint32_t qm = (1u << D) - 1;
    for (int i = 0; i < 8; i++) {
        uint64_t tl = 0;
        for (int j = 0; j < 8; j++) {
            uint32_t t = (((uint32_t)in[i * 8 + j] & qm) + (1u << (D - B - 1))) >> (D - B);
            tl |= (uint64_t)(t & ((1u << B) - 1)) << (B * j);
        }
        for (int j = 0; j < B; j++) mu[i * B + j] = (uint8_t)(tl >> (8 * j));
    }
}
/* Bp = S'A + E' (nbar x n), C = S'B + E'' + Encode(mu) (nbar x nbar); S', E', E'' from SHAKE(0x96 || seedSE) */
static int frodo_enc_core(const frodo_params *p, const uint8_t *pk, const uint8_t *seedSE, const uint8_t *mu, uint16_t *Bp, uint16_t *C) {
    int n = p->n, nb = p->nbar, nn = n * nb;
    uint32_t qm = (1u << p->D) - 1;
    uint8_t in[1 + 64];
    in[0] = 0x96;
    memcpy(in + 1, seedSE, (size_t)p->seedse);
    size_t words = 2 * (size_t)nn + (size_t)nb * nb;
    uint8_t *r = malloc(2 * words);
    int16_t *Sp = malloc(2 * (size_t)nn), *Ep = malloc(2 * (size_t)nn), Epp[64];
    uint32_t *acc = calloc((size_t)nn, 4);
    uint16_t *Bm = malloc(2 * (size_t)nn), row[1344], enc[64];
    if (!r || !Sp || !Ep || !acc || !Bm) { free(r); free(Sp); free(Ep); free(acc); free(Bm); return -1; }
    fshake(p, r, 2 * words, in, 1 + (size_t)p->seedse);
    for (int i = 0; i < nn; i++) Sp[i] = sample(p, (uint16_t)(r[2 * i] | (r[2 * i + 1] << 8)));
    for (int i = 0; i < nn; i++) Ep[i] = sample(p, (uint16_t)(r[2 * (nn + i)] | (r[2 * (nn + i) + 1] << 8)));
    for (int i = 0; i < nb * nb; i++) Epp[i] = sample(p, (uint16_t)(r[2 * (2 * nn + i)] | (r[2 * (2 * nn + i) + 1] << 8)));
    for (int k = 0; k < n; k++) {
        gen_row(p, pk, k, row);
        for (int i = 0; i < nb; i++) {
            uint32_t s = (uint16_t)Sp[(size_t)i * n + k];
            uint32_t *a = acc + (size_t)i * n;
            for (int j = 0; j < n; j++) a[j] += s * row[j];
        }
    }
    for (int x = 0; x < nn; x++) Bp[x] = (uint16_t)((acc[x] + (uint16_t)Ep[x]) & qm);
    unpack(Bm, pk + 16, nn, p->D);
    frodo_encode_mu(p, mu, enc);
    for (int i = 0; i < nb; i++)
        for (int j = 0; j < nb; j++) {
            uint32_t a = 0;
            for (int k = 0; k < n; k++) a += (uint32_t)(uint16_t)Sp[(size_t)i * n + k] * Bm[(size_t)k * nb + j];
            C[i * nb + j] = (uint16_t)((a + (uint16_t)Epp[i * nb + j] + enc[i * nb + j]) & qm);
        }
    free(r); free(Sp); free(Ep); free(acc); free(Bm);
    return 0;
}
/* musalt = mu (lensec bytes) || salt (2 lensec bytes) */
EXPORT int e11_frodo_encaps(int set, const uint8_t *pk, const uint8_t *musalt, uint8_t *ct, uint8_t *ss) {
    const frodo_params *p = fp(set);
    int L = p->lensec, nn = p->n * p->nbar;
    uint8_t g2in[32 + 32 + 64], g2out[64 + 32];
    fshake(p, g2in, (size_t)L, pk, p->pk_bytes);
    memcpy(g2in + L, musalt, 3 * (size_t)L);
    fshake(p, g2out, (size_t)p->seedse + L, g2in, 4 * (size_t)L);
    uint16_t *Bp = malloc(2 * (size_t)nn), C[64];
    if (!Bp || frodo_enc_core(p, pk, g2out, musalt, Bp, C)) { free(Bp); return -1; }
    size_t c1 = (size_t)p->D * nn / 8, c2 = (size_t)p->D * 64 / 8, ctb = c1 + c2 + 2 * (size_t)L;
    pack(ct, Bp, nn, p->D);
    pack(ct + c1, C, 64, p->D);
    memcpy(ct + c1 + c2, musalt + L, 2 * (size_t)L);
    uint8_t *fin = malloc(ctb + L);
    memcpy(fin, ct, ctb); memcpy(fin + ctb, g2out + p->seedse, (size_t)L);
    fshake(p, ss, (size_t)L, fin, ctb + L);
    free(fin); free(Bp);
    return 0;
}
EXPORT int e11_frodo_decaps(int set, const uint8_t *sk, const uint8_t *ct, uint8_t *ss) {
    const frodo_params *p = fp(set);
    int L = p->lensec, n = p->n, nb = p->nbar, nn = n * nb;
    uint32_t qm = (1u << p->D) - 1;
    size_t bb = (size_t)p->D * nn / 8, c1 = bb, c2 = (size_t)p->D * 64 / 8, ctb = c1 + c2 + 2 * (size_t)L;
    const uint8_t *s = sk, *pk = sk + L, *stp = pk + 16 + bb, *pkh = stp + 2 * (size_t)nn, *salt = ct + c1 + c2;
    uint16_t *Bp = malloc(2 * (size_t)nn), *BBp = malloc(2 * (size_t)nn), C[64], CC[64], W[64];
    if (!Bp || !BBp) { free(Bp); free(BBp); return -1; }
    unpack(Bp, ct, nn, p->D);
    unpack(C, ct + c1, 64, p->D);
    for (int i = 0; i < nb; i++)
        for (int j = 0; j < nb; j++) {
            uint32_t a = 0;
            for (int k = 0; k < n; k++) {
                uint16_t sv = (uint16_t)(stp[2 * ((size_t)j * n + k)] | (stp[2 * ((size_t)j * n + k) + 1] << 8));
                a += (uint32_t)Bp[(size_t)i * n + k] * sv;
            }
            W[i * nb + j] = (uint16_t)((C[i * nb + j] - a) & qm);
        }
    uint8_t g2in[32 + 32 + 64], g2out[64 + 32];
    memcpy(g2in, pkh, (size_t)L);
    frodo_decode_mu(p, W, g2in + L);
    memcpy(g2in + 2 * L, salt, 2 * (size_t)L);
    fshake(p, g2out, (size_t)p->seedse + L, g2in, 4 * (size_t)L);
    if (frodo_enc_core(p, pk, g2out, g2in + L, BBp, CC)) { free(Bp); free(BBp); return -1; }
    int eq = !memcmp(Bp, BBp, 2 * (size_t)nn) && !memcmp(C, CC, sizeof C);
    uint8_t *fin = malloc(ctb + L);
    memcpy(fin, ct, ctb);
    memcpy(fin + ctb, eq ? g2out + p->seedse : s, (size_t)L);
    fshake(p, ss, (size_t)L, fin, ctb + L);
    free(fin); free(Bp); free(BBp);
    return eq ? 0 : 1;
}
EXPORT long e11_frodo_encode(int set, const uint8_t *sk, uint8_t *rec) {
    const frodo_params *p = fp(set);
    static uint8_t dg[FRODO_MAXN];
    int st = frodo_structure(p, sk, dg) == 0, cls;
    return (long)frec_encode(p, FRPAD[fidx(set)], sk, dg, st, rec, &cls);
}
EXPORT int e11_frodo_decode(int set, const uint8_t *rec, long len, uint8_t *sk) {
    const frodo_params *p = fp(set);
    return frec_decode(p, FRPAD[fidx(set)], rec, (size_t)len, sk) == (long)p->sk_bytes ? 0 : -1;
}
/* official KAT: out = {entries, pk_match, sk_match, ct_match, ss_enc_match, ss_dec_match} */
EXPORT int e11_frodo_kat(int set, const char *path, long *out) {
    const frodo_params *p = fp(set);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    static char line[200000];
    static uint8_t seed[48], pk[FRODO_SK_MAX], sk[FRODO_SK_MAX], kpk[FRODO_SK_MAX], ksk[FRODO_SK_MAX], kct[FRODO_SK_MAX], ct[FRODO_SK_MAX];
    uint8_t kss[64], ss[64], ss2[64], ms[3 * 32];
    long sz[4];
    e11_sizes(set, sz);
    for (int i = 0; i < 6; i++) out[i] = 0;
    int hs = 0, hp = 0, hsk = 0, hc = 0;
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!strncmp(line, "seed = ", 7)) { hs = parse_hex(line + 7, seed, 48) == 48; hp = hsk = hc = 0; }
        else if (!strncmp(line, "pk = ", 5)) hp = parse_hex(line + 5, kpk, sizeof kpk) == (long)p->pk_bytes;
        else if (!strncmp(line, "sk = ", 5)) hsk = parse_hex(line + 5, ksk, sizeof ksk) == (long)p->sk_bytes;
        else if (!strncmp(line, "ct = ", 5)) hc = parse_hex(line + 5, kct, sizeof kct) == sz[2];
        else if (!strncmp(line, "ss = ", 5) && hs && hp && hsk && hc) {
            if (parse_hex(line + 5, kss, sizeof kss) != sz[3]) continue;
            out[0]++;
            uint8_t r[32 + 64 + 16];
            drbg_init(seed);
            drbg_randombytes(r, (size_t)(p->lensec + p->seedse + 16));
            frodo_keygen(p, r, r + p->lensec, r + p->lensec + p->seedse, pk, sk);
            out[1] += !memcmp(pk, kpk, p->pk_bytes);
            out[2] += !memcmp(sk, ksk, p->sk_bytes);
            drbg_randombytes(ms, 3 * (size_t)p->lensec);
            e11_frodo_encaps(set, pk, ms, ct, ss);
            out[3] += !memcmp(ct, kct, (size_t)sz[2]);
            out[4] += !memcmp(ss, kss, (size_t)sz[3]);
            e11_frodo_decaps(set, ksk, kct, ss2);
            out[5] += !memcmp(ss2, kss, (size_t)sz[3]);
            hs = hp = hsk = hc = 0;
        }
    }
    fclose(f);
    return 0;
}
