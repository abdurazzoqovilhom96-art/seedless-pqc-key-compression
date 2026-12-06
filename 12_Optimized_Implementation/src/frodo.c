/* FrodoKEM key generation, residual structure, codecs, AES-256 CTR DRBG. See frodo.h. */
#include "frodo.h"
#include <stdlib.h>
#include <string.h>
#include "keccak.h"

static const uint16_t T640[13] = {4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767};
static const uint16_t T976[11] = {5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767};
static const uint16_t T1344[7] = {9142, 23462, 30338, 32361, 32725, 32765, 32767};

const frodo_params FRODO640 = {"FrodoKEM-640", 640, 8, 15, 16, 32, 12, 128, T640, 9616, 19888, 8};
const frodo_params FRODO976 = {"FrodoKEM-976", 976, 8, 16, 24, 48, 10, 256, T976, 15632, 31296, 9};
const frodo_params FRODO1344 = {"FrodoKEM-1344", 1344, 8, 16, 32, 64, 6, 256, T1344, 21520, 43088, 10};

const frodo_params *frodo_by_name(const char *s) {
    if (!strcmp(s, "FrodoKEM-640") || !strcmp(s, "640")) return &FRODO640;
    if (!strcmp(s, "FrodoKEM-976") || !strcmp(s, "976")) return &FRODO976;
    if (!strcmp(s, "FrodoKEM-1344") || !strcmp(s, "1344")) return &FRODO1344;
    return NULL;
}
int frodo_ndigits(const frodo_params *p) { return 2 * p->n * p->nbar; }

static void fshake(const frodo_params *p, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    if (p->shake == 128) shake128(out, outlen, in, inlen); else shake256(out, outlen, in, inlen);
}
static size_t b_bytes(const frodo_params *p) { return (size_t)p->D * p->n * p->nbar / 8; }

/* Pack / Unpack: D bits per coefficient, most significant bit first, bytes filled from the most significant bit */
static void pack(uint8_t *out, const uint16_t *v, int count, int D) {
    size_t nbytes = (size_t)count * D / 8;
    memset(out, 0, nbytes);
    size_t pos = 0;
    for (int i = 0; i < count; i++)
        for (int k = D - 1; k >= 0; k--, pos++)
            if ((v[i] >> k) & 1) out[pos >> 3] |= (uint8_t)(0x80 >> (pos & 7));
}
static void unpack(uint16_t *v, const uint8_t *in, int count, int D) {
    size_t pos = 0;
    for (int i = 0; i < count; i++) {
        uint16_t x = 0;
        for (int k = 0; k < D; k++, pos++) x = (uint16_t)((x << 1) | ((in[pos >> 3] >> (7 - (pos & 7))) & 1));
        v[i] = x;
    }
}
static int16_t sample(const frodo_params *p, uint16_t r) {
    uint16_t t = r >> 1;
    int e = 0;
    for (int i = 0; i < p->d; i++) e += t > p->T[i];
    return (int16_t)((r & 1) ? -e : e);
}
/* row i of A (SHAKE128 variant): A[i][j] = le16(SHAKE128(le16(i) || seedA, 2n bytes)[2j..]) mod q */
static void gen_row(const frodo_params *p, const uint8_t *seedA, int i, uint16_t *row) {
    uint8_t in[18], buf[2 * 1344];
    in[0] = (uint8_t)i; in[1] = (uint8_t)(i >> 8);
    memcpy(in + 2, seedA, 16);
    shake128(buf, 2 * (size_t)p->n, in, 18);
    uint16_t qm = (uint16_t)((1u << p->D) - 1);
    for (int j = 0; j < p->n; j++) row[j] = (uint16_t)((buf[2 * j] | (buf[2 * j + 1] << 8)) & qm);
}
/* out[i][k] = sum_j A[i][j] * ST[k][j] mod q   (n x nbar) */
static void mul_AS(const frodo_params *p, const uint8_t *seedA, const int16_t *ST, uint16_t *out) {
    uint16_t row[1344];
    uint32_t qm = (1u << p->D) - 1;
    for (int i = 0; i < p->n; i++) {
        gen_row(p, seedA, i, row);
        for (int k = 0; k < p->nbar; k++) {
            const int16_t *s = ST + (size_t)k * p->n;
            uint32_t acc = 0;
            for (int j = 0; j < p->n; j++) acc += (uint32_t)row[j] * (uint32_t)(uint16_t)s[j];
            out[(size_t)i * p->nbar + k] = (uint16_t)(acc & qm);
        }
    }
}

void frodo_keygen(const frodo_params *p, const uint8_t *s, const uint8_t *seedse, const uint8_t *z, uint8_t *pk, uint8_t *sk) {
    int nn = p->n * p->nbar;
    uint8_t seedA[16], in[1 + 64];
    fshake(p, seedA, 16, z, 16);
    in[0] = 0x5F;
    memcpy(in + 1, seedse, (size_t)p->seedse);
    uint8_t *r = malloc(4 * (size_t)nn);
    int16_t *ST = calloc((size_t)nn, 2), *E = calloc((size_t)nn, 2);
    uint16_t *B = malloc(2 * (size_t)nn);
    fshake(p, r, 4 * (size_t)nn, in, 1 + (size_t)p->seedse);
    for (int i = 0; i < nn; i++) ST[i] = sample(p, (uint16_t)(r[2 * i] | (r[2 * i + 1] << 8)));
    for (int i = 0; i < nn; i++) E[i] = sample(p, (uint16_t)(r[2 * (nn + i)] | (r[2 * (nn + i) + 1] << 8)));
    mul_AS(p, seedA, ST, B);
    uint16_t qm = (uint16_t)((1u << p->D) - 1);
    for (int i = 0; i < nn; i++) B[i] = (uint16_t)((B[i] + (uint16_t)E[i]) & qm);
    size_t bb = b_bytes(p);
    memcpy(pk, seedA, 16);
    pack(pk + 16, B, nn, p->D);
    uint8_t *o = sk;
    memcpy(o, s, (size_t)p->lensec); o += p->lensec;
    memcpy(o, pk, 16 + bb); o += 16 + bb;
    for (int i = 0; i < nn; i++) { o[2 * i] = (uint8_t)ST[i]; o[2 * i + 1] = (uint8_t)((uint16_t)ST[i] >> 8); }
    o += 2 * (size_t)nn;
    fshake(p, o, (size_t)p->lensec, pk, 16 + bb);
    free(r); free(ST); free(E); free(B);
}

int frodo_structure(const frodo_params *p, const uint8_t *sk, uint8_t *dg) {
    int nn = p->n * p->nbar, d = p->d, q = 1 << p->D;
    size_t bb = b_bytes(p);
    const uint8_t *seedA = sk + p->lensec, *bp = seedA + 16, *stp = bp + bb, *pkh = stp + 2 * (size_t)nn;
    int16_t *ST = calloc((size_t)nn, 2);
    uint16_t *B = calloc((size_t)nn, 2), *AS = calloc((size_t)nn, 2);
    int bad = 0;
    for (int i = 0; i < nn; i++) {
        int16_t v = (int16_t)(uint16_t)(stp[2 * i] | (stp[2 * i + 1] << 8));
        if (v < -d || v > d) bad = 1;
        ST[i] = v;
        dg[i] = (uint8_t)(v + d);
    }
    if (!bad) {
        unpack(B, bp, nn, p->D);
        mul_AS(p, seedA, ST, AS);
        for (int i = 0; i < nn; i++) {
            int e = (B[i] - AS[i]) & (q - 1);
            if (e >= q / 2) e -= q;
            if (e < -d || e > d) { bad = 1; break; }
            dg[nn + i] = (uint8_t)(e + d);
        }
    }
    if (!bad) {
        uint8_t h[32];
        fshake(p, h, (size_t)p->lensec, seedA, 16 + bb);
        if (memcmp(h, pkh, (size_t)p->lensec)) bad = 1;
    }
    free(ST); free(B); free(AS);
    return bad ? -1 : 0;
}

int frodo_rebuild(const frodo_params *p, const uint8_t *s, const uint8_t *seedA, const uint8_t *dg, uint8_t *sk) {
    int nn = p->n * p->nbar, d = p->d;
    if (nn <= 0 || nn > FRODO_MAXN / 2) return -1;
    for (int i = 0; i < 2 * nn; i++) if (dg[i] > 2 * d) return -1;
    int16_t *ST = calloc((size_t)(unsigned)nn, 2);
    uint16_t *B = calloc((size_t)(unsigned)nn, 2);
    if (!ST || !B) { free(ST); free(B); return -1; }
    for (int i = 0; i < nn; i++) ST[i] = (int16_t)(dg[i] - d);
    mul_AS(p, seedA, ST, B);
    uint16_t qm = (uint16_t)((1u << p->D) - 1);
    for (int i = 0; i < nn; i++) B[i] = (uint16_t)((B[i] + (uint16_t)(int16_t)(dg[nn + i] - d)) & qm);
    size_t bb = b_bytes(p);
    uint8_t *o = sk;
    memcpy(o, s, (size_t)p->lensec); o += p->lensec;
    memcpy(o, seedA, 16); o += 16;
    pack(o, B, nn, p->D); o += bb;
    for (int i = 0; i < nn; i++) { o[2 * i] = (uint8_t)ST[i]; o[2 * i + 1] = (uint8_t)((uint16_t)ST[i] >> 8); }
    o += 2 * (size_t)nn;
    fshake(p, o, (size_t)p->lensec, sk + p->lensec, 16 + bb);   /* pkh = SHAKE(seedA || b), over the rebuilt sk (fix 2026-12-05: was hashed from the caller's seedA pointer) */
    free(ST); free(B);
    return 0;
}

/* ---------------- codecs ---------------- */
static int bitlen_u64(uint64_t x) { int b = 0; while (x) { b++; x >>= 1; } return b; }
static int fb0_w(const frodo_params *p) { return bitlen_u64((uint64_t)(2 * p->d)); }        /* ceil(log2(2d+1)) */

size_t fb0_len(const frodo_params *p) { return ((size_t)frodo_ndigits(p) * fb0_w(p) + 7) / 8; }
size_t fb0_encode(const frodo_params *p, const uint8_t *dg, uint8_t *body) {
    size_t L = fb0_len(p), pos = 0;
    int w = fb0_w(p), N = frodo_ndigits(p);
    memset(body, 0, L);
    for (int i = 0; i < N; i++)
        for (int k = 0; k < w; k++, pos++) body[pos >> 3] |= (uint8_t)(((dg[i] >> k) & 1) << (pos & 7));
    return L;
}
int fb0_decode(const frodo_params *p, const uint8_t *body, size_t len, uint8_t *dg) {
    if (len != fb0_len(p)) return -1;
    int w = fb0_w(p), N = frodo_ndigits(p);
    size_t pos = 0;
    for (int i = 0; i < N; i++) {
        int v = 0;
        for (int k = 0; k < w; k++, pos++) v |= ((body[pos >> 3] >> (pos & 7)) & 1) << k;
        if (v > 2 * p->d) return -1;
        dg[i] = (uint8_t)v;
    }
    for (; pos < 8 * len; pos++) if ((body[pos >> 3] >> (pos & 7)) & 1) return -1;
    return 0;
}

/* FB1: blocks of k digits (largest k with B^k < 2^64) stored as bitlen(B^k - 1)-bit fields, LSB first */
static void fb1_geom(const frodo_params *p, int *k, uint64_t *pk, int *bits, int *rem, uint64_t *prem, int *rbits) {
    uint64_t B = (uint64_t)(2 * p->d + 1), v = B;
    int kk = 1;
    while (v <= UINT64_MAX / B) { v *= B; kk++; }
    *k = kk; *pk = v; *bits = bitlen_u64(v - 1);
    int N = frodo_ndigits(p);
    *rem = N % kk;
    uint64_t pr = 1;
    for (int i = 0; i < *rem; i++) pr *= B;
    *prem = pr; *rbits = *rem ? bitlen_u64(pr - 1) : 0;
}
size_t fb1_len(const frodo_params *p) {
    int k, bits, rem, rbits; uint64_t pk, pr;
    fb1_geom(p, &k, &pk, &bits, &rem, &pr, &rbits);
    size_t nb = (size_t)frodo_ndigits(p) / (size_t)k;
    return (nb * (size_t)bits + (size_t)rbits + 7) / 8;
}
static void put_bits(uint8_t *b, size_t *pos, uint64_t v, int n) { for (int i = 0; i < n; i++, (*pos)++) b[*pos >> 3] |= (uint8_t)(((v >> i) & 1) << (*pos & 7)); }
static uint64_t get_bits(const uint8_t *b, size_t *pos, int n) { uint64_t v = 0; for (int i = 0; i < n; i++, (*pos)++) v |= (uint64_t)((b[*pos >> 3] >> (*pos & 7)) & 1) << i; return v; }

size_t fb1_encode(const frodo_params *p, const uint8_t *dg, uint8_t *body) {
    int k, bits, rem, rbits; uint64_t pk, pr;
    fb1_geom(p, &k, &pk, &bits, &rem, &pr, &rbits);
    int N = frodo_ndigits(p);
    uint64_t B = (uint64_t)(2 * p->d + 1);
    size_t L = fb1_len(p), pos = 0;
    memset(body, 0, L);
    for (int s = 0; s < N; s += k) {
        int cnt = (N - s < k) ? N - s : k;
        uint64_t v = 0;
        for (int i = cnt - 1; i >= 0; i--) v = v * B + dg[s + i];
        put_bits(body, &pos, v, cnt == k ? bits : rbits);
    }
    return L;
}
int fb1_decode(const frodo_params *p, const uint8_t *body, size_t len, uint8_t *dg) {
    int k, bits, rem, rbits; uint64_t pk, pr;
    fb1_geom(p, &k, &pk, &bits, &rem, &pr, &rbits);
    if (len != fb1_len(p)) return -1;
    int N = frodo_ndigits(p);
    uint64_t B = (uint64_t)(2 * p->d + 1);
    size_t pos = 0;
    for (int s = 0; s < N; s += k) {
        int cnt = (N - s < k) ? N - s : k;
        uint64_t v = get_bits(body, &pos, cnt == k ? bits : rbits);
        if (v >= (cnt == k ? pk : pr)) return -1;
        for (int i = 0; i < cnt; i++) { dg[s + i] = (uint8_t)(v % B); v /= B; }
    }
    for (; pos < 8 * len; pos++) if ((body[pos >> 3] >> (pos & 7)) & 1) return -1;
    return 0;
}

/* exact-model rANS: 32-bit state in [2^23, 2^31), 16-bit frequencies (chi probabilities are multiples of 2^-16) */
#define FR_LOW (1u << 23)
static void chi_freq(const frodo_params *p, uint32_t *f, uint32_t *c) {
    int d = p->d;
    for (int s = 0; s <= 2 * d; s++) {
        int v = s - d, a = v < 0 ? -v : v;
        f[s] = a == 0 ? 2u * (p->T[0] + 1u) : (uint32_t)(p->T[a] - p->T[a - 1]);
    }
    c[0] = 0;
    for (int s = 1; s <= 2 * d + 1; s++) c[s] = c[s - 1] + f[s - 1];
}
double frodo_chi_entropy(const frodo_params *p) {
    uint32_t f[32], c[33];
    chi_freq(p, f, c);
    double h = 0;
    for (int s = 0; s <= 2 * p->d; s++) { double q = f[s] / 65536.0; if (q > 0) h -= q * __builtin_log2(q); }
    return h;
}
size_t frans_stream(const frodo_params *p, const uint8_t *dg, uint8_t *out) {
    uint32_t f[32], c[33];
    chi_freq(p, f, c);
    int N = frodo_ndigits(p);
    uint8_t *tmp = malloc(2 * (size_t)N + 16);
    size_t e = 0;
    uint32_t x = FR_LOW;
    for (int i = N - 1; i >= 0; i--) {
        uint32_t fs = f[dg[i]], xmax = ((FR_LOW >> 16) << 8) * fs;
        while (x >= xmax) { tmp[e++] = (uint8_t)x; x >>= 8; }
        x = ((x / fs) << 16) + (x % fs) + c[dg[i]];
    }
    out[0] = (uint8_t)x; out[1] = (uint8_t)(x >> 8); out[2] = (uint8_t)(x >> 16); out[3] = (uint8_t)(x >> 24);
    for (size_t i = 0; i < e; i++) out[4 + i] = tmp[e - 1 - i];
    free(tmp);
    return 4 + e;
}
int frans_decode(const frodo_params *p, const uint8_t *in, size_t len, uint8_t *dg, long *used) {
    uint32_t f[32], c[33];
    chi_freq(p, f, c);
    if (len < 4) return -1;
    uint32_t x = (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
    if (x < FR_LOW || x >= (FR_LOW << 8)) return -1;
    size_t pos = 4;
    int N = frodo_ndigits(p), S = 2 * p->d + 1;
    for (int i = 0; i < N; i++) {
        uint32_t slot = x & 0xFFFF;
        int s = 0;
        while (s + 1 < S && c[s + 1] <= slot) s++;
        dg[i] = (uint8_t)s;
        x = f[s] * (x >> 16) + slot - c[s];
        while (x < FR_LOW) { if (pos >= len) return -1; x = (x << 8) | in[pos++]; }
    }
    if (x != FR_LOW) return -1;
    *used = (long)pos;
    return 0;
}

/* ---------------- AES-256 (FIPS 197) and NIST AES-256 CTR DRBG ---------------- */
static uint8_t SBOX[256];
static int sbox_ready = 0;
static uint8_t rotl8(uint8_t x, int s) { return (uint8_t)((x << s) | (x >> (8 - s))); }
static void sbox_init(void) {
    uint8_t pp = 1, qq = 1;
    do {
        pp = (uint8_t)(pp ^ (uint8_t)(pp << 1) ^ ((pp & 0x80) ? 0x1B : 0));
        qq ^= (uint8_t)(qq << 1); qq ^= (uint8_t)(qq << 2); qq ^= (uint8_t)(qq << 4);
        if (qq & 0x80) qq ^= 0x09;
        SBOX[pp] = (uint8_t)(qq ^ rotl8(qq, 1) ^ rotl8(qq, 2) ^ rotl8(qq, 3) ^ rotl8(qq, 4) ^ 0x63);
    } while (pp != 1);
    SBOX[0] = 0x63;
    sbox_ready = 1;
}
static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }

void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    if (!sbox_ready) sbox_init();
    uint8_t w[240], st[16], t[16];
    memcpy(w, key, 32);
    uint8_t rcon = 1;
    for (int i = 8; i < 60; i++) {
        uint8_t tmp[4];
        memcpy(tmp, w + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t a = tmp[0];
            tmp[0] = (uint8_t)(SBOX[tmp[1]] ^ rcon); tmp[1] = SBOX[tmp[2]]; tmp[2] = SBOX[tmp[3]]; tmp[3] = SBOX[a];
            rcon = xt(rcon);
        } else if (i % 8 == 4) {
            for (int k = 0; k < 4; k++) tmp[k] = SBOX[tmp[k]];
        }
        for (int k = 0; k < 4; k++) w[4 * i + k] = (uint8_t)(w[4 * (i - 8) + k] ^ tmp[k]);
    }
    for (int i = 0; i < 16; i++) st[i] = (uint8_t)(in[i] ^ w[i]);
    for (int r = 1; r <= 14; r++) {
        for (int i = 0; i < 16; i++) st[i] = SBOX[st[i]];
        for (int c = 0; c < 4; c++) for (int rr = 0; rr < 4; rr++) t[rr + 4 * c] = st[rr + 4 * ((c + rr) & 3)];
        if (r < 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3], all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                st[4 * c] = (uint8_t)(a0 ^ all ^ xt((uint8_t)(a0 ^ a1)));
                st[4 * c + 1] = (uint8_t)(a1 ^ all ^ xt((uint8_t)(a1 ^ a2)));
                st[4 * c + 2] = (uint8_t)(a2 ^ all ^ xt((uint8_t)(a2 ^ a3)));
                st[4 * c + 3] = (uint8_t)(a3 ^ all ^ xt((uint8_t)(a3 ^ a0)));
            }
        } else memcpy(st, t, 16);
        for (int i = 0; i < 16; i++) st[i] ^= w[16 * r + i];
    }
    memcpy(out, st, 16);
}

static uint8_t DK[32], DV[16];
static void ctr_inc(uint8_t v[16]) { for (int j = 15; j >= 0; j--) { if (v[j] == 0xff) v[j] = 0; else { v[j]++; break; } } }
static void drbg_update(const uint8_t *provided) {
    uint8_t temp[48];
    for (int i = 0; i < 3; i++) { ctr_inc(DV); aes256_ecb(DK, DV, temp + 16 * i); }
    if (provided) for (int i = 0; i < 48; i++) temp[i] ^= provided[i];
    memcpy(DK, temp, 32);
    memcpy(DV, temp + 32, 16);
}
void drbg_init(const uint8_t entropy[48]) {
    memset(DK, 0, 32);
    memset(DV, 0, 16);
    drbg_update(entropy);
}
void drbg_randombytes(uint8_t *x, size_t xlen) {
    uint8_t block[16];
    size_t i = 0;
    while (xlen > 0) {
        ctr_inc(DV);
        aes256_ecb(DK, DV, block);
        size_t c = xlen > 15 ? 16 : xlen;
        memcpy(x + i, block, c);
        i += c;
        xlen -= c;
    }
    drbg_update(NULL);
}
