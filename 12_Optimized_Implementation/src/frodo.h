/* FrodoKEM (SHAKE variants, standard FrodoKEM key generation) and seedless secret-key compression (task T3, approval A4).
 * Key generation follows draft-longa-cfrg-frodokem-03 Sec. 7.1.1; conformance is established ONLY by the official KAT check of E9
 * (stage 3). Compression: from sk = s || seedA || b || S^T || pkh, E = B - A*S mod q is recovered; the record stores
 * header || s || seedA || code(S^T, E) and b, pkh are recomputed. Codecs are NOT constant-time. */
#ifndef RRC_FRODO_H
#define RRC_FRODO_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int n, nbar, D, lensec, seedse, d, shake;   /* lensec / seedse in bytes; shake = 128 or 256 (A is always SHAKE128) */
    const uint16_t *T;                          /* CDF table, d + 1 entries */
    size_t pk_bytes, sk_bytes;
    uint8_t sid;                                /* record set id */
} frodo_params;

extern const frodo_params FRODO640, FRODO976, FRODO1344;
const frodo_params *frodo_by_name(const char *s);

#define FRODO_MAXN 21504      /* entries of S^T or E (1344 * 16 / ... ) : n * nbar <= 10752; two matrices <= 21504 */
#define FRODO_SK_MAX 43088

void frodo_keygen(const frodo_params *p, const uint8_t *s, const uint8_t *seedse, const uint8_t *z, uint8_t *pk, uint8_t *sk);
/* structure test: 0 if sk is a structured key (|S|,|E| <= d, canonical 16-bit S, pkh consistent); digits = S^T then E, value + d */
int  frodo_structure(const frodo_params *p, const uint8_t *sk, uint8_t *digits);
/* rebuild sk from s, seedA and digits; returns 0, or -1 if a digit is out of range */
int  frodo_rebuild(const frodo_params *p, const uint8_t *s, const uint8_t *seedA, const uint8_t *digits, uint8_t *sk);
int  frodo_ndigits(const frodo_params *p);   /* 2 n nbar */

/* codecs on digit vectors (alphabet 2d + 1). All return body length; decoders return 0 or -1 (strict, canonical). */
size_t fb0_len(const frodo_params *p);
size_t fb0_encode(const frodo_params *p, const uint8_t *dg, uint8_t *body);
int    fb0_decode(const frodo_params *p, const uint8_t *body, size_t len, uint8_t *dg);
size_t fb1_len(const frodo_params *p);
size_t fb1_encode(const frodo_params *p, const uint8_t *dg, uint8_t *body);
int    fb1_decode(const frodo_params *p, const uint8_t *body, size_t len, uint8_t *dg);
size_t frans_stream(const frodo_params *p, const uint8_t *dg, uint8_t *out);            /* exact-model rANS, 16-bit precision */
int    frans_decode(const frodo_params *p, const uint8_t *body, size_t len, uint8_t *dg, long *used);  /* used = consumed bytes */
/* entropy of chi in bits (for reports) */
double frodo_chi_entropy(const frodo_params *p);

/* AES-256 and the NIST AES-256 CTR DRBG (randombytes), only for reproducing the official KAT files */
void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void drbg_init(const uint8_t entropy[48]);
void drbg_randombytes(uint8_t *x, size_t xlen);

#endif
