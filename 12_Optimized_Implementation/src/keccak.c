/* Keccak-f[1600] permutation and sponge construction written from FIPS 202.
 * Byte/lane conversion is explicit little-endian, so the code is endianness-independent. */
#include "keccak.h"
#include <string.h>

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static void keccakf(uint64_t st[25]) {
    uint64_t bc[5], t;
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PILN[i];
            uint64_t tmp = st[j];
            st[j] = ROTL64(t, ROTC[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

static void xor_byte(uint64_t st[25], size_t pos, uint8_t b) { st[pos >> 3] ^= (uint64_t)b << (8 * (pos & 7)); }
static uint8_t get_byte(const uint64_t st[25], size_t pos) { return (uint8_t)(st[pos >> 3] >> (8 * (pos & 7))); }

static void sponge(size_t rate, uint8_t ds, const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    uint64_t st[25];
    memset(st, 0, sizeof st);
    size_t pos = 0;
    for (size_t i = 0; i < inlen; i++) {
        xor_byte(st, pos++, in[i]);
        if (pos == rate) { keccakf(st); pos = 0; }
    }
    xor_byte(st, pos, ds);
    xor_byte(st, rate - 1, 0x80);
    keccakf(st);
    pos = 0;
    for (size_t i = 0; i < outlen; i++) {
        if (pos == rate) { keccakf(st); pos = 0; }
        out[i] = get_byte(st, pos++);
    }
}

void sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) { sponge(136, 0x06, in, inlen, out, 32); }
void sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) { sponge(72, 0x06, in, inlen, out, 64); }
void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) { sponge(168, 0x1F, in, inlen, out, outlen); }
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) { sponge(136, 0x1F, in, inlen, out, outlen); }
