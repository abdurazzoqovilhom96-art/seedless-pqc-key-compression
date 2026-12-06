/* Minimal non-negative big-integer arithmetic for the B4 enumerative code (research prototype, NOT constant-time).
 * Fixed capacity BN_LIMBS x 64 bits; values are normalised (n = number of used limbs). */
#ifndef RRC_BIGNUM_H
#define RRC_BIGNUM_H
#include <stddef.h>
#include <stdint.h>

#define BN_LIMBS 80 /* 5120 bits >= 5^2048 (4756 bits) */

typedef struct { uint64_t v[BN_LIMBS]; int n; } bn;

void bn_zero(bn *r);
void bn_from_u64(bn *r, uint64_t x);
int  bn_cmp(const bn *a, const bn *b);
void bn_add(bn *r, const bn *a, const bn *b);
void bn_sub(bn *r, const bn *a, const bn *b);                 /* requires a >= b */
void bn_mul_u64(bn *r, const bn *a, uint64_t m);
void bn_mul_u64_add(bn *r, const bn *a, uint64_t m, uint64_t add);
void bn_divexact_u32(bn *r, const bn *a, uint32_t d);          /* requires d | a (2-adic exact division) */
uint64_t bn_divmod_u64(bn *r, const bn *a, uint64_t d);        /* r = a / d, returns a mod d */
void bn_shl(bn *r, const bn *a, int bits);
void bn_shr(bn *r, const bn *a, int bits);
void bn_low_bits(bn *r, const bn *a, int bits);                /* r = a mod 2^bits */
int  bn_bitlen(const bn *a);
int  bn_from_bytes_le(bn *r, const uint8_t *buf, size_t len);  /* -1 if it does not fit */
int  bn_to_bytes_le(const bn *a, uint8_t *buf, size_t len);    /* -1 if a >= 2^(8 len) */
uint64_t bn_get_bit(const bn *a, int i);

#endif
