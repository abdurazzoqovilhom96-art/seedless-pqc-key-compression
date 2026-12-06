/* Residual-Radix Codec (RRC) - optimised C implementation (research prototype).
 * ML-KEM (FIPS 203) and ML-DSA (FIPS 204) key generation, ML-KEM encapsulation (for benchmarking),
 * and the codecs: RRC-B1 (blocked radix) for expanded ML-KEM dk and ML-DSA sk, architecture A for ML-KEM ek.
 * Secret-dependent code paths are written without secret-dependent branches or memory indices. */
#ifndef RRC_H
#define RRC_H
#include <stddef.h>
#include <stdint.h>

typedef struct { const char *name; int k, eta1, eta2, du, dv; } mlkem_params;
typedef struct { const char *name; int k, l, eta; } mldsa_params;

extern const mlkem_params MLKEM512, MLKEM768, MLKEM1024;
extern const mldsa_params MLDSA44, MLDSA65, MLDSA87;

/* sizes */
size_t mlkem_ek_bytes(const mlkem_params *p);
size_t mlkem_dk_bytes(const mlkem_params *p);
size_t mlkem_ct_bytes(const mlkem_params *p);
size_t mldsa_pk_bytes(const mldsa_params *p);
size_t mldsa_sk_bytes(const mldsa_params *p);

/* FIPS 203 / 204 */
int mlkem_keygen_internal(const mlkem_params *p, const uint8_t d[32], const uint8_t z[32], uint8_t *ek, uint8_t *dk);
int mlkem_encaps_internal(const mlkem_params *p, const uint8_t *ek, const uint8_t m[32], uint8_t K[32], uint8_t *ct);
int mldsa_keygen_internal(const mldsa_params *p, const uint8_t xi[32], uint8_t *pk, uint8_t *sk);

/* RRC codecs. Encoders return the output length (structured branch or escape); decoders return the output length or -1. */
size_t rrc_kem_max_code_bytes(const mlkem_params *p);   /* = dk bytes + 1 */
size_t rrc_kem_code_bytes(const mlkem_params *p);       /* structured branch, exact */
size_t rrc_kem_encode_dk(const mlkem_params *p, const uint8_t *dk, uint8_t *out);
long   rrc_kem_decode_dk(const mlkem_params *p, const uint8_t *code, size_t len, uint8_t *dk, int strict);
size_t rrc_ek_code_bytes(const mlkem_params *p);
size_t rrc_kem_encode_ek(const mlkem_params *p, const uint8_t *ek, uint8_t *out);
long   rrc_kem_decode_ek(const mlkem_params *p, const uint8_t *code, size_t len, uint8_t *ek);
size_t rrc_dsa_code_bytes(const mldsa_params *p);
size_t rrc_dsa_encode_sk(const mldsa_params *p, const uint8_t *sk, uint8_t *out);
long   rrc_dsa_decode_sk(const mldsa_params *p, const uint8_t *code, size_t len, uint8_t *sk, int strict);

/* exposed for testing: membership test of the structured domain (0 = structured) */
int rrc_kem_structure(const mlkem_params *p, const uint8_t *dk, uint8_t *digits);
int rrc_dsa_structure(const mldsa_params *p, const uint8_t *sk, uint8_t *digits);
/* build a code word from digits (used by the constant-time test harness) */
size_t rrc_kem_code_from_digits(const mlkem_params *p, const uint8_t rho[32], const uint8_t z[32], const uint8_t *digits, uint8_t *out);
size_t rrc_dsa_code_from_digits(const mldsa_params *p, const uint8_t rho[32], const uint8_t K[32], const uint8_t *digits, uint8_t *out);
/* campaign E8: rebuild the expanded dk from (rho, z, digits); the same reconstruction path as the B1 decoder.
 * Returns 0, or -1 if a digit exceeds 2 eta1 or rho fails bounded SampleNTT. */
int rrc_kem_rebuild_from_digits(const mlkem_params *p, const uint8_t rho[32], const uint8_t z[32], const uint8_t *digits, uint8_t *dk);

#endif
