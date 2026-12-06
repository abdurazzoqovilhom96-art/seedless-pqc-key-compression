/* Constant-time B4 (task T2, approval A4, 2026-12-05).
 * Same byte format as b4.c (bit-exact), but every operation on secret data has a data-independent instruction trace:
 * fixed-width limb arithmetic, mask selects instead of branches, full scans instead of searches, exact division by PUBLIC divisors
 * (2-adic inverse), variable shifts by a secret amount through a fixed barrel shifter, no DIV instruction on secret data.
 * Public by design: the record length (class index j), table contents, N. Secret: digits, rank, type (a, b, c).
 * Invalid / non-canonical bodies are rejected only after the full fixed-time computation. */
#ifndef RRC_B4CT_H
#define RRC_B4CT_H
#include <stddef.h>
#include <stdint.h>
#include "b4.h"

#define B4CT_MAXL 80

typedef struct {
    const b4_table *t;
    int N, m, R, NL;                 /* NL = fixed number of 64-bit limbs used for every secret big integer */
    uint64_t *prefix[B4_MAX_LAYERS]; /* (N + 1) x NL limbs per layer */
    uint64_t size[B4_MAX_LAYERS][B4CT_MAXL];
    uint64_t pow5N[B4CT_MAXL];       /* 5^N */
} b4ct;

int    b4ct_init(b4ct *c, const b4_table *t);     /* 0 ok */
void   b4ct_free(b4ct *c);
/* returns body length, *cls = class (public); digits in [0, 4] */
size_t b4ct_encode(const b4ct *c, const uint8_t *digits, uint8_t *body, int *cls);
/* strict canonical decode of a body of public class cls; 0 ok, -1 invalid */
int    b4ct_decode(const b4ct *c, int cls, const uint8_t *body, size_t len, uint8_t *digits);

#endif
