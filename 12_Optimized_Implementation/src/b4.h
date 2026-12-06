/* B4 type-class layered one-to-one code and R-PAD padded rANS (campaign E8), eta = 2 parameter sets only.
 * Bodies only; full records (header || rho || z || body) are assembled by the E8 harness. NOT constant-time. */
#ifndef RRC_B4_H
#define RRC_B4_H
#include <stddef.h>
#include <stdint.h>
#include "bignum.h"

#define B4_MAX_LAYERS 7

typedef struct {
    int N, m, W, R;                 /* m = number of compact classes; R = radix body bytes */
    int L[B4_MAX_LAYERS];           /* compact body lengths (bytes), increasing */
    bn size[B4_MAX_LAYERS];
    int *lo[B4_MAX_LAYERS], *hi[B4_MAX_LAYERS];
    bn *prefix[B4_MAX_LAYERS];      /* (N + 1) prefix counts per layer */
    size_t table_bytes;             /* bytes of the loaded table (for memory accounting) */
} b4_table;

int  b4_load(b4_table *t, const char *path);          /* 0 ok; verifies magic and SHA3-256 trailer */
void b4_free(b4_table *t);
/* digits in [0,4], n = N. Returns body length and sets *cls (0..m-1 compact, m = radix). */
size_t b4_encode(const b4_table *t, const uint8_t *digits, uint8_t *body, int *cls);
int  b4_decode(const b4_table *t, int cls, const uint8_t *body, size_t len, uint8_t *digits, int strict);

/* shared full mixed-radix code (body R bytes) */
size_t radix5_pack(const uint8_t *digits, int n, uint8_t *body);
int    radix5_unpack(const uint8_t *body, size_t len, int n, uint8_t *digits);
size_t radix5_body_bytes(int n);

/* R-PAD */
typedef struct { int N, m, R; int L[B4_MAX_LAYERS]; } rpad_cfg;
size_t rans_stream(const uint8_t *digits, int n, uint8_t *out);   /* returns stream length (4-byte state + bytes) */
size_t rpad_encode(const rpad_cfg *c, const uint8_t *digits, uint8_t *body, int *cls);
int    rpad_decode(const rpad_cfg *c, int cls, const uint8_t *body, size_t len, uint8_t *digits, int strict);

/* type class of a digit vector: b = #|x|=1, c = #x=0 */
void digits_class(const uint8_t *digits, int n, int *b, int *c);

#endif
