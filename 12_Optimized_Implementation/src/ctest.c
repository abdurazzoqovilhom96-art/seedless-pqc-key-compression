/* E4: dudect-style timing-leakage test (fixed-vs-random secrets, public data held constant).
 * For each target the public fields (rho, and z or K) are FIXED; only the secret coefficients differ:
 *   class 0: one fixed secret vector; class 1: fresh random secrets (CBD for ML-KEM, uniform for ML-DSA).
 * Classes are interleaved pseudo-randomly; raw measurements are written as "target,class,ticks" for Welch's t-test.
 * Usage: rrc_ctest <cpu_index> <measurements_per_target> <out_csv> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <x86intrin.h>
#include "rrc.h"
#include "keccak.h"

static inline uint64_t ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }

static uint8_t stream[1 << 16];
static size_t spos = sizeof stream;
static uint64_t sctr = 0;
static uint8_t rnd_byte(void) {
    if (spos == sizeof stream) {
        uint8_t in[16] = "ctest-rng";
        memcpy(in + 8, &sctr, 8);
        sctr++;
        shake256(stream, sizeof stream, in, 16);
        spos = 0;
    }
    return stream[spos++];
}
static uint8_t cbd_digit(int eta) { /* digit = eta - (x - y), x, y ~ Bin(eta, 1/2) */
    int x = 0, y = 0;
    uint8_t b = rnd_byte();
    for (int j = 0; j < eta; j++) { x += (b >> j) & 1; y += (b >> (4 + j)) & 1; }
    return (uint8_t)(eta - (x - y));
}
static uint8_t uniform_digit(int A) { uint8_t b; do { b = rnd_byte() & 15; } while (b >= A); return b; }

#define POOL 4096
/* Memory-layout control: class 0 also cycles through POOL buffers (all holding copies of the SAME fixed secret),
 * so both classes have identical memory-access patterns; only the secret values differ. */
static uint8_t codes[2][POOL][700], dks[2][POOL][2400], dcodes[2][POOL][1200], out[5000];

int main(int argc, char **argv) {
    if (argc < 4) { printf("usage: %s cpu n out.csv\n", argv[0]); return 2; }
    int cpu = atoi(argv[1]);
    long n = atol(argv[2]);
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << cpu);
    FILE *f = fopen(argv[3], "w");
    fprintf(f, "target,class,ticks\n");
    uint8_t rho[32], z[32], K[32], digits[2816];
    for (int i = 0; i < 32; i++) { rho[i] = rnd_byte(); z[i] = rnd_byte(); K[i] = rnd_byte(); }

    const mlkem_params *p = &MLKEM768;
    size_t lc = 0;
    for (int c = 0; c < POOL; c++) {
        for (int i = 0; i < 1536; i++) digits[i] = cbd_digit(2);
        lc = rrc_kem_code_from_digits(p, rho, z, digits, codes[1][c]);
        if (rrc_kem_decode_dk(p, codes[1][c], lc, dks[1][c], 0) < 0) { printf("setup failure\n"); return 1; }
    }
    for (int i = 0; i < 1536; i++) digits[i] = cbd_digit(2);   /* the fixed class-0 secret */
    for (int c = 0; c < POOL; c++) {
        lc = rrc_kem_code_from_digits(p, rho, z, digits, codes[0][c]);
        if (rrc_kem_decode_dk(p, codes[0][c], lc, dks[0][c], 0) < 0) { printf("setup failure\n"); return 1; }
    }
    for (long m = 0; m < n; m++) {
        int cls = rnd_byte() & 1, idx = (int)(m % POOL);
        uint64_t a = ticks(); rrc_kem_decode_dk(p, codes[cls][idx], lc, out, 0); uint64_t b = ticks();
        fprintf(f, "kem768_decode,%d,%llu\n", cls, (unsigned long long)(b - a));
    }
    for (long m = 0; m < n; m++) {
        int cls = rnd_byte() & 1, idx = (int)(m % POOL);
        uint64_t a = ticks(); rrc_kem_encode_dk(p, dks[cls][idx], out); uint64_t b = ticks();
        fprintf(f, "kem768_encode,%d,%llu\n", cls, (unsigned long long)(b - a));
    }

    const mldsa_params *q = &MLDSA65;
    size_t ld = 0;
    for (int c = 0; c < POOL; c++) {
        for (int i = 0; i < 2816; i++) digits[i] = uniform_digit(9);
        ld = rrc_dsa_code_from_digits(q, rho, K, digits, dcodes[1][c]);
    }
    for (int i = 0; i < 2816; i++) digits[i] = uniform_digit(9);
    for (int c = 0; c < POOL; c++) ld = rrc_dsa_code_from_digits(q, rho, K, digits, dcodes[0][c]);
    for (long m = 0; m < n; m++) {
        int cls = rnd_byte() & 1, idx = (int)(m % POOL);
        uint64_t a = ticks(); rrc_dsa_decode_sk(q, dcodes[cls][idx], ld, out, 0); uint64_t b = ticks();
        fprintf(f, "dsa65_decode,%d,%llu\n", cls, (unsigned long long)(b - a));
    }
    fclose(f);
    return 0;
}
