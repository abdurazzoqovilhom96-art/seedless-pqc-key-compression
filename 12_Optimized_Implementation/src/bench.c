/* E3 latency benchmark. Pinned to one logical CPU, high priority, TSC ticks (lfence + rdtsc).
 * Usage: rrc_bench <cpu_index> <keys_per_set> <repeats> <out_csv>
 * Output CSV: set,op,key,rep,ticks (rep 0 = warm-up, to be discarded by the analysis script). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <x86intrin.h>
#include "rrc.h"
#include "keccak.h"

static inline uint64_t ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }

static void key_seed(uint8_t *out, size_t n, const uint8_t master[32], const char *name, uint64_t i) {
    uint8_t in[64]; size_t L = strlen(name);
    memcpy(in, master, 32); memcpy(in + 32, name, L);
    for (int b = 0; b < 8; b++) in[32 + L + b] = (uint8_t)(i >> (8 * b));
    shake256(out, n, in, 32 + L + 8);
}

int main(int argc, char **argv) {
    if (argc < 5) { printf("usage: %s cpu keys repeats out.csv\n", argv[0]); return 2; }
    int cpu = atoi(argv[1]); long nk = atol(argv[2]); int reps = atoi(argv[3]);
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << cpu);
    FILE *f = fopen(argv[4], "w");
    fprintf(f, "set,op,key,rep,ticks\n");
    uint8_t master[32];
    const char *ms = "RRC-D1-master-2026-12-04";
    shake256(master, 32, (const uint8_t *)ms, strlen(ms));
    LARGE_INTEGER fq, c0, c1; QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&c0); uint64_t t0 = ticks(); Sleep(500); uint64_t t1 = ticks(); QueryPerformanceCounter(&c1);
    double tsc_hz = (double)(t1 - t0) / ((double)(c1.QuadPart - c0.QuadPart) / (double)fq.QuadPart);
    fprintf(stderr, "TSC frequency estimate: %.0f Hz\n", tsc_hz);
    static uint8_t ek[1568], dk[3168], code[5000], out[5000], ct[1568], K[32], pk[2592], sk[4896];
    long decode_failures = 0;
    const mlkem_params *kp[3] = {&MLKEM512, &MLKEM768, &MLKEM1024};
    for (int s = 0; s < 3; s++) {
        const mlkem_params *p = kp[s];
        for (long i = 0; i < nk; i++) {
            uint8_t sd[64], m[32];
            key_seed(sd, 64, master, p->name, (uint64_t)i);
            key_seed(m, 32, master, "bench-m", (uint64_t)i);
            mlkem_keygen_internal(p, sd, sd + 32, ek, dk);
            size_t lc = rrc_kem_encode_dk(p, dk, code);
            uint8_t ecode[1600]; size_t le = rrc_kem_encode_ek(p, ek, ecode);
            for (int r = 0; r <= reps; r++) {
                uint64_t a, b;
                a = ticks(); mlkem_keygen_internal(p, sd, sd + 32, ek, dk); b = ticks(); fprintf(f, "%s,keygen,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); rrc_kem_encode_dk(p, dk, out); b = ticks(); fprintf(f, "%s,encode_dk,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); long rv = rrc_kem_decode_dk(p, code, lc, out, 1); b = ticks(); decode_failures += (rv != (long)mlkem_dk_bytes(p)) || memcmp(out, dk, mlkem_dk_bytes(p)); fprintf(f, "%s,decode_dk,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); mlkem_encaps_internal(p, ek, m, K, ct); b = ticks(); fprintf(f, "%s,encaps,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); rrc_kem_encode_ek(p, ek, out); b = ticks(); fprintf(f, "%s,encode_ek,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); rrc_kem_decode_ek(p, ecode, le, out); b = ticks(); fprintf(f, "%s,decode_ek,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
            }
        }
    }
    const mldsa_params *dp[3] = {&MLDSA44, &MLDSA65, &MLDSA87};
    for (int s = 0; s < 3; s++) {
        const mldsa_params *p = dp[s];
        for (long i = 0; i < nk; i++) {
            uint8_t xi[32];
            key_seed(xi, 32, master, p->name, (uint64_t)i);
            mldsa_keygen_internal(p, xi, pk, sk);
            size_t lc = rrc_dsa_encode_sk(p, sk, code);
            for (int r = 0; r <= reps; r++) {
                uint64_t a, b;
                a = ticks(); mldsa_keygen_internal(p, xi, pk, sk); b = ticks(); fprintf(f, "%s,keygen,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); rrc_dsa_encode_sk(p, sk, out); b = ticks(); fprintf(f, "%s,encode_sk,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
                a = ticks(); long rv = rrc_dsa_decode_sk(p, code, lc, out, 1); b = ticks(); decode_failures += (rv != (long)mldsa_sk_bytes(p)) || memcmp(out, sk, mldsa_sk_bytes(p)); fprintf(f, "%s,decode_sk,%ld,%d,%llu\n", p->name, i, r, (unsigned long long)(b - a));
            }
        }
    }
    fprintf(f, "# tsc_hz,%.0f\n", tsc_hz);
    fprintf(stderr, "decode failures (must be 0): %ld\n", decode_failures);
    fclose(f);
    return 0;
}
