#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

#define N_WARMUP 100
#define N_ITERS  1000

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void print_stats(const char *label, double *s, int n) {
    qsort(s, n, sizeof(double), cmp_d);
    double sum = 0.0, sq = 0.0;
    for (int i = 0; i < n; i++) sum += s[i];
    double mean = sum / n;
    for (int i = 0; i < n; i++) sq += (s[i] - mean) * (s[i] - mean);
    double ci95 = 1.96 * sqrt(sq / (n - 1)) / sqrt((double)n);
    double med = s[n / 2];
    double iqr = s[(n * 75) / 100] - s[(n * 25) / 100];
    printf("%-42s | %7.2f +- %4.2f us | med=%7.2f us | iqr=%6.2f | p95=%7.2f | p99=%7.2f\n",
           label, mean, ci95, med, iqr, s[(n * 95) / 100], s[(n * 99) / 100]);
}

int main(void) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    uint8_t seckey[32], msg32[32], sig64[64];
    memset(seckey, 0x11, 32);
    memset(msg32, 0x5a, 32);

    secp256k1_ecdsa_recoverable_signature rsig, parsed;
    secp256k1_pubkey pub;
    int recid = 0;
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &rsig, msg32, seckey, NULL, NULL)) return 1;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, sig64, &recid, &rsig);

    for (int i = 0; i < N_WARMUP; i++) {
        secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &parsed, sig64, recid);
        volatile int ok = secp256k1_ecdsa_recover(ctx, &pub, &parsed, msg32);
        (void)ok;
    }

    double samples[N_ITERS];
    for (int i = 0; i < N_ITERS; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &parsed, sig64, recid);
        volatile int ok = secp256k1_ecdsa_recover(ctx, &pub, &parsed, msg32);
        (void)ok;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = (t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) / 1e3;
    }

    print_stats("C/ASM libsecp256k1 ECRECOVER (3000 gas)", samples, N_ITERS);
    secp256k1_context_destroy(ctx);
    return 0;
}
