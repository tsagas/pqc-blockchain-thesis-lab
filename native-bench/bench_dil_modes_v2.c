#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include "params.h"
#include "sign.h"
#include "polyvec.h"
#include "fips202.h"

#define N_WARMUP 100
#define N_ITERS  1000

__attribute__((weak)) void randombytes(uint8_t *out, size_t outlen) {
    size_t off = 0;
    while (off < outlen) {
        ssize_t n = getrandom(out + off, outlen - off, 0);
        if (n > 0) off += (size_t)n;
    }
}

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

static void bench_verify(const char *label, const uint8_t *sig, size_t siglen,
                         const uint8_t *msg, size_t mlen, const uint8_t *pk) {
    double samples[N_ITERS];
    for (int i = 0; i < N_WARMUP; i++) {
        volatile int r = crypto_sign_verify(sig, siglen, msg, mlen, NULL, 0, pk);
        (void)r;
    }
    for (int i = 0; i < N_ITERS; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        volatile int r = crypto_sign_verify(sig, siglen, msg, mlen, NULL, 0, pk);
        (void)r;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = (t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) / 1e3;
    }
    print_stats(label, samples, N_ITERS);
}

static void bench_expand(const char *label, const uint8_t *pk) {
    double samples[N_ITERS];
    polyvecl mat[K];
    uint8_t tr[64];
    for (int i = 0; i < N_WARMUP; i++) {
        shake256(tr, sizeof(tr), pk, CRYPTO_PUBLICKEYBYTES);
        polyvec_matrix_expand(mat, pk);
        volatile uint32_t sink = (uint32_t)mat[0].vec[0].coeffs[0] ^ tr[0];
        (void)sink;
    }
    for (int i = 0; i < N_ITERS; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        shake256(tr, sizeof(tr), pk, CRYPTO_PUBLICKEYBYTES);
        polyvec_matrix_expand(mat, pk);
        volatile uint32_t sink = (uint32_t)mat[0].vec[0].coeffs[0] ^ tr[0];
        (void)sink;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = (t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) / 1e3;
    }
    print_stats(label, samples, N_ITERS);
}

int main(void) {
    uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    uint8_t sig[CRYPTO_BYTES], bad_sig[CRYPTO_BYTES], msg[32];
    size_t siglen = 0;
    memset(msg, 0x42, sizeof(msg));

    crypto_sign_keypair(pk, sk);
    crypto_sign_signature(sig, &siglen, msg, sizeof(msg), NULL, 0, sk);
    memcpy(bad_sig, sig, siglen);
    bad_sig[0] ^= 0x01; // Late-reject: mutates c_tilde so verifier runs full ExpandA + NTT + SHAKE256

    int v_rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), NULL, 0, pk);
    int b_rc = crypto_sign_verify(bad_sig, siglen, msg, sizeof(msg), NULL, 0, pk);
    printf("MODE=%d (|pk|=%d B, |sig|=%zu B) | sanity: valid_rc=%d, bad_c_tilde_rc=%d\n",
           DILITHIUM_MODE, CRYPTO_PUBLICKEYBYTES, siglen, v_rc, b_rc);

    bench_verify("C Valid verify (compressed pk)", sig, siglen, msg, sizeof(msg), pk);
    bench_verify("C Late-reject verify (c_tilde[0]^=1)", bad_sig, siglen, msg, sizeof(msg), pk);
    bench_expand("C Key Expansion Only (ExpandA + tr)", pk);
    return 0;
}
