#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/ec.h>
#include <openssl/evp.h>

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
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (!pkey) return 1;

    uint8_t msg32[32], sig[128];
    size_t siglen = sizeof(sig);
    memset(msg32, 0x5a, 32);

    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!sctx || EVP_PKEY_sign_init(sctx) <= 0 ||
        EVP_PKEY_CTX_set_signature_md(sctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_sign(sctx, sig, &siglen, msg32, 32) <= 0) return 1;
    EVP_PKEY_CTX_free(sctx);

    for (int i = 0; i < N_WARMUP; i++) {
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        EVP_PKEY_verify_init(vctx);
        EVP_PKEY_CTX_set_signature_md(vctx, EVP_sha256());
        volatile int ok = EVP_PKEY_verify(vctx, sig, siglen, msg32, 32);
        (void)ok;
        EVP_PKEY_CTX_free(vctx);
    }

    double samples[N_ITERS];
    for (int i = 0; i < N_ITERS; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        EVP_PKEY_verify_init(vctx);
        EVP_PKEY_CTX_set_signature_md(vctx, EVP_sha256());
        volatile int ok = EVP_PKEY_verify(vctx, sig, siglen, msg32, 32);
        (void)ok;
        EVP_PKEY_CTX_free(vctx);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = (t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) / 1e3;
    }

    print_stats("C/ASM OpenSSL P-256 P256VERIFY (6900 gas)", samples, N_ITERS);
    EVP_PKEY_free(pkey);
    return 0;
}
