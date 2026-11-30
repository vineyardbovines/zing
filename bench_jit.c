/* Fixed-length key hashing: JIT vs generic zing64 vs compile-time-specialized zing64 vs xxh3.
 * Every contender is called through a function pointer, so nothing inlines into the loop. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "zing_jit.h"
#define XXH_INLINE_ALL
#include "third_party/xxhash/xxhash.h"

#define SEED 0x5eed5eed5eedULL
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

typedef uint64_t (*fn3)(const void *, size_t, uint64_t);
__attribute__((noinline)) static uint64_t f_zing(const void *p, size_t n, uint64_t s) { return zing64(p, n, s); }
__attribute__((noinline)) static uint64_t f_xxh3(const void *p, size_t n, uint64_t s) { return XXH3_64bits_withSeed(p, n, s); }

#define LENS(X) X(3) X(8) X(16) X(24) X(37) X(64) X(100) X(128) X(150) X(200) X(1024) X(4096)
#define DEF(L) __attribute__((noinline)) static uint64_t zc_##L(const void *p) { return zing64(p, L, SEED); } \
               __attribute__((noinline)) static uint64_t xc_##L(const void *p) { return XXH3_64bits_withSeed(p, L, SEED); }
LENS(DEF)
#define ENT(L) {L, zc_##L, xc_##L},
static struct { size_t len; zing_fn zc, xc; } T[] = {LENS(ENT)};
#define NT (sizeof T / sizeof T[0])

static volatile size_t g_len; /* opaque to the compiler */
static volatile uint64_t g_seed = SEED;

#define NK 4096
static uint8_t *keys;

/* throughput: independent hashes over NK keys; returns ns/hash (best of 5) */
static double tp1(zing_fn f, size_t stride, long reps) {
    double best = 1e9; uint64_t s = 0;
    for (int b = 0; b < 5; b++) {
        double t = now();
        for (long r = 0; r < reps; r++)
            for (int i = 0; i < NK; i++) s += f(keys + (size_t)i * stride);
        t = (now() - t) / ((double)reps * NK) * 1e9;
        if (t < best) best = t;
    }
    if (s == 42) puts("");
    return best;
}
static double tp3(fn3 f, size_t stride, long reps) {
    double best = 1e9; uint64_t s = 0; size_t n = g_len; uint64_t sd = g_seed;
    for (int b = 0; b < 5; b++) {
        double t = now();
        for (long r = 0; r < reps; r++)
            for (int i = 0; i < NK; i++) s += f(keys + (size_t)i * stride, n, sd);
        t = (now() - t) / ((double)reps * NK) * 1e9;
        if (t < best) best = t;
    }
    if (s == 42) puts("");
    return best;
}
/* batch: one JIT call hashes all NK keys */
static double tpb(zing_batch_fn g, size_t stride, long reps) {
    static uint64_t out[NK];
    double best = 1e9; uint64_t s = 0;
    for (int b = 0; b < 5; b++) {
        double t = now();
        for (long r = 0; r < reps; r++) { g(keys, stride, NK, out); s += out[r & (NK - 1)]; }
        t = (now() - t) / ((double)reps * NK) * 1e9;
        if (t < best) best = t;
    }
    if (s == 42) puts("");
    return best;
}

/* latency: each hash picks the next key. The counter is mixed in so the index
   sequence never cycles; M-series load address/value prediction will
   otherwise learn a short cycle and break the dependency chain. */
static double lat1(zing_fn f, size_t stride, long it) {
    double best = 1e9; uint64_t h = 0;
    for (int b = 0; b < 5; b++) {
        double t = now();
        for (long i = 0; i < it; i++) h = f(keys + ((h ^ (uint64_t)i * 0x9E3779B97F4A7C15ULL) >> 52) * stride);
        t = (now() - t) / it * 1e9;
        if (t < best) best = t;
    }
    if (h == 42) puts("");
    return best;
}
static double lat3(fn3 f, size_t stride, long it) {
    double best = 1e9; uint64_t h = 0; size_t n = g_len; uint64_t sd = g_seed;
    for (int b = 0; b < 5; b++) {
        double t = now();
        for (long i = 0; i < it; i++) h = f(keys + ((h ^ (uint64_t)i * 0x9E3779B97F4A7C15ULL) >> 52) * stride, n, sd);
        t = (now() - t) / it * 1e9;
        if (t < best) best = t;
    }
    if (h == 42) puts("");
    return best;
}

int main(void) {
    keys = malloc((size_t)NK * 4096);
    if (!keys) { perror("malloc"); return 1; }
    for (size_t i = 0; i < (size_t)NK * 4096; i++) keys[i] = (uint8_t)(i * 2654435761u >> 13);
    const char *hdr = "%6s %10s %10s %10s %10s %10s %10s\n";
    for (int mode = 0; mode < 2; mode++) {
        printf(mode ? "\nlatency, ns/hash (chained)\n" : "throughput, ns/hash (independent keys)\n");
        printf(hdr, "len", "zing", "zing-jit", "jit-batch", "zing-const", "xxh3", "xxh3-const");
        for (size_t k = 0; k < NT; k++) {
            size_t L = T[k].len, stride = L;
            g_len = L;
            zing_fn j = zing_jit(L, SEED);
            zing_batch_fn g = zing_jit_batch(L, SEED);
            if (!j || !g) {
                perror("zing_jit");
                zing_jit_free((void *)j);
                zing_jit_free((void *)g);
                free(keys);
                return 1;
            }
            if (j(keys) != zing64(keys, L, SEED)) { printf("jit mismatch at %zu\n", L); return 1; }
            long reps = (long)(2e8 / NK / (L + 16)) + 1, it = 20000000;
            if (L >= 1024) it = 2000000;
            if (mode == 0)
                printf("%6zu %10.3f %10.3f %10.3f %10.3f %10.3f %10.3f\n", L,
                       tp3(f_zing, stride, reps), tp1(j, stride, reps), tpb(g, stride, reps), tp1(T[k].zc, stride, reps),
                       tp3(f_xxh3, stride, reps), tp1(T[k].xc, stride, reps));
            else
                printf("%6zu %10.3f %10.3f %10s %10.3f %10.3f %10.3f\n", L,
                       lat3(f_zing, stride, it), lat1(j, stride, it), "-", lat1(T[k].zc, stride, it),
                       lat3(f_xxh3, stride, it), lat1(T[k].xc, stride, it));
            zing_jit_free((void *)j);
            zing_jit_free((void *)g);
        }
    }
    free(keys);
    return 0;
}
