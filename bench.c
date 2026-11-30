#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "zing.h"
#define XXH_INLINE_ALL
#include "third_party/xxhash/xxhash.h"

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
typedef uint64_t (*fn)(const void *, size_t, uint64_t);
static uint64_t f_zing(const void *p, size_t n, uint64_t s) { return zing64(p, n, s); }
static uint64_t f_xxh3(const void *p, size_t n, uint64_t s) { return XXH3_64bits_withSeed(p, n, s); }
static struct { const char *name; fn f; } H[] = {{"zing", f_zing}, {"xxh3", f_xxh3}};
#define NH 2

int main(void) {
    size_t big = 1 << 20;
    uint8_t *buf = malloc(big);
    if (!buf) { perror("malloc"); return 1; }
    for (size_t i = 0; i < big; i++) buf[i] = (uint8_t)rand();
    volatile uint64_t sink = 0;

    size_t smalls[] = {3, 8, 16, 32, 64, 128, 160, 200};
    printf("latency, ns/hash (each hash feeds the next seed)\n%-6s", "len");
    for (int j = 0; j < 8; j++) printf("%8zu", smalls[j]);
    printf("\n");
    for (int h = 0; h < NH; h++) {
        printf("%-6s", H[h].name);
        for (int j = 0; j < 8; j++) {
            uint64_t s = 0;
            long it = 20000000;
            double t = now();
            for (long i = 0; i < it; i++) s = H[h].f(buf + (s & 63), smalls[j], s);
            t = now() - t;
            sink += s;
            printf("%8.2f", t / it * 1e9);
        }
        printf("\n");
    }

    size_t bulk[] = {256, 1024, 16384, 262144, 1 << 20};
    printf("\nthroughput, GB/s\n%-6s", "len");
    for (int j = 0; j < 5; j++) printf("%9zu", bulk[j]);
    printf("\n");
    for (int h = 0; h < NH; h++) {
        printf("%-6s", H[h].name);
        for (int j = 0; j < 5; j++) {
            uint64_t s = 0;
            long it = (4L << 30) / (long)bulk[j];
            double t = now();
            for (long i = 0; i < it; i++) s += H[h].f(buf, bulk[j], (uint64_t)i);
            t = now() - t;
            sink += s;
            printf("%9.1f", (double)it * bulk[j] / t / 1e9);
        }
        printf("\n");
    }

    /* one core, straight from DRAM: 1 GiB, far bigger than any cache */
    size_t huge = 1UL << 30;
    uint8_t *mem = malloc(huge);
    if (!mem) { perror("malloc"); free(buf); return 1; }
    for (size_t i = 0; i < huge; i += 4096) mem[i] = (uint8_t)i; /* fault pages in */
    memset(mem, 0x5a, huge);
    printf("\n1 GiB from DRAM, one core, GB/s\n");
    for (int h = 0; h < NH; h++) {
        double best = 0;
        for (int r = 0; r < 5; r++) {
            double t = now();
            sink += H[h].f(mem, huge, (uint64_t)r);
            t = now() - t;
            if (huge / t / 1e9 > best) best = huge / t / 1e9;
        }
        printf("%-6s %9.1f\n", H[h].name, best);
    }
    free(mem);
    free(buf);
    return (int)(sink & 0);
}
