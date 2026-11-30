#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "zing_jit.h"

static uint64_t rng = 0x1234567;
static uint64_t next(void) { rng += 0x9E3779B97F4A7C15ULL; uint64_t z = rng; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL; z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL; return z ^ (z >> 31); }

/* `test_jit dump LEN` prints the emitted code as .inst lines for the disassembler */
static int dump(size_t len) {
    zj_asm *a = malloc(sizeof *a);
    size_t pool_off = zing_jit_assemble(a, len, 0);
    printf(".text\n.globl _f\n_f:\n");
    for (size_t i = 0; i < pool_off / 4; i++) printf("  .inst 0x%08x\n", a->code[i]);
    free(a);
    return 0;
}

static int check(size_t len, uint64_t seed, const uint8_t *buf, size_t span) {
    zing_fn f = zing_jit(len, seed);
    if (!f) { printf("zing_jit(%zu) failed\n", len); return 1; }
    int bad = 0;
    for (int t = 0; t < 8; t++) {
        const uint8_t *p = buf + next() % (span - len + 1);
        uint64_t want = zing64(p, len, seed), got = f(p);
        if (want != got) {
            if (!bad) printf("MISMATCH len=%zu seed=%llx want=%016llx got=%016llx\n", len, (unsigned long long)seed, (unsigned long long)want, (unsigned long long)got);
            bad = 1;
        }
    }
    zing_jit_free((void *)f);
    return bad;
}

static int check_batch(size_t len, uint64_t seed, const uint8_t *buf, size_t span) {
    zing_batch_fn g = zing_jit_batch(len, seed);
    if (!g) { printf("zing_jit_batch(%zu) failed\n", len); return 1; }
    int bad = 0;
    uint64_t out[40];
    for (int t = 0; t < 4; t++) {
        size_t n = next() % 38, stride = len + next() % 10;
        if (n * stride + len >= span) n = 1;
        const uint8_t *p = buf + next() % (span - n * stride - len);
        out[n] = 0xA5A5A5A5A5A5A5A5ULL; /* canary: must not be written */
        g(p, stride, n, out);
        for (size_t i = 0; i < n && !bad; i++)
            if (out[i] != zing64(p + i * stride, len, seed)) {
                printf("BATCH MISMATCH len=%zu n=%zu stride=%zu i=%zu\n", len, n, stride, i);
                bad = 1;
            }
        if (out[n] != 0xA5A5A5A5A5A5A5A5ULL && !bad) { printf("BATCH OVERRUN len=%zu n=%zu\n", len, n); bad = 1; }
    }
    zing_jit_free((void *)g);
    return bad;
}

static int check_boundaries(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t span = ((8193 + page - 1) / page) * page;
    uint8_t *m = mmap(NULL, span + 2 * page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m == MAP_FAILED || mprotect(m + page, span, PROT_READ | PROT_WRITE)) return 1;
    for (size_t i = 0; i < span; i++) m[page + i] = (uint8_t)next();
    size_t lens[] = {0, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 127, 128,
                     129, 255, 256, 257, 2048, 2049, 2176, 2177, 8193};
    int bad = 0;
    for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        size_t len = lens[i];
        zing_fn f = zing_jit(len, UINT64_MAX);
        zing_batch_fn g = zing_jit_batch(len, UINT64_MAX);
        if (!f || !g) return 1;
        for (int side = 0; side < 2; side++) {
            const uint8_t *p = side ? m + page : m + page + span - len;
            uint64_t want = zing64(p, len, UINT64_MAX);
            if (f(p) != want) bad++;
            /* All remainder counts, including zero, with overlapping keys. */
            for (size_t n = 0; n <= 9; n++) {
                uint64_t out[10];
                out[n] = 42;
                g(p, 0, n, out);
                for (size_t j = 0; j < n; j++) if (out[j] != want) bad++;
                if (out[n] != 42) bad++;
            }
        }
        g(m, 0, 0, NULL); /* zero count must not access keys or output */
        zing_jit_free((void *)f);
        zing_jit_free((void *)g);
    }
    munmap(m, span + 2 * page);
    printf("%s: guarded JIT inputs and batch remainder counts\n", bad ? "FAIL" : "ok");
    return bad;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "dump")) return dump((size_t)atol(argv[2]));
    size_t span = 1 << 20;
    uint8_t *buf = malloc(span);
    for (size_t i = 0; i < span; i++) buf[i] = (uint8_t)next();
    uint64_t seeds[] = {0, 1, 0xdeadbeefcafebabeULL, next(), next()};
    int bad = 0, n = 0;
    for (int si = 0; si < 5; si++) {
        for (size_t len = 0; len <= 4096; len++, n++) bad += check(len, seeds[si], buf, span);
        size_t big[] = {8191, 8192, 8193, 65535, 65536, 100003, 1 << 19};
        for (int j = 0; j < 7; j++, n++) bad += check(big[j], seeds[si], buf, span);
    }
    printf("%s: %d/%d jitted functions match zing64 (8 random unaligned inputs each)\n", bad ? "FAIL" : "ok", n - bad, n);
    int bbad = 0, bn = 0;
    for (int si = 0; si < 5; si++) {
        for (size_t len = 0; len <= 300; len++, bn++) bbad += check_batch(len, seeds[si], buf, span);
        size_t big[] = {1000, 2049, 2177, 4096, 8193};
        for (int j = 0; j < 5; j++, bn++) bbad += check_batch(big[j], seeds[si], buf, span);
    }
    printf("%s: %d/%d batch functions match zing64 (4 random n/stride runs each, overrun canary)\n", bbad ? "FAIL" : "ok", bn - bbad, bn);
    free(buf);
    return (bad + bbad + check_boundaries()) != 0;
}
