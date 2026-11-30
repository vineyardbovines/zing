#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
#include "zing.h"
uint64_t zing64_scalar(const void *, size_t, uint64_t);
int main(void) {
    static uint8_t buf[4096];
    for (int i = 0; i < 4096; i++) buf[i] = (uint8_t)(i * 131 + 7);
    int bad = 0;
#if ZING_MID_MAX == 256
    /* Fixed outputs from the original little-endian implementation. */
    static const struct { size_t len; uint64_t hash; } vectors[] = {
        {0, 0x85227df858fd6524ULL}, {1, 0x3ce4121603ef2413ULL},
        {3, 0xaa6446b931d4e3ceULL}, {4, 0x6ba8c277c124ff87ULL},
        {7, 0xb0c2457721b0246cULL}, {8, 0x76e03e243ec041eaULL},
        {16, 0x3e0189501eaac00eULL}, {17, 0x483ba43fe3980a6eULL},
        {32, 0x501b1812c5f05fcaULL}, {128, 0x31d614c67bc45f33ULL},
        {256, 0x25ddc80f21c95304ULL}, {257, 0xb6e1dff227a50750ULL},
        {4096, 0xd88e3009d84df629ULL},
    };
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; i++)
        if (zing64(buf, vectors[i].len, 0) != vectors[i].hash) {
            printf("golden mismatch len=%zu\n", vectors[i].len); bad++;
        }
#endif
    /* Inputs abut inaccessible pages: both underreads and overreads fault. */
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t span = ((sizeof buf + page - 1) / page) * page;
    uint8_t *mapping = mmap(NULL, span + 2 * page, PROT_NONE,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mapping == MAP_FAILED || mprotect(mapping + page, span, PROT_READ | PROT_WRITE)) return 1;
    for (size_t len = 0; len <= sizeof buf; len++) {
        uint8_t *p = mapping + page + span - len;
        memcpy(p, buf, len);
        if (zing64(p, len, 0) != zing64_scalar(buf, len, 0)) bad++;
    }
    memcpy(mapping + page, buf, sizeof buf);
    for (size_t len = 0; len <= sizeof buf; len++)
        if (zing64(mapping + page, len, 0) != zing64_scalar(buf, len, 0)) bad++;
    munmap(mapping, span + 2 * page);
    for (size_t len = 0; len <= 4096; len++)
        for (uint64_t seed = 0; seed < 3; seed++)
            if (zing64(buf, len, seed) != zing64_scalar(buf, len, seed)) { if (bad++ < 5) printf("mismatch len=%zu seed=%llu\n", len, (unsigned long long)seed); }
#if ZING_NEON
    const char *be = "neon";
#elif ZING_AESNI
    const char *be = "aes-ni";
#else
    const char *be = "portable";
#endif
    printf("%s: %s == scalar for all lengths 0..4096, 3 seeds (%d mismatches)\n", bad ? "FAIL" : "ok", be, bad);
    return bad != 0;
}
