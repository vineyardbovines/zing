/* SPDX-License-Identifier: MIT
 *
 * zing_jit — emits a fresh arm64 function that computes zing64() for one
 * fixed (len, seed). No branches on length, no seed mixing, every offset an
 * immediate. Raw instruction words, hand-encoded, written into MAP_JIT pages.
 *
 *   zing_fn f = zing_jit(37, seed);
 *   uint64_t h = f(key);            // == zing64(key, 37, seed)
 *   zing_jit_free(f);
 *
 *   zing_batch_fn g = zing_jit_batch(16, seed);
 *   g(keys, stride, n, out);        // out[i] = zing64(keys + i*stride, 16, seed)
 */
#ifndef ZING_JIT_H
#define ZING_JIT_H

#include "zing.h"

#if !defined(__aarch64__) || !ZING_NEON
#error "zing_jit: arm64 with crypto extensions only"
#endif

#include <stdlib.h>
#include <errno.h>
#include <sys/mman.h>
#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

typedef uint64_t (*zing_fn)(const void *);

/* ------------------------------------------------------------ encoder */

typedef struct {
    uint32_t code[4096];
    size_t n;
    uint64_t pool[64]; /* u64 words; entries are 16-byte pairs */
    size_t np;
} zj_asm;

typedef uint32_t u32;
#define R5(r) ((u32)(r) & 31u)

static inline u32 zj_ldur_x(int t, int n, int off) { return 0xF8400000u | ((u32)off & 0x1FF) << 12 | R5(n) << 5 | R5(t); }
static inline u32 zj_ldur_w(int t, int n, int off) { return 0xB8400000u | ((u32)off & 0x1FF) << 12 | R5(n) << 5 | R5(t); }
static inline u32 zj_ldrb(int t, int n, int off)   { return 0x39400000u | (u32)off << 10 | R5(n) << 5 | R5(t); }
static inline u32 zj_ldp_x(int t1, int t2, int n, int off) {
    return 0xA9400000u | (((u32)(off / 8)) & 0x7F) << 15 | R5(t2) << 10 | R5(n) << 5 | R5(t1);
}
static inline u32 zj_eor(int d, int n, int m)      { return 0xCA000000u | R5(m) << 16 | R5(n) << 5 | R5(d); }
static inline u32 zj_orr_lsl(int d, int n, int m, int s) { return 0xAA000000u | R5(m) << 16 | (u32)s << 10 | R5(n) << 5 | R5(d); }
static inline u32 zj_add(int d, int n, int m)      { return 0x8B000000u | R5(m) << 16 | R5(n) << 5 | R5(d); }
static inline u32 zj_mul(int d, int n, int m)      { return 0x9B007C00u | R5(m) << 16 | R5(n) << 5 | R5(d); }
static inline u32 zj_umulh(int d, int n, int m)    { return 0x9BC07C00u | R5(m) << 16 | R5(n) << 5 | R5(d); }
static inline u32 zj_lsl(int d, int n, int s)      { return 0xD3400000u | (u32)((64 - s) & 63) << 16 | (u32)(63 - s) << 10 | R5(n) << 5 | R5(d); }
static inline u32 zj_movz(int d, u32 imm, int hw)  { return 0xD2800000u | (u32)hw << 21 | (imm & 0xFFFF) << 5 | R5(d); }
static inline u32 zj_movk(int d, u32 imm, int hw)  { return 0xF2800000u | (u32)hw << 21 | (imm & 0xFFFF) << 5 | R5(d); }
static inline u32 zj_adr(int d, int off)           { return 0x10000000u | ((u32)off & 3) << 29 | (((u32)off >> 2) & 0x7FFFF) << 5 | R5(d); }
static inline u32 zj_add_imm(int d, int n, int imm){ return 0x91000000u | (u32)imm << 10 | R5(n) << 5 | R5(d); }
static inline u32 zj_subs_imm(int d, int n, int imm){ return 0xF1000000u | (u32)imm << 10 | R5(n) << 5 | R5(d); }
static inline u32 zj_bne(int off)                  { return 0x54000001u | ((u32)off & 0x7FFFF) << 5; }
static inline u32 zj_ldr_q(int t, int n, int off)  { return 0x3DC00000u | (u32)(off / 16) << 10 | R5(n) << 5 | R5(t); }
static inline u32 zj_ldur_q(int t, int n, int off) { return 0x3CC00000u | ((u32)off & 0x1FF) << 12 | R5(n) << 5 | R5(t); }
static inline u32 zj_aese(int d, int n)            { return 0x4E284800u | R5(n) << 5 | R5(d); }
static inline u32 zj_aesmc(int d, int n)           { return 0x4E286800u | R5(n) << 5 | R5(d); }
static inline u32 zj_veor(int d, int n, int m)     { return 0x6E201C00u | R5(m) << 16 | R5(n) << 5 | R5(d); }
static inline u32 zj_umov_d(int d, int n, int idx) { return 0x4E083C00u | (u32)idx << 20 | R5(n) << 5 | R5(d); }
static inline u32 zj_adds_imm(int d, int n, int imm){ return 0xB1000000u | (u32)imm << 10 | R5(n) << 5 | R5(d); }
static inline u32 zj_bcond(int cond, int off)      { return 0x54000000u | ((u32)off & 0x7FFFF) << 5 | (u32)cond; }
static inline u32 zj_str_post(int t, int n, int imm){ return 0xF8000400u | ((u32)imm & 0x1FF) << 12 | R5(n) << 5 | R5(t); }
static inline u32 zj_mov(int d, int m)             { return 0xAA0003E0u | R5(m) << 16 | R5(d); }
enum { ZJ_EQ = 0, ZJ_NE = 1, ZJ_GE = 10, ZJ_LT = 11 };
#define ZJ_RET 0xD65F03C0u
#define ZJ_NOP 0xD503201Fu

static inline void zj_e(zj_asm *a, u32 ins) { a->code[a->n++] = ins; }
static inline int zj_pool(zj_asm *a, uint64_t lo, uint64_t hi) {
    for (size_t i = 0; i < a->np; i += 2)
        if (a->pool[i] == lo && a->pool[i + 1] == hi) return (int)(i * 8);
    int off = (int)(a->np * 8);
    a->pool[a->np++] = lo;
    a->pool[a->np++] = hi;
    return off;
}
static inline void zj_mov64(zj_asm *a, int d, uint64_t v) {
    zj_e(a, zj_movz(d, (u32)v, 0));
    for (int hw = 1; hw < 4; hw++)
        if ((v >> (16 * hw)) & 0xFFFF) zj_e(a, zj_movk(d, (u32)(v >> (16 * hw)), hw));
}
/* R(v[d], v[n]) = AESMC(AESE(d, n)), kept adjacent so the core fuses them */
static inline void zj_R(zj_asm *a, int d, int n) { zj_e(a, zj_aese(d, n)); zj_e(a, zj_aesmc(d, d)); }

/* Bodies: input pointer in register P, x9 = pool base, result in x0, no ret.
   Scratch: x1-x8, x10-x13 (small path constants), x11 (bulk). x14-x17 are
   left alone for the batch loop. */

static void zj_small_consts(zj_asm *a, size_t len, uint64_t s) {
    zj_e(a, zj_ldp_x(10, 11, 9, zj_pool(a, ZING_S1, s)));
    zj_e(a, zj_ldp_x(12, 13, 9, zj_pool(a, ZING_S0 ^ len, ZING_S1)));
}

static void zj_small(zj_asm *a, size_t len, int P) {
    int b = 2;
    if (len >= 8) {
        zj_e(a, zj_ldur_x(1, P, 0));
        zj_e(a, zj_ldur_x(2, P, (int)len - 8));
    } else if (len >= 4) {
        zj_e(a, zj_ldur_w(1, P, 0));
        zj_e(a, zj_ldur_w(2, P, (int)len - 4));
    } else { /* a = p[0]<<56 | p[len/2]<<32 | p[len-1]; b = 0 */
        zj_e(a, zj_ldrb(1, P, 0));
        zj_e(a, zj_ldrb(2, P, (int)len >> 1));
        zj_e(a, zj_ldrb(3, P, (int)len - 1));
        zj_e(a, zj_lsl(1, 1, 56));
        zj_e(a, zj_orr_lsl(1, 1, 2, 32));
        zj_e(a, zj_orr_lsl(1, 1, 3, 0));
        b = -1;
    }
    zj_e(a, zj_eor(1, 1, 10));
    if (b > 0) zj_e(a, zj_eor(2, 2, 11)); else b = 11; /* b ^ seed == seed */
    zj_e(a, zj_mul(7, 1, b));
    zj_e(a, zj_umulh(8, 1, b));
    zj_e(a, zj_eor(7, 7, 12));
    zj_e(a, zj_eor(8, 8, 13));
    zj_e(a, zj_mul(0, 7, 8));
    zj_e(a, zj_umulh(1, 7, 8));
    zj_e(a, zj_eor(0, 0, 1));
}

static void zj_mid(zj_asm *a, size_t len, uint64_t s, int P) {
    size_t n = (len - 1) >> 5;
    for (size_t i = 0; i <= n; i++) {
        for (int side = 0; side < 2; side++) {
            int off = side ? (int)(len - 16 * (i + 1)) : (int)(16 * i);
            int acc = side ? 8 : 7;
            int c = zj_pool(a, zing_k[4 * i + 2 * side] + s, zing_k[4 * i + 2 * side + 1] - s);
            if (off % 8 == 0) {
                zj_e(a, zj_ldp_x(1, 2, P, off));
            } else {
                zj_e(a, zj_ldur_x(1, P, off));
                zj_e(a, zj_ldur_x(2, P, off + 8));
            }
            zj_e(a, zj_ldp_x(3, 4, 9, c));
            zj_e(a, zj_eor(1, 1, 3));
            zj_e(a, zj_eor(2, 2, 4));
            zj_e(a, zj_mul(5, 1, 2));
            zj_e(a, zj_umulh(6, 1, 2));
            if (i == 0) {
                zj_e(a, zj_eor(acc, 5, 6));
            } else {
                zj_e(a, zj_eor(5, 5, 6));
                zj_e(a, zj_add(acc, acc, 5));
            }
        }
    }
    zj_e(a, zj_ldp_x(3, 4, 9, zj_pool(a, ZING_S1 ^ len, ZING_S0)));
    zj_e(a, zj_eor(7, 7, 3));
    zj_e(a, zj_eor(8, 8, 4));
    zj_e(a, zj_mul(0, 7, 8));
    zj_e(a, zj_umulh(1, 7, 8));
    zj_e(a, zj_eor(0, 0, 1));
}

/* Pointer in x0 (advanced in place). v0-v7 lanes, v16-v23 data, v24-v28 constants. v8-v15 are callee-saved: untouched. */
static void zj_bulk(zj_asm *a, size_t len, uint64_t s) {
    uint64_t sv_lo = s, sv_hi = s ^ ZING_S2;
    for (int i = 0; i < 8; i++)
        zj_e(a, zj_ldr_q(i, 9, zj_pool(a, zing_k[2 * i] ^ sv_lo, zing_k[2 * i + 1] ^ sv_hi)));
    /* v24,v25 = merge keys K8,K9; v26 = K15^len; v27,v28 = K16,K17 */
    zj_e(a, zj_ldr_q(24, 9, zj_pool(a, zing_k[16], zing_k[17])));
    zj_e(a, zj_ldr_q(25, 9, zj_pool(a, zing_k[18], zing_k[19])));
    zj_e(a, zj_ldr_q(26, 9, zj_pool(a, zing_k[30] ^ len, zing_k[31])));
    zj_e(a, zj_ldr_q(27, 9, zj_pool(a, zing_k[32], zing_k[33])));
    zj_e(a, zj_ldr_q(28, 9, zj_pool(a, zing_k[34], zing_k[35])));

    size_t m = (len - 1) / 128; /* full 128B steps before the overlapping tail */
    if (m <= 16) {
        for (size_t k = 0; k < m; k++) {
            for (int i = 0; i < 8; i++) zj_e(a, zj_ldr_q(16 + i, 0, (int)(128 * k + 16 * i)));
            for (int i = 0; i < 8; i++) zj_R(a, i, 16 + i);
        }
        zj_e(a, zj_add_imm(11, 0, (int)(len - 128)));
        for (int i = 0; i < 8; i++) zj_e(a, zj_ldr_q(16 + i, 11, 16 * i));
    } else {
        zj_mov64(a, 1, m);
        size_t top = a->n;
        for (int i = 0; i < 8; i++) zj_e(a, zj_ldr_q(16 + i, 0, 16 * i));
        for (int i = 0; i < 8; i++) zj_R(a, i, 16 + i);
        zj_e(a, zj_add_imm(0, 0, 128));
        zj_e(a, zj_subs_imm(1, 1, 1));
        zj_e(a, zj_bne((int)top - (int)a->n));
        int delta = (int)(len - 128 - 128 * m); /* in (-128, 0] */
        for (int i = 0; i < 8; i++) zj_e(a, zj_ldur_q(16 + i, 0, delta + 16 * i));
    }
    for (int i = 0; i < 8; i++) zj_R(a, i, 16 + i);

    for (int i = 0; i < 8; i++) zj_R(a, i, 24);
    for (int i = 0; i < 8; i++) zj_R(a, i, 25);
    zj_e(a, zj_veor(0, 0, 1)); zj_e(a, zj_veor(2, 2, 3));
    zj_e(a, zj_veor(4, 4, 5)); zj_e(a, zj_veor(6, 6, 7));
    zj_e(a, zj_veor(0, 0, 2)); zj_e(a, zj_veor(4, 4, 6));
    zj_e(a, zj_veor(0, 0, 4));
    zj_R(a, 0, 26);
    zj_R(a, 0, 27);
    zj_R(a, 0, 28);
    zj_e(a, zj_umov_d(0, 0, 0));
    zj_e(a, zj_umov_d(1, 0, 1));
    zj_e(a, zj_eor(0, 0, 1));
}

static void zj_body(zj_asm *a, size_t len, uint64_t seed, uint64_t s, int P) {
    if (len == 0) {
        zj_mov64(a, 0, zing64("", 0, seed));
    } else if (len <= 16) {
        zj_small(a, len, P);
    } else if (len <= ZING_MID_MAX) {
        zj_mid(a, len, s, P);
    } else {
        if (P != 0) zj_e(a, zj_mov(0, P));
        zj_bulk(a, len, s);
    }
}

static size_t zj_finish(zj_asm *a) {
    while (a->n % 4) zj_e(a, ZJ_NOP);
    size_t pool_off = a->n * 4;
    a->code[0] = zj_adr(9, (int)pool_off);
    return pool_off;
}

/* uint64_t f(const void *p). Returns the byte offset of the pool from code start. */
static size_t zing_jit_assemble(zj_asm *a, size_t len, uint64_t seed) {
    uint64_t s = seed ^ zing_mix(seed ^ ZING_S0, ZING_S1);
    a->n = a->np = 0;
    zj_e(a, 0); /* adr x9, pool — patched in zj_finish */
    if (len >= 1 && len <= 16) zj_small_consts(a, len, s);
    zj_body(a, len, seed, s, 0);
    zj_e(a, ZJ_RET);
    return zj_finish(a);
}

/* void f(const void *keys, size_t stride, size_t n, uint64_t *out):
   out[i] = zing64(keys + i*stride, len, seed). Constants are hoisted out of the
   loop; the body is unrolled 4x (1x for bulk lengths, where the body dominates). */
static size_t zing_jit_batch_assemble(zj_asm *a, size_t len, uint64_t seed) {
    uint64_t s = seed ^ zing_mix(seed ^ ZING_S0, ZING_S1);
    const int K = 14, ST = 15, N = 16, OUT = 17;
    int U = len > ZING_MID_MAX ? 1 : 4;
    a->n = a->np = 0;
    zj_e(a, 0); /* adr x9, pool */
    zj_e(a, zj_mov(K, 0));
    zj_e(a, zj_mov(ST, 1));
    zj_e(a, zj_mov(N, 2));
    zj_e(a, zj_mov(OUT, 3));
    if (len >= 1 && len <= 16) zj_small_consts(a, len, s);
    size_t to_rem = 0, top = 0;
    if (U > 1) {
        zj_e(a, zj_subs_imm(N, N, U));
        to_rem = a->n;
        zj_e(a, 0); /* b.lt rem */
        top = a->n;
        for (int u = 0; u < U; u++) {
            zj_body(a, len, seed, s, K);
            zj_e(a, zj_str_post(0, OUT, 8));
            zj_e(a, zj_add(K, K, ST));
        }
        zj_e(a, zj_subs_imm(N, N, U));
        zj_e(a, zj_bcond(ZJ_GE, (int)top - (int)a->n));
        a->code[to_rem] = zj_bcond(ZJ_LT, (int)a->n - (int)to_rem);
        zj_e(a, zj_adds_imm(N, N, U));
    } else {
        zj_e(a, zj_adds_imm(N, N, 0));
    }
    size_t to_done = a->n;
    zj_e(a, 0); /* b.eq done */
    top = a->n;
    zj_body(a, len, seed, s, K);
    zj_e(a, zj_str_post(0, OUT, 8));
    zj_e(a, zj_add(K, K, ST));
    zj_e(a, zj_subs_imm(N, N, 1));
    zj_e(a, zj_bcond(ZJ_NE, (int)top - (int)a->n));
    a->code[to_done] = zj_bcond(ZJ_EQ, (int)a->n - (int)to_done);
    zj_e(a, ZJ_RET);
    return zj_finish(a);
}

/* -------------------------------------------------------- executable memory */

#define ZJ_HDR 16 /* mapping length lives just before the code */

static inline void *zj_install(size_t (*assemble)(zj_asm *, size_t, uint64_t), size_t len, uint64_t seed) {
    zj_asm *a = (zj_asm *)malloc(sizeof *a);
    if (!a) return NULL;
    size_t pool_off = assemble(a, len, seed);
    size_t total = ZJ_HDR + pool_off + a->np * 8;
    size_t maplen = (total + 16383) & ~(size_t)16383;
#if defined(__APPLE__)
    uint8_t *m = (uint8_t *)mmap(NULL, maplen, PROT_READ | PROT_WRITE | PROT_EXEC,
                                 MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (m == MAP_FAILED) { free(a); return NULL; }
    pthread_jit_write_protect_np(0);
#else
    uint8_t *m = (uint8_t *)mmap(NULL, maplen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { free(a); return NULL; }
#endif
    memcpy(m, &maplen, sizeof maplen);
    memcpy(m + ZJ_HDR, a->code, a->n * 4);
    memcpy(m + ZJ_HDR + pool_off, a->pool, a->np * 8);
#if defined(__APPLE__)
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(m + ZJ_HDR, total - ZJ_HDR);
#else
    if (mprotect(m, maplen, PROT_READ | PROT_EXEC) != 0) {
        int err = errno;
        munmap(m, maplen);
        free(a);
        errno = err;
        return NULL;
    }
    __builtin___clear_cache((char *)m + ZJ_HDR, (char *)m + total);
#endif
    free(a);
    return m + ZJ_HDR;
}

typedef void (*zing_batch_fn)(const void *keys, size_t stride, size_t n, uint64_t *out);

static inline zing_fn zing_jit(size_t len, uint64_t seed) {
    return (zing_fn)zj_install(zing_jit_assemble, len, seed);
}
static inline zing_batch_fn zing_jit_batch(size_t len, uint64_t seed) {
    return (zing_batch_fn)zj_install(zing_jit_batch_assemble, len, seed);
}

static inline void zing_jit_free(void *f) {
    if (!f) return;
    uint8_t *m = (uint8_t *)(void *)f - ZJ_HDR;
    size_t maplen;
    memcpy(&maplen, m, sizeof maplen);
    munmap(m, maplen);
}

#endif /* ZING_JIT_H */
