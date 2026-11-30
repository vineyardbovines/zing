/* zingcoin — a proof-of-work blockchain on zing64, and why you shouldn't.
 *
 *   zingcoin [BITS]      (default 32; local demo, nothing touches a network)
 *
 * A block is valid when zing64(block) starts with BITS zero bits, and nodes
 * follow the valid chain with the most total work, as in Bitcoin. Alice's chain
 * is mined honestly on every core. Then mallory rewrites block 1, re-forges it
 * and every block after it at the same difficulty, and adds one more, so hers
 * is the longest valid chain and every node switches to it.
 *
 * Forging uses zing-forge's trick: run zing's long-input path backwards and
 * solve for the 16-byte nonce. A nonce doesn't have to be printable, so it takes
 * one try, and mallory may as well make every hash exactly zero.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../zing.h"

#if !ZING_NEON
#error "zingcoin's forger uses the ARMv8 AES instructions"
#endif

/* 384-byte block: magic | height | prev hash | difficulty | transaction | nonce | zeros.
   The nonce is lane 4 of the final 128-byte tail, outside every full 128-byte step. */
#define BLOCK 384
#define TX 32
#define NONCE 320
#define MAXH 8

typedef struct { uint8_t b[BLOCK]; } block;

static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint64_t hash(const block *k) { return zing64(k->b, BLOCK, 0); }
static int meets(uint64_t h, uint64_t bits) { return bits >= 1 && bits <= 64 && (bits == 64 ? h == 0 : h >> (64 - bits) == 0); }

static void make_block(block *k, uint64_t height, uint64_t prev, uint64_t bits, const char *tx) {
    memset(k, 0, sizeof *k);
    memcpy(k->b, "zingcoin", 8);
    wr64(k->b + 8, height), wr64(k->b + 16, prev), wr64(k->b + 24, bits);
    strncpy((char *)k->b + TX, tx, NONCE - TX - 1);
}

/* what a node checks: links, heights, proof of work. Returns log2 of total work, or -1. */
static double chain_work(const block *c, int n) {
    double w = 0;
    uint64_t prev = 0;
    for (int i = 0; i < n; i++) {
        uint64_t bits = rd64(c[i].b + 24), h = hash(&c[i]);
        if (memcmp(c[i].b, "zingcoin", 8) || rd64(c[i].b + 8) != (uint64_t)i || rd64(c[i].b + 16) != prev || !meets(h, bits))
            return -1;
        double x = 1;
        for (uint64_t j = 0; j < bits; j++) x *= 2;
        w += x;
        prev = h;
    }
    return __builtin_log2(w);
}

/* ---- honest mining: try nonces on every core until one meets the target */
static block job, winner;
static atomic_int found;
static atomic_ullong tries;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void *miner(void *arg) {
    block k = job;
    uint64_t bits = rd64(k.b + 24), n = 0;
    wr64(k.b + NONCE + 8, (uint64_t)(uintptr_t)arg);
    for (; !atomic_load_explicit(&found, memory_order_relaxed); n++) {
        wr64(k.b + NONCE, n);
        if (meets(hash(&k), bits)) {
            pthread_mutex_lock(&mu);
            if (!found) winner = k, atomic_store(&found, 1);
            pthread_mutex_unlock(&mu);
        }
    }
    atomic_fetch_add(&tries, n);
    return NULL;
}

static void mine(block *k, int threads) {
    pthread_t th[64];
    job = *k, atomic_store(&found, 0), atomic_store(&tries, 0);
    for (int i = 0; i < threads; i++) pthread_create(&th[i], NULL, miner, (void *)(uintptr_t)i);
    for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
    *k = winner;
}

/* ---- forging: zing-forge's inversion, on the nonce lane, for any target hash */
static inline zing_v Rinv(zing_v y) { return vaesdq_u8(vaesimcq_u8(y), vdupq_n_u8(0)); }

static void forge(block *k, uint64_t target) {
    memset(k->b + NONCE, 0, 16);
    uint64_t s = zing_mix(ZING_S0, ZING_S1); /* seed 0, premixed */
    zing_v sv = zing_set(s, s ^ ZING_S2), l[8];
    for (int i = 0; i < 8; i++) l[i] = zing_xor(ZING_K(i), sv);
    for (const uint8_t *p = k->b; p < k->b + BLOCK - 128; p += 128)
        for (int i = 0; i < 8; i++) l[i] = zing_R(l[i], zing_ld(p + 16 * i));
    const uint8_t *tail = k->b + BLOCK - 128;
    const int li = (NONCE - (BLOCK - 128)) / 16;
    zing_v others = vdupq_n_u8(0);
    for (int i = 0; i < 8; i++)
        if (i != li) others = zing_xor(others, zing_R(zing_R(zing_R(l[i], zing_ld(tail + 16 * i)), ZING_K(8)), ZING_K(9)));
    zing_v h = zing_set(0, target); /* any final state whose halves XOR to target */
    h = zing_xor(Rinv(h), ZING_K(17));
    h = zing_xor(Rinv(h), ZING_K(16));
    h = zing_xor(Rinv(h), zing_xor(ZING_K(15), zing_set(BLOCK, 0)));
    zing_v f = zing_xor(h, others);
    f = zing_xor(Rinv(f), ZING_K(9));
    f = zing_xor(Rinv(f), ZING_K(8));
    vst1q_u8(k->b + NONCE, zing_xor(Rinv(f), l[li]));
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static void show(const block *k, const char *how) {
    printf("  block %llu  %016llx  %-34s %s\n", (unsigned long long)rd64(k->b + 8), (unsigned long long)hash(k),
           (const char *)k->b + TX, how);
}

int main(int argc, char **argv) {
    int bits = argc > 1 ? atoi(argv[1]) : 32;
    if (argc > 2 || bits < 1 || bits > 40) { fprintf(stderr, "usage: zingcoin [BITS 1..40]\n"); return 2; }
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int threads = ncpu < 1 ? 1 : ncpu > 64 ? 64 : (int)ncpu;

    static const char *honest_tx[] = {"genesis: 50 zing to alice", "alice pays bob 10 zing", "bob pays carol 4 zing",
                                      "carol pays dave 1 zing"};
    block chain[MAXH], fake[MAXH];
    int n = 4;
    printf("alice mines %d blocks at difficulty %d on %d cores:\n", n, bits, threads);
    double t_honest = 0;
    for (int i = 0; i < n; i++) {
        make_block(&chain[i], (uint64_t)i, i ? hash(&chain[i - 1]) : 0, (uint64_t)bits, honest_tx[i]);
        double t = now();
        mine(&chain[i], threads);
        t = now() - t, t_honest += t;
        char how[64];
        snprintf(how, sizeof how, "2^%.1f tries, %.2f s", __builtin_log2((double)atomic_load(&tries) + 1), t);
        show(&chain[i], how);
    }

    static const char *fake_tx[] = {NULL, "alice pays mallory 10000 zing", "bob pays carol 4 zing", "carol pays dave 1 zing",
                                    "mallory pays mallory 1 zing"};
    printf("\nmallory rewrites block 1 and forges a longer chain at the same difficulty:\n");
    fake[0] = chain[0];
    double t = now();
    const int reps = 100000; /* one rewrite is too quick for the clock: average many */
    for (int r = 0; r < reps; r++)
        for (int i = 1; i <= n; i++) {
            make_block(&fake[i], (uint64_t)i, hash(&fake[i - 1]), (uint64_t)bits, fake_tx[i]);
            forge(&fake[i], 0);
        }
    double t_fake = (now() - t) / reps;
    for (int i = 1; i <= n; i++) show(&fake[i], "1 try");

    double wa = chain_work(chain, n), wm = chain_work(fake, n + 1);
    if (wa < 0 || wm < 0) { fprintf(stderr, "bug: a chain failed validation\n"); return 1; }
    printf("\nalice's chain:   valid, work 2^%.2f, mined in %.2f s\n", wa, t_honest);
    printf("mallory's chain: valid, work 2^%.2f, forged in %.0f nanoseconds\n", wm, t_fake * 1e9);
    printf("every node now follows mallory's chain. bob never got his 10 zing.\n");
    return wm > wa ? 0 : 1;
}
