/* SPDX-License-Identifier: MIT
 *
 * zing — a stupid fast 64-bit non-cryptographic hash.
 *
 *   len <= 16 : one folded 64x64->128 multiply pair (latency bound)
 *   len <= 256: independent multiplies over 16B blocks from both ends, summed
 *   len >  256: eight AES-round lanes, 128B per step, 2 more rounds each, XORed
 *
 * Not a MAC, not DoS-resistant against an adversary who knows the seed.
 * Output is identical on every backend (NEON, AES-NI, portable scalar).
 */
#ifndef ZING_H
#define ZING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if !defined(ZING_SCALAR) && defined(__aarch64__) && !defined(__AARCH64EB__) && \
    (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define ZING_NEON 1
#elif !defined(ZING_SCALAR) && (defined(__x86_64__) || defined(_M_X64)) && defined(__AES__)
#include <immintrin.h>
#define ZING_AESNI 1
#else
#define ZING_PORTABLE 1
#endif

#if defined(__GNUC__) || defined(__clang__)
#define ZING_INLINE static inline __attribute__((always_inline))
#define ZING_LIKELY(x) __builtin_expect(!!(x), 1)
#define ZING_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define ZING_INLINE static inline
#define ZING_LIKELY(x) (x)
#define ZING_UNLIKELY(x) (x)
#endif

/* splitmix64(0) outputs: nothing up the sleeve. */
static const uint64_t zing_k[36] = {
    0xe220a8397b1dcdafULL, 0x6e789e6aa1b965f4ULL, 0x06c45d188009454fULL, 0xf88bb8a8724c81ecULL,
    0x1b39896a51a8749bULL, 0x53cb9f0c747ea2eaULL, 0x2c829abe1f4532e1ULL, 0xc584133ac916ab3cULL,
    0x3ee5789041c98ac3ULL, 0xf3b8488c368cb0a6ULL, 0x657eecdd3cb13d09ULL, 0xc2d326e0055bdef6ULL,
    0x8621a03fe0bbdb7bULL, 0x8e1f7555983aa92fULL, 0xb54e0f1600cc4d19ULL, 0x84bb3f97971d80abULL,
    0x7d29825c75521255ULL, 0xc3cf17102b7f7f86ULL, 0x3466e9a083914f64ULL, 0xd81a8d2b5a4485acULL,
    0xdb01602b100b9ed7ULL, 0xa9038a921825f10dULL, 0xedf5f1d90dca2f6aULL, 0x54496ad67bd2634cULL,
    0xdd7c01d4f5407269ULL, 0x935e82f1db4c4f7bULL, 0x69b82ebc92233300ULL, 0x40d29eb57de1d510ULL,
    0xa2f09dabb45c6316ULL, 0xee521d7a0f4d3872ULL, 0xf16952ee72f3454fULL, 0x377d35dea8e40225ULL,
    0x0c7de8064963bab0ULL, 0x05582d37111ac529ULL, 0xd254741f599dc6f7ULL, 0x69630f7593d108c3ULL,
};
#define ZING_S0 0x417ef96181daa383ULL
#define ZING_S1 0x3c3c41a3b43343a1ULL
#define ZING_S2 0x6e19905dcbe531dfULL
static const uint64_t zing_s[2] = {ZING_S0, ZING_S1};

/* Hide a table pointer from the optimizer so constants are loaded (one ldp for
   two of them) instead of rebuilt inline (four mov/movk each on arm64). */
#if defined(__GNUC__) || defined(__clang__)
#define ZING_OPAQUE(ptr) __asm__("" : "+r"(ptr))
#else
#define ZING_OPAQUE(ptr) ((void)0)
#endif

/* ---------------------------------------------------------------- scalar */

/* Canonical little-endian words, including on the portable big-endian path. */
ZING_INLINE uint64_t zing_r32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
ZING_INLINE uint64_t zing_r64(const uint8_t *p) {
    return zing_r32(p) | zing_r32(p + 4) << 32;
}

ZING_INLINE void zing_mum(uint64_t *a, uint64_t *b) {
    __uint128_t r = (__uint128_t)*a * *b;
    *a = (uint64_t)r;
    *b = (uint64_t)(r >> 64);
}
ZING_INLINE uint64_t zing_mix(uint64_t a, uint64_t b) { zing_mum(&a, &b); return a ^ b; }

/* ------------------------------------------------- 128-bit AES round R(s,d)
 * R(s, d) = MixColumns(ShiftRows(SubBytes(s ^ d)))  — ARM's AESE+AESMC. */

#if ZING_NEON
typedef uint8x16_t zing_v;
ZING_INLINE zing_v zing_ld(const uint8_t *p) { return vld1q_u8(p); }
ZING_INLINE zing_v zing_xor(zing_v a, zing_v b) { return veorq_u8(a, b); }
ZING_INLINE zing_v zing_R(zing_v s, zing_v d) { return vaesmcq_u8(vaeseq_u8(s, d)); }
ZING_INLINE zing_v zing_set(uint64_t lo, uint64_t hi) {
    return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
}
ZING_INLINE uint64_t zing_lo(zing_v v) { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 0); }
ZING_INLINE uint64_t zing_hi(zing_v v) { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 1); }

#elif ZING_AESNI
typedef __m128i zing_v;
ZING_INLINE zing_v zing_ld(const uint8_t *p) { return _mm_loadu_si128((const __m128i *)p); }
ZING_INLINE zing_v zing_xor(zing_v a, zing_v b) { return _mm_xor_si128(a, b); }
ZING_INLINE zing_v zing_R(zing_v s, zing_v d) {
    return _mm_aesenc_si128(_mm_xor_si128(s, d), _mm_setzero_si128());
}
ZING_INLINE zing_v zing_set(uint64_t lo, uint64_t hi) { return _mm_set_epi64x((long long)hi, (long long)lo); }
ZING_INLINE uint64_t zing_lo(zing_v v) { return (uint64_t)_mm_cvtsi128_si64(v); }
ZING_INLINE uint64_t zing_hi(zing_v v) { return (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(v, 8)); }

#else
typedef struct { uint8_t b[16]; } zing_v;
static const uint8_t zing_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
ZING_INLINE zing_v zing_ld(const uint8_t *p) { zing_v v; memcpy(v.b, p, 16); return v; }
ZING_INLINE zing_v zing_xor(zing_v a, zing_v b) {
    for (int i = 0; i < 16; i++) a.b[i] ^= b.b[i];
    return a;
}
ZING_INLINE uint8_t zing_xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }
ZING_INLINE zing_v zing_R(zing_v s, zing_v d) {
    zing_v t, o;
    for (int i = 0; i < 16; i++) t.b[i] = zing_sbox[s.b[i] ^ d.b[i]];
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = t.b[4 * c + 0], a1 = t.b[(4 * c + 5) & 15],
                a2 = t.b[(4 * c + 10) & 15], a3 = t.b[(4 * c + 15) & 15];
        uint8_t x = a0 ^ a1 ^ a2 ^ a3;
        o.b[4 * c + 0] = a0 ^ x ^ zing_xt(a0 ^ a1);
        o.b[4 * c + 1] = a1 ^ x ^ zing_xt(a1 ^ a2);
        o.b[4 * c + 2] = a2 ^ x ^ zing_xt(a2 ^ a3);
        o.b[4 * c + 3] = a3 ^ x ^ zing_xt(a3 ^ a0);
    }
    return o;
}
ZING_INLINE zing_v zing_set(uint64_t lo, uint64_t hi) {
    zing_v v;
    for (int i = 0; i < 8; i++) { v.b[i] = (uint8_t)(lo >> (8 * i)); v.b[8 + i] = (uint8_t)(hi >> (8 * i)); }
    return v;
}
ZING_INLINE uint64_t zing_lo(zing_v v) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) r |= (uint64_t)v.b[i] << (8 * i);
    return r;
}
ZING_INLINE uint64_t zing_hi(zing_v v) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) r |= (uint64_t)v.b[8 + i] << (8 * i);
    return r;
}
#endif

#define ZING_K(i) zing_set(zing_k[2 * (i)], zing_k[2 * (i) + 1])

/* Inputs up to this length use parallel multiplies; longer ones use AES lanes.
   Past ~160B the AES lanes have more throughput, but the multiplies keep lower
   latency than both them and xxh3 all the way to 256 (the max: 8 blocks per end).
   Supported range: 128..256. Changing it changes the output. */
#ifndef ZING_MID_MAX
#define ZING_MID_MAX 256
#endif
#if ZING_MID_MAX < 128 || ZING_MID_MAX > 256
#error "ZING_MID_MAX must be in [128, 256]"
#endif

/* --------------------------------------------------------------- the hash */

ZING_INLINE uint64_t zing_fin(zing_v h, uint64_t len) {
    h = zing_R(h, zing_xor(ZING_K(15), zing_set(len, 0)));
    h = zing_R(h, ZING_K(16));
    h = zing_R(h, ZING_K(17));
    return zing_lo(h) ^ zing_hi(h);
}

static uint64_t zing_bulk(const uint8_t *p, size_t len, zing_v sv) {
    const uint8_t *end = p + len;
    zing_v l0 = zing_xor(ZING_K(0), sv), l1 = zing_xor(ZING_K(1), sv),
           l2 = zing_xor(ZING_K(2), sv), l3 = zing_xor(ZING_K(3), sv),
           l4 = zing_xor(ZING_K(4), sv), l5 = zing_xor(ZING_K(5), sv),
           l6 = zing_xor(ZING_K(6), sv), l7 = zing_xor(ZING_K(7), sv);
    do {
        l0 = zing_R(l0, zing_ld(p + 0));
        l1 = zing_R(l1, zing_ld(p + 16));
        l2 = zing_R(l2, zing_ld(p + 32));
        l3 = zing_R(l3, zing_ld(p + 48));
        l4 = zing_R(l4, zing_ld(p + 64));
        l5 = zing_R(l5, zing_ld(p + 80));
        l6 = zing_R(l6, zing_ld(p + 96));
        l7 = zing_R(l7, zing_ld(p + 112));
        p += 128;
    } while (end - p > 128);
    /* last 128 bytes, overlapping what came before */
    p = end - 128;
    l0 = zing_R(l0, zing_ld(p + 0));
    l1 = zing_R(l1, zing_ld(p + 16));
    l2 = zing_R(l2, zing_ld(p + 32));
    l3 = zing_R(l3, zing_ld(p + 48));
    l4 = zing_R(l4, zing_ld(p + 64));
    l5 = zing_R(l5, zing_ld(p + 80));
    l6 = zing_R(l6, zing_ld(p + 96));
    l7 = zing_R(l7, zing_ld(p + 112));

    /* Two more rounds per lane, all eight in parallel, then XOR. Every input
       difference has been through >= 3 rounds (21+ active S-boxes) before lanes
       meet, so two lanes cancelling is ~2^-147, not the ~2^-35 a bare XOR gives. */
    zing_v ka = ZING_K(8), kb = ZING_K(9);
    l0 = zing_R(zing_R(l0, ka), kb); l1 = zing_R(zing_R(l1, ka), kb);
    l2 = zing_R(zing_R(l2, ka), kb); l3 = zing_R(zing_R(l3, ka), kb);
    l4 = zing_R(zing_R(l4, ka), kb); l5 = zing_R(zing_R(l5, ka), kb);
    l6 = zing_R(zing_R(l6, ka), kb); l7 = zing_R(zing_R(l7, ka), kb);
    zing_v h = zing_xor(zing_xor(zing_xor(l0, l1), zing_xor(l2, l3)),
                        zing_xor(zing_xor(l4, l5), zing_xor(l6, l7)));
    return zing_fin(h, len);
}

static inline uint64_t zing64(const void *data, size_t len, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    const uint64_t *sc = zing_s, *k = zing_k;
    ZING_OPAQUE(sc);
    uint64_t S0 = sc[0], S1 = sc[1];
    seed ^= zing_mix(seed ^ S0, S1);

    if (ZING_LIKELY(len <= 16)) {
        uint64_t a, b;
        if (len >= 4) {
            if (len >= 8) { a = zing_r64(p); b = zing_r64(p + len - 8); }
            else          { a = zing_r32(p); b = zing_r32(p + len - 4); }
        } else if (len > 0) {
            a = ((uint64_t)p[0] << 56) | ((uint64_t)p[len >> 1] << 32) | p[len - 1];
            b = 0;
        } else {
            a = b = 0;
        }
        a ^= S1;
        b ^= seed;
        zing_mum(&a, &b);
        return zing_mix(a ^ S0 ^ len, b ^ S1);
    }

    if (ZING_LIKELY(len <= ZING_MID_MAX)) {
        /* ceil(len/32) 16B blocks from each end covers every byte. Every
           block is an independent multiply, so they all run in parallel. */
        const uint8_t *end = p + len;
        uint64_t f = 0, b = 0;
        ZING_OPAQUE(k);
#define ZING_BLK(i)                                                                   \
        f += zing_mix(zing_r64(p + 16 * (i)) ^ (k[4 * (i)] + seed),                \
                      zing_r64(p + 16 * (i) + 8) ^ (k[4 * (i) + 1] - seed));       \
        b += zing_mix(zing_r64(end - 16 * ((i) + 1)) ^ (k[4 * (i) + 2] + seed),    \
                      zing_r64(end - 16 * ((i) + 1) + 8) ^ (k[4 * (i) + 3] - seed))
        switch ((len - 1) >> 5) { /* fall through: blocks n..0 */
        case 7: ZING_BLK(7); /* fallthrough */
        case 6: ZING_BLK(6); /* fallthrough */
        case 5: ZING_BLK(5); /* fallthrough */
        case 4: ZING_BLK(4); /* fallthrough */
        case 3: ZING_BLK(3); /* fallthrough */
        case 2: ZING_BLK(2); /* fallthrough */
        case 1: ZING_BLK(1); /* fallthrough */
        default: ZING_BLK(0);
        }
#undef ZING_BLK
        return zing_mix(f ^ S1 ^ len, b ^ S0);
    }
    return zing_bulk(p, len, zing_set(seed, seed ^ ZING_S2));
}

#endif /* ZING_H */
