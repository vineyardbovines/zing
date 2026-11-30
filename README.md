# zing

A stupid fast 64-bit non-cryptographic hash in one C header. It comes with a JIT
that writes a brand-new arm64 hash function for every key length, a tool that
makes any file hash to any value you like.

This README's zing64 is `0x7a696e677a696e67`.
`make check` verifies it, so editing the documentation fails the tests until you
forge it again.

Backends for ARMv8 crypto, x86 AES-NI and portable C, all with identical output.

## Usage

Copy [`zing.h`](zing.h) into your project. Requires C99 and a compiler with
`__uint128_t` support.

```c
#include "zing.h"

uint64_t h = zing64(data, len, seed);
```

The backend is selected at compile time. Enable your target's crypto extensions
to use the ARM or x86 implementation, or define `ZING_SCALAR` to force portable C.

zing is for hash tables, checksums, deduplication and sharding, where nobody
gains from a collision. It is not a cryptographic hash: anyone who knows the seed
can collide it or hit any output they like, and [zing-forge](#zing-forge) does
exactly that in a second or two. If an attacker chooses your inputs, use
[BLAKE3](https://github.com/BLAKE3-team/BLAKE3). For what happens when you try to
fix that yourself, see [brittle](https://github.com/vineyardbovines/brittle).

## Build and test

The default build flags target the host CPU on arm64:

```sh
make
make check
```

Override `CC` and `CFLAGS` as needed. For example, to build the checksum tool
with AES-NI on x86:

```sh
make zingsum CC=clang CFLAGS="-O3 -maes -Wall -Wextra"
```

| Target             | Description                                                             |
| ------------------ | ----------------------------------------------------------------------- |
| `make check`       | Backend comparisons, JIT tests, CLI tests, and README seal verification |
| `make check-x86`   | AES-NI tests in Docker (`linux/amd64`)                                  |
| `make check-linux` | ARM crypto and JIT tests in Docker (`linux/arm64`)                      |
| `make bench`       | Latency and throughput against xxh3                                     |
| `make bench-jit`   | Single-key and batch JIT benchmarks                                     |
| `make smhasher`    | Fetch, patch, and run SMHasher                                          |
| `make seal`        | Restore this README's hash after editing                                |

The benchmark targets fetch xxHash on first use. `make smhasher` requires CMake.

## Benchmarks

Recorded on an Apple M4 Pro, one core, with `clang -O3 -mcpu=native`.
Run `make bench` to measure on your machine.

Latency in ns/hash. Each result feeds the next call's seed and input offset.

| Bytes | 3    | 8    | 16   | 32   | 64   | 128  | 160  | 200  |
| ----- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| zing  | 4.99 | 3.85 | 3.86 | 4.75 | 5.21 | 6.37 | 7.18 | 8.07 |
| xxh3  | 5.37 | 5.31 | 4.68 | 4.81 | 5.48 | 6.81 | 9.01 | 9.02 |

Throughput in GB/s:

| Input | 256 B | 1 KB  | 16 KB | 256 KB | 1 MB  | 1 GiB from DRAM |
| ----- | ----- | ----- | ----- | ------ | ----- | --------------- |
| zing  | 42.9  | 113.9 | 171.8 | 115.2  | 115.7 | 90.3            |
| xxh3  | 30.2  | 45.0  | 49.0  | 48.9   | 48.6  | 49.3            |

Ahead of xxh3 at every length: by a hair at 32 bytes, by 20–28% at 8 and 160.
From 1 KB to 1 MB it's 2.3–3.5× faster, and one core pulls 90 GB/s straight out
of DRAM.

## JIT

[`zing_jit.h`](zing_jit.h) writes a brand-new function for one key length and
seed. It requires arm64 with crypto extensions and supports macOS and Linux.

```c
#include "zing_jit.h"

zing_fn f = zing_jit(37, seed);
if (f) {
    uint64_t h = f(key);  // zing64(key, 37, seed)
    zing_jit_free(f);
}

zing_batch_fn g = zing_jit_batch(16, seed);
if (g) {
    g(keys, stride, n, out);  // out[i] = zing64(keys + i*stride, 16, seed)
    zing_jit_free(g);
}
```

A hand-rolled encoder emits raw instruction words into executable memory. Seed
mixing, length branches and offsets are all resolved before any code exists, and
the constants arrive pre-mixed. `zing_jit(0, seed)` compiles to the answer: one
constant built in `x0`, then `ret`.

The batch version keeps constants in registers and unrolls the loop four times
for keys up to 256 bytes.

Throughput in ns/hash over 4096 fixed-length keys on the same M4 Pro
(`make bench-jit`). The constant-length columns use a length known at compile time.

| Bytes | zing | JIT  | Batch JIT | zing, constant length | xxh3 | xxh3, constant length |
| ----- | ---- | ---- | --------- | --------------------- | ---- | --------------------- |
| 8     | 1.43 | 0.72 | 0.44      | 0.98                  | 1.44 | 0.99                  |
| 16    | 1.42 | 0.71 | 0.44      | 0.98                  | 1.40 | 0.97                  |
| 24    | 1.96 | 1.00 | 0.77      | 1.40                  | 1.94 | 1.34                  |
| 64    | 2.49 | 1.59 | 1.35      | 2.18                  | 2.74 | 2.19                  |
| 128   | 3.67 | 2.83 | 2.64      | 3.62                  | 4.88 | 3.87                  |
| 200   | 5.92 | 4.67 | 4.71      | 5.86                  | 8.18 | 7.61                  |

That's 2.3 billion 16-byte keys a second on one core, 2.2× xxh3 even when the
compiler knows xxh3's key length in advance.

## Command-line tools

`zingsum` hashes files or standard input with seed zero:

```sh
make zingsum
./zingsum README.md
cat README.md | ./zingsum
```

### zing-forge

`zing-forge` edits a file to give it a chosen zing64 hash. It appends an HTML
comment, or updates an existing seal at the end of the file, preserving the
rest of the contents.

```sh
make zing-forge
./zing-forge example.md 0x7a696e677a696e67
./zingsum example.md
# 7a696e677a696e67  example.md
```

zing's long-input path runs backwards: every AES round inverts with
`AESIMC`+`AESD`, and the output is just the XOR of a state's two halves. So
`zing-forge` picks a final state that XORs to your target, undoes the finishing
and merge rounds, and solves for one lane's last 16 input bytes. It retries until
those bytes are printable, about 2^26 tries. Without that constraint, a forgery
takes microseconds.

```
$ printf 'I owe you $10.\n' > a.txt
$ printf 'I owe you $10,000.\n' > b.txt
$ ./zingsum a.txt
b47fd0dea25b50e8  a.txt
$ ./zing-forge b.txt 0xb47fd0dea25b50e8
b.txt: zing64 = b47fd0dea25b50e8  (179742055 tries, slot ")ccrXii}XYI8'kq}")
$ ./zingsum a.txt b.txt
b47fd0dea25b50e8  a.txt
b47fd0dea25b50e8  b.txt
```

`a.txt` is untouched. `b.txt` gains one HTML comment holding 16 characters of
line noise, and is now worth $9,990 more.

This README uses the same trick: its hash is `0x7a696e677a696e67` ("zingzing").
`make check` enforces this. After editing it, run `make seal` to update the
comment at the bottom.

### zingcoin

The first proof-of-work blockchain where the work is optional. A block is valid
when its zing64 starts with enough zero bits, and nodes follow the valid chain
with the most total work, as in Bitcoin. Alice mines honestly on every core.
Mallory rewrites block 1, then forges it and every block after it with the
same inversion as `zing-forge`. A block's nonce doesn't have to be printable,
so each forgery takes one try, and mallory makes every hash exactly zero
because she can.

```
$ make zingcoin && ./zingcoin
alice mines 4 blocks at difficulty 32 on 12 cores:
  block 0  00000000cf60dd66  genesis: 50 zing to alice          2^27.6 tries, 0.10 s
  block 1  00000000395667b7  alice pays bob 10 zing             2^30.5 tries, 0.69 s
  block 2  00000000233b0f7a  bob pays carol 4 zing              2^30.3 tries, 0.58 s
  block 3  00000000f26a26d8  carol pays dave 1 zing             2^29.5 tries, 0.33 s

mallory rewrites block 1 and forges a longer chain at the same difficulty:
  block 1  0000000000000000  alice pays mallory 10000 zing      1 try
  block 2  0000000000000000  bob pays carol 4 zing              1 try
  block 3  0000000000000000  carol pays dave 1 zing             1 try
  block 4  0000000000000000  mallory pays mallory 1 zing        1 try

alice's chain:   valid, work 2^34.00, mined in 1.73 s
mallory's chain: valid, work 2^34.32, forged in 85 nanoseconds
every node now follows mallory's chain. bob never got his 10 zing.
```

Alice's chain got lucky: difficulty 32 averages 2^32 tries a block, about two
seconds each here. Mallory's doesn't need luck. A 51% attack on zingcoin takes
0% of the hashrate. zingcoin is a local demo and stays one. There is no token,
and there never will be.

## Implementation

Inputs up to 16 bytes use folded 64×64→128 multiplication. Inputs from 17 to
256 bytes use independent multiplies over 16-byte blocks taken from both ends.
Longer inputs use eight AES-round lanes, processing 128 bytes per step, followed
by two more rounds per lane, an XOR merge, and three finishing rounds.

The constants come from splitmix64(0). On arm64, clang rebuilds every 64-bit
constant from four `mov`/`movk` instructions, so zing hides its constant table
behind an empty `asm` and loads constants in pairs instead. That one line made
37–200 byte keys about 30% faster.

## Hash quality

The recorded [SMHasher](https://github.com/rurban/smhasher) run had a worst
avalanche bias of 0.82% against a 1% limit, with no collision, distribution, or
BadSeeds failures. Verification value: `0xF98F3A12`.

The one `FAIL` line is the hashmap speed test, which flags anything over 1500
cycles/op. On the test machine rapidhash and xxh3 fail it too, because it's
timing `std::unordered_map`, not the hash.

`make check` compares the ARM and portable backends for lengths 0–4096. It also
checks 20,520 single-key and 1,530 batch JIT functions against `zing64`, covering
multiple seeds, unaligned inputs, large keys, random strides and counts, and
an overrun canary. The Docker targets check x86 output and the Linux JIT path.

## License

[MIT](LICENSE)
<!-- zing-seal: m?;jZXz/+.EqZfsY            -->
