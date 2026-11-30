CC     ?= cc
CFLAGS ?= -O3 -mcpu=native -Wall -Wextra

.PHONY: all check check-tools check-x86 check-linux bench bench-jit smhasher seal deps clean

SEAL := 0x7a696e677a696e67

all: test test_jit zingsum zing-forge zingcoin

zingsum: tools/zingsum.c tools/io.h zing.h
	$(CC) $(CFLAGS) $< -o $@

zing-forge: tools/zing-forge.c tools/io.h zing.h
	$(CC) $(CFLAGS) $< -o $@

# a proof-of-work chain on zing64, and the forger that rewrites it (local demo)
zingcoin: tools/zingcoin.c zing.h
	$(CC) $(CFLAGS) -pthread $< -o $@ -lm

# re-forge README.md so it hashes to $(SEAL) ("zingzing") again after edits
seal: zing-forge
	./zing-forge README.md $(SEAL)

test: test.c scalar.c zing.h
	$(CC) $(CFLAGS) test.c scalar.c -o $@

test_jit: test_jit.c zing_jit.h zing.h
	$(CC) $(CFLAGS) test_jit.c -o $@

test_io: tests/test_io.c tools/io.h
	$(CC) $(CFLAGS) $< -o $@

check-tools: zingsum zing-forge zingcoin test_io
	./test_io
	python3 tests/test_tools.py
	./zingcoin 16 | tail -1

check: test test_jit zingsum check-tools
	./test
	./test_jit
	@./zingsum README.md | grep -q '^$(patsubst 0x%,%,$(SEAL)) ' \
	  && echo "ok: README.md hashes to $(SEAL), as it claims" \
	  || (echo "FAIL: README.md is not sealed; run make seal"; exit 1)

# AES-NI backend in an emulated x86_64 container
check-x86:
	docker run --rm --platform linux/amd64 -v "$(CURDIR)":/src:ro gcc:14 sh -c \
	  'cd /tmp && gcc -O2 -maes -Wall -Wextra /src/test.c /src/scalar.c -o test && ./test'

# NEON + the JIT's Linux mprotect path in an arm64 container
check-linux:
	docker run --rm --platform linux/arm64 -v "$(CURDIR)":/src:ro gcc:14 sh -c \
	  'cd /tmp && gcc -O2 -march=armv8-a+crypto -Wall -Wextra /src/test.c /src/scalar.c -o test && ./test && \
	   gcc -O2 -march=armv8-a+crypto -Wall -Wextra /src/test_jit.c -o test_jit && ./test_jit && \
	   gcc -O2 -march=armv8-a+crypto -Wall -Wextra /src/tests/test_jit_failure.c -o test_jit_failure && ./test_jit_failure'

bench: bench.c zing.h third_party/xxhash
	$(CC) $(CFLAGS) bench.c -o $@
	./bench

bench-jit: bench_jit.c zing_jit.h zing.h third_party/xxhash
	$(CC) $(CFLAGS) bench_jit.c -o bench_jit
	./bench_jit

third_party/xxhash:
	git clone -q --depth 1 https://github.com/Cyan4973/xxHash.git $@

third_party/smhasher:
	git clone -q --depth 1 https://github.com/rurban/smhasher.git $@
	cd $@ && git submodule update --init --depth 1 -q && git apply ../../smhasher.patch

smhasher: third_party/smhasher
	cmake -S $< -B $</build -DCMAKE_BUILD_TYPE=Release \
	  -DCMAKE_C_FLAGS=-mcpu=native -DCMAKE_CXX_FLAGS=-mcpu=native >/dev/null
	$(MAKE) -C $</build -j SMHasher >/dev/null
	$</build/SMHasher zing | tee smhasher-zing.log

deps: third_party/xxhash third_party/smhasher

clean:
	rm -f test test_jit test_io bench bench_jit zingsum zing-forge zingcoin
