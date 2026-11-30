/* zing-forge — rewrite a file so zing64(file, seed 0) equals any target you like.
 *
 *   zing-forge FILE 0x7a696e677a696e67
 *
 * The file gets (or already has) a seal line, an HTML comment:
 *
 *   <!-- zing-seal: <pad><16 solved chars>            -->
 *
 * zing's long-input path is invertible end to end, so this runs it backwards:
 * pick a final state whose halves XOR to the target, undo the 3 finishing AES
 * rounds, undo one lane's 2 merge rounds, and solve for that lane's last input
 * block. Retry until the 16 solved bytes are printable. Microseconds of AES.
 * This is why zing is not a cryptographic hash.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "../zing.h"
#include "io.h"

#if !ZING_NEON
#error "zing-forge uses the ARMv8 AES instructions"
#endif

static const char MARK[] = "<!-- zing-seal:";
static const char TAIL[] = "-->\n";
#define SUFFIX_LEN 16 /* spaces + TAIL, so the slot ends on a 16B lane boundary */

/* R(s,d) = MC(SR(SB(s^d)));  Rinv(y) = s^d */
static inline zing_v Rinv(zing_v y) { return vaesdq_u8(vaesimcq_u8(y), vdupq_n_u8(0)); }

static int ok_char(uint8_t c) {
    /* printable, and nothing that could end the comment or upset markdown */
    return c >= 0x21 && c <= 0x7e && !strchr("-<>`\\&|*_[]", c);
}

/* Only replace a complete seal at EOF, never an example or an earlier seal
   followed by user content. Require the exact format we generate. */
static size_t body_length(const uint8_t *src, size_t n) {
    const size_t mark = sizeof MARK - 1, tail = sizeof TAIL - 1;
    if (n < mark + 1 + 16 + SUFFIX_LEN || memcmp(src + n - tail, TAIL, tail)) return n;
    size_t slot = n - SUFFIX_LEN - 16;
    for (size_t j = slot; j < slot + 16; j++) if (!ok_char(src[j])) return n;
    for (size_t j = slot + 16; j < n - tail; j++) if (src[j] != ' ') return n;
    size_t pad = slot;
    while (pad && src[pad - 1] == ' ') pad--;
    if (pad == slot || pad < mark || memcmp(src + pad - mark, MARK, mark)) return n;
    return pad - mark;
}

/* Commit only a fully written replacement. A failed write leaves the source
   intact, and the temporary file stays on the same filesystem for rename. */
static int replace_file(const char *path, const uint8_t *buf, size_t len, mode_t mode) {
    size_t n = strlen(path);
    char *tmp = malloc(n + sizeof ".tmp.XXXXXX");
    if (!tmp) return -1;
    memcpy(tmp, path, n);
    memcpy(tmp + n, ".tmp.XXXXXX", sizeof ".tmp.XXXXXX");
    int fd = mkstemp(tmp);
    if (fd < 0) { free(tmp); return -1; }
    int rc = -1;
    size_t done = 0;
    while (done < len) {
        size_t count = len - done;
        if (count > (1u << 20)) count = 1u << 20;
        ssize_t r = write(fd, buf + done, count);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { if (r == 0) errno = EIO; goto cleanup; }
        done += (size_t)r;
    }
    if (fchmod(fd, mode & 0777) || fsync(fd)) goto cleanup;
    if (close(fd)) { fd = -1; goto cleanup; }
    fd = -1;
    rc = rename(tmp, path);
cleanup:;
    int err = errno;
    if (fd >= 0) close(fd);
    if (rc) unlink(tmp);
    free(tmp);
    errno = err;
    return rc;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: zing-forge FILE TARGET\n"); return 2; }
    char *end_target;
    errno = 0;
    uint64_t target = strtoull(argv[2], &end_target, 0);
    if (errno || end_target == argv[2] || *end_target ||
        argv[2][0] == '-' || argv[2][0] == '+' || argv[2][0] <= ' ') {
        fprintf(stderr, "invalid 64-bit target: %s\n", argv[2]); return 2;
    }
    /* Resolve symlinks before making a sibling replacement file. */
    char *path = realpath(argv[1], NULL);
    if (!path) { perror(argv[1]); return 1; }
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    struct stat st;
    if (fd < 0) { perror(path); free(path); return 1; }
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "%s: cannot forge a non-regular or unreadable file\n", path);
        close(fd); free(path); return 1;
    }
    size_t n0;
    uint8_t *src = zing_read_all(fd, &n0);
    int read_err = errno;
    close(fd);
    if (!src) { errno = read_err; perror(path); free(path); return 1; }

    size_t body = body_length(src, n0);
    if (body > SIZE_MAX - 512) {
        fprintf(stderr, "%s: file too large\n", path); free(src); free(path); return 1;
    }

    /* layout: body | MARK | pad spaces | slot(16) | suffix(16).  The slot must be
       a lane block of the final 128B tail and not also inside a full 128B step:
       o >= 128*floor((len-1)/128), with len - o = 32. Also len > ZING_MID_MAX. */
    size_t pad = 1, o, len;
    for (;; pad++) {
        o = body + (sizeof MARK - 1) + pad;
        len = o + 16 + SUFFIX_LEN;
        if (len > ZING_MID_MAX && o >= 128 * ((len - 1) / 128)) break;
    }
    uint8_t *buf = malloc(len);
    if (!buf) { perror(path); free(src); free(path); return 1; }
    memcpy(buf, src, body);
    free(src);
    memcpy(buf + body, MARK, sizeof MARK - 1);
    memset(buf + o - pad, ' ', pad);
    memset(buf + o, 'A', 16);
    memset(buf + o + 16, ' ', SUFFIX_LEN - (sizeof TAIL - 1));
    memcpy(buf + len - (sizeof TAIL - 1), TAIL, sizeof TAIL - 1);

    /* forward pass, exactly as zing_bulk, stopping lane `li` just before the slot */
    uint64_t s = 0 ^ zing_mix(0 ^ ZING_S0, ZING_S1);
    zing_v sv = zing_set(s, s ^ ZING_S2), l[8];
    for (int i = 0; i < 8; i++) l[i] = zing_xor(ZING_K(i), sv);
    const uint8_t *p = buf, *end = buf + len;
    do {
        for (int i = 0; i < 8; i++) l[i] = zing_R(l[i], zing_ld(p + 16 * i));
        p += 128;
    } while (end - p > 128);
    p = end - 128;
    int li = (int)((buf + o - p) / 16);
    zing_v pre = l[li], others = vdupq_n_u8(0);
    for (int i = 0; i < 8; i++) {
        if (i == li) continue;
        zing_v x = zing_R(l[i], zing_ld(p + 16 * i));
        x = zing_R(zing_R(x, ZING_K(8)), ZING_K(9));
        others = zing_xor(others, x);
    }
    zing_v k15 = zing_xor(ZING_K(15), zing_set(len, 0)), k16 = ZING_K(16), k17 = ZING_K(17);
    zing_v ka = ZING_K(8), kb = ZING_K(9);

    /* backward: final state (lo, lo^target) -> slot bytes; retry until printable */
    uint64_t tries = 0;
    uint8_t d[16];
    for (uint64_t lo = 0x9E3779B97F4A7C15ULL;; lo = lo * 6364136223846793005ULL + 1442695040888963407ULL) {
        tries++;
        zing_v h = zing_set(lo, lo ^ target);
        h = zing_xor(Rinv(h), k17);
        h = zing_xor(Rinv(h), k16);
        h = zing_xor(Rinv(h), k15);           /* XOR of all eight merged lanes */
        zing_v f = zing_xor(h, others);       /* lane li after its merge rounds */
        f = zing_xor(Rinv(f), kb);
        f = zing_xor(Rinv(f), ka);            /* lane li after absorbing the slot */
        zing_v blk = zing_xor(Rinv(f), pre);  /* the slot itself */
        vst1q_u8(d, blk);
        int good = 1;
        for (int i = 0; i < 16 && good; i++) good = ok_char(d[i]);
        if (good) break;
    }
    memcpy(buf + o, d, 16);

    uint64_t got = zing64(buf, len, 0);
    if (got != target) { fprintf(stderr, "bug: forged %016llx, wanted %016llx\n", (unsigned long long)got, (unsigned long long)target); return 1; }
    if (replace_file(path, buf, len, st.st_mode)) { perror(path); free(buf); free(path); return 1; }
    fprintf(stderr, "%s: zing64 = %016llx  (%llu tries, slot \"%.16s\")\n", argv[1],
            (unsigned long long)got, (unsigned long long)tries, (const char *)d);
    free(buf);
    free(path);
    return 0;
}
