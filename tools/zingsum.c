/* zingsum — print zing64 (seed 0) of files, like sha256sum. Reads stdin if no args. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../zing.h"
#include "io.h"

static int sum_fd(int fd, const char *name) {
    struct stat st;
    if (fstat(fd, &st) != 0) { perror(name); return 1; }
    /* stdin follows its current offset; zero-sized pseudo-files may have data. */
    if (S_ISREG(st.st_mode) && st.st_size != 0 && fd != STDIN_FILENO) {
        if (st.st_size < 0 || (uintmax_t)st.st_size > SIZE_MAX) {
            errno = EOVERFLOW; perror(name); return 1;
        }
        size_t n = (size_t)st.st_size;
        const void *p = n ? mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0) : "";
        if (p == MAP_FAILED) { perror(name); return 1; }
        printf("%016llx  %s\n", (unsigned long long)zing64(p, n, 0), name);
        if (n) munmap((void *)p, n);
        return 0;
    }
    size_t n;
    uint8_t *b = zing_read_all(fd, &n);
    if (!b) { perror(name); return 1; }
    printf("%016llx  %s\n", (unsigned long long)zing64(b, n, 0), name);
    free(b);
    return 0;
}

int main(int argc, char **argv) {
    int rc = 0;
    if (argc < 2) rc = sum_fd(0, "-");
    for (int i = 1; i < argc; i++) {
        int fd = !strcmp(argv[i], "-") ? STDIN_FILENO : open(argv[i], O_RDONLY);
        if (fd < 0) { perror(argv[i]); rc = 1; continue; }
        rc |= sum_fd(fd, argv[i]);
        if (fd != STDIN_FILENO) close(fd);
    }
    if (fflush(stdout) == EOF) { perror("stdout"); rc = 1; }
    return rc;
}
