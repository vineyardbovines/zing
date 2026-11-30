#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int mode, reads;
static void *test_malloc(size_t n) {
    if (mode == 1) { errno = ENOMEM; return NULL; }
    return malloc(n);
}
static void *test_realloc(void *p, size_t n) {
    if (mode == 2) { errno = ENOMEM; return NULL; }
    return realloc(p, n);
}
static ssize_t test_read(int fd, void *p, size_t n) {
    (void)fd;
    reads++;
    if (mode == 3 && reads == 2) { errno = EIO; return -1; }
    if (mode == 4 && reads == 1) { errno = EINTR; return -1; }
    if (mode == 4 && reads == 3) return 0;
    memset(p, 42, n);
    return (ssize_t)n;
}
#define malloc test_malloc
#define realloc test_realloc
#define read test_read
#include "../tools/io.h"

int main(void) {
    for (mode = 1; mode <= 4; mode++) {
        size_t n = 123;
        reads = 0;
        uint8_t *p = zing_read_all(0, &n);
        if (mode < 4) {
            assert(!p && n == 123);
            assert(errno == (mode == 3 ? EIO : ENOMEM));
        } else {
            assert(p && n == 65536 && reads == 3);
            assert(p[0] == 42 && p[n - 1] == 42);
            free(p);
        }
    }
    return 0;
}
