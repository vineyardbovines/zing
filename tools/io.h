#ifndef ZING_TOOLS_IO_H
#define ZING_TOOLS_IO_H

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

/* Read a complete stream or fail without returning a partial input. */
static uint8_t *zing_read_all(int fd, size_t *len) {
    size_t cap = 1 << 16, n = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return NULL;
    for (;;) {
        if (n == cap) {
            if (cap > SIZE_MAX / 2) { errno = EOVERFLOW; break; }
            uint8_t *next = (uint8_t *)realloc(buf, cap * 2);
            if (!next) break;
            buf = next;
            cap *= 2;
        }
        size_t room = cap - n;
        /* Keep read's count representable as ssize_t, even for huge streams. */
        if (room > (1u << 20)) room = 1u << 20;
        ssize_t r = read(fd, buf + n, room);
        if (r > 0) { n += (size_t)r; continue; }
        if (r == 0) { *len = n; return buf; }
        if (errno != EINTR) break;
    }
    int err = errno;
    free(buf);
    errno = err;
    return NULL;
}
#endif
