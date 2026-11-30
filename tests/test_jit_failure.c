#include <assert.h>
#include <errno.h>
#include <sys/mman.h>

/* Fault injection: an executable mapping is denied by the host policy. */
static int deny_exec(void *p, size_t n, int prot) {
    (void)p; (void)n; (void)prot;
    errno = EACCES;
    return -1;
}
#define mprotect deny_exec
#include "../zing_jit.h"

int main(void) {
    assert(zing_jit(37, 0) == NULL && errno == EACCES);
    assert(zing_jit_batch(257, 0) == NULL && errno == EACCES);
    return 0;
}
