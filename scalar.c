#define ZING_SCALAR
#define zing64 zing64_scalar_impl
#include "zing.h"
uint64_t zing64_scalar(const void *d, size_t n, uint64_t s) { return zing64_scalar_impl(d, n, s); }
