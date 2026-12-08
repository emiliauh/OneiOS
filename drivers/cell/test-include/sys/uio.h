#ifndef ONEIOS_CELL_TEST_UIO_H
#define ONEIOS_CELL_TEST_UIO_H
#include <sys/param.h>
struct uio { void *buf; size_t resid; size_t offset; };
static inline user_ssize_t uio_resid(struct uio *u) { return u ? (user_ssize_t)u->resid : 0; }
int uiomove(const char *cp, int n, struct uio *uio);
#endif
