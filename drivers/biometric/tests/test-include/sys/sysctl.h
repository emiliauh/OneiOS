#ifndef ONEIOS_BIO_TEST_SYSCTL_H
#define ONEIOS_BIO_TEST_SYSCTL_H
#include <stddef.h>
#include <stdint.h>
struct sysctl_oid { int dummy; };
struct sysctl_req { void *buf; size_t cap; size_t written; };
#define OID_AUTO (-1)
#define CTLTYPE_INT    0x02
#define CTLTYPE_STRUCT 0x05
#define CTLFLAG_RD     0x80000000u
#define CTLFLAG_ANYBODY 0x10000000u
#define SYSCTL_HANDLER_ARGS (struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req)
#define SYSCTL_OUT(req, p, l) oneios_bio_test_sysctl_out((req), (p), (l))
#define SYSCTL_PROC(parent, nbr, name, kind, a1, a2, handler, fmt, descr) \
	int (*oneios_test_sysctl_##name)(struct sysctl_oid *, void *, int, struct sysctl_req *) = (handler)
int oneios_bio_test_sysctl_out(struct sysctl_req *req, const void *p, size_t l);
#endif
