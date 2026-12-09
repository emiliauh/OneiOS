#ifndef ONEIOS_PDP_TEST_SYS_ERRNO_H
#define ONEIOS_PDP_TEST_SYS_ERRNO_H
#include_next <sys/errno.h>
#ifndef EJUSTRETURN
#define EJUSTRETURN (-2)
#endif
#ifndef EPROTONOSUPPORT
#define EPROTONOSUPPORT 43
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP 45
#endif
#ifndef ENETDOWN
#define ENETDOWN 50
#endif
#ifndef EALREADY
#define EALREADY 37
#endif
#endif
