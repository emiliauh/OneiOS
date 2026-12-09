#ifndef ONEIOS_PDP_TEST_NET_INIT_H
#define ONEIOS_PDP_TEST_NET_INIT_H
#include <sys/param.h>
typedef void (*net_init_func_ptr)(void);
errno_t net_init_add(net_init_func_ptr init_func);
#endif
