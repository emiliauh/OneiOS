/* Host test stubs for compiling OneiOSCell.c outside XNU (drivers/cell/tests/host.sh). */
#ifndef ONEIOS_CELL_TEST_PARAM_H
#define ONEIOS_CELL_TEST_PARAM_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
typedef int64_t user_ssize_t;
typedef char *caddr_t;
typedef unsigned long u_long;
#ifndef makedev
#define makedev(maj, min) ((dev_t)((((uint32_t)(maj)) << 24) | ((uint32_t)(min))))
#endif
#endif
