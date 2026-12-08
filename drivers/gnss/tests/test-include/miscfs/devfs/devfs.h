#ifndef ONEIOS_GNSS_TEST_DEVFS_H
#define ONEIOS_GNSS_TEST_DEVFS_H
#include <sys/param.h>
#define DEVFS_CHAR 0
#define UID_ROOT 0u
#define GID_WHEEL 0u
void *devfs_make_node(dev_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt, ...);
#endif
