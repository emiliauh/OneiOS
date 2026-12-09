#ifndef ONEIOS_PDP_TEST_KERN_LOCKS_H
#define ONEIOS_PDP_TEST_KERN_LOCKS_H
typedef struct { int dummy; } lck_grp_t;
typedef struct { int dummy; } lck_mtx_t;
#define LCK_GRP_DECLARE(var, name) __attribute__((unused)) lck_grp_t var = {0}
#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = {0}
static inline void lck_mtx_lock(lck_mtx_t *l) { (void)l; }
static inline void lck_mtx_unlock(lck_mtx_t *l) { (void)l; }
#endif
