#ifndef ONEIOS_GNSS_TEST_LOCKS_H
#define ONEIOS_GNSS_TEST_LOCKS_H
typedef int lck_grp_t;
typedef const lck_grp_t *lck_mtx_t;
#define LCK_GRP_DECLARE(var, name) lck_grp_t var = 0
#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = (grp)
static inline void lck_mtx_lock(lck_mtx_t *m) { (void)m; }
static inline void lck_mtx_unlock(lck_mtx_t *m) { (void)m; }
#endif
