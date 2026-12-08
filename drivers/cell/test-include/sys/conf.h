/* Host test stubs for <sys/conf.h>. */
#ifndef ONEIOS_CELL_TEST_CONF_H
#define ONEIOS_CELL_TEST_CONF_H
#include <sys/param.h>
struct proc;
struct uio;
struct tty;
struct buf;
typedef int d_open_t(dev_t, int, int, struct proc *);
typedef int d_close_t(dev_t, int, int, struct proc *);
typedef int d_read_t(dev_t, struct uio *, int);
typedef int d_write_t(dev_t, struct uio *, int);
typedef int d_ioctl_t(dev_t, unsigned long, caddr_t, int, struct proc *);
typedef int d_stop_t(struct tty *, int);
typedef int d_reset_t(int);
typedef int d_select_t(dev_t, int, void *, struct proc *);
typedef int d_mmap_t(void);
typedef void d_strategy_t(struct buf *);
struct cdevsw {
	d_open_t *d_open;
	d_close_t *d_close;
	d_read_t *d_read;
	d_write_t *d_write;
	d_ioctl_t *d_ioctl;
	d_stop_t *d_stop;
	d_reset_t *d_reset;
	struct tty **d_ttys;
	d_select_t *d_select;
	d_mmap_t *d_mmap;
	d_strategy_t *d_strategy;
	int d_type;
};
int cdevsw_add(int index, const struct cdevsw *csw);
static inline int eno_rdwrt(dev_t d, struct uio *u, int f) { (void)d; (void)u; (void)f; return 19; }
static inline int eno_stop(struct tty *t, int f) { (void)t; (void)f; return 19; }
static inline int eno_reset(int u) { (void)u; return 19; }
static inline int eno_select(dev_t d, int w, void *q, struct proc *p) { (void)d; (void)w; (void)q; (void)p; return 0; }
static inline int eno_mmap(void) { return 19; }
static inline void eno_strat(struct buf *b) { (void)b; }
#endif
