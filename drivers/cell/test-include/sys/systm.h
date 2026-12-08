/* Host test stubs for <sys/systm.h>. */
#ifndef ONEIOS_CELL_TEST_SYSTM_H
#define ONEIOS_CELL_TEST_SYSTM_H
#include <stdio.h>
#include <string.h>
static inline void wakeup(void *chan) { (void)chan; }
#endif
