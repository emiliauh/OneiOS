#ifndef ONEIOS_GNSS_TEST_SYSTM_H
#define ONEIOS_GNSS_TEST_SYSTM_H
#include <stdio.h>
#include <string.h>
void oneios_gnss_test_wakeup(void *chan);
#define wakeup(c) oneios_gnss_test_wakeup((c))
#endif
