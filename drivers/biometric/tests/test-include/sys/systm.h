#ifndef ONEIOS_BIO_TEST_SYSTM_H
#define ONEIOS_BIO_TEST_SYSTM_H
#include <stdio.h>
#include <string.h>
void oneios_bio_test_wakeup(void *chan);
#define wakeup(c) oneios_bio_test_wakeup((c))
#endif
