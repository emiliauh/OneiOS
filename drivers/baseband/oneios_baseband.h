/* SPDX-License-Identifier: MIT */
/*
 * OneiOS: Option C Phase 2 opt-in virtual AppleBaseband IOKit driver interface.
 * Inert unless BOTH boot-arg `oneios-baseband=1` AND device tree `/baseband` exist.
 */
#ifndef ONEIOS_BASEBAND_H
#define ONEIOS_BASEBAND_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void oneios_baseband_start(void);
void oneios_baseband_qmux_rx(uint8_t channel, const uint8_t *buf, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif /* ONEIOS_BASEBAND_H */
