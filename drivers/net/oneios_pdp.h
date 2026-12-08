/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * OneiOS: Phase 1 true pdp_ip0 (IFT_CELLULAR, IFNET_FAMILY_CELLULAR) cellular data interface
 * over /arm-io/ethernet in raw-IP mode (oneios-pdp=1).
 */
#ifndef ONEIOS_PDP_H
#define ONEIOS_PDP_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

void oneios_pdp_start(void);
bool oneios_pdp_active(void);

#ifdef __cplusplus
}
#endif

#endif /* ONEIOS_PDP_H */
