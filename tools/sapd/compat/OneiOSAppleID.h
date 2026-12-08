// SPDX-License-Identifier: BSD-2-Clause-Patent
// Ported from brunostjohn/ios-on-switch-lmao (commit 9f681c3358, merged in 90764160f4).
#pragma once

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>

#include "OneiOSCompatLogic.h"

unsigned oneios_appleid_roles_for_process(const char *progname);
BOOL oneios_appleid_should_bypass_fairplay_agent(BOOL kernelHasFairPlayBridge, const char *envOverride);
CFDictionaryRef oneios_appleid_downgrade_keychain_attributes(CFDictionaryRef attributes);
NSArray *oneios_appleid_absinthe_requests(void);
BOOL oneios_appleid_activate_keychain_classes(Class acdKeychain, Class acdKeychainManager, NSError **error);
BOOL oneios_appleid_activate_bag_shim(Class bagShim, Class bagValueClass, Class failingBagValueClass, NSError **error);
BOOL oneios_appleid_activate_fairplay_agent(Class userAgent, NSError **error);

#if ONEIOS_APPLEID_TEST
void oneios_appleid_reset_for_test(void);
#endif
