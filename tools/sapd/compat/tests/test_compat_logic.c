// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for OneiOSCompatLogic.h and AbsintheBag.h (no Darwin SDK required).
#include "../AbsintheBag.h"
#include "../OneiOSCompatLogic.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_appleid_roles(void)
{
    assert(oneios_appleid_roles_for_process_c(NULL) == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("SpringBoard") == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("mobileactivationd") == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("locationd") == kOneiOSAppleIDRoleNone);

    assert(oneios_appleid_roles_for_process_c("akd") == kOneiOSAppleIDRoleKeychain);
    assert(oneios_appleid_roles_for_process_c("accountsd") == kOneiOSAppleIDRoleKeychain);

    unsigned store_roles = kOneiOSAppleIDRoleBagShim | kOneiOSAppleIDRoleFairPlay;
    assert(oneios_appleid_roles_for_process_c("appstored") == store_roles);
    assert(oneios_appleid_roles_for_process_c("itunesstored") == store_roles);
    assert(oneios_appleid_roles_for_process_c("AppStore") == store_roles);
    assert(oneios_appleid_roles_for_process_c("amsaccountsd") == store_roles);
}

static void test_fairplay_agent_guard(void)
{
    // Kernel 0118 FairPlayIOKit bridge present -> keep AMSUserAgent native by default.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, NULL) == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "") == 0);
    // FairPlay-less kernel -> bypass AMSUserAgent by default.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, NULL) == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "") == 1);
    // Explicit env overrides win in both directions.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "1") == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "0") == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "0") == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "1") == 1);
}

static void test_keychain_downgrade_actions(void)
{
    assert(oneios_appleid_keychain_action_c(0, 0) == kOneiOSKeychainKeep);
    assert(oneios_appleid_keychain_action_c(0, 1) == kOneiOSKeychainReplaceAkpuWithCku);
    assert(oneios_appleid_keychain_action_c(1, 0) == kOneiOSKeychainStripAccessControlSetCku);
    assert(oneios_appleid_keychain_action_c(1, 1) == kOneiOSKeychainStripAccessControlSetCku);
}

static void test_activation_mg_filter(void)
{
    int value = -1;
    assert(oneios_activation_is_target_process_c("mobileactivationd") == 1);
    assert(oneios_activation_is_target_process_c("SpringBoard") == 0);
    assert(oneios_activation_is_target_process_c(NULL) == 0);

    assert(oneios_activation_forced_answer_cstr("CertificateProductionStatus", &value) == 1 && value == 0);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("EffectiveProductionStatusAp", &value) == 1 && value == 0);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("CertificateSecurityMode", &value) == 1 && value == 1);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("EffectiveSecurityModeSEP", &value) == 1 && value == 1);

    value = 42;
    assert(oneios_activation_forced_answer_cstr("ProductType", &value) == 0 && value == 42);
    assert(oneios_activation_forced_answer_cstr("EffectiveSecurityModeAp", &value) == 0 && value == 42);
    assert(oneios_activation_forced_answer_cstr(NULL, &value) == 0);
    assert(oneios_activation_forced_answer_cstr("CertificateProductionStatus", NULL) == 0);
}

static void test_location_target(void)
{
    assert(oneios_location_is_target_process_c("locationd") == 1);
    assert(oneios_location_is_target_process_c("akd") == 0);
    assert(oneios_location_is_target_process_c(NULL) == 0);
}

static void test_absinthe_bag_json(void)
{
    const char *json = kOneiOSAbsintheRequestsJson;
    assert(json != NULL);
    size_t len = strlen(json);
    assert(len > 100 && json[0] == '[' && json[len - 1] == ']');
    // Verify top-level JSON array has exactly 11 rule objects (matching upstream AbsintheBag.h).
    int depth = 0;
    int top_objects = 0;
    int in_string = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = json[i];
        if (in_string) {
            if (c == '\\' && i + 1 < len) {
                ++i;
            } else if (c == '"') {
                in_string = 0;
            }
            continue;
        }
        if (c == '"') {
            in_string = 1;
        } else if (c == '[' || c == '{') {
            if (depth == 1 && c == '{')
                ++top_objects;
            ++depth;
        } else if (c == ']' || c == '}') {
            --depth;
        }
    }
    assert(!in_string && depth == 0);
    assert(top_objects == 11);
    assert(strstr(json, "\"/buyProduct\"") != NULL);
    assert(strstr(json, "X-Apple-I-Client-Time") != NULL);
    assert(strstr(json, "xp_app_install") != NULL);
}

int main(void)
{
    test_appleid_roles();
    test_fairplay_agent_guard();
    test_keychain_downgrade_actions();
    test_activation_mg_filter();
    test_location_target();
    test_absinthe_bag_json();
    puts("test_compat_logic: ok");
    return 0;
}
