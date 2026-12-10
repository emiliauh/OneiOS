/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 guest cellular UI dylib (liboneios-cellui.dylib, arm64e iOS 27).
 * Reads zero-PII cellular telemetry from XNU (`sysctl kern.oneios_cell_state`) and updates:
 *   1. SpringBoard Status Bar cellular bars, RAT badge (5G/LTE/3G), and carrier name via
 *      `STStatusBarOverridesStatusDomainPublisher` + defensive `STTelephony*` subscription hooks.
 *   2. SpringBoard Control Center Cellular Data tile (`CCUICellularDataModuleViewController` and
 *      in-process `_CTServerConnection*CellularData*` interposition) to display and toggle Cellular Data.
 *   3. Preferences (Settings -> `Cellular` via `MobileGestalt` unhiding in Preferences +
 *      `PSUICellularController` / `PSListController` hooks, and Settings -> General -> About
 *      `Carrier` / `Modem Firmware` via `PSGAboutDataSource` / `PSListController` / CoreTelephony).
 *
 * Completely inert on processes other than SpringBoard / Preferences, when `oneios-cell=0` /
 * `oneios-cell-ui=0`, or when `kern.oneios_cell_state` is absent (e.g. S24 Ultra default `wifi=auto`).
 */
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <os/log.h>
#import <pthread.h>
#import <stdatomic.h>
#import <xpc/xpc.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#ifndef RTM_IFINFO2
#define RTM_IFINFO2 0x12
#endif
#ifndef RTA_IFP
#define RTA_IFP 0x10
#endif

#include "cellui_map.h"

#ifndef ONEIOS_HAVE_MG_TYPED_GETTERS
#define ONEIOS_HAVE_MG_TYPED_GETTERS 0
#endif

_Static_assert((uint32_t)_IOW('C', 1, uint32_t) == (uint32_t)OB_CELL_IOC_SET_DATA,
               "OB_CELL_IOC_SET_DATA must match _IOW('C', 1, uint32_t)");
_Static_assert((uint32_t)_IOW('C', 5, struct ob_cell_set_rat) == (uint32_t)OB_CELL_IOC_SET_RAT,
               "OB_CELL_IOC_SET_RAT must match _IOW('C', 5, struct ob_cell_set_rat)");

static os_unfair_lock g_local_info_lock = OS_UNFAIR_LOCK_INIT;
static struct ob_cell_local_info g_local_info;
static bool g_local_info_valid = false;
static atomic_bool g_local_info_logged = false;
static atomic_bool g_low_data_mode = false;
static atomic_bool g_smart_data_mode = true;
static atomic_bool g_smart_data_mode_seeded = false;
static atomic_uint g_rat_commit_gen = 0;
static os_unfair_lock g_rat_coalesce_lock = OS_UNFAIR_LOCK_INIT;
static struct cellui_rat_coalesce_state g_rat_coalesce = { true, false, OB_CELL_RAT_PREF_5G_AUTO, 0u };

static void
cellui_seed_smart_data_mode_from_pref(uint8_t rat_pref)
{
	if (!atomic_exchange(&g_smart_data_mode_seeded, true)) {
		bool smart = (rat_pref == OB_CELL_RAT_PREF_5G_ON) ? false : true;
		atomic_store(&g_smart_data_mode, smart);
		os_unfair_lock_lock(&g_rat_coalesce_lock);
		cellui_rat_coalesce_init(&g_rat_coalesce, rat_pref);
		os_unfair_lock_unlock(&g_rat_coalesce_lock);
	}
}

static bool
read_bootargs(char *buf, size_t cap)
{
	if (!buf || cap == 0) {
		return false;
	}
	size_t len = cap - 1;
	if (sysctlbyname("kern.bootargs", buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return false;
	}
	buf[len < cap ? len : cap - 1] = '\0';
	return true;
}

static bool
read_cell_state(struct ob_cell_state *out)
{
	uint8_t raw[sizeof(struct ob_cell_state)];
	size_t len = sizeof(raw);
	if (sysctlbyname("kern.oneios_cell_state", raw, &len, NULL, 0) != 0) {
		return false;
	}
	return cellui_decode_state(raw, len, out);
}

static bool
read_cell_rf_state(struct ob_cell_rf_state *out)
{
	if (!out) {
		return false;
	}
	uint8_t raw[sizeof(struct ob_cell_rf_state)];
	size_t len = sizeof(raw);
	if (sysctlbyname("kern.oneios_cell_rf_state", raw, &len, NULL, 0) != 0) {
		return false;
	}
	return cellui_decode_rf_state(raw, len, out);
}

/* Reads local subscriber/cell identity strictly into memory; NEVER logs msisdn, tac, cell_id, or pci. */
static bool
read_cell_local_info(struct ob_cell_local_info *out)
{
	if (!out) {
		return false;
	}
	uint8_t raw[sizeof(struct ob_cell_local_info)];
	size_t len = sizeof(raw);
	struct ob_cell_local_info decoded;
	if (sysctlbyname("kern.oneios_cell_local_info", raw, &len, NULL, 0) == 0 &&
	    cellui_decode_local_info(raw, len, &decoded)) {
		os_unfair_lock_lock(&g_local_info_lock);
		g_local_info = decoded;
		g_local_info_valid = true;
		os_unfair_lock_unlock(&g_local_info_lock);
		cellui_seed_smart_data_mode_from_pref(decoded.rat_pref);
		*out = decoded;
		if (!atomic_exchange(&g_local_info_logged, true)) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: local_info ready has_msisdn=%d has_tac=%d has_cid=%d has_pci=%d rat_pref=%u nr_sa=%u",
			       (decoded.flags & OB_CELL_LOCAL_FLAG_MSISDN) ? 1 : 0,
			       (decoded.flags & OB_CELL_LOCAL_FLAG_TAC) ? 1 : 0,
			       (decoded.flags & OB_CELL_LOCAL_FLAG_CELL_ID) ? 1 : 0,
			       (decoded.flags & OB_CELL_LOCAL_FLAG_PCI) ? 1 : 0,
			       (unsigned)decoded.rat_pref,
			       (unsigned)decoded.nr_sa_enabled);
		}
		return true;
	}
	os_unfair_lock_lock(&g_local_info_lock);
	bool ok = g_local_info_valid;
	if (ok) {
		*out = g_local_info;
	}
	os_unfair_lock_unlock(&g_local_info_lock);
	return ok;
}

static bool
write_cell_rat_pref(uint8_t rat_pref, uint8_t nr_sa_enabled)
{
	if (rat_pref > OB_CELL_RAT_PREF_LTE) {
		return false;
	}
	if (nr_sa_enabled > 1u && nr_sa_enabled != OB_CELL_NR_SA_UNCHANGED) {
		return false;
	}
	bool wrote = false;
	int val = cellui_rat_pref_encode_sysctl(rat_pref, nr_sa_enabled);
	if (sysctlbyname("kern.oneios_cell_rat_pref", NULL, NULL, &val, sizeof(val)) == 0) {
		wrote = true;
	} else {
		int fd = open("/dev/oneios-cell", O_RDONLY);
		if (fd >= 0) {
			struct ob_cell_set_rat req;
			memset(&req, 0, sizeof(req));
			req.slot_id = 0u;
			req.rat_pref = rat_pref;
			req.nr_sa_enabled = nr_sa_enabled;
			if (ioctl(fd, (unsigned long)OB_CELL_IOC_SET_RAT, &req) == 0) {
				wrote = true;
			}
			close(fd);
		}
	}
	if (wrote) {
		os_unfair_lock_lock(&g_local_info_lock);
		if (!g_local_info_valid) {
			ob_cell_local_info_init(&g_local_info);
			g_local_info_valid = true;
		}
		g_local_info.rat_pref = rat_pref;
		if (nr_sa_enabled <= 1u) {
			g_local_info.nr_sa_enabled = nr_sa_enabled;
		}
		os_unfair_lock_unlock(&g_local_info_lock);
		if (rat_pref == OB_CELL_RAT_PREF_5G_AUTO) {
			atomic_store(&g_smart_data_mode, true);
			atomic_store(&g_smart_data_mode_seeded, true);
		} else if (rat_pref == OB_CELL_RAT_PREF_5G_ON) {
			atomic_store(&g_smart_data_mode, false);
			atomic_store(&g_smart_data_mode_seeded, true);
		}
		dispatch_async(dispatch_get_main_queue(), ^{
			[[NSNotificationCenter defaultCenter]
			    postNotificationName:@"PSMaxDataRateChangedNotification"
			                  object:nil];
		});
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: updated rat_pref=%u nr_sa=%u",
		       (unsigned)rat_pref,
		       (unsigned)nr_sa_enabled);
	}
	return wrote;
}

static NSString *
cellui_local_msisdn_string(BOOL formatted)
{
	struct ob_cell_local_info local;
	if (!read_cell_local_info(&local) ||
	    (local.flags & OB_CELL_LOCAL_FLAG_MSISDN) == 0u ||
	    local.msisdn[0] == '\0') {
		return nil;
	}
	if (!formatted) {
		return [NSString stringWithUTF8String:local.msisdn];
	}
	char disp[48];
	if (cellui_format_display_phone_number(local.msisdn, disp, sizeof(disp))) {
		return [NSString stringWithUTF8String:disp];
	}
	return [NSString stringWithUTF8String:local.msisdn];
}

static bool
read_cell_pdp_config(struct ob_cell_pdp_config *out)
{
	if (!out) {
		return false;
	}
	uint8_t raw[128];
	size_t len = sizeof(raw);
	if (sysctlbyname("kern.oneios_cell_pdp", raw, &len, NULL, 0) != 0) {
		return false;
	}
	return cellui_decode_pdp_config(raw, len, out);
}

static bool
read_cell_manager_state_kernel(struct ob_cell_manager_state *out)
{
	if (!out) {
		return false;
	}
	uint8_t raw[sizeof(struct ob_cell_manager_state)];
	size_t len = sizeof(raw);
	return sysctlbyname("kern.oneios_cell_manager", raw, &len, NULL, 0) == 0 &&
	       cellui_decode_manager_state(raw, len, out);
}

static bool
read_cell_manager_state(struct ob_cell_manager_state *out)
{
	if (!out) {
		return false;
	}
	if (read_cell_manager_state_kernel(out)) {
		if (out->slot_count == 0u) {
			struct ob_cell_state st;
			if (read_cell_state(&st)) {
				struct ob_cell_manager_state fb;
				cellui_manager_fallback_from_state(&st, &fb);
				if (out->active_apn[0] == '\0') {
					memcpy(out->active_apn, fb.active_apn, sizeof(out->active_apn));
				}
				if (out->slots[0].operator_name[0] == '\0' && fb.slot_count > 0u) {
					*out = fb;
				}
			}
		}
		return true;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return false;
	}
	cellui_manager_fallback_from_state(&st, out);
	return true;
}

static bool
write_cell_data_slot(uint8_t slot_id)
{
	if (slot_id < 1u || slot_id > 2u) {
		return false;
	}
	int v = (int)slot_id;
	if (sysctlbyname("kern.oneios_cell_data_slot", NULL, NULL, &v, sizeof(v)) == 0) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: switched data slot=%u via sysctl ok", (unsigned)slot_id);
		return true;
	}
	int fd = open("/dev/oneios-cell", O_RDONLY);
	if (fd >= 0) {
		uint32_t u = (uint32_t)slot_id;
		int rc = ioctl(fd, (unsigned long)OB_CELL_IOC_SET_DATA_SLOT, &u);
		close(fd);
		if (rc == 0) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: switched data slot=%u via ioctl ok", (unsigned)slot_id);
			return true;
		}
	}
	return false;
}

static bool
write_cell_roaming_enabled(bool enabled)
{
	int v = enabled ? 1 : 0;
	if (sysctlbyname("kern.oneios_cell_roaming", NULL, NULL, &v, sizeof(v)) == 0) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: set data roaming=%d via sysctl ok", v);
		return true;
	}
	int fd = open("/dev/oneios-cell", O_RDONLY);
	if (fd >= 0) {
		uint32_t u = enabled ? 1u : 0u;
		int rc = ioctl(fd, (unsigned long)OB_CELL_IOC_SET_ROAMING, &u);
		close(fd);
		if (rc == 0) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: set data roaming=%d via ioctl ok", v);
			return true;
		}
	}
	return false;
}

static bool
write_cell_apn(const char *apn, uint8_t pdp_proto, bool reset)
{
	char encoded[OB_CELL_APN_MAX + 8u];
	if (!cellui_encode_apn_sysctl(apn, pdp_proto, reset, encoded, sizeof(encoded))) {
		return false;
	}
	if (sysctlbyname("kern.oneios_cell_apn", NULL, NULL, encoded, strlen(encoded) + 1u) == 0) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: updated APN reset=%d pdp=%u via sysctl ok",
		       reset ? 1 : 0, (unsigned)pdp_proto);
		return true;
	}
	int fd = open("/dev/oneios-cell", O_RDONLY);
	if (fd >= 0) {
		struct ob_cell_set_apn msg;
		memset(&msg, 0, sizeof(msg));
		msg.slot_id = 0u;
		msg.pdp_proto = (pdp_proto <= OB_CELL_PDP_IPV4V6) ? pdp_proto : OB_CELL_PDP_IPV4V6;
		msg.reset_default = reset ? 1u : 0u;
		if (!reset) {
			(void)cellui_validate_apn_input(apn, msg.apn, sizeof(msg.apn));
		}
		int rc = ioctl(fd, (unsigned long)OB_CELL_IOC_SET_APN, &msg);
		close(fd);
		if (rc == 0) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: updated APN reset=%d pdp=%u via ioctl ok",
			       reset ? 1 : 0, (unsigned)pdp_proto);
			return true;
		}
	}
	return false;
}

static int
cellui_effective_proc_kind(void)
{
	static int cached_kind = CELLUI_PROCESS_IGNORE;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		int kind = cellui_classify_process(getprogname());
		if (kind == CELLUI_PROCESS_IGNORE) {
			cached_kind = CELLUI_PROCESS_IGNORE;
			return;
		}
		char bootargs[1024];
		if (read_bootargs(bootargs, sizeof(bootargs)) && cellui_bootargs_disabled(bootargs)) {
			cached_kind = CELLUI_PROCESS_IGNORE;
			return;
		}
		cached_kind = kind;
	});
	return cached_kind;
}

static bool
cellui_ftm_overlay_is_enabled(void)
{
	static bool enabled = false;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		char bootargs[1024];
		enabled = read_bootargs(bootargs, sizeof(bootargs)) &&
		          cellui_ftm_overlay_enabled(bootargs);
	});
	return enabled;
}

static bool
cellui_custom_cellular_ui_is_enabled(void)
{
	static bool enabled = false;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		char bootargs[1024];
		enabled = read_bootargs(bootargs, sizeof(bootargs)) &&
		          cellui_custom_cellular_ui_enabled(bootargs);
	});
	return enabled;
}

static void schedule_cc_refresh(BOOL animated);
static NSString *ct_const_str(const char *sym_name, NSString *fallback);

static bool
write_cell_data_enabled(bool enabled)
{
	int v = enabled ? 1 : 0;
	if (sysctlbyname("kern.oneios_cell_data_enabled", NULL, NULL, &v, sizeof(v)) == 0) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: set cellular data enabled=%d via sysctl ok", v);
		return true;
	}
	int sysctl_err = errno;
	int fd = open("/dev/oneios-cell", O_RDONLY);
	if (fd >= 0) {
		uint32_t u = enabled ? 1u : 0u;
		int rc = ioctl(fd, (unsigned long)OB_CELL_IOC_SET_DATA, &u);
		int io_err = errno;
		close(fd);
		if (rc == 0) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: set cellular data enabled=%d via ioctl ok (sysctl errno=%d)",
			       v,
			       sysctl_err);
			return true;
		}
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: set cellular data enabled=%d FAILED (sysctl errno=%d ioctl errno=%d)",
		       v,
		       sysctl_err,
		       io_err);
		return false;
	}
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: set cellular data enabled=%d FAILED (sysctl errno=%d open errno=%d)",
	       v,
	       sysctl_err,
	       errno);
	return false;
}

/* ---- In-process MobileGestalt + CoreTelephony interposition ---- */

struct oneios_interpose_entry {
	const void *replacement;
	const void *original;
};

#define ONEIOS_INTERPOSE(_replacement, _original)                                             \
	__attribute__((used))                                                                 \
	static const struct oneios_interpose_entry _oneios_interpose_##_replacement           \
	    __attribute__((section("__DATA,__interpose"))) = {                                \
		    (const void *)&_replacement,                                              \
		    (const void *)&_original,                                                 \
	    }

enum {
	LOG_BIT_MG_BOOL              = 1u << 0,
	LOG_BIT_MG_COPY              = 1u << 1,
	LOG_BIT_MG_CELL_CAP          = 1u << 2,
	LOG_BIT_MG_TEL_CAP           = 1u << 3,
	LOG_BIT_MG_BASEBAND          = 1u << 4,
	LOG_BIT_MG_CELLTEL_CAP       = 1u << 5,
	LOG_BIT_MG_RADIO_CAP         = 1u << 6,
	LOG_BIT_CT_GET_SETTINGS      = 1u << 7,
	LOG_BIT_CT_GET_ENABLED       = 1u << 8,
	LOG_BIT_CT_COPY_FW           = 1u << 9,
	LOG_BIT_XPC_CREATE_MACH      = 1u << 10,
	LOG_BIT_XPC_DISPATCH_ACT     = 1u << 11,
	LOG_BIT_XPC_SEND_REPLY       = 1u << 12,
	LOG_BIT_MG_COPY_STR          = 1u << 13,
	LOG_BIT_MG_COPY_ERR          = 1u << 14,
	LOG_BIT_MG_GET_STR           = 1u << 15,
	LOG_BIT_CT_RADIO_DEAD        = 1u << 16,
	LOG_BIT_CT_SIM_STATUS        = 1u << 17,
	LOG_BIT_CT_SIM_TRAY          = 1u << 18,
	LOG_BIT_CT_DUAL_SIM          = 1u << 19,
	LOG_BIT_CT_COPY_OP           = 1u << 20,
};

static atomic_uint g_interpose_logged_mask = 0;

static void
log_once_bit(unsigned int bit, const char *msg, const char *detail)
{
	if ((atomic_fetch_or(&g_interpose_logged_mask, bit) & bit) == 0u) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: %{public}s %{public}s", msg, detail ? detail : "");
	}
}

extern bool MGGetBoolAnswer(CFStringRef question);
extern CFTypeRef MGCopyAnswer(CFStringRef question, CFDictionaryRef options);
extern CFTypeRef MGCopyAnswerWithError(CFStringRef question, CFDictionaryRef options, int *error);
extern CFStringRef MGGetStringAnswer(CFStringRef question);
#if ONEIOS_HAVE_MG_TYPED_GETTERS
extern bool MobileGestalt_get_cellularDataCapability(const void *device);
extern bool MobileGestalt_get_telephonyCapability(const void *device);
extern bool MobileGestalt_get_hasBaseband(const void *device);
extern bool MobileGestalt_get_cellularTelephonyCapability(const void *device);
extern bool MobileGestalt_get_containsCellularRadioCapability(const void *device);
#endif

typedef struct __CTServerConnection *CTServerConnectionRef;
struct oneios_ct_error {
	int32_t domain;
	int32_t error;
};

extern struct oneios_ct_error _CTServerConnectionGetCellularDataSettings(
    CTServerConnectionRef conn, bool *capable, bool *enabled, bool *airplaneMode);
extern struct oneios_ct_error _CTServerConnectionGetCellularDataIsEnabled(
    CTServerConnectionRef conn, bool *enabled);
extern struct oneios_ct_error _CTServerConnectionSetCellularDataIsEnabled(
    CTServerConnectionRef conn, bool enabled);
extern struct oneios_ct_error _CTServerConnectionCopyFirmwareVersion(
    CTServerConnectionRef conn, CFStringRef *version);
extern struct oneios_ct_error _CTServerConnectionGetRadioModuleIsDead(
    CTServerConnectionRef conn, bool *isDead);
extern struct oneios_ct_error _CTServerConnectionGetSIMStatus(
    CTServerConnectionRef conn, CFStringRef *status);
extern struct oneios_ct_error _CTServerConnectionGetSIMTrayStatus(
    CTServerConnectionRef conn, CFStringRef *status);
extern struct oneios_ct_error _CTServerConnectionCopyOperatorName(
    CTServerConnectionRef conn, CFStringRef *operatorName);
extern struct oneios_ct_error _CTServerConnectionEraseCellularDataUsageRecords(
    CTServerConnectionRef conn);

static void cellui_reset_pdp_usage_baseline(void);

static bool
mg_cf_key_override(CFStringRef question, unsigned int log_bit, bool *out_val)
{
	if (!question) {
		return false;
	}
	int procKind = cellui_effective_proc_kind();
	if (!cellui_mg_process_allowed(procKind)) {
		return false;
	}
	char keybuf[128];
	if (!CFStringGetCString(question, keybuf, (CFIndex)sizeof(keybuf), kCFStringEncodingUTF8)) {
		return false;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return false;
	}
	if (cellui_mg_bool_override(procKind, &st, keybuf, out_val)) {
		log_once_bit(log_bit, "MobileGestalt bool override", keybuf);
		return true;
	}
	return false;
}

static bool
mg_cf_string_override(CFStringRef question, unsigned int log_bit, char *out_buf, size_t out_cap)
{
	if (!question || !out_buf || out_cap == 0u) {
		return false;
	}
	int procKind = cellui_effective_proc_kind();
	if (!cellui_mg_process_allowed(procKind)) {
		return false;
	}
	char keybuf[128];
	if (!CFStringGetCString(question, keybuf, (CFIndex)sizeof(keybuf), kCFStringEncodingUTF8)) {
		return false;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return false;
	}
	if (cellui_mg_string_override(procKind, &st, keybuf, out_buf, out_cap)) {
		log_once_bit(log_bit, "MobileGestalt string override", keybuf);
		return true;
	}
	return false;
}

static bool
hook_MGGetBoolAnswer(CFStringRef question)
{
	bool val = false;
	if (mg_cf_key_override(question, LOG_BIT_MG_BOOL, &val)) {
		return val;
	}
	return MGGetBoolAnswer(question);
}
ONEIOS_INTERPOSE(hook_MGGetBoolAnswer, MGGetBoolAnswer);

static CFTypeRef
hook_MGCopyAnswer(CFStringRef question, CFDictionaryRef options)
{
	bool val = false;
	if (mg_cf_key_override(question, LOG_BIT_MG_COPY, &val)) {
		return CFRetain(val ? kCFBooleanTrue : kCFBooleanFalse);
	}
	char strVal[OB_CELL_BASEBAND_MAX + 16];
	if (mg_cf_string_override(question, LOG_BIT_MG_COPY_STR, strVal, sizeof(strVal))) {
		NSString *ns = [NSString stringWithUTF8String:strVal];
		if (ns) {
			return CFBridgingRetain(ns);
		}
	}
	return MGCopyAnswer(question, options);
}
ONEIOS_INTERPOSE(hook_MGCopyAnswer, MGCopyAnswer);

static CFTypeRef
hook_MGCopyAnswerWithError(CFStringRef question, CFDictionaryRef options, int *error)
{
	bool val = false;
	if (mg_cf_key_override(question, LOG_BIT_MG_COPY_ERR, &val)) {
		if (error) {
			*error = 0;
		}
		return CFRetain(val ? kCFBooleanTrue : kCFBooleanFalse);
	}
	char strVal[OB_CELL_BASEBAND_MAX + 16];
	if (mg_cf_string_override(question, LOG_BIT_MG_COPY_ERR, strVal, sizeof(strVal))) {
		NSString *ns = [NSString stringWithUTF8String:strVal];
		if (ns) {
			if (error) {
				*error = 0;
			}
			return CFBridgingRetain(ns);
		}
	}
	return MGCopyAnswerWithError(question, options, error);
}
ONEIOS_INTERPOSE(hook_MGCopyAnswerWithError, MGCopyAnswerWithError);

static CFStringRef
hook_MGGetStringAnswer(CFStringRef question)
{
	char strVal[OB_CELL_BASEBAND_MAX + 16];
	if (mg_cf_string_override(question, LOG_BIT_MG_GET_STR, strVal, sizeof(strVal))) {
		CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, strVal, kCFStringEncodingUTF8);
		if (s) {
			return (CFStringRef)CFAutorelease(s);
		}
	}
	return MGGetStringAnswer(question);
}
ONEIOS_INTERPOSE(hook_MGGetStringAnswer, MGGetStringAnswer);

#if ONEIOS_HAVE_MG_TYPED_GETTERS
static bool
mg_typed_override_or_orig(
    const char *key, unsigned int log_bit, const void *device, bool (*orig_fn)(const void *))
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		bool val = false;
		if (read_cell_state(&st) && cellui_mg_bool_override(procKind, &st, key, &val)) {
			log_once_bit(log_bit, "Typed MobileGestalt override", key);
			return val;
		}
	}
	return orig_fn(device);
}

static bool
hook_MG_get_cellularDataCapability(const void *device)
{
	return mg_typed_override_or_orig(
	    "cellular-data", LOG_BIT_MG_CELL_CAP, device, MobileGestalt_get_cellularDataCapability);
}
ONEIOS_INTERPOSE(hook_MG_get_cellularDataCapability, MobileGestalt_get_cellularDataCapability);

static bool
hook_MG_get_telephonyCapability(const void *device)
{
	return mg_typed_override_or_orig(
	    "telephony", LOG_BIT_MG_TEL_CAP, device, MobileGestalt_get_telephonyCapability);
}
ONEIOS_INTERPOSE(hook_MG_get_telephonyCapability, MobileGestalt_get_telephonyCapability);

static bool
hook_MG_get_hasBaseband(const void *device)
{
	return mg_typed_override_or_orig(
	    "HasBaseband", LOG_BIT_MG_BASEBAND, device, MobileGestalt_get_hasBaseband);
}
ONEIOS_INTERPOSE(hook_MG_get_hasBaseband, MobileGestalt_get_hasBaseband);

static bool
hook_MG_get_cellularTelephonyCapability(const void *device)
{
	return mg_typed_override_or_orig(
	    "CellularTelephonyCapability",
	    LOG_BIT_MG_CELLTEL_CAP,
	    device,
	    MobileGestalt_get_cellularTelephonyCapability);
}
ONEIOS_INTERPOSE(hook_MG_get_cellularTelephonyCapability, MobileGestalt_get_cellularTelephonyCapability);

static bool
hook_MG_get_containsCellularRadioCapability(const void *device)
{
	return mg_typed_override_or_orig(
	    "contains-cellular-radio",
	    LOG_BIT_MG_RADIO_CAP,
	    device,
	    MobileGestalt_get_containsCellularRadioCapability);
}
ONEIOS_INTERPOSE(hook_MG_get_containsCellularRadioCapability, MobileGestalt_get_containsCellularRadioCapability);
#endif /* ONEIOS_HAVE_MG_TYPED_GETTERS */

static struct oneios_ct_error
hook_CTServerConnectionGetCellularDataSettings(
    CTServerConnectionRef conn, bool *capable, bool *enabled, bool *airplaneMode)
{
	int procKind = cellui_effective_proc_kind();
	if (procKind == CELLUI_PROCESS_SPRINGBOARD || procKind == CELLUI_PROCESS_PREFERENCES) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			cellui_cc_settings(&st, capable, enabled, airplaneMode);
			if ((atomic_fetch_or(&g_interpose_logged_mask, LOG_BIT_CT_GET_SETTINGS) &
			     LOG_BIT_CT_GET_SETTINGS) == 0u) {
				os_log(OS_LOG_DEFAULT,
				       "oneios-cellui: _CTServerConnectionGetCellularDataSettings active cap=%d en=%d air=%d",
				       (capable && *capable) ? 1 : 0,
				       (enabled && *enabled) ? 1 : 0,
				       (airplaneMode && *airplaneMode) ? 1 : 0);
			}
			return (struct oneios_ct_error){ 0, 0 };
		}
	}
	return _CTServerConnectionGetCellularDataSettings(conn, capable, enabled, airplaneMode);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionGetCellularDataSettings, _CTServerConnectionGetCellularDataSettings);

static struct oneios_ct_error
hook_CTServerConnectionGetCellularDataIsEnabled(CTServerConnectionRef conn, bool *enabled)
{
	int procKind = cellui_effective_proc_kind();
	if (procKind == CELLUI_PROCESS_SPRINGBOARD || procKind == CELLUI_PROCESS_PREFERENCES) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			bool en = cellui_is_data_enabled(&st);
			if (enabled) {
				*enabled = en;
			}
			log_once_bit(LOG_BIT_CT_GET_ENABLED, "_CTServerConnectionGetCellularDataIsEnabled", en ? "1" : "0");
			return (struct oneios_ct_error){ 0, 0 };
		}
	}
	return _CTServerConnectionGetCellularDataIsEnabled(conn, enabled);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionGetCellularDataIsEnabled, _CTServerConnectionGetCellularDataIsEnabled);

static struct oneios_ct_error
hook_CTServerConnectionSetCellularDataIsEnabled(CTServerConnectionRef conn, bool enabled)
{
	int procKind = cellui_effective_proc_kind();
	if (procKind == CELLUI_PROCESS_SPRINGBOARD || procKind == CELLUI_PROCESS_PREFERENCES) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			bool ok = write_cell_data_enabled(enabled);
			if (procKind == CELLUI_PROCESS_SPRINGBOARD) {
				schedule_cc_refresh(YES);
			}
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: _CTServerConnectionSetCellularDataIsEnabled(%d) ok=%d",
			       enabled ? 1 : 0,
			       ok ? 1 : 0);
			return ok ? (struct oneios_ct_error){ 0, 0 } : (struct oneios_ct_error){ 1, EIO };
		}
	}
	return _CTServerConnectionSetCellularDataIsEnabled(conn, enabled);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionSetCellularDataIsEnabled, _CTServerConnectionSetCellularDataIsEnabled);

static struct oneios_ct_error
hook_CTServerConnectionCopyFirmwareVersion(CTServerConnectionRef conn, CFStringRef *version)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			char fw[OB_CELL_BASEBAND_MAX + 8];
			cellui_modem_firmware_display(&st, fw, sizeof(fw));
			if (fw[0] != '\0') {
				if (version) {
					*version = CFStringCreateWithCString(
					    kCFAllocatorDefault, fw, kCFStringEncodingUTF8);
				}
				log_once_bit(LOG_BIT_CT_COPY_FW, "_CTServerConnectionCopyFirmwareVersion", fw);
				return (struct oneios_ct_error){ 0, 0 };
			}
		}
	}
	return _CTServerConnectionCopyFirmwareVersion(conn, version);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionCopyFirmwareVersion, _CTServerConnectionCopyFirmwareVersion);

static struct oneios_ct_error
hook_CTServerConnectionGetRadioModuleIsDead(CTServerConnectionRef conn, bool *isDead)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			bool dead = cellui_ct_radio_is_dead(&st);
			if (isDead) {
				*isDead = dead;
			}
			log_once_bit(LOG_BIT_CT_RADIO_DEAD,
			             "_CTServerConnectionGetRadioModuleIsDead",
			             dead ? "1" : "0");
			return (struct oneios_ct_error){ 0, 0 };
		}
	}
	return _CTServerConnectionGetRadioModuleIsDead(conn, isDead);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionGetRadioModuleIsDead, _CTServerConnectionGetRadioModuleIsDead);

static NSString *
ct_sim_status_fallback_literal(uint8_t sim_state)
{
	switch (sim_state) {
	case OB_CELL_SIM_READY:      return @"kCTSIMSupportSIMStatusReady";
	case OB_CELL_SIM_NOT_READY:  return @"kCTSIMSupportSIMStatusNotReady";
	case OB_CELL_SIM_PIN_LOCKED: return @"kCTSIMSupportSIMStatusPINLocked";
	case OB_CELL_SIM_PUK_LOCKED: return @"kCTSIMSupportSIMStatusPUKLocked";
	case OB_CELL_SIM_ERROR:      return @"kCTSIMSupportSIMStatusMemoryFailure";
	default:                     return @"kCTSIMSupportSIMStatusNotInserted";
	}
}

static NSString *
ct_sim_tray_fallback_literal(const struct ob_cell_state *st)
{
	if (st && (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return @"kCTSIMSupportSIMTrayInsertedWithSIM";
	}
	return @"kCTSIMSupportSIMTrayInsertedNoSIM";
}

static struct oneios_ct_error
hook_CTServerConnectionGetSIMStatus(CTServerConnectionRef conn, CFStringRef *status)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			const char *sym = cellui_ct_sim_status(st.sim_state);
			NSString *ns = ct_const_str(sym, ct_sim_status_fallback_literal(st.sim_state));
			if (status && ns) {
				*status = (__bridge CFStringRef)ns;
			}
			log_once_bit(LOG_BIT_CT_SIM_STATUS, "_CTServerConnectionGetSIMStatus", sym);
			return (struct oneios_ct_error){ 0, 0 };
		}
	}
	return _CTServerConnectionGetSIMStatus(conn, status);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionGetSIMStatus, _CTServerConnectionGetSIMStatus);

static struct oneios_ct_error
hook_CTServerConnectionGetSIMTrayStatus(CTServerConnectionRef conn, CFStringRef *status)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			const char *sym = cellui_ct_sim_tray_status(&st);
			NSString *ns = ct_const_str(sym, ct_sim_tray_fallback_literal(&st));
			if (status && ns) {
				*status = (__bridge CFStringRef)ns;
			}
			log_once_bit(LOG_BIT_CT_SIM_TRAY, "_CTServerConnectionGetSIMTrayStatus", sym);
			return (struct oneios_ct_error){ 0, 0 };
		}
	}
	return _CTServerConnectionGetSIMTrayStatus(conn, status);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionGetSIMTrayStatus, _CTServerConnectionGetSIMTrayStatus);

static struct oneios_ct_error
hook_CTServerConnectionCopyOperatorName(CTServerConnectionRef conn, CFStringRef *operatorName)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		struct ob_cell_state st;
		if (read_cell_state(&st)) {
			char carrier[OB_CELL_OPERATOR_MAX + 16];
			cellui_carrier_display(&st, carrier, sizeof(carrier));
			if (carrier[0] != '\0') {
				if (operatorName) {
					*operatorName = CFStringCreateWithCString(
					    kCFAllocatorDefault, carrier, kCFStringEncodingUTF8);
				}
				log_once_bit(LOG_BIT_CT_COPY_OP, "_CTServerConnectionCopyOperatorName", carrier);
				return (struct oneios_ct_error){ 0, 0 };
			}
		}
	}
	return _CTServerConnectionCopyOperatorName(conn, operatorName);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionCopyOperatorName, _CTServerConnectionCopyOperatorName);

static struct oneios_ct_error
hook_CTServerConnectionEraseCellularDataUsageRecords(CTServerConnectionRef conn)
{
	int procKind = cellui_effective_proc_kind();
	if (cellui_mg_process_allowed(procKind)) {
		cellui_reset_pdp_usage_baseline();
		return (struct oneios_ct_error){ 0, 0 };
	}
	return _CTServerConnectionEraseCellularDataUsageRecords(conn);
}
ONEIOS_INTERPOSE(hook_CTServerConnectionEraseCellularDataUsageRecords,
                 _CTServerConnectionEraseCellularDataUsageRecords);

extern XPC_RETURNS_RETAINED xpc_connection_t
oneios_orig_xpc_connection_create_mach_service(
    const char *name, dispatch_queue_t targetq, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");

static XPC_RETURNS_RETAINED xpc_connection_t
hook_xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags)
{
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL &&
	    cellui_ftm_is_blocked_xpc_service(name)) {
		log_once_bit(LOG_BIT_XPC_CREATE_MACH, "FTMInternal redirected mach XPC", name);
		return oneios_orig_xpc_connection_create_mach_service(
		    cellui_ftm_disabled_xpc_service_name(), targetq, flags);
	}
	return oneios_orig_xpc_connection_create_mach_service(name, targetq, flags);
}
ONEIOS_INTERPOSE(hook_xpc_connection_create_mach_service,
                 oneios_orig_xpc_connection_create_mach_service);

static void
hook_dispatch_activate(dispatch_object_t obj)
{
	if (obj && cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL) {
		Class xpcConnCls = NSClassFromString(@"OS_xpc_connection");
		if (xpcConnCls && object_getClass((id)obj) == xpcConnCls) {
			xpc_connection_t conn = (xpc_connection_t)(id)obj;
			const char *name = xpc_connection_get_name(conn);
			if (cellui_ftm_is_blocked_xpc_service(name)) {
				log_once_bit(LOG_BIT_XPC_DISPATCH_ACT,
				             "FTMInternal fast-cancelling dispatch_activate XPC",
				             name);
				xpc_connection_cancel(conn);
			}
		}
	}
	dispatch_activate(obj);
}
ONEIOS_INTERPOSE(hook_dispatch_activate, dispatch_activate);

static void
hook_xpc_connection_activate(xpc_connection_t conn)
{
	const char *name = conn ? xpc_connection_get_name(conn) : NULL;
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL &&
	    cellui_ftm_is_blocked_xpc_service(name)) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: FTMInternal fast-cancelling baseband XPC %{public}s",
		       name);
		xpc_connection_activate(conn);
		xpc_connection_cancel(conn);
		return;
	}
	xpc_connection_activate(conn);
}
ONEIOS_INTERPOSE(hook_xpc_connection_activate, xpc_connection_activate);

static void
hook_xpc_connection_resume(xpc_connection_t conn)
{
	const char *name = conn ? xpc_connection_get_name(conn) : NULL;
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL &&
	    cellui_ftm_is_blocked_xpc_service(name)) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: FTMInternal fast-cancelling resumed baseband XPC %{public}s",
		       name);
		xpc_connection_resume(conn);
		xpc_connection_cancel(conn);
		return;
	}
	xpc_connection_resume(conn);
}
ONEIOS_INTERPOSE(hook_xpc_connection_resume, xpc_connection_resume);

static void
hook_xpc_connection_send_message_with_reply(
    xpc_connection_t conn, xpc_object_t msg, dispatch_queue_t replyq, xpc_handler_t handler)
{
	const char *name = conn ? xpc_connection_get_name(conn) : NULL;
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL &&
	    cellui_ftm_is_blocked_xpc_service(name)) {
		log_once_bit(LOG_BIT_XPC_SEND_REPLY, "FTMInternal skipped async reply XPC", name);
		if (handler) {
			dispatch_queue_t q = replyq ? replyq : dispatch_get_main_queue();
			dispatch_async(q, ^{
				handler(XPC_ERROR_CONNECTION_INVALID);
			});
		}
		return;
	}
	xpc_connection_send_message_with_reply(conn, msg, replyq, handler);
}
ONEIOS_INTERPOSE(hook_xpc_connection_send_message_with_reply,
                 xpc_connection_send_message_with_reply);

static XPC_RETURNS_RETAINED xpc_object_t
hook_xpc_connection_send_message_with_reply_sync(xpc_connection_t conn, xpc_object_t msg)
{
	const char *name = conn ? xpc_connection_get_name(conn) : NULL;
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_FTMINTERNAL &&
	    cellui_ftm_is_blocked_xpc_service(name)) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: FTMInternal skipped sync XPC to %{public}s",
		       name);
		return XPC_ERROR_CONNECTION_INVALID;
	}
	return xpc_connection_send_message_with_reply_sync(conn, msg);
}
ONEIOS_INTERPOSE(hook_xpc_connection_send_message_with_reply_sync,
                 xpc_connection_send_message_with_reply_sync);

/* ---- Shared ObjC runtime helpers ---- */

static BOOL
cellui_class_implements_own_method(Class cls, SEL sel)
{
	if (!cls || !sel) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return NO;
	}
	Class sup = class_getSuperclass(cls);
	Method sm = sup ? class_getInstanceMethod(sup, sel) : NULL;
	return m != sm;
}

static BOOL
cellui_hook_method_own(Class cls, SEL sel, IMP hookImp, IMP *origOut)
{
	if (!cls || !sel || !hookImp || !origOut) {
		return NO;
	}
	if (*origOut != NULL) {
		return YES;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return NO;
	}
	IMP cur = method_getImplementation(m);
	if (cur == hookImp) {
		return YES;
	}
	const char *types = method_getTypeEncoding(m);
	if (!cellui_class_implements_own_method(cls, sel)) {
		if (class_addMethod(cls, sel, hookImp, types ? types : "v@:")) {
			*origOut = cur;
			return YES;
		}
	}
	m = class_getInstanceMethod(cls, sel);
	if (!m || method_getImplementation(m) == hookImp) {
		return YES;
	}
	*origOut = method_setImplementation(m, hookImp);
	return YES;
}

static NSString *
ns_string_or_empty(const char *s)
{
	if (!s || s[0] == '\0') {
		return @"";
	}
	NSString *str = [NSString stringWithUTF8String:s];
	return str ? str : @"";
}

static BOOL
cellui_method_matches_arg_at(Method m, unsigned int argIdx, const char *expectedArg)
{
	if (!expectedArg) {
		return YES;
	}
	char argType[32] = { 0 };
	method_getArgumentType(m, argIdx, argType, sizeof(argType));
	if (strcmp(expectedArg, "@?") == 0) {
		return argType[0] == '@' && argType[1] == '?';
	}
	if (strcmp(expectedArg, "Bc") == 0) {
		return argType[0] == 'B' || argType[0] == 'c';
	}
	if (strcmp(expectedArg, "qilQIL") == 0) {
		return argType[0] != '\0' && strchr("qilQIL", argType[0]) != NULL;
	}
	if (strcmp(expectedArg, "^") == 0) {
		return argType[0] == '^';
	}
	return argType[0] == expectedArg[0];
}

static BOOL
cellui_method_matches_last_arg(Method m, unsigned int expectedArgs, const char *expectedLastArg)
{
	if (!expectedLastArg || expectedArgs < 3u) {
		return YES;
	}
	return cellui_method_matches_arg_at(m, expectedArgs - 1u, expectedLastArg);
}

static BOOL
cellui_hook_matching_sig_args(
    Class cls,
    SEL sel,
    unsigned int expectedArgs,
    char expectedRet,
    const char *expectedArg2,
    const char *expectedLastArg,
    IMP hookImp,
    IMP *origOut)
{
	if (!cls || !sel || !hookImp || !origOut) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m || method_getNumberOfArguments(m) != expectedArgs) {
		return NO;
	}
	char retType[16] = { 0 };
	method_getReturnType(m, retType, sizeof(retType));
	if (retType[0] != expectedRet) {
		return NO;
	}
	if (expectedArg2 && expectedArgs >= 3u && !cellui_method_matches_arg_at(m, 2u, expectedArg2)) {
		return NO;
	}
	if (!cellui_method_matches_last_arg(m, expectedArgs, expectedLastArg)) {
		return NO;
	}
	return cellui_hook_method_own(cls, sel, hookImp, origOut);
}

static BOOL
cellui_hook_matching_sig_arg(
    Class cls,
    SEL sel,
    unsigned int expectedArgs,
    char expectedRet,
    const char *expectedLastArg,
    IMP hookImp,
    IMP *origOut)
{
	return cellui_hook_matching_sig_args(
	    cls, sel, expectedArgs, expectedRet, NULL, expectedLastArg, hookImp, origOut);
}

static BOOL
cellui_hook_matching_sig(
    Class cls, SEL sel, unsigned int expectedArgs, char expectedRet, IMP hookImp, IMP *origOut)
{
	return cellui_hook_matching_sig_arg(cls, sel, expectedArgs, expectedRet, NULL, hookImp, origOut);
}

static BOOL
cellui_hook_matching_bool_arg(
    Class cls, SEL sel, unsigned int expectedArgs, const char *expectedLastArg, IMP hookImp, IMP *origOut)
{
	if (!cls || !sel || !hookImp || !origOut) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m || method_getNumberOfArguments(m) != expectedArgs) {
		return NO;
	}
	char retType[16] = { 0 };
	method_getReturnType(m, retType, sizeof(retType));
	if (retType[0] != 'B' && retType[0] != 'c') {
		return NO;
	}
	if (!cellui_method_matches_last_arg(m, expectedArgs, expectedLastArg)) {
		return NO;
	}
	return cellui_hook_method_own(cls, sel, hookImp, origOut);
}

static BOOL
cellui_hook_matching_bool(
    Class cls, SEL sel, unsigned int expectedArgs, IMP hookImp, IMP *origOut)
{
	return cellui_hook_matching_bool_arg(cls, sel, expectedArgs, NULL, hookImp, origOut);
}

static BOOL
cellui_hook_matching_int_arg(
    Class cls, SEL sel, unsigned int expectedArgs, const char *expectedLastArg, IMP hookImp, IMP *origOut)
{
	if (!cls || !sel || !hookImp || !origOut) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m || method_getNumberOfArguments(m) != expectedArgs) {
		return NO;
	}
	char retType[16] = { 0 };
	method_getReturnType(m, retType, sizeof(retType));
	switch (retType[0]) {
	case 'i':
	case 'I':
	case 'l':
	case 'L':
	case 'q':
	case 'Q':
		if (!cellui_method_matches_last_arg(m, expectedArgs, expectedLastArg)) {
			return NO;
		}
		return cellui_hook_method_own(cls, sel, hookImp, origOut);
	default:
		return NO;
	}
}

static BOOL
cellui_hook_matching_int(
    Class cls, SEL sel, unsigned int expectedArgs, IMP hookImp, IMP *origOut)
{
	return cellui_hook_matching_int_arg(cls, sel, expectedArgs, NULL, hookImp, origOut);
}

static BOOL
cellui_prop_has_type(Class cls, const char *propName, const char *typeSubstr)
{
	if (!cls || !propName || !typeSubstr) {
		return NO;
	}
	objc_property_t prop = class_getProperty(cls, propName);
	if (!prop) {
		return NO;
	}
	const char *attrs = property_getAttributes(prop);
	return (attrs && strstr(attrs, typeSubstr) != NULL) ? YES : NO;
}

static NSMutableArray *
cellui_retained_objects_cache(void)
{
	static NSMutableArray *arr = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		arr = [NSMutableArray array];
	});
	return arr;
}

static void
cellui_safe_set_obj_field(
    id obj, const char *setterName, const char *propName, const char *ivarName, id val)
{
	if (!obj || !propName) {
		return;
	}
	Class cls = [obj class];
	if (setterName) {
		SEL setter = NSSelectorFromString([NSString stringWithUTF8String:setterName]);
		Method m = setter ? class_getInstanceMethod(cls, setter) : NULL;
		if (m && method_getNumberOfArguments(m) == 3u) {
			char argType[16] = { 0 };
			method_getArgumentType(m, 2u, argType, sizeof(argType));
			if (argType[0] == '@') {
				@try {
					((void (*)(id, SEL, id))objc_msgSend)(obj, setter, val);
					return;
				} @catch (NSException *ex) {
					(void)ex;
				}
			}
		}
	}
	BOOL hasProp = (class_getProperty(cls, propName) != NULL);
	Ivar iv = ivarName ? class_getInstanceVariable(cls, ivarName) : NULL;
	const char *ivEnc = iv ? ivar_getTypeEncoding(iv) : NULL;
	BOOL objIvar = (ivEnc && ivEnc[0] == '@');
	if (hasProp || objIvar) {
		@try {
			[obj setValue:val forKey:[NSString stringWithUTF8String:propName]];
			return;
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	if (objIvar) {
		if (val) {
			NSMutableArray *cache = cellui_retained_objects_cache();
			@synchronized(cache) {
				if (cache.count > 128) {
					[cache removeObjectsInRange:NSMakeRange(0, 64)];
				}
				[cache addObject:val];
			}
		}
		object_setIvar(obj, iv, val);
	}
}

static void
cellui_safe_set_bool_field(
    id obj, const char *setterName, const char *propName, const char *ivarName, BOOL val)
{
	if (!obj || !propName) {
		return;
	}
	Class cls = [obj class];
	if (setterName) {
		SEL setter = NSSelectorFromString([NSString stringWithUTF8String:setterName]);
		Method m = setter ? class_getInstanceMethod(cls, setter) : NULL;
		if (m && method_getNumberOfArguments(m) == 3u) {
			char argType[16] = { 0 };
			method_getArgumentType(m, 2u, argType, sizeof(argType));
			@try {
				switch (argType[0]) {
				case '@':
					((void (*)(id, SEL, id))objc_msgSend)(obj, setter, @(val));
					return;
				case 'B':
				case 'c':
				case 'C':
					((void (*)(id, SEL, BOOL))objc_msgSend)(obj, setter, val);
					return;
				case 'i':
					((void (*)(id, SEL, int))objc_msgSend)(obj, setter, val ? 1 : 0);
					return;
				case 'I':
					((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, setter, val ? 1u : 0u);
					return;
				case 's':
					((void (*)(id, SEL, short))objc_msgSend)(obj, setter, val ? (short)1 : (short)0);
					return;
				case 'S':
					((void (*)(id, SEL, unsigned short))objc_msgSend)(
					    obj, setter, val ? (unsigned short)1 : (unsigned short)0);
					return;
				case 'l':
					((void (*)(id, SEL, long))objc_msgSend)(obj, setter, val ? 1L : 0L);
					return;
				case 'L':
					((void (*)(id, SEL, unsigned long))objc_msgSend)(obj, setter, val ? 1UL : 0UL);
					return;
				case 'q':
					((void (*)(id, SEL, long long))objc_msgSend)(obj, setter, val ? 1LL : 0LL);
					return;
				case 'Q':
					((void (*)(id, SEL, unsigned long long))objc_msgSend)(
					    obj, setter, val ? 1ULL : 0ULL);
					return;
				default:
					break;
				}
			} @catch (NSException *ex) {
				(void)ex;
			}
		}
	}
	BOOL hasProp = (class_getProperty(cls, propName) != NULL);
	Ivar iv = ivarName ? class_getInstanceVariable(cls, ivarName) : NULL;
	if (hasProp || iv) {
		@try {
			[obj setValue:@(val) forKey:[NSString stringWithUTF8String:propName]];
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static void
cellui_safe_set_int_field(
    id obj, const char *setterName, const char *propName, const char *ivarName, long val)
{
	if (!obj || !propName) {
		return;
	}
	Class cls = [obj class];
	if (setterName) {
		SEL setter = NSSelectorFromString([NSString stringWithUTF8String:setterName]);
		Method m = setter ? class_getInstanceMethod(cls, setter) : NULL;
		if (m && method_getNumberOfArguments(m) == 3u) {
			char argType[16] = { 0 };
			method_getArgumentType(m, 2u, argType, sizeof(argType));
			@try {
				switch (argType[0]) {
				case '@':
					((void (*)(id, SEL, id))objc_msgSend)(obj, setter, @(val));
					return;
				case 'B':
					((void (*)(id, SEL, BOOL))objc_msgSend)(obj, setter, (val != 0L) ? YES : NO);
					return;
				case 'c':
					((void (*)(id, SEL, signed char))objc_msgSend)(obj, setter, (signed char)val);
					return;
				case 'C':
					((void (*)(id, SEL, unsigned char))objc_msgSend)(obj, setter, (unsigned char)val);
					return;
				case 'i':
					((void (*)(id, SEL, int))objc_msgSend)(obj, setter, (int)val);
					return;
				case 'I':
					((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, setter, (unsigned int)val);
					return;
				case 's':
					((void (*)(id, SEL, short))objc_msgSend)(obj, setter, (short)val);
					return;
				case 'S':
					((void (*)(id, SEL, unsigned short))objc_msgSend)(obj, setter, (unsigned short)val);
					return;
				case 'l':
					((void (*)(id, SEL, long))objc_msgSend)(obj, setter, val);
					return;
				case 'L':
					((void (*)(id, SEL, unsigned long))objc_msgSend)(obj, setter, (unsigned long)val);
					return;
				case 'q':
					((void (*)(id, SEL, long long))objc_msgSend)(obj, setter, (long long)val);
					return;
				case 'Q':
					((void (*)(id, SEL, unsigned long long))objc_msgSend)(
					    obj, setter, (unsigned long long)val);
					return;
				default:
					break;
				}
			} @catch (NSException *ex) {
				(void)ex;
			}
		}
	}
	BOOL hasProp = (class_getProperty(cls, propName) != NULL);
	Ivar iv = ivarName ? class_getInstanceVariable(cls, ivarName) : NULL;
	if (hasProp || iv) {
		@try {
			[obj setValue:@(val) forKey:[NSString stringWithUTF8String:propName]];
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static void
cellui_safe_set_u64_field(
    id obj, const char *setterName, const char *propName, const char *ivarName, uint64_t val)
{
	if (!obj || !propName) {
		return;
	}
	Class cls = [obj class];
	if (setterName) {
		SEL setter = NSSelectorFromString([NSString stringWithUTF8String:setterName]);
		Method m = setter ? class_getInstanceMethod(cls, setter) : NULL;
		if (m && method_getNumberOfArguments(m) == 3u) {
			char argType[16] = { 0 };
			method_getArgumentType(m, 2u, argType, sizeof(argType));
			@try {
				switch (argType[0]) {
				case '@':
					((void (*)(id, SEL, id))objc_msgSend)(obj, setter, @((unsigned long long)val));
					return;
				case 'Q':
					((void (*)(id, SEL, unsigned long long))objc_msgSend)(
					    obj, setter, (unsigned long long)val);
					return;
				case 'q':
					((void (*)(id, SEL, long long))objc_msgSend)(obj, setter, (long long)val);
					return;
				case 'L':
					((void (*)(id, SEL, unsigned long))objc_msgSend)(obj, setter, (unsigned long)val);
					return;
				case 'l':
					((void (*)(id, SEL, long))objc_msgSend)(obj, setter, (long)val);
					return;
				case 'I':
					((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, setter, (unsigned int)val);
					return;
				case 'i':
					((void (*)(id, SEL, int))objc_msgSend)(obj, setter, (int)val);
					return;
				default:
					break;
				}
			} @catch (NSException *ex) {
				(void)ex;
			}
		}
	}
	BOOL hasProp = (class_getProperty(cls, propName) != NULL);
	Ivar iv = ivarName ? class_getInstanceVariable(cls, ivarName) : NULL;
	if (hasProp || iv) {
		@try {
			[obj setValue:@((unsigned long long)val) forKey:[NSString stringWithUTF8String:propName]];
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static NSString *ftm_operator_name(void);
static NSArray *build_ftm_subscription_contexts_array(void);
static id build_ftm_slot_context(BOOL forVoice);
static id build_ftm_data_status(void);
static id build_ftm_reg_display_status(void);
static id build_ftm_ims_status(void);
static void install_coretelephony_client_hooks(void);

/* ---- SpringBoard: STStatusBarOverridesStatusDomainPublisher + STTelephony* ---- */

static id
obtain_statusbar_overrides_publisher(void)
{
	static id publisher = nil;
	if (publisher) {
		return publisher;
	}
	@try {
		Class cls = NSClassFromString(@"STStatusBarOverridesStatusDomainPublisher");
		if (!cls) {
			dlopen("/System/Library/PrivateFrameworks/SystemStatus.framework/SystemStatus",
			       RTLD_LAZY | RTLD_GLOBAL);
			cls = NSClassFromString(@"STStatusBarOverridesStatusDomainPublisher");
		}
		if (!cls) {
			return nil;
		}
		SEL sharedSel = NSSelectorFromString(@"sharedInstance");
		if ([cls respondsToSelector:sharedSel]) {
			publisher = ((id(*)(id, SEL))objc_msgSend)(cls, sharedSel);
		} else {
			publisher = [[cls alloc] init];
		}
	} @catch (NSException *ex) {
		(void)ex;
		publisher = nil;
	}
	return publisher;
}

static id
build_cellular_entry(const struct ob_cell_state *st)
{
	long status = cellui_statusbar_status(st);
	if (status == 0) {
		return nil;
	}
	Class entryCls = NSClassFromString(@"STStatusBarDataCellularEntry");
	if (!entryCls) {
		return nil;
	}
	SEL entrySel = NSSelectorFromString(
	    @"entryWithType:stringValue:suffixStringValue:crossfadeStringValue:badgeStringValue:"
	    @"wifiCalling:callForwarding:showsSOSWhenDisabled:sosAvailable:isBootstrapCellular:"
	    @"status:numberSharingState:lowDataMode:rawValue:displayValue:displayRawValue:");
	if (![entryCls respondsToSelector:entrySel]) {
		return nil;
	}

	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, carrier, sizeof(carrier));
	NSString *carrierStr = ns_string_or_empty(carrier);
	NSString *badgeStr = ((st->flags & OB_CELL_FLAG_DUAL_SIM) != 0 && st->active_slot > 0)
	    ? [NSString stringWithFormat:@"%u", (unsigned)st->active_slot]
	    : @"";
	long ratType = cellui_rat_to_statusbar_type(st);
	long bars = cellui_effective_bars(st);
	if (bars == 0L && cellui_is_registered(st)) {
		struct ob_cell_rf_state rf;
		if (read_cell_rf_state(&rf)) {
			bars = cellui_rf_bars(&rf, st);
		}
	}
	BOOL displayRaw = cellui_display_raw_value(st) ? YES : NO;
	long rawVal = cellui_raw_signal_value(st);

	typedef id (*EntryFn)(
	    Class, SEL, long, NSString *, NSString *, NSString *, NSString *,
	    BOOL, BOOL, BOOL, BOOL, BOOL,
	    long, long, BOOL, long, long, BOOL);
	EntryFn fn = (EntryFn)objc_msgSend;
	return fn(
	    entryCls, entrySel,
	    ratType, carrierStr, @"", @"", badgeStr,
	    NO, NO, NO, NO, NO,
	    status, 0L, NO, rawVal, bars, displayRaw);
}

static void
apply_telephony_subscription_info(id info, const struct ob_cell_state *st)
{
	if (!info || !st) {
		return;
	}
	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, carrier, sizeof(carrier));
	NSString *carrierStr = ns_string_or_empty(carrier);
	NSString *simStatus = ns_string_or_empty(cellui_ct_sim_status(st->sim_state));
	unsigned long regStatus = cellui_st_reg_status(st);
	long effectiveBars = cellui_effective_bars(st);
	if (effectiveBars == 0L && cellui_is_registered(st)) {
		struct ob_cell_rf_state rf;
		if (read_cell_rf_state(&rf)) {
			effectiveBars = cellui_rf_bars(&rf, st);
		}
	}
	unsigned long bars = (unsigned long)effectiveBars;
	unsigned long connType = (unsigned long)cellui_rat_to_statusbar_type(st);
	BOOL regEnabled = ((st->flags & OB_CELL_FLAG_RADIO_ON) != 0);

	@try {
		SEL s;
		s = NSSelectorFromString(@"setOperatorName:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, NSString *))objc_msgSend)(info, s, carrierStr);
		}
		s = NSSelectorFromString(@"setSIMStatus:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, NSString *))objc_msgSend)(info, s, simStatus);
		}
		s = NSSelectorFromString(@"setRegistrationStatus:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, unsigned long))objc_msgSend)(info, s, regStatus);
		}
		s = NSSelectorFromString(@"setDataConnectionType:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, unsigned long))objc_msgSend)(info, s, connType);
		}
		s = NSSelectorFromString(@"setSignalStrengthBars:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, unsigned long))objc_msgSend)(info, s, bars);
		}
		s = NSSelectorFromString(@"setNetworkRegistrationEnabled:");
		if ([info respondsToSelector:s]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(info, s, regEnabled);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static atomic_bool g_published_ok = false;

static BOOL
apply_cellular_entry_to_target(id target, id entry)
{
	if (!target) {
		return NO;
	}
	BOOL applied = NO;
	SEL setEntrySel = NSSelectorFromString(@"setEntry:forKey:");
	if ([target respondsToSelector:setEntrySel]) {
		((void (*)(id, SEL, id, NSString *))objc_msgSend)(
		    target, setEntrySel, entry, @"cellularEntry");
		applied = YES;
	}
	SEL setCellularSel = NSSelectorFromString(@"setCellularEntry:");
	if (!applied && [target respondsToSelector:setCellularSel]) {
		((void (*)(id, SEL, id))objc_msgSend)(target, setCellularSel, entry);
		applied = YES;
	}
	return applied;
}

static void
log_publish_attempt(
    const struct ob_cell_state *st, id publisher, id entry, BOOL ok, const char *reason)
{
	static BOOL lastLogValid = NO;
	static BOOL lastOk = NO;
	static uint32_t lastSeq = 0;
	static unsigned int suppressedFails = 0;

	BOOL forceLog = !lastLogValid || ok != lastOk || st->seq != lastSeq ||
	    (reason && strcmp(reason, "poll") != 0 && ok);
	if (!ok && !forceLog) {
		suppressedFails++;
		if (suppressedFails < 3u || (suppressedFails % 30u) == 0u) {
			forceLog = YES;
		}
	}
	if (!forceLog) {
		return;
	}
	if (ok) {
		suppressedFails = 0;
	}
	lastLogValid = YES;
	lastOk = ok;
	lastSeq = st->seq;

	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, carrier, sizeof(carrier));
	NSString *clsStr = publisher ? NSStringFromClass([publisher class]) : nil;
	const char *clsName = clsStr ? [clsStr UTF8String] : "(none)";
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: publish reason=%{public}s ok=%d cls=%{public}s entry=%d "
	       "carrier=%{public}s rat=%ld bars=%ld seq=%u",
	       reason ? reason : "unknown",
	       ok ? 1 : 0,
	       clsName ? clsName : "(none)",
	       entry ? 1 : 0,
	       carrier,
	       cellui_rat_to_statusbar_type(st),
	       cellui_effective_bars(st),
	       st->seq);
}

static BOOL
publish_statusbar_state(const struct ob_cell_state *st, const char *reason)
{
	if (!st) {
		return NO;
	}
	id publisher = nil;
	id entry = nil;
	BOOL ok = NO;
	@try {
		publisher = obtain_statusbar_overrides_publisher();
		if (publisher) {
			SEL updateSel = NSSelectorFromString(@"updateDataWithBlock:");
			if (![publisher respondsToSelector:updateSel]) {
				updateSel = NSSelectorFromString(@"updateVolatileDataWithBlock:");
			}
			if ([publisher respondsToSelector:updateSel]) {
				entry = build_cellular_entry(st);
				__block BOOL blockRan = NO;
				__block BOOL blockApplied = NO;
				atomic_store(&g_published_ok, false);
				void (^block)(id) = ^(id mutableData) {
					BOOL localApplied = NO;
					@try {
						if (apply_cellular_entry_to_target(mutableData, entry)) {
							localApplied = YES;
						}
						SEL customSel = NSSelectorFromString(@"customOverrides");
						if (mutableData && [mutableData respondsToSelector:customSel]) {
							id custom = ((id (*)(id, SEL))objc_msgSend)(
							    mutableData, customSel);
							if (custom && custom != mutableData) {
								SEL setEntrySel =
								    NSSelectorFromString(@"setEntry:forKey:");
								SEL setCustomSel =
								    NSSelectorFromString(@"setCustomOverrides:");
								SEL mutableCopySel =
								    NSSelectorFromString(@"mutableCopy");
								if ([custom respondsToSelector:setEntrySel]) {
									if (apply_cellular_entry_to_target(
									        custom, entry)) {
										localApplied = YES;
									}
								} else if ([mutableData respondsToSelector:setCustomSel] &&
								           [custom respondsToSelector:mutableCopySel]) {
									id mutCustom = ((id (*)(id, SEL))objc_msgSend)(
									    custom, mutableCopySel);
									if (apply_cellular_entry_to_target(
									        mutCustom, entry)) {
										((void (*)(id, SEL, id))objc_msgSend)(
										    mutableData,
										    setCustomSel,
										    mutCustom);
										localApplied = YES;
									}
								}
							}
						}
					} @catch (NSException *ex) {
						(void)ex;
					}
					blockRan = YES;
					blockApplied = localApplied;
					if (localApplied) {
						atomic_store(&g_published_ok, true);
					}
				};
				((void (*)(id, SEL, void (^)(id)))objc_msgSend)(publisher, updateSel, block);
				if (blockRan) {
					ok = blockApplied;
					atomic_store(&g_published_ok, ok ? true : false);
				} else {
					/* Asynchronous update block dispatched; block sets g_published_ok. */
					ok = YES;
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
		ok = NO;
		atomic_store(&g_published_ok, false);
	}
	log_publish_attempt(st, publisher, entry, ok, reason);
	return ok;
}

static IMP orig_domainProvider_updateDataForSlot = NULL;
static IMP orig_stateProvider_updateDataForSlot = NULL;

static void
apply_telephony_slot_update(id provider, long slot)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return;
	}
	@try {
		SEL slotSel = NSSelectorFromString(@"subscriptionInfoForSlot:");
		if ([provider respondsToSelector:slotSel]) {
			id info = ((id(*)(id, SEL, long))objc_msgSend)(provider, slotSel, slot);
			apply_telephony_subscription_info(info, &st);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
hook_domainProvider_updateDataForSlot(id self, SEL _cmd, long slot)
{
	if (orig_domainProvider_updateDataForSlot) {
		((void (*)(id, SEL, long))orig_domainProvider_updateDataForSlot)(self, _cmd, slot);
	}
	apply_telephony_slot_update(self, slot);
}

static void
hook_stateProvider_updateDataForSlot(id self, SEL _cmd, long slot)
{
	if (orig_stateProvider_updateDataForSlot) {
		((void (*)(id, SEL, long))orig_stateProvider_updateDataForSlot)(self, _cmd, slot);
	}
	apply_telephony_slot_update(self, slot);
}

static void
install_telephony_hooks(void)
{
	@try {
		SEL updateSlotSel = NSSelectorFromString(@"_updateDataForSlot:");
		Class dataProviderCls = NSClassFromString(@"STTelephonyStatusDomainDataProvider");
		if (dataProviderCls && !orig_domainProvider_updateDataForSlot) {
			Method m = class_getInstanceMethod(dataProviderCls, updateSlotSel);
			if (m && method_getImplementation(m) != (IMP)hook_domainProvider_updateDataForSlot) {
				orig_domainProvider_updateDataForSlot =
				    method_setImplementation(m, (IMP)hook_domainProvider_updateDataForSlot);
			}
		}
		Class stateProviderCls = NSClassFromString(@"STTelephonyStateProvider");
		if (stateProviderCls && stateProviderCls != dataProviderCls &&
		    !orig_stateProvider_updateDataForSlot) {
			Method m = class_getInstanceMethod(stateProviderCls, updateSlotSel);
			if (m &&
			    method_getImplementation(m) != (IMP)hook_domainProvider_updateDataForSlot &&
			    method_getImplementation(m) != (IMP)hook_stateProvider_updateDataForSlot) {
				orig_stateProvider_updateDataForSlot =
				    method_setImplementation(m, (IMP)hook_stateProvider_updateDataForSlot);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

/* ---- Control Center: CCUICellularDataModuleViewController hooks ---- */

static NSHashTable *
cc_controllers_table(void)
{
	static NSHashTable *table = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		table = [NSHashTable weakObjectsHashTable];
	});
	return table;
}

static IMP orig_cc_viewDidLoad = NULL;
static IMP orig_cc_toggleState = NULL;
static IMP orig_cc_applyState = NULL;
static IMP orig_cc_planName = NULL;
static atomic_bool g_cc_hooks_done = false;
static atomic_bool g_sb_dyld_dispatch_pending = false;

static void
refresh_cc_cellular_controllers(BOOL animated)
{
	if (![NSThread isMainThread]) {
		dispatch_async(dispatch_get_main_queue(), ^{
			refresh_cc_cellular_controllers(animated);
		});
		return;
	}
	NSArray *controllers = [cc_controllers_table() allObjects];
	if (controllers.count == 0) {
		return;
	}
	SEL pubSel = NSSelectorFromString(@"updateStateAnimated:");
	SEL privSel = NSSelectorFromString(@"_updateStateAnimated:");
	SEL applySel = NSSelectorFromString(@"_applyStateWithCapable:enabled:airplaneMode:animated:");
	struct ob_cell_state st;
	bool has_st = read_cell_state(&st);
	bool cap = false;
	bool en = false;
	bool air = false;
	if (has_st) {
		cellui_cc_settings(&st, &cap, &en, &air);
	}
	for (id ctrl in controllers) {
		@try {
			if (has_st && [ctrl respondsToSelector:applySel]) {
				((void (*)(id, SEL, uint8_t, uint8_t, uint8_t, BOOL))objc_msgSend)(
				    ctrl, applySel, cap ? 1u : 0u, en ? 1u : 0u, air ? 1u : 0u, animated);
			} else if ([ctrl respondsToSelector:pubSel]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(ctrl, pubSel, animated);
			} else if ([ctrl respondsToSelector:privSel]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(ctrl, privSel, animated);
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static void
schedule_cc_refresh(BOOL animated)
{
	dispatch_async(dispatch_get_main_queue(), ^{
		refresh_cc_cellular_controllers(animated);
	});
}

static void
cc_register_and_sync_controller(id ctrl, BOOL animated)
{
	if (!ctrl) {
		return;
	}
	[cc_controllers_table() addObject:ctrl];
	SEL privSel = NSSelectorFromString(@"_updateStateAnimated:");
	SEL pubSel = NSSelectorFromString(@"updateStateAnimated:");
	@try {
		if ([ctrl respondsToSelector:privSel]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctrl, privSel, animated);
		} else if ([ctrl respondsToSelector:pubSel]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctrl, pubSel, animated);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
hook_cc_viewDidLoad(id self, SEL _cmd)
{
	if (orig_cc_viewDidLoad) {
		((void (*)(id, SEL))orig_cc_viewDidLoad)(self, _cmd);
	}
	if ([NSThread isMainThread]) {
		cc_register_and_sync_controller(self, NO);
	} else {
		__weak id weakSelf = self;
		dispatch_async(dispatch_get_main_queue(), ^{
			cc_register_and_sync_controller(weakSelf, NO);
		});
	}
	static atomic_bool logged = false;
	if (!atomic_exchange(&logged, true)) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: CCUICellularDataModuleViewController viewDidLoad attached");
	}
}

static void
hook_cc_applyState(
    id self, SEL _cmd, uint8_t capable, uint8_t enabled, uint8_t airplaneMode, BOOL animated)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		bool cap = false;
		bool en = false;
		bool air = false;
		cellui_cc_settings(&st, &cap, &en, &air);
		capable = cap ? 1u : 0u;
		enabled = en ? 1u : 0u;
		airplaneMode = air ? 1u : 0u;
	}
	if (orig_cc_applyState) {
		((void (*)(id, SEL, uint8_t, uint8_t, uint8_t, BOOL))orig_cc_applyState)(
		    self, _cmd, capable, enabled, airplaneMode, animated);
	}
}

static void
hook_cc_toggleState(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		if (orig_cc_toggleState) {
			((void (*)(id, SEL))orig_cc_toggleState)(self, _cmd);
		}
		return;
	}
	bool sim_present = (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0;
	bool radio_on = (st.flags & OB_CELL_FLAG_RADIO_ON) != 0;
	if (!sim_present || !radio_on) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: CC toggle ignored (sim_present=%d radio_on=%d)",
		       sim_present ? 1 : 0,
		       radio_on ? 1 : 0);
		refresh_cc_cellular_controllers(YES);
		return;
	}
	bool target = !cellui_is_data_enabled(&st);
	bool ok = write_cell_data_enabled(target);
	bool applied_en = ok ? target : cellui_is_data_enabled(&st);
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: CC toggle -> next=%d ok=%d",
	       target ? 1 : 0,
	       ok ? 1 : 0);
	[cc_controllers_table() addObject:self];
	SEL applySel = NSSelectorFromString(@"_applyStateWithCapable:enabled:airplaneMode:animated:");
	@try {
		if ([self respondsToSelector:applySel]) {
			((void (*)(id, SEL, uint8_t, uint8_t, uint8_t, BOOL))objc_msgSend)(
			    self, applySel, 1u, applied_en ? 1u : 0u, 0u, YES);
		}
		struct ob_cell_state after;
		if (read_cell_state(&after) && cellui_is_data_enabled(&after) == applied_en) {
			SEL privSel = NSSelectorFromString(@"_updateStateAnimated:");
			if ([self respondsToSelector:privSel]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(self, privSel, YES);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static id
hook_cc_planName(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		char carrier[OB_CELL_OPERATOR_MAX + 16];
		cellui_carrier_display(&st, carrier, sizeof(carrier));
		if (carrier[0] != '\0') {
			return ns_string_or_empty(carrier);
		}
	}
	return orig_cc_planName ? ((id(*)(id, SEL))orig_cc_planName)(self, _cmd) : nil;
}

static void
install_cc_hooks(void)
{
	if (atomic_load(&g_cc_hooks_done)) {
		return;
	}
	@try {
		Class ccCls = NSClassFromString(@"CCUICellularDataModuleViewController");
		if (!ccCls) {
			return;
		}
		BOOL ok1 = cellui_hook_method_own(
		    ccCls, NSSelectorFromString(@"viewDidLoad"), (IMP)hook_cc_viewDidLoad, &orig_cc_viewDidLoad);
		BOOL ok2 = cellui_hook_method_own(
		    ccCls, NSSelectorFromString(@"_toggleState"), (IMP)hook_cc_toggleState, &orig_cc_toggleState);
		BOOL ok3 = cellui_hook_method_own(
		    ccCls,
		    NSSelectorFromString(@"_applyStateWithCapable:enabled:airplaneMode:animated:"),
		    (IMP)hook_cc_applyState,
		    &orig_cc_applyState);
		(void)cellui_hook_method_own(
		    ccCls,
		    NSSelectorFromString(@"_currentCellularPlanName"),
		    (IMP)hook_cc_planName,
		    &orig_cc_planName);
		if (ok1 && ok2 && ok3 && !atomic_exchange(&g_cc_hooks_done, true)) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: hooked CCUICellularDataModuleViewController "
			       "(viewDidLoad=%d toggle=%d apply=%d plan=%d)",
			       orig_cc_viewDidLoad != NULL,
			       orig_cc_toggleState != NULL,
			       orig_cc_applyState != NULL,
			       orig_cc_planName != NULL);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
install_springboard_dynamic_hooks(void)
{
	install_telephony_hooks();
	install_cc_hooks();
}

static void
springboard_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (atomic_load(&g_cc_hooks_done)) {
		return;
	}
	if (pthread_main_np() != 0 && objc_lookUpClass("CCUICellularDataModuleViewController") != Nil) {
		install_springboard_dynamic_hooks();
		return;
	}
	if (!atomic_exchange(&g_sb_dyld_dispatch_pending, true)) {
		dispatch_async(dispatch_get_main_queue(), ^{
			atomic_store(&g_sb_dyld_dispatch_pending, false);
			install_springboard_dynamic_hooks();
		});
	}
}

static void
trigger_statusbar_republish(const char *reason)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return;
	}
	install_springboard_dynamic_hooks();
	publish_statusbar_state(&st, reason);
}

static void
start_springboard_hooks(void)
{
	install_springboard_dynamic_hooks();
	_dyld_register_func_for_add_image(springboard_dyld_add_image);

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	NSOperationQueue *mainQ = [NSOperationQueue mainQueue];
	(void)[nc addObserverForName:NSBundleDidLoadNotification
	                      object:nil
	                       queue:nil
	                  usingBlock:^(NSNotification *note) {
		                  (void)note;
		                  if (atomic_load(&g_cc_hooks_done)) {
			                  return;
		                  }
		                  if (pthread_main_np() != 0) {
			                  install_springboard_dynamic_hooks();
		                  } else {
			                  dispatch_async(dispatch_get_main_queue(), ^{
				                  install_springboard_dynamic_hooks();
			                  });
		                  }
	                  }];
	(void)[nc addObserverForName:@"UIApplicationDidFinishLaunchingNotification"
	                      object:nil
	                       queue:mainQ
	                  usingBlock:^(NSNotification *note) {
		                  (void)note;
		                  trigger_statusbar_republish("didFinishLaunching");
	                  }];
	(void)[nc addObserverForName:@"UIApplicationDidBecomeActiveNotification"
	                      object:nil
	                       queue:mainQ
	                  usingBlock:^(NSNotification *note) {
		                  (void)note;
		                  trigger_statusbar_republish("didBecomeActive");
		                  refresh_cc_cellular_controllers(NO);
	                  }];

	dispatch_queue_t q = dispatch_queue_create("com.oneios.cellui.poll", DISPATCH_QUEUE_SERIAL);
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
	if (!timer) {
		return;
	}
	static bool seq_valid = false;
	static uint32_t last_seq = 0;
	static unsigned int tick_sec = 0;
	dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC, 200 * NSEC_PER_MSEC);
	dispatch_source_set_event_handler(timer, ^{
		unsigned int cur_tick = tick_sec;
		if (tick_sec < UINT_MAX) {
			tick_sec++;
		}
		struct ob_cell_state st;
		if (!read_cell_state(&st)) {
			return;
		}
		bool pub_ok = atomic_load(&g_published_ok);
		if (!cellui_should_poll_publish(st.seq, last_seq, seq_valid, pub_ok, cur_tick)) {
			return;
		}
		bool seq_changed = !seq_valid || st.seq != last_seq;
		bool is_retry = cellui_is_retry_tick(cur_tick) || !pub_ok;
		last_seq = st.seq;
		seq_valid = true;
		struct ob_cell_state copy = st;
		const char *reason = is_retry ? "retry" : "poll";
		dispatch_async(dispatch_get_main_queue(), ^{
			install_springboard_dynamic_hooks();
			publish_statusbar_state(&copy, reason);
			if (seq_changed) {
				refresh_cc_cellular_controllers(YES);
			}
		});
	});
	dispatch_resume(timer);
}

/* ---- Preferences: Settings -> General -> About & Settings -> Cellular ---- */

static NSString *
cellui_specifier_id(id spec)
{
	@try {
		SEL idSel = NSSelectorFromString(@"identifier");
		if ([spec respondsToSelector:idSel]) {
			id v = ((id(*)(id, SEL))objc_msgSend)(spec, idSel);
			if ([v isKindOfClass:[NSString class]]) {
				return (NSString *)v;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static NSString *
cellui_specifier_name(id spec)
{
	@try {
		SEL nameSel = NSSelectorFromString(@"name");
		if ([spec respondsToSelector:nameSel]) {
			id v = ((id(*)(id, SEL))objc_msgSend)(spec, nameSel);
			if ([v isKindOfClass:[NSString class]]) {
				return (NSString *)v;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static BOOL
cellui_specifier_is_carrier(id spec)
{
	if (!spec) {
		return NO;
	}
	NSString *ident = cellui_specifier_id(spec);
	NSString *name = cellui_specifier_name(spec);
	return cellui_about_is_carrier_spec(
	           ident ? [ident UTF8String] : NULL, name ? [name UTF8String] : NULL)
	    ? YES
	    : NO;
}

static BOOL
cellui_specifier_is_modem(id spec)
{
	if (!spec) {
		return NO;
	}
	NSString *ident = cellui_specifier_id(spec);
	NSString *name = cellui_specifier_name(spec);
	return cellui_about_is_modem_spec(
	           ident ? [ident UTF8String] : NULL, name ? [name UTF8String] : NULL)
	    ? YES
	    : NO;
}

static BOOL
is_managed_cellui_specifier(id spec)
{
	if (!spec) {
		return NO;
	}
	NSString *ident = cellui_specifier_id(spec);
	if ([ident isEqualToString:@"ONEIOS_CELL_CARRIER"]) {
		return YES;
	}
	SEL propSel = NSSelectorFromString(@"propertyForKey:");
	if ([spec respondsToSelector:propSel]) {
		@try {
			id mark = ((id (*)(id, SEL, NSString *))objc_msgSend)(spec, propSel, @"oneiosCellManaged");
			if ([mark respondsToSelector:@selector(boolValue)] && [mark boolValue]) {
				return YES;
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	return NO;
}

static void
mark_managed_cellui_specifier(id spec)
{
	if (!spec) {
		return;
	}
	SEL setPropSel = NSSelectorFromString(@"setProperty:forKey:");
	if ([spec respondsToSelector:setPropSel]) {
		@try {
			((void (*)(id, SEL, id, NSString *))objc_msgSend)(
			    spec, setPropSel, @YES, @"oneiosCellManaged");
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static NSString *
carrier_value_from_state(const struct ob_cell_state *st)
{
	char buf[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, buf, sizeof(buf));
	if (buf[0] == '\0') {
		return @"No SIM";
	}
	return ns_string_or_empty(buf);
}

static NSString *
modem_value_from_state(const struct ob_cell_state *st)
{
	char buf[OB_CELL_BASEBAND_MAX + 8];
	cellui_modem_firmware_display(st, buf, sizeof(buf));
	return buf[0] ? ns_string_or_empty(buf) : @"—";
}

static id
make_cellui_specifier(
    NSString *title, NSString *identifier, id target, SEL setter, SEL getter, Class detailCls, long cellType)
{
	Class specCls = NSClassFromString(@"PSSpecifier");
	if (!specCls) {
		return nil;
	}
	SEL createSel = NSSelectorFromString(@"preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
	if (![specCls respondsToSelector:createSel]) {
		return nil;
	}
	typedef id (*SpecFn)(Class, SEL, NSString *, id, SEL, SEL, Class, long, Class);
	id spec = ((SpecFn)objc_msgSend)(specCls, createSel, title, target, setter, getter, detailCls, cellType, Nil);
	if (spec && identifier) {
		SEL setIdSel = NSSelectorFromString(@"setIdentifier:");
		if ([spec respondsToSelector:setIdSel]) {
			((void (*)(id, SEL, NSString *))objc_msgSend)(spec, setIdSel, identifier);
		}
	}
	return spec;
}

static void
specifier_set_enabled(id spec, BOOL enabled)
{
	if (!spec) {
		return;
	}
	SEL setPropSel = NSSelectorFromString(@"setProperty:forKey:");
	if ([spec respondsToSelector:setPropSel]) {
		@try {
			((void (*)(id, SEL, id, NSString *))objc_msgSend)(
			    spec, setPropSel, enabled ? @YES : @NO, @"enabled");
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static id
preferences_cell_value(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return @"";
	}
	struct ob_cell_manager_state mgr;
	BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;

	NSString *ident = cellui_specifier_id(spec);
	if (cellui_specifier_is_carrier(spec)) {
		return carrier_value_from_state(&st);
	}
	if (cellui_specifier_is_modem(spec)) {
		return modem_value_from_state(&st);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_OPTIONS"]) {
		char buf[64];
		cellui_mgr_options_summary(hasMgr ? &mgr : NULL, buf, sizeof(buf));
		return ns_string_or_empty(buf);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_APN_LINK"]) {
		char buf[OB_CELL_APN_MAX + 24u];
		cellui_mgr_apn_display(hasMgr ? &mgr : NULL, buf, sizeof(buf));
		return ns_string_or_empty(buf);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_IMS"]) {
		return ns_string_or_empty(cellui_ims_status_display(hasMgr ? &mgr : NULL));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_VOICE_DATA"]) {
		return (hasMgr && mgr.preferred_rat[0] != '\0')
		    ? ns_string_or_empty(mgr.preferred_rat)
		    : ns_string_or_empty(ob_cell_rat_name(st.rat));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SLOT_1"] || [ident isEqualToString:@"ONEIOS_CELL_SLOT_2"]) {
		size_t idx = [ident isEqualToString:@"ONEIOS_CELL_SLOT_2"] ? 1u : 0u;
		char buf[80];
		if (hasMgr) {
			cellui_sim_slot_value(&mgr.slots[idx], mgr.active_data_slot, buf, sizeof(buf));
			return ns_string_or_empty(buf);
		}
		return (idx == 0u) ? carrier_value_from_state(&st) : @"No SIM";
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_RAT"]) {
		return ns_string_or_empty(ob_cell_rat_name(st.rat));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SIGNAL"]) {
		char buf[48];
		struct ob_cell_rf_state rf;
		const struct ob_cell_rf_state *rfPtr = read_cell_rf_state(&rf) ? &rf : NULL;
		cellui_signal_display_with_rf(&st, rfPtr, buf, sizeof(buf));
		return ns_string_or_empty(buf);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SIM"]) {
		char buf[48];
		cellui_sim_display(&st, buf, sizeof(buf));
		return ns_string_or_empty(buf);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_DATA"]) {
		return ns_string_or_empty(cellui_data_link_display(&st));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_ROAMING"]) {
		if (hasMgr) {
			return mgr.data_roaming ? @"On" : @"Off";
		}
		return ns_string_or_empty(cellui_roaming_display(&st));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_ROOT"]) {
		char op[OB_CELL_OPERATOR_MAX + 16];
		cellui_carrier_display(&st, op, sizeof(op));
		if (cellui_is_registered(&st)) {
			return [NSString stringWithFormat:@"%s (%s)", op[0] ? op : "Cellular", ob_cell_rat_name(st.rat)];
		}
		return op[0] ? ns_string_or_empty(op) : @"Off";
	}
	return @"";
}

static Class ensure_cell_options_controller_class(void);
static Class ensure_cell_apn_controller_class(void);

static void
reload_cell_list_controller(id self)
{
	if (!self) {
		return;
	}
	Ivar iv = class_getInstanceVariable([self class], "_specifiers");
	if (iv) {
		object_setIvar(self, iv, nil);
	}
	SEL reloadSel = NSSelectorFromString(@"reloadSpecifiers");
	if ([self respondsToSelector:reloadSel]) {
		@try {
			((void (*)(id, SEL))objc_msgSend)(self, reloadSel);
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static id
preferences_get_roaming_enabled(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		return mgr.data_roaming ? @YES : @NO;
	}
	return @NO;
}

static void
preferences_set_roaming_enabled(id self, SEL _cmd, id value, id spec)
{
	(void)_cmd;
	(void)spec;
	BOOL enabled = [value respondsToSelector:@selector(boolValue)] ? [value boolValue] : NO;
	(void)write_cell_roaming_enabled(enabled ? true : false);
	reload_cell_list_controller(self);
}

static void
preferences_select_sim_slot(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	NSString *ident = cellui_specifier_id(spec);
	uint8_t slotId = [ident isEqualToString:@"ONEIOS_CELL_SLOT_2"] ? 2u : 1u;
	struct ob_cell_manager_state mgr;
	if (!read_cell_manager_state(&mgr)) {
		return;
	}
	size_t idx = (size_t)(slotId - 1u);
	if ((mgr.slots[idx].flags & OB_CELL_SLOT_FLAG_PRESENT) == 0u) {
		return;
	}
	if (mgr.active_data_slot != slotId) {
		(void)write_cell_data_slot(slotId);
	}
	reload_cell_list_controller(self);
}

static id
preferences_get_cellular_data_enabled(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return @NO;
	}
	return cellui_is_data_enabled(&st) ? @YES : @NO;
}

static void
preferences_set_cellular_data_enabled(id self, SEL _cmd, id value, id spec)
{
	(void)_cmd;
	(void)spec;
	BOOL enabled = [value respondsToSelector:@selector(boolValue)] ? [value boolValue] : NO;
	bool ok = write_cell_data_enabled(enabled ? true : false);
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: Preferences Cellular Data switch -> %d ok=%d",
	       enabled ? 1 : 0,
	       ok ? 1 : 0);
	SEL reloadSel = NSSelectorFromString(@"reloadSpecifierID:animated:");
	if ([self respondsToSelector:reloadSel]) {
		__weak id weakSelf = self;
		dispatch_after(
		    dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
			    id strongSelf = weakSelf;
			    if (strongSelf && [strongSelf respondsToSelector:reloadSel]) {
				    @try {
					    ((void (*)(id, SEL, NSString *, BOOL))objc_msgSend)(
					        strongSelf, reloadSel, @"ONEIOS_CELL_DATA", YES);
				    } @catch (NSException *ex) {
					    (void)ex;
				    }
			    }
		    });
	}
}

static void
ensure_cellui_target_methods(Class cls)
{
	if (!cls) {
		return;
	}
	SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
	if (!class_getInstanceMethod(cls, valSel)) {
		class_addMethod(cls, valSel, (IMP)preferences_cell_value, "@@:@");
	}
	SEL getDataSel = NSSelectorFromString(@"oneiosCellularDataEnabled:");
	if (!class_getInstanceMethod(cls, getDataSel)) {
		class_addMethod(cls, getDataSel, (IMP)preferences_get_cellular_data_enabled, "@@:@");
	}
	SEL setDataSel = NSSelectorFromString(@"setOneiosCellularDataEnabled:specifier:");
	if (!class_getInstanceMethod(cls, setDataSel)) {
		class_addMethod(cls, setDataSel, (IMP)preferences_set_cellular_data_enabled, "v@:@@");
	}
	SEL getRoamSel = NSSelectorFromString(@"oneiosRoamingEnabled:");
	if (!class_getInstanceMethod(cls, getRoamSel)) {
		class_addMethod(cls, getRoamSel, (IMP)preferences_get_roaming_enabled, "@@:@");
	}
	SEL setRoamSel = NSSelectorFromString(@"setOneiosRoamingEnabled:specifier:");
	if (!class_getInstanceMethod(cls, setRoamSel)) {
		class_addMethod(cls, setRoamSel, (IMP)preferences_set_roaming_enabled, "v@:@@");
	}
	SEL simTapSel = NSSelectorFromString(@"oneiosSelectSimSlot:");
	if (!class_getInstanceMethod(cls, simTapSel)) {
		class_addMethod(cls, simTapSel, (IMP)preferences_select_sim_slot, "v@:@");
	}
}

static void
specifier_set_button_action(id spec, SEL actionSel)
{
	if (!spec || !actionSel) {
		return;
	}
	SEL setActionSel = NSSelectorFromString(@"setButtonAction:");
	if ([spec respondsToSelector:setActionSel]) {
		((void (*)(id, SEL, SEL))objc_msgSend)(spec, setActionSel, actionSel);
	}
}

static void
specifier_set_prop(id spec, NSString *key, id val)
{
	if (!spec || !key || !val) {
		return;
	}
	SEL setPropSel = NSSelectorFromString(@"setProperty:forKey:");
	if ([spec respondsToSelector:setPropSel]) {
		@try {
			((void (*)(id, SEL, id, NSString *))objc_msgSend)(spec, setPropSel, val, key);
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
}

static void
append_group_specifier(NSMutableArray *list, NSString *name)
{
	Class specCls = NSClassFromString(@"PSSpecifier");
	SEL groupSel = NSSelectorFromString(@"groupSpecifierWithName:");
	if (specCls && [specCls respondsToSelector:groupSel]) {
		id grp = ((id(*)(Class, SEL, NSString *))objc_msgSend)(specCls, groupSel, name);
		if (grp) {
			[list addObject:grp];
		}
	}
}

static NSMutableArray *
build_cellular_page_specifiers(id target, const struct ob_cell_state *st)
{
	ensure_cellui_target_methods([target class]);
	SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
	SEL getDataSel = NSSelectorFromString(@"oneiosCellularDataEnabled:");
	SEL setDataSel = NSSelectorFromString(@"setOneiosCellularDataEnabled:specifier:");
	SEL simTapSel = NSSelectorFromString(@"oneiosSelectSimSlot:");

	struct ob_cell_manager_state mgr;
	BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;

	NSMutableArray *list = [NSMutableArray array];
	append_group_specifier(list, @"Cellular");

	/* cell = 6 is PSSwitchCell */
	id switchSp = make_cellui_specifier(
	    @"Cellular Data", @"ONEIOS_CELL_DATA_SWITCH", target, setDataSel, getDataSel, Nil, 6L);
	if (switchSp) {
		BOOL interactive = st && (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0 &&
		                   (st->flags & OB_CELL_FLAG_RADIO_ON) != 0;
		specifier_set_enabled(switchSp, interactive);
		[list addObject:switchSp];
	}

	/* cell = 2 is PSLinkCell -> pushes Cellular Data Options (Roaming / Voice & Data / VoLTE) */
	Class optCls = ensure_cell_options_controller_class();
	id optSp = make_cellui_specifier(
	    @"Cellular Data Options", @"ONEIOS_CELL_OPTIONS", target, NULL, valSel, optCls, optCls ? 2L : 4L);
	if (optSp) {
		[list addObject:optSp];
	}

	id linkSp = make_cellui_specifier(
	    @"Data Link", @"ONEIOS_CELL_DATA", target, NULL, valSel, Nil, 4L);
	if (linkSp) {
		[list addObject:linkSp];
	}

	/* Samsung SIM Manager Dual-SIM Section ("SIMs") */
	append_group_specifier(list, @"SIMs");
	for (size_t idx = 0; idx < OB_CELL_MAX_SLOTS; idx++) {
		uint8_t slotNum = (uint8_t)(idx + 1u);
		BOOL present = hasMgr ? ((mgr.slots[idx].flags & OB_CELL_SLOT_FLAG_PRESENT) != 0u) : (idx == 0u);
		if (idx == 1u && !present && (!hasMgr || mgr.slot_count < 2u)) {
			continue;
		}
		char titleBuf[48];
		cellui_sim_slot_title(hasMgr ? &mgr.slots[idx] : NULL, slotNum, titleBuf, sizeof(titleBuf));
		NSString *ident = (idx == 0u) ? @"ONEIOS_CELL_SLOT_1" : @"ONEIOS_CELL_SLOT_2";
		/* cell = 4 when single/active or cell = 13 tap-to-switch data SIM */
		BOOL switchable = present && hasMgr && mgr.slot_count >= 2u && mgr.active_data_slot != slotNum;
		id slotSp = make_cellui_specifier(
		    ns_string_or_empty(titleBuf), ident, target, NULL, valSel, Nil, switchable ? 13L : 4L);
		if (slotSp) {
			if (switchable) {
				specifier_set_button_action(slotSp, simTapSel);
			}
			[list addObject:slotSp];
		}
	}

	/* Editable APN Section ("Cellular Data Network") */
	append_group_specifier(list, @"Cellular Data Network");
	Class apnCls = ensure_cell_apn_controller_class();
	id apnSp = make_cellui_specifier(
	    @"Cellular Data Network", @"ONEIOS_CELL_APN_LINK", target, NULL, valSel, apnCls, apnCls ? 2L : 4L);
	if (apnSp) {
		[list addObject:apnSp];
	}

	char op[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, op, sizeof(op));
	NSString *sec2Header = (op[0] != '\0') ? ns_string_or_empty(op) : @"Modem & Diagnostics";
	append_group_specifier(list, sec2Header);

	struct {
		NSString *title;
		NSString *ident;
	} section2Rows[] = {
		{ @"Carrier",        @"ONEIOS_CELL_CARRIER" },
		{ @"VoLTE / IMS",    @"ONEIOS_CELL_IMS" },
		{ @"Network",        @"ONEIOS_CELL_RAT" },
		{ @"Signal",         @"ONEIOS_CELL_SIGNAL" },
		{ @"Modem Firmware", @"ONEIOS_CELL_MODEM_FW" },
	};
	for (size_t i = 0; i < sizeof(section2Rows) / sizeof(section2Rows[0]); i++) {
		id sp = make_cellui_specifier(
		    section2Rows[i].title, section2Rows[i].ident, target, NULL, valSel, Nil, 4L);
		if (sp) {
			[list addObject:sp];
		}
	}
	return list;
}

static NSArray *
build_and_cache_cellular_specifiers(id self)
{
	Ivar iv = class_getInstanceVariable([self class], "_specifiers");
	if (iv) {
		id cached = object_getIvar(self, iv);
		if ([cached isKindOfClass:[NSArray class]] && [(NSArray *)cached count] > 0) {
			return (NSArray *)cached;
		}
	}
	struct ob_cell_state st;
	ob_cell_state_init(&st);
	(void)read_cell_state(&st);
	NSMutableArray *list = build_cellular_page_specifiers(self, &st);
	if (iv) {
		object_setIvar(self, iv, list);
	}
	static atomic_bool logged = false;
	if (!atomic_exchange(&logged, true)) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: rendered Cellular page (%lu specifiers)",
		       (unsigned long)list.count);
	}
	return list;
}

static NSMutableString *g_apn_draft = nil;
static uint8_t g_apn_proto_draft = OB_CELL_PDP_IPV4V6;
static BOOL g_apn_draft_initialized = NO;

static void
sync_apn_draft_from_kernel(BOOL force)
{
	if (!g_apn_draft) {
		g_apn_draft = [NSMutableString string];
	}
	if (g_apn_draft_initialized && !force) {
		return;
	}
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		[g_apn_draft setString:ns_string_or_empty(mgr.active_apn)];
		g_apn_proto_draft = mgr.pdp_proto;
	} else {
		[g_apn_draft setString:@""];
		g_apn_proto_draft = OB_CELL_PDP_IPV4V6;
	}
	g_apn_draft_initialized = YES;
}

static id
apn_get_draft_value(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	sync_apn_draft_from_kernel(NO);
	return [g_apn_draft copy];
}

static void
apn_set_draft_value(id self, SEL _cmd, id value, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	sync_apn_draft_from_kernel(NO);
	NSString *str = [value isKindOfClass:[NSString class]] ? (NSString *)value : @"";
	char clean[OB_CELL_APN_MAX];
	(void)cellui_validate_apn_input(str.UTF8String, clean, sizeof(clean));
	[g_apn_draft setString:ns_string_or_empty(clean)];
}

static id
apn_proto_row_value(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	sync_apn_draft_from_kernel(NO);
	NSString *ident = cellui_specifier_id(spec);
	uint8_t rowProto = OB_CELL_PDP_IPV4V6;
	if ([ident isEqualToString:@"ONEIOS_PDP_IP"]) {
		rowProto = OB_CELL_PDP_IP;
	} else if ([ident isEqualToString:@"ONEIOS_PDP_IPV6"]) {
		rowProto = OB_CELL_PDP_IPV6;
	}
	return (g_apn_proto_draft == rowProto) ? @"Selected" : @"";
}

static void
apn_select_proto(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	sync_apn_draft_from_kernel(NO);
	NSString *ident = cellui_specifier_id(spec);
	if ([ident isEqualToString:@"ONEIOS_PDP_IP"]) {
		g_apn_proto_draft = OB_CELL_PDP_IP;
	} else if ([ident isEqualToString:@"ONEIOS_PDP_IPV6"]) {
		g_apn_proto_draft = OB_CELL_PDP_IPV6;
	} else {
		g_apn_proto_draft = OB_CELL_PDP_IPV4V6;
	}
	reload_cell_list_controller(self);
}

static void
apn_apply_action(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	(void)spec;
	sync_apn_draft_from_kernel(NO);
	/* Flush any in-progress UITextField first-responder edit before saving. */
	if ([self respondsToSelector:NSSelectorFromString(@"view")]) {
		@try {
			id v = ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"view"));
			if (v && [v respondsToSelector:NSSelectorFromString(@"endEditing:")]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(v, NSSelectorFromString(@"endEditing:"), YES);
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	const char *apn = g_apn_draft ? g_apn_draft.UTF8String : "";
	BOOL ok = write_cell_apn(apn, g_apn_proto_draft, apn[0] == '\0' ? true : false) ? YES : NO;
	os_log(OS_LOG_DEFAULT, "oneios-cellui: APN apply ok=%d pdp=%u", ok ? 1 : 0, (unsigned)g_apn_proto_draft);
	sync_apn_draft_from_kernel(YES);
	reload_cell_list_controller(self);
}

static void
apn_reset_action(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	(void)spec;
	BOOL ok = write_cell_apn("", OB_CELL_PDP_IPV4V6, true) ? YES : NO;
	os_log(OS_LOG_DEFAULT, "oneios-cellui: APN reset ok=%d", ok ? 1 : 0);
	sync_apn_draft_from_kernel(YES);
	reload_cell_list_controller(self);
}

static NSMutableArray *
build_options_page_specifiers(id target)
{
	ensure_cellui_target_methods([target class]);
	SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
	SEL getRoamSel = NSSelectorFromString(@"oneiosRoamingEnabled:");
	SEL setRoamSel = NSSelectorFromString(@"setOneiosRoamingEnabled:specifier:");

	NSMutableArray *list = [NSMutableArray array];
	append_group_specifier(list, @"Cellular Data Options");

	id roamSp = make_cellui_specifier(
	    @"Data Roaming", @"ONEIOS_CELL_ROAMING_SWITCH", target, setRoamSel, getRoamSel, Nil, 6L);
	if (roamSp) {
		[list addObject:roamSp];
	}
	id voiceDataSp = make_cellui_specifier(
	    @"Voice & Data", @"ONEIOS_CELL_VOICE_DATA", target, NULL, valSel, Nil, 4L);
	if (voiceDataSp) {
		[list addObject:voiceDataSp];
	}
	id imsSp = make_cellui_specifier(
	    @"VoLTE & IMS", @"ONEIOS_CELL_IMS", target, NULL, valSel, Nil, 4L);
	if (imsSp) {
		[list addObject:imsSp];
	}
	id linkSp = make_cellui_specifier(
	    @"Data Link", @"ONEIOS_CELL_DATA", target, NULL, valSel, Nil, 4L);
	if (linkSp) {
		[list addObject:linkSp];
	}
	return list;
}

static NSMutableArray *
build_apn_page_specifiers(id target)
{
	sync_apn_draft_from_kernel(NO);
	NSMutableArray *list = [NSMutableArray array];

	append_group_specifier(list, @"Cellular Data");
	/* cell = 8 is PSEditTextCell (PSTextFieldSpecifier) */
	SEL getApnSel = NSSelectorFromString(@"oneiosApnDraft:");
	SEL setApnSel = NSSelectorFromString(@"setOneiosApnDraft:specifier:");
	id apnField = make_cellui_specifier(
	    @"APN", @"ONEIOS_CELL_APN_FIELD", target, setApnSel, getApnSel, Nil, 8L);
	if (apnField) {
		specifier_set_prop(apnField, @"placeholder", @"Carrier APN (e.g. nrphone)");
		specifier_set_prop(apnField, @"noAutoCorrect", @YES);
		specifier_set_prop(apnField, @"autocapitalization", @"none");
		[list addObject:apnField];
	}

	append_group_specifier(list, @"PDP Protocol");
	SEL protoValSel = NSSelectorFromString(@"oneiosApnProtoValue:");
	SEL protoSel = NSSelectorFromString(@"oneiosSelectApnProto:");
	struct {
		NSString *title;
		NSString *ident;
	} protos[] = {
		{ @"IPv4",        @"ONEIOS_PDP_IP" },
		{ @"IPv6",        @"ONEIOS_PDP_IPV6" },
		{ @"IPv4 / IPv6", @"ONEIOS_PDP_IPV4V6" },
	};
	for (size_t i = 0; i < sizeof(protos) / sizeof(protos[0]); i++) {
		id sp = make_cellui_specifier(
		    protos[i].title, protos[i].ident, target, NULL, protoValSel, Nil, 13L);
		if (sp) {
			specifier_set_button_action(sp, protoSel);
			[list addObject:sp];
		}
	}

	append_group_specifier(list, @"");
	id applySp = make_cellui_specifier(
	    @"Apply APN", @"ONEIOS_CELL_APN_APPLY", target, NULL, NULL, Nil, 13L);
	if (applySp) {
		specifier_set_button_action(applySp, NSSelectorFromString(@"oneiosApplyApn:"));
		[list addObject:applySp];
	}
	id resetSp = make_cellui_specifier(
	    @"Reset Settings", @"ONEIOS_CELL_APN_RESET", target, NULL, NULL, Nil, 13L);
	if (resetSp) {
		specifier_set_button_action(resetSp, NSSelectorFromString(@"oneiosResetApn:"));
		[list addObject:resetSp];
	}
	return list;
}

static Class
ensure_cell_options_controller_class(void)
{
	static Class cls = Nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		Class base = NSClassFromString(@"PSListController");
		if (!base) {
			return;
		}
		Class c = objc_allocateClassPair(base, "OneiOSCellOptionsController", 0);
		if (!c) {
			cls = NSClassFromString(@"OneiOSCellOptionsController");
			return;
		}
		ensure_cellui_target_methods(c);
		IMP specImp = imp_implementationWithBlock(^id(id self) {
			Ivar iv = class_getInstanceVariable([self class], "_specifiers");
			if (iv) {
				id cached = object_getIvar(self, iv);
				if ([cached isKindOfClass:[NSArray class]] && [(NSArray *)cached count] > 0) {
					return (NSArray *)cached;
				}
			}
			NSMutableArray *list = build_options_page_specifiers(self);
			if (iv) {
				object_setIvar(self, iv, list);
			}
			return list;
		});
		class_addMethod(c, NSSelectorFromString(@"specifiers"), specImp, "@@:");
		objc_registerClassPair(c);
		cls = c;
	});
	return cls;
}

static Class
ensure_cell_apn_controller_class(void)
{
	static Class cls = Nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		Class base = NSClassFromString(@"PSListController");
		if (!base) {
			return;
		}
		Class c = objc_allocateClassPair(base, "OneiOSCellApnController", 0);
		if (!c) {
			cls = NSClassFromString(@"OneiOSCellApnController");
			return;
		}
		class_addMethod(c, NSSelectorFromString(@"oneiosApnDraft:"), (IMP)apn_get_draft_value, "@@:@");
		class_addMethod(c, NSSelectorFromString(@"setOneiosApnDraft:specifier:"), (IMP)apn_set_draft_value, "v@:@@");
		class_addMethod(c, NSSelectorFromString(@"oneiosApnProtoValue:"), (IMP)apn_proto_row_value, "@@:@");
		class_addMethod(c, NSSelectorFromString(@"oneiosSelectApnProto:"), (IMP)apn_select_proto, "v@:@");
		class_addMethod(c, NSSelectorFromString(@"oneiosApplyApn:"), (IMP)apn_apply_action, "v@:@");
		class_addMethod(c, NSSelectorFromString(@"oneiosResetApn:"), (IMP)apn_reset_action, "v@:@");
		IMP specImp = imp_implementationWithBlock(^id(id self) {
			Ivar iv = class_getInstanceVariable([self class], "_specifiers");
			if (iv) {
				id cached = object_getIvar(self, iv);
				if ([cached isKindOfClass:[NSArray class]] && [(NSArray *)cached count] > 0) {
					return (NSArray *)cached;
				}
			}
			NSMutableArray *list = build_apn_page_specifiers(self);
			if (iv) {
				object_setIvar(self, iv, list);
			}
			return list;
		});
		class_addMethod(c, NSSelectorFromString(@"specifiers"), specImp, "@@:");
		objc_registerClassPair(c);
		cls = c;
	});
	return cls;
}

static Class
ensure_cell_detail_controller_class(void)
{
	static Class detailCls = Nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		Class base = NSClassFromString(@"PSListController");
		if (!base) {
			return;
		}
		Class c = objc_allocateClassPair(base, "OneiOSCellDetailController", 0);
		if (!c) {
			detailCls = NSClassFromString(@"OneiOSCellDetailController");
			return;
		}
		ensure_cellui_target_methods(c);
		IMP specImp = imp_implementationWithBlock(^id(id self) {
			return build_and_cache_cellular_specifiers(self);
		});
		class_addMethod(c, NSSelectorFromString(@"specifiers"), specImp, "@@:");
		IMP viewWillAppearImp = imp_implementationWithBlock(^void(id self, BOOL animated) {
			struct objc_super sup = { self, base };
			((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(
			    &sup, NSSelectorFromString(@"viewWillAppear:"), animated);
			reload_cell_list_controller(self);
		});
		class_addMethod(c, NSSelectorFromString(@"viewWillAppear:"), viewWillAppearImp, "v@:B");
		objc_registerClassPair(c);
		detailCls = c;
	});
	return detailCls;
}

static NSArray *
inject_about_specifiers(id target, NSArray *specs, BOOL syncIvar)
{
	if (![specs isKindOfClass:[NSArray class]]) {
		return specs;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return specs;
	}

	BOOL isMutable = [specs isKindOfClass:[NSMutableArray class]];
	struct cellui_about_plan plan;
	cellui_about_plan_init(&plan, (size_t)specs.count);

	for (NSUInteger i = 0; i < specs.count; i++) {
		id sp = specs[i];
		NSString *ident = cellui_specifier_id(sp);
		NSString *name = cellui_specifier_name(sp);
		cellui_about_plan_step(
		    &plan,
		    (size_t)i,
		    ident ? [ident UTF8String] : NULL,
		    name ? [name UTF8String] : NULL);
	}

	BOOL wantCarrier = ((st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0 || (st.flags & OB_CELL_FLAG_RADIO_ON) != 0);
	char fw[OB_CELL_BASEBAND_MAX + 8];
	cellui_modem_firmware_display(&st, fw, sizeof(fw));
	BOOL wantModem = (fw[0] != '\0');

	BOOL existingCarrierManaged = (plan.has_carrier && plan.carrier_index < (size_t)specs.count)
	    ? is_managed_cellui_specifier(specs[(NSUInteger)plan.carrier_index])
	    : NO;
	int carrierAction = cellui_about_carrier_action(
	    &plan, wantCarrier ? true : false, existingCarrierManaged ? true : false, (size_t)specs.count);
	BOOL needModem = (!plan.has_modem && wantModem);
	if (carrierAction == CELLUI_CARRIER_ACTION_NONE && !needModem) {
		return specs;
	}

	if (carrierAction == CELLUI_CARRIER_ACTION_OVERRIDE_VALUE &&
	    plan.carrier_index < (size_t)specs.count) {
		id existingSp = specs[(NSUInteger)plan.carrier_index];
		SEL propSel = NSSelectorFromString(@"propertyForKey:");
		SEL setPropSel = NSSelectorFromString(@"setProperty:forKey:");
		if (existingSp &&
		    [existingSp respondsToSelector:propSel] &&
		    [existingSp respondsToSelector:setPropSel]) {
			@try {
				id curVal = ((id (*)(id, SEL, NSString *))objc_msgSend)(
				    existingSp, propSel, @"value");
				if ([curVal isKindOfClass:[NSString class]] &&
				    cellui_should_override_carrier_text([(NSString *)curVal UTF8String])) {
					NSString *carrierVal = carrier_value_from_state(&st);
					((void (*)(id, SEL, id, NSString *))objc_msgSend)(
					    existingSp, setPropSel, carrierVal, @"value");
					mark_managed_cellui_specifier(existingSp);
					static atomic_bool loggedOverride = false;
					if (!atomic_exchange(&loggedOverride, true)) {
						os_log(OS_LOG_DEFAULT,
						       "oneios-cellui: About overrode Carrier value in place (target=%{public}s)",
						       class_getName([target class]));
					}
				}
			} @catch (NSException *ex) {
				(void)ex;
			}
		}
	}

	BOOL needArrayInsert = (carrierAction == CELLUI_CARRIER_ACTION_INSERT) || needModem;
	if (!needArrayInsert) {
		return specs;
	}

	ensure_cellui_target_methods([target class]);
	SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
	NSMutableArray *arr = isMutable ? (NSMutableArray *)specs : [specs mutableCopy];
	NSUInteger insertAt = (NSUInteger)plan.insert_index;
	if (insertAt > arr.count) {
		insertAt = arr.count;
	}
	BOOL modified = NO;

	if (carrierAction == CELLUI_CARRIER_ACTION_INSERT) {
		id carrierSp = make_cellui_specifier(
		    @"Carrier", @"ONEIOS_CELL_CARRIER", target, NULL, valSel, Nil, 4L);
		if (carrierSp) {
			mark_managed_cellui_specifier(carrierSp);
			[arr insertObject:carrierSp atIndex:insertAt];
			insertAt++;
			modified = YES;
		}
	}
	if (needModem) {
		id modemSp = make_cellui_specifier(
		    @"Modem Firmware", @"ONEIOS_CELL_MODEM_FW", target, NULL, valSel, Nil, 4L);
		if (modemSp) {
			[arr insertObject:modemSp atIndex:insertAt];
			insertAt++;
			modified = YES;
		}
	}
	if (modified) {
		static atomic_bool logged = false;
		if (!atomic_exchange(&logged, true)) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: About populated Carrier/Modem Firmware (target=%{public}s)",
			       class_getName([target class]));
		}
		if (!isMutable && syncIvar) {
			Ivar iv = class_getInstanceVariable([target class], "_specifiers");
			if (iv) {
				object_setIvar(target, iv, arr);
			}
		}
		return isMutable ? specs : arr;
	}
	return specs;
}

static IMP orig_listController_specifiers = NULL;
static IMP orig_cellularController_specifiers = NULL;
static IMP orig_dataOptionsController_specifiers = NULL;
static IMP orig_aboutController_specifiers = NULL;
static IMP orig_aboutDataSource_specifiers = NULL;
static IMP orig_specifier_performGetter = NULL;
static IMP orig_aboutDataSource_valueForSpecifier = NULL;
static IMP orig_aboutDataSource_carrierVersion = NULL;
static atomic_uint g_prefs_hooks_mask = 0;
static pthread_mutex_t g_prefs_hooks_mutex;
static dispatch_once_t g_prefs_hooks_mutex_once;

static void
ensure_prefs_hooks_mutex_init(void)
{
	dispatch_once(&g_prefs_hooks_mutex_once, ^{
		pthread_mutexattr_t attr;
		pthread_mutexattr_init(&attr);
		pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
		pthread_mutex_init(&g_prefs_hooks_mutex, &attr);
		pthread_mutexattr_destroy(&attr);
	});
}

enum {
	PREF_HOOK_LIST              = 1u << 0,
	PREF_HOOK_CELLULAR          = 1u << 1,
	PREF_HOOK_ABOUT_DS          = 1u << 2,
	PREF_HOOK_ABOUT_CTRL        = 1u << 3,
	PREF_HOOK_SPEC_GETTER       = 1u << 4,
	PREF_HOOK_ABOUT_VAL         = 1u << 5,
	PREF_HOOK_ABOUT_CARRIER_VER = 1u << 6,
	PREF_HOOK_SIM_CACHE         = 1u << 7,
	PREF_HOOK_PLAN_ITEM         = 1u << 8,
	PREF_HOOK_PLAN_MGR          = 1u << 9,
	PREF_HOOK_CARRIER_SPACE     = 1u << 10,
	PREF_HOOK_DATA_CACHE        = 1u << 11,
	PREF_HOOK_REG_CACHE         = 1u << 12,
	PREF_HOOK_CT_PLAN_MGR       = 1u << 13,
	PREF_HOOK_CT_CLIENT         = 1u << 14,
	PREF_HOOK_DATA_OPTIONS      = 1u << 15,
	PREF_HOOK_NOTIF_CENTER      = 1u << 16,
	PREF_HOOK_CB_CACHE          = 1u << 17,
	PREF_HOOK_PHONEBOOK         = 1u << 18,
};

static IMP orig_notifCenter_postNameObjUserInfo = NULL;
static id ct_synthetic_carrier_bundle_value(NSString *keyStr, id orig, NSError *__autoreleasing *err);
static id build_ftm_phone_number_info(void);

static void
hook_notifCenter_postNameObjUserInfo(id self, SEL _cmd, NSString *name, id obj, id userInfo)
{
	if (name && [name isKindOfClass:[NSString class]] &&
	    [name isEqualToString:@"PSWirelessDataUsageCacheRefreshedNotification"]) {
		static atomic_uint_fast64_t g_last_usage_notif_ns = 0;
		uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
		uint64_t prev_ns = atomic_load(&g_last_usage_notif_ns);
		if (cellui_usage_refresh_should_suppress(now_ns, prev_ns, 1500000000ULL)) {
			return;
		}
		atomic_store(&g_last_usage_notif_ns, now_ns);
	}
	if (orig_notifCenter_postNameObjUserInfo) {
		((void (*)(id, SEL, NSString *, id, id))orig_notifCenter_postNameObjUserInfo)(
		    self, _cmd, name, obj, userInfo);
	}
}

static id
cellui_override_carrier_value_if_needed(
    id origVal, BOOL requireCarrierSpec, id spec, unsigned int logBit, const char *hookName)
{
	if (origVal != nil) {
		if (![origVal isKindOfClass:[NSString class]]) {
			return origVal;
		}
		if (!cellui_should_override_carrier_text([(NSString *)origVal UTF8String])) {
			return origVal;
		}
	}
	if (requireCarrierSpec && !cellui_specifier_is_carrier(spec)) {
		return origVal;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st) || (st.flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return origVal;
	}
	NSString *val = carrier_value_from_state(&st);
	static atomic_uint logged_mask = 0;
	if ((atomic_fetch_or(&logged_mask, logBit) & logBit) == 0u) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: %{public}s overrode Carrier -> %{public}s",
		       hookName ? hookName : "Preferences",
		       val ? [val UTF8String] : "");
	}
	return val;
}

static id
hook_specifier_performGetter(id self, SEL _cmd)
{
	static __thread bool in_hook = false;
	if (!self || in_hook || cellui_effective_proc_kind() != CELLUI_PROCESS_PREFERENCES) {
		return orig_specifier_performGetter
		    ? ((id (*)(id, SEL))orig_specifier_performGetter)(self, _cmd)
		    : nil;
	}
	id origVal = nil;
	id result = nil;
	in_hook = true;
	@try {
		origVal = orig_specifier_performGetter
		    ? ((id (*)(id, SEL))orig_specifier_performGetter)(self, _cmd)
		    : nil;
		result = origVal;
		result = cellui_override_carrier_value_if_needed(
		    origVal, YES, self, PREF_HOOK_SPEC_GETTER, "PSSpecifier -performGetter");
	} @catch (NSException *ex) {
		(void)ex;
		result = origVal;
	} @finally {
		in_hook = false;
	}
	return result;
}

static id
hook_aboutDataSource_valueForSpecifier(id self, SEL _cmd, id spec)
{
	static __thread bool in_hook = false;
	if (!self || !spec || in_hook || cellui_effective_proc_kind() != CELLUI_PROCESS_PREFERENCES) {
		return orig_aboutDataSource_valueForSpecifier
		    ? ((id (*)(id, SEL, id))orig_aboutDataSource_valueForSpecifier)(self, _cmd, spec)
		    : nil;
	}
	id origVal = nil;
	id result = nil;
	in_hook = true;
	@try {
		origVal = orig_aboutDataSource_valueForSpecifier
		    ? ((id (*)(id, SEL, id))orig_aboutDataSource_valueForSpecifier)(self, _cmd, spec)
		    : nil;
		result = origVal;
		result = cellui_override_carrier_value_if_needed(
		    origVal, YES, spec, PREF_HOOK_ABOUT_VAL, "PSGAboutDataSource -valueForSpecifier:");
	} @catch (NSException *ex) {
		(void)ex;
		result = origVal;
	} @finally {
		in_hook = false;
	}
	return result;
}

static id
hook_aboutDataSource_carrierVersion(id self, SEL _cmd, id spec)
{
	static __thread bool in_hook = false;
	if (!self || in_hook || cellui_effective_proc_kind() != CELLUI_PROCESS_PREFERENCES) {
		return orig_aboutDataSource_carrierVersion
		    ? ((id (*)(id, SEL, id))orig_aboutDataSource_carrierVersion)(self, _cmd, spec)
		    : nil;
	}
	id origVal = nil;
	id result = nil;
	in_hook = true;
	@try {
		origVal = orig_aboutDataSource_carrierVersion
		    ? ((id (*)(id, SEL, id))orig_aboutDataSource_carrierVersion)(self, _cmd, spec)
		    : nil;
		result = origVal;
		result = cellui_override_carrier_value_if_needed(
		    origVal, NO, spec, PREF_HOOK_ABOUT_CARRIER_VER, "PSGAboutDataSource -_carrierVersion:");
	} @catch (NSException *ex) {
		(void)ex;
		result = origVal;
	} @finally {
		in_hook = false;
	}
	return result;
}

static BOOL
cellui_hook_id_getter_method(
    Class cls, SEL sel, unsigned int expectedArgs, IMP hookImp, IMP *origOut, unsigned int maskBit, const char *logName)
{
	if (!cls || !sel) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m || method_getNumberOfArguments(m) != expectedArgs) {
		return NO;
	}
	char retType[16] = { 0 };
	method_getReturnType(m, retType, sizeof(retType));
	if (retType[0] != '@') {
		return NO;
	}
	if (!cellui_hook_method_own(cls, sel, hookImp, origOut)) {
		return NO;
	}
	if ((atomic_fetch_or(&g_prefs_hooks_mask, maskBit) & maskBit) == 0u) {
		os_log(OS_LOG_DEFAULT, "oneios-cellui: hooked %{public}s", logName);
	}
	return YES;
}

/* ---- Preferences: Native Settings -> Cellular (SettingsCellular / SettingsCellularUI) ---- */

static char kOneiosSyntheticPlanKey;
static char kOneiosSyntheticBackingPlanKey;

static uint8_t
synthetic_plan_slot_for_item(id item)
{
	if (!item) {
		return 0u;
	}
	id tag = objc_getAssociatedObject(item, &kOneiosSyntheticPlanKey);
	if ([tag respondsToSelector:@selector(unsignedIntValue)]) {
		uint8_t s = (uint8_t)[tag unsignedIntValue];
		if (s == 1u || s == 2u) {
			return s;
		}
	}
	return 0u;
}

static id
build_synthetic_user_label(uint8_t slotNum, NSString *uuidStr)
{
	NSString *slotLabel = ns_string_or_empty(cellui_sub_slot_label(slotNum));
	Class lblCls = NSClassFromString(@"CTUserLabel");
	if (!lblCls) {
		return slotLabel;
	}
	id ul = nil;
	@try {
		SEL initKeySel = NSSelectorFromString(@"initWithKey:label:labelId:");
		SEL initLblSel = NSSelectorFromString(@"initWithLabel:");
		if ([lblCls instancesRespondToSelector:initKeySel]) {
			ul = ((id(*)(id, SEL, NSString *, NSString *, NSString *))objc_msgSend)(
			    [lblCls alloc], initKeySel, slotLabel, slotLabel, uuidStr);
		} else if ([lblCls instancesRespondToSelector:initLblSel]) {
			ul = ((id(*)(id, SEL, NSString *))objc_msgSend)([lblCls alloc], initLblSel, slotLabel);
		} else {
			ul = [[lblCls alloc] init];
		}
		if (ul) {
			cellui_safe_set_obj_field(ul, "setLabel:", "label", "_label", slotLabel);
			cellui_safe_set_obj_field(ul, "setKey:", "key", "_key", slotLabel);
			cellui_safe_set_obj_field(ul, "setLabelId:", "labelId", "_labelId", uuidStr);
		}
	} @catch (NSException *ex) {
		(void)ex;
		ul = nil;
	}
	return ul ? ul : slotLabel;
}

static id g_synthetic_plan_items[OB_CELL_MAX_SLOTS] = { nil, nil };
static id g_synthetic_plans[OB_CELL_MAX_SLOTS] = { nil, nil };
static pthread_mutex_t g_synthetic_plan_lock = PTHREAD_MUTEX_INITIALIZER;

static NSArray *
build_synthetic_plan_items(NSInteger *selectedIdxOut, NSInteger *dataIdxOut)
{
	if (selectedIdxOut) {
		*selectedIdxOut = -1;
	}
	if (dataIdxOut) {
		*dataIdxOut = -1;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st) || (st.flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return @[];
	}
	Class itemCls = NSClassFromString(@"CTCellularPlanItem");
	if (!itemCls) {
		return @[];
	}
	Class planCls = NSClassFromString(@"CTCellularPlan");
	struct ob_cell_manager_state mgr;
	if (!read_cell_manager_state(&mgr)) {
		cellui_manager_fallback_from_state(&st, &mgr);
	}

	pthread_mutex_lock(&g_synthetic_plan_lock);
	NSMutableArray *items = [NSMutableArray array];
	for (uint8_t idx = 0u; idx < OB_CELL_MAX_SLOTS; idx++) {
		BOOL present = (mgr.slots[idx].flags & OB_CELL_SLOT_FLAG_PRESENT) != 0u ||
		               (idx == 0u && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0u);
		if (!present) {
			continue;
		}
		uint8_t slotNum = (uint8_t)(idx + 1u);
		NSString *uuidStr = (slotNum == 2u)
		    ? @"00000000-0000-4000-8000-000000000002"
		    : @"00000000-0000-4000-8000-000000000001";
		NSString *slotLabel = ns_string_or_empty(cellui_sub_slot_label(slotNum));
		const char *opRaw = mgr.slots[idx].operator_name[0] != '\0'
		    ? mgr.slots[idx].operator_name
		    : st.operator_name;
		NSString *carrier = (opRaw && opRaw[0] != '\0') ? ns_string_or_empty(opRaw) : ftm_operator_name();
		BOOL isEsim = ((mgr.slots[idx].flags & OB_CELL_SLOT_FLAG_ESIM) != 0u) ||
		              (slotNum == st.active_slot && (st.flags & OB_CELL_FLAG_ESIM) != 0u);
		BOOL isData = (slotNum == mgr.active_data_slot);
		BOOL isSelected = isData || (slotNum == st.active_slot) || (items.count == 0u);

		id item = g_synthetic_plan_items[idx];
		if (!item) {
			@try {
				item = [[itemCls alloc] init];
			} @catch (NSException *ex) {
				(void)ex;
				item = nil;
			}
			if (!item) {
				static atomic_bool loggedNil = false;
				if (!atomic_exchange(&loggedNil, true)) {
					os_log_error(OS_LOG_DEFAULT,
					             "oneios-cellui: [[CTCellularPlanItem alloc] init] returned nil");
				}
				continue;
			}
			objc_setAssociatedObject(
			    item, &kOneiosSyntheticPlanKey, @(slotNum), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
			g_synthetic_plan_items[idx] = item;
		}

		id backingPlan = g_synthetic_plans[idx];
		if (!backingPlan && planCls) {
			@try {
				backingPlan = [[planCls alloc] init];
			} @catch (NSException *ex) {
				(void)ex;
				backingPlan = nil;
			}
			if (backingPlan) {
				g_synthetic_plans[idx] = backingPlan;
			}
		}
		NSString *slotPhone = (isSelected || isData || idx == 0u) ? cellui_local_msisdn_string(YES) : nil;
		if (backingPlan) {
			cellui_safe_set_obj_field(backingPlan, "setCarrierName:", "carrierName", "_carrierName", carrier);
			cellui_safe_set_obj_field(backingPlan, "setIccid:", "iccid", "_iccid", nil);
			cellui_safe_set_obj_field(backingPlan, "setPhoneNumber:", "phoneNumber", "_phoneNumber", slotPhone);
			cellui_safe_set_bool_field(
			    backingPlan, "setIsHomePlan:", "isHomePlan", "_isHomePlan", st.reg_state != OB_CELL_REG_ROAMING);
			cellui_safe_set_bool_field(backingPlan, "setIsSelected:", "isSelected", "_isSelected", isSelected);
			cellui_safe_set_bool_field(backingPlan, "setSelected:", "selected", "_selected", isSelected);
			cellui_safe_set_bool_field(backingPlan, "setIsSelectable:", "isSelectable", "_isSelectable", YES);
			objc_setAssociatedObject(
			    item, &kOneiosSyntheticBackingPlanKey, backingPlan, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		}

		id userLabelVal = cellui_prop_has_type(itemCls, "userLabel", "NSString")
		    ? (id)slotLabel
		    : build_synthetic_user_label(slotNum, uuidStr);
		id labelVal = cellui_prop_has_type(itemCls, "label", "CTUserLabel")
		    ? build_synthetic_user_label(slotNum, uuidStr)
		    : (id)slotLabel;
		id uuidVal = cellui_prop_has_type(itemCls, "uuid", "NSUUID")
		    ? (id)[[NSUUID alloc] initWithUUIDString:uuidStr]
		    : (id)uuidStr;

		cellui_safe_set_obj_field(item, "setCarrierName:", "carrierName", "_carrierName", carrier);
		cellui_safe_set_obj_field(item, "setUserLabel:", "userLabel", "_userLabel", userLabelVal);
		cellui_safe_set_obj_field(item, "setLabel:", "label", "_label", labelVal);
		cellui_safe_set_obj_field(item, "setUuid:", "uuid", "_uuid", uuidVal);
		cellui_safe_set_obj_field(item, "setIccid:", "iccid", "_iccid", nil);
		cellui_safe_set_obj_field(item, "setPhoneNumber:", "phoneNumber", "_phoneNumber", slotPhone);
		if (backingPlan) {
			cellui_safe_set_obj_field(item, "setPlan:", "plan", "_plan", backingPlan);
		}
		cellui_safe_set_bool_field(item, "setIsSelected:", "isSelected", "_isSelected", isSelected);
		cellui_safe_set_bool_field(item, "setSelected:", "selected", "_selected", isSelected);
		cellui_safe_set_bool_field(
		    item, "setIsSelectedOverride:", "isSelectedOverride", "_isSelectedOverride", isSelected);
		cellui_safe_set_bool_field(item, "setIsDefaultVoice:", "isDefaultVoice", "_isDefaultVoice", isSelected);
		cellui_safe_set_bool_field(item, "setIsSimStateValid:", "isSimStateValid", "_isSimStateValid", YES);
		cellui_safe_set_bool_field(
		    item, "setIsBackedByCellularPlan:", "isBackedByCellularPlan", "_isBackedByCellularPlan", YES);
		cellui_safe_set_bool_field(item, "setIsActiveDataPlan:", "isActiveDataPlan", "_isActiveDataPlan", isData);
		cellui_safe_set_bool_field(item, "setIsInstalling:", "isInstalling", "_isInstalling", NO);
		cellui_safe_set_bool_field(item, "setShouldDisplay:", "shouldDisplay", "_shouldDisplay", YES);
		cellui_safe_set_bool_field(item, "setIsSelectable:", "isSelectable", "_isSelectable", YES);
		cellui_safe_set_bool_field(item, "setIsTransferred:", "isTransferred", "_isTransferred", NO);
		cellui_safe_set_bool_field(item, "setIsLocalTransfer:", "isLocalTransfer", "_isLocalTransfer", NO);
		cellui_safe_set_bool_field(item,
		                           "setIsCheckingCellularConnectivity:",
		                           "isCheckingCellularConnectivity",
		                           "_isCheckingCellularConnectivity",
		                           NO);
		cellui_safe_set_int_field(item, "setType:", "type", "_type", isEsim ? 2L : 0L);

		if (isSelected && selectedIdxOut && *selectedIdxOut < 0) {
			*selectedIdxOut = (NSInteger)items.count;
		}
		if (isData && dataIdxOut && *dataIdxOut < 0) {
			*dataIdxOut = (NSInteger)items.count;
		}
		[items addObject:item];
	}
	if (items.count > 0) {
		if (selectedIdxOut && *selectedIdxOut < 0) {
			*selectedIdxOut = 0;
		}
		if (dataIdxOut && *dataIdxOut < 0) {
			*dataIdxOut = 0;
		}
	}
	pthread_mutex_unlock(&g_synthetic_plan_lock);
	return items;
}

/* CTCellularPlanItem tagged synthetic instance hooks */
static IMP orig_planItem_carrierName = NULL;
static IMP orig_planItem_userLabel = NULL;
static IMP orig_planItem_label = NULL;
static IMP orig_planItem_uuid = NULL;
static IMP orig_planItem_iccid = NULL;
static IMP orig_planItem_phoneNumber = NULL;
static IMP orig_planItem_plan = NULL;
static IMP orig_planItem_isSelected = NULL;
static IMP orig_planItem_isSimStateValid = NULL;
static IMP orig_planItem_isBackedByCellularPlan = NULL;
static IMP orig_planItem_isActiveDataPlan = NULL;
static IMP orig_planItem_isInstalling = NULL;
static IMP orig_planItem_shouldDisplay = NULL;
static IMP orig_planItem_isSelectable = NULL;
static IMP orig_planItem_isTransferred = NULL;
static IMP orig_planItem_isLocalTransfer = NULL;
static IMP orig_planItem_isCheckingCellularConnectivity = NULL;
static IMP orig_planItem_type = NULL;

static id
hook_planItem_carrierName(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		struct ob_cell_manager_state mgr;
		if (read_cell_manager_state(&mgr) && mgr.slots[slotNum - 1u].operator_name[0] != '\0') {
			return ns_string_or_empty(mgr.slots[slotNum - 1u].operator_name);
		}
		return ftm_operator_name();
	}
	return orig_planItem_carrierName ? ((id(*)(id, SEL))orig_planItem_carrierName)(self, _cmd) : nil;
}

static id
hook_planItem_userLabel(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		NSString *uuidStr = (slotNum == 2u)
		    ? @"00000000-0000-4000-8000-000000000002"
		    : @"00000000-0000-4000-8000-000000000001";
		if (cellui_prop_has_type([self class], "userLabel", "NSString")) {
			return ns_string_or_empty(cellui_sub_slot_label(slotNum));
		}
		return build_synthetic_user_label(slotNum, uuidStr);
	}
	return orig_planItem_userLabel ? ((id(*)(id, SEL))orig_planItem_userLabel)(self, _cmd) : nil;
}

static id
hook_planItem_label(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		if (cellui_prop_has_type([self class], "label", "CTUserLabel")) {
			NSString *uuidStr = (slotNum == 2u)
			    ? @"00000000-0000-4000-8000-000000000002"
			    : @"00000000-0000-4000-8000-000000000001";
			return build_synthetic_user_label(slotNum, uuidStr);
		}
		return ns_string_or_empty(cellui_sub_slot_label(slotNum));
	}
	return orig_planItem_label ? ((id(*)(id, SEL))orig_planItem_label)(self, _cmd) : nil;
}

static id
hook_planItem_uuid(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		NSString *uuidStr = (slotNum == 2u)
		    ? @"00000000-0000-4000-8000-000000000002"
		    : @"00000000-0000-4000-8000-000000000001";
		if (cellui_prop_has_type([self class], "uuid", "NSUUID")) {
			return [[NSUUID alloc] initWithUUIDString:uuidStr];
		}
		return uuidStr;
	}
	return orig_planItem_uuid ? ((id(*)(id, SEL))orig_planItem_uuid)(self, _cmd) : nil;
}

static id
hook_planItem_iccid(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return nil;
	}
	return orig_planItem_iccid ? ((id(*)(id, SEL))orig_planItem_iccid)(self, _cmd) : nil;
}

static id
hook_planItem_phoneNumber(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		struct ob_cell_manager_state mgr;
		uint8_t activeSlot = read_cell_manager_state(&mgr) ? mgr.active_voice_slot : 1u;
		if (slotNum == activeSlot || slotNum == 1u) {
			NSString *num = cellui_local_msisdn_string(YES);
			if (num) {
				return num;
			}
		}
		return nil;
	}
	return orig_planItem_phoneNumber ? ((id(*)(id, SEL))orig_planItem_phoneNumber)(self, _cmd) : nil;
}

static id
hook_planItem_plan(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		id plan = objc_getAssociatedObject(self, &kOneiosSyntheticBackingPlanKey);
		if (plan) {
			return plan;
		}
	}
	return orig_planItem_plan ? ((id(*)(id, SEL))orig_planItem_plan)(self, _cmd) : nil;
}

static BOOL
hook_planItem_isSelected(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		struct ob_cell_manager_state mgr;
		if (read_cell_manager_state(&mgr)) {
			return (slotNum == mgr.active_data_slot) ? YES : NO;
		}
		return (slotNum == 1u) ? YES : NO;
	}
	return orig_planItem_isSelected ? ((BOOL(*)(id, SEL))orig_planItem_isSelected)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isSimStateValid(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return YES;
	}
	return orig_planItem_isSimStateValid ? ((BOOL(*)(id, SEL))orig_planItem_isSimStateValid)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isBackedByCellularPlan(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return YES;
	}
	return orig_planItem_isBackedByCellularPlan
	    ? ((BOOL(*)(id, SEL))orig_planItem_isBackedByCellularPlan)(self, _cmd)
	    : NO;
}

static BOOL
hook_planItem_isActiveDataPlan(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		struct ob_cell_manager_state mgr;
		if (read_cell_manager_state(&mgr)) {
			return (slotNum == mgr.active_data_slot) ? YES : NO;
		}
		return (slotNum == 1u) ? YES : NO;
	}
	return orig_planItem_isActiveDataPlan ? ((BOOL(*)(id, SEL))orig_planItem_isActiveDataPlan)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isInstalling(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return NO;
	}
	return orig_planItem_isInstalling ? ((BOOL(*)(id, SEL))orig_planItem_isInstalling)(self, _cmd) : NO;
}

static BOOL
hook_planItem_shouldDisplay(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return YES;
	}
	return orig_planItem_shouldDisplay ? ((BOOL(*)(id, SEL))orig_planItem_shouldDisplay)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isSelectable(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return YES;
	}
	return orig_planItem_isSelectable ? ((BOOL(*)(id, SEL))orig_planItem_isSelectable)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isTransferred(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return NO;
	}
	return orig_planItem_isTransferred ? ((BOOL(*)(id, SEL))orig_planItem_isTransferred)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isLocalTransfer(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return NO;
	}
	return orig_planItem_isLocalTransfer ? ((BOOL(*)(id, SEL))orig_planItem_isLocalTransfer)(self, _cmd) : NO;
}

static BOOL
hook_planItem_isCheckingCellularConnectivity(id self, SEL _cmd)
{
	if (synthetic_plan_slot_for_item(self) > 0u) {
		return NO;
	}
	return orig_planItem_isCheckingCellularConnectivity
	    ? ((BOOL(*)(id, SEL))orig_planItem_isCheckingCellularConnectivity)(self, _cmd)
	    : NO;
}

static long
hook_planItem_type(id self, SEL _cmd)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(self);
	if (slotNum > 0u) {
		struct ob_cell_state st;
		struct ob_cell_manager_state mgr;
		BOOL hasSt = read_cell_state(&st) ? YES : NO;
		BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;
		BOOL isEsim = (hasMgr && (mgr.slots[slotNum - 1u].flags & OB_CELL_SLOT_FLAG_ESIM) != 0u) ||
		              (hasSt && slotNum == st.active_slot && (st.flags & OB_CELL_FLAG_ESIM) != 0u);
		return isEsim ? 2L : 0L;
	}
	return orig_planItem_type ? ((long (*)(id, SEL))orig_planItem_type)(self, _cmd) : 0L;
}

/* PSSimStatusCache hooks */
static IMP orig_simCache_subContexts = NULL;
static IMP orig_simCache_subsInUse = NULL;
static IMP orig_simCache_curDataCtx = NULL;
static IMP orig_simCache_actDataCtx = NULL;
static IMP orig_simCache_defVoiceCtx = NULL;
static IMP orig_simCache_isSIMMissing = NULL;
static IMP orig_simCache_isAnySimPresent = NULL;
static IMP orig_simCache_isDualSimCapable = NULL;
static IMP orig_simCache_simStatus = NULL;

static id
hook_simCache_subContexts(id self, SEL _cmd)
{
	id orig = orig_simCache_subContexts ? ((id(*)(id, SEL))orig_simCache_subContexts)(self, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	NSArray *subs = build_ftm_subscription_contexts_array();
	return (subs.count > 0) ? subs : orig;
}

static id
hook_simCache_subsInUse(id self, SEL _cmd)
{
	id orig = orig_simCache_subsInUse ? ((id(*)(id, SEL))orig_simCache_subsInUse)(self, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	NSArray *subs = build_ftm_subscription_contexts_array();
	return (subs.count > 0) ? subs : orig;
}

static id
hook_simCache_curDataCtx(id self, SEL _cmd)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		return ctx;
	}
	return orig_simCache_curDataCtx ? ((id(*)(id, SEL))orig_simCache_curDataCtx)(self, _cmd) : nil;
}

static id
hook_simCache_actDataCtx(id self, SEL _cmd)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		return ctx;
	}
	return orig_simCache_actDataCtx ? ((id(*)(id, SEL))orig_simCache_actDataCtx)(self, _cmd) : nil;
}

static id
hook_simCache_defVoiceCtx(id self, SEL _cmd)
{
	id ctx = build_ftm_slot_context(YES);
	if (ctx) {
		return ctx;
	}
	return orig_simCache_defVoiceCtx ? ((id(*)(id, SEL))orig_simCache_defVoiceCtx)(self, _cmd) : nil;
}

static BOOL
hook_simCache_isSIMMissing(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return NO;
	}
	return orig_simCache_isSIMMissing ? ((BOOL(*)(id, SEL))orig_simCache_isSIMMissing)(self, _cmd) : YES;
}

static BOOL
hook_simCache_isAnySimPresent(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return YES;
	}
	return orig_simCache_isAnySimPresent ? ((BOOL(*)(id, SEL))orig_simCache_isAnySimPresent)(self, _cmd) : NO;
}

static BOOL
hook_simCache_isDualSimCapable(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		struct ob_cell_manager_state mgr;
		BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;
		return (cellui_ct_dual_sim_capability(&st, hasMgr ? &mgr : NULL) == 2) ? YES : NO;
	}
	return orig_simCache_isDualSimCapable ? ((BOOL(*)(id, SEL))orig_simCache_isDualSimCapable)(self, _cmd) : NO;
}

static id
hook_simCache_simStatus(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		const char *sym = cellui_ct_sim_status(st.sim_state);
		return ct_const_str(sym, ct_sim_status_fallback_literal(st.sim_state));
	}
	return orig_simCache_simStatus ? ((id(*)(id, SEL, id))orig_simCache_simStatus)(self, _cmd, ctx) : nil;
}

/* Per-selector original IMP table for multi-variant iOS 27 cache hooks */
#define CELLUI_SEL_ORIG_CAP 256u
struct cellui_sel_orig_entry {
	Class cls;
	SEL sel;
	IMP orig;
};
static struct cellui_sel_orig_entry g_cellui_sel_origs[CELLUI_SEL_ORIG_CAP];
static atomic_uint g_cellui_sel_orig_count = 0;

static IMP
cellui_lookup_orig_imp(Class cls, SEL sel)
{
	if (!sel) {
		return NULL;
	}
	unsigned int n = atomic_load_explicit(&g_cellui_sel_orig_count, memory_order_acquire);
	if (n > CELLUI_SEL_ORIG_CAP) {
		n = CELLUI_SEL_ORIG_CAP;
	}
	for (unsigned int i = 0u; i < n; i++) {
		if (g_cellui_sel_origs[i].sel == sel &&
		    (!cls || !g_cellui_sel_origs[i].cls || [cls isSubclassOfClass:g_cellui_sel_origs[i].cls])) {
			return __atomic_load_n(&g_cellui_sel_origs[i].orig, __ATOMIC_ACQUIRE);
		}
	}
	return NULL;
}

enum {
	CELLUI_VAR_SIG  = 0,
	CELLUI_VAR_BOOL = 1,
	CELLUI_VAR_INT  = 2,
};

static BOOL
cellui_install_variant_hook(
    Class cls,
    const char *selName,
    int kind,
    unsigned int expectedArgs,
    char expectedRet,
    const char *expectedArg2,
    const char *expectedLastArg,
    IMP hookImp)
{
	if (!cls || !selName || !hookImp) {
		return NO;
	}
	SEL sel = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if (!sel || !class_getInstanceMethod(cls, sel)) {
		return NO;
	}
	unsigned int n = atomic_load_explicit(&g_cellui_sel_orig_count, memory_order_acquire);
	if (n > CELLUI_SEL_ORIG_CAP) {
		n = CELLUI_SEL_ORIG_CAP;
	}
	struct cellui_sel_orig_entry *slot = NULL;
	BOOL newSlot = NO;
	for (unsigned int i = 0u; i < n; i++) {
		if (g_cellui_sel_origs[i].cls == cls && g_cellui_sel_origs[i].sel == sel) {
			slot = &g_cellui_sel_origs[i];
			break;
		}
	}
	if (!slot) {
		if (n >= CELLUI_SEL_ORIG_CAP) {
			return NO;
		}
		slot = &g_cellui_sel_origs[n];
		slot->cls = cls;
		slot->sel = sel;
		__atomic_store_n(&slot->orig, NULL, __ATOMIC_RELEASE);
		atomic_store_explicit(&g_cellui_sel_orig_count, n + 1u, memory_order_release);
		newSlot = YES;
	}
	BOOL ok = NO;
	if (kind == CELLUI_VAR_SIG) {
		ok = cellui_hook_matching_sig_args(
		    cls, sel, expectedArgs, expectedRet, expectedArg2, expectedLastArg, hookImp, &slot->orig);
	} else if (kind == CELLUI_VAR_BOOL) {
		ok = cellui_hook_matching_bool_arg(cls, sel, expectedArgs, expectedLastArg, hookImp, &slot->orig);
	} else if (kind == CELLUI_VAR_INT) {
		ok = cellui_hook_matching_int_arg(cls, sel, expectedArgs, expectedLastArg, hookImp, &slot->orig);
	}
	if (!ok && newSlot) {
		slot->cls = Nil;
		slot->sel = NULL;
	}
	return ok;
}

static BOOL
cellui_install_dynamic_sel_hook(Class cls, SEL sel, IMP hookImp)
{
	if (!cls || !sel || !hookImp) {
		return NO;
	}
	unsigned int n = atomic_load_explicit(&g_cellui_sel_orig_count, memory_order_acquire);
	if (n > CELLUI_SEL_ORIG_CAP) {
		n = CELLUI_SEL_ORIG_CAP;
	}
	for (unsigned int i = 0u; i < n; i++) {
		if (g_cellui_sel_origs[i].cls == cls && g_cellui_sel_origs[i].sel == sel) {
			return NO;
		}
	}
	if (n >= CELLUI_SEL_ORIG_CAP) {
		return NO;
	}
	struct cellui_sel_orig_entry *slot = &g_cellui_sel_origs[n];
	slot->cls = cls;
	slot->sel = sel;
	__atomic_store_n(&slot->orig, NULL, __ATOMIC_RELEASE);
	atomic_store_explicit(&g_cellui_sel_orig_count, n + 1u, memory_order_release);
	BOOL ok = cellui_hook_method_own(cls, sel, hookImp, &slot->orig);
	if (!ok) {
		slot->cls = Nil;
		slot->sel = NULL;
	}
	return ok;
}

static NSArray *
build_synthetic_esim_plan_items(void)
{
	NSArray *all = build_synthetic_plan_items(NULL, NULL);
	NSMutableArray *esim = [NSMutableArray array];
	for (id item in all) {
		if (hook_planItem_type(item, NULL) == 2L) {
			[esim addObject:item];
		}
	}
	return esim;
}

static id
cellui_synthetic_plan_for_reference(id ref)
{
	if (!ref) {
		return nil;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st) || (st.flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return nil;
	}
	NSInteger selIdx = -1;
	NSInteger dataIdx = -1;
	NSArray *items = build_synthetic_plan_items(&selIdx, &dataIdx);
	if (items.count == 0) {
		return nil;
	}
	if (items.count > 1) {
		BOOL wantsSlot2 = NO;
		@try {
			SEL slotSel = NSSelectorFromString(@"slotID");
			if ([ref respondsToSelector:slotSel]) {
				NSInteger slot = ((NSInteger (*)(id, SEL))objc_msgSend)(ref, slotSel);
				if (slot == 2) {
					wantsSlot2 = YES;
				}
			}
			if (!wantsSlot2) {
				static const char *const kRefSels[] = { "planID", "uuid", "UUIDString", "key", "iccid" };
				for (size_t i = 0; i < sizeof(kRefSels) / sizeof(kRefSels[0]); i++) {
					SEL s = sel_registerName(kRefSels[i]);
					if ([ref respondsToSelector:s]) {
						id v = ((id (*)(id, SEL))objc_msgSend)(ref, s);
						NSString *str = [v respondsToSelector:@selector(UUIDString)]
						    ? ((id (*)(id, SEL))objc_msgSend)(v, @selector(UUIDString))
						    : ([v isKindOfClass:[NSString class]] ? (NSString *)v : nil);
						if ([str containsString:@"0002"]) {
							wantsSlot2 = YES;
							break;
						}
					}
				}
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
		if (wantsSlot2) {
			return items[1];
		}
	}
	if (selIdx >= 0 && (NSUInteger)selIdx < items.count) {
		return items[(NSUInteger)selIdx];
	}
	return items[0];
}

/* PSUICellularPlanManagerCache hooks */
static IMP orig_planMgr_planItems = NULL;
static IMP orig_planMgr_danglingPlanItems = NULL;
static IMP orig_planMgr_embeddedPlanItems = NULL;
static IMP orig_planMgr_selectedPlanItem = NULL;
static IMP orig_planMgr_selectedPlanItemForData = NULL;
static IMP orig_planMgr_planFromReference = NULL;
static IMP orig_planMgr_planFromReferenceSafe = NULL;
static IMP orig_planMgr_shouldShowPlanSection = NULL;
static IMP orig_planMgr_shouldShowPlanSectionNoArg = NULL;
static IMP orig_planMgr_shouldShowPlanSelector = NULL;
static IMP orig_planMgr_shouldShowDataCtx = NULL;
static IMP orig_planMgr_shouldShowData = NULL;
static IMP orig_planMgr_shouldShowNoSIMs = NULL;
static IMP orig_planMgr_shouldShowAccountSetup = NULL;
static IMP orig_planMgr_shouldShowAddPlan = NULL;
static IMP orig_planMgr_shouldShowAddPlanButton = NULL;
static IMP orig_planMgr_isAnyPlanActivating = NULL;
static IMP orig_planMgr_isSelectedPlanActivating = NULL;
static IMP orig_planMgr_isCarrierItemBeingFetched = NULL;
static IMP orig_planMgr_isAnyLocalFlowTypeSupported = NULL;
static IMP orig_planMgr_isWebUIFlowSupported = NULL;
static IMP orig_planMgr_isActivationCodeFlowSupported = NULL;
static IMP orig_planMgr_isCarrierItemFlowSupported = NULL;
static IMP orig_planMgr_isMultiDataPlanAvail = NULL;
static IMP orig_planMgr_didSelectPlanForData = NULL;
static IMP orig_planMgr_setSelectedPlanItem = NULL;
static IMP orig_planMgr_setSelectedPlanItemForData = NULL;

static id
hook_planMgr_planItems(id self, SEL _cmd)
{
	id orig = orig_planMgr_planItems ? ((id(*)(id, SEL))orig_planMgr_planItems)(self, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	NSArray *items = build_synthetic_plan_items(NULL, NULL);
	return (items.count > 0) ? items : (orig ? orig : @[]);
}

static id
hook_planMgr_danglingPlanItems(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return @[];
	}
	return orig_planMgr_danglingPlanItems ? ((id(*)(id, SEL))orig_planMgr_danglingPlanItems)(self, _cmd) : @[];
}

static id
hook_planMgr_embeddedPlanItems(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		NSArray *all = build_synthetic_plan_items(NULL, NULL);
		NSMutableArray *esim = [NSMutableArray array];
		for (id item in all) {
			if (hook_planItem_type(item, NULL) == 2L) {
				[esim addObject:item];
			}
		}
		return esim;
	}
	return orig_planMgr_embeddedPlanItems ? ((id(*)(id, SEL))orig_planMgr_embeddedPlanItems)(self, _cmd) : @[];
}

static id
hook_planMgr_selectedPlanItem(id self, SEL _cmd)
{
	id orig = orig_planMgr_selectedPlanItem ? ((id(*)(id, SEL))orig_planMgr_selectedPlanItem)(self, _cmd) : nil;
	if (orig) {
		return orig;
	}
	NSInteger selIdx = -1;
	NSArray *items = build_synthetic_plan_items(&selIdx, NULL);
	if (selIdx >= 0 && (NSUInteger)selIdx < items.count) {
		return items[(NSUInteger)selIdx];
	}
	return nil;
}

static id
hook_planMgr_selectedPlanItemForData(id self, SEL _cmd)
{
	id orig = orig_planMgr_selectedPlanItemForData
	    ? ((id(*)(id, SEL))orig_planMgr_selectedPlanItemForData)(self, _cmd)
	    : nil;
	if (orig) {
		return orig;
	}
	NSInteger dataIdx = -1;
	NSArray *items = build_synthetic_plan_items(NULL, &dataIdx);
	if (dataIdx >= 0 && (NSUInteger)dataIdx < items.count) {
		return items[(NSUInteger)dataIdx];
	}
	return nil;
}

static id
hook_planMgr_planFromReference(id self, SEL _cmd, id ref)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0u) {
		id synth = cellui_synthetic_plan_for_reference(ref);
		if (synth) {
			static atomic_bool loggedRef = false;
			if (!atomic_exchange(&loggedRef, true)) {
				os_log(OS_LOG_DEFAULT,
				       "oneios-cellui: PSUICellularPlanManagerCache %{public}s returned synthetic plan",
				       sel_getName(_cmd));
			}
			return synth;
		}
	}
	IMP origImp = (_cmd == NSSelectorFromString(@"planFromReferenceSafe:"))
	    ? orig_planMgr_planFromReferenceSafe
	    : orig_planMgr_planFromReference;
	return origImp ? ((id (*)(id, SEL, id))origImp)(self, _cmd, ref) : nil;
}

static BOOL
hook_planMgr_shouldShowPlanSection(id self, SEL _cmd, id ctx)
{
	(void)ctx;
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return YES;
	}
	return orig_planMgr_shouldShowPlanSection
	    ? ((BOOL(*)(id, SEL, id))orig_planMgr_shouldShowPlanSection)(self, _cmd, ctx)
	    : NO;
}

static BOOL
hook_planMgr_shouldShowPlanSectionNoArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return YES;
	}
	return orig_planMgr_shouldShowPlanSectionNoArg
	    ? ((BOOL(*)(id, SEL))orig_planMgr_shouldShowPlanSectionNoArg)(self, _cmd)
	    : NO;
}

static BOOL
hook_planMgr_shouldShowPlanSelector(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		struct ob_cell_manager_state mgr;
		BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;
		return (cellui_ct_dual_sim_capability(&st, hasMgr ? &mgr : NULL) == 2) ? YES : NO;
	}
	return orig_planMgr_shouldShowPlanSelector
	    ? ((BOOL(*)(id, SEL))orig_planMgr_shouldShowPlanSelector)(self, _cmd)
	    : NO;
}

static BOOL
hook_planMgr_shouldShowDataCtx(id self, SEL _cmd, id ctx)
{
	(void)ctx;
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return YES;
	}
	return orig_planMgr_shouldShowDataCtx
	    ? ((BOOL(*)(id, SEL, id))orig_planMgr_shouldShowDataCtx)(self, _cmd, ctx)
	    : NO;
}

static BOOL
hook_planMgr_shouldShowData(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return YES;
	}
	return orig_planMgr_shouldShowData ? ((BOOL(*)(id, SEL))orig_planMgr_shouldShowData)(self, _cmd) : NO;
}

static BOOL
hook_planMgr_shouldShowNoSIMs(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return NO;
	}
	return orig_planMgr_shouldShowNoSIMs ? ((BOOL(*)(id, SEL))orig_planMgr_shouldShowNoSIMs)(self, _cmd) : YES;
}

static BOOL
hook_planMgr_returnNO(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static BOOL
hook_planMgr_isMultiDataPlanAvail(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		struct ob_cell_manager_state mgr;
		BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;
		return (cellui_ct_dual_sim_capability(&st, hasMgr ? &mgr : NULL) == 2) ? YES : NO;
	}
	return orig_planMgr_isMultiDataPlanAvail
	    ? ((BOOL(*)(id, SEL))orig_planMgr_isMultiDataPlanAvail)(self, _cmd)
	    : NO;
}

static void
plan_mgr_select_slot_from_item(id item)
{
	uint8_t slotNum = synthetic_plan_slot_for_item(item);
	if (slotNum == 0u && item) {
		SEL uuidSel = NSSelectorFromString(@"uuid");
		if ([item respondsToSelector:uuidSel]) {
			id u = ((id(*)(id, SEL))objc_msgSend)(item, uuidSel);
			NSString *s = [u respondsToSelector:@selector(UUIDString)]
			    ? ((id(*)(id, SEL))objc_msgSend)(u, @selector(UUIDString))
			    : ([u isKindOfClass:[NSString class]] ? (NSString *)u : nil);
			if ([s hasSuffix:@"0002"]) {
				slotNum = 2u;
			} else if ([s hasSuffix:@"0001"]) {
				slotNum = 1u;
			}
		}
	}
	if (slotNum == 1u || slotNum == 2u) {
		(void)write_cell_data_slot(slotNum);
	}
}

static void
hook_planMgr_didSelectPlanForData(id self, SEL _cmd, id item)
{
	(void)self;
	(void)_cmd;
	if (synthetic_plan_slot_for_item(item) > 0u) {
		plan_mgr_select_slot_from_item(item);
		return;
	}
	if (orig_planMgr_didSelectPlanForData) {
		((void (*)(id, SEL, id))orig_planMgr_didSelectPlanForData)(self, _cmd, item);
	}
}

static void
hook_planMgr_setSelectedPlanItem(id self, SEL _cmd, id item)
{
	if (synthetic_plan_slot_for_item(item) > 0u) {
		plan_mgr_select_slot_from_item(item);
		return;
	}
	if (orig_planMgr_setSelectedPlanItem) {
		((void (*)(id, SEL, id))orig_planMgr_setSelectedPlanItem)(self, _cmd, item);
	}
}

static void
hook_planMgr_setSelectedPlanItemForData(id self, SEL _cmd, id item)
{
	if (synthetic_plan_slot_for_item(item) > 0u) {
		plan_mgr_select_slot_from_item(item);
		return;
	}
	if (orig_planMgr_setSelectedPlanItemForData) {
		((void (*)(id, SEL, id))orig_planMgr_setSelectedPlanItemForData)(self, _cmd, item);
	}
}

/* CTCellularPlanManager hooks (eliminates CellularPlanDaemon.xpc Error 4099 failures) */
struct cellui_block_descriptor_1 {
	unsigned long int reserved;
	unsigned long int size;
};
struct cellui_block_descriptor_2 {
	void (*copy)(void *dst, const void *src);
	void (*dispose)(const void *);
};
struct cellui_block_descriptor_3 {
	const char *signature;
	const char *layout;
};
struct cellui_block_layout {
	void *isa;
	int flags;
	int reserved;
	void (*invoke)(void *, ...);
	struct cellui_block_descriptor_1 *descriptor;
};

static void
cellui_invoke_plan_select_completion(id completion)
{
	if (!completion) {
		return;
	}
	const char *sig = NULL;
	struct cellui_block_layout *blk = (__bridge struct cellui_block_layout *)completion;
	if (blk && (blk->flags & (1 << 30)) != 0 && blk->descriptor) {
		const uint8_t *desc = (const uint8_t *)blk->descriptor;
		desc += sizeof(struct cellui_block_descriptor_1);
		if ((blk->flags & (1 << 25)) != 0) {
			desc += sizeof(struct cellui_block_descriptor_2);
		}
		sig = ((const struct cellui_block_descriptor_3 *)desc)->signature;
	}
	if (sig && sig[0] != '\0') {
		@try {
			NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:sig];
			if (ms) {
				NSUInteger nargs = ms.numberOfArguments;
				if (nargs <= 1u) {
					((void (^)(void))completion)();
					return;
				}
				const char *arg1 = [ms getArgumentTypeAtIndex:1];
				if (arg1 && arg1[0] == '@') {
					((void (^)(NSError *))completion)(nil);
					return;
				}
				if (arg1 && (arg1[0] == 'B' || arg1[0] == 'c' || arg1[0] == 'C')) {
					if (nargs >= 3u) {
						((void (^)(BOOL, NSError *))completion)(YES, nil);
					} else {
						((void (^)(BOOL))completion)(YES);
					}
					return;
				}
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	((void (^)(BOOL, NSError *))completion)(YES, nil);
}

static IMP orig_ctPlanMgr_planItemsWithComp = NULL;
static IMP orig_ctPlanMgr_planItemsShouldUpdateComp = NULL;
static IMP orig_ctPlanMgr_danglingPlanItemsShouldUpdateComp = NULL;
static IMP orig_ctPlanMgr_didSelectPlanItemComp = NULL;
static IMP orig_ctPlanMgr_didSelectPlanForDataComp = NULL;

static void
hook_ctPlanMgr_planItemsWithComp(id self, SEL _cmd, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		NSArray *items = build_synthetic_plan_items(NULL, NULL);
		if (completion) {
			((void (^)(NSArray *, NSError *))completion)(items ? items : @[], nil);
		}
		return;
	}
	if (orig_ctPlanMgr_planItemsWithComp) {
		((void (*)(id, SEL, id))orig_ctPlanMgr_planItemsWithComp)(self, _cmd, completion);
	}
}

static void
hook_ctPlanMgr_planItemsShouldUpdateComp(id self, SEL _cmd, BOOL shouldUpdate, id completion)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		NSArray *items = build_synthetic_plan_items(NULL, NULL);
		if (completion) {
			((void (^)(NSArray *, NSError *))completion)(items ? items : @[], nil);
		}
		return;
	}
	if (orig_ctPlanMgr_planItemsShouldUpdateComp) {
		((void (*)(id, SEL, BOOL, id))orig_ctPlanMgr_planItemsShouldUpdateComp)(
		    self, _cmd, shouldUpdate, completion);
	}
}

static void
hook_ctPlanMgr_danglingPlanItemsShouldUpdateComp(id self, SEL _cmd, BOOL shouldUpdate, id completion)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (completion) {
			((void (^)(NSArray *, NSError *))completion)(@[], nil);
		}
		return;
	}
	if (orig_ctPlanMgr_danglingPlanItemsShouldUpdateComp) {
		((void (*)(id, SEL, BOOL, id))orig_ctPlanMgr_danglingPlanItemsShouldUpdateComp)(
		    self, _cmd, shouldUpdate, completion);
	}
}

static void
hook_ctPlanMgr_didSelectPlanItemComp(id self, SEL _cmd, id item, BOOL isEnable, id completion)
{
	if (synthetic_plan_slot_for_item(item) > 0u) {
		if (isEnable) {
			plan_mgr_select_slot_from_item(item);
		}
		cellui_invoke_plan_select_completion(completion);
		return;
	}
	if (orig_ctPlanMgr_didSelectPlanItemComp) {
		((void (*)(id, SEL, id, BOOL, id))orig_ctPlanMgr_didSelectPlanItemComp)(
		    self, _cmd, item, isEnable, completion);
	}
}

static void
hook_ctPlanMgr_didSelectPlanForDataComp(id self, SEL _cmd, id item, id completion)
{
	if (synthetic_plan_slot_for_item(item) > 0u) {
		plan_mgr_select_slot_from_item(item);
		cellui_invoke_plan_select_completion(completion);
		return;
	}
	if (orig_ctPlanMgr_didSelectPlanForDataComp) {
		((void (*)(id, SEL, id, id))orig_ctPlanMgr_didSelectPlanForDataComp)(
		    self, _cmd, item, completion);
	}
}

static id
hook_ctPlanMgr_syncPlanItems(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return build_synthetic_plan_items(NULL, NULL);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : @[];
}

static id
hook_ctPlanMgr_syncPlanItemsShouldUpdate(id self, SEL _cmd, BOOL shouldUpdate)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return build_synthetic_plan_items(NULL, NULL);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, BOOL))orig)(self, _cmd, shouldUpdate) : @[];
}

static id
hook_ctPlanMgr_syncPlanItemsWithError(id self, SEL _cmd, NSError **errOut)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return build_synthetic_plan_items(NULL, NULL);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, NSError **))orig)(self, _cmd, errOut) : @[];
}

static id
hook_ctPlanMgr_syncEmptyItems(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return @[];
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : @[];
}

static id
hook_ctPlanMgr_syncEmptyItemsShouldUpdate(id self, SEL _cmd, BOOL shouldUpdate)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return @[];
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, BOOL))orig)(self, _cmd, shouldUpdate) : @[];
}

static id
hook_ctPlanMgr_syncEmptyItemsWithError(id self, SEL _cmd, NSError **errOut)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return @[];
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, NSError **))orig)(self, _cmd, errOut) : @[];
}

static id
hook_ctPlanMgr_syncEsimItems(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return build_synthetic_esim_plan_items();
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : @[];
}

static id
hook_ctPlanMgr_syncEsimItemsShouldUpdate(id self, SEL _cmd, BOOL shouldUpdate)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return build_synthetic_esim_plan_items();
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, BOOL))orig)(self, _cmd, shouldUpdate) : @[];
}

static id
hook_ctPlanMgr_syncEsimItemsWithError(id self, SEL _cmd, NSError **errOut)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return build_synthetic_esim_plan_items();
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, NSError **))orig)(self, _cmd, errOut) : @[];
}

static void
hook_ctPlanMgr_emptyItemsComp(id self, SEL _cmd, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (completion) {
			((void (^)(NSArray *, NSError *))completion)(@[], nil);
		}
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, id))orig)(self, _cmd, completion);
	}
}

static long
hook_ctPlanMgr_supportedFlowsInt(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return 0L;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((long (*)(id, SEL))orig)(self, _cmd) : 0L;
}

static long
hook_ctPlanMgr_supportedFlowsErrInt(id self, SEL _cmd, NSError **errOut)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return 0L;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((long (*)(id, SEL, NSError **))orig)(self, _cmd, errOut) : 0L;
}

static void
cellui_invoke_ctplan_dyn_completion(SEL _cmd, id completion)
{
	if (!completion) {
		return;
	}
	Class blkCls = NSClassFromString(@"NSBlock");
	if (blkCls && ![completion isKindOfClass:blkCls]) {
		return;
	}
	const char *selName = _cmd ? sel_getName(_cmd) : NULL;
	bool isPendingList = cellui_ctplan_sel_is_pending_list(selName);
	const char *sig = NULL;
	struct cellui_block_layout *blk = (__bridge struct cellui_block_layout *)completion;
	if (blk && (blk->flags & (1 << 30)) != 0 && blk->descriptor) {
		const uint8_t *desc = (const uint8_t *)blk->descriptor;
		desc += sizeof(struct cellui_block_descriptor_1);
		if ((blk->flags & (1 << 25)) != 0) {
			desc += sizeof(struct cellui_block_descriptor_2);
		}
		sig = ((const struct cellui_block_descriptor_3 *)desc)->signature;
	}
	if (sig && sig[0] != '\0') {
		@try {
			NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:sig];
			if (ms) {
				const char *retT = ms.methodReturnType;
				if (!retT || retT[0] != 'v') {
					return;
				}
				NSUInteger nargs = ms.numberOfArguments;
				if (nargs <= 1u) {
					((void (^)(void))completion)();
					return;
				}
				const char *arg1 = [ms getArgumentTypeAtIndex:1u];
				if (nargs == 2u) {
					if (arg1 && (arg1[0] == 'B' || arg1[0] == 'c' || arg1[0] == 'C')) {
						((void (^)(BOOL))completion)(NO);
						return;
					}
					if (arg1 && arg1[0] == '@') {
						id argVal = (strstr(arg1, "NSArray") != NULL) ? @[] : nil;
						((void (^)(id))completion)(argVal);
						return;
					}
					if (arg1 && cellui_ctplan_arg_is_int(arg1)) {
						((void (^)(long))completion)(0L);
						return;
					}
					return;
				}
				if (nargs == 3u) {
					const char *arg2 = [ms getArgumentTypeAtIndex:2u];
					if (!arg2 || arg2[0] != '@') {
						return;
					}
					if (arg1 && arg1[0] == '@') {
						id firstVal =
						    (isPendingList || strstr(arg1, "NSArray") != NULL) ? @[] : nil;
						((void (^)(id, NSError *))completion)(firstVal, nil);
						return;
					}
					if (arg1 && (arg1[0] == 'B' || arg1[0] == 'c' || arg1[0] == 'C')) {
						((void (^)(BOOL, NSError *))completion)(NO, nil);
						return;
					}
					if (arg1 && cellui_ctplan_arg_is_int(arg1)) {
						((void (^)(long, NSError *))completion)(0L, nil);
						return;
					}
					return;
				}
				return;
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	if (isPendingList) {
		((void (^)(NSArray *, NSError *))completion)(@[], nil);
	} else {
		((void (^)(BOOL, NSError *))completion)(NO, nil);
	}
}

static id
hook_ctPlanMgr_syncEmptyItemsShouldUpdateErr(id self, SEL _cmd, BOOL shouldUpdate, NSError **errOut)
{
	(void)shouldUpdate;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return @[];
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, BOOL, NSError **))orig)(self, _cmd, shouldUpdate, errOut) : @[];
}

static BOOL
hook_ctPlanMgr_dynBoolNo_0(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_ctPlanMgr_dynBoolNo_err(id self, SEL _cmd, NSError **errOut)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (errOut) {
			*errOut = nil;
		}
		return NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, NSError **))orig)(self, _cmd, errOut) : NO;
}

static BOOL
hook_ctPlanMgr_dynBoolNo_bool(id self, SEL _cmd, BOOL flag)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, BOOL))orig)(self, _cmd, flag) : NO;
}

static BOOL
hook_ctPlanMgr_dynBoolNo_obj(id self, SEL _cmd, id obj)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, obj) : NO;
}

static void
hook_ctPlanMgr_dynComp_0(id self, SEL _cmd, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		cellui_invoke_ctplan_dyn_completion(_cmd, completion);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, id))orig)(self, _cmd, completion);
	}
}

static void
hook_ctPlanMgr_dynComp_bool(id self, SEL _cmd, BOOL flag, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)flag;
		cellui_invoke_ctplan_dyn_completion(_cmd, completion);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, BOOL, id))orig)(self, _cmd, flag, completion);
	}
}

static void
hook_ctPlanMgr_dynComp_obj(id self, SEL _cmd, id obj, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)obj;
		cellui_invoke_ctplan_dyn_completion(_cmd, completion);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, id, id))orig)(self, _cmd, obj, completion);
	}
}

static void
hook_ctPlanMgr_dynComp_int(id self, SEL _cmd, long val, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)val;
		cellui_invoke_ctplan_dyn_completion(_cmd, completion);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, long, id))orig)(self, _cmd, val, completion);
	}
}

static void
hook_ctPlanMgr_dynComp_2arg(id self, SEL _cmd, uintptr_t a0, uintptr_t a1, id completion)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)a0;
		(void)a1;
		cellui_invoke_ctplan_dyn_completion(_cmd, completion);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, uintptr_t, uintptr_t, id))orig)(self, _cmd, a0, a1, completion);
	}
}

static unsigned int
install_ct_plan_mgr_dynamic_hooks(Class ctPlanMgrCls)
{
	if (!ctPlanMgrCls) {
		return 0u;
	}
	unsigned int mc = 0u;
	Method *methods = class_copyMethodList(ctPlanMgrCls, &mc);
	if (!methods) {
		return 0u;
	}
	unsigned int dynCnt = 0u;
	char dynList[512];
	dynList[0] = '\0';
	size_t dynOff = 0u;
	for (unsigned int i = 0u; i < mc; i++) {
		Method m = methods[i];
		SEL sel = method_getName(m);
		const char *selName = sel ? sel_getName(sel) : NULL;
		if (!selName || cellui_ctplan_dyn_area(selName) == CELLUI_CTPLAN_AREA_NONE) {
			continue;
		}
		unsigned int nargs = method_getNumberOfArguments(m);
		char retType[32] = { 0 };
		method_getReturnType(m, retType, sizeof(retType));
		size_t rOff = 0u;
		while (retType[rOff] == 'V' || retType[rOff] == 'r' || retType[rOff] == 'n' ||
		       retType[rOff] == 'N' || retType[rOff] == 'o' || retType[rOff] == 'O' ||
		       retType[rOff] == 'R') {
			rOff++;
		}
		char rt = retType[rOff];
		char arg2[32] = { 0 };
		char arg3[32] = { 0 };
		char arg4[32] = { 0 };
		if (nargs > 2u) {
			method_getArgumentType(m, 2u, arg2, sizeof(arg2));
		}
		if (nargs > 3u) {
			method_getArgumentType(m, 3u, arg3, sizeof(arg3));
		}
		if (nargs > 4u) {
			method_getArgumentType(m, 4u, arg4, sizeof(arg4));
		}
		enum cellui_ctplan_dyn_action act = cellui_ctplan_dyn_classify(selName, rt, nargs, arg2, arg3, arg4);
		IMP imp = NULL;
		switch (act) {
		case CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_0:
			imp = (IMP)hook_ctPlanMgr_syncEmptyItems;
			break;
		case CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_ERR:
			imp = (IMP)hook_ctPlanMgr_syncEmptyItemsWithError;
			break;
		case CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL:
			imp = (IMP)hook_ctPlanMgr_syncEmptyItemsShouldUpdate;
			break;
		case CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL_ERR:
			imp = (IMP)hook_ctPlanMgr_syncEmptyItemsShouldUpdateErr;
			break;
		case CELLUI_CTPLAN_DYN_RET_BOOL_NO_0:
			imp = (IMP)hook_ctPlanMgr_dynBoolNo_0;
			break;
		case CELLUI_CTPLAN_DYN_RET_BOOL_NO_ERR:
			imp = (IMP)hook_ctPlanMgr_dynBoolNo_err;
			break;
		case CELLUI_CTPLAN_DYN_RET_BOOL_NO_BOOL:
			imp = (IMP)hook_ctPlanMgr_dynBoolNo_bool;
			break;
		case CELLUI_CTPLAN_DYN_RET_BOOL_NO_OBJ:
			imp = (IMP)hook_ctPlanMgr_dynBoolNo_obj;
			break;
		case CELLUI_CTPLAN_DYN_COMP_0:
			imp = (IMP)hook_ctPlanMgr_dynComp_0;
			break;
		case CELLUI_CTPLAN_DYN_COMP_BOOL:
			imp = (IMP)hook_ctPlanMgr_dynComp_bool;
			break;
		case CELLUI_CTPLAN_DYN_COMP_OBJ:
			imp = (IMP)hook_ctPlanMgr_dynComp_obj;
			break;
		case CELLUI_CTPLAN_DYN_COMP_INT:
			imp = (IMP)hook_ctPlanMgr_dynComp_int;
			break;
		case CELLUI_CTPLAN_DYN_COMP_2ARG:
			imp = (IMP)hook_ctPlanMgr_dynComp_2arg;
			break;
		default:
			continue;
		}
		if (imp && cellui_install_dynamic_sel_hook(ctPlanMgrCls, sel, imp)) {
			if (dynOff + 2u < sizeof(dynList)) {
				int n = snprintf(dynList + dynOff,
				                 sizeof(dynList) - dynOff,
				                 "%s%s",
				                 (dynCnt > 0u) ? "," : "",
				                 selName);
				if (n > 0) {
					dynOff = (dynOff + (size_t)n < sizeof(dynList))
					    ? dynOff + (size_t)n
					    : sizeof(dynList) - 1u;
				}
			}
			dynCnt++;
		}
	}
	free(methods);
	if (dynCnt > 0u) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: cellular-native CTCellularPlanManager dynamic hooks=%u (%{public}s)",
		       dynCnt,
		       dynList);
	}
	return dynCnt;
}

/* PSUICarrierSpaceManager hooks */
static IMP orig_carrierSpace_capabilities = NULL;

static id
hook_carrierSpace_capabilities(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/* PSUICoreTelephonyDataCache hooks */
static BOOL
hook_dataCache_isCellularDataEnabled_noArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return cellui_is_data_enabled(&st) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_dataCache_isCellularDataEnabled_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return cellui_is_data_enabled(&st) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, ctx) : NO;
}

static void
hook_dataCache_setCellularDataEnabled_noCtx(id self, SEL _cmd, BOOL enabled)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		bool ok = write_cell_data_enabled(enabled ? true : false);
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: PSUICoreTelephonyDataCache %{public}s(%d) ok=%d",
		       sel_getName(_cmd),
		       enabled ? 1 : 0,
		       ok ? 1 : 0);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, BOOL))orig)(self, _cmd, enabled);
	} else {
		[[NSNotificationCenter defaultCenter]
		    postNotificationName:@"PSCellularDataSettingChangedNotification"
		                  object:self];
	}
}

static void
hook_dataCache_setCellularDataEnabled_ctx(id self, SEL _cmd, BOOL enabled, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		bool ok = write_cell_data_enabled(enabled ? true : false);
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: PSUICoreTelephonyDataCache %{public}s(%d) ok=%d",
		       sel_getName(_cmd),
		       enabled ? 1 : 0,
		       ok ? 1 : 0);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, BOOL, id))orig)(self, _cmd, enabled, ctx);
	} else {
		[[NSNotificationCenter defaultCenter]
		    postNotificationName:@"PSCellularDataSettingChangedNotification"
		                  object:self];
	}
}

static BOOL
hook_dataCache_isDataRoamingEnabled_noArg(id self, SEL _cmd)
{
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		return mgr.data_roaming ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_dataCache_isDataRoamingEnabled_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		return mgr.data_roaming ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, ctx) : NO;
}

static void
hook_dataCache_setDataRoamingEnabled_noCtx(id self, SEL _cmd, BOOL enabled)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)write_cell_roaming_enabled(enabled ? true : false);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, BOOL))orig)(self, _cmd, enabled);
	}
}

static void
hook_dataCache_setDataRoamingEnabled_ctx(id self, SEL _cmd, BOOL enabled, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		(void)write_cell_roaming_enabled(enabled ? true : false);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, BOOL, id))orig)(self, _cmd, enabled, ctx);
	}
}

static BOOL
hook_dataCache_isCapable_noArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0 ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_dataCache_isAirplane_noArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return (st.flags & OB_CELL_FLAG_RADIO_ON) == 0 ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static id
hook_dataCache_dataStatus_noArg(id self, SEL _cmd)
{
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	id val = orig ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
	if (val) {
		return val;
	}
	return build_ftm_data_status();
}

static id
hook_dataCache_dataStatus_ctx(id self, SEL _cmd, id ctx)
{
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	id val = orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
	if (val) {
		return val;
	}
	return build_ftm_data_status();
}

/* PSUICoreTelephonyRegistrationCache hooks */
static id
hook_regCache_operatorName_noArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return ftm_operator_name();
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
}

static id
hook_regCache_operatorName_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return ftm_operator_name();
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
}

static id
hook_regCache_regDisplayStatus_ctx(id self, SEL _cmd, id ctx)
{
	id status = build_ftm_reg_display_status();
	if (status) {
		return status;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
}

static long
hook_regCache_regStatusInt_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return (long)cellui_st_reg_status(&st);
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((long (*)(id, SEL, id))orig)(self, _cmd, ctx) : 0L;
}

static id
hook_regCache_getDataStatus_ctx(id self, SEL _cmd, id ctx)
{
	id status = build_ftm_data_status();
	if (status) {
		return status;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
}

static id
hook_regCache_imsStatus_ctx(id self, SEL _cmd, id ctx)
{
	id status = build_ftm_ims_status();
	if (status) {
		return status;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
}

static BOOL
hook_regCache_isIMSRegistered_noArg(id self, SEL _cmd)
{
	struct ob_cell_rf_state rf;
	struct ob_cell_manager_state mgr;
	BOOL hasRf = read_cell_rf_state(&rf) ? YES : NO;
	BOOL hasMgr = read_cell_manager_state_kernel(&mgr) ? YES : NO;
	if (hasRf || hasMgr) {
		return cellui_ims_is_registered(hasRf ? &rf : NULL, hasMgr ? &mgr : NULL) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_regCache_isIMSRegistered_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_rf_state rf;
	struct ob_cell_manager_state mgr;
	BOOL hasRf = read_cell_rf_state(&rf) ? YES : NO;
	BOOL hasMgr = read_cell_manager_state_kernel(&mgr) ? YES : NO;
	if (hasRf || hasMgr) {
		return cellui_ims_is_registered(hasRf ? &rf : NULL, hasMgr ? &mgr : NULL) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, ctx) : NO;
}

static BOOL
hook_regCache_isRegistered_noArg(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return cellui_is_registered(&st) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static BOOL
hook_regCache_isRegistered_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return cellui_is_registered(&st) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, ctx) : NO;
}

static uint8_t ct_rat_pref_current(void);
static id build_supported_max_data_rates(void);
static bool cellui_apply_max_data_rate(long rate);

static long
hook_regCache_maxDataRate_ctx(id self, SEL _cmd, id ctx)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	return cellui_rat_pref_to_max_data_rate(ct_rat_pref_current());
}

static void
hook_regCache_setMaxDataRate_ctx(id self, SEL _cmd, id ctx, long rate)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	(void)cellui_apply_max_data_rate(rate);
}

static void
hook_regCache_setMaxDataRate_int32_ctx(id self, SEL _cmd, id ctx, int rate)
{
	hook_regCache_setMaxDataRate_ctx(self, _cmd, ctx, (long)rate);
}

static id
hook_regCache_supportedDataRates_ctx(id self, SEL _cmd, id ctx)
{
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	id val = orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, ctx) : nil;
	if ([val isKindOfClass:[NSArray class]]) {
		if ([(NSArray *)val count] > 0u) {
			return val;
		}
		return @[ @3, @4 ];
	}
	if (val != nil) {
		SEL ratesSel = NSSelectorFromString(@"rates");
		if ([val respondsToSelector:ratesSel]) {
			id ratesArr = ((id (*)(id, SEL))objc_msgSend)(val, ratesSel);
			if ([ratesArr isKindOfClass:[NSArray class]] && [(NSArray *)ratesArr count] > 0u) {
				return val;
			}
		} else {
			return val;
		}
	}
	id rates = build_supported_max_data_rates();
	return rates ? rates : @[ @3, @4 ];
}

static BOOL
hook_regCache_isInHomeCountry_ctx(id self, SEL _cmd, id ctx)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return (cellui_is_registered(&st) && st.reg_state == OB_CELL_REG_HOME) ? YES : NO;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((BOOL (*)(id, SEL, id))orig)(self, _cmd, ctx) : NO;
}

static id
hook_cbCache_keyCtx(id self, SEL _cmd, id keyOrHier, id ctx)
{
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	id origVal = orig ? ((id (*)(id, SEL, id, id))orig)(self, _cmd, keyOrHier, ctx) : nil;
	NSString *leafKey = nil;
	if ([keyOrHier isKindOfClass:[NSArray class]] && [(NSArray *)keyOrHier count] > 0) {
		id last = [(NSArray *)keyOrHier lastObject];
		if ([last isKindOfClass:[NSString class]]) {
			leafKey = (NSString *)last;
		}
	} else if ([keyOrHier isKindOfClass:[NSString class]]) {
		leafKey = (NSString *)keyOrHier;
	}
	return ct_synthetic_carrier_bundle_value(leafKey, origVal, NULL);
}

static id
hook_cbCache_ctxKey(id self, SEL _cmd, id ctx, id keyOrHier)
{
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	id origVal = orig ? ((id (*)(id, SEL, id, id))orig)(self, _cmd, ctx, keyOrHier) : nil;
	NSString *leafKey = nil;
	if ([keyOrHier isKindOfClass:[NSArray class]] && [(NSArray *)keyOrHier count] > 0) {
		id last = [(NSArray *)keyOrHier lastObject];
		if ([last isKindOfClass:[NSString class]]) {
			leafKey = (NSString *)last;
		}
	} else if ([keyOrHier isKindOfClass:[NSString class]]) {
		leafKey = (NSString *)keyOrHier;
	}
	return ct_synthetic_carrier_bundle_value(leafKey, origVal, NULL);
}

static id
hook_tps_myNumberInfo(id self, SEL _cmd)
{
	id info = build_ftm_phone_number_info();
	if (info) {
		return info;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
}

static id
hook_tps_phoneNumber(id self, SEL _cmd)
{
	NSString *num = cellui_local_msisdn_string(YES);
	if (num) {
		return num;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	return orig ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
}

static void
hook_tps_fetchMyNumberComp(id self, SEL _cmd, id completion)
{
	id info = build_ftm_phone_number_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	IMP orig = cellui_lookup_orig_imp([self class], _cmd);
	if (orig) {
		((void (*)(id, SEL, id))orig)(self, _cmd, completion);
	}
}

static void
install_preferences_cellular_native_hooks(void)
{
	if (cellui_effective_proc_kind() != CELLUI_PROCESS_PREFERENCES) {
		return;
	}
	install_coretelephony_client_hooks();

	Class simCacheCls = NSClassFromString(@"PSSimStatusCache");
	if (simCacheCls) {
		unsigned int cnt = 0u;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"subscriptionContexts"), 2u, '@', (IMP)hook_simCache_subContexts, &orig_simCache_subContexts)) cnt++;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"subscriptionsInUse"), 2u, '@', (IMP)hook_simCache_subsInUse, &orig_simCache_subsInUse)) cnt++;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"currentDataSubscriptionContext"), 2u, '@', (IMP)hook_simCache_curDataCtx, &orig_simCache_curDataCtx)) cnt++;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"activeDataSubscriptionContext"), 2u, '@', (IMP)hook_simCache_actDataCtx, &orig_simCache_actDataCtx)) cnt++;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"defaultVoiceSubscriptionContext"), 2u, '@', (IMP)hook_simCache_defVoiceCtx, &orig_simCache_defVoiceCtx)) cnt++;
		if (cellui_hook_matching_bool(simCacheCls, NSSelectorFromString(@"isSIMMissing"), 2u, (IMP)hook_simCache_isSIMMissing, &orig_simCache_isSIMMissing)) cnt++;
		if (cellui_hook_matching_bool(simCacheCls, NSSelectorFromString(@"isAnySimPresent"), 2u, (IMP)hook_simCache_isAnySimPresent, &orig_simCache_isAnySimPresent)) cnt++;
		if (cellui_hook_matching_bool(simCacheCls, NSSelectorFromString(@"isDualSimCapable"), 2u, (IMP)hook_simCache_isDualSimCapable, &orig_simCache_isDualSimCapable)) cnt++;
		if (cellui_hook_matching_sig(simCacheCls, NSSelectorFromString(@"simStatus:"), 3u, '@', (IMP)hook_simCache_simStatus, &orig_simCache_simStatus)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_SIM_CACHE) & PREF_HOOK_SIM_CACHE) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed PSSimStatusCache (hooks=%u)", cnt);
		}
	}

	Class planItemCls = NSClassFromString(@"CTCellularPlanItem");
	if (planItemCls) {
		unsigned int cnt = 0u;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"carrierName"), 2u, '@', (IMP)hook_planItem_carrierName, &orig_planItem_carrierName)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"userLabel"), 2u, '@', (IMP)hook_planItem_userLabel, &orig_planItem_userLabel)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"label"), 2u, '@', (IMP)hook_planItem_label, &orig_planItem_label)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"uuid"), 2u, '@', (IMP)hook_planItem_uuid, &orig_planItem_uuid)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"iccid"), 2u, '@', (IMP)hook_planItem_iccid, &orig_planItem_iccid)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"phoneNumber"), 2u, '@', (IMP)hook_planItem_phoneNumber, &orig_planItem_phoneNumber)) cnt++;
		if (cellui_hook_matching_sig(planItemCls, NSSelectorFromString(@"plan"), 2u, '@', (IMP)hook_planItem_plan, &orig_planItem_plan)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isSelected"), 2u, (IMP)hook_planItem_isSelected, &orig_planItem_isSelected)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isSimStateValid"), 2u, (IMP)hook_planItem_isSimStateValid, &orig_planItem_isSimStateValid)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isBackedByCellularPlan"), 2u, (IMP)hook_planItem_isBackedByCellularPlan, &orig_planItem_isBackedByCellularPlan)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isActiveDataPlan"), 2u, (IMP)hook_planItem_isActiveDataPlan, &orig_planItem_isActiveDataPlan)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isInstalling"), 2u, (IMP)hook_planItem_isInstalling, &orig_planItem_isInstalling)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"shouldDisplay"), 2u, (IMP)hook_planItem_shouldDisplay, &orig_planItem_shouldDisplay)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isSelectable"), 2u, (IMP)hook_planItem_isSelectable, &orig_planItem_isSelectable)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isTransferred"), 2u, (IMP)hook_planItem_isTransferred, &orig_planItem_isTransferred)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isLocalTransfer"), 2u, (IMP)hook_planItem_isLocalTransfer, &orig_planItem_isLocalTransfer)) cnt++;
		if (cellui_hook_matching_bool(planItemCls, NSSelectorFromString(@"isCheckingCellularConnectivity"), 2u, (IMP)hook_planItem_isCheckingCellularConnectivity, &orig_planItem_isCheckingCellularConnectivity)) cnt++;
		if (cellui_hook_matching_int(planItemCls, NSSelectorFromString(@"type"), 2u, (IMP)hook_planItem_type, &orig_planItem_type)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_PLAN_ITEM) & PREF_HOOK_PLAN_ITEM) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed CTCellularPlanItem (hooks=%u)", cnt);
		}
	}

	Class planMgrCls = NSClassFromString(@"PSUICellularPlanManagerCache");
	if (planMgrCls) {
		unsigned int cnt = 0u;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"planItems"), 2u, '@', (IMP)hook_planMgr_planItems, &orig_planMgr_planItems)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"danglingPlanItems"), 2u, '@', (IMP)hook_planMgr_danglingPlanItems, &orig_planMgr_danglingPlanItems)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"embeddedPlanItems"), 2u, '@', (IMP)hook_planMgr_embeddedPlanItems, &orig_planMgr_embeddedPlanItems)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"selectedPlanItem"), 2u, '@', (IMP)hook_planMgr_selectedPlanItem, &orig_planMgr_selectedPlanItem)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"selectedPlanItemForData"), 2u, '@', (IMP)hook_planMgr_selectedPlanItemForData, &orig_planMgr_selectedPlanItemForData)) cnt++;
		if (cellui_hook_matching_sig_arg(planMgrCls, NSSelectorFromString(@"planFromReference:"), 3u, '@', "@", (IMP)hook_planMgr_planFromReference, &orig_planMgr_planFromReference)) cnt++;
		if (cellui_hook_matching_sig_arg(planMgrCls, NSSelectorFromString(@"planFromReferenceSafe:"), 3u, '@', "@", (IMP)hook_planMgr_planFromReference, &orig_planMgr_planFromReferenceSafe)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowPlanSection:"), 3u, (IMP)hook_planMgr_shouldShowPlanSection, &orig_planMgr_shouldShowPlanSection)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowPlanSection"), 2u, (IMP)hook_planMgr_shouldShowPlanSectionNoArg, &orig_planMgr_shouldShowPlanSectionNoArg)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowPlanSelector"), 2u, (IMP)hook_planMgr_shouldShowPlanSelector, &orig_planMgr_shouldShowPlanSelector)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowData:"), 3u, (IMP)hook_planMgr_shouldShowDataCtx, &orig_planMgr_shouldShowDataCtx)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowData"), 2u, (IMP)hook_planMgr_shouldShowData, &orig_planMgr_shouldShowData)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowNoSIMsOrActivatePlansUI"), 2u, (IMP)hook_planMgr_shouldShowNoSIMs, &orig_planMgr_shouldShowNoSIMs)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowAccountSetup"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_shouldShowAccountSetup)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowAddPlan"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_shouldShowAddPlan)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"shouldShowAddPlanButton"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_shouldShowAddPlanButton)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isAnyPlanActivating"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isAnyPlanActivating)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isSelectedPlanActivating"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isSelectedPlanActivating)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isCarrierItemBeingFetched"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isCarrierItemBeingFetched)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isAnyLocalFlowTypeSupported"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isAnyLocalFlowTypeSupported)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isWebUIFlowSupported"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isWebUIFlowSupported)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isActivationCodeFlowSupported"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isActivationCodeFlowSupported)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isCarrierItemFlowSupported"), 2u, (IMP)hook_planMgr_returnNO, &orig_planMgr_isCarrierItemFlowSupported)) cnt++;
		if (cellui_hook_matching_bool(planMgrCls, NSSelectorFromString(@"isMultipleDataPlanSupportAvailable"), 2u, (IMP)hook_planMgr_isMultiDataPlanAvail, &orig_planMgr_isMultiDataPlanAvail)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"didSelectPlanForData:"), 3u, 'v', (IMP)hook_planMgr_didSelectPlanForData, &orig_planMgr_didSelectPlanForData)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"setSelectedPlanItem:"), 3u, 'v', (IMP)hook_planMgr_setSelectedPlanItem, &orig_planMgr_setSelectedPlanItem)) cnt++;
		if (cellui_hook_matching_sig(planMgrCls, NSSelectorFromString(@"setSelectedPlanItemForData:"), 3u, 'v', (IMP)hook_planMgr_setSelectedPlanItemForData, &orig_planMgr_setSelectedPlanItemForData)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_PLAN_MGR) & PREF_HOOK_PLAN_MGR) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed PSUICellularPlanManagerCache (hooks=%u)", cnt);
		}
	}

	Class ctPlanMgrCls = NSClassFromString(@"CTCellularPlanManager");
	if (ctPlanMgrCls) {
		unsigned int cnt = 0u;
		unsigned int mask = 0u;
		if (cellui_hook_matching_sig_arg(ctPlanMgrCls, NSSelectorFromString(@"planItemsWithCompletion:"), 3u, 'v', "@?", (IMP)hook_ctPlanMgr_planItemsWithComp, &orig_ctPlanMgr_planItemsWithComp)) { cnt++; mask |= 1u << 0; }
		if (cellui_hook_matching_sig_arg(ctPlanMgrCls, NSSelectorFromString(@"planItemsShouldUpdate:completion:"), 4u, 'v', "@?", (IMP)hook_ctPlanMgr_planItemsShouldUpdateComp, &orig_ctPlanMgr_planItemsShouldUpdateComp)) { cnt++; mask |= 1u << 1; }
		if (cellui_hook_matching_sig_arg(ctPlanMgrCls, NSSelectorFromString(@"danglingPlanItemsShouldUpdate:completion:"), 4u, 'v', "@?", (IMP)hook_ctPlanMgr_danglingPlanItemsShouldUpdateComp, &orig_ctPlanMgr_danglingPlanItemsShouldUpdateComp)) { cnt++; mask |= 1u << 2; }
		if (cellui_hook_matching_sig_arg(ctPlanMgrCls, NSSelectorFromString(@"didSelectPlanItem:isEnable:completion:"), 5u, 'v', "@?", (IMP)hook_ctPlanMgr_didSelectPlanItemComp, &orig_ctPlanMgr_didSelectPlanItemComp)) { cnt++; mask |= 1u << 3; }
		if (cellui_hook_matching_sig_arg(ctPlanMgrCls, NSSelectorFromString(@"didSelectPlanForData:completion:"), 4u, 'v', "@?", (IMP)hook_ctPlanMgr_didSelectPlanForDataComp, &orig_ctPlanMgr_didSelectPlanForDataComp)) { cnt++; mask |= 1u << 4; }
		/* Synchronous fetch selectors used by PSUICellularPlanManagerCache _fetchPlanItemsIfNeeded */
		if (cellui_install_variant_hook(ctPlanMgrCls, "planItemsShouldUpdate:", CELLUI_VAR_SIG, 3u, '@', "Bc", "Bc", (IMP)hook_ctPlanMgr_syncPlanItemsShouldUpdate)) { cnt++; mask |= 1u << 5; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "danglingPlanItemsShouldUpdate:", CELLUI_VAR_SIG, 3u, '@', "Bc", "Bc", (IMP)hook_ctPlanMgr_syncEmptyItemsShouldUpdate)) { cnt++; mask |= 1u << 6; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "embeddedPlanItemsShouldUpdate:", CELLUI_VAR_SIG, 3u, '@', "Bc", "Bc", (IMP)hook_ctPlanMgr_syncEsimItemsShouldUpdate)) { cnt++; mask |= 1u << 7; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "planItemsWithError:", CELLUI_VAR_SIG, 3u, '@', "^", "^", (IMP)hook_ctPlanMgr_syncPlanItemsWithError)) { cnt++; mask |= 1u << 8; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "danglingPlanItemsWithError:", CELLUI_VAR_SIG, 3u, '@', "^", "^", (IMP)hook_ctPlanMgr_syncEmptyItemsWithError)) { cnt++; mask |= 1u << 9; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "embeddedPlanItemsWithError:", CELLUI_VAR_SIG, 3u, '@', "^", "^", (IMP)hook_ctPlanMgr_syncEsimItemsWithError)) { cnt++; mask |= 1u << 10; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "planItems", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_ctPlanMgr_syncPlanItems)) { cnt++; mask |= 1u << 11; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "danglingPlanItems", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_ctPlanMgr_syncEmptyItems)) { cnt++; mask |= 1u << 12; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "embeddedPlanItems", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_ctPlanMgr_syncEsimItems)) { cnt++; mask |= 1u << 13; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "plansPendingTransfer", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_ctPlanMgr_syncEmptyItems)) { cnt++; mask |= 1u << 14; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "plansPendingTransferWithError:", CELLUI_VAR_SIG, 3u, '@', "^", "^", (IMP)hook_ctPlanMgr_syncEmptyItemsWithError)) { cnt++; mask |= 1u << 15; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "plansPendingTransferShouldUpdate:", CELLUI_VAR_SIG, 3u, '@', "Bc", "Bc", (IMP)hook_ctPlanMgr_syncEmptyItemsShouldUpdate)) { cnt++; mask |= 1u << 16; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "plansPendingTransferWithCompletion:", CELLUI_VAR_SIG, 3u, 'v', "@?", "@?", (IMP)hook_ctPlanMgr_emptyItemsComp)) { cnt++; mask |= 1u << 17; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "plansPendingTransferShouldUpdate:completion:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@?", (IMP)hook_ctPlanMgr_danglingPlanItemsShouldUpdateComp)) { cnt++; mask |= 1u << 18; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "getSupportedFlowTypes", CELLUI_VAR_INT, 2u, '\0', NULL, NULL, (IMP)hook_ctPlanMgr_supportedFlowsInt)) { cnt++; mask |= 1u << 19; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "supportedFlowTypes", CELLUI_VAR_INT, 2u, '\0', NULL, NULL, (IMP)hook_ctPlanMgr_supportedFlowsInt)) { cnt++; mask |= 1u << 20; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "getSupportedFlowTypesWithError:", CELLUI_VAR_INT, 3u, '\0', "^", "^", (IMP)hook_ctPlanMgr_supportedFlowsErrInt)) { cnt++; mask |= 1u << 21; }
		if (cellui_install_variant_hook(ctPlanMgrCls, "supportedFlowTypesWithError:", CELLUI_VAR_INT, 3u, '\0', "^", "^", (IMP)hook_ctPlanMgr_supportedFlowsErrInt)) { cnt++; mask |= 1u << 22; }
		cnt += install_ct_plan_mgr_dynamic_hooks(ctPlanMgrCls);
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_CT_PLAN_MGR) & PREF_HOOK_CT_PLAN_MGR) == 0u) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: cellular-native installed CTCellularPlanManager (hooks=%u mask=0x%x)",
			       cnt,
			       mask);
		}
	}

	Class carrierSpaceCls = NSClassFromString(@"PSUICarrierSpaceManager");
	if (carrierSpaceCls) {
		unsigned int cnt = 0u;
		if (cellui_hook_matching_sig(carrierSpaceCls, NSSelectorFromString(@"capabilities"), 2u, '@', (IMP)hook_carrierSpace_capabilities, &orig_carrierSpace_capabilities)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_CARRIER_SPACE) & PREF_HOOK_CARRIER_SPACE) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed PSUICarrierSpaceManager (hooks=%u)", cnt);
		}
	}

	Class dataCacheCls = NSClassFromString(@"PSUICoreTelephonyDataCache");
	if (dataCacheCls) {
		unsigned int cnt = 0u;
		unsigned int mask = 0u;
		if (cellui_install_variant_hook(dataCacheCls, "isCellularDataEnabled", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isCellularDataEnabled_noArg)) { cnt++; mask |= 1u << 0; }
		if (cellui_install_variant_hook(dataCacheCls, "cellularDataEnabled", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isCellularDataEnabled_noArg)) { cnt++; mask |= 1u << 1; }
		if (cellui_install_variant_hook(dataCacheCls, "isCellularDataEnabled:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isCellularDataEnabled_ctx)) { cnt++; mask |= 1u << 2; }
		if (cellui_install_variant_hook(dataCacheCls, "isCellularDataEnabledForContext:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isCellularDataEnabled_ctx)) { cnt++; mask |= 1u << 3; }
		if (cellui_install_variant_hook(dataCacheCls, "setCellularDataEnabled:", CELLUI_VAR_SIG, 3u, 'v', "Bc", "Bc", (IMP)hook_dataCache_setCellularDataEnabled_noCtx)) { cnt++; mask |= 1u << 4; }
		if (cellui_install_variant_hook(dataCacheCls, "setCellularDataEnabled:forContext:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@", (IMP)hook_dataCache_setCellularDataEnabled_ctx)) { cnt++; mask |= 1u << 5; }
		if (cellui_install_variant_hook(dataCacheCls, "setCellularDataEnabled:forSubscriptionContext:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@", (IMP)hook_dataCache_setCellularDataEnabled_ctx)) { cnt++; mask |= 1u << 6; }
		if (cellui_install_variant_hook(dataCacheCls, "isDataRoamingEnabled", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isDataRoamingEnabled_noArg)) { cnt++; mask |= 1u << 7; }
		if (cellui_install_variant_hook(dataCacheCls, "dataRoamingEnabled", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isDataRoamingEnabled_noArg)) { cnt++; mask |= 1u << 8; }
		if (cellui_install_variant_hook(dataCacheCls, "isDataRoamingEnabled:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 9; }
		if (cellui_install_variant_hook(dataCacheCls, "isDataRoamingEnabledForContext:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 10; }
		if (cellui_install_variant_hook(dataCacheCls, "isUserDataRoamingEnabled:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 11; }
		if (cellui_install_variant_hook(dataCacheCls, "getDataRoamingEnabled:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_dataCache_isDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 12; }
		if (cellui_install_variant_hook(dataCacheCls, "setDataRoamingEnabled:", CELLUI_VAR_SIG, 3u, 'v', "Bc", "Bc", (IMP)hook_dataCache_setDataRoamingEnabled_noCtx)) { cnt++; mask |= 1u << 13; }
		if (cellui_install_variant_hook(dataCacheCls, "setDataRoamingEnabled:forSubscriptionContext:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@", (IMP)hook_dataCache_setDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 14; }
		if (cellui_install_variant_hook(dataCacheCls, "setDataRoamingEnabled:forContext:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@", (IMP)hook_dataCache_setDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 15; }
		if (cellui_install_variant_hook(dataCacheCls, "setDataRoamingEnabled:context:", CELLUI_VAR_SIG, 4u, 'v', "Bc", "@", (IMP)hook_dataCache_setDataRoamingEnabled_ctx)) { cnt++; mask |= 1u << 16; }
		if (cellui_install_variant_hook(dataCacheCls, "dataStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_dataCache_dataStatus_ctx)) { cnt++; mask |= 1u << 17; }
		if (cellui_install_variant_hook(dataCacheCls, "dataStatusForContext:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_dataCache_dataStatus_ctx)) { cnt++; mask |= 1u << 18; }
		if (cellui_install_variant_hook(dataCacheCls, "getDataStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_dataCache_dataStatus_ctx)) { cnt++; mask |= 1u << 19; }
		if (cellui_install_variant_hook(dataCacheCls, "dataStatus", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_dataCache_dataStatus_noArg)) { cnt++; mask |= 1u << 20; }
		if (cellui_install_variant_hook(dataCacheCls, "isCellularDataCapable", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isCapable_noArg)) { cnt++; mask |= 1u << 21; }
		if (cellui_install_variant_hook(dataCacheCls, "isAirplaneModeEnabled", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_dataCache_isAirplane_noArg)) { cnt++; mask |= 1u << 22; }
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_DATA_CACHE) & PREF_HOOK_DATA_CACHE) == 0u) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: cellular-native installed PSUICoreTelephonyDataCache (hooks=%u mask=0x%x)",
			       cnt,
			       mask);
		}
	}

	Class regCacheCls = NSClassFromString(@"PSUICoreTelephonyRegistrationCache");
	if (regCacheCls) {
		unsigned int cnt = 0u;
		unsigned int mask = 0u;
		if (cellui_install_variant_hook(regCacheCls, "operatorName:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_operatorName_ctx)) { cnt++; mask |= 1u << 0; }
		if (cellui_install_variant_hook(regCacheCls, "localizedOperatorName:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_operatorName_ctx)) { cnt++; mask |= 1u << 1; }
		if (cellui_install_variant_hook(regCacheCls, "operatorNameForContext:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_operatorName_ctx)) { cnt++; mask |= 1u << 2; }
		if (cellui_install_variant_hook(regCacheCls, "operatorName", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_regCache_operatorName_noArg)) { cnt++; mask |= 1u << 3; }
		if (cellui_install_variant_hook(regCacheCls, "registrationDisplayStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_regDisplayStatus_ctx)) { cnt++; mask |= 1u << 4; }
		if (cellui_install_variant_hook(regCacheCls, "registrationDisplayStatusForContext:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_regDisplayStatus_ctx)) { cnt++; mask |= 1u << 5; }
		if (cellui_install_variant_hook(regCacheCls, "copyRegistrationDisplayStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_regDisplayStatus_ctx)) { cnt++; mask |= 1u << 6; }
		if (cellui_install_variant_hook(regCacheCls, "registrationStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_regDisplayStatus_ctx)) { cnt++; mask |= 1u << 7; }
		if (cellui_install_variant_hook(regCacheCls, "registrationStatusForContext:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_regDisplayStatus_ctx)) { cnt++; mask |= 1u << 8; }
		if (cellui_install_variant_hook(regCacheCls, "registrationStatus:", CELLUI_VAR_INT, 3u, '\0', "@", "@", (IMP)hook_regCache_regStatusInt_ctx)) { cnt++; mask |= 1u << 9; }
		if (cellui_install_variant_hook(regCacheCls, "registrationStatusForContext:", CELLUI_VAR_INT, 3u, '\0', "@", "@", (IMP)hook_regCache_regStatusInt_ctx)) { cnt++; mask |= 1u << 10; }
		if (cellui_install_variant_hook(regCacheCls, "getDataStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_getDataStatus_ctx)) { cnt++; mask |= 1u << 11; }
		if (cellui_install_variant_hook(regCacheCls, "dataStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_getDataStatus_ctx)) { cnt++; mask |= 1u << 12; }
		if (cellui_install_variant_hook(regCacheCls, "dataStatusForContext:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_getDataStatus_ctx)) { cnt++; mask |= 1u << 13; }
		if (cellui_install_variant_hook(regCacheCls, "imsStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_imsStatus_ctx)) { cnt++; mask |= 1u << 14; }
		if (cellui_install_variant_hook(regCacheCls, "imsRegistrationStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_imsStatus_ctx)) { cnt++; mask |= 1u << 15; }
		if (cellui_install_variant_hook(regCacheCls, "IMSRegistrationStatus:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_imsStatus_ctx)) { cnt++; mask |= 1u << 16; }
		if (cellui_install_variant_hook(regCacheCls, "isIMSRegistered:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_regCache_isIMSRegistered_ctx)) { cnt++; mask |= 1u << 17; }
		if (cellui_install_variant_hook(regCacheCls, "isIMSRegisteredForContext:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_regCache_isIMSRegistered_ctx)) { cnt++; mask |= 1u << 22; }
		if (cellui_install_variant_hook(regCacheCls, "isIMSRegistered", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_regCache_isIMSRegistered_noArg)) { cnt++; mask |= 1u << 23; }
		if (cellui_install_variant_hook(regCacheCls, "isRegistered:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_regCache_isRegistered_ctx)) { cnt++; mask |= 1u << 18; }
		if (cellui_install_variant_hook(regCacheCls, "isRegisteredForContext:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_regCache_isRegistered_ctx)) { cnt++; mask |= 1u << 19; }
		if (cellui_install_variant_hook(regCacheCls, "isRegistered", CELLUI_VAR_BOOL, 2u, '\0', NULL, NULL, (IMP)hook_regCache_isRegistered_noArg)) { cnt++; mask |= 1u << 20; }
		if (cellui_install_variant_hook(regCacheCls, "isInHomeCountry:", CELLUI_VAR_BOOL, 3u, '\0', "@", "@", (IMP)hook_regCache_isInHomeCountry_ctx)) { cnt++; mask |= 1u << 21; }
		if (cellui_install_variant_hook(regCacheCls, "maxDataRate:", CELLUI_VAR_INT, 3u, '\0', "@", "@", (IMP)hook_regCache_maxDataRate_ctx)) { cnt++; mask |= 1u << 24; }
		SEL setMaxRateRegSel = NSSelectorFromString(@"setMaxDataRate:dataRate:");
		Method setMaxRateRegM = class_getInstanceMethod(regCacheCls, setMaxRateRegSel);
		IMP setMaxRateRegImp = (IMP)hook_regCache_setMaxDataRate_ctx;
		if (setMaxRateRegM && method_getNumberOfArguments(setMaxRateRegM) == 4u) {
			char arg3Type[16] = { 0 };
			method_getArgumentType(setMaxRateRegM, 3u, arg3Type, sizeof(arg3Type));
			if (arg3Type[0] == 'i' || arg3Type[0] == 'I') {
				setMaxRateRegImp = (IMP)hook_regCache_setMaxDataRate_int32_ctx;
			}
		}
		if (cellui_install_variant_hook(regCacheCls, "setMaxDataRate:dataRate:", CELLUI_VAR_SIG, 4u, 'v', "@", "qilQIL", setMaxRateRegImp)) { cnt++; mask |= 1u << 25; }
		if (cellui_install_variant_hook(regCacheCls, "supportedDataRates:", CELLUI_VAR_SIG, 3u, '@', "@", "@", (IMP)hook_regCache_supportedDataRates_ctx)) { cnt++; mask |= 1u << 26; }
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_REG_CACHE) & PREF_HOOK_REG_CACHE) == 0u) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: cellular-native installed PSUICoreTelephonyRegistrationCache (hooks=%u mask=0x%x)",
			       cnt,
			       mask);
		}
	}

	Class notifCls = [NSNotificationCenter class];
	if (notifCls && (atomic_load(&g_prefs_hooks_mask) & PREF_HOOK_NOTIF_CENTER) == 0u) {
		if (cellui_hook_matching_sig(
		        notifCls,
		        NSSelectorFromString(@"postNotificationName:object:userInfo:"),
		        5u,
		        'v',
		        (IMP)hook_notifCenter_postNameObjUserInfo,
		        &orig_notifCenter_postNameObjUserInfo)) {
			atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_NOTIF_CENTER);
		}
	}

	Class cbCacheCls = NSClassFromString(@"PSUICoreTelephonyCarrierBundleCache");
	if (cbCacheCls) {
		unsigned int cnt = 0u;
		if (cellui_install_variant_hook(cbCacheCls, "objectForKeyHierarchy:subscriptionContext:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_keyCtx)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValueForKeyHierarchy:subscriptionContext:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_keyCtx)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValue:forContext:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_keyCtx)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValue:context:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_keyCtx)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValueForKey:context:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_keyCtx)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValueForContext:key:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_ctxKey)) cnt++;
		if (cellui_install_variant_hook(cbCacheCls, "carrierBundleValue:key:", CELLUI_VAR_SIG, 4u, '@', "@", "@", (IMP)hook_cbCache_ctxKey)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_CB_CACHE) & PREF_HOOK_CB_CACHE) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed PSUICoreTelephonyCarrierBundleCache (hooks=%u)", cnt);
		}
	}

	Class tpsCls = NSClassFromString(@"TPSPhonebookTelephonyController");
	if (tpsCls) {
		unsigned int cnt = 0u;
		if (cellui_install_variant_hook(tpsCls, "myNumberInfo", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_tps_myNumberInfo)) cnt++;
		if (cellui_install_variant_hook(tpsCls, "phonebookEntry", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_tps_myNumberInfo)) cnt++;
		if (cellui_install_variant_hook(tpsCls, "phoneNumber", CELLUI_VAR_SIG, 2u, '@', NULL, NULL, (IMP)hook_tps_phoneNumber)) cnt++;
		if (cellui_install_variant_hook(tpsCls, "fetchMyNumberWithCompletion:", CELLUI_VAR_SIG, 3u, 'v', "@?", "@?", (IMP)hook_tps_fetchMyNumberComp)) cnt++;
		if (cnt > 0u && (atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_PHONEBOOK) & PREF_HOOK_PHONEBOOK) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: cellular-native installed TPSPhonebookTelephonyController (hooks=%u)", cnt);
		}
	}
}

typedef struct {
	double x;
	double y;
	double width;
	double height;
} CellUIRect;

static BOOL
cellui_specifier_is_data_options(id spec)
{
	if (!spec) {
		return NO;
	}
	NSString *ident = cellui_specifier_id(spec);
	if (ident &&
	    ([ident rangeOfString:@"DATA_OPTIONS" options:NSCaseInsensitiveSearch].location != NSNotFound ||
	     [ident rangeOfString:@"CELLULAR_DATA_OPTIONS" options:NSCaseInsensitiveSearch].location != NSNotFound)) {
		return YES;
	}
	NSString *name = cellui_specifier_name(spec);
	if (name &&
	    ([name isEqualToString:@"Cellular Data Options"] ||
	     [name isEqualToString:@"Mobile Data Options"])) {
		return YES;
	}
	@try {
		SEL detSel = NSSelectorFromString(@"detailControllerClass");
		if ([spec respondsToSelector:detSel]) {
			Class detCls = ((Class(*)(id, SEL))objc_msgSend)(spec, detSel);
			if (detCls && [NSStringFromClass(detCls) containsString:@"DataOptions"]) {
				return YES;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static void
cellui_log_cellular_specifiers_once(id controller, NSArray *specs, const char *tag)
{
	if (!controller || ![specs isKindOfClass:[NSArray class]] || specs.count == 0) {
		return;
	}
	static atomic_uint loggedMask = 0;
	unsigned int bit = (tag && strcmp(tag, "DataOptions") == 0) ? 2u : 1u;
	if ((atomic_fetch_or(&loggedMask, bit) & bit) != 0u) {
		return;
	}
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: %{public}s specifiers count=%lu",
	       tag ? tag : "Cellular",
	       (unsigned long)specs.count);
}

static id
hook_cellularController_specifiers(id self, SEL _cmd)
{
	struct ob_cell_state st;
	BOOL hasState = read_cell_state(&st) ? YES : NO;
	if (cellui_custom_cellular_ui_is_enabled() && hasState) {
		@try {
			return build_and_cache_cellular_specifiers(self);
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	id specs = orig_cellularController_specifiers
	    ? ((id (*)(id, SEL))orig_cellularController_specifiers)(self, _cmd)
	    : nil;
	if (hasState && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0 && [specs isKindOfClass:[NSArray class]]) {
		@try {
			for (id sp in (NSArray *)specs) {
				if (cellui_specifier_is_data_options(sp) && cellui_is_data_enabled(&st)) {
					specifier_set_enabled(sp, YES);
				}
			}
			cellui_log_cellular_specifiers_once(self, (NSArray *)specs, "PSUICellularController");
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	return specs;
}

static id
hook_dataOptionsController_specifiers(id self, SEL _cmd)
{
	id specs = orig_dataOptionsController_specifiers
	    ? ((id (*)(id, SEL))orig_dataOptionsController_specifiers)(self, _cmd)
	    : nil;
	struct ob_cell_state st;
	if (read_cell_state(&st) && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0 &&
	    [specs isKindOfClass:[NSArray class]]) {
		@try {
			for (id sp in (NSArray *)specs) {
				NSString *ident = cellui_specifier_id(sp);
				if (ident &&
				    ([ident rangeOfString:@"ROAMING" options:NSCaseInsensitiveSearch].location != NSNotFound ||
				     [ident rangeOfString:@"RAT" options:NSCaseInsensitiveSearch].location != NSNotFound ||
				     [ident rangeOfString:@"VOICE" options:NSCaseInsensitiveSearch].location != NSNotFound ||
				     [ident rangeOfString:@"DATA_MODE" options:NSCaseInsensitiveSearch].location != NSNotFound)) {
					specifier_set_enabled(sp, YES);
				}
			}
			cellui_log_cellular_specifiers_once(self, (NSArray *)specs, "DataOptions");
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	return specs;
}

static id
hook_aboutController_specifiers(id self, SEL _cmd)
{
	id specs = orig_aboutController_specifiers
	    ? ((id(*)(id, SEL))orig_aboutController_specifiers)(self, _cmd)
	    : nil;
	@try {
		return inject_about_specifiers(self, specs, YES);
	} @catch (NSException *ex) {
		(void)ex;
	}
	return specs;
}

static id
hook_aboutDataSource_specifiers(id self, SEL _cmd, id specifier, id observer)
{
	id specs = orig_aboutDataSource_specifiers
	    ? ((id(*)(id, SEL, id, id))orig_aboutDataSource_specifiers)(self, _cmd, specifier, observer)
	    : nil;
	@try {
		return inject_about_specifiers(self, specs, NO);
	} @catch (NSException *ex) {
		(void)ex;
	}
	return specs;
}

static id
hook_listController_specifiers(id self, SEL _cmd)
{
	NSString *clsName = NSStringFromClass([self class]);
	struct ob_cell_state st;
	if (cellui_custom_cellular_ui_is_enabled() &&
	    [clsName isEqualToString:@"PSUICellularController"] && read_cell_state(&st)) {
		@try {
			return build_and_cache_cellular_specifiers(self);
		} @catch (NSException *ex) {
			(void)ex;
		}
	}

	id specs = orig_listController_specifiers
	    ? ((id(*)(id, SEL))orig_listController_specifiers)(self, _cmd)
	    : nil;
	if (![specs isKindOfClass:[NSArray class]]) {
		return specs;
	}
	if (!read_cell_state(&st)) {
		return specs;
	}

	@try {
		if ([clsName containsString:@"About"]) {
			return inject_about_specifiers(self, specs, YES);
		}
		if (cellui_custom_cellular_ui_is_enabled() &&
		    [clsName containsString:@"PrefsListController"] &&
		    (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
			ensure_cellui_target_methods([self class]);
			SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
			NSMutableArray *arr = [specs mutableCopy];
			BOOL hasCell = NO;
			NSUInteger insertAt = arr.count;
			for (NSUInteger i = 0; i < arr.count; i++) {
				NSString *ident = cellui_specifier_id(arr[i]);
				if ([ident isEqualToString:@"MOBILE_DATA_SETTINGS_ID"] ||
				    [ident isEqualToString:@"ONEIOS_CELL_ROOT"]) {
					hasCell = YES;
					break;
				}
				if ([ident isEqualToString:@"BLUETOOTH"]) {
					insertAt = i + 1;
				}
			}
			if (!hasCell) {
				Class detailCls = ensure_cell_detail_controller_class();
				if (detailCls) {
					/* cell = 2 is PSLinkListCell */
					id cellSp = make_cellui_specifier(
					    @"Cellular", @"ONEIOS_CELL_ROOT", self, NULL, valSel, detailCls, 2L);
					if (cellSp) {
						[arr insertObject:cellSp atIndex:insertAt];
						Ivar iv = class_getInstanceVariable([self class], "_specifiers");
						if (iv) {
							object_setIvar(self, iv, arr);
						}
						return arr;
					}
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return specs;
}

static void
install_preferences_dynamic_hooks(void)
{
	if (cellui_effective_proc_kind() != CELLUI_PROCESS_PREFERENCES) {
		return;
	}
	ensure_prefs_hooks_mutex_init();
	pthread_mutex_lock(&g_prefs_hooks_mutex);
	@autoreleasepool {
		@try {
			SEL specSel = NSSelectorFromString(@"specifiers");
			Class listCls = NSClassFromString(@"PSListController");
			if (listCls &&
			    cellui_hook_method_own(listCls, specSel, (IMP)hook_listController_specifiers, &orig_listController_specifiers)) {
				if ((atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_LIST) & PREF_HOOK_LIST) == 0u) {
					os_log(OS_LOG_DEFAULT, "oneios-cellui: hooked PSListController -specifiers");
				}
			}

			Class specCls = NSClassFromString(@"PSSpecifier");
			if (specCls) {
				(void)cellui_hook_id_getter_method(
				    specCls,
				    NSSelectorFromString(@"performGetter"),
				    2u,
				    (IMP)hook_specifier_performGetter,
				    &orig_specifier_performGetter,
				    PREF_HOOK_SPEC_GETTER,
				    "PSSpecifier -performGetter");
			}

			Class cellCls = NSClassFromString(@"PSUICellularController");
			if (cellCls &&
			    cellui_hook_method_own(
			        cellCls, specSel, (IMP)hook_cellularController_specifiers, &orig_cellularController_specifiers)) {
				if ((atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_CELLULAR) & PREF_HOOK_CELLULAR) == 0u) {
					os_log(OS_LOG_DEFAULT,
					       "oneios-cellui: hooked PSUICellularController -specifiers (%{public}s)",
					       cellui_custom_cellular_ui_is_enabled() ? "custom override" : "native mode");
				}
			}

			Class dataOptsCls = NSClassFromString(@"PSUICellularDataOptionsController");
			if (dataOptsCls &&
			    cellui_hook_matching_sig(
			        dataOptsCls, specSel, 2u, '@', (IMP)hook_dataOptionsController_specifiers, &orig_dataOptionsController_specifiers)) {
				if ((atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_DATA_OPTIONS) & PREF_HOOK_DATA_OPTIONS) == 0u) {
					os_log(OS_LOG_DEFAULT, "oneios-cellui: hooked PSUICellularDataOptionsController -specifiers");
				}
			}

			install_preferences_cellular_native_hooks();

			Class aboutDsCls = NSClassFromString(@"PSGAboutDataSource");
			SEL dsSel = NSSelectorFromString(@"specifiersForSpecifier:observer:");
			if (aboutDsCls &&
			    cellui_hook_method_own(
			        aboutDsCls, dsSel, (IMP)hook_aboutDataSource_specifiers, &orig_aboutDataSource_specifiers)) {
				if ((atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_ABOUT_DS) & PREF_HOOK_ABOUT_DS) == 0u) {
					os_log(OS_LOG_DEFAULT,
					       "oneios-cellui: hooked PSGAboutDataSource -specifiersForSpecifier:observer:");
				}
			}
			if (aboutDsCls) {
				(void)cellui_hook_id_getter_method(
				    aboutDsCls,
				    NSSelectorFromString(@"valueForSpecifier:"),
				    3u,
				    (IMP)hook_aboutDataSource_valueForSpecifier,
				    &orig_aboutDataSource_valueForSpecifier,
				    PREF_HOOK_ABOUT_VAL,
				    "PSGAboutDataSource -valueForSpecifier:");
				(void)cellui_hook_id_getter_method(
				    aboutDsCls,
				    NSSelectorFromString(@"_carrierVersion:"),
				    3u,
				    (IMP)hook_aboutDataSource_carrierVersion,
				    &orig_aboutDataSource_carrierVersion,
				    PREF_HOOK_ABOUT_CARRIER_VER,
				    "PSGAboutDataSource -_carrierVersion:");
			}

			Class aboutCls = NSClassFromString(@"PSGAboutController");
			if (aboutCls && cellui_class_implements_own_method(aboutCls, specSel) &&
			    cellui_hook_method_own(
			        aboutCls, specSel, (IMP)hook_aboutController_specifiers, &orig_aboutController_specifiers)) {
				if ((atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_ABOUT_CTRL) & PREF_HOOK_ABOUT_CTRL) == 0u) {
					os_log(OS_LOG_DEFAULT, "oneios-cellui: hooked PSGAboutController -specifiers");
				}
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	pthread_mutex_unlock(&g_prefs_hooks_mutex);
}

static void
preferences_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	const unsigned int desired =
	    PREF_HOOK_LIST | PREF_HOOK_CELLULAR | PREF_HOOK_DATA_OPTIONS | PREF_HOOK_ABOUT_DS | PREF_HOOK_SPEC_GETTER |
	    PREF_HOOK_SIM_CACHE | PREF_HOOK_PLAN_ITEM | PREF_HOOK_PLAN_MGR |
	    PREF_HOOK_CT_PLAN_MGR | PREF_HOOK_CT_CLIENT |
	    PREF_HOOK_CARRIER_SPACE | PREF_HOOK_DATA_CACHE | PREF_HOOK_REG_CACHE;
	unsigned int mask = atomic_load(&g_prefs_hooks_mask);
	if ((mask & desired) == desired) {
		return;
	}
	if ((objc_lookUpClass("PSSpecifier") != Nil && (mask & PREF_HOOK_SPEC_GETTER) == 0u) ||
	    (objc_lookUpClass("PSUICellularController") != Nil && (mask & PREF_HOOK_CELLULAR) == 0u) ||
	    (objc_lookUpClass("PSUICellularDataOptionsController") != Nil && (mask & PREF_HOOK_DATA_OPTIONS) == 0u) ||
	    (objc_lookUpClass("PSGAboutDataSource") != Nil && (mask & PREF_HOOK_ABOUT_DS) == 0u) ||
	    (objc_lookUpClass("PSSimStatusCache") != Nil && (mask & PREF_HOOK_SIM_CACHE) == 0u) ||
	    (objc_lookUpClass("CTCellularPlanItem") != Nil && (mask & PREF_HOOK_PLAN_ITEM) == 0u) ||
	    (objc_lookUpClass("PSUICellularPlanManagerCache") != Nil && (mask & PREF_HOOK_PLAN_MGR) == 0u) ||
	    (objc_lookUpClass("CTCellularPlanManager") != Nil && (mask & PREF_HOOK_CT_PLAN_MGR) == 0u) ||
	    (objc_lookUpClass("CoreTelephonyClient") != Nil && (mask & PREF_HOOK_CT_CLIENT) == 0u) ||
	    (objc_lookUpClass("PSUICarrierSpaceManager") != Nil && (mask & PREF_HOOK_CARRIER_SPACE) == 0u) ||
	    (objc_lookUpClass("PSUICoreTelephonyDataCache") != Nil && (mask & PREF_HOOK_DATA_CACHE) == 0u) ||
	    (objc_lookUpClass("PSUICoreTelephonyRegistrationCache") != Nil && (mask & PREF_HOOK_REG_CACHE) == 0u)) {
		install_preferences_dynamic_hooks();
	}
}

static void
start_preferences_hooks(void)
{
	install_preferences_dynamic_hooks();
	_dyld_register_func_for_add_image(preferences_dyld_add_image);
	(void)[[NSNotificationCenter defaultCenter]
	    addObserverForName:NSBundleDidLoadNotification
	                object:nil
	                 queue:nil
	            usingBlock:^(NSNotification *note) {
		            (void)note;
		            install_preferences_dynamic_hooks();
	            }];
}

/* ---- FTMInternal (Field Test Mode): CoreTelephonyClient + live Snapdragon X80 RF telemetry ---- */

typedef struct {
	double width;
	double height;
} CellUISize;

typedef struct {
	double top;
	double left;
	double bottom;
	double right;
} CellUIEdgeInsets;

static NSString *
ct_const_str(const char *sym_name, NSString *fallback)
{
	if (sym_name) {
		void *sym = dlsym(RTLD_DEFAULT, sym_name);
		if (sym) {
			CFTypeRef val = *(CFTypeRef const *)sym;
			if (val) {
				return (__bridge NSString *)val;
			}
		}
	}
	return fallback;
}

static void
cellui_kvc_set(id obj, NSString *key, id value)
{
	if (!obj || !key) {
		return;
	}
	@try {
		[obj setValue:value forKey:key];
	} @catch (NSException *ex) {
		const char *k = [key UTF8String];
		const char *reason = (ex && ex.reason) ? [ex.reason UTF8String] : "unknown";
		os_log_error(OS_LOG_DEFAULT,
		             "oneios-cellui: KVC set failed key=%{public}s reason=%{public}s",
		             k ? k : "unknown",
		             reason ? reason : "unknown");
	}
}

static void
ftm_read_snapshot(struct ob_cell_rf_state *rfOut, struct ob_cell_state *stOut, struct ob_cell_manager_state *mgrOut)
{
	if (rfOut) {
		ob_cell_rf_state_init(rfOut);
		(void)read_cell_rf_state(rfOut);
	}
	if (stOut) {
		ob_cell_state_init(stOut);
		(void)read_cell_state(stOut);
	}
	if (mgrOut) {
		ob_cell_manager_state_init(mgrOut);
		(void)read_cell_manager_state(mgrOut);
	}
}

static void ftm_set_obj(id obj, const char *selName, id val);
static void ftm_set_bool(id obj, const char *selName, BOOL val);

static id
build_ftm_cell_info(void)
{
	Class infoCls = NSClassFromString(@"CTCellInfo");
	if (!infoCls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);

	id info = [[infoCls alloc] init];
	if (!info) {
		return nil;
	}

	NSMutableArray *cells = [NSMutableArray array];
	if (rf.valid || cellui_is_registered(&st)) {
		if (!rf.valid) {
			rf.valid = 1u;
			rf.rat = st.rat;
			rf.slot = st.active_slot;
			if (st.rat == OB_CELL_RAT_5G_NR) {
				rf.flags |= OB_CELL_RF_FLAG_NR_SA;
			}
			if (st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN) {
				if (st.rat == OB_CELL_RAT_5G_NR) {
					rf.nr_ss_rsrp = st.signal_dbm;
				} else {
					rf.lte_rsrp = st.signal_dbm;
				}
			}
		}
		NSMutableDictionary *cell = [NSMutableDictionary dictionary];
		NSString *kCellType = ct_const_str("kCTCellMonitorCellType", @"kCTCellMonitorCellType");
		NSString *vServing = ct_const_str("kCTCellMonitorCellTypeServing", @"kCTCellMonitorCellTypeServing");
		cell[kCellType] = vServing;

		NSString *kRat = ct_const_str(
		    "kCTCellMonitorCellRadioAccessTechnology", @"kCTCellMonitorCellRadioAccessTechnology");
		const char *ratSym = cellui_rf_rat_symbol_name(&rf);
		cell[kRat] = ct_const_str(ratSym, [NSString stringWithUTF8String:ratSym]);

		uint32_t mccNum = 0u;
		if (cellui_parse_plmn_component(rf.mcc, &mccNum)) {
			cell[ct_const_str("kCTCellMonitorMCC", @"kCTCellMonitorMCC")] = @(mccNum);
		}
		uint32_t mncNum = 0u;
		if (cellui_parse_plmn_component(rf.mnc, &mncNum)) {
			cell[ct_const_str("kCTCellMonitorMNC", @"kCTCellMonitorMNC")] = @(mncNum);
		}
		struct ob_cell_local_info local;
		if (read_cell_local_info(&local)) {
			if ((local.flags & OB_CELL_LOCAL_FLAG_TAC) != 0u) {
				cell[ct_const_str("kCTCellMonitorTAC", @"kCTCellMonitorTAC")] = @(local.tac);
			}
			if ((local.flags & OB_CELL_LOCAL_FLAG_CELL_ID) != 0u) {
				cell[ct_const_str("kCTCellMonitorCellId", @"kCTCellMonitorCellId")] =
				    @((unsigned long long)local.cell_id);
			}
			if ((local.flags & OB_CELL_LOCAL_FLAG_PCI) != 0u) {
				cell[ct_const_str("kCTCellMonitorPID", @"kCTCellMonitorPID")] = @(local.pci);
				cell[ct_const_str("kCTCellMonitorPCI", @"kCTCellMonitorPCI")] = @(local.pci);
			}
		}
		if (rf.band > 0u) {
			cell[ct_const_str("kCTCellMonitorBandInfo", @"kCTCellMonitorBandInfo")] = @(rf.band);
		}
		uint32_t bwMhz = cellui_rf_bandwidth_mhz(&rf);
		if (bwMhz > 0u) {
			cell[ct_const_str("kCTCellMonitorBandwidth", @"kCTCellMonitorBandwidth")] = @(bwMhz);
		}
		if (rf.arfcn > 0u) {
			const char *arfcnSym = cellui_rf_arfcn_symbol_name(&rf);
			cell[ct_const_str(arfcnSym, [NSString stringWithUTF8String:arfcnSym])] = @(rf.arfcn);
		}
		int16_t rsrp = cellui_rf_primary_rsrp(&rf);
		if (rsrp != OB_CELL_RF_INT16_UNAVAIL) {
			cell[ct_const_str("kCTCellMonitorRSRP", @"kCTCellMonitorRSRP")] = @(rsrp);
		}
		int16_t rsrq = cellui_rf_primary_rsrq(&rf);
		if (rsrq != OB_CELL_RF_INT16_UNAVAIL) {
			cell[ct_const_str("kCTCellMonitorRSRQ", @"kCTCellMonitorRSRQ")] = @(rsrq);
		}
		int16_t snr = cellui_rf_primary_snr(&rf);
		if (snr != OB_CELL_RF_INT16_UNAVAIL) {
			cell[ct_const_str("kCTCellMonitorSNR", @"kCTCellMonitorSNR")] = @(snr);
		}
		if (rf.gsm_rssi != OB_CELL_RF_INT16_UNAVAIL) {
			cell[ct_const_str("kCTCellMonitorRSSI", @"kCTCellMonitorRSSI")] = @(rf.gsm_rssi);
		}
		if (rf.wcdma_rscp != OB_CELL_RF_INT16_UNAVAIL) {
			cell[ct_const_str("kCTCellMonitorRSCP", @"kCTCellMonitorRSCP")] = @(rf.wcdma_rscp);
		}
		cell[ct_const_str("kCTCellMonitorDeploymentType", @"kCTCellMonitorDeploymentType")] =
		    @(cellui_rf_deployment_type(&rf));
		if (cellui_rf_is_nr(&rf)) {
			cell[ct_const_str("kCTCellMonitorIsSA", @"kCTCellMonitorIsSA")] =
			    @((rf.flags & OB_CELL_RF_FLAG_NR_SA) != 0u);
		}
		[cells addObject:cell];
	}
	ftm_set_obj(info, "setLegacyInfo:", cells);
	return info;
}

static id
build_ftm_signal_measurements(void)
{
	Class measCls = NSClassFromString(@"CTSignalStrengthMeasurements");
	if (!measCls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);

	id meas = [[measCls alloc] init];
	if (!meas) {
		return nil;
	}
	int16_t rsrp = cellui_rf_primary_rsrp(&rf);
	if (rsrp == OB_CELL_RF_INT16_UNAVAIL && st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN) {
		rsrp = st.signal_dbm;
	}
	int16_t rsrq = cellui_rf_primary_rsrq(&rf);
	int16_t snr = cellui_rf_primary_snr(&rf);
	if (rsrp != OB_CELL_RF_INT16_UNAVAIL) {
		cellui_kvc_set(meas, @"rsrp", @(rsrp));
	}
	if (rsrq != OB_CELL_RF_INT16_UNAVAIL) {
		cellui_kvc_set(meas, @"rsrq", @(rsrq));
	}
	if (snr != OB_CELL_RF_INT16_UNAVAIL) {
		cellui_kvc_set(meas, @"snr", @(snr));
	}
	if (rf.gsm_rssi != OB_CELL_RF_INT16_UNAVAIL) {
		cellui_kvc_set(meas, @"rssi", @(rf.gsm_rssi));
	}
	if (rf.wcdma_rscp != OB_CELL_RF_INT16_UNAVAIL) {
		cellui_kvc_set(meas, @"rscp", @(rf.wcdma_rscp));
	}
	return meas;
}

static id
build_ftm_signal_info(void)
{
	Class sigCls = NSClassFromString(@"CTSignalStrengthInfo");
	if (!sigCls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);
	long bars = cellui_rf_bars(&rf, &st);

	id info = [[sigCls alloc] init];
	if (!info) {
		return nil;
	}
	cellui_kvc_set(info, @"bars", @(bars));
	cellui_kvc_set(info, @"displayBars", @(bars));
	cellui_kvc_set(info, @"maxDisplayBars", @4);
	return info;
}

static id
build_ftm_subscription_info(void)
{
	Class infoCls = NSClassFromString(@"CTXPCServiceSubscriptionInfo");
	Class ctxCls = NSClassFromString(@"CTXPCServiceSubscriptionContext");
	if (!infoCls || !ctxCls) {
		return nil;
	}
	struct ob_cell_state st;
	struct ob_cell_manager_state mgr;
	ftm_read_snapshot(NULL, &st, &mgr);

	NSMutableArray *subs = [NSMutableArray array];
	for (uint8_t idx = 0u; idx < OB_CELL_MAX_SLOTS; idx++) {
		BOOL present = (mgr.slots[idx].flags & OB_CELL_SLOT_FLAG_PRESENT) != 0u ||
		               (idx == 0u && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0u);
		if (!present) {
			continue;
		}
		uint8_t slotNum = (uint8_t)(idx + 1u);
		NSString *uuidStr = (slotNum == 2u)
		    ? @"00000000-0000-4000-8000-000000000002"
		    : @"00000000-0000-4000-8000-000000000001";
		NSUUID *subUUID = [[NSUUID alloc] initWithUUIDString:uuidStr];
		id ctx = nil;
		SEL uuidSlotInitSel = NSSelectorFromString(@"initWithUUID:andSlot:");
		SEL slotInitSel = NSSelectorFromString(@"initWithSlot:");
		if (subUUID && [ctxCls instancesRespondToSelector:uuidSlotInitSel]) {
			ctx = ((id(*)(id, SEL, NSUUID *, long))objc_msgSend)(
			    [ctxCls alloc], uuidSlotInitSel, subUUID, (long)slotNum);
		}
		if (!ctx && [ctxCls instancesRespondToSelector:slotInitSel]) {
			ctx = ((id(*)(id, SEL, long))objc_msgSend)([ctxCls alloc], slotInitSel, (long)slotNum);
		}
		if (!ctx) {
			ctx = [[ctxCls alloc] init];
		}
		if (!ctx) {
			continue;
		}
		BOOL isData = (slotNum == mgr.active_data_slot);
		BOOL isVoice = (slotNum == mgr.active_voice_slot);
		if (subUUID) {
			SEL setUuidSel = NSSelectorFromString(@"setUuid:");
			if ([ctx respondsToSelector:setUuidSel]) {
				((void (*)(id, SEL, NSUUID *))objc_msgSend)(ctx, setUuidSel, subUUID);
			} else {
				cellui_kvc_set(ctx, @"uuid", subUUID);
			}
		}
		cellui_safe_set_int_field(ctx, "setSlotID:", "slotID", "_slotID", (long)slotNum);
		cellui_safe_set_obj_field(
		    ctx, "setLabel:", "label", "_label", ns_string_or_empty(cellui_sub_slot_label(slotNum)));
		cellui_safe_set_obj_field(ctx, "setLabelID:", "labelID", "_labelID", uuidStr);
		cellui_safe_set_obj_field(
		    ctx,
		    "setPhoneNumber:",
		    "phoneNumber",
		    "_phoneNumber",
		    (isVoice || isData || idx == 0u) ? cellui_local_msisdn_string(NO) : nil);
		cellui_safe_set_obj_field(
		    ctx, "setUserDataPreferred:", "userDataPreferred", "_userDataPreferred", @(isData));
		cellui_safe_set_obj_field(
		    ctx, "setUserDefaultVoice:", "userDefaultVoice", "_userDefaultVoice", @(isVoice));
		cellui_safe_set_bool_field(ctx, "setIsSimPresent:", "isSimPresent", "_isSimPresent", YES);
		cellui_safe_set_bool_field(ctx, "setIsSimGood:", "isSimGood", "_isSimGood", YES);
		cellui_safe_set_bool_field(ctx, "setIsSimHidden:", "isSimHidden", "_isSimHidden", NO);
		cellui_safe_set_bool_field(ctx, "setIsSimDataOnly:", "isSimDataOnly", "_isSimDataOnly", NO);
		[subs addObject:ctx];
	}
	id subInfo = [[infoCls alloc] init];
	if (!subInfo) {
		return nil;
	}
	cellui_kvc_set(subInfo, @"subscriptions", subs);
	cellui_kvc_set(subInfo, @"subscriptionsInUse", subs);
	cellui_kvc_set(subInfo, @"subscriptionsValid", subs);
	return subInfo;
}

static NSArray *
build_ftm_subscription_contexts_array(void)
{
	id subInfo = build_ftm_subscription_info();
	if (!subInfo) {
		return @[];
	}
	SEL subsSel = NSSelectorFromString(@"subscriptions");
	if ([subInfo respondsToSelector:subsSel]) {
		id arr = ((id(*)(id, SEL))objc_msgSend)(subInfo, subsSel);
		if ([arr isKindOfClass:[NSArray class]]) {
			return (NSArray *)arr;
		}
	}
	return @[];
}

static id
build_ftm_slot_context(BOOL forVoice)
{
	NSArray *subs = build_ftm_subscription_contexts_array();
	if (subs.count == 0) {
		return nil;
	}
	SEL prefSel = NSSelectorFromString(forVoice ? @"userDefaultVoice" : @"userDataPreferred");
	for (id ctx in subs) {
		Method m = class_getInstanceMethod([ctx class], prefSel);
		if (!m || method_getNumberOfArguments(m) != 2u) {
			continue;
		}
		char retType[16] = { 0 };
		method_getReturnType(m, retType, sizeof(retType));
		if (retType[0] == '@') {
			id v = ((id(*)(id, SEL))objc_msgSend)(ctx, prefSel);
			if (v && [v respondsToSelector:@selector(boolValue)] && [v boolValue]) {
				return ctx;
			}
		} else if (retType[0] == 'B' || retType[0] == 'c' || retType[0] == 'C') {
			if (((BOOL(*)(id, SEL))objc_msgSend)(ctx, prefSel)) {
				return ctx;
			}
		}
	}
	return subs[0];
}

static id
build_ftm_active_contexts(void)
{
	Class cls = NSClassFromString(@"CTXPCContexts");
	if (!cls) {
		return nil;
	}
	id obj = [[cls alloc] init];
	if (!obj) {
		return nil;
	}
	NSArray *subs = build_ftm_subscription_contexts_array();
	id dataCtx = build_ftm_slot_context(NO);
	id voiceCtx = build_ftm_slot_context(YES);
	SEL uuidSel = NSSelectorFromString(@"uuid");
	id dataUUID = (dataCtx && [dataCtx respondsToSelector:uuidSel])
	    ? ((id(*)(id, SEL))objc_msgSend)(dataCtx, uuidSel)
	    : nil;
	id voiceUUID = (voiceCtx && [voiceCtx respondsToSelector:uuidSel])
	    ? ((id(*)(id, SEL))objc_msgSend)(voiceCtx, uuidSel)
	    : nil;
	cellui_safe_set_obj_field(obj, "setSubscriptions:", "subscriptions", "_subscriptions", subs);
	cellui_safe_set_obj_field(
	    obj, "setExistingUserSubscriptions:", "existingUserSubscriptions", "_existingUserSubscriptions", subs);
	if (dataUUID) {
		cellui_safe_set_obj_field(obj, "setDataPreferred:", "dataPreferred", "_dataPreferred", dataUUID);
	}
	if (voiceUUID) {
		cellui_safe_set_obj_field(obj, "setVoicePreferred:", "voicePreferred", "_voicePreferred", voiceUUID);
	}
	return obj;
}

static id
build_ftm_band_info(void)
{
	Class cls = NSClassFromString(@"CTBandInfo");
	if (!cls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);

	const char *bandKeySym = cellui_rf_band_info_key_symbol(&rf, &st);
	NSString *bandKey = ct_const_str(bandKeySym, [NSString stringWithUTF8String:bandKeySym]);
	NSArray<NSNumber *> *bandArr = (rf.valid && rf.band > 0u) ? @[ @(rf.band) ] : @[];
	NSDictionary *bandDict = (rf.valid && rf.band > 0u && bandKey) ? @{ bandKey : bandArr } : @{};

	id bandInfo = nil;
	SEL initSel = NSSelectorFromString(@"initWithSupported:andActiveBands:");
	if ([cls instancesRespondToSelector:initSel]) {
		@try {
			bandInfo = ((id(*)(id, SEL, id, id))objc_msgSend)(
			    [cls alloc], initSel, bandDict, bandDict);
		} @catch (NSException *ex) {
			(void)ex;
			bandInfo = nil;
		}
	}
	if (!bandInfo) {
		@try {
			bandInfo = [[cls alloc] init];
		} @catch (NSException *ex) {
			(void)ex;
			bandInfo = nil;
		}
		if (!bandInfo) {
			return nil;
		}
		cellui_safe_set_obj_field(bandInfo, "setFSupportedBands:", "fSupportedBands", "_fSupportedBands", bandDict);
		cellui_safe_set_obj_field(bandInfo, "setFActiveBands:", "fActiveBands", "_fActiveBands", bandDict);
	}
	return bandInfo;
}

static id
build_ftm_system_configuration(void)
{
	Class cls = NSClassFromString(@"CTLazuliSystemConfiguration");
	if (cls) {
		@try {
			id cfg = [[cls alloc] init];
			if (cfg) {
				cellui_safe_set_bool_field(
				    cfg, "setFeatureSupported:", "featureSupported", "_featureSupported", NO);
				cellui_safe_set_bool_field(
				    cfg, "setFeatureEnabledByDefault:", "featureEnabledByDefault", "_featureEnabledByDefault", NO);
				return cfg;
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	}
	return nil;
}

static id
build_ftm_data_status(void)
{
	Class cls = NSClassFromString(@"CTDataStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	struct ob_cell_manager_state mgr;
	ftm_read_snapshot(&rf, &st, &mgr);

	id ds = nil;
	@try {
		ds = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		ds = nil;
	}
	if (!ds) {
		return nil;
	}
	BOOL simPresent = (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0;
	BOOL reg = cellui_is_registered(&st);
	BOOL dataOn = cellui_is_data_enabled(&st);
	BOOL inHome = (st.reg_state == OB_CELL_REG_HOME);
	long ind = cellui_rat_to_data_status_indicator(&st);
	long radioTech = cellui_rat_to_data_status_radio_tech(&st);
	long bearerTech = cellui_rat_to_data_status_bearer_tech(&st, &rf);

	cellui_safe_set_bool_field(ds, "setAttached:", "attached", "_attached", reg);
	cellui_safe_set_bool_field(ds, "setDataSim:", "dataSim", "_dataSim", simPresent);
	cellui_safe_set_bool_field(ds, "setRoamAllowed:", "roamAllowed", "_roamAllowed", mgr.data_roaming != 0);
	cellui_safe_set_bool_field(ds, "setInHomeCountry:", "inHomeCountry", "_inHomeCountry", inHome);
	cellui_safe_set_bool_field(ds, "setIsInHomeCountry:", "isInHomeCountry", "_isInHomeCountry", inHome);
	cellui_safe_set_bool_field(
	    ds, "setCellularDataPossible:", "cellularDataPossible", "_cellularDataPossible", reg && dataOn);
	cellui_safe_set_int_field(ds, "setIndicator:", "indicator", "_indicator", ind);
	cellui_safe_set_int_field(ds, "setIndicatorOverride:", "indicatorOverride", "_indicatorOverride", ind);
	cellui_safe_set_int_field(ds, "setRadioTechnology:", "radioTechnology", "_radioTechnology", radioTech);
	cellui_safe_set_int_field(
	    ds, "setDataBearerTechnology:", "dataBearerTechnology", "_dataBearerTechnology", bearerTech);
	cellui_safe_set_int_field(ds, "setActiveContexts:", "activeContexts", "_activeContexts", reg ? 1L : 0L);
	cellui_safe_set_int_field(ds, "setTotalActiveContexts:", "totalActiveContexts", "_totalActiveContexts", reg ? 1L : 0L);
	return ds;
}

static id
build_ftm_data_status_basic(void)
{
	Class cls = NSClassFromString(@"CTDataStatusBasic");
	if (!cls) {
		return build_ftm_data_status();
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	struct ob_cell_manager_state mgr;
	ftm_read_snapshot(&rf, &st, &mgr);

	id ds = nil;
	@try {
		ds = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		ds = nil;
	}
	if (!ds) {
		return nil;
	}
	BOOL reg = cellui_is_registered(&st);
	BOOL dataOn = cellui_is_data_enabled(&st);
	BOOL inHome = (st.reg_state == OB_CELL_REG_HOME);
	BOOL hasInd = (cellui_rat_to_data_status_indicator(&st) != 0L);
	BOOL nrCov = reg && (cellui_rf_is_nr(&rf) || st.rat == OB_CELL_RAT_5G_NR);

	cellui_safe_set_bool_field(ds, "setAttached:", "attached", "_attached", reg);
	cellui_safe_set_bool_field(ds, "setHasIndicator:", "hasIndicator", "_hasIndicator", hasInd);
	cellui_safe_set_bool_field(ds, "setInHomeCountry:", "inHomeCountry", "_inHomeCountry", inHome);
	cellui_safe_set_bool_field(ds, "setIsInHomeCountry:", "isInHomeCountry", "_isInHomeCountry", inHome);
	cellui_safe_set_bool_field(ds, "setRoamAllowed:", "roamAllowed", "_roamAllowed", mgr.data_roaming != 0);
	cellui_safe_set_bool_field(
	    ds, "setCellularDataPossible:", "cellularDataPossible", "_cellularDataPossible", reg && dataOn);
	cellui_safe_set_bool_field(ds, "setNewRadioCoverage:", "newRadioCoverage", "_newRadioCoverage", nrCov);
	return ds;
}

static id
build_ftm_rat_selection(void)
{
	Class cls = NSClassFromString(@"CTRatSelection");
	if (!cls) {
		return nil;
	}
	struct ob_cell_state st;
	ftm_read_snapshot(NULL, &st, NULL);
	struct ob_cell_local_info local;
	BOOL prefer5g = read_cell_local_info(&local)
	    ? (local.rat_pref != OB_CELL_RAT_PREF_LTE)
	    : (st.rat == OB_CELL_RAT_5G_NR);

	id rat = nil;
	@try {
		rat = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		rat = nil;
	}
	if (!rat) {
		return nil;
	}
	const char *ratSym = prefer5g
	    ? "kCTRegistrationRATSelection11"
	    : "kCTRegistrationRATSelection6";
	NSString *ratStr = ct_const_str(ratSym, [NSString stringWithUTF8String:ratSym]);
	cellui_safe_set_int_field(rat, "setMask:", "mask", "_mask", prefer5g ? 11L : 6L);
	if (cellui_prop_has_type(cls, "selection", "NSString")) {
		cellui_safe_set_obj_field(rat, "setSelection:", "selection", "_selection", ratStr);
	}
	if (cellui_prop_has_type(cls, "preferred", "NSString")) {
		cellui_safe_set_obj_field(rat, "setPreferred:", "preferred", "_preferred", ratStr);
	}
	return rat;
}

static id
build_ftm_reg_display_status(void)
{
	Class cls = NSClassFromString(@"CTRegistrationDisplayStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_state st;
	ftm_read_snapshot(NULL, &st, NULL);

	id rds = nil;
	@try {
		rds = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		rds = nil;
	}
	if (!rds) {
		return nil;
	}
	const char *sym = cellui_ct_reg_display_status_symbol(&st);
	NSString *statusStr = ct_const_str(sym, [NSString stringWithUTF8String:sym]);
	cellui_safe_set_obj_field(
	    rds, "setRegistrationDisplayStatus:", "registrationDisplayStatus", "_registrationDisplayStatus", statusStr);
	cellui_safe_set_bool_field(rds, "setIsRegistrationForcedHome:", "isRegistrationForcedHome", "_isRegistrationForcedHome", NO);
	cellui_safe_set_bool_field(rds, "setChangedDueToSimRemoval:", "changedDueToSimRemoval", "_changedDueToSimRemoval", NO);
	cellui_safe_set_bool_field(rds, "setIsSatelliteSystem:", "isSatelliteSystem", "_isSatelliteSystem", NO);
	return rds;
}

static NSString *
ftm_operator_name(void)
{
	struct ob_cell_state st;
	ob_cell_state_init(&st);
	if (!read_cell_state(&st)) {
		return @"Cellular";
	}
	char buf[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(&st, buf, sizeof(buf));
	return buf[0] ? ns_string_or_empty(buf) : @"Cellular";
}

static id
build_ftm_connection_status(void)
{
	Class cls = NSClassFromString(@"CTDataConnectionStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);
	struct ob_cell_pdp_config pdp;
	memset(&pdp, 0, sizeof(pdp));
	(void)read_cell_pdp_config(&pdp);
	const char *ifname = cellui_pdp_interface_name(&pdp);
	BOOL pdpUp = (strcmp(ifname, "pdp_ip0") == 0);
	BOOL active = pdpUp ||
	              ((st.flags & OB_CELL_FLAG_DATA_CONNECTED) != 0u) ||
	              ((rf.flags & OB_CELL_RF_FLAG_IMS_REGISTERED) != 0u);

	id status = [[cls alloc] init];
	if (!status) {
		return nil;
	}
	cellui_kvc_set(status, @"state", active ? @2 : @0);
	cellui_kvc_set(status, @"interfaceName", ns_string_or_empty(ifname));
	cellui_kvc_set(status, @"pdp", @(rf.pdp_proto > 0u ? rf.pdp_proto : 3u));
	cellui_kvc_set(status, @"publicNetAllowed", @YES);
	return status;
}

static id
build_ftm_ims_status(void)
{
	Class cls = NSClassFromString(@"CTIMSRegistrationStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_manager_state mgr;
	ob_cell_rf_state_init(&rf);
	ob_cell_manager_state_init(&mgr);
	BOOL hasRf = read_cell_rf_state(&rf) ? YES : NO;
	BOOL hasMgr = read_cell_manager_state_kernel(&mgr) ? YES : NO;
	bool voiceReg = false;
	bool smsReg = false;
	cellui_ims_registration_caps(hasRf ? &rf : NULL, hasMgr ? &mgr : NULL, &voiceReg, &smsReg);

	id ims = [[cls alloc] init];
	if (!ims) {
		return nil;
	}
	ftm_set_bool(ims, "setIsRegisteredForVoice:", voiceReg ? YES : NO);
	ftm_set_bool(ims, "setIsRegisteredForSMS:", smsReg ? YES : NO);
	return ims;
}

static id
build_ftm_roaming_status(void)
{
	Class cls = NSClassFromString(@"CTRoamingStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);
	BOOL roaming = ((rf.flags & OB_CELL_RF_FLAG_ROAMING) != 0u) ||
	               ((st.flags & OB_CELL_FLAG_ROAMING) != 0u) ||
	               (st.reg_state == OB_CELL_REG_ROAMING);

	id rs = [[cls alloc] init];
	if (!rs) {
		return nil;
	}
	cellui_kvc_set(rs, @"isVoiceRoaming", @(roaming));
	cellui_kvc_set(rs, @"isDataRoaming", @(roaming));
	return rs;
}

static IMP orig_ct_get_cell_info_sync = NULL;
static IMP orig_ct_get_cell_info_comp = NULL;
static IMP orig_ct_copy_cell_info_sync = NULL;
static IMP orig_ct_copy_cell_info_comp = NULL;
static IMP orig_ct_sig_meas_err = NULL;
static IMP orig_ct_sig_meas_comp = NULL;
static IMP orig_ct_sig_info_err = NULL;
static IMP orig_ct_sig_info_comp = NULL;
static IMP orig_ct_sub_info_err = NULL;
static IMP orig_ct_sub_info = NULL;
static IMP orig_ct_sub_info_comp = NULL;
static IMP orig_ct_active_ctx_err = NULL;
static IMP orig_ct_active_ctx_comp = NULL;
static IMP orig_ct_active_ctx_cb_comp = NULL;
static IMP orig_ct_active_ctx_sync = NULL;
static IMP orig_ct_cur_data_ctx_sync = NULL;
static IMP orig_ct_cur_data_ctx_err = NULL;
static IMP orig_ct_cur_data_ctx_comp = NULL;
static IMP orig_ct_pref_data_ctx_sync = NULL;
static IMP orig_ct_pref_data_ctx_err = NULL;
static IMP orig_ct_pref_data_ctx_comp = NULL;
static IMP orig_ct_def_voice_ctx_sync = NULL;
static IMP orig_ct_def_voice_ctx_comp = NULL;
static IMP orig_ct_sim_status_err = NULL;
static IMP orig_ct_sim_status_comp = NULL;
static IMP orig_ct_sim_tray_sync = NULL;
static IMP orig_ct_sim_tray_comp = NULL;
static IMP orig_ct_dual_sim_comp = NULL;
static IMP orig_ct_dual_sim_int = NULL;
static IMP orig_ct_dual_sim_err_int = NULL;
static IMP orig_ct_dual_sim_err_id = NULL;
static IMP orig_ct_dual_sim_sel_err_int = NULL;
static IMP orig_ct_dual_sim_sel_err_id = NULL;
static IMP orig_ct_get_op_err = NULL;
static IMP orig_ct_get_loc_op_err = NULL;
static IMP orig_ct_copy_op_comp = NULL;
static IMP orig_ct_copy_op_err = NULL;
static IMP orig_ct_copy_mcc_err = NULL;
static IMP orig_ct_copy_mnc_err = NULL;
static IMP orig_ct_copy_last_mcc_err = NULL;
static IMP orig_ct_copy_last_mnc_err = NULL;
static IMP orig_ct_copy_reg_status_err = NULL;
static IMP orig_ct_copy_reg_disp_err = NULL;
static IMP orig_ct_copy_reg_disp_comp = NULL;
static IMP orig_ct_copy_cb_val = NULL;
static IMP orig_ct_copy_cb_val_hier = NULL;
static IMP orig_ct_copy_cb_val_def = NULL;
static IMP orig_ct_conn_state_comp = NULL;
static IMP orig_ct_roam_comp = NULL;
static IMP orig_ct_ims_err = NULL;
static IMP orig_ct_ims_copy_comp = NULL;
static IMP orig_ct_ims_get_comp = NULL;
static IMP orig_ct_band_info_err = NULL;
static IMP orig_ct_band_info_comp = NULL;
static IMP orig_ct_copy_band_info_comp = NULL;
static IMP orig_ct_sys_cfg_err = NULL;
static IMP orig_ct_sys_cfg_comp = NULL;
static IMP orig_ct_sys_cfg_comp2 = NULL;
static IMP orig_ct_data_status_err = NULL;
static IMP orig_ct_data_status_comp = NULL;
static IMP orig_ct_data_status_basic_err = NULL;
static IMP orig_ct_data_status_basic_comp = NULL;
static IMP orig_ct_supports_5g_id = NULL;
static IMP orig_ct_supports_5g_bool = NULL;
static IMP orig_ct_supports_5gsa_id = NULL;
static IMP orig_ct_supports_5gsa_bool = NULL;
static IMP orig_ct_intl_data_id = NULL;
static IMP orig_ct_intl_data_bool = NULL;
static IMP orig_ct_intl_data_sync_id = NULL;
static IMP orig_ct_intl_data_sync_bool = NULL;
static IMP orig_ct_set_intl_data_id_bool = NULL;
static IMP orig_ct_set_intl_data_bool_bool = NULL;
static IMP orig_ct_set_intl_data_id_id = NULL;
static IMP orig_ct_set_intl_data_bool_id = NULL;
static IMP orig_ct_get_rat_sel_err = NULL;
static IMP orig_ct_get_rat_sel_comp = NULL;
static IMP orig_ct_get_rat_sel_mask_err = NULL;
static IMP orig_ct_get_rat_sel_mask_int_err = NULL;
static IMP orig_ct_get_current_rat_err = NULL;
static IMP orig_ct_set_rat_sel_pref_comp = NULL;
static IMP orig_ct_set_rat_sel_mask_obj_err = NULL;
static IMP orig_ct_set_rat_sel_mask_obj_void = NULL;
static IMP orig_ct_set_rat_sel_mask_obj_bool = NULL;
static IMP orig_ct_set_rat_sel_mask_int_err = NULL;
static IMP orig_ct_set_rat_sel_mask_int_void = NULL;
static IMP orig_ct_set_rat_sel_mask_int_bool = NULL;
static IMP orig_ct_set_save_data_ret_err_bool = NULL;
static IMP orig_ct_set_save_data_ret_err_id = NULL;
static IMP orig_ct_set_save_data_void_bool = NULL;
static IMP orig_ct_set_save_data_void_id = NULL;
static IMP orig_ct_set_save_data_bool_bool = NULL;
static IMP orig_ct_set_save_data_bool_id = NULL;
static IMP orig_ct_get_phone_err = NULL;
static IMP orig_ct_get_phone_comp = NULL;
static IMP orig_ct_get_phone_noarg_err = NULL;
static IMP orig_ct_get_phone_noarg_comp = NULL;
static IMP orig_ct_get_phone_with_comp_comp = NULL;
static IMP orig_ct_copy_cell_id_comp = NULL;
static IMP orig_ct_copy_pub_cell_id_err = NULL;
static IMP orig_ct_supp_rates_err = NULL;
static IMP orig_ct_supp_rates_comp = NULL;
static IMP orig_ct_max_rate_err_int = NULL;
static IMP orig_ct_max_rate_err_id = NULL;
static IMP orig_ct_max_rate_comp = NULL;
static IMP orig_ct_set_max_rate_ret_err_int = NULL;
static IMP orig_ct_set_max_rate_ret_err_id = NULL;
static IMP orig_ct_set_max_rate_comp_int = NULL;
static IMP orig_ct_set_max_rate_comp_id = NULL;
static IMP orig_ct_set_max_rate_err_int = NULL;
static IMP orig_ct_set_max_rate_err_id = NULL;
static IMP orig_ct_smart_data_err_bool = NULL;
static IMP orig_ct_smart_data_err_id = NULL;
static IMP orig_ct_smart_data_sync_err_bool = NULL;
static IMP orig_ct_smart_data_sync_err_id = NULL;
static IMP orig_ct_smart_data_comp = NULL;
static IMP orig_ct_smart_data_supp_err_bool = NULL;
static IMP orig_ct_smart_data_supp_err4_bool = NULL;
static IMP orig_ct_smart_data_supp_comp = NULL;
static IMP orig_ct_set_smart_data_ret_err_bool = NULL;
static IMP orig_ct_set_smart_data_ret_err_id = NULL;
static IMP orig_ct_set_smart_data_comp_bool = NULL;
static IMP orig_ct_set_smart_data_comp_id = NULL;
static IMP orig_ct_nr_status_err = NULL;
static IMP orig_ct_nr_status_comp = NULL;
static IMP orig_ct_set_nrsa_ret_err_bool = NULL;
static IMP orig_ct_set_nrsa_ret_err_id = NULL;
static IMP orig_ct_set_nrsa_comp_bool = NULL;
static IMP orig_ct_set_nrsa_comp_id = NULL;
static IMP orig_ct_low_data_err_bool = NULL;
static IMP orig_ct_low_data_err_id = NULL;
static IMP orig_ct_low_data_sync_err_bool = NULL;
static IMP orig_ct_low_data_sync_err_id = NULL;
static IMP orig_ct_low_data_comp = NULL;
static IMP orig_ct_set_low_data_ret_err_bool = NULL;
static IMP orig_ct_set_low_data_ret_err_id = NULL;
static IMP orig_ct_set_low_data_comp_bool = NULL;
static IMP orig_ct_set_low_data_comp_id = NULL;
static IMP orig_ct_data_usage_4 = NULL;
static IMP orig_ct_data_usage_no_get_4 = NULL;
static IMP orig_ct_data_usage_5 = NULL;
static IMP orig_ct_data_usage_no_get_5 = NULL;
static IMP orig_ct_data_ws_err = NULL;
static IMP orig_ct_data_ws_3 = NULL;
static IMP orig_ct_data_ws_4 = NULL;
static IMP orig_ct_erase_usage_comp = NULL;
static IMP orig_ct_erase_usage_err = NULL;
static IMP orig_ftm_vc_viewDidAppear = NULL;

static id
hook_ct_get_cell_info_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id info = build_ftm_cell_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_get_cell_info_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_get_cell_info_sync)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_get_cell_info_comp(id self, SEL _cmd, id ctx, id completion)
{
	id info = build_ftm_cell_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_get_cell_info_comp) {
		((void (*)(id, SEL, id, id))orig_ct_get_cell_info_comp)(self, _cmd, ctx, completion);
	}
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_cell_info_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id info = build_ftm_cell_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_copy_cell_info_sync
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, NSError * __autoreleasing *))orig_ct_copy_cell_info_sync)(
	          self, _cmd, err))
	    : nil;
}

static void
hook_ct_copy_cell_info_comp(id self, SEL _cmd, id ctx, id completion)
{
	id info = build_ftm_cell_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_copy_cell_info_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_cell_info_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_sig_meas_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	id meas = build_ftm_signal_measurements();
	if (meas) {
		if (err) {
			*err = nil;
		}
		return meas;
	}
	return orig_ct_sig_meas_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_sig_meas_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_sig_meas_comp(id self, SEL _cmd, id ctx, id completion)
{
	id meas = build_ftm_signal_measurements();
	if (meas && completion) {
		((void (^)(id, NSError *))completion)(meas, nil);
		return;
	}
	if (orig_ct_sig_meas_comp) {
		((void (*)(id, SEL, id, id))orig_ct_sig_meas_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_sig_info_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	id info = build_ftm_signal_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_sig_info_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_sig_info_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_sig_info_comp(id self, SEL _cmd, id ctx, id completion)
{
	id info = build_ftm_signal_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_sig_info_comp) {
		((void (*)(id, SEL, id, id))orig_ct_sig_info_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_sub_info_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id orig = orig_ct_sub_info_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_sub_info_err)(self, _cmd, err)
	    : nil;
	if (orig) {
		SEL subsSel = NSSelectorFromString(@"subscriptions");
		if ([orig respondsToSelector:subsSel]) {
			NSArray *arr = ((id(*)(id, SEL))objc_msgSend)(orig, subsSel);
			if ([arr isKindOfClass:[NSArray class]] && arr.count > 0) {
				return orig;
			}
		}
	}
	id built = build_ftm_subscription_info();
	if (built) {
		if (err) {
			*err = nil;
		}
		return built;
	}
	return orig;
}

static id
hook_ct_sub_info(id self, SEL _cmd)
{
	id orig = orig_ct_sub_info ? ((id(*)(id, SEL))orig_ct_sub_info)(self, _cmd) : nil;
	if (orig) {
		SEL subsSel = NSSelectorFromString(@"subscriptions");
		if ([orig respondsToSelector:subsSel]) {
			NSArray *arr = ((id(*)(id, SEL))objc_msgSend)(orig, subsSel);
			if ([arr isKindOfClass:[NSArray class]] && arr.count > 0) {
				return orig;
			}
		}
	}
	id built = build_ftm_subscription_info();
	return built ? built : orig;
}

static void
hook_ct_sub_info_comp(id self, SEL _cmd, id completion)
{
	id built = build_ftm_subscription_info();
	if (built && completion) {
		((void (^)(id, NSError *))completion)(built, nil);
		return;
	}
	if (orig_ct_sub_info_comp) {
		((void (*)(id, SEL, id))orig_ct_sub_info_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_active_ctx_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctxs = build_ftm_active_contexts();
	if (ctxs) {
		if (err) {
			*err = nil;
		}
		return ctxs;
	}
	return orig_ct_active_ctx_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_active_ctx_err)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_active_ctx_comp(id self, SEL _cmd, id completion)
{
	id ctxs = build_ftm_active_contexts();
	if (ctxs && completion) {
		((void (^)(id, NSError *))completion)(ctxs, nil);
		return;
	}
	if (orig_ct_active_ctx_comp) {
		((void (*)(id, SEL, id))orig_ct_active_ctx_comp)(self, _cmd, completion);
	}
}

static void
hook_ct_active_ctx_cb_comp(id self, SEL _cmd, id completion)
{
	id ctxs = build_ftm_active_contexts();
	if (ctxs && completion) {
		((void (^)(id, NSError *))completion)(ctxs, nil);
		return;
	}
	if (orig_ct_active_ctx_cb_comp) {
		((void (*)(id, SEL, id))orig_ct_active_ctx_cb_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_active_ctx_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctxs = build_ftm_active_contexts();
	if (ctxs) {
		if (err) {
			*err = nil;
		}
		return ctxs;
	}
	return orig_ct_active_ctx_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_active_ctx_sync)(self, _cmd, err)
	    : nil;
}

static id
hook_ct_cur_data_ctx_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		if (err) {
			*err = nil;
		}
		return ctx;
	}
	return orig_ct_cur_data_ctx_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_cur_data_ctx_sync)(self, _cmd, err)
	    : nil;
}

static id
hook_ct_cur_data_ctx_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		if (err) {
			*err = nil;
		}
		return ctx;
	}
	return orig_ct_cur_data_ctx_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_cur_data_ctx_err)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_cur_data_ctx_comp(id self, SEL _cmd, id completion)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx && completion) {
		((void (^)(id, NSError *))completion)(ctx, nil);
		return;
	}
	if (orig_ct_cur_data_ctx_comp) {
		((void (*)(id, SEL, id))orig_ct_cur_data_ctx_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_pref_data_ctx_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		if (err) {
			*err = nil;
		}
		return ctx;
	}
	return orig_ct_pref_data_ctx_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_pref_data_ctx_sync)(self, _cmd, err)
	    : nil;
}

static id
hook_ct_pref_data_ctx_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx) {
		if (err) {
			*err = nil;
		}
		return ctx;
	}
	return orig_ct_pref_data_ctx_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_pref_data_ctx_err)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_pref_data_ctx_comp(id self, SEL _cmd, id completion)
{
	id ctx = build_ftm_slot_context(NO);
	if (ctx && completion) {
		((void (^)(id, NSError *))completion)(ctx, nil);
		return;
	}
	if (orig_ct_pref_data_ctx_comp) {
		((void (*)(id, SEL, id))orig_ct_pref_data_ctx_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_def_voice_ctx_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ctx = build_ftm_slot_context(YES);
	if (ctx) {
		if (err) {
			*err = nil;
		}
		return ctx;
	}
	return orig_ct_def_voice_ctx_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_def_voice_ctx_sync)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_def_voice_ctx_comp(id self, SEL _cmd, id completion)
{
	id ctx = build_ftm_slot_context(YES);
	if (ctx && completion) {
		((void (^)(id, NSError *))completion)(ctx, nil);
		return;
	}
	if (orig_ct_def_voice_ctx_comp) {
		((void (*)(id, SEL, id))orig_ct_def_voice_ctx_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_sim_status_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		const char *sym = cellui_ct_sim_status(st.sim_state);
		if (err) {
			*err = nil;
		}
		return ct_const_str(sym, ct_sim_status_fallback_literal(st.sim_state));
	}
	return orig_ct_sim_status_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_sim_status_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_sim_status_comp(id self, SEL _cmd, id ctx, id completion)
{
	struct ob_cell_state st;
	if (completion && read_cell_state(&st)) {
		const char *sym = cellui_ct_sim_status(st.sim_state);
		((void (^)(NSString *, NSError *))completion)(
		    ct_const_str(sym, ct_sim_status_fallback_literal(st.sim_state)), nil);
		return;
	}
	if (orig_ct_sim_status_comp) {
		((void (*)(id, SEL, id, id))orig_ct_sim_status_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_sim_tray_sync(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		const char *sym = cellui_ct_sim_tray_status(&st);
		if (err) {
			*err = nil;
		}
		return ct_const_str(sym, ct_sim_tray_fallback_literal(&st));
	}
	return orig_ct_sim_tray_sync
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_sim_tray_sync)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_sim_tray_comp(id self, SEL _cmd, id completion)
{
	struct ob_cell_state st;
	if (completion && read_cell_state(&st)) {
		const char *sym = cellui_ct_sim_tray_status(&st);
		((void (^)(NSString *, NSError *))completion)(
		    ct_const_str(sym, ct_sim_tray_fallback_literal(&st)), nil);
		return;
	}
	if (orig_ct_sim_tray_comp) {
		((void (*)(id, SEL, id))orig_ct_sim_tray_comp)(self, _cmd, completion);
	}
}

static long
ct_resolved_dual_sim_cap(void)
{
	struct ob_cell_state st;
	struct ob_cell_manager_state mgr;
	BOOL hasSt = read_cell_state(&st) ? YES : NO;
	BOOL hasMgr = read_cell_manager_state(&mgr) ? YES : NO;
	return (long)cellui_ct_dual_sim_capability(hasSt ? &st : NULL, hasMgr ? &mgr : NULL);
}

static void
hook_ct_dual_sim_comp(id self, SEL _cmd, id completion)
{
	struct ob_cell_state st;
	if (completion && read_cell_state(&st)) {
		((void (^)(long, NSError *))completion)(ct_resolved_dual_sim_cap(), nil);
		return;
	}
	if (orig_ct_dual_sim_comp) {
		((void (*)(id, SEL, id))orig_ct_dual_sim_comp)(self, _cmd, completion);
	}
}

static long
hook_ct_dual_sim_int(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		return ct_resolved_dual_sim_cap();
	}
	return orig_ct_dual_sim_int ? ((long (*)(id, SEL))orig_ct_dual_sim_int)(self, _cmd) : 0L;
}

static long
hook_ct_dual_sim_err_int(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return ct_resolved_dual_sim_cap();
	}
	return orig_ct_dual_sim_err_int
	    ? ((long (*)(id, SEL, NSError * __autoreleasing *))orig_ct_dual_sim_err_int)(self, _cmd, err)
	    : 0L;
}

static id
hook_ct_dual_sim_err_id(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return @(ct_resolved_dual_sim_cap());
	}
	return orig_ct_dual_sim_err_id
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_dual_sim_err_id)(self, _cmd, err)
	    : nil;
}

static long
hook_ct_dual_sim_sel_err_int(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return ct_resolved_dual_sim_cap();
	}
	return orig_ct_dual_sim_sel_err_int
	    ? ((long (*)(id, SEL, NSError * __autoreleasing *))orig_ct_dual_sim_sel_err_int)(self, _cmd, err)
	    : 0L;
}

static id
hook_ct_dual_sim_sel_err_id(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return @(ct_resolved_dual_sim_cap());
	}
	return orig_ct_dual_sim_sel_err_id
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_dual_sim_sel_err_id)(self, _cmd, err)
	    : nil;
}

static id
hook_ct_get_op_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return ftm_operator_name();
	}
	return orig_ct_get_op_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_get_op_err)(self, _cmd, ctx, err)
	    : nil;
}

static id
hook_ct_get_loc_op_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return ftm_operator_name();
	}
	return orig_ct_get_loc_op_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_get_loc_op_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_copy_op_comp(id self, SEL _cmd, id ctx, id completion)
{
	if (completion) {
		((void (^)(NSString *, NSError *))completion)(ftm_operator_name(), nil);
		return;
	}
	if (orig_ct_copy_op_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_op_comp)(self, _cmd, ctx, completion);
	}
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_op_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		if (err) {
			*err = nil;
		}
		return ftm_operator_name();
	}
	return orig_ct_copy_op_err
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_op_err)(
	          self, _cmd, ctx, err))
	    : nil;
}

static NSString *
ct_plmn_code_string(BOOL isMnc)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st) || (st.flags & OB_CELL_FLAG_SIM_PRESENT) == 0u) {
		return nil;
	}
	struct ob_cell_rf_state rf;
	if (!read_cell_rf_state(&rf) || !rf.valid) {
		return nil;
	}
	const char *code = isMnc ? rf.mnc : rf.mcc;
	if (!cellui_parse_plmn_component(code, NULL)) {
		return nil;
	}
	return [NSString stringWithUTF8String:code];
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_mcc_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	NSString *code = ct_plmn_code_string(NO);
	if (code) {
		if (err) {
			*err = nil;
		}
		return code;
	}
	return orig_ct_copy_mcc_err
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_mcc_err)(
	          self, _cmd, ctx, err))
	    : nil;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_mnc_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	NSString *code = ct_plmn_code_string(YES);
	if (code) {
		if (err) {
			*err = nil;
		}
		return code;
	}
	return orig_ct_copy_mnc_err
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_mnc_err)(
	          self, _cmd, ctx, err))
	    : nil;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_last_mcc_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	NSString *code = ct_plmn_code_string(NO);
	if (code) {
		if (err) {
			*err = nil;
		}
		return code;
	}
	return orig_ct_copy_last_mcc_err
	    ? CFBridgingRelease(
	          ((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_last_mcc_err)(
	              self, _cmd, ctx, err))
	    : nil;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_last_mnc_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	NSString *code = ct_plmn_code_string(YES);
	if (code) {
		if (err) {
			*err = nil;
		}
		return code;
	}
	return orig_ct_copy_last_mnc_err
	    ? CFBridgingRelease(
	          ((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_last_mnc_err)(
	              self, _cmd, ctx, err))
	    : nil;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_reg_status_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	struct ob_cell_state st;
	if (read_cell_state(&st)) {
		const char *sym = cellui_ct_reg_display_status_symbol(&st);
		if (err) {
			*err = nil;
		}
		return ct_const_str(sym, [NSString stringWithUTF8String:sym]);
	}
	return orig_ct_copy_reg_status_err
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_reg_status_err)(
	          self, _cmd, ctx, err))
	    : nil;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_reg_disp_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	id status = build_ftm_reg_display_status();
	if (status) {
		if (err) {
			*err = nil;
		}
		return status;
	}
	return orig_ct_copy_reg_disp_err
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_reg_disp_err)(
	          self, _cmd, ctx, err))
	    : nil;
}

static void
hook_ct_copy_reg_disp_comp(id self, SEL _cmd, id ctx, id completion)
{
	id status = build_ftm_reg_display_status();
	if (status && completion) {
		((void (^)(id, NSError *))completion)(status, nil);
		return;
	}
	if (orig_ct_copy_reg_disp_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_reg_disp_comp)(self, _cmd, ctx, completion);
	}
}

static id
ct_synthetic_carrier_bundle_value(NSString *keyStr, id orig, NSError *__autoreleasing *err)
{
	if (![keyStr isKindOfClass:[NSString class]]) {
		return orig;
	}
	if ([keyStr isEqualToString:@"NRSlicing"] && !orig) {
		if (err) {
			*err = nil;
		}
		return @NO;
	}
	if ([keyStr isEqualToString:@"AllowEDGEEditing"] ||
	    [keyStr isEqualToString:@"ShowAPNEditor"] ||
	    [keyStr isEqualToString:@"Supports5G"] ||
	    [keyStr isEqualToString:@"Enable5GStandaloneByDefault"] ||
	    [keyStr isEqualToString:@"Show5GStandaloneSwitch"] ||
	    [keyStr isEqualToString:@"ShowVoiceRoamingSwitch"]) {
		if (err) {
			*err = nil;
		}
		return @YES;
	}
	if (!orig &&
	    ([keyStr isEqualToString:@"CarrierName"] ||
	     [keyStr isEqualToString:@"MVNOIdentifier"])) {
		if (err) {
			*err = nil;
		}
		return ftm_operator_name();
	}
	return orig;
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_cb_val(
    id self, SEL _cmd, id ctx, id key, id bundleType, NSError *__autoreleasing *err)
{
	id orig = orig_ct_copy_cb_val
	    ? CFBridgingRelease(((CFTypeRef (*)(id, SEL, id, id, id, NSError * __autoreleasing *))orig_ct_copy_cb_val)(
	          self, _cmd, ctx, key, bundleType, err))
	    : nil;
	return ct_synthetic_carrier_bundle_value([key isKindOfClass:[NSString class]] ? (NSString *)key : nil, orig, err);
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_cb_val_hier(
    id self, SEL _cmd, id ctx, id keyHier, id bundleType, NSError *__autoreleasing *err)
{
	id orig = orig_ct_copy_cb_val_hier
	    ? CFBridgingRelease(
	          ((CFTypeRef (*)(id, SEL, id, id, id, NSError * __autoreleasing *))orig_ct_copy_cb_val_hier)(
	              self, _cmd, ctx, keyHier, bundleType, err))
	    : nil;
	NSString *leafKey = nil;
	if ([keyHier isKindOfClass:[NSArray class]] && [(NSArray *)keyHier count] > 0) {
		id last = [(NSArray *)keyHier lastObject];
		if ([last isKindOfClass:[NSString class]]) {
			leafKey = (NSString *)last;
		}
	} else if ([keyHier isKindOfClass:[NSString class]]) {
		leafKey = (NSString *)keyHier;
	}
	return ct_synthetic_carrier_bundle_value(leafKey, orig, err);
}

static id __attribute__((ns_returns_retained))
hook_ct_copy_cb_val_def(
    id self, SEL _cmd, id defaultVal, id keyHier, id bundleType, NSError *__autoreleasing *err)
{
	id orig = orig_ct_copy_cb_val_def
	    ? CFBridgingRelease(
	          ((CFTypeRef (*)(id, SEL, id, id, id, NSError * __autoreleasing *))orig_ct_copy_cb_val_def)(
	              self, _cmd, defaultVal, keyHier, bundleType, err))
	    : nil;
	NSString *leafKey = nil;
	if ([keyHier isKindOfClass:[NSArray class]] && [(NSArray *)keyHier count] > 0) {
		id last = [(NSArray *)keyHier lastObject];
		if ([last isKindOfClass:[NSString class]]) {
			leafKey = (NSString *)last;
		}
	} else if ([keyHier isKindOfClass:[NSString class]]) {
		leafKey = (NSString *)keyHier;
	}
	id syn = ct_synthetic_carrier_bundle_value(leafKey, orig, err);
	if (!syn && defaultVal) {
		if (err) {
			*err = nil;
		}
		return defaultVal;
	}
	return syn;
}

static void
hook_ct_conn_state_comp(id self, SEL _cmd, id ctx, int connType, id completion)
{
	id status = build_ftm_connection_status();
	if (status && completion) {
		((void (^)(id, NSError *))completion)(status, nil);
		return;
	}
	if (orig_ct_conn_state_comp) {
		((void (*)(id, SEL, id, int, id))orig_ct_conn_state_comp)(self, _cmd, ctx, connType, completion);
	}
}

static void
hook_ct_roam_comp(id self, SEL _cmd, id ctx, id completion)
{
	id status = build_ftm_roaming_status();
	if (status && completion) {
		((void (^)(id, NSError *))completion)(status, nil);
		return;
	}
	if (orig_ct_roam_comp) {
		((void (*)(id, SEL, id, id))orig_ct_roam_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_ims_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	id ims = build_ftm_ims_status();
	if (ims) {
		if (err) {
			*err = nil;
		}
		return ims;
	}
	return orig_ct_ims_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_ims_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_ims_copy_comp(id self, SEL _cmd, id ctx, id completion)
{
	id ims = build_ftm_ims_status();
	if (ims && completion) {
		((void (^)(id, NSError *))completion)(ims, nil);
		return;
	}
	if (orig_ct_ims_copy_comp) {
		((void (*)(id, SEL, id, id))orig_ct_ims_copy_comp)(self, _cmd, ctx, completion);
	}
}

static void
hook_ct_ims_get_comp(id self, SEL _cmd, id ctx, id completion)
{
	id ims = build_ftm_ims_status();
	if (ims && completion) {
		((void (^)(id, NSError *))completion)(ims, nil);
		return;
	}
	if (orig_ct_ims_get_comp) {
		((void (*)(id, SEL, id, id))orig_ct_ims_get_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_band_info_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id bandInfo = build_ftm_band_info();
	if (bandInfo) {
		if (err) {
			*err = nil;
		}
		return bandInfo;
	}
	return orig_ct_band_info_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_band_info_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_band_info_comp(id self, SEL _cmd, id ctx, id completion)
{
	id bandInfo = build_ftm_band_info();
	if (bandInfo && completion) {
		((void (^)(id, NSError *))completion)(bandInfo, nil);
		return;
	}
	if (orig_ct_band_info_comp) {
		((void (*)(id, SEL, id, id))orig_ct_band_info_comp)(self, _cmd, ctx, completion);
	}
}

static void
hook_ct_copy_band_info_comp(id self, SEL _cmd, id ctx, id completion)
{
	id bandInfo = build_ftm_band_info();
	if (bandInfo && completion) {
		((void (^)(id, NSError *))completion)(bandInfo, nil);
		return;
	}
	if (orig_ct_copy_band_info_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_band_info_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_sys_cfg_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id cfg = build_ftm_system_configuration();
	if (cfg) {
		if (err) {
			*err = nil;
		}
		return cfg;
	}
	return orig_ct_sys_cfg_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_sys_cfg_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_sys_cfg_comp(id self, SEL _cmd, id ctx, id completion)
{
	id cfg = build_ftm_system_configuration();
	if (cfg && completion) {
		((void (^)(id, NSError *))completion)(cfg, nil);
		return;
	}
	if (orig_ct_sys_cfg_comp) {
		((void (*)(id, SEL, id, id))orig_ct_sys_cfg_comp)(self, _cmd, ctx, completion);
	}
}

static void
hook_ct_sys_cfg_comp2(id self, SEL _cmd, id ctx, id completion)
{
	id cfg = build_ftm_system_configuration();
	if (cfg && completion) {
		((void (^)(id, NSError *))completion)(cfg, nil);
		return;
	}
	if (orig_ct_sys_cfg_comp2) {
		((void (*)(id, SEL, id, id))orig_ct_sys_cfg_comp2)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_data_status_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id ds = build_ftm_data_status();
	if (ds) {
		if (err) {
			*err = nil;
		}
		return ds;
	}
	return orig_ct_data_status_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_data_status_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_data_status_comp(id self, SEL _cmd, id ctx, id completion)
{
	id ds = build_ftm_data_status();
	if (ds && completion) {
		((void (^)(id, NSError *))completion)(ds, nil);
		return;
	}
	if (orig_ct_data_status_comp) {
		((void (*)(id, SEL, id, id))orig_ct_data_status_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_data_status_basic_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id ds = build_ftm_data_status_basic();
	if (ds) {
		if (err) {
			*err = nil;
		}
		return ds;
	}
	return orig_ct_data_status_basic_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_data_status_basic_err)(
	          self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_data_status_basic_comp(id self, SEL _cmd, id ctx, id completion)
{
	id ds = build_ftm_data_status_basic();
	if (ds && completion) {
		((void (^)(id, NSError *))completion)(ds, nil);
		return;
	}
	if (orig_ct_data_status_basic_comp) {
		((void (*)(id, SEL, id, id))orig_ct_data_status_basic_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_supports_5g_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return @YES;
}

static BOOL
hook_ct_supports_5g_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return YES;
}

static id
hook_ct_intl_data_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		if (err) {
			*err = nil;
		}
		return @(mgr.data_roaming != 0);
	}
	return orig_ct_intl_data_id
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_intl_data_id)(self, _cmd, ctx, err)
	    : @NO;
}

static BOOL
hook_ct_intl_data_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		if (err) {
			*err = nil;
		}
		return mgr.data_roaming ? YES : NO;
	}
	return orig_ct_intl_data_bool
	    ? ((BOOL(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_intl_data_bool)(self, _cmd, ctx, err)
	    : NO;
}

static id
hook_ct_intl_data_sync_id(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		if (err) {
			*err = nil;
		}
		return @(mgr.data_roaming != 0);
	}
	return orig_ct_intl_data_sync_id
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_intl_data_sync_id)(self, _cmd, err)
	    : @NO;
}

static BOOL
hook_ct_intl_data_sync_bool(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	struct ob_cell_manager_state mgr;
	if (read_cell_manager_state(&mgr)) {
		if (err) {
			*err = nil;
		}
		return mgr.data_roaming ? YES : NO;
	}
	return orig_ct_intl_data_sync_bool
	    ? ((BOOL(*)(id, SEL, NSError * __autoreleasing *))orig_ct_intl_data_sync_bool)(self, _cmd, err)
	    : NO;
}

static id
hook_ct_set_intl_data_id_bool(id self, SEL _cmd, id ctx, BOOL status, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	bool ok = write_cell_roaming_enabled(status ? true : false);
	if (err) {
		*err = nil;
	}
	return @(ok);
}

static BOOL
hook_ct_set_intl_data_bool_bool(id self, SEL _cmd, id ctx, BOOL status, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	bool ok = write_cell_roaming_enabled(status ? true : false);
	if (err) {
		*err = nil;
	}
	return ok ? YES : NO;
}

static id
hook_ct_set_intl_data_id_id(id self, SEL _cmd, id ctx, id status, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	BOOL en = [status respondsToSelector:@selector(boolValue)] ? [status boolValue] : NO;
	bool ok = write_cell_roaming_enabled(en ? true : false);
	if (err) {
		*err = nil;
	}
	return @(ok);
}

static BOOL
hook_ct_set_intl_data_bool_id(id self, SEL _cmd, id ctx, id status, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	BOOL en = [status respondsToSelector:@selector(boolValue)] ? [status boolValue] : NO;
	bool ok = write_cell_roaming_enabled(en ? true : false);
	if (err) {
		*err = nil;
	}
	return ok ? YES : NO;
}

static id
hook_ct_get_rat_sel_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id rat = build_ftm_rat_selection();
	if (rat) {
		if (err) {
			*err = nil;
		}
		return rat;
	}
	return orig_ct_get_rat_sel_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_get_rat_sel_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_get_rat_sel_comp(id self, SEL _cmd, id ctx, id completion)
{
	id rat = build_ftm_rat_selection();
	if (rat && completion) {
		((void (^)(id, NSError *))completion)(rat, nil);
		return;
	}
	if (orig_ct_get_rat_sel_comp) {
		((void (*)(id, SEL, id, id))orig_ct_get_rat_sel_comp)(self, _cmd, ctx, completion);
	}
}

static uint8_t
ct_rat_pref_current(void)
{
	struct ob_cell_local_info local;
	if (read_cell_local_info(&local) && local.rat_pref <= OB_CELL_RAT_PREF_LTE) {
		cellui_seed_smart_data_mode_from_pref(local.rat_pref);
		return local.rat_pref;
	}
	struct ob_cell_state st;
	if (read_cell_state(&st) && st.rat != OB_CELL_RAT_5G_NR) {
		cellui_seed_smart_data_mode_from_pref(OB_CELL_RAT_PREF_LTE);
		return OB_CELL_RAT_PREF_LTE;
	}
	cellui_seed_smart_data_mode_from_pref(OB_CELL_RAT_PREF_5G_AUTO);
	return OB_CELL_RAT_PREF_5G_AUTO;
}

static id
build_ftm_phone_number_info(void)
{
	Class cls = NSClassFromString(@"CTPhoneNumberInfo");
	if (!cls) {
		return nil;
	}
	NSString *raw = cellui_local_msisdn_string(NO);
	NSString *disp = cellui_local_msisdn_string(YES);
	struct ob_cell_state st;
	BOOL hasCell = read_cell_state(&st) ? YES : NO;
	if (!raw && !hasCell) {
		return nil;
	}
	id info = nil;
	@try {
		info = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		return nil;
	}
	if (!info) {
		return nil;
	}
	struct ob_cell_manager_state mgr;
	uint8_t slotNum = read_cell_manager_state(&mgr) ? mgr.active_voice_slot : 1u;
	cellui_safe_set_obj_field(
	    info, "setLabel:", "label", "_label", ns_string_or_empty(cellui_sub_slot_label(slotNum)));
	cellui_safe_set_obj_field(info, "setNumber:", "number", "_number", raw);
	cellui_safe_set_obj_field(
	    info, "setDisplayPhoneNumber:", "displayPhoneNumber", "_displayPhoneNumber", disp ? disp : raw);
	cellui_safe_set_bool_field(info, "setIsPresent:", "isPresent", "_isPresent", raw != nil);
	cellui_safe_set_bool_field(info, "setIsEditable:", "isEditable", "_isEditable", NO);
	cellui_safe_set_bool_field(info, "setIsRead:", "isRead", "_isRead", YES);
	return info;
}

static id
build_supported_max_data_rates(void)
{
	Class cls = NSClassFromString(@"CTSupportedMaxDataRates");
	if (!cls) {
		return nil;
	}
	NSArray *rates = @[@3, @4];
	id obj = nil;
	SEL initRatesSel = NSSelectorFromString(@"initWithRates:");
	@try {
		if ([cls instancesRespondToSelector:initRatesSel]) {
			obj = ((id(*)(id, SEL, id))objc_msgSend)([cls alloc], initRatesSel, rates);
		} else {
			obj = [[cls alloc] init];
		}
	} @catch (NSException *ex) {
		(void)ex;
		obj = nil;
	}
	if (obj) {
		cellui_safe_set_obj_field(obj, "setRates:", "rates", "_rates", rates);
	}
	return obj;
}

static id
build_nr_status(void)
{
	Class cls = NSClassFromString(@"CTNRStatus");
	if (!cls) {
		return nil;
	}
	struct ob_cell_local_info local;
	BOOL saDisabled = NO;
	if (read_cell_local_info(&local)) {
		saDisabled = (local.nr_sa_enabled == 0u) ? YES : NO;
	}
	id st = nil;
	@try {
		SEL initD27 = NSSelectorFromString(
		    @"initWithSASwitchVisible:saSwitchConfigurable:saDisabledByBaseband:"
		    @"saDisabledReasonMask:nsaDisabledByBaseband:nsaDisabledReasonMask:");
		Method d27M = class_getInstanceMethod(cls, initD27);
		if (d27M && method_getNumberOfArguments(d27M) == 8u) {
			st = ((id(*)(id, SEL, BOOL, BOOL, BOOL, NSUInteger, BOOL, NSUInteger))objc_msgSend)(
			    [cls alloc], initD27, YES, YES, saDisabled, 0UL, NO, 0UL);
		} else {
			SEL initFull = NSSelectorFromString(@"initWithSADisabled:nsaDisabled:saReasonMask:nsaReasonMask:");
			if ([cls instancesRespondToSelector:initFull]) {
				st = ((id(*)(id, SEL, BOOL, BOOL, NSUInteger, NSUInteger))objc_msgSend)(
				    [cls alloc], initFull, saDisabled, NO, 0UL, 0UL);
			} else {
				st = [[cls alloc] init];
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
		st = nil;
	}
	if (st) {
		cellui_safe_set_bool_field(st, "setSaSwitchVisible:", "saSwitchVisible", "_saSwitchVisible", YES);
		cellui_safe_set_bool_field(st, "setIsSASwitchVisible:", "isSASwitchVisible", "_isSASwitchVisible", YES);
		cellui_safe_set_bool_field(
		    st, "setSaSwitchConfigurable:", "saSwitchConfigurable", "_saSwitchConfigurable", YES);
		cellui_safe_set_bool_field(
		    st, "setIsSASwitchConfigurable:", "isSASwitchConfigurable", "_isSASwitchConfigurable", YES);
		cellui_safe_set_bool_field(st, "setSaDisabled:", "saDisabled", "_saDisabled", saDisabled);
		cellui_safe_set_bool_field(
		    st, "setSaDisabledByBaseband:", "saDisabledByBaseband", "_saDisabledByBaseband", saDisabled);
		cellui_safe_set_bool_field(st, "setIsSADisabled:", "isSADisabled", "_isSADisabled", saDisabled);
		cellui_safe_set_bool_field(st, "setNsaDisabled:", "nsaDisabled", "_nsaDisabled", NO);
		cellui_safe_set_bool_field(
		    st, "setNsaDisabledByBaseband:", "nsaDisabledByBaseband", "_nsaDisabledByBaseband", NO);
		cellui_safe_set_bool_field(st, "setIsNSADisabled:", "isNSADisabled", "_isNSADisabled", NO);
	}
	return st;
}

static NSString *const kCellUIPdpUsageBaselineKey = @"com.oneios.cellui.pdpUsageBaseline";

static uint64_t
cellui_sat_add_u64(uint64_t a, uint64_t b)
{
	return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static bool
cellui_read_pdp_ip0_iflist2(uint64_t *outBytes)
{
	if (!outBytes) {
		return false;
	}
	int mib[6] = { CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0 };
	size_t len = 0;
	if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len < sizeof(struct if_msghdr2)) {
		return false;
	}
	uint8_t *buf = (uint8_t *)malloc(len);
	if (!buf) {
		return false;
	}
	bool found = false;
	if (sysctl(mib, 6, buf, &len, NULL, 0) == 0) {
		const uint8_t *cur = buf;
		const uint8_t *end = buf + len;
		while (cur + sizeof(struct if_msghdr) <= end) {
			struct if_msghdr hdr;
			memcpy(&hdr, cur, sizeof(hdr));
			if (hdr.ifm_msglen < sizeof(struct if_msghdr) || cur + hdr.ifm_msglen > end) {
				break;
			}
			if (hdr.ifm_type == RTM_IFINFO2 && hdr.ifm_msglen >= sizeof(struct if_msghdr2)) {
				struct if_msghdr2 ifm2;
				memcpy(&ifm2, cur, sizeof(ifm2));
				if ((ifm2.ifm_addrs & RTA_IFP) != 0 && (ifm2.ifm_addrs & (RTA_IFP - 1)) == 0) {
					size_t sdlOff = sizeof(struct if_msghdr2);
					size_t nameOff = sdlOff + offsetof(struct sockaddr_dl, sdl_data);
					if (nameOff <= (size_t)hdr.ifm_msglen) {
						struct sockaddr_dl sdl;
						size_t copyLen = (size_t)hdr.ifm_msglen - sdlOff;
						if (copyLen > sizeof(sdl)) {
							copyLen = sizeof(sdl);
						}
						memset(&sdl, 0, sizeof(sdl));
						memcpy(&sdl, cur + sdlOff, copyLen);
						if (sdl.sdl_family == AF_LINK && sdl.sdl_nlen == 7u &&
						    nameOff + 7u <= (size_t)hdr.ifm_msglen &&
						    memcmp(cur + nameOff, "pdp_ip0", 7u) == 0) {
							*outBytes = cellui_sat_add_u64(
							    (uint64_t)ifm2.ifm_data.ifi_ibytes,
							    (uint64_t)ifm2.ifm_data.ifi_obytes);
							found = true;
							break;
						}
					}
				}
			}
			cur += hdr.ifm_msglen;
		}
	}
	free(buf);
	return found;
}

static uint64_t
cellui_read_pdp_ip0_raw_bytes(void)
{
	uint64_t total = 0ULL;
	if (cellui_read_pdp_ip0_iflist2(&total)) {
		return total;
	}
	struct ifaddrs *ifap = NULL;
	if (getifaddrs(&ifap) != 0 || !ifap) {
		return 0ULL;
	}
	static os_unfair_lock s_u32_wrap_lock = OS_UNFAIR_LOCK_INIT;
	static uint32_t s_last_in32 = 0u;
	static uint32_t s_last_out32 = 0u;
	static uint64_t s_carry_in = 0ULL;
	static uint64_t s_carry_out = 0ULL;
	static bool s_have_prev32 = false;
	for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || strcmp(ifa->ifa_name, "pdp_ip0") != 0 || !ifa->ifa_addr ||
		    ifa->ifa_addr->sa_family != AF_LINK || !ifa->ifa_data) {
			continue;
		}
		struct if_data ifd;
		memcpy(&ifd, ifa->ifa_data, sizeof(ifd));
		os_unfair_lock_lock(&s_u32_wrap_lock);
		if (s_have_prev32) {
			if (ifd.ifi_ibytes < s_last_in32) {
				s_carry_in += (1ULL << 32);
			}
			if (ifd.ifi_obytes < s_last_out32) {
				s_carry_out += (1ULL << 32);
			}
		}
		s_last_in32 = ifd.ifi_ibytes;
		s_last_out32 = ifd.ifi_obytes;
		s_have_prev32 = true;
		uint64_t inTotal = s_carry_in + (uint64_t)ifd.ifi_ibytes;
		uint64_t outTotal = s_carry_out + (uint64_t)ifd.ifi_obytes;
		os_unfair_lock_unlock(&s_u32_wrap_lock);
		total = cellui_sat_add_u64(inTotal, outTotal);
		break;
	}
	freeifaddrs(ifap);
	return total;
}

static uint64_t
cellui_read_pdp_usage_bytes(void)
{
	uint64_t raw = cellui_read_pdp_ip0_raw_bytes();
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	id baseObj = [defaults objectForKey:kCellUIPdpUsageBaselineKey];
	if (![baseObj isKindOfClass:[NSNumber class]]) {
		return raw;
	}
	uint64_t base = [(NSNumber *)baseObj unsignedLongLongValue];
	if (raw < base) {
		[defaults removeObjectForKey:kCellUIPdpUsageBaselineKey];
		return raw;
	}
	return raw - base;
}

static void
cellui_reset_pdp_usage_baseline(void)
{
	uint64_t raw = cellui_read_pdp_ip0_raw_bytes();
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	[defaults setObject:@((unsigned long long)raw) forKey:kCellUIPdpUsageBaselineKey];
	[defaults synchronize];
}

static id
cellui_build_ct_data_usage_obj(uint64_t bytes)
{
	Class cls = NSClassFromString(@"CTDataUsage");
	if (!cls) {
		return nil;
	}
	NSUInteger homeBytes = (bytes > (uint64_t)NSUIntegerMax) ? NSUIntegerMax : (NSUInteger)bytes;
	id obj = nil;
	@try {
		SEL initSel = NSSelectorFromString(@"initWithHome:roaming:");
		Method m = class_getInstanceMethod(cls, initSel);
		if (m && method_getNumberOfArguments(m) == 4u) {
			char retType[16] = { 0 };
			char arg2[16] = { 0 };
			char arg3[16] = { 0 };
			method_getReturnType(m, retType, sizeof(retType));
			method_getArgumentType(m, 2u, arg2, sizeof(arg2));
			method_getArgumentType(m, 3u, arg3, sizeof(arg3));
			if (retType[0] == '@' && arg2[0] != '@' && arg3[0] != '@') {
				obj = ((id(*)(id, SEL, NSUInteger, NSUInteger))objc_msgSend)(
				    [cls alloc], initSel, homeBytes, (NSUInteger)0);
			}
		}
		if (!obj) {
			obj = [[cls alloc] init];
		}
	} @catch (NSException *ex) {
		(void)ex;
		obj = nil;
	}
	if (obj) {
		cellui_safe_set_u64_field(obj, "setCellularHome:", "cellularHome", "_cellularHome", bytes);
		cellui_safe_set_u64_field(obj, "setNative:", "native", "_native", bytes);
	}
	return obj;
}

static id
cellui_build_ct_data_used_obj(id nativeUsage, id proxiedUsage)
{
	Class cls = NSClassFromString(@"CTDataUsed");
	if (!cls) {
		return nil;
	}
	id obj = nil;
	@try {
		SEL initSel = NSSelectorFromString(@"initWithUsage:proxied:");
		Method m = class_getInstanceMethod(cls, initSel);
		if (m && method_getNumberOfArguments(m) == 4u) {
			char retType[16] = { 0 };
			char arg2[16] = { 0 };
			char arg3[16] = { 0 };
			method_getReturnType(m, retType, sizeof(retType));
			method_getArgumentType(m, 2u, arg2, sizeof(arg2));
			method_getArgumentType(m, 3u, arg3, sizeof(arg3));
			if (retType[0] == '@' && arg2[0] == '@' && arg3[0] == '@') {
				obj = ((id(*)(id, SEL, id, id))objc_msgSend)([cls alloc], initSel, nativeUsage, proxiedUsage);
			}
		}
		if (!obj) {
			obj = [[cls alloc] init];
		}
	} @catch (NSException *ex) {
		(void)ex;
		obj = nil;
	}
	if (obj) {
		cellui_safe_set_obj_field(obj, "setNative:", "native", "_native", nativeUsage);
		cellui_safe_set_obj_field(obj, "setProxied:", "proxied", "_proxied", proxiedUsage);
	}
	return obj;
}

static id
build_device_data_usage(NSUInteger requestedPeriods)
{
	Class cls = NSClassFromString(@"CTDeviceDataUsage");
	if (!cls) {
		return nil;
	}
	NSUInteger periods = (NSUInteger)cellui_usage_period_count((size_t)requestedPeriods);
	id obj = nil;
	@try {
		obj = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		return nil;
	}
	if (!obj) {
		return nil;
	}
	uint64_t totalBytes = cellui_read_pdp_usage_bytes();
	id curUsage = cellui_build_ct_data_usage_obj(totalBytes);
	id zeroUsage = cellui_build_ct_data_usage_obj(0ULL);
	id curUsed = cellui_build_ct_data_used_obj(curUsage, zeroUsage);
	id zeroUsed = cellui_build_ct_data_used_obj(zeroUsage, zeroUsage);

	NSMutableDictionary *sysServices = [NSMutableDictionary dictionary];
	Class perAppCls = NSClassFromString(@"CTPerAppDataUsage");
	NSString *serviceLabel = [NSString stringWithUTF8String:cellui_usage_system_service_label()];
	if (!serviceLabel || serviceLabel.length == 0u) {
		serviceLabel = @"General";
	}
	if (perAppCls) {
		id perApp = nil;
		bool usedInitWithPeriods = false;
		@try {
			SEL initSel = NSSelectorFromString(@"init:withPeriods:");
			Method m = class_getInstanceMethod(perAppCls, initSel);
			if (m && method_getNumberOfArguments(m) == 4u) {
				char retType[16] = { 0 };
				char arg2[16] = { 0 };
				char arg3[16] = { 0 };
				method_getReturnType(m, retType, sizeof(retType));
				method_getArgumentType(m, 2u, arg2, sizeof(arg2));
				method_getArgumentType(m, 3u, arg3, sizeof(arg3));
				if (retType[0] == '@' && arg2[0] == '@' && arg3[0] != '@') {
					perApp = ((id (*)(id, SEL, id, NSUInteger))objc_msgSend)(
					    [perAppCls alloc], initSel, serviceLabel, periods);
					if (perApp) {
						usedInitWithPeriods = true;
					}
				}
			}
			if (!perApp) {
				perApp = [[perAppCls alloc] init];
			}
		} @catch (NSException *ex) {
			(void)ex;
			perApp = nil;
		}
		if (perApp) {
			BOOL populatedUsed = NO;
			if (usedInitWithPeriods) {
				SEL usedSel = NSSelectorFromString(@"used");
				id usedObj = [perApp respondsToSelector:usedSel]
				    ? ((id (*)(id, SEL))objc_msgSend)(perApp, usedSel)
				    : nil;
				if ([usedObj isKindOfClass:[NSArray class]] && [(NSArray *)usedObj count] > 0u) {
					populatedUsed = YES;
					if (curUsage) {
						id firstUsed = [(NSArray *)usedObj objectAtIndex:0u];
						SEL addNativeSel = NSSelectorFromString(@"addNativeUsage:");
						if (firstUsed && [firstUsed respondsToSelector:addNativeSel]) {
							@try {
								((void (*)(id, SEL, id))objc_msgSend)(
								    firstUsed, addNativeSel, curUsage);
							} @catch (NSException *ex) {
								(void)ex;
							}
						} else if (firstUsed) {
							cellui_safe_set_obj_field(
							    firstUsed, "setNative:", "native", "_native", curUsage);
						}
					}
				}
			} else {
				cellui_safe_set_obj_field(
				    perApp, "setDisplayName:", "displayName", "_displayName", serviceLabel);
			}
			if (!populatedUsed && curUsed) {
				NSMutableArray *usedArr = [NSMutableArray arrayWithCapacity:periods];
				[usedArr addObject:curUsed];
				for (NSUInteger i = 1u; i < periods; i++) {
					[usedArr addObject:(zeroUsed ? zeroUsed : curUsed)];
				}
				cellui_safe_set_obj_field(perApp, "setUsed:", "used", "_used", usedArr);
			}
			NSString *dispName = nil;
			SEL dispSel = NSSelectorFromString(@"displayName");
			if ([perApp respondsToSelector:dispSel]) {
				id v = ((id (*)(id, SEL))objc_msgSend)(perApp, dispSel);
				if ([v isKindOfClass:[NSString class]]) {
					dispName = (NSString *)v;
				}
			}
			if (!dispName || dispName.length == 0u) {
				@try {
					id v = [perApp valueForKey:@"displayName"];
					if ([v isKindOfClass:[NSString class]]) {
						dispName = (NSString *)v;
					}
				} @catch (NSException *ex) {
					(void)ex;
				}
			}
			if ([dispName isKindOfClass:[NSString class]] && dispName.length > 0u) {
				sysServices[@"com.oneios.cellular"] = perApp;
			}
		}
	}

	NSMutableArray *wifiAssist = [NSMutableArray arrayWithCapacity:periods];
	if (zeroUsage) {
		for (NSUInteger i = 0u; i < periods; i++) {
			[wifiAssist addObject:zeroUsage];
		}
	}

	cellui_safe_set_int_field(obj, "setPeriods:", "periods", "_periods", (long)periods);
	cellui_safe_set_obj_field(obj, "setApps:", "apps", "_apps", [NSMutableDictionary dictionary]);
	cellui_safe_set_obj_field(
	    obj, "setUninstalledApps:", "uninstalledApps", "_uninstalledApps", [NSMutableDictionary dictionary]);
	cellui_safe_set_obj_field(
	    obj, "setProxiedOnlyApps:", "proxiedOnlyApps", "_proxiedOnlyApps", [NSMutableDictionary dictionary]);
	cellui_safe_set_obj_field(obj, "setHiddenApps:", "hiddenApps", "_hiddenApps", [NSMutableDictionary dictionary]);
	cellui_safe_set_obj_field(obj, "setWifiAssist:", "wifiAssist", "_wifiAssist", wifiAssist);
	cellui_safe_set_obj_field(obj, "setSystemServices:", "systemServices", "_systemServices", sysServices);
	return obj;
}

static id
build_data_usage_workspace(void)
{
	Class cls = NSClassFromString(@"CTCellularUsageWorkspaceInfo");
	if (!cls) {
		cls = NSClassFromString(@"CTDataUsageWorkspaceInfo");
	}
	if (!cls) {
		return nil;
	}
	id obj = nil;
	bool usedFullInit = false;
	SEL initSel = NSSelectorFromString(
	    @"initWithSubscriberTag:metaDataForHomeCountry:metaDataForRoaming:"
	    @"billingCycleEndDate:previousBillingCycleDate:billingCycleSupported:"
	    @"carrierSpaceSupported:workspaceName:workspacePath:");
	@try {
		Method m = class_getInstanceMethod(cls, initSel);
		if (m && method_getNumberOfArguments(m) == 11u) {
			char retType[16] = { 0 };
			method_getReturnType(m, retType, sizeof(retType));
			bool allObj = (retType[0] == '@');
			for (unsigned int i = 2u; i < 11u && allObj; i++) {
				char argType[16] = { 0 };
				method_getArgumentType(m, i, argType, sizeof(argType));
				if (argType[0] != '@') {
					allObj = false;
				}
			}
			if (allObj) {
				obj = ((id (*)(id, SEL, id, id, id, id, id, id, id, id, id))objc_msgSend)(
				    [cls alloc],
				    initSel,
				    @1,
				    @0,
				    @0,
				    nil,
				    nil,
				    @NO,
				    @NO,
				    @"com.oneios.cellular",
				    @"");
				if (obj) {
					usedFullInit = true;
				}
			}
		}
		if (!obj) {
			obj = [[cls alloc] init];
		}
	} @catch (NSException *ex) {
		(void)ex;
		return nil;
	}
	if (obj && !usedFullInit) {
		cellui_safe_set_obj_field(obj, "setSubscriberTag:", "subscriberTag", "_subscriberTag", @1);
		cellui_safe_set_bool_field(
		    obj, "setBillingCycleSupported:", "billingCycleSupported", "_billingCycleSupported", NO);
		cellui_safe_set_bool_field(
		    obj, "setCarrierSpaceSupported:", "carrierSpaceSupported", "_carrierSpaceSupported", NO);
		cellui_safe_set_obj_field(
		    obj, "setWorkspaceName:", "workspaceName", "_workspaceName", @"com.oneios.cellular");
		cellui_safe_set_obj_field(obj, "setWorkspacePath:", "workspacePath", "_workspacePath", @"");
	}
	return obj;
}

static id
build_ftm_cell_id_info(void)
{
	Class cls = NSClassFromString(@"CTCellIdInfo");
	if (!cls) {
		return nil;
	}
	struct ob_cell_local_info local;
	if (!read_cell_local_info(&local) || (local.flags & OB_CELL_LOCAL_FLAG_CELL_ID) == 0u) {
		return nil;
	}
	id info = nil;
	@try {
		info = [[cls alloc] init];
	} @catch (NSException *ex) {
		(void)ex;
		return nil;
	}
	if (!info) {
		return nil;
	}
	if (cellui_prop_has_type(cls, "cellId", "NSString")) {
		cellui_safe_set_obj_field(
		    info, "setCellId:", "cellId", "_cellId",
		    [NSString stringWithFormat:@"%llu", (unsigned long long)local.cell_id]);
	} else {
		cellui_safe_set_u64_field(info, "setCellId:", "cellId", "_cellId", local.cell_id);
	}
	if (cellui_prop_has_type(cls, "baseId", "NSString")) {
		cellui_safe_set_obj_field(info, "setBaseId:", "baseId", "_baseId", @"0");
	} else {
		Ivar baseIv = class_getInstanceVariable(cls, "_baseId");
		const char *baseEnc = baseIv ? ivar_getTypeEncoding(baseIv) : NULL;
		if (cellui_prop_has_type(cls, "baseId", "NSNumber") || (baseEnc && baseEnc[0] == '@')) {
			cellui_safe_set_obj_field(info, "setBaseId:", "baseId", "_baseId", @0);
		} else {
			cellui_safe_set_u64_field(info, "setBaseId:", "baseId", "_baseId", 0ULL);
		}
	}
	return info;
}

static id
hook_ct_get_phone_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id info = build_ftm_phone_number_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_get_phone_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_get_phone_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_get_phone_comp(id self, SEL _cmd, id ctx, id completion)
{
	id info = build_ftm_phone_number_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_get_phone_comp) {
		((void (*)(id, SEL, id, id))orig_ct_get_phone_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_get_phone_noarg_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id info = build_ftm_phone_number_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_get_phone_noarg_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_get_phone_noarg_err)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_get_phone_noarg_comp(id self, SEL _cmd, id completion)
{
	id info = build_ftm_phone_number_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_get_phone_noarg_comp) {
		((void (*)(id, SEL, id))orig_ct_get_phone_noarg_comp)(self, _cmd, completion);
	}
}

static void
hook_ct_get_phone_with_comp_comp(id self, SEL _cmd, id ctx, id completion)
{
	id info = build_ftm_phone_number_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_get_phone_with_comp_comp) {
		((void (*)(id, SEL, id, id))orig_ct_get_phone_with_comp_comp)(self, _cmd, ctx, completion);
	}
}

static void
hook_ct_copy_cell_id_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)ctx;
	id info = build_ftm_cell_id_info();
	if (info && completion) {
		((void (^)(id, NSError *))completion)(info, nil);
		return;
	}
	if (orig_ct_copy_cell_id_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_cell_id_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_copy_pub_cell_id_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id info = build_ftm_cell_id_info();
	if (info) {
		if (err) {
			*err = nil;
		}
		return info;
	}
	return orig_ct_copy_pub_cell_id_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_copy_pub_cell_id_err)(self, _cmd, ctx, err)
	    : nil;
}

static id
hook_ct_supp_rates_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id rates = build_supported_max_data_rates();
	if (rates) {
		if (err) {
			*err = nil;
		}
		return rates;
	}
	return orig_ct_supp_rates_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_supp_rates_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_supp_rates_comp(id self, SEL _cmd, id ctx, id completion)
{
	id rates = build_supported_max_data_rates();
	if (rates && completion) {
		((void (^)(id, NSError *))completion)(rates, nil);
		return;
	}
	if (orig_ct_supp_rates_comp) {
		((void (*)(id, SEL, id, id))orig_ct_supp_rates_comp)(self, _cmd, ctx, completion);
	}
}

static long
hook_ct_max_rate_err_int(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return cellui_rat_pref_to_max_data_rate(ct_rat_pref_current());
}

static id
hook_ct_max_rate_err_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return @(cellui_rat_pref_to_max_data_rate(ct_rat_pref_current()));
}

static void
hook_ct_max_rate_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (completion) {
		((void (^)(long, NSError *))completion)(cellui_rat_pref_to_max_data_rate(ct_rat_pref_current()), nil);
		return;
	}
	if (orig_ct_max_rate_comp) {
		((void (*)(id, SEL, id, id))orig_ct_max_rate_comp)(self, _cmd, ctx, completion);
	}
}

static bool
cellui_apply_max_data_rate(long rate)
{
	(void)ct_rat_pref_current();
	bool smart = atomic_load(&g_smart_data_mode);
	os_unfair_lock_lock(&g_rat_coalesce_lock);
	g_rat_coalesce.smart_data_mode = smart;
	uint8_t nextPref = cellui_rat_coalesce_commit_max_rate(&g_rat_coalesce, rate);
	atomic_store(&g_rat_commit_gen, g_rat_coalesce.gen);
	os_unfair_lock_unlock(&g_rat_coalesce_lock);
	return write_cell_rat_pref(nextPref, OB_CELL_NR_SA_UNCHANGED);
}

static id
hook_ct_set_max_rate_ret_err_int(id self, SEL _cmd, id ctx, long long rate)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	(void)cellui_apply_max_data_rate((long)rate);
	return nil;
}

static id
hook_ct_set_max_rate_ret_err_id(id self, SEL _cmd, id ctx, id rateObj)
{
	long long rate = [rateObj respondsToSelector:@selector(longLongValue)] ? [rateObj longLongValue] : 4LL;
	return hook_ct_set_max_rate_ret_err_int(self, _cmd, ctx, rate);
}

static void
hook_ct_set_max_rate_comp_int(id self, SEL _cmd, id ctx, long rate, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	(void)cellui_apply_max_data_rate(rate);
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_set_max_rate_comp_int) {
		((void (*)(id, SEL, id, long, id))orig_ct_set_max_rate_comp_int)(self, _cmd, ctx, rate, completion);
	}
}

static void
hook_ct_set_max_rate_comp_id(id self, SEL _cmd, id ctx, id rateObj, id completion)
{
	long rate = [rateObj respondsToSelector:@selector(longValue)] ? [rateObj longValue] : 4L;
	hook_ct_set_max_rate_comp_int(self, _cmd, ctx, rate, completion);
}

static BOOL
hook_ct_set_max_rate_err_int(id self, SEL _cmd, id ctx, long rate, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	bool ok = cellui_apply_max_data_rate(rate);
	if (err) {
		*err = nil;
	}
	return ok ? YES : NO;
}

static id
hook_ct_set_max_rate_err_id(id self, SEL _cmd, id ctx, id rateObj, NSError *__autoreleasing *err)
{
	long rate = [rateObj respondsToSelector:@selector(longValue)] ? [rateObj longValue] : 4L;
	return @(hook_ct_set_max_rate_err_int(self, _cmd, ctx, rate, err));
}

static BOOL
hook_ct_smart_data_err_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return cellui_rat_pref_is_smart_data_mode(ct_rat_pref_current()) ? YES : NO;
}

static id
hook_ct_smart_data_err_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return @(hook_ct_smart_data_err_bool(self, _cmd, ctx, err));
}

static BOOL
hook_ct_smart_data_sync_err_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return hook_ct_smart_data_err_bool(self, _cmd, ctx, err);
}

static id
hook_ct_smart_data_sync_err_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return @(hook_ct_smart_data_err_bool(self, _cmd, ctx, err));
}

static BOOL
hook_ct_smart_data_supp_err_bool(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	if (err) {
		*err = nil;
	}
	return YES;
}

static BOOL
hook_ct_smart_data_supp_err4_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	return hook_ct_smart_data_supp_err_bool(self, _cmd, err);
}

static void
hook_ct_smart_data_supp_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (completion) {
		((void (^)(BOOL, NSError *))completion)(YES, nil);
		return;
	}
	if (orig_ct_smart_data_supp_comp) {
		((void (*)(id, SEL, id, id))orig_ct_smart_data_supp_comp)(self, _cmd, ctx, completion);
	}
}

static void
hook_ct_smart_data_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (completion) {
		BOOL smart = cellui_rat_pref_is_smart_data_mode(ct_rat_pref_current()) ? YES : NO;
		((void (^)(BOOL, NSError *))completion)(smart, nil);
		return;
	}
	if (orig_ct_smart_data_comp) {
		((void (*)(id, SEL, id, id))orig_ct_smart_data_comp)(self, _cmd, ctx, completion);
	}
}

static void
cellui_apply_smart_data_mode(BOOL enabled)
{
	atomic_store(&g_smart_data_mode, enabled ? true : false);
	atomic_store(&g_smart_data_mode_seeded, true);
	uint8_t curPref = ct_rat_pref_current();
	os_unfair_lock_lock(&g_rat_coalesce_lock);
	g_rat_coalesce.rat_pref = curPref;
	uint32_t gen = cellui_rat_coalesce_begin_smart(&g_rat_coalesce, enabled ? true : false);
	atomic_store(&g_rat_commit_gen, gen);
	os_unfair_lock_unlock(&g_rat_coalesce_lock);

	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(50 * NSEC_PER_MSEC)),
	               dispatch_get_main_queue(),
	               ^{
		               if (atomic_load(&g_rat_commit_gen) != gen) {
			               return;
		               }
		               uint8_t livePref = ct_rat_pref_current();
		               uint8_t nextPref = livePref;
		               bool shouldWrite = false;
		               os_unfair_lock_lock(&g_rat_coalesce_lock);
		               if (atomic_load(&g_rat_commit_gen) == gen && g_rat_coalesce.gen == gen) {
			               g_rat_coalesce.rat_pref = livePref;
			               shouldWrite = cellui_rat_coalesce_finish_smart(&g_rat_coalesce, gen, &nextPref);
		               }
		               os_unfair_lock_unlock(&g_rat_coalesce_lock);
		               if (shouldWrite) {
			               (void)write_cell_rat_pref(nextPref, OB_CELL_NR_SA_UNCHANGED);
		               }
	               });
}

static id
hook_ct_set_smart_data_ret_err_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_apply_smart_data_mode(enabled);
	return nil;
}

static id
hook_ct_set_smart_data_ret_err_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : YES;
	return hook_ct_set_smart_data_ret_err_bool(self, _cmd, ctx, enabled);
}

static void
hook_ct_set_smart_data_comp_bool(id self, SEL _cmd, id ctx, BOOL enabled, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_apply_smart_data_mode(enabled);
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_set_smart_data_comp_bool) {
		((void (*)(id, SEL, id, BOOL, id))orig_ct_set_smart_data_comp_bool)(self, _cmd, ctx, enabled, completion);
	}
}

static void
hook_ct_set_smart_data_comp_id(id self, SEL _cmd, id ctx, id enabledObj, id completion)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : YES;
	hook_ct_set_smart_data_comp_bool(self, _cmd, ctx, enabled, completion);
}

static id
hook_ct_nr_status_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)ctx;
	id nr = build_nr_status();
	if (nr) {
		if (err) {
			*err = nil;
		}
		return nr;
	}
	return orig_ct_nr_status_err
	    ? ((id(*)(id, SEL, id, NSError * __autoreleasing *))orig_ct_nr_status_err)(self, _cmd, ctx, err)
	    : nil;
}

static void
hook_ct_nr_status_comp(id self, SEL _cmd, id ctx, id completion)
{
	id nr = build_nr_status();
	if (nr && completion) {
		((void (^)(id, NSError *))completion)(nr, nil);
		return;
	}
	if (orig_ct_nr_status_comp) {
		((void (*)(id, SEL, id, id))orig_ct_nr_status_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_set_nrsa_ret_err_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	(void)write_cell_rat_pref(ct_rat_pref_current(), enabled ? 1u : 0u);
	return nil;
}

static id
hook_ct_set_nrsa_ret_err_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : YES;
	return hook_ct_set_nrsa_ret_err_bool(self, _cmd, ctx, enabled);
}

static void
hook_ct_set_nrsa_comp_bool(id self, SEL _cmd, id ctx, BOOL enabled, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	(void)write_cell_rat_pref(ct_rat_pref_current(), enabled ? 1u : 0u);
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_set_nrsa_comp_bool) {
		((void (*)(id, SEL, id, BOOL, id))orig_ct_set_nrsa_comp_bool)(self, _cmd, ctx, enabled, completion);
	}
}

static void
hook_ct_set_nrsa_comp_id(id self, SEL _cmd, id ctx, id enabledObj, id completion)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : YES;
	hook_ct_set_nrsa_comp_bool(self, _cmd, ctx, enabled, completion);
}

static BOOL
hook_ct_low_data_err_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return atomic_load(&g_low_data_mode) ? YES : NO;
}

static id
hook_ct_low_data_err_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return @(hook_ct_low_data_err_bool(self, _cmd, ctx, err));
}

static BOOL
hook_ct_low_data_sync_err_bool(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return hook_ct_low_data_err_bool(self, _cmd, ctx, err);
}

static id
hook_ct_low_data_sync_err_id(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	return @(hook_ct_low_data_err_bool(self, _cmd, ctx, err));
}

static void
hook_ct_low_data_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (completion) {
		((void (^)(BOOL, NSError *))completion)(atomic_load(&g_low_data_mode) ? YES : NO, nil);
		return;
	}
	if (orig_ct_low_data_comp) {
		((void (*)(id, SEL, id, id))orig_ct_low_data_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_set_low_data_ret_err_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	atomic_store(&g_low_data_mode, enabled ? true : false);
	return nil;
}

static id
hook_ct_set_low_data_ret_err_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : NO;
	return hook_ct_set_low_data_ret_err_bool(self, _cmd, ctx, enabled);
}

static void
hook_ct_set_low_data_comp_bool(id self, SEL _cmd, id ctx, BOOL enabled, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	atomic_store(&g_low_data_mode, enabled ? true : false);
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_set_low_data_comp_bool) {
		((void (*)(id, SEL, id, BOOL, id))orig_ct_set_low_data_comp_bool)(self, _cmd, ctx, enabled, completion);
	}
}

static void
hook_ct_set_low_data_comp_id(id self, SEL _cmd, id ctx, id enabledObj, id completion)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : NO;
	hook_ct_set_low_data_comp_bool(self, _cmd, ctx, enabled, completion);
}

static void
hook_ct_data_usage_4(id self, SEL _cmd, uintptr_t arg2, id completion)
{
	id usage = build_device_data_usage((NSUInteger)arg2);
	if (usage && completion) {
		((void (^)(id, NSError *))completion)(usage, nil);
		return;
	}
	if (orig_ct_data_usage_4) {
		((void (*)(id, SEL, uintptr_t, id))orig_ct_data_usage_4)(self, _cmd, arg2, completion);
	}
}

static void
hook_ct_data_usage_no_get_4(id self, SEL _cmd, uintptr_t arg2, id completion)
{
	id usage = build_device_data_usage((NSUInteger)arg2);
	if (usage && completion) {
		((void (^)(id, NSError *))completion)(usage, nil);
		return;
	}
	if (orig_ct_data_usage_no_get_4) {
		((void (*)(id, SEL, uintptr_t, id))orig_ct_data_usage_no_get_4)(self, _cmd, arg2, completion);
	}
}

static void
hook_ct_data_usage_5(id self, SEL _cmd, uintptr_t arg2, uintptr_t arg3, id completion)
{
	id usage = build_device_data_usage((NSUInteger)arg2);
	if (usage && completion) {
		((void (^)(id, NSError *))completion)(usage, nil);
		return;
	}
	if (orig_ct_data_usage_5) {
		((void (*)(id, SEL, uintptr_t, uintptr_t, id))orig_ct_data_usage_5)(self, _cmd, arg2, arg3, completion);
	}
}

static void
hook_ct_data_usage_no_get_5(id self, SEL _cmd, uintptr_t arg2, uintptr_t arg3, id completion)
{
	id usage = build_device_data_usage((NSUInteger)arg2);
	if (usage && completion) {
		((void (^)(id, NSError *))completion)(usage, nil);
		return;
	}
	if (orig_ct_data_usage_no_get_5) {
		((void (*)(id, SEL, uintptr_t, uintptr_t, id))orig_ct_data_usage_no_get_5)(self, _cmd, arg2, arg3, completion);
	}
}

static id
hook_ct_data_ws_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id ws = build_data_usage_workspace();
	if (ws) {
		if (err) {
			*err = nil;
		}
		return ws;
	}
	return orig_ct_data_ws_err
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_data_ws_err)(self, _cmd, err)
	    : nil;
}

static void
hook_ct_data_ws_3(id self, SEL _cmd, id completion)
{
	id ws = build_data_usage_workspace();
	if (ws && completion) {
		((void (^)(id, NSError *))completion)(ws, nil);
		return;
	}
	if (orig_ct_data_ws_3) {
		((void (*)(id, SEL, id))orig_ct_data_ws_3)(self, _cmd, completion);
	}
}

static void
hook_ct_data_ws_4(id self, SEL _cmd, id arg2, id completion)
{
	id ws = build_data_usage_workspace();
	if (ws && completion) {
		((void (^)(id, NSError *))completion)(ws, nil);
		return;
	}
	if (orig_ct_data_ws_4) {
		((void (*)(id, SEL, id, id))orig_ct_data_ws_4)(self, _cmd, arg2, completion);
	}
}

static void
hook_ct_erase_usage_comp(id self, SEL _cmd, id completion)
{
	(void)self;
	(void)_cmd;
	cellui_reset_pdp_usage_baseline();
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_erase_usage_comp) {
		((void (*)(id, SEL, id))orig_ct_erase_usage_comp)(self, _cmd, completion);
	}
}

static id
hook_ct_erase_usage_err(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	cellui_reset_pdp_usage_baseline();
	if (err) {
		*err = nil;
	}
	if (orig_ct_erase_usage_err) {
		return ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_erase_usage_err)(self, _cmd, err);
	}
	return nil;
}

static bool
cellui_extract_rat_pref_from_obj(id obj, uint8_t *outPref)
{
	if (!obj || !outPref) {
		return false;
	}
	if ([obj isKindOfClass:[NSString class]]) {
		NSString *s = (NSString *)obj;
		if (s.length == 0u) {
			return false;
		}
		if ([s containsString:@"11"] || [s containsString:@"10"] || [s containsString:@"5G"] || [s containsString:@"NR"]) {
			*outPref = OB_CELL_RAT_PREF_5G_AUTO;
			return true;
		}
		*outPref = OB_CELL_RAT_PREF_LTE;
		return true;
	}
	if ([obj respondsToSelector:@selector(longValue)]) {
		long mask = [obj longValue];
		if (mask >= 10L) {
			*outPref = OB_CELL_RAT_PREF_5G_AUTO;
			return true;
		}
		if (mask > 0L) {
			*outPref = OB_CELL_RAT_PREF_LTE;
			return true;
		}
	}
	SEL maskSel = NSSelectorFromString(@"mask");
	if ([obj respondsToSelector:maskSel]) {
		Method mm = class_getInstanceMethod([obj class], maskSel);
		long mask = -1L;
		if (mm) {
			char rt[16] = { 0 };
			method_getReturnType(mm, rt, sizeof(rt));
			if (rt[0] == '@') {
				id v = ((id (*)(id, SEL))objc_msgSend)(obj, maskSel);
				if ([v respondsToSelector:@selector(longValue)]) {
					mask = [v longValue];
				}
			} else {
				mask = ((long (*)(id, SEL))objc_msgSend)(obj, maskSel);
			}
		}
		if (mask >= 10L) {
			*outPref = OB_CELL_RAT_PREF_5G_AUTO;
			return true;
		}
		if (mask > 0L) {
			*outPref = OB_CELL_RAT_PREF_LTE;
			return true;
		}
	}
	SEL prefProp = NSSelectorFromString(@"preferred");
	if ([obj respondsToSelector:prefProp]) {
		id v = ((id (*)(id, SEL))objc_msgSend)(obj, prefProp);
		if (v != obj && cellui_extract_rat_pref_from_obj(v, outPref)) {
			return true;
		}
	}
	SEL selProp = NSSelectorFromString(@"selection");
	if ([obj respondsToSelector:selProp]) {
		id v = ((id (*)(id, SEL))objc_msgSend)(obj, selProp);
		if (v != obj && cellui_extract_rat_pref_from_obj(v, outPref)) {
			return true;
		}
	}
	return false;
}

static void
cellui_commit_direct_rat_pref(uint8_t nextPref)
{
	os_unfair_lock_lock(&g_rat_coalesce_lock);
	g_rat_coalesce.pending_smart_commit = false;
	g_rat_coalesce.gen += 1u;
	g_rat_coalesce.rat_pref = nextPref;
	atomic_store(&g_rat_commit_gen, g_rat_coalesce.gen);
	os_unfair_lock_unlock(&g_rat_coalesce_lock);
	(void)write_cell_rat_pref(nextPref, OB_CELL_NR_SA_UNCHANGED);
}

static void
cellui_commit_rat_selection_pair(id selection, id preferred)
{
	uint8_t nextPref = OB_CELL_RAT_PREF_5G_AUTO;
	if (cellui_extract_rat_pref_from_obj(preferred, &nextPref) ||
	    cellui_extract_rat_pref_from_obj(selection, &nextPref)) {
		cellui_commit_direct_rat_pref(nextPref);
	}
}

static void
cellui_commit_rat_selection_masks(long selectionMask, long preferredMask)
{
	long m = (preferredMask > 0L) ? preferredMask : selectionMask;
	if (m >= 10L) {
		cellui_commit_direct_rat_pref(OB_CELL_RAT_PREF_5G_AUTO);
	} else if (m > 0L) {
		cellui_commit_direct_rat_pref(OB_CELL_RAT_PREF_LTE);
	}
}

static long
hook_ct_get_rat_sel_mask_int_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (err) {
		*err = nil;
	}
	return (ct_rat_pref_current() != OB_CELL_RAT_PREF_LTE) ? 11L : 6L;
}

static id
hook_ct_get_current_rat_err(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	struct ob_cell_rf_state rf;
	struct ob_cell_state st;
	ftm_read_snapshot(&rf, &st, NULL);
	if (err) {
		*err = nil;
	}
	if (!cellui_is_registered(&st)) {
		return ct_const_str("kCTRegistrationRadioAccessTechnologyUnknown",
		                    @"kCTRegistrationRadioAccessTechnologyUnknown");
	}
	const char *sym = cellui_rf_band_info_key_symbol(&rf, &st);
	return ct_const_str(sym, [NSString stringWithUTF8String:sym]);
}

static void
hook_ct_set_rat_sel_pref_comp(id self, SEL _cmd, id ctx, id selection, id preferred, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_pair(selection, preferred);
	if (completion) {
		((void (^)(NSError *))completion)(nil);
		return;
	}
	if (orig_ct_set_rat_sel_pref_comp) {
		((void (*)(id, SEL, id, id, id, id))orig_ct_set_rat_sel_pref_comp)(
		    self, _cmd, ctx, selection, preferred, completion);
	}
}

static id
hook_ct_set_rat_sel_mask_obj_err(id self, SEL _cmd, id ctx, id selection, id preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_pair(selection, preferred);
	return nil;
}

static void
hook_ct_set_rat_sel_mask_obj_void(id self, SEL _cmd, id ctx, id selection, id preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_pair(selection, preferred);
}

static BOOL
hook_ct_set_rat_sel_mask_obj_bool(id self, SEL _cmd, id ctx, id selection, id preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_pair(selection, preferred);
	return YES;
}

static id
hook_ct_set_rat_sel_mask_int_err(id self, SEL _cmd, id ctx, long selection, long preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_masks(selection, preferred);
	return nil;
}

static void
hook_ct_set_rat_sel_mask_int_void(id self, SEL _cmd, id ctx, long selection, long preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_masks(selection, preferred);
}

static BOOL
hook_ct_set_rat_sel_mask_int_bool(id self, SEL _cmd, id ctx, long selection, long preferred)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	cellui_commit_rat_selection_masks(selection, preferred);
	return YES;
}

static id
hook_ct_set_save_data_ret_err_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	atomic_store(&g_low_data_mode, enabled ? true : false);
	return nil;
}

static id
hook_ct_set_save_data_ret_err_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : NO;
	return hook_ct_set_save_data_ret_err_bool(self, _cmd, ctx, enabled);
}

static void
hook_ct_set_save_data_void_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	atomic_store(&g_low_data_mode, enabled ? true : false);
}

static void
hook_ct_set_save_data_void_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : NO;
	hook_ct_set_save_data_void_bool(self, _cmd, ctx, enabled);
}

static BOOL
hook_ct_set_save_data_bool_bool(id self, SEL _cmd, id ctx, BOOL enabled)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	atomic_store(&g_low_data_mode, enabled ? true : false);
	return YES;
}

static BOOL
hook_ct_set_save_data_bool_id(id self, SEL _cmd, id ctx, id enabledObj)
{
	BOOL enabled = [enabledObj respondsToSelector:@selector(boolValue)] ? [enabledObj boolValue] : NO;
	return hook_ct_set_save_data_bool_bool(self, _cmd, ctx, enabled);
}

static id g_ftm_dashboard_window = nil;
static id g_ftm_dashboard_vc = nil;
static id g_ftm_scroll_view = nil;
static id g_ftm_header_label = nil;
static id g_ftm_subheader_label = nil;
static id g_ftm_footer_label = nil;
static NSMutableArray *g_ftm_card_views = nil;
static NSMutableArray *g_ftm_title_labels = nil;
static NSMutableArray *g_ftm_value_labels = nil;
static dispatch_source_t g_ftm_refresh_timer = nil;
static NSMutableSet *g_ftm_guarded_abm_classes = nil;
static atomic_bool g_ftm_timer_started = false;
static atomic_bool g_ftm_window_logged = false;
static atomic_bool g_ftm_abm_guarded = false;
static atomic_bool g_ftm_abm_scan_needed = true;
static atomic_bool g_ftm_dyld_dispatch_pending = false;

static void
ftm_log_exception(const char *where, NSException *ex)
{
	const char *name = (ex && ex.name) ? [ex.name UTF8String] : "unknown";
	const char *reason = (ex && ex.reason) ? [ex.reason UTF8String] : "unknown";
	os_log_error(OS_LOG_DEFAULT,
	             "oneios-cellui: FTMInternal %{public}s exception %{public}s: %{public}s",
	             where ? where : "unknown",
	             name ? name : "unknown",
	             reason ? reason : "unknown");
}

static void
ftm_set_obj(id obj, const char *selName, id val)
{
	if (!obj || !selName) {
		return;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, id))objc_msgSend)(obj, s, val);
	}
}

static void
ftm_set_bool(id obj, const char *selName, BOOL val)
{
	if (!obj || !selName) {
		return;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(obj, s, val);
	}
}

static void
ftm_set_double(id obj, const char *selName, double val)
{
	if (!obj || !selName) {
		return;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, double))objc_msgSend)(obj, s, val);
	}
}

static void
ftm_set_long(id obj, const char *selName, long val)
{
	if (!obj || !selName) {
		return;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, long))objc_msgSend)(obj, s, val);
	}
}

static void
ftm_set_ulong(id obj, const char *selName, unsigned long val)
{
	if (!obj || !selName) {
		return;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, unsigned long))objc_msgSend)(obj, s, val);
	}
}

static void
ftm_set_frame(id obj, CellUIRect frame)
{
	if (!obj) {
		return;
	}
	SEL s = NSSelectorFromString(@"setFrame:");
	if ([obj respondsToSelector:s]) {
		((void (*)(id, SEL, CellUIRect))objc_msgSend)(obj, s, frame);
	}
}

static CellUIRect
ftm_get_rect(id obj, const char *selName)
{
	CellUIRect zero = { 0.0, 0.0, 0.0, 0.0 };
	if (!obj || !selName) {
		return zero;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([obj respondsToSelector:s]) {
		return ((CellUIRect(*)(id, SEL))objc_msgSend)(obj, s);
	}
	return zero;
}

static CellUIRect
resolve_ftm_scene_bounds(id scene)
{
	CellUIRect b = { 0.0, 0.0, 0.0, 0.0 };
	if (scene) {
		SEL egSel = NSSelectorFromString(@"effectiveGeometry");
		SEL csSel = NSSelectorFromString(@"coordinateSpace");
		if ([scene respondsToSelector:egSel]) {
			id eg = ((id(*)(id, SEL))objc_msgSend)(scene, egSel);
			if (eg && [eg respondsToSelector:csSel]) {
				id cs = ((id(*)(id, SEL))objc_msgSend)(eg, csSel);
				b = ftm_get_rect(cs, "bounds");
			}
		}
		if (!cellui_ftm_rect_is_valid(b.width, b.height) && [scene respondsToSelector:csSel]) {
			id cs = ((id(*)(id, SEL))objc_msgSend)(scene, csSel);
			b = ftm_get_rect(cs, "bounds");
		}
		if (!cellui_ftm_rect_is_valid(b.width, b.height)) {
			SEL scrSel = NSSelectorFromString(@"screen");
			if ([scene respondsToSelector:scrSel]) {
				id scr = ((id(*)(id, SEL))objc_msgSend)(scene, scrSel);
				b = ftm_get_rect(scr, "bounds");
			}
		}
	}
	if (!cellui_ftm_rect_is_valid(b.width, b.height)) {
		Class scrCls = NSClassFromString(@"UIScreen");
		SEL mainSel = NSSelectorFromString(@"mainScreen");
		if (scrCls && [scrCls respondsToSelector:mainSel]) {
			id scr = ((id(*)(Class, SEL))objc_msgSend)(scrCls, mainSel);
			b = ftm_get_rect(scr, "bounds");
		}
	}
	b.x = 0.0;
	b.y = 0.0;
	return b;
}

static id
ftm_uicolor(const char *selName, id fallback)
{
	Class colorCls = NSClassFromString(@"UIColor");
	if (!colorCls) {
		return fallback;
	}
	SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
	if ([colorCls respondsToSelector:s]) {
		return ((id(*)(Class, SEL))objc_msgSend)(colorCls, s);
	}
	return fallback;
}

static id
ftm_dashboard_bg_color(void)
{
	Class colorCls = NSClassFromString(@"UIColor");
	if (!colorCls) {
		return nil;
	}
	id fallbackBg = ((id(*)(Class, SEL, double, double))objc_msgSend)(
	    colorCls, NSSelectorFromString(@"colorWithWhite:alpha:"), 0.08, 1.0);
	return ftm_uicolor("systemGroupedBackgroundColor", fallbackBg);
}

static id
ftm_uifont(double size, double weight, BOOL mono, BOOL bold)
{
	Class fontCls = NSClassFromString(@"UIFont");
	if (!fontCls) {
		return nil;
	}
	if (mono) {
		SEL s = NSSelectorFromString(@"monospacedSystemFontOfSize:weight:");
		if ([fontCls respondsToSelector:s]) {
			return ((id(*)(Class, SEL, double, double))objc_msgSend)(fontCls, s, size, weight);
		}
	}
	if (bold) {
		SEL s = NSSelectorFromString(@"boldSystemFontOfSize:");
		if ([fontCls respondsToSelector:s]) {
			return ((id(*)(Class, SEL, double))objc_msgSend)(fontCls, s, size);
		}
	}
	SEL s = NSSelectorFromString(@"systemFontOfSize:weight:");
	if ([fontCls respondsToSelector:s]) {
		return ((id(*)(Class, SEL, double, double))objc_msgSend)(fontCls, s, size, weight);
	}
	return ((id(*)(Class, SEL, double))objc_msgSend)(
	    fontCls, NSSelectorFromString(@"systemFontOfSize:"), size);
}

static id find_ftm_window_scene(BOOL allowInactive);

static void
layout_ftm_dashboard_vc(id vc)
{
	static BOOL s_laying_out = NO;
	if (!vc || s_laying_out) {
		return;
	}
	s_laying_out = YES;
	@try {
		SEL viewSel = NSSelectorFromString(@"view");
		if (![vc respondsToSelector:viewSel]) {
			return;
		}
		id view = ((id(*)(id, SEL))objc_msgSend)(vc, viewSel);
		if (!view || !g_ftm_scroll_view) {
			return;
		}
		CellUIRect bounds = ftm_get_rect(view, "bounds");
		if (!cellui_ftm_rect_is_valid(bounds.width, bounds.height)) {
			CellUIRect fallback = g_ftm_dashboard_window
			    ? ftm_get_rect(g_ftm_dashboard_window, "bounds")
			    : resolve_ftm_scene_bounds(find_ftm_window_scene(YES));
			if (!cellui_ftm_rect_is_valid(fallback.width, fallback.height)) {
				return;
			}
			fallback.x = 0.0;
			fallback.y = 0.0;
			ftm_set_frame(view, fallback);
			bounds = fallback;
		}
		CellUIEdgeInsets safe = { 0.0, 0.0, 0.0, 0.0 };
		SEL saSel = NSSelectorFromString(@"safeAreaInsets");
		if ([view respondsToSelector:saSel]) {
			safe = ((CellUIEdgeInsets(*)(id, SEL))objc_msgSend)(view, saSel);
		}
		/* Keep portrait header strictly below S25U Dynamic Island / status bar / breadcrumb. */
		if (bounds.height > bounds.width && safe.top < 54.0) {
			safe.top = 54.0;
		}
		CellUIRect scrollFrame = { 0.0, 0.0, bounds.width, bounds.height };
		ftm_set_frame(g_ftm_scroll_view, scrollFrame);

		double leftPad = (safe.left > 0.0 ? safe.left : 0.0) + 16.0;
		double rightPad = (safe.right > 0.0 ? safe.right : 0.0) + 16.0;
		double bottomPad = (safe.bottom > 16.0 ? safe.bottom : 16.0);
		double contentW = bounds.width - leftPad - rightPad;
		if (contentW < 120.0) {
			contentW = 120.0;
		}

		double y = safe.top + 12.0;
		if (g_ftm_header_label) {
			CellUIRect f = { leftPad, y, contentW, 28.0 };
			ftm_set_frame(g_ftm_header_label, f);
			y += 30.0;
		}
		if (g_ftm_subheader_label) {
			CellUIRect f = { leftPad, y, contentW, 20.0 };
			ftm_set_frame(g_ftm_subheader_label, f);
			y += 28.0;
		}

		NSUInteger cardCount = g_ftm_card_views ? g_ftm_card_views.count : 0u;
		for (NSUInteger i = 0u; i < cardCount; i++) {
			id card = g_ftm_card_views[i];
			id titleLbl = (i < g_ftm_title_labels.count) ? g_ftm_title_labels[i] : nil;
			id valLbl = (i < g_ftm_value_labels.count) ? g_ftm_value_labels[i] : nil;
			BOOL hidden = [card respondsToSelector:NSSelectorFromString(@"isHidden")]
			    ? ((BOOL(*)(id, SEL))objc_msgSend)(card, NSSelectorFromString(@"isHidden"))
			    : NO;
			if (hidden) {
				continue;
			}
			CellUIRect cf = { leftPad, y, contentW, 56.0 };
			ftm_set_frame(card, cf);
			if (titleLbl) {
				CellUIRect tf = { 14.0, 8.0, contentW - 28.0, 16.0 };
				ftm_set_frame(titleLbl, tf);
			}
			if (valLbl) {
				CellUIRect vf = { 14.0, 26.0, contentW - 28.0, 22.0 };
				ftm_set_frame(valLbl, vf);
			}
			y += 64.0;
		}
		if (g_ftm_footer_label) {
			CellUIRect ff = { leftPad, y + 4.0, contentW, 18.0 };
			ftm_set_frame(g_ftm_footer_label, ff);
			y += 28.0;
		}

		SEL setContentSizeSel = NSSelectorFromString(@"setContentSize:");
		if ([g_ftm_scroll_view respondsToSelector:setContentSizeSel]) {
			CellUISize cs = { bounds.width, y + bottomPad };
			((void (*)(id, SEL, CellUISize))objc_msgSend)(g_ftm_scroll_view, setContentSizeSel, cs);
		}
	} @catch (NSException *ex) {
		ftm_log_exception("layout_ftm_dashboard_vc", ex);
	} @finally {
		s_laying_out = NO;
	}
}

static void
refresh_ftm_dashboard_ui(void)
{
	if (!g_ftm_dashboard_vc) {
		return;
	}
	@try {
		struct ob_cell_rf_state rf;
		struct ob_cell_state st;
		struct ob_cell_manager_state mgr;
		struct ob_cell_pdp_config pdp;
		ftm_read_snapshot(&rf, &st, &mgr);
		memset(&pdp, 0, sizeof(pdp));
		(void)read_cell_pdp_config(&pdp);

		struct cellui_ftm_dashboard dash;
		cellui_ftm_format_sections(&rf, &st, &mgr, &pdp, &dash);

		if (g_ftm_subheader_label) {
			ftm_set_obj(g_ftm_subheader_label, "setText:", ns_string_or_empty(dash.header));
		}
		NSUInteger cardCount = g_ftm_card_views ? g_ftm_card_views.count : 0u;
		for (NSUInteger i = 0u; i < cardCount; i++) {
			id card = g_ftm_card_views[i];
			id titleLbl = (i < g_ftm_title_labels.count) ? g_ftm_title_labels[i] : nil;
			id valLbl = (i < g_ftm_value_labels.count) ? g_ftm_value_labels[i] : nil;
			if (i < dash.count) {
				ftm_set_bool(card, "setHidden:", NO);
				ftm_set_obj(titleLbl, "setText:", ns_string_or_empty(dash.rows[i].title));
				ftm_set_obj(valLbl, "setText:", ns_string_or_empty(dash.rows[i].value));
			} else {
				ftm_set_bool(card, "setHidden:", YES);
			}
		}
		if (g_ftm_footer_label) {
			NSString *foot = [NSString stringWithFormat:@"Live 1 Hz • Zero PII • rf_seq=%u pdp_seq=%u",
			                  (unsigned)rf.seq, (unsigned)pdp.seq];
			ftm_set_obj(g_ftm_footer_label, "setText:", foot);
		}
		layout_ftm_dashboard_vc(g_ftm_dashboard_vc);

		if (g_ftm_dashboard_window && dash.count > 0u) {
			CellUIRect wb = ftm_get_rect(g_ftm_dashboard_window, "bounds");
			if (cellui_ftm_rect_is_valid(wb.width, wb.height) &&
			    !atomic_exchange(&g_ftm_window_logged, true)) {
				os_log(OS_LOG_DEFAULT,
				       "oneios-cellui: FTMInternal dashboard presented bounds=%.0fx%.0f cards=%lu rf=%u pdp=%{public}s",
				       wb.width,
				       wb.height,
				       (unsigned long)dash.count,
				       (unsigned)rf.valid,
				       cellui_pdp_interface_name(&pdp));
			}
		}
	} @catch (NSException *ex) {
		ftm_log_exception("refresh_ftm_dashboard_ui", ex);
	}
}

static void
build_ftm_dashboard_views(id vc)
{
	if (g_ftm_scroll_view) {
		return;
	}
	@try {
		Class viewCls = NSClassFromString(@"UIView");
		Class scrollCls = NSClassFromString(@"UIScrollView");
		Class labelCls = NSClassFromString(@"UILabel");
		Class colorCls = NSClassFromString(@"UIColor");
		if (!vc || !viewCls || !scrollCls || !labelCls || !colorCls) {
			return;
		}
		id rootView = ((id(*)(id, SEL))objc_msgSend)(vc, NSSelectorFromString(@"view"));
		if (!rootView) {
			return;
		}
		id fallbackBg = ((id(*)(Class, SEL, double, double))objc_msgSend)(
		    colorCls, NSSelectorFromString(@"colorWithWhite:alpha:"), 0.08, 1.0);
		id fallbackCard = ((id(*)(Class, SEL, double, double))objc_msgSend)(
		    colorCls, NSSelectorFromString(@"colorWithWhite:alpha:"), 0.16, 1.0);
		id fallbackText = ((id(*)(Class, SEL))objc_msgSend)(colorCls, NSSelectorFromString(@"whiteColor"));
		id fallbackSub = ((id(*)(Class, SEL))objc_msgSend)(colorCls, NSSelectorFromString(@"lightGrayColor"));
		id borderUiCol = ((id(*)(Class, SEL, double, double))objc_msgSend)(
		    colorCls, NSSelectorFromString(@"colorWithWhite:alpha:"), 0.5, 0.25);

		id bgCol = ftm_uicolor("systemGroupedBackgroundColor", fallbackBg);
		id cardCol = ftm_uicolor("secondarySystemGroupedBackgroundColor", fallbackCard);
		id labelCol = ftm_uicolor("labelColor", fallbackText);
		id secLabelCol = ftm_uicolor("secondaryLabelColor", fallbackSub);
		id accentCol = ftm_uicolor("systemBlueColor", labelCol);

		ftm_set_obj(rootView, "setBackgroundColor:", bgCol);
		ftm_set_bool(rootView, "setOpaque:", YES);
		ftm_set_bool(rootView, "setUserInteractionEnabled:", YES);
		ftm_set_ulong(rootView, "setAutoresizingMask:", 18UL);

		CellUIRect b = ftm_get_rect(rootView, "bounds");
		if (!cellui_ftm_rect_is_valid(b.width, b.height)) {
			b = g_ftm_dashboard_window
			    ? ftm_get_rect(g_ftm_dashboard_window, "bounds")
			    : resolve_ftm_scene_bounds(find_ftm_window_scene(YES));
			b.x = 0.0;
			b.y = 0.0;
			if (cellui_ftm_rect_is_valid(b.width, b.height)) {
				ftm_set_frame(rootView, b);
			}
		}

		id scroll = [[scrollCls alloc] init];
		ftm_set_frame(scroll, b);
		ftm_set_ulong(scroll, "setAutoresizingMask:", 18UL);
		ftm_set_bool(scroll, "setAlwaysBounceVertical:", YES);
		ftm_set_bool(scroll, "setUserInteractionEnabled:", YES);
		ftm_set_obj(scroll, "setBackgroundColor:", bgCol);
		((void (*)(id, SEL, id))objc_msgSend)(rootView, NSSelectorFromString(@"addSubview:"), scroll);
		g_ftm_scroll_view = scroll;

		SEL addSubSel = NSSelectorFromString(@"addSubview:");

		id headerLbl = [[labelCls alloc] init];
		ftm_set_obj(headerLbl, "setText:", @"Field Test Mode");
		ftm_set_obj(headerLbl, "setFont:", ftm_uifont(24.0, 0.4, NO, YES));
		ftm_set_obj(headerLbl, "setTextColor:", labelCol);
		ftm_set_long(headerLbl, "setNumberOfLines:", 1L);
		((void (*)(id, SEL, id))objc_msgSend)(scroll, addSubSel, headerLbl);
		g_ftm_header_label = headerLbl;

		id subLbl = [[labelCls alloc] init];
		ftm_set_obj(subLbl, "setFont:", ftm_uifont(13.0, 0.15, YES, NO));
		ftm_set_obj(subLbl, "setTextColor:", accentCol);
		ftm_set_long(subLbl, "setNumberOfLines:", 1L);
		ftm_set_bool(subLbl, "setAdjustsFontSizeToFitWidth:", YES);
		ftm_set_double(subLbl, "setMinimumScaleFactor:", 0.75);
		((void (*)(id, SEL, id))objc_msgSend)(scroll, addSubSel, subLbl);
		g_ftm_subheader_label = subLbl;

		g_ftm_card_views = [NSMutableArray arrayWithCapacity:CELLUI_FTM_MAX_ROWS];
		g_ftm_title_labels = [NSMutableArray arrayWithCapacity:CELLUI_FTM_MAX_ROWS];
		g_ftm_value_labels = [NSMutableArray arrayWithCapacity:CELLUI_FTM_MAX_ROWS];

		SEL cgColorSel = NSSelectorFromString(@"CGColor");
		CFTypeRef borderCg = (borderUiCol && [borderUiCol respondsToSelector:cgColorSel])
		    ? ((CFTypeRef(*)(id, SEL))objc_msgSend)(borderUiCol, cgColorSel)
		    : NULL;

		for (NSUInteger i = 0u; i < CELLUI_FTM_MAX_ROWS; i++) {
			id card = [[viewCls alloc] init];
			ftm_set_obj(card, "setBackgroundColor:", cardCol);
			ftm_set_bool(card, "setOpaque:", YES);
			id layer = [card respondsToSelector:NSSelectorFromString(@"layer")]
			    ? ((id(*)(id, SEL))objc_msgSend)(card, NSSelectorFromString(@"layer"))
			    : nil;
			if (layer) {
				ftm_set_double(layer, "setCornerRadius:", 12.0);
				ftm_set_bool(layer, "setMasksToBounds:", YES);
				if (borderCg) {
					ftm_set_double(layer, "setBorderWidth:", 0.5);
					SEL bcSel = NSSelectorFromString(@"setBorderColor:");
					if ([layer respondsToSelector:bcSel]) {
						((void (*)(id, SEL, CFTypeRef))objc_msgSend)(layer, bcSel, borderCg);
					}
				}
			}
			id tLbl = [[labelCls alloc] init];
			ftm_set_obj(tLbl, "setFont:", ftm_uifont(12.0, 0.1, NO, NO));
			ftm_set_obj(tLbl, "setTextColor:", secLabelCol);
			ftm_set_long(tLbl, "setNumberOfLines:", 1L);
			((void (*)(id, SEL, id))objc_msgSend)(card, addSubSel, tLbl);

			id vLbl = [[labelCls alloc] init];
			ftm_set_obj(vLbl, "setFont:", ftm_uifont(15.0, 0.2, YES, NO));
			ftm_set_obj(vLbl, "setTextColor:", labelCol);
			ftm_set_long(vLbl, "setNumberOfLines:", 1L);
			ftm_set_bool(vLbl, "setAdjustsFontSizeToFitWidth:", YES);
			ftm_set_double(vLbl, "setMinimumScaleFactor:", 0.7);
			((void (*)(id, SEL, id))objc_msgSend)(card, addSubSel, vLbl);

			((void (*)(id, SEL, id))objc_msgSend)(scroll, addSubSel, card);
			[g_ftm_card_views addObject:card];
			[g_ftm_title_labels addObject:tLbl];
			[g_ftm_value_labels addObject:vLbl];
		}

		id footLbl = [[labelCls alloc] init];
		ftm_set_obj(footLbl, "setFont:", ftm_uifont(11.0, 0.0, YES, NO));
		ftm_set_obj(footLbl, "setTextColor:", secLabelCol);
		ftm_set_long(footLbl, "setTextAlignment:", 1L);
		ftm_set_long(footLbl, "setNumberOfLines:", 1L);
		((void (*)(id, SEL, id))objc_msgSend)(scroll, addSubSel, footLbl);
		g_ftm_footer_label = footLbl;

		refresh_ftm_dashboard_ui();
	} @catch (NSException *ex) {
		ftm_log_exception("build_ftm_dashboard_views", ex);
	}
}

static Class
ensure_ftm_dashboard_vc_class(void)
{
	static Class cls = Nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		Class base = NSClassFromString(@"UIViewController");
		if (!base) {
			return;
		}
		Class c = objc_allocateClassPair(base, "OneiOSFtmDashboardViewController", 0);
		if (!c) {
			cls = NSClassFromString(@"OneiOSFtmDashboardViewController");
			return;
		}
		IMP viewDidLoadImp = imp_implementationWithBlock(^void(id self) {
			struct objc_super sup = { self, base };
			((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(
			    &sup, NSSelectorFromString(@"viewDidLoad"));
			build_ftm_dashboard_views(self);
		});
		class_addMethod(c, NSSelectorFromString(@"viewDidLoad"), viewDidLoadImp, "v@:");

		IMP viewDidLayoutImp = imp_implementationWithBlock(^void(id self) {
			struct objc_super sup = { self, base };
			((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(
			    &sup, NSSelectorFromString(@"viewDidLayoutSubviews"));
			layout_ftm_dashboard_vc(self);
		});
		class_addMethod(
		    c, NSSelectorFromString(@"viewDidLayoutSubviews"), viewDidLayoutImp, "v@:");

		IMP safeChangedImp = imp_implementationWithBlock(^void(id self) {
			struct objc_super sup = { self, base };
			((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(
			    &sup, NSSelectorFromString(@"viewSafeAreaInsetsDidChange"));
			layout_ftm_dashboard_vc(self);
		});
		class_addMethod(
		    c, NSSelectorFromString(@"viewSafeAreaInsetsDidChange"), safeChangedImp, "v@:");

		objc_registerClassPair(c);
		cls = c;
	});
	return cls;
}

static id
find_ftm_window_scene(BOOL allowInactive)
{
	Class appCls = NSClassFromString(@"UIApplication");
	Class sceneCls = NSClassFromString(@"UIWindowScene");
	if (!appCls || !sceneCls) {
		return nil;
	}
	SEL sharedSel = NSSelectorFromString(@"sharedApplication");
	if (![appCls respondsToSelector:sharedSel]) {
		return nil;
	}
	id app = ((id(*)(Class, SEL))objc_msgSend)(appCls, sharedSel);
	if (!app || ![app respondsToSelector:NSSelectorFromString(@"connectedScenes")]) {
		return nil;
	}
	NSSet *scenes = ((id(*)(id, SEL))objc_msgSend)(app, NSSelectorFromString(@"connectedScenes"));
	id inactiveCandidate = nil;
	for (id s in scenes) {
		if (![s isKindOfClass:sceneCls]) {
			continue;
		}
		long state = [s respondsToSelector:NSSelectorFromString(@"activationState")]
		    ? ((long (*)(id, SEL))objc_msgSend)(s, NSSelectorFromString(@"activationState"))
		    : -1L;
		if (!cellui_ftm_scene_is_acceptable(state, allowInactive)) {
			continue;
		}
		if (state == 0L) {
			return s;
		}
		if (!inactiveCandidate) {
			inactiveCandidate = s;
		}
	}
	return inactiveCandidate;
}

@interface NSObject (OneiOSCellUIWindowSceneCompat)
- (instancetype)initWithWindowScene:(id)windowScene;
@end

static void
ensure_ftm_dashboard_window(BOOL allowInactive)
{
	if (![NSThread isMainThread]) {
		dispatch_async(dispatch_get_main_queue(), ^{
			ensure_ftm_dashboard_window(allowInactive);
		});
		return;
	}
	static BOOL s_presenting_window = NO;
	if (s_presenting_window) {
		return;
	}
	s_presenting_window = YES;
	@try {
		id scene = find_ftm_window_scene(allowInactive);
		CellUIRect targetBounds = resolve_ftm_scene_bounds(scene);
		BOOL hasValidBounds = cellui_ftm_rect_is_valid(targetBounds.width, targetBounds.height);

		SEL wsSel = NSSelectorFromString(@"windowScene");
		id curScene = (g_ftm_dashboard_window && [g_ftm_dashboard_window respondsToSelector:wsSel])
		    ? ((id(*)(id, SEL))objc_msgSend)(g_ftm_dashboard_window, wsSel)
		    : nil;
		SEL hiddenSel = NSSelectorFromString(@"isHidden");
		BOOL isHidden = (g_ftm_dashboard_window && [g_ftm_dashboard_window respondsToSelector:hiddenSel])
		    ? ((BOOL(*)(id, SEL))objc_msgSend)(g_ftm_dashboard_window, hiddenSel)
		    : NO;
		SEL keySel = NSSelectorFromString(@"isKeyWindow");
		BOOL isKey = (g_ftm_dashboard_window && [g_ftm_dashboard_window respondsToSelector:keySel])
		    ? ((BOOL(*)(id, SEL))objc_msgSend)(g_ftm_dashboard_window, keySel)
		    : NO;
		CellUIRect curBounds = g_ftm_dashboard_window
		    ? ftm_get_rect(g_ftm_dashboard_window, "bounds")
		    : (CellUIRect){ 0.0, 0.0, 0.0, 0.0 };
		BOOL boundsMismatch = g_ftm_dashboard_window &&
		    cellui_ftm_rect_needs_update(curBounds.width, curBounds.height, targetBounds.width, targetBounds.height);

		int action = cellui_ftm_window_action_with_bounds(
		    false,
		    scene != nil,
		    hasValidBounds,
		    g_ftm_dashboard_window != nil,
		    curScene == scene,
		    isHidden,
		    isKey,
		    boundsMismatch);
		if (action == CELLUI_FTM_WIN_ACTION_NONE) {
			return;
		}

		Class winCls = NSClassFromString(@"UIWindow");
		Class vcCls = ensure_ftm_dashboard_vc_class();
		if (!winCls || !vcCls) {
			return;
		}
		if (!g_ftm_dashboard_vc) {
			g_ftm_dashboard_vc = [[vcCls alloc] init];
		}
		if (action == CELLUI_FTM_WIN_ACTION_CREATE) {
			SEL initSceneSel = NSSelectorFromString(@"initWithWindowScene:");
			if (![winCls instancesRespondToSelector:initSceneSel]) {
				return;
			}
			id win = [[winCls alloc] initWithWindowScene:scene];
			if (!win) {
				return;
			}
			ftm_set_frame(win, targetBounds);
			ftm_set_double(win, "setWindowLevel:", 10.0);
			ftm_set_bool(win, "setOpaque:", YES);
			ftm_set_obj(win, "setBackgroundColor:", ftm_dashboard_bg_color());
			ftm_set_obj(win, "setRootViewController:", g_ftm_dashboard_vc);
			id rootView = ((id(*)(id, SEL))objc_msgSend)(
			    g_ftm_dashboard_vc, NSSelectorFromString(@"view"));
			if (rootView) {
				ftm_set_frame(rootView, targetBounds);
				build_ftm_dashboard_views(g_ftm_dashboard_vc);
			}
			/* Publish g_ftm_dashboard_window BEFORE presenting so synchronous UIWindowDidBecomeVisibleNotification
			 * and viewDidAppear: hooks never allocate a second UIWindow with the same rootViewController. */
			g_ftm_dashboard_window = win;
			ftm_set_bool(win, "setHidden:", NO);
			if ([win respondsToSelector:NSSelectorFromString(@"makeKeyAndVisible")]) {
				((void (*)(id, SEL))objc_msgSend)(win, NSSelectorFromString(@"makeKeyAndVisible"));
			}
			if (rootView) {
				if ([rootView respondsToSelector:NSSelectorFromString(@"setNeedsLayout")]) {
					((void (*)(id, SEL))objc_msgSend)(rootView, NSSelectorFromString(@"setNeedsLayout"));
				}
				if ([rootView respondsToSelector:NSSelectorFromString(@"layoutIfNeeded")]) {
					((void (*)(id, SEL))objc_msgSend)(rootView, NSSelectorFromString(@"layoutIfNeeded"));
				}
			}
		} else if (action == CELLUI_FTM_WIN_ACTION_PRESENT) {
			if (curScene != scene) {
				ftm_set_obj(g_ftm_dashboard_window, "setWindowScene:", scene);
			}
			if (boundsMismatch) {
				ftm_set_frame(g_ftm_dashboard_window, targetBounds);
				id rootView = ((id(*)(id, SEL))objc_msgSend)(
				    g_ftm_dashboard_vc, NSSelectorFromString(@"view"));
				if (rootView) {
					ftm_set_frame(rootView, targetBounds);
				}
			}
			if (isHidden) {
				ftm_set_bool(g_ftm_dashboard_window, "setHidden:", NO);
			}
			if (!isKey && [g_ftm_dashboard_window respondsToSelector:NSSelectorFromString(@"makeKeyAndVisible")]) {
				((void (*)(id, SEL))objc_msgSend)(
				    g_ftm_dashboard_window, NSSelectorFromString(@"makeKeyAndVisible"));
			}
		}
		refresh_ftm_dashboard_ui();
	} @catch (NSException *ex) {
		ftm_log_exception("ensure_ftm_dashboard_window", ex);
	} @finally {
		s_presenting_window = NO;
	}
}

static void install_ftminternal_dynamic_hooks(void);

static void
hook_ftm_vc_viewDidAppear(id self, SEL _cmd, BOOL animated)
{
	if (orig_ftm_vc_viewDidAppear) {
		((void (*)(id, SEL, BOOL))orig_ftm_vc_viewDidAppear)(self, _cmd, animated);
	}
	if (!cellui_ftm_should_handle_vc_appear(
	        (__bridge const void *)self, (__bridge const void *)g_ftm_dashboard_vc)) {
		return;
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		install_ftminternal_dynamic_hooks();
		ensure_ftm_dashboard_window(YES);
	});
}

static id __attribute__((ns_returns_retained))
hook_abm_noop_init(__attribute__((ns_consumed)) id self, SEL _cmd)
{
	(void)_cmd;
	return self;
}

static void
hook_abm_noop_void(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

static BOOL
hook_abm_noop_bool_no(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static long long
hook_abm_noop_zero(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return 0LL;
}

static id
hook_abm_noop_nil(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static void
guard_abm_wrapper_class(Class abmCls)
{
	if (!abmCls) {
		return;
	}
	const char *clsName = class_getName(abmCls);
	if (!clsName) {
		return;
	}
	if (!g_ftm_guarded_abm_classes) {
		g_ftm_guarded_abm_classes = [NSMutableSet set];
	}
	NSString *clsKey = [NSString stringWithUTF8String:clsName];
	if (clsKey && [g_ftm_guarded_abm_classes containsObject:clsKey]) {
		return;
	}
	if (clsKey) {
		[g_ftm_guarded_abm_classes addObject:clsKey];
	}

	unsigned int methodCount = 0u;
	Method *methods = class_copyMethodList(abmCls, &methodCount);
	if (!methods) {
		return;
	}
	BOOL allowInitGuard = (class_getSuperclass(abmCls) == [NSObject class]);
	unsigned int hookedCount = 0u;
	char sample[256];
	sample[0] = '\0';
	size_t sampleOff = 0u;

	for (unsigned int i = 0u; i < methodCount; i++) {
		Method m = methods[i];
		SEL sel = method_getName(m);
		const char *selName = sel ? sel_getName(sel) : NULL;
		if (!selName || !cellui_class_implements_own_method(abmCls, sel)) {
			continue;
		}
		unsigned int nargs = method_getNumberOfArguments(m);
		char retType[16] = { 0 };
		method_getReturnType(m, retType, sizeof(retType));
		enum cellui_ftm_abm_action action = cellui_ftm_abm_method_action(selName, retType[0], nargs);
		if (action == CELLUI_FTM_ABM_NOOP_INIT && !allowInitGuard) {
			continue;
		}
		IMP imp = NULL;
		switch (action) {
		case CELLUI_FTM_ABM_NOOP_INIT:
			imp = (IMP)hook_abm_noop_init;
			break;
		case CELLUI_FTM_ABM_NOOP_VOID:
			imp = (IMP)hook_abm_noop_void;
			break;
		case CELLUI_FTM_ABM_NOOP_BOOL_NO:
			imp = (IMP)hook_abm_noop_bool_no;
			break;
		case CELLUI_FTM_ABM_NOOP_ZERO:
			imp = (IMP)hook_abm_noop_zero;
			break;
		case CELLUI_FTM_ABM_NOOP_NIL:
			imp = (IMP)hook_abm_noop_nil;
			break;
		default:
			continue;
		}
		IMP origTmp = NULL;
		if (imp && cellui_hook_method_own(abmCls, sel, imp, &origTmp)) {
			if (hookedCount < 10u && sampleOff + 2u < sizeof(sample)) {
				int n = snprintf(sample + sampleOff,
				                 sizeof(sample) - sampleOff,
				                 "%s%s",
				                 (hookedCount > 0u) ? "," : "",
				                 selName);
				if (n > 0) {
					sampleOff = (sampleOff + (size_t)n < sizeof(sample))
					    ? sampleOff + (size_t)n
					    : sizeof(sample) - 1u;
				}
			}
			hookedCount++;
		}
	}
	free(methods);
	if (hookedCount > 0u) {
		atomic_store(&g_ftm_abm_guarded, true);
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: guarded %{public}s (%u selectors: %{public}s)",
		       clsName,
		       hookedCount,
		       sample);
	}
}

static void
guard_ftm_abm_classes(void)
{
	if (!atomic_exchange(&g_ftm_abm_scan_needed, false)) {
		return;
	}
	Class abmCls = NSClassFromString(@"ABMWrapper");
	if (abmCls) {
		guard_abm_wrapper_class(abmCls);
	}
	unsigned int clsCount = 0u;
	Class *classes = objc_copyClassList(&clsCount);
	if (!classes) {
		return;
	}
	for (unsigned int i = 0u; i < clsCount; i++) {
		Class c = classes[i];
		const char *name = class_getName(c);
		const char *img = class_getImageName(c);
		if (cellui_ftm_is_abm_class_name(name, img)) {
			guard_abm_wrapper_class(c);
		}
	}
	free(classes);
}

static void
install_coretelephony_client_hooks(void)
{
	int procKind = cellui_effective_proc_kind();
	if (!cellui_mg_process_allowed(procKind)) {
		return;
	}
	static pthread_mutex_t ct_hooks_mutex = PTHREAD_MUTEX_INITIALIZER;
	static atomic_uint hooked_mask = 0;
	pthread_mutex_lock(&ct_hooks_mutex);
	Class ctCls = NSClassFromString(@"CoreTelephonyClient");
	if (!ctCls) {
		pthread_mutex_unlock(&ct_hooks_mutex);
		return;
	}
	unsigned int cnt = 0u;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentCellInfo:"), 3u, '@', "^", (IMP)hook_ct_get_cell_info_sync, &orig_ct_get_cell_info_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentCellInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_get_cell_info_comp, &orig_ct_get_cell_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCellInfo:"), 3u, '@', "^", (IMP)hook_ct_copy_cell_info_sync, &orig_ct_copy_cell_info_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCellInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_copy_cell_info_comp, &orig_ct_copy_cell_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSignalStrengthMeasurements:error:"), 4u, '@', "^", (IMP)hook_ct_sig_meas_err, &orig_ct_sig_meas_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSignalStrengthMeasurements:completion:"), 4u, 'v', "@?", (IMP)hook_ct_sig_meas_comp, &orig_ct_sig_meas_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSignalStrengthInfo:error:"), 4u, '@', "^", (IMP)hook_ct_sig_info_err, &orig_ct_sig_info_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSignalStrengthInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_sig_info_comp, &orig_ct_sig_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSubscriptionInfoWithError:"), 3u, '@', "^", (IMP)hook_ct_sub_info_err, &orig_ct_sub_info_err)) cnt++;
	if (cellui_hook_matching_sig(ctCls, NSSelectorFromString(@"getSubscriptionInfo"), 2u, '@', (IMP)hook_ct_sub_info, &orig_ct_sub_info)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSubscriptionInfo:"), 3u, 'v', "@?", (IMP)hook_ct_sub_info_comp, &orig_ct_sub_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getActiveContexts:"), 3u, '@', "^", (IMP)hook_ct_active_ctx_err, &orig_ct_active_ctx_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getActiveContexts:"), 3u, 'v', "@?", (IMP)hook_ct_active_ctx_comp, &orig_ct_active_ctx_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getActiveContextsWithCallback:"), 3u, 'v', "@?", (IMP)hook_ct_active_ctx_cb_comp, &orig_ct_active_ctx_cb_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getActiveContextsWithError:"), 3u, '@', "^", (IMP)hook_ct_active_ctx_sync, &orig_ct_active_ctx_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentDataSubscriptionContextSync:"), 3u, '@', "^", (IMP)hook_ct_cur_data_ctx_sync, &orig_ct_cur_data_ctx_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentDataSubscriptionContext:"), 3u, '@', "^", (IMP)hook_ct_cur_data_ctx_err, &orig_ct_cur_data_ctx_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentDataSubscriptionContext:"), 3u, 'v', "@?", (IMP)hook_ct_cur_data_ctx_comp, &orig_ct_cur_data_ctx_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPreferredDataSubscriptionContextSync:"), 3u, '@', "^", (IMP)hook_ct_pref_data_ctx_sync, &orig_ct_pref_data_ctx_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPreferredDataSubscriptionContext:"), 3u, '@', "^", (IMP)hook_ct_pref_data_ctx_err, &orig_ct_pref_data_ctx_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPreferredDataSubscriptionContext:"), 3u, 'v', "@?", (IMP)hook_ct_pref_data_ctx_comp, &orig_ct_pref_data_ctx_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getUserDefaultVoiceSubscriptionContext:"), 3u, '@', "^", (IMP)hook_ct_def_voice_ctx_sync, &orig_ct_def_voice_ctx_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getUserDefaultVoiceSubscriptionContext:"), 3u, 'v', "@?", (IMP)hook_ct_def_voice_ctx_comp, &orig_ct_def_voice_ctx_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSIMStatus:error:"), 4u, '@', "^", (IMP)hook_ct_sim_status_err, &orig_ct_sim_status_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSIMStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_sim_status_comp, &orig_ct_sim_status_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSIMTrayStatus:"), 3u, '@', "^", (IMP)hook_ct_sim_tray_sync, &orig_ct_sim_tray_sync)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSIMTrayStatus:"), 3u, 'v', "@?", (IMP)hook_ct_sim_tray_comp, &orig_ct_sim_tray_comp)) cnt++;
	if (cellui_hook_matching_int_arg(ctCls, NSSelectorFromString(@"getDualSimCapability:"), 3u, "^", (IMP)hook_ct_dual_sim_sel_err_int, &orig_ct_dual_sim_sel_err_int)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDualSimCapability:"), 3u, '@', "^", (IMP)hook_ct_dual_sim_sel_err_id, &orig_ct_dual_sim_sel_err_id)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDualSimCapability:"), 3u, 'v', "@?", (IMP)hook_ct_dual_sim_comp, &orig_ct_dual_sim_comp)) cnt++;
	if (cellui_hook_matching_int(ctCls, NSSelectorFromString(@"getDualSimCapability"), 2u, (IMP)hook_ct_dual_sim_int, &orig_ct_dual_sim_int)) cnt++;
	if (cellui_hook_matching_int_arg(ctCls, NSSelectorFromString(@"getDualSimCapabilityWithError:"), 3u, "^", (IMP)hook_ct_dual_sim_err_int, &orig_ct_dual_sim_err_int)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDualSimCapabilityWithError:"), 3u, '@', "^", (IMP)hook_ct_dual_sim_err_id, &orig_ct_dual_sim_err_id)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getOperatorName:error:"), 4u, '@', "^", (IMP)hook_ct_get_op_err, &orig_ct_get_op_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getLocalizedOperatorName:error:"), 4u, '@', "^", (IMP)hook_ct_get_loc_op_err, &orig_ct_get_loc_op_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyOperatorName:completion:"), 4u, 'v', "@?", (IMP)hook_ct_copy_op_comp, &orig_ct_copy_op_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyOperatorName:error:"), 4u, '@', "^", (IMP)hook_ct_copy_op_err, &orig_ct_copy_op_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyMobileCountryCode:error:"), 4u, '@', "^", (IMP)hook_ct_copy_mcc_err, &orig_ct_copy_mcc_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyMobileNetworkCode:error:"), 4u, '@', "^", (IMP)hook_ct_copy_mnc_err, &orig_ct_copy_mnc_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyLastKnownMobileCountryCode:error:"), 4u, '@', "^", (IMP)hook_ct_copy_last_mcc_err, &orig_ct_copy_last_mcc_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyLastKnownMobileNetworkCode:error:"), 4u, '@', "^", (IMP)hook_ct_copy_last_mnc_err, &orig_ct_copy_last_mnc_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyRegistrationStatus:error:"), 4u, '@', "^", (IMP)hook_ct_copy_reg_status_err, &orig_ct_copy_reg_status_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyRegistrationDisplayStatus:error:"), 4u, '@', "^", (IMP)hook_ct_copy_reg_disp_err, &orig_ct_copy_reg_disp_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyRegistrationDisplayStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_copy_reg_disp_comp, &orig_ct_copy_reg_disp_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCarrierBundleValue:key:bundleType:error:"), 6u, '@', "^", (IMP)hook_ct_copy_cb_val, &orig_ct_copy_cb_val)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCarrierBundleValue:keyHierarchy:bundleType:error:"), 6u, '@', "^", (IMP)hook_ct_copy_cb_val_hier, &orig_ct_copy_cb_val_hier)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCarrierBundleValueWithDefault:keyHierarchy:bundleType:error:"), 6u, '@', "^", (IMP)hook_ct_copy_cb_val_def, &orig_ct_copy_cb_val_def)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPhoneNumber:error:"), 4u, '@', "^", (IMP)hook_ct_get_phone_err, &orig_ct_get_phone_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPhoneNumber:completion:"), 4u, 'v', "@?", (IMP)hook_ct_get_phone_comp, &orig_ct_get_phone_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPhoneNumberWithError:"), 3u, '@', "^", (IMP)hook_ct_get_phone_noarg_err, &orig_ct_get_phone_noarg_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPhoneNumberWithCompletion:"), 3u, 'v', "@?", (IMP)hook_ct_get_phone_noarg_comp, &orig_ct_get_phone_noarg_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getPhoneNumberWithCompletion:completion:"), 4u, 'v', "@?", (IMP)hook_ct_get_phone_with_comp_comp, &orig_ct_get_phone_with_comp_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyCellId:completion:"), 4u, 'v', "@?", (IMP)hook_ct_copy_cell_id_comp, &orig_ct_copy_cell_id_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyPublicCellId:error:"), 4u, '@', "^", (IMP)hook_ct_copy_pub_cell_id_err, &orig_ct_copy_pub_cell_id_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSupportedDataRates:error:"), 4u, '@', "^", (IMP)hook_ct_supp_rates_err, &orig_ct_supp_rates_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSupportedDataRates:completion:"), 4u, 'v', "@?", (IMP)hook_ct_supp_rates_comp, &orig_ct_supp_rates_comp)) cnt++;
	if (cellui_hook_matching_int_arg(ctCls, NSSelectorFromString(@"getMaxDataRate:error:"), 4u, "^", (IMP)hook_ct_max_rate_err_int, &orig_ct_max_rate_err_int)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getMaxDataRate:error:"), 4u, '@', "^", (IMP)hook_ct_max_rate_err_id, &orig_ct_max_rate_err_id)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getMaxDataRate:completion:"), 4u, 'v', "@?", (IMP)hook_ct_max_rate_comp, &orig_ct_max_rate_comp)) cnt++;
	SEL setMaxRateRetErrSel = NSSelectorFromString(@"setMaxDataRate:rate:");
	Method setMaxRateRetErrM = class_getInstanceMethod(ctCls, setMaxRateRetErrSel);
	if (setMaxRateRetErrM && method_getNumberOfArguments(setMaxRateRetErrM) == 4u) {
		char argType[16] = { 0 };
		char retType[16] = { 0 };
		method_getReturnType(setMaxRateRetErrM, retType, sizeof(retType));
		method_getArgumentType(setMaxRateRetErrM, 3u, argType, sizeof(argType));
		if (retType[0] == '@') {
			if (argType[0] == '@' && cellui_hook_method_own(ctCls, setMaxRateRetErrSel, (IMP)hook_ct_set_max_rate_ret_err_id, &orig_ct_set_max_rate_ret_err_id)) cnt++;
			else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setMaxRateRetErrSel, (IMP)hook_ct_set_max_rate_ret_err_int, &orig_ct_set_max_rate_ret_err_int)) cnt++;
		}
	}
	SEL setMaxRateCompSel = NSSelectorFromString(@"setMaxDataRate:rate:completion:");
	Method setMaxRateCompM = class_getInstanceMethod(ctCls, setMaxRateCompSel);
	if (setMaxRateCompM && method_getNumberOfArguments(setMaxRateCompM) == 5u &&
	    cellui_method_matches_last_arg(setMaxRateCompM, 5u, "@?")) {
		char argType[16] = { 0 };
		method_getArgumentType(setMaxRateCompM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && cellui_hook_method_own(ctCls, setMaxRateCompSel, (IMP)hook_ct_set_max_rate_comp_id, &orig_ct_set_max_rate_comp_id)) cnt++;
		else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setMaxRateCompSel, (IMP)hook_ct_set_max_rate_comp_int, &orig_ct_set_max_rate_comp_int)) cnt++;
	}
	SEL setMaxRateErrSel = NSSelectorFromString(@"setMaxDataRate:rate:error:");
	Method setMaxRateErrM = class_getInstanceMethod(ctCls, setMaxRateErrSel);
	if (setMaxRateErrM && method_getNumberOfArguments(setMaxRateErrM) == 5u &&
	    cellui_method_matches_last_arg(setMaxRateErrM, 5u, "^")) {
		char argType[16] = { 0 };
		char retType[16] = { 0 };
		method_getReturnType(setMaxRateErrM, retType, sizeof(retType));
		method_getArgumentType(setMaxRateErrM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && retType[0] == '@' && cellui_hook_method_own(ctCls, setMaxRateErrSel, (IMP)hook_ct_set_max_rate_err_id, &orig_ct_set_max_rate_err_id)) cnt++;
		else if (argType[0] != '@' && (retType[0] == 'B' || retType[0] == 'c') && cellui_hook_method_own(ctCls, setMaxRateErrSel, (IMP)hook_ct_set_max_rate_err_int, &orig_ct_set_max_rate_err_int)) cnt++;
	}
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getSmartDataMode:error:"), 4u, "^", (IMP)hook_ct_smart_data_err_bool, &orig_ct_smart_data_err_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSmartDataMode:error:"), 4u, '@', "^", (IMP)hook_ct_smart_data_err_id, &orig_ct_smart_data_err_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"smartDataMode:error:"), 4u, "^", (IMP)hook_ct_smart_data_sync_err_bool, &orig_ct_smart_data_sync_err_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"smartDataMode:error:"), 4u, '@', "^", (IMP)hook_ct_smart_data_sync_err_id, &orig_ct_smart_data_sync_err_id)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSmartDataMode:completion:"), 4u, 'v', "@?", (IMP)hook_ct_smart_data_comp, &orig_ct_smart_data_comp)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"isSmartDataModeSupported:"), 3u, "^", (IMP)hook_ct_smart_data_supp_err_bool, &orig_ct_smart_data_supp_err_bool)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"isSmartDataModeSupported:error:"), 4u, "^", (IMP)hook_ct_smart_data_supp_err4_bool, &orig_ct_smart_data_supp_err4_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"isSmartDataModeSupported:completion:"), 4u, 'v', "@?", (IMP)hook_ct_smart_data_supp_comp, &orig_ct_smart_data_supp_comp)) cnt++;
	SEL setSmartRetErrSel = NSSelectorFromString(@"setSmartDataMode:enable:");
	Method setSmartRetErrM = class_getInstanceMethod(ctCls, setSmartRetErrSel);
	if (setSmartRetErrM && method_getNumberOfArguments(setSmartRetErrM) == 4u) {
		char argType[16] = { 0 };
		char retType[16] = { 0 };
		method_getReturnType(setSmartRetErrM, retType, sizeof(retType));
		method_getArgumentType(setSmartRetErrM, 3u, argType, sizeof(argType));
		if (retType[0] == '@') {
			if (argType[0] == '@' && cellui_hook_method_own(ctCls, setSmartRetErrSel, (IMP)hook_ct_set_smart_data_ret_err_id, &orig_ct_set_smart_data_ret_err_id)) cnt++;
			else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setSmartRetErrSel, (IMP)hook_ct_set_smart_data_ret_err_bool, &orig_ct_set_smart_data_ret_err_bool)) cnt++;
		}
	}
	SEL setSmartSel = NSSelectorFromString(@"setSmartDataMode:enable:completion:");
	Method setSmartM = class_getInstanceMethod(ctCls, setSmartSel);
	if (setSmartM && method_getNumberOfArguments(setSmartM) == 5u &&
	    cellui_method_matches_last_arg(setSmartM, 5u, "@?")) {
		char argType[16] = { 0 };
		method_getArgumentType(setSmartM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && cellui_hook_method_own(ctCls, setSmartSel, (IMP)hook_ct_set_smart_data_comp_id, &orig_ct_set_smart_data_comp_id)) cnt++;
		else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setSmartSel, (IMP)hook_ct_set_smart_data_comp_bool, &orig_ct_set_smart_data_comp_bool)) cnt++;
	}
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getNRStatus:error:"), 4u, '@', "^", (IMP)hook_ct_nr_status_err, &orig_ct_nr_status_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getNRStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_nr_status_comp, &orig_ct_nr_status_comp)) cnt++;
	SEL setSaRetErrSel = NSSelectorFromString(@"setSupports5GStandalone:enabled:");
	Method setSaRetErrM = class_getInstanceMethod(ctCls, setSaRetErrSel);
	if (setSaRetErrM && method_getNumberOfArguments(setSaRetErrM) == 4u) {
		char argType[16] = { 0 };
		char retType[16] = { 0 };
		method_getReturnType(setSaRetErrM, retType, sizeof(retType));
		method_getArgumentType(setSaRetErrM, 3u, argType, sizeof(argType));
		if (retType[0] == '@') {
			if (argType[0] == '@' && cellui_hook_method_own(ctCls, setSaRetErrSel, (IMP)hook_ct_set_nrsa_ret_err_id, &orig_ct_set_nrsa_ret_err_id)) cnt++;
			else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setSaRetErrSel, (IMP)hook_ct_set_nrsa_ret_err_bool, &orig_ct_set_nrsa_ret_err_bool)) cnt++;
		}
	}
	SEL setNrsaSel = NSSelectorFromString(@"setNRStandaloneMode:enabled:completion:");
	Method setNrsaM = class_getInstanceMethod(ctCls, setNrsaSel);
	if (setNrsaM && method_getNumberOfArguments(setNrsaM) == 5u &&
	    cellui_method_matches_last_arg(setNrsaM, 5u, "@?")) {
		char argType[16] = { 0 };
		method_getArgumentType(setNrsaM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && cellui_hook_method_own(ctCls, setNrsaSel, (IMP)hook_ct_set_nrsa_comp_id, &orig_ct_set_nrsa_comp_id)) cnt++;
		else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setNrsaSel, (IMP)hook_ct_set_nrsa_comp_bool, &orig_ct_set_nrsa_comp_bool)) cnt++;
	}
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getLowDataMode:error:"), 4u, "^", (IMP)hook_ct_low_data_err_bool, &orig_ct_low_data_err_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getLowDataMode:error:"), 4u, '@', "^", (IMP)hook_ct_low_data_err_id, &orig_ct_low_data_err_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"lowDataMode:error:"), 4u, "^", (IMP)hook_ct_low_data_sync_err_bool, &orig_ct_low_data_sync_err_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"lowDataMode:error:"), 4u, '@', "^", (IMP)hook_ct_low_data_sync_err_id, &orig_ct_low_data_sync_err_id)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getLowDataMode:completion:"), 4u, 'v', "@?", (IMP)hook_ct_low_data_comp, &orig_ct_low_data_comp)) cnt++;
	SEL setLowRetErrSel = NSSelectorFromString(@"setLowDataMode:enable:");
	Method setLowRetErrM = class_getInstanceMethod(ctCls, setLowRetErrSel);
	if (setLowRetErrM && method_getNumberOfArguments(setLowRetErrM) == 4u) {
		char argType[16] = { 0 };
		char retType[16] = { 0 };
		method_getReturnType(setLowRetErrM, retType, sizeof(retType));
		method_getArgumentType(setLowRetErrM, 3u, argType, sizeof(argType));
		if (retType[0] == '@') {
			if (argType[0] == '@' && cellui_hook_method_own(ctCls, setLowRetErrSel, (IMP)hook_ct_set_low_data_ret_err_id, &orig_ct_set_low_data_ret_err_id)) cnt++;
			else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setLowRetErrSel, (IMP)hook_ct_set_low_data_ret_err_bool, &orig_ct_set_low_data_ret_err_bool)) cnt++;
		}
	}
	SEL setLowSel = NSSelectorFromString(@"setLowDataMode:enable:completion:");
	Method setLowM = class_getInstanceMethod(ctCls, setLowSel);
	if (setLowM && method_getNumberOfArguments(setLowM) == 5u &&
	    cellui_method_matches_last_arg(setLowM, 5u, "@?")) {
		char argType[16] = { 0 };
		method_getArgumentType(setLowM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && cellui_hook_method_own(ctCls, setLowSel, (IMP)hook_ct_set_low_data_comp_id, &orig_ct_set_low_data_comp_id)) cnt++;
		else if (argType[0] != '@' && cellui_hook_method_own(ctCls, setLowSel, (IMP)hook_ct_set_low_data_comp_bool, &orig_ct_set_low_data_comp_bool)) cnt++;
	}
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"dataUsageForLastPeriods:completion:"), 4u, 'v', "@?", (IMP)hook_ct_data_usage_no_get_4, &orig_ct_data_usage_no_get_4)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"dataUsageForLastPeriods:cache:completion:"), 5u, 'v', "@?", (IMP)hook_ct_data_usage_no_get_5, &orig_ct_data_usage_no_get_5)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataUsageForLastPeriods:completion:"), 4u, 'v', "@?", (IMP)hook_ct_data_usage_4, &orig_ct_data_usage_4)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataUsageForLastPeriods:cache:completion:"), 5u, 'v', "@?", (IMP)hook_ct_data_usage_5, &orig_ct_data_usage_5)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCellularUsageWorkspaceInfo:"), 3u, '@', "^", (IMP)hook_ct_data_ws_err, &orig_ct_data_ws_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataUsageWorkspaceInfoWithCompletion:"), 3u, 'v', "@?", (IMP)hook_ct_data_ws_3, &orig_ct_data_ws_3)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataUsageWorkspaceInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_data_ws_4, &orig_ct_data_ws_4)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"eraseCellularDataUsageRecords:"), 3u, 'v', "@?", (IMP)hook_ct_erase_usage_comp, &orig_ct_erase_usage_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"eraseCellularDataUsageRecordsWithError:"), 3u, '@', "^", (IMP)hook_ct_erase_usage_err, &orig_ct_erase_usage_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getConnectionState:connectionType:completion:"), 5u, 'v', "@?", (IMP)hook_ct_conn_state_comp, &orig_ct_conn_state_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getRoamingStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_roam_comp, &orig_ct_roam_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getIMSRegistrationStatus:error:"), 4u, '@', "^", (IMP)hook_ct_ims_err, &orig_ct_ims_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyIMSRegistrationStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_ims_copy_comp, &orig_ct_ims_copy_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getIMSRegistrationStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_ims_get_comp, &orig_ct_ims_get_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getBandInfo:error:"), 4u, '@', "^", (IMP)hook_ct_band_info_err, &orig_ct_band_info_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getBandInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_band_info_comp, &orig_ct_band_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"copyBandInfo:completion:"), 4u, 'v', "@?", (IMP)hook_ct_copy_band_info_comp, &orig_ct_copy_band_info_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSystemConfiguration:withError:"), 4u, '@', "^", (IMP)hook_ct_sys_cfg_err, &orig_ct_sys_cfg_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSystemConfiguration:withError:"), 4u, 'v', "@?", (IMP)hook_ct_sys_cfg_comp, &orig_ct_sys_cfg_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSystemConfiguration:completion:"), 4u, 'v', "@?", (IMP)hook_ct_sys_cfg_comp2, &orig_ct_sys_cfg_comp2)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataStatus:error:"), 4u, '@', "^", (IMP)hook_ct_data_status_err, &orig_ct_data_status_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataStatus:completion:"), 4u, 'v', "@?", (IMP)hook_ct_data_status_comp, &orig_ct_data_status_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataStatusBasic:error:"), 4u, '@', "^", (IMP)hook_ct_data_status_basic_err, &orig_ct_data_status_basic_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getDataStatusBasic:completion:"), 4u, 'v', "@?", (IMP)hook_ct_data_status_basic_comp, &orig_ct_data_status_basic_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSupports5G:error:"), 4u, '@', "^", (IMP)hook_ct_supports_5g_id, &orig_ct_supports_5g_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getSupports5G:error:"), 4u, "^", (IMP)hook_ct_supports_5g_bool, &orig_ct_supports_5g_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getSupports5GStandalone:error:"), 4u, '@', "^", (IMP)hook_ct_supports_5g_id, &orig_ct_supports_5gsa_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getSupports5GStandalone:error:"), 4u, "^", (IMP)hook_ct_supports_5g_bool, &orig_ct_supports_5gsa_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getInternationalDataAccessStatus:error:"), 4u, '@', "^", (IMP)hook_ct_intl_data_id, &orig_ct_intl_data_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getInternationalDataAccessStatus:error:"), 4u, "^", (IMP)hook_ct_intl_data_bool, &orig_ct_intl_data_bool)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getInternationalDataAccessStatusSync:"), 3u, '@', "^", (IMP)hook_ct_intl_data_sync_id, &orig_ct_intl_data_sync_id)) cnt++;
	if (cellui_hook_matching_bool_arg(ctCls, NSSelectorFromString(@"getInternationalDataAccessStatusSync:"), 3u, "^", (IMP)hook_ct_intl_data_sync_bool, &orig_ct_intl_data_sync_bool)) cnt++;
	SEL setIntlSel = NSSelectorFromString(@"setInternationalDataAccessStatus:status:error:");
	Method setIntlM = class_getInstanceMethod(ctCls, setIntlSel);
	if (setIntlM && method_getNumberOfArguments(setIntlM) == 5u &&
	    cellui_method_matches_last_arg(setIntlM, 5u, "^")) {
		char retType[16] = { 0 };
		char argType[16] = { 0 };
		method_getReturnType(setIntlM, retType, sizeof(retType));
		method_getArgumentType(setIntlM, 3u, argType, sizeof(argType));
		if (argType[0] == '@' && retType[0] == '@' && cellui_hook_method_own(ctCls, setIntlSel, (IMP)hook_ct_set_intl_data_id_id, &orig_ct_set_intl_data_id_id)) cnt++;
		else if (argType[0] == '@' && (retType[0] == 'B' || retType[0] == 'c') && cellui_hook_method_own(ctCls, setIntlSel, (IMP)hook_ct_set_intl_data_bool_id, &orig_ct_set_intl_data_bool_id)) cnt++;
		else if ((argType[0] == 'B' || argType[0] == 'c') && retType[0] == '@' && cellui_hook_method_own(ctCls, setIntlSel, (IMP)hook_ct_set_intl_data_id_bool, &orig_ct_set_intl_data_id_bool)) cnt++;
		else if ((argType[0] == 'B' || argType[0] == 'c') && (retType[0] == 'B' || retType[0] == 'c') && cellui_hook_method_own(ctCls, setIntlSel, (IMP)hook_ct_set_intl_data_bool_bool, &orig_ct_set_intl_data_bool_bool)) cnt++;
	}
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getRatSelection:error:"), 4u, '@', "^", (IMP)hook_ct_get_rat_sel_err, &orig_ct_get_rat_sel_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getRatSelection:completion:"), 4u, 'v', "@?", (IMP)hook_ct_get_rat_sel_comp, &orig_ct_get_rat_sel_comp)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getRatSelectionMask:error:"), 4u, '@', "^", (IMP)hook_ct_get_rat_sel_err, &orig_ct_get_rat_sel_mask_err)) cnt++;
	if (cellui_hook_matching_int_arg(ctCls, NSSelectorFromString(@"getRatSelectionMask:error:"), 4u, "^", (IMP)hook_ct_get_rat_sel_mask_int_err, &orig_ct_get_rat_sel_mask_int_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"getCurrentRat:error:"), 4u, '@', "^", (IMP)hook_ct_get_current_rat_err, &orig_ct_get_current_rat_err)) cnt++;
	if (cellui_hook_matching_sig_arg(ctCls, NSSelectorFromString(@"setRatSelection:selection:preferred:completion:"), 6u, 'v', "@?", (IMP)hook_ct_set_rat_sel_pref_comp, &orig_ct_set_rat_sel_pref_comp)) cnt++;
	SEL setRatMaskSel = NSSelectorFromString(@"setRatSelectionMask:selection:preferred:");
	Method setRatMaskM = class_getInstanceMethod(ctCls, setRatMaskSel);
	if (setRatMaskM && method_getNumberOfArguments(setRatMaskM) == 5u) {
		char retType[16] = { 0 };
		char arg3[16] = { 0 };
		char arg4[16] = { 0 };
		method_getReturnType(setRatMaskM, retType, sizeof(retType));
		method_getArgumentType(setRatMaskM, 3u, arg3, sizeof(arg3));
		method_getArgumentType(setRatMaskM, 4u, arg4, sizeof(arg4));
		if (arg3[0] == '@' && arg4[0] == '@') {
			if (retType[0] == '@' && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_obj_err, &orig_ct_set_rat_sel_mask_obj_err)) cnt++;
			else if (retType[0] == 'v' && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_obj_void, &orig_ct_set_rat_sel_mask_obj_void)) cnt++;
			else if ((retType[0] == 'B' || retType[0] == 'c') && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_obj_bool, &orig_ct_set_rat_sel_mask_obj_bool)) cnt++;
		} else if (arg3[0] != '@' && arg4[0] != '@') {
			if (retType[0] == '@' && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_int_err, &orig_ct_set_rat_sel_mask_int_err)) cnt++;
			else if (retType[0] == 'v' && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_int_void, &orig_ct_set_rat_sel_mask_int_void)) cnt++;
			else if ((retType[0] == 'B' || retType[0] == 'c') && cellui_hook_method_own(ctCls, setRatMaskSel, (IMP)hook_ct_set_rat_sel_mask_int_bool, &orig_ct_set_rat_sel_mask_int_bool)) cnt++;
		}
	}
	SEL setSaveDataSel = NSSelectorFromString(@"setSaveDataMode:enable:");
	Method setSaveDataM = class_getInstanceMethod(ctCls, setSaveDataSel);
	if (setSaveDataM && method_getNumberOfArguments(setSaveDataM) == 4u) {
		char retType[16] = { 0 };
		char arg3[16] = { 0 };
		method_getReturnType(setSaveDataM, retType, sizeof(retType));
		method_getArgumentType(setSaveDataM, 3u, arg3, sizeof(arg3));
		if (retType[0] == '@') {
			if (arg3[0] == '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_ret_err_id, &orig_ct_set_save_data_ret_err_id)) cnt++;
			else if (arg3[0] != '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_ret_err_bool, &orig_ct_set_save_data_ret_err_bool)) cnt++;
		} else if (retType[0] == 'v') {
			if (arg3[0] == '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_void_id, &orig_ct_set_save_data_void_id)) cnt++;
			else if (arg3[0] != '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_void_bool, &orig_ct_set_save_data_void_bool)) cnt++;
		} else if (retType[0] == 'B' || retType[0] == 'c') {
			if (arg3[0] == '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_bool_id, &orig_ct_set_save_data_bool_id)) cnt++;
			else if (arg3[0] != '@' && cellui_hook_method_own(ctCls, setSaveDataSel, (IMP)hook_ct_set_save_data_bool_bool, &orig_ct_set_save_data_bool_bool)) cnt++;
		}
	}

	if (cnt > 0u) {
		if (procKind == CELLUI_PROCESS_PREFERENCES) {
			atomic_fetch_or(&g_prefs_hooks_mask, PREF_HOOK_CT_CLIENT);
		}
		if (atomic_exchange(&hooked_mask, 1u) == 0u) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellui: cellular-native installed CoreTelephonyClient (proc=%{public}s hooks=%u)",
			       (procKind == CELLUI_PROCESS_FTMINTERNAL) ? "FTMInternal" : "Preferences",
			       cnt);
		}
	}
	pthread_mutex_unlock(&ct_hooks_mutex);
}

static void
install_ftminternal_dynamic_hooks(void)
{
	if (cellui_effective_proc_kind() != CELLUI_PROCESS_FTMINTERNAL) {
		return;
	}
	install_coretelephony_client_hooks();
	if (cellui_ftm_overlay_is_enabled()) {
		Class vcCls = NSClassFromString(@"UIViewController");
		if (vcCls && !orig_ftm_vc_viewDidAppear) {
			(void)cellui_hook_method_own(
			    vcCls, NSSelectorFromString(@"viewDidAppear:"), (IMP)hook_ftm_vc_viewDidAppear, &orig_ftm_vc_viewDidAppear);
		}
	}
	guard_ftm_abm_classes();
}

static void
ftminternal_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	atomic_store(&g_ftm_abm_scan_needed, true);
	BOOL needOverlayHook = cellui_ftm_overlay_is_enabled() && (orig_ftm_vc_viewDidAppear == NULL);
	if (orig_ct_get_cell_info_comp != NULL &&
	    !needOverlayHook &&
	    atomic_load(&g_ftm_abm_guarded)) {
		return;
	}
	if (!atomic_exchange(&g_ftm_dyld_dispatch_pending, true)) {
		dispatch_async(dispatch_get_main_queue(), ^{
			atomic_store(&g_ftm_dyld_dispatch_pending, false);
			install_ftminternal_dynamic_hooks();
		});
	}
}

static void
start_ftminternal_hooks(void)
{
	install_ftminternal_dynamic_hooks();
	_dyld_register_func_for_add_image(ftminternal_dyld_add_image);
	if (!cellui_ftm_overlay_is_enabled()) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellui: FTMInternal native mode (custom overlay disabled; set oneios-ftm-overlay=1 to force)");
		return;
	}
	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	NSOperationQueue *mainQ = [NSOperationQueue mainQueue];
	NSArray<NSString *> *names = @[
		@"UISceneWillConnectNotification",
		@"UISceneWillEnterForegroundNotification",
		@"UISceneDidActivateNotification",
		@"UIWindowDidBecomeVisibleNotification",
		@"UIApplicationDidFinishLaunchingNotification",
		@"UIApplicationDidBecomeActiveNotification",
	];
	for (NSString *name in names) {
		(void)[nc addObserverForName:name
		                      object:nil
		                       queue:mainQ
		                  usingBlock:^(NSNotification *note) {
			                  if ([note.name isEqualToString:@"UIWindowDidBecomeVisibleNotification"] &&
			                      !cellui_ftm_should_handle_window_notification(
			                          (__bridge const void *)note.object,
			                          (__bridge const void *)g_ftm_dashboard_window)) {
				                  return;
			                  }
			                  dispatch_async(dispatch_get_main_queue(), ^{
				                  install_ftminternal_dynamic_hooks();
				                  ensure_ftm_dashboard_window(YES);
			                  });
		                  }];
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		install_ftminternal_dynamic_hooks();
		ensure_ftm_dashboard_window(YES);
	});
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
		install_ftminternal_dynamic_hooks();
		ensure_ftm_dashboard_window(YES);
	});
	if (!atomic_exchange(&g_ftm_timer_started, true)) {
		dispatch_queue_t q = dispatch_queue_create("com.oneios.cellui.ftm", DISPATCH_QUEUE_SERIAL);
		dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
		if (timer) {
			g_ftm_refresh_timer = timer;
			dispatch_source_set_timer(
			    timer, DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC, 200 * NSEC_PER_MSEC);
			dispatch_source_set_event_handler(timer, ^{
				dispatch_async(dispatch_get_main_queue(), ^{
					if (!g_ftm_dashboard_window) {
						ensure_ftm_dashboard_window(YES);
						return;
					}
					SEL hiddenSel = NSSelectorFromString(@"isHidden");
					BOOL winHidden = [g_ftm_dashboard_window respondsToSelector:hiddenSel]
					    ? ((BOOL(*)(id, SEL))objc_msgSend)(g_ftm_dashboard_window, hiddenSel)
					    : NO;
					if (!winHidden) {
						refresh_ftm_dashboard_ui();
					}
				});
			});
			dispatch_resume(timer);
		}
	}
}

__attribute__((constructor))
static void
oneios_cellui_init(void)
{
	int procKind = cellui_effective_proc_kind();
	if (procKind == CELLUI_PROCESS_IGNORE) {
		return;
	}
	struct ob_cell_state probe;
	if (!read_cell_state(&probe)) {
		return;
	}
	const char *role = (procKind == CELLUI_PROCESS_SPRINGBOARD)
	    ? "SpringBoard"
	    : ((procKind == CELLUI_PROCESS_FTMINTERNAL) ? "FTMInternal" : "Preferences");
	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(&probe, carrier, sizeof(carrier));
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellui: init role=%{public}s seq=%u carrier=%{public}s rat=%ld bars=%ld flags=0x%x",
	       role,
	       probe.seq,
	       carrier,
	       cellui_rat_to_statusbar_type(&probe),
	       cellui_effective_bars(&probe),
	       (unsigned)probe.flags);
	if (procKind == CELLUI_PROCESS_SPRINGBOARD) {
		start_springboard_hooks();
	} else if (procKind == CELLUI_PROCESS_PREFERENCES) {
		start_preferences_hooks();
	} else if (procKind == CELLUI_PROCESS_FTMINTERNAL) {
		start_ftminternal_hooks();
	}
}
