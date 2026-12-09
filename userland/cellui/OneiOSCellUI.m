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
#import <os/log.h>
#import <pthread.h>
#import <stdatomic.h>
#import <xpc/xpc.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "cellui_map.h"

#ifndef ONEIOS_HAVE_MG_TYPED_GETTERS
#define ONEIOS_HAVE_MG_TYPED_GETTERS 0
#endif

_Static_assert((uint32_t)_IOW('C', 1, uint32_t) == (uint32_t)OB_CELL_IOC_SET_DATA,
               "OB_CELL_IOC_SET_DATA must match _IOW('C', 1, uint32_t)");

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
read_cell_manager_state(struct ob_cell_manager_state *out)
{
	if (!out) {
		return false;
	}
	uint8_t raw[sizeof(struct ob_cell_manager_state)];
	size_t len = sizeof(raw);
	if (sysctlbyname("kern.oneios_cell_manager", raw, &len, NULL, 0) == 0 &&
	    cellui_decode_manager_state(raw, len, out)) {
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

static void schedule_cc_refresh(BOOL animated);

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

static bool
mg_cf_key_override(CFStringRef question, unsigned int log_bit, bool *out_val)
{
	if (!question) {
		return false;
	}
	int procKind = cellui_effective_proc_kind();
	if (procKind != CELLUI_PROCESS_PREFERENCES) {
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
		log_once_bit(log_bit, "Preferences MobileGestalt override", keybuf);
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
	return MGCopyAnswer(question, options);
}
ONEIOS_INTERPOSE(hook_MGCopyAnswer, MGCopyAnswer);

#if ONEIOS_HAVE_MG_TYPED_GETTERS
static bool
mg_typed_override_or_orig(
    const char *key, unsigned int log_bit, const void *device, bool (*orig_fn)(const void *))
{
	int procKind = cellui_effective_proc_kind();
	if (procKind == CELLUI_PROCESS_PREFERENCES) {
		struct ob_cell_state st;
		bool val = false;
		if (read_cell_state(&st) && cellui_mg_bool_override(procKind, &st, key, &val)) {
			log_once_bit(log_bit, "Preferences typed MobileGestalt override", key);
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
	if (cellui_effective_proc_kind() == CELLUI_PROCESS_PREFERENCES) {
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
static IMP orig_aboutController_specifiers = NULL;
static IMP orig_aboutDataSource_specifiers = NULL;
static IMP orig_specifier_performGetter = NULL;
static IMP orig_aboutDataSource_valueForSpecifier = NULL;
static IMP orig_aboutDataSource_carrierVersion = NULL;
static atomic_uint g_prefs_hooks_mask = 0;
static atomic_bool g_prefs_dyld_dispatch_pending = false;

enum {
	PREF_HOOK_LIST              = 1u << 0,
	PREF_HOOK_CELLULAR          = 1u << 1,
	PREF_HOOK_ABOUT_DS          = 1u << 2,
	PREF_HOOK_ABOUT_CTRL        = 1u << 3,
	PREF_HOOK_SPEC_GETTER       = 1u << 4,
	PREF_HOOK_ABOUT_VAL         = 1u << 5,
	PREF_HOOK_ABOUT_CARRIER_VER = 1u << 6,
};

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

static id
hook_cellularController_specifiers(id self, SEL _cmd)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return orig_cellularController_specifiers
		    ? ((id(*)(id, SEL))orig_cellularController_specifiers)(self, _cmd)
		    : nil;
	}
	@try {
		return build_and_cache_cellular_specifiers(self);
	} @catch (NSException *ex) {
		(void)ex;
	}
	return orig_cellularController_specifiers
	    ? ((id(*)(id, SEL))orig_cellularController_specifiers)(self, _cmd)
	    : nil;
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
	if ([clsName isEqualToString:@"PSUICellularController"] && read_cell_state(&st)) {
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
		if ([clsName containsString:@"PrefsListController"] && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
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
				os_log(OS_LOG_DEFAULT, "oneios-cellui: hooked PSUICellularController -specifiers");
			}
		}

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

static void
preferences_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	const unsigned int desired =
	    PREF_HOOK_LIST | PREF_HOOK_CELLULAR | PREF_HOOK_ABOUT_DS | PREF_HOOK_SPEC_GETTER;
	unsigned int mask = atomic_load(&g_prefs_hooks_mask);
	if ((mask & desired) == desired) {
		return;
	}
	if (pthread_main_np() != 0 &&
	    ((objc_lookUpClass("PSSpecifier") != Nil && (mask & PREF_HOOK_SPEC_GETTER) == 0u) ||
	     (objc_lookUpClass("PSUICellularController") != Nil && (mask & PREF_HOOK_CELLULAR) == 0u) ||
	     (objc_lookUpClass("PSGAboutDataSource") != Nil && (mask & PREF_HOOK_ABOUT_DS) == 0u))) {
		install_preferences_dynamic_hooks();
		return;
	}
	if (!atomic_exchange(&g_prefs_dyld_dispatch_pending, true)) {
		dispatch_async(dispatch_get_main_queue(), ^{
			atomic_store(&g_prefs_dyld_dispatch_pending, false);
			install_preferences_dynamic_hooks();
		});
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
		            if (pthread_main_np() != 0) {
			            install_preferences_dynamic_hooks();
		            } else {
			            dispatch_async(dispatch_get_main_queue(), ^{
				            install_preferences_dynamic_hooks();
			            });
		            }
	            }];
}

/* ---- FTMInternal (Field Test Mode): CoreTelephonyClient + live Snapdragon X80 RF telemetry ---- */

typedef struct {
	double x;
	double y;
	double width;
	double height;
} CellUIRect;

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

		if (rf.mcc[0] != '\0') {
			cell[ct_const_str("kCTCellMonitorMCC", @"kCTCellMonitorMCC")] = ns_string_or_empty(rf.mcc);
		}
		if (rf.mnc[0] != '\0') {
			cell[ct_const_str("kCTCellMonitorMNC", @"kCTCellMonitorMNC")] = ns_string_or_empty(rf.mnc);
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
		const char *opName = mgr.slots[idx].operator_name[0] != '\0'
		    ? mgr.slots[idx].operator_name
		    : (st.operator_name[0] != '\0' ? st.operator_name : "Cellular");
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
		cellui_kvc_set(ctx, @"slotID", @(slotNum));
		cellui_kvc_set(ctx, @"label", ns_string_or_empty(opName));
		cellui_kvc_set(ctx, @"userDataPreferred", @(isData));
		cellui_kvc_set(ctx, @"userDefaultVoice", @(isVoice));
		cellui_kvc_set(ctx, @"isSimPresent", @YES);
		cellui_kvc_set(ctx, @"isSimGood", @YES);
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
	ftm_read_snapshot(&rf, NULL, &mgr);
	BOOL imsReg = ((rf.flags & OB_CELL_RF_FLAG_IMS_REGISTERED) != 0u) || (mgr.ims_reg_state == 1u);

	id ims = [[cls alloc] init];
	if (!ims) {
		return nil;
	}
	ftm_set_bool(ims, "setIsRegisteredForVoice:", imsReg);
	ftm_set_bool(ims, "setIsRegisteredForSMS:", imsReg);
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
static IMP orig_ct_sig_meas_comp = NULL;
static IMP orig_ct_sig_info_err = NULL;
static IMP orig_ct_sig_info_comp = NULL;
static IMP orig_ct_sub_info_err = NULL;
static IMP orig_ct_sub_info = NULL;
static IMP orig_ct_sub_info_comp = NULL;
static IMP orig_ct_copy_op_comp = NULL;
static IMP orig_ct_copy_cb_val = NULL;
static IMP orig_ct_conn_state_comp = NULL;
static IMP orig_ct_roam_comp = NULL;
static IMP orig_ct_ims_err = NULL;
static IMP orig_ct_ims_copy_comp = NULL;
static IMP orig_ct_ims_get_comp = NULL;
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

static id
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
	    ? ((id(*)(id, SEL, NSError * __autoreleasing *))orig_ct_copy_cell_info_sync)(self, _cmd, err)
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

static void
hook_ct_copy_op_comp(id self, SEL _cmd, id ctx, id completion)
{
	(void)self;
	(void)_cmd;
	(void)ctx;
	if (completion) {
		((void (^)(NSString *, NSError *))completion)(ftm_operator_name(), nil);
		return;
	}
	if (orig_ct_copy_op_comp) {
		((void (*)(id, SEL, id, id))orig_ct_copy_op_comp)(self, _cmd, ctx, completion);
	}
}

static id
hook_ct_copy_cb_val(
    id self, SEL _cmd, id ctx, id key, id bundleType, NSError *__autoreleasing *err)
{
	id orig = orig_ct_copy_cb_val
	    ? ((id(*)(id, SEL, id, id, id, NSError * __autoreleasing *))orig_ct_copy_cb_val)(
	          self, _cmd, ctx, key, bundleType, err)
	    : nil;
	if (!orig && [key isKindOfClass:[NSString class]] &&
	    ([(NSString *)key isEqualToString:@"CarrierName"] ||
	     [(NSString *)key isEqualToString:@"MVNOIdentifier"])) {
		if (err) {
			*err = nil;
		}
		return ftm_operator_name();
	}
	return orig;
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

static BOOL
cellui_hook_matching_sig(
    Class cls, SEL sel, unsigned int expectedArgs, char expectedRet, IMP hookImp, IMP *origOut)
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
	return cellui_hook_method_own(cls, sel, hookImp, origOut);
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
install_ftminternal_dynamic_hooks(void)
{
	if (cellui_effective_proc_kind() != CELLUI_PROCESS_FTMINTERNAL) {
		return;
	}
	static atomic_uint hooked_mask = 0;
	Class ctCls = NSClassFromString(@"CoreTelephonyClient");
	if (ctCls) {
		unsigned int before = atomic_load(&hooked_mask);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getCurrentCellInfo:"), 3u, '@', (IMP)hook_ct_get_cell_info_sync, &orig_ct_get_cell_info_sync);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getCurrentCellInfo:completion:"), 4u, 'v', (IMP)hook_ct_get_cell_info_comp, &orig_ct_get_cell_info_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"copyCellInfo:"), 3u, '@', (IMP)hook_ct_copy_cell_info_sync, &orig_ct_copy_cell_info_sync);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"copyCellInfo:completion:"), 4u, 'v', (IMP)hook_ct_copy_cell_info_comp, &orig_ct_copy_cell_info_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSignalStrengthMeasurements:completion:"), 4u, 'v', (IMP)hook_ct_sig_meas_comp, &orig_ct_sig_meas_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSignalStrengthInfo:error:"), 4u, '@', (IMP)hook_ct_sig_info_err, &orig_ct_sig_info_err);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSignalStrengthInfo:completion:"), 4u, 'v', (IMP)hook_ct_sig_info_comp, &orig_ct_sig_info_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSubscriptionInfoWithError:"), 3u, '@', (IMP)hook_ct_sub_info_err, &orig_ct_sub_info_err);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSubscriptionInfo"), 2u, '@', (IMP)hook_ct_sub_info, &orig_ct_sub_info);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getSubscriptionInfo:"), 3u, 'v', (IMP)hook_ct_sub_info_comp, &orig_ct_sub_info_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"copyOperatorName:completion:"), 4u, 'v', (IMP)hook_ct_copy_op_comp, &orig_ct_copy_op_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"copyCarrierBundleValue:key:bundleType:error:"), 6u, '@', (IMP)hook_ct_copy_cb_val, &orig_ct_copy_cb_val);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getConnectionState:connectionType:completion:"), 5u, 'v', (IMP)hook_ct_conn_state_comp, &orig_ct_conn_state_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getRoamingStatus:completion:"), 4u, 'v', (IMP)hook_ct_roam_comp, &orig_ct_roam_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getIMSRegistrationStatus:error:"), 4u, '@', (IMP)hook_ct_ims_err, &orig_ct_ims_err);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"copyIMSRegistrationStatus:completion:"), 4u, 'v', (IMP)hook_ct_ims_copy_comp, &orig_ct_ims_copy_comp);
		(void)cellui_hook_matching_sig(
		    ctCls, NSSelectorFromString(@"getIMSRegistrationStatus:completion:"), 4u, 'v', (IMP)hook_ct_ims_get_comp, &orig_ct_ims_get_comp);
		if (before == 0u && atomic_exchange(&hooked_mask, 1u) == 0u) {
			os_log(OS_LOG_DEFAULT, "oneios-cellui: FTMInternal CoreTelephonyClient hooks installed");
		}
	}
	Class vcCls = NSClassFromString(@"UIViewController");
	if (vcCls && !orig_ftm_vc_viewDidAppear) {
		(void)cellui_hook_method_own(
		    vcCls, NSSelectorFromString(@"viewDidAppear:"), (IMP)hook_ftm_vc_viewDidAppear, &orig_ftm_vc_viewDidAppear);
	}
	guard_ftm_abm_classes();
}

static void
ftminternal_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	atomic_store(&g_ftm_abm_scan_needed, true);
	if (orig_ct_get_cell_info_comp != NULL &&
	    orig_ftm_vc_viewDidAppear != NULL &&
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
