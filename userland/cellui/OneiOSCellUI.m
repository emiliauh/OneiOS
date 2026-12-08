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
	LOG_BIT_MG_BOOL         = 1u << 0,
	LOG_BIT_MG_COPY         = 1u << 1,
	LOG_BIT_MG_CELL_CAP     = 1u << 2,
	LOG_BIT_MG_TEL_CAP      = 1u << 3,
	LOG_BIT_MG_BASEBAND     = 1u << 4,
	LOG_BIT_MG_CELLTEL_CAP  = 1u << 5,
	LOG_BIT_MG_RADIO_CAP    = 1u << 6,
	LOG_BIT_CT_GET_SETTINGS = 1u << 7,
	LOG_BIT_CT_GET_ENABLED  = 1u << 8,
	LOG_BIT_CT_COPY_FW      = 1u << 9,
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
	unsigned long bars = (unsigned long)cellui_effective_bars(st);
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
	NSString *ident = cellui_specifier_id(spec);
	if (cellui_specifier_is_carrier(spec)) {
		return carrier_value_from_state(&st);
	}
	if (cellui_specifier_is_modem(spec)) {
		return modem_value_from_state(&st);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_RAT"]) {
		return ns_string_or_empty(ob_cell_rat_name(st.rat));
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SIGNAL"]) {
		char buf[48];
		cellui_signal_display(&st, buf, sizeof(buf));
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

	struct {
		NSString *title;
		NSString *ident;
	} section1Rows[] = {
		{ @"Data Link", @"ONEIOS_CELL_DATA" },
		{ @"Roaming",   @"ONEIOS_CELL_ROAMING" },
	};
	for (size_t i = 0; i < sizeof(section1Rows) / sizeof(section1Rows[0]); i++) {
		/* cell = 4 is PSTitleValueCell */
		id sp = make_cellui_specifier(
		    section1Rows[i].title, section1Rows[i].ident, target, NULL, valSel, Nil, 4L);
		if (sp) {
			[list addObject:sp];
		}
	}

	char op[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, op, sizeof(op));
	NSString *sec2Header = (op[0] != '\0') ? ns_string_or_empty(op) : @"SIM & Modem";
	append_group_specifier(list, sec2Header);

	struct {
		NSString *title;
		NSString *ident;
	} section2Rows[] = {
		{ @"Carrier",        @"ONEIOS_CELL_CARRIER" },
		{ @"Network",        @"ONEIOS_CELL_RAT" },
		{ @"Signal",         @"ONEIOS_CELL_SIGNAL" },
		{ @"Active SIM",     @"ONEIOS_CELL_SIM" },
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
	const char *role = (procKind == CELLUI_PROCESS_SPRINGBOARD) ? "SpringBoard" : "Preferences";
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
	}
}
