/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 guest cellular UI dylib (liboneios-cellui.dylib, arm64e iOS 27).
 * Reads zero-PII cellular telemetry from XNU (`sysctl kern.oneios_cell_state`) and updates:
 *   1. SpringBoard Status Bar cellular bars, RAT badge (5G/LTE/3G), and carrier name via
 *      `STStatusBarOverridesStatusDomainPublisher` + defensive `STTelephony*` subscription hooks.
 *   2. Preferences (Settings -> General -> About `Carrier` / `Modem Firmware` and Settings -> `Cellular`
 *      read-only summary) via defensive `PSListController` hooks (`NSClassFromString` + `respondsToSelector:`).
 *
 * Completely inert on processes other than SpringBoard / Preferences, when `oneios-cell=0` /
 * `oneios-cell-ui=0`, or when `kern.oneios_cell_state` is absent (e.g. S24 Ultra default `wifi=auto`).
 */
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <stdatomic.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include "cellui_map.h"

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

static void
trigger_statusbar_republish(const char *reason)
{
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return;
	}
	install_telephony_hooks();
	publish_statusbar_state(&st, reason);
}

static void
start_springboard_hooks(void)
{
	install_telephony_hooks();

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	NSOperationQueue *mainQ = [NSOperationQueue mainQueue];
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
		bool is_retry = cellui_is_retry_tick(cur_tick) || !pub_ok;
		last_seq = st.seq;
		seq_valid = true;
		struct ob_cell_state copy = st;
		const char *reason = is_retry ? "retry" : "poll";
		dispatch_async(dispatch_get_main_queue(), ^{
			install_telephony_hooks();
			publish_statusbar_state(&copy, reason);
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

static id
make_title_value_specifier(NSString *title, NSString *identifier, id target, SEL getter)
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
	/* cell = 4 is PSTitleValueCell */
	id spec = ((SpecFn)objc_msgSend)(specCls, createSel, title, target, NULL, getter, Nil, 4L, Nil);
	if (spec && identifier) {
		SEL setIdSel = NSSelectorFromString(@"setIdentifier:");
		if ([spec respondsToSelector:setIdSel]) {
			((void (*)(id, SEL, NSString *))objc_msgSend)(spec, setIdSel, identifier);
		}
	}
	return spec;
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
	if ([ident isEqualToString:@"ONEIOS_CELL_CARRIER"] || [ident isEqualToString:@"CARRIER"]) {
		char buf[OB_CELL_OPERATOR_MAX + 16];
		cellui_carrier_display(&st, buf, sizeof(buf));
		if (buf[0] == '\0') {
			return @"No SIM";
		}
		return ns_string_or_empty(buf);
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_MODEM_FW"] || [ident isEqualToString:@"MODEM_FIRMWARE"]) {
		char buf[OB_CELL_BASEBAND_MAX + 8];
		cellui_modem_firmware_display(&st, buf, sizeof(buf));
		return buf[0] ? ns_string_or_empty(buf) : @"—";
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_RAT"]) {
		return [NSString stringWithUTF8String:ob_cell_rat_name(st.rat)];
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SIGNAL"]) {
		long bars = cellui_effective_bars(&st);
		if (st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN && cellui_is_registered(&st)) {
			return [NSString stringWithFormat:@"%ld/4 bars (%d dBm)", bars, (int)st.signal_dbm];
		}
		return [NSString stringWithFormat:@"%ld/4 bars", bars];
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_SIM"]) {
		const char *type = ((st.flags & OB_CELL_FLAG_ESIM) != 0) ? "eSIM" : "pSIM";
		if (st.active_slot > 0) {
			return [NSString stringWithFormat:@"Slot %u (%s, %s)",
			    (unsigned)st.active_slot, type, ob_cell_sim_name(st.sim_state)];
		}
		return [NSString stringWithUTF8String:ob_cell_sim_name(st.sim_state)];
	}
	if ([ident isEqualToString:@"ONEIOS_CELL_DATA"]) {
		if ((st.flags & OB_CELL_FLAG_DATA_CONNECTED) != 0) {
			return ((st.flags & OB_CELL_FLAG_XLAT464) != 0) ? @"Connected (464XLAT)" : @"Connected";
		}
		return @"Disconnected";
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
		SEL valueSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
		class_addMethod(c, valueSel, (IMP)preferences_cell_value, "@@:@");

		IMP specImp = imp_implementationWithBlock(^id(id self) {
			SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
			NSMutableArray *list = [NSMutableArray array];
			Class specCls = NSClassFromString(@"PSSpecifier");
			SEL groupSel = NSSelectorFromString(@"groupSpecifierWithName:");
			if (specCls && [specCls respondsToSelector:groupSel]) {
				id grp = ((id(*)(Class, SEL, NSString *))objc_msgSend)(specCls, groupSel, @"Cellular Status");
				if (grp) {
					[list addObject:grp];
				}
			}
			struct {
				NSString *title;
				NSString *ident;
			} rows[] = {
				{ @"Carrier",        @"ONEIOS_CELL_CARRIER" },
				{ @"Network",        @"ONEIOS_CELL_RAT" },
				{ @"Signal",         @"ONEIOS_CELL_SIGNAL" },
				{ @"Data Link",      @"ONEIOS_CELL_DATA" },
				{ @"Active SIM",     @"ONEIOS_CELL_SIM" },
				{ @"Modem Firmware", @"ONEIOS_CELL_MODEM_FW" },
			};
			for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
				id sp = make_title_value_specifier(rows[i].title, rows[i].ident, self, valSel);
				if (sp) {
					[list addObject:sp];
				}
			}
			Ivar iv = class_getInstanceVariable([self class], "_specifiers");
			if (iv) {
				object_setIvar(self, iv, list);
			}
			return list;
		});
		class_addMethod(c, NSSelectorFromString(@"specifiers"), specImp, "@@:");
		objc_registerClassPair(c);
		detailCls = c;
	});
	return detailCls;
}

static IMP orig_listController_specifiers = NULL;

static id
hook_listController_specifiers(id self, SEL _cmd)
{
	id specs = orig_listController_specifiers
	    ? ((id(*)(id, SEL))orig_listController_specifiers)(self, _cmd)
	    : nil;
	if (![specs isKindOfClass:[NSArray class]]) {
		return specs;
	}
	struct ob_cell_state st;
	if (!read_cell_state(&st)) {
		return specs;
	}
	NSString *clsName = NSStringFromClass([self class]);
	SEL valSel = NSSelectorFromString(@"oneiosCellSpecifierValue:");
	if (!class_getInstanceMethod([self class], valSel)) {
		class_addMethod([self class], valSel, (IMP)preferences_cell_value, "@@:@");
	}

	@try {
		if ([clsName containsString:@"About"]) {
			NSMutableArray *arr = [specs mutableCopy];
			BOOL hasCarrier = NO;
			BOOL hasModem = NO;
			for (id sp in arr) {
				NSString *ident = cellui_specifier_id(sp);
				NSString *name = [sp respondsToSelector:@selector(name)]
				    ? ((id(*)(id, SEL))objc_msgSend)(sp, @selector(name))
				    : nil;
				if ([ident isEqualToString:@"CARRIER"] || [ident isEqualToString:@"ONEIOS_CELL_CARRIER"] ||
				    [name isEqualToString:@"Carrier"]) {
					hasCarrier = YES;
				}
				if ([ident isEqualToString:@"MODEM_FIRMWARE"] || [ident isEqualToString:@"ONEIOS_CELL_MODEM_FW"] ||
				    [name isEqualToString:@"Modem Firmware"]) {
					hasModem = YES;
				}
			}
			if (!hasCarrier && ((st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0 || (st.flags & OB_CELL_FLAG_RADIO_ON) != 0)) {
				id carrierSp = make_title_value_specifier(@"Carrier", @"ONEIOS_CELL_CARRIER", self, valSel);
				if (carrierSp) {
					[arr addObject:carrierSp];
				}
			}
			if (!hasModem) {
				char fw[OB_CELL_BASEBAND_MAX + 8];
				cellui_modem_firmware_display(&st, fw, sizeof(fw));
				if (fw[0] != '\0') {
					id modemSp = make_title_value_specifier(@"Modem Firmware", @"ONEIOS_CELL_MODEM_FW", self, valSel);
					if (modemSp) {
						[arr addObject:modemSp];
					}
				}
			}
			Ivar iv = class_getInstanceVariable([self class], "_specifiers");
			if (iv) {
				object_setIvar(self, iv, arr);
			}
			return arr;
		}
		if ([clsName containsString:@"PrefsListController"] && (st.flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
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
				Class specCls = NSClassFromString(@"PSSpecifier");
				Class detailCls = ensure_cell_detail_controller_class();
				SEL createSel = NSSelectorFromString(@"preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
				if (specCls && detailCls && [specCls respondsToSelector:createSel]) {
					typedef id (*SpecFn)(Class, SEL, NSString *, id, SEL, SEL, Class, long, Class);
					/* cell = 2 is PSLinkListCell */
					id cellSp = ((SpecFn)objc_msgSend)(
					    specCls, createSel, @"Cellular", self, NULL, valSel, detailCls, 2L, Nil);
					if (cellSp) {
						SEL setIdSel = NSSelectorFromString(@"setIdentifier:");
						if ([cellSp respondsToSelector:setIdSel]) {
							((void (*)(id, SEL, NSString *))objc_msgSend)(
							    cellSp, setIdSel, @"ONEIOS_CELL_ROOT");
						}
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
start_preferences_hooks(void)
{
	@try {
		Class listCls = NSClassFromString(@"PSListController");
		SEL specSel = NSSelectorFromString(@"specifiers");
		if (listCls) {
			Method m = class_getInstanceMethod(listCls, specSel);
			if (m) {
				orig_listController_specifiers =
				    method_setImplementation(m, (IMP)hook_listController_specifiers);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

__attribute__((constructor))
static void
oneios_cellui_init(void)
{
	int procKind = cellui_classify_process(getprogname());
	if (procKind == CELLUI_PROCESS_IGNORE) {
		return;
	}
	char bootargs[1024];
	if (read_bootargs(bootargs, sizeof(bootargs)) && cellui_bootargs_disabled(bootargs)) {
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
