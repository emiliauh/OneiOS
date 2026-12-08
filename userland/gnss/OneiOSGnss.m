/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest GNSS bridge dylib (liboneios-gnss.dylib, arm64e iOS 27).
 *
 * Injected into `locationd` via 0128-hosted-dyld-inject-multi.patch when opt-in
 * `gnss=1` (boot-arg `oneios-gnss=1`, DT `/chosen/xnuhost/gnss == 1`, or
 * `/private/var/oneios/enabled/gnss`) is active; kill-switched by `oneios-gnss=0`.
 *
 * Connects to `/dev/oneios-gnss` (backed by OB_CH_GNSS in OneiOSGnss.c), sends
 * OB_GNSS_START, performs pure blocking read() without event-polling syscalls,
 * feeds validated CLLocation fixes into locationd's CLSimulationController /
 * CLSimulatedLocationProvider on its Intersilo silo, and stops simulation if no
 * fresh fix arrives within 5 seconds.
 *
 * Privacy invariant: NEVER logs latitude, longitude, or altitude.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <pthread.h>
#import <time.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "gnss_bridge.h"

static os_log_t g_log;
static pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;

static __unsafe_unretained id g_sim_controller = nil;
static __unsafe_unretained id g_sim_silo = nil;
static __unsafe_unretained id g_sim_provider = nil;
static BOOL g_sim_active = NO;
static uint64_t g_last_fix_ms = 0ULL;
static uint64_t g_fixes_fed = 0ULL;
static dispatch_queue_t g_watchdog_queue = nil;
static dispatch_source_t g_watchdog_timer = nil;

static IMP g_orig_ctrl_begin = NULL;
static IMP g_orig_ctrl_end = NULL;
static IMP g_orig_prov_begin = NULL;
static IMP g_orig_prov_end = NULL;

static uint64_t
gnss_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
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
read_xnuhost_dt_u32_flag(const char *prop_name)
{
	void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
	if (!iokit) {
		return false;
	}
	typedef mach_port_t (*GetEntryFn)(mach_port_t, const char *);
	typedef CFTypeRef (*CopyPropFn)(uint32_t, CFStringRef, CFAllocatorRef, uint32_t);
	typedef kern_return_t (*ReleaseFn)(uint32_t);

	GetEntryFn entry_from_path = (GetEntryFn)dlsym(iokit, "IORegistryEntryFromPath");
	CopyPropFn copy_prop = (CopyPropFn)dlsym(iokit, "IORegistryEntryCreateCFProperty");
	ReleaseFn obj_release = (ReleaseFn)dlsym(iokit, "IOObjectRelease");
	if (!entry_from_path || !copy_prop || !obj_release) {
		return false;
	}

	mach_port_t *main_port_ptr = (mach_port_t *)dlsym(iokit, "kIOMainPortDefault");
	mach_port_t main_port = main_port_ptr ? *main_port_ptr : 0;
	uint32_t entry = entry_from_path(main_port, "IODeviceTree:/chosen/xnuhost");
	if (!entry) {
		return false;
	}

	bool active = false;
	CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, prop_name, kCFStringEncodingUTF8);
	if (key) {
		CFTypeRef val = copy_prop(entry, key, kCFAllocatorDefault, 0);
		if (val) {
			if (CFGetTypeID(val) == CFDataGetTypeID()) {
				CFDataRef data = (CFDataRef)val;
				if (CFDataGetLength(data) >= 4) {
					uint32_t v = 0;
					memcpy(&v, CFDataGetBytePtr(data), sizeof(v));
					active = (v != 0);
				}
			} else if (CFGetTypeID(val) == CFNumberGetTypeID()) {
				int v = 0;
				if (CFNumberGetValue((CFNumberRef)val, kCFNumberIntType, &v)) {
					active = (v != 0);
				}
			}
			CFRelease(val);
		}
		CFRelease(key);
	}
	obj_release(entry);
	return active;
}

static id
gnss_extract_silo(id service)
{
	if (!service) {
		return nil;
	}
	SEL siloSel = @selector(silo);
	if ([service respondsToSelector:siloSel]) {
		return ((id (*)(id, SEL))objc_msgSend)(service, siloSel);
	}
	SEL univSel = @selector(universe);
	if ([service respondsToSelector:univSel]) {
		id univ = ((id (*)(id, SEL))objc_msgSend)(service, univSel);
		if (univ && [univ respondsToSelector:siloSel]) {
			return ((id (*)(id, SEL))objc_msgSend)(univ, siloSel);
		}
	}
	return nil;
}

static void
gnss_dispatch_on_silo(id silo, dispatch_block_t block)
{
	if (!block) {
		return;
	}
	SEL asyncSel = @selector(async:);
	if (silo && [silo respondsToSelector:asyncSel]) {
		((void (*)(id, SEL, dispatch_block_t))objc_msgSend)(silo, asyncSel, block);
	} else {
		block();
	}
}

static void
gnss_stop_simulation_locked(const char *reason)
{
	id ctrl = g_sim_controller;
	id silo = g_sim_silo;
	if (!g_sim_active && !ctrl) {
		return;
	}
	g_sim_active = NO;
	g_last_fix_ms = 0ULL;
	if (!ctrl) {
		return;
	}
	os_log(g_log, "oneios-gnss: stopping location simulation (%s)", reason ? reason : "idle");
	gnss_dispatch_on_silo(silo, ^{
		SEL validSel = @selector(valid);
		if ([ctrl respondsToSelector:validSel] &&
		    !((BOOL (*)(id, SEL))objc_msgSend)(ctrl, validSel)) {
			return;
		}
		SEL stopSel = @selector(stopLocationSimulation);
		SEL clearSel = @selector(clearSimulatedLocations);
		SEL flushSel = @selector(flushWithReply:);
		if ([ctrl respondsToSelector:stopSel]) {
			((void (*)(id, SEL))objc_msgSend)(ctrl, stopSel);
		}
		if ([ctrl respondsToSelector:clearSel]) {
			((void (*)(id, SEL))objc_msgSend)(ctrl, clearSel);
		}
		if ([ctrl respondsToSelector:flushSel]) {
			((void (*)(id, SEL, void (^)(void)))objc_msgSend)(ctrl, flushSel, ^{});
		}
	});
}

static void
gnss_arm_watchdog_locked(void)
{
	if (!g_watchdog_queue) {
		g_watchdog_queue = dispatch_queue_create("com.oneios.gnss.watchdog", DISPATCH_QUEUE_SERIAL);
		if (!g_watchdog_queue) {
			return;
		}
		g_watchdog_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, g_watchdog_queue);
		if (!g_watchdog_timer) {
			return;
		}
		dispatch_source_set_event_handler(g_watchdog_timer, ^{
			pthread_mutex_lock(&g_state_lock);
			uint64_t now_ms = gnss_monotonic_ms();
			if (gnss_is_stale(g_sim_active, g_last_fix_ms, now_ms, ONEIOS_GNSS_STALE_MS)) {
				gnss_stop_simulation_locked("stale >5s");
			}
			pthread_mutex_unlock(&g_state_lock);
		});
		dispatch_resume(g_watchdog_timer);
	}
	if (g_watchdog_timer) {
		dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW,
		    (int64_t)((ONEIOS_GNSS_STALE_MS + 500ULL) * NSEC_PER_MSEC));
		dispatch_source_set_timer(g_watchdog_timer, deadline, DISPATCH_TIME_FOREVER, 250ULL * NSEC_PER_MSEC);
	}
}

static void
gnss_feed_fix(const struct gnss_cl_params *p)
{
	if (!p || !p->valid) {
		return;
	}

	CLLocationCoordinate2D coord = CLLocationCoordinate2DMake(p->lat_deg, p->lon_deg);
	NSDate *ts = [NSDate dateWithTimeIntervalSince1970:p->timestamp_sec];
	CLLocation *loc = [[CLLocation alloc] initWithCoordinate:coord
	                                                altitude:p->alt_m
	                                      horizontalAccuracy:p->h_acc_m
	                                        verticalAccuracy:p->v_acc_m
	                                                  course:p->course_deg
	                                          courseAccuracy:p->course_acc_deg
	                                                   speed:p->speed_mps
	                                           speedAccuracy:p->speed_acc_mps
	                                               timestamp:ts];
	if (!loc) {
		return;
	}

	pthread_mutex_lock(&g_state_lock);
	id ctrl = g_sim_controller;
	id silo = g_sim_silo;
	if (!ctrl) {
		pthread_mutex_unlock(&g_state_lock);
		return;
	}
	g_last_fix_ms = gnss_monotonic_ms();
	g_sim_active = YES;
	g_fixes_fed++;
	uint64_t fed_count = g_fixes_fed;
	gnss_arm_watchdog_locked();
	pthread_mutex_unlock(&g_state_lock);

	if (fed_count == 1ULL || (fed_count % 60ULL) == 0ULL) {
		os_log(g_log, "oneios-gnss: fed fix seq=%u sv=%u/%u total=%llu",
		    p->seq, (unsigned)p->sv_used, (unsigned)p->sv_total, (unsigned long long)fed_count);
	}

	NSArray<CLLocation *> *batch = @[ loc ];
	gnss_dispatch_on_silo(silo, ^{
		SEL validSel = @selector(valid);
		if ([ctrl respondsToSelector:validSel] &&
		    !((BOOL (*)(id, SEL))objc_msgSend)(ctrl, validSel)) {
			return;
		}
		SEL stopSel = @selector(stopLocationSimulation);
		SEL clearSel = @selector(clearSimulatedLocations);
		SEL repeatSel = @selector(setLocationRepeatBehavior:);
		SEL appendSel = @selector(appendSimulatedLocations:);
		SEL startSel = @selector(startLocationSimulation);
		SEL flushSel = @selector(flushWithReply:);

		if ([ctrl respondsToSelector:stopSel]) {
			((void (*)(id, SEL))objc_msgSend)(ctrl, stopSel);
		}
		if ([ctrl respondsToSelector:clearSel]) {
			((void (*)(id, SEL))objc_msgSend)(ctrl, clearSel);
		}
		if ([ctrl respondsToSelector:repeatSel]) {
			((void (*)(id, SEL, NSInteger))objc_msgSend)(ctrl, repeatSel, 0);
		}
		if ([ctrl respondsToSelector:appendSel]) {
			((void (*)(id, SEL, NSArray *))objc_msgSend)(ctrl, appendSel, batch);
		}
		if ([ctrl respondsToSelector:startSel]) {
			((void (*)(id, SEL))objc_msgSend)(ctrl, startSel);
		}
		if ([ctrl respondsToSelector:flushSel]) {
			((void (*)(id, SEL, void (^)(void)))objc_msgSend)(ctrl, flushSel, ^{});
		}
	});
}

static void
hook_ctrl_begin(id self, SEL _cmd)
{
	if (g_orig_ctrl_begin) {
		((void (*)(id, SEL))g_orig_ctrl_begin)(self, _cmd);
	}
	pthread_mutex_lock(&g_state_lock);
	g_sim_controller = self;
	g_sim_silo = gnss_extract_silo(self);
	pthread_mutex_unlock(&g_state_lock);
	os_log(g_log, "oneios-gnss: CLSimulationController ready (silo=%{public}s)",
	    g_sim_silo ? "yes" : "direct");
}

static void
hook_ctrl_end(id self, SEL _cmd)
{
	pthread_mutex_lock(&g_state_lock);
	if (g_sim_controller == self) {
		g_sim_active = NO;
		g_last_fix_ms = 0ULL;
		g_sim_controller = nil;
		g_sim_silo = nil;
	}
	pthread_mutex_unlock(&g_state_lock);
	if (g_orig_ctrl_end) {
		((void (*)(id, SEL))g_orig_ctrl_end)(self, _cmd);
	}
}

static void
hook_prov_begin(id self, SEL _cmd)
{
	if (g_orig_prov_begin) {
		((void (*)(id, SEL))g_orig_prov_begin)(self, _cmd);
	}
	pthread_mutex_lock(&g_state_lock);
	g_sim_provider = self;
	pthread_mutex_unlock(&g_state_lock);
	os_log(g_log, "oneios-gnss: CLSimulatedLocationProvider ready");
}

static void
hook_prov_end(id self, SEL _cmd)
{
	pthread_mutex_lock(&g_state_lock);
	if (g_sim_provider == self) {
		g_sim_provider = nil;
	}
	pthread_mutex_unlock(&g_state_lock);
	if (g_orig_prov_end) {
		((void (*)(id, SEL))g_orig_prov_end)(self, _cmd);
	}
}

static void
install_locationd_hooks(void)
{
	Class ctrlCls = objc_getClass("CLSimulationControllerAdapter");
	if (ctrlCls) {
		Method mBegin = class_getInstanceMethod(ctrlCls, @selector(beginService));
		if (mBegin) {
			g_orig_ctrl_begin = method_setImplementation(mBegin, (IMP)hook_ctrl_begin);
		}
		Method mEnd = class_getInstanceMethod(ctrlCls, @selector(endService));
		if (mEnd) {
			g_orig_ctrl_end = method_setImplementation(mEnd, (IMP)hook_ctrl_end);
		}
	} else {
		os_log_error(g_log, "oneios-gnss: CLSimulationControllerAdapter class not found");
	}

	Class provCls = objc_getClass("CLSimulatedLocationProviderAdapter");
	if (provCls) {
		Method mBegin = class_getInstanceMethod(provCls, @selector(beginService));
		if (mBegin) {
			g_orig_prov_begin = method_setImplementation(mBegin, (IMP)hook_prov_begin);
		}
		Method mEnd = class_getInstanceMethod(provCls, @selector(endService));
		if (mEnd) {
			g_orig_prov_end = method_setImplementation(mEnd, (IMP)hook_prov_end);
		}
	}
}

static void *
gnss_reader_thread(void *arg)
{
	(void)arg;
	int fd = open(ONEIOS_GNSS_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		os_log_error(g_log, "oneios-gnss: open %s failed errno=%d", ONEIOS_GNSS_DEVICE_PATH, errno);
		return NULL;
	}

	struct ob_gnss_start start_cfg = {
		.min_interval_ms = ONEIOS_GNSS_INTERVAL_MS,
		.mode = OB_GNSS_MODE_MS_BASED,
	};
	struct ob_gnss_dev_cmd start_cmd;
	memset(&start_cmd, 0, sizeof(start_cmd));
	start_cmd.msg_type = OB_GNSS_START;
	start_cmd.payload_len = (uint32_t)sizeof(start_cfg);
	memcpy(start_cmd.payload, &start_cfg, sizeof(start_cfg));

	if (write(fd, &start_cmd, sizeof(start_cmd)) != (ssize_t)sizeof(start_cmd)) {
		os_log_error(g_log, "oneios-gnss: write OB_GNSS_START failed errno=%d", errno);
	} else {
		os_log(g_log, "oneios-gnss: OB_GNSS_START sent (interval=%u ms)", ONEIOS_GNSS_INTERVAL_MS);
	}

	for (;;) {
		struct ob_gnss_dev_event ev;
		ssize_t n = read(fd, &ev, sizeof(ev));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			os_log_error(g_log, "oneios-gnss: read failed errno=%d", errno);
			break;
		}
		if (n == 0) {
			break;
		}
		if ((size_t)n != sizeof(ev)) {
			continue;
		}
		@autoreleasepool {
			if (ev.msg_type == OB_GNSS_STATE && ev.payload_len == sizeof(struct ob_gnss_state)) {
				struct ob_gnss_state st;
				memcpy(&st, ev.payload, sizeof(st));
				os_log(g_log, "oneios-gnss: host state flags=0x%x status=%u caps=0x%x",
				    st.flags, st.status, st.capabilities);
				if ((st.flags & OB_GNSS_STATE_RUNNING) == 0u) {
					pthread_mutex_lock(&g_state_lock);
					gnss_stop_simulation_locked("host stopped");
					pthread_mutex_unlock(&g_state_lock);
				}
			} else if (ev.msg_type == OB_GNSS_FIX && ev.payload_len == sizeof(struct ob_gnss_fix)) {
				struct ob_gnss_fix fix;
				struct gnss_cl_params params;
				memcpy(&fix, ev.payload, sizeof(fix));
				double now_sec = (double)time(NULL);
				if (gnss_fix_to_params(&fix, now_sec, &params)) {
					gnss_feed_fix(&params);
				}
			}
		}
	}

	pthread_mutex_lock(&g_state_lock);
	gnss_stop_simulation_locked("device closed");
	pthread_mutex_unlock(&g_state_lock);
	close(fd);
	return NULL;
}

__attribute__((constructor))
static void
oneios_gnss_init(void)
{
	if (gnss_classify_process(getprogname()) != GNSS_PROC_LOCATIOND) {
		return;
	}

	char bootargs[1024] = "";
	(void)read_bootargs(bootargs, sizeof(bootargs));
	bool dt_gnss = read_xnuhost_dt_u32_flag("gnss");
	const char *env_gnss = getenv("ONEIOS_GNSS");
	const char *dyld_ins = getenv("DYLD_INSERT_LIBRARIES");
	if (!gnss_should_activate(bootargs, dt_gnss, env_gnss, dyld_ins)) {
		return;
	}

	g_log = os_log_create("com.oneios.gnss", "locationd");
	install_locationd_hooks();

	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_t tid;
	int rc = pthread_create(&tid, &attr, gnss_reader_thread, NULL);
	pthread_attr_destroy(&attr);
	if (rc != 0) {
		os_log_error(g_log, "oneios-gnss: pthread_create failed rc=%d", rc);
	}
}
