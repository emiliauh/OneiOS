/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest CallKit + TelephonyUtilities voice bridge (liboneios-cellvoice.dylib, arm64e iOS 27).
 *
 * Opt-in gated strictly by `oneios-cell-voice=1` boot-arg, DT `/chosen/xnuhost/cell-voice == 1`, or
 * `DYLD_INSERT_LIBRARIES` naming `liboneios-cellvoice.dylib` (always disabled by `oneios-cell-voice=0` or
 * `oneios-cell=0`). Only activates inside `callservicesd` or `MobilePhone`; completely inert elsewhere.
 *
 * Transport: `/dev/oneios-cell-voice` blocking `read()`/`write()` of 2056-byte `struct ob_cell_ipc_frame`
 * (`OB_CELL_VOICE_CMD`, `OB_CELL_VOICE_EVENT`, `OB_CELL_VOICE_IMS_STATUS`).
 *
 * Privacy invariant: NEVER logs phone numbers, MSISDNs, handles, IMSI, IMEI, ICCID, or private SIP URIs.
 */
#import <CallKit/CallKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <pthread.h>
#import <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "cellvoice_map.h"

static int g_proc_kind = CELLVOICE_PROCESS_IGNORE;
static bool g_silent_test_flag = false;

static inline BOOL
cellvoice_is_daemon(void)
{
	return g_proc_kind == CELLVOICE_PROCESS_CALLSERVICESD;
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

/* Read `/chosen/xnuhost/cell-voice` (4-byte LE u32 == 1) via dlopen(IOKit) without hard framework link. */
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
				uint32_t v = 0;
				if (CFNumberGetValue((CFNumberRef)val, kCFNumberSInt32Type, &v)) {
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

static bool
read_cell_state(struct ob_cell_state *out)
{
	uint8_t raw[sizeof(struct ob_cell_state)];
	size_t len = sizeof(raw);
	if (!out || sysctlbyname("kern.oneios_cell_state", raw, &len, NULL, 0) != 0) {
		return false;
	}
	return ob_cell_from_payload(raw, (uint32_t)len, out);
}

static uint8_t
current_active_slot(void)
{
	struct ob_cell_state st;
	if (read_cell_state(&st) && st.active_slot >= 1u && st.active_slot <= 2u) {
		return st.active_slot;
	}
	return 1u;
}

static bool
write_ipc_frame(int fd, const struct ob_cell_ipc_frame *frame)
{
	if (fd < 0 || !frame) {
		errno = EINVAL;
		return false;
	}
	for (;;) {
		ssize_t n = write(fd, frame, sizeof(*frame));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n != (ssize_t)sizeof(*frame)) {
			errno = EIO;
			return false;
		}
		return true;
	}
}

enum {
	ONEIOS_TU_CALL_STATUS_ACTIVE       = 1,
	ONEIOS_TU_CALL_STATUS_SENDING      = 3,
	ONEIOS_TU_CALL_STATUS_DISCONNECTED = 6,
};

enum {
	ONEIOS_TU_DISCONNECTED_REASON_NONE        = 0,
	ONEIOS_TU_DISCONNECTED_REASON_DIAL_FAILED = 6,
	ONEIOS_TU_DISCONNECTED_REASON_CALL_FAILED = 14,
};

#define ONEIOS_ROUTE_UID_RECEIVER @"oneios-receiver"
#define ONEIOS_ROUTE_UID_SPEAKER  @"oneios-speaker"

static inline int
cellvoice_tu_disconnected_reason(uint8_t call_state, int32_t sip_code)
{
	if (call_state == OB_CELL_CALL_FAILED || sip_code >= 400) {
		return ONEIOS_TU_DISCONNECTED_REASON_CALL_FAILED;
	}
	return ONEIOS_TU_DISCONNECTED_REASON_NONE;
}

static inline bool
cellvoice_route_from_uid(const char *uid, uint8_t *route_out)
{
	if (!uid) {
		return false;
	}
	if (strcmp(uid, "oneios-speaker") == 0) {
		if (route_out) {
			*route_out = OB_CELL_AUDIO_ROUTE_SPEAKER;
		}
		return true;
	}
	if (strcmp(uid, "oneios-receiver") == 0) {
		if (route_out) {
			*route_out = OB_CELL_AUDIO_ROUTE_EARPIECE;
		}
		return true;
	}
	return false;
}

@protocol OneiOSTUProxyCallInit <NSObject>
- (instancetype)initWithUniqueProxyIdentifier:(NSString *)uniqueProxyIdentifier;
@end

@interface OneiOSCallRecord : NSObject
@property(nonatomic, assign) uint32_t callId;
@property(nonatomic, strong) NSUUID *uuid;
@property(nonatomic, assign) uint8_t lastState;
@property(nonatomic, assign) BOOL outgoing;
@property(nonatomic, assign) BOOL hasProviderCall;
@property(nonatomic, assign) BOOL dialSent;
@property(atomic, assign) BOOL audioRouted;
@property(nonatomic, assign) BOOL reportedConnecting;
@property(nonatomic, assign) BOOL reportedConnected;
@property(nonatomic, copy) NSString *uniqueProxyIdentifier;
@property(nonatomic, strong) id tuHandle;
@property(nonatomic, strong) id tuProvider;
@property(nonatomic, strong) id tuDisplayContext;
@property(nonatomic, strong) NSDate *dateStartedConnecting;
@property(nonatomic, strong) NSDate *dateConnected;
@property(nonatomic, assign) BOOL disconnectedBroadcasted;
- (OneiOSCallRecord *)copyMetadataSnapshot;
@end

@implementation OneiOSCallRecord
- (OneiOSCallRecord *)copyMetadataSnapshot
{
	OneiOSCallRecord *copy = [[OneiOSCallRecord alloc] init];
	copy.callId = self.callId;
	copy.uuid = self.uuid;
	copy.lastState = self.lastState;
	copy.outgoing = self.outgoing;
	copy.hasProviderCall = self.hasProviderCall;
	copy.dialSent = self.dialSent;
	copy.audioRouted = self.audioRouted;
	copy.reportedConnecting = self.reportedConnecting;
	copy.reportedConnected = self.reportedConnected;
	copy.uniqueProxyIdentifier = self.uniqueProxyIdentifier;
	copy.tuHandle = self.tuHandle;
	copy.tuProvider = self.tuProvider;
	copy.tuDisplayContext = self.tuDisplayContext;
	copy.dateStartedConnecting = self.dateStartedConnecting;
	copy.dateConnected = self.dateConnected;
	copy.disconnectedBroadcasted = self.disconnectedBroadcasted;
	return copy;
}
@end

@interface OneiOSCallVoiceBridge : NSObject <CXProviderDelegate>
@property(nonatomic, strong) CXProvider *provider;
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, strong) NSMutableDictionary<NSNumber *, OneiOSCallRecord *> *callsById;
@property(nonatomic, strong) NSMutableDictionary<NSUUID *, OneiOSCallRecord *> *callsByUUID;
@property(nonatomic, assign) int devFd;
@property(nonatomic, assign) uint32_t nextSeq;
@property(nonatomic, assign) uint32_t nextLocalCallId;
@property(nonatomic, assign) uint8_t activeSlot;
@property(nonatomic, assign) uint8_t imsRegState;
+ (instancetype)sharedBridge;
- (void)start;
- (BOOL)requestDialNumber:(NSString *)number;
- (BOOL)requestDialNumber:(NSString *)number dialRequest:(id)dialRequest displayContext:(id)displayContext;
- (OneiOSCallRecord *)snapshotForDisconnectWithFallbackUPI:(id)fallbackUpi alreadyDismissed:(BOOL *)alreadyDismissedOut;
- (BOOL)requestHangupAll;
- (BOOL)requestHold:(BOOL)hold;
- (BOOL)requestMute:(BOOL)muted;
- (BOOL)requestDtmfDigit:(char)digit;
- (void)requestAudioRoute:(uint8_t)route;
- (uint8_t)currentAudioRoute;
- (void)selectAudioRoute:(uint8_t)route;
@end

static void *voice_reader_entry(void *ctx);
static id csd_read_obj_prop(id obj, const char *selName);
static id csd_build_tu_proxy_call(OneiOSCallRecord *rec,
                                  NSString *fallbackUpi,
                                  int callStatus,
                                  int disconnectedReason,
                                  NSDate *dateEnded);
static void csd_broadcast_calls_update(id ctrl, NSArray *currentCalls, id disconnectedCall);
static void csd_broadcast_local_routes_update(id ctrl, uint8_t activeRoute);
static void csd_dismiss_native_calls_on_remote_end(OneiOSCallRecord *snap,
                                                   BOOL alreadyDismissed,
                                                   int disconnectedReason);
static const char *csd_enc_skip_qualifiers(const char *enc);
static void csd_set_bool_prop(id obj, const char *selName, BOOL val);
static NSDictionary *csd_build_synthetic_routes_dict(uint8_t activeRoute);
static NSArray *csd_build_synthetic_routes_array(uint8_t activeRoute);
static NSDictionary *csd_merge_routes_dict(id origDict, uint8_t activeRoute);
static id csd_synthetic_picked_route(uint8_t activeRoute);
static id csd_synthetic_receiver_route(uint8_t activeRoute);
static id csd_synthetic_speaker_route(uint8_t activeRoute);

static _Atomic uint8_t g_audio_route = OB_CELL_AUDIO_ROUTE_EARPIECE;
static _Atomic bool g_audio_route_user_selected = false;

static BOOL
cellvoice_call_state_is_live(uint8_t state)
{
	return state == OB_CELL_CALL_DIALING || state == OB_CELL_CALL_ALERTING || state == OB_CELL_CALL_ACTIVE ||
	    state == OB_CELL_CALL_INCOMING || state == OB_CELL_CALL_HOLDING;
}

@implementation OneiOSCallVoiceBridge {
	pthread_mutex_t _fdLock;
	pthread_mutex_t _callsLock;
	OneiOSCallRecord *_lastCall;
	BOOL _started;
	BOOL _readerStarted;
	BOOL _stopping;
}

+ (instancetype)sharedBridge
{
	static OneiOSCallVoiceBridge *instance = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		instance = [[OneiOSCallVoiceBridge alloc] init];
	});
	return instance;
}

- (instancetype)init
{
	self = [super init];
	if (self) {
		pthread_mutex_init(&_fdLock, NULL);
		pthread_mutex_init(&_callsLock, NULL);
		_lastCall = nil;
		_queue = dispatch_queue_create("com.oneios.cellvoice", DISPATCH_QUEUE_SERIAL);
		_callsById = [NSMutableDictionary dictionary];
		_callsByUUID = [NSMutableDictionary dictionary];
		_devFd = -1;
		_started = NO;
		_readerStarted = NO;
		_stopping = NO;
		_nextSeq = 1;
		_nextLocalCallId = 1;
		_activeSlot = current_active_slot();
		_imsRegState = OB_CELL_IMS_UNREGISTERED;
	}
	return self;
}

- (void)dealloc
{
	pthread_mutex_lock(&_fdLock);
	_stopping = YES;
	if (_devFd >= 0) {
		close(_devFd);
		_devFd = -1;
	}
	pthread_mutex_unlock(&_fdLock);
	if (_provider) {
		[_provider invalidate];
	}
}

- (int)ensureDeviceOpenLocked
{
	if (!cellvoice_is_daemon()) {
		errno = EPERM;
		return -1;
	}
	if (_stopping) {
		errno = ENXIO;
		return -1;
	}
	if (_devFd >= 0) {
		return _devFd;
	}
	int fd = open(ONEIOS_CELL_VOICE_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0 && (errno == EACCES || errno == EPERM)) {
		fd = open(ONEIOS_CELL_VOICE_DEV, O_RDONLY | O_CLOEXEC);
	}
	if (fd < 0) {
		return -1;
	}
	_devFd = fd;
	return _devFd;
}

- (void)startReaderOnceLocked
{
	if (!cellvoice_is_daemon() || _readerStarted || _stopping || _devFd < 0) {
		return;
	}
	pthread_t thr;
	void *ctx = (__bridge_retained void *)self;
	if (pthread_create(&thr, NULL, voice_reader_entry, ctx) == 0) {
		pthread_detach(thr);
		_readerStarted = YES;
	} else {
		(void)(__bridge_transfer OneiOSCallVoiceBridge *)ctx;
	}
}

- (void)voiceReaderLoop
{
	int closeFd = -1;
	for (;;) {
		pthread_mutex_lock(&_fdLock);
		bool stopping = _stopping;
		int fd = _devFd;
		pthread_mutex_unlock(&_fdLock);
		if (stopping || fd < 0) {
			break;
		}

		/* Blocking read() sleeps in kernel msleep("ocipcrd") with zero CPU (avoiding SYS_poll sandbox deny). */
		struct ob_cell_ipc_frame frame;
		ssize_t n = read(fd, &frame, sizeof(frame));
		if (n < 0) {
			int rerr = errno;
			if (rerr == EINTR) {
				continue;
			}
			if (rerr == EAGAIN || rerr == EWOULDBLOCK) {
				os_log(OS_LOG_DEFAULT,
				       "oneios-cellvoice: read returned EAGAIN/EWOULDBLOCK on blocking fd (errno=%d); stopping reader",
				       rerr);
				break;
			}
			os_log(OS_LOG_DEFAULT, "oneios-cellvoice: read failed errno=%d", rerr);
			closeFd = fd;
			break;
		}
		if (n == 0) {
			closeFd = fd;
			break;
		}
		if (n != (ssize_t)sizeof(frame)) {
			os_log(OS_LOG_DEFAULT, "oneios-cellvoice: short frame read %zd (expected %zu)", n, sizeof(frame));
			continue;
		}

		struct ob_cell_voice_event ev;
		struct ob_cell_voice_ims_status ims;
		if (cellvoice_unpack_event(&frame, &ev)) {
			dispatch_async(_queue, ^{
				[self handleHostEvent:&ev];
			});
		} else if (cellvoice_unpack_ims_status(&frame, &ims)) {
			dispatch_async(_queue, ^{
				[self handleHostImsStatus:&ims];
			});
		}
	}

	pthread_mutex_lock(&_fdLock);
	_readerStarted = NO;
	if (closeFd >= 0 && _devFd == closeFd) {
		close(_devFd);
		_devFd = -1;
	}
	pthread_mutex_unlock(&_fdLock);
}

- (BOOL)sendWireCommand:(const struct ob_cell_voice_cmd *)cmd
{
	if (!cellvoice_is_daemon() || !cmd) {
		return NO;
	}
	struct ob_cell_ipc_frame frame;
	if (!cellvoice_pack_cmd_frame(&frame, cmd)) {
		return NO;
	}

	pthread_mutex_lock(&_fdLock);
	int fd = [self ensureDeviceOpenLocked];
	if (fd < 0) {
		int openErr = errno;
		pthread_mutex_unlock(&_fdLock);
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: cmd op=%u call=%u skipped (device unavailable errno=%d)",
		       (unsigned)cmd->op,
		       cmd->call_id,
		       openErr);
		return NO;
	}
	[self startReaderOnceLocked];
	bool ok = write_ipc_frame(fd, &frame);
	int werr = ok ? 0 : errno;
	if (!ok && (werr == EBADF || werr == ENXIO || werr == EPIPE) && _devFd == fd) {
		close(_devFd);
		_devFd = -1;
	}
	pthread_mutex_unlock(&_fdLock);

	memset(&frame, 0, sizeof(frame));
	if (ok) {
		return YES;
	}
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellvoice: cmd op=%u call=%u failed (errno=%d)",
	       (unsigned)cmd->op,
	       cmd->call_id,
	       werr);
	return NO;
}

- (uint32_t)nextCmdSeq
{
	return _nextSeq++;
}

- (uint8_t)defaultCmdFlags
{
	return g_silent_test_flag ? OB_CELL_VOICE_FLAG_SILENT_TEST : 0u;
}

- (void)start
{
	if (!cellvoice_is_daemon()) {
		static dispatch_once_t logOnce;
		dispatch_once(&logOnce, ^{
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellvoice: client relay mode ready (proc=%d, no duplicate CXProvider or /dev/oneios-cell-voice)",
			       g_proc_kind);
		});
		return;
	}
	dispatch_async(_queue, ^{
		if (self->_started) {
			return;
		}
		self->_started = YES;
		/* Never allocate/invoke CXProvider or CXCallController inside callservicesd (Seatbelt denies
		 * com.apple.callkit.callsourcehost / callcontrollerhost mach-lookup, errno 159). All
		 * daemon-side call actions go directly to /dev/oneios-cell-voice on self.queue and notify
		 * native TelephonyUtilities / CSDCallStateController clients directly. */

		pthread_mutex_lock(&self->_fdLock);
		int fd = [self ensureDeviceOpenLocked];
		if (fd >= 0) {
			[self startReaderOnceLocked];
		}
		pthread_mutex_unlock(&self->_fdLock);

		struct ob_cell_voice_cmd probeCmd;
		cellvoice_cmd_init_op(
		    &probeCmd, [self nextCmdSeq], 0, OB_CELL_VOICE_OP_IMS_PROBE, self.activeSlot, [self defaultCmdFlags], 0);
		(void)[self sendWireCommand:&probeCmd];

		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: daemon voice bridge ready (proc=%d dev_fd=%d silent=%d)",
		       g_proc_kind,
		       fd,
		       g_silent_test_flag ? 1 : 0);
	});
}

- (void)handleHostImsStatus:(const struct ob_cell_voice_ims_status *)ims
{
	if (!ims) {
		return;
	}
	if (ims->slot >= 1u && ims->slot <= 2u) {
		_activeSlot = ims->slot;
	}
	if (ims->reg_state != _imsRegState) {
		_imsRegState = ims->reg_state;
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: ims reg=%u sip=%d flags=0x%x slot=%u",
		       (unsigned)ims->reg_state,
		       ims->reg_sip_code,
		       (unsigned)ims->flags,
		       (unsigned)ims->slot);
	}
}

- (void)recordPendingLastCall:(OneiOSCallRecord *)snap
{
	OneiOSCallRecord *copy = snap ? [snap copyMetadataSnapshot] : nil;
	pthread_mutex_lock(&_callsLock);
	_lastCall = copy;
	pthread_mutex_unlock(&_callsLock);
}

- (OneiOSCallRecord *)syncLastCallSnapshotFromRecord:(OneiOSCallRecord *)rec alreadyDismissed:(BOOL *)alreadyDismissedOut
{
	OneiOSCallRecord *snap = nil;
	BOOL dismissed = NO;
	pthread_mutex_lock(&_callsLock);
	if (rec) {
		dismissed = rec.disconnectedBroadcasted;
		if (_lastCall && rec.uuid && [_lastCall.uuid isEqual:rec.uuid]) {
			if (_lastCall.disconnectedBroadcasted) {
				dismissed = YES;
				rec.disconnectedBroadcasted = YES;
			}
			if (rec.uniqueProxyIdentifier.length == 0 && _lastCall.uniqueProxyIdentifier.length > 0) {
				rec.uniqueProxyIdentifier = _lastCall.uniqueProxyIdentifier;
			}
		}
		snap = [rec copyMetadataSnapshot];
		if (!_lastCall || (rec.uuid && [_lastCall.uuid isEqual:rec.uuid]) || !dismissed) {
			_lastCall = [snap copyMetadataSnapshot];
		}
	}
	pthread_mutex_unlock(&_callsLock);
	if (alreadyDismissedOut) {
		*alreadyDismissedOut = dismissed;
	}
	return snap;
}

- (OneiOSCallRecord *)markRecordEndedInLastCall:(OneiOSCallRecord *)rec alreadyDismissed:(BOOL *)alreadyDismissedOut
{
	OneiOSCallRecord *snap = nil;
	BOOL dismissed = NO;
	pthread_mutex_lock(&_callsLock);
	if (rec) {
		dismissed = rec.disconnectedBroadcasted;
		if (_lastCall && rec.uuid && [_lastCall.uuid isEqual:rec.uuid]) {
			if (_lastCall.disconnectedBroadcasted) {
				dismissed = YES;
			}
			if (rec.uniqueProxyIdentifier.length == 0 && _lastCall.uniqueProxyIdentifier.length > 0) {
				rec.uniqueProxyIdentifier = _lastCall.uniqueProxyIdentifier;
			}
		}
		rec.disconnectedBroadcasted = YES;
		snap = [rec copyMetadataSnapshot];
		_lastCall = [snap copyMetadataSnapshot];
	}
	pthread_mutex_unlock(&_callsLock);
	if (alreadyDismissedOut) {
		*alreadyDismissedOut = dismissed;
	}
	return snap;
}

- (OneiOSCallRecord *)snapshotLastCallForRemoteEnd:(BOOL *)alreadyDismissedOut
{
	OneiOSCallRecord *snap = nil;
	BOOL dismissed = NO;
	pthread_mutex_lock(&_callsLock);
	if (_lastCall) {
		dismissed = _lastCall.disconnectedBroadcasted;
		_lastCall.disconnectedBroadcasted = YES;
		snap = [_lastCall copyMetadataSnapshot];
	}
	pthread_mutex_unlock(&_callsLock);
	if (alreadyDismissedOut) {
		*alreadyDismissedOut = dismissed;
	}
	return snap;
}

- (OneiOSCallRecord *)snapshotForDisconnectWithFallbackUPI:(id)fallbackUpi alreadyDismissed:(BOOL *)alreadyDismissedOut
{
	NSString *cleanFallback = nil;
	if ([fallbackUpi isKindOfClass:[NSString class]] && ((NSString *)fallbackUpi).length > 0) {
		cleanFallback = [(NSString *)fallbackUpi copy];
	}
	OneiOSCallRecord *snap = nil;
	BOOL dismissed = NO;
	pthread_mutex_lock(&_callsLock);
	if (_lastCall) {
		BOOL sameOrWildcard = (!cleanFallback || _lastCall.uniqueProxyIdentifier.length == 0 ||
		                       [_lastCall.uniqueProxyIdentifier isEqualToString:cleanFallback]);
		if (sameOrWildcard) {
			BOOL filledNewUpi = (_lastCall.uniqueProxyIdentifier.length == 0 && cleanFallback.length > 0);
			if (filledNewUpi) {
				_lastCall.uniqueProxyIdentifier = cleanFallback;
			}
			dismissed = (_lastCall.disconnectedBroadcasted && !filledNewUpi);
			_lastCall.disconnectedBroadcasted = YES;
			snap = [_lastCall copyMetadataSnapshot];
		} else {
			snap = [[OneiOSCallRecord alloc] init];
			snap.outgoing = YES;
			snap.uniqueProxyIdentifier = cleanFallback;
			snap.disconnectedBroadcasted = YES;
			_lastCall = [snap copyMetadataSnapshot];
			dismissed = NO;
		}
	} else if (cleanFallback) {
		snap = [[OneiOSCallRecord alloc] init];
		snap.outgoing = YES;
		snap.uniqueProxyIdentifier = cleanFallback;
		snap.disconnectedBroadcasted = YES;
		_lastCall = [snap copyMetadataSnapshot];
		dismissed = NO;
	}
	pthread_mutex_unlock(&_callsLock);
	if (alreadyDismissedOut) {
		*alreadyDismissedOut = dismissed;
	}
	return snap;
}

- (void)handleHostEvent:(const struct ob_cell_voice_event *)ev
{
	char redacted[48];
	cellvoice_redact_addr((const char *)ev->addr, redacted, sizeof(redacted));
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellvoice: event call=%u state=%u dir=%u transport=%u sip=%d addr=%{public}s",
	       ev->call_id,
	       (unsigned)ev->state,
	       (unsigned)ev->direction,
	       (unsigned)ev->transport,
	       ev->sip_code,
	       redacted);

	NSNumber *key = @(ev->call_id);
	pthread_mutex_lock(&_callsLock);
	OneiOSCallRecord *rec = _callsById[key];
	pthread_mutex_unlock(&_callsLock);

	if (ev->state == OB_CELL_CALL_INCOMING && !rec) {
		rec = [[OneiOSCallRecord alloc] init];
		rec.callId = ev->call_id;
		rec.uuid = [NSUUID UUID];
		rec.lastState = OB_CELL_CALL_INCOMING;
		rec.outgoing = NO;
		rec.hasProviderCall = (_provider != nil);
		rec.uniqueProxyIdentifier = rec.uuid.UUIDString;
		pthread_mutex_lock(&_callsLock);
		_callsById[key] = rec;
		pthread_mutex_unlock(&_callsLock);
		_callsByUUID[rec.uuid] = rec;
		[self recordPendingLastCall:rec];

		if (_provider) {
			NSString *handleStr =
			    ev->addr[0] ? [NSString stringWithUTF8String:(const char *)ev->addr] : @"Unknown";
			if (!handleStr || handleStr.length == 0) {
				handleStr = @"Unknown";
			}
			CXCallUpdate *update = [[CXCallUpdate alloc] init];
			update.remoteHandle = [[CXHandle alloc] initWithType:CXHandleTypePhoneNumber value:handleStr];
			update.supportsHolding = YES;
			update.supportsDTMF = YES;
			update.hasVideo = NO;
			[_provider reportNewIncomingCallWithUUID:rec.uuid
			                                  update:update
			                              completion:^(NSError * _Nullable error) {
				                              if (error) {
					                              os_log(OS_LOG_DEFAULT,
					                                     "oneios-cellvoice: reportNewIncomingCall error=%{public}s",
					                                     error.localizedDescription.UTF8String);
				                              }
			                              }];
		}
		return;
	}

	if (!rec) {
		if (ev->state == OB_CELL_CALL_ENDED || ev->state == OB_CELL_CALL_FAILED) {
			pthread_mutex_lock(&_callsLock);
			BOOL callsEmpty = (_callsById.count == 0);
			pthread_mutex_unlock(&_callsLock);
			if (callsEmpty) {
				atomic_store(&g_audio_route_user_selected, false);
				atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
				BOOL alreadyDismissed = NO;
				OneiOSCallRecord *snap = [self snapshotLastCallForRemoteEnd:&alreadyDismissed];
				int discReason = cellvoice_tu_disconnected_reason(ev->state, ev->sip_code);
				[self dismissNativeCallsOnRemoteEndWithSnapshot:snap
				                               alreadyDismissed:alreadyDismissed
				                             disconnectedReason:discReason];
			}
		}
		return;
	}
	rec.lastState = ev->state;

	if (ev->state == OB_CELL_CALL_ALERTING || ev->state == OB_CELL_CALL_ACTIVE) {
		if (cellvoice_should_send_audio_route(g_silent_test_flag) && !rec.audioRouted) {
			rec.audioRouted = YES;
			uint8_t route = atomic_load(&g_audio_route_user_selected)
			    ? atomic_load(&g_audio_route)
			    : OB_CELL_AUDIO_ROUTE_EARPIECE;
			atomic_store(&g_audio_route, route);
			struct ob_cell_voice_cmd routeCmd;
			cellvoice_cmd_init_op(
			    &routeCmd, [self nextCmdSeq], rec.callId, OB_CELL_VOICE_OP_AUDIO_ROUTE, _activeSlot, 0u, route);
			(void)[self sendWireCommand:&routeCmd];
			csd_broadcast_local_routes_update(nil, route);
		}
		if (ev->state == OB_CELL_CALL_ALERTING && !rec.reportedConnecting) {
			NSDate *now = [NSDate date];
			rec.reportedConnecting = YES;
			if (!rec.dateStartedConnecting) {
				rec.dateStartedConnecting = now;
			}
			if (rec.outgoing && _provider && rec.hasProviderCall) {
				[_provider reportOutgoingCallWithUUID:rec.uuid
				              startedConnectingAtDate:rec.dateStartedConnecting];
			}
			BOOL alreadyDismissed = NO;
			OneiOSCallRecord *snap = [self syncLastCallSnapshotFromRecord:rec alreadyDismissed:&alreadyDismissed];
			if (!alreadyDismissed) {
				csd_broadcast_local_routes_update(nil, [self currentAudioRoute]);
				id sendingCall = csd_build_tu_proxy_call(
				    snap, nil, ONEIOS_TU_CALL_STATUS_SENDING, ONEIOS_TU_DISCONNECTED_REASON_NONE, nil);
				if (sendingCall) {
					csd_broadcast_calls_update(nil, @[ sendingCall ], nil);
				}
			}
		} else if (ev->state == OB_CELL_CALL_ACTIVE && !rec.reportedConnected) {
			NSDate *now = [NSDate date];
			if (!rec.dateStartedConnecting) {
				rec.dateStartedConnecting = now;
			}
			if (!rec.reportedConnecting) {
				rec.reportedConnecting = YES;
				if (rec.outgoing && _provider && rec.hasProviderCall) {
					[_provider reportOutgoingCallWithUUID:rec.uuid
					              startedConnectingAtDate:rec.dateStartedConnecting];
				}
			}
			rec.reportedConnected = YES;
			rec.dateConnected = now;
			if (rec.outgoing && _provider && rec.hasProviderCall) {
				[_provider reportOutgoingCallWithUUID:rec.uuid connectedAtDate:rec.dateConnected];
			}
			BOOL alreadyDismissed = NO;
			OneiOSCallRecord *snap = [self syncLastCallSnapshotFromRecord:rec alreadyDismissed:&alreadyDismissed];
			if (!alreadyDismissed) {
				csd_broadcast_local_routes_update(nil, [self currentAudioRoute]);
				id activeCall = csd_build_tu_proxy_call(
				    snap, nil, ONEIOS_TU_CALL_STATUS_ACTIVE, ONEIOS_TU_DISCONNECTED_REASON_NONE, nil);
				if (activeCall) {
					csd_broadcast_calls_update(nil, @[ activeCall ], nil);
				}
			}
		}
	} else if (ev->state == OB_CELL_CALL_ENDED || ev->state == OB_CELL_CALL_FAILED) {
		if (_provider && rec.hasProviderCall) {
			CXCallEndedReason reason = (CXCallEndedReason)cellvoice_cx_ended_reason(ev->state, ev->sip_code);
			[_provider reportCallWithUUID:rec.uuid endedAtDate:[NSDate date] reason:reason];
		}
		BOOL alreadyDismissed = NO;
		OneiOSCallRecord *snap = [self markRecordEndedInLastCall:rec alreadyDismissed:&alreadyDismissed];
		pthread_mutex_lock(&_callsLock);
		[_callsById removeObjectForKey:key];
		BOOL callsEmpty = (_callsById.count == 0);
		pthread_mutex_unlock(&_callsLock);
		[_callsByUUID removeObjectForKey:rec.uuid];
		if (callsEmpty) {
			atomic_store(&g_audio_route_user_selected, false);
			atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
			int discReason = cellvoice_tu_disconnected_reason(ev->state, ev->sip_code);
			[self dismissNativeCallsOnRemoteEndWithSnapshot:snap
			                               alreadyDismissed:alreadyDismissed
			                             disconnectedReason:discReason];
		}
	}
}

- (void)dismissNativeCallsOnRemoteEndWithSnapshot:(OneiOSCallRecord *)snap
                                 alreadyDismissed:(BOOL)alreadyDismissed
                               disconnectedReason:(int)disconnectedReason
{
	csd_dismiss_native_calls_on_remote_end(snap, alreadyDismissed, disconnectedReason);
}

- (BOOL)sendDialForRecordLocked:(OneiOSCallRecord *)rec number:(NSString *)cleanStr
{
	if (!rec || rec.dialSent || !cleanStr || cleanStr.length == 0) {
		return rec ? rec.dialSent : NO;
	}
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_dial(
	    &cmd, [self nextCmdSeq], rec.callId, self.activeSlot, g_silent_test_flag, cleanStr.UTF8String);
	BOOL sent = [self sendWireCommand:&cmd];
	memset(&cmd, 0, sizeof(cmd));
	if (!sent) {
		return NO;
	}
	rec.dialSent = YES;
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellvoice: dial sent call=%u slot=%u silent=%d provider=%d",
	       rec.callId,
	       (unsigned)self.activeSlot,
	       g_silent_test_flag ? 1 : 0,
	       rec.hasProviderCall ? 1 : 0);
	if (cellvoice_should_send_audio_route(g_silent_test_flag) && !rec.audioRouted) {
		rec.audioRouted = YES;
		uint8_t route = atomic_load(&g_audio_route_user_selected)
		    ? atomic_load(&g_audio_route)
		    : OB_CELL_AUDIO_ROUTE_EARPIECE;
		atomic_store(&g_audio_route, route);
		struct ob_cell_voice_cmd routeCmd;
		cellvoice_cmd_init_op(
		    &routeCmd, [self nextCmdSeq], rec.callId, OB_CELL_VOICE_OP_AUDIO_ROUTE, self.activeSlot, 0u, route);
		(void)[self sendWireCommand:&routeCmd];
		csd_broadcast_local_routes_update(nil, route);
	}
	return YES;
}

- (BOOL)requestDialNumber:(NSString *)number
{
	return [self requestDialNumber:number dialRequest:nil displayContext:nil];
}

- (BOOL)requestDialNumber:(NSString *)number dialRequest:(id)dialRequest displayContext:(id)displayContext
{
	if (!cellvoice_is_daemon()) {
		return NO;
	}
	char clean[OB_CELL_VOICE_ADDR_MAX];
	size_t n = cellvoice_extract_dial_addr(number ? number.UTF8String : "", clean, sizeof(clean));
	if (n == 0) {
		return NO;
	}
	NSString *cleanStr = [NSString stringWithUTF8String:clean];
	memset(clean, 0, sizeof(clean));
	if (!cleanStr) {
		return NO;
	}

	id rawUpi = csd_read_obj_prop(dialRequest, "uniqueProxyIdentifier");
	NSString *upi = ([rawUpi isKindOfClass:[NSString class]] && ((NSString *)rawUpi).length > 0)
	    ? [(NSString *)rawUpi copy]
	    : nil;
	id tuHandle = csd_read_obj_prop(dialRequest, "handle");
	id tuProvider = csd_read_obj_prop(dialRequest, "provider");
	id tuDisplayContext = displayContext ?: csd_read_obj_prop(dialRequest, "displayContext");

	NSUUID *callUUID = [NSUUID UUID];
	OneiOSCallRecord *pending = [[OneiOSCallRecord alloc] init];
	pending.uuid = callUUID;
	pending.lastState = OB_CELL_CALL_DIALING;
	pending.outgoing = YES;
	pending.uniqueProxyIdentifier = upi;
	pending.tuHandle = tuHandle;
	pending.tuProvider = tuProvider;
	pending.tuDisplayContext = tuDisplayContext;
	pending.disconnectedBroadcasted = NO;
	[self recordPendingLastCall:pending];

	[self start];
	dispatch_async(_queue, ^{
		uint32_t callId = self.nextLocalCallId++;
		OneiOSCallRecord *rec = [[OneiOSCallRecord alloc] init];
		rec.callId = callId;
		rec.uuid = callUUID;
		rec.lastState = OB_CELL_CALL_DIALING;
		rec.outgoing = YES;
		rec.hasProviderCall = (self.provider != nil);
		rec.dialSent = NO;
		rec.audioRouted = NO;
		rec.uniqueProxyIdentifier = upi;
		rec.tuHandle = tuHandle;
		rec.tuProvider = tuProvider;
		rec.tuDisplayContext = tuDisplayContext;
		BOOL alreadyDismissed = NO;
		(void)[self syncLastCallSnapshotFromRecord:rec alreadyDismissed:&alreadyDismissed];
		if (alreadyDismissed) {
			return;
		}
		pthread_mutex_lock(&self->_callsLock);
		self.callsById[@(callId)] = rec;
		pthread_mutex_unlock(&self->_callsLock);
		self.callsByUUID[rec.uuid] = rec;

		if (![self sendDialForRecordLocked:rec number:cleanStr]) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellvoice: dial cmd failed call=%u (clearing state)",
			       callId);
			BOOL dialFailDismissed = NO;
			OneiOSCallRecord *failSnap =
			    [self markRecordEndedInLastCall:rec alreadyDismissed:&dialFailDismissed];
			pthread_mutex_lock(&self->_callsLock);
			[self.callsById removeObjectForKey:@(callId)];
			BOOL callsEmpty = (self.callsById.count == 0);
			pthread_mutex_unlock(&self->_callsLock);
			if (callsEmpty) {
				atomic_store(&g_audio_route_user_selected, false);
				atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
			}
			[self.callsByUUID removeObjectForKey:rec.uuid];
			if (!dialFailDismissed) {
				id discCall = csd_build_tu_proxy_call(failSnap,
				                                      nil,
				                                      ONEIOS_TU_CALL_STATUS_DISCONNECTED,
				                                      ONEIOS_TU_DISCONNECTED_REASON_CALL_FAILED,
				                                      [NSDate date]);
				if (discCall) {
					csd_broadcast_calls_update(nil, @[], discCall);
				}
			}
			return;
		}

		if (self.provider) {
			CXHandle *handle = [[CXHandle alloc] initWithType:CXHandleTypePhoneNumber value:cleanStr];
			CXStartCallAction *startAction = [[CXStartCallAction alloc] initWithCallUUID:rec.uuid handle:handle];
			CXTransaction *tx = [[CXTransaction alloc] initWithAction:startAction];
			SEL reqTxSel = NSSelectorFromString(@"requestTransaction:completion:");
			if (tx && [self.provider respondsToSelector:reqTxSel]) {
				__weak typeof(self) weakSelf = self;
				NSUUID *actionCallUUID = rec.uuid;
				((void (*)(id, SEL, id, id))objc_msgSend)(
				    self.provider,
				    reqTxSel,
				    tx,
				    ^(NSError * _Nullable err) {
					    if (!err) {
						    return;
					    }
					    os_log(OS_LOG_DEFAULT,
					           "oneios-cellvoice: CXProvider requestTransaction(start) call=%u err=%{public}s",
					           callId,
					           err.localizedDescription.UTF8String);
					    __strong typeof(weakSelf) strongSelf = weakSelf;
					    if (!strongSelf) {
						    return;
					    }
					    dispatch_async(strongSelf.queue, ^{
						    SEL repOutSel = NSSelectorFromString(@"reportNewOutgoingCallWithUUID:update:");
						    if (strongSelf.provider && [strongSelf.provider respondsToSelector:repOutSel]) {
							    CXCallUpdate *upd = [[CXCallUpdate alloc] init];
							    upd.remoteHandle = handle;
							    upd.supportsHolding = YES;
							    upd.supportsDTMF = YES;
							    upd.hasVideo = NO;
							    ((void (*)(id, SEL, id, id))objc_msgSend)(
							        strongSelf.provider, repOutSel, actionCallUUID, upd);
						    }
					    });
				    });
			} else {
				SEL repOutSel = NSSelectorFromString(@"reportNewOutgoingCallWithUUID:update:");
				if ([self.provider respondsToSelector:repOutSel]) {
					CXCallUpdate *upd = [[CXCallUpdate alloc] init];
					upd.remoteHandle = handle;
					upd.supportsHolding = YES;
					upd.supportsDTMF = YES;
					upd.hasVideo = NO;
					((void (*)(id, SEL, id, id))objc_msgSend)(self.provider, repOutSel, rec.uuid, upd);
				}
			}
		}
	});
	return YES;
}

- (uint8_t)currentAudioRoute
{
	return atomic_load(&g_audio_route);
}

- (uint32_t)markActiveCallsAudioRoutedLocked
{
	uint32_t callId = 0;
	for (OneiOSCallRecord *rec in [self.callsById allValues]) {
		if (cellvoice_call_state_is_live(rec.lastState)) {
			rec.audioRouted = YES;
			if (callId == 0) {
				callId = rec.callId;
			}
		}
	}
	return callId;
}

- (void)selectAudioRoute:(uint8_t)route
{
	atomic_store(&g_audio_route, route);
	atomic_store(&g_audio_route_user_selected, true);
	pthread_mutex_lock(&_callsLock);
	(void)[self markActiveCallsAudioRoutedLocked];
	pthread_mutex_unlock(&_callsLock);
	if (cellvoice_is_daemon()) {
		csd_broadcast_local_routes_update(nil, route);
	}
	[self requestAudioRoute:route];
}

- (void)requestAudioRoute:(uint8_t)route
{
	atomic_store(&g_audio_route, route);
	atomic_store(&g_audio_route_user_selected, true);
	pthread_mutex_lock(&_callsLock);
	(void)[self markActiveCallsAudioRoutedLocked];
	pthread_mutex_unlock(&_callsLock);
	if (!cellvoice_is_daemon() || !cellvoice_should_send_audio_route(g_silent_test_flag)) {
		return;
	}
	dispatch_async(_queue, ^{
		pthread_mutex_lock(&self->_callsLock);
		uint32_t callId = [self markActiveCallsAudioRoutedLocked];
		pthread_mutex_unlock(&self->_callsLock);
		struct ob_cell_voice_cmd cmd;
		cellvoice_cmd_init_op(
		    &cmd, [self nextCmdSeq], callId, OB_CELL_VOICE_OP_AUDIO_ROUTE, self.activeSlot, 0u, route);
		(void)[self sendWireCommand:&cmd];
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: audio route=%u call=%u", (unsigned)route, callId);
	});
}

- (BOOL)requestHangupAll
{
	if (!cellvoice_is_daemon()) {
		return NO;
	}
	dispatch_async(_queue, ^{
		pthread_mutex_lock(&self->_callsLock);
		NSArray<OneiOSCallRecord *> *recs = [self.callsById allValues];
		[self.callsById removeAllObjects];
		pthread_mutex_unlock(&self->_callsLock);
		[self.callsByUUID removeAllObjects];
		atomic_store(&g_audio_route_user_selected, false);
		atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
		if (recs.count == 0) {
			pthread_mutex_lock(&self->_fdLock);
			bool hasFd = (self->_devFd >= 0);
			pthread_mutex_unlock(&self->_fdLock);
			if (hasFd) {
				struct ob_cell_voice_cmd cmd;
				cellvoice_cmd_init_op(
				    &cmd, [self nextCmdSeq], 0, OB_CELL_VOICE_OP_HANGUP, self.activeSlot, [self defaultCmdFlags], 0);
				(void)[self sendWireCommand:&cmd];
			}
			return;
		}
		for (OneiOSCallRecord *rec in recs) {
			struct ob_cell_voice_cmd cmd;
			cellvoice_cmd_init_op(
			    &cmd, [self nextCmdSeq], rec.callId, OB_CELL_VOICE_OP_HANGUP, self.activeSlot, [self defaultCmdFlags], 0);
			(void)[self sendWireCommand:&cmd];
			if (self.provider && rec.hasProviderCall && rec.uuid) {
				[self.provider reportCallWithUUID:rec.uuid
				                      endedAtDate:[NSDate date]
				                           reason:CXCallEndedReasonRemoteEnded];
			}
		}
	});
	return YES;
}

- (BOOL)requestHold:(BOOL)hold
{
	if (!cellvoice_is_daemon()) {
		return NO;
	}
	dispatch_async(_queue, ^{
		uint8_t op = hold ? OB_CELL_VOICE_OP_HOLD : OB_CELL_VOICE_OP_RESUME;
		pthread_mutex_lock(&self->_callsLock);
		NSArray<OneiOSCallRecord *> *recs = [self.callsById allValues];
		pthread_mutex_unlock(&self->_callsLock);
		for (OneiOSCallRecord *rec in recs) {
			struct ob_cell_voice_cmd cmd;
			cellvoice_cmd_init_op(
			    &cmd, [self nextCmdSeq], rec.callId, op, self.activeSlot, [self defaultCmdFlags], 0);
			(void)[self sendWireCommand:&cmd];
		}
	});
	return YES;
}

- (BOOL)requestMute:(BOOL)muted
{
	if (!cellvoice_is_daemon()) {
		return NO;
	}
	dispatch_async(_queue, ^{
		uint8_t flags = [self defaultCmdFlags] | (muted ? OB_CELL_VOICE_FLAG_MUTED : 0u);
		pthread_mutex_lock(&self->_callsLock);
		NSArray<OneiOSCallRecord *> *recs = [self.callsById allValues];
		pthread_mutex_unlock(&self->_callsLock);
		for (OneiOSCallRecord *rec in recs) {
			struct ob_cell_voice_cmd cmd;
			cellvoice_cmd_init_op(
			    &cmd, [self nextCmdSeq], rec.callId, OB_CELL_VOICE_OP_MUTE, self.activeSlot, flags, muted ? 1u : 0u);
			(void)[self sendWireCommand:&cmd];
		}
	});
	return YES;
}

- (BOOL)requestDtmfDigit:(char)digit
{
	if (!cellvoice_is_daemon()) {
		return NO;
	}
	dispatch_async(_queue, ^{
		pthread_mutex_lock(&self->_callsLock);
		NSArray<OneiOSCallRecord *> *recs = [self.callsById allValues];
		pthread_mutex_unlock(&self->_callsLock);
		for (OneiOSCallRecord *rec in recs) {
			struct ob_cell_voice_cmd cmd;
			cellvoice_cmd_init_op(
			    &cmd, [self nextCmdSeq], rec.callId, OB_CELL_VOICE_OP_DTMF, self.activeSlot, [self defaultCmdFlags], (uint8_t)digit);
			(void)[self sendWireCommand:&cmd];
		}
	});
	return YES;
}

#pragma mark - CXProviderDelegate

- (void)providerDidReset:(CXProvider *)provider
{
	(void)provider;
	pthread_mutex_lock(&_callsLock);
	NSArray<NSNumber *> *cids = [_callsById allKeys];
	[_callsById removeAllObjects];
	pthread_mutex_unlock(&_callsLock);
	[_callsByUUID removeAllObjects];
	atomic_store(&g_audio_route_user_selected, false);
	atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
	for (NSNumber *cid in cids) {
		struct ob_cell_voice_cmd cmd;
		cellvoice_cmd_init_op(
		    &cmd, [self nextCmdSeq], cid.unsignedIntValue, OB_CELL_VOICE_OP_HANGUP, _activeSlot, [self defaultCmdFlags], 0);
		(void)[self sendWireCommand:&cmd];
	}
}

- (void)providerDidBegin:(CXProvider *)provider
{
	(void)provider;
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: CXProvider did begin");
}

- (void)provider:(CXProvider *)provider performStartCallAction:(CXStartCallAction *)action
{
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	if (!rec) {
		uint32_t callId = _nextLocalCallId++;
		rec = [[OneiOSCallRecord alloc] init];
		rec.callId = callId;
		rec.uuid = action.callUUID;
		rec.lastState = OB_CELL_CALL_DIALING;
		rec.outgoing = YES;
		rec.hasProviderCall = YES;
		rec.dialSent = NO;
		pthread_mutex_lock(&_callsLock);
		_callsById[@(callId)] = rec;
		pthread_mutex_unlock(&_callsLock);
		_callsByUUID[action.callUUID] = rec;
	} else {
		rec.hasProviderCall = YES;
	}
	(void)[self sendDialForRecordLocked:rec number:action.handle.value];

	CXCallUpdate *update = [[CXCallUpdate alloc] init];
	update.remoteHandle = action.handle;
	update.supportsHolding = YES;
	update.supportsDTMF = YES;
	update.hasVideo = NO;
	[provider reportCallWithUUID:action.callUUID updated:update];

	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performStartCallAction call=%u silent=%d", rec.callId, g_silent_test_flag ? 1 : 0);
	[action fulfillWithDateStarted:[NSDate date]];
}

- (void)provider:(CXProvider *)provider performAnswerCallAction:(CXAnswerCallAction *)action
{
	(void)provider;
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	uint32_t callId = rec ? rec.callId : 0;
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_op(&cmd, [self nextCmdSeq], callId, OB_CELL_VOICE_OP_ACCEPT, _activeSlot, [self defaultCmdFlags], 0);
	(void)[self sendWireCommand:&cmd];
	if (rec) {
		rec.lastState = OB_CELL_CALL_ACTIVE;
	}
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performAnswerCallAction call=%u", callId);
	[action fulfillWithDateConnected:[NSDate date]];
}

- (void)provider:(CXProvider *)provider performEndCallAction:(CXEndCallAction *)action
{
	(void)provider;
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	uint32_t callId = rec ? rec.callId : 0;
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_op(&cmd, [self nextCmdSeq], callId, OB_CELL_VOICE_OP_HANGUP, _activeSlot, [self defaultCmdFlags], 0);
	(void)[self sendWireCommand:&cmd];
	if (rec) {
		pthread_mutex_lock(&_callsLock);
		[_callsById removeObjectForKey:@(rec.callId)];
		BOOL callsEmpty = (_callsById.count == 0);
		pthread_mutex_unlock(&_callsLock);
		[_callsByUUID removeObjectForKey:action.callUUID];
		if (callsEmpty) {
			atomic_store(&g_audio_route_user_selected, false);
			atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE);
		}
	}
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performEndCallAction call=%u", callId);
	[action fulfillWithDateEnded:[NSDate date]];
}

- (void)provider:(CXProvider *)provider performSetHeldCallAction:(CXSetHeldCallAction *)action
{
	(void)provider;
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	uint32_t callId = rec ? rec.callId : 0;
	uint8_t op = action.isOnHold ? OB_CELL_VOICE_OP_HOLD : OB_CELL_VOICE_OP_RESUME;
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_op(&cmd, [self nextCmdSeq], callId, op, _activeSlot, [self defaultCmdFlags], 0);
	(void)[self sendWireCommand:&cmd];
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performSetHeldCallAction call=%u hold=%d", callId, action.isOnHold ? 1 : 0);
	[action fulfill];
}

- (void)provider:(CXProvider *)provider performSetMutedCallAction:(CXSetMutedCallAction *)action
{
	(void)provider;
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	uint32_t callId = rec ? rec.callId : 0;
	uint8_t flags = [self defaultCmdFlags] | (action.isMuted ? OB_CELL_VOICE_FLAG_MUTED : 0u);
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_op(
	    &cmd, [self nextCmdSeq], callId, OB_CELL_VOICE_OP_MUTE, _activeSlot, flags, action.isMuted ? 1u : 0u);
	(void)[self sendWireCommand:&cmd];
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performSetMutedCallAction call=%u muted=%d", callId, action.isMuted ? 1 : 0);
	[action fulfill];
}

- (void)provider:(CXProvider *)provider performPlayDTMFCallAction:(CXPlayDTMFCallAction *)action
{
	(void)provider;
	OneiOSCallRecord *rec = _callsByUUID[action.callUUID];
	uint32_t callId = rec ? rec.callId : 0;
	NSString *digits = action.digits;
	for (NSUInteger i = 0; i < digits.length; i++) {
		unichar ch = [digits characterAtIndex:i];
		if (ch <= 0x7f) {
			struct ob_cell_voice_cmd cmd;
			cellvoice_cmd_init_op(
			    &cmd, [self nextCmdSeq], callId, OB_CELL_VOICE_OP_DTMF, _activeSlot, [self defaultCmdFlags], (uint8_t)ch);
			(void)[self sendWireCommand:&cmd];
		}
	}
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performPlayDTMFCallAction call=%u len=%lu", callId, (unsigned long)digits.length);
	[action fulfill];
}

- (void)provider:(CXProvider *)provider didActivateAudioSession:(AVAudioSession *)audioSession
{
	(void)provider;
	(void)audioSession;
	if (!g_silent_test_flag) {
		struct ob_cell_voice_cmd cmd;
		cellvoice_cmd_init_op(&cmd, [self nextCmdSeq], 0, OB_CELL_VOICE_OP_AUDIO_ROUTE, _activeSlot, 0u, 0u);
		(void)[self sendWireCommand:&cmd];
	}
}

- (void)provider:(CXProvider *)provider didDeactivateAudioSession:(AVAudioSession *)audioSession
{
	(void)provider;
	(void)audioSession;
}

@end

static void *
voice_reader_entry(void *ctx)
{
	OneiOSCallVoiceBridge *bridge = (__bridge_transfer OneiOSCallVoiceBridge *)ctx;
	@autoreleasepool {
		[bridge voiceReaderLoop];
	}
	return NULL;
}

/* ---- Defensive TelephonyUtilities / UIApplication Runtime Hooks -------------------------------------------------- */

typedef id (*DialReqWithCompIMP)(id, SEL, id, id);
typedef void (*DialReqVoidReplyIMP)(id, SEL, id, id);
typedef void (*DisconnectCallIMP)(id, SEL, id);
typedef void (*VoidNoArgIMP)(id, SEL);
typedef void (*VoidObjIMP)(id, SEL, id);
typedef void (*VoidObjReasonIMP)(id, SEL, id, NSInteger);
typedef void (*OpenURLIMP)(id, SEL, id, id, id);
typedef void (*FBSOpenAppIMP)(id, SEL, id, id, id);
typedef void (*FBSOpenAppPortIMP)(id, SEL, id, id, uint32_t, id);
typedef void (*FBSOpenAppHandleIMP)(id, SEL, id, id, id, id);
typedef BOOL (*FBSCanOpenAppIMP)(id, SEL, id, NSInteger *);

static __weak id g_csd_controller = nil;

static DialReqWithCompIMP orig_tu_dial_comp = NULL;
static DialReqWithCompIMP orig_tu_dial_reply = NULL;
static DisconnectCallIMP orig_tu_disconnect = NULL;
static VoidObjReasonIMP orig_tu_disconnect_reason = NULL;
static VoidNoArgIMP orig_tu_disconnect_cur_held = NULL;
static VoidNoArgIMP orig_tu_disconnect_all = NULL;
static VoidObjIMP orig_tu_hold = NULL;
static VoidObjIMP orig_tu_unhold = NULL;
static OpenURLIMP orig_uiapp_open_url = NULL;
static FBSOpenAppIMP orig_fbs_open_app = NULL;
static FBSOpenAppPortIMP orig_fbs_open_app_port = NULL;
static FBSOpenAppHandleIMP orig_fbs_open_app_handle = NULL;
static FBSCanOpenAppIMP orig_fbs_can_open_app = NULL;
static DialReqVoidReplyIMP orig_csd_dial_reply = NULL;
static DialReqVoidReplyIMP orig_csd_dial_display = NULL;
static _Thread_local BOOL g_in_csd_disconnect = NO;
static VoidObjIMP orig_csd_disconnect = NULL;
static VoidObjReasonIMP orig_csd_disconnect_reason = NULL;
static VoidNoArgIMP orig_csd_disconnect_cur = NULL;
static VoidNoArgIMP orig_csd_disconnect_cur_held = NULL;
static VoidNoArgIMP orig_csd_disconnect_all = NULL;
static VoidObjIMP orig_csd_hold = NULL;
static VoidObjIMP orig_csd_unhold = NULL;

typedef BOOL (*BoolNoArgIMP)(id, SEL);
typedef id (*ObjNoArgIMP)(id, SEL);
typedef BOOL (*BoolObjOutErrIMP)(id, SEL, id, id *);
typedef void (*PickRouteWaitProvIMP)(id, SEL, id, BOOL, NSInteger);

static VoidObjIMP orig_tu_pick_route = NULL;
static VoidObjReasonIMP orig_tu_pick_route_prov = NULL;
static VoidObjIMP orig_tu_pick_route_uid = NULL;
static VoidObjReasonIMP orig_tu_pick_route_uid_prov = NULL;
static ObjNoArgIMP orig_tu_routes_dict = NULL;
static ObjNoArgIMP orig_tu_routes_arr = NULL;
static ObjNoArgIMP orig_tu_picked_route = NULL;
static ObjNoArgIMP orig_tu_receiver_route = NULL;
static ObjNoArgIMP orig_tu_speaker_route = NULL;
static ObjNoArgIMP orig_tu_fetch_routes_sync = NULL;
static VoidObjIMP orig_csd_local_routes = NULL;
static PickRouteWaitProvIMP orig_csd_pick_local_route_uid_wait = NULL;
static VoidObjIMP orig_csd_pick_route = NULL;
static BoolObjOutErrIMP orig_csd_pick_route_err = NULL;
static PickRouteWaitProvIMP orig_csd_pick_route_uid_wait = NULL;
static ObjNoArgIMP orig_csd_routes_dict = NULL;
static ObjNoArgIMP orig_csd_routes_arr = NULL;
static ObjNoArgIMP orig_csd_picked_route = NULL;
static VoidObjIMP orig_csdmgr_pick_route = NULL;
static BoolObjOutErrIMP orig_csdmgr_pick_route_err = NULL;
static ObjNoArgIMP orig_csdmgr_routes_dict = NULL;
static ObjNoArgIMP orig_csdmgr_routes_arr = NULL;
static ObjNoArgIMP orig_csdmgr_audio_routes = NULL;
static BoolNoArgIMP orig_csdmgr_recv_avail = NULL;
static BoolNoArgIMP orig_csdmgr_spk_avail = NULL;

static BOOL
route_obj_is_synthetic(id route)
{
	if (!route) {
		return NO;
	}
	id uid = csd_read_obj_prop(route, "uniqueIdentifier");
	if ([uid isKindOfClass:[NSString class]]) {
		return cellvoice_route_from_uid([(NSString *)uid UTF8String], NULL) ? YES : NO;
	}
	return NO;
}

static void
notify_audio_route_from_route_obj(id route)
{
	if (!route) {
		return;
	}
	@try {
		SEL spkSel = NSSelectorFromString(@"isSpeaker");
		SEL btSel = NSSelectorFromString(@"isBluetooth");
		BOOL isSpeaker = [route respondsToSelector:spkSel] && ((BOOL(*)(id, SEL))objc_msgSend)(route, spkSel);
		BOOL isBt = [route respondsToSelector:btSel] && ((BOOL(*)(id, SEL))objc_msgSend)(route, btSel);
		uint8_t mapped = cellvoice_map_tu_route_flags(isSpeaker != NO, isBt != NO);
		[[OneiOSCallVoiceBridge sharedBridge] selectAudioRoute:mapped];
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static BOOL
notify_audio_route_from_uid(id ctrl, id uid)
{
	if (!uid) {
		return NO;
	}
	@try {
		if ([uid isKindOfClass:[NSString class]]) {
			uint8_t mapped = OB_CELL_AUDIO_ROUTE_EARPIECE;
			if (cellvoice_route_from_uid([(NSString *)uid UTF8String], &mapped)) {
				[[OneiOSCallVoiceBridge sharedBridge] selectAudioRoute:mapped];
				return YES;
			}
		}
		if (!ctrl) {
			return NO;
		}
		id searchCtrl = ctrl;
		if (![searchCtrl respondsToSelector:NSSelectorFromString(@"routesByUniqueIdentifier")] &&
		    ![searchCtrl respondsToSelector:NSSelectorFromString(@"routes")]) {
			id localCtrl = csd_read_obj_prop(ctrl, "localRouteController");
			if (localCtrl) {
				searchCtrl = localCtrl;
			}
		}
		id found = nil;
		SEL mapSel = NSSelectorFromString(@"routesByUniqueIdentifier");
		if ([searchCtrl respondsToSelector:mapSel]) {
			id map = ((id(*)(id, SEL))objc_msgSend)(searchCtrl, mapSel);
			if ([map isKindOfClass:[NSDictionary class]]) {
				found = ((NSDictionary *)map)[uid];
			}
		}
		if (!found) {
			SEL routesSel = NSSelectorFromString(@"routes");
			if ([searchCtrl respondsToSelector:routesSel]) {
				id arr = ((id(*)(id, SEL))objc_msgSend)(searchCtrl, routesSel);
				SEL uidSel = NSSelectorFromString(@"uniqueIdentifier");
				if ([arr isKindOfClass:[NSArray class]]) {
					for (id r in (NSArray *)arr) {
						if ([r respondsToSelector:uidSel]) {
							id rUid = ((id(*)(id, SEL))objc_msgSend)(r, uidSel);
							if ([rUid isEqual:uid]) {
								found = r;
								break;
							}
						}
					}
				}
			}
		}
		if (found) {
			notify_audio_route_from_route_obj(found);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static void
hook_tu_pick_route(id self_obj, SEL _cmd, id route)
{
	notify_audio_route_from_route_obj(route);
	if (orig_tu_pick_route) {
		orig_tu_pick_route(self_obj, _cmd, route);
	}
}

static void
hook_tu_pick_route_prov(id self_obj, SEL _cmd, id route, NSInteger prov)
{
	notify_audio_route_from_route_obj(route);
	if (orig_tu_pick_route_prov) {
		orig_tu_pick_route_prov(self_obj, _cmd, route, prov);
	}
}

static void
hook_tu_pick_route_uid(id self_obj, SEL _cmd, id uid)
{
	(void)notify_audio_route_from_uid(self_obj, uid);
	if (orig_tu_pick_route_uid) {
		orig_tu_pick_route_uid(self_obj, _cmd, uid);
	}
}

static void
hook_tu_pick_route_uid_prov(id self_obj, SEL _cmd, id uid, NSInteger prov)
{
	(void)notify_audio_route_from_uid(self_obj, uid);
	if (orig_tu_pick_route_uid_prov) {
		orig_tu_pick_route_uid_prov(self_obj, _cmd, uid, prov);
	}
}

static id
hook_tu_routes_dict(id self_obj, SEL _cmd)
{
	id orig = orig_tu_routes_dict ? orig_tu_routes_dict(self_obj, _cmd) : nil;
	return csd_merge_routes_dict(orig, [[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_tu_routes_arr(id self_obj, SEL _cmd)
{
	id orig = orig_tu_routes_arr ? orig_tu_routes_arr(self_obj, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	return csd_build_synthetic_routes_array([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]) ?: orig;
}

static id
hook_tu_picked_route(id self_obj, SEL _cmd)
{
	id orig = orig_tu_picked_route ? orig_tu_picked_route(self_obj, _cmd) : nil;
	if (orig) {
		return orig;
	}
	return csd_synthetic_picked_route([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_tu_receiver_route(id self_obj, SEL _cmd)
{
	id orig = orig_tu_receiver_route ? orig_tu_receiver_route(self_obj, _cmd) : nil;
	return orig ?: csd_synthetic_receiver_route([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_tu_speaker_route(id self_obj, SEL _cmd)
{
	id orig = orig_tu_speaker_route ? orig_tu_speaker_route(self_obj, _cmd) : nil;
	return orig ?: csd_synthetic_speaker_route([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_tu_fetch_routes_sync(id self_obj, SEL _cmd)
{
	id orig = orig_tu_fetch_routes_sync ? orig_tu_fetch_routes_sync(self_obj, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	return csd_build_synthetic_routes_array([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]) ?: orig;
}

static void
hook_csd_local_routes(id self_obj, SEL _cmd, id reply)
{
	g_csd_controller = self_obj;
	uint8_t activeRoute = [[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute];
	if (orig_csd_local_routes) {
		void (^wrapped)(id) = ^(id origDict) {
			NSDictionary *merged = csd_merge_routes_dict(origDict, activeRoute);
			if (reply) {
				((void (^)(id))reply)(merged ?: @{});
			}
		};
		orig_csd_local_routes(self_obj, _cmd, wrapped);
		return;
	}
	if (reply) {
		NSDictionary *dict = csd_build_synthetic_routes_dict(activeRoute);
		((void (^)(id))reply)(dict ?: @{});
	}
}

static void
hook_csd_pick_local_route_uid_wait(id self_obj, SEL _cmd, id uid, BOOL waitAvail, NSInteger prov)
{
	g_csd_controller = self_obj;
	if (notify_audio_route_from_uid(self_obj, uid)) {
		return;
	}
	if (orig_csd_pick_local_route_uid_wait) {
		orig_csd_pick_local_route_uid_wait(self_obj, _cmd, uid, waitAvail, prov);
	}
}

static void
hook_csd_pick_route(id self_obj, SEL _cmd, id route)
{
	notify_audio_route_from_route_obj(route);
	if (route_obj_is_synthetic(route)) {
		return;
	}
	if (orig_csd_pick_route) {
		orig_csd_pick_route(self_obj, _cmd, route);
	}
}

static BOOL
hook_csd_pick_route_err(id self_obj, SEL _cmd, id route, id *errOut)
{
	notify_audio_route_from_route_obj(route);
	if (route_obj_is_synthetic(route)) {
		if (errOut) {
			*errOut = nil;
		}
		return YES;
	}
	if (orig_csd_pick_route_err) {
		return orig_csd_pick_route_err(self_obj, _cmd, route, errOut);
	}
	return NO;
}

static void
hook_csd_pick_route_uid_wait(id self_obj, SEL _cmd, id uid, BOOL waitAvail, NSInteger prov)
{
	if (notify_audio_route_from_uid(self_obj, uid)) {
		return;
	}
	if (orig_csd_pick_route_uid_wait) {
		orig_csd_pick_route_uid_wait(self_obj, _cmd, uid, waitAvail, prov);
	}
}

static id
hook_csd_routes_dict(id self_obj, SEL _cmd)
{
	id orig = orig_csd_routes_dict ? orig_csd_routes_dict(self_obj, _cmd) : nil;
	return csd_merge_routes_dict(orig, [[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_csd_routes_arr(id self_obj, SEL _cmd)
{
	id orig = orig_csd_routes_arr ? orig_csd_routes_arr(self_obj, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	return csd_build_synthetic_routes_array([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]) ?: orig;
}

static id
hook_csd_picked_route(id self_obj, SEL _cmd)
{
	id orig = orig_csd_picked_route ? orig_csd_picked_route(self_obj, _cmd) : nil;
	return orig ?: csd_synthetic_picked_route([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static void
hook_csdmgr_pick_route(id self_obj, SEL _cmd, id route)
{
	notify_audio_route_from_route_obj(route);
	if (route_obj_is_synthetic(route)) {
		return;
	}
	if (orig_csdmgr_pick_route) {
		orig_csdmgr_pick_route(self_obj, _cmd, route);
	}
}

static BOOL
hook_csdmgr_pick_route_err(id self_obj, SEL _cmd, id route, id *errOut)
{
	notify_audio_route_from_route_obj(route);
	if (route_obj_is_synthetic(route)) {
		if (errOut) {
			*errOut = nil;
		}
		return YES;
	}
	if (orig_csdmgr_pick_route_err) {
		return orig_csdmgr_pick_route_err(self_obj, _cmd, route, errOut);
	}
	return NO;
}

static id
hook_csdmgr_routes_dict(id self_obj, SEL _cmd)
{
	id orig = orig_csdmgr_routes_dict ? orig_csdmgr_routes_dict(self_obj, _cmd) : nil;
	return csd_merge_routes_dict(orig, [[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]);
}

static id
hook_csdmgr_routes_arr(id self_obj, SEL _cmd)
{
	id orig = orig_csdmgr_routes_arr ? orig_csdmgr_routes_arr(self_obj, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	return csd_build_synthetic_routes_array([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]) ?: orig;
}

static id
hook_csdmgr_audio_routes(id self_obj, SEL _cmd)
{
	id orig = orig_csdmgr_audio_routes ? orig_csdmgr_audio_routes(self_obj, _cmd) : nil;
	if ([orig isKindOfClass:[NSArray class]] && [(NSArray *)orig count] > 0) {
		return orig;
	}
	return csd_build_synthetic_routes_array([[OneiOSCallVoiceBridge sharedBridge] currentAudioRoute]) ?: orig;
}

static BOOL
hook_csdmgr_route_avail(id self_obj, SEL _cmd)
{
	(void)self_obj;
	(void)_cmd;
	return YES;
}

static id
csd_read_ivar_obj(id obj, const char *ivarName)
{
	if (!obj || !ivarName) {
		return nil;
	}
	@try {
		Ivar iv = class_getInstanceVariable([obj class], ivarName);
		if (!iv) {
			return nil;
		}
		const char *enc = ivar_getTypeEncoding(iv);
		if (!enc || enc[0] != '@') {
			return nil;
		}
		return object_getIvar(obj, iv);
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static id
csd_read_prop_or_ivar_obj(id obj, const char *const *sels, size_t nSels, const char *const *ivars, size_t nIvars)
{
	if (!obj) {
		return nil;
	}
	@try {
		for (size_t i = 0; i < nSels; i++) {
			SEL sel = sel_registerName(sels[i]);
			if ([obj respondsToSelector:sel]) {
				NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
				const char *ret = sig ? [sig methodReturnType] : NULL;
				if (sig && sig.numberOfArguments == 2 && ret && ret[0] == '@') {
					id val = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
					if (val) {
						return val;
					}
				}
			}
		}
		for (size_t i = 0; i < nIvars; i++) {
			id val = csd_read_ivar_obj(obj, ivars[i]);
			if (val) {
				return val;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static dispatch_queue_t
csd_extract_queue_from_object(id obj)
{
	if (!obj) {
		return nil;
	}
	static const char *const kQueueSelectors[] = { "queue", "callServicesQueue", "serialQueue" };
	static const char *const kQueueIvars[] = { "_queue", "queue", "_callServicesQueue", "_serialQueue" };
	Class queueCls = NSClassFromString(@"OS_dispatch_queue");
	@try {
		for (size_t i = 0; i < sizeof(kQueueSelectors) / sizeof(kQueueSelectors[0]); i++) {
			SEL sel = sel_registerName(kQueueSelectors[i]);
			if ([obj respondsToSelector:sel]) {
				NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
				const char *ret = sig ? [sig methodReturnType] : NULL;
				if (sig && sig.numberOfArguments == 2 && ret && ret[0] == '@') {
					id q = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
					if (q && (!queueCls || [q isKindOfClass:queueCls])) {
						return (dispatch_queue_t)q;
					}
				}
			}
		}
		for (size_t i = 0; i < sizeof(kQueueIvars) / sizeof(kQueueIvars[0]); i++) {
			id q = csd_read_ivar_obj(obj, kQueueIvars[i]);
			if (q && (!queueCls || [q isKindOfClass:queueCls])) {
				return (dispatch_queue_t)q;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static dispatch_queue_t
csd_controller_serial_queue(id ctrl)
{
	if (!ctrl) {
		return nil;
	}
	dispatch_queue_t direct = csd_extract_queue_from_object(ctrl);
	if (direct) {
		return direct;
	}
	static const char *const kSubSels[] = { "callController", "clientManager", "callServicesClientManager" };
	static const char *const kSubIvars[] = {
		"_callController", "callController", "_clientManager", "clientManager",
		"_callServicesClientManager", "callServicesClientManager",
	};
	@try {
		for (size_t i = 0; i < sizeof(kSubSels) / sizeof(kSubSels[0]); i++) {
			SEL sel = sel_registerName(kSubSels[i]);
			if ([ctrl respondsToSelector:sel]) {
				NSMethodSignature *sig = [ctrl methodSignatureForSelector:sel];
				const char *ret = sig ? [sig methodReturnType] : NULL;
				if (sig && sig.numberOfArguments == 2 && ret && ret[0] == '@') {
					id sub = ((id (*)(id, SEL))objc_msgSend)(ctrl, sel);
					dispatch_queue_t q = csd_extract_queue_from_object(sub);
					if (q) {
						return q;
					}
				}
			}
		}
		for (size_t i = 0; i < sizeof(kSubIvars) / sizeof(kSubIvars[0]); i++) {
			id sub = csd_read_ivar_obj(ctrl, kSubIvars[i]);
			dispatch_queue_t q = csd_extract_queue_from_object(sub);
			if (q) {
				return q;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static const char *
csd_enc_skip_qualifiers(const char *enc)
{
	if (!enc) {
		return NULL;
	}
	while (*enc == 'r' || *enc == 'n' || *enc == 'N' || *enc == 'o' || *enc == 'O' || *enc == 'R' || *enc == 'V') {
		enc++;
	}
	return enc;
}

static id
csd_read_obj_prop(id obj, const char *selName)
{
	if (!obj || !selName) {
		return nil;
	}
	@try {
		SEL sel = sel_registerName(selName);
		if ([obj respondsToSelector:sel]) {
			NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
			const char *ret = csd_enc_skip_qualifiers(sig ? [sig methodReturnType] : NULL);
			if (sig && sig.numberOfArguments == 2 && ret && ret[0] == '@') {
				return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static void
csd_set_obj_prop(id obj, const char *selName, id val)
{
	if (!obj || !selName || !val) {
		return;
	}
	@try {
		SEL sel = sel_registerName(selName);
		if ([obj respondsToSelector:sel]) {
			NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
			const char *arg2 =
			    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
			if (arg2 && arg2[0] == '@') {
				((void (*)(id, SEL, id))objc_msgSend)(obj, sel, val);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
csd_set_int_prop(id obj, const char *selName, int val)
{
	if (!obj || !selName) {
		return;
	}
	@try {
		SEL sel = sel_registerName(selName);
		if ([obj respondsToSelector:sel]) {
			NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
			const char *arg2 =
			    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
			if (!arg2) {
				return;
			}
			if (arg2[0] == 'i' || arg2[0] == 'I') {
				((void (*)(id, SEL, int))objc_msgSend)(obj, sel, val);
			} else if (arg2[0] == 'q' || arg2[0] == 'Q' || arg2[0] == 'l' || arg2[0] == 'L') {
				((void (*)(id, SEL, NSInteger))objc_msgSend)(obj, sel, (NSInteger)val);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
csd_set_bool_prop(id obj, const char *selName, BOOL val)
{
	if (!obj || !selName) {
		return;
	}
	@try {
		SEL sel = sel_registerName(selName);
		if ([obj respondsToSelector:sel]) {
			NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
			const char *arg2 =
			    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
			if (arg2 && (arg2[0] == 'B' || arg2[0] == 'c' || arg2[0] == 'C')) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(obj, sel, val);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static id
csd_build_tu_proxy_call(OneiOSCallRecord *rec,
                        NSString *fallbackUpi,
                        int callStatus,
                        int disconnectedReason,
                        NSDate *dateEnded)
{
	NSString *upi = nil;
	if (rec && rec.uniqueProxyIdentifier.length > 0) {
		upi = rec.uniqueProxyIdentifier;
	} else if ([fallbackUpi isKindOfClass:[NSString class]] && fallbackUpi.length > 0) {
		upi = fallbackUpi;
	} else if (rec && rec.uuid) {
		upi = rec.uuid.UUIDString;
	}
	if (!upi || upi.length == 0) {
		return nil;
	}

	@try {
		Class proxyCls = NSClassFromString(@"TUProxyCall");
		SEL initSel = @selector(initWithUniqueProxyIdentifier:);
		if (!proxyCls || ![proxyCls instancesRespondToSelector:initSel]) {
			return nil;
		}
		NSMethodSignature *sig = [proxyCls instanceMethodSignatureForSelector:initSel];
		const char *ret = csd_enc_skip_qualifiers(sig ? [sig methodReturnType] : NULL);
		const char *arg2 =
		    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
		if (!sig || !ret || ret[0] != '@' || !arg2 || arg2[0] != '@') {
			return nil;
		}

		id<OneiOSTUProxyCallInit> allocCall = (id<OneiOSTUProxyCallInit>)[proxyCls alloc];
		id call = [allocCall initWithUniqueProxyIdentifier:upi];
		if (!call) {
			return nil;
		}

		csd_set_int_prop(call, "setCallStatus:", callStatus);
		if (callStatus == ONEIOS_TU_CALL_STATUS_DISCONNECTED) {
			csd_set_int_prop(call, "setDisconnectedReason:", disconnectedReason);
		}
		csd_set_bool_prop(call, "setOutgoing:", rec ? rec.outgoing : YES);
		csd_set_bool_prop(call, "setHostedOnCurrentDevice:", YES);
		csd_set_bool_prop(call, "setEndpointOnCurrentDevice:", YES);
		if (rec) {
			csd_set_obj_prop(call, "setHandle:", rec.tuHandle);
			csd_set_obj_prop(call, "setProvider:", rec.tuProvider);
			csd_set_obj_prop(call, "setDisplayContext:", rec.tuDisplayContext);
			csd_set_obj_prop(call, "setDateStartedConnecting:", rec.dateStartedConnecting);
			csd_set_obj_prop(call, "setDateConnected:", rec.dateConnected);
		}
		csd_set_obj_prop(call, "setDateEnded:", dateEnded);
		return call;
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static id
csd_resolve_controller(id ctrl)
{
	if (ctrl) {
		return ctrl;
	}
	id weakCtrl = g_csd_controller;
	if (weakCtrl) {
		return weakCtrl;
	}
	@try {
		Class csdCls = NSClassFromString(@"CSDCallStateController");
		SEL sharedSel = NSSelectorFromString(@"sharedInstance");
		if (csdCls && [csdCls respondsToSelector:sharedSel]) {
			return ((id (*)(id, SEL))objc_msgSend)(csdCls, sharedSel);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static id
csd_client_object_for_block(id client)
{
	return csd_read_obj_prop(client, "objectForBlock");
}

static BOOL
csd_client_is_remote(id client)
{
	if (!client) {
		return NO;
	}
	@try {
		SEL remSel = NSSelectorFromString(@"isRemote");
		if ([client respondsToSelector:remSel]) {
			NSMethodSignature *sig = [client methodSignatureForSelector:remSel];
			const char *ret = csd_enc_skip_qualifiers(sig ? [sig methodReturnType] : NULL);
			if (sig && sig.numberOfArguments == 2 && ret && (ret[0] == 'B' || ret[0] == 'c' || ret[0] == 'C')) {
				return ((BOOL (*)(id, SEL))objc_msgSend)(client, remSel);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static BOOL
csd_notify_client_calls_update(id target, NSArray *currentCalls, id disconnectedCall)
{
	if (!target) {
		return NO;
	}
	@try {
		SEL changedSel = NSSelectorFromString(@"handleCurrentCallsChanged:callDisconnected:");
		if (![target respondsToSelector:changedSel]) {
			return NO;
		}
		NSMethodSignature *sig = [target methodSignatureForSelector:changedSel];
		if (!sig || sig.numberOfArguments != 4) {
			return NO;
		}
		const char *arg2 = csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]);
		const char *arg3 = csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:3]);
		if (!arg2 || arg2[0] != '@' || !arg3 || arg3[0] != '@') {
			return NO;
		}
		((void (*)(id, SEL, id, id))objc_msgSend)(target, changedSel, currentCalls ?: @[], disconnectedCall);
		return YES;
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static void
csd_append_unique_obj(id obj, NSMutableArray *outArr)
{
	if (!obj || !outArr) {
		return;
	}
	for (id existing in outArr) {
		if (existing == obj) {
			return;
		}
	}
	[outArr addObject:obj];
}

static NSArray *
csd_collect_client_managers(id ctrl)
{
	if (!ctrl) {
		return @[];
	}
	static const char *const kMgrSels[] = { "callServicesClientManager", "clientManager", "xpcServer" };
	static const char *const kMgrIvars[] = {
		"_callServicesClientManager", "callServicesClientManager",
		"_clientManager", "clientManager", "_xpcServer", "xpcServer",
	};
	static const char *const kSubMgrSels[] = { "callServicesClientManager", "clientManager" };
	static const char *const kSubMgrIvars[] = {
		"_callServicesClientManager", "callServicesClientManager", "_clientManager", "clientManager",
	};
	static const char *const kClientsSels[] = { "clients" };
	static const char *const kClientsIvars[] = { "_clients", "clients" };

	NSMutableArray *candidates = [NSMutableArray array];
	@try {
		for (size_t i = 0; i < sizeof(kMgrSels) / sizeof(kMgrSels[0]); i++) {
			csd_append_unique_obj(csd_read_obj_prop(ctrl, kMgrSels[i]), candidates);
		}
		for (size_t i = 0; i < sizeof(kMgrIvars) / sizeof(kMgrIvars[0]); i++) {
			csd_append_unique_obj(csd_read_ivar_obj(ctrl, kMgrIvars[i]), candidates);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}

	SEL perfSel = NSSelectorFromString(@"performBlockOnClients:");
	NSMutableArray *mgrs = [NSMutableArray array];
	@try {
		for (id m in candidates) {
			if ([m respondsToSelector:perfSel]) {
				csd_append_unique_obj(m, mgrs);
				continue;
			}
			id subMgr = csd_read_prop_or_ivar_obj(m, kSubMgrSels, 2, kSubMgrIvars, 4);
			if (subMgr && [subMgr respondsToSelector:perfSel]) {
				csd_append_unique_obj(subMgr, mgrs);
				continue;
			}
			if (csd_read_prop_or_ivar_obj(m, kClientsSels, 1, kClientsIvars, 2)) {
				csd_append_unique_obj(m, mgrs);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return mgrs;
}

static void
csd_broadcast_to_manager_on_queue(id mgr, NSArray *callsCopy, id disconnectedCall)
{
	if (!mgr) {
		return;
	}
	static const char *const kClientsSels[] = { "clients" };
	static const char *const kClientsIvars[] = { "_clients", "clients" };
	const unsigned int localCount = 0;
	__block unsigned int remoteCount = 0;

	@try {
		SEL perfSel = NSSelectorFromString(@"performBlockOnClients:");
		BOOL usedPerformBlock = NO;
		if ([mgr respondsToSelector:perfSel]) {
			NSMethodSignature *sig = [mgr methodSignatureForSelector:perfSel];
			const char *arg2 =
			    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
			if (arg2 && arg2[0] == '@') {
				void (^blk)(id, id) = ^(id client, id object) {
					/* Skip callservicesd's in-process local CSDClient (!isRemote): its observers expect CSDCall (-liveVoicemailStatus), not TUProxyCall. */
					if (!csd_client_is_remote(client)) {
						return;
					}
					id target = object ?: csd_client_object_for_block(client);
					if (csd_notify_client_calls_update(target, callsCopy, disconnectedCall)) {
						remoteCount++;
					}
				};
				((void (*)(id, SEL, id))objc_msgSend)(mgr, perfSel, blk);
				usedPerformBlock = YES;
			}
		}
		if (!usedPerformBlock) {
			id clientsObj = csd_read_prop_or_ivar_obj(mgr, kClientsSels, 1, kClientsIvars, 2);
			if (clientsObj) {
				NSArray *snapshot = nil;
				if ([clientsObj respondsToSelector:@selector(allObjects)]) {
					snapshot = ((id (*)(id, SEL))objc_msgSend)(clientsObj, @selector(allObjects));
				} else if ([clientsObj isKindOfClass:[NSArray class]]) {
					snapshot = [(NSArray *)clientsObj copy];
				} else if ([clientsObj respondsToSelector:@selector(objectEnumerator)]) {
					NSMutableArray *tmp = [NSMutableArray array];
					NSEnumerator *en = ((id (*)(id, SEL))objc_msgSend)(clientsObj, @selector(objectEnumerator));
					for (id c in en) {
						[tmp addObject:c];
					}
					snapshot = tmp;
				}
				for (id client in snapshot) {
					if (!csd_client_is_remote(client)) {
						continue;
					}
					id target = csd_client_object_for_block(client);
					if (csd_notify_client_calls_update(target, callsCopy, disconnectedCall)) {
						remoteCount++;
					}
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}

	os_log(OS_LOG_DEFAULT,
	       "oneios-cellvoice: broadcast calls=%lu disc=%d local=%u remote=%u",
	       (unsigned long)callsCopy.count,
	       disconnectedCall ? 1 : 0,
	       localCount,
	       remoteCount);
}

static void
csd_broadcast_calls_update(id ctrl, NSArray *currentCalls, id disconnectedCall)
{
	ctrl = csd_resolve_controller(ctrl);
	if (!ctrl) {
		return;
	}
	NSArray *callsCopy = currentCalls ? [currentCalls copy] : @[];
	dispatch_queue_t ctrlQueue = csd_controller_serial_queue(ctrl);

	void (^dispatchManagers)(void) = ^{
		NSArray *mgrs = csd_collect_client_managers(ctrl);
		if (mgrs.count == 0) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellvoice: broadcast calls=%lu disc=%d local=0 remote=0",
			       (unsigned long)callsCopy.count,
			       disconnectedCall ? 1 : 0);
			return;
		}
		for (id mgr in mgrs) {
			dispatch_queue_t mgrQueue = csd_extract_queue_from_object(mgr);
			if (mgrQueue && mgrQueue != ctrlQueue) {
				dispatch_async(mgrQueue, ^{
					csd_broadcast_to_manager_on_queue(mgr, callsCopy, disconnectedCall);
				});
			} else {
				csd_broadcast_to_manager_on_queue(mgr, callsCopy, disconnectedCall);
			}
		}
	};

	if (ctrlQueue) {
		dispatch_async(ctrlQueue, dispatchManagers);
	} else {
		dispatchManagers();
	}
}

static id
csd_build_synthetic_tu_route(NSString *uid,
                             NSString *name,
                             BOOL isReceiver,
                             BOOL isSpeaker,
                             BOOL isDefault,
                             BOOL isPicked)
{
	if (!uid || !name) {
		return nil;
	}
	@try {
		Class mutCls = NSClassFromString(@"TUMutableRoute");
		Class routeCls = NSClassFromString(@"TURoute");
		Class allocCls = mutCls ?: routeCls;
		SEL initSel = NSSelectorFromString(@"initWithUniqueIdentifier:name:");
		if (!allocCls || ![allocCls instancesRespondToSelector:initSel]) {
			return nil;
		}
		NSMethodSignature *sig = [allocCls instanceMethodSignatureForSelector:initSel];
		const char *ret = csd_enc_skip_qualifiers(sig ? [sig methodReturnType] : NULL);
		const char *a2 =
		    (sig && sig.numberOfArguments == 4) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
		const char *a3 =
		    (sig && sig.numberOfArguments == 4) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:3]) : NULL;
		if (!ret || ret[0] != '@' || !a2 || a2[0] != '@' || !a3 || a3[0] != '@') {
			return nil;
		}
		id r = ((id (*)(id, SEL, id, id))objc_msgSend)([allocCls alloc], initSel, uid, name);
		if (!r) {
			return nil;
		}
		csd_set_bool_prop(r, "setReceiver:", isReceiver);
		csd_set_bool_prop(r, "setSpeaker:", isSpeaker);
		csd_set_bool_prop(r, "setDefaultRoute:", isDefault);
		csd_set_bool_prop(r, "setCurrentlyPicked:", isPicked);
		csd_set_bool_prop(r, "setDisabled:", NO);
		csd_set_bool_prop(r, "setSupportsHighQualityVoiceWithMedia:", YES);
		if (routeCls && [r respondsToSelector:@selector(copyWithZone:)]) {
			id imm = [r copy];
			if (imm && [imm isKindOfClass:routeCls]) {
				return imm;
			}
		}
		return r;
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static id
csd_synthetic_receiver_route(uint8_t activeRoute)
{
	return csd_build_synthetic_tu_route(
	    ONEIOS_ROUTE_UID_RECEIVER, @"iPhone", YES, NO, YES, activeRoute != OB_CELL_AUDIO_ROUTE_SPEAKER);
}

static id
csd_synthetic_speaker_route(uint8_t activeRoute)
{
	return csd_build_synthetic_tu_route(
	    ONEIOS_ROUTE_UID_SPEAKER, @"Speaker", NO, YES, NO, activeRoute == OB_CELL_AUDIO_ROUTE_SPEAKER);
}

static NSDictionary *
csd_build_synthetic_routes_dict(uint8_t activeRoute)
{
	id recv = csd_synthetic_receiver_route(activeRoute);
	id spk = csd_synthetic_speaker_route(activeRoute);
	if (recv && spk) {
		return @{ ONEIOS_ROUTE_UID_RECEIVER : recv, ONEIOS_ROUTE_UID_SPEAKER : spk };
	}
	if (recv) {
		return @{ ONEIOS_ROUTE_UID_RECEIVER : recv };
	}
	if (spk) {
		return @{ ONEIOS_ROUTE_UID_SPEAKER : spk };
	}
	return nil;
}

static NSArray *
csd_build_synthetic_routes_array(uint8_t activeRoute)
{
	id recv = csd_synthetic_receiver_route(activeRoute);
	id spk = csd_synthetic_speaker_route(activeRoute);
	NSMutableArray *arr = [NSMutableArray arrayWithCapacity:2];
	if (recv) {
		[arr addObject:recv];
	}
	if (spk) {
		[arr addObject:spk];
	}
	return arr.count > 0 ? arr : nil;
}

static id
csd_synthetic_picked_route(uint8_t activeRoute)
{
	return (activeRoute == OB_CELL_AUDIO_ROUTE_SPEAKER)
	    ? csd_synthetic_speaker_route(activeRoute)
	    : csd_synthetic_receiver_route(activeRoute);
}

static NSDictionary *
csd_merge_routes_dict(id origDict, uint8_t activeRoute)
{
	NSMutableDictionary *merged =
	    [origDict isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)origDict mutableCopy] : [NSMutableDictionary dictionary];
	BOOL hasRecv = NO;
	BOOL hasSpk = NO;
	SEL recvSel = NSSelectorFromString(@"isReceiver");
	SEL spkSel = NSSelectorFromString(@"isSpeaker");
	@try {
		for (NSString *k in [merged allKeys]) {
			if ([k isEqualToString:ONEIOS_ROUTE_UID_RECEIVER] || [k isEqualToString:ONEIOS_ROUTE_UID_SPEAKER]) {
				continue;
			}
			id r = merged[k];
			if (r && [r respondsToSelector:recvSel] && ((BOOL (*)(id, SEL))objc_msgSend)(r, recvSel)) {
				hasRecv = YES;
			}
			if (r && [r respondsToSelector:spkSel] && ((BOOL (*)(id, SEL))objc_msgSend)(r, spkSel)) {
				hasSpk = YES;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	if (!hasRecv) {
		id recv = csd_synthetic_receiver_route(activeRoute);
		if (recv) {
			merged[ONEIOS_ROUTE_UID_RECEIVER] = recv;
		}
	}
	if (!hasSpk) {
		id spk = csd_synthetic_speaker_route(activeRoute);
		if (spk) {
			merged[ONEIOS_ROUTE_UID_SPEAKER] = spk;
		}
	}
	return merged;
}

static BOOL
csd_notify_client_routes_update(id target, NSDictionary *routesDict)
{
	if (!target || !routesDict) {
		return NO;
	}
	@try {
		SEL routesSel = NSSelectorFromString(@"handleLocalRoutesByUniqueIdentifierUpdated:");
		if (![target respondsToSelector:routesSel]) {
			return NO;
		}
		NSMethodSignature *sig = [target methodSignatureForSelector:routesSel];
		if (!sig || sig.numberOfArguments != 3) {
			return NO;
		}
		const char *arg2 = csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]);
		if (!arg2 || arg2[0] != '@') {
			return NO;
		}
		((void (*)(id, SEL, id))objc_msgSend)(target, routesSel, routesDict);
		return YES;
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static void
csd_broadcast_routes_to_manager_on_queue(id mgr, NSDictionary *routesDict)
{
	if (!mgr || !routesDict) {
		return;
	}
	static const char *const kClientsSels[] = { "clients" };
	static const char *const kClientsIvars[] = { "_clients", "clients" };
	__block unsigned int remoteCount = 0;

	@try {
		SEL perfSel = NSSelectorFromString(@"performBlockOnClients:");
		BOOL usedPerformBlock = NO;
		if ([mgr respondsToSelector:perfSel]) {
			NSMethodSignature *sig = [mgr methodSignatureForSelector:perfSel];
			const char *arg2 =
			    (sig && sig.numberOfArguments == 3) ? csd_enc_skip_qualifiers([sig getArgumentTypeAtIndex:2]) : NULL;
			if (arg2 && arg2[0] == '@') {
				void (^blk)(id, id) = ^(id client, id object) {
					if (!csd_client_is_remote(client)) {
						return;
					}
					id target = object ?: csd_client_object_for_block(client);
					if (csd_notify_client_routes_update(target, routesDict)) {
						remoteCount++;
					}
				};
				((void (*)(id, SEL, id))objc_msgSend)(mgr, perfSel, blk);
				usedPerformBlock = YES;
			}
		}
		if (!usedPerformBlock) {
			id clientsObj = csd_read_prop_or_ivar_obj(mgr, kClientsSels, 1, kClientsIvars, 2);
			if (clientsObj) {
				NSArray *snapshot = nil;
				if ([clientsObj respondsToSelector:@selector(allObjects)]) {
					snapshot = ((id (*)(id, SEL))objc_msgSend)(clientsObj, @selector(allObjects));
				} else if ([clientsObj isKindOfClass:[NSArray class]]) {
					snapshot = [(NSArray *)clientsObj copy];
				} else if ([clientsObj respondsToSelector:@selector(objectEnumerator)]) {
					NSMutableArray *tmp = [NSMutableArray array];
					NSEnumerator *en = ((id (*)(id, SEL))objc_msgSend)(clientsObj, @selector(objectEnumerator));
					for (id c in en) {
						[tmp addObject:c];
					}
					snapshot = tmp;
				}
				for (id client in snapshot) {
					if (!csd_client_is_remote(client)) {
						continue;
					}
					id target = csd_client_object_for_block(client);
					if (csd_notify_client_routes_update(target, routesDict)) {
						remoteCount++;
					}
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	(void)remoteCount;
}

static void
csd_broadcast_local_routes_update(id ctrl, uint8_t activeRoute)
{
	ctrl = csd_resolve_controller(ctrl);
	if (!ctrl) {
		return;
	}
	NSDictionary *routesDict = csd_build_synthetic_routes_dict(activeRoute);
	if (!routesDict) {
		return;
	}
	dispatch_queue_t ctrlQueue = csd_controller_serial_queue(ctrl);
	void (^dispatchManagers)(void) = ^{
		NSArray *mgrs = csd_collect_client_managers(ctrl);
		for (id mgr in mgrs) {
			dispatch_queue_t mgrQueue = csd_extract_queue_from_object(mgr);
			if (mgrQueue && mgrQueue != ctrlQueue) {
				dispatch_async(mgrQueue, ^{
					csd_broadcast_routes_to_manager_on_queue(mgr, routesDict);
				});
			} else {
				csd_broadcast_routes_to_manager_on_queue(mgr, routesDict);
			}
		}
	};
	if (ctrlQueue) {
		dispatch_async(ctrlQueue, dispatchManagers);
	} else {
		dispatchManagers();
	}
}

static void
csd_dismiss_native_calls_on_remote_end(OneiOSCallRecord *snap, BOOL alreadyDismissed, int disconnectedReason)
{
	if (!alreadyDismissed) {
		id ctrl = csd_resolve_controller(nil);
		id discCall = csd_build_tu_proxy_call(snap,
		                                      nil,
		                                      ONEIOS_TU_CALL_STATUS_DISCONNECTED,
		                                      disconnectedReason,
		                                      [NSDate date]);
		dispatch_queue_t csdQueue = csd_controller_serial_queue(ctrl);
		if (ctrl && csdQueue) {
			dispatch_async(csdQueue, ^{
				g_in_csd_disconnect = YES;
				@try {
					if (orig_csd_disconnect_all) {
						orig_csd_disconnect_all(ctrl, NSSelectorFromString(@"disconnectAllCalls"));
					} else if (orig_csd_disconnect_cur_held) {
						orig_csd_disconnect_cur_held(
						    ctrl, NSSelectorFromString(@"disconnectCurrentCallAndActivateHeld"));
					} else if (orig_csd_disconnect_cur) {
						orig_csd_disconnect_cur(ctrl, NSSelectorFromString(@"disconnectCurrentCall"));
					}
				} @catch (NSException *ex) {
					(void)ex;
				} @finally {
					g_in_csd_disconnect = NO;
				}
				csd_broadcast_calls_update(ctrl, @[], discCall);
			});
		} else if (ctrl) {
			csd_broadcast_calls_update(ctrl, @[], discCall);
		}
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		[[NSNotificationCenter defaultCenter] postNotificationName:@"OneiOSCallEndedNotification" object:nil];
	});
}

static id
build_tu_dial_request_from_number(NSString *number, NSURL *url)
{
	@try {
		Class reqCls = NSClassFromString(@"TUDialRequest");
		if (!reqCls) {
			return nil;
		}
		if (url) {
			SEL initUrlSel = NSSelectorFromString(@"initWithURL:");
			if ([reqCls instancesRespondToSelector:initUrlSel]) {
				id allocReq = [reqCls alloc];
				id req = ((id(*)(id, SEL, id))objc_msgSend)(allocReq, initUrlSel, url);
				if (req) {
					return req;
				}
			}
		}
		char clean[OB_CELL_VOICE_ADDR_MAX];
		size_t n = cellvoice_extract_dial_addr(number ? number.UTF8String : "", clean, sizeof(clean));
		if (n == 0) {
			return nil;
		}
		NSString *cleanStr = [NSString stringWithUTF8String:clean];
		memset(clean, 0, sizeof(clean));
		if (!cleanStr) {
			return nil;
		}
		id provider = nil;
		Class mgrCls = NSClassFromString(@"TUCallProviderManager");
		if (mgrCls) {
			id mgr = [[mgrCls alloc] init];
			SEL byIdSel = NSSelectorFromString(@"providerWithIdentifier:");
			if ([mgr respondsToSelector:byIdSel]) {
				provider = ((id(*)(id, SEL, id))objc_msgSend)(mgr, byIdSel, @"com.oneios.cellvoice");
			}
			if (!provider) {
				SEL defSel = NSSelectorFromString(@"defaultProvider");
				if ([mgr respondsToSelector:defSel]) {
					provider = ((id(*)(id, SEL))objc_msgSend)(mgr, defSel);
				}
			}
			if (!provider) {
				SEL telSel = NSSelectorFromString(@"telephonyProvider");
				if ([mgr respondsToSelector:telSel]) {
					provider = ((id(*)(id, SEL))objc_msgSend)(mgr, telSel);
				}
			}
		}
		if (!provider) {
			Class provCls = NSClassFromString(@"TUCallProvider");
			SEL provInitSel = NSSelectorFromString(@"initWithIdentifier:");
			if (provCls && [provCls instancesRespondToSelector:provInitSel]) {
				provider = ((id(*)(id, SEL, id))objc_msgSend)([provCls alloc], provInitSel, @"com.apple.coretelephony");
			}
		}
		SEL initProvSel = NSSelectorFromString(@"initWithProvider:");
		if (provider && [reqCls instancesRespondToSelector:initProvSel]) {
			id req = ((id(*)(id, SEL, id))objc_msgSend)([reqCls alloc], initProvSel, provider);
			Class handleCls = NSClassFromString(@"TUHandle");
			SEL hInitSel = NSSelectorFromString(@"handleWithType:value:");
			SEL setHSel = NSSelectorFromString(@"setHandle:");
			if (req && handleCls && [handleCls respondsToSelector:hInitSel] && [req respondsToSelector:setHSel]) {
				id handle = ((id(*)(id, SEL, NSInteger, id))objc_msgSend)(handleCls, hInitSel, (NSInteger)2, cleanStr);
				if (handle) {
					((void (*)(id, SEL, id))objc_msgSend)(req, setHSel, handle);
					return req;
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static BOOL
forward_tu_dial_over_xpc(id tuCenter, id req, void (^onError)(NSError *))
{
	@try {
		if (!tuCenter) {
			Class centerCls = NSClassFromString(@"TUCallCenter");
			SEL sharedSel = NSSelectorFromString(@"sharedInstance");
			if (centerCls && [centerCls respondsToSelector:sharedSel]) {
				tuCenter = ((id(*)(id, SEL))objc_msgSend)(centerCls, sharedSel);
			}
		}
		if (!tuCenter || !req) {
			return NO;
		}
		SEL ifaceSel = NSSelectorFromString(@"callServicesInterface");
		SEL xpcDialSel = NSSelectorFromString(@"dialWithRequest:reply:");
		if ([tuCenter respondsToSelector:ifaceSel]) {
			id iface = ((id(*)(id, SEL))objc_msgSend)(tuCenter, ifaceSel);
			if (iface && [iface respondsToSelector:xpcDialSel]) {
				void (^replyBlock)(id, id, NSError *) = ^(
				    __unused id call, __unused id calls, NSError *err) {
					if (onError) {
						onError(err);
					}
				};
				((void (*)(id, SEL, id, id))objc_msgSend)(iface, xpcDialSel, req, replyBlock);
				return YES;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return NO;
}

static void
complete_dial_reply_success(id replyBlock)
{
	if (replyBlock) {
		((void (^)(id, id, NSError *))replyBlock)(nil, @[], nil);
	}
}

static void
complete_dial_comp_success(id compBlock)
{
	if (compBlock) {
		((void (^)(NSError *))compBlock)(nil);
	}
}

static NSString *
extract_handle_from_dial_request(id req)
{
	if (!req) {
		return nil;
	}
	@try {
		SEL handleSel = NSSelectorFromString(@"handle");
		if ([req respondsToSelector:handleSel]) {
			id handle = ((id(*)(id, SEL))objc_msgSend)(req, handleSel);
			SEL valSel = NSSelectorFromString(@"value");
			if (handle && [handle respondsToSelector:valSel]) {
				id val = ((id(*)(id, SEL))objc_msgSend)(handle, valSel);
				if ([val isKindOfClass:[NSString class]]) {
					return (NSString *)val;
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

static id
hook_tu_dial_with_comp(id self_obj, SEL _cmd, id req, id comp)
{
	NSString *num = extract_handle_from_dial_request(req);
	if (num && num.length > 0) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: intercepted TUCallCenter dialWithRequest (proc=%d len=%lu)",
		       g_proc_kind,
		       (unsigned long)num.length);
		if (cellvoice_is_daemon()) {
			if ([[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num
			                                                dialRequest:req
			                                             displayContext:nil]) {
				complete_dial_comp_success(comp);
				return nil;
			}
		} else {
			void (^onErr)(NSError *) = comp ? ^(NSError *err) { ((void (^)(NSError *))comp)(err); } : nil;
			if (forward_tu_dial_over_xpc(self_obj, req, onErr)) {
				return nil;
			}
		}
	}
	if (orig_tu_dial_comp) {
		return orig_tu_dial_comp(self_obj, _cmd, req, comp);
	}
	return nil;
}

static id
hook_tu_dial_with_reply(id self_obj, SEL _cmd, id req, id reply)
{
	NSString *num = extract_handle_from_dial_request(req);
	if (num && num.length > 0) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: intercepted TUCallCenter dialWithRequest:reply: (proc=%d len=%lu)",
		       g_proc_kind,
		       (unsigned long)num.length);
		if (cellvoice_is_daemon()) {
			if ([[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num
			                                                dialRequest:req
			                                             displayContext:nil]) {
				complete_dial_reply_success(reply);
				return nil;
			}
		} else {
			void (^onErr)(NSError *) = reply
			    ? ^(NSError *err) { ((void (^)(id, id, NSError *))reply)(nil, @[], err); }
			    : nil;
			if (forward_tu_dial_over_xpc(self_obj, req, onErr)) {
				return nil;
			}
		}
	}
	if (orig_tu_dial_reply) {
		return orig_tu_dial_reply(self_obj, _cmd, req, reply);
	}
	return nil;
}

static void
hook_tu_disconnect(id self_obj, SEL _cmd, id call)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	if (orig_tu_disconnect) {
		orig_tu_disconnect(self_obj, _cmd, call);
	}
}

static void
hook_tu_disconnect_reason(id self_obj, SEL _cmd, id call, NSInteger reason)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	if (orig_tu_disconnect_reason) {
		orig_tu_disconnect_reason(self_obj, _cmd, call, reason);
	}
}

static void
hook_tu_disconnect_cur_held(id self_obj, SEL _cmd)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	if (orig_tu_disconnect_cur_held) {
		orig_tu_disconnect_cur_held(self_obj, _cmd);
	}
}

static void
hook_tu_disconnect_all(id self_obj, SEL _cmd)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	if (orig_tu_disconnect_all) {
		orig_tu_disconnect_all(self_obj, _cmd);
	}
}

static void
hook_tu_hold(id self_obj, SEL _cmd, id call)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHold:YES];
	if (orig_tu_hold) {
		orig_tu_hold(self_obj, _cmd, call);
	}
}

static void
hook_tu_unhold(id self_obj, SEL _cmd, id call)
{
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHold:NO];
	if (orig_tu_unhold) {
		orig_tu_unhold(self_obj, _cmd, call);
	}
}

static void
hook_csd_dial_with_reply(id self_obj, SEL _cmd, id req, id reply)
{
	g_csd_controller = self_obj;
	NSString *num = extract_handle_from_dial_request(req);
	if (num && num.length > 0) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: intercepted CSDCallStateController dialWithRequest:reply: (len=%lu)",
		       (unsigned long)num.length);
		if ([[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num dialRequest:req displayContext:nil]) {
			complete_dial_reply_success(reply);
			return;
		}
	}
	if (orig_csd_dial_reply) {
		orig_csd_dial_reply(self_obj, _cmd, req, reply);
	}
}

static void
hook_csd_dial_display(id self_obj, SEL _cmd, id req, id ctx)
{
	g_csd_controller = self_obj;
	NSString *num = extract_handle_from_dial_request(req);
	if (num && num.length > 0) {
		os_log(OS_LOG_DEFAULT,
		       "oneios-cellvoice: intercepted CSDCallStateController dialWithRequest:displayContext: (len=%lu)",
		       (unsigned long)num.length);
		if ([[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num dialRequest:req displayContext:ctx]) {
			return;
		}
	}
	if (orig_csd_dial_display) {
		orig_csd_dial_display(self_obj, _cmd, req, ctx);
	}
}

static void
csd_handle_disconnect_hook(id self_obj, id fallbackUpi, void (^callOrig)(void))
{
	if (g_in_csd_disconnect) {
		if (callOrig) {
			callOrig();
		}
		return;
	}
	g_csd_controller = self_obj;
	BOOL alreadyDismissed = NO;
	OneiOSCallRecord *snap =
	    [[OneiOSCallVoiceBridge sharedBridge] snapshotForDisconnectWithFallbackUPI:fallbackUpi
	                                                            alreadyDismissed:&alreadyDismissed];
	id discCall = nil;
	if (!alreadyDismissed) {
		NSString *upiStr = [fallbackUpi isKindOfClass:[NSString class]] ? (NSString *)fallbackUpi : nil;
		discCall = csd_build_tu_proxy_call(snap,
		                                   upiStr,
		                                   ONEIOS_TU_CALL_STATUS_DISCONNECTED,
		                                   ONEIOS_TU_DISCONNECTED_REASON_NONE,
		                                   [NSDate date]);
		(void)[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	}
	g_in_csd_disconnect = YES;
	@try {
		if (callOrig) {
			callOrig();
		}
	} @finally {
		g_in_csd_disconnect = NO;
	}
	if (!alreadyDismissed) {
		csd_broadcast_calls_update(self_obj, @[], discCall);
	}
}

static void
hook_csd_disconnect(id self_obj, SEL _cmd, id upi)
{
	if (!g_in_csd_disconnect) {
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: csd disconnectCallWithUniqueProxyIdentifier:");
	}
	csd_handle_disconnect_hook(self_obj, upi, ^{
		if (orig_csd_disconnect) {
			orig_csd_disconnect(self_obj, _cmd, upi);
		}
	});
}

static void
hook_csd_disconnect_reason(id self_obj, SEL _cmd, id upi, NSInteger reason)
{
	if (!g_in_csd_disconnect) {
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: csd disconnectCallWithUniqueProxyIdentifier:forReason:");
	}
	csd_handle_disconnect_hook(self_obj, upi, ^{
		if (orig_csd_disconnect_reason) {
			orig_csd_disconnect_reason(self_obj, _cmd, upi, reason);
		}
	});
}

static void
hook_csd_disconnect_cur(id self_obj, SEL _cmd)
{
	if (!g_in_csd_disconnect) {
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: csd disconnectCurrentCall");
	}
	csd_handle_disconnect_hook(self_obj, nil, ^{
		if (orig_csd_disconnect_cur) {
			orig_csd_disconnect_cur(self_obj, _cmd);
		}
	});
}

static void
hook_csd_disconnect_cur_held(id self_obj, SEL _cmd)
{
	if (!g_in_csd_disconnect) {
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: csd disconnectCurrentCallAndActivateHeld");
	}
	csd_handle_disconnect_hook(self_obj, nil, ^{
		if (orig_csd_disconnect_cur_held) {
			orig_csd_disconnect_cur_held(self_obj, _cmd);
		}
	});
}

static void
hook_csd_disconnect_all(id self_obj, SEL _cmd)
{
	if (!g_in_csd_disconnect) {
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: csd disconnectAllCalls");
	}
	csd_handle_disconnect_hook(self_obj, nil, ^{
		if (orig_csd_disconnect_all) {
			orig_csd_disconnect_all(self_obj, _cmd);
		}
	});
}

static void
hook_csd_hold(id self_obj, SEL _cmd, id upi)
{
	g_csd_controller = self_obj;
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHold:YES];
	if (orig_csd_hold) {
		orig_csd_hold(self_obj, _cmd, upi);
	}
}

static void
hook_csd_unhold(id self_obj, SEL _cmd, id upi)
{
	g_csd_controller = self_obj;
	(void)[[OneiOSCallVoiceBridge sharedBridge] requestHold:NO];
	if (orig_csd_unhold) {
		orig_csd_unhold(self_obj, _cmd, upi);
	}
}

static void
hook_uiapp_open_url(id self_obj, SEL _cmd, id url, id opts, id comp)
{
	BOOL handled = NO;
	@try {
		if ([url isKindOfClass:[NSURL class]]) {
			NSURL *nsurl = (NSURL *)url;
			NSString *scheme = nsurl.scheme.lowercaseString;
			if ([scheme isEqualToString:@"tel"] || [scheme isEqualToString:@"telprompt"]) {
				os_log(OS_LOG_DEFAULT, "oneios-cellvoice: intercepted MobilePhone tel: URL open");
				id req = build_tu_dial_request_from_number(nsurl.absoluteString, nsurl);
				if (req && forward_tu_dial_over_xpc(nil, req, nil)) {
					handled = YES;
				}
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	if (handled) {
		if (comp) {
			dispatch_async(dispatch_get_main_queue(), ^{
				((void (^)(BOOL))comp)(YES);
			});
		}
		return;
	}
	if (orig_uiapp_open_url) {
		orig_uiapp_open_url(self_obj, _cmd, url, opts, comp);
	}
}

static id
rewrite_fieldtest_bundle_id(id bundleId)
{
	if ([bundleId isKindOfClass:[NSString class]] &&
	    [(NSString *)bundleId isEqualToString:@"com.apple.fieldtest"]) {
		static atomic_bool logged = false;
		if (!atomic_exchange(&logged, true)) {
			os_log(OS_LOG_DEFAULT, "oneios-cellvoice: redirected com.apple.fieldtest -> com.apple.FTMInternal");
		}
		return @"com.apple.FTMInternal";
	}
	return bundleId;
}

static void
hook_fbs_open_app(id self_obj, SEL _cmd, id bundleId, id options, id resultBlock)
{
	id targetBundle = rewrite_fieldtest_bundle_id(bundleId);
	if (orig_fbs_open_app) {
		orig_fbs_open_app(self_obj, _cmd, targetBundle, options, resultBlock);
	}
}

static void
hook_fbs_open_app_port(id self_obj, SEL _cmd, id bundleId, id options, uint32_t clientPort, id resultBlock)
{
	id targetBundle = rewrite_fieldtest_bundle_id(bundleId);
	if (orig_fbs_open_app_port) {
		orig_fbs_open_app_port(self_obj, _cmd, targetBundle, options, clientPort, resultBlock);
	}
}

static void
hook_fbs_open_app_handle(id self_obj, SEL _cmd, id bundleId, id options, id clientHandle, id completion)
{
	id targetBundle = rewrite_fieldtest_bundle_id(bundleId);
	if (orig_fbs_open_app_handle) {
		orig_fbs_open_app_handle(self_obj, _cmd, targetBundle, options, clientHandle, completion);
	}
}

static BOOL
hook_fbs_can_open_app(id self_obj, SEL _cmd, id bundleId, NSInteger *reason)
{
	id targetBundle = rewrite_fieldtest_bundle_id(bundleId);
	if (orig_fbs_can_open_app) {
		return orig_fbs_can_open_app(self_obj, _cmd, targetBundle, reason);
	}
	return NO;
}

static BOOL
swizzle_if_present(Class cls, SEL sel, IMP newImp, IMP *origOut)
{
	if (!cls || !sel || !newImp || !origOut || *origOut != NULL) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return NO;
	}
	*origOut = method_setImplementation(m, newImp);
	return YES;
}

static BOOL
swizzle_arg_matches(const char *enc, const char *allowed)
{
	if (!allowed) {
		return YES;
	}
	const char *c = csd_enc_skip_qualifiers(enc);
	if (!c || c[0] == '\0') {
		return NO;
	}
	if (strcmp(allowed, "@?") == 0) {
		return c[0] == '@' && c[1] == '?';
	}
	for (const char *p = allowed; *p != '\0'; p++) {
		if (c[0] == *p) {
			return YES;
		}
	}
	return NO;
}

static BOOL
swizzle_if_sig(Class cls,
               SEL sel,
               unsigned int expectedArgs,
               const char *expectedRet,
               const char *arg2Allowed,
               const char *arg3Allowed,
               const char *arg4Allowed,
               IMP newImp,
               IMP *origOut)
{
	if (!cls || !sel || !newImp || !origOut || *origOut != NULL) {
		return NO;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m || method_getNumberOfArguments(m) != expectedArgs) {
		return NO;
	}
	char retBuf[32] = { 0 };
	method_getReturnType(m, retBuf, sizeof(retBuf));
	if (!swizzle_arg_matches(retBuf, expectedRet)) {
		return NO;
	}
	char argBuf[32] = { 0 };
	if (expectedArgs >= 3u && arg2Allowed) {
		method_getArgumentType(m, 2u, argBuf, sizeof(argBuf));
		if (!swizzle_arg_matches(argBuf, arg2Allowed)) {
			return NO;
		}
	}
	if (expectedArgs >= 4u && arg3Allowed) {
		method_getArgumentType(m, 3u, argBuf, sizeof(argBuf));
		if (!swizzle_arg_matches(argBuf, arg3Allowed)) {
			return NO;
		}
	}
	if (expectedArgs >= 5u && arg4Allowed) {
		method_getArgumentType(m, 4u, argBuf, sizeof(argBuf));
		if (!swizzle_arg_matches(argBuf, arg4Allowed)) {
			return NO;
		}
	}
	*origOut = method_setImplementation(m, newImp);
	return YES;
}

static void
install_telephony_hooks(void)
{
	Class tuCenter = NSClassFromString(@"TUCallCenter");
	if (tuCenter) {
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"dialWithRequest:completionWithError:"), (IMP)hook_tu_dial_with_comp, (IMP *)&orig_tu_dial_comp);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"dialWithRequest:reply:"), (IMP)hook_tu_dial_with_reply, (IMP *)&orig_tu_dial_reply);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"disconnectCall:"), (IMP)hook_tu_disconnect, (IMP *)&orig_tu_disconnect);
		(void)swizzle_if_present(tuCenter,
		                         NSSelectorFromString(@"disconnectCall:withReason:"),
		                         (IMP)hook_tu_disconnect_reason,
		                         (IMP *)&orig_tu_disconnect_reason);
		(void)swizzle_if_present(tuCenter,
		                         NSSelectorFromString(@"disconnectCurrentCallAndActivateHeld"),
		                         (IMP)hook_tu_disconnect_cur_held,
		                         (IMP *)&orig_tu_disconnect_cur_held);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"disconnectAllCalls"), (IMP)hook_tu_disconnect_all, (IMP *)&orig_tu_disconnect_all);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"holdCall:"), (IMP)hook_tu_hold, (IMP *)&orig_tu_hold);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"unholdCall:"), (IMP)hook_tu_unhold, (IMP *)&orig_tu_unhold);
	}
	if (cellvoice_is_daemon()) {
		Class csdCtrl = NSClassFromString(@"CSDCallStateController");
		if (csdCtrl) {
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"dialWithRequest:reply:"), (IMP)hook_csd_dial_with_reply, (IMP *)&orig_csd_dial_reply);
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"dialWithRequest:displayContext:"), (IMP)hook_csd_dial_display, (IMP *)&orig_csd_dial_display);
			(void)swizzle_if_present(
			    csdCtrl,
			    NSSelectorFromString(@"disconnectCallWithUniqueProxyIdentifier:"),
			    (IMP)hook_csd_disconnect,
			    (IMP *)&orig_csd_disconnect);
			(void)swizzle_if_present(
			    csdCtrl,
			    NSSelectorFromString(@"disconnectCallWithUniqueProxyIdentifier:forReason:"),
			    (IMP)hook_csd_disconnect_reason,
			    (IMP *)&orig_csd_disconnect_reason);
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"disconnectCurrentCall"), (IMP)hook_csd_disconnect_cur, (IMP *)&orig_csd_disconnect_cur);
			(void)swizzle_if_present(
			    csdCtrl,
			    NSSelectorFromString(@"disconnectCurrentCallAndActivateHeld"),
			    (IMP)hook_csd_disconnect_cur_held,
			    (IMP *)&orig_csd_disconnect_cur_held);
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"disconnectAllCalls"), (IMP)hook_csd_disconnect_all, (IMP *)&orig_csd_disconnect_all);
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"holdCallWithUniqueProxyIdentifier:"), (IMP)hook_csd_hold, (IMP *)&orig_csd_hold);
			(void)swizzle_if_present(
			    csdCtrl, NSSelectorFromString(@"unholdCallWithUniqueProxyIdentifier:"), (IMP)hook_csd_unhold, (IMP *)&orig_csd_unhold);
			(void)swizzle_if_sig(csdCtrl,
			                     NSSelectorFromString(@"localRoutesByUniqueIdentifier:"),
			                     3u,
			                     "v",
			                     "@?",
			                     NULL,
			                     NULL,
			                     (IMP)hook_csd_local_routes,
			                     (IMP *)&orig_csd_local_routes);
			(void)swizzle_if_sig(
			    csdCtrl,
			    NSSelectorFromString(@"pickLocalRouteWithUniqueIdentifier:shouldWaitUntilAvailable:routeSelectionProvenance:"),
			    5u,
			    "v",
			    "@",
			    "Bc",
			    "qQlLiI",
			    (IMP)hook_csd_pick_local_route_uid_wait,
			    (IMP *)&orig_csd_pick_local_route_uid_wait);
		}
		Class tuRouteCtrl = NSClassFromString(@"TURouteController");
		if (tuRouteCtrl) {
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"routesByUniqueIdentifier"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_routes_dict, (IMP *)&orig_tu_routes_dict);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"routes"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_routes_arr, (IMP *)&orig_tu_routes_arr);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"pickedRoute"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_picked_route, (IMP *)&orig_tu_picked_route);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"receiverRoute"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_receiver_route, (IMP *)&orig_tu_receiver_route);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"speakerRoute"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_speaker_route, (IMP *)&orig_tu_speaker_route);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"fetchRoutesSynchronously"), 2u, "@", NULL, NULL, NULL, (IMP)hook_tu_fetch_routes_sync, (IMP *)&orig_tu_fetch_routes_sync);
			(void)swizzle_if_sig(
			    tuRouteCtrl, NSSelectorFromString(@"pickRoute:"), 3u, "v", "@", NULL, NULL, (IMP)hook_tu_pick_route, (IMP *)&orig_tu_pick_route);
			(void)swizzle_if_sig(tuRouteCtrl,
			                     NSSelectorFromString(@"pickRoute:routeSelectionProvenance:"),
			                     4u,
			                     "v",
			                     "@",
			                     "qQlLiI",
			                     NULL,
			                     (IMP)hook_tu_pick_route_prov,
			                     (IMP *)&orig_tu_pick_route_prov);
			(void)swizzle_if_sig(tuRouteCtrl,
			                     NSSelectorFromString(@"pickRouteWithUniqueIdentifier:"),
			                     3u,
			                     "v",
			                     "@",
			                     NULL,
			                     NULL,
			                     (IMP)hook_tu_pick_route_uid,
			                     (IMP *)&orig_tu_pick_route_uid);
			(void)swizzle_if_sig(tuRouteCtrl,
			                     NSSelectorFromString(@"pickRouteWithUniqueIdentifier:routeSelectionProvenance:"),
			                     4u,
			                     "v",
			                     "@",
			                     "qQlLiI",
			                     NULL,
			                     (IMP)hook_tu_pick_route_uid_prov,
			                     (IMP *)&orig_tu_pick_route_uid_prov);
		}
		Class csdRouteCtrl = NSClassFromString(@"CSDRouteController");
		if (csdRouteCtrl) {
			(void)swizzle_if_sig(
			    csdRouteCtrl, NSSelectorFromString(@"routesByUniqueIdentifier"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csd_routes_dict, (IMP *)&orig_csd_routes_dict);
			(void)swizzle_if_sig(
			    csdRouteCtrl, NSSelectorFromString(@"routes"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csd_routes_arr, (IMP *)&orig_csd_routes_arr);
			(void)swizzle_if_sig(
			    csdRouteCtrl, NSSelectorFromString(@"pickedRoute"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csd_picked_route, (IMP *)&orig_csd_picked_route);
			(void)swizzle_if_sig(
			    csdRouteCtrl, NSSelectorFromString(@"pickRoute:"), 3u, "v", "@", NULL, NULL, (IMP)hook_csd_pick_route, (IMP *)&orig_csd_pick_route);
			(void)swizzle_if_sig(csdRouteCtrl,
			                     NSSelectorFromString(@"pickRoute:error:"),
			                     4u,
			                     "Bc",
			                     "@",
			                     "^",
			                     NULL,
			                     (IMP)hook_csd_pick_route_err,
			                     (IMP *)&orig_csd_pick_route_err);
			(void)swizzle_if_sig(
			    csdRouteCtrl,
			    NSSelectorFromString(@"pickRouteWithUniqueIdentifier:shouldWaitUntilAvailable:routeSelectionProvenance:"),
			    5u,
			    "v",
			    "@",
			    "Bc",
			    "qQlLiI",
			    (IMP)hook_csd_pick_route_uid_wait,
			    (IMP *)&orig_csd_pick_route_uid_wait);
		}
		Class csdRouteMgr = NSClassFromString(@"CSDRouteManager");
		if (csdRouteMgr) {
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"routesByUniqueIdentifier"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csdmgr_routes_dict, (IMP *)&orig_csdmgr_routes_dict);
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"routes"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csdmgr_routes_arr, (IMP *)&orig_csdmgr_routes_arr);
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"audioRoutes"), 2u, "@", NULL, NULL, NULL, (IMP)hook_csdmgr_audio_routes, (IMP *)&orig_csdmgr_audio_routes);
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"isReceiverRouteAvailable"), 2u, "Bc", NULL, NULL, NULL, (IMP)hook_csdmgr_route_avail, (IMP *)&orig_csdmgr_recv_avail);
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"isSpeakerRouteAvailable"), 2u, "Bc", NULL, NULL, NULL, (IMP)hook_csdmgr_route_avail, (IMP *)&orig_csdmgr_spk_avail);
			(void)swizzle_if_sig(
			    csdRouteMgr, NSSelectorFromString(@"pickRoute:"), 3u, "v", "@", NULL, NULL, (IMP)hook_csdmgr_pick_route, (IMP *)&orig_csdmgr_pick_route);
			(void)swizzle_if_sig(csdRouteMgr,
			                     NSSelectorFromString(@"pickRoute:error:"),
			                     4u,
			                     "Bc",
			                     "@",
			                     "^",
			                     NULL,
			                     (IMP)hook_csdmgr_pick_route_err,
			                     (IMP *)&orig_csdmgr_pick_route_err);
		}
	}
	if (g_proc_kind == CELLVOICE_PROCESS_MOBILEPHONE) {
		Class uiApp = NSClassFromString(@"UIApplication");
		if (uiApp) {
			(void)swizzle_if_present(
			    uiApp,
			    NSSelectorFromString(@"openURL:options:completionHandler:"),
			    (IMP)hook_uiapp_open_url,
			    (IMP *)&orig_uiapp_open_url);
		}
		Class fbsSvc = NSClassFromString(@"FBSSystemService");
		if (!fbsSvc) {
			(void)dlopen("/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices",
			             RTLD_LAZY | RTLD_LOCAL);
			fbsSvc = NSClassFromString(@"FBSSystemService");
		}
		if (fbsSvc) {
			(void)swizzle_if_present(
			    fbsSvc,
			    NSSelectorFromString(@"openApplication:options:withResult:"),
			    (IMP)hook_fbs_open_app,
			    (IMP *)&orig_fbs_open_app);
			(void)swizzle_if_present(
			    fbsSvc,
			    NSSelectorFromString(@"openApplication:options:clientPort:withResult:"),
			    (IMP)hook_fbs_open_app_port,
			    (IMP *)&orig_fbs_open_app_port);
			(void)swizzle_if_present(
			    fbsSvc,
			    NSSelectorFromString(@"openApplication:withOptions:clientHandle:completion:"),
			    (IMP)hook_fbs_open_app_handle,
			    (IMP *)&orig_fbs_open_app_handle);
			(void)swizzle_if_present(
			    fbsSvc,
			    NSSelectorFromString(@"canOpenApplication:reason:"),
			    (IMP)hook_fbs_can_open_app,
			    (IMP *)&orig_fbs_can_open_app);
		}
	}
}

__attribute__((constructor))
static void
oneios_cellvoice_init(void)
{
	const char *prog = getprogname();
	int kind = cellvoice_classify_process(prog);
	if (kind == CELLVOICE_PROCESS_IGNORE) {
		return;
	}

	char bootargs[1024];
	if (!read_bootargs(bootargs, sizeof(bootargs))) {
		bootargs[0] = '\0';
	}
	bool dt_flag = read_xnuhost_dt_u32_flag("cell-voice");
	const char *dyld_insert = getenv("DYLD_INSERT_LIBRARIES");

	if (!cellvoice_should_activate(bootargs, dt_flag, dyld_insert)) {
		return;
	}

	g_proc_kind = kind;
	g_silent_test_flag = cellvoice_silent_test_requested(bootargs);
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellvoice: init proc=%{public}s dt=%d silent=%d",
	       prog ? prog : "?",
	       dt_flag ? 1 : 0,
	       g_silent_test_flag ? 1 : 0);

	install_telephony_hooks();
	if (cellvoice_is_daemon()) {
		[[OneiOSCallVoiceBridge sharedBridge] start];
	}
}
