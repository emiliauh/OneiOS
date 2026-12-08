/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest CallKit + TelephonyUtilities voice bridge (liboneios-cellvoice.dylib, arm64e iOS 27).
 *
 * Opt-in gated strictly by `oneios-cell-voice=1` boot-arg, DT `/chosen/xnuhost/cell-voice == 1`, or
 * `DYLD_INSERT_LIBRARIES` naming `liboneios-cellvoice.dylib` (always disabled by `oneios-cell-voice=0` or
 * `oneios-cell=0`). Only activates inside `callservicesd` or `MobilePhone`; completely inert elsewhere.
 *
 * Transport: `/dev/oneios-cell-voice` `read()`/`write()` of 2056-byte `struct ob_cell_ipc_frame`
 * (`OB_CELL_VOICE_CMD`, `OB_CELL_VOICE_EVENT`, `OB_CELL_VOICE_IMS_STATUS`) with `O_NONBLOCK` + `poll()`.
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
#import <poll.h>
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

@interface OneiOSCallRecord : NSObject
@property(nonatomic, assign) uint32_t callId;
@property(nonatomic, strong) NSUUID *uuid;
@property(nonatomic, assign) uint8_t lastState;
@property(nonatomic, assign) BOOL outgoing;
@property(nonatomic, assign) BOOL reportedConnecting;
@property(nonatomic, assign) BOOL reportedConnected;
@end

@implementation OneiOSCallRecord
@end

@interface OneiOSCallVoiceBridge : NSObject <CXProviderDelegate>
@property(nonatomic, strong) CXProvider *provider;
@property(nonatomic, strong) CXCallController *callController;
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
- (BOOL)requestHangupAll;
- (BOOL)requestHold:(BOOL)hold;
- (BOOL)requestMute:(BOOL)muted;
- (BOOL)requestDtmfDigit:(char)digit;
@end

static void *voice_reader_entry(void *ctx);

@implementation OneiOSCallVoiceBridge {
	pthread_mutex_t _fdLock;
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
		_queue = dispatch_queue_create("com.oneios.cellvoice", DISPATCH_QUEUE_SERIAL);
		_callsById = [NSMutableDictionary dictionary];
		_callsByUUID = [NSMutableDictionary dictionary];
		_devFd = -1;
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
	[_provider invalidate];
}

- (int)ensureDeviceOpenLocked
{
	if (_stopping) {
		errno = ENXIO;
		return -1;
	}
	if (_devFd >= 0) {
		return _devFd;
	}
	int fd = open(ONEIOS_CELL_VOICE_DEV, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0 && (errno == EACCES || errno == EPERM)) {
		fd = open(ONEIOS_CELL_VOICE_DEV, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	}
	if (fd < 0) {
		return -1;
	}
	_devFd = fd;
	return _devFd;
}

- (void)startReaderOnceLocked
{
	if (_readerStarted || _stopping || _devFd < 0) {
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

		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, -1);
		if (pr < 0) {
			if (errno == EINTR) {
				continue;
			}
			os_log(OS_LOG_DEFAULT, "oneios-cellvoice: poll failed errno=%d", errno);
			closeFd = fd;
			break;
		}
		if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
			os_log(OS_LOG_DEFAULT, "oneios-cellvoice: poll revents=0x%x closing reader", (unsigned)pfd.revents);
			closeFd = fd;
			break;
		}
		if ((pfd.revents & POLLIN) == 0) {
			continue;
		}

		bool fatal = false;
		for (int iter = 0; iter < 32; iter++) {
			struct ob_cell_ipc_frame frame;
			ssize_t n = read(fd, &frame, sizeof(frame));
			if (n < 0) {
				if (errno == EINTR) {
					continue;
				}
				if (errno == EAGAIN || errno == EWOULDBLOCK) {
					break;
				}
				os_log(OS_LOG_DEFAULT, "oneios-cellvoice: read failed errno=%d", errno);
				fatal = true;
				break;
			}
			if (n == 0) {
				fatal = true;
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
		if (fatal) {
			closeFd = fd;
			break;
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
	if (!cmd) {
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
	dispatch_async(_queue, ^{
		if (self.provider) {
			return;
		}
		CXProviderConfiguration *cfg = [[CXProviderConfiguration alloc] init];
		cfg.supportedHandleTypes = [NSSet setWithObject:@(CXHandleTypePhoneNumber)];
		cfg.supportsVideo = NO;
		cfg.maximumCallGroups = 2;
		cfg.maximumCallsPerCallGroup = 5;
		cfg.includesCallsInRecents = YES;

		self.provider = [[CXProvider alloc] initWithConfiguration:cfg];
		[self.provider setDelegate:self queue:self.queue];
		self.callController = [[CXCallController alloc] initWithQueue:self.queue];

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
		       "oneios-cellvoice: CallKit CXProvider ready (proc=%d dev_fd=%d silent=%d)",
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
	OneiOSCallRecord *rec = _callsById[key];

	if (ev->state == OB_CELL_CALL_INCOMING && !rec) {
		rec = [[OneiOSCallRecord alloc] init];
		rec.callId = ev->call_id;
		rec.uuid = [NSUUID UUID];
		rec.lastState = OB_CELL_CALL_INCOMING;
		rec.outgoing = NO;
		_callsById[key] = rec;
		_callsByUUID[rec.uuid] = rec;

		NSString *handleStr = ev->addr[0] ? [NSString stringWithUTF8String:(const char *)ev->addr] : @"Unknown";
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
		return;
	}

	if (!rec) {
		return;
	}
	rec.lastState = ev->state;

	if (ev->state == OB_CELL_CALL_ALERTING && rec.outgoing && !rec.reportedConnecting) {
		rec.reportedConnecting = YES;
		[_provider reportOutgoingCallWithUUID:rec.uuid startedConnectingAtDate:[NSDate date]];
	} else if (ev->state == OB_CELL_CALL_ACTIVE) {
		if (rec.outgoing && !rec.reportedConnected) {
			rec.reportedConnected = YES;
			[_provider reportOutgoingCallWithUUID:rec.uuid connectedAtDate:[NSDate date]];
		}
	} else if (ev->state == OB_CELL_CALL_ENDED || ev->state == OB_CELL_CALL_FAILED) {
		CXCallEndedReason reason = (CXCallEndedReason)cellvoice_cx_ended_reason(ev->state, ev->sip_code);
		[_provider reportCallWithUUID:rec.uuid endedAtDate:[NSDate date] reason:reason];
		[_callsById removeObjectForKey:key];
		[_callsByUUID removeObjectForKey:rec.uuid];
	}
}

- (BOOL)requestDialNumber:(NSString *)number
{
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
	[self start];
	dispatch_async(_queue, ^{
		NSUUID *uuid = [NSUUID UUID];
		CXHandle *handle = [[CXHandle alloc] initWithType:CXHandleTypePhoneNumber value:cleanStr];
		CXStartCallAction *action = [[CXStartCallAction alloc] initWithCallUUID:uuid handle:handle];
		action.video = NO;
		CXTransaction *tx = [[CXTransaction alloc] initWithAction:action];
		[self.callController requestTransaction:tx
		                             completion:^(NSError * _Nullable error) {
			                             if (error) {
				                             os_log(OS_LOG_DEFAULT,
				                                    "oneios-cellvoice: CXStartCallAction request failed: %{public}s",
				                                    error.localizedDescription.UTF8String);
			                             }
		                             }];
	});
	return YES;
}

- (BOOL)requestHangupAll
{
	dispatch_async(_queue, ^{
		for (NSUUID *uuid in [self.callsByUUID allKeys]) {
			CXEndCallAction *act = [[CXEndCallAction alloc] initWithCallUUID:uuid];
			CXTransaction *tx = [[CXTransaction alloc] initWithAction:act];
			[self.callController requestTransaction:tx completion:^(__unused NSError * _Nullable err) {}];
		}
	});
	return YES;
}

- (BOOL)requestHold:(BOOL)hold
{
	dispatch_async(_queue, ^{
		for (NSUUID *uuid in [self.callsByUUID allKeys]) {
			CXSetHeldCallAction *act = [[CXSetHeldCallAction alloc] initWithCallUUID:uuid onHold:hold];
			CXTransaction *tx = [[CXTransaction alloc] initWithAction:act];
			[self.callController requestTransaction:tx completion:^(__unused NSError * _Nullable err) {}];
		}
	});
	return YES;
}

- (BOOL)requestMute:(BOOL)muted
{
	dispatch_async(_queue, ^{
		for (NSUUID *uuid in [self.callsByUUID allKeys]) {
			CXSetMutedCallAction *act = [[CXSetMutedCallAction alloc] initWithCallUUID:uuid muted:muted];
			CXTransaction *tx = [[CXTransaction alloc] initWithAction:act];
			[self.callController requestTransaction:tx completion:^(__unused NSError * _Nullable err) {}];
		}
	});
	return YES;
}

- (BOOL)requestDtmfDigit:(char)digit
{
	NSString *d = [NSString stringWithFormat:@"%c", digit];
	dispatch_async(_queue, ^{
		for (NSUUID *uuid in [self.callsByUUID allKeys]) {
			CXPlayDTMFCallAction *act =
			    [[CXPlayDTMFCallAction alloc] initWithCallUUID:uuid
			                                            digits:d
			                                              type:CXPlayDTMFCallActionTypeSingleTone];
			CXTransaction *tx = [[CXTransaction alloc] initWithAction:act];
			[self.callController requestTransaction:tx completion:^(__unused NSError * _Nullable err) {}];
		}
	});
	return YES;
}

#pragma mark - CXProviderDelegate

- (void)providerDidReset:(CXProvider *)provider
{
	(void)provider;
	for (NSNumber *cid in [_callsById allKeys]) {
		struct ob_cell_voice_cmd cmd;
		cellvoice_cmd_init_op(
		    &cmd, [self nextCmdSeq], cid.unsignedIntValue, OB_CELL_VOICE_OP_HANGUP, _activeSlot, [self defaultCmdFlags], 0);
		(void)[self sendWireCommand:&cmd];
	}
	[_callsById removeAllObjects];
	[_callsByUUID removeAllObjects];
}

- (void)providerDidBegin:(CXProvider *)provider
{
	(void)provider;
	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: CXProvider did begin");
}

- (void)provider:(CXProvider *)provider performStartCallAction:(CXStartCallAction *)action
{
	(void)provider;
	uint32_t callId = _nextLocalCallId++;
	OneiOSCallRecord *rec = [[OneiOSCallRecord alloc] init];
	rec.callId = callId;
	rec.uuid = action.callUUID;
	rec.lastState = OB_CELL_CALL_DIALING;
	rec.outgoing = YES;
	_callsById[@(callId)] = rec;
	_callsByUUID[action.callUUID] = rec;

	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_dial(&cmd, [self nextCmdSeq], callId, _activeSlot, g_silent_test_flag, action.handle.value.UTF8String);
	(void)[self sendWireCommand:&cmd];
	memset(&cmd, 0, sizeof(cmd));

	os_log(OS_LOG_DEFAULT, "oneios-cellvoice: performStartCallAction call=%u silent=%d", callId, g_silent_test_flag ? 1 : 0);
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
		[_callsById removeObjectForKey:@(rec.callId)];
		[_callsByUUID removeObjectForKey:action.callUUID];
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
typedef void (*DisconnectCallIMP)(id, SEL, id);
typedef void (*VoidObjIMP)(id, SEL, id);
typedef void (*OpenURLIMP)(id, SEL, id, id, id);

static DialReqWithCompIMP orig_tu_dial_comp = NULL;
static DialReqWithCompIMP orig_tu_dial_reply = NULL;
static DisconnectCallIMP orig_tu_disconnect = NULL;
static VoidObjIMP orig_tu_hold = NULL;
static VoidObjIMP orig_tu_unhold = NULL;
static OpenURLIMP orig_uiapp_open_url = NULL;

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
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: intercepted TUCallCenter dialWithRequest (len=%lu)", (unsigned long)num.length);
		[[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num];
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
		os_log(OS_LOG_DEFAULT, "oneios-cellvoice: intercepted TUCallCenter dialWithRequest:reply: (len=%lu)", (unsigned long)num.length);
		[[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:num];
	}
	if (orig_tu_dial_reply) {
		return orig_tu_dial_reply(self_obj, _cmd, req, reply);
	}
	return nil;
}

static void
hook_tu_disconnect(id self_obj, SEL _cmd, id call)
{
	[[OneiOSCallVoiceBridge sharedBridge] requestHangupAll];
	if (orig_tu_disconnect) {
		orig_tu_disconnect(self_obj, _cmd, call);
	}
}

static void
hook_tu_hold(id self_obj, SEL _cmd, id call)
{
	[[OneiOSCallVoiceBridge sharedBridge] requestHold:YES];
	if (orig_tu_hold) {
		orig_tu_hold(self_obj, _cmd, call);
	}
}

static void
hook_tu_unhold(id self_obj, SEL _cmd, id call)
{
	[[OneiOSCallVoiceBridge sharedBridge] requestHold:NO];
	if (orig_tu_unhold) {
		orig_tu_unhold(self_obj, _cmd, call);
	}
}

static void
hook_uiapp_open_url(id self_obj, SEL _cmd, id url, id opts, id comp)
{
	@try {
		if ([url isKindOfClass:[NSURL class]]) {
			NSURL *nsurl = (NSURL *)url;
			NSString *scheme = nsurl.scheme.lowercaseString;
			if ([scheme isEqualToString:@"tel"] || [scheme isEqualToString:@"telprompt"]) {
				os_log(OS_LOG_DEFAULT, "oneios-cellvoice: intercepted MobilePhone tel: URL open");
				[[OneiOSCallVoiceBridge sharedBridge] requestDialNumber:nsurl.absoluteString];
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	if (orig_uiapp_open_url) {
		orig_uiapp_open_url(self_obj, _cmd, url, opts, comp);
	}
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
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"holdCall:"), (IMP)hook_tu_hold, (IMP *)&orig_tu_hold);
		(void)swizzle_if_present(
		    tuCenter, NSSelectorFromString(@"unholdCall:"), (IMP)hook_tu_unhold, (IMP *)&orig_tu_unhold);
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
	[[OneiOSCallVoiceBridge sharedBridge] start];
}
