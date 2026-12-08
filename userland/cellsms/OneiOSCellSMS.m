/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 guest SMS bridge dylib (liboneios-cellsms.dylib, arm64e iOS 27).
 *
 * Opt-in activation:
 *   - Processes: `imagent` (full SMS TX/RX + capability hooks) and `MobileSMS` (SMS capability hooks).
 *   - Gate: disabled by `oneios-cell=0` or `oneios-cell-sms=0`; enabled by `oneios-cell-sms=1` boot-arg,
 *     DT `/chosen/xnuhost/cell-sms == 1`, `ONEIOS_CELL_SMS=1`, or `DYLD_INSERT_LIBRARIES` naming
 *     `liboneios-cellsms.dylib`. Stays inert when `/dev/oneios-cell-sms` is unavailable.
 *
 * Privacy invariant: NEVER logs phone numbers, MSISDNs, SMS bodies, ICCID, or IMSI in `os_log`.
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
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "cellsms_map.h"

static int g_proc_kind = CELLSMS_PROCESS_IGNORE;
static atomic_uint g_next_seq = 1;
static atomic_uint g_hooks_mask = 0;
static atomic_bool g_dyld_dispatch_pending = false;

static pthread_mutex_t g_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_sms_fd = -1;
static BOOL g_reader_started = NO;

static pthread_mutex_t g_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSNumber *, void (^)(struct ob_cell_sms_tx_result)> *g_tx_callbacks = nil;

static _Thread_local int tls_in_im_send = 0;
static _Thread_local int tls_ct_send_triggered = 0;

/* ---- Boot-args, DT `/chosen/xnuhost/cell-sms`, and cell state helpers ---- */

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
sms_device_available(void)
{
	if (access(ONEIOS_CELLSMS_DEV_PATH, F_OK) == 0) {
		return true;
	}
	struct ob_cell_state st;
	return read_cell_state(&st);
}

/* ---- CoreTelephony notification symbol resolution ---- */

static NSString *
ct_symbol_or_fallback(const char *sym, NSString *fallback)
{
	NSString *__strong *ptr = (NSString *__strong *)dlsym(RTLD_DEFAULT, sym);
	if (ptr && *ptr) {
		return *ptr;
	}
	return fallback;
}

static void
post_ct_send_notification(uint32_t tracking_id, const struct ob_cell_sms_tx_result *res)
{
	NSString *notifName = (res && res->ok != 0u)
	    ? ct_symbol_or_fallback("kCTMessageSentNotification", @"kCTMessageSentNotification")
	    : ct_symbol_or_fallback("kCTMessageSendErrorNotification", @"kCTMessageSendErrorNotification");
	NSString *idKey = ct_symbol_or_fallback("kCTMessageIdKey", @"kCTMessageIdKey");
	NSString *errKey = ct_symbol_or_fallback("kCTMessageSendErrorKey", @"kCTMessageSendErrorKey");

	NSMutableDictionary *info = [NSMutableDictionary dictionaryWithCapacity:2];
	info[idKey] = @(tracking_id);
	if (res && res->ok == 0u) {
		info[errKey] = @(res->error_code != 0 ? res->error_code : 1);
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		[[NSNotificationCenter defaultCenter] postNotificationName:notifName object:nil userInfo:info];
	});
}

static void
post_ct_received_notification(uint32_t msg_id)
{
	NSString *notifName = ct_symbol_or_fallback("kCTMessageReceivedNotification", @"kCTMessageReceivedNotification");
	NSString *idKey = ct_symbol_or_fallback("kCTMessageIdKey", @"kCTMessageIdKey");
	NSDictionary *info = @{ idKey : @(msg_id) };
	dispatch_async(dispatch_get_main_queue(), ^{
		[[NSNotificationCenter defaultCenter] postNotificationName:notifName object:nil userInfo:info];
	});
}

/* ---- /dev/oneios-cell-sms I/O & background reader thread (imagent only) ---- */

static int
ensure_sms_fd_locked(void)
{
	if (g_sms_fd >= 0) {
		return g_sms_fd;
	}
	int fd = open(ONEIOS_CELLSMS_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		os_log(OS_LOG_DEFAULT, "oneios-cellsms: open(%s) failed errno=%d", ONEIOS_CELLSMS_DEV_PATH, errno);
		return -1;
	}
	g_sms_fd = fd;
	return g_sms_fd;
}

static bool
write_full_frame(int fd, const struct ob_cell_ipc_frame *frame)
{
	const uint8_t *p = (const uint8_t *)frame;
	size_t rem = sizeof(*frame);
	while (rem > 0) {
		ssize_t n = write(fd, p, rem);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		p += (size_t)n;
		rem -= (size_t)n;
	}
	return true;
}

static bool
read_full_frame(int fd, struct ob_cell_ipc_frame *frame)
{
	uint8_t *p = (uint8_t *)frame;
	size_t rem = sizeof(*frame);
	errno = 0;
	while (rem > 0) {
		ssize_t n = read(fd, p, rem);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			errno = 0;
			return false;
		}
		p += (size_t)n;
		rem -= (size_t)n;
	}
	return true;
}

static void start_sms_reader_once_locked(void);

static void
dispatch_tx_async(
    NSString *addr, NSString *body, uint8_t slot, uint8_t flags, void (^completion)(struct ob_cell_sms_tx_result))
{
	uint32_t seq = atomic_fetch_add(&g_next_seq, 1u);
	if (seq == 0u) {
		seq = atomic_fetch_add(&g_next_seq, 1u);
	}

	struct ob_cell_sms_tx_result fail_res;
	memset(&fail_res, 0, sizeof(fail_res));
	fail_res.seq = seq;
	fail_res.error_code = EIO;
	fail_res.message_ref = -1;

	const char *addr_c = addr ? [addr UTF8String] : NULL;
	const char *body_c = body ? [body UTF8String] : NULL;
	struct ob_cell_ipc_frame frame;
	if (!cellsms_pack_tx_frame(&frame, seq, slot, flags, addr_c, body_c)) {
		fail_res.error_code = EINVAL;
		os_log(OS_LOG_DEFAULT, "oneios-cellsms: tx seq=%u invalid addr/body rejected", seq);
		if (completion) {
			completion(fail_res);
		}
		return;
	}

	const struct ob_cell_sms_tx *tx_hdr = (const struct ob_cell_sms_tx *)frame.payload;
	uint16_t addr_len = tx_hdr->addr_len;
	uint16_t body_len = tx_hdr->body_len;

	if (completion) {
		pthread_mutex_lock(&g_tx_lock);
		if (!g_tx_callbacks) {
			g_tx_callbacks = [NSMutableDictionary dictionary];
		}
		g_tx_callbacks[@(seq)] = [completion copy];
		pthread_mutex_unlock(&g_tx_lock);
	}

	pthread_mutex_lock(&g_fd_lock);
	int fd = ensure_sms_fd_locked();
	if (fd >= 0) {
		start_sms_reader_once_locked();
	}
	bool ok = (fd >= 0) && write_full_frame(fd, &frame);
	int werr = ok ? 0 : errno;
	pthread_mutex_unlock(&g_fd_lock);

	if (!ok) {
		void (^removed)(struct ob_cell_sms_tx_result) = nil;
		if (completion) {
			pthread_mutex_lock(&g_tx_lock);
			removed = g_tx_callbacks[@(seq)];
			[g_tx_callbacks removeObjectForKey:@(seq)];
			pthread_mutex_unlock(&g_tx_lock);
		}
		fail_res.error_code = werr != 0 ? werr : EIO;
		os_log(OS_LOG_DEFAULT, "oneios-cellsms: tx write FAILED seq=%u errno=%d", seq, werr);
		if (removed) {
			removed(fail_res);
		}
		return;
	}

	os_log(OS_LOG_DEFAULT,
	       "oneios-cellsms: tx queued seq=%u slot=%u addr_len=%u body_len=%u",
	       seq,
	       (unsigned)slot,
	       (unsigned)addr_len,
	       (unsigned)body_len);
}

static BOOL
inject_incoming_sms_into_imagent(const struct ob_cell_sms_rx *rx)
{
	if (!rx || rx->addr_len == 0u) {
		return NO;
	}
	char addr_buf[OB_CELL_ADDR_MAX + 1];
	memcpy(addr_buf, rx->addr, rx->addr_len);
	addr_buf[rx->addr_len] = '\0';

	NSString *senderStr = [NSString stringWithUTF8String:addr_buf];
	NSString *bodyStr = [[NSString alloc] initWithBytes:rx->body length:rx->body_len encoding:NSUTF8StringEncoding];
	if (!bodyStr) {
		bodyStr = @"";
	}
	if (!senderStr || senderStr.length == 0) {
		return NO;
	}

	__block BOOL injected = NO;
	void (^work)(void) = ^{
		@try {
			Class svcCtrlCls = NSClassFromString(@"IMDServiceController");
			Class acctCtrlCls = NSClassFromString(@"IMDAccountController");
			Class sessCls = NSClassFromString(@"IMDServiceSession");
			Class itemCls = NSClassFromString(@"IMMessageItem");

			id svcCtrl = (svcCtrlCls && [svcCtrlCls respondsToSelector:NSSelectorFromString(@"sharedController")])
			    ? ((id (*)(Class, SEL))objc_msgSend)(svcCtrlCls, NSSelectorFromString(@"sharedController"))
			    : nil;
			id smsService = (svcCtrl && [svcCtrl respondsToSelector:NSSelectorFromString(@"serviceWithName:")])
			    ? ((id (*)(id, SEL, NSString *))objc_msgSend)(svcCtrl, NSSelectorFromString(@"serviceWithName:"), @"SMS")
			    : nil;

			id acctCtrl = (acctCtrlCls && [acctCtrlCls respondsToSelector:NSSelectorFromString(@"sharedAccountController")])
			    ? ((id (*)(Class, SEL))objc_msgSend)(acctCtrlCls, NSSelectorFromString(@"sharedAccountController"))
			    : nil;
			id smsAccount = nil;
			if (acctCtrl && smsService && [acctCtrl respondsToSelector:NSSelectorFromString(@"accountsForService:")]) {
				NSArray *accts = ((id (*)(id, SEL, id))objc_msgSend)(
				    acctCtrl, NSSelectorFromString(@"accountsForService:"), smsService);
				smsAccount = accts.firstObject;
			}

			id session = nil;
			if (sessCls && smsService && [sessCls respondsToSelector:NSSelectorFromString(@"existingServiceSessionForService:")]) {
				session = ((id (*)(Class, SEL, id))objc_msgSend)(
				    sessCls, NSSelectorFromString(@"existingServiceSessionForService:"), smsService);
			}
			if (!session && acctCtrl && smsAccount && [acctCtrl respondsToSelector:NSSelectorFromString(@"sessionForAccount:")]) {
				session = ((id (*)(id, SEL, id))objc_msgSend)(
				    acctCtrl, NSSelectorFromString(@"sessionForAccount:"), smsAccount);
			}
			if (!session && sessCls && [sessCls respondsToSelector:NSSelectorFromString(@"allServiceSessions")]) {
				NSArray *allSess = ((id (*)(Class, SEL))objc_msgSend)(sessCls, NSSelectorFromString(@"allServiceSessions"));
				for (id cand in allSess) {
					if ([cand respondsToSelector:NSSelectorFromString(@"service")]) {
						id svc = ((id (*)(id, SEL))objc_msgSend)(cand, NSSelectorFromString(@"service"));
						if ([svc respondsToSelector:NSSelectorFromString(@"internalName")]) {
							NSString *nm = ((id (*)(id, SEL))objc_msgSend)(svc, NSSelectorFromString(@"internalName"));
							if ([nm isEqualToString:@"SMS"]) {
								session = cand;
								break;
							}
						}
					}
				}
			}

			if (!itemCls) {
				return;
			}
			NSDate *msgTime = (rx->timestamp_ms > 0)
			    ? [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)rx->timestamp_ms / 1000.0]
			    : [NSDate date];
			NSString *guid = [NSString stringWithFormat:@"oneios-sms-%u-%llu",
			                  rx->msg_id,
			                  (unsigned long long)rx->timestamp_ms];
			NSAttributedString *attrBody = [[NSAttributedString alloc] initWithString:bodyStr];
			/* IMMessageItem flags: bit 0 = isFinished, bit 12 = isDelivered, bit 2 = 0 (incoming), bit 13 = 0 (unread). */
			unsigned long long flags = 0x1001ULL;

			id item = nil;
			SEL initSel = NSSelectorFromString(
			    @"initWithSender:time:body:attributes:fileTransferGUIDs:flags:error:guid:threadIdentifier:");
			if ([itemCls instancesRespondToSelector:initSel]) {
				item = ((id (*)(id, SEL, id, id, id, id, id, unsigned long long, id, id, id))objc_msgSend)(
				    [itemCls alloc], initSel, senderStr, msgTime, attrBody, nil, nil, flags, nil, guid, nil);
			}
			if (!item) {
				return;
			}
			if ([item respondsToSelector:NSSelectorFromString(@"setPlainBody:")]) {
				((void (*)(id, SEL, NSString *))objc_msgSend)(item, NSSelectorFromString(@"setPlainBody:"), bodyStr);
			}
			if ([item respondsToSelector:NSSelectorFromString(@"setHandle:")]) {
				((void (*)(id, SEL, NSString *))objc_msgSend)(item, NSSelectorFromString(@"setHandle:"), senderStr);
			}
			if ([item respondsToSelector:NSSelectorFromString(@"setService:")]) {
				((void (*)(id, SEL, NSString *))objc_msgSend)(item, NSSelectorFromString(@"setService:"), @"SMS");
			}
			NSString *acctID = (smsAccount && [smsAccount respondsToSelector:NSSelectorFromString(@"accountID")])
			    ? ((id (*)(id, SEL))objc_msgSend)(smsAccount, NSSelectorFromString(@"accountID"))
			    : @"SMS";
			if (acctID && [item respondsToSelector:NSSelectorFromString(@"setAccountID:")]) {
				((void (*)(id, SEL, NSString *))objc_msgSend)(item, NSSelectorFromString(@"setAccountID:"), acctID);
			}
			if ([item respondsToSelector:NSSelectorFromString(@"setAccount:")]) {
				((void (*)(id, SEL, NSString *))objc_msgSend)(item, NSSelectorFromString(@"setAccount:"), acctID);
			}

			if (session) {
				SEL chatSel = NSSelectorFromString(@"chatForChatIdentifier:style:account:updatingAccount:");
				if ([session respondsToSelector:chatSel]) {
					(void)((id (*)(id, SEL, id, unsigned char, id, BOOL))objc_msgSend)(
					    session, chatSel, senderStr, (unsigned char)'-', smsAccount, YES);
				}
				SEL recvSel = NSSelectorFromString(@"didReceiveMessage:forChat:style:account:fromIDSID:");
				SEL recvMultiSel = NSSelectorFromString(@"didReceiveMessages:forChat:style:account:fromIDSID:completion:");
				if ([session respondsToSelector:recvSel]) {
					((void (*)(id, SEL, id, id, unsigned char, id, id))objc_msgSend)(
					    session, recvSel, item, senderStr, (unsigned char)'-', smsAccount, nil);
					injected = YES;
				} else if ([session respondsToSelector:recvMultiSel]) {
					((void (*)(id, SEL, id, id, unsigned char, id, id, id))objc_msgSend)(
					    session, recvMultiSel, @[ item ], senderStr, (unsigned char)'-', smsAccount, nil, nil);
					injected = YES;
				}
			}

			if (!injected) {
				Class storeCls = NSClassFromString(@"IMDMessageStore");
				Class regCls = NSClassFromString(@"IMDChatRegistry");
				id store = (storeCls && [storeCls respondsToSelector:NSSelectorFromString(@"sharedInstance")])
				    ? ((id (*)(Class, SEL))objc_msgSend)(storeCls, NSSelectorFromString(@"sharedInstance"))
				    : nil;
				id reg = (regCls && [regCls respondsToSelector:NSSelectorFromString(@"sharedInstance")])
				    ? ((id (*)(Class, SEL))objc_msgSend)(regCls, NSSelectorFromString(@"sharedInstance"))
				    : nil;
				SEL storeSel = NSSelectorFromString(@"storeMessage:forceReplace:modifyError:modifyFlags:flagMask:");
				if (store && [store respondsToSelector:storeSel]) {
					id stored = ((id (*)(id, SEL, id, BOOL, BOOL, BOOL, unsigned long long))objc_msgSend)(
					    store, storeSel, item, NO, NO, NO, 0ULL);
					if (stored) {
						injected = YES;
					}
				}
				if (injected && reg) {
					SEL existSel = NSSelectorFromString(@"existingSMSChatForID:");
					id chat = [reg respondsToSelector:existSel]
					    ? ((id (*)(id, SEL, id))objc_msgSend)(reg, existSel, senderStr)
					    : nil;
					SEL addSel = NSSelectorFromString(@"addMessageWithGUID:toChat:");
					if (chat && [reg respondsToSelector:addSel]) {
						((void (*)(id, SEL, id, id))objc_msgSend)(reg, addSel, guid, chat);
					}
				}
			}
		} @catch (NSException *ex) {
			(void)ex;
			injected = NO;
		}
	};

	if (pthread_main_np() != 0) {
		work();
	} else {
		dispatch_sync(dispatch_get_main_queue(), work);
	}
	if (injected) {
		post_ct_received_notification(rx->msg_id);
	}
	return injected;
}

static void *
sms_reader_main(void *ctx)
{
	(void)ctx;
	int close_fd = -1;
	for (;;) {
		pthread_mutex_lock(&g_fd_lock);
		int fd = ensure_sms_fd_locked();
		pthread_mutex_unlock(&g_fd_lock);
		if (fd < 0) {
			break;
		}

		/* Blocking read() sleeps in kernel msleep("ocipcrd") with zero CPU (avoiding SYS_poll sandbox deny). */
		struct ob_cell_ipc_frame frame;
		if (!read_full_frame(fd, &frame)) {
			int rerr = errno;
			if (rerr == EAGAIN || rerr == EWOULDBLOCK) {
				os_log(OS_LOG_DEFAULT,
				       "oneios-cellsms: read returned EAGAIN/EWOULDBLOCK on blocking fd (errno=%d); stopping reader",
				       rerr);
				break;
			}
			os_log(OS_LOG_DEFAULT, "oneios-cellsms: reader stopping (errno=%d)", rerr);
			close_fd = fd;
			break;
		}

		struct ob_cell_sms_tx_result tx_res;
		struct ob_cell_sms_rx rx_msg;
		if (cellsms_unpack_tx_result(&frame, &tx_res)) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellsms: tx result seq=%u ok=%u err=%d ref=%d transport=%u",
			       tx_res.seq,
			       (unsigned)tx_res.ok,
			       tx_res.error_code,
			       tx_res.message_ref,
			       (unsigned)tx_res.transport);
			void (^cb)(struct ob_cell_sms_tx_result) = nil;
			pthread_mutex_lock(&g_tx_lock);
			if (g_tx_callbacks) {
				cb = g_tx_callbacks[@(tx_res.seq)];
				[g_tx_callbacks removeObjectForKey:@(tx_res.seq)];
			}
			pthread_mutex_unlock(&g_tx_lock);
			if (cb) {
				dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
					cb(tx_res);
				});
			}
		} else if (cellsms_unpack_rx(&frame, &rx_msg)) {
			os_log(OS_LOG_DEFAULT,
			       "oneios-cellsms: rx msg_id=%u slot=%u addr_len=%u body_len=%u",
			       rx_msg.msg_id,
			       (unsigned)rx_msg.slot,
			       (unsigned)rx_msg.addr_len,
			       (unsigned)rx_msg.body_len);
			BOOL ok = inject_incoming_sms_into_imagent(&rx_msg);
			struct ob_cell_ipc_frame ack_frame;
			cellsms_pack_rx_ack_frame(&ack_frame, rx_msg.msg_id, ok ? true : false, OB_CELL_SMS_ACK_CAUSE_UNSPEC);
			pthread_mutex_lock(&g_fd_lock);
			int wfd = ensure_sms_fd_locked();
			if (wfd >= 0) {
				(void)write_full_frame(wfd, &ack_frame);
			}
			pthread_mutex_unlock(&g_fd_lock);
		}
	}

	pthread_mutex_lock(&g_fd_lock);
	g_reader_started = NO;
	if (close_fd >= 0 && g_sms_fd == close_fd) {
		close(g_sms_fd);
		g_sms_fd = -1;
	}
	pthread_mutex_unlock(&g_fd_lock);
	return NULL;
}

static void
start_sms_reader_once_locked(void)
{
	if (g_proc_kind != CELLSMS_PROCESS_IMAGENT) {
		return;
	}
	if (!g_reader_started && ensure_sms_fd_locked() >= 0) {
		pthread_t thr;
		if (pthread_create(&thr, NULL, sms_reader_main, NULL) == 0) {
			pthread_detach(thr);
			g_reader_started = YES;
		}
	}
}

static void
start_sms_reader_once(void)
{
	if (g_proc_kind != CELLSMS_PROCESS_IMAGENT) {
		return;
	}
	pthread_mutex_lock(&g_fd_lock);
	start_sms_reader_once_locked();
	pthread_mutex_unlock(&g_fd_lock);
}

/* ---- ObjC swizzle helper ---- */

static BOOL
cellsms_hook_instance(Class cls, SEL sel, IMP hookImp, IMP *origOut)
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
	Class sup = class_getSuperclass(cls);
	Method sm = sup ? class_getInstanceMethod(sup, sel) : NULL;
	if (m == sm) {
		const char *types = method_getTypeEncoding(m);
		if (class_addMethod(cls, sel, hookImp, types ? types : "v@:")) {
			*origOut = cur;
			return YES;
		}
	}
	*origOut = method_setImplementation(m, hookImp);
	return YES;
}

static BOOL
cellsms_hook_class(Class cls, SEL sel, IMP hookImp, IMP *origOut)
{
	if (!cls || !sel || !hookImp || !origOut) {
		return NO;
	}
	Class meta = object_getClass(cls);
	if (!meta) {
		return NO;
	}
	if (*origOut != NULL) {
		return YES;
	}
	Method m = class_getClassMethod(cls, sel);
	if (!m) {
		return NO;
	}
	IMP cur = method_getImplementation(m);
	if (cur == hookImp) {
		return YES;
	}
	*origOut = method_setImplementation(m, hookImp);
	return YES;
}

/* ---- Synthetic CoreTelephony subscription context (for CommCenter-noncellular) ---- */

static id
synthetic_subscription_context(void)
{
	static NSUUID *cachedUUID = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		cachedUUID = [NSUUID UUID];
	});

	Class ctxCls = NSClassFromString(@"CTXPCServiceSubscriptionContext");
	if (!ctxCls) {
		return nil;
	}
	uint8_t slot = current_active_slot();
	id ctx = nil;
	SEL initUuidSlot = NSSelectorFromString(@"initWithUUID:andSlot:");
	if ([ctxCls instancesRespondToSelector:initUuidSlot]) {
		ctx = ((id (*)(id, SEL, id, long))objc_msgSend)([ctxCls alloc], initUuidSlot, cachedUUID, (long)slot);
	} else {
		SEL initSlot = NSSelectorFromString(@"initWithSlot:");
		if ([ctxCls instancesRespondToSelector:initSlot]) {
			ctx = ((id (*)(id, SEL, long))objc_msgSend)([ctxCls alloc], initSlot, (long)slot);
		}
	}
	if (!ctx) {
		return nil;
	}
	@try {
		NSString *labelID = [NSString stringWithFormat:@"SIM%u", (unsigned)slot];
		if ([ctx respondsToSelector:NSSelectorFromString(@"setLabelID:")]) {
			((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setLabelID:"), labelID);
		}
		if ([ctx respondsToSelector:NSSelectorFromString(@"setIsSimPresent:")]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsSimPresent:"), YES);
		}
		if ([ctx respondsToSelector:NSSelectorFromString(@"setIsSimGood:")]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsSimGood:"), YES);
		}
		if ([ctx respondsToSelector:NSSelectorFromString(@"setIsSimHidden:")]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsSimHidden:"), NO);
		}
		if ([ctx respondsToSelector:NSSelectorFromString(@"setIsSimDataOnly:")]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsSimDataOnly:"), NO);
		}
		SEL setUserDataPref = NSSelectorFromString(@"setUserDataPreferred:");
		if ([ctx respondsToSelector:setUserDataPref]) {
			((void (*)(id, SEL, id))objc_msgSend)(ctx, setUserDataPref, @(YES));
		}
		SEL setUserDefVoice = NSSelectorFromString(@"setUserDefaultVoice:");
		if ([ctx respondsToSelector:setUserDefVoice]) {
			((void (*)(id, SEL, id))objc_msgSend)(ctx, setUserDefVoice, @(YES));
		}
		struct ob_cell_state st;
		if (read_cell_state(&st) && st.operator_name[0] != '\0') {
			NSString *op = [NSString stringWithUTF8String:st.operator_name];
			if (op && [ctx respondsToSelector:NSSelectorFromString(@"setLabel:")]) {
				((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setLabel:"), op);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return ctx;
}

static id
synthetic_subscription_info(void)
{
	Class infoCls = NSClassFromString(@"CTXPCServiceSubscriptionInfo");
	id ctx = synthetic_subscription_context();
	if (!infoCls || !ctx) {
		return nil;
	}
	id info = [[infoCls alloc] init];
	if (!info) {
		return nil;
	}
	NSArray *subs = @[ ctx ];
	@try {
		if ([info respondsToSelector:NSSelectorFromString(@"setSubscriptions:")]) {
			((void (*)(id, SEL, id))objc_msgSend)(info, NSSelectorFromString(@"setSubscriptions:"), subs);
		}
		if ([info respondsToSelector:NSSelectorFromString(@"setSubscriptionsInUse:")]) {
			((void (*)(id, SEL, id))objc_msgSend)(info, NSSelectorFromString(@"setSubscriptionsInUse:"), subs);
		}
		if ([info respondsToSelector:NSSelectorFromString(@"setSubscriptionsValid:")]) {
			((void (*)(id, SEL, id))objc_msgSend)(info, NSSelectorFromString(@"setSubscriptionsValid:"), subs);
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return info;
}

static id
synthetic_active_contexts(void)
{
	Class ctxsCls = NSClassFromString(@"CTXPCContexts");
	id ctx = synthetic_subscription_context();
	if (!ctxsCls || !ctx) {
		return nil;
	}
	id ctxs = [[ctxsCls alloc] init];
	if (!ctxs) {
		return nil;
	}
	NSArray *subs = @[ ctx ];
	@try {
		SEL setSubs = NSSelectorFromString(@"setSubscriptions:");
		if ([ctxs respondsToSelector:setSubs]) {
			((void (*)(id, SEL, id))objc_msgSend)(ctxs, setSubs, subs);
		}
		SEL setExisting = NSSelectorFromString(@"setExistingUserSubscriptions:");
		if ([ctxs respondsToSelector:setExisting]) {
			((void (*)(id, SEL, id))objc_msgSend)(ctxs, setExisting, subs);
		}
		id ctxUuid = [ctx respondsToSelector:NSSelectorFromString(@"uuid")]
		    ? ((id (*)(id, SEL))objc_msgSend)(ctx, NSSelectorFromString(@"uuid"))
		    : nil;
		if ([ctxUuid isKindOfClass:[NSUUID class]]) {
			SEL setVoice = NSSelectorFromString(@"setVoicePreferred:");
			if ([ctxs respondsToSelector:setVoice]) {
				((void (*)(id, SEL, id))objc_msgSend)(ctxs, setVoice, ctxUuid);
			}
			SEL setData = NSSelectorFromString(@"setDataPreferred:");
			if ([ctxs respondsToSelector:setData]) {
				((void (*)(id, SEL, id))objc_msgSend)(ctxs, setData, ctxUuid);
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return ctxs;
}

static BOOL
subscription_info_has_subs(id info)
{
	Class infoCls = NSClassFromString(@"CTXPCServiceSubscriptionInfo");
	BOOL isInfo = (info && infoCls && [info isKindOfClass:infoCls]) ? YES : NO;
	if (!isInfo) {
		return NO;
	}
	size_t subsCount = 0;
	@try {
		SEL subsSel = NSSelectorFromString(@"subscriptions");
		if ([info respondsToSelector:subsSel]) {
			id subs = ((id (*)(id, SEL))objc_msgSend)(info, subsSel);
			if ([subs isKindOfClass:[NSArray class]]) {
				subsCount = (size_t)[(NSArray *)subs count];
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
		return NO;
	}
	return cellsms_subscription_info_valid(true, subsCount) ? YES : NO;
}

static BOOL
active_contexts_has_subs(id ctxs)
{
	Class ctxsCls = NSClassFromString(@"CTXPCContexts");
	BOOL isCtxs = (ctxs && ctxsCls && [ctxs isKindOfClass:ctxsCls]) ? YES : NO;
	if (!isCtxs) {
		return NO;
	}
	size_t subsCount = 0;
	size_t existingCount = 0;
	@try {
		SEL subsSel = NSSelectorFromString(@"subscriptions");
		if ([ctxs respondsToSelector:subsSel]) {
			id subs = ((id (*)(id, SEL))objc_msgSend)(ctxs, subsSel);
			if ([subs isKindOfClass:[NSArray class]]) {
				subsCount = (size_t)[(NSArray *)subs count];
			}
		}
		SEL existingSel = NSSelectorFromString(@"existingUserSubscriptions");
		if ([ctxs respondsToSelector:existingSel]) {
			id existing = ((id (*)(id, SEL))objc_msgSend)(ctxs, existingSel);
			if ([existing isKindOfClass:[NSArray class]]) {
				existingCount = (size_t)[(NSArray *)existing count];
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
		return NO;
	}
	return cellsms_active_contexts_valid(true, subsCount, existingCount) ? YES : NO;
}

/* ---- Hooked CoreTelephonyClient selectors ---- */

static IMP orig_ct_getSubInfo = NULL;
static IMP orig_ct_getSubInfoCallback = NULL;
static IMP orig_ct_getActiveContexts = NULL;
static IMP orig_ct_getActiveContextsCallback = NULL;
static IMP orig_ct_getDefaultVoiceCtx = NULL;
static IMP orig_ct_getCurrentDataCtx = NULL;
static IMP orig_ct_getPreferredDataCtx = NULL;
static IMP orig_ct_getSmsReadyStateErr = NULL;
static IMP orig_ct_getSmsReadyStateComp = NULL;

static id
fallback_subscription_context(id res, NSError *__autoreleasing *err)
{
	if (!res) {
		id synth = synthetic_subscription_context();
		if (synth) {
			if (err) {
				*err = nil;
			}
			return synth;
		}
	}
	return res;
}

static id
hook_ct_getSubInfo(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id res = orig_ct_getSubInfo
	    ? ((id (*)(id, SEL, NSError *__autoreleasing *))orig_ct_getSubInfo)(self, _cmd, err)
	    : nil;
	if (!subscription_info_has_subs(res)) {
		id synth = synthetic_subscription_info();
		if (synth) {
			if (err) {
				*err = nil;
			}
			return synth;
		}
	}
	return res;
}

static void
hook_ct_getSubInfoCallback(id self, SEL _cmd, void (^comp)(id, NSError *))
{
	if (!orig_ct_getSubInfoCallback) {
		if (comp) {
			comp(synthetic_subscription_info(), nil);
		}
		return;
	}
	void (^wrapped)(id, NSError *) = ^(id info, NSError *err) {
		if (!subscription_info_has_subs(info)) {
			id synth = synthetic_subscription_info();
			if (synth && comp) {
				comp(synth, nil);
				return;
			}
		}
		if (comp) {
			comp(info, err);
		}
	};
	((void (*)(id, SEL, void (^)(id, NSError *)))orig_ct_getSubInfoCallback)(self, _cmd, wrapped);
}

static id
hook_ct_getActiveContexts(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id res = orig_ct_getActiveContexts
	    ? ((id (*)(id, SEL, NSError *__autoreleasing *))orig_ct_getActiveContexts)(self, _cmd, err)
	    : nil;
	Class ctxsCls = NSClassFromString(@"CTXPCContexts");
	if (!active_contexts_has_subs(res)) {
		id synth = synthetic_active_contexts();
		if (synth) {
			if (err) {
				*err = nil;
			}
			return synth;
		}
	}
	if (res && ctxsCls && ![res isKindOfClass:ctxsCls]) {
		if (err) {
			*err = nil;
		}
		return nil;
	}
	return res;
}

static void
hook_ct_getActiveContextsCallback(id self, SEL _cmd, void (^comp)(id, NSError *))
{
	if (!orig_ct_getActiveContextsCallback) {
		if (comp) {
			comp(synthetic_active_contexts(), nil);
		}
		return;
	}
	void (^wrapped)(id, NSError *) = ^(id ctxs, NSError *err) {
		if (!active_contexts_has_subs(ctxs)) {
			id synth = synthetic_active_contexts();
			if (synth && comp) {
				comp(synth, nil);
				return;
			}
		}
		if (comp) {
			comp(ctxs, err);
		}
	};
	((void (*)(id, SEL, void (^)(id, NSError *)))orig_ct_getActiveContextsCallback)(self, _cmd, wrapped);
}

static id
hook_ct_getDefaultVoiceCtx(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id res = orig_ct_getDefaultVoiceCtx
	    ? ((id (*)(id, SEL, NSError *__autoreleasing *))orig_ct_getDefaultVoiceCtx)(self, _cmd, err)
	    : nil;
	return fallback_subscription_context(res, err);
}

static id
hook_ct_getCurrentDataCtx(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id res = orig_ct_getCurrentDataCtx
	    ? ((id (*)(id, SEL, NSError *__autoreleasing *))orig_ct_getCurrentDataCtx)(self, _cmd, err)
	    : nil;
	return fallback_subscription_context(res, err);
}

static id
hook_ct_getPreferredDataCtx(id self, SEL _cmd, NSError *__autoreleasing *err)
{
	id res = orig_ct_getPreferredDataCtx
	    ? ((id (*)(id, SEL, NSError *__autoreleasing *))orig_ct_getPreferredDataCtx)(self, _cmd, err)
	    : nil;
	return fallback_subscription_context(res, err);
}

static id
hook_ct_getSmsReadyStateErr(id self, SEL _cmd, id ctx, NSError *__autoreleasing *err)
{
	id res = orig_ct_getSmsReadyStateErr
	    ? ((id (*)(id, SEL, id, NSError *__autoreleasing *))orig_ct_getSmsReadyStateErr)(self, _cmd, ctx, err)
	    : nil;
	if (!res || ![res boolValue]) {
		if (err) {
			*err = nil;
		}
		return @(YES);
	}
	return res;
}

static void
hook_ct_getSmsReadyStateComp(id self, SEL _cmd, id ctx, void (^comp)(id, NSError *))
{
	if (!orig_ct_getSmsReadyStateComp) {
		if (comp) {
			comp(@(YES), nil);
		}
		return;
	}
	void (^wrapped)(id, NSError *) = ^(id ready, NSError *err) {
		if ((!ready || ![ready boolValue] || err) && comp) {
			comp(@(YES), nil);
			return;
		}
		if (comp) {
			comp(ready, err);
		}
	};
	((void (*)(id, SEL, id, void (^)(id, NSError *)))orig_ct_getSmsReadyStateComp)(self, _cmd, ctx, wrapped);
}

/* ---- Hooked IMService / IMServiceImpl / IMSharedMessageSendingUtilities / IMCTSMSUtilities ---- */

static IMP orig_imServiceImpl_smsEnabled = NULL;
static IMP orig_imServiceImpl_sysSupportsSMS = NULL;
static IMP orig_imServiceImpl_supportsSMS = NULL;
static IMP orig_imServiceImpl_isEnabled = NULL;
static IMP orig_sendingUtil_canSendText = NULL;
static IMP orig_sendingUtil_privCanSendText = NULL;
static IMP orig_sendingUtil_hasSmsCap = NULL;
static IMP orig_sendingUtil_isMsgEnabled = NULL;
static IMP orig_ctSmsUtil_isDefaultApp = NULL;
static IMP orig_imAcctCtrl_activeSmsAcct = NULL;

static BOOL
is_sms_service_obj(id obj)
{
	if (!obj) {
		return NO;
	}
	if ([obj respondsToSelector:NSSelectorFromString(@"internalName")]) {
		NSString *nm = ((id (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(@"internalName"));
		if ([nm isEqualToString:@"SMS"]) {
			return YES;
		}
	}
	if ([obj respondsToSelector:NSSelectorFromString(@"name")]) {
		NSString *nm = ((id (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(@"name"));
		if ([nm isEqualToString:@"SMS"]) {
			return YES;
		}
	}
	return NO;
}

static BOOL
hook_ret_YES_class(Class self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

static BOOL
hook_ret_YES_inst(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

static BOOL
hook_imServiceImpl_isEnabled(id self, SEL _cmd)
{
	if (is_sms_service_obj(self)) {
		return YES;
	}
	return orig_imServiceImpl_isEnabled
	    ? ((BOOL (*)(id, SEL))orig_imServiceImpl_isEnabled)(self, _cmd)
	    : NO;
}

static id
hook_imAcctCtrl_activeSmsAcct(id self, SEL _cmd)
{
	id res = orig_imAcctCtrl_activeSmsAcct
	    ? ((id (*)(id, SEL))orig_imAcctCtrl_activeSmsAcct)(self, _cmd)
	    : nil;
	if (res) {
		return res;
	}
	@try {
		Class svcCls = NSClassFromString(@"IMService");
		id smsSvc = (svcCls && [svcCls respondsToSelector:NSSelectorFromString(@"smsService")])
		    ? ((id (*)(Class, SEL))objc_msgSend)(svcCls, NSSelectorFromString(@"smsService"))
		    : nil;
		if (smsSvc && [self respondsToSelector:NSSelectorFromString(@"accountsForService:")]) {
			NSArray *accts = ((id (*)(id, SEL, id))objc_msgSend)(
			    self, NSSelectorFromString(@"accountsForService:"), smsSvc);
			return accts.firstObject;
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	return nil;
}

/* ---- imagent capability & outgoing send hooks (CTMessageCenter + IMDTelephonyServiceSession / SMSServiceSession) ---- */

static IMP orig_imdSvc_supportsCap = NULL;
static IMP orig_imdAcct_isActive = NULL;
static IMP orig_telSess_canHandleSms = NULL;
static IMP orig_telSess_canLocalSend = NULL;
static IMP orig_telSess_canCallerSend = NULL;
static IMP orig_telSess_allowedToSend = NULL;
static IMP orig_telSess_smsEnabledCtx = NULL;
static IMP orig_telSess_isUsable = NULL;
static IMP orig_telSess_sendMessage = NULL;
static IMP orig_smsSess_allowedToSend = NULL;
static IMP orig_smsSess_sendMessage = NULL;

static IMP orig_ctmc_sendSmsText4 = NULL;
static IMP orig_ctmc_sendSmsText5 = NULL;
static IMP orig_ctmc_sendSmsTextId4 = NULL;
static IMP orig_ctmc_sendSmsTextId5 = NULL;
static IMP orig_ctmc_sendMsg = NULL;
static IMP orig_ctmc_sendMsgMore = NULL;
static IMP orig_ctmc_sendSmsMoreTrack = NULL;

struct oneios_ct_send_err {
	int32_t domain;
	int32_t error;
};

static BOOL
hook_imdSvc_supportsCap(id self, SEL _cmd, NSString *cap)
{
	if (orig_imdSvc_supportsCap && ((BOOL (*)(id, SEL, id))orig_imdSvc_supportsCap)(self, _cmd, cap)) {
		return YES;
	}
	if (is_sms_service_obj(self) && cap) {
		return YES;
	}
	return NO;
}

static BOOL
hook_imdAcct_isActive(id self, SEL _cmd)
{
	if (orig_imdAcct_isActive && ((BOOL (*)(id, SEL))orig_imdAcct_isActive)(self, _cmd)) {
		return YES;
	}
	if ([self respondsToSelector:NSSelectorFromString(@"service")]) {
		id svc = ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"service"));
		if (is_sms_service_obj(svc)) {
			return YES;
		}
	}
	return NO;
}

static BOOL
is_sms_session_obj(id session)
{
	if (!session) {
		return NO;
	}
	NSString *clsName = NSStringFromClass([session class]);
	if ([clsName containsString:@"SMS"]) {
		return YES;
	}
	if ([session respondsToSelector:NSSelectorFromString(@"service")]) {
		id svc = ((id (*)(id, SEL))objc_msgSend)(session, NSSelectorFromString(@"service"));
		if (is_sms_service_obj(svc)) {
			return YES;
		}
	}
	return NO;
}

static BOOL
hook_telSess_allowedToSend(id self, SEL _cmd, id msg, id chat)
{
	if (is_sms_session_obj(self)) {
		return YES;
	}
	return orig_telSess_allowedToSend
	    ? ((BOOL (*)(id, SEL, id, id))orig_telSess_allowedToSend)(self, _cmd, msg, chat)
	    : NO;
}

static BOOL
hook_smsSess_allowedToSend(id self, SEL _cmd, id msg, id chat)
{
	(void)msg;
	(void)chat;
	if (is_sms_session_obj(self)) {
		return YES;
	}
	return orig_smsSess_allowedToSend
	    ? ((BOOL (*)(id, SEL, id, id))orig_smsSess_allowedToSend)(self, _cmd, msg, chat)
	    : YES;
}

static uint32_t
submit_via_ct_center(NSString *toAddress, NSString *text, uint32_t *trackingIdOut)
{
	tls_ct_send_triggered = 1;
	uint32_t tid = atomic_fetch_add(&g_next_seq, 1u);
	if (tid == 0u) {
		tid = atomic_fetch_add(&g_next_seq, 1u);
	}
	if (trackingIdOut) {
		*trackingIdOut = tid;
	}
	dispatch_tx_async(toAddress, text, current_active_slot(), 0u, ^(struct ob_cell_sms_tx_result res) {
		post_ct_send_notification(tid, &res);
	});
	return tid;
}

static BOOL
extract_ctmessage_addr_text(id msg, NSString **addrOut, NSString **textOut)
{
	if (!msg) {
		return NO;
	}
	NSString *toAddr = nil;
	NSString *bodyText = nil;
	@try {
		if ([msg respondsToSelector:NSSelectorFromString(@"recipients")]) {
			NSArray *recips = ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"recipients"));
			id first = recips.firstObject;
			if ([first isKindOfClass:[NSString class]]) {
				toAddr = (NSString *)first;
			} else if ([first respondsToSelector:NSSelectorFromString(@"digits")]) {
				toAddr = ((id (*)(id, SEL))objc_msgSend)(first, NSSelectorFromString(@"digits"));
			} else if ([first respondsToSelector:NSSelectorFromString(@"canonicalFormat")]) {
				toAddr = ((id (*)(id, SEL))objc_msgSend)(first, NSSelectorFromString(@"canonicalFormat"));
			}
		}
		if ([msg respondsToSelector:NSSelectorFromString(@"items")]) {
			NSArray *items = ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"items"));
			NSMutableString *buf = [NSMutableString string];
			for (id part in items) {
				if ([part respondsToSelector:NSSelectorFromString(@"data")]) {
					id data = ((id (*)(id, SEL))objc_msgSend)(part, NSSelectorFromString(@"data"));
					if ([data isKindOfClass:[NSData class]]) {
						NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
						if (s) {
							[buf appendString:s];
						}
					}
				} else if ([part respondsToSelector:NSSelectorFromString(@"text")]) {
					id s = ((id (*)(id, SEL))objc_msgSend)(part, NSSelectorFromString(@"text"));
					if ([s isKindOfClass:[NSString class]]) {
						[buf appendString:s];
					}
				}
			}
			if (buf.length > 0) {
				bodyText = buf;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	if (!toAddr || !bodyText) {
		return NO;
	}
	*addrOut = toAddr;
	*textOut = bodyText;
	return YES;
}

static BOOL
hook_ctmc_sendSmsText4(id self, SEL _cmd, id text, id smsc, id toAddress, unsigned int *trackingID)
{
	(void)self;
	(void)_cmd;
	(void)smsc;
	if (![text isKindOfClass:[NSString class]] || ![toAddress isKindOfClass:[NSString class]]) {
		return orig_ctmc_sendSmsText4
		    ? ((BOOL (*)(id, SEL, id, id, id, unsigned int *))orig_ctmc_sendSmsText4)(self, _cmd, text, smsc, toAddress, trackingID)
		    : NO;
	}
	uint32_t tid = submit_via_ct_center((NSString *)toAddress, (NSString *)text, trackingID);
	(void)tid;
	return YES;
}

static BOOL
hook_ctmc_sendSmsText5(id self, SEL _cmd, id subOrUnused, id text, id smsc, id toAddress, unsigned int *trackingID)
{
	(void)subOrUnused;
	NSString *bodyStr = [text isKindOfClass:[NSString class]] ? text : ([subOrUnused isKindOfClass:[NSString class]] ? subOrUnused : nil);
	if (!bodyStr || ![toAddress isKindOfClass:[NSString class]]) {
		return orig_ctmc_sendSmsText5
		    ? ((BOOL (*)(id, SEL, id, id, id, id, unsigned int *))orig_ctmc_sendSmsText5)(
		          self, _cmd, subOrUnused, text, smsc, toAddress, trackingID)
		    : NO;
	}
	(void)smsc;
	submit_via_ct_center((NSString *)toAddress, bodyStr, trackingID);
	return YES;
}

static BOOL
hook_ctmc_sendSmsTextId4(id self, SEL _cmd, id text, id smsc, id toAddress, unsigned int msgID)
{
	(void)self;
	(void)_cmd;
	(void)smsc;
	if (![text isKindOfClass:[NSString class]] || ![toAddress isKindOfClass:[NSString class]]) {
		return orig_ctmc_sendSmsTextId4
		    ? ((BOOL (*)(id, SEL, id, id, id, unsigned int))orig_ctmc_sendSmsTextId4)(self, _cmd, text, smsc, toAddress, msgID)
		    : NO;
	}
	tls_ct_send_triggered = 1;
	uint32_t tid = msgID != 0u ? msgID : atomic_fetch_add(&g_next_seq, 1u);
	dispatch_tx_async((NSString *)toAddress, (NSString *)text, current_active_slot(), 0u, ^(struct ob_cell_sms_tx_result res) {
		post_ct_send_notification(tid, &res);
	});
	return YES;
}

static BOOL
hook_ctmc_sendSmsTextId5(id self, SEL _cmd, id subOrUnused, id text, id smsc, id toAddress, unsigned int msgID)
{
	(void)subOrUnused;
	NSString *bodyStr = [text isKindOfClass:[NSString class]] ? text : ([subOrUnused isKindOfClass:[NSString class]] ? subOrUnused : nil);
	if (!bodyStr || ![toAddress isKindOfClass:[NSString class]]) {
		return orig_ctmc_sendSmsTextId5
		    ? ((BOOL (*)(id, SEL, id, id, id, id, unsigned int))orig_ctmc_sendSmsTextId5)(
		          self, _cmd, subOrUnused, text, smsc, toAddress, msgID)
		    : NO;
	}
	(void)smsc;
	tls_ct_send_triggered = 1;
	uint32_t tid = msgID != 0u ? msgID : atomic_fetch_add(&g_next_seq, 1u);
	dispatch_tx_async((NSString *)toAddress, bodyStr, current_active_slot(), 0u, ^(struct ob_cell_sms_tx_result res) {
		post_ct_send_notification(tid, &res);
	});
	return YES;
}

static struct oneios_ct_send_err
hook_ctmc_sendMsg(id self, SEL _cmd, id msg)
{
	NSString *toAddr = nil;
	NSString *bodyText = nil;
	if (extract_ctmessage_addr_text(msg, &toAddr, &bodyText)) {
		uint32_t tid = 0;
		submit_via_ct_center(toAddr, bodyText, &tid);
		if ([msg respondsToSelector:NSSelectorFromString(@"setMessageId:")]) {
			((void (*)(id, SEL, unsigned int))objc_msgSend)(msg, NSSelectorFromString(@"setMessageId:"), tid);
		}
		return (struct oneios_ct_send_err){ 0, 0 };
	}
	return orig_ctmc_sendMsg
	    ? ((struct oneios_ct_send_err (*)(id, SEL, id))orig_ctmc_sendMsg)(self, _cmd, msg)
	    : (struct oneios_ct_send_err){ 1, EINVAL };
}

static struct oneios_ct_send_err
hook_ctmc_sendMsgMore(id self, SEL _cmd, id msg, BOOL more)
{
	(void)more;
	NSString *toAddr = nil;
	NSString *bodyText = nil;
	if (extract_ctmessage_addr_text(msg, &toAddr, &bodyText)) {
		uint32_t tid = 0;
		submit_via_ct_center(toAddr, bodyText, &tid);
		if ([msg respondsToSelector:NSSelectorFromString(@"setMessageId:")]) {
			((void (*)(id, SEL, unsigned int))objc_msgSend)(msg, NSSelectorFromString(@"setMessageId:"), tid);
		}
		return (struct oneios_ct_send_err){ 0, 0 };
	}
	return orig_ctmc_sendMsgMore
	    ? ((struct oneios_ct_send_err (*)(id, SEL, id, BOOL))orig_ctmc_sendMsgMore)(self, _cmd, msg, more)
	    : (struct oneios_ct_send_err){ 1, EINVAL };
}

static struct oneios_ct_send_err
hook_ctmc_sendSmsMoreTrack(id self, SEL _cmd, id msg, BOOL more, unsigned int *trackingID)
{
	(void)more;
	NSString *toAddr = nil;
	NSString *bodyText = nil;
	if (extract_ctmessage_addr_text(msg, &toAddr, &bodyText)) {
		submit_via_ct_center(toAddr, bodyText, trackingID);
		return (struct oneios_ct_send_err){ 0, 0 };
	}
	return orig_ctmc_sendSmsMoreTrack
	    ? ((struct oneios_ct_send_err (*)(id, SEL, id, BOOL, unsigned int *))orig_ctmc_sendSmsMoreTrack)(
	          self, _cmd, msg, more, trackingID)
	    : (struct oneios_ct_send_err){ 1, EINVAL };
}

static void
handle_session_send_fallback(id session, id msg, NSString *chatID, unsigned char style, id account)
{
	if (!is_sms_session_obj(session) || !msg || !chatID) {
		return;
	}
	NSString *bodyText = nil;
	@try {
		if ([msg respondsToSelector:NSSelectorFromString(@"plainBody")]) {
			bodyText = ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"plainBody"));
		}
		if ((!bodyText || bodyText.length == 0) && [msg respondsToSelector:NSSelectorFromString(@"body")]) {
			id attr = ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"body"));
			if ([attr respondsToSelector:NSSelectorFromString(@"string")]) {
				bodyText = ((id (*)(id, SEL))objc_msgSend)(attr, NSSelectorFromString(@"string"));
			} else if ([attr isKindOfClass:[NSString class]]) {
				bodyText = (NSString *)attr;
			}
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
	if (!bodyText) {
		bodyText = @"";
	}

	dispatch_tx_async(chatID, bodyText, current_active_slot(), 0u, ^(struct ob_cell_sms_tx_result res) {
		dispatch_async(dispatch_get_main_queue(), ^{
			@try {
				if (res.ok != 0u) {
					SEL didSendSel = NSSelectorFromString(
					    @"didSendMessage:forChat:style:account:forceDate:");
					SEL didSendShortSel = NSSelectorFromString(@"didSendMessage:forChat:style:");
					SEL notifySel = NSSelectorFromString(
					    @"notifyDidSendMessageID:account:shouldNotify:");
					NSString *guid = [msg respondsToSelector:NSSelectorFromString(@"guid")]
					    ? ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"guid"))
					    : nil;
					if ([session respondsToSelector:didSendSel]) {
						((void (*)(id, SEL, id, id, unsigned char, id, id))objc_msgSend)(
						    session, didSendSel, msg, chatID, style, account, [NSDate date]);
					} else if ([session respondsToSelector:didSendShortSel]) {
						((void (*)(id, SEL, id, id, unsigned char))objc_msgSend)(
						    session, didSendShortSel, msg, chatID, style);
					} else if (guid && [session respondsToSelector:notifySel]) {
						((void (*)(id, SEL, id, id, BOOL))objc_msgSend)(
						    session, notifySel, guid, account, YES);
					}
				} else {
					NSString *guid = [msg respondsToSelector:NSSelectorFromString(@"guid")]
					    ? ((id (*)(id, SEL))objc_msgSend)(msg, NSSelectorFromString(@"guid"))
					    : nil;
					SEL errAcctSel = NSSelectorFromString(
					    @"didReceiveError:forMessageID:forceError:account:");
					SEL errSel = NSSelectorFromString(@"didReceiveError:forMessageID:forceError:");
					unsigned int errCode = (unsigned int)(res.error_code != 0 ? res.error_code : 1);
					if (guid && [session respondsToSelector:errAcctSel]) {
						((void (*)(id, SEL, unsigned int, id, BOOL, id))objc_msgSend)(
						    session, errAcctSel, errCode, guid, YES, account);
					} else if (guid && [session respondsToSelector:errSel]) {
						((void (*)(id, SEL, unsigned int, id, BOOL))objc_msgSend)(
						    session, errSel, errCode, guid, YES);
					}
				}
			} @catch (NSException *ex) {
				(void)ex;
			}
		});
	});
}

static void
hook_telSess_sendMessage(id self, SEL _cmd, id msg, id chatID, unsigned char style, id account)
{
	int prev_in = tls_in_im_send;
	int prev_trig = tls_ct_send_triggered;
	tls_in_im_send = 1;
	tls_ct_send_triggered = 0;

	if (orig_telSess_sendMessage) {
		((void (*)(id, SEL, id, id, unsigned char, id))orig_telSess_sendMessage)(
		    self, _cmd, msg, chatID, style, account);
	}
	int triggered = tls_ct_send_triggered;
	tls_in_im_send = prev_in;
	tls_ct_send_triggered = prev_trig;

	if (triggered == 0 && prev_in == 0 && is_sms_session_obj(self)) {
		handle_session_send_fallback(self, msg, chatID, style, account);
	}
}

static void
hook_smsSess_sendMessage(id self, SEL _cmd, id msg, id chatID, unsigned char style, id account)
{
	int prev_in = tls_in_im_send;
	int prev_trig = tls_ct_send_triggered;
	tls_in_im_send = 1;
	tls_ct_send_triggered = 0;

	if (orig_smsSess_sendMessage) {
		((void (*)(id, SEL, id, id, unsigned char, id))orig_smsSess_sendMessage)(
		    self, _cmd, msg, chatID, style, account);
	}
	int triggered = tls_ct_send_triggered;
	tls_in_im_send = prev_in;
	tls_ct_send_triggered = prev_trig;

	if (triggered == 0 && prev_in == 0 && is_sms_session_obj(self)) {
		handle_session_send_fallback(self, msg, chatID, style, account);
	}
}

/* ---- Install all hooks across dyld image loads ---- */

enum {
	HOOK_CT_CLIENT     = 1u << 0,
	HOOK_IM_CORE       = 1u << 1,
	HOOK_SEND_UTILS    = 1u << 2,
	HOOK_CT_MSG_CENTER = 1u << 3,
	HOOK_IMD_CORE      = 1u << 4,
	HOOK_SMS_PLUGIN    = 1u << 5,
};

static void
install_sms_hooks(void)
{
	@try {
		/* 1. CoreTelephonyClient subscription & SMS readiness hooks (both imagent & MobileSMS). */
		Class ctCls = NSClassFromString(@"CoreTelephonyClient");
		if (ctCls && (atomic_load(&g_hooks_mask) & HOOK_CT_CLIENT) == 0u) {
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getSubscriptionInfoWithError:"),
			                      (IMP)hook_ct_getSubInfo, &orig_ct_getSubInfo);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getSubscriptionInfo:"),
			                      (IMP)hook_ct_getSubInfoCallback, &orig_ct_getSubInfoCallback);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getActiveContexts:"),
			                      (IMP)hook_ct_getActiveContexts, &orig_ct_getActiveContexts);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getActiveContextsWithCallback:"),
			                      (IMP)hook_ct_getActiveContextsCallback, &orig_ct_getActiveContextsCallback);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getUserDefaultVoiceSubscriptionContext:"),
			                      (IMP)hook_ct_getDefaultVoiceCtx, &orig_ct_getDefaultVoiceCtx);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getCurrentDataSubscriptionContextSync:"),
			                      (IMP)hook_ct_getCurrentDataCtx, &orig_ct_getCurrentDataCtx);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getPreferredDataSubscriptionContextSync:"),
			                      (IMP)hook_ct_getPreferredDataCtx, &orig_ct_getPreferredDataCtx);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getSmsReadyState:error:"),
			                      (IMP)hook_ct_getSmsReadyStateErr, &orig_ct_getSmsReadyStateErr);
			cellsms_hook_instance(ctCls, NSSelectorFromString(@"getSmsReadyState:completion:"),
			                      (IMP)hook_ct_getSmsReadyStateComp, &orig_ct_getSmsReadyStateComp);
			atomic_fetch_or(&g_hooks_mask, HOOK_CT_CLIENT);
		}

		/* 2. IMCore IMServiceImpl / IMAccountController (both imagent & MobileSMS). */
		Class svcImplCls = NSClassFromString(@"IMServiceImpl");
		if (svcImplCls && (atomic_load(&g_hooks_mask) & HOOK_IM_CORE) == 0u) {
			cellsms_hook_class(svcImplCls, NSSelectorFromString(@"smsEnabled"),
			                   (IMP)hook_ret_YES_class, &orig_imServiceImpl_smsEnabled);
			cellsms_hook_class(svcImplCls, NSSelectorFromString(@"systemSupportsSMSSending"),
			                   (IMP)hook_ret_YES_class, &orig_imServiceImpl_sysSupportsSMS);
			cellsms_hook_instance(svcImplCls, NSSelectorFromString(@"supportsSMS"),
			                      (IMP)hook_ret_YES_inst, &orig_imServiceImpl_supportsSMS);
			cellsms_hook_instance(svcImplCls, NSSelectorFromString(@"isEnabled"),
			                      (IMP)hook_imServiceImpl_isEnabled, &orig_imServiceImpl_isEnabled);
			Class acctCtrlCls = NSClassFromString(@"IMAccountController");
			if (acctCtrlCls) {
				cellsms_hook_instance(acctCtrlCls, NSSelectorFromString(@"activeSMSAccount"),
				                      (IMP)hook_imAcctCtrl_activeSmsAcct, &orig_imAcctCtrl_activeSmsAcct);
			}
			atomic_fetch_or(&g_hooks_mask, HOOK_IM_CORE);
		}

		/* 3. IMSharedUtilities IMSharedMessageSendingUtilities / IMCTSMSUtilities / IMCTSubscriptionUtilities. */
		Class sendUtilCls = NSClassFromString(@"IMSharedMessageSendingUtilities");
		if (sendUtilCls && (atomic_load(&g_hooks_mask) & HOOK_SEND_UTILS) == 0u) {
			cellsms_hook_instance(sendUtilCls, NSSelectorFromString(@"canSendText"),
			                      (IMP)hook_ret_YES_inst, &orig_sendingUtil_canSendText);
			cellsms_hook_instance(sendUtilCls, NSSelectorFromString(@"_canSendText"),
			                      (IMP)hook_ret_YES_inst, &orig_sendingUtil_privCanSendText);
			cellsms_hook_instance(sendUtilCls, NSSelectorFromString(@"_hasSMSCapability"),
			                      (IMP)hook_ret_YES_inst, &orig_sendingUtil_hasSmsCap);
			cellsms_hook_instance(sendUtilCls, NSSelectorFromString(@"isMessagingEnabled"),
			                      (IMP)hook_ret_YES_inst, &orig_sendingUtil_isMsgEnabled);
			Class ctSmsUtilCls = NSClassFromString(@"IMCTSMSUtilities");
			if (ctSmsUtilCls) {
				cellsms_hook_class(ctSmsUtilCls, NSSelectorFromString(@"isMessagesTheDefaultTextApp"),
				                   (IMP)hook_ret_YES_class, &orig_ctSmsUtil_isDefaultApp);
			}
			Class ctSubUtilCls = NSClassFromString(@"IMCTSubscriptionUtilities");
			if (ctSubUtilCls) {
				static IMP orig_ctSub_deviceSupportsSMS = NULL;
				static IMP orig_ctSub_smsCapable = NULL;
				cellsms_hook_instance(ctSubUtilCls, NSSelectorFromString(@"deviceSupportsSMS"),
				                      (IMP)hook_ret_YES_inst, &orig_ctSub_deviceSupportsSMS);
				cellsms_hook_instance(ctSubUtilCls, NSSelectorFromString(@"smsCapable"),
				                      (IMP)hook_ret_YES_inst, &orig_ctSub_smsCapable);
			}
			atomic_fetch_or(&g_hooks_mask, HOOK_SEND_UTILS);
		}

		if (g_proc_kind != CELLSMS_PROCESS_IMAGENT) {
			return;
		}

		/* 4. CTMessageCenter outgoing SMS send hooks (imagent only). */
		Class ctmcCls = NSClassFromString(@"CTMessageCenter");
		if (ctmcCls && (atomic_load(&g_hooks_mask) & HOOK_CT_MSG_CENTER) == 0u) {
			cellsms_hook_instance(ctmcCls,
			                      NSSelectorFromString(@"sendSMSWithText:serviceCenter:toAddress:trackingID:"),
			                      (IMP)hook_ctmc_sendSmsText4, &orig_ctmc_sendSmsText4);
			cellsms_hook_instance(ctmcCls,
			                      NSSelectorFromString(@"sendSMSWithText:text:serviceCenter:toAddress:trackingID:"),
			                      (IMP)hook_ctmc_sendSmsText5, &orig_ctmc_sendSmsText5);
			cellsms_hook_instance(ctmcCls,
			                      NSSelectorFromString(@"sendSMSWithText:serviceCenter:toAddress:withID:"),
			                      (IMP)hook_ctmc_sendSmsTextId4, &orig_ctmc_sendSmsTextId4);
			cellsms_hook_instance(ctmcCls,
			                      NSSelectorFromString(@"sendSMSWithText:text:serviceCenter:toAddress:withID:"),
			                      (IMP)hook_ctmc_sendSmsTextId5, &orig_ctmc_sendSmsTextId5);
			cellsms_hook_instance(ctmcCls, NSSelectorFromString(@"send:"),
			                      (IMP)hook_ctmc_sendMsg, &orig_ctmc_sendMsg);
			cellsms_hook_instance(ctmcCls, NSSelectorFromString(@"send:withMoreToFollow:"),
			                      (IMP)hook_ctmc_sendMsgMore, &orig_ctmc_sendMsgMore);
			cellsms_hook_instance(ctmcCls, NSSelectorFromString(@"sendSMS:withMoreToFollow:trackingID:"),
			                      (IMP)hook_ctmc_sendSmsMoreTrack, &orig_ctmc_sendSmsMoreTrack);
			atomic_fetch_or(&g_hooks_mask, HOOK_CT_MSG_CENTER);
		}

		/* 5. IMDaemonCore IMDService / IMDAccount / IMDTelephonyServiceSession hooks (imagent only). */
		Class telCls = NSClassFromString(@"IMDTelephonyServiceSession");
		if (telCls && (atomic_load(&g_hooks_mask) & HOOK_IMD_CORE) == 0u) {
			Class imdSvcCls = NSClassFromString(@"IMDService");
			if (imdSvcCls) {
				cellsms_hook_instance(imdSvcCls, NSSelectorFromString(@"supportsCapability:"),
				                      (IMP)hook_imdSvc_supportsCap, &orig_imdSvc_supportsCap);
			}
			Class imdAcctCls = NSClassFromString(@"IMDAccount");
			if (imdAcctCls) {
				cellsms_hook_instance(imdAcctCls, NSSelectorFromString(@"isActive"),
				                      (IMP)hook_imdAcct_isActive, &orig_imdAcct_isActive);
			}
			cellsms_hook_instance(telCls, NSSelectorFromString(@"_canHandleSMSMessages"),
			                      (IMP)hook_ret_YES_inst, &orig_telSess_canHandleSms);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"_canLocallySendWithPhoneNumber:"),
			                      (IMP)hook_ret_YES_inst, &orig_telSess_canLocalSend);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"_canSendWithCallerID:"),
			                      (IMP)hook_ret_YES_inst, &orig_telSess_canCallerSend);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"allowedToSendMessage:toChat:"),
			                      (IMP)hook_telSess_allowedToSend, &orig_telSess_allowedToSend);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"isSMSEnabledForContext:"),
			                      (IMP)hook_ret_YES_inst, &orig_telSess_smsEnabledCtx);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"isUsableForSending"),
			                      (IMP)hook_ret_YES_inst, &orig_telSess_isUsable);
			cellsms_hook_instance(telCls, NSSelectorFromString(@"sendMessage:toChat:style:account:"),
			                      (IMP)hook_telSess_sendMessage, &orig_telSess_sendMessage);
			atomic_fetch_or(&g_hooks_mask, HOOK_IMD_CORE);
		}

		/* 6. SMS.imservice plugin session overrides (loaded dynamically by imagent). */
		Class smsSessCls = NSClassFromString(@"SMSServiceSession");
		if (!smsSessCls) {
			smsSessCls = NSClassFromString(@"IMDSMSServiceSession");
		}
		if (smsSessCls && (atomic_load(&g_hooks_mask) & HOOK_SMS_PLUGIN) == 0u) {
			cellsms_hook_instance(smsSessCls, NSSelectorFromString(@"allowedToSendMessage:toChat:"),
			                      (IMP)hook_smsSess_allowedToSend, &orig_smsSess_allowedToSend);
			cellsms_hook_instance(smsSessCls, NSSelectorFromString(@"sendMessage:toChat:style:account:"),
			                      (IMP)hook_smsSess_sendMessage, &orig_smsSess_sendMessage);
			atomic_fetch_or(&g_hooks_mask, HOOK_SMS_PLUGIN);
			os_log(OS_LOG_DEFAULT, "oneios-cellsms: hooked SMS plugin session class %{public}s",
			       class_getName(smsSessCls));
		}
	} @catch (NSException *ex) {
		(void)ex;
	}
}

static void
cellsms_dyld_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (pthread_main_np() != 0) {
		install_sms_hooks();
		return;
	}
	if (!atomic_exchange(&g_dyld_dispatch_pending, true)) {
		dispatch_async(dispatch_get_main_queue(), ^{
			atomic_store(&g_dyld_dispatch_pending, false);
			install_sms_hooks();
		});
	}
}

__attribute__((constructor))
static void
oneios_cellsms_init(void)
{
	const char *prog = getprogname();
	int kind = cellsms_classify_process(prog);
	if (kind == CELLSMS_PROCESS_IGNORE) {
		return;
	}

	char bootargs[1024];
	if (!read_bootargs(bootargs, sizeof(bootargs))) {
		bootargs[0] = '\0';
	}
	bool dt_flag = read_xnuhost_dt_u32_flag("cell-sms");
	const char *env_flag = getenv("ONEIOS_CELL_SMS");
	const char *dyld_ins = getenv("DYLD_INSERT_LIBRARIES");
	if (!cellsms_should_activate(bootargs, dt_flag, env_flag, dyld_ins)) {
		return;
	}
	if (!sms_device_available()) {
		os_log(OS_LOG_DEFAULT, "oneios-cellsms: inactive (no /dev/oneios-cell-sms or OB_CH_CELL)");
		return;
	}

	g_proc_kind = kind;
	install_sms_hooks();
	_dyld_register_func_for_add_image(cellsms_dyld_add_image);
	[[NSNotificationCenter defaultCenter]
	    addObserverForName:NSBundleDidLoadNotification
	                object:nil
	                 queue:nil
	            usingBlock:^(NSNotification *note) {
		            (void)note;
		            if (pthread_main_np() != 0) {
			            install_sms_hooks();
		            } else {
			            dispatch_async(dispatch_get_main_queue(), ^{
				            install_sms_hooks();
			            });
		            }
	            }];
	start_sms_reader_once();
	os_log(OS_LOG_DEFAULT,
	       "oneios-cellsms: active role=%{public}s dt=%d hooks=0x%x",
	       kind == CELLSMS_PROCESS_IMAGENT ? "imagent" : "MobileSMS",
	       dt_flag ? 1 : 0,
	       atomic_load(&g_hooks_mask));
}
