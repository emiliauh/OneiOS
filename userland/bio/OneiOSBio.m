/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Biometrics guest hook library (liboneios-bio.dylib, arm64e iOS 27).
 *
 * Guarded strictly by sysctlbyname("kern.oneios_bio_mode"):
 *   0 (or ENOENT on S24 Ultra) -> immediate return, ZERO hooks installed.
 *   1 = auto (QFS4008 ultrasonic fingerprint + front-camera Vision Face ID)
 *   2 = fp-only (QFS4008 ultrasonic fingerprint via /dev/oneios-bio)
 *   3 = face-only (front-camera Vision Face ID)
 *
 * Active process roles (all other processes stay 100% inert):
 *   - biometrickitd : BiometricKitXPCServerPearl / BiometricKitXPCExportedObject,
 *                     blocking /dev/oneios-bio reader thread (no event-polling syscalls),
 *                     weak-dlopen Vision/AVFoundation face enroll + 2-frame match,
 *                     ACM (DRCS cmd=5 type=3) + AKS unlock + matchResult:details:.
 *   - Preferences / SpringBoard : BKUIPearlVideoCaptureSession front-RGB camera
 *                     fallback so Apple's native circular Face ID preview works.
 *   - coreauthd     : active runtime logging/compat.
 *
 * Privacy & security invariants:
 *   - Zero raw camera frames/photos persisted anywhere (only VNFeaturePrintObservation).
 *   - Zero PII, emails, passcodes, or secrets logged.
 *   - Pure blocking read() I/O; zero event-polling syscalls.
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
#include <mach/mach.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#include "oneios_bio_map.h"

/* ---- Weak dynamic C/Framework typedefs (no hard link outside Foundation/CoreFoundation) ---- */

typedef void *OBCMSampleBufferRef;
typedef void *OBCVPixelBufferRef;
typedef OBCVPixelBufferRef (*OBCMSampleBufferGetImageBufferFn)(OBCMSampleBufferRef);
typedef size_t (*OBCVPixelBufferGetDimFn)(OBCVPixelBufferRef);

typedef uint32_t ob_io_object_t;
typedef uint32_t ob_io_service_t;
typedef uint32_t ob_io_connect_t;
typedef ob_io_service_t (*OBIOServiceGetMatchingServiceFn)(mach_port_t, CFDictionaryRef);
typedef CFMutableDictionaryRef (*OBIOServiceMatchingFn)(const char *);
typedef kern_return_t (*OBIOServiceOpenFn)(ob_io_service_t, mach_port_t, uint32_t, ob_io_connect_t *);
typedef kern_return_t (*OBIOServiceCloseFn)(ob_io_connect_t);
typedef kern_return_t (*OBIOObjectReleaseFn)(ob_io_object_t);
typedef kern_return_t (*OBIOConnectCallStructMethodFn)(ob_io_connect_t, uint32_t, const void *, size_t, void *, size_t *);
typedef kern_return_t (*OBIOConnectCallMethodFn)(ob_io_connect_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t, uint64_t *, uint32_t *, void *, size_t *);

typedef int (*OBNotifyPostFn)(const char *);
typedef int (*OBACMAddCredWithScopeFn)(const void *acm_ctx, size_t acm_len, uint32_t type, uint32_t scope, const void *data, size_t data_len);
typedef int (*OBAKSUnlockWithACMFn)(int handle, const void *acm_ctx, size_t acm_len);
typedef int (*OBAKSUnlockBagFn)(int handle, const void *secret, int secret_len);

/* ---- Storage paths ---- */

static NSString *const kOneiOSBioDir = @"/private/var/mobile/Library/OneiOS";
static NSString *const kOneiOSBioIdentitiesPath = @"/private/var/mobile/Library/OneiOS/bio-identities.bin";
static NSString *const kOneiOSBioFaceArchivePath = @"/private/var/mobile/Library/OneiOS/bio-face.archive";

/* ---- Global state ---- */

static os_log_t g_log = NULL;
static enum ob_bio_proc_role g_role = OB_BIO_ROLE_INERT;
static uint32_t g_bio_mode = OB_BIO_MODE_OFF;

static pthread_mutex_t g_bio_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_bio_fd = -1;
static atomic_uint g_next_op_id = 1;
static atomic_bool g_server_started_posted = false;

static struct ob_bio_enroll_sm g_enroll_sm;
static struct ob_bio_match_sm g_match_sm;

enum ob_bio_op_kind {
	OB_OP_NONE = 0,
	OB_OP_ENROLL = 1,
	OB_OP_MATCH = 2,
	OB_OP_DETECT = 3,
};

struct ob_bio_active_op {
	enum ob_bio_op_kind kind;
	uint32_t op_id;
	uint64_t client_id;
	uint32_t user_id;
	BOOL for_unlock;
	uint8_t purpose;
	uint8_t acm_ctx_id[16];
	BOOL has_acm_ctx;
	BOOL completed;
};

static struct ob_bio_active_op g_op;
static uint8_t g_persisted_fails = 0;
static uint8_t g_persisted_lockout = 0;

/* Track registered clients (exportedObject + optional proxy + clientId). */
#define OB_BIO_MAX_CLIENTS 16u
struct ob_bio_client_entry {
	BOOL in_use;
	uint64_t client_id;
	__unsafe_unretained id exported_obj;
	__strong id proxy;
	BOOL delegate_registered;
};
static struct ob_bio_client_entry g_clients[OB_BIO_MAX_CLIENTS];

/* Face enrollment / matching buffers (protected by g_bio_lock). */
static NSMutableArray *g_enroll_prints = nil;
static NSArray *g_enrolled_prints = nil;

/* Camera / Vision state (protected by g_cam_lock / g_cam_queue). */
static dispatch_queue_t g_xpc_dispatch_q = nil;
static dispatch_queue_t g_cam_queue = nil;
static dispatch_queue_t g_vision_queue = nil;
static dispatch_source_t g_face_timeout_timer = nil;
static id g_capture_session = nil;
static id g_capture_delegate = nil;
static uint32_t g_cam_op_id = 0;
static uint64_t g_last_vision_ms = 0;

/* ---- Block signature inspection ABI (Apple ARM64e) ---- */

struct ob_block_desc_1 {
	unsigned long reserved;
	unsigned long size;
};

struct ob_block_desc_2 {
	void (*copy)(void *dst, const void *src);
	void (*dispose)(const void *);
};

struct ob_block_desc_3 {
	const char *signature;
	const char *layout;
};

struct ob_block_layout {
	void *isa;
	int flags;
	int reserved;
	void (*invoke)(void *, ...);
	struct ob_block_desc_1 *descriptor;
};

enum {
	OB_BLOCK_HAS_COPY_DISPOSE = (1 << 25),
	OB_BLOCK_HAS_SIGNATURE    = (1 << 30),
};

static const char *
ob_block_signature(id block)
{
	if (!block) {
		return NULL;
	}
	struct ob_block_layout *bl = (__bridge struct ob_block_layout *)block;
	if ((bl->flags & OB_BLOCK_HAS_SIGNATURE) == 0 || !bl->descriptor) {
		return NULL;
	}
	const uint8_t *p = (const uint8_t *)bl->descriptor + sizeof(struct ob_block_desc_1);
	if ((bl->flags & OB_BLOCK_HAS_COPY_DISPOSE) != 0) {
		p += sizeof(struct ob_block_desc_2);
	}
	const struct ob_block_desc_3 *d3 = (const struct ob_block_desc_3 *)p;
	return d3->signature;
}

static BOOL
ob_type_is_obj(const char *t)
{
	return t && (t[0] == '@' || t[0] == '#');
}

static void
ob_invoke_reply_block(id replyBlock, id objArg, int64_t intArg, BOOL preferObjFirst)
{
	if (!replyBlock) {
		return;
	}
	const char *sigStr = ob_block_signature(replyBlock);
	NSMethodSignature *sig = nil;
	if (sigStr && sigStr[0] != '\0') {
		@try {
			sig = [NSMethodSignature signatureWithObjCTypes:sigStr];
		} @catch (__unused NSException *ex) {
			sig = nil;
		}
	}
	if (sig) {
		NSUInteger nargs = sig.numberOfArguments;
		if (nargs <= 1u) {
			((void (^)(void))replyBlock)();
			return;
		}
		const char *t1 = [sig getArgumentTypeAtIndex:1];
		if (nargs == 2u) {
			if (ob_type_is_obj(t1)) {
				((void (^)(id))replyBlock)(objArg);
			} else {
				((void (^)(int64_t))replyBlock)(intArg);
			}
			return;
		}
		const char *t2 = [sig getArgumentTypeAtIndex:2];
		BOOL o1 = ob_type_is_obj(t1);
		BOOL o2 = ob_type_is_obj(t2);
		if (o1 && !o2) {
			((void (^)(id, int64_t))replyBlock)(objArg, intArg);
		} else if (!o1 && o2) {
			((void (^)(int64_t, id))replyBlock)(intArg, objArg);
		} else if (o1 && o2) {
			((void (^)(id, id))replyBlock)(objArg, nil);
		} else {
			((void (^)(int64_t, int64_t))replyBlock)(intArg, 0);
		}
		return;
	}

	if (preferObjFirst) {
		((void (^)(id, int64_t))replyBlock)(objArg, intArg);
	} else {
		((void (^)(int64_t))replyBlock)(intArg);
	}
}

/* ---- Utility helpers ---- */

static uint64_t
ob_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool
ob_read_bio_mode(uint32_t *out_mode)
{
	if (!out_mode) {
		return false;
	}
	uint32_t mode = 0;
	size_t len = sizeof(mode);
	if (sysctlbyname(OB_BIO_SYSCTL_MODE, &mode, &len, NULL, 0) != 0 || len < sizeof(mode)) {
		*out_mode = OB_BIO_MODE_OFF;
		return false;
	}
	*out_mode = mode;
	return true;
}

static bool
ob_read_bio_state(struct ob_bio_state *out_st)
{
	if (!out_st) {
		return false;
	}
	memset(out_st, 0, sizeof(*out_st));
	size_t len = sizeof(*out_st);
	if (sysctlbyname(OB_BIO_SYSCTL_STATE, out_st, &len, NULL, 0) == 0 && len == sizeof(*out_st)) {
		return true;
	}
	int fd = atomic_load(&g_bio_fd);
	if (fd >= 0) {
		if (ioctl(fd, OB_BIO_IOC_GET_STATE, out_st) == 0) {
			return true;
		}
	}
	return false;
}

static void
ob_post_server_started(void)
{
	if (atomic_exchange(&g_server_started_posted, true)) {
		return;
	}
	OBNotifyPostFn postFn = (OBNotifyPostFn)dlsym(RTLD_DEFAULT, "notify_post");
	if (postFn) {
		int rc = postFn("com.apple.BiometricKit.serverStarted");
		os_log(g_log, "oneios-bio: posted com.apple.BiometricKit.serverStarted rc=%d", rc);
	}
}

/* ---- Dynamic frameworks (dlopen without hard link dependencies) ---- */

struct ob_dyn_syms {
	BOOL loaded_vision;
	BOOL loaded_av;
	BOOL loaded_iokit;
	OBCMSampleBufferGetImageBufferFn cm_get_image_buffer;
	OBCVPixelBufferGetDimFn cv_get_width;
	OBCVPixelBufferGetDimFn cv_get_height;
	NSString *av_device_type_wide;
	NSString *av_media_type_video;
	NSString *av_preset_640x480;
	NSString *av_preset_medium;
	NSString *cv_pixel_format_key;
	OBIOServiceGetMatchingServiceFn io_get_matching_service;
	OBIOServiceMatchingFn io_service_matching;
	OBIOServiceOpenFn io_service_open;
	OBIOServiceCloseFn io_service_close;
	OBIOObjectReleaseFn io_object_release;
	OBIOConnectCallStructMethodFn io_call_struct;
	OBIOConnectCallMethodFn io_call_method;
	mach_port_t io_main_port;
};

static struct ob_dyn_syms g_dyn;
static pthread_mutex_t g_dyn_lock = PTHREAD_MUTEX_INITIALIZER;

static void
ob_ensure_iokit_loaded(void)
{
	pthread_mutex_lock(&g_dyn_lock);
	if (!g_dyn.loaded_iokit) {
		void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
		if (h) {
			g_dyn.io_get_matching_service = (OBIOServiceGetMatchingServiceFn)dlsym(h, "IOServiceGetMatchingService");
			g_dyn.io_service_matching = (OBIOServiceMatchingFn)dlsym(h, "IOServiceMatching");
			g_dyn.io_service_open = (OBIOServiceOpenFn)dlsym(h, "IOServiceOpen");
			g_dyn.io_service_close = (OBIOServiceCloseFn)dlsym(h, "IOServiceClose");
			g_dyn.io_object_release = (OBIOObjectReleaseFn)dlsym(h, "IOObjectRelease");
			g_dyn.io_call_struct = (OBIOConnectCallStructMethodFn)dlsym(h, "IOConnectCallStructMethod");
			g_dyn.io_call_method = (OBIOConnectCallMethodFn)dlsym(h, "IOConnectCallMethod");
			mach_port_t *mp = (mach_port_t *)dlsym(h, "kIOMainPortDefault");
			if (!mp) {
				mp = (mach_port_t *)dlsym(h, "kIOMasterPortDefault");
			}
			g_dyn.io_main_port = mp ? *mp : 0;
		}
		g_dyn.loaded_iokit = YES;
	}
	pthread_mutex_unlock(&g_dyn_lock);
}

static BOOL
ob_ensure_av_loaded(void)
{
	pthread_mutex_lock(&g_dyn_lock);
	if (!g_dyn.loaded_av) {
		void *av = dlopen("/System/Library/Frameworks/AVFoundation.framework/AVFoundation", RTLD_LAZY | RTLD_LOCAL);
		void *cm = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY | RTLD_LOCAL);
		void *cv = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY | RTLD_LOCAL);
		if (av) {
			NSString * __unsafe_unretained *widePtr =
			    (NSString * __unsafe_unretained *)dlsym(av, "AVCaptureDeviceTypeBuiltInWideAngleCamera");
			NSString * __unsafe_unretained *vidPtr =
			    (NSString * __unsafe_unretained *)dlsym(av, "AVMediaTypeVideo");
			NSString * __unsafe_unretained *p640 =
			    (NSString * __unsafe_unretained *)dlsym(av, "AVCaptureSessionPreset640x480");
			NSString * __unsafe_unretained *pMed =
			    (NSString * __unsafe_unretained *)dlsym(av, "AVCaptureSessionPresetMedium");
			g_dyn.av_device_type_wide = widePtr ? *widePtr : @"AVCaptureDeviceTypeBuiltInWideAngleCamera";
			g_dyn.av_media_type_video = vidPtr ? *vidPtr : @"vide";
			g_dyn.av_preset_640x480 = p640 ? *p640 : @"AVCaptureSessionPreset640x480";
			g_dyn.av_preset_medium = pMed ? *pMed : @"AVCaptureSessionPresetMedium";
		}
		if (cm) {
			g_dyn.cm_get_image_buffer = (OBCMSampleBufferGetImageBufferFn)dlsym(cm, "CMSampleBufferGetImageBuffer");
		}
		if (cv) {
			g_dyn.cv_get_width = (OBCVPixelBufferGetDimFn)dlsym(cv, "CVPixelBufferGetWidth");
			g_dyn.cv_get_height = (OBCVPixelBufferGetDimFn)dlsym(cv, "CVPixelBufferGetHeight");
			NSString * __unsafe_unretained *pfPtr =
			    (NSString * __unsafe_unretained *)dlsym(cv, "kCVPixelBufferPixelFormatTypeKey");
			g_dyn.cv_pixel_format_key = pfPtr ? *pfPtr : @"PixelFormatType";
		}
		g_dyn.loaded_av = (av != NULL);
	}
	BOOL ok = g_dyn.loaded_av;
	pthread_mutex_unlock(&g_dyn_lock);
	return ok;
}

static BOOL
ob_ensure_vision_loaded(void)
{
	(void)ob_ensure_av_loaded();
	pthread_mutex_lock(&g_dyn_lock);
	if (!g_dyn.loaded_vision) {
		void *vn = dlopen("/System/Library/Frameworks/Vision.framework/Vision", RTLD_LAZY | RTLD_LOCAL);
		g_dyn.loaded_vision = (vn != NULL);
	}
	BOOL ok = g_dyn.loaded_vision &&
	          NSClassFromString(@"VNDetectFaceRectanglesRequest") != Nil &&
	          NSClassFromString(@"VNGenerateImageFeaturePrintRequest") != Nil &&
	          NSClassFromString(@"VNImageRequestHandler") != Nil;
	pthread_mutex_unlock(&g_dyn_lock);
	return ok;
}

/* ---- Persistence (identities + protected config + Vision feature-prints) ---- */

static void
ob_ensure_storage_dir(void)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	if (![fm fileExistsAtPath:kOneiOSBioDir]) {
		NSDictionary *attrs = @{ NSFilePosixPermissions : @(0700) };
		[fm createDirectoryAtPath:kOneiOSBioDir withIntermediateDirectories:YES attributes:attrs error:nil];
	}
}

static size_t
ob_load_identity_records(struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES])
{
	NSData *data = [NSData dataWithContentsOfFile:kOneiOSBioIdentitiesPath];
	if (!data || data.length == 0) {
		return 0;
	}
	size_t count = 0;
	if (!ob_bio_identities_deserialize((const uint8_t *)data.bytes, data.length, recs, OB_BIO_MAX_IDENTITIES, &count)) {
		return 0;
	}
	return count;
}

static BOOL
ob_save_identity_records(const struct ob_bio_identity_record *recs, size_t count)
{
	ob_ensure_storage_dir();
	uint8_t buf[sizeof(struct ob_bio_identity_blob_hdr) + OB_BIO_MAX_IDENTITIES * sizeof(struct ob_bio_identity_wire)];
	size_t out_len = 0;
	if (!ob_bio_identities_serialize(recs, count, buf, sizeof(buf), &out_len)) {
		return NO;
	}
	NSData *data = [NSData dataWithBytes:buf length:out_len];
	NSDictionary *attrs = @{
		NSFilePosixPermissions : @(0600),
		NSFileProtectionKey : NSFileProtectionCompleteUntilFirstUserAuthentication,
	};
	BOOL ok = [data writeToFile:kOneiOSBioIdentitiesPath options:NSDataWritingAtomic error:nil];
	if (ok) {
		[[NSFileManager defaultManager] setAttributes:attrs ofItemAtPath:kOneiOSBioIdentitiesPath error:nil];
		chmod(kOneiOSBioIdentitiesPath.UTF8String, 0600);
	}
	return ok;
}

static id
ob_make_bk_identity(const struct ob_bio_identity_record *rec)
{
	if (!rec) {
		return nil;
	}
	Class cls = NSClassFromString(@"BiometricKitIdentity");
	if (!cls) {
		cls = NSClassFromString(@"BKIdentity");
	}
	if (!cls) {
		return nil;
	}
	id ident = [[cls alloc] init];
	if (!ident) {
		return nil;
	}
	NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:rec->uuid];
	NSString *name = [NSString stringWithUTF8String:rec->name];
	NSDate *ctime = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)rec->creation_time];
	@try {
		SEL sUuid = @selector(setUuid:);
		if ([ident respondsToSelector:sUuid]) {
			((void (*)(id, SEL, id))objc_msgSend)(ident, sUuid, uuid);
		}
		SEL sType = @selector(setType:);
		if ([ident respondsToSelector:sType]) {
			((void (*)(id, SEL, int))objc_msgSend)(ident, sType, (int)rec->type);
		}
		SEL sUid = @selector(setUserID:);
		if ([ident respondsToSelector:sUid]) {
			((void (*)(id, SEL, uint32_t))objc_msgSend)(ident, sUid, rec->user_id);
		}
		SEL sName = @selector(setName:);
		if ([ident respondsToSelector:sName]) {
			((void (*)(id, SEL, id))objc_msgSend)(ident, sName, name);
		}
		SEL sTime = @selector(setCreationTime:);
		if ([ident respondsToSelector:sTime]) {
			((void (*)(id, SEL, id))objc_msgSend)(ident, sTime, ctime);
		}
	} @catch (__unused NSException *ex) {
	}
	return ident;
}

static NSArray *
ob_load_bk_identities(void)
{
	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t n = ob_load_identity_records(recs);
	NSMutableArray *arr = [NSMutableArray arrayWithCapacity:n];
	for (size_t i = 0; i < n; i++) {
		id ident = ob_make_bk_identity(&recs[i]);
		if (ident) {
			[arr addObject:ident];
		}
	}
	return arr;
}

static NSArray *
ob_load_enrolled_face_prints(void)
{
	if (!ob_ensure_vision_loaded()) {
		return nil;
	}
	NSData *data = [NSData dataWithContentsOfFile:kOneiOSBioFaceArchivePath];
	if (!data || data.length == 0) {
		return nil;
	}
	Class fpCls = NSClassFromString(@"VNFeaturePrintObservation");
	if (!fpCls) {
		return nil;
	}
	NSSet *classes = [NSSet setWithObjects:[NSArray class], fpCls, nil];
	NSError *err = nil;
	id obj = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&err];
	if (!obj || ![obj isKindOfClass:[NSArray class]]) {
		return nil;
	}
	return (NSArray *)obj;
}

static BOOL
ob_save_enrolled_face_prints(NSArray *prints)
{
	if (!prints || prints.count == 0) {
		return NO;
	}
	ob_ensure_storage_dir();
	NSError *err = nil;
	NSData *data = [NSKeyedArchiver archivedDataWithRootObject:prints requiringSecureCoding:YES error:&err];
	if (!data || data.length == 0) {
		return NO;
	}
	BOOL ok = [data writeToFile:kOneiOSBioFaceArchivePath options:NSDataWritingAtomic error:nil];
	if (ok) {
		NSDictionary *attrs = @{
			NSFilePosixPermissions : @(0600),
			NSFileProtectionKey : NSFileProtectionCompleteUntilFirstUserAuthentication,
		};
		[[NSFileManager defaultManager] setAttributes:attrs ofItemAtPath:kOneiOSBioFaceArchivePath error:nil];
		chmod(kOneiOSBioFaceArchivePath.UTF8String, 0600);
	}
	return ok;
}

static NSString *
ob_resolve_bk_const(const char *sym_name, NSString *fallback)
{
	NSString * __unsafe_unretained *ptr =
	    (NSString * __unsafe_unretained *)dlsym(RTLD_DEFAULT, sym_name);
	if (ptr && *ptr) {
		return *ptr;
	}
	return fallback;
}

static NSDictionary *
ob_protected_config_to_dict(const struct ob_bio_protected_config *cfg)
{
	struct ob_bio_protected_config defCfg;
	if (!cfg) {
		ob_bio_protected_config_defaults(&defCfg);
		cfg = &defCfg;
	}
	NSString *kUnlock = ob_resolve_bk_const("BKProtectedConfigurationUnlockEnabled", @"BKProtectedConfigurationUnlockEnabled");
	NSString *kPay = ob_resolve_bk_const("BKProtectedConfigurationApplePayEnabled", @"BKProtectedConfigurationApplePayEnabled");
	NSString *kIdent = ob_resolve_bk_const("BKProtectedConfigurationIdentificationEnabled", @"BKProtectedConfigurationIdentificationEnabled");
	NSString *kSafari = ob_resolve_bk_const("BKProtectedConfigurationSafariAutoFillEnabled", @"BKProtectedConfigurationSafariAutoFillEnabled");
	NSString *kAttn = ob_resolve_bk_const("BKProtectedConfigurationAttentionDetectionEnabled", @"BKProtectedConfigurationAttentionDetectionEnabled");
	return @{
		kUnlock : @(cfg->unlock_enabled != 0u),
		kPay    : @(cfg->apple_pay_enabled != 0u),
		kIdent  : @(cfg->identification_enabled != 0u),
		kSafari : @(cfg->safari_autofill_enabled != 0u),
		kAttn   : @(cfg->attention_detection_enabled != 0u),
		@"unlockEnabled"             : @(cfg->unlock_enabled != 0u),
		@"applePayEnabled"           : @(cfg->apple_pay_enabled != 0u),
		@"identificationEnabled"     : @(cfg->identification_enabled != 0u),
		@"safariAutoFillEnabled"     : @(cfg->safari_autofill_enabled != 0u),
		@"attentionDetectionEnabled" : @(cfg->attention_detection_enabled != 0u),
	};
}

static void
ob_apply_dict_to_protected_config(NSDictionary *dict, struct ob_bio_protected_config *cfg)
{
	if (!dict || !cfg || ![dict isKindOfClass:[NSDictionary class]]) {
		return;
	}
	for (id rawKey in dict) {
		if (![rawKey isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *key = [(NSString *)rawKey lowercaseString];
		id val = dict[rawKey];
		if (![val respondsToSelector:@selector(boolValue)]) {
			continue;
		}
		uint8_t b = [val boolValue] ? 1u : 0u;
		if ([key containsString:@"unlock"]) {
			cfg->unlock_enabled = b;
		} else if ([key containsString:@"applepay"] || [key containsString:@"apple_pay"] || [key containsString:@"payment"]) {
			cfg->apple_pay_enabled = b;
		} else if ([key containsString:@"identif"]) {
			cfg->identification_enabled = b;
		} else if ([key containsString:@"safari"] || [key containsString:@"autofill"]) {
			cfg->safari_autofill_enabled = b;
		} else if ([key containsString:@"attention"]) {
			/* Allow explicit user toggle, defaults to NO for RGB camera. */
			cfg->attention_detection_enabled = b;
		}
	}
}

/* ---- ACM & AKS unlock integration ---- */

static BOOL
ob_acm_add_biometry_credential(const uint8_t acm_ctx_id[16])
{
	if (!acm_ctx_id) {
		return NO;
	}
	/* Path 1: AppleCredentialManager / LocalAuthentication framework symbol. */
	void *acmLib = dlopen("/System/Library/PrivateFrameworks/AppleCredentialManager.framework/AppleCredentialManager", RTLD_LAZY | RTLD_LOCAL);
	if (!acmLib) {
		acmLib = dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", RTLD_LAZY | RTLD_LOCAL);
	}
	OBACMAddCredWithScopeFn addCred = (OBACMAddCredWithScopeFn)dlsym(RTLD_DEFAULT, "ACMContextAddCredentialWithScope");
	if (!addCred && acmLib) {
		addCred = (OBACMAddCredWithScopeFn)dlsym(acmLib, "ACMContextAddCredentialWithScope");
	}
	if (addCred) {
		/* scope = 0 (default), type = 3 (kAcmCredBiometryMatched) */
		int rc = addCred(acm_ctx_id, 16u, 3u, 0u, NULL, 0u);
		if (rc == 0) {
			os_log(g_log, "oneios-bio: ACMContextAddCredentialWithScope ok");
			return YES;
		}
	}

	/* Path 2: Direct IOConnectCallStructMethod on AppleCredentialManagerUserClient selector 0 ('DRCS' cmd=5 type=3). */
	ob_ensure_iokit_loaded();
	if (!g_dyn.io_get_matching_service || !g_dyn.io_service_matching ||
	    !g_dyn.io_service_open || !g_dyn.io_call_struct ||
	    !g_dyn.io_service_close || !g_dyn.io_object_release) {
		return NO;
	}
	CFMutableDictionaryRef matching = g_dyn.io_service_matching("AppleCredentialManager");
	if (!matching) {
		return NO;
	}
	ob_io_service_t svc = g_dyn.io_get_matching_service(g_dyn.io_main_port, matching);
	if (!svc) {
		return NO;
	}
	ob_io_connect_t conn = 0;
	kern_return_t kr = g_dyn.io_service_open(svc, mach_task_self(), 0, &conn);
	g_dyn.io_object_release(svc);
	if (kr != 0 || conn == 0) {
		return NO;
	}
	uint8_t pkt[OB_BIO_ACM_ADD_CRED_PKT_LEN];
	ob_bio_build_acm_add_cred_pkt(acm_ctx_id, pkt);
	uint8_t rsp[64];
	size_t rspLen = sizeof(rsp);
	kr = g_dyn.io_call_struct(conn, 0, pkt, sizeof(pkt), rsp, &rspLen);
	g_dyn.io_service_close(conn);
	os_log(g_log, "oneios-bio: ACM DRCS cmd=5 type=3 kr=0x%x", (unsigned)kr);
	return (kr == 0);
}

static BOOL
ob_aks_unlock_with_acm(const uint8_t acm_ctx_id[16])
{
	if (!acm_ctx_id) {
		return NO;
	}
	void *aks = dlopen("/usr/lib/libaks.dylib", RTLD_LAZY | RTLD_LOCAL);
	if (!aks) {
		aks = dlopen("/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore", RTLD_LAZY | RTLD_LOCAL);
	}
	OBAKSUnlockWithACMFn fn = (OBAKSUnlockWithACMFn)dlsym(RTLD_DEFAULT, "aks_unlock_device_with_acm");
	if (!fn && aks) {
		fn = (OBAKSUnlockWithACMFn)dlsym(aks, "aks_unlock_device_with_acm");
	}
	if (fn) {
		int rc = fn(0, acm_ctx_id, 16u);
		if (rc == 0) {
			os_log(g_log, "oneios-bio: aks_unlock_device_with_acm ok");
			return YES;
		}
	}
	OBAKSUnlockBagFn bagFn = (OBAKSUnlockBagFn)dlsym(RTLD_DEFAULT, "aks_unlock_bag");
	if (!bagFn && aks) {
		bagFn = (OBAKSUnlockBagFn)dlsym(aks, "aks_unlock_bag");
	}
	if (bagFn) {
		int rc = bagFn(0, acm_ctx_id, 16);
		if (rc == 0) {
			os_log(g_log, "oneios-bio: aks_unlock_bag ok");
			return YES;
		}
	}

	/* Direct IOKit fallback: AppleKeyStore selector 12 (kAksSelUnlockBag), handle=0, struct=acm_ctx_id[16]. */
	ob_ensure_iokit_loaded();
	if (!g_dyn.io_get_matching_service || !g_dyn.io_service_matching ||
	    !g_dyn.io_service_open || !g_dyn.io_call_method ||
	    !g_dyn.io_service_close || !g_dyn.io_object_release) {
		return NO;
	}
	CFMutableDictionaryRef matching = g_dyn.io_service_matching("AppleKeyStore");
	if (!matching) {
		return NO;
	}
	ob_io_service_t svc = g_dyn.io_get_matching_service(g_dyn.io_main_port, matching);
	if (!svc) {
		return NO;
	}
	ob_io_connect_t conn = 0;
	kern_return_t kr = g_dyn.io_service_open(svc, mach_task_self(), 0, &conn);
	g_dyn.io_object_release(svc);
	if (kr != 0 || conn == 0) {
		return NO;
	}
	uint64_t handle0 = 0;
	kr = g_dyn.io_call_method(conn, 12u, &handle0, 1u, acm_ctx_id, 16u, NULL, NULL, NULL, NULL);
	g_dyn.io_service_close(conn);
	os_log(g_log, "oneios-bio: AKS unlock sel=12 kr=0x%x", (unsigned)kr);
	return (kr == 0);
}

/* ---- Client tracking & callback dispatch ---- */

static id
ob_extract_proxy_from_exported(id exportedObj)
{
	if (!exportedObj) {
		return nil;
	}
	@try {
		SEL sConn = @selector(connection);
		if ([exportedObj respondsToSelector:sConn]) {
			id conn = ((id (*)(id, SEL))objc_msgSend)(exportedObj, sConn);
			if (conn && [conn respondsToSelector:@selector(remoteObjectProxy)]) {
				return ((id (*)(id, SEL))objc_msgSend)(conn, @selector(remoteObjectProxy));
			}
		}
		Ivar iv = class_getInstanceVariable(object_getClass(exportedObj), "_connection");
		if (iv) {
			id conn = object_getIvar(exportedObj, iv);
			if (conn && [conn respondsToSelector:@selector(remoteObjectProxy)]) {
				return ((id (*)(id, SEL))objc_msgSend)(conn, @selector(remoteObjectProxy));
			}
		}
	} @catch (__unused NSException *ex) {
	}
	NSXPCConnection *cur = [NSXPCConnection currentConnection];
	if (cur) {
		return [cur remoteObjectProxy];
	}
	return nil;
}

static void
ob_register_client_locked(id exportedObj, id proxy, uint64_t clientId, BOOL delegateFlag)
{
	id resolvedProxy = proxy;
	if (!resolvedProxy || [resolvedProxy isKindOfClass:[NSXPCConnection class]]) {
		if ([resolvedProxy isKindOfClass:[NSXPCConnection class]]) {
			resolvedProxy = [(NSXPCConnection *)resolvedProxy remoteObjectProxy];
		} else {
			resolvedProxy = ob_extract_proxy_from_exported(exportedObj);
		}
	}

	int freeIdx = -1;
	for (unsigned i = 0; i < OB_BIO_MAX_CLIENTS; i++) {
		if (g_clients[i].in_use &&
		    (g_clients[i].client_id == clientId ||
		     (exportedObj && g_clients[i].exported_obj == exportedObj))) {
			g_clients[i].exported_obj = exportedObj;
			if (resolvedProxy) {
				g_clients[i].proxy = resolvedProxy;
			}
			if (delegateFlag) {
				g_clients[i].delegate_registered = YES;
			}
			return;
		}
		if (!g_clients[i].in_use && freeIdx < 0) {
			freeIdx = (int)i;
		}
	}
	if (freeIdx >= 0) {
		g_clients[freeIdx].in_use = YES;
		g_clients[freeIdx].client_id = clientId;
		g_clients[freeIdx].exported_obj = exportedObj;
		g_clients[freeIdx].proxy = resolvedProxy;
		g_clients[freeIdx].delegate_registered = delegateFlag;
	}
}

static void
ob_unregister_client_locked(uint64_t clientId, id exportedObj)
{
	for (unsigned i = 0; i < OB_BIO_MAX_CLIENTS; i++) {
		if (g_clients[i].in_use &&
		    (g_clients[i].client_id == clientId ||
		     (exportedObj && g_clients[i].exported_obj == exportedObj))) {
			g_clients[i].in_use = NO;
			g_clients[i].proxy = nil;
			g_clients[i].exported_obj = nil;
			g_clients[i].delegate_registered = NO;
		}
	}
}

static NSArray *
ob_snapshot_proxies_locked(uint64_t targetClientId)
{
	NSMutableArray *list = [NSMutableArray array];
	for (unsigned i = 0; i < OB_BIO_MAX_CLIENTS; i++) {
		if (!g_clients[i].in_use || !g_clients[i].proxy) {
			continue;
		}
		if (targetClientId != 0 && g_clients[i].client_id == targetClientId) {
			[list addObject:g_clients[i].proxy];
		}
	}
	if (list.count == 0) {
		for (unsigned i = 0; i < OB_BIO_MAX_CLIENTS; i++) {
			if (g_clients[i].in_use && g_clients[i].proxy) {
				[list addObject:g_clients[i].proxy];
			}
		}
	}
	return list;
}

static void
ob_dispatch_proxies(NSArray *proxies, void (^block)(id proxy))
{
	if (!proxies || proxies.count == 0 || !block) {
		return;
	}
	dispatch_async(g_xpc_dispatch_q, ^{
		for (id proxy in proxies) {
			@try {
				block(proxy);
			} @catch (__unused NSException *ex) {
			}
		}
	});
}

static void
ob_emit_status_message(NSArray *proxies, unsigned int statusMsg)
{
	ob_dispatch_proxies(proxies, ^(id proxy) {
		SEL s = @selector(statusMessage:);
		if ([proxy respondsToSelector:s]) {
			((void (*)(id, SEL, unsigned int))objc_msgSend)(proxy, s, statusMsg);
		}
	});
}

static void
ob_emit_enroll_update(NSArray *proxies, uint8_t percentage)
{
	id progressObj = nil;
	Class pearlCls = NSClassFromString(@"BKEnrollPearlProgressInfo");
	Class bkCls = NSClassFromString(@"BiometricKitEnrollProgressInfo");
	if (bkCls) {
		progressObj = [[bkCls alloc] init];
		@try {
			SEL sProg = @selector(setProgress:);
			if ([progressObj respondsToSelector:sProg]) {
				((void (*)(id, SEL, long))objc_msgSend)(progressObj, sProg, (long)percentage);
			}
			SEL sDet = @selector(setMessageDetails:);
			if ([progressObj respondsToSelector:sDet]) {
				((void (*)(id, SEL, id))objc_msgSend)(progressObj, sDet, @{
					@"percentageCompleted" : @(percentage),
				});
			}
		} @catch (__unused NSException *ex) {
		}
	} else if (pearlCls) {
		progressObj = [[pearlCls alloc] init];
		@try {
			[progressObj setValue:@(percentage) forKey:@"percentageCompleted"];
		} @catch (__unused NSException *ex) {
		}
	}
	if (!progressObj) {
		progressObj = @{ @"percentageCompleted" : @(percentage) };
	}

	ob_dispatch_proxies(proxies, ^(id proxy) {
		SEL sUpd = @selector(enrollUpdate:);
		if ([proxy respondsToSelector:sUpd]) {
			((void (*)(id, SEL, id))objc_msgSend)(proxy, sUpd, progressObj);
		}
		SEL sFb = @selector(enrollFeedback:);
		if ([proxy respondsToSelector:sFb]) {
			((void (*)(id, SEL, int))objc_msgSend)(proxy, sFb, 1);
		}
	});
}

static void
ob_emit_enroll_result(NSArray *proxies, id identity, NSDictionary *details)
{
	NSDictionary *det = details ?: @{};
	ob_dispatch_proxies(proxies, ^(id proxy) {
		SEL sRes = @selector(enrollResult:details:);
		if ([proxy respondsToSelector:sRes]) {
			((void (*)(id, SEL, id, id))objc_msgSend)(proxy, sRes, identity, det);
		}
	});
}

static void
ob_emit_match_result(NSArray *proxies, id identity, NSDictionary *details)
{
	NSDictionary *det = details ?: @{};
	ob_dispatch_proxies(proxies, ^(id proxy) {
		SEL sRes = @selector(matchResult:details:);
		if ([proxy respondsToSelector:sRes]) {
			((void (*)(id, SEL, id, id))objc_msgSend)(proxy, sRes, identity, det);
		}
	});
}

/* ---- /dev/oneios-bio ioctl helpers ---- */

static void
ob_dev_send_auth_cancel(void)
{
	int fd = atomic_load(&g_bio_fd);
	if (fd >= 0) {
		(void)ioctl(fd, OB_BIO_IOC_AUTH_CANCEL);
	}
}

static void
ob_dev_send_auth_start(const struct ob_bio_auth_start *cfg)
{
	int fd = atomic_load(&g_bio_fd);
	if (fd >= 0 && cfg) {
		(void)ioctl(fd, OB_BIO_IOC_AUTH_START, cfg);
	}
}

static void
ob_dev_send_face_match(const struct ob_bio_face_match *fm)
{
	int fd = atomic_load(&g_bio_fd);
	if (fd >= 0 && fm) {
		(void)ioctl(fd, OB_BIO_IOC_FACE_MATCH, fm);
	}
}

/* ---- Camera / Vision session control ---- */

static void
ob_stop_camera_locked_async(void)
{
	g_cam_op_id = 0;
	if (g_face_timeout_timer) {
		dispatch_source_cancel(g_face_timeout_timer);
		g_face_timeout_timer = nil;
	}
	id session = g_capture_session;
	g_capture_session = nil;
	g_capture_delegate = nil;
	if (session && g_cam_queue) {
		dispatch_async(g_cam_queue, ^{
			@try {
				if ([session respondsToSelector:@selector(isRunning)] &&
				    ((BOOL (*)(id, SEL))objc_msgSend)(session, @selector(isRunning))) {
					((void (*)(id, SEL))objc_msgSend)(session, @selector(stopRunning));
				}
			} @catch (__unused NSException *ex) {
			}
		});
	}
}

/* Forward declarations for enroll & match completion. */
static void ob_complete_enroll_locked(void);
static void ob_complete_match_success(uint32_t op_id, BOOL from_face, float best_dist);
static void ob_complete_match_failure(uint32_t op_id, BOOL locked_out);

@interface OneiOSBioCameraDelegate : NSObject
@property(nonatomic, assign) uint32_t opID;
@property(nonatomic, assign) BOOL isEnroll;
- (void)captureOutput:(id)output didOutputSampleBuffer:(OBCMSampleBufferRef)sampleBuffer fromConnection:(id)connection;
@end

@implementation OneiOSBioCameraDelegate

- (void)captureOutput:(__unused id)output
didOutputSampleBuffer:(OBCMSampleBufferRef)sampleBuffer
       fromConnection:(__unused id)connection
{
	if (!sampleBuffer || !ob_ensure_vision_loaded() || !g_dyn.cm_get_image_buffer) {
		return;
	}
	uint64_t nowMs = ob_monotonic_ms();
	if (nowMs - g_last_vision_ms < 120ULL) {
		return; /* ~8 fps ceiling to keep CPU/thermal low */
	}
	g_last_vision_ms = nowMs;

	pthread_mutex_lock(&g_bio_lock);
	BOOL activeOp = (!g_op.completed && g_op.op_id == self.opID && g_cam_op_id == self.opID);
	pthread_mutex_unlock(&g_bio_lock);
	if (!activeOp) {
		return;
	}

	OBCVPixelBufferRef pb = g_dyn.cm_get_image_buffer(sampleBuffer);
	if (!pb) {
		return;
	}

	@autoreleasepool {
		Class reqHandlerCls = NSClassFromString(@"VNImageRequestHandler");
		Class faceReqCls = NSClassFromString(@"VNDetectFaceRectanglesRequest");
		Class fpReqCls = NSClassFromString(@"VNGenerateImageFeaturePrintRequest");
		if (!reqHandlerCls || !faceReqCls || !fpReqCls) {
			return;
		}

		/* Portrait front camera buffer (configured with videoOrientation = Portrait when available). */
		id handler = ((id (*)(id, SEL, OBCVPixelBufferRef, unsigned int, id))objc_msgSend)(
		    [reqHandlerCls alloc],
		    @selector(initWithCVPixelBuffer:orientation:options:),
		    pb, 1u, @{});
		if (!handler) {
			return;
		}
		id faceReq = [[faceReqCls alloc] init];
		NSError *err = nil;
		BOOL ok = ((BOOL (*)(id, SEL, id, NSError **))objc_msgSend)(
		    handler, @selector(performRequests:error:), @[ faceReq ], &err);
		if (!ok) {
			return;
		}
		NSArray *faces = ((id (*)(id, SEL))objc_msgSend)(faceReq, @selector(results));
		if (!faces || faces.count == 0) {
			return;
		}

		/* Pick the largest detected face above minimum normalized size. */
		id bestFace = nil;
		double bestArea = 0.0;
		CGRect bestBox = { { 0.0, 0.0 }, { 0.0, 0.0 } };
		for (id f in faces) {
			CGRect box = ((CGRect (*)(id, SEL))objc_msgSend)(f, @selector(boundingBox));
			if (box.size.width < 0.12 || box.size.height < 0.12) {
				continue;
			}
			double area = (double)box.size.width * (double)box.size.height;
			if (area > bestArea) {
				bestArea = area;
				bestFace = f;
				bestBox = box;
			}
		}
		if (!bestFace) {
			return;
		}

		/* Expand face bounding box slightly (10%) clamped to [0, 1] for Vision feature-print. */
		double padW = bestBox.size.width * 0.10;
		double padH = bestBox.size.height * 0.10;
		double x0 = fmax(0.0, bestBox.origin.x - padW);
		double y0 = fmax(0.0, bestBox.origin.y - padH);
		double x1 = fmin(1.0, bestBox.origin.x + bestBox.size.width + padW);
		double y1 = fmin(1.0, bestBox.origin.y + bestBox.size.height + padH);
		CGRect roi = { { x0, y0 }, { fmax(0.05, x1 - x0), fmax(0.05, y1 - y0) } };

		id fpReq = [[fpReqCls alloc] init];
		((void (*)(id, SEL, CGRect))objc_msgSend)(fpReq, @selector(setRegionOfInterest:), roi);
		err = nil;
		ok = ((BOOL (*)(id, SEL, id, NSError **))objc_msgSend)(
		    handler, @selector(performRequests:error:), @[ fpReq ], &err);
		if (!ok) {
			return;
		}
		NSArray *fpResults = ((id (*)(id, SEL))objc_msgSend)(fpReq, @selector(results));
		id probePrint = fpResults.firstObject;
		if (!probePrint) {
			return;
		}

		if (self.isEnroll) {
			NSNumber *yawNum = [bestFace respondsToSelector:@selector(yaw)]
			    ? ((id (*)(id, SEL))objc_msgSend)(bestFace, @selector(yaw)) : nil;
			NSNumber *pitchNum = [bestFace respondsToSelector:@selector(pitch)]
			    ? ((id (*)(id, SEL))objc_msgSend)(bestFace, @selector(pitch)) : nil;
			NSNumber *qualNum = [bestFace respondsToSelector:@selector(faceCaptureQuality)]
			    ? ((id (*)(id, SEL))objc_msgSend)(bestFace, @selector(faceCaptureQuality)) : nil;

			double midX = bestBox.origin.x + bestBox.size.width * 0.5;
			double midY = bestBox.origin.y + bestBox.size.height * 0.5;
			float yaw = yawNum ? [yawNum floatValue] : (float)((midX - 0.5) * 1.4);
			float pitch = pitchNum ? [pitchNum floatValue] : (float)((midY - 0.5) * 1.4);
			float quality = qualNum ? [qualNum floatValue] : 1.0f;

			pthread_mutex_lock(&g_bio_lock);
			if (!g_op.completed && g_op.kind == OB_OP_ENROLL && g_op.op_id == self.opID) {
				int bin = -1;
				if (ob_bio_enroll_accept_face(&g_enroll_sm, yaw, pitch, quality, &bin)) {
					if (!g_enroll_prints) {
						g_enroll_prints = [NSMutableArray arrayWithCapacity:OB_BIO_ENROLL_POSE_BINS];
					}
					if (g_enroll_prints.count < OB_BIO_ENROLL_POSE_BINS) {
						[g_enroll_prints addObject:probePrint];
					}
					NSArray *proxies = ob_snapshot_proxies_locked(g_op.client_id);
					uint8_t pct = g_enroll_sm.percentage;
					ob_emit_enroll_update(proxies, pct);
					os_log(g_log, "oneios-bio: enroll face bin=%d pct=%u", bin, (unsigned)pct);
					if (g_enroll_sm.completed) {
						ob_complete_enroll_locked();
					}
				}
			}
			pthread_mutex_unlock(&g_bio_lock);
		} else {
			/* Match against up to 8 enrolled VNFeaturePrintObservation instances. */
			pthread_mutex_lock(&g_bio_lock);
			NSArray *enrolled = g_enrolled_prints;
			uint32_t opId = g_op.op_id;
			BOOL stillValid = (!g_op.completed && g_op.kind == OB_OP_MATCH && opId == self.opID);
			pthread_mutex_unlock(&g_bio_lock);

			if (!stillValid || !enrolled || enrolled.count == 0) {
				return;
			}
			float minDist = INFINITY;
			SEL sDist = @selector(computeDistance:toFeaturePrintObservation:error:);
			for (id refPrint in enrolled) {
				float dist = INFINITY;
				NSError *dErr = nil;
				if ([probePrint respondsToSelector:sDist] &&
				    ((BOOL (*)(id, SEL, float *, id, NSError **))objc_msgSend)(
				        probePrint, sDist, &dist, refPrint, &dErr)) {
					if (isfinite(dist) && dist < minDist) {
						minDist = dist;
					}
				}
			}

			BOOL matched = NO;
			pthread_mutex_lock(&g_bio_lock);
			if (!g_op.completed && g_op.kind == OB_OP_MATCH && g_op.op_id == self.opID) {
				(void)ob_bio_match_eval_frame(&g_match_sm, minDist, nowMs, &matched);
				if (matched) {
					float best = g_match_sm.best_distance;
					pthread_mutex_unlock(&g_bio_lock);
					ob_complete_match_success(self.opID, YES, best);
					return;
				}
			}
			pthread_mutex_unlock(&g_bio_lock);
		}
	}
}

@end

static void
ob_start_camera_capture(uint32_t op_id, BOOL is_enroll, uint64_t timeout_ms)
{
	if (!ob_ensure_vision_loaded()) {
		return;
	}
	dispatch_async(g_cam_queue, ^{
		@autoreleasepool {
			pthread_mutex_lock(&g_bio_lock);
			if (g_op.completed || g_op.op_id != op_id) {
				pthread_mutex_unlock(&g_bio_lock);
				return;
			}
			ob_stop_camera_locked_async();
			g_cam_op_id = op_id;
			pthread_mutex_unlock(&g_bio_lock);

			Class sessCls = NSClassFromString(@"AVCaptureSession");
			Class devCls = NSClassFromString(@"AVCaptureDevice");
			Class inputCls = NSClassFromString(@"AVCaptureDeviceInput");
			Class outCls = NSClassFromString(@"AVCaptureVideoDataOutput");
			if (!sessCls || !devCls || !inputCls || !outCls) {
				return;
			}

			/* AVCaptureDevicePositionFront == 2 */
			id frontDev = ((id (*)(id, SEL, id, id, long))objc_msgSend)(
			    devCls,
			    @selector(defaultDeviceWithDeviceType:mediaType:position:),
			    g_dyn.av_device_type_wide,
			    g_dyn.av_media_type_video,
			    2L);
			if (!frontDev) {
				os_log(g_log, "oneios-bio: no front camera device available");
				return;
			}

			NSError *err = nil;
			id input = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(
			    inputCls, @selector(deviceInputWithDevice:error:), frontDev, &err);
			if (!input) {
				return;
			}

			id session = [[sessCls alloc] init];
			if (!session) {
				return;
			}
			if ([session respondsToSelector:@selector(canSetSessionPreset:)] &&
			    ((BOOL (*)(id, SEL, id))objc_msgSend)(session, @selector(canSetSessionPreset:), g_dyn.av_preset_640x480)) {
				((void (*)(id, SEL, id))objc_msgSend)(session, @selector(setSessionPreset:), g_dyn.av_preset_640x480);
			} else if ([session respondsToSelector:@selector(canSetSessionPreset:)] &&
			           ((BOOL (*)(id, SEL, id))objc_msgSend)(session, @selector(canSetSessionPreset:), g_dyn.av_preset_medium)) {
				((void (*)(id, SEL, id))objc_msgSend)(session, @selector(setSessionPreset:), g_dyn.av_preset_medium);
			}

			if (!((BOOL (*)(id, SEL, id))objc_msgSend)(session, @selector(canAddInput:), input)) {
				return;
			}
			((void (*)(id, SEL, id))objc_msgSend)(session, @selector(addInput:), input);

			id output = [[outCls alloc] init];
			/* kCVPixelFormatType_32BGRA == 'BGRA' == 1111970369 */
			NSDictionary *videoSettings = @{
				g_dyn.cv_pixel_format_key : @(1111970369u),
			};
			if ([output respondsToSelector:@selector(setVideoSettings:)]) {
				((void (*)(id, SEL, id))objc_msgSend)(output, @selector(setVideoSettings:), videoSettings);
			}
			if ([output respondsToSelector:@selector(setAlwaysDiscardsLateVideoFrames:)]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(output, @selector(setAlwaysDiscardsLateVideoFrames:), YES);
			}

			OneiOSBioCameraDelegate *del = [[OneiOSBioCameraDelegate alloc] init];
			del.opID = op_id;
			del.isEnroll = is_enroll;
			((void (*)(id, SEL, id, dispatch_queue_t))objc_msgSend)(
			    output, @selector(setSampleBufferDelegate:queue:), del, g_vision_queue);

			if (!((BOOL (*)(id, SEL, id))objc_msgSend)(session, @selector(canAddOutput:), output)) {
				return;
			}
			((void (*)(id, SEL, id))objc_msgSend)(session, @selector(addOutput:), output);

			id conn = [output respondsToSelector:@selector(connectionWithMediaType:)]
			    ? ((id (*)(id, SEL, id))objc_msgSend)(output, @selector(connectionWithMediaType:), g_dyn.av_media_type_video)
			    : nil;
			if (conn && [conn respondsToSelector:@selector(isVideoOrientationSupported)] &&
			    ((BOOL (*)(id, SEL))objc_msgSend)(conn, @selector(isVideoOrientationSupported))) {
				/* AVCaptureVideoOrientationPortrait == 1 */
				((void (*)(id, SEL, long))objc_msgSend)(conn, @selector(setVideoOrientation:), 1L);
			}

			pthread_mutex_lock(&g_bio_lock);
			if (g_op.completed || g_op.op_id != op_id || g_cam_op_id != op_id) {
				pthread_mutex_unlock(&g_bio_lock);
				return;
			}
			g_capture_session = session;
			g_capture_delegate = del;

			if (timeout_ms > 0) {
				dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, g_cam_queue);
				if (t) {
					g_face_timeout_timer = t;
					dispatch_time_t dl = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout_ms * NSEC_PER_MSEC));
					dispatch_source_set_timer(t, dl, DISPATCH_TIME_FOREVER, 50ULL * NSEC_PER_MSEC);
					dispatch_source_set_event_handler(t, ^{
						pthread_mutex_lock(&g_bio_lock);
						BOOL stillFaceTimeout = (!g_op.completed && g_op.op_id == op_id && g_op.kind == OB_OP_MATCH);
						ob_stop_camera_locked_async();
						if (stillFaceTimeout && g_bio_mode == OB_BIO_MODE_FACE_ONLY) {
							bool lockedOut = false;
							ob_bio_match_record_attempt_fail(&g_match_sm, &lockedOut);
							g_persisted_fails = g_match_sm.consecutive_fails;
							g_persisted_lockout = g_match_sm.lockout_state;
							pthread_mutex_unlock(&g_bio_lock);
							ob_complete_match_failure(op_id, lockedOut ? YES : NO);
							return;
						}
						pthread_mutex_unlock(&g_bio_lock);
					});
					dispatch_resume(t);
				}
			}
			pthread_mutex_unlock(&g_bio_lock);

			((void (*)(id, SEL))objc_msgSend)(session, @selector(startRunning));
		}
	});
}

/* ---- Operation completion (called under g_bio_lock or acquiring g_bio_lock) ---- */

static void
ob_complete_enroll_locked(void)
{
	if (g_op.completed || g_op.kind != OB_OP_ENROLL) {
		return;
	}
	g_op.completed = YES;
	uint64_t clientId = g_op.client_id;
	uint32_t uid = g_op.user_id ? g_op.user_id : OB_BIO_DEFAULT_USER_ID;

	ob_stop_camera_locked_async();
	ob_dev_send_auth_cancel();

	if (g_enroll_prints && g_enroll_prints.count > 0) {
		(void)ob_save_enrolled_face_prints(g_enroll_prints);
		g_enrolled_prints = [g_enroll_prints copy];
	}
	g_enroll_prints = nil;

	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t count = ob_load_identity_records(recs);
	if (count >= OB_BIO_MAX_IDENTITIES) {
		count = OB_BIO_MAX_IDENTITIES - 1u;
	}
	uint8_t entropy[16];
	arc4random_buf(entropy, sizeof(entropy));
	uint8_t uuid[16];
	ob_bio_uuidv4_from_entropy(uuid, entropy);
	const char *label = (count == 0u) ? "Face ID" : "Alternate Appearance";
	ob_bio_identity_init_default(&recs[count], uuid, (int64_t)time(NULL), label);
	recs[count].user_id = uid;
	(void)ob_save_identity_records(recs, count + 1u);

	g_persisted_fails = 0;
	g_persisted_lockout = 0;
	ob_bio_match_reset_lockout(&g_match_sm);

	id ident = ob_make_bk_identity(&recs[count]);
	NSArray *proxies = ob_snapshot_proxies_locked(clientId);
	ob_emit_enroll_result(proxies, ident, @{
		@"BKEnrollDetailResult" : @1,
	});
	os_log(g_log, "oneios-bio: enroll completed count=%zu", count + 1u);
}

static void
ob_complete_match_success(uint32_t op_id, BOOL from_face, float best_dist)
{
	pthread_mutex_lock(&g_bio_lock);
	if (g_op.completed || g_op.kind != OB_OP_MATCH || (op_id != 0 && g_op.op_id != op_id)) {
		pthread_mutex_unlock(&g_bio_lock);
		return;
	}
	g_op.completed = YES;
	uint32_t realOpId = g_op.op_id;
	uint64_t clientId = g_op.client_id;
	BOOL forUnlock = g_op.for_unlock;
	uint8_t purpose = g_op.purpose;
	BOOL hasAcm = g_op.has_acm_ctx;
	uint8_t acmCtx[16];
	memcpy(acmCtx, g_op.acm_ctx_id, 16);

	ob_stop_camera_locked_async();
	g_persisted_fails = 0;
	g_persisted_lockout = 0;
	ob_bio_match_reset_lockout(&g_match_sm);
	pthread_mutex_unlock(&g_bio_lock);

	if (from_face) {
		ob_dev_send_auth_cancel();
		struct ob_bio_face_match fm;
		memset(&fm, 0, sizeof(fm));
		if (hasAcm) {
			memcpy(fm.acm_ctx_id, acmCtx, 16);
		}
		fm.op_id = realOpId;
		uint32_t score = ob_bio_distance_to_score_milli(best_dist);
		fm.score_milli = (score == 0u) ? 1u : score;
		fm.purpose = purpose;
		ob_dev_send_face_match(&fm);
	}

	BOOL credAdded = NO;
	BOOL unlocked = NO;
	if (hasAcm) {
		credAdded = ob_acm_add_biometry_credential(acmCtx);
		if (forUnlock) {
			unlocked = ob_aks_unlock_with_acm(acmCtx);
		}
	}

	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t n = ob_load_identity_records(recs);
	id ident = nil;
	if (n > 0) {
		ident = ob_make_bk_identity(&recs[0]);
	} else {
		/* QFS4008-only match before Face ID setup still needs a valid Pearl identity object. */
		struct ob_bio_identity_record synth;
		uint8_t zeroEnt[16] = { 0x4f, 0x6e, 0x65, 0x42, 0x69, 0x6f, 0x49, 0x44, 0, 0, 0, 0, 0, 0, 0, 1 };
		uint8_t uuid[16];
		ob_bio_uuidv4_from_entropy(uuid, zeroEnt);
		ob_bio_identity_init_default(&synth, uuid, 0, "Touch / Face ID");
		ident = ob_make_bk_identity(&synth);
	}

	NSString *kUnlocked = ob_resolve_bk_const("BKMatchDetailUnlocked", @"unlocked");
	NSString *kCred = ob_resolve_bk_const("BKMatchDetailCredentialAdded", @"credentialAdded");
	NSString *kLockout = ob_resolve_bk_const("BKMatchDetailLockoutState", @"lockoutState");
	BOOL unlockFlag = forUnlock ? YES : unlocked;
	NSDictionary *details = @{
		kUnlocked            : @(unlockFlag),
		@"unlocked"          : @(unlockFlag),
		kCred                : @(credAdded || !hasAcm),
		@"credentialAdded"   : @(credAdded || !hasAcm),
		kLockout             : @0,
		@"lockoutState"      : @0,
		@"result"            : @1,
	};

	pthread_mutex_lock(&g_bio_lock);
	NSArray *proxies = ob_snapshot_proxies_locked(clientId);
	pthread_mutex_unlock(&g_bio_lock);
	ob_emit_match_result(proxies, ident, details);
	os_log(g_log, "oneios-bio: match success op=%u src=%{public}s unlocked=%d cred=%d",
	    realOpId, from_face ? "face" : "qfs4008", unlockFlag ? 1 : 0, credAdded ? 1 : 0);
}

static void
ob_complete_match_failure(uint32_t op_id, BOOL locked_out)
{
	pthread_mutex_lock(&g_bio_lock);
	if (g_op.completed || g_op.kind != OB_OP_MATCH || (op_id != 0 && g_op.op_id != op_id)) {
		pthread_mutex_unlock(&g_bio_lock);
		return;
	}
	g_op.completed = YES;
	uint64_t clientId = g_op.client_id;
	ob_stop_camera_locked_async();
	NSArray *proxies = ob_snapshot_proxies_locked(clientId);
	pthread_mutex_unlock(&g_bio_lock);

	ob_dev_send_auth_cancel();

	NSString *kUnlocked = ob_resolve_bk_const("BKMatchDetailUnlocked", @"unlocked");
	NSString *kLockout = ob_resolve_bk_const("BKMatchDetailLockoutState", @"lockoutState");
	NSNumber *lockVal = @(locked_out ? 1 : 0);
	NSDictionary *details = @{
		kUnlocked       : @NO,
		@"unlocked"     : @NO,
		kLockout        : lockVal,
		@"lockoutState" : lockVal,
	};
	ob_emit_match_result(proxies, nil, details);
}

/* ---- Blocking /dev/oneios-bio reader thread (no event-polling syscalls) ---- */

static void *
ob_bio_reader_thread(void *arg)
{
	(void)arg;
	int fd = open(OB_BIO_DEV_PATH, O_RDWR);
	if (fd < 0) {
		os_log_error(g_log, "oneios-bio: open %s failed errno=%d", OB_BIO_DEV_PATH, errno);
		return NULL;
	}
	atomic_store(&g_bio_fd, fd);
	os_log(g_log, "oneios-bio: blocking reader attached to %s", OB_BIO_DEV_PATH);

	for (;;) {
		struct ob_bio_event ev;
		ssize_t n = read(fd, &ev, sizeof(ev));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			os_log_error(g_log, "oneios-bio: read failed errno=%d", errno);
			break;
		}
		if (n == 0) {
			break;
		}
		if ((size_t)n != sizeof(ev)) {
			continue;
		}

		@autoreleasepool {
			if (ev.msg_type == OB_BIO_EV_STATE && ev.payload_len == sizeof(struct ob_bio_state)) {
				struct ob_bio_state st;
				memcpy(&st, ev.payload, sizeof(st));
				pthread_mutex_lock(&g_bio_lock);
				g_persisted_lockout = st.lockout_state;
				pthread_mutex_unlock(&g_bio_lock);
				continue;
			}
			if (ev.msg_type == OB_BIO_EV_ACQUIRED && ev.payload_len == sizeof(struct ob_bio_acquired)) {
				struct ob_bio_acquired acq;
				memcpy(&acq, ev.payload, sizeof(acq));
				pthread_mutex_lock(&g_bio_lock);
				if (!g_op.completed && g_op.kind == OB_OP_ENROLL &&
				    (acq.op_id == 0 || acq.op_id == g_op.op_id)) {
					if (ob_bio_enroll_accept_touch(&g_enroll_sm)) {
						NSArray *proxies = ob_snapshot_proxies_locked(g_op.client_id);
						ob_emit_enroll_update(proxies, g_enroll_sm.percentage);
						if (g_enroll_sm.completed) {
							ob_complete_enroll_locked();
						}
					}
				} else if (!g_op.completed && g_op.kind == OB_OP_MATCH) {
					NSArray *proxies = ob_snapshot_proxies_locked(g_op.client_id);
					ob_emit_status_message(proxies, 63u);
				}
				pthread_mutex_unlock(&g_bio_lock);
				continue;
			}
			if (ev.msg_type == OB_BIO_EV_MATCH_OK && ev.payload_len == sizeof(struct ob_bio_match_ok)) {
				struct ob_bio_match_ok mok;
				memcpy(&mok, ev.payload, sizeof(mok));
				pthread_mutex_lock(&g_bio_lock);
				BOOL isEnroll = (!g_op.completed && g_op.kind == OB_OP_ENROLL &&
				                 (mok.op_id == 0 || mok.op_id == g_op.op_id));
				if (isEnroll) {
					if (ob_bio_enroll_accept_touch(&g_enroll_sm)) {
						NSArray *proxies = ob_snapshot_proxies_locked(g_op.client_id);
						ob_emit_enroll_update(proxies, g_enroll_sm.percentage);
						if (g_enroll_sm.completed) {
							ob_complete_enroll_locked();
						}
					}
					pthread_mutex_unlock(&g_bio_lock);
				} else {
					uint32_t opId = mok.op_id ? mok.op_id : g_op.op_id;
					pthread_mutex_unlock(&g_bio_lock);
					ob_complete_match_success(opId, NO, 0.0f);
				}
				continue;
			}
			if (ev.msg_type == OB_BIO_EV_MATCH_FAIL && ev.payload_len == sizeof(struct ob_bio_match_fail)) {
				struct ob_bio_match_fail mfail;
				memcpy(&mfail, ev.payload, sizeof(mfail));
				pthread_mutex_lock(&g_bio_lock);
				BOOL matchActive = (!g_op.completed && g_op.kind == OB_OP_MATCH &&
				                    (mfail.op_id == 0 || mfail.op_id == g_op.op_id));
				if (matchActive) {
					bool lockedOut = (mfail.lockout_ms > 0u);
					ob_bio_match_record_attempt_fail(&g_match_sm, &lockedOut);
					if (mfail.lockout_ms > 0u) {
						g_match_sm.lockout_state = 1u;
						lockedOut = true;
					}
					g_persisted_fails = g_match_sm.consecutive_fails;
					g_persisted_lockout = g_match_sm.lockout_state;
					uint32_t opId = g_op.op_id;
					pthread_mutex_unlock(&g_bio_lock);
					ob_complete_match_failure(opId, lockedOut ? YES : NO);
				} else {
					pthread_mutex_unlock(&g_bio_lock);
				}
				continue;
			}
			if (ev.msg_type == OB_BIO_EV_LOCKOUT && ev.payload_len == sizeof(struct ob_bio_lockout)) {
				struct ob_bio_lockout lo;
				memcpy(&lo, ev.payload, sizeof(lo));
				pthread_mutex_lock(&g_bio_lock);
				g_match_sm.lockout_state = lo.permanent ? 2u : 1u;
				g_persisted_lockout = g_match_sm.lockout_state;
				BOOL matchActive = (!g_op.completed && g_op.kind == OB_OP_MATCH);
				uint32_t opId = g_op.op_id;
				pthread_mutex_unlock(&g_bio_lock);
				if (matchActive) {
					ob_complete_match_failure(opId, YES);
				}
				continue;
			}
			if (ev.msg_type == OB_BIO_EV_ERROR && ev.payload_len == sizeof(struct ob_bio_error)) {
				struct ob_bio_error berr;
				memcpy(&berr, ev.payload, sizeof(berr));
				pthread_mutex_lock(&g_bio_lock);
				BOOL matchActive = (!g_op.completed && g_op.kind == OB_OP_MATCH &&
				                    (berr.op_id == 0 || berr.op_id == g_op.op_id));
				uint32_t opId = g_op.op_id;
				pthread_mutex_unlock(&g_bio_lock);
				if (matchActive) {
					ob_complete_match_failure(opId, NO);
				}
				continue;
			}
		}
	}

	atomic_store(&g_bio_fd, -1);
	close(fd);
	return NULL;
}

/* ---- Option extraction helpers ---- */

static BOOL
ob_extract_acm_from_obj(id obj, uint8_t out_acm[16])
{
	if (!obj || !out_acm) {
		return NO;
	}
	if ([obj isKindOfClass:[NSData class]]) {
		NSData *d = (NSData *)obj;
		if (d.length >= 16) {
			memcpy(out_acm, d.bytes, 16);
			return YES;
		}
		return NO;
	}
	if ([obj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *dict = (NSDictionary *)obj;
		NSArray *keys = @[
			@"credentialSet",
			@"BKMatchOptionCredentialSet",
			@"BKEnrollOptionCredentialSet",
			@"BKOptionCredentialSet",
			@"acmContext",
			@"ACMContext",
			@"externalizedContext",
		];
		for (NSString *k in keys) {
			id v = dict[k];
			if ([v isKindOfClass:[NSData class]] && ((NSData *)v).length >= 16) {
				memcpy(out_acm, ((NSData *)v).bytes, 16);
				return YES;
			}
		}
		for (id k in dict) {
			id v = dict[k];
			if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSData class]] &&
			    ((NSData *)v).length == 16) {
				NSString *lk = [(NSString *)k lowercaseString];
				if ([lk containsString:@"acm"] || [lk containsString:@"cred"] || [lk containsString:@"ctx"]) {
					memcpy(out_acm, ((NSData *)v).bytes, 16);
					return YES;
				}
			}
		}
	}
	return NO;
}

static BOOL
ob_extract_for_unlock(NSDictionary *opts)
{
	if (!opts || ![opts isKindOfClass:[NSDictionary class]]) {
		return NO;
	}
	for (id k in opts) {
		if (![k isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *lk = [(NSString *)k lowercaseString];
		if ([lk containsString:@"unlock"]) {
			id v = opts[k];
			if ([v respondsToSelector:@selector(boolValue)] && [v boolValue]) {
				return YES;
			}
		}
	}
	return NO;
}

/* ---- BiometricKitXPCExportedObject method hooks ---- */

static IMP g_orig_connect = NULL;
static IMP g_orig_disconnect = NULL;
static IMP g_orig_reg_delegate = NULL;
static IMP g_orig_pearl_init = NULL;
static IMP g_orig_pearl_start = NULL;

static void
ob_hook_connect(id self, SEL _cmd, id xpcClient, uint64_t clientId, id reply)
{
	pthread_mutex_lock(&g_bio_lock);
	ob_register_client_locked(self, xpcClient, clientId, NO);
	pthread_mutex_unlock(&g_bio_lock);

	if (g_orig_connect) {
		@try {
			((void (*)(id, SEL, id, uint64_t, id))g_orig_connect)(self, _cmd, xpcClient, clientId, reply);
			return;
		} @catch (__unused NSException *ex) {
		}
	}
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_disconnect(id self, SEL _cmd, uint64_t clientId, id reply)
{
	pthread_mutex_lock(&g_bio_lock);
	ob_unregister_client_locked(clientId, self);
	if (!g_op.completed && g_op.client_id == clientId) {
		g_op.completed = YES;
		ob_stop_camera_locked_async();
		ob_dev_send_auth_cancel();
	}
	pthread_mutex_unlock(&g_bio_lock);

	if (g_orig_disconnect) {
		@try {
			((void (*)(id, SEL, uint64_t, id))g_orig_disconnect)(self, _cmd, clientId, reply);
			return;
		} @catch (__unused NSException *ex) {
		}
	}
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_register_delegate(id self, SEL _cmd, BOOL reg, uint64_t clientId, id reply)
{
	pthread_mutex_lock(&g_bio_lock);
	ob_register_client_locked(self, nil, clientId, reg);
	pthread_mutex_unlock(&g_bio_lock);

	if (g_orig_reg_delegate) {
		@try {
			((void (*)(id, SEL, BOOL, uint64_t, id))g_orig_reg_delegate)(self, _cmd, reg, clientId, reply);
			return;
		} @catch (__unused NSException *ex) {
		}
	}
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_identities(id self, SEL _cmd, id group, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)group;
	(void)clientId;
	NSArray *arr = ob_load_bk_identities();
	ob_invoke_reply_block(reply, arr, 0, YES);
}

static void
ob_hook_get_identity_from_uuid(id self, SEL _cmd, NSUUID *uuid, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)clientId;
	id found = nil;
	if (uuid && [uuid isKindOfClass:[NSUUID class]]) {
		uint8_t target[16];
		[uuid getUUIDBytes:target];
		struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
		size_t n = ob_load_identity_records(recs);
		for (size_t i = 0; i < n; i++) {
			if (memcmp(recs[i].uuid, target, 16) == 0) {
				found = ob_make_bk_identity(&recs[i]);
				break;
			}
		}
	}
	ob_invoke_reply_block(reply, found, 0, YES);
}

static void
ob_hook_update_identity(id self, SEL _cmd, id identity, id opts, BOOL async, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)opts;
	(void)async;
	(void)clientId;
	if (identity) {
		@try {
			NSUUID *uuid = [identity respondsToSelector:@selector(uuid)]
			    ? ((id (*)(id, SEL))objc_msgSend)(identity, @selector(uuid)) : nil;
			NSString *name = [identity respondsToSelector:@selector(name)]
			    ? ((id (*)(id, SEL))objc_msgSend)(identity, @selector(name)) : nil;
			if (uuid && name) {
				uint8_t target[16];
				[uuid getUUIDBytes:target];
				struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
				size_t n = ob_load_identity_records(recs);
				for (size_t i = 0; i < n; i++) {
					if (memcmp(recs[i].uuid, target, 16) == 0) {
						snprintf(recs[i].name, sizeof(recs[i].name), "%s", name.UTF8String);
						(void)ob_save_identity_records(recs, n);
						break;
					}
				}
			}
		} @catch (__unused NSException *ex) {
		}
	}
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_remove_identity_by_uuid(id identity)
{
	if (!identity) {
		return;
	}
	@try {
		NSUUID *uuid = [identity respondsToSelector:@selector(uuid)]
		    ? ((id (*)(id, SEL))objc_msgSend)(identity, @selector(uuid)) : nil;
		if (!uuid) {
			return;
		}
		uint8_t target[16];
		[uuid getUUIDBytes:target];
		struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
		size_t n = ob_load_identity_records(recs);
		struct ob_bio_identity_record kept[OB_BIO_MAX_IDENTITIES];
		size_t kn = 0;
		for (size_t i = 0; i < n; i++) {
			if (memcmp(recs[i].uuid, target, 16) != 0) {
				kept[kn++] = recs[i];
			}
		}
		(void)ob_save_identity_records(kept, kn);
		if (kn == 0) {
			pthread_mutex_lock(&g_bio_lock);
			g_enrolled_prints = nil;
			pthread_mutex_unlock(&g_bio_lock);
			[[NSFileManager defaultManager] removeItemAtPath:kOneiOSBioFaceArchivePath error:nil];
		}
	} @catch (__unused NSException *ex) {
	}
}

static void
ob_hook_remove_identity(id self, SEL _cmd, id identity, id opts, BOOL async, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)opts;
	(void)async;
	(void)clientId;
	ob_remove_identity_by_uuid(identity);
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_remove_identity_short(id self, SEL _cmd, id identity, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)clientId;
	ob_remove_identity_by_uuid(identity);
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_remove_all_identities(void)
{
	struct ob_bio_identity_record empty[1];
	memset(empty, 0, sizeof(empty));
	(void)ob_save_identity_records(empty, 0u);
	pthread_mutex_lock(&g_bio_lock);
	g_enrolled_prints = nil;
	g_persisted_fails = 0;
	g_persisted_lockout = 0;
	ob_bio_match_reset_lockout(&g_match_sm);
	pthread_mutex_unlock(&g_bio_lock);
	[[NSFileManager defaultManager] removeItemAtPath:kOneiOSBioFaceArchivePath error:nil];
}

static void
ob_hook_remove_all(id self, SEL _cmd, uint32_t user, id opts, BOOL async, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)opts;
	(void)async;
	(void)clientId;
	ob_remove_all_identities();
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_remove_all_short(id self, SEL _cmd, uint32_t user, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)clientId;
	ob_remove_all_identities();
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_get_max_identity_count(id self, SEL _cmd, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)clientId;
	ob_invoke_reply_block(reply, nil, (int64_t)OB_BIO_MAX_IDENTITIES, NO);
}

static void
ob_hook_get_free_identity_count(id self, SEL _cmd, uint32_t type, uint32_t user, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)type;
	(void)user;
	(void)clientId;
	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t n = ob_load_identity_records(recs);
	int64_t freeCount = (n < OB_BIO_MAX_IDENTITIES) ? (int64_t)(OB_BIO_MAX_IDENTITIES - n) : 0;
	ob_invoke_reply_block(reply, nil, freeCount, NO);
}

static void
ob_hook_get_free_identity_count_short(id self, SEL _cmd, uint32_t type, uint64_t clientId, id reply)
{
	ob_hook_get_free_identity_count(self, _cmd, type, OB_BIO_DEFAULT_USER_ID, clientId, reply);
}

static void
ob_hook_get_lockout_state(id self, SEL _cmd, uint32_t user, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)clientId;
	struct ob_bio_state st;
	uint8_t drvLock = 0;
	if (ob_read_bio_state(&st)) {
		drvLock = st.lockout_state;
	}
	pthread_mutex_lock(&g_bio_lock);
	int64_t state = (g_persisted_lockout != 0u || drvLock != 0u) ? 1 : 0;
	pthread_mutex_unlock(&g_bio_lock);
	ob_invoke_reply_block(reply, nil, state, NO);
}

static void
ob_hook_force_lockout(id self, SEL _cmd, uint32_t user, id opts, BOOL async, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)opts;
	(void)async;
	(void)clientId;
	pthread_mutex_lock(&g_bio_lock);
	g_persisted_lockout = 1u;
	g_match_sm.lockout_state = 1u;
	pthread_mutex_unlock(&g_bio_lock);
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_get_protected_config(id self, SEL _cmd, uint32_t user, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)clientId;
	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t n = ob_load_identity_records(recs);
	NSDictionary *dict = (n > 0) ? ob_protected_config_to_dict(&recs[0].config)
	                             : ob_protected_config_to_dict(NULL);
	ob_invoke_reply_block(reply, dict, 0, YES);
}

static void
ob_hook_get_sys_protected_config(id self, SEL _cmd, uint64_t clientId, id reply)
{
	ob_hook_get_protected_config(self, _cmd, OB_BIO_DEFAULT_USER_ID, clientId, reply);
}

static void
ob_hook_set_protected_config(id self, SEL _cmd, NSDictionary *cfgDict, uint32_t user, id opts, BOOL async, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)user;
	(void)opts;
	(void)async;
	(void)clientId;
	struct ob_bio_identity_record recs[OB_BIO_MAX_IDENTITIES];
	size_t n = ob_load_identity_records(recs);
	for (size_t i = 0; i < n; i++) {
		ob_apply_dict_to_protected_config(cfgDict, &recs[i].config);
	}
	if (n > 0) {
		(void)ob_save_identity_records(recs, n);
	}
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_set_protected_config_short(id self, SEL _cmd, NSDictionary *cfgDict, id opts, BOOL async, uint64_t clientId, id reply)
{
	ob_hook_set_protected_config(self, _cmd, cfgDict, OB_BIO_DEFAULT_USER_ID, opts, async, clientId, reply);
}

static void
ob_hook_enroll(id self, SEL _cmd, int type, uint32_t user, NSDictionary *opts, BOOL async, uint64_t clientId, id reply)
{
	(void)_cmd;
	(void)type;
	(void)async;
	uint32_t opId = atomic_fetch_add(&g_next_op_id, 1u);

	uint8_t acmCtx[16];
	BOOL hasAcm = ob_extract_acm_from_obj(opts, acmCtx);

	pthread_mutex_lock(&g_bio_lock);
	ob_register_client_locked(self, nil, clientId, YES);
	ob_stop_camera_locked_async();
	ob_bio_enroll_init(&g_enroll_sm);
	g_enroll_prints = [NSMutableArray arrayWithCapacity:OB_BIO_ENROLL_POSE_BINS];
	memset(&g_op, 0, sizeof(g_op));
	g_op.kind = OB_OP_ENROLL;
	g_op.op_id = opId;
	g_op.client_id = clientId;
	g_op.user_id = user ? user : OB_BIO_DEFAULT_USER_ID;
	g_op.purpose = OB_BIO_PURPOSE_ENROLL;
	g_op.has_acm_ctx = hasAcm;
	if (hasAcm) {
		memcpy(g_op.acm_ctx_id, acmCtx, 16);
	}
	NSArray *proxies = ob_snapshot_proxies_locked(clientId);
	pthread_mutex_unlock(&g_bio_lock);

	ob_invoke_reply_block(reply, nil, 0, NO);
	ob_emit_status_message(proxies, 100u);

	if (ob_bio_mode_allows_fp(g_bio_mode)) {
		struct ob_bio_auth_start startCfg;
		memset(&startCfg, 0, sizeof(startCfg));
		startCfg.op_id = opId;
		startCfg.purpose = OB_BIO_PURPOSE_ENROLL;
		startCfg.flags = OB_BIO_FLAG_FP_ALLOWED;
		if (hasAcm) {
			memcpy(startCfg.acm_ctx_id, acmCtx, 16);
		}
		ob_dev_send_auth_start(&startCfg);
	}
	if (ob_bio_mode_allows_face(g_bio_mode)) {
		ob_start_camera_capture(opId, YES, 0ULL);
	}
	os_log(g_log, "oneios-bio: enroll started op=%u mode=%u acm=%d", opId, g_bio_mode, hasAcm ? 1 : 0);
}

static void
ob_hook_enroll_continue(id self, SEL _cmd, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)clientId;
	ob_invoke_reply_block(reply, nil, 0, NO);
}

static void
ob_hook_match(id self, SEL _cmd, id matchInput, NSDictionary *opts, BOOL async, uint64_t clientId, id reply)
{
	(void)_cmd;
	(void)async;
	uint32_t opId = atomic_fetch_add(&g_next_op_id, 1u);

	uint8_t acmCtx[16];
	BOOL hasAcm = ob_extract_acm_from_obj(opts, acmCtx) || ob_extract_acm_from_obj(matchInput, acmCtx);
	BOOL forUnlock = ob_extract_for_unlock(opts);
	if (!forUnlock && [matchInput isKindOfClass:[NSDictionary class]]) {
		forUnlock = ob_extract_for_unlock((NSDictionary *)matchInput);
	}
	uint8_t purpose = forUnlock ? OB_BIO_PURPOSE_UNLOCK : OB_BIO_PURPOSE_IDENTIFY;

	pthread_mutex_lock(&g_bio_lock);
	ob_register_client_locked(self, nil, clientId, YES);

	struct ob_bio_state drvState;
	uint8_t drvLock = ob_read_bio_state(&drvState) ? drvState.lockout_state : 0u;
	if (g_persisted_lockout != 0u || drvLock != 0u) {
		NSArray *proxies = ob_snapshot_proxies_locked(clientId);
		pthread_mutex_unlock(&g_bio_lock);
		ob_invoke_reply_block(reply, nil, 0, NO);
		ob_emit_match_result(proxies, nil, @{
			@"lockoutState" : @1,
			@"unlocked"     : @NO,
		});
		return;
	}

	ob_stop_camera_locked_async();
	if (!g_enrolled_prints) {
		g_enrolled_prints = ob_load_enrolled_face_prints();
	}
	BOOL haveFaceEnrolled = (g_enrolled_prints && g_enrolled_prints.count > 0);
	ob_bio_match_init(&g_match_sm, opId, g_persisted_fails, g_persisted_lockout);

	memset(&g_op, 0, sizeof(g_op));
	g_op.kind = OB_OP_MATCH;
	g_op.op_id = opId;
	g_op.client_id = clientId;
	g_op.for_unlock = forUnlock;
	g_op.purpose = purpose;
	g_op.has_acm_ctx = hasAcm;
	if (hasAcm) {
		memcpy(g_op.acm_ctx_id, acmCtx, 16);
	}
	pthread_mutex_unlock(&g_bio_lock);

	ob_invoke_reply_block(reply, nil, 0, NO);

	/* Race 1: Arm QFS4008 ultrasonic fingerprint in TrustZone via /dev/oneios-bio. */
	if (ob_bio_mode_allows_fp(g_bio_mode)) {
		struct ob_bio_auth_start startCfg;
		memset(&startCfg, 0, sizeof(startCfg));
		startCfg.op_id = opId;
		startCfg.purpose = purpose;
		startCfg.flags = OB_BIO_FLAG_FP_ALLOWED;
		if (forUnlock) {
			startCfg.flags |= OB_BIO_FLAG_FOR_UNLOCK;
		}
		if (haveFaceEnrolled && ob_bio_mode_allows_face(g_bio_mode)) {
			startCfg.flags |= OB_BIO_FLAG_FACE_ALLOWED;
		}
		if (hasAcm) {
			memcpy(startCfg.acm_ctx_id, acmCtx, 16);
		}
		ob_dev_send_auth_start(&startCfg);
	}

	/* Race 2: Short (<= 4 s) front-camera Vision loop if face mode + embeddings exist. */
	if (ob_bio_mode_allows_face(g_bio_mode) && haveFaceEnrolled) {
		ob_start_camera_capture(opId, NO, OB_BIO_FACE_TIMEOUT_MS);
	}

	os_log(g_log, "oneios-bio: match started op=%u mode=%u unlock=%d face=%d",
	    opId, g_bio_mode, forUnlock ? 1 : 0, haveFaceEnrolled ? 1 : 0);
}

static void
ob_hook_detect_presence(id self, SEL _cmd, NSDictionary *opts, BOOL async, uint64_t clientId, id reply)
{
	(void)_cmd;
	(void)opts;
	(void)async;
	pthread_mutex_lock(&g_bio_lock);
	ob_register_client_locked(self, nil, clientId, YES);
	NSArray *proxies = ob_snapshot_proxies_locked(clientId);
	pthread_mutex_unlock(&g_bio_lock);
	ob_invoke_reply_block(reply, nil, 0, NO);
	ob_emit_status_message(proxies, 63u);
}

static void
ob_hook_cancel(id self, SEL _cmd, uint64_t clientId, id reply)
{
	(void)self;
	(void)_cmd;
	(void)clientId;
	pthread_mutex_lock(&g_bio_lock);
	g_op.completed = YES;
	g_op.kind = OB_OP_NONE;
	ob_stop_camera_locked_async();
	pthread_mutex_unlock(&g_bio_lock);
	ob_dev_send_auth_cancel();
	ob_invoke_reply_block(reply, nil, 0, NO);
}

/* ---- BiometricKitXPCServerPearl hardware-gate bypass ---- */

static id
ob_hook_pearl_init(id self, SEL _cmd)
{
	if (g_orig_pearl_init) {
		@try {
			id res = ((id (*)(id, SEL))g_orig_pearl_init)(self, _cmd);
			if (res) {
				ob_post_server_started();
				return res;
			}
		} @catch (__unused NSException *ex) {
		}
	}
	Class superCls = class_getSuperclass(object_getClass(self));
	if (superCls) {
		struct objc_super sup = { self, superCls };
		@try {
			id res = ((id (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, @selector(init));
			if (res) {
				ob_post_server_started();
				return res;
			}
		} @catch (__unused NSException *ex) {
		}
	}
	ob_post_server_started();
	return self;
}

static BOOL
ob_hook_pearl_yes(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

static int
ob_hook_pearl_start(id self, SEL _cmd)
{
	if (g_orig_pearl_start) {
		@try {
			(void)((int (*)(id, SEL))g_orig_pearl_start)(self, _cmd);
		} @catch (__unused NSException *ex) {
		}
	}
	ob_post_server_started();
	return 0;
}

static void
ob_replace_method(Class cls, SEL sel, IMP newImp, IMP *origOut)
{
	if (!cls || !sel || !newImp) {
		return;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return;
	}
	IMP old = method_setImplementation(m, newImp);
	if (origOut && !*origOut) {
		*origOut = old;
	}
}

static void
ob_replace_class_method(Class cls, SEL sel, IMP newImp)
{
	if (!cls || !sel || !newImp) {
		return;
	}
	Method m = class_getClassMethod(cls, sel);
	if (!m) {
		return;
	}
	(void)method_setImplementation(m, newImp);
}

static atomic_bool g_bkd_hooks_installed = false;

static void
ob_try_install_biometrickitd_hooks(void)
{
	Class expCls = NSClassFromString(@"BiometricKitXPCExportedObject");
	Class pearlCls = NSClassFromString(@"BiometricKitXPCServerPearl");
	if (!expCls && !pearlCls) {
		return;
	}
	if (atomic_exchange(&g_bkd_hooks_installed, true)) {
		return;
	}

	if (pearlCls) {
		ob_replace_method(pearlCls, @selector(init), (IMP)ob_hook_pearl_init, &g_orig_pearl_init);
		ob_replace_method(pearlCls, @selector(start), (IMP)ob_hook_pearl_start, &g_orig_pearl_start);
		ob_replace_method(pearlCls, @selector(initDevice), (IMP)ob_hook_pearl_yes, NULL);
		ob_replace_method(pearlCls, @selector(deviceAvailable), (IMP)ob_hook_pearl_yes, NULL);
		ob_replace_method(pearlCls, @selector(isHardwareSupported), (IMP)ob_hook_pearl_yes, NULL);
		ob_replace_class_method(pearlCls, @selector(isHardwareSupported), (IMP)ob_hook_pearl_yes);
		ob_replace_class_method(pearlCls, @selector(isPearlSupported), (IMP)ob_hook_pearl_yes);
		os_log(g_log, "oneios-bio: hooked BiometricKitXPCServerPearl");
	}

	Class srvCls = NSClassFromString(@"BiometricKitXPCServer");
	if (srvCls) {
		ob_replace_method(srvCls, @selector(isHardwareSupported), (IMP)ob_hook_pearl_yes, NULL);
		ob_replace_class_method(srvCls, @selector(isHardwareSupported), (IMP)ob_hook_pearl_yes);
	}

	if (expCls) {
		ob_replace_method(expCls, @selector(connect:client:replyBlock:), (IMP)ob_hook_connect, &g_orig_connect);
		ob_replace_method(expCls, @selector(disconnect:replyBlock:), (IMP)ob_hook_disconnect, &g_orig_disconnect);
		ob_replace_method(expCls, @selector(registerDelegate:client:replyBlock:), (IMP)ob_hook_register_delegate, &g_orig_reg_delegate);
		ob_replace_method(expCls, @selector(enroll:user:options:async:client:replyBlock:), (IMP)ob_hook_enroll, NULL);
		ob_replace_method(expCls, @selector(match:options:async:client:replyBlock:), (IMP)ob_hook_match, NULL);
		ob_replace_method(expCls, @selector(detectPresenceWithOptions:async:client:replyBlock:), (IMP)ob_hook_detect_presence, NULL);
		ob_replace_method(expCls, @selector(cancel:replyBlock:), (IMP)ob_hook_cancel, NULL);
		ob_replace_method(expCls, @selector(enrollContinue:replyBlock:), (IMP)ob_hook_enroll_continue, NULL);
		ob_replace_method(expCls, @selector(identities:client:replyBlock:), (IMP)ob_hook_identities, NULL);
		ob_replace_method(expCls, @selector(getIdentityFromUUID:client:replyBlock:), (IMP)ob_hook_get_identity_from_uuid, NULL);
		ob_replace_method(expCls, @selector(updateIdentity:options:async:client:replyBlock:), (IMP)ob_hook_update_identity, NULL);
		ob_replace_method(expCls, @selector(removeIdentity:options:async:client:replyBlock:), (IMP)ob_hook_remove_identity, NULL);
		ob_replace_method(expCls, @selector(removeIdentity:client:replyBlock:), (IMP)ob_hook_remove_identity_short, NULL);
		ob_replace_method(expCls, @selector(removeAllIdentitiesForUser:options:async:client:replyBlock:), (IMP)ob_hook_remove_all, NULL);
		ob_replace_method(expCls, @selector(removeAllIdentitiesForUser:client:replyBlock:), (IMP)ob_hook_remove_all_short, NULL);
		ob_replace_method(expCls, @selector(getMaxIdentityCount:client:replyBlock:), (IMP)ob_hook_get_max_identity_count, NULL);
		ob_replace_method(expCls, @selector(getFreeIdentityCount:user:client:replyBlock:), (IMP)ob_hook_get_free_identity_count, NULL);
		ob_replace_method(expCls, @selector(getFreeIdentityCount:client:replyBlock:), (IMP)ob_hook_get_free_identity_count_short, NULL);
		ob_replace_method(expCls, @selector(getBioLockoutStateForUser:client:replyBlock:), (IMP)ob_hook_get_lockout_state, NULL);
		ob_replace_method(expCls, @selector(forceBioLockoutForUser:options:async:client:replyBlock:), (IMP)ob_hook_force_lockout, NULL);
		ob_replace_method(expCls, @selector(getProtectedConfigurationForUser:client:replyBlock:), (IMP)ob_hook_get_protected_config, NULL);
		ob_replace_method(expCls, @selector(getSystemProtectedConfiguration:replyBlock:), (IMP)ob_hook_get_sys_protected_config, NULL);
		ob_replace_method(expCls, @selector(setProtectedConfiguration:user:options:async:client:replyBlock:), (IMP)ob_hook_set_protected_config, NULL);
		ob_replace_method(expCls, @selector(setProtectedConfiguration:options:async:client:replyBlock:), (IMP)ob_hook_set_protected_config_short, NULL);
		os_log(g_log, "oneios-bio: hooked BiometricKitXPCExportedObject");
	}
}

/* ---- Role 2: Preferences / SpringBoard (BKUIPearlVideoCaptureSession front-RGB fallback) ---- */

static IMP g_orig_bkui_front_camera = NULL;
static atomic_bool g_bkui_hooks_installed = false;

static id
ob_hook_bkui_front_camera(id self, SEL _cmd)
{
	if (g_orig_bkui_front_camera) {
		@try {
			id dev = ((id (*)(id, SEL))g_orig_bkui_front_camera)(self, _cmd);
			if (dev) {
				return dev;
			}
		} @catch (__unused NSException *ex) {
		}
	}
	if (!ob_ensure_av_loaded()) {
		return nil;
	}
	Class devCls = NSClassFromString(@"AVCaptureDevice");
	if (!devCls) {
		return nil;
	}
	/* AVCaptureDevicePositionFront == 2 */
	return ((id (*)(id, SEL, id, id, long))objc_msgSend)(
	    devCls,
	    @selector(defaultDeviceWithDeviceType:mediaType:position:),
	    g_dyn.av_device_type_wide,
	    g_dyn.av_media_type_video,
	    2L);
}

static void
ob_hook_bkui_coexistence_void(id self, SEL _cmd, id camera)
{
	(void)self;
	(void)_cmd;
	(void)camera;
}

static BOOL
ob_hook_bkui_coexistence_bool(id self, SEL _cmd, id camera)
{
	(void)self;
	(void)_cmd;
	(void)camera;
	return YES;
}

static void
ob_install_coexistence_safe_hook(Class cls, SEL sel)
{
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return;
	}
	char *retType = method_copyReturnType(m);
	BOOL isVoid = (retType && retType[0] == 'v');
	free(retType);
	(void)method_setImplementation(m, isVoid ? (IMP)ob_hook_bkui_coexistence_void : (IMP)ob_hook_bkui_coexistence_bool);
}

static void
ob_try_install_ui_hooks(void)
{
	Class vcCls = NSClassFromString(@"BKUIPearlVideoCaptureSession");
	if (!vcCls) {
		return;
	}
	if (atomic_exchange(&g_bkui_hooks_installed, true)) {
		return;
	}
	ob_replace_method(vcCls, @selector(_frontCamera), (IMP)ob_hook_bkui_front_camera, &g_orig_bkui_front_camera);
	ob_install_coexistence_safe_hook(vcCls, @selector(configureFaceIDCoexistenceForCamera:));
	ob_install_coexistence_safe_hook(vcCls, @selector(enableFaceIDCoexistenceForCamera:));
	os_log(g_log, "oneios-bio: hooked BKUIPearlVideoCaptureSession front-RGB fallback");
}

static void
ob_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)mh;
	(void)vmaddr_slide;
	if (g_role == OB_BIO_ROLE_BIOMETRICKITD) {
		ob_try_install_biometrickitd_hooks();
	} else if (g_role == OB_BIO_ROLE_PREFERENCES || g_role == OB_BIO_ROLE_SPRINGBOARD) {
		ob_try_install_ui_hooks();
	}
}

/* ---- Constructor ---- */

__attribute__((constructor))
static void
oneios_bio_init(void)
{
	enum ob_bio_proc_role role = ob_bio_classify_process(getprogname());
	if (role == OB_BIO_ROLE_INERT) {
		return;
	}

	uint32_t mode = OB_BIO_MODE_OFF;
	if (!ob_read_bio_mode(&mode) || !ob_bio_mode_is_enabled(mode)) {
		return; /* S24 Ultra or bio=off: 100% inert, zero hooks installed */
	}

	g_role = role;
	g_bio_mode = mode;

	const char *roleTag = "bio";
	switch (role) {
	case OB_BIO_ROLE_BIOMETRICKITD: roleTag = "biometrickitd"; break;
	case OB_BIO_ROLE_PREFERENCES:   roleTag = "Preferences";   break;
	case OB_BIO_ROLE_SPRINGBOARD:   roleTag = "SpringBoard";   break;
	case OB_BIO_ROLE_COREAUTHD:     roleTag = "coreauthd";     break;
	default: break;
	}
	g_log = os_log_create("com.oneios.bio", roleTag);
	os_log(g_log, "oneios-bio: active role=%{public}s mode=%u", roleTag, g_bio_mode);

	if (role == OB_BIO_ROLE_BIOMETRICKITD) {
		g_xpc_dispatch_q = dispatch_queue_create("com.oneios.bio.xpc", DISPATCH_QUEUE_SERIAL);
		g_cam_queue = dispatch_queue_create("com.oneios.bio.cam", DISPATCH_QUEUE_SERIAL);
		g_vision_queue = dispatch_queue_create("com.oneios.bio.vision", DISPATCH_QUEUE_SERIAL);

		ob_try_install_biometrickitd_hooks();
		_dyld_register_func_for_add_image(ob_dyld_image_added);

		pthread_attr_t attr;
		pthread_attr_init(&attr);
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
		pthread_t tid;
		int rc = pthread_create(&tid, &attr, ob_bio_reader_thread, NULL);
		pthread_attr_destroy(&attr);
		if (rc != 0) {
			os_log_error(g_log, "oneios-bio: pthread_create failed rc=%d", rc);
		}
	} else if (role == OB_BIO_ROLE_PREFERENCES || role == OB_BIO_ROLE_SPRINGBOARD) {
		ob_try_install_ui_hooks();
		_dyld_register_func_for_add_image(ob_dyld_image_added);
	}
}
