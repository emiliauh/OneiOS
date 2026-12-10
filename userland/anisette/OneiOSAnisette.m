/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS opt-in Anisette v3 guest hook (liboneios-anisette.dylib, arm64e iOS 27).
 *
 * Active ONLY inside `akd` AND when ONEIOS_ANISETTE_URL (or /private/var/oneios/anisette.conf
 * `url=...`) is configured and validates cleanly. Completely inert otherwise (zero swizzles).
 *
 * Dual transport (all serialized under NSLock, 15s timeouts, zero event-polling syscalls):
 *   - http:// / ws://  : direct blocking POSIX TCP + RFC 6455 WebSocket (bypasses ATS on oneios0 TAP)
 *   - https:// / wss://: NSURLSession / NSURLSessionWebSocketTask
 *
 * Privacy invariants:
 *   - Zero PII, emails, passwords, raw adi_pb, MID, OTP, spim, cpim, ptm, or tk logged.
 */
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <arpa/inet.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <mach/mach_time.h>
#import <mach-o/dyld.h>
#import <netdb.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "oneios_anisette_proto.h"

/* ---- Shared C Contract with OneiOSAnisetteHeaders.m ---- */

__attribute__((visibility("default")))
bool oneios_anisette_current_identity(
    char *md_lu_out, size_t md_lu_cap,
    char *device_id_out, size_t device_id_cap,
    char *client_info_out, size_t client_info_cap,
    char *user_agent_out, size_t user_agent_cap);

extern void oneios_anisette_install_header_hooks(void) __attribute__((weak));

/* ---- Constants ---- */

static const char *const kOneiOSAnisetteConfPath = "/private/var/oneios/anisette.conf";
static NSString *const kGsaLookupV1URL = @"https://gsa.apple.com/grandslam/GsService2/lookup";
static NSString *const kGsaLookupV2URL = @"https://gsa.apple.com/grandslam/GsService2/lookup/v2";
static NSString *const kDefaultsIdentifierKey = @"com.oneios.anisette.identifier";
static NSString *const kDefaultsAdiPbKey = @"com.oneios.anisette.adi_pb";
static NSString *const kDefaultsAdiPbPrefix = @"com.oneios.anisette.adi_pb.";
static NSString *const kDefaultsLastUrlKey = @"com.oneios.anisette.last_url";
static NSString *const kDefaultsLastRinfoKey = @"com.oneios.anisette.last_rinfo";

static const int kTimeoutSeconds = 22;
static const uint64_t kV3BackoffDurationNs = 300ULL * 1000000000ULL;
static const size_t kMaxHttpBodyBytes = 262144u;
static const size_t kMaxHttpHeaderBytes = 16384u;
static const size_t kMaxWsFrameBytes = 65536u;

/* ---- Global State ---- */

struct oa_server_slot {
	struct oneios_anisette_url url;
	uint64_t cooldown_until_ns;
	bool client_info_fetched;
};

struct oa_otp_cache_slot {
	bool valid;
	uint64_t created_ns;
	struct oneios_anisette_headers hdrs;
};

static os_log_t g_log = NULL;
static bool g_active = false;
static struct oa_server_slot g_servers[ONEIOS_ANISETTE_MAX_SERVERS];
static size_t g_server_count = 0;
static char g_canonical_url[ONEIOS_ANISETTE_URL_MAX];

static pthread_mutex_t g_id_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_otp_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_session_lock = PTHREAD_MUTEX_INITIALIZER;
static struct oa_otp_cache_slot g_otp_cache;
static bool g_has_identity = false;
static uint8_t g_identifier[16];
static char g_md_lu[65];
static char g_device_id[37];
static bool g_using_v1_identity = false;
static char g_v1_md_lu[128];
static char g_v1_device_id[128];
static char g_client_info[ONEIOS_ANISETTE_CLIENT_INFO_MAX];
static char g_user_agent[ONEIOS_ANISETTE_USER_AGENT_MAX];
static uint64_t g_last_rinfo = 17106176ULL;
static bool g_has_last_rinfo = false;

static bool g_client_info_auto = false;
static bool g_user_agent_explicit = false;
static uint64_t g_v3_backoff_until_ns = 0;

static NSLock *g_net_lock = nil;
static NSURLSession *g_url_session = nil;
static dispatch_queue_t g_async_queue = nil;

static atomic_bool g_adi_hooked = false;
static atomic_bool g_native_hooked = false;

/* ---- Original IMPs ---- */

typedef int (*OAADIGetRoutingInfoIMP)(id, SEL, uint64_t *, id);
typedef int (*OAADIRequestOTPIMP)(id, SEL, id, uint8_t **, uint32_t *, uint8_t **, uint32_t *);
typedef int (*OAADIEraseIMP)(id, SEL, id);
typedef int (*OAADIDisposeIMP)(id, SEL, void *);

typedef id (*OANativeAnisetteDataIMP)(id, SEL, NSError *__autoreleasing *);
typedef void (*OANativeFetchIMP)(id, SEL, BOOL, void (^)(id, NSError *));
typedef void (*OANativeBoolCompletionIMP)(id, SEL, void (^)(BOOL, NSError *));

static OAADIGetRoutingInfoIMP g_orig_adi_get_rinfo = NULL;
static OAADIRequestOTPIMP g_orig_adi_request_otp = NULL;
static OAADIEraseIMP g_orig_adi_erase = NULL;
static OAADIDisposeIMP g_orig_adi_dispose = NULL;

static OANativeAnisetteDataIMP g_orig_native_anisette_data = NULL;
static OANativeFetchIMP g_orig_native_fetch = NULL;
static OANativeBoolCompletionIMP g_orig_native_provision = NULL;
static OANativeBoolCompletionIMP g_orig_native_erase = NULL;

/* ---- Pointer Tracking Table for AKADIProxy +dispose: ---- */

static pthread_mutex_t g_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
static void **g_alloc_ptrs = NULL;
static size_t g_alloc_count = 0;
static size_t g_alloc_cap = 0;

static bool
oa_alloc_track(void *ptr)
{
	if (!ptr) {
		return false;
	}
	pthread_mutex_lock(&g_alloc_lock);
	if (g_alloc_count == g_alloc_cap) {
		size_t new_cap = g_alloc_cap == 0 ? 64u : g_alloc_cap * 2u;
		void **next = (void **)realloc(g_alloc_ptrs, new_cap * sizeof(void *));
		if (!next) {
			pthread_mutex_unlock(&g_alloc_lock);
			return false;
		}
		g_alloc_ptrs = next;
		g_alloc_cap = new_cap;
	}
	g_alloc_ptrs[g_alloc_count++] = ptr;
	pthread_mutex_unlock(&g_alloc_lock);
	return true;
}

static bool
oa_alloc_untrack_and_free(void *ptr)
{
	if (!ptr) {
		return false;
	}
	bool owned = false;
	pthread_mutex_lock(&g_alloc_lock);
	for (size_t i = 0; i < g_alloc_count; i++) {
		if (g_alloc_ptrs[i] == ptr) {
			g_alloc_ptrs[i] = g_alloc_ptrs[g_alloc_count - 1u];
			g_alloc_count--;
			owned = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_alloc_lock);
	if (owned) {
		free(ptr);
	}
	return owned;
}

/* ---- Helpers ---- */

static void
oa_copy_str(char *dst, size_t cap, const char *src)
{
	if (!dst || cap == 0) {
		return;
	}
	if (!src || src[0] == '\0') {
		dst[0] = '\0';
		return;
	}
	size_t n = strlen(src);
	if (n >= cap) {
		n = cap - 1u;
	}
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static bool
oa_random_bytes(uint8_t *buf, size_t len)
{
	if (!buf || len == 0) {
		return false;
	}
	if (SecRandomCopyBytes(kSecRandomDefault, len, buf) == errSecSuccess) {
		return true;
	}
	arc4random_buf(buf, len);
	return true;
}

static NSURLSession *
oa_create_url_session(void)
{
	NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
	cfg.timeoutIntervalForRequest = (NSTimeInterval)kTimeoutSeconds;
	cfg.timeoutIntervalForResource = (NSTimeInterval)kTimeoutSeconds;
	cfg.HTTPShouldSetCookies = NO;
	cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
	cfg.URLCache = nil;
	return [NSURLSession sessionWithConfiguration:cfg];
}

static NSURLSession *
oa_get_url_session(void)
{
	pthread_mutex_lock(&g_session_lock);
	if (!g_url_session) {
		g_url_session = oa_create_url_session();
	}
	NSURLSession *session = g_url_session;
	pthread_mutex_unlock(&g_session_lock);
	return session;
}

static void
oa_reset_url_session(void)
{
	pthread_mutex_lock(&g_session_lock);
	NSURLSession *old = g_url_session;
	g_url_session = oa_create_url_session();
	pthread_mutex_unlock(&g_session_lock);
	if (old) {
		[old invalidateAndCancel];
	}
}

__attribute__((visibility("default")))
bool
oneios_anisette_current_identity(
    char *md_lu_out, size_t md_lu_cap,
    char *device_id_out, size_t device_id_cap,
    char *client_info_out, size_t client_info_cap,
    char *user_agent_out, size_t user_agent_cap)
{
	pthread_mutex_lock(&g_id_lock);
	bool ready = g_active && g_has_identity;
	if (!ready) {
		oa_copy_str(md_lu_out, md_lu_cap, "");
		oa_copy_str(device_id_out, device_id_cap, "");
		oa_copy_str(client_info_out, client_info_cap, "");
		oa_copy_str(user_agent_out, user_agent_cap, "");
		pthread_mutex_unlock(&g_id_lock);
		return false;
	}
	const char *active_md_lu = (g_using_v1_identity && g_v1_md_lu[0] != '\0') ? g_v1_md_lu : g_md_lu;
	const char *active_device_id = (g_using_v1_identity && g_v1_device_id[0] != '\0') ? g_v1_device_id : g_device_id;
	oa_copy_str(md_lu_out, md_lu_cap, active_md_lu);
	oa_copy_str(device_id_out, device_id_cap, active_device_id);
	oa_copy_str(client_info_out, client_info_cap, g_client_info);
	oa_copy_str(user_agent_out, user_agent_cap, g_user_agent);
	pthread_mutex_unlock(&g_id_lock);
	return true;
}

/* ---- Configuration & Identity Persistence ---- */

static void
oa_load_config_strings(char *url_out, size_t url_cap,
                       char *ci_out, size_t ci_cap,
                       char *ua_out, size_t ua_cap)
{
	url_out[0] = '\0';
	ci_out[0] = '\0';
	ua_out[0] = '\0';

	const char *env_url = getenv("ONEIOS_ANISETTE_URL");
	const char *env_ci = getenv("ONEIOS_ANISETTE_CLIENT_INFO");
	const char *env_ua = getenv("ONEIOS_ANISETTE_USER_AGENT");

	if (env_url && env_url[0] != '\0') {
		oa_copy_str(url_out, url_cap, env_url);
	}
	if (env_ci && env_ci[0] != '\0') {
		oa_copy_str(ci_out, ci_cap, env_ci);
	}
	if (env_ua && env_ua[0] != '\0') {
		oa_copy_str(ua_out, ua_cap, env_ua);
	}

	if (url_out[0] != '\0' && ci_out[0] != '\0' && ua_out[0] != '\0') {
		return;
	}

	FILE *fp = fopen(kOneiOSAnisetteConfPath, "r");
	if (!fp) {
		return;
	}
	char line[2048];
	char key[64];
	char val[1536];
	while (fgets(line, (int)sizeof(line), fp) != NULL) {
		if (!oneios_anisette_parse_conf_line(line, key, sizeof(key), val, sizeof(val))) {
			continue;
		}
		if (strcmp(key, "url") == 0 && url_out[0] == '\0') {
			oa_copy_str(url_out, url_cap, val);
		} else if (strcmp(key, "client-info") == 0 && ci_out[0] == '\0') {
			oa_copy_str(ci_out, ci_cap, val);
		} else if (strcmp(key, "user-agent") == 0 && ua_out[0] == '\0') {
			oa_copy_str(ua_out, ua_cap, val);
		}
	}
	fclose(fp);
}

static uint64_t
oa_monotonic_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t
oa_continuous_ns(void)
{
	static mach_timebase_info_data_t tb = {0, 0};
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	uint64_t t = mach_continuous_time();
	if (tb.denom == 0) {
		return 0;
	}
	uint64_t ns = (t / tb.denom) * tb.numer + ((t % tb.denom) * tb.numer) / tb.denom;
	return ns == 0 ? 1ULL : ns;
}

static void
oa_otp_cache_store(const struct oneios_anisette_headers *hdrs)
{
	if (!hdrs) {
		return;
	}
	pthread_mutex_lock(&g_otp_lock);
	g_otp_cache.hdrs = *hdrs;
	g_otp_cache.created_ns = oa_continuous_ns();
	g_otp_cache.valid = true;
	pthread_mutex_unlock(&g_otp_lock);
}

static bool
oa_otp_cache_take(struct oneios_anisette_headers *out)
{
	if (!out) {
		return false;
	}
	uint64_t now_ns = oa_continuous_ns();
	pthread_mutex_lock(&g_otp_lock);
	bool hit = g_otp_cache.valid &&
	           oneios_anisette_cache_is_fresh(g_otp_cache.created_ns, now_ns, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS);
	if (hit) {
		*out = g_otp_cache.hdrs;
	}
	memset(&g_otp_cache, 0, sizeof(g_otp_cache));
	pthread_mutex_unlock(&g_otp_lock);
	return hit;
}

static void
oa_otp_cache_clear(void)
{
	pthread_mutex_lock(&g_otp_lock);
	memset(&g_otp_cache, 0, sizeof(g_otp_cache));
	pthread_mutex_unlock(&g_otp_lock);
}

static bool
oa_v3_in_backoff_locked(void)
{
	if (g_v3_backoff_until_ns == 0) {
		return false;
	}
	uint64_t now_ns = oa_monotonic_ns();
	return now_ns != 0 && now_ns < g_v3_backoff_until_ns;
}

static NSString *
oa_adi_pb_key_for_url(const struct oneios_anisette_url *u)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	if (!oneios_anisette_format_host_key(u, hp, sizeof(hp))) {
		return kDefaultsAdiPbKey;
	}
	NSString *suffix = [NSString stringWithUTF8String:hp];
	return suffix ? [kDefaultsAdiPbPrefix stringByAppendingString:suffix] : kDefaultsAdiPbKey;
}

static void
oa_erase_all_adi_pb(void)
{
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	[defaults removeObjectForKey:kDefaultsAdiPbKey];
	[defaults removeObjectForKey:kDefaultsLastRinfoKey];
	for (size_t i = 0; i < g_server_count; i++) {
		[defaults removeObjectForKey:oa_adi_pb_key_for_url(&g_servers[i].url)];
	}
	[defaults synchronize];
}

static void
oa_init_identity_locked(void)
{
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	NSString *curURL = [NSString stringWithUTF8String:g_canonical_url];
	NSString *lastURL = [defaults stringForKey:kDefaultsLastUrlKey];
	bool url_changed = (!lastURL || ![lastURL isEqualToString:curURL]);
	if (url_changed) {
		[defaults removeObjectForKey:kDefaultsLastRinfoKey];
		[defaults setObject:curURL forKey:kDefaultsLastUrlKey];
	}

	uint8_t id_bytes[16];
	NSData *idData = [defaults dataForKey:kDefaultsIdentifierKey];
	if (!idData || idData.length != 16) {
		oa_random_bytes(id_bytes, sizeof(id_bytes));
		oneios_anisette_normalize_uuidv4(id_bytes);
		idData = [NSData dataWithBytes:id_bytes length:sizeof(id_bytes)];
		[defaults setObject:idData forKey:kDefaultsIdentifierKey];
		oa_erase_all_adi_pb();
	} else {
		memcpy(id_bytes, idData.bytes, sizeof(id_bytes));
		oneios_anisette_normalize_uuidv4(id_bytes);
		if (memcmp(id_bytes, idData.bytes, sizeof(id_bytes)) != 0) {
			idData = [NSData dataWithBytes:id_bytes length:sizeof(id_bytes)];
			[defaults setObject:idData forKey:kDefaultsIdentifierKey];
			oa_erase_all_adi_pb();
			os_log(g_log, "oneios-anisette: normalized persisted identifier to UUIDv4");
		}
	}

	NSNumber *rinfoNum = [defaults objectForKey:kDefaultsLastRinfoKey];
	if ([rinfoNum isKindOfClass:[NSNumber class]]) {
		g_last_rinfo = [rinfoNum unsignedLongLongValue];
		g_has_last_rinfo = true;
	} else {
		g_last_rinfo = 17106176ULL;
		g_has_last_rinfo = false;
	}
	[defaults synchronize];

	memcpy(g_identifier, id_bytes, 16u);
	oneios_anisette_compute_md_lu(g_identifier, g_md_lu);
	oneios_anisette_format_uuid(g_identifier, g_device_id);
	g_using_v1_identity = false;
	g_v1_md_lu[0] = '\0';
	g_v1_device_id[0] = '\0';
	g_has_identity = true;
}

static NSData *
oa_load_adi_pb_for_url(const struct oneios_anisette_url *u)
{
	if (!u) {
		return nil;
	}
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	NSString *key = oa_adi_pb_key_for_url(u);
	NSData *pb = [defaults dataForKey:key];
	if ((!pb || pb.length == 0) && g_server_count > 0 &&
	    oneios_anisette_urls_equal(u, &g_servers[0].url)) {
		NSString *curURL = [NSString stringWithUTF8String:g_canonical_url];
		NSString *lastURL = [defaults stringForKey:kDefaultsLastUrlKey];
		if (curURL && lastURL && [lastURL isEqualToString:curURL]) {
			NSData *legacy = [defaults dataForKey:kDefaultsAdiPbKey];
			if (legacy && legacy.length > 0) {
				[defaults setObject:legacy forKey:key];
				[defaults removeObjectForKey:kDefaultsAdiPbKey];
				[defaults synchronize];
				pb = legacy;
			}
		}
	}
	return (pb && pb.length > 0) ? pb : nil;
}

static void
oa_save_adi_pb_for_url(const struct oneios_anisette_url *u, NSData *pb)
{
	if (!u) {
		return;
	}
	NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
	NSString *key = oa_adi_pb_key_for_url(u);
	if (pb && pb.length > 0) {
		[defaults setObject:pb forKey:key];
	} else {
		[defaults removeObjectForKey:key];
	}
	[defaults synchronize];
}

/* ---- Direct POSIX TCP & RFC 6455 Transport (http:// & ws://) ---- */

static int
oa_posix_connect(const struct oneios_anisette_url *u)
{
	char port_str[16];
	snprintf(port_str, sizeof(port_str), "%u", (unsigned)u->port);

	struct addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	struct addrinfo *res = NULL;
	int gai = getaddrinfo(u->host, port_str, &hints, &res);
	if (gai != 0 || !res) {
		return -1;
	}

	int sock = -1;
	for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
		int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) {
			continue;
		}
		struct timeval tv;
		tv.tv_sec = kTimeoutSeconds;
		tv.tv_usec = 0;
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
		int yes = 1;
		(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
		int rc;
		do {
			rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
		} while (rc < 0 && errno == EINTR);
		if (rc == 0) {
			sock = fd;
			break;
		}
		close(fd);
	}
	freeaddrinfo(res);
	return sock;
}

static bool
oa_posix_send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0;
	while (off < len) {
		ssize_t n = send(fd, p + off, len - off, 0);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		off += (size_t)n;
	}
	return true;
}

static bool
oa_posix_http_request(const struct oneios_anisette_url *u,
                      const char *method,
                      const char *path,
                      const char *content_type,
                      const uint8_t *body,
                      size_t body_len,
                      int *status_out,
                      NSData **body_out)
{
	if (!u || !method || !path || !status_out || !body_out) {
		return false;
	}
	*status_out = 0;
	*body_out = nil;

	char host_hdr[ONEIOS_ANISETTE_HOST_MAX + 16u];
	if (!oneios_anisette_format_host_header(u, host_hdr, sizeof(host_hdr))) {
		return false;
	}

	int fd = oa_posix_connect(u);
	if (fd < 0) {
		return false;
	}

	NSMutableString *req = [NSMutableString stringWithFormat:
	    @"%s %s HTTP/1.1\r\n"
	     "Host: %s\r\n"
	     "Connection: close\r\n"
	     "Accept: application/json\r\n",
	    method, path, host_hdr];
	if (body_len > 0 && content_type) {
		[req appendFormat:@"Content-Type: %s\r\n", content_type];
	}
	if (body_len > 0 || strcmp(method, "POST") == 0) {
		[req appendFormat:@"Content-Length: %zu\r\n", body_len];
	}
	[req appendString:@"\r\n"];

	NSData *hdrData = [req dataUsingEncoding:NSUTF8StringEncoding];
	if (!hdrData || !oa_posix_send_all(fd, hdrData.bytes, hdrData.length)) {
		close(fd);
		return false;
	}
	if (body_len > 0 && body && !oa_posix_send_all(fd, body, body_len)) {
		close(fd);
		return false;
	}

	NSMutableData *rx = [NSMutableData dataWithCapacity:4096];
	uint8_t chunk[4096];
	size_t hdr_end = 0;
	bool have_head = false;
	struct oneios_http_head head;
	memset(&head, 0, sizeof(head));

	for (;;) {
		if (!have_head && oneios_http_find_header_end((const uint8_t *)rx.bytes, rx.length, &hdr_end)) {
			if (!oneios_http_parse_response_head((const char *)rx.bytes, hdr_end, &head)) {
				close(fd);
				return false;
			}
			have_head = true;
			if (head.has_content_length && head.content_length > kMaxHttpBodyBytes) {
				close(fd);
				return false;
			}
		}

		if (have_head) {
			size_t cur_body_len = rx.length - hdr_end;
			if (head.has_content_length) {
				if (cur_body_len >= head.content_length) {
					*status_out = head.status_code;
					*body_out = [NSData dataWithBytes:(const uint8_t *)rx.bytes + hdr_end
					                           length:head.content_length];
					close(fd);
					return true;
				}
			} else if (head.is_chunked && cur_body_len > 0) {
				uint8_t *dec = (uint8_t *)malloc(kMaxHttpBodyBytes);
				if (!dec) {
					close(fd);
					return false;
				}
				size_t dec_len = 0;
				enum oneios_http_status st = oneios_http_decode_chunked(
				    (const uint8_t *)rx.bytes + hdr_end, cur_body_len,
				    dec, kMaxHttpBodyBytes, &dec_len);
				if (st == ONEIOS_HTTP_OK) {
					*status_out = head.status_code;
					*body_out = [NSData dataWithBytes:dec length:dec_len];
					free(dec);
					close(fd);
					return true;
				}
				free(dec);
				if (st == ONEIOS_HTTP_ERR) {
					close(fd);
					return false;
				}
			}
		}

		if (rx.length >= kMaxHttpHeaderBytes + kMaxHttpBodyBytes) {
			close(fd);
			return false;
		}
		ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			close(fd);
			return false;
		}
		if (n == 0) {
			break;
		}
		[rx appendBytes:chunk length:(NSUInteger)n];
	}

	close(fd);
	if (!have_head) {
		return false;
	}
	if (head.has_content_length && rx.length - hdr_end < head.content_length) {
		return false;
	}
	if (head.is_chunked) {
		return false;
	}
	*status_out = head.status_code;
	size_t blen = rx.length - hdr_end;
	*body_out = blen > 0
	    ? [NSData dataWithBytes:(const uint8_t *)rx.bytes + hdr_end length:blen]
	    : [NSData data];
	return true;
}

static bool
oa_posix_ws_send_frame(int fd, uint8_t opcode, const uint8_t *payload, size_t len)
{
	if (len > kMaxWsFrameBytes) {
		return false;
	}
	size_t frame_cap = len + 16u;
	uint8_t *frame = (uint8_t *)malloc(frame_cap);
	if (!frame) {
		return false;
	}
	uint8_t mask[4];
	oa_random_bytes(mask, sizeof(mask));
	size_t frame_len = 0;
	bool ok = oneios_ws_encode_frame(opcode, payload, len, mask, frame, frame_cap, &frame_len) &&
	          oa_posix_send_all(fd, frame, frame_len);
	free(frame);
	return ok;
}

struct oa_posix_ws_ctx {
	int fd;
	NSMutableData *rx;
};

static bool
oa_posix_ws_send_text(void *vctx, const char *text)
{
	struct oa_posix_ws_ctx *ctx = (struct oa_posix_ws_ctx *)vctx;
	if (!ctx || ctx->fd < 0 || !text) {
		return false;
	}
	return oa_posix_ws_send_frame(ctx->fd, ONEIOS_WS_OP_TEXT, (const uint8_t *)text, strlen(text));
}

static bool
oa_posix_ws_recv_text(void *vctx, char *out, size_t out_cap)
{
	struct oa_posix_ws_ctx *ctx = (struct oa_posix_ws_ctx *)vctx;
	if (!ctx || ctx->fd < 0 || !out || out_cap == 0) {
		return false;
	}
	uint8_t *payload = (uint8_t *)malloc(kMaxWsFrameBytes);
	if (!payload) {
		return false;
	}
	NSMutableData *frag = nil;
	bool result = false;

	for (;;) {
		struct oneios_ws_frame frame;
		size_t consumed = 0;
		enum oneios_ws_status st = oneios_ws_decode_frame(
		    (const uint8_t *)ctx->rx.bytes, ctx->rx.length,
		    &frame, payload, kMaxWsFrameBytes, &consumed);

		if (st == ONEIOS_WS_ERR) {
			break;
		}
		if (st == ONEIOS_WS_NEED_MORE) {
			if (ctx->rx.length >= kMaxWsFrameBytes * 2u) {
				break;
			}
			uint8_t buf[4096];
			ssize_t n = recv(ctx->fd, buf, sizeof(buf), 0);
			if (n < 0) {
				if (errno == EINTR) {
					continue;
				}
				break;
			}
			if (n == 0) {
				break;
			}
			[ctx->rx appendBytes:buf length:(NSUInteger)n];
			continue;
		}

		[ctx->rx replaceBytesInRange:NSMakeRange(0, consumed) withBytes:NULL length:0];

		if (frame.opcode == ONEIOS_WS_OP_PING) {
			if (!oa_posix_ws_send_frame(ctx->fd, ONEIOS_WS_OP_PONG, payload, frame.payload_len)) {
				break;
			}
			continue;
		}
		if (frame.opcode == ONEIOS_WS_OP_PONG) {
			continue;
		}
		if (frame.opcode == ONEIOS_WS_OP_CLOSE) {
			(void)oa_posix_ws_send_frame(ctx->fd, ONEIOS_WS_OP_CLOSE, NULL, 0);
			break;
		}
		if (frame.opcode == ONEIOS_WS_OP_TEXT || frame.opcode == ONEIOS_WS_OP_BIN ||
		    frame.opcode == ONEIOS_WS_OP_CONT) {
			if (!frame.fin) {
				if (!frag) {
					frag = [NSMutableData dataWithCapacity:frame.payload_len];
				}
				if (frag.length + frame.payload_len >= out_cap) {
					break;
				}
				[frag appendBytes:payload length:frame.payload_len];
				continue;
			}
			if (frag) {
				if (frag.length + frame.payload_len >= out_cap) {
					break;
				}
				[frag appendBytes:payload length:frame.payload_len];
				memcpy(out, frag.bytes, frag.length);
				out[frag.length] = '\0';
			} else {
				if (frame.payload_len >= out_cap) {
					break;
				}
				if (frame.payload_len > 0) {
					memcpy(out, payload, frame.payload_len);
				}
				out[frame.payload_len] = '\0';
			}
			result = true;
			break;
		}
	}

	free(payload);
	return result;
}

/* ---- NSURLSession Helpers (https:// & wss:// & Apple GSA) ---- */

static bool
oa_nsurl_http_request_on_session(NSURLSession *session,
                                 NSURL *url,
                                 NSString *method,
                                 NSDictionary<NSString *, NSString *> *headers,
                                 NSData *body,
                                 NSInteger *status_out,
                                 NSData **body_out,
                                 NSError **error_out)
{
	if (error_out) {
		*error_out = nil;
	}
	if (!session || !url || !method || !status_out || !body_out) {
		return false;
	}
	*status_out = 0;
	*body_out = nil;

	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = method;
	req.timeoutInterval = (NSTimeInterval)kTimeoutSeconds;
	for (NSString *k in headers) {
		[req setValue:headers[k] forHTTPHeaderField:k];
	}
	if (body) {
		req.HTTPBody = body;
	}

	__block NSData *respData = nil;
	__block NSURLResponse *respObj = nil;
	__block NSError *respErr = nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);

	NSURLSessionDataTask *task = [session dataTaskWithRequest:req
	                                        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
		respData = data;
		respObj = response;
		respErr = error;
		dispatch_semaphore_signal(sem);
	}];
	[task resume];

	long waited = dispatch_semaphore_wait(
	    sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kTimeoutSeconds + 2) * NSEC_PER_SEC));
	if (waited != 0) {
		[task cancel];
		if (error_out) {
			*error_out = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
		}
		return false;
	}
	if (respErr || ![respObj isKindOfClass:[NSHTTPURLResponse class]]) {
		if (respErr) {
			os_log_error(g_log, "oneios-anisette: HTTP error domain=%{public}@ code=%ld",
			             respErr.domain, (long)respErr.code);
			if (error_out) {
				*error_out = respErr;
			}
		}
		return false;
	}
	*status_out = ((NSHTTPURLResponse *)respObj).statusCode;
	*body_out = respData ?: [NSData data];
	return true;
}

static bool
oa_nsurl_http_request(NSURL *url,
                      NSString *method,
                      NSDictionary<NSString *, NSString *> *headers,
                      NSData *body,
                      NSInteger *status_out,
                      NSData **body_out)
{
	return oa_nsurl_http_request_on_session(oa_get_url_session(), url, method, headers, body,
	                                        status_out, body_out, NULL);
}

struct oa_nsurl_ws_ctx {
	NSURLSessionWebSocketTask *task;
};

static bool
oa_nsurl_ws_send_text(void *vctx, const char *text)
{
	struct oa_nsurl_ws_ctx *ctx = (struct oa_nsurl_ws_ctx *)vctx;
	if (!ctx || !ctx->task || !text) {
		return false;
	}
	NSString *str = [NSString stringWithUTF8String:text];
	if (!str) {
		return false;
	}
	NSURLSessionWebSocketMessage *msg = [[NSURLSessionWebSocketMessage alloc] initWithString:str];
	__block NSError *sendErr = nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	[ctx->task sendMessage:msg completionHandler:^(NSError *error) {
		sendErr = error;
		dispatch_semaphore_signal(sem);
	}];
	long waited = dispatch_semaphore_wait(
	    sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kTimeoutSeconds + 2) * NSEC_PER_SEC));
	return waited == 0 && sendErr == nil;
}

static bool
oa_nsurl_ws_recv_text(void *vctx, char *out, size_t out_cap)
{
	struct oa_nsurl_ws_ctx *ctx = (struct oa_nsurl_ws_ctx *)vctx;
	if (!ctx || !ctx->task || !out || out_cap == 0) {
		return false;
	}
	__block NSURLSessionWebSocketMessage *msg = nil;
	__block NSError *recvErr = nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	[ctx->task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message, NSError *error) {
		msg = message;
		recvErr = error;
		dispatch_semaphore_signal(sem);
	}];
	long waited = dispatch_semaphore_wait(
	    sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kTimeoutSeconds + 2) * NSEC_PER_SEC));
	if (waited != 0 || recvErr != nil || !msg) {
		return false;
	}
	NSData *raw = nil;
	if (msg.type == NSURLSessionWebSocketMessageTypeString && msg.string) {
		raw = [msg.string dataUsingEncoding:NSUTF8StringEncoding];
	} else if (msg.type == NSURLSessionWebSocketMessageTypeData && msg.data) {
		raw = msg.data;
	}
	if (!raw || raw.length >= out_cap) {
		return false;
	}
	if (raw.length > 0) {
		memcpy(out, raw.bytes, raw.length);
	}
	out[raw.length] = '\0';
	return true;
}

/* ---- Apple GSA Lookup + Start/Finish Provisioning ---- */

static NSString *
oa_extract_plist_b64(NSDictionary *dict, NSString *key)
{
	id val = dict[key];
	if ([val isKindOfClass:[NSString class]] && ((NSString *)val).length > 0) {
		return (NSString *)val;
	}
	if ([val isKindOfClass:[NSData class]] && ((NSData *)val).length > 0) {
		return [(NSData *)val base64EncodedStringWithOptions:0];
	}
	return nil;
}

static void
oa_gsa_apply_client_headers(NSMutableDictionary<NSString *, NSString *> *hdrs)
{
	if (!hdrs) {
		return;
	}
	char md_lu[65];
	char device_id[37];
	char ci[ONEIOS_ANISETTE_CLIENT_INFO_MAX];
	char ua[ONEIOS_ANISETTE_USER_AGENT_MAX];
	md_lu[0] = '\0';
	device_id[0] = '\0';
	ci[0] = '\0';
	ua[0] = '\0';

	if (oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                     device_id, sizeof(device_id),
	                                     ci, sizeof(ci),
	                                     ua, sizeof(ua))) {
		if (md_lu[0] != '\0') {
			NSString *mdLuStr = [NSString stringWithUTF8String:md_lu];
			if (mdLuStr) {
				hdrs[@"X-Apple-I-MD-LU"] = mdLuStr;
			}
		}
		if (device_id[0] != '\0') {
			NSString *devIdStr = [NSString stringWithUTF8String:device_id];
			if (devIdStr) {
				hdrs[@"X-Mme-Device-Id"] = devIdStr;
			}
		}
	}

	const char *eff_ci = oneios_anisette_effective_client_info(ci);
	const char *eff_ua = oneios_anisette_effective_user_agent(ua);
	NSString *ciStr = [NSString stringWithUTF8String:eff_ci];
	NSString *uaStr = [NSString stringWithUTF8String:eff_ua];
	if (ciStr) {
		hdrs[@"X-Mme-Client-Info"] = ciStr;
	}
	if (uaStr) {
		hdrs[@"User-Agent"] = uaStr;
	}

	char time_buf[32];
	if (oneios_anisette_format_utc_iso8601((int64_t)time(NULL), time_buf, sizeof(time_buf))) {
		NSString *timeStr = [NSString stringWithUTF8String:time_buf];
		if (timeStr) {
			hdrs[@"X-Apple-I-Client-Time"] = timeStr;
		}
	}
	hdrs[@"X-Apple-I-TimeZone"] = @"UTC";
	hdrs[@"X-Apple-I-Locale"] = @"en_US";
	if (!hdrs[@"X-Apple-Client-App-Name"]) {
		hdrs[@"X-Apple-Client-App-Name"] = @"Setup";
	}
	if (!hdrs[@"X-Apple-I-SRL-NO"]) {
		hdrs[@"X-Apple-I-SRL-NO"] = @"0";
	}
}

static bool
oa_dict_is_baa(NSDictionary *dict)
{
	id baa = dict[@"baa"];
	if (!baa) {
		return false;
	}
	if ([baa isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)baa boolValue];
	}
	if ([baa isKindOfClass:[NSString class]]) {
		NSString *s = [(NSString *)baa lowercaseString];
		return [s isEqualToString:@"1"] || [s isEqualToString:@"true"] || [s isEqualToString:@"yes"];
	}
	return false;
}

static NSString *
oa_extract_gsa_url(NSDictionary *urls, NSString *key, bool *is_baa_out)
{
	if (is_baa_out) {
		*is_baa_out = false;
	}
	if (![urls isKindOfClass:[NSDictionary class]] || !key) {
		return nil;
	}
	id entry = urls[key];
	if ([entry isKindOfClass:[NSString class]]) {
		NSString *u = (NSString *)entry;
		if ([u hasPrefix:@"https://"] && oneios_anisette_is_https_url(u.UTF8String)) {
			return u;
		}
		return nil;
	}
	if ([entry isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)entry;
		id nested = d[@"url"];
		if ([nested isKindOfClass:[NSString class]]) {
			NSString *u = (NSString *)nested;
			if ([u hasPrefix:@"https://"] && oneios_anisette_is_https_url(u.UTF8String)) {
				if (is_baa_out) {
					*is_baa_out = oa_dict_is_baa(d);
				}
				return u;
			}
		}
		return nil;
	}
	if ([entry isKindOfClass:[NSArray class]]) {
		NSString *baaFallback = nil;
		for (id item in (NSArray *)entry) {
			if ([item isKindOfClass:[NSDictionary class]]) {
				NSDictionary *d = (NSDictionary *)item;
				id nested = d[@"url"];
				if ([nested isKindOfClass:[NSString class]]) {
					NSString *u = (NSString *)nested;
					if ([u hasPrefix:@"https://"] && oneios_anisette_is_https_url(u.UTF8String)) {
						if (!oa_dict_is_baa(d)) {
							if (is_baa_out) {
								*is_baa_out = false;
							}
							return u;
						}
						if (!baaFallback) {
							baaFallback = u;
						}
					}
				}
			} else if ([item isKindOfClass:[NSString class]]) {
				NSString *u = (NSString *)item;
				if ([u hasPrefix:@"https://"] && oneios_anisette_is_https_url(u.UTF8String)) {
					return u;
				}
			}
		}
		if (baaFallback) {
			if (is_baa_out) {
				*is_baa_out = true;
			}
			return baaFallback;
		}
	}
	return nil;
}

static bool
oa_gsa_fetch_urls(NSString **start_url_out, NSString **finish_url_out)
{
	if (!start_url_out || !finish_url_out) {
		return false;
	}
	*start_url_out = nil;
	*finish_url_out = nil;

	NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionaryWithDictionary:@{
	    @"Accept": @"application/x-apple-plist, application/xml, */*",
	}];
	oa_gsa_apply_client_headers(hdrs);

	NSString *baaStart = nil;
	NSString *baaFinish = nil;
	NSArray<NSString *> *candidates = @[kGsaLookupV1URL, kGsaLookupV2URL];
	for (NSString *candidate in candidates) {
		NSURL *url = [NSURL URLWithString:candidate];
		if (!url) {
			continue;
		}
		NSInteger status = 0;
		NSData *body = nil;
		if (!oa_nsurl_http_request(url, @"GET", hdrs, nil, &status, &body) || status != 200 || !body || body.length == 0) {
			os_log_error(g_log, "oneios-anisette: GSA lookup failed url=%{public}@ status=%ld",
			             candidate, (long)status);
			continue;
		}

		NSError *plistErr = nil;
		id plist = [NSPropertyListSerialization propertyListWithData:body
		                                                     options:NSPropertyListImmutable
		                                                      format:NULL
		                                                       error:&plistErr];
		if (![plist isKindOfClass:[NSDictionary class]]) {
			os_log_error(g_log, "oneios-anisette: GSA lookup invalid plist url=%{public}@", candidate);
			continue;
		}
		NSDictionary *urls = ((NSDictionary *)plist)[@"urls"];
		if (![urls isKindOfClass:[NSDictionary class]]) {
			os_log_error(g_log, "oneios-anisette: GSA lookup missing urls dict url=%{public}@", candidate);
			continue;
		}
		bool s_baa = false;
		bool f_baa = false;
		NSString *s = oa_extract_gsa_url(urls, @"midStartProvisioning", &s_baa);
		NSString *f = oa_extract_gsa_url(urls, @"midFinishProvisioning", &f_baa);
		if (!s || !f) {
			os_log_error(g_log, "oneios-anisette: GSA lookup missing provisioning urls url=%{public}@",
			             candidate);
			continue;
		}
		if (s_baa || f_baa) {
			os_log_error(g_log, "oneios-anisette: GSA lookup returned baa=1 url=%{public}@", candidate);
			if (!baaStart || !baaFinish) {
				baaStart = s;
				baaFinish = f;
			}
			continue;
		}
		*start_url_out = s;
		*finish_url_out = f;
		return true;
	}
	if (baaStart && baaFinish) {
		os_log_error(g_log, "oneios-anisette: using baa=1 GSA provisioning URL fallback");
		*start_url_out = baaStart;
		*finish_url_out = baaFinish;
		return true;
	}
	return false;
}

static bool
oa_value_to_ll(id val, long long *out)
{
	if ([val isKindOfClass:[NSNumber class]]) {
		*out = [(NSNumber *)val longLongValue];
		return true;
	}
	if ([val isKindOfClass:[NSString class]]) {
		const char *cstr = [(NSString *)val UTF8String];
		if (cstr && cstr[0] != '\0') {
			char *endp = NULL;
			long long v = strtoll(cstr, &endp, 10);
			if (endp && *endp == '\0') {
				*out = v;
				return true;
			}
		}
	}
	return false;
}

static bool
oa_extract_plist_ec(NSData *respBody, long long *ec_out)
{
	if (!respBody || respBody.length == 0 || !ec_out) {
		return false;
	}
	NSError *err = nil;
	id plist = [NSPropertyListSerialization propertyListWithData:respBody
	                                                     options:NSPropertyListImmutable
	                                                      format:NULL
	                                                       error:&err];
	if (![plist isKindOfClass:[NSDictionary class]]) {
		return false;
	}
	NSDictionary *root = (NSDictionary *)plist;
	id resp = root[@"Response"];
	if ([resp isKindOfClass:[NSDictionary class]]) {
		NSDictionary *respDict = (NSDictionary *)resp;
		id respStatus = respDict[@"Status"];
		if ([respStatus isKindOfClass:[NSDictionary class]] &&
		    oa_value_to_ll(((NSDictionary *)respStatus)[@"ec"], ec_out)) {
			return true;
		}
		if (oa_value_to_ll(respDict[@"ec"], ec_out)) {
			return true;
		}
	}
	id status = root[@"Status"];
	if ([status isKindOfClass:[NSDictionary class]] &&
	    oa_value_to_ll(((NSDictionary *)status)[@"ec"], ec_out)) {
		return true;
	}
	return oa_value_to_ll(root[@"ec"], ec_out);
}

static NSDictionary *
oa_gsa_post_plist(NSString *urlStr, NSDictionary *reqDict)
{
	NSURL *url = [NSURL URLWithString:urlStr];
	if (!url) {
		return nil;
	}
	NSDictionary *payload = @{
	    @"Header": @{},
	    @"Request": reqDict ?: @{},
	};
	NSError *serErr = nil;
	NSData *body = [NSPropertyListSerialization dataWithPropertyList:payload
	                                                          format:NSPropertyListXMLFormat_v1_0
	                                                         options:0
	                                                           error:&serErr];
	if (!body) {
		return nil;
	}

	NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionaryWithDictionary:@{
	    @"Content-Type": @"text/x-xml-plist",
	    @"Accept": @"text/x-xml-plist, application/xml, */*",
	}];
	oa_gsa_apply_client_headers(hdrs);

	NSInteger status = 0;
	NSData *respBody = nil;
	if (!oa_nsurl_http_request(url, @"POST", hdrs, body, &status, &respBody) ||
	    status < 200 || status >= 300 || !respBody) {
		long long ec = 0;
		if (oa_extract_plist_ec(respBody, &ec)) {
			os_log_error(g_log, "oneios-anisette: GSA plist POST failed status=%ld ec=%lld",
			             (long)status, ec);
		} else {
			os_log_error(g_log, "oneios-anisette: GSA plist POST failed status=%ld", (long)status);
		}
		return nil;
	}

	NSError *plistErr = nil;
	id plist = [NSPropertyListSerialization propertyListWithData:respBody
	                                                     options:NSPropertyListImmutable
	                                                      format:NULL
	                                                       error:&plistErr];
	if (![plist isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *resp = ((NSDictionary *)plist)[@"Response"];
	long long ec = 0;
	if (oa_extract_plist_ec(respBody, &ec) && ec != 0) {
		os_log_error(g_log, "oneios-anisette: GSA plist Response status=%ld ec=%lld", (long)status, ec);
	}
	return [resp isKindOfClass:[NSDictionary class]] ? resp : (NSDictionary *)plist;
}

/* ---- Unified Anisette v3 WebSocket Provisioning State Machine ---- */

struct oa_ws_transport {
	bool (*send_text)(void *ctx, const char *text);
	bool (*recv_text)(void *ctx, char *out, size_t out_cap);
	void *ctx;
};

static bool
oa_run_ws_provisioning(const struct oa_ws_transport *ws,
                       NSString *startURL,
                       NSString *finishURL,
                       const uint8_t id_bytes[16],
                       NSData **adi_pb_out)
{
	*adi_pb_out = nil;
	char msg[ONEIOS_ANISETTE_JSON_MAX];
	char result[64];
	char out_json[ONEIOS_ANISETTE_JSON_MAX];

	bool sent_id = false;
	bool sent_spim = false;
	bool sent_end = false;

	for (int step = 0; step < 12; step++) {
		if (!ws->recv_text(ws->ctx, msg, sizeof(msg))) {
			os_log_error(g_log, "oneios-anisette: WS recv failed at step=%d", step);
			return false;
		}
		size_t mlen = strlen(msg);
		if (!oneios_anisette_parse_ws_result(msg, mlen, result, sizeof(result))) {
			os_log_error(g_log, "oneios-anisette: WS message missing result");
			return false;
		}

		if (strcmp(result, "GiveIdentifier") == 0 && !sent_id) {
			if (!oneios_anisette_build_ws_identifier_json(id_bytes, out_json, sizeof(out_json)) ||
			    !ws->send_text(ws->ctx, out_json)) {
				return false;
			}
			sent_id = true;
		} else if (strcmp(result, "GiveStartProvisioningData") == 0 && !sent_spim) {
			NSDictionary *gsaStart = oa_gsa_post_plist(startURL, @{});
			NSString *spim = gsaStart ? oa_extract_plist_b64(gsaStart, @"spim") : nil;
			if (!spim) {
				os_log_error(g_log, "oneios-anisette: GSA start provisioning missing spim");
				return false;
			}
			if (!oneios_anisette_build_ws_spim_json(spim.UTF8String, out_json, sizeof(out_json)) ||
			    !ws->send_text(ws->ctx, out_json)) {
				return false;
			}
			sent_spim = true;
		} else if (strcmp(result, "GiveEndProvisioningData") == 0 && !sent_end) {
			char cpim_buf[ONEIOS_ANISETTE_B64_MAX];
			if (!oneios_anisette_parse_ws_cpim(msg, mlen, cpim_buf, sizeof(cpim_buf))) {
				os_log_error(g_log, "oneios-anisette: WS GiveEndProvisioningData missing cpim");
				return false;
			}
			NSString *cpimStr = [NSString stringWithUTF8String:cpim_buf];
			NSDictionary *gsaFinish = cpimStr ? oa_gsa_post_plist(finishURL, @{@"cpim": cpimStr}) : nil;
			NSString *ptm = gsaFinish ? oa_extract_plist_b64(gsaFinish, @"ptm") : nil;
			NSString *tk = gsaFinish ? oa_extract_plist_b64(gsaFinish, @"tk") : nil;
			if (!ptm || !tk) {
				os_log_error(g_log, "oneios-anisette: GSA finish provisioning missing ptm/tk");
				return false;
			}
			if (!oneios_anisette_build_ws_end_json(ptm.UTF8String, tk.UTF8String, out_json, sizeof(out_json)) ||
			    !ws->send_text(ws->ctx, out_json)) {
				return false;
			}
			sent_end = true;
		} else if (strcmp(result, "ProvisioningSuccess") == 0) {
			char pb_b64[ONEIOS_ANISETTE_B64_MAX];
			if (!oneios_anisette_parse_ws_adi_pb(msg, mlen, pb_b64, sizeof(pb_b64))) {
				return false;
			}
			uint8_t *pb_raw = (uint8_t *)malloc(ONEIOS_ANISETTE_B64_MAX);
			if (!pb_raw) {
				return false;
			}
			size_t pb_len = 0;
			bool dec_ok = oneios_base64_decode(pb_b64, strlen(pb_b64), pb_raw, ONEIOS_ANISETTE_B64_MAX, &pb_len);
			if (dec_ok && pb_len > 0) {
				*adi_pb_out = [NSData dataWithBytes:pb_raw length:pb_len];
			}
			free(pb_raw);
			return (*adi_pb_out != nil);
		} else {
			os_log_error(g_log, "oneios-anisette: WS unexpected result=%{public}s", result);
			return false;
		}
	}
	return false;
}

static void
oa_ensure_client_info_locked(struct oa_server_slot *slot)
{
	if (!slot || !g_client_info_auto || slot->client_info_fetched) {
		return;
	}
	const struct oneios_anisette_url *srv = &slot->url;
	int status = 0;
	NSData *respBody = nil;
	if (!srv->is_tls) {
		char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
		if (!oneios_anisette_format_client_info_path(srv, path, sizeof(path))) {
			return;
		}
		if (!oa_posix_http_request(srv, "GET", path, NULL, NULL, 0, &status, &respBody)) {
			os_log_error(g_log, "oneios-anisette: GET /v3/client_info transport failed");
			return;
		}
	} else {
		char ci_url[ONEIOS_ANISETTE_URL_MAX];
		if (!oneios_anisette_format_client_info_url(srv, ci_url, sizeof(ci_url))) {
			return;
		}
		NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:ci_url]];
		NSInteger nsStatus = 0;
		if (!url || !oa_nsurl_http_request(url, @"GET", @{@"Accept": @"application/json"}, nil, &nsStatus, &respBody)) {
			os_log_error(g_log, "oneios-anisette: GET /v3/client_info transport failed");
			return;
		}
		status = (int)nsStatus;
	}

	if (status == 404 || status == 405) {
		slot->client_info_fetched = true;
		os_log(g_log, "oneios-anisette: /v3/client_info not present status=%d; using built-in defaults", status);
		return;
	}
	if (status < 200 || status >= 300 || !respBody || respBody.length == 0) {
		os_log_error(g_log, "oneios-anisette: GET /v3/client_info failed status=%d", status);
		return;
	}

	char ci[ONEIOS_ANISETTE_CLIENT_INFO_MAX];
	char ua[ONEIOS_ANISETTE_USER_AGENT_MAX];
	if (!oneios_anisette_parse_client_info_json((const char *)respBody.bytes, respBody.length,
	                                            ci, sizeof(ci), ua, sizeof(ua))) {
		os_log_error(g_log, "oneios-anisette: /v3/client_info JSON parse failed status=%d body_len=%lu",
		             status, (unsigned long)respBody.length);
		return;
	}

	pthread_mutex_lock(&g_id_lock);
	oa_copy_str(g_client_info, sizeof(g_client_info), ci);
	if (!g_user_agent_explicit) {
		oa_copy_str(g_user_agent, sizeof(g_user_agent), ua);
	}
	pthread_mutex_unlock(&g_id_lock);
	slot->client_info_fetched = true;
	os_log(g_log, "oneios-anisette: loaded server /v3/client_info profile");
}

static bool
oa_provision_v3_locked(struct oa_server_slot *slot, NSData **adi_pb_out, bool *gsa_failed_out)
{
	*adi_pb_out = nil;
	if (gsa_failed_out) {
		*gsa_failed_out = false;
	}
	if (!slot) {
		return false;
	}
	const struct oneios_anisette_url *srv = &slot->url;

	uint8_t id_copy[16];
	pthread_mutex_lock(&g_id_lock);
	memcpy(id_copy, g_identifier, sizeof(id_copy));
	oneios_anisette_compute_md_lu(g_identifier, g_md_lu);
	oneios_anisette_format_uuid(g_identifier, g_device_id);
	g_using_v1_identity = false;
	pthread_mutex_unlock(&g_id_lock);

	oa_ensure_client_info_locked(slot);

	NSString *startURL = nil;
	NSString *finishURL = nil;
	if (!oa_gsa_fetch_urls(&startURL, &finishURL)) {
		if (gsa_failed_out) {
			*gsa_failed_out = true;
		}
		g_v3_backoff_until_ns = oa_monotonic_ns() + kV3BackoffDurationNs;
		return false;
	}

	NSData *pb = nil;
	bool ok = false;

	if (!srv->is_tls) {
		char ws_path[ONEIOS_ANISETTE_PATH_MAX + 32u];
		char host_hdr[ONEIOS_ANISETTE_HOST_MAX + 16u];
		if (!oneios_anisette_format_ws_path(srv, ws_path, sizeof(ws_path)) ||
		    !oneios_anisette_format_host_header(srv, host_hdr, sizeof(host_hdr))) {
			return false;
		}

		uint8_t key_raw[16];
		oa_random_bytes(key_raw, sizeof(key_raw));
		char ws_key[32];
		char expected_accept[29];
		if (!oneios_base64_encode(key_raw, sizeof(key_raw), ws_key, sizeof(ws_key), NULL) ||
		    !oneios_ws_compute_accept_key(ws_key, expected_accept)) {
			return false;
		}

		int fd = oa_posix_connect(srv);
		if (fd < 0) {
			os_log_error(g_log, "oneios-anisette: WS TCP connect failed");
			return false;
		}

		NSString *upgradeReq = [NSString stringWithFormat:
		    @"GET %s HTTP/1.1\r\n"
		     "Host: %s\r\n"
		     "Upgrade: websocket\r\n"
		     "Connection: Upgrade\r\n"
		     "Sec-WebSocket-Key: %s\r\n"
		     "Sec-WebSocket-Version: 13\r\n\r\n",
		    ws_path, host_hdr, ws_key];
		NSData *reqData = [upgradeReq dataUsingEncoding:NSUTF8StringEncoding];
		if (!reqData || !oa_posix_send_all(fd, reqData.bytes, reqData.length)) {
			close(fd);
			return false;
		}

		NSMutableData *rx = [NSMutableData dataWithCapacity:4096];
		uint8_t buf[2048];
		size_t hdr_end = 0;
		for (;;) {
			if (oneios_http_find_header_end((const uint8_t *)rx.bytes, rx.length, &hdr_end)) {
				break;
			}
			if (rx.length >= kMaxHttpHeaderBytes) {
				close(fd);
				return false;
			}
			ssize_t n = recv(fd, buf, sizeof(buf), 0);
			if (n < 0) {
				if (errno == EINTR) {
					continue;
				}
				close(fd);
				return false;
			}
			if (n == 0) {
				close(fd);
				return false;
			}
			[rx appendBytes:buf length:(NSUInteger)n];
		}

		struct oneios_http_head head;
		if (!oneios_http_parse_response_head((const char *)rx.bytes, hdr_end, &head) ||
		    head.status_code != 101 ||
		    (head.ws_accept[0] != '\0' && strcmp(head.ws_accept, expected_accept) != 0)) {
			os_log_error(g_log, "oneios-anisette: WS handshake rejected status=%d", head.status_code);
			close(fd);
			return false;
		}
		[rx replaceBytesInRange:NSMakeRange(0, hdr_end) withBytes:NULL length:0];

		struct oa_posix_ws_ctx ctx = { .fd = fd, .rx = rx };
		struct oa_ws_transport tr = {
		    .send_text = oa_posix_ws_send_text,
		    .recv_text = oa_posix_ws_recv_text,
		    .ctx = &ctx,
		};
		ok = oa_run_ws_provisioning(&tr, startURL, finishURL, id_copy, &pb);
		(void)oa_posix_ws_send_frame(fd, ONEIOS_WS_OP_CLOSE, NULL, 0);
		close(fd);
	} else {
		char ws_url_str[ONEIOS_ANISETTE_URL_MAX];
		if (!oneios_anisette_format_ws_url(srv, ws_url_str, sizeof(ws_url_str))) {
			return false;
		}
		NSURL *wsURL = [NSURL URLWithString:[NSString stringWithUTF8String:ws_url_str]];
		if (!wsURL) {
			return false;
		}
		NSURLSessionWebSocketTask *task = [oa_get_url_session() webSocketTaskWithURL:wsURL];
		[task resume];

		struct oa_nsurl_ws_ctx ctx = { .task = task };
		struct oa_ws_transport tr = {
		    .send_text = oa_nsurl_ws_send_text,
		    .recv_text = oa_nsurl_ws_recv_text,
		    .ctx = &ctx,
		};
		ok = oa_run_ws_provisioning(&tr, startURL, finishURL, id_copy, &pb);
		[task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
	}

	if (ok && pb && pb.length > 0) {
		oa_save_adi_pb_for_url(srv, pb);
		*adi_pb_out = pb;
		g_v3_backoff_until_ns = 0;
		os_log(g_log, "oneios-anisette: v3 provisioning succeeded host=%{public}s", srv->host);
		return true;
	}
	return false;
}

/* ---- HTTP get_headers (v3 + auto-reprovision + v1 fallback on 404/405) ---- */

static bool
oa_http_get_v1_locked(const struct oneios_anisette_url *srv, struct oneios_anisette_headers *out)
{
	int status = 0;
	NSData *respBody = nil;

	if (!srv->is_tls) {
		char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
		if (!oneios_anisette_format_v1_path(srv, path, sizeof(path))) {
			return false;
		}
		if (!oa_posix_http_request(srv, "GET", path, NULL, NULL, 0, &status, &respBody)) {
			return false;
		}
	} else {
		char v1_url[ONEIOS_ANISETTE_URL_MAX];
		if (!oneios_anisette_format_v1_url(srv, v1_url, sizeof(v1_url))) {
			return false;
		}
		NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:v1_url]];
		NSInteger nsStatus = 0;
		if (!url || !oa_nsurl_http_request(url, @"GET", @{@"Accept": @"application/json"}, nil, &nsStatus, &respBody)) {
			return false;
		}
		status = (int)nsStatus;
	}

	if (status < 200 || status >= 300 || !respBody || respBody.length == 0) {
		os_log_error(g_log, "oneios-anisette: v1 GET failed host=%{public}s status=%d", srv->host, status);
		return false;
	}
	if (!oneios_anisette_parse_headers_json((const char *)respBody.bytes, respBody.length, out)) {
		os_log_error(g_log, "oneios-anisette: v1 GET JSON parse failed status=%d body_len=%lu",
		             status, (unsigned long)respBody.length);
		return false;
	}
	return true;
}

static bool
oa_http_post_v3_headers_locked(const struct oneios_anisette_url *srv,
                               NSData *adi_pb,
                               int *status_out,
                               NSData **body_out)
{
	uint8_t id_copy[16];
	pthread_mutex_lock(&g_id_lock);
	memcpy(id_copy, g_identifier, sizeof(id_copy));
	pthread_mutex_unlock(&g_id_lock);

	char req_json[ONEIOS_ANISETTE_JSON_MAX];
	if (!oneios_anisette_build_get_headers_json(
	        id_copy, (const uint8_t *)adi_pb.bytes, adi_pb.length,
	        req_json, sizeof(req_json))) {
		return false;
	}

	if (!srv->is_tls) {
		char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
		if (!oneios_anisette_format_headers_path(srv, path, sizeof(path))) {
			return false;
		}
		return oa_posix_http_request(srv, "POST", path, "application/json",
		                             (const uint8_t *)req_json, strlen(req_json),
		                             status_out, body_out);
	}

	char hdr_url[ONEIOS_ANISETTE_URL_MAX];
	if (!oneios_anisette_format_headers_url(srv, hdr_url, sizeof(hdr_url))) {
		return false;
	}
	NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:hdr_url]];
	if (!url) {
		return false;
	}
	NSData *reqData = [NSData dataWithBytes:req_json length:strlen(req_json)];
	NSInteger nsStatus = 0;
	NSError *reqErr = nil;
	NSDictionary<NSString *, NSString *> *hdrs = @{
	    @"Content-Type": @"application/json",
	    @"Accept": @"application/json",
	};
	bool ok = oa_nsurl_http_request_on_session(oa_get_url_session(), url, @"POST", hdrs, reqData,
	                                           &nsStatus, body_out, &reqErr);
	if (!ok && reqErr && [reqErr.domain isEqualToString:NSURLErrorDomain] &&
	    (reqErr.code == NSURLErrorNetworkConnectionLost || reqErr.code == NSURLErrorTimedOut)) {
		os_log(g_log, "oneios-anisette: v3 get_headers NSURLError code=%ld, resetting persistent session and retrying",
		       (long)reqErr.code);
		oa_reset_url_session();
		reqErr = nil;
		ok = oa_nsurl_http_request_on_session(oa_get_url_session(), url, @"POST", hdrs, reqData,
		                                      &nsStatus, body_out, &reqErr);
	}
	if (!ok) {
		return false;
	}
	*status_out = (int)nsStatus;
	return true;
}

static bool
oa_fetch_from_server_locked(struct oa_server_slot *slot,
                            struct oneios_anisette_headers *out,
                            bool *used_v1_out,
                            bool *server_failed_out)
{
	*used_v1_out = false;
	*server_failed_out = false;
	const struct oneios_anisette_url *srv = &slot->url;

	int status = 0;
	NSData *respBody = nil;
	NSData *adi_pb = oa_load_adi_pb_for_url(srv);
	if (!adi_pb) {
		if (oa_v3_in_backoff_locked()) {
			os_log(g_log, "oneios-anisette: v3 provisioning in cooldown, using v1 fallback host=%{public}s", srv->host);
			if (oa_http_get_v1_locked(srv, out)) {
				*used_v1_out = true;
				return true;
			}
			*server_failed_out = true;
			return false;
		}
		bool gsa_failed = false;
		if (!oa_provision_v3_locked(slot, &adi_pb, &gsa_failed)) {
			os_log_error(g_log, "oneios-anisette: v3 provisioning failed host=%{public}s, trying v1 fallback",
			             srv->host);
			if (oa_http_get_v1_locked(srv, out)) {
				*used_v1_out = true;
				return true;
			}
			*server_failed_out = !gsa_failed;
			return false;
		}
	}

	if (!oa_http_post_v3_headers_locked(srv, adi_pb, &status, &respBody)) {
		*server_failed_out = true;
		return false;
	}

	if (status == 404 || status == 405) {
		os_log(g_log, "oneios-anisette: v3 get_headers status=%d host=%{public}s, using v1 fallback",
		       status, srv->host);
		if (oa_http_get_v1_locked(srv, out)) {
			*used_v1_out = true;
			return true;
		}
		*server_failed_out = true;
		return false;
	}

	if (respBody && respBody.length > 0 &&
	    oneios_anisette_needs_reprovision((const char *)respBody.bytes, respBody.length)) {
		os_log(g_log, "oneios-anisette: server requested reprovision host=%{public}s, refreshing adi_pb",
		       srv->host);
		oa_save_adi_pb_for_url(srv, nil);
		if (oa_v3_in_backoff_locked()) {
			os_log(g_log, "oneios-anisette: v3 reprovisioning in cooldown, using v1 fallback");
			if (oa_http_get_v1_locked(srv, out)) {
				*used_v1_out = true;
				return true;
			}
			*server_failed_out = true;
			return false;
		}
		NSData *fresh_pb = nil;
		bool gsa_failed = false;
		if (!oa_provision_v3_locked(slot, &fresh_pb, &gsa_failed)) {
			os_log_error(g_log, "oneios-anisette: v3 reprovisioning failed host=%{public}s, trying v1 fallback",
			             srv->host);
			if (oa_http_get_v1_locked(srv, out)) {
				*used_v1_out = true;
				return true;
			}
			*server_failed_out = !gsa_failed;
			return false;
		}
		status = 0;
		respBody = nil;
		if (!oa_http_post_v3_headers_locked(srv, fresh_pb, &status, &respBody)) {
			*server_failed_out = true;
			return false;
		}
	}

	if (status >= 200 && status < 300 && respBody && respBody.length > 0) {
		if (oneios_anisette_parse_headers_json((const char *)respBody.bytes, respBody.length, out)) {
			return true;
		}
		os_log_error(g_log, "oneios-anisette: v3 get_headers JSON parse failed host=%{public}s status=%d body_len=%lu",
		             srv->host, status, (unsigned long)respBody.length);
		*server_failed_out = true;
		return false;
	}

	os_log_error(g_log, "oneios-anisette: v3 get_headers failed host=%{public}s status=%d", srv->host, status);
	*server_failed_out = true;
	return false;
}

static bool
oa_fetch_anisette_headers(struct oneios_anisette_headers *out)
{
	if (!g_active || !out || g_server_count == 0) {
		return false;
	}
	[g_net_lock lock];

	bool ok = false;
	bool used_v1 = false;
	uint64_t now_ns = oa_monotonic_ns();
	size_t tried = 0;

	for (int pass = 0; pass < 2 && !ok; pass++) {
		for (size_t i = 0; i < g_server_count; i++) {
			bool in_cooldown = oneios_anisette_cooldown_active(g_servers[i].cooldown_until_ns, now_ns);
			if (pass == 0 && in_cooldown) {
				continue;
			}
			if (pass == 1 && !in_cooldown) {
				continue;
			}
			tried++;
			bool server_failed = false;
			if (oa_fetch_from_server_locked(&g_servers[i], out, &used_v1, &server_failed)) {
				g_servers[i].cooldown_until_ns = 0;
				ok = true;
				break;
			}
			if (server_failed) {
				uint64_t fail_ns = oa_monotonic_ns();
				g_servers[i].cooldown_until_ns = fail_ns ? fail_ns + ONEIOS_ANISETTE_HOST_COOLDOWN_NS : 0;
				os_log_error(g_log, "oneios-anisette: host=%{public}s failed, entering 60s cooldown",
				             g_servers[i].url.host);
			}
		}
		if (tried > 0) {
			break;
		}
	}

	if (ok) {
		pthread_mutex_lock(&g_id_lock);
		g_last_rinfo = out->rinfo;
		g_has_last_rinfo = true;
		if (used_v1) {
			g_using_v1_identity = true;
			if (out->has_md_lu) {
				oa_copy_str(g_v1_md_lu, sizeof(g_v1_md_lu), out->md_lu);
			} else {
				g_v1_md_lu[0] = '\0';
			}
			if (out->has_device_id) {
				oa_copy_str(g_v1_device_id, sizeof(g_v1_device_id), out->device_id);
			} else {
				g_v1_device_id[0] = '\0';
			}
		} else {
			g_using_v1_identity = false;
			oneios_anisette_compute_md_lu(g_identifier, g_md_lu);
			oneios_anisette_format_uuid(g_identifier, g_device_id);
		}
		pthread_mutex_unlock(&g_id_lock);

		NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
		[defaults setObject:@(out->rinfo) forKey:kDefaultsLastRinfoKey];
		[defaults synchronize];

		oa_otp_cache_store(out);
	}
	[g_net_lock unlock];
	return ok;
}

/* ---- AKAnisetteData Builder ---- */

static id
oa_build_anisette_data(const struct oneios_anisette_headers *hdrs)
{
	Class cls = NSClassFromString(@"AKAnisetteData");
	if (!cls || !hdrs) {
		return nil;
	}
	id data = [[cls alloc] init];
	if (!data) {
		return nil;
	}
	NSString *mid = [NSString stringWithUTF8String:hdrs->md_m];
	NSString *otp = [NSString stringWithUTF8String:hdrs->md];
	if (!mid || !otp) {
		return nil;
	}

	if ([data respondsToSelector:@selector(setMachineID:)]) {
		((void (*)(id, SEL, id))objc_msgSend)(data, @selector(setMachineID:), mid);
	}
	if ([data respondsToSelector:@selector(setOneTimePassword:)]) {
		((void (*)(id, SEL, id))objc_msgSend)(data, @selector(setOneTimePassword:), otp);
	}
	if ([data respondsToSelector:@selector(setRoutingInfo:)]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(data, @selector(setRoutingInfo:), hdrs->rinfo);
	}
	char dev_id[128];
	if (oneios_anisette_current_identity(NULL, 0, dev_id, sizeof(dev_id), NULL, 0, NULL, 0) &&
	    dev_id[0] != '\0' && [data respondsToSelector:@selector(setLocalUserUUID:)]) {
		NSString *uuidStr = [NSString stringWithUTF8String:dev_id];
		if (uuidStr) {
			((void (*)(id, SEL, id))objc_msgSend)(data, @selector(setLocalUserUUID:), uuidStr);
		}
	}
	if ([data respondsToSelector:@selector(setDate:)]) {
		((void (*)(id, SEL, id))objc_msgSend)(data, @selector(setDate:), [NSDate date]);
	}
	return data;
}

/* ---- AKADIProxy Hooks ---- */

static int
oa_hook_adi_get_rinfo(id self, SEL _cmd, uint64_t *outInfo, id dsid)
{
	if (outInfo) {
		pthread_mutex_lock(&g_id_lock);
		bool have = g_has_last_rinfo;
		uint64_t rinfo = g_last_rinfo;
		pthread_mutex_unlock(&g_id_lock);

		if (have) {
			*outInfo = rinfo;
			return 0;
		}
		struct oneios_anisette_headers hdrs;
		if (oa_fetch_anisette_headers(&hdrs)) {
			*outInfo = hdrs.rinfo;
			return 0;
		}
	}
	if (g_orig_adi_get_rinfo) {
		return g_orig_adi_get_rinfo(self, _cmd, outInfo, dsid);
	}
	return -45061;
}

static int
oa_hook_adi_request_otp(id self, SEL _cmd, id dsid,
                        uint8_t **outMID, uint32_t *outMIDSize,
                        uint8_t **outOTP, uint32_t *outOTPSize)
{
	if (outMID && outMIDSize && outOTP && outOTPSize) {
		struct oneios_anisette_headers hdrs;
		bool have_hdrs = oa_otp_cache_take(&hdrs);
		if (!have_hdrs && oa_fetch_anisette_headers(&hdrs)) {
			oa_otp_cache_clear();
			have_hdrs = true;
		}
		if (have_hdrs) {
			size_t mid_b64_len = strlen(hdrs.md_m);
			size_t otp_b64_len = strlen(hdrs.md);
			size_t mid_cap = mid_b64_len + 4u;
			size_t otp_cap = otp_b64_len + 4u;
			uint8_t *mid_buf = (uint8_t *)malloc(mid_cap);
			uint8_t *otp_buf = (uint8_t *)malloc(otp_cap);
			size_t mid_len = 0;
			size_t otp_len = 0;

			if (mid_buf && otp_buf &&
			    oneios_base64_decode(hdrs.md_m, mid_b64_len, mid_buf, mid_cap, &mid_len) &&
			    oneios_base64_decode(hdrs.md, otp_b64_len, otp_buf, otp_cap, &otp_len) &&
			    mid_len > 0 && mid_len <= UINT32_MAX &&
			    otp_len > 0 && otp_len <= UINT32_MAX) {
				if (oa_alloc_track(mid_buf) && oa_alloc_track(otp_buf)) {
					*outMID = mid_buf;
					*outMIDSize = (uint32_t)mid_len;
					*outOTP = otp_buf;
					*outOTPSize = (uint32_t)otp_len;
					return 0;
				}
				(void)oa_alloc_untrack_and_free(mid_buf);
				(void)oa_alloc_untrack_and_free(otp_buf);
				mid_buf = NULL;
				otp_buf = NULL;
			}
			free(mid_buf);
			free(otp_buf);
		}
	}
	if (g_orig_adi_request_otp) {
		return g_orig_adi_request_otp(self, _cmd, dsid, outMID, outMIDSize, outOTP, outOTPSize);
	}
	return -45061;
}

static int
oa_hook_adi_erase(id self, SEL _cmd, id dsid)
{
	(void)self;
	(void)_cmd;
	(void)dsid;
	[g_net_lock lock];
	oa_erase_all_adi_pb();
	oa_otp_cache_clear();
	pthread_mutex_lock(&g_id_lock);
	g_has_last_rinfo = false;
	g_last_rinfo = 17106176ULL;
	pthread_mutex_unlock(&g_id_lock);
	[g_net_lock unlock];
	if (g_orig_adi_erase) {
		(void)g_orig_adi_erase(self, _cmd, dsid);
	}
	return 0;
}

static int
oa_hook_adi_dispose(id self, SEL _cmd, void *ptr)
{
	if (!ptr) {
		return 0;
	}
	if (oa_alloc_untrack_and_free(ptr)) {
		return 0;
	}
	if (g_orig_adi_dispose) {
		return g_orig_adi_dispose(self, _cmd, ptr);
	}
	return 0;
}

/* ---- AKNativeAnisetteService Hooks ---- */

static id
oa_hook_native_anisette_data(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	struct oneios_anisette_headers hdrs;
	if (oa_fetch_anisette_headers(&hdrs)) {
		id data = oa_build_anisette_data(&hdrs);
		if (data) {
			return data;
		}
	}
	if (g_orig_native_anisette_data) {
		return g_orig_native_anisette_data(self, _cmd, error);
	}
	if (error) {
		*error = [NSError errorWithDomain:@"AKAnisetteErrorDomain" code:-8004 userInfo:nil];
	}
	return nil;
}

static void
oa_hook_native_fetch(id self, SEL _cmd, BOOL forceProvision, void (^completion)(id, NSError *))
{
	dispatch_async(g_async_queue, ^{
		struct oneios_anisette_headers hdrs;
		if (oa_fetch_anisette_headers(&hdrs)) {
			id data = oa_build_anisette_data(&hdrs);
			if (data) {
				if (completion) {
					completion(data, nil);
				}
				return;
			}
		}
		if (g_orig_native_fetch) {
			g_orig_native_fetch(self, _cmd, forceProvision, completion);
			return;
		}
		if (completion) {
			NSError *err = [NSError errorWithDomain:@"AKAnisetteErrorDomain" code:-8004 userInfo:nil];
			completion(nil, err);
		}
	});
}

static void
oa_hook_native_provision(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	dispatch_async(g_async_queue, ^{
		[g_net_lock lock];
		bool ok = false;
		uint64_t now_ns = oa_monotonic_ns();
		for (size_t i = 0; i < g_server_count; i++) {
			if (oneios_anisette_cooldown_active(g_servers[i].cooldown_until_ns, now_ns)) {
				continue;
			}
			NSData *pb = oa_load_adi_pb_for_url(&g_servers[i].url);
			if (pb != nil) {
				ok = true;
				break;
			}
			if (oa_v3_in_backoff_locked()) {
				continue;
			}
			bool gsa_failed = false;
			if (oa_provision_v3_locked(&g_servers[i], &pb, &gsa_failed)) {
				g_servers[i].cooldown_until_ns = 0;
				ok = true;
				break;
			}
			if (!gsa_failed) {
				uint64_t fail_ns = oa_monotonic_ns();
				g_servers[i].cooldown_until_ns = fail_ns ? fail_ns + ONEIOS_ANISETTE_HOST_COOLDOWN_NS : 0;
			}
		}
		[g_net_lock unlock];
		if (ok) {
			if (completion) {
				completion(YES, nil);
			}
			return;
		}
		if (g_orig_native_provision) {
			g_orig_native_provision(self, _cmd, completion);
			return;
		}
		if (completion) {
			NSError *err = [NSError errorWithDomain:@"AKAnisetteErrorDomain" code:-8004 userInfo:nil];
			completion(NO, err);
		}
	});
}

static void
oa_hook_native_erase(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	(void)self;
	(void)_cmd;
	dispatch_async(g_async_queue, ^{
		[g_net_lock lock];
		oa_erase_all_adi_pb();
		oa_otp_cache_clear();
		pthread_mutex_lock(&g_id_lock);
		g_has_last_rinfo = false;
		g_last_rinfo = 17106176ULL;
		pthread_mutex_unlock(&g_id_lock);
		[g_net_lock unlock];
		if (completion) {
			completion(YES, nil);
		}
	});
}

/* ---- Swizzle Installation ---- */

static void
oa_replace_class_method(Class cls, SEL sel, IMP newImp, IMP *origOut)
{
	if (!cls || !sel || !newImp) {
		return;
	}
	Method m = class_getClassMethod(cls, sel);
	if (!m) {
		return;
	}
	IMP old = method_setImplementation(m, newImp);
	if (origOut && !*origOut) {
		*origOut = old;
	}
}

static void
oa_replace_instance_method(Class cls, SEL sel, IMP newImp, IMP *origOut)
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
oa_try_install_hooks(void)
{
	Class adiCls = NSClassFromString(@"AKADIProxy");
	if (adiCls && !atomic_exchange(&g_adi_hooked, true)) {
		oa_replace_class_method(adiCls, @selector(getIDMSRoutingInfo:forDSID:),
		                        (IMP)oa_hook_adi_get_rinfo, (IMP *)&g_orig_adi_get_rinfo);
		oa_replace_class_method(adiCls, @selector(requestOTPForDSID:outMID:outMIDSize:outOTP:outOTPSize:),
		                        (IMP)oa_hook_adi_request_otp, (IMP *)&g_orig_adi_request_otp);
		oa_replace_class_method(adiCls, @selector(eraseProvisioningForDSID:),
		                        (IMP)oa_hook_adi_erase, (IMP *)&g_orig_adi_erase);
		oa_replace_class_method(adiCls, @selector(dispose:),
		                        (IMP)oa_hook_adi_dispose, (IMP *)&g_orig_adi_dispose);
		os_log(g_log, "oneios-anisette: hooked AKADIProxy");
	}

	Class nativeCls = NSClassFromString(@"AKNativeAnisetteService");
	if (nativeCls && !atomic_exchange(&g_native_hooked, true)) {
		oa_replace_instance_method(nativeCls, @selector(anisetteDataWithError:),
		                           (IMP)oa_hook_native_anisette_data, (IMP *)&g_orig_native_anisette_data);
		oa_replace_instance_method(nativeCls, @selector(fetchAnisetteDataAndProvisionIfNecessary:withCompletion:),
		                           (IMP)oa_hook_native_fetch, (IMP *)&g_orig_native_fetch);
		oa_replace_instance_method(nativeCls, @selector(provisionAnisetteWithCompletion:),
		                           (IMP)oa_hook_native_provision, (IMP *)&g_orig_native_provision);
		oa_replace_instance_method(nativeCls, @selector(eraseAnisetteWithCompletion:),
		                           (IMP)oa_hook_native_erase, (IMP *)&g_orig_native_erase);
		os_log(g_log, "oneios-anisette: hooked AKNativeAnisetteService");
	}
}

static void
oa_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)mh;
	(void)vmaddr_slide;
	oa_try_install_hooks();
	if (oneios_anisette_install_header_hooks) {
		oneios_anisette_install_header_hooks();
	}
}

/* ---- Constructor ---- */

__attribute__((constructor))
static void
oneios_anisette_init(void)
{
	const char *prog = getprogname();
	if (!prog) {
		return;
	}
	const char *slash = strrchr(prog, '/');
	const char *leaf = slash ? slash + 1 : prog;
	if (strcmp(leaf, "akd") != 0) {
		return;
	}

	char raw_url[1536];
	char raw_ci[ONEIOS_ANISETTE_CLIENT_INFO_MAX];
	char raw_ua[ONEIOS_ANISETTE_USER_AGENT_MAX];
	oa_load_config_strings(raw_url, sizeof(raw_url),
	                       raw_ci, sizeof(raw_ci),
	                       raw_ua, sizeof(raw_ua));

	struct oneios_anisette_url parsed_list[ONEIOS_ANISETTE_MAX_SERVERS];
	size_t server_count = oneios_anisette_build_server_list(
	    raw_url, true, parsed_list, ONEIOS_ANISETTE_MAX_SERVERS);
	if (server_count == 0 ||
	    !oneios_anisette_format_canonical_url(&parsed_list[0], g_canonical_url, sizeof(g_canonical_url))) {
		return; /* Unconfigured or invalid URL -> 100% inert */
	}

	g_log = os_log_create("com.oneios.anisette", "akd");
	memset(g_servers, 0, sizeof(g_servers));
	for (size_t i = 0; i < server_count; i++) {
		g_servers[i].url = parsed_list[i];
	}
	g_server_count = server_count;
	g_net_lock = [[NSLock alloc] init];
	g_async_queue = dispatch_queue_create("com.oneios.anisette.work", DISPATCH_QUEUE_CONCURRENT);

	pthread_mutex_lock(&g_id_lock);
	g_client_info_auto = (raw_ci[0] == '\0' || oneios_ascii_streq_ci(raw_ci, "auto"));
	g_user_agent_explicit = (raw_ua[0] != '\0');
	if (oneios_ascii_streq_ci(raw_ci, "auto")) {
		oa_copy_str(g_client_info, sizeof(g_client_info), ONEIOS_ANISETTE_AUTO_CLIENT_INFO);
		if (raw_ua[0] == '\0') {
			oa_copy_str(g_user_agent, sizeof(g_user_agent), ONEIOS_ANISETTE_AUTO_USER_AGENT);
		} else {
			oa_copy_str(g_user_agent, sizeof(g_user_agent), raw_ua);
		}
	} else {
		oa_copy_str(g_client_info, sizeof(g_client_info), raw_ci);
		oa_copy_str(g_user_agent, sizeof(g_user_agent), raw_ua);
	}
	oa_init_identity_locked();
	g_active = true;
	pthread_mutex_unlock(&g_id_lock);

	os_log(g_log, "oneios-anisette: active primary=%{public}s port=%u tls=%d pool=%zu",
	       g_servers[0].url.host, (unsigned)g_servers[0].url.port, g_servers[0].url.is_tls ? 1 : 0, g_server_count);

	oa_try_install_hooks();
	_dyld_register_func_for_add_image(oa_dyld_image_added);
	if (oneios_anisette_install_header_hooks) {
		oneios_anisette_install_header_hooks();
	}
}
