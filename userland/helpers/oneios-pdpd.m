// SPDX-License-Identifier: MIT
//
// oneios-pdpd: Phase 1 guest root daemon (`com.oneios.pdpd`) that configures `pdp_ip0` IPv4,
// MTU, flags, scoped/fallback default routes, and SystemConfiguration SCDynamicStore keys
// from XNU's `kern.oneios_cell_pdp` sysctl while keeping Wi-Fi (`en0`) above `pdp_ip0`
// in `Setup:/Network/Global/IPv4` `ServiceOrder`.
//
// Stays cleanly idle when `if_nametoindex("pdp_ip0") == 0` or `oneios-baseband=1`
// (CommCenter owns `pdp_ip0`). Uses a 500 ms `usleep(500000)` sysctl polling loop (no `poll()`
// on bridge IPC, Seatbelt-safe).
//
// Build: `oneios-tool build helpers core`; host tests: `userland/tests/host.sh`

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../drivers/cell/oneios_cell_proto.h"

#ifndef OB_CELL_PDP_CFG_VERSION
#define OB_CELL_PDP_CFG_VERSION   1u
#define OB_CELL_PDP_FLAG_LINK_UP  (1u << 0)
#define OB_CELL_PDP_FLAG_IPV4     (1u << 1)
#define OB_CELL_PDP_FLAG_IPV6     (1u << 2)
struct ob_cell_pdp_config {
	uint32_t version;
	uint32_t seq;
	uint32_t flags;
	uint16_t mtu;
	uint8_t  prefix_len;
	uint8_t  ipv6_prefix_len;
	uint32_t ipv4_be;
	uint32_t gw_ipv4_be;
	uint32_t dns_be[2];
	uint8_t  ipv6[16];
	uint32_t reserved[2];
};
#endif

#define PDPD_CFG_MIN_SIZE 48u
#define PDPD_IFNAME       "pdp_ip0"
#define PDPD_SERVICE_ID   "com.oneios.pdp_ip0"
#define PDPD_POLL_USEC    500000u

/* Darwin / XNU PF_ROUTE ABI (iPhoneOS SDK omits <net/route.h>). */
#ifndef RTM_VERSION
#define RTM_VERSION 5
#endif
#ifndef RTM_ADD
#define RTM_ADD     0x1
#define RTM_DELETE  0x2
#define RTM_CHANGE  0x3
#endif
#ifndef RTF_UP
#define RTF_UP      0x1
#define RTF_GATEWAY 0x2
#define RTF_STATIC  0x800
#define RTF_IFSCOPE 0x1000000
#endif
#ifndef RTA_DST
#define RTA_DST     0x1
#define RTA_GATEWAY 0x2
#define RTA_NETMASK 0x4
#endif

struct pdpd_rt_metrics {
	uint32_t rmx_locks;
	uint32_t rmx_mtu;
	uint32_t rmx_hopcount;
	int32_t  rmx_expire;
	uint32_t rmx_recvpipe;
	uint32_t rmx_sendpipe;
	uint32_t rmx_ssthresh;
	uint32_t rmx_rtt;
	uint32_t rmx_rttvar;
	uint32_t rmx_pksent;
	uint32_t rmx_filler[4];
};

struct pdpd_rt_msghdr {
	uint16_t rtm_msglen;
	uint8_t  rtm_version;
	uint8_t  rtm_type;
	uint16_t rtm_index;
	int32_t  rtm_flags;
	int32_t  rtm_addrs;
	pid_t    rtm_pid;
	int32_t  rtm_seq;
	int32_t  rtm_errno;
	int32_t  rtm_use;
	uint32_t rtm_inits;
	struct pdpd_rt_metrics rtm_rmx;
};

struct pdpd_sockaddr_dl {
	uint8_t  sdl_len;
	uint8_t  sdl_family;
	uint16_t sdl_index;
	uint8_t  sdl_type;
	uint8_t  sdl_nlen;
	uint8_t  sdl_alen;
	uint8_t  sdl_slen;
	char     sdl_data[12];
};

#define PDPD_AF_LINK 18u

#define PDPD_RT_ROUNDUP(a) \
	((a) > 0u ? (1u + (((a) - 1u) | (uint32_t)(sizeof(uint32_t) - 1u))) : (uint32_t)sizeof(uint32_t))

/* ---- Pure-C testable configuration, netmask, route, and ServiceOrder helpers ---- */

static bool
pdpd_bootargs_has_token(const char *bootargs, const char *token)
{
	if (!bootargs || !token || token[0] == '\0') {
		return false;
	}
	size_t tlen = strlen(token);
	const char *p = bootargs;
	while (*p != '\0') {
		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		const char *end = p;
		while (*end != '\0' && *end != ' ' && *end != '\t' && *end != '\n' && *end != '\r') {
			end++;
		}
		if ((size_t)(end - p) == tlen && memcmp(p, token, tlen) == 0) {
			return true;
		}
		p = end;
	}
	return false;
}

static bool
pdpd_should_stay_idle(const char *bootargs)
{
	return pdpd_bootargs_has_token(bootargs, "oneios-baseband=1") ||
	       pdpd_bootargs_has_token(bootargs, "oneios-cell=0") ||
	       pdpd_bootargs_has_token(bootargs, "oneios-pdpd=0");
}

static bool
pdpd_decode_config(const uint8_t *buf, size_t len, struct ob_cell_pdp_config *out)
{
	if (!buf || !out || len < PDPD_CFG_MIN_SIZE) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	size_t copy_len = (len < sizeof(*out)) ? len : sizeof(*out);
	memcpy(out, buf, copy_len);
	if (out->version != OB_CELL_PDP_CFG_VERSION) {
		return false;
	}
	return true;
}

static uint8_t
pdpd_effective_prefix_len(uint8_t prefix_len)
{
	return (prefix_len >= 1u && prefix_len <= 32u) ? prefix_len : 24u;
}

static uint32_t
pdpd_ipv4_netmask_be(uint8_t prefix_len)
{
	if (prefix_len == 0u) {
		return 0u;
	}
	if (prefix_len >= 32u) {
		return htonl(0xffffffffu);
	}
	uint32_t host_mask = 0xffffffffu << (32u - (unsigned)prefix_len);
	return htonl(host_mask);
}

static uint32_t
pdpd_ipv4_broadcast_be(uint32_t ip_be, uint32_t mask_be)
{
	return (ip_be & mask_be) | ~mask_be;
}

static uint16_t
pdpd_effective_mtu(uint16_t mtu)
{
	return (mtu >= 576u && mtu <= 9000u) ? mtu : 0u;
}

static void
pdpd_format_ipv4(uint32_t ip_be, char *out, size_t cap)
{
	if (!out || cap == 0u) {
		return;
	}
	struct in_addr addr;
	addr.s_addr = ip_be;
	if (!inet_ntop(AF_INET, &addr, out, (socklen_t)cap)) {
		snprintf(out, cap, "0.0.0.0");
	}
}

static bool
pdpd_config_has_ipv4_link(const struct ob_cell_pdp_config *cfg)
{
	return cfg && cfg->version == OB_CELL_PDP_CFG_VERSION &&
	       (cfg->flags & OB_CELL_PDP_FLAG_LINK_UP) != 0u &&
	       (cfg->flags & OB_CELL_PDP_FLAG_IPV4) != 0u &&
	       cfg->ipv4_be != 0u;
}

static size_t
pdpd_build_route_msg(uint8_t *buf,
                     size_t buf_cap,
                     uint8_t rtm_type,
                     uint16_t ifindex,
                     const char *ifname,
                     uint32_t gw_be,
                     bool scoped,
                     pid_t pid,
                     int32_t seq)
{
	if (!buf || buf_cap < sizeof(struct pdpd_rt_msghdr) + 128u || ifindex == 0u) {
		return 0u;
	}
	memset(buf, 0, buf_cap);

	struct pdpd_rt_msghdr *rtm = (struct pdpd_rt_msghdr *)buf;
	size_t off = sizeof(*rtm);

	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
	dst.sin_len = (uint8_t)sizeof(dst);
#endif
	size_t dst_len = sizeof(dst);
	if (off + PDPD_RT_ROUNDUP(dst_len) > buf_cap) {
		return 0u;
	}
	memcpy(buf + off, &dst, dst_len);
	off += PDPD_RT_ROUNDUP(dst_len);

	bool has_gw = (gw_be != 0u);
	if (has_gw) {
		struct sockaddr_in gw;
		memset(&gw, 0, sizeof(gw));
		gw.sin_family = AF_INET;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
		gw.sin_len = (uint8_t)sizeof(gw);
#endif
		gw.sin_addr.s_addr = gw_be;
		size_t gw_len = sizeof(gw);
		if (off + PDPD_RT_ROUNDUP(gw_len) > buf_cap) {
			return 0u;
		}
		memcpy(buf + off, &gw, gw_len);
		off += PDPD_RT_ROUNDUP(gw_len);
	} else {
		struct pdpd_sockaddr_dl sdl;
		memset(&sdl, 0, sizeof(sdl));
		sdl.sdl_len = (uint8_t)sizeof(sdl);
		sdl.sdl_family = PDPD_AF_LINK;
		sdl.sdl_index = ifindex;
		size_t nlen = ifname ? strlen(ifname) : 0u;
		if (nlen > sizeof(sdl.sdl_data)) {
			nlen = sizeof(sdl.sdl_data);
		}
		sdl.sdl_nlen = (uint8_t)nlen;
		if (nlen > 0u) {
			memcpy(sdl.sdl_data, ifname, nlen);
		}
		size_t sdl_len = sizeof(sdl);
		if (off + PDPD_RT_ROUNDUP(sdl_len) > buf_cap) {
			return 0u;
		}
		memcpy(buf + off, &sdl, sdl_len);
		off += PDPD_RT_ROUNDUP(sdl_len);
	}

	struct sockaddr_in mask;
	memset(&mask, 0, sizeof(mask));
	mask.sin_family = AF_INET;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
	mask.sin_len = (uint8_t)sizeof(mask);
#endif
	size_t mask_len = sizeof(mask);
	if (off + PDPD_RT_ROUNDUP(mask_len) > buf_cap) {
		return 0u;
	}
	memcpy(buf + off, &mask, mask_len);
	off += PDPD_RT_ROUNDUP(mask_len);

	rtm->rtm_msglen = (uint16_t)off;
	rtm->rtm_version = RTM_VERSION;
	rtm->rtm_type = rtm_type;
	rtm->rtm_index = ifindex;
	rtm->rtm_flags = (int32_t)(RTF_UP | RTF_STATIC | (has_gw ? RTF_GATEWAY : 0u) |
	                           (scoped ? RTF_IFSCOPE : 0u));
	rtm->rtm_addrs = (int32_t)(RTA_DST | RTA_GATEWAY | RTA_NETMASK);
	rtm->rtm_pid = pid;
	rtm->rtm_seq = seq;
	return off;
}

static bool
pdpd_str_list_contains(const char *const *list, size_t count, const char *target)
{
	if (!list || !target) {
		return false;
	}
	for (size_t i = 0u; i < count; i++) {
		if (list[i] && strcmp(list[i], target) == 0) {
			return true;
		}
	}
	return false;
}

static size_t
pdpd_merge_service_order(const char *const *existing,
                         size_t existing_count,
                         const char *const *wifi_services,
                         size_t wifi_count,
                         const char *pdp_service_id,
                         bool include_pdp,
                         const char **out,
                         size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return 0u;
	}
	size_t n = 0u;
	for (size_t i = 0u; i < existing_count && n < out_cap; i++) {
		const char *s = existing[i];
		if (!s || s[0] == '\0') {
			continue;
		}
		if (pdp_service_id && strcmp(s, pdp_service_id) == 0) {
			continue;
		}
		if (!pdpd_str_list_contains(out, n, s)) {
			out[n++] = s;
		}
	}
	for (size_t i = 0u; i < wifi_count && n < out_cap; i++) {
		const char *s = wifi_services[i];
		if (!s || s[0] == '\0') {
			continue;
		}
		if (pdp_service_id && strcmp(s, pdp_service_id) == 0) {
			continue;
		}
		if (!pdpd_str_list_contains(out, n, s)) {
			out[n++] = s;
		}
	}
	if (include_pdp && pdp_service_id && pdp_service_id[0] != '\0' && n < out_cap) {
		out[n++] = pdp_service_id;
	}
	return n;
}

static size_t
pdpd_find_str_index(const char *const *list, size_t count, const char *target)
{
	if (!list || !target) {
		return SIZE_MAX;
	}
	for (size_t i = 0u; i < count; i++) {
		if (list[i] && strcmp(list[i], target) == 0) {
			return i;
		}
	}
	return SIZE_MAX;
}

static bool
pdpd_service_order_needs_update(const char *const *current,
                                size_t current_count,
                                const char *const *wifi_services,
                                size_t wifi_count,
                                const char *pdp_service_id,
                                bool include_pdp)
{
	if (!pdp_service_id || pdp_service_id[0] == '\0') {
		return false;
	}
	size_t pdp_idx = pdpd_find_str_index(current, current_count, pdp_service_id);
	if (!include_pdp) {
		return pdp_idx != SIZE_MAX;
	}
	if (pdp_idx == SIZE_MAX) {
		return true;
	}
	for (size_t i = 0u; i < wifi_count; i++) {
		const char *w = wifi_services[i];
		if (!w || w[0] == '\0' || strcmp(w, pdp_service_id) == 0) {
			continue;
		}
		size_t w_idx = pdpd_find_str_index(current, current_count, w);
		if (w_idx == SIZE_MAX || w_idx > pdp_idx) {
			return true;
		}
	}
	return false;
}

static bool
pdpd_global_ipv4_has_other_primary(const char *primary_if)
{
	return primary_if && primary_if[0] != '\0' && strcmp(primary_if, PDPD_IFNAME) != 0;
}

/* ---- Guest runtime implementation (iOS arm64e) ---- */
#if defined(__APPLE__) && !defined(ONEIOS_HOST_TEST)

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <os/log.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>

_Static_assert(sizeof(struct pdpd_sockaddr_dl) == sizeof(struct sockaddr_dl), "sockaddr_dl ABI size");
_Static_assert(PDPD_AF_LINK == AF_LINK, "AF_LINK mismatch");

static volatile sig_atomic_t g_pdpd_stop = 0;
static int g_route_seq = 1;

static void
on_signal(int sig)
{
	(void)sig;
	g_pdpd_stop = 1;
}

static void
pdpd_log(const char *msg)
{
	if (!msg) {
		return;
	}
	os_log(OS_LOG_DEFAULT, "%{public}s", msg);
	fprintf(stderr, "%s\n", msg);
	fflush(stderr);
}

static bool
read_bootargs(char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return false;
	}
	size_t len = cap - 1u;
	if (sysctlbyname("kern.bootargs", buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return false;
	}
	buf[len < cap ? len : cap - 1u] = '\0';
	return true;
}

static bool
read_pdp_config(struct ob_cell_pdp_config *out)
{
	uint8_t raw[128];
	size_t len = sizeof(raw);
	if (sysctlbyname("kern.oneios_cell_pdp", raw, &len, NULL, 0) != 0) {
		return false;
	}
	return pdpd_decode_config(raw, len, out);
}

/* Dynamic SystemConfiguration SCDynamicStore bindings (avoids API_UNAVAILABLE(ios) header guards). */
typedef const void *SCDynamicStoreRefCompat;
typedef SCDynamicStoreRefCompat (*SCStoreCreateFn)(CFAllocatorRef, CFStringRef, const void *, void *);
typedef CFPropertyListRef (*SCStoreCopyValueFn)(SCDynamicStoreRefCompat, CFStringRef);
typedef Boolean (*SCStoreSetValueFn)(SCDynamicStoreRefCompat, CFStringRef, CFPropertyListRef);
typedef Boolean (*SCStoreRemoveValueFn)(SCDynamicStoreRefCompat, CFStringRef);
typedef CFArrayRef (*SCStoreCopyKeyListFn)(SCDynamicStoreRefCompat, CFStringRef);

struct pdpd_sc_api {
	bool loaded;
	SCStoreCreateFn create;
	SCStoreCopyValueFn copy_value;
	SCStoreSetValueFn set_value;
	SCStoreRemoveValueFn remove_value;
	SCStoreCopyKeyListFn copy_key_list;
	SCDynamicStoreRefCompat store;
};

static struct pdpd_sc_api g_sc;

static bool
ensure_sc_store(void)
{
	if (!g_sc.loaded) {
		void *h = dlopen(
		    "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
		    RTLD_LAZY | RTLD_LOCAL);
		if (!h) {
			return false;
		}
		g_sc.create = (SCStoreCreateFn)dlsym(h, "SCDynamicStoreCreate");
		g_sc.copy_value = (SCStoreCopyValueFn)dlsym(h, "SCDynamicStoreCopyValue");
		g_sc.set_value = (SCStoreSetValueFn)dlsym(h, "SCDynamicStoreSetValue");
		g_sc.remove_value = (SCStoreRemoveValueFn)dlsym(h, "SCDynamicStoreRemoveValue");
		g_sc.copy_key_list = (SCStoreCopyKeyListFn)dlsym(h, "SCDynamicStoreCopyKeyList");
		g_sc.loaded = (g_sc.create && g_sc.copy_value && g_sc.set_value &&
		               g_sc.remove_value && g_sc.copy_key_list);
		if (!g_sc.loaded) {
			return false;
		}
	}
	if (!g_sc.store) {
		g_sc.store = g_sc.create(kCFAllocatorDefault, CFSTR("com.oneios.pdpd"), NULL, NULL);
	}
	return g_sc.store != NULL;
}

static bool
configure_pdp_ipv4_interface(const struct ob_cell_pdp_config *cfg, uint16_t ifindex)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0) {
		return false;
	}

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, PDPD_IFNAME, sizeof(ifr.ifr_name));

	int cur_flags = 0;
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		cur_flags = ifr.ifr_flags;
	}

	uint8_t prefix = pdpd_effective_prefix_len(cfg->prefix_len);
	uint32_t mask_be = pdpd_ipv4_netmask_be(prefix);

	/* Clear any previous IPv4 address first so prefix/IP changes apply cleanly. */
	(void)ioctl(s, SIOCDIFADDR, &ifr);

	struct ifaliasreq ifra;
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, PDPD_IFNAME, sizeof(ifra.ifra_name));

	struct sockaddr_in *sin_addr = (struct sockaddr_in *)&ifra.ifra_addr;
	sin_addr->sin_len = sizeof(*sin_addr);
	sin_addr->sin_family = AF_INET;
	sin_addr->sin_addr.s_addr = cfg->ipv4_be;

	struct sockaddr_in *sin_mask = (struct sockaddr_in *)&ifra.ifra_mask;
	sin_mask->sin_len = sizeof(*sin_mask);
	sin_mask->sin_family = AF_INET;
	sin_mask->sin_addr.s_addr = mask_be;

	if ((cur_flags & IFF_POINTOPOINT) != 0) {
		struct sockaddr_in *sin_dst = (struct sockaddr_in *)&ifra.ifra_broadaddr;
		sin_dst->sin_len = sizeof(*sin_dst);
		sin_dst->sin_family = AF_INET;
		sin_dst->sin_addr.s_addr = (cfg->gw_ipv4_be != 0u) ? cfg->gw_ipv4_be : cfg->ipv4_be;
	} else if ((cur_flags & IFF_BROADCAST) != 0) {
		struct sockaddr_in *sin_brd = (struct sockaddr_in *)&ifra.ifra_broadaddr;
		sin_brd->sin_len = sizeof(*sin_brd);
		sin_brd->sin_family = AF_INET;
		sin_brd->sin_addr.s_addr = pdpd_ipv4_broadcast_be(cfg->ipv4_be, mask_be);
	}

	if (ioctl(s, SIOCAIFADDR, &ifra) != 0) {
		int err = errno;
		close(s);
		char msg[128];
		snprintf(msg, sizeof(msg), "oneios-pdpd: SIOCAIFADDR failed errno=%d", err);
		pdpd_log(msg);
		return false;
	}

	uint16_t mtu = pdpd_effective_mtu(cfg->mtu);
	if (mtu > 0u) {
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, PDPD_IFNAME, sizeof(ifr.ifr_name));
		ifr.ifr_mtu = (int)mtu;
		(void)ioctl(s, SIOCSIFMTU, &ifr);
	}

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, PDPD_IFNAME, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
		(void)ioctl(s, SIOCSIFFLAGS, &ifr);
	}
	close(s);

	/* Install scoped default route on pdp_ip0 (always) + unscoped fallback only if none exists. */
	int rs = socket(PF_ROUTE, SOCK_RAW, AF_INET);
	if (rs >= 0) {
		uint8_t msgbuf[256];
		pid_t pid = getpid();
		size_t len = pdpd_build_route_msg(
		    msgbuf, sizeof(msgbuf), RTM_ADD, ifindex, PDPD_IFNAME, cfg->gw_ipv4_be, true, pid, g_route_seq++);
		if (len > 0u) {
			if (write(rs, msgbuf, len) < 0 && errno == EEXIST) {
				len = pdpd_build_route_msg(
				    msgbuf, sizeof(msgbuf), RTM_CHANGE, ifindex, PDPD_IFNAME, cfg->gw_ipv4_be, true, pid, g_route_seq++);
				if (len > 0u) {
					(void)write(rs, msgbuf, len);
				}
			}
		}
		/* Add unscoped default route only when no primary route exists (never clobber Wi-Fi). */
		len = pdpd_build_route_msg(
		    msgbuf, sizeof(msgbuf), RTM_ADD, ifindex, PDPD_IFNAME, cfg->gw_ipv4_be, false, pid, g_route_seq++);
		if (len > 0u) {
			(void)write(rs, msgbuf, len);
		}
		close(rs);
	}
	return true;
}

static void
teardown_pdp_ipv4_interface(uint16_t ifindex)
{
	if (ifindex > 0u) {
		int rs = socket(PF_ROUTE, SOCK_RAW, AF_INET);
		if (rs >= 0) {
			uint8_t msgbuf[256];
			pid_t pid = getpid();
			size_t len = pdpd_build_route_msg(
			    msgbuf, sizeof(msgbuf), RTM_DELETE, ifindex, PDPD_IFNAME, 0u, true, pid, g_route_seq++);
			if (len > 0u) {
				(void)write(rs, msgbuf, len);
			}
			close(rs);
		}
	}

	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s >= 0) {
		struct ifreq ifr;
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, PDPD_IFNAME, sizeof(ifr.ifr_name));
		(void)ioctl(s, SIOCDIFADDR, &ifr);
		if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
			ifr.ifr_flags &= ~IFF_UP;
			(void)ioctl(s, SIOCSIFFLAGS, &ifr);
		}
		close(s);
	}
}

static void
collect_wifi_service_ids(NSMutableArray<NSString *> *wifiOut)
{
	if (!g_sc.store || !g_sc.copy_key_list || !g_sc.copy_value) {
		return;
	}
	NSArray<NSString *> *patterns = @[
		@"Setup:/Network/Service/[^/]+/Interface",
		@"State:/Network/Service/[^/]+/Interface",
	];
	for (NSString *pat in patterns) {
		CFArrayRef keys = g_sc.copy_key_list(g_sc.store, (__bridge CFStringRef)pat);
		if (!keys) {
			continue;
		}
		NSArray<NSString *> *keyArr = CFBridgingRelease(keys);
		for (NSString *key in keyArr) {
			NSArray<NSString *> *parts = [key componentsSeparatedByString:@"/"];
			if (parts.count < 5) {
				continue;
			}
			NSString *svcId = parts[3];
			if (!svcId.length || [svcId isEqualToString:@PDPD_SERVICE_ID]) {
				continue;
			}
			CFPropertyListRef val = g_sc.copy_value(g_sc.store, (__bridge CFStringRef)key);
			NSDictionary *dict = val ? CFBridgingRelease(val) : nil;
			if (![dict isKindOfClass:[NSDictionary class]]) {
				continue;
			}
			NSString *dev = [dict[@"DeviceName"] isKindOfClass:[NSString class]] ? dict[@"DeviceName"] : @"";
			NSString *type = [dict[@"Type"] isKindOfClass:[NSString class]] ? dict[@"Type"] : @"";
			if ([dev isEqualToString:@"en0"] ||
			    [type isEqualToString:@"AirPort"] ||
			    [type isEqualToString:@"IEEE80211"]) {
				if (![wifiOut containsObject:svcId]) {
					[wifiOut addObject:svcId];
				}
			}
		}
	}
}

static bool
update_service_order(bool include_pdp)
{
	if (!ensure_sc_store()) {
		return false;
	}
	CFStringRef globalKey = CFSTR("Setup:/Network/Global/IPv4");
	CFPropertyListRef curVal = g_sc.copy_value(g_sc.store, globalKey);
	NSDictionary *curDict = curVal ? CFBridgingRelease(curVal) : nil;
	NSMutableDictionary *nextDict = [curDict isKindOfClass:[NSDictionary class]]
	    ? [curDict mutableCopy]
	    : [NSMutableDictionary dictionary];

	NSArray *existingOrder = [nextDict[@"ServiceOrder"] isKindOfClass:[NSArray class]]
	    ? nextDict[@"ServiceOrder"]
	    : @[];

	NSMutableArray<NSString *> *wifiServices = [NSMutableArray array];
	collect_wifi_service_ids(wifiServices);

	size_t exCount = existingOrder.count;
	size_t wfCount = wifiServices.count;
	size_t maxCount = exCount + wfCount + 1u;

	const char **exPtrs = exCount ? (const char **)calloc(exCount, sizeof(char *)) : NULL;
	const char **wfPtrs = wfCount ? (const char **)calloc(wfCount, sizeof(char *)) : NULL;
	const char **outPtrs = (const char **)calloc(maxCount, sizeof(char *));
	if (!outPtrs || (exCount && !exPtrs) || (wfCount && !wfPtrs)) {
		free(exPtrs);
		free(wfPtrs);
		free(outPtrs);
		return false;
	}
	size_t exValid = 0u;
	for (id item in existingOrder) {
		if ([item isKindOfClass:[NSString class]]) {
			exPtrs[exValid++] = [(NSString *)item UTF8String];
		}
	}
	size_t wfValid = 0u;
	for (NSString *s in wifiServices) {
		wfPtrs[wfValid++] = [s UTF8String];
	}
	size_t outCount = pdpd_merge_service_order(
	    exPtrs, exValid, wfPtrs, wfValid, PDPD_SERVICE_ID, include_pdp, outPtrs, maxCount);

	NSMutableArray<NSString *> *merged = [NSMutableArray arrayWithCapacity:outCount];
	for (size_t i = 0u; i < outCount; i++) {
		if (outPtrs[i]) {
			[merged addObject:[NSString stringWithUTF8String:outPtrs[i]]];
		}
	}
	free(exPtrs);
	free(wfPtrs);
	free(outPtrs);

	nextDict[@"ServiceOrder"] = merged;
	return g_sc.set_value(g_sc.store, globalKey, (__bridge CFDictionaryRef)nextDict) != false;
}

static bool
service_order_needs_refresh(void)
{
	if (!ensure_sc_store()) {
		return true;
	}
	CFPropertyListRef curVal = g_sc.copy_value(g_sc.store, CFSTR("Setup:/Network/Global/IPv4"));
	NSDictionary *curDict = curVal ? CFBridgingRelease(curVal) : nil;
	NSArray *existingOrder = ([curDict isKindOfClass:[NSDictionary class]] &&
	                          [curDict[@"ServiceOrder"] isKindOfClass:[NSArray class]])
	    ? curDict[@"ServiceOrder"]
	    : @[];
	NSMutableArray<NSString *> *wifiServices = [NSMutableArray array];
	collect_wifi_service_ids(wifiServices);

	size_t exCount = existingOrder.count;
	size_t wfCount = wifiServices.count;
	const char **exPtrs = exCount ? (const char **)calloc(exCount, sizeof(char *)) : NULL;
	const char **wfPtrs = wfCount ? (const char **)calloc(wfCount, sizeof(char *)) : NULL;
	if ((exCount && !exPtrs) || (wfCount && !wfPtrs)) {
		free(exPtrs);
		free(wfPtrs);
		return false;
	}
	size_t exValid = 0u;
	for (id item in existingOrder) {
		if ([item isKindOfClass:[NSString class]]) {
			exPtrs[exValid++] = [(NSString *)item UTF8String];
		}
	}
	size_t wfValid = 0u;
	for (NSString *s in wifiServices) {
		wfPtrs[wfValid++] = [s UTF8String];
	}
	bool needs = pdpd_service_order_needs_update(exPtrs, exValid, wfPtrs, wfValid, PDPD_SERVICE_ID, true);
	free(exPtrs);
	free(wfPtrs);
	return needs;
}

static bool
global_ipv4_has_other_primary(void)
{
	if (!ensure_sc_store()) {
		return false;
	}
	CFPropertyListRef val = g_sc.copy_value(g_sc.store, CFSTR("State:/Network/Global/IPv4"));
	NSDictionary *dict = val ? CFBridgingRelease(val) : nil;
	if (![dict isKindOfClass:[NSDictionary class]]) {
		return false;
	}
	NSString *primaryIf = [dict[@"PrimaryInterface"] isKindOfClass:[NSString class]] ? dict[@"PrimaryInterface"] : nil;
	return pdpd_global_ipv4_has_other_primary(primaryIf ? [primaryIf UTF8String] : NULL);
}

static void
ensure_unscoped_default_route(const struct ob_cell_pdp_config *cfg, uint16_t ifindex)
{
	if (!cfg || ifindex == 0u || global_ipv4_has_other_primary()) {
		return;
	}
	int rs = socket(PF_ROUTE, SOCK_RAW, AF_INET);
	if (rs < 0) {
		return;
	}
	uint8_t msgbuf[256];
	size_t len = pdpd_build_route_msg(
	    msgbuf, sizeof(msgbuf), RTM_ADD, ifindex, PDPD_IFNAME, cfg->gw_ipv4_be, false, getpid(), g_route_seq++);
	if (len > 0u) {
		(void)write(rs, msgbuf, len);
	}
	close(rs);
}

static bool
publish_sc_dynamic_store(const struct ob_cell_pdp_config *cfg)
{
	if (!ensure_sc_store()) {
		return false;
	}
	char ipStr[INET_ADDRSTRLEN];
	char maskStr[INET_ADDRSTRLEN];
	char gwStr[INET_ADDRSTRLEN];
	uint8_t prefix = pdpd_effective_prefix_len(cfg->prefix_len);
	uint32_t mask_be = pdpd_ipv4_netmask_be(prefix);

	pdpd_format_ipv4(cfg->ipv4_be, ipStr, sizeof(ipStr));
	pdpd_format_ipv4(mask_be, maskStr, sizeof(maskStr));
	pdpd_format_ipv4(cfg->gw_ipv4_be, gwStr, sizeof(gwStr));

	NSString *ipNS = [NSString stringWithUTF8String:ipStr];
	NSString *maskNS = [NSString stringWithUTF8String:maskStr];
	NSString *gwNS = [NSString stringWithUTF8String:gwStr];

	NSDictionary *linkDict = @{ @"Active" : @YES };
	(void)g_sc.set_value(
	    g_sc.store, CFSTR("State:/Network/Interface/pdp_ip0/Link"), (__bridge CFDictionaryRef)linkDict);

	NSDictionary *ifIPv4Dict = @{
		@"Addresses" : @[ ipNS ],
		@"SubnetMasks" : @[ maskNS ],
		@"InterfaceName" : @"pdp_ip0",
	};
	(void)g_sc.set_value(
	    g_sc.store, CFSTR("State:/Network/Interface/pdp_ip0/IPv4"), (__bridge CFDictionaryRef)ifIPv4Dict);

	NSDictionary *svcIfDict = @{
		@"DeviceName" : @"pdp_ip0",
		@"Type" : @"Cellular",
		@"UserDefinedName" : @"Cellular",
	};
	(void)g_sc.set_value(
	    g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/Interface"), (__bridge CFDictionaryRef)svcIfDict);

	NSMutableDictionary *svcIPv4Dict = [NSMutableDictionary dictionaryWithDictionary:@{
		@"Addresses" : @[ ipNS ],
		@"SubnetMasks" : @[ maskNS ],
		@"InterfaceName" : @"pdp_ip0",
	}];
	if (cfg->gw_ipv4_be != 0u) {
		svcIPv4Dict[@"Router"] = gwNS;
	}
	bool ok_ipv4 = g_sc.set_value(
	    g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/IPv4"), (__bridge CFDictionaryRef)svcIPv4Dict) != false;

	NSMutableArray<NSString *> *dnsAddrs = [NSMutableArray array];
	for (size_t i = 0u; i < 2u; i++) {
		if (cfg->dns_be[i] != 0u) {
			char dnsStr[INET_ADDRSTRLEN];
			pdpd_format_ipv4(cfg->dns_be[i], dnsStr, sizeof(dnsStr));
			[dnsAddrs addObject:[NSString stringWithUTF8String:dnsStr]];
		}
	}
	if (dnsAddrs.count > 0u) {
		NSDictionary *dnsDict = @{
			@"ServerAddresses" : dnsAddrs,
		};
		(void)g_sc.set_value(
		    g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/DNS"), (__bridge CFDictionaryRef)dnsDict);
	} else {
		(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/DNS"));
	}

	bool ok_order = update_service_order(true);
	return ok_ipv4 && ok_order;
}

static void
clear_sc_dynamic_store(void)
{
	if (!ensure_sc_store()) {
		return;
	}
	(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/DNS"));
	(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/IPv4"));
	(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Service/com.oneios.pdp_ip0/Interface"));
	(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Interface/pdp_ip0/IPv4"));
	(void)g_sc.remove_value(g_sc.store, CFSTR("State:/Network/Interface/pdp_ip0/Link"));
	update_service_order(false);
}

int
main(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);

	char bootargs[2048];
	bootargs[0] = '\0';
	(void)read_bootargs(bootargs, sizeof(bootargs));
	if (pdpd_should_stay_idle(bootargs)) {
		pdpd_log("oneios-pdpd: idle (disabled or baseband-managed by boot-args)");
		while (!g_pdpd_stop) {
			usleep(PDPD_POLL_USEC);
		}
		return 0;
	}

	bool active = false;
	bool sc_published = false;
	bool other_primary_was_active = false;
	uint32_t last_seq = 0u;
	bool have_seq = false;

	while (!g_pdpd_stop) {
		@autoreleasepool {
			unsigned int ifindex = if_nametoindex(PDPD_IFNAME);
			struct ob_cell_pdp_config cfg;
			if (ifindex == 0u || !read_pdp_config(&cfg)) {
				if (active) {
					teardown_pdp_ipv4_interface((uint16_t)ifindex);
					clear_sc_dynamic_store();
					pdpd_log("oneios-pdpd: pdp_ip0 down (interface/sysctl unavailable)");
					active = false;
					sc_published = false;
					other_primary_was_active = false;
					have_seq = false;
				}
				usleep(PDPD_POLL_USEC);
				continue;
			}

			bool link_up = pdpd_config_has_ipv4_link(&cfg);
			if (link_up) {
				if (!active || !have_seq || cfg.seq != last_seq) {
					if (configure_pdp_ipv4_interface(&cfg, (uint16_t)ifindex)) {
						sc_published = publish_sc_dynamic_store(&cfg);
						other_primary_was_active = global_ipv4_has_other_primary();
						char ipStr[INET_ADDRSTRLEN];
						char gwStr[INET_ADDRSTRLEN];
						pdpd_format_ipv4(cfg.ipv4_be, ipStr, sizeof(ipStr));
						pdpd_format_ipv4(cfg.gw_ipv4_be, gwStr, sizeof(gwStr));
						uint8_t prefix = pdpd_effective_prefix_len(cfg.prefix_len);
						uint16_t mtu = pdpd_effective_mtu(cfg.mtu);
						char line[256];
						snprintf(line,
						         sizeof(line),
						         "oneios-pdpd: pdp_ip0 up %s/%u mtu=%u gw=%s",
						         ipStr,
						         (unsigned)prefix,
						         (unsigned)mtu,
						         gwStr);
						pdpd_log(line);
						active = true;
						last_seq = cfg.seq;
						have_seq = true;
					}
				} else {
					if (!sc_published || service_order_needs_refresh()) {
						sc_published = publish_sc_dynamic_store(&cfg);
					}
					bool other_primary = global_ipv4_has_other_primary();
					if (!other_primary && other_primary_was_active) {
						ensure_unscoped_default_route(&cfg, (uint16_t)ifindex);
					}
					other_primary_was_active = other_primary;
				}
			} else if (active || (!have_seq && cfg.seq != 0u)) {
				teardown_pdp_ipv4_interface((uint16_t)ifindex);
				clear_sc_dynamic_store();
				if (active) {
					pdpd_log("oneios-pdpd: pdp_ip0 down");
				}
				active = false;
				sc_published = false;
				other_primary_was_active = false;
				last_seq = cfg.seq;
				have_seq = true;
			}
		}
		usleep(PDPD_POLL_USEC);
	}

	if (active) {
		@autoreleasepool {
			teardown_pdp_ipv4_interface((uint16_t)if_nametoindex(PDPD_IFNAME));
			clear_sc_dynamic_store();
		}
	}
	return 0;
}

#else /* ONEIOS_HOST_TEST */

#include <assert.h>

static void
test_bootargs_and_decode(void)
{
	assert(!pdpd_should_stay_idle(NULL));
	assert(!pdpd_should_stay_idle(""));
	assert(!pdpd_should_stay_idle("oneios-cell-ui=1 oneios-baseband=0"));
	assert(pdpd_should_stay_idle("serial=3 oneios-baseband=1"));
	assert(pdpd_should_stay_idle("oneios-cell=0"));
	assert(pdpd_should_stay_idle("oneios-pdpd=0"));

	struct ob_cell_pdp_config raw, out;
	memset(&raw, 0, sizeof(raw));
	raw.version = OB_CELL_PDP_CFG_VERSION;
	raw.seq = 42u;
	raw.flags = OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4;
	raw.mtu = 1436u;
	raw.prefix_len = 27u;
	raw.ipv4_be = htonl(0xc0000008u);
	raw.gw_ipv4_be = htonl(0xc0000007u);
	raw.dns_be[0] = htonl(0x01010101u);

	assert(!pdpd_decode_config((const uint8_t *)&raw, 47u, &out));
	assert(pdpd_decode_config((const uint8_t *)&raw, 48u, &out));
	assert(out.seq == 42u && out.mtu == 1436u && out.prefix_len == 27u);
	assert(pdpd_config_has_ipv4_link(&out));

	raw.version = 99u;
	assert(!pdpd_decode_config((const uint8_t *)&raw, sizeof(raw), &out));
	raw.version = OB_CELL_PDP_CFG_VERSION;
	raw.flags = OB_CELL_PDP_FLAG_IPV4; /* LINK_UP clear */
	assert(!pdpd_config_has_ipv4_link(&raw));
}

static void
test_netmask_broadcast_and_mtu(void)
{
	assert(pdpd_ipv4_netmask_be(0u) == 0u);
	assert(pdpd_ipv4_netmask_be(8u) == htonl(0xff000000u));
	assert(pdpd_ipv4_netmask_be(24u) == htonl(0xffffff00u));
	assert(pdpd_ipv4_netmask_be(27u) == htonl(0xffffffe0u));
	assert(pdpd_ipv4_netmask_be(32u) == htonl(0xffffffffu));
	assert(pdpd_effective_prefix_len(0u) == 24u);
	assert(pdpd_effective_prefix_len(33u) == 24u);
	assert(pdpd_effective_prefix_len(27u) == 27u);

	uint32_t ip = htonl(0xc0000008u); /* 192.0.0.8 */
	uint32_t mask = pdpd_ipv4_netmask_be(27u); /* 255.255.255.224 */
	assert(pdpd_ipv4_broadcast_be(ip, mask) == htonl(0xc000001fu)); /* 192.0.0.31 */

	assert(pdpd_effective_mtu(0u) == 0u);
	assert(pdpd_effective_mtu(400u) == 0u);
	assert(pdpd_effective_mtu(1436u) == 1436u);
	assert(pdpd_effective_mtu(1500u) == 1500u);
	assert(pdpd_effective_mtu(9001u) == 0u);

	char ipStr[INET_ADDRSTRLEN];
	pdpd_format_ipv4(ip, ipStr, sizeof(ipStr));
	assert(strcmp(ipStr, "192.0.0.8") == 0);
}

static void
test_route_msg_and_service_order(void)
{
	uint8_t msg[256];
	size_t len = pdpd_build_route_msg(
	    msg, sizeof(msg), RTM_ADD, 7u, PDPD_IFNAME, htonl(0xc0000007u), true, 123, 9);
	assert(len > sizeof(struct pdpd_rt_msghdr));
	const struct pdpd_rt_msghdr *rtm = (const struct pdpd_rt_msghdr *)msg;
	assert(rtm->rtm_msglen == (uint16_t)len);
	assert(rtm->rtm_version == RTM_VERSION);
	assert(rtm->rtm_type == RTM_ADD);
	assert(rtm->rtm_index == 7u);
	assert((rtm->rtm_flags & (RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE)) ==
	       (int32_t)(RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE));
	assert(rtm->rtm_addrs == (RTA_DST | RTA_GATEWAY | RTA_NETMASK));

	/* Unscoped route with zero gateway uses AF_LINK sockaddr_dl and omits RTF_GATEWAY. */
	size_t len2 = pdpd_build_route_msg(
	    msg, sizeof(msg), RTM_DELETE, 7u, PDPD_IFNAME, 0u, false, 123, 10);
	assert(len2 > sizeof(struct pdpd_rt_msghdr));
	assert((rtm->rtm_flags & RTF_GATEWAY) == 0);
	assert((rtm->rtm_flags & RTF_IFSCOPE) == 0);

	const char *existing[] = { "wifi-uuid-1", PDPD_SERVICE_ID, "vpn-uuid-2" };
	const char *wifi[] = { "wifi-uuid-1", "en0-extra" };
	const char *merged[8] = {0};
	size_t n = pdpd_merge_service_order(
	    existing, 3u, wifi, 2u, PDPD_SERVICE_ID, true, merged, 8u);
	assert(n == 4u);
	assert(strcmp(merged[0], "wifi-uuid-1") == 0);
	assert(strcmp(merged[1], "vpn-uuid-2") == 0);
	assert(strcmp(merged[2], "en0-extra") == 0);
	assert(strcmp(merged[3], PDPD_SERVICE_ID) == 0);

	/* Link down removes com.oneios.pdp_ip0 while keeping Wi-Fi intact. */
	n = pdpd_merge_service_order(existing, 3u, wifi, 2u, PDPD_SERVICE_ID, false, merged, 8u);
	assert(n == 3u);
	for (size_t i = 0u; i < n; i++) {
		assert(strcmp(merged[i], PDPD_SERVICE_ID) != 0);
	}

	/* ServiceOrder drift detection: missing pdp, missing wifi, or pdp ahead of wifi. */
	const char *good_order[] = { "wifi-uuid-1", "en0-extra", PDPD_SERVICE_ID };
	assert(!pdpd_service_order_needs_update(good_order, 3u, wifi, 2u, PDPD_SERVICE_ID, true));
	const char *dropped_pdp[] = { "wifi-uuid-1", "en0-extra" };
	assert(pdpd_service_order_needs_update(dropped_pdp, 2u, wifi, 2u, PDPD_SERVICE_ID, true));
	const char *pdp_first[] = { PDPD_SERVICE_ID, "wifi-uuid-1", "en0-extra" };
	assert(pdpd_service_order_needs_update(pdp_first, 3u, wifi, 2u, PDPD_SERVICE_ID, true));
	assert(!pdpd_service_order_needs_update(dropped_pdp, 2u, wifi, 2u, PDPD_SERVICE_ID, false));
	assert(pdpd_service_order_needs_update(good_order, 3u, wifi, 2u, PDPD_SERVICE_ID, false));

	assert(pdpd_global_ipv4_has_other_primary("en0"));
	assert(!pdpd_global_ipv4_has_other_primary(PDPD_IFNAME));
	assert(!pdpd_global_ipv4_has_other_primary(""));
	assert(!pdpd_global_ipv4_has_other_primary(NULL));
}

int
main(void)
{
	test_bootargs_and_decode();
	test_netmask_broadcast_and_mtu();
	test_route_msg_and_service_order();
	printf("oneios-pdpd host tests: all checks passed\n");
	return 0;
}

#endif /* ONEIOS_HOST_TEST */
