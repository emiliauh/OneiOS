/*
 * SPDX-License-Identifier: MIT
 *
 * Pure-C11 protocol, URL, crypto, JSON, HTTP/1.1, and RFC 6455 WebSocket helpers
 * for OneiOS opt-in Anisette v3 guest hook (liboneios-anisette.dylib).
 *
 * Host-testable under macOS/Linux/iOS clang with -Wall -Wextra -Werror + ASan/UBSan.
 * Zero external dependencies, zero Apple material, zero PII.
 */
#ifndef ONEIOS_ANISETTE_PROTO_H
#define ONEIOS_ANISETTE_PROTO_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Constants & Bounds ---- */

#define ONEIOS_ANISETTE_HOST_MAX 256u
#define ONEIOS_ANISETTE_PATH_MAX 256u
#define ONEIOS_ANISETTE_URL_MAX 768u
#define ONEIOS_ANISETTE_CLIENT_INFO_MAX 256u
#define ONEIOS_ANISETTE_USER_AGENT_MAX 256u
#define ONEIOS_ANISETTE_B64_MAX 8192u
#define ONEIOS_ANISETTE_JSON_MAX 16384u
#define ONEIOS_ANISETTE_MAX_SERVERS 16u
#define ONEIOS_ANISETTE_OTP_CACHE_TTL_NS (15ULL * 1000000000ULL)
#define ONEIOS_ANISETTE_HOST_COOLDOWN_NS (60ULL * 1000000000ULL)

#define ONEIOS_ANISETTE_AUTO_CLIENT_INFO \
	"<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"
#define ONEIOS_ANISETTE_AUTO_USER_AGENT \
	"akd/1.0 CFNetwork/808.1.4"

/* ---- Parsed URL ---- */

struct oneios_anisette_url {
	bool is_tls;
	bool is_ipv6;
	char host[ONEIOS_ANISETTE_HOST_MAX];
	uint16_t port;
	char base_path[ONEIOS_ANISETTE_PATH_MAX];
};

static inline char
oneios_ascii_tolower(char c)
{
	if (c >= 'A' && c <= 'Z') {
		return (char)(c + ('a' - 'A'));
	}
	return c;
}

static inline bool
oneios_ascii_strncaseeq(const char *a, const char *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (a[i] == '\0' || b[i] == '\0') {
			return false;
		}
		if (oneios_ascii_tolower(a[i]) != oneios_ascii_tolower(b[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
oneios_ascii_streq_ci(const char *a, const char *b)
{
	if (!a || !b) {
		return false;
	}
	size_t i = 0;
	while (a[i] != '\0' && b[i] != '\0') {
		if (oneios_ascii_tolower(a[i]) != oneios_ascii_tolower(b[i])) {
			return false;
		}
		i++;
	}
	return a[i] == '\0' && b[i] == '\0';
}

static inline bool
oneios_is_valid_host_char(char c)
{
	unsigned char u = (unsigned char)c;
	if (u <= 0x20u || u >= 0x7fu) {
		return false;
	}
	switch (c) {
	case '/':
	case '\\':
	case '?':
	case '#':
	case '@':
	case '[':
	case ']':
	case ':':
	case '"':
	case '\'':
	case '<':
	case '>':
		return false;
	default:
		return true;
	}
}

static inline bool
oneios_is_valid_ipv6_char(char c)
{
	if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
	    (c >= 'A' && c <= 'F') || c == ':' || c == '.') {
		return true;
	}
	return false;
}

static inline bool
oneios_anisette_parse_url(const char *raw, struct oneios_anisette_url *out)
{
	if (!raw || !out || raw[0] == '\0') {
		return false;
	}
	memset(out, 0, sizeof(*out));

	size_t raw_len = strlen(raw);
	if (raw_len >= ONEIOS_ANISETTE_URL_MAX) {
		return false;
	}
	for (size_t i = 0; i < raw_len; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c <= 0x20u || c >= 0x7fu) {
			return false;
		}
		if (raw[i] == '?' || raw[i] == '#' || raw[i] == '@' || raw[i] == '\\') {
			return false;
		}
	}

	const char *p = raw;
	if (raw_len >= 8 && oneios_ascii_strncaseeq(raw, "https://", 8)) {
		out->is_tls = true;
		out->port = 443u;
		p = raw + 8;
	} else if (raw_len >= 7 && oneios_ascii_strncaseeq(raw, "http://", 7)) {
		out->is_tls = false;
		out->port = 80u;
		p = raw + 7;
	} else {
		return false;
	}

	if (*p == '\0' || *p == '/') {
		return false;
	}

	if (*p == '[') {
		p++;
		const char *close = strchr(p, ']');
		if (!close || close == p) {
			return false;
		}
		size_t hlen = (size_t)(close - p);
		if (hlen >= sizeof(out->host)) {
			return false;
		}
		bool has_colon = false;
		for (size_t i = 0; i < hlen; i++) {
			if (!oneios_is_valid_ipv6_char(p[i])) {
				return false;
			}
			if (p[i] == ':') {
				has_colon = true;
			}
		}
		if (!has_colon) {
			return false;
		}
		memcpy(out->host, p, hlen);
		out->host[hlen] = '\0';
		out->is_ipv6 = true;
		p = close + 1;
	} else {
		const char *host_start = p;
		while (*p != '\0' && *p != ':' && *p != '/') {
			if (!oneios_is_valid_host_char(*p)) {
				return false;
			}
			p++;
		}
		size_t hlen = (size_t)(p - host_start);
		if (hlen == 0 || hlen >= sizeof(out->host)) {
			return false;
		}
		memcpy(out->host, host_start, hlen);
		out->host[hlen] = '\0';
		out->is_ipv6 = false;
	}

	if (*p == ':') {
		p++;
		if (*p < '0' || *p > '9') {
			return false;
		}
		uint32_t port_val = 0;
		while (*p >= '0' && *p <= '9') {
			port_val = port_val * 10u + (uint32_t)(*p - '0');
			if (port_val > 65535u) {
				return false;
			}
			p++;
		}
		if (port_val == 0u || (*p != '\0' && *p != '/')) {
			return false;
		}
		out->port = (uint16_t)port_val;
	}

	if (*p != '\0') {
		if (*p != '/') {
			return false;
		}
		size_t plen = strlen(p);
		while (plen > 0 && p[plen - 1] == '/') {
			plen--;
		}
		if (plen >= sizeof(out->base_path)) {
			return false;
		}
		if (plen > 0) {
			memcpy(out->base_path, p, plen);
		}
		out->base_path[plen] = '\0';
	}

	return true;
}

static inline bool
oneios_anisette_format_host_port(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0 || u->host[0] == '\0' || u->port == 0u) {
		return false;
	}
	int n;
	if (u->is_ipv6) {
		n = snprintf(out, cap, "[%s]:%u", u->host, (unsigned)u->port);
	} else {
		n = snprintf(out, cap, "%s:%u", u->host, (unsigned)u->port);
	}
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_host_header(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0 || u->host[0] == '\0' || u->port == 0u) {
		return false;
	}
	uint16_t def_port = u->is_tls ? 443u : 80u;
	int n;
	if (u->port == def_port) {
		n = snprintf(out, cap, u->is_ipv6 ? "[%s]" : "%s", u->host);
	} else if (u->is_ipv6) {
		n = snprintf(out, cap, "[%s]:%u", u->host, (unsigned)u->port);
	} else {
		n = snprintf(out, cap, "%s:%u", u->host, (unsigned)u->port);
	}
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_ws_path(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0) {
		return false;
	}
	int n = snprintf(out, cap, "%s/v3/provisioning_session", u->base_path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_headers_path(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0) {
		return false;
	}
	int n = snprintf(out, cap, "%s/v3/get_headers", u->base_path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_client_info_path(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0) {
		return false;
	}
	int n = snprintf(out, cap, "%s/v3/client_info", u->base_path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_v1_path(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0) {
		return false;
	}
	const char *p = u->base_path[0] != '\0' ? u->base_path : "/";
	int n = snprintf(out, cap, "%s", p);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_ws_url(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
	if (!oneios_anisette_format_host_port(u, hp, sizeof(hp)) ||
	    !oneios_anisette_format_ws_path(u, path, sizeof(path))) {
		return false;
	}
	int n = snprintf(out, cap, "%s://%s%s", u->is_tls ? "wss" : "ws", hp, path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_headers_url(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
	if (!oneios_anisette_format_host_port(u, hp, sizeof(hp)) ||
	    !oneios_anisette_format_headers_path(u, path, sizeof(path))) {
		return false;
	}
	int n = snprintf(out, cap, "%s://%s%s", u->is_tls ? "https" : "http", hp, path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_client_info_url(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
	if (!oneios_anisette_format_host_port(u, hp, sizeof(hp)) ||
	    !oneios_anisette_format_client_info_path(u, path, sizeof(path))) {
		return false;
	}
	int n = snprintf(out, cap, "%s://%s%s", u->is_tls ? "https" : "http", hp, path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_v1_url(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	char path[ONEIOS_ANISETTE_PATH_MAX + 32u];
	if (!oneios_anisette_format_host_port(u, hp, sizeof(hp)) ||
	    !oneios_anisette_format_v1_path(u, path, sizeof(path))) {
		return false;
	}
	int n = snprintf(out, cap, "%s://%s%s", u->is_tls ? "https" : "http", hp, path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_canonical_url(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	char hp[ONEIOS_ANISETTE_HOST_MAX + 16u];
	if (!oneios_anisette_format_host_port(u, hp, sizeof(hp))) {
		return false;
	}
	int n = snprintf(out, cap, "%s://%s%s", u->is_tls ? "https" : "http", hp, u->base_path);
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_format_host_key(const struct oneios_anisette_url *u, char *out, size_t cap)
{
	if (!u || !out || cap == 0 || u->host[0] == '\0' || u->port == 0u) {
		return false;
	}
	char lower_host[ONEIOS_ANISETTE_HOST_MAX];
	size_t hlen = strlen(u->host);
	if (hlen >= sizeof(lower_host)) {
		return false;
	}
	for (size_t i = 0; i < hlen; i++) {
		lower_host[i] = oneios_ascii_tolower(u->host[i]);
	}
	lower_host[hlen] = '\0';
	int n;
	if (u->is_ipv6) {
		n = snprintf(out, cap, "[%s]:%u", lower_host, (unsigned)u->port);
	} else {
		n = snprintf(out, cap, "%s:%u", lower_host, (unsigned)u->port);
	}
	return n > 0 && (size_t)n < cap;
}

static inline bool
oneios_anisette_urls_equal(const struct oneios_anisette_url *a, const struct oneios_anisette_url *b)
{
	if (!a || !b) {
		return false;
	}
	return a->is_tls == b->is_tls &&
	       a->is_ipv6 == b->is_ipv6 &&
	       a->port == b->port &&
	       oneios_ascii_streq_ci(a->host, b->host) &&
	       strcmp(a->base_path, b->base_path) == 0;
}

static inline const char *const *
oneios_anisette_default_fallbacks(size_t *count_out)
{
	static const char *const kFallbacks[5] = {
	    "https://mac-ani.jkcoxson.com",
	    "https://ani.jkcoxson.com",
	    "https://ani.sidestore.zip",
	    "https://ani.sidestore.io",
	    "https://ani.sidestore.app",
	};
	if (count_out) {
		*count_out = 5u;
	}
	return kFallbacks;
}

static inline bool
oneios_anisette_append_unique_server(const struct oneios_anisette_url *candidate,
                                     struct oneios_anisette_url *out,
                                     size_t out_cap,
                                     size_t *count)
{
	if (!candidate || !out || !count) {
		return false;
	}
	for (size_t i = 0; i < *count; i++) {
		if (oneios_anisette_urls_equal(&out[i], candidate)) {
			return false;
		}
	}
	if (*count >= out_cap) {
		return false;
	}
	out[(*count)++] = *candidate;
	return true;
}

static inline size_t
oneios_anisette_build_server_list(const char *raw_urls,
                                  bool append_fallbacks,
                                  struct oneios_anisette_url *out,
                                  size_t out_cap)
{
	if (!raw_urls || !out || out_cap == 0) {
		return 0u;
	}
	size_t count = 0u;
	const char *p = raw_urls;
	while (*p != '\0') {
		const char *comma = strchr(p, ',');
		const char *seg_end = comma ? comma : (p + strlen(p));
		const char *s = p;
		while (s < seg_end && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) {
			s++;
		}
		const char *e = seg_end;
		while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) {
			e--;
		}
		size_t slen = (size_t)(e - s);
		if (slen > 0 && slen < ONEIOS_ANISETTE_URL_MAX) {
			char buf[ONEIOS_ANISETTE_URL_MAX];
			memcpy(buf, s, slen);
			buf[slen] = '\0';
			struct oneios_anisette_url parsed;
			if (oneios_anisette_parse_url(buf, &parsed)) {
				(void)oneios_anisette_append_unique_server(&parsed, out, out_cap, &count);
			}
		}
		if (!comma) {
			break;
		}
		p = comma + 1;
	}
	if (count == 0u) {
		return 0u;
	}
	if (append_fallbacks) {
		size_t fb_count = 0u;
		const char *const *fb = oneios_anisette_default_fallbacks(&fb_count);
		for (size_t i = 0; i < fb_count && count < out_cap; i++) {
			struct oneios_anisette_url parsed;
			if (oneios_anisette_parse_url(fb[i], &parsed)) {
				(void)oneios_anisette_append_unique_server(&parsed, out, out_cap, &count);
			}
		}
	}
	return count;
}

static inline bool
oneios_anisette_cache_is_fresh(uint64_t created_ns, uint64_t now_ns, uint64_t ttl_ns)
{
	return now_ns >= created_ns && (now_ns - created_ns) <= ttl_ns;
}

static inline bool
oneios_anisette_cooldown_active(uint64_t cooldown_until_ns, uint64_t now_ns)
{
	return cooldown_until_ns != 0u && now_ns != 0u && now_ns < cooldown_until_ns;
}

/* ---- Config Line Helper ---- */

static inline bool
oneios_anisette_parse_conf_line(const char *line,
                                char *key_out,
                                size_t key_cap,
                                char *val_out,
                                size_t val_cap)
{
	if (!line || !key_out || key_cap == 0 || !val_out || val_cap == 0) {
		return false;
	}
	key_out[0] = '\0';
	val_out[0] = '\0';

	const char *p = line;
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (*p == '\0' || *p == '#' || *p == '\r' || *p == '\n') {
		return false;
	}
	const char *eq = strchr(p, '=');
	if (!eq) {
		return false;
	}
	const char *k_end = eq;
	while (k_end > p && (k_end[-1] == ' ' || k_end[-1] == '\t')) {
		k_end--;
	}
	size_t klen = (size_t)(k_end - p);
	if (klen == 0 || klen >= key_cap) {
		return false;
	}
	memcpy(key_out, p, klen);
	key_out[klen] = '\0';

	const char *v = eq + 1;
	while (*v == ' ' || *v == '\t') {
		v++;
	}
	size_t vlen = strlen(v);
	while (vlen > 0 && (v[vlen - 1] == '\n' || v[vlen - 1] == '\r' ||
	                    v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) {
		vlen--;
	}
	if (vlen >= val_cap) {
		return false;
	}
	if (vlen > 0) {
		memcpy(val_out, v, vlen);
	}
	val_out[vlen] = '\0';
	return true;
}

/* ---- Base64 Encode / Decode ---- */

static inline bool
oneios_base64_encode(const uint8_t *in,
                     size_t in_len,
                     char *out,
                     size_t out_cap,
                     size_t *out_len)
{
	static const char tbl[65] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (!out || out_cap == 0) {
		return false;
	}
	if (in_len > 0 && !in) {
		return false;
	}
	if (in_len > (SIZE_MAX - 2u) / 4u * 3u) {
		return false;
	}
	size_t needed = ((in_len + 2u) / 3u) * 4u;
	if (needed + 1u > out_cap) {
		return false;
	}

	size_t j = 0;
	for (size_t i = 0; i < in_len; i += 3u) {
		uint32_t b0 = in[i];
		uint32_t b1 = (i + 1u < in_len) ? in[i + 1u] : 0u;
		uint32_t b2 = (i + 2u < in_len) ? in[i + 2u] : 0u;
		uint32_t triple = (b0 << 16u) | (b1 << 8u) | b2;

		out[j++] = tbl[(triple >> 18u) & 0x3fu];
		out[j++] = tbl[(triple >> 12u) & 0x3fu];
		out[j++] = (i + 1u < in_len) ? tbl[(triple >> 6u) & 0x3fu] : '=';
		out[j++] = (i + 2u < in_len) ? tbl[triple & 0x3fu] : '=';
	}
	out[j] = '\0';
	if (out_len) {
		*out_len = j;
	}
	return true;
}

static inline int
oneios_b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z') {
		return (int)(c - 'A');
	}
	if (c >= 'a' && c <= 'z') {
		return (int)(c - 'a' + 26);
	}
	if (c >= '0' && c <= '9') {
		return (int)(c - '0' + 52);
	}
	if (c == '+') {
		return 62;
	}
	if (c == '/') {
		return 63;
	}
	return -1;
}

static inline bool
oneios_base64_decode(const char *in,
                     size_t in_len,
                     uint8_t *out,
                     size_t out_cap,
                     size_t *out_len)
{
	if (!in && in_len > 0) {
		return false;
	}
	if (in_len == 0) {
		if (out_len) {
			*out_len = 0;
		}
		return true;
	}
	if ((in_len % 4u) != 0u) {
		return false;
	}

	size_t pad = 0;
	if (in[in_len - 1u] == '=') {
		pad++;
		if (in[in_len - 2u] == '=') {
			pad++;
		}
	}
	size_t decoded_len = (in_len / 4u) * 3u - pad;
	if (decoded_len > 0 && (!out || decoded_len > out_cap)) {
		return false;
	}

	size_t j = 0;
	for (size_t i = 0; i < in_len; i += 4u) {
		bool is_last = (i + 4u == in_len);
		int v0 = oneios_b64_val((unsigned char)in[i]);
		int v1 = oneios_b64_val((unsigned char)in[i + 1u]);
		if (v0 < 0 || v1 < 0) {
			return false;
		}
		int v2 = 0;
		int v3 = 0;
		if (in[i + 2u] == '=') {
			if (!is_last || in[i + 3u] != '=') {
				return false;
			}
			if ((v1 & 0x0f) != 0) {
				return false;
			}
		} else {
			v2 = oneios_b64_val((unsigned char)in[i + 2u]);
			if (v2 < 0) {
				return false;
			}
			if (in[i + 3u] == '=') {
				if (!is_last) {
					return false;
				}
				if ((v2 & 0x03) != 0) {
					return false;
				}
			} else {
				v3 = oneios_b64_val((unsigned char)in[i + 3u]);
				if (v3 < 0) {
					return false;
				}
			}
		}

		uint32_t triple = ((uint32_t)v0 << 18u) | ((uint32_t)v1 << 12u) |
		                  ((uint32_t)v2 << 6u) | (uint32_t)v3;
		out[j++] = (uint8_t)((triple >> 16u) & 0xffu);
		if (in[i + 2u] != '=') {
			out[j++] = (uint8_t)((triple >> 8u) & 0xffu);
			if (in[i + 3u] != '=') {
				out[j++] = (uint8_t)(triple & 0xffu);
			}
		}
	}

	if (out_len) {
		*out_len = j;
	}
	return j == decoded_len;
}

/* ---- FIPS 180-4 SHA-256 + SHA-1 (for RFC 6455 Sec-WebSocket-Accept) ---- */

static inline uint32_t
oneios_rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32u - n));
}

static inline uint32_t
oneios_rotl32(uint32_t x, uint32_t n)
{
	return (x << n) | (x >> (32u - n));
}

static inline void
oneios_sha256_compress(uint32_t state[8], const uint8_t block[64])
{
	static const uint32_t K[64] = {
	    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64];
	for (size_t i = 0; i < 16u; i++) {
		w[i] = ((uint32_t)block[i * 4u] << 24u) |
		       ((uint32_t)block[i * 4u + 1u] << 16u) |
		       ((uint32_t)block[i * 4u + 2u] << 8u) |
		       (uint32_t)block[i * 4u + 3u];
	}
	for (size_t i = 16u; i < 64u; i++) {
		uint32_t s0 = oneios_rotr32(w[i - 15u], 7u) ^ oneios_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
		uint32_t s1 = oneios_rotr32(w[i - 2u], 17u) ^ oneios_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}

	uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
	uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

	for (size_t i = 0; i < 64u; i++) {
		uint32_t S1 = oneios_rotr32(e, 6u) ^ oneios_rotr32(e, 11u) ^ oneios_rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t temp1 = h + S1 + ch + K[i] + w[i];
		uint32_t S0 = oneios_rotr32(a, 2u) ^ oneios_rotr32(a, 13u) ^ oneios_rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = S0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
	state[5] += f;
	state[6] += g;
	state[7] += h;
}

static inline void
oneios_sha256(const uint8_t *data, size_t len, uint8_t digest[32])
{
	uint32_t state[8] = {
	    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
	    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
	};
	uint8_t block[64];
	size_t off = 0;
	while (off + 64u <= len) {
		oneios_sha256_compress(state, data + off);
		off += 64u;
	}
	size_t rem = len - off;
	memset(block, 0, sizeof(block));
	if (rem > 0 && data) {
		memcpy(block, data + off, rem);
	}
	block[rem++] = 0x80u;
	if (rem > 56u) {
		oneios_sha256_compress(state, block);
		memset(block, 0, sizeof(block));
	}
	uint64_t bitlen = (uint64_t)len * 8u;
	for (size_t i = 0; i < 8u; i++) {
		block[56u + i] = (uint8_t)((bitlen >> (56u - i * 8u)) & 0xffu);
	}
	oneios_sha256_compress(state, block);

	for (size_t i = 0; i < 8u; i++) {
		digest[i * 4u] = (uint8_t)((state[i] >> 24u) & 0xffu);
		digest[i * 4u + 1u] = (uint8_t)((state[i] >> 16u) & 0xffu);
		digest[i * 4u + 2u] = (uint8_t)((state[i] >> 8u) & 0xffu);
		digest[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
	}
}

static inline void
oneios_sha1_compress(uint32_t state[5], const uint8_t block[64])
{
	uint32_t w[80];
	for (size_t i = 0; i < 16u; i++) {
		w[i] = ((uint32_t)block[i * 4u] << 24u) |
		       ((uint32_t)block[i * 4u + 1u] << 16u) |
		       ((uint32_t)block[i * 4u + 2u] << 8u) |
		       (uint32_t)block[i * 4u + 3u];
	}
	for (size_t i = 16u; i < 80u; i++) {
		w[i] = oneios_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}

	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
	for (size_t i = 0; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5a827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdcu;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6u;
		}
		uint32_t temp = oneios_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = oneios_rotl32(b, 30u);
		b = a;
		a = temp;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

static inline void
oneios_sha1(const uint8_t *data, size_t len, uint8_t digest[20])
{
	uint32_t state[5] = {
	    0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u,
	};
	uint8_t block[64];
	size_t off = 0;
	while (off + 64u <= len) {
		oneios_sha1_compress(state, data + off);
		off += 64u;
	}
	size_t rem = len - off;
	memset(block, 0, sizeof(block));
	if (rem > 0 && data) {
		memcpy(block, data + off, rem);
	}
	block[rem++] = 0x80u;
	if (rem > 56u) {
		oneios_sha1_compress(state, block);
		memset(block, 0, sizeof(block));
	}
	uint64_t bitlen = (uint64_t)len * 8u;
	for (size_t i = 0; i < 8u; i++) {
		block[56u + i] = (uint8_t)((bitlen >> (56u - i * 8u)) & 0xffu);
	}
	oneios_sha1_compress(state, block);

	for (size_t i = 0; i < 5u; i++) {
		digest[i * 4u] = (uint8_t)((state[i] >> 24u) & 0xffu);
		digest[i * 4u + 1u] = (uint8_t)((state[i] >> 16u) & 0xffu);
		digest[i * 4u + 2u] = (uint8_t)((state[i] >> 8u) & 0xffu);
		digest[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
	}
}

/* ---- mdLu & UUID Derivation ---- */

static inline void
oneios_anisette_compute_md_lu(const uint8_t id[16], char out_hex[65])
{
	static const char hex[17] = "0123456789ABCDEF";
	uint8_t digest[32];
	oneios_sha256(id, 16u, digest);
	for (size_t i = 0; i < 32u; i++) {
		out_hex[i * 2u] = hex[(digest[i] >> 4u) & 0x0fu];
		out_hex[i * 2u + 1u] = hex[digest[i] & 0x0fu];
	}
	out_hex[64] = '\0';
}

static inline void
oneios_anisette_normalize_uuidv4(uint8_t id[16])
{
	if (!id) {
		return;
	}
	id[6] = (uint8_t)((id[6] & 0x0fu) | 0x40u);
	id[8] = (uint8_t)((id[8] & 0x3fu) | 0x80u);
}

static inline void
oneios_anisette_format_uuid(const uint8_t id[16], char out_uuid[37])
{
	if (!out_uuid) {
		return;
	}
	if (!id) {
		out_uuid[0] = '\0';
		return;
	}
	(void)snprintf(
	    out_uuid, 37u,
	    "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
	    id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7],
	    id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]);
}

/* ---- Bounded JSON Helpers ---- */

static inline bool
oneios_json_escape(const char *src, char *out, size_t out_cap, size_t *out_len)
{
	static const char hex[17] = "0123456789abcdef";
	if (!src || !out || out_cap == 0) {
		return false;
	}
	size_t j = 0;
	for (size_t i = 0; src[i] != '\0'; i++) {
		unsigned char c = (unsigned char)src[i];
		const char *rep = NULL;
		char ubuf[7];
		if (c == '"') {
			rep = "\\\"";
		} else if (c == '\\') {
			rep = "\\\\";
		} else if (c == '\b') {
			rep = "\\b";
		} else if (c == '\f') {
			rep = "\\f";
		} else if (c == '\n') {
			rep = "\\n";
		} else if (c == '\r') {
			rep = "\\r";
		} else if (c == '\t') {
			rep = "\\t";
		} else if (c < 0x20u) {
			ubuf[0] = '\\';
			ubuf[1] = 'u';
			ubuf[2] = '0';
			ubuf[3] = '0';
			ubuf[4] = hex[(c >> 4u) & 0x0fu];
			ubuf[5] = hex[c & 0x0fu];
			ubuf[6] = '\0';
			rep = ubuf;
		}
		if (rep) {
			size_t rlen = strlen(rep);
			if (j + rlen >= out_cap) {
				return false;
			}
			memcpy(out + j, rep, rlen);
			j += rlen;
		} else {
			if (j + 1u >= out_cap) {
				return false;
			}
			out[j++] = (char)c;
		}
	}
	out[j] = '\0';
	if (out_len) {
		*out_len = j;
	}
	return true;
}

static inline const char *
oneios_json_skip_ws(const char *p, const char *end)
{
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
		p++;
	}
	return p;
}

static inline bool
oneios_json_hex4(const char *p, uint32_t *val_out)
{
	uint32_t v = 0;
	for (size_t i = 0; i < 4u; i++) {
		char c = p[i];
		v <<= 4u;
		if (c >= '0' && c <= '9') {
			v |= (uint32_t)(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			v |= (uint32_t)(c - 'a' + 10);
		} else if (c >= 'A' && c <= 'F') {
			v |= (uint32_t)(c - 'A' + 10);
		} else {
			return false;
		}
	}
	*val_out = v;
	return true;
}

static inline bool
oneios_json_parse_string(const char *p,
                         const char *end,
                         char *out,
                         size_t out_cap,
                         const char **next_out)
{
	if (p >= end || *p != '"') {
		return false;
	}
	p++;
	size_t j = 0;
	while (p < end) {
		unsigned char c = (unsigned char)*p++;
		if (c == '"') {
			if (out && out_cap > 0) {
				if (j >= out_cap) {
					return false;
				}
				out[j] = '\0';
			}
			if (next_out) {
				*next_out = p;
			}
			return true;
		}
		if (c < 0x20u) {
			return false;
		}
		if (c == '\\') {
			if (p >= end) {
				return false;
			}
			char esc = *p++;
			char decoded[4];
			size_t dlen = 1u;
			switch (esc) {
			case '"':
			case '\\':
			case '/':
				decoded[0] = esc;
				break;
			case 'b': decoded[0] = '\b'; break;
			case 'f': decoded[0] = '\f'; break;
			case 'n': decoded[0] = '\n'; break;
			case 'r': decoded[0] = '\r'; break;
			case 't': decoded[0] = '\t'; break;
			case 'u': {
				if (end - p < 4) {
					return false;
				}
				uint32_t cp = 0;
				if (!oneios_json_hex4(p, &cp)) {
					return false;
				}
				p += 4;
				if (cp < 0x80u) {
					decoded[0] = (char)cp;
					dlen = 1u;
				} else if (cp < 0x800u) {
					decoded[0] = (char)(0xc0u | (cp >> 6u));
					decoded[1] = (char)(0x80u | (cp & 0x3fu));
					dlen = 2u;
				} else {
					decoded[0] = (char)(0xe0u | (cp >> 12u));
					decoded[1] = (char)(0x80u | ((cp >> 6u) & 0x3fu));
					decoded[2] = (char)(0x80u | (cp & 0x3fu));
					dlen = 3u;
				}
				break;
			}
			default:
				return false;
			}
			if (out && out_cap > 0) {
				if (j + dlen >= out_cap) {
					return false;
				}
				memcpy(out + j, decoded, dlen);
			}
			j += dlen;
		} else {
			if (out && out_cap > 0) {
				if (j + 1u >= out_cap) {
					return false;
				}
				out[j] = (char)c;
			}
			j++;
		}
	}
	return false;
}

static inline bool
oneios_json_skip_value(const char *p, const char *end, const char **next_out)
{
	p = oneios_json_skip_ws(p, end);
	if (p >= end) {
		return false;
	}
	if (*p == '"') {
		return oneios_json_parse_string(p, end, NULL, 0, next_out);
	}
	if (*p == '{' || *p == '[') {
		int depth = 0;
		while (p < end) {
			if (*p == '"') {
				if (!oneios_json_parse_string(p, end, NULL, 0, &p)) {
					return false;
				}
				continue;
			}
			if (*p == '{' || *p == '[') {
				depth++;
			} else if (*p == '}' || *p == ']') {
				depth--;
				if (depth == 0) {
					if (next_out) {
						*next_out = p + 1;
					}
					return true;
				}
			}
			p++;
		}
		return false;
	}
	const char *start = p;
	while (p < end && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		p++;
	}
	if (p == start) {
		return false;
	}
	if (next_out) {
		*next_out = p;
	}
	return true;
}

/* Locate a top-level key in a JSON object and return pointer to start of its value. */
static inline bool
oneios_json_find_key(const char *json,
                     size_t json_len,
                     const char *key,
                     const char **val_start_out,
                     const char **val_end_out)
{
	if (!json || !key || !val_start_out || !val_end_out) {
		return false;
	}
	const char *p = json;
	const char *end = json + json_len;
	p = oneios_json_skip_ws(p, end);
	if (p >= end || *p != '{') {
		return false;
	}
	p++;

	char cur_key[128];
	while (p < end) {
		p = oneios_json_skip_ws(p, end);
		if (p >= end) {
			return false;
		}
		if (*p == '}') {
			return false;
		}
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p != '"') {
			return false;
		}
		const char *after_key = NULL;
		bool key_fit = oneios_json_parse_string(p, end, cur_key, sizeof(cur_key), &after_key);
		if (!key_fit) {
			/* Key might simply exceed 127 bytes; skip it cleanly. */
			if (!oneios_json_parse_string(p, end, NULL, 0, &after_key)) {
				return false;
			}
			cur_key[0] = '\0';
		}
		p = oneios_json_skip_ws(after_key, end);
		if (p >= end || *p != ':') {
			return false;
		}
		p = oneios_json_skip_ws(p + 1, end);
		const char *val_end = NULL;
		if (!oneios_json_skip_value(p, end, &val_end)) {
			return false;
		}
		if (key_fit && strcmp(cur_key, key) == 0) {
			*val_start_out = p;
			*val_end_out = val_end;
			return true;
		}
		p = val_end;
	}
	return false;
}

static inline bool
oneios_json_get_string(const char *json,
                       size_t json_len,
                       const char *key,
                       char *out,
                       size_t out_cap)
{
	if (!out || out_cap == 0) {
		return false;
	}
	out[0] = '\0';
	const char *vs = NULL;
	const char *ve = NULL;
	if (!oneios_json_find_key(json, json_len, key, &vs, &ve)) {
		return false;
	}
	if (vs >= ve || *vs != '"') {
		return false;
	}
	return oneios_json_parse_string(vs, ve, out, out_cap, NULL);
}

static inline bool
oneios_json_get_int64(const char *json,
                      size_t json_len,
                      const char *key,
                      int64_t *out_val)
{
	if (!out_val) {
		return false;
	}
	const char *vs = NULL;
	const char *ve = NULL;
	if (!oneios_json_find_key(json, json_len, key, &vs, &ve)) {
		return false;
	}
	char buf[64];
	if (vs < ve && *vs == '"') {
		if (!oneios_json_parse_string(vs, ve, buf, sizeof(buf), NULL)) {
			return false;
		}
	} else {
		size_t vlen = (size_t)(ve - vs);
		if (vlen == 0 || vlen >= sizeof(buf)) {
			return false;
		}
		memcpy(buf, vs, vlen);
		buf[vlen] = '\0';
	}
	if (buf[0] == '\0') {
		return false;
	}
	char *endp = NULL;
	long long v = strtoll(buf, &endp, 10);
	if (!endp || *endp != '\0') {
		return false;
	}
	*out_val = (int64_t)v;
	return true;
}

/* ---- Anisette v3 / v1 JSON Builders & Parsers ---- */

struct oneios_anisette_headers {
	char md_m[ONEIOS_ANISETTE_B64_MAX];
	char md[ONEIOS_ANISETTE_B64_MAX];
	uint64_t rinfo;
	bool has_rinfo;
	char md_lu[128];
	bool has_md_lu;
	char device_id[128];
	bool has_device_id;
};

static inline bool
oneios_anisette_build_ws_identifier_json(const uint8_t id[16], char *out, size_t out_cap)
{
	char b64[32];
	if (!id || !oneios_base64_encode(id, 16u, b64, sizeof(b64), NULL)) {
		return false;
	}
	int n = snprintf(out, out_cap, "{\"identifier\":\"%s\"}", b64);
	return n > 0 && (size_t)n < out_cap;
}

static inline bool
oneios_anisette_build_ws_spim_json(const char *spim_b64, char *out, size_t out_cap)
{
	char esc[ONEIOS_ANISETTE_B64_MAX];
	if (!spim_b64 || spim_b64[0] == '\0' ||
	    !oneios_json_escape(spim_b64, esc, sizeof(esc), NULL)) {
		return false;
	}
	int n = snprintf(out, out_cap, "{\"spim\":\"%s\"}", esc);
	return n > 0 && (size_t)n < out_cap;
}

static inline bool
oneios_anisette_build_ws_end_json(const char *ptm_b64,
                                  const char *tk_b64,
                                  char *out,
                                  size_t out_cap)
{
	char esc_ptm[ONEIOS_ANISETTE_B64_MAX];
	char esc_tk[ONEIOS_ANISETTE_B64_MAX];
	if (!ptm_b64 || !tk_b64 || ptm_b64[0] == '\0' || tk_b64[0] == '\0' ||
	    !oneios_json_escape(ptm_b64, esc_ptm, sizeof(esc_ptm), NULL) ||
	    !oneios_json_escape(tk_b64, esc_tk, sizeof(esc_tk), NULL)) {
		return false;
	}
	int n = snprintf(out, out_cap, "{\"ptm\":\"%s\",\"tk\":\"%s\"}", esc_ptm, esc_tk);
	return n > 0 && (size_t)n < out_cap;
}

static inline bool
oneios_anisette_build_get_headers_json(const uint8_t id[16],
                                       const uint8_t *adi_pb,
                                       size_t adi_pb_len,
                                       char *out,
                                       size_t out_cap)
{
	char id_b64[32];
	char pb_b64[ONEIOS_ANISETTE_B64_MAX];
	if (!id || !adi_pb || adi_pb_len == 0 ||
	    !oneios_base64_encode(id, 16u, id_b64, sizeof(id_b64), NULL) ||
	    !oneios_base64_encode(adi_pb, adi_pb_len, pb_b64, sizeof(pb_b64), NULL)) {
		return false;
	}
	int n = snprintf(out, out_cap, "{\"identifier\":\"%s\",\"adi_pb\":\"%s\"}", id_b64, pb_b64);
	return n > 0 && (size_t)n < out_cap;
}

static inline bool
oneios_anisette_parse_ws_result(const char *json, size_t json_len, char *result_out, size_t cap)
{
	return oneios_json_get_string(json, json_len, "result", result_out, cap);
}

static inline bool
oneios_anisette_parse_ws_cpim(const char *json, size_t json_len, char *cpim_out, size_t cap)
{
	if (!oneios_json_get_string(json, json_len, "cpim", cpim_out, cap)) {
		return false;
	}
	return cpim_out[0] != '\0';
}

static inline bool
oneios_anisette_parse_ws_adi_pb(const char *json, size_t json_len, char *pb_out, size_t cap)
{
	if (!oneios_json_get_string(json, json_len, "adi_pb", pb_out, cap)) {
		return false;
	}
	return pb_out[0] != '\0';
}

static inline bool
oneios_str_contains_ci(const char *haystack, const char *needle)
{
	if (!haystack || !needle || needle[0] == '\0') {
		return false;
	}
	size_t nlen = strlen(needle);
	size_t hlen = strlen(haystack);
	if (nlen > hlen) {
		return false;
	}
	for (size_t i = 0; i <= hlen - nlen; i++) {
		if (oneios_ascii_strncaseeq(haystack + i, needle, nlen)) {
			return true;
		}
	}
	return false;
}

static inline bool
oneios_anisette_needs_reprovision(const char *json, size_t json_len)
{
	if (!json || json_len == 0) {
		return false;
	}
	int64_t code = 0;
	if (oneios_json_get_int64(json, json_len, "code", &code) &&
	    (code == -45061 || code == -45052)) {
		return true;
	}
	if (oneios_json_get_int64(json, json_len, "error", &code) &&
	    (code == -45061 || code == -45052)) {
		return true;
	}
	static const char *const keys[4] = {"result", "error", "message", "code"};
	char buf[256];
	for (size_t i = 0; i < 4u; i++) {
		if (oneios_json_get_string(json, json_len, keys[i], buf, sizeof(buf))) {
			if (oneios_str_contains_ci(buf, "-45061") ||
			    oneios_str_contains_ci(buf, "-45052") ||
			    oneios_str_contains_ci(buf, "ProvisioningRequired") ||
			    oneios_str_contains_ci(buf, "InvalidIdentifier") ||
			    oneios_str_contains_ci(buf, "NotProvisioned")) {
				return true;
			}
		}
	}
	return false;
}

static inline bool
oneios_anisette_parse_headers_json(const char *json,
                                   size_t json_len,
                                   struct oneios_anisette_headers *out)
{
	if (!json || json_len == 0 || !out) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	if (!oneios_json_get_string(json, json_len, "X-Apple-I-MD-M", out->md_m, sizeof(out->md_m)) ||
	    out->md_m[0] == '\0') {
		return false;
	}
	if (!oneios_json_get_string(json, json_len, "X-Apple-I-MD", out->md, sizeof(out->md)) ||
	    out->md[0] == '\0') {
		return false;
	}

	/* Verify MD-M and MD are valid base64. */
	uint8_t scratch[ONEIOS_ANISETTE_B64_MAX];
	size_t dec_len = 0;
	if (!oneios_base64_decode(out->md_m, strlen(out->md_m), scratch, sizeof(scratch), &dec_len) ||
	    dec_len == 0) {
		return false;
	}
	if (!oneios_base64_decode(out->md, strlen(out->md), scratch, sizeof(scratch), &dec_len) ||
	    dec_len == 0) {
		return false;
	}

	int64_t rinfo_i64 = 0;
	if (oneios_json_get_int64(json, json_len, "X-Apple-I-MD-RINFO", &rinfo_i64) && rinfo_i64 >= 0) {
		out->rinfo = (uint64_t)rinfo_i64;
		out->has_rinfo = true;
	} else {
		out->rinfo = 17106176ULL;
		out->has_rinfo = false;
	}

	if (oneios_json_get_string(json, json_len, "X-Apple-I-MD-LU", out->md_lu, sizeof(out->md_lu)) &&
	    out->md_lu[0] != '\0') {
		out->has_md_lu = true;
	}
	if (oneios_json_get_string(json, json_len, "X-Mme-Device-Id", out->device_id, sizeof(out->device_id)) &&
	    out->device_id[0] != '\0') {
		out->has_device_id = true;
	}
	return true;
}

static inline bool
oneios_anisette_is_header_value_safe(const char *s)
{
	if (!s || s[0] == '\0') {
		return false;
	}
	for (size_t i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c < 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	return true;
}

static inline bool
oneios_anisette_parse_client_info_json(const char *json,
                                       size_t json_len,
                                       char *ci_out,
                                       size_t ci_cap,
                                       char *ua_out,
                                       size_t ua_cap)
{
	if (ci_out && ci_cap > 0u) {
		ci_out[0] = '\0';
	}
	if (ua_out && ua_cap > 0u) {
		ua_out[0] = '\0';
	}
	if (!json || json_len == 0 || !ci_out || ci_cap == 0u || !ua_out || ua_cap == 0u) {
		return false;
	}
	if (!oneios_json_get_string(json, json_len, "client_info", ci_out, ci_cap) ||
	    !oneios_anisette_is_header_value_safe(ci_out)) {
		ci_out[0] = '\0';
		ua_out[0] = '\0';
		return false;
	}
	if (!oneios_json_get_string(json, json_len, "user_agent", ua_out, ua_cap) ||
	    !oneios_anisette_is_header_value_safe(ua_out)) {
		ci_out[0] = '\0';
		ua_out[0] = '\0';
		return false;
	}
	return true;
}

/* ---- RFC 6455 Client WebSocket Frame Encoder & Decoder ---- */

enum oneios_ws_opcode {
	ONEIOS_WS_OP_CONT = 0x0u,
	ONEIOS_WS_OP_TEXT = 0x1u,
	ONEIOS_WS_OP_BIN = 0x2u,
	ONEIOS_WS_OP_CLOSE = 0x8u,
	ONEIOS_WS_OP_PING = 0x9u,
	ONEIOS_WS_OP_PONG = 0xAu,
};

enum oneios_ws_status {
	ONEIOS_WS_OK = 0,
	ONEIOS_WS_NEED_MORE = 1,
	ONEIOS_WS_ERR = -1,
};

struct oneios_ws_frame {
	bool fin;
	uint8_t opcode;
	bool masked;
	size_t payload_len;
};

static inline bool
oneios_ws_compute_accept_key(const char *sec_ws_key, char out_b64[29])
{
	static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
	if (!sec_ws_key || !out_b64) {
		return false;
	}
	size_t klen = strlen(sec_ws_key);
	if (klen == 0 || klen > 128u) {
		return false;
	}
	uint8_t concat[128u + sizeof(guid)];
	memcpy(concat, sec_ws_key, klen);
	memcpy(concat + klen, guid, sizeof(guid) - 1u);
	uint8_t digest[20];
	oneios_sha1(concat, klen + (sizeof(guid) - 1u), digest);
	return oneios_base64_encode(digest, sizeof(digest), out_b64, 29u, NULL);
}

static inline bool
oneios_ws_encode_frame(uint8_t opcode,
                       const uint8_t *payload,
                       size_t payload_len,
                       const uint8_t mask_key[4],
                       uint8_t *out,
                       size_t out_cap,
                       size_t *out_len)
{
	if (!mask_key || !out || (payload_len > 0 && !payload)) {
		return false;
	}
	size_t hdr_len = 2u + 4u;
	if (payload_len >= 126u && payload_len <= 65535u) {
		hdr_len += 2u;
	} else if (payload_len > 65535u) {
		hdr_len += 8u;
	}
	if (payload_len > SIZE_MAX - hdr_len || hdr_len + payload_len > out_cap) {
		return false;
	}

	size_t pos = 0;
	out[pos++] = (uint8_t)(0x80u | (opcode & 0x0fu));
	if (payload_len < 126u) {
		out[pos++] = (uint8_t)(0x80u | (uint8_t)payload_len);
	} else if (payload_len <= 65535u) {
		out[pos++] = (uint8_t)(0x80u | 126u);
		out[pos++] = (uint8_t)((payload_len >> 8u) & 0xffu);
		out[pos++] = (uint8_t)(payload_len & 0xffu);
	} else {
		out[pos++] = (uint8_t)(0x80u | 127u);
		uint64_t plen64 = (uint64_t)payload_len;
		for (size_t i = 0; i < 8u; i++) {
			out[pos++] = (uint8_t)((plen64 >> (56u - i * 8u)) & 0xffu);
		}
	}
	memcpy(out + pos, mask_key, 4u);
	pos += 4u;

	for (size_t i = 0; i < payload_len; i++) {
		out[pos + i] = (uint8_t)(payload[i] ^ mask_key[i & 3u]);
	}
	if (out_len) {
		*out_len = pos + payload_len;
	}
	return true;
}

static inline enum oneios_ws_status
oneios_ws_decode_frame(const uint8_t *buf,
                       size_t buf_len,
                       struct oneios_ws_frame *frame_out,
                       uint8_t *payload_out,
                       size_t payload_cap,
                       size_t *consumed_out)
{
	if (!buf || !frame_out || !consumed_out) {
		return ONEIOS_WS_ERR;
	}
	memset(frame_out, 0, sizeof(*frame_out));
	*consumed_out = 0;

	if (buf_len < 2u) {
		return ONEIOS_WS_NEED_MORE;
	}
	uint8_t b0 = buf[0];
	uint8_t b1 = buf[1];
	frame_out->fin = (b0 & 0x80u) != 0;
	if ((b0 & 0x70u) != 0) {
		return ONEIOS_WS_ERR; /* RSV bits unsupported */
	}
	frame_out->opcode = (uint8_t)(b0 & 0x0fu);
	frame_out->masked = (b1 & 0x80u) != 0;

	uint64_t plen = (uint64_t)(b1 & 0x7fu);
	size_t off = 2u;
	if (plen == 126u) {
		if (buf_len < off + 2u) {
			return ONEIOS_WS_NEED_MORE;
		}
		plen = ((uint64_t)buf[off] << 8u) | (uint64_t)buf[off + 1u];
		off += 2u;
	} else if (plen == 127u) {
		if (buf_len < off + 8u) {
			return ONEIOS_WS_NEED_MORE;
		}
		if ((buf[off] & 0x80u) != 0) {
			return ONEIOS_WS_ERR; /* MSB must be 0 per RFC 6455 */
		}
		plen = 0;
		for (size_t i = 0; i < 8u; i++) {
			plen = (plen << 8u) | (uint64_t)buf[off + i];
		}
		off += 8u;
	}

	uint8_t mask_key[4] = {0, 0, 0, 0};
	if (frame_out->masked) {
		if (buf_len < off + 4u) {
			return ONEIOS_WS_NEED_MORE;
		}
		memcpy(mask_key, buf + off, 4u);
		off += 4u;
	}

	if (plen > (uint64_t)payload_cap || plen > (uint64_t)(SIZE_MAX - off)) {
		return ONEIOS_WS_ERR;
	}
	size_t total = off + (size_t)plen;
	if (buf_len < total) {
		return ONEIOS_WS_NEED_MORE;
	}

	frame_out->payload_len = (size_t)plen;
	if (plen > 0) {
		if (!payload_out) {
			return ONEIOS_WS_ERR;
		}
		if (frame_out->masked) {
			for (size_t i = 0; i < (size_t)plen; i++) {
				payload_out[i] = (uint8_t)(buf[off + i] ^ mask_key[i & 3u]);
			}
		} else {
			memcpy(payload_out, buf + off, (size_t)plen);
		}
	}
	*consumed_out = total;
	return ONEIOS_WS_OK;
}

/* ---- HTTP/1.1 Response Head & Chunked Body Helpers ---- */

enum oneios_http_status {
	ONEIOS_HTTP_OK = 0,
	ONEIOS_HTTP_NEED_MORE = 1,
	ONEIOS_HTTP_ERR = -1,
};

struct oneios_http_head {
	int status_code;
	bool has_content_length;
	size_t content_length;
	bool is_chunked;
	bool connection_close;
	char ws_accept[64];
};

static inline bool
oneios_http_find_header_end(const uint8_t *buf, size_t len, size_t *hdr_end_out)
{
	if (!buf || !hdr_end_out || len < 4u) {
		return false;
	}
	for (size_t i = 0; i + 3u < len; i++) {
		if (buf[i] == '\r' && buf[i + 1u] == '\n' &&
		    buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
			*hdr_end_out = i + 4u;
			return true;
		}
	}
	return false;
}

static inline bool
oneios_http_parse_response_head(const char *hdr,
                                size_t hdr_len,
                                struct oneios_http_head *out)
{
	if (!hdr || hdr_len < 12u || !out) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	/* Status line: HTTP/1.x <NNN> ... */
	const char *end = hdr + hdr_len;
	const char *eol = NULL;
	for (const char *p = hdr; p + 1 < end; p++) {
		if (p[0] == '\r' && p[1] == '\n') {
			eol = p;
			break;
		}
	}
	if (!eol) {
		return false;
	}
	if (!oneios_ascii_strncaseeq(hdr, "HTTP/1.", 7)) {
		return false;
	}
	const char *sp = (const char *)memchr(hdr, ' ', (size_t)(eol - hdr));
	if (!sp) {
		return false;
	}
	while (sp < eol && *sp == ' ') {
		sp++;
	}
	if (eol - sp < 3 || sp[0] < '1' || sp[0] > '5' ||
	    sp[1] < '0' || sp[1] > '9' || sp[2] < '0' || sp[2] > '9') {
		return false;
	}
	out->status_code = (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');

	const char *line = eol + 2;
	while (line < end) {
		const char *next_eol = NULL;
		for (const char *p = line; p + 1 < end; p++) {
			if (p[0] == '\r' && p[1] == '\n') {
				next_eol = p;
				break;
			}
		}
		if (!next_eol) {
			break;
		}
		if (next_eol == line) {
			break; /* Empty line terminating headers */
		}
		const char *colon = (const char *)memchr(line, ':', (size_t)(next_eol - line));
		if (colon) {
			size_t klen = (size_t)(colon - line);
			const char *v = colon + 1;
			while (v < next_eol && (*v == ' ' || *v == '\t')) {
				v++;
			}
			const char *ve = next_eol;
			while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) {
				ve--;
			}
			size_t vlen = (size_t)(ve - v);
			char val_buf[256];
			if (vlen >= sizeof(val_buf)) {
				vlen = sizeof(val_buf) - 1u;
			}
			if (vlen > 0) {
				memcpy(val_buf, v, vlen);
			}
			val_buf[vlen] = '\0';

			if (klen == 14 && oneios_ascii_strncaseeq(line, "Content-Length", 14)) {
				if (val_buf[0] >= '0' && val_buf[0] <= '9') {
					char *ep = NULL;
					unsigned long long cl = strtoull(val_buf, &ep, 10);
					if (ep && *ep == '\0' && cl <= (unsigned long long)SIZE_MAX) {
						out->has_content_length = true;
						out->content_length = (size_t)cl;
					}
				}
			} else if (klen == 17 && oneios_ascii_strncaseeq(line, "Transfer-Encoding", 17)) {
				if (oneios_str_contains_ci(val_buf, "chunked")) {
					out->is_chunked = true;
				}
			} else if (klen == 10 && oneios_ascii_strncaseeq(line, "Connection", 10)) {
				if (oneios_str_contains_ci(val_buf, "close")) {
					out->connection_close = true;
				}
			} else if (klen == 20 && oneios_ascii_strncaseeq(line, "Sec-WebSocket-Accept", 20)) {
				if (vlen < sizeof(out->ws_accept)) {
					memcpy(out->ws_accept, val_buf, vlen + 1u);
				}
			}
		}
		line = next_eol + 2;
	}
	return true;
}

static inline enum oneios_http_status
oneios_http_decode_chunked(const uint8_t *in,
                           size_t in_len,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len)
{
	if (!in || !out || !out_len) {
		return ONEIOS_HTTP_ERR;
	}
	*out_len = 0;

	size_t pos = 0;
	size_t wpos = 0;
	for (;;) {
		/* Find CRLF ending chunk-size line. */
		size_t crlf = pos;
		bool found_crlf = false;
		while (crlf + 1u < in_len) {
			if (in[crlf] == '\r' && in[crlf + 1u] == '\n') {
				found_crlf = true;
				break;
			}
			crlf++;
		}
		if (!found_crlf) {
			return ONEIOS_HTTP_NEED_MORE;
		}

		/* Parse hex chunk size (ignore optional ;chunk-ext). */
		size_t sz_end = crlf;
		for (size_t k = pos; k < crlf; k++) {
			if (in[k] == ';') {
				sz_end = k;
				break;
			}
		}
		if (sz_end == pos) {
			return ONEIOS_HTTP_ERR;
		}
		size_t chunk_sz = 0;
		for (size_t k = pos; k < sz_end; k++) {
			char c = (char)in[k];
			size_t digit;
			if (c >= '0' && c <= '9') {
				digit = (size_t)(c - '0');
			} else if (c >= 'a' && c <= 'f') {
				digit = (size_t)(c - 'a' + 10);
			} else if (c >= 'A' && c <= 'F') {
				digit = (size_t)(c - 'A' + 10);
			} else {
				return ONEIOS_HTTP_ERR;
			}
			if (chunk_sz > (SIZE_MAX - digit) / 16u) {
				return ONEIOS_HTTP_ERR;
			}
			chunk_sz = chunk_sz * 16u + digit;
		}
		pos = crlf + 2u;

		if (chunk_sz == 0u) {
			/* Expect trailing CRLF (possibly after trailer headers). */
			if (pos + 1u < in_len && in[pos] == '\r' && in[pos + 1u] == '\n') {
				*out_len = wpos;
				return ONEIOS_HTTP_OK;
			}
			/* Scan for empty line \r\n\r\n terminating optional trailers. */
			for (size_t t = pos; t + 3u < in_len; t++) {
				if (in[t] == '\r' && in[t + 1u] == '\n' &&
				    in[t + 2u] == '\r' && in[t + 3u] == '\n') {
					*out_len = wpos;
					return ONEIOS_HTTP_OK;
				}
			}
			return ONEIOS_HTTP_NEED_MORE;
		}

		if (chunk_sz > out_cap - wpos) {
			return ONEIOS_HTTP_ERR;
		}
		if (chunk_sz > in_len - pos || (in_len - pos - chunk_sz) < 2u) {
			return ONEIOS_HTTP_NEED_MORE;
		}
		memcpy(out + wpos, in + pos, chunk_sz);
		wpos += chunk_sz;
		pos += chunk_sz;
		if (in[pos] != '\r' || in[pos + 1u] != '\n') {
			return ONEIOS_HTTP_ERR;
		}
		pos += 2u;
	}
}

/* ---- GSA Client Headers, UTC Timestamp & URL Helpers ---- */

static inline const char *
oneios_anisette_effective_client_info(const char *ci)
{
	return (ci && ci[0] != '\0') ? ci : ONEIOS_ANISETTE_AUTO_CLIENT_INFO;
}

static inline const char *
oneios_anisette_effective_user_agent(const char *ua)
{
	return (ua && ua[0] != '\0') ? ua : ONEIOS_ANISETTE_AUTO_USER_AGENT;
}

static inline bool
oneios_anisette_is_https_url(const char *url)
{
	if (!url) {
		return false;
	}
	return strncmp(url, "https://", 8u) == 0 && url[8] != '\0';
}

static inline bool
oneios_anisette_format_utc_iso8601(int64_t epoch_sec, char *out, size_t cap)
{
	if (out && cap > 0u) {
		out[0] = '\0';
	}
	if (!out || cap < 21u || epoch_sec < 0 || epoch_sec > 253402300799LL) {
		return false;
	}

	int64_t days = epoch_sec / 86400;
	int64_t rem = epoch_sec % 86400;
	int hour = (int)(rem / 3600);
	int min = (int)((rem % 3600) / 60);
	int sec = (int)(rem % 60);

	/* Howard Hinnant's civil-from-days algorithm (UTC, proleptic Gregorian). */
	int64_t z = days + 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097;
	uint64_t doe = (uint64_t)(z - era * 146097);
	uint64_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
	int64_t y = (int64_t)yoe + era * 400;
	uint64_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
	uint64_t mp = (5u * doy + 2u) / 153u;
	uint64_t d = doy - (153u * mp + 2u) / 5u + 1u;
	uint64_t m = mp < 10u ? mp + 3u : mp - 9u;
	if (m <= 2u) {
		y += 1;
	}

	int n = snprintf(out, cap, "%04d-%02u-%02uT%02d:%02d:%02dZ",
	                 (int)y, (unsigned)m, (unsigned)d, hour, min, sec);
	return n == 20;
}

#ifdef __cplusplus
}
#endif

#endif /* ONEIOS_ANISETTE_PROTO_H */
