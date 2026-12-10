#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ONEIOS_ANISETTE_DEFAULT_CLIENT_INFO \
	"<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define ONEIOS_ANISETTE_DEFAULT_USER_AGENT \
	"AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"

static inline unsigned char
oneios_anisette_ascii_tolower(unsigned char c)
{
	if (c >= 'A' && c <= 'Z') {
		return (unsigned char)(c + ('a' - 'A'));
	}
	return c;
}

static inline bool
oneios_anisette_ascii_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (oneios_anisette_ascii_tolower((unsigned char)*a) !=
		    oneios_anisette_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline bool
oneios_anisette_host_has_subdomain_ci(const char *host, size_t host_len,
                                      const char *dot_suffix, size_t suffix_len)
{
	if (host_len <= suffix_len) {
		return false;
	}
	size_t prefix_len = host_len - suffix_len;
	/* Require a non-empty valid label before the leading dot (reject ".icloud.com" and "..icloud.com"). */
	if (prefix_len == 0 || host[0] == '.' || host[prefix_len - 1] == '.') {
		return false;
	}
	return oneios_anisette_ascii_eq_ci(host + prefix_len, dot_suffix);
}

/*
 * Returns true ONLY for Apple Auth/GSA/iCloud/iTunes auth hosts:
 *   gsa.apple.com, idmsa.apple.com, setup.icloud.com,
 *   *.itunes.apple.com, *.icloud.com, gsas.apple.com,
 *   appleid.apple.com, auth.apple.com, gsa-ws.apple.com
 */
static inline bool
oneios_anisette_host_is_apple_auth(const char *host)
{
	if (host == NULL || host[0] == '\0') {
		return false;
	}
	size_t len = strlen(host);
	if (oneios_anisette_ascii_eq_ci(host, "gsa.apple.com") ||
	    oneios_anisette_ascii_eq_ci(host, "idmsa.apple.com") ||
	    oneios_anisette_ascii_eq_ci(host, "setup.icloud.com") ||
	    oneios_anisette_ascii_eq_ci(host, "gsas.apple.com") ||
	    oneios_anisette_ascii_eq_ci(host, "appleid.apple.com") ||
	    oneios_anisette_ascii_eq_ci(host, "auth.apple.com") ||
	    oneios_anisette_ascii_eq_ci(host, "gsa-ws.apple.com")) {
		return true;
	}
	if (oneios_anisette_host_has_subdomain_ci(host, len, ".itunes.apple.com", 17)) {
		return true;
	}
	if (oneios_anisette_host_has_subdomain_ci(host, len, ".icloud.com", 11)) {
		return true;
	}
	return false;
}

static inline bool
oneios_anisette_copy_ascii(const char *src, char *out, size_t cap)
{
	if (out != NULL && cap > 0) {
		out[0] = '\0';
	}
	if (src == NULL || src[0] == '\0') {
		return true;
	}
	if (out == NULL || cap < 2) {
		return false;
	}
	size_t len = 0;
	while (src[len] != '\0') {
		unsigned char c = (unsigned char)src[len];
		if (c < 0x20 || c > 0x7e) {
			return false;
		}
		if (len + 1 >= cap) {
			return false;
		}
		len++;
	}
	memcpy(out, src, len);
	out[len] = '\0';
	return true;
}

/*
 * Resolves configured client-info and user-agent:
 *   - "auto" -> MacBookPro18,3 macOS AuthKit client-info (and default User-Agent when cfg_user_agent is NULL/empty)
 *   - NULL / "" -> leaves ci_out empty "" (preserves native <iPhone18,2>)
 *   - explicit ASCII -> copies safely
 */
static inline bool
oneios_anisette_resolve_client_info(const char *cfg_client_info,
                                    const char *cfg_user_agent,
                                    char *ci_out, size_t ci_cap,
                                    char *ua_out, size_t ua_cap)
{
	if (ci_out != NULL && ci_cap > 0) {
		ci_out[0] = '\0';
	}
	if (ua_out != NULL && ua_cap > 0) {
		ua_out[0] = '\0';
	}

	bool ok = true;
	if (cfg_client_info != NULL && cfg_client_info[0] != '\0') {
		if (strcmp(cfg_client_info, "auto") == 0) {
			if (!oneios_anisette_copy_ascii(ONEIOS_ANISETTE_DEFAULT_CLIENT_INFO, ci_out, ci_cap)) {
				ok = false;
			}
			const char *ua_src = (cfg_user_agent != NULL && cfg_user_agent[0] != '\0')
			    ? cfg_user_agent
			    : ONEIOS_ANISETTE_DEFAULT_USER_AGENT;
			if (!oneios_anisette_copy_ascii(ua_src, ua_out, ua_cap)) {
				ok = false;
			}
			return ok;
		}
		if (!oneios_anisette_copy_ascii(cfg_client_info, ci_out, ci_cap)) {
			ok = false;
		}
	}

	if (cfg_user_agent != NULL && cfg_user_agent[0] != '\0') {
		if (!oneios_anisette_copy_ascii(cfg_user_agent, ua_out, ua_cap)) {
			ok = false;
		}
	}
	return ok;
}

#ifdef __cplusplus
}
#endif
