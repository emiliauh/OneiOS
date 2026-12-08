/*
 * SPDX-License-Identifier: MIT
 *
 * Pure C11 helpers for OneiOS guest GNSS injection (userland/gnss/OneiOSGnss.m).
 * Shared with host unit tests (userland/gnss/tests/test_gnss_userland.c).
 *
 * Privacy invariant: never formats or logs raw coordinates.
 */
#ifndef ONEIOS_GNSS_BRIDGE_H
#define ONEIOS_GNSS_BRIDGE_H

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../drivers/gnss/oneios_gnss_proto.h"

#define ONEIOS_GNSS_DEVICE_PATH   "/dev/oneios-gnss"
#define ONEIOS_GNSS_DYLIB_NAME    "liboneios-gnss.dylib"
#define ONEIOS_GNSS_STALE_MS      5000ULL
#define ONEIOS_GNSS_INTERVAL_MS   1000u

enum {
	GNSS_PROC_IGNORE    = 0,
	GNSS_PROC_LOCATIOND = 1,
};

struct gnss_cl_params {
	bool     valid;
	double   lat_deg;
	double   lon_deg;
	double   alt_m;
	double   h_acc_m;
	double   v_acc_m;
	double   speed_mps;
	double   course_deg;
	double   speed_acc_mps;
	double   course_acc_deg;
	double   timestamp_sec;
	uint32_t seq;
	uint16_t sv_used;
	uint16_t sv_total;
};

static inline const char *
gnss_basename(const char *path)
{
	if (!path) {
		return NULL;
	}
	const char *slash = strrchr(path, '/');
	return slash ? (slash + 1) : path;
}

static inline int
gnss_classify_process(const char *proc_or_path)
{
	const char *leaf = gnss_basename(proc_or_path);
	if (!leaf || *leaf == '\0') {
		return GNSS_PROC_IGNORE;
	}
	if (strcmp(leaf, "locationd") == 0) {
		return GNSS_PROC_LOCATIOND;
	}
	return GNSS_PROC_IGNORE;
}

static inline bool
gnss_bootarg_has_token(const char *bootargs, const char *token)
{
	if (!bootargs || !token || *token == '\0') {
		return false;
	}
	size_t tlen = strlen(token);
	const char *p = bootargs;
	while ((p = strstr(p, token)) != NULL) {
		bool left_ok = (p == bootargs || p[-1] == ' ' || p[-1] == '\t');
		char next = p[tlen];
		bool right_ok = (next == '\0' || next == ' ' || next == '\t');
		if (left_ok && right_ok) {
			return true;
		}
		p += tlen;
	}
	return false;
}

static inline bool
gnss_should_activate(const char *bootargs, bool dt_gnss, const char *env_gnss, const char *dyld_insert)
{
	if (gnss_bootarg_has_token(bootargs, "oneios-gnss=0")) {
		return false;
	}
	if (env_gnss && strcmp(env_gnss, "0") == 0) {
		return false;
	}
	if (gnss_bootarg_has_token(bootargs, "oneios-gnss=1")) {
		return true;
	}
	if (dt_gnss) {
		return true;
	}
	if (env_gnss && strcmp(env_gnss, "1") == 0) {
		return true;
	}
	if (dyld_insert && strstr(dyld_insert, ONEIOS_GNSS_DYLIB_NAME) != NULL) {
		return true;
	}
	return false;
}

static inline bool
gnss_fix_to_params(const struct ob_gnss_fix *fix, double fallback_epoch_sec, struct gnss_cl_params *out)
{
	if (!out) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (!fix || fix->version != OB_GNSS_PROTO_VERSION) {
		return false;
	}
	if ((fix->flags & OB_GNSS_FIX_HAS_LAT_LONG) == 0) {
		return false;
	}
	if (!isfinite(fix->lat_deg) || !isfinite(fix->lon_deg) ||
	    fix->lat_deg < -90.0 || fix->lat_deg > 90.0 ||
	    fix->lon_deg < -180.0 || fix->lon_deg > 180.0) {
		return false;
	}

	out->lat_deg = fix->lat_deg;
	out->lon_deg = fix->lon_deg;
	out->alt_m = ((fix->flags & OB_GNSS_FIX_HAS_ALTITUDE) != 0 && isfinite(fix->alt_m))
	    ? fix->alt_m : 0.0;

	if ((fix->flags & OB_GNSS_FIX_HAS_HORIZONTAL_ACC) != 0 &&
	    isfinite(fix->h_acc_m) && fix->h_acc_m > 0.0f) {
		out->h_acc_m = (double)fix->h_acc_m;
	} else {
		out->h_acc_m = 5.0;
	}

	if ((fix->flags & OB_GNSS_FIX_HAS_VERTICAL_ACC) != 0 &&
	    isfinite(fix->v_acc_m) && fix->v_acc_m > 0.0f) {
		out->v_acc_m = (double)fix->v_acc_m;
	} else {
		out->v_acc_m = -1.0;
	}

	if ((fix->flags & OB_GNSS_FIX_HAS_SPEED) != 0 &&
	    isfinite(fix->speed_mps) && fix->speed_mps >= 0.0f) {
		out->speed_mps = (double)fix->speed_mps;
	} else {
		out->speed_mps = -1.0;
	}

	if ((fix->flags & OB_GNSS_FIX_HAS_SPEED_ACC) != 0 &&
	    isfinite(fix->speed_acc_mps) && fix->speed_acc_mps >= 0.0f &&
	    out->speed_mps >= 0.0) {
		out->speed_acc_mps = (double)fix->speed_acc_mps;
	} else {
		out->speed_acc_mps = -1.0;
	}

	if ((fix->flags & OB_GNSS_FIX_HAS_BEARING) != 0 &&
	    isfinite(fix->bearing_deg) && fix->bearing_deg >= 0.0f && fix->bearing_deg <= 360.0f) {
		out->course_deg = (double)fix->bearing_deg;
	} else {
		out->course_deg = -1.0;
	}

	if ((fix->flags & OB_GNSS_FIX_HAS_BEARING_ACC) != 0 &&
	    isfinite(fix->bearing_acc_deg) && fix->bearing_acc_deg >= 0.0f &&
	    out->course_deg >= 0.0) {
		out->course_acc_deg = (double)fix->bearing_acc_deg;
	} else {
		out->course_acc_deg = -1.0;
	}

	if (fix->timestamp_ms > 0) {
		out->timestamp_sec = (double)fix->timestamp_ms / 1000.0;
	} else {
		out->timestamp_sec = fallback_epoch_sec;
	}
	out->seq = fix->seq;
	out->sv_used = fix->sv_used;
	out->sv_total = fix->sv_total;
	out->valid = true;
	return true;
}

static inline bool
gnss_is_stale(bool active, uint64_t last_fix_ms, uint64_t now_ms, uint64_t max_stale_ms)
{
	if (!active || last_fix_ms == 0ULL || now_ms <= last_fix_ms) {
		return false;
	}
	return (now_ms - last_fix_ms) > max_stale_ms;
}

#endif /* ONEIOS_GNSS_BRIDGE_H */
