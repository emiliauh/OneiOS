/*
 * SPDX-License-Identifier: MIT
 *
 * Host C11 unit tests for userland/gnss/gnss_bridge.h.
 */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../gnss_bridge.h"

static void
test_gates(void)
{
	assert(gnss_classify_process("locationd") == GNSS_PROC_LOCATIOND);
	assert(gnss_classify_process("/usr/libexec/locationd") == GNSS_PROC_LOCATIOND);
	assert(gnss_classify_process("gpsd") == GNSS_PROC_IGNORE);
	assert(gnss_classify_process("SpringBoard") == GNSS_PROC_IGNORE);
	assert(gnss_classify_process(NULL) == GNSS_PROC_IGNORE);

	assert(!gnss_should_activate("serial=3", false, NULL, NULL));
	assert(!gnss_should_activate("serial=3", false, "0", "/System/Library/Extensions/liboneios-gnss.dylib"));
	assert(!gnss_should_activate("oneios-gnss=0 oneios-gnss=1", true, "1", "/System/Library/Extensions/liboneios-gnss.dylib"));
	assert(!gnss_should_activate("oneios-gnss=10", false, NULL, NULL));

	assert(gnss_should_activate("serial=3 oneios-gnss=1", false, NULL, NULL));
	assert(gnss_should_activate("serial=3", true, NULL, NULL));
	assert(gnss_should_activate("serial=3", false, "1", NULL));
	assert(gnss_should_activate("serial=3", false, NULL, "/System/Library/Extensions/liboneios-gnss.dylib"));
}

static void
test_fix_conversion_and_validation(void)
{
	struct ob_gnss_fix fix;
	struct gnss_cl_params params;

	memset(&fix, 0, sizeof(fix));
	fix.version = OB_GNSS_PROTO_VERSION;
	fix.seq = 42u;
	fix.flags = OB_GNSS_FIX_HAS_LAT_LONG | OB_GNSS_FIX_HAS_ALTITUDE |
	    OB_GNSS_FIX_HAS_SPEED | OB_GNSS_FIX_HAS_BEARING |
	    OB_GNSS_FIX_HAS_HORIZONTAL_ACC | OB_GNSS_FIX_HAS_VERTICAL_ACC |
	    OB_GNSS_FIX_HAS_SPEED_ACC | OB_GNSS_FIX_HAS_BEARING_ACC;
	fix.sv_used = 14u;
	fix.sv_total = 30u;
	fix.timestamp_ms = 1796745600500LL;
	fix.lat_deg = 37.3346;
	fix.lon_deg = -122.0091;
	fix.alt_m = 25.0;
	fix.speed_mps = 3.5f;
	fix.bearing_deg = 180.0f;
	fix.h_acc_m = 4.5f;
	fix.v_acc_m = 8.0f;
	fix.speed_acc_mps = 0.5f;
	fix.bearing_acc_deg = 2.0f;

	assert(gnss_fix_to_params(&fix, 100.0, &params));
	assert(params.valid && params.seq == 42u && params.sv_used == 14u && params.sv_total == 30u);
	assert(fabs(params.lat_deg - 37.3346) < 1e-9);
	assert(fabs(params.lon_deg - (-122.0091)) < 1e-9);
	assert(fabs(params.alt_m - 25.0) < 1e-9);
	assert(fabs(params.h_acc_m - 4.5) < 1e-4);
	assert(fabs(params.v_acc_m - 8.0) < 1e-4);
	assert(fabs(params.speed_mps - 3.5) < 1e-4);
	assert(fabs(params.course_deg - 180.0) < 1e-4);
	assert(fabs(params.timestamp_sec - 1796745600.5) < 1e-6);

	/* Missing optional flags -> safe defaults (-1 for unknown CoreLocation metrics). */
	fix.flags = OB_GNSS_FIX_HAS_LAT_LONG;
	fix.timestamp_ms = 0;
	assert(gnss_fix_to_params(&fix, 1234.0, &params));
	assert(fabs(params.h_acc_m - 5.0) < 1e-9);
	assert(params.v_acc_m < 0.0 && params.speed_mps < 0.0 && params.course_deg < 0.0);
	assert(params.speed_acc_mps < 0.0 && params.course_acc_deg < 0.0);
	assert(fabs(params.timestamp_sec - 1234.0) < 1e-9);

	/* Invalid inputs rejected safely. */
	fix.flags = 0;
	assert(!gnss_fix_to_params(&fix, 1234.0, &params));

	fix.flags = OB_GNSS_FIX_HAS_LAT_LONG;
	fix.version = 99u;
	assert(!gnss_fix_to_params(&fix, 1234.0, &params));

	fix.version = OB_GNSS_PROTO_VERSION;
	fix.lat_deg = 91.0;
	assert(!gnss_fix_to_params(&fix, 1234.0, &params));
	fix.lat_deg = NAN;
	assert(!gnss_fix_to_params(&fix, 1234.0, &params));
	fix.lat_deg = 10.0;
	fix.lon_deg = -181.0;
	assert(!gnss_fix_to_params(&fix, 1234.0, &params));
}

static void
test_staleness(void)
{
	assert(!gnss_is_stale(false, 1000ULL, 10000ULL, ONEIOS_GNSS_STALE_MS));
	assert(!gnss_is_stale(true, 0ULL, 10000ULL, ONEIOS_GNSS_STALE_MS));
	assert(!gnss_is_stale(true, 1000ULL, 6000ULL, ONEIOS_GNSS_STALE_MS));
	assert(gnss_is_stale(true, 1000ULL, 6001ULL, ONEIOS_GNSS_STALE_MS));
}

int
main(void)
{
	test_gates();
	test_fix_conversion_and_validation();
	test_staleness();
	return 0;
}
