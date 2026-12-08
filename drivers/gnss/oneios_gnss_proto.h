/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS: host/guest GNSS channel protocol (OB_CH_GNSS = 10, docs/sensors-gnss.md).
 * Freestanding C11 header shared between the guest kernel driver (drivers/gnss/OneiOSGnss.c),
 * guest userland (userland/gnss/OneiOSGnss.m), and host tests.
 *
 * Wire messages on OB_CH_GNSS (all values little-endian):
 *   guest -> host  OB_GNSS_QUERY (1): empty payload; host answers OB_GNSS_STATE.
 *   guest -> host  OB_GNSS_START (2): struct ob_gnss_start (8 bytes).
 *   guest -> host  OB_GNSS_STOP  (3): empty payload; host stops IGnss updates.
 *   host -> guest  OB_GNSS_STATE (4): struct ob_gnss_state (16 bytes).
 *   host -> guest  OB_GNSS_FIX   (5): struct ob_gnss_fix (80 bytes).
 *
 * Privacy invariant: kernel driver and userland never log raw GNSS coordinates or export them
 * over sysctls.
 */
#ifndef ONEIOS_GNSS_PROTO_H
#define ONEIOS_GNSS_PROTO_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

/* Mirrors OB_CH_GNSS = 10 in drivers/bridge/oneios_bridge_proto.h. */
#define ONEIOS_CH_GNSS          10u
#define OB_GNSS_PROTO_VERSION   1u

enum {
	OB_GNSS_QUERY = 1,                  /* guest -> host: no payload */
	OB_GNSS_START = 2,                  /* guest -> host: struct ob_gnss_start (8 B) */
	OB_GNSS_STOP  = 3,                  /* guest -> host: no payload */
	OB_GNSS_STATE = 4,                  /* host -> guest: struct ob_gnss_state (16 B) */
	OB_GNSS_FIX   = 5,                  /* host -> guest: struct ob_gnss_fix (80 B) */
};

/* GnssPositionMode equivalents for ob_gnss_start.mode. */
enum {
	OB_GNSS_MODE_STANDALONE  = 0u,
	OB_GNSS_MODE_MS_BASED    = 1u,
	OB_GNSS_MODE_MS_ASSISTED = 2u,
};

/* ob_gnss_state.flags bits. */
enum {
	OB_GNSS_STATE_AVAILABLE = 1u << 0,
	OB_GNSS_STATE_RUNNING   = 1u << 1,
};

/* ob_gnss_fix.flags bits (matches Android IGnssCallback GnssLocation flags). */
enum {
	OB_GNSS_FIX_HAS_LAT_LONG         = 1 << 0,
	OB_GNSS_FIX_HAS_ALTITUDE         = 1 << 1,
	OB_GNSS_FIX_HAS_SPEED            = 1 << 2,
	OB_GNSS_FIX_HAS_BEARING          = 1 << 3,
	OB_GNSS_FIX_HAS_HORIZONTAL_ACC   = 1 << 4,
	OB_GNSS_FIX_HAS_VERTICAL_ACC     = 1 << 5,
	OB_GNSS_FIX_HAS_SPEED_ACC        = 1 << 6,
	OB_GNSS_FIX_HAS_BEARING_ACC      = 1 << 7,
	OB_GNSS_FIX_HAS_ELAPSED_REALTIME = 1 << 8,
};

struct ob_gnss_start {
	uint32_t min_interval_ms;
	uint32_t mode;
};

struct ob_gnss_state {
	uint32_t version;
	uint32_t flags;
	uint32_t status;
	uint32_t capabilities;
};

struct ob_gnss_fix {
	uint32_t version;                   /* @0  OB_GNSS_PROTO_VERSION (1) */
	uint32_t seq;                       /* @4  monotonic sequence counter */
	int32_t  flags;                     /* @8  OB_GNSS_FIX_HAS_* bitmask */
	uint16_t sv_used;                   /* @12 satellites used in fix */
	uint16_t sv_total;                  /* @14 satellites in view */
	int64_t  timestamp_ms;              /* @16 UTC epoch milliseconds */
	int64_t  elapsed_ns;                /* @24 elapsed realtime nanoseconds */
	double   lat_deg;                   /* @32 WGS84 latitude in degrees */
	double   lon_deg;                   /* @40 WGS84 longitude in degrees */
	double   alt_m;                     /* @48 altitude above WGS84 ellipsoid (meters) */
	float    speed_mps;                 /* @56 speed in meters/second */
	float    bearing_deg;               /* @60 bearing in degrees [0, 360) */
	float    h_acc_m;                   /* @64 horizontal accuracy (meters) */
	float    v_acc_m;                   /* @68 vertical accuracy (meters) */
	float    speed_acc_mps;             /* @72 speed accuracy (m/s) */
	float    bearing_acc_deg;           /* @76 bearing accuracy (degrees) */
};

/*
 * Character device /dev/oneios-gnss IPC records:
 *   read()  -> struct ob_gnss_dev_event (fixed 88 bytes)
 *   write() -> struct ob_gnss_dev_cmd (16 bytes for START; 8 or 16 bytes for STOP/QUERY)
 */
struct ob_gnss_dev_event {
	uint32_t msg_type;                  /* OB_GNSS_STATE (4) or OB_GNSS_FIX (5) */
	uint32_t payload_len;               /* 16 for STATE, 80 for FIX */
	uint8_t  payload[80];
};

struct ob_gnss_dev_cmd {
	uint32_t msg_type;                  /* OB_GNSS_QUERY (1), OB_GNSS_START (2), OB_GNSS_STOP (3) */
	uint32_t payload_len;               /* 0 for QUERY/STOP, 8 for START */
	uint8_t  payload[8];                /* struct ob_gnss_start when msg_type == OB_GNSS_START */
};

/* Portable Darwin _IO/_IOR/_IOW ioctl encodings for /dev/oneios-gnss. */
#define OB_GNSS_IOC_START \
	(0x80000000u | ((uint32_t)sizeof(struct ob_gnss_start) << 16) | ((uint32_t)'G' << 8) | 1u)
#define OB_GNSS_IOC_STOP \
	(0x20000000u | ((uint32_t)'G' << 8) | 2u)
#define OB_GNSS_IOC_QUERY \
	(0x20000000u | ((uint32_t)'G' << 8) | 3u)
#define OB_GNSS_IOC_GET_STATE \
	(0x40000000u | ((uint32_t)sizeof(struct ob_gnss_state) << 16) | ((uint32_t)'G' << 8) | 4u)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ob_gnss_start) == 8, "ob_gnss_start must be 8 bytes");
_Static_assert(sizeof(struct ob_gnss_state) == 16, "ob_gnss_state must be 16 bytes");
_Static_assert(sizeof(struct ob_gnss_fix) == 80, "ob_gnss_fix must be 80 bytes");
_Static_assert(offsetof(struct ob_gnss_fix, version) == 0, "ob_gnss_fix.version offset");
_Static_assert(offsetof(struct ob_gnss_fix, seq) == 4, "ob_gnss_fix.seq offset");
_Static_assert(offsetof(struct ob_gnss_fix, flags) == 8, "ob_gnss_fix.flags offset");
_Static_assert(offsetof(struct ob_gnss_fix, sv_used) == 12, "ob_gnss_fix.sv_used offset");
_Static_assert(offsetof(struct ob_gnss_fix, sv_total) == 14, "ob_gnss_fix.sv_total offset");
_Static_assert(offsetof(struct ob_gnss_fix, timestamp_ms) == 16, "ob_gnss_fix.timestamp_ms offset");
_Static_assert(offsetof(struct ob_gnss_fix, elapsed_ns) == 24, "ob_gnss_fix.elapsed_ns offset");
_Static_assert(offsetof(struct ob_gnss_fix, lat_deg) == 32, "ob_gnss_fix.lat_deg offset");
_Static_assert(offsetof(struct ob_gnss_fix, lon_deg) == 40, "ob_gnss_fix.lon_deg offset");
_Static_assert(offsetof(struct ob_gnss_fix, alt_m) == 48, "ob_gnss_fix.alt_m offset");
_Static_assert(offsetof(struct ob_gnss_fix, speed_mps) == 56, "ob_gnss_fix.speed_mps offset");
_Static_assert(offsetof(struct ob_gnss_fix, bearing_deg) == 60, "ob_gnss_fix.bearing_deg offset");
_Static_assert(offsetof(struct ob_gnss_fix, h_acc_m) == 64, "ob_gnss_fix.h_acc_m offset");
_Static_assert(offsetof(struct ob_gnss_fix, v_acc_m) == 68, "ob_gnss_fix.v_acc_m offset");
_Static_assert(offsetof(struct ob_gnss_fix, speed_acc_mps) == 72, "ob_gnss_fix.speed_acc_mps offset");
_Static_assert(offsetof(struct ob_gnss_fix, bearing_acc_deg) == 76, "ob_gnss_fix.bearing_acc_deg offset");
_Static_assert(sizeof(struct ob_gnss_dev_event) == 88, "ob_gnss_dev_event must be 88 bytes");
_Static_assert(sizeof(struct ob_gnss_dev_cmd) == 16, "ob_gnss_dev_cmd must be 16 bytes");
#endif

static inline uint32_t
ob_gnss_cmd_expected_len(uint32_t msg_type)
{
	switch (msg_type) {
	case OB_GNSS_START:
		return (uint32_t)sizeof(struct ob_gnss_start);
	case OB_GNSS_QUERY:
	case OB_GNSS_STOP:
		return 0u;
	default:
		return UINT32_MAX;
	}
}

static inline uint32_t
ob_gnss_event_expected_len(uint32_t msg_type)
{
	switch (msg_type) {
	case OB_GNSS_STATE:
		return (uint32_t)sizeof(struct ob_gnss_state);
	case OB_GNSS_FIX:
		return (uint32_t)sizeof(struct ob_gnss_fix);
	default:
		return 0u;
	}
}

#endif /* ONEIOS_GNSS_PROTO_H */
