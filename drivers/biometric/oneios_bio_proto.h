/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS: host/guest biometric channel protocol (OB_CH_BIOMETRIC = 11).
 * Freestanding C11 header shared between the guest kernel driver (drivers/biometric/OneiOSBio.c),
 * guest userland (biometrickitd hook), and host tests.
 *
 * Wire messages on OB_CH_BIOMETRIC (all values little-endian):
 *   guest -> host  OB_BIO_QUERY       (1):  empty payload; host answers OB_BIO_STATE
 *   guest -> host  OB_BIO_AUTH_START  (2):  struct ob_bio_auth_start (24 bytes)
 *   guest -> host  OB_BIO_AUTH_CANCEL (3):  empty payload; host cancels active ICancellationSignal
 *   guest -> host  OB_BIO_ENUMERATE   (4):  empty payload; host enumerates enrolled templates
 *   host -> guest  OB_BIO_STATE       (16): struct ob_bio_state (20 bytes)
 *   host -> guest  OB_BIO_ACQUIRED    (17): struct ob_bio_acquired (12 bytes)
 *   host -> guest  OB_BIO_MATCH_OK    (18): struct ob_bio_match_ok (16 bytes)
 *   host -> guest  OB_BIO_MATCH_FAIL  (19): struct ob_bio_match_fail (16 bytes)
 *   host -> guest  OB_BIO_LOCKOUT     (20): struct ob_bio_lockout (12 bytes)
 *   host -> guest  OB_BIO_ERROR       (21): struct ob_bio_error (12 bytes)
 *
 * Privacy invariant: kernel driver and host bridge never log raw template material,
 * HardwareAuthToken MACs, user IDs, enrollment IDs, or ACM context IDs.
 */
#ifndef ONEIOS_BIO_PROTO_H
#define ONEIOS_BIO_PROTO_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

/* Mirrors OB_CH_BIOMETRIC = 11 in drivers/bridge/oneios_bridge_proto.h (after OB_CH_GNSS = 10). */
#define ONEIOS_CH_BIOMETRIC  11u
#define OB_BIO_PROTO_VERSION 1u

/* Wire message kinds (uint8_t values carried in ob_header.type). */
enum {
	/* Guest -> Host */
	OB_BIO_QUERY       = 1,
	OB_BIO_AUTH_START  = 2,
	OB_BIO_AUTH_CANCEL = 3,
	OB_BIO_ENUMERATE   = 4,
	/* Host -> Guest */
	OB_BIO_STATE       = 16,
	OB_BIO_ACQUIRED    = 17,
	OB_BIO_MATCH_OK    = 18,
	OB_BIO_MATCH_FAIL  = 19,
	OB_BIO_LOCKOUT     = 20,
	OB_BIO_ERROR       = 21,
};

/* Biometric operating mode (`oneios-bio` / `kern.oneios_bio_mode`). */
enum {
	OB_BIO_MODE_OFF       = 0u,
	OB_BIO_MODE_AUTO      = 1u, /* fingerprint + face */
	OB_BIO_MODE_FP_ONLY   = 2u,
	OB_BIO_MODE_FACE_ONLY = 3u,
};

/* Sensor types (`ob_bio_state.sensor_type`). */
enum {
	OB_BIO_SENSOR_NONE          = 0u,
	OB_BIO_SENSOR_ULTRASONIC_FP = 1u,
	OB_BIO_SENSOR_OPTICAL_FP    = 2u,
	OB_BIO_SENSOR_FACE          = 3u,
};

/* Lockout states (`ob_bio_state.lockout_state`). */
enum {
	OB_BIO_LOCKOUT_NONE      = 0u,
	OB_BIO_LOCKOUT_TIMED     = 1u,
	OB_BIO_LOCKOUT_PERMANENT = 2u,
};

/* Match purposes (`ob_bio_auth_start.purpose`, `ob_bio_face_match.purpose`). */
enum {
	OB_BIO_PURPOSE_UNLOCK   = 1u,
	OB_BIO_PURPOSE_KEYCHAIN = 2u,
	OB_BIO_PURPOSE_APP      = 3u,
};

/* Match OK flags (`ob_bio_match_ok.flags`). */
enum {
	OB_BIO_MATCH_FLAG_ACM_ARMED = 1u << 0,
	OB_BIO_MATCH_FLAG_HAS_HAT   = 1u << 1,
};

struct ob_bio_auth_start {
	uint32_t op_id;
	uint8_t  purpose;
	uint8_t  flags;
	uint16_t pad;
	uint8_t  acm_ctx_id[16];
};

struct ob_bio_state {
	uint8_t  version;
	uint8_t  available;
	uint8_t  sensor_type;     /* 1 = ultrasonic_fp */
	uint8_t  enrolled_count;
	uint8_t  lockout_state;   /* 0 = none, 1 = timed, 2 = permanent */
	uint8_t  active;
	uint16_t pad;
	uint32_t sensor_id;
	uint32_t lockout_ms;
	uint32_t seq;
};

struct ob_bio_acquired {
	int32_t  info;
	int32_t  vendor_code;
	uint32_t op_id;
};

struct ob_bio_match_ok {
	uint32_t op_id;
	int32_t  enrollment_id;
	uint32_t flags;
	uint32_t seq;
};

struct ob_bio_match_fail {
	uint32_t op_id;
	int32_t  reason;
	uint32_t lockout_ms;
	uint32_t seq;
};

struct ob_bio_lockout {
	uint32_t permanent;
	uint32_t duration_ms;
	uint32_t seq;
};

struct ob_bio_error {
	uint32_t op_id;
	int32_t  error;
	int32_t  vendor_code;
};

/* Face match ioctl payload (guest userland Vision -> guest kernel ACM arming). */
struct ob_bio_face_match {
	uint8_t  acm_ctx_id[16];
	uint32_t op_id;
	uint32_t score_milli;
	uint8_t  purpose;
	uint8_t  pad[3];
};

/*
 * Character device /dev/oneios-bio IPC records:
 *   read()  -> struct ob_bio_event (fixed 32 bytes)
 *   write() -> struct ob_bio_cmd   (fixed 32 bytes)
 */
#define OB_BIO_EVENT_MAX_PAYLOAD 24u
#define OB_BIO_CMD_MAX_PAYLOAD   24u

struct ob_bio_event {
	uint32_t msg_type;                       /* OB_BIO_STATE..OB_BIO_ERROR */
	uint32_t payload_len;                    /* 12, 16, or 20 */
	uint8_t  payload[OB_BIO_EVENT_MAX_PAYLOAD];
};

struct ob_bio_cmd {
	uint32_t msg_type;                       /* OB_BIO_QUERY..OB_BIO_ENUMERATE */
	uint32_t payload_len;                    /* 0 or 24 */
	uint8_t  payload[OB_BIO_CMD_MAX_PAYLOAD];
};

/* Portable Darwin _IO/_IOR/_IOW ioctl encodings for /dev/oneios-bio. */
#define OB_BIO_IOC_GET_STATE \
	(0x40000000u | ((uint32_t)sizeof(struct ob_bio_state) << 16) | ((uint32_t)'B' << 8) | 1u)
#define OB_BIO_IOC_AUTH_START \
	(0x80000000u | ((uint32_t)sizeof(struct ob_bio_auth_start) << 16) | ((uint32_t)'B' << 8) | 2u)
#define OB_BIO_IOC_AUTH_CANCEL \
	(0x20000000u | ((uint32_t)'B' << 8) | 3u)
#define OB_BIO_IOC_FACE_MATCH \
	(0x80000000u | ((uint32_t)sizeof(struct ob_bio_face_match) << 16) | ((uint32_t)'B' << 8) | 4u)
#define OB_BIO_IOC_GET_MODE \
	(0x40000000u | ((uint32_t)sizeof(uint32_t) << 16) | ((uint32_t)'B' << 8) | 5u)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ob_bio_auth_start) == 24, "ob_bio_auth_start must be 24 bytes");
_Static_assert(offsetof(struct ob_bio_auth_start, op_id) == 0, "ob_bio_auth_start.op_id");
_Static_assert(offsetof(struct ob_bio_auth_start, purpose) == 4, "ob_bio_auth_start.purpose");
_Static_assert(offsetof(struct ob_bio_auth_start, flags) == 5, "ob_bio_auth_start.flags");
_Static_assert(offsetof(struct ob_bio_auth_start, pad) == 6, "ob_bio_auth_start.pad");
_Static_assert(offsetof(struct ob_bio_auth_start, acm_ctx_id) == 8, "ob_bio_auth_start.acm_ctx_id");

_Static_assert(sizeof(struct ob_bio_state) == 20, "ob_bio_state must be 20 bytes");
_Static_assert(offsetof(struct ob_bio_state, version) == 0, "ob_bio_state.version");
_Static_assert(offsetof(struct ob_bio_state, available) == 1, "ob_bio_state.available");
_Static_assert(offsetof(struct ob_bio_state, sensor_type) == 2, "ob_bio_state.sensor_type");
_Static_assert(offsetof(struct ob_bio_state, enrolled_count) == 3, "ob_bio_state.enrolled_count");
_Static_assert(offsetof(struct ob_bio_state, lockout_state) == 4, "ob_bio_state.lockout_state");
_Static_assert(offsetof(struct ob_bio_state, active) == 5, "ob_bio_state.active");
_Static_assert(offsetof(struct ob_bio_state, pad) == 6, "ob_bio_state.pad");
_Static_assert(offsetof(struct ob_bio_state, sensor_id) == 8, "ob_bio_state.sensor_id");
_Static_assert(offsetof(struct ob_bio_state, lockout_ms) == 12, "ob_bio_state.lockout_ms");
_Static_assert(offsetof(struct ob_bio_state, seq) == 16, "ob_bio_state.seq");

_Static_assert(sizeof(struct ob_bio_acquired) == 12, "ob_bio_acquired must be 12 bytes");
_Static_assert(offsetof(struct ob_bio_acquired, info) == 0, "ob_bio_acquired.info");
_Static_assert(offsetof(struct ob_bio_acquired, vendor_code) == 4, "ob_bio_acquired.vendor_code");
_Static_assert(offsetof(struct ob_bio_acquired, op_id) == 8, "ob_bio_acquired.op_id");

_Static_assert(sizeof(struct ob_bio_match_ok) == 16, "ob_bio_match_ok must be 16 bytes");
_Static_assert(offsetof(struct ob_bio_match_ok, op_id) == 0, "ob_bio_match_ok.op_id");
_Static_assert(offsetof(struct ob_bio_match_ok, enrollment_id) == 4, "ob_bio_match_ok.enrollment_id");
_Static_assert(offsetof(struct ob_bio_match_ok, flags) == 8, "ob_bio_match_ok.flags");
_Static_assert(offsetof(struct ob_bio_match_ok, seq) == 12, "ob_bio_match_ok.seq");

_Static_assert(sizeof(struct ob_bio_match_fail) == 16, "ob_bio_match_fail must be 16 bytes");
_Static_assert(offsetof(struct ob_bio_match_fail, op_id) == 0, "ob_bio_match_fail.op_id");
_Static_assert(offsetof(struct ob_bio_match_fail, reason) == 4, "ob_bio_match_fail.reason");
_Static_assert(offsetof(struct ob_bio_match_fail, lockout_ms) == 8, "ob_bio_match_fail.lockout_ms");
_Static_assert(offsetof(struct ob_bio_match_fail, seq) == 12, "ob_bio_match_fail.seq");

_Static_assert(sizeof(struct ob_bio_lockout) == 12, "ob_bio_lockout must be 12 bytes");
_Static_assert(offsetof(struct ob_bio_lockout, permanent) == 0, "ob_bio_lockout.permanent");
_Static_assert(offsetof(struct ob_bio_lockout, duration_ms) == 4, "ob_bio_lockout.duration_ms");
_Static_assert(offsetof(struct ob_bio_lockout, seq) == 8, "ob_bio_lockout.seq");

_Static_assert(sizeof(struct ob_bio_error) == 12, "ob_bio_error must be 12 bytes");
_Static_assert(offsetof(struct ob_bio_error, op_id) == 0, "ob_bio_error.op_id");
_Static_assert(offsetof(struct ob_bio_error, error) == 4, "ob_bio_error.error");
_Static_assert(offsetof(struct ob_bio_error, vendor_code) == 8, "ob_bio_error.vendor_code");

_Static_assert(sizeof(struct ob_bio_face_match) == 28, "ob_bio_face_match must be 28 bytes");
_Static_assert(offsetof(struct ob_bio_face_match, acm_ctx_id) == 0, "ob_bio_face_match.acm_ctx_id");
_Static_assert(offsetof(struct ob_bio_face_match, op_id) == 16, "ob_bio_face_match.op_id");
_Static_assert(offsetof(struct ob_bio_face_match, score_milli) == 20, "ob_bio_face_match.score_milli");
_Static_assert(offsetof(struct ob_bio_face_match, purpose) == 24, "ob_bio_face_match.purpose");
_Static_assert(offsetof(struct ob_bio_face_match, pad) == 25, "ob_bio_face_match.pad");

_Static_assert(sizeof(struct ob_bio_event) == 32, "ob_bio_event must be 32 bytes");
_Static_assert(sizeof(struct ob_bio_cmd) == 32, "ob_bio_cmd must be 32 bytes");
#endif

static inline uint32_t
ob_bio_cmd_expected_len(uint32_t msg_type)
{
	switch (msg_type) {
	case OB_BIO_AUTH_START:
		return (uint32_t)sizeof(struct ob_bio_auth_start);
	case OB_BIO_QUERY:
	case OB_BIO_AUTH_CANCEL:
	case OB_BIO_ENUMERATE:
		return 0u;
	default:
		return UINT32_MAX;
	}
}

static inline uint32_t
ob_bio_event_expected_len(uint32_t msg_type)
{
	switch (msg_type) {
	case OB_BIO_STATE:
		return (uint32_t)sizeof(struct ob_bio_state);
	case OB_BIO_ACQUIRED:
		return (uint32_t)sizeof(struct ob_bio_acquired);
	case OB_BIO_MATCH_OK:
		return (uint32_t)sizeof(struct ob_bio_match_ok);
	case OB_BIO_MATCH_FAIL:
		return (uint32_t)sizeof(struct ob_bio_match_fail);
	case OB_BIO_LOCKOUT:
		return (uint32_t)sizeof(struct ob_bio_lockout);
	case OB_BIO_ERROR:
		return (uint32_t)sizeof(struct ob_bio_error);
	default:
		return 0u;
	}
}

#endif /* ONEIOS_BIO_PROTO_H */
