/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Biometrics shared ABI contract + pure-C core state, enrollment,
 * matcher policy, and BKIdentity persistence helpers.
 *
 * Shared by userland/bio/OneiOSBio.m (arm64e guest dylib) and
 * userland/bio/tests/test_bio_ui.c (host unit tests).
 *
 * Invariants:
 *  - Pure blocking read(); no event-polling syscalls anywhere.
 *  - NO raw photos, PII, emails, or secrets stored or logged.
 */
#ifndef ONEIOS_BIO_MAP_H
#define ONEIOS_BIO_MAP_H

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__APPLE__)
#include <sys/ioccom.h>
#endif

/* ---- Shared /dev/oneios-bio ABI (must match drivers/biometric/oneios_bio_proto.h) ---- */

#define OB_BIO_DEV_PATH      "/dev/oneios-bio"
#define OB_BIO_SYSCTL_MODE   "kern.oneios_bio_mode"
#define OB_BIO_SYSCTL_STATE  "kern.oneios_bio_state"

enum {
	OB_BIO_MODE_OFF       = 0,
	OB_BIO_MODE_AUTO      = 1, /* fp + face */
	OB_BIO_MODE_FP_ONLY   = 2,
	OB_BIO_MODE_FACE_ONLY = 3,
};

enum {
	OB_BIO_SENSOR_NONE       = 0,
	OB_BIO_SENSOR_ULTRASONIC = 1,
	OB_BIO_SENSOR_FACE       = 2,
	OB_BIO_SENSOR_HYBRID     = 3,
};

enum {
	OB_BIO_PURPOSE_UNLOCK   = 1,
	OB_BIO_PURPOSE_ENROLL   = 2,
	OB_BIO_PURPOSE_IDENTIFY = 3,
};

enum {
	OB_BIO_FLAG_FOR_UNLOCK   = (1u << 0),
	OB_BIO_FLAG_FP_ALLOWED   = (1u << 1),
	OB_BIO_FLAG_FACE_ALLOWED = (1u << 2),
};

enum {
	OB_BIO_STATE      = 16,
	OB_BIO_ACQUIRED   = 17,
	OB_BIO_MATCH_OK   = 18,
	OB_BIO_MATCH_FAIL = 19,
	OB_BIO_LOCKOUT    = 20,
	OB_BIO_ERROR      = 21,
};

#define OB_BIO_EV_STATE      OB_BIO_STATE
#define OB_BIO_EV_ACQUIRED   OB_BIO_ACQUIRED
#define OB_BIO_EV_MATCH_OK   OB_BIO_MATCH_OK
#define OB_BIO_EV_MATCH_FAIL OB_BIO_MATCH_FAIL
#define OB_BIO_EV_LOCKOUT    OB_BIO_LOCKOUT
#define OB_BIO_EV_ERROR      OB_BIO_ERROR

#define OB_BIO_EVENT_MAX_PAYLOAD 24u

struct __attribute__((packed)) ob_bio_state {
	uint8_t version;
	uint8_t available;
	uint8_t sensor_type;
	uint8_t enrolled_count;
	uint8_t lockout_state;
	uint8_t active;
	uint16_t pad;
	uint32_t sensor_id;
	uint32_t lockout_ms;
	uint32_t seq;
};

struct __attribute__((packed)) ob_bio_auth_start {
	uint32_t op_id;
	uint8_t purpose;
	uint8_t flags;
	uint16_t pad;
	uint8_t acm_ctx_id[16];
};

struct __attribute__((packed)) ob_bio_face_match {
	uint8_t acm_ctx_id[16];
	uint32_t op_id;
	uint32_t score_milli;
	uint8_t purpose;
	uint8_t pad[3];
};

struct __attribute__((packed)) ob_bio_acquired {
	int32_t info;
	int32_t vendor_code;
	uint32_t op_id;
};

struct __attribute__((packed)) ob_bio_match_ok {
	uint32_t op_id;
	int32_t enrollment_id;
	uint32_t flags;
	uint32_t seq;
};

struct __attribute__((packed)) ob_bio_match_fail {
	uint32_t op_id;
	int32_t reason;
	uint32_t lockout_ms;
	uint32_t seq;
};

struct __attribute__((packed)) ob_bio_lockout {
	uint32_t permanent;
	uint32_t duration_ms;
	uint32_t seq;
};

struct __attribute__((packed)) ob_bio_error {
	uint32_t op_id;
	int32_t error;
	int32_t vendor_code;
};

struct __attribute__((packed)) ob_bio_event {
	uint32_t msg_type;
	uint32_t payload_len;
	uint8_t payload[OB_BIO_EVENT_MAX_PAYLOAD];
};

_Static_assert(sizeof(struct ob_bio_state) == 20, "ob_bio_state must be 20 bytes");
_Static_assert(sizeof(struct ob_bio_auth_start) == 24, "ob_bio_auth_start must be 24 bytes");
_Static_assert(sizeof(struct ob_bio_face_match) == 28, "ob_bio_face_match must be 28 bytes");
_Static_assert(sizeof(struct ob_bio_acquired) == 12, "ob_bio_acquired must be 12 bytes");
_Static_assert(sizeof(struct ob_bio_match_ok) == 16, "ob_bio_match_ok must be 16 bytes");
_Static_assert(sizeof(struct ob_bio_match_fail) == 16, "ob_bio_match_fail must be 16 bytes");
_Static_assert(sizeof(struct ob_bio_lockout) == 12, "ob_bio_lockout must be 12 bytes");
_Static_assert(sizeof(struct ob_bio_error) == 12, "ob_bio_error must be 12 bytes");
_Static_assert(sizeof(struct ob_bio_event) == 32, "ob_bio_event must be 32 bytes");

#if defined(__APPLE__)
#define OB_BIO_IOC_GET_STATE   _IOR('B', 1, struct ob_bio_state)
#define OB_BIO_IOC_AUTH_START  _IOW('B', 2, struct ob_bio_auth_start)
#define OB_BIO_IOC_AUTH_CANCEL _IO('B', 3)
#define OB_BIO_IOC_FACE_MATCH  _IOW('B', 4, struct ob_bio_face_match)
#define OB_BIO_IOC_GET_MODE    _IOR('B', 5, uint32_t)
#else
#define OB_BIO_IOC_GET_STATE   (0x40000000u | ((uint32_t)(sizeof(struct ob_bio_state) & 0x1fffu) << 16) | ((uint32_t)'B' << 8) | 1u)
#define OB_BIO_IOC_AUTH_START  (0x80000000u | ((uint32_t)(sizeof(struct ob_bio_auth_start) & 0x1fffu) << 16) | ((uint32_t)'B' << 8) | 2u)
#define OB_BIO_IOC_AUTH_CANCEL (0x20000000u | ((uint32_t)'B' << 8) | 3u)
#define OB_BIO_IOC_FACE_MATCH  (0x80000000u | ((uint32_t)(sizeof(struct ob_bio_face_match) & 0x1fffu) << 16) | ((uint32_t)'B' << 8) | 4u)
#define OB_BIO_IOC_GET_MODE    (0x40000000u | ((uint32_t)(sizeof(uint32_t) & 0x1fffu) << 16) | ((uint32_t)'B' << 8) | 5u)
#endif

/* ---- Process & mode gating ---- */

enum ob_bio_proc_role {
	OB_BIO_ROLE_INERT         = 0,
	OB_BIO_ROLE_BIOMETRICKITD = 1,
	OB_BIO_ROLE_PREFERENCES   = 2,
	OB_BIO_ROLE_SPRINGBOARD   = 3,
	OB_BIO_ROLE_COREAUTHD     = 4,
};

static inline enum ob_bio_proc_role
ob_bio_classify_process(const char *prog)
{
	if (!prog || prog[0] == '\0') {
		return OB_BIO_ROLE_INERT;
	}
	const char *slash = strrchr(prog, '/');
	const char *base = slash ? (slash + 1) : prog;
	if (strcmp(base, "biometrickitd") == 0) {
		return OB_BIO_ROLE_BIOMETRICKITD;
	}
	if (strcmp(base, "Preferences") == 0) {
		return OB_BIO_ROLE_PREFERENCES;
	}
	if (strcmp(base, "SpringBoard") == 0) {
		return OB_BIO_ROLE_SPRINGBOARD;
	}
	if (strcmp(base, "coreauthd") == 0) {
		return OB_BIO_ROLE_COREAUTHD;
	}
	return OB_BIO_ROLE_INERT;
}

static inline bool
ob_bio_mode_is_enabled(uint32_t mode)
{
	return mode >= OB_BIO_MODE_AUTO && mode <= OB_BIO_MODE_FACE_ONLY;
}

static inline bool
ob_bio_mode_allows_fp(uint32_t mode)
{
	return mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FP_ONLY;
}

static inline bool
ob_bio_mode_allows_face(uint32_t mode)
{
	return mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FACE_ONLY;
}

/* ---- Enrollment pose state machine (8 directional bins, 0..100%) ---- */

#define OB_BIO_ENROLL_POSE_BINS     8u
#define OB_BIO_ENROLL_MIN_QUALITY   0.20f

struct ob_bio_enroll_sm {
	uint8_t bin_mask;
	uint8_t sample_count;
	uint8_t touch_count;
	uint8_t percentage;
	uint8_t active;
	uint8_t completed;
	int8_t last_bin;
	uint8_t pad;
};

static inline void
ob_bio_enroll_init(struct ob_bio_enroll_sm *sm)
{
	if (!sm) {
		return;
	}
	memset(sm, 0, sizeof(*sm));
	sm->active = 1u;
	sm->last_bin = -1;
}

static inline int
ob_bio_face_pose_bin(float yaw_rad, float pitch_rad)
{
	if (!isfinite(yaw_rad) || !isfinite(pitch_rad)) {
		return 0;
	}
	float r = sqrtf(yaw_rad * yaw_rad + pitch_rad * pitch_rad);
	if (r < 0.10f) {
		return 0; /* center / straight ahead */
	}
	double angle = atan2((double)pitch_rad, (double)yaw_rad); /* [-pi, pi] */
	const double two_pi = 6.28318530717958647692;
	if (angle < 0.0) {
		angle += two_pi;
	}
	int sector = (int)((angle / two_pi) * 7.0);
	if (sector < 0) {
		sector = 0;
	} else if (sector > 6) {
		sector = 6;
	}
	return 1 + sector; /* outer ring bins 1..7 */
}

static inline bool
ob_bio_enroll_accept_face(struct ob_bio_enroll_sm *sm,
                          float yaw_rad,
                          float pitch_rad,
                          float quality,
                          int *out_bin)
{
	if (!sm || !sm->active || sm->completed) {
		return false;
	}
	if (!isfinite(quality) || quality < OB_BIO_ENROLL_MIN_QUALITY) {
		return false;
	}
	int bin = ob_bio_face_pose_bin(yaw_rad, pitch_rad);
	uint8_t bit = (uint8_t)(1u << (unsigned)bin);
	if ((sm->bin_mask & bit) != 0u) {
		return false;
	}
	sm->bin_mask |= bit;
	if (sm->sample_count < OB_BIO_ENROLL_POSE_BINS) {
		sm->sample_count++;
	}
	sm->last_bin = (int8_t)bin;
	sm->percentage = (uint8_t)((sm->sample_count * 100u) / OB_BIO_ENROLL_POSE_BINS);
	if (sm->sample_count >= OB_BIO_ENROLL_POSE_BINS) {
		sm->percentage = 100u;
		sm->completed = 1u;
		sm->active = 0u;
	}
	if (out_bin) {
		*out_bin = bin;
	}
	return true;
}

/* Ultrasonic-touch fallback: each QFS4008 touch fills up to 2 unfilled bins (+25%). */
static inline bool
ob_bio_enroll_accept_touch(struct ob_bio_enroll_sm *sm)
{
	if (!sm || !sm->active || sm->completed) {
		return false;
	}
	unsigned filled = 0;
	for (unsigned b = 0; b < OB_BIO_ENROLL_POSE_BINS && filled < 2u; b++) {
		uint8_t bit = (uint8_t)(1u << b);
		if ((sm->bin_mask & bit) == 0u) {
			sm->bin_mask |= bit;
			if (sm->sample_count < OB_BIO_ENROLL_POSE_BINS) {
				sm->sample_count++;
			}
			sm->last_bin = (int8_t)b;
			filled++;
		}
	}
	if (filled == 0u) {
		return false;
	}
	sm->touch_count++;
	sm->percentage = (uint8_t)((sm->sample_count * 100u) / OB_BIO_ENROLL_POSE_BINS);
	if (sm->sample_count >= OB_BIO_ENROLL_POSE_BINS) {
		sm->percentage = 100u;
		sm->completed = 1u;
		sm->active = 0u;
	}
	return true;
}

/* ---- Face verification matcher policy & lockout backoff ---- */

#define OB_BIO_MAX_FACE_EMBEDDINGS   8u
#define OB_BIO_FACE_DIST_THRESHOLD   0.55f
#define OB_BIO_MATCH_CONSECUTIVE_REQ 2u
#define OB_BIO_MATCH_WINDOW_MS       1500ULL
#define OB_BIO_MAX_CONSECUTIVE_FAILS 5u
#define OB_BIO_FACE_TIMEOUT_MS       4000ULL

struct ob_bio_match_sm {
	uint32_t op_id;
	uint8_t consecutive_hits;
	uint8_t consecutive_fails;
	uint8_t lockout_state;
	uint8_t active;
	uint64_t last_hit_ms;
	float best_distance;
};

static inline void
ob_bio_match_init(struct ob_bio_match_sm *sm,
                  uint32_t op_id,
                  uint8_t consecutive_fails,
                  uint8_t lockout_state)
{
	if (!sm) {
		return;
	}
	memset(sm, 0, sizeof(*sm));
	sm->op_id = op_id;
	sm->consecutive_fails = consecutive_fails;
	sm->lockout_state = (consecutive_fails >= OB_BIO_MAX_CONSECUTIVE_FAILS || lockout_state != 0u) ? 1u : 0u;
	sm->active = (sm->lockout_state == 0u) ? 1u : 0u;
	sm->best_distance = 1.0e9f;
}

static inline float
ob_bio_l2_distance(const float *a, const float *b, size_t dims)
{
	if (!a || !b || dims == 0u) {
		return INFINITY;
	}
	double acc = 0.0;
	for (size_t i = 0; i < dims; i++) {
		if (!isfinite(a[i]) || !isfinite(b[i])) {
			return INFINITY;
		}
		double d = (double)a[i] - (double)b[i];
		acc += d * d;
	}
	return (float)sqrt(acc);
}

static inline bool
ob_bio_min_distance(const float *probe,
                    const float * const *enrolled,
                    size_t n_enrolled,
                    size_t dims,
                    float *out_best)
{
	if (!probe || !enrolled || n_enrolled == 0u || dims == 0u) {
		return false;
	}
	if (n_enrolled > OB_BIO_MAX_FACE_EMBEDDINGS) {
		n_enrolled = OB_BIO_MAX_FACE_EMBEDDINGS;
	}
	float best = INFINITY;
	bool any = false;
	for (size_t i = 0; i < n_enrolled; i++) {
		if (!enrolled[i]) {
			continue;
		}
		float d = ob_bio_l2_distance(probe, enrolled[i], dims);
		if (isfinite(d) && (!any || d < best)) {
			best = d;
			any = true;
		}
	}
	if (any && out_best) {
		*out_best = best;
	}
	return any;
}

static inline bool
ob_bio_match_eval_frame(struct ob_bio_match_sm *sm,
                        float min_distance,
                        uint64_t now_ms,
                        bool *out_matched)
{
	if (out_matched) {
		*out_matched = false;
	}
	if (!sm || !sm->active || sm->lockout_state != 0u) {
		return false;
	}
	if (isfinite(min_distance) && min_distance >= 0.0f && min_distance <= OB_BIO_FACE_DIST_THRESHOLD) {
		if (sm->consecutive_hits > 0u &&
		    now_ms >= sm->last_hit_ms &&
		    (now_ms - sm->last_hit_ms) <= OB_BIO_MATCH_WINDOW_MS) {
			sm->consecutive_hits++;
		} else {
			sm->consecutive_hits = 1u;
		}
		sm->last_hit_ms = now_ms;
		if (min_distance < sm->best_distance) {
			sm->best_distance = min_distance;
		}
		if (sm->consecutive_hits >= OB_BIO_MATCH_CONSECUTIVE_REQ) {
			sm->consecutive_fails = 0u;
			sm->active = 0u;
			if (out_matched) {
				*out_matched = true;
			}
			return true;
		}
		return false;
	}

	/* Frame did not meet distance threshold: reset consecutive hit streak. */
	sm->consecutive_hits = 0u;
	sm->last_hit_ms = 0ULL;
	return false;
}

static inline void
ob_bio_match_record_attempt_fail(struct ob_bio_match_sm *sm, bool *out_locked_out)
{
	if (out_locked_out) {
		*out_locked_out = false;
	}
	if (!sm) {
		return;
	}
	sm->consecutive_hits = 0u;
	sm->last_hit_ms = 0ULL;
	sm->active = 0u;
	if (sm->consecutive_fails < 255u) {
		sm->consecutive_fails++;
	}
	if (sm->consecutive_fails >= OB_BIO_MAX_CONSECUTIVE_FAILS) {
		sm->lockout_state = 1u;
		if (out_locked_out) {
			*out_locked_out = true;
		}
	}
}

static inline void
ob_bio_match_reset_lockout(struct ob_bio_match_sm *sm)
{
	if (!sm) {
		return;
	}
	sm->consecutive_hits = 0u;
	sm->consecutive_fails = 0u;
	sm->lockout_state = 0u;
	sm->last_hit_ms = 0ULL;
}

static inline uint32_t
ob_bio_distance_to_score_milli(float dist)
{
	if (!isfinite(dist) || dist >= 1.0f) {
		return 0u;
	}
	if (dist <= 0.0f) {
		return 1000u;
	}
	float s = (1.0f - dist) * 1000.0f + 0.5f;
	if (s < 0.0f) {
		return 0u;
	}
	if (s > 1000.0f) {
		return 1000u;
	}
	return (uint32_t)s;
}

/* ---- BKIdentity persistence serializer/deserializer & protected config ---- */

#define OB_BIO_IDENTITY_TYPE_PEARL  2u
#define OB_BIO_DEFAULT_USER_ID      501u
#define OB_BIO_MAX_IDENTITIES       2u
#define OB_BIO_NAME_MAX             64u
#define OB_BIO_IDENTITY_MAGIC       0x4F424944u /* "OBID" */
#define OB_BIO_IDENTITY_VERSION     1u

struct ob_bio_protected_config {
	uint8_t unlock_enabled;
	uint8_t apple_pay_enabled;
	uint8_t identification_enabled;
	uint8_t safari_autofill_enabled;
	uint8_t attention_detection_enabled;
	uint8_t reserved[3];
};

struct ob_bio_identity_record {
	uint8_t uuid[16];
	uint32_t type;         /* 2 = Pearl (Face ID) */
	uint32_t user_id;      /* 501 */
	int64_t creation_time; /* Unix epoch seconds */
	char name[OB_BIO_NAME_MAX];
	struct ob_bio_protected_config config;
};

struct __attribute__((packed)) ob_bio_identity_blob_hdr {
	uint32_t magic;
	uint16_t version;
	uint16_t count;
	uint32_t checksum;
	uint32_t reserved;
};

struct __attribute__((packed)) ob_bio_identity_wire {
	uint8_t uuid[16];
	uint32_t type;
	uint32_t user_id;
	int64_t creation_time;
	char name[OB_BIO_NAME_MAX];
	uint8_t unlock_enabled;
	uint8_t apple_pay_enabled;
	uint8_t identification_enabled;
	uint8_t safari_autofill_enabled;
	uint8_t attention_detection_enabled;
	uint8_t reserved[3];
};

_Static_assert(sizeof(struct ob_bio_identity_blob_hdr) == 16, "blob hdr size");
_Static_assert(sizeof(struct ob_bio_identity_wire) == 104, "identity wire size");

static inline void
ob_bio_protected_config_defaults(struct ob_bio_protected_config *cfg)
{
	if (!cfg) {
		return;
	}
	memset(cfg, 0, sizeof(*cfg));
	cfg->unlock_enabled = 1u;
	cfg->apple_pay_enabled = 0u;
	cfg->identification_enabled = 1u;
	cfg->safari_autofill_enabled = 1u;
	cfg->attention_detection_enabled = 0u; /* RGB front camera has no IR gaze tracker */
}

static inline void
ob_bio_uuidv4_from_entropy(uint8_t out_uuid[16], const uint8_t entropy[16])
{
	if (!out_uuid) {
		return;
	}
	if (entropy) {
		memcpy(out_uuid, entropy, 16);
	} else {
		memset(out_uuid, 0, 16);
	}
	out_uuid[6] = (uint8_t)((out_uuid[6] & 0x0fu) | 0x40u); /* version 4 */
	out_uuid[8] = (uint8_t)((out_uuid[8] & 0x3fu) | 0x80u); /* RFC 4122 variant */
}

static inline void
ob_bio_uuid_format(const uint8_t uuid[16], char out_str[37])
{
	if (!uuid || !out_str) {
		return;
	}
	snprintf(out_str, 37,
	         "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
	         uuid[0], uuid[1], uuid[2], uuid[3],
	         uuid[4], uuid[5], uuid[6], uuid[7],
	         uuid[8], uuid[9], uuid[10], uuid[11],
	         uuid[12], uuid[13], uuid[14], uuid[15]);
}

static inline void
ob_bio_identity_init_default(struct ob_bio_identity_record *rec,
                             const uint8_t uuid[16],
                             int64_t creation_time,
                             const char *name)
{
	if (!rec) {
		return;
	}
	memset(rec, 0, sizeof(*rec));
	if (uuid) {
		memcpy(rec->uuid, uuid, 16);
	}
	rec->type = OB_BIO_IDENTITY_TYPE_PEARL;
	rec->user_id = OB_BIO_DEFAULT_USER_ID;
	rec->creation_time = creation_time;
	if (name && name[0] != '\0') {
		snprintf(rec->name, sizeof(rec->name), "%s", name);
	} else {
		snprintf(rec->name, sizeof(rec->name), "Face ID");
	}
	ob_bio_protected_config_defaults(&rec->config);
}

static inline uint32_t
ob_bio_fnv1a32(const uint8_t *data, size_t len)
{
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < len; i++) {
		h ^= (uint32_t)data[i];
		h *= 16777619u;
	}
	return h;
}

static inline bool
ob_bio_identities_serialize(const struct ob_bio_identity_record *recs,
                            size_t count,
                            uint8_t *out_buf,
                            size_t cap,
                            size_t *out_len)
{
	if (!out_buf || !out_len || count > OB_BIO_MAX_IDENTITIES || (count > 0 && !recs)) {
		return false;
	}
	size_t need = sizeof(struct ob_bio_identity_blob_hdr) + count * sizeof(struct ob_bio_identity_wire);
	if (cap < need) {
		return false;
	}
	uint8_t *body = out_buf + sizeof(struct ob_bio_identity_blob_hdr);
	for (size_t i = 0; i < count; i++) {
		struct ob_bio_identity_wire w;
		memset(&w, 0, sizeof(w));
		memcpy(w.uuid, recs[i].uuid, 16);
		w.type = recs[i].type;
		w.user_id = recs[i].user_id;
		w.creation_time = recs[i].creation_time;
		snprintf(w.name, sizeof(w.name), "%s", recs[i].name);
		w.unlock_enabled = recs[i].config.unlock_enabled ? 1u : 0u;
		w.apple_pay_enabled = recs[i].config.apple_pay_enabled ? 1u : 0u;
		w.identification_enabled = recs[i].config.identification_enabled ? 1u : 0u;
		w.safari_autofill_enabled = recs[i].config.safari_autofill_enabled ? 1u : 0u;
		w.attention_detection_enabled = recs[i].config.attention_detection_enabled ? 1u : 0u;
		memcpy(body + i * sizeof(w), &w, sizeof(w));
	}
	struct ob_bio_identity_blob_hdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = OB_BIO_IDENTITY_MAGIC;
	hdr.version = OB_BIO_IDENTITY_VERSION;
	hdr.count = (uint16_t)count;
	hdr.checksum = ob_bio_fnv1a32(body, count * sizeof(struct ob_bio_identity_wire));
	memcpy(out_buf, &hdr, sizeof(hdr));
	*out_len = need;
	return true;
}

static inline bool
ob_bio_identities_deserialize(const uint8_t *buf,
                              size_t len,
                              struct ob_bio_identity_record *out_recs,
                              size_t max_recs,
                              size_t *out_count)
{
	if (!buf || !out_count || len < sizeof(struct ob_bio_identity_blob_hdr)) {
		return false;
	}
	struct ob_bio_identity_blob_hdr hdr;
	memcpy(&hdr, buf, sizeof(hdr));
	if (hdr.magic != OB_BIO_IDENTITY_MAGIC ||
	    hdr.version != OB_BIO_IDENTITY_VERSION ||
	    hdr.count > OB_BIO_MAX_IDENTITIES ||
	    hdr.count > max_recs) {
		return false;
	}
	size_t expected = sizeof(hdr) + (size_t)hdr.count * sizeof(struct ob_bio_identity_wire);
	if (len != expected) {
		return false;
	}
	const uint8_t *body = buf + sizeof(hdr);
	if (ob_bio_fnv1a32(body, (size_t)hdr.count * sizeof(struct ob_bio_identity_wire)) != hdr.checksum) {
		return false;
	}
	for (size_t i = 0; i < hdr.count; i++) {
		struct ob_bio_identity_wire w;
		memcpy(&w, body + i * sizeof(w), sizeof(w));
		if (!out_recs) {
			return false;
		}
		memset(&out_recs[i], 0, sizeof(out_recs[i]));
		memcpy(out_recs[i].uuid, w.uuid, 16);
		out_recs[i].type = w.type;
		out_recs[i].user_id = w.user_id;
		out_recs[i].creation_time = w.creation_time;
		w.name[OB_BIO_NAME_MAX - 1u] = '\0';
		snprintf(out_recs[i].name, sizeof(out_recs[i].name), "%s", w.name);
		out_recs[i].config.unlock_enabled = w.unlock_enabled ? 1u : 0u;
		out_recs[i].config.apple_pay_enabled = w.apple_pay_enabled ? 1u : 0u;
		out_recs[i].config.identification_enabled = w.identification_enabled ? 1u : 0u;
		out_recs[i].config.safari_autofill_enabled = w.safari_autofill_enabled ? 1u : 0u;
		out_recs[i].config.attention_detection_enabled = w.attention_detection_enabled ? 1u : 0u;
	}
	*out_count = (size_t)hdr.count;
	return true;
}

/* ---- ACM 'DRCS' cmd=5 (kAcmCmdAddCredential) type=3 (kAcmCredBiometryMatched) ---- */

#define OB_BIO_ACM_ADD_CRED_PKT_LEN 56u

static inline void
ob_bio_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void
ob_bio_build_acm_add_cred_pkt(const uint8_t acm_ctx_id[16], uint8_t out_pkt[OB_BIO_ACM_ADD_CRED_PKT_LEN])
{
	if (!out_pkt) {
		return;
	}
	memset(out_pkt, 0, OB_BIO_ACM_ADD_CRED_PKT_LEN);
	/* 'DRCS' header (8 B): magic=0x53435244, cmd=5, arg=0 */
	ob_bio_put_le32(out_pkt + 0, 0x53435244u);
	out_pkt[4] = 5u;
	/* 16-byte ACM context ID */
	if (acm_ctx_id) {
		memcpy(out_pkt + 8, acm_ctx_id, 16);
	}
	/* 32-byte credential header: type=3 (kAcmCredBiometryMatched) at +0, dlen=0 at +0x1c */
	ob_bio_put_le32(out_pkt + 24, 3u);
	ob_bio_put_le32(out_pkt + 52, 0u);
}

#endif /* ONEIOS_BIO_MAP_H */
