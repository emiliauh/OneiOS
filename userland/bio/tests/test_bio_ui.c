/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for userland/bio/oneios_bio_map.h (C11, ASan + UBSan).
 */
#include "oneios_bio_map.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void
test_abi_structs_and_ioctls(void)
{
	assert(sizeof(struct ob_bio_state) == 20u);
	assert(sizeof(struct ob_bio_auth_start) == 24u);
	assert(sizeof(struct ob_bio_face_match) == 28u);
	assert(sizeof(struct ob_bio_acquired) == 12u);
	assert(sizeof(struct ob_bio_match_ok) == 16u);
	assert(sizeof(struct ob_bio_match_fail) == 16u);
	assert(sizeof(struct ob_bio_lockout) == 12u);
	assert(sizeof(struct ob_bio_error) == 12u);
	assert(sizeof(struct ob_bio_event) == 32u);
	assert(sizeof(struct ob_bio_identity_blob_hdr) == 16u);
	assert(sizeof(struct ob_bio_identity_wire) == 104u);

	assert((uint32_t)OB_BIO_IOC_GET_STATE == 0x40144201u);
	assert((uint32_t)OB_BIO_IOC_AUTH_START == 0x80184202u);
	assert((uint32_t)OB_BIO_IOC_AUTH_CANCEL == 0x20004203u);
	assert((uint32_t)OB_BIO_IOC_FACE_MATCH == 0x801c4204u);
	assert((uint32_t)OB_BIO_IOC_GET_MODE == 0x40044205u);

	assert(strcmp(OB_BIO_DEV_PATH, "/dev/oneios-bio") == 0);
	assert(strcmp(OB_BIO_SYSCTL_MODE, "kern.oneios_bio_mode") == 0);
	assert(strcmp(OB_BIO_SYSCTL_STATE, "kern.oneios_bio_state") == 0);
}

static void
test_process_roles_and_modes(void)
{
	assert(ob_bio_classify_process(NULL) == OB_BIO_ROLE_INERT);
	assert(ob_bio_classify_process("") == OB_BIO_ROLE_INERT);
	assert(ob_bio_classify_process("MobileSafari") == OB_BIO_ROLE_INERT);
	assert(ob_bio_classify_process("mediaserverd") == OB_BIO_ROLE_INERT);
	assert(ob_bio_classify_process("biometrickitd_helper") == OB_BIO_ROLE_INERT);

	assert(ob_bio_classify_process("biometrickitd") == OB_BIO_ROLE_BIOMETRICKITD);
	assert(ob_bio_classify_process("/usr/libexec/biometrickitd") == OB_BIO_ROLE_BIOMETRICKITD);
	assert(ob_bio_classify_process("Preferences") == OB_BIO_ROLE_PREFERENCES);
	assert(ob_bio_classify_process("SpringBoard") == OB_BIO_ROLE_SPRINGBOARD);
	assert(ob_bio_classify_process("coreauthd") == OB_BIO_ROLE_COREAUTHD);

	assert(!ob_bio_mode_is_enabled(OB_BIO_MODE_OFF));
	assert(!ob_bio_mode_is_enabled(99u));
	assert(ob_bio_mode_is_enabled(OB_BIO_MODE_AUTO));
	assert(ob_bio_mode_is_enabled(OB_BIO_MODE_FP_ONLY));
	assert(ob_bio_mode_is_enabled(OB_BIO_MODE_FACE_ONLY));

	assert(!ob_bio_mode_allows_fp(OB_BIO_MODE_OFF));
	assert(ob_bio_mode_allows_fp(OB_BIO_MODE_AUTO));
	assert(ob_bio_mode_allows_fp(OB_BIO_MODE_FP_ONLY));
	assert(!ob_bio_mode_allows_fp(OB_BIO_MODE_FACE_ONLY));

	assert(!ob_bio_mode_allows_face(OB_BIO_MODE_OFF));
	assert(ob_bio_mode_allows_face(OB_BIO_MODE_AUTO));
	assert(!ob_bio_mode_allows_face(OB_BIO_MODE_FP_ONLY));
	assert(ob_bio_mode_allows_face(OB_BIO_MODE_FACE_ONLY));
}

static void
test_enrollment_state_machine(void)
{
	struct ob_bio_enroll_sm sm;
	ob_bio_enroll_init(&sm);
	assert(sm.active == 1u);
	assert(sm.completed == 0u);
	assert(sm.percentage == 0u);

	/* Low quality or NaN samples must be rejected. */
	int bin = -1;
	assert(!ob_bio_enroll_accept_face(&sm, 0.0f, 0.0f, 0.10f, &bin));
	assert(!ob_bio_enroll_accept_face(&sm, 0.0f, 0.0f, NAN, &bin));
	assert(sm.sample_count == 0u);

	/* Center pose fills bin 0 (12%). */
	assert(ob_bio_enroll_accept_face(&sm, 0.02f, -0.02f, 0.90f, &bin));
	assert(bin == 0);
	assert(sm.sample_count == 1u);
	assert(sm.percentage == 12u);

	/* Duplicate center pose is ignored so user must sweep head directions. */
	assert(!ob_bio_enroll_accept_face(&sm, 0.03f, 0.01f, 0.95f, &bin));
	assert(sm.sample_count == 1u);

	/* Sweep through all 7 outer ring sectors -> 100% completed. */
	const double two_pi = 6.28318530717958647692;
	for (int s = 0; s < 7; s++) {
		double ang = ((double)s + 0.5) * (two_pi / 7.0);
		float yaw = (float)(0.35 * cos(ang));
		float pitch = (float)(0.35 * sin(ang));
		assert(ob_bio_enroll_accept_face(&sm, yaw, pitch, 0.85f, &bin));
		assert(bin == 1 + s);
	}
	assert(sm.sample_count == 8u);
	assert(sm.percentage == 100u);
	assert(sm.completed == 1u);
	assert(sm.active == 0u);
	assert(!ob_bio_enroll_accept_face(&sm, 0.0f, 0.0f, 1.0f, &bin));

	/* Ultrasonic QFS4008 touch enrollment fallback: 4 touches reach 100%. */
	ob_bio_enroll_init(&sm);
	assert(ob_bio_enroll_accept_touch(&sm));
	assert(sm.percentage == 25u && !sm.completed);
	assert(ob_bio_enroll_accept_touch(&sm));
	assert(sm.percentage == 50u && !sm.completed);
	assert(ob_bio_enroll_accept_touch(&sm));
	assert(sm.percentage == 75u && !sm.completed);
	assert(ob_bio_enroll_accept_touch(&sm));
	assert(sm.percentage == 100u && sm.completed == 1u);
	assert(!ob_bio_enroll_accept_touch(&sm));
}

static void
test_matcher_and_lockout(void)
{
	const float e0[4] = { 1.0f, 0.0f, 0.0f, 0.0f };
	const float e1[4] = { 0.0f, 1.0f, 0.0f, 0.0f };
	const float *enrolled[2] = { e0, e1 };

	const float probe_good[4] = { 0.90f, 0.15f, 0.0f, 0.0f };
	const float probe_bad[4] = { 0.0f, 0.0f, 1.0f, 0.0f };

	float best = 99.0f;
	assert(ob_bio_min_distance(probe_good, enrolled, 2u, 4u, &best));
	assert(best > 0.17f && best < 0.19f); /* sqrt(0.1^2 + 0.15^2) = 0.18027 */
	assert(best <= OB_BIO_FACE_DIST_THRESHOLD);

	float bad_dist = 0.0f;
	assert(ob_bio_min_distance(probe_bad, enrolled, 2u, 4u, &bad_dist));
	assert(bad_dist > 1.40f);
	assert(bad_dist > OB_BIO_FACE_DIST_THRESHOLD);

	struct ob_bio_match_sm sm;
	ob_bio_match_init(&sm, 42u, 0u, 0u);
	bool matched = false;

	/* Single good frame MUST NOT accept (requires 2 consecutive hits). */
	assert(!ob_bio_match_eval_frame(&sm, 0.30f, 1000ULL, &matched));
	assert(!matched);
	assert(sm.consecutive_hits == 1u);

	/* A stale second frame (> 1500 ms later) resets streak instead of matching. */
	assert(!ob_bio_match_eval_frame(&sm, 0.30f, 2600ULL, &matched));
	assert(!matched);
	assert(sm.consecutive_hits == 1u);

	/* An intervening non-matching frame resets streak. */
	assert(!ob_bio_match_eval_frame(&sm, 0.80f, 2700ULL, &matched));
	assert(!matched);
	assert(sm.consecutive_hits == 0u);

	/* Two consecutive hits within 1.5 s match cleanly. */
	assert(!ob_bio_match_eval_frame(&sm, 0.40f, 3000ULL, &matched));
	assert(!matched);
	assert(ob_bio_match_eval_frame(&sm, 0.25f, 3250ULL, &matched));
	assert(matched);
	assert(fabsf(sm.best_distance - 0.25f) < 1e-6f);
	assert(ob_bio_distance_to_score_milli(0.25f) == 750u);
	assert(ob_bio_distance_to_score_milli(0.0f) == 1000u);
	assert(ob_bio_distance_to_score_milli(1.5f) == 0u);

	/* Lockout after 5 consecutive failed attempts. */
	ob_bio_match_init(&sm, 100u, 0u, 0u);
	bool locked_out = false;
	for (int i = 0; i < 4; i++) {
		ob_bio_match_record_attempt_fail(&sm, &locked_out);
		assert(!locked_out);
		assert(sm.lockout_state == 0u);
		ob_bio_match_init(&sm, (uint32_t)(101 + i), sm.consecutive_fails, sm.lockout_state);
	}
	ob_bio_match_record_attempt_fail(&sm, &locked_out);
	assert(locked_out);
	assert(sm.lockout_state == 1u);
	assert(sm.consecutive_fails == 5u);

	/* Locked out state blocks frame matching until passcode unlock resets it. */
	ob_bio_match_init(&sm, 105u, sm.consecutive_fails, sm.lockout_state);
	assert(sm.active == 0u);
	assert(!ob_bio_match_eval_frame(&sm, 0.10f, 5000ULL, &matched));
	assert(!matched);

	ob_bio_match_reset_lockout(&sm);
	assert(sm.lockout_state == 0u && sm.consecutive_fails == 0u);
}

static void
test_identity_persistence_and_acm_pkt(void)
{
	const uint8_t ent[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x07, 0x88,
		0x09, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
	};
	uint8_t uuid[16];
	ob_bio_uuidv4_from_entropy(uuid, ent);
	assert((uuid[6] & 0xf0u) == 0x40u); /* UUIDv4 */
	assert((uuid[8] & 0xc0u) == 0x80u); /* RFC 4122 variant */

	char uuid_str[37];
	ob_bio_uuid_format(uuid, uuid_str);
	assert(strlen(uuid_str) == 36u);
	assert(uuid_str[14] == '4');

	struct ob_bio_identity_record recs[2];
	ob_bio_identity_init_default(&recs[0], uuid, 1796750000LL, "Face ID");
	ob_bio_identity_init_default(&recs[1], uuid, 1796750100LL, "Alternate Appearance");
	recs[1].config.apple_pay_enabled = 1u;

	assert(recs[0].type == 2u);
	assert(recs[0].user_id == 501u);
	assert(recs[0].config.unlock_enabled == 1u);
	assert(recs[0].config.apple_pay_enabled == 0u);
	assert(recs[0].config.identification_enabled == 1u);
	assert(recs[0].config.safari_autofill_enabled == 1u);
	assert(recs[0].config.attention_detection_enabled == 0u);

	uint8_t blob[512];
	size_t blob_len = 0;
	assert(ob_bio_identities_serialize(recs, 2u, blob, sizeof(blob), &blob_len));
	assert(blob_len == 16u + 2u * 104u);

	struct ob_bio_identity_record decoded[2];
	size_t out_n = 0;
	assert(ob_bio_identities_deserialize(blob, blob_len, decoded, 2u, &out_n));
	assert(out_n == 2u);
	assert(memcmp(decoded[0].uuid, uuid, 16) == 0);
	assert(decoded[0].type == 2u && decoded[0].user_id == 501u);
	assert(strcmp(decoded[0].name, "Face ID") == 0);
	assert(decoded[0].config.unlock_enabled == 1u);
	assert(decoded[0].config.attention_detection_enabled == 0u);
	assert(strcmp(decoded[1].name, "Alternate Appearance") == 0);
	assert(decoded[1].config.apple_pay_enabled == 1u);

	/* Corrupt byte -> checksum rejection. */
	blob[blob_len - 5u] ^= 0xffu;
	assert(!ob_bio_identities_deserialize(blob, blob_len, decoded, 2u, &out_n));

	/* ACM 'DRCS' cmd=5 (AddCredential) type=3 (kAcmCredBiometryMatched) packet check. */
	uint8_t pkt[OB_BIO_ACM_ADD_CRED_PKT_LEN];
	ob_bio_build_acm_add_cred_pkt(ent, pkt);
	assert(pkt[0] == 'D' && pkt[1] == 'R' && pkt[2] == 'C' && pkt[3] == 'S');
	assert(pkt[4] == 5u);
	assert(memcmp(pkt + 8, ent, 16) == 0);
	assert(pkt[24] == 3u && pkt[25] == 0u && pkt[26] == 0u && pkt[27] == 0u);
	assert(pkt[52] == 0u && pkt[53] == 0u && pkt[54] == 0u && pkt[55] == 0u);
}

int
main(void)
{
	test_abi_structs_and_ioctls();
	test_process_roles_and_modes();
	test_enrollment_state_machine();
	test_matcher_and_lockout();
	test_identity_persistence_and_acm_pkt();
	printf("ok: userland/bio unit tests passed (ABI, roles, enroll SM, 2-frame matcher, lockout, BKIdentity, ACM DRCS)\n");
	return 0;
}
