/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for userland/cellvoice/cellvoice_map.h wire layouts,
 * 2056-byte struct ob_cell_ipc_frame encode/decode, gating, tel: dial
 * sanitization, and strict PII redaction.
 * Compile & run:
 *   cc -std=c11 -Wall -Wextra -Werror userland/cellvoice/tests/test_cellvoice.c -o /tmp/test_cellvoice && /tmp/test_cellvoice
 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../cellvoice_map.h"

static void
test_process_and_optin_gating(void)
{
	assert(cellvoice_classify_process("callservicesd") == CELLVOICE_PROCESS_CALLSERVICESD);
	assert(cellvoice_classify_process("MobilePhone") == CELLVOICE_PROCESS_MOBILEPHONE);
	assert(cellvoice_classify_process("SpringBoard") == CELLVOICE_PROCESS_IGNORE);
	assert(cellvoice_classify_process("Preferences") == CELLVOICE_PROCESS_IGNORE);
	assert(cellvoice_classify_process("backboardd") == CELLVOICE_PROCESS_IGNORE);
	assert(cellvoice_classify_process("imagent") == CELLVOICE_PROCESS_IGNORE);
	assert(cellvoice_classify_process(NULL) == CELLVOICE_PROCESS_IGNORE);

	/* Off by default when no opt-in signal is present */
	assert(!cellvoice_should_activate("serial=3", false, NULL));
	assert(!cellvoice_should_activate("oneios-cell-ui=1", false, "liboneios-cellui.dylib"));

	/* Opt-in via bootarg, DT flag, or DYLD_INSERT_LIBRARIES */
	assert(cellvoice_should_activate("serial=3 oneios-cell-voice=1", false, NULL));
	assert(cellvoice_should_activate("", true, NULL));
	assert(cellvoice_should_activate("", false, "/System/Library/Extensions/liboneios-cellvoice.dylib"));
	assert(cellvoice_should_activate("", false,
	    "/System/Library/Extensions/liboneios-cellui.dylib:/System/Library/Extensions/liboneios-cellvoice.dylib"));

	/* Kill switches always override any opt-in signal */
	assert(!cellvoice_should_activate("oneios-cell-voice=0", true, "liboneios-cellvoice.dylib"));
	assert(!cellvoice_should_activate("oneios-cell=0 oneios-cell-voice=1", true, "liboneios-cellvoice.dylib"));

	/* Silent test flag */
	assert(!cellvoice_silent_test_requested("oneios-cell-voice=1"));
	assert(cellvoice_silent_test_requested("oneios-cell-voice=1 oneios-cell-voice-silent=1"));
}

static void
test_wire_layouts_and_command_builders(void)
{
	assert(ONEIOS_CH_CELL == 9u);
	assert(OB_CELL_IPC_MAX_PAYLOAD == 2048u);
	assert(OB_CELL_VOICE_ADDR_MAX == 64u);
	assert(OB_CELL_VOICE_CMD == 8u);
	assert(OB_CELL_VOICE_EVENT == 9u);
	assert(OB_CELL_VOICE_IMS_STATUS == 10u);

	assert(sizeof(struct ob_cell_voice_cmd) == 76u);
	assert(offsetof(struct ob_cell_voice_cmd, seq) == 0u);
	assert(offsetof(struct ob_cell_voice_cmd, call_id) == 4u);
	assert(offsetof(struct ob_cell_voice_cmd, op) == 8u);
	assert(offsetof(struct ob_cell_voice_cmd, slot) == 9u);
	assert(offsetof(struct ob_cell_voice_cmd, flags) == 10u);
	assert(offsetof(struct ob_cell_voice_cmd, dtmf) == 11u);
	assert(offsetof(struct ob_cell_voice_cmd, addr) == 12u);

	assert(sizeof(struct ob_cell_voice_event) == 80u);
	assert(offsetof(struct ob_cell_voice_event, seq) == 0u);
	assert(offsetof(struct ob_cell_voice_event, call_id) == 4u);
	assert(offsetof(struct ob_cell_voice_event, state) == 8u);
	assert(offsetof(struct ob_cell_voice_event, direction) == 9u);
	assert(offsetof(struct ob_cell_voice_event, transport) == 10u);
	assert(offsetof(struct ob_cell_voice_event, cause) == 11u);
	assert(offsetof(struct ob_cell_voice_event, sip_code) == 12u);
	assert(offsetof(struct ob_cell_voice_event, addr) == 16u);

	assert(sizeof(struct ob_cell_voice_ims_status) == 80u);
	assert(offsetof(struct ob_cell_voice_ims_status, version) == 0u);
	assert(offsetof(struct ob_cell_voice_ims_status, flags) == 4u);
	assert(offsetof(struct ob_cell_voice_ims_status, reg_sip_code) == 8u);
	assert(offsetof(struct ob_cell_voice_ims_status, reg_state) == 12u);
	assert(offsetof(struct ob_cell_voice_ims_status, slot) == 13u);
	assert(offsetof(struct ob_cell_voice_ims_status, codec) == 14u);
	assert(offsetof(struct ob_cell_voice_ims_status, reserved) == 15u);
	assert(offsetof(struct ob_cell_voice_ims_status, pcscf) == 16u);

	assert(sizeof(struct ob_cell_ipc_frame) == 2056u);
	assert(offsetof(struct ob_cell_ipc_frame, msg_type) == 0u);
	assert(offsetof(struct ob_cell_ipc_frame, payload_len) == 4u);
	assert(offsetof(struct ob_cell_ipc_frame, payload) == 8u);

	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_CMD) == 76u);
	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_EVENT) == 80u);
	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_IMS_STATUS) == 80u);

	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_dial(&cmd, 7u, 3u, 1u, true, "tel:+1 (555) 234-5678?foo=bar");
	assert(cmd.seq == 7u);
	assert(cmd.call_id == 3u);
	assert(cmd.op == OB_CELL_VOICE_OP_DIAL);
	assert(cmd.slot == 1u);
	assert((cmd.flags & OB_CELL_VOICE_FLAG_SILENT_TEST) != 0u);
	assert(strcmp(cmd.addr, "+1555234-5678") == 0);

	/* Dial scheme variants & truncation */
	char extracted[64];
	assert(cellvoice_extract_dial_addr("  tel://+15559876543;ext=9", extracted, sizeof(extracted)) > 0u);
	assert(strcmp(extracted, "+15559876543") == 0);
	assert(cellvoice_extract_dial_addr("telprompt://611", extracted, sizeof(extracted)) == 3u);
	assert(strcmp(extracted, "611") == 0);
	assert(cellvoice_extract_dial_addr(NULL, extracted, sizeof(extracted)) == 0u);

	char redacted[48];
	cellvoice_redact_addr(cmd.addr, redacted, sizeof(redacted));
	assert(strstr(redacted, "555234") == NULL);
	assert(strstr(redacted, "len=") != NULL);

	struct ob_cell_voice_cmd dtmf;
	cellvoice_cmd_init_op(&dtmf, 8u, 3u, OB_CELL_VOICE_OP_DTMF, 1u, OB_CELL_VOICE_FLAG_SILENT_TEST, (uint8_t)'#');
	assert(dtmf.op == OB_CELL_VOICE_OP_DTMF);
	assert(dtmf.dtmf == (uint8_t)'#');

	/* Frame packing for OB_CELL_VOICE_CMD (2056-byte struct ob_cell_ipc_frame) */
	struct ob_cell_ipc_frame frame;
	memset(&frame, 0xaa, sizeof(frame));
	assert(cellvoice_pack_cmd_frame(&frame, &cmd));
	assert(frame.msg_type == OB_CELL_VOICE_CMD);
	assert(frame.payload_len == sizeof(struct ob_cell_voice_cmd));
	struct ob_cell_voice_cmd unpacked_cmd;
	memcpy(&unpacked_cmd, frame.payload, sizeof(unpacked_cmd));
	assert(memcmp(&unpacked_cmd, &cmd, sizeof(cmd)) == 0);
	for (size_t i = sizeof(struct ob_cell_voice_cmd); i < OB_CELL_IPC_MAX_PAYLOAD; i++) {
		assert(frame.payload[i] == 0u);
	}

	/* Non-NUL addr and out-of-range slot are sanitized when packed */
	struct ob_cell_voice_cmd dirty_cmd;
	memset(&dirty_cmd, 0, sizeof(dirty_cmd));
	dirty_cmd.seq = 15u;
	dirty_cmd.call_id = 2u;
	dirty_cmd.op = OB_CELL_VOICE_OP_DIAL;
	dirty_cmd.slot = 9u;
	memset(dirty_cmd.addr, '9', sizeof(dirty_cmd.addr));
	assert(cellvoice_pack_cmd_frame(&frame, &dirty_cmd));
	memcpy(&unpacked_cmd, frame.payload, sizeof(unpacked_cmd));
	assert(unpacked_cmd.slot == 0u);
	assert(unpacked_cmd.addr[OB_CELL_ADDR_MAX - 1u] == '\0');

	/* Convenience pack wrappers */
	assert(cellvoice_pack_dial_frame(&frame, 21u, 9u, 2u, true, "telprompt:+15550109999"));
	assert(frame.msg_type == OB_CELL_VOICE_CMD && frame.payload_len == 76u);
	memcpy(&unpacked_cmd, frame.payload, sizeof(unpacked_cmd));
	assert(unpacked_cmd.seq == 21u && unpacked_cmd.call_id == 9u && unpacked_cmd.slot == 2u);
	assert(unpacked_cmd.op == OB_CELL_VOICE_OP_DIAL);
	assert((unpacked_cmd.flags & OB_CELL_VOICE_FLAG_SILENT_TEST) != 0u);
	assert(strcmp(unpacked_cmd.addr, "+15550109999") == 0);

	assert(cellvoice_pack_op_frame(
	    &frame, 22u, 9u, OB_CELL_VOICE_OP_MUTE, 1u, OB_CELL_VOICE_FLAG_MUTED, 1u));
	assert(frame.msg_type == OB_CELL_VOICE_CMD && frame.payload_len == 76u);
	memcpy(&unpacked_cmd, frame.payload, sizeof(unpacked_cmd));
	assert(unpacked_cmd.seq == 22u && unpacked_cmd.op == OB_CELL_VOICE_OP_MUTE);
	assert((unpacked_cmd.flags & OB_CELL_VOICE_FLAG_MUTED) != 0u && unpacked_cmd.dtmf == 1u);

	/* Reject NULL arguments */
	assert(!cellvoice_pack_cmd_frame(NULL, &cmd));
	assert(!cellvoice_pack_cmd_frame(&frame, NULL));
	assert(!cellvoice_pack_dial_frame(NULL, 1u, 1u, 1u, false, "+1555"));
	assert(!cellvoice_pack_op_frame(NULL, 1u, 0u, OB_CELL_VOICE_OP_IMS_PROBE, 1u, 0u, 0u));
}

static void
test_event_and_ims_decoding_and_callkit_mapping(void)
{
	struct ob_cell_event_wire_check {
		struct ob_cell_ipc_frame frame;
	} w;
	struct ob_cell_voice_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.seq = 12u;
	ev.call_id = 4u;
	ev.state = OB_CELL_CALL_ACTIVE;
	ev.direction = OB_CELL_DIR_OUT;
	ev.transport = OB_CELL_VOICE_TRANSPORT_VOLTE_IMS;
	ev.cause = 0u;
	ev.sip_code = 200;
	snprintf(ev.addr, sizeof(ev.addr), "+15550001111");

	struct ob_cell_voice_event decoded;
	assert(!cellvoice_decode_event((const uint8_t *)&ev, sizeof(ev) - 1u, &decoded));
	assert(cellvoice_decode_event((const uint8_t *)&ev, sizeof(ev), &decoded));
	assert(decoded.call_id == 4u);
	assert(decoded.state == OB_CELL_CALL_ACTIVE);
	assert(decoded.transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS);
	assert(strcmp(decoded.addr, "+15550001111") == 0);

	/* Unpack OB_CELL_VOICE_EVENT from struct ob_cell_ipc_frame */
	memset(&w.frame, 0, sizeof(w.frame));
	w.frame.msg_type = OB_CELL_VOICE_EVENT;
	w.frame.payload_len = (uint32_t)sizeof(ev);
	memcpy(w.frame.payload, &ev, sizeof(ev));
	/* Force unterminated wire addr to verify NUL-termination clamp */
	memset(w.frame.payload + offsetof(struct ob_cell_voice_event, addr), '5', OB_CELL_ADDR_MAX);
	memset(&decoded, 0, sizeof(decoded));
	assert(cellvoice_unpack_event(&w.frame, &decoded));
	assert(decoded.seq == 12u && decoded.call_id == 4u && decoded.sip_code == 200);
	assert(decoded.addr[OB_CELL_ADDR_MAX - 1u] == '\0');

	/* Reject wrong msg_type / payload_len / NULL */
	w.frame.msg_type = OB_CELL_VOICE_IMS_STATUS;
	assert(!cellvoice_unpack_event(&w.frame, &decoded));
	w.frame.msg_type = OB_CELL_VOICE_EVENT;
	w.frame.payload_len = (uint32_t)sizeof(ev) - 1u;
	assert(!cellvoice_unpack_event(&w.frame, &decoded));
	w.frame.payload_len = (uint32_t)sizeof(ev) + 1u;
	assert(!cellvoice_unpack_event(&w.frame, &decoded));
	assert(!cellvoice_unpack_event(NULL, &decoded));
	assert(!cellvoice_unpack_event(&w.frame, NULL));

	struct ob_cell_voice_ims_status st;
	memset(&st, 0, sizeof(st));
	st.version = OB_CELL_IMS_PROTO_VERSION;
	st.flags = OB_CELL_IMS_FLAG_PDN_UP | OB_CELL_IMS_FLAG_IPSEC_READY | OB_CELL_IMS_FLAG_VOLTE_CAPABLE;
	st.reg_sip_code = 200;
	st.reg_state = OB_CELL_IMS_REGISTERED;
	st.slot = 1u;
	st.codec = 1u;
	snprintf(st.pcscf, sizeof(st.pcscf), "2001:1890:1001:2::1");

	struct ob_cell_voice_ims_status dec_st;
	assert(!cellvoice_decode_ims_status((const uint8_t *)&st, sizeof(st) - 1u, &dec_st));
	assert(cellvoice_decode_ims_status((const uint8_t *)&st, sizeof(st), &dec_st));
	assert(dec_st.reg_state == OB_CELL_IMS_REGISTERED);
	assert(strcmp(dec_st.pcscf, "2001:1890:1001:2::1") == 0);

	/* Unpack OB_CELL_VOICE_IMS_STATUS from struct ob_cell_ipc_frame */
	memset(&w.frame, 0, sizeof(w.frame));
	w.frame.msg_type = OB_CELL_VOICE_IMS_STATUS;
	w.frame.payload_len = (uint32_t)sizeof(st);
	memcpy(w.frame.payload, &st, sizeof(st));
	memset(&dec_st, 0, sizeof(dec_st));
	assert(cellvoice_unpack_ims_status(&w.frame, &dec_st));
	assert(dec_st.version == OB_CELL_IMS_PROTO_VERSION);
	assert(dec_st.reg_sip_code == 200 && dec_st.reg_state == OB_CELL_IMS_REGISTERED);
	assert(dec_st.slot == 1u && dec_st.codec == 1u);
	assert(strcmp(dec_st.pcscf, "2001:1890:1001:2::1") == 0);

	/* Unterminated pcscf gets NUL-terminated */
	memset(w.frame.payload + offsetof(struct ob_cell_voice_ims_status, pcscf), 'f', OB_CELL_ADDR_MAX);
	assert(cellvoice_unpack_ims_status(&w.frame, &dec_st));
	assert(dec_st.pcscf[OB_CELL_ADDR_MAX - 1u] == '\0');

	/* Reject wrong msg_type / payload_len / NULL */
	w.frame.msg_type = OB_CELL_VOICE_EVENT;
	assert(!cellvoice_unpack_ims_status(&w.frame, &dec_st));
	w.frame.msg_type = OB_CELL_VOICE_IMS_STATUS;
	w.frame.payload_len = 0u;
	assert(!cellvoice_unpack_ims_status(&w.frame, &dec_st));
	assert(!cellvoice_unpack_ims_status(NULL, &dec_st));
	assert(!cellvoice_unpack_ims_status(&w.frame, NULL));

	/* Reject wrong proc / empty addr / CallKit controller vs native disconnect helpers */
	assert(!cellvoice_should_use_call_controller(CELLVOICE_PROCESS_CALLSERVICESD));
	assert(cellvoice_should_use_call_controller(CELLVOICE_PROCESS_MOBILEPHONE));
	assert(cellvoice_should_use_call_controller(CELLVOICE_PROCESS_IGNORE));
	assert(cellvoice_should_forward_native_disconnect());
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_FAILED, 503) == 1L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_FAILED, 408) == 3L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_FAILED, 0) == 1L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 408) == 3L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 480) == 3L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 403) == 1L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 486) == 1L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 200) == 2L);
	assert(cellvoice_cx_ended_reason(OB_CELL_CALL_ENDED, 0) == 2L);

	/* Terminal OB_CELL_CALL_ENDED / OB_CELL_CALL_FAILED unpack and hangup op frame */
	memset(&ev, 0, sizeof(ev));
	ev.seq = 99u;
	ev.call_id = 1u;
	ev.state = OB_CELL_CALL_ENDED;
	ev.sip_code = 200;
	memset(&w.frame, 0, sizeof(w.frame));
	w.frame.msg_type = OB_CELL_VOICE_EVENT;
	w.frame.payload_len = (uint32_t)sizeof(ev);
	memcpy(w.frame.payload, &ev, sizeof(ev));
	assert(cellvoice_unpack_event(&w.frame, &decoded));
	assert(decoded.state == OB_CELL_CALL_ENDED && decoded.call_id == 1u);

	ev.state = OB_CELL_CALL_FAILED;
	ev.sip_code = 503;
	memcpy(w.frame.payload, &ev, sizeof(ev));
	assert(cellvoice_unpack_event(&w.frame, &decoded));
	assert(decoded.state == OB_CELL_CALL_FAILED && decoded.sip_code == 503);

	assert(cellvoice_pack_op_frame(&w.frame, 100u, 0u, OB_CELL_VOICE_OP_HANGUP, 1u, 0u, 0u));
	struct ob_cell_voice_cmd hangup_cmd;
	memcpy(&hangup_cmd, w.frame.payload, sizeof(hangup_cmd));
	assert(hangup_cmd.op == OB_CELL_VOICE_OP_HANGUP && hangup_cmd.call_id == 0u);

	/* Audio route mapping for CallKit / TelephonyUtilities speaker routing */
	assert(OB_CELL_AUDIO_ROUTE_EARPIECE == 0u);
	assert(OB_CELL_AUDIO_ROUTE_SPEAKER == 1u);
	assert(OB_CELL_AUDIO_ROUTE_BLUETOOTH == 2u);
	assert(cellvoice_map_tu_route_flags(0, 0) == OB_CELL_AUDIO_ROUTE_EARPIECE);
	assert(cellvoice_map_tu_route_flags(1, 0) == OB_CELL_AUDIO_ROUTE_SPEAKER);
	assert(cellvoice_map_tu_route_flags(0, 1) == OB_CELL_AUDIO_ROUTE_BLUETOOTH);
	assert(cellvoice_map_tu_route_flags(1, 1) == OB_CELL_AUDIO_ROUTE_BLUETOOTH);
	assert(cellvoice_should_send_audio_route(false));
	assert(!cellvoice_should_send_audio_route(true));
}

struct test_call_snapshot_guard {
	char upi[64];
	bool has_last_call;
	bool disconnected_broadcasted;
};

static bool
test_guard_disconnect_with_upi(struct test_call_snapshot_guard *g, const char *fallback_upi, char *out_upi, size_t cap)
{
	out_upi[0] = '\0';
	const char *clean = (fallback_upi && fallback_upi[0] != '\0') ? fallback_upi : NULL;
	bool dismissed = false;
	if (g->has_last_call) {
		bool same_or_wildcard =
		    (!clean || g->upi[0] == '\0' || strcmp(g->upi, clean) == 0);
		if (same_or_wildcard) {
			bool filled_new_upi = (g->upi[0] == '\0' && clean != NULL);
			if (filled_new_upi) {
				snprintf(g->upi, sizeof(g->upi), "%s", clean);
			}
			dismissed = (g->disconnected_broadcasted && !filled_new_upi);
			g->disconnected_broadcasted = true;
		} else {
			snprintf(g->upi, sizeof(g->upi), "%s", clean);
			g->disconnected_broadcasted = true;
			dismissed = false;
		}
	} else if (clean) {
		g->has_last_call = true;
		snprintf(g->upi, sizeof(g->upi), "%s", clean);
		g->disconnected_broadcasted = true;
		dismissed = false;
	}
	if (g->has_last_call && g->upi[0] != '\0') {
		snprintf(out_upi, cap, "%s", g->upi);
	}
	return !dismissed;
}

static const char *
test_skip_objc_qualifiers(const char *enc)
{
	if (!enc) {
		return NULL;
	}
	while (*enc == 'r' || *enc == 'n' || *enc == 'N' || *enc == 'o' || *enc == 'O' || *enc == 'R' ||
	       *enc == 'V') {
		enc++;
	}
	return enc;
}

static int
test_map_call_state_to_tu_status(uint8_t ob_state)
{
	if (ob_state == OB_CELL_CALL_ALERTING) {
		return 3; /* Sending */
	}
	if (ob_state == OB_CELL_CALL_ACTIVE) {
		return 1; /* Active */
	}
	if (ob_state == OB_CELL_CALL_ENDED || ob_state == OB_CELL_CALL_FAILED) {
		return 6; /* Disconnected */
	}
	return 0;
}

static void
test_live_call_state_transitions_and_disconnect_idempotency(void)
{
	/* Verify full outgoing VoLTE lifecycle wire decode + TUCallStatus mapping */
	const uint8_t states[] = {
		OB_CELL_CALL_ALERTING,
		OB_CELL_CALL_ACTIVE,
		OB_CELL_CALL_ENDED,
		OB_CELL_CALL_FAILED,
	};
	const int expected_tu[] = { 3, 1, 6, 6 };

	for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
		struct ob_cell_voice_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.seq = (uint32_t)(10u + i);
		ev.call_id = 1u;
		ev.state = states[i];
		ev.direction = OB_CELL_DIR_OUT;
		ev.transport = OB_CELL_VOICE_TRANSPORT_VOLTE_IMS;
		ev.sip_code = (states[i] == OB_CELL_CALL_FAILED) ? 503 : 200;

		struct ob_cell_ipc_frame frame;
		memset(&frame, 0, sizeof(frame));
		frame.msg_type = OB_CELL_VOICE_EVENT;
		frame.payload_len = (uint32_t)sizeof(ev);
		memcpy(frame.payload, &ev, sizeof(ev));

		struct ob_cell_voice_event dec;
		assert(cellvoice_unpack_event(&frame, &dec));
		assert(dec.state == states[i]);
		assert(dec.direction == OB_CELL_DIR_OUT);
		assert(dec.transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS);
		assert(test_map_call_state_to_tu_status(dec.state) == expected_tu[i]);
	}

	/* Verify ObjC type-encoding qualifier skipping for 27.x TUProxyCall / XPC signatures */
	assert(test_skip_objc_qualifiers("Vv32@0:8@16@24")[0] == 'v');
	assert(test_skip_objc_qualifiers("O@")[0] == '@');
	assert(test_skip_objc_qualifiers("v20@0:8i16")[0] == 'v');
	assert(test_skip_objc_qualifiers("v20@0:8B16")[0] == 'v');
	assert(test_skip_objc_qualifiers("@24@0:8@16")[0] == '@');

	/* Verify lastCall UPI preservation, fallback fill, and double-dismissal guard */
	struct test_call_snapshot_guard guard;
	memset(&guard, 0, sizeof(guard));
	guard.has_last_call = true;
	snprintf(guard.upi, sizeof(guard.upi), "test-upi-0001");
	guard.disconnected_broadcasted = false;

	char resolved[64];
	/* First disconnect uses captured UPI and broadcasts */
	assert(test_guard_disconnect_with_upi(&guard, NULL, resolved, sizeof(resolved)));
	assert(strcmp(resolved, "test-upi-0001") == 0);
	/* Follow-up disconnect for same UPI is suppressed */
	assert(!test_guard_disconnect_with_upi(&guard, "test-upi-0001", resolved, sizeof(resolved)));
	/* Follow-up disconnect without UPI is also suppressed */
	assert(!test_guard_disconnect_with_upi(&guard, NULL, resolved, sizeof(resolved)));
	/* A different UPI starts a fresh dismissal */
	assert(test_guard_disconnect_with_upi(&guard, "test-upi-0002", resolved, sizeof(resolved)));
	assert(strcmp(resolved, "test-upi-0002") == 0);

	/* When captured UPI was empty, passed UPI fills it in even after remote-end */
	memset(&guard, 0, sizeof(guard));
	guard.has_last_call = true;
	guard.disconnected_broadcasted = true;
	assert(test_guard_disconnect_with_upi(&guard, "test-upi-0003", resolved, sizeof(resolved)));
	assert(strcmp(resolved, "test-upi-0003") == 0);
	assert(!test_guard_disconnect_with_upi(&guard, "test-upi-0003", resolved, sizeof(resolved)));
}

static char *
test_read_cellvoice_objc_source(void)
{
	char path_buf[1024];
	const char *candidates[4] = { NULL, "userland/cellvoice/OneiOSCellVoice.m", "OneiOSCellVoice.m", NULL };
	const char *suffix = strstr(__FILE__, "tests/test_cellvoice.c");
	if (suffix) {
		size_t prefix_len = (size_t)(suffix - __FILE__);
		if (prefix_len + strlen("OneiOSCellVoice.m") + 1u < sizeof(path_buf)) {
			memcpy(path_buf, __FILE__, prefix_len);
			memcpy(path_buf + prefix_len, "OneiOSCellVoice.m", strlen("OneiOSCellVoice.m") + 1u);
			candidates[0] = path_buf;
		}
	}

	FILE *fp = NULL;
	for (size_t i = 0; candidates[i] != NULL; i++) {
		fp = fopen(candidates[i], "rb");
		if (fp) {
			break;
		}
	}
	assert(fp != NULL);
	assert(fseek(fp, 0, SEEK_END) == 0);
	long sz = ftell(fp);
	assert(sz > 0);
	assert(fseek(fp, 0, SEEK_SET) == 0);
	char *buf = (char *)malloc((size_t)sz + 1u);
	assert(buf != NULL);
	size_t n = fread(buf, 1u, (size_t)sz, fp);
	assert(n == (size_t)sz);
	buf[n] = '\0';
	fclose(fp);
	return buf;
}

struct test_csd_client {
	bool is_remote;
	bool has_target;
	bool notified;
};

static void
test_broadcast_remote_only(struct test_csd_client *clients,
                           size_t count,
                           unsigned int *local_out,
                           unsigned int *remote_out)
{
	unsigned int local_count = 0u;
	unsigned int remote_count = 0u;
	for (size_t i = 0; i < count; i++) {
		if (!clients[i].is_remote) {
			continue;
		}
		if (clients[i].has_target) {
			clients[i].notified = true;
			remote_count++;
		}
	}
	*local_out = local_count;
	*remote_out = remote_count;
}

static void
test_csd_remote_client_broadcast_filter(void)
{
	/* Boot 19 mixed case: 1 local CSDClient + 17 remote XPC clients -> local skipped, 17 remote notified */
	struct test_csd_client mixed[18];
	memset(mixed, 0, sizeof(mixed));
	mixed[0].is_remote = false;
	mixed[0].has_target = true;
	for (size_t i = 1; i < 18; i++) {
		mixed[i].is_remote = true;
		mixed[i].has_target = true;
	}
	unsigned int local_count = 99u;
	unsigned int remote_count = 99u;
	test_broadcast_remote_only(mixed, 18u, &local_count, &remote_count);
	assert(local_count == 0u);
	assert(remote_count == 17u);
	assert(!mixed[0].notified);
	for (size_t i = 1; i < 18; i++) {
		assert(mixed[i].notified);
	}

	/* Local-only case: 2 local clients, 0 remote -> neither notified */
	struct test_csd_client local_only[2] = {
		{ .is_remote = false, .has_target = true, .notified = false },
		{ .is_remote = false, .has_target = true, .notified = false },
	};
	test_broadcast_remote_only(local_only, 2u, &local_count, &remote_count);
	assert(local_count == 0u);
	assert(remote_count == 0u);
	assert(!local_only[0].notified && !local_only[1].notified);

	/* Mixed with missing target on a remote client -> only remote clients with targets notified */
	struct test_csd_client partial[4] = {
		{ .is_remote = false, .has_target = true, .notified = false },
		{ .is_remote = true, .has_target = false, .notified = false },
		{ .is_remote = true, .has_target = true, .notified = false },
		{ .is_remote = false, .has_target = false, .notified = false },
	};
	test_broadcast_remote_only(partial, 4u, &local_count, &remote_count);
	assert(local_count == 0u);
	assert(remote_count == 1u);
	assert(!partial[0].notified);
	assert(!partial[1].notified);
	assert(partial[2].notified);
	assert(!partial[3].notified);
}

static void
test_cellvoice_objc_broadcast_invariants(void)
{
	char *src = test_read_cellvoice_objc_source();

	/* Fixed 2-arg void dialWithRequest:displayContext: signature */
	assert(strstr(src, "DialReqVoidReplyIMP orig_csd_dial_display") != NULL);
	assert(strstr(src, "hook_csd_dial_display(id self_obj, SEL _cmd, id req, id ctx)") != NULL);
	assert(strstr(src, "DialReqWithCompIMP orig_csd_dial_display") == NULL);

	/* Live TUProxyCall 2-arg broadcast & objectForBlock invariants */
	assert(strstr(src, "csd_broadcast_calls_update(") != NULL);
	assert(strstr(src, "handleCurrentCallsChanged:callDisconnected:") != NULL);
	assert(strstr(src, "void (^blk)(id, id) = ^(id client, id object)") != NULL);
	assert(strstr(src, "\"objectForBlock\"") != NULL);
	assert(strstr(src, "\"oneios-cellvoice: broadcast calls=%lu disc=%d local=%u remote=%u\"") != NULL);

	/* Local CSDClient filtering: never increment localCount or notify !isRemote clients */
	assert(strstr(src, "localCount++") == NULL);
	const char *fn_start = strstr(src, "csd_broadcast_to_manager_on_queue(");
	const char *fn_end = fn_start ? strstr(fn_start, "csd_broadcast_calls_update(") : NULL;
	assert(fn_start != NULL && fn_end != NULL && fn_start < fn_end);

	const char *blk_start = strstr(fn_start, "void (^blk)(id, id) = ^(id client, id object)");
	assert(blk_start != NULL && blk_start < fn_end);
	const char *blk_guard = strstr(blk_start, "if (!csd_client_is_remote(client))");
	const char *blk_notify = strstr(blk_start, "csd_notify_client_calls_update(");
	assert(blk_guard != NULL && blk_notify != NULL && blk_guard < blk_notify && blk_notify < fn_end);

	const char *loop_start = strstr(fn_start, "for (id client in snapshot)");
	assert(loop_start != NULL && loop_start < fn_end);
	const char *loop_guard = strstr(loop_start, "if (!csd_client_is_remote(client))");
	const char *loop_notify = strstr(loop_start, "csd_notify_client_calls_update(");
	assert(loop_guard != NULL && loop_notify != NULL && loop_guard < loop_notify && loop_notify < fn_end);

	/* Removed buggy 1-arg selector, [client object] read, and bare provisional reset */
	assert(strstr(src, "csd_broadcast_empty_calls") == NULL);
	assert(strstr(src, "@\"handleCurrentCallsChanged:\"") == NULL);
	assert(strstr(src, "NSSelectorFromString(@\"object\")") == NULL);
	assert(strstr(src, "[client object]") == NULL);
	assert(strstr(src, "resetCallProvisionalStates") == NULL);

	/* Required 27.x TUProxyCall builder selectors */
	assert(strstr(src, "initWithUniqueProxyIdentifier:") != NULL);
	assert(strstr(src, "\"setCallStatus:\"") != NULL);
	assert(strstr(src, "\"setDisconnectedReason:\"") != NULL);
	assert(strstr(src, "\"setOutgoing:\"") != NULL);
	assert(strstr(src, "\"setHostedOnCurrentDevice:\"") != NULL);
	assert(strstr(src, "\"setEndpointOnCurrentDevice:\"") != NULL);
	assert(strstr(src, "\"setHandle:\"") != NULL);
	assert(strstr(src, "\"setProvider:\"") != NULL);
	assert(strstr(src, "\"setDisplayContext:\"") != NULL);
	assert(strstr(src, "\"setDateStartedConnecting:\"") != NULL);
	assert(strstr(src, "\"setDateConnected:\"") != NULL);
	assert(strstr(src, "\"setDateEnded:\"") != NULL);

	/* 480 / OB_CELL_CALL_FAILED disconnectedReason mapping & synthetic Receiver/Speaker routes */
	assert(strstr(src, "ONEIOS_TU_DISCONNECTED_REASON_CALL_FAILED = 14") != NULL);
	assert(strstr(src, "cellvoice_tu_disconnected_reason(") != NULL);
	assert(strstr(src, "ONEIOS_ROUTE_UID_RECEIVER") != NULL);
	assert(strstr(src, "ONEIOS_ROUTE_UID_SPEAKER") != NULL);
	assert(strstr(src, "TUMutableRoute") != NULL);
	assert(strstr(src, "\"setReceiver:\"") != NULL);
	assert(strstr(src, "\"setSpeaker:\"") != NULL);
	assert(strstr(src, "\"setDefaultRoute:\"") != NULL);
	assert(strstr(src, "\"setCurrentlyPicked:\"") != NULL);
	assert(strstr(src, "localRoutesByUniqueIdentifier:") != NULL);
	assert(strstr(src, "pickLocalRouteWithUniqueIdentifier:shouldWaitUntilAvailable:routeSelectionProvenance:") != NULL);
	assert(strstr(src, "handleLocalRoutesByUniqueIdentifierUpdated:") != NULL);

	/* Route broadcast must preserve remote-only !csd_client_is_remote filtering */
	const char *rfn_start = strstr(src, "csd_broadcast_routes_to_manager_on_queue(");
	const char *rfn_end = rfn_start ? strstr(rfn_start, "csd_broadcast_local_routes_update(") : NULL;
	assert(rfn_start != NULL && rfn_end != NULL && rfn_start < rfn_end);
	const char *rblk_guard = strstr(rfn_start, "if (!csd_client_is_remote(client))");
	const char *rblk_notify = strstr(rfn_start, "csd_notify_client_routes_update(");
	assert(rblk_guard != NULL && rblk_notify != NULL && rblk_guard < rblk_notify && rblk_notify < rfn_end);

	/* Audio route selection must mark active/dialing/alerting calls audioRouted = YES and preserve user route */
	assert(strstr(src, "g_audio_route_user_selected") != NULL);
	const char *impl_start = strstr(src, "@implementation OneiOSCallVoiceBridge");
	assert(impl_start != NULL);
	const char *mark_fn = strstr(impl_start, "- (uint32_t)markActiveCallsAudioRoutedLocked");
	const char *sel_start = strstr(impl_start, "- (void)selectAudioRoute:(uint8_t)route");
	const char *req_start = strstr(impl_start, "- (void)requestAudioRoute:(uint8_t)route");
	const char *req_end = req_start ? strstr(req_start, "- (BOOL)requestHangupAll") : NULL;
	assert(mark_fn != NULL && sel_start != NULL && req_start != NULL && req_end != NULL);
	assert(mark_fn < sel_start && sel_start < req_start && req_start < req_end);
	const char *mark_set = strstr(mark_fn, "rec.audioRouted = YES;");
	assert(mark_set != NULL && mark_set < sel_start);
	const char *sel_mark = strstr(sel_start, "markActiveCallsAudioRoutedLocked");
	assert(sel_mark != NULL && sel_mark < req_start);
	const char *req_mark = strstr(req_start, "markActiveCallsAudioRoutedLocked");
	assert(req_mark != NULL && req_mark < req_end);

	const char *ev_route_start = strstr(src, "if (ev->state == OB_CELL_CALL_ALERTING || ev->state == OB_CELL_CALL_ACTIVE)");
	const char *ev_route_end = ev_route_start ? strstr(ev_route_start, "if (ev->state == OB_CELL_CALL_ALERTING &&") : NULL;
	assert(ev_route_start != NULL && ev_route_end != NULL && ev_route_start < ev_route_end);
	assert(strstr(ev_route_start, "g_audio_route_user_selected") != NULL);
	assert(strstr(ev_route_start, "g_audio_route_user_selected") < ev_route_end);
	assert(strstr(ev_route_start, "atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE)") == NULL ||
	       strstr(ev_route_start, "atomic_store(&g_audio_route, OB_CELL_AUDIO_ROUTE_EARPIECE)") > ev_route_end);

	free(src);
}

struct test_route_call_rec {
	uint32_t call_id;
	uint8_t state;
	bool audio_routed;
};

struct test_route_state {
	uint8_t current_route;
	bool user_selected;
	struct test_route_call_rec calls[2];
	size_t call_count;
};

static bool
test_state_is_live(uint8_t state)
{
	return state == OB_CELL_CALL_DIALING || state == OB_CELL_CALL_ALERTING || state == OB_CELL_CALL_ACTIVE ||
	    state == OB_CELL_CALL_INCOMING || state == OB_CELL_CALL_HOLDING;
}

static void
test_route_select(struct test_route_state *st, uint8_t route)
{
	st->current_route = route;
	st->user_selected = true;
	for (size_t i = 0; i < st->call_count; i++) {
		if (test_state_is_live(st->calls[i].state)) {
			st->calls[i].audio_routed = true;
		}
	}
}

static void
test_route_on_event(struct test_route_state *st, uint32_t call_id, uint8_t state)
{
	for (size_t i = 0; i < st->call_count; i++) {
		if (st->calls[i].call_id == call_id) {
			st->calls[i].state = state;
			if ((state == OB_CELL_CALL_ALERTING || state == OB_CELL_CALL_ACTIVE) &&
			    !st->calls[i].audio_routed) {
				st->calls[i].audio_routed = true;
				st->current_route =
				    st->user_selected ? st->current_route : OB_CELL_AUDIO_ROUTE_EARPIECE;
			} else if (state == OB_CELL_CALL_ENDED || state == OB_CELL_CALL_FAILED) {
				st->calls[i] = st->calls[st->call_count - 1u];
				st->call_count--;
				if (st->call_count == 0u) {
					st->user_selected = false;
					st->current_route = OB_CELL_AUDIO_ROUTE_EARPIECE;
				}
			}
			return;
		}
	}
}

static void
test_speaker_route_persists_across_alerting_and_active_events(void)
{
	struct test_route_state st;
	memset(&st, 0, sizeof(st));
	st.current_route = OB_CELL_AUDIO_ROUTE_EARPIECE;
	st.calls[0] = (struct test_route_call_rec){ .call_id = 1u, .state = OB_CELL_CALL_DIALING, .audio_routed = false };
	st.calls[1] = (struct test_route_call_rec){ .call_id = 2u, .state = OB_CELL_CALL_ALERTING, .audio_routed = false };
	st.call_count = 2u;

	/* User taps Speaker during DIALING/ALERTING -> all live calls get audioRouted=true */
	test_route_select(&st, OB_CELL_AUDIO_ROUTE_SPEAKER);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);
	assert(st.calls[0].audio_routed && st.calls[1].audio_routed);

	/* Subsequent ALERTING and ACTIVE events must NOT revert Speaker back to Earpiece */
	test_route_on_event(&st, 1u, OB_CELL_CALL_ALERTING);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);
	test_route_on_event(&st, 1u, OB_CELL_CALL_ACTIVE);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);
	test_route_on_event(&st, 2u, OB_CELL_CALL_ACTIVE);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);

	/* Ending all calls resets route for the next call */
	test_route_on_event(&st, 1u, OB_CELL_CALL_ENDED);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);
	test_route_on_event(&st, 2u, OB_CELL_CALL_ENDED);
	assert(st.call_count == 0u);
	assert(!st.user_selected);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_EARPIECE);

	/* User taps Speaker before rec enters active call list -> preserved on late ALERTING */
	test_route_select(&st, OB_CELL_AUDIO_ROUTE_SPEAKER);
	st.calls[0] = (struct test_route_call_rec){ .call_id = 3u, .state = OB_CELL_CALL_DIALING, .audio_routed = false };
	st.call_count = 1u;
	test_route_on_event(&st, 3u, OB_CELL_CALL_ALERTING);
	assert(st.calls[0].audio_routed);
	assert(st.current_route == OB_CELL_AUDIO_ROUTE_SPEAKER);
}

static int
test_map_tu_disconnected_reason(uint8_t call_state, int32_t sip_code)
{
	if (call_state == OB_CELL_CALL_FAILED || sip_code >= 400) {
		return 14; /* ONEIOS_TU_DISCONNECTED_REASON_CALL_FAILED */
	}
	return 0; /* ONEIOS_TU_DISCONNECTED_REASON_NONE */
}

static bool
test_map_synthetic_route_uid(const char *uid, uint8_t *route_out)
{
	if (!uid) {
		return false;
	}
	if (strcmp(uid, "oneios-speaker") == 0) {
		if (route_out) {
			*route_out = OB_CELL_AUDIO_ROUTE_SPEAKER;
		}
		return true;
	}
	if (strcmp(uid, "oneios-receiver") == 0) {
		if (route_out) {
			*route_out = OB_CELL_AUDIO_ROUTE_EARPIECE;
		}
		return true;
	}
	return false;
}

static void
test_call_failed_reason_and_synthetic_route_pair(void)
{
	/* SIP 480 / 503 / OB_CELL_CALL_FAILED must map to non-zero CallFailed (14), never 0 (None). */
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_FAILED, 480) == 14);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_FAILED, 503) == 14);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_FAILED, 0) == 14);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_ENDED, 480) == 14);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_ENDED, 404) == 14);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_ENDED, 200) == 0);
	assert(test_map_tu_disconnected_reason(OB_CELL_CALL_ENDED, 0) == 0);

	/* Synthetic Receiver / Speaker route UIDs toggle cleanly between 0 and 1. */
	uint8_t r = 99u;
	assert(test_map_synthetic_route_uid("oneios-receiver", &r) && r == OB_CELL_AUDIO_ROUTE_EARPIECE);
	assert(test_map_synthetic_route_uid("oneios-speaker", &r) && r == OB_CELL_AUDIO_ROUTE_SPEAKER);
	assert(!test_map_synthetic_route_uid("unknown-route", &r));
	assert(!test_map_synthetic_route_uid(NULL, &r));
}

int
main(void)
{
	test_process_and_optin_gating();
	test_wire_layouts_and_command_builders();
	test_event_and_ims_decoding_and_callkit_mapping();
	test_live_call_state_transitions_and_disconnect_idempotency();
	test_csd_remote_client_broadcast_filter();
	test_cellvoice_objc_broadcast_invariants();
	test_call_failed_reason_and_synthetic_route_pair();
	test_speaker_route_persists_across_alerting_and_active_events();
	printf("test_cellvoice: all assertions passed\n");
	return 0;
}
