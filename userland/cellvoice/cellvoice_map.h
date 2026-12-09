/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest CallKit & TelephonyUtilities voice bridge helpers shared by
 * userland/cellvoice/OneiOSCellVoice.m (arm64e guest dylib) and
 * userland/cellvoice/tests/test_cellvoice.c (host unit tests).
 *
 * Wire contract (OB_CH_CELL = 9, /dev/oneios-cell-voice `struct ob_cell_ipc_frame` 2056-byte read/write):
 *   OB_CELL_VOICE_CMD        = 8   struct ob_cell_voice_cmd        (76 bytes, guest -> host)
 *   OB_CELL_VOICE_EVENT      = 9   struct ob_cell_voice_event      (80 bytes, host -> guest)
 *   OB_CELL_VOICE_IMS_STATUS = 10  struct ob_cell_voice_ims_status (80 bytes, host -> guest)
 *
 * Privacy invariant: NEVER log phone numbers, MSISDNs, IMSI, IMEI, ICCID, or private URIs.
 */
#ifndef ONEIOS_CELLVOICE_MAP_H
#define ONEIOS_CELLVOICE_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../drivers/cell/oneios_cell_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ONEIOS_CELL_VOICE_DEV      "/dev/oneios-cell-voice"
#define ONEIOS_CELLVOICE_DYLIB_NAME "liboneios-cellvoice.dylib"
#define OB_CELL_VOICE_ADDR_MAX     OB_CELL_ADDR_MAX
#define OB_CELL_IMS_PROTO_VERSION  1u

enum {
	OB_CELL_VOICE_OP_DIAL        = 1,
	OB_CELL_VOICE_OP_ACCEPT      = 2,
	OB_CELL_VOICE_OP_HANGUP      = 3,
	OB_CELL_VOICE_OP_HOLD        = 4,
	OB_CELL_VOICE_OP_RESUME      = 5,
	OB_CELL_VOICE_OP_DTMF        = 6,
	OB_CELL_VOICE_OP_MUTE        = 7,
	OB_CELL_VOICE_OP_AUDIO_ROUTE = 8,
	OB_CELL_VOICE_OP_QUERY_CALLS = 9,
	OB_CELL_VOICE_OP_IMS_PROBE   = 10,
};

enum {
	OB_CELL_VOICE_FLAG_SILENT_TEST = 1u << 0,
	OB_CELL_VOICE_FLAG_MUTED       = 1u << 1,
};

enum {
	OB_CELL_CALL_ENDED    = 0,
	OB_CELL_CALL_DIALING  = 1,
	OB_CELL_CALL_ALERTING = 2,
	OB_CELL_CALL_INCOMING = 3,
	OB_CELL_CALL_ACTIVE   = 4,
	OB_CELL_CALL_HOLDING  = 5,
	OB_CELL_CALL_FAILED   = 6,
};

enum {
	OB_CELL_DIR_OUT = 0,
	OB_CELL_DIR_IN  = 1,
};

enum {
	OB_CELL_VOICE_TRANSPORT_NONE      = 0,
	OB_CELL_VOICE_TRANSPORT_CS_IRADIO = 1,
	OB_CELL_VOICE_TRANSPORT_VOLTE_IMS = 2,
};

enum {
	OB_CELL_AUDIO_ROUTE_EARPIECE  = 0,
	OB_CELL_AUDIO_ROUTE_SPEAKER   = 1,
	OB_CELL_AUDIO_ROUTE_BLUETOOTH = 2,
};

enum {
	OB_CELL_IMS_UNREGISTERED = 0,
	OB_CELL_IMS_REGISTERING  = 1,
	OB_CELL_IMS_REGISTERED   = 2,
	OB_CELL_IMS_FAILED       = 3,
};

enum {
	OB_CELL_IMS_FLAG_PDN_UP               = 1u << 0,
	OB_CELL_IMS_FLAG_IPSEC_READY          = 1u << 1,
	OB_CELL_IMS_FLAG_VOLTE_CAPABLE        = 1u << 2,
	OB_CELL_IMS_FLAG_SMS_OVER_IMS_CAPABLE = 1u << 3,
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(OB_CELL_VOICE_ADDR_MAX == OB_CELL_ADDR_MAX, "OB_CELL_VOICE_ADDR_MAX mismatch");
_Static_assert(sizeof(struct ob_cell_ipc_frame) == 2056, "ob_cell_ipc_frame size");
#endif

enum {
	CELLVOICE_PROCESS_IGNORE        = 0,
	CELLVOICE_PROCESS_CALLSERVICESD = 1,
	CELLVOICE_PROCESS_MOBILEPHONE   = 2,
};

static inline int
cellvoice_classify_process(const char *prog)
{
	if (!prog) {
		return CELLVOICE_PROCESS_IGNORE;
	}
	if (strcmp(prog, "callservicesd") == 0) {
		return CELLVOICE_PROCESS_CALLSERVICESD;
	}
	if (strcmp(prog, "MobilePhone") == 0) {
		return CELLVOICE_PROCESS_MOBILEPHONE;
	}
	return CELLVOICE_PROCESS_IGNORE;
}

static inline bool
cellvoice_has_bootarg_token(const char *bootargs, const char *token)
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

static inline bool
cellvoice_bootargs_disabled(const char *bootargs)
{
	return cellvoice_has_bootarg_token(bootargs, "oneios-cell=0") ||
	       cellvoice_has_bootarg_token(bootargs, "oneios-cell-voice=0");
}

static inline bool
cellvoice_bootargs_enabled(const char *bootargs)
{
	return cellvoice_has_bootarg_token(bootargs, "oneios-cell-voice=1");
}

static inline bool
cellvoice_silent_test_requested(const char *bootargs)
{
	return cellvoice_has_bootarg_token(bootargs, "oneios-cell-voice-silent=1");
}

static inline bool
cellvoice_dyld_inserted(const char *dyld_insert)
{
	return dyld_insert != NULL && strstr(dyld_insert, ONEIOS_CELLVOICE_DYLIB_NAME) != NULL;
}

/* Opt-in via `oneios-cell-voice=1`, DT `/chosen/xnuhost/cell-voice == 1`, or DYLD_INSERT_LIBRARIES;
 * always disabled by `oneios-cell-voice=0` or `oneios-cell=0`. */
static inline bool
cellvoice_should_activate(const char *bootargs, bool dt_flag, const char *dyld_insert)
{
	if (cellvoice_bootargs_disabled(bootargs)) {
		return false;
	}
	return cellvoice_bootargs_enabled(bootargs) || dt_flag || cellvoice_dyld_inserted(dyld_insert);
}

static inline size_t
cellvoice_extract_dial_addr(const char *input, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return 0u;
	}
	out[0] = '\0';
	if (!input) {
		return 0u;
	}
	const char *p = input;
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (strncmp(p, "tel://", 6) == 0) {
		p += 6;
	} else if (strncmp(p, "tel:", 4) == 0) {
		p += 4;
	} else if (strncmp(p, "telprompt://", 12) == 0) {
		p += 12;
	} else if (strncmp(p, "telprompt:", 10) == 0) {
		p += 10;
	}
	size_t n = 0u;
	for (; *p != '\0' && *p != '?' && *p != ';' && n + 1u < out_cap; p++) {
		unsigned char ch = (unsigned char)*p;
		if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		    ch == '+' || ch == '*' || ch == '#' || ch == '@' || ch == '.' || ch == ':' || ch == '-' ||
		    ch == '_') {
			out[n++] = (char)ch;
		}
	}
	out[n] = '\0';
	return n;
}

static inline void
cellvoice_redact_addr(const char *addr, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	size_t len = addr ? strlen(addr) : 0u;
	snprintf(out, out_cap, "<redacted len=%zu>", len);
}

static inline void
cellvoice_cmd_init_dial(struct ob_cell_voice_cmd *cmd,
                        uint32_t seq,
                        uint32_t call_id,
                        uint8_t slot,
                        bool silent_test,
                        const char *addr)
{
	if (!cmd) {
		return;
	}
	memset(cmd, 0, sizeof(*cmd));
	cmd->seq = seq;
	cmd->call_id = call_id;
	cmd->op = OB_CELL_VOICE_OP_DIAL;
	cmd->slot = (slot <= 2u) ? slot : 0u;
	cmd->flags = silent_test ? OB_CELL_VOICE_FLAG_SILENT_TEST : 0u;
	char clean[OB_CELL_ADDR_MAX];
	size_t n = cellvoice_extract_dial_addr(addr, clean, sizeof(clean));
	if (n > 0u) {
		memcpy(cmd->addr, clean, n);
	}
	memset(clean, 0, sizeof(clean));
}

static inline void
cellvoice_cmd_init_op(struct ob_cell_voice_cmd *cmd,
                      uint32_t seq,
                      uint32_t call_id,
                      uint8_t op,
                      uint8_t slot,
                      uint8_t flags,
                      uint8_t dtmf)
{
	if (!cmd) {
		return;
	}
	memset(cmd, 0, sizeof(*cmd));
	cmd->seq = seq;
	cmd->call_id = call_id;
	cmd->op = op;
	cmd->slot = (slot <= 2u) ? slot : 0u;
	cmd->flags = flags;
	cmd->dtmf = dtmf;
}

static inline bool
cellvoice_pack_cmd_frame(struct ob_cell_ipc_frame *frame, const struct ob_cell_voice_cmd *cmd)
{
	if (!frame || !cmd) {
		return false;
	}
	struct ob_cell_voice_cmd clean;
	memcpy(&clean, cmd, sizeof(clean));
	if (clean.slot > 2u) {
		clean.slot = 0u;
	}
	clean.addr[OB_CELL_ADDR_MAX - 1u] = '\0';

	memset(frame, 0, sizeof(*frame));
	frame->msg_type = OB_CELL_VOICE_CMD;
	frame->payload_len = (uint32_t)sizeof(clean);
	memcpy(frame->payload, &clean, sizeof(clean));
	memset(&clean, 0, sizeof(clean));
	return true;
}

static inline bool
cellvoice_pack_dial_frame(struct ob_cell_ipc_frame *frame,
                          uint32_t seq,
                          uint32_t call_id,
                          uint8_t slot,
                          bool silent_test,
                          const char *addr)
{
	if (!frame) {
		return false;
	}
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_dial(&cmd, seq, call_id, slot, silent_test, addr);
	bool ok = cellvoice_pack_cmd_frame(frame, &cmd);
	memset(&cmd, 0, sizeof(cmd));
	return ok;
}

static inline bool
cellvoice_pack_op_frame(struct ob_cell_ipc_frame *frame,
                        uint32_t seq,
                        uint32_t call_id,
                        uint8_t op,
                        uint8_t slot,
                        uint8_t flags,
                        uint8_t dtmf)
{
	if (!frame) {
		return false;
	}
	struct ob_cell_voice_cmd cmd;
	cellvoice_cmd_init_op(&cmd, seq, call_id, op, slot, flags, dtmf);
	return cellvoice_pack_cmd_frame(frame, &cmd);
}

static inline bool
cellvoice_decode_event(const uint8_t *buf, size_t len, struct ob_cell_voice_event *out)
{
	if (!buf || !out || len < sizeof(*out)) {
		return false;
	}
	memcpy(out, buf, sizeof(*out));
	out->addr[OB_CELL_ADDR_MAX - 1u] = '\0';
	return true;
}

static inline bool
cellvoice_decode_ims_status(const uint8_t *buf, size_t len, struct ob_cell_voice_ims_status *out)
{
	if (!buf || !out || len < sizeof(*out)) {
		return false;
	}
	memcpy(out, buf, sizeof(*out));
	out->pcscf[OB_CELL_ADDR_MAX - 1u] = '\0';
	return true;
}

static inline bool
cellvoice_unpack_event(const struct ob_cell_ipc_frame *frame, struct ob_cell_voice_event *out)
{
	if (!frame || !out) {
		return false;
	}
	if (frame->msg_type != OB_CELL_VOICE_EVENT ||
	    frame->payload_len != (uint32_t)sizeof(struct ob_cell_voice_event)) {
		return false;
	}
	return cellvoice_decode_event(frame->payload, frame->payload_len, out);
}

static inline bool
cellvoice_unpack_ims_status(const struct ob_cell_ipc_frame *frame, struct ob_cell_voice_ims_status *out)
{
	if (!frame || !out) {
		return false;
	}
	if (frame->msg_type != OB_CELL_VOICE_IMS_STATUS ||
	    frame->payload_len != (uint32_t)sizeof(struct ob_cell_voice_ims_status)) {
		return false;
	}
	return cellvoice_decode_ims_status(frame->payload, frame->payload_len, out);
}

/* Seatbelt denies com.apple.callkit.callcontrollerhost lookups inside callservicesd itself
 * (errno 159), so callservicesd must dispatch OB_CELL_VOICE_OP_* commands directly over
 * /dev/oneios-cell-voice rather than wrapping them in CXCallController transactions. */
static inline bool
cellvoice_should_use_call_controller(int proc_kind)
{
	return proc_kind != CELLVOICE_PROCESS_CALLSERVICESD;
}

/* Always let TelephonyUtilities/CSD disconnect run natively after sending OB_CELL_VOICE_OP_HANGUP
 * so InCallService never deadlocks on "Call ending..." waiting for an unbacked TUProxyCall. */
static inline bool
cellvoice_should_forward_native_disconnect(void)
{
	return true;
}

/* Maps OB_CELL_CALL_* / sip_code to CallKit CXCallEndedReason (1=Failed, 2=RemoteEnded, 3=Unanswered). */
static inline long
cellvoice_cx_ended_reason(uint8_t call_state, int32_t sip_code)
{
	if (sip_code == 408 || sip_code == 480) {
		return 3L; /* CXCallEndedReasonUnanswered */
	}
	if (call_state == OB_CELL_CALL_FAILED || sip_code >= 400) {
		return 1L; /* CXCallEndedReasonFailed */
	}
	return 2L; /* CXCallEndedReasonRemoteEnded */
}

static inline uint8_t
cellvoice_map_tu_route_flags(bool is_speaker, bool is_bluetooth)
{
	if (is_bluetooth) {
		return OB_CELL_AUDIO_ROUTE_BLUETOOTH;
	}
	if (is_speaker) {
		return OB_CELL_AUDIO_ROUTE_SPEAKER;
	}
	return OB_CELL_AUDIO_ROUTE_EARPIECE;
}

static inline bool
cellvoice_should_send_audio_route(bool silent_test)
{
	return !silent_test;
}

#ifdef __cplusplus
}
#endif

#endif
