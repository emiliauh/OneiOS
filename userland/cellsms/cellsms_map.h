/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 pure SMS bridge mapping & IPC framing helpers shared by
 * userland/cellsms/OneiOSCellSMS.m (arm64e guest dylib) and
 * userland/cellsms/tests/test_cellsms.c (host tests).
 *
 * Privacy invariant: NEVER logs or embeds phone numbers, MSISDNs, or SMS bodies
 * into diagnostic helpers.
 */
#ifndef ONEIOS_CELLSMS_MAP_H
#define ONEIOS_CELLSMS_MAP_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../drivers/cell/oneios_cell_proto.h"

#define ONEIOS_CELLSMS_DEV_PATH   "/dev/oneios-cell-sms"
#define ONEIOS_CELLSMS_DYLIB_NAME "liboneios-cellsms.dylib"

enum {
	CELLSMS_PROCESS_IGNORE = 0,
	CELLSMS_PROCESS_IMAGENT = 1,
	CELLSMS_PROCESS_MOBILESMS = 2,
};

static inline int
cellsms_classify_process(const char *prog)
{
	if (!prog) {
		return CELLSMS_PROCESS_IGNORE;
	}
	if (strcmp(prog, "imagent") == 0) {
		return CELLSMS_PROCESS_IMAGENT;
	}
	if (strcmp(prog, "MobileSMS") == 0) {
		return CELLSMS_PROCESS_MOBILESMS;
	}
	return CELLSMS_PROCESS_IGNORE;
}

static inline bool
cellsms_has_bootarg_token(const char *bootargs, const char *token)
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
cellsms_bootargs_disabled(const char *bootargs)
{
	return cellsms_has_bootarg_token(bootargs, "oneios-cell=0") ||
	       cellsms_has_bootarg_token(bootargs, "oneios-cell-sms=0");
}

static inline bool
cellsms_bootargs_enabled(const char *bootargs)
{
	return cellsms_has_bootarg_token(bootargs, "oneios-cell-sms=1");
}

static inline bool
cellsms_should_activate(const char *bootargs, bool dt_flag, const char *env_flag, const char *dyld_insert)
{
	if (cellsms_bootargs_disabled(bootargs)) {
		return false;
	}
	if (cellsms_bootargs_enabled(bootargs) || dt_flag) {
		return true;
	}
	if (env_flag && strcmp(env_flag, "1") == 0) {
		return true;
	}
	if (dyld_insert && strstr(dyld_insert, ONEIOS_CELLSMS_DYLIB_NAME) != NULL) {
		return true;
	}
	return false;
}

static inline bool
cellsms_cell_state_allows_sms(const struct ob_cell_state *st)
{
	return st && (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0u &&
	       (st->flags & OB_CELL_FLAG_RADIO_ON) != 0u;
}

static inline bool
cellsms_ct_class_is_contexts(const char *cls_name)
{
	return cls_name && strcmp(cls_name, "CTXPCContexts") == 0;
}

static inline bool
cellsms_active_contexts_valid(bool is_contexts_class, size_t subs_count, size_t existing_user_subs_count)
{
	return is_contexts_class && subs_count > 0u && existing_user_subs_count > 0u;
}

static inline bool
cellsms_subscription_info_valid(bool is_subinfo_class, size_t subs_count)
{
	return is_subinfo_class && subs_count > 0u;
}

static inline size_t
cellsms_utf8_trunc_len(const char *s, size_t max_bytes)
{
	if (!s || max_bytes == 0u) {
		return 0u;
	}
	size_t len = 0u;
	while (len < max_bytes && s[len] != '\0') {
		len++;
	}
	if (len == max_bytes && s[len] != '\0') {
		while (len > 0u && ((unsigned char)s[len] & 0xC0u) == 0x80u) {
			len--;
		}
	}
	return len;
}

/* Extracts a dialable phone number or alphanumeric handle from IM chat IDs (`SMS;-;+15551234567`). */
static inline bool
cellsms_extract_handle(const char *in, char *out, size_t out_cap)
{
	if (!in || !out || out_cap == 0u) {
		return false;
	}
	out[0] = '\0';

	/* Strip IM service/type prefix (`SMS;-;...` or `any;-;...`) when two semicolons appear. */
	const char *p = in;
	const char *semi1 = strchr(p, ';');
	if (semi1) {
		const char *semi2 = strchr(semi1 + 1, ';');
		if (semi2) {
			p = semi2 + 1;
		}
	}
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (*p == '\0') {
		return false;
	}

	bool has_alpha = false;
	bool has_digit = false;
	for (const char *q = p; *q != '\0'; q++) {
		unsigned char ch = (unsigned char)*q;
		if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
			has_alpha = true;
		} else if (ch >= '0' && ch <= '9') {
			has_digit = true;
		}
	}

	size_t w = 0u;
	if (!has_alpha && has_digit) {
		for (const char *q = p; *q != '\0' && w + 1u < out_cap; q++) {
			char ch = *q;
			if (ch == '+' && w == 0u) {
				out[w++] = ch;
			} else if ((ch >= '0' && ch <= '9') || ch == '*' || ch == '#') {
				out[w++] = ch;
			}
		}
	} else {
		for (const char *q = p; *q != '\0' && w + 1u < out_cap; q++) {
			unsigned char ch = (unsigned char)*q;
			if (ch >= 0x20u && ch < 0x7fu) {
				out[w++] = (char)ch;
			}
		}
		while (w > 0u && (out[w - 1u] == ' ' || out[w - 1u] == '\t')) {
			w--;
		}
	}
	out[w] = '\0';
	return w > 0u;
}

static inline bool
cellsms_pack_tx_frame(
    struct ob_cell_ipc_frame *frame,
    uint32_t seq,
    uint8_t slot,
    uint8_t flags,
    const char *addr,
    const char *body)
{
	if (!frame || !addr || !body) {
		return false;
	}
	char clean_addr[OB_CELL_ADDR_MAX];
	if (!cellsms_extract_handle(addr, clean_addr, sizeof(clean_addr))) {
		return false;
	}
	size_t addr_len = strlen(clean_addr);
	if (addr_len == 0u || addr_len > OB_CELL_ADDR_MAX) {
		return false;
	}
	size_t body_len = cellsms_utf8_trunc_len(body, OB_CELL_SMS_BODY_MAX);

	memset(frame, 0, sizeof(*frame));
	frame->msg_type = OB_CELL_SMS_TX;
	frame->payload_len = (uint32_t)sizeof(struct ob_cell_sms_tx);

	struct ob_cell_sms_tx tx;
	memset(&tx, 0, sizeof(tx));
	tx.seq = seq;
	tx.addr_len = (uint16_t)addr_len;
	tx.body_len = (uint16_t)body_len;
	tx.slot = (slot <= 2u) ? slot : 0u;
	tx.flags = flags & OB_CELL_SMS_FLAG_PREFER_IMS;
	memcpy(tx.addr, clean_addr, addr_len);
	if (body_len > 0u) {
		memcpy(tx.body, body, body_len);
	}
	ob_cell_sms_sanitize_tx(&tx);
	if (!ob_cell_sms_tx_valid(&tx)) {
		return false;
	}
	memcpy(frame->payload, &tx, sizeof(tx));
	return true;
}

static inline void
cellsms_pack_rx_ack_frame(struct ob_cell_ipc_frame *frame, uint32_t msg_id, bool ok, uint8_t cause)
{
	if (!frame) {
		return;
	}
	memset(frame, 0, sizeof(*frame));
	frame->msg_type = OB_CELL_SMS_RX_ACK;
	frame->payload_len = (uint32_t)sizeof(struct ob_cell_sms_rx_ack);

	struct ob_cell_sms_rx_ack ack;
	memset(&ack, 0, sizeof(ack));
	ack.msg_id = msg_id;
	ack.ok = ok ? 1u : 0u;
	ack.cause = ok ? OB_CELL_SMS_ACK_CAUSE_OK : cause;
	memcpy(frame->payload, &ack, sizeof(ack));
}

static inline bool
cellsms_unpack_tx_result(const struct ob_cell_ipc_frame *frame, struct ob_cell_sms_tx_result *out)
{
	if (!frame || !out) {
		return false;
	}
	if (frame->msg_type != OB_CELL_SMS_TX_RESULT ||
	    frame->payload_len != (uint32_t)sizeof(struct ob_cell_sms_tx_result)) {
		return false;
	}
	memcpy(out, frame->payload, sizeof(*out));
	return true;
}

static inline bool
cellsms_unpack_rx(const struct ob_cell_ipc_frame *frame, struct ob_cell_sms_rx *out)
{
	if (!frame || !out) {
		return false;
	}
	if (frame->msg_type != OB_CELL_SMS_RX ||
	    frame->payload_len != (uint32_t)sizeof(struct ob_cell_sms_rx)) {
		return false;
	}
	memcpy(out, frame->payload, sizeof(*out));
	if (!ob_cell_sms_rx_valid(out)) {
		return false;
	}
	ob_cell_sms_sanitize_rx(out);
	return true;
}

#endif /* ONEIOS_CELLSMS_MAP_H */
