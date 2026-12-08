/*
 * SPDX-License-Identifier: MIT
 *
 * Host C11 unit tests for userland/cellsms/cellsms_map.h and OB_CELL_SMS_* IPC framing.
 * Compile & run: cc -std=c11 -Wall -Wextra -Werror userland/cellsms/tests/test_cellsms.c -o test_cellsms && ./test_cellsms
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../cellsms_map.h"

static void
test_process_and_activation_gates(void)
{
	assert(cellsms_classify_process("imagent") == CELLSMS_PROCESS_IMAGENT);
	assert(cellsms_classify_process("MobileSMS") == CELLSMS_PROCESS_MOBILESMS);
	assert(cellsms_classify_process("SpringBoard") == CELLSMS_PROCESS_IGNORE);
	assert(cellsms_classify_process("Preferences") == CELLSMS_PROCESS_IGNORE);
	assert(cellsms_classify_process(NULL) == CELLSMS_PROCESS_IGNORE);

	/* Strictly opt-in by default when no flag/DT/env/DYLD_INSERT_LIBRARIES is present. */
	assert(!cellsms_should_activate("serial=3", false, NULL, NULL));
	assert(!cellsms_should_activate("", false, "0", "/System/Library/Extensions/liboneios-cellui.dylib"));

	/* Explicit opt-in signals activate. */
	assert(cellsms_should_activate("serial=3 oneios-cell-sms=1", false, NULL, NULL));
	assert(cellsms_should_activate("serial=3", true, NULL, NULL));
	assert(cellsms_should_activate("serial=3", false, "1", NULL));
	assert(cellsms_should_activate("serial=3", false, NULL,
	    "/System/Library/Extensions/liboneios-cellui.dylib:/System/Library/Extensions/liboneios-cellsms.dylib"));

	/* Explicit disable overrides all opt-in signals. */
	assert(!cellsms_should_activate("oneios-cell-sms=0 oneios-cell-sms=1", true, "1",
	    "/System/Library/Extensions/liboneios-cellsms.dylib"));
	assert(!cellsms_should_activate("oneios-cell=0", true, "1",
	    "/System/Library/Extensions/liboneios-cellsms.dylib"));
}

static void
test_handle_extraction(void)
{
	char out[64];

	assert(cellsms_extract_handle("SMS;-;+1 (555) 123-4567", out, sizeof(out)));
	assert(strcmp(out, "+15551234567") == 0);

	assert(cellsms_extract_handle("any;-;555-867-5309", out, sizeof(out)));
	assert(strcmp(out, "5558675309") == 0);

	assert(cellsms_extract_handle("SMS;-;Apple", out, sizeof(out)));
	assert(strcmp(out, "Apple") == 0);

	assert(cellsms_extract_handle("732873", out, sizeof(out)));
	assert(strcmp(out, "732873") == 0);

	assert(!cellsms_extract_handle("", out, sizeof(out)));
	assert(!cellsms_extract_handle("SMS;-;", out, sizeof(out)));
	assert(!cellsms_extract_handle(NULL, out, sizeof(out)));
}

static void
test_ipc_frame_pack_and_unpack(void)
{
	struct ob_cell_ipc_frame frame;
	struct ob_cell_sms_tx tx;
	struct ob_cell_sms_tx_result res;
	struct ob_cell_sms_rx rx;
	struct ob_cell_sms_rx_ack ack;

	/* Pack OB_CELL_SMS_TX with IM chat ID + UTF-8 body */
	assert(cellsms_pack_tx_frame(&frame, 42u, 2u, OB_CELL_SMS_FLAG_PREFER_IMS,
	    "SMS;-;+1 (555) 234-5678", "Hello 🚀"));
	assert(frame.msg_type == OB_CELL_SMS_TX);
	assert(frame.payload_len == sizeof(struct ob_cell_sms_tx));
	memcpy(&tx, frame.payload, sizeof(tx));
	assert(tx.seq == 42u && tx.slot == 2u && tx.flags == OB_CELL_SMS_FLAG_PREFER_IMS);
	assert(tx.addr_len == 12u && memcmp(tx.addr, "+15552345678", 12) == 0);
	assert(tx.body_len == 10u && memcmp(tx.body, "Hello 🚀", 10) == 0);

	/* UTF-8 truncation at 1600 bytes must never split a 4-byte emoji sequence */
	char big[1700];
	memset(big, 'a', 1598);
	memcpy(big + 1598, "\xF0\x9F\x9A\x80", 4); /* 🚀 at byte 1598..1602 */
	big[1602] = '\0';
	assert(cellsms_pack_tx_frame(&frame, 43u, 9u, 0xffu, "+1555", big));
	memcpy(&tx, frame.payload, sizeof(tx));
	assert(tx.slot == 0u);
	assert(tx.flags == 0x01u);
	assert(tx.body_len == 1598u);

	/* Reject invalid inputs */
	assert(!cellsms_pack_tx_frame(&frame, 1u, 1u, 0u, "", "hi"));
	assert(!cellsms_pack_tx_frame(NULL, 1u, 1u, 0u, "+1555", "hi"));
	assert(!cellsms_pack_tx_frame(&frame, 1u, 1u, 0u, "+1555", NULL));

	/* Unpack OB_CELL_SMS_TX_RESULT */
	memset(&frame, 0, sizeof(frame));
	frame.msg_type = OB_CELL_SMS_TX_RESULT;
	frame.payload_len = sizeof(res);
	memset(&res, 0, sizeof(res));
	res.seq = 42u;
	res.error_code = 0;
	res.message_ref = 7;
	res.ok = 1u;
	res.transport = OB_CELL_SMS_TRANSPORT_NAS;
	memcpy(frame.payload, &res, sizeof(res));
	memset(&res, 0, sizeof(res));
	assert(cellsms_unpack_tx_result(&frame, &res));
	assert(res.seq == 42u && res.ok == 1u && res.message_ref == 7 && res.transport == OB_CELL_SMS_TRANSPORT_NAS);

	frame.payload_len = 4u;
	assert(!cellsms_unpack_tx_result(&frame, &res));

	/* Unpack OB_CELL_SMS_RX + sanitize tail bytes */
	memset(&rx, 0xee, sizeof(rx));
	rx.msg_id = 101u;
	rx.timestamp_ms = 1733616000000ULL;
	rx.addr_len = 5u;
	rx.body_len = 4u;
	rx.slot = 1u;
	memcpy(rx.addr, "Apple", 5);
	memcpy(rx.body, "Code", 4);
	memset(&frame, 0, sizeof(frame));
	frame.msg_type = OB_CELL_SMS_RX;
	frame.payload_len = sizeof(rx);
	memcpy(frame.payload, &rx, sizeof(rx));
	memset(&rx, 0, sizeof(rx));
	assert(cellsms_unpack_rx(&frame, &rx));
	assert(rx.msg_id == 101u && rx.pad == 0u && rx.reserved == 0u);
	assert(rx.addr[5] == '\0' && rx.body[4] == 0u);

	/* Pack OB_CELL_SMS_RX_ACK */
	cellsms_pack_rx_ack_frame(&frame, 101u, true, OB_CELL_SMS_ACK_CAUSE_UNSPEC);
	assert(frame.msg_type == OB_CELL_SMS_RX_ACK && frame.payload_len == sizeof(ack));
	memcpy(&ack, frame.payload, sizeof(ack));
	assert(ack.msg_id == 101u && ack.ok == 1u && ack.cause == OB_CELL_SMS_ACK_CAUSE_OK);
}

static void
test_cell_state_allows_sms(void)
{
	struct ob_cell_state st;
	ob_cell_state_init(&st);
	assert(!cellsms_cell_state_allows_sms(&st));
	st.flags |= OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_RADIO_ON;
	assert(cellsms_cell_state_allows_sms(&st));
}

static void
test_ct_container_validation(void)
{
	/* getActiveContexts: must receive CTXPCContexts, never CTXPCServiceSubscriptionInfo. */
	assert(cellsms_ct_class_is_contexts("CTXPCContexts"));
	assert(!cellsms_ct_class_is_contexts("CTXPCServiceSubscriptionInfo"));
	assert(!cellsms_ct_class_is_contexts(NULL));

	assert(!cellsms_active_contexts_valid(false, 1u, 1u));
	assert(!cellsms_active_contexts_valid(cellsms_ct_class_is_contexts("CTXPCServiceSubscriptionInfo"), 1u, 1u));
	assert(!cellsms_active_contexts_valid(true, 0u, 1u));
	assert(!cellsms_active_contexts_valid(true, 1u, 0u));
	assert(!cellsms_active_contexts_valid(true, 0u, 0u));
	assert(cellsms_active_contexts_valid(cellsms_ct_class_is_contexts("CTXPCContexts"), 1u, 1u));

	/* getSubscriptionInfoWithError: validates CTXPCServiceSubscriptionInfo with >= 1 sub. */
	assert(!cellsms_subscription_info_valid(false, 1u));
	assert(!cellsms_subscription_info_valid(true, 0u));
	assert(cellsms_subscription_info_valid(true, 1u));
}

int
main(void)
{
	test_process_and_activation_gates();
	test_handle_extraction();
	test_ipc_frame_pack_and_unpack();
	test_cell_state_allows_sms();
	test_ct_container_validation();
	printf("userland/cellsms: process/activation gates, handle normalization, CT containers, and IPC framing ok\n");
	return 0;
}
