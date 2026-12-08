/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for userland/cellui/cellui_map.h and drivers/cell/oneios_cell_proto.h decoding.
 * Run via: userland/cellui/tests/host.sh
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../cellui_map.h"

static void
test_process_and_bootarg_gates(void)
{
	assert(cellui_classify_process("SpringBoard") == CELLUI_PROCESS_SPRINGBOARD);
	assert(cellui_classify_process("Preferences") == CELLUI_PROCESS_PREFERENCES);
	assert(cellui_classify_process("backboardd") == CELLUI_PROCESS_IGNORE);
	assert(cellui_classify_process(NULL) == CELLUI_PROCESS_IGNORE);

	assert(!cellui_bootargs_disabled("serial=3 oneios-cell=1"));
	assert(cellui_bootargs_disabled("serial=3 oneios-cell=0"));
	assert(cellui_bootargs_disabled("oneios-cell-ui=0 debug=1"));
	assert(!cellui_bootargs_disabled("oneios-cell-ui=10"));
}

static void
test_statusbar_and_firmware_mapping(void)
{
	struct ob_cell_state st;
	struct ob_cell_state_v1 v1;
	struct ob_cell_state decoded;
	char buf[64];

	ob_cell_state_init(&st);
	assert(cellui_statusbar_status(&st) == 0);
	assert(cellui_rat_to_statusbar_type(&st) == 0);
	assert(cellui_effective_bars(&st) == 0);
	cellui_carrier_display(&st, buf, sizeof(buf));
	assert(buf[0] == '\0');
	cellui_modem_firmware_display(&st, buf, sizeof(buf));
	assert(buf[0] == '\0');

	/* Active 5G NR slot with sanitized baseband_version */
	st.flags = OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY |
	           OB_CELL_FLAG_DATA_CONNECTED | OB_CELL_FLAG_DUAL_SIM | OB_CELL_FLAG_XLAT464;
	st.active_slot = 2;
	st.slot_count = 2;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 3;
	st.signal_dbm = -89;
	snprintf(st.operator_name, sizeof(st.operator_name), "Carrier5G");
	snprintf(st.baseband_version, sizeof(st.baseband_version), "S938USQUDDZJB");

	assert(cellui_decode_state((const uint8_t *)&st, sizeof(st), &decoded));
	assert(cellui_statusbar_status(&decoded) == 5);
	assert(cellui_rat_to_statusbar_type(&decoded) == 10);
	assert(cellui_effective_bars(&decoded) == 3);
	assert(cellui_st_reg_status(&decoded) == 2);
	assert(strcmp(cellui_ct_sim_status(decoded.sim_state), "kCTSIMSupportSIMStatusReady") == 0);
	cellui_carrier_display(&decoded, buf, sizeof(buf));
	assert(strcmp(buf, "Carrier5G") == 0);
	cellui_modem_firmware_display(&decoded, buf, sizeof(buf));
	assert(strcmp(buf, "S938USQUDDZJB") == 0);

	/* Roaming LTE */
	decoded.rat = OB_CELL_RAT_LTE;
	decoded.reg_state = OB_CELL_REG_ROAMING;
	decoded.bars = 9;
	ob_cell_sanitize_state(&decoded);
	assert(cellui_rat_to_statusbar_type(&decoded) == 6);
	assert(cellui_effective_bars(&decoded) == 4);
	assert(cellui_st_reg_status(&decoded) == 5);

	/* Searching state clears RAT badge & shows Searching... */
	decoded.reg_state = OB_CELL_REG_SEARCHING;
	assert(cellui_statusbar_status(&decoded) == 5);
	assert(cellui_rat_to_statusbar_type(&decoded) == 0);
	assert(cellui_effective_bars(&decoded) == 0);
	cellui_carrier_display(&decoded, buf, sizeof(buf));
	assert(strcmp(buf, "Searching...") == 0);

	/* Legacy 52-byte v1 fallback produces Host Modem string cleanly */
	memset(&v1, 0, sizeof(v1));
	v1.version = OB_CELL_PROTO_VERSION_V1;
	v1.flags = OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY;
	v1.sim_state = OB_CELL_SIM_READY;
	v1.reg_state = OB_CELL_REG_HOME;
	v1.rat = OB_CELL_RAT_3G;
	v1.bars = 2;
	v1.signal_dbm = -102;
	snprintf(v1.operator_name, sizeof(v1.operator_name), "Carrier3G");
	assert(cellui_decode_state((const uint8_t *)&v1, sizeof(v1), &decoded));
	assert(cellui_rat_to_statusbar_type(&decoded) == 4);
	cellui_modem_firmware_display(&decoded, buf, sizeof(buf));
	assert(strcmp(buf, "Host Modem") == 0);
}

static void
test_display_raw_and_poll_retry(void)
{
	struct ob_cell_state st;
	memset(&st, 0, sizeof(st));
	st.flags = OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 3;
	st.signal_dbm = -104;

	assert(cellui_effective_bars(&st) == 3);
	assert(!cellui_display_raw_value(&st));
	assert(cellui_raw_signal_value(&st) == -104);

	st.signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
	assert(!cellui_display_raw_value(&st));
	assert(cellui_raw_signal_value(&st) == 3);
	assert(!cellui_display_raw_value(NULL));

	/* Initial publish must fire even before steady state. */
	assert(cellui_should_poll_publish(7u, 0u, false, false, 0u));
	assert(cellui_should_poll_publish(7u, 7u, false, true, 1u));

	/* Bounded retries fire at +3s, +8s, +15s; zero steady-state churn once published. */
	const unsigned int quiet_ticks[] = {0u, 1u, 2u, 4u, 5u, 6u, 7u, 9u, 14u, 16u, 100u};
	for (size_t i = 0; i < sizeof(quiet_ticks) / sizeof(quiet_ticks[0]); i++) {
		assert(!cellui_is_retry_tick(quiet_ticks[i]));
		assert(!cellui_should_poll_publish(7u, 7u, true, true, quiet_ticks[i]));
	}
	const unsigned int retry_ticks[] = {3u, 8u, 15u};
	for (size_t i = 0; i < sizeof(retry_ticks) / sizeof(retry_ticks[0]); i++) {
		assert(cellui_is_retry_tick(retry_ticks[i]));
		assert(cellui_should_poll_publish(7u, 7u, true, true, retry_ticks[i]));
	}

	/* Unsuccessful publish continues retrying on non-retry ticks too. */
	assert(cellui_should_poll_publish(7u, 7u, true, false, 2u));
	assert(cellui_should_poll_publish(7u, 7u, true, false, 20u));

	/* Any state sequence change publishes immediately even in steady state. */
	assert(cellui_should_poll_publish(8u, 7u, true, true, 20u));
}

static void
test_cc_settings_and_ui_formatters(void)
{
	struct ob_cell_state st;
	bool capable = false;
	bool enabled = false;
	bool airplane = false;
	char buf[64];

	assert(OB_CELL_FLAG_DATA_ENABLED == (1u << 8));
	assert(OB_CELL_FLAG_DATA_ENABLED != OB_CELL_FLAG_XLAT464);
	assert(OB_CELL_IOC_SET_DATA == 0x80044301u);

	/* Null / empty state defaults cleanly. */
	assert(!cellui_is_data_enabled(NULL));
	cellui_cc_settings(NULL, &capable, &enabled, &airplane);
	assert(!capable && !enabled && airplane);
	assert(strcmp(cellui_data_link_display(NULL), "Disconnected") == 0);
	assert(strcmp(cellui_roaming_display(NULL), "Off") == 0);
	cellui_signal_display(NULL, buf, sizeof(buf));
	assert(strcmp(buf, "0/4 bars") == 0);
	cellui_sim_display(NULL, buf, sizeof(buf));
	assert(strcmp(buf, "Absent") == 0);

	/* Active SIM + radio on + data enabled + 464XLAT. */
	ob_cell_state_init(&st);
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_RADIO_ON |
	           OB_CELL_FLAG_DATA_CONNECTED | OB_CELL_FLAG_XLAT464 | OB_CELL_FLAG_DATA_ENABLED;
	st.active_slot = 1;
	st.slot_count = 1;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 4;
	st.signal_dbm = -82;

	assert(cellui_is_data_enabled(&st));
	cellui_cc_settings(&st, &capable, &enabled, &airplane);
	assert(capable && enabled && !airplane);
	assert(strcmp(cellui_data_link_display(&st), "Connected (464XLAT)") == 0);
	assert(strcmp(cellui_roaming_display(&st), "Off") == 0);
	cellui_signal_display(&st, buf, sizeof(buf));
	assert(strcmp(buf, "4/4 (-82 dBm)") == 0);
	cellui_sim_display(&st, buf, sizeof(buf));
	assert(strcmp(buf, "Slot 1 (pSIM, Ready)") == 0);

	/* Data toggled OFF: enabled flips false even before DATA_CONNECTED drops. */
	st.flags &= ~OB_CELL_FLAG_DATA_ENABLED;
	assert(!cellui_is_data_enabled(&st));
	cellui_cc_settings(&st, &capable, &enabled, &airplane);
	assert(capable && !enabled && !airplane);

	/* Data connected without 464XLAT, eSIM roaming, Airplane mode off->on. */
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_ESIM |
	           OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_DATA_CONNECTED | OB_CELL_FLAG_ROAMING;
	st.active_slot = 2;
	st.reg_state = OB_CELL_REG_ROAMING;
	st.signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
	assert(strcmp(cellui_data_link_display(&st), "Connected") == 0);
	assert(strcmp(cellui_roaming_display(&st), "On") == 0);
	cellui_signal_display(&st, buf, sizeof(buf));
	assert(strcmp(buf, "4/4 bars") == 0);
	cellui_sim_display(&st, buf, sizeof(buf));
	assert(strcmp(buf, "Slot 2 (eSIM, Ready)") == 0);

	st.flags &= ~(OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_DATA_CONNECTED);
	assert(strcmp(cellui_data_link_display(&st), "Disconnected") == 0);
	cellui_cc_settings(&st, &capable, &enabled, &airplane);
	assert(capable && !enabled && airplane);

	/* No SIM (init default keeps DATA_ENABLED on, zero flags clears it): capable=false, Absent display. */
	ob_cell_state_init(&st);
	cellui_cc_settings(&st, &capable, &enabled, &airplane);
	assert(!capable && enabled && airplane);
	st.flags = 0u;
	cellui_cc_settings(&st, &capable, &enabled, &airplane);
	assert(!capable && !enabled && airplane);
	cellui_sim_display(&st, buf, sizeof(buf));
	assert(strcmp(buf, "Absent") == 0);
}

static void
test_mobilegestalt_override_policy(void)
{
	struct ob_cell_state st;
	bool val = false;
	const char *allowed_keys[] = {
		"cellular-data",
		"HasBaseband",
		"CellularTelephonyCapability",
		"telephony",
		"contains-cellular-radio",
	};
	const char *untouched_keys[] = {
		"personal-hotspot",
		"wifi",
		"bluetooth",
		"DeviceSupportsApplePencil",
		"",
		NULL,
	};

	ob_cell_state_init(&st);

	/* No SIM: NEVER override even in Preferences. */
	for (size_t i = 0; i < sizeof(allowed_keys) / sizeof(allowed_keys[0]); i++) {
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, allowed_keys[i], &val));
	}

	/* With SIM present: ONLY override in Preferences and ONLY the cellular keys. */
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_RADIO_ON;
	for (size_t i = 0; i < sizeof(allowed_keys) / sizeof(allowed_keys[0]); i++) {
		val = false;
		assert(cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, allowed_keys[i], &val));
		assert(val == true);
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_SPRINGBOARD, &st, allowed_keys[i], &val));
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_IGNORE, &st, allowed_keys[i], &val));
	}
	for (size_t i = 0; i < sizeof(untouched_keys) / sizeof(untouched_keys[0]); i++) {
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, untouched_keys[i], &val));
	}
	assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, NULL, "cellular-data", &val));
}

static void
test_about_anchor_selection_and_idempotency(void)
{
	/* Full About list: prefers WIFI_ADDRESS / BLUETOOTH_ADDRESS after SERIAL_NUMBER, ahead of CoreRepair tail. */
	const char *full_idents[] = {
		"NAME", "SW_VERSION", "MODEL_NUMBER", "SERIAL_NUMBER", "CAPACITY",
		"WIFI_ADDRESS", "BLUETOOTH_ADDRESS", "COREREPAIR_PARTS"
	};
	struct cellui_about_plan p = cellui_plan_about_injection(
	    full_idents, NULL, sizeof(full_idents) / sizeof(full_idents[0]));
	assert(!p.has_carrier && !p.has_modem);
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 7);

	/* Network anchor without BLUETOOTH_ADDRESS lands right after WIFI_ADDRESS. */
	const char *wifi_only[] = { "NAME", "MODEL_NUMBER", "SERIAL_NUMBER", "WIFI_ADDRESS", "COREREPAIR_PARTS" };
	p = cellui_plan_about_injection(wifi_only, NULL, sizeof(wifi_only) / sizeof(wifi_only[0]));
	assert(!p.has_carrier && !p.has_modem);
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 4);

	/* Without WIFI_ADDRESS / BLUETOOTH_ADDRESS, falls back to SERIAL_NUMBER. */
	const char *serial_only[] = { "NAME", "MODEL_NUMBER", "SERIAL_NUMBER", "COREREPAIR_PARTS" };
	p = cellui_plan_about_injection(serial_only, NULL, sizeof(serial_only) / sizeof(serial_only[0]));
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 3);

	/* Without network IDs or SERIAL_NUMBER, falls back to NAME / MODEL_NUMBER. */
	const char *model_only[] = { "NAME", "MODEL_NUMBER", "COREREPAIR_PARTS" };
	p = cellui_plan_about_injection(model_only, NULL, sizeof(model_only) / sizeof(model_only[0]));
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 2);

	const char *name_only[] = { "NAME", "OTHER" };
	p = cellui_plan_about_injection(name_only, NULL, sizeof(name_only) / sizeof(name_only[0]));
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 1);

	/* No known anchors falls back to end of list; empty list inserts at 0. */
	const char *unknown_idents[] = { "FOO", "BAR" };
	p = cellui_plan_about_injection(unknown_idents, NULL, 2);
	assert(p.carrier_index == SIZE_MAX);
	assert(p.insert_index == 2);
	p = cellui_plan_about_injection(NULL, NULL, 0);
	assert(!p.has_carrier && !p.has_modem && p.carrier_index == SIZE_MAX && p.insert_index == 0);

	/* Idempotency across injected and native specifiers (by identifier or display name). */
	const char *already_injected[] = {
		"NAME", "WIFI_ADDRESS", "BLUETOOTH_ADDRESS",
		"ONEIOS_CELL_CARRIER", "ONEIOS_CELL_MODEM_FW", "COREREPAIR_PARTS"
	};
	p = cellui_plan_about_injection(
	    already_injected, NULL, sizeof(already_injected) / sizeof(already_injected[0]));
	assert(p.has_carrier && p.has_modem && p.carrier_index == 3 && p.insert_index == 3);

	const char *native_by_id[] = { "NAME", "CARRIER", "WIFI_ADDRESS", "MODEM_FIRMWARE" };
	p = cellui_plan_about_injection(native_by_id, NULL, sizeof(native_by_id) / sizeof(native_by_id[0]));
	assert(p.has_carrier && p.has_modem && p.carrier_index == 1);

	const char *null_idents[] = { NULL, NULL, NULL };
	const char *native_by_name[] = { "Name", "Carrier", "Modem Firmware" };
	p = cellui_plan_about_injection(null_idents, native_by_name, 3);
	assert(p.has_carrier && p.has_modem && p.carrier_index == 1);
}

static void
test_should_override_carrier_text(void)
{
	/* Nil, empty, dashes, and case-insensitive placeholders must be overridden. */
	assert(cellui_should_override_carrier_text(NULL));
	assert(cellui_should_override_carrier_text(""));
	assert(cellui_should_override_carrier_text("—"));
	assert(cellui_should_override_carrier_text("-"));
	assert(cellui_should_override_carrier_text("not available"));
	assert(cellui_should_override_carrier_text("Not Available"));
	assert(cellui_should_override_carrier_text("NOT AVAILABLE"));
	assert(cellui_should_override_carrier_text("n/a"));
	assert(cellui_should_override_carrier_text("N/A"));
	assert(cellui_should_override_carrier_text("N/a"));
	assert(cellui_should_override_carrier_text("no sim"));
	assert(cellui_should_override_carrier_text("No SIM"));
	assert(cellui_should_override_carrier_text("NO SIM"));

	/* Real carrier names and non-placeholder strings must remain untouched. */
	assert(!cellui_should_override_carrier_text("AT&T"));
	assert(!cellui_should_override_carrier_text("Verizon"));
	assert(!cellui_should_override_carrier_text("T-Mobile"));
	assert(!cellui_should_override_carrier_text("AT&T 63.0"));
	assert(!cellui_should_override_carrier_text("Cellular"));
	assert(!cellui_should_override_carrier_text("Searching..."));
	assert(!cellui_should_override_carrier_text("No Service"));
	assert(!cellui_should_override_carrier_text("--"));
	assert(!cellui_should_override_carrier_text(" "));
	assert(!cellui_should_override_carrier_text("Not Available Soon"));
	assert(!cellui_should_override_carrier_text("N/A2"));
	assert(!cellui_should_override_carrier_text("No SIM Card"));
}

static void
test_about_carrier_inplace_override(void)
{
	/* Stock About list with CARRIER + MODEM_FIRMWARE already present: overrides value in place. */
	const char *stock_idents[5] = {
		"NAME", "SERIAL_NUMBER", "CARRIER", "MODEM_FIRMWARE", "COREREPAIR_PARTS"
	};
	const char *stock_names[5] = {
		"Name", "Serial Number", "Carrier", "Modem Firmware", "Parts and Service History"
	};
	const char *stock_values[5] = {
		"iPhone", "ABCD1234", "Not Available", "S938USQUDDZJB", ""
	};
	bool managed[5] = { false, false, false, false, false };

	struct cellui_about_plan p = cellui_plan_about_injection(stock_idents, stock_names, 5);
	assert(p.has_carrier && p.has_modem);
	assert(p.carrier_index == 2);

	/* No SIM / radio off: do not modify stock CARRIER row. */
	assert(cellui_about_carrier_action(&p, false, managed[p.carrier_index], 5) == CELLUI_CARRIER_ACTION_NONE);

	/* SIM/radio present and stock row not yet managed: override value in place (keep same specifier). */
	assert(cellui_about_carrier_action(&p, true, managed[p.carrier_index], 5) ==
	       CELLUI_CARRIER_ACTION_OVERRIDE_VALUE);
	assert(cellui_should_override_carrier_text(stock_values[p.carrier_index]));
	stock_values[p.carrier_index] = "AT&T";
	assert(!cellui_should_override_carrier_text(stock_values[p.carrier_index]));
	managed[p.carrier_index] = true;

	/* Subsequent passes see managed CARRIER and become a no-op (idempotent). */
	p = cellui_plan_about_injection(stock_idents, stock_names, 5);
	assert(p.has_carrier && p.carrier_index == 2);
	assert(cellui_about_carrier_action(&p, true, managed[p.carrier_index], 5) == CELLUI_CARRIER_ACTION_NONE);

	/* First matched carrier index wins when multiple carrier-like rows exist. */
	const char *dup_idents[] = { "NAME", "Carrier", "CARRIER" };
	p = cellui_plan_about_injection(dup_idents, NULL, 3);
	assert(p.has_carrier && p.carrier_index == 1);

	/* Out-of-bounds count guards against invalid indexing. */
	assert(cellui_about_carrier_action(&p, true, false, 1) == CELLUI_CARRIER_ACTION_NONE);

	/* Missing CARRIER row still inserts rather than overrides. */
	const char *no_carrier[] = { "NAME", "WIFI_ADDRESS", "MODEM_FIRMWARE" };
	p = cellui_plan_about_injection(no_carrier, NULL, 3);
	assert(!p.has_carrier && p.carrier_index == SIZE_MAX && p.insert_index == 2);
	assert(cellui_about_carrier_action(&p, true, false, 3) == CELLUI_CARRIER_ACTION_INSERT);
	assert(cellui_about_carrier_action(NULL, true, false, 3) == CELLUI_CARRIER_ACTION_NONE);
}

int
main(void)
{
	test_process_and_bootarg_gates();
	test_statusbar_and_firmware_mapping();
	test_display_raw_and_poll_retry();
	test_cc_settings_and_ui_formatters();
	test_mobilegestalt_override_policy();
	test_about_anchor_selection_and_idempotency();
	test_should_override_carrier_text();
	test_about_carrier_inplace_override();
	printf("userland/cellui: process/bootarg gates, CC/Settings/MG mapping, About anchor, status bar & firmware ok\n");
	return 0;
}
