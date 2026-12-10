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
	assert(cellui_classify_process("FTMInternal") == CELLUI_PROCESS_FTMINTERNAL);
	assert(cellui_classify_process("backboardd") == CELLUI_PROCESS_IGNORE);
	assert(cellui_classify_process(NULL) == CELLUI_PROCESS_IGNORE);

	assert(!cellui_bootargs_disabled("serial=3 oneios-cell=1"));
	assert(cellui_bootargs_disabled("serial=3 oneios-cell=0"));
	assert(cellui_bootargs_disabled("oneios-cell-ui=0 debug=1"));
	assert(!cellui_bootargs_disabled("oneios-cell-ui=10"));

	/* Legacy custom FTM overlay & custom Cellular UI are opt-in only. */
	assert(!cellui_ftm_overlay_enabled(NULL));
	assert(!cellui_ftm_overlay_enabled("serial=3 oneios-ftm-overlay=0"));
	assert(!cellui_ftm_overlay_enabled("oneios-ftm-overlay=10"));
	assert(cellui_ftm_overlay_enabled("serial=3 oneios-ftm-overlay=1 debug=1"));

	assert(!cellui_custom_cellular_ui_enabled(NULL));
	assert(!cellui_custom_cellular_ui_enabled("serial=3 oneios-cell-custom-ui=0"));
	assert(!cellui_custom_cellular_ui_enabled("oneios-cell-custom-ui=12"));
	assert(cellui_custom_cellular_ui_enabled("oneios-cell-custom-ui=1"));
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

	/* No SIM: NEVER override even in Preferences or FTMInternal. */
	for (size_t i = 0; i < sizeof(allowed_keys) / sizeof(allowed_keys[0]); i++) {
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, allowed_keys[i], &val));
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_FTMINTERNAL, &st, allowed_keys[i], &val));
	}

	/* With SIM present: override in BOTH Preferences and FTMInternal, ONLY cellular keys (never personal-hotspot). */
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_RADIO_ON;
	for (size_t i = 0; i < sizeof(allowed_keys) / sizeof(allowed_keys[0]); i++) {
		val = false;
		assert(cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, allowed_keys[i], &val));
		assert(val == true);
		val = false;
		assert(cellui_mg_bool_override(CELLUI_PROCESS_FTMINTERNAL, &st, allowed_keys[i], &val));
		assert(val == true);
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_SPRINGBOARD, &st, allowed_keys[i], &val));
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_IGNORE, &st, allowed_keys[i], &val));
	}
	for (size_t i = 0; i < sizeof(untouched_keys) / sizeof(untouched_keys[0]); i++) {
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, &st, untouched_keys[i], &val));
		assert(!cellui_mg_bool_override(CELLUI_PROCESS_FTMINTERNAL, &st, untouched_keys[i], &val));
	}
	assert(!cellui_mg_bool_override(CELLUI_PROCESS_PREFERENCES, NULL, "cellular-data", &val));

	/* String MobileGestalt overrides for BasebandChipset / BasebandRegionSKU / BasebandFirmwareVersion. */
	char str_buf[64];
	ob_cell_state_init(&st);
	assert(!cellui_mg_string_override(CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandChipset", str_buf, sizeof(str_buf)));
	assert(!cellui_mg_string_override(CELLUI_PROCESS_PREFERENCES, &st, "BasebandRegionSKU", str_buf, sizeof(str_buf)));

	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_RADIO_ON;
	assert(cellui_mg_string_override(CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandChipset", str_buf, sizeof(str_buf)));
	assert(strcmp(str_buf, "mav25") == 0);
	assert(cellui_mg_string_override(CELLUI_PROCESS_PREFERENCES, &st, "BasebandChipset", str_buf, sizeof(str_buf)));
	assert(strcmp(str_buf, "mav25") == 0);
	assert(cellui_mg_string_override(CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandRegionSKU", str_buf, sizeof(str_buf)));
	assert(strcmp(str_buf, "LL/A") == 0);
	/* Empty baseband_version does not fabricate BasebandFirmwareVersion. */
	assert(!cellui_mg_string_override(
	    CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandFirmwareVersion", str_buf, sizeof(str_buf)));
	snprintf(st.baseband_version, sizeof(st.baseband_version), "S938USQUDDZJB");
	assert(cellui_mg_string_override(
	    CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandFirmwareVersion", str_buf, sizeof(str_buf)));
	assert(strcmp(str_buf, "S938USQUDDZJB") == 0);
	assert(cellui_mg_string_override(
	    CELLUI_PROCESS_PREFERENCES, &st, "BasebandFirmwareVersion", str_buf, sizeof(str_buf)));
	assert(strcmp(str_buf, "S938USQUDDZJB") == 0);
	/* Reject suspicious 10+ digit identifier in baseband_version as defense-in-depth. */
	snprintf(st.baseband_version, sizeof(st.baseband_version), "123456789012345");
	assert(!cellui_mg_string_override(
	    CELLUI_PROCESS_FTMINTERNAL, &st, "BasebandFirmwareVersion", str_buf, sizeof(str_buf)));
	assert(!cellui_mg_string_override(CELLUI_PROCESS_SPRINGBOARD, &st, "BasebandChipset", str_buf, sizeof(str_buf)));
	assert(!cellui_mg_string_override(CELLUI_PROCESS_IGNORE, &st, "BasebandChipset", str_buf, sizeof(str_buf)));
	assert(!cellui_mg_string_override(CELLUI_PROCESS_FTMINTERNAL, &st, "ProductType", str_buf, sizeof(str_buf)));
	assert(!cellui_mg_string_override(CELLUI_PROCESS_FTMINTERNAL, &st, NULL, str_buf, sizeof(str_buf)));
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

static void
test_manager_sim_and_apn_helpers(void)
{
	struct ob_cell_state st;
	ob_cell_state_init(&st);
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_ESIM |
	    OB_CELL_FLAG_DUAL_SIM | OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_XLAT464;
	st.active_slot = 2u;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 4u;
	snprintf(st.operator_name, sizeof(st.operator_name), "CarrierX");

	struct ob_cell_manager_state fb;
	cellui_manager_fallback_from_state(&st, &fb);
	assert(fb.slot_count == 2u && fb.active_data_slot == 2u);
	assert(fb.pdp_proto == OB_CELL_PDP_IPV6);
	assert(strcmp(fb.preferred_rat, "5G Auto") == 0);
	assert((fb.slots[1].flags & OB_CELL_SLOT_FLAG_ESIM) != 0u);
	assert(strcmp(fb.slots[1].operator_name, "CarrierX") == 0);

	char title[48], val[80], opt[64], apn_disp[96], clean[64], sys_buf[96];
	cellui_sim_slot_title(&fb.slots[1], 2u, title, sizeof(title));
	assert(strcmp(title, "SIM 2 (eSIM)") == 0);
	cellui_sim_slot_value(&fb.slots[1], 2u, val, sizeof(val));
	assert(strcmp(val, "CarrierX - Primary (5G NR)") == 0);
	cellui_sim_slot_value(&fb.slots[0], 2u, val, sizeof(val));
	assert(strcmp(val, "No SIM") == 0);

	fb.slots[0].slot_id = 1u;
	fb.slots[0].flags = OB_CELL_SLOT_FLAG_PRESENT | OB_CELL_SLOT_FLAG_READY;
	snprintf(fb.slots[0].operator_name, sizeof(fb.slots[0].operator_name), "CarrierA");
	cellui_sim_slot_value(&fb.slots[0], 2u, val, sizeof(val));
	assert(strcmp(val, "CarrierA - Standby") == 0);

	fb.data_roaming = 1u;
	fb.ims_reg_state = 1u;
	snprintf(fb.active_apn, sizeof(fb.active_apn), "nrphone");
	cellui_mgr_options_summary(&fb, opt, sizeof(opt));
	assert(strcmp(opt, "Roaming On, 5G Auto") == 0);
	cellui_mgr_apn_display(&fb, apn_disp, sizeof(apn_disp));
	assert(strcmp(apn_disp, "nrphone (IPv6)") == 0);
	assert(strcmp(cellui_ims_status_display(&fb), "VoLTE / IMS Registered") == 0);

	assert(cellui_validate_apn_input("  fast.carrier\t\n ", clean, sizeof(clean)) == 12u);
	assert(strcmp(clean, "fast.carrier") == 0);
	assert(cellui_validate_apn_input("   ", clean, sizeof(clean)) == 0u);

	assert(!cellui_encode_apn_sysctl("  ", OB_CELL_PDP_IP, false, sys_buf, sizeof(sys_buf)));
	assert(cellui_encode_apn_sysctl("nrphone", OB_CELL_PDP_IPV4V6, false, sys_buf, sizeof(sys_buf)));
	assert(strcmp(sys_buf, "2:nrphone") == 0);
	assert(cellui_encode_apn_sysctl("", OB_CELL_PDP_IP, true, sys_buf, sizeof(sys_buf)));
	assert(strcmp(sys_buf, "0:auto") == 0);
}

static void
test_ftminternal_rf_telemetry_and_redirect_helpers(void)
{
	struct ob_cell_rf_state raw, rf;
	struct ob_cell_state st;
	char band[16], summary[256];

	assert(sizeof(struct ob_cell_rf_state) == 64);

	/* Redirect helper rewrites legacy com.apple.fieldtest -> com.apple.FTMInternal only. */
	assert(strcmp(cellui_ftm_redirect_bundle_id("com.apple.fieldtest"), "com.apple.FTMInternal") == 0);
	assert(strcmp(cellui_ftm_redirect_bundle_id("com.apple.Preferences"), "com.apple.Preferences") == 0);
	assert(cellui_ftm_redirect_bundle_id(NULL) == NULL);

	/* Short / bad-version RF payload rejected cleanly. */
	ob_cell_rf_state_init(&raw);
	assert(!cellui_decode_rf_state((const uint8_t *)&raw, sizeof(raw) - 1u, &rf));
	raw.version = 99u;
	assert(!cellui_decode_rf_state((const uint8_t *)&raw, sizeof(raw), &rf));

	/* 5G SA n77 (100 MHz, NRARFCN 656736, 310-410). */
	ob_cell_rf_state_init(&raw);
	raw.valid = 1u;
	raw.rat = OB_CELL_RAT_5G_NR;
	raw.slot = 1u;
	raw.flags = OB_CELL_RF_FLAG_NR_SA | OB_CELL_RF_FLAG_IMS_REGISTERED;
	raw.pdp_proto = OB_CELL_RF_PDP_IPV4V6;
	raw.ca_count = 1u;
	raw.band = 77u;
	raw.dl_bandwidth_khz = 100000u;
	raw.arfcn = 656736u;
	raw.nr_ss_rsrp = -84;
	raw.nr_ss_rsrq = -9;
	raw.nr_ss_sinr = 21;
	memcpy(raw.mcc, "310", 4);
	memcpy(raw.mnc, "410", 4);
	assert(cellui_decode_rf_state((const uint8_t *)&raw, sizeof(raw), &rf));
	assert(cellui_rf_is_nr(&rf));
	assert(strcmp(cellui_rf_rat_symbol_name(&rf), "kCTCellMonitorRadioAccessTechnologyNR") == 0);
	assert(strcmp(cellui_rf_arfcn_symbol_name(&rf), "kCTCellMonitorNRARFCN") == 0);
	assert(cellui_rf_primary_rsrp(&rf) == -84);
	assert(cellui_rf_primary_rsrq(&rf) == -9);
	assert(cellui_rf_primary_snr(&rf) == 21);
	assert(cellui_rf_bandwidth_mhz(&rf) == 100u);
	assert(cellui_rf_deployment_type(&rf) == 2);
	assert(strcmp(cellui_rf_deployment_label(&rf), "5G SA") == 0);
	cellui_rf_band_label(&rf, band, sizeof(band));
	assert(strcmp(band, "n77") == 0);

	ob_cell_state_init(&st);
	st.flags = OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 0; /* test RF RSRP fallback -> -84 dBm => 4 bars */
	snprintf(st.operator_name, sizeof(st.operator_name), "AT&T");
	assert(cellui_rf_bars(&rf, &st) == 4L);

	cellui_rf_summary_line(&rf, &st, summary, sizeof(summary));
	assert(strstr(summary, "5G SA n77 (100 MHz)") != NULL);
	assert(strstr(summary, "ARFCN 656736") != NULL);
	assert(strstr(summary, "RSRP -84") != NULL);
	assert(strstr(summary, "RSRQ -9") != NULL);
	assert(strstr(summary, "SINR 21") != NULL);
	assert(strstr(summary, "PLMN 310-410") != NULL);
	assert(strstr(summary, "AT&T") != NULL);

	/* LTE-CA B66 (20 MHz, EARFCN 66786) with NSA flag. */
	ob_cell_rf_state_init(&raw);
	raw.valid = 1u;
	raw.rat = OB_CELL_RAT_LTE_CA;
	raw.flags = OB_CELL_RF_FLAG_NR_NSA | OB_CELL_RF_FLAG_CA_ACTIVE;
	raw.band = 66u;
	raw.dl_bandwidth_khz = 20000u;
	raw.arfcn = 66786u;
	raw.lte_rsrp = -98;
	raw.lte_rsrq = -10;
	raw.lte_rssnr = 15;
	memcpy(raw.mcc, "310", 4);
	memcpy(raw.mnc, "260", 4);
	assert(cellui_decode_rf_state((const uint8_t *)&raw, sizeof(raw), &rf));
	assert(strcmp(cellui_rf_rat_symbol_name(&rf), "kCTCellMonitorRadioAccessTechnologyLTE") == 0);
	assert(strcmp(cellui_rf_arfcn_symbol_name(&rf), "kCTCellMonitorARFCN") == 0);
	assert(cellui_rf_primary_rsrp(&rf) == -98);
	assert(cellui_rf_primary_rsrq(&rf) == -10);
	assert(cellui_rf_primary_snr(&rf) == 15);
	assert(cellui_rf_bandwidth_mhz(&rf) == 20u);
	assert(cellui_rf_deployment_type(&rf) == 1);
	assert(strcmp(cellui_rf_deployment_label(&rf), "5G NSA") == 0);
	cellui_rf_band_label(&rf, band, sizeof(band));
	assert(strcmp(band, "B66") == 0);
	assert(cellui_rf_bars(&rf, &st) == 2L);
}

static void
test_pdp_interface_and_ftm_dashboard_formatting(void)
{
	struct ob_cell_pdp_config raw_pdp, pdp;
	memset(&raw_pdp, 0, sizeof(raw_pdp));
	raw_pdp.version = OB_CELL_PDP_CFG_VERSION;
	raw_pdp.seq = 5u;
	raw_pdp.flags = OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4;
	raw_pdp.mtu = 1436u;
	raw_pdp.prefix_len = 27u;
	/* 192.0.0.8 in network byte order */
	uint8_t ip_bytes[4] = { 192u, 0u, 0u, 8u };
	memcpy(&raw_pdp.ipv4_be, ip_bytes, 4u);

	assert(!cellui_decode_pdp_config((const uint8_t *)&raw_pdp, 47u, &pdp));
	assert(cellui_decode_pdp_config((const uint8_t *)&raw_pdp, 48u, &pdp));
	assert(strcmp(cellui_pdp_interface_name(&pdp), "pdp_ip0") == 0);

	pdp.flags &= ~OB_CELL_PDP_FLAG_LINK_UP;
	assert(strcmp(cellui_pdp_interface_name(&pdp), "en1") == 0);
	assert(strcmp(cellui_pdp_interface_name(NULL), "en1") == 0);
	pdp.flags |= OB_CELL_PDP_FLAG_LINK_UP;

	struct ob_cell_rf_state rf;
	ob_cell_rf_state_init(&rf);
	rf.valid = 1u;
	rf.rat = OB_CELL_RAT_5G_NR;
	rf.flags = OB_CELL_RF_FLAG_NR_SA | OB_CELL_RF_FLAG_IMS_REGISTERED;
	rf.band = 77u;
	rf.dl_bandwidth_khz = 100000u;
	rf.arfcn = 656736u;
	rf.nr_ss_rsrp = -84;
	rf.nr_ss_rsrq = -9;
	rf.nr_ss_sinr = 21;
	memcpy(rf.mcc, "310", 4);
	memcpy(rf.mnc, "410", 4);

	struct ob_cell_state st;
	ob_cell_state_init(&st);
	st.flags = OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY |
	           OB_CELL_FLAG_ESIM | OB_CELL_FLAG_DATA_CONNECTED | OB_CELL_FLAG_XLAT464;
	st.active_slot = 2u;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	st.bars = 0u; /* force RF RSRP fallback */
	snprintf(st.operator_name, sizeof(st.operator_name), "Carrier5G");
	snprintf(st.baseband_version, sizeof(st.baseband_version), "S938USQUDDZJB");

	char sig_buf[48];
	cellui_signal_display_with_rf(&st, &rf, sig_buf, sizeof(sig_buf));
	assert(strcmp(sig_buf, "4/4 (-84 dBm)") == 0);

	struct ob_cell_manager_state mgr;
	cellui_manager_fallback_from_state(&st, &mgr);
	mgr.ims_reg_state = 1u;

	struct cellui_ftm_dashboard dash;
	cellui_ftm_format_sections(&rf, &st, &mgr, &pdp, &dash);
	assert(strstr(dash.header, "5G SA n77") != NULL);
	assert(dash.count == 8u);
	assert(strcmp(dash.rows[0].title, "Operator") == 0);
	assert(strstr(dash.rows[0].value, "Carrier5G (PLMN 310-410)") != NULL);
	assert(strcmp(dash.rows[1].title, "Deployment") == 0);
	assert(strcmp(dash.rows[1].value, "5G SA") == 0);
	assert(strcmp(dash.rows[2].title, "Band / BW / ARFCN") == 0);
	assert(strstr(dash.rows[2].value, "n77") != NULL &&
	       strstr(dash.rows[2].value, "100 MHz") != NULL &&
	       strstr(dash.rows[2].value, "656736") != NULL);
	assert(strcmp(dash.rows[3].title, "RSRP / RSRQ / SINR") == 0);
	assert(strstr(dash.rows[3].value, "-84 dBm") != NULL &&
	       strstr(dash.rows[3].value, "-9 dB") != NULL &&
	       strstr(dash.rows[3].value, "21 dB") != NULL);
	assert(strcmp(dash.rows[4].title, "Data Link") == 0);
	assert(strstr(dash.rows[4].value, "pdp_ip0") != NULL &&
	       strstr(dash.rows[4].value, "192.0.0.8/27") != NULL &&
	       strstr(dash.rows[4].value, "MTU 1436") != NULL);
	assert(strcmp(dash.rows[5].title, "VoLTE / IMS") == 0);
	assert(strcmp(dash.rows[5].value, "VoLTE / IMS Registered") == 0);
	assert(strcmp(dash.rows[6].title, "SIM / Slot") == 0);
	assert(strcmp(dash.rows[6].value, "Slot 2 (eSIM, Ready)") == 0);
	assert(strcmp(dash.rows[7].title, "Baseband") == 0);
	assert(strcmp(dash.rows[7].value, "S938USQUDDZJB") == 0);

	/* Fallback formatting when rf.valid == 0 and pdp link is down (0 bars). */
	ob_cell_rf_state_init(&rf);
	pdp.flags = 0u;
	cellui_ftm_format_sections(&rf, &st, &mgr, &pdp, &dash);
	assert(strstr(dash.header, "5G NR") != NULL);
	assert(strstr(dash.header, "Awaiting RF Telemetry") != NULL);
	assert(strstr(dash.rows[2].value, "Unavailable") != NULL);
	assert(strstr(dash.rows[3].value, "Unavailable") != NULL);
	assert(strstr(dash.rows[4].value, "en1") != NULL);

	/* Boot 12 case: cell-baseband=0, rf.valid == 0, registered 5G NR 2/4 bars + pdp_ip0 up. */
	st.bars = 2u;
	st.signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
	snprintf(st.operator_name, sizeof(st.operator_name), "AT&T");
	pdp.flags = OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4;
	cellui_ftm_format_sections(&rf, &st, &mgr, &pdp, &dash);
	assert(dash.count == 8u);
	assert(strstr(dash.header, "5G NR") != NULL);
	assert(strcmp(dash.rows[0].value, "AT&T") == 0);
	assert(strstr(dash.rows[1].value, "5G NR") != NULL);
	assert(strcmp(dash.rows[3].value, "2/4 bars (RF telemetry pending)") == 0);
	assert(strstr(dash.rows[4].value, "pdp_ip0") != NULL);
}

static void
test_ftminternal_window_reentrancy_guard(void)
{
	/* Re-entrant UIWindowDidBecomeVisibleNotification / viewDidAppear must never recurse into CREATE. */
	assert(cellui_ftm_window_action(true, true, false, false, true, false) == CELLUI_FTM_WIN_ACTION_NONE);
	assert(cellui_ftm_window_action(true, true, true, false, true, false) == CELLUI_FTM_WIN_ACTION_NONE);
	assert(cellui_ftm_window_action(false, false, false, false, false, false) == CELLUI_FTM_WIN_ACTION_NONE);
	assert(cellui_ftm_window_action(false, true, false, false, false, false) == CELLUI_FTM_WIN_ACTION_CREATE);
	assert(cellui_ftm_window_action(false, true, true, true, false, true) == CELLUI_FTM_WIN_ACTION_NONE);
	assert(cellui_ftm_window_action(false, true, true, false, false, true) == CELLUI_FTM_WIN_ACTION_PRESENT);
	assert(cellui_ftm_window_action(false, true, true, true, true, true) == CELLUI_FTM_WIN_ACTION_PRESENT);
	assert(cellui_ftm_window_action(false, true, true, true, false, false) == CELLUI_FTM_WIN_ACTION_PRESENT);

	/* Bounds validation & resize transitions prevent 0x0 blank dashboard windows. */
	assert(!cellui_ftm_rect_is_valid(0.0, 0.0));
	assert(!cellui_ftm_rect_is_valid(119.0, 953.0));
	assert(cellui_ftm_rect_is_valid(440.0, 953.333));
	assert(cellui_ftm_rect_needs_update(0.0, 0.0, 440.0, 953.333));
	assert(cellui_ftm_rect_needs_update(440.0, 953.333, 953.333, 440.0));
	assert(!cellui_ftm_rect_needs_update(440.0, 953.333, 440.1, 953.2));
	assert(!cellui_ftm_rect_needs_update(440.0, 953.333, 0.0, 0.0));

	assert(cellui_ftm_window_action_with_bounds(
	           false, true, false, false, false, false, false, false) == CELLUI_FTM_WIN_ACTION_NONE);
	assert(cellui_ftm_window_action_with_bounds(
	           false, true, true, false, false, false, false, false) == CELLUI_FTM_WIN_ACTION_CREATE);
	assert(cellui_ftm_window_action_with_bounds(
	           false, true, true, true, true, false, true, true) == CELLUI_FTM_WIN_ACTION_PRESENT);
	assert(cellui_ftm_window_action_with_bounds(
	           false, true, true, true, true, false, true, false) == CELLUI_FTM_WIN_ACTION_NONE);

	/* Scene activation gating avoids stealing key window mid-connect unless fallback is enabled. */
	assert(cellui_ftm_scene_is_acceptable(0L, false));
	assert(cellui_ftm_scene_is_acceptable(0L, true));
	assert(!cellui_ftm_scene_is_acceptable(1L, false));
	assert(cellui_ftm_scene_is_acceptable(1L, true));
	assert(!cellui_ftm_scene_is_acceptable(2L, true));
	assert(!cellui_ftm_scene_is_acceptable(-1L, true));

	int win1 = 1, win2 = 2, vc1 = 3, vc2 = 4;
	assert(!cellui_ftm_should_handle_window_notification(&win1, &win1));
	assert(cellui_ftm_should_handle_window_notification(&win2, &win1));
	assert(cellui_ftm_should_handle_window_notification(&win1, NULL));

	assert(!cellui_ftm_should_handle_vc_appear(&vc1, &vc1));
	assert(cellui_ftm_should_handle_vc_appear(&vc2, &vc1));
	assert(cellui_ftm_should_handle_vc_appear(&vc1, NULL));
}

static void
test_ftminternal_xpc_and_abm_guards(void)
{
	/* Blocked XPC services must fast-cancel only baseband/ABM services, never CoreTelephony/FrontBoard. */
	assert(cellui_ftm_is_blocked_xpc_service("com.apple.basebandd.xpc"));
	assert(cellui_ftm_is_blocked_xpc_service("com.apple.basebandd.debug"));
	assert(cellui_ftm_is_blocked_xpc_service("com.apple.abm.helper"));
	assert(cellui_ftm_is_blocked_xpc_service("com.apple.ABM.service"));
	assert(!cellui_ftm_is_blocked_xpc_service("com.apple.commcenter.coretelephony.xpc"));
	assert(!cellui_ftm_is_blocked_xpc_service("com.apple.frontboard.workspace"));
	assert(!cellui_ftm_is_blocked_xpc_service(""));
	assert(!cellui_ftm_is_blocked_xpc_service(NULL));

	/* ABM class filter must catch ObjC/Swift ABM wrappers in FTMInternal/Telephony, never UI/unrelated modules. */
	assert(cellui_ftm_is_abm_class_name("ABMWrapper", "/Applications/FTMInternal.app/FTMInternal"));
	assert(cellui_ftm_is_abm_class_name("_TtC11FTMInternal10ABMWrapper", "/Applications/FTMInternal.app/FTMInternal"));
	assert(cellui_ftm_is_abm_class_name("FTMInternal.ABMClient", "/Applications/FTMInternal.app/FTMInternal"));
	assert(cellui_ftm_is_abm_class_name("ABMManager", "/System/Library/PrivateFrameworks/BasebandSettings.framework/BasebandSettings"));
	assert(!cellui_ftm_is_abm_class_name("FTMInternal.ABMStatusViewController", "/Applications/FTMInternal.app/FTMInternal"));
	assert(!cellui_ftm_is_abm_class_name("FTMInternal.ABMCardView", "/Applications/FTMInternal.app/FTMInternal"));
	assert(!cellui_ftm_is_abm_class_name("LACCompanionABMMonitor", "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication"));
	assert(!cellui_ftm_is_abm_class_name("CBABModuleiOS", "/System/Library/PrivateFrameworks/CoreBrightness.framework/CoreBrightness"));
	assert(!cellui_ftm_is_abm_class_name(NULL, NULL));

	/* Disabled XPC redirect target must not match the blocked baseband/ABM prefix filter. */
	assert(strcmp(cellui_ftm_disabled_xpc_service_name(), "com.oneios.disabled.basebandd.xpc") == 0);
	assert(!cellui_ftm_is_blocked_xpc_service(cellui_ftm_disabled_xpc_service_name()));

	/* ForegroundInactive (1) must be accepted when allow_inactive=true during scene-create. */
	assert(cellui_ftm_scene_is_acceptable(1L, true));

	/* Dynamic ABMWrapper method action mapping across all return types and skip rules. */
	assert(cellui_ftm_abm_method_action(NULL, 'v', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("", 'v', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("start", 'v', 9u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("bounds", '{', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("pair", '(', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("arr", '[', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("bad", '\0', 2u) == CELLUI_FTM_ABM_SKIP);
	assert(cellui_ftm_abm_method_action("metric", 'd', 2u) == CELLUI_FTM_ABM_SKIP);

	const char *skip_sels[] = {
		"dealloc", ".cxx_construct", ".cxx_destruct", "retain", "release",
		"autorelease", "retainCount", "description", "debugDescription", "hash",
		"isEqual:", "class", "superclass", "self", "delegate", "setDelegate:",
		"respondsToSelector:", "conformsToProtocol:", "isKindOfClass:", "isMemberOfClass:",
	};
	for (size_t i = 0u; i < sizeof(skip_sels) / sizeof(skip_sels[0]); i++) {
		assert(cellui_ftm_abm_method_action(skip_sels[i], 'v', 2u) == CELLUI_FTM_ABM_SKIP);
		assert(cellui_ftm_abm_method_action(skip_sels[i], '@', 2u) == CELLUI_FTM_ABM_SKIP);
		assert(cellui_ftm_abm_method_action(skip_sels[i], 'B', 2u) == CELLUI_FTM_ABM_SKIP);
	}

	assert(cellui_ftm_abm_method_action("init", '@', 2u) == CELLUI_FTM_ABM_NOOP_INIT);
	assert(cellui_ftm_abm_method_action("initWithDelegate:", '@', 3u) == CELLUI_FTM_ABM_NOOP_INIT);
	assert(cellui_ftm_abm_method_action("initWithQueue:error:", '@', 4u) == CELLUI_FTM_ABM_NOOP_INIT);
	assert(cellui_ftm_abm_method_action("initState", 'v', 2u) == CELLUI_FTM_ABM_NOOP_VOID);
	assert(cellui_ftm_abm_method_action("listen", 'v', 2u) == CELLUI_FTM_ABM_NOOP_VOID);
	assert(cellui_ftm_abm_method_action("stopListening", 'v', 2u) == CELLUI_FTM_ABM_NOOP_VOID);
	assert(cellui_ftm_abm_method_action("sendConfig:withFlags:", 'v', 8u) == CELLUI_FTM_ABM_NOOP_VOID);
	assert(cellui_ftm_abm_method_action("isAvailable", 'B', 2u) == CELLUI_FTM_ABM_NOOP_BOOL_NO);
	assert(cellui_ftm_abm_method_action("connect", 'c', 2u) == CELLUI_FTM_ABM_NOOP_BOOL_NO);
	assert(cellui_ftm_abm_method_action("copyStatus", '@', 2u) == CELLUI_FTM_ABM_NOOP_NIL);

	const char scalar_types[] = { 'i', 'I', 'l', 'L', 'q', 'Q', 's', 'S', 'C' };
	for (size_t i = 0u; i < sizeof(scalar_types); i++) {
		assert(cellui_ftm_abm_method_action("getState", scalar_types[i], 2u) == CELLUI_FTM_ABM_NOOP_ZERO);
	}
}

static void
test_native_ct_band_sim_and_radio_helpers(void)
{
	struct ob_cell_state st;
	struct ob_cell_manager_state mgr;
	struct ob_cell_rf_state rf;

	ob_cell_state_init(&st);
	ob_cell_manager_state_init(&mgr);
	ob_cell_rf_state_init(&rf);

	/* Empty / absent state reports radio dead, no SIM tray, 0 dual-sim cap, NotRegistered. */
	assert(cellui_ct_radio_is_dead(NULL));
	assert(cellui_ct_radio_is_dead(&st));
	assert(strcmp(cellui_ct_sim_tray_status(NULL), "kCTSIMSupportSIMTrayInsertedNoSIM") == 0);
	assert(strcmp(cellui_ct_sim_tray_status(&st), "kCTSIMSupportSIMTrayInsertedNoSIM") == 0);
	assert(cellui_ct_dual_sim_capability(&st, &mgr) == 0);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusNotRegistered") == 0);
	assert(strcmp(cellui_sub_slot_label(0u), "Primary") == 0);
	assert(strcmp(cellui_sub_slot_label(1u), "Primary") == 0);
	assert(strcmp(cellui_sub_slot_label(2u), "Secondary") == 0);

	/* Active single SIM + radio on + 5G NR. */
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_RADIO_ON;
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	assert(!cellui_ct_radio_is_dead(&st));
	assert(strcmp(cellui_ct_sim_tray_status(&st), "kCTSIMSupportSIMTrayInsertedWithSIM") == 0);
	assert(cellui_ct_dual_sim_capability(&st, NULL) == 1);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusRegisteredHome") == 0);

	/* Dual SIM via flag or manager slot_count >= 2. */
	mgr.slot_count = 2u;
	assert(cellui_ct_dual_sim_capability(&st, &mgr) == 2);
	st.flags |= OB_CELL_FLAG_DUAL_SIM;
	assert(cellui_ct_dual_sim_capability(&st, NULL) == 2);

	/* Registration display status & integer status mapping across states. */
	st.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY; /* radio off */
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	assert(!cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 1u);

	st.flags |= OB_CELL_FLAG_RADIO_ON;
	assert(cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 2u);

	st.reg_state = OB_CELL_REG_ROAMING;
	assert(cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 5u);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusRegisteredRoaming") == 0);
	st.reg_state = OB_CELL_REG_SEARCHING;
	assert(!cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 3u);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusSearching") == 0);
	st.reg_state = OB_CELL_REG_DENIED;
	assert(!cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 4u);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusDenied") == 0);
	st.reg_state = OB_CELL_REG_EMERGENCY;
	assert(!cellui_is_registered(&st));
	assert(cellui_st_reg_status(&st) == 1u);
	assert(strcmp(cellui_ct_reg_display_status_symbol(&st), "kCTRegistrationStatusEmergencyOnly") == 0);

	/* Band info key symbols for 5G NR / LTE / 3G / GSM. */
	rf.valid = 1u;
	rf.rat = OB_CELL_RAT_5G_NR;
	rf.flags = OB_CELL_RF_FLAG_NR_SA;
	assert(strcmp(cellui_rf_band_info_key_symbol(&rf, &st), "kCTRegistrationRadioAccessTechnologyNR") == 0);

	ob_cell_rf_state_init(&rf);
	rf.valid = 1u;
	rf.rat = OB_CELL_RAT_LTE_CA;
	st.rat = OB_CELL_RAT_LTE_CA;
	assert(strcmp(cellui_rf_band_info_key_symbol(&rf, &st), "kCTRegistrationRadioAccessTechnologyLTE") == 0);

	rf.rat = OB_CELL_RAT_3G;
	st.rat = OB_CELL_RAT_3G;
	assert(strcmp(cellui_rf_band_info_key_symbol(&rf, &st), "kCTRegistrationRadioAccessTechnologyUTRAN") == 0);

	rf.rat = OB_CELL_RAT_GSM;
	st.rat = OB_CELL_RAT_GSM;
	assert(strcmp(cellui_rf_band_info_key_symbol(&rf, &st), "kCTRegistrationRadioAccessTechnologyGSM") == 0);

	/* CTDataStatus indicator / radioTechnology / dataBearerTechnology enum mappings. */
	assert(cellui_rat_to_data_status_indicator(NULL) == 0L);
	assert(cellui_rat_to_data_status_radio_tech(NULL) == 0L);
	assert(cellui_rat_to_data_status_bearer_tech(NULL, NULL) == 0L);

	st.reg_state = OB_CELL_REG_SEARCHING;
	st.rat = OB_CELL_RAT_5G_NR;
	assert(cellui_rat_to_data_status_indicator(&st) == 0L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 0L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, NULL) == 0L);

	st.reg_state = OB_CELL_REG_HOME;
	st.rat = OB_CELL_RAT_5G_NR;
	assert(cellui_rat_to_data_status_indicator(&st) == 8L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 10L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, NULL) == 6L);

	ob_cell_rf_state_init(&rf);
	rf.valid = 1u;
	rf.rat = OB_CELL_RAT_5G_NR;
	rf.flags = OB_CELL_RF_FLAG_NR_SA;
	assert(cellui_rat_to_data_status_bearer_tech(&st, &rf) == 6L);

	rf.flags = OB_CELL_RF_FLAG_NR_NSA;
	assert(cellui_rat_to_data_status_bearer_tech(&st, &rf) == 5L);

	st.rat = OB_CELL_RAT_LTE;
	assert(cellui_rat_to_data_status_indicator(&st) == 7L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 7L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, &rf) == 4L);

	st.rat = OB_CELL_RAT_LTE_CA;
	assert(cellui_rat_to_data_status_indicator(&st) == 7L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 7L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, &rf) == 4L);

	st.rat = OB_CELL_RAT_3G;
	assert(cellui_rat_to_data_status_indicator(&st) == 3L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 2L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, NULL) == 1L);

	st.rat = OB_CELL_RAT_EDGE;
	assert(cellui_rat_to_data_status_indicator(&st) == 2L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 0L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, NULL) == 0L);

	st.rat = OB_CELL_RAT_GSM;
	assert(cellui_rat_to_data_status_indicator(&st) == 1L);
	assert(cellui_rat_to_data_status_radio_tech(&st) == 0L);
	assert(cellui_rat_to_data_status_bearer_tech(&st, NULL) == 0L);
}

static void
test_plmn_and_ctplan_dynamic_helpers(void)
{
	/* PLMN component parsing: decimal base 10 (leading zeros preserved as decimal, never octal). */
	uint32_t num = 12345u;
	assert(cellui_parse_plmn_component("310", &num) && num == 310u);
	assert(cellui_parse_plmn_component("410", &num) && num == 410u);
	assert(cellui_parse_plmn_component("010", &num) && num == 10u);
	assert(cellui_parse_plmn_component("01", &num) && num == 1u);
	assert(cellui_parse_plmn_component("00", &num) && num == 0u);
	assert(cellui_parse_plmn_component("999", &num) && num == 999u);
	assert(cellui_parse_plmn_component("001", NULL));

	/* Invalid PLMN strings fail without modifying *out. */
	const char *bad_plmn[] = {
		NULL, "", "31a", "-310", "+310", " 310", "310 ", "3100", "12345", "abc"
	};
	for (size_t i = 0u; i < sizeof(bad_plmn) / sizeof(bad_plmn[0]); i++) {
		num = 777u;
		assert(!cellui_parse_plmn_component(bad_plmn[i], &num));
		assert(num == 777u);
	}

	/* CTCellularPlanManager dynamic area matching: strictly PendingTransfer or Provisioning. */
	assert(cellui_ctplan_dyn_area("plansPendingTransfer") == CELLUI_CTPLAN_AREA_PENDING_TRANSFER);
	assert(cellui_ctplan_dyn_area("pendingTransferPlansWithCompletion:") == CELLUI_CTPLAN_AREA_PENDING_TRANSFER);
	assert(cellui_ctplan_dyn_area("startProvisioning:") == CELLUI_CTPLAN_AREA_PROVISIONING);
	assert(cellui_ctplan_dyn_area("isProvisioningInProgress") == CELLUI_CTPLAN_AREA_PROVISIONING);
	assert(cellui_ctplan_dyn_area("planItemsWithCompletion:") == CELLUI_CTPLAN_AREA_NONE);
	assert(cellui_ctplan_dyn_area("danglingPlanItemsShouldUpdate:completion:") == CELLUI_CTPLAN_AREA_NONE);
	assert(cellui_ctplan_dyn_area("") == CELLUI_CTPLAN_AREA_NONE);
	assert(cellui_ctplan_dyn_area(NULL) == CELLUI_CTPLAN_AREA_NONE);

	/* PendingTransfer list classification rejects Provisioning and non-list/mutator selectors. */
	assert(cellui_ctplan_sel_is_pending_list("plansPendingTransfer"));
	assert(cellui_ctplan_sel_is_pending_list("getPlansPendingTransferWithCompletion:"));
	assert(cellui_ctplan_sel_is_pending_list("planItemsPendingTransferWithError:"));
	assert(!cellui_ctplan_sel_is_pending_list("activatePlanPendingTransfer:completion:"));
	assert(!cellui_ctplan_sel_is_pending_list("deletePlanPendingTransfer:completion:"));
	assert(!cellui_ctplan_sel_is_pending_list("cancelPendingTransferPlan:completion:"));
	assert(!cellui_ctplan_sel_is_pending_list("isPendingTransferSupported"));
	assert(!cellui_ctplan_sel_is_pending_list("plansProvisioningWithError:"));

	/* PendingTransfer list getters ('@' return). */
	assert(cellui_ctplan_dyn_classify("plansPendingTransfer", '@', 2u, "", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_0);
	assert(cellui_ctplan_dyn_classify("plansPendingTransferWithError:", '@', 3u, "^@", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_ERR);
	assert(cellui_ctplan_dyn_classify("plansPendingTransferShouldUpdate:", '@', 3u, "B", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL);
	assert(cellui_ctplan_dyn_classify("plansPendingTransferWithUpdate:error:", '@', 4u, "B", "^@", "") ==
	       CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL_ERR);
	/* Provisioning object getters and mutators must NOT be misclassified as empty arrays. */
	assert(cellui_ctplan_dyn_classify("provisioningState", '@', 2u, "", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("activatePlanPendingTransfer:", '@', 3u, "@", "", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("copyPlansPendingTransfer", '@', 2u, "", "", "") == CELLUI_CTPLAN_DYN_SKIP);

	/* BOOL ('B'/'c') getters across PendingTransfer & Provisioning. */
	assert(cellui_ctplan_dyn_classify("isProvisioningActive", 'B', 2u, "", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_BOOL_NO_0);
	assert(cellui_ctplan_dyn_classify("canSupportPendingTransferWithError:", 'c', 3u, "^@", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_BOOL_NO_ERR);
	assert(cellui_ctplan_dyn_classify("provisioningEnabledForContext:", 'B', 3u, "@\"CTX\"", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_BOOL_NO_OBJ);
	assert(cellui_ctplan_dyn_classify("isProvisioningReady:", 'B', 3u, "B", "", "") ==
	       CELLUI_CTPLAN_DYN_RET_BOOL_NO_BOOL);
	assert(cellui_ctplan_dyn_classify("isProvisioningWithCompletion:", 'B', 3u, "@?", "", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("provisioningCheck:extra:", 'B', 4u, "@", "@", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);

	/* Void completion handlers require strict '@?' encoding and safe arity/arg types. */
	assert(cellui_ctplan_dyn_classify("plansPendingTransferWithCompletion:", 'v', 3u, "@?", "", "") ==
	       CELLUI_CTPLAN_DYN_COMP_0);
	assert(cellui_ctplan_dyn_classify("startProvisioningWithCompletion:", 'v', 3u, "@?", "", "") ==
	       CELLUI_CTPLAN_DYN_COMP_0);
	assert(cellui_ctplan_dyn_classify("plansPendingTransferShouldUpdate:completion:", 'v', 4u, "B", "@?", "") ==
	       CELLUI_CTPLAN_DYN_COMP_BOOL);
	assert(cellui_ctplan_dyn_classify("startProvisioningForContext:completion:", 'v', 4u, "@", "@?", "") ==
	       CELLUI_CTPLAN_DYN_COMP_OBJ);
	assert(cellui_ctplan_dyn_classify("startProvisioningWithMode:completion:", 'v', 4u, "q", "@?", "") ==
	       CELLUI_CTPLAN_DYN_COMP_INT);
	assert(cellui_ctplan_dyn_classify("didProvisioningPlan:isEnable:completion:", 'v', 5u, "@", "B", "@?") ==
	       CELLUI_CTPLAN_DYN_COMP_2ARG);

	/* Critical safety invariants: plain '@' is NEVER treated as a block '@?', structs & lifecycle skipped. */
	assert(cellui_ctplan_dyn_classify("setProvisioningDelegate:", 'v', 3u, "@", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("didUpdatePendingTransfer:", 'v', 3u, "@", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("setProvisioningInfo:forContext:", 'v', 4u, "@", "@", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("provisioningFrame:completion:", 'v', 4u, "{CGRect=dddd}", "@?", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("initProvisioning", '@', 2u, "", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("initWithProvisioning:", 'v', 3u, "@?", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify(".cxx_destructProvisioning", 'v', 2u, "", "", "") == CELLUI_CTPLAN_DYN_SKIP);
	assert(cellui_ctplan_dyn_classify("planItemsWithCompletion:", 'v', 3u, "@?", "", "") ==
	       CELLUI_CTPLAN_DYN_SKIP);
}

static void
test_ims_registration_and_voice_vs_sms_caps(void)
{
	struct ob_cell_rf_state rf;
	struct ob_cell_manager_state mgr;
	bool voice = true;
	bool sms = true;

	/* NULL inputs report unregistered Voice=false, SMS=false. */
	assert(!cellui_ims_is_registered(NULL, NULL));
	cellui_ims_registration_caps(NULL, NULL, &voice, &sms);
	assert(!voice && !sms);

	/* Cellular RF registered alone without IMS registration must NOT report IMS registered. */
	ob_cell_rf_state_init(&rf);
	rf.valid = 1u;
	rf.rat = OB_CELL_RAT_5G_NR;
	rf.flags = OB_CELL_RF_FLAG_NR_SA;
	ob_cell_manager_state_init(&mgr);
	mgr.ims_reg_state = 0u;
	assert(!cellui_ims_is_registered(&rf, &mgr));
	assert(!cellui_ims_is_registered(&rf, NULL));
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(!voice && !sms);
	assert(strcmp(cellui_ims_status_display(&mgr), "Off") == 0);

	/* Registering (2) and Unavailable/Failed (3) must return NO even if RF had a stale flag. */
	rf.flags |= OB_CELL_RF_FLAG_IMS_REGISTERED;
	mgr.ims_reg_state = 0u;
	assert(!cellui_ims_is_registered(&rf, &mgr));
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(!voice && !sms);

	mgr.ims_reg_state = 2u;
	assert(!cellui_ims_is_registered(&rf, &mgr));
	assert(strcmp(cellui_ims_status_display(&mgr), "Registering") == 0);
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(!voice && !sms);

	mgr.ims_reg_state = 3u;
	assert(!cellui_ims_is_registered(&rf, &mgr));
	assert(strcmp(cellui_ims_status_display(&mgr), "Unavailable") == 0);
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(!voice && !sms);

	/* Registered (1) without SMS-over-IMS capability sets Voice=true and SMS=false ("Voice", not "Voice & SMS"). */
	mgr.ims_reg_state = 1u;
	mgr.flags = OB_CELL_MGR_FLAG_VOLTE_ENABLED;
	assert(cellui_ims_is_registered(&rf, &mgr));
	assert(cellui_ims_is_registered(NULL, &mgr));
	assert(strcmp(cellui_ims_status_display(&mgr), "VoLTE / IMS Registered") == 0);
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(voice && !sms);

	/* RF fallback when mgr is NULL (kernel manager sysctl absent) sets Voice=true, SMS=false. */
	assert(cellui_ims_is_registered(&rf, NULL));
	cellui_ims_registration_caps(&rf, NULL, &voice, &sms);
	assert(voice && !sms);

	/* SMS-over-IMS only turns YES when OB_CELL_MGR_FLAG_SMS_OVER_IMS is active AND Voice IMS is registered. */
	mgr.flags |= OB_CELL_MGR_FLAG_SMS_OVER_IMS;
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(voice && sms);

	mgr.ims_reg_state = 3u;
	cellui_ims_registration_caps(&rf, &mgr, &voice, &sms);
	assert(!voice && !sms);

	/* FTM dashboard row 5 ("VoLTE / IMS") respects mgr.ims_reg_state != 1 even if RF has stale flag. */
	struct ob_cell_state st;
	struct ob_cell_pdp_config pdp;
	struct cellui_ftm_dashboard dash;
	ob_cell_state_init(&st);
	memset(&pdp, 0, sizeof(pdp));
	mgr.ims_reg_state = 3u;
	cellui_ftm_format_sections(&rf, &st, &mgr, &pdp, &dash);
	assert(strcmp(dash.rows[5].title, "VoLTE / IMS") == 0);
	assert(strcmp(dash.rows[5].value, "Unavailable") == 0);
}

static void
test_local_info_rat_pref_usage_throttle_and_msisdn_format(void)
{
	struct ob_cell_local_info raw;
	struct ob_cell_local_info dec;
	char disp[48];

	ob_cell_local_info_init(&raw);
	raw.flags = OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC | OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI;
	raw.tac = 54321u;
	raw.pci = 317u;
	raw.cell_id = 987654321ULL;
	memcpy(raw.msisdn, "+15551234567", 12u);
	raw.slot_id = 1u;
	raw.rat_pref = OB_CELL_RAT_PREF_5G_ON;
	raw.nr_sa_enabled = 1u;

	assert(cellui_decode_local_info((const uint8_t *)&raw, sizeof(raw), &dec));
	assert(dec.flags == raw.flags);
	assert(dec.tac == 54321u && dec.pci == 317u && dec.cell_id == 987654321ULL);
	assert(strcmp(dec.msisdn, "+15551234567") == 0);
	assert(dec.rat_pref == OB_CELL_RAT_PREF_5G_ON && dec.nr_sa_enabled == 1u);

	assert(cellui_rat_pref_to_max_data_rate(OB_CELL_RAT_PREF_5G_AUTO) == 4L);
	assert(cellui_rat_pref_to_max_data_rate(OB_CELL_RAT_PREF_5G_ON) == 4L);
	assert(cellui_rat_pref_to_max_data_rate(OB_CELL_RAT_PREF_LTE) == 3L);
	assert(cellui_rat_pref_is_smart_data_mode(OB_CELL_RAT_PREF_5G_AUTO));
	assert(!cellui_rat_pref_is_smart_data_mode(OB_CELL_RAT_PREF_5G_ON));
	assert(cellui_rat_pref_from_ct_selection(3L, true) == OB_CELL_RAT_PREF_LTE);
	assert(cellui_rat_pref_from_ct_selection(4L, true) == OB_CELL_RAT_PREF_5G_AUTO);
	assert(cellui_rat_pref_from_ct_selection(4L, false) == OB_CELL_RAT_PREF_5G_ON);

	assert(cellui_rat_pref_encode_sysctl(OB_CELL_RAT_PREF_LTE, OB_CELL_NR_SA_UNCHANGED) == 2);
	assert(cellui_rat_pref_encode_sysctl(OB_CELL_RAT_PREF_5G_ON, 1u) == 0x101);
	assert(cellui_rat_pref_encode_sysctl(OB_CELL_RAT_PREF_5G_AUTO, 0u) == 0x200);

	assert(!cellui_usage_refresh_should_suppress(1000ULL, 0ULL, 1500ULL));
	assert(cellui_usage_refresh_should_suppress(2000ULL, 1000ULL, 1500ULL));
	assert(!cellui_usage_refresh_should_suppress(2500ULL, 1000ULL, 1500ULL));

	assert(cellui_format_display_phone_number("+15551234567", disp, sizeof(disp)));
	assert(strcmp(disp, "+1 (555) 123-4567") == 0);
	assert(cellui_format_display_phone_number("5551234567", disp, sizeof(disp)));
	assert(strcmp(disp, "(555) 123-4567") == 0);
	assert(cellui_format_display_phone_number("+442079460958", disp, sizeof(disp)));
	assert(strcmp(disp, "+442079460958") == 0);
	assert(!cellui_format_display_phone_number("", disp, sizeof(disp)));
}

static uint64_t
test_sat_add_u64(uint64_t a, uint64_t b)
{
	return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static uint64_t
test_usage_since_baseline(uint64_t raw, uint64_t baseline, bool *stale_cleared)
{
	if (stale_cleared) {
		*stale_cleared = false;
	}
	if (raw < baseline) {
		if (stale_cleared) {
			*stale_cleared = true;
		}
		return raw;
	}
	return raw - baseline;
}

static void
test_rat_pref_ordering_and_usage_baseline_math(void)
{
	/* Both legacy <=2 and CTDataRate4G=3 map to LTE; CTDataRate5G=4 maps to 5G Auto/On per smart mode. */
	assert(cellui_rat_pref_from_ct_selection(2L, true) == OB_CELL_RAT_PREF_LTE);
	assert(cellui_rat_pref_from_ct_selection(2L, false) == OB_CELL_RAT_PREF_LTE);
	assert(cellui_rat_pref_from_ct_selection(3L, false) == OB_CELL_RAT_PREF_LTE);
	assert(cellui_rat_pref_from_ct_selection(3L, true) == OB_CELL_RAT_PREF_LTE);
	assert(cellui_rat_pref_from_ct_selection(4L, true) == OB_CELL_RAT_PREF_5G_AUTO);
	assert(cellui_rat_pref_from_ct_selection(4L, false) == OB_CELL_RAT_PREF_5G_ON);

	/* Simulated Darwin 27 sequence: setSmartDataMode:enable: runs before setMaxDataRate:rate:. */
	bool smart = true;
	uint8_t pref = OB_CELL_RAT_PREF_5G_AUTO;
	/* Switch 5G Auto -> LTE: smart=false, then maxDataRate=3 -> LTE */
	smart = false;
	pref = cellui_rat_pref_from_ct_selection(3L, smart);
	assert(pref == OB_CELL_RAT_PREF_LTE);
	assert((cellui_rat_pref_encode_sysctl(pref, OB_CELL_NR_SA_UNCHANGED) & 0xFF) == OB_CELL_RAT_PREF_LTE);
	/* Switch LTE -> 5G Auto: smart=true (no LTE overwrite yet), then maxDataRate=4 -> 5G_AUTO */
	smart = true;
	pref = cellui_rat_pref_from_ct_selection(4L, smart);
	assert(pref == OB_CELL_RAT_PREF_5G_AUTO);
	/* Switch 5G Auto -> 5G On: smart=false, rate stays 4 -> 5G_ON */
	smart = false;
	pref = cellui_rat_pref_from_ct_selection(4L, smart);
	assert(pref == OB_CELL_RAT_PREF_5G_ON);

	/* Usage counter saturation + reset baseline subtraction / reboot recovery. */
	assert(test_sat_add_u64(1024ULL, 2048ULL) == 3072ULL);
	assert(test_sat_add_u64(UINT64_MAX - 10ULL, 100ULL) == UINT64_MAX);

	bool stale = false;
	assert(test_usage_since_baseline(500000ULL, 125000ULL, &stale) == 375000ULL && !stale);
	assert(test_usage_since_baseline(125000ULL, 125000ULL, &stale) == 0ULL && !stale);
	assert(test_usage_since_baseline(4096ULL, 125000ULL, &stale) == 4096ULL && stale);
}

static void
test_usage_period_clamp_label_and_rat_coalescing(void)
{
	assert(cellui_usage_period_count(0u) == 2u);
	assert(cellui_usage_period_count(1u) == 2u);
	assert(cellui_usage_period_count(2u) == 2u);
	assert(cellui_usage_period_count(5u) == 5u);
	assert(cellui_usage_period_count(8u) == 8u);
	assert(cellui_usage_period_count(9u) == 8u);
	assert(cellui_usage_period_count(64u) == 8u);
	assert(strcmp(cellui_usage_system_service_label(), "General") == 0);

	/* 5G Auto -> LTE: setSmartDataMode:NO followed ~0.5 ms later by setMaxDataRate:3 cancels deferred 5G_ON. */
	struct cellui_rat_coalesce_state cs;
	uint8_t deferred_pref = 0xFFu;
	cellui_rat_coalesce_init(&cs, OB_CELL_RAT_PREF_5G_AUTO);
	assert(cs.smart_data_mode && cs.rat_pref == OB_CELL_RAT_PREF_5G_AUTO);
	uint32_t gen1 = cellui_rat_coalesce_begin_smart(&cs, false);
	assert(!cs.smart_data_mode && cs.pending_smart_commit);
	assert(cellui_rat_coalesce_commit_max_rate(&cs, 3L) == OB_CELL_RAT_PREF_LTE);
	assert(cs.rat_pref == OB_CELL_RAT_PREF_LTE && !cs.pending_smart_commit);
	assert(!cellui_rat_coalesce_finish_smart(&cs, gen1, &deferred_pref));
	assert(deferred_pref == 0xFFu);

	/* 5G Auto -> 5G On (no setMaxDataRate call): deferred timer commits OB_CELL_RAT_PREF_5G_ON once. */
	cellui_rat_coalesce_init(&cs, OB_CELL_RAT_PREF_5G_AUTO);
	uint32_t gen2 = cellui_rat_coalesce_begin_smart(&cs, false);
	assert(cellui_rat_coalesce_finish_smart(&cs, gen2, &deferred_pref));
	assert(deferred_pref == OB_CELL_RAT_PREF_5G_ON && cs.rat_pref == OB_CELL_RAT_PREF_5G_ON);
	assert(!cellui_rat_coalesce_finish_smart(&cs, gen2, &deferred_pref));

	/* 5G Auto -> 5G On (with setMaxDataRate:4 within 50 ms): commits 5G_ON and cancels timer. */
	cellui_rat_coalesce_init(&cs, OB_CELL_RAT_PREF_5G_AUTO);
	uint32_t gen3 = cellui_rat_coalesce_begin_smart(&cs, false);
	assert(cellui_rat_coalesce_commit_max_rate(&cs, 4L) == OB_CELL_RAT_PREF_5G_ON);
	assert(!cellui_rat_coalesce_finish_smart(&cs, gen3, &deferred_pref));

	/* LTE -> 5G Auto: setSmartDataMode:YES then setMaxDataRate:4 -> 5G_AUTO, timer cancelled. */
	cellui_rat_coalesce_init(&cs, OB_CELL_RAT_PREF_LTE);
	uint32_t gen4 = cellui_rat_coalesce_begin_smart(&cs, true);
	assert(cellui_rat_coalesce_commit_max_rate(&cs, 4L) == OB_CELL_RAT_PREF_5G_AUTO);
	assert(!cellui_rat_coalesce_finish_smart(&cs, gen4, &deferred_pref));

	/* Deferred smart-mode timer alone while in LTE never switches out of LTE. */
	cellui_rat_coalesce_init(&cs, OB_CELL_RAT_PREF_LTE);
	uint32_t gen5 = cellui_rat_coalesce_begin_smart(&cs, true);
	assert(!cellui_rat_coalesce_finish_smart(&cs, gen5, &deferred_pref));
	assert(cs.rat_pref == OB_CELL_RAT_PREF_LTE);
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
	test_manager_sim_and_apn_helpers();
	test_ftminternal_rf_telemetry_and_redirect_helpers();
	test_pdp_interface_and_ftm_dashboard_formatting();
	test_ftminternal_window_reentrancy_guard();
	test_ftminternal_xpc_and_abm_guards();
	test_native_ct_band_sim_and_radio_helpers();
	test_plmn_and_ctplan_dynamic_helpers();
	test_ims_registration_and_voice_vs_sms_caps();
	test_local_info_rat_pref_usage_throttle_and_msisdn_format();
	test_rat_pref_ordering_and_usage_baseline_math();
	test_usage_period_clamp_label_and_rat_coalescing();
	printf("userland/cellui: process/bootarg gates, CC/Settings/MG mapping, About anchor, status bar & firmware ok\n");
	return 0;
}
