/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 pure cellular UI mapping helpers shared by userland/cellui/OneiOSCellUI.m
 * (arm64e guest dylib) and userland/cellui/tests/test_cellui.c (host tests).
 *
 * Privacy invariant: reads ONLY sanitized fields in struct ob_cell_state (never ICCID, IMSI,
 * EID, IMEI, MSISDN, PLMN, or cell IDs).
 */
#ifndef ONEIOS_CELLUI_MAP_H
#define ONEIOS_CELLUI_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../drivers/cell/oneios_cell_proto.h"

/* Shared ABI contract with drivers/cell (bit 7 is OB_CELL_FLAG_XLAT464). */
#ifndef OB_CELL_FLAG_DATA_ENABLED
#define OB_CELL_FLAG_DATA_ENABLED (1u << 8)
#endif
#ifndef OB_CELL_IOC_SET_DATA
#define OB_CELL_IOC_SET_DATA 0x80044301u
#endif

enum {
	CELLUI_PROCESS_IGNORE = 0,
	CELLUI_PROCESS_SPRINGBOARD = 1,
	CELLUI_PROCESS_PREFERENCES = 2,
};

static inline int
cellui_classify_process(const char *prog)
{
	if (!prog) {
		return CELLUI_PROCESS_IGNORE;
	}
	if (strcmp(prog, "SpringBoard") == 0) {
		return CELLUI_PROCESS_SPRINGBOARD;
	}
	if (strcmp(prog, "Preferences") == 0) {
		return CELLUI_PROCESS_PREFERENCES;
	}
	return CELLUI_PROCESS_IGNORE;
}

static inline bool
cellui_has_bootarg_token(const char *bootargs, const char *token)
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
cellui_bootargs_disabled(const char *bootargs)
{
	return cellui_has_bootarg_token(bootargs, "oneios-cell=0") ||
	       cellui_has_bootarg_token(bootargs, "oneios-cell-ui=0");
}

static inline bool
cellui_decode_state(const uint8_t *buf, size_t len, struct ob_cell_state *out)
{
	if (!buf || !out || len > UINT32_MAX) {
		return false;
	}
	return ob_cell_from_payload(buf, (uint32_t)len, out);
}

static inline bool
cellui_is_registered(const struct ob_cell_state *st)
{
	return st && (st->flags & OB_CELL_FLAG_RADIO_ON) != 0 &&
	       st->sim_state == OB_CELL_SIM_READY &&
	       (st->reg_state == OB_CELL_REG_HOME || st->reg_state == OB_CELL_REG_ROAMING);
}

/* Maps sanitized RAT + registration state to STStatusBarDataCellularEntry.type (docs/cellular.md). */
static inline long
cellui_rat_to_statusbar_type(const struct ob_cell_state *st)
{
	if (!cellui_is_registered(st)) {
		return 0;
	}
	switch (st->rat) {
	case OB_CELL_RAT_5G_NR:  return 10; /* 5G */
	case OB_CELL_RAT_LTE_CA: return 6;  /* LTE */
	case OB_CELL_RAT_LTE:    return 6;  /* LTE */
	case OB_CELL_RAT_3G:     return 4;  /* UMTS / 3G */
	case OB_CELL_RAT_EDGE:   return 4;
	case OB_CELL_RAT_GSM:    return 4;
	default:                 return 0;
	}
}

/* Status bar cellular entry state: 5 = active service/searching bar display, 0 = off/disabled. */
static inline long
cellui_statusbar_status(const struct ob_cell_state *st)
{
	if (!st || (st->flags & OB_CELL_FLAG_RADIO_ON) == 0 || st->sim_state == OB_CELL_SIM_ABSENT) {
		return 0;
	}
	return 5;
}

static inline long
cellui_effective_bars(const struct ob_cell_state *st)
{
	if (!cellui_is_registered(st)) {
		return 0;
	}
	return (st->bars > 4u) ? 4L : (long)st->bars;
}

static inline bool
cellui_display_raw_value(const struct ob_cell_state *st)
{
	(void)st;
	/* Always show formatted cellular bars (`displayValue`) instead of raw dBm (e.g. `-104`). */
	return false;
}

static inline long
cellui_raw_signal_value(const struct ob_cell_state *st)
{
	if (st && st->signal_dbm != OB_CELL_SIGNAL_UNKNOWN) {
		return (long)st->signal_dbm;
	}
	return cellui_effective_bars(st);
}

static inline bool
cellui_is_retry_tick(unsigned int tick_sec)
{
	return tick_sec == 3u || tick_sec == 8u || tick_sec == 15u;
}

static inline bool
cellui_should_poll_publish(
    uint32_t seq, uint32_t last_seq, bool seq_valid, bool published_ok, unsigned int tick_sec)
{
	return !seq_valid || seq != last_seq || !published_ok || cellui_is_retry_tick(tick_sec);
}

/* STTelephonyRegistrationStatus style enum (0=unknown, 1=not registered, 2=home, 3=searching, 4=denied, 5=roaming). */
static inline unsigned long
cellui_st_reg_status(const struct ob_cell_state *st)
{
	if (!st || (st->flags & OB_CELL_FLAG_RADIO_ON) == 0) {
		return 1;
	}
	switch (st->reg_state) {
	case OB_CELL_REG_HOME:      return 2;
	case OB_CELL_REG_SEARCHING: return 3;
	case OB_CELL_REG_DENIED:    return 4;
	case OB_CELL_REG_ROAMING:   return 5;
	default:                    return 1;
	}
}

static inline const char *
cellui_ct_sim_status(uint8_t sim_state)
{
	switch (sim_state) {
	case OB_CELL_SIM_READY:      return "kCTSIMSupportSIMStatusReady";
	case OB_CELL_SIM_NOT_READY:  return "kCTSIMSupportSIMStatusNotReady";
	case OB_CELL_SIM_PIN_LOCKED: return "kCTSIMSupportSIMStatusPINLocked";
	case OB_CELL_SIM_PUK_LOCKED: return "kCTSIMSupportSIMStatusPUKLocked";
	case OB_CELL_SIM_ERROR:      return "kCTSIMSupportSIMStatusMemoryFailure";
	default:                     return "kCTSIMSupportSIMStatusNotInserted";
	}
}

static inline void
cellui_carrier_display(const struct ob_cell_state *st, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!st || (st->flags & OB_CELL_FLAG_RADIO_ON) == 0 || st->sim_state == OB_CELL_SIM_ABSENT) {
		return;
	}
	if (st->sim_state == OB_CELL_SIM_PIN_LOCKED) {
		snprintf(out, out_cap, "SIM Locked");
		return;
	}
	if (st->sim_state == OB_CELL_SIM_PUK_LOCKED) {
		snprintf(out, out_cap, "PUK Locked");
		return;
	}
	if (st->reg_state == OB_CELL_REG_SEARCHING) {
		snprintf(out, out_cap, "Searching...");
		return;
	}
	if (st->reg_state == OB_CELL_REG_EMERGENCY) {
		snprintf(out, out_cap, "SOS Only");
		return;
	}
	if (st->reg_state != OB_CELL_REG_HOME && st->reg_state != OB_CELL_REG_ROAMING) {
		snprintf(out, out_cap, "No Service");
		return;
	}
	if (st->operator_name[0] != '\0') {
		snprintf(out, out_cap, "%s", st->operator_name);
	} else {
		snprintf(out, out_cap, "Cellular");
	}
}

static inline void
cellui_modem_firmware_display(const struct ob_cell_state *st, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!st) {
		return;
	}
	if (st->baseband_version[0] != '\0') {
		snprintf(out, out_cap, "%s", st->baseband_version);
	} else if ((st->flags & OB_CELL_FLAG_RADIO_ON) != 0 || (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		snprintf(out, out_cap, "Host Modem");
	}
}

static inline bool
cellui_is_data_enabled(const struct ob_cell_state *st)
{
	return st && (st->flags & OB_CELL_FLAG_DATA_ENABLED) != 0;
}

static inline void
cellui_cc_settings(const struct ob_cell_state *st, bool *capable, bool *enabled, bool *airplane_mode)
{
	bool sim_present = st && (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0;
	bool radio_on = st && (st->flags & OB_CELL_FLAG_RADIO_ON) != 0;
	bool data_enabled = cellui_is_data_enabled(st);
	if (capable) {
		*capable = sim_present;
	}
	if (enabled) {
		*enabled = data_enabled;
	}
	if (airplane_mode) {
		*airplane_mode = !radio_on;
	}
}

static inline const char *
cellui_data_link_display(const struct ob_cell_state *st)
{
	if (st && (st->flags & OB_CELL_FLAG_DATA_CONNECTED) != 0) {
		return ((st->flags & OB_CELL_FLAG_XLAT464) != 0) ? "Connected (464XLAT)" : "Connected";
	}
	return "Disconnected";
}

static inline const char *
cellui_roaming_display(const struct ob_cell_state *st)
{
	if (st && ((st->flags & OB_CELL_FLAG_ROAMING) != 0 || st->reg_state == OB_CELL_REG_ROAMING)) {
		return "On";
	}
	return "Off";
}

static inline void
cellui_signal_display(const struct ob_cell_state *st, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!st) {
		snprintf(out, out_cap, "0/4 bars");
		return;
	}
	long bars = cellui_effective_bars(st);
	if (st->signal_dbm != OB_CELL_SIGNAL_UNKNOWN && cellui_is_registered(st)) {
		snprintf(out, out_cap, "%ld/4 (%d dBm)", bars, (int)st->signal_dbm);
	} else {
		snprintf(out, out_cap, "%ld/4 bars", bars);
	}
}

static inline const char *
cellui_sim_label(uint8_t sim_state)
{
	switch (sim_state) {
	case OB_CELL_SIM_READY:      return "Ready";
	case OB_CELL_SIM_NOT_READY:  return "Not Ready";
	case OB_CELL_SIM_PIN_LOCKED: return "PIN Locked";
	case OB_CELL_SIM_PUK_LOCKED: return "PUK Locked";
	case OB_CELL_SIM_ERROR:      return "Error";
	default:                     return "Absent";
	}
}

static inline void
cellui_sim_display(const struct ob_cell_state *st, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!st || ((st->flags & OB_CELL_FLAG_SIM_PRESENT) == 0 && st->sim_state == OB_CELL_SIM_ABSENT)) {
		snprintf(out, out_cap, "Absent");
		return;
	}
	const char *type = ((st->flags & OB_CELL_FLAG_ESIM) != 0) ? "eSIM" : "pSIM";
	const char *label = cellui_sim_label(st->sim_state);
	if (st->active_slot > 0u) {
		snprintf(out, out_cap, "Slot %u (%s, %s)", (unsigned)st->active_slot, type, label);
	} else {
		snprintf(out, out_cap, "%s", label);
	}
}

static inline bool
cellui_mg_bool_override(int proc_kind, const struct ob_cell_state *st, const char *key, bool *out_val)
{
	if (proc_kind != CELLUI_PROCESS_PREFERENCES || !st || !key) {
		return false;
	}
	if ((st->flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return false;
	}
	if (strcmp(key, "cellular-data") == 0 ||
	    strcmp(key, "HasBaseband") == 0 ||
	    strcmp(key, "CellularTelephonyCapability") == 0 ||
	    strcmp(key, "telephony") == 0 ||
	    strcmp(key, "contains-cellular-radio") == 0) {
		if (out_val) {
			*out_val = true;
		}
		return true;
	}
	return false;
}

struct cellui_about_plan {
	bool has_carrier;
	bool has_modem;
	size_t carrier_index;
	size_t insert_index;
	int best_rank;
};

enum {
	CELLUI_CARRIER_ACTION_NONE = 0,
	CELLUI_CARRIER_ACTION_INSERT = 1,
	CELLUI_CARRIER_ACTION_OVERRIDE_VALUE = 2,
};

static inline bool
cellui_ascii_ieq(const char *a, const char *b)
{
	if (!a || !b) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		unsigned char ca = (unsigned char)*a++;
		unsigned char cb = (unsigned char)*b++;
		if (ca >= 'A' && ca <= 'Z') {
			ca = (unsigned char)(ca + ('a' - 'A'));
		}
		if (cb >= 'A' && cb <= 'Z') {
			cb = (unsigned char)(cb + ('a' - 'A'));
		}
		if (ca != cb) {
			return false;
		}
	}
	return *a == '\0' && *b == '\0';
}

static inline bool
cellui_should_override_carrier_text(const char *text)
{
	if (!text || text[0] == '\0') {
		return true;
	}
	if (strcmp(text, "—") == 0 || strcmp(text, "-") == 0) {
		return true;
	}
	return cellui_ascii_ieq(text, "not available") ||
	       cellui_ascii_ieq(text, "n/a") ||
	       cellui_ascii_ieq(text, "no sim");
}

static inline bool
cellui_about_is_carrier_spec(const char *ident, const char *name)
{
	return (ident && (strcmp(ident, "CARRIER") == 0 ||
	                  strcmp(ident, "CARRIER_VERSION") == 0 ||
	                  strcmp(ident, "ONEIOS_CELL_CARRIER") == 0 ||
	                  strcmp(ident, "Carrier") == 0)) ||
	       (name && strcmp(name, "Carrier") == 0);
}

static inline bool
cellui_about_is_modem_spec(const char *ident, const char *name)
{
	return (ident && (strcmp(ident, "MODEM_FIRMWARE") == 0 ||
	                  strcmp(ident, "ModemVersion") == 0 ||
	                  strcmp(ident, "ONEIOS_CELL_MODEM_FW") == 0 ||
	                  strcmp(ident, "ONEIOS_CELL_MODEM_FIRMWARE") == 0)) ||
	       (name && strcmp(name, "Modem Firmware") == 0);
}

static inline int
cellui_about_anchor_rank(const char *ident)
{
	if (!ident) {
		return 0;
	}
	if (strcmp(ident, "WIFI_ADDRESS") == 0 ||
	    strcmp(ident, "BLUETOOTH_ADDRESS") == 0) {
		return 3;
	}
	if (strcmp(ident, "SERIAL_NUMBER") == 0) {
		return 2;
	}
	if (strcmp(ident, "NAME") == 0 ||
	    strcmp(ident, "MODEL_NUMBER") == 0) {
		return 1;
	}
	return 0;
}

static inline void
cellui_about_plan_init(struct cellui_about_plan *plan, size_t count)
{
	if (!plan) {
		return;
	}
	plan->has_carrier = false;
	plan->has_modem = false;
	plan->carrier_index = SIZE_MAX;
	plan->insert_index = count;
	plan->best_rank = 0;
}

static inline void
cellui_about_plan_step(
    struct cellui_about_plan *plan, size_t idx, const char *ident, const char *name)
{
	if (!plan) {
		return;
	}
	if (cellui_about_is_carrier_spec(ident, name)) {
		plan->has_carrier = true;
		if (plan->carrier_index == SIZE_MAX) {
			plan->carrier_index = idx;
		}
	}
	if (cellui_about_is_modem_spec(ident, name)) {
		plan->has_modem = true;
	}
	int rank = cellui_about_anchor_rank(ident);
	if (rank > 0 && rank >= plan->best_rank) {
		plan->best_rank = rank;
		plan->insert_index = idx + 1;
	}
}

static inline int
cellui_about_carrier_action(
    const struct cellui_about_plan *plan, bool want_carrier, bool carrier_already_managed, size_t count)
{
	if (!plan || !want_carrier) {
		return CELLUI_CARRIER_ACTION_NONE;
	}
	if (!plan->has_carrier) {
		return CELLUI_CARRIER_ACTION_INSERT;
	}
	if (plan->carrier_index < count && !carrier_already_managed) {
		return CELLUI_CARRIER_ACTION_OVERRIDE_VALUE;
	}
	return CELLUI_CARRIER_ACTION_NONE;
}

static inline struct cellui_about_plan
cellui_plan_about_injection(const char *const *idents, const char *const *names, size_t count)
{
	struct cellui_about_plan plan;
	cellui_about_plan_init(&plan, count);
	for (size_t i = 0; i < count; i++) {
		cellui_about_plan_step(
		    &plan, i, idents ? idents[i] : NULL, names ? names[i] : NULL);
	}
	return plan;
}

#endif
