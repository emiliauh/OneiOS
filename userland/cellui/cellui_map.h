/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 pure cellular UI mapping helpers shared by userland/cellui/OneiOSCellUI.m
 * (arm64e guest dylib) and userland/cellui/tests/test_cellui.c (host tests).
 *
 * Privacy invariant: reads ONLY sanitized fields in struct ob_cell_state / ob_cell_manager_state /
 * ob_cell_rf_state (never ICCID, IMSI, EID, IMEI, MSISDN, or cell tower IDs CI/NCI/PCI/TAC/LAC).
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
/* Optional manager flag indicating active SMS-over-IMS registration (off by default). */
#ifndef OB_CELL_MGR_FLAG_SMS_OVER_IMS
#define OB_CELL_MGR_FLAG_SMS_OVER_IMS (1u << 4)
#endif

/* Fallback PDP config ABI until drivers/cell/oneios_cell_proto.h defines OB_CELL_PDP_CFG_VERSION. */
#ifndef OB_CELL_PDP_CFG_VERSION
#define OB_CELL_PDP_CFG_VERSION   1u
#define OB_CELL_PDP_FLAG_LINK_UP  (1u << 0)
#define OB_CELL_PDP_FLAG_IPV4     (1u << 1)
#define OB_CELL_PDP_FLAG_IPV6     (1u << 2)
struct ob_cell_pdp_config {
	uint32_t version;
	uint32_t seq;
	uint32_t flags;
	uint16_t mtu;
	uint8_t  prefix_len;
	uint8_t  ipv6_prefix_len;
	uint32_t ipv4_be;
	uint32_t gw_ipv4_be;
	uint32_t dns_be[2];
	uint8_t  ipv6[16];
	uint32_t reserved[2];
};
#endif

enum {
	CELLUI_PROCESS_IGNORE      = 0,
	CELLUI_PROCESS_SPRINGBOARD = 1,
	CELLUI_PROCESS_PREFERENCES = 2,
	CELLUI_PROCESS_FTMINTERNAL = 3,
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
	if (strcmp(prog, "FTMInternal") == 0) {
		return CELLUI_PROCESS_FTMINTERNAL;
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
cellui_ftm_overlay_enabled(const char *bootargs)
{
	return cellui_has_bootarg_token(bootargs, "oneios-ftm-overlay=1");
}

static inline bool
cellui_custom_cellular_ui_enabled(const char *bootargs)
{
	return cellui_has_bootarg_token(bootargs, "oneios-cell-custom-ui=1");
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

/* Maps registered RAT to CTDataStatus.indicator / indicatorOverride. */
static inline long
cellui_rat_to_data_status_indicator(const struct ob_cell_state *st)
{
	if (!cellui_is_registered(st)) {
		return 0L;
	}
	switch (st->rat) {
	case OB_CELL_RAT_5G_NR:  return 8L; /* 5G */
	case OB_CELL_RAT_LTE_CA: return 7L; /* LTE */
	case OB_CELL_RAT_LTE:    return 7L; /* LTE */
	case OB_CELL_RAT_3G:     return 3L; /* 3G */
	case OB_CELL_RAT_EDGE:   return 2L; /* EDGE */
	case OB_CELL_RAT_GSM:    return 1L; /* GSM / GPRS */
	default:                 return 0L;
	}
}

/* Maps registered RAT to CTDataStatus.radioTechnology. */
static inline long
cellui_rat_to_data_status_radio_tech(const struct ob_cell_state *st)
{
	if (!cellui_is_registered(st)) {
		return 0L;
	}
	switch (st->rat) {
	case OB_CELL_RAT_5G_NR:  return 10L; /* NR */
	case OB_CELL_RAT_LTE_CA: return 7L;  /* LTE */
	case OB_CELL_RAT_LTE:    return 7L;  /* LTE */
	case OB_CELL_RAT_3G:     return 2L;  /* UTRAN / 3G */
	case OB_CELL_RAT_EDGE:   return 0L;
	case OB_CELL_RAT_GSM:    return 0L;
	default:                 return 0L;
	}
}

/* Maps registered RAT + optional RF SA/NSA flags to CTDataStatus.dataBearerTechnology. */
static inline long
cellui_rat_to_data_status_bearer_tech(const struct ob_cell_state *st, const struct ob_cell_rf_state *rf)
{
	if (!cellui_is_registered(st)) {
		return 0L;
	}
	switch (st->rat) {
	case OB_CELL_RAT_5G_NR:
		if (rf && rf->valid &&
		    (rf->flags & OB_CELL_RF_FLAG_NR_NSA) != 0u &&
		    (rf->flags & OB_CELL_RF_FLAG_NR_SA) == 0u) {
			return 5L; /* NR NSA */
		}
		return 6L; /* NR SA */
	case OB_CELL_RAT_LTE_CA: return 4L; /* LTE */
	case OB_CELL_RAT_LTE:    return 4L; /* LTE */
	case OB_CELL_RAT_3G:     return 1L; /* 3G */
	case OB_CELL_RAT_EDGE:   return 0L;
	case OB_CELL_RAT_GSM:    return 0L;
	default:                 return 0L;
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
cellui_mg_process_allowed(int proc_kind)
{
	return proc_kind == CELLUI_PROCESS_PREFERENCES || proc_kind == CELLUI_PROCESS_FTMINTERNAL;
}

static inline bool
cellui_mg_bool_override(int proc_kind, const struct ob_cell_state *st, const char *key, bool *out_val)
{
	if (!cellui_mg_process_allowed(proc_kind) || !st || !key) {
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

static inline bool
cellui_mg_string_override(
    int proc_kind, const struct ob_cell_state *st, const char *key, char *out, size_t out_cap)
{
	if (!cellui_mg_process_allowed(proc_kind) || !st || !key) {
		return false;
	}
	if ((st->flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return false;
	}
	if (strcmp(key, "BasebandChipset") == 0) {
		if (out && out_cap > 0u) {
			snprintf(out, out_cap, "mav25");
		}
		return true;
	}
	if (strcmp(key, "BasebandRegionSKU") == 0) {
		if (out && out_cap > 0u) {
			snprintf(out, out_cap, "LL/A");
		}
		return true;
	}
	if (strcmp(key, "BasebandFirmwareVersion") == 0) {
		char clean[OB_CELL_BASEBAND_MAX];
		memcpy(clean, st->baseband_version, sizeof(clean));
		clean[sizeof(clean) - 1u] = '\0';
		ob_cell_sanitize_baseband(clean, sizeof(clean));
		if (clean[0] == '\0') {
			return false;
		}
		if (out && out_cap > 0u) {
			snprintf(out, out_cap, "%s", clean);
		}
		return true;
	}
	return false;
}

static inline bool
cellui_ct_radio_is_dead(const struct ob_cell_state *st)
{
	if (!st) {
		return true;
	}
	return (st->flags & (OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_SIM_PRESENT)) == 0;
}

static inline const char *
cellui_ct_sim_tray_status(const struct ob_cell_state *st)
{
	if (st && (st->flags & OB_CELL_FLAG_SIM_PRESENT) != 0) {
		return "kCTSIMSupportSIMTrayInsertedWithSIM";
	}
	return "kCTSIMSupportSIMTrayInsertedNoSIM";
}

static inline int32_t
cellui_ct_dual_sim_capability(const struct ob_cell_state *st, const struct ob_cell_manager_state *mgr)
{
	if (!st || (st->flags & OB_CELL_FLAG_SIM_PRESENT) == 0) {
		return 0;
	}
	if ((mgr && mgr->slot_count >= 2u) || (st->flags & OB_CELL_FLAG_DUAL_SIM) != 0) {
		return 2;
	}
	return 1;
}

static inline const char *
cellui_sub_slot_label(uint8_t slot_num)
{
	return (slot_num == 2u) ? "Secondary" : "Primary";
}

static inline const char *
cellui_ct_reg_display_status_symbol(const struct ob_cell_state *st)
{
	if (!st || (st->flags & OB_CELL_FLAG_RADIO_ON) == 0) {
		return "kCTRegistrationStatusNotRegistered";
	}
	switch (st->reg_state) {
	case OB_CELL_REG_HOME:      return "kCTRegistrationStatusRegisteredHome";
	case OB_CELL_REG_ROAMING:   return "kCTRegistrationStatusRegisteredRoaming";
	case OB_CELL_REG_SEARCHING: return "kCTRegistrationStatusSearching";
	case OB_CELL_REG_DENIED:    return "kCTRegistrationStatusDenied";
	case OB_CELL_REG_EMERGENCY: return "kCTRegistrationStatusEmergencyOnly";
	default:                    return "kCTRegistrationStatusNotRegistered";
	}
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

static inline bool
cellui_decode_manager_state(const void *raw, size_t len, struct ob_cell_manager_state *out)
{
	return ob_cell_manager_from_payload(raw, (uint32_t)len, out);
}

static inline void
cellui_manager_fallback_from_state(const struct ob_cell_state *st, struct ob_cell_manager_state *out)
{
	ob_cell_manager_state_init(out);
	if (!st || !out) {
		return;
	}
	uint8_t slot = (st->active_slot >= 1u && st->active_slot <= 2u) ? st->active_slot : 1u;
	out->slot_count = (st->flags & OB_CELL_FLAG_DUAL_SIM) ? 2u :
	                  ((st->flags & OB_CELL_FLAG_SIM_PRESENT) ? 1u : 0u);
	out->active_data_slot = slot;
	out->active_voice_slot = slot;
	out->data_roaming = (st->flags & OB_CELL_FLAG_ROAMING) ? 1u : 0u;
	if (st->flags & OB_CELL_FLAG_XLAT464) {
		out->pdp_proto = OB_CELL_PDP_IPV6;
	} else {
		out->pdp_proto = OB_CELL_PDP_IPV4V6;
	}
	snprintf(out->preferred_rat, sizeof(out->preferred_rat), "%s",
	         (st->rat == OB_CELL_RAT_5G_NR) ? "5G Auto" : ob_cell_rat_name(st->rat));
	size_t idx = (size_t)(slot - 1u);
	out->slots[idx].slot_id = slot;
	out->slots[idx].rat = st->rat;
	out->slots[idx].bars = st->bars;
	if (st->flags & OB_CELL_FLAG_SIM_PRESENT) {
		out->slots[idx].flags |= OB_CELL_SLOT_FLAG_PRESENT;
	}
	if (st->flags & OB_CELL_FLAG_SIM_READY) {
		out->slots[idx].flags |= OB_CELL_SLOT_FLAG_READY;
	}
	if (st->flags & OB_CELL_FLAG_ESIM) {
		out->slots[idx].flags |= OB_CELL_SLOT_FLAG_ESIM;
	}
	out->slots[idx].flags |= OB_CELL_SLOT_FLAG_ACTIVE_DATA | OB_CELL_SLOT_FLAG_ACTIVE_VOICE;
	memcpy(out->slots[idx].operator_name, st->operator_name, OB_CELL_OPERATOR_MAX);
	out->slots[idx].operator_name[OB_CELL_OPERATOR_MAX - 1u] = '\0';
}

static inline void
cellui_sim_slot_title(const struct ob_cell_slot_info *slot, uint8_t fallback_id, char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return;
	}
	uint8_t id = (slot && slot->slot_id >= 1u && slot->slot_id <= 2u) ? slot->slot_id : fallback_id;
	if (slot && (slot->flags & OB_CELL_SLOT_FLAG_PRESENT) != 0u) {
		const char *kind = (slot->flags & OB_CELL_SLOT_FLAG_ESIM) ? "eSIM" : "Physical";
		snprintf(buf, cap, "SIM %u (%s)", (unsigned)id, kind);
	} else {
		snprintf(buf, cap, "SIM %u", (unsigned)id);
	}
}

static inline void
cellui_sim_slot_value(const struct ob_cell_slot_info *slot, uint8_t active_data_slot, char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return;
	}
	if (!slot || (slot->flags & OB_CELL_SLOT_FLAG_PRESENT) == 0u) {
		snprintf(buf, cap, "No SIM");
		return;
	}
	const char *op = (slot->operator_name[0] != '\0') ? slot->operator_name : "Ready";
	bool is_data = (slot->slot_id == active_data_slot) || ((slot->flags & OB_CELL_SLOT_FLAG_ACTIVE_DATA) != 0u);
	if (is_data) {
		const char *rat = (slot->rat != OB_CELL_RAT_NONE) ? ob_cell_rat_name(slot->rat) : "";
		if (rat[0] != '\0') {
			snprintf(buf, cap, "%s - Primary (%s)", op, rat);
		} else {
			snprintf(buf, cap, "%s - Primary", op);
		}
	} else if (slot->flags & OB_CELL_SLOT_FLAG_DISABLED) {
		snprintf(buf, cap, "%s - Off", op);
	} else {
		snprintf(buf, cap, "%s - Standby", op);
	}
}

static inline void
cellui_mgr_options_summary(const struct ob_cell_manager_state *mgr, char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return;
	}
	const char *roam = (mgr && mgr->data_roaming) ? "Roaming On" : "Roaming Off";
	const char *rat = (mgr && mgr->preferred_rat[0] != '\0') ? mgr->preferred_rat : "5G Auto";
	snprintf(buf, cap, "%s, %s", roam, rat);
}

static inline void
cellui_mgr_apn_display(const struct ob_cell_manager_state *mgr, char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return;
	}
	if (!mgr) {
		snprintf(buf, cap, "Automatic");
		return;
	}
	const char *proto = ob_cell_pdp_proto_name(mgr->pdp_proto);
	if (mgr->active_apn[0] != '\0') {
		snprintf(buf, cap, "%s (%s)", mgr->active_apn, proto);
	} else {
		snprintf(buf, cap, "Automatic (%s)", proto);
	}
}

static inline const char *
cellui_ims_status_display(const struct ob_cell_manager_state *mgr)
{
	if (!mgr) {
		return "Off";
	}
	switch (mgr->ims_reg_state) {
	case 1u:  return "VoLTE / IMS Registered";
	case 2u:  return "Registering";
	case 3u:  return "Unavailable";
	default:  return (mgr->flags & OB_CELL_MGR_FLAG_VOLTE_ENABLED) ? "VoLTE Enabled" : "Off";
	}
}

/* Returns true only when IMS itself is registered (mgr->ims_reg_state == 1, or RF flag if mgr is absent). */
static inline bool
cellui_ims_is_registered(const struct ob_cell_rf_state *rf, const struct ob_cell_manager_state *mgr)
{
	if (mgr) {
		return mgr->ims_reg_state == 1u;
	}
	return rf && rf->valid && (rf->flags & OB_CELL_RF_FLAG_IMS_REGISTERED) != 0u;
}

/* Computes CTIMSRegistrationStatus Voice/SMS booleans; SMS-over-IMS stays NO unless explicitly active. */
static inline void
cellui_ims_registration_caps(const struct ob_cell_rf_state *rf,
                             const struct ob_cell_manager_state *mgr,
                             bool *voice_out,
                             bool *sms_out)
{
	bool voice = cellui_ims_is_registered(rf, mgr);
	bool sms = voice && mgr && (mgr->flags & OB_CELL_MGR_FLAG_SMS_OVER_IMS) != 0u;
	if (voice_out) {
		*voice_out = voice;
	}
	if (sms_out) {
		*sms_out = sms;
	}
}

static inline size_t
cellui_validate_apn_input(const char *raw, char *out, size_t cap)
{
	if (!out || cap == 0u) {
		return 0u;
	}
	out[0] = '\0';
	if (!raw) {
		return 0u;
	}
	size_t n = 0u;
	for (const char *p = raw; *p != '\0' && n + 1u < cap && n + 1u < OB_CELL_APN_MAX; p++) {
		unsigned char ch = (unsigned char)*p;
		if (ch <= 0x20u || ch >= 0x7fu) {
			continue;
		}
		out[n++] = (char)ch;
	}
	out[n] = '\0';
	return n;
}

static inline bool
cellui_encode_apn_sysctl(const char *apn, uint8_t pdp_proto, bool reset, char *buf, size_t cap)
{
	if (!buf || cap == 0u) {
		return false;
	}
	uint8_t proto = (pdp_proto <= OB_CELL_PDP_IPV4V6) ? pdp_proto : OB_CELL_PDP_IPV4V6;
	if (reset) {
		snprintf(buf, cap, "%u:auto", (unsigned)proto);
		return true;
	}
	char clean[OB_CELL_APN_MAX];
	if (cellui_validate_apn_input(apn, clean, sizeof(clean)) == 0u) {
		return false;
	}
	snprintf(buf, cap, "%u:%s", (unsigned)proto, clean);
	return true;
}

/* ---- FTMInternal (Field Test Mode) non-identifying RF telemetry helpers ---- */

static inline bool
cellui_decode_rf_state(const uint8_t *buf, size_t len, struct ob_cell_rf_state *out)
{
	if (!buf || !out || len > UINT32_MAX) {
		return false;
	}
	return ob_cell_rf_from_payload(buf, (uint32_t)len, out);
}

static inline bool
cellui_rf_is_nr(const struct ob_cell_rf_state *rf)
{
	return rf && rf->valid &&
	       (rf->rat == OB_CELL_RAT_5G_NR ||
	        (rf->flags & (OB_CELL_RF_FLAG_NR_SA | OB_CELL_RF_FLAG_NR_NSA)) != 0u ||
	        rf->nr_ss_rsrp != OB_CELL_RF_INT16_UNAVAIL);
}

static inline const char *
cellui_rf_rat_symbol_name(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return "kCTCellMonitorRadioAccessTechnologyUnknown";
	}
	if (rf->rat == OB_CELL_RAT_5G_NR || (rf->flags & OB_CELL_RF_FLAG_NR_SA) != 0u) {
		return "kCTCellMonitorRadioAccessTechnologyNR";
	}
	switch (rf->rat) {
	case OB_CELL_RAT_LTE:
	case OB_CELL_RAT_LTE_CA: return "kCTCellMonitorRadioAccessTechnologyLTE";
	case OB_CELL_RAT_3G:     return "kCTCellMonitorRadioAccessTechnologyUMTS";
	case OB_CELL_RAT_GSM:
	case OB_CELL_RAT_EDGE:   return "kCTCellMonitorRadioAccessTechnologyGSM";
	default:                 return "kCTCellMonitorRadioAccessTechnologyUnknown";
	}
}

static inline const char *
cellui_rf_arfcn_symbol_name(const struct ob_cell_rf_state *rf)
{
	if (rf && rf->valid) {
		if (rf->rat == OB_CELL_RAT_5G_NR || (rf->flags & OB_CELL_RF_FLAG_NR_SA) != 0u) {
			return "kCTCellMonitorNRARFCN";
		}
		if (rf->rat == OB_CELL_RAT_3G) {
			return "kCTCellMonitorUARFCN";
		}
	}
	return "kCTCellMonitorARFCN";
}

static inline int16_t
cellui_rf_primary_rsrp(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return OB_CELL_RF_INT16_UNAVAIL;
	}
	if (cellui_rf_is_nr(rf) && rf->nr_ss_rsrp != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->nr_ss_rsrp;
	}
	if (rf->lte_rsrp != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->lte_rsrp;
	}
	if (rf->wcdma_rscp != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->wcdma_rscp;
	}
	if (rf->gsm_rssi != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->gsm_rssi;
	}
	return OB_CELL_RF_INT16_UNAVAIL;
}

static inline int16_t
cellui_rf_primary_rsrq(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return OB_CELL_RF_INT16_UNAVAIL;
	}
	if (cellui_rf_is_nr(rf) && rf->nr_ss_rsrq != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->nr_ss_rsrq;
	}
	if (rf->lte_rsrq != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->lte_rsrq;
	}
	return OB_CELL_RF_INT16_UNAVAIL;
}

static inline int16_t
cellui_rf_primary_snr(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return OB_CELL_RF_INT16_UNAVAIL;
	}
	if (cellui_rf_is_nr(rf) && rf->nr_ss_sinr != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->nr_ss_sinr;
	}
	if (rf->lte_rssnr != OB_CELL_RF_INT16_UNAVAIL) {
		return rf->lte_rssnr;
	}
	return OB_CELL_RF_INT16_UNAVAIL;
}

static inline uint32_t
cellui_rf_bandwidth_mhz(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid || rf->dl_bandwidth_khz < 1000u) {
		return 0u;
	}
	return rf->dl_bandwidth_khz / 1000u;
}

static inline int
cellui_rf_deployment_type(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return 0;
	}
	if ((rf->flags & OB_CELL_RF_FLAG_NR_SA) != 0u) {
		return 2;
	}
	if ((rf->flags & OB_CELL_RF_FLAG_NR_NSA) != 0u) {
		return 1;
	}
	return 0;
}

static inline const char *
cellui_rf_deployment_label(const struct ob_cell_rf_state *rf)
{
	if (!rf || !rf->valid) {
		return "No Service";
	}
	if ((rf->flags & OB_CELL_RF_FLAG_NR_SA) != 0u) {
		return "5G SA";
	}
	if ((rf->flags & OB_CELL_RF_FLAG_NR_NSA) != 0u) {
		return "5G NSA";
	}
	return ob_cell_rat_name(rf->rat);
}

static inline long
cellui_rf_bars(const struct ob_cell_rf_state *rf, const struct ob_cell_state *st)
{
	long st_bars = cellui_effective_bars(st);
	if (st_bars > 0L) {
		return st_bars;
	}
	int16_t rsrp = cellui_rf_primary_rsrp(rf);
	if (rsrp == OB_CELL_RF_INT16_UNAVAIL) {
		return 0L;
	}
	if (rsrp >= -85) {
		return 4L;
	}
	if (rsrp >= -95) {
		return 3L;
	}
	if (rsrp >= -105) {
		return 2L;
	}
	if (rsrp >= -115) {
		return 1L;
	}
	return 0L;
}

static inline void
cellui_rf_band_label(const struct ob_cell_rf_state *rf, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!rf || !rf->valid || rf->band == 0u) {
		snprintf(out, out_cap, "-");
		return;
	}
	if (rf->rat == OB_CELL_RAT_5G_NR || (rf->flags & OB_CELL_RF_FLAG_NR_SA) != 0u) {
		snprintf(out, out_cap, "n%u", (unsigned)rf->band);
	} else if (rf->rat == OB_CELL_RAT_LTE || rf->rat == OB_CELL_RAT_LTE_CA) {
		snprintf(out, out_cap, "B%u", (unsigned)rf->band);
	} else {
		snprintf(out, out_cap, "Band %u", (unsigned)rf->band);
	}
}

static inline const char *
cellui_rf_band_info_key_symbol(const struct ob_cell_rf_state *rf, const struct ob_cell_state *st)
{
	if (cellui_rf_is_nr(rf) || (st && st->rat == OB_CELL_RAT_5G_NR)) {
		return "kCTRegistrationRadioAccessTechnologyNR";
	}
	uint8_t rat = (rf && rf->valid) ? rf->rat : (st ? st->rat : OB_CELL_RAT_NONE);
	if (rat == OB_CELL_RAT_LTE || rat == OB_CELL_RAT_LTE_CA) {
		return "kCTRegistrationRadioAccessTechnologyLTE";
	}
	if (rat == OB_CELL_RAT_3G) {
		return "kCTRegistrationRadioAccessTechnologyUTRAN";
	}
	return "kCTRegistrationRadioAccessTechnologyGSM";
}

static inline void
cellui_rf_summary_line(
    const struct ob_cell_rf_state *rf, const struct ob_cell_state *st, char *out, size_t out_cap)
{
	if (!out || out_cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (!rf || !rf->valid) {
		snprintf(out, out_cap, "X80 RF: waiting for modem telemetry");
		return;
	}
	char band[16];
	cellui_rf_band_label(rf, band, sizeof(band));
	uint32_t bw_mhz = cellui_rf_bandwidth_mhz(rf);
	int16_t rsrp = cellui_rf_primary_rsrp(rf);
	int16_t rsrq = cellui_rf_primary_rsrq(rf);
	int16_t snr = cellui_rf_primary_snr(rf);
	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, carrier, sizeof(carrier));

	size_t off = 0u;
	int n = snprintf(out, out_cap, "%s %s", cellui_rf_deployment_label(rf), band);
	if (n > 0) {
		off = ((size_t)n < out_cap) ? (size_t)n : out_cap - 1u;
	}
	if (bw_mhz > 0u && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " (%u MHz)", (unsigned)bw_mhz);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (rf->arfcn > 0u && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " | ARFCN %u", (unsigned)rf->arfcn);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (rsrp != OB_CELL_RF_INT16_UNAVAIL && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " | RSRP %d", (int)rsrp);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (rsrq != OB_CELL_RF_INT16_UNAVAIL && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " | RSRQ %d", (int)rsrq);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (snr != OB_CELL_RF_INT16_UNAVAIL && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " | SINR %d", (int)snr);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (rf->mcc[0] != '\0' && rf->mnc[0] != '\0' && off + 1u < out_cap) {
		n = snprintf(out + off, out_cap - off, " | PLMN %s-%s", rf->mcc, rf->mnc);
		if (n > 0) {
			off = (off + (size_t)n < out_cap) ? off + (size_t)n : out_cap - 1u;
		}
	}
	if (carrier[0] != '\0' && off + 1u < out_cap) {
		(void)snprintf(out + off, out_cap - off, " | %s", carrier);
	}
}

static inline const char *
cellui_ftm_redirect_bundle_id(const char *bundle_id)
{
	if (bundle_id && strcmp(bundle_id, "com.apple.fieldtest") == 0) {
		return "com.apple.FTMInternal";
	}
	return bundle_id;
}

static inline bool
cellui_decode_pdp_config(const uint8_t *buf, size_t len, struct ob_cell_pdp_config *out)
{
	if (!buf || !out || len < 48u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	size_t copy_len = (len < sizeof(*out)) ? len : sizeof(*out);
	memcpy(out, buf, copy_len);
	return out->version == OB_CELL_PDP_CFG_VERSION;
}

static inline const char *
cellui_pdp_interface_name(const struct ob_cell_pdp_config *pdp)
{
	if (pdp && pdp->version == OB_CELL_PDP_CFG_VERSION &&
	    (pdp->flags & OB_CELL_PDP_FLAG_LINK_UP) != 0u) {
		return "pdp_ip0";
	}
	return "en1";
}

static inline void
cellui_signal_display_with_rf(const struct ob_cell_state *st,
                              const struct ob_cell_rf_state *rf,
                              char *out,
                              size_t out_cap)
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
	if (bars == 0L && rf && cellui_is_registered(st)) {
		bars = cellui_rf_bars(rf, st);
	}
	int16_t dbm = st->signal_dbm;
	if (dbm == OB_CELL_SIGNAL_UNKNOWN && rf) {
		dbm = cellui_rf_primary_rsrp(rf);
	}
	if (dbm != OB_CELL_SIGNAL_UNKNOWN && cellui_is_registered(st)) {
		snprintf(out, out_cap, "%ld/4 (%d dBm)", bars, (int)dbm);
	} else {
		snprintf(out, out_cap, "%ld/4 bars", bars);
	}
}

#define CELLUI_FTM_MAX_ROWS 12u

struct cellui_ftm_row {
	char title[32];
	char value[96];
};

struct cellui_ftm_dashboard {
	char header[96];
	size_t count;
	struct cellui_ftm_row rows[CELLUI_FTM_MAX_ROWS];
};

static inline void
cellui_ftm_add_row(struct cellui_ftm_dashboard *dash, const char *title, const char *value)
{
	if (!dash || dash->count >= CELLUI_FTM_MAX_ROWS) {
		return;
	}
	struct cellui_ftm_row *r = &dash->rows[dash->count++];
	snprintf(r->title, sizeof(r->title), "%s", title ? title : "");
	snprintf(r->value, sizeof(r->value), "%s", value ? value : "");
}

/* Formats zero-PII Snapdragon X80 Field Test dashboard rows with clean fallbacks when RF is absent. */
static inline void
cellui_ftm_format_sections(const struct ob_cell_rf_state *rf,
                           const struct ob_cell_state *st,
                           const struct ob_cell_manager_state *mgr,
                           const struct ob_cell_pdp_config *pdp,
                           struct cellui_ftm_dashboard *out)
{
	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	bool has_rf = (rf != NULL && rf->valid != 0u);

	char band[16];
	cellui_rf_band_label(rf, band, sizeof(band));
	if (has_rf) {
		if (rf->band > 0u) {
			snprintf(out->header, sizeof(out->header), "Snapdragon X80 • %s %s",
			         cellui_rf_deployment_label(rf), band);
		} else {
			snprintf(out->header, sizeof(out->header), "Snapdragon X80 • %s",
			         cellui_rf_deployment_label(rf));
		}
	} else if (st && cellui_is_registered(st)) {
		snprintf(out->header, sizeof(out->header), "Snapdragon X80 • %s • Awaiting RF Telemetry",
		         ob_cell_rat_name(st->rat));
	} else {
		snprintf(out->header, sizeof(out->header), "Snapdragon X80 • Awaiting RF Telemetry");
	}

	/* 1. Operator */
	char carrier[OB_CELL_OPERATOR_MAX + 16];
	cellui_carrier_display(st, carrier, sizeof(carrier));
	char op_val[96];
	const char *op_text = (carrier[0] != '\0') ? carrier : "No Service";
	if (has_rf && rf->mcc[0] != '\0' && rf->mnc[0] != '\0') {
		snprintf(op_val, sizeof(op_val), "%s (PLMN %s-%s)", op_text, rf->mcc, rf->mnc);
	} else {
		snprintf(op_val, sizeof(op_val), "%s", op_text);
	}
	cellui_ftm_add_row(out, "Operator", op_val);

	/* 2. Deployment */
	char dep_val[96];
	if (has_rf) {
		if ((rf->flags & OB_CELL_RF_FLAG_CA_ACTIVE) != 0u && rf->ca_count > 1u) {
			snprintf(dep_val, sizeof(dep_val), "%s (CA %uCC)",
			         cellui_rf_deployment_label(rf), (unsigned)rf->ca_count);
		} else {
			snprintf(dep_val, sizeof(dep_val), "%s", cellui_rf_deployment_label(rf));
		}
	} else if (st && cellui_is_registered(st)) {
		snprintf(dep_val, sizeof(dep_val), "%s (RF telemetry pending)", ob_cell_rat_name(st->rat));
	} else {
		snprintf(dep_val, sizeof(dep_val), "Waiting for RF telemetry");
	}
	cellui_ftm_add_row(out, "Deployment", dep_val);

	/* 3. Band / BW / ARFCN */
	char rf_val[96];
	if (has_rf) {
		uint32_t bw_mhz = cellui_rf_bandwidth_mhz(rf);
		const char *arfcn_lbl = cellui_rf_is_nr(rf)
		    ? "NR-ARFCN"
		    : ((rf->rat == OB_CELL_RAT_LTE || rf->rat == OB_CELL_RAT_LTE_CA) ? "EARFCN" : "ARFCN");
		if (bw_mhz > 0u && rf->arfcn > 0u) {
			snprintf(rf_val, sizeof(rf_val), "%s • %u MHz • %s %u",
			         band, (unsigned)bw_mhz, arfcn_lbl, (unsigned)rf->arfcn);
		} else if (bw_mhz > 0u) {
			snprintf(rf_val, sizeof(rf_val), "%s • %u MHz", band, (unsigned)bw_mhz);
		} else if (rf->arfcn > 0u) {
			snprintf(rf_val, sizeof(rf_val), "%s • %s %u", band, arfcn_lbl, (unsigned)rf->arfcn);
		} else {
			snprintf(rf_val, sizeof(rf_val), "%s", band);
		}
	} else {
		snprintf(rf_val, sizeof(rf_val), "Unavailable (awaiting modem RF)");
	}
	cellui_ftm_add_row(out, "Band / BW / ARFCN", rf_val);

	/* 4. RSRP / RSRQ / SINR */
	char sig_val[96];
	if (has_rf) {
		int16_t rsrp = cellui_rf_primary_rsrp(rf);
		int16_t rsrq = cellui_rf_primary_rsrq(rf);
		int16_t sinr = cellui_rf_primary_snr(rf);
		long bars = cellui_rf_bars(rf, st);
		char b_rsrp[20], b_rsrq[20], b_sinr[20];
		if (rsrp != OB_CELL_RF_INT16_UNAVAIL) {
			snprintf(b_rsrp, sizeof(b_rsrp), "%d dBm", (int)rsrp);
		} else {
			snprintf(b_rsrp, sizeof(b_rsrp), "--");
		}
		if (rsrq != OB_CELL_RF_INT16_UNAVAIL) {
			snprintf(b_rsrq, sizeof(b_rsrq), "%d dB", (int)rsrq);
		} else {
			snprintf(b_rsrq, sizeof(b_rsrq), "--");
		}
		if (sinr != OB_CELL_RF_INT16_UNAVAIL) {
			snprintf(b_sinr, sizeof(b_sinr), "%d dB", (int)sinr);
		} else {
			snprintf(b_sinr, sizeof(b_sinr), "--");
		}
		snprintf(sig_val, sizeof(sig_val), "%s / %s / %s (%ld/4)",
		         b_rsrp, b_rsrq, b_sinr, bars);
	} else if (st && st->signal_dbm != OB_CELL_SIGNAL_UNKNOWN) {
		snprintf(sig_val, sizeof(sig_val), "%d dBm (%ld/4 bars, RF pending)",
		         (int)st->signal_dbm, cellui_effective_bars(st));
	} else {
		long bars = cellui_effective_bars(st);
		if (bars > 0L) {
			snprintf(sig_val, sizeof(sig_val), "%ld/4 bars (RF telemetry pending)", bars);
		} else {
			snprintf(sig_val, sizeof(sig_val), "Unavailable (0/4 bars)");
		}
	}
	cellui_ftm_add_row(out, "RSRP / RSRQ / SINR", sig_val);

	/* 5. Data Link / Interface / IPv4 / MTU */
	const char *ifname = cellui_pdp_interface_name(pdp);
	bool pdp_up = (strcmp(ifname, "pdp_ip0") == 0);
	const char *link_str = pdp_up
	    ? ((st && (st->flags & OB_CELL_FLAG_XLAT464) != 0u) ? "Connected (464XLAT)" : "Connected")
	    : cellui_data_link_display(st);
	char data_val[96];
	if (pdp_up && (pdp->flags & OB_CELL_PDP_FLAG_IPV4) != 0u && pdp->ipv4_be != 0u) {
		const uint8_t *b = (const uint8_t *)&pdp->ipv4_be;
		if (pdp->prefix_len >= 1u && pdp->prefix_len <= 32u && pdp->mtu > 0u) {
			snprintf(data_val, sizeof(data_val), "%s | %s | %u.%u.%u.%u/%u | MTU %u",
			         link_str, ifname,
			         (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3],
			         (unsigned)pdp->prefix_len, (unsigned)pdp->mtu);
		} else if (pdp->mtu > 0u) {
			snprintf(data_val, sizeof(data_val), "%s | %s | %u.%u.%u.%u | MTU %u",
			         link_str, ifname,
			         (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3],
			         (unsigned)pdp->mtu);
		} else {
			snprintf(data_val, sizeof(data_val), "%s | %s | %u.%u.%u.%u",
			         link_str, ifname,
			         (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3]);
		}
	} else {
		snprintf(data_val, sizeof(data_val), "%s | %s", link_str, ifname);
	}
	cellui_ftm_add_row(out, "Data Link", data_val);

	/* 6. VoLTE / IMS */
	const char *ims_val = cellui_ims_is_registered(has_rf ? rf : NULL, mgr)
	    ? "VoLTE / IMS Registered"
	    : cellui_ims_status_display(mgr);
	cellui_ftm_add_row(out, "VoLTE / IMS", ims_val);

	/* 7. SIM / Slot */
	char sim_val[64];
	cellui_sim_display(st, sim_val, sizeof(sim_val));
	cellui_ftm_add_row(out, "SIM / Slot", sim_val);

	/* 8. Baseband */
	char fw_val[OB_CELL_BASEBAND_MAX + 16];
	cellui_modem_firmware_display(st, fw_val, sizeof(fw_val));
	cellui_ftm_add_row(out, "Baseband", fw_val[0] != '\0' ? fw_val : "Unavailable");
}

static inline bool
cellui_ftm_rect_is_valid(double width, double height)
{
	return width >= 120.0 && height >= 120.0;
}

static inline bool
cellui_ftm_rect_needs_update(double cur_w, double cur_h, double target_w, double target_h)
{
	if (!cellui_ftm_rect_is_valid(target_w, target_h)) {
		return false;
	}
	if (!cellui_ftm_rect_is_valid(cur_w, cur_h)) {
		return true;
	}
	double dw = (cur_w > target_w) ? (cur_w - target_w) : (target_w - cur_w);
	double dh = (cur_h > target_h) ? (cur_h - target_h) : (target_h - cur_h);
	return dw > 0.5 || dh > 0.5;
}

static inline bool
cellui_ftm_scene_is_acceptable(long activation_state, bool allow_inactive)
{
	if (activation_state == 0L) {
		return true;
	}
	if (activation_state == 1L && allow_inactive) {
		return true;
	}
	return false;
}

static inline bool
cellui_ftm_is_blocked_xpc_service(const char *service_name)
{
	if (!service_name || service_name[0] == '\0') {
		return false;
	}
	return strcmp(service_name, "com.apple.basebandd.xpc") == 0 ||
	       strncmp(service_name, "com.apple.basebandd.", 20) == 0 ||
	       strncmp(service_name, "com.apple.abm.", 14) == 0 ||
	       strncmp(service_name, "com.apple.ABM.", 14) == 0;
}

static inline const char *
cellui_ftm_disabled_xpc_service_name(void)
{
	return "com.oneios.disabled.basebandd.xpc";
}

enum cellui_ftm_abm_action {
	CELLUI_FTM_ABM_SKIP = 0,
	CELLUI_FTM_ABM_NOOP_INIT,
	CELLUI_FTM_ABM_NOOP_VOID,
	CELLUI_FTM_ABM_NOOP_BOOL_NO,
	CELLUI_FTM_ABM_NOOP_ZERO,
	CELLUI_FTM_ABM_NOOP_NIL,
};

static inline enum cellui_ftm_abm_action
cellui_ftm_abm_method_action(const char *sel_name, char ret_type, unsigned int nargs)
{
	if (!sel_name || sel_name[0] == '\0' || nargs > 8u) {
		return CELLUI_FTM_ABM_SKIP;
	}
	if (ret_type == '{' || ret_type == '(' || ret_type == '[' || ret_type == '\0') {
		return CELLUI_FTM_ABM_SKIP;
	}
	static const char *const k_skip_sels[] = {
		"dealloc",
		".cxx_construct",
		".cxx_destruct",
		"retain",
		"release",
		"autorelease",
		"retainCount",
		"description",
		"debugDescription",
		"hash",
		"isEqual:",
		"class",
		"superclass",
		"self",
		"delegate",
		"setDelegate:",
		"respondsToSelector:",
		"conformsToProtocol:",
		"isKindOfClass:",
		"isMemberOfClass:",
	};
	for (size_t i = 0u; i < sizeof(k_skip_sels) / sizeof(k_skip_sels[0]); i++) {
		if (strcmp(sel_name, k_skip_sels[i]) == 0) {
			return CELLUI_FTM_ABM_SKIP;
		}
	}
	if (strncmp(sel_name, "init", 4) == 0 && ret_type == '@') {
		return CELLUI_FTM_ABM_NOOP_INIT;
	}
	if (ret_type == 'v') {
		return CELLUI_FTM_ABM_NOOP_VOID;
	}
	if (ret_type == 'B' || ret_type == 'c') {
		return CELLUI_FTM_ABM_NOOP_BOOL_NO;
	}
	if (ret_type == '@') {
		return CELLUI_FTM_ABM_NOOP_NIL;
	}
	switch (ret_type) {
	case 'i':
	case 'I':
	case 'l':
	case 'L':
	case 'q':
	case 'Q':
	case 's':
	case 'S':
	case 'C':
		return CELLUI_FTM_ABM_NOOP_ZERO;
	default:
		return CELLUI_FTM_ABM_SKIP;
	}
}

static inline bool
cellui_ftm_is_abm_class_name(const char *cls_name, const char *img_name)
{
	if (!cls_name || cls_name[0] == '\0') {
		return false;
	}
	if (strcmp(cls_name, "ABMWrapper") == 0 || strstr(cls_name, "ABMWrapper") != NULL) {
		return true;
	}
	if (strstr(cls_name, "ABM") == NULL) {
		return false;
	}
	if (strstr(cls_name, "ViewController") != NULL ||
	    strstr(cls_name, "View") != NULL ||
	    strstr(cls_name, "Scene") != NULL ||
	    strstr(cls_name, "Cell") != NULL) {
		return false;
	}
	if (!img_name) {
		return false;
	}
	return strstr(img_name, "FTMInternal") != NULL ||
	       strstr(img_name, "Baseband") != NULL ||
	       strstr(img_name, "Telephony") != NULL ||
	       strstr(img_name, "ABM") != NULL;
}

enum {
	CELLUI_FTM_WIN_ACTION_NONE = 0,
	CELLUI_FTM_WIN_ACTION_CREATE = 1,
	CELLUI_FTM_WIN_ACTION_PRESENT = 2,
};

/*
 * Re-entrancy & presentation state machine for FTMInternal's dashboard UIWindow.
 * Calling makeKeyAndVisible / setHidden:NO synchronously posts UIWindowDidBecomeVisibleNotification
 * and/or invokes viewDidAppear:, so re-entrant calls and already-presented self-notifications must no-op.
 */
static inline int
cellui_ftm_window_action_with_bounds(bool is_reentrant,
                                     bool has_scene,
                                     bool has_valid_bounds,
                                     bool has_window,
                                     bool same_scene,
                                     bool is_hidden,
                                     bool is_key_window,
                                     bool bounds_mismatch)
{
	if (is_reentrant || !has_scene || !has_valid_bounds) {
		return CELLUI_FTM_WIN_ACTION_NONE;
	}
	if (!has_window) {
		return CELLUI_FTM_WIN_ACTION_CREATE;
	}
	if (!same_scene || is_hidden || !is_key_window || bounds_mismatch) {
		return CELLUI_FTM_WIN_ACTION_PRESENT;
	}
	return CELLUI_FTM_WIN_ACTION_NONE;
}

static inline int
cellui_ftm_window_action(bool is_reentrant,
                         bool has_scene,
                         bool has_window,
                         bool same_scene,
                         bool is_hidden,
                         bool is_key_window)
{
	return cellui_ftm_window_action_with_bounds(
	    is_reentrant, has_scene, true, has_window, same_scene, is_hidden, is_key_window, false);
}

static inline bool
cellui_ftm_should_handle_window_notification(const void *note_object, const void *dashboard_window)
{
	if (dashboard_window != NULL && note_object == dashboard_window) {
		return false;
	}
	return true;
}

static inline bool
cellui_ftm_should_handle_vc_appear(const void *vc, const void *dashboard_vc)
{
	if (dashboard_vc != NULL && vc == dashboard_vc) {
		return false;
	}
	return true;
}

static inline bool
cellui_parse_plmn_component(const char *s, uint32_t *out)
{
	if (!s || s[0] == '\0') {
		return false;
	}
	uint32_t val = 0u;
	size_t len = 0u;
	for (const char *p = s; *p != '\0'; p++) {
		unsigned char ch = (unsigned char)*p;
		if (ch < '0' || ch > '9') {
			return false;
		}
		len++;
		if (len > 3u) {
			return false;
		}
		val = val * 10u + (uint32_t)(ch - '0');
	}
	if (out) {
		*out = val;
	}
	return true;
}

enum cellui_ctplan_dyn_area_kind {
	CELLUI_CTPLAN_AREA_NONE             = 0,
	CELLUI_CTPLAN_AREA_PENDING_TRANSFER = 1,
	CELLUI_CTPLAN_AREA_PROVISIONING     = 2,
};

enum cellui_ctplan_dyn_action {
	CELLUI_CTPLAN_DYN_SKIP                 = 0,
	CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_0    = 1,
	CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_ERR  = 2,
	CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL = 3,
	CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL_ERR = 4,
	CELLUI_CTPLAN_DYN_RET_BOOL_NO_0        = 5,
	CELLUI_CTPLAN_DYN_RET_BOOL_NO_ERR      = 6,
	CELLUI_CTPLAN_DYN_RET_BOOL_NO_BOOL     = 7,
	CELLUI_CTPLAN_DYN_RET_BOOL_NO_OBJ      = 8,
	CELLUI_CTPLAN_DYN_COMP_0               = 9,
	CELLUI_CTPLAN_DYN_COMP_BOOL            = 10,
	CELLUI_CTPLAN_DYN_COMP_OBJ             = 11,
	CELLUI_CTPLAN_DYN_COMP_INT             = 12,
	CELLUI_CTPLAN_DYN_COMP_2ARG            = 13,
};

static inline bool
cellui_ctplan_arg_is_block(const char *enc)
{
	return enc != NULL && enc[0] == '@' && enc[1] == '?';
}

static inline bool
cellui_ctplan_arg_is_plain_obj(const char *enc)
{
	return enc != NULL && enc[0] == '@' && enc[1] != '?';
}

static inline bool
cellui_ctplan_arg_is_bool(const char *enc)
{
	return enc != NULL && (enc[0] == 'B' || enc[0] == 'c');
}

static inline bool
cellui_ctplan_arg_is_ptr(const char *enc)
{
	return enc != NULL && enc[0] == '^';
}

static inline bool
cellui_ctplan_arg_is_int(const char *enc)
{
	if (!enc) {
		return false;
	}
	switch (enc[0]) {
	case 'i':
	case 'I':
	case 'l':
	case 'L':
	case 'q':
	case 'Q':
	case 's':
	case 'S':
	case 'C':
		return true;
	default:
		return false;
	}
}

static inline enum cellui_ctplan_dyn_area_kind
cellui_ctplan_dyn_area(const char *sel_name)
{
	if (!sel_name || sel_name[0] == '\0') {
		return CELLUI_CTPLAN_AREA_NONE;
	}
	if (strstr(sel_name, "PendingTransfer") != NULL || strstr(sel_name, "pendingTransfer") != NULL) {
		return CELLUI_CTPLAN_AREA_PENDING_TRANSFER;
	}
	if (strstr(sel_name, "Provisioning") != NULL || strstr(sel_name, "provisioning") != NULL) {
		return CELLUI_CTPLAN_AREA_PROVISIONING;
	}
	return CELLUI_CTPLAN_AREA_NONE;
}

static inline bool
cellui_ctplan_has_prefix(const char *s, const char *prefix)
{
	if (!s || !prefix) {
		return false;
	}
	size_t plen = strlen(prefix);
	return strncmp(s, prefix, plen) == 0;
}

static inline bool
cellui_ctplan_sel_is_pending_list(const char *sel_name)
{
	if (cellui_ctplan_dyn_area(sel_name) != CELLUI_CTPLAN_AREA_PENDING_TRANSFER) {
		return false;
	}
	static const char *const k_non_list_prefixes[] = {
		"activate",
		"delete",
		"cancel",
		"remove",
		"set",
		"transfer",
		"add",
		"copy",
		"mutableCopy",
		"new",
		"alloc",
		"init",
	};
	for (size_t i = 0u; i < sizeof(k_non_list_prefixes) / sizeof(k_non_list_prefixes[0]); i++) {
		if (cellui_ctplan_has_prefix(sel_name, k_non_list_prefixes[i])) {
			return false;
		}
	}
	return strstr(sel_name, "Plan") != NULL || strstr(sel_name, "plan") != NULL;
}

static inline enum cellui_ctplan_dyn_action
cellui_ctplan_dyn_classify(const char *sel_name,
                           char ret_type,
                           unsigned int nargs,
                           const char *arg2,
                           const char *arg3,
                           const char *arg4)
{
	enum cellui_ctplan_dyn_area_kind area = cellui_ctplan_dyn_area(sel_name);
	if (area == CELLUI_CTPLAN_AREA_NONE || sel_name[0] == '.') {
		return CELLUI_CTPLAN_DYN_SKIP;
	}
	static const char *const k_skip_prefixes[] = {
		"init",
		"alloc",
		"new",
		"copy",
		"mutableCopy",
	};
	for (size_t i = 0u; i < sizeof(k_skip_prefixes) / sizeof(k_skip_prefixes[0]); i++) {
		if (cellui_ctplan_has_prefix(sel_name, k_skip_prefixes[i])) {
			return CELLUI_CTPLAN_DYN_SKIP;
		}
	}
	if (strcmp(sel_name, "dealloc") == 0 ||
	    strcmp(sel_name, "description") == 0 ||
	    strcmp(sel_name, "debugDescription") == 0) {
		return CELLUI_CTPLAN_DYN_SKIP;
	}

	if (ret_type == '@') {
		if (area == CELLUI_CTPLAN_AREA_PENDING_TRANSFER && cellui_ctplan_sel_is_pending_list(sel_name)) {
			if (nargs == 2u) {
				return CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_0;
			}
			if (nargs == 3u && cellui_ctplan_arg_is_ptr(arg2)) {
				return CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_ERR;
			}
			if (nargs == 3u && cellui_ctplan_arg_is_bool(arg2)) {
				return CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL;
			}
			if (nargs == 4u && cellui_ctplan_arg_is_bool(arg2) && cellui_ctplan_arg_is_ptr(arg3)) {
				return CELLUI_CTPLAN_DYN_RET_EMPTY_ARRAY_BOOL_ERR;
			}
		}
		return CELLUI_CTPLAN_DYN_SKIP;
	}

	if (ret_type == 'B' || ret_type == 'c') {
		if (nargs == 2u) {
			return CELLUI_CTPLAN_DYN_RET_BOOL_NO_0;
		}
		if (nargs == 3u && cellui_ctplan_arg_is_ptr(arg2)) {
			return CELLUI_CTPLAN_DYN_RET_BOOL_NO_ERR;
		}
		if (nargs == 3u && cellui_ctplan_arg_is_bool(arg2)) {
			return CELLUI_CTPLAN_DYN_RET_BOOL_NO_BOOL;
		}
		if (nargs == 3u && cellui_ctplan_arg_is_plain_obj(arg2)) {
			return CELLUI_CTPLAN_DYN_RET_BOOL_NO_OBJ;
		}
		return CELLUI_CTPLAN_DYN_SKIP;
	}

	if (ret_type == 'v') {
		if (nargs == 3u && cellui_ctplan_arg_is_block(arg2)) {
			return CELLUI_CTPLAN_DYN_COMP_0;
		}
		if (nargs == 4u && cellui_ctplan_arg_is_block(arg3)) {
			if (cellui_ctplan_arg_is_bool(arg2)) {
				return CELLUI_CTPLAN_DYN_COMP_BOOL;
			}
			if (cellui_ctplan_arg_is_plain_obj(arg2)) {
				return CELLUI_CTPLAN_DYN_COMP_OBJ;
			}
			if (cellui_ctplan_arg_is_int(arg2)) {
				return CELLUI_CTPLAN_DYN_COMP_INT;
			}
			return CELLUI_CTPLAN_DYN_SKIP;
		}
		if (nargs == 5u && cellui_ctplan_arg_is_block(arg4)) {
			bool ok2 = cellui_ctplan_arg_is_plain_obj(arg2) ||
			           cellui_ctplan_arg_is_bool(arg2) ||
			           cellui_ctplan_arg_is_int(arg2);
			bool ok3 = cellui_ctplan_arg_is_plain_obj(arg3) ||
			           cellui_ctplan_arg_is_bool(arg3) ||
			           cellui_ctplan_arg_is_int(arg3);
			if (ok2 && ok3) {
				return CELLUI_CTPLAN_DYN_COMP_2ARG;
			}
		}
		return CELLUI_CTPLAN_DYN_SKIP;
	}

	return CELLUI_CTPLAN_DYN_SKIP;
}

static inline bool
cellui_decode_local_info(const uint8_t *buf, size_t len, struct ob_cell_local_info *out)
{
	return ob_cell_local_info_from_payload(buf, len, out);
}

static inline long
cellui_rat_pref_to_max_data_rate(uint8_t rat_pref)
{
	/* CTDataRate4G = 3, CTDataRate5G = 4 */
	return (rat_pref == OB_CELL_RAT_PREF_LTE) ? 3L : 4L;
}

static inline bool
cellui_rat_pref_is_smart_data_mode(uint8_t rat_pref)
{
	return rat_pref == OB_CELL_RAT_PREF_5G_AUTO;
}

static inline uint8_t
cellui_rat_pref_from_ct_selection(long max_data_rate, bool smart_data_mode)
{
	if (max_data_rate <= 3L) {
		return OB_CELL_RAT_PREF_LTE;
	}
	return smart_data_mode ? OB_CELL_RAT_PREF_5G_AUTO : OB_CELL_RAT_PREF_5G_ON;
}

static inline int
cellui_rat_pref_encode_sysctl(uint8_t rat_pref, uint8_t nr_sa_enabled)
{
	uint8_t rp = (rat_pref <= OB_CELL_RAT_PREF_LTE) ? rat_pref : OB_CELL_RAT_PREF_5G_AUTO;
	int sa_bits = (nr_sa_enabled == OB_CELL_NR_SA_UNCHANGED) ? 0 : (nr_sa_enabled ? 1 : 2);
	return (int)rp | (sa_bits << 8);
}

static inline bool
cellui_usage_refresh_should_suppress(uint64_t now_ns, uint64_t last_ns, uint64_t window_ns)
{
	if (last_ns == 0u || now_ns < last_ns) {
		return false;
	}
	return (now_ns - last_ns) < window_ns;
}

static inline size_t
cellui_usage_period_count(size_t requested)
{
	if (requested < 2u) {
		return 2u;
	}
	if (requested > 8u) {
		return 8u;
	}
	return requested;
}

static inline const char *
cellui_usage_system_service_label(void)
{
	return "General";
}

struct cellui_rat_coalesce_state {
	bool     smart_data_mode;
	bool     pending_smart_commit;
	uint8_t  rat_pref;
	uint32_t gen;
};

static inline void
cellui_rat_coalesce_init(struct cellui_rat_coalesce_state *st, uint8_t initial_rat_pref)
{
	if (!st) {
		return;
	}
	uint8_t rp = (initial_rat_pref <= OB_CELL_RAT_PREF_LTE) ? initial_rat_pref : OB_CELL_RAT_PREF_5G_AUTO;
	st->rat_pref = rp;
	st->smart_data_mode = (rp == OB_CELL_RAT_PREF_5G_ON) ? false : true;
	st->pending_smart_commit = false;
	st->gen = 0u;
}

static inline uint32_t
cellui_rat_coalesce_begin_smart(struct cellui_rat_coalesce_state *st, bool enabled)
{
	if (!st) {
		return 0u;
	}
	st->smart_data_mode = enabled;
	st->pending_smart_commit = true;
	st->gen += 1u;
	return st->gen;
}

static inline uint8_t
cellui_rat_coalesce_commit_max_rate(struct cellui_rat_coalesce_state *st, long max_data_rate)
{
	if (!st) {
		return cellui_rat_pref_from_ct_selection(max_data_rate, true);
	}
	st->pending_smart_commit = false;
	st->gen += 1u;
	st->rat_pref = cellui_rat_pref_from_ct_selection(max_data_rate, st->smart_data_mode);
	return st->rat_pref;
}

static inline bool
cellui_rat_coalesce_finish_smart(
    struct cellui_rat_coalesce_state *st, uint32_t scheduled_gen, uint8_t *out_rat_pref)
{
	if (!st || !st->pending_smart_commit || st->gen != scheduled_gen) {
		return false;
	}
	st->pending_smart_commit = false;
	if (st->rat_pref == OB_CELL_RAT_PREF_LTE) {
		return false;
	}
	uint8_t next_pref = st->smart_data_mode ? OB_CELL_RAT_PREF_5G_AUTO : OB_CELL_RAT_PREF_5G_ON;
	st->rat_pref = next_pref;
	if (out_rat_pref) {
		*out_rat_pref = next_pref;
	}
	return true;
}

/* Pure MSISDN display formatter; caller MUST NEVER log the output string. */
static inline bool
cellui_format_display_phone_number(const char *msisdn, char *out, size_t cap)
{
	size_t len;
	size_t i;

	if (!out || cap == 0u) {
		return false;
	}
	out[0] = '\0';
	if (!msisdn || msisdn[0] == '\0') {
		return false;
	}
	len = strlen(msisdn);
	if (len == 12u && msisdn[0] == '+' && msisdn[1] == '1') {
		bool all_digits = true;
		for (i = 2u; i < 12u; i++) {
			if (msisdn[i] < '0' || msisdn[i] > '9') {
				all_digits = false;
				break;
			}
		}
		if (all_digits) {
			(void)snprintf(out, cap, "+1 (%c%c%c) %c%c%c-%c%c%c%c",
			    msisdn[2], msisdn[3], msisdn[4],
			    msisdn[5], msisdn[6], msisdn[7],
			    msisdn[8], msisdn[9], msisdn[10], msisdn[11]);
			return true;
		}
	} else if (len == 10u) {
		bool all_digits = true;
		for (i = 0u; i < 10u; i++) {
			if (msisdn[i] < '0' || msisdn[i] > '9') {
				all_digits = false;
				break;
			}
		}
		if (all_digits) {
			(void)snprintf(out, cap, "(%c%c%c) %c%c%c-%c%c%c%c",
			    msisdn[0], msisdn[1], msisdn[2],
			    msisdn[3], msisdn[4], msisdn[5],
			    msisdn[6], msisdn[7], msisdn[8], msisdn[9]);
			return true;
		}
	}
	if (len >= cap) {
		len = cap - 1u;
	}
	memcpy(out, msisdn, len);
	out[len] = '\0';
	return len > 0u;
}

#endif
