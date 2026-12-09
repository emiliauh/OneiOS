/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS: Stage 4 cellular status channel protocol (OB_CH_CELL = 9, docs/cellular.md).
 * Freestanding C11, shared between the guest driver (drivers/cell/OneiOSCell.c), host tests, and future
 * host/guest Stage 4 consumers (`onebridges`, `SpringBoard` `STTelephonyStateProvider` ObjC hook).
 *
 * Wire messages on OB_CH_CELL:
 *   guest -> host  OB_CELL_QUERY (1): empty payload; host answers with OB_CELL_STATE and sends updates on change.
 *   host -> guest  OB_CELL_STATE (2): struct ob_cell_state (84 bytes v2, or 52 bytes v1, little-endian).
 *   guest -> host  OB_CELL_SET_DATA (3): struct ob_cell_set_data (8 bytes; user cellular data toggle).
 *   guest -> host  OB_CELL_SMS_TX (4): struct ob_cell_sms_tx (1676 bytes; /dev/oneios-cell-sms).
 *   host -> guest  OB_CELL_SMS_TX_RESULT (5): struct ob_cell_sms_tx_result (16 bytes; /dev/oneios-cell-sms).
 *   host -> guest  OB_CELL_SMS_RX (6): struct ob_cell_sms_rx (1688 bytes; /dev/oneios-cell-sms).
 *   guest -> host  OB_CELL_SMS_RX_ACK (7): struct ob_cell_sms_rx_ack (8 bytes; /dev/oneios-cell-sms).
 *   guest -> host  OB_CELL_VOICE_CMD (8): struct ob_cell_voice_cmd (76 bytes; /dev/oneios-cell-voice).
 *   host -> guest  OB_CELL_VOICE_EVENT (9): struct ob_cell_voice_event (80 bytes; /dev/oneios-cell-voice).
 *   host -> guest  OB_CELL_VOICE_IMS_STATUS (10): struct ob_cell_voice_ims_status (80 bytes; /dev/oneios-cell-voice).
 *   host -> guest  OB_CELL_MANAGER_STATE (11): struct ob_cell_manager_state (172 bytes; dual-SIM manager + APN + roaming).
 *   guest -> host  OB_CELL_SET_APN (12): struct ob_cell_set_apn (72 bytes; custom APN / PDP proto override).
 *   guest -> host  OB_CELL_SET_DATA_SLOT (13): struct ob_cell_set_data_slot (8 bytes; active SIM data slot 1|2).
 *   guest -> host  OB_CELL_SET_ROAMING (14): struct ob_cell_set_roaming (8 bytes; data roaming toggle 0|1).
 *   host -> guest  OB_CELL_RF_STATE (15): struct ob_cell_rf_state (64 bytes; live non-identifying RF telemetry).
 *   host -> guest  OB_CELL_PDP_CONFIG (16): struct ob_cell_pdp_config (56 bytes; PDP IP/MTU/DNS config).
 *   guest -> host  OB_CELL_QMUX_TX (17): struct ob_cell_qmux_hdr (4 bytes) + raw QMUX/AT bytes.
 *   host -> guest  OB_CELL_QMUX_RX (18): struct ob_cell_qmux_hdr (4 bytes) + raw QMUX/AT bytes.
 *   host -> guest  OB_CELL_LOCAL_INFO (19): struct ob_cell_local_info (80 bytes; in-memory local MSISDN/TAC/PCI/CellId/RAT pref).
 *   guest -> host  OB_CELL_SET_RAT (20): struct ob_cell_set_rat (8 bytes; user preferred RAT / NR SA control).
 *
 * Privacy invariant: status channel (OB_CELL_STATE / OB_CELL_MANAGER_STATE / OB_CELL_RF_STATE) NEVER carries
 * ICCID, IMSI, EID, IMEI, phone numbers, cell tower IDs (CI/NCI/PCI/TAC/LAC), or exact locations.
 * OB_CELL_LOCAL_INFO stays strictly in-memory between host AIDL/IMS and guest cellui (NEVER logged anywhere).
 * SMS/voice nodes are opt-in and never log addresses or message bodies.
 */
#ifndef ONEIOS_CELL_PROTO_H
#define ONEIOS_CELL_PROTO_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

/* Mirrors OB_CH_CELL = 9 in drivers/bridge/oneios_bridge_proto.h. */
#define ONEIOS_CH_CELL            9u
#define OB_CELL_PROTO_VERSION_V1  1u
#define OB_CELL_PROTO_VERSION     2u
#define OB_CELL_OPERATOR_MAX      32u
#define OB_CELL_BASEBAND_MAX      32u
#define OB_CELL_STATE_V1_SIZE     52u
#define OB_CELL_SIGNAL_UNKNOWN    ((int16_t)-32768)

enum {
	OB_CELL_QUERY            = 1,       /* guest -> host: no payload; host replies OB_CELL_STATE */
	OB_CELL_STATE            = 2,       /* host -> guest: struct ob_cell_state */
	OB_CELL_SET_DATA         = 3,       /* guest -> host: struct ob_cell_set_data */
	OB_CELL_SMS_TX           = 4,       /* guest -> host: struct ob_cell_sms_tx */
	OB_CELL_SMS_TX_RESULT    = 5,       /* host -> guest: struct ob_cell_sms_tx_result */
	OB_CELL_SMS_RX           = 6,       /* host -> guest: struct ob_cell_sms_rx */
	OB_CELL_SMS_RX_ACK       = 7,       /* guest -> host: struct ob_cell_sms_rx_ack */
	OB_CELL_VOICE_CMD        = 8,       /* guest -> host: struct ob_cell_voice_cmd */
	OB_CELL_VOICE_EVENT      = 9,       /* host -> guest: struct ob_cell_voice_event */
	OB_CELL_VOICE_IMS_STATUS = 10,      /* host -> guest: struct ob_cell_voice_ims_status */
	OB_CELL_MANAGER_STATE    = 11,      /* host -> guest: struct ob_cell_manager_state */
	OB_CELL_SET_APN          = 12,      /* guest -> host: struct ob_cell_set_apn */
	OB_CELL_SET_DATA_SLOT    = 13,      /* guest -> host: struct ob_cell_set_data_slot */
	OB_CELL_SET_ROAMING      = 14,      /* guest -> host: struct ob_cell_set_roaming */
	OB_CELL_RF_STATE         = 15,      /* host -> guest: struct ob_cell_rf_state */
	OB_CELL_PDP_CONFIG       = 16,      /* host -> guest: struct ob_cell_pdp_config */
	OB_CELL_QMUX_TX          = 17,      /* guest -> host: struct ob_cell_qmux_hdr + raw QMUX/AT bytes */
	OB_CELL_QMUX_RX          = 18,      /* host -> guest: struct ob_cell_qmux_hdr + raw QMUX/AT bytes */
	OB_CELL_LOCAL_INFO       = 19,      /* host -> guest: struct ob_cell_local_info (in-memory only, zero logs) */
	OB_CELL_SET_RAT          = 20,      /* guest -> host: struct ob_cell_set_rat */
};

#define OB_CELL_LOCAL_INFO_VERSION       1u
#define OB_CELL_LOCAL_MSISDN_MAX         32u
#define OB_CELL_LOCAL_FLAG_MSISDN        (1u << 0)
#define OB_CELL_LOCAL_FLAG_TAC           (1u << 1)
#define OB_CELL_LOCAL_FLAG_CELL_ID       (1u << 2)
#define OB_CELL_LOCAL_FLAG_PCI           (1u << 3)
#define OB_CELL_RAT_PREF_5G_AUTO         0u
#define OB_CELL_RAT_PREF_5G_ON           1u
#define OB_CELL_RAT_PREF_LTE             2u
#define OB_CELL_NR_SA_UNCHANGED          0xFFu

#define OB_CELL_PDP_CFG_VERSION          1u
#define OB_CELL_PDP_FLAG_LINK_UP         (1u << 0)
#define OB_CELL_PDP_FLAG_IPV4            (1u << 1)
#define OB_CELL_PDP_FLAG_IPV6            (1u << 2)

#define OB_CELL_RF_PROTO_VERSION         1u
#define OB_CELL_RF_INT16_UNAVAIL         ((int16_t)-32768)
#define OB_CELL_RF_PDP_NONE              0u
#define OB_CELL_RF_PDP_IPV4              1u
#define OB_CELL_RF_PDP_IPV6              2u
#define OB_CELL_RF_PDP_IPV4V6            3u

enum {
	OB_CELL_RF_FLAG_NR_SA          = 1u << 0,
	OB_CELL_RF_FLAG_NR_NSA         = 1u << 1,
	OB_CELL_RF_FLAG_IMS_REGISTERED = 1u << 2,
	OB_CELL_RF_FLAG_CA_ACTIVE      = 1u << 3,
	OB_CELL_RF_FLAG_ROAMING        = 1u << 4,
};

#define OB_CELL_APN_MAX                  64u
#define OB_CELL_RAT_LABEL_MAX            16u
#define OB_CELL_MAX_SLOTS                2u
#define OB_CELL_MGR_PROTO_VERSION        1u

#define OB_CELL_PDP_IP                   0u
#define OB_CELL_PDP_IPV6                 1u
#define OB_CELL_PDP_IPV4V6               2u

enum {
	OB_CELL_SLOT_FLAG_PRESENT      = 1u << 0,
	OB_CELL_SLOT_FLAG_READY        = 1u << 1,
	OB_CELL_SLOT_FLAG_ESIM         = 1u << 2,
	OB_CELL_SLOT_FLAG_ACTIVE_DATA  = 1u << 3,
	OB_CELL_SLOT_FLAG_ACTIVE_VOICE = 1u << 4,
	OB_CELL_SLOT_FLAG_ROAMING      = 1u << 5,
	OB_CELL_SLOT_FLAG_IMS_REG      = 1u << 6,
	OB_CELL_SLOT_FLAG_DISABLED     = 1u << 7,
};

enum {
	OB_CELL_MGR_FLAG_DATA_ROAMING    = 1u << 0,
	OB_CELL_MGR_FLAG_CUSTOM_APN      = 1u << 1,
	OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG = 1u << 2,
	OB_CELL_MGR_FLAG_VOLTE_ENABLED   = 1u << 3,
};

#define OB_CELL_ADDR_MAX                 64u
#define OB_CELL_SMS_BODY_MAX             1600u
#define OB_CELL_SMS_FLAG_PREFER_IMS      (1u << 0)
#define OB_CELL_SMS_TRANSPORT_NONE       0u
#define OB_CELL_SMS_TRANSPORT_NAS        1u
#define OB_CELL_SMS_TRANSPORT_IMS        2u
#define OB_CELL_SMS_ACK_CAUSE_OK         0u
#define OB_CELL_SMS_ACK_CAUSE_MEM_FULL   0xD3u
#define OB_CELL_SMS_ACK_CAUSE_UNSPEC     0xFFu
#define OB_CELL_IPC_MAX_PAYLOAD          2048u
#define OB_CELL_QMUX_CH_QMUX1            1u
#define OB_CELL_QMUX_CH_QMUX2            2u
#define OB_CELL_QMUX_CH_AT               3u
#define OB_CELL_QMUX_HDR_SIZE            4u
#define OB_CELL_QMUX_MAX_PAYLOAD         (OB_CELL_IPC_MAX_PAYLOAD - OB_CELL_QMUX_HDR_SIZE)

enum {
	OB_CELL_FLAG_SIM_PRESENT    = 1u << 0,
	OB_CELL_FLAG_SIM_READY      = 1u << 1,
	OB_CELL_FLAG_ESIM           = 1u << 2,
	OB_CELL_FLAG_ROAMING        = 1u << 3,
	OB_CELL_FLAG_DATA_CONNECTED = 1u << 4,
	OB_CELL_FLAG_RADIO_ON       = 1u << 5,
	OB_CELL_FLAG_DUAL_SIM       = 1u << 6,
	OB_CELL_FLAG_XLAT464        = 1u << 7,
	OB_CELL_FLAG_DATA_ENABLED   = 1u << 8,
};

/* Portable _IOW('C', 1..5, ...) encodings for /dev/oneios-cell (accepted on read-only fd). */
#define OB_CELL_IOC_SET_DATA \
	(0x80000000u | ((uint32_t)sizeof(uint32_t) << 16) | ((uint32_t)'C' << 8) | 1u)
#define OB_CELL_IOC_SET_DATA_SLOT \
	(0x80000000u | ((uint32_t)sizeof(uint32_t) << 16) | ((uint32_t)'C' << 8) | 2u)
#define OB_CELL_IOC_SET_ROAMING \
	(0x80000000u | ((uint32_t)sizeof(uint32_t) << 16) | ((uint32_t)'C' << 8) | 3u)
#define OB_CELL_IOC_SET_APN \
	(0x80000000u | ((uint32_t)72u << 16) | ((uint32_t)'C' << 8) | 4u)
#define OB_CELL_IOC_SET_RAT \
	(0x80000000u | ((uint32_t)8u << 16) | ((uint32_t)'C' << 8) | 5u)

enum {
	OB_CELL_SIM_ABSENT     = 0,
	OB_CELL_SIM_NOT_READY  = 1,
	OB_CELL_SIM_PIN_LOCKED = 2,
	OB_CELL_SIM_PUK_LOCKED = 3,
	OB_CELL_SIM_READY      = 4,
	OB_CELL_SIM_ERROR      = 5,
};

enum {
	OB_CELL_REG_NOT_REG   = 0,
	OB_CELL_REG_HOME      = 1,
	OB_CELL_REG_SEARCHING = 2,
	OB_CELL_REG_DENIED    = 3,
	OB_CELL_REG_ROAMING   = 4,
	OB_CELL_REG_EMERGENCY = 5,
};

enum {
	OB_CELL_RAT_NONE   = 0,
	OB_CELL_RAT_GSM    = 1,
	OB_CELL_RAT_EDGE   = 2,
	OB_CELL_RAT_3G     = 3,
	OB_CELL_RAT_LTE    = 4,
	OB_CELL_RAT_LTE_CA = 5,
	OB_CELL_RAT_5G_NR  = 6,
	OB_CELL_RAT_IWLAN  = 7,
};

struct ob_cell_state_v1 {
	uint32_t version;                   /* OB_CELL_PROTO_VERSION_V1 (1) */
	uint32_t flags;                     /* OB_CELL_FLAG_* */
	uint8_t  active_slot;               /* 0 = none, 1 = SIM1, 2 = SIM2 */
	uint8_t  slot_count;                /* 0..=2 */
	uint8_t  sim_state;                 /* OB_CELL_SIM_* */
	uint8_t  reg_state;                 /* OB_CELL_REG_* */
	uint8_t  rat;                       /* OB_CELL_RAT_* */
	uint8_t  bars;                      /* 0..=4 */
	int16_t  signal_dbm;                /* dBm (-150..-30), or OB_CELL_SIGNAL_UNKNOWN */
	uint32_t seq;                       /* monotonic change counter maintained by guest driver */
	char     operator_name[OB_CELL_OPERATOR_MAX]; /* short carrier display name, NUL-terminated ASCII */
};

struct ob_cell_state {
	uint32_t version;                   /* OB_CELL_PROTO_VERSION (2) */
	uint32_t flags;                     /* OB_CELL_FLAG_* */
	uint8_t  active_slot;               /* 0 = none, 1 = SIM1, 2 = SIM2 */
	uint8_t  slot_count;                /* 0..=2 */
	uint8_t  sim_state;                 /* OB_CELL_SIM_* */
	uint8_t  reg_state;                 /* OB_CELL_REG_* */
	uint8_t  rat;                       /* OB_CELL_RAT_* */
	uint8_t  bars;                      /* 0..=4 */
	int16_t  signal_dbm;                /* dBm (-150..-30), or OB_CELL_SIGNAL_UNKNOWN */
	uint32_t seq;                       /* monotonic change counter maintained by guest driver */
	char     operator_name[OB_CELL_OPERATOR_MAX];     /* short carrier display name, NUL-terminated ASCII */
	char     baseband_version[OB_CELL_BASEBAND_MAX]; /* sanitized modem firmware token, NUL-terminated ASCII */
};

struct ob_cell_set_data {
	uint32_t version;                   /* OB_CELL_PROTO_VERSION (2) */
	uint8_t  enabled;                   /* 1 = cellular data enabled, 0 = disabled */
	uint8_t  reserved[3];               /* MBZ */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ob_cell_state_v1) == OB_CELL_STATE_V1_SIZE, "ob_cell_state_v1 wire layout");
_Static_assert(sizeof(struct ob_cell_state) == 84, "ob_cell_state wire layout");
_Static_assert(sizeof(struct ob_cell_set_data) == 8, "ob_cell_set_data wire layout");
_Static_assert(offsetof(struct ob_cell_state, operator_name) == 20, "ob_cell_state operator_name offset");
_Static_assert(offsetof(struct ob_cell_state, baseband_version) == 52, "ob_cell_state baseband_version offset");
#endif

static inline void
ob_cell_state_init(struct ob_cell_state *st)
{
	uint8_t *raw = (uint8_t *)st;
	if (!st) {
		return;
	}
	for (size_t i = 0; i < sizeof(*st); i++) {
		raw[i] = 0;
	}
	st->version = OB_CELL_PROTO_VERSION;
	st->flags = OB_CELL_FLAG_DATA_ENABLED;
	st->signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
}

static inline void
ob_cell_sanitize_baseband(char *buf, size_t max_len)
{
	size_t i = 0;
	size_t digits = 0;
	if (!buf || max_len == 0u) {
		return;
	}
	/* Keep only non-whitespace modem firmware token bytes ([A-Za-z0-9._+-]); scrub anything else. */
	for (; i < max_len - 1u && buf[i] != '\0'; i++) {
		unsigned char ch = (unsigned char)buf[i];
		bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
		          (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '+' || ch == '-';
		if (!ok) {
			break;
		}
		if (ch >= '0' && ch <= '9') {
			digits++;
		}
	}
	/* Reject suspicious long numeric identifiers (IMSI/IMEI/ICCID/MSISDN) as defense in depth. */
	if (digits >= 10u) {
		i = 0;
	}
	for (; i < max_len; i++) {
		buf[i] = '\0';
	}
}

static inline void
ob_cell_sanitize_state(struct ob_cell_state *st)
{
	size_t i = 0;
	if (!st) {
		return;
	}
	st->version = OB_CELL_PROTO_VERSION;
	if (st->active_slot > 2u) {
		st->active_slot = 0u;
	}
	if (st->slot_count > 2u) {
		st->slot_count = 2u;
	}
	if (st->sim_state > OB_CELL_SIM_ERROR) {
		st->sim_state = OB_CELL_SIM_ABSENT;
	}
	if (st->reg_state > OB_CELL_REG_EMERGENCY) {
		st->reg_state = OB_CELL_REG_NOT_REG;
	}
	if (st->rat > OB_CELL_RAT_IWLAN) {
		st->rat = OB_CELL_RAT_NONE;
	}
	if (st->bars > 4u) {
		st->bars = 4u;
	}
	if (st->signal_dbm != OB_CELL_SIGNAL_UNKNOWN && (st->signal_dbm < -150 || st->signal_dbm > -30)) {
		st->signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
	}
	/* Scrub control/non-ASCII bytes and zero-pad after NUL so no stack/kernel tail bytes ever leak. */
	for (; i < OB_CELL_OPERATOR_MAX - 1u && st->operator_name[i] != '\0'; i++) {
		unsigned char ch = (unsigned char)st->operator_name[i];
		if (ch < 0x20u || ch >= 0x7fu) {
			st->operator_name[i] = '?';
		}
	}
	for (; i < OB_CELL_OPERATOR_MAX; i++) {
		st->operator_name[i] = '\0';
	}
	ob_cell_sanitize_baseband(st->baseband_version, OB_CELL_BASEBAND_MAX);
}

static inline bool
ob_cell_cstr_equal(const char *a, const char *b, size_t max_len)
{
	for (size_t i = 0; i < max_len; i++) {
		if (a[i] != b[i]) {
			return false;
		}
		if (a[i] == '\0') {
			return true;
		}
	}
	return true;
}

static inline bool
ob_cell_from_payload(const uint8_t *payload, uint32_t length, struct ob_cell_state *out)
{
	const uint8_t *src = payload;
	uint8_t *dst = (uint8_t *)out;
	uint32_t version = 0;
	size_t copy_len = 0;

	if (!payload || !out || length < OB_CELL_STATE_V1_SIZE) {
		return false;
	}
	ob_cell_state_init(out);
	version = (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
	          ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
	if (version == OB_CELL_PROTO_VERSION_V1) {
		copy_len = OB_CELL_STATE_V1_SIZE;
	} else if (version == OB_CELL_PROTO_VERSION && length >= sizeof(struct ob_cell_state)) {
		copy_len = sizeof(struct ob_cell_state);
	} else {
		return false;
	}
	for (size_t i = 0; i < copy_len; i++) {
		dst[i] = src[i];
	}
	ob_cell_sanitize_state(out);
	return true;
}

static inline bool
ob_cell_states_equal(const struct ob_cell_state *a, const struct ob_cell_state *b)
{
	if (!a || !b) {
		return false;
	}
	if (a->version != b->version || a->flags != b->flags || a->active_slot != b->active_slot ||
	    a->slot_count != b->slot_count || a->sim_state != b->sim_state || a->reg_state != b->reg_state ||
	    a->rat != b->rat || a->bars != b->bars || a->signal_dbm != b->signal_dbm) {
		return false;
	}
	if (!ob_cell_cstr_equal(a->operator_name, b->operator_name, OB_CELL_OPERATOR_MAX)) {
		return false;
	}
	if (!ob_cell_cstr_equal(a->baseband_version, b->baseband_version, OB_CELL_BASEBAND_MAX)) {
		return false;
	}
	return true;
}

static inline const char *
ob_cell_rat_name(uint8_t rat)
{
	switch (rat) {
	case OB_CELL_RAT_GSM:    return "GSM";
	case OB_CELL_RAT_EDGE:   return "EDGE";
	case OB_CELL_RAT_3G:     return "3G";
	case OB_CELL_RAT_LTE:    return "LTE";
	case OB_CELL_RAT_LTE_CA: return "LTE-CA";
	case OB_CELL_RAT_5G_NR:  return "5G NR";
	case OB_CELL_RAT_IWLAN:  return "IWLAN";
	default:                 return "None";
	}
}

static inline const char *
ob_cell_sim_name(uint8_t sim_state)
{
	switch (sim_state) {
	case OB_CELL_SIM_NOT_READY:  return "not ready";
	case OB_CELL_SIM_PIN_LOCKED: return "pin locked";
	case OB_CELL_SIM_PUK_LOCKED: return "puk locked";
	case OB_CELL_SIM_READY:      return "ready";
	case OB_CELL_SIM_ERROR:      return "error";
	default:                     return "absent";
	}
}

static inline const char *
ob_cell_reg_name(uint8_t reg_state)
{
	switch (reg_state) {
	case OB_CELL_REG_HOME:      return "home";
	case OB_CELL_REG_SEARCHING: return "searching";
	case OB_CELL_REG_DENIED:    return "denied";
	case OB_CELL_REG_ROAMING:   return "roaming";
	case OB_CELL_REG_EMERGENCY: return "emergency";
	default:                    return "not registered";
	}
}

/* ---- SMS & Voice IPC protocol on OB_CH_CELL (/dev/oneios-cell-sms, /dev/oneios-cell-voice) ---- */

struct ob_cell_sms_tx {
	uint32_t seq;
	uint16_t addr_len;
	uint16_t body_len;
	uint8_t  slot;                      /* 0 = active, 1 = SIM1, 2 = SIM2 */
	uint8_t  flags;                     /* bit 0 = prefer_ims (OB_CELL_SMS_FLAG_PREFER_IMS) */
	uint16_t reserved;
	char     addr[OB_CELL_ADDR_MAX];
	uint8_t  body[OB_CELL_SMS_BODY_MAX]; /* UTF-8 text */
}; /* 1676 bytes */

struct ob_cell_sms_tx_result {
	uint32_t seq;
	int32_t  error_code;
	int32_t  message_ref;
	uint8_t  ok;
	uint8_t  transport;                 /* 0 = none, 1 = nas, 2 = ims */
	uint16_t reserved;
}; /* 16 bytes */

/* Explicit 4-byte `pad` aligns `timestamp_ms` on 8-byte LP64 boundary (matches cheader.rs/wire_struct!). */
struct ob_cell_sms_rx {
	uint32_t msg_id;
	uint32_t pad;
	uint64_t timestamp_ms;
	uint16_t addr_len;
	uint16_t body_len;
	uint8_t  slot;
	uint8_t  flags;
	uint16_t reserved;
	char     addr[OB_CELL_ADDR_MAX];
	uint8_t  body[OB_CELL_SMS_BODY_MAX];
}; /* 1688 bytes */

struct ob_cell_sms_rx_ack {
	uint32_t msg_id;
	uint8_t  ok;
	uint8_t  cause;
	uint16_t reserved;
}; /* 8 bytes */

struct ob_cell_voice_cmd {
	uint32_t seq;
	uint32_t call_id;
	uint8_t  op;
	uint8_t  slot;
	uint8_t  flags;
	uint8_t  dtmf;
	char     addr[OB_CELL_ADDR_MAX];
}; /* 76 bytes */

struct ob_cell_voice_event {
	uint32_t seq;
	uint32_t call_id;
	uint8_t  state;
	uint8_t  direction;
	uint8_t  transport;
	uint8_t  cause;
	int32_t  sip_code;
	char     addr[OB_CELL_ADDR_MAX];
}; /* 80 bytes */

struct ob_cell_voice_ims_status {
	uint32_t version;
	uint32_t flags;
	int32_t  reg_sip_code;
	uint8_t  reg_state;
	uint8_t  slot;
	uint8_t  codec;
	uint8_t  reserved;
	char     pcscf[OB_CELL_ADDR_MAX];
}; /* 80 bytes */

struct ob_cell_ipc_frame {
	uint32_t msg_type;
	uint32_t payload_len;
	uint8_t  payload[OB_CELL_IPC_MAX_PAYLOAD];
}; /* 2056 bytes */

/* ---- Dual-SIM Manager + Editable APN + Roaming Control Protocol (OB_CELL_MANAGER_STATE / SET_*) ---- */

struct ob_cell_slot_info {
	uint8_t  slot_id;                              /* 1 or 2 */
	uint8_t  flags;                                /* OB_CELL_SLOT_FLAG_* */
	uint8_t  rat;                                  /* OB_CELL_RAT_* */
	uint8_t  bars;                                 /* 0..4 */
	char     operator_name[OB_CELL_OPERATOR_MAX];  /* Zero-PII SPN/alpha (no ICCID/IMSI/MSISDN) */
	uint8_t  reserved[4];
}; /* 40 bytes */

struct ob_cell_manager_state {
	uint32_t seq;
	uint8_t  version;                              /* OB_CELL_MGR_PROTO_VERSION = 1 */
	uint8_t  slot_count;                           /* 0..2 */
	uint8_t  active_data_slot;                     /* 1 or 2 */
	uint8_t  active_voice_slot;                    /* 1 or 2 */
	uint8_t  data_roaming;                         /* 0 or 1 */
	uint8_t  pdp_proto;                            /* OB_CELL_PDP_* */
	uint8_t  ims_reg_state;                        /* OB_CELL_IMS_* */
	uint8_t  flags;                                /* OB_CELL_MGR_FLAG_* */
	char     active_apn[OB_CELL_APN_MAX];          /* Active APN string (no user/pass/PII) */
	char     preferred_rat[OB_CELL_RAT_LABEL_MAX]; /* "5G Auto", "5G On", "LTE", etc. */
	struct ob_cell_slot_info slots[OB_CELL_MAX_SLOTS];
}; /* 172 bytes */

struct ob_cell_set_apn {
	uint8_t  slot_id;                              /* 0 = active data slot, 1, 2 */
	uint8_t  pdp_proto;                            /* OB_CELL_PDP_* */
	uint8_t  reset_default;                        /* 1 = clear override and restore carrier auto APN */
	uint8_t  reserved[5];
	char     apn[OB_CELL_APN_MAX];
}; /* 72 bytes */

struct ob_cell_set_data_slot {
	uint8_t  slot_id;                              /* 1 or 2 */
	uint8_t  reserved[7];
}; /* 8 bytes */

struct ob_cell_set_roaming {
	uint8_t  enabled;                              /* 0 or 1 */
	uint8_t  slot_id;                              /* 0 = global/active, 1, 2 */
	uint8_t  reserved[6];
}; /* 8 bytes */

/* ---- Non-identifying Snapdragon X80 RF Telemetry (OB_CELL_RF_STATE = 15, 64 bytes) ---- */

struct ob_cell_rf_state {
	uint8_t  version;                              /* OB_CELL_RF_PROTO_VERSION (1) */
	uint8_t  valid;                                /* 0 or 1 */
	uint8_t  rat;                                  /* OB_CELL_RAT_* */
	uint8_t  slot;                                 /* 0 = none, 1 = SIM1, 2 = SIM2 */
	uint8_t  flags;                                /* OB_CELL_RF_FLAG_* */
	uint8_t  pdp_proto;                            /* OB_CELL_RF_PDP_* (0=none, 1=IPv4, 2=IPv6, 3=IPv4v6) */
	uint8_t  ca_count;                             /* active component carriers (0/1+ when CA) */
	uint8_t  pad0;                                 /* MBZ */
	uint16_t band;                                 /* e.g. 77 (n77), 2 / 66 (LTE) */
	uint16_t pad1;                                 /* MBZ */
	uint32_t dl_bandwidth_khz;                     /* e.g. 100000 for 100 MHz, 20000 for 20 MHz */
	uint32_t arfcn;                                /* NR-ARFCN or EARFCN, e.g. 656736 */
	int16_t  nr_ss_rsrp;                           /* dBm, or OB_CELL_RF_INT16_UNAVAIL (INT16_MIN) */
	int16_t  nr_ss_rsrq;                           /* dB, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  nr_ss_sinr;                           /* dB, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  nr_csi_rsrp;                          /* dBm, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  lte_rsrp;                             /* dBm, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  lte_rsrq;                             /* dB, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  lte_rssnr;                            /* dB, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  lte_cqi;                              /* 0..15, or OB_CELL_RF_INT16_UNAVAIL */
	int32_t  timing_advance;                       /* -1 = unavailable */
	int16_t  gsm_rssi;                             /* dBm, or OB_CELL_RF_INT16_UNAVAIL */
	int16_t  wcdma_rscp;                           /* dBm, or OB_CELL_RF_INT16_UNAVAIL */
	char     mcc[4];                               /* NUL-terminated 3-digit MCC */
	char     mnc[4];                               /* NUL-terminated 2-3 digit MNC */
	uint32_t seq;                                  /* monotonic update counter */
	uint32_t reserved[2];                          /* MBZ */
}; /* 64 bytes */

/* ---- PDP Network Config + Virtual Baseband QMUX/AT Transport (OB_CELL_PDP_CONFIG = 16, QMUX_{TX,RX} = 17..18) ---- */

struct ob_cell_pdp_config {
	uint32_t version;          /* 1 */
	uint32_t seq;              /* monotonic */
	uint32_t flags;            /* OB_CELL_PDP_FLAG_* */
	uint16_t mtu;              /* 576..1500 */
	uint8_t  prefix_len;       /* e.g. 24 */
	uint8_t  ipv6_prefix_len;  /* 0 or 64 */
	uint32_t ipv4_be;          /* IPv4 address in network byte order */
	uint32_t gw_ipv4_be;       /* Gateway IPv4 in network byte order */
	uint32_t dns_be[2];        /* DNSv4 servers in network byte order */
	uint8_t  ipv6[16];         /* Optional IPv6 address */
	uint32_t reserved[2];      /* 0 */
}; /* 56 bytes */

struct ob_cell_qmux_hdr {
	uint8_t channel;           /* OB_CELL_QMUX_CH_* */
	uint8_t reserved[3];       /* 0 */
}; /* 4 bytes */

/* ---- In-memory local identity & RAT preference (OB_CELL_LOCAL_INFO = 19, OB_CELL_SET_RAT = 20) ---- */

struct ob_cell_local_info {
	uint32_t version;          /* OB_CELL_LOCAL_INFO_VERSION (1) */
	uint32_t seq;              /* monotonic */
	uint32_t flags;            /* OB_CELL_LOCAL_FLAG_* */
	uint32_t tac;              /* tracking area code when OB_CELL_LOCAL_FLAG_TAC */
	uint32_t pci;              /* physical cell id when OB_CELL_LOCAL_FLAG_PCI */
	uint32_t reserved0;        /* MBZ */
	uint64_t cell_id;          /* CI / NCI when OB_CELL_LOCAL_FLAG_CELL_ID */
	char     msisdn[OB_CELL_LOCAL_MSISDN_MAX]; /* local line number (never logged) */
	uint8_t  slot_id;          /* 1 or 2 */
	uint8_t  rat_pref;         /* OB_CELL_RAT_PREF_* */
	uint8_t  nr_sa_enabled;    /* 0 or 1 */
	uint8_t  reserved[13];     /* MBZ */
}; /* 80 bytes */

struct ob_cell_set_rat {
	uint8_t slot_id;           /* 0 = active slot, 1 or 2 */
	uint8_t rat_pref;          /* OB_CELL_RAT_PREF_* */
	uint8_t nr_sa_enabled;     /* 0, 1, or OB_CELL_NR_SA_UNCHANGED */
	uint8_t reserved[5];       /* MBZ */
}; /* 8 bytes */

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ob_cell_sms_tx) == 1676, "ob_cell_sms_tx wire layout");
_Static_assert(offsetof(struct ob_cell_sms_tx, addr_len) == 4, "ob_cell_sms_tx addr_len offset");
_Static_assert(offsetof(struct ob_cell_sms_tx, body_len) == 6, "ob_cell_sms_tx body_len offset");
_Static_assert(offsetof(struct ob_cell_sms_tx, slot) == 8, "ob_cell_sms_tx slot offset");
_Static_assert(offsetof(struct ob_cell_sms_tx, addr) == 12, "ob_cell_sms_tx addr offset");
_Static_assert(offsetof(struct ob_cell_sms_tx, body) == 76, "ob_cell_sms_tx body offset");

_Static_assert(sizeof(struct ob_cell_sms_tx_result) == 16, "ob_cell_sms_tx_result wire layout");
_Static_assert(offsetof(struct ob_cell_sms_tx_result, error_code) == 4, "ob_cell_sms_tx_result error_code offset");
_Static_assert(offsetof(struct ob_cell_sms_tx_result, message_ref) == 8, "ob_cell_sms_tx_result message_ref offset");
_Static_assert(offsetof(struct ob_cell_sms_tx_result, ok) == 12, "ob_cell_sms_tx_result ok offset");
_Static_assert(offsetof(struct ob_cell_sms_tx_result, transport) == 13, "ob_cell_sms_tx_result transport offset");

_Static_assert(sizeof(struct ob_cell_sms_rx) == 1688, "ob_cell_sms_rx wire layout");
_Static_assert(offsetof(struct ob_cell_sms_rx, pad) == 4, "ob_cell_sms_rx pad offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, timestamp_ms) == 8, "ob_cell_sms_rx timestamp_ms offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, addr_len) == 16, "ob_cell_sms_rx addr_len offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, body_len) == 18, "ob_cell_sms_rx body_len offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, slot) == 20, "ob_cell_sms_rx slot offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, addr) == 24, "ob_cell_sms_rx addr offset");
_Static_assert(offsetof(struct ob_cell_sms_rx, body) == 88, "ob_cell_sms_rx body offset");

_Static_assert(sizeof(struct ob_cell_sms_rx_ack) == 8, "ob_cell_sms_rx_ack wire layout");
_Static_assert(offsetof(struct ob_cell_sms_rx_ack, ok) == 4, "ob_cell_sms_rx_ack ok offset");
_Static_assert(offsetof(struct ob_cell_sms_rx_ack, cause) == 5, "ob_cell_sms_rx_ack cause offset");

_Static_assert(sizeof(struct ob_cell_voice_cmd) == 76, "ob_cell_voice_cmd wire layout");
_Static_assert(offsetof(struct ob_cell_voice_cmd, call_id) == 4, "ob_cell_voice_cmd call_id offset");
_Static_assert(offsetof(struct ob_cell_voice_cmd, op) == 8, "ob_cell_voice_cmd op offset");
_Static_assert(offsetof(struct ob_cell_voice_cmd, addr) == 12, "ob_cell_voice_cmd addr offset");

_Static_assert(sizeof(struct ob_cell_voice_event) == 80, "ob_cell_voice_event wire layout");
_Static_assert(offsetof(struct ob_cell_voice_event, sip_code) == 12, "ob_cell_voice_event sip_code offset");
_Static_assert(offsetof(struct ob_cell_voice_event, addr) == 16, "ob_cell_voice_event addr offset");

_Static_assert(sizeof(struct ob_cell_voice_ims_status) == 80, "ob_cell_voice_ims_status wire layout");
_Static_assert(offsetof(struct ob_cell_voice_ims_status, reg_sip_code) == 8, "ob_cell_voice_ims_status reg_sip_code offset");
_Static_assert(offsetof(struct ob_cell_voice_ims_status, pcscf) == 16, "ob_cell_voice_ims_status pcscf offset");

_Static_assert(sizeof(struct ob_cell_ipc_frame) == 2056, "ob_cell_ipc_frame wire layout");
_Static_assert(offsetof(struct ob_cell_ipc_frame, payload_len) == 4, "ob_cell_ipc_frame payload_len offset");
_Static_assert(offsetof(struct ob_cell_ipc_frame, payload) == 8, "ob_cell_ipc_frame payload offset");

_Static_assert(sizeof(struct ob_cell_slot_info) == 40, "ob_cell_slot_info wire layout");
_Static_assert(offsetof(struct ob_cell_slot_info, operator_name) == 4, "ob_cell_slot_info operator_name offset");
_Static_assert(sizeof(struct ob_cell_manager_state) == 172, "ob_cell_manager_state wire layout");
_Static_assert(offsetof(struct ob_cell_manager_state, active_apn) == 12, "ob_cell_manager_state active_apn offset");
_Static_assert(offsetof(struct ob_cell_manager_state, preferred_rat) == 76, "ob_cell_manager_state preferred_rat offset");
_Static_assert(offsetof(struct ob_cell_manager_state, slots) == 92, "ob_cell_manager_state slots offset");
_Static_assert(sizeof(struct ob_cell_set_apn) == 72, "ob_cell_set_apn wire layout");
_Static_assert(offsetof(struct ob_cell_set_apn, apn) == 8, "ob_cell_set_apn apn offset");
_Static_assert(sizeof(struct ob_cell_set_data_slot) == 8, "ob_cell_set_data_slot wire layout");
_Static_assert(sizeof(struct ob_cell_set_roaming) == 8, "ob_cell_set_roaming wire layout");
_Static_assert(sizeof(struct ob_cell_rf_state) == 64, "ob_cell_rf_state wire layout");
_Static_assert(offsetof(struct ob_cell_rf_state, band) == 8, "ob_cell_rf_state band offset");
_Static_assert(offsetof(struct ob_cell_rf_state, dl_bandwidth_khz) == 12, "ob_cell_rf_state dl_bandwidth_khz offset");
_Static_assert(offsetof(struct ob_cell_rf_state, arfcn) == 16, "ob_cell_rf_state arfcn offset");
_Static_assert(offsetof(struct ob_cell_rf_state, nr_ss_rsrp) == 20, "ob_cell_rf_state nr_ss_rsrp offset");
_Static_assert(offsetof(struct ob_cell_rf_state, lte_rsrp) == 28, "ob_cell_rf_state lte_rsrp offset");
_Static_assert(offsetof(struct ob_cell_rf_state, timing_advance) == 36, "ob_cell_rf_state timing_advance offset");
_Static_assert(offsetof(struct ob_cell_rf_state, gsm_rssi) == 40, "ob_cell_rf_state gsm_rssi offset");
_Static_assert(offsetof(struct ob_cell_rf_state, mcc) == 44, "ob_cell_rf_state mcc offset");
_Static_assert(offsetof(struct ob_cell_rf_state, mnc) == 48, "ob_cell_rf_state mnc offset");
_Static_assert(offsetof(struct ob_cell_rf_state, seq) == 52, "ob_cell_rf_state seq offset");
_Static_assert(offsetof(struct ob_cell_rf_state, reserved) == 56, "ob_cell_rf_state reserved offset");
_Static_assert(sizeof(struct ob_cell_pdp_config) == 56u, "ob_cell_pdp_config wire layout");
_Static_assert(offsetof(struct ob_cell_pdp_config, mtu) == 12u, "ob_cell_pdp_config mtu offset");
_Static_assert(offsetof(struct ob_cell_pdp_config, ipv4_be) == 16u, "ob_cell_pdp_config ipv4_be offset");
_Static_assert(offsetof(struct ob_cell_pdp_config, dns_be) == 24u, "ob_cell_pdp_config dns_be offset");
_Static_assert(offsetof(struct ob_cell_pdp_config, ipv6) == 32u, "ob_cell_pdp_config ipv6 offset");
_Static_assert(offsetof(struct ob_cell_pdp_config, reserved) == 48u, "ob_cell_pdp_config reserved offset");
_Static_assert(sizeof(struct ob_cell_qmux_hdr) == OB_CELL_QMUX_HDR_SIZE, "ob_cell_qmux_hdr wire layout");
_Static_assert(sizeof(struct ob_cell_local_info) == 80u, "ob_cell_local_info must be 80 bytes");
_Static_assert(offsetof(struct ob_cell_local_info, tac) == 12u, "ob_cell_local_info tac offset");
_Static_assert(offsetof(struct ob_cell_local_info, pci) == 16u, "ob_cell_local_info pci offset");
_Static_assert(offsetof(struct ob_cell_local_info, cell_id) == 24u, "ob_cell_local_info cell_id offset");
_Static_assert(offsetof(struct ob_cell_local_info, msisdn) == 32u, "ob_cell_local_info msisdn offset");
_Static_assert(offsetof(struct ob_cell_local_info, slot_id) == 64u, "ob_cell_local_info slot_id offset");
_Static_assert(offsetof(struct ob_cell_local_info, rat_pref) == 65u, "ob_cell_local_info rat_pref offset");
_Static_assert(offsetof(struct ob_cell_local_info, nr_sa_enabled) == 66u, "ob_cell_local_info nr_sa_enabled offset");
_Static_assert(offsetof(struct ob_cell_local_info, reserved) == 67u, "ob_cell_local_info reserved offset");
_Static_assert(sizeof(struct ob_cell_set_rat) == 8u, "ob_cell_set_rat must be 8 bytes");
_Static_assert(offsetof(struct ob_cell_set_rat, rat_pref) == 1u, "ob_cell_set_rat rat_pref offset");
_Static_assert(offsetof(struct ob_cell_set_rat, nr_sa_enabled) == 2u, "ob_cell_set_rat nr_sa_enabled offset");
_Static_assert(offsetof(struct ob_cell_set_rat, reserved) == 3u, "ob_cell_set_rat reserved offset");
#endif

static inline uint32_t
ob_cell_ipc_expected_len(uint32_t msg_type)
{
	switch (msg_type) {
	case OB_CELL_SMS_TX:           return (uint32_t)sizeof(struct ob_cell_sms_tx);
	case OB_CELL_SMS_TX_RESULT:    return (uint32_t)sizeof(struct ob_cell_sms_tx_result);
	case OB_CELL_SMS_RX:           return (uint32_t)sizeof(struct ob_cell_sms_rx);
	case OB_CELL_SMS_RX_ACK:       return (uint32_t)sizeof(struct ob_cell_sms_rx_ack);
	case OB_CELL_VOICE_CMD:        return (uint32_t)sizeof(struct ob_cell_voice_cmd);
	case OB_CELL_VOICE_EVENT:      return (uint32_t)sizeof(struct ob_cell_voice_event);
	case OB_CELL_VOICE_IMS_STATUS: return (uint32_t)sizeof(struct ob_cell_voice_ims_status);
	case OB_CELL_MANAGER_STATE:    return (uint32_t)sizeof(struct ob_cell_manager_state);
	case OB_CELL_SET_APN:          return (uint32_t)sizeof(struct ob_cell_set_apn);
	case OB_CELL_SET_DATA_SLOT:    return (uint32_t)sizeof(struct ob_cell_set_data_slot);
	case OB_CELL_SET_ROAMING:      return (uint32_t)sizeof(struct ob_cell_set_roaming);
	case OB_CELL_RF_STATE:         return (uint32_t)sizeof(struct ob_cell_rf_state);
	case OB_CELL_PDP_CONFIG:       return (uint32_t)sizeof(struct ob_cell_pdp_config);
	case OB_CELL_LOCAL_INFO:       return (uint32_t)sizeof(struct ob_cell_local_info);
	case OB_CELL_SET_RAT:          return (uint32_t)sizeof(struct ob_cell_set_rat);
	default:                       return 0u;
	}
}

static inline void
ob_cell_manager_state_init(struct ob_cell_manager_state *st)
{
	if (!st) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->version = OB_CELL_MGR_PROTO_VERSION;
	st->active_data_slot = 1u;
	st->active_voice_slot = 1u;
	st->pdp_proto = OB_CELL_PDP_IPV4V6;
	st->slots[0].slot_id = 1u;
	st->slots[1].slot_id = 2u;
}

static inline bool
ob_cell_manager_from_payload(const void *payload, uint32_t length, struct ob_cell_manager_state *out)
{
	if (!payload || !out || length < sizeof(*out)) {
		return false;
	}
	memcpy(out, payload, sizeof(*out));
	if (out->version == 0u || out->version > OB_CELL_MGR_PROTO_VERSION) {
		return false;
	}
	if (out->slot_count > OB_CELL_MAX_SLOTS) {
		out->slot_count = OB_CELL_MAX_SLOTS;
	}
	if (out->active_data_slot < 1u || out->active_data_slot > 2u) {
		out->active_data_slot = 1u;
	}
	if (out->active_voice_slot < 1u || out->active_voice_slot > 2u) {
		out->active_voice_slot = 1u;
	}
	out->data_roaming = out->data_roaming ? 1u : 0u;
	if (out->pdp_proto > OB_CELL_PDP_IPV4V6) {
		out->pdp_proto = OB_CELL_PDP_IPV4V6;
	}
	out->active_apn[OB_CELL_APN_MAX - 1u] = '\0';
	out->preferred_rat[OB_CELL_RAT_LABEL_MAX - 1u] = '\0';
	for (size_t i = 0; i < OB_CELL_MAX_SLOTS; i++) {
		out->slots[i].slot_id = (uint8_t)(i + 1u);
		if (out->slots[i].bars > 4u) {
			out->slots[i].bars = 4u;
		}
		out->slots[i].operator_name[OB_CELL_OPERATOR_MAX - 1u] = '\0';
	}
	return true;
}

static inline const char *
ob_cell_pdp_proto_name(uint8_t pdp_proto)
{
	switch (pdp_proto) {
	case OB_CELL_PDP_IP:     return "IPv4";
	case OB_CELL_PDP_IPV6:   return "IPv6";
	case OB_CELL_PDP_IPV4V6: return "IPv4/IPv6";
	default:                 return "IPv4/IPv6";
	}
}

static inline bool
ob_cell_sms_tx_valid(const struct ob_cell_sms_tx *tx)
{
	return tx && tx->addr_len > 0u && tx->addr_len <= OB_CELL_ADDR_MAX &&
	       tx->body_len <= OB_CELL_SMS_BODY_MAX;
}

static inline bool
ob_cell_sms_rx_valid(const struct ob_cell_sms_rx *rx)
{
	return rx && rx->addr_len <= OB_CELL_ADDR_MAX && rx->body_len <= OB_CELL_SMS_BODY_MAX;
}

static inline void
ob_cell_sms_sanitize_tx(struct ob_cell_sms_tx *tx)
{
	if (!tx) {
		return;
	}
	if (tx->addr_len > OB_CELL_ADDR_MAX) {
		tx->addr_len = OB_CELL_ADDR_MAX;
	}
	if (tx->body_len > OB_CELL_SMS_BODY_MAX) {
		tx->body_len = OB_CELL_SMS_BODY_MAX;
	}
	if (tx->slot > 2u) {
		tx->slot = 0u;
	}
	tx->flags &= OB_CELL_SMS_FLAG_PREFER_IMS;
	tx->reserved = 0u;
	for (size_t i = tx->addr_len; i < OB_CELL_ADDR_MAX; i++) {
		tx->addr[i] = '\0';
	}
	for (size_t i = tx->body_len; i < OB_CELL_SMS_BODY_MAX; i++) {
		tx->body[i] = 0u;
	}
}

static inline void
ob_cell_sms_sanitize_rx(struct ob_cell_sms_rx *rx)
{
	if (!rx) {
		return;
	}
	rx->pad = 0u;
	if (rx->addr_len > OB_CELL_ADDR_MAX) {
		rx->addr_len = OB_CELL_ADDR_MAX;
	}
	if (rx->body_len > OB_CELL_SMS_BODY_MAX) {
		rx->body_len = OB_CELL_SMS_BODY_MAX;
	}
	if (rx->slot > 2u) {
		rx->slot = 0u;
	}
	rx->reserved = 0u;
	for (size_t i = rx->addr_len; i < OB_CELL_ADDR_MAX; i++) {
		rx->addr[i] = '\0';
	}
	for (size_t i = rx->body_len; i < OB_CELL_SMS_BODY_MAX; i++) {
		rx->body[i] = 0u;
	}
}

static inline void
ob_cell_rf_state_init(struct ob_cell_rf_state *rf)
{
	if (!rf) {
		return;
	}
	memset(rf, 0, sizeof(*rf));
	rf->version = OB_CELL_RF_PROTO_VERSION;
	rf->nr_ss_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	rf->nr_ss_rsrq = OB_CELL_RF_INT16_UNAVAIL;
	rf->nr_ss_sinr = OB_CELL_RF_INT16_UNAVAIL;
	rf->nr_csi_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	rf->lte_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	rf->lte_rsrq = OB_CELL_RF_INT16_UNAVAIL;
	rf->lte_rssnr = OB_CELL_RF_INT16_UNAVAIL;
	rf->lte_cqi = OB_CELL_RF_INT16_UNAVAIL;
	rf->timing_advance = -1;
	rf->gsm_rssi = OB_CELL_RF_INT16_UNAVAIL;
	rf->wcdma_rscp = OB_CELL_RF_INT16_UNAVAIL;
}

static inline void
ob_cell_rf_sanitize_plmn(char *buf, size_t max_len)
{
	size_t i = 0;
	if (!buf || max_len == 0u) {
		return;
	}
	for (; i < max_len - 1u && buf[i] != '\0'; i++) {
		if (buf[i] < '0' || buf[i] > '9') {
			i = 0;
			break;
		}
	}
	for (; i < max_len; i++) {
		buf[i] = '\0';
	}
}

static inline void
ob_cell_rf_sanitize(struct ob_cell_rf_state *rf)
{
	if (!rf) {
		return;
	}
	rf->version = OB_CELL_RF_PROTO_VERSION;
	rf->valid = rf->valid ? 1u : 0u;
	if (rf->rat > OB_CELL_RAT_IWLAN) {
		rf->rat = OB_CELL_RAT_NONE;
	}
	if (rf->slot > 2u) {
		rf->slot = 0u;
	}
	rf->flags &= 0x1fu;
	if (rf->pdp_proto > OB_CELL_RF_PDP_IPV4V6) {
		rf->pdp_proto = OB_CELL_RF_PDP_NONE;
	}
	rf->pad0 = 0u;
	rf->pad1 = 0u;
	if (rf->nr_ss_rsrp != OB_CELL_RF_INT16_UNAVAIL && (rf->nr_ss_rsrp < -160 || rf->nr_ss_rsrp > -20)) {
		rf->nr_ss_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->nr_ss_rsrq != OB_CELL_RF_INT16_UNAVAIL && (rf->nr_ss_rsrq < -50 || rf->nr_ss_rsrq > 10)) {
		rf->nr_ss_rsrq = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->nr_ss_sinr != OB_CELL_RF_INT16_UNAVAIL && (rf->nr_ss_sinr < -40 || rf->nr_ss_sinr > 60)) {
		rf->nr_ss_sinr = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->nr_csi_rsrp != OB_CELL_RF_INT16_UNAVAIL && (rf->nr_csi_rsrp < -160 || rf->nr_csi_rsrp > -20)) {
		rf->nr_csi_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->lte_rsrp != OB_CELL_RF_INT16_UNAVAIL && (rf->lte_rsrp < -160 || rf->lte_rsrp > -20)) {
		rf->lte_rsrp = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->lte_rsrq != OB_CELL_RF_INT16_UNAVAIL && (rf->lte_rsrq < -50 || rf->lte_rsrq > 10)) {
		rf->lte_rsrq = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->lte_rssnr != OB_CELL_RF_INT16_UNAVAIL && (rf->lte_rssnr < -40 || rf->lte_rssnr > 60)) {
		rf->lte_rssnr = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->lte_cqi != OB_CELL_RF_INT16_UNAVAIL && (rf->lte_cqi < 0 || rf->lte_cqi > 15)) {
		rf->lte_cqi = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->timing_advance < -1) {
		rf->timing_advance = -1;
	}
	if (rf->gsm_rssi != OB_CELL_RF_INT16_UNAVAIL && (rf->gsm_rssi < -140 || rf->gsm_rssi > -20)) {
		rf->gsm_rssi = OB_CELL_RF_INT16_UNAVAIL;
	}
	if (rf->wcdma_rscp != OB_CELL_RF_INT16_UNAVAIL && (rf->wcdma_rscp < -140 || rf->wcdma_rscp > -20)) {
		rf->wcdma_rscp = OB_CELL_RF_INT16_UNAVAIL;
	}
	ob_cell_rf_sanitize_plmn(rf->mcc, sizeof(rf->mcc));
	ob_cell_rf_sanitize_plmn(rf->mnc, sizeof(rf->mnc));
	rf->reserved[0] = 0u;
	rf->reserved[1] = 0u;
}

static inline bool
ob_cell_rf_from_payload(const void *payload, uint32_t length, struct ob_cell_rf_state *out)
{
	if (!payload || !out || length < sizeof(*out)) {
		return false;
	}
	memcpy(out, payload, sizeof(*out));
	if (out->version != OB_CELL_RF_PROTO_VERSION) {
		return false;
	}
	ob_cell_rf_sanitize(out);
	return true;
}

static inline bool
ob_cell_rf_states_equal(const struct ob_cell_rf_state *a, const struct ob_cell_rf_state *b)
{
	if (!a || !b) {
		return false;
	}
	return a->version == b->version && a->valid == b->valid && a->rat == b->rat &&
	       a->slot == b->slot && a->flags == b->flags && a->pdp_proto == b->pdp_proto &&
	       a->ca_count == b->ca_count && a->band == b->band &&
	       a->dl_bandwidth_khz == b->dl_bandwidth_khz && a->arfcn == b->arfcn &&
	       a->nr_ss_rsrp == b->nr_ss_rsrp && a->nr_ss_rsrq == b->nr_ss_rsrq &&
	       a->nr_ss_sinr == b->nr_ss_sinr && a->nr_csi_rsrp == b->nr_csi_rsrp &&
	       a->lte_rsrp == b->lte_rsrp && a->lte_rsrq == b->lte_rsrq &&
	       a->lte_rssnr == b->lte_rssnr && a->lte_cqi == b->lte_cqi &&
	       a->timing_advance == b->timing_advance && a->gsm_rssi == b->gsm_rssi &&
	       a->wcdma_rscp == b->wcdma_rscp &&
	       ob_cell_cstr_equal(a->mcc, b->mcc, sizeof(a->mcc)) &&
	       ob_cell_cstr_equal(a->mnc, b->mnc, sizeof(a->mnc));
}

static inline void
ob_cell_pdp_config_init(struct ob_cell_pdp_config *cfg)
{
	if (!cfg) {
		return;
	}
	memset(cfg, 0, sizeof(*cfg));
	cfg->version = OB_CELL_PDP_CFG_VERSION;
	cfg->mtu = 1430u;
}

static inline void
ob_cell_pdp_config_sanitize(struct ob_cell_pdp_config *cfg)
{
	if (!cfg) {
		return;
	}
	cfg->version = OB_CELL_PDP_CFG_VERSION;
	cfg->flags &= (OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4 | OB_CELL_PDP_FLAG_IPV6);
	if (cfg->mtu == 0u) {
		cfg->mtu = 1430u;
	} else if (cfg->mtu < 576u) {
		cfg->mtu = 576u;
	} else if (cfg->mtu > 1500u) {
		cfg->mtu = 1500u;
	}
	if (cfg->prefix_len > 32u) {
		cfg->prefix_len = 32u;
	}
	if (cfg->ipv6_prefix_len > 128u) {
		cfg->ipv6_prefix_len = 64u;
	}
	cfg->reserved[0] = 0u;
	cfg->reserved[1] = 0u;
}

static inline bool
ob_cell_pdp_config_from_payload(const void *payload, uint32_t length, struct ob_cell_pdp_config *out)
{
	size_t copy_len;

	if (!payload || !out || length < offsetof(struct ob_cell_pdp_config, reserved)) {
		return false;
	}
	ob_cell_pdp_config_init(out);
	copy_len = (length < (uint32_t)sizeof(*out)) ? (size_t)length : sizeof(*out);
	memcpy(out, payload, copy_len);
	if (out->version != OB_CELL_PDP_CFG_VERSION) {
		return false;
	}
	ob_cell_pdp_config_sanitize(out);
	return true;
}

static inline bool
ob_cell_pdp_configs_equal(const struct ob_cell_pdp_config *a, const struct ob_cell_pdp_config *b)
{
	if (!a || !b) {
		return false;
	}
	if (a->version != b->version || a->flags != b->flags || a->mtu != b->mtu ||
	    a->prefix_len != b->prefix_len || a->ipv6_prefix_len != b->ipv6_prefix_len ||
	    a->ipv4_be != b->ipv4_be || a->gw_ipv4_be != b->gw_ipv4_be ||
	    a->dns_be[0] != b->dns_be[0] || a->dns_be[1] != b->dns_be[1]) {
		return false;
	}
	for (size_t i = 0; i < sizeof(a->ipv6); i++) {
		if (a->ipv6[i] != b->ipv6[i]) {
			return false;
		}
	}
	return true;
}

static inline bool
ob_cell_qmux_channel_valid(uint8_t channel)
{
	return channel == OB_CELL_QMUX_CH_QMUX1 ||
	       channel == OB_CELL_QMUX_CH_QMUX2 ||
	       channel == OB_CELL_QMUX_CH_AT;
}

static inline void
ob_cell_local_info_init(struct ob_cell_local_info *info)
{
	if (!info) {
		return;
	}
	memset(info, 0, sizeof(*info));
	info->version = OB_CELL_LOCAL_INFO_VERSION;
	info->slot_id = 1u;
	info->rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	info->nr_sa_enabled = 1u;
}

static inline void
ob_cell_local_info_sanitize(struct ob_cell_local_info *info)
{
	size_t digits = 0u;
	size_t len = 0u;
	const uint32_t valid_flags = OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC |
	                             OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI;

	if (!info) {
		return;
	}
	info->version = OB_CELL_LOCAL_INFO_VERSION;
	info->flags &= valid_flags;
	info->reserved0 = 0u;
	for (; len < OB_CELL_LOCAL_MSISDN_MAX - 1u && info->msisdn[len] != '\0'; len++) {
		char ch = info->msisdn[len];
		bool ok = (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' ||
		          ch == ' ' || ch == '(' || ch == ')';
		if (!ok) {
			len = 0u;
			digits = 0u;
			break;
		}
		if (ch >= '0' && ch <= '9') {
			digits++;
		}
	}
	if (digits == 0u || (info->flags & OB_CELL_LOCAL_FLAG_MSISDN) == 0u) {
		len = 0u;
		info->flags &= ~OB_CELL_LOCAL_FLAG_MSISDN;
	}
	for (size_t i = len; i < OB_CELL_LOCAL_MSISDN_MAX; i++) {
		info->msisdn[i] = '\0';
	}
	if ((info->flags & OB_CELL_LOCAL_FLAG_TAC) == 0u) {
		info->tac = 0u;
	}
	if ((info->flags & OB_CELL_LOCAL_FLAG_PCI) == 0u) {
		info->pci = 0u;
	}
	if ((info->flags & OB_CELL_LOCAL_FLAG_CELL_ID) == 0u) {
		info->cell_id = 0u;
	}
	if (info->slot_id < 1u || info->slot_id > OB_CELL_MAX_SLOTS) {
		info->slot_id = 1u;
	}
	if (info->rat_pref > OB_CELL_RAT_PREF_LTE) {
		info->rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	}
	info->nr_sa_enabled = info->nr_sa_enabled ? 1u : 0u;
	memset(info->reserved, 0, sizeof(info->reserved));
}

static inline bool
ob_cell_local_info_from_payload(const void *payload, uint32_t length, struct ob_cell_local_info *out)
{
	if (!payload || !out || length < sizeof(*out)) {
		return false;
	}
	memcpy(out, payload, sizeof(*out));
	if (out->version != OB_CELL_LOCAL_INFO_VERSION) {
		return false;
	}
	ob_cell_local_info_sanitize(out);
	return true;
}

static inline bool
ob_cell_local_infos_equal(const struct ob_cell_local_info *a, const struct ob_cell_local_info *b)
{
	if (!a || !b) {
		return false;
	}
	return a->version == b->version && a->flags == b->flags &&
	       a->tac == b->tac && a->pci == b->pci && a->cell_id == b->cell_id &&
	       a->slot_id == b->slot_id && a->rat_pref == b->rat_pref &&
	       a->nr_sa_enabled == b->nr_sa_enabled &&
	       ob_cell_cstr_equal(a->msisdn, b->msisdn, sizeof(a->msisdn));
}

static inline bool
ob_cell_set_rat_valid(const struct ob_cell_set_rat *msg)
{
	return msg != NULL && msg->slot_id <= OB_CELL_MAX_SLOTS &&
	       msg->rat_pref <= OB_CELL_RAT_PREF_LTE &&
	       (msg->nr_sa_enabled <= 1u || msg->nr_sa_enabled == OB_CELL_NR_SA_UNCHANGED);
}

static inline const char *
ob_cell_rat_pref_label(uint8_t rat_pref)
{
	switch (rat_pref) {
	case OB_CELL_RAT_PREF_5G_ON:  return "5G On";
	case OB_CELL_RAT_PREF_LTE:    return "LTE";
	case OB_CELL_RAT_PREF_5G_AUTO:
	default:                      return "5G Auto";
	}
}

#endif
