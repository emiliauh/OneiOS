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
 *
 * Privacy invariant: status channel (OB_CELL_STATE) NEVER carries ICCID, IMSI, EID, IMEI, phone numbers,
 * cell tower IDs, or exact locations. SMS/voice nodes are opt-in and never log addresses or message bodies.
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

/* Portable _IOW('C', 1, uint32_t) encoding for /dev/oneios-cell (accepted on read-only fd). */
#define OB_CELL_IOC_SET_DATA \
	(0x80000000u | ((uint32_t)sizeof(uint32_t) << 16) | ((uint32_t)'C' << 8) | 1u)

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
	default:                       return 0u;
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

#endif
