/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS Stage 4 guest cellular status driver (BSD universe, drivers/cell/OneiOSCell.c):
 * Receives privacy-safe cellular telemetry from xnuhost over OB_CH_CELL (SIM present, active slot,
 * operator short name, RAT, bars, registration state — zero ICCID/IMSI/EID/IMEI/phone numbers/cell IDs)
 * and publishes it to iOS userland (`SpringBoard` `STTelephonyStateProvider` / `Preferences` hooks) via:
 *   - read-only `sysctl kern.oneios_cell_state` (fixed 84-byte `struct ob_cell_state`)
 *   - read/write `sysctl kern.oneios_cell_data_enabled` (int 0/1 -> sends `OB_CELL_SET_DATA` to host)
 *   - character device `/dev/oneios-cell` (mode 0444; supports `OB_CELL_IOC_SET_DATA` on read-only fds)
 *   - character device `/dev/oneios-cell-sms` (mode 0666; bidirectional `struct ob_cell_ipc_frame` IPC for SMS)
 *   - character device `/dev/oneios-cell-voice` (mode 0666; bidirectional `struct ob_cell_ipc_frame` IPC for voice)
 *
 * Boot argument: `oneios-cell=0` disables the driver cleanly before reading bridge channels or state.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#ifndef ONEIOS_CELL_TEST_PARAM_H
#include <sys/select.h>
#include <sys/vnode.h>
#include <kern/clock.h>
#endif
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_cell_proto.h"

_Static_assert(ONEIOS_CH_CELL == OB_CH_CELL, "OB_CH_CELL mismatch");

#ifdef ONEIOS_CELL_TEST_PARAM_H
struct selinfo {
	int dummy;
};
#ifndef FREAD
#define FREAD 0x0001
#endif
#ifndef FIONBIO
#define FIONBIO 0x8004667eUL
#endif
#ifndef IO_NDELAY
#define IO_NDELAY 0x04
#endif
#ifndef PZERO
#define PZERO 0
#endif
#ifndef PCATCH
#define PCATCH 0x100
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef minor
#define minor(dev) ((int)((uint32_t)(dev) & 0xffffffu))
#endif
int oneios_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts);
void oneios_test_selrecord(struct proc *p, struct selinfo *si, void *wql);
void oneios_test_selwakeup(struct selinfo *si);
int oneios_test_uiomove_in(void *dst, int n, struct uio *uio);
#define msleep(c, m, p, w, t)   oneios_test_msleep((c), (m), (p), (w), (t))
#define selrecord(p, s, w)      oneios_test_selrecord((p), (s), (w))
#define selwakeup(s)            oneios_test_selwakeup((s))
#define oc_uio_copyin(d, n, u)  oneios_test_uiomove_in((d), (n), (u))
#else
#define oc_uio_copyin(d, n, u)  uiomove((const char *)(d), (n), (u))
#endif /* ONEIOS_CELL_TEST_PARAM_H */

#define OB_CELL_MINOR_STATUS 0
#define OB_CELL_MINOR_SMS    1
#define OB_CELL_MINOR_VOICE  2
#define OC_IPC_RING_CAP      32u
#define OC_RAT_PENDING_NS    5000000000ULL

#ifdef ONEIOS_CELL_TEST_PARAM_H
static uint64_t oc_test_uptime_ns = 0ULL;
void oneios_test_cell_set_uptime_ns(uint64_t ns);
void
oneios_test_cell_set_uptime_ns(uint64_t ns)
{
	oc_test_uptime_ns = ns;
}
static inline uint64_t
oc_uptime_ns(void)
{
	return oc_test_uptime_ns;
}
#else
static inline uint64_t
oc_uptime_ns(void)
{
	uint64_t t = 0ULL;
	uint64_t ns = 0ULL;
	clock_get_uptime(&t);
	absolutetime_to_nanoseconds(t, &ns);
	return ns;
}
#endif

struct oc_ipc_ring {
	struct ob_cell_ipc_frame items[OC_IPC_RING_CAP];
	uint32_t head;
	uint32_t tail;
	uint32_t count;
	uint64_t dropped;
	struct selinfo rsel;
};

static LCK_GRP_DECLARE(oc_grp, "oneios_cell");
static LCK_MTX_DECLARE(oc_lock, &oc_grp);

static struct {
	bool ready;
	bool have_state;
	bool have_mgr_state;
	bool have_rf_state;
	bool have_pdp_config;
	bool have_local_info;
	bool rat_pref_pending;
	uint8_t pending_rat_pref;
	uint8_t pending_nr_sa;
	uint64_t pending_rat_deadline_ns;
	void *node;
	void *sms_node;
	void *voice_node;
	struct ob_cell_state state;
	struct ob_cell_manager_state mgr_state;
	struct ob_cell_rf_state rf_state;
	struct ob_cell_pdp_config pdp_config;
	struct ob_cell_local_info local_info;
	void (*pdp_config_cb)(const struct ob_cell_pdp_config *cfg);
	void (*qmux_rx_cb)(uint8_t ch, const uint8_t *buf, uint32_t len);
	struct oc_ipc_ring sms_ring;
	struct oc_ipc_ring voice_ring;
} oc;

typedef void (*oneios_pdp_config_fn)(const struct ob_cell_pdp_config *cfg);
typedef void (*oneios_cell_qmux_rx_fn)(uint8_t ch, const uint8_t *buf, uint32_t len);

#ifndef ONEIOS_CELL_TEST_PARAM_H
extern void oneios_baseband_start(void);
#else
static inline void oneios_baseband_start(void) {}
#endif

/* Enqueues one validated frame into `ring` (must hold `oc_lock`). Drops oldest on overflow. */
static void
oc_ring_push_locked(struct oc_ipc_ring *ring, uint16_t msg_type, const uint8_t *payload, uint32_t length,
    const char *label)
{
	struct ob_cell_ipc_frame *slot;

	if (!ring || !payload || length > OB_CELL_IPC_MAX_PAYLOAD) {
		return;
	}
	if (ring->count >= OC_IPC_RING_CAP) {
		ring->head = (ring->head + 1u) % OC_IPC_RING_CAP;
		ring->count--;
		ring->dropped++;
		if (ring->dropped <= 3u || (ring->dropped % 64u) == 0u) {
			printf("ONEIOS CELL: %s ring overflow (dropped=%llu)\n",
			    label, (unsigned long long)ring->dropped);
		}
	}
	slot = &ring->items[ring->tail];
	memset(slot, 0, sizeof(*slot));
	slot->msg_type = (uint32_t)msg_type;
	slot->payload_len = length;
	if (length > 0u) {
		memcpy(slot->payload, payload, length);
	}
	ring->tail = (ring->tail + 1u) % OC_IPC_RING_CAP;
	ring->count++;
	wakeup(ring);
	selwakeup(&ring->rsel);
}

static void
oc_zero_local_info_locked(bool clear_prefs)
{
	if (clear_prefs) {
		uint32_t seq = oc.local_info.seq;
		bool had = oc.have_local_info;
		memset(&oc.local_info, 0, sizeof(oc.local_info));
		ob_cell_local_info_init(&oc.local_info);
		if (had) {
			oc.local_info.seq = seq + 1u;
		}
		oc.have_local_info = false;
		oc.rat_pref_pending = false;
		oc.pending_rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
		oc.pending_nr_sa = 1u;
		oc.pending_rat_deadline_ns = 0ULL;
		return;
	}
	bool changed = (oc.local_info.flags != 0u || oc.local_info.tac != 0u ||
	    oc.local_info.pci != 0u || oc.local_info.cell_id != 0u ||
	    oc.local_info.msisdn[0] != '\0');
	memset(oc.local_info.msisdn, 0, sizeof(oc.local_info.msisdn));
	oc.local_info.tac = 0u;
	oc.local_info.cell_id = 0u;
	oc.local_info.pci = 0u;
	oc.local_info.flags = 0u;
	oc.local_info.version = OB_CELL_LOCAL_INFO_VERSION;
	if (changed || !oc.have_local_info) {
		oc.local_info.seq = oc.local_info.seq + 1u;
	}
	oc.have_local_info = true;
}

bool
oneios_cell_copy_local_info(struct ob_cell_local_info *out)
{
	if (!oc.ready || !out) {
		return false;
	}
	lck_mtx_lock(&oc_lock);
	*out = oc.local_info;
	lck_mtx_unlock(&oc_lock);
	return true;
}

void
oneios_cell_shutdown(void)
{
	lck_mtx_lock(&oc_lock);
	oc.ready = false;
	oc.have_state = false;
	oc.have_mgr_state = false;
	oc.have_rf_state = false;
	oc.have_pdp_config = false;
	oc.have_local_info = false;
	oc.rat_pref_pending = false;
	oc.pending_rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	oc.pending_nr_sa = 1u;
	oc.pending_rat_deadline_ns = 0ULL;
	memset(&oc.local_info, 0, sizeof(oc.local_info));
	lck_mtx_unlock(&oc_lock);
}

/* Copies the current sanitized state if the driver is active. Returns false if disabled/uninitialized. */
bool
oneios_cell_copy_state(struct ob_cell_state *out)
{
	if (!oc.ready || !out) {
		return false;
	}
	lck_mtx_lock(&oc_lock);
	*out = oc.state;
	lck_mtx_unlock(&oc_lock);
	return true;
}

bool
oneios_cell_copy_manager_state(struct ob_cell_manager_state *out)
{
	if (!oc.ready || !out) {
		return false;
	}
	lck_mtx_lock(&oc_lock);
	*out = oc.mgr_state;
	lck_mtx_unlock(&oc_lock);
	return true;
}

bool
oneios_cell_copy_rf_state(struct ob_cell_rf_state *out)
{
	if (!oc.ready || !out) {
		return false;
	}
	lck_mtx_lock(&oc_lock);
	*out = oc.rf_state;
	lck_mtx_unlock(&oc_lock);
	return true;
}

bool
oneios_cell_copy_pdp_config(struct ob_cell_pdp_config *out)
{
	if (!oc.ready || !out) {
		return false;
	}
	lck_mtx_lock(&oc_lock);
	*out = oc.pdp_config;
	lck_mtx_unlock(&oc_lock);
	return true;
}

void
oneios_pdp_register_config_cb(oneios_pdp_config_fn cb)
{
	struct ob_cell_pdp_config snap;
	bool replay = false;

	lck_mtx_lock(&oc_lock);
	oc.pdp_config_cb = cb;
	if (cb != NULL && oc.ready && oc.have_pdp_config) {
		snap = oc.pdp_config;
		replay = true;
	}
	lck_mtx_unlock(&oc_lock);

	if (replay) {
		cb(&snap);
	}
}

void
oneios_cell_register_qmux_rx(oneios_cell_qmux_rx_fn cb)
{
	lck_mtx_lock(&oc_lock);
	oc.qmux_rx_cb = cb;
	lck_mtx_unlock(&oc_lock);
}

int
oneios_cell_send_qmux(uint8_t ch, const uint8_t *data, uint32_t len)
{
	uint8_t frame[OB_CELL_IPC_MAX_PAYLOAD];

	if (!oc.ready) {
		return ENXIO;
	}
	if (!ob_cell_qmux_channel_valid(ch) || !data || len == 0u || len > OB_CELL_QMUX_MAX_PAYLOAD) {
		return EINVAL;
	}
	frame[0] = ch;
	frame[1] = 0u;
	frame[2] = 0u;
	frame[3] = 0u;
	memcpy(frame + OB_CELL_QMUX_HDR_SIZE, data, len);
	if (oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_QMUX_TX, frame, OB_CELL_QMUX_HDR_SIZE + len) != 0) {
		return EIO;
	}
	return 0;
}

/* Bridge channel callback for ONEIOS_CH_CELL (called on OneiOSBridge worker thread or host tests). */
void
oneios_cell_rx(void *context __unused, uint16_t type, const uint8_t *payload, uint32_t length)
{
	struct ob_cell_state next;

	if (!oc.ready) {
		return;
	}
	if (type == OB_CELL_SMS_TX_RESULT) {
		if (!payload || length != sizeof(struct ob_cell_sms_tx_result)) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		oc_ring_push_locked(&oc.sms_ring, type, payload, length, "sms");
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type == OB_CELL_SMS_RX) {
		struct ob_cell_sms_rx rx;
		if (!payload || length != sizeof(struct ob_cell_sms_rx)) {
			return;
		}
		memcpy(&rx, payload, sizeof(rx));
		if (!ob_cell_sms_rx_valid(&rx)) {
			return;
		}
		ob_cell_sms_sanitize_rx(&rx);
		lck_mtx_lock(&oc_lock);
		oc_ring_push_locked(&oc.sms_ring, type, (const uint8_t *)&rx, (uint32_t)sizeof(rx), "sms");
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type == OB_CELL_VOICE_EVENT || type == OB_CELL_VOICE_IMS_STATUS) {
		uint32_t expect = ob_cell_ipc_expected_len((uint32_t)type);
		if (!payload || expect == 0u || length != expect) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		oc_ring_push_locked(&oc.voice_ring, type, payload, length, "voice");
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type == OB_CELL_MANAGER_STATE) {
		struct ob_cell_manager_state next_mgr;
		if (!ob_cell_manager_from_payload(payload, length, &next_mgr)) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		next_mgr.seq = oc.mgr_state.seq + 1u;
		oc.mgr_state = next_mgr;
		oc.have_mgr_state = true;
		wakeup(&oc.mgr_state);
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type == OB_CELL_RF_STATE) {
		struct ob_cell_rf_state next_rf;
		if (!ob_cell_rf_from_payload(payload, length, &next_rf)) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		if (oc.have_rf_state && ob_cell_rf_states_equal(&oc.rf_state, &next_rf)) {
			lck_mtx_unlock(&oc_lock);
			return;
		}
		next_rf.seq = oc.rf_state.seq + 1u;
		oc.rf_state = next_rf;
		oc.have_rf_state = true;
		wakeup(&oc.rf_state);
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type == OB_CELL_PDP_CONFIG) {
		struct ob_cell_pdp_config next_pdp;
		oneios_pdp_config_fn cb = NULL;
		if (!ob_cell_pdp_config_from_payload(payload, length, &next_pdp)) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		if (oc.have_pdp_config && ob_cell_pdp_configs_equal(&oc.pdp_config, &next_pdp)) {
			lck_mtx_unlock(&oc_lock);
			return;
		}
		next_pdp.seq = oc.pdp_config.seq + 1u;
		oc.pdp_config = next_pdp;
		oc.have_pdp_config = true;
		cb = oc.pdp_config_cb;
		wakeup(&oc.pdp_config);
		lck_mtx_unlock(&oc_lock);

		printf("ONEIOS CELL: pdp link=%u ipv4=%u ipv6=%u mtu=%u (seq=%u)\n",
		    (next_pdp.flags & OB_CELL_PDP_FLAG_LINK_UP) != 0u ? 1u : 0u,
		    (next_pdp.flags & OB_CELL_PDP_FLAG_IPV4) != 0u ? 1u : 0u,
		    (next_pdp.flags & OB_CELL_PDP_FLAG_IPV6) != 0u ? 1u : 0u,
		    (unsigned)next_pdp.mtu, next_pdp.seq);
		if (cb != NULL) {
			cb(&next_pdp);
		}
		return;
	}
	if (type == OB_CELL_QMUX_RX) {
		struct ob_cell_qmux_hdr hdr;
		oneios_cell_qmux_rx_fn cb = NULL;
		if (!payload || length < OB_CELL_QMUX_HDR_SIZE || length > OB_CELL_IPC_MAX_PAYLOAD) {
			return;
		}
		memcpy(&hdr, payload, sizeof(hdr));
		if (!ob_cell_qmux_channel_valid(hdr.channel)) {
			return;
		}
		lck_mtx_lock(&oc_lock);
		cb = oc.qmux_rx_cb;
		lck_mtx_unlock(&oc_lock);
		if (cb != NULL) {
			cb(hdr.channel, payload + OB_CELL_QMUX_HDR_SIZE, length - OB_CELL_QMUX_HDR_SIZE);
		}
		return;
	}
	if (type == OB_CELL_LOCAL_INFO) {
		struct ob_cell_local_info next_local;
		if (!ob_cell_local_info_from_payload(payload, length, &next_local)) {
			return;
		}
		uint64_t now_ns = oc_uptime_ns();
		lck_mtx_lock(&oc_lock);
		if (oc.have_state && oc.state.sim_state == OB_CELL_SIM_ABSENT) {
			oc_zero_local_info_locked(true);
			wakeup(&oc.local_info);
			lck_mtx_unlock(&oc_lock);
			return;
		}
		if (oc.have_state && oc.state.reg_state == OB_CELL_REG_NOT_REG) {
			oc_zero_local_info_locked(false);
			wakeup(&oc.local_info);
			lck_mtx_unlock(&oc_lock);
			return;
		}
		if (oc.rat_pref_pending) {
			bool host_matches = (next_local.rat_pref == oc.pending_rat_pref &&
			    next_local.nr_sa_enabled == oc.pending_nr_sa);
			bool expired = (now_ns >= oc.pending_rat_deadline_ns);
			if (host_matches || expired) {
				oc.rat_pref_pending = false;
				oc.pending_rat_deadline_ns = 0ULL;
			} else {
				next_local.rat_pref = oc.pending_rat_pref;
				next_local.nr_sa_enabled = oc.pending_nr_sa;
			}
		}
		if (oc.have_local_info && ob_cell_local_infos_equal(&oc.local_info, &next_local)) {
			lck_mtx_unlock(&oc_lock);
			return;
		}
		next_local.seq = oc.local_info.seq + 1u;
		oc.local_info = next_local;
		oc.have_local_info = true;
		wakeup(&oc.local_info);
		lck_mtx_unlock(&oc_lock);
		return;
	}
	if (type != OB_CELL_STATE) {
		return;
	}
	if (!ob_cell_from_payload(payload, length, &next)) {
		return;
	}
	lck_mtx_lock(&oc_lock);
	if (next.sim_state == OB_CELL_SIM_ABSENT) {
		oc_zero_local_info_locked(true);
		wakeup(&oc.local_info);
	} else if (next.reg_state == OB_CELL_REG_NOT_REG) {
		oc_zero_local_info_locked(false);
		wakeup(&oc.local_info);
	}
	if (oc.have_state && ob_cell_states_equal(&oc.state, &next)) {
		lck_mtx_unlock(&oc_lock);
		return;
	}
	next.seq = oc.state.seq + 1u;
	oc.state = next;
	oc.have_state = true;
	wakeup(&oc.state);
	lck_mtx_unlock(&oc_lock);

	printf("ONEIOS CELL: slot=%u (%s), %s, %s, %u/4 bars, op=%s, bb=%s (seq=%u)\n",
	    next.active_slot, ob_cell_sim_name(next.sim_state), ob_cell_reg_name(next.reg_state),
	    ob_cell_rat_name(next.rat), next.bars,
	    next.operator_name[0] ? next.operator_name : "-",
	    next.baseband_version[0] ? next.baseband_version : "-", next.seq);
}

#ifndef CTLTYPE_INT
#define CTLTYPE_INT 0x02
#endif
#ifndef CTLTYPE_STRING
#define CTLTYPE_STRING 0x03
#endif
#ifndef CTLFLAG_RW
#define CTLFLAG_RW (CTLFLAG_RD | 0x40000000u)
#endif

static void
oc_parse_apn_sysctl_str(const char *s, uint8_t cur_proto, struct ob_cell_set_apn *out)
{
	memset(out, 0, sizeof(*out));
	out->slot_id = 0u;
	out->pdp_proto = (cur_proto <= OB_CELL_PDP_IPV4V6) ? cur_proto : OB_CELL_PDP_IPV4V6;
	if (!s || s[0] == '\0' || strcmp(s, "auto") == 0 || strcmp(s, "reset") == 0) {
		out->reset_default = 1u;
		return;
	}
	const char *apn_part = s;
	if ((s[0] >= '0' && s[0] <= '2') && s[1] == ':') {
		out->pdp_proto = (uint8_t)(s[0] - '0');
		apn_part = s + 2;
	}
	if (apn_part[0] == '\0' || strcmp(apn_part, "auto") == 0 || strcmp(apn_part, "reset") == 0) {
		out->reset_default = 1u;
		return;
	}
	size_t n = 0u;
	while (n + 1u < OB_CELL_APN_MAX && apn_part[n] != '\0') {
		char ch = apn_part[n];
		if ((unsigned char)ch < 0x21u || (unsigned char)ch > 0x7eu) {
			break;
		}
		out->apn[n++] = ch;
	}
	out->apn[n] = '\0';
	if (n == 0u) {
		out->reset_default = 1u;
	}
}

int
oneios_cell_set_data_slot(uint8_t slot_id)
{
	struct ob_cell_set_data_slot msg;

	if (!oc.ready) {
		return ENXIO;
	}
	if (slot_id < 1u || slot_id > 2u) {
		return EINVAL;
	}
	lck_mtx_lock(&oc_lock);
	oc.mgr_state.active_data_slot = slot_id;
	for (size_t i = 0; i < OB_CELL_MAX_SLOTS; i++) {
		if (oc.mgr_state.slots[i].slot_id == slot_id) {
			oc.mgr_state.slots[i].flags |= OB_CELL_SLOT_FLAG_ACTIVE_DATA;
		} else {
			oc.mgr_state.slots[i].flags &= ~OB_CELL_SLOT_FLAG_ACTIVE_DATA;
		}
	}
	oc.mgr_state.seq = oc.mgr_state.seq + 1u;
	oc.have_mgr_state = true;
	oc.state.active_slot = slot_id;
	oc.state.seq = oc.state.seq + 1u;
	oc.have_state = true;
	wakeup(&oc.mgr_state);
	wakeup(&oc.state);
	lck_mtx_unlock(&oc_lock);

	memset(&msg, 0, sizeof(msg));
	msg.slot_id = slot_id;
	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_SET_DATA_SLOT, &msg, sizeof(msg));
	printf("ONEIOS CELL: data_slot=%u\n", (unsigned)slot_id);
	return 0;
}

int
oneios_cell_set_roaming(bool enabled)
{
	struct ob_cell_set_roaming msg;

	if (!oc.ready) {
		return ENXIO;
	}
	lck_mtx_lock(&oc_lock);
	oc.mgr_state.data_roaming = enabled ? 1u : 0u;
	if (enabled) {
		oc.mgr_state.flags |= OB_CELL_MGR_FLAG_DATA_ROAMING;
	} else {
		oc.mgr_state.flags &= ~OB_CELL_MGR_FLAG_DATA_ROAMING;
	}
	oc.mgr_state.seq = oc.mgr_state.seq + 1u;
	oc.have_mgr_state = true;
	wakeup(&oc.mgr_state);
	lck_mtx_unlock(&oc_lock);

	memset(&msg, 0, sizeof(msg));
	msg.enabled = enabled ? 1u : 0u;
	msg.slot_id = 0u;
	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_SET_ROAMING, &msg, sizeof(msg));
	printf("ONEIOS CELL: data_roaming=%u\n", enabled ? 1u : 0u);
	return 0;
}

int
oneios_cell_set_apn(const struct ob_cell_set_apn *in)
{
	struct ob_cell_set_apn msg;

	if (!oc.ready) {
		return ENXIO;
	}
	if (!in) {
		return EINVAL;
	}
	memset(&msg, 0, sizeof(msg));
	msg.slot_id = (in->slot_id <= 2u) ? in->slot_id : 0u;
	msg.pdp_proto = (in->pdp_proto <= OB_CELL_PDP_IPV4V6) ? in->pdp_proto : OB_CELL_PDP_IPV4V6;
	msg.reset_default = in->reset_default ? 1u : 0u;
	if (!msg.reset_default) {
		memcpy(msg.apn, in->apn, OB_CELL_APN_MAX - 1u);
		msg.apn[OB_CELL_APN_MAX - 1u] = '\0';
		if (msg.apn[0] == '\0') {
			msg.reset_default = 1u;
		}
	}

	lck_mtx_lock(&oc_lock);
	oc.mgr_state.pdp_proto = msg.pdp_proto;
	if (msg.reset_default) {
		oc.mgr_state.flags &= ~OB_CELL_MGR_FLAG_CUSTOM_APN;
		oc.mgr_state.active_apn[0] = '\0';
	} else {
		oc.mgr_state.flags |= OB_CELL_MGR_FLAG_CUSTOM_APN;
		memcpy(oc.mgr_state.active_apn, msg.apn, OB_CELL_APN_MAX);
		oc.mgr_state.active_apn[OB_CELL_APN_MAX - 1u] = '\0';
	}
	oc.mgr_state.seq = oc.mgr_state.seq + 1u;
	oc.have_mgr_state = true;
	wakeup(&oc.mgr_state);
	lck_mtx_unlock(&oc_lock);

	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_SET_APN, &msg, sizeof(msg));
	printf("ONEIOS CELL: apn_update reset=%u pdp=%u\n",
	    (unsigned)msg.reset_default, (unsigned)msg.pdp_proto);
	return 0;
}

/* Updates user cellular data toggle locally (flag + seq + wakeup) and forwards OB_CELL_SET_DATA to host. */
int
oneios_cell_set_data_enabled(bool enabled)
{
	struct ob_cell_set_data msg;
	uint32_t next_flags;
	uint32_t next_seq;

	if (!oc.ready) {
		return ENXIO;
	}
	lck_mtx_lock(&oc_lock);
	next_flags = oc.state.flags;
	if (enabled) {
		next_flags |= OB_CELL_FLAG_DATA_ENABLED;
	} else {
		next_flags &= ~OB_CELL_FLAG_DATA_ENABLED;
	}
	oc.state.flags = next_flags;
	oc.state.seq = oc.state.seq + 1u;
	next_seq = oc.state.seq;
	oc.have_state = true;
	wakeup(&oc.state);
	lck_mtx_unlock(&oc_lock);

	msg.version = OB_CELL_PROTO_VERSION;
	msg.enabled = enabled ? 1u : 0u;
	msg.reserved[0] = 0u;
	msg.reserved[1] = 0u;
	msg.reserved[2] = 0u;
	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_SET_DATA, &msg, sizeof(msg));
	printf("ONEIOS CELL: data_enabled=%u (seq=%u)\n", enabled ? 1u : 0u, next_seq);
	return 0;
}

static int
oc_sysctl_state SYSCTL_HANDLER_ARGS
{
	struct ob_cell_state snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oc.ready) {
		return ENOENT;
	}
	if (!oneios_cell_copy_state(&snap)) {
		return ENOENT;
	}
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_state, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_state, "S,ob_cell_state", "OneiOS hosted cellular status (zero PII)");

static int
oc_sysctl_data_enabled SYSCTL_HANDLER_ARGS
{
	struct ob_cell_state snap;
	int val;
	int err;

	(void)oidp;
	if (!oc.ready || !oneios_cell_copy_state(&snap)) {
		return ENOENT;
	}
	val = (snap.flags & OB_CELL_FLAG_DATA_ENABLED) != 0u ? 1 : 0;
#ifdef ONEIOS_CELL_TEST_SYSCTL_H
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	if (arg1 != NULL) {
		return oneios_cell_set_data_enabled(arg2 != 0);
	}
	return 0;
#else
	(void)arg1;
	(void)arg2;
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (req->newlen != sizeof(val)) {
		return EINVAL;
	}
	err = SYSCTL_IN(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	return oneios_cell_set_data_enabled(val != 0);
#endif
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_data_enabled, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_data_enabled, "I", "OneiOS cellular data enable toggle (1=enabled, 0=disabled)");

static int
oc_sysctl_manager SYSCTL_HANDLER_ARGS
{
	struct ob_cell_manager_state snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oc.ready || !oneios_cell_copy_manager_state(&snap)) {
		return ENOENT;
	}
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_manager, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_manager, "S,ob_cell_manager_state", "OneiOS dual-SIM manager state (zero PII)");

static int
oc_sysctl_rf_state SYSCTL_HANDLER_ARGS
{
	struct ob_cell_rf_state snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oc.ready || !oneios_cell_copy_rf_state(&snap)) {
		return ENOENT;
	}
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_rf_state, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_rf_state, "S,ob_cell_rf_state", "OneiOS cellular RF telemetry (zero PII)");

static int
oc_sysctl_pdp SYSCTL_HANDLER_ARGS
{
	struct ob_cell_pdp_config snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oc.ready || !oneios_cell_copy_pdp_config(&snap)) {
		return ENOENT;
	}
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_pdp, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_pdp, "S,ob_cell_pdp_config", "OneiOS cellular PDP network configuration");

static int
oc_sysctl_data_slot SYSCTL_HANDLER_ARGS
{
	struct ob_cell_manager_state snap;
	int val;
	int err;

	(void)oidp;
	if (!oc.ready || !oneios_cell_copy_manager_state(&snap)) {
		return ENOENT;
	}
	val = (int)snap.active_data_slot;
#ifdef ONEIOS_CELL_TEST_SYSCTL_H
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	if (arg1 != NULL) {
		return oneios_cell_set_data_slot((uint8_t)arg2);
	}
	return 0;
#else
	(void)arg1;
	(void)arg2;
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (req->newlen != sizeof(val)) {
		return EINVAL;
	}
	err = SYSCTL_IN(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	return oneios_cell_set_data_slot((uint8_t)val);
#endif
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_data_slot, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_data_slot, "I", "OneiOS preferred data SIM slot (1 or 2)");

static int
oc_sysctl_roaming SYSCTL_HANDLER_ARGS
{
	struct ob_cell_manager_state snap;
	int val;
	int err;

	(void)oidp;
	if (!oc.ready || !oneios_cell_copy_manager_state(&snap)) {
		return ENOENT;
	}
	val = snap.data_roaming ? 1 : 0;
#ifdef ONEIOS_CELL_TEST_SYSCTL_H
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	if (arg1 != NULL) {
		return oneios_cell_set_roaming(arg2 != 0);
	}
	return 0;
#else
	(void)arg1;
	(void)arg2;
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (req->newlen != sizeof(val)) {
		return EINVAL;
	}
	err = SYSCTL_IN(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	return oneios_cell_set_roaming(val != 0);
#endif
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_roaming, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_roaming, "I", "OneiOS cellular data roaming toggle (0 or 1)");

int
oneios_cell_set_rat(const struct ob_cell_set_rat *in)
{
	struct ob_cell_set_rat msg;
	const char *rat_label;
	size_t label_len;
	uint8_t sa_now;

	if (!oc.ready) {
		return ENXIO;
	}
	if (!ob_cell_set_rat_valid(in)) {
		return EINVAL;
	}
	memset(&msg, 0, sizeof(msg));
	msg.slot_id = in->slot_id;
	msg.rat_pref = in->rat_pref;
	msg.nr_sa_enabled = in->nr_sa_enabled;

	if (oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_SET_RAT, &msg, (uint32_t)sizeof(msg)) != 0) {
		return EIO;
	}

	rat_label = ob_cell_rat_pref_label(msg.rat_pref);
	label_len = strlen(rat_label);
	if (label_len >= OB_CELL_RAT_LABEL_MAX) {
		label_len = OB_CELL_RAT_LABEL_MAX - 1u;
	}

	uint64_t now_ns = oc_uptime_ns();
	lck_mtx_lock(&oc_lock);
	oc.local_info.rat_pref = msg.rat_pref;
	if (msg.nr_sa_enabled <= 1u) {
		oc.local_info.nr_sa_enabled = msg.nr_sa_enabled;
	}
	sa_now = oc.local_info.nr_sa_enabled;
	oc.local_info.seq = oc.local_info.seq + 1u;
	oc.have_local_info = true;
	oc.rat_pref_pending = true;
	oc.pending_rat_pref = msg.rat_pref;
	oc.pending_nr_sa = sa_now;
	oc.pending_rat_deadline_ns = now_ns + OC_RAT_PENDING_NS;
	memset(oc.mgr_state.preferred_rat, 0, sizeof(oc.mgr_state.preferred_rat));
	memcpy(oc.mgr_state.preferred_rat, rat_label, label_len);
	oc.mgr_state.seq = oc.mgr_state.seq + 1u;
	oc.have_mgr_state = true;
	wakeup(&oc.local_info);
	wakeup(&oc.mgr_state);
	lck_mtx_unlock(&oc_lock);

	printf("ONEIOS CELL: rat_pref=%s (slot=%u, sa=%u)\n",
	    rat_label, (unsigned)msg.slot_id, (unsigned)sa_now);
	return 0;
}

static int
oc_set_rat_from_sysctl_int(int val)
{
	struct ob_cell_set_rat msg;
	int rp;
	int sa_bits;

	if (val < 0 || (val & ~0x3FF) != 0) {
		return EINVAL;
	}
	rp = val & 0xFF;
	sa_bits = (val >> 8) & 0xFF;
	if (rp > (int)OB_CELL_RAT_PREF_LTE || sa_bits > 2) {
		return EINVAL;
	}
	memset(&msg, 0, sizeof(msg));
	msg.slot_id = 0u;
	msg.rat_pref = (uint8_t)rp;
	msg.nr_sa_enabled = (sa_bits == 1) ? 1u : (sa_bits == 2) ? 0u : OB_CELL_NR_SA_UNCHANGED;
	return oneios_cell_set_rat(&msg);
}

static int
oc_sysctl_local_info SYSCTL_HANDLER_ARGS
{
	struct ob_cell_local_info snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oc.ready || !oneios_cell_copy_local_info(&snap)) {
		return ENOENT;
	}
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_local_info, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_local_info, "S,ob_cell_local_info",
    "OneiOS hosted cellular local identity and RAT pref (in-memory only)");

static int
oc_sysctl_rat_pref SYSCTL_HANDLER_ARGS
{
	struct ob_cell_local_info snap;
	int val;
	int err;

	(void)oidp;
	if (!oc.ready || !oneios_cell_copy_local_info(&snap)) {
		return ENOENT;
	}
	val = (int)snap.rat_pref;
#ifdef ONEIOS_CELL_TEST_SYSCTL_H
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	if (arg1 != NULL) {
		return oc_set_rat_from_sysctl_int(arg2);
	}
	return 0;
#else
	(void)arg1;
	(void)arg2;
	err = SYSCTL_OUT(req, &val, sizeof(val));
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (req->newlen != sizeof(val)) {
		return EINVAL;
	}
	err = SYSCTL_IN(req, &val, sizeof(val));
	if (err != 0) {
		return err;
	}
	return oc_set_rat_from_sysctl_int(val);
#endif
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_rat_pref, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_rat_pref, "I", "OneiOS preferred cellular RAT (0=5G Auto, 1=5G On, 2=LTE; +0x100/0x200 SA)");

static int
oc_sysctl_apn SYSCTL_HANDLER_ARGS
{
	struct ob_cell_manager_state snap;
	struct ob_cell_set_apn msg;
	char buf[OB_CELL_APN_MAX + 8u];
	int n;
	int err;

	(void)oidp;
	if (!oc.ready || !oneios_cell_copy_manager_state(&snap)) {
		return ENOENT;
	}
	n = snprintf(buf, sizeof(buf), "%u:%s", (unsigned)snap.pdp_proto,
	    snap.active_apn[0] ? snap.active_apn : "auto");
	if (n < 0 || (size_t)n >= sizeof(buf)) {
		buf[sizeof(buf) - 1u] = '\0';
		n = (int)strlen(buf);
	}
#ifdef ONEIOS_CELL_TEST_SYSCTL_H
	err = SYSCTL_OUT(req, buf, (size_t)n + 1u);
	if (err != 0) {
		return err;
	}
	if (arg1 != NULL) {
		oc_parse_apn_sysctl_str((const char *)arg1, snap.pdp_proto, &msg);
		return oneios_cell_set_apn(&msg);
	}
	(void)arg2;
	return 0;
#else
	(void)arg1;
	(void)arg2;
	err = SYSCTL_OUT(req, buf, (size_t)n + 1u);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (req->newlen == 0 || req->newlen >= sizeof(buf)) {
		return EINVAL;
	}
	memset(buf, 0, sizeof(buf));
	err = SYSCTL_IN(req, buf, req->newlen);
	if (err != 0) {
		return err;
	}
	buf[sizeof(buf) - 1u] = '\0';
	oc_parse_apn_sysctl_str(buf, snap.pdp_proto, &msg);
	return oneios_cell_set_apn(&msg);
#endif
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_cell_apn, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_ANYBODY,
    NULL, 0, oc_sysctl_apn, "A", "OneiOS active/override APN (<pdp_proto>:<apn> or auto)");

static struct oc_ipc_ring *
oc_ipc_ring_for_minor(int m)
{
	if (m == OB_CELL_MINOR_SMS) {
		return &oc.sms_ring;
	}
	if (m == OB_CELL_MINOR_VOICE) {
		return &oc.voice_ring;
	}
	return NULL;
}

static bool
oc_ipc_write_allowed(int m, uint32_t msg_type)
{
	if (m == OB_CELL_MINOR_SMS) {
		return msg_type == OB_CELL_SMS_TX || msg_type == OB_CELL_SMS_RX_ACK;
	}
	if (m == OB_CELL_MINOR_VOICE) {
		return msg_type == OB_CELL_VOICE_CMD;
	}
	return false;
}

static int
oc_open(dev_t dev, int flags, int devtype __unused, struct proc *p __unused)
{
	int m = minor(dev);

	if (!oc.ready) {
		return ENXIO;
	}
	if (m == OB_CELL_MINOR_STATUS) {
		if (flags & FWRITE) {
			return EACCES;
		}
		return 0;
	}
	if (m == OB_CELL_MINOR_SMS || m == OB_CELL_MINOR_VOICE) {
		return 0;
	}
	return ENXIO;
}

static int
oc_close(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	return 0;
}

static int
oc_read(dev_t dev, struct uio *uio, int ioflag)
{
	int m = minor(dev);

	if (!oc.ready) {
		return ENXIO;
	}
	if (m == OB_CELL_MINOR_STATUS) {
		struct ob_cell_state snap;
		if (uio_resid(uio) < (user_ssize_t)sizeof(snap)) {
			return EINVAL;
		}
		if (!oneios_cell_copy_state(&snap)) {
			return ENXIO;
		}
		return uiomove((const char *)&snap, (int)sizeof(snap), uio);
	}

	struct oc_ipc_ring *ring = oc_ipc_ring_for_minor(m);
	if (!ring) {
		return ENXIO;
	}
	if (uio_resid(uio) < (user_ssize_t)sizeof(struct ob_cell_ipc_frame)) {
		return EINVAL;
	}

	struct ob_cell_ipc_frame frame;
	int err = 0;

	lck_mtx_lock(&oc_lock);
	while (ring->count == 0u) {
		if (!oc.ready) {
			lck_mtx_unlock(&oc_lock);
			return ENXIO;
		}
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&oc_lock);
			return EWOULDBLOCK;
		}
		err = msleep(ring, &oc_lock, PZERO | PCATCH, "ocipcrd", NULL);
		if (err != 0) {
			lck_mtx_unlock(&oc_lock);
			return err;
		}
	}
	frame = ring->items[ring->head];
	ring->head = (ring->head + 1u) % OC_IPC_RING_CAP;
	ring->count--;
	lck_mtx_unlock(&oc_lock);

	return uiomove((const char *)&frame, (int)sizeof(frame), uio);
}

static int
oc_write(dev_t dev, struct uio *uio, int ioflag __unused)
{
	int m = minor(dev);

	if (!oc.ready) {
		return ENXIO;
	}
	if (m == OB_CELL_MINOR_STATUS) {
		return ENODEV;
	}
	if (m != OB_CELL_MINOR_SMS && m != OB_CELL_MINOR_VOICE) {
		return ENXIO;
	}

	user_ssize_t resid = uio_resid(uio);
	if (resid < 8 || resid > (user_ssize_t)sizeof(struct ob_cell_ipc_frame)) {
		return EINVAL;
	}

	struct ob_cell_ipc_frame frame;
	memset(&frame, 0, sizeof(frame));
	int in_len = (int)resid;
	int err = oc_uio_copyin(&frame, in_len, uio);
	if (err != 0) {
		return err;
	}
	if (!oc_ipc_write_allowed(m, frame.msg_type)) {
		return EINVAL;
	}
	uint32_t expected = ob_cell_ipc_expected_len(frame.msg_type);
	if (expected == 0u || frame.payload_len != expected || (size_t)in_len < 8u + (size_t)expected) {
		return EINVAL;
	}
	if (frame.msg_type == OB_CELL_SMS_TX) {
		struct ob_cell_sms_tx *tx = (struct ob_cell_sms_tx *)frame.payload;
		if (!ob_cell_sms_tx_valid(tx)) {
			return EINVAL;
		}
		ob_cell_sms_sanitize_tx(tx);
	}
	if (oneios_bridge_send(ONEIOS_CH_CELL, (uint16_t)frame.msg_type, frame.payload, frame.payload_len) != 0) {
		return EIO;
	}
	return 0;
}

static int
oc_ioctl(dev_t dev, u_long cmd, caddr_t data, int flag __unused, struct proc *p __unused)
{
	int m = minor(dev);

	if (!oc.ready) {
		return ENXIO;
	}
	if (m == OB_CELL_MINOR_STATUS) {
		if (cmd == FIONREAD) {
			if (!data) {
				return EINVAL;
			}
			*(int *)data = (int)sizeof(struct ob_cell_state);
			return 0;
		}
		if (cmd == (u_long)OB_CELL_IOC_SET_DATA) {
			uint32_t enabled;
			if (!data) {
				return EINVAL;
			}
			enabled = *(const uint32_t *)data;
			return oneios_cell_set_data_enabled(enabled != 0u);
		}
		if (cmd == (u_long)OB_CELL_IOC_SET_DATA_SLOT) {
			uint32_t slot;
			if (!data) {
				return EINVAL;
			}
			slot = *(const uint32_t *)data;
			return oneios_cell_set_data_slot((uint8_t)slot);
		}
		if (cmd == (u_long)OB_CELL_IOC_SET_ROAMING) {
			uint32_t roaming;
			if (!data) {
				return EINVAL;
			}
			roaming = *(const uint32_t *)data;
			return oneios_cell_set_roaming(roaming != 0u);
		}
		if (cmd == (u_long)OB_CELL_IOC_SET_APN) {
			if (!data) {
				return EINVAL;
			}
			return oneios_cell_set_apn((const struct ob_cell_set_apn *)data);
		}
		if (cmd == (u_long)OB_CELL_IOC_SET_RAT) {
			if (!data) {
				return EINVAL;
			}
			return oneios_cell_set_rat((const struct ob_cell_set_rat *)data);
		}
		return ENOTTY;
	}

	struct oc_ipc_ring *ring = oc_ipc_ring_for_minor(m);
	if (!ring) {
		return ENXIO;
	}
	if (cmd == FIONREAD) {
		if (!data) {
			return EINVAL;
		}
		lck_mtx_lock(&oc_lock);
		*(int *)data = (ring->count > 0u) ? (int)sizeof(struct ob_cell_ipc_frame) : 0;
		lck_mtx_unlock(&oc_lock);
		return 0;
	}
	if (cmd == FIONBIO) {
		return 0;
	}
	return ENOTTY;
}

static int
oc_select(dev_t dev, int which, void *wql, struct proc *p)
{
	struct oc_ipc_ring *ring = oc_ipc_ring_for_minor(minor(dev));
	int ready = 0;

	if (!ring) {
		return 0;
	}
	lck_mtx_lock(&oc_lock);
	if (which == FREAD) {
		ready = (ring->count > 0u) || !oc.ready ? 1 : 0;
		if (!ready) {
			selrecord(p, &ring->rsel, wql);
		}
	} else if (which == FWRITE) {
		ready = oc.ready ? 1 : 0;
	}
	lck_mtx_unlock(&oc_lock);
	return ready;
}

static const struct cdevsw oc_cdevsw = {
	.d_open = oc_open,
	.d_close = oc_close,
	.d_read = oc_read,
	.d_write = oc_write,
	.d_ioctl = oc_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = oc_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

void
oneios_cell_start(void)
{
	static bool tried;
	uint32_t enabled = 1;
	int major;

	if (tried) {
		return;
	}
	tried = true;
	(void)PE_parse_boot_argn("oneios-cell", &enabled, sizeof(enabled));
	if (enabled == 0) {
		printf("ONEIOS CELL: off: oneios-cell=0\n");
		return;
	}
	if (!oneios_bridge_ready() || !(oneios_bridge_channels() & (1u << ONEIOS_CH_CELL))) {
		printf("ONEIOS CELL: off: host does not serve OB_CH_CELL\n");
		return;
	}
	lck_mtx_lock(&oc_lock);
	ob_cell_state_init(&oc.state);
	ob_cell_manager_state_init(&oc.mgr_state);
	ob_cell_rf_state_init(&oc.rf_state);
	ob_cell_pdp_config_init(&oc.pdp_config);
	memset(&oc.local_info, 0, sizeof(oc.local_info));
	ob_cell_local_info_init(&oc.local_info);
	oc.have_state = false;
	oc.have_mgr_state = false;
	oc.have_rf_state = false;
	oc.have_pdp_config = false;
	oc.have_local_info = false;
	oc.rat_pref_pending = false;
	oc.pending_rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	oc.pending_nr_sa = 1u;
	oc.pending_rat_deadline_ns = 0ULL;
	memset(&oc.sms_ring, 0, sizeof(oc.sms_ring));
	memset(&oc.voice_ring, 0, sizeof(oc.voice_ring));
	oc.ready = true;
	lck_mtx_unlock(&oc_lock);

	major = cdevsw_add(-1, &oc_cdevsw);
	if (major >= 0) {
		oc.node = devfs_make_node(makedev(major, OB_CELL_MINOR_STATUS), DEVFS_CHAR,
		    UID_ROOT, GID_WHEEL, 0444, "oneios-cell");
		oc.sms_node = devfs_make_node(makedev(major, OB_CELL_MINOR_SMS), DEVFS_CHAR,
		    UID_ROOT, GID_WHEEL, 0666, "oneios-cell-sms");
		oc.voice_node = devfs_make_node(makedev(major, OB_CELL_MINOR_VOICE), DEVFS_CHAR,
		    UID_ROOT, GID_WHEEL, 0666, "oneios-cell-voice");
	}
	if (!oc.node) {
		printf("ONEIOS CELL: /dev/oneios-cell registration skipped (sysctl kern.oneios_cell_state active)\n");
	}
	if (!oc.sms_node || !oc.voice_node) {
		printf("ONEIOS CELL: ipc node warning (sms=%d voice=%d)\n",
		    oc.sms_node != NULL, oc.voice_node != NULL);
	}
	oneios_bridge_listen(ONEIOS_CH_CELL, oneios_cell_rx, NULL);
	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_QUERY, NULL, 0);
	oneios_baseband_start();
	printf("ONEIOS CELL: on: Stage 4 status + sms/voice IPC ready (/dev/oneios-cell{,-sms,-voice}, kern.oneios_cell_state)\n");
}
