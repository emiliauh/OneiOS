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
	void *node;
	void *sms_node;
	void *voice_node;
	struct ob_cell_state state;
	struct oc_ipc_ring sms_ring;
	struct oc_ipc_ring voice_ring;
} oc;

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
	if (type != OB_CELL_STATE) {
		return;
	}
	if (!ob_cell_from_payload(payload, length, &next)) {
		return;
	}
	lck_mtx_lock(&oc_lock);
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
#ifndef CTLFLAG_RW
#define CTLFLAG_RW (CTLFLAG_RD | 0x40000000u)
#endif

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
	oc.have_state = false;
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
	printf("ONEIOS CELL: on: Stage 4 status + sms/voice IPC ready (/dev/oneios-cell{,-sms,-voice}, kern.oneios_cell_state)\n");
}
