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
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_cell_proto.h"

_Static_assert(ONEIOS_CH_CELL == OB_CH_CELL, "OB_CH_CELL mismatch");

static LCK_GRP_DECLARE(oc_grp, "oneios_cell");
static LCK_MTX_DECLARE(oc_lock, &oc_grp);

static struct {
	bool ready;
	bool have_state;
	void *node;
	struct ob_cell_state state;
} oc;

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

	if (!oc.ready || type != OB_CELL_STATE) {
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

static int
oc_open(dev_t dev __unused, int flags, int devtype __unused, struct proc *p __unused)
{
	if (!oc.ready) {
		return ENXIO;
	}
	if (flags & FWRITE) {
		return EACCES;
	}
	return 0;
}

static int
oc_close(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	return 0;
}

static int
oc_read(dev_t dev __unused, struct uio *uio, int ioflag __unused)
{
	struct ob_cell_state snap;

	if (!oc.ready) {
		return ENXIO;
	}
	if (uio_resid(uio) < (user_ssize_t)sizeof(snap)) {
		return EINVAL;
	}
	if (!oneios_cell_copy_state(&snap)) {
		return ENXIO;
	}
	return uiomove((const char *)&snap, (int)sizeof(snap), uio);
}

static int
oc_ioctl(dev_t dev __unused, u_long cmd, caddr_t data, int flag __unused, struct proc *p __unused)
{
	if (!oc.ready) {
		return ENXIO;
	}
	if (cmd == FIONREAD) {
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

static const struct cdevsw oc_cdevsw = {
	.d_open = oc_open,
	.d_close = oc_close,
	.d_read = oc_read,
	.d_write = eno_rdwrt,
	.d_ioctl = oc_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = eno_select,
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
	oc.ready = true;
	lck_mtx_unlock(&oc_lock);

	major = cdevsw_add(-1, &oc_cdevsw);
	if (major >= 0) {
		oc.node = devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0444, "oneios-cell");
	}
	if (!oc.node) {
		printf("ONEIOS CELL: /dev/oneios-cell registration skipped (sysctl kern.oneios_cell_state active)\n");
	}
	oneios_bridge_listen(ONEIOS_CH_CELL, oneios_cell_rx, NULL);
	(void)oneios_bridge_send(ONEIOS_CH_CELL, OB_CELL_QUERY, NULL, 0);
	printf("ONEIOS CELL: on: Stage 4 status channel ready (/dev/oneios-cell, kern.oneios_cell_state)\n");
}
