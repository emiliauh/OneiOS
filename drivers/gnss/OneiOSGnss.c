/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest GNSS bridge driver (BSD universe, drivers/gnss/OneiOSGnss.c):
 * Exposes /dev/oneios-gnss (mode 0666) over OB_CH_GNSS (channel 10) when served by xnuhost
 * and not disabled by boot-arg `oneios-gnss=0`.
 *
 * Design rules:
 *   - Blocking read() sleeps in msleep(&og.ring, ...) and wakes via wakeup(&og.ring); never uses
 *     event-polling syscalls or select/kqueue state (Sandbox denies SYS_poll 230 in daemons).
 *   - No floating-point instructions in kernel code (-mgeneral-regs-only): fix structs are
 *     transferred strictly as opaque byte copies.
 *   - Zero raw coordinates logged or exported over sysctls (no coordinate sysctls).
 *   - Last-fd close automatically stops host GNSS updates via OB_GNSS_STOP.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/proc.h>
#include <sys/uio.h>
#ifndef ONEIOS_GNSS_TEST_PARAM_H
#include <sys/vnode.h>
#endif
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_gnss_proto.h"

_Static_assert(ONEIOS_CH_GNSS == OB_CH_GNSS, "OB_CH_GNSS mismatch");

#ifdef ONEIOS_GNSS_TEST_PARAM_H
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
#ifndef minor
#define minor(dev) ((int)((uint32_t)(dev) & 0xffffffu))
#endif
int oneios_gnss_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts);
int oneios_gnss_test_uiomove_in(void *dst, int n, struct uio *uio);
#define msleep(c, m, p, w, t)   oneios_gnss_test_msleep((c), (m), (p), (w), (t))
#define og_uio_copyin(d, n, u)  oneios_gnss_test_uiomove_in((d), (n), (u))
#else
#define og_uio_copyin(d, n, u)  uiomove((const char *)(d), (n), (u))
#endif /* ONEIOS_GNSS_TEST_PARAM_H */

#define OG_MINOR_GNSS 0
#define OG_RING_CAP   32u

struct og_event_ring {
	struct ob_gnss_dev_event items[OG_RING_CAP];
	uint32_t head;
	uint32_t tail;
	uint32_t count;
	uint64_t dropped;
};

static LCK_GRP_DECLARE(og_grp, "oneios_gnss");
static LCK_MTX_DECLARE(og_lock, &og_grp);

static struct {
	bool ready;
	bool open;
	bool started;
	bool have_state;
	uint32_t open_count;
	struct ob_gnss_state state;
	struct og_event_ring ring;
	void *node;
} og;

/* Caller holds og_lock. */
static void
og_ring_push_locked(uint32_t msg_type, const void *payload, uint32_t length)
{
	struct og_event_ring *ring = &og.ring;
	struct ob_gnss_dev_event *slot;

	if (length > sizeof(slot->payload)) {
		return;
	}
	if (ring->count == OG_RING_CAP) {
		ring->head = (ring->head + 1u) % OG_RING_CAP;
		ring->count--;
		ring->dropped++;
		if (ring->dropped == 1u || (ring->dropped % 64u) == 0u) {
			printf("ONEIOS GNSS: event ring overflow (dropped=%llu)\n",
			    (unsigned long long)ring->dropped);
		}
	}
	slot = &ring->items[ring->tail];
	memset(slot, 0, sizeof(*slot));
	slot->msg_type = msg_type;
	slot->payload_len = length;
	if (length > 0u && payload != NULL) {
		memcpy(slot->payload, payload, length);
	}
	ring->tail = (ring->tail + 1u) % OG_RING_CAP;
	ring->count++;
	wakeup(&og.ring);
}

/* Bridge RX handler for OB_CH_GNSS (bridge worker thread or host tests). */
void
oneios_gnss_rx(void *context __unused, uint16_t type, const uint8_t *payload, uint32_t length)
{
	uint32_t expected;

	if (!og.ready || payload == NULL) {
		return;
	}
	expected = ob_gnss_event_expected_len((uint32_t)type);
	if (expected == 0u || length != expected) {
		return;
	}

	lck_mtx_lock(&og_lock);
	if (!og.ready) {
		lck_mtx_unlock(&og_lock);
		return;
	}
	if (type == OB_GNSS_STATE) {
		memcpy(&og.state, payload, sizeof(og.state));
		og.have_state = true;
	}
	og_ring_push_locked((uint32_t)type, payload, length);
	lck_mtx_unlock(&og_lock);
}

static int
og_send_cmd_locked(uint32_t msg_type, const struct ob_gnss_start *start_cfg)
{
	int rc;

	if (msg_type == OB_GNSS_START) {
		struct ob_gnss_start cfg;
		if (start_cfg == NULL) {
			return EINVAL;
		}
		memcpy(&cfg, start_cfg, sizeof(cfg));
		lck_mtx_unlock(&og_lock);
		rc = oneios_bridge_send(ONEIOS_CH_GNSS, OB_GNSS_START, &cfg, (uint32_t)sizeof(cfg));
		lck_mtx_lock(&og_lock);
		if (rc != 0) {
			return EIO;
		}
		og.started = true;
		return 0;
	}
	if (msg_type == OB_GNSS_STOP) {
		lck_mtx_unlock(&og_lock);
		rc = oneios_bridge_send(ONEIOS_CH_GNSS, OB_GNSS_STOP, NULL, 0u);
		lck_mtx_lock(&og_lock);
		if (rc != 0) {
			return EIO;
		}
		og.started = false;
		return 0;
	}
	if (msg_type == OB_GNSS_QUERY) {
		lck_mtx_unlock(&og_lock);
		rc = oneios_bridge_send(ONEIOS_CH_GNSS, OB_GNSS_QUERY, NULL, 0u);
		lck_mtx_lock(&og_lock);
		return (rc == 0) ? 0 : EIO;
	}
	return EINVAL;
}

static int
og_open(dev_t dev, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	if (minor(dev) != OG_MINOR_GNSS) {
		return ENXIO;
	}
	lck_mtx_lock(&og_lock);
	if (!og.ready) {
		lck_mtx_unlock(&og_lock);
		return ENXIO;
	}
	og.open = true;
	og.open_count++;
	lck_mtx_unlock(&og_lock);
	return 0;
}

/*
 * XNU spec_close() invokes d_close only when the last open descriptor on the
 * device node closes, so send OB_GNSS_STOP automatically whenever started.
 */
static int
og_close(dev_t dev, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	bool need_stop = false;

	if (minor(dev) != OG_MINOR_GNSS) {
		return ENXIO;
	}
	lck_mtx_lock(&og_lock);
	og.open = false;
	og.open_count = 0u;
	if (og.started) {
		og.started = false;
		need_stop = og.ready;
	}
	wakeup(&og.ring);
	lck_mtx_unlock(&og_lock);

	if (need_stop) {
		(void)oneios_bridge_send(ONEIOS_CH_GNSS, OB_GNSS_STOP, NULL, 0u);
		printf("ONEIOS GNSS: last fd closed; sent OB_GNSS_STOP\n");
	}
	return 0;
}

static int
og_read(dev_t dev, struct uio *uio, int ioflag)
{
	struct ob_gnss_dev_event ev;
	int err;

	if (minor(dev) != OG_MINOR_GNSS) {
		return ENXIO;
	}
	if (!og.ready) {
		return ENXIO;
	}
	if (uio == NULL || uio_resid(uio) < (user_ssize_t)sizeof(ev)) {
		return EINVAL;
	}

	lck_mtx_lock(&og_lock);
	while (og.ring.count == 0u) {
		if (!og.ready) {
			lck_mtx_unlock(&og_lock);
			return ENXIO;
		}
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&og_lock);
			return EWOULDBLOCK;
		}
		err = msleep(&og.ring, &og_lock, PZERO | PCATCH, "ognssrd", NULL);
		if (err != 0) {
			lck_mtx_unlock(&og_lock);
			return err;
		}
	}
	ev = og.ring.items[og.ring.head];
	og.ring.head = (og.ring.head + 1u) % OG_RING_CAP;
	og.ring.count--;
	lck_mtx_unlock(&og_lock);

	return uiomove((const char *)&ev, (int)sizeof(ev), uio);
}

static int
og_write(dev_t dev, struct uio *uio, int ioflag __unused)
{
	struct ob_gnss_dev_cmd cmd;
	user_ssize_t resid;
	uint32_t expected;
	int in_len;
	int err;

	if (minor(dev) != OG_MINOR_GNSS) {
		return ENXIO;
	}
	if (!og.ready) {
		return ENXIO;
	}
	if (uio == NULL) {
		return EINVAL;
	}
	resid = uio_resid(uio);
	if (resid < 8 || resid > (user_ssize_t)sizeof(cmd)) {
		return EINVAL;
	}

	memset(&cmd, 0, sizeof(cmd));
	in_len = (int)resid;
	err = og_uio_copyin(&cmd, in_len, uio);
	if (err != 0) {
		return err;
	}

	expected = ob_gnss_cmd_expected_len(cmd.msg_type);
	if (expected == UINT32_MAX || cmd.payload_len != expected ||
	    (size_t)in_len < 8u + (size_t)expected) {
		return EINVAL;
	}

	lck_mtx_lock(&og_lock);
	if (!og.ready) {
		lck_mtx_unlock(&og_lock);
		return ENXIO;
	}
	err = og_send_cmd_locked(cmd.msg_type,
	    (cmd.msg_type == OB_GNSS_START) ? (const struct ob_gnss_start *)cmd.payload : NULL);
	lck_mtx_unlock(&og_lock);
	return err;
}

static int
og_ioctl(dev_t dev, u_long cmd, caddr_t data, int flag __unused, struct proc *p __unused)
{
	int err;

	if (minor(dev) != OG_MINOR_GNSS) {
		return ENXIO;
	}
	lck_mtx_lock(&og_lock);
	if (!og.ready) {
		lck_mtx_unlock(&og_lock);
		return ENXIO;
	}

	if (cmd == FIONREAD) {
		if (data == NULL) {
			lck_mtx_unlock(&og_lock);
			return EINVAL;
		}
		*(int *)data = (og.ring.count > 0u) ? (int)sizeof(struct ob_gnss_dev_event) : 0;
		lck_mtx_unlock(&og_lock);
		return 0;
	}
	if (cmd == FIONBIO) {
		lck_mtx_unlock(&og_lock);
		return 0;
	}
	if (cmd == (u_long)OB_GNSS_IOC_START) {
		if (data == NULL) {
			lck_mtx_unlock(&og_lock);
			return EINVAL;
		}
		err = og_send_cmd_locked(OB_GNSS_START, (const struct ob_gnss_start *)data);
		lck_mtx_unlock(&og_lock);
		return err;
	}
	if (cmd == (u_long)OB_GNSS_IOC_STOP) {
		err = og_send_cmd_locked(OB_GNSS_STOP, NULL);
		lck_mtx_unlock(&og_lock);
		return err;
	}
	if (cmd == (u_long)OB_GNSS_IOC_QUERY) {
		err = og_send_cmd_locked(OB_GNSS_QUERY, NULL);
		lck_mtx_unlock(&og_lock);
		return err;
	}
	if (cmd == (u_long)OB_GNSS_IOC_GET_STATE) {
		if (data == NULL) {
			lck_mtx_unlock(&og_lock);
			return EINVAL;
		}
		if (!og.have_state) {
			struct ob_gnss_state empty = {
				.version = OB_GNSS_PROTO_VERSION,
				.flags = 0u,
				.status = 0u,
				.capabilities = 0u,
			};
			memcpy(data, &empty, sizeof(empty));
		} else {
			memcpy(data, &og.state, sizeof(og.state));
		}
		lck_mtx_unlock(&og_lock);
		return 0;
	}

	lck_mtx_unlock(&og_lock);
	return ENOTTY;
}

static const struct cdevsw og_cdevsw = {
	.d_open = og_open,
	.d_close = og_close,
	.d_read = og_read,
	.d_write = og_write,
	.d_ioctl = og_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

void
oneios_gnss_start(void)
{
	static bool tried;
	uint32_t enabled = 1;
	int major;

	if (tried) {
		return;
	}
	tried = true;
	(void)PE_parse_boot_argn("oneios-gnss", &enabled, sizeof(enabled));
	if (enabled == 0u) {
		printf("ONEIOS GNSS: off: oneios-gnss=0\n");
		return;
	}
	if (!oneios_bridge_ready() || !(oneios_bridge_channels() & (1u << ONEIOS_CH_GNSS))) {
		printf("ONEIOS GNSS: off: host does not serve OB_CH_GNSS\n");
		return;
	}

	lck_mtx_lock(&og_lock);
	memset(&og, 0, sizeof(og));
	og.state.version = OB_GNSS_PROTO_VERSION;
	og.ready = true;
	lck_mtx_unlock(&og_lock);

	major = cdevsw_add(-1, &og_cdevsw);
	if (major >= 0) {
		og.node = devfs_make_node(makedev(major, OG_MINOR_GNSS), DEVFS_CHAR,
		    UID_ROOT, GID_WHEEL, 0666, "oneios-gnss");
	}
	if (!og.node) {
		printf("ONEIOS GNSS: /dev/oneios-gnss registration failed\n");
		lck_mtx_lock(&og_lock);
		og.ready = false;
		lck_mtx_unlock(&og_lock);
		return;
	}

	oneios_bridge_listen(ONEIOS_CH_GNSS, oneios_gnss_rx, NULL);
	(void)oneios_bridge_send(ONEIOS_CH_GNSS, OB_GNSS_QUERY, NULL, 0u);
	printf("ONEIOS GNSS: on: /dev/oneios-gnss ready (OB_CH_GNSS)\n");
}
