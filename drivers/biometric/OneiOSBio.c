/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS guest biometric bridge driver (BSD universe, drivers/biometric/OneiOSBio.c):
 * Exposes /dev/oneios-bio (mode 0666, Sandbox-allowlisted opt-in for biometrickitd)
 * over OB_CH_BIOMETRIC (channel 11) when enabled via `oneios-bio=1` (or mode 1..3) or
 * DT `/chosen/xnuhost/bio == 1` (default 0 leaves S24 Ultra completely untouched).
 *
 * Design rules:
 *   - Blocking read() sleeps in msleep(&ob.ring, ...) and wakes via wakeup(&ob.ring); never uses
 *     poll/select/kqueue (Sandbox denies SYS_poll 230 in daemons).
 *   - Guard all hooks with oneios_bio_enabled() before touching any driver/XNU state.
 *   - Kernel security hook: on OB_BIO_MATCH_OK (or OB_BIO_IOC_FACE_MATCH when face is allowed),
 *     arms AppleCredentialManager via oneios_acm_arm_biometry(ctx_id) BEFORE waking up the reader.
 *   - Zero PII, template material, HAT MACs, enrollment IDs, or ACM context IDs logged.
 *   - Last-fd close automatically cancels any active auth via OB_BIO_AUTH_CANCEL.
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
#ifndef ONEIOS_BIO_TEST_PARAM_H
#include <sys/vnode.h>
#endif
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_bio_proto.h"

#ifdef OB_CH_BIOMETRIC
_Static_assert(ONEIOS_CH_BIOMETRIC == OB_CH_BIOMETRIC, "OB_CH_BIOMETRIC mismatch");
#else
_Static_assert(ONEIOS_CH_BIOMETRIC == OB_CH_COUNT, "ONEIOS_CH_BIOMETRIC must follow OB_CH_COUNT");
#endif

#ifdef ONEIOS_BIO_TEST_PARAM_H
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
int oneios_bio_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts);
int oneios_bio_test_uiomove_in(void *dst, int n, struct uio *uio);
#define msleep(c, m, p, w, t)   oneios_bio_test_msleep((c), (m), (p), (w), (t))
#define ob_uio_copyin(d, n, u)  oneios_bio_test_uiomove_in((d), (n), (u))
#else
#define ob_uio_copyin(d, n, u)  uiomove((const char *)(d), (n), (u))
#endif /* ONEIOS_BIO_TEST_PARAM_H */

#define OB_MINOR_BIO 0
#define OB_RING_CAP  32u

extern bool oneios_dt_xnuhost_flag(const char *prop);

/*
 * Weak fallback so liboneiosdrivers.a still links into a kernel built without
 * OneiOSCredentialManager.inc; overridden by strong definition in liboneioskeystore.a.
 */
__attribute__((weak)) bool
oneios_acm_arm_biometry(const uint8_t *ctx_id)
{
	(void)ctx_id;
	return false;
}

bool oneios_bio_enabled(void);
uint32_t oneios_bio_mode(void);
bool oneios_bio_fp_allowed(void);
bool oneios_bio_face_allowed(void);
void oneios_bio_start(void);
void oneios_bio_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);

struct ob_event_ring {
	struct ob_bio_event items[OB_RING_CAP];
	uint32_t head;
	uint32_t tail;
	uint32_t count;
	uint64_t dropped;
};

static LCK_GRP_DECLARE(ob_grp, "oneios_bio");
static LCK_MTX_DECLARE(ob_lock, &ob_grp);

static struct {
	bool ready;
	bool fp_bridge_ready;
	bool open;
	bool reading;
	bool auth_active;
	bool have_state;
	bool has_active_acm_ctx;
	uint32_t mode;
	uint32_t open_count;
	uint32_t active_op_id;
	uint8_t active_purpose;
	uint8_t active_acm_ctx_id[16];
	struct ob_bio_state state;
	struct ob_event_ring ring;
	void *node;
} ob;

static void
ob_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

uint32_t
oneios_bio_mode(void)
{
	static int cached_mode = -1;
	int mode = __atomic_load_n(&cached_mode, __ATOMIC_RELAXED);
	uint32_t arg = 0u;
	uint32_t submode = 0u;

	if (mode >= 0) {
		return (uint32_t)mode;
	}

	if (PE_parse_boot_argn("oneios-bio", &arg, sizeof(arg))) {
		if (arg == 0u) {
			mode = (int)OB_BIO_MODE_OFF;
		} else if (arg >= OB_BIO_MODE_AUTO && arg <= OB_BIO_MODE_FACE_ONLY) {
			mode = (int)arg;
		} else {
			mode = (int)OB_BIO_MODE_AUTO;
		}
	} else if (oneios_dt_xnuhost_flag("bio")) {
		mode = (int)OB_BIO_MODE_AUTO;
	} else {
		mode = (int)OB_BIO_MODE_OFF;
	}

	if (mode != (int)OB_BIO_MODE_OFF &&
	    PE_parse_boot_argn("oneios-bio-mode", &submode, sizeof(submode))) {
		if (submode <= OB_BIO_MODE_FACE_ONLY) {
			mode = (int)submode;
		}
	}

	__atomic_store_n(&cached_mode, mode, __ATOMIC_RELAXED);
	return (uint32_t)mode;
}

bool
oneios_bio_enabled(void)
{
	return oneios_bio_mode() != OB_BIO_MODE_OFF;
}

bool
oneios_bio_fp_allowed(void)
{
	uint32_t mode = oneios_bio_mode();
	return mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FP_ONLY;
}

bool
oneios_bio_face_allowed(void)
{
	uint32_t mode = oneios_bio_mode();
	return mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FACE_ONLY;
}

/* Caller holds ob_lock. */
static void
ob_clear_active_auth_locked(void)
{
	ob.auth_active = false;
	ob.active_op_id = 0u;
	ob.active_purpose = 0u;
	ob.has_active_acm_ctx = false;
	ob_wipe(ob.active_acm_ctx_id, sizeof(ob.active_acm_ctx_id));
	ob.state.active = 0u;
}

/* Caller holds ob_lock. */
static void
ob_ring_push_locked(uint32_t msg_type, const void *payload, uint32_t length)
{
	struct ob_event_ring *ring = &ob.ring;
	struct ob_bio_event *slot;

	if (length > sizeof(slot->payload)) {
		return;
	}
	if (ring->count == OB_RING_CAP) {
		ring->head = (ring->head + 1u) % OB_RING_CAP;
		ring->count--;
		ring->dropped++;
		if (ring->dropped == 1u || (ring->dropped % 64u) == 0u) {
			printf("ONEIOS BIO: event ring overflow (dropped=%llu)\n",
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
	ring->tail = (ring->tail + 1u) % OB_RING_CAP;
	ring->count++;
	wakeup(&ob.ring);
}

/* Bridge RX handler for OB_CH_BIOMETRIC (bridge worker thread or host tests). */
void
oneios_bio_rx(void *context __unused, uint16_t type, const uint8_t *payload, uint32_t length)
{
	uint32_t expected;

	if (!oneios_bio_enabled()) {
		return;
	}
	if (!ob.ready || payload == NULL) {
		return;
	}
	expected = ob_bio_event_expected_len((uint32_t)type);
	if (expected == 0u || length != expected) {
		return;
	}

	if (type == OB_BIO_MATCH_OK) {
		struct ob_bio_match_ok ok;
		uint8_t ctx_id[16];
		bool should_arm = false;
		bool armed = false;

		memcpy(&ok, payload, sizeof(ok));
		memset(ctx_id, 0, sizeof(ctx_id));

		lck_mtx_lock(&ob_lock);
		if (!ob.ready) {
			lck_mtx_unlock(&ob_lock);
			return;
		}
		if (ob.has_active_acm_ctx &&
		    (ok.op_id == ob.active_op_id || ob.active_op_id == 0u || ok.op_id == 0u)) {
			memcpy(ctx_id, ob.active_acm_ctx_id, sizeof(ctx_id));
			should_arm = true;
		}
		ob_clear_active_auth_locked();
		lck_mtx_unlock(&ob_lock);

		/*
		 * Arm kernel ACM before waking up biometrickitd so subsequent
		 * ACMAddCredential(kAcmCredBiometryMatched) succeeds immediately.
		 */
		if (should_arm) {
			armed = oneios_acm_arm_biometry(ctx_id);
			ob_wipe(ctx_id, sizeof(ctx_id));
			if (armed) {
				ok.flags |= OB_BIO_MATCH_FLAG_ACM_ARMED;
			}
		}

		lck_mtx_lock(&ob_lock);
		if (ob.ready) {
			ob_ring_push_locked((uint32_t)type, &ok, (uint32_t)sizeof(ok));
		}
		lck_mtx_unlock(&ob_lock);
		ob_wipe(&ok, sizeof(ok));
		return;
	}

	lck_mtx_lock(&ob_lock);
	if (!ob.ready) {
		lck_mtx_unlock(&ob_lock);
		return;
	}
	if (type == OB_BIO_STATE) {
		memcpy(&ob.state, payload, sizeof(ob.state));
		ob.have_state = true;
	} else if (type == OB_BIO_LOCKOUT) {
		struct ob_bio_lockout lo;
		memcpy(&lo, payload, sizeof(lo));
		ob_clear_active_auth_locked();
		ob.state.lockout_state = lo.permanent ? OB_BIO_LOCKOUT_PERMANENT : OB_BIO_LOCKOUT_TIMED;
		ob.state.lockout_ms = lo.duration_ms;
	} else if (type == OB_BIO_ERROR) {
		ob_clear_active_auth_locked();
	}
	ob_ring_push_locked((uint32_t)type, payload, length);
	lck_mtx_unlock(&ob_lock);
}

static int
ob_send_auth_start_locked(const struct ob_bio_auth_start *req)
{
	struct ob_bio_auth_start copy;
	int rc;

	if (req == NULL) {
		return EINVAL;
	}
	if (!oneios_bio_fp_allowed() || !ob.fp_bridge_ready) {
		return ENODEV;
	}
	memcpy(&copy, req, sizeof(copy));
	ob.active_op_id = copy.op_id;
	ob.active_purpose = copy.purpose;
	memcpy(ob.active_acm_ctx_id, copy.acm_ctx_id, sizeof(ob.active_acm_ctx_id));
	ob.has_active_acm_ctx = true;
	ob.auth_active = true;
	ob.state.active = 1u;

	lck_mtx_unlock(&ob_lock);
	rc = oneios_bridge_send(ONEIOS_CH_BIOMETRIC, OB_BIO_AUTH_START, &copy, (uint32_t)sizeof(copy));
	ob_wipe(&copy, sizeof(copy));
	lck_mtx_lock(&ob_lock);
	if (rc != 0) {
		ob_clear_active_auth_locked();
		return EIO;
	}
	return 0;
}

static int
ob_send_simple_cmd_locked(uint32_t msg_type)
{
	int rc;

	if (!ob.fp_bridge_ready) {
		if (msg_type == OB_BIO_AUTH_CANCEL) {
			ob_clear_active_auth_locked();
			return 0;
		}
		return ENODEV;
	}
	if (msg_type == OB_BIO_AUTH_CANCEL) {
		ob_clear_active_auth_locked();
	}
	lck_mtx_unlock(&ob_lock);
	rc = oneios_bridge_send(ONEIOS_CH_BIOMETRIC, (uint16_t)msg_type, NULL, 0u);
	lck_mtx_lock(&ob_lock);
	return (rc == 0) ? 0 : EIO;
}

static int
ob_open(dev_t dev, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	if (!oneios_bio_enabled() || minor(dev) != OB_MINOR_BIO) {
		return ENXIO;
	}
	lck_mtx_lock(&ob_lock);
	if (!ob.ready) {
		lck_mtx_unlock(&ob_lock);
		return ENXIO;
	}
	ob.open = true;
	ob.open_count++;
	lck_mtx_unlock(&ob_lock);
	return 0;
}

/*
 * XNU spec_close() invokes d_close only when the last open descriptor on the
 * device node closes, so send OB_BIO_AUTH_CANCEL automatically if armed.
 */
static int
ob_close(dev_t dev, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	bool need_cancel = false;

	if (!oneios_bio_enabled() || minor(dev) != OB_MINOR_BIO) {
		return ENXIO;
	}
	lck_mtx_lock(&ob_lock);
	ob.open = false;
	ob.open_count = 0u;
	if (ob.auth_active) {
		need_cancel = ob.ready && ob.fp_bridge_ready;
	}
	ob_clear_active_auth_locked();
	wakeup(&ob.ring);
	lck_mtx_unlock(&ob_lock);

	if (need_cancel) {
		(void)oneios_bridge_send(ONEIOS_CH_BIOMETRIC, OB_BIO_AUTH_CANCEL, NULL, 0u);
	}
	return 0;
}

static int
ob_read(dev_t dev, struct uio *uio, int ioflag)
{
	struct ob_bio_event ev;
	int err;

	if (!oneios_bio_enabled() || minor(dev) != OB_MINOR_BIO) {
		return ENXIO;
	}
	if (!ob.ready) {
		return ENXIO;
	}
	if (uio == NULL || uio_resid(uio) < (user_ssize_t)sizeof(ev)) {
		return EINVAL;
	}

	lck_mtx_lock(&ob_lock);
	if (ob.reading) {
		lck_mtx_unlock(&ob_lock);
		return EBUSY;
	}
	ob.reading = true;
	while (ob.ring.count == 0u) {
		if (!ob.ready) {
			ob.reading = false;
			lck_mtx_unlock(&ob_lock);
			return ENXIO;
		}
		if (ioflag & IO_NDELAY) {
			ob.reading = false;
			lck_mtx_unlock(&ob_lock);
			return EAGAIN;
		}
		err = msleep(&ob.ring, &ob_lock, PZERO | PCATCH, "obiord", NULL);
		if (err != 0) {
			ob.reading = false;
			lck_mtx_unlock(&ob_lock);
			return err;
		}
	}
	ev = ob.ring.items[ob.ring.head];
	ob.ring.head = (ob.ring.head + 1u) % OB_RING_CAP;
	ob.ring.count--;
	ob.reading = false;
	lck_mtx_unlock(&ob_lock);

	err = uiomove((const char *)&ev, (int)sizeof(ev), uio);
	ob_wipe(&ev, sizeof(ev));
	return err;
}

static int
ob_write(dev_t dev, struct uio *uio, int ioflag __unused)
{
	struct ob_bio_cmd cmd;
	user_ssize_t resid;
	uint32_t expected;
	int in_len;
	int err;

	if (!oneios_bio_enabled() || minor(dev) != OB_MINOR_BIO) {
		return ENXIO;
	}
	if (!ob.ready) {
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
	err = ob_uio_copyin(&cmd, in_len, uio);
	if (err != 0) {
		ob_wipe(&cmd, sizeof(cmd));
		return err;
	}

	expected = ob_bio_cmd_expected_len(cmd.msg_type);
	if (expected == UINT32_MAX || cmd.payload_len != expected ||
	    (size_t)in_len < 8u + (size_t)expected) {
		ob_wipe(&cmd, sizeof(cmd));
		return EINVAL;
	}

	lck_mtx_lock(&ob_lock);
	if (!ob.ready) {
		lck_mtx_unlock(&ob_lock);
		ob_wipe(&cmd, sizeof(cmd));
		return ENXIO;
	}
	if (cmd.msg_type == OB_BIO_AUTH_START) {
		err = ob_send_auth_start_locked((const struct ob_bio_auth_start *)cmd.payload);
	} else {
		err = ob_send_simple_cmd_locked(cmd.msg_type);
	}
	lck_mtx_unlock(&ob_lock);
	ob_wipe(&cmd, sizeof(cmd));
	return err;
}

static int
ob_ioctl(dev_t dev, u_long cmd, caddr_t data, int flag __unused, struct proc *p __unused)
{
	int err;

	if (!oneios_bio_enabled() || minor(dev) != OB_MINOR_BIO) {
		return ENXIO;
	}
	lck_mtx_lock(&ob_lock);
	if (!ob.ready) {
		lck_mtx_unlock(&ob_lock);
		return ENXIO;
	}

	if (cmd == FIONREAD) {
		if (data == NULL) {
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		*(int *)data = (ob.ring.count > 0u) ? (int)sizeof(struct ob_bio_event) : 0;
		lck_mtx_unlock(&ob_lock);
		return 0;
	}
	if (cmd == FIONBIO) {
		lck_mtx_unlock(&ob_lock);
		return 0;
	}
	if (cmd == (u_long)OB_BIO_IOC_GET_STATE) {
		if (data == NULL) {
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		memcpy(data, &ob.state, sizeof(ob.state));
		lck_mtx_unlock(&ob_lock);
		return 0;
	}
	if (cmd == (u_long)OB_BIO_IOC_AUTH_START) {
		if (data == NULL) {
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		err = ob_send_auth_start_locked((const struct ob_bio_auth_start *)data);
		lck_mtx_unlock(&ob_lock);
		return err;
	}
	if (cmd == (u_long)OB_BIO_IOC_AUTH_CANCEL) {
		err = ob_send_simple_cmd_locked(OB_BIO_AUTH_CANCEL);
		lck_mtx_unlock(&ob_lock);
		return err;
	}
	if (cmd == (u_long)OB_BIO_IOC_FACE_MATCH) {
		struct ob_bio_face_match fm;
		bool armed;

		if (data == NULL) {
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		if (!oneios_bio_face_allowed()) {
			lck_mtx_unlock(&ob_lock);
			return EPERM;
		}
		memcpy(&fm, data, sizeof(fm));
		if (fm.score_milli == 0u || fm.score_milli > 1000u) {
			ob_wipe(&fm, sizeof(fm));
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		lck_mtx_unlock(&ob_lock);

		armed = oneios_acm_arm_biometry(fm.acm_ctx_id);
		ob_wipe(&fm, sizeof(fm));
		return armed ? 0 : EACCES;
	}
	if (cmd == (u_long)OB_BIO_IOC_GET_MODE) {
		uint32_t mode;
		if (data == NULL) {
			lck_mtx_unlock(&ob_lock);
			return EINVAL;
		}
		mode = ob.mode;
		memcpy(data, &mode, sizeof(mode));
		lck_mtx_unlock(&ob_lock);
		return 0;
	}

	lck_mtx_unlock(&ob_lock);
	return ENOTTY;
}

static int
ob_sysctl_mode SYSCTL_HANDLER_ARGS
{
	uint32_t mode;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	mode = oneios_bio_mode();
	return SYSCTL_OUT(req, &mode, sizeof(mode));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_bio_mode, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, ob_sysctl_mode, "IU", "OneiOS biometric mode (0=off, 1=auto, 2=fp-only, 3=face-only)");

static int
ob_sysctl_state SYSCTL_HANDLER_ARGS
{
	struct ob_bio_state snap;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (!oneios_bio_enabled()) {
		return ENOENT;
	}
	lck_mtx_lock(&ob_lock);
	if (!ob.ready) {
		lck_mtx_unlock(&ob_lock);
		return ENOENT;
	}
	snap = ob.state;
	lck_mtx_unlock(&ob_lock);
	return SYSCTL_OUT(req, &snap, sizeof(snap));
}

SYSCTL_PROC(_kern, OID_AUTO, oneios_bio_state, CTLTYPE_STRUCT | CTLFLAG_RD | CTLFLAG_ANYBODY,
    NULL, 0, ob_sysctl_state, "S,ob_bio_state", "OneiOS biometric sensor state (zero PII)");

static const struct cdevsw ob_cdevsw = {
	.d_open = ob_open,
	.d_close = ob_close,
	.d_read = ob_read,
	.d_write = ob_write,
	.d_ioctl = ob_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

void
oneios_bio_start(void)
{
	static bool tried;
	uint32_t mode;
	bool fp_allowed;
	bool face_allowed;
	bool bridge_has_bio;
	int major;

	if (tried) {
		return;
	}
	tried = true;

	mode = oneios_bio_mode();
	if (mode == OB_BIO_MODE_OFF) {
		printf("ONEIOS BIO: off (opt-in oneios-bio=0)\n");
		return;
	}

	fp_allowed = (mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FP_ONLY);
	face_allowed = (mode == OB_BIO_MODE_AUTO || mode == OB_BIO_MODE_FACE_ONLY);
	bridge_has_bio = oneios_bridge_ready() &&
	    ((oneios_bridge_channels() & (1u << ONEIOS_CH_BIOMETRIC)) != 0u);

	if (fp_allowed && !bridge_has_bio && !face_allowed) {
		printf("ONEIOS BIO: off: host does not serve OB_CH_BIOMETRIC\n");
		return;
	}

	lck_mtx_lock(&ob_lock);
	memset(&ob, 0, sizeof(ob));
	ob.mode = mode;
	ob.fp_bridge_ready = fp_allowed && bridge_has_bio;
	ob.state.version = OB_BIO_PROTO_VERSION;
	ob.state.available = (ob.fp_bridge_ready || face_allowed) ? 1u : 0u;
	ob.state.sensor_type = ob.fp_bridge_ready
	    ? OB_BIO_SENSOR_ULTRASONIC_FP
	    : (face_allowed ? OB_BIO_SENSOR_FACE : OB_BIO_SENSOR_NONE);
	ob.ready = true;
	lck_mtx_unlock(&ob_lock);

	major = cdevsw_add(-1, &ob_cdevsw);
	if (major >= 0) {
		ob.node = devfs_make_node(makedev(major, OB_MINOR_BIO), DEVFS_CHAR,
		    UID_ROOT, GID_WHEEL, 0666, "oneios-bio");
	}
	if (!ob.node) {
		printf("ONEIOS BIO: /dev/oneios-bio registration failed\n");
		lck_mtx_lock(&ob_lock);
		ob.ready = false;
		ob.fp_bridge_ready = false;
		lck_mtx_unlock(&ob_lock);
		return;
	}

	if (ob.fp_bridge_ready) {
		oneios_bridge_listen(ONEIOS_CH_BIOMETRIC, oneios_bio_rx, NULL);
		(void)oneios_bridge_send(ONEIOS_CH_BIOMETRIC, OB_BIO_QUERY, NULL, 0u);
		(void)oneios_bridge_send(ONEIOS_CH_BIOMETRIC, OB_BIO_ENUMERATE, NULL, 0u);
	}
	printf("ONEIOS BIO: on (mode=%u, fp_bridge=%u): /dev/oneios-bio ready\n",
	    mode, ob.fp_bridge_ready ? 1u : 0u);
}
