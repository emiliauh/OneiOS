/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for drivers/biometric/oneios_bio_proto.h and drivers/biometric/OneiOSBio.c.
 * Run via: drivers/biometric/tests/host.sh
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/ioctl.h>
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#ifndef IO_NDELAY
#define IO_NDELAY 0x04
#endif

#include "oneios_bridge.h"
#include "oneios_bio_proto.h"

void oneios_bio_start(void);
void oneios_bio_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);
bool oneios_bio_enabled(void);
uint32_t oneios_bio_mode(void);
bool oneios_bio_fp_allowed(void);
bool oneios_bio_face_allowed(void);
int oneios_bio_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts);
int oneios_bio_test_uiomove_in(void *dst, int n, struct uio *uio);
extern int (*oneios_test_sysctl_oneios_bio_mode)(struct sysctl_oid *, void *, int, struct sysctl_req *);
extern int (*oneios_test_sysctl_oneios_bio_state)(struct sysctl_oid *, void *, int, struct sysctl_req *);

struct sent_msg {
	uint16_t channel;
	uint16_t type;
	uint32_t length;
	uint8_t payload[64];
};

static bool g_bridge_ready = true;
static uint32_t g_bridge_channels = (1u << ONEIOS_CH_BIOMETRIC);
static int g_has_bootarg = 0;
static uint32_t g_bootarg_bio = 0;
static int g_has_mode_bootarg = 0;
static uint32_t g_bootarg_bio_mode = 0;
static bool g_dt_bio = false;
static int g_cdevsw_major = 49;
static struct cdevsw g_registered_cdevsw;
static bool g_cdevsw_added = false;
static int g_devfs_nodes = 0;
static int g_last_perms = -1;
static char g_last_devname[64];
static oneios_bridge_handler g_rx_fn = NULL;
static void *g_rx_ctx = NULL;

static struct sent_msg g_sent[32];
static size_t g_sent_count = 0;
static int g_send_err = 0;

static int g_msleep_calls = 0;
static int g_wakeup_calls = 0;
static int g_msleep_inject_on_call = -1;
static struct ob_bio_match_ok g_msleep_match_ok;
static int g_msleep_err = 0;

static int g_acm_arm_calls = 0;
static bool g_acm_arm_ret = true;
static uint8_t g_acm_last_ctx[16];
static int g_acm_arm_wakeup_snapshot = -1;

bool oneios_bridge_ready(void) { return g_bridge_ready; }
uint32_t oneios_bridge_channels(void) { return g_bridge_channels; }
void oneios_bridge_listen(uint16_t channel, oneios_bridge_handler fn, void *context)
{
	assert(channel == ONEIOS_CH_BIOMETRIC);
	g_rx_fn = fn;
	g_rx_ctx = context;
}

int oneios_bridge_send(uint16_t channel, uint16_t type, const void *payload, uint32_t length)
{
	if (g_send_err != 0) {
		return g_send_err;
	}
	assert(channel == ONEIOS_CH_BIOMETRIC);
	assert(g_sent_count < sizeof(g_sent) / sizeof(g_sent[0]));
	struct sent_msg *m = &g_sent[g_sent_count++];
	m->channel = channel;
	m->type = type;
	m->length = length;
	if (length > 0 && payload != NULL) {
		assert(length <= sizeof(m->payload));
		memcpy(m->payload, payload, length);
	}
	return 0;
}

bool PE_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_len)
{
	if (strcmp(arg_string, "oneios-bio") == 0 && g_has_bootarg &&
	    max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = g_bootarg_bio;
		return true;
	}
	if (strcmp(arg_string, "oneios-bio-mode") == 0 && g_has_mode_bootarg &&
	    max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = g_bootarg_bio_mode;
		return true;
	}
	return false;
}

bool oneios_dt_xnuhost_flag(const char *prop)
{
	if (prop != NULL && strcmp(prop, "bio") == 0) {
		return g_dt_bio;
	}
	return false;
}

bool oneios_acm_arm_biometry(const uint8_t *ctx_id)
{
	g_acm_arm_calls++;
	g_acm_arm_wakeup_snapshot = g_wakeup_calls;
	if (ctx_id != NULL) {
		memcpy(g_acm_last_ctx, ctx_id, sizeof(g_acm_last_ctx));
	} else {
		memset(g_acm_last_ctx, 0, sizeof(g_acm_last_ctx));
	}
	return g_acm_arm_ret;
}

int cdevsw_add(int index, const struct cdevsw *csw)
{
	(void)index;
	g_registered_cdevsw = *csw;
	g_cdevsw_added = true;
	return g_cdevsw_major;
}

void *devfs_make_node(dev_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt, ...)
{
	(void)dev;
	(void)chrblk;
	(void)uid;
	(void)gid;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(g_last_devname, sizeof(g_last_devname), fmt, ap);
	va_end(ap);
	g_last_perms = perms;
	g_devfs_nodes++;
	return &g_registered_cdevsw;
}

int uiomove(const char *cp, int n, struct uio *uio)
{
	assert(uio != NULL && n >= 0 && (size_t)n <= uio->resid);
	memcpy((uint8_t *)uio->buf + uio->offset, cp, (size_t)n);
	uio->offset += (size_t)n;
	uio->resid -= (size_t)n;
	return 0;
}

int oneios_bio_test_uiomove_in(void *dst, int n, struct uio *uio)
{
	assert(uio != NULL && n >= 0 && (size_t)n <= uio->resid);
	memcpy(dst, (const uint8_t *)uio->buf + uio->offset, (size_t)n);
	uio->offset += (size_t)n;
	uio->resid -= (size_t)n;
	return 0;
}

void oneios_bio_test_wakeup(void *chan)
{
	(void)chan;
	g_wakeup_calls++;
}

int oneios_bio_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts)
{
	(void)chan;
	(void)mtx;
	(void)pri;
	(void)ts;
	assert(wmesg != NULL && strcmp(wmesg, "obiord") == 0);
	int call = g_msleep_calls++;
	if (g_msleep_err != 0) {
		return g_msleep_err;
	}
	if (call == g_msleep_inject_on_call) {
		assert(g_rx_fn != NULL);
		g_rx_fn(g_rx_ctx, OB_BIO_MATCH_OK, (const uint8_t *)&g_msleep_match_ok,
		    sizeof(g_msleep_match_ok));
		return 0;
	}
	return EINTR;
}

int oneios_bio_test_sysctl_out(struct sysctl_req *req, const void *p, size_t l)
{
	if (req == NULL || req->buf == NULL || req->cap < l) {
		return ENOMEM;
	}
	memcpy(req->buf, p, l);
	req->written = l;
	return 0;
}

static void run_case(void (*fn)(void))
{
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		fn();
		_exit(0);
	}
	int st = 0;
	assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void case_wire_layout(void)
{
	assert(ONEIOS_CH_BIOMETRIC == 11);
	assert(sizeof(struct ob_bio_auth_start) == 24);
	assert(sizeof(struct ob_bio_state) == 20);
	assert(sizeof(struct ob_bio_acquired) == 12);
	assert(sizeof(struct ob_bio_match_ok) == 16);
	assert(sizeof(struct ob_bio_match_fail) == 16);
	assert(sizeof(struct ob_bio_lockout) == 12);
	assert(sizeof(struct ob_bio_error) == 12);
	assert(sizeof(struct ob_bio_face_match) == 28);
	assert(sizeof(struct ob_bio_event) == 32);
	assert(sizeof(struct ob_bio_cmd) == 32);
#ifdef __APPLE__
	assert(OB_BIO_IOC_GET_STATE == (uint32_t)_IOR('B', 1, struct ob_bio_state));
	assert(OB_BIO_IOC_AUTH_START == (uint32_t)_IOW('B', 2, struct ob_bio_auth_start));
	assert(OB_BIO_IOC_AUTH_CANCEL == (uint32_t)_IO('B', 3));
	assert(OB_BIO_IOC_FACE_MATCH == (uint32_t)_IOW('B', 4, struct ob_bio_face_match));
	assert(OB_BIO_IOC_GET_MODE == (uint32_t)_IOR('B', 5, uint32_t));
#endif
}

static void case_default_off_and_inert_guard(void)
{
	/* Default unset (no boot-arg, no DT): strictly off and inert. */
	assert(!oneios_bio_enabled());
	assert(oneios_bio_mode() == OB_BIO_MODE_OFF);
	assert(!oneios_bio_fp_allowed());
	assert(!oneios_bio_face_allowed());
	oneios_bio_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);

	/* Calling RX hook while disabled must be a safe no-op. */
	struct ob_bio_match_ok ok = { .op_id = 9, .enrollment_id = 1, .flags = 0, .seq = 1 };
	oneios_bio_rx(NULL, OB_BIO_MATCH_OK, (const uint8_t *)&ok, sizeof(ok));
	assert(g_acm_arm_calls == 0 && g_wakeup_calls == 0);

	/* Sysctls when disabled: mode=0, state=ENOENT. */
	uint32_t mode = 99;
	struct sysctl_req mreq = { &mode, sizeof(mode), 0 };
	assert(oneios_test_sysctl_oneios_bio_mode(NULL, NULL, 0, &mreq) == 0);
	assert(mode == OB_BIO_MODE_OFF);

	struct ob_bio_state st;
	struct sysctl_req sreq = { &st, sizeof(st), 0 };
	assert(oneios_test_sysctl_oneios_bio_state(NULL, NULL, 0, &sreq) == ENOENT);
}

static void case_bootarg_zero_overrides_dt(void)
{
	g_dt_bio = true;
	g_has_bootarg = 1;
	g_bootarg_bio = 0;
	assert(!oneios_bio_enabled());
	oneios_bio_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);
}

static void case_fp_only_channel_absent(void)
{
	g_has_bootarg = 1;
	g_bootarg_bio = OB_BIO_MODE_FP_ONLY;
	g_bridge_channels = (1u << OB_CH_GNSS);
	oneios_bio_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);
}

static void case_dt_enable_and_auth_lifecycle(void)
{
	struct proc p = { 0 };
	dev_t dev = makedev(g_cdevsw_major, 0);

	/* Enable via DT /chosen/xnuhost/bio == 1. */
	g_dt_bio = true;
	oneios_bio_start();
	assert(oneios_bio_enabled());
	assert(oneios_bio_mode() == OB_BIO_MODE_AUTO);
	assert(g_cdevsw_added && g_devfs_nodes == 1);
	assert(g_last_perms == 0666);
	assert(strcmp(g_last_devname, "oneios-bio") == 0);
	assert(g_registered_cdevsw.d_select != NULL);
	assert(g_registered_cdevsw.d_select(dev, FREAD, NULL, &p) == 0);
	assert(g_rx_fn != NULL);
	assert(g_sent_count == 2);
	assert(g_sent[0].type == OB_BIO_QUERY && g_sent[0].length == 0);
	assert(g_sent[1].type == OB_BIO_ENUMERATE && g_sent[1].length == 0);

	assert(g_registered_cdevsw.d_open(makedev(g_cdevsw_major, 1), FREAD, 0, &p) == ENXIO);
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);

	/* OB_BIO_IOC_GET_MODE and sysctl kern.oneios_bio_mode. */
	uint32_t mode = 0;
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_GET_MODE, (caddr_t)&mode, 0, &p) == 0);
	assert(mode == OB_BIO_MODE_AUTO);
	uint32_t sys_mode = 0;
	struct sysctl_req mreq = { &sys_mode, sizeof(sys_mode), 0 };
	assert(oneios_test_sysctl_oneios_bio_mode(NULL, NULL, 0, &mreq) == 0);
	assert(sys_mode == OB_BIO_MODE_AUTO);

	/* Non-blocking read on empty ring -> EAGAIN; too-small buffer -> EINVAL. */
	struct ob_bio_event ev;
	struct uio r_uio = { &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == EAGAIN);
	r_uio.resid = sizeof(ev) - 1;
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == EINVAL);

	/* Host delivers OB_BIO_STATE -> updates kern.oneios_bio_state + OB_BIO_IOC_GET_STATE + read(). */
	struct ob_bio_state st = {
		.version = OB_BIO_PROTO_VERSION,
		.available = 1u,
		.sensor_type = OB_BIO_SENSOR_ULTRASONIC_FP,
		.enrolled_count = 2u,
		.lockout_state = OB_BIO_LOCKOUT_NONE,
		.active = 0u,
		.pad = 0u,
		.sensor_id = 0u,
		.lockout_ms = 0u,
		.seq = 1u,
	};
	g_rx_fn(g_rx_ctx, OB_BIO_STATE, (const uint8_t *)&st, sizeof(st));
	assert(g_wakeup_calls == 1);

	struct ob_bio_state st_out = { 0 };
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_GET_STATE, (caddr_t)&st_out, 0, &p) == 0);
	assert(memcmp(&st, &st_out, sizeof(st)) == 0);

	struct ob_bio_state sys_st = { 0 };
	struct sysctl_req sreq = { &sys_st, sizeof(sys_st), 0 };
	assert(oneios_test_sysctl_oneios_bio_state(NULL, NULL, 0, &sreq) == 0);
	assert(memcmp(&st, &sys_st, sizeof(st)) == 0);

	int avail = 0;
	assert(g_registered_cdevsw.d_ioctl(dev, FIONREAD, (caddr_t)&avail, 0, &p) == 0);
	assert(avail == (int)sizeof(struct ob_bio_event));

	r_uio = (struct uio){ &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == 0);
	assert(ev.msg_type == OB_BIO_STATE && ev.payload_len == sizeof(st));
	assert(memcmp(ev.payload, &st, sizeof(st)) == 0);

	/* OB_BIO_IOC_AUTH_START stores active ACM ctx and forwards over OB_CH_BIOMETRIC. */
	const uint8_t ctx_id[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
	};
	struct ob_bio_auth_start start_req = {
		.op_id = 42u,
		.purpose = OB_BIO_PURPOSE_UNLOCK,
		.flags = 0u,
		.pad = 0u,
	};
	memcpy(start_req.acm_ctx_id, ctx_id, sizeof(ctx_id));
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_AUTH_START, (caddr_t)&start_req, 0, &p) == 0);
	assert(g_sent_count == 3 && g_sent[2].type == OB_BIO_AUTH_START && g_sent[2].length == 24);
	struct ob_bio_auth_start echoed;
	memcpy(&echoed, g_sent[2].payload, sizeof(echoed));
	assert(echoed.op_id == 42u && memcmp(echoed.acm_ctx_id, ctx_id, 16) == 0);

	/* Blocking read sleeps in msleep("obiord") and wakes on OB_BIO_MATCH_OK; ACM MUST arm BEFORE wakeup. */
	memset(&g_msleep_match_ok, 0, sizeof(g_msleep_match_ok));
	g_msleep_match_ok.op_id = 42u;
	g_msleep_match_ok.enrollment_id = 7;
	g_msleep_match_ok.flags = OB_BIO_MATCH_FLAG_HAS_HAT;
	g_msleep_match_ok.seq = 2u;
	g_msleep_inject_on_call = 0;

	int wakeups_before_match = g_wakeup_calls;
	r_uio = (struct uio){ &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == 0);
	assert(g_msleep_calls == 1);
	assert(g_acm_arm_calls == 1);
	assert(memcmp(g_acm_last_ctx, ctx_id, 16) == 0);
	assert(g_acm_arm_wakeup_snapshot == wakeups_before_match);
	assert(g_wakeup_calls == wakeups_before_match + 1);
	assert(ev.msg_type == OB_BIO_MATCH_OK && ev.payload_len == sizeof(struct ob_bio_match_ok));
	struct ob_bio_match_ok got_ok;
	memcpy(&got_ok, ev.payload, sizeof(got_ok));
	assert(got_ok.op_id == 42u);
	assert((got_ok.flags & OB_BIO_MATCH_FLAG_ACM_ARMED) != 0u);
	assert((got_ok.flags & OB_BIO_MATCH_FLAG_HAS_HAT) != 0u);

	/* Closing when idle must not send AUTH_CANCEL; closing while armed sends AUTH_CANCEL. */
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
	assert(g_sent_count == 3);

	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);
	start_req.op_id = 43u;
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_AUTH_START, (caddr_t)&start_req, 0, &p) == 0);
	assert(g_sent_count == 4);
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
	assert(g_sent_count == 5 && g_sent[4].type == OB_BIO_AUTH_CANCEL && g_sent[4].length == 0);

	/* Explicit cancel via ioctl followed by close must not send duplicate cancel. */
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);
	start_req.op_id = 44u;
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_AUTH_START, (caddr_t)&start_req, 0, &p) == 0);
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_AUTH_CANCEL, NULL, 0, &p) == 0);
	assert(g_sent_count == 7 && g_sent[6].type == OB_BIO_AUTH_CANCEL);
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
	assert(g_sent_count == 7);
}

static void case_ring_overflow_and_write_cmds(void)
{
	struct proc p = { 0 };
	dev_t dev = makedev(g_cdevsw_major, 0);

	g_has_bootarg = 1;
	g_bootarg_bio = OB_BIO_MODE_AUTO;
	oneios_bio_start();
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);

	/* Write() command path: OB_BIO_AUTH_START, OB_BIO_ENUMERATE, and invalid payload rejection. */
	struct ob_bio_cmd wcmd;
	memset(&wcmd, 0, sizeof(wcmd));
	struct ob_bio_auth_start start_req = { .op_id = 77u, .purpose = OB_BIO_PURPOSE_KEYCHAIN };
	wcmd.msg_type = OB_BIO_AUTH_START;
	wcmd.payload_len = sizeof(start_req);
	memcpy(wcmd.payload, &start_req, sizeof(start_req));
	struct uio w_uio = { &wcmd, sizeof(wcmd), 0 };
	assert(g_registered_cdevsw.d_write(dev, &w_uio, 0) == 0);
	assert(g_sent_count == 3 && g_sent[2].type == OB_BIO_AUTH_START);

	memset(&wcmd, 0, sizeof(wcmd));
	wcmd.msg_type = OB_BIO_MATCH_OK; /* host->guest msg rejected in write() */
	w_uio = (struct uio){ &wcmd, sizeof(wcmd), 0 };
	assert(g_registered_cdevsw.d_write(dev, &w_uio, 0) == EINVAL);

	/* Ring overflow (>32 queued events) drops oldest cleanly and keeps latest 32. */
	for (uint32_t i = 0; i < 40u; ++i) {
		struct ob_bio_acquired acq = { .info = 1, .vendor_code = (int32_t)i, .op_id = 77u };
		g_rx_fn(g_rx_ctx, OB_BIO_ACQUIRED, (const uint8_t *)&acq, sizeof(acq));
	}
	for (uint32_t i = 0; i < 32u; ++i) {
		struct ob_bio_event ev;
		struct uio r_uio = { &ev, sizeof(ev), 0 };
		assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == 0);
		assert(ev.msg_type == OB_BIO_ACQUIRED && ev.payload_len == sizeof(struct ob_bio_acquired));
		struct ob_bio_acquired got;
		memcpy(&got, ev.payload, sizeof(got));
		assert(got.vendor_code == (int32_t)(8u + i));
	}
	struct ob_bio_event ev;
	struct uio r_uio = { &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == EAGAIN);

	/* OB_BIO_LOCKOUT clears active auth state. */
	struct ob_bio_lockout lo = { .permanent = 0u, .duration_ms = 30000u, .seq = 5u };
	g_rx_fn(g_rx_ctx, OB_BIO_LOCKOUT, (const uint8_t *)&lo, sizeof(lo));
	struct ob_bio_state st_out = { 0 };
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_GET_STATE, (caddr_t)&st_out, 0, &p) == 0);
	assert(st_out.active == 0u && st_out.lockout_state == OB_BIO_LOCKOUT_TIMED && st_out.lockout_ms == 30000u);

	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
}

static void case_face_match_mode_gating(void)
{
	struct proc p = { 0 };
	dev_t dev = makedev(g_cdevsw_major, 0);

	/* Mode 3 (face-only): face match arms ACM; fingerprint auth start returns ENODEV. */
	g_has_bootarg = 1;
	g_bootarg_bio = OB_BIO_MODE_FACE_ONLY;
	g_bridge_channels = 0u; /* no OB_CH_BIOMETRIC needed for face-only */
	oneios_bio_start();
	assert(g_devfs_nodes == 1);
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);

	struct ob_bio_face_match fm = {
		.acm_ctx_id = { 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 },
		.op_id = 99u,
		.score_milli = 920u,
		.purpose = OB_BIO_PURPOSE_UNLOCK,
	};
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_FACE_MATCH, (caddr_t)&fm, 0, &p) == 0);
	assert(g_acm_arm_calls == 1);
	assert(memcmp(g_acm_last_ctx, fm.acm_ctx_id, 16) == 0);

	/* Invalid score_milli rejected. */
	fm.score_milli = 0u;
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_FACE_MATCH, (caddr_t)&fm, 0, &p) == EINVAL);
	fm.score_milli = 1001u;
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_FACE_MATCH, (caddr_t)&fm, 0, &p) == EINVAL);

	/* Fingerprint AUTH_START refused in face-only mode. */
	struct ob_bio_auth_start fp_req = { .op_id = 1u, .purpose = OB_BIO_PURPOSE_UNLOCK };
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_AUTH_START, (caddr_t)&fp_req, 0, &p) == ENODEV);
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
}

static void case_fp_only_blocks_face_match(void)
{
	struct proc p = { 0 };
	dev_t dev = makedev(g_cdevsw_major, 0);

	g_has_bootarg = 1;
	g_bootarg_bio = OB_BIO_MODE_FP_ONLY;
	g_bridge_channels = (1u << ONEIOS_CH_BIOMETRIC);
	oneios_bio_start();
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);

	struct ob_bio_face_match fm = {
		.acm_ctx_id = { 1, 2, 3, 4 },
		.op_id = 100u,
		.score_milli = 950u,
		.purpose = OB_BIO_PURPOSE_UNLOCK,
	};
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_BIO_IOC_FACE_MATCH, (caddr_t)&fm, 0, &p) == EPERM);
	assert(g_acm_arm_calls == 0);
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
}

int main(void)
{
	run_case(case_wire_layout);
	run_case(case_default_off_and_inert_guard);
	run_case(case_bootarg_zero_overrides_dt);
	run_case(case_fp_only_channel_absent);
	run_case(case_dt_enable_and_auth_lifecycle);
	run_case(case_ring_overflow_and_write_cmds);
	run_case(case_face_match_mode_gating);
	run_case(case_fp_only_blocks_face_match);
	return 0;
}
