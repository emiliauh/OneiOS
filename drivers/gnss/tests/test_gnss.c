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
#include <sys/uio.h>
#include <miscfs/devfs/devfs.h>
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#ifndef IO_NDELAY
#define IO_NDELAY 0x04
#endif

#include "oneios_bridge.h"
#include "oneios_gnss_proto.h"

void oneios_gnss_start(void);
void oneios_gnss_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);
int oneios_gnss_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts);
int oneios_gnss_test_uiomove_in(void *dst, int n, struct uio *uio);

struct sent_msg {
	uint16_t channel;
	uint16_t type;
	uint32_t length;
	uint8_t payload[64];
};

static bool g_bridge_ready = true;
static uint32_t g_bridge_channels = (1u << OB_CH_GNSS);
static int g_has_bootarg = 0;
static uint32_t g_bootarg_gnss = 1;
static int g_cdevsw_major = 47;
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
static struct ob_gnss_fix g_msleep_fix;
static int g_msleep_err = 0;

bool oneios_bridge_ready(void) { return g_bridge_ready; }
uint32_t oneios_bridge_channels(void) { return g_bridge_channels; }
void oneios_bridge_listen(uint16_t channel, oneios_bridge_handler fn, void *context)
{
	assert(channel == ONEIOS_CH_GNSS);
	g_rx_fn = fn;
	g_rx_ctx = context;
}

int oneios_bridge_send(uint16_t channel, uint16_t type, const void *payload, uint32_t length)
{
	if (g_send_err != 0) {
		return g_send_err;
	}
	assert(channel == ONEIOS_CH_GNSS);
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
	if (strcmp(arg_string, "oneios-gnss") == 0 && g_has_bootarg &&
	    max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = g_bootarg_gnss;
		return true;
	}
	return false;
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

int oneios_gnss_test_uiomove_in(void *dst, int n, struct uio *uio)
{
	assert(uio != NULL && n >= 0 && (size_t)n <= uio->resid);
	memcpy(dst, (const uint8_t *)uio->buf + uio->offset, (size_t)n);
	uio->offset += (size_t)n;
	uio->resid -= (size_t)n;
	return 0;
}

void oneios_gnss_test_wakeup(void *chan)
{
	(void)chan;
	g_wakeup_calls++;
}

int oneios_gnss_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts)
{
	(void)chan;
	(void)mtx;
	(void)pri;
	(void)ts;
	assert(wmesg != NULL && strcmp(wmesg, "ognssrd") == 0);
	int call = g_msleep_calls++;
	if (g_msleep_err != 0) {
		return g_msleep_err;
	}
	if (call == g_msleep_inject_on_call) {
		assert(g_rx_fn != NULL);
		g_rx_fn(g_rx_ctx, OB_GNSS_FIX, (const uint8_t *)&g_msleep_fix, sizeof(g_msleep_fix));
		return 0;
	}
	return EINTR;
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
	assert(OB_CH_GNSS == 10);
	assert(OB_CH_COUNT == 12);
	assert(sizeof(struct ob_gnss_start) == 8);
	assert(sizeof(struct ob_gnss_state) == 16);
	assert(sizeof(struct ob_gnss_fix) == 80);
	assert(sizeof(struct ob_gnss_dev_event) == 88);
	assert(sizeof(struct ob_gnss_dev_cmd) == 16);
#ifdef __APPLE__
	assert(OB_GNSS_IOC_START == (uint32_t)_IOW('G', 1, struct ob_gnss_start));
	assert(OB_GNSS_IOC_STOP == (uint32_t)_IO('G', 2));
	assert(OB_GNSS_IOC_QUERY == (uint32_t)_IO('G', 3));
	assert(OB_GNSS_IOC_GET_STATE == (uint32_t)_IOR('G', 4, struct ob_gnss_state));
#endif
}

static void case_bootarg_off(void)
{
	g_has_bootarg = 1;
	g_bootarg_gnss = 0;
	oneios_gnss_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);
}

static void case_channel_absent(void)
{
	g_bridge_channels = (1u << OB_CH_CELL);
	oneios_gnss_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);

	g_bridge_ready = false;
	g_bridge_channels = (1u << OB_CH_GNSS);
	oneios_gnss_start();
	assert(!g_cdevsw_added && g_devfs_nodes == 0 && g_rx_fn == NULL && g_sent_count == 0);
}

static void case_start_rx_read_write_ioctl_autostop(void)
{
	struct proc p = { 0 };
	dev_t dev = makedev(g_cdevsw_major, 0);

	oneios_gnss_start();
	assert(g_cdevsw_added);
	assert(g_devfs_nodes == 1);
	assert(g_last_perms == 0666);
	assert(strcmp(g_last_devname, "oneios-gnss") == 0);
	assert(g_registered_cdevsw.d_select != NULL);
	assert(g_registered_cdevsw.d_select(dev, FREAD, NULL, &p) == 0);
	assert(g_rx_fn != NULL);
	assert(g_sent_count == 1 && g_sent[0].type == OB_GNSS_QUERY && g_sent[0].length == 0);

	assert(g_registered_cdevsw.d_open(makedev(g_cdevsw_major, 1), FREAD, 0, &p) == ENXIO);
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);

	/* Non-blocking read on empty ring -> EWOULDBLOCK. */
	struct ob_gnss_dev_event ev;
	struct uio r_uio = { &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == EWOULDBLOCK);

	/* Too-small read buffer -> EINVAL. */
	r_uio.resid = sizeof(ev) - 1;
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == EINVAL);

	/* Write OB_GNSS_START (16 B) -> forwards 8-byte ob_gnss_start over OB_CH_GNSS. */
	struct ob_gnss_start start_cfg = { .min_interval_ms = 1000u, .mode = OB_GNSS_MODE_MS_BASED };
	struct ob_gnss_dev_cmd wcmd;
	memset(&wcmd, 0, sizeof(wcmd));
	wcmd.msg_type = OB_GNSS_START;
	wcmd.payload_len = sizeof(start_cfg);
	memcpy(wcmd.payload, &start_cfg, sizeof(start_cfg));
	struct uio w_uio = { &wcmd, sizeof(wcmd), 0 };
	assert(g_registered_cdevsw.d_write(dev, &w_uio, 0) == 0);
	assert(g_sent_count == 2 && g_sent[1].type == OB_GNSS_START && g_sent[1].length == 8);
	struct ob_gnss_start echoed;
	memcpy(&echoed, g_sent[1].payload, sizeof(echoed));
	assert(echoed.min_interval_ms == 1000u && echoed.mode == OB_GNSS_MODE_MS_BASED);

	/* Reject bad write payload sizes / unknown cmd. */
	wcmd.msg_type = OB_GNSS_FIX;
	w_uio = (struct uio){ &wcmd, sizeof(wcmd), 0 };
	assert(g_registered_cdevsw.d_write(dev, &w_uio, 0) == EINVAL);

	/* Deliver OB_GNSS_STATE and read via FIONREAD + OB_GNSS_IOC_GET_STATE + read(). */
	struct ob_gnss_state st = {
		.version = OB_GNSS_PROTO_VERSION,
		.flags = OB_GNSS_STATE_AVAILABLE | OB_GNSS_STATE_RUNNING,
		.status = 3u,
		.capabilities = 0x1ffu,
	};
	g_rx_fn(g_rx_ctx, OB_GNSS_STATE, (const uint8_t *)&st, sizeof(st));
	assert(g_wakeup_calls == 1);

	int avail = 0;
	assert(g_registered_cdevsw.d_ioctl(dev, FIONREAD, (caddr_t)&avail, 0, &p) == 0);
	assert(avail == (int)sizeof(struct ob_gnss_dev_event));

	struct ob_gnss_state st_out = { 0 };
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_GNSS_IOC_GET_STATE, (caddr_t)&st_out, 0, &p) == 0);
	assert(memcmp(&st, &st_out, sizeof(st)) == 0);

	r_uio = (struct uio){ &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == 0);
	assert(ev.msg_type == OB_GNSS_STATE && ev.payload_len == sizeof(st));
	assert(memcmp(ev.payload, &st, sizeof(st)) == 0);

	/* Blocking read() sleeps in msleep("ognssrd") and wakes on OB_GNSS_FIX arrival. */
	memset(&g_msleep_fix, 0, sizeof(g_msleep_fix));
	g_msleep_fix.version = OB_GNSS_PROTO_VERSION;
	g_msleep_fix.seq = 7u;
	g_msleep_fix.flags = OB_GNSS_FIX_HAS_LAT_LONG | OB_GNSS_FIX_HAS_ALTITUDE | OB_GNSS_FIX_HAS_HORIZONTAL_ACC;
	g_msleep_fix.sv_used = 12u;
	g_msleep_fix.sv_total = 28u;
	g_msleep_fix.timestamp_ms = 1796745600000LL;
	g_msleep_fix.elapsed_ns = 123456789LL;
	g_msleep_fix.lat_deg = 37.334606;
	g_msleep_fix.lon_deg = -122.009102;
	g_msleep_fix.alt_m = 18.5;
	g_msleep_fix.h_acc_m = 4.2f;
	g_msleep_inject_on_call = 0;

	r_uio = (struct uio){ &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, 0) == 0);
	assert(g_msleep_calls == 1);
	assert(ev.msg_type == OB_GNSS_FIX && ev.payload_len == sizeof(struct ob_gnss_fix));
	assert(memcmp(ev.payload, &g_msleep_fix, sizeof(g_msleep_fix)) == 0);

	/* Ring overflow (>32 queued events) drops oldest cleanly and keeps latest fix. */
	for (uint32_t i = 0; i < 40u; ++i) {
		g_msleep_fix.seq = 100u + i;
		g_rx_fn(g_rx_ctx, OB_GNSS_FIX, (const uint8_t *)&g_msleep_fix, sizeof(g_msleep_fix));
	}
	for (uint32_t i = 0; i < 32u; ++i) {
		r_uio = (struct uio){ &ev, sizeof(ev), 0 };
		assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == 0);
		struct ob_gnss_fix got;
		memcpy(&got, ev.payload, sizeof(got));
		assert(got.seq == 108u + i);
	}
	r_uio = (struct uio){ &ev, sizeof(ev), 0 };
	assert(g_registered_cdevsw.d_read(dev, &r_uio, IO_NDELAY) == EWOULDBLOCK);

	/* Last-fd close automatically sends OB_GNSS_STOP once while started. */
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
	assert(g_sent_count == 3 && g_sent[2].type == OB_GNSS_STOP && g_sent[2].length == 0);

	/* Stopping via ioctl and closing while stopped must not send duplicate STOP. */
	assert(g_registered_cdevsw.d_open(dev, FREAD | FWRITE, 0, &p) == 0);
	struct ob_gnss_start start2 = { .min_interval_ms = 500u, .mode = OB_GNSS_MODE_MS_BASED };
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_GNSS_IOC_START, (caddr_t)&start2, 0, &p) == 0);
	assert(g_sent_count == 4 && g_sent[3].type == OB_GNSS_START);
	assert(g_registered_cdevsw.d_ioctl(dev, (u_long)OB_GNSS_IOC_STOP, NULL, 0, &p) == 0);
	assert(g_sent_count == 5 && g_sent[4].type == OB_GNSS_STOP);
	assert(g_registered_cdevsw.d_close(dev, 0, 0, &p) == 0);
	assert(g_sent_count == 5);
}

int main(void)
{
	run_case(case_wire_layout);
	run_case(case_bootarg_off);
	run_case(case_channel_absent);
	run_case(case_start_rx_read_write_ioctl_autostop);
	return 0;
}
