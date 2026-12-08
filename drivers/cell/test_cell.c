/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for drivers/cell/oneios_cell_proto.h and drivers/cell/OneiOSCell.c.
 * Run via: drivers/cell/tests/host.sh
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sys/param.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_cell_proto.h"

/* Declarations exported by OneiOSCell.c and test-include/sys/sysctl.h */
void oneios_cell_start(void);
void oneios_cell_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);
bool oneios_cell_copy_state(struct ob_cell_state *out);
int oneios_cell_set_data_enabled(bool enabled);
extern int (*oneios_test_sysctl_oneios_cell_state)(struct sysctl_oid *, void *, int, struct sysctl_req *);
extern int (*oneios_test_sysctl_oneios_cell_data_enabled)(struct sysctl_oid *, void *, int, struct sysctl_req *);

/* Mock kernel/bridge environment controlled per forked test case. */
static uint32_t mock_boot_enabled = 1;
static bool mock_bridge_up = true;
static uint32_t mock_channels = (1u << ONEIOS_CH_CELL);
static int mock_bridge_calls = 0;
static int mock_queries_sent = 0;
static int mock_set_data_sent = 0;
static struct ob_cell_set_data mock_last_set_data;
static int mock_cdev_added = 0;
static int mock_devfs_mode = 0;
static char mock_devfs_name[64];
static const struct cdevsw *mock_cdev = NULL;
static oneios_bridge_handler mock_listener = NULL;
static void *mock_listener_ctx = NULL;

bool
PE_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_len)
{
	if (strcmp(arg_string, "oneios-cell") == 0 && max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = mock_boot_enabled;
		return true;
	}
	return false;
}

bool
oneios_bridge_ready(void)
{
	mock_bridge_calls++;
	return mock_bridge_up;
}

uint32_t
oneios_bridge_channels(void)
{
	mock_bridge_calls++;
	return mock_channels;
}

int
oneios_bridge_send(uint16_t channel, uint16_t type, const void *payload, uint32_t length)
{
	if (channel == ONEIOS_CH_CELL && type == OB_CELL_QUERY && length == 0) {
		mock_queries_sent++;
		return 0;
	}
	if (channel == ONEIOS_CH_CELL && type == OB_CELL_SET_DATA && payload != NULL &&
	    length == sizeof(struct ob_cell_set_data)) {
		memcpy(&mock_last_set_data, payload, sizeof(struct ob_cell_set_data));
		mock_set_data_sent++;
		return 0;
	}
	return -1;
}

void
oneios_bridge_listen(uint16_t channel, oneios_bridge_handler fn, void *context)
{
	if (channel == ONEIOS_CH_CELL) {
		mock_listener = fn;
		mock_listener_ctx = context;
	}
}

int
cdevsw_add(int index, const struct cdevsw *csw)
{
	(void)index;
	mock_cdev_added++;
	mock_cdev = csw;
	return 42;
}

void *
devfs_make_node(dev_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt, ...)
{
	(void)dev;
	(void)chrblk;
	(void)uid;
	(void)gid;
	mock_devfs_mode = perms;
	snprintf(mock_devfs_name, sizeof(mock_devfs_name), "%s", fmt);
	return (void *)0x1;
}

int
oneios_test_sysctl_out(struct sysctl_req *req, const void *p, size_t l)
{
	if (!req || !req->buf || req->cap < l) {
		return ENOMEM;
	}
	memcpy(req->buf, p, l);
	req->written = l;
	return 0;
}

int
uiomove(const char *cp, int n, struct uio *uio)
{
	if (!uio || !uio->buf || n < 0 || (size_t)n > uio->resid) {
		return EINVAL;
	}
	memcpy((uint8_t *)uio->buf + uio->offset, cp, (size_t)n);
	uio->offset += (size_t)n;
	uio->resid -= (size_t)n;
	return 0;
}

static void
test_proto_sanitize_and_wire(void)
{
	struct ob_cell_state st;
	struct ob_cell_state_v1 v1;
	uint8_t wire[sizeof(struct ob_cell_state)];
	struct ob_cell_state out;

	assert(sizeof(struct ob_cell_state_v1) == 52);
	assert(sizeof(struct ob_cell_state) == 84);
	assert(sizeof(struct ob_cell_set_data) == 8);
	assert(OB_CELL_FLAG_DATA_ENABLED == (1u << 8));
	assert(OB_CELL_IOC_SET_DATA == 0x80044301u);
	ob_cell_state_init(&st);
	assert(st.version == OB_CELL_PROTO_VERSION);
	assert(st.flags == OB_CELL_FLAG_DATA_ENABLED);
	assert(st.signal_dbm == OB_CELL_SIGNAL_UNKNOWN);

	/* Out-of-range fields are clamped and non-ASCII/tail garbage after NUL is scrubbed. */
	memset(st.operator_name, 0xaa, sizeof(st.operator_name));
	memcpy(st.operator_name, "Ex\x01Mo\xff", 6);
	st.operator_name[6] = '\0';
	memset(st.baseband_version, 0xbb, sizeof(st.baseband_version));
	memcpy(st.baseband_version, "S938USQUDDZJB,extra", 20);
	st.bars = 9;
	st.active_slot = 7;
	st.slot_count = 4;
	st.sim_state = 99;
	st.reg_state = 99;
	st.rat = 99;
	st.signal_dbm = 10; /* invalid dBm -> unknown */
	st.version = 999;   /* wrong version rejected on decode, sanitized if directly called */

	memcpy(wire, &st, sizeof(wire));
	assert(!ob_cell_from_payload(wire, OB_CELL_STATE_V1_SIZE - 1, &out));
	assert(!ob_cell_from_payload(wire, sizeof(wire), &out)); /* wrong version */

	/* Truncated v2 payload (only 52 bytes) is rejected; true v1 (52 bytes) decodes with empty baseband. */
	st.version = OB_CELL_PROTO_VERSION;
	memcpy(wire, &st, sizeof(wire));
	assert(!ob_cell_from_payload(wire, OB_CELL_STATE_V1_SIZE, &out));

	memset(&v1, 0, sizeof(v1));
	v1.version = OB_CELL_PROTO_VERSION_V1;
	v1.active_slot = 1;
	v1.slot_count = 2;
	v1.sim_state = OB_CELL_SIM_READY;
	v1.reg_state = OB_CELL_REG_HOME;
	v1.rat = OB_CELL_RAT_LTE;
	v1.bars = 3;
	v1.signal_dbm = -95;
	snprintf(v1.operator_name, sizeof(v1.operator_name), "Carrier");
	assert(ob_cell_from_payload((const uint8_t *)&v1, sizeof(v1), &out));
	assert(out.version == OB_CELL_PROTO_VERSION);
	assert(strcmp(out.operator_name, "Carrier") == 0);
	assert(out.baseband_version[0] == '\0');

	st.version = OB_CELL_PROTO_VERSION;
	memcpy(wire, &st, sizeof(wire));
	assert(ob_cell_from_payload(wire, sizeof(wire), &out));
	assert(out.bars == 4);
	assert(out.active_slot == 0);
	assert(out.slot_count == 2);
	assert(out.sim_state == OB_CELL_SIM_ABSENT);
	assert(out.reg_state == OB_CELL_REG_NOT_REG);
	assert(out.rat == OB_CELL_RAT_NONE);
	assert(out.signal_dbm == OB_CELL_SIGNAL_UNKNOWN);
	assert(strcmp(out.operator_name, "Ex?Mo?") == 0);
	for (size_t i = 7; i < OB_CELL_OPERATOR_MAX; i++) {
		assert(out.operator_name[i] == '\0');
	}
	assert(strcmp(out.baseband_version, "S938USQUDDZJB") == 0);
	for (size_t i = 14; i < OB_CELL_BASEBAND_MAX; i++) {
		assert(out.baseband_version[i] == '\0');
	}

	/* Suspicious >=10-digit identifier in baseband_version must be scrubbed empty. */
	memset(st.baseband_version, 0, sizeof(st.baseband_version));
	snprintf(st.baseband_version, sizeof(st.baseband_version), "123456789012345");
	memcpy(wire, &st, sizeof(wire));
	assert(ob_cell_from_payload(wire, sizeof(wire), &out));
	assert(out.baseband_version[0] == '\0');

	assert(strcmp(ob_cell_rat_name(OB_CELL_RAT_5G_NR), "5G NR") == 0);
	assert(strcmp(ob_cell_sim_name(OB_CELL_SIM_READY), "ready") == 0);
	assert(strcmp(ob_cell_reg_name(OB_CELL_REG_HOME), "home") == 0);
}

static void
run_forked(void (*fn)(void))
{
	int status = 0;
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		fn();
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void
case_disabled_by_boot_arg(void)
{
	struct ob_cell_state snap;
	struct sysctl_req req = { &snap, sizeof(snap), 0 };

	mock_boot_enabled = 0;
	mock_bridge_up = true;
	mock_channels = (1u << ONEIOS_CH_CELL);
	oneios_cell_start();
	/* Must not touch bridge state when oneios-cell=0. */
	assert(mock_bridge_calls == 0);
	assert(mock_queries_sent == 0);
	assert(mock_cdev_added == 0);
	assert(!oneios_cell_copy_state(&snap));
	assert(oneios_test_sysctl_oneios_cell_state(NULL, NULL, 0, &req) == ENOENT);
	assert(oneios_test_sysctl_oneios_cell_data_enabled(NULL, (void *)1, 0, &req) == ENOENT);
	assert(oneios_cell_set_data_enabled(false) == ENXIO);
	assert(mock_set_data_sent == 0);
}

static void
case_no_host_channel(void)
{
	struct ob_cell_state snap;
	mock_boot_enabled = 1;
	mock_bridge_up = true;
	mock_channels = 0x1; /* control only, no OB_CH_CELL */
	oneios_cell_start();
	assert(mock_queries_sent == 0);
	assert(mock_cdev_added == 0);
	assert(!oneios_cell_copy_state(&snap));
}

static void
case_active_channel_updates_and_readers(void)
{
	struct ob_cell_state tx, snap;
	uint8_t wire[sizeof(tx)];
	struct sysctl_req req = { &snap, sizeof(snap), 0 };
	struct uio uio;
	int fion = 0;

	mock_boot_enabled = 1;
	mock_bridge_up = true;
	mock_channels = (1u << ONEIOS_CH_CELL);
	oneios_cell_start();
	assert(mock_queries_sent == 1);
	assert(mock_cdev_added == 1);
	assert(mock_devfs_mode == 0444);
	assert(strcmp(mock_devfs_name, "oneios-cell") == 0);
	assert(mock_listener == oneios_cell_rx);

	/* Deliver SM-S938U SIM2 5G NR / 464XLAT state (zero PII). */
	ob_cell_state_init(&tx);
	tx.flags = OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_ESIM |
	    OB_CELL_FLAG_DATA_CONNECTED | OB_CELL_FLAG_RADIO_ON | OB_CELL_FLAG_DUAL_SIM | OB_CELL_FLAG_XLAT464;
	tx.active_slot = 2;
	tx.slot_count = 2;
	tx.sim_state = OB_CELL_SIM_READY;
	tx.reg_state = OB_CELL_REG_HOME;
	tx.rat = OB_CELL_RAT_5G_NR;
	tx.bars = 3;
	tx.signal_dbm = -90;
	snprintf(tx.operator_name, sizeof(tx.operator_name), "ExMo");
	snprintf(tx.baseband_version, sizeof(tx.baseband_version), "S938USQUDDZJB");
	memcpy(wire, &tx, sizeof(wire));

	oneios_cell_rx(NULL, OB_CELL_STATE, wire, sizeof(wire));
	assert(oneios_cell_copy_state(&snap));
	assert(snap.seq == 1);
	assert(snap.active_slot == 2 && snap.bars == 3 && snap.signal_dbm == -90);
	assert(snap.rat == OB_CELL_RAT_5G_NR && strcmp(snap.operator_name, "ExMo") == 0);
	assert(strcmp(snap.baseband_version, "S938USQUDDZJB") == 0);

	/* Identical payload does not bump seq. */
	oneios_cell_rx(NULL, OB_CELL_STATE, wire, sizeof(wire));
	assert(oneios_cell_copy_state(&snap) && snap.seq == 1);

	/* Signal change bumps seq to 2. */
	tx.bars = 4;
	tx.signal_dbm = -82;
	memcpy(wire, &tx, sizeof(wire));
	oneios_cell_rx(NULL, OB_CELL_STATE, wire, sizeof(wire));
	assert(oneios_cell_copy_state(&snap) && snap.seq == 2 && snap.bars == 4);

	/* Baseband change alone bumps seq to 3. */
	snprintf(tx.baseband_version, sizeof(tx.baseband_version), "S938USQUDDZJC");
	memcpy(wire, &tx, sizeof(wire));
	oneios_cell_rx(NULL, OB_CELL_STATE, wire, sizeof(wire));
	assert(oneios_cell_copy_state(&snap) && snap.seq == 3);
	assert(strcmp(snap.baseband_version, "S938USQUDDZJC") == 0);

	/* sysctl kern.oneios_cell_state copies exact 84-byte struct. */
	memset(&snap, 0, sizeof(snap));
	assert(oneios_test_sysctl_oneios_cell_state(NULL, NULL, 0, &req) == 0);
	assert(req.written == sizeof(snap) && snap.seq == 3 && snap.bars == 4);

	/* /dev/oneios-cell is read-only and rejects short reads. */
	assert(mock_cdev->d_open(0, FWRITE, 0, NULL) == EACCES);
	assert(mock_cdev->d_open(0, 0, 0, NULL) == 0);
	assert(mock_cdev->d_ioctl(0, FIONREAD, (caddr_t)&fion, 0, NULL) == 0 && fion == (int)sizeof(snap));
	uio = (struct uio){ &snap, sizeof(snap) - 1, 0 };
	assert(mock_cdev->d_read(0, &uio, 0) == EINVAL);
	memset(&snap, 0, sizeof(snap));
	uio = (struct uio){ &snap, sizeof(snap), 0 };
	assert(mock_cdev->d_read(0, &uio, 0) == 0 && uio.resid == 0 && snap.seq == 3 && snap.active_slot == 2);

	/* Bidirectional cellular data toggle via sysctl and read-only /dev/oneios-cell ioctl. */
	int data_val = -1;
	struct sysctl_req data_req = { &data_val, sizeof(data_val), 0 };
	/* Toggle via sysctl (write 0 disables OB_CELL_FLAG_DATA_ENABLED and sends OB_CELL_SET_DATA). */
	assert(oneios_test_sysctl_oneios_cell_data_enabled(NULL, (void *)1, 0, &data_req) == 0);
	assert(data_req.written == sizeof(data_val) && data_val == 0);
	assert(mock_set_data_sent == 1);
	assert(mock_last_set_data.version == OB_CELL_PROTO_VERSION && mock_last_set_data.enabled == 0);
	assert(mock_last_set_data.reserved[0] == 0 && mock_last_set_data.reserved[1] == 0 &&
	    mock_last_set_data.reserved[2] == 0);
	assert(oneios_cell_copy_state(&snap));
	assert(snap.seq == 4 && (snap.flags & OB_CELL_FLAG_DATA_ENABLED) == 0u);

	/* Read back current sysctl value (0). */
	data_val = -1;
	data_req = (struct sysctl_req){ &data_val, sizeof(data_val), 0 };
	assert(oneios_test_sysctl_oneios_cell_data_enabled(NULL, NULL, 0, &data_req) == 0);
	assert(data_req.written == sizeof(data_val) && data_val == 0);

	/* Null data pointer on OB_CELL_IOC_SET_DATA is rejected with EINVAL. */
	assert(mock_cdev->d_ioctl(0, (u_long)OB_CELL_IOC_SET_DATA, NULL, 0, NULL) == EINVAL);

	/* Re-enable via OB_CELL_IOC_SET_DATA on read-only fd. */
	uint32_t ioc_enable = 1u;
	assert(mock_cdev->d_ioctl(0, (u_long)OB_CELL_IOC_SET_DATA, (caddr_t)&ioc_enable, 0, NULL) == 0);
	assert(mock_set_data_sent == 2);
	assert(mock_last_set_data.version == OB_CELL_PROTO_VERSION && mock_last_set_data.enabled == 1);
	assert(oneios_cell_copy_state(&snap));
	assert(snap.seq == 5 && (snap.flags & OB_CELL_FLAG_DATA_ENABLED) == OB_CELL_FLAG_DATA_ENABLED);

	assert(mock_cdev->d_close(0, 0, 0, NULL) == 0);
}

int
main(void)
{
	test_proto_sanitize_and_wire();
	run_forked(case_disabled_by_boot_arg);
	run_forked(case_no_host_channel);
	run_forked(case_active_channel_updates_and_readers);
	printf("drivers/cell: proto layout, sanitizer, boot-arg gate, sysctl, and /dev/oneios-cell ok\n");
	return 0;
}
