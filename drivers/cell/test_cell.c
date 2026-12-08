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
#include <kern/locks.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>

#ifndef FREAD
#define FREAD 0x0001
#endif
#ifndef FIONBIO
#define FIONBIO 0x8004667eUL
#endif
#ifndef IO_NDELAY
#define IO_NDELAY 0x04
#endif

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
static int mock_ipc_sent = 0;
static uint16_t mock_last_ipc_type = 0;
static uint32_t mock_last_ipc_len = 0;
static uint8_t mock_last_ipc_payload[OB_CELL_IPC_MAX_PAYLOAD];
static int mock_cdev_added = 0;
static int mock_devfs_count = 0;
static int mock_devfs_modes[4];
static int mock_devfs_minors[4];
static char mock_devfs_names[4][64];
static const struct cdevsw *mock_cdev = NULL;
static oneios_bridge_handler mock_listener = NULL;
static void *mock_listener_ctx = NULL;
static int mock_msleep_calls = 0;
static int mock_selrecord_calls = 0;
static int mock_selwakeup_calls = 0;
static void (*mock_msleep_inject_fn)(void) = NULL;

struct selinfo_stub;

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
	if (channel == ONEIOS_CH_CELL && payload != NULL && length <= sizeof(mock_last_ipc_payload) &&
	    (type == OB_CELL_SMS_TX || type == OB_CELL_SMS_RX_ACK || type == OB_CELL_VOICE_CMD)) {
		mock_ipc_sent++;
		mock_last_ipc_type = type;
		mock_last_ipc_len = length;
		memcpy(mock_last_ipc_payload, payload, length);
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
	(void)chrblk;
	(void)uid;
	(void)gid;
	if (mock_devfs_count < 4) {
		mock_devfs_minors[mock_devfs_count] = (int)((uint32_t)dev & 0xffffffu);
		mock_devfs_modes[mock_devfs_count] = perms;
		snprintf(mock_devfs_names[mock_devfs_count], sizeof(mock_devfs_names[0]), "%s", fmt);
	}
	mock_devfs_count++;
	return (void *)(uintptr_t)mock_devfs_count;
}

int
oneios_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts)
{
	(void)chan;
	(void)mtx;
	(void)pri;
	(void)wmesg;
	(void)ts;
	mock_msleep_calls++;
	if (mock_msleep_inject_fn) {
		void (*fn)(void) = mock_msleep_inject_fn;
		mock_msleep_inject_fn = NULL;
		fn();
		return 0;
	}
	return EWOULDBLOCK;
}

void
oneios_test_selrecord(struct proc *p, void *si, void *wql)
{
	(void)p;
	(void)si;
	(void)wql;
	mock_selrecord_calls++;
}

void
oneios_test_selwakeup(void *si)
{
	(void)si;
	mock_selwakeup_calls++;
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

int
oneios_test_uiomove_in(void *dst, int n, struct uio *uio)
{
	if (!dst || !uio || !uio->buf || n < 0 || (size_t)n > uio->resid) {
		return EINVAL;
	}
	memcpy(dst, (const uint8_t *)uio->buf + uio->offset, (size_t)n);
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
	assert(mock_devfs_count == 3);
	assert(mock_devfs_minors[0] == 0 && mock_devfs_modes[0] == 0444 &&
	    strcmp(mock_devfs_names[0], "oneios-cell") == 0);
	assert(mock_devfs_minors[1] == 1 && mock_devfs_modes[1] == 0666 &&
	    strcmp(mock_devfs_names[1], "oneios-cell-sms") == 0);
	assert(mock_devfs_minors[2] == 2 && mock_devfs_modes[2] == 0666 &&
	    strcmp(mock_devfs_names[2], "oneios-cell-voice") == 0);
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

static void
test_sms_and_voice_proto_helpers(void)
{
	struct ob_cell_sms_tx tx;
	struct ob_cell_sms_rx rx;

	assert(sizeof(struct ob_cell_sms_tx) == 1676);
	assert(sizeof(struct ob_cell_sms_tx_result) == 16);
	assert(sizeof(struct ob_cell_sms_rx) == 1688);
	assert(sizeof(struct ob_cell_sms_rx_ack) == 8);
	assert(sizeof(struct ob_cell_voice_cmd) == 76);
	assert(sizeof(struct ob_cell_voice_event) == 80);
	assert(sizeof(struct ob_cell_voice_ims_status) == 80);
	assert(sizeof(struct ob_cell_ipc_frame) == 2056);

	assert(ob_cell_ipc_expected_len(OB_CELL_SMS_TX) == 1676);
	assert(ob_cell_ipc_expected_len(OB_CELL_SMS_TX_RESULT) == 16);
	assert(ob_cell_ipc_expected_len(OB_CELL_SMS_RX) == 1688);
	assert(ob_cell_ipc_expected_len(OB_CELL_SMS_RX_ACK) == 8);
	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_CMD) == 76);
	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_EVENT) == 80);
	assert(ob_cell_ipc_expected_len(OB_CELL_VOICE_IMS_STATUS) == 80);
	assert(ob_cell_ipc_expected_len(999) == 0);

	memset(&tx, 0xaa, sizeof(tx));
	tx.seq = 1;
	tx.addr_len = 0;
	tx.body_len = 2;
	assert(!ob_cell_sms_tx_valid(&tx));
	tx.addr_len = 5;
	tx.body_len = OB_CELL_SMS_BODY_MAX + 1;
	assert(!ob_cell_sms_tx_valid(&tx));
	tx.body_len = 4;
	tx.slot = 9;
	tx.flags = 0xff;
	memcpy(tx.addr, "+1555", 5);
	memcpy(tx.body, "Test", 4);
	assert(ob_cell_sms_tx_valid(&tx));
	ob_cell_sms_sanitize_tx(&tx);
	assert(tx.slot == 0 && tx.flags == OB_CELL_SMS_FLAG_PREFER_IMS && tx.reserved == 0);
	for (size_t i = 5; i < OB_CELL_ADDR_MAX; i++) {
		assert(tx.addr[i] == '\0');
	}
	for (size_t i = 4; i < OB_CELL_SMS_BODY_MAX; i++) {
		assert(tx.body[i] == 0);
	}

	memset(&rx, 0xbb, sizeof(rx));
	rx.msg_id = 7;
	rx.timestamp_ms = 1700000000000ULL;
	rx.addr_len = 6;
	rx.body_len = 3;
	rx.slot = 8;
	assert(ob_cell_sms_rx_valid(&rx));
	ob_cell_sms_sanitize_rx(&rx);
	assert(rx.pad == 0 && rx.slot == 0 && rx.reserved == 0);
	for (size_t i = 6; i < OB_CELL_ADDR_MAX; i++) {
		assert(rx.addr[i] == '\0');
	}
	for (size_t i = 3; i < OB_CELL_SMS_BODY_MAX; i++) {
		assert(rx.body[i] == 0);
	}
}

static void
inject_sms_tx_result_on_msleep(void)
{
	struct ob_cell_sms_tx_result res;
	memset(&res, 0, sizeof(res));
	res.seq = 77;
	res.error_code = 0;
	res.message_ref = 19;
	res.ok = 1;
	res.transport = OB_CELL_SMS_TRANSPORT_NAS;
	oneios_cell_rx(NULL, OB_CELL_SMS_TX_RESULT, (const uint8_t *)&res, sizeof(res));
}

static void
case_sms_and_voice_ipc_nodes(void)
{
	const dev_t sms_dev = makedev(42, 1);
	const dev_t voice_dev = makedev(42, 2);
	const dev_t bad_dev = makedev(42, 3);
	struct ob_cell_ipc_frame frame;
	struct uio uio;
	int fion = -1;

	mock_boot_enabled = 1;
	mock_bridge_up = true;
	mock_channels = (1u << ONEIOS_CH_CELL);
	oneios_cell_start();

	assert(mock_cdev->d_open(sms_dev, FWRITE, 0, NULL) == 0);
	assert(mock_cdev->d_open(voice_dev, FWRITE, 0, NULL) == 0);
	assert(mock_cdev->d_open(bad_dev, 0, 0, NULL) == ENXIO);

	/* Empty SMS ring: FIONREAD=0, FIONBIO=0, IO_NDELAY returns EWOULDBLOCK, select(FREAD) records. */
	assert(mock_cdev->d_ioctl(sms_dev, FIONREAD, (caddr_t)&fion, 0, NULL) == 0 && fion == 0);
	assert(mock_cdev->d_ioctl(sms_dev, FIONBIO, NULL, 0, NULL) == 0);
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_read(sms_dev, &uio, IO_NDELAY) == EWOULDBLOCK);
	assert(mock_cdev->d_select(sms_dev, FREAD, NULL, NULL) == 0);
	assert(mock_selrecord_calls == 1);
	assert(mock_cdev->d_select(sms_dev, FWRITE, NULL, NULL) == 1);

	/* Write OB_CELL_SMS_TX (with garbage after len) -> sanitized and sent to bridge. */
	struct ob_cell_sms_tx sms_tx;
	memset(&sms_tx, 0xcc, sizeof(sms_tx));
	sms_tx.seq = 77;
	sms_tx.addr_len = 5;
	sms_tx.body_len = 2;
	sms_tx.slot = 1;
	sms_tx.flags = OB_CELL_SMS_FLAG_PREFER_IMS;
	memcpy(sms_tx.addr, "+1555", 5);
	memcpy(sms_tx.body, "Hi", 2);
	memset(&frame, 0, sizeof(frame));
	frame.msg_type = OB_CELL_SMS_TX;
	frame.payload_len = sizeof(sms_tx);
	memcpy(frame.payload, &sms_tx, sizeof(sms_tx));
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_write(sms_dev, &uio, 0) == 0);
	assert(mock_ipc_sent == 1 && mock_last_ipc_type == OB_CELL_SMS_TX && mock_last_ipc_len == sizeof(sms_tx));
	const struct ob_cell_sms_tx *sent_tx = (const struct ob_cell_sms_tx *)mock_last_ipc_payload;
	assert(sent_tx->seq == 77 && sent_tx->addr[5] == '\0' && sent_tx->body[2] == 0);

	/* Compact write (8 + payload_len) also accepted for OB_CELL_SMS_RX_ACK. */
	struct ob_cell_sms_rx_ack rx_ack = { .msg_id = 55, .ok = 1, .cause = 0, .reserved = 0 };
	memset(&frame, 0, sizeof(frame));
	frame.msg_type = OB_CELL_SMS_RX_ACK;
	frame.payload_len = sizeof(rx_ack);
	memcpy(frame.payload, &rx_ack, sizeof(rx_ack));
	uio = (struct uio){ &frame, 8u + sizeof(rx_ack), 0 };
	assert(mock_cdev->d_write(sms_dev, &uio, 0) == 0);
	assert(mock_ipc_sent == 2 && mock_last_ipc_type == OB_CELL_SMS_RX_ACK && mock_last_ipc_len == sizeof(rx_ack));

	/* Wrong message type for SMS minor or invalid addr_len rejected with EINVAL. */
	frame.msg_type = OB_CELL_VOICE_CMD;
	frame.payload_len = sizeof(struct ob_cell_voice_cmd);
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_write(sms_dev, &uio, 0) == EINVAL);

	/* Blocking read wakes via msleep when OB_CELL_SMS_TX_RESULT arrives. */
	mock_msleep_inject_fn = inject_sms_tx_result_on_msleep;
	memset(&frame, 0, sizeof(frame));
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_read(sms_dev, &uio, 0) == 0);
	assert(mock_msleep_calls == 1 && mock_selwakeup_calls >= 1);
	assert(frame.msg_type == OB_CELL_SMS_TX_RESULT && frame.payload_len == sizeof(struct ob_cell_sms_tx_result));
	const struct ob_cell_sms_tx_result *got_res = (const struct ob_cell_sms_tx_result *)frame.payload;
	assert(got_res->seq == 77 && got_res->message_ref == 19 && got_res->ok == 1);

	/* 32-slot bounded ring overflow drops oldest 3 frames cleanly (1..35 -> reads 4..35). */
	for (uint32_t i = 1; i <= 35; i++) {
		struct ob_cell_sms_rx rx;
		memset(&rx, 0, sizeof(rx));
		rx.msg_id = i;
		rx.timestamp_ms = 1700000000000ULL + i;
		rx.addr_len = 4;
		rx.body_len = 1;
		memcpy(rx.addr, "1234", 4);
		rx.body[0] = 'x';
		oneios_cell_rx(NULL, OB_CELL_SMS_RX, (const uint8_t *)&rx, sizeof(rx));
	}
	assert(mock_cdev->d_ioctl(sms_dev, FIONREAD, (caddr_t)&fion, 0, NULL) == 0 && fion == (int)sizeof(frame));
	assert(mock_cdev->d_select(sms_dev, FREAD, NULL, NULL) == 1);
	for (uint32_t expected_id = 4; expected_id <= 35; expected_id++) {
		memset(&frame, 0, sizeof(frame));
		uio = (struct uio){ &frame, sizeof(frame), 0 };
		assert(mock_cdev->d_read(sms_dev, &uio, IO_NDELAY) == 0);
		assert(frame.msg_type == OB_CELL_SMS_RX);
		const struct ob_cell_sms_rx *got_rx = (const struct ob_cell_sms_rx *)frame.payload;
		assert(got_rx->msg_id == expected_id);
	}
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_read(sms_dev, &uio, IO_NDELAY) == EWOULDBLOCK);

	/* /dev/oneios-cell-voice accepts OB_CELL_VOICE_CMD, rejects OB_CELL_SMS_TX, receives events/ims status. */
	struct ob_cell_voice_cmd vcmd;
	memset(&vcmd, 0, sizeof(vcmd));
	vcmd.seq = 12;
	vcmd.call_id = 3;
	vcmd.op = 1;
	snprintf(vcmd.addr, sizeof(vcmd.addr), "+15551234567");
	memset(&frame, 0, sizeof(frame));
	frame.msg_type = OB_CELL_VOICE_CMD;
	frame.payload_len = sizeof(vcmd);
	memcpy(frame.payload, &vcmd, sizeof(vcmd));
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_write(voice_dev, &uio, 0) == 0);
	assert(mock_ipc_sent == 3 && mock_last_ipc_type == OB_CELL_VOICE_CMD && mock_last_ipc_len == sizeof(vcmd));

	frame.msg_type = OB_CELL_SMS_TX;
	frame.payload_len = sizeof(sms_tx);
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_write(voice_dev, &uio, 0) == EINVAL);

	struct ob_cell_voice_event vev = { .seq = 5, .call_id = 3, .state = 2, .direction = 1, .transport = 2 };
	struct ob_cell_voice_ims_status vims = { .version = 1, .flags = 1, .reg_sip_code = 200, .reg_state = 1, .slot = 1 };
	oneios_cell_rx(NULL, OB_CELL_VOICE_EVENT, (const uint8_t *)&vev, sizeof(vev));
	oneios_cell_rx(NULL, OB_CELL_VOICE_IMS_STATUS, (const uint8_t *)&vims, sizeof(vims));
	assert(mock_cdev->d_select(sms_dev, FREAD, NULL, NULL) == 0);
	assert(mock_cdev->d_select(voice_dev, FREAD, NULL, NULL) == 1);

	memset(&frame, 0, sizeof(frame));
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_read(voice_dev, &uio, IO_NDELAY) == 0 && frame.msg_type == OB_CELL_VOICE_EVENT);
	memset(&frame, 0, sizeof(frame));
	uio = (struct uio){ &frame, sizeof(frame), 0 };
	assert(mock_cdev->d_read(voice_dev, &uio, IO_NDELAY) == 0 && frame.msg_type == OB_CELL_VOICE_IMS_STATUS);

	assert(mock_cdev->d_close(sms_dev, 0, 0, NULL) == 0);
	assert(mock_cdev->d_close(voice_dev, 0, 0, NULL) == 0);
}

int
main(void)
{
	test_proto_sanitize_and_wire();
	test_sms_and_voice_proto_helpers();
	run_forked(case_disabled_by_boot_arg);
	run_forked(case_no_host_channel);
	run_forked(case_active_channel_updates_and_readers);
	run_forked(case_sms_and_voice_ipc_nodes);
	printf("drivers/cell: proto layout, sanitizer, boot-arg gate, sysctl, and /dev/oneios-cell{,-sms,-voice} ok\n");
	return 0;
}
