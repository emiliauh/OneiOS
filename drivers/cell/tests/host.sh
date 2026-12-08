#!/bin/bash
# Host test of drivers/cell (oneios_cell_proto.h + OneiOSCell.c). Run by CI and by hand:
#   drivers/cell/tests/host.sh
set -euo pipefail
CELL=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRIVERS=$(cd "$CELL/.." && pwd)

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM

werror=
"${CC:-cc}" --version 2>/dev/null | grep -q clang && werror=-Werror
flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$CELL" -I"$CELL/test-include" -I"$DRIVERS/bridge"
  "$CELL/test_cell.c" "$CELL/OneiOSCell.c" -o "$t/test_cell")
"${CC:-cc}" -fsanitize=address,undefined "${flags[@]}" 2>/dev/null || "${CC:-cc}" "${flags[@]}"
"$t/test_cell"

cat > "$t/test_cell_pdp_qmux.c" << 'EOF'
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sys/param.h>
#include <sys/conf.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <kern/locks.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>

#include "oneios_bridge.h"
#include "oneios_cell_proto.h"

void oneios_cell_start(void);
void oneios_cell_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);
bool oneios_cell_copy_pdp_config(struct ob_cell_pdp_config *out);
typedef void (*oneios_pdp_config_fn)(const struct ob_cell_pdp_config *cfg);
typedef void (*oneios_cell_qmux_rx_fn)(uint8_t ch, const uint8_t *buf, uint32_t len);
void oneios_pdp_register_config_cb(oneios_pdp_config_fn cb);
void oneios_cell_register_qmux_rx(oneios_cell_qmux_rx_fn cb);
int oneios_cell_send_qmux(uint8_t ch, const uint8_t *data, uint32_t len);
extern int (*oneios_test_sysctl_oneios_cell_pdp)(struct sysctl_oid *, void *, int, struct sysctl_req *);

static uint32_t mock_boot_enabled = 1;
static int mock_tx_count = 0;
static uint16_t mock_last_type = 0;
static uint32_t mock_last_len = 0;
static uint8_t mock_last_payload[OB_CELL_IPC_MAX_PAYLOAD];
static int mock_pdp_cb_calls = 0;
static struct ob_cell_pdp_config mock_last_pdp_cb;
static int mock_qmux_rx_calls = 0;
static uint8_t mock_last_qmux_ch = 0;
static uint32_t mock_last_qmux_len = 0;
static uint8_t mock_last_qmux_buf[OB_CELL_QMUX_MAX_PAYLOAD];
static bool mock_qmux_rx_reenter_ok = false;

bool PE_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_len) {
	if (strcmp(arg_string, "oneios-cell") == 0 && max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = mock_boot_enabled;
		return true;
	}
	return false;
}
bool oneios_bridge_ready(void) { return true; }
uint32_t oneios_bridge_channels(void) { return (1u << ONEIOS_CH_CELL); }
int oneios_bridge_send(uint16_t channel, uint16_t type, const void *payload, uint32_t length) {
	if (channel == ONEIOS_CH_CELL && type == OB_CELL_QUERY && length == 0) {
		return 0;
	}
	if (channel == ONEIOS_CH_CELL && payload != NULL && length <= sizeof(mock_last_payload)) {
		mock_tx_count++;
		mock_last_type = type;
		mock_last_len = length;
		memcpy(mock_last_payload, payload, length);
		return 0;
	}
	return -1;
}
void oneios_bridge_listen(uint16_t channel, oneios_bridge_handler fn, void *context) {
	(void)channel; (void)fn; (void)context;
}
int cdevsw_add(int index, const struct cdevsw *csw) { (void)index; (void)csw; return 42; }
void *devfs_make_node(dev_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt, ...) {
	(void)dev; (void)chrblk; (void)uid; (void)gid; (void)perms; (void)fmt;
	return (void *)1;
}
int oneios_test_msleep(void *chan, lck_mtx_t *mtx, int pri, const char *wmesg, void *ts) {
	(void)chan; (void)mtx; (void)pri; (void)wmesg; (void)ts;
	return EWOULDBLOCK;
}
void oneios_test_selrecord(struct proc *p, void *si, void *wql) { (void)p; (void)si; (void)wql; }
void oneios_test_selwakeup(void *si) { (void)si; }
int oneios_test_sysctl_out(struct sysctl_req *req, const void *p, size_t l) {
	if (!req || !req->buf || req->cap < l) return ENOMEM;
	memcpy(req->buf, p, l);
	req->written = l;
	return 0;
}
int uiomove(const char *cp, int n, struct uio *uio) { (void)cp; (void)n; (void)uio; return 0; }
int oneios_test_uiomove_in(void *dst, int n, struct uio *uio) { (void)dst; (void)n; (void)uio; return 0; }

static void on_pdp_cfg(const struct ob_cell_pdp_config *cfg) {
	mock_pdp_cb_calls++;
	mock_last_pdp_cb = *cfg;
}

static void on_qmux_rx(uint8_t ch, const uint8_t *buf, uint32_t len) {
	struct ob_cell_pdp_config snap;
	mock_qmux_rx_calls++;
	mock_last_qmux_ch = ch;
	mock_last_qmux_len = len;
	if (len > 0 && len <= sizeof(mock_last_qmux_buf)) {
		memcpy(mock_last_qmux_buf, buf, len);
	}
	/* Verify oc_lock is NOT held during callback by re-entering oneios_cell_copy_pdp_config. */
	mock_qmux_rx_reenter_ok = oneios_cell_copy_pdp_config(&snap);
}

int main(void) {
	struct ob_cell_pdp_config cfg, got;
	struct sysctl_req req = { &got, sizeof(got), 0 };

	assert(sizeof(struct ob_cell_pdp_config) == 56u);
	assert(sizeof(struct ob_cell_qmux_hdr) == 4u);
	assert(OB_CELL_QMUX_MAX_PAYLOAD == 2044u);
	assert(ob_cell_ipc_expected_len(OB_CELL_PDP_CONFIG) == 56u);

	/* Disabled before start -> ENOENT/ENXIO */
	assert(!oneios_cell_copy_pdp_config(&got));
	assert(oneios_test_sysctl_oneios_cell_pdp(NULL, NULL, 0, &req) == ENOENT);
	const uint8_t ping[3] = { 'A', 'T', '\r' };
	assert(oneios_cell_send_qmux(OB_CELL_QMUX_CH_AT, ping, sizeof(ping)) == ENXIO);

	oneios_cell_start();
	oneios_pdp_register_config_cb(on_pdp_cfg);
	oneios_cell_register_qmux_rx(on_qmux_rx);

	/* Default initialized config readable via sysctl */
	memset(&got, 0xaa, sizeof(got));
	req = (struct sysctl_req){ &got, sizeof(got), 0 };
	assert(oneios_test_sysctl_oneios_cell_pdp(NULL, NULL, 0, &req) == 0);
	assert(req.written == 56u && got.version == OB_CELL_PDP_CFG_VERSION && got.mtu == 1430u && got.seq == 0u);

	/* Bad version or short (<48B) payload ignored */
	ob_cell_pdp_config_init(&cfg);
	cfg.version = 99u;
	oneios_cell_rx(NULL, OB_CELL_PDP_CONFIG, (const uint8_t *)&cfg, sizeof(cfg));
	cfg.version = OB_CELL_PDP_CFG_VERSION;
	oneios_cell_rx(NULL, OB_CELL_PDP_CONFIG, (const uint8_t *)&cfg, 47u);
	assert(mock_pdp_cb_calls == 0);

	/* Valid payload with out-of-range fields -> sanitized, seq=1, callback & sysctl updated */
	ob_cell_pdp_config_init(&cfg);
	cfg.flags = 0xffffffffu;
	cfg.mtu = 9000u; /* clamped to 1500 */
	cfg.prefix_len = 99u; /* clamped to 32 */
	cfg.ipv6_prefix_len = 200u; /* clamped to 64 */
	cfg.ipv4_be = 0x0200000au;
	cfg.gw_ipv4_be = 0x0100000au;
	cfg.dns_be[0] = 0x08080808u;
	cfg.reserved[0] = 0xdeadbeefu;
	cfg.reserved[1] = 0xcafebabeu;
	oneios_cell_rx(NULL, OB_CELL_PDP_CONFIG, (const uint8_t *)&cfg, sizeof(cfg));
	assert(mock_pdp_cb_calls == 1);
	assert(mock_last_pdp_cb.seq == 1u);
	assert(mock_last_pdp_cb.flags == (OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4 | OB_CELL_PDP_FLAG_IPV6));
	assert(mock_last_pdp_cb.mtu == 1500u && mock_last_pdp_cb.prefix_len == 32u && mock_last_pdp_cb.ipv6_prefix_len == 64u);
	assert(mock_last_pdp_cb.reserved[0] == 0u && mock_last_pdp_cb.reserved[1] == 0u);

	memset(&got, 0, sizeof(got));
	req = (struct sysctl_req){ &got, sizeof(got), 0 };
	assert(oneios_test_sysctl_oneios_cell_pdp(NULL, NULL, 0, &req) == 0);
	assert(got.seq == 1u && got.mtu == 1500u && got.ipv4_be == 0x0200000au);

	/* Duplicate payload does not bump seq or re-fire cb */
	oneios_cell_rx(NULL, OB_CELL_PDP_CONFIG, (const uint8_t *)&cfg, sizeof(cfg));
	assert(mock_pdp_cb_calls == 1);

	/* QMUX TX validation & roundtrip */
	assert(oneios_cell_send_qmux(0, ping, sizeof(ping)) == EINVAL);
	assert(oneios_cell_send_qmux(9, ping, sizeof(ping)) == EINVAL);
	assert(oneios_cell_send_qmux(OB_CELL_QMUX_CH_QMUX1, ping, 0) == EINVAL);
	assert(oneios_cell_send_qmux(OB_CELL_QMUX_CH_QMUX1, ping, OB_CELL_QMUX_MAX_PAYLOAD + 1u) == EINVAL);
	assert(oneios_cell_send_qmux(OB_CELL_QMUX_CH_QMUX1, ping, sizeof(ping)) == 0);
	assert(mock_tx_count == 1 && mock_last_type == OB_CELL_QMUX_TX);
	assert(mock_last_len == OB_CELL_QMUX_HDR_SIZE + sizeof(ping));
	assert(mock_last_payload[0] == OB_CELL_QMUX_CH_QMUX1);
	assert(mock_last_payload[1] == 0 && mock_last_payload[2] == 0 && mock_last_payload[3] == 0);
	assert(memcmp(mock_last_payload + 4, ping, sizeof(ping)) == 0);

	/* QMUX RX validation & callback dispatch without holding oc_lock */
	uint8_t rx_wire[OB_CELL_QMUX_HDR_SIZE + 4];
	rx_wire[0] = 99u; /* invalid channel */
	oneios_cell_rx(NULL, OB_CELL_QMUX_RX, rx_wire, sizeof(rx_wire));
	assert(mock_qmux_rx_calls == 0);
	oneios_cell_rx(NULL, OB_CELL_QMUX_RX, rx_wire, OB_CELL_QMUX_HDR_SIZE - 1u);
	assert(mock_qmux_rx_calls == 0);

	rx_wire[0] = OB_CELL_QMUX_CH_AT;
	rx_wire[1] = 0; rx_wire[2] = 0; rx_wire[3] = 0;
	memcpy(rx_wire + 4, "OK\r\n", 4);
	oneios_cell_rx(NULL, OB_CELL_QMUX_RX, rx_wire, sizeof(rx_wire));
	assert(mock_qmux_rx_calls == 1);
	assert(mock_qmux_rx_reenter_ok);
	assert(mock_last_qmux_ch == OB_CELL_QMUX_CH_AT && mock_last_qmux_len == 4);
	assert(memcmp(mock_last_qmux_buf, "OK\r\n", 4) == 0);

	printf("drivers/cell: pdp_config sanitize/sysctl + qmux tx/rx roundtrip ok\n");
	return 0;
}
EOF
pdp_flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$CELL" -I"$CELL/test-include" -I"$DRIVERS/bridge"
  "$t/test_cell_pdp_qmux.c" "$CELL/OneiOSCell.c" -o "$t/test_cell_pdp_qmux")
"${CC:-cc}" -fsanitize=address,undefined "${pdp_flags[@]}" 2>/dev/null || "${CC:-cc}" "${pdp_flags[@]}"
"$t/test_cell_pdp_qmux"
