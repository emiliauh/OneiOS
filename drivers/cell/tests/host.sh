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

cat > "$t/test_cell_local_info_rat.c" << 'EOF'
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
void oneios_cell_shutdown(void);
void oneios_cell_rx(void *context, uint16_t type, const uint8_t *payload, uint32_t length);
bool oneios_cell_copy_local_info(struct ob_cell_local_info *out);
bool oneios_cell_copy_manager_state(struct ob_cell_manager_state *out);
int oneios_cell_set_rat(const struct ob_cell_set_rat *in);
void oneios_test_cell_set_uptime_ns(uint64_t ns);
extern int (*oneios_test_sysctl_oneios_cell_local_info)(struct sysctl_oid *, void *, int, struct sysctl_req *);
extern int (*oneios_test_sysctl_oneios_cell_rat_pref)(struct sysctl_oid *, void *, int, struct sysctl_req *);

static uint32_t mock_boot_enabled = 1;
static int mock_tx_count = 0;
static uint16_t mock_last_type = 0;
static uint32_t mock_last_len = 0;
static uint8_t mock_last_payload[OB_CELL_IPC_MAX_PAYLOAD];
static bool mock_fail_send = false;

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
	if (mock_fail_send) {
		return -1;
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

int main(void) {
	struct ob_cell_local_info info, got;
	struct ob_cell_manager_state mgr;
	struct ob_cell_state st;
	struct ob_cell_set_rat rat;
	struct sysctl_req req = { &got, sizeof(got), 0 };

	assert(sizeof(struct ob_cell_local_info) == 80u);
	assert(sizeof(struct ob_cell_set_rat) == 8u);
	assert(ob_cell_ipc_expected_len(OB_CELL_LOCAL_INFO) == 80u);
	assert(ob_cell_ipc_expected_len(OB_CELL_SET_RAT) == 8u);
	assert(OB_CELL_IOC_SET_RAT ==
	       (0x80000000u | ((uint32_t)sizeof(struct ob_cell_set_rat) << 16) | ((uint32_t)'C' << 8) | 5u));

	/* Before start -> ENOENT/ENXIO */
	assert(!oneios_cell_copy_local_info(&got));
	assert(oneios_test_sysctl_oneios_cell_local_info(NULL, NULL, 0, &req) == ENOENT);
	memset(&rat, 0, sizeof(rat));
	assert(oneios_cell_set_rat(&rat) == ENXIO);

	oneios_cell_start();

	/* Initial default info readable via sysctl */
	memset(&got, 0xaa, sizeof(got));
	req = (struct sysctl_req){ &got, sizeof(got), 0 };
	assert(oneios_test_sysctl_oneios_cell_local_info(NULL, NULL, 0, &req) == 0);
	assert(req.written == 80u && got.version == OB_CELL_LOCAL_INFO_VERSION);
	assert(got.flags == 0u && got.msisdn[0] == '\0' && got.rat_pref == OB_CELL_RAT_PREF_5G_AUTO);
	assert(got.nr_sa_enabled == 1u);

	/* Bad version / short payload ignored */
	ob_cell_local_info_init(&info);
	info.version = 99u;
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	info.version = OB_CELL_LOCAL_INFO_VERSION;
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info) - 1u);
	assert(oneios_cell_copy_local_info(&got) && got.seq == 0u);

	/* Valid payload with sanitizer checks + dedup */
	ob_cell_local_info_init(&info);
	info.flags = OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC |
	             OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI | 0xff00u;
	info.tac = 12345u;
	info.pci = 42u;
	info.cell_id = 0x123456789abcdef0ULL;
	info.slot_id = 2u;
	info.rat_pref = OB_CELL_RAT_PREF_5G_ON;
	info.nr_sa_enabled = 1u;
	snprintf(info.msisdn, sizeof(info.msisdn), "+15551234567");
	memset(info.reserved, 0x77, sizeof(info.reserved));
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.seq == 1u);
	assert(got.flags == (OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC |
	                     OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI));
	assert(got.tac == 12345u && got.pci == 42u && got.cell_id == 0x123456789abcdef0ULL);
	assert(strcmp(got.msisdn, "+15551234567") == 0);
	assert(got.reserved[0] == 0u && got.reserved[12] == 0u);

	/* Duplicate payload does not bump seq */
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.seq == 1u);

	/* Script injection or missing flag scrubs msisdn and clears unset IDs */
	ob_cell_local_info_init(&info);
	info.flags = OB_CELL_LOCAL_FLAG_MSISDN;
	snprintf(info.msisdn, sizeof(info.msisdn), "bad;number");
	info.tac = 999u;
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.seq == 2u);
	assert(got.flags == 0u && got.msisdn[0] == '\0' && got.tac == 0u);

	/* Re-populate valid PII + non-default prefs, then verify NOT_REG preserves prefs while SIM_ABSENT clears them */
	ob_cell_local_info_init(&info);
	info.flags = OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC |
	             OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI;
	info.tac = 777u;
	info.pci = 88u;
	info.cell_id = 999999ULL;
	info.slot_id = 2u;
	info.rat_pref = OB_CELL_RAT_PREF_LTE;
	info.nr_sa_enabled = 0u;
	snprintf(info.msisdn, sizeof(info.msisdn), "+15550001111");
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.tac == 777u && strcmp(got.msisdn, "+15550001111") == 0);
	assert(got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u && got.slot_id == 2u);

	ob_cell_state_init(&st);
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_NOT_REG;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));
	assert(oneios_cell_copy_local_info(&got));
	assert(got.flags == 0u && got.tac == 0u && got.pci == 0u && got.cell_id == 0u && got.msisdn[0] == '\0');
	assert(got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u && got.slot_id == 2u);

	/* OB_CELL_STATE ready accepts local_info again, then SIM_ABSENT wipes identity + prefs */
	st.reg_state = OB_CELL_REG_HOME;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.tac == 777u);
	st.sim_state = OB_CELL_SIM_ABSENT;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));
	assert(oneios_cell_copy_local_info(&got) && got.flags == 0u && got.tac == 0u && got.msisdn[0] == '\0');
	assert(got.rat_pref == OB_CELL_RAT_PREF_5G_AUTO && got.nr_sa_enabled == 1u && got.slot_id == 1u);

	/* sysctl rat_pref read still succeeds even right after SIM_ABSENT (have_local_info=false) */
	int rp_val = -1;
	struct sysctl_req rp_req = { &rp_val, sizeof(rp_val), 0 };
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, NULL, 0, &rp_req) == 0);
	assert(rp_val == OB_CELL_RAT_PREF_5G_AUTO);

	/* kern.oneios_cell_rat_pref read/write + SA bits + validation + OB_CELL_SET_RAT wire send */
	rp_val = -1;
	rp_req = (struct sysctl_req){ &rp_val, sizeof(rp_val), 0 };
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, OB_CELL_RAT_PREF_LTE, &rp_req) == 0);
	assert(mock_tx_count == 1 && mock_last_type == OB_CELL_SET_RAT && mock_last_len == 8u);
	const struct ob_cell_set_rat *wire = (const struct ob_cell_set_rat *)mock_last_payload;
	assert(wire->rat_pref == OB_CELL_RAT_PREF_LTE && wire->nr_sa_enabled == OB_CELL_NR_SA_UNCHANGED);
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 1u);
	assert(oneios_cell_copy_manager_state(&mgr) && strcmp(mgr.preferred_rat, "LTE") == 0);

	/* 0x200 => rat_pref=5G Auto, SA disabled (0) */
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0x200, &rp_req) == 0);
	assert(wire->rat_pref == OB_CELL_RAT_PREF_5G_AUTO && wire->nr_sa_enabled == 0u);
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_5G_AUTO && got.nr_sa_enabled == 0u);
	assert(oneios_cell_copy_manager_state(&mgr) && strcmp(mgr.preferred_rat, "5G Auto") == 0);

	/* 0x101 => rat_pref=5G On, SA enabled (1) */
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0x101, &rp_req) == 0);
	assert(wire->rat_pref == OB_CELL_RAT_PREF_5G_ON && wire->nr_sa_enabled == 1u);
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_5G_ON && got.nr_sa_enabled == 1u);

	/* Read back current rat_pref */
	rp_val = -1;
	rp_req = (struct sysctl_req){ &rp_val, sizeof(rp_val), 0 };
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, NULL, 0, &rp_req) == 0);
	assert(rp_val == OB_CELL_RAT_PREF_5G_ON);

	/* Invalid rat_pref / SA bits rejected */
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 3, &rp_req) == EINVAL);
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0x300, &rp_req) == EINVAL);
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, -1, &rp_req) == EINVAL);

	/* Bridge failure returns EIO */
	mock_fail_send = true;
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0, &rp_req) == EIO);
	mock_fail_send = false;

	/* Host echo race + transient detach: stale OB_CELL_LOCAL_INFO within 5 s updates RF/ID without reverting rat_pref */
	ob_cell_state_init(&st);
	st.sim_state = OB_CELL_SIM_READY;
	st.reg_state = OB_CELL_REG_HOME;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));

	oneios_test_cell_set_uptime_ns(10000000000ULL);
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0x200 | OB_CELL_RAT_PREF_LTE, &rp_req) == 0);
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u);

	/* Transient detach during LTE switch preserves rat_pref=LTE, nr_sa=0 */
	st.reg_state = OB_CELL_REG_NOT_REG;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u);

	/* Re-register + stale host echo at t+2s (within 5s window): ID/RF updates, rat_pref stays LTE */
	st.reg_state = OB_CELL_REG_HOME;
	oneios_cell_rx(NULL, OB_CELL_STATE, (const uint8_t *)&st, sizeof(st));
	oneios_test_cell_set_uptime_ns(12000000000ULL);
	ob_cell_local_info_init(&info);
	info.flags = OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC | OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI;
	info.tac = 456u;
	info.pci = 12u;
	info.cell_id = 789ULL;
	info.rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	info.nr_sa_enabled = 1u;
	snprintf(info.msisdn, sizeof(info.msisdn), "+15551112222");
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got));
	assert(got.tac == 456u && got.pci == 12u && got.cell_id == 789ULL && strcmp(got.msisdn, "+15551112222") == 0);
	assert(got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u);

	/* Host echoes matching rat_pref=LTE, nr_sa=0 -> pending clears cleanly */
	info.rat_pref = OB_CELL_RAT_PREF_LTE;
	info.nr_sa_enabled = 0u;
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_LTE && got.nr_sa_enabled == 0u);

	/* After 5s deadline expires (t=26s after set at t=20s), host OB_CELL_LOCAL_INFO is authoritative again */
	oneios_test_cell_set_uptime_ns(20000000000ULL);
	assert(oneios_test_sysctl_oneios_cell_rat_pref(NULL, (void *)(uintptr_t)1, 0x101, &rp_req) == 0);
	oneios_test_cell_set_uptime_ns(26000000000ULL);
	info.rat_pref = OB_CELL_RAT_PREF_5G_AUTO;
	info.nr_sa_enabled = 0u;
	oneios_cell_rx(NULL, OB_CELL_LOCAL_INFO, (const uint8_t *)&info, sizeof(info));
	assert(oneios_cell_copy_local_info(&got) && got.rat_pref == OB_CELL_RAT_PREF_5G_AUTO && got.nr_sa_enabled == 0u);

	oneios_cell_shutdown();
	assert(!oneios_cell_copy_local_info(&got));

	printf("drivers/cell: local_info sanitize/wipe/sysctl + set_rat roundtrip ok\n");
	return 0;
}
EOF
local_flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$CELL" -I"$CELL/test-include" -I"$DRIVERS/bridge"
  "$t/test_cell_local_info_rat.c" "$CELL/OneiOSCell.c" -o "$t/test_cell_local_info_rat")
"${CC:-cc}" -fsanitize=address,undefined "${local_flags[@]}" 2>/dev/null || "${CC:-cc}" "${local_flags[@]}"
"$t/test_cell_local_info_rat"
