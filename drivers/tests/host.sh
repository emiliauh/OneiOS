#!/bin/bash
# Host test of the kernel-side drivers (CI runs every executable */tests/host.sh): each source is
# compiled with the kernel build's own compile records, when a kernel build is on this machine.
# Without one (CI has no XNU tree) it checks what needs no kernel: the protocol header on its own.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
printf '#include "oneios_bridge_proto.h"\n_Static_assert(sizeof(struct ob_header) == 8 && sizeof(struct ob_haptic_vib) == 8 && sizeof(struct ob_hci_state) == 12 && sizeof(struct ob_ctl_hello) == 8 && sizeof(struct ob_bright_set) == 12 && sizeof(struct ob_bright_state) == 16 && sizeof(struct ob_bright_als) == 16 && sizeof(struct ob_battery_state) == 36, "wire layout");\nint main(void) { return 0; }\n' |
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -Ibridge -x c - -o /dev/null
echo "drivers: protocol header ok"
${CC:-cc} -std=c11 -Wall -Wextra -Werror brightness/test_als_hid.c -o "${TMPDIR:-/tmp}/oneios-test-als-hid.$$" && "${TMPDIR:-/tmp}/oneios-test-als-hid.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-als-hid.$$"; [ $rc = 0 ]
${CC:-cc} -std=c11 -Wall -Wextra -Werror brightness/test_bl_request.c -lm -o "${TMPDIR:-/tmp}/oneios-test-bl-request.$$" && "${TMPDIR:-/tmp}/oneios-test-bl-request.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-bl-request.$$"; [ $rc = 0 ]
${CC:-cc} -std=c11 -Wall -Wextra -Werror -Ibridge battery/test_battery_props.c -o "${TMPDIR:-/tmp}/oneios-test-battery-props.$$" && "${TMPDIR:-/tmp}/oneios-test-battery-props.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-battery-props.$$"; [ $rc = 0 ]
${CC:-cc} -std=c11 -Wall -Wextra -Werror -D_DEFAULT_SOURCE haptics/test_actuator.c -lm -o "${TMPDIR:-/tmp}/oneios-test-actuator.$$" && "${TMPDIR:-/tmp}/oneios-test-actuator.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-actuator.$$"; [ $rc = 0 ]
[ "$(grep -c 'printf("ONEIOS HAPTIC: counters: ' haptics/oneios_haptic.c)" -eq 2 ] || { echo "drivers: ONEIOS HAPTIC counters must stay split into two printf lines (<255 bytes each)" >&2; exit 1; }
echo "drivers: haptics counter line split ok"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -D_DEFAULT_SOURCE -Ibluetooth -Ibluetooth/test-include bluetooth/test_bt_env.c bluetooth/oneios_bt_h4.c -o "${TMPDIR:-/tmp}/oneios-test-bt-env.$$" && "${TMPDIR:-/tmp}/oneios-test-bt-env.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-bt-env.$$"; [ $rc = 0 ]
${CC:-cc} -std=c11 -Wall -Wextra -Werror -Inet tests/test_eth_virtio.c -o "${TMPDIR:-/tmp}/oneios-test-eth-virtio.$$" && "${TMPDIR:-/tmp}/oneios-test-eth-virtio.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-eth-virtio.$$"; [ $rc = 0 ]
${CC:-cc} -std=c11 -Wall -Wextra -Werror -Inet/test-include -Inet tests/test_pdp.c net/oneios_pdp.c -o "${TMPDIR:-/tmp}/oneios-test-pdp.$$" && "${TMPDIR:-/tmp}/oneios-test-pdp.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-pdp.$$"; [ $rc = 0 ]
printf '#include <assert.h>\n#include "oneios_eth_virtio.h"\n#include "oneios_pdp.h"\nint main(void) {\n  uint32_t plen = 0;\n  assert(!oev_valid_raw_ip_len(OEV_HDR_BYTES + OEV_RAW_IP_MIN - 1u, &plen));\n  assert(oev_valid_raw_ip_len(OEV_HDR_BYTES + OEV_RAW_IP_MIN, &plen) && plen == OEV_RAW_IP_MIN);\n  assert(oev_valid_raw_ip_len(OEV_BUF_BYTES, &plen) && plen == OEV_RAW_IP_MAX);\n  assert(!oev_valid_raw_ip_len(OEV_BUF_BYTES + 1u, &plen));\n  return 0;\n}\n' |
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -Inet -x c - -o "${TMPDIR:-/tmp}/oneios-test-pdp-hdr.$$" && "${TMPDIR:-/tmp}/oneios-test-pdp-hdr.$$"; rc=$?; rm -f "${TMPDIR:-/tmp}/oneios-test-pdp-hdr.$$"; [ $rc = 0 ]
printf '#include "oneios_baseband.h"\nint main(void) { return 0; }\n' |
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -Ibaseband -x c - -o /dev/null
grep -qE '^bsd[[:space:]]+net/oneios_pdp\.c$' sources.txt || { echo "drivers: missing bsd net/oneios_pdp.c in sources.txt" >&2; exit 1; }
grep -qE '^iokit[[:space:]]+baseband/OneiOSBaseband\.cpp$' sources.txt || { echo "drivers: missing iokit baseband/OneiOSBaseband.cpp in sources.txt" >&2; exit 1; }
grep -q 'net_init_add(oneios_pdp_net_init)' net/oneios_pdp.c || { echo "drivers: oneios_pdp.c must defer attach via net_init_add" >&2; exit 1; }
grep -q 'proto_register_plumber(PF_INET, IFNET_FAMILY_CELLULAR' net/oneios_pdp.c || { echo "drivers: oneios_pdp.c must register IFNET_FAMILY_CELLULAR PF_INET plumber" >&2; exit 1; }
grep -q 'proto_register_plumber(PF_INET6, IFNET_FAMILY_CELLULAR' net/oneios_pdp.c || { echo "drivers: oneios_pdp.c must register IFNET_FAMILY_CELLULAR PF_INET6 plumber" >&2; exit 1; }
grep -q 'mbuf_pkthdr_setrcvif(m, ifp)' net/oneios_pdp.c || { echo "drivers: oneios_pdp.c must set mbuf rcvif before ifnet_input" >&2; exit 1; }
! grep -qE 'ifnet_set_eflags\([^;]*0xffffffff' net/oneios_pdp.c || { echo "drivers: oneios_pdp.c must not mask away existing eflags with 0xffffffff" >&2; exit 1; }
awk '/oneios_baseband_start\(void\)/ { in_fn = 1 } in_fn && /PE_parse_boot_argn\("oneios-baseband"/ { has_arg = 1 } in_fn && /SecureDTLookupEntry.*\/baseband/ { has_dt = 1 } in_fn && /registerService/ { if (!has_arg || !has_dt) exit 1; exit 0 } END { if (!has_arg || !has_dt) exit 1 }' baseband/OneiOSBaseband.cpp ||
  { echo "drivers: OneiOSBaseband.cpp must gate on oneios-baseband and /baseband before registerService()" >&2; exit 1; }
echo "drivers: pdp + baseband headers, sources.txt, and opt-in gate ok"
if compgen -G "../out/kernel/unixnu/oneios/*/oneios/tree/build/xnu/ios-obj/*/osfmk/DEVELOPMENT/startup.o.json" >/dev/null ||
   compgen -G "../out/kernel-hosted*/unixnu/oneios/*/oneios_hosted/tree/build/xnu/ios-obj/*/osfmk/DEVELOPMENT/startup.o.json" >/dev/null; then
  # (drivers/build.py until 2026-11-13; the list of sources is drivers/sources.txt)
  tool=${ONEIOS_TOOL:-../tools/oneios-tool/target/release/oneios-tool}
  [ -x "$tool" ] || { echo "drivers: no $tool (cargo build --release --manifest-path tools/oneios-tool/Cargo.toml)" >&2; exit 1; }
  "$tool" kernel drivers --check --repo ..
else
  echo "drivers: no kernel build records here: compile check skipped"
fi
