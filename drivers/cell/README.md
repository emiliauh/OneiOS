# Cellular status driver (`drivers/cell/`, Stage 4)

Owner: `cell-radio`. Built into the kernel's BSD universe (`bsd cell/OneiOSCell.c` in `drivers/sources.txt`, started by `oneios_cell_start()` in `drivers/bridge/OneiOSBridge.c`)
and exchanges privacy-safe cellular status and data-enable toggles over `OB_CH_CELL` (`9`, `oneios_cell_proto.h`) with
`xnuhost`'s `onecell` AIDL `IRadio*` bridge:

- `oneios_cell_proto.h`: freestanding C11 protocol (`struct ob_cell_state`, 84 bytes v2 / 52-byte v1 decode, little-endian: `flags` including `OB_CELL_FLAG_DATA_ENABLED = 1u << 8` default `1`,
  `active_slot`, `slot_count`, `sim_state`, `reg_state`, `rat`, `bars`, `signal_dbm`, `seq`, `operator_name[32]`,
  `baseband_version[32]`, plus `OB_CELL_SET_DATA = 3` / `struct ob_cell_set_data` 8 bytes and portable `OB_CELL_IOC_SET_DATA`),
  strictly zero PII (no ICCID, IMSI, EID, IMEI, phone numbers, cell IDs, or exact locations), plus bounds/ASCII/token
  sanitization.
- `OneiOSCell.c`: registers `oneios_bridge_listen(ONEIOS_CH_CELL, ...)` (`oneios-cell=0` disables cleanly before
  reading bridge state), sends `OB_CELL_QUERY`, exposes sanitized status to SpringBoard's/Preferences' Stage 4
  hooks via read-only `sysctl kern.oneios_cell_state` and `/dev/oneios-cell` (`0444`), and exposes bidirectional
  cellular data toggle (`oneios_cell_set_data_enabled(bool)`) via writable `sysctl kern.oneios_cell_data_enabled` and
  `OB_CELL_IOC_SET_DATA` ioctl (works on read-only `/dev/oneios-cell` fds, forwarding `OB_CELL_SET_DATA` to host).
- `tests/host.sh` + `test_cell.c`: host C11 test (wire size/offsets for `ob_cell_state` & `ob_cell_set_data`, sanitizer
  scrubbing, boot-arg gate, `kern.oneios_cell_state` & `kern.oneios_cell_data_enabled` sysctls, and `/dev/oneios-cell`
  read/`OB_CELL_IOC_SET_DATA` ioctl).
