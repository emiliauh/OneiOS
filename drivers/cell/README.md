# Cellular status driver (`drivers/cell/`, Stage 4)

Owner: `cell-radio`. Built into the kernel's BSD universe (`bsd cell/OneiOSCell.c` in `drivers/sources.txt`, started by `oneios_cell_start()` in `drivers/bridge/OneiOSBridge.c`)
and receives privacy-safe cellular status over `OB_CH_CELL` (`9`, `oneios_cell_proto.h`) from `xnuhost`'s `onecell`
AIDL `IRadio*` bridge:

- `oneios_cell_proto.h`: freestanding C11 protocol (`struct ob_cell_state`, 84 bytes v2 / 52-byte v1 decode, little-endian: `flags`,
  `active_slot`, `slot_count`, `sim_state`, `reg_state`, `rat`, `bars`, `signal_dbm`, `seq`, `operator_name[32]`,
  `baseband_version[32]`),
  strictly zero PII (no ICCID, IMSI, EID, IMEI, phone numbers, cell IDs, or exact locations), plus bounds/ASCII/token
  sanitization.
- `OneiOSCell.c`: registers `oneios_bridge_listen(ONEIOS_CH_CELL, ...)` (`oneios-cell=0` disables cleanly before
  reading bridge state), sends `OB_CELL_QUERY`, and exposes the latest sanitized status to SpringBoard's Stage 4
  `STTelephonyStateProvider` ObjC hook via read-only `sysctl kern.oneios_cell_state` and `/dev/oneios-cell` (0444).
- `tests/host.sh` + `test_cell.c`: host C11 test (wire size/offsets, sanitizer scrubbing, boot-arg gate, sysctl and
  `/dev/oneios-cell` reads).
