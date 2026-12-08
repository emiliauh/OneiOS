# Cellular status & SMS/Voice IPC driver (`drivers/cell/`, Stage 4)

Owner: `cell-radio`. Built into the kernel's BSD universe (`bsd cell/OneiOSCell.c` in `drivers/sources.txt`, started by `oneios_cell_start()` in `drivers/bridge/OneiOSBridge.c`)
and exchanges privacy-safe cellular status, data-enable toggles, and opt-in SMS/voice IPC frames over `OB_CH_CELL` (`9`, `oneios_cell_proto.h`) with
`xnuhost`'s `onecell` AIDL `IRadio*` / IMS bridge:

- `oneios_cell_proto.h`: freestanding C11 protocol:
  - Status (`OB_CELL_QUERY = 1`, `OB_CELL_STATE = 2`, `OB_CELL_SET_DATA = 3`): `struct ob_cell_state` (84 bytes v2 / 52-byte v1 decode, little-endian: `flags` including `OB_CELL_FLAG_DATA_ENABLED = 1u << 8` default `1`, `active_slot`, `slot_count`, `sim_state`, `reg_state`, `rat`, `bars`, `signal_dbm`, `seq`, `operator_name[32]`, `baseband_version[32]`, plus `struct ob_cell_set_data` 8 bytes and portable `OB_CELL_IOC_SET_DATA`), strictly zero PII, plus bounds/ASCII/token sanitization.
  - SMS IPC (`OB_CELL_SMS_TX = 4` / 1676 bytes, `OB_CELL_SMS_TX_RESULT = 5` / 16 bytes, `OB_CELL_SMS_RX = 6` / 1688 bytes with explicit 4-byte `pad` before `timestamp_ms`, `OB_CELL_SMS_RX_ACK = 7` / 8 bytes).
  - Voice IPC (`OB_CELL_VOICE_CMD = 8` / 76 bytes, `OB_CELL_VOICE_EVENT = 9` / 80 bytes, `OB_CELL_VOICE_IMS_STATUS = 10` / 80 bytes).
  - Shared character-device framing (`struct ob_cell_ipc_frame`, 2056 bytes with `OB_CELL_IPC_MAX_PAYLOAD = 2048`).
- `OneiOSCell.c`: registers `oneios_bridge_listen(ONEIOS_CH_CELL, ...)` (`oneios-cell=0` disables cleanly before reading bridge state), sends `OB_CELL_QUERY`, exposes:
  - `/dev/oneios-cell` (`0444`) and `sysctl kern.oneios_cell_state` / `kern.oneios_cell_data_enabled` (read-only status + `OB_CELL_IOC_SET_DATA` ioctl).
  - `/dev/oneios-cell-sms` (`0666`, minor 1): bidirectional `O_RDWR` IPC node (`imagent` uid 501); `write` accepts `OB_CELL_SMS_TX` / `OB_CELL_SMS_RX_ACK` (zeroing tail bytes before `oneios_bridge_send`), `read`/`select`/`FIONREAD`/`FIONBIO`/`IO_NDELAY` read from a bounded 32-slot ring (`OB_CELL_SMS_TX_RESULT` / `OB_CELL_SMS_RX`) with `msleep`/`wakeup` and `selrecord`/`selwakeup`.
  - `/dev/oneios-cell-voice` (`0666`, minor 2): bidirectional `O_RDWR` IPC node (`callservicesd` uid 501); `write` accepts `OB_CELL_VOICE_CMD`, `read`/`select`/`FIONREAD`/`FIONBIO`/`IO_NDELAY` read from a bounded 32-slot ring (`OB_CELL_VOICE_EVENT` / `OB_CELL_VOICE_IMS_STATUS`).
- `tests/host.sh` + `test_cell.c`: host C11 test (wire size/offsets for status, SMS, voice, and IPC frames, sanitizer scrubbing, boot-arg gate, sysctls, `/dev/oneios-cell` read/`OB_CELL_IOC_SET_DATA`, and `/dev/oneios-cell-{sms,voice}` bidirectional read/write/select/nonblock/overflow).
