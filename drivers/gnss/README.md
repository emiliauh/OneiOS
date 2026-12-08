# `drivers/gnss`: Guest GNSS Bridge Driver (`OB_CH_GNSS`)

BSD-universe bridge consumer ([OneiOSGnss.c](OneiOSGnss.c), [oneios_gnss_proto.h](oneios_gnss_proto.h)) exposing `/dev/oneios-gnss` (`0666`) over `OB_CH_GNSS = 10` (`drivers/bridge/oneios_bridge_proto.h`).

## Protocol & Device Interface

- **Wire structs (`oneios_gnss_proto.h`):**
  - `OB_GNSS_QUERY (1)`: guest -> host, empty payload
  - `OB_GNSS_START (2)`: guest -> host, `struct ob_gnss_start` (8 B: `min_interval_ms`, `mode`)
  - `OB_GNSS_STOP (3)`: guest -> host, empty payload
  - `OB_GNSS_STATE (4)`: host -> guest, `struct ob_gnss_state` (16 B: `version`, `flags`, `status`, `capabilities`)
  - `OB_GNSS_FIX (5)`: host -> guest, `struct ob_gnss_fix` (exact 80 B LE: `version@0`, `seq@4`, `flags@8`, `sv_used@12`, `sv_total@14`, `timestamp_ms@16`, `elapsed_ns@24`, `lat_deg@32`, `lon_deg@40`, `alt_m@48`, `speed_mps@56`, `bearing_deg@60`, `h_acc_m@64`, `v_acc_m@68`, `speed_acc_mps@72`, `bearing_acc_deg@76`)
- **`/dev/oneios-gnss`:**
  - `read()`: blocking reads of fixed 88-byte `struct ob_gnss_dev_event` via `msleep`/`wakeup` (no `poll()`/`<poll.h>`).
  - `write()` / `ioctl`: sends `OB_GNSS_START` (`OB_GNSS_IOC_START`), `OB_GNSS_STOP` (`OB_GNSS_IOC_STOP`), `OB_GNSS_QUERY` (`OB_GNSS_IOC_QUERY`), or queries cached state (`OB_GNSS_IOC_GET_STATE`).
  - Last-fd close automatically sends `OB_GNSS_STOP` when active so host `IGnss` never stays active without a guest consumer.

## Gates & Privacy

- Only registers `/dev/oneios-gnss` when `oneios_bridge_channels() & (1u << OB_CH_GNSS)` is advertised and `oneios-gnss != 0`.
- Sandbox access from `locationd` is separately gated opt-in by `0131-hosted-cell-ipc-sandbox.patch` (`/chosen/xnuhost gnss=1` or `oneios-gnss=1`, default `0`).
- Zero coordinate sysctls, zero raw coordinates logged, and zero floating-point operations in kernel space (`-mgeneral-regs-only` safe).

## Host Tests

Run `bash drivers/gnss/tests/host.sh`.
