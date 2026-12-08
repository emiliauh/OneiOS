# `drivers/biometric`: Guest Biometric Bridge Driver (`OB_CH_BIOMETRIC`)

BSD-universe bridge consumer ([OneiOSBio.c](OneiOSBio.c), [oneios_bio_proto.h](oneios_bio_proto.h)) exposing `/dev/oneios-bio` (`0666`) over `OB_CH_BIOMETRIC = 11` (`drivers/bridge/oneios_bridge_proto.h`).

## Protocol & Device Interface

- **Wire structs (`oneios_bio_proto.h`):**
  - Guest -> Host:
    - `OB_BIO_QUERY (1)`: empty payload
    - `OB_BIO_AUTH_START (2)`: `struct ob_bio_auth_start` (24 B: `op_id`, `purpose`, `flags`, `pad`, `acm_ctx_id[16]`)
    - `OB_BIO_AUTH_CANCEL (3)`: empty payload
    - `OB_BIO_ENUMERATE (4)`: empty payload
  - Host -> Guest:
    - `OB_BIO_STATE (16)`: `struct ob_bio_state` (20 B: `version`, `available`, `sensor_type`, `enrolled_count`, `lockout_state`, `active`, `pad`, `sensor_id`, `lockout_ms`, `seq`)
    - `OB_BIO_ACQUIRED (17)`: `struct ob_bio_acquired` (12 B: `info`, `vendor_code`, `op_id`)
    - `OB_BIO_MATCH_OK (18)`: `struct ob_bio_match_ok` (16 B: `op_id`, `enrollment_id`, `flags`, `seq`)
    - `OB_BIO_MATCH_FAIL (19)`: `struct ob_bio_match_fail` (16 B: `op_id`, `reason`, `lockout_ms`, `seq`)
    - `OB_BIO_LOCKOUT (20)`: `struct ob_bio_lockout` (12 B: `permanent`, `duration_ms`, `seq`)
    - `OB_BIO_ERROR (21)`: `struct ob_bio_error` (12 B: `op_id`, `error`, `vendor_code`)
- **`/dev/oneios-bio`:**
  - `read()`: blocking reads of fixed 32-byte `struct ob_bio_event` via `msleep`/`wakeup` (`O_NONBLOCK` -> `EAGAIN`; zero `poll()` / `select` / `<poll.h>`).
  - `ioctl`: `OB_BIO_IOC_GET_STATE`, `OB_BIO_IOC_AUTH_START`, `OB_BIO_IOC_AUTH_CANCEL`, `OB_BIO_IOC_FACE_MATCH`, `OB_BIO_IOC_GET_MODE`.
  - Last-fd close automatically cancels any armed host auth via `OB_BIO_AUTH_CANCEL`.
- **Sysctls (`CTLFLAG_ANYBODY`, read-only):**
  - `kern.oneios_bio_mode` (`uint32_t`: `0=off, 1=auto, 2=fp-only, 3=face-only`)
  - `kern.oneios_bio_state` (`struct ob_bio_state`)

## Gates & Security

- Strictly opt-in (`oneios-bio=1` or mode `1..3`, or DT `/chosen/xnuhost/bio == 1`; default `0` leaves S24 Ultra untouched).
- `OB_BIO_MATCH_OK` and `OB_BIO_IOC_FACE_MATCH` arm kernel ACM (`oneios_acm_arm_biometry(ctx_id)`) strictly **before** waking the `biometrickitd` reader.
- Zero biometric templates, HAT MACs, enrollment IDs, or ACM context IDs logged; context IDs are wiped after use.

## Host Tests

Run `bash drivers/biometric/tests/host.sh`.
