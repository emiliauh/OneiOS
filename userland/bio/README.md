# OneiOS Biometrics Guest Library (`userland/bio/`)

Guest `arm64e` dylib (`liboneios-bio.dylib`, bundle ID `com.oneios.bio`) providing native iOS 27.2.1 (`24B156`) Face ID (`BiometricKitXPCServerPearl`, `BKDevicePearl`, `type = 2`) backed concurrently by:

1. **Samsung QFS4008 ultrasonic fingerprint** via `/dev/oneios-bio` (`OB_BIO_IOC_AUTH_START`, blocking `read()` loop, zero `poll()`/`select()`).
2. **Front-camera Vision Face ID** (`AVCaptureSession` front RGB camera + `VNDetectFaceRectanglesRequest` + `VNGenerateImageFeaturePrintRequest` loaded weakly via `dlopen`).
3. **`BiometricKitUI` front-RGB preview fallback** (`BKUIPearlVideoCaptureSession` `-_frontCamera` and `-configureFaceIDCoexistenceForCamera:` in `Preferences` / `SpringBoard`).

## Safety & Gating

- **Inert when disabled / S24 Ultra:** constructor checks `ob_bio_classify_process(getprogname())` (`biometrickitd`, `Preferences`, `SpringBoard`, `coreauthd` only) and `sysctlbyname("kern.oneios_bio_mode", ...)`. When `mode == 0` (`off`) or `ENOENT`, it returns immediately with **zero** hooks installed.
- **Modes (`kern.oneios_bio_mode`):** `0 = off`, `1 = auto (fp + face)`, `2 = fp-only`, `3 = face-only`.
- **Anti-spoof / noise guard:** matching requires **2 consecutive frames** with `VNFeaturePrintObservation` distance `<= 0.55f` within `1.5 s`, with lockout after `5` consecutive failed attempts.
- **Privacy:** zero raw camera frames/photos persisted anywhere; only `VNFeaturePrintObservation` vectors (`bio-face.archive`, `0600`, `NSFileProtectionCompleteUntilFirstUserAuthentication`) and `BKIdentity` metadata (`bio-identities.bin`, `0600`) are stored under `/private/var/mobile/Library/OneiOS/`. Zero PII/emails/secrets logged.

## Shared `/dev/oneios-bio` ABI

Defined in `oneios_bio_map.h` (matching `drivers/biometric/oneios_bio_proto.h`):

- Device: `/dev/oneios-bio`
- Sysctls: `kern.oneios_bio_mode` (`uint32_t`), `kern.oneios_bio_state` (`struct ob_bio_state`)
- Packed structs: `ob_bio_state` (20 B), `ob_bio_auth_start` (24 B), `ob_bio_face_match` (28 B), `ob_bio_event` (32 B framing `msg_type`, `payload_len`, `payload[24]` for `ob_bio_state`/`ob_bio_acquired`/`ob_bio_match_ok`/`ob_bio_match_fail`/`ob_bio_lockout`/`ob_bio_error`)
- Ioctls: `OB_BIO_IOC_GET_STATE`, `OB_BIO_IOC_AUTH_START`, `OB_BIO_IOC_AUTH_CANCEL`, `OB_BIO_IOC_FACE_MATCH`, `OB_BIO_IOC_GET_MODE`

## Build & Host Tests

```sh
chmod +x userland/bio/tests/host.sh
bash userland/bio/tests/host.sh
make -C userland/bio
```

Host tests run pure-C ABI, role/mode gating, 8-bin pose & QFS4008 touch enrollment, 2-frame Vision matcher + 5-failure lockout, `BKIdentity` persistence serialization, and ACM `'DRCS'` packet checks under ASan + UBSan, plus `arm64e` dylib compilation and 4 KiB ad-hoc signing on macOS (`out/userland/bio/liboneios-bio.dylib` + `cdhashes.txt`). Not phone-booted yet.
