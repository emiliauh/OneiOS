# `onebio` (`runtime/bridges/biometric`)

Host biometric bridge for OneiOS targeting Samsung Galaxy S25 Ultra's Qualcomm QFS4008 ultrasonic fingerprint sensor via Android Stable AIDL `android.hardware.biometrics.fingerprint.IFingerprint/default` (v3, hash `637371b53fb7faf9bd43aa51b72c23852d6e6d96`).

## Modules

- `src/proto.rs`: Pure-Rust little-endian codecs for `OB_CH_BIOMETRIC = 11` matching `drivers/biometric/oneios_bio_proto.h`. `Debug` redacts `acm_ctx_id` and `enrollment_id`.
- `src/ifingerprint.rs`: `FingerprintBackend` trait, `SensorProps` / `ISessionCallback` AIDL v3 parcel decoders, `MockFingerprintBackend`, and `BinderFingerprintBackend` (gated on `cfg(any(target_os = "android", target_os = "linux"))`).
- `src/service.rs`: `BioService` state machine managing on-demand `ISession` creation, `enumerateEnrollments()`, single-active `ICancellationSignal` cancellation on re-auth/cancel, `OB_BIO_*` TX notifications, and guaranteed `ISession::close()` (ordinal `11`) + handle release on `shutdown()` / `Drop` so One UI cleanly re-acquires the sensor on `phone return`.
