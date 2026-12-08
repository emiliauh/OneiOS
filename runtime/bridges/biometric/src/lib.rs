// SPDX-License-Identifier: MIT
//! Host biometric bridge for OneiOS (`android.hardware.biometrics.fingerprint.IFingerprint/default`, v3).
//!
//! Privacy invariant: never logs raw biometric template bytes, HardwareAuthToken MACs,
//! user IDs, enrollment IDs, or AppleCredentialManager context handles.

pub mod ifingerprint;
pub mod proto;
pub mod service;

pub use ifingerprint::{
    CallbackSink, FingerprintBackend, FpSensorType, MockFingerprintBackend, SensorProps, SessionCallbackEvent,
};
#[cfg(any(target_os = "android", target_os = "linux"))]
pub use ifingerprint::BinderFingerprintBackend;
pub use proto::{
    ObBioAcquired, ObBioAuthStart, ObBioError, ObBioLockout, ObBioMatchFail, ObBioMatchOk, ObBioState,
    OB_BIO_ACQUIRED, OB_BIO_AUTH_CANCEL, OB_BIO_AUTH_START, OB_BIO_ENUMERATE, OB_BIO_ERROR, OB_BIO_LOCKOUT,
    OB_BIO_LOCKOUT_NONE, OB_BIO_LOCKOUT_PERMANENT, OB_BIO_LOCKOUT_TIMED, OB_BIO_MATCH_FAIL,
    OB_BIO_MATCH_FLAG_ACM_ARMED, OB_BIO_MATCH_FLAG_HAS_HAT, OB_BIO_MATCH_OK, OB_BIO_PROTO_VERSION, OB_BIO_QUERY,
    OB_BIO_SENSOR_FACE, OB_BIO_SENSOR_NONE, OB_BIO_SENSOR_OPTICAL_FP, OB_BIO_SENSOR_ULTRASONIC_FP, OB_BIO_STATE,
    OB_CH_BIOMETRIC,
};
pub use service::{BioService, BioTxFn};
