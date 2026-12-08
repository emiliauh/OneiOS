// SPDX-License-Identifier: MIT
//! Stable AIDL `android.hardware.biometrics.fingerprint.IFingerprint` (v3) client, `ISession`,
//! `ISessionCallback` receiver, `ICancellationSignal`, and privacy-preserving parcel codecs.
//!
//! Verified against live Galaxy S25 Ultra QFS4008 (`IFingerprint/default`, v3,
//! hash `637371b53fb7faf9bd43aa51b72c23852d6e6d96`).

use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

pub const INSTANCE: &str = "android.hardware.biometrics.fingerprint.IFingerprint/default";
pub const IFINGERPRINT_DESCRIPTOR: &str = "android.hardware.biometrics.fingerprint.IFingerprint";
pub const ISESSION_DESCRIPTOR: &str = "android.hardware.biometrics.fingerprint.ISession";
pub const ISESSION_CALLBACK_DESCRIPTOR: &str = "android.hardware.biometrics.fingerprint.ISessionCallback";
pub const ICANCELLATION_SIGNAL_DESCRIPTOR: &str = "android.hardware.biometrics.common.ICancellationSignal";

pub const VERSION: i32 = 3;
pub const HASH: &str = "637371b53fb7faf9bd43aa51b72c23852d6e6d96";

// IFingerprint 1-based binder transaction ordinals (v3).
pub const TX_GET_SENSOR_PROPS: u32 = 1;
pub const TX_CREATE_SESSION: u32 = 2;

// ISession 1-based binder transaction ordinals (v3).
pub const SESSION_GENERATE_CHALLENGE: u32 = 1;
pub const SESSION_REVOKE_CHALLENGE: u32 = 2;
pub const SESSION_AUTHENTICATE: u32 = 4;
pub const SESSION_DETECT_INTERACTION: u32 = 5;
pub const SESSION_ENUMERATE_ENROLLMENTS: u32 = 6;
pub const SESSION_CLOSE: u32 = 11;

// ISessionCallback 1-based binder transaction ordinals (v3).
pub const CB_ON_CHALLENGE_GENERATED: u32 = 1;
pub const CB_ON_ACQUIRED: u32 = 3;
pub const CB_ON_ERROR: u32 = 4;
pub const CB_ON_AUTHENTICATION_SUCCEEDED: u32 = 6;
pub const CB_ON_AUTHENTICATION_FAILED: u32 = 7;
pub const CB_ON_LOCKOUT_TIMED: u32 = 8;
pub const CB_ON_LOCKOUT_PERMANENT: u32 = 9;
pub const CB_ON_LOCKOUT_CLEARED: u32 = 10;
pub const CB_ON_INTERACTION_DETECTED: u32 = 11;
pub const CB_ON_ENROLLMENTS_ENUMERATED: u32 = 12;
pub const CB_ON_SESSION_CLOSED: u32 = 16;

// ICancellationSignal 1-based binder transaction ordinals (v3).
pub const CANCEL_TX_CANCEL: u32 = 1;

// Standard AIDL binder meta-transaction codes.
pub const META_INTERFACE: u32 = 0x5f4e_5446;
pub const META_PING: u32 = 0x5f50_4e47;
pub const META_GET_VERSION: u32 = 0x00ff_ffff;
pub const META_GET_HASH: u32 = 0x00ff_fffe;

pub const CALLBACK_COOKIE: u64 = 0x4249_4f43_4200_0001;
pub const FINGERPRINT_DEATH_COOKIE: u64 = 0x4249_4f44_4541_5448;

// AIDL Error codes (`android.hardware.biometrics.fingerprint.Error`).
pub const ERR_HW_UNAVAILABLE: i32 = 1;
pub const ERR_UNABLE_TO_PROCESS: i32 = 2;
pub const ERR_TIMEOUT: i32 = 3;
pub const ERR_NO_SPACE: i32 = 4;
pub const ERR_CANCELED: i32 = 5;
pub const ERR_UNABLE_TO_REMOVE: i32 = 6;
pub const ERR_VENDOR: i32 = 7;
pub const ERR_BAD_CALIBRATION: i32 = 8;
pub const ERR_POWER_BUTTON_PRESSED: i32 = 9;

const HEADER_SYST: u32 = 0x5359_5354;
const PARCEL_LIMIT: usize = 16384;

/// `android.hardware.biometrics.fingerprint.FingerprintSensorType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpSensorType {
    Unknown,
    Rear,
    UnderDisplayUltrasonic,
    UnderDisplayOptical,
    PowerButton,
    HomeButton,
    Other(i32),
}

impl FpSensorType {
    pub fn from_aidl(raw: i32) -> Self {
        match raw {
            0 => Self::Unknown,
            1 => Self::Rear,
            2 => Self::UnderDisplayUltrasonic,
            3 => Self::UnderDisplayOptical,
            4 => Self::PowerButton,
            5 => Self::HomeButton,
            other => Self::Other(other),
        }
    }

    pub fn to_wire_sensor_type(self) -> u8 {
        match self {
            Self::UnderDisplayOptical => crate::proto::OB_BIO_SENSOR_OPTICAL_FP,
            Self::Unknown => crate::proto::OB_BIO_SENSOR_NONE,
            _ => crate::proto::OB_BIO_SENSOR_ULTRASONIC_FP,
        }
    }
}

/// Decoded `android.hardware.biometrics.fingerprint.SensorProps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorProps {
    pub sensor_id: i32,
    pub sensor_strength: i32,
    pub max_enrollments_per_user: i32,
    pub sensor_type: FpSensorType,
}

impl Default for SensorProps {
    fn default() -> Self {
        Self {
            sensor_id: 0,
            sensor_strength: 2,
            max_enrollments_per_user: 4,
            sensor_type: FpSensorType::UnderDisplayUltrasonic,
        }
    }
}

/// Asynchronous event delivered from `ISessionCallback` or HAL binder death.
///
/// Privacy invariant: `fmt::Debug` redacts `enrollment_id`; no HAT MACs, user IDs,
/// or enrollment ID arrays are retained.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionCallbackEvent {
    ChallengeGenerated,
    Acquired { info: i32, vendor_code: i32 },
    Error { error: i32, vendor_code: i32 },
    AuthenticationSucceeded { enrollment_id: i32, has_hat: bool },
    AuthenticationFailed,
    LockoutTimed { duration_ms: i64 },
    LockoutPermanent,
    LockoutCleared,
    InteractionDetected,
    EnrollmentsEnumerated { count: usize },
    SessionClosed,
    BinderDied(u64),
}

impl fmt::Debug for SessionCallbackEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChallengeGenerated => f.write_str("ChallengeGenerated"),
            Self::Acquired { info, vendor_code } => {
                f.debug_struct("Acquired").field("info", info).field("vendor_code", vendor_code).finish()
            }
            Self::Error { error, vendor_code } => {
                f.debug_struct("Error").field("error", error).field("vendor_code", vendor_code).finish()
            }
            Self::AuthenticationSucceeded { has_hat, .. } => f
                .debug_struct("AuthenticationSucceeded")
                .field("enrollment_id", &"[REDACTED]")
                .field("has_hat", has_hat)
                .finish(),
            Self::AuthenticationFailed => f.write_str("AuthenticationFailed"),
            Self::LockoutTimed { duration_ms } => {
                f.debug_struct("LockoutTimed").field("duration_ms", duration_ms).finish()
            }
            Self::LockoutPermanent => f.write_str("LockoutPermanent"),
            Self::LockoutCleared => f.write_str("LockoutCleared"),
            Self::InteractionDetected => f.write_str("InteractionDetected"),
            Self::EnrollmentsEnumerated { count } => {
                f.debug_struct("EnrollmentsEnumerated").field("count", count).finish()
            }
            Self::SessionClosed => f.write_str("SessionClosed"),
            Self::BinderDied(cookie) => f.debug_tuple("BinderDied").field(cookie).finish(),
        }
    }
}

pub type CallbackSink = Arc<dyn Fn(SessionCallbackEvent) + Send + Sync>;

/// Unified cursor over either pure-Rust `WireReader` or `onebridges::hal::aidl::Reader`.
pub trait ParcelCursor {
    fn is_bad(&self) -> bool;
    fn mark_bad(&mut self);
    fn position(&self) -> usize;
    fn set_position(&mut self, pos: usize);
    fn i32(&mut self) -> i32;
    fn i64(&mut self) -> i64;
    fn string(&mut self, max_chars: usize) -> Option<String>;
    fn bytes(&mut self) -> Option<&[u8]>;
    fn parcelable(&mut self) -> Option<usize>;
    fn token(&mut self, expected: &str) -> bool;
    fn i32s(&mut self, max: usize) -> Option<Vec<i32>>;
}

/// Pure-Rust AIDL parcel builder for host unit tests without Linux binder FFI.
#[derive(Clone, Default)]
pub struct WireParcel {
    data: Vec<u8>,
    overflow: bool,
}

impl WireParcel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_token(descriptor: &str) -> Self {
        let mut p = Self::new();
        p.put_token(descriptor);
        p
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    fn room(&mut self, len: usize) -> Option<usize> {
        let padded = (len + 3) & !3;
        if self.overflow || padded > PARCEL_LIMIT.saturating_sub(self.data.len()) {
            self.overflow = true;
            return None;
        }
        let at = self.data.len();
        self.data.resize(at + padded, 0);
        Some(at)
    }

    pub fn put_i32(&mut self, value: i32) {
        if let Some(at) = self.room(4) {
            self.data[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
    }

    pub fn put_u32(&mut self, value: u32) {
        self.put_i32(value as i32);
    }

    pub fn put_i64(&mut self, value: i64) {
        self.put_u32(value as u32);
        self.put_u32((value as u64 >> 32) as u32);
    }

    pub fn put_str(&mut self, text: &str) {
        let utf16: Vec<u16> = text.encode_utf16().collect();
        self.put_i32(utf16.len() as i32);
        if let Some(at) = self.room((utf16.len() + 1) * 2) {
            for (i, unit) in utf16.into_iter().enumerate() {
                self.data[at + 2 * i..at + 2 * i + 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_i32(bytes.len() as i32);
        if let Some(at) = self.room(bytes.len()) {
            self.data[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    pub fn put_token(&mut self, descriptor: &str) {
        self.put_u32(0x8000_0000);
        self.put_i32(-1);
        self.put_u32(HEADER_SYST);
        self.put_str(descriptor);
    }

    pub fn put_parcelable(&mut self, body: impl FnOnce(&mut WireParcel)) {
        self.put_i32(1);
        let at = self.data.len();
        self.put_i32(0);
        body(self);
        if !self.overflow {
            let size = (self.data.len() - at) as i32;
            self.data[at..at + 4].copy_from_slice(&size.to_ne_bytes());
        }
    }
}

/// Pure-Rust AIDL parcel reader for host unit tests without Linux binder FFI.
pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
    bad: bool,
}

impl<'a> WireReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bad: false }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let padded = len.checked_add(3).map(|n| n & !3)?;
        if self.bad || padded > self.data.len().saturating_sub(self.pos) {
            self.bad = true;
            return None;
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += padded;
        Some(s)
    }
}

impl ParcelCursor for WireReader<'_> {
    fn is_bad(&self) -> bool {
        self.bad
    }
    fn mark_bad(&mut self) {
        self.bad = true;
    }
    fn position(&self) -> usize {
        self.pos
    }
    fn set_position(&mut self, pos: usize) {
        if pos <= self.data.len() {
            self.pos = pos;
        } else {
            self.bad = true;
        }
    }
    fn i32(&mut self) -> i32 {
        self.take(4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i64(&mut self) -> i64 {
        let lo = self.i32() as u32 as u64;
        let hi = self.i32() as u32 as u64;
        (hi << 32 | lo) as i64
    }
    fn string(&mut self, max_chars: usize) -> Option<String> {
        let n = self.i32();
        if self.bad {
            return None;
        }
        if n == -1 {
            return Some(String::new());
        }
        if n < 0 || (n as usize) > self.data.len().saturating_sub(self.pos) / 2 {
            self.bad = true;
            return None;
        }
        let raw = self.take((n as usize + 1) * 2)?;
        let count = (n as usize).min(max_chars);
        let units: Vec<u16> = (0..count).map(|i| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }
    fn bytes(&mut self) -> Option<&[u8]> {
        let n = self.i32();
        if self.bad {
            return None;
        }
        if n == -1 {
            return Some(&[]);
        }
        if n < 0 {
            self.bad = true;
            return None;
        }
        self.take(n as usize)
    }
    fn parcelable(&mut self) -> Option<usize> {
        let marker = self.i32();
        if self.bad || marker != 1 {
            if marker != 0 {
                self.bad = true;
            }
            return None;
        }
        let start = self.pos;
        let size = self.i32();
        if self.bad || size < 4 || (size as usize) > self.data.len().saturating_sub(start) {
            self.bad = true;
            return None;
        }
        Some(start + size as usize)
    }
    fn token(&mut self, expected: &str) -> bool {
        let _policy = self.i32();
        let _work = self.i32();
        let _header = self.i32();
        self.string(127).is_some_and(|s| s == expected)
    }
    fn i32s(&mut self, max: usize) -> Option<Vec<i32>> {
        let count = self.i32();
        if self.bad || count < 0 {
            return if count == -1 && !self.bad { Some(Vec::new()) } else { None };
        }
        let mut out = Vec::new();
        for _ in 0..count {
            let v = self.i32();
            if self.bad {
                return None;
            }
            if out.len() < max {
                out.push(v);
            }
        }
        Some(out)
    }
}

/// Decodes `SensorProps[]` returned by `IFingerprint::getSensorProps()`.
pub fn decode_sensor_props_array(r: &mut impl ParcelCursor) -> Result<Vec<SensorProps>, i32> {
    let count = r.i32();
    if r.is_bad() {
        return Err(-74);
    }
    if count <= 0 {
        return Ok(Vec::new());
    }
    let count = (count as usize).min(16);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(prop_end) = r.parcelable() else {
            return Err(-74);
        };
        let Some(common_end) = r.parcelable() else {
            return Err(-74);
        };
        let sensor_id = r.i32();
        let sensor_strength = r.i32();
        let max_enrollments_per_user = r.i32();
        if r.is_bad() || r.position() > common_end {
            r.mark_bad();
            return Err(-74);
        }
        r.set_position(common_end);
        let sensor_type_raw = r.i32();
        if r.is_bad() || r.position() > prop_end {
            r.mark_bad();
            return Err(-74);
        }
        r.set_position(prop_end);
        out.push(SensorProps {
            sensor_id,
            sensor_strength,
            max_enrollments_per_user,
            sensor_type: FpSensorType::from_aidl(sensor_type_raw),
        });
    }
    Ok(out)
}

/// Validates and skips `android.hardware.keymaster.HardwareAuthToken` without storing or logging
/// user IDs, challenges, or MAC bytes. Returns `Ok(has_hat)`.
fn decode_hat_present(r: &mut impl ParcelCursor) -> Result<bool, i32> {
    let pos_before = r.position();
    let Some(hat_end) = r.parcelable() else {
        if r.is_bad() {
            return Err(-2_147_483_647);
        }
        return Ok(false);
    };
    // Read challenge, userId, authenticatorId, authenticatorType, timestamp parcelable, mac[] if present,
    // without retaining any sensitive field.
    let _challenge = r.i64();
    let _user_id = r.i64();
    let _auth_id = r.i64();
    let _auth_type = r.i32();
    if r.position() + 4 <= hat_end {
        if let Some(ts_end) = r.parcelable() {
            r.set_position(ts_end);
        }
    }
    let has_mac = if r.position() + 4 <= hat_end { r.bytes().is_some_and(|b| !b.is_empty()) } else { false };
    if r.is_bad() || r.position() > hat_end || hat_end <= pos_before {
        r.mark_bad();
        return Err(-2_147_483_647);
    }
    r.set_position(hat_end);
    Ok(has_mac || hat_end > pos_before + 8)
}

/// Decodes one incoming `ISessionCallback` transaction into a [`SessionCallbackEvent`].
pub fn decode_callback_event(
    cookie: u64,
    code: u32,
    r: &mut impl ParcelCursor,
) -> Result<Option<SessionCallbackEvent>, i32> {
    if cookie != CALLBACK_COOKIE {
        return Err(-74);
    }
    if matches!(code, META_INTERFACE | META_PING | META_GET_VERSION | META_GET_HASH) {
        return Ok(None);
    }
    if !r.token(ISESSION_CALLBACK_DESCRIPTOR) {
        return Err(-2_147_483_647);
    }

    let ev = match code {
        CB_ON_CHALLENGE_GENERATED => {
            let _challenge = r.i64();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            SessionCallbackEvent::ChallengeGenerated
        }
        CB_ON_ACQUIRED => {
            let info = r.i32();
            let vendor_code = r.i32();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            SessionCallbackEvent::Acquired { info, vendor_code }
        }
        CB_ON_ERROR => {
            let error = r.i32();
            let vendor_code = r.i32();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            SessionCallbackEvent::Error { error, vendor_code }
        }
        CB_ON_AUTHENTICATION_SUCCEEDED => {
            let enrollment_id = r.i32();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            let has_hat = decode_hat_present(r)?;
            SessionCallbackEvent::AuthenticationSucceeded { enrollment_id, has_hat }
        }
        CB_ON_AUTHENTICATION_FAILED => SessionCallbackEvent::AuthenticationFailed,
        CB_ON_LOCKOUT_TIMED => {
            let duration_ms = r.i64();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            SessionCallbackEvent::LockoutTimed { duration_ms }
        }
        CB_ON_LOCKOUT_PERMANENT => SessionCallbackEvent::LockoutPermanent,
        CB_ON_LOCKOUT_CLEARED => SessionCallbackEvent::LockoutCleared,
        CB_ON_INTERACTION_DETECTED => SessionCallbackEvent::InteractionDetected,
        CB_ON_ENROLLMENTS_ENUMERATED => {
            let ids = r.i32s(64).ok_or(-2_147_483_647)?;
            SessionCallbackEvent::EnrollmentsEnumerated { count: ids.len() }
        }
        CB_ON_SESSION_CLOSED => SessionCallbackEvent::SessionClosed,
        _ => return Err(-74),
    };
    Ok(Some(ev))
}

/// Abstracts `IFingerprint` / `ISession` / `ICancellationSignal` across live `/dev/binder`
/// (Android/Linux) and in-process mock tests.
pub trait FingerprintBackend: Send + Sync {
    fn sensor_props(&self) -> Result<Vec<SensorProps>, i32>;
    fn open_session(&self, sensor_id: i32, user_id: i32, sink: CallbackSink) -> Result<(), i32>;
    fn enumerate_enrollments(&self) -> Result<(), i32>;
    fn authenticate(&self, operation_id: i64) -> Result<(), i32>;
    fn detect_interaction(&self) -> Result<(), i32>;
    fn cancel_auth(&self) -> Result<(), i32>;
    fn close_session(&self) -> Result<(), i32>;
    fn is_dead(&self) -> bool {
        false
    }
}

/// Scriptable mock backend for unit testing [`crate::service::BioService`] state transitions.
pub struct MockFingerprintBackend {
    inner: Mutex<MockInner>,
    dead: AtomicBool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockCall {
    SensorProps,
    OpenSession { sensor_id: i32, user_id: i32 },
    EnumerateEnrollments,
    Authenticate { operation_id: i64 },
    DetectInteraction,
    CancelAuth { cancel_id: u64 },
    CloseSession,
}

struct MockInner {
    props: Vec<SensorProps>,
    calls: Vec<MockCall>,
    sink: Option<CallbackSink>,
    session_open: bool,
    active_cancel_id: Option<u64>,
    next_cancel_id: u64,
    queued_events: VecDeque<SessionCallbackEvent>,
}

impl Default for MockFingerprintBackend {
    fn default() -> Self {
        Self::new(vec![SensorProps::default()])
    }
}

impl MockFingerprintBackend {
    pub fn new(props: Vec<SensorProps>) -> Self {
        Self {
            inner: Mutex::new(MockInner {
                props,
                calls: Vec::new(),
                sink: None,
                session_open: false,
                active_cancel_id: None,
                next_cancel_id: 1,
                queued_events: VecDeque::new(),
            }),
            dead: AtomicBool::new(false),
        }
    }

    pub fn calls(&self) -> Vec<MockCall> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).calls.clone()
    }

    pub fn active_cancel_id(&self) -> Option<u64> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active_cancel_id
    }

    pub fn session_open(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).session_open
    }

    /// Emits a callback event synchronously (with internal mutex dropped).
    pub fn emit(&self, ev: SessionCallbackEvent) {
        let sink = self.inner.lock().unwrap_or_else(PoisonError::into_inner).sink.clone();
        if let Some(cb) = sink {
            cb(ev);
        }
    }

    /// Queues an event to be delivered immediately after the next `enumerate_enrollments` or `authenticate`.
    pub fn queue_event(&self, ev: SessionCallbackEvent) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).queued_events.push_back(ev);
    }

    pub fn set_dead(&self, dead: bool) {
        self.dead.store(dead, Ordering::Release);
    }

    fn drain_queued(&self) {
        loop {
            let (ev, sink) = {
                let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(ev) = g.queued_events.pop_front() else {
                    break;
                };
                (ev, g.sink.clone())
            };
            if let Some(cb) = sink {
                cb(ev);
            }
        }
    }
}

impl FingerprintBackend for MockFingerprintBackend {
    fn sensor_props(&self) -> Result<Vec<SensorProps>, i32> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.calls.push(MockCall::SensorProps);
        Ok(g.props.clone())
    }

    fn open_session(&self, sensor_id: i32, user_id: i32, sink: CallbackSink) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.calls.push(MockCall::OpenSession { sensor_id, user_id });
        g.session_open = true;
        g.sink = Some(sink);
        Ok(())
    }

    fn enumerate_enrollments(&self) -> Result<(), i32> {
        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !g.session_open {
                return Err(-19);
            }
            g.calls.push(MockCall::EnumerateEnrollments);
        }
        self.drain_queued();
        Ok(())
    }

    fn authenticate(&self, operation_id: i64) -> Result<(), i32> {
        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !g.session_open {
                return Err(-19);
            }
            if let Some(prev) = g.active_cancel_id.take() {
                g.calls.push(MockCall::CancelAuth { cancel_id: prev });
            }
            let cid = g.next_cancel_id;
            g.next_cancel_id += 1;
            g.active_cancel_id = Some(cid);
            g.calls.push(MockCall::Authenticate { operation_id });
        }
        self.drain_queued();
        Ok(())
    }

    fn detect_interaction(&self) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.session_open {
            return Err(-19);
        }
        if let Some(prev) = g.active_cancel_id.take() {
            g.calls.push(MockCall::CancelAuth { cancel_id: prev });
        }
        let cid = g.next_cancel_id;
        g.next_cancel_id += 1;
        g.active_cancel_id = Some(cid);
        g.calls.push(MockCall::DetectInteraction);
        Ok(())
    }

    fn cancel_auth(&self) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cid) = g.active_cancel_id.take() {
            g.calls.push(MockCall::CancelAuth { cancel_id: cid });
        }
        Ok(())
    }

    fn close_session(&self) -> Result<(), i32> {
        let sink = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cid) = g.active_cancel_id.take() {
                g.calls.push(MockCall::CancelAuth { cancel_id: cid });
            }
            if !g.session_open {
                return Ok(());
            }
            g.session_open = false;
            g.calls.push(MockCall::CloseSession);
            g.sink.clone()
        };
        if let Some(cb) = sink {
            cb(SessionCallbackEvent::SessionClosed);
        }
        Ok(())
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
}

// ---- Live Linux / Android /dev/binder implementation ----------------------------------------------------

#[cfg(any(target_os = "android", target_os = "linux"))]
mod live {
    use super::*;
    use onebridges::hal::{self, aidl, binder};

    impl ParcelCursor for aidl::Reader<'_> {
        fn is_bad(&self) -> bool {
            aidl::Reader::is_bad(self)
        }
        fn mark_bad(&mut self) {
            aidl::Reader::mark_bad(self);
        }
        fn position(&self) -> usize {
            aidl::Reader::position(self)
        }
        fn set_position(&mut self, pos: usize) {
            aidl::Reader::set_position(self, pos);
        }
        fn i32(&mut self) -> i32 {
            aidl::Reader::i32(self)
        }
        fn i64(&mut self) -> i64 {
            aidl::Reader::i64(self)
        }
        fn string(&mut self, max_chars: usize) -> Option<String> {
            aidl::Reader::string(self, max_chars)
        }
        fn bytes(&mut self) -> Option<&[u8]> {
            aidl::Reader::bytes(self)
        }
        fn parcelable(&mut self) -> Option<usize> {
            aidl::Reader::parcelable(self)
        }
        fn token(&mut self, expected: &str) -> bool {
            aidl::Reader::token(self, expected)
        }
        fn i32s(&mut self, max: usize) -> Option<Vec<i32>> {
            aidl::Reader::i32s(self, max)
        }
    }

    pub struct BinderFingerprintBackend {
        conn: aidl::Connection,
        hal_handle: u32,
        version: i32,
        hash: String,
        session_handle: Mutex<Option<u32>>,
        cancel_handle: Mutex<Option<u32>>,
        sink: Arc<Mutex<Option<CallbackSink>>>,
        binder_dead: Arc<AtomicBool>,
    }

    impl BinderFingerprintBackend {
        pub fn open(device: Option<&str>) -> Result<Self, String> {
            let sink: Arc<Mutex<Option<CallbackSink>>> = Arc::new(Mutex::new(None));
            let binder_dead = Arc::new(AtomicBool::new(false));
            let sink_for_looper = Arc::clone(&sink);
            let sink_for_death = Arc::clone(&sink);
            let dead_for_death = Arc::clone(&binder_dead);

            let conn = aidl::Connection::open(
                device,
                Some(Box::new(move |cookie, code, _one_way, r| {
                    if cookie != CALLBACK_COOKIE {
                        return Err(aidl::UNKNOWN_TRANSACTION);
                    }
                    if let Some(std_reply) = aidl::standard(code, ISESSION_CALLBACK_DESCRIPTOR, VERSION, HASH) {
                        return Ok(std_reply);
                    }
                    let ev = decode_callback_event(cookie, code, r)?;
                    if let Some(ev) = ev {
                        let cb = sink_for_looper.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        if let Some(cb) = cb {
                            cb(ev);
                        }
                    }
                    let mut reply = aidl::Parcel::new();
                    reply.put_ok();
                    Ok(reply)
                })),
                Some(Box::new(move |cookie| {
                    dead_for_death.store(true, Ordering::Release);
                    let cb = sink_for_death.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    if let Some(cb) = cb {
                        cb(SessionCallbackEvent::BinderDied(cookie));
                    }
                })),
            )
            .map_err(|e| format!("{INSTANCE}: binder open failed ({})", binder::strerror(e.errno())))?;

            let mut p = hal::parcel(hal::SERVICE_MANAGER);
            p.put_str(INSTANCE);
            let hal_handle = conn
                .call(0, hal::SM_GET_SERVICE, &p, |r| aidl::take_handle(&conn, r))
                .map_err(|e| format!("{INSTANCE}: getService failed ({})", hal::error_text(e.rc)))?;

            let descriptor = conn
                .call(hal_handle, aidl::INTERFACE, &aidl::Parcel::new(), |r| r.string(95).ok_or(-libc::EPROTO))
                .map_err(|e| {
                    conn.release(hal_handle);
                    format!("{INSTANCE}: INTERFACE failed ({})", hal::error_text(e.rc))
                })?;
            if descriptor != IFINGERPRINT_DESCRIPTOR {
                conn.release(hal_handle);
                return Err(format!("{INSTANCE}: unexpected descriptor {descriptor:?}"));
            }
            let _ = conn.watch(hal_handle, FINGERPRINT_DEATH_COOKIE);
            let version = conn
                .call(hal_handle, aidl::GET_VERSION, &hal::parcel(IFINGERPRINT_DESCRIPTOR), aidl::take_i32)
                .unwrap_or(0);
            let hash = conn
                .call(hal_handle, aidl::GET_HASH, &hal::parcel(IFINGERPRINT_DESCRIPTOR), |r| {
                    r.string(128).ok_or(-libc::EPROTO)
                })
                .unwrap_or_default();

            Ok(Self {
                conn,
                hal_handle,
                version,
                hash,
                session_handle: Mutex::new(None),
                cancel_handle: Mutex::new(None),
                sink,
                binder_dead,
            })
        }

        pub fn version(&self) -> i32 {
            self.version
        }

        pub fn hash(&self) -> &str {
            &self.hash
        }

        fn release_cancel_handle(&self) {
            if let Some(h) = self.cancel_handle.lock().unwrap_or_else(PoisonError::into_inner).take() {
                self.conn.release(h);
            }
        }
    }

    impl Drop for BinderFingerprintBackend {
        fn drop(&mut self) {
            let _ = self.close_session();
            *self.sink.lock().unwrap_or_else(PoisonError::into_inner) = None;
            if self.hal_handle != 0 {
                self.conn.release(self.hal_handle);
                self.hal_handle = 0;
            }
        }
    }

    impl FingerprintBackend for BinderFingerprintBackend {
        fn sensor_props(&self) -> Result<Vec<SensorProps>, i32> {
            self.conn
                .call(self.hal_handle, TX_GET_SENSOR_PROPS, &hal::parcel(IFINGERPRINT_DESCRIPTOR), |r| {
                    decode_sensor_props_array(r).map_err(|_| -libc::EPROTO)
                })
                .map_err(|e| e.rc)
        }

        fn open_session(&self, sensor_id: i32, user_id: i32, sink: CallbackSink) -> Result<(), i32> {
            let _ = self.close_session();
            *self.sink.lock().unwrap_or_else(PoisonError::into_inner) = Some(sink);
            let mut p = aidl::Parcel::with_token(IFINGERPRINT_DESCRIPTOR);
            p.put_i32(sensor_id);
            p.put_i32(user_id);
            p.put_local(CALLBACK_COOKIE);
            let session_h = self
                .conn
                .call(self.hal_handle, TX_CREATE_SESSION, &p, |r| aidl::take_handle(&self.conn, r))
                .map_err(|e| e.rc)?;
            *self.session_handle.lock().unwrap_or_else(PoisonError::into_inner) = Some(session_h);
            Ok(())
        }

        fn enumerate_enrollments(&self) -> Result<(), i32> {
            let session_h =
                (*self.session_handle.lock().unwrap_or_else(PoisonError::into_inner)).ok_or(-libc::ENODEV)?;
            self.conn
                .call_void(session_h, SESSION_ENUMERATE_ENROLLMENTS, &hal::parcel(ISESSION_DESCRIPTOR))
                .map_err(|e| e.rc)
        }

        fn authenticate(&self, operation_id: i64) -> Result<(), i32> {
            let _ = self.cancel_auth();
            let session_h =
                (*self.session_handle.lock().unwrap_or_else(PoisonError::into_inner)).ok_or(-libc::ENODEV)?;
            let mut p = aidl::Parcel::with_token(ISESSION_DESCRIPTOR);
            p.put_i64(operation_id);
            let cancel_h = self
                .conn
                .call(session_h, SESSION_AUTHENTICATE, &p, |r| match r.binder() {
                    aidl::Object::Handle(h) => self.conn.acquire(h).map(|()| Some(h)),
                    aidl::Object::Null if !r.is_bad() => Ok(None),
                    _ => Err(-libc::EPROTO),
                })
                .map_err(|e| e.rc)?;
            *self.cancel_handle.lock().unwrap_or_else(PoisonError::into_inner) = cancel_h;
            Ok(())
        }

        fn detect_interaction(&self) -> Result<(), i32> {
            let _ = self.cancel_auth();
            let session_h =
                (*self.session_handle.lock().unwrap_or_else(PoisonError::into_inner)).ok_or(-libc::ENODEV)?;
            let cancel_h = self
                .conn
                .call(session_h, SESSION_DETECT_INTERACTION, &hal::parcel(ISESSION_DESCRIPTOR), |r| match r.binder() {
                    aidl::Object::Handle(h) => self.conn.acquire(h).map(|()| Some(h)),
                    aidl::Object::Null if !r.is_bad() => Ok(None),
                    _ => Err(-libc::EPROTO),
                })
                .map_err(|e| e.rc)?;
            *self.cancel_handle.lock().unwrap_or_else(PoisonError::into_inner) = cancel_h;
            Ok(())
        }

        fn cancel_auth(&self) -> Result<(), i32> {
            let cancel_h = self.cancel_handle.lock().unwrap_or_else(PoisonError::into_inner).take();
            let Some(h) = cancel_h else {
                return Ok(());
            };
            let res = self
                .conn
                .call_void(h, CANCEL_TX_CANCEL, &hal::parcel(ICANCELLATION_SIGNAL_DESCRIPTOR))
                .map_err(|e| e.rc);
            self.conn.release(h);
            res
        }

        fn close_session(&self) -> Result<(), i32> {
            let _ = self.cancel_auth();
            self.release_cancel_handle();
            let session_h = self.session_handle.lock().unwrap_or_else(PoisonError::into_inner).take();
            let Some(h) = session_h else {
                return Ok(());
            };
            let res = self.conn.call_void(h, SESSION_CLOSE, &hal::parcel(ISESSION_DESCRIPTOR)).map_err(|e| e.rc);
            self.conn.release(h);
            res
        }

        fn is_dead(&self) -> bool {
            self.binder_dead.load(Ordering::Acquire)
        }
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub use live::BinderFingerprintBackend;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_props_decode_skips_trailing_fields() {
        let mut p = WireParcel::new();
        p.put_i32(1);
        p.put_parcelable(|prop| {
            prop.put_parcelable(|common| {
                common.put_i32(0); // sensorId
                common.put_i32(2); // sensorStrength: STRONG
                common.put_i32(4); // maxEnrollmentsPerUser
                common.put_i32(0); // componentInfo[] empty
            });
            prop.put_i32(2); // UNDER_DISPLAY_ULTRASONIC
            prop.put_i32(0); // sensorLocations[]
            prop.put_i32(0); // supportsNavigationGestures
            prop.put_i32(1); // supportsDetectInteraction
            prop.put_i32(0); // halHandlesDisplayTouches
            prop.put_i32(0); // halControlsIllumination
        });

        let mut r = WireReader::new(p.bytes());
        let props = decode_sensor_props_array(&mut r).unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].sensor_id, 0);
        assert_eq!(props[0].sensor_strength, 2);
        assert_eq!(props[0].max_enrollments_per_user, 4);
        assert_eq!(props[0].sensor_type, FpSensorType::UnderDisplayUltrasonic);
        assert_eq!(props[0].sensor_type.to_wire_sensor_type(), crate::proto::OB_BIO_SENSOR_ULTRASONIC_FP);
    }

    #[test]
    fn session_callbacks_decode_and_redact_hat() {
        // onAcquired
        let mut p = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        p.put_i32(1);
        p.put_i32(42);
        let ev = decode_callback_event(CALLBACK_COOKIE, CB_ON_ACQUIRED, &mut WireReader::new(p.bytes())).unwrap();
        assert_eq!(ev, Some(SessionCallbackEvent::Acquired { info: 1, vendor_code: 42 }));

        // onAuthenticationSucceeded with HardwareAuthToken
        let mut p_ok = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        p_ok.put_i32(99); // enrollmentId
        p_ok.put_parcelable(|hat| {
            hat.put_i64(0x1122_3344_5566_7788); // challenge
            hat.put_i64(0x9988_7766_5544_3322u64 as i64); // userId (must never leak)
            hat.put_i64(0xdead_beef_cafe_babeu64 as i64); // authenticatorId
            hat.put_i32(2); // FINGERPRINT
            hat.put_parcelable(|ts| ts.put_i64(1_700_000_000_000));
            hat.put_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // mac (must never leak)
        });
        let ev_ok =
            decode_callback_event(CALLBACK_COOKIE, CB_ON_AUTHENTICATION_SUCCEEDED, &mut WireReader::new(p_ok.bytes()))
                .unwrap()
                .unwrap();
        assert_eq!(ev_ok, SessionCallbackEvent::AuthenticationSucceeded { enrollment_id: 99, has_hat: true });
        let dbg = format!("{ev_ok:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("99"));

        // onEnrollmentsEnumerated keeps only count
        let mut p_enum = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        p_enum.put_i32(3);
        p_enum.put_i32(101);
        p_enum.put_i32(102);
        p_enum.put_i32(103);
        let ev_enum =
            decode_callback_event(CALLBACK_COOKIE, CB_ON_ENROLLMENTS_ENUMERATED, &mut WireReader::new(p_enum.bytes()))
                .unwrap();
        assert_eq!(ev_enum, Some(SessionCallbackEvent::EnrollmentsEnumerated { count: 3 }));

        // onLockoutTimed / Permanent / Cleared / Error / Failed / SessionClosed
        let mut p_lo = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        p_lo.put_i64(30_000);
        assert_eq!(
            decode_callback_event(CALLBACK_COOKIE, CB_ON_LOCKOUT_TIMED, &mut WireReader::new(p_lo.bytes())).unwrap(),
            Some(SessionCallbackEvent::LockoutTimed { duration_ms: 30_000 })
        );

        let p_perm = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        assert_eq!(
            decode_callback_event(CALLBACK_COOKIE, CB_ON_LOCKOUT_PERMANENT, &mut WireReader::new(p_perm.bytes()))
                .unwrap(),
            Some(SessionCallbackEvent::LockoutPermanent)
        );

        let p_clr = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        assert_eq!(
            decode_callback_event(CALLBACK_COOKIE, CB_ON_LOCKOUT_CLEARED, &mut WireReader::new(p_clr.bytes())).unwrap(),
            Some(SessionCallbackEvent::LockoutCleared)
        );

        let p_fail = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        assert_eq!(
            decode_callback_event(CALLBACK_COOKIE, CB_ON_AUTHENTICATION_FAILED, &mut WireReader::new(p_fail.bytes()))
                .unwrap(),
            Some(SessionCallbackEvent::AuthenticationFailed)
        );

        let mut p_err = WireParcel::with_token(ISESSION_CALLBACK_DESCRIPTOR);
        p_err.put_i32(ERR_CANCELED);
        p_err.put_i32(0);
        assert_eq!(
            decode_callback_event(CALLBACK_COOKIE, CB_ON_ERROR, &mut WireReader::new(p_err.bytes())).unwrap(),
            Some(SessionCallbackEvent::Error { error: ERR_CANCELED, vendor_code: 0 })
        );

        // Wrong cookie rejected
        assert_eq!(decode_callback_event(0, CB_ON_SESSION_CLOSED, &mut WireReader::new(&[])), Err(-74));
    }
}
