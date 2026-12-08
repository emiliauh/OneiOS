// SPDX-License-Identifier: MIT
//! Stable AIDL `android.hardware.gnss.IGnss` (v1..v4) client, `IGnssCallback` receiver,
//! `GnssLocation` / `ElapsedRealtime` / `GnssSvInfo` parcel codecs, and privacy-preserving fix helpers,
//! written from AOSP `hardware/interfaces/gnss/aidl/aidl_api/android.hardware.gnss/{1,2,3,4}/` (Apache 2.0).

use crate::wire::{self, WireParcel, WireReader};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};

pub const INSTANCE: &str = "android.hardware.gnss.IGnss/default";
pub const DESCRIPTOR: &str = "android.hardware.gnss.IGnss";
pub const CALLBACK_DESCRIPTOR: &str = "android.hardware.gnss.IGnssCallback";

pub const HASH_V1: &str = "10839720b90aaec329521e810d9e0501cfcef0d3";
pub const HASH_V2: &str = "fc957f1d3d261d065ff5e5415f2d21caa79c310f";
pub const HASH_V3: &str = "747fa8b8b4bb55d21f2c42446dd1b31de1dfbeaa";
pub const HASH_V4: &str = "3552d3a7d21e743a59aa62eb395be44dddc0797e";

// IGnss 1-based binder transaction ordinals (aidl_api/.../4/.../IGnss.aidl).
// v1 defines ordinals 1..=6; v2..v4 share identical ordinals 1..=26.
pub const TX_SET_CALLBACK: u32 = 1;
pub const TX_CLOSE: u32 = 2;
pub const TX_GET_EXTENSION_PSDS: u32 = 3;
pub const TX_GET_EXTENSION_GNSS_CONFIGURATION: u32 = 4;
pub const TX_GET_EXTENSION_GNSS_MEASUREMENT: u32 = 5;
pub const TX_GET_EXTENSION_GNSS_POWER_INDICATION: u32 = 6;
pub const TX_GET_EXTENSION_GNSS_BATCHING: u32 = 7;
pub const TX_GET_EXTENSION_GNSS_GEOFENCE: u32 = 8;
pub const TX_GET_EXTENSION_GNSS_NAVIGATION_MESSAGE: u32 = 9;
pub const TX_GET_EXTENSION_AGNSS: u32 = 10;
pub const TX_GET_EXTENSION_AGNSS_RIL: u32 = 11;
pub const TX_GET_EXTENSION_GNSS_DEBUG: u32 = 12;
pub const TX_GET_EXTENSION_GNSS_VISIBILITY_CONTROL: u32 = 13;
pub const TX_START: u32 = 14;
pub const TX_STOP: u32 = 15;
pub const TX_INJECT_TIME: u32 = 16;
pub const TX_INJECT_LOCATION: u32 = 17;
pub const TX_INJECT_BEST_LOCATION: u32 = 18;
pub const TX_DELETE_AIDING_DATA: u32 = 19;
pub const TX_SET_POSITION_MODE: u32 = 20;
pub const TX_GET_EXTENSION_GNSS_ANTENNA_INFO: u32 = 21;
pub const TX_GET_EXTENSION_MEASUREMENT_CORRECTIONS: u32 = 22;
pub const TX_START_SV_STATUS: u32 = 23;
pub const TX_STOP_SV_STATUS: u32 = 24;
pub const TX_START_NMEA: u32 = 25;
pub const TX_STOP_NMEA: u32 = 26;

// IGnssCallback 1-based binder transaction ordinals (v1..v4).
pub const CB_SET_CAPABILITIES: u32 = 1;
pub const CB_STATUS: u32 = 2;
pub const CB_SV_STATUS: u32 = 3;
pub const CB_LOCATION: u32 = 4;
pub const CB_NMEA: u32 = 5;
pub const CB_ACQUIRE_WAKELOCK: u32 = 6;
pub const CB_RELEASE_WAKELOCK: u32 = 7;
pub const CB_SET_SYSTEM_INFO: u32 = 8;
pub const CB_REQUEST_TIME: u32 = 9;
pub const CB_REQUEST_LOCATION: u32 = 10;
pub const CB_SET_SIGNAL_TYPE_CAPABILITIES: u32 = 11;

pub const CALLBACK_COOKIE: u64 = 0x474e_5353_4342_0001;

// IGnssCallback capability bits.
pub const CAP_SCHEDULING: i32 = 1 << 0;
pub const CAP_MSB: i32 = 1 << 1;
pub const CAP_MSA: i32 = 1 << 2;
pub const CAP_SINGLE_SHOT: i32 = 1 << 3;
pub const CAP_ON_DEMAND_TIME: i32 = 1 << 4;
pub const CAP_GEOFENCING: i32 = 1 << 5;
pub const CAP_MEASUREMENTS: i32 = 1 << 6;
pub const CAP_NAV_MESSAGES: i32 = 1 << 7;
pub const CAP_LOW_POWER_MODE: i32 = 1 << 8;
pub const CAP_SATELLITE_BLOCKLIST: i32 = 1 << 9;
pub const CAP_MEASUREMENT_CORRECTIONS: i32 = 1 << 10;
pub const CAP_ANTENNA_INFO: i32 = 1 << 11;
pub const CAP_CORRELATION_VECTOR: i32 = 1 << 12;
pub const CAP_SATELLITE_PVT: i32 = 1 << 13;
pub const CAP_MEASUREMENT_CORRECTIONS_DRIVING: i32 = 1 << 14;
pub const CAP_ACCUMULATED_DELTA_RANGE: i32 = 1 << 15;

// GnssLocation flags.
pub const HAS_LAT_LONG: i32 = 0x0001;
pub const HAS_ALTITUDE: i32 = 0x0002;
pub const HAS_SPEED: i32 = 0x0004;
pub const HAS_BEARING: i32 = 0x0008;
pub const HAS_HORIZONTAL_ACCURACY: i32 = 0x0010;
pub const HAS_VERTICAL_ACCURACY: i32 = 0x0020;
pub const HAS_SPEED_ACCURACY: i32 = 0x0040;
pub const HAS_BEARING_ACCURACY: i32 = 0x0080;

// ElapsedRealtime flags.
pub const ELAPSED_HAS_TIMESTAMP_NS: i32 = 1 << 0;
pub const ELAPSED_HAS_TIME_UNCERTAINTY_NS: i32 = 1 << 1;

// Position mode enums.
pub const POS_MODE_STANDALONE: i32 = 0;
pub const POS_MODE_MS_BASED: i32 = 1;
pub const POS_MODE_MS_ASSISTED: i32 = 2;
pub const RECURRENCE_PERIODIC: i32 = 0;
pub const RECURRENCE_SINGLE: i32 = 1;

pub const CALLBACK_VERSION: i32 = 4;

/// Known v1..v4 compatibility classification for a live `IGnss/default` service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionCompat {
    V1Subset,
    V2To4Exact { version: i32, hash_matched: bool },
    NewerCompatible { version: i32 },
    Unsupported(i32),
}

pub fn expected_hash(version: i32) -> Option<&'static str> {
    match version {
        1 => Some(HASH_V1),
        2 => Some(HASH_V2),
        3 => Some(HASH_V3),
        4 => Some(HASH_V4),
        _ => None,
    }
}

pub fn classify_version(version: i32, hash: &str) -> VersionCompat {
    match version {
        1 => VersionCompat::V1Subset,
        2..=4 => VersionCompat::V2To4Exact { version, hash_matched: expected_hash(version).is_some_and(|h| h == hash) },
        v if v > 4 => VersionCompat::NewerCompatible { version: v },
        other => VersionCompat::Unsupported(other),
    }
}

pub fn version_supports_direct_fix(version: i32) -> bool {
    version >= 2
}

/// All `getExtension*` methods on `IGnss` (v1 exposes 3..=6; v2..v4 expose all 13).
pub fn extension_ordinals(version: i32) -> &'static [(u32, &'static str)] {
    const ALL: &[(u32, &str)] = &[
        (TX_GET_EXTENSION_PSDS, "psds"),
        (TX_GET_EXTENSION_GNSS_CONFIGURATION, "configuration"),
        (TX_GET_EXTENSION_GNSS_MEASUREMENT, "measurement"),
        (TX_GET_EXTENSION_GNSS_POWER_INDICATION, "power_indication"),
        (TX_GET_EXTENSION_GNSS_BATCHING, "batching"),
        (TX_GET_EXTENSION_GNSS_GEOFENCE, "geofence"),
        (TX_GET_EXTENSION_GNSS_NAVIGATION_MESSAGE, "navigation_message"),
        (TX_GET_EXTENSION_AGNSS, "agnss"),
        (TX_GET_EXTENSION_AGNSS_RIL, "agnss_ril"),
        (TX_GET_EXTENSION_GNSS_DEBUG, "debug"),
        (TX_GET_EXTENSION_GNSS_VISIBILITY_CONTROL, "visibility_control"),
        (TX_GET_EXTENSION_GNSS_ANTENNA_INFO, "antenna_info"),
        (TX_GET_EXTENSION_MEASUREMENT_CORRECTIONS, "measurement_corrections"),
    ];
    if version <= 1 {
        &ALL[..4]
    } else {
        ALL
    }
}

// ---- Parcelables -----------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ElapsedRealtime {
    pub flags: i32,
    pub timestamp_ns: i64,
    pub time_uncertainty_ns: f64,
}

/// Unified cursor over either pure-Rust `WireReader` or `onebridges::hal::aidl::Reader` so
/// `IGnssCallback` and parcelable decoders never duplicate parsing logic.
pub trait ParcelCursor {
    fn is_bad(&self) -> bool;
    fn mark_bad(&mut self);
    fn position(&self) -> usize;
    fn set_position(&mut self, pos: usize);
    fn i32(&mut self) -> i32;
    fn f32(&mut self) -> f32;
    fn i64(&mut self) -> i64;
    fn bool(&mut self) -> bool {
        self.i32() != 0
    }
    fn f64(&mut self) -> f64 {
        f64::from_bits(self.i64() as u64)
    }
    fn string(&mut self, max_chars: usize) -> Option<String>;
    fn parcelable(&mut self) -> Option<usize>;
    fn token(&mut self, expected: &str) -> bool;
}

impl ParcelCursor for WireReader<'_> {
    fn is_bad(&self) -> bool {
        WireReader::is_bad(self)
    }
    fn mark_bad(&mut self) {
        WireReader::mark_bad(self)
    }
    fn position(&self) -> usize {
        WireReader::position(self)
    }
    fn set_position(&mut self, pos: usize) {
        WireReader::set_position(self, pos)
    }
    fn i32(&mut self) -> i32 {
        WireReader::i32(self)
    }
    fn f32(&mut self) -> f32 {
        WireReader::f32(self)
    }
    fn i64(&mut self) -> i64 {
        WireReader::i64(self)
    }
    fn string(&mut self, max_chars: usize) -> Option<String> {
        WireReader::string(self, max_chars)
    }
    fn parcelable(&mut self) -> Option<usize> {
        WireReader::parcelable(self)
    }
    fn token(&mut self, expected: &str) -> bool {
        WireReader::token(self, expected)
    }
}

impl ElapsedRealtime {
    pub fn encode(&self, p: &mut WireParcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.flags);
            p.put_i64(self.timestamp_ns);
            p.put_f64(self.time_uncertainty_ns);
        });
    }

    pub fn decode(r: &mut impl ParcelCursor) -> Option<Self> {
        let end = r.parcelable()?;
        let val = Self { flags: r.i32(), timestamp_ns: r.i64(), time_uncertainty_ns: r.f64() };
        if r.is_bad() || r.position() > end {
            r.mark_bad();
            return None;
        }
        r.set_position(end);
        Some(val)
    }
}

/// Decoded `android.hardware.gnss.GnssLocation`.
/// Privacy invariant: `fmt::Debug` ALWAYS redacts latitude and longitude so user coordinates cannot leak in logs.
#[derive(Clone, Copy, Default, PartialEq)]
pub struct GnssLocation {
    pub flags: i32,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub speed_mps: f64,
    pub bearing_deg: f64,
    pub h_accuracy_m: f64,
    pub v_accuracy_m: f64,
    pub speed_accuracy_mps: f64,
    pub bearing_accuracy_deg: f64,
    pub timestamp_ms: i64,
    pub elapsed_realtime: ElapsedRealtime,
}

impl fmt::Debug for GnssLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GnssLocation")
            .field("flags", &format_args!("{:#x}", self.flags))
            .field("lat_lon", &if self.has_lat_lon() { "[REDACTED]" } else { "[unset]" })
            .field("h_accuracy_m", &self.h_accuracy_m)
            .field("timestamp_ms", &self.timestamp_ms)
            .finish()
    }
}

impl GnssLocation {
    pub fn has_lat_lon(&self) -> bool {
        (self.flags & HAS_LAT_LONG) != 0 && self.latitude_deg.is_finite() && self.longitude_deg.is_finite()
    }

    pub fn has_altitude(&self) -> bool {
        (self.flags & HAS_ALTITUDE) != 0 && self.altitude_m.is_finite()
    }

    pub fn has_speed(&self) -> bool {
        (self.flags & HAS_SPEED) != 0 && self.speed_mps.is_finite()
    }

    pub fn has_bearing(&self) -> bool {
        (self.flags & HAS_BEARING) != 0 && self.bearing_deg.is_finite()
    }

    /// Privacy-safe summary containing only fix validity, accuracy, speed, bearing, and timestamp (no coordinates).
    pub fn masked_summary(&self) -> String {
        format!(
            "valid_lat_lon={} h_acc={:.1}m v_acc={:.1}m speed={:.1}m/s ts_ms={}",
            self.has_lat_lon(),
            if (self.flags & HAS_HORIZONTAL_ACCURACY) != 0 { self.h_accuracy_m } else { -1.0 },
            if (self.flags & HAS_VERTICAL_ACCURACY) != 0 { self.v_accuracy_m } else { -1.0 },
            if self.has_speed() { self.speed_mps } else { 0.0 },
            self.timestamp_ms
        )
    }

    pub fn encode(&self, p: &mut WireParcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.flags);
            p.put_f64(self.latitude_deg);
            p.put_f64(self.longitude_deg);
            p.put_f64(self.altitude_m);
            p.put_f64(self.speed_mps);
            p.put_f64(self.bearing_deg);
            p.put_f64(self.h_accuracy_m);
            p.put_f64(self.v_accuracy_m);
            p.put_f64(self.speed_accuracy_mps);
            p.put_f64(self.bearing_accuracy_deg);
            p.put_i64(self.timestamp_ms);
            self.elapsed_realtime.encode(p);
        });
    }

    pub fn decode(r: &mut impl ParcelCursor) -> Option<Self> {
        let end = r.parcelable()?;
        let flags = r.i32();
        let latitude_deg = r.f64();
        let longitude_deg = r.f64();
        let altitude_m = r.f64();
        let speed_mps = r.f64();
        let bearing_deg = r.f64();
        let h_accuracy_m = r.f64();
        let v_accuracy_m = r.f64();
        let speed_accuracy_mps = r.f64();
        let bearing_accuracy_deg = r.f64();
        let timestamp_ms = r.i64();
        let elapsed_realtime = ElapsedRealtime::decode(r)?;
        if r.is_bad() || r.position() > end {
            r.mark_bad();
            return None;
        }
        r.set_position(end);
        Some(Self {
            flags,
            latitude_deg,
            longitude_deg,
            altitude_m,
            speed_mps,
            bearing_deg,
            h_accuracy_m,
            v_accuracy_m,
            speed_accuracy_mps,
            bearing_accuracy_deg,
            timestamp_ms,
            elapsed_realtime,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionModeOptions {
    pub mode: i32,
    pub recurrence: i32,
    pub min_interval_ms: i32,
    pub preferred_accuracy_m: i32,
    pub preferred_time_ms: i32,
    pub low_power_mode: bool,
}

impl Default for PositionModeOptions {
    fn default() -> Self {
        Self {
            mode: POS_MODE_MS_BASED,
            recurrence: RECURRENCE_PERIODIC,
            min_interval_ms: 1000,
            preferred_accuracy_m: 10,
            preferred_time_ms: 0,
            low_power_mode: false,
        }
    }
}

impl PositionModeOptions {
    pub fn encode(&self, p: &mut WireParcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.mode);
            p.put_i32(self.recurrence);
            p.put_i32(self.min_interval_ms);
            p.put_i32(self.preferred_accuracy_m);
            p.put_i32(self.preferred_time_ms);
            p.put_bool(self.low_power_mode);
        });
    }

    pub fn decode(r: &mut WireReader<'_>) -> Option<Self> {
        let end = r.parcelable()?;
        let val = Self {
            mode: r.i32(),
            recurrence: r.i32(),
            min_interval_ms: r.i32(),
            preferred_accuracy_m: r.i32(),
            preferred_time_ms: r.i32(),
            low_power_mode: r.bool(),
        };
        if r.is_bad() || r.position() > end {
            r.mark_bad();
            return None;
        }
        r.set_position(end);
        Some(val)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GnssSvInfo {
    pub svid: i32,
    pub constellation: i32,
    pub cn0_dbhz: f32,
    pub baseband_cn0_dbhz: f32,
    pub elevation_deg: f32,
    pub azimuth_deg: f32,
    pub carrier_frequency_hz: i64,
    pub sv_flag: i32,
}

impl GnssSvInfo {
    pub fn decode(r: &mut impl ParcelCursor) -> Option<Self> {
        let end = r.parcelable()?;
        let val = Self {
            svid: r.i32(),
            constellation: r.i32(),
            cn0_dbhz: r.f32(),
            baseband_cn0_dbhz: r.f32(),
            elevation_deg: r.f32(),
            azimuth_deg: r.f32(),
            carrier_frequency_hz: r.i64(),
            sv_flag: r.i32(),
        };
        if r.is_bad() || r.position() > end {
            r.mark_bad();
            return None;
        }
        r.set_position(end);
        Some(val)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GnssSignalType {
    pub constellation: i32,
    pub carrier_frequency_hz: f64,
    pub code_type: String,
}

impl GnssSignalType {
    pub fn decode(r: &mut impl ParcelCursor) -> Option<Self> {
        let end = r.parcelable()?;
        let constellation = r.i32();
        let carrier_frequency_hz = r.f64();
        let code_type = r.string(63)?;
        if r.is_bad() || r.position() > end {
            r.mark_bad();
            return None;
        }
        r.set_position(end);
        Some(Self { constellation, carrier_frequency_hz, code_type })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GnssSystemInfo {
    pub year_of_hw: i32,
    pub name: String,
}

/// Privacy-safe summary of an NMEA sentence: sentence header (e.g. `$GPGGA`) and XOR checksum validity only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmeaSummary {
    pub timestamp_ms: i64,
    pub sentence_type: String,
    pub checksum_valid: bool,
}

/// Extracts only the NMEA sentence identifier (never coordinates) and verifies `*HH` XOR checksum.
pub fn summarize_nmea(timestamp_ms: i64, raw: &str) -> NmeaSummary {
    let trimmed = raw.trim();
    let sentence_type = trimmed
        .split([',', '*'])
        .next()
        .filter(|s| s.starts_with('$') && s.len() <= 10)
        .unwrap_or("$UNKNOWN")
        .to_owned();
    let checksum_valid = trimmed
        .strip_prefix('$')
        .and_then(|body| body.split_once('*'))
        .and_then(|(payload, hex)| {
            let expected = u8::from_str_radix(hex.get(..2)?, 16).ok()?;
            let calc = payload.bytes().fold(0u8, |acc, b| acc ^ b);
            Some(calc == expected)
        })
        .unwrap_or(false);
    NmeaSummary { timestamp_ms, sentence_type, checksum_valid }
}

// ---- IGnssCallback dispatcher & live push events --------------------------------------------------------

/// Cookie supplied to `aidl::Connection::watch` for `IGnss/default` HAL death notifications.
pub const GNSS_DEATH_COOKIE: u64 = 0x474E_5353_4445_4154;

/// Live asynchronous event delivered from `IGnssCallback` or binder death notification.
///
/// Privacy invariant: `fmt::Debug` relies on [`GnssLocation::fmt`] (redacted coordinates) and [`GnssEvent::Nmea`]
/// carries no sentence payload.
#[derive(Clone, PartialEq)]
pub enum GnssEvent {
    Location(GnssLocation),
    SvStatus { used: u16, total: u16 },
    Nmea,
    Status(u32),
    Capabilities(i32),
    BinderDied(u64),
}

impl fmt::Debug for GnssEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Location(loc) => f.debug_tuple("Location").field(loc).finish(),
            Self::SvStatus { used, total } => {
                f.debug_struct("SvStatus").field("used", used).field("total", total).finish()
            }
            Self::Nmea => f.write_str("Nmea"),
            Self::Status(status) => f.debug_tuple("Status").field(status).finish(),
            Self::Capabilities(caps) => f.debug_tuple("Capabilities").field(&format_args!("{caps:#x}")).finish(),
            Self::BinderDied(cookie) => f.debug_tuple("BinderDied").field(cookie).finish(),
        }
    }
}

/// Push listener invoked on live GNSS callback updates or HAL binder death.
///
/// Always invoked **outside** [`CallbackState`] locks so callers never deadlock inspecting state or forwarding to
/// bridge channels.
pub type GnssEventListener = Arc<dyn Fn(GnssEvent) + Send + Sync>;

/// Shared listener slot updated at runtime via [`GnssSession::set_event_listener`].
pub type EventListenerSlot = Arc<Mutex<Option<GnssEventListener>>>;

/// Creates an unbounded [`GnssEventListener`] + [`mpsc::Receiver`] pair for consumers preferring channel reads.
pub fn channel_listener() -> (GnssEventListener, mpsc::Receiver<GnssEvent>) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let listener = Arc::new(move |ev: GnssEvent| {
        if let Ok(guard) = tx.lock() {
            let _ = guard.send(ev);
        }
    });
    (listener, rx)
}

/// Marks `dead_flag` (when provided) and invokes the active listener with [`GnssEvent::BinderDied`], dropping the
/// slot mutex before running the callback.
pub fn dispatch_death_event(listener: &EventListenerSlot, dead_flag: Option<&AtomicBool>, cookie: u64) {
    if let Some(flag) = dead_flag {
        flag.store(true, Ordering::Release);
    }
    let cb = listener.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(cb) = cb {
        cb(GnssEvent::BinderDied(cookie));
    }
}

#[derive(Clone, Debug, Default)]
pub struct CallbackState {
    pub capabilities: i32,
    pub status: i32,
    pub system_info: Option<GnssSystemInfo>,
    pub signal_types: Vec<GnssSignalType>,
    pub sv_count: usize,
    pub sv_used_in_fix: usize,
    pub last_location: Option<GnssLocation>,
    pub nmea_count: u64,
    pub last_nmea: Option<NmeaSummary>,
    pub wakelock_held: bool,
    pub time_requests: u64,
    pub location_requests: u64,
}

/// Handles one incoming `IGnssCallback` binder transaction and writes the AIDL reply into `WireParcel`.
pub fn handle_callback(
    state: &Arc<Mutex<CallbackState>>,
    cookie: u64,
    code: u32,
    r: &mut impl ParcelCursor,
) -> Result<WireParcel, i32> {
    handle_callback_with_listener(state, None, cookie, code, r)
}

/// Handles one incoming `IGnssCallback` binder transaction, updates `CallbackState`, drops its mutex, and then
/// pushes any live [`GnssEvent`] to `listener`.
pub fn handle_callback_with_listener(
    state: &Arc<Mutex<CallbackState>>,
    listener: Option<&EventListenerSlot>,
    cookie: u64,
    code: u32,
    r: &mut impl ParcelCursor,
) -> Result<WireParcel, i32> {
    if cookie != CALLBACK_COOKIE {
        return Err(-74); // UNKNOWN_TRANSACTION
    }
    let mut reply = WireParcel::new();
    match code {
        wire::INTERFACE => {
            reply.put_str(CALLBACK_DESCRIPTOR);
            return Ok(reply);
        }
        wire::PING => return Ok(reply),
        wire::GET_VERSION => {
            reply.put_ok();
            reply.put_i32(CALLBACK_VERSION);
            return Ok(reply);
        }
        wire::GET_HASH => {
            reply.put_ok();
            reply.put_str(HASH_V4);
            return Ok(reply);
        }
        _ => {}
    }

    if !r.token(CALLBACK_DESCRIPTOR) {
        return Err(-2_147_483_647);
    }

    let mut event: Option<GnssEvent> = None;
    match code {
        CB_SET_CAPABILITIES => {
            let caps = r.i32();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            state.lock().unwrap_or_else(PoisonError::into_inner).capabilities = caps;
            event = Some(GnssEvent::Capabilities(caps));
        }
        CB_STATUS => {
            let status = r.i32();
            if r.is_bad() {
                return Err(-2_147_483_647);
            }
            state.lock().unwrap_or_else(PoisonError::into_inner).status = status;
            event = Some(GnssEvent::Status(status as u32));
        }
        CB_SV_STATUS => {
            let count = r.i32();
            if r.is_bad() || !(0..=256).contains(&count) {
                return Err(-2_147_483_647);
            }
            let mut used = 0usize;
            for _ in 0..count {
                let sv = GnssSvInfo::decode(r).ok_or(-2_147_483_647)?;
                if (sv.sv_flag & (1 << 2)) != 0 {
                    used += 1;
                }
            }
            {
                let mut g = state.lock().unwrap_or_else(PoisonError::into_inner);
                g.sv_count = count as usize;
                g.sv_used_in_fix = used;
            }
            event = Some(GnssEvent::SvStatus { used: used as u16, total: count as u16 });
        }
        CB_LOCATION => {
            let loc = GnssLocation::decode(r).ok_or(-2_147_483_647)?;
            state.lock().unwrap_or_else(PoisonError::into_inner).last_location = Some(loc);
            event = Some(GnssEvent::Location(loc));
        }
        CB_NMEA => {
            let ts = r.i64();
            let sentence = r.string(511).ok_or(-2_147_483_647)?;
            let summary = summarize_nmea(ts, &sentence);
            {
                let mut g = state.lock().unwrap_or_else(PoisonError::into_inner);
                g.nmea_count += 1;
                g.last_nmea = Some(summary);
            }
            event = Some(GnssEvent::Nmea);
        }
        CB_ACQUIRE_WAKELOCK => {
            state.lock().unwrap_or_else(PoisonError::into_inner).wakelock_held = true;
        }
        CB_RELEASE_WAKELOCK => {
            state.lock().unwrap_or_else(PoisonError::into_inner).wakelock_held = false;
        }
        CB_SET_SYSTEM_INFO => {
            let end = r.parcelable().ok_or(-2_147_483_647)?;
            let year_of_hw = r.i32();
            let name = r.string(255).ok_or(-2_147_483_647)?;
            if r.is_bad() || r.position() > end {
                return Err(-2_147_483_647);
            }
            state.lock().unwrap_or_else(PoisonError::into_inner).system_info =
                Some(GnssSystemInfo { year_of_hw, name });
        }
        CB_REQUEST_TIME => {
            state.lock().unwrap_or_else(PoisonError::into_inner).time_requests += 1;
        }
        CB_REQUEST_LOCATION => {
            let _indep = r.bool();
            let _emerg = r.bool();
            state.lock().unwrap_or_else(PoisonError::into_inner).location_requests += 1;
        }
        CB_SET_SIGNAL_TYPE_CAPABILITIES => {
            let count = r.i32();
            if r.is_bad() || !(0..=256).contains(&count) {
                return Err(-2_147_483_647);
            }
            let mut list = Vec::with_capacity(count as usize);
            for _ in 0..count {
                list.push(GnssSignalType::decode(r).ok_or(-2_147_483_647)?);
            }
            state.lock().unwrap_or_else(PoisonError::into_inner).signal_types = list;
        }
        _ => return Err(-74),
    }

    if let (Some(slot), Some(ev)) = (listener, event) {
        let cb = slot.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(cb) = cb {
            cb(ev);
        }
    }

    reply.put_ok();
    Ok(reply)
}

// ---- Probe reports & Transport abstraction --------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionProbe {
    pub ordinal: u32,
    pub name: String,
    pub descriptor: String,
    pub version: i32,
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GnssProbeReport {
    pub instance: String,
    pub descriptor: String,
    pub version: i32,
    pub hash: String,
    pub compat: VersionCompat,
    pub extensions: Vec<ExtensionProbe>,
}

pub fn format_probe_report(r: &GnssProbeReport) -> String {
    let mut out =
        vec![format!("gnss: {} ({}) version {} hash {} [{:?}]", r.instance, r.descriptor, r.version, r.hash, r.compat)];
    for ext in &r.extensions {
        out.push(format!(
            "  ext [{:2}] {:22} -> {} v{} {}",
            ext.ordinal, ext.name, ext.descriptor, ext.version, ext.hash
        ));
    }
    out.join("\n")
}

/// Abstracts `IGnss` binder RPC across live `/dev/binder` (Android/Linux) and in-process mock tests.
pub trait GnssTransport: Send {
    fn descriptor(&self) -> &str;
    fn version(&self) -> i32;
    fn hash(&self) -> &str;
    fn call_void_wire(&self, code: u32, payload: &WireParcel) -> Result<(), i32>;
    fn set_callback(&self) -> Result<(), i32>;
    fn probe_extension(&self, ordinal: u32, name: &str) -> Result<Option<ExtensionProbe>, i32>;
    fn callback_state(&self) -> Arc<Mutex<CallbackState>>;
    fn set_event_listener(&self, _listener: Option<GnssEventListener>) {}
    fn is_dead(&self) -> bool {
        false
    }
}

/// High-level `IGnss` session client (`Drop` invokes `stop()` and `close()` if activated).
pub struct GnssSession<T: GnssTransport> {
    transport: T,
    callback_active: bool,
    started: bool,
}

impl<T: GnssTransport> GnssSession<T> {
    pub fn from_transport(transport: T) -> Self {
        Self { transport, callback_active: false, started: false }
    }

    pub fn version(&self) -> i32 {
        self.transport.version()
    }

    pub fn hash(&self) -> &str {
        self.transport.hash()
    }

    pub fn descriptor(&self) -> &str {
        self.transport.descriptor()
    }

    pub fn compat(&self) -> VersionCompat {
        classify_version(self.version(), self.hash())
    }

    pub fn callback_state(&self) -> Arc<Mutex<CallbackState>> {
        self.transport.callback_state()
    }

    /// Registers or clears the asynchronous push listener (`Location`, `SvStatus`, `Nmea`, `Status`, `BinderDied`).
    pub fn set_event_listener(&self, listener: Option<GnssEventListener>) {
        self.transport.set_event_listener(listener);
    }

    /// Returns `true` if the underlying binder HAL object reported death via `conn.watch`.
    pub fn is_dead(&self) -> bool {
        self.transport.is_dead()
    }

    /// Read-only extension discovery; safe without `setCallback()` or `start()`.
    pub fn probe_extensions_readonly(&self) -> Vec<ExtensionProbe> {
        let mut found = Vec::new();
        for &(ordinal, name) in extension_ordinals(self.version()) {
            if let Ok(Some(ext)) = self.transport.probe_extension(ordinal, name) {
                found.push(ext);
            }
        }
        found
    }

    pub fn probe_report(&self) -> GnssProbeReport {
        GnssProbeReport {
            instance: INSTANCE.to_owned(),
            descriptor: self.descriptor().to_owned(),
            version: self.version(),
            hash: self.hash().to_owned(),
            compat: self.compat(),
            extensions: self.probe_extensions_readonly(),
        }
    }

    pub fn set_callback(&mut self) -> Result<(), i32> {
        self.transport.set_callback()?;
        self.callback_active = true;
        Ok(())
    }

    pub fn set_position_mode(&self, opts: &PositionModeOptions) -> Result<(), i32> {
        let mut p = WireParcel::with_token(DESCRIPTOR);
        opts.encode(&mut p);
        self.transport.call_void_wire(TX_SET_POSITION_MODE, &p)
    }

    pub fn start(&mut self) -> Result<(), i32> {
        if !version_supports_direct_fix(self.version()) {
            return Err(-38); // ENOSYS on v1
        }
        let p = WireParcel::with_token(DESCRIPTOR);
        self.transport.call_void_wire(TX_START, &p)?;
        self.started = true;
        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), i32> {
        if !version_supports_direct_fix(self.version()) {
            return Err(-38);
        }
        let p = WireParcel::with_token(DESCRIPTOR);
        let res = self.transport.call_void_wire(TX_STOP, &p);
        self.started = false;
        res
    }

    pub fn start_sv_status(&self) -> Result<(), i32> {
        self.transport.call_void_wire(TX_START_SV_STATUS, &WireParcel::with_token(DESCRIPTOR))
    }

    pub fn stop_sv_status(&self) -> Result<(), i32> {
        self.transport.call_void_wire(TX_STOP_SV_STATUS, &WireParcel::with_token(DESCRIPTOR))
    }

    pub fn start_nmea(&self) -> Result<(), i32> {
        self.transport.call_void_wire(TX_START_NMEA, &WireParcel::with_token(DESCRIPTOR))
    }

    pub fn stop_nmea(&self) -> Result<(), i32> {
        self.transport.call_void_wire(TX_STOP_NMEA, &WireParcel::with_token(DESCRIPTOR))
    }

    pub fn close(&mut self) -> Result<(), i32> {
        let res = self.transport.call_void_wire(TX_CLOSE, &WireParcel::with_token(DESCRIPTOR));
        self.callback_active = false;
        self.started = false;
        res
    }
}

impl<T: GnssTransport> Drop for GnssSession<T> {
    fn drop(&mut self) {
        if self.started {
            let _ = self.stop();
        }
        if self.callback_active {
            let _ = self.close();
        }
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
            aidl::Reader::mark_bad(self)
        }
        fn position(&self) -> usize {
            aidl::Reader::position(self)
        }
        fn set_position(&mut self, pos: usize) {
            aidl::Reader::set_position(self, pos)
        }
        fn i32(&mut self) -> i32 {
            aidl::Reader::i32(self)
        }
        fn f32(&mut self) -> f32 {
            aidl::Reader::f32(self)
        }
        fn i64(&mut self) -> i64 {
            aidl::Reader::i64(self)
        }
        fn string(&mut self, max_chars: usize) -> Option<String> {
            aidl::Reader::string(self, max_chars)
        }
        fn parcelable(&mut self) -> Option<usize> {
            aidl::Reader::parcelable(self)
        }
        fn token(&mut self, expected: &str) -> bool {
            aidl::Reader::token(self, expected)
        }
    }

    struct RawOut<'a> {
        bytes: &'a [u8],
        overflow: bool,
    }

    impl binder::Outgoing for RawOut<'_> {
        fn data(&self) -> &[u8] {
            self.bytes
        }
        fn offsets(&self) -> &[u64] {
            &[]
        }
        fn overflow(&self) -> bool {
            self.overflow
        }
    }

    struct CallbackForwarder {
        state: Arc<Mutex<CallbackState>>,
        listener: EventListenerSlot,
    }

    impl binder::Handler for CallbackForwarder {
        fn transaction(&self, tr: binder::Incoming<'_>) {
            let (data, _offsets) = tr.parts();
            let mut wr = WireReader::new(data);
            match handle_callback_with_listener(&self.state, Some(&self.listener), tr.cookie(), tr.code(), &mut wr) {
                Ok(reply) => {
                    let out = RawOut { bytes: reply.bytes(), overflow: reply.is_overflow() };
                    tr.finish(Ok(&out));
                }
                Err(status) => tr.finish(Err(status)),
            }
        }
    }

    pub struct BinderGnssTransport {
        conn: aidl::Connection,
        handle: u32,
        descriptor: String,
        version: i32,
        hash: String,
        cb_state: Arc<Mutex<CallbackState>>,
        listener: EventListenerSlot,
        binder_dead: Arc<AtomicBool>,
        lock: Mutex<()>,
    }

    impl BinderGnssTransport {
        pub fn open(device: Option<&str>) -> Result<Self, String> {
            Self::open_with_listener(device, None)
        }

        pub fn open_with_listener(
            device: Option<&str>,
            initial_listener: Option<GnssEventListener>,
        ) -> Result<Self, String> {
            let cb_state = Arc::new(Mutex::new(CallbackState::default()));
            let listener: EventListenerSlot = Arc::new(Mutex::new(initial_listener));
            let binder_dead = Arc::new(AtomicBool::new(false));
            let cb_for_looper = Arc::clone(&cb_state);
            let listener_for_looper = Arc::clone(&listener);
            let listener_for_death = Arc::clone(&listener);
            let dead_for_death = Arc::clone(&binder_dead);
            let conn = aidl::Connection::open(
                device,
                Some(Box::new(move |cookie, code, _one_way, r| {
                    let reply =
                        handle_callback_with_listener(&cb_for_looper, Some(&listener_for_looper), cookie, code, r)?;
                    if reply.is_overflow() {
                        return Err(-libc::E2BIG);
                    }
                    // Empty OK status reply covers all IGnssCallback replies; standard() covers meta calls.
                    Ok(aidl::standard(code, CALLBACK_DESCRIPTOR, CALLBACK_VERSION, HASH_V4).unwrap_or_else(|| {
                        let mut p = aidl::Parcel::new();
                        p.put_ok();
                        p
                    }))
                })),
                Some(Box::new(move |cookie| {
                    dispatch_death_event(&listener_for_death, Some(&dead_for_death), cookie);
                })),
            )
            .map_err(|e| format!("{INSTANCE}: binder open failed ({})", binder::strerror(e.errno())))?;

            let mut p = hal::parcel(hal::SERVICE_MANAGER);
            p.put_str(INSTANCE);
            let handle = conn
                .call(0, hal::SM_GET_SERVICE, &p, |r| aidl::take_handle(&conn, r))
                .map_err(|e| format!("{INSTANCE}: getService failed ({})", hal::error_text(e.rc)))?;

            let descriptor = conn
                .call(handle, aidl::INTERFACE, &aidl::Parcel::new(), |r| r.string(95).ok_or(-libc::EPROTO))
                .map_err(|e| {
                    conn.release(handle);
                    format!("{INSTANCE}: INTERFACE failed ({})", hal::error_text(e.rc))
                })?;
            if descriptor != DESCRIPTOR {
                conn.release(handle);
                return Err(format!("{INSTANCE}: unexpected descriptor {descriptor:?}"));
            }
            let _ = conn.watch(handle, GNSS_DEATH_COOKIE);
            let version = conn.call(handle, aidl::GET_VERSION, &hal::parcel(DESCRIPTOR), aidl::take_i32).unwrap_or(0);
            let hash = conn
                .call(handle, aidl::GET_HASH, &hal::parcel(DESCRIPTOR), |r| r.string(128).ok_or(-libc::EPROTO))
                .unwrap_or_default();

            Ok(Self { conn, handle, descriptor, version, hash, cb_state, listener, binder_dead, lock: Mutex::new(()) })
        }
    }

    impl Drop for BinderGnssTransport {
        fn drop(&mut self) {
            if self.handle != 0 {
                self.conn.release(self.handle);
            }
        }
    }

    impl GnssTransport for BinderGnssTransport {
        fn descriptor(&self) -> &str {
            &self.descriptor
        }

        fn version(&self) -> i32 {
            self.version
        }

        fn hash(&self) -> &str {
            &self.hash
        }

        fn call_void_wire(&self, code: u32, payload: &WireParcel) -> Result<(), i32> {
            if payload.is_overflow() {
                return Err(-libc::E2BIG);
            }
            let _g = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            let fwd = CallbackForwarder { state: Arc::clone(&self.cb_state), listener: Arc::clone(&self.listener) };
            let out = RawOut { bytes: payload.bytes(), overflow: false };
            let reply = self.conn.binder().transact(self.handle, code, &out, &fwd)?;
            if let Some(status) = reply.status_code() {
                return Err(if status == aidl::UNKNOWN_TRANSACTION {
                    -libc::ENOSYS
                } else if status < 0 {
                    status
                } else {
                    -libc::EIO
                });
            }
            let (data, _offsets) = reply.parts();
            let mut wr = WireReader::new(data);
            match wr.status() {
                Ok(()) => Ok(()),
                Err(_) if wr.is_bad() => Err(-libc::EPROTO),
                Err(_) => Err(-libc::EREMOTEIO),
            }
        }

        fn set_callback(&self) -> Result<(), i32> {
            let mut p = aidl::Parcel::with_token(DESCRIPTOR);
            p.put_local(CALLBACK_COOKIE);
            self.conn.call_void(self.handle, TX_SET_CALLBACK, &p).map_err(|e| e.rc)
        }

        fn probe_extension(&self, ordinal: u32, name: &str) -> Result<Option<ExtensionProbe>, i32> {
            let mut sub: Option<u32> = None;
            let res = self.conn.call(self.handle, ordinal, &hal::parcel(DESCRIPTOR), |r| match r.binder() {
                aidl::Object::Handle(h) => {
                    self.conn.acquire(h)?;
                    sub = Some(h);
                    Ok(())
                }
                aidl::Object::Null if !r.is_bad() => Ok(()),
                _ => Err(-libc::EPROTO),
            });
            if let Err(e) = res {
                return Err(e.rc);
            }
            let Some(h) = sub else {
                return Ok(None);
            };
            let desc = self
                .conn
                .call(h, aidl::INTERFACE, &aidl::Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
                .unwrap_or_default();
            let version = if desc.is_empty() {
                0
            } else {
                self.conn.call(h, aidl::GET_VERSION, &hal::parcel(&desc), aidl::take_i32).unwrap_or(0)
            };
            let hash = if desc.is_empty() {
                String::new()
            } else {
                self.conn
                    .call(h, aidl::GET_HASH, &hal::parcel(&desc), |r| r.string(128).ok_or(-libc::EPROTO))
                    .unwrap_or_default()
            };
            self.conn.release(h);
            Ok(Some(ExtensionProbe { ordinal, name: name.to_owned(), descriptor: desc, version, hash }))
        }

        fn callback_state(&self) -> Arc<Mutex<CallbackState>> {
            Arc::clone(&self.cb_state)
        }

        fn set_event_listener(&self, listener: Option<GnssEventListener>) {
            *self.listener.lock().unwrap_or_else(PoisonError::into_inner) = listener;
        }

        fn is_dead(&self) -> bool {
            self.binder_dead.load(Ordering::Acquire)
        }
    }

    pub fn probe_readonly(device: Option<&str>) -> Result<GnssProbeReport, String> {
        let session = GnssSession::from_transport(BinderGnssTransport::open(device)?);
        Ok(session.probe_report())
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub use live::{probe_readonly, BinderGnssTransport};
