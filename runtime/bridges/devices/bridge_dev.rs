// SPDX-License-Identifier: MIT
//! The "oneios,bridge" device (C: devices/bridge_dev.c): the host end of drivers/bridge/oneios_bridge_proto.h.
//! Messages from the guest are dispatched to the haptic, Bluetooth, brightness, battery and thermal bridges; messages
//! for the guest wait in a backlog until it has posted a buffer.

use crate::battery::{self, Battery};
use crate::brightness::{AlsSample, Bright};
use crate::bt::hci::{self, Hci, HciState, RxFn, StateFn};
use crate::haptics::Haptic;
use crate::keystore::Endpoint;
use crate::proto::*;
use crate::thermal::{self, Thermal};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Instant;
use xh_core::virtio::{self, Device, Info, Viov, Virtio};
use zeroize::Zeroizing;

const BACKLOG: usize = 256;
const BT_ADDRESS: &str = "/mnt/vendor/efs/bluetooth/bt_addr";

/// Default max size of the live iOS os_log file before rotating to `<path>.1` (64 MiB).
pub const OSLOG_MAX_BYTES: u64 = 64 * 1024 * 1024;

struct OsLogInner {
    file: Option<File>,
    written: u64,
}

/// Host sink for the guest's `OB_CH_OSLOG` channel: writes raw guest text chunks directly to the OS page cache
/// (unbuffered `File::write_all`) so `tail -F` sees lines immediately, preserving a non-empty previous boot log as
/// `<stem>.prev.log` and rotating to `<path>.1` when the active file would exceed `max_bytes`.
pub struct OsLogSink {
    path: PathBuf,
    max_bytes: u64,
    inner: Mutex<OsLogInner>,
    bytes_written: AtomicU64,
    chunks: AtomicU64,
    rotations: AtomicU64,
}

fn prev_log_path(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_stem()?.to_os_string();
    name.push(".prev.log");
    Some(path.with_file_name(name))
}

fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

fn open_oslog_file(path: &Path) -> std::io::Result<File> {
    let file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(path)?;
    let _ = file.set_permissions(Permissions::from_mode(0o644));
    Ok(file)
}

impl OsLogSink {
    /// Opens (creating/truncating) `path` with mode 0644. If an existing non-empty file is at `path`, it is renamed to
    /// `<stem>.prev.log` (best effort) first.
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64) -> std::io::Result<Self> {
        let path = path.into();
        if fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0) {
            if let Some(prev) = prev_log_path(&path) {
                let _ = fs::rename(&path, prev);
            }
        }
        let file = open_oslog_file(&path)?;
        Ok(Self {
            path,
            max_bytes,
            inner: Mutex::new(OsLogInner { file: Some(file), written: 0 }),
            bytes_written: AtomicU64::new(0),
            chunks: AtomicU64::new(0),
            rotations: AtomicU64::new(0),
        })
    }

    pub fn write(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if self.max_bytes > 0 && inner.written > 0 && inner.written.saturating_add(data.len() as u64) > self.max_bytes {
            inner.file.take();
            let _ = fs::rename(&self.path, rotated_log_path(&self.path));
            match open_oslog_file(&self.path) {
                Ok(file) => {
                    inner.file = Some(file);
                    inner.written = 0;
                    self.rotations.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    inner.written = 0;
                    return;
                }
            }
        }
        if let Some(file) = inner.file.as_mut() {
            if file.write_all(data).is_ok() {
                inner.written = inner.written.saturating_add(data.len() as u64);
                self.bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed);
                self.chunks.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }

    pub fn chunks(&self) -> u64 {
        self.chunks.load(Ordering::Relaxed)
    }

    pub fn rotations(&self) -> u64 {
        self.rotations.load(Ordering::Relaxed)
    }
}

/// Host-side sanitized cellular status store for Stage 4 `OB_CH_CELL` (`drivers/cell/oneios_cell_proto.h`).
///
/// Privacy invariant: holds only the 84-byte [`ObCellState`] wire struct (SIM presence/ready/eSIM/roaming/data/radio
/// flags, active slot, slot count, SIM/reg/RAT enums, bars, dBm, sanitized ASCII short operator name, and sanitized
/// non-PII modem firmware token — strictly zero ICCID, IMSI, EID, IMEI, phone numbers, or cell tower IDs).
pub struct CellStatus {
    inner: Mutex<CellStatusInner>,
}

type CellListener = Arc<dyn Fn(&ObCellState) + Send + Sync>;
type CellDataToggleFn = Arc<dyn Fn(bool) + Send + Sync>;
type CellIpcCallback = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;

pub type CellQmuxTxFn = Arc<dyn Fn(u8, &[u8]) + Send + Sync>;

struct CellStatusInner {
    state: Option<ObCellState>,
    manager_state: Option<[u8; OB_CELL_MANAGER_STATE_SIZE]>,
    rf_state: Option<[u8; OB_CELL_RF_STATE_SIZE]>,
    pdp_config: Option<[u8; OB_CELL_PDP_CONFIG_SIZE]>,
    local_info: Option<[u8; OB_CELL_LOCAL_INFO_SIZE]>,
    listener: Option<CellListener>,
    on_set_data: Option<CellDataToggleFn>,
    ipc_handler: Option<CellIpcCallback>,
    ipc_sender: Option<CellIpcCallback>,
    qmux_tx_handler: Option<CellQmuxTxFn>,
    data_enabled: Option<bool>,
}

impl Drop for CellStatusInner {
    fn drop(&mut self) {
        if let Some(ref mut buf) = self.local_info {
            zeroize::Zeroize::zeroize(buf.as_mut_slice());
        }
    }
}

const OB_CELL_VALID_FLAGS: u32 = OB_CELL_FLAG_SIM_PRESENT
    | OB_CELL_FLAG_SIM_READY
    | OB_CELL_FLAG_ESIM
    | OB_CELL_FLAG_ROAMING
    | OB_CELL_FLAG_DATA_CONNECTED
    | OB_CELL_FLAG_RADIO_ON
    | OB_CELL_FLAG_DUAL_SIM
    | OB_CELL_FLAG_XLAT464
    | OB_CELL_FLAG_DATA_ENABLED;

/// Sanitizes an [`ObCellState`] in place, matching `ob_cell_sanitize_state` in `drivers/cell/oneios_cell_proto.h`.
pub fn sanitize_cell_state(st: &mut ObCellState) {
    st.version = OB_CELL_PROTO_VERSION;
    st.flags &= OB_CELL_VALID_FLAGS;
    if st.active_slot > 2 {
        st.active_slot = 0;
    }
    if st.slot_count > 2 {
        st.slot_count = 2;
    }
    if st.sim_state > OB_CELL_SIM_ERROR {
        st.sim_state = OB_CELL_SIM_ABSENT;
    }
    if st.reg_state > OB_CELL_REG_EMERGENCY {
        st.reg_state = OB_CELL_REG_NOT_REG;
    }
    if st.rat > OB_CELL_RAT_IWLAN {
        st.rat = OB_CELL_RAT_NONE;
    }
    if st.bars > 4 {
        st.bars = 4;
    }
    if st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN && !(-156..=-30).contains(&st.signal_dbm) {
        st.signal_dbm = OB_CELL_SIGNAL_UNKNOWN;
    }
    let mut i = 0usize;
    while i < OB_CELL_OPERATOR_MAX - 1 && st.operator_name[i] != 0 {
        let ch = st.operator_name[i];
        if !(0x20..0x7f).contains(&ch) {
            st.operator_name[i] = b'?';
        }
        i += 1;
    }
    while i < OB_CELL_OPERATOR_MAX {
        st.operator_name[i] = 0;
        i += 1;
    }
    let mut j = 0usize;
    let mut digits = 0usize;
    while j < OB_CELL_BASEBAND_MAX - 1 && st.baseband_version[j] != 0 {
        let ch = st.baseband_version[j];
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b'+' | b'-');
        if !ok {
            break;
        }
        if ch.is_ascii_digit() {
            digits += 1;
        }
        j += 1;
    }
    if digits >= 10 {
        j = 0;
    }
    while j < OB_CELL_BASEBAND_MAX {
        st.baseband_version[j] = 0;
        j += 1;
    }
}

/// Encodes a short carrier display name into a sanitized, NUL-terminated 32-byte ASCII buffer.
pub fn encode_cell_operator(name: &str) -> [u8; OB_CELL_OPERATOR_MAX] {
    let mut out = [0u8; OB_CELL_OPERATOR_MAX];
    for (slot, &b) in out.iter_mut().take(OB_CELL_OPERATOR_MAX - 1).zip(name.as_bytes()) {
        if b == 0 {
            break;
        }
        *slot = if (0x20..0x7f).contains(&b) { b } else { b'?' };
    }
    out
}

/// Encodes a modem firmware token (first non-empty comma component) into a sanitized, NUL-terminated 32-byte ASCII
/// buffer (`[A-Za-z0-9._+-]`, scrubbing strings with 10+ digits as a PII guard).
pub fn encode_cell_baseband(version: &str) -> [u8; OB_CELL_BASEBAND_MAX] {
    let mut out = [0u8; OB_CELL_BASEBAND_MAX];
    let token = version.split(',').map(str::trim).find(|s| !s.is_empty()).unwrap_or("");
    let mut digits = 0usize;
    for (len, &b) in token.as_bytes().iter().take(OB_CELL_BASEBAND_MAX - 1).enumerate() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-');
        if !ok {
            break;
        }
        if b.is_ascii_digit() {
            digits += 1;
        }
        out[len] = b;
    }
    if digits >= 10 {
        return [0u8; OB_CELL_BASEBAND_MAX];
    }
    out
}

/// Compares two sanitized [`ObCellState`] values ignoring `seq` (matching `ob_cell_states_equal` in C).
pub fn cell_states_equal(a: &ObCellState, b: &ObCellState) -> bool {
    a.version == b.version
        && a.flags == b.flags
        && a.active_slot == b.active_slot
        && a.slot_count == b.slot_count
        && a.sim_state == b.sim_state
        && a.reg_state == b.reg_state
        && a.rat == b.rat
        && a.bars == b.bars
        && a.signal_dbm == b.signal_dbm
        && a.operator_name == b.operator_name
        && a.baseband_version == b.baseband_version
}

impl CellStatus {
    /// Creates a new store, optionally seeded with an initial state (sanitized immediately).
    pub fn new(initial: Option<ObCellState>) -> Self {
        let state = initial.map(|mut st| {
            sanitize_cell_state(&mut st);
            st.seq = 1;
            st
        });
        Self {
            inner: Mutex::new(CellStatusInner {
                state,
                manager_state: None,
                rf_state: None,
                pdp_config: None,
                local_info: None,
                listener: None,
                on_set_data: None,
                ipc_handler: None,
                ipc_sender: None,
                qmux_tx_handler: None,
                data_enabled: None,
            }),
        }
    }

    /// True once cellular telemetry has been populated (`OB_CH_CELL` is advertised in `HELLO`).
    pub fn is_active(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.is_some()
    }

    /// Returns the latest sanitized [`ObCellState`], if active.
    pub fn get(&self) -> Option<ObCellState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state
    }

    /// Returns the latest explicit cellular data enable state if set, otherwise `None`.
    pub fn data_enabled(&self) -> Option<bool> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).data_enabled
    }

    /// Mirrors `OB_CELL_FLAG_DATA_ENABLED` onto stored state (notifying guest listener if changed).
    pub fn set_data_enabled(&self, enabled: bool) -> bool {
        let notify = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.data_enabled = Some(enabled);
            if let Some(mut cur) = inner.state {
                let before = cur.flags;
                if enabled {
                    cur.flags |= OB_CELL_FLAG_DATA_ENABLED;
                } else {
                    cur.flags &= !OB_CELL_FLAG_DATA_ENABLED;
                }
                if cur.flags != before {
                    cur.seq = cur.seq.wrapping_add(1);
                    inner.state = Some(cur);
                    inner.listener.clone().map(|cb| (cb, cur))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((cb, st)) = notify {
            cb(&st);
            return true;
        }
        false
    }

    /// Updates the stored state after sanitizing. Returns `true` and notifies the registered guest listener only
    /// when a sanitized field actually changed. Preserves any explicit user `data_enabled` toggle bit.
    pub fn update(&self, mut next: ObCellState) -> bool {
        sanitize_cell_state(&mut next);
        let notify = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(enabled) = inner.data_enabled {
                if enabled {
                    next.flags |= OB_CELL_FLAG_DATA_ENABLED;
                } else {
                    next.flags &= !OB_CELL_FLAG_DATA_ENABLED;
                }
            }
            if inner.state.as_ref().is_some_and(|cur| cell_states_equal(cur, &next)) {
                return false;
            }
            next.seq = inner.state.as_ref().map_or(1, |cur| cur.seq.wrapping_add(1));
            inner.state = Some(next);
            inner.listener.clone()
        };
        if let Some(cb) = notify {
            cb(&next);
        }
        true
    }

    /// Registers or clears the push listener invoked when [`CellStatus::update`] sees a state change.
    pub fn listen(&self, listener: Option<CellListener>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).listener = listener;
    }

    /// Registers or clears the callback invoked when the guest sends `OB_CELL_SET_DATA`.
    pub fn on_set_data(&self, cb: Option<CellDataToggleFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).on_set_data = cb;
    }

    /// Applies an incoming guest `OB_CELL_SET_DATA` request and dispatches the host toggle callback outside locks.
    pub fn handle_guest_set_data(&self, enabled: bool) {
        let _ = self.set_data_enabled(enabled);
        let cb = self.inner.lock().unwrap_or_else(PoisonError::into_inner).on_set_data.clone();
        if let Some(f) = cb {
            f(enabled);
        }
    }

    /// Registers or clears the callback invoked for incoming guest -> host SMS/voice IPC messages on `OB_CH_CELL`.
    pub fn set_ipc_handler(&self, handler: Option<CellIpcCallback>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).ipc_handler = handler;
    }

    /// Registers or clears the bridge transport sender used by [`CellStatus::send_ipc`].
    pub fn set_ipc_sender(&self, sender: Option<CellIpcCallback>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).ipc_sender = sender;
    }

    /// Sends a host -> guest SMS/voice IPC payload (`OB_CELL_SMS_TX_RESULT`, `OB_CELL_SMS_RX`,
    /// `OB_CELL_VOICE_EVENT`, or `OB_CELL_VOICE_IMS_STATUS`) on `OB_CH_CELL` when a bridge sender is attached.
    pub fn send_ipc(&self, msg_type: u16, payload: &[u8]) -> bool {
        if !is_cell_host_ipc_kind(msg_type) || payload.len() > OB_CELL_IPC_MAX_PAYLOAD {
            return false;
        }
        let sender = self.inner.lock().unwrap_or_else(PoisonError::into_inner).ipc_sender.clone();
        let Some(tx) = sender else {
            return false;
        };
        tx(msg_type, payload);
        true
    }

    /// Dispatches an incoming guest -> host SMS/voice/SIM-manager/QMUX IPC frame outside the lock.
    pub fn handle_guest_ipc(&self, msg_type: u16, payload: &[u8]) {
        if !is_cell_guest_ipc_kind(msg_type) || payload.len() > OB_CELL_IPC_MAX_PAYLOAD {
            return;
        }
        if msg_type == OB_CELL_QMUX_TX {
            let qmux_cb = self.inner.lock().unwrap_or_else(PoisonError::into_inner).qmux_tx_handler.clone();
            if let Some(cb) = qmux_cb {
                if payload.len() >= OB_CELL_QMUX_HDR_SIZE
                    && payload.len() <= OB_CELL_QMUX_HDR_SIZE + OB_CELL_QMUX_MAX_PAYLOAD
                {
                    let hdr = ObCellQmuxHdr::read_from(&payload[..OB_CELL_QMUX_HDR_SIZE]);
                    cb(hdr.channel, &payload[OB_CELL_QMUX_HDR_SIZE..]);
                }
                return;
            }
        }
        let handler = self.inner.lock().unwrap_or_else(PoisonError::into_inner).ipc_handler.clone();
        if let Some(h) = handler {
            h(msg_type, payload);
        }
    }

    /// Caches the 172-byte `OB_CELL_MANAGER_STATE` snapshot and emits it via `ipc_sender` if attached.
    pub fn publish_manager_state(&self, wire: [u8; OB_CELL_MANAGER_STATE_SIZE]) -> bool {
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.manager_state = Some(wire);
            inner.ipc_sender.clone()
        };
        let Some(tx) = sender else {
            return false;
        };
        tx(OB_CELL_MANAGER_STATE, &wire);
        true
    }

    /// Returns the latest cached `OB_CELL_MANAGER_STATE` wire snapshot, if any.
    pub fn manager_state(&self) -> Option<[u8; OB_CELL_MANAGER_STATE_SIZE]> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).manager_state
    }

    /// Caches the 64-byte `OB_CELL_RF_STATE` wire snapshot and pushes it when bytes `[0..52]` change.
    pub fn update_rf_state(&self, wire: [u8; OB_CELL_RF_STATE_SIZE]) -> bool {
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.rf_state.as_ref().is_some_and(|cur| cur[..52] == wire[..52]) {
                return false;
            }
            inner.rf_state = Some(wire);
            inner.ipc_sender.clone()
        };
        if let Some(tx) = sender {
            tx(OB_CELL_RF_STATE, &wire);
        }
        true
    }

    /// Returns the latest cached `OB_CELL_RF_STATE` wire snapshot, if any.
    pub fn rf_state(&self) -> Option<[u8; OB_CELL_RF_STATE_SIZE]> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).rf_state
    }

    /// Caches the 80-byte redacted `OB_CELL_LOCAL_INFO` snapshot and pushes it when fields other than `seq` change.
    pub fn update_local_info(&self, wire: [u8; OB_CELL_LOCAL_INFO_SIZE]) -> bool {
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.local_info.as_ref().is_some_and(|cur| cur[..4] == wire[..4] && cur[8..] == wire[8..]) {
                return false;
            }
            if let Some(ref mut prev) = inner.local_info {
                zeroize::Zeroize::zeroize(prev.as_mut_slice());
            }
            inner.local_info = Some(wire);
            inner.ipc_sender.clone()
        };
        if let Some(tx) = sender {
            tx(OB_CELL_LOCAL_INFO, &wire);
        }
        true
    }

    /// Returns the latest cached `OB_CELL_LOCAL_INFO` wire snapshot, if any.
    pub fn local_info(&self) -> Option<[u8; OB_CELL_LOCAL_INFO_SIZE]> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).local_info
    }

    /// Caches the 56-byte `OB_CELL_PDP_CONFIG` snapshot and pushes it to the guest when fields other than `seq` change.
    pub fn update_pdp_config(&self, cfg: [u8; OB_CELL_PDP_CONFIG_SIZE]) -> bool {
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.pdp_config.as_ref().is_some_and(|cur| cur[..4] == cfg[..4] && cur[8..] == cfg[8..]) {
                return false;
            }
            inner.pdp_config = Some(cfg);
            inner.ipc_sender.clone()
        };
        if let Some(tx) = sender {
            tx(OB_CELL_PDP_CONFIG, &cfg);
        }
        true
    }

    /// Returns the latest cached `OB_CELL_PDP_CONFIG` wire snapshot, if any.
    pub fn pdp_config(&self) -> Option<[u8; OB_CELL_PDP_CONFIG_SIZE]> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).pdp_config
    }

    /// Registers (or clears) the callback invoked on guest -> host `OB_CELL_QMUX_TX` frames outside the lock.
    pub fn on_qmux_tx(&self, cb: Option<CellQmuxTxFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).qmux_tx_handler = cb;
    }

    /// Sends a host -> guest QMUX/AT payload (`OB_CELL_QMUX_RX`) tagged with `channel`.
    pub fn send_qmux(&self, channel: u8, payload: &[u8]) -> bool {
        if payload.len() > OB_CELL_QMUX_MAX_PAYLOAD {
            return false;
        }
        let mut frame = Vec::with_capacity(OB_CELL_QMUX_HDR_SIZE + payload.len());
        frame.extend_from_slice(&ObCellQmuxHdr { channel, reserved: [0; 3] }.to_bytes());
        frame.extend_from_slice(payload);
        self.send_ipc(OB_CELL_QMUX_RX, &frame)
    }
}

/// Demand-activation hook invoked by [`GnssBridge`] on guest `OB_GNSS_START` / `OB_GNSS_STOP` and reset.
///
/// Always invoked **outside** [`GnssBridge`] locks so synchronous state/fix pushes inside callbacks never deadlock.
pub trait GnssBackend: Send + Sync {
    fn start(&self, min_interval_ms: u32, mode: u32);
    fn stop(&self);
}

pub type GnssSenderFn = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;
pub type GnssStartFn = Arc<dyn Fn(u32, u32) + Send + Sync>;
pub type GnssStopFn = Arc<dyn Fn() + Send + Sync>;

struct ClosureGnssBackend {
    on_start: Option<GnssStartFn>,
    on_stop: Option<GnssStopFn>,
}

impl GnssBackend for ClosureGnssBackend {
    fn start(&self, min_interval_ms: u32, mode: u32) {
        if let Some(f) = &self.on_start {
            f(min_interval_ms, mode);
        }
    }

    fn stop(&self) {
        if let Some(f) = &self.on_stop {
            f();
        }
    }
}

struct GnssBridgeInner {
    active: bool,
    running: bool,
    state: Option<ObGnssState>,
    last_fix: Option<ObGnssFix>,
    next_seq: u32,
    start_req: Option<ObGnssStart>,
    backend: Option<Arc<dyn GnssBackend>>,
    sender: Option<GnssSenderFn>,
}

/// Host-side GNSS / GPS bridge state and push transport for `OB_CH_GNSS` (`drivers/gnss/oneios_gnss_proto.h`).
///
/// Privacy invariant: never logs raw latitude, longitude, or altitude (relies on [`ObGnssFix::fmt`] redaction).
pub struct GnssBridge {
    inner: Mutex<GnssBridgeInner>,
}

impl GnssBridge {
    /// Creates a new GNSS bridge. When `initial` is `None`, `OB_CH_GNSS` remains unadvertised in `OB_CTL_HELLO`
    /// until [`GnssBridge::push_state`] or [`GnssBridge::set_active`] activates it.
    pub fn new(initial: Option<ObGnssState>) -> Self {
        let active = initial.is_some();
        let state = initial.map(|mut s| {
            if s.version == 0 {
                s.version = OB_GNSS_PROTO_VERSION;
            }
            s
        });
        Self {
            inner: Mutex::new(GnssBridgeInner {
                active,
                running: false,
                state,
                last_fix: None,
                next_seq: 1,
                start_req: None,
                backend: None,
                sender: None,
            }),
        }
    }

    /// Returns `true` when `OB_CH_GNSS` should be advertised in `OB_CTL_HELLO`.
    pub fn is_active(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active
    }

    /// Explicitly marks the GNSS channel active or inactive for `OB_CTL_HELLO`.
    pub fn set_active(&self, active: bool) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active = active;
    }

    /// Returns `true` while a guest `OB_GNSS_START` demand session is currently active.
    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).running
    }

    /// Returns the latest cached [`ObGnssState`], if populated.
    pub fn state(&self) -> Option<ObGnssState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state
    }

    /// Returns the latest cached [`ObGnssFix`], if any.
    pub fn last_fix(&self) -> Option<ObGnssFix> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).last_fix
    }

    /// Returns the parameters of the most recent `OB_GNSS_START` request.
    pub fn start_request(&self) -> Option<ObGnssStart> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).start_req
    }

    /// Installs or clears the [`GnssBackend`] invoked on guest `OB_GNSS_START` / `OB_GNSS_STOP` / device reset.
    pub fn set_backend(&self, backend: Option<Arc<dyn GnssBackend>>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).backend = backend;
    }

    /// Convenience wrapper installing closure-based start/stop callbacks via [`GnssBridge::set_backend`].
    pub fn set_handlers(&self, on_start: Option<GnssStartFn>, on_stop: Option<GnssStopFn>) {
        let backend = if on_start.is_none() && on_stop.is_none() {
            None
        } else {
            Some(Arc::new(ClosureGnssBackend { on_start, on_stop }) as Arc<dyn GnssBackend>)
        };
        self.set_backend(backend);
    }

    /// Installs or clears the host -> guest message sender on `OB_CH_GNSS`.
    pub fn set_sender(&self, sender: Option<GnssSenderFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).sender = sender;
    }

    /// Updates cached [`ObGnssState`], activates the channel, and pushes `OB_GNSS_STATE` to the guest if attached.
    pub fn push_state(&self, mut state: ObGnssState) -> bool {
        if state.version == 0 {
            state.version = OB_GNSS_PROTO_VERSION;
        }
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.active = true;
            if inner.running {
                state.flags |= OB_GNSS_STATE_RUNNING;
            }
            inner.state = Some(state);
            inner.sender.clone()
        };
        if let Some(tx) = sender {
            tx(OB_CH_GNSS_STATE_MSG_KIND, &state.to_bytes());
            true
        } else {
            false
        }
    }

    /// Caches and pushes an 80-byte little-endian [`ObGnssFix`] (`OB_GNSS_FIX`) to the guest without logging coords.
    pub fn push_fix(&self, mut fix: ObGnssFix) -> bool {
        if fix.version == 0 {
            fix.version = OB_GNSS_PROTO_VERSION;
        }
        let sender = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if fix.seq == 0 {
                fix.seq = inner.next_seq;
                inner.next_seq = inner.next_seq.wrapping_add(1).max(1);
            } else if fix.seq >= inner.next_seq {
                inner.next_seq = fix.seq.wrapping_add(1).max(1);
            }
            inner.last_fix = Some(fix);
            inner.sender.clone()
        };
        if let Some(tx) = sender {
            tx(OB_GNSS_FIX, &fix.to_bytes());
            true
        } else {
            false
        }
    }

    /// Records guest `OB_GNSS_START` demand and invokes `GnssBackend::start` outside the bridge lock.
    pub fn handle_guest_start(&self, min_interval_ms: u32, mode: u32) {
        let backend = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.running = true;
            inner.start_req = Some(ObGnssStart { min_interval_ms, mode });
            if let Some(st) = inner.state.as_mut() {
                st.flags |= OB_GNSS_STATE_RUNNING;
            }
            inner.backend.clone()
        };
        if let Some(b) = backend {
            b.start(min_interval_ms, mode);
        }
    }

    /// Records guest `OB_GNSS_STOP` demand and invokes `GnssBackend::stop` outside the bridge lock.
    pub fn handle_guest_stop(&self) {
        let backend = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.running = false;
            if let Some(st) = inner.state.as_mut() {
                st.flags &= !OB_GNSS_STATE_RUNNING;
            }
            inner.backend.clone()
        };
        if let Some(b) = backend {
            b.stop();
        }
    }

    /// Stops the active backend only if a demand session is currently running (used on virtio device reset).
    pub fn stop_if_running(&self) {
        let backend = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !inner.running {
                return;
            }
            inner.running = false;
            if let Some(st) = inner.state.as_mut() {
                st.flags &= !OB_GNSS_STATE_RUNNING;
            }
            inner.backend.clone()
        };
        if let Some(b) = backend {
            b.stop();
        }
    }
}

const OB_CH_GNSS_STATE_MSG_KIND: u16 = OB_GNSS_STATE;

pub type BioSenderFn = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;
pub type BioMsgHandlerFn = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;

struct BioBridgeInner {
    active: bool,
    handler: Option<BioMsgHandlerFn>,
    sender: Option<BioSenderFn>,
}

/// Host <-> guest biometric bridge transport (`OB_CH_BIOMETRIC = 11`).
pub struct BioBridge {
    inner: Mutex<BioBridgeInner>,
}

impl BioBridge {
    pub fn new(active: bool) -> Arc<Self> {
        Arc::new(Self { inner: Mutex::new(BioBridgeInner { active, handler: None, sender: None }) })
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active
    }

    pub fn set_active(&self, active: bool) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active = active;
    }

    pub fn set_handler(&self, handler: Option<BioMsgHandlerFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).handler = handler;
    }

    pub fn set_sender(&self, sender: Option<BioSenderFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).sender = sender;
    }

    pub fn push(&self, kind: u16, payload: &[u8]) -> bool {
        if payload.len() > OB_MAX_PAYLOAD as usize {
            return false;
        }
        let sender = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !inner.active {
                return false;
            }
            inner.sender.clone()
        };
        let Some(tx) = sender else {
            return false;
        };
        tx(kind, payload);
        true
    }

    pub fn handle_guest(&self, kind: u16, payload: &[u8]) {
        let handler = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !inner.active {
                return;
            }
            inner.handler.clone()
        };
        if let Some(h) = handler {
            h(kind, payload);
        }
    }
}

/// What makes the HCI controller when the guest first opens it (bt::hci_hidl::open_hidl on the phone).
pub type HciFactory = Box<dyn Fn(RxFn, StateFn) -> Option<Arc<Hci>> + Send + Sync>;

/// What the bridge serves: a channel whose part is None is not served.
#[derive(Default)]
pub struct BridgeConfig {
    pub haptic: Option<Arc<Haptic>>,
    pub hci_factory: Option<HciFactory>,
    /// None: /mnt/vendor/efs/bluetooth/bt_addr
    pub bt_address_path: Option<String>,
    pub brightness: Option<Arc<Bright>>,
    pub battery: Option<Arc<Battery>>,
    pub thermal: Option<Arc<Thermal>>,
    pub keystore: Option<Endpoint>,
    pub oslog: Option<Arc<OsLogSink>>,
    pub cell: Option<Arc<CellStatus>>,
    pub gnss: Option<Arc<GnssBridge>>,
    pub bio: Option<Arc<BioBridge>>,
}

/// The device's state.
pub struct BridgeDevice {
    config: BridgeConfig,
    hci: RefCell<Option<Arc<Hci>>>,
    backlog: RefCell<VecDeque<Vec<u8>>>,
    dropped: Cell<u64>,
    generation: Cell<u64>,
    me: RefCell<Weak<Virtio<BridgeDevice>>>,
}

/// The one bridge of a session, for [`request_shutdown`] (the host has at most one).
static ACTIVE: Mutex<Option<Weak<Virtio<BridgeDevice>>>> = Mutex::new(None);

impl BridgeDevice {
    /// Writes the backlog into the guest's buffers while it has any (the device's lock held).
    fn drain(&self, dev: &Virtio<BridgeDevice>) {
        let mut iov = [Viov::EMPTY; 4];
        loop {
            let Some(message) = self.backlog.borrow().front().cloned() else { return };
            let Some((head, n)) = dev.pop(OB_QUEUE_RX, &mut iov) else { return };
            let mut written = virtio::write_chain(&iov[..n], 0, &message);
            if written != message.len() {
                written = 0; // too small a buffer: the message is lost
            }
            dev.push(OB_QUEUE_RX, head, written as u32);
            self.backlog.borrow_mut().pop_front();
        }
    }
}

/// A message for the guest: into the backlog, then as many as there are buffers.
fn to_guest(dev: &Virtio<BridgeDevice>, channel: u16, kind: u16, payload: &[u8]) {
    let s = dev.lock();
    if payload.len() > OB_MAX_PAYLOAD as usize {
        s.dropped.set(s.dropped.get() + 1);
        return;
    }
    {
        let mut backlog = s.backlog.borrow_mut();
        if backlog.len() == BACKLOG {
            backlog.pop_front(); // the oldest is lost
            s.dropped.set(s.dropped.get() + 1);
        }
        backlog.push_back(message(channel, kind, payload));
    }
    s.drain(dev);
}

/// A sender for the bridges' threads: the device while it lives.
fn sender(dev: &Virtio<BridgeDevice>) -> impl Fn(u16, u16, &[u8]) + Send + Sync + Clone + 'static {
    let weak = dev.lock().me.borrow().clone();
    move |channel, kind, payload: &[u8]| {
        if let Some(dev) = weak.upgrade() {
            to_guest(&dev, channel, kind, payload);
        }
    }
}

fn attach_cell_ipc_sender(dev: &Virtio<BridgeDevice>, cell: &CellStatus) {
    let send = sender(dev);
    cell.set_ipc_sender(Some(Arc::new(move |kind, payload| {
        send(OB_CH_CELL, kind, payload);
    })));
}

fn attach_gnss_sender(dev: &Virtio<BridgeDevice>, gnss: &GnssBridge) {
    let send = sender(dev);
    gnss.set_sender(Some(Arc::new(move |kind, payload| {
        send(OB_CH_GNSS, kind, payload);
    })));
}

fn attach_bio_sender(dev: &Virtio<BridgeDevice>, bio: &BioBridge) {
    let send = sender(dev);
    bio.set_sender(Some(Arc::new(move |kind, payload| {
        send(OB_CH_BIOMETRIC, kind, payload);
    })));
}

fn hci_state_message(state: HciState, address_path: &str) -> Vec<u8> {
    let mut m = ObHciState { state: state as u32, ..Default::default() };
    if state == HciState::On {
        if let Some(a) = hci::bt_address(address_path) {
            m.bd_addr = a;
        }
    }
    m.to_bytes()
}

fn battery_message(b: &battery::Sample) -> Vec<u8> {
    let flag = |on: bool, f: u32| if on { f } else { 0 };
    ObBatteryState {
        flags: flag(b.present, OB_BATTERY_PRESENT)
            | flag(b.plugged, OB_BATTERY_PLUGGED)
            | flag(b.charging, OB_BATTERY_CHARGING)
            | flag(b.full, OB_BATTERY_FULL),
        percent: b.percent,
        temp_deci_c: b.temp_deci_c,
        voltage_mv: b.voltage_mv,
        current_ma: b.current_ma,
        full_mah: b.full_mah,
        design_mah: b.design_mah,
        cycles: b.cycles,
        minutes: b.minutes,
    }
    .to_bytes()
}

fn thermal_message(t: &thermal::State) -> Vec<u8> {
    let r = &t.raw;
    ObThermalState {
        level: t.level,
        reason: t.reason,
        host_step: t.cap,
        case_temp: r.skin,
        soc: r.soc,
        cpu: r.cpu,
        gpu: r.gpu,
        ddr: r.ddr,
        xo: r.xo,
        board: r.ap,
        battery: r.battery,
    }
    .to_bytes()
}

impl BridgeDevice {
    fn address_path(&self) -> &str {
        self.config.bt_address_path.as_deref().unwrap_or(BT_ADDRESS)
    }

    fn hci_state(&self, dev: &Virtio<BridgeDevice>, state: HciState) {
        to_guest(dev, OB_CH_HCI, OB_HCI_STATE, &hci_state_message(state, self.address_path()));
    }

    fn bright_state(&self, dev: &Virtio<BridgeDevice>, b: &Bright) {
        let info = b.info();
        // The lowest level's light: the floor's share of the range, of max_nits (the node is close to linear in light).
        let min_millinits = if info.ceiling != 0 {
            u64::from(info.max_nits) * 1000 * u64::from(info.floor) / u64::from(info.ceiling)
        } else {
            0
        };
        let flags = if info.panel { OB_BRIGHT_HAS_PANEL } else { 0 } | if info.als { OB_BRIGHT_HAS_ALS } else { 0 };
        let state =
            ObBrightState { flags, max_nits: info.max_nits, min_millinits: min_millinits as u32, level: b.level() };
        to_guest(dev, OB_CH_BRIGHTNESS, OB_BRIGHT_STATE, &state.to_bytes());
    }

    fn hello(&self, dev: &Virtio<BridgeDevice>) {
        let c = &self.config;
        let bit = |on: bool, ch: u16| if on { 1u32 << ch } else { 0 };
        let channels = 1 << OB_CH_CONTROL
            | bit(c.haptic.is_some(), OB_CH_HAPTIC)
            | bit(c.hci_factory.is_some(), OB_CH_HCI)
            | bit(c.brightness.is_some(), OB_CH_BRIGHTNESS)
            | bit(c.battery.is_some(), OB_CH_BATTERY)
            | bit(c.thermal.is_some(), OB_CH_THERMAL)
            | bit(c.keystore.as_ref().is_some_and(Endpoint::ready), OB_CH_KEYSTORE)
            | bit(c.oslog.is_some(), OB_CH_OSLOG)
            | bit(c.cell.as_ref().is_some_and(|cell| cell.is_active()), OB_CH_CELL)
            | bit(c.gnss.as_ref().is_some_and(|gnss| gnss.is_active()), OB_CH_GNSS)
            | bit(c.bio.as_ref().is_some_and(|bio| bio.is_active()), OB_CH_BIOMETRIC);
        if let Some(cell) = &c.cell {
            if cell.is_active() {
                attach_cell_ipc_sender(dev, cell);
            }
        }
        if let Some(gnss) = &c.gnss {
            if gnss.is_active() {
                attach_gnss_sender(dev, gnss);
            }
        }
        if let Some(bio) = &c.bio {
            if bio.is_active() {
                attach_bio_sender(dev, bio);
            }
        }
        let reply = if c.haptic.as_ref().is_some_and(|h| h.impacts_available()) {
            ObCtlHelloExt { version: OB_PROTO_VERSION, channels, features: OB_FEAT_HAPTIC_IMPACT }.to_bytes()
        } else {
            ObCtlHello { version: OB_PROTO_VERSION, channels }.to_bytes()
        };
        to_guest(dev, OB_CH_CONTROL, OB_CTL_HELLO, &reply);
    }

    fn haptic(&self, h: &ObHeader, payload: &[u8]) {
        let Some(haptic) = &self.config.haptic else { return };
        match h.kind {
            OB_HAPTIC_VIB => {
                if let Some(v) = ObHapticVib::parse(payload) {
                    haptic.vib(v.on_ms, v.intensity.into(), v.frequency_hz.into());
                }
            }
            OB_HAPTIC_STOP => haptic.stop(),
            OB_HAPTIC_IMPACT if payload.len() == ObHapticImpact::SIZE && haptic.impacts_available() => {
                let impact = ObHapticImpact::read_from(payload);
                if (OB_IMPACT_LIGHT..=OB_IMPACT_HEAVY).contains(&impact.kind) {
                    let _ = haptic.impact(impact.kind);
                }
                // Malformed/unsupported impacts are never silently mapped to VIB.
            }
            _ => {}
        }
    }

    fn hci(&self, dev: &Virtio<BridgeDevice>, h: &ObHeader, payload: &[u8]) {
        let Some(factory) = &self.config.hci_factory else { return };
        match h.kind {
            OB_HCI_OPEN => {
                let existing = self.hci.borrow().clone();
                let hci = match existing {
                    None => {
                        let send = sender(dev);
                        let rx: RxFn = Box::new({
                            let send = send.clone();
                            move |kind, packet: &[u8]| send(OB_CH_HCI, kind.into(), packet)
                        });
                        let path = self.address_path().to_owned();
                        let state: StateFn =
                            Box::new(move |s| send(OB_CH_HCI, OB_HCI_STATE, &hci_state_message(s, &path)));
                        let made = factory(rx, state);
                        self.hci.borrow_mut().clone_from(&made);
                        made
                    }
                    Some(hci) => {
                        // Failed after it was opened (the HAL died, or never finished initialising): a new client starts
                        // over.
                        if hci.state() == HciState::Failed {
                            hci.close();
                        }
                        Some(hci)
                    }
                };
                match hci {
                    Some(hci) if hci.open().is_ok() => {
                        if hci.state() == HciState::On {
                            self.hci_state(dev, HciState::On); // already open: say so again
                        }
                    }
                    _ => self.hci_state(dev, HciState::Failed),
                }
            }
            OB_HCI_CLOSE => {
                if let Some(hci) = self.hci.borrow().clone() {
                    hci.close();
                }
            }
            OB_HCI_COMMAND..=OB_HCI_ISO => {
                if let Some(hci) = self.hci.borrow().clone() {
                    let _ = hci.send(h.kind as u8, payload);
                }
            }
            _ => {}
        }
    }

    fn brightness(&self, dev: &Virtio<BridgeDevice>, h: &ObHeader, payload: &[u8]) {
        let Some(b) = &self.config.brightness else { return };
        match h.kind {
            OB_BRIGHT_SET => {
                if let Some(set) = ObBrightSet::parse(payload) {
                    b.set(set.level, set.flags & OB_BRIGHT_LINEAR != 0, set.fade_ms);
                }
            }
            OB_BRIGHT_POWER => {
                if let Some(p) = ObBrightPower::parse(payload) {
                    let why =
                        if p.source == OB_POWER_FRAMEBUFFER { "the framebuffer's power request" } else { "the guest" };
                    b.display(p.on != 0, Some(why));
                    // the sensor hub's streams stop while iOS's display is off (runtime/bridges/sensors)
                    crate::sensors::display(p.on != 0);
                }
            }
            OB_BRIGHT_QUERY => {
                self.bright_state(dev, b);
                let send = sender(dev);
                // light readings from now on
                b.listen(Some(Arc::new(move |s: &AlsSample| {
                    let als = ObBrightAls { millilux: s.millilux, clear: s.clear, ir: s.ir, uv: s.uv };
                    send(OB_CH_BRIGHTNESS, OB_BRIGHT_ALS, &als.to_bytes());
                })));
            }
            _ => {}
        }
    }

    fn keystore(&self, dev: &Virtio<Self>, body: &[u8]) {
        let Some(endpoint) = &self.config.keystore else { return };
        let weak = self.me.borrow().clone();
        let generation = self.generation.get();
        if let Some(reply) = endpoint.submit(body, move |deadline, reply| {
            if let Some(dev) = weak.upgrade() {
                let state = dev.lock();
                if state.generation.get() == generation && Instant::now() < deadline {
                    state.keystore_reply(&dev, reply);
                }
            }
        }) {
            self.keystore_reply(dev, &reply);
        }
    }

    /// A key reply goes directly into a posted buffer. With no buffer the guest times out.
    fn keystore_reply(&self, dev: &Virtio<Self>, reply: &[u8]) {
        let mut iov = [Viov::EMPTY; 4];
        let Some((head, count)) = dev.pop(OB_QUEUE_RX, &mut iov) else {
            self.dropped.set(self.dropped.get() + 1);
            return;
        };
        let iov = &iov[..count];
        let size = ObHeader::SIZE + reply.len();
        let capacity: u64 = iov.iter().filter(|part| part.writable()).map(|part| u64::from(part.len())).sum();
        if capacity < size as u64 {
            self.dropped.set(self.dropped.get() + 1);
            dev.push(OB_QUEUE_RX, head, 0);
            return;
        }
        let header = ObHeader { channel: OB_CH_KEYSTORE, kind: OB_KEYSTORE_REPLY, length: reply.len() as u32 };
        let header_len = virtio::write_chain(iov, 0, &header.to_bytes());
        let reply_len = virtio::write_chain(iov, header_len, reply);
        dev.push(OB_QUEUE_RX, head, (header_len + reply_len) as u32);
    }

    fn dispatch(&self, dev: &Virtio<BridgeDevice>, h: &ObHeader, payload: &[u8]) {
        match h.channel {
            OB_CH_CONTROL if h.kind == OB_CTL_HELLO => self.hello(dev),
            OB_CH_HAPTIC => self.haptic(h, payload),
            OB_CH_HCI => self.hci(dev, h, payload),
            OB_CH_BRIGHTNESS => self.brightness(dev, h, payload),
            OB_CH_BATTERY if h.kind == OB_BATTERY_QUERY => {
                if let Some(bat) = &self.config.battery {
                    // on a failed read: the last good sample
                    let sample = bat.query().unwrap_or_else(|last| last);
                    to_guest(dev, OB_CH_BATTERY, OB_BATTERY_STATE, &battery_message(&sample));
                    let send = sender(dev);
                    // changes from now on
                    bat.listen(Some(Arc::new(move |b: &battery::Sample| {
                        send(OB_CH_BATTERY, OB_BATTERY_STATE, &battery_message(b))
                    })));
                }
            }
            OB_CH_THERMAL if h.kind == OB_THERMAL_QUERY => {
                if let Some(t) = &self.config.thermal {
                    let state = t.get(); // the worker reads every 5 s from xnuhost's start
                    let send = sender(dev);
                    // changes from now on
                    t.on_report(Some(Arc::new(move |s: &thermal::State| {
                        send(OB_CH_THERMAL, OB_THERMAL_STATE, &thermal_message(s))
                    })));
                    to_guest(dev, OB_CH_THERMAL, OB_THERMAL_STATE, &thermal_message(&state));
                }
            }
            OB_CH_OSLOG if h.kind == OB_OSLOG_DATA => {
                if let Some(oslog) = &self.config.oslog {
                    oslog.write(payload);
                }
            }
            OB_CH_CELL if h.kind == OB_CELL_QUERY => {
                if let Some(cell) = &self.config.cell {
                    if let Some(state) = cell.get() {
                        let send = sender(dev);
                        attach_cell_ipc_sender(dev, cell);
                        cell.listen(Some(Arc::new(move |st: &ObCellState| {
                            send(OB_CH_CELL, OB_CELL_STATE, &st.to_bytes());
                        })));
                        to_guest(dev, OB_CH_CELL, OB_CELL_STATE, &state.to_bytes());
                        if let Some(mgr) = cell.manager_state() {
                            to_guest(dev, OB_CH_CELL, OB_CELL_MANAGER_STATE, &mgr);
                        }
                        if let Some(rf) = cell.rf_state() {
                            to_guest(dev, OB_CH_CELL, OB_CELL_RF_STATE, &rf);
                        }
                        if let Some(pdp) = cell.pdp_config() {
                            to_guest(dev, OB_CH_CELL, OB_CELL_PDP_CONFIG, &pdp);
                        }
                        if let Some(local) = cell.local_info() {
                            to_guest(dev, OB_CH_CELL, OB_CELL_LOCAL_INFO, &local);
                        }
                    }
                }
            }
            OB_CH_CELL if h.kind == OB_CELL_SET_DATA && payload.len() >= ObCellSetData::SIZE => {
                let req = ObCellSetData::read_from(&payload[..ObCellSetData::SIZE]);
                if req.version == OB_CELL_PROTO_VERSION || req.version == OB_CELL_PROTO_VERSION_V1 {
                    if let Some(cell) = &self.config.cell {
                        cell.handle_guest_set_data(req.enabled != 0);
                    }
                }
            }
            OB_CH_CELL if is_cell_guest_ipc_kind(h.kind) => {
                if let Some(cell) = &self.config.cell {
                    cell.handle_guest_ipc(h.kind, payload);
                }
            }
            OB_CH_GNSS if h.kind == OB_GNSS_QUERY => {
                if let Some(gnss) = &self.config.gnss {
                    if gnss.is_active() {
                        attach_gnss_sender(dev, gnss);
                        if let Some(state) = gnss.state() {
                            to_guest(dev, OB_CH_GNSS, OB_GNSS_STATE, &state.to_bytes());
                        }
                    }
                }
            }
            OB_CH_GNSS if h.kind == OB_GNSS_START && payload.len() >= ObGnssStart::SIZE => {
                let req = ObGnssStart::read_from(&payload[..ObGnssStart::SIZE]);
                if let Some(gnss) = &self.config.gnss {
                    if gnss.is_active() {
                        attach_gnss_sender(dev, gnss);
                        gnss.handle_guest_start(req.min_interval_ms, req.mode);
                    }
                }
            }
            OB_CH_GNSS if h.kind == OB_GNSS_STOP => {
                if let Some(gnss) = &self.config.gnss {
                    if gnss.is_active() {
                        gnss.handle_guest_stop();
                    }
                }
            }
            OB_CH_BIOMETRIC => {
                if let Some(bio) = &self.config.bio {
                    if bio.is_active() {
                        attach_bio_sender(dev, bio);
                        bio.handle_guest(h.kind, payload);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Device for BridgeDevice {
    fn handle(&self, dev: &Virtio<Self>, queue: u32, _head: u16, iov: &[Viov]) -> Option<u32> {
        if queue != OB_QUEUE_TX {
            return Some(0);
        }
        // A part longer than any message is ignored (as the whole message).
        let mut size = 0usize;
        for part in iov.iter().filter(|p| !p.writable()) {
            size += part.len() as usize;
            if size > OB_MAX_MESSAGE as usize {
                return Some(0);
            }
        }
        let mut message = vec![0u8; size];
        virtio::read_chain(iov, 0, &mut message);
        let Some(header) = ObHeader::parse(&message) else { return Some(0) }; // None would keep the chain
        if header.channel == OB_CH_KEYSTORE {
            let message = Zeroizing::new(message);
            let body = &message[ObHeader::SIZE..];
            if header.kind == OB_KEYSTORE_REQUEST && header.length as usize == body.len() {
                self.keystore(dev, body);
            }
        } else if let Some(body) = message[ObHeader::SIZE..].get(..header.length as usize) {
            self.dispatch(dev, &header, body);
        }
        Some(0)
    }

    fn kick(&self, dev: &Virtio<Self>, _queue: u32) {
        self.drain(dev);
    }

    fn reset(&self, _dev: &Virtio<Self>) {
        self.backlog.borrow_mut().clear();
        self.generation.set(self.generation.get().wrapping_add(1));
        if let Some(h) = &self.config.haptic {
            h.stop(); // a guest that resets (or panics into a reset) leaves no motor running
        }
        if let Some(hci) = self.hci.borrow().clone() {
            hci.close();
        }
        if let Some(b) = &self.config.battery {
            b.listen(None); // no reads and no backlog for a guest that is gone
        }
        if let Some(t) = &self.config.thermal {
            t.on_report(None); // the reads go on: xnuhost's own step needs them
        }
        if let Some(cell) = &self.config.cell {
            cell.listen(None);
            cell.set_ipc_sender(None);
        }
        if let Some(gnss) = &self.config.gnss {
            gnss.set_sender(None);
            gnss.stop_if_running();
        }
        if let Some(bio) = &self.config.bio {
            bio.set_sender(None);
            bio.handle_guest(OB_BIO_AUTH_CANCEL, &[]);
        }
    }

    fn config_read(&self, _dev: &Virtio<Self>, offset: u32, _size: u32) -> u32 {
        if offset == 0 {
            OB_PROTO_VERSION
        } else {
            0
        }
    }
}

/// "oneios,bridge": the message channel of drivers/bridge. None when the device cannot be made.
pub fn create(base: u64, spi: u32, config: BridgeConfig) -> Option<Arc<Virtio<BridgeDevice>>> {
    create_in(virtio::Registry::global(), base, spi, config, true)
}

fn create_in(
    registry: &virtio::Registry,
    base: u64,
    spi: u32,
    config: BridgeConfig,
    register_active: bool,
) -> Option<Arc<Virtio<BridgeDevice>>> {
    let info = Info { device_id: OB_VIRTIO_DEVICE_ID, nqueues: 2, manual: 1 << OB_QUEUE_RX, ..Info::default() };
    let device = BridgeDevice {
        config,
        hci: RefCell::new(None),
        backlog: RefCell::new(VecDeque::new()),
        dropped: Cell::new(0),
        generation: Cell::new(0),
        me: RefCell::new(Weak::new()),
    };
    let dev = Virtio::create_in(registry, base, spi, info, device, "oneios-bridge").ok()?;
    *dev.lock().me.borrow_mut() = Arc::downgrade(&dev);
    if let Some(cell) = dev.lock().config.cell.clone() {
        attach_cell_ipc_sender(&dev, &cell);
    }
    if let Some(gnss) = dev.lock().config.gnss.clone() {
        if gnss.is_active() {
            attach_gnss_sender(&dev, &gnss);
        }
    }
    if let Some(bio) = dev.lock().config.bio.clone() {
        if bio.is_active() {
            attach_bio_sender(&dev, &bio);
        }
    }
    if register_active {
        *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&dev));
    }
    Some(dev)
}

/// The return's graceful-shutdown ask (OB_CTL_SHUTDOWN on the control channel). Queued like any host->guest message
/// (it waits in the backlog until the guest's driver reads it); false when there is no bridge to ask through. The
/// caller does not depend on the guest acting: it kills at return-graceful-ms regardless.
pub fn request_shutdown() -> bool {
    send_active(OB_CH_CONTROL, OB_CTL_SHUTDOWN, &[])
}

/// Forward a pressure or proximity reading using the brightness channel.
pub fn send_sensor(kind: u16, value: u32, raw: u32) {
    let mut payload = [0; 16];
    payload[..4].copy_from_slice(&value.to_le_bytes());
    payload[4..8].copy_from_slice(&raw.to_le_bytes());
    send_active(OB_CH_BRIGHTNESS, kind, &payload);
}

fn send_active(channel: u16, kind: u16, payload: &[u8]) -> bool {
    let active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade);
    let Some(dev) = active else { return false };
    to_guest(&dev, channel, kind, payload);
    true
}

impl BridgeDevice {
    /// Messages lost: too long, the backlog full.
    pub fn dropped(&self) -> u64 {
        self.dropped.get()
    }
}

#[cfg(test)]
mod cell_toggle_tests {
    use super::*;

    #[test]
    fn guest_set_data_mirrors_flag_preserves_across_updates_and_invokes_callback() {
        let cell = CellStatus::new(Some(ObCellState {
            version: OB_CELL_PROTO_VERSION,
            flags: OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_DATA_ENABLED,
            active_slot: 1,
            slot_count: 1,
            sim_state: OB_CELL_SIM_READY,
            reg_state: OB_CELL_REG_HOME,
            rat: OB_CELL_RAT_5G_NR,
            bars: 4,
            signal_dbm: -85,
            seq: 0,
            operator_name: [0; 32],
            baseband_version: [0; 32],
        }));

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        cell.on_set_data(Some(Arc::new(move |enabled| {
            seen_cb.lock().unwrap_or_else(PoisonError::into_inner).push(enabled);
        })));

        assert_eq!(cell.data_enabled(), None);
        cell.handle_guest_set_data(false);
        assert_eq!(cell.data_enabled(), Some(false));
        assert_eq!(cell.get().unwrap().flags & OB_CELL_FLAG_DATA_ENABLED, 0);
        assert_eq!(*seen.lock().unwrap(), vec![false]);

        // Subsequent host telemetry update setting bit 8 stays overridden to false until re-enabled.
        cell.update(ObCellState {
            version: OB_CELL_PROTO_VERSION,
            flags: OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_DATA_ENABLED,
            bars: 3,
            ..Default::default()
        });
        assert_eq!(cell.get().unwrap().flags & OB_CELL_FLAG_DATA_ENABLED, 0);

        cell.handle_guest_set_data(true);
        assert_eq!(cell.data_enabled(), Some(true));
        assert_eq!(cell.get().unwrap().flags & OB_CELL_FLAG_DATA_ENABLED, OB_CELL_FLAG_DATA_ENABLED);
        assert_eq!(*seen.lock().unwrap(), vec![false, true]);
    }

    #[test]
    fn cell_status_ipc_routes_guest_and_host_frames_cleanly() {
        type IpcLog = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let cell = CellStatus::new(None);
        assert!(!cell.send_ipc(OB_CELL_SMS_TX_RESULT, &ObCellSmsTxResult::default().to_bytes()));

        let host_sent: IpcLog = Arc::default();
        let host_sent_cb = Arc::clone(&host_sent);
        cell.set_ipc_sender(Some(Arc::new(move |k, p| {
            host_sent_cb.lock().unwrap_or_else(PoisonError::into_inner).push((k, p.to_vec()));
        })));

        // Guest-bound kind is rejected by send_ipc; host-bound kind routes cleanly.
        assert!(!cell.send_ipc(OB_CELL_SMS_TX, &ObCellSmsTx::default().to_bytes()));
        let ims = ObCellVoiceImsStatus { version: 1, reg_sip_code: 200, reg_state: 2, slot: 1, ..Default::default() };
        assert!(cell.send_ipc(OB_CELL_VOICE_IMS_STATUS, &ims.to_bytes()));
        assert_eq!(host_sent.lock().unwrap().as_slice(), &[(OB_CELL_VOICE_IMS_STATUS, ims.to_bytes())]);

        let guest_seen: IpcLog = Arc::default();
        let guest_seen_cb = Arc::clone(&guest_seen);
        cell.set_ipc_handler(Some(Arc::new(move |k, p| {
            guest_seen_cb.lock().unwrap_or_else(PoisonError::into_inner).push((k, p.to_vec()));
        })));

        // Non-guest IPC kind is ignored; valid guest IPC kinds invoke the handler outside locks.
        cell.handle_guest_ipc(OB_CELL_VOICE_EVENT, &ObCellVoiceEvent::default().to_bytes());
        assert!(guest_seen.lock().unwrap().is_empty());

        let cmd = ObCellVoiceCmd { seq: 7, call_id: 3, op: 1, slot: 1, ..Default::default() };
        cell.handle_guest_ipc(OB_CELL_VOICE_CMD, &cmd.to_bytes());
        let ack = ObCellSmsRxAck { msg_id: 9, ok: 1, cause: OB_CELL_SMS_ACK_CAUSE_OK, reserved: 0 };
        cell.handle_guest_ipc(OB_CELL_SMS_RX_ACK, &ack.to_bytes());
        assert_eq!(
            guest_seen.lock().unwrap().as_slice(),
            &[(OB_CELL_VOICE_CMD, cmd.to_bytes()), (OB_CELL_SMS_RX_ACK, ack.to_bytes())]
        );
    }
}

#[cfg(test)]
mod gnss_bridge_tests {
    use super::*;
    use xh_core::virtio::testing::{install, Driver, GuestRam, RING_BYTES};

    const QN: u16 = 16;
    const BUF: usize = 0x10000;

    fn frame(channel: u16, kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = ObHeader { channel, kind, length: payload.len() as u32 }.to_bytes();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn gnss_bridge_hello_mask_demand_push_and_reset() {
        install();

        // 1. Default BridgeConfig leaves S24U HELLO channel mask untouched (OB_CH_GNSS bit 10 clear).
        let reg_default = virtio::Registry::new();
        let dev_default = create_in(&reg_default, 0, 50, BridgeConfig::default(), false).unwrap();
        let ram0 = GuestRam::new(BUF + 0x10000);
        let mut drv0 = Driver::up(dev_default, 0, 2, QN, ram0.pa(0)).unwrap();
        assert!(4 * RING_BYTES as usize <= BUF);
        drv0.post(OB_QUEUE_RX, &[(ram0.pa(BUF + 0x4000), OB_MAX_MESSAGE, true)]);
        let hello =
            frame(OB_CH_CONTROL, OB_CTL_HELLO, &ObCtlHello { version: OB_PROTO_VERSION, channels: 0 }.to_bytes());
        ram0.write(BUF, &hello);
        drv0.post(OB_QUEUE_TX, &[(ram0.pa(BUF), hello.len() as u32, false)]);
        assert_eq!(drv0.reap(OB_QUEUE_TX), Some((0, 0)));
        assert_eq!(drv0.reap(OB_QUEUE_RX).map(|(_, l)| l), Some(16));
        let reply0 = ObCtlHello::read_from(&ram0.read(BUF + 0x4000 + ObHeader::SIZE, ObCtlHello::SIZE));
        assert_eq!(reply0.channels, 1 << OB_CH_CONTROL);
        assert_eq!(reply0.channels & (1 << OB_CH_GNSS), 0);

        // 2. Inactive GnssBridge also leaves OB_CH_GNSS clear in OB_CTL_HELLO.
        let inactive = Arc::new(GnssBridge::new(None));
        assert!(!inactive.is_active());
        let reg_inact = virtio::Registry::new();
        let dev_inact = create_in(
            &reg_inact,
            0,
            51,
            BridgeConfig { gnss: Some(Arc::clone(&inactive)), ..BridgeConfig::default() },
            false,
        )
        .unwrap();
        let ram1 = GuestRam::new(BUF + 0x10000);
        let mut drv1 = Driver::up(dev_inact, 0, 2, QN, ram1.pa(0)).unwrap();
        drv1.post(OB_QUEUE_RX, &[(ram1.pa(BUF + 0x4000), OB_MAX_MESSAGE, true)]);
        ram1.write(BUF, &hello);
        drv1.post(OB_QUEUE_TX, &[(ram1.pa(BUF), hello.len() as u32, false)]);
        assert_eq!(drv1.reap(OB_QUEUE_TX), Some((0, 0)));
        assert_eq!(drv1.reap(OB_QUEUE_RX).map(|(_, l)| l), Some(16));
        let reply1 = ObCtlHello::read_from(&ram1.read(BUF + 0x4000 + ObHeader::SIZE, ObCtlHello::SIZE));
        assert_eq!(reply1.channels & (1 << OB_CH_GNSS), 0);

        // 3. Active GnssBridge advertises 1 << OB_CH_GNSS, handles QUERY/START/STOP, pushes STATE/FIX, and stops on reset.
        let gnss = Arc::new(GnssBridge::new(Some(ObGnssState {
            version: OB_GNSS_PROTO_VERSION,
            flags: OB_GNSS_STATE_AVAILABLE,
            status: 1,
            capabilities: 0x1f,
        })));
        let events = Arc::new(Mutex::new(Vec::<(&'static str, u32, u32)>::new()));
        let gnss_in_cb = Arc::clone(&gnss);
        let events_start = Arc::clone(&events);
        let events_stop = Arc::clone(&events);
        gnss.set_handlers(
            Some(Arc::new(move |min_interval_ms, mode| {
                // Must run outside GnssBridge mutex so re-entrant push_state never deadlocks.
                assert!(gnss_in_cb.is_running());
                events_start.lock().unwrap().push(("start", min_interval_ms, mode));
                let _ = gnss_in_cb.push_state(ObGnssState {
                    version: OB_GNSS_PROTO_VERSION,
                    flags: OB_GNSS_STATE_AVAILABLE,
                    status: 3,
                    capabilities: 0x1f,
                });
            })),
            Some(Arc::new(move || {
                events_stop.lock().unwrap().push(("stop", 0, 0));
            })),
        );

        let reg = virtio::Registry::new();
        let dev =
            create_in(&reg, 0, 52, BridgeConfig { gnss: Some(Arc::clone(&gnss)), ..BridgeConfig::default() }, false)
                .unwrap();
        let ram = GuestRam::new(BUF + 0x20000);
        let mut drv = Driver::up(dev.clone(), 0, 2, QN, ram.pa(0)).unwrap();

        let post_rx = |drv: &mut Driver, slot: usize| {
            drv.post(OB_QUEUE_RX, &[(ram.pa(BUF + slot * 0x2000), OB_MAX_MESSAGE, true)]);
        };
        let send_tx = |drv: &mut Driver, ch: u16, kind: u16, payload: &[u8]| {
            let m = frame(ch, kind, payload);
            ram.write(BUF, &m);
            drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), m.len() as u32, false)]);
            assert!(matches!(drv.reap(OB_QUEUE_TX), Some((_, 0))));
        };

        for slot in 1..=6 {
            post_rx(&mut drv, slot);
        }

        // HELLO advertises OB_CH_GNSS.
        send_tx(
            &mut drv,
            OB_CH_CONTROL,
            OB_CTL_HELLO,
            &ObCtlHello { version: OB_PROTO_VERSION, channels: 0 }.to_bytes(),
        );
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some(16));
        let hello2 = ObCtlHello::read_from(&ram.read(BUF + 0x2000 + ObHeader::SIZE, ObCtlHello::SIZE));
        assert_eq!(hello2.channels, (1 << OB_CH_CONTROL) | (1 << OB_CH_GNSS));

        // QUERY returns current 16-byte OB_GNSS_STATE.
        send_tx(&mut drv, OB_CH_GNSS, OB_GNSS_QUERY, &[]);
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObGnssState::SIZE) as u32));
        let h_q = ObHeader::read_from(&ram.read(BUF + 2 * 0x2000, ObHeader::SIZE));
        assert_eq!((h_q.channel, h_q.kind, h_q.length), (OB_CH_GNSS, OB_GNSS_STATE, 16));
        let st_q = ObGnssState::read_from(&ram.read(BUF + 2 * 0x2000 + ObHeader::SIZE, ObGnssState::SIZE));
        assert_eq!(st_q.status, 1);

        // START invokes backend.start and emits state update from callback without deadlock.
        send_tx(&mut drv, OB_CH_GNSS, OB_GNSS_START, &ObGnssStart { min_interval_ms: 1000, mode: 2 }.to_bytes());
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObGnssState::SIZE) as u32));
        let st_s = ObGnssState::read_from(&ram.read(BUF + 3 * 0x2000 + ObHeader::SIZE, ObGnssState::SIZE));
        assert_eq!((st_s.status, st_s.flags), (3, OB_GNSS_STATE_AVAILABLE | OB_GNSS_STATE_RUNNING));
        assert_eq!(gnss.start_request(), Some(ObGnssStart { min_interval_ms: 1000, mode: 2 }));

        // Host pushes 80-byte OB_GNSS_FIX.
        let fix = ObGnssFix {
            version: OB_GNSS_PROTO_VERSION,
            seq: 0,
            flags: OB_GNSS_FIX_HAS_LAT_LON | OB_GNSS_FIX_HAS_ALTITUDE | OB_GNSS_FIX_HAS_H_ACC,
            sv_used: 9,
            sv_total: 18,
            timestamp_ms: 1_700_000_005_000,
            elapsed_ns: 444_555_666,
            lat_deg: 12.345678,
            lon_deg: -98.765432,
            alt_m: 88.5,
            speed_mps: 1.25,
            bearing_deg: 90.0,
            h_acc_m: 3.5,
            v_acc_m: 5.0,
            speed_acc_mps: 0.5,
            bearing_acc_deg: 4.0,
        };
        assert!(gnss.push_fix(fix));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObGnssFix::SIZE) as u32));
        let h_f = ObHeader::read_from(&ram.read(BUF + 4 * 0x2000, ObHeader::SIZE));
        assert_eq!((h_f.channel, h_f.kind, h_f.length), (OB_CH_GNSS, OB_GNSS_FIX, 80));
        let got_fix = ObGnssFix::read_from(&ram.read(BUF + 4 * 0x2000 + ObHeader::SIZE, ObGnssFix::SIZE));
        assert_eq!(got_fix.seq, 1);
        assert_eq!((got_fix.lat_deg, got_fix.lon_deg, got_fix.alt_m), (fix.lat_deg, fix.lon_deg, fix.alt_m));
        assert_eq!((got_fix.sv_used, got_fix.sv_total), (9, 18));

        // Explicit STOP invokes backend.stop.
        send_tx(&mut drv, OB_CH_GNSS, OB_GNSS_STOP, &[]);
        assert!(!gnss.is_running());

        // Start again, then reset device -> stop_if_running automatically invokes backend.stop and clears sender.
        send_tx(&mut drv, OB_CH_GNSS, OB_GNSS_START, &ObGnssStart { min_interval_ms: 500, mode: 1 }.to_bytes());
        assert!(gnss.is_running());
        dev.lock().reset(&dev);
        assert!(!gnss.is_running());
        assert!(!gnss.push_fix(fix));

        assert_eq!(
            *events.lock().unwrap(),
            vec![("start", 1000, 2), ("stop", 0, 0), ("start", 500, 1), ("stop", 0, 0)]
        );
    }

    #[test]
    fn cell_manager_and_rf_state_cache_dedup_and_query_replay() {
        install();
        let cell = Arc::new(CellStatus::new(Some(ObCellState {
            version: OB_CELL_PROTO_VERSION,
            flags: OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY,
            active_slot: 1,
            slot_count: 1,
            sim_state: OB_CELL_SIM_READY,
            reg_state: OB_CELL_REG_HOME,
            rat: OB_CELL_RAT_5G_NR,
            bars: 4,
            signal_dbm: -82,
            seq: 1,
            operator_name: encode_cell_operator("Carrier"),
            baseband_version: encode_cell_baseband("S938U"),
        })));
        let pushed: Arc<Mutex<Vec<(u16, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let pushed_cb = Arc::clone(&pushed);
        cell.set_ipc_sender(Some(Arc::new(move |kind, payload| {
            pushed_cb.lock().unwrap().push((kind, payload.len()));
        })));

        let mut mgr = [0u8; OB_CELL_MANAGER_STATE_SIZE];
        mgr[0] = 1;
        assert!(cell.publish_manager_state(mgr));
        assert_eq!(cell.manager_state(), Some(mgr));

        let mut rf1 = [0u8; OB_CELL_RF_STATE_SIZE];
        rf1[0] = OB_CELL_RF_PROTO_VERSION;
        rf1[1] = 1;
        rf1[52..56].copy_from_slice(&1u32.to_le_bytes());
        assert!(cell.update_rf_state(rf1));

        // Changing only bytes >= 52 (seq/reserved) must be deduped.
        let mut rf2 = rf1;
        rf2[52..56].copy_from_slice(&99u32.to_le_bytes());
        assert!(!cell.update_rf_state(rf2));

        // Changing byte < 52 pushes again.
        let mut rf3 = rf1;
        rf3[2] = 2;
        assert!(cell.update_rf_state(rf3));
        assert_eq!(cell.rf_state(), Some(rf3));

        let mut loc1 = [0u8; OB_CELL_LOCAL_INFO_SIZE];
        loc1[0..4].copy_from_slice(&OB_CELL_LOCAL_INFO_VERSION.to_le_bytes());
        loc1[4..8].copy_from_slice(&1u32.to_le_bytes());
        loc1[8..12].copy_from_slice(&OB_CELL_LOCAL_FLAG_MSISDN.to_le_bytes());
        loc1[32..44].copy_from_slice(b"+15551234567");
        assert!(cell.update_local_info(loc1));
        let mut loc2 = loc1;
        loc2[4..8].copy_from_slice(&77u32.to_le_bytes());
        assert!(!cell.update_local_info(loc2));

        assert_eq!(
            *pushed.lock().unwrap(),
            vec![
                (OB_CELL_MANAGER_STATE, OB_CELL_MANAGER_STATE_SIZE),
                (OB_CELL_RF_STATE, OB_CELL_RF_STATE_SIZE),
                (OB_CELL_RF_STATE, OB_CELL_RF_STATE_SIZE),
                (OB_CELL_LOCAL_INFO, OB_CELL_LOCAL_INFO_SIZE),
            ]
        );

        // OB_CELL_QUERY replays OB_CELL_STATE + OB_CELL_MANAGER_STATE + OB_CELL_RF_STATE + OB_CELL_LOCAL_INFO.
        let reg = virtio::Registry::new();
        let dev =
            create_in(&reg, 0, 52, BridgeConfig { cell: Some(Arc::clone(&cell)), ..BridgeConfig::default() }, false)
                .unwrap();
        let ram = GuestRam::new(BUF + 0x20000);
        let mut drv = Driver::up(dev, 0, 2, QN, ram.pa(0)).unwrap();
        for slot in 1..=5 {
            drv.post(OB_QUEUE_RX, &[(ram.pa(BUF + slot * 0x2000), OB_MAX_MESSAGE, true)]);
        }
        let q = frame(OB_CH_CELL, OB_CELL_QUERY, &[]);
        ram.write(BUF, &q);
        drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), q.len() as u32, false)]);
        assert_eq!(drv.reap(OB_QUEUE_TX), Some((0, 0)));

        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObCellState::SIZE) as u32));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + OB_CELL_MANAGER_STATE_SIZE) as u32));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + OB_CELL_RF_STATE_SIZE) as u32));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + OB_CELL_LOCAL_INFO_SIZE) as u32));
        let h_mgr = ObHeader::read_from(&ram.read(BUF + 2 * 0x2000, ObHeader::SIZE));
        let h_rf = ObHeader::read_from(&ram.read(BUF + 3 * 0x2000, ObHeader::SIZE));
        let h_loc = ObHeader::read_from(&ram.read(BUF + 4 * 0x2000, ObHeader::SIZE));
        assert_eq!((h_mgr.channel, h_mgr.kind), (OB_CH_CELL, OB_CELL_MANAGER_STATE));
        assert_eq!((h_rf.channel, h_rf.kind), (OB_CH_CELL, OB_CELL_RF_STATE));
        assert_eq!((h_loc.channel, h_loc.kind), (OB_CH_CELL, OB_CELL_LOCAL_INFO));
    }

    #[test]
    fn biometric_bridge_hello_dispatch_and_reset() {
        install();
        type RxEvents = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let bio = BioBridge::new(true);
        let rx_events: RxEvents = Arc::new(Mutex::new(Vec::new()));
        let rx_cb = Arc::clone(&rx_events);
        bio.set_handler(Some(Arc::new(move |kind, payload| {
            rx_cb.lock().unwrap().push((kind, payload.to_vec()));
        })));

        let reg = virtio::Registry::new();
        let dev =
            create_in(&reg, 0, 53, BridgeConfig { bio: Some(Arc::clone(&bio)), ..BridgeConfig::default() }, false)
                .unwrap();
        let ram = GuestRam::new(BUF + 0x20000);
        let mut drv = Driver::up(dev.clone(), 0, 2, QN, ram.pa(0)).unwrap();
        rx_events.lock().unwrap().clear();
        for slot in 1..=4 {
            drv.post(OB_QUEUE_RX, &[(ram.pa(BUF + slot * 0x2000), OB_MAX_MESSAGE, true)]);
        }

        let hello_req =
            frame(OB_CH_CONTROL, OB_CTL_HELLO, &ObCtlHello { version: OB_PROTO_VERSION, channels: 0 }.to_bytes());
        ram.write(BUF, &hello_req);
        drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), hello_req.len() as u32, false)]);
        assert_eq!(drv.reap(OB_QUEUE_TX), Some((0, 0)));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObCtlHello::SIZE) as u32));
        let hello = ObCtlHello::read_from(&ram.read(BUF + 0x2000 + ObHeader::SIZE, ObCtlHello::SIZE));
        assert_ne!(hello.channels & (1 << OB_CH_BIOMETRIC), 0);

        let q = frame(OB_CH_BIOMETRIC, OB_BIO_QUERY, &[]);
        ram.write(BUF, &q);
        drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), q.len() as u32, false)]);
        assert!(matches!(drv.reap(OB_QUEUE_TX), Some((_, 0))));
        assert!(bio.push(OB_BIO_STATE, &[1u8; 20]));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + 20) as u32));

        dev.lock().reset(&dev);
        assert!(!bio.push(OB_BIO_STATE, &[1u8; 20]));
        assert_eq!(*rx_events.lock().unwrap(), vec![(OB_BIO_QUERY, vec![]), (OB_BIO_AUTH_CANCEL, vec![])]);
    }

    #[test]
    fn cell_pdp_config_and_qmux_dispatch() {
        install();
        let mut init = ObCellState { version: OB_CELL_PROTO_VERSION, signal_dbm: -156, ..ObCellState::default() };
        sanitize_cell_state(&mut init);
        assert_eq!(init.signal_dbm, -156);
        let mut too_low = ObCellState { version: OB_CELL_PROTO_VERSION, signal_dbm: -157, ..ObCellState::default() };
        sanitize_cell_state(&mut too_low);
        assert_eq!(too_low.signal_dbm, OB_CELL_SIGNAL_UNKNOWN);

        type PdpPushLog = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        type QmuxRxLog = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;
        let cell = Arc::new(CellStatus::new(Some(init)));
        let pushed: PdpPushLog = Arc::new(Mutex::new(Vec::new()));
        let pushed_cb = Arc::clone(&pushed);
        cell.set_ipc_sender(Some(Arc::new(move |kind, payload| {
            pushed_cb.lock().unwrap().push((kind, payload.to_vec()));
        })));

        let mut pdp = ObCellPdpConfig {
            version: OB_CELL_PDP_CFG_VERSION,
            seq: 1,
            flags: OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4,
            mtu: 1436,
            prefix_len: 24,
            ipv6_prefix_len: 0,
            ipv4_be: u32::from_le_bytes([192, 168, 77, 2]),
            gw_ipv4_be: u32::from_le_bytes([192, 168, 77, 1]),
            dns_be: [u32::from_le_bytes([8, 8, 8, 8]), u32::from_le_bytes([1, 1, 1, 1])],
            ipv6: [0; 16],
            reserved: [0; 2],
        };
        let mut pdp_wire = [0u8; OB_CELL_PDP_CONFIG_SIZE];
        pdp.write_to(&mut pdp_wire);
        assert!(cell.update_pdp_config(pdp_wire));

        // Bumping seq alone without changing fields does not emit a duplicate PDP config frame.
        pdp.seq = 2;
        pdp.write_to(&mut pdp_wire);
        assert!(!cell.update_pdp_config(pdp_wire));

        // Changing MTU emits a new PDP config frame.
        pdp.mtu = 1400;
        pdp.write_to(&mut pdp_wire);
        assert!(cell.update_pdp_config(pdp_wire));
        assert_eq!(pushed.lock().unwrap().len(), 2);
        assert_eq!(pushed.lock().unwrap()[0].0, OB_CELL_PDP_CONFIG);
        assert_eq!(pushed.lock().unwrap()[1].0, OB_CELL_PDP_CONFIG);

        // OB_CELL_QMUX_TX dispatches channel + payload to on_qmux_tx outside the lock, and send_qmux prepends
        // ObCellQmuxHdr on OB_CELL_QMUX_RX over the virtio RX ring + OB_CELL_QUERY replays OB_CELL_PDP_CONFIG.
        let qmux_rx_events: QmuxRxLog = Arc::new(Mutex::new(Vec::new()));
        let qmux_cb = Arc::clone(&qmux_rx_events);
        cell.on_qmux_tx(Some(Arc::new(move |ch, payload| {
            qmux_cb.lock().unwrap().push((ch, payload.to_vec()));
        })));

        let reg = virtio::Registry::new();
        let dev =
            create_in(&reg, 0, 54, BridgeConfig { cell: Some(Arc::clone(&cell)), ..BridgeConfig::default() }, false)
                .unwrap();
        let ram = GuestRam::new(BUF + 0x20000);
        let mut drv = Driver::up(dev, 0, 2, QN, ram.pa(0)).unwrap();
        for slot in 1..=5 {
            drv.post(OB_QUEUE_RX, &[(ram.pa(BUF + slot * 0x2000), OB_MAX_MESSAGE, true)]);
        }

        let q = frame(OB_CH_CELL, OB_CELL_QUERY, &[]);
        ram.write(BUF, &q);
        drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), q.len() as u32, false)]);
        assert_eq!(drv.reap(OB_QUEUE_TX), Some((0, 0)));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + ObCellState::SIZE) as u32));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + OB_CELL_PDP_CONFIG_SIZE) as u32));
        let h_pdp = ObHeader::read_from(&ram.read(BUF + 2 * 0x2000, ObHeader::SIZE));
        assert_eq!((h_pdp.channel, h_pdp.kind), (OB_CH_CELL, OB_CELL_PDP_CONFIG));
        assert_eq!(
            ObCellPdpConfig::read_from(&ram.read(BUF + 2 * 0x2000 + ObHeader::SIZE, OB_CELL_PDP_CONFIG_SIZE)),
            pdp
        );

        let mut tx_payload = ObCellQmuxHdr { channel: OB_CELL_QMUX_CH_QMUX1, reserved: [0; 3] }.to_bytes();
        tx_payload.extend_from_slice(&[0x01, 0x0f, 0x00, 0x80, 0x00]);
        let qmux_tx = frame(OB_CH_CELL, OB_CELL_QMUX_TX, &tx_payload);
        ram.write(BUF, &qmux_tx);
        drv.post(OB_QUEUE_TX, &[(ram.pa(BUF), qmux_tx.len() as u32, false)]);
        assert_eq!(drv.reap(OB_QUEUE_TX), Some((1, 0)));
        assert_eq!(*qmux_rx_events.lock().unwrap(), vec![(OB_CELL_QMUX_CH_QMUX1, vec![0x01, 0x0f, 0x00, 0x80, 0x00])]);

        assert!(cell.send_qmux(OB_CELL_QMUX_CH_QMUX1, &[0x01, 0x10, 0x00]));
        assert_eq!(drv.reap(OB_QUEUE_RX).map(|(_, l)| l), Some((ObHeader::SIZE + OB_CELL_QMUX_HDR_SIZE + 3) as u32));
        let h_qmux = ObHeader::read_from(&ram.read(BUF + 3 * 0x2000, ObHeader::SIZE));
        assert_eq!((h_qmux.channel, h_qmux.kind), (OB_CH_CELL, OB_CELL_QMUX_RX));
        let rx_hdr = ObCellQmuxHdr::read_from(&ram.read(BUF + 3 * 0x2000 + ObHeader::SIZE, OB_CELL_QMUX_HDR_SIZE));
        assert_eq!(rx_hdr.channel, OB_CELL_QMUX_CH_QMUX1);
        assert_eq!(ram.read(BUF + 3 * 0x2000 + ObHeader::SIZE + OB_CELL_QMUX_HDR_SIZE, 3), vec![0x01, 0x10, 0x00]);
    }
}
