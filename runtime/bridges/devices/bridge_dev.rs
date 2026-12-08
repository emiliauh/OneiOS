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

struct CellStatusInner {
    state: Option<ObCellState>,
    listener: Option<CellListener>,
    on_set_data: Option<CellDataToggleFn>,
    ipc_handler: Option<CellIpcCallback>,
    ipc_sender: Option<CellIpcCallback>,
    data_enabled: Option<bool>,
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
    if st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN && !(-150..=-30).contains(&st.signal_dbm) {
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
                listener: None,
                on_set_data: None,
                ipc_handler: None,
                ipc_sender: None,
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

    /// Dispatches an incoming guest -> host SMS/voice IPC frame (`OB_CELL_SMS_TX`, `OB_CELL_SMS_RX_ACK`, or
    /// `OB_CELL_VOICE_CMD`) outside the lock.
    pub fn handle_guest_ipc(&self, msg_type: u16, payload: &[u8]) {
        if !is_cell_guest_ipc_kind(msg_type) || payload.len() > OB_CELL_IPC_MAX_PAYLOAD {
            return;
        }
        let handler = self.inner.lock().unwrap_or_else(PoisonError::into_inner).ipc_handler.clone();
        if let Some(h) = handler {
            h(msg_type, payload);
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
            | bit(c.cell.as_ref().is_some_and(|cell| cell.is_active()), OB_CH_CELL);
        if let Some(cell) = &c.cell {
            if cell.is_active() {
                attach_cell_ipc_sender(dev, cell);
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
    let info = Info { device_id: OB_VIRTIO_DEVICE_ID, nqueues: 2, manual: 1 << OB_QUEUE_RX, ..Info::default() };
    let device = BridgeDevice {
        config,
        hci: RefCell::new(None),
        backlog: RefCell::new(VecDeque::new()),
        dropped: Cell::new(0),
        generation: Cell::new(0),
        me: RefCell::new(Weak::new()),
    };
    let dev = Virtio::create(base, spi, info, device, "oneios-bridge").ok()?;
    *dev.lock().me.borrow_mut() = Arc::downgrade(&dev);
    if let Some(cell) = dev.lock().config.cell.clone() {
        attach_cell_ipc_sender(&dev, &cell);
    }
    *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&dev));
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
