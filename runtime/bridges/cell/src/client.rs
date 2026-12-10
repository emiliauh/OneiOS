// SPDX-License-Identifier: MIT
//! Direct static Android AIDL `IRadio*` v2 (S24 Ultra) & v3 (S25 Ultra) host client for Samsung `rild` (`docs/cellular.md`).
//!
//! Uses `onebridges::hal::aidl` + `onebridges::hal::binder` directly with zero Android shared libraries.
//! Supports:
//! - Read-only HAL discovery (`probe_slot`, `probe_config`): safe beside One UI (never calls `setResponseFunctions`).
//! - Active session client (`RadioClient`): binds `IRadio{Modem,Sim,Network,Data,Messaging}/slot{1,2}`, registers
//!   `IRadio*Response` & `IRadio*Indication` callbacks on the binder looper, handles `*_ACK_EXP` wakelock
//!   acknowledgements, queries SIM/eUICC, operator, registration, signal strength and data calls, supports
//!   `setupDataCall` / `deactivateDataCall`, `sendSms` / `acknowledgeLastIncomingGsmSms` / `newSms`, and cleanly
//!   releases its binder handles on drop so Samsung `rild` cleans up via `AIBinder_linkToDeath` (without calling
//!   `setResponseFunctions(null, null)`).

use crate::iradio::*;
use crate::iradio_voice::{
    derive_imsi_fallback_and_zeroize, encode_icc_io_for_app, encode_request_icc_sim_authentication, hex_decode,
    isim_authenticate_aka, isim_resolve_identity, parse_icc_file_size_from_get_response, zeroize_bytes, IccIo,
    IccIoResult, IsimIdentity, SimAkaBackend, SimAkaRpc, SimAuthResult, ICC_CMD_GET_RESPONSE, ICC_CMD_READ_RECORD,
    SIM_ICC_IO_FOR_APP, SIM_REQUEST_ICC_SIM_AUTHENTICATION, SIM_RESP_ICC_IO_FOR_APP,
    SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION,
};
use onebridges::hal::aidl::{self, Connection, Parcel, Reader};
use onebridges::hal::{self, SERVICE_MANAGER, SM_GET_SERVICE};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

// Local binder object cookies for each callback interface (slot offset added so slot1 & slot2 stay distinct).
const OBJ_BASE: u64 = 0x4f43_454c_0000; // "OCEL"
pub const OBJ_MODEM_RESP: u64 = OBJ_BASE | 0x01;
pub const OBJ_MODEM_IND: u64 = OBJ_BASE | 0x02;
pub const OBJ_SIM_RESP: u64 = OBJ_BASE | 0x03;
pub const OBJ_SIM_IND: u64 = OBJ_BASE | 0x04;
pub const OBJ_NET_RESP: u64 = OBJ_BASE | 0x05;
pub const OBJ_NET_IND: u64 = OBJ_BASE | 0x06;
pub const OBJ_DATA_RESP: u64 = OBJ_BASE | 0x07;
pub const OBJ_DATA_IND: u64 = OBJ_BASE | 0x08;
pub const OBJ_MSG_RESP: u64 = OBJ_BASE | 0x09;
pub const OBJ_MSG_IND: u64 = OBJ_BASE | 0x0a;
pub const OBJ_CONFIG_RESP: u64 = OBJ_BASE | 0x0b;
pub const OBJ_CONFIG_IND: u64 = OBJ_BASE | 0x0c;

fn slot_obj(slot: RadioSlot, base: u64) -> u64 {
    base | ((slot.number() as u64) << 8)
}

/// Which `IRadio*` service needs a `responseAcknowledgement()` after an `*_ACK_EXP` callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioDomain {
    Modem,
    Sim,
    Network,
    Data,
    Messaging,
    Config,
}

impl RadioDomain {
    fn index(self) -> usize {
        match self {
            RadioDomain::Modem => 0,
            RadioDomain::Sim => 1,
            RadioDomain::Network => 2,
            RadioDomain::Data => 3,
            RadioDomain::Messaging => 4,
            RadioDomain::Config => 5,
        }
    }

    pub fn descriptor(self) -> &'static str {
        match self {
            RadioDomain::Modem => RADIO_MODEM,
            RadioDomain::Sim => RADIO_SIM,
            RadioDomain::Network => RADIO_NETWORK,
            RadioDomain::Data => RADIO_DATA,
            RadioDomain::Messaging => RADIO_MESSAGING,
            RadioDomain::Config => RADIO_CONFIG,
        }
    }

    pub fn ack_code(self) -> u32 {
        match self {
            RadioDomain::Modem => MODEM_RESPONSE_ACK,
            RadioDomain::Sim => SIM_RESPONSE_ACK,
            RadioDomain::Network => NET_RESPONSE_ACK,
            RadioDomain::Data => DATA_RESPONSE_ACK,
            RadioDomain::Messaging => MSG_RESPONSE_ACK,
            RadioDomain::Config => 0,
        }
    }

    pub fn set_response_code(self) -> u32 {
        match self {
            RadioDomain::Modem => MODEM_SET_RESPONSE_FUNCTIONS,
            RadioDomain::Sim => SIM_SET_RESPONSE_FUNCTIONS,
            RadioDomain::Network => NET_SET_RESPONSE_FUNCTIONS,
            RadioDomain::Data => DATA_SET_RESPONSE_FUNCTIONS,
            RadioDomain::Messaging => MSG_SET_RESPONSE_FUNCTIONS,
            RadioDomain::Config => CONFIG_SET_RESPONSE_FUNCTIONS,
        }
    }
}

/// Result of a read-only probe of one AIDL radio service instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceProbe {
    pub instance: String,
    pub descriptor: String,
    pub version: i32,
    pub hash: String,
    pub hash_matches_s24u: bool,
    pub hash_matches_s25u: bool,
}

impl ServiceProbe {
    pub fn version_match(&self) -> RadioVersionMatch {
        classify_service_version(&self.descriptor, self.version, &self.hash)
    }

    pub fn is_supported(&self) -> bool {
        self.version_match() != RadioVersionMatch::Other
    }
}

/// Read-only probe results for one slot (`slot1` or `slot2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotProbe {
    pub slot: Option<RadioSlot>,
    pub services: Vec<ServiceProbe>,
    pub missing: Vec<(String, String)>,
}

/// Read-only probe of one service on `/dev/binder` (or `ONEIOS_BINDER`). Never calls `setResponseFunctions`.
pub fn probe_service(
    conn: &Connection,
    instance: &str,
    expected_descriptor: &str,
    expected_hash: &str,
) -> Result<ServiceProbe, String> {
    let mut p = hal::parcel(SERVICE_MANAGER);
    p.put_str(instance);
    let handle = conn
        .call(0, SM_GET_SERVICE, &p, |r| aidl::take_handle(conn, r))
        .map_err(|e| format!("{instance}: {}", hal::error_text(e.rc)))?;
    let result = (|| {
        let descriptor = conn
            .call(handle, aidl::INTERFACE, &Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
            .map_err(|e| format!("{instance}: descriptor: {}", hal::error_text(e.rc)))?;
        if descriptor != expected_descriptor {
            return Err(format!("{instance}: unexpected descriptor {descriptor} (want {expected_descriptor})"));
        }
        let version = conn.call(handle, aidl::GET_VERSION, &hal::parcel(&descriptor), aidl::take_i32).unwrap_or(0);
        let hash = conn
            .call(handle, aidl::GET_HASH, &hal::parcel(&descriptor), |r| r.string(64).ok_or(-libc::EPROTO))
            .unwrap_or_default();
        let matched = classify_service_version(&descriptor, version, &hash);
        Ok(ServiceProbe {
            instance: instance.to_owned(),
            descriptor,
            version,
            hash_matches_s24u: hash == expected_hash || matched == RadioVersionMatch::V2S24U,
            hash_matches_s25u: matched == RadioVersionMatch::V3S25U,
            hash,
        })
    })();
    conn.release(handle);
    result
}

/// Read-only probe of `IRadio{Modem,Sim,Network,Data,Messaging}/slotN` (safe beside One UI).
pub fn probe_slot(device: Option<&str>, slot: RadioSlot) -> Result<SlotProbe, String> {
    let conn = Connection::open(device, None, None).map_err(|e| {
        let path = device.map_or_else(aidl::default_device, str::to_owned);
        format!("cannot open binder {path}: {}", onebridges::hal::binder::strerror(e.errno()))
    })?;
    let mut out = SlotProbe { slot: Some(slot), ..Default::default() };
    for (desc, hash) in [
        (RADIO_MODEM, RADIO_MODEM_HASH),
        (RADIO_SIM, RADIO_SIM_HASH),
        (RADIO_NETWORK, RADIO_NETWORK_HASH),
        (RADIO_DATA, RADIO_DATA_HASH),
        (RADIO_MESSAGING, RADIO_MESSAGING_HASH),
    ] {
        let inst = slot.instance(desc);
        match probe_service(&conn, &inst, desc, hash) {
            Ok(p) => out.services.push(p),
            Err(e) => out.missing.push((inst, e)),
        }
    }
    Ok(out)
}

/// Read-only probe of `IRadioConfig/default` (safe beside One UI).
pub fn probe_config(device: Option<&str>) -> Result<ServiceProbe, String> {
    let conn = Connection::open(device, None, None).map_err(|e| {
        let path = device.map_or_else(aidl::default_device, str::to_owned);
        format!("cannot open binder {path}: {}", onebridges::hal::binder::strerror(e.errno()))
    })?;
    probe_service(&conn, RADIO_CONFIG_INSTANCE, RADIO_CONFIG, RADIO_CONFIG_HASH)
}

const EF_MSISDN: i32 = 0x6F40;

/// Redacted subscriber MSISDN wrapper: `Debug` prints only length and `Drop` volatile-zeroizes memory.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedMsisdn(String);

impl RedactedMsisdn {
    /// Normalizes a phone string (optional leading `+`, 7..=15 ASCII digits, <= 31 bytes) into a [`RedactedMsisdn`].
    pub fn new(mut raw: String) -> Option<Self> {
        let mut clean = String::new();
        let trimmed = raw.trim();
        for (idx, ch) in trimmed.chars().enumerate() {
            if idx == 0 && ch == '+' {
                clean.push('+');
            } else if ch.is_ascii_digit() {
                clean.push(ch);
            } else if matches!(ch, ' ' | '-' | '(' | ')' | '.') {
                continue;
            } else {
                zeroize_string(&mut clean);
                zeroize_string(&mut raw);
                return None;
            }
        }
        zeroize_string(&mut raw);
        let digits = clean.bytes().filter(u8::is_ascii_digit).count();
        if !(7..=15).contains(&digits) || clean.len() > 31 {
            zeroize_string(&mut clean);
            return None;
        }
        Some(Self(clean))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RedactedMsisdn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted len={}>", self.0.len())
    }
}

impl Drop for RedactedMsisdn {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

/// Decodes 3GPP TS 31.102 `EF_MSISDN` (`0x6F40`) record bytes (optional alpha tag + 14-byte BCD footer).
pub fn decode_ef_msisdn_record(record: &[u8]) -> Option<RedactedMsisdn> {
    if record.len() < 14 {
        return None;
    }
    let tail = &record[record.len() - 14..];
    let bcd_len = usize::from(tail[0]);
    if !(2..=11).contains(&bcd_len) {
        return None;
    }
    let ton_npi = tail[1];
    if ton_npi == 0xFF {
        return None;
    }
    let num_octets = bcd_len - 1;
    if 2 + num_octets > tail.len() {
        return None;
    }
    let mut digits = String::with_capacity(22);
    if (ton_npi & 0x70) == 0x10 {
        digits.push('+');
    }
    for &b in &tail[2..2 + num_octets] {
        let lo = b & 0x0F;
        if lo == 0x0F {
            break;
        }
        if lo > 9 {
            zeroize_string(&mut digits);
            return None;
        }
        digits.push(char::from(b'0' + lo));

        let hi = (b >> 4) & 0x0F;
        if hi == 0x0F {
            break;
        }
        if hi > 9 {
            zeroize_string(&mut digits);
            return None;
        }
        digits.push(char::from(b'0' + hi));
    }
    RedactedMsisdn::new(digits)
}

/// Extracts an E.164/numeric MSISDN from IMS `P-Associated-URI` headers (`tel:` preferred over `sip:` user part).
pub fn extract_msisdn_from_pau(uris: &[String]) -> Option<RedactedMsisdn> {
    let clean_uri = |raw: &str| -> String {
        let trimmed = raw.trim();
        let inside =
            if let Some(rest) = trimmed.strip_prefix('<') { rest.split('>').next().unwrap_or(rest) } else { trimmed };
        inside.split(';').next().unwrap_or("").trim().to_owned()
    };
    for uri in uris {
        let base = clean_uri(uri);
        if base.len() >= 4 && base[..4].eq_ignore_ascii_case("tel:") {
            if let Some(msisdn) = RedactedMsisdn::new(base[4..].to_owned()) {
                return Some(msisdn);
            }
        }
    }
    for uri in uris {
        let base = clean_uri(uri);
        let after_scheme = if base.len() >= 4 && base[..4].eq_ignore_ascii_case("sip:") {
            &base[4..]
        } else if base.len() >= 5 && base[..5].eq_ignore_ascii_case("sips:") {
            &base[5..]
        } else {
            continue;
        };
        if let Some(user) = after_scheme.split('@').next() {
            if let Some(msisdn) = RedactedMsisdn::new(user.to_owned()) {
                return Some(msisdn);
            }
        }
    }
    None
}

// ---- Solicited response payloads & live slot state ----------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub enum ResponsePayload {
    Void,
    BasebandVersion(String),
    ModemStackStatus(bool),
    CardStatus(CardStatus),
    ImsiPrefix(Option<String>),
    IsimFallback(Option<IsimIdentity>),
    IccIo(IccIoResult),
    Operator(OperatorInfo),
    DataRegState(RegStateResult),
    SignalStrength(SignalStrength),
    AllowedNetworkTypesBitmap(i32),
    CellInfoList(Option<LocalCellIdentity>),
    NrDualConnectivity(bool),
    DataCallList(Vec<SetupDataCallResult>),
    SetupDataCall(SetupDataCallResult),
    SendSms(SendSmsResult),
    SmscAddress(String),
}

impl std::fmt::Debug for ResponsePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResponsePayload::Void => f.write_str("Void"),
            ResponsePayload::BasebandVersion(v) => f.debug_tuple("BasebandVersion").field(v).finish(),
            ResponsePayload::ModemStackStatus(b) => f.debug_tuple("ModemStackStatus").field(b).finish(),
            ResponsePayload::CardStatus(c) => f.debug_tuple("CardStatus").field(c).finish(),
            ResponsePayload::ImsiPrefix(p) => {
                f.debug_tuple("ImsiPrefix").field(&format_args!("digits={}", p.as_deref().map_or(0, str::len))).finish()
            }
            ResponsePayload::IsimFallback(id) => f.debug_tuple("IsimFallback").field(id).finish(),
            ResponsePayload::IccIo(io) => f.debug_tuple("IccIo").field(io).finish(),
            ResponsePayload::Operator(o) => f.debug_tuple("Operator").field(o).finish(),
            ResponsePayload::DataRegState(r) => f.debug_tuple("DataRegState").field(r).finish(),
            ResponsePayload::SignalStrength(s) => f.debug_tuple("SignalStrength").field(s).finish(),
            ResponsePayload::AllowedNetworkTypesBitmap(b) => {
                f.debug_tuple("AllowedNetworkTypesBitmap").field(&format_args!("0x{b:x}")).finish()
            }
            ResponsePayload::CellInfoList(loc) => f.debug_tuple("CellInfoList").field(loc).finish(),
            ResponsePayload::NrDualConnectivity(en) => f.debug_tuple("NrDualConnectivity").field(en).finish(),
            ResponsePayload::DataCallList(l) => f.debug_tuple("DataCallList").field(l).finish(),
            ResponsePayload::SetupDataCall(dc) => f.debug_tuple("SetupDataCall").field(dc).finish(),
            ResponsePayload::SendSms(s) => f.debug_tuple("SendSms").field(s).finish(),
            ResponsePayload::SmscAddress(s) => {
                f.debug_tuple("SmscAddress").field(&format_args!("len={}", s.len())).finish()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolicitedReply {
    pub info: RadioResponseInfo,
    pub payload: ResponsePayload,
}

/// Live, privacy-safe cellular state for one slot updated by solicited responses and unsolicited indications.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RadioSlotState {
    pub slot: Option<RadioSlot>,
    pub ril_connected: bool,
    pub radio_state: RadioState,
    pub baseband_version: Option<String>,
    pub card: Option<CardStatus>,
    pub operator: Option<OperatorInfo>,
    pub data_reg: Option<RegStateResult>,
    pub rf_identity: Option<CellRfIdentity>,
    pub local_identity: Option<LocalCellIdentity>,
    pub signal: Option<SignalStrength>,
    pub allowed_network_types_bitmap: Option<i32>,
    pub base_network_types_bitmap: Option<i32>,
    pub nr_dual_connectivity_enabled: Option<bool>,
    pub sim_msisdn: Option<RedactedMsisdn>,
    pub data_calls: Vec<SetupDataCallResult>,
    pub sim_status_changes: u32,
    pub network_state_changes: u32,
    pub modem_resets: u32,
    pub incoming_sms_count: u32,
    pub last_sms: Option<NewSmsSummary>,
    pub sms_storage_full: bool,
    pub hal_died: bool,
}

impl RadioSlotState {
    /// One-line privacy-safe summary suitable for `xnuhost.log` or `cellctl status`.
    pub fn summary_line(&self) -> String {
        let slot_label = self.slot.map_or_else(|| "slot?".into(), |s| format!("SIM{}", s.number()));
        let card_part = match &self.card {
            Some(c) => {
                let app = c.primary_app().map(|a| format!(", {}", a.app_state.word())).unwrap_or_default();
                let esim = if c.has_eid { " (eUICC)" } else { "" };
                format!("{}{esim}{app}", c.card_state.word())
            }
            None => "unread".into(),
        };
        let reg_part = match &self.data_reg {
            Some(r) => format!("{}, {}", r.reg_state.word(), r.rat.name()),
            None => "reg unread".into(),
        };
        let op_part =
            self.operator.as_ref().and_then(|o| o.display_name()).map(|n| format!(" ({n})")).unwrap_or_default();
        let sig_part = match &self.signal {
            Some(s) => match s.best_dbm() {
                Some(dbm) => format!("; signal {dbm} dBm ({}/4 bars)", s.bars()),
                None => "; signal none".into(),
            },
            None => String::new(),
        };
        let data_part = if let Some(dc) = self.data_calls.iter().find(|d| d.active.is_up()) {
            let addr = dc.addresses.first().map(|a| a.address.as_str()).unwrap_or("-");
            format!("; data {} cid={} {} ({}, {})", dc.active.word(), dc.cid, dc.ifname, dc.protocol.name(), addr)
        } else {
            format!("; data calls {}", self.data_calls.len())
        };
        let bb_part = self.baseband_version.as_deref().map(|b| format!("; baseband {b}")).unwrap_or_default();
        let sms_part = if self.incoming_sms_count > 0 {
            format!("; sms {} received", self.incoming_sms_count)
        } else {
            String::new()
        };
        format!(
            "cell: iradio {slot_label}: radio {}; card {card_part}; data {reg_part}{op_part}{sig_part}{data_part}{sms_part}{bb_part}",
            self.radio_state.word()
        )
    }

    /// Builds a zero-PII RF telemetry snapshot from decoded `SignalStrength`, `CellRfIdentity`, and `data_reg`.
    pub fn rf_snapshot(&self, ims_registered: bool) -> crate::state::CellRfSnapshot {
        crate::state::CellRfSnapshot::from_radio_slot_state(self, ims_registered)
    }

    /// Encodes the 64-byte `ob_cell_rf_state` wire payload for `OB_CELL_RF_STATE`.
    pub fn rf_state_wire(&self, ims_registered: bool, seq: u32) -> crate::state::RfStateWire {
        self.rf_snapshot(ims_registered).to_wire(seq)
    }
}

/// Callback invoked on live `RadioSlotState` updates (solicited replies, unsolicited indications, HAL death).
pub type StateChangeFn = Arc<dyn Fn(&RadioSlotState) + Send + Sync>;

/// Callback dispatcher and state store shared between the binder looper thread and client callers.
pub struct RadioDispatcher {
    slot: RadioSlot,
    inner: Mutex<DispatcherInner>,
    wake: Condvar,
}

struct DispatcherInner {
    state: RadioSlotState,
    card_dirty: bool,
    sim_msisdn_probed: bool,
    replies: BTreeMap<i32, SolicitedReply>,
    acks_sent: u64,
    domain_versions: [i32; 6],
    on_change: Option<StateChangeFn>,
    sms_rx_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    pco_pcscf: BTreeMap<i32, Vec<IpAddr>>,
    imsi_fallback_serials: BTreeMap<i32, Option<usize>>,
}

impl RadioDispatcher {
    pub fn new(slot: RadioSlot) -> Arc<RadioDispatcher> {
        Self::new_with_version(slot, RADIO_AIDL_VERSION)
    }

    pub fn new_with_version(slot: RadioSlot, aidl_version: i32) -> Arc<RadioDispatcher> {
        let ver = if aidl_version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        Arc::new(RadioDispatcher {
            slot,
            inner: Mutex::new(DispatcherInner {
                state: RadioSlotState { slot: Some(slot), ..Default::default() },
                card_dirty: false,
                sim_msisdn_probed: false,
                replies: BTreeMap::new(),
                acks_sent: 0,
                domain_versions: [ver; 6],
                on_change: None,
                sms_rx_tx: None,
                pco_pcscf: BTreeMap::new(),
                imsi_fallback_serials: BTreeMap::new(),
            }),
            wake: Condvar::new(),
        })
    }

    fn set_sim_msisdn(&self, msisdn: Option<RedactedMsisdn>) {
        let changed = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.sim_msisdn_probed = true;
            let changed = g.state.sim_msisdn != msisdn;
            g.state.sim_msisdn = msisdn;
            changed
        };
        if changed {
            self.notify_state_change();
        }
    }

    fn needs_sim_msisdn_probe(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        !g.sim_msisdn_probed
            && g.state.sim_msisdn.is_none()
            && g.state.card.as_ref().is_some_and(|c| {
                c.card_state == CardState::Present && c.primary_app().is_some_and(|a| a.app_state == AppState::Ready)
            })
    }

    fn set_allowed_network_types_bitmap_cached(&self, bitmap: i32) {
        let changed = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if g.state.base_network_types_bitmap.is_none() && bitmap != 0 {
                g.state.base_network_types_bitmap = Some(bitmap);
            }
            let changed = g.state.allowed_network_types_bitmap != Some(bitmap);
            g.state.allowed_network_types_bitmap = Some(bitmap);
            changed
        };
        if changed {
            self.notify_state_change();
        }
    }

    pub(crate) fn cached_card_status(&self) -> Option<CardStatus> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (!g.card_dirty).then(|| g.state.card.clone()).flatten().filter(|c| !c.applications.is_empty())
    }

    /// Returns P-CSCF addresses decoded from unsolicited `IRadioDataIndication.pcoData` for `cid`.
    pub fn pco_pcscf(&self, cid: i32) -> Vec<IpAddr> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).pco_pcscf.get(&cid).cloned().unwrap_or_default()
    }

    fn clear_pco_pcscf(&self, cid: i32) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).pco_pcscf.remove(&cid);
    }

    fn expect_imsi_fallback(&self, serial: i32, mnc_len_hint: Option<usize>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).imsi_fallback_serials.insert(serial, mnc_len_hint);
    }

    fn clear_imsi_fallback(&self, serial: i32) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).imsi_fallback_serials.remove(&serial);
    }

    pub fn on_state_change(&self, cb: Option<StateChangeFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).on_change = cb;
    }

    /// Registers a bounded non-blocking channel receiving raw `MSG_IND_NEW_SMS` PDU bytes off the Binder thread.
    pub fn set_sms_rx_sender(&self, tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).sms_rx_tx = tx;
    }

    /// Creates and registers a bounded `SyncSender` for incoming `MSG_IND_NEW_SMS` PDUs and returns the receiver.
    pub fn subscribe_sms_rx(&self, bound: usize) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(bound.max(1));
        self.set_sms_rx_sender(Some(tx));
        rx
    }

    fn notify_state_change(&self) {
        let pair = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.on_change.as_ref().map(|cb| (Arc::clone(cb), g.state.clone()))
        };
        if let Some((cb, state)) = pair {
            cb(&state);
        }
    }

    pub fn set_domain_version(&self, domain: RadioDomain, version: i32) {
        let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).domain_versions[domain.index()] = ver;
    }

    pub fn domain_version(&self, domain: RadioDomain) -> i32 {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).domain_versions[domain.index()]
    }

    pub fn snapshot(&self) -> RadioSlotState {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.clone()
    }

    pub fn acks_recorded(&self) -> u64 {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).acks_sent
    }

    pub fn record_ack_sent(&self) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).acks_sent += 1;
    }

    pub fn on_hal_death(&self) {
        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.state.hal_died = true;
            self.wake.notify_all();
        }
        self.notify_state_change();
    }

    /// Waits on `Condvar` (zero polling!) until a solicited reply with `serial` arrives or `timeout` elapses.
    pub fn wait_reply(&self, serial: i32, timeout: Duration) -> Result<SolicitedReply, RadioClientError> {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(reply) = g.replies.remove(&serial) {
                return Ok(reply);
            }
            if g.state.hal_died {
                return Err(RadioClientError::HalDied);
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(RadioClientError::Timeout);
            };
            let (guard, wait_res) = self.wake.wait_timeout(g, rem).unwrap_or_else(PoisonError::into_inner);
            g = guard;
            if let Some(reply) = g.replies.remove(&serial) {
                return Ok(reply);
            }
            if wait_res.timed_out() {
                return Err(RadioClientError::Timeout);
            }
        }
    }

    /// Handles one incoming binder transaction to any of our 10 callback objects for this slot.
    /// Returns `Ok((reply_parcel, optional_ack_domain))` or `Err(status_t)`.
    pub fn dispatch(&self, object: u64, code: u32, r: &mut Reader<'_>) -> Result<(Parcel, Option<RadioDomain>), i32> {
        let obj_modem_resp = slot_obj(self.slot, OBJ_MODEM_RESP);
        let obj_modem_ind = slot_obj(self.slot, OBJ_MODEM_IND);
        let obj_sim_resp = slot_obj(self.slot, OBJ_SIM_RESP);
        let obj_sim_ind = slot_obj(self.slot, OBJ_SIM_IND);
        let obj_net_resp = slot_obj(self.slot, OBJ_NET_RESP);
        let obj_net_ind = slot_obj(self.slot, OBJ_NET_IND);
        let obj_data_resp = slot_obj(self.slot, OBJ_DATA_RESP);
        let obj_data_ind = slot_obj(self.slot, OBJ_DATA_IND);
        let obj_msg_resp = slot_obj(self.slot, OBJ_MSG_RESP);
        let obj_msg_ind = slot_obj(self.slot, OBJ_MSG_IND);
        let obj_config_resp = slot_obj(self.slot, OBJ_CONFIG_RESP);
        let obj_config_ind = slot_obj(self.slot, OBJ_CONFIG_IND);

        let (domain, desc) = if object == obj_modem_resp {
            (RadioDomain::Modem, RADIO_MODEM_RESPONSE)
        } else if object == obj_modem_ind {
            (RadioDomain::Modem, RADIO_MODEM_INDICATION)
        } else if object == obj_sim_resp {
            (RadioDomain::Sim, RADIO_SIM_RESPONSE)
        } else if object == obj_sim_ind {
            (RadioDomain::Sim, RADIO_SIM_INDICATION)
        } else if object == obj_net_resp {
            (RadioDomain::Network, RADIO_NETWORK_RESPONSE)
        } else if object == obj_net_ind {
            (RadioDomain::Network, RADIO_NETWORK_INDICATION)
        } else if object == obj_data_resp {
            (RadioDomain::Data, RADIO_DATA_RESPONSE)
        } else if object == obj_data_ind {
            (RadioDomain::Data, RADIO_DATA_INDICATION)
        } else if object == obj_msg_resp {
            (RadioDomain::Messaging, RADIO_MESSAGING_RESPONSE)
        } else if object == obj_msg_ind {
            (RadioDomain::Messaging, RADIO_MESSAGING_INDICATION)
        } else if object == obj_config_resp {
            (RadioDomain::Config, RADIO_CONFIG_RESPONSE)
        } else if object == obj_config_ind {
            (RadioDomain::Config, RADIO_CONFIG_INDICATION)
        } else {
            return Err(aidl::UNKNOWN_TRANSACTION);
        };

        let (cb_ver, cb_hash) = callback_version_and_hash(desc, self.domain_version(domain));
        if let Some(std_reply) = aidl::standard(code, desc, cb_ver, cb_hash) {
            return Ok((std_reply, None));
        }

        if !r.token(desc) {
            return Err(aidl::BAD_TYPE);
        }

        let mut ack_domain = None;
        let mut state_changed = true;

        if object == obj_modem_resp {
            match code {
                MODEM_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                }
                MODEM_RESP_GET_BASEBAND_VERSION => {
                    let info = RadioResponseInfo::decode(r)?;
                    let ver = r.string(128).ok_or(aidl::BAD_TYPE)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Modem);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 && !ver.is_empty() {
                        g.state.baseband_version = Some(ver.clone());
                    }
                    g.replies
                        .insert(info.serial, SolicitedReply { info, payload: ResponsePayload::BasebandVersion(ver) });
                    self.wake.notify_all();
                }
                MODEM_RESP_GET_MODEM_STACK_STATUS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let enabled = r.i32() != 0;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Modem);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(
                        info.serial,
                        SolicitedReply { info, payload: ResponsePayload::ModemStackStatus(enabled) },
                    );
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_modem_ind {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            if ind_type.needs_ack() {
                ack_domain = Some(RadioDomain::Modem);
            }
            match code {
                MODEM_IND_RIL_CONNECTED => {
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.ril_connected = true;
                }
                MODEM_IND_RADIO_STATE_CHANGED => {
                    let st = RadioState::from_i32(r.i32());
                    if r.is_bad() {
                        return Err(aidl::BAD_TYPE);
                    }
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.radio_state = st;
                }
                MODEM_IND_MODEM_RESET => {
                    let _reason = r.string(128);
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.modem_resets += 1;
                }
                _ => {} // ignore other modem indications while still honouring ACK_EXP
            }
        } else if object == obj_sim_resp {
            match code {
                SIM_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                    state_changed = false;
                }
                SIM_RESP_GET_ICC_CARD_STATUS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let card = CardStatus::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Sim);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        let changed = g.state.card.as_ref() != Some(&card);
                        if changed {
                            g.state.card = Some(card.clone());
                        }
                        if card.card_state != CardState::Present {
                            g.state.sim_msisdn = None;
                            g.state.local_identity = None;
                            g.sim_msisdn_probed = false;
                        }
                        g.card_dirty = false;
                        state_changed = changed;
                    } else {
                        state_changed = false;
                    }
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::CardStatus(card) });
                    self.wake.notify_all();
                }
                SIM_RESP_GET_IMSI_FOR_APP => {
                    let info = RadioResponseInfo::decode(r)?;
                    let mut raw_imsi = r.string(64).ok_or(aidl::BAD_TYPE)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Sim);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let payload = if let Some(hint) = g.imsi_fallback_serials.remove(&info.serial) {
                        ResponsePayload::IsimFallback(derive_imsi_fallback_and_zeroize(&mut raw_imsi, hint))
                    } else {
                        ResponsePayload::ImsiPrefix(extract_imsi_prefix_and_zeroize(&mut raw_imsi))
                    };
                    g.replies.insert(info.serial, SolicitedReply { info, payload });
                    self.wake.notify_all();
                    state_changed = false;
                }
                SIM_RESP_ICC_IO_FOR_APP => {
                    let info = RadioResponseInfo::decode(r)?;
                    let io = IccIoResult::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Sim);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::IccIo(io) });
                    self.wake.notify_all();
                    state_changed = false;
                }
                SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION => {
                    let info = RadioResponseInfo::decode(r)?;
                    let auth = IccIoResult::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Sim);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::IccIo(auth) });
                    self.wake.notify_all();
                    state_changed = false;
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_sim_ind {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            if ind_type.needs_ack() {
                ack_domain = Some(RadioDomain::Sim);
            }
            if code == SIM_IND_SIM_STATUS_CHANGED {
                let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                g.state.sim_status_changes += 1;
                g.card_dirty = true;
                g.sim_msisdn_probed = false;
            }
        } else if object == obj_net_resp {
            match code {
                NET_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                    state_changed = false;
                }
                NET_RESP_GET_ALLOWED_NETWORK_TYPES_BITMAP => {
                    let info = RadioResponseInfo::decode(r)?;
                    let bitmap = if info.error == 0 { r.i32() } else { 0 };
                    if info.error == 0 && r.is_bad() {
                        return Err(aidl::BAD_TYPE);
                    }
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        if g.state.base_network_types_bitmap.is_none() && bitmap != 0 {
                            g.state.base_network_types_bitmap = Some(bitmap);
                        }
                        state_changed = g.state.allowed_network_types_bitmap != Some(bitmap);
                        g.state.allowed_network_types_bitmap = Some(bitmap);
                    } else {
                        state_changed = false;
                    }
                    g.replies.insert(
                        info.serial,
                        SolicitedReply { info, payload: ResponsePayload::AllowedNetworkTypesBitmap(bitmap) },
                    );
                    self.wake.notify_all();
                }
                NET_RESP_GET_CELL_INFO_LIST => {
                    let info = RadioResponseInfo::decode(r)?;
                    let local_id = if info.error == 0 { decode_cell_info_list(r)? } else { None };
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        if let Some(mut loc) = local_id {
                            if let Some(prev) = g.state.local_identity {
                                loc.merge_missing(&prev);
                            }
                            state_changed = g.state.local_identity != Some(loc);
                            g.state.local_identity = Some(loc);
                        } else {
                            state_changed = false;
                        }
                    } else {
                        state_changed = false;
                    }
                    g.replies
                        .insert(info.serial, SolicitedReply { info, payload: ResponsePayload::CellInfoList(local_id) });
                    self.wake.notify_all();
                }
                NET_RESP_GET_DATA_REG_STATE => {
                    let info = RadioResponseInfo::decode(r)?;
                    let (reg, rf_id, local_id) = RegStateResult::decode_with_rf_and_local(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        if rf_id.is_some() {
                            g.state.rf_identity = rf_id;
                        } else if !reg.reg_state.is_registered() {
                            g.state.rf_identity = None;
                        }
                        if !reg.reg_state.is_registered() {
                            g.state.local_identity = None;
                        } else if let Some(mut loc) = local_id {
                            if let Some(prev) = g.state.local_identity {
                                if prev.cell_id == loc.cell_id && loc.pci.is_none() {
                                    loc.pci = prev.pci;
                                }
                            }
                            g.state.local_identity = Some(loc);
                        }
                        g.state.data_reg = Some(reg.clone());
                    }
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::DataRegState(reg) });
                    self.wake.notify_all();
                }
                NET_RESP_GET_OPERATOR => {
                    let info = RadioResponseInfo::decode(r)?;
                    let long_name = r.string(64).ok_or(aidl::BAD_TYPE)?;
                    let short_name = r.string(64).ok_or(aidl::BAD_TYPE)?;
                    let plmn = r.string(16).ok_or(aidl::BAD_TYPE)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let op = OperatorInfo { long_name, short_name, plmn };
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        g.state.operator = Some(op.clone());
                    }
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::Operator(op) });
                    self.wake.notify_all();
                }
                NET_RESP_GET_SIGNAL_STRENGTH => {
                    let info = RadioResponseInfo::decode(r)?;
                    let sig = SignalStrength::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        g.state.signal = Some(sig);
                    }
                    g.replies
                        .insert(info.serial, SolicitedReply { info, payload: ResponsePayload::SignalStrength(sig) });
                    self.wake.notify_all();
                }
                NET_RESP_IS_NR_DUAL_CONNECTIVITY_ENABLED => {
                    let info = RadioResponseInfo::decode(r)?;
                    let enabled = if info.error == 0 { r.i32() != 0 } else { false };
                    if info.error == 0 && r.is_bad() {
                        return Err(aidl::BAD_TYPE);
                    }
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        state_changed = g.state.nr_dual_connectivity_enabled != Some(enabled);
                        g.state.nr_dual_connectivity_enabled = Some(enabled);
                    } else {
                        state_changed = false;
                    }
                    g.replies.insert(
                        info.serial,
                        SolicitedReply { info, payload: ResponsePayload::NrDualConnectivity(enabled) },
                    );
                    self.wake.notify_all();
                }
                NET_RESP_SET_ALLOWED_NETWORK_TYPES_BITMAP | NET_RESP_SET_NR_DUAL_CONNECTIVITY_STATE => {
                    let info = RadioResponseInfo::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Network);
                    }
                    state_changed = false;
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::Void });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_net_ind {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            if ind_type.needs_ack() {
                ack_domain = Some(RadioDomain::Network);
            }
            match code {
                NET_IND_CURRENT_SIGNAL_STRENGTH => {
                    let sig = SignalStrength::decode(r)?;
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    // Ignore transient all-invalid signal indications while data registration remains active so a
                    // good signal bar reading is not wiped to 0/4 bars.
                    let keep_existing = sig.best_dbm().is_none()
                        && g.state.signal.as_ref().is_some_and(|cur| cur.best_dbm().is_some())
                        && g.state.data_reg.as_ref().is_some_and(|reg| reg.reg_state.is_registered());
                    if !keep_existing {
                        g.state.signal = Some(sig);
                    }
                }
                NET_IND_NETWORK_STATE_CHANGED => {
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.network_state_changes += 1;
                }
                _ => {}
            }
        } else if object == obj_data_resp {
            match code {
                DATA_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                }
                DATA_RESP_DEACTIVATE_DATA_CALL
                | DATA_RESP_SET_DATA_ALLOWED
                | DATA_RESP_SET_DATA_PROFILE
                | DATA_RESP_SET_INITIAL_ATTACH_APN => {
                    let info = RadioResponseInfo::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Data);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::Void });
                    self.wake.notify_all();
                }
                DATA_RESP_GET_DATA_CALL_LIST => {
                    let info = RadioResponseInfo::decode(r)?;
                    let list = SetupDataCallResult::decode_list(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Data);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        g.state.data_calls = list.clone();
                    }
                    g.replies
                        .insert(info.serial, SolicitedReply { info, payload: ResponsePayload::DataCallList(list) });
                    self.wake.notify_all();
                }
                DATA_RESP_SETUP_DATA_CALL => {
                    let info = RadioResponseInfo::decode(r)?;
                    let dc = SetupDataCallResult::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Data);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 && dc.cause == 0 {
                        g.state.data_calls.retain(|c| c.cid != dc.cid);
                        g.state.data_calls.push(dc.clone());
                    }
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::SetupDataCall(dc) });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_data_ind {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            if ind_type.needs_ack() {
                ack_domain = Some(RadioDomain::Data);
            }
            match code {
                DATA_IND_DATA_CALL_LIST_CHANGED => {
                    let list = SetupDataCallResult::decode_list(r)?;
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    for dc in &list {
                        if !dc.active.is_up() {
                            g.pco_pcscf.remove(&dc.cid);
                        }
                    }
                    g.state.data_calls = list;
                }
                DATA_IND_PCO_DATA => {
                    let pco = PcoDataInfo::decode(r)?;
                    let addrs = pco.pcscf_addrs();
                    if !addrs.is_empty() {
                        let count = {
                            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                            let entry = g.pco_pcscf.entry(pco.cid).or_default();
                            for ip in addrs {
                                if !entry.contains(&ip) {
                                    entry.push(ip);
                                }
                            }
                            entry.len()
                        };
                        onebridges::log::log(
                            onebridges::log::Level::Info,
                            &format!(
                                "cell: iradio: pcoData cid={} pco_id=0x{:04x} cached pcscf_count={}",
                                pco.cid, pco.pco_id, count
                            ),
                        );
                    }
                }
                _ => {} // keepaliveStatus / unthrottleApn / slicingConfigChanged while still honouring ACK_EXP
            }
        } else if object == obj_msg_resp {
            match code {
                MSG_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                }
                MSG_RESP_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS => {
                    let info = RadioResponseInfo::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Messaging);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::Void });
                    self.wake.notify_all();
                }
                MSG_RESP_GET_SMSC_ADDRESS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let smsc = decode_get_smsc_address_response(r).map_err(|_| aidl::BAD_TYPE)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Messaging);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::SmscAddress(smsc) });
                    self.wake.notify_all();
                }
                MSG_RESP_SEND_SMS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let res = SendSmsResult::decode(r)?;
                    if info.response_type.needs_ack() {
                        ack_domain = Some(RadioDomain::Messaging);
                    }
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::SendSms(res) });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_msg_ind {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            if ind_type.needs_ack() {
                ack_domain = Some(RadioDomain::Messaging);
            }
            match code {
                MSG_IND_NEW_SMS => {
                    let pdu = r.bytes().ok_or(aidl::BAD_TYPE)?;
                    let summary = decode_new_sms_pdu(pdu);
                    let sms_tx = {
                        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                        g.state.incoming_sms_count += 1;
                        g.state.last_sms = Some(summary);
                        g.sms_rx_tx.clone()
                    };
                    if let Some(tx) = sms_tx {
                        let _ = tx.try_send(pdu.to_vec());
                    }
                }
                MSG_IND_NEW_SMS_ON_SIM => {
                    let _record_number = r.i32();
                    if r.is_bad() {
                        return Err(aidl::BAD_TYPE);
                    }
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.incoming_sms_count += 1;
                }
                MSG_IND_NEW_SMS_STATUS_REPORT => {
                    let _pdu = r.bytes().ok_or(aidl::BAD_TYPE)?;
                }
                MSG_IND_SIM_SMS_STORAGE_FULL => {
                    self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.sms_storage_full = true;
                }
                _ => {} // ignore cdmaNewSms / broadcast indications while still honouring ACK_EXP
            }
        } else if object == obj_config_resp {
            // IRadioConfigResponse has methods 1..=7 in v2 (1..=8 in v3) and no acknowledgeRequest/ACK_EXP.
            let info = RadioResponseInfo::decode(r)?;
            match code {
                1..=8 => {
                    let _ = CONFIG_RESP_SET_PREFERRED_DATA_MODEM;
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SolicitedReply { info, payload: ResponsePayload::Void });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else if object == obj_config_ind {
            let _ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            // Ignore simSlotsStatusChanged / onSimultaneousCallingSupportChanged details (zero ICCID/EID/ATR).
            let _ = CONFIG_IND_SIM_SLOTS_STATUS_CHANGED;
        }

        if state_changed {
            self.notify_state_change();
        }

        let mut reply = Parcel::new();
        reply.put_ok();
        Ok((reply, ack_domain))
    }
}

// ---- Live Binder Client -------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RadioClientError {
    BinderOpen(String),
    ServiceMissing(String),
    BinderCall(i32),
    RadioError(i32),
    Timeout,
    HalDied,
    UnexpectedPayload,
}

impl std::fmt::Display for RadioClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RadioClientError::BinderOpen(s) => write!(f, "binder open failed: {s}"),
            RadioClientError::ServiceMissing(s) => write!(f, "radio service missing: {s}"),
            RadioClientError::BinderCall(rc) => write!(f, "binder call failed: {}", hal::error_text(*rc)),
            RadioClientError::RadioError(e) => write!(f, "rild returned RadioError {e}"),
            RadioClientError::Timeout => write!(f, "timed out waiting for rild callback"),
            RadioClientError::HalDied => write!(f, "rild binder died"),
            RadioClientError::UnexpectedPayload => write!(f, "unexpected response payload for serial"),
        }
    }
}

#[derive(Default)]
struct Handles {
    modem: Option<u32>,
    sim: Option<u32>,
    network: Option<u32>,
    data: Option<u32>,
    messaging: Option<u32>,
    config: Option<u32>,
}

impl Handles {
    fn get(&self, domain: RadioDomain) -> Option<u32> {
        match domain {
            RadioDomain::Modem => self.modem,
            RadioDomain::Sim => self.sim,
            RadioDomain::Network => self.network,
            RadioDomain::Data => self.data,
            RadioDomain::Messaging => self.messaging,
            RadioDomain::Config => self.config,
        }
    }

    fn set(&mut self, domain: RadioDomain, handle: Option<u32>) {
        match domain {
            RadioDomain::Modem => self.modem = handle,
            RadioDomain::Sim => self.sim = handle,
            RadioDomain::Network => self.network = handle,
            RadioDomain::Data => self.data = handle,
            RadioDomain::Messaging => self.messaging = handle,
            RadioDomain::Config => self.config = handle,
        }
    }

    fn any_bound(&self) -> bool {
        self.modem.is_some()
            || self.sim.is_some()
            || self.network.is_some()
            || self.data.is_some()
            || self.messaging.is_some()
            || self.config.is_some()
    }
}

/// Result of pre-call modem preparation (`set_preferred_data_modem` + `set_data_allowed` + `set_data_profile`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPrepStatus {
    pub preferred_modem: Result<(), RadioClientError>,
    pub data_allowed: Result<(), RadioClientError>,
    pub data_profile: Result<(), RadioClientError>,
}

/// Active AIDL `IRadio*` v2/v3 client for one logical slot (`slot1` or `slot2`).
///
/// Only open inside a session (when `com.android.phone` is stopped) or against a fake binder HAL in tests:
/// calling `setResponseFunctions` steals `rild` callbacks from any existing client until that client re-registers.
pub struct RadioClient {
    slot: RadioSlot,
    conn: Arc<Connection>,
    handles: Arc<Mutex<Handles>>,
    dispatcher: Arc<RadioDispatcher>,
    serial: AtomicI32,
    owned_cids: Mutex<BTreeSet<i32>>,
    closed: AtomicBool,
    signal_err_logged: AtomicBool,
}

impl RadioClient {
    pub fn open(device: Option<&str>, slot: RadioSlot) -> Result<RadioClient, RadioClientError> {
        let dispatcher = RadioDispatcher::new(slot);
        let handles: Arc<Mutex<Handles>> = Arc::default();
        let conn_slot: Arc<Mutex<Option<Arc<Connection>>>> = Arc::default();

        let disp_cb = Arc::clone(&dispatcher);
        let handles_cb = Arc::clone(&handles);
        let conn_cb = Arc::clone(&conn_slot);
        let disp_death = Arc::clone(&dispatcher);

        let conn = Connection::open(
            device,
            Some(Box::new(move |obj, code, _one_way, r| {
                let (reply, ack_domain) = disp_cb.dispatch(obj, code, r)?;
                if let Some(domain) = ack_domain {
                    let h = handles_cb.lock().unwrap_or_else(PoisonError::into_inner).get(domain);
                    let c = conn_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    if let (Some(handle), Some(conn)) = (h, c) {
                        let _ = conn.oneway(handle, domain.ack_code(), &encode_response_ack(domain.descriptor()));
                        disp_cb.record_ack_sent();
                    }
                }
                Ok(reply)
            })),
            Some(Box::new(move |_cookie| {
                disp_death.on_hal_death();
            })),
        )
        .map_err(|e| {
            let path = device.map_or_else(aidl::default_device, str::to_owned);
            RadioClientError::BinderOpen(format!("{path}: {}", onebridges::hal::binder::strerror(e.errno())))
        })?;
        let conn = Arc::new(conn);
        *conn_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&conn));

        let bind_one = |domain: RadioDomain, resp_base: u64, ind_base: u64| {
            let desc = domain.descriptor();
            let inst = slot.instance(desc);
            let mut p = hal::parcel(SERVICE_MANAGER);
            p.put_str(&inst);
            let Some(handle) = conn.call(0, SM_GET_SERVICE, &p, |r| aidl::take_handle(&conn, r)).ok() else {
                return;
            };
            let ok_desc = conn
                .call(handle, aidl::INTERFACE, &Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
                .ok()
                .is_some_and(|d| d == desc);
            if !ok_desc {
                conn.release(handle);
                return;
            }
            let ver =
                conn.call(handle, aidl::GET_VERSION, &hal::parcel(desc), aidl::take_i32).unwrap_or(RADIO_AIDL_VERSION);
            dispatcher.set_domain_version(domain, ver);
            let _ = conn.watch(handle, slot_obj(slot, resp_base));
            // Store the handle before setResponseFunctions so immediate *_ACK_EXP indications
            // (rilConnected, radioStateChanged) can send responseAcknowledgement() on the looper.
            handles.lock().unwrap_or_else(PoisonError::into_inner).set(domain, Some(handle));
            let set_p =
                encode_set_response_functions(desc, Some(slot_obj(slot, resp_base)), Some(slot_obj(slot, ind_base)));
            if conn.oneway(handle, domain.set_response_code(), &set_p).is_err() {
                handles.lock().unwrap_or_else(PoisonError::into_inner).set(domain, None);
                conn.release(handle);
            }
        };

        bind_one(RadioDomain::Modem, OBJ_MODEM_RESP, OBJ_MODEM_IND);
        bind_one(RadioDomain::Sim, OBJ_SIM_RESP, OBJ_SIM_IND);
        bind_one(RadioDomain::Network, OBJ_NET_RESP, OBJ_NET_IND);
        bind_one(RadioDomain::Data, OBJ_DATA_RESP, OBJ_DATA_IND);
        bind_one(RadioDomain::Messaging, OBJ_MSG_RESP, OBJ_MSG_IND);

        if !handles.lock().unwrap_or_else(PoisonError::into_inner).any_bound() {
            return Err(RadioClientError::ServiceMissing(format!(
                "no android.hardware.radio.*/{} AIDL service registered",
                slot.suffix()
            )));
        }

        Ok(RadioClient {
            slot,
            conn,
            handles,
            dispatcher,
            serial: AtomicI32::new(1),
            owned_cids: Mutex::new(BTreeSet::new()),
            closed: AtomicBool::new(false),
            signal_err_logged: AtomicBool::new(false),
        })
    }

    pub fn slot(&self) -> RadioSlot {
        self.slot
    }

    pub fn state(&self) -> RadioSlotState {
        self.dispatcher.snapshot()
    }

    pub fn on_state_change(&self, cb: Option<StateChangeFn>) {
        self.dispatcher.on_state_change(cb);
    }

    pub fn set_sms_rx_sender(&self, tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>) {
        self.dispatcher.set_sms_rx_sender(tx);
    }

    pub fn subscribe_sms_rx(&self, bound: usize) -> std::sync::mpsc::Receiver<Vec<u8>> {
        self.dispatcher.subscribe_sms_rx(bound)
    }

    pub fn domain_version(&self, domain: RadioDomain) -> i32 {
        self.dispatcher.domain_version(domain)
    }

    fn next_serial(&self) -> i32 {
        self.serial.fetch_add(1, Ordering::Relaxed)
    }

    fn handle(&self, domain: RadioDomain) -> Result<u32, RadioClientError> {
        self.handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(domain)
            .ok_or_else(|| RadioClientError::ServiceMissing(self.slot.instance(domain.descriptor())))
    }

    fn request(
        &self,
        domain: RadioDomain,
        code: u32,
        parcel: &Parcel,
        serial: i32,
        timeout: Duration,
    ) -> Result<ResponsePayload, RadioClientError> {
        let handle = self.handle(domain)?;
        self.conn.oneway(handle, code, parcel).map_err(RadioClientError::BinderCall)?;
        let reply = self.dispatcher.wait_reply(serial, timeout)?;
        if reply.info.error != 0 {
            return Err(RadioClientError::RadioError(reply.info.error));
        }
        Ok(reply.payload)
    }

    pub fn get_baseband_version(&self, timeout: Duration) -> Result<String, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_MODEM, s);
        match self.request(RadioDomain::Modem, MODEM_GET_BASEBAND_VERSION, &p, s, timeout)? {
            ResponsePayload::BasebandVersion(v) => Ok(v),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_icc_card_status(&self, timeout: Duration) -> Result<CardStatus, RadioClientError> {
        if let Some(card) = self.dispatcher.cached_card_status() {
            return Ok(card);
        }
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_SIM, s);
        match self.request(RadioDomain::Sim, SIM_GET_ICC_CARD_STATUS, &p, s, timeout)? {
            ResponsePayload::CardStatus(c) => Ok(c),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_operator(&self, timeout: Duration) -> Result<OperatorInfo, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_GET_OPERATOR, &p, s, timeout)? {
            ResponsePayload::Operator(o) => Ok(o),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_data_registration_state(&self, timeout: Duration) -> Result<RegStateResult, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_GET_DATA_REG_STATE, &p, s, timeout)? {
            ResponsePayload::DataRegState(r) => Ok(r),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_signal_strength(&self, timeout: Duration) -> Result<SignalStrength, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_GET_SIGNAL_STRENGTH, &p, s, timeout)? {
            ResponsePayload::SignalStrength(sig) => Ok(sig),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_allowed_network_types_bitmap(&self, timeout: Duration) -> Result<i32, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_GET_ALLOWED_NETWORK_TYPES_BITMAP, &p, s, timeout)? {
            ResponsePayload::AllowedNetworkTypesBitmap(bitmap) => Ok(bitmap),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn set_allowed_network_types_bitmap(&self, bitmap: i32, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let p = encode_set_allowed_network_types_bitmap(s, bitmap);
        match self.request(RadioDomain::Network, NET_SET_ALLOWED_NETWORK_TYPES_BITMAP, &p, s, timeout)? {
            ResponsePayload::Void => {
                self.dispatcher.set_allowed_network_types_bitmap_cached(bitmap);
                Ok(())
            }
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_cell_info_list(&self, timeout: Duration) -> Result<Option<LocalCellIdentity>, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_GET_CELL_INFO_LIST, &p, s, timeout)? {
            ResponsePayload::CellInfoList(loc) => Ok(loc),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn is_nr_dual_connectivity_enabled(&self, timeout: Duration) -> Result<bool, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_NETWORK, s);
        match self.request(RadioDomain::Network, NET_IS_NR_DUAL_CONNECTIVITY_ENABLED, &p, s, timeout)? {
            ResponsePayload::NrDualConnectivity(en) => Ok(en),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn set_nr_dual_connectivity_state(&self, state: i8, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let p = encode_set_nr_dual_connectivity_state(s, state);
        match self.request(RadioDomain::Network, NET_SET_NR_DUAL_CONNECTIVITY_STATE, &p, s, timeout)? {
            ResponsePayload::Void => Ok(()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Reads subscriber MSISDN from USIM `EF_MSISDN` (`0x6F40`) into redacted memory without logging raw digits.
    pub fn read_sim_msisdn(&self, timeout: Duration) -> Option<RedactedMsisdn> {
        let usim_aid = self
            .get_icc_card_status(timeout)
            .ok()
            .and_then(|c| {
                c.applications
                    .iter()
                    .find(|a| a.app_type == AppType::Usim && a.app_state == AppState::Ready)
                    .or_else(|| c.primary_app())
                    .map(|a| a.aid.clone())
            })
            .unwrap_or_default();

        for (path, aid) in [("3F007FFF", usim_aid.as_str()), ("3F007F10", "")] {
            if aid.is_empty() && path == "3F007FFF" {
                continue;
            }
            let get_resp = IccIo::read_cmd(ICC_CMD_GET_RESPONSE, EF_MSISDN, path, 0, 0, 15, aid);
            let mut rec_len = 28usize;
            let mut num_recs = 2usize;
            if let Ok(resp) = self.icc_io_for_app(&get_resp, timeout) {
                if let Ok(mut raw) = hex_decode(&resp.sim_response) {
                    if let Some((total, rec)) = parse_icc_file_size_from_get_response(&raw) {
                        if (14..=255).contains(&rec) {
                            rec_len = rec;
                            num_recs = (total / rec).clamp(1, 4);
                        }
                    }
                    zeroize_bytes(&mut raw);
                }
            }
            for rec_idx in 1..=num_recs {
                let cmd = IccIo::read_cmd(ICC_CMD_READ_RECORD, EF_MSISDN, path, rec_idx as i32, 4, rec_len as i32, aid);
                let res = match self.icc_io_for_app(&cmd, timeout) {
                    Ok(r) if r.sw1 == 0x6C && r.sw2 >= 14 => {
                        let retry =
                            IccIo::read_cmd(ICC_CMD_READ_RECORD, EF_MSISDN, path, rec_idx as i32, 4, r.sw2, aid);
                        match self.icc_io_for_app(&retry, timeout) {
                            Ok(rr) => rr,
                            Err(_) => break,
                        }
                    }
                    Ok(r) => r,
                    Err(_) => break,
                };
                if res.sim_response.is_empty() {
                    continue;
                }
                let Ok(mut bytes) = hex_decode(&res.sim_response) else {
                    continue;
                };
                let parsed = decode_ef_msisdn_record(&bytes);
                zeroize_bytes(&mut bytes);
                if let Some(msisdn) = parsed {
                    self.dispatcher.set_sim_msisdn(Some(msisdn.clone()));
                    return Some(msisdn);
                }
            }
        }
        self.dispatcher.set_sim_msisdn(None);
        None
    }

    /// Applies guest RAT mode (`OB_CELL_RAT_PREF_*`) via `IRadioNetwork.setAllowedNetworkTypesBitmap`
    /// and best-effort `setNrDualConnectivityState`, preserving initial modem capability bits.
    pub fn apply_rat_preference(
        &self,
        rat_pref: u8,
        nr_sa_enabled: u8,
        timeout: Duration,
    ) -> Result<i32, RadioClientError> {
        let mut st = self.state();
        if st.base_network_types_bitmap.is_none() {
            let _ = self.get_allowed_network_types_bitmap(timeout);
            st = self.state();
        }
        const DEFAULT_BASE_RAF: i32 = (1 << 16) | (1 << 3) | (1 << 11) | (1 << 15) | RAF_LTE | RAF_LTE_CA | RAF_NR;
        let base = st.base_network_types_bitmap.filter(|&b| b != 0).unwrap_or(DEFAULT_BASE_RAF);
        let target = if rat_pref == crate::sim_manager::OB_CELL_RAT_PREF_LTE {
            let mut b = base & !RAF_NR;
            if (b & RAF_LTE) == 0 {
                b |= RAF_LTE;
            }
            b
        } else {
            base | RAF_NR | RAF_LTE | RAF_LTE_CA
        };
        self.set_allowed_network_types_bitmap(target, timeout)?;
        let _ = nr_sa_enabled;
        let dc_state = if rat_pref == crate::sim_manager::OB_CELL_RAT_PREF_LTE {
            NR_DUAL_CONNECTIVITY_DISABLE_IMMEDIATE
        } else {
            NR_DUAL_CONNECTIVITY_ENABLE
        };
        let _ = self.set_nr_dual_connectivity_state(dc_state, timeout);
        let _ = self.get_data_registration_state(timeout);
        let _ = self.get_signal_strength(timeout);
        let _ = self.get_cell_info_list(timeout);
        Ok(target)
    }

    pub fn get_data_call_list(&self, timeout: Duration) -> Result<Vec<SetupDataCallResult>, RadioClientError> {
        let s = self.next_serial();
        let p = encode_serial_request(RADIO_DATA, s);
        match self.request(RadioDomain::Data, DATA_GET_DATA_CALL_LIST, &p, s, timeout)? {
            ResponsePayload::DataCallList(list) => Ok(list),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn set_data_allowed(&self, allow: bool, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let p = encode_set_data_allowed(s, allow);
        match self.request(RadioDomain::Data, DATA_SET_DATA_ALLOWED, &p, s, timeout)? {
            ResponsePayload::Void => Ok(()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn set_data_profile(&self, profiles: &[DataProfileInfo], timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let ver = self.domain_version(RadioDomain::Data);
        let p = encode_set_data_profile_for_version(s, profiles, ver);
        match self.request(RadioDomain::Data, DATA_SET_DATA_PROFILE, &p, s, timeout)? {
            ResponsePayload::Void => Ok(()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn set_initial_attach_apn(
        &self,
        profile: Option<&DataProfileInfo>,
        timeout: Duration,
    ) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let ver = self.domain_version(RadioDomain::Data);
        let p = encode_set_initial_attach_apn_for_version(s, profile, ver);
        match self.request(RadioDomain::Data, DATA_SET_INITIAL_ATTACH_APN, &p, s, timeout)? {
            ResponsePayload::Void => Ok(()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Queries `IRadioSim.getImsiForApp(aid)` and returns at most the first 6 MCC+MNC ASCII digits.
    ///
    /// Raw IMSI bytes are volatile-zeroized inside [`RadioDispatcher::dispatch`] before the reply is enqueued.
    pub fn get_imsi_prefix_for_app(&self, aid: &str, timeout: Duration) -> Result<Option<String>, RadioClientError> {
        let s = self.next_serial();
        let p = encode_get_imsi_for_app(s, aid);
        match self.request(RadioDomain::Sim, SIM_GET_IMSI_FOR_APP, &p, s, timeout)? {
            ResponsePayload::ImsiPrefix(prefix) => Ok(prefix),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Reads the slot's active SIM application `aid` from `CardStatus` (querying `getIccCardStatus` if not yet cached)
    /// and invokes `IRadioSim.getImsiForApp(aid)`, returning at most the 5–6 digit home MCC+MNC prefix.
    ///
    /// Calling `getImsiForApp` also populates Samsung `rild`'s internal `GetImsi()` cache before `setupDataCall`.
    pub fn get_imsi_prefix_for_slot(&self, timeout: Duration) -> Result<Option<String>, RadioClientError> {
        let card = self.get_icc_card_status(timeout)?;
        let Some(app) = card.primary_app() else {
            return Ok(None);
        };
        self.get_imsi_prefix_for_app(&app.aid, timeout)
    }

    /// Queries `IRadioSim.iccIOForApp` reusing this client's bound `IRadioSim/slotN` handle and callback dispatcher.
    pub fn icc_io_for_app(&self, io: &IccIo, timeout: Duration) -> Result<IccIoResult, RadioClientError> {
        let s = self.next_serial();
        let p = encode_icc_io_for_app(s, io);
        match self.request(RadioDomain::Sim, SIM_ICC_IO_FOR_APP, &p, s, timeout)? {
            ResponsePayload::IccIo(res) => Ok(res),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Queries `IRadioSim.requestIccSimAuthentication` reusing this client's bound `IRadioSim/slotN` handle.
    pub fn request_icc_sim_authentication(
        &self,
        auth_context: i32,
        auth_data: &str,
        aid: &str,
        timeout: Duration,
    ) -> Result<IccIoResult, RadioClientError> {
        let s = self.next_serial();
        let p = encode_request_icc_sim_authentication(s, auth_context, auth_data, aid);
        match self.request(RadioDomain::Sim, SIM_REQUEST_ICC_SIM_AUTHENTICATION, &p, s, timeout)? {
            ResponsePayload::IccIo(res) => Ok(res),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Returns P-CSCF addresses decoded from unsolicited `IRadioDataIndication.pcoData` indications for `cid`.
    pub fn pco_pcscf(&self, cid: i32) -> Vec<IpAddr> {
        self.dispatcher.pco_pcscf(cid)
    }

    fn imsi_fallback_identity(&self, aid: &str, timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
        let s = self.next_serial();
        self.dispatcher.expect_imsi_fallback(s, None);
        let p = encode_get_imsi_for_app(s, aid);
        let res = self.request(RadioDomain::Sim, SIM_GET_IMSI_FOR_APP, &p, s, timeout);
        self.dispatcher.clear_imsi_fallback(s);
        match res? {
            ResponsePayload::IsimFallback(Some(ident)) => Ok(ident),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    /// Returns `true` if `cid` was created by this client via `setup_data_call`.
    pub fn owns_cid(&self, cid: i32) -> bool {
        self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).contains(&cid)
    }

    /// Removes `cid` from this client's teardown ownership set (used when querying a pre-existing CID).
    pub fn disown_cid(&self, cid: i32) {
        self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).remove(&cid);
    }

    fn ensure_config_bound(&self) -> Result<u32, RadioClientError> {
        if let Some(h) = self.handles.lock().unwrap_or_else(PoisonError::into_inner).config {
            return Ok(h);
        }
        let mut p = hal::parcel(SERVICE_MANAGER);
        p.put_str(RADIO_CONFIG_INSTANCE);
        let handle = self
            .conn
            .call(0, SM_GET_SERVICE, &p, |r| aidl::take_handle(&self.conn, r))
            .map_err(|_| RadioClientError::ServiceMissing(RADIO_CONFIG_INSTANCE.to_owned()))?;
        let ok_desc = self
            .conn
            .call(handle, aidl::INTERFACE, &Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
            .ok()
            .is_some_and(|d| d == RADIO_CONFIG);
        if !ok_desc {
            self.conn.release(handle);
            return Err(RadioClientError::ServiceMissing(RADIO_CONFIG_INSTANCE.to_owned()));
        }
        let ver = self
            .conn
            .call(handle, aidl::GET_VERSION, &hal::parcel(RADIO_CONFIG), aidl::take_i32)
            .unwrap_or(RADIO_AIDL_VERSION);
        self.dispatcher.set_domain_version(RadioDomain::Config, ver);
        let _ = self.conn.watch(handle, slot_obj(self.slot, OBJ_CONFIG_RESP));
        {
            let mut h = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = h.config {
                self.conn.release(handle);
                return Ok(existing);
            }
            h.config = Some(handle);
        }
        let set_p = encode_set_response_functions(
            RADIO_CONFIG,
            Some(slot_obj(self.slot, OBJ_CONFIG_RESP)),
            Some(slot_obj(self.slot, OBJ_CONFIG_IND)),
        );
        if let Err(err) = self.conn.oneway(handle, CONFIG_SET_RESPONSE_FUNCTIONS, &set_p) {
            self.handles.lock().unwrap_or_else(PoisonError::into_inner).config = None;
            self.conn.release(handle);
            return Err(RadioClientError::BinderCall(err));
        }
        Ok(handle)
    }

    /// Registers `IRadioConfigResponse` / `IRadioConfigIndication` on `IRadioConfig/default`, sends
    /// `setPreferredDataModem(modem_id)`, and waits (bounded by `timeout`) for `setPreferredDataModemResponse`.
    pub fn try_set_preferred_data_modem(&self, modem_id: i8, timeout: Duration) -> Result<(), RadioClientError> {
        let handle = self.ensure_config_bound()?;
        let serial = self.next_serial();
        let req = encode_set_preferred_data_modem(serial, modem_id);
        self.conn.oneway(handle, CONFIG_SET_PREFERRED_DATA_MODEM, &req).map_err(RadioClientError::BinderCall)?;
        let reply = self.dispatcher.wait_reply(serial, timeout)?;
        if reply.info.error != 0 {
            return Err(RadioClientError::RadioError(reply.info.error));
        }
        Ok(())
    }

    /// Best-effort `IRadioConfig.setPreferredDataModem(modemId)` via `IRadioConfig/default` with response wait.
    pub fn set_preferred_data_modem(&self, modem_id: i8) {
        let _ = self.try_set_preferred_data_modem(modem_id, Duration::from_secs(2));
    }

    /// Prepares Samsung `rild` for `setupDataCall`: selects preferred data modem (and waits for confirmation so
    /// `setDataAllowed` does not race it), enables data (`setDataAllowed`), and pushes the carrier APN (`setDataProfile`).
    pub fn prepare_data_call(&self, profile: &DataProfileInfo, timeout: Duration) -> DataPrepStatus {
        let preferred_modem = self.try_set_preferred_data_modem(self.slot.index(), timeout);
        let data_allowed = self.set_data_allowed(true, timeout);
        let data_profile = self.set_data_profile(std::slice::from_ref(profile), timeout);
        DataPrepStatus { preferred_modem, data_allowed, data_profile }
    }

    pub fn setup_data_call(
        &self,
        access_network: AccessNetwork,
        profile: &DataProfileInfo,
        roaming_allowed: bool,
        reason: DataRequestReason,
        timeout: Duration,
    ) -> Result<SetupDataCallResult, RadioClientError> {
        let s = self.next_serial();
        let ver = self.domain_version(RadioDomain::Data);
        let p = encode_setup_data_call_for_version(
            s,
            access_network,
            profile,
            roaming_allowed,
            reason,
            &[],
            &[],
            0,
            true,
            ver,
        );
        match self.request(RadioDomain::Data, DATA_SETUP_DATA_CALL, &p, s, timeout)? {
            ResponsePayload::SetupDataCall(dc) => {
                if dc.cause == 0 && dc.cid >= 0 {
                    self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).insert(dc.cid);
                }
                Ok(dc)
            }
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn send_sms(&self, message: &GsmSmsMessage, timeout: Duration) -> Result<SendSmsResult, RadioClientError> {
        let s = self.next_serial();
        let p = encode_send_sms(s, message);
        match self.request(RadioDomain::Messaging, MSG_SEND_SMS, &p, s, timeout)? {
            ResponsePayload::SendSms(res) => Ok(res),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn get_smsc_address(&self, timeout: Duration) -> Result<String, RadioClientError> {
        let s = self.next_serial();
        let p = encode_get_smsc_address(s);
        match self.request(RadioDomain::Messaging, MSG_GET_SMSC_ADDRESS, &p, s, timeout)? {
            ResponsePayload::SmscAddress(smsc) => Ok(smsc),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn acknowledge_last_incoming_gsm_sms(
        &self,
        success: bool,
        cause: SmsAcknowledgeFailCause,
        timeout: Duration,
    ) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let p = encode_acknowledge_last_incoming_gsm_sms(s, success, cause);
        match self.request(RadioDomain::Messaging, MSG_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS, &p, s, timeout)? {
            ResponsePayload::Void => Ok(()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn deactivate_data_call(
        &self,
        cid: i32,
        reason: DataRequestReason,
        timeout: Duration,
    ) -> Result<(), RadioClientError> {
        let s = self.next_serial();
        let p = encode_deactivate_data_call(s, cid, reason);
        let res = self.request(RadioDomain::Data, DATA_DEACTIVATE_DATA_CALL, &p, s, timeout);
        self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).remove(&cid);
        self.dispatcher.clear_pco_pcscf(cid);
        res.map(|_| ())
    }

    /// Queries all read-only slot state (`baseband`, `card`, `operator`, `data_reg`, `cell_info`, `signal`, `data_calls`).
    pub fn refresh_all(&self, timeout: Duration) -> RadioSlotState {
        let _ = self.get_baseband_version(timeout);
        let _ = self.get_icc_card_status(timeout);
        let _ = self.get_operator(timeout);
        let _ = self.get_data_registration_state(timeout);
        let st_mid = self.state();
        let reg_active = st_mid.data_reg.as_ref().is_some_and(|r| r.reg_state.is_registered());
        let id_incomplete = st_mid
            .local_identity
            .as_ref()
            .is_none_or(|loc| loc.tac.is_none() || loc.cell_id.is_none() || loc.pci.is_none());
        if reg_active && id_incomplete {
            let _ = self.get_cell_info_list(timeout);
        }
        if let Err(e) = self.get_signal_strength(timeout) {
            if !self.signal_err_logged.swap(true, Ordering::AcqRel) {
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    &format!("cell: iradio SIM{}: get_signal_strength warning: {e}", self.slot.number()),
                );
            }
        }
        let _ = self.get_data_call_list(timeout);
        if self.state().base_network_types_bitmap.is_none() {
            let _ = self.get_allowed_network_types_bitmap(timeout);
        }
        if self.dispatcher.needs_sim_msisdn_probe() {
            let _ = self.read_sim_msisdn(timeout);
        }
        self.state()
    }

    /// Cleanly deactivates any session-created data calls and releases all binder handles so Samsung `rild`
    /// cleans up callbacks via `AIBinder_linkToDeath` (never calling `setResponseFunctions(null, null)`, which
    /// null-dereferences in `libril_sem.so`) and One UI's `com.android.phone` recovers cleanly at session return.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.dispatcher.on_state_change(None);
        self.dispatcher.set_sms_rx_sender(None);
        // 1. Deactivate only data calls opened by this client, waiting synchronously (bounded)
        // so Samsung rild completes teardown before binder handles are released.
        let cids: Vec<i32> = self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).iter().copied().collect();
        if self.handle(RadioDomain::Data).is_ok() {
            for cid in cids {
                if let Err(e) = self.deactivate_data_call(cid, DataRequestReason::Shutdown, Duration::from_millis(800))
                {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!(
                            "cell: iradio SIM{}: close deactivate_data_call cid={cid} warning: {e}",
                            self.slot.number()
                        ),
                    );
                }
            }
        }
        self.owned_cids.lock().unwrap_or_else(PoisonError::into_inner).clear();

        // 2. Release remote handles directly without calling setResponseFunctions(null, null).
        let mut h = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        release_handles_on_close(&mut h, |handle| self.conn.release(handle));
    }
}

fn release_handles_on_close(h: &mut Handles, mut release: impl FnMut(u32)) {
    for handle in [h.modem.take(), h.sim.take(), h.network.take(), h.data.take(), h.messaging.take(), h.config.take()]
        .into_iter()
        .flatten()
    {
        release(handle);
    }
}

impl SimAkaRpc for RadioClient {
    fn cached_sim_card_status(&self) -> Option<CardStatus> {
        self.dispatcher.cached_card_status()
    }

    fn sim_card_status(&self, timeout: Duration) -> Result<CardStatus, RadioClientError> {
        self.get_icc_card_status(timeout)
    }

    fn sim_icc_io_for_app(&self, io: &IccIo, timeout: Duration) -> Result<IccIoResult, RadioClientError> {
        self.icc_io_for_app(io, timeout)
    }

    fn sim_request_icc_auth(
        &self,
        auth_context: i32,
        auth_data: &str,
        aid: &str,
        timeout: Duration,
    ) -> Result<IccIoResult, RadioClientError> {
        self.request_icc_sim_authentication(auth_context, auth_data, aid, timeout)
    }

    fn sim_imsi_fallback_identity(&self, aid: &str, timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
        self.imsi_fallback_identity(aid, timeout)
    }
}

impl SimAkaBackend for RadioClient {
    fn resolve_ims_identity(&self, timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
        isim_resolve_identity(self, timeout)
    }

    fn authenticate_aka(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        timeout: Duration,
    ) -> Result<SimAuthResult, RadioClientError> {
        isim_authenticate_aka(self, rand, autn, timeout)
    }
}

impl Drop for RadioClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn dispatcher_caches_pco_pcscf_and_handles_sim_icc_io_and_imsi_fallback() {
        let disp = RadioDispatcher::new_with_version(RadioSlot::Slot1, RADIO_AIDL_VERSION_V3);
        let obj_data_ind = slot_obj(RadioSlot::Slot1, OBJ_DATA_IND);
        let obj_sim_resp = slot_obj(RadioSlot::Slot1, OBJ_SIM_RESP);

        // Unsolicited IRadioDataIndication.pcoData (IPv6 0x0001 + IPv4 0x000C)
        let v6: Ipv6Addr = "2001:db8:1234::5".parse().unwrap();
        let v4 = Ipv4Addr::new(10, 20, 30, 40);
        for (pco_id, proto, contents) in
            [(PCO_ID_PCSCF_IPV6, "IPV4V6", v6.octets().to_vec()), (PCO_ID_PCSCF_IPV4, "IPV4V6", v4.octets().to_vec())]
        {
            let mut p = Parcel::with_token(RADIO_DATA_INDICATION);
            p.put_i32(RadioIndicationType::UnsolicitedAckExp as i32);
            PcoDataInfo { cid: 2, bearer_proto: proto.into(), pco_id, contents }.encode(&mut p);
            let mut r = p.reader();
            let (_reply, ack) = disp.dispatch(obj_data_ind, DATA_IND_PCO_DATA, &mut r).unwrap();
            assert_eq!(ack, Some(RadioDomain::Data));
        }
        assert_eq!(disp.pco_pcscf(2), vec![IpAddr::V6(v6), IpAddr::V4(v4)]);

        // Solicited SIM_RESP_ICC_IO_FOR_APP & SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION
        let mut io_p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 11, error: 0 }.encode(&mut io_p);
        IccIoResult { sw1: 0x90, sw2: 0x00, sim_response: "8004dead".into() }.encode(&mut io_p);
        disp.dispatch(obj_sim_resp, SIM_RESP_ICC_IO_FOR_APP, &mut io_p.reader()).unwrap();
        let io_reply = disp.wait_reply(11, Duration::from_millis(50)).unwrap();
        match io_reply.payload {
            ResponsePayload::IccIo(ref r) => assert_eq!(r.sim_response, "8004dead"),
            other => panic!("unexpected payload: {other:?}"),
        }

        let mut auth_p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial: 12, error: 0 }
            .encode(&mut auth_p);
        IccIoResult { sw1: 0x90, sw2: 0x00, sim_response: "db04aabb".into() }.encode(&mut auth_p);
        let (_rep, ack) =
            disp.dispatch(obj_sim_resp, SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION, &mut auth_p.reader()).unwrap();
        assert_eq!(ack, Some(RadioDomain::Sim));
        let auth_reply = disp.wait_reply(12, Duration::from_millis(50)).unwrap();
        assert!(matches!(auth_reply.payload, ResponsePayload::IccIo(_)));

        // IMSI fallback derives IsimIdentity inside dispatch() without retaining raw IMSI in Debug
        disp.expect_imsi_fallback(13, Some(3));
        let mut imsi_p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 13, error: 0 }.encode(&mut imsi_p);
        imsi_p.put_str("310260123456789");
        disp.dispatch(obj_sim_resp, SIM_RESP_GET_IMSI_FOR_APP, &mut imsi_p.reader()).unwrap();
        let imsi_reply = disp.wait_reply(13, Duration::from_millis(50)).unwrap();
        let dbg = format!("{imsi_reply:?}");
        assert!(!dbg.contains("310260123456789"), "{dbg}");
        match imsi_reply.payload {
            ResponsePayload::IsimFallback(Some(id)) => {
                assert_eq!(id.domain, "ims.mnc260.mcc310.3gppnetwork.org");
                assert!(!id.from_isim);
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn dispatcher_retains_rf_identity_without_tower_ids_and_builds_wire() {
        let disp = RadioDispatcher::new_with_version(RadioSlot::Slot1, RADIO_AIDL_VERSION_V3);
        let obj_net_resp = slot_obj(RadioSlot::Slot1, OBJ_NET_RESP);

        let reg = RegStateResult {
            reg_state: RegState::RegHome,
            rat: RadioTech::Nr,
            reason_for_denial: 0,
            registered_plmn: "310410".into(),
        };
        let rf_id = CellRfIdentity {
            mcc: "310".into(),
            mnc: "410".into(),
            band: Some(77),
            arfcn: Some(656736),
            dl_bandwidth_khz: None,
            is_nr: true,
        };
        let mut p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 21, error: 0 }.encode(&mut p);
        reg.encode_with_rf_for_test(&mut p, Some(&rf_id), 99887766, 512, 33221);
        disp.dispatch(obj_net_resp, NET_RESP_GET_DATA_REG_STATE, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(21, Duration::from_millis(50)).unwrap();

        let mut sig_p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 22, error: 0 }.encode(&mut sig_p);
        SignalStrength {
            nr: NrSignalStrength { ss_rsrp: 84, ss_rsrq: 9, ss_sinr: 21, csi_rsrp: 86, ..Default::default() },
            ..Default::default()
        }
        .encode(&mut sig_p);
        disp.dispatch(obj_net_resp, NET_RESP_GET_SIGNAL_STRENGTH, &mut sig_p.reader()).unwrap();
        let _ = disp.wait_reply(22, Duration::from_millis(50)).unwrap();

        let st = disp.snapshot();
        assert_eq!(st.rf_identity, Some(rf_id));
        let wire = st.rf_state_wire(true, 1);
        let bytes = wire.to_wire_bytes();
        assert_eq!(bytes.len(), crate::state::OB_CELL_RF_STATE_SIZE);
        assert_eq!(wire.band, 77);
        assert_eq!(wire.arfcn, 656736);
        assert_eq!(wire.nr_ss_rsrp, -84);
        assert_eq!(&wire.mcc, b"310\0");
        assert_eq!(&wire.mnc, b"410\0");
        let dbg = format!("{st:?}");
        assert!(!dbg.contains("99887766") && !dbg.contains("512") && !dbg.contains("33221"));
    }

    #[test]
    fn release_handles_on_close_clears_without_null_callbacks() {
        let mut h = Handles {
            modem: Some(11),
            sim: Some(12),
            network: Some(13),
            data: None,
            messaging: Some(14),
            config: Some(15),
        };
        let mut released = Vec::new();
        release_handles_on_close(&mut h, |handle| released.push(handle));
        assert_eq!(released, vec![11, 12, 13, 14, 15]);
        assert!(!h.any_bound());

        // Idempotent on repeat close.
        released.clear();
        release_handles_on_close(&mut h, |handle| released.push(handle));
        assert!(released.is_empty());
    }

    #[test]
    fn net_ind_signal_strength_ignores_all_invalid_while_registered() {
        let disp = RadioDispatcher::new_with_version(RadioSlot::Slot1, RADIO_AIDL_VERSION_V3);
        let obj_net_resp = slot_obj(RadioSlot::Slot1, OBJ_NET_RESP);
        let obj_net_ind = slot_obj(RadioSlot::Slot1, OBJ_NET_IND);

        // Register data on 5G NR and record a valid signal (-88 dBm).
        let reg = RegStateResult {
            reg_state: RegState::RegHome,
            rat: RadioTech::Nr,
            reason_for_denial: 0,
            registered_plmn: "310260".into(),
        };
        let mut p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 1, error: 0 }.encode(&mut p);
        reg.encode(&mut p);
        disp.dispatch(obj_net_resp, NET_RESP_GET_DATA_REG_STATE, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(1, Duration::from_millis(50)).unwrap();

        let valid_sig =
            SignalStrength { nr: NrSignalStrength { ss_rsrp: -88, ..Default::default() }, ..Default::default() };
        let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
        p.put_i32(RadioIndicationType::Unsolicited as i32);
        valid_sig.encode(&mut p);
        disp.dispatch(obj_net_ind, NET_IND_CURRENT_SIGNAL_STRENGTH, &mut p.reader()).unwrap();
        assert_eq!(disp.snapshot().signal.unwrap().best_dbm(), Some(-88));

        // All-invalid indication while registered must NOT wipe the existing valid signal.
        let invalid_sig = SignalStrength::default();
        assert_eq!(invalid_sig.best_dbm(), None);
        let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
        p.put_i32(RadioIndicationType::Unsolicited as i32);
        invalid_sig.encode(&mut p);
        disp.dispatch(obj_net_ind, NET_IND_CURRENT_SIGNAL_STRENGTH, &mut p.reader()).unwrap();
        assert_eq!(disp.snapshot().signal.unwrap().best_dbm(), Some(-88));

        // A newer valid indication (e.g. CSI-RSRP -94 dBm) updates normally.
        let csi_sig =
            SignalStrength { nr: NrSignalStrength { csi_rsrp: -94, ..Default::default() }, ..Default::default() };
        let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
        p.put_i32(RadioIndicationType::Unsolicited as i32);
        csi_sig.encode(&mut p);
        disp.dispatch(obj_net_ind, NET_IND_CURRENT_SIGNAL_STRENGTH, &mut p.reader()).unwrap();
        assert_eq!(disp.snapshot().signal.unwrap().best_dbm(), Some(-94));

        // Once unregistered, an all-invalid indication clears signal cleanly.
        let unreg = RegStateResult {
            reg_state: RegState::NotRegNotSearching,
            rat: RadioTech::Unknown,
            reason_for_denial: 0,
            registered_plmn: String::new(),
        };
        let mut p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 2, error: 0 }.encode(&mut p);
        unreg.encode(&mut p);
        disp.dispatch(obj_net_resp, NET_RESP_GET_DATA_REG_STATE, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(2, Duration::from_millis(50)).unwrap();

        let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
        p.put_i32(RadioIndicationType::Unsolicited as i32);
        invalid_sig.encode(&mut p);
        disp.dispatch(obj_net_ind, NET_IND_CURRENT_SIGNAL_STRENGTH, &mut p.reader()).unwrap();
        assert_eq!(disp.snapshot().signal.unwrap().best_dbm(), None);
    }

    #[test]
    fn sim_auth_and_unchanged_card_status_suppress_notify_and_cache_populated_apps() {
        use crate::iradio::{AppState, AppStatus, AppType, CardState, PinState};
        use crate::iradio_voice::{ISIM_AID_PREFIX, USIM_AID_PREFIX};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let disp = RadioDispatcher::new_with_version(RadioSlot::Slot1, RADIO_AIDL_VERSION_V3);
        let obj_sim_resp = slot_obj(RadioSlot::Slot1, OBJ_SIM_RESP);
        let obj_sim_ind = slot_obj(RadioSlot::Slot1, OBJ_SIM_IND);
        let notify_count = Arc::new(AtomicUsize::new(0));
        let notify_cb = Arc::clone(&notify_count);
        disp.on_state_change(Some(Arc::new(move |_| {
            notify_cb.fetch_add(1, Ordering::Relaxed);
        })));

        // 1. CardStatus with empty applications triggers notify once, but is NOT cached for reuse.
        let empty_card = CardStatus { card_state: CardState::Present, ..Default::default() };
        let mut p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 1, error: 0 }.encode(&mut p);
        empty_card.encode_for_test(&mut p, "", "");
        disp.dispatch(obj_sim_resp, SIM_RESP_GET_ICC_CARD_STATUS, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(1, Duration::from_millis(50)).unwrap();
        assert_eq!(notify_count.load(Ordering::Relaxed), 1);
        assert!(disp.cached_card_status().is_none());

        // 2. Populated CardStatus triggers notify once and populates cached_card_status().
        let populated = CardStatus {
            card_state: CardState::Present,
            gsm_umts_app_index: 0,
            ims_app_index: 1,
            applications: vec![
                AppStatus {
                    app_type: AppType::Usim,
                    app_state: AppState::Ready,
                    perso_substate: 0,
                    aid: format!("{USIM_AID_PREFIX}0001"),
                    pin1_replaced: false,
                    pin1: PinState::Disabled,
                    pin2: PinState::Disabled,
                },
                AppStatus {
                    app_type: AppType::Isim,
                    app_state: AppState::Ready,
                    perso_substate: 0,
                    aid: format!("{ISIM_AID_PREFIX}0001"),
                    pin1_replaced: false,
                    pin1: PinState::Disabled,
                    pin2: PinState::Disabled,
                },
            ],
            ..Default::default()
        };
        let mut p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 2, error: 0 }.encode(&mut p);
        populated.encode_for_test(&mut p, "", "");
        disp.dispatch(obj_sim_resp, SIM_RESP_GET_ICC_CARD_STATUS, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(2, Duration::from_millis(50)).unwrap();
        assert_eq!(notify_count.load(Ordering::Relaxed), 2);
        assert_eq!(disp.cached_card_status(), Some(populated.clone()));

        // 3. Unchanged getIccCardStatus reply must NOT fire notify_state_change().
        let mut p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 3, error: 0 }.encode(&mut p);
        populated.encode_for_test(&mut p, "", "");
        disp.dispatch(obj_sim_resp, SIM_RESP_GET_ICC_CARD_STATUS, &mut p.reader()).unwrap();
        let _ = disp.wait_reply(3, Duration::from_millis(50)).unwrap();
        assert_eq!(notify_count.load(Ordering::Relaxed), 2);

        // 4. Solicited SIM AKA auth reply must NEVER fire notify_state_change().
        let mut auth_p = Parcel::with_token(RADIO_SIM_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial: 4, error: 0 }
            .encode(&mut auth_p);
        IccIoResult { sw1: 0x90, sw2: 0x00, sim_response: "db04aabb".into() }.encode(&mut auth_p);
        let (_rep, ack) =
            disp.dispatch(obj_sim_resp, SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION, &mut auth_p.reader()).unwrap();
        assert_eq!(ack, Some(RadioDomain::Sim));
        let auth_reply = disp.wait_reply(4, Duration::from_millis(50)).unwrap();
        assert!(matches!(auth_reply.payload, ResponsePayload::IccIo(_)));
        assert_eq!(notify_count.load(Ordering::Relaxed), 2);

        // 5. Unsolicited simStatusChanged marks cache dirty (forces live RPC) while notifying listeners.
        let mut ind_p = Parcel::with_token(RADIO_SIM_INDICATION);
        ind_p.put_i32(RadioIndicationType::Unsolicited as i32);
        disp.dispatch(obj_sim_ind, SIM_IND_SIM_STATUS_CHANGED, &mut ind_p.reader()).unwrap();
        assert_eq!(notify_count.load(Ordering::Relaxed), 3);
        assert!(disp.cached_card_status().is_none());
        assert_eq!(disp.snapshot().card, Some(populated));
    }

    #[test]
    fn redacted_msisdn_ef_msisdn_pau_and_network_dispatch() {
        // 1. EF_MSISDN BCD record (TS 31.102): 4B alpha + 14B footer (international 0x91 + 15551234567).
        let rec = [
            0xFF, 0xFF, 0xFF, 0xFF, // alpha
            0x07, // bcd_len = 7 (1 TON/NPI + 6 octets = 11 digits + F)
            0x91, // international TON/ISDN NPI
            0x51, 0x55, 0x21, 0x43, 0x65, 0xF7, // "15551234567"
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        let sim_num = decode_ef_msisdn_record(&rec).expect("EF_MSISDN");
        assert_eq!(sim_num.as_str(), "+15551234567");
        let dbg = format!("{sim_num:?}");
        assert!(dbg.contains("<redacted len=12>"), "{dbg}");
        assert!(!dbg.contains("5551234567"), "{dbg}");

        // Empty EF_MSISDN returns None.
        assert!(decode_ef_msisdn_record(&[0xFF; 18]).is_none());

        // 2. P-Associated-URI prefers tel: over sip: and strips visual separators.
        let pau = vec![
            "<sip:310410999999999@ims.mnc410.mcc310.3gppnetwork.org>".to_owned(),
            "<tel:+1-555-867-5309>;expires=3600".to_owned(),
        ];
        let ims_num = extract_msisdn_from_pau(&pau).expect("PAU tel");
        assert_eq!(ims_num.as_str(), "+15558675309");

        // 3. Dispatch NET_RESP_GET_ALLOWED_NETWORK_TYPES_BITMAP and NET_RESP_GET_CELL_INFO_LIST.
        let disp = RadioDispatcher::new(RadioSlot::Slot1);
        let obj_net_resp = slot_obj(RadioSlot::Slot1, OBJ_NET_RESP);
        let mut p_bmp = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 11, error: 0 }.encode(&mut p_bmp);
        p_bmp.put_i32(RAF_LTE | RAF_LTE_CA | RAF_NR);
        disp.dispatch(obj_net_resp, NET_RESP_GET_ALLOWED_NETWORK_TYPES_BITMAP, &mut p_bmp.reader()).unwrap();
        let rep_bmp = disp.wait_reply(11, Duration::from_millis(50)).unwrap();
        assert_eq!(rep_bmp.payload, ResponsePayload::AllowedNetworkTypesBitmap(RAF_LTE | RAF_LTE_CA | RAF_NR));
        assert_eq!(disp.snapshot().allowed_network_types_bitmap, Some(RAF_LTE | RAF_LTE_CA | RAF_NR));
        assert_eq!(disp.snapshot().base_network_types_bitmap, Some(RAF_LTE | RAF_LTE_CA | RAF_NR));

        let mut p_ci = Parcel::with_token(RADIO_NETWORK_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 12, error: 0 }.encode(&mut p_ci);
        p_ci.put_i32(1); // 1 CellInfo
        p_ci.put_parcelable(|ci| {
            ci.put_i32(1); // registered
            ci.put_i32(1); // PRIMARY_SERVING
            ci.put_i32(1); // union present
            ci.put_i32(4); // NR
            ci.put_parcelable(|arm| {
                arm.put_parcelable(|nr| {
                    nr.put_str("310");
                    nr.put_str("410");
                    nr.put_i64(123_456_789);
                    nr.put_i32(612);
                    nr.put_i32(44321);
                    nr.put_i32(656736);
                    nr.put_i32(0); // operatorNames
                });
            });
        });
        disp.dispatch(obj_net_resp, NET_RESP_GET_CELL_INFO_LIST, &mut p_ci.reader()).unwrap();
        let _ = disp.wait_reply(12, Duration::from_millis(50)).unwrap();
        let loc = disp.snapshot().local_identity.expect("local_identity");
        assert_eq!(loc.tac, Some(44321));
        assert_eq!(loc.pci, Some(612));
        assert_eq!(loc.cell_id, Some(123_456_789));
        let slot_dbg = format!("{:?}", disp.snapshot());
        assert!(
            !slot_dbg.contains("44321") && !slot_dbg.contains("612") && !slot_dbg.contains("123456789"),
            "{slot_dbg}"
        );
    }
}
