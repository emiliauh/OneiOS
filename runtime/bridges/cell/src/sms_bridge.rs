// SPDX-License-Identifier: MIT
//! Host SMS bridge worker (`OB_CH_CELL` SMS IPC <-> Android AIDL `IRadioMessaging` / optional IMS fallback).
//!
//! - Inbound (`MSG_IND_NEW_SMS`): receives raw PDU bytes off the Binder thread via `mpsc`, decodes and
//!   reassembles multi-part SMS (`sms_pdu.rs`), and forwards `OB_CELL_SMS_RX` to the guest IPC ring.
//!   When the guest SMS bridge is disabled or unattached, immediately sends
//!   `acknowledgeLastIncomingGsmSms(false, MemoryCapacityExceeded)` on the worker thread so the carrier
//!   holds and redelivers the SMS cleanly to Android upon return.
//! - Outbound (`OB_CELL_SMS_TX`): encodes `SMS-SUBMIT` PDU(s), invokes `IRadioMessaging.sendSms` with empty
//!   SMSC (retrying with `getSmscAddress` if empty SMSC fails, and supporting optional `ImsSmsSender` VoLTE/IMS
//!   fallback), and sends `OB_CELL_SMS_TX_RESULT` back to the guest.
//!
//! Privacy invariant: addresses, SMSC numbers, and message bodies are never logged or included in `Debug`.

use crate::client::{RadioClient, RadioClientError};
use crate::iradio::{GsmSmsMessage, RadioSlot, SendSmsResult, SmsAcknowledgeFailCause};
use crate::sms_pdu::{
    decode_deliver_pdu, encode_smsc_pdu, encode_submit_pdus, ConcatReassembler, DecodedSms, SmsPduError,
};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

// Wire message types & sizes mirroring `drivers/cell/oneios_cell_proto.h`.
pub const OB_CELL_SMS_TX: u16 = 4;
pub const OB_CELL_SMS_TX_RESULT: u16 = 5;
pub const OB_CELL_SMS_RX: u16 = 6;
pub const OB_CELL_SMS_RX_ACK: u16 = 7;

pub const OB_CELL_ADDR_MAX: usize = 64;
pub const OB_CELL_SMS_BODY_MAX: usize = 1600;
pub const OB_CELL_SMS_FLAG_PREFER_IMS: u8 = 1 << 0;

pub const OB_CELL_SMS_TRANSPORT_NONE: u8 = 0;
pub const OB_CELL_SMS_TRANSPORT_NAS: u8 = 1;
pub const OB_CELL_SMS_TRANSPORT_IMS: u8 = 2;

pub const OB_CELL_SMS_ACK_CAUSE_OK: u8 = 0;
pub const OB_CELL_SMS_ACK_CAUSE_MEM_FULL: u8 = 0xD3;
pub const OB_CELL_SMS_ACK_CAUSE_UNSPEC: u8 = 0xFF;

const DEFAULT_RADIO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_ACKS: usize = 64;

/// Fixed little-endian `struct ob_cell_sms_tx` (1676 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct ObCellSmsTx {
    pub seq: u32,
    pub addr_len: u16,
    pub body_len: u16,
    pub slot: u8,
    pub flags: u8,
    pub reserved: u16,
    pub addr: [u8; OB_CELL_ADDR_MAX],
    pub body: [u8; OB_CELL_SMS_BODY_MAX],
}

impl Default for ObCellSmsTx {
    fn default() -> Self {
        Self {
            seq: 0,
            addr_len: 0,
            body_len: 0,
            slot: 0,
            flags: 0,
            reserved: 0,
            addr: [0u8; OB_CELL_ADDR_MAX],
            body: [0u8; OB_CELL_SMS_BODY_MAX],
        }
    }
}

impl fmt::Debug for ObCellSmsTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObCellSmsTx")
            .field("seq", &self.seq)
            .field("addr_len", &self.addr_len)
            .field("body_len", &self.body_len)
            .field("slot", &self.slot)
            .field("flags", &self.flags)
            .finish()
    }
}

impl ObCellSmsTx {
    pub const SIZE: usize = 1676;

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let mut addr = [0u8; OB_CELL_ADDR_MAX];
        addr.copy_from_slice(&bytes[12..76]);
        let mut body = [0u8; OB_CELL_SMS_BODY_MAX];
        body.copy_from_slice(&bytes[76..1676]);
        Some(Self {
            seq: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            addr_len: u16::from_le_bytes(bytes[4..6].try_into().ok()?),
            body_len: u16::from_le_bytes(bytes[6..8].try_into().ok()?),
            slot: bytes[8],
            flags: bytes[9],
            reserved: u16::from_le_bytes(bytes[10..12].try_into().ok()?),
            addr,
            body,
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4..6].copy_from_slice(&self.addr_len.to_le_bytes());
        out[6..8].copy_from_slice(&self.body_len.to_le_bytes());
        out[8] = self.slot;
        out[9] = self.flags;
        out[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        out[12..76].copy_from_slice(&self.addr);
        out[76..1676].copy_from_slice(&self.body);
        out
    }

    pub fn addr_str(&self) -> Option<&str> {
        let len = usize::from(self.addr_len).min(OB_CELL_ADDR_MAX);
        let raw = &self.addr[..len];
        let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
        std::str::from_utf8(trimmed).ok()
    }

    pub fn body_str(&self) -> Option<&str> {
        let len = usize::from(self.body_len).min(OB_CELL_SMS_BODY_MAX);
        std::str::from_utf8(&self.body[..len]).ok()
    }
}

/// Fixed little-endian `struct ob_cell_sms_tx_result` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObCellSmsTxResult {
    pub seq: u32,
    pub error_code: i32,
    pub message_ref: i32,
    pub ok: u8,
    pub transport: u8,
    pub reserved: u16,
}

impl ObCellSmsTxResult {
    pub const SIZE: usize = 16;

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            error_code: i32::from_le_bytes(bytes[4..8].try_into().ok()?),
            message_ref: i32::from_le_bytes(bytes[8..12].try_into().ok()?),
            ok: bytes[12],
            transport: bytes[13],
            reserved: u16::from_le_bytes(bytes[14..16].try_into().ok()?),
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4..8].copy_from_slice(&self.error_code.to_le_bytes());
        out[8..12].copy_from_slice(&self.message_ref.to_le_bytes());
        out[12] = self.ok;
        out[13] = self.transport;
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }
}

/// Fixed little-endian `struct ob_cell_sms_rx` (1688 bytes; 4-byte `pad` aligns `timestamp_ms` for LP64).
#[derive(Clone, PartialEq, Eq)]
pub struct ObCellSmsRx {
    pub msg_id: u32,
    pub pad: u32,
    pub timestamp_ms: u64,
    pub addr_len: u16,
    pub body_len: u16,
    pub slot: u8,
    pub flags: u8,
    pub reserved: u16,
    pub addr: [u8; OB_CELL_ADDR_MAX],
    pub body: [u8; OB_CELL_SMS_BODY_MAX],
}

impl Default for ObCellSmsRx {
    fn default() -> Self {
        Self {
            msg_id: 0,
            pad: 0,
            timestamp_ms: 0,
            addr_len: 0,
            body_len: 0,
            slot: 0,
            flags: 0,
            reserved: 0,
            addr: [0u8; OB_CELL_ADDR_MAX],
            body: [0u8; OB_CELL_SMS_BODY_MAX],
        }
    }
}

impl fmt::Debug for ObCellSmsRx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObCellSmsRx")
            .field("msg_id", &self.msg_id)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("addr_len", &self.addr_len)
            .field("body_len", &self.body_len)
            .field("slot", &self.slot)
            .field("flags", &self.flags)
            .finish()
    }
}

impl ObCellSmsRx {
    pub const SIZE: usize = 1688;

    pub fn from_decoded(msg_id: u32, slot: u8, sms: &DecodedSms) -> Self {
        let mut out = Self { msg_id, pad: 0, timestamp_ms: sms.timestamp_ms, slot, ..Self::default() };
        let addr_bytes = truncate_utf8(sms.sender.as_str(), OB_CELL_ADDR_MAX - 1);
        out.addr_len = addr_bytes.len() as u16;
        out.addr[..addr_bytes.len()].copy_from_slice(addr_bytes);
        let body_bytes = truncate_utf8(sms.body.as_str(), OB_CELL_SMS_BODY_MAX);
        out.body_len = body_bytes.len() as u16;
        out.body[..body_bytes.len()].copy_from_slice(body_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let mut addr = [0u8; OB_CELL_ADDR_MAX];
        addr.copy_from_slice(&bytes[24..88]);
        let mut body = [0u8; OB_CELL_SMS_BODY_MAX];
        body.copy_from_slice(&bytes[88..1688]);
        Some(Self {
            msg_id: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            pad: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            timestamp_ms: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            addr_len: u16::from_le_bytes(bytes[16..18].try_into().ok()?),
            body_len: u16::from_le_bytes(bytes[18..20].try_into().ok()?),
            slot: bytes[20],
            flags: bytes[21],
            reserved: u16::from_le_bytes(bytes[22..24].try_into().ok()?),
            addr,
            body,
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.msg_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.pad.to_le_bytes());
        out[8..16].copy_from_slice(&self.timestamp_ms.to_le_bytes());
        out[16..18].copy_from_slice(&self.addr_len.to_le_bytes());
        out[18..20].copy_from_slice(&self.body_len.to_le_bytes());
        out[20] = self.slot;
        out[21] = self.flags;
        out[22..24].copy_from_slice(&self.reserved.to_le_bytes());
        out[24..88].copy_from_slice(&self.addr);
        out[88..1688].copy_from_slice(&self.body);
        out
    }
}

/// Fixed little-endian `struct ob_cell_sms_rx_ack` (8 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObCellSmsRxAck {
    pub msg_id: u32,
    pub ok: u8,
    pub cause: u8,
    pub reserved: u16,
}

impl ObCellSmsRxAck {
    pub const SIZE: usize = 8;

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            msg_id: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            ok: bytes[4],
            cause: bytes[5],
            reserved: u16::from_le_bytes(bytes[6..8].try_into().ok()?),
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.msg_id.to_le_bytes());
        out[4] = self.ok;
        out[5] = self.cause;
        out[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &[u8] {
    if s.len() <= max_bytes {
        return s.as_bytes();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

/// Radio SMS transport backend abstraction (implemented by [`RadioClient`] and unit test mocks).
pub trait SmsRadioBackend: Send + Sync {
    fn slot(&self) -> RadioSlot;
    fn send_sms(&self, message: &GsmSmsMessage, timeout: Duration) -> Result<SendSmsResult, RadioClientError>;
    fn get_smsc_address(&self, timeout: Duration) -> Result<String, RadioClientError>;
    fn acknowledge_last_incoming_gsm_sms(
        &self,
        success: bool,
        cause: SmsAcknowledgeFailCause,
        timeout: Duration,
    ) -> Result<(), RadioClientError>;
}

impl SmsRadioBackend for RadioClient {
    fn slot(&self) -> RadioSlot {
        RadioClient::slot(self)
    }

    fn send_sms(&self, message: &GsmSmsMessage, timeout: Duration) -> Result<SendSmsResult, RadioClientError> {
        RadioClient::send_sms(self, message, timeout)
    }

    fn get_smsc_address(&self, timeout: Duration) -> Result<String, RadioClientError> {
        RadioClient::get_smsc_address(self, timeout)
    }

    fn acknowledge_last_incoming_gsm_sms(
        &self,
        success: bool,
        cause: SmsAcknowledgeFailCause,
        timeout: Duration,
    ) -> Result<(), RadioClientError> {
        RadioClient::acknowledge_last_incoming_gsm_sms(self, success, cause, timeout)
    }
}

/// Optional VoLTE / SMS-over-IMS sender trait callback.
pub trait ImsSmsSender: Send + Sync {
    fn send_ims_sms(&self, slot: u8, to: &str, body: &str, mr: u8, timeout: Duration) -> Result<i32, i32>;
}

/// Callback emitting serialized `(msg_type, payload)` frames onto `OB_CH_CELL` toward the guest.
pub type GuestSmsSink = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmsSendOutcome {
    pub ok: bool,
    pub transport: u8,
    pub error_code: i32,
    pub message_ref: i32,
    pub parts: usize,
}

fn radio_err_to_code(err: &RadioClientError) -> i32 {
    match err {
        RadioClientError::RadioError(e) => *e,
        RadioClientError::BinderCall(rc) => *rc,
        RadioClientError::Timeout => -libc::ETIMEDOUT,
        RadioClientError::HalDied => -libc::EPIPE,
        RadioClientError::ServiceMissing(_) => -libc::ENODEV,
        RadioClientError::BinderOpen(_) | RadioClientError::UnexpectedPayload => -libc::EIO,
    }
}

/// Sends an SMS via `IRadioMessaging.sendSms` (with `getSmscAddress` retry if empty SMSC fails) and
/// optional VoLTE/IMS fallback (`ImsSmsSender`). Shared by [`SmsBridge`] and `cellctl sms-send`.
#[allow(clippy::too_many_arguments)]
pub fn send_sms_with_fallback(
    radio: &dyn SmsRadioBackend,
    ims: Option<&dyn ImsSmsSender>,
    slot: u8,
    addr: &str,
    body: &str,
    prefer_ims: bool,
    base_mr: u8,
    timeout: Duration,
) -> SmsSendOutcome {
    let pdus = match encode_submit_pdus(addr, body, base_mr) {
        Ok(p) => p,
        Err(_) => {
            return SmsSendOutcome {
                ok: false,
                transport: OB_CELL_SMS_TRANSPORT_NONE,
                error_code: -libc::EINVAL,
                message_ref: -1,
                parts: 0,
            };
        }
    };
    let part_count = pdus.len();

    if prefer_ims {
        if let Some(ims_sender) = ims {
            if let Ok(mr) = ims_sender.send_ims_sms(slot, addr, body, base_mr, timeout) {
                return SmsSendOutcome {
                    ok: true,
                    transport: OB_CELL_SMS_TRANSPORT_IMS,
                    error_code: 0,
                    message_ref: mr,
                    parts: part_count,
                };
            }
        }
    }

    let mut smsc_cache: Option<String> = None;
    let mut last_ref = -1i32;
    let mut nas_err = 0i32;
    let mut nas_ok = true;

    for (idx, (_, pdu_hex)) in pdus.iter().enumerate() {
        let initial_smsc = smsc_cache.as_deref().unwrap_or("").to_owned();
        let mut res = radio.send_sms(&GsmSmsMessage { smsc_pdu: initial_smsc, pdu: pdu_hex.clone() }, timeout);

        let need_smsc_retry = match &res {
            Ok(r) => r.error_code != 0,
            Err(_) => true,
        };
        if need_smsc_retry && idx == 0 && smsc_cache.is_none() {
            let fetched = radio.get_smsc_address(timeout).ok().map(|s| encode_smsc_pdu(&s)).unwrap_or_default();
            if !fetched.is_empty() {
                smsc_cache = Some(fetched.clone());
                res = radio.send_sms(&GsmSmsMessage { smsc_pdu: fetched, pdu: pdu_hex.clone() }, timeout);
            } else {
                smsc_cache = Some(String::new());
            }
        }

        match res {
            Ok(r) if r.error_code == 0 => {
                last_ref = r.message_ref;
            }
            Ok(r) => {
                nas_ok = false;
                nas_err = r.error_code;
                break;
            }
            Err(e) => {
                nas_ok = false;
                nas_err = radio_err_to_code(&e);
                break;
            }
        }
    }

    if nas_ok {
        return SmsSendOutcome {
            ok: true,
            transport: OB_CELL_SMS_TRANSPORT_NAS,
            error_code: 0,
            message_ref: last_ref,
            parts: part_count,
        };
    }

    if !prefer_ims {
        if let Some(ims_sender) = ims {
            if let Ok(mr) = ims_sender.send_ims_sms(slot, addr, body, base_mr, timeout) {
                return SmsSendOutcome {
                    ok: true,
                    transport: OB_CELL_SMS_TRANSPORT_IMS,
                    error_code: 0,
                    message_ref: mr,
                    parts: part_count,
                };
            }
        }
    }

    SmsSendOutcome {
        ok: false,
        transport: OB_CELL_SMS_TRANSPORT_NONE,
        error_code: nas_err,
        message_ref: last_ref,
        parts: part_count,
    }
}

enum GuestCmd {
    Tx(Box<ObCellSmsTx>),
    RxAck(ObCellSmsRxAck),
}

/// Stateful host SMS bridge coordinator (`OB_CH_CELL` <-> `IRadioMessaging`).
pub struct SmsBridgeCore {
    radio: Arc<dyn SmsRadioBackend>,
    ims: Option<Arc<dyn ImsSmsSender>>,
    timeout: Duration,
    guest_enabled: AtomicBool,
    guest_sink: Mutex<Option<GuestSmsSink>>,
    next_msg_id: AtomicU32,
    next_mr: AtomicU8,
    reassembler: Mutex<ConcatReassembler>,
    pending_acks: Mutex<BTreeSet<u32>>,
}

impl fmt::Debug for SmsBridgeCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmsBridgeCore")
            .field("slot", &self.radio.slot())
            .field("guest_enabled", &self.guest_enabled.load(Ordering::Relaxed))
            .finish()
    }
}

impl SmsBridgeCore {
    pub fn new(
        radio: Arc<dyn SmsRadioBackend>,
        ims: Option<Arc<dyn ImsSmsSender>>,
        guest_enabled: bool,
        guest_sink: Option<GuestSmsSink>,
    ) -> Self {
        Self {
            radio,
            ims,
            timeout: DEFAULT_RADIO_TIMEOUT,
            guest_enabled: AtomicBool::new(guest_enabled),
            guest_sink: Mutex::new(guest_sink),
            next_msg_id: AtomicU32::new(1),
            next_mr: AtomicU8::new(1),
            reassembler: Mutex::new(ConcatReassembler::default()),
            pending_acks: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn set_guest_enabled(&self, enabled: bool) {
        self.guest_enabled.store(enabled, Ordering::Release);
    }

    pub fn set_guest_sink(&self, sink: Option<GuestSmsSink>) {
        *self.guest_sink.lock().unwrap_or_else(PoisonError::into_inner) = sink;
    }

    fn current_sink(&self) -> Option<GuestSmsSink> {
        if !self.guest_enabled.load(Ordering::Acquire) {
            return None;
        }
        self.guest_sink.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn emit_guest(&self, msg_type: u16, payload: &[u8]) -> bool {
        let Some(sink) = self.current_sink() else {
            return false;
        };
        sink(msg_type, payload);
        true
    }

    /// Processes one raw `MSG_IND_NEW_SMS` PDU on the worker thread (off Binder `on_transact`).
    ///
    /// If guest SMS bridge is disabled or no guest consumer sink is attached, immediately NACKs with
    /// `(false, MemoryCapacityExceeded)` so the carrier holds and redelivers to Android upon return.
    pub fn process_incoming_pdu(&self, raw_pdu: &[u8]) -> Option<ObCellSmsRx> {
        let Some(sink) = self.current_sink() else {
            let _ = self.radio.acknowledge_last_incoming_gsm_sms(
                false,
                SmsAcknowledgeFailCause::MemoryCapacityExceeded,
                self.timeout,
            );
            return None;
        };

        let part = match decode_deliver_pdu(raw_pdu) {
            Ok(p) => p,
            Err(SmsPduError::UnsupportedMti(2)) => {
                // Status report indication: acknowledge positively so modem does not wedge.
                let _ = self.radio.acknowledge_last_incoming_gsm_sms(
                    true,
                    SmsAcknowledgeFailCause::UnspecifiedError,
                    self.timeout,
                );
                return None;
            }
            Err(_) => {
                let _ = self.radio.acknowledge_last_incoming_gsm_sms(
                    false,
                    SmsAcknowledgeFailCause::UnspecifiedError,
                    self.timeout,
                );
                return None;
            }
        };

        let assembled = {
            let mut reasm = self.reassembler.lock().unwrap_or_else(PoisonError::into_inner);
            reasm.push(part)
        };
        let Some(complete) = assembled else {
            // Multi-part SMS intermediate segment: ACK immediately so rild delivers the remaining part(s).
            let _ = self.radio.acknowledge_last_incoming_gsm_sms(
                true,
                SmsAcknowledgeFailCause::UnspecifiedError,
                self.timeout,
            );
            return None;
        };

        let msg_id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut pending = self.pending_acks.lock().unwrap_or_else(PoisonError::into_inner);
            while pending.len() >= MAX_PENDING_ACKS {
                if let Some(oldest) = pending.iter().next().copied() {
                    pending.remove(&oldest);
                } else {
                    break;
                }
            }
            pending.insert(msg_id);
        }
        let frame = ObCellSmsRx::from_decoded(msg_id, self.radio.slot().number(), &complete);
        let bytes = frame.to_bytes();
        sink(OB_CELL_SMS_RX, &bytes);
        Some(frame)
    }

    /// Processes a guest `OB_CELL_SMS_TX` frame synchronously and emits `OB_CELL_SMS_TX_RESULT`.
    pub fn handle_guest_tx(&self, tx: &ObCellSmsTx) -> ObCellSmsTxResult {
        let (Some(addr), Some(body)) = (tx.addr_str(), tx.body_str()) else {
            let res = ObCellSmsTxResult {
                seq: tx.seq,
                error_code: -libc::EINVAL,
                message_ref: -1,
                ok: 0,
                transport: OB_CELL_SMS_TRANSPORT_NONE,
                reserved: 0,
            };
            let _ = self.emit_guest(OB_CELL_SMS_TX_RESULT, &res.to_bytes());
            return res;
        };

        let prefer_ims = (tx.flags & OB_CELL_SMS_FLAG_PREFER_IMS) != 0;
        let mr = self.next_mr.fetch_add(1, Ordering::Relaxed);
        let slot = if tx.slot != 0 { tx.slot } else { self.radio.slot().number() };
        let outcome =
            send_sms_with_fallback(&*self.radio, self.ims.as_deref(), slot, addr, body, prefer_ims, mr, self.timeout);
        let res = ObCellSmsTxResult {
            seq: tx.seq,
            error_code: outcome.error_code,
            message_ref: outcome.message_ref,
            ok: u8::from(outcome.ok),
            transport: outcome.transport,
            reserved: 0,
        };
        let _ = self.emit_guest(OB_CELL_SMS_TX_RESULT, &res.to_bytes());
        res
    }

    /// Processes a guest `OB_CELL_SMS_RX_ACK` frame and forwards ACK/NACK to `rild`.
    pub fn handle_guest_rx_ack(&self, ack: &ObCellSmsRxAck) -> Result<(), RadioClientError> {
        let removed = self.pending_acks.lock().unwrap_or_else(PoisonError::into_inner).remove(&ack.msg_id);
        if !removed {
            return Ok(());
        }
        let ok = ack.ok != 0;
        let cause = if ack.cause == OB_CELL_SMS_ACK_CAUSE_MEM_FULL {
            SmsAcknowledgeFailCause::MemoryCapacityExceeded
        } else {
            SmsAcknowledgeFailCause::UnspecifiedError
        };
        self.radio.acknowledge_last_incoming_gsm_sms(ok, cause, self.timeout)
    }

    /// NACKs any un-ACKed incoming messages on shutdown so the carrier can redeliver on return.
    pub fn nack_pending_on_shutdown(&self) {
        let had_pending = {
            let mut pending = self.pending_acks.lock().unwrap_or_else(PoisonError::into_inner);
            let any = !pending.is_empty();
            pending.clear();
            any
        };
        if had_pending {
            let _ = self.radio.acknowledge_last_incoming_gsm_sms(
                false,
                SmsAcknowledgeFailCause::MemoryCapacityExceeded,
                Duration::from_secs(2),
            );
        }
    }
}

/// Live worker-backed SMS bridge attached to a [`RadioClient`].
pub struct SmsBridge {
    core: Arc<SmsBridgeCore>,
    cmd_tx: Mutex<Option<mpsc::SyncSender<GuestCmd>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl SmsBridge {
    /// Starts the SMS RX and TX/ACK worker threads for `client` using raw PDU channel `rx`.
    pub fn start(
        client: &RadioClient,
        radio: Arc<dyn SmsRadioBackend>,
        ims: Option<Arc<dyn ImsSmsSender>>,
        guest_enabled: bool,
        guest_sink: Option<GuestSmsSink>,
    ) -> SmsBridge {
        let rx_rx = client.subscribe_sms_rx(64);
        Self::start_with_rx(radio, rx_rx, ims, guest_enabled, guest_sink)
    }

    pub fn start_with_rx(
        radio: Arc<dyn SmsRadioBackend>,
        rx_rx: mpsc::Receiver<Vec<u8>>,
        ims: Option<Arc<dyn ImsSmsSender>>,
        guest_enabled: bool,
        guest_sink: Option<GuestSmsSink>,
    ) -> SmsBridge {
        let core = Arc::new(SmsBridgeCore::new(radio, ims, guest_enabled, guest_sink));
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<GuestCmd>(64);

        let core_rx = Arc::clone(&core);
        let rx_handle = std::thread::Builder::new()
            .name("onecell-sms-rx".into())
            .spawn(move || {
                while let Ok(pdu) = rx_rx.recv() {
                    let _ = core_rx.process_incoming_pdu(&pdu);
                }
            })
            .ok();

        let core_tx = Arc::clone(&core);
        let tx_handle = std::thread::Builder::new()
            .name("onecell-sms-tx".into())
            .spawn(move || {
                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        GuestCmd::Tx(tx) => {
                            let _ = core_tx.handle_guest_tx(&tx);
                        }
                        GuestCmd::RxAck(ack) => {
                            let _ = core_tx.handle_guest_rx_ack(&ack);
                        }
                    }
                }
            })
            .ok();

        let mut threads = Vec::new();
        if let Some(h) = rx_handle {
            threads.push(h);
        }
        if let Some(h) = tx_handle {
            threads.push(h);
        }
        SmsBridge { core, cmd_tx: Mutex::new(Some(cmd_tx)), threads: Mutex::new(threads) }
    }

    pub fn core(&self) -> &Arc<SmsBridgeCore> {
        &self.core
    }

    pub fn set_guest_enabled(&self, enabled: bool) {
        self.core.set_guest_enabled(enabled);
    }

    pub fn set_guest_sink(&self, sink: Option<GuestSmsSink>) {
        self.core.set_guest_sink(sink);
    }

    /// Dispatches one guest-originated `OB_CH_CELL` SMS message (`OB_CELL_SMS_TX` / `OB_CELL_SMS_RX_ACK`)
    /// onto the non-blocking worker queue. Returns `true` if handled as an SMS message.
    pub fn handle_guest_message(&self, msg_type: u16, payload: &[u8]) -> bool {
        let cmd = match msg_type {
            OB_CELL_SMS_TX => {
                let Some(tx) = ObCellSmsTx::from_bytes(payload) else {
                    return true;
                };
                GuestCmd::Tx(Box::new(tx))
            }
            OB_CELL_SMS_RX_ACK => {
                let Some(ack) = ObCellSmsRxAck::from_bytes(payload) else {
                    return true;
                };
                GuestCmd::RxAck(ack)
            }
            _ => return false,
        };
        if let Some(tx) = self.cmd_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            let _ = tx.try_send(cmd);
        }
        true
    }

    pub fn close(&self) {
        self.core.set_guest_enabled(false);
        self.core.set_guest_sink(None);
        drop(self.cmd_tx.lock().unwrap_or_else(PoisonError::into_inner).take());
        self.core.nack_pending_on_shutdown();
        let handles: Vec<JoinHandle<()>> =
            self.threads.lock().unwrap_or_else(PoisonError::into_inner).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for SmsBridge {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRadio {
        sent: Mutex<Vec<GsmSmsMessage>>,
        acks: Mutex<Vec<(bool, SmsAcknowledgeFailCause)>>,
        fail_empty_smsc: AtomicBool,
        smsc_resp: Mutex<String>,
        fail_all_nas: AtomicBool,
    }

    impl Default for MockRadio {
        fn default() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                acks: Mutex::new(Vec::new()),
                fail_empty_smsc: AtomicBool::new(false),
                smsc_resp: Mutex::new(String::new()),
                fail_all_nas: AtomicBool::new(false),
            }
        }
    }

    impl SmsRadioBackend for MockRadio {
        fn slot(&self) -> RadioSlot {
            RadioSlot::Slot1
        }

        fn send_sms(&self, message: &GsmSmsMessage, _timeout: Duration) -> Result<SendSmsResult, RadioClientError> {
            self.sent.lock().unwrap().push(message.clone());
            if self.fail_all_nas.load(Ordering::Relaxed) {
                return Err(RadioClientError::RadioError(2));
            }
            if self.fail_empty_smsc.load(Ordering::Relaxed) && message.smsc_pdu.is_empty() {
                return Err(RadioClientError::RadioError(1));
            }
            Ok(SendSmsResult { message_ref: 42, has_ack_pdu: true, error_code: 0 })
        }

        fn get_smsc_address(&self, _timeout: Duration) -> Result<String, RadioClientError> {
            Ok(self.smsc_resp.lock().unwrap().clone())
        }

        fn acknowledge_last_incoming_gsm_sms(
            &self,
            success: bool,
            cause: SmsAcknowledgeFailCause,
            _timeout: Duration,
        ) -> Result<(), RadioClientError> {
            self.acks.lock().unwrap().push((success, cause));
            Ok(())
        }
    }

    struct MockIms;
    impl ImsSmsSender for MockIms {
        fn send_ims_sms(&self, _slot: u8, _to: &str, _body: &str, mr: u8, _timeout: Duration) -> Result<i32, i32> {
            Ok(i32::from(mr))
        }
    }

    #[test]
    fn wire_struct_sizes_match_c_header() {
        assert_eq!(ObCellSmsTx::SIZE, 1676);
        assert_eq!(ObCellSmsTxResult::SIZE, 16);
        assert_eq!(ObCellSmsRx::SIZE, 1688);
        assert_eq!(ObCellSmsRxAck::SIZE, 8);

        let mut tx = ObCellSmsTx { seq: 9, addr_len: 5, body_len: 2, slot: 1, flags: 1, ..Default::default() };
        tx.addr[..5].copy_from_slice(b"+1555");
        tx.body[..2].copy_from_slice(b"Hi");
        let rt = ObCellSmsTx::from_bytes(&tx.to_bytes()).unwrap();
        assert_eq!(rt, tx);
        assert_eq!(rt.addr_str(), Some("+1555"));
        assert_eq!(rt.body_str(), Some("Hi"));
    }

    #[test]
    fn disabled_guest_immediately_nacks_with_memory_capacity_exceeded() {
        let radio = Arc::new(MockRadio::default());
        let core = SmsBridgeCore::new(Arc::clone(&radio) as Arc<dyn SmsRadioBackend>, None, false, None);
        let pdu: Vec<u8> = vec![
            0x07, 0x91, 0x51, 0x55, 0x55, 0x12, 0x34, 0xF0, 0x04, 0x0B, 0x91, 0x51, 0x55, 0x55, 0x98, 0x76, 0xF0, 0x00,
            0x00, 0x62, 0x21, 0x60, 0x12, 0x00, 0x00, 0x00, 0x05, 0xC8, 0x32, 0x9B, 0xFD, 0x06,
        ];
        assert!(core.process_incoming_pdu(&pdu).is_none());
        let acks = radio.acks.lock().unwrap();
        assert_eq!(*acks, vec![(false, SmsAcknowledgeFailCause::MemoryCapacityExceeded)]);
    }

    #[test]
    fn active_guest_forwards_rx_and_waits_for_ack_and_retries_smsc_and_ims() {
        let radio = Arc::new(MockRadio::default());
        radio.fail_empty_smsc.store(true, Ordering::Relaxed);
        *radio.smsc_resp.lock().unwrap() = "\"+12063130004\",145".into();

        type EmittedFrames = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let emitted: EmittedFrames = Arc::default();
        let emitted_cb = Arc::clone(&emitted);
        let sink: GuestSmsSink = Arc::new(move |t, p| {
            emitted_cb.lock().unwrap().push((t, p.to_vec()));
        });
        let core = SmsBridgeCore::new(
            Arc::clone(&radio) as Arc<dyn SmsRadioBackend>,
            Some(Arc::new(MockIms)),
            true,
            Some(sink),
        );

        // 1. Incoming PDU -> forwarded as OB_CELL_SMS_RX without ACKing yet; guest ACK triggers positive ACK.
        let pdu: Vec<u8> = vec![
            0x07, 0x91, 0x51, 0x55, 0x55, 0x12, 0x34, 0xF0, 0x04, 0x0B, 0x91, 0x51, 0x55, 0x55, 0x98, 0x76, 0xF0, 0x00,
            0x00, 0x62, 0x21, 0x60, 0x12, 0x00, 0x00, 0x00, 0x05, 0xC8, 0x32, 0x9B, 0xFD, 0x06,
        ];
        let rx = core.process_incoming_pdu(&pdu).unwrap();
        assert!(radio.acks.lock().unwrap().is_empty());
        assert_eq!(emitted.lock().unwrap()[0].0, OB_CELL_SMS_RX);

        core.handle_guest_rx_ack(&ObCellSmsRxAck { msg_id: rx.msg_id, ok: 1, cause: 0, reserved: 0 }).unwrap();
        assert_eq!(*radio.acks.lock().unwrap(), vec![(true, SmsAcknowledgeFailCause::UnspecifiedError)]);

        // 2. Outgoing TX with empty SMSC failure -> fetches SMSC & retries successfully over NAS.
        let mut tx = ObCellSmsTx { seq: 11, addr_len: 12, body_len: 5, slot: 1, flags: 0, ..Default::default() };
        tx.addr[..12].copy_from_slice(b"+15555589670");
        tx.body[..5].copy_from_slice(b"Hello");
        let res = core.handle_guest_tx(&tx);
        assert_eq!(res.ok, 1);
        assert_eq!(res.transport, OB_CELL_SMS_TRANSPORT_NAS);
        assert_eq!(radio.sent.lock().unwrap().len(), 2);
        assert_eq!(radio.sent.lock().unwrap()[1].smsc_pdu, "07912160130300F4");

        // 3. NAS failure -> falls back to IMS.
        radio.fail_all_nas.store(true, Ordering::Relaxed);
        tx.seq = 12;
        let res2 = core.handle_guest_tx(&tx);
        assert_eq!(res2.ok, 1);
        assert_eq!(res2.transport, OB_CELL_SMS_TRANSPORT_IMS);
    }
}
