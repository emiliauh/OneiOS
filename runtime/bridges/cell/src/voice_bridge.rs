// SPDX-License-Identifier: MIT
//! Host voice bridge orchestrator (`OB_CH_CELL = 9` voice & IMS wire protocol, VoLTE/VoNR IMS primary +
//! `IRadioVoice` CS fallback) and SMS-over-IMS hook for Stage 3 wiring.
//!
//! Wire contract (`OB_CH_CELL = 9`, little-endian fixed-size `#[repr(C)]` structs):
//! - `OB_CELL_VOICE_CMD = 8` (guest -> host): `ObCellVoiceCmd` (`76` bytes)
//! - `OB_CELL_VOICE_EVENT = 9` (host -> guest): `ObCellVoiceEvent` (`80` bytes)
//! - `OB_CELL_VOICE_IMS_STATUS = 10` (host -> guest): `ObCellVoiceImsStatus` (`80` bytes)
//!
//! Audio & Privacy Rules:
//! - `flags & 1` (`OB_CELL_VOICE_FLAG_SILENT_TEST`) enables silent/earpiece-safe test mode (`silent_test`),
//!   exchanging real SIP signaling + RTP silence/comfort-noise packets with zero loudspeaker output.
//! - Phone numbers / URIs (`addr` arrays) are redacted in `fmt::Debug` and zeroized when dropped.

use crate::ims::probe::ImsProbeResult;
use crate::ims::sip::{ImsCodec, ImsRegState, SipCallAction, SipCallPhase, SipIncomingEvent};
use crate::ims::{ImsEngine, ImsEngineError, ImsSmsSendResult};
use crate::iradio::{zeroize_string, RadioSlot};
use crate::iradio_voice::{CallState, DialInfo, SimAkaBackend, VoiceRadioBackend};
use std::collections::BTreeMap;
use std::fmt;
use std::mem::{offset_of, size_of};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---- OB_CH_CELL Voice Wire Constants & Fixed-Size Little-Endian Structs --------------------------------------------

pub const OB_CELL_VOICE_CMD: u16 = 8;
pub const OB_CELL_VOICE_EVENT: u16 = 9;
pub const OB_CELL_VOICE_IMS_STATUS: u16 = 10;

pub const OB_CELL_VOICE_OP_DIAL: u8 = 1;
pub const OB_CELL_VOICE_OP_ACCEPT: u8 = 2;
pub const OB_CELL_VOICE_OP_HANGUP: u8 = 3;
pub const OB_CELL_VOICE_OP_HOLD: u8 = 4;
pub const OB_CELL_VOICE_OP_RESUME: u8 = 5;
pub const OB_CELL_VOICE_OP_DTMF: u8 = 6;
pub const OB_CELL_VOICE_OP_MUTE: u8 = 7;
pub const OB_CELL_VOICE_OP_AUDIO_ROUTE: u8 = 8;
pub const OB_CELL_VOICE_OP_QUERY_CALLS: u8 = 9;
pub const OB_CELL_VOICE_OP_IMS_PROBE: u8 = 10;

pub const OB_CELL_VOICE_FLAG_SILENT_TEST: u8 = 1 << 0;
pub const OB_CELL_VOICE_FLAG_MUTED: u8 = 1 << 1;

pub const OB_CELL_CALL_ENDED: u8 = 0;
pub const OB_CELL_CALL_DIALING: u8 = 1;
pub const OB_CELL_CALL_ALERTING: u8 = 2;
pub const OB_CELL_CALL_INCOMING: u8 = 3;
pub const OB_CELL_CALL_ACTIVE: u8 = 4;
pub const OB_CELL_CALL_HOLDING: u8 = 5;
pub const OB_CELL_CALL_FAILED: u8 = 6;

pub const OB_CELL_DIR_OUT: u8 = 0;
pub const OB_CELL_DIR_IN: u8 = 1;

pub const OB_CELL_VOICE_TRANSPORT_NONE: u8 = 0;
pub const OB_CELL_VOICE_TRANSPORT_CS: u8 = 1;
pub const OB_CELL_VOICE_TRANSPORT_VOLTE_IMS: u8 = 2;

pub const OB_CELL_IMS_PROTO_VERSION: u32 = 1;
pub const OB_CELL_IMS_UNREGISTERED: u8 = 0;
pub const OB_CELL_IMS_REGISTERING: u8 = 1;
pub const OB_CELL_IMS_REGISTERED: u8 = 2;
pub const OB_CELL_IMS_FAILED: u8 = 3;

pub const OB_CELL_IMS_FLAG_PDN_UP: u32 = 1 << 0;
pub const OB_CELL_IMS_FLAG_IPSEC_READY: u32 = 1 << 1;
pub const OB_CELL_IMS_FLAG_VOLTE_CAPABLE: u32 = 1 << 2;
pub const OB_CELL_IMS_FLAG_SMS_OVER_IMS_CAPABLE: u32 = 1 << 3;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ObCellVoiceCmd {
    pub seq: u32,
    pub call_id: u32,
    pub op: u8,
    pub slot: u8,
    pub flags: u8,
    pub dtmf: u8,
    pub addr: [u8; 64],
}

impl Default for ObCellVoiceCmd {
    fn default() -> Self {
        Self { seq: 0, call_id: 0, op: 0, slot: 0, flags: 0, dtmf: 0, addr: [0u8; 64] }
    }
}

impl fmt::Debug for ObCellVoiceCmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObCellVoiceCmd")
            .field("seq", &self.seq)
            .field("call_id", &self.call_id)
            .field("op", &self.op)
            .field("slot", &self.slot)
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("has_dtmf", &(self.dtmf != 0))
            .field("addr_len", &cstr_len(&self.addr))
            .finish()
    }
}

impl ObCellVoiceCmd {
    pub const SIZE: usize = 76;

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.seq.to_le_bytes());
        b[4..8].copy_from_slice(&self.call_id.to_le_bytes());
        b[8] = self.op;
        b[9] = self.slot;
        b[10] = self.flags;
        b[11] = self.dtmf;
        b[12..76].copy_from_slice(&self.addr);
        b
    }

    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        let mut addr = [0u8; 64];
        addr.copy_from_slice(&b[12..76]);
        Some(Self {
            seq: u32::from_le_bytes(b[0..4].try_into().ok()?),
            call_id: u32::from_le_bytes(b[4..8].try_into().ok()?),
            op: b[8],
            slot: b[9],
            flags: b[10],
            dtmf: b[11],
            addr,
        })
    }

    pub fn is_silent_test(&self) -> bool {
        (self.flags & OB_CELL_VOICE_FLAG_SILENT_TEST) != 0
    }

    pub fn addr_str(&self) -> String {
        let len = cstr_len(&self.addr);
        String::from_utf8_lossy(&self.addr[..len]).into_owned()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ObCellVoiceEvent {
    pub seq: u32,
    pub call_id: u32,
    pub state: u8,
    pub direction: u8,
    pub transport: u8,
    pub cause: u8,
    pub sip_code: i32,
    pub addr: [u8; 64],
}

impl Default for ObCellVoiceEvent {
    fn default() -> Self {
        Self { seq: 0, call_id: 0, state: 0, direction: 0, transport: 0, cause: 0, sip_code: 0, addr: [0u8; 64] }
    }
}

impl fmt::Debug for ObCellVoiceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObCellVoiceEvent")
            .field("seq", &self.seq)
            .field("call_id", &self.call_id)
            .field("state", &self.state)
            .field("direction", &self.direction)
            .field("transport", &self.transport)
            .field("cause", &self.cause)
            .field("sip_code", &self.sip_code)
            .field("addr_len", &cstr_len(&self.addr))
            .finish()
    }
}

impl ObCellVoiceEvent {
    pub const SIZE: usize = 80;

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.seq.to_le_bytes());
        b[4..8].copy_from_slice(&self.call_id.to_le_bytes());
        b[8] = self.state;
        b[9] = self.direction;
        b[10] = self.transport;
        b[11] = self.cause;
        b[12..16].copy_from_slice(&self.sip_code.to_le_bytes());
        b[16..80].copy_from_slice(&self.addr);
        b
    }

    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        let mut addr = [0u8; 64];
        addr.copy_from_slice(&b[16..80]);
        Some(Self {
            seq: u32::from_le_bytes(b[0..4].try_into().ok()?),
            call_id: u32::from_le_bytes(b[4..8].try_into().ok()?),
            state: b[8],
            direction: b[9],
            transport: b[10],
            cause: b[11],
            sip_code: i32::from_le_bytes(b[12..16].try_into().ok()?),
            addr,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ObCellVoiceImsStatus {
    pub version: u32,
    pub flags: u32,
    pub reg_sip_code: i32,
    pub reg_state: u8,
    pub slot: u8,
    pub codec: u8,
    pub reserved: u8,
    pub pcscf: [u8; 64],
}

impl fmt::Debug for ObCellVoiceImsStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObCellVoiceImsStatus")
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:08x}", self.flags))
            .field("reg_sip_code", &self.reg_sip_code)
            .field("reg_state", &self.reg_state)
            .field("slot", &self.slot)
            .field("codec", &self.codec)
            .field("pcscf_len", &cstr_len(&self.pcscf))
            .finish()
    }
}

impl Default for ObCellVoiceImsStatus {
    fn default() -> Self {
        Self {
            version: OB_CELL_IMS_PROTO_VERSION,
            flags: 0,
            reg_sip_code: 0,
            reg_state: OB_CELL_IMS_UNREGISTERED,
            slot: 1,
            codec: 0,
            reserved: 0,
            pcscf: [0u8; 64],
        }
    }
}

impl ObCellVoiceImsStatus {
    pub const SIZE: usize = 80;

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..12].copy_from_slice(&self.reg_sip_code.to_le_bytes());
        b[12] = self.reg_state;
        b[13] = self.slot;
        b[14] = self.codec;
        b[15] = self.reserved;
        b[16..80].copy_from_slice(&self.pcscf);
        b
    }

    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        let mut pcscf = [0u8; 64];
        pcscf.copy_from_slice(&b[16..80]);
        Some(Self {
            version: u32::from_le_bytes(b[0..4].try_into().ok()?),
            flags: u32::from_le_bytes(b[4..8].try_into().ok()?),
            reg_sip_code: i32::from_le_bytes(b[8..12].try_into().ok()?),
            reg_state: b[12],
            slot: b[13],
            codec: b[14],
            reserved: b[15],
            pcscf,
        })
    }
}

// Compile-time ABI layout verification against the wire contract
const _: () = {
    assert!(size_of::<ObCellVoiceCmd>() == 76);
    assert!(offset_of!(ObCellVoiceCmd, seq) == 0);
    assert!(offset_of!(ObCellVoiceCmd, call_id) == 4);
    assert!(offset_of!(ObCellVoiceCmd, op) == 8);
    assert!(offset_of!(ObCellVoiceCmd, slot) == 9);
    assert!(offset_of!(ObCellVoiceCmd, flags) == 10);
    assert!(offset_of!(ObCellVoiceCmd, dtmf) == 11);
    assert!(offset_of!(ObCellVoiceCmd, addr) == 12);

    assert!(size_of::<ObCellVoiceEvent>() == 80);
    assert!(offset_of!(ObCellVoiceEvent, seq) == 0);
    assert!(offset_of!(ObCellVoiceEvent, call_id) == 4);
    assert!(offset_of!(ObCellVoiceEvent, state) == 8);
    assert!(offset_of!(ObCellVoiceEvent, direction) == 9);
    assert!(offset_of!(ObCellVoiceEvent, transport) == 10);
    assert!(offset_of!(ObCellVoiceEvent, cause) == 11);
    assert!(offset_of!(ObCellVoiceEvent, sip_code) == 12);
    assert!(offset_of!(ObCellVoiceEvent, addr) == 16);

    assert!(size_of::<ObCellVoiceImsStatus>() == 80);
    assert!(offset_of!(ObCellVoiceImsStatus, version) == 0);
    assert!(offset_of!(ObCellVoiceImsStatus, flags) == 4);
    assert!(offset_of!(ObCellVoiceImsStatus, reg_sip_code) == 8);
    assert!(offset_of!(ObCellVoiceImsStatus, reg_state) == 12);
    assert!(offset_of!(ObCellVoiceImsStatus, slot) == 13);
    assert!(offset_of!(ObCellVoiceImsStatus, codec) == 14);
    assert!(offset_of!(ObCellVoiceImsStatus, reserved) == 15);
    assert!(offset_of!(ObCellVoiceImsStatus, pcscf) == 16);
};

fn cstr_len(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

fn copy_cstr_64(src: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    let bytes = src.as_bytes();
    let n = bytes.len().min(63);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn scrub_dial_addr(raw: &str) -> String {
    raw.trim()
        .strip_prefix("tel:")
        .unwrap_or(raw.trim())
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || matches!(c, '+' | '*' | '#' | '@' | '.' | ':' | '-' | '_'))
        .take(63)
        .collect()
}

// ---- Voice Bridge Orchestrator ------------------------------------------------------------------------------------

pub type BridgeEventSink = Arc<dyn Fn(u16, Vec<u8>) + Send + Sync>;

#[derive(Clone)]
struct BridgeCall {
    call_id: u32,
    cs_index: Option<i32>,
    state: u8,
    direction: u8,
    transport: u8,
    sip_code: i32,
    silent_test: bool,
    muted: bool,
    addr: String,
}

impl Drop for BridgeCall {
    fn drop(&mut self) {
        zeroize_string(&mut self.addr);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoiceBridgeRxEffect {
    None,
    SmsOverIms { rp_data: Vec<u8> },
}

/// Host voice orchestrator preferring VoLTE/VoNR IMS (`transport=2`) with clean fallback to `IRadioVoice` CS (`transport=1`).
pub struct VoiceBridge {
    pub slot: RadioSlot,
    pub ims: ImsEngine,
    voice_radio: Option<Box<dyn VoiceRadioBackend>>,
    calls: BTreeMap<u32, BridgeCall>,
    next_call_id: u32,
    event_seq: u32,
    pub audio_route: u8,
    pub rtp_base_port: u16,
    sink: Option<BridgeEventSink>,
}

impl fmt::Debug for VoiceBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoiceBridge")
            .field("slot", &self.slot)
            .field("ims", &self.ims)
            .field("has_cs_radio", &self.voice_radio.is_some())
            .field("active_calls", &self.calls.len())
            .field("audio_route", &self.audio_route)
            .finish()
    }
}

impl VoiceBridge {
    pub fn new(slot: RadioSlot) -> Self {
        Self {
            slot,
            ims: ImsEngine::new(),
            voice_radio: None,
            calls: BTreeMap::new(),
            next_call_id: 1,
            event_seq: 1,
            audio_route: 0,
            rtp_base_port: 40000,
            sink: None,
        }
    }

    pub fn set_voice_radio(&mut self, radio: Option<Box<dyn VoiceRadioBackend>>) {
        self.voice_radio = radio;
    }

    pub fn set_event_sink(&mut self, sink: Option<BridgeEventSink>) {
        self.sink = sink;
    }

    /// Updates the cell identity metadata used by `ImsEngine` (`P-Access-Network-Info`) without logging PII.
    pub fn set_cell_identity(&mut self, plmn: Option<&str>, tac: Option<u32>, cell_id: Option<u64>) {
        self.ims.set_cell_identity(plmn, tac, cell_id);
    }

    /// Extracts the registered subscriber MSISDN from IMS `P-Associated-URI` headers as a redacted wrapper.
    pub fn associated_msisdn(&self) -> Option<crate::client::RedactedMsisdn> {
        self.ims.ua.as_ref().and_then(|u| crate::client::extract_msisdn_from_pau(&u.associated_uris))
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.event_seq;
        self.event_seq = self.event_seq.wrapping_add(1);
        s
    }

    fn emit_event(&mut self, ev: &ObCellVoiceEvent) {
        if let Some(sink) = &self.sink {
            sink(OB_CELL_VOICE_EVENT, ev.to_le_bytes().to_vec());
        }
    }

    pub fn ims_status_snapshot(&self) -> ObCellVoiceImsStatus {
        let reg_state = match self.ims.reg_state() {
            ImsRegState::Unregistered => OB_CELL_IMS_UNREGISTERED,
            ImsRegState::Registering => OB_CELL_IMS_REGISTERING,
            ImsRegState::Registered => OB_CELL_IMS_REGISTERED,
            ImsRegState::Failed => OB_CELL_IMS_FAILED,
        };
        let codec = match self.ims.active_codec() {
            ImsCodec::AmrWb => 1,
            ImsCodec::Amr => 2,
            ImsCodec::Pcmu => 3,
            ImsCodec::None => 0,
        };
        let pcscf = self.ims.pcscf_display().unwrap_or_default();
        ObCellVoiceImsStatus {
            version: OB_CELL_IMS_PROTO_VERSION,
            flags: self.ims.status_flags(),
            reg_sip_code: self.ims.last_reg_code(),
            reg_state,
            slot: self.slot.number(),
            codec,
            reserved: 0,
            pcscf: copy_cstr_64(&pcscf),
        }
    }

    pub fn emit_ims_status(&self) {
        if let Some(sink) = &self.sink {
            sink(OB_CELL_VOICE_IMS_STATUS, self.ims_status_snapshot().to_le_bytes().to_vec());
        }
    }

    /// Probes & registers IMS using a prepared [`ImsProbeResult`] and [`SimAkaBackend`].
    pub fn start_ims_registration(
        &mut self,
        probe: ImsProbeResult,
        sim_aka: &dyn SimAkaBackend,
        timeout: Duration,
    ) -> Result<i32, ImsEngineError> {
        let id = match probe.isim_identity.clone() {
            Some(id) => id,
            None => sim_aka.resolve_ims_identity(timeout).map_err(|_| ImsEngineError::NoIdentity)?,
        };
        self.ims.configure(probe, id, None)?;
        let code = self.ims.register_live(sim_aka, timeout);
        self.emit_ims_status();
        code
    }

    /// Handles a raw `OB_CH_CELL` voice message (`OB_CELL_VOICE_CMD`).
    pub fn handle_wire_command(&mut self, msg_kind: u16, payload: &[u8]) -> Option<ObCellVoiceEvent> {
        if msg_kind != OB_CELL_VOICE_CMD {
            return None;
        }
        let cmd = ObCellVoiceCmd::from_le_bytes(payload)?;
        self.handle_command(&cmd)
    }

    /// Executes one decoded [`ObCellVoiceCmd`], preferring VoLTE/VoNR IMS and falling back to CS `IRadioVoice`.
    pub fn handle_command(&mut self, cmd: &ObCellVoiceCmd) -> Option<ObCellVoiceEvent> {
        let timeout = Duration::from_secs(5);
        match cmd.op {
            OB_CELL_VOICE_OP_DIAL => Some(self.cmd_dial(cmd, timeout)),
            OB_CELL_VOICE_OP_ACCEPT => self.cmd_accept(cmd, timeout),
            OB_CELL_VOICE_OP_HANGUP => self.cmd_hangup(cmd, timeout),
            OB_CELL_VOICE_OP_HOLD => self.cmd_hold(cmd.call_id, true, timeout),
            OB_CELL_VOICE_OP_RESUME => self.cmd_hold(cmd.call_id, false, timeout),
            OB_CELL_VOICE_OP_DTMF => {
                self.cmd_dtmf(cmd.call_id, cmd.dtmf, timeout);
                None
            }
            OB_CELL_VOICE_OP_MUTE => {
                let muted = cmd.dtmf != 0 || (cmd.flags & OB_CELL_VOICE_FLAG_MUTED) != 0;
                self.cmd_mute(cmd.call_id, muted, timeout);
                None
            }
            OB_CELL_VOICE_OP_AUDIO_ROUTE => {
                let any_silent = cmd.is_silent_test() || self.calls.values().any(|c| c.silent_test);
                if !any_silent {
                    self.audio_route = cmd.dtmf;
                    if let Some(hook) = &self.ims.audio_hook {
                        hook.set_route(self.audio_route);
                    }
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: voice: audio_route={}", self.audio_route),
                    );
                }
                None
            }
            OB_CELL_VOICE_OP_QUERY_CALLS => {
                self.sync_cs_calls(timeout);
                let snapshots: Vec<ObCellVoiceEvent> = self
                    .calls
                    .values()
                    .map(|c| ObCellVoiceEvent {
                        seq: 0,
                        call_id: c.call_id,
                        state: c.state,
                        direction: c.direction,
                        transport: c.transport,
                        cause: 0,
                        sip_code: c.sip_code,
                        addr: copy_cstr_64(&c.addr),
                    })
                    .collect();
                for mut ev in snapshots {
                    ev.seq = self.next_seq();
                    self.emit_event(&ev);
                }
                self.emit_ims_status();
                None
            }
            OB_CELL_VOICE_OP_IMS_PROBE => {
                self.emit_ims_status();
                None
            }
            _ => None,
        }
    }

    fn cmd_dial(&mut self, cmd: &ObCellVoiceCmd, timeout: Duration) -> ObCellVoiceEvent {
        let mut raw_addr = cmd.addr_str();
        let clean_addr = scrub_dial_addr(&raw_addr);
        zeroize_string(&mut raw_addr);

        let call_id = if cmd.call_id != 0 {
            cmd.call_id
        } else {
            let id = self.next_call_id;
            self.next_call_id += 1;
            id
        };
        let silent = cmd.is_silent_test() || self.ims.silent_test_default;
        let rtp_port = self.rtp_base_port + ((call_id as u16 & 0x3f) * 2);

        if clean_addr.is_empty() {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: voice: dial call={call_id} transport=none addr_len=0 silent={}", u8::from(silent)),
            );
            let ev = ObCellVoiceEvent {
                seq: self.next_seq(),
                call_id,
                state: OB_CELL_CALL_FAILED,
                direction: OB_CELL_DIR_OUT,
                transport: OB_CELL_VOICE_TRANSPORT_NONE,
                cause: 1,
                sip_code: 400,
                addr: [0u8; 64],
            };
            self.emit_event(&ev);
            return ev;
        }

        // Prefer VoLTE/VoNR IMS when registered.
        if self.ims.reg_state() == ImsRegState::Registered {
            match self.ims.dial(call_id, &clean_addr, rtp_port, silent) {
                Ok(()) => {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!(
                            "cell: voice: dial call={call_id} transport=ims addr_len={} silent={}",
                            clean_addr.len(),
                            u8::from(silent)
                        ),
                    );
                    self.calls.insert(
                        call_id,
                        BridgeCall {
                            call_id,
                            cs_index: None,
                            state: OB_CELL_CALL_DIALING,
                            direction: OB_CELL_DIR_OUT,
                            transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                            sip_code: 0,
                            silent_test: silent,
                            muted: false,
                            addr: clean_addr.clone(),
                        },
                    );
                    let ev = ObCellVoiceEvent {
                        seq: self.next_seq(),
                        call_id,
                        state: OB_CELL_CALL_DIALING,
                        direction: OB_CELL_DIR_OUT,
                        transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                        cause: 0,
                        sip_code: 0,
                        addr: copy_cstr_64(&clean_addr),
                    };
                    self.emit_event(&ev);
                    return ev;
                }
                Err(e) => {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: voice: ims dial call={call_id} failed ({e}); checking CS fallback"),
                    );
                }
            }
        }

        if let Some(radio) = &self.voice_radio {
            let dial = DialInfo { address: clean_addr.clone(), clir: 0, uus_info: Vec::new() };
            if radio.dial(&dial, timeout).is_ok() {
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    &format!(
                        "cell: voice: dial call={call_id} transport=cs addr_len={} silent={}",
                        clean_addr.len(),
                        u8::from(silent)
                    ),
                );
                self.calls.insert(
                    call_id,
                    BridgeCall {
                        call_id,
                        cs_index: Some(1),
                        state: OB_CELL_CALL_DIALING,
                        direction: OB_CELL_DIR_OUT,
                        transport: OB_CELL_VOICE_TRANSPORT_CS,
                        sip_code: 0,
                        silent_test: silent,
                        muted: false,
                        addr: clean_addr.clone(),
                    },
                );
                let ev = ObCellVoiceEvent {
                    seq: self.next_seq(),
                    call_id,
                    state: OB_CELL_CALL_DIALING,
                    direction: OB_CELL_DIR_OUT,
                    transport: OB_CELL_VOICE_TRANSPORT_CS,
                    cause: 0,
                    sip_code: 0,
                    addr: copy_cstr_64(&clean_addr),
                };
                self.emit_event(&ev);
                return ev;
            }
        }

        onebridges::log::log(
            onebridges::log::Level::Info,
            &format!(
                "cell: voice: dial call={call_id} transport=none addr_len={} silent={} failed",
                clean_addr.len(),
                u8::from(silent)
            ),
        );

        let ev = ObCellVoiceEvent {
            seq: self.next_seq(),
            call_id,
            state: OB_CELL_CALL_FAILED,
            direction: OB_CELL_DIR_OUT,
            transport: OB_CELL_VOICE_TRANSPORT_NONE,
            cause: 2,
            sip_code: 503,
            addr: copy_cstr_64(&clean_addr),
        };
        self.emit_event(&ev);
        ev
    }

    fn cmd_accept(&mut self, cmd: &ObCellVoiceCmd, timeout: Duration) -> Option<ObCellVoiceEvent> {
        let silent = cmd.is_silent_test() || self.ims.silent_test_default;
        let target_id = if cmd.call_id != 0 {
            cmd.call_id
        } else {
            *self.calls.iter().find(|(_, c)| c.state == OB_CELL_CALL_INCOMING).map(|(id, _)| id)?
        };
        let rtp_port = self.rtp_base_port + ((target_id as u16 & 0x3f) * 2);
        let call = self.calls.get_mut(&target_id)?;
        call.silent_test |= silent;
        let transport = call.transport;
        let ok = if transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS {
            self.ims.accept_call(target_id, rtp_port, call.silent_test).is_ok()
        } else if let Some(radio) = &self.voice_radio {
            radio.accept_call(timeout).is_ok()
        } else {
            false
        };
        if !ok {
            return None;
        }
        call.state = OB_CELL_CALL_ACTIVE;
        let addr_arr = copy_cstr_64(&call.addr);
        let direction = call.direction;
        let ev = ObCellVoiceEvent {
            seq: self.next_seq(),
            call_id: target_id,
            state: OB_CELL_CALL_ACTIVE,
            direction,
            transport,
            cause: 0,
            sip_code: 200,
            addr: addr_arr,
        };
        self.emit_event(&ev);
        self.sync_voice_audio_state();
        Some(ev)
    }

    fn cmd_hangup(&mut self, cmd: &ObCellVoiceCmd, timeout: Duration) -> Option<ObCellVoiceEvent> {
        let target_id = if cmd.call_id != 0 { cmd.call_id } else { *self.calls.keys().next()? };
        let call = self.calls.remove(&target_id)?;
        if call.transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS {
            let _ = self.ims.hangup(target_id);
        } else if let Some(radio) = &self.voice_radio {
            let idx = call.cs_index.unwrap_or(1);
            let _ = radio.hangup(idx, timeout);
        }
        let ev = ObCellVoiceEvent {
            seq: self.next_seq(),
            call_id: target_id,
            state: OB_CELL_CALL_ENDED,
            direction: call.direction,
            transport: call.transport,
            cause: 0,
            sip_code: 200,
            addr: copy_cstr_64(&call.addr),
        };
        self.emit_event(&ev);
        self.sync_voice_audio_state();
        Some(ev)
    }

    fn cmd_hold(&mut self, call_id: u32, hold: bool, timeout: Duration) -> Option<ObCellVoiceEvent> {
        let rtp_port = self.rtp_base_port + ((call_id as u16 & 0x3f) * 2);
        let (transport, direction, addr_arr) = {
            let call = self.calls.get(&call_id)?;
            (call.transport, call.direction, copy_cstr_64(&call.addr))
        };
        let ok = if transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS {
            self.ims.set_hold(call_id, hold, rtp_port).is_ok()
        } else if let Some(radio) = &self.voice_radio {
            radio.switch_waiting_or_holding_and_active(timeout).is_ok()
        } else {
            false
        };
        if !ok {
            return None;
        }
        let next_state = if hold { OB_CELL_CALL_HOLDING } else { OB_CELL_CALL_ACTIVE };
        if let Some(call) = self.calls.get_mut(&call_id) {
            call.state = next_state;
        }
        let ev = ObCellVoiceEvent {
            seq: self.next_seq(),
            call_id,
            state: next_state,
            direction,
            transport,
            cause: 0,
            sip_code: 200,
            addr: addr_arr,
        };
        self.emit_event(&ev);
        Some(ev)
    }

    fn cmd_dtmf(&mut self, call_id: u32, dtmf_byte: u8, timeout: Duration) {
        let ch = dtmf_byte as char;
        if let Some(call) = self.calls.get(&call_id) {
            if call.transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS {
                self.ims.send_dtmf(call_id, ch);
            } else if let Some(radio) = &self.voice_radio {
                let _ = radio.send_dtmf(ch, timeout);
            }
        }
    }

    fn cmd_mute(&mut self, call_id: u32, muted: bool, timeout: Duration) {
        if let Some(call) = self.calls.get_mut(&call_id) {
            call.muted = muted;
            if call.transport == OB_CELL_VOICE_TRANSPORT_VOLTE_IMS {
                self.ims.set_mute(call_id, muted);
            } else if let Some(radio) = &self.voice_radio {
                let _ = radio.set_mute(muted, timeout);
            }
        }
    }

    fn sync_voice_audio_state(&self) {
        let Some(hook) = &self.ims.audio_hook else {
            return;
        };
        let active_codec = self
            .ims
            .rtp_sessions
            .iter()
            .filter(|(cid, sess)| {
                !sess.silent_test && sess.remote_addr.is_some() && self.calls.get(cid).is_some_and(|c| !c.silent_test)
            })
            .map(|(_, sess)| sess.codec)
            .next();
        if let Some(codec) = active_codec {
            hook.start_voice(codec, self.audio_route);
        } else {
            hook.stop_voice();
        }
    }

    fn apply_call_actions(&mut self, actions: Vec<SipCallAction>) {
        for act in actions {
            if let SipCallAction::StateChanged { call_id, phase, sip_code, .. } = act {
                let next_state = match phase {
                    SipCallPhase::Dialing => OB_CELL_CALL_DIALING,
                    SipCallPhase::Alerting => OB_CELL_CALL_ALERTING,
                    SipCallPhase::Incoming => OB_CELL_CALL_INCOMING,
                    SipCallPhase::Active => OB_CELL_CALL_ACTIVE,
                    SipCallPhase::Holding => OB_CELL_CALL_HOLDING,
                    SipCallPhase::Ended => OB_CELL_CALL_ENDED,
                    SipCallPhase::Failed => OB_CELL_CALL_FAILED,
                };
                let (direction, addr_arr) = if let Some(c) = self.calls.get_mut(&call_id) {
                    c.state = next_state;
                    c.sip_code = sip_code;
                    (c.direction, copy_cstr_64(&c.addr))
                } else {
                    (OB_CELL_DIR_OUT, [0u8; 64])
                };
                if matches!(next_state, OB_CELL_CALL_ENDED | OB_CELL_CALL_FAILED) {
                    self.calls.remove(&call_id);
                }
                let ev = ObCellVoiceEvent {
                    seq: self.next_seq(),
                    call_id,
                    state: next_state,
                    direction,
                    transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                    cause: if next_state == OB_CELL_CALL_FAILED { 1 } else { 0 },
                    sip_code,
                    addr: addr_arr,
                };
                self.emit_event(&ev);
            }
        }
        self.sync_voice_audio_state();
    }

    pub fn has_active_rtp(&self) -> bool {
        !self.ims.rtp_sessions.is_empty()
    }

    pub fn has_cs_calls(&self) -> bool {
        self.calls.values().any(|c| c.transport == OB_CELL_VOICE_TRANSPORT_CS)
    }

    /// Drives one 20 ms RTP media tick (RX poll + jitter playout + TX frame) across active sessions.
    pub fn step_rtp_20ms(&mut self) -> (u64, u64) {
        let mut audio_state_changed = false;
        let orphan_cids: Vec<u32> =
            self.ims.rtp_sessions.keys().copied().filter(|cid| !self.calls.contains_key(cid)).collect();
        for cid in orphan_cids {
            if let Some(sess) = self.ims.rtp_sessions.remove(&cid) {
                sess.send_rtcp_bye();
                audio_state_changed = true;
            }
        }
        for sess in self.ims.rtp_sessions.values_mut() {
            let had_remote = sess.remote_addr.is_some();
            let prev_codec = sess.codec;
            let _ = sess.poll_rx();
            if (!had_remote && sess.remote_addr.is_some()) || sess.codec != prev_codec {
                audio_state_changed = true;
            }
        }
        if audio_state_changed {
            self.sync_voice_audio_state();
        }
        let mut tx_total = 0u64;
        let mut rx_total = 0u64;
        for sess in self.ims.rtp_sessions.values_mut() {
            let _ = sess.step_rx_playout();
            if sess.remote_addr.is_some() {
                let _ = sess.step_tx_frame();
            }
            tx_total = tx_total.saturating_add(sess.tx_packets);
            rx_total = rx_total.saturating_add(sess.rx_packets);
        }
        (tx_total, rx_total)
    }

    /// Drives SIP transaction timers (RFC 3261 Timer A/B) and periodic `REGISTER` refresh.
    pub fn tick_timers(&mut self, now: Instant) {
        let actions = self.ims.tick_timers(now);
        if !actions.is_empty() {
            self.apply_call_actions(actions);
        }
        if let Err(e) = self.ims.maybe_refresh_register(now) {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: periodic REGISTER refresh failed: {e}"),
            );
        }
    }

    /// Feeds incoming SIP bytes from the IMS transport and emits corresponding [`ObCellVoiceEvent`] updates.
    pub fn on_sip_rx(&mut self, bytes: &[u8]) -> Result<VoiceBridgeRxEffect, ImsEngineError> {
        let (actions, incoming) = self.ims.handle_sip_bytes(bytes)?;
        if self.ims.take_reg_status_dirty() {
            self.emit_ims_status();
        }
        self.apply_call_actions(actions);

        if let Some(ev) = incoming {
            match ev {
                SipIncomingEvent::IncomingCall { call_id, remote_uri, .. } => {
                    self.calls.insert(
                        call_id,
                        BridgeCall {
                            call_id,
                            cs_index: None,
                            state: OB_CELL_CALL_INCOMING,
                            direction: OB_CELL_DIR_IN,
                            transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                            sip_code: 180,
                            silent_test: self.ims.silent_test_default,
                            muted: false,
                            addr: remote_uri.clone(),
                        },
                    );
                    let wire_ev = ObCellVoiceEvent {
                        seq: self.next_seq(),
                        call_id,
                        state: OB_CELL_CALL_INCOMING,
                        direction: OB_CELL_DIR_IN,
                        transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                        cause: 0,
                        sip_code: 180,
                        addr: copy_cstr_64(&remote_uri),
                    };
                    self.emit_event(&wire_ev);
                }
                SipIncomingEvent::RemoteEnded { call_id } => {
                    let removed = self.calls.remove(&call_id);
                    let addr_arr = removed.as_ref().map_or([0u8; 64], |c| copy_cstr_64(&c.addr));
                    let direction = removed.as_ref().map_or(OB_CELL_DIR_OUT, |c| c.direction);
                    let wire_ev = ObCellVoiceEvent {
                        seq: self.next_seq(),
                        call_id,
                        state: OB_CELL_CALL_ENDED,
                        direction,
                        transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                        cause: 0,
                        sip_code: 200,
                        addr: addr_arr,
                    };
                    self.emit_event(&wire_ev);
                    self.sync_voice_audio_state();
                }
                SipIncomingEvent::SmsReceived { rp_data } => {
                    return Ok(VoiceBridgeRxEffect::SmsOverIms { rp_data });
                }
            }
        }
        Ok(VoiceBridgeRxEffect::None)
    }

    /// Synchronizes `IRadioVoice.getCurrentCalls` CS call transitions onto `OB_CELL_VOICE_EVENT`.
    pub fn sync_cs_calls(&mut self, timeout: Duration) {
        let Some(radio) = &self.voice_radio else {
            return;
        };
        let Ok(list) = radio.get_current_calls(timeout) else {
            return;
        };

        let mut seen_indices = Vec::new();
        for rc in list {
            seen_indices.push(rc.index);
            let mapped_state = match rc.state {
                CallState::Active => OB_CELL_CALL_ACTIVE,
                CallState::Holding => OB_CELL_CALL_HOLDING,
                CallState::Dialing => OB_CELL_CALL_DIALING,
                CallState::Alerting => OB_CELL_CALL_ALERTING,
                CallState::Incoming | CallState::Waiting => OB_CELL_CALL_INCOMING,
                _ => OB_CELL_CALL_ENDED,
            };
            let existing_id = self
                .calls
                .values()
                .find(|c| c.transport == OB_CELL_VOICE_TRANSPORT_CS && c.cs_index == Some(rc.index))
                .map(|c| c.call_id);

            let (cid, changed) = if let Some(id) = existing_id {
                let c = self.calls.get_mut(&id).expect("existing call");
                let chg = c.state != mapped_state;
                c.state = mapped_state;
                if c.addr.is_empty() && !rc.number.is_empty() {
                    c.addr = rc.number.clone();
                }
                (id, chg)
            } else {
                let id = self.next_call_id;
                self.next_call_id += 1;
                self.calls.insert(
                    id,
                    BridgeCall {
                        call_id: id,
                        cs_index: Some(rc.index),
                        state: mapped_state,
                        direction: if rc.is_mt { OB_CELL_DIR_IN } else { OB_CELL_DIR_OUT },
                        transport: OB_CELL_VOICE_TRANSPORT_CS,
                        sip_code: 0,
                        silent_test: self.ims.silent_test_default,
                        muted: false,
                        addr: rc.number.clone(),
                    },
                );
                (id, true)
            };

            if changed {
                let (state, direction, addr_arr) = {
                    let c = &self.calls[&cid];
                    (c.state, c.direction, copy_cstr_64(&c.addr))
                };
                let ev = ObCellVoiceEvent {
                    seq: self.next_seq(),
                    call_id: cid,
                    state,
                    direction,
                    transport: OB_CELL_VOICE_TRANSPORT_CS,
                    cause: 0,
                    sip_code: 0,
                    addr: addr_arr,
                };
                self.emit_event(&ev);
            }
        }

        // Emit ENDED for any CS calls no longer in getCurrentCalls
        let ended_ids: Vec<u32> = self
            .calls
            .values()
            .filter(|c| {
                c.transport == OB_CELL_VOICE_TRANSPORT_CS && c.cs_index.is_some_and(|idx| !seen_indices.contains(&idx))
            })
            .map(|c| c.call_id)
            .collect();
        for id in ended_ids {
            if let Some(c) = self.calls.remove(&id) {
                let ev = ObCellVoiceEvent {
                    seq: self.next_seq(),
                    call_id: id,
                    state: OB_CELL_CALL_ENDED,
                    direction: c.direction,
                    transport: OB_CELL_VOICE_TRANSPORT_CS,
                    cause: 0,
                    sip_code: 0,
                    addr: copy_cstr_64(&c.addr),
                };
                self.emit_event(&ev);
            }
        }
    }

    /// Exposes VoLTE/IMS `SIP MESSAGE` (`application/vnd.3gpp.sms`) sending for Stage 3 SMS bridge integration.
    pub fn send_ims_sms_pdu(
        &mut self,
        smsc: &str,
        rp_mr: u8,
        dest_addr: &str,
        tpdu: &[u8],
        timeout: Duration,
    ) -> Result<ImsSmsSendResult, ImsEngineError> {
        self.ims.send_ims_sms_pdu(smsc, rp_mr, dest_addr, tpdu, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::RadioClientError;
    use crate::ims::rtp::RtpAudioHook;
    use crate::ims::sip::SipMessage;
    use crate::ims::xfrm::{IpsecPolicySpec, IpsecSaSpec, XfrmBackend};
    use crate::ims::SipTransport;
    use crate::iradio_voice::{base64_encode, IsimIdentity, RadioCall, SimAuthKeys, SimAuthResult};
    use std::collections::VecDeque;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct MockSip {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        rx: VecDeque<(Vec<u8>, SocketAddr)>,
    }
    impl SipTransport for MockSip {
        fn send_to(&mut self, bytes: &[u8], _remote: SocketAddr) -> Result<(), String> {
            self.sent.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn recv_from(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
            let Some((m, a)) = self.rx.pop_front() else {
                return Ok(None);
            };
            let n = m.len().min(buf.len());
            buf[..n].copy_from_slice(&m[..n]);
            Ok(Some((n, a)))
        }
    }

    type SharedRxQueue = Arc<Mutex<VecDeque<(Vec<u8>, SocketAddr)>>>;

    struct SharedVoiceSip {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        rx: SharedRxQueue,
    }
    impl SipTransport for SharedVoiceSip {
        fn send_to(&mut self, bytes: &[u8], _remote: SocketAddr) -> Result<(), String> {
            self.sent.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn recv_from(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
            let Some((m, a)) = self.rx.lock().unwrap().pop_front() else {
                return Ok(None);
            };
            let n = m.len().min(buf.len());
            buf[..n].copy_from_slice(&m[..n]);
            Ok(Some((n, a)))
        }
    }

    struct MockXfrm;
    impl XfrmBackend for MockXfrm {
        fn add_sa(&self, _: &IpsecSaSpec) -> Result<(), i32> {
            Ok(())
        }
        fn del_sa(&self, _: IpAddr, _: u32) -> Result<(), i32> {
            Ok(())
        }
        fn add_policy(&self, _: &IpsecPolicySpec) -> Result<(), i32> {
            Ok(())
        }
        fn del_policy(&self, _: &IpsecPolicySpec) -> Result<(), i32> {
            Ok(())
        }
    }

    struct MockSim;
    impl SimAkaBackend for MockSim {
        fn resolve_ims_identity(&self, _: Duration) -> Result<IsimIdentity, RadioClientError> {
            Ok(IsimIdentity {
                impi: "310280111222333@ims.mnc280.mcc310.3gppnetwork.org".into(),
                domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
                impu: vec!["sip:310280111222333@ims.mnc280.mcc310.3gppnetwork.org".into()],
                from_isim: true,
            })
        }
        fn authenticate_aka(&self, _: &[u8; 16], _: &[u8; 16], _: Duration) -> Result<SimAuthResult, RadioClientError> {
            Ok(SimAuthResult::Success(SimAuthKeys { res: vec![1; 8], ck: vec![2; 16], ik: vec![3; 16], kc: None }))
        }
    }

    #[derive(Default)]
    struct MockVoiceRadio {
        calls: Mutex<Vec<RadioCall>>,
        ops: Mutex<Vec<String>>,
    }
    impl VoiceRadioBackend for MockVoiceRadio {
        fn dial(&self, dial: &DialInfo, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push(format!("dial:{}", dial.address.len()));
            let mut rc = RadioCall::default();
            rc.state = CallState::Dialing;
            rc.index = 1;
            rc.is_voice = true;
            rc.number = dial.address.clone();
            self.calls.lock().unwrap().push(rc);
            Ok(())
        }
        fn accept_call(&self, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push("accept".into());
            Ok(())
        }
        fn hangup(&self, idx: i32, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push(format!("hangup:{idx}"));
            self.calls.lock().unwrap().clear();
            Ok(())
        }
        fn get_current_calls(&self, _: Duration) -> Result<Vec<RadioCall>, RadioClientError> {
            Ok(self.calls.lock().unwrap().clone())
        }
        fn send_dtmf(&self, digit: char, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push(format!("dtmf:{digit}"));
            Ok(())
        }
        fn set_mute(&self, muted: bool, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push(format!("mute:{muted}"));
            Ok(())
        }
        fn switch_waiting_or_holding_and_active(&self, _: Duration) -> Result<(), RadioClientError> {
            self.ops.lock().unwrap().push("hold_swap".into());
            Ok(())
        }
    }

    struct SpyHook(AtomicUsize);
    impl RtpAudioHook for SpyHook {
        fn on_rx_pcm(&self, _: &[i16], _: u32) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn read_tx_pcm(&self, out: &mut [i16], _: u32) -> usize {
            out.fill(42);
            out.len()
        }
    }

    #[test]
    fn wire_struct_sizes_and_privacy_redaction() {
        let cmd = ObCellVoiceCmd {
            seq: 1,
            call_id: 9,
            op: OB_CELL_VOICE_OP_DIAL,
            slot: 1,
            flags: OB_CELL_VOICE_FLAG_SILENT_TEST,
            dtmf: 0,
            addr: copy_cstr_64("+15551234567"),
        };
        let bytes = cmd.to_le_bytes();
        assert_eq!(bytes.len(), 76);
        assert_eq!(ObCellVoiceCmd::from_le_bytes(&bytes).unwrap(), cmd);
        let cmd_dbg = format!("{cmd:?}");
        assert!(!cmd_dbg.contains("5551234567"), "{cmd_dbg}");

        let ev = ObCellVoiceEvent {
            seq: 2,
            call_id: 9,
            state: OB_CELL_CALL_ACTIVE,
            direction: OB_CELL_DIR_OUT,
            transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
            cause: 0,
            sip_code: 200,
            addr: copy_cstr_64("+15559876543"),
        };
        let ev_bytes = ev.to_le_bytes();
        assert_eq!(ev_bytes.len(), 80);
        assert_eq!(ObCellVoiceEvent::from_le_bytes(&ev_bytes).unwrap(), ev);
        let ev_dbg = format!("{ev:?}");
        assert!(!ev_dbg.contains("5559876543"), "{ev_dbg}");

        let st = ObCellVoiceImsStatus {
            version: 1,
            flags: OB_CELL_IMS_FLAG_PDN_UP | OB_CELL_IMS_FLAG_IPSEC_READY | OB_CELL_IMS_FLAG_VOLTE_CAPABLE,
            reg_sip_code: 200,
            reg_state: OB_CELL_IMS_REGISTERED,
            slot: 1,
            codec: 1,
            reserved: 0,
            pcscf: copy_cstr_64("2001:1890:1001:2::1"),
        };
        let st_bytes = st.to_le_bytes();
        assert_eq!(st_bytes.len(), 80);
        assert_eq!(ObCellVoiceImsStatus::from_le_bytes(&st_bytes).unwrap(), st);
    }

    #[test]
    fn volte_ims_silent_test_lifecycle_and_cs_fallback() {
        let events = Arc::new(Mutex::new(Vec::<(u16, Vec<u8>)>::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();

        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{}\", algorithm=AKAv1-MD5, qop=\"auth\"",
                base64_encode(&[5u8; 32])
            ),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=101;spi-s=102;port-c=6100;port-s=6101",
        );
        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "2 REGISTER");
        r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");

        let mut rx = VecDeque::new();
        rx.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
        rx.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));

        let spy = Arc::new(SpyHook(AtomicUsize::new(0)));
        let mut bridge = VoiceBridge::new(RadioSlot::Slot1);
        bridge.ims.audio_hook = Some(spy.clone());
        let events_cb = Arc::clone(&events);
        bridge.set_event_sink(Some(Arc::new(move |k, v| events_cb.lock().unwrap().push((k, v)))));

        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv6: vec!["2600:387:1:2::5".parse().unwrap()],
            pcscf_addrs: vec![pcscf],
            ..Default::default()
        };
        let id = MockSim.resolve_ims_identity(Duration::from_secs(1)).unwrap();
        bridge.ims.configure(probe, id, Some(Box::new(MockSip { sent: Arc::clone(&sent), rx }))).unwrap();
        bridge.ims.register(&MockSim, &|| Box::new(MockXfrm), Duration::from_secs(1)).unwrap();

        // Dial with silent_test flag (flags & 1) -> prefers VoLTE/IMS (transport = 2)
        let ev_dial = bridge
            .handle_command(&ObCellVoiceCmd {
                seq: 1,
                call_id: 7,
                op: OB_CELL_VOICE_OP_DIAL,
                slot: 1,
                flags: OB_CELL_VOICE_FLAG_SILENT_TEST,
                dtmf: 0,
                addr: copy_cstr_64("tel:+15551234567"),
            })
            .unwrap();
        assert_eq!(ev_dial.state, OB_CELL_CALL_DIALING);
        assert_eq!(ev_dial.transport, OB_CELL_VOICE_TRANSPORT_VOLTE_IMS);

        // Simulate SIP 200 OK with SDP -> ACTIVE + RTP silent-test suppresses SpyHook speaker output
        let sip_cid = bridge.ims.ua.as_ref().unwrap().dialog(7).unwrap().sip_call_id.clone();
        let mut ok_200 = SipMessage::response(200, "OK");
        ok_200.push_header("CSeq", "1 INVITE");
        ok_200.push_header("Call-ID", sip_cid);
        ok_200.push_header("To", "<sip:+15551234567@ims>;tag=r1");
        ok_200.push_header("Content-Type", "application/sdp");
        ok_200.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50000 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n".to_vec();
        bridge.on_sip_rx(&ok_200.encode()).unwrap();

        // Step RTP TX & RX in silent-test mode -> zero SpyHook rx calls!
        let rtp_pkt = bridge.ims.rtp_sessions.get_mut(&7).unwrap().step_tx_frame();
        bridge.ims.rtp_sessions.get_mut(&7).unwrap().handle_rx_packet(&rtp_pkt).unwrap();
        assert_eq!(spy.0.load(Ordering::Relaxed), 0);

        // Hold -> Resume -> Hangup
        let ev_hold = bridge
            .handle_command(&ObCellVoiceCmd { seq: 2, call_id: 7, op: OB_CELL_VOICE_OP_HOLD, ..Default::default() })
            .unwrap();
        assert_eq!(ev_hold.state, OB_CELL_CALL_HOLDING);
        let ev_end = bridge
            .handle_command(&ObCellVoiceCmd { seq: 3, call_id: 7, op: OB_CELL_VOICE_OP_HANGUP, ..Default::default() })
            .unwrap();
        assert_eq!(ev_end.state, OB_CELL_CALL_ENDED);

        // CS fallback when IMS is unregistered
        let mut cs_bridge = VoiceBridge::new(RadioSlot::Slot1);
        cs_bridge.set_voice_radio(Some(Box::new(MockVoiceRadio::default())));
        let cs_dial = cs_bridge
            .handle_command(&ObCellVoiceCmd {
                seq: 10,
                call_id: 3,
                op: OB_CELL_VOICE_OP_DIAL,
                slot: 1,
                flags: 0,
                dtmf: 0,
                addr: copy_cstr_64("+15557654321"),
            })
            .unwrap();
        assert_eq!(cs_dial.transport, OB_CELL_VOICE_TRANSPORT_CS);
        assert_eq!(cs_dial.state, OB_CELL_CALL_DIALING);
    }

    #[test]
    fn early_media_symmetric_rtp_starts_voice_and_tx_on_first_packet() {
        use crate::ims::rtp::{RtpPacket, PT_PCMU};
        use std::net::UdpSocket;

        struct EarlyMediaHook {
            started: Mutex<Vec<(ImsCodec, u8)>>,
            rx_pcm_calls: AtomicUsize,
            tx_pcm_calls: AtomicUsize,
        }
        impl RtpAudioHook for EarlyMediaHook {
            fn on_rx_pcm(&self, _: &[i16], _: u32) {
                self.rx_pcm_calls.fetch_add(1, Ordering::Relaxed);
            }
            fn read_tx_pcm(&self, out: &mut [i16], _: u32) -> usize {
                self.tx_pcm_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(100);
                out.len()
            }
            fn start_voice(&self, codec: ImsCodec, route: u8) {
                self.started.lock().unwrap().push((codec, route));
            }
        }

        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let peer = UdpSocket::bind(SocketAddr::new(lo, 0)).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let hook = Arc::new(EarlyMediaHook {
            started: Mutex::new(Vec::new()),
            rx_pcm_calls: AtomicUsize::new(0),
            tx_pcm_calls: AtomicUsize::new(0),
        });
        let mut bridge = VoiceBridge::new(RadioSlot::Slot1);
        bridge.ims.audio_hook = Some(hook.clone());
        bridge.calls.insert(
            1,
            BridgeCall {
                call_id: 1,
                cs_index: None,
                state: OB_CELL_CALL_DIALING,
                direction: OB_CELL_DIR_OUT,
                transport: OB_CELL_VOICE_TRANSPORT_VOLTE_IMS,
                sip_code: 0,
                silent_test: false,
                muted: false,
                addr: "611".into(),
            },
        );
        let mut sess = crate::ims::rtp::RtpMediaSession::new(ImsCodec::AmrWb, 104, 101, 0x7777, false);
        let bound_port = sess.bind_udp_on_ifname(lo, 0, None, None).unwrap();
        sess.set_jitter_frames(1, 4);
        sess.set_audio_hook(Some(hook.clone()));
        bridge.ims.rtp_sessions.insert(1, sess);

        // Before any RTP arrives, remote_addr is None -> step_rtp_20ms transmits nothing.
        assert_eq!(bridge.step_rtp_20ms(), (0, 0));
        assert!(hook.started.lock().unwrap().is_empty());

        // Carrier sends early-media PCMU packet before SDP 183/200 -> packet #1 spawns voice and starts TX immediately.
        let pkt = RtpPacket {
            marker: true,
            payload_type: PT_PCMU,
            seq: 1,
            timestamp: 160,
            ssrc: 0x8888,
            payload: vec![0xFF; 160],
        };
        peer.send_to(&pkt.encode(), SocketAddr::new(lo, bound_port)).unwrap();

        let (tx, rx) = bridge.step_rtp_20ms();
        assert_eq!(rx, 1);
        assert_eq!(tx, 1);
        assert_eq!(bridge.ims.rtp_sessions[&1].remote_addr, Some(peer_addr));
        assert_eq!(hook.started.lock().unwrap().as_slice(), &[(ImsCodec::Pcmu, 0)]);
        assert_eq!(hook.rx_pcm_calls.load(Ordering::Relaxed), 1);
        assert_eq!(hook.tx_pcm_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn volte_tick_timers_15s_active_keepalive_failed_recovery_and_be_amr_wb_silence() {
        use crate::ims::rtp::{RtpPacket, AMR_SILENCE_NO_DATA_BE};

        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::new(Mutex::new(VecDeque::new()));

        let mut r503 = SipMessage::response(503, "Service Unavailable");
        r503.push_header("CSeq", "1 REGISTER");
        rx.lock().unwrap().push_back((r503.encode(), SocketAddr::new(pcscf, 5060)));

        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{}\", algorithm=AKAv1-MD5, qop=\"auth\"",
                base64_encode(&[5u8; 32])
            ),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=101;spi-s=102;port-c=6100;port-s=6001",
        );
        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "2 REGISTER");
        r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");

        let mut bridge = VoiceBridge::new(RadioSlot::Slot1);
        bridge.ims.set_sim_aka(Some(Arc::new(MockSim)));
        bridge.ims.set_xfrm_factory(Some(Arc::new(|| Box::new(MockXfrm))));
        let sent_fac = Arc::clone(&sent);
        let rx_fac = Arc::clone(&rx);
        bridge.ims.set_transport_factory(Some(Arc::new(move |_ip, _pc, _ps, _ifn| {
            Ok(Box::new(SharedVoiceSip { sent: Arc::clone(&sent_fac), rx: Arc::clone(&rx_fac) }))
        })));

        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv6: vec!["2600:387:1:2::5".parse().unwrap()],
            pcscf_addrs: vec![pcscf],
            ..Default::default()
        };
        let id = MockSim.resolve_ims_identity(Duration::from_secs(1)).unwrap();
        bridge
            .ims
            .configure(probe, id, Some(Box::new(SharedVoiceSip { sent: Arc::clone(&sent), rx: Arc::clone(&rx) })))
            .unwrap();

        // 503 REGISTER puts engine into Failed; VoiceBridge::tick_timers recovers after 10 s backoff.
        assert_eq!(bridge.ims.register(&MockSim, &|| Box::new(MockXfrm), Duration::from_secs(1)).unwrap(), 503);
        assert_eq!(bridge.ims.reg_state(), ImsRegState::Failed);
        let t_fail = Instant::now();
        bridge.tick_timers(t_fail + Duration::from_secs(9));
        assert_eq!(bridge.ims.reg_state(), ImsRegState::Failed);

        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6001)));
        }
        bridge.tick_timers(t_fail + Duration::from_secs(11));
        assert_eq!(bridge.ims.reg_state(), ImsRegState::Registered);

        // Dial in silent-test mode -> 183 with bandwidth-efficient AMR-WB (no octet-align=1).
        let ev_dial = bridge
            .handle_command(&ObCellVoiceCmd {
                seq: 1,
                call_id: 1,
                op: OB_CELL_VOICE_OP_DIAL,
                slot: 1,
                flags: OB_CELL_VOICE_FLAG_SILENT_TEST,
                dtmf: 0,
                addr: copy_cstr_64("611"),
            })
            .unwrap();
        assert_eq!(ev_dial.state, OB_CELL_CALL_DIALING);

        let sip_cid = bridge.ims.ua.as_ref().unwrap().dialog(1).unwrap().sip_call_id.clone();
        let mut r183 = SipMessage::response(183, "Session Progress");
        r183.push_header("CSeq", "1 INVITE");
        r183.push_header("Call-ID", sip_cid);
        r183.push_header("To", "<sip:611@ims>;tag=srv");
        r183.push_header("Content-Type", "application/sdp");
        r183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104 101\r\na=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-change-capability=2\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n".to_vec();
        bridge.on_sip_rx(&r183.encode()).unwrap();

        let sess = bridge.ims.rtp_sessions.get_mut(&1).unwrap();
        assert!(!sess.amr_octet_aligned);
        let rtp_pkt = RtpPacket::decode(&sess.step_tx_frame()).unwrap();
        assert_eq!(rtp_pkt.payload, AMR_SILENCE_NO_DATA_BE.to_vec());

        // Active calls skip CRLF keepalives; once idle, 60 s keepalive fires through VoiceBridge::tick_timers.
        let t_ka = bridge.ims.last_keepalive_at.unwrap();
        bridge.tick_timers(t_ka + Duration::from_secs(60));
        assert!(!sent.lock().unwrap().iter().any(|b| b == b"\r\n\r\n"));

        let _ = bridge.handle_command(&ObCellVoiceCmd {
            seq: 2,
            call_id: 1,
            op: OB_CELL_VOICE_OP_HANGUP,
            slot: 1,
            flags: 0,
            dtmf: 0,
            addr: [0u8; 64],
        });
        bridge.tick_timers(t_ka + Duration::from_secs(60));
        assert!(sent.lock().unwrap().iter().any(|b| b == b"\r\n\r\n"));
    }

    #[test]
    fn sip_480_tears_down_call_rtp_and_stops_voice_hook() {
        use crate::ims::rtp::{RtpAudioHook, RtpMediaSession, PT_AMR_WB, PT_DTMF};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct HookTracker {
            starts: AtomicUsize,
            stops: AtomicUsize,
        }
        impl RtpAudioHook for HookTracker {
            fn on_rx_pcm(&self, _pcm_mono: &[i16], _sample_rate_hz: u32) {}
            fn read_tx_pcm(&self, _out_mono: &mut [i16], _sample_rate_hz: u32) -> usize {
                0
            }
            fn start_voice(&self, _codec: ImsCodec, _route: u8) {
                self.starts.fetch_add(1, Ordering::Relaxed);
            }
            fn stop_voice(&self) {
                self.stops.fetch_add(1, Ordering::Relaxed);
            }
        }

        let sent = Arc::new(Mutex::new(Vec::new()));
        let rx: SharedRxQueue = Arc::new(Mutex::new(VecDeque::new()));
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!("Digest realm=\"ims\", nonce=\"{}\", algorithm=AKAv1-MD5", base64_encode(&[5u8; 32])),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=101;spi-s=102;port-c=6100;port-s=6001",
        );
        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "2 REGISTER");
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6001)));
        }

        let mut bridge = VoiceBridge::new(RadioSlot::Slot1);
        let hook = Arc::new(HookTracker { starts: AtomicUsize::new(0), stops: AtomicUsize::new(0) });
        bridge.ims.audio_hook = Some(Arc::clone(&hook) as Arc<dyn RtpAudioHook>);
        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv6: vec!["2600:387:1:2::5".parse().unwrap()],
            pcscf_addrs: vec![pcscf],
            ..Default::default()
        };
        let id = MockSim.resolve_ims_identity(Duration::from_secs(1)).unwrap();
        bridge.ims.configure(probe, id, Some(Box::new(SharedVoiceSip { sent, rx }))).unwrap();
        assert_eq!(bridge.ims.register(&MockSim, &|| Box::new(MockXfrm), Duration::from_secs(1)).unwrap(), 200);

        let _ = bridge
            .handle_command(&ObCellVoiceCmd {
                seq: 1,
                call_id: 2,
                op: OB_CELL_VOICE_OP_DIAL,
                slot: 1,
                flags: 0,
                dtmf: 0,
                addr: copy_cstr_64("611"),
            })
            .unwrap();
        let sip_cid = bridge.ims.ua.as_ref().unwrap().dialog(2).unwrap().sip_call_id.clone();

        let mut r183 = SipMessage::response(183, "Session Progress");
        r183.push_header("CSeq", "1 INVITE");
        r183.push_header("Call-ID", sip_cid.clone());
        r183.push_header("To", "<sip:611@ims>;tag=srv");
        r183.push_header("P-Early-Media", "sendonly");
        r183.push_header("Content-Type", "application/sdp");
        r183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104 101\r\na=rtpmap:104 AMR-WB/16000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n".to_vec();
        bridge.on_sip_rx(&r183.encode()).unwrap();
        assert!(hook.starts.load(Ordering::Relaxed) >= 1);
        assert!(bridge.ims.rtp_sessions[&2].early_media_sendonly);

        let mut r480 = SipMessage::response(480, "Temporarily Unavailable");
        r480.push_header("CSeq", "1 INVITE");
        r480.push_header("Call-ID", sip_cid);
        r480.push_header("To", "<sip:611@ims>;tag=srv");
        let eff = bridge.on_sip_rx(&r480.encode()).unwrap();
        assert!(matches!(eff, VoiceBridgeRxEffect::None));
        assert!(bridge.calls.is_empty());
        assert!(!bridge.has_active_rtp());
        assert!(hook.stops.load(Ordering::Relaxed) >= 1);

        // Orphan RTP session without a matching entry in bridge.calls is pruned by step_rtp_20ms().
        bridge.ims.rtp_sessions.insert(99, RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 123, false));
        assert!(bridge.has_active_rtp());
        let _ = bridge.step_rtp_20ms();
        assert!(!bridge.has_active_rtp());
        assert!(hook.stops.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    fn voice_bridge_forwards_cell_identity_and_extracts_redacted_pau_msisdn() {
        let mut bridge = VoiceBridge::new(RadioSlot::Slot1);
        assert!(bridge.associated_msisdn().is_none());
        bridge.set_cell_identity(Some("310410"), Some(44321), Some(98_765_432));

        let id = MockSim.resolve_ims_identity(Duration::from_secs(1)).unwrap();
        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv6: vec!["2600:387:1:2::5".parse().unwrap()],
            pcscf_addrs: vec!["2001:1890:1001:1::1".parse().unwrap()],
            ..Default::default()
        };
        bridge.ims.configure(probe, id, None).unwrap();
        bridge.ims.ua.as_mut().unwrap().associated_uris = vec!["<tel:+15551234567>".to_owned()];

        let msisdn = bridge.associated_msisdn().expect("redacted PAU MSISDN");
        assert_eq!(msisdn.as_str(), "+15551234567");
        let dbg = format!("{msisdn:?}");
        assert!(dbg.contains("<redacted len=12>"), "{dbg}");
        assert!(!dbg.contains("5551234567"), "{dbg}");
    }
}
