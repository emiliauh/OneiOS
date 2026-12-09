// SPDX-License-Identifier: MIT
//! Android Stable AIDL `IRadioVoice` v2/v3 + `IRadioSim` ISIM/AKA extensions (`iccIOForApp` &
//! `requestIccSimAuthentication`) for Samsung `rild`.
//!
//! Transaction codes and parcelable layouts match AOSP frozen `aidl_api/android.hardware.radio.voice/{2,3}/` and
//! `aidl_api/android.hardware.radio.sim/{2,3}/`. All v2 ordinals are unchanged in v3.
//!
//! Privacy invariant: phone numbers, dialed addresses, caller names, SIM AIDs, raw IMSIs, ISIM IMPI/IMPU strings,
//! SIM IO hex payloads, and AKAv1 keys (`RES`, `CK`, `IK`, `KC`, `AUTS`) are redacted in `fmt::Debug` and
//! volatile-zeroized on `Drop`.

use crate::client::RadioClientError;
use crate::iradio::{
    encode_response_ack, encode_set_response_functions, zeroize_string, CardStatus, RadioIndicationType,
    RadioResponseInfo, RadioSlot, RADIO_AIDL_VERSION, RADIO_AIDL_VERSION_V3, RADIO_SIM, RADIO_SIM_HASH,
    RADIO_SIM_INDICATION, RADIO_SIM_RESPONSE, RADIO_SIM_V3_HASH, SIM_GET_ICC_CARD_STATUS, SIM_GET_IMSI_FOR_APP,
    SIM_IND_SIM_STATUS_CHANGED, SIM_RESPONSE_ACK, SIM_RESP_ACK_REQUEST, SIM_RESP_GET_ICC_CARD_STATUS,
    SIM_RESP_GET_IMSI_FOR_APP, SIM_SET_RESPONSE_FUNCTIONS,
};
use onebridges::hal::aidl::{self, Connection, Parcel, Reader};
use onebridges::hal::{self, SERVICE_MANAGER, SM_GET_SERVICE};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

// ---- Service descriptors, verified AOSP hashes & frozen v2/v3 transaction codes -----------------------------------

pub const RADIO_VOICE: &str = "android.hardware.radio.voice.IRadioVoice";
pub const RADIO_VOICE_RESPONSE: &str = "android.hardware.radio.voice.IRadioVoiceResponse";
pub const RADIO_VOICE_INDICATION: &str = "android.hardware.radio.voice.IRadioVoiceIndication";
pub const RADIO_VOICE_HASH: &str = "8c5e0d53dc67b5ed221b2da0570a17684d973a20";
pub const RADIO_VOICE_V3_HASH: &str = "78fb79bcb32590a868b3eb7affb39ab90e4ca782";

// IRadioVoice (v2 & v3 identical ordinals 1..=39)
pub const VOICE_ACCEPT_CALL: u32 = 1;
pub const VOICE_DIAL: u32 = 4;
pub const VOICE_GET_CURRENT_CALLS: u32 = 12;
pub const VOICE_GET_MUTE: u32 = 14;
pub const VOICE_HANGUP: u32 = 18;
pub const VOICE_HANGUP_FOREGROUND_RESUME_BACKGROUND: u32 = 19;
pub const VOICE_HANGUP_WAITING_OR_BACKGROUND: u32 = 20;
pub const VOICE_IS_VONR_ENABLED: u32 = 21;
pub const VOICE_REJECT_CALL: u32 = 22;
pub const VOICE_RESPONSE_ACK: u32 = 23;
pub const VOICE_SEND_DTMF: u32 = 26;
pub const VOICE_SET_MUTE: u32 = 32;
pub const VOICE_SET_RESPONSE_FUNCTIONS: u32 = 34;
pub const VOICE_SET_VONR_ENABLED: u32 = 36;
pub const VOICE_SWITCH_WAITING_OR_HOLDING_AND_ACTIVE: u32 = 39;

// IRadioVoiceResponse (v2 & v3 identical ordinals 1..=38)
pub const VOICE_RESP_ACCEPT_CALL: u32 = 1;
pub const VOICE_RESP_ACK_REQUEST: u32 = 2;
pub const VOICE_RESP_DIAL: u32 = 5;
pub const VOICE_RESP_GET_CURRENT_CALLS: u32 = 13;
pub const VOICE_RESP_GET_MUTE: u32 = 15;
pub const VOICE_RESP_HANGUP_CONNECTION: u32 = 19;
pub const VOICE_RESP_HANGUP: u32 = VOICE_RESP_HANGUP_CONNECTION;
pub const VOICE_RESP_HANGUP_FOREGROUND_RESUME_BACKGROUND: u32 = 20;
pub const VOICE_RESP_HANGUP_WAITING_OR_BACKGROUND: u32 = 21;
pub const VOICE_RESP_IS_VONR_ENABLED: u32 = 22;
pub const VOICE_RESP_REJECT_CALL: u32 = 23;
pub const VOICE_RESP_SEND_DTMF: u32 = 26;
pub const VOICE_RESP_SET_MUTE: u32 = 32;
pub const VOICE_RESP_SET_VONR_ENABLED: u32 = 35;
pub const VOICE_RESP_SWITCH_WAITING_OR_HOLDING_AND_ACTIVE: u32 = 38;

// IRadioVoiceIndication (v2 & v3 identical ordinals 1..=15)
pub const VOICE_IND_CALL_RING: u32 = 1;
pub const VOICE_IND_CALL_STATE_CHANGED: u32 = 2;
pub const VOICE_IND_INDICATE_RINGBACK_TONE: u32 = 9;
pub const VOICE_IND_SRVCC_STATE_NOTIFY: u32 = 13;

// IRadioSim / IRadioSimResponse ISIM & AKA ordinals (v2 & v3 identical)
pub const SIM_ICC_IO_FOR_APP: u32 = 14;
pub const SIM_REQUEST_ICC_SIM_AUTHENTICATION: u32 = 19;
pub const SIM_RESP_ICC_IO_FOR_APP: u32 = 15;
pub const SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION: u32 = 20;

// UICC / ISIM EF & APDU constants (3GPP TS 31.103 / TS 51.011 / TS 31.102)
pub const ISIM_AID_PREFIX: &str = "A0000000871004";
pub const USIM_AID_PREFIX: &str = "A0000000871002";
pub const ISIM_EF_PATH: &str = "3F007FFF";
pub const EF_IMPI: i32 = 0x6F02;
pub const EF_DOMAIN: i32 = 0x6F03;
pub const EF_IMPU: i32 = 0x6F04;
pub const ICC_CMD_READ_BINARY: i32 = 0xB0;
pub const ICC_CMD_READ_RECORD: i32 = 0xB2;
pub const ICC_CMD_GET_RESPONSE: i32 = 0xC0;
pub const AUTH_CONTEXT_EAP_SIM: i32 = 0x80; // 128
pub const AUTH_CONTEXT_EAP_AKA: i32 = 0x81; // 129

/// Returns `(version, hash)` for local `IRadioVoice*` callback descriptors.
pub fn voice_callback_version_and_hash(descriptor: &str, version: i32) -> (i32, &'static str) {
    let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
    match descriptor {
        RADIO_VOICE | RADIO_VOICE_RESPONSE | RADIO_VOICE_INDICATION => {
            if ver >= RADIO_AIDL_VERSION_V3 {
                (RADIO_AIDL_VERSION_V3, RADIO_VOICE_V3_HASH)
            } else {
                (RADIO_AIDL_VERSION, RADIO_VOICE_HASH)
            }
        }
        RADIO_SIM | RADIO_SIM_RESPONSE | RADIO_SIM_INDICATION => {
            if ver >= RADIO_AIDL_VERSION_V3 {
                (RADIO_AIDL_VERSION_V3, RADIO_SIM_V3_HASH)
            } else {
                (RADIO_AIDL_VERSION, RADIO_SIM_HASH)
            }
        }
        _ => (ver, ""),
    }
}

/// Overwrites `buf` with zeroes using volatile stores so stack key buffers cannot be elided.
pub fn zeroize_slice(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    // SAFETY: `ptr..ptr.add(buf.len())` spans `buf`; volatile stores prevent compiler dead-store elimination.
    unsafe {
        for i in 0..buf.len() {
            std::ptr::write_volatile(ptr.add(i), 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites a `Vec<u8>` allocation with zeroes using volatile stores and resets its length.
pub fn zeroize_bytes(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    if cap > 0 {
        let ptr = buf.as_mut_ptr();
        // SAFETY: `ptr..ptr.add(cap)` lies inside `buf`'s live heap allocation; volatile zeroing prevents elision.
        unsafe {
            for i in 0..cap {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
    buf.clear();
}

// ---- Pure-Rust Base64 & Hex utilities (no external crates) ---------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` as standard Base64 without line wrapping.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decodes standard or URL-safe Base64 (ignoring ASCII whitespace, tolerating omitted trailing `=` padding).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, i32> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        clean.push(b);
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4 + 3);
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            zeroize_bytes(&mut clean);
            return Err(-libc::EINVAL);
        }
        let c0 = b64_val(clean[i]).ok_or(-libc::EINVAL)?;
        let c1 = b64_val(clean[i + 1]).ok_or(-libc::EINVAL)?;
        out.push((c0 << 2) | (c1 >> 4));
        if rem >= 3 && clean[i + 2] != b'=' {
            let c2 = b64_val(clean[i + 2]).ok_or(-libc::EINVAL)?;
            out.push((c1 << 4) | (c2 >> 2));
            if rem >= 4 && clean[i + 3] != b'=' {
                let c3 = b64_val(clean[i + 3]).ok_or(-libc::EINVAL)?;
                out.push((c2 << 6) | c3);
            }
        }
        i += 4;
    }
    zeroize_bytes(&mut clean);
    Ok(out)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, i32> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 2 != 0 {
        return Err(-libc::EINVAL);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or(-libc::EINVAL)?;
        let lo = hex_nibble(pair[1]).ok_or(-libc::EINVAL)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---- IRadioVoice Parcelables --------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallState {
    Active,
    Holding,
    Dialing,
    Alerting,
    Incoming,
    Waiting,
    #[default]
    Unknown,
    Other(i32),
}

impl CallState {
    pub fn from_i32(v: i32) -> Self {
        match v {
            0 => CallState::Active,
            1 => CallState::Holding,
            2 => CallState::Dialing,
            3 => CallState::Alerting,
            4 => CallState::Incoming,
            5 => CallState::Waiting,
            other => CallState::Other(other),
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            CallState::Active => 0,
            CallState::Holding => 1,
            CallState::Dialing => 2,
            CallState::Alerting => 3,
            CallState::Incoming => 4,
            CallState::Waiting => 5,
            CallState::Unknown => -1,
            CallState::Other(v) => v,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum AudioQuality {
    #[default]
    Unspecified = 0,
    Amr = 1,
    AmrWb = 2,
    GsmEfr = 3,
    GsmFr = 4,
    GsmHr = 5,
    Evrc = 6,
    EvrcB = 7,
    EvrcWb = 8,
    EvrcNw = 9,
}

impl AudioQuality {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => AudioQuality::Amr,
            2 => AudioQuality::AmrWb,
            3 => AudioQuality::GsmEfr,
            4 => AudioQuality::GsmFr,
            5 => AudioQuality::GsmHr,
            6 => AudioQuality::Evrc,
            7 => AudioQuality::EvrcB,
            8 => AudioQuality::EvrcWb,
            9 => AudioQuality::EvrcNw,
            _ => AudioQuality::Unspecified,
        }
    }
}

/// `android.hardware.radio.voice.UusInfo` (v2 & v3). Redacts `uus_data` in `Debug` and zeroizes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UusInfo {
    pub uus_type: i32,
    pub uus_dcs: i32,
    pub uus_data: String,
}

impl fmt::Debug for UusInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UusInfo")
            .field("uus_type", &self.uus_type)
            .field("uus_dcs", &self.uus_dcs)
            .field("uus_data_len", &self.uus_data.len())
            .finish()
    }
}

impl Drop for UusInfo {
    fn drop(&mut self) {
        zeroize_string(&mut self.uus_data);
    }
}

impl UusInfo {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.uus_type);
            p.put_i32(self.uus_dcs);
            p.put_str(&self.uus_data);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let uus_type = r.i32();
        let uus_dcs = r.i32();
        let uus_data = r.string(256).ok_or(-libc::EPROTO)?;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(UusInfo { uus_type, uus_dcs, uus_data })
    }
}

/// `android.hardware.radio.voice.Dial` (v2 & v3). Redacts `address` in `Debug` and zeroizes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DialInfo {
    pub address: String,
    /// `0` = CLIR_DEFAULT, `1` = CLIR_INVOCATION, `2` = CLIR_SUPPRESSION.
    pub clir: i32,
    pub uus_info: Vec<UusInfo>,
}

impl fmt::Debug for DialInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialInfo")
            .field("addr_len", &self.address.len())
            .field("clir", &self.clir)
            .field("uus_count", &self.uus_info.len())
            .finish()
    }
}

impl Drop for DialInfo {
    fn drop(&mut self) {
        zeroize_string(&mut self.address);
    }
}

impl DialInfo {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_str(&self.address);
            p.put_i32(self.clir);
            p.put_i32(self.uus_info.len() as i32);
            for u in &self.uus_info {
                u.encode(p);
            }
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let address = r.string(64).ok_or(-libc::EPROTO)?;
        let clir = r.i32();
        let uus_count = r.i32();
        if r.is_bad() || !(-1..=16).contains(&uus_count) {
            return Err(-libc::EPROTO);
        }
        let mut uus_info = Vec::new();
        for _ in 0..uus_count.max(0) {
            uus_info.push(UusInfo::decode(r)?);
        }
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(DialInfo { address, clir, uus_info })
    }
}

/// `android.hardware.radio.voice.Call` (v2 & v3). Redacts `number`, `name`, `forwarded_number` in `Debug` and zeroizes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RadioCall {
    pub state: CallState,
    pub index: i32,
    pub toa: i32,
    pub is_mpty: bool,
    pub is_mt: bool,
    pub als: i8,
    pub is_voice: bool,
    pub is_voice_privacy: bool,
    pub number: String,
    pub number_presentation: i32,
    pub name: String,
    pub name_presentation: i32,
    pub uus_info: Vec<UusInfo>,
    pub audio_quality: AudioQuality,
    pub forwarded_number: String,
}

impl fmt::Debug for RadioCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RadioCall")
            .field("state", &self.state)
            .field("index", &self.index)
            .field("is_mt", &self.is_mt)
            .field("is_voice", &self.is_voice)
            .field("number_len", &self.number.len())
            .field("name_len", &self.name.len())
            .field("audio_quality", &self.audio_quality)
            .finish()
    }
}

impl Drop for RadioCall {
    fn drop(&mut self) {
        zeroize_string(&mut self.number);
        zeroize_string(&mut self.name);
        zeroize_string(&mut self.forwarded_number);
    }
}

impl RadioCall {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.state.to_i32());
            p.put_i32(self.index);
            p.put_i32(self.toa);
            p.put_i32(self.is_mpty as i32);
            p.put_i32(self.is_mt as i32);
            p.put_i32(i32::from(self.als));
            p.put_i32(self.is_voice as i32);
            p.put_i32(self.is_voice_privacy as i32);
            p.put_str(&self.number);
            p.put_i32(self.number_presentation);
            p.put_str(&self.name);
            p.put_i32(self.name_presentation);
            p.put_i32(self.uus_info.len() as i32);
            for u in &self.uus_info {
                u.encode(p);
            }
            p.put_i32(self.audio_quality as i32);
            p.put_str(&self.forwarded_number);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let state = CallState::from_i32(r.i32());
        let index = r.i32();
        let toa = r.i32();
        let is_mpty = r.i32() != 0;
        let is_mt = r.i32() != 0;
        let als = r.i32() as i8;
        let is_voice = r.i32() != 0;
        let is_voice_privacy = r.i32() != 0;
        let number = r.string(64).ok_or(-libc::EPROTO)?;
        let number_presentation = r.i32();
        let name = r.string(128).ok_or(-libc::EPROTO)?;
        let name_presentation = r.i32();
        let uus_count = r.i32();
        if r.is_bad() || !(-1..=16).contains(&uus_count) {
            return Err(-libc::EPROTO);
        }
        let mut uus_info = Vec::new();
        for _ in 0..uus_count.max(0) {
            uus_info.push(UusInfo::decode(r)?);
        }
        let audio_quality =
            if r.position() + 4 <= end { AudioQuality::from_i32(r.i32()) } else { AudioQuality::Unspecified };
        let forwarded_number = if r.position() + 4 <= end { r.string(64).ok_or(-libc::EPROTO)? } else { String::new() };
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(RadioCall {
            state,
            index,
            toa,
            is_mpty,
            is_mt,
            als,
            is_voice,
            is_voice_privacy,
            number,
            number_presentation,
            name,
            name_presentation,
            uus_info,
            audio_quality,
            forwarded_number,
        })
    }

    pub fn decode_list(r: &mut Reader<'_>) -> Result<Vec<RadioCall>, i32> {
        let count = r.i32();
        if r.is_bad() || !(-1..=32).contains(&count) {
            return Err(-libc::EPROTO);
        }
        let mut out = Vec::new();
        for _ in 0..count.max(0) {
            out.push(RadioCall::decode(r)?);
        }
        Ok(out)
    }

    pub fn encode_list(p: &mut Parcel, calls: &[RadioCall]) {
        p.put_i32(calls.len() as i32);
        for c in calls {
            c.encode(p);
        }
    }
}

// ---- IRadioVoice Request Parcel Encoders -------------------------------------------------------------------------

pub fn encode_voice_dial(serial: i32, dial: &DialInfo) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    dial.encode(&mut p);
    p
}

pub fn encode_voice_accept_call(serial: i32) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    p
}

pub fn encode_voice_hangup(serial: i32, gsm_index: i32) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    p.put_i32(gsm_index);
    p
}

pub fn encode_voice_send_dtmf(serial: i32, digit: &str) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    p.put_str(digit);
    p
}

pub fn encode_voice_set_mute(serial: i32, enable: bool) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    p.put_i32(enable as i32);
    p
}

pub fn encode_voice_set_vonr_enabled(serial: i32, enable: bool) -> Parcel {
    let mut p = Parcel::with_token(RADIO_VOICE);
    p.put_i32(serial);
    p.put_i32(enable as i32);
    p
}

// ---- IRadioSim ISIM / AKA Parcelables & Encoders -----------------------------------------------------------------

/// `android.hardware.radio.sim.IccIo` (v2 & v3). Redacts `data`, `pin2`, and `aid` in `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IccIo {
    pub command: i32,
    pub file_id: i32,
    pub path: String,
    pub p1: i32,
    pub p2: i32,
    pub p3: i32,
    pub data: String,
    pub pin2: String,
    pub aid: String,
}

impl fmt::Debug for IccIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IccIo")
            .field("command", &format_args!("0x{:02x}", self.command))
            .field("file_id", &format_args!("0x{:04x}", self.file_id))
            .field("path", &self.path)
            .field("p1", &self.p1)
            .field("p2", &self.p2)
            .field("p3", &self.p3)
            .field("data_len", &self.data.len())
            .field("aid_len", &self.aid.len())
            .finish()
    }
}

impl Drop for IccIo {
    fn drop(&mut self) {
        zeroize_string(&mut self.data);
        zeroize_string(&mut self.pin2);
        zeroize_string(&mut self.aid);
    }
}

impl IccIo {
    pub fn read_cmd(command: i32, file_id: i32, path: &str, p1: i32, p2: i32, p3: i32, aid: &str) -> Self {
        Self {
            command,
            file_id,
            path: path.to_owned(),
            p1,
            p2,
            p3,
            data: String::new(),
            pin2: String::new(),
            aid: aid.to_owned(),
        }
    }

    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.command);
            p.put_i32(self.file_id);
            p.put_str(&self.path);
            p.put_i32(self.p1);
            p.put_i32(self.p2);
            p.put_i32(self.p3);
            p.put_str(&self.data);
            p.put_str(&self.pin2);
            p.put_str(&self.aid);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let command = r.i32();
        let file_id = r.i32();
        let path = r.string(64).ok_or(-libc::EPROTO)?;
        let p1 = r.i32();
        let p2 = r.i32();
        let p3 = r.i32();
        let data = r.string(512).ok_or(-libc::EPROTO)?;
        let pin2 = r.string(64).ok_or(-libc::EPROTO)?;
        let aid = r.string(128).ok_or(-libc::EPROTO)?;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(IccIo { command, file_id, path, p1, p2, p3, data, pin2, aid })
    }
}

/// `android.hardware.radio.sim.IccIoResult` (v2 & v3). Redacts `sim_response` in `Debug` and zeroizes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IccIoResult {
    pub sw1: i32,
    pub sw2: i32,
    pub sim_response: String,
}

impl fmt::Debug for IccIoResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IccIoResult")
            .field("sw1", &format_args!("0x{:02x}", self.sw1))
            .field("sw2", &format_args!("0x{:02x}", self.sw2))
            .field("response_len", &self.sim_response.len())
            .finish()
    }
}

impl Drop for IccIoResult {
    fn drop(&mut self) {
        zeroize_string(&mut self.sim_response);
    }
}

impl IccIoResult {
    pub fn is_ok(&self) -> bool {
        (self.sw1 == 0x90 && self.sw2 == 0x00) || self.sw1 == 0x91
    }

    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.sw1);
            p.put_i32(self.sw2);
            p.put_str(&self.sim_response);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let sw1 = r.i32();
        let sw2 = r.i32();
        let sim_response = r.string(2048).ok_or(-libc::EPROTO)?;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(IccIoResult { sw1, sw2, sim_response })
    }
}

pub fn encode_icc_io_for_app(serial: i32, icc_io: &IccIo) -> Parcel {
    let mut p = Parcel::with_token(RADIO_SIM);
    p.put_i32(serial);
    icc_io.encode(&mut p);
    p
}

pub fn encode_request_icc_sim_authentication(serial: i32, auth_context: i32, auth_data: &str, aid: &str) -> Parcel {
    let mut p = Parcel::with_token(RADIO_SIM);
    p.put_i32(serial);
    p.put_i32(auth_context);
    p.put_str(auth_data);
    p.put_str(aid);
    p
}

// ---- AKAv1 Challenge/Response & ISIM Elementary File Parsing ------------------------------------------------------

/// Encodes `RAND(16) || AUTN(16)` into Android `requestIccSimAuthentication` Base64 format:
/// `base64([16] || RAND || [16] || AUTN)`.
pub fn encode_aka_auth_data(rand: &[u8; 16], autn: &[u8; 16]) -> String {
    let mut raw = Vec::with_capacity(34);
    raw.push(16u8);
    raw.extend_from_slice(rand);
    raw.push(16u8);
    raw.extend_from_slice(autn);
    let b64 = base64_encode(&raw);
    zeroize_bytes(&mut raw);
    b64
}

/// Decoded UICC AKAv1 success keys (`RES`, `CK`, `IK`, optional `KC`). Redacted in `Debug` & volatile-zeroized on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SimAuthKeys {
    pub res: Vec<u8>,
    pub ck: Vec<u8>,
    pub ik: Vec<u8>,
    pub kc: Option<Vec<u8>>,
}

impl fmt::Debug for SimAuthKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimAuthKeys")
            .field("res_len", &self.res.len())
            .field("ck_len", &self.ck.len())
            .field("ik_len", &self.ik.len())
            .field("has_kc", &self.kc.is_some())
            .finish()
    }
}

impl Drop for SimAuthKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.res);
        zeroize_bytes(&mut self.ck);
        zeroize_bytes(&mut self.ik);
        if let Some(kc) = &mut self.kc {
            zeroize_bytes(kc);
        }
    }
}

/// Decoded UICC `requestIccSimAuthentication` result: either AKA keys (`0xDB`) or `AUTS` resync token (`0xDC`).
#[derive(Clone, PartialEq, Eq)]
pub enum SimAuthResult {
    Success(SimAuthKeys),
    AutsResync(Vec<u8>),
}

impl fmt::Debug for SimAuthResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimAuthResult::Success(keys) => f.debug_tuple("Success").field(keys).finish(),
            SimAuthResult::AutsResync(auts) => f.debug_tuple("AutsResync").field(&auts.len()).finish(),
        }
    }
}

impl Drop for SimAuthResult {
    fn drop(&mut self) {
        if let SimAuthResult::AutsResync(auts) = self {
            zeroize_bytes(auts);
        }
    }
}

/// Parses 3GPP TS 31.102 / TS 31.103 `AUTHENTICATE` Base64 response string (`0xDB` success or `0xDC` AUTS resync).
pub fn decode_sim_auth_response(b64: &str) -> Result<SimAuthResult, i32> {
    let mut raw = base64_decode(b64)?;
    let res = parse_sim_auth_raw(&raw);
    zeroize_bytes(&mut raw);
    res
}

fn parse_sim_auth_raw(raw: &[u8]) -> Result<SimAuthResult, i32> {
    let Some(&tag) = raw.first() else {
        return Err(-libc::EPROTO);
    };
    match tag {
        0xDB => {
            let mut pos = 1usize;
            let take_lv = |pos: &mut usize| -> Result<Vec<u8>, i32> {
                let len = *raw.get(*pos).ok_or(-libc::EPROTO)? as usize;
                *pos += 1;
                let end = pos.checked_add(len).ok_or(-libc::EPROTO)?;
                let slice = raw.get(*pos..end).ok_or(-libc::EPROTO)?;
                *pos = end;
                Ok(slice.to_vec())
            };
            let res = take_lv(&mut pos)?;
            let ck = take_lv(&mut pos)?;
            let ik = take_lv(&mut pos)?;
            let kc = if pos < raw.len() { Some(take_lv(&mut pos)?) } else { None };
            Ok(SimAuthResult::Success(SimAuthKeys { res, ck, ik, kc }))
        }
        0xDC => {
            let len = *raw.get(1).ok_or(-libc::EPROTO)? as usize;
            let auts = raw.get(2..2 + len).ok_or(-libc::EPROTO)?;
            if auts.is_empty() {
                return Err(-libc::EPROTO);
            }
            Ok(SimAuthResult::AutsResync(auts.to_vec()))
        }
        _ => Err(-libc::EPROTO),
    }
}

/// Parses file/record sizes from UICC `GET_RESPONSE` (`0xC0`) bytes: returns `(total_file_size, record_size)`.
/// Supports both ISO/IEC 7816-4 FCP TLV (`0x62 ...`) and TS 51.011 15-byte header format.
pub fn parse_icc_file_size_from_get_response(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }
    // ISO 7816-4 / TS 31.102 FCP template starts with tag 0x62
    if data[0] == 0x62 && data.len() >= 4 {
        let mut pos = 2usize;
        if data[1] == 0x81 {
            pos = 3;
        }
        let mut file_size = None;
        let mut record_size = 0usize;
        while pos + 2 <= data.len() {
            let tag = data[pos];
            let len = data[pos + 1] as usize;
            pos += 2;
            if pos + len > data.len() {
                break;
            }
            let val = &data[pos..pos + len];
            match tag {
                0x80 if len >= 2 => {
                    let mut sz = 0usize;
                    for &b in val {
                        sz = (sz << 8) | usize::from(b);
                    }
                    file_size = Some(sz);
                }
                0x82 if len >= 5 => {
                    // File descriptor: bytes [2..4] are max record length (BE16) for linear fixed EFs.
                    record_size = (usize::from(val[2]) << 8) | usize::from(val[3]);
                }
                _ => {}
            }
            pos += len;
        }
        if let Some(sz) = file_size {
            return Some((sz, record_size));
        }
    }
    // TS 51.011 15-byte format
    if data.len() >= 15 {
        let sz = (usize::from(data[2]) << 8) | usize::from(data[3]);
        let rec = usize::from(data[14]);
        return Some((sz, rec));
    }
    None
}

/// Parses a 3GPP TS 31.103 ISIM TLV payload (`tag = 0x80` URI/domain string) into a trimmed UTF-8 string.
pub fn parse_isim_tlv_utf8(raw: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos + 2 <= raw.len() {
        let tag = raw[pos];
        if tag == 0xFF || tag == 0x00 {
            break;
        }
        pos += 1;
        let len_byte = *raw.get(pos)?;
        pos += 1;
        let len = if len_byte < 0x80 {
            usize::from(len_byte)
        } else if len_byte == 0x81 {
            let l = usize::from(*raw.get(pos)?);
            pos += 1;
            l
        } else {
            return None;
        };
        let end = pos.checked_add(len)?;
        let val = raw.get(pos..end)?;
        if tag == 0x80 {
            let trimmed: Vec<u8> = val.iter().copied().take_while(|&b| b != 0xFF && b != 0x00).collect();
            let s = String::from_utf8(trimmed).ok()?;
            let s = s.trim().to_owned();
            return (!s.is_empty()).then_some(s);
        }
        pos = end;
    }
    None
}

/// Resolved IMS private/public identities from ISIM (`EF_IMPI`/`EF_DOMAIN`/`EF_IMPU`) or USIM IMSI fallback.
/// Redacts `impi` and `impu` in `Debug` and volatile-zeroizes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IsimIdentity {
    pub impi: String,
    pub domain: String,
    pub impu: Vec<String>,
    pub from_isim: bool,
}

impl fmt::Debug for IsimIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsimIdentity")
            .field("from_isim", &self.from_isim)
            .field("has_impi", &(!self.impi.is_empty()))
            .field("domain", &self.domain)
            .field("impu_count", &self.impu.len())
            .finish()
    }
}

impl Drop for IsimIdentity {
    fn drop(&mut self) {
        zeroize_string(&mut self.impi);
        zeroize_string(&mut self.domain);
        for u in &mut self.impu {
            zeroize_string(u);
        }
    }
}

/// Derives 3GPP TS 23.003 Section 13.4 USIM fallback IMPI/domain/IMPU from a raw IMSI (and 5- or 6-digit MCC+MNC
/// prefix if known, defaulting to 6-digit 3+3 split when `mnc_len_hint` is omitted).
pub fn derive_imsi_fallback_identity_with_mnc_len(imsi: &str, mnc_len_hint: Option<usize>) -> Option<IsimIdentity> {
    let digits: String = imsi.trim().chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 14 || digits.len() > 15 {
        return None;
    }
    let mcc = &digits[..3];
    let mnc_len = match mnc_len_hint {
        Some(2) => 2,
        _ => 3,
    };
    let mnc_raw = &digits[3..3 + mnc_len];
    let domain = format!("ims.mnc{mnc_raw:0>3}.mcc{mcc}.3gppnetwork.org");
    let impi = format!("{digits}@{domain}");
    let impu = format!("sip:{digits}@{domain}");
    Some(IsimIdentity { impi, domain, impu: vec![impu], from_isim: false })
}

/// Derives 3GPP TS 23.003 fallback IMS identity and immediately volatile-zeroizes `raw_imsi`.
pub fn derive_imsi_fallback_and_zeroize(raw_imsi: &mut String, mnc_len_hint: Option<usize>) -> Option<IsimIdentity> {
    let out = derive_imsi_fallback_identity_with_mnc_len(raw_imsi, mnc_len_hint);
    zeroize_string(raw_imsi);
    out
}

// ---- Voice & SIM-AKA Backend Traits -------------------------------------------------------------------------------

/// Abstract CS voice HAL interface (implemented by [`VoiceClient`] and mockable in unit tests).
pub trait VoiceRadioBackend: Send + Sync {
    fn dial(&self, dial: &DialInfo, timeout: Duration) -> Result<(), RadioClientError>;
    fn accept_call(&self, timeout: Duration) -> Result<(), RadioClientError>;
    fn hangup(&self, gsm_index: i32, timeout: Duration) -> Result<(), RadioClientError>;
    fn get_current_calls(&self, timeout: Duration) -> Result<Vec<RadioCall>, RadioClientError>;
    fn send_dtmf(&self, digit: char, timeout: Duration) -> Result<(), RadioClientError>;
    fn set_mute(&self, muted: bool, timeout: Duration) -> Result<(), RadioClientError>;
    fn switch_waiting_or_holding_and_active(&self, timeout: Duration) -> Result<(), RadioClientError>;
}

/// Abstract UICC ISIM/AKA interface (implemented by [`crate::client::RadioClient`], [`SimAkaClient`], and mocks).
pub trait SimAkaBackend: Send + Sync {
    fn resolve_ims_identity(&self, timeout: Duration) -> Result<IsimIdentity, RadioClientError>;
    fn authenticate_aka(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        timeout: Duration,
    ) -> Result<SimAuthResult, RadioClientError>;
}

impl<T: SimAkaBackend + ?Sized> SimAkaBackend for Arc<T> {
    fn resolve_ims_identity(&self, timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
        (**self).resolve_ims_identity(timeout)
    }

    fn authenticate_aka(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        timeout: Duration,
    ) -> Result<SimAuthResult, RadioClientError> {
        (**self).authenticate_aka(rand, autn, timeout)
    }
}

/// Low-level `IRadioSim` RPC transport shared between [`crate::client::RadioClient`] and [`SimAkaClient`].
pub(crate) trait SimAkaRpc {
    fn cached_sim_card_status(&self) -> Option<CardStatus> {
        None
    }
    fn sim_card_status(&self, timeout: Duration) -> Result<CardStatus, RadioClientError>;
    fn sim_icc_io_for_app(&self, io: &IccIo, timeout: Duration) -> Result<IccIoResult, RadioClientError>;
    fn sim_request_icc_auth(
        &self,
        auth_context: i32,
        auth_data: &str,
        aid: &str,
        timeout: Duration,
    ) -> Result<IccIoResult, RadioClientError>;
    fn sim_imsi_fallback_identity(&self, aid: &str, timeout: Duration) -> Result<IsimIdentity, RadioClientError>;
}

fn read_transparent_isim_ef<T: SimAkaRpc + ?Sized>(
    rpc: &T,
    file_id: i32,
    aid: &str,
    timeout: Duration,
) -> Option<String> {
    let get_resp = IccIo::read_cmd(ICC_CMD_GET_RESPONSE, file_id, ISIM_EF_PATH, 0, 0, 15, aid);
    let mut read_len = 64usize;
    if let Ok(resp) = rpc.sim_icc_io_for_app(&get_resp, timeout) {
        if let Ok(raw) = hex_decode(&resp.sim_response) {
            if let Some((sz, _)) = parse_icc_file_size_from_get_response(&raw) {
                if sz > 0 && sz <= 255 {
                    read_len = sz;
                }
            }
        }
    }
    let read_bin = IccIo::read_cmd(ICC_CMD_READ_BINARY, file_id, ISIM_EF_PATH, 0, 0, read_len as i32, aid);
    let res = rpc.sim_icc_io_for_app(&read_bin, timeout).ok()?;
    let mut bytes = hex_decode(&res.sim_response).ok()?;
    let parsed = parse_isim_tlv_utf8(&bytes);
    zeroize_bytes(&mut bytes);
    parsed
}

fn read_linear_isim_impu<T: SimAkaRpc + ?Sized>(rpc: &T, aid: &str, timeout: Duration) -> Vec<String> {
    let get_resp = IccIo::read_cmd(ICC_CMD_GET_RESPONSE, EF_IMPU, ISIM_EF_PATH, 0, 0, 15, aid);
    let mut rec_len = 64usize;
    let mut num_recs = 3usize;
    if let Ok(resp) = rpc.sim_icc_io_for_app(&get_resp, timeout) {
        if let Ok(raw) = hex_decode(&resp.sim_response) {
            if let Some((total, rec)) = parse_icc_file_size_from_get_response(&raw) {
                if rec > 0 && rec <= 255 {
                    rec_len = rec;
                    num_recs = (total / rec).clamp(1, 8);
                }
            }
        }
    }
    let mut out = Vec::new();
    for rec_idx in 1..=num_recs {
        let cmd = IccIo::read_cmd(
            ICC_CMD_READ_RECORD,
            EF_IMPU,
            ISIM_EF_PATH,
            rec_idx as i32,
            4, // absolute record mode (TS 11.11 9.2.5)
            rec_len as i32,
            aid,
        );
        let Ok(res) = rpc.sim_icc_io_for_app(&cmd, timeout) else {
            break;
        };
        let Ok(mut bytes) = hex_decode(&res.sim_response) else {
            continue;
        };
        if let Some(uri) = parse_isim_tlv_utf8(&bytes) {
            out.push(uri);
        }
        zeroize_bytes(&mut bytes);
    }
    out
}

fn cached_or_fetch_card_status<T: SimAkaRpc + ?Sized>(
    rpc: &T,
    timeout: Duration,
) -> Result<CardStatus, RadioClientError> {
    if let Some(card) = rpc.cached_sim_card_status().filter(|c| !c.applications.is_empty()) {
        return Ok(card);
    }
    rpc.sim_card_status(timeout)
}

fn select_auth_aids<T: SimAkaRpc + ?Sized>(
    rpc: &T,
    timeout: Duration,
) -> Result<(Option<String>, Option<String>), RadioClientError> {
    let card = cached_or_fetch_card_status(rpc, timeout)?;
    let isim = card.applications.iter().find(|a| a.aid.starts_with(ISIM_AID_PREFIX)).map(|a| a.aid.clone());
    let usim = card
        .applications
        .iter()
        .find(|a| a.aid.starts_with(USIM_AID_PREFIX))
        .or_else(|| card.primary_app().filter(|a| !a.aid.starts_with(ISIM_AID_PREFIX)))
        .map(|a| a.aid.clone());
    Ok((isim, usim))
}

pub(crate) fn isim_resolve_identity<T: SimAkaRpc + ?Sized>(
    rpc: &T,
    timeout: Duration,
) -> Result<IsimIdentity, RadioClientError> {
    let card = cached_or_fetch_card_status(rpc, timeout)?;
    if let Some(isim) = card.applications.iter().find(|a| a.aid.starts_with(ISIM_AID_PREFIX)) {
        if let (Some(impi), Some(domain)) = (
            read_transparent_isim_ef(rpc, EF_IMPI, &isim.aid, timeout),
            read_transparent_isim_ef(rpc, EF_DOMAIN, &isim.aid, timeout),
        ) {
            let impu = read_linear_isim_impu(rpc, &isim.aid, timeout);
            return Ok(IsimIdentity { impi, domain, impu, from_isim: true });
        }
    }
    let usim_aid = card.primary_app().map(|a| a.aid.clone()).unwrap_or_default();
    if usim_aid.is_empty() {
        return Err(RadioClientError::UnexpectedPayload);
    }
    rpc.sim_imsi_fallback_identity(&usim_aid, timeout)
}

fn format_radio_err(err: &RadioClientError) -> String {
    match err {
        RadioClientError::RadioError(code) => code.to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn isim_authenticate_aka<T: SimAkaRpc + ?Sized>(
    rpc: &T,
    rand: &[u8; 16],
    autn: &[u8; 16],
    timeout: Duration,
) -> Result<SimAuthResult, RadioClientError> {
    let (isim_aid, usim_aid) = select_auth_aids(rpc, timeout)?;
    let (aid_kind, primary_aid) = match isim_aid {
        Some(aid) => ("isim", aid),
        None => ("usim", usim_aid.clone().unwrap_or_default()),
    };
    let auth_data = encode_aka_auth_data(rand, autn);
    let res = match rpc.sim_request_icc_auth(AUTH_CONTEXT_EAP_AKA, &auth_data, &primary_aid, timeout) {
        Ok(ok) => ok,
        Err(err) => {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: sim aka auth failed aid_kind={aid_kind} auth_context={AUTH_CONTEXT_EAP_AKA} radio_err={}",
                    format_radio_err(&err)
                ),
            );
            if aid_kind == "isim" && matches!(err, RadioClientError::RadioError(38 | 6)) {
                if let Some(usim) = usim_aid.filter(|u| !u.is_empty() && u != &primary_aid) {
                    match rpc.sim_request_icc_auth(AUTH_CONTEXT_EAP_AKA, &auth_data, &usim, timeout) {
                        Ok(ok2) => {
                            onebridges::log::log(
                                onebridges::log::Level::Info,
                                &format!(
                                    "cell: ims: sim aka auth fallback succeeded aid_kind=usim auth_context={AUTH_CONTEXT_EAP_AKA}"
                                ),
                            );
                            return decode_sim_auth_response(&ok2.sim_response).map_err(|rc| {
                                onebridges::log::log(
                                    onebridges::log::Level::Info,
                                    &format!(
                                        "cell: ims: sim aka decode failed aid_kind=usim auth_context={AUTH_CONTEXT_EAP_AKA} sw1=0x{:02x} sw2=0x{:02x} rc={rc}",
                                        ok2.sw1, ok2.sw2
                                    ),
                                );
                                RadioClientError::UnexpectedPayload
                            });
                        }
                        Err(err2) => {
                            onebridges::log::log(
                                onebridges::log::Level::Info,
                                &format!(
                                    "cell: ims: sim aka auth fallback failed aid_kind=usim auth_context={AUTH_CONTEXT_EAP_AKA} radio_err={}",
                                    format_radio_err(&err2)
                                ),
                            );
                            return Err(err2);
                        }
                    }
                }
            }
            return Err(err);
        }
    };
    decode_sim_auth_response(&res.sim_response).map_err(|rc| {
        onebridges::log::log(
            onebridges::log::Level::Info,
            &format!(
                "cell: ims: sim aka decode failed aid_kind={aid_kind} auth_context={AUTH_CONTEXT_EAP_AKA} sw1=0x{:02x} sw2=0x{:02x} rc={rc}",
                res.sw1, res.sw2
            ),
        );
        RadioClientError::UnexpectedPayload
    })
}

// ---- Voice Dispatcher & Live Binder Client ------------------------------------------------------------------------

const VOICE_OBJ_BASE: u64 = 0x4f56_4f49_0000; // "OVOI"
pub const OBJ_VOICE_RESP: u64 = VOICE_OBJ_BASE | 0x01;
pub const OBJ_VOICE_IND: u64 = VOICE_OBJ_BASE | 0x02;
const SIM_EXT_OBJ_BASE: u64 = 0x4f53_494d_0000; // "OSIM"
pub const OBJ_SIM_EXT_RESP: u64 = SIM_EXT_OBJ_BASE | 0x01;
pub const OBJ_SIM_EXT_IND: u64 = SIM_EXT_OBJ_BASE | 0x02;

fn slot_obj(slot: RadioSlot, base: u64) -> u64 {
    base | ((slot.number() as u64) << 8)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoiceResponsePayload {
    Void,
    CurrentCalls(Vec<RadioCall>),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceSolicitedReply {
    pub info: RadioResponseInfo,
    pub payload: VoiceResponsePayload,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoiceSlotState {
    pub calls: Vec<RadioCall>,
    pub call_state_changes: u32,
    pub ring_indications: u32,
    pub ringback_tone: bool,
    pub muted: bool,
    pub hal_died: bool,
}

pub type VoiceChangeFn = Arc<dyn Fn(&VoiceSlotState) + Send + Sync>;

pub struct VoiceDispatcher {
    slot: RadioSlot,
    inner: Mutex<VoiceDispatcherInner>,
    wake: Condvar,
}

struct VoiceDispatcherInner {
    state: VoiceSlotState,
    replies: BTreeMap<i32, VoiceSolicitedReply>,
    version: i32,
    on_change: Option<VoiceChangeFn>,
}

impl VoiceDispatcher {
    pub fn new(slot: RadioSlot, version: i32) -> Arc<Self> {
        let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        Arc::new(VoiceDispatcher {
            slot,
            inner: Mutex::new(VoiceDispatcherInner {
                state: VoiceSlotState::default(),
                replies: BTreeMap::new(),
                version: ver,
                on_change: None,
            }),
            wake: Condvar::new(),
        })
    }

    pub fn set_version(&self, version: i32) {
        let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).version = ver;
    }

    pub fn on_state_change(&self, cb: Option<VoiceChangeFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).on_change = cb;
    }

    pub fn snapshot(&self) -> VoiceSlotState {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state.clone()
    }

    pub fn on_hal_death(&self) {
        let cb = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.state.hal_died = true;
            self.wake.notify_all();
            g.on_change.as_ref().map(|c| (Arc::clone(c), g.state.clone()))
        };
        if let Some((f, st)) = cb {
            f(&st);
        }
    }

    pub fn wait_reply(&self, serial: i32, timeout: Duration) -> Result<VoiceSolicitedReply, RadioClientError> {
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

    pub fn dispatch(&self, object: u64, code: u32, r: &mut Reader<'_>) -> Result<(Parcel, bool), i32> {
        let obj_resp = slot_obj(self.slot, OBJ_VOICE_RESP);
        let obj_ind = slot_obj(self.slot, OBJ_VOICE_IND);
        let desc = if object == obj_resp {
            RADIO_VOICE_RESPONSE
        } else if object == obj_ind {
            RADIO_VOICE_INDICATION
        } else {
            return Err(aidl::UNKNOWN_TRANSACTION);
        };

        let ver = self.inner.lock().unwrap_or_else(PoisonError::into_inner).version;
        let (cb_ver, cb_hash) = voice_callback_version_and_hash(desc, ver);
        if let Some(std_reply) = aidl::standard(code, desc, cb_ver, cb_hash) {
            return Ok((std_reply, false));
        }

        if !r.token(desc) {
            return Err(aidl::BAD_TYPE);
        }

        let mut need_ack = false;
        if object == obj_resp {
            match code {
                VOICE_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                }
                VOICE_RESP_GET_CURRENT_CALLS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let calls = RadioCall::decode_list(r)?;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        g.state.calls = calls.clone();
                    }
                    g.replies.insert(
                        info.serial,
                        VoiceSolicitedReply { info, payload: VoiceResponsePayload::CurrentCalls(calls) },
                    );
                    self.wake.notify_all();
                }
                VOICE_RESP_GET_MUTE | VOICE_RESP_IS_VONR_ENABLED => {
                    let info = RadioResponseInfo::decode(r)?;
                    let val = r.i32() != 0;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if code == VOICE_RESP_GET_MUTE && info.error == 0 {
                        g.state.muted = val;
                    }
                    g.replies
                        .insert(info.serial, VoiceSolicitedReply { info, payload: VoiceResponsePayload::Bool(val) });
                    self.wake.notify_all();
                }
                1..=38 => {
                    let info = RadioResponseInfo::decode(r)?;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, VoiceSolicitedReply { info, payload: VoiceResponsePayload::Void });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            need_ack = ind_type.needs_ack();
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            match code {
                VOICE_IND_CALL_STATE_CHANGED => {
                    g.state.call_state_changes += 1;
                }
                VOICE_IND_CALL_RING => {
                    g.state.ring_indications += 1;
                }
                VOICE_IND_INDICATE_RINGBACK_TONE => {
                    g.state.ringback_tone = r.i32() != 0;
                }
                _ => {}
            }
        }

        let cb = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.on_change.as_ref().map(|c| (Arc::clone(c), g.state.clone()))
        };
        if let Some((f, st)) = cb {
            f(&st);
        }

        let mut reply = Parcel::new();
        reply.put_ok();
        Ok((reply, need_ack))
    }
}

/// Active AIDL `IRadioVoice/slot{1,2}` client. Releases its binder handle on `Drop` so `rild` cleans up via
/// `AIBinder_linkToDeath` (without calling `setResponseFunctions(null, null)`).
pub struct VoiceClient {
    slot: RadioSlot,
    conn: Arc<Connection>,
    handle: AtomicI32,
    dispatcher: Arc<VoiceDispatcher>,
    serial: AtomicI32,
    closed: AtomicBool,
}

impl VoiceClient {
    pub fn open(device: Option<&str>, slot: RadioSlot) -> Result<Self, RadioClientError> {
        let dispatcher = VoiceDispatcher::new(slot, RADIO_AIDL_VERSION);
        let handle_slot: Arc<Mutex<Option<u32>>> = Arc::default();
        let conn_slot: Arc<Mutex<Option<Arc<Connection>>>> = Arc::default();

        let disp_cb = Arc::clone(&dispatcher);
        let h_cb = Arc::clone(&handle_slot);
        let c_cb = Arc::clone(&conn_slot);
        let disp_death = Arc::clone(&dispatcher);

        let conn = Connection::open(
            device,
            Some(Box::new(move |obj, code, _one_way, r| {
                let (reply, need_ack) = disp_cb.dispatch(obj, code, r)?;
                if need_ack {
                    let h = *h_cb.lock().unwrap_or_else(PoisonError::into_inner);
                    let c = c_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    if let (Some(handle), Some(conn)) = (h, c) {
                        let _ = conn.oneway(handle, VOICE_RESPONSE_ACK, &encode_response_ack(RADIO_VOICE));
                    }
                }
                Ok(reply)
            })),
            Some(Box::new(move |_| disp_death.on_hal_death())),
        )
        .map_err(|e| {
            let path = device.map_or_else(aidl::default_device, str::to_owned);
            RadioClientError::BinderOpen(format!("{path}: {}", onebridges::hal::binder::strerror(e.errno())))
        })?;
        let conn = Arc::new(conn);
        *conn_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&conn));

        let inst = slot.instance(RADIO_VOICE);
        let mut p = hal::parcel(SERVICE_MANAGER);
        p.put_str(&inst);
        let handle = conn
            .call(0, SM_GET_SERVICE, &p, |r| aidl::take_handle(&conn, r))
            .map_err(|_| RadioClientError::ServiceMissing(inst.clone()))?;

        let ok_desc = conn
            .call(handle, aidl::INTERFACE, &Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
            .ok()
            .is_some_and(|d| d == RADIO_VOICE);
        if !ok_desc {
            conn.release(handle);
            return Err(RadioClientError::ServiceMissing(inst));
        }

        let ver = conn
            .call(handle, aidl::GET_VERSION, &hal::parcel(RADIO_VOICE), aidl::take_i32)
            .unwrap_or(RADIO_AIDL_VERSION);
        dispatcher.set_version(ver);
        let _ = conn.watch(handle, slot_obj(slot, OBJ_VOICE_RESP));
        *handle_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);

        let set_p = encode_set_response_functions(
            RADIO_VOICE,
            Some(slot_obj(slot, OBJ_VOICE_RESP)),
            Some(slot_obj(slot, OBJ_VOICE_IND)),
        );
        if let Err(err) = conn.oneway(handle, VOICE_SET_RESPONSE_FUNCTIONS, &set_p) {
            conn.release(handle);
            return Err(RadioClientError::BinderCall(err));
        }

        Ok(VoiceClient {
            slot,
            conn,
            handle: AtomicI32::new(handle as i32),
            dispatcher,
            serial: AtomicI32::new(1),
            closed: AtomicBool::new(false),
        })
    }

    pub fn slot(&self) -> RadioSlot {
        self.slot
    }

    pub fn state(&self) -> VoiceSlotState {
        self.dispatcher.snapshot()
    }

    pub fn on_state_change(&self, cb: Option<VoiceChangeFn>) {
        self.dispatcher.on_state_change(cb);
    }

    fn raw_handle(&self) -> Result<u32, RadioClientError> {
        let h = self.handle.load(Ordering::Acquire);
        if h < 0 {
            Err(RadioClientError::ServiceMissing(self.slot.instance(RADIO_VOICE)))
        } else {
            Ok(h as u32)
        }
    }

    fn request(
        &self,
        code: u32,
        p: &Parcel,
        serial: i32,
        timeout: Duration,
    ) -> Result<VoiceResponsePayload, RadioClientError> {
        let h = self.raw_handle()?;
        self.conn.oneway(h, code, p).map_err(RadioClientError::BinderCall)?;
        let reply = self.dispatcher.wait_reply(serial, timeout)?;
        if reply.info.error != 0 {
            return Err(RadioClientError::RadioError(reply.info.error));
        }
        Ok(reply.payload)
    }

    pub fn is_vonr_enabled(&self, timeout: Duration) -> Result<bool, RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut p = Parcel::with_token(RADIO_VOICE);
        p.put_i32(s);
        match self.request(VOICE_IS_VONR_ENABLED, &p, s, timeout)? {
            VoiceResponsePayload::Bool(b) => Ok(b),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.dispatcher.on_state_change(None);
        release_handle_on_close(&self.handle, |h| self.conn.release(h));
    }
}

fn release_handle_on_close(handle: &AtomicI32, mut release: impl FnMut(u32)) {
    let h = handle.swap(-1, Ordering::AcqRel);
    if h >= 0 {
        release(h as u32);
    }
}

impl VoiceRadioBackend for VoiceClient {
    fn dial(&self, dial: &DialInfo, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_voice_dial(s, dial);
        self.request(VOICE_DIAL, &p, s, timeout).map(|_| ())
    }

    fn accept_call(&self, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_voice_accept_call(s);
        self.request(VOICE_ACCEPT_CALL, &p, s, timeout).map(|_| ())
    }

    fn hangup(&self, gsm_index: i32, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_voice_hangup(s, gsm_index);
        self.request(VOICE_HANGUP, &p, s, timeout).map(|_| ())
    }

    fn get_current_calls(&self, timeout: Duration) -> Result<Vec<RadioCall>, RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut p = Parcel::with_token(RADIO_VOICE);
        p.put_i32(s);
        match self.request(VOICE_GET_CURRENT_CALLS, &p, s, timeout)? {
            VoiceResponsePayload::CurrentCalls(calls) => Ok(calls),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    fn send_dtmf(&self, digit: char, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut buf = [0u8; 4];
        let d = digit.encode_utf8(&mut buf);
        let p = encode_voice_send_dtmf(s, d);
        self.request(VOICE_SEND_DTMF, &p, s, timeout).map(|_| ())
    }

    fn set_mute(&self, muted: bool, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_voice_set_mute(s, muted);
        self.request(VOICE_SET_MUTE, &p, s, timeout).map(|_| ())
    }

    fn switch_waiting_or_holding_and_active(&self, timeout: Duration) -> Result<(), RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut p = Parcel::with_token(RADIO_VOICE);
        p.put_i32(s);
        self.request(VOICE_SWITCH_WAITING_OR_HOLDING_AND_ACTIVE, &p, s, timeout).map(|_| ())
    }
}

impl Drop for VoiceClient {
    fn drop(&mut self) {
        self.close();
    }
}

// ---- IRadioSim ISIM & AKA Dispatcher / Client --------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum SimExtPayload {
    CardStatus(CardStatus),
    Imsi(String),
    IccIo(IccIoResult),
}

impl Drop for SimExtPayload {
    fn drop(&mut self) {
        if let SimExtPayload::Imsi(s) = self {
            zeroize_string(s);
        }
    }
}

pub struct SimExtReply {
    pub info: RadioResponseInfo,
    pub payload: SimExtPayload,
}

pub struct SimExtDispatcher {
    slot: RadioSlot,
    inner: Mutex<SimExtInner>,
    wake: Condvar,
}

struct SimExtInner {
    replies: BTreeMap<i32, SimExtReply>,
    card: Option<CardStatus>,
    card_dirty: bool,
    version: i32,
    hal_died: bool,
}

impl SimExtDispatcher {
    pub fn new(slot: RadioSlot, version: i32) -> Arc<Self> {
        let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        Arc::new(SimExtDispatcher {
            slot,
            inner: Mutex::new(SimExtInner {
                replies: BTreeMap::new(),
                card: None,
                card_dirty: false,
                version: ver,
                hal_died: false,
            }),
            wake: Condvar::new(),
        })
    }

    pub(crate) fn cached_card_status(&self) -> Option<CardStatus> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (!g.card_dirty).then(|| g.card.clone()).flatten().filter(|c| !c.applications.is_empty())
    }

    pub fn set_version(&self, version: i32) {
        let ver = if version >= RADIO_AIDL_VERSION_V3 { RADIO_AIDL_VERSION_V3 } else { RADIO_AIDL_VERSION };
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).version = ver;
    }

    pub fn on_hal_death(&self) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.hal_died = true;
        self.wake.notify_all();
    }

    pub fn wait_reply(&self, serial: i32, timeout: Duration) -> Result<SimExtReply, RadioClientError> {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(reply) = g.replies.remove(&serial) {
                return Ok(reply);
            }
            if g.hal_died {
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

    pub fn dispatch(&self, object: u64, code: u32, r: &mut Reader<'_>) -> Result<(Parcel, bool), i32> {
        let obj_resp = slot_obj(self.slot, OBJ_SIM_EXT_RESP);
        let obj_ind = slot_obj(self.slot, OBJ_SIM_EXT_IND);
        let desc = if object == obj_resp {
            RADIO_SIM_RESPONSE
        } else if object == obj_ind {
            RADIO_SIM_INDICATION
        } else {
            return Err(aidl::UNKNOWN_TRANSACTION);
        };

        let ver = self.inner.lock().unwrap_or_else(PoisonError::into_inner).version;
        let (cb_ver, cb_hash) = voice_callback_version_and_hash(desc, ver);
        if let Some(std_reply) = aidl::standard(code, desc, cb_ver, cb_hash) {
            return Ok((std_reply, false));
        }

        if !r.token(desc) {
            return Err(aidl::BAD_TYPE);
        }

        let mut need_ack = false;
        if object == obj_resp {
            match code {
                SIM_RESP_ACK_REQUEST => {
                    let _serial = r.i32();
                }
                SIM_RESP_GET_ICC_CARD_STATUS => {
                    let info = RadioResponseInfo::decode(r)?;
                    let card = CardStatus::decode(r)?;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if info.error == 0 {
                        g.card = Some(card.clone());
                        g.card_dirty = false;
                    }
                    g.replies.insert(info.serial, SimExtReply { info, payload: SimExtPayload::CardStatus(card) });
                    self.wake.notify_all();
                }
                SIM_RESP_GET_IMSI_FOR_APP => {
                    let info = RadioResponseInfo::decode(r)?;
                    let imsi = r.string(64).ok_or(aidl::BAD_TYPE)?;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SimExtReply { info, payload: SimExtPayload::Imsi(imsi) });
                    self.wake.notify_all();
                }
                SIM_RESP_ICC_IO_FOR_APP | SIM_RESP_REQUEST_ICC_SIM_AUTHENTICATION => {
                    let info = RadioResponseInfo::decode(r)?;
                    let res = IccIoResult::decode(r)?;
                    need_ack = info.response_type.needs_ack();
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.replies.insert(info.serial, SimExtReply { info, payload: SimExtPayload::IccIo(res) });
                    self.wake.notify_all();
                }
                _ => return Err(aidl::UNKNOWN_TRANSACTION),
            }
        } else {
            let ind_type = RadioIndicationType::from_i32(r.i32());
            if r.is_bad() {
                return Err(aidl::BAD_TYPE);
            }
            need_ack = ind_type.needs_ack();
            if code == SIM_IND_SIM_STATUS_CHANGED {
                self.inner.lock().unwrap_or_else(PoisonError::into_inner).card_dirty = true;
            }
        }

        let mut reply = Parcel::new();
        reply.put_ok();
        Ok((reply, need_ack))
    }
}

/// Dedicated `IRadioSim/slot{1,2}` AIDL client for ISIM EF reading and AKAv1 SIM authentication.
/// Releases its binder handle directly on `Drop` so `rild` cleans up via `AIBinder_linkToDeath`
/// (without calling `setResponseFunctions(null, null)`).
pub struct SimAkaClient {
    slot: RadioSlot,
    conn: Arc<Connection>,
    handle: AtomicI32,
    dispatcher: Arc<SimExtDispatcher>,
    serial: AtomicI32,
    closed: AtomicBool,
}

impl SimAkaClient {
    pub fn open(device: Option<&str>, slot: RadioSlot) -> Result<Self, RadioClientError> {
        let dispatcher = SimExtDispatcher::new(slot, RADIO_AIDL_VERSION);
        let handle_slot: Arc<Mutex<Option<u32>>> = Arc::default();
        let conn_slot: Arc<Mutex<Option<Arc<Connection>>>> = Arc::default();

        let disp_cb = Arc::clone(&dispatcher);
        let h_cb = Arc::clone(&handle_slot);
        let c_cb = Arc::clone(&conn_slot);
        let disp_death = Arc::clone(&dispatcher);

        let conn = Connection::open(
            device,
            Some(Box::new(move |obj, code, _one_way, r| {
                let (reply, need_ack) = disp_cb.dispatch(obj, code, r)?;
                if need_ack {
                    let h = *h_cb.lock().unwrap_or_else(PoisonError::into_inner);
                    let c = c_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    if let (Some(handle), Some(conn)) = (h, c) {
                        let _ = conn.oneway(handle, SIM_RESPONSE_ACK, &encode_response_ack(RADIO_SIM));
                    }
                }
                Ok(reply)
            })),
            Some(Box::new(move |_| disp_death.on_hal_death())),
        )
        .map_err(|e| {
            let path = device.map_or_else(aidl::default_device, str::to_owned);
            RadioClientError::BinderOpen(format!("{path}: {}", onebridges::hal::binder::strerror(e.errno())))
        })?;
        let conn = Arc::new(conn);
        *conn_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&conn));

        let inst = slot.instance(RADIO_SIM);
        let mut p = hal::parcel(SERVICE_MANAGER);
        p.put_str(&inst);
        let handle = conn
            .call(0, SM_GET_SERVICE, &p, |r| aidl::take_handle(&conn, r))
            .map_err(|_| RadioClientError::ServiceMissing(inst.clone()))?;

        let ok_desc = conn
            .call(handle, aidl::INTERFACE, &Parcel::new(), |r| r.string(127).ok_or(-libc::EPROTO))
            .ok()
            .is_some_and(|d| d == RADIO_SIM);
        if !ok_desc {
            conn.release(handle);
            return Err(RadioClientError::ServiceMissing(inst));
        }

        let ver =
            conn.call(handle, aidl::GET_VERSION, &hal::parcel(RADIO_SIM), aidl::take_i32).unwrap_or(RADIO_AIDL_VERSION);
        dispatcher.set_version(ver);
        let _ = conn.watch(handle, slot_obj(slot, OBJ_SIM_EXT_RESP));
        *handle_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);

        let set_p = encode_set_response_functions(
            RADIO_SIM,
            Some(slot_obj(slot, OBJ_SIM_EXT_RESP)),
            Some(slot_obj(slot, OBJ_SIM_EXT_IND)),
        );
        if let Err(err) = conn.oneway(handle, SIM_SET_RESPONSE_FUNCTIONS, &set_p) {
            conn.release(handle);
            return Err(RadioClientError::BinderCall(err));
        }

        Ok(SimAkaClient {
            slot,
            conn,
            handle: AtomicI32::new(handle as i32),
            dispatcher,
            serial: AtomicI32::new(1),
            closed: AtomicBool::new(false),
        })
    }

    fn raw_handle(&self) -> Result<u32, RadioClientError> {
        let h = self.handle.load(Ordering::Acquire);
        if h < 0 {
            Err(RadioClientError::ServiceMissing(self.slot.instance(RADIO_SIM)))
        } else {
            Ok(h as u32)
        }
    }

    fn request(
        &self,
        code: u32,
        p: &Parcel,
        serial: i32,
        timeout: Duration,
    ) -> Result<SimExtPayload, RadioClientError> {
        let h = self.raw_handle()?;
        self.conn.oneway(h, code, p).map_err(RadioClientError::BinderCall)?;
        let reply = self.dispatcher.wait_reply(serial, timeout)?;
        if reply.info.error != 0 {
            return Err(RadioClientError::RadioError(reply.info.error));
        }
        Ok(reply.payload)
    }

    pub fn get_card_status(&self, timeout: Duration) -> Result<CardStatus, RadioClientError> {
        if let Some(card) = self.dispatcher.cached_card_status() {
            return Ok(card);
        }
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut p = Parcel::with_token(RADIO_SIM);
        p.put_i32(s);
        match self.request(SIM_GET_ICC_CARD_STATUS, &p, s, timeout)? {
            SimExtPayload::CardStatus(ref c) => Ok(c.clone()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn icc_io_for_app(&self, io: &IccIo, timeout: Duration) -> Result<IccIoResult, RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_icc_io_for_app(s, io);
        match self.request(SIM_ICC_IO_FOR_APP, &p, s, timeout)? {
            SimExtPayload::IccIo(ref r) => Ok(r.clone()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn request_icc_sim_auth(
        &self,
        auth_context: i32,
        auth_data: &str,
        aid: &str,
        timeout: Duration,
    ) -> Result<IccIoResult, RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let p = encode_request_icc_sim_authentication(s, auth_context, auth_data, aid);
        match self.request(SIM_REQUEST_ICC_SIM_AUTHENTICATION, &p, s, timeout)? {
            SimExtPayload::IccIo(ref r) => Ok(r.clone()),
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        release_handle_on_close(&self.handle, |h| self.conn.release(h));
    }
}

impl SimAkaRpc for SimAkaClient {
    fn cached_sim_card_status(&self) -> Option<CardStatus> {
        self.dispatcher.cached_card_status()
    }

    fn sim_card_status(&self, timeout: Duration) -> Result<CardStatus, RadioClientError> {
        self.get_card_status(timeout)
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
        self.request_icc_sim_auth(auth_context, auth_data, aid, timeout)
    }

    fn sim_imsi_fallback_identity(&self, aid: &str, timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
        let s = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut p = Parcel::with_token(RADIO_SIM);
        p.put_i32(s);
        p.put_str(aid);
        let mut resp = self.request(SIM_GET_IMSI_FOR_APP, &p, s, timeout)?;
        match resp {
            SimExtPayload::Imsi(ref mut raw_imsi) => {
                derive_imsi_fallback_and_zeroize(raw_imsi, None).ok_or(RadioClientError::UnexpectedPayload)
            }
            _ => Err(RadioClientError::UnexpectedPayload),
        }
    }
}

impl SimAkaBackend for SimAkaClient {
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

impl Drop for SimAkaClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_descriptors_hashes_and_call_parcel_roundtrip() {
        assert_eq!(RADIO_VOICE_HASH, "8c5e0d53dc67b5ed221b2da0570a17684d973a20");
        assert_eq!(RADIO_VOICE_V3_HASH, "78fb79bcb32590a868b3eb7affb39ab90e4ca782");
        assert_eq!(voice_callback_version_and_hash(RADIO_VOICE_RESPONSE, 3), (3, RADIO_VOICE_V3_HASH));
        assert_eq!(voice_callback_version_and_hash(RADIO_VOICE_INDICATION, 2), (2, RADIO_VOICE_HASH));

        let dial = DialInfo { address: "+15551234567".into(), clir: 0, uus_info: Vec::new() };
        let dial_dbg = format!("{dial:?}");
        assert!(!dial_dbg.contains("5551234567"), "{dial_dbg}");
        assert!(dial_dbg.contains("addr_len: 12"), "{dial_dbg}");

        let p = encode_voice_dial(42, &dial);
        let mut r = p.reader();
        assert!(r.token(RADIO_VOICE));
        assert_eq!(r.i32(), 42);
        let dec_dial = DialInfo::decode(&mut r).unwrap();
        assert_eq!(dec_dial, dial);

        let calls = vec![RadioCall {
            state: CallState::Active,
            index: 1,
            toa: 145,
            is_mpty: false,
            is_mt: true,
            als: 0,
            is_voice: true,
            is_voice_privacy: false,
            number: "+15559876543".into(),
            number_presentation: 0,
            name: "Alice Private".into(),
            name_presentation: 0,
            uus_info: Vec::new(),
            audio_quality: AudioQuality::AmrWb,
            forwarded_number: "+15550001111".into(),
        }];
        let call_dbg = format!("{calls:?}");
        assert!(!call_dbg.contains("5559876543") && !call_dbg.contains("Alice"), "{call_dbg}");

        let mut cp = Parcel::new();
        RadioCall::encode_list(&mut cp, &calls);
        let dec_calls = RadioCall::decode_list(&mut cp.reader()).unwrap();
        assert_eq!(dec_calls, calls);
    }

    #[test]
    fn isim_tlv_fcp_and_usim_fallback_redaction() {
        // 0x80 TLV containing IMPI (33 bytes = 0x21)
        let tlv_impi = b"\x80\x21310280123456789@ims.mnc280.mcc310\xff\xff";
        assert_eq!(parse_isim_tlv_utf8(tlv_impi).as_deref(), Some("310280123456789@ims.mnc280.mcc310"));

        // ISO 7816-4 FCP (0x62) with 0x82 record length 48 and 0x80 total size 144
        let fcp = [0x62, 0x0f, 0x82, 0x05, 0x42, 0x21, 0x00, 0x30, 0x03, 0x80, 0x02, 0x00, 0x90];
        assert_eq!(parse_icc_file_size_from_get_response(&fcp), Some((144, 48)));

        // Legacy TS 51.011 15-byte GET_RESPONSE
        let ts51 = [0, 0, 0x00, 0x40, 0x6F, 0x02, 4, 0, 0, 0, 0, 0, 0, 0, 32];
        assert_eq!(parse_icc_file_size_from_get_response(&ts51), Some((64, 32)));

        // USIM IMSI fallback & immediate zeroization + Debug redaction
        let mut raw_imsi = String::from("310280999888777");
        let id = derive_imsi_fallback_and_zeroize(&mut raw_imsi, Some(3)).unwrap();
        assert!(raw_imsi.is_empty());
        assert_eq!(id.domain, "ims.mnc280.mcc310.3gppnetwork.org");
        assert_eq!(id.impi, "310280999888777@ims.mnc280.mcc310.3gppnetwork.org");
        assert_eq!(id.impu, vec!["sip:310280999888777@ims.mnc280.mcc310.3gppnetwork.org"]);
        assert!(!id.from_isim);
        let dbg = format!("{id:?}");
        assert!(!dbg.contains("310280999888777"), "{dbg}");
        assert!(dbg.contains("has_impi: true"), "{dbg}");
    }

    #[test]
    fn aka_challenge_and_sim_auth_response_decode() {
        let rand = [0x11u8; 16];
        let autn = [0x22u8; 16];
        let b64 = encode_aka_auth_data(&rand, &autn);
        let raw = base64_decode(&b64).unwrap();
        assert_eq!(raw.len(), 34);
        assert_eq!(raw[0], 16);
        assert_eq!(&raw[1..17], &rand);
        assert_eq!(raw[17], 16);
        assert_eq!(&raw[18..34], &autn);

        // 0xDB success: RES(8), CK(16), IK(16)
        let mut ok_bytes = vec![0xDB, 8];
        ok_bytes.extend_from_slice(&[0xA7; 8]);
        ok_bytes.push(16);
        ok_bytes.extend_from_slice(&[0xB8; 16]);
        ok_bytes.push(16);
        ok_bytes.extend_from_slice(&[0xC9; 16]);
        let ok_res = decode_sim_auth_response(&base64_encode(&ok_bytes)).unwrap();
        let dbg = format!("{ok_res:?}").to_ascii_lowercase();
        assert!(!dbg.contains("a7") && !dbg.contains("b8") && !dbg.contains("c9"), "{dbg}");
        match &ok_res {
            SimAuthResult::Success(keys) => {
                assert_eq!(keys.res, vec![0xA7; 8]);
                assert_eq!(keys.ck, vec![0xB8; 16]);
                assert_eq!(keys.ik, vec![0xC9; 16]);
            }
            _ => panic!("expected Success"),
        }

        // 0xDC AUTS resync (14 bytes)
        let mut auts_bytes = vec![0xDC, 14];
        auts_bytes.extend_from_slice(&[0x55; 14]);
        let auts_res = decode_sim_auth_response(&base64_encode(&auts_bytes)).unwrap();
        match &auts_res {
            SimAuthResult::AutsResync(a) => assert_eq!(a, &vec![0x55; 14]),
            _ => panic!("expected AutsResync"),
        }
    }

    #[test]
    fn icc_io_encodes_empty_non_nullable_strings_as_empty_not_null() {
        let io = IccIo::read_cmd(ICC_CMD_READ_BINARY, EF_IMPI, ISIM_EF_PATH, 0, 0, 32, "");
        let p = encode_icc_io_for_app(7, &io);
        let mut r = p.reader();
        assert!(r.token(RADIO_SIM));
        assert_eq!(r.i32(), 7);
        let decoded = IccIo::decode(&mut r).expect("non-nullable empty strings must decode cleanly");
        assert_eq!(decoded, io);

        // Verify on wire that data, pin2, and aid have length prefix 0 (empty String16), never -1 (NULL).
        let mut raw_r = p.reader();
        assert!(raw_r.token(RADIO_SIM));
        assert_eq!(raw_r.i32(), 7);
        let _end = raw_r.parcelable().unwrap();
        let _cmd = raw_r.i32();
        let _fid = raw_r.i32();
        let _path = raw_r.string(64).unwrap();
        let _p1 = raw_r.i32();
        let _p2 = raw_r.i32();
        let _p3 = raw_r.i32();
        assert_eq!(raw_r.i32(), 0, "data must be non-null empty string (len=0)");
        let _data_nul = raw_r.i32();
        assert_eq!(raw_r.i32(), 0, "pin2 must be non-null empty string (len=0)");
        let _pin2_nul = raw_r.i32();
        assert_eq!(raw_r.i32(), 0, "aid must be non-null empty string (len=0)");
    }

    #[test]
    fn close_releases_handle_once_without_null_set_response_functions() {
        let handle = AtomicI32::new(7);
        let mut released = Vec::new();
        release_handle_on_close(&handle, |h| released.push(h));
        assert_eq!(released, vec![7]);
        assert_eq!(handle.load(Ordering::Acquire), -1);

        // Repeat close must be a no-op.
        released.clear();
        release_handle_on_close(&handle, |h| released.push(h));
        assert!(released.is_empty());
    }

    #[test]
    fn isim_aka_retries_usim_once_on_radio_error_38_and_6() {
        use crate::iradio::{AppState, AppStatus, AppType, CardState, PinState};
        struct MockAkaRpc {
            isim_err: i32,
            attempts: Mutex<Vec<String>>,
        }
        impl SimAkaRpc for MockAkaRpc {
            fn sim_card_status(&self, _timeout: Duration) -> Result<CardStatus, RadioClientError> {
                Ok(CardStatus {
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
                })
            }
            fn sim_icc_io_for_app(&self, _io: &IccIo, _timeout: Duration) -> Result<IccIoResult, RadioClientError> {
                unreachable!()
            }
            fn sim_request_icc_auth(
                &self,
                _auth_context: i32,
                _auth_data: &str,
                aid: &str,
                _timeout: Duration,
            ) -> Result<IccIoResult, RadioClientError> {
                self.attempts.lock().unwrap().push(aid.to_owned());
                if aid.starts_with(ISIM_AID_PREFIX) {
                    return Err(RadioClientError::RadioError(self.isim_err));
                }
                let mut ok_bytes = vec![0xDB, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 4, 9, 10, 11, 12];
                let sim_response = base64_encode(&ok_bytes);
                zeroize_bytes(&mut ok_bytes);
                Ok(IccIoResult { sw1: 0x90, sw2: 0x00, sim_response })
            }
            fn sim_imsi_fallback_identity(
                &self,
                _aid: &str,
                _timeout: Duration,
            ) -> Result<IsimIdentity, RadioClientError> {
                unreachable!()
            }
        }

        let rand = [0x11u8; 16];
        let autn = [0x22u8; 16];
        for err_code in [38, 6] {
            let rpc = MockAkaRpc { isim_err: err_code, attempts: Mutex::new(Vec::new()) };
            let res = isim_authenticate_aka(&rpc, &rand, &autn, Duration::from_secs(1)).unwrap();
            assert!(matches!(res, SimAuthResult::Success(_)));
            let attempts = rpc.attempts.lock().unwrap();
            assert_eq!(attempts.len(), 2);
            assert!(attempts[0].starts_with(ISIM_AID_PREFIX));
            assert!(attempts[1].starts_with(USIM_AID_PREFIX));
        }

        // Other radio errors (e.g. 1) must not retry USIM.
        let rpc_other = MockAkaRpc { isim_err: 1, attempts: Mutex::new(Vec::new()) };
        let err = isim_authenticate_aka(&rpc_other, &rand, &autn, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err, RadioClientError::RadioError(1));
        assert_eq!(rpc_other.attempts.lock().unwrap().len(), 1);
    }

    #[test]
    fn select_auth_aids_uses_cached_card_when_populated_and_falls_back_when_empty() {
        use crate::iradio::{AppState, AppStatus, AppType, CardState, PinState};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CachedMockRpc {
            cached: Option<CardStatus>,
            live: CardStatus,
            live_calls: AtomicUsize,
        }
        impl SimAkaRpc for CachedMockRpc {
            fn cached_sim_card_status(&self) -> Option<CardStatus> {
                self.cached.clone()
            }
            fn sim_card_status(&self, _timeout: Duration) -> Result<CardStatus, RadioClientError> {
                self.live_calls.fetch_add(1, Ordering::Relaxed);
                Ok(self.live.clone())
            }
            fn sim_icc_io_for_app(&self, _io: &IccIo, _timeout: Duration) -> Result<IccIoResult, RadioClientError> {
                unreachable!()
            }
            fn sim_request_icc_auth(
                &self,
                _auth_context: i32,
                _auth_data: &str,
                _aid: &str,
                _timeout: Duration,
            ) -> Result<IccIoResult, RadioClientError> {
                unreachable!()
            }
            fn sim_imsi_fallback_identity(
                &self,
                _aid: &str,
                _timeout: Duration,
            ) -> Result<IsimIdentity, RadioClientError> {
                unreachable!()
            }
        }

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

        // Populated cached CardStatus avoids binder getIccCardStatus RPC completely.
        let rpc_cached = CachedMockRpc {
            cached: Some(populated.clone()),
            live: CardStatus::default(),
            live_calls: AtomicUsize::new(0),
        };
        let (isim, usim) = select_auth_aids(&rpc_cached, Duration::from_secs(1)).unwrap();
        assert_eq!(isim.as_deref(), Some(format!("{ISIM_AID_PREFIX}0001").as_str()));
        assert_eq!(usim.as_deref(), Some(format!("{USIM_AID_PREFIX}0001").as_str()));
        assert_eq!(rpc_cached.live_calls.load(Ordering::Relaxed), 0);

        // Cached CardStatus with empty applications falls back to live sim_card_status RPC.
        let empty_cached = CardStatus { card_state: CardState::Present, ..Default::default() };
        let rpc_empty = CachedMockRpc { cached: Some(empty_cached), live: populated, live_calls: AtomicUsize::new(0) };
        let (isim2, usim2) = select_auth_aids(&rpc_empty, Duration::from_secs(1)).unwrap();
        assert_eq!(isim2.as_deref(), Some(format!("{ISIM_AID_PREFIX}0001").as_str()));
        assert_eq!(usim2.as_deref(), Some(format!("{USIM_AID_PREFIX}0001").as_str()));
        assert_eq!(rpc_empty.live_calls.load(Ordering::Relaxed), 1);
    }
}
