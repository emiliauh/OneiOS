// SPDX-License-Identifier: MIT
//! Frozen Android Stable AIDL v2 (Samsung S24 Ultra, vendor SDK 34) and v3 (Samsung S25 Ultra, Android 17 / One UI 9.0)
//! wire protocol for Samsung `rild` (`docs/cellular.md`):
//! - `android.hardware.radio.modem.IRadioModem` / `IRadioModemResponse` / `IRadioModemIndication`
//! - `android.hardware.radio.sim.IRadioSim` / `IRadioSimResponse` / `IRadioSimIndication`
//! - `android.hardware.radio.network.IRadioNetwork` / `IRadioNetworkResponse` / `IRadioNetworkIndication`
//! - `android.hardware.radio.data.IRadioData` / `IRadioDataResponse` / `IRadioDataIndication`
//! - `android.hardware.radio.messaging.IRadioMessaging` / `IRadioMessagingResponse` / `IRadioMessagingIndication`
//! - `android.hardware.radio.config.IRadioConfig` / `IRadioConfigResponse` / `IRadioConfigIndication`
//!
//! Transaction codes and parcelable field layouts match AOSP's frozen `aidl_api/.../{2,3}/` snapshots,
//! whose SHA-1 hashes were verified directly against live SM-S928B (`S928BXXS6EZJ1`, v2) and SM-S938U (Android 17 /
//! One UI 9.0, v3) `rild` via `GET_VERSION` (2/3) and `GET_HASH`. All v2 method ordinals remain unchanged in v3; v3
//! only appends new methods at the end of `IRadioModemIndication`, `IRadioNetwork{,Response,Indication}`,
//! `IRadioConfig`, and appends `infrastructureBitmap` at the end of `DataProfileInfo`.
//!
//! Privacy invariant: ICCID, EID, ATR, SIM AID/labels (redacted in `Debug`), raw IMSIs (zeroized immediately after
//! extracting at most 6 home MCC+MNC prefix digits), cell tower identifiers (`ci`/`nci`/`pci`/`tac`/`lac` discarded
//! during `CellIdentity` decode while retaining only RF `mcc`/`mnc`/`band`/`arfcn`/`bandwidth`), SMSC numbers, sender
//! phone numbers, and SMS bodies/raw PDUs are never persisted in decoded structs or logged.

use onebridges::hal::aidl::{Parcel, Reader};
use std::fmt;

/// Default frozen AIDL version served by Samsung `rild` on SM-S928B (vendor SDK 34).
pub const RADIO_AIDL_VERSION: i32 = 2;
/// Frozen AIDL version served by Samsung `rild` on SM-S938U (Android 17 / One UI 9.0).
pub const RADIO_AIDL_VERSION_V3: i32 = 3;

// ---- Service descriptors & verified S24 Ultra (v2) / S25 Ultra (v3) hashes ----------------------------------------
pub const RADIO_MODEM: &str = "android.hardware.radio.modem.IRadioModem";
pub const RADIO_MODEM_RESPONSE: &str = "android.hardware.radio.modem.IRadioModemResponse";
pub const RADIO_MODEM_INDICATION: &str = "android.hardware.radio.modem.IRadioModemIndication";
pub const RADIO_MODEM_HASH: &str = "09927560afccc75a063944fbbab3af48099261ca";
pub const RADIO_MODEM_V3_HASH: &str = "8586a5528f0085c15cff4b6628f1b8153aca29ad";

pub const RADIO_SIM: &str = "android.hardware.radio.sim.IRadioSim";
pub const RADIO_SIM_RESPONSE: &str = "android.hardware.radio.sim.IRadioSimResponse";
pub const RADIO_SIM_INDICATION: &str = "android.hardware.radio.sim.IRadioSimIndication";
pub const RADIO_SIM_HASH: &str = "4f348cc7aca716cc41c09ea95895c4b261231035";
pub const RADIO_SIM_V3_HASH: &str = "ea7be3035be8d4869237a6478d2e0bb0efcc1e87";

pub const RADIO_NETWORK: &str = "android.hardware.radio.network.IRadioNetwork";
pub const RADIO_NETWORK_RESPONSE: &str = "android.hardware.radio.network.IRadioNetworkResponse";
pub const RADIO_NETWORK_INDICATION: &str = "android.hardware.radio.network.IRadioNetworkIndication";
pub const RADIO_NETWORK_HASH: &str = "1b6608f238bd0b1c642df315621a7b605eafc883";
pub const RADIO_NETWORK_V3_HASH: &str = "c45c122528c07c449ea08f6eacaace17bb7abc38";

pub const RADIO_DATA: &str = "android.hardware.radio.data.IRadioData";
pub const RADIO_DATA_RESPONSE: &str = "android.hardware.radio.data.IRadioDataResponse";
pub const RADIO_DATA_INDICATION: &str = "android.hardware.radio.data.IRadioDataIndication";
pub const RADIO_DATA_HASH: &str = "cb458326b02e0e87143f24118543e8cc7d6a9e8e";
pub const RADIO_DATA_V3_HASH: &str = "cd8913a3f9d39f1cc0a5fcf9e90257be94ec38df";

pub const RADIO_MESSAGING: &str = "android.hardware.radio.messaging.IRadioMessaging";
pub const RADIO_MESSAGING_RESPONSE: &str = "android.hardware.radio.messaging.IRadioMessagingResponse";
pub const RADIO_MESSAGING_INDICATION: &str = "android.hardware.radio.messaging.IRadioMessagingIndication";
pub const RADIO_MESSAGING_HASH: &str = "50aefda34c9dd40090c8d5925e71d5b84530c3d0";
pub const RADIO_MESSAGING_V3_HASH: &str = "30b0bc0e84679bc3b5ccb3a52da34c47cda6b7eb";

pub const RADIO_CONFIG: &str = "android.hardware.radio.config.IRadioConfig";
pub const RADIO_CONFIG_RESPONSE: &str = "android.hardware.radio.config.IRadioConfigResponse";
pub const RADIO_CONFIG_INDICATION: &str = "android.hardware.radio.config.IRadioConfigIndication";
pub const RADIO_CONFIG_INSTANCE: &str = "android.hardware.radio.config.IRadioConfig/default";
pub const RADIO_CONFIG_HASH: &str = "0be135cf3de9586d6aab5b8cb6af0ba425431743";
pub const RADIO_CONFIG_V3_HASH: &str = "1e3dcfffc1e90fc886cf5a22ecaa94601b115710";

/// Result of comparing a live service's `(version, hash)` against our pinned AOSP v2 (S24U) / v3 (S25U) snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioVersionMatch {
    V2S24U,
    V3S25U,
    Other,
}

impl RadioVersionMatch {
    pub fn label(self) -> &'static str {
        match self {
            RadioVersionMatch::V2S24U => "S24U v2 match",
            RadioVersionMatch::V3S25U => "S25U v3 match",
            RadioVersionMatch::Other => "different hash",
        }
    }
}

/// Returns `(v2_hash, v3_hash)` for any supported `IRadio*` interface or callback descriptor.
pub fn expected_hashes(descriptor: &str) -> Option<(&'static str, &'static str)> {
    match descriptor {
        RADIO_MODEM | RADIO_MODEM_RESPONSE | RADIO_MODEM_INDICATION => Some((RADIO_MODEM_HASH, RADIO_MODEM_V3_HASH)),
        RADIO_SIM | RADIO_SIM_RESPONSE | RADIO_SIM_INDICATION => Some((RADIO_SIM_HASH, RADIO_SIM_V3_HASH)),
        RADIO_NETWORK | RADIO_NETWORK_RESPONSE | RADIO_NETWORK_INDICATION => {
            Some((RADIO_NETWORK_HASH, RADIO_NETWORK_V3_HASH))
        }
        RADIO_DATA | RADIO_DATA_RESPONSE | RADIO_DATA_INDICATION => Some((RADIO_DATA_HASH, RADIO_DATA_V3_HASH)),
        RADIO_MESSAGING | RADIO_MESSAGING_RESPONSE | RADIO_MESSAGING_INDICATION => {
            Some((RADIO_MESSAGING_HASH, RADIO_MESSAGING_V3_HASH))
        }
        RADIO_CONFIG | RADIO_CONFIG_RESPONSE | RADIO_CONFIG_INDICATION => {
            Some((RADIO_CONFIG_HASH, RADIO_CONFIG_V3_HASH))
        }
        _ => None,
    }
}

/// Classifies a probed `(version, hash)` against frozen AOSP v2 (S24 Ultra) and v3 (S25 Ultra) snapshots.
pub fn classify_service_version(descriptor: &str, version: i32, hash: &str) -> RadioVersionMatch {
    let Some((v2, v3)) = expected_hashes(descriptor) else {
        return RadioVersionMatch::Other;
    };
    if version == RADIO_AIDL_VERSION && hash == v2 {
        RadioVersionMatch::V2S24U
    } else if version == RADIO_AIDL_VERSION_V3 && hash == v3 {
        RadioVersionMatch::V3S25U
    } else {
        RadioVersionMatch::Other
    }
}

/// Returns the `(version, hash)` pair our local callback object should report for `GET_VERSION` / `GET_HASH`.
pub fn callback_version_and_hash(descriptor: &str, version: i32) -> (i32, &'static str) {
    let Some((v2, v3)) = expected_hashes(descriptor) else {
        return (RADIO_AIDL_VERSION, "");
    };
    if version >= RADIO_AIDL_VERSION_V3 {
        (RADIO_AIDL_VERSION_V3, v3)
    } else {
        (RADIO_AIDL_VERSION, v2)
    }
}

// ---- Frozen v2/v3 transaction codes (1-based method order in AOSP aidl_api/.../{2,3}/*.aidl) ----------------------

// IRadioModem (v2 & v3 identical; v3 IRadioModemIndication appends onImeiMappingChanged at 11)
pub const MODEM_GET_BASEBAND_VERSION: u32 = 2;
pub const MODEM_GET_MODEM_STACK_STATUS: u32 = 6;
pub const MODEM_RESPONSE_ACK: u32 = 13;
pub const MODEM_SET_RESPONSE_FUNCTIONS: u32 = 17;
// IRadioModemResponse
pub const MODEM_RESP_ACK_REQUEST: u32 = 1;
pub const MODEM_RESP_GET_BASEBAND_VERSION: u32 = 3;
pub const MODEM_RESP_GET_MODEM_STACK_STATUS: u32 = 7;
// IRadioModemIndication
pub const MODEM_IND_MODEM_RESET: u32 = 2;
pub const MODEM_IND_RADIO_STATE_CHANGED: u32 = 4;
pub const MODEM_IND_RIL_CONNECTED: u32 = 5;
pub const MODEM_IND_ON_IMEI_MAPPING_CHANGED: u32 = 11; // v3 only (ignored, zero IMEI stored)

// IRadioSim (v2 & v3 identical)
pub const SIM_GET_ICC_CARD_STATUS: u32 = 9;
pub const SIM_GET_IMSI_FOR_APP: u32 = 10;
pub const SIM_RESPONSE_ACK: u32 = 20;
pub const SIM_SET_RESPONSE_FUNCTIONS: u32 = 28;
// IRadioSimResponse
pub const SIM_RESP_ACK_REQUEST: u32 = 1;
pub const SIM_RESP_GET_ICC_CARD_STATUS: u32 = 10;
pub const SIM_RESP_GET_IMSI_FOR_APP: u32 = 11;
// IRadioSimIndication
pub const SIM_IND_SIM_STATUS_CHANGED: u32 = 6;

// IRadioNetwork (v3 appends methods 30..=33, responses 32..=35, indications 16..=17; all v2 ordinals unchanged)
pub const NET_GET_ALLOWED_NETWORK_TYPES_BITMAP: u32 = 1;
pub const NET_GET_CELL_INFO_LIST: u32 = 6;
pub const NET_GET_DATA_REG_STATE: u32 = 7;
pub const NET_GET_OPERATOR: u32 = 10;
pub const NET_GET_SIGNAL_STRENGTH: u32 = 11;
pub const NET_IS_NR_DUAL_CONNECTIVITY_ENABLED: u32 = 15;
pub const NET_RESPONSE_ACK: u32 = 16;
pub const NET_SET_ALLOWED_NETWORK_TYPES_BITMAP: u32 = 17;
pub const NET_SET_NR_DUAL_CONNECTIVITY_STATE: u32 = 27;
pub const NET_SET_RESPONSE_FUNCTIONS: u32 = 28;
// IRadioNetworkResponse
pub const NET_RESP_ACK_REQUEST: u32 = 1;
pub const NET_RESP_GET_ALLOWED_NETWORK_TYPES_BITMAP: u32 = 2;
pub const NET_RESP_GET_CELL_INFO_LIST: u32 = 7;
pub const NET_RESP_GET_DATA_REG_STATE: u32 = 8;
pub const NET_RESP_GET_OPERATOR: u32 = 11;
pub const NET_RESP_GET_SIGNAL_STRENGTH: u32 = 12;
pub const NET_RESP_IS_NR_DUAL_CONNECTIVITY_ENABLED: u32 = 16;
pub const NET_RESP_SET_ALLOWED_NETWORK_TYPES_BITMAP: u32 = 17;
pub const NET_RESP_SET_NR_DUAL_CONNECTIVITY_STATE: u32 = 27;

/// AOSP `android.hardware.radio.RadioAccessFamily` bitmask constants (`1 << RadioTechnology.*`).
pub const RAF_LTE: i32 = 1 << 14;
pub const RAF_LTE_CA: i32 = 1 << 19;
pub const RAF_NR: i32 = 1 << 20;

/// AOSP `android.hardware.radio.network.NrDualConnectivityState` values.
pub const NR_DUAL_CONNECTIVITY_ENABLE: i8 = 1;
pub const NR_DUAL_CONNECTIVITY_DISABLE: i8 = 2;
pub const NR_DUAL_CONNECTIVITY_DISABLE_IMMEDIATE: i8 = 3;
// IRadioNetworkIndication
pub const NET_IND_CURRENT_SIGNAL_STRENGTH: u32 = 6;
pub const NET_IND_NETWORK_STATE_CHANGED: u32 = 9;
pub const NET_IND_VOICE_RADIO_TECH_CHANGED: u32 = 14;
pub const NET_IND_CELLULAR_IDENTIFIER_DISCLOSED: u32 = 16; // v3 only (ignored)
pub const NET_IND_SECURITY_ALGORITHMS_UPDATED: u32 = 17; // v3 only (ignored)

// IRadioData (v2 & v3 identical)
pub const DATA_DEACTIVATE_DATA_CALL: u32 = 3;
pub const DATA_GET_DATA_CALL_LIST: u32 = 4;
pub const DATA_RESPONSE_ACK: u32 = 7;
pub const DATA_SET_DATA_ALLOWED: u32 = 8;
pub const DATA_SET_DATA_PROFILE: u32 = 9;
pub const DATA_SET_INITIAL_ATTACH_APN: u32 = 11;
pub const DATA_SET_RESPONSE_FUNCTIONS: u32 = 12;
pub const DATA_SETUP_DATA_CALL: u32 = 13;
// IRadioDataResponse
pub const DATA_RESP_ACK_REQUEST: u32 = 1;
pub const DATA_RESP_DEACTIVATE_DATA_CALL: u32 = 4;
pub const DATA_RESP_GET_DATA_CALL_LIST: u32 = 5;
pub const DATA_RESP_SET_DATA_ALLOWED: u32 = 8;
pub const DATA_RESP_SET_DATA_PROFILE: u32 = 9;
pub const DATA_RESP_SET_INITIAL_ATTACH_APN: u32 = 11;
pub const DATA_RESP_SETUP_DATA_CALL: u32 = 12;
// IRadioDataIndication (v1/v2/v3: dataCallListChanged=1, keepaliveStatus=2, pcoData=3)
pub const DATA_IND_DATA_CALL_LIST_CHANGED: u32 = 1;
pub const DATA_IND_KEEPALIVE_STATUS: u32 = 2;
pub const DATA_IND_PCO_DATA: u32 = 3;

pub const PCO_ID_PCSCF_IPV6: i32 = 0x0001;
pub const PCO_ID_PCSCF_IPV4: i32 = 0x000C;

// IRadioConfig (v2 & v3 share ordinals 1..=8; no ack method)
pub const CONFIG_SET_PREFERRED_DATA_MODEM: u32 = 6;
pub const CONFIG_SET_RESPONSE_FUNCTIONS: u32 = 7;
// IRadioConfigResponse (v2 methods 1..=7; v3 appends #8)
pub const CONFIG_RESP_SET_PREFERRED_DATA_MODEM: u32 = 6;
// IRadioConfigIndication
pub const CONFIG_IND_SIM_SLOTS_STATUS_CHANGED: u32 = 1;

// IRadioMessaging (v2 & v3 identical; AOSP aidl_api/android.hardware.radio.messaging/2)
pub const MSG_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS: u32 = 3;
pub const MSG_GET_SMSC_ADDRESS: u32 = 8;
pub const MSG_RESPONSE_ACK: u32 = 10;
pub const MSG_SEND_SMS: u32 = 14;
pub const MSG_SET_RESPONSE_FUNCTIONS: u32 = 20;
// IRadioMessagingResponse (alphabetical: acknowledgeRequest is #4; getSmscAddressResponse is #9)
pub const MSG_RESP_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS: u32 = 3;
pub const MSG_RESP_ACK_REQUEST: u32 = 4;
pub const MSG_RESP_GET_SMSC_ADDRESS: u32 = 9;
pub const MSG_RESP_SEND_SMS: u32 = 15;
// IRadioMessagingIndication
pub const MSG_IND_NEW_SMS: u32 = 4;
pub const MSG_IND_NEW_SMS_ON_SIM: u32 = 5;
pub const MSG_IND_NEW_SMS_STATUS_REPORT: u32 = 6;
pub const MSG_IND_SIM_SMS_STORAGE_FULL: u32 = 7;

/// Dual-SIM logical radio slot served by Samsung `rild` (`slot1` / `slot2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RadioSlot {
    Slot1,
    Slot2,
}

impl RadioSlot {
    pub const ALL: [RadioSlot; 2] = [RadioSlot::Slot1, RadioSlot::Slot2];

    pub fn from_number(n: u8) -> Option<RadioSlot> {
        match n {
            1 => Some(RadioSlot::Slot1),
            2 => Some(RadioSlot::Slot2),
            _ => None,
        }
    }

    pub fn number(self) -> u8 {
        match self {
            RadioSlot::Slot1 => 1,
            RadioSlot::Slot2 => 2,
        }
    }

    /// 0-based logical modem/slot index (`0` for `slot1`, `1` for `slot2`).
    pub fn index(self) -> i8 {
        match self {
            RadioSlot::Slot1 => 0,
            RadioSlot::Slot2 => 1,
        }
    }

    pub fn suffix(self) -> &'static str {
        match self {
            RadioSlot::Slot1 => "slot1",
            RadioSlot::Slot2 => "slot2",
        }
    }

    pub fn instance(self, descriptor: &str) -> String {
        format!("{descriptor}/{}", self.suffix())
    }
}

// ---- Core enums ---------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum RadioResponseType {
    #[default]
    Solicited = 0,
    SolicitedAck = 1,
    SolicitedAckExp = 2,
}

impl RadioResponseType {
    pub fn from_i32(v: i32) -> RadioResponseType {
        match v {
            1 => RadioResponseType::SolicitedAck,
            2 => RadioResponseType::SolicitedAckExp,
            _ => RadioResponseType::Solicited,
        }
    }

    pub fn needs_ack(self) -> bool {
        self == RadioResponseType::SolicitedAckExp
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum RadioIndicationType {
    #[default]
    Unsolicited = 0,
    UnsolicitedAckExp = 1,
}

impl RadioIndicationType {
    pub fn from_i32(v: i32) -> RadioIndicationType {
        if v == 1 {
            RadioIndicationType::UnsolicitedAckExp
        } else {
            RadioIndicationType::Unsolicited
        }
    }

    pub fn needs_ack(self) -> bool {
        self == RadioIndicationType::UnsolicitedAckExp
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RadioState {
    Off,
    #[default]
    Unavailable,
    On,
    Unknown(i32),
}

impl RadioState {
    pub fn from_i32(v: i32) -> RadioState {
        match v {
            0 => RadioState::Off,
            1 => RadioState::Unavailable,
            10 => RadioState::On,
            other => RadioState::Unknown(other),
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            RadioState::Off => 0,
            RadioState::Unavailable => 1,
            RadioState::On => 10,
            RadioState::Unknown(v) => v,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            RadioState::Off => "off",
            RadioState::Unavailable => "unavailable",
            RadioState::On => "on",
            RadioState::Unknown(_) => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RadioResponseInfo {
    pub response_type: RadioResponseType,
    pub serial: i32,
    pub error: i32,
}

impl RadioResponseInfo {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.response_type as i32);
            p.put_i32(self.serial);
            p.put_i32(self.error);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<RadioResponseInfo, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let response_type = RadioResponseType::from_i32(r.i32());
        let serial = r.i32();
        let error = r.i32();
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(RadioResponseInfo { response_type, serial, error })
    }
}

// ---- IRadioSim: CardStatus & AppStatus ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CardState {
    #[default]
    Absent,
    Present,
    Error,
    Restricted,
    Unknown(i32),
}

impl CardState {
    pub fn from_i32(v: i32) -> CardState {
        match v {
            0 => CardState::Absent,
            1 => CardState::Present,
            2 => CardState::Error,
            3 => CardState::Restricted,
            other => CardState::Unknown(other),
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            CardState::Absent => 0,
            CardState::Present => 1,
            CardState::Error => 2,
            CardState::Restricted => 3,
            CardState::Unknown(v) => v,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            CardState::Absent => "absent",
            CardState::Present => "present",
            CardState::Error => "error",
            CardState::Restricted => "restricted",
            CardState::Unknown(_) => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PinState {
    #[default]
    Unknown,
    EnabledNotVerified,
    EnabledVerified,
    Disabled,
    EnabledBlocked,
    EnabledPermBlocked,
}

impl PinState {
    pub fn from_i32(v: i32) -> PinState {
        match v {
            1 => PinState::EnabledNotVerified,
            2 => PinState::EnabledVerified,
            3 => PinState::Disabled,
            4 => PinState::EnabledBlocked,
            5 => PinState::EnabledPermBlocked,
            _ => PinState::Unknown,
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            PinState::Unknown => 0,
            PinState::EnabledNotVerified => 1,
            PinState::EnabledVerified => 2,
            PinState::Disabled => 3,
            PinState::EnabledBlocked => 4,
            PinState::EnabledPermBlocked => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppType {
    #[default]
    Unknown,
    Sim,
    Usim,
    Ruim,
    Csim,
    Isim,
}

impl AppType {
    pub fn from_i32(v: i32) -> AppType {
        match v {
            1 => AppType::Sim,
            2 => AppType::Usim,
            3 => AppType::Ruim,
            4 => AppType::Csim,
            5 => AppType::Isim,
            _ => AppType::Unknown,
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            AppType::Unknown => 0,
            AppType::Sim => 1,
            AppType::Usim => 2,
            AppType::Ruim => 3,
            AppType::Csim => 4,
            AppType::Isim => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppState {
    #[default]
    Unknown,
    Detected,
    Pin,
    Puk,
    SubscriptionPerso,
    Ready,
}

impl AppState {
    pub fn from_i32(v: i32) -> AppState {
        match v {
            1 => AppState::Detected,
            2 => AppState::Pin,
            3 => AppState::Puk,
            4 => AppState::SubscriptionPerso,
            5 => AppState::Ready,
            _ => AppState::Unknown,
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            AppState::Unknown => 0,
            AppState::Detected => 1,
            AppState::Pin => 2,
            AppState::Puk => 3,
            AppState::SubscriptionPerso => 4,
            AppState::Ready => 5,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            AppState::Unknown => "unknown",
            AppState::Detected => "detected",
            AppState::Pin => "pin locked",
            AppState::Puk => "puk locked",
            AppState::SubscriptionPerso => "network locked",
            AppState::Ready => "ready",
        }
    }
}

/// `android.hardware.radio.sim.AppStatus` (v2 & v3).
///
/// `aid` is kept in memory only so `IRadioSim.getImsiForApp` can query the active SIM application's home MCC/MNC;
/// custom [`fmt::Debug`] redacts `aid` to byte length so SIM application identifiers never log.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AppStatus {
    pub app_type: AppType,
    pub app_state: AppState,
    pub perso_substate: i32,
    pub aid: String,
    pub pin1_replaced: bool,
    pub pin1: PinState,
    pub pin2: PinState,
}

impl fmt::Debug for AppStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppStatus")
            .field("app_type", &self.app_type)
            .field("app_state", &self.app_state)
            .field("perso_substate", &self.perso_substate)
            .field("aid_len", &self.aid.len())
            .field("pin1_replaced", &self.pin1_replaced)
            .field("pin1", &self.pin1)
            .field("pin2", &self.pin2)
            .finish()
    }
}

impl AppStatus {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.app_type.to_i32());
            p.put_i32(self.app_state.to_i32());
            p.put_i32(self.perso_substate);
            p.put_str(&self.aid);
            p.put_str(""); // appLabelPtr (never stored)
            p.put_i32(self.pin1_replaced as i32);
            p.put_i32(self.pin1.to_i32());
            p.put_i32(self.pin2.to_i32());
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<AppStatus, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let app_type = AppType::from_i32(r.i32());
        let app_state = AppState::from_i32(r.i32());
        let perso_substate = r.i32();
        let aid = r.string(128).ok_or(-libc::EPROTO)?;
        let _label = r.string(128).ok_or(-libc::EPROTO)?;
        let pin1_replaced = r.i32() != 0;
        let pin1 = PinState::from_i32(r.i32());
        let pin2 = PinState::from_i32(r.i32());
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(AppStatus { app_type, app_state, perso_substate, aid, pin1_replaced, pin1, pin2 })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotPortMapping {
    pub physical_slot_id: i32,
    pub port_id: i32,
}

impl SlotPortMapping {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.physical_slot_id);
            p.put_i32(self.port_id);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<SlotPortMapping, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let physical_slot_id = r.i32();
        let port_id = r.i32();
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(SlotPortMapping { physical_slot_id, port_id })
    }
}

/// Decoded `CardStatus` without any private card identifier (ICCID and EID are reduced to presence booleans).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardStatus {
    pub card_state: CardState,
    pub universal_pin_state: PinState,
    pub gsm_umts_app_index: i32,
    pub cdma_app_index: i32,
    pub ims_app_index: i32,
    pub applications: Vec<AppStatus>,
    /// True if `iccid` was non-empty on the wire (value discarded immediately).
    pub has_iccid: bool,
    /// True if `eid` was non-empty on the wire (indicates an eUICC / eSIM slot; value discarded immediately).
    pub has_eid: bool,
    pub slot_map: SlotPortMapping,
    /// `MultipleEnabledProfilesMode` (0=NONE, 1=MEP_A1, 2=MEP_A2, 3=MEP_B).
    pub supported_mep_mode: i32,
}

impl CardStatus {
    /// Active GSM/UMTS/USIM application, if indexed.
    pub fn primary_app(&self) -> Option<&AppStatus> {
        usize::try_from(self.gsm_umts_app_index).ok().and_then(|i| self.applications.get(i))
    }

    pub fn encode_for_test(&self, p: &mut Parcel, iccid: &str, eid: &str) {
        p.put_parcelable(|p| {
            p.put_i32(self.card_state.to_i32());
            p.put_i32(self.universal_pin_state.to_i32());
            p.put_i32(self.gsm_umts_app_index);
            p.put_i32(self.cdma_app_index);
            p.put_i32(self.ims_app_index);
            p.put_i32(self.applications.len() as i32);
            for app in &self.applications {
                app.encode(p);
            }
            p.put_str(""); // atr
            p.put_str(iccid);
            p.put_str(eid);
            self.slot_map.encode(p);
            p.put_i32(self.supported_mep_mode);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<CardStatus, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let card_state = CardState::from_i32(r.i32());
        let universal_pin_state = PinState::from_i32(r.i32());
        let gsm_umts_app_index = r.i32();
        let cdma_app_index = r.i32();
        let ims_app_index = r.i32();
        let app_count = r.i32();
        if r.is_bad() || !(-1..=64).contains(&app_count) {
            return Err(-libc::EPROTO);
        }
        let mut applications = Vec::new();
        for _ in 0..app_count.max(0) {
            applications.push(AppStatus::decode(r)?);
        }
        let _atr = r.string(256).ok_or(-libc::EPROTO)?;
        let has_iccid = !r.string(64).ok_or(-libc::EPROTO)?.is_empty();
        let has_eid = !r.string(64).ok_or(-libc::EPROTO)?.is_empty();
        let slot_map = if r.position() + 4 <= end { SlotPortMapping::decode(r)? } else { SlotPortMapping::default() };
        let supported_mep_mode = if r.position() + 4 <= end { r.i32() } else { 0 };
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(CardStatus {
            card_state,
            universal_pin_state,
            gsm_umts_app_index,
            cdma_app_index,
            ims_app_index,
            applications,
            has_iccid,
            has_eid,
            slot_map,
            supported_mep_mode,
        })
    }
}

// ---- IRadioNetwork: Operator, RegStateResult, SignalStrength ------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorInfo {
    pub long_name: String,
    pub short_name: String,
    pub plmn: String,
}

impl OperatorInfo {
    pub fn display_name(&self) -> Option<&str> {
        if !self.short_name.is_empty() {
            Some(&self.short_name)
        } else if !self.long_name.is_empty() {
            Some(&self.long_name)
        } else if !self.plmn.is_empty() {
            Some(&self.plmn)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RegState {
    #[default]
    NotRegNotSearching,
    RegHome,
    NotRegSearching,
    RegDenied,
    Unknown,
    RegRoaming,
    EmergencyOnly,
}

impl RegState {
    pub fn from_i32(v: i32) -> RegState {
        match v {
            0 => RegState::NotRegNotSearching,
            1 => RegState::RegHome,
            2 => RegState::NotRegSearching,
            3 => RegState::RegDenied,
            5 => RegState::RegRoaming,
            10 | 12 | 13 | 14 | 20 => RegState::EmergencyOnly,
            _ => RegState::Unknown,
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            RegState::NotRegNotSearching => 0,
            RegState::RegHome => 1,
            RegState::NotRegSearching => 2,
            RegState::RegDenied => 3,
            RegState::Unknown => 4,
            RegState::RegRoaming => 5,
            RegState::EmergencyOnly => 10,
        }
    }

    pub fn is_registered(self) -> bool {
        matches!(self, RegState::RegHome | RegState::RegRoaming)
    }

    pub fn word(self) -> &'static str {
        match self {
            RegState::RegHome => "home",
            RegState::RegRoaming => "roaming",
            RegState::NotRegSearching => "searching",
            RegState::NotRegNotSearching => "not registered",
            RegState::RegDenied => "denied",
            RegState::EmergencyOnly => "emergency only",
            RegState::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RadioTech {
    #[default]
    Unknown,
    Gprs,
    Edge,
    Umts,
    Hsdpa,
    Hsupa,
    Hspa,
    Lte,
    Hspap,
    Gsm,
    TdScdma,
    Iwlan,
    LteCa,
    Nr,
    Other(i32),
}

impl RadioTech {
    pub fn from_i32(v: i32) -> RadioTech {
        match v {
            0 => RadioTech::Unknown,
            1 => RadioTech::Gprs,
            2 => RadioTech::Edge,
            3 => RadioTech::Umts,
            9 => RadioTech::Hsdpa,
            10 => RadioTech::Hsupa,
            11 => RadioTech::Hspa,
            14 => RadioTech::Lte,
            15 => RadioTech::Hspap,
            16 => RadioTech::Gsm,
            17 => RadioTech::TdScdma,
            18 => RadioTech::Iwlan,
            19 => RadioTech::LteCa,
            20 => RadioTech::Nr,
            other => RadioTech::Other(other),
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            RadioTech::Unknown => 0,
            RadioTech::Gprs => 1,
            RadioTech::Edge => 2,
            RadioTech::Umts => 3,
            RadioTech::Hsdpa => 9,
            RadioTech::Hsupa => 10,
            RadioTech::Hspa => 11,
            RadioTech::Lte => 14,
            RadioTech::Hspap => 15,
            RadioTech::Gsm => 16,
            RadioTech::TdScdma => 17,
            RadioTech::Iwlan => 18,
            RadioTech::LteCa => 19,
            RadioTech::Nr => 20,
            RadioTech::Other(v) => v,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            RadioTech::Unknown => "Unknown",
            RadioTech::Gprs => "GPRS",
            RadioTech::Edge => "EDGE",
            RadioTech::Umts => "UMTS",
            RadioTech::Hsdpa => "HSDPA",
            RadioTech::Hsupa => "HSUPA",
            RadioTech::Hspa => "HSPA",
            RadioTech::Lte => "LTE",
            RadioTech::Hspap => "HSPA+",
            RadioTech::Gsm => "GSM",
            RadioTech::TdScdma => "TD-SCDMA",
            RadioTech::Iwlan => "IWLAN",
            RadioTech::LteCa => "LTE-CA",
            RadioTech::Nr => "5G NR",
            RadioTech::Other(_) => "Other",
        }
    }
}

/// Non-identifying RF identity fields extracted from `CellIdentityLte` / `CellIdentityNr` (`RegStateResult`).
///
/// Privacy invariant: cell tower IDs (`ci`, `nci`, `pci`, `tac`) are discarded immediately on the wire and never
/// stored in memory or emitted in `Debug`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CellRfIdentity {
    pub mcc: String,
    pub mnc: String,
    pub band: Option<u16>,
    pub arfcn: Option<u32>,
    pub dl_bandwidth_khz: Option<u32>,
    pub is_nr: bool,
}

fn sanitize_plmn_part(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 3 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    trimmed.to_owned()
}

fn skip_nullable_parcelable_within(r: &mut Reader<'_>, max_end: usize) -> Result<(), i32> {
    if r.position() + 4 > max_end {
        return Ok(());
    }
    let present = r.i32();
    if r.is_bad() {
        return Err(-libc::EPROTO);
    }
    if present == 0 {
        return Ok(());
    }
    if present != 1 {
        r.mark_bad();
        return Err(-libc::EPROTO);
    }
    let start = r.position();
    let size = r.i32();
    if r.is_bad() || size < 4 || size as usize > max_end.saturating_sub(start) {
        r.mark_bad();
        return Err(-libc::EPROTO);
    }
    r.set_position(start + size as usize);
    Ok(())
}

/// Privacy-sensitive serving tower identity (`tac`, `pci`, `cell_id`) kept strictly in memory.
/// `Debug` prints ONLY presence booleans and never emits raw numbers to logs.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalCellIdentity {
    pub tac: Option<u32>,
    pub pci: Option<u32>,
    pub cell_id: Option<u64>,
}

impl fmt::Debug for LocalCellIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCellIdentity")
            .field("has_tac", &self.tac.is_some())
            .field("has_cid", &self.cell_id.is_some())
            .field("has_pci", &self.pci.is_some())
            .finish()
    }
}

impl LocalCellIdentity {
    pub fn is_empty(&self) -> bool {
        self.tac.is_none() && self.pci.is_none() && self.cell_id.is_none()
    }

    pub fn merge_missing(&mut self, other: &Self) {
        if self.tac.is_none() {
            self.tac = other.tac;
        }
        if self.pci.is_none() {
            self.pci = other.pci;
        }
        if self.cell_id.is_none() {
            self.cell_id = other.cell_id;
        }
    }
}

fn filter_valid_tac(raw: i32) -> Option<u32> {
    if raw <= 0 || raw == i32::MAX {
        return None;
    }
    let v = raw as u32;
    (v <= 0x00FF_FFFF && v != 0xFFFF && v != 0x00FF_FFFF).then_some(v)
}

fn filter_valid_pci(raw: i32, max_pci: u32) -> Option<u32> {
    if raw < 0 || raw == i32::MAX {
        return None;
    }
    let v = raw as u32;
    (v <= max_pci).then_some(v)
}

fn decode_cell_identity_lte_with_local(r: &mut Reader<'_>) -> Result<(CellRfIdentity, Option<LocalCellIdentity>), i32> {
    let end = r.parcelable().ok_or(-libc::EPROTO)?;
    let mcc = sanitize_plmn_part(&r.string(8).ok_or(-libc::EPROTO)?);
    let mnc = sanitize_plmn_part(&r.string(8).ok_or(-libc::EPROTO)?);
    let ci = r.i32();
    let pci = r.i32();
    let tac = r.i32();
    let earfcn = r.i32();
    skip_nullable_parcelable_within(r, end)?; // operatorNames
    let dl_bandwidth_khz = if r.position() + 4 <= end {
        let bw = r.i32();
        (bw > 0 && bw != i32::MAX).then_some(bw as u32)
    } else {
        None
    };
    if r.position() + 4 <= end {
        let _additional_plmns = read_strings(r, 32, 16)?;
    }
    skip_nullable_parcelable_within(r, end)?; // csgInfo
    let band = if r.position() + 4 <= end {
        r.i32s(32).ok_or(-libc::EPROTO)?.into_iter().find(|&b| b > 0 && b <= i32::from(u16::MAX)).map(|b| b as u16)
    } else {
        None
    };
    if r.is_bad() || r.position() > end {
        return Err(-libc::EPROTO);
    }
    r.set_position(end);
    let local = LocalCellIdentity {
        tac: filter_valid_tac(tac),
        pci: filter_valid_pci(pci, 503),
        cell_id: (ci >= 0 && ci != i32::MAX && (ci as u32) <= 0x0FFF_FFFF).then_some(ci as u64),
    };
    let rf = CellRfIdentity {
        mcc,
        mnc,
        band,
        arfcn: u32::try_from(earfcn).ok().filter(|&v| v != i32::MAX as u32),
        dl_bandwidth_khz,
        is_nr: false,
    };
    Ok((rf, (!local.is_empty()).then_some(local)))
}

fn decode_cell_identity_nr_with_local(r: &mut Reader<'_>) -> Result<(CellRfIdentity, Option<LocalCellIdentity>), i32> {
    let end = r.parcelable().ok_or(-libc::EPROTO)?;
    let mcc = sanitize_plmn_part(&r.string(8).ok_or(-libc::EPROTO)?);
    let mnc = sanitize_plmn_part(&r.string(8).ok_or(-libc::EPROTO)?);
    let nci = r.i64();
    let pci = r.i32();
    let tac = r.i32();
    let nrarfcn = r.i32();
    skip_nullable_parcelable_within(r, end)?; // operatorNames
    if r.position() + 4 <= end {
        let _additional_plmns = read_strings(r, 32, 16)?;
    }
    let band = if r.position() + 4 <= end {
        r.i32s(32).ok_or(-libc::EPROTO)?.into_iter().find(|&b| b > 0 && b <= i32::from(u16::MAX)).map(|b| b as u16)
    } else {
        None
    };
    if r.is_bad() || r.position() > end {
        return Err(-libc::EPROTO);
    }
    r.set_position(end);
    let local = LocalCellIdentity {
        tac: filter_valid_tac(tac),
        pci: filter_valid_pci(pci, 1007),
        cell_id: (nci >= 0 && nci != i64::MAX && (nci as u64) <= 0x000F_FFFF_FFFF).then_some(nci as u64),
    };
    let rf = CellRfIdentity {
        mcc,
        mnc,
        band,
        arfcn: u32::try_from(nrarfcn).ok().filter(|&v| v != i32::MAX as u32),
        dl_bandwidth_khz: None,
        is_nr: true,
    };
    Ok((rf, (!local.is_empty()).then_some(local)))
}

/// Decodes non-identifying RF fields (`mcc`, `mnc`, `band`, `arfcn`, `bandwidth`) and redacted `LocalCellIdentity`
/// from `CellIdentityLte` (tag 5) and `CellIdentityNr` (tag 6).
fn decode_cell_identity_union_with_local(
    r: &mut Reader<'_>,
) -> Result<(Option<CellRfIdentity>, Option<LocalCellIdentity>), i32> {
    let present = r.i32();
    if r.is_bad() {
        return Err(-libc::EPROTO);
    }
    if present == 0 {
        return Ok((None, None));
    }
    if present != 1 {
        r.mark_bad();
        return Err(-libc::EPROTO);
    }
    let tag = r.i32();
    if r.is_bad() {
        return Err(-libc::EPROTO);
    }
    match tag {
        0 => {
            let _noinit = r.i32();
            if r.is_bad() {
                return Err(-libc::EPROTO);
            }
            Ok((None, None))
        }
        1..=4 => {
            let end = r.parcelable().ok_or(-libc::EPROTO)?;
            r.set_position(end);
            Ok((None, None))
        }
        5 => decode_cell_identity_lte_with_local(r).map(|(rf, loc)| (Some(rf), loc)),
        6 => decode_cell_identity_nr_with_local(r).map(|(rf, loc)| (Some(rf), loc)),
        _ => {
            r.mark_bad();
            Err(-libc::EPROTO)
        }
    }
}

/// Decodes registered serving `CellInfo[]` (`NET_RESP_GET_CELL_INFO_LIST`), preferring `PRIMARY_SERVING` (`conn_status == 1`)
/// and merging missing fields across registered EN-DC cells without logging any tower identifiers.
pub fn decode_cell_info_list(r: &mut Reader<'_>) -> Result<Option<LocalCellIdentity>, i32> {
    let count = r.i32();
    if r.is_bad() || !(-1..=128).contains(&count) {
        return Err(-libc::EPROTO);
    }
    if count <= 0 {
        return Ok(None);
    }
    let mut primary: Option<LocalCellIdentity> = None;
    let mut secondary: Option<LocalCellIdentity> = None;
    for _ in 0..count {
        let cell_end = r.parcelable().ok_or(-libc::EPROTO)?;
        let registered = r.i32() != 0;
        let conn_status = r.i32();
        if !r.is_bad() && registered && r.position() + 4 <= cell_end {
            let present = r.i32();
            if present == 1 && r.position() + 4 <= cell_end {
                let tag = r.i32();
                // CellInfoRatSpecificInfo: 0=gsm, 1=wcdma, 2=tdscdma, 3=lte, 4=nr, 5=cdma
                let extracted = match tag {
                    3 => {
                        let arm_end = r.parcelable().ok_or(-libc::EPROTO)?;
                        let (_, loc) = decode_cell_identity_lte_with_local(r)?;
                        r.set_position(arm_end);
                        loc
                    }
                    4 => {
                        let arm_end = r.parcelable().ok_or(-libc::EPROTO)?;
                        let (_, loc) = decode_cell_identity_nr_with_local(r)?;
                        r.set_position(arm_end);
                        loc
                    }
                    0..=2 | 5 => {
                        let arm_end = r.parcelable().ok_or(-libc::EPROTO)?;
                        r.set_position(arm_end);
                        None
                    }
                    _ => None,
                };
                if let Some(loc) = extracted {
                    if conn_status == 1 && primary.is_none() {
                        primary = Some(loc);
                    } else if let Some(ref mut s) = secondary {
                        s.merge_missing(&loc);
                    } else {
                        secondary = Some(loc);
                    }
                }
            }
        }
        if r.is_bad() || r.position() > cell_end {
            return Err(-libc::EPROTO);
        }
        r.set_position(cell_end);
    }
    if let (Some(ref mut p), Some(s)) = (&mut primary, secondary) {
        p.merge_missing(&s);
    }
    Ok(primary.or(secondary))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegStateResult {
    pub reg_state: RegState,
    pub rat: RadioTech,
    pub reason_for_denial: i32,
    pub registered_plmn: String,
}

impl RegStateResult {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.reg_state.to_i32());
            p.put_i32(self.rat.to_i32());
            p.put_i32(self.reason_for_denial);
            // CellIdentity union: non-null, tag 0 (noinit = true)
            p.put_i32(1);
            p.put_i32(0);
            p.put_i32(1);
            p.put_str(&self.registered_plmn);
            // AccessTechnologySpecificInfo union: non-null, tag 0 (noinit = true)
            p.put_i32(1);
            p.put_i32(0);
            p.put_i32(1);
        });
    }

    pub fn encode_with_rf_for_test(
        &self,
        p: &mut Parcel,
        rf: Option<&CellRfIdentity>,
        cell_id: i64,
        pci: i32,
        tac: i32,
    ) {
        p.put_parcelable(|p| {
            p.put_i32(self.reg_state.to_i32());
            p.put_i32(self.rat.to_i32());
            p.put_i32(self.reason_for_denial);
            match rf {
                None => {
                    p.put_i32(1);
                    p.put_i32(0);
                    p.put_i32(1);
                }
                Some(id) if id.is_nr => {
                    p.put_i32(1);
                    p.put_i32(6); // CellIdentityNr
                    p.put_parcelable(|nr| {
                        nr.put_str(&id.mcc);
                        nr.put_str(&id.mnc);
                        nr.put_i64(cell_id);
                        nr.put_i32(pci);
                        nr.put_i32(tac);
                        nr.put_i32(id.arfcn.map_or(i32::MAX, |v| v as i32));
                        nr.put_parcelable(|op| {
                            op.put_str("");
                            op.put_str("");
                        });
                        nr.put_i32(0); // additionalPlmns
                        match id.band {
                            Some(b) => {
                                nr.put_i32(1);
                                nr.put_i32(i32::from(b));
                            }
                            None => nr.put_i32(0),
                        }
                    });
                }
                Some(id) => {
                    p.put_i32(1);
                    p.put_i32(5); // CellIdentityLte
                    p.put_parcelable(|lte| {
                        lte.put_str(&id.mcc);
                        lte.put_str(&id.mnc);
                        lte.put_i32(cell_id as i32);
                        lte.put_i32(pci);
                        lte.put_i32(tac);
                        lte.put_i32(id.arfcn.map_or(i32::MAX, |v| v as i32));
                        lte.put_parcelable(|op| {
                            op.put_str("");
                            op.put_str("");
                        });
                        lte.put_i32(id.dl_bandwidth_khz.map_or(i32::MAX, |v| v as i32));
                        lte.put_i32(0); // additionalPlmns
                        lte.put_i32(0); // csgInfo = null
                        match id.band {
                            Some(b) => {
                                lte.put_i32(1);
                                lte.put_i32(i32::from(b));
                            }
                            None => lte.put_i32(0),
                        }
                    });
                }
            }
            p.put_str(&self.registered_plmn);
            p.put_i32(1);
            p.put_i32(0);
            p.put_i32(1);
        });
    }

    pub fn decode_with_rf_and_local(
        r: &mut Reader<'_>,
    ) -> Result<(RegStateResult, Option<CellRfIdentity>, Option<LocalCellIdentity>), i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let reg_state = RegState::from_i32(r.i32());
        let rat = RadioTech::from_i32(r.i32());
        let reason_for_denial = r.i32();
        let (cell_rf, local_id) = decode_cell_identity_union_with_local(r)?;
        let registered_plmn = if r.position() + 4 <= end { r.string(16).ok_or(-libc::EPROTO)? } else { String::new() };
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok((RegStateResult { reg_state, rat, reason_for_denial, registered_plmn }, cell_rf, local_id))
    }

    pub fn decode_with_rf(r: &mut Reader<'_>) -> Result<(RegStateResult, Option<CellRfIdentity>), i32> {
        Self::decode_with_rf_and_local(r).map(|(reg, rf, _)| (reg, rf))
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<RegStateResult, i32> {
        Self::decode_with_rf(r).map(|(reg, _)| reg)
    }
}

/// Invalid / unavailable sentinel in Android `SignalStrength` parcelables.
pub const SIGNAL_INVALID: i32 = i32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LteSignalStrength {
    pub signal_strength: i32,
    pub rsrp: i32,
    pub rsrq: i32,
    pub rssnr: i32,
    pub cqi: i32,
    pub timing_advance: i32,
    pub cqi_table_index: i32,
}

impl Default for LteSignalStrength {
    fn default() -> Self {
        Self {
            signal_strength: 99,
            rsrp: SIGNAL_INVALID,
            rsrq: SIGNAL_INVALID,
            rssnr: SIGNAL_INVALID,
            cqi: SIGNAL_INVALID,
            timing_advance: SIGNAL_INVALID,
            cqi_table_index: SIGNAL_INVALID,
        }
    }
}

impl LteSignalStrength {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.signal_strength);
            p.put_i32(self.rsrp);
            p.put_i32(self.rsrq);
            p.put_i32(self.rssnr);
            p.put_i32(self.cqi);
            p.put_i32(self.timing_advance);
            p.put_i32(self.cqi_table_index);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<LteSignalStrength, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let mut s = LteSignalStrength {
            signal_strength: r.i32(),
            rsrp: r.i32(),
            rsrq: r.i32(),
            rssnr: r.i32(),
            cqi: r.i32(),
            timing_advance: r.i32(),
            cqi_table_index: SIGNAL_INVALID,
        };
        if r.position() + 4 <= end {
            s.cqi_table_index = r.i32();
        }
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NrSignalStrength {
    pub ss_rsrp: i32,
    pub ss_rsrq: i32,
    pub ss_sinr: i32,
    pub csi_rsrp: i32,
    pub csi_rsrq: i32,
    pub csi_sinr: i32,
    pub csi_cqi_table_index: i32,
    pub timing_advance: i32,
}

impl Default for NrSignalStrength {
    fn default() -> Self {
        Self {
            ss_rsrp: SIGNAL_INVALID,
            ss_rsrq: SIGNAL_INVALID,
            ss_sinr: SIGNAL_INVALID,
            csi_rsrp: SIGNAL_INVALID,
            csi_rsrq: SIGNAL_INVALID,
            csi_sinr: SIGNAL_INVALID,
            csi_cqi_table_index: SIGNAL_INVALID,
            timing_advance: SIGNAL_INVALID,
        }
    }
}

impl NrSignalStrength {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.ss_rsrp);
            p.put_i32(self.ss_rsrq);
            p.put_i32(self.ss_sinr);
            p.put_i32(self.csi_rsrp);
            p.put_i32(self.csi_rsrq);
            p.put_i32(self.csi_sinr);
            p.put_i32(self.csi_cqi_table_index);
            p.put_bytes(&[]); // csiCqiReport
            p.put_i32(self.timing_advance);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<NrSignalStrength, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let mut s = NrSignalStrength {
            ss_rsrp: r.i32(),
            ss_rsrq: r.i32(),
            ss_sinr: r.i32(),
            csi_rsrp: r.i32(),
            csi_rsrq: r.i32(),
            csi_sinr: r.i32(),
            csi_cqi_table_index: SIGNAL_INVALID,
            timing_advance: SIGNAL_INVALID,
        };
        if r.position() + 4 <= end {
            s.csi_cqi_table_index = r.i32();
        }
        if r.position() + 4 <= end {
            let _report = r.bytes().ok_or(-libc::EPROTO)?;
        }
        if r.position() + 4 <= end {
            s.timing_advance = r.i32();
        }
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(s)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalStrength {
    pub gsm_rssi: Option<i32>,
    pub wcdma_rscp: Option<i32>,
    pub lte: LteSignalStrength,
    pub nr: NrSignalStrength,
}

fn rsrp_to_dbm(v: i32) -> Option<i32> {
    if (30..=156).contains(&v) {
        Some(-v)
    } else if (-156..=-30).contains(&v) {
        Some(v)
    } else {
        None
    }
}

fn skip_nested_parcelable(r: &mut Reader<'_>) -> Result<(), i32> {
    let end = r.parcelable().ok_or(-libc::EPROTO)?;
    r.set_position(end);
    Ok(())
}

impl SignalStrength {
    /// Best available dBm reading (prefers 5G NR SS-RSRP, then NR CSI-RSRP, then LTE RSRP, then WCDMA RSCP, then GSM RSSI).
    pub fn best_dbm(&self) -> Option<i32> {
        rsrp_to_dbm(self.nr.ss_rsrp)
            .or_else(|| rsrp_to_dbm(self.nr.csi_rsrp))
            .or_else(|| rsrp_to_dbm(self.lte.rsrp))
            .or(self.wcdma_rscp)
            .or(self.gsm_rssi)
    }

    /// Standard 0..=4 bar mapping from best dBm (AOSP LTE/NR RSRP thresholds).
    pub fn bars(&self) -> u8 {
        match self.best_dbm() {
            Some(dbm) if dbm >= -85 => 4,
            Some(dbm) if dbm >= -95 => 3,
            Some(dbm) if dbm >= -105 => 2,
            Some(dbm) if dbm >= -115 => 1,
            _ => 0,
        }
    }

    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            // gsm: signalStrength, bitErrorRate, timingAdvance
            p.put_parcelable(|p| {
                p.put_i32(self.gsm_rssi.map_or(99, |dbm| ((dbm + 113) / 2).clamp(0, 31)));
                p.put_i32(99);
                p.put_i32(SIGNAL_INVALID);
            });
            // cdma: dbm, ecio
            p.put_parcelable(|p| {
                p.put_i32(SIGNAL_INVALID);
                p.put_i32(SIGNAL_INVALID);
            });
            // evdo: dbm, ecio, signalNoiseRatio
            p.put_parcelable(|p| {
                p.put_i32(SIGNAL_INVALID);
                p.put_i32(SIGNAL_INVALID);
                p.put_i32(SIGNAL_INVALID);
            });
            // lte
            self.lte.encode(p);
            // tdscdma: signalStrength, bitErrorRate, rscp
            p.put_parcelable(|p| {
                p.put_i32(SIGNAL_INVALID);
                p.put_i32(SIGNAL_INVALID);
                p.put_i32(SIGNAL_INVALID);
            });
            // wcdma: signalStrength, bitErrorRate, rscp, ecno
            p.put_parcelable(|p| {
                p.put_i32(99);
                p.put_i32(99);
                p.put_i32(self.wcdma_rscp.map_or(255, |dbm| (dbm + 120).clamp(0, 96)));
                p.put_i32(255);
            });
            // nr
            self.nr.encode(p);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<SignalStrength, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        // 1. gsm
        let gsm_end = r.parcelable().ok_or(-libc::EPROTO)?;
        let gsm_asu = r.i32();
        r.set_position(gsm_end);
        let gsm_rssi = if (0..=31).contains(&gsm_asu) { Some(-113 + 2 * gsm_asu) } else { None };
        // 2. cdma, 3. evdo
        skip_nested_parcelable(r)?;
        skip_nested_parcelable(r)?;
        // 4. lte
        let lte = LteSignalStrength::decode(r)?;
        // 5. tdscdma
        skip_nested_parcelable(r)?;
        // 6. wcdma
        let wcdma_end = r.parcelable().ok_or(-libc::EPROTO)?;
        let _w_ss = r.i32();
        let _w_ber = r.i32();
        let w_rscp = if r.position() + 4 <= wcdma_end { r.i32() } else { 255 };
        r.set_position(wcdma_end);
        let wcdma_rscp = if (0..=96).contains(&w_rscp) { Some(-120 + w_rscp) } else { None };
        // 7. nr
        let nr = NrSignalStrength::decode(r)?;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(SignalStrength { gsm_rssi, wcdma_rscp, lte, nr })
    }
}

// ---- IRadioData: DataProfileInfo, LinkAddress, SetupDataCallResult ------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum AccessNetwork {
    #[default]
    Unknown = 0,
    Geran = 1,
    Utran = 2,
    Eutran = 3,
    Cdma2000 = 4,
    Iwlan = 5,
    Ngran = 6,
}

impl AccessNetwork {
    /// Maps a registration [`RadioTech`] to the `IRadioData.setupDataCall` access network.
    pub fn from_radio_tech(rat: RadioTech) -> AccessNetwork {
        match rat {
            RadioTech::Gsm | RadioTech::Gprs | RadioTech::Edge => AccessNetwork::Geran,
            RadioTech::Umts
            | RadioTech::Hsdpa
            | RadioTech::Hsupa
            | RadioTech::Hspa
            | RadioTech::Hspap
            | RadioTech::TdScdma => AccessNetwork::Utran,
            RadioTech::Lte | RadioTech::LteCa => AccessNetwork::Eutran,
            RadioTech::Iwlan => AccessNetwork::Iwlan,
            RadioTech::Nr => AccessNetwork::Ngran,
            RadioTech::Unknown | RadioTech::Other(_) => AccessNetwork::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum PdpProtocolType {
    Unknown = -1,
    Ip = 0,
    Ipv6 = 1,
    #[default]
    Ipv4v6 = 2,
    Ppp = 3,
    NonIp = 4,
    Unstructured = 5,
}

impl PdpProtocolType {
    pub fn from_i32(v: i32) -> PdpProtocolType {
        match v {
            0 => PdpProtocolType::Ip,
            1 => PdpProtocolType::Ipv6,
            2 => PdpProtocolType::Ipv4v6,
            3 => PdpProtocolType::Ppp,
            4 => PdpProtocolType::NonIp,
            5 => PdpProtocolType::Unstructured,
            _ => PdpProtocolType::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PdpProtocolType::Ip => "IP",
            PdpProtocolType::Ipv6 => "IPV6",
            PdpProtocolType::Ipv4v6 => "IPV4V6",
            PdpProtocolType::Ppp => "PPP",
            PdpProtocolType::NonIp => "NON_IP",
            PdpProtocolType::Unstructured => "UNSTRUCTURED",
            PdpProtocolType::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum ApnAuthType {
    #[default]
    NoPapNoChap = 0,
    PapNoChap = 1,
    NoPapChap = 2,
    PapChap = 3,
}

impl ApnAuthType {
    pub fn from_i32(v: i32) -> ApnAuthType {
        match v {
            1 => ApnAuthType::PapNoChap,
            2 => ApnAuthType::NoPapChap,
            3 => ApnAuthType::PapChap,
            _ => ApnAuthType::NoPapNoChap,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum DataRequestReason {
    #[default]
    Normal = 1,
    Shutdown = 2,
    Handover = 3,
}

impl DataRequestReason {
    pub fn from_i32(v: i32) -> DataRequestReason {
        match v {
            2 => DataRequestReason::Shutdown,
            3 => DataRequestReason::Handover,
            _ => DataRequestReason::Normal,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DataCallActive {
    #[default]
    Inactive,
    Dormant,
    Active,
    Unknown(i32),
}

impl DataCallActive {
    pub fn from_i32(v: i32) -> DataCallActive {
        match v {
            0 => DataCallActive::Inactive,
            1 => DataCallActive::Dormant,
            2 => DataCallActive::Active,
            other => DataCallActive::Unknown(other),
        }
    }

    pub fn to_i32(self) -> i32 {
        match self {
            DataCallActive::Inactive => 0,
            DataCallActive::Dormant => 1,
            DataCallActive::Active => 2,
            DataCallActive::Unknown(v) => v,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            DataCallActive::Inactive => "inactive",
            DataCallActive::Dormant => "dormant",
            DataCallActive::Active => "active",
            DataCallActive::Unknown(_) => "unknown",
        }
    }

    /// Returns `true` when the PDP/PDU session is up (`Active` = 2 or `Dormant` = 1).
    pub fn is_up(self) -> bool {
        matches!(self, DataCallActive::Active | DataCallActive::Dormant)
    }
}

/// `DataProfileInfo.infrastructureBitmap` bitmask flags (AIDL v3).
pub const INFRASTRUCTURE_UNKNOWN: i32 = 0;
pub const INFRASTRUCTURE_CELLULAR: i32 = 1 << 0;
pub const INFRASTRUCTURE_SATELLITE: i32 = 1 << 1;

/// `android.hardware.radio.data.DataProfileInfo` (v2 & v3 with `infrastructureBitmap`).
/// Custom [`fmt::Debug`] redacts `user` and `password` to byte lengths so credentials never log.
#[derive(Clone, PartialEq, Eq)]
pub struct DataProfileInfo {
    pub profile_id: i32,
    pub apn: String,
    pub protocol: PdpProtocolType,
    pub roaming_protocol: PdpProtocolType,
    pub auth_type: ApnAuthType,
    pub user: String,
    pub password: String,
    pub profile_type: i32,
    pub max_conns_time: i32,
    pub max_conns: i32,
    pub wait_time: i32,
    pub enabled: bool,
    /// `ApnTypes.DEFAULT` = 17 (`0x11`).
    pub supported_apn_types_bitmap: i32,
    pub bearer_bitmap: i32,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
    pub preferred: bool,
    pub persistent: bool,
    pub always_on: bool,
    /// `INFRASTRUCTURE_*` bitmap (AIDL v3 tail field; default `INFRASTRUCTURE_CELLULAR = 1`).
    pub infrastructure_bitmap: i32,
}

impl fmt::Debug for DataProfileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataProfileInfo")
            .field("profile_id", &self.profile_id)
            .field("apn", &self.apn)
            .field("protocol", &self.protocol)
            .field("roaming_protocol", &self.roaming_protocol)
            .field("auth_type", &self.auth_type)
            .field("user_len", &self.user.len())
            .field("password_len", &self.password.len())
            .field("profile_type", &self.profile_type)
            .field("enabled", &self.enabled)
            .field("supported_apn_types_bitmap", &self.supported_apn_types_bitmap)
            .field("bearer_bitmap", &self.bearer_bitmap)
            .field("mtu_v4", &self.mtu_v4)
            .field("mtu_v6", &self.mtu_v6)
            .field("preferred", &self.preferred)
            .field("persistent", &self.persistent)
            .field("always_on", &self.always_on)
            .field("infrastructure_bitmap", &self.infrastructure_bitmap)
            .finish()
    }
}

impl DataProfileInfo {
    /// Default internet APN profile (`ID_DEFAULT`, `TYPE_3GPP`, `IPV4V6`, `ApnTypes.DEFAULT = 17`,
    /// `INFRASTRUCTURE_CELLULAR = 1`).
    pub fn internet(apn: &str) -> DataProfileInfo {
        DataProfileInfo {
            profile_id: 0,
            apn: apn.to_owned(),
            protocol: PdpProtocolType::Ipv4v6,
            roaming_protocol: PdpProtocolType::Ipv4v6,
            auth_type: ApnAuthType::NoPapNoChap,
            user: String::new(),
            password: String::new(),
            profile_type: 1, // TYPE_3GPP
            max_conns_time: 0,
            max_conns: 0,
            wait_time: 0,
            enabled: true,
            supported_apn_types_bitmap: 17, // ApnTypes::DEFAULT
            bearer_bitmap: 0,
            mtu_v4: 0,
            mtu_v6: 0,
            preferred: true,
            persistent: false,
            always_on: false,
            infrastructure_bitmap: INFRASTRUCTURE_CELLULAR,
        }
    }

    pub fn encode(&self, p: &mut Parcel) {
        self.encode_for_version(p, RADIO_AIDL_VERSION);
    }

    pub fn encode_for_version(&self, p: &mut Parcel, aidl_version: i32) {
        p.put_parcelable(|p| {
            p.put_i32(self.profile_id);
            p.put_str(&self.apn);
            p.put_i32(self.protocol as i32);
            p.put_i32(self.roaming_protocol as i32);
            p.put_i32(self.auth_type as i32);
            p.put_str(&self.user);
            p.put_str(&self.password);
            p.put_i32(self.profile_type);
            p.put_i32(self.max_conns_time);
            p.put_i32(self.max_conns);
            p.put_i32(self.wait_time);
            p.put_i32(self.enabled as i32);
            p.put_i32(self.supported_apn_types_bitmap);
            p.put_i32(self.bearer_bitmap);
            p.put_i32(self.mtu_v4);
            p.put_i32(self.mtu_v6);
            p.put_i32(self.preferred as i32);
            p.put_i32(self.persistent as i32);
            p.put_i32(self.always_on as i32);
            // TrafficDescriptor (non-null parcelable with dnn = apn, osAppId = null)
            p.put_parcelable(|p| {
                p.put_string(if self.apn.is_empty() { None } else { Some(&self.apn) });
                p.put_i32(0); // null OsAppId
            });
            if aidl_version >= RADIO_AIDL_VERSION_V3 {
                p.put_i32(self.infrastructure_bitmap);
            }
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<DataProfileInfo, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let profile_id = r.i32();
        let apn = r.string(128).ok_or(-libc::EPROTO)?;
        let protocol = PdpProtocolType::from_i32(r.i32());
        let roaming_protocol = PdpProtocolType::from_i32(r.i32());
        let auth_type = ApnAuthType::from_i32(r.i32());
        let user = r.string(128).ok_or(-libc::EPROTO)?;
        let password = r.string(128).ok_or(-libc::EPROTO)?;
        let profile_type = r.i32();
        let max_conns_time = r.i32();
        let max_conns = r.i32();
        let wait_time = r.i32();
        let enabled = r.i32() != 0;
        let supported_apn_types_bitmap = r.i32();
        let bearer_bitmap = r.i32();
        let mtu_v4 = r.i32();
        let mtu_v6 = r.i32();
        let preferred = r.i32() != 0;
        let persistent = r.i32() != 0;
        let always_on = r.i32() != 0;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        // TrafficDescriptor (@nullable parcelable)
        if r.position() + 4 <= end {
            let td_present = r.i32();
            if td_present == 1 {
                let td_start = r.position();
                let td_size = r.i32();
                if r.is_bad() || td_size < 4 || td_size as usize > end - td_start {
                    return Err(-libc::EPROTO);
                }
                r.set_position(td_start + td_size as usize);
            } else if td_present != 0 {
                return Err(-libc::EPROTO);
            }
        }
        let infrastructure_bitmap = if r.position() + 4 <= end { r.i32() } else { INFRASTRUCTURE_CELLULAR };
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(DataProfileInfo {
            profile_id,
            apn,
            protocol,
            roaming_protocol,
            auth_type,
            user,
            password,
            profile_type,
            max_conns_time,
            max_conns,
            wait_time,
            enabled,
            supported_apn_types_bitmap,
            bearer_bitmap,
            mtu_v4,
            mtu_v6,
            preferred,
            persistent,
            always_on,
            infrastructure_bitmap,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkAddress {
    pub address: String,
    pub properties: i32,
    pub deprecation_time: i64,
    pub expiration_time: i64,
}

impl LinkAddress {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_str(&self.address);
            p.put_i32(self.properties);
            p.put_i64(self.deprecation_time);
            p.put_i64(self.expiration_time);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<LinkAddress, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let address = r.string(128).ok_or(-libc::EPROTO)?;
        let properties = r.i32();
        let deprecation_time = r.i64();
        let expiration_time = r.i64();
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(LinkAddress { address, properties, deprecation_time, expiration_time })
    }
}

fn put_strings(p: &mut Parcel, items: &[String]) {
    p.put_i32(items.len() as i32);
    for s in items {
        p.put_str(s);
    }
}

fn read_strings(r: &mut Reader<'_>, max_count: usize, max_len: usize) -> Result<Vec<String>, i32> {
    let count = r.i32();
    if r.is_bad() || count < -1 || count as usize > max_count {
        return Err(-libc::EPROTO);
    }
    if count <= 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        out.push(r.string(max_len).ok_or(-libc::EPROTO)?);
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetupDataCallResult {
    pub cause: i32,
    pub suggested_retry_time: i64,
    pub cid: i32,
    pub active: DataCallActive,
    pub protocol: PdpProtocolType,
    pub ifname: String,
    pub addresses: Vec<LinkAddress>,
    pub dnses: Vec<String>,
    pub gateways: Vec<String>,
    pub pcscf: Vec<String>,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
}

impl SetupDataCallResult {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.cause);
            p.put_i64(self.suggested_retry_time);
            p.put_i32(self.cid);
            p.put_i32(self.active.to_i32());
            p.put_i32(self.protocol as i32);
            p.put_str(&self.ifname);
            p.put_i32(self.addresses.len() as i32);
            for a in &self.addresses {
                a.encode(p);
            }
            put_strings(p, &self.dnses);
            put_strings(p, &self.gateways);
            put_strings(p, &self.pcscf);
            p.put_i32(self.mtu_v4);
            p.put_i32(self.mtu_v6);
            // defaultQos union: non-null, tag 0 (noinit = true)
            p.put_i32(1);
            p.put_i32(0);
            p.put_i32(1);
            // qosSessions: empty array
            p.put_i32(0);
            // handoverFailureMode (byte as i32)
            p.put_i32(0);
            // pduSessionId
            p.put_i32(0);
            // sliceInfo: null
            p.put_i32(0);
            // trafficDescriptors: empty array
            p.put_i32(0);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<SetupDataCallResult, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let cause = r.i32();
        let suggested_retry_time = r.i64();
        let cid = r.i32();
        let active = DataCallActive::from_i32(r.i32());
        let protocol = PdpProtocolType::from_i32(r.i32());
        let ifname = r.string(64).ok_or(-libc::EPROTO)?;
        let addr_count = r.i32();
        if r.is_bad() || !(-1..=64).contains(&addr_count) {
            return Err(-libc::EPROTO);
        }
        let mut addresses = Vec::new();
        for _ in 0..addr_count.max(0) {
            addresses.push(LinkAddress::decode(r)?);
        }
        let dnses = read_strings(r, 32, 128)?;
        let gateways = read_strings(r, 32, 128)?;
        let pcscf = read_strings(r, 32, 128)?;
        let mtu_v4 = if r.position() + 4 <= end { r.i32() } else { 0 };
        let mtu_v6 = if r.position() + 4 <= end { r.i32() } else { 0 };
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(SetupDataCallResult {
            cause,
            suggested_retry_time,
            cid,
            active,
            protocol,
            ifname,
            addresses,
            dnses,
            gateways,
            pcscf,
            mtu_v4,
            mtu_v6,
        })
    }

    pub fn decode_list(r: &mut Reader<'_>) -> Result<Vec<SetupDataCallResult>, i32> {
        let count = r.i32();
        if r.is_bad() || !(-1..=64).contains(&count) {
            return Err(-libc::EPROTO);
        }
        let mut out = Vec::new();
        for _ in 0..count.max(0) {
            out.push(SetupDataCallResult::decode(r)?);
        }
        Ok(out)
    }

    pub fn encode_list(p: &mut Parcel, list: &[SetupDataCallResult]) {
        p.put_i32(list.len() as i32);
        for item in list {
            item.encode(p);
        }
    }

    /// Returns the first non-loopback, non-multicast IPv4 address from `addresses` as `A.B.C.D/P` (default `/32`).
    pub fn ipv4_addr_cidr(&self) -> Option<String> {
        self.addresses.iter().find_map(|a| normalize_ipv4_cidr(&a.address))
    }

    /// Returns the first valid unicast IPv4 gateway from `gateways`.
    pub fn ipv4_gateway(&self) -> Option<std::net::Ipv4Addr> {
        self.gateways.iter().find_map(|g| parse_unicast_ipv4(g))
    }

    /// Returns deduplicated valid unicast IPv4 DNS servers from `dnses`.
    pub fn ipv4_dns(&self) -> Vec<[u8; 4]> {
        let mut out = Vec::new();
        for raw in &self.dnses {
            if let Some(ip) = parse_unicast_ipv4(raw) {
                let octets = ip.octets();
                if !out.contains(&octets) {
                    out.push(octets);
                }
            }
        }
        out
    }

    /// Clamped IPv4 MTU (`576..=1500`) if reported by the modem.
    pub fn effective_mtu_v4(&self) -> Option<u16> {
        u16::try_from(self.mtu_v4).ok().filter(|&m| (576..=1500).contains(&m))
    }

    /// Returns the first valid global unicast IPv6 address from `addresses` as `ADDR/P` (default `/64`).
    pub fn ipv6_addr_cidr(&self) -> Option<String> {
        self.addresses.iter().find_map(|a| normalize_ipv6_cidr(&a.address))
    }

    /// Returns the first valid unicast IPv6 gateway (including link-local next-hop) from `gateways`.
    pub fn ipv6_gateway(&self) -> Option<std::net::Ipv6Addr> {
        self.gateways.iter().find_map(|g| parse_gateway_ipv6(g))
    }

    /// Returns deduplicated valid unicast IPv6 DNS servers from `dnses`.
    pub fn ipv6_dns(&self) -> Vec<[u8; 16]> {
        let mut out = Vec::new();
        for raw in &self.dnses {
            if let Some(ip) = parse_gateway_ipv6(raw) {
                let octets = ip.octets();
                if !out.contains(&octets) {
                    out.push(octets);
                }
            }
        }
        out
    }

    /// Clamped IPv6 MTU (`1280..=1500`) if reported by the modem.
    pub fn effective_mtu_v6(&self) -> Option<u16> {
        u16::try_from(self.mtu_v6).ok().filter(|&m| (1280..=1500).contains(&m))
    }

    /// Returns `true` if the call has at least one usable IPv4 or global IPv6 address.
    pub fn has_any_ip(&self) -> bool {
        self.ipv4_addr_cidr().is_some() || self.ipv6_addr_cidr().is_some()
    }
}

/// Returns `true` if `ip` is a valid non-unspecified, non-loopback, non-multicast P-CSCF address.
pub fn is_usable_pcscf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast(),
        std::net::IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
    }
}

/// `android.hardware.radio.data.PcoDataInfo` (v1/v2/v3). Redacts `contents` in `Debug` to avoid logging carrier IPs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PcoDataInfo {
    pub cid: i32,
    pub bearer_proto: String,
    pub pco_id: i32,
    pub contents: Vec<u8>,
}

impl std::fmt::Debug for PcoDataInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PcoDataInfo")
            .field("cid", &self.cid)
            .field("bearer_proto", &self.bearer_proto)
            .field("pco_id", &format_args!("0x{:04x}", self.pco_id))
            .field("contents_len", &self.contents.len())
            .finish()
    }
}

impl PcoDataInfo {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_i32(self.cid);
            p.put_str(&self.bearer_proto);
            p.put_i32(self.pco_id);
            p.put_bytes(&self.contents);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<PcoDataInfo, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let cid = r.i32();
        let bearer_proto = r.string(64).ok_or(-libc::EPROTO)?;
        let pco_id = r.i32();
        let contents = r.bytes().ok_or(-libc::EPROTO)?.to_vec();
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(PcoDataInfo { cid, bearer_proto, pco_id, contents })
    }

    /// Extracts deduplicated valid P-CSCF addresses from TS 24.008 PCO `0x0001` (IPv6) or `0x000C` (IPv4) payloads.
    pub fn pcscf_addrs(&self) -> Vec<std::net::IpAddr> {
        let mut out = Vec::new();
        match self.pco_id {
            PCO_ID_PCSCF_IPV6 if !self.contents.is_empty() && self.contents.len() % 16 == 0 => {
                for chunk in self.contents.chunks_exact(16) {
                    let octets: [u8; 16] = chunk.try_into().expect("16 bytes");
                    let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets));
                    if is_usable_pcscf_ip(ip) && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            PCO_ID_PCSCF_IPV4 if !self.contents.is_empty() && self.contents.len() % 4 == 0 => {
                for chunk in self.contents.chunks_exact(4) {
                    let octets: [u8; 4] = chunk.try_into().expect("4 bytes");
                    let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets));
                    if is_usable_pcscf_ip(ip) && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            _ => {}
        }
        out
    }
}

fn parse_unicast_ipv4(raw: &str) -> Option<std::net::Ipv4Addr> {
    let host = raw.trim().split('/').next()?.trim();
    let ip: std::net::Ipv4Addr = host.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()).then_some(ip)
}

fn normalize_ipv4_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (ip_part, prefix) = match trimmed.split_once('/') {
        Some((ip, p)) => {
            let p: u8 = p.trim().parse().ok()?;
            if p > 32 {
                return None;
            }
            (ip, p)
        }
        None => (trimmed, 32),
    };
    let ip = parse_unicast_ipv4(ip_part)?;
    Some(format!("{ip}/{prefix}"))
}

fn parse_gateway_ipv6(raw: &str) -> Option<std::net::Ipv6Addr> {
    let host = raw.trim().split('/').next()?.trim();
    let ip: std::net::Ipv6Addr = host.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()).then_some(ip)
}

fn parse_global_unicast_ipv6(raw: &str) -> Option<std::net::Ipv6Addr> {
    let ip = parse_gateway_ipv6(raw)?;
    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    (!is_link_local).then_some(ip)
}

fn normalize_ipv6_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (ip_part, prefix) = match trimmed.split_once('/') {
        Some((ip, p)) => {
            let p: u8 = p.trim().parse().ok()?;
            if p > 128 {
                return None;
            }
            (ip, p)
        }
        None => (trimmed, 64),
    };
    let ip = parse_global_unicast_ipv6(ip_part)?;
    Some(format!("{ip}/{prefix}"))
}

// ---- IRadioMessaging: SmsAcknowledgeFailCause, GsmSmsMessage, SendSmsResult, privacy-safe PDU header -----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum SmsAcknowledgeFailCause {
    MemoryCapacityExceeded = 0xD3,
    #[default]
    UnspecifiedError = 0xFF,
}

impl SmsAcknowledgeFailCause {
    pub fn from_i32(v: i32) -> SmsAcknowledgeFailCause {
        match v {
            0xD3 => SmsAcknowledgeFailCause::MemoryCapacityExceeded,
            _ => SmsAcknowledgeFailCause::UnspecifiedError,
        }
    }
}

/// `android.hardware.radio.messaging.GsmSmsMessage` (v2 & v3).
/// Custom [`fmt::Debug`] redacts raw `smsc_pdu` and `pdu` to byte lengths so phone numbers and bodies never log.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GsmSmsMessage {
    pub smsc_pdu: String,
    pub pdu: String,
}

impl fmt::Debug for GsmSmsMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GsmSmsMessage")
            .field("smsc_len", &self.smsc_pdu.len())
            .field("pdu_len", &self.pdu.len())
            .finish()
    }
}

impl GsmSmsMessage {
    pub fn encode(&self, p: &mut Parcel) {
        p.put_parcelable(|p| {
            p.put_str(&self.smsc_pdu);
            p.put_str(&self.pdu);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<GsmSmsMessage, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let smsc_pdu = r.string(512).ok_or(-libc::EPROTO)?;
        let pdu = r.string(1024).ok_or(-libc::EPROTO)?;
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(GsmSmsMessage { smsc_pdu, pdu })
    }
}

/// `android.hardware.radio.messaging.SendSmsResult` (v2 & v3) with `ackPDU` reduced to `has_ack_pdu`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendSmsResult {
    pub message_ref: i32,
    /// True if `ackPDU` was non-empty on the wire (raw PDU discarded for privacy).
    pub has_ack_pdu: bool,
    pub error_code: i32,
}

impl SendSmsResult {
    pub fn encode_for_test(&self, p: &mut Parcel, ack_pdu: &str) {
        p.put_parcelable(|p| {
            p.put_i32(self.message_ref);
            p.put_str(ack_pdu);
            p.put_i32(self.error_code);
        });
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<SendSmsResult, i32> {
        let end = r.parcelable().ok_or(-libc::EPROTO)?;
        let message_ref = r.i32();
        let has_ack_pdu = !r.string(1024).ok_or(-libc::EPROTO)?.is_empty();
        let error_code = r.i32();
        if r.is_bad() || r.position() > end {
            return Err(-libc::EPROTO);
        }
        r.set_position(end);
        Ok(SendSmsResult { message_ref, has_ack_pdu, error_code })
    }
}

/// Privacy-safe summary of a GSM 03.40 `newSms(RadioIndicationType, byte[] pdu)` indication.
/// SMSC digits, originating phone number (`TP-OA`), timestamp, and user payload are never retained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NewSmsSummary {
    pub pdu_len: usize,
    pub valid_tpdu: bool,
    /// GSM 03.40 TP-MTI (`0` = SMS-DELIVER, `1` = SMS-SUBMIT, `2` = SMS-STATUS-REPORT).
    pub mti: u8,
    /// GSM 03.38 alphabet (`0` = 7-bit, `1` = 8-bit, `2` = UCS-2, `3` = reserved).
    pub dcs_alphabet: u8,
    /// Declared TP-UDL length units.
    pub user_data_len: u8,
}

/// Extracts only non-identifying GSM 03.40 structural metadata from raw `newSms` TPDU bytes.
pub fn decode_new_sms_pdu(pdu: &[u8]) -> NewSmsSummary {
    let mut summary = NewSmsSummary { pdu_len: pdu.len(), ..Default::default() };
    let Some(&smsc_len) = pdu.first() else { return summary };
    let tpdu_off = 1 + usize::from(smsc_len);
    let Some(&tp_first) = pdu.get(tpdu_off) else { return summary };
    summary.mti = tp_first & 0x03;
    if summary.mti != 0 {
        return summary;
    }
    let Some(&oa_digits) = pdu.get(tpdu_off + 1) else { return summary };
    if oa_digits > 20 {
        return summary;
    }
    let oa_octets = usize::from(oa_digits).div_ceil(2);
    // TP-OA: len (1) + TOA (1) + address octets; followed by TP-PID (1), TP-DCS (1), TP-SCTS (7), TP-UDL (1).
    let dcs_off = tpdu_off + 1 + 1 + 1 + oa_octets + 1;
    let udl_off = dcs_off + 1 + 7;
    let (Some(&tp_dcs), Some(&tp_udl)) = (pdu.get(dcs_off), pdu.get(udl_off)) else {
        return summary;
    };
    summary.valid_tpdu = true;
    summary.dcs_alphabet = if (tp_dcs & 0xC0) == 0 { (tp_dcs >> 2) & 0x03 } else { 0 };
    summary.user_data_len = tp_udl;
    summary
}

// ---- Outgoing request parcel builders -----------------------------------------------------------------------------

/// Encodes `setResponseFunctions(response, indication)` for any `IRadio*` interface.
/// Pass `None` to send null binders on clean shutdown so `rild` detaches our callbacks cleanly.
pub fn encode_set_response_functions(
    descriptor: &str,
    response_obj: Option<u64>,
    indication_obj: Option<u64>,
) -> Parcel {
    let mut p = Parcel::with_token(descriptor);
    match response_obj {
        Some(id) => p.put_local(id),
        None => p.put_null_binder(),
    }
    match indication_obj {
        Some(id) => p.put_local(id),
        None => p.put_null_binder(),
    }
    p
}

/// Encodes a single-`serial` `IRadio*` request (`getBasebandVersion`, `getIccCardStatus`, `getOperator`,
/// `getDataRegistrationState`, `getSignalStrength`, `getDataCallList`).
pub fn encode_serial_request(descriptor: &str, serial: i32) -> Parcel {
    let mut p = Parcel::with_token(descriptor);
    p.put_i32(serial);
    p
}

/// Encodes `responseAcknowledgement()` (releases `rild` wakelocks after `*_ACK_EXP` callbacks).
pub fn encode_response_ack(descriptor: &str) -> Parcel {
    Parcel::with_token(descriptor)
}

/// Encodes `IRadioNetwork.setAllowedNetworkTypesBitmap(serial, networkTypeBitmap)`.
pub fn encode_set_allowed_network_types_bitmap(serial: i32, bitmap: i32) -> Parcel {
    let mut p = Parcel::with_token(RADIO_NETWORK);
    p.put_i32(serial);
    p.put_i32(bitmap);
    p
}

/// Encodes `IRadioNetwork.setNrDualConnectivityState(serial, nrDualConnectivityState)`.
pub fn encode_set_nr_dual_connectivity_state(serial: i32, state: i8) -> Parcel {
    let mut p = Parcel::with_token(RADIO_NETWORK);
    p.put_i32(serial);
    p.put_i32(i32::from(state));
    p
}

/// Encodes `IRadioData.setupDataCall` (v2 and v3 signatures match; `DataProfileInfo` carries v3 tail when `aidl_version >= 3`).
#[allow(clippy::too_many_arguments)]
pub fn encode_setup_data_call_for_version(
    serial: i32,
    access_network: AccessNetwork,
    profile: &DataProfileInfo,
    roaming_allowed: bool,
    reason: DataRequestReason,
    addresses: &[LinkAddress],
    dnses: &[String],
    pdu_session_id: i32,
    match_all_rule_allowed: bool,
    aidl_version: i32,
) -> Parcel {
    let mut p = Parcel::with_token(RADIO_DATA);
    p.put_i32(serial);
    p.put_i32(access_network as i32);
    profile.encode_for_version(&mut p, aidl_version);
    p.put_i32(roaming_allowed as i32);
    p.put_i32(reason as i32);
    p.put_i32(addresses.len() as i32);
    for a in addresses {
        a.encode(&mut p);
    }
    put_strings(&mut p, dnses);
    p.put_i32(pdu_session_id);
    p.put_i32(0); // @nullable SliceInfo = null
    p.put_i32(match_all_rule_allowed as i32);
    p
}

/// Encodes `IRadioData.setupDataCall` (frozen v2 signature: 10 parameters, no separate `trafficDescriptor`).
#[allow(clippy::too_many_arguments)]
pub fn encode_setup_data_call(
    serial: i32,
    access_network: AccessNetwork,
    profile: &DataProfileInfo,
    roaming_allowed: bool,
    reason: DataRequestReason,
    addresses: &[LinkAddress],
    dnses: &[String],
    pdu_session_id: i32,
    match_all_rule_allowed: bool,
) -> Parcel {
    encode_setup_data_call_for_version(
        serial,
        access_network,
        profile,
        roaming_allowed,
        reason,
        addresses,
        dnses,
        pdu_session_id,
        match_all_rule_allowed,
        RADIO_AIDL_VERSION,
    )
}

/// Encodes `IRadioData.deactivateDataCall(serial, cid, reason)`.
pub fn encode_deactivate_data_call(serial: i32, cid: i32, reason: DataRequestReason) -> Parcel {
    let mut p = Parcel::with_token(RADIO_DATA);
    p.put_i32(serial);
    p.put_i32(cid);
    p.put_i32(reason as i32);
    p
}

/// Encodes `IRadioData.setDataAllowed(serial, allow)` (v2 & v3).
pub fn encode_set_data_allowed(serial: i32, allow: bool) -> Parcel {
    let mut p = Parcel::with_token(RADIO_DATA);
    p.put_i32(serial);
    p.put_i32(allow as i32);
    p
}

/// Encodes `IRadioData.setDataProfile(serial, profiles)` (v2 & v3).
pub fn encode_set_data_profile_for_version(serial: i32, profiles: &[DataProfileInfo], aidl_version: i32) -> Parcel {
    let mut p = Parcel::with_token(RADIO_DATA);
    p.put_i32(serial);
    p.put_i32(profiles.len() as i32);
    for profile in profiles {
        profile.encode_for_version(&mut p, aidl_version);
    }
    p
}

/// Encodes `IRadioData.setInitialAttachApn(serial, profile)` (v2 & v3; `None` encodes a null parcelable).
pub fn encode_set_initial_attach_apn_for_version(
    serial: i32,
    profile: Option<&DataProfileInfo>,
    aidl_version: i32,
) -> Parcel {
    let mut p = Parcel::with_token(RADIO_DATA);
    p.put_i32(serial);
    match profile {
        Some(prof) => prof.encode_for_version(&mut p, aidl_version),
        None => p.put_i32(0),
    }
    p
}

/// Encodes `IRadioConfig.setPreferredDataModem(serial, modemId)` (`byte` encoded as `int32`).
pub fn encode_set_preferred_data_modem(serial: i32, modem_id: i8) -> Parcel {
    let mut p = Parcel::with_token(RADIO_CONFIG);
    p.put_i32(serial);
    p.put_i32(i32::from(modem_id));
    p
}

/// Encodes `IRadioSim.getImsiForApp(serial, aid)` (v2 & v3).
pub fn encode_get_imsi_for_app(serial: i32, aid: &str) -> Parcel {
    let mut p = Parcel::with_token(RADIO_SIM);
    p.put_i32(serial);
    p.put_str(aid);
    p
}

/// Overwrites every allocated byte of `s` with zeroes using volatile stores and clears its length.
pub fn zeroize_string(s: &mut String) {
    // SAFETY: `as_mut_vec` exposes the heap buffer exclusively via `&mut String`, every offset in `0..cap` lies within
    // the live allocation when `cap > 0`, and `set_len(0)` leaves an empty (trivially valid UTF-8) string.
    unsafe {
        let vec = s.as_mut_vec();
        let cap = vec.capacity();
        if cap > 0 {
            let ptr = vec.as_mut_ptr();
            for i in 0..cap {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
        vec.set_len(0);
    }
}

/// Extracts at most the first 6 ASCII MCC+MNC digits from `imsi` and immediately volatile-zeroizes `imsi`.
pub fn extract_imsi_prefix_and_zeroize(imsi: &mut String) -> Option<String> {
    let prefix: String = imsi.trim().chars().take_while(char::is_ascii_digit).take(6).collect();
    zeroize_string(imsi);
    (!prefix.is_empty()).then_some(prefix)
}

/// Encodes `IRadioMessaging.sendSms(serial, GsmSmsMessage)` (v2 & v3).
pub fn encode_send_sms(serial: i32, message: &GsmSmsMessage) -> Parcel {
    let mut p = Parcel::with_token(RADIO_MESSAGING);
    p.put_i32(serial);
    message.encode(&mut p);
    p
}

/// Encodes `IRadioMessaging.acknowledgeLastIncomingGsmSms(serial, success, cause)` (v2 & v3).
pub fn encode_acknowledge_last_incoming_gsm_sms(serial: i32, success: bool, cause: SmsAcknowledgeFailCause) -> Parcel {
    let mut p = Parcel::with_token(RADIO_MESSAGING);
    p.put_i32(serial);
    p.put_i32(success as i32);
    p.put_i32(cause as i32);
    p
}

/// Encodes `IRadioMessaging.getSmscAddress(serial)` (v2 & v3).
pub fn encode_get_smsc_address(serial: i32) -> Parcel {
    encode_serial_request(RADIO_MESSAGING, serial)
}

/// Decodes the `String smsc` payload of `IRadioMessagingResponse.getSmscAddressResponse(info, smsc)`.
pub fn decode_get_smsc_address_response(r: &mut Reader<'_>) -> Result<String, i32> {
    r.string(128).ok_or(-libc::EPROTO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn pco_data_info_roundtrips_and_extracts_pcscf_v6_v4_with_redacted_debug() {
        let v6: Ipv6Addr = "2001:db8:cafe::10".parse().unwrap();
        let pco_v6 = PcoDataInfo {
            cid: 2,
            bearer_proto: "IPV4V6".into(),
            pco_id: PCO_ID_PCSCF_IPV6,
            contents: v6.octets().to_vec(),
        };
        let mut p = Parcel::new();
        pco_v6.encode(&mut p);
        let dec = PcoDataInfo::decode(&mut p.reader()).unwrap();
        assert_eq!(dec, pco_v6);
        assert_eq!(dec.pcscf_addrs(), vec![IpAddr::V6(v6)]);
        let dbg = format!("{dec:?}");
        assert!(dbg.contains("0x0001") && !dbg.contains("cafe"), "{dbg}");

        let v4 = Ipv4Addr::new(10, 44, 55, 66);
        let pco_v4 = PcoDataInfo {
            cid: 2,
            bearer_proto: "IP".into(),
            pco_id: PCO_ID_PCSCF_IPV4,
            contents: v4.octets().to_vec(),
        };
        assert_eq!(pco_v4.pcscf_addrs(), vec![IpAddr::V4(v4)]);

        let bad_len =
            PcoDataInfo { cid: 2, bearer_proto: "IPV6".into(), pco_id: PCO_ID_PCSCF_IPV6, contents: vec![1; 15] };
        assert!(bad_len.pcscf_addrs().is_empty());
    }

    #[test]
    fn reg_state_decodes_non_identifying_nr_and_lte_rf_identity_and_discards_tower_ids() {
        // 1. CellIdentityNr: n77, NRARFCN 656736, MCC 310, MNC 410 (nci/pci/tac must be discarded)
        let reg_nr = RegStateResult {
            reg_state: RegState::RegHome,
            rat: RadioTech::Nr,
            reason_for_denial: 0,
            registered_plmn: "310410".into(),
        };
        let nr_rf = CellRfIdentity {
            mcc: "310".into(),
            mnc: "410".into(),
            band: Some(77),
            arfcn: Some(656736),
            dl_bandwidth_khz: None,
            is_nr: true,
        };
        let mut p = Parcel::new();
        reg_nr.encode_with_rf_for_test(&mut p, Some(&nr_rf), 0x1234_5678_9abc_i64, 777, 44321);
        let (dec_reg, dec_rf) = RegStateResult::decode_with_rf(&mut p.reader()).unwrap();
        assert_eq!(dec_reg, reg_nr);
        let dec_rf = dec_rf.expect("NR RF identity");
        assert_eq!(dec_rf, nr_rf);
        let dbg = format!("{dec_rf:?}");
        assert!(dbg.contains("656736") && dbg.contains("77") && dbg.contains("310") && dbg.contains("410"));
        assert!(!dbg.contains("777") && !dbg.contains("44321"));

        // 2. CellIdentityLte: band 66, EARFCN 66786, bandwidth 20000 kHz, MCC 310, MNC 260 (ci/pci/tac discarded)
        let reg_lte = RegStateResult {
            reg_state: RegState::RegHome,
            rat: RadioTech::LteCa,
            reason_for_denial: 0,
            registered_plmn: "310260".into(),
        };
        let lte_rf = CellRfIdentity {
            mcc: "310".into(),
            mnc: "260".into(),
            band: Some(66),
            arfcn: Some(66786),
            dl_bandwidth_khz: Some(20_000),
            is_nr: false,
        };
        let mut p_lte = Parcel::new();
        reg_lte.encode_with_rf_for_test(&mut p_lte, Some(&lte_rf), 98_765_432, 421, 55123);
        let (dec_lte_reg, dec_lte_rf) = RegStateResult::decode_with_rf(&mut p_lte.reader()).unwrap();
        assert_eq!(dec_lte_reg, reg_lte);
        let dec_lte_rf = dec_lte_rf.expect("LTE RF identity");
        assert_eq!(dec_lte_rf, lte_rf);
        let dbg_lte = format!("{dec_lte_rf:?}");
        assert!(!dbg_lte.contains("98765432") && !dbg_lte.contains("421") && !dbg_lte.contains("55123"));
    }

    #[test]
    fn rsrp_range_and_csi_rsrp_fallback() {
        assert_eq!(rsrp_to_dbm(-156), Some(-156));
        assert_eq!(rsrp_to_dbm(-30), Some(-30));
        assert_eq!(rsrp_to_dbm(30), Some(-30));
        assert_eq!(rsrp_to_dbm(156), Some(-156));
        assert_eq!(rsrp_to_dbm(-157), None);
        assert_eq!(rsrp_to_dbm(-29), None);
        assert_eq!(rsrp_to_dbm(SIGNAL_INVALID), None);

        // Falls back to NR CSI-RSRP when SS-RSRP is unavailable, and still prefers SS-RSRP when present.
        let csi_only = SignalStrength {
            nr: NrSignalStrength { csi_rsrp: -91, ..Default::default() },
            lte: LteSignalStrength { rsrp: 105, ..Default::default() },
            ..Default::default()
        };
        assert_eq!(csi_only.best_dbm(), Some(-91));
        assert_eq!(csi_only.bars(), 3);

        let ss_and_csi = SignalStrength {
            nr: NrSignalStrength { ss_rsrp: -145, csi_rsrp: -91, ..Default::default() },
            ..Default::default()
        };
        assert_eq!(ss_and_csi.best_dbm(), Some(-145));
        assert_eq!(ss_and_csi.bars(), 0);
    }

    #[test]
    fn local_cell_identity_redacted_debug_and_cell_info_decode() {
        let loc = LocalCellIdentity { tac: Some(54321), pci: Some(317), cell_id: Some(98_765_432) };
        let dbg = format!("{loc:?}");
        assert!(dbg.contains("has_tac: true") && dbg.contains("has_cid: true") && dbg.contains("has_pci: true"));
        assert!(!dbg.contains("54321") && !dbg.contains("317") && !dbg.contains("98765432"), "{dbg}");

        // Sentinel values must be filtered out during decode_with_rf_and_local.
        let reg = RegStateResult {
            reg_state: RegState::RegHome,
            rat: RadioTech::Nr,
            reason_for_denial: 0,
            registered_plmn: "310410".into(),
        };
        let nr_rf = CellRfIdentity {
            mcc: "310".into(),
            mnc: "410".into(),
            band: Some(77),
            arfcn: Some(656736),
            dl_bandwidth_khz: None,
            is_nr: true,
        };
        let mut p_inv = Parcel::new();
        reg.encode_with_rf_for_test(&mut p_inv, Some(&nr_rf), i64::MAX, i32::MAX, 0xFFFF);
        let (_, _, bad_loc) = RegStateResult::decode_with_rf_and_local(&mut p_inv.reader()).unwrap();
        assert_eq!(bad_loc, None);

        // Build CellInfo[]: [0]=unregistered neighbor LTE (ignored), [1]=PRIMARY_SERVING LTE (ci+tac+pci), [2]=SECONDARY_SERVING NR.
        let mut p_list = Parcel::new();
        p_list.put_i32(2);
        // Element 0: unregistered neighbor LTE (ci=11111, pci=222, tac=33333 -> ignored!)
        p_list.put_parcelable(|ci| {
            ci.put_i32(0); // registered = false
            ci.put_i32(0); // conn_status = NONE
            ci.put_i32(1); // union present
            ci.put_i32(3); // LTE
            ci.put_parcelable(|arm| {
                arm.put_parcelable(|lte| {
                    lte.put_str("310");
                    lte.put_str("410");
                    lte.put_i32(11111);
                    lte.put_i32(222);
                    lte.put_i32(33333);
                    lte.put_i32(66786);
                    lte.put_i32(0); // operatorNames = null
                });
                arm.put_i32(0); // trailing signal strength bytes
            });
        });
        // Element 1: PRIMARY_SERVING LTE (ci=444444, pci=i32::MAX, tac=55555) + Element 2 doesn't exist; wait test 2nd item
        p_list.put_parcelable(|ci| {
            ci.put_i32(1); // registered = true
            ci.put_i32(1); // conn_status = PRIMARY_SERVING
            ci.put_i32(1); // union present
            ci.put_i32(3); // LTE
            ci.put_parcelable(|arm| {
                arm.put_parcelable(|lte| {
                    lte.put_str("310");
                    lte.put_str("410");
                    lte.put_i32(444444);
                    lte.put_i32(317);
                    lte.put_i32(55555);
                    lte.put_i32(66786);
                    lte.put_i32(0);
                });
            });
        });
        let got = decode_cell_info_list(&mut p_list.reader()).unwrap().expect("registered cell info");
        assert_eq!(got.tac, Some(55555));
        assert_eq!(got.pci, Some(317));
        assert_eq!(got.cell_id, Some(444444));

        // Verify RAT control parcel encoding matches IRadioNetwork AIDL parameter order.
        let p_rat = encode_set_allowed_network_types_bitmap(9, RAF_LTE | RAF_LTE_CA);
        let mut r_rat = p_rat.reader();
        assert_eq!(r_rat.string(64).as_deref(), Some(RADIO_NETWORK));
        assert_eq!(r_rat.i32(), 9);
        assert_eq!(r_rat.i32(), RAF_LTE | RAF_LTE_CA);

        let p_dc = encode_set_nr_dual_connectivity_state(10, NR_DUAL_CONNECTIVITY_DISABLE_IMMEDIATE);
        let mut r_dc = p_dc.reader();
        assert_eq!(r_dc.string(64).as_deref(), Some(RADIO_NETWORK));
        assert_eq!(r_dc.i32(), 10);
        assert_eq!(r_dc.i32(), i32::from(NR_DUAL_CONNECTIVITY_DISABLE_IMMEDIATE));
    }
}
