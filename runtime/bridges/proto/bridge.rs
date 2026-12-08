// SPDX-License-Identifier: MIT
//! The OneiOS bridge channel (C: drivers/bridge/oneios_bridge_proto.h, which stays for the guest's drivers): one
//! virtio-mmio device ("oneios,bridge" in /arm-io) that carries small messages between the guest drivers in drivers/
//! and the host bridges.
//!
//! Queue 0 (guest to host): one readable buffer per message. Queue 1 (host to guest): the guest posts writable
//! buffers of OB_MAX_MESSAGE bytes; the host fills one per message. A message is this header and `length` payload
//! bytes. All values little-endian.

use super::wire::Wire;
use crate::wire_struct;

pub const OB_VIRTIO_DEVICE_ID: u32 = 0x4f42; // not a registered VirtIO id; the guest matches the node, not the id
pub const OB_PROTO_VERSION: u32 = 1;
pub const OB_MAX_MESSAGE: u32 = 4096;
pub const OB_MAX_PAYLOAD: u32 = OB_MAX_MESSAGE - 8;
pub const OB_QUEUE_TX: u32 = 0; // guest to host
pub const OB_QUEUE_RX: u32 = 1; // host to guest

wire_struct! {
    /// struct ob_header: the start of every message.
    pub struct ObHeader {
        /// OB_CH_*
        pub channel: u16,
        /// per channel
        pub kind: u16,
        /// payload bytes after the header
        pub length: u32,
    }
}

pub const OB_CH_CONTROL: u16 = 0;
pub const OB_CH_HAPTIC: u16 = 1;
pub const OB_CH_HCI: u16 = 2;
pub const OB_CH_CAMERA: u16 = 3;
pub const OB_CH_BRIGHTNESS: u16 = 4;
pub const OB_CH_BATTERY: u16 = 5;
pub const OB_CH_THERMAL: u16 = 6;
pub const OB_CH_KEYSTORE: u16 = 7; // advertised only for a ready, opted-in helper
pub const OB_CH_OSLOG: u16 = 8; // guest -> host: live iOS os_log text chunks
pub const OB_CH_CELL: u16 = 9; // host -> guest: sanitized cellular status
pub const OB_CH_COUNT: u16 = 10;

// ---- control ----------------------------------------------------------------------------------
// guest -> host OB_CTL_HELLO { u32 version }; host -> guest OB_CTL_HELLO { u32 version, u32 channels } where bit n of
// channels says the host serves channel n. host -> guest OB_CTL_SHUTDOWN (no payload): the return asked for a graceful
// shutdown. The guest should begin its normal power-off and then halt; xnuhost waits up to return-graceful-ms and kills
// regardless.
pub const OB_CTL_HELLO: u16 = 1;
pub const OB_CTL_SHUTDOWN: u16 = 2;
wire_struct! {
    pub struct ObCtlHello { pub version: u32, pub channels: u32 }
}
/// The optional v1 hello extension (12 bytes): an older guest ignores the extra word; a newer guest treats an 8-byte
/// reply as features=0.
pub const OB_FEAT_HAPTIC_IMPACT: u32 = 1 << 0;
wire_struct! {
    pub struct ObCtlHelloExt { pub version: u32, pub channels: u32, pub features: u32 }
}

// ---- haptics (guest -> host only) -------------------------------------------------------------
pub const OB_HAPTIC_VIB: u16 = 1; // struct ob_haptic_vib: vibrate from now; on_ms 0 stops
pub const OB_HAPTIC_STOP: u16 = 2; // no payload
pub const OB_HAPTIC_IMPACT: u16 = 3; // explicit one-shot impact; not a short VIB segment
pub const OB_IMPACT_LIGHT: u32 = 1;
pub const OB_IMPACT_MEDIUM: u32 = 2;
pub const OB_IMPACT_HEAVY: u32 = 3;
wire_struct! {
    pub struct ObHapticImpact { pub kind: u32 }
}
wire_struct! {
    pub struct ObHapticVib {
        /// 0 = stop
        pub on_ms: u32,
        /// 0..1000 (iOS's 0.0..1.0)
        pub intensity: u16,
        /// 0 = the actuator's own (resonance)
        pub frequency_hz: u16,
    }
}

// ---- Bluetooth HCI ----------------------------------------------------------------------------
// Types 1..5 are the H4 packet indicators and carry one whole HCI packet (without the indicator).
pub const OB_HCI_COMMAND: u16 = 1;
pub const OB_HCI_ACL: u16 = 2;
pub const OB_HCI_SCO: u16 = 3;
pub const OB_HCI_EVENT: u16 = 4;
pub const OB_HCI_ISO: u16 = 5;
pub const OB_HCI_OPEN: u16 = 16; // guest -> host: power the controller, no payload
pub const OB_HCI_CLOSE: u16 = 17; // guest -> host: release it
pub const OB_HCI_STATE: u16 = 18; // host -> guest: struct ob_hci_state
pub const OB_HCI_STATE_OFF: u32 = 0;
pub const OB_HCI_STATE_READY: u32 = 1;
pub const OB_HCI_STATE_FAILED: u32 = 2;
wire_struct! {
    pub struct ObHciState { pub state: u32, pub bd_addr: [u8; 6], pub reserved: [u8; 2] }
}

// ---- brightness (drivers/brightness, bridges/brightness) --------------------------------------
pub const OB_BRIGHT_SET: u16 = 1; // guest -> host: struct ob_bright_set
pub const OB_BRIGHT_QUERY: u16 = 2; // guest -> host: no payload; the host answers OB_BRIGHT_STATE
pub const OB_BRIGHT_STATE: u16 = 3; // host -> guest: struct ob_bright_state
pub const OB_BRIGHT_ALS: u16 = 4; // host -> guest: struct ob_bright_als, when the light changes and every 2 s
pub const OB_BRIGHT_POWER: u16 = 5; // guest -> host: struct ob_bright_power, iOS's display on or off
pub const OB_BRIGHT_PROXIMITY: u16 = 6;
pub const OB_BRIGHT_PRESSURE: u16 = 7;
pub const OB_BRIGHT_LINEAR: u32 = 1; // ob_bright_set.flags: the level is a fraction of the light, not of the slider
pub const OB_BRIGHT_HAS_PANEL: u32 = 1; // ob_bright_state.flags
pub const OB_BRIGHT_HAS_ALS: u32 = 2;
wire_struct! {
    pub struct ObBrightSet {
        /// 0..65535 of the panel's range for iOS; 0 is the lowest level, not off
        pub level: u32,
        /// the host walks to the level in this time; 0 = at once
        pub fade_ms: u32,
        /// OB_BRIGHT_LINEAR
        pub flags: u32,
    }
}
wire_struct! {
    pub struct ObBrightState {
        /// OB_BRIGHT_HAS_*
        pub flags: u32,
        /// the light at level 65535
        pub max_nits: u32,
        /// the light at level 0
        pub min_millinits: u32,
        /// where the panel is now on the slider's scale, 0..65535
        pub level: u32,
    }
}
/// ob_bright_power.source: IOMobileFramebufferRequestPowerChange (selector 12). The touch IC sleeps while the display
/// is off and wakes when it is on; a brightness of 0 alone is a dim panel, not off.
pub const OB_POWER_FRAMEBUFFER: u32 = 1;
wire_struct! {
    pub struct ObBrightPower {
        /// 0 off, 1 on
        pub on: u32,
        /// OB_POWER_*
        pub source: u32,
    }
}
wire_struct! {
    pub struct ObBrightAls { pub millilux: u32, pub clear: u32, pub ir: u32, pub uv: u32 }
}

// ---- battery (drivers/battery, bridges/battery) -----------------------------------------------
pub const OB_BATTERY_QUERY: u16 = 1; // guest -> host: no payload; the host answers OB_BATTERY_STATE, then reports changes
pub const OB_BATTERY_STATE: u16 = 2; // host -> guest: struct ob_battery_state
pub const OB_BATTERY_PRESENT: u32 = 1; // ob_battery_state.flags
pub const OB_BATTERY_PLUGGED: u32 = 2;
pub const OB_BATTERY_CHARGING: u32 = 4;
pub const OB_BATTERY_FULL: u32 = 8;
pub const OB_BATTERY_UNKNOWN: i32 = i32::MIN; // temp_deci_c, current_ma
wire_struct! {
    pub struct ObBatteryState {
        /// OB_BATTERY_*
        pub flags: u32,
        /// 0..100
        pub percent: u32,
        /// tenths of a degree Celsius, or OB_BATTERY_UNKNOWN
        pub temp_deci_c: i32,
        /// 0 = unknown
        pub voltage_mv: u32,
        /// into the battery > 0, out of it < 0, or OB_BATTERY_UNKNOWN
        pub current_ma: i32,
        /// never 0
        pub full_mah: u32,
        pub design_mah: u32,
        /// 0 = unknown
        pub cycles: u32,
        /// to empty, or to full while charging; -1 = unknown
        pub minutes: i32,
    }
}

// ---- thermal (drivers/thermal, bridges/thermal) -----------------------------------------------
pub const OB_THERMAL_QUERY: u16 = 1; // guest -> host: no payload; the host answers OB_THERMAL_STATE, then reports changes
pub const OB_THERMAL_STATE: u16 = 2; // host -> guest: struct ob_thermal_state, at once for a new level, else every 30 s
pub const OB_THERMAL_UNKNOWN: i32 = i32::MIN; // a reading the phone does not have
pub const OB_THERMAL_BY_CASE: u32 = 1; // ob_thermal_state.reason
pub const OB_THERMAL_BY_SOC: u32 = 2;
pub const OB_THERMAL_BY_BATTERY: u32 = 4;
wire_struct! {
    pub struct ObThermalState {
        /// iOS's thermal pressure level (OSThermalNotification.h): 0 nominal, 10 light, 20 moderate, 30 heavy,
        /// 40 trapping, 50 sleeping
        pub level: u32,
        /// OB_THERMAL_BY_* of the readings that set it
        pub reason: u32,
        /// what xnuhost does about it: 0 nothing, 1 vCPUs off the fastest cores, 2 on the slowest P cores and the E
        /// cores, 3 on the E cores only
        pub host_step: u32,
        /// tenths of a degree C, or OB_THERMAL_UNKNOWN
        pub case_temp: i32,
        pub soc: i32,
        pub cpu: i32,
        pub gpu: i32,
        pub ddr: i32,
        pub xo: i32,
        pub board: i32,
        pub battery: i32,
    }
}

/// A whole message: the header and its payload.
pub fn message(channel: u16, kind: u16, payload: &[u8]) -> Vec<u8> {
    use super::wire::Wire;
    let mut out = ObHeader { channel, kind, length: payload.len() as u32 }.to_bytes();
    out.extend_from_slice(payload);
    out
}

pub const OB_KEYSTORE_REQUEST: u16 = 1;
pub const OB_KEYSTORE_REPLY: u16 = 2;

// ---- live os_log stream (guest -> host) -------------------------------------------------------
pub const OB_OSLOG_DATA: u16 = 1;
pub const OB_OSLOG_MAX_CHUNK: usize = 3840;

pub const KEYSTORE_READY: &[u8; 4] = b"OKS\x01";
pub const KEYSTORE_MAX_KEY: usize = 512;
pub const KEYSTORE_OVERHEAD: usize = 36;
pub const KEYSTORE_MAX_BODY: usize = KEYSTORE_MAX_KEY + KEYSTORE_OVERHEAD;
pub const KEYSTORE_MAX_PACKET: usize = KeystoreHeader::SIZE + KEYSTORE_MAX_BODY;
pub const KEYSTORE_WRAP: u16 = 1;
pub const KEYSTORE_UNWRAP: u16 = 2;
pub const KEYSTORE_SEAL_MASTER: u16 = 3;
pub const KEYSTORE_OPEN_MASTER: u16 = 4;
pub const KEYSTORE_OK: u16 = 0;
pub const KEYSTORE_INVALID: u16 = 1;
pub const KEYSTORE_FAILED: u16 = 2;
pub const KEYSTORE_MASTER_SCOPE: u8 = 255;
pub const KEYSTORE_ALIAS_PREFIX: &str = "oneios.wrap.v1.";

wire_struct! {
    /// A complete socket packet starts with this header and ends after length body bytes.
    pub struct KeystoreHeader {
        pub id: u64,
        pub code: u16,
        pub scope: u8,
        pub reserved: u8,
        pub length: u32,
    }
}

pub fn keystore_alias_valid(alias: &str) -> bool {
    alias.strip_prefix(KEYSTORE_ALIAS_PREFIX).is_some_and(|suffix| {
        suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

// ---- Stage 4 cellular status (drivers/cell/oneios_cell_proto.h) -----------------------------
pub const ONEIOS_CH_CELL: u16 = OB_CH_CELL;
pub const OB_CELL_PROTO_VERSION_V1: u32 = 1;
pub const OB_CELL_PROTO_VERSION: u32 = 2;
pub const OB_CELL_OPERATOR_MAX: usize = 32;
pub const OB_CELL_BASEBAND_MAX: usize = 32;
pub const OB_CELL_STATE_V1_SIZE: usize = 52;
pub const OB_CELL_SIGNAL_UNKNOWN: i16 = -32768;

pub const OB_CELL_QUERY: u16 = 1;
pub const OB_CELL_STATE: u16 = 2;
pub const OB_CELL_SET_DATA: u16 = 3;
pub const OB_CELL_SMS_TX: u16 = 4;
pub const OB_CELL_SMS_TX_RESULT: u16 = 5;
pub const OB_CELL_SMS_RX: u16 = 6;
pub const OB_CELL_SMS_RX_ACK: u16 = 7;
pub const OB_CELL_VOICE_CMD: u16 = 8;
pub const OB_CELL_VOICE_EVENT: u16 = 9;
pub const OB_CELL_VOICE_IMS_STATUS: u16 = 10;

pub const OB_CELL_ADDR_MAX: usize = 64;
pub const OB_CELL_SMS_BODY_MAX: usize = 1600;
pub const OB_CELL_SMS_FLAG_PREFER_IMS: u8 = 1 << 0;
pub const OB_CELL_SMS_TRANSPORT_NONE: u8 = 0;
pub const OB_CELL_SMS_TRANSPORT_NAS: u8 = 1;
pub const OB_CELL_SMS_TRANSPORT_IMS: u8 = 2;
pub const OB_CELL_SMS_ACK_CAUSE_OK: u8 = 0;
pub const OB_CELL_SMS_ACK_CAUSE_MEM_FULL: u8 = 0xD3;
pub const OB_CELL_SMS_ACK_CAUSE_UNSPEC: u8 = 0xFF;
pub const OB_CELL_IPC_MAX_PAYLOAD: usize = 2048;

pub const OB_CELL_FLAG_SIM_PRESENT: u32 = 1 << 0;
pub const OB_CELL_FLAG_SIM_READY: u32 = 1 << 1;
pub const OB_CELL_FLAG_ESIM: u32 = 1 << 2;
pub const OB_CELL_FLAG_ROAMING: u32 = 1 << 3;
pub const OB_CELL_FLAG_DATA_CONNECTED: u32 = 1 << 4;
pub const OB_CELL_FLAG_RADIO_ON: u32 = 1 << 5;
pub const OB_CELL_FLAG_DUAL_SIM: u32 = 1 << 6;
pub const OB_CELL_FLAG_XLAT464: u32 = 1 << 7;
pub const OB_CELL_FLAG_DATA_ENABLED: u32 = 1 << 8;
pub const OB_CELL_IOC_SET_DATA: u32 = 0x8000_0000 | (4 << 16) | ((b'C' as u32) << 8) | 1;

pub const OB_CELL_SIM_ABSENT: u8 = 0;
pub const OB_CELL_SIM_NOT_READY: u8 = 1;
pub const OB_CELL_SIM_PIN_LOCKED: u8 = 2;
pub const OB_CELL_SIM_PUK_LOCKED: u8 = 3;
pub const OB_CELL_SIM_READY: u8 = 4;
pub const OB_CELL_SIM_ERROR: u8 = 5;

pub const OB_CELL_REG_NOT_REG: u8 = 0;
pub const OB_CELL_REG_HOME: u8 = 1;
pub const OB_CELL_REG_SEARCHING: u8 = 2;
pub const OB_CELL_REG_DENIED: u8 = 3;
pub const OB_CELL_REG_ROAMING: u8 = 4;
pub const OB_CELL_REG_EMERGENCY: u8 = 5;

pub const OB_CELL_RAT_NONE: u8 = 0;
pub const OB_CELL_RAT_GSM: u8 = 1;
pub const OB_CELL_RAT_EDGE: u8 = 2;
pub const OB_CELL_RAT_3G: u8 = 3;
pub const OB_CELL_RAT_LTE: u8 = 4;
pub const OB_CELL_RAT_LTE_CA: u8 = 5;
pub const OB_CELL_RAT_5G_NR: u8 = 6;
pub const OB_CELL_RAT_IWLAN: u8 = 7;

wire_struct! {
    /// Sanitized v1 cellular telemetry (52 bytes, zero PII) kept for wire backward compatibility.
    pub struct ObCellStateV1 {
        pub version: u32,
        pub flags: u32,
        pub active_slot: u8,
        pub slot_count: u8,
        pub sim_state: u8,
        pub reg_state: u8,
        pub rat: u8,
        pub bars: u8,
        pub signal_dbm: i16,
        pub seq: u32,
        pub operator_name: [u8; 32],
    }
}

wire_struct! {
    /// Sanitized v2 cellular telemetry (84 bytes, zero PII) shared with `drivers/cell/OneiOSCell.c`.
    pub struct ObCellState {
        pub version: u32,
        pub flags: u32,
        pub active_slot: u8,
        pub slot_count: u8,
        pub sim_state: u8,
        pub reg_state: u8,
        pub rat: u8,
        pub bars: u8,
        pub signal_dbm: i16,
        pub seq: u32,
        pub operator_name: [u8; 32],
        pub baseband_version: [u8; 32],
    }
}

wire_struct! {
    /// Guest cellular data toggle request (`OB_CELL_SET_DATA`, 8 bytes) shared with `drivers/cell/OneiOSCell.c`.
    pub struct ObCellSetData {
        pub version: u32,
        pub enabled: u8,
        pub reserved: [u8; 3],
    }
}

/// Decodes either a v2 (84-byte) or legacy v1 (52-byte) `OB_CELL_STATE` wire payload into canonical [`ObCellState`].
pub fn decode_cell_state_wire(bytes: &[u8]) -> Option<ObCellState> {
    if bytes.len() < OB_CELL_STATE_V1_SIZE {
        return None;
    }
    let version = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    if version == OB_CELL_PROTO_VERSION_V1 {
        let v1 = ObCellStateV1::read_from(&bytes[..OB_CELL_STATE_V1_SIZE]);
        Some(ObCellState {
            version: OB_CELL_PROTO_VERSION,
            flags: v1.flags,
            active_slot: v1.active_slot,
            slot_count: v1.slot_count,
            sim_state: v1.sim_state,
            reg_state: v1.reg_state,
            rat: v1.rat,
            bars: v1.bars,
            signal_dbm: v1.signal_dbm,
            seq: v1.seq,
            operator_name: v1.operator_name,
            baseband_version: [0u8; OB_CELL_BASEBAND_MAX],
        })
    } else if version == OB_CELL_PROTO_VERSION && bytes.len() >= ObCellState::SIZE {
        Some(ObCellState::read_from(&bytes[..ObCellState::SIZE]))
    } else {
        None
    }
}

wire_struct! {
    /// Guest -> host outgoing SMS request (`OB_CELL_SMS_TX`, 1676 bytes).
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
}

wire_struct! {
    /// Host -> guest outgoing SMS submission outcome (`OB_CELL_SMS_TX_RESULT`, 16 bytes).
    pub struct ObCellSmsTxResult {
        pub seq: u32,
        pub error_code: i32,
        pub message_ref: i32,
        pub ok: u8,
        pub transport: u8,
        pub reserved: u16,
    }
}

wire_struct! {
    /// Host -> guest incoming SMS delivery (`OB_CELL_SMS_RX`, 1688 bytes; `pad` aligns `timestamp_ms`).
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
}

wire_struct! {
    /// Guest -> host SMS delivery acknowledgment (`OB_CELL_SMS_RX_ACK`, 8 bytes).
    pub struct ObCellSmsRxAck {
        pub msg_id: u32,
        pub ok: u8,
        pub cause: u8,
        pub reserved: u16,
    }
}

wire_struct! {
    /// Guest -> host voice call control command (`OB_CELL_VOICE_CMD`, 76 bytes).
    pub struct ObCellVoiceCmd {
        pub seq: u32,
        pub call_id: u32,
        pub op: u8,
        pub slot: u8,
        pub flags: u8,
        pub dtmf: u8,
        pub addr: [u8; OB_CELL_ADDR_MAX],
    }
}

wire_struct! {
    /// Host -> guest voice call state notification (`OB_CELL_VOICE_EVENT`, 80 bytes).
    pub struct ObCellVoiceEvent {
        pub seq: u32,
        pub call_id: u32,
        pub state: u8,
        pub direction: u8,
        pub transport: u8,
        pub cause: u8,
        pub sip_code: i32,
        pub addr: [u8; OB_CELL_ADDR_MAX],
    }
}

wire_struct! {
    /// Host -> guest VoLTE/IMS registration status (`OB_CELL_VOICE_IMS_STATUS`, 80 bytes).
    pub struct ObCellVoiceImsStatus {
        pub version: u32,
        pub flags: u32,
        pub reg_sip_code: i32,
        pub reg_state: u8,
        pub slot: u8,
        pub codec: u8,
        pub reserved: u8,
        pub pcscf: [u8; OB_CELL_ADDR_MAX],
    }
}

wire_struct! {
    /// Framed cellular SMS/voice IPC payload (`ob_cell_ipc_frame`, 2056 bytes).
    pub struct ObCellIpcFrame {
        pub msg_type: u32,
        pub payload_len: u32,
        pub payload: [u8; OB_CELL_IPC_MAX_PAYLOAD],
    }
}

/// Returns whether `kind` is a guest -> host SMS/voice IPC message routed through `CellStatus::set_ipc_handler`.
pub const fn is_cell_guest_ipc_kind(kind: u16) -> bool {
    matches!(kind, OB_CELL_SMS_TX | OB_CELL_SMS_RX_ACK | OB_CELL_VOICE_CMD)
}

/// Returns whether `kind` is a host -> guest SMS/voice IPC message emitted through `CellStatus::send_ipc`.
pub const fn is_cell_host_ipc_kind(kind: u16) -> bool {
    matches!(kind, OB_CELL_SMS_TX_RESULT | OB_CELL_SMS_RX | OB_CELL_VOICE_EVENT | OB_CELL_VOICE_IMS_STATUS)
}
