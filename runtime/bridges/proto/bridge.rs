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
pub const OB_CH_GNSS: u16 = 10; // bidirectional: GNSS / GPS state, fixes, start/stop demand
pub const OB_CH_BIOMETRIC: u16 = 11; // bidirectional: Android biometric (fingerprint / face) bridge
pub const OB_CH_COUNT: u16 = 12;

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
pub const OB_CELL_MANAGER_STATE: u16 = 11;
pub const OB_CELL_SET_APN: u16 = 12;
pub const OB_CELL_SET_DATA_SLOT: u16 = 13;
pub const OB_CELL_SET_ROAMING: u16 = 14;
pub const OB_CELL_RF_STATE: u16 = 15;
pub const OB_CELL_PDP_CONFIG: u16 = 16;
pub const OB_CELL_QMUX_TX: u16 = 17;
pub const OB_CELL_QMUX_RX: u16 = 18;
pub const OB_CELL_LOCAL_INFO: u16 = 19;
pub const OB_CELL_SET_RAT: u16 = 20;

pub const OB_CELL_LOCAL_INFO_VERSION: u32 = 1;
pub const OB_CELL_LOCAL_MSISDN_MAX: usize = 32;
pub const OB_CELL_LOCAL_FLAG_MSISDN: u32 = 1 << 0;
pub const OB_CELL_LOCAL_FLAG_TAC: u32 = 1 << 1;
pub const OB_CELL_LOCAL_FLAG_CELL_ID: u32 = 1 << 2;
pub const OB_CELL_LOCAL_FLAG_PCI: u32 = 1 << 3;
pub const OB_CELL_RAT_PREF_5G_AUTO: u8 = 0;
pub const OB_CELL_RAT_PREF_5G_ON: u8 = 1;
pub const OB_CELL_RAT_PREF_LTE: u8 = 2;
pub const OB_CELL_NR_SA_UNCHANGED: u8 = 0xFF;
pub const OB_CELL_LOCAL_INFO_SIZE: usize = 80;
pub const OB_CELL_SET_RAT_SIZE: usize = 8;

pub const OB_CELL_PDP_CFG_VERSION: u32 = 1;
pub const OB_CELL_PDP_FLAG_LINK_UP: u32 = 1 << 0;
pub const OB_CELL_PDP_FLAG_IPV4: u32 = 1 << 1;
pub const OB_CELL_PDP_FLAG_IPV6: u32 = 1 << 2;

pub const OB_CELL_QMUX_CH_QMUX1: u8 = 1;
pub const OB_CELL_QMUX_CH_QMUX2: u8 = 2;
pub const OB_CELL_QMUX_CH_AT: u8 = 3;
pub const OB_CELL_QMUX_HDR_SIZE: usize = 4;
pub const OB_CELL_QMUX_MAX_PAYLOAD: usize = OB_CELL_IPC_MAX_PAYLOAD - OB_CELL_QMUX_HDR_SIZE;
pub const OB_CELL_PDP_CONFIG_SIZE: usize = 56;

pub const OB_CELL_RF_PROTO_VERSION: u8 = 1;
pub const OB_CELL_RF_STATE_SIZE: usize = 64;
pub const OB_CELL_MANAGER_STATE_SIZE: usize = 172;
pub const OB_CELL_RF_PDP_NONE: u8 = 0;
pub const OB_CELL_RF_PDP_IPV4: u8 = 1;
pub const OB_CELL_RF_PDP_IPV6: u8 = 2;
pub const OB_CELL_RF_PDP_IPV4V6: u8 = 3;
pub const OB_CELL_RF_FLAG_NR_SA: u8 = 1 << 0;
pub const OB_CELL_RF_FLAG_NR_NSA: u8 = 1 << 1;
pub const OB_CELL_RF_FLAG_IMS_REGISTERED: u8 = 1 << 2;
pub const OB_CELL_RF_FLAG_CA_ACTIVE: u8 = 1 << 3;
pub const OB_CELL_RF_FLAG_ROAMING: u8 = 1 << 4;

pub const OB_CELL_APN_MAX: usize = 64;
pub const OB_CELL_RAT_LABEL_MAX: usize = 16;
pub const OB_CELL_MAX_SLOTS: usize = 2;
pub const OB_CELL_MGR_PROTO_VERSION: u8 = 1;
pub const OB_CELL_PDP_IP: u8 = 0;
pub const OB_CELL_PDP_IPV6: u8 = 1;
pub const OB_CELL_PDP_IPV4V6: u8 = 2;

pub const OB_CELL_SLOT_FLAG_PRESENT: u8 = 1 << 0;
pub const OB_CELL_SLOT_FLAG_READY: u8 = 1 << 1;
pub const OB_CELL_SLOT_FLAG_ESIM: u8 = 1 << 2;
pub const OB_CELL_SLOT_FLAG_ACTIVE_DATA: u8 = 1 << 3;
pub const OB_CELL_SLOT_FLAG_ACTIVE_VOICE: u8 = 1 << 4;
pub const OB_CELL_SLOT_FLAG_ROAMING: u8 = 1 << 5;
pub const OB_CELL_SLOT_FLAG_IMS_REG: u8 = 1 << 6;
pub const OB_CELL_SLOT_FLAG_DISABLED: u8 = 1 << 7;

pub const OB_CELL_MGR_FLAG_DATA_ROAMING: u8 = 1 << 0;
pub const OB_CELL_MGR_FLAG_CUSTOM_APN: u8 = 1 << 1;
pub const OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG: u8 = 1 << 2;
pub const OB_CELL_MGR_FLAG_VOLTE_ENABLED: u8 = 1 << 3;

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
pub const OB_CELL_IOC_SET_RAT: u32 = 0x8000_0000 | (8 << 16) | ((b'C' as u32) << 8) | 5;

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

/// Host -> guest PDP network configuration (`ob_cell_pdp_config`, 56 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObCellPdpConfig {
    pub version: u32,
    pub seq: u32,
    pub flags: u32,
    pub mtu: u16,
    pub prefix_len: u8,
    pub ipv6_prefix_len: u8,
    pub ipv4_be: u32,
    pub gw_ipv4_be: u32,
    pub dns_be: [u32; 2],
    pub ipv6: [u8; 16],
    pub reserved: [u32; 2],
}

impl Wire for ObCellPdpConfig {
    const SIZE: usize = OB_CELL_PDP_CONFIG_SIZE;

    fn layout() -> Vec<(&'static str, usize, usize)> {
        vec![
            ("version", 0, 4),
            ("seq", 4, 4),
            ("flags", 8, 4),
            ("mtu", 12, 2),
            ("prefix_len", 14, 1),
            ("ipv6_prefix_len", 15, 1),
            ("ipv4_be", 16, 4),
            ("gw_ipv4_be", 20, 4),
            ("dns_be", 24, 8),
            ("ipv6", 32, 16),
            ("reserved", 48, 8),
        ]
    }

    fn write_to(&self, out: &mut [u8]) {
        assert!(out.len() >= Self::SIZE);
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..14].copy_from_slice(&self.mtu.to_le_bytes());
        out[14] = self.prefix_len;
        out[15] = self.ipv6_prefix_len;
        out[16..20].copy_from_slice(&self.ipv4_be.to_le_bytes());
        out[20..24].copy_from_slice(&self.gw_ipv4_be.to_le_bytes());
        out[24..28].copy_from_slice(&self.dns_be[0].to_le_bytes());
        out[28..32].copy_from_slice(&self.dns_be[1].to_le_bytes());
        out[32..48].copy_from_slice(&self.ipv6);
        out[48..52].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[52..56].copy_from_slice(&self.reserved[1].to_le_bytes());
    }

    fn read_from(bytes: &[u8]) -> Self {
        assert!(bytes.len() >= Self::SIZE);
        let g2 = |off: usize| -> [u8; 2] { bytes[off..off + 2].try_into().expect("2 bytes") };
        let g4 = |off: usize| -> [u8; 4] { bytes[off..off + 4].try_into().expect("4 bytes") };
        Self {
            version: u32::from_le_bytes(g4(0)),
            seq: u32::from_le_bytes(g4(4)),
            flags: u32::from_le_bytes(g4(8)),
            mtu: u16::from_le_bytes(g2(12)),
            prefix_len: bytes[14],
            ipv6_prefix_len: bytes[15],
            ipv4_be: u32::from_le_bytes(g4(16)),
            gw_ipv4_be: u32::from_le_bytes(g4(20)),
            dns_be: [u32::from_le_bytes(g4(24)), u32::from_le_bytes(g4(28))],
            ipv6: bytes[32..48].try_into().expect("16 bytes"),
            reserved: [u32::from_le_bytes(g4(48)), u32::from_le_bytes(g4(52))],
        }
    }
}

wire_struct! {
    /// Header prefix for `OB_CELL_QMUX_TX` / `OB_CELL_QMUX_RX` (`ob_cell_qmux_hdr`, 4 bytes).
    pub struct ObCellQmuxHdr {
        pub channel: u8,
        pub reserved: [u8; 3],
    }
}

/// Host -> guest in-memory local identity and RAT preference (`ob_cell_local_info`, 80 bytes little-endian).
///
/// Privacy invariant: `fmt::Debug` ALWAYS redacts `msisdn`, `tac`, `pci`, and `cell_id` to booleans only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ObCellLocalInfo {
    pub version: u32,
    pub seq: u32,
    pub flags: u32,
    pub tac: u32,
    pub pci: u32,
    pub reserved0: u32,
    pub cell_id: u64,
    pub msisdn: [u8; OB_CELL_LOCAL_MSISDN_MAX],
    pub slot_id: u8,
    pub rat_pref: u8,
    pub nr_sa_enabled: u8,
    pub reserved: [u8; 13],
}

impl Default for ObCellLocalInfo {
    fn default() -> Self {
        Self {
            version: OB_CELL_LOCAL_INFO_VERSION,
            seq: 0,
            flags: 0,
            tac: 0,
            pci: 0,
            reserved0: 0,
            cell_id: 0,
            msisdn: [0u8; OB_CELL_LOCAL_MSISDN_MAX],
            slot_id: 1,
            rat_pref: OB_CELL_RAT_PREF_5G_AUTO,
            nr_sa_enabled: 1,
            reserved: [0u8; 13],
        }
    }
}

impl ::core::fmt::Debug for ObCellLocalInfo {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("ObCellLocalInfo")
            .field("version", &self.version)
            .field("seq", &self.seq)
            .field("flags", &format_args!("{:#x}", self.flags))
            .field("slot_id", &self.slot_id)
            .field("rat_pref", &self.rat_pref)
            .field("nr_sa_enabled", &self.nr_sa_enabled)
            .field("has_msisdn", &((self.flags & OB_CELL_LOCAL_FLAG_MSISDN) != 0 && self.msisdn[0] != 0))
            .field("has_tac", &((self.flags & OB_CELL_LOCAL_FLAG_TAC) != 0))
            .field("has_cid", &((self.flags & OB_CELL_LOCAL_FLAG_CELL_ID) != 0))
            .field("has_pci", &((self.flags & OB_CELL_LOCAL_FLAG_PCI) != 0))
            .finish()
    }
}

impl Wire for ObCellLocalInfo {
    const SIZE: usize = OB_CELL_LOCAL_INFO_SIZE;

    fn layout() -> Vec<(&'static str, usize, usize)> {
        vec![
            ("version", 0, 4),
            ("seq", 4, 4),
            ("flags", 8, 4),
            ("tac", 12, 4),
            ("pci", 16, 4),
            ("reserved0", 20, 4),
            ("cell_id", 24, 8),
            ("msisdn", 32, OB_CELL_LOCAL_MSISDN_MAX),
            ("slot_id", 64, 1),
            ("rat_pref", 65, 1),
            ("nr_sa_enabled", 66, 1),
            ("reserved", 67, 13),
        ]
    }

    fn write_to(&self, out: &mut [u8]) {
        assert!(out.len() >= Self::SIZE);
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.tac.to_le_bytes());
        out[16..20].copy_from_slice(&self.pci.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved0.to_le_bytes());
        out[24..32].copy_from_slice(&self.cell_id.to_le_bytes());
        out[32..64].copy_from_slice(&self.msisdn);
        out[64] = self.slot_id;
        out[65] = self.rat_pref;
        out[66] = self.nr_sa_enabled;
        out[67..80].copy_from_slice(&self.reserved);
    }

    fn read_from(bytes: &[u8]) -> Self {
        assert!(bytes.len() >= Self::SIZE);
        let g4 = |off: usize| -> [u8; 4] { bytes[off..off + 4].try_into().expect("4 bytes") };
        let g8 = |off: usize| -> [u8; 8] { bytes[off..off + 8].try_into().expect("8 bytes") };
        Self {
            version: u32::from_le_bytes(g4(0)),
            seq: u32::from_le_bytes(g4(4)),
            flags: u32::from_le_bytes(g4(8)),
            tac: u32::from_le_bytes(g4(12)),
            pci: u32::from_le_bytes(g4(16)),
            reserved0: u32::from_le_bytes(g4(20)),
            cell_id: u64::from_le_bytes(g8(24)),
            msisdn: bytes[32..64].try_into().expect("32 bytes"),
            slot_id: bytes[64],
            rat_pref: bytes[65],
            nr_sa_enabled: bytes[66],
            reserved: bytes[67..80].try_into().expect("13 bytes"),
        }
    }
}

wire_struct! {
    /// Guest -> host cellular RAT preference / NR SA control (`ob_cell_set_rat`, 8 bytes little-endian).
    pub struct ObCellSetRat {
        pub slot_id: u8,
        pub rat_pref: u8,
        pub nr_sa_enabled: u8,
        pub reserved: [u8; 5],
    }
}

/// Returns whether `kind` is a guest -> host SMS/voice/SIM-manager/QMUX IPC message routed through
/// `CellStatus::set_ipc_handler`.
pub const fn is_cell_guest_ipc_kind(kind: u16) -> bool {
    matches!(
        kind,
        OB_CELL_SMS_TX
            | OB_CELL_SMS_RX_ACK
            | OB_CELL_VOICE_CMD
            | OB_CELL_SET_APN
            | OB_CELL_SET_DATA_SLOT
            | OB_CELL_SET_ROAMING
            | OB_CELL_QMUX_TX
            | OB_CELL_SET_RAT
    )
}

/// Returns whether `kind` is a host -> guest SMS/voice/SIM-manager/RF/PDP/QMUX/local-info IPC message emitted through
/// `CellStatus::send_ipc`.
pub const fn is_cell_host_ipc_kind(kind: u16) -> bool {
    matches!(
        kind,
        OB_CELL_SMS_TX_RESULT
            | OB_CELL_SMS_RX
            | OB_CELL_VOICE_EVENT
            | OB_CELL_VOICE_IMS_STATUS
            | OB_CELL_MANAGER_STATE
            | OB_CELL_RF_STATE
            | OB_CELL_PDP_CONFIG
            | OB_CELL_QMUX_RX
            | OB_CELL_LOCAL_INFO
    )
}

// ---- GNSS / GPS (OB_CH_GNSS = 10, drivers/gnss/oneios_gnss_proto.h) -----------------------------
pub const OB_GNSS_PROTO_VERSION: u32 = 1;

pub const OB_GNSS_QUERY: u16 = 1;
pub const OB_GNSS_START: u16 = 2;
pub const OB_GNSS_STOP: u16 = 3;
pub const OB_GNSS_STATE: u16 = 4;
pub const OB_GNSS_FIX: u16 = 5;

pub const OB_GNSS_STATE_AVAILABLE: u32 = 1 << 0;
pub const OB_GNSS_STATE_RUNNING: u32 = 1 << 1;
pub const OB_GNSS_STATE_HAL_DEAD: u32 = 1 << 2;

pub const OB_GNSS_FIX_HAS_LAT_LON: u32 = 1 << 0;
pub const OB_GNSS_FIX_HAS_ALTITUDE: u32 = 1 << 1;
pub const OB_GNSS_FIX_HAS_SPEED: u32 = 1 << 2;
pub const OB_GNSS_FIX_HAS_BEARING: u32 = 1 << 3;
pub const OB_GNSS_FIX_HAS_H_ACC: u32 = 1 << 4;
pub const OB_GNSS_FIX_HAS_V_ACC: u32 = 1 << 5;
pub const OB_GNSS_FIX_HAS_SPEED_ACC: u32 = 1 << 6;
pub const OB_GNSS_FIX_HAS_BEARING_ACC: u32 = 1 << 7;
pub const OB_GNSS_FIX_HAS_ELAPSED_NS: u32 = 1 << 8;

// ---- Biometric (OB_CH_BIOMETRIC = 11, drivers/biometric/oneios_bio_proto.h) ------------------
pub const ONEIOS_CH_BIOMETRIC: u16 = OB_CH_BIOMETRIC;
pub const OB_BIO_PROTO_VERSION: u8 = 1;

pub const OB_BIO_QUERY: u16 = 1;
pub const OB_BIO_AUTH_START: u16 = 2;
pub const OB_BIO_AUTH_CANCEL: u16 = 3;
pub const OB_BIO_ENUMERATE: u16 = 4;

pub const OB_BIO_STATE: u16 = 16;
pub const OB_BIO_ACQUIRED: u16 = 17;
pub const OB_BIO_MATCH_OK: u16 = 18;
pub const OB_BIO_MATCH_FAIL: u16 = 19;
pub const OB_BIO_LOCKOUT: u16 = 20;
pub const OB_BIO_ERROR: u16 = 21;

wire_struct! {
    /// Guest -> host GNSS start request (`OB_GNSS_START`, 8 bytes little-endian).
    pub struct ObGnssStart {
        pub min_interval_ms: u32,
        pub mode: u32,
    }
}

wire_struct! {
    /// Host -> guest GNSS availability, engine status, and capability mask (`OB_GNSS_STATE`, 16 bytes little-endian).
    pub struct ObGnssState {
        pub version: u32,
        pub flags: u32,
        pub status: u32,
        pub capabilities: u32,
    }
}

/// Host -> guest GNSS position fix (`OB_GNSS_FIX`, exact 80 bytes little-endian).
///
/// Privacy invariant: `fmt::Debug` ALWAYS redacts `lat_deg`, `lon_deg`, and `alt_m` so user coordinates
/// never appear in host logs.
#[derive(Clone, Copy, Default, PartialEq)]
pub struct ObGnssFix {
    pub version: u32,
    pub seq: u32,
    pub flags: u32,
    pub sv_used: u16,
    pub sv_total: u16,
    pub timestamp_ms: i64,
    pub elapsed_ns: i64,
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub alt_m: f64,
    pub speed_mps: f32,
    pub bearing_deg: f32,
    pub h_acc_m: f32,
    pub v_acc_m: f32,
    pub speed_acc_mps: f32,
    pub bearing_acc_deg: f32,
}

impl ::core::fmt::Debug for ObGnssFix {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("ObGnssFix")
            .field("version", &self.version)
            .field("seq", &self.seq)
            .field("flags", &format_args!("{:#x}", self.flags))
            .field("sv_used", &self.sv_used)
            .field("sv_total", &self.sv_total)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("coords", &if (self.flags & OB_GNSS_FIX_HAS_LAT_LON) != 0 { "[REDACTED]" } else { "[unset]" })
            .field("h_acc_m", &self.h_acc_m)
            .finish()
    }
}

impl Wire for ObGnssFix {
    const SIZE: usize = 80;

    fn layout() -> Vec<(&'static str, usize, usize)> {
        vec![
            ("version", 0, 4),
            ("seq", 4, 4),
            ("flags", 8, 4),
            ("sv_used", 12, 2),
            ("sv_total", 14, 2),
            ("timestamp_ms", 16, 8),
            ("elapsed_ns", 24, 8),
            ("lat_deg", 32, 8),
            ("lon_deg", 40, 8),
            ("alt_m", 48, 8),
            ("speed_mps", 56, 4),
            ("bearing_deg", 60, 4),
            ("h_acc_m", 64, 4),
            ("v_acc_m", 68, 4),
            ("speed_acc_mps", 72, 4),
            ("bearing_acc_deg", 76, 4),
        ]
    }

    fn write_to(&self, out: &mut [u8]) {
        assert!(out.len() >= Self::SIZE);
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..14].copy_from_slice(&self.sv_used.to_le_bytes());
        out[14..16].copy_from_slice(&self.sv_total.to_le_bytes());
        out[16..24].copy_from_slice(&self.timestamp_ms.to_le_bytes());
        out[24..32].copy_from_slice(&self.elapsed_ns.to_le_bytes());
        out[32..40].copy_from_slice(&self.lat_deg.to_le_bytes());
        out[40..48].copy_from_slice(&self.lon_deg.to_le_bytes());
        out[48..56].copy_from_slice(&self.alt_m.to_le_bytes());
        out[56..60].copy_from_slice(&self.speed_mps.to_le_bytes());
        out[60..64].copy_from_slice(&self.bearing_deg.to_le_bytes());
        out[64..68].copy_from_slice(&self.h_acc_m.to_le_bytes());
        out[68..72].copy_from_slice(&self.v_acc_m.to_le_bytes());
        out[72..76].copy_from_slice(&self.speed_acc_mps.to_le_bytes());
        out[76..80].copy_from_slice(&self.bearing_acc_deg.to_le_bytes());
    }

    fn read_from(bytes: &[u8]) -> Self {
        assert!(bytes.len() >= Self::SIZE);
        let g2 = |off: usize| -> [u8; 2] { bytes[off..off + 2].try_into().expect("2 bytes") };
        let g4 = |off: usize| -> [u8; 4] { bytes[off..off + 4].try_into().expect("4 bytes") };
        let g8 = |off: usize| -> [u8; 8] { bytes[off..off + 8].try_into().expect("8 bytes") };
        Self {
            version: u32::from_le_bytes(g4(0)),
            seq: u32::from_le_bytes(g4(4)),
            flags: u32::from_le_bytes(g4(8)),
            sv_used: u16::from_le_bytes(g2(12)),
            sv_total: u16::from_le_bytes(g2(14)),
            timestamp_ms: i64::from_le_bytes(g8(16)),
            elapsed_ns: i64::from_le_bytes(g8(24)),
            lat_deg: f64::from_le_bytes(g8(32)),
            lon_deg: f64::from_le_bytes(g8(40)),
            alt_m: f64::from_le_bytes(g8(48)),
            speed_mps: f32::from_le_bytes(g4(56)),
            bearing_deg: f32::from_le_bytes(g4(60)),
            h_acc_m: f32::from_le_bytes(g4(64)),
            v_acc_m: f32::from_le_bytes(g4(68)),
            speed_acc_mps: f32::from_le_bytes(g4(72)),
            bearing_acc_deg: f32::from_le_bytes(g4(76)),
        }
    }
}

#[cfg(test)]
mod gnss_codec_tests {
    use super::*;

    #[test]
    fn gnss_channel_and_wire_codecs_roundtrip() {
        assert_eq!(OB_CH_GNSS, 10);
        assert_eq!(OB_CH_BIOMETRIC, 11);
        assert_eq!(OB_CH_COUNT, 12);
        assert_eq!(ObGnssStart::SIZE, 8);
        assert_eq!(ObGnssState::SIZE, 16);
        assert_eq!(ObGnssFix::SIZE, 80);

        let expected_layout = [
            ("version", 0, 4),
            ("seq", 4, 4),
            ("flags", 8, 4),
            ("sv_used", 12, 2),
            ("sv_total", 14, 2),
            ("timestamp_ms", 16, 8),
            ("elapsed_ns", 24, 8),
            ("lat_deg", 32, 8),
            ("lon_deg", 40, 8),
            ("alt_m", 48, 8),
            ("speed_mps", 56, 4),
            ("bearing_deg", 60, 4),
            ("h_acc_m", 64, 4),
            ("v_acc_m", 68, 4),
            ("speed_acc_mps", 72, 4),
            ("bearing_acc_deg", 76, 4),
        ];
        assert_eq!(ObGnssFix::layout().as_slice(), &expected_layout);

        let start = ObGnssStart { min_interval_ms: 1000, mode: 2 };
        let start_bytes = start.to_bytes();
        assert_eq!(&start_bytes[0..4], &1000u32.to_le_bytes());
        assert_eq!(&start_bytes[4..8], &2u32.to_le_bytes());
        assert_eq!(ObGnssStart::parse(&start_bytes), Some(start));

        let state = ObGnssState {
            version: OB_GNSS_PROTO_VERSION,
            flags: OB_GNSS_STATE_AVAILABLE | OB_GNSS_STATE_RUNNING,
            status: 3,
            capabilities: 0x1f,
        };
        let state_bytes = state.to_bytes();
        assert_eq!(&state_bytes[0..4], &OB_GNSS_PROTO_VERSION.to_le_bytes());
        assert_eq!(&state_bytes[4..8], &(OB_GNSS_STATE_AVAILABLE | OB_GNSS_STATE_RUNNING).to_le_bytes());
        assert_eq!(&state_bytes[8..12], &3u32.to_le_bytes());
        assert_eq!(&state_bytes[12..16], &0x1fu32.to_le_bytes());
        assert_eq!(ObGnssState::parse(&state_bytes), Some(state));

        let fix = ObGnssFix {
            version: OB_GNSS_PROTO_VERSION,
            seq: 42,
            flags: OB_GNSS_FIX_HAS_LAT_LON | OB_GNSS_FIX_HAS_ALTITUDE | OB_GNSS_FIX_HAS_H_ACC,
            sv_used: 12,
            sv_total: 24,
            timestamp_ms: 1_700_000_000_123,
            elapsed_ns: 987_654_321_000,
            lat_deg: 12.345678,
            lon_deg: -98.765432,
            alt_m: 150.25,
            speed_mps: 3.5,
            bearing_deg: 180.5,
            h_acc_m: 4.25,
            v_acc_m: 6.5,
            speed_acc_mps: 0.75,
            bearing_acc_deg: 5.0,
        };
        let bytes = fix.to_bytes();
        assert_eq!(bytes.len(), 80);
        assert_eq!(&bytes[0..4], &OB_GNSS_PROTO_VERSION.to_le_bytes());
        assert_eq!(&bytes[4..8], &42u32.to_le_bytes());
        assert_eq!(&bytes[12..14], &12u16.to_le_bytes());
        assert_eq!(&bytes[14..16], &24u16.to_le_bytes());
        assert_eq!(&bytes[16..24], &1_700_000_000_123i64.to_le_bytes());
        assert_eq!(&bytes[24..32], &987_654_321_000i64.to_le_bytes());
        assert_eq!(&bytes[32..40], &12.345678f64.to_le_bytes());
        assert_eq!(&bytes[40..48], &(-98.765432f64).to_le_bytes());
        assert_eq!(&bytes[48..56], &150.25f64.to_le_bytes());
        assert_eq!(&bytes[56..60], &3.5f32.to_le_bytes());
        assert_eq!(&bytes[60..64], &180.5f32.to_le_bytes());
        assert_eq!(&bytes[64..68], &4.25f32.to_le_bytes());
        assert_eq!(&bytes[68..72], &6.5f32.to_le_bytes());
        assert_eq!(&bytes[72..76], &0.75f32.to_le_bytes());
        assert_eq!(&bytes[76..80], &5.0f32.to_le_bytes());
        assert_eq!(ObGnssFix::parse(&bytes), Some(fix));
        assert_eq!(ObGnssFix::parse(&bytes[..79]), None);
        assert_eq!(ObGnssFix::parse_short(&[]), ObGnssFix::default());

        let dbg = format!("{fix:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("12.3456"));
        assert!(!dbg.contains("-98.7654"));
        assert!(!dbg.contains("150.25"));
    }
}
