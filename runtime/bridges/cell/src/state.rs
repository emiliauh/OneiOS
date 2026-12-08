// SPDX-License-Identifier: MIT
//! Live non-identifying Snapdragon X80 RF telemetry state (`OB_CELL_RF_STATE = 15`, 64 bytes).
//!
//! Mirrors `struct ob_cell_rf_state` in `drivers/cell/oneios_cell_proto.h` byte-for-byte.
//!
//! Privacy invariant: NEVER stores or logs cell tower IDs (`ci`, `nci`, `pci`, `tac`, `lac`),
//! phone numbers, IMSI, ICCID, IMEI, or P-CSCF IP addresses.

use crate::client::RadioSlotState;
use crate::iradio::{CellRfIdentity, PdpProtocolType, RadioTech, RegState, SignalStrength};
use std::fmt;

pub const OB_CELL_RF_STATE: u16 = 15;
pub const OB_CELL_RF_PROTO_VERSION: u8 = 1;
pub const OB_CELL_RF_STATE_SIZE: usize = 64;
pub const OB_CELL_RF_INT16_UNAVAIL: i16 = i16::MIN;

pub const OB_CELL_RF_FLAG_NR_SA: u8 = 1 << 0;
pub const OB_CELL_RF_FLAG_NR_NSA: u8 = 1 << 1;
pub const OB_CELL_RF_FLAG_IMS_REGISTERED: u8 = 1 << 2;
pub const OB_CELL_RF_FLAG_CA_ACTIVE: u8 = 1 << 3;
pub const OB_CELL_RF_FLAG_ROAMING: u8 = 1 << 4;

pub const OB_CELL_RF_PDP_NONE: u8 = 0;
pub const OB_CELL_RF_PDP_IPV4: u8 = 1;
pub const OB_CELL_RF_PDP_IPV6: u8 = 2;
pub const OB_CELL_RF_PDP_IPV4V6: u8 = 3;

pub const OB_CELL_RAT_NONE: u8 = 0;
pub const OB_CELL_RAT_GSM: u8 = 1;
pub const OB_CELL_RAT_EDGE: u8 = 2;
pub const OB_CELL_RAT_3G: u8 = 3;
pub const OB_CELL_RAT_LTE: u8 = 4;
pub const OB_CELL_RAT_LTE_CA: u8 = 5;
pub const OB_CELL_RAT_5G_NR: u8 = 6;
pub const OB_CELL_RAT_IWLAN: u8 = 7;

/// Full decoded non-identifying RF signal measurements retained on the host snapshot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RfSignalMetrics {
    pub nr_ss_rsrp: i16,
    pub nr_ss_rsrq: i16,
    pub nr_ss_sinr: i16,
    pub nr_csi_rsrp: i16,
    pub lte_rsrp: i16,
    pub lte_rsrq: i16,
    pub lte_rssnr: i16,
    pub lte_cqi: i16,
    pub timing_advance: i32,
    pub gsm_rssi: i16,
    pub wcdma_rscp: i16,
}

impl Default for RfSignalMetrics {
    fn default() -> Self {
        Self {
            nr_ss_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            nr_ss_rsrq: OB_CELL_RF_INT16_UNAVAIL,
            nr_ss_sinr: OB_CELL_RF_INT16_UNAVAIL,
            nr_csi_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            lte_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            lte_rsrq: OB_CELL_RF_INT16_UNAVAIL,
            lte_rssnr: OB_CELL_RF_INT16_UNAVAIL,
            lte_cqi: OB_CELL_RF_INT16_UNAVAIL,
            timing_advance: -1,
            gsm_rssi: OB_CELL_RF_INT16_UNAVAIL,
            wcdma_rscp: OB_CELL_RF_INT16_UNAVAIL,
        }
    }
}

impl fmt::Debug for RfSignalMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RfSignalMetrics")
            .field("nr_ss_rsrp", &self.nr_ss_rsrp)
            .field("nr_ss_rsrq", &self.nr_ss_rsrq)
            .field("nr_ss_sinr", &self.nr_ss_sinr)
            .field("nr_csi_rsrp", &self.nr_csi_rsrp)
            .field("lte_rsrp", &self.lte_rsrp)
            .field("lte_rsrq", &self.lte_rsrq)
            .field("lte_rssnr", &self.lte_rssnr)
            .field("lte_cqi", &self.lte_cqi)
            .field("timing_advance", &self.timing_advance)
            .field("gsm_rssi", &self.gsm_rssi)
            .field("wcdma_rscp", &self.wcdma_rscp)
            .finish()
    }
}

fn norm_rsrp(v: i32) -> i16 {
    if (44..=140).contains(&v) {
        (-v) as i16
    } else if (-160..=-20).contains(&v) {
        v as i16
    } else {
        OB_CELL_RF_INT16_UNAVAIL
    }
}

fn norm_rsrq(v: i32) -> i16 {
    if (1..=43).contains(&v) {
        (-v) as i16
    } else if (-50..=-1).contains(&v) {
        v as i16
    } else {
        OB_CELL_RF_INT16_UNAVAIL
    }
}

fn norm_nr_sinr(v: i32) -> i16 {
    if (-40..=60).contains(&v) {
        v as i16
    } else {
        OB_CELL_RF_INT16_UNAVAIL
    }
}

fn norm_lte_rssnr(v: i32) -> i16 {
    if (-200..=300).contains(&v) {
        (v / 10) as i16
    } else {
        OB_CELL_RF_INT16_UNAVAIL
    }
}

fn norm_lte_cqi(v: i32) -> i16 {
    if (0..=15).contains(&v) {
        v as i16
    } else {
        OB_CELL_RF_INT16_UNAVAIL
    }
}

impl RfSignalMetrics {
    pub fn from_signal_strength(sig: &SignalStrength) -> Self {
        let ta = if (0..=1_000_000).contains(&sig.nr.timing_advance) {
            sig.nr.timing_advance
        } else if (0..=1_000_000).contains(&sig.lte.timing_advance) {
            sig.lte.timing_advance
        } else {
            -1
        };
        Self {
            nr_ss_rsrp: norm_rsrp(sig.nr.ss_rsrp),
            nr_ss_rsrq: norm_rsrq(sig.nr.ss_rsrq),
            nr_ss_sinr: norm_nr_sinr(sig.nr.ss_sinr),
            nr_csi_rsrp: norm_rsrp(sig.nr.csi_rsrp),
            lte_rsrp: norm_rsrp(sig.lte.rsrp),
            lte_rsrq: norm_rsrq(sig.lte.rsrq),
            lte_rssnr: norm_lte_rssnr(sig.lte.rssnr),
            lte_cqi: norm_lte_cqi(sig.lte.cqi),
            timing_advance: ta,
            gsm_rssi: sig.gsm_rssi.filter(|v| (-140..=-20).contains(v)).map_or(OB_CELL_RF_INT16_UNAVAIL, |v| v as i16),
            wcdma_rscp: sig
                .wcdma_rscp
                .filter(|v| (-140..=-20).contains(v))
                .map_or(OB_CELL_RF_INT16_UNAVAIL, |v| v as i16),
        }
    }
}

/// Host-side non-identifying RF snapshot retained alongside [`RadioSlotState`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CellRfSnapshot {
    pub valid: bool,
    pub slot: u8,
    pub rat: u8,
    pub flags: u8,
    pub pdp_proto: u8,
    pub ca_count: u8,
    pub rf_identity: Option<CellRfIdentity>,
    pub signal: RfSignalMetrics,
}

/// Module-local alias for callers referring to `onecell::state::Snapshot`.
pub type Snapshot = CellRfSnapshot;

impl fmt::Debug for CellRfSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CellRfSnapshot")
            .field("valid", &self.valid)
            .field("slot", &self.slot)
            .field("rat", &self.rat)
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("pdp_proto", &self.pdp_proto)
            .field("ca_count", &self.ca_count)
            .field("rf_identity", &self.rf_identity)
            .field("signal", &self.signal)
            .finish()
    }
}

pub fn rat_wire_from_radio_tech(rat: RadioTech) -> u8 {
    match rat {
        RadioTech::Gsm | RadioTech::Gprs => OB_CELL_RAT_GSM,
        RadioTech::Edge => OB_CELL_RAT_EDGE,
        RadioTech::Umts | RadioTech::Hsdpa | RadioTech::Hsupa | RadioTech::Hspa | RadioTech::Hspap | RadioTech::TdScdma => {
            OB_CELL_RAT_3G
        }
        RadioTech::Lte => OB_CELL_RAT_LTE,
        RadioTech::LteCa => OB_CELL_RAT_LTE_CA,
        RadioTech::Nr => OB_CELL_RAT_5G_NR,
        RadioTech::Iwlan => OB_CELL_RAT_IWLAN,
        RadioTech::Unknown | RadioTech::Other(_) => OB_CELL_RAT_NONE,
    }
}

fn split_plmn(plmn: &str) -> (String, String) {
    let digits: String = plmn.trim().chars().filter(char::is_ascii_digit).take(6).collect();
    if digits.len() >= 5 {
        (digits[..3].to_owned(), digits[3..].to_owned())
    } else if digits.len() >= 3 {
        (digits[..3].to_owned(), String::new())
    } else {
        (String::new(), String::new())
    }
}

impl CellRfSnapshot {
    pub fn from_radio_slot_state(radio: &RadioSlotState, ims_registered: bool) -> Self {
        let slot = radio.slot.map_or(0, |s| s.number());
        let reg_rat = radio.data_reg.as_ref().map_or(RadioTech::Unknown, |r| r.rat);
        let rat = rat_wire_from_radio_tech(reg_rat);
        let signal = radio.signal.as_ref().map(RfSignalMetrics::from_signal_strength).unwrap_or_default();

        let mut rf_id = radio.rf_identity.clone();
        if let Some(reg) = &radio.data_reg {
            let (fb_mcc, fb_mnc) = split_plmn(&reg.registered_plmn);
            if let Some(id) = rf_id.as_mut() {
                if id.mcc.is_empty() && !fb_mcc.is_empty() {
                    id.mcc = fb_mcc;
                }
                if id.mnc.is_empty() && !fb_mnc.is_empty() {
                    id.mnc = fb_mnc;
                }
            } else if !fb_mcc.is_empty() || !fb_mnc.is_empty() {
                rf_id = Some(CellRfIdentity {
                    mcc: fb_mcc,
                    mnc: fb_mnc,
                    band: None,
                    arfcn: None,
                    dl_bandwidth_khz: None,
                    is_nr: reg_rat == RadioTech::Nr,
                });
            }
        }

        let mut flags = 0u8;
        let has_nr_signal = signal.nr_ss_rsrp != OB_CELL_RF_INT16_UNAVAIL;
        let has_lte_signal = signal.lte_rsrp != OB_CELL_RF_INT16_UNAVAIL;
        let nr_identity = rf_id.as_ref().is_some_and(|id| id.is_nr);
        if reg_rat == RadioTech::Nr && (nr_identity || !has_lte_signal) {
            flags |= OB_CELL_RF_FLAG_NR_SA;
        } else if (reg_rat == RadioTech::Nr || reg_rat == RadioTech::Lte || reg_rat == RadioTech::LteCa) && has_nr_signal {
            flags |= OB_CELL_RF_FLAG_NR_NSA;
        }
        if ims_registered {
            flags |= OB_CELL_RF_FLAG_IMS_REGISTERED;
        }
        let ca_active = reg_rat == RadioTech::LteCa || ((flags & OB_CELL_RF_FLAG_NR_NSA) != 0 && has_lte_signal);
        if ca_active {
            flags |= OB_CELL_RF_FLAG_CA_ACTIVE;
        }
        if radio.data_reg.as_ref().is_some_and(|r| r.reg_state == RegState::RegRoaming) {
            flags |= OB_CELL_RF_FLAG_ROAMING;
        }

        let pdp_proto = radio
            .data_calls
            .iter()
            .find(|dc| dc.active.is_up())
            .map_or(OB_CELL_RF_PDP_NONE, |dc| match dc.protocol {
                PdpProtocolType::Ip => OB_CELL_RF_PDP_IPV4,
                PdpProtocolType::Ipv6 => OB_CELL_RF_PDP_IPV6,
                PdpProtocolType::Ipv4v6 => OB_CELL_RF_PDP_IPV4V6,
                _ => OB_CELL_RF_PDP_NONE,
            });

        let ca_count = if ca_active {
            2
        } else if rat != OB_CELL_RAT_NONE {
            1
        } else {
            0
        };

        let valid = radio.data_reg.as_ref().is_some_and(|r| r.reg_state.is_registered())
            || radio.signal.is_some()
            || rf_id.as_ref().is_some_and(|id| id.band.is_some() || id.arfcn.is_some());

        Self { valid, slot, rat, flags, pdp_proto, ca_count, rf_identity: rf_id, signal }
    }

    pub fn to_wire(&self, seq: u32) -> RfStateWire {
        let mut mcc = [0u8; 4];
        let mut mnc = [0u8; 4];
        let (band, dl_bandwidth_khz, arfcn) = if let Some(id) = &self.rf_identity {
            write_plmn_buf(&id.mcc, &mut mcc);
            write_plmn_buf(&id.mnc, &mut mnc);
            (id.band.unwrap_or(0), id.dl_bandwidth_khz.unwrap_or(0), id.arfcn.unwrap_or(0))
        } else {
            (0, 0, 0)
        };
        RfStateWire {
            version: OB_CELL_RF_PROTO_VERSION,
            valid: u8::from(self.valid),
            rat: self.rat,
            slot: self.slot.min(2),
            flags: self.flags & 0x1f,
            pdp_proto: self.pdp_proto.min(OB_CELL_RF_PDP_IPV4V6),
            ca_count: self.ca_count,
            pad0: 0,
            band,
            pad1: 0,
            dl_bandwidth_khz,
            arfcn,
            nr_ss_rsrp: self.signal.nr_ss_rsrp,
            nr_ss_rsrq: self.signal.nr_ss_rsrq,
            nr_ss_sinr: self.signal.nr_ss_sinr,
            nr_csi_rsrp: self.signal.nr_csi_rsrp,
            lte_rsrp: self.signal.lte_rsrp,
            lte_rsrq: self.signal.lte_rsrq,
            lte_rssnr: self.signal.lte_rssnr,
            lte_cqi: self.signal.lte_cqi,
            timing_advance: self.signal.timing_advance,
            gsm_rssi: self.signal.gsm_rssi,
            wcdma_rscp: self.signal.wcdma_rscp,
            mcc,
            mnc,
            seq,
            reserved: [0; 2],
        }
    }
}

fn write_plmn_buf(src: &str, dst: &mut [u8; 4]) {
    dst.fill(0);
    let trimmed = src.trim();
    if trimmed.is_empty() || trimmed.len() > 3 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return;
    }
    for (slot, &b) in dst.iter_mut().take(3).zip(trimmed.as_bytes()) {
        *slot = b;
    }
}

/// Byte-for-byte wire representation matching `struct ob_cell_rf_state` (64 bytes, little-endian).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RfStateWire {
    pub version: u8,
    pub valid: u8,
    pub rat: u8,
    pub slot: u8,
    pub flags: u8,
    pub pdp_proto: u8,
    pub ca_count: u8,
    pub pad0: u8,
    pub band: u16,
    pub pad1: u16,
    pub dl_bandwidth_khz: u32,
    pub arfcn: u32,
    pub nr_ss_rsrp: i16,
    pub nr_ss_rsrq: i16,
    pub nr_ss_sinr: i16,
    pub nr_csi_rsrp: i16,
    pub lte_rsrp: i16,
    pub lte_rsrq: i16,
    pub lte_rssnr: i16,
    pub lte_cqi: i16,
    pub timing_advance: i32,
    pub gsm_rssi: i16,
    pub wcdma_rscp: i16,
    pub mcc: [u8; 4],
    pub mnc: [u8; 4],
    pub seq: u32,
    pub reserved: [u32; 2],
}

impl Default for RfStateWire {
    fn default() -> Self {
        Self {
            version: OB_CELL_RF_PROTO_VERSION,
            valid: 0,
            rat: OB_CELL_RAT_NONE,
            slot: 0,
            flags: 0,
            pdp_proto: OB_CELL_RF_PDP_NONE,
            ca_count: 0,
            pad0: 0,
            band: 0,
            pad1: 0,
            dl_bandwidth_khz: 0,
            arfcn: 0,
            nr_ss_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            nr_ss_rsrq: OB_CELL_RF_INT16_UNAVAIL,
            nr_ss_sinr: OB_CELL_RF_INT16_UNAVAIL,
            nr_csi_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            lte_rsrp: OB_CELL_RF_INT16_UNAVAIL,
            lte_rsrq: OB_CELL_RF_INT16_UNAVAIL,
            lte_rssnr: OB_CELL_RF_INT16_UNAVAIL,
            lte_cqi: OB_CELL_RF_INT16_UNAVAIL,
            timing_advance: -1,
            gsm_rssi: OB_CELL_RF_INT16_UNAVAIL,
            wcdma_rscp: OB_CELL_RF_INT16_UNAVAIL,
            mcc: [0; 4],
            mnc: [0; 4],
            seq: 0,
            reserved: [0; 2],
        }
    }
}

impl fmt::Debug for RfStateWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mcc = std::str::from_utf8(&self.mcc).unwrap_or("").trim_end_matches('\0');
        let mnc = std::str::from_utf8(&self.mnc).unwrap_or("").trim_end_matches('\0');
        f.debug_struct("RfStateWire")
            .field("version", &self.version)
            .field("valid", &self.valid)
            .field("rat", &self.rat)
            .field("slot", &self.slot)
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("pdp_proto", &self.pdp_proto)
            .field("ca_count", &self.ca_count)
            .field("band", &self.band)
            .field("dl_bandwidth_khz", &self.dl_bandwidth_khz)
            .field("arfcn", &self.arfcn)
            .field("nr_ss_rsrp", &self.nr_ss_rsrp)
            .field("nr_ss_rsrq", &self.nr_ss_rsrq)
            .field("nr_ss_sinr", &self.nr_ss_sinr)
            .field("nr_csi_rsrp", &self.nr_csi_rsrp)
            .field("lte_rsrp", &self.lte_rsrp)
            .field("lte_rsrq", &self.lte_rsrq)
            .field("lte_rssnr", &self.lte_rssnr)
            .field("lte_cqi", &self.lte_cqi)
            .field("timing_advance", &self.timing_advance)
            .field("gsm_rssi", &self.gsm_rssi)
            .field("wcdma_rscp", &self.wcdma_rscp)
            .field("mcc", &mcc)
            .field("mnc", &mnc)
            .field("seq", &self.seq)
            .finish()
    }
}

impl RfStateWire {
    pub fn to_wire_bytes(&self) -> [u8; OB_CELL_RF_STATE_SIZE] {
        let mut out = [0u8; OB_CELL_RF_STATE_SIZE];
        out[0] = self.version;
        out[1] = self.valid;
        out[2] = self.rat;
        out[3] = self.slot;
        out[4] = self.flags;
        out[5] = self.pdp_proto;
        out[6] = self.ca_count;
        out[7] = self.pad0;
        out[8..10].copy_from_slice(&self.band.to_le_bytes());
        out[10..12].copy_from_slice(&self.pad1.to_le_bytes());
        out[12..16].copy_from_slice(&self.dl_bandwidth_khz.to_le_bytes());
        out[16..20].copy_from_slice(&self.arfcn.to_le_bytes());
        out[20..22].copy_from_slice(&self.nr_ss_rsrp.to_le_bytes());
        out[22..24].copy_from_slice(&self.nr_ss_rsrq.to_le_bytes());
        out[24..26].copy_from_slice(&self.nr_ss_sinr.to_le_bytes());
        out[26..28].copy_from_slice(&self.nr_csi_rsrp.to_le_bytes());
        out[28..30].copy_from_slice(&self.lte_rsrp.to_le_bytes());
        out[30..32].copy_from_slice(&self.lte_rsrq.to_le_bytes());
        out[32..34].copy_from_slice(&self.lte_rssnr.to_le_bytes());
        out[34..36].copy_from_slice(&self.lte_cqi.to_le_bytes());
        out[36..40].copy_from_slice(&self.timing_advance.to_le_bytes());
        out[40..42].copy_from_slice(&self.gsm_rssi.to_le_bytes());
        out[42..44].copy_from_slice(&self.wcdma_rscp.to_le_bytes());
        out[44..48].copy_from_slice(&self.mcc);
        out[48..52].copy_from_slice(&self.mnc);
        out[52..56].copy_from_slice(&self.seq.to_le_bytes());
        out[56..60].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[60..64].copy_from_slice(&self.reserved[1].to_le_bytes());
        out
    }

    pub fn from_wire_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < OB_CELL_RF_STATE_SIZE {
            return None;
        }
        let version = buf[0];
        if version != OB_CELL_RF_PROTO_VERSION {
            return None;
        }
        let g2 = |off: usize| -> [u8; 2] { buf[off..off + 2].try_into().expect("2 bytes") };
        let g4 = |off: usize| -> [u8; 4] { buf[off..off + 4].try_into().expect("4 bytes") };
        Some(Self {
            version,
            valid: u8::from(buf[1] != 0),
            rat: if buf[2] <= OB_CELL_RAT_IWLAN { buf[2] } else { OB_CELL_RAT_NONE },
            slot: if buf[3] <= 2 { buf[3] } else { 0 },
            flags: buf[4] & 0x1f,
            pdp_proto: if buf[5] <= OB_CELL_RF_PDP_IPV4V6 { buf[5] } else { OB_CELL_RF_PDP_NONE },
            ca_count: buf[6],
            pad0: 0,
            band: u16::from_le_bytes(g2(8)),
            pad1: 0,
            dl_bandwidth_khz: u32::from_le_bytes(g4(12)),
            arfcn: u32::from_le_bytes(g4(16)),
            nr_ss_rsrp: i16::from_le_bytes(g2(20)),
            nr_ss_rsrq: i16::from_le_bytes(g2(22)),
            nr_ss_sinr: i16::from_le_bytes(g2(24)),
            nr_csi_rsrp: i16::from_le_bytes(g2(26)),
            lte_rsrp: i16::from_le_bytes(g2(28)),
            lte_rsrq: i16::from_le_bytes(g2(30)),
            lte_rssnr: i16::from_le_bytes(g2(32)),
            lte_cqi: i16::from_le_bytes(g2(34)),
            timing_advance: i32::from_le_bytes(g4(36)),
            gsm_rssi: i16::from_le_bytes(g2(40)),
            wcdma_rscp: i16::from_le_bytes(g2(42)),
            mcc: g4(44),
            mnc: g4(48),
            seq: u32::from_le_bytes(g4(52)),
            reserved: [0, 0],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iradio::{
        DataCallActive, LteSignalStrength, NrSignalStrength, RadioSlot, RegStateResult, SetupDataCallResult,
    };

    #[test]
    fn wire_layout_matches_c_struct_64_bytes_and_roundtrips() {
        let radio = RadioSlotState {
            slot: Some(RadioSlot::Slot1),
            data_reg: Some(RegStateResult {
                reg_state: RegState::RegHome,
                rat: RadioTech::Nr,
                reason_for_denial: 0,
                registered_plmn: "310410".into(),
            }),
            rf_identity: Some(CellRfIdentity {
                mcc: "310".into(),
                mnc: "410".into(),
                band: Some(77),
                arfcn: Some(656736),
                dl_bandwidth_khz: Some(100_000),
                is_nr: true,
            }),
            signal: Some(SignalStrength {
                gsm_rssi: None,
                wcdma_rscp: None,
                lte: LteSignalStrength {
                    rsrp: 95,
                    rsrq: 11,
                    rssnr: 140,
                    cqi: 12,
                    timing_advance: 18,
                    ..Default::default()
                },
                nr: NrSignalStrength {
                    ss_rsrp: 84,
                    ss_rsrq: 9,
                    ss_sinr: 21,
                    csi_rsrp: 86,
                    timing_advance: 24,
                    ..Default::default()
                },
            }),
            data_calls: vec![SetupDataCallResult {
                active: DataCallActive::Active,
                protocol: PdpProtocolType::Ipv4v6,
                ..Default::default()
            }],
            ..Default::default()
        };

        let snap = CellRfSnapshot::from_radio_slot_state(&radio, true);
        assert!(snap.valid);
        assert_eq!(snap.rat, OB_CELL_RAT_5G_NR);
        assert_eq!(
            snap.flags,
            OB_CELL_RF_FLAG_NR_SA | OB_CELL_RF_FLAG_IMS_REGISTERED
        );
        assert_eq!(snap.pdp_proto, OB_CELL_RF_PDP_IPV4V6);
        assert_eq!(snap.signal.nr_ss_rsrp, -84);
        assert_eq!(snap.signal.nr_ss_rsrq, -9);
        assert_eq!(snap.signal.nr_ss_sinr, 21);
        assert_eq!(snap.signal.nr_csi_rsrp, -86);
        assert_eq!(snap.signal.lte_rsrp, -95);
        assert_eq!(snap.signal.lte_rsrq, -11);
        assert_eq!(snap.signal.lte_rssnr, 14);
        assert_eq!(snap.signal.lte_cqi, 12);
        assert_eq!(snap.signal.timing_advance, 24);

        let wire = snap.to_wire(7);
        let bytes = wire.to_wire_bytes();
        assert_eq!(bytes.len(), 64);
        assert_eq!(bytes[0], OB_CELL_RF_PROTO_VERSION);
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[2], OB_CELL_RAT_5G_NR);
        assert_eq!(bytes[3], 1);
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 77);
        assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 100_000);
        assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 656736);
        assert_eq!(i16::from_le_bytes([bytes[20], bytes[21]]), -84);
        assert_eq!(i16::from_le_bytes([bytes[22], bytes[23]]), -9);
        assert_eq!(i16::from_le_bytes([bytes[24], bytes[25]]), 21);
        assert_eq!(i16::from_le_bytes([bytes[26], bytes[27]]), -86);
        assert_eq!(i16::from_le_bytes([bytes[28], bytes[29]]), -95);
        assert_eq!(i16::from_le_bytes([bytes[30], bytes[31]]), -11);
        assert_eq!(i16::from_le_bytes([bytes[32], bytes[33]]), 14);
        assert_eq!(i16::from_le_bytes([bytes[34], bytes[35]]), 12);
        assert_eq!(i32::from_le_bytes(bytes[36..40].try_into().unwrap()), 24);
        assert_eq!(&bytes[44..48], b"310\0");
        assert_eq!(&bytes[48..52], b"410\0");
        assert_eq!(u32::from_le_bytes(bytes[52..56].try_into().unwrap()), 7);

        let decoded = RfStateWire::from_wire_bytes(&bytes).expect("decode 64-byte wire");
        assert_eq!(decoded, wire);
        assert!(RfStateWire::from_wire_bytes(&bytes[..63]).is_none());

        let dbg = format!("{snap:?} {wire:?}");
        assert!(dbg.contains("656736") && dbg.contains("77"));
    }

    #[test]
    fn nsa_and_lte_ca_flags_and_zero_pii_plmn_fallback() {
        let radio = RadioSlotState {
            slot: Some(RadioSlot::Slot2),
            data_reg: Some(RegStateResult {
                reg_state: RegState::RegRoaming,
                rat: RadioTech::LteCa,
                reason_for_denial: 0,
                registered_plmn: "310260".into(),
            }),
            rf_identity: Some(CellRfIdentity {
                mcc: String::new(),
                mnc: String::new(),
                band: Some(66),
                arfcn: Some(66786),
                dl_bandwidth_khz: Some(20_000),
                is_nr: false,
            }),
            signal: Some(SignalStrength {
                lte: LteSignalStrength { rsrp: 98, rsrq: 10, rssnr: 150, cqi: 10, ..Default::default() },
                nr: NrSignalStrength { ss_rsrp: 88, ..Default::default() },
                ..Default::default()
            }),
            ..Default::default()
        };
        let snap = CellRfSnapshot::from_radio_slot_state(&radio, false);
        assert_eq!(
            snap.flags,
            OB_CELL_RF_FLAG_NR_NSA | OB_CELL_RF_FLAG_CA_ACTIVE | OB_CELL_RF_FLAG_ROAMING
        );
        assert_eq!(snap.ca_count, 2);
        let wire = snap.to_wire(1);
        assert_eq!(&wire.mcc, b"310\0");
        assert_eq!(&wire.mnc, b"260\0");
        assert_eq!(wire.band, 66);
        assert_eq!(wire.dl_bandwidth_khz, 20_000);
        assert_eq!(wire.arfcn, 66786);
    }
}
