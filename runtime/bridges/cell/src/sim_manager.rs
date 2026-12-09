// SPDX-License-Identifier: MIT
//! Samsung One UI SIM Manager & Editable APN passthrough for dual-SIM iOS `Settings -> Cellular` (`OB_CH_CELL`).
//!
//! Wire formats mirror `drivers/cell/oneios_cell_proto.h`:
//! - `OB_CELL_MANAGER_STATE` (`11`, 172 bytes, host -> guest): dual-SIM slot summaries (SIM 1 & SIM 2, eSIM/pSIM badge,
//!   active data/voice slot, operator, RAT, bars), active/custom APN, PDP protocol, data roaming toggle, and IMS state.
//! - `OB_CELL_SET_APN` (`12`, 72 bytes, guest -> host): custom APN string + PDP protocol override or reset to auto.
//! - `OB_CELL_SET_DATA_SLOT` (`13`, 8 bytes, guest -> host): switch active data SIM slot (`1` or `2`).
//! - `OB_CELL_SET_ROAMING` (`14`, 8 bytes, guest -> host): toggle data roaming (`0` or `1`).
//!
//! Privacy invariant: NEVER encodes or logs IMSI, ICCID, EID, IMEI, MSISDN, credentials, cell IDs, or private IPs.

use crate::client::RadioSlotState;
use crate::iradio::{AppState, CardState, DataProfileInfo, PdpProtocolType, RadioSlot};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

/// Sanitized active cellular snapshot input consumed by [`SimManagerController::build_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveCellInput {
    pub active_slot: u8,
    pub sim_state: u8,
    pub rat: u8,
    pub bars: u8,
    pub roaming: bool,
    pub dual_sim: bool,
    pub operator_name: String,
    pub seq: u32,
}

pub const OB_CELL_MANAGER_STATE: u16 = 11;
pub const OB_CELL_SET_APN: u16 = 12;
pub const OB_CELL_SET_DATA_SLOT: u16 = 13;
pub const OB_CELL_SET_ROAMING: u16 = 14;
pub const OB_CELL_SET_RAT: u16 = 20;

pub const OB_CELL_MGR_PROTO_VERSION: u8 = 1;
pub const OB_CELL_OPERATOR_MAX: usize = 32;
pub const OB_CELL_APN_MAX: usize = 64;
pub const OB_CELL_RAT_LABEL_MAX: usize = 16;
pub const OB_CELL_MAX_SLOTS: usize = 2;

pub const OB_CELL_SLOT_INFO_SIZE: usize = 40;
pub const OB_CELL_MANAGER_STATE_SIZE: usize = 172;
pub const OB_CELL_SET_APN_SIZE: usize = 72;
pub const OB_CELL_SET_DATA_SLOT_SIZE: usize = 8;
pub const OB_CELL_SET_ROAMING_SIZE: usize = 8;
pub const OB_CELL_SET_RAT_SIZE: usize = 8;

pub const OB_CELL_RAT_PREF_5G_AUTO: u8 = 0;
pub const OB_CELL_RAT_PREF_5G_ON: u8 = 1;
pub const OB_CELL_RAT_PREF_LTE: u8 = 2;
pub const OB_CELL_NR_SA_UNCHANGED: u8 = 0xFF;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdpProtoWire {
    Ip,
    Ipv6,
    Ipv4v6,
}

impl PdpProtoWire {
    pub fn from_u8(v: u8) -> Self {
        match v {
            OB_CELL_PDP_IP => Self::Ip,
            OB_CELL_PDP_IPV6 => Self::Ipv6,
            _ => Self::Ipv4v6,
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Ip => OB_CELL_PDP_IP,
            Self::Ipv6 => OB_CELL_PDP_IPV6,
            Self::Ipv4v6 => OB_CELL_PDP_IPV4V6,
        }
    }

    pub fn to_aidl(self) -> PdpProtocolType {
        match self {
            Self::Ip => PdpProtocolType::Ip,
            Self::Ipv6 => PdpProtocolType::Ipv6,
            Self::Ipv4v6 => PdpProtocolType::Ipv4v6,
        }
    }

    pub fn from_aidl(p: PdpProtocolType) -> Self {
        match p {
            PdpProtocolType::Ip => Self::Ip,
            PdpProtocolType::Ipv6 => Self::Ipv6,
            _ => Self::Ipv4v6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomApnOverride {
    pub apn: String,
    pub pdp_proto: PdpProtoWire,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SimSlotInfo {
    pub slot_id: u8,
    pub flags: u8,
    pub rat: u8,
    pub bars: u8,
    pub operator_name: String,
}

impl fmt::Debug for SimSlotInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimSlotInfo")
            .field("slot_id", &self.slot_id)
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("rat", &self.rat)
            .field("bars", &self.bars)
            .field("operator_name", &self.operator_name)
            .finish()
    }
}

impl SimSlotInfo {
    pub fn to_wire_bytes(&self) -> [u8; OB_CELL_SLOT_INFO_SIZE] {
        let mut out = [0u8; OB_CELL_SLOT_INFO_SIZE];
        out[0] = self.slot_id;
        out[1] = self.flags;
        out[2] = self.rat;
        out[3] = self.bars.min(4);
        write_cstr_truncated(&self.operator_name, &mut out[4..4 + OB_CELL_OPERATOR_MAX]);
        out
    }

    pub fn from_wire_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < OB_CELL_SLOT_INFO_SIZE {
            return None;
        }
        Some(Self {
            slot_id: buf[0],
            flags: buf[1],
            rat: buf[2],
            bars: buf[3].min(4),
            operator_name: read_cstr(&buf[4..4 + OB_CELL_OPERATOR_MAX]),
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SimManagerSnapshot {
    pub seq: u32,
    pub version: u8,
    pub slot_count: u8,
    pub active_data_slot: u8,
    pub active_voice_slot: u8,
    pub data_roaming: bool,
    pub pdp_proto: PdpProtoWire,
    pub ims_reg_state: u8,
    pub flags: u8,
    pub active_apn: String,
    pub preferred_rat: String,
    pub slots: [SimSlotInfo; OB_CELL_MAX_SLOTS],
}

impl fmt::Debug for SimManagerSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimManagerSnapshot")
            .field("seq", &self.seq)
            .field("slot_count", &self.slot_count)
            .field("active_data_slot", &self.active_data_slot)
            .field("active_voice_slot", &self.active_voice_slot)
            .field("data_roaming", &self.data_roaming)
            .field("pdp_proto", &self.pdp_proto)
            .field("ims_reg_state", &self.ims_reg_state)
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("active_apn_len", &self.active_apn.len())
            .field("preferred_rat", &self.preferred_rat)
            .field("slots", &self.slots)
            .finish()
    }
}

impl SimManagerSnapshot {
    pub fn to_wire_bytes(&self) -> [u8; OB_CELL_MANAGER_STATE_SIZE] {
        let mut out = [0u8; OB_CELL_MANAGER_STATE_SIZE];
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4] = self.version;
        out[5] = self.slot_count.min(OB_CELL_MAX_SLOTS as u8);
        out[6] = self.active_data_slot.clamp(1, 2);
        out[7] = self.active_voice_slot.clamp(1, 2);
        out[8] = u8::from(self.data_roaming);
        out[9] = self.pdp_proto.to_u8();
        out[10] = self.ims_reg_state;
        out[11] = self.flags;
        write_cstr_truncated(&self.active_apn, &mut out[12..12 + OB_CELL_APN_MAX]);
        write_cstr_truncated(&self.preferred_rat, &mut out[76..76 + OB_CELL_RAT_LABEL_MAX]);
        out[92..132].copy_from_slice(&self.slots[0].to_wire_bytes());
        out[132..172].copy_from_slice(&self.slots[1].to_wire_bytes());
        out
    }

    pub fn from_wire_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < OB_CELL_MANAGER_STATE_SIZE {
            return None;
        }
        let version = buf[4];
        if version == 0 || version > OB_CELL_MGR_PROTO_VERSION {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes(buf[0..4].try_into().ok()?),
            version,
            slot_count: buf[5].min(OB_CELL_MAX_SLOTS as u8),
            active_data_slot: buf[6].clamp(1, 2),
            active_voice_slot: buf[7].clamp(1, 2),
            data_roaming: buf[8] != 0,
            pdp_proto: PdpProtoWire::from_u8(buf[9]),
            ims_reg_state: buf[10],
            flags: buf[11],
            active_apn: read_cstr(&buf[12..12 + OB_CELL_APN_MAX]),
            preferred_rat: read_cstr(&buf[76..76 + OB_CELL_RAT_LABEL_MAX]),
            slots: [SimSlotInfo::from_wire_bytes(&buf[92..132])?, SimSlotInfo::from_wire_bytes(&buf[132..172])?],
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimControlCommand {
    SetApn { slot: Option<RadioSlot>, apn: String, pdp_proto: PdpProtoWire, reset_default: bool },
    SetDataSlot { slot: RadioSlot },
    SetRoaming { enabled: bool, slot: Option<RadioSlot> },
    SetRat { slot: Option<RadioSlot>, rat_pref: u8, nr_sa_enabled: u8 },
}

pub fn decode_set_apn(payload: &[u8]) -> Option<SimControlCommand> {
    if payload.len() < OB_CELL_SET_APN_SIZE {
        return None;
    }
    let slot = RadioSlot::from_number(payload[0]);
    let pdp_proto = PdpProtoWire::from_u8(payload[1]);
    let reset_default = payload[2] != 0;
    let raw_apn = read_cstr(&payload[8..8 + OB_CELL_APN_MAX]);
    let clean_apn = sanitize_apn_name(&raw_apn);
    Some(SimControlCommand::SetApn {
        slot,
        apn: clean_apn.clone(),
        pdp_proto,
        reset_default: reset_default || clean_apn.is_empty(),
    })
}

pub fn decode_set_data_slot(payload: &[u8]) -> Option<SimControlCommand> {
    if payload.len() < OB_CELL_SET_DATA_SLOT_SIZE {
        return None;
    }
    let slot = RadioSlot::from_number(payload[0])?;
    Some(SimControlCommand::SetDataSlot { slot })
}

pub fn decode_set_roaming(payload: &[u8]) -> Option<SimControlCommand> {
    if payload.len() < OB_CELL_SET_ROAMING_SIZE {
        return None;
    }
    let enabled = payload[0] != 0;
    let slot = RadioSlot::from_number(payload[1]);
    Some(SimControlCommand::SetRoaming { enabled, slot })
}

pub fn decode_set_rat(payload: &[u8]) -> Option<SimControlCommand> {
    if payload.len() < OB_CELL_SET_RAT_SIZE {
        return None;
    }
    let slot = RadioSlot::from_number(payload[0]);
    let rat_pref = payload[1];
    let nr_sa_enabled = payload[2];
    if rat_pref > OB_CELL_RAT_PREF_LTE || (nr_sa_enabled > 1 && nr_sa_enabled != OB_CELL_NR_SA_UNCHANGED) {
        return None;
    }
    Some(SimControlCommand::SetRat { slot, rat_pref, nr_sa_enabled })
}

pub fn decode_guest_control(msg_type: u16, payload: &[u8]) -> Option<SimControlCommand> {
    match msg_type {
        OB_CELL_SET_APN => decode_set_apn(payload),
        OB_CELL_SET_DATA_SLOT => decode_set_data_slot(payload),
        OB_CELL_SET_ROAMING => decode_set_roaming(payload),
        OB_CELL_SET_RAT => decode_set_rat(payload),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ControllerState {
    custom_apn: Option<CustomApnOverride>,
    preferred_data_slot: Option<RadioSlot>,
    data_roaming: Option<bool>,
    rat_pref: Option<u8>,
    nr_sa_enabled: bool,
    seq: u32,
}

/// Thread-safe host SIM manager & editable APN controller used by `CellBridge`.
pub struct SimManagerController {
    inner: Mutex<ControllerState>,
}

impl Default for SimManagerController {
    fn default() -> Self {
        Self::new()
    }
}

impl SimManagerController {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ControllerState {
                custom_apn: None,
                preferred_data_slot: None,
                data_roaming: None,
                rat_pref: None,
                nr_sa_enabled: true,
                seq: 0,
            }),
        }
    }

    pub fn apply_guest_command(&self, msg_type: u16, payload: &[u8]) -> Option<SimControlCommand> {
        let cmd = decode_guest_control(msg_type, payload)?;
        let mut g = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &cmd {
            SimControlCommand::SetApn { apn, pdp_proto, reset_default, .. } => {
                if *reset_default {
                    g.custom_apn = None;
                } else {
                    g.custom_apn = Some(CustomApnOverride { apn: apn.clone(), pdp_proto: *pdp_proto });
                }
            }
            SimControlCommand::SetDataSlot { slot } => {
                g.preferred_data_slot = Some(*slot);
            }
            SimControlCommand::SetRoaming { enabled, .. } => {
                g.data_roaming = Some(*enabled);
            }
            SimControlCommand::SetRat { rat_pref, nr_sa_enabled, .. } => {
                g.rat_pref = Some(*rat_pref);
                if *nr_sa_enabled != OB_CELL_NR_SA_UNCHANGED {
                    g.nr_sa_enabled = *nr_sa_enabled != 0;
                }
            }
        }
        g.seq = g.seq.wrapping_add(1);
        Some(cmd)
    }

    pub fn rat_pref(&self) -> u8 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rat_pref
            .unwrap_or(OB_CELL_RAT_PREF_5G_AUTO)
    }

    pub fn nr_sa_enabled(&self) -> bool {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).nr_sa_enabled
    }

    pub fn set_initial_rat_pref(&self, rat_pref: u8, nr_sa_enabled: bool) {
        let mut g = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.rat_pref.is_none() && rat_pref <= OB_CELL_RAT_PREF_LTE {
            g.rat_pref = Some(rat_pref);
            g.nr_sa_enabled = nr_sa_enabled;
        }
    }

    pub fn rat_pref_label(rat_pref: u8) -> &'static str {
        match rat_pref {
            OB_CELL_RAT_PREF_5G_ON => "5G On",
            OB_CELL_RAT_PREF_LTE => "LTE",
            _ => "5G Auto",
        }
    }

    pub fn preferred_data_slot(&self) -> Option<RadioSlot> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).preferred_data_slot
    }

    pub fn set_initial_data_roaming(&self, enabled: bool) {
        let mut g = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.data_roaming.is_none() {
            g.data_roaming = Some(enabled);
        }
    }

    pub fn data_roaming_allowed(&self, snapshot_roaming: bool) -> bool {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).data_roaming.unwrap_or(snapshot_roaming)
    }

    pub fn custom_apn(&self) -> Option<CustomApnOverride> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).custom_apn.clone()
    }

    /// Returns the effective internet [`DataProfileInfo`], overlaying custom editable APN + PDP protocol if set.
    pub fn resolve_effective_profile(&self, auto_profile: &DataProfileInfo) -> DataProfileInfo {
        let g = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(ov) = g.custom_apn.as_ref() else {
            return auto_profile.clone();
        };
        let mut prof = auto_profile.clone();
        if !ov.apn.is_empty() {
            prof.apn = ov.apn.clone();
        }
        let pdp = ov.pdp_proto.to_aidl();
        prof.protocol = pdp;
        prof.roaming_protocol = pdp;
        prof
    }

    /// Builds a zero-PII [`SimManagerSnapshot`] combining Samsung SIM slot props, binder slot probes,
    /// discovered/custom APN, roaming toggle, and IMS registration state.
    pub fn build_snapshot(
        &self,
        active: &ActiveCellInput,
        props_map: &BTreeMap<String, String>,
        slot_probes: &[Option<RadioSlotState>; 2],
        auto_profile: &DataProfileInfo,
        ims_reg_state: u8,
    ) -> SimManagerSnapshot {
        let g = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_data_slot = g.preferred_data_slot.map(RadioSlot::number).unwrap_or(active.active_slot.clamp(1, 2));
        let active_voice_slot = active.active_slot.clamp(1, 2);

        let sim_states = split_comma_prop(props_map, "gsm.sim.state");
        let sim_alphas = split_comma_prop(props_map, "gsm.sim.operator.alpha");
        let op_alphas = split_comma_prop(props_map, "gsm.operator.alpha");
        let net_types = split_comma_prop(props_map, "gsm.network.type");

        let mut slots = [
            build_slot_info(
                0,
                &sim_states,
                &sim_alphas,
                &op_alphas,
                &net_types,
                props_map,
                slot_probes[0].as_ref(),
                active_data_slot == 1,
                active_voice_slot == 1,
                ims_reg_state == 1 && active_data_slot == 1,
                active,
            ),
            build_slot_info(
                1,
                &sim_states,
                &sim_alphas,
                &op_alphas,
                &net_types,
                props_map,
                slot_probes[1].as_ref(),
                active_data_slot == 2,
                active_voice_slot == 2,
                ims_reg_state == 1 && active_data_slot == 2,
                active,
            ),
        ];

        // Ensure fallback carrier label is populated on the active slot from ActiveCellInput if props lacked it.
        let active_idx = usize::from(active_data_slot.saturating_sub(1)).min(1);
        if slots[active_idx].operator_name.is_empty() && !active.operator_name.is_empty() {
            slots[active_idx].operator_name = sanitize_operator_label(&active.operator_name);
        }

        let present_count = slots.iter().filter(|s| (s.flags & OB_CELL_SLOT_FLAG_PRESENT) != 0).count();
        let slot_count = if active.dual_sim || present_count > 1 || (slots[1].flags & OB_CELL_SLOT_FLAG_PRESENT) != 0 {
            2
        } else if present_count > 0 || active.sim_state != 0 {
            1
        } else {
            0
        };

        let custom = g.custom_apn.as_ref();
        let active_apn =
            custom.map(|c| c.apn.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| auto_profile.apn.clone());
        let pdp_proto = custom.map(|c| c.pdp_proto).unwrap_or_else(|| PdpProtoWire::from_aidl(auto_profile.protocol));

        let data_roaming = g.data_roaming.unwrap_or(active.roaming || android_data_roaming_prop(props_map));

        let mut mgr_flags = 0u8;
        if data_roaming {
            mgr_flags |= OB_CELL_MGR_FLAG_DATA_ROAMING;
        }
        if custom.is_some() {
            mgr_flags |= OB_CELL_MGR_FLAG_CUSTOM_APN;
        }
        if slot_count > 1 || active.dual_sim {
            mgr_flags |= OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG;
        }
        if ims_reg_state == 1 {
            mgr_flags |= OB_CELL_MGR_FLAG_VOLTE_ENABLED;
        }

        let preferred_rat = match g.rat_pref {
            Some(pref) => Self::rat_pref_label(pref).to_owned(),
            None => preferred_rat_label(active, props_map),
        };

        SimManagerSnapshot {
            seq: g.seq.max(active.seq),
            version: OB_CELL_MGR_PROTO_VERSION,
            slot_count,
            active_data_slot,
            active_voice_slot,
            data_roaming,
            pdp_proto,
            ims_reg_state,
            flags: mgr_flags,
            active_apn,
            preferred_rat,
            slots,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_slot_info(
    idx: usize,
    sim_states: &[String],
    sim_alphas: &[String],
    op_alphas: &[String],
    net_types: &[String],
    props_map: &BTreeMap<String, String>,
    probe: Option<&RadioSlotState>,
    is_active_data: bool,
    is_active_voice: bool,
    ims_reg: bool,
    active: &ActiveCellInput,
) -> SimSlotInfo {
    let slot_id = (idx + 1) as u8;
    let state_tok = sim_states.get(idx).map(String::as_str).unwrap_or("");
    let state_upper = state_tok.trim().to_ascii_uppercase();
    let prop_present = !state_upper.is_empty() && state_upper != "ABSENT" && state_upper != "UNKNOWN";
    let prop_ready = state_upper == "LOADED" || state_upper == "READY";

    let (probe_present, probe_ready, probe_esim) = match probe.and_then(|p| p.card.as_ref()) {
        Some(card) => (
            card.card_state == CardState::Present,
            card.card_state == CardState::Present && card.primary_app().is_some_and(|a| a.app_state == AppState::Ready),
            card.has_eid,
        ),
        None => (false, false, false),
    };

    let present = probe_present || prop_present || (is_active_data && active.sim_state != 0);
    let ready = probe_ready || prop_ready || (is_active_data && active.sim_state == 4);
    let esim = probe_esim || slot_is_esim_from_props(idx, props_map);

    let mut flags = 0u8;
    if present {
        flags |= OB_CELL_SLOT_FLAG_PRESENT;
    }
    if ready {
        flags |= OB_CELL_SLOT_FLAG_READY;
    }
    if esim {
        flags |= OB_CELL_SLOT_FLAG_ESIM;
    }
    if is_active_data {
        flags |= OB_CELL_SLOT_FLAG_ACTIVE_DATA;
    }
    if is_active_voice {
        flags |= OB_CELL_SLOT_FLAG_ACTIVE_VOICE;
    }
    if ims_reg {
        flags |= OB_CELL_SLOT_FLAG_IMS_REG;
    }
    if present && !ready && state_upper == "DISABLED" {
        flags |= OB_CELL_SLOT_FLAG_DISABLED;
    }

    let raw_op = op_alphas
        .get(idx)
        .filter(|s| !s.is_empty())
        .or_else(|| sim_alphas.get(idx).filter(|s| !s.is_empty()))
        .cloned()
        .or_else(|| probe.and_then(|p| p.operator.as_ref()).and_then(|o| o.display_name()).map(str::to_owned))
        .unwrap_or_default();
    let operator_name = sanitize_operator_label(&raw_op);

    let rat = net_types
        .get(idx)
        .map(|t| parse_rat_name(t))
        .filter(|&r| r != 0)
        .or_else(|| {
            probe
                .and_then(|p| p.data_reg.as_ref())
                .map(|r| crate::state::rat_wire_from_radio_tech(r.rat))
                .filter(|&r| r != 0)
        })
        .unwrap_or(if is_active_data { active.rat } else { 0 });

    let bars = if is_active_data {
        active.bars
    } else if let Some(sig) = probe.and_then(|p| p.signal.as_ref()) {
        sig.bars()
    } else if ready {
        3
    } else {
        0
    };

    SimSlotInfo { slot_id, flags, rat, bars, operator_name }
}

fn parse_rat_name(raw: &str) -> u8 {
    match raw.trim().to_ascii_uppercase().as_str() {
        "5G" | "NR_SA" | "NR_NSA" | "NR" | "5G NR" | "NR5G" => 6,
        "LTE_CA" | "LTE-CA" | "LTE+" | "LTE_A" | "4G+" => 5,
        "LTE" | "4G" => 4,
        "HSPA" | "HSPA+" | "HSPAP" | "HSDPA" | "HSUPA" | "UMTS" | "WCDMA" | "TD-SCDMA" | "3G" => 3,
        "EDGE" | "GPRS" | "GSM" | "2G" => 2,
        _ => 0,
    }
}

fn split_comma_prop(props_map: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    props_map.get(key).map(|v| v.split(',').map(|s| s.trim().to_owned()).collect()).unwrap_or_default()
}

fn slot_is_esim_from_props(idx: usize, props_map: &BTreeMap<String, String>) -> bool {
    let slot_type_key = format!("gsm.sim.slot{}.type", idx + 1);
    if let Some(v) = props_map.get(&slot_type_key) {
        if v.to_ascii_lowercase().contains("esim") || v.to_ascii_lowercase().contains("euicc") {
            return true;
        }
    }
    if let Some(v) = props_map.get("gsm.sim.esim.slot") {
        if v.trim() == (idx + 1).to_string() || v.trim() == idx.to_string() {
            return true;
        }
    }
    // Samsung S24/S25 Ultra devices commonly expose eSIM on slot 2 when `ro.telephony.sim_slots.count >= 2`
    // and `gsm.sim.slot2.esim` / `ril.ICC_TYPE` hints or `persist.radio.esim` flags are set.
    let key = if idx == 0 { "persist.radio.esim.slot0" } else { "persist.radio.esim.slot1" };
    matches!(props_map.get(key).map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("1" | "true" | "esim"))
}

fn android_data_roaming_prop(props_map: &BTreeMap<String, String>) -> bool {
    matches!(
        props_map.get("gsm.operator.isroaming").map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("true" | "1" | "true,false" | "false,true" | "true,true")
    )
}

fn preferred_rat_label(active: &ActiveCellInput, props_map: &BTreeMap<String, String>) -> String {
    if let Some(raw) = props_map.get("ro.telephony.default_network") {
        if let Some(first) = raw.split(',').next().and_then(|s| s.trim().parse::<u32>().ok()) {
            // NR_LTE_GSM_WCDMA >= 23 -> 5G Auto
            return if first >= 23 { "5G Auto".to_owned() } else { "LTE".to_owned() };
        }
    }
    match active.rat {
        6 => "5G Auto".to_owned(),
        4 | 5 => "LTE".to_owned(),
        _ => "Auto".to_owned(),
    }
}

/// Sanitizes an APN name to printable ASCII without whitespace or credentials.
pub fn sanitize_apn_name(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| c.is_ascii() && !c.is_ascii_control() && !c.is_ascii_whitespace())
        .take(OB_CELL_APN_MAX - 1)
        .collect()
}

/// Sanitizes carrier alpha label while preserving zero-PII bounds (never passes all-digit IMSI/ICCID).
pub fn sanitize_operator_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Reject purely numeric >= 9 digits so accidental IMSI/ICCID/MSISDN strings never leak as alpha.
    if trimmed.len() >= 9 && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'+') {
        return String::new();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() >= OB_CELL_OPERATOR_MAX {
            break;
        }
        out.push(ch);
    }
    out
}

fn write_cstr_truncated(src: &str, dst: &mut [u8]) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_bytes = dst.len() - 1;
    let mut n = 0usize;
    for ch in src.chars() {
        let l = ch.len_utf8();
        if n + l > max_bytes {
            break;
        }
        ch.encode_utf8(&mut dst[n..n + l]);
        n += l;
    }
}

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_exact_sizes_and_offsets() {
        let mgr = SimManagerSnapshot {
            seq: 9,
            version: OB_CELL_MGR_PROTO_VERSION,
            slot_count: 2,
            active_data_slot: 1,
            active_voice_slot: 1,
            data_roaming: true,
            pdp_proto: PdpProtoWire::Ipv4v6,
            ims_reg_state: 1,
            flags: OB_CELL_MGR_FLAG_DATA_ROAMING
                | OB_CELL_MGR_FLAG_CUSTOM_APN
                | OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG
                | OB_CELL_MGR_FLAG_VOLTE_ENABLED,
            active_apn: "nrphone".to_owned(),
            preferred_rat: "5G Auto".to_owned(),
            slots: [
                SimSlotInfo {
                    slot_id: 1,
                    flags: OB_CELL_SLOT_FLAG_PRESENT
                        | OB_CELL_SLOT_FLAG_READY
                        | OB_CELL_SLOT_FLAG_ESIM
                        | OB_CELL_SLOT_FLAG_ACTIVE_DATA
                        | OB_CELL_SLOT_FLAG_ACTIVE_VOICE
                        | OB_CELL_SLOT_FLAG_IMS_REG,
                    rat: 6,
                    bars: 4,
                    operator_name: "CarrierA".to_owned(),
                },
                SimSlotInfo {
                    slot_id: 2,
                    flags: OB_CELL_SLOT_FLAG_PRESENT | OB_CELL_SLOT_FLAG_READY,
                    rat: 4,
                    bars: 2,
                    operator_name: "CarrierB".to_owned(),
                },
            ],
        };
        let wire = mgr.to_wire_bytes();
        assert_eq!(wire.len(), 172);
        assert_eq!(&wire[12..19], b"nrphone");
        assert_eq!(&wire[76..83], b"5G Auto");
        assert_eq!(wire[92], 1);
        assert_eq!(wire[132], 2);

        let dec = SimManagerSnapshot::from_wire_bytes(&wire).expect("decode");
        assert_eq!(dec, mgr);
    }

    #[test]
    fn controller_applies_custom_apn_slot_and_roaming() {
        let ctrl = SimManagerController::new();
        let mut auto_prof = DataProfileInfo::internet("auto.carrier");
        auto_prof.protocol = PdpProtocolType::Ip;

        // Custom APN override
        let mut apn_pkt = [0u8; OB_CELL_SET_APN_SIZE];
        apn_pkt[0] = 1;
        apn_pkt[1] = OB_CELL_PDP_IPV6;
        apn_pkt[2] = 0;
        apn_pkt[8..8 + 7].copy_from_slice(b"nrphone");
        match ctrl.apply_guest_command(OB_CELL_SET_APN, &apn_pkt).unwrap() {
            SimControlCommand::SetApn { apn, pdp_proto, reset_default, .. } => {
                assert_eq!(apn, "nrphone");
                assert_eq!(pdp_proto, PdpProtoWire::Ipv6);
                assert!(!reset_default);
            }
            other => panic!("unexpected {other:?}"),
        }
        let eff = ctrl.resolve_effective_profile(&auto_prof);
        assert_eq!(eff.apn, "nrphone");
        assert_eq!(eff.protocol, PdpProtocolType::Ipv6);
        assert_eq!(eff.roaming_protocol, PdpProtocolType::Ipv6);

        // Slot switch + invalid rejection
        assert!(ctrl.apply_guest_command(OB_CELL_SET_DATA_SLOT, &[3, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(matches!(
            ctrl.apply_guest_command(OB_CELL_SET_DATA_SLOT, &[2, 0, 0, 0, 0, 0, 0, 0]),
            Some(SimControlCommand::SetDataSlot { slot: RadioSlot::Slot2 })
        ));
        assert_eq!(ctrl.preferred_data_slot(), Some(RadioSlot::Slot2));

        // Roaming toggle
        assert!(matches!(
            ctrl.apply_guest_command(OB_CELL_SET_ROAMING, &[1, 0, 0, 0, 0, 0, 0, 0]),
            Some(SimControlCommand::SetRoaming { enabled: true, .. })
        ));
        assert!(ctrl.data_roaming_allowed(false));

        // Reset APN restores auto profile
        let mut reset_pkt = [0u8; OB_CELL_SET_APN_SIZE];
        reset_pkt[2] = 1;
        let _ = ctrl.apply_guest_command(OB_CELL_SET_APN, &reset_pkt).unwrap();
        assert_eq!(ctrl.resolve_effective_profile(&auto_prof).apn, "auto.carrier");
    }

    #[test]
    fn operator_label_sanitization_blocks_numeric_pii() {
        assert_eq!(sanitize_operator_label("310280123456789"), "");
        assert_eq!(sanitize_operator_label("+15551234567"), "");
        assert_eq!(sanitize_operator_label("T-Mobile"), "T-Mobile");
        assert_eq!(sanitize_apn_name(" fast.t-mobile.com\n "), "fast.t-mobile.com");
    }

    #[test]
    fn parse_rat_name_maps_expected_technologies() {
        assert_eq!(parse_rat_name("5G"), 6);
        assert_eq!(parse_rat_name("nr_sa"), 6);
        assert_eq!(parse_rat_name("NR"), 6);
        assert_eq!(parse_rat_name("LTE_CA"), 5);
        assert_eq!(parse_rat_name("LTE"), 4);
        assert_eq!(parse_rat_name("HSPA"), 3);
        assert_eq!(parse_rat_name("UMTS"), 3);
        assert_eq!(parse_rat_name("WCDMA"), 3);
        assert_eq!(parse_rat_name("EDGE"), 2);
        assert_eq!(parse_rat_name("GPRS"), 2);
        assert_eq!(parse_rat_name("GSM"), 2);
        assert_eq!(parse_rat_name("UNKNOWN"), 0);
    }

    #[test]
    fn build_snapshot_uses_active_input_and_probe_fallbacks() {
        use crate::iradio::{AppStatus, CardStatus, OperatorInfo, RadioTech, RegState, RegStateResult, SignalStrength};

        let ctrl = SimManagerController::new();
        let active = ActiveCellInput {
            active_slot: 1,
            sim_state: 4,
            rat: 6,
            bars: 4,
            roaming: false,
            dual_sim: true,
            operator_name: "CarrierActive".to_owned(),
            seq: 12,
        };
        let props_map = BTreeMap::from([
            ("gsm.sim.state".to_owned(), "LOADED,ABSENT".to_owned()),
            ("gsm.network.type".to_owned(), "5G,".to_owned()),
        ]);
        let probe_slot2 = RadioSlotState {
            slot: Some(RadioSlot::Slot2),
            card: Some(CardStatus {
                card_state: CardState::Present,
                gsm_umts_app_index: 0,
                has_eid: true,
                applications: vec![AppStatus { app_state: AppState::Ready, ..Default::default() }],
                ..Default::default()
            }),
            operator: Some(OperatorInfo {
                long_name: "ProbeESim".to_owned(),
                short_name: String::new(),
                plmn: "310260".to_owned(),
            }),
            data_reg: Some(RegStateResult { reg_state: RegState::RegHome, rat: RadioTech::Lte, ..Default::default() }),
            signal: Some(SignalStrength { gsm_rssi: Some(-80), ..Default::default() }),
            ..Default::default()
        };
        let auto_prof = DataProfileInfo::internet("auto.carrier");
        let snap = ctrl.build_snapshot(&active, &props_map, &[None, Some(probe_slot2)], &auto_prof, 1);

        assert_eq!(snap.slot_count, 2);
        assert_eq!(snap.active_data_slot, 1);
        assert_eq!(snap.slots[0].operator_name, "CarrierActive");
        assert_eq!(snap.slots[0].rat, 6);
        assert_eq!(snap.slots[0].bars, 4);
        assert_ne!(snap.slots[0].flags & OB_CELL_SLOT_FLAG_IMS_REG, 0);

        assert_eq!(snap.slots[1].operator_name, "ProbeESim");
        assert_eq!(snap.slots[1].rat, 4);
        assert_ne!(snap.slots[1].flags & OB_CELL_SLOT_FLAG_PRESENT, 0);
        assert_ne!(snap.slots[1].flags & OB_CELL_SLOT_FLAG_READY, 0);
        assert_ne!(snap.slots[1].flags & OB_CELL_SLOT_FLAG_ESIM, 0);
        assert_eq!(snap.slots[1].flags & OB_CELL_SLOT_FLAG_IMS_REG, 0);
        assert_eq!(snap.preferred_rat, "5G Auto");
    }

    #[test]
    fn controller_applies_rat_preference_and_sa_toggle() {
        let ctrl = SimManagerController::new();
        assert_eq!(ctrl.rat_pref(), OB_CELL_RAT_PREF_5G_AUTO);
        assert!(ctrl.nr_sa_enabled());

        let pkt_lte = [1, OB_CELL_RAT_PREF_LTE, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            ctrl.apply_guest_command(OB_CELL_SET_RAT, &pkt_lte),
            Some(SimControlCommand::SetRat {
                slot: Some(RadioSlot::Slot1),
                rat_pref: OB_CELL_RAT_PREF_LTE,
                nr_sa_enabled: 0,
            })
        );
        assert_eq!(ctrl.rat_pref(), OB_CELL_RAT_PREF_LTE);
        assert!(!ctrl.nr_sa_enabled());

        // OB_CELL_NR_SA_UNCHANGED (0xFF) preserves existing nr_sa_enabled state.
        let pkt_5g_on = [1, OB_CELL_RAT_PREF_5G_ON, OB_CELL_NR_SA_UNCHANGED, 0, 0, 0, 0, 0];
        assert!(ctrl.apply_guest_command(OB_CELL_SET_RAT, &pkt_5g_on).is_some());
        assert_eq!(ctrl.rat_pref(), OB_CELL_RAT_PREF_5G_ON);
        assert!(!ctrl.nr_sa_enabled());

        // Invalid rat_pref rejected cleanly.
        assert!(ctrl.apply_guest_command(OB_CELL_SET_RAT, &[1, 9, 1, 0, 0, 0, 0, 0]).is_none());

        let active = ActiveCellInput {
            active_slot: 1,
            sim_state: 4,
            rat: 4,
            bars: 4,
            roaming: false,
            dual_sim: false,
            operator_name: "CarrierActive".to_owned(),
            seq: 1,
        };
        let props_map = BTreeMap::new();
        let auto_prof = DataProfileInfo::internet("auto.carrier");
        let snap = ctrl.build_snapshot(&active, &props_map, &[None, None], &auto_prof, 0);
        assert_eq!(snap.preferred_rat, "5G On");
    }
}
