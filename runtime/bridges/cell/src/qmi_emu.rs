// SPDX-License-Identifier: MIT
//! Opt-in Phase 2 stateful Rust QMUX/QMI frame responder for virtual `AppleBaseband` `qmux1` transport.
//!
//! Translates non-identifying host [`QmiModemContext`] telemetry into standard QMUX/QMI responses for
//! `CTL` (`0x00`), `WDS` (`0x01`), `DMS` (`0x02`), `NAS` (`0x03`), `WMS` (`0x05`), `VOICE` (`0x09`),
//! `UIM` (`0x0b`), `IMSA` (`0x21`), and Apple BSP (`0xe2`).
//!
//! Privacy & safety invariants:
//! - Never emits or logs IMSI, ICCID, IMEI, MSISDN, cell IDs (`ci`, `nci`, `pci`, `tac`, `lac`), or P-CSCF IPs.
//! - Holds registered `NAS` `GET_SYS_INFO` until >= 500 ms after Apple BSP activation (`0xe2`/`0xb00c`) and
//!   never emits invalid 1-byte TLV `0x26`, preventing `CommCenter` from latching `kEmergencyOnly` or crashing.

use crate::state::{
    OB_CELL_RAT_3G, OB_CELL_RAT_5G_NR, OB_CELL_RAT_EDGE, OB_CELL_RAT_GSM, OB_CELL_RAT_IWLAN, OB_CELL_RAT_LTE,
    OB_CELL_RAT_LTE_CA, OB_CELL_RAT_NONE,
};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub const QMUX_IF_TYPE: u8 = 0x01;
pub const QMUX_CTRL_FLAGS_DEFAULT: u8 = 0x00;

pub const QMI_SVC_CTL: u8 = 0x00;
pub const QMI_SVC_WDS: u8 = 0x01;
pub const QMI_SVC_DMS: u8 = 0x02;
pub const QMI_SVC_NAS: u8 = 0x03;
pub const QMI_SVC_WMS: u8 = 0x05;
pub const QMI_SVC_VOICE: u8 = 0x09;
pub const QMI_SVC_UIM: u8 = 0x0b;
pub const QMI_SVC_IMSA: u8 = 0x21;
pub const QMI_SVC_APPLE_BSP: u8 = 0xe2;

pub const QMI_CTL_FLAG_RESPONSE: u8 = 0x01;
pub const QMI_SVC_FLAG_RESPONSE: u8 = 0x02;

pub const QMI_RESULT_SUCCESS: u16 = 0x0000;
pub const QMI_RESULT_FAILURE: u16 = 0x0001;
pub const QMI_ERR_NONE: u16 = 0x0000;
pub const QMI_ERR_OP_NOT_SUPPORTED: u16 = 0x005e;

pub const QMI_CTL_GET_VERSION_INFO: u16 = 0x0021;
pub const QMI_CTL_GET_CLIENT_ID: u16 = 0x0022;
pub const QMI_CTL_RELEASE_CLIENT_ID: u16 = 0x0023;
pub const QMI_CTL_SYNC: u16 = 0x0027;

pub const QMI_DMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_DMS_INDICATION_REGISTER: u16 = 0x0003;
pub const QMI_DMS_GET_CAP: u16 = 0x0020;
pub const QMI_DMS_GET_DEVICE_MFR: u16 = 0x0021;
pub const QMI_DMS_GET_DEVICE_MODEL_ID: u16 = 0x0022;
pub const QMI_DMS_GET_DEVICE_REV_ID: u16 = 0x0023;
pub const QMI_DMS_GET_OPERATING_MODE: u16 = 0x002d;

pub const QMI_UIM_READ_TRANSPARENT: u16 = 0x0020;
pub const QMI_UIM_GET_CARD_STATUS: u16 = 0x002f;
pub const QMI_UIM_GET_SLOTS_STATUS: u16 = 0x0047;

pub const QMI_NAS_INDICATION_REGISTER: u16 = 0x0003;
pub const QMI_NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
pub const QMI_NAS_GET_HOME_NETWORK: u16 = 0x0025;
pub const QMI_NAS_GET_RF_BAND_INFO: u16 = 0x0031;
pub const QMI_NAS_GET_SYS_INFO: u16 = 0x004d;
pub const QMI_NAS_GET_SIG_INFO: u16 = 0x004f;

pub const QMI_WDS_START_NETWORK_INTERFACE: u16 = 0x0020;
pub const QMI_WDS_STOP_NETWORK_INTERFACE: u16 = 0x0021;
pub const QMI_WDS_GET_PKT_SRVC_STATUS: u16 = 0x0022;
pub const QMI_WDS_GET_RUNTIME_SETTINGS: u16 = 0x002d;
pub const QMI_WDS_SET_CLIENT_IP_FAMILY_PREF: u16 = 0x004d;
pub const QMI_WDS_BIND_MUX_DATA_PORT: u16 = 0x00a2;

pub const QMI_IMSA_GET_IMS_REG_STATUS: u16 = 0x0021;
pub const QMI_BSP_ACTIVATE: u16 = 0xb00c;

const BSP_SETTLE_DELAY: Duration = Duration::from_millis(500);

/// Non-identifying modem & network context supplied by the host cellular bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QmiModemContext {
    pub operator_name: String,
    pub mcc: String,
    pub mnc: String,
    pub rat: u8,
    pub sim_ready: bool,
    pub signal_dbm: Option<i16>,
    pub band: Option<u16>,
    pub arfcn: Option<u32>,
    pub dl_bw_khz: Option<u32>,
    pub ims_registered: bool,
    pub baseband_version: String,
    pub ipv4_addr: u32,
    pub netmask: u32,
    pub gateway: u32,
    pub dns: [u32; 2],
    pub mtu: u16,
    pub data_up: bool,
}

impl Default for QmiModemContext {
    fn default() -> Self {
        Self {
            operator_name: "OneiOS".to_owned(),
            mcc: "310".to_owned(),
            mnc: "410".to_owned(),
            rat: OB_CELL_RAT_NONE,
            sim_ready: false,
            signal_dbm: None,
            band: None,
            arfcn: None,
            dl_bw_khz: None,
            ims_registered: false,
            baseband_version: "ONEIOS-X80-1.0".to_owned(),
            ipv4_addr: 0xc0a8_4d02,
            netmask: 0xffff_ff00,
            gateway: 0xc0a8_4d01,
            dns: [0x0808_0808, 0x0101_0101],
            mtu: 1420,
            data_up: false,
        }
    }
}

/// Stateful virtual QMUX/QMI responder for `AppleBaseband` `qmux1`.
#[derive(Debug)]
pub struct QmiEmulator {
    next_client_id: u8,
    allocated_clients: BTreeSet<(u8, u8)>,
    bsp_activated_at: Option<Instant>,
    wds_connected: bool,
    wds_handle: u32,
    unknown_count: u64,
}

impl Default for QmiEmulator {
    fn default() -> Self {
        Self::new()
    }
}

impl QmiEmulator {
    pub fn new() -> Self {
        Self {
            next_client_id: 1,
            allocated_clients: BTreeSet::new(),
            bsp_activated_at: None,
            wds_connected: false,
            wds_handle: 1,
            unknown_count: 0,
        }
    }

    pub fn unknown_count(&self) -> u64 {
        self.unknown_count
    }

    pub fn is_bsp_ready(&self) -> bool {
        self.bsp_activated_at.is_some_and(|at| at.elapsed() >= BSP_SETTLE_DELAY)
    }

    #[cfg(test)]
    pub(crate) fn set_bsp_activated_at(&mut self, at: Option<Instant>) {
        self.bsp_activated_at = at;
    }

    fn alloc_client_id(&mut self, svc: u8) -> u8 {
        for _ in 0..254 {
            let cid = self.next_client_id;
            self.next_client_id = if self.next_client_id >= 254 { 1 } else { self.next_client_id + 1 };
            if self.allocated_clients.insert((svc, cid)) {
                return cid;
            }
        }
        1
    }

    /// Parses one QMUX request frame and produces the corresponding QMUX response frame, or `None` if malformed.
    pub fn handle_qmux_frame(&mut self, ctx: &QmiModemContext, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 6 || frame[0] != QMUX_IF_TYPE {
            return None;
        }
        let qmux_len = usize::from(u16::from_le_bytes([frame[1], frame[2]]));
        if qmux_len + 1 != frame.len() {
            return None;
        }
        let _ctrl_flags = frame[3];
        let svc_type = frame[4];
        let client_id = frame[5];
        let sdu = &frame[6..];

        let (txn_id, msg_id, req_tlvs) = if svc_type == QMI_SVC_CTL {
            if sdu.len() < 6 {
                return None;
            }
            let txn = u16::from(sdu[1]);
            let msg_id = u16::from_le_bytes([sdu[2], sdu[3]]);
            let msg_len = usize::from(u16::from_le_bytes([sdu[4], sdu[5]]));
            if 6 + msg_len > sdu.len() {
                return None;
            }
            (txn, msg_id, &sdu[6..6 + msg_len])
        } else {
            if sdu.len() < 7 {
                return None;
            }
            let txn = u16::from_le_bytes([sdu[1], sdu[2]]);
            let msg_id = u16::from_le_bytes([sdu[3], sdu[4]]);
            let msg_len = usize::from(u16::from_le_bytes([sdu[5], sdu[6]]));
            if 7 + msg_len > sdu.len() {
                return None;
            }
            (txn, msg_id, &sdu[7..7 + msg_len])
        };

        let resp_tlvs = match svc_type {
            QMI_SVC_CTL => self.handle_ctl(msg_id, req_tlvs),
            QMI_SVC_DMS => self.handle_dms(ctx, msg_id),
            QMI_SVC_UIM => self.handle_uim(ctx, msg_id, req_tlvs),
            QMI_SVC_NAS => self.handle_nas(ctx, msg_id),
            QMI_SVC_WDS => self.handle_wds(ctx, msg_id),
            QMI_SVC_WMS | QMI_SVC_VOICE => ok_tlvs(),
            QMI_SVC_IMSA => self.handle_imsa(ctx, msg_id),
            QMI_SVC_APPLE_BSP => self.handle_bsp(msg_id),
            _ => {
                self.record_unknown(svc_type, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        };

        Some(encode_qmux_response(svc_type, client_id, txn_id, msg_id, &resp_tlvs))
    }

    fn record_unknown(&mut self, svc_type: u8, msg_id: u16) {
        self.unknown_count = self.unknown_count.saturating_add(1);
        onebridges::log::log(
            onebridges::log::Level::Debug,
            &format!("cell: qmi_emu: unknown svc=0x{svc_type:02x} msg=0x{msg_id:04x}"),
        );
    }

    fn handle_ctl(&mut self, msg_id: u16, req_tlvs: &[u8]) -> Vec<u8> {
        let mut out = ok_tlvs();
        match msg_id {
            QMI_CTL_GET_VERSION_INFO => {
                let svcs: [(u8, u16, u16); 8] = [
                    (QMI_SVC_WDS, 1, 67),
                    (QMI_SVC_DMS, 1, 65),
                    (QMI_SVC_NAS, 1, 88),
                    (QMI_SVC_WMS, 1, 20),
                    (QMI_SVC_VOICE, 2, 70),
                    (QMI_SVC_UIM, 1, 60),
                    (QMI_SVC_IMSA, 1, 15),
                    (QMI_SVC_APPLE_BSP, 1, 0),
                ];
                let mut v = Vec::with_capacity(1 + svcs.len() * 5);
                v.push(svcs.len() as u8);
                for (svc, maj, min) in svcs {
                    v.push(svc);
                    v.extend_from_slice(&maj.to_le_bytes());
                    v.extend_from_slice(&min.to_le_bytes());
                }
                push_tlv(&mut out, 0x01, &v);
                out
            }
            QMI_CTL_GET_CLIENT_ID => {
                let target_svc = find_tlv(req_tlvs, 0x01).and_then(|v| v.first().copied()).unwrap_or(QMI_SVC_DMS);
                let cid = self.alloc_client_id(target_svc);
                push_tlv(&mut out, 0x01, &[target_svc, cid]);
                out
            }
            QMI_CTL_RELEASE_CLIENT_ID => {
                if let Some(pair) = find_tlv(req_tlvs, 0x01).filter(|v| v.len() >= 2) {
                    self.allocated_clients.remove(&(pair[0], pair[1]));
                    push_tlv(&mut out, 0x01, &[pair[0], pair[1]]);
                }
                out
            }
            QMI_CTL_SYNC => out,
            _ => {
                self.record_unknown(QMI_SVC_CTL, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        }
    }

    fn handle_dms(&mut self, ctx: &QmiModemContext, msg_id: u16) -> Vec<u8> {
        let mut out = ok_tlvs();
        match msg_id {
            QMI_DMS_GET_CAP => {
                let mut cap = Vec::with_capacity(13);
                cap.extend_from_slice(&150_000_000u32.to_le_bytes());
                cap.extend_from_slice(&1_000_000_000u32.to_le_bytes());
                cap.push(2); // packet data
                cap.push(1); // SIM supported
                cap.push(2); // radio_if_list len
                cap.push(8); // LTE
                cap.push(12); // NR5G
                push_tlv(&mut out, 0x01, &cap);
                out
            }
            QMI_DMS_GET_DEVICE_MFR => {
                push_tlv(&mut out, 0x01, b"Qualcomm");
                out
            }
            QMI_DMS_GET_DEVICE_MODEL_ID => {
                push_tlv(&mut out, 0x01, b"mav25");
                out
            }
            QMI_DMS_GET_DEVICE_REV_ID => {
                let rev = if ctx.baseband_version.is_empty() { "ONEIOS-X80-1.0" } else { &ctx.baseband_version };
                push_tlv(&mut out, 0x01, rev.as_bytes());
                out
            }
            QMI_DMS_GET_OPERATING_MODE => {
                push_tlv(&mut out, 0x01, &[0u8]); // 0 = Online
                out
            }
            QMI_DMS_SET_EVENT_REPORT | QMI_DMS_INDICATION_REGISTER => out,
            _ => {
                self.record_unknown(QMI_SVC_DMS, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        }
    }

    fn handle_uim(&mut self, ctx: &QmiModemContext, msg_id: u16, req_tlvs: &[u8]) -> Vec<u8> {
        let mut out = ok_tlvs();
        match msg_id {
            QMI_UIM_GET_CARD_STATUS => {
                let mut st = Vec::with_capacity(64);
                let pri_idx: u16 = if ctx.sim_ready { 0 } else { 0xffff };
                st.extend_from_slice(&pri_idx.to_le_bytes()); // index_gw_pri
                st.extend_from_slice(&0xffffu16.to_le_bytes()); // index_1x_pri
                st.extend_from_slice(&0xffffu16.to_le_bytes()); // index_gw_sec
                st.extend_from_slice(&0xffffu16.to_le_bytes()); // index_1x_sec
                st.push(1); // num_slots
                st.push(u8::from(ctx.sim_ready)); // card_state: 1=Present, 0=Absent
                st.push(3); // upin_state: Disabled
                st.push(3); // upin_retries
                st.push(10); // upuk_retries
                st.push(0); // error_code
                if ctx.sim_ready {
                    st.push(1); // num_apps
                    st.push(2); // app_type: USIM
                    st.push(5); // app_state: Ready
                    st.push(0); // perso_state
                    st.push(0); // perso_feature
                    st.push(0); // perso_retries
                    st.push(0); // perso_unblock_retries
                    let usim_aid = [0xa0u8, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
                    st.push(usim_aid.len() as u8);
                    st.extend_from_slice(&usim_aid);
                    st.push(0); // upin_replaced
                    st.extend_from_slice(&[3, 3, 10]); // pin1: disabled, retries, puk_retries
                    st.extend_from_slice(&[3, 3, 10]); // pin2: disabled, retries, puk_retries
                } else {
                    st.push(0); // num_apps
                }
                push_tlv(&mut out, 0x10, &st);
                out
            }
            QMI_UIM_GET_SLOTS_STATUS => {
                let card_state = if ctx.sim_ready { 2u8 } else { 1u8 };
                // Physical slot status without any ICCID bytes (iccid_len = 0).
                push_tlv(&mut out, 0x10, &[1, card_state, 2, 1, 0]);
                out
            }
            QMI_UIM_READ_TRANSPARENT => {
                let file_id =
                    find_tlv(req_tlvs, 0x02).filter(|v| v.len() >= 2).map_or(0, |v| u16::from_le_bytes([v[0], v[1]]));
                push_tlv(&mut out, 0x10, &[0x90, 0x00]); // card_result: SW1/SW2 OK
                let content: Vec<u8> = match file_id {
                    0x6fad => {
                        let mnc_len = if ctx.mnc.trim().len() == 2 { 2u8 } else { 3u8 };
                        vec![0x00, 0x00, 0x00, mnc_len]
                    }
                    0x6f46 => {
                        let mut spn = vec![0xffu8; 17];
                        spn[0] = 0x00;
                        let name = ctx.operator_name.as_bytes();
                        let take = name.len().min(16);
                        spn[1..1 + take].copy_from_slice(&name[..take]);
                        spn
                    }
                    // Sanitized placeholder for EF_ICCID (zero real PII).
                    0x2fe2 => vec![0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                    _ => vec![0xff, 0xff, 0xff, 0xff],
                };
                let mut read_res = Vec::with_capacity(2 + content.len());
                read_res.extend_from_slice(&(content.len() as u16).to_le_bytes());
                read_res.extend_from_slice(&content);
                push_tlv(&mut out, 0x11, &read_res);
                out
            }
            _ => {
                self.record_unknown(QMI_SVC_UIM, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        }
    }

    fn handle_nas(&mut self, ctx: &QmiModemContext, msg_id: u16) -> Vec<u8> {
        let mut out = ok_tlvs();
        let registered = self.is_bsp_ready() && ctx.sim_ready && ctx.rat != OB_CELL_RAT_NONE;
        match msg_id {
            QMI_NAS_INDICATION_REGISTER => out,
            QMI_NAS_GET_SERVING_SYSTEM => {
                let mut srv = Vec::with_capacity(7);
                if registered {
                    srv.extend_from_slice(&[1, 1, 1, 1, 1, qmi_radio_if_from_rat(ctx.rat)]);
                } else {
                    srv.extend_from_slice(&[0, 2, 2, 0, 0]);
                }
                push_tlv(&mut out, 0x01, &srv);
                if registered {
                    push_tlv(&mut out, 0x12, &encode_plmn_tlv(&ctx.mcc, &ctx.mnc, &ctx.operator_name));
                }
                out
            }
            QMI_NAS_GET_HOME_NETWORK => {
                push_tlv(&mut out, 0x01, &encode_plmn_tlv(&ctx.mcc, &ctx.mnc, &ctx.operator_name));
                out
            }
            QMI_NAS_GET_SYS_INFO => {
                // Intentionally omit TLV 0x26 (1-byte raw modem TLV crashes CommCenter) and withhold registered
                // status until >= 500 ms after Apple BSP 0xe2/0xb00c activation.
                let srv_status = if registered { 2u8 } else { 0u8 };
                let srv_status_val = [srv_status, srv_status, u8::from(registered)];
                if ctx.rat == OB_CELL_RAT_5G_NR {
                    push_tlv(&mut out, 0x40, &srv_status_val); // nr5g_srv_status_info
                    push_tlv(&mut out, 0x41, &encode_sys_info_body(registered, &ctx.mcc, &ctx.mnc));
                } else {
                    push_tlv(&mut out, 0x18, &srv_status_val); // lte_srv_status_info
                    push_tlv(&mut out, 0x19, &encode_sys_info_body(registered, &ctx.mcc, &ctx.mnc));
                }
                out
            }
            QMI_NAS_GET_SIG_INFO => {
                if let Some(dbm) = ctx.signal_dbm {
                    if ctx.rat == OB_CELL_RAT_5G_NR {
                        let mut nr = Vec::with_capacity(4);
                        nr.extend_from_slice(&dbm.to_le_bytes());
                        nr.extend_from_slice(&150i16.to_le_bytes()); // 15.0 dB
                        push_tlv(&mut out, 0x17, &nr);
                    } else {
                        let mut lte = Vec::with_capacity(6);
                        lte.push((-65i8) as u8);
                        lte.push((-10i8) as u8);
                        lte.extend_from_slice(&dbm.to_le_bytes());
                        lte.extend_from_slice(&150i16.to_le_bytes());
                        push_tlv(&mut out, 0x14, &lte);
                    }
                }
                out
            }
            QMI_NAS_GET_RF_BAND_INFO => {
                if let Some(band) = ctx.band {
                    let radio_if = qmi_radio_if_from_rat(ctx.rat);
                    let arfcn = ctx.arfcn.unwrap_or(0);
                    let mut std_list = Vec::with_capacity(6);
                    std_list.push(1);
                    std_list.push(radio_if);
                    std_list.extend_from_slice(&band.to_le_bytes());
                    std_list.extend_from_slice(&(arfcn as u16).to_le_bytes());
                    push_tlv(&mut out, 0x01, &std_list);

                    let mut ext_list = Vec::with_capacity(8);
                    ext_list.push(1);
                    ext_list.push(radio_if);
                    ext_list.extend_from_slice(&band.to_le_bytes());
                    ext_list.extend_from_slice(&arfcn.to_le_bytes());
                    push_tlv(&mut out, 0x12, &ext_list);

                    if let Some(bw_khz) = ctx.dl_bw_khz {
                        let mut bw_list = Vec::with_capacity(6);
                        bw_list.push(1);
                        bw_list.push(radio_if);
                        bw_list.extend_from_slice(&bw_khz.to_le_bytes());
                        push_tlv(&mut out, 0x11, &bw_list);
                    }
                }
                out
            }
            _ => {
                self.record_unknown(QMI_SVC_NAS, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        }
    }

    fn handle_wds(&mut self, ctx: &QmiModemContext, msg_id: u16) -> Vec<u8> {
        let mut out = ok_tlvs();
        match msg_id {
            QMI_WDS_START_NETWORK_INTERFACE => {
                self.wds_connected = true;
                self.wds_handle = 1;
                push_tlv(&mut out, 0x01, &self.wds_handle.to_le_bytes());
                out
            }
            QMI_WDS_STOP_NETWORK_INTERFACE => {
                self.wds_connected = false;
                out
            }
            QMI_WDS_GET_PKT_SRVC_STATUS => {
                let status = if ctx.data_up || self.wds_connected { 2u8 } else { 1u8 };
                push_tlv(&mut out, 0x01, &[status, 0]);
                out
            }
            QMI_WDS_GET_RUNTIME_SETTINGS => {
                push_tlv(&mut out, 0x1b, &[4u8]); // IPv4 family
                push_tlv(&mut out, 0x1e, &ctx.ipv4_addr.to_le_bytes());
                push_tlv(&mut out, 0x21, &ctx.netmask.to_le_bytes());
                push_tlv(&mut out, 0x20, &ctx.gateway.to_le_bytes());
                if ctx.dns[0] != 0 {
                    push_tlv(&mut out, 0x15, &ctx.dns[0].to_le_bytes());
                }
                if ctx.dns[1] != 0 {
                    push_tlv(&mut out, 0x16, &ctx.dns[1].to_le_bytes());
                }
                if ctx.mtu != 0 {
                    push_tlv(&mut out, 0x29, &u32::from(ctx.mtu).to_le_bytes());
                }
                out
            }
            QMI_WDS_SET_CLIENT_IP_FAMILY_PREF | QMI_WDS_BIND_MUX_DATA_PORT => out,
            _ => {
                self.record_unknown(QMI_SVC_WDS, msg_id);
                err_tlvs(QMI_ERR_OP_NOT_SUPPORTED)
            }
        }
    }

    fn handle_imsa(&self, ctx: &QmiModemContext, msg_id: u16) -> Vec<u8> {
        let mut out = ok_tlvs();
        if msg_id == QMI_IMSA_GET_IMS_REG_STATUS {
            push_tlv(&mut out, 0x10, &[u8::from(ctx.ims_registered)]);
            push_tlv(&mut out, 0x12, &[if ctx.ims_registered { 2u8 } else { 0u8 }]);
        }
        out
    }

    fn handle_bsp(&mut self, msg_id: u16) -> Vec<u8> {
        if msg_id == QMI_BSP_ACTIVATE {
            self.bsp_activated_at = Some(Instant::now());
        }
        ok_tlvs()
    }
}

fn ok_tlvs() -> Vec<u8> {
    let mut out = Vec::new();
    let mut val = [0u8; 4];
    val[0..2].copy_from_slice(&QMI_RESULT_SUCCESS.to_le_bytes());
    val[2..4].copy_from_slice(&QMI_ERR_NONE.to_le_bytes());
    push_tlv(&mut out, 0x02, &val);
    out
}

fn err_tlvs(err: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let mut val = [0u8; 4];
    val[0..2].copy_from_slice(&QMI_RESULT_FAILURE.to_le_bytes());
    val[2..4].copy_from_slice(&err.to_le_bytes());
    push_tlv(&mut out, 0x02, &val);
    out
}

fn push_tlv(out: &mut Vec<u8>, ty: u8, val: &[u8]) {
    out.push(ty);
    out.extend_from_slice(&(val.len() as u16).to_le_bytes());
    out.extend_from_slice(val);
}

fn find_tlv(mut buf: &[u8], target: u8) -> Option<&[u8]> {
    while buf.len() >= 3 {
        let ty = buf[0];
        let len = usize::from(u16::from_le_bytes([buf[1], buf[2]]));
        if 3 + len > buf.len() {
            return None;
        }
        if ty == target {
            return Some(&buf[3..3 + len]);
        }
        buf = &buf[3 + len..];
    }
    None
}

fn encode_qmux_response(svc_type: u8, client_id: u8, txn_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
    let sdu_hdr_len = if svc_type == QMI_SVC_CTL { 6 } else { 7 };
    let total_len = 6 + sdu_hdr_len + tlvs.len();
    let mut out = Vec::with_capacity(total_len);
    out.push(QMUX_IF_TYPE);
    out.extend_from_slice(&((total_len - 1) as u16).to_le_bytes());
    out.push(QMUX_CTRL_FLAGS_DEFAULT);
    out.push(svc_type);
    out.push(client_id);
    if svc_type == QMI_SVC_CTL {
        out.push(QMI_CTL_FLAG_RESPONSE);
        out.push(txn_id as u8);
    } else {
        out.push(QMI_SVC_FLAG_RESPONSE);
        out.extend_from_slice(&txn_id.to_le_bytes());
    }
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(tlvs);
    out
}

fn qmi_radio_if_from_rat(rat: u8) -> u8 {
    match rat {
        OB_CELL_RAT_GSM | OB_CELL_RAT_EDGE => 4,
        OB_CELL_RAT_3G => 5,
        OB_CELL_RAT_LTE | OB_CELL_RAT_LTE_CA => 8,
        OB_CELL_RAT_5G_NR => 12,
        OB_CELL_RAT_IWLAN => 10,
        _ => 0,
    }
}

fn encode_plmn_tlv(mcc: &str, mnc: &str, op_name: &str) -> Vec<u8> {
    let mcc_num = mcc.trim().parse::<u16>().unwrap_or(0);
    let mnc_num = mnc.trim().parse::<u16>().unwrap_or(0);
    let name = op_name.as_bytes();
    let take = name.len().min(u8::MAX as usize);
    let mut out = Vec::with_capacity(5 + take);
    out.extend_from_slice(&mcc_num.to_le_bytes());
    out.extend_from_slice(&mnc_num.to_le_bytes());
    out.push(take as u8);
    out.extend_from_slice(&name[..take]);
    out
}

fn encode_sys_info_body(registered: bool, mcc: &str, mnc: &str) -> Vec<u8> {
    // Non-identifying sys_info body: lac_valid=0, cell_id_valid=0, tac_valid=0 (zero tower IDs).
    let mut out = Vec::with_capacity(28);
    out.push(u8::from(registered)); // srv_domain_valid
    out.push(if registered { 3 } else { 0 }); // CS+PS
    out.push(u8::from(registered)); // srv_cap_valid
    out.push(if registered { 3 } else { 0 });
    out.push(u8::from(registered)); // roam_status_valid
    out.push(0); // Home
    out.push(0); // forbidden_sys_valid
    out.push(0);
    out.push(0); // lac_valid = 0
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(0); // cell_id_valid = 0
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(0); // reg_reject_valid
    out.push(0);
    out.push(0);
    out.push(u8::from(registered)); // network_id_valid
    let mut mcc_buf = [0u8; 3];
    for (dst, b) in mcc_buf.iter_mut().zip(mcc.trim().bytes()) {
        *dst = b;
    }
    let mut mnc_buf = [0u8; 3];
    for (dst, b) in mnc_buf.iter_mut().zip(mnc.trim().bytes()) {
        *dst = b;
    }
    out.extend_from_slice(&mcc_buf);
    out.extend_from_slice(&mnc_buf);
    out.push(0); // tac_valid = 0
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_qmux_req(svc: u8, client_id: u8, txn_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
        let sdu_hdr = if svc == QMI_SVC_CTL { 6 } else { 7 };
        let total = 6 + sdu_hdr + tlvs.len();
        let mut out = Vec::with_capacity(total);
        out.push(QMUX_IF_TYPE);
        out.extend_from_slice(&((total - 1) as u16).to_le_bytes());
        out.push(QMUX_CTRL_FLAGS_DEFAULT);
        out.push(svc);
        out.push(client_id);
        if svc == QMI_SVC_CTL {
            out.push(0x00);
            out.push(txn_id as u8);
        } else {
            out.push(0x00);
            out.extend_from_slice(&txn_id.to_le_bytes());
        }
        out.extend_from_slice(&msg_id.to_le_bytes());
        out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
        out.extend_from_slice(tlvs);
        out
    }

    fn resp_tlvs(resp: &[u8], expected_svc: u8) -> &[u8] {
        assert_eq!(resp[0], QMUX_IF_TYPE);
        assert_eq!(usize::from(u16::from_le_bytes([resp[1], resp[2]])) + 1, resp.len());
        assert_eq!(resp[3], QMUX_CTRL_FLAGS_DEFAULT);
        assert_eq!(resp[4], expected_svc);
        let hdr = if expected_svc == QMI_SVC_CTL { 6 + 6 } else { 6 + 7 };
        &resp[hdr..]
    }

    fn assert_result(tlvs: &[u8], want_res: u16, want_err: u16) {
        let r = find_tlv(tlvs, 0x02).expect("TLV 0x02 result");
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), want_res);
        assert_eq!(u16::from_le_bytes([r[2], r[3]]), want_err);
    }

    #[test]
    fn ctl_client_id_lifecycle_and_dms_mav25() {
        let mut emu = QmiEmulator::new();
        let ctx = QmiModemContext { baseband_version: "S938BXXU1TEST".into(), ..Default::default() };

        // CTL GET_CLIENT_ID for NAS (0x03)
        let mut req_tlvs = Vec::new();
        push_tlv(&mut req_tlvs, 0x01, &[QMI_SVC_NAS]);
        let req = build_qmux_req(QMI_SVC_CTL, 0, 1, QMI_CTL_GET_CLIENT_ID, &req_tlvs);
        let resp = emu.handle_qmux_frame(&ctx, &req).unwrap();
        let tlvs = resp_tlvs(&resp, QMI_SVC_CTL);
        assert_result(tlvs, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        let cid_pair = find_tlv(tlvs, 0x01).unwrap();
        assert_eq!(cid_pair, &[QMI_SVC_NAS, 1]);

        // DMS GET_DEVICE_MODEL_ID -> "mav25", GET_DEVICE_MFR -> "Qualcomm", GET_DEVICE_REV_ID -> ctx.baseband_version
        let model_req = build_qmux_req(QMI_SVC_DMS, 1, 10, QMI_DMS_GET_DEVICE_MODEL_ID, &[]);
        let model_resp = emu.handle_qmux_frame(&ctx, &model_req).unwrap();
        let model_tlvs = resp_tlvs(&model_resp, QMI_SVC_DMS);
        assert_result(model_tlvs, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        assert_eq!(find_tlv(model_tlvs, 0x01), Some(&b"mav25"[..]));

        let rev_req = build_qmux_req(QMI_SVC_DMS, 1, 11, QMI_DMS_GET_DEVICE_REV_ID, &[]);
        let rev_resp = emu.handle_qmux_frame(&ctx, &rev_req).unwrap();
        assert_eq!(find_tlv(resp_tlvs(&rev_resp, QMI_SVC_DMS), 0x01), Some(b"S938BXXU1TEST".as_slice()));

        let mode_req = build_qmux_req(QMI_SVC_DMS, 1, 12, QMI_DMS_GET_OPERATING_MODE, &[]);
        let mode_resp = emu.handle_qmux_frame(&ctx, &mode_req).unwrap();
        assert_eq!(find_tlv(resp_tlvs(&mode_resp, QMI_SVC_DMS), 0x01), Some(&[0u8][..]));
    }

    #[test]
    fn bsp_activation_gates_nas_sys_info_and_omits_tlv_0x26() {
        let mut emu = QmiEmulator::new();
        let ctx = QmiModemContext {
            rat: OB_CELL_RAT_5G_NR,
            sim_ready: true,
            mcc: "310".into(),
            mnc: "260".into(),
            ..Default::default()
        };

        // 1. Before BSP 0xe2/0xb00c: NAS GET_SYS_INFO must report NO_SRV (0) so CommCenter does not latch kEmergencyOnly.
        let sys_req = build_qmux_req(QMI_SVC_NAS, 1, 1, QMI_NAS_GET_SYS_INFO, &[]);
        let r0 = emu.handle_qmux_frame(&ctx, &sys_req).unwrap();
        let t0 = resp_tlvs(&r0, QMI_SVC_NAS);
        assert_result(t0, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        assert!(find_tlv(t0, 0x26).is_none(), "invalid 1-byte TLV 0x26 must never be emitted");
        assert_eq!(find_tlv(t0, 0x40).unwrap()[0], 0);

        // 2. Immediately after BSP 0xe2/0xb00c (< 500 ms): still gated to NO_SRV.
        let bsp_req = build_qmux_req(QMI_SVC_APPLE_BSP, 1, 2, QMI_BSP_ACTIVATE, &[]);
        let bsp_resp = emu.handle_qmux_frame(&ctx, &bsp_req).unwrap();
        assert_result(resp_tlvs(&bsp_resp, QMI_SVC_APPLE_BSP), QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        let r1 = emu.handle_qmux_frame(&ctx, &sys_req).unwrap();
        assert_eq!(find_tlv(resp_tlvs(&r1, QMI_SVC_NAS), 0x40).unwrap()[0], 0);

        // 3. >= 500 ms after BSP activation: registered full service (2), still no TLV 0x26.
        emu.set_bsp_activated_at(Some(Instant::now() - Duration::from_millis(600)));
        let r2 = emu.handle_qmux_frame(&ctx, &sys_req).unwrap();
        let t2 = resp_tlvs(&r2, QMI_SVC_NAS);
        assert!(find_tlv(t2, 0x26).is_none());
        assert_eq!(find_tlv(t2, 0x40).unwrap()[0], 2);
        assert_eq!(find_tlv(t2, 0x41).unwrap()[0], 1); // srv_domain_valid = 1
    }

    #[test]
    fn wds_runtime_settings_and_uim_card_status_and_unknown_msg() {
        let mut emu = QmiEmulator::new();
        let ctx = QmiModemContext {
            sim_ready: true,
            ims_registered: true,
            ipv4_addr: 0x0a78_0721, // 10.120.7.33
            netmask: 0xffff_fffc,   // 255.255.255.252
            gateway: 0x0a78_0722,   // 10.120.7.34
            dns: [0x0808_0808, 0x0808_0404],
            mtu: 1436,
            data_up: true,
            ..Default::default()
        };

        // WDS START_NETWORK_INTERFACE -> pkt_data_handle = 1
        let start_req = build_qmux_req(QMI_SVC_WDS, 2, 1, QMI_WDS_START_NETWORK_INTERFACE, &[]);
        let start_resp = emu.handle_qmux_frame(&ctx, &start_req).unwrap();
        let start_tlvs = resp_tlvs(&start_resp, QMI_SVC_WDS);
        assert_result(start_tlvs, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        assert_eq!(find_tlv(start_tlvs, 0x01), Some(&1u32.to_le_bytes()[..]));

        // WDS GET_RUNTIME_SETTINGS
        let rt_req = build_qmux_req(QMI_SVC_WDS, 2, 2, QMI_WDS_GET_RUNTIME_SETTINGS, &[]);
        let rt_resp = emu.handle_qmux_frame(&ctx, &rt_req).unwrap();
        let rt_tlvs = resp_tlvs(&rt_resp, QMI_SVC_WDS);
        assert_result(rt_tlvs, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        assert_eq!(find_tlv(rt_tlvs, 0x1e), Some(&0x0a78_0721u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rt_tlvs, 0x21), Some(&0xffff_fffcu32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rt_tlvs, 0x20), Some(&0x0a78_0722u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rt_tlvs, 0x15), Some(&0x0808_0808u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rt_tlvs, 0x16), Some(&0x0808_0404u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rt_tlvs, 0x29), Some(&1436u32.to_le_bytes()[..]));

        // UIM GET_CARD_STATUS -> Present + 1 USIM Ready app
        let uim_req = build_qmux_req(QMI_SVC_UIM, 3, 3, QMI_UIM_GET_CARD_STATUS, &[]);
        let uim_resp = emu.handle_qmux_frame(&ctx, &uim_req).unwrap();
        let uim_tlvs = resp_tlvs(&uim_resp, QMI_SVC_UIM);
        assert_result(uim_tlvs, QMI_RESULT_SUCCESS, QMI_ERR_NONE);
        let card = find_tlv(uim_tlvs, 0x10).unwrap();
        assert_eq!(u16::from_le_bytes([card[0], card[1]]), 0); // gw_pri = 0
        assert_eq!(card[8], 1); // num_slots = 1
        assert_eq!(card[9], 1); // card_state = Present
        assert_eq!(card[14], 1); // num_apps = 1
        assert_eq!(card[15], 2); // USIM
        assert_eq!(card[16], 5); // Ready

        // IMSA GET_IMS_REG_STATUS -> registered
        let imsa_req = build_qmux_req(QMI_SVC_IMSA, 4, 4, QMI_IMSA_GET_IMS_REG_STATUS, &[]);
        let imsa_resp = emu.handle_qmux_frame(&ctx, &imsa_req).unwrap();
        assert_eq!(find_tlv(resp_tlvs(&imsa_resp, QMI_SVC_IMSA), 0x10), Some(&[1u8][..]));

        // Unknown service/msg returns OP_NOT_SUPPORTED (0x005e) and increments unknown_count cleanly.
        let unk_req = build_qmux_req(0x77, 1, 5, 0x1234, &[]);
        let unk_resp = emu.handle_qmux_frame(&ctx, &unk_req).unwrap();
        assert_result(resp_tlvs(&unk_resp, 0x77), QMI_RESULT_FAILURE, QMI_ERR_OP_NOT_SUPPORTED);
        assert_eq!(emu.unknown_count(), 1);
    }
}
