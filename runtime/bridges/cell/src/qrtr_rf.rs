// SPDX-License-Identifier: MIT
//! Strictly read-only Qualcomm `AF_QIPCRTR` (`QMI_NAS`, service `3`) RF telemetry sidecar for Snapdragon X80.
//!
//! Queries non-identifying RF link metrics (`GET_SIG_INFO` `0x004f`, `GET_RF_BAND_INFO` `0x0031`,
//! `GET_LTE_CPHY_CA_INFO` `0x00ac`) over QRTR datagram sockets and merges them into [`CellRfSnapshot`].
//!
//! Privacy & safety invariants:
//! - Strictly read-only: NEVER sends mutating QMI requests (operating mode, system selection, NV writes, etc.).
//! - Zero PII: NEVER keeps or logs cell tower IDs (`ci`, `nci`, `pci`, `tac`, `lac`), IMSI, ICCID, IMEI, or P-CSCF IPs.
//! - Best-effort silent fallback: unavailable QRTR, timeouts, or non-zero QMI `Result` TLVs return cleanly.

use crate::iradio::CellRfIdentity;
use crate::state::{
    CellRfSnapshot, OB_CELL_RF_FLAG_CA_ACTIVE, OB_CELL_RF_FLAG_NR_NSA, OB_CELL_RF_FLAG_NR_SA, OB_CELL_RF_INT16_UNAVAIL,
};
use std::io;
use std::time::{Duration, Instant};

/// Linux `AF_QIPCRTR` (`include/linux/socket.h`).
pub const AF_QIPCRTR: i32 = 42;
pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;

/// QMI service ID for Network Access Service (`QMI_NAS`).
pub const QMI_SVC_NAS: u32 = 3;

/// Read-only `QMI_NAS` message IDs.
pub const QMI_NAS_GET_RF_BAND_INFO_REQ_MSG: u16 = 0x0031;
pub const QMI_NAS_GET_SIG_INFO_REQ_MSG: u16 = 0x004f;
pub const QMI_NAS_GET_LTE_CPHY_CA_INFO_REQ_MSG: u16 = 0x00ac;

const QMI_FLAG_REQUEST: u8 = 0x00;
const QMI_FLAG_RESPONSE: u8 = 0x02;
const QMI_HEADER_LEN: usize = 7;

const QMI_TLV_RESULT: u8 = 0x02;

const QMI_RADIO_IF_LTE: u8 = 8;
const QMI_RADIO_IF_NR5G: u8 = 12;

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(120);

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SockaddrQrtr {
    family: u16,
    node: u32,
    port: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrServer {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

/// Builds a 20-byte `qrtr_ctrl_pkt` (`cmd`, `service`, `instance`, `node=0`, `port=0`) in little-endian order.
pub fn build_ctrl_packet(cmd: u32, service: u32, instance: u32) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..4].copy_from_slice(&cmd.to_le_bytes());
    b[4..8].copy_from_slice(&service.to_le_bytes());
    b[8..12].copy_from_slice(&instance.to_le_bytes());
    b
}

/// Parses a QRTR control packet: `Some(Some(server))` for `NEW_SERVER`, `Some(None)` for terminator, `None` otherwise.
pub fn parse_ctrl_server(pkt: &[u8]) -> Option<Option<QrtrServer>> {
    if pkt.len() < 20 {
        return None;
    }
    let w = |off: usize| u32::from_le_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
    if w(0) != QRTR_TYPE_NEW_SERVER {
        return None;
    }
    let s = QrtrServer { service: w(4), instance: w(8), node: w(12), port: w(16) };
    Some((s != QrtrServer::default()).then_some(s))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct QrtrSocket {
    fd: std::os::fd::OwnedFd,
    node: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl QrtrSocket {
    fn open() -> io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: plain socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0); fd is wrapped in OwnedFd immediately.
        let raw = unsafe { libc::socket(AF_QIPCRTR, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created descriptor owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut addr = SockaddrQrtr::default();
        let mut len = std::mem::size_of::<SockaddrQrtr>() as libc::socklen_t;
        // SAFETY: `addr` is a valid `SockaddrQrtr` buffer of `len` bytes.
        if unsafe { libc::getsockname(fd.as_raw_fd(), (&mut addr as *mut SockaddrQrtr).cast(), &mut len) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, node: addr.node })
    }

    fn send(&self, node: u32, port: u32, data: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let addr = SockaddrQrtr { family: AF_QIPCRTR as u16, node, port };
        // SAFETY: `data` and `addr` remain valid for the duration of `sendto`.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                0,
                (&addr as *const SockaddrQrtr).cast(),
                std::mem::size_of::<SockaddrQrtr>() as libc::socklen_t,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn recv_timeout(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        use std::os::fd::AsRawFd;
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        loop {
            // SAFETY: `pfd` points to one valid `pollfd` entry.
            let ready = unsafe { libc::poll(&mut pfd, 1, ms) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if ready == 0 {
                return Ok(None);
            }
            break;
        }
        let mut addr = SockaddrQrtr::default();
        let mut alen = std::mem::size_of::<SockaddrQrtr>() as libc::socklen_t;
        // SAFETY: `buf` and `addr` are writable for their respective lengths.
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
                (&mut addr as *mut SockaddrQrtr).cast(),
                &mut alen,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(n as usize))
    }

    fn lookup_first(&self, service: u32, timeout: Duration) -> io::Result<Option<QrtrServer>> {
        self.send(self.node, QRTR_PORT_CTRL, &build_ctrl_packet(QRTR_TYPE_NEW_LOOKUP, service, 0))?;
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 256];
        let mut found = None;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(found);
            }
            let Some(n) = self.recv_timeout(&mut buf, left)? else {
                return Ok(found);
            };
            match parse_ctrl_server(&buf[..n]) {
                Some(Some(srv)) if srv.service == service && found.is_none() => found = Some(srv),
                Some(None) => return Ok(found),
                _ => {}
            }
        }
    }
}

/// Encodes a 7-byte QMI over QRTR request header (`flags=0`, `txn_id`, `msg_id`, `msg_len=tlvs.len()`).
pub fn encode_qmi_request(txn_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(QMI_HEADER_LEN + tlvs.len());
    out.push(QMI_FLAG_REQUEST);
    out.extend_from_slice(&txn_id.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(tlvs);
    out
}

/// Parsed QMI over QRTR response header + TLV payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiResponseView<'a> {
    pub txn_id: u16,
    pub msg_id: u16,
    pub tlvs: &'a [u8],
}

/// Validates a 7-byte QMI response packet and checks the optional QMI `Result` TLV (`0x02`).
/// Returns `None` for non-response frames (e.g. indications), truncated payloads, or non-zero QMI errors.
pub fn parse_qmi_response(
    pkt: &[u8],
    expected_txn: Option<u16>,
    expected_msg: Option<u16>,
) -> Option<QmiResponseView<'_>> {
    if pkt.len() < QMI_HEADER_LEN || pkt[0] != QMI_FLAG_RESPONSE {
        return None;
    }
    let txn_id = u16::from_le_bytes([pkt[1], pkt[2]]);
    let msg_id = u16::from_le_bytes([pkt[3], pkt[4]]);
    let msg_len = usize::from(u16::from_le_bytes([pkt[5], pkt[6]]));
    if QMI_HEADER_LEN + msg_len > pkt.len() {
        return None;
    }
    if expected_txn.is_some_and(|want| want != txn_id) {
        return None;
    }
    if expected_msg.is_some_and(|want| want != msg_id) {
        return None;
    }
    let tlvs = &pkt[QMI_HEADER_LEN..QMI_HEADER_LEN + msg_len];
    if let Some(res_val) = find_tlv(tlvs, QMI_TLV_RESULT) {
        if res_val.len() < 4 {
            return None;
        }
        let result = u16::from_le_bytes([res_val[0], res_val[1]]);
        if result != 0 {
            return None;
        }
    }
    Some(QmiResponseView { txn_id, msg_id, tlvs })
}

/// Iterates `(tlv_type, value)` pairs inside a QMI TLV buffer, stopping safely if truncated.
pub fn iter_tlvs(mut buf: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < 3 {
            buf = &[];
            return None;
        }
        let ty = buf[0];
        let len = usize::from(u16::from_le_bytes([buf[1], buf[2]]));
        if 3 + len > buf.len() {
            buf = &[];
            return None;
        }
        let val = &buf[3..3 + len];
        buf = &buf[3 + len..];
        Some((ty, val))
    })
}

fn find_tlv(buf: &[u8], target: u8) -> Option<&[u8]> {
    iter_tlvs(buf).find(|&(ty, _)| ty == target).map(|(_, v)| v)
}

/// RF telemetry decoded from read-only `QMI_NAS` responses (`serving_pci` is redacted in `Debug` to prevent logging).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct QrtrRfTelemetry {
    pub nr_ss_rsrp: Option<i16>,
    pub nr_ss_rsrq: Option<i16>,
    pub nr_ss_sinr: Option<i16>,
    pub lte_rsrp: Option<i16>,
    pub lte_rsrq: Option<i16>,
    pub lte_rssnr: Option<i16>,
    pub gsm_rssi: Option<i16>,
    pub wcdma_rscp: Option<i16>,
    pub band: Option<u16>,
    pub arfcn: Option<u32>,
    pub dl_bandwidth_khz: Option<u32>,
    pub serving_pci: Option<u32>,
    pub is_nr: bool,
    pub ca_active: bool,
    pub ca_count: u8,
}

impl std::fmt::Debug for QrtrRfTelemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrtrRfTelemetry")
            .field("nr_ss_rsrp", &self.nr_ss_rsrp)
            .field("nr_ss_rsrq", &self.nr_ss_rsrq)
            .field("nr_ss_sinr", &self.nr_ss_sinr)
            .field("lte_rsrp", &self.lte_rsrp)
            .field("lte_rsrq", &self.lte_rsrq)
            .field("lte_rssnr", &self.lte_rssnr)
            .field("gsm_rssi", &self.gsm_rssi)
            .field("wcdma_rscp", &self.wcdma_rscp)
            .field("band", &self.band)
            .field("arfcn", &self.arfcn)
            .field("dl_bandwidth_khz", &self.dl_bandwidth_khz)
            .field("has_pci", &self.serving_pci.is_some())
            .field("is_nr", &self.is_nr)
            .field("ca_active", &self.ca_active)
            .field("ca_count", &self.ca_count)
            .finish()
    }
}

impl QrtrRfTelemetry {
    pub fn has_any(&self) -> bool {
        self.nr_ss_rsrp.is_some()
            || self.nr_ss_rsrq.is_some()
            || self.nr_ss_sinr.is_some()
            || self.lte_rsrp.is_some()
            || self.lte_rsrq.is_some()
            || self.lte_rssnr.is_some()
            || self.gsm_rssi.is_some()
            || self.wcdma_rscp.is_some()
            || self.band.is_some()
            || self.arfcn.is_some()
            || self.dl_bandwidth_khz.is_some()
            || self.serving_pci.is_some()
            || self.ca_active
    }
}

fn valid_rsrp_i16(v: i16) -> Option<i16> {
    (-156..=-20).contains(&v).then_some(v)
}

fn valid_rsrq_i16(v: i16) -> Option<i16> {
    (-50..=-1).contains(&v).then_some(v)
}

fn valid_sinr_tenth_db(v: i16) -> Option<i16> {
    (-400..=600).contains(&v).then_some(v / 10)
}

/// Decodes `QMI_NAS_GET_SIG_INFO_RESP_MSG` (`0x004f`) TLV payload into `out`.
pub fn decode_sig_info_tlvs(tlvs: &[u8], out: &mut QrtrRfTelemetry) {
    for (ty, val) in iter_tlvs(tlvs) {
        match ty {
            // GSM RSSI: int8_t rssi
            0x11 if !val.is_empty() => {
                let rssi = i16::from(val[0] as i8);
                if (-140..=-20).contains(&rssi) {
                    out.gsm_rssi = Some(rssi);
                }
            }
            // WCDMA signal info: int8_t rssi, int16_t ecio
            0x12 if !val.is_empty() => {
                let rscp = i16::from(val[0] as i8);
                if (-140..=-20).contains(&rscp) {
                    out.wcdma_rscp = Some(rscp);
                }
            }
            // LTE signal info: int8_t rssi, int8_t rsrq, int16_t rsrp, int16_t snr (0.1 dB)
            0x14 if val.len() >= 6 => {
                let rsrq = i16::from(val[1] as i8);
                let rsrp = i16::from_le_bytes([val[2], val[3]]);
                let snr = i16::from_le_bytes([val[4], val[5]]);
                if let Some(v) = valid_rsrp_i16(rsrp) {
                    out.lte_rsrp = Some(v);
                }
                if let Some(v) = valid_rsrq_i16(rsrq) {
                    out.lte_rsrq = Some(v);
                }
                if let Some(v) = valid_sinr_tenth_db(snr) {
                    out.lte_rssnr = Some(v);
                }
            }
            // NR5G signal info: int16_t rsrp, int16_t snr (0.1 dB), optional int16_t rsrq
            0x17 if val.len() >= 4 => {
                let rsrp = i16::from_le_bytes([val[0], val[1]]);
                let snr = i16::from_le_bytes([val[2], val[3]]);
                if let Some(v) = valid_rsrp_i16(rsrp) {
                    out.nr_ss_rsrp = Some(v);
                }
                if let Some(v) = valid_sinr_tenth_db(snr) {
                    out.nr_ss_sinr = Some(v);
                }
                if val.len() >= 6 {
                    let rsrq = i16::from_le_bytes([val[4], val[5]]);
                    if let Some(v) = valid_rsrq_i16(rsrq) {
                        out.nr_ss_rsrq = Some(v);
                    }
                }
            }
            // Optional NR5G RSRQ TLV
            0x18 if val.len() >= 2 => {
                let rsrq = i16::from_le_bytes([val[0], val[1]]);
                if let Some(v) = valid_rsrq_i16(rsrq) {
                    out.nr_ss_rsrq = Some(v);
                }
            }
            _ => {}
        }
    }
}

fn map_qmi_band_to_3gpp(radio_if: u8, active_band: u16) -> Option<u16> {
    if active_band == 0 || active_band == u16::MAX {
        return None;
    }
    match radio_if {
        QMI_RADIO_IF_LTE => match active_band {
            1..=119 => Some(active_band),
            120..=163 => Some(active_band - 119), // E-UTRA bands 1..44
            165 => Some(46),
            166 => Some(47),
            167 => Some(48),
            168 => Some(65),
            169 => Some(66),
            170 => Some(70),
            171 => Some(71),
            _ => None,
        },
        QMI_RADIO_IF_NR5G => match active_band {
            1..=249 => Some(active_band),
            250 => Some(1),
            251 => Some(2),
            252 => Some(3),
            253 => Some(5),
            254 => Some(7),
            255 => Some(8),
            256 => Some(20),
            257 => Some(28),
            258 => Some(38),
            259 => Some(41),
            260 => Some(50),
            261 => Some(51),
            262 => Some(66),
            263 => Some(70),
            264 => Some(71),
            265 => Some(74),
            266 => Some(75),
            267 => Some(76),
            268 => Some(77),
            269 => Some(78),
            270 => Some(79),
            277 => Some(257),
            278 => Some(258),
            279 => Some(260),
            280 => Some(261),
            281 => Some(12),
            282 => Some(25),
            283 => Some(34),
            284 => Some(39),
            285 => Some(40),
            286 => Some(65),
            287 => Some(86),
            288 => Some(48),
            _ => None,
        },
        _ => None,
    }
}

fn map_qmi_bandwidth_khz(raw: u32) -> Option<u32> {
    if (1000..=1_000_000).contains(&raw) {
        return Some(raw);
    }
    match raw {
        0 => Some(1_400),
        1 => Some(3_000),
        2 => Some(5_000),
        3 => Some(10_000),
        4 => Some(15_000),
        5 => Some(20_000),
        6 => Some(40_000),
        7 => Some(80_000),
        8 => Some(100_000),
        9 => Some(200_000),
        10 => Some(400_000),
        _ => None,
    }
}

/// Decodes `QMI_NAS_GET_RF_BAND_INFO_RESP_MSG` (`0x0031`) TLV payload into `out`.
pub fn decode_rf_band_info_tlvs(tlvs: &[u8], out: &mut QrtrRfTelemetry) {
    let mut band_entries = 0u8;
    let mut ext_nr_chosen = false;
    let mut ext_lte_fallback: Option<(u16, u32)> = None;

    // Prefer extended 32-bit ARFCN TLV 0x12 when available (supports NR-ARFCN > 65535).
    if let Some(val) = find_tlv(tlvs, 0x12) {
        if !val.is_empty() {
            let count = usize::from(val[0]).min((val.len() - 1) / 7);
            band_entries = band_entries.max(count as u8);
            for idx in 0..count {
                let off = 1 + idx * 7;
                let radio_if = val[off];
                let raw_band = u16::from_le_bytes([val[off + 1], val[off + 2]]);
                let arfcn = u32::from_le_bytes([val[off + 3], val[off + 4], val[off + 5], val[off + 6]]);
                if let Some(band) = map_qmi_band_to_3gpp(radio_if, raw_band) {
                    if radio_if == QMI_RADIO_IF_NR5G && !ext_nr_chosen {
                        out.band = Some(band);
                        out.arfcn = Some(arfcn);
                        out.is_nr = true;
                        ext_nr_chosen = true;
                    } else if radio_if == QMI_RADIO_IF_LTE && ext_lte_fallback.is_none() {
                        ext_lte_fallback = Some((band, arfcn));
                    }
                }
            }
        }
    }
    if !ext_nr_chosen {
        if let Some((band, arfcn)) = ext_lte_fallback {
            out.band = Some(band);
            out.arfcn = Some(arfcn);
        }
    }

    // Standard TLV 0x01 fallback: [count: u8, (radio_if: u8, active_band: u16 LE, active_channel: u16 LE)...]
    if let Some(val) = find_tlv(tlvs, 0x01) {
        if !val.is_empty() {
            let count = usize::from(val[0]).min((val.len() - 1) / 5);
            band_entries = band_entries.max(count as u8);
            if out.band.is_none() {
                for idx in 0..count {
                    let off = 1 + idx * 5;
                    let radio_if = val[off];
                    let raw_band = u16::from_le_bytes([val[off + 1], val[off + 2]]);
                    let ch = u32::from(u16::from_le_bytes([val[off + 3], val[off + 4]]));
                    if let Some(band) = map_qmi_band_to_3gpp(radio_if, raw_band) {
                        out.band = Some(band);
                        if radio_if == QMI_RADIO_IF_NR5G {
                            out.arfcn = None;
                            out.is_nr = true;
                            break;
                        }
                        if ch > 0 {
                            out.arfcn = Some(ch);
                        }
                    }
                }
            }
        }
    }

    // Bandwidth TLV 0x11: [count: u8, (radio_if: u8, bandwidth: u32 LE)...]
    if let Some(val) = find_tlv(tlvs, 0x11) {
        if !val.is_empty() {
            let count = usize::from(val[0]).min((val.len() - 1) / 5);
            let mut lte_bw = None;
            for idx in 0..count {
                let off = 1 + idx * 5;
                let radio_if = val[off];
                let raw_bw = u32::from_le_bytes([val[off + 1], val[off + 2], val[off + 3], val[off + 4]]);
                if let Some(khz) = map_qmi_bandwidth_khz(raw_bw) {
                    if radio_if == QMI_RADIO_IF_NR5G {
                        out.dl_bandwidth_khz = Some(khz);
                        break;
                    } else if radio_if == QMI_RADIO_IF_LTE && lte_bw.is_none() {
                        lte_bw = Some(khz);
                    }
                }
            }
            if out.dl_bandwidth_khz.is_none() {
                out.dl_bandwidth_khz = lte_bw;
            }
        }
    }

    if band_entries > 1 {
        out.ca_active = true;
        out.ca_count = out.ca_count.max(band_entries);
    }
}

/// Decodes `QMI_NAS_GET_LTE_CPHY_CA_INFO_RESP_MSG` (`0x00ac`) TLV payload into `out`.
/// Explicitly discards all PCI values; retains only CA active state, scell count, and optional band/bandwidth.
pub fn decode_ca_info_tlvs(tlvs: &[u8], out: &mut QrtrRfTelemetry) {
    // TLV 0x11: single scell [pci: u16 (discarded), freq: u16, state: u32, band: u16, dl_bw: u32] (14 bytes)
    if let Some(val) = find_tlv(tlvs, 0x11) {
        if val.len() >= 8 {
            let _pci_discarded = u16::from_le_bytes([val[0], val[1]]);
            let state = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
            if state == 2 {
                out.ca_active = true;
                out.ca_count = out.ca_count.max(2);
            }
        }
    }

    // TLV 0x13: scell_info_list [count: u8, entries of >= 8 bytes starting with pci: u16 (discarded)]
    if let Some(val) = find_tlv(tlvs, 0x13) {
        if !val.is_empty() {
            let count = usize::from(val[0]);
            let entry_len = if count > 0 && val.len() > count * 14 {
                14
            } else if count > 0 && val.len() > count * 8 {
                8
            } else {
                0
            };
            if entry_len > 0 {
                let mut active_scells = 0u8;
                for idx in 0..count {
                    let off = 1 + idx * entry_len;
                    let _pci_discarded = u16::from_le_bytes([val[off], val[off + 1]]);
                    let state = u32::from_le_bytes([val[off + 4], val[off + 5], val[off + 6], val[off + 7]]);
                    if state == 2 {
                        active_scells = active_scells.saturating_add(1);
                    }
                }
                if active_scells > 0 {
                    out.ca_active = true;
                    out.ca_count = out.ca_count.max(active_scells.saturating_add(1));
                }
            }
        }
    }

    // TLV 0x10: pcell_info [pci: u16, freq: u16, cqi_wb_ind: u32, band: u16, dl_bw: u32]
    if let Some(val) = find_tlv(tlvs, 0x10) {
        if val.len() >= 14 {
            let pci = u16::from_le_bytes([val[0], val[1]]);
            if pci <= 1007 {
                out.serving_pci = Some(u32::from(pci));
            }
            let raw_band = u16::from_le_bytes([val[8], val[9]]);
            let raw_bw = u32::from_le_bytes([val[10], val[11], val[12], val[13]]);
            if out.band.is_none() {
                out.band = map_qmi_band_to_3gpp(QMI_RADIO_IF_LTE, raw_band);
            }
            if out.dl_bandwidth_khz.is_none() {
                out.dl_bandwidth_khz = map_qmi_bandwidth_khz(raw_bw);
            }
        }
    }
}

/// Queries Qualcomm QRTR `QMI_NAS` read-only telemetry with `timeout`. Returns `None` if QRTR is unavailable.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn probe_qrtr_rf(timeout: Duration) -> Option<QrtrRfTelemetry> {
    let sock = QrtrSocket::open().ok()?;
    let nas = sock.lookup_first(QMI_SVC_NAS, timeout).ok().flatten()?;
    let mut telem = QrtrRfTelemetry::default();
    let mut buf = [0u8; 4096];
    let mut txn = 1u16;

    for msg_id in [QMI_NAS_GET_SIG_INFO_REQ_MSG, QMI_NAS_GET_RF_BAND_INFO_REQ_MSG, QMI_NAS_GET_LTE_CPHY_CA_INFO_REQ_MSG]
    {
        let cur_txn = txn;
        txn = txn.wrapping_add(1).max(1);
        let req = encode_qmi_request(cur_txn, msg_id, &[]);
        if sock.send(nas.node, nas.port, &req).is_err() {
            continue;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let Ok(Some(n)) = sock.recv_timeout(&mut buf, left) else {
                break;
            };
            let pkt = &buf[..n];
            // Ignore unsolicited indications or unrelated packets while waiting for this transaction.
            if pkt.len() < QMI_HEADER_LEN || pkt[0] != QMI_FLAG_RESPONSE {
                continue;
            }
            let r_txn = u16::from_le_bytes([pkt[1], pkt[2]]);
            let r_msg = u16::from_le_bytes([pkt[3], pkt[4]]);
            if r_txn != cur_txn || r_msg != msg_id {
                continue;
            }
            if let Some(resp) = parse_qmi_response(pkt, Some(cur_txn), Some(msg_id)) {
                match msg_id {
                    QMI_NAS_GET_SIG_INFO_REQ_MSG => decode_sig_info_tlvs(resp.tlvs, &mut telem),
                    QMI_NAS_GET_RF_BAND_INFO_REQ_MSG => decode_rf_band_info_tlvs(resp.tlvs, &mut telem),
                    QMI_NAS_GET_LTE_CPHY_CA_INFO_REQ_MSG => decode_ca_info_tlvs(resp.tlvs, &mut telem),
                    _ => {}
                }
            }
            break;
        }
    }

    telem.has_any().then_some(telem)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn probe_qrtr_rf(_timeout: Duration) -> Option<QrtrRfTelemetry> {
    None
}

/// Merges non-identifying QRTR RF telemetry into `snap`, filling missing or updated fields cleanly.
pub fn merge_rf_telemetry(snap: &mut CellRfSnapshot, telem: &QrtrRfTelemetry) {
    if !telem.has_any() {
        return;
    }
    if let Some(v) = telem.nr_ss_rsrp {
        snap.signal.nr_ss_rsrp = v;
    }
    if let Some(v) = telem.nr_ss_rsrq {
        snap.signal.nr_ss_rsrq = v;
    }
    if let Some(v) = telem.nr_ss_sinr {
        snap.signal.nr_ss_sinr = v;
    }
    if let Some(v) = telem.lte_rsrp {
        snap.signal.lte_rsrp = v;
    }
    if let Some(v) = telem.lte_rsrq {
        snap.signal.lte_rsrq = v;
    }
    if let Some(v) = telem.lte_rssnr {
        snap.signal.lte_rssnr = v;
    }
    if let Some(v) = telem.gsm_rssi {
        snap.signal.gsm_rssi = v;
    }
    if let Some(v) = telem.wcdma_rscp {
        snap.signal.wcdma_rscp = v;
    }

    if telem.band.is_some() || telem.arfcn.is_some() || telem.dl_bandwidth_khz.is_some() || telem.is_nr {
        let id = snap.rf_identity.get_or_insert_with(CellRfIdentity::default);
        if let Some(b) = telem.band {
            id.band = Some(b);
        }
        if let Some(a) = telem.arfcn {
            let keep_existing_nr_arfcn =
                id.arfcn.is_some_and(|cur| cur > u32::from(u16::MAX)) && a <= u32::from(u16::MAX);
            if !keep_existing_nr_arfcn {
                id.arfcn = Some(a);
            }
        }
        if let Some(bw) = telem.dl_bandwidth_khz {
            id.dl_bandwidth_khz = Some(bw);
        }
        if telem.is_nr {
            id.is_nr = true;
        }
    }

    if telem.ca_active {
        snap.flags |= OB_CELL_RF_FLAG_CA_ACTIVE;
        snap.ca_count = snap.ca_count.max(telem.ca_count.max(2));
    }
    if snap.signal.nr_ss_rsrp != OB_CELL_RF_INT16_UNAVAIL
        && snap.signal.lte_rsrp != OB_CELL_RF_INT16_UNAVAIL
        && (snap.flags & OB_CELL_RF_FLAG_NR_SA) == 0
    {
        snap.flags |= OB_CELL_RF_FLAG_NR_NSA;
    }
    snap.valid = true;
}

/// Best-effort read-only `AF_QIPCRTR` `QMI_NAS` probe and merge into `snap`. Safe no-op if QRTR is unavailable.
pub fn probe_and_merge_rf(snap: &mut CellRfSnapshot) {
    if let Some(telem) = probe_qrtr_rf(DEFAULT_PROBE_TIMEOUT) {
        merge_rf_telemetry(snap, &telem);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{RfSignalMetrics, OB_CELL_RAT_5G_NR, OB_CELL_RAT_LTE};

    fn push_tlv(out: &mut Vec<u8>, ty: u8, val: &[u8]) {
        out.push(ty);
        out.extend_from_slice(&(val.len() as u16).to_le_bytes());
        out.extend_from_slice(val);
    }

    fn build_qmi_resp(txn_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(QMI_HEADER_LEN + tlvs.len());
        pkt.push(QMI_FLAG_RESPONSE);
        pkt.extend_from_slice(&txn_id.to_le_bytes());
        pkt.extend_from_slice(&msg_id.to_le_bytes());
        pkt.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
        pkt.extend_from_slice(tlvs);
        pkt
    }

    #[test]
    fn ctrl_packet_and_server_parse() {
        let pkt = build_ctrl_packet(QRTR_TYPE_NEW_LOOKUP, QMI_SVC_NAS, 0);
        assert_eq!(&pkt[0..4], &QRTR_TYPE_NEW_LOOKUP.to_le_bytes());
        assert_eq!(&pkt[4..8], &QMI_SVC_NAS.to_le_bytes());

        let mut srv_pkt = [0u8; 20];
        srv_pkt[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
        srv_pkt[4..8].copy_from_slice(&QMI_SVC_NAS.to_le_bytes());
        srv_pkt[8..12].copy_from_slice(&1u32.to_le_bytes());
        srv_pkt[12..16].copy_from_slice(&7u32.to_le_bytes());
        srv_pkt[16..20].copy_from_slice(&19u32.to_le_bytes());
        assert_eq!(
            parse_ctrl_server(&srv_pkt),
            Some(Some(QrtrServer { service: QMI_SVC_NAS, instance: 1, node: 7, port: 19 }))
        );

        let mut term = [0u8; 20];
        term[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
        assert_eq!(parse_ctrl_server(&term), Some(None));
        assert_eq!(parse_ctrl_server(&term[..10]), None);
    }

    #[test]
    fn qmi_response_handles_result_errors_and_truncation() {
        let req = encode_qmi_request(5, QMI_NAS_GET_SIG_INFO_REQ_MSG, &[]);
        assert_eq!(req, vec![0x00, 5, 0, 0x4f, 0x00, 0, 0]);

        // Non-zero Result TLV 0x02 returns None cleanly.
        let mut err_tlvs = Vec::new();
        push_tlv(&mut err_tlvs, QMI_TLV_RESULT, &[1, 0, 0x5e, 0]);
        let err_pkt = build_qmi_resp(5, QMI_NAS_GET_SIG_INFO_REQ_MSG, &err_tlvs);
        assert!(parse_qmi_response(&err_pkt, Some(5), Some(QMI_NAS_GET_SIG_INFO_REQ_MSG)).is_none());

        // Indication (flags=0x04) or truncated TLV payload returns None safely.
        let mut ind_pkt = build_qmi_resp(5, QMI_NAS_GET_SIG_INFO_REQ_MSG, &[]);
        ind_pkt[0] = 0x04;
        assert!(parse_qmi_response(&ind_pkt, Some(5), Some(QMI_NAS_GET_SIG_INFO_REQ_MSG)).is_none());
        assert!(parse_qmi_response(&err_pkt[..6], None, None).is_none());
    }

    #[test]
    fn decodes_sig_band_and_ca_info_and_discards_pci() {
        let mut sig_tlvs = Vec::new();
        push_tlv(&mut sig_tlvs, QMI_TLV_RESULT, &[0, 0, 0, 0]);
        // LTE: rssi=-75, rsrq=-11, rsrp=-96, snr=145 (14.5 dB -> 14)
        let mut lte_val = vec![(-75i8) as u8, (-11i8) as u8];
        lte_val.extend_from_slice(&(-96i16).to_le_bytes());
        lte_val.extend_from_slice(&145i16.to_le_bytes());
        push_tlv(&mut sig_tlvs, 0x14, &lte_val);
        // NR5G: rsrp=-84, snr=210 (21 dB), rsrq=-9
        let mut nr_val = Vec::new();
        nr_val.extend_from_slice(&(-84i16).to_le_bytes());
        nr_val.extend_from_slice(&210i16.to_le_bytes());
        nr_val.extend_from_slice(&(-9i16).to_le_bytes());
        push_tlv(&mut sig_tlvs, 0x17, &nr_val);

        let sig_pkt = build_qmi_resp(1, QMI_NAS_GET_SIG_INFO_REQ_MSG, &sig_tlvs);
        let resp = parse_qmi_response(&sig_pkt, Some(1), Some(QMI_NAS_GET_SIG_INFO_REQ_MSG)).unwrap();
        let mut telem = QrtrRfTelemetry::default();
        decode_sig_info_tlvs(resp.tlvs, &mut telem);
        assert_eq!(telem.lte_rsrp, Some(-96));
        assert_eq!(telem.lte_rsrq, Some(-11));
        assert_eq!(telem.lte_rssnr, Some(14));
        assert_eq!(telem.nr_ss_rsrp, Some(-84));
        assert_eq!(telem.nr_ss_sinr, Some(21));
        assert_eq!(telem.nr_ss_rsrq, Some(-9));

        // RF band info: extended 32-bit NR n77 (band enum 268 -> 77, NRARFCN 656736) + LTE B66 + 100 MHz bw.
        let mut band_tlvs = Vec::new();
        push_tlv(&mut band_tlvs, QMI_TLV_RESULT, &[0, 0, 0, 0]);
        let mut ext = vec![2u8]; // 2 entries
        ext.push(QMI_RADIO_IF_LTE);
        ext.extend_from_slice(&169u16.to_le_bytes()); // B66
        ext.extend_from_slice(&66786u32.to_le_bytes());
        ext.push(QMI_RADIO_IF_NR5G);
        ext.extend_from_slice(&268u16.to_le_bytes()); // n77
        ext.extend_from_slice(&656736u32.to_le_bytes());
        push_tlv(&mut band_tlvs, 0x12, &ext);
        let mut bw = vec![1u8];
        bw.push(QMI_RADIO_IF_NR5G);
        bw.extend_from_slice(&8u32.to_le_bytes()); // 100_000 kHz
        push_tlv(&mut band_tlvs, 0x11, &bw);
        decode_rf_band_info_tlvs(&band_tlvs, &mut telem);
        assert_eq!(telem.band, Some(77));
        assert_eq!(telem.arfcn, Some(656736));
        assert_eq!(telem.dl_bandwidth_khz, Some(100_000));
        assert!(telem.is_nr);
        assert!(telem.ca_active);
        assert_eq!(telem.ca_count, 2);

        // CA info with pcell PCI 444 (retained redacted) + 2 activated scells (PCI 445 discarded!).
        let mut ca_tlvs = Vec::new();
        let mut pcell = Vec::new();
        pcell.extend_from_slice(&444u16.to_le_bytes()); // pci
        pcell.extend_from_slice(&5180u16.to_le_bytes()); // freq
        pcell.extend_from_slice(&0u32.to_le_bytes()); // cqi_wb_ind
        pcell.extend_from_slice(&121u16.to_le_bytes()); // E-UTRA B2
        pcell.extend_from_slice(&4u32.to_le_bytes()); // 15 MHz -> 15000 kHz
        push_tlv(&mut ca_tlvs, 0x10, &pcell);
        let mut scell_list = vec![2u8];
        for pci in [444u16, 445u16] {
            scell_list.extend_from_slice(&pci.to_le_bytes());
            scell_list.extend_from_slice(&5180u16.to_le_bytes());
            scell_list.extend_from_slice(&2u32.to_le_bytes()); // ACTIVATED
        }
        push_tlv(&mut ca_tlvs, 0x13, &scell_list);
        decode_ca_info_tlvs(&ca_tlvs, &mut telem);
        assert!(telem.ca_active);
        assert_eq!(telem.ca_count, 3);
        assert_eq!(telem.serving_pci, Some(444));
        let dbg = format!("{telem:?}");
        assert!(dbg.contains("has_pci: true"), "{dbg}");
        assert!(!dbg.contains("444") && !dbg.contains("445"), "{dbg}");
    }

    #[test]
    fn merge_rf_telemetry_populates_missing_and_preserves_existing_plmn() {
        let mut snap = CellRfSnapshot {
            valid: true,
            slot: 1,
            rat: OB_CELL_RAT_LTE,
            flags: 0,
            pdp_proto: 3,
            ca_count: 1,
            rf_identity: Some(CellRfIdentity {
                mcc: "310".into(),
                mnc: "410".into(),
                band: None,
                arfcn: None,
                dl_bandwidth_khz: None,
                is_nr: false,
            }),
            signal: RfSignalMetrics { lte_rsrp: -99, ..Default::default() },
        };
        let telem = QrtrRfTelemetry {
            nr_ss_rsrp: Some(-86),
            nr_ss_rsrq: Some(-10),
            nr_ss_sinr: Some(19),
            band: Some(77),
            arfcn: Some(656736),
            dl_bandwidth_khz: Some(100_000),
            is_nr: true,
            ca_active: true,
            ca_count: 3,
            ..Default::default()
        };
        merge_rf_telemetry(&mut snap, &telem);

        assert_eq!(snap.signal.nr_ss_rsrp, -86);
        assert_eq!(snap.signal.nr_ss_rsrq, -10);
        assert_eq!(snap.signal.nr_ss_sinr, 19);
        assert_eq!(snap.signal.lte_rsrp, -99); // preserved when QRTR omitted lte_rsrp
        assert_ne!(snap.flags & OB_CELL_RF_FLAG_CA_ACTIVE, 0);
        assert_ne!(snap.flags & OB_CELL_RF_FLAG_NR_NSA, 0);
        assert_eq!(snap.ca_count, 3);
        let id = snap.rf_identity.as_ref().unwrap();
        assert_eq!(id.mcc, "310");
        assert_eq!(id.mnc, "410");
        assert_eq!(id.band, Some(77));
        assert_eq!(id.arfcn, Some(656736));
        assert_eq!(id.dl_bandwidth_khz, Some(100_000));
        assert!(id.is_nr);

        // Empty telemetry is a no-op; host probe_and_merge_rf does not panic or fail without QRTR.
        let mut empty_snap = CellRfSnapshot { rat: OB_CELL_RAT_5G_NR, ..Default::default() };
        merge_rf_telemetry(&mut empty_snap, &QrtrRfTelemetry::default());
        assert!(!empty_snap.valid);
        probe_and_merge_rf(&mut empty_snap);
    }

    #[test]
    fn tlv_0x01_skips_nr_arfcn_and_merge_preserves_32bit_nr_arfcn() {
        // TLV 0x01 with NR5G must NOT truncate a 32-bit NR-ARFCN into out.arfcn.
        let mut nr_01 = Vec::new();
        let mut entries = vec![1u8];
        entries.push(QMI_RADIO_IF_NR5G);
        entries.extend_from_slice(&268u16.to_le_bytes()); // n77
        entries.extend_from_slice(&43200u16.to_le_bytes()); // truncated 16-bit value
        push_tlv(&mut nr_01, 0x01, &entries);
        let mut telem_nr = QrtrRfTelemetry::default();
        decode_rf_band_info_tlvs(&nr_01, &mut telem_nr);
        assert_eq!(telem_nr.band, Some(77));
        assert!(telem_nr.is_nr);
        assert_eq!(telem_nr.arfcn, None);

        // TLV 0x01 with LTE still populates 16-bit EARFCN.
        let mut lte_01 = Vec::new();
        let mut lte_entries = vec![1u8];
        lte_entries.push(QMI_RADIO_IF_LTE);
        lte_entries.extend_from_slice(&121u16.to_le_bytes()); // B2
        lte_entries.extend_from_slice(&900u16.to_le_bytes());
        push_tlv(&mut lte_01, 0x01, &lte_entries);
        let mut telem_lte = QrtrRfTelemetry::default();
        decode_rf_band_info_tlvs(&lte_01, &mut telem_lte);
        assert_eq!(telem_lte.band, Some(2));
        assert_eq!(telem_lte.arfcn, Some(900));

        // merge_rf_telemetry preserves existing >65535 NR-ARFCN (633024) against <=65535 QRTR arfcn.
        let mut snap = CellRfSnapshot {
            valid: true,
            slot: 1,
            rat: OB_CELL_RAT_5G_NR,
            rf_identity: Some(CellRfIdentity {
                mcc: "310".into(),
                mnc: "410".into(),
                band: Some(77),
                arfcn: Some(633024),
                dl_bandwidth_khz: None,
                is_nr: true,
            }),
            ..Default::default()
        };
        let truncated_telem = QrtrRfTelemetry { band: Some(2), arfcn: Some(900), ..Default::default() };
        merge_rf_telemetry(&mut snap, &truncated_telem);
        assert_eq!(snap.rf_identity.as_ref().unwrap().arfcn, Some(633024));

        // Real 32-bit NR-ARFCN from TLV 0x12 (> 65535) may still update.
        let real_32bit_telem = QrtrRfTelemetry { arfcn: Some(656736), is_nr: true, ..Default::default() };
        merge_rf_telemetry(&mut snap, &real_32bit_telem);
        assert_eq!(snap.rf_identity.as_ref().unwrap().arfcn, Some(656736));
    }
}
