// SPDX-License-Identifier: MIT
//! 3GPP TS 24.229 SIP User Agent state machine, SDP offer/answer codec, and TS 24.341 SMS-over-IMS (`SIP MESSAGE`).
//!
//! Privacy invariant: SIP URIs, phone numbers, `From`/`To`/`Contact`/`P-Associated-URI`/`Authorization` headers,
//! SDP connection details, and SMS payloads are never emitted in `fmt::Debug`.

use crate::ims::aka::{
    build_authorization_header, build_authorization_header_with_keys, format_security_client, format_security_verify,
    parse_security_server, parse_www_authenticate, AkaError, IpsecEncAlg, IpsecIntegrityAlg, SecurityAgreement,
};
use crate::ims::xfrm::ImsIpsecBundle;
use crate::iradio::{zeroize_string, RadioTech};
use crate::iradio_voice::{zeroize_bytes, SimAkaBackend, SimAuthResult};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ImsRegState {
    #[default]
    Unregistered = 0,
    Registering = 1,
    Registered = 2,
    Failed = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ImsCodec {
    #[default]
    None = 0,
    AmrWb = 1,
    Amr = 2,
    Pcmu = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SipTransportKind {
    #[default]
    Udp,
    Tcp,
}

impl SipTransportKind {
    pub fn via_proto(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
    pub fn uri_param(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
    pub fn via_rport_suffix(self) -> &'static str {
        match self {
            Self::Udp => ";rport",
            Self::Tcp => "",
        }
    }
}

pub fn format_sip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

// ---- SIP Message Model, Parser & Encoder --------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub enum SipStartLine {
    Request { method: String, uri: String },
    Response { code: i32, reason: String },
}

#[derive(Clone, PartialEq, Eq)]
pub struct SipMessage {
    pub start: SipStartLine,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for SipMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = match &self.start {
            SipStartLine::Request { method, .. } => format!("REQ {method}"),
            SipStartLine::Response { code, reason } => format!("RESP {code} {reason}"),
        };
        f.debug_struct("SipMessage")
            .field("start", &summary)
            .field("header_count", &self.headers.len())
            .field("cseq", &self.cseq())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for SipMessage {
    fn drop(&mut self) {
        for (k, v) in &mut self.headers {
            zeroize_string(k);
            zeroize_string(v);
        }
        zeroize_bytes(&mut self.body);
    }
}

fn canonical_header_name(raw: &str) -> &str {
    match raw.trim() {
        "f" | "F" => "From",
        "t" | "T" => "To",
        "v" | "V" => "Via",
        "i" | "I" => "Call-ID",
        "m" | "M" => "Contact",
        "c" | "C" => "Content-Type",
        "l" | "L" => "Content-Length",
        "k" | "K" => "Supported",
        other => other,
    }
}

impl SipMessage {
    pub fn request(method: &str, uri: &str) -> Self {
        Self {
            start: SipStartLine::Request { method: method.to_owned(), uri: uri.to_owned() },
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn response(code: i32, reason: &str) -> Self {
        Self {
            start: SipStartLine::Response { code, reason: reason.to_owned() },
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn push_header(&mut self, name: &str, value: impl Into<String>) {
        self.headers.push((name.to_owned(), value.into()));
    }

    /// Updates the topmost `Via` sent-by protocol token (`SIP/2.0/UDP` <-> `SIP/2.0/TCP`), strips/restores
    /// `;rport`, and aligns `Contact` `;transport=tcp` / `;transport=udp` to match the actual wire transport.
    pub fn set_top_via_transport(&mut self, tp: SipTransportKind) {
        let mut updated_via = false;
        let want_param = format!(";transport={}", tp.uri_param());
        for (k, v) in &mut self.headers {
            let canon = canonical_header_name(k);
            if !updated_via && canon.eq_ignore_ascii_case("Via") {
                let want = format!("SIP/2.0/{} ", tp.via_proto());
                if let Some(rest) = v.strip_prefix("SIP/2.0/UDP ").or_else(|| v.strip_prefix("SIP/2.0/TCP ")) {
                    let mut parts: Vec<&str> = rest
                        .split(';')
                        .filter(|p| {
                            let pt = p.trim();
                            !pt.eq_ignore_ascii_case("rport")
                                && !pt.split_once('=').is_some_and(|(pk, _)| pk.trim().eq_ignore_ascii_case("rport"))
                        })
                        .collect();
                    if tp == SipTransportKind::Udp {
                        parts.push("rport");
                    }
                    *v = format!("{want}{}", parts.join(";"));
                }
                updated_via = true;
            } else if canon.eq_ignore_ascii_case("Contact") {
                *v = replace_contact_transport(v, &want_param);
            }
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let canon = canonical_header_name(name);
        self.headers.iter().find(|(k, _)| canonical_header_name(k).eq_ignore_ascii_case(canon)).map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        let canon = canonical_header_name(name);
        self.headers
            .iter()
            .filter(|(k, _)| canonical_header_name(k).eq_ignore_ascii_case(canon))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn cseq(&self) -> Option<(u32, &str)> {
        let v = self.header("CSeq")?.trim();
        let (num, method) = v.split_once(char::is_whitespace)?;
        Some((num.trim().parse::<u32>().ok()?, method.trim()))
    }

    pub fn to_tag(&self) -> Option<&str> {
        extract_uri_param(self.header("To")?, "tag")
    }

    pub fn from_tag(&self) -> Option<&str> {
        extract_uri_param(self.header("From")?, "tag")
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut head = String::new();
        match &self.start {
            SipStartLine::Request { method, uri } => {
                head.push_str(&format!("{method} {uri} SIP/2.0\r\n"));
            }
            SipStartLine::Response { code, reason } => {
                head.push_str(&format!("SIP/2.0 {code} {reason}\r\n"));
            }
        }
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("Content-Length") || k.eq_ignore_ascii_case("l") {
                continue;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", self.body.len()));
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let (hdr_end, sep_len) = find_header_end(raw)?;
        let hdr_str = std::str::from_utf8(&raw[..hdr_end]).ok()?;
        let mut lines = hdr_str.split('\n').map(|l| l.trim_end_matches('\r'));
        let first = lines.next()?.trim();
        let start = if let Some(rest) = first.strip_prefix("SIP/2.0") {
            let trimmed = rest.trim();
            let (code_s, reason) = match trimmed.split_once(char::is_whitespace) {
                Some((c, r)) => (c.trim(), r.trim()),
                None => (trimmed, ""),
            };
            let code = code_s.parse::<i32>().ok()?;
            SipStartLine::Response { code, reason: reason.to_owned() }
        } else {
            let mut parts = first.split_whitespace();
            let method = parts.next()?.to_owned();
            let uri = parts.next()?.to_owned();
            let ver = parts.next()?;
            if !ver.starts_with("SIP/2.0") {
                return None;
            }
            SipStartLine::Request { method, uri }
        };

        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some((_, prev_val)) = headers.last_mut() {
                    prev_val.push(' ');
                    prev_val.push_str(line.trim());
                }
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let name = canonical_header_name(k.trim()).to_owned();
                headers.push((name, v.trim().to_owned()));
            }
        }

        let body_start = hdr_end + sep_len;
        let tail = &raw[body_start..];
        let content_len = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());
        let body = match content_len {
            Some(cl) if cl <= tail.len() => tail[..cl].to_vec(),
            Some(_) => return None,
            None => tail.to_vec(),
        };

        Some(SipMessage { start, headers, body })
    }
}

fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, 2));
    }
    None
}

fn extract_uri_param<'a>(hdr: &'a str, param: &str) -> Option<&'a str> {
    let outside = if let Some(gt) = hdr.rfind('>') { &hdr[gt + 1..] } else { hdr };
    for part in outside.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case(param) {
                return Some(v.trim().trim_matches('"'));
            }
        }
    }
    None
}

fn split_csv_preserving_angles(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_angles = false;
    let mut in_quotes = false;
    for ch in val.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            '<' if !in_quotes => {
                in_angles = true;
                cur.push(ch);
            }
            '>' if !in_quotes => {
                in_angles = false;
                cur.push(ch);
            }
            ',' if !in_angles && !in_quotes => {
                let t = cur.trim().to_owned();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_owned();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn replace_contact_transport(hdr: &str, want_param: &str) -> String {
    let lower = hdr.to_ascii_lowercase();
    for needle in [";transport=udp", ";transport=tcp"] {
        if let Some(pos) = lower.find(needle) {
            let mut out = String::with_capacity(hdr.len() + want_param.len());
            out.push_str(&hdr[..pos]);
            out.push_str(want_param);
            out.push_str(&hdr[pos + needle.len()..]);
            return out;
        }
    }
    hdr.to_owned()
}

fn contact_matches_ue(contact: &str, ue_ip: IpAddr, port_s: u16) -> bool {
    let addr = extract_addr_spec(contact);
    let no_scheme = addr
        .strip_prefix("sip:")
        .or_else(|| addr.strip_prefix("sips:"))
        .or_else(|| addr.strip_prefix("SIP:"))
        .or_else(|| addr.strip_prefix("SIPS:"))
        .unwrap_or(addr.as_str());
    let before_params = no_scheme.split([';', '?']).next().unwrap_or(no_scheme).trim();
    let hostport = before_params.rsplit_once('@').map_or(before_params, |(_, hp)| hp).trim();
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((ip_s, tail)) = rest.split_once(']') {
            if let Some(port_s_str) = tail.strip_prefix(':') {
                if let (Ok(ip), Ok(port)) = (ip_s.parse::<IpAddr>(), port_s_str.parse::<u16>()) {
                    return ip == ue_ip && port == port_s;
                }
            }
        }
    } else if let Some((ip_s, port_s_str)) = hostport.rsplit_once(':') {
        if let (Ok(ip), Ok(port)) = (ip_s.parse::<IpAddr>(), port_s_str.parse::<u16>()) {
            return ip == ue_ip && port == port_s;
        }
    }
    let ue_host_port = format!("{}:{port_s}", format_sip_host(ue_ip));
    if let Some(idx) = addr.find(&ue_host_port) {
        let tail = &addr[idx + ue_host_port.len()..];
        return tail.is_empty() || !tail.as_bytes()[0].is_ascii_digit();
    }
    false
}

fn extract_addr_spec(hdr: &str) -> String {
    let trimmed = hdr.trim();
    if let (Some(l), Some(r)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if r > l {
            return trimmed[l + 1..r].trim().to_owned();
        }
    }
    trimmed.split(';').next().unwrap_or(trimmed).trim().to_owned()
}

// ---- SDP Offer / Answer Codec -------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SdpDirection {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl SdpDirection {
    pub fn attr(self) -> &'static str {
        match self {
            Self::SendRecv => "sendrecv",
            Self::SendOnly => "sendonly",
            Self::RecvOnly => "recvonly",
            Self::Inactive => "inactive",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdpOfferParams {
    pub local_ip: IpAddr,
    pub rtp_port: u16,
    pub direction: SdpDirection,
    pub ptime_ms: u16,
    pub amr_wb_pt: u8,
    pub amr_pt: u8,
    pub pcmu_pt: u8,
    pub dtmf_pt: u8,
    pub session_id: u64,
    pub session_ver: u64,
    pub qos_preconditions: bool,
}

impl SdpOfferParams {
    pub fn default_ims(local_ip: IpAddr, rtp_port: u16) -> Self {
        Self {
            local_ip,
            rtp_port,
            direction: SdpDirection::SendRecv,
            ptime_ms: 20,
            amr_wb_pt: 104,
            amr_pt: 97,
            pcmu_pt: 0,
            dtmf_pt: 101,
            session_id: 10001,
            session_ver: 1,
            qos_preconditions: true,
        }
    }
}

pub fn build_sdp_offer(p: &SdpOfferParams) -> String {
    let (net_type, ip_str) = match p.local_ip {
        IpAddr::V4(v4) => ("IP4", v4.to_string()),
        IpAddr::V6(v6) => ("IP6", v6.to_string()),
    };
    let qos = if p.qos_preconditions {
        "a=curr:qos local sendrecv\r\n\
         a=curr:qos remote none\r\n\
         a=des:qos mandatory local sendrecv\r\n\
         a=des:qos optional remote sendrecv\r\n"
    } else {
        ""
    };
    let dtmf_wb_pt = if p.dtmf_pt == 102 { 103 } else { 102 };
    let session_id = p.session_id;
    let session_ver = p.session_ver;
    let rtp_port = p.rtp_port;
    let amr_wb_pt = p.amr_wb_pt;
    let amr_pt = p.amr_pt;
    let pcmu_pt = p.pcmu_pt;
    let dtmf_pt = p.dtmf_pt;
    let ptime_ms = p.ptime_ms;
    let dir = p.direction.attr();
    format!(
        "v=0\r\n\
         o=- {session_id} {session_ver} IN {net_type} {ip_str}\r\n\
         s=OneiOS\r\n\
         c=IN {net_type} {ip_str}\r\n\
         t=0 0\r\n\
         m=audio {rtp_port} RTP/AVP {amr_wb_pt} {amr_pt} {pcmu_pt} {dtmf_wb_pt} {dtmf_pt}\r\n\
         b=AS:65\r\n\
         b=RS:0\r\n\
         b=RR:2000\r\n\
         a=rtpmap:{amr_wb_pt} AMR-WB/16000\r\n\
         a=fmtp:{amr_wb_pt} octet-align=0;mode-change-capability=2;max-red=220\r\n\
         a=rtpmap:{amr_pt} AMR/8000\r\n\
         a=fmtp:{amr_pt} octet-align=0;mode-change-capability=2;max-red=220\r\n\
         a=rtpmap:{pcmu_pt} PCMU/8000\r\n\
         a=rtpmap:{dtmf_wb_pt} telephone-event/16000\r\n\
         a=fmtp:{dtmf_wb_pt} 0-15\r\n\
         a=rtpmap:{dtmf_pt} telephone-event/8000\r\n\
         a=fmtp:{dtmf_pt} 0-15\r\n\
         a=ptime:{ptime_ms}\r\n\
         a=maxptime:240\r\n\
         {qos}\
         a={dir}\r\n"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdpMediaRemote {
    pub remote_ip: IpAddr,
    pub rtp_port: u16,
    pub codec: ImsCodec,
    pub codec_pt: u8,
    pub dtmf_pt: Option<u8>,
    pub direction: SdpDirection,
    pub amr_octet_aligned: bool,
}

pub fn parse_sdp(sdp: &str) -> Option<SdpMediaRemote> {
    let mut conn_ip: Option<IpAddr> = None;
    let mut rtp_port: Option<u16> = None;
    let mut offer_pts: Vec<u8> = Vec::new();
    let mut rtpmap: BTreeMap<u8, String> = BTreeMap::new();
    let mut fmtp: BTreeMap<u8, String> = BTreeMap::new();
    let mut direction = SdpDirection::SendRecv;

    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(c) = line.strip_prefix("c=") {
            let parts: Vec<&str> = c.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == "IN" {
                let ip_part = parts[2].split('/').next().unwrap_or(parts[2]);
                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                    conn_ip = Some(ip);
                }
            }
        } else if let Some(m) = line.strip_prefix("m=audio ") {
            let mut parts = m.split_whitespace();
            rtp_port = parts.next()?.parse::<u16>().ok();
            let _proto = parts.next()?;
            for pt_s in parts {
                if let Ok(pt) = pt_s.parse::<u8>() {
                    offer_pts.push(pt);
                }
            }
        } else if let Some(a) = line.strip_prefix("a=rtpmap:") {
            if let Some((pt_s, desc)) = a.split_once(char::is_whitespace) {
                if let Ok(pt) = pt_s.trim().parse::<u8>() {
                    rtpmap.insert(pt, desc.trim().to_ascii_uppercase());
                }
            }
        } else if let Some(f) = line.strip_prefix("a=fmtp:") {
            if let Some((pt_s, params)) = f.split_once(char::is_whitespace) {
                if let Ok(pt) = pt_s.trim().parse::<u8>() {
                    fmtp.insert(pt, params.trim().to_ascii_lowercase());
                }
            }
        } else if line == "a=sendonly" {
            direction = SdpDirection::SendOnly;
        } else if line == "a=recvonly" {
            direction = SdpDirection::RecvOnly;
        } else if line == "a=inactive" {
            direction = SdpDirection::Inactive;
        } else if line == "a=sendrecv" {
            direction = SdpDirection::SendRecv;
        }
    }

    let remote_ip = conn_ip?;
    let rtp_port = rtp_port?;
    let mut dtmf_pt = None;
    for &pt in &offer_pts {
        if rtpmap.get(&pt).is_some_and(|d| d.starts_with("TELEPHONE-EVENT/")) {
            dtmf_pt = Some(pt);
        }
    }

    // Select highest-priority codec in order: AMR-WB, AMR, PCMU (static PT 0 or rtpmap).
    let mut selected = None;
    for want in [ImsCodec::AmrWb, ImsCodec::Amr, ImsCodec::Pcmu] {
        for &pt in &offer_pts {
            let matched = match (want, rtpmap.get(&pt).map(String::as_str), pt) {
                (ImsCodec::AmrWb, Some(d), _) => d.starts_with("AMR-WB/"),
                (ImsCodec::Amr, Some(d), _) => d.starts_with("AMR/"),
                (ImsCodec::Pcmu, Some(d), _) => d.starts_with("PCMU/"),
                (ImsCodec::Pcmu, None, 0) => true,
                _ => false,
            };
            if matched {
                selected = Some((want, pt));
                break;
            }
        }
        if selected.is_some() {
            break;
        }
    }
    let (codec, codec_pt) = selected.unwrap_or((ImsCodec::Pcmu, *offer_pts.first().unwrap_or(&0)));
    let amr_octet_aligned = fmtp.get(&codec_pt).is_some_and(|p| p.contains("octet-align=1"));
    Some(SdpMediaRemote { remote_ip, rtp_port, codec, codec_pt, dtmf_pt, direction, amr_octet_aligned })
}

// ---- TS 24.011 SMS-over-IMS RP-DATA Framing -----------------------------------------------------------------------

fn encode_bcd_number(addr: &str) -> Vec<u8> {
    let trimmed = addr.trim();
    let is_intl = trimmed.starts_with('+');
    let digits: Vec<u8> = trimmed.bytes().filter(|b| b.is_ascii_digit()).map(|b| b - b'0').collect();
    if digits.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(1 + digits.len().div_ceil(2));
    out.push(if is_intl { 0x91 } else { 0x81 });
    for pair in digits.chunks(2) {
        let lo = pair[0];
        let hi = *pair.get(1).unwrap_or(&0x0f);
        out.push((hi << 4) | lo);
    }
    out
}

/// Encodes a 3GPP TS 24.011 `RP-DATA` MO-SMS payload for `SIP MESSAGE` (`application/vnd.3gpp.sms`).
pub fn encode_rp_data_mo(rp_mr: u8, smsc_addr: &str, tpdu: &[u8]) -> Vec<u8> {
    let rp_da = encode_bcd_number(smsc_addr);
    let mut out = Vec::with_capacity(4 + rp_da.len() + tpdu.len());
    out.push(0x00); // RP-MTI = 0 (MS -> Network RP-DATA)
    out.push(rp_mr);
    out.push(0x00); // RP-Originator Address length = 0 (omitted for MO)
    out.push(rp_da.len() as u8);
    out.extend_from_slice(&rp_da);
    out.push(tpdu.len().min(255) as u8);
    out.extend_from_slice(&tpdu[..tpdu.len().min(255)]);
    out
}

/// Decodes a 3GPP TS 24.011 `RP-DATA` MT-SMS payload (`0x01`), returning `(rp_mr, tpdu)`.
pub fn decode_rp_data_mt(rp: &[u8]) -> Option<(u8, Vec<u8>)> {
    if rp.len() < 5 || (rp[0] & 0x07) != 0x01 {
        return None;
    }
    let rp_mr = rp[1];
    let oa_len = usize::from(rp[2]);
    let da_len_off = 3usize.checked_add(oa_len)?;
    let da_len = usize::from(*rp.get(da_len_off)?);
    let udl_off = da_len_off.checked_add(1 + da_len)?;
    let udl = usize::from(*rp.get(udl_off)?);
    let ud_start = udl_off + 1;
    let ud_end = ud_start.checked_add(udl)?;
    let tpdu = rp.get(ud_start..ud_end)?.to_vec();
    Some((rp_mr, tpdu))
}

// ---- IMS SIP UA State Machine (TS 24.229) -------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct SipUaConfig {
    pub ue_ip: IpAddr,
    pub pcscf_ip: IpAddr,
    pub pcscf_port: u16,
    pub port_c: u16,
    pub port_s: u16,
    pub spi_c: u32,
    pub spi_s: u32,
    pub impi: String,
    pub impu: String,
    pub domain: String,
    pub transport: SipTransportKind,
}

impl fmt::Debug for SipUaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let family = |ip: IpAddr| if ip.is_ipv6() { "v6" } else { "v4" };
        f.debug_struct("SipUaConfig")
            .field("ue_ip_family", &family(self.ue_ip))
            .field("pcscf_ip_family", &family(self.pcscf_ip))
            .field("pcscf_port", &self.pcscf_port)
            .field("port_c", &self.port_c)
            .field("port_s", &self.port_s)
            .field("domain", &self.domain)
            .field("transport", &self.transport)
            .finish()
    }
}

impl Drop for SipUaConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.impi);
        zeroize_string(&mut self.impu);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SipError {
    Aka(AkaError),
    NoSecurityServer,
    SimAuthFailed(String),
    UnknownDialog,
    InvalidState,
    InvalidSdp,
}

#[derive(Clone, Debug)]
pub enum RegisterStep {
    Provisional { sip_code: i32 },
    NeedIpsecAndAuth { bundle: Box<ImsIpsecBundle>, pcscf_port_s: u16, register_msg: SipMessage },
    SendAuthRetry { register_msg: SipMessage },
    Registered { sip_code: i32 },
    Failed { sip_code: i32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SipCallPhase {
    Dialing,
    Alerting,
    Incoming,
    Active,
    Holding,
    Ended,
    Failed,
}

#[derive(Clone)]
pub struct SipCallDialog {
    pub call_id: u32,
    pub sip_call_id: String,
    pub remote_uri: String,
    pub local_tag: String,
    pub remote_tag: Option<String>,
    pub route_set: Vec<String>,
    pub remote_target: Option<String>,
    pub local_cseq: u32,
    pub invite_cseq: u32,
    pub remote_cseq: u32,
    pub local_rtp_port: u16,
    pub update_sent: bool,
    pub phase: SipCallPhase,
    pub outgoing: bool,
    pub invite_branch: String,
    pub invite_uri: String,
    pub via_tcp: bool,
    pub min_se: u32,
    pub session_timer_retried: bool,
    pub remote_media: Option<SdpMediaRemote>,
    pub pending_offer_sdp: Option<String>,
}

impl fmt::Debug for SipCallDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SipCallDialog")
            .field("call_id", &self.call_id)
            .field("phase", &self.phase)
            .field("outgoing", &self.outgoing)
            .field("via_tcp", &self.via_tcp)
            .field("local_cseq", &self.local_cseq)
            .field("has_media", &self.remote_media.is_some())
            .finish()
    }
}

impl Drop for SipCallDialog {
    fn drop(&mut self) {
        zeroize_string(&mut self.remote_uri);
        zeroize_string(&mut self.sip_call_id);
        zeroize_string(&mut self.invite_uri);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SipCallAction {
    SendMessage(SipMessage),
    StateChanged { call_id: u32, phase: SipCallPhase, sip_code: i32, media: Option<SdpMediaRemote> },
}

#[derive(Clone, PartialEq, Eq)]
pub enum SipIncomingEvent {
    IncomingCall { call_id: u32, remote_uri: String, media: Option<SdpMediaRemote> },
    RemoteEnded { call_id: u32 },
    SmsReceived { rp_data: Vec<u8> },
}

impl fmt::Debug for SipIncomingEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncomingCall { call_id, media, .. } => {
                f.debug_struct("IncomingCall").field("call_id", call_id).field("media", media).finish()
            }
            Self::RemoteEnded { call_id } => f.debug_struct("RemoteEnded").field("call_id", call_id).finish(),
            Self::SmsReceived { rp_data } => f.debug_struct("SmsReceived").field("len", &rp_data.len()).finish(),
        }
    }
}

/// Complete 3GPP TS 24.229 SIP UA managing IMS registration, MMTEL voice dialogs, and SMS-over-IMS.
pub struct SipUa {
    pub cfg: SipUaConfig,
    pub reg_state: ImsRegState,
    pub last_reg_code: i32,
    pub reg_expires_secs: u64,
    pub active_rat: RadioTech,
    pub service_routes: Vec<String>,
    pub associated_uris: Vec<String>,
    pub security_verify: Option<String>,
    pub negotiated_sec: Option<SecurityAgreement>,
    reg_call_id: String,
    reg_sub_call_id: Option<String>,
    reg_from_tag: String,
    instance_id: String,
    reg_cseq: u32,
    next_call_id: u32,
    branch_seq: u32,
    last_auth_header: Option<String>,
    dialogs: BTreeMap<u32, SipCallDialog>,
    cell_plmn: Option<String>,
    cell_tac: Option<u32>,
    cell_id: Option<u64>,
}

impl fmt::Debug for SipUa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SipUa")
            .field("cfg", &self.cfg)
            .field("reg_state", &self.reg_state)
            .field("last_reg_code", &self.last_reg_code)
            .field("service_routes_count", &self.service_routes.len())
            .field("dialogs_count", &self.dialogs.len())
            .finish()
    }
}

impl Drop for SipUa {
    fn drop(&mut self) {
        if let Some(auth) = &mut self.last_auth_header {
            zeroize_string(auth);
        }
        for u in &mut self.associated_uris {
            zeroize_string(u);
        }
        if let Some(plmn) = &mut self.cell_plmn {
            zeroize_string(plmn);
        }
        self.cell_tac = None;
        self.cell_id = None;
    }
}

fn synthetic_instance_id(spi_c: u32, spi_s: u32, seq: u64) -> String {
    let mut a = (u64::from(spi_c) << 32) | u64::from(spi_s);
    let mut b = seq.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x6a09_e667_bb67_ae85;
    a = (a ^ (a >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    a = (a ^ (a >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    a ^= a >> 31;
    b = (b ^ (b >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    b = (b ^ (b >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    b ^= b >> 31;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a.to_be_bytes());
    bytes[8..].copy_from_slice(&b.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

impl SipUa {
    pub fn new(cfg: SipUaConfig) -> Self {
        static REG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = REG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let host = format_sip_host(cfg.ue_ip);
        Self {
            reg_call_id: format!("oneios-reg-{}-{seq}@{host}", cfg.spi_c),
            reg_sub_call_id: None,
            reg_from_tag: format!("reg{}-{seq}", cfg.spi_c),
            instance_id: synthetic_instance_id(cfg.spi_c, cfg.spi_s, seq),
            reg_cseq: 0,
            next_call_id: 1,
            branch_seq: 1,
            reg_expires_secs: 3600,
            active_rat: RadioTech::Lte,
            service_routes: Vec::new(),
            associated_uris: Vec::new(),
            security_verify: None,
            negotiated_sec: None,
            reg_state: ImsRegState::Unregistered,
            last_reg_code: 0,
            last_auth_header: None,
            dialogs: BTreeMap::new(),
            cell_plmn: None,
            cell_tac: None,
            cell_id: None,
            cfg,
        }
    }

    pub fn set_active_rat(&mut self, rat: RadioTech) {
        self.active_rat = rat;
    }

    /// Stores non-logged serving cell identity in memory for `P-Access-Network-Info` and NANP inference.
    pub fn set_cell_identity(&mut self, plmn: Option<&str>, tac: Option<u32>, cell_id: Option<u64>) {
        if let Some(old) = &mut self.cell_plmn {
            zeroize_string(old);
        }
        self.cell_plmn = plmn.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        self.cell_tac = tac;
        self.cell_id = cell_id;
    }

    pub fn p_access_network_info(&self) -> String {
        let valid_plmn =
            self.cell_plmn.as_deref().filter(|p| (5..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
        match self.active_rat {
            RadioTech::Nr => {
                if let (Some(plmn), Some(tac), Some(cid)) = (valid_plmn, self.cell_tac, self.cell_id) {
                    format!(
                        "3GPP-NR-FDD;utran-cell-id-3gpp={plmn}{:06x}{:09x}",
                        tac & 0x00ff_ffff,
                        cid & 0x000f_ffff_ffff
                    )
                } else {
                    "3GPP-NR-FDD".to_owned()
                }
            }
            RadioTech::Iwlan => "IEEE-802.11".to_owned(),
            _ => {
                if let (Some(plmn), Some(tac), Some(cid)) = (valid_plmn, self.cell_tac, self.cell_id) {
                    format!("3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={plmn}{:04x}{:07x}", tac & 0xffff, cid & 0x0fff_ffff)
                } else {
                    "3GPP-E-UTRAN-FDD".to_owned()
                }
            }
        }
    }

    pub fn reg_call_id(&self) -> &str {
        &self.reg_call_id
    }

    pub fn reg_sub_call_id(&self) -> Option<&str> {
        self.reg_sub_call_id.as_deref()
    }

    fn next_branch(&mut self) -> String {
        let b = self.branch_seq;
        self.branch_seq = self.branch_seq.wrapping_add(1);
        format!("z9hG4bK-oneios-{b:08x}")
    }

    fn preferred_public_uri(&self) -> &str {
        self.associated_uris
            .iter()
            .find(|u| {
                u.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("sip:"))
                    || u.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("sips:"))
            })
            .or_else(|| self.associated_uris.first())
            .map_or(self.cfg.impu.as_str(), String::as_str)
    }

    fn is_e164_uri(uri: &str) -> bool {
        let user = Self::user_part_of(uri).split(';').next().unwrap_or("");
        user.starts_with('+')
            && user[1..].bytes().filter(|b| b.is_ascii_digit()).count() >= 4
            && user[1..].chars().all(|c| c.is_ascii_digit() || c == '-')
    }

    fn preferred_call_uri(&self) -> &str {
        let has_sip_scheme = |u: &str| {
            u.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("sip:"))
                || u.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("sips:"))
        };
        let has_tel_scheme = |u: &str| u.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tel:"));
        self.associated_uris
            .iter()
            .find(|u| has_sip_scheme(u) && Self::is_e164_uri(u))
            .or_else(|| self.associated_uris.iter().find(|u| has_tel_scheme(u) && Self::is_e164_uri(u)))
            .or_else(|| self.associated_uris.iter().find(|u| !u.eq_ignore_ascii_case(&self.cfg.impu)))
            .map_or_else(|| self.preferred_public_uri(), String::as_str)
    }

    fn user_part_of(uri: &str) -> &str {
        uri.strip_prefix("sip:")
            .or_else(|| uri.strip_prefix("sips:"))
            .or_else(|| uri.strip_prefix("tel:"))
            .or_else(|| uri.strip_prefix("SIP:"))
            .or_else(|| uri.strip_prefix("SIPS:"))
            .or_else(|| uri.strip_prefix("TEL:"))
            .unwrap_or(uri)
            .split('@')
            .next()
            .unwrap_or("oneios")
    }

    fn contact_header_for_user(&self, user: &str, port: u16, include_sms: bool) -> String {
        let host = format_sip_host(self.cfg.ue_ip);
        let tp = self.cfg.transport.uri_param();
        let sms_tag = if include_sms { ";+g.3gpp.smsip" } else { "" };
        format!(
            "<sip:{user}@{host}:{port};transport={tp}>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"{sms_tag}"
        )
    }

    fn reg_contact_header(&self, port: u16, include_sms: bool) -> String {
        format!(
            "{};+sip.instance=\"<{}>\"",
            self.contact_header_for_user(Self::user_part_of(&self.cfg.impu), port, include_sms),
            self.instance_id
        )
    }

    fn contact_header(&self, port: u16, include_sms: bool) -> String {
        self.contact_header_for_user(Self::user_part_of(self.preferred_public_uri()), port, include_sms)
    }

    fn invite_contact_header(&self, port: u16) -> String {
        format!(
            "{};audio;+sip.instance=\"<{}>\"",
            self.contact_header_for_user(Self::user_part_of(self.preferred_call_uri()), port, false),
            self.instance_id
        )
    }

    fn security_client_header(&self) -> String {
        let offers = [
            SecurityAgreement::new_client(
                IpsecIntegrityAlg::HmacSha196,
                IpsecEncAlg::Null,
                self.cfg.spi_c,
                self.cfg.spi_s,
                self.cfg.port_c,
                self.cfg.port_s,
            ),
            SecurityAgreement::new_client(
                IpsecIntegrityAlg::HmacSha196,
                IpsecEncAlg::AesCbc,
                self.cfg.spi_c,
                self.cfg.spi_s,
                self.cfg.port_c,
                self.cfg.port_s,
            ),
            SecurityAgreement::new_client(
                IpsecIntegrityAlg::HmacSha256128,
                IpsecEncAlg::AesCbc,
                self.cfg.spi_c,
                self.cfg.spi_s,
                self.cfg.port_c,
                self.cfg.port_s,
            ),
        ];
        format_security_client(&offers)
    }

    fn pcscf_route_header(&self) -> String {
        format!("<sip:{}:{};lr>", format_sip_host(self.cfg.pcscf_ip), self.cfg.pcscf_port)
    }

    pub fn active_pcscf_route_header(&self) -> String {
        format!("<sip:{}:{};lr>", format_sip_host(self.cfg.pcscf_ip), self.active_pcscf_port())
    }

    fn initial_route_set(&self) -> Vec<String> {
        let pcscf = self.active_pcscf_route_header();
        let mut routes = Vec::with_capacity(1 + self.service_routes.len());
        routes.push(pcscf.clone());
        for sr in &self.service_routes {
            if sr != &pcscf {
                routes.push(sr.clone());
            }
        }
        routes
    }

    /// Builds a protected re-`REGISTER` refresh request (`Via: ...:{port_s}`).
    pub fn build_refresh_register(&mut self) -> SipMessage {
        self.reg_cseq += 1;
        let uri = format!("sip:{}", self.cfg.domain);
        let mut msg = SipMessage::request("REGISTER", &uri);
        let host = format_sip_host(self.cfg.ue_ip);
        let branch = self.next_branch();
        msg.push_header(
            "Via",
            format!(
                "SIP/2.0/{} {host}:{};branch={branch}{}",
                self.cfg.transport.via_proto(),
                self.cfg.port_s,
                self.cfg.transport.via_rport_suffix()
            ),
        );
        msg.push_header("Max-Forwards", "70");
        msg.push_header("Route", self.active_pcscf_route_header());
        msg.push_header("From", format!("<{}>;tag={}", self.cfg.impu, self.reg_from_tag));
        msg.push_header("To", format!("<{}>", self.cfg.impu));
        msg.push_header("Call-ID", self.reg_call_id.clone());
        msg.push_header("CSeq", format!("{} REGISTER", self.reg_cseq));
        msg.push_header("Contact", self.reg_contact_header(self.cfg.port_s, true));
        msg.push_header("Expires", "600000");
        msg.push_header("Supported", "path, gruu, sec-agree");
        msg.push_header("Require", "sec-agree");
        msg.push_header("Proxy-Require", "sec-agree");
        msg.push_header("Security-Client", self.security_client_header());
        if let Some(sv) = &self.security_verify {
            msg.push_header("Security-Verify", sv.clone());
        }
        msg.push_header("P-Access-Network-Info", self.p_access_network_info());
        let auth_hdr = self.last_auth_header.clone().unwrap_or_else(|| {
            format!(
                "Digest username=\"{}\", realm=\"{}\", uri=\"{uri}\", nonce=\"\", response=\"\"",
                self.cfg.impi, self.cfg.domain
            )
        });
        msg.push_header("Authorization", auth_hdr);
        msg
    }

    /// Builds initial unprotected TS 24.229 `REGISTER` with `Security-Client` IPsec offer.
    pub fn build_initial_register(&mut self) -> SipMessage {
        self.reg_cseq += 1;
        self.reg_state = ImsRegState::Registering;
        if let Some(auth) = &mut self.last_auth_header {
            zeroize_string(auth);
        }
        self.last_auth_header = None;
        let uri = format!("sip:{}", self.cfg.domain);
        let mut msg = SipMessage::request("REGISTER", &uri);
        let host = format_sip_host(self.cfg.ue_ip);
        let branch = self.next_branch();
        msg.push_header(
            "Via",
            format!(
                "SIP/2.0/{} {host}:{};branch={branch}{}",
                self.cfg.transport.via_proto(),
                self.cfg.port_c,
                self.cfg.transport.via_rport_suffix()
            ),
        );
        msg.push_header("Max-Forwards", "70");
        msg.push_header("Route", self.pcscf_route_header());
        msg.push_header("From", format!("<{}>;tag={}", self.cfg.impu, self.reg_from_tag));
        msg.push_header("To", format!("<{}>", self.cfg.impu));
        msg.push_header("Call-ID", self.reg_call_id.clone());
        msg.push_header("CSeq", format!("{} REGISTER", self.reg_cseq));
        msg.push_header("Contact", self.reg_contact_header(self.cfg.port_s, true));
        msg.push_header("Expires", "600000");
        msg.push_header("Supported", "path, gruu, sec-agree");
        msg.push_header("Require", "sec-agree");
        msg.push_header("Proxy-Require", "sec-agree");
        msg.push_header("Security-Client", self.security_client_header());
        msg.push_header("P-Access-Network-Info", self.p_access_network_info());
        msg.push_header(
            "Authorization",
            format!(
                "Digest username=\"{}\", realm=\"{}\", uri=\"{uri}\", nonce=\"\", response=\"\"",
                self.cfg.impi, self.cfg.domain
            ),
        );
        msg
    }

    /// Processes `401` / `200` / error responses to `REGISTER`, driving SIM AKA + IPsec SA setup + `AUTS` resync.
    pub fn handle_register_response(
        &mut self,
        resp: &SipMessage,
        sim_aka: &dyn SimAkaBackend,
        timeout: Duration,
    ) -> Result<RegisterStep, SipError> {
        let SipStartLine::Response { code, .. } = &resp.start else {
            return Err(SipError::InvalidState);
        };
        self.last_reg_code = *code;

        if (100..200).contains(code) {
            return Ok(RegisterStep::Provisional { sip_code: *code });
        }

        if *code == 200 {
            self.service_routes.clear();
            for sr in resp.headers_all("Service-Route") {
                for item in split_csv_preserving_angles(sr) {
                    self.service_routes.push(item);
                }
            }
            self.associated_uris.clear();
            for pau in resp.headers_all("P-Associated-URI") {
                for item in split_csv_preserving_angles(pau) {
                    let uri = extract_addr_spec(&item);
                    if !uri.is_empty() {
                        self.associated_uris.push(uri);
                    }
                }
            }
            let contacts: Vec<String> =
                resp.headers_all("Contact").into_iter().flat_map(split_csv_preserving_angles).collect();
            let parsed_exp = contacts
                .iter()
                .filter(|c| contact_matches_ue(c, self.cfg.ue_ip, self.cfg.port_s))
                .find_map(|c| extract_uri_param(c, "expires").and_then(|v| v.parse::<u64>().ok()))
                .or_else(|| {
                    contacts.iter().find_map(|c| extract_uri_param(c, "expires").and_then(|v| v.parse::<u64>().ok()))
                })
                .or_else(|| resp.header("Expires").and_then(|v| v.trim().parse::<u64>().ok()))
                .unwrap_or(3600);
            self.reg_expires_secs = parsed_exp.clamp(60, 3600);
            self.reg_state = ImsRegState::Registered;
            return Ok(RegisterStep::Registered { sip_code: *code });
        }

        if *code == 401 {
            let www_auth =
                resp.header("WWW-Authenticate").ok_or(SipError::Aka(AkaError::MissingField("WWW-Authenticate")))?;
            let ch = parse_www_authenticate(www_auth).map_err(SipError::Aka)?;
            let sec_srv_vals = resp.headers_all("Security-Server");
            let (sec, sec_verify) = if sec_srv_vals.is_empty() {
                let sec = self.negotiated_sec.clone().ok_or(SipError::NoSecurityServer)?;
                let sv = self.security_verify.clone().unwrap_or_else(|| format_security_verify(&sec));
                (sec, sv)
            } else {
                let sec_srv_hdr =
                    sec_srv_vals.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ");
                let sec_offers = parse_security_server(&sec_srv_hdr);
                let sec = sec_offers.into_iter().next().ok_or(SipError::NoSecurityServer)?;
                (sec, sec_srv_hdr)
            };
            self.security_verify = Some(sec_verify.clone());
            self.negotiated_sec = Some(sec.clone());

            let auth_res = sim_aka
                .authenticate_aka(&ch.rand, &ch.autn, timeout)
                .map_err(|e| SipError::SimAuthFailed(e.to_string()))?;

            self.reg_cseq += 1;
            let uri = format!("sip:{}", self.cfg.domain);
            let host = format_sip_host(self.cfg.ue_ip);
            let branch = self.next_branch();

            let (via_port, route_hdr) = match &auth_res {
                SimAuthResult::Success(_) => (self.cfg.port_s, self.active_pcscf_route_header()),
                SimAuthResult::AutsResync(_) => (self.cfg.port_c, self.pcscf_route_header()),
            };
            let mut msg = SipMessage::request("REGISTER", &uri);
            msg.push_header(
                "Via",
                format!(
                    "SIP/2.0/{} {host}:{via_port};branch={branch}{}",
                    self.cfg.transport.via_proto(),
                    self.cfg.transport.via_rport_suffix()
                ),
            );
            msg.push_header("Max-Forwards", "70");
            msg.push_header("Route", route_hdr);
            msg.push_header("From", format!("<{}>;tag={}", self.cfg.impu, self.reg_from_tag));
            msg.push_header("To", format!("<{}>", self.cfg.impu));
            msg.push_header("Call-ID", self.reg_call_id.clone());
            msg.push_header("CSeq", format!("{} REGISTER", self.reg_cseq));
            msg.push_header("Contact", self.reg_contact_header(self.cfg.port_s, true));
            msg.push_header("Expires", "600000");
            msg.push_header("Supported", "path, gruu, sec-agree");
            msg.push_header("Require", "sec-agree");
            msg.push_header("Proxy-Require", "sec-agree");
            msg.push_header("Security-Client", self.security_client_header());
            msg.push_header("Security-Verify", sec_verify);
            msg.push_header("P-Access-Network-Info", self.p_access_network_info());

            match &auth_res {
                SimAuthResult::AutsResync(auts) => {
                    let auth = build_authorization_header(
                        &ch,
                        &self.cfg.impi,
                        "REGISTER",
                        &uri,
                        "00000001",
                        "oneios01",
                        None,
                        Some(auts),
                    );
                    msg.push_header("Authorization", auth.value.clone());
                    return Ok(RegisterStep::SendAuthRetry { register_msg: msg });
                }
                SimAuthResult::Success(keys) => {
                    let auth = build_authorization_header_with_keys(
                        &ch,
                        &self.cfg.impi,
                        "REGISTER",
                        &uri,
                        "00000001",
                        "oneios01",
                        Some(&keys.res),
                        Some((&keys.ik, &keys.ck)),
                        None,
                    );
                    if let Some(old) = &mut self.last_auth_header {
                        zeroize_string(old);
                    }
                    self.last_auth_header = Some(auth.value.clone());
                    msg.push_header("Authorization", auth.value.clone());
                    let bundle = ImsIpsecBundle::from_negotiation(
                        self.cfg.ue_ip,
                        self.cfg.pcscf_ip,
                        self.cfg.port_c,
                        self.cfg.port_s,
                        self.cfg.spi_c,
                        self.cfg.spi_s,
                        sec.port_c,
                        sec.port_s,
                        sec.spi_c,
                        sec.spi_s,
                        sec.alg,
                        &keys.ik,
                        sec.ealg,
                        &keys.ck,
                        1000,
                    );
                    return Ok(RegisterStep::NeedIpsecAndAuth {
                        bundle: Box::new(bundle),
                        pcscf_port_s: sec.port_s,
                        register_msg: msg,
                    });
                }
            }
        }

        self.reg_state = ImsRegState::Failed;
        Ok(RegisterStep::Failed { sip_code: *code })
    }

    /// Builds a 3GPP TS 24.229 §5.1.1.3 `SUBSCRIBE Event: reg` over the protected P-CSCF port.
    pub fn build_reg_subscribe(&mut self) -> SipMessage {
        let pub_uri = self.preferred_public_uri().to_owned();
        let host = format_sip_host(self.cfg.ue_ip);
        let branch = self.next_branch();
        let sub_seq = self.branch_seq;
        let call_id = format!("oneios-sub-{}-{sub_seq}@{host}", self.cfg.spi_c);
        self.reg_sub_call_id = Some(call_id.clone());
        let routes = self.initial_route_set();

        let mut msg = SipMessage::request("SUBSCRIBE", &pub_uri);
        msg.push_header(
            "Via",
            format!(
                "SIP/2.0/{} {host}:{};branch={branch}{}",
                self.cfg.transport.via_proto(),
                self.cfg.port_s,
                self.cfg.transport.via_rport_suffix()
            ),
        );
        msg.push_header("Max-Forwards", "70");
        for sr in &routes {
            msg.push_header("Route", sr.clone());
        }
        msg.push_header("From", format!("<{pub_uri}>;tag=sub{}-{sub_seq}", self.cfg.spi_c));
        msg.push_header("To", format!("<{pub_uri}>"));
        msg.push_header("P-Preferred-Identity", format!("<{pub_uri}>"));
        msg.push_header("Call-ID", call_id);
        msg.push_header("CSeq", "1 SUBSCRIBE");
        msg.push_header("Contact", self.contact_header(self.cfg.port_s, false));
        msg.push_header("Event", "reg");
        msg.push_header("Accept", "application/reginfo+xml");
        msg.push_header("Expires", "600000");
        msg.push_header("Supported", "path, gruu, sec-agree");
        msg.push_header("Proxy-Require", "sec-agree");
        if let Some(sv) = &self.security_verify {
            msg.push_header("Security-Verify", sv.clone());
        }
        msg.push_header("P-Access-Network-Info", self.p_access_network_info());
        msg.push_header("Allow-Events", "reg");
        msg
    }

    pub fn active_pcscf_port(&self) -> u16 {
        self.negotiated_sec.as_ref().map_or(self.cfg.pcscf_port, |s| s.port_s)
    }

    pub fn active_pcscf_port_c(&self) -> u16 {
        self.negotiated_sec.as_ref().map_or(self.cfg.pcscf_port, |s| s.port_c)
    }

    pub fn dialog(&self, call_id: u32) -> Option<&SipCallDialog> {
        self.dialogs.get(&call_id)
    }

    pub fn set_dialog_via_tcp(&mut self, call_id: u32, via_tcp: bool) {
        if let Some(dlg) = self.dialogs.get_mut(&call_id) {
            dlg.via_tcp = via_tcp;
        }
    }

    pub fn has_active_dialogs(&self) -> bool {
        self.dialogs.values().any(|d| !matches!(d.phase, SipCallPhase::Ended | SipCallPhase::Failed))
    }

    fn prune_closed_dialogs(&mut self) {
        if self.dialogs.len() < 16 {
            return;
        }
        let closed_ids: Vec<u32> = self
            .dialogs
            .iter()
            .filter(|(_, d)| matches!(d.phase, SipCallPhase::Ended | SipCallPhase::Failed))
            .map(|(&id, _)| id)
            .collect();
        let excess = closed_ids.len().saturating_sub(4);
        for id in closed_ids.into_iter().take(excess) {
            self.dialogs.remove(&id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_invite_msg(
        &self,
        target_uri: &str,
        branch: &str,
        local_tag: &str,
        sip_call_id: &str,
        cseq: u32,
        rtp_port: u16,
        min_se: u32,
        session_expires: u32,
        initial_routes: &[String],
    ) -> SipMessage {
        let host = format_sip_host(self.cfg.ue_ip);
        let call_uri = self.preferred_call_uri();
        let mut p = SdpOfferParams::default_ims(self.cfg.ue_ip, rtp_port);
        p.session_ver = u64::from(cseq);
        let sdp = build_sdp_offer(&p);
        let mut msg = SipMessage::request("INVITE", target_uri);
        msg.push_header(
            "Via",
            format!(
                "SIP/2.0/{} {host}:{};branch={branch}{}",
                self.cfg.transport.via_proto(),
                self.cfg.port_s,
                self.cfg.transport.via_rport_suffix()
            ),
        );
        msg.push_header("Max-Forwards", "70");
        for sr in initial_routes {
            msg.push_header("Route", sr.clone());
        }
        msg.push_header("From", format!("<{call_uri}>;tag={local_tag}"));
        msg.push_header("To", format!("<{target_uri}>"));
        msg.push_header("P-Preferred-Identity", format!("<{call_uri}>"));
        msg.push_header("Call-ID", sip_call_id.to_owned());
        msg.push_header("CSeq", format!("{cseq} INVITE"));
        msg.push_header("Contact", self.invite_contact_header(self.cfg.port_s));
        msg.push_header("Supported", "100rel, precondition, timer, replaces");
        msg.push_header("Session-Expires", session_expires.to_string());
        msg.push_header("Min-SE", min_se.to_string());
        msg.push_header("P-Early-Media", "supported");
        msg.push_header("Proxy-Require", "sec-agree");
        msg.push_header("P-Access-Network-Info", self.p_access_network_info());
        msg.push_header("P-Preferred-Service", "urn:urn-7:3gpp-service.ims.icsi.mmtel");
        msg.push_header("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, MESSAGE");
        msg.push_header("Accept-Contact", "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"");
        if let Some(sv) = &self.security_verify {
            msg.push_header("Security-Verify", sv.clone());
        }
        msg.push_header("Content-Type", "application/sdp");
        msg.body = sdp.into_bytes();
        msg
    }

    /// Starts an outgoing VoLTE/VoNR call (`INVITE` with SDP offer) for `call_id`.
    pub fn start_outgoing_invite(&mut self, call_id: u32, callee: &str, rtp_port: u16) -> SipMessage {
        self.prune_closed_dialogs();
        let target_uri =
            normalize_callee_uri_for(callee, &self.cfg.domain, self.cell_plmn.as_deref(), &self.associated_uris);
        let host = format_sip_host(self.cfg.ue_ip);
        let sip_call_id = format!("oneios-call-{call_id}-{}@{host}", self.cfg.spi_c);
        let local_tag = format!("c{call_id}t{}", self.cfg.spi_c);
        let branch = self.next_branch();
        let initial_routes = self.initial_route_set();
        let msg = self.build_invite_msg(
            &target_uri,
            &branch,
            &local_tag,
            &sip_call_id,
            1,
            rtp_port,
            1800,
            1800,
            &initial_routes,
        );

        self.dialogs.insert(
            call_id,
            SipCallDialog {
                call_id,
                sip_call_id,
                remote_uri: target_uri.clone(),
                local_tag,
                remote_tag: None,
                route_set: initial_routes,
                remote_target: None,
                local_cseq: 1,
                invite_cseq: 1,
                remote_cseq: 0,
                local_rtp_port: rtp_port,
                update_sent: false,
                phase: SipCallPhase::Dialing,
                outgoing: true,
                invite_branch: branch,
                invite_uri: target_uri,
                via_tcp: self.cfg.transport == SipTransportKind::Tcp,
                min_se: 1800,
                session_timer_retried: false,
                remote_media: None,
                pending_offer_sdp: None,
            },
        );
        msg
    }

    pub fn mark_call_failed(&mut self, call_id: u32, sip_code: i32) -> Option<SipCallAction> {
        let dlg = self.dialogs.get_mut(&call_id)?;
        dlg.phase = SipCallPhase::Failed;
        Some(SipCallAction::StateChanged { call_id, phase: SipCallPhase::Failed, sip_code, media: None })
    }

    pub fn find_call_by_sip_id(&self, sip_call_id: &str) -> Option<u32> {
        self.dialogs.values().find(|d| d.sip_call_id == sip_call_id).map(|d| d.call_id)
    }

    /// Processes a SIP response belonging to a call dialog (`100`, `180`, `183`+`PRACK`/`UPDATE`, `200`+`ACK`, `4xx..6xx`).
    pub fn handle_call_response(&mut self, call_id: u32, resp: &SipMessage) -> Result<Vec<SipCallAction>, SipError> {
        let SipStartLine::Response { code, .. } = &resp.start else {
            return Err(SipError::InvalidState);
        };
        let Some((cseq_num, cseq_method)) = resp.cseq() else {
            return Err(SipError::InvalidState);
        };
        let cseq_method = cseq_method.to_owned();
        let branch_prack = self.next_branch();
        let branch_update = self.next_branch();
        let branch_422 = self.next_branch();
        let host = format_sip_host(self.cfg.ue_ip);
        let via_proto = self.cfg.transport.via_proto();
        let via_rport = self.cfg.transport.via_rport_suffix();
        let port_s = self.cfg.port_s;
        let sv = self.security_verify.clone();
        let call_uri = self.preferred_call_uri().to_owned();
        let contact = self.invite_contact_header(port_s);
        let pani = self.p_access_network_info();
        let pcscf_route = self.active_pcscf_route_header();
        let pcscf_host = format_sip_host(self.cfg.pcscf_ip);
        let ue_ip = self.cfg.ue_ip;
        let initial_routes = self.initial_route_set();

        // Parse Record-Route headers in reverse per RFC 3261 §12.1.2, preserving P-CSCF first.
        let mut reversed_rr: Vec<String> =
            resp.headers_all("Record-Route").into_iter().flat_map(split_csv_preserving_angles).collect();
        reversed_rr.reverse();
        if !reversed_rr.is_empty() && !reversed_rr[0].contains(&pcscf_host) {
            reversed_rr.insert(0, pcscf_route);
        }

        let dlg_closed = {
            let dlg = self.dialogs.get(&call_id).ok_or(SipError::UnknownDialog)?;
            matches!(dlg.phase, SipCallPhase::Ended | SipCallPhase::Failed)
        };
        if dlg_closed {
            let dlg = self.dialogs.get(&call_id).ok_or(SipError::UnknownDialog)?;
            let mut actions = Vec::new();
            if *code >= 300 && cseq_method == "INVITE" {
                let ack_uri = if !dlg.invite_uri.is_empty() {
                    dlg.invite_uri.clone()
                } else {
                    dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone())
                };
                let ack_branch =
                    if !dlg.invite_branch.is_empty() { dlg.invite_branch.as_str() } else { branch_prack.as_str() };
                let to_hdr = match &dlg.remote_tag {
                    Some(rt) => format!("<{}>;tag={rt}", dlg.remote_uri),
                    None => format!("<{}>", dlg.remote_uri),
                };
                let mut ack = SipMessage::request("ACK", &ack_uri);
                ack.push_header("Via", format!("SIP/2.0/{via_proto} {host}:{port_s};branch={ack_branch}{via_rport}"));
                ack.push_header("Max-Forwards", "70");
                for r in &dlg.route_set {
                    ack.push_header("Route", r.clone());
                }
                ack.push_header("From", format!("<{call_uri}>;tag={}", dlg.local_tag));
                ack.push_header("To", to_hdr);
                ack.push_header("Call-ID", dlg.sip_call_id.clone());
                ack.push_header("CSeq", format!("{cseq_num} ACK"));
                if let Some(sv) = &sv {
                    ack.push_header("Security-Verify", sv.clone());
                }
                actions.push(SipCallAction::SendMessage(ack));
            }
            return Ok(actions);
        }

        let mut retry_422_params: Option<(String, String, String, u32, u16, u32)> = None;
        let mut actions = Vec::new();
        {
            let dlg = self.dialogs.get_mut(&call_id).ok_or(SipError::UnknownDialog)?;
            if let Some(rt) = resp.to_tag() {
                dlg.remote_tag = Some(rt.to_owned());
            }
            if let Some(c) = resp.header("Contact") {
                dlg.remote_target = Some(extract_addr_spec(c));
            }
            if !reversed_rr.is_empty() && ((*code >= 180 && *code < 200) || *code == 200) {
                dlg.route_set = reversed_rr;
            }

            let to_hdr = match &dlg.remote_tag {
                Some(rt) => format!("<{}>;tag={rt}", dlg.remote_uri),
                None => format!("<{}>", dlg.remote_uri),
            };
            let push_common_headers = |msg: &mut SipMessage, branch: &str, cseq: String| {
                msg.push_header("Via", format!("SIP/2.0/{via_proto} {host}:{port_s};branch={branch}{via_rport}"));
                msg.push_header("Max-Forwards", "70");
                for r in &dlg.route_set {
                    msg.push_header("Route", r.clone());
                }
                msg.push_header("From", format!("<{call_uri}>;tag={}", dlg.local_tag));
                msg.push_header("To", to_hdr.clone());
                msg.push_header("Call-ID", dlg.sip_call_id.clone());
                msg.push_header("CSeq", cseq);
                if let Some(sv) = &sv {
                    msg.push_header("Security-Verify", sv.clone());
                }
            };

            if (100..200).contains(code) {
                let mut body_str = String::new();
                if *code == 180 || *code == 183 {
                    dlg.phase = SipCallPhase::Alerting;
                    if !resp.body.is_empty() {
                        body_str = String::from_utf8_lossy(&resp.body).into_owned();
                        if let Some(m) = parse_sdp(&body_str) {
                            dlg.remote_media = Some(m);
                        }
                    }
                    actions.push(SipCallAction::StateChanged {
                        call_id,
                        phase: dlg.phase,
                        sip_code: *code,
                        media: dlg.remote_media.clone(),
                    });
                }
                let has_require_token =
                    |tok: &str| resp.headers_all("Require").iter().any(|h| h.to_ascii_lowercase().contains(tok));
                let has_supported_token =
                    |tok: &str| resp.headers_all("Supported").iter().any(|h| h.to_ascii_lowercase().contains(tok));
                let needs_100rel = has_require_token("100rel");
                if needs_100rel {
                    if let Some(rseq) = resp.header("RSeq").and_then(|s| s.trim().parse::<u32>().ok()) {
                        dlg.local_cseq += 1;
                        let req_uri = dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone());
                        let mut prack = SipMessage::request("PRACK", &req_uri);
                        push_common_headers(&mut prack, &branch_prack, format!("{} PRACK", dlg.local_cseq));
                        prack.push_header("RAck", format!("{rseq} {cseq_num} {cseq_method}"));
                        prack.push_header("P-Access-Network-Info", pani.clone());
                        actions.push(SipCallAction::SendMessage(prack));
                    }
                }
                let sdp_has_qos = body_str.contains("a=curr:qos")
                    || body_str.contains("a=des:qos")
                    || body_str.contains("a=conf:qos");
                let needs_precondition_update = *code == 183
                    && !dlg.update_sent
                    && (has_require_token("precondition") || has_supported_token("precondition") || sdp_has_qos);
                if needs_precondition_update {
                    dlg.update_sent = true;
                    dlg.local_cseq += 1;
                    let mut p = SdpOfferParams::default_ims(ue_ip, dlg.local_rtp_port);
                    p.session_ver += u64::from(dlg.local_cseq);
                    let upd_sdp = build_sdp_offer(&p);
                    let req_uri = dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone());
                    let mut update = SipMessage::request("UPDATE", &req_uri);
                    push_common_headers(&mut update, &branch_update, format!("{} UPDATE", dlg.local_cseq));
                    update.push_header("Contact", contact);
                    update.push_header("Supported", "100rel, precondition");
                    update.push_header("Proxy-Require", "sec-agree");
                    update.push_header("P-Access-Network-Info", pani);
                    update.push_header("Content-Type", "application/sdp");
                    update.body = upd_sdp.into_bytes();
                    actions.push(SipCallAction::SendMessage(update));
                }
                return Ok(actions);
            }

            if *code == 200 {
                if cseq_method == "INVITE" {
                    if !resp.body.is_empty() {
                        let sdp_str = String::from_utf8_lossy(&resp.body);
                        if let Some(m) = parse_sdp(&sdp_str) {
                            dlg.remote_media = Some(m);
                        }
                    }
                    dlg.phase = if dlg.remote_media.as_ref().is_some_and(|m| m.direction == SdpDirection::SendOnly) {
                        SipCallPhase::Holding
                    } else {
                        SipCallPhase::Active
                    };
                    let ack_uri = dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone());
                    let mut ack = SipMessage::request("ACK", &ack_uri);
                    push_common_headers(&mut ack, &branch_prack, format!("{cseq_num} ACK"));
                    actions.push(SipCallAction::SendMessage(ack));
                    actions.push(SipCallAction::StateChanged {
                        call_id,
                        phase: dlg.phase,
                        sip_code: 200,
                        media: dlg.remote_media.clone(),
                    });
                } else if cseq_method == "UPDATE" {
                    if !resp.body.is_empty() {
                        let sdp_str = String::from_utf8_lossy(&resp.body);
                        if let Some(m) = parse_sdp(&sdp_str) {
                            dlg.remote_media = Some(m);
                        }
                    }
                } else if cseq_method == "BYE" || cseq_method == "CANCEL" {
                    dlg.phase = SipCallPhase::Ended;
                    actions.push(SipCallAction::StateChanged {
                        call_id,
                        phase: SipCallPhase::Ended,
                        sip_code: 200,
                        media: None,
                    });
                }
                return Ok(actions);
            }

            // >= 300 failure response
            if cseq_method == "INVITE" {
                let ack_uri = if !dlg.invite_uri.is_empty() {
                    dlg.invite_uri.clone()
                } else {
                    dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone())
                };
                let mut ack = SipMessage::request("ACK", &ack_uri);
                let ack_branch =
                    if !dlg.invite_branch.is_empty() { dlg.invite_branch.as_str() } else { branch_prack.as_str() };
                push_common_headers(&mut ack, ack_branch, format!("{cseq_num} ACK"));
                actions.push(SipCallAction::SendMessage(ack));

                if *code == 422 && !dlg.session_timer_retried {
                    let parsed_min_se = resp
                        .header("Min-SE")
                        .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                        .unwrap_or(1800)
                        .clamp(90, 86400);
                    dlg.session_timer_retried = true;
                    dlg.min_se = parsed_min_se;
                    dlg.local_cseq += 1;
                    dlg.invite_cseq = dlg.local_cseq;
                    dlg.invite_branch = branch_422.clone();
                    dlg.remote_tag = None;
                    dlg.phase = SipCallPhase::Dialing;
                    retry_422_params = Some((
                        ack_uri,
                        dlg.local_tag.clone(),
                        dlg.sip_call_id.clone(),
                        dlg.local_cseq,
                        dlg.local_rtp_port,
                        parsed_min_se,
                    ));
                }
            } else if (cseq_method == "PRACK" || cseq_method == "UPDATE")
                && matches!(*code, 405 | 488 | 501)
                && matches!(dlg.phase, SipCallPhase::Dialing | SipCallPhase::Alerting)
            {
                // Non-fatal refusal of optional PRACK/UPDATE while INVITE transaction is still pending.
                return Ok(actions);
            }

            if retry_422_params.is_none() {
                dlg.phase = SipCallPhase::Failed;
                actions.push(SipCallAction::StateChanged {
                    call_id,
                    phase: SipCallPhase::Failed,
                    sip_code: *code,
                    media: None,
                });
            }
        }
        if let Some((target_uri, local_tag, sip_call_id, cseq, rtp_port, min_se)) = retry_422_params {
            let retry_invite = self.build_invite_msg(
                &target_uri,
                &branch_422,
                &local_tag,
                &sip_call_id,
                cseq,
                rtp_port,
                min_se,
                min_se.max(1800),
                &initial_routes,
            );
            actions.push(SipCallAction::SendMessage(retry_invite));
        }
        Ok(actions)
    }

    pub fn build_hold_reinvite(&mut self, call_id: u32, hold: bool, rtp_port: u16) -> Result<SipMessage, SipError> {
        let branch = self.next_branch();
        let host = format_sip_host(self.cfg.ue_ip);
        let via_proto = self.cfg.transport.via_proto();
        let via_rport = self.cfg.transport.via_rport_suffix();
        let port_s = self.cfg.port_s;
        let sv = self.security_verify.clone();
        let contact = self.invite_contact_header(self.cfg.port_s);
        let call_uri = self.preferred_call_uri().to_owned();
        let pani = self.p_access_network_info();

        let dlg = self.dialogs.get_mut(&call_id).ok_or(SipError::UnknownDialog)?;
        dlg.local_cseq += 1;
        let dir = if hold { SdpDirection::SendOnly } else { SdpDirection::SendRecv };
        let mut p = SdpOfferParams::default_ims(self.cfg.ue_ip, rtp_port);
        p.direction = dir;
        p.session_ver += u64::from(dlg.local_cseq);
        let sdp = build_sdp_offer(&p);

        let req_uri = dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone());
        let mut msg = SipMessage::request("INVITE", &req_uri);
        msg.push_header("Via", format!("SIP/2.0/{via_proto} {host}:{port_s};branch={branch}{via_rport}"));
        msg.push_header("Max-Forwards", "70");
        for r in &dlg.route_set {
            msg.push_header("Route", r.clone());
        }
        msg.push_header("From", format!("<{call_uri}>;tag={}", dlg.local_tag));
        let to_hdr = match &dlg.remote_tag {
            Some(rt) => format!("<{}>;tag={rt}", dlg.remote_uri),
            None => format!("<{}>", dlg.remote_uri),
        };
        msg.push_header("To", to_hdr);
        msg.push_header("Call-ID", dlg.sip_call_id.clone());
        msg.push_header("CSeq", format!("{} INVITE", dlg.local_cseq));
        msg.push_header("Contact", contact);
        msg.push_header("P-Access-Network-Info", pani);
        if let Some(sv) = &sv {
            msg.push_header("Security-Verify", sv.clone());
        }
        msg.push_header("Content-Type", "application/sdp");
        msg.body = sdp.into_bytes();
        Ok(msg)
    }

    pub fn build_hangup_or_cancel(&mut self, call_id: u32) -> Result<SipMessage, SipError> {
        let branch = self.next_branch();
        let host = format_sip_host(self.cfg.ue_ip);
        let via_proto = self.cfg.transport.via_proto();
        let via_rport = self.cfg.transport.via_rport_suffix();
        let port_s = self.cfg.port_s;
        let sv = self.security_verify.clone();
        let call_uri = self.preferred_call_uri().to_owned();

        let dlg = self.dialogs.get_mut(&call_id).ok_or(SipError::UnknownDialog)?;
        let (method, cseq_num) = match dlg.phase {
            SipCallPhase::Dialing | SipCallPhase::Alerting if dlg.outgoing => ("CANCEL", dlg.invite_cseq),
            _ => {
                dlg.local_cseq += 1;
                ("BYE", dlg.local_cseq)
            }
        };
        let (req_uri, via_branch) = if method == "CANCEL" {
            let uri = if !dlg.invite_uri.is_empty() { dlg.invite_uri.clone() } else { dlg.remote_uri.clone() };
            let br = if !dlg.invite_branch.is_empty() { dlg.invite_branch.clone() } else { branch };
            (uri, br)
        } else {
            (dlg.remote_target.clone().unwrap_or_else(|| dlg.remote_uri.clone()), branch)
        };
        let mut msg = SipMessage::request(method, &req_uri);
        msg.push_header("Via", format!("SIP/2.0/{via_proto} {host}:{port_s};branch={via_branch}{via_rport}"));
        msg.push_header("Max-Forwards", "70");
        for r in &dlg.route_set {
            msg.push_header("Route", r.clone());
        }
        msg.push_header("From", format!("<{call_uri}>;tag={}", dlg.local_tag));
        let to_hdr = match &dlg.remote_tag {
            Some(rt) => format!("<{}>;tag={rt}", dlg.remote_uri),
            None => format!("<{}>", dlg.remote_uri),
        };
        msg.push_header("To", to_hdr);
        msg.push_header("Call-ID", dlg.sip_call_id.clone());
        msg.push_header("CSeq", format!("{cseq_num} {method}"));
        if let Some(sv) = &sv {
            msg.push_header("Security-Verify", sv.clone());
        }
        dlg.phase = SipCallPhase::Ended;
        Ok(msg)
    }

    /// Processes an incoming SIP request (`INVITE`, `BYE`, `MESSAGE`, `NOTIFY`, `OPTIONS`), returning optional SIP response + event.
    pub fn handle_incoming_request(
        &mut self,
        req: &SipMessage,
        local_rtp_port: u16,
    ) -> Result<(Vec<SipMessage>, Option<SipIncomingEvent>), SipError> {
        let SipStartLine::Request { method, .. } = &req.start else {
            return Err(SipError::InvalidState);
        };
        let sip_call_id = req.header("Call-ID").unwrap_or("").to_owned();
        let from_hdr = req.header("From").unwrap_or("").to_owned();
        let to_hdr = req.header("To").unwrap_or("").to_owned();
        let cseq_hdr = req.header("CSeq").unwrap_or("1 INVITE").to_owned();
        let vias: Vec<String> = req.headers_all("Via").into_iter().map(str::to_owned).collect();

        let make_reply = |code: i32, reason: &str, to_tag: Option<&str>| -> SipMessage {
            let mut r = SipMessage::response(code, reason);
            for v in &vias {
                r.push_header("Via", v.clone());
            }
            r.push_header("From", from_hdr.clone());
            if let Some(tag) = to_tag {
                if to_hdr.contains(";tag=") {
                    r.push_header("To", to_hdr.clone());
                } else {
                    r.push_header("To", format!("{to_hdr};tag={tag}"));
                }
            } else {
                r.push_header("To", to_hdr.clone());
            }
            r.push_header("Call-ID", sip_call_id.clone());
            r.push_header("CSeq", cseq_hdr.clone());
            r
        };

        match method.as_str() {
            "INVITE" => {
                self.prune_closed_dialogs();
                let call_id = self.next_call_id;
                self.next_call_id += 1;
                let local_tag = format!("in{call_id}t{}", self.cfg.spi_s);
                let remote_uri = extract_addr_spec(&from_hdr);
                let remote_tag = extract_uri_param(&from_hdr, "tag").map(str::to_owned);
                let remote_target = req.header("Contact").map(extract_addr_spec);
                let media = (!req.body.is_empty()).then(|| parse_sdp(&String::from_utf8_lossy(&req.body))).flatten();
                let route_set: Vec<String> =
                    req.headers_all("Record-Route").into_iter().flat_map(split_csv_preserving_angles).collect();
                let invite_uri = match &req.start {
                    SipStartLine::Request { uri, .. } => uri.clone(),
                    SipStartLine::Response { .. } => String::new(),
                };
                let invite_branch = vias.first().and_then(|v| extract_uri_param(v, "branch")).unwrap_or("").to_owned();
                let via_tcp =
                    vias.first().is_some_and(|v| v.trim_start().to_ascii_uppercase().starts_with("SIP/2.0/TCP "));

                let remote_cseq = req.cseq().map_or(1, |(n, _)| n);
                self.dialogs.insert(
                    call_id,
                    SipCallDialog {
                        call_id,
                        sip_call_id: sip_call_id.clone(),
                        remote_uri: remote_uri.clone(),
                        local_tag: local_tag.clone(),
                        remote_tag,
                        route_set,
                        remote_target,
                        local_cseq: 0,
                        invite_cseq: remote_cseq,
                        remote_cseq,
                        local_rtp_port,
                        update_sent: false,
                        phase: SipCallPhase::Incoming,
                        outgoing: false,
                        invite_branch,
                        invite_uri,
                        via_tcp,
                        min_se: 1800,
                        session_timer_retried: false,
                        remote_media: media.clone(),
                        pending_offer_sdp: None,
                    },
                );

                // Save ringing headers in dialog? We construct 180 directly + 200 OK later from dialog or req.
                let trying = make_reply(100, "Trying", None);
                let mut ringing = make_reply(180, "Ringing", Some(&local_tag));
                ringing.push_header("Contact", self.contact_header(self.cfg.port_s, false));
                // Store exact From/To/Via snapshot inside pending_offer_sdp? Store serialized ringing template cleanly:
                if let Some(d) = self.dialogs.get_mut(&call_id) {
                    d.pending_offer_sdp =
                        Some(vias.join("\n") + "\x1e" + &from_hdr + "\x1e" + &to_hdr + "\x1e" + &cseq_hdr);
                }

                Ok((vec![trying, ringing], Some(SipIncomingEvent::IncomingCall { call_id, remote_uri, media })))
            }
            "BYE" => {
                let mut ok = make_reply(200, "OK", None);
                ok.push_header("Contact", self.contact_header(self.cfg.port_s, false));
                if let Some(cid) = self.find_call_by_sip_id(&sip_call_id) {
                    if let Some(d) = self.dialogs.get_mut(&cid) {
                        d.phase = SipCallPhase::Ended;
                    }
                    return Ok((vec![ok], Some(SipIncomingEvent::RemoteEnded { call_id: cid })));
                }
                Ok((vec![ok], None))
            }
            "MESSAGE" => {
                let ok = make_reply(200, "OK", Some("msg200"));
                let ev = (!req.body.is_empty()).then(|| SipIncomingEvent::SmsReceived { rp_data: req.body.clone() });
                Ok((vec![ok], ev))
            }
            "NOTIFY" => {
                let mut ok = make_reply(200, "OK", Some("ntf200"));
                ok.push_header("Contact", self.contact_header(self.cfg.port_s, false));
                ok.push_header("P-Access-Network-Info", self.p_access_network_info());
                Ok((vec![ok], None))
            }
            "OPTIONS" | "ACK" => {
                let replies =
                    if method == "OPTIONS" { vec![make_reply(200, "OK", Some("opt200"))] } else { Vec::new() };
                Ok((replies, None))
            }
            _ => Ok((vec![make_reply(405, "Method Not Allowed", Some("err405"))], None)),
        }
    }

    /// Generates `200 OK` with SDP answer for an incoming `INVITE` call dialog.
    pub fn accept_incoming_call(&mut self, call_id: u32, local_rtp_port: u16) -> Result<SipMessage, SipError> {
        let contact = self.contact_header(self.cfg.port_s, false);
        let sdp = build_sdp_offer(&SdpOfferParams::default_ims(self.cfg.ue_ip, local_rtp_port));
        let dlg = self.dialogs.get_mut(&call_id).ok_or(SipError::UnknownDialog)?;
        if dlg.phase != SipCallPhase::Incoming {
            return Err(SipError::InvalidState);
        }
        dlg.phase = SipCallPhase::Active;
        let mut ok = SipMessage::response(200, "OK");
        if let Some(meta) = dlg.pending_offer_sdp.take() {
            let parts: Vec<&str> = meta.split('\x1e').collect();
            if parts.len() == 4 {
                for v in parts[0].split('\n').filter(|s| !s.is_empty()) {
                    ok.push_header("Via", v.to_owned());
                }
                ok.push_header("From", parts[1].to_owned());
                if parts[2].contains(";tag=") {
                    ok.push_header("To", parts[2].to_owned());
                } else {
                    ok.push_header("To", format!("{};tag={}", parts[2], dlg.local_tag));
                }
                ok.push_header("Call-ID", dlg.sip_call_id.clone());
                ok.push_header("CSeq", parts[3].to_owned());
            }
        }
        ok.push_header("Contact", contact);
        ok.push_header("Content-Type", "application/sdp");
        ok.body = sdp.into_bytes();
        Ok(ok)
    }

    /// Builds a 3GPP TS 24.341 `SIP MESSAGE` carrying binary `application/vnd.3gpp.sms` (`RP-DATA`).
    pub fn build_sms_sip_message(&mut self, dest_psi: &str, rp_data: &[u8]) -> SipMessage {
        let uri = if dest_psi.starts_with("sip:") || dest_psi.starts_with("tel:") {
            dest_psi.to_owned()
        } else {
            format!("sip:{dest_psi}@{}", self.cfg.domain)
        };
        let host = format_sip_host(self.cfg.ue_ip);
        let branch = self.next_branch();
        let call_id = format!("oneios-sms-{}@{host}", self.branch_seq);
        let routes = self.initial_route_set();

        let mut msg = SipMessage::request("MESSAGE", &uri);
        msg.push_header(
            "Via",
            format!(
                "SIP/2.0/{} {host}:{};branch={branch}{}",
                self.cfg.transport.via_proto(),
                self.cfg.port_s,
                self.cfg.transport.via_rport_suffix()
            ),
        );
        msg.push_header("Max-Forwards", "70");
        for sr in &routes {
            msg.push_header("Route", sr.clone());
        }
        msg.push_header("From", format!("<{}>;tag=sms{}", self.preferred_call_uri(), self.branch_seq));
        msg.push_header("To", format!("<{uri}>"));
        msg.push_header("P-Preferred-Identity", format!("<{}>", self.preferred_call_uri()));
        msg.push_header("Call-ID", call_id);
        msg.push_header("CSeq", "1 MESSAGE");
        msg.push_header("Request-Disposition", "no-fork");
        msg.push_header("Accept-Contact", "*;+g.3gpp.smsip");
        msg.push_header("P-Access-Network-Info", self.p_access_network_info());
        if let Some(sv) = &self.security_verify {
            msg.push_header("Security-Verify", sv.clone());
        }
        msg.push_header("Content-Type", "application/vnd.3gpp.sms");
        msg.push_header("Content-Transfer-Encoding", "binary");
        msg.body = rp_data.to_vec();
        msg
    }
}

pub fn is_us_nanp(domain: &str, plmn: Option<&str>, associated_uris: &[String]) -> bool {
    if associated_uris.iter().any(|u| {
        let lower = u.trim().to_ascii_lowercase();
        lower.contains("tel:+1") || lower.contains("sip:+1") || lower.contains("sips:+1")
    }) {
        return true;
    }
    if plmn.is_some_and(|p| {
        matches!(p.trim().as_bytes().get(..3), Some(b"310" | b"311" | b"312" | b"313" | b"314" | b"315" | b"316"))
    }) {
        return true;
    }
    let dom_lower = domain.to_ascii_lowercase();
    (310..=316).any(|mcc| dom_lower.contains(&format!("mcc{mcc}")))
        || dom_lower.contains("att.net")
        || dom_lower.contains("cingularme.com")
        || dom_lower.contains("t-mobile.com")
        || dom_lower.contains("vzims.com")
}

pub fn normalize_callee_uri_for(addr: &str, domain: &str, plmn: Option<&str>, associated_uris: &[String]) -> String {
    let t = addr.trim();
    if t.starts_with("sip:") || t.starts_with("sips:") || t.starts_with("tel:") {
        t.to_owned()
    } else if t.contains('@') {
        format!("sip:{t}")
    } else if t.starts_with('+') || t.contains(";phone-context=") {
        format!("sip:{t}@{domain};user=phone")
    } else {
        let us_nanp = is_us_nanp(domain, plmn, associated_uris);
        let all_digits = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if us_nanp && all_digits && t.len() == 10 && matches!(t.as_bytes()[0], b'2'..=b'9') {
            format!("sip:+1{t}@{domain};user=phone")
        } else if us_nanp && all_digits && t.len() == 11 && t.starts_with('1') && matches!(t.as_bytes()[1], b'2'..=b'9')
        {
            format!("sip:+{t}@{domain};user=phone")
        } else if us_nanp && all_digits && t.len() == 3 && t.ends_with("11") && t != "911" {
            format!("sip:{t};phone-context={domain}@{domain};user=phone")
        } else if all_digits && (3..=6).contains(&t.len()) {
            format!("sip:{t};phone-context={domain}@{domain};user=dialstring")
        } else {
            format!("sip:{t};phone-context={domain}@{domain};user=phone")
        }
    }
}

pub fn normalize_callee_uri(addr: &str, domain: &str) -> String {
    normalize_callee_uri_for(addr, domain, None, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::RadioClientError;
    use crate::ims::aka::md5_hex;
    use crate::iradio_voice::{base64_encode, IsimIdentity, SimAuthKeys};
    use std::sync::Mutex;

    struct MockSimAka {
        autn_calls: Mutex<usize>,
        force_auts_first: bool,
    }

    impl SimAkaBackend for MockSimAka {
        fn resolve_ims_identity(&self, _timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
            Ok(IsimIdentity {
                impi: "310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
                domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
                impu: vec!["sip:310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into()],
                from_isim: true,
            })
        }

        fn authenticate_aka(
            &self,
            _rand: &[u8; 16],
            _autn: &[u8; 16],
            _timeout: Duration,
        ) -> Result<SimAuthResult, RadioClientError> {
            let mut n = self.autn_calls.lock().unwrap();
            *n += 1;
            if self.force_auts_first && *n == 1 {
                return Ok(SimAuthResult::AutsResync(vec![0x77; 14]));
            }
            Ok(SimAuthResult::Success(SimAuthKeys {
                res: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
                ck: vec![0xaa; 16],
                ik: vec![0xbb; 16],
                kc: None,
            }))
        }
    }

    #[test]
    fn register_401_auts_retry_200_and_invite_prack_ack_bye_lifecycle() {
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x1001,
            spi_s: 0x1002,
            impi: "310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            impu: "sip:310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
            transport: SipTransportKind::Udp,
        };
        let mut ua = SipUa::new(cfg);
        let init_reg = ua.build_initial_register();
        let raw_reg = init_reg.encode();
        let parsed_reg = SipMessage::parse(&raw_reg).unwrap();
        assert_eq!(parsed_reg.cseq(), Some((1, "REGISTER")));
        assert!(parsed_reg.header("Via").unwrap().contains(":6100;"));
        assert!(parsed_reg.header("Security-Client").unwrap().contains("port-c=6100"));
        assert_eq!(parsed_reg.header("Route"), Some("<sip:[2001:1890:1001:2::1]:5060;lr>"));

        // Redacted Debug check: IMPI/IMPU and raw carrier/P-CSCF IPs must never leak
        let ua_dbg = format!("{ua:?} {init_reg:?}");
        assert!(
            !ua_dbg.contains("310280123456789") && !ua_dbg.contains("2600:387") && !ua_dbg.contains("1890:1001"),
            "{ua_dbg}"
        );

        let sim = MockSimAka { autn_calls: Mutex::new(0), force_auts_first: true };
        let resp100 = SipMessage::response(100, "Trying");
        match ua.handle_register_response(&resp100, &sim, Duration::from_secs(1)).unwrap() {
            RegisterStep::Provisional { sip_code: 100 } => {}
            other => panic!("expected Provisional(100), got {other:?}"),
        }

        let nonce_b64 = base64_encode(&[0x5au8; 32]);
        let mut resp401 = SipMessage::response(401, "Unauthorized");
        resp401.push_header("CSeq", "1 REGISTER");
        resp401.push_header(
            "WWW-Authenticate",
            format!("Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv1-MD5, qop=\"auth\""),
        );
        // Exercise multiple Security-Server header lines (first unsupported, second valid).
        resp401.push_header("Security-Server", "tls;q=0.1");
        resp401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=9001;spi-s=9002;port-c=6100;port-s=6101",
        );

        // First 401 -> AUTS resync (unprotected, stays on port_c)
        let step1 = ua.handle_register_response(&resp401, &sim, Duration::from_secs(1)).unwrap();
        match step1 {
            RegisterStep::SendAuthRetry { register_msg } => {
                assert!(register_msg.header("Via").unwrap().contains(":6100;"));
                assert!(register_msg.header("Authorization").unwrap().contains("auts="));
                assert!(register_msg.header("Security-Verify").unwrap().contains("spi-s=9002"));
            }
            other => panic!("expected AUTS retry, got {other:?}"),
        }

        // Second 401 -> IPsec bundle + full RES auth (protected 2nd REGISTER Via uses port_s per TS 24.229 §5.1.1.2.2)
        let step2 = ua.handle_register_response(&resp401, &sim, Duration::from_secs(1)).unwrap();
        match step2 {
            RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, register_msg } => {
                assert_eq!(pcscf_port_s, 6101);
                assert_eq!(bundle.sas[0].spi, 9002);
                assert_eq!(bundle.sas[1].spi, 0x1001);
                let via = register_msg.header("Via").unwrap();
                assert!(via.contains(":6101;") && via.contains(";rport"), "{via}");
                assert!(register_msg.header("Authorization").unwrap().contains("response=\""));
            }
            other => panic!("expected NeedIpsecAndAuth, got {other:?}"),
        }

        // 200 OK -> Registered + Service-Route + P-Associated-URI + Expires
        let mut resp200 = SipMessage::response(200, "OK");
        resp200.push_header("CSeq", "3 REGISTER");
        resp200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");
        resp200.push_header("P-Associated-URI", "<sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org>");
        resp200.push_header("Contact", "<sip:u@[2600:387:1:2::5]:6101;transport=udp>;expires=1800");
        match ua.handle_register_response(&resp200, &sim, Duration::from_secs(1)).unwrap() {
            RegisterStep::Registered { sip_code: 200 } => {}
            other => panic!("expected Registered, got {other:?}"),
        }
        assert_eq!(ua.reg_state, ImsRegState::Registered);
        assert_eq!(ua.reg_expires_secs, 1800);

        // Outgoing INVITE -> 183 w/ 100rel + qos (triggers PRACK + UPDATE) -> 200 OK w/ SDP (triggers ACK) -> BYE
        ua.set_active_rat(RadioTech::Nr);
        let invite = ua.start_outgoing_invite(1, "611", 40000);
        assert!(invite.header("Via").unwrap().contains(":6101;"));
        let routes = invite.headers_all("Route");
        assert_eq!(routes.len(), 2);
        assert!(routes[0].contains("2001:1890:1001:2::1") && routes[0].contains(":6101;"));
        assert!(routes[1].contains("scscf.att.net"));
        assert_eq!(invite.header("Require"), None);
        assert_eq!(invite.header("Proxy-Require"), Some("sec-agree"));
        assert_eq!(invite.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
        assert_eq!(invite.header("P-Preferred-Service"), Some("urn:urn-7:3gpp-service.ims.icsi.mmtel"));
        assert_eq!(invite.header("Supported"), Some("100rel, precondition, timer, replaces"));
        assert_eq!(invite.header("Session-Expires"), Some("1800"));
        assert_eq!(invite.header("Min-SE"), Some("1800"));
        assert!(invite.header("Contact").unwrap().contains(";audio;+sip.instance=\""));
        assert_eq!(invite.header("P-Early-Media"), Some("supported"));
        assert_eq!(
            invite.header("To"),
            Some("<sip:611;phone-context=ims.mnc280.mcc310.3gppnetwork.org@ims.mnc280.mcc310.3gppnetwork.org;user=phone>")
        );
        let sdp_offer = std::str::from_utf8(&invite.body).unwrap();
        assert!(sdp_offer.contains("AMR-WB/16000") && sdp_offer.contains("telephone-event/8000"));
        assert!(
            sdp_offer.contains("a=curr:qos local sendrecv")
                && sdp_offer.contains("a=des:qos mandatory local sendrecv")
                && sdp_offer.contains("a=des:qos optional remote sendrecv")
        );

        let mut resp183 = SipMessage::response(183, "Session Progress");
        resp183.push_header("CSeq", "1 INVITE");
        resp183.push_header("To", "<sip:611;phone-context=ims.mnc280.mcc310.3gppnetwork.org@ims.mnc280.mcc310.3gppnetwork.org;user=phone>;tag=srv1");
        resp183.push_header("Require", "100rel, precondition");
        resp183.push_header("RSeq", "1");
        resp183.push_header("Record-Route", "<sip:tas.att.net;lr>, <sip:[2001:1890:1001:2::1]:6101;lr>");
        resp183.push_header("Content-Type", "application/sdp");
        resp183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104 101\r\na=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1\r\na=rtpmap:101 telephone-event/8000\r\na=curr:qos local none\r\na=des:qos mandatory local sendrecv\r\na=sendrecv\r\n".to_vec();
        let actions183 = ua.handle_call_response(1, &resp183).unwrap();
        let prack = actions183.iter().find_map(|a| match a {
            SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "PRACK") => Some(m),
            _ => None,
        }).expect("PRACK should be emitted");
        assert!(prack.header("Via").unwrap().contains(":6101;"));
        let prack_routes = prack.headers_all("Route");
        assert!(prack_routes[0].contains("2001:1890:1001:2::1"));
        assert!(prack_routes[1].contains("tas.att.net"));

        let update = actions183.iter().find_map(|a| match a {
            SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "UPDATE") => Some(m),
            _ => None,
        }).expect("UPDATE should be emitted for QoS preconditions");
        assert!(update.header("Via").unwrap().contains(":6101;"));
        assert!(std::str::from_utf8(&update.body).unwrap().contains("a=curr:qos local sendrecv"));

        let mut resp_ok = SipMessage::response(200, "OK");
        resp_ok.push_header("CSeq", "1 INVITE");
        resp_ok.push_header("To", "<sip:611;phone-context=ims.mnc280.mcc310.3gppnetwork.org@ims.mnc280.mcc310.3gppnetwork.org;user=phone>;tag=srv1");
        resp_ok.push_header("Contact", "<sip:pcscf@2001:1890:1001:2::1:6101>");
        resp_ok.push_header("Content-Type", "application/sdp");
        resp_ok.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104 101\r\na=rtpmap:104 AMR-WB/16000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n".to_vec();
        let actions_ok = ua.handle_call_response(1, &resp_ok).unwrap();
        let ack = actions_ok.iter().find_map(|a| match a {
            SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "ACK") => Some(m),
            _ => None,
        }).expect("ACK should be emitted");
        assert!(ack.header("Via").unwrap().contains(":6101;"));
        assert_eq!(ua.dialog(1).unwrap().phase, SipCallPhase::Active);
        assert_eq!(ua.dialog(1).unwrap().remote_media.as_ref().unwrap().codec, ImsCodec::AmrWb);

        let reinvite = ua.build_hold_reinvite(1, true, 40000).unwrap();
        assert!(reinvite.header("Via").unwrap().contains(":6101;"));

        let bye = ua.build_hangup_or_cancel(1).unwrap();
        assert!(matches!(&bye.start, SipStartLine::Request { method, .. } if method == "BYE"));
        assert!(bye.header("Via").unwrap().contains(":6101;"));
        assert!(!md5_hex(&bye.encode()).is_empty());
    }

    #[test]
    fn callee_uri_and_rat_and_refresh_register() {
        let dom = "ims.mnc280.mcc310.3gppnetwork.org";
        assert_eq!(
            normalize_callee_uri("611", dom),
            "sip:611;phone-context=ims.mnc280.mcc310.3gppnetwork.org@ims.mnc280.mcc310.3gppnetwork.org;user=phone"
        );
        assert_eq!(
            normalize_callee_uri("911", dom),
            "sip:911;phone-context=ims.mnc280.mcc310.3gppnetwork.org@ims.mnc280.mcc310.3gppnetwork.org;user=dialstring"
        );
        assert_eq!(
            normalize_callee_uri("5125551234", dom),
            "sip:+15125551234@ims.mnc280.mcc310.3gppnetwork.org;user=phone"
        );
        assert_eq!(
            normalize_callee_uri("15125551234", dom),
            "sip:+15125551234@ims.mnc280.mcc310.3gppnetwork.org;user=phone"
        );
        assert_eq!(
            normalize_callee_uri("01761234567", "ims.mnc001.mcc262.3gppnetwork.org"),
            "sip:01761234567;phone-context=ims.mnc001.mcc262.3gppnetwork.org@ims.mnc001.mcc262.3gppnetwork.org;user=phone"
        );
        assert_eq!(
            normalize_callee_uri("+15551234567", dom),
            "sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org;user=phone"
        );
        assert_eq!(normalize_callee_uri("tel:+15551234567", dom), "tel:+15551234567");

        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 10,
            spi_s: 11,
            impi: format!("u@{dom}"),
            impu: format!("sip:u@{dom}"),
            domain: dom.into(),
            transport: SipTransportKind::Udp,
        };
        let mut ua = SipUa::new(cfg);
        assert_eq!(ua.p_access_network_info(), "3GPP-E-UTRAN-FDD");
        ua.set_active_rat(RadioTech::Nr);
        assert_eq!(ua.p_access_network_info(), "3GPP-NR-FDD");

        let mut refresh = ua.build_refresh_register();
        assert!(refresh.header("Via").unwrap().contains(":6101;"));
        assert!(refresh.header("Via").unwrap().starts_with("SIP/2.0/UDP "));
        refresh.set_top_via_transport(SipTransportKind::Tcp);
        assert!(refresh.header("Via").unwrap().starts_with("SIP/2.0/TCP "));
        assert!(!refresh.header("Via").unwrap().contains(";rport"));
        assert!(refresh.header("Contact").unwrap().contains(";transport=tcp>"));
    }

    #[test]
    fn sms_over_ims_rp_data_and_sip_message_roundtrip() {
        let tpdu = [0x01, 0x00, 0x0a, 0x91, 0x51, 0x55, 0x15, 0x32, 0x54, 0x00, 0x00, 0x02, 0xc8, 0x34];
        let rp = encode_rp_data_mo(42, "+15550001234", &tpdu);
        assert_eq!(rp[0], 0x00);
        assert_eq!(rp[1], 42);
        assert_eq!(rp[2], 0x00);

        let mt = [0x01, 0x07, 0x02, 0x91, 0x51, 0x00, 0x03, 0xaa, 0xbb, 0xcc];
        let (mr, decoded_tpdu) = decode_rp_data_mt(&mt).unwrap();
        assert_eq!(mr, 0x07);
        assert_eq!(decoded_tpdu, vec![0xaa, 0xbb, 0xcc]);

        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 1,
            spi_s: 2,
            impi: "u@ims".into(),
            impu: "sip:u@ims".into(),
            domain: "ims".into(),
            transport: SipTransportKind::Udp,
        };
        let mut ua = SipUa::new(cfg);
        let msg = ua.build_sms_sip_message("sip:smsc@ims", &rp);
        let parsed = SipMessage::parse(&msg.encode()).unwrap();
        assert_eq!(parsed.header("Content-Type"), Some("application/vnd.3gpp.sms"));
        assert_eq!(parsed.body, rp);
    }

    #[test]
    fn ue_matched_contact_expires_and_multi_clause_security_verify_and_tcp_via_contact() {
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x2001,
            spi_s: 0x2002,
            impi: "310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            impu: "sip:310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
            transport: SipTransportKind::Udp,
        };
        let mut ua = SipUa::new(cfg);
        let sim = MockSimAka { autn_calls: Mutex::new(0), force_auts_first: false };

        let nonce_b64 = base64_encode(&[0x4bu8; 32]);
        let clause_tls = "tls;q=0.1";
        let clause_aes =
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;prot=esp;mod=trans;spi-c=9001;spi-s=9002;port-c=6100;port-s=6101;q=0.9";
        let clause_null =
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=9003;spi-s=9004;port-c=6100;port-s=6101;q=0.5";

        let mut resp401 = SipMessage::response(401, "Unauthorized");
        resp401.push_header("CSeq", "1 REGISTER");
        resp401.push_header(
            "WWW-Authenticate",
            format!("Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv1-MD5, qop=\"auth\""),
        );
        resp401.push_header("Security-Server", format!("{clause_tls}, {clause_aes}"));
        resp401.push_header("Security-Server", clause_null);

        let step = ua.handle_register_response(&resp401, &sim, Duration::from_secs(1)).unwrap();
        let expected_sv = format!("{clause_tls}, {clause_aes}, {clause_null}");
        assert_eq!(ua.security_verify.as_deref(), Some(expected_sv.as_str()));
        match step {
            RegisterStep::NeedIpsecAndAuth { register_msg, .. } => {
                assert_eq!(register_msg.header("Security-Verify"), Some(expected_sv.as_str()));
            }
            other => panic!("expected NeedIpsecAndAuth, got {other:?}"),
        }

        // First Contact belongs to a stale UE registration (expires=60), second is our [ue_ip]:port_s (expires=1800).
        let mut resp200 = SipMessage::response(200, "OK");
        resp200.push_header("CSeq", "2 REGISTER");
        resp200.push_header("Contact", "<sip:u@[2600:387:1:2::99]:5060;transport=udp>;expires=60");
        resp200.push_header("Contact", "<sip:u@[2600:387:1:2::5]:6101;transport=udp>;expires=1800");
        resp200.push_header("Expires", "90");
        ua.handle_register_response(&resp200, &sim, Duration::from_secs(1)).unwrap();
        assert_eq!(ua.reg_expires_secs, 1800);

        // Generic Contact / Expires fallback when UE Contact has no expires=.
        let mut resp200_fallback = SipMessage::response(200, "OK");
        resp200_fallback.push_header("CSeq", "3 REGISTER");
        resp200_fallback.push_header("Contact", "<sip:u@[2600:387:1:2::5]:6101;transport=udp>");
        resp200_fallback.push_header("Expires", "420");
        ua.handle_register_response(&resp200_fallback, &sim, Duration::from_secs(1)).unwrap();
        assert_eq!(ua.reg_expires_secs, 420);

        // INVITE omits Require: sec-agree while keeping Proxy-Require: sec-agree and full Security-Verify.
        let mut invite = ua.start_outgoing_invite(7, "611", 40000);
        assert_eq!(invite.header("Require"), None);
        assert_eq!(invite.header("Proxy-Require"), Some("sec-agree"));
        assert_eq!(invite.header("Security-Verify"), Some(expected_sv.as_str()));
        assert!(invite.header("Via").unwrap().contains(";rport"));
        assert!(invite.header("Contact").unwrap().contains(";transport=udp>"));

        // Switching to TCP strips ;rport from Via and aligns Contact ;transport=tcp.
        invite.set_top_via_transport(SipTransportKind::Tcp);
        let tcp_via = invite.header("Via").unwrap();
        assert!(tcp_via.starts_with("SIP/2.0/TCP "));
        assert!(!tcp_via.contains(";rport"), "{tcp_via}");
        assert!(invite.header("Contact").unwrap().contains(";transport=tcp>"));
        assert!(!invite.header("Contact").unwrap().contains(";transport=udp>"));

        // Switching back to UDP restores ;rport and ;transport=udp.
        invite.set_top_via_transport(SipTransportKind::Udp);
        assert!(invite.header("Via").unwrap().starts_with("SIP/2.0/UDP "));
        assert!(invite.header("Via").unwrap().contains(";rport"));
        assert!(invite.header("Contact").unwrap().contains(";transport=udp>"));
    }

    #[test]
    fn refresh_register_pins_impu_omits_sec_client_and_dialog_reuses_branch_uri() {
        let dom = "ims.mnc280.mcc310.3gppnetwork.org";
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x3001,
            spi_s: 0x3002,
            impi: format!("310280123456789@{dom}"),
            impu: format!("sip:310280123456789@{dom}"),
            domain: dom.into(),
            transport: SipTransportKind::Udp,
        };
        let ua_a = SipUa::new(cfg.clone());
        let ua_b = SipUa::new(cfg);
        assert_ne!(ua_a.reg_call_id(), ua_b.reg_call_id());
        assert_ne!(ua_a.reg_from_tag, ua_b.reg_from_tag);

        let mut ua = ua_a;
        let sim = MockSimAka { autn_calls: Mutex::new(0), force_auts_first: false };
        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"{dom}\", nonce=\"{}\", algorithm=AKAv1-MD5, qop=\"auth\"",
                base64_encode(&[1u8; 32])
            ),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=9001;spi-s=9002;port-c=6100;port-s=6001",
        );
        ua.handle_register_response(&r401, &sim, Duration::from_secs(1)).unwrap();

        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "2 REGISTER");
        r200.push_header("P-Associated-URI", format!("<sip:+15551234567@{dom}>"));
        ua.handle_register_response(&r200, &sim, Duration::from_secs(1)).unwrap();

        let refresh = ua.build_refresh_register();
        assert!(refresh.header("Security-Client").is_some(), "3 REGISTER must include Security-Client per RFC 3329");
        assert!(refresh.header("Security-Verify").is_some());
        assert!(
            refresh.header("Authorization").is_some_and(|a| a.contains("nonce=") && a.contains("response=\"")),
            "refresh REGISTER should preserve cached Authorization: {:?}",
            refresh.header("Authorization")
        );
        assert_eq!(refresh.header("Route"), Some("<sip:[2001:1890:1001:2::1]:6001;lr>"));
        assert!(
            refresh.header("Contact").unwrap().starts_with("<sip:310280123456789@[2600:387:1:2::5]:6101"),
            "refresh Contact must pin to impu user-part: {:?}",
            refresh.header("Contact")
        );

        // Sticky TCP transport propagates to refresh 3 REGISTER on port_s :6001.
        ua.cfg.transport = SipTransportKind::Tcp;
        let tcp_refresh = ua.build_refresh_register();
        assert!(tcp_refresh.header("Via").unwrap().starts_with("SIP/2.0/TCP "));
        assert!(!tcp_refresh.header("Via").unwrap().contains(";rport"));
        assert!(tcp_refresh.header("Contact").unwrap().contains(";transport=tcp>"));
        assert_eq!(tcp_refresh.header("Route"), Some("<sip:[2001:1890:1001:2::1]:6001;lr>"));
        ua.cfg.transport = SipTransportKind::Udp;

        // INVITE -> 183 (UPDATE omits Require: sec-agree) -> CANCEL reuses invite_branch + invite_uri.
        assert!(!ua.has_active_dialogs());
        let inv = ua.start_outgoing_invite(1, "611", 40000);
        assert!(ua.has_active_dialogs());
        assert_eq!(inv.header("P-Early-Media"), Some("supported"));
        let inv_branch = extract_uri_param(inv.header("Via").unwrap(), "branch").unwrap().to_owned();
        let inv_uri = match &inv.start {
            SipStartLine::Request { uri, .. } => uri.clone(),
            _ => unreachable!(),
        };
        let mut r183 = SipMessage::response(183, "Session Progress");
        r183.push_header("CSeq", "1 INVITE");
        r183.push_header("To", format!("<{inv_uri}>;tag=srv"));
        r183.push_header("Require", "precondition");
        r183.push_header("Content-Type", "application/sdp");
        r183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104\r\na=curr:qos local none\r\n".to_vec();
        let acts = ua.handle_call_response(1, &r183).unwrap();
        let upd = acts
            .iter()
            .find_map(|a| match a {
                SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "UPDATE") => Some(m),
                _ => None,
            })
            .unwrap();
        assert_eq!(upd.header("Require"), None);
        assert_eq!(upd.header("Proxy-Require"), Some("sec-agree"));
        assert!(upd.header("Security-Verify").is_some());

        let cancel = ua.build_hangup_or_cancel(1).unwrap();
        assert!(
            matches!(&cancel.start, SipStartLine::Request { method, uri } if method == "CANCEL" && uri == &inv_uri)
        );
        assert_eq!(extract_uri_param(cancel.header("Via").unwrap(), "branch"), Some(inv_branch.as_str()));

        // Separate call rejected with 486 -> >=300 ACK reuses invite_branch + invite_uri.
        let inv2 = ua.start_outgoing_invite(2, "611", 40002);
        let inv2_branch = extract_uri_param(inv2.header("Via").unwrap(), "branch").unwrap().to_owned();
        let inv2_uri = match &inv2.start {
            SipStartLine::Request { uri, .. } => uri.clone(),
            _ => unreachable!(),
        };
        let mut r486 = SipMessage::response(486, "Busy Here");
        r486.push_header("CSeq", "1 INVITE");
        r486.push_header("To", format!("<{inv2_uri}>;tag=busy"));
        let ack_acts = ua.handle_call_response(2, &r486).unwrap();
        let ack = ack_acts
            .iter()
            .find_map(|a| match a {
                SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "ACK") => Some(m),
                _ => None,
            })
            .unwrap();
        assert!(matches!(&ack.start, SipStartLine::Request { method, uri } if method == "ACK" && uri == &inv2_uri));
        assert_eq!(extract_uri_param(ack.header("Via").unwrap(), "branch"), Some(inv2_branch.as_str()));
        assert!(!ua.has_active_dialogs());
    }

    #[test]
    fn reg_subscribe_preferred_sip_uri_instance_id_and_notify_200_ok() {
        let dom = "ims.mnc280.mcc310.3gppnetwork.org";
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x4001,
            spi_s: 0x4002,
            impi: format!("310280123456789@{dom}"),
            impu: format!("sip:310280123456789@{dom}"),
            domain: dom.into(),
            transport: SipTransportKind::Udp,
        };
        let mut ua = SipUa::new(cfg);
        ua.set_active_rat(RadioTech::Nr);

        let reg1 = ua.build_initial_register();
        assert_eq!(reg1.header("Supported"), Some("path, gruu, sec-agree"));
        assert_eq!(reg1.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
        let contact1 = reg1.header("Contact").unwrap();
        let inst_prefix = ";+sip.instance=\"<urn:uuid:";
        let inst_pos = contact1.find(inst_prefix).expect("Contact must contain +sip.instance");
        let uuid_tail = &contact1[inst_pos + inst_prefix.len()..];
        let uuid_str = uuid_tail.split('>').next().unwrap();
        assert_eq!(uuid_str.len(), 36, "UUID v4 string must be 36 chars: {uuid_str}");
        assert_eq!(uuid_str.as_bytes()[14], b'4', "UUID version nibble must be 4: {uuid_str}");
        assert!(
            matches!(uuid_str.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
            "UUID variant must be RFC4122: {uuid_str}"
        );
        assert!(!uuid_str.contains("310280123456789"));

        let sim_auts = MockSimAka { autn_calls: Mutex::new(0), force_auts_first: true };
        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"{dom}\", nonce=\"{}\", algorithm=AKAv1-MD5, qop=\"auth\"",
                base64_encode(&[2u8; 32])
            ),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=9001;spi-s=9002;port-c=6100;port-s=6001",
        );

        // AUTS retry remains on :5060 Route.
        match ua.handle_register_response(&r401, &sim_auts, Duration::from_secs(1)).unwrap() {
            RegisterStep::SendAuthRetry { register_msg } => {
                assert_eq!(register_msg.header("Route"), Some("<sip:[2001:1890:1001:2::1]:5060;lr>"));
                assert_eq!(register_msg.header("Supported"), Some("path, gruu, sec-agree"));
                assert_eq!(register_msg.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
            }
            other => panic!("expected SendAuthRetry, got {other:?}"),
        }

        // Protected 2 REGISTER uses :6001 Route, P-Access-Network-Info, Supported: path, gruu, sec-agree, and +sip.instance.
        match ua.handle_register_response(&r401, &sim_auts, Duration::from_secs(1)).unwrap() {
            RegisterStep::NeedIpsecAndAuth { register_msg, pcscf_port_s, .. } => {
                assert_eq!(pcscf_port_s, 6001);
                assert_eq!(register_msg.header("Route"), Some("<sip:[2001:1890:1001:2::1]:6001;lr>"));
                assert_eq!(register_msg.header("Supported"), Some("path, gruu, sec-agree"));
                assert_eq!(register_msg.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
                assert!(register_msg.header("Contact").unwrap().contains(inst_prefix));
            }
            other => panic!("expected NeedIpsecAndAuth, got {other:?}"),
        }

        // P-Associated-URI with tel: first and sip: second selects sip: over tel:.
        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "3 REGISTER");
        r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");
        r200.push_header("P-Associated-URI", format!("<tel:+15551234567>, <sip:+15551234567@{dom}>"));
        ua.handle_register_response(&r200, &sim_auts, Duration::from_secs(1)).unwrap();
        let expected_sip_pub = format!("sip:+15551234567@{dom}");
        assert_eq!(ua.preferred_public_uri(), expected_sip_pub);

        // Fallback when only tel: exists in P-Associated-URI still returns the first entry.
        ua.associated_uris = vec!["tel:+15550000000".into()];
        assert_eq!(ua.preferred_public_uri(), "tel:+15550000000");
        ua.associated_uris = vec!["tel:+15551234567".into(), expected_sip_pub.clone()];

        ua.cfg.transport = SipTransportKind::Tcp;
        let sub = ua.build_reg_subscribe();
        assert!(matches!(
            &sub.start,
            SipStartLine::Request { method, uri } if method == "SUBSCRIBE" && uri == &expected_sip_pub
        ));
        let sub_routes = sub.headers_all("Route");
        assert_eq!(sub_routes.len(), 2);
        assert_eq!(sub_routes[0], "<sip:[2001:1890:1001:2::1]:6001;lr>");
        assert_eq!(sub_routes[1], "<sip:orig@scscf.att.net;lr>");
        assert!(sub.header("Via").unwrap().starts_with("SIP/2.0/TCP [2600:387:1:2::5]:6101;branch="));
        assert!(!sub.header("Via").unwrap().contains(";rport"));
        assert_eq!(sub.header("CSeq"), Some("1 SUBSCRIBE"));
        assert_eq!(sub.header("Event"), Some("reg"));
        assert_eq!(sub.header("Accept"), Some("application/reginfo+xml"));
        assert_eq!(sub.header("Expires"), Some("600000"));
        assert_eq!(sub.header("Supported"), Some("path, gruu, sec-agree"));
        assert_eq!(sub.header("Proxy-Require"), Some("sec-agree"));
        assert_eq!(sub.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
        assert_eq!(sub.header("Allow-Events"), Some("reg"));
        assert!(sub.header("Security-Verify").is_some());
        assert_eq!(sub.header("P-Preferred-Identity"), Some(format!("<{expected_sip_pub}>").as_str()));
        assert_eq!(ua.reg_sub_call_id(), sub.header("Call-ID"));

        // Inbound NOTIFY Event: reg returns 200 OK (never 405 Method Not Allowed) with Contact and P-Access-Network-Info.
        let mut notify = SipMessage::request("NOTIFY", "sip:+15551234567@[2600:387:1:2::5]:6101;transport=tcp");
        notify.push_header("Via", "SIP/2.0/TCP [2001:1890:1001:2::1]:6001;branch=z9hG4bK-pcscf-ntf1");
        notify.push_header("From", format!("<{expected_sip_pub}>;tag=scscf-reg1"));
        notify.push_header("To", format!("<{expected_sip_pub}>;tag=sub1"));
        notify.push_header("Call-ID", ua.reg_sub_call_id().unwrap().to_owned());
        notify.push_header("CSeq", "1 NOTIFY");
        notify.push_header("Event", "reg");
        notify.push_header("Subscription-State", "active;expires=600000");
        notify.push_header("Content-Type", "application/reginfo+xml");
        notify.body = b"<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\"/>".to_vec();

        let (replies, ev) = ua.handle_incoming_request(&notify, 40000).unwrap();
        assert!(ev.is_none());
        assert_eq!(replies.len(), 1);
        let ok = &replies[0];
        assert!(matches!(&ok.start, SipStartLine::Response { code: 200, reason } if reason == "OK"));
        assert_eq!(ok.header("CSeq"), Some("1 NOTIFY"));
        assert_eq!(ok.header("Call-ID"), ua.reg_sub_call_id());
        assert!(ok.header("Contact").is_some());
        assert_eq!(ok.header("P-Access-Network-Info"), Some("3GPP-NR-FDD"));
    }

    #[test]
    fn preferred_call_uri_prefers_e164_over_imsi_and_422_retries_with_min_se() {
        let dom = "ims.mnc410.mcc310.3gppnetwork.org";
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x5001,
            spi_s: 0x5002,
            impi: format!("310410123456789@{dom}"),
            impu: format!("sip:310410123456789@{dom}"),
            domain: dom.into(),
            transport: SipTransportKind::Tcp,
        };
        let mut ua = SipUa::new(cfg);

        // With IMSI sip: first and tel:+E.164 second, preferred_call_uri uses tel:+E.164 while
        // preferred_public_uri keeps sip: for SUBSCRIBE Event: reg.
        ua.associated_uris = vec![format!("sip:310410123456789@{dom}"), "tel:+15125550199".into()];
        assert_eq!(ua.preferred_call_uri(), "tel:+15125550199");
        assert_eq!(ua.preferred_public_uri(), format!("sip:310410123456789@{dom}"));

        // When sip:+E.164 is also present, preferred_call_uri prefers sip:+E.164 over tel:+E.164.
        ua.associated_uris =
            vec![format!("sip:310410123456789@{dom}"), "tel:+15125550199".into(), format!("sip:+15125550199@{dom}")];
        assert_eq!(ua.preferred_call_uri(), format!("sip:+15125550199@{dom}"));

        let inv = ua.start_outgoing_invite(11, "5125551234", 40000);
        assert!(inv.header("From").unwrap().starts_with(&format!("<sip:+15125550199@{dom}>;tag=")));
        assert_eq!(inv.header("P-Preferred-Identity"), Some(format!("<sip:+15125550199@{dom}>").as_str()));
        assert_eq!(inv.header("Session-Expires"), Some("1800"));
        assert_eq!(inv.header("Min-SE"), Some("1800"));
        let inv_uri = match &inv.start {
            SipStartLine::Request { uri, .. } => uri.clone(),
            _ => unreachable!(),
        };
        assert_eq!(inv_uri, format!("sip:+15125551234@{dom};user=phone"));

        // 422 Session Interval Too Small triggers ACK + retry INVITE with raised Min-SE / Session-Expires.
        let mut r422 = SipMessage::response(422, "Session Interval Too Small");
        r422.push_header("CSeq", "1 INVITE");
        r422.push_header("To", format!("<{inv_uri}>;tag=srv422"));
        r422.push_header("Min-SE", "3600");
        let acts = ua.handle_call_response(11, &r422).unwrap();
        let ack = acts
            .iter()
            .find_map(|a| match a {
                SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "ACK") => Some(m),
                _ => None,
            })
            .expect("422 must ACK original INVITE");
        assert_eq!(ack.header("CSeq"), Some("1 ACK"));
        let retry_inv = acts
            .iter()
            .find_map(|a| match a {
                SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "INVITE") => Some(m),
                _ => None,
            })
            .expect("422 must retry INVITE with Min-SE");
        assert_eq!(retry_inv.header("CSeq"), Some("2 INVITE"));
        assert_eq!(retry_inv.header("Min-SE"), Some("3600"));
        assert_eq!(retry_inv.header("Session-Expires"), Some("3600"));
        assert_eq!(ua.dialog(11).unwrap().invite_cseq, 2);
        assert!(ua.has_active_dialogs());

        let cancel_retry = ua.build_hangup_or_cancel(11).unwrap();
        assert_eq!(cancel_retry.cseq(), Some((2, "CANCEL")));
    }

    #[test]
    fn att_domain_nanp_e164_611_and_plmn_or_pau_detection() {
        // Known US operator domains without mcc310..316 in EF_DOMAIN.
        for dom in ["ims.att.net", "ims.cingularme.com", "msg.t-mobile.com", "vzims.com"] {
            assert!(is_us_nanp(dom, None, &[]), "{dom}");
            assert_eq!(
                normalize_callee_uri_for("5550191234", dom, None, &[]),
                format!("sip:+15550191234@{dom};user=phone")
            );
            assert_eq!(
                normalize_callee_uri_for("15550191234", dom, None, &[]),
                format!("sip:+15550191234@{dom};user=phone")
            );
            assert_eq!(
                normalize_callee_uri_for("611", dom, None, &[]),
                format!("sip:611;phone-context={dom}@{dom};user=phone")
            );
            assert_eq!(
                normalize_callee_uri_for("411", dom, None, &[]),
                format!("sip:411;phone-context={dom}@{dom};user=phone")
            );
            assert_eq!(
                normalize_callee_uri_for("911", dom, None, &[]),
                format!("sip:911;phone-context={dom}@{dom};user=dialstring")
            );
        }

        // Generic operator domain detected via P-Associated-URI (+1) or PLMN (310..=316).
        let generic_dom = "ims.operator.example";
        assert!(!is_us_nanp(generic_dom, None, &[]));
        assert!(!is_us_nanp(generic_dom, Some("26201"), &[]));
        assert_eq!(
            normalize_callee_uri_for("5550191234", generic_dom, Some("26201"), &[]),
            "sip:5550191234;phone-context=ims.operator.example@ims.operator.example;user=phone"
        );

        let pau_tel = vec!["tel:+15550101234".to_owned()];
        assert!(is_us_nanp(generic_dom, None, &pau_tel));
        assert_eq!(
            normalize_callee_uri_for("5550191234", generic_dom, None, &pau_tel),
            "sip:+15550191234@ims.operator.example;user=phone"
        );
        assert_eq!(
            normalize_callee_uri_for("611", generic_dom, None, &pau_tel),
            "sip:611;phone-context=ims.operator.example@ims.operator.example;user=phone"
        );

        let pau_sip = vec!["sip:+15550101234@ims.operator.example".to_owned()];
        assert!(is_us_nanp(generic_dom, None, &pau_sip));

        assert!(is_us_nanp(generic_dom, Some("310410"), &[]));
        assert!(is_us_nanp(generic_dom, Some("316010"), &[]));
        assert_eq!(
            normalize_callee_uri_for("5550191234", generic_dom, Some("310410"), &[]),
            "sip:+15550191234@ims.operator.example;user=phone"
        );

        // SipUa wires both associated_uris and cell_plmn into start_outgoing_invite.
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x6001,
            spi_s: 0x6002,
            impi: format!("user@{generic_dom}"),
            impu: format!("sip:user@{generic_dom}"),
            domain: generic_dom.into(),
            transport: SipTransportKind::Tcp,
        };
        let mut ua_pau = SipUa::new(cfg.clone());
        ua_pau.associated_uris = vec![format!("sip:+15550101234@{generic_dom}")];
        let inv_pau = ua_pau.start_outgoing_invite(1, "5550191234", 40000);
        assert!(
            matches!(&inv_pau.start, SipStartLine::Request { uri, .. } if uri == "sip:+15550191234@ims.operator.example;user=phone")
        );

        let mut ua_plmn = SipUa::new(cfg);
        ua_plmn.set_cell_identity(Some("310410"), Some(0x1a2b3c), Some(0x123456789));
        let inv_plmn = ua_plmn.start_outgoing_invite(2, "611", 40002);
        assert!(matches!(
            &inv_plmn.start,
            SipStartLine::Request { uri, .. } if uri == "sip:611;phone-context=ims.operator.example@ims.operator.example;user=phone"
        ));
    }

    #[test]
    fn min_se_1800_422_cancel_cseq_ts26114_sdp_and_pani_cell_id() {
        let dom = "ims.att.net";
        let cfg = SipUaConfig {
            ue_ip: "2600:387:1:2::5".parse().unwrap(),
            pcscf_ip: "2001:1890:1001:2::1".parse().unwrap(),
            pcscf_port: 5060,
            port_c: 6100,
            port_s: 6101,
            spi_c: 0x7001,
            spi_s: 0x7002,
            impi: format!("user@{dom}"),
            impu: format!("sip:user@{dom}"),
            domain: dom.into(),
            transport: SipTransportKind::Tcp,
        };
        let mut ua = SipUa::new(cfg);
        ua.set_active_rat(RadioTech::Nr);
        assert_eq!(ua.p_access_network_info(), "3GPP-NR-FDD");

        // Cell ID with bits above 24-bit TAC / 36-bit NCI is masked cleanly and never appears in Debug.
        ua.set_cell_identity(Some("310410"), Some(0xff12_3456), Some(0x000f_ff01_2345_6789));
        assert_eq!(ua.p_access_network_info(), "3GPP-NR-FDD;utran-cell-id-3gpp=310410123456123456789");
        ua.set_active_rat(RadioTech::Lte);
        assert_eq!(ua.p_access_network_info(), "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=31041034563456789");
        let ua_dbg = format!("{ua:?}");
        assert!(
            !ua_dbg.contains("310410") && !ua_dbg.contains("123456") && !ua_dbg.contains("3456789"),
            "SipUa Debug must never leak cell identity: {ua_dbg}"
        );

        let inv = ua.start_outgoing_invite(1, "5550191234", 40000);
        assert_eq!(inv.header("Min-SE"), Some("1800"));
        assert_eq!(inv.header("Session-Expires"), Some("1800"));
        assert_eq!(inv.header("P-Access-Network-Info"), Some("3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=31041034563456789"));

        // Verify TS 26.114 bandwidth lines, octet-align=0 fmtp, and 16k/8k telephone-event in SDP offer.
        let sdp = std::str::from_utf8(&inv.body).unwrap();
        assert!(sdp.contains("m=audio 40000 RTP/AVP 104 97 0 102 101\r\n"), "{sdp}");
        assert!(sdp.contains("b=AS:65\r\nb=RS:0\r\nb=RR:2000\r\n"), "{sdp}");
        assert!(sdp.contains("a=fmtp:104 octet-align=0;mode-change-capability=2;max-red=220\r\n"), "{sdp}");
        assert!(sdp.contains("a=fmtp:97 octet-align=0;mode-change-capability=2;max-red=220\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtpmap:102 telephone-event/16000\r\na=fmtp:102 0-15\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"), "{sdp}");
        let parsed_sdp = parse_sdp(sdp).expect("TS 26.114 offer must parse cleanly");
        assert_eq!(parsed_sdp.codec, ImsCodec::AmrWb);
        assert!(!parsed_sdp.amr_octet_aligned);
        assert_eq!(parsed_sdp.dtmf_pt, Some(101));

        // 422 raises INVITE CSeq to 2; subsequent CANCEL must carry CSeq: 2 CANCEL with retry branch.
        let mut r422 = SipMessage::response(422, "Session Interval Too Small");
        r422.push_header("CSeq", "1 INVITE");
        r422.push_header("To", "<sip:+15550191234@ims.att.net;user=phone>;tag=srv422");
        r422.push_header("Min-SE", "3600");
        let acts = ua.handle_call_response(1, &r422).unwrap();
        let retry_inv = acts
            .iter()
            .find_map(|a| match a {
                SipCallAction::SendMessage(m) if matches!(&m.start, SipStartLine::Request { method, .. } if method == "INVITE") => Some(m),
                _ => None,
            })
            .unwrap();
        assert_eq!(retry_inv.cseq(), Some((2, "INVITE")));
        let retry_branch = extract_uri_param(retry_inv.header("Via").unwrap(), "branch").unwrap().to_owned();

        let cancel = ua.build_hangup_or_cancel(1).unwrap();
        assert_eq!(cancel.cseq(), Some((2, "CANCEL")));
        assert_eq!(extract_uri_param(cancel.header("Via").unwrap(), "branch"), Some(retry_branch.as_str()));
    }
}
