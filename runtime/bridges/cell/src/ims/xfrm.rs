// SPDX-License-Identifier: MIT
//! Linux `NETLINK_XFRM` IPsec ESP transport SA & policy programmer for 3GPP TS 33.203 Gm interface.
//!
//! Installs and cleans up the 4 unidirectional ESP transport-mode Security Associations + Security Policies
//! `(client_c/s <-> server_c/s)` with automatic RAII removal (`XFRM_MSG_DELSA` / `XFRM_MSG_DELPOLICY`) on `Drop`
//! so One UI's `com.sec.imsservice` never sees stale SAs after session return.
//!
//! Pure-Rust Netlink UAPI serialization (`include/uapi/linux/xfrm.h` exact layouts) verified by unit tests.
//! Privacy invariant: raw IPsec auth/encryption keys are redacted in `Debug` and volatile-zeroized on `Drop`.

use crate::ims::aka::{IpsecEncAlg, IpsecIntegrityAlg};
use crate::iradio_voice::zeroize_bytes;
use std::fmt;
use std::net::IpAddr;

// ---- Linux UAPI Netlink & XFRM constants (`include/uapi/linux/xfrm.h` & `netlink.h`) -------------------------------

pub const NETLINK_XFRM: i32 = 6;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_REPLACE: u16 = 0x0100;

pub const NLMSG_ERROR: u16 = 0x0002;

pub const XFRM_MSG_NEWSA: u16 = 0x0010;
pub const XFRM_MSG_DELSA: u16 = 0x0011;
pub const XFRM_MSG_NEWPOLICY: u16 = 0x0013;
pub const XFRM_MSG_DELPOLICY: u16 = 0x0014;
pub const XFRM_MSG_UPDPOLICY: u16 = 0x0019;
pub const XFRM_MSG_UPDSA: u16 = 0x001a;

pub const XFRMA_ALG_AUTH: u16 = 1;
pub const XFRMA_ALG_CRYPT: u16 = 2;
pub const XFRMA_TMPL: u16 = 5;
pub const XFRMA_ALG_AUTH_TRUNC: u16 = 20;

pub const XFRM_MODE_TRANSPORT: u8 = 0;
pub const XFRM_POLICY_IN: u8 = 0;
pub const XFRM_POLICY_OUT: u8 = 1;
pub const XFRM_POLICY_ALLOW: u8 = 0;
pub const XFRM_POLICY_LOCALOK: u8 = 1;
pub const XFRM_SHARE_ANY: u8 = 0;

pub const IPPROTO_ESP: u8 = 50;
pub const XFRM_INF: u64 = u64::MAX;

pub const NLMSG_HDR_LEN: usize = 16;
pub const XFRM_USERSA_INFO_SIZE: usize = 224;
pub const XFRM_USERSA_ID_SIZE: usize = 24;
pub const XFRM_USERPOLICY_INFO_SIZE: usize = 168;
pub const XFRM_USERPOLICY_ID_SIZE: usize = 64;
pub const XFRM_USER_TMPL_SIZE: usize = 64;

fn nla_align(n: usize) -> usize {
    (n + 3) & !3
}

fn encode_xfrm_addr(ip: IpAddr) -> ([u8; 16], u16, u8) {
    let mut bytes = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            bytes[0..4].copy_from_slice(&v4.octets());
            (bytes, libc::AF_INET as u16, 32)
        }
        IpAddr::V6(v6) => {
            bytes.copy_from_slice(&v6.octets());
            (bytes, libc::AF_INET6 as u16, 128)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XfrmSelectorSpec {
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    pub sport_mask: u16,
    pub dport: u16,
    pub dport_mask: u16,
    pub proto: u8,
}

impl XfrmSelectorSpec {
    /// Serializes `struct xfrm_selector` (56 bytes, host endianness for Linux kernel fields, network order for IPs/ports).
    pub fn to_bytes(self) -> [u8; 56] {
        let mut out = [0u8; 56];
        let (daddr_b, fam_d, plen_d) = encode_xfrm_addr(self.daddr);
        let (saddr_b, fam_s, plen_s) = encode_xfrm_addr(self.saddr);
        let family = if fam_d == fam_s { fam_d } else { libc::AF_UNSPEC as u16 };
        out[0..16].copy_from_slice(&daddr_b);
        out[16..32].copy_from_slice(&saddr_b);
        out[32..34].copy_from_slice(&self.dport.to_be_bytes());
        out[34..36].copy_from_slice(&self.dport_mask.to_be_bytes());
        out[36..38].copy_from_slice(&self.sport.to_be_bytes());
        out[38..40].copy_from_slice(&self.sport_mask.to_be_bytes());
        out[40..42].copy_from_slice(&family.to_ne_bytes());
        out[42] = plen_d;
        out[43] = plen_s;
        out[44] = self.proto;
        // [45..48] pad = 0, [48..52] ifindex = 0, [52..56] user = 0
        out
    }
}

fn write_infinite_lifetime(out: &mut [u8]) {
    debug_assert_eq!(out.len(), 64);
    // `struct xfrm_lifetime_cfg`: first 4 u64s are byte/packet limits (`XFRM_INF` = unlimited),
    // last 4 u64s are add/use expiry seconds where `0` means no timer (setting `u64::MAX` / `-1`
    // signed `time64_t` causes Linux `xfrm_timer_handler()` to immediately expire and delete).
    for chunk in out[0..32].chunks_exact_mut(8) {
        chunk.copy_from_slice(&XFRM_INF.to_ne_bytes());
    }
    out[32..64].fill(0);
}

/// Complete specification of one IPsec ESP transport SA. Redacts keys in `Debug` & zeroizes on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct IpsecSaSpec {
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    pub sport_mask: u16,
    pub dport: u16,
    pub dport_mask: u16,
    pub spi: u32,
    pub reqid: u32,
    pub auth_alg: IpsecIntegrityAlg,
    pub auth_key: Vec<u8>,
    pub enc_alg: IpsecEncAlg,
    pub enc_key: Vec<u8>,
    pub replay_window: u8,
}

fn ip_family_tag(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() {
        "v6"
    } else {
        "v4"
    }
}

impl fmt::Debug for IpsecSaSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecSaSpec")
            .field("saddr_family", &ip_family_tag(self.saddr))
            .field("daddr_family", &ip_family_tag(self.daddr))
            .field("sport", &self.sport)
            .field("sport_mask", &format_args!("0x{:04x}", self.sport_mask))
            .field("dport", &self.dport)
            .field("dport_mask", &format_args!("0x{:04x}", self.dport_mask))
            .field("spi", &format_args!("0x{:08x}", self.spi))
            .field("reqid", &self.reqid)
            .field("auth_alg", &self.auth_alg)
            .field("auth_key_len", &self.auth_key.len())
            .field("enc_alg", &self.enc_alg)
            .field("enc_key_len", &self.enc_key.len())
            .finish()
    }
}

impl Drop for IpsecSaSpec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.auth_key);
        zeroize_bytes(&mut self.enc_key);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IpsecPolicySpec {
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    pub sport_mask: u16,
    pub dport: u16,
    pub dport_mask: u16,
    pub dir: u8, // XFRM_POLICY_IN or XFRM_POLICY_OUT
    pub spi: u32,
    pub reqid: u32,
    pub priority: u32,
}

impl fmt::Debug for IpsecPolicySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecPolicySpec")
            .field("saddr_family", &ip_family_tag(self.saddr))
            .field("daddr_family", &ip_family_tag(self.daddr))
            .field("sport", &self.sport)
            .field("sport_mask", &format_args!("0x{:04x}", self.sport_mask))
            .field("dport", &self.dport)
            .field("dport_mask", &format_args!("0x{:04x}", self.dport_mask))
            .field("dir", &self.dir)
            .field("spi", &format_args!("0x{:08x}", self.spi))
            .field("reqid", &self.reqid)
            .field("priority", &self.priority)
            .finish()
    }
}

/// The 4 bidirectional ESP transport-mode SAs + 4 policies negotiated via SIP `Security-Client`/`Security-Server`.
#[derive(Clone, Debug)]
pub struct ImsIpsecBundle {
    pub sas: [IpsecSaSpec; 4],
    pub policies: [IpsecPolicySpec; 4],
}

impl ImsIpsecBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn from_negotiation(
        ue_ip: IpAddr,
        pcscf_ip: IpAddr,
        ue_port_c: u16,
        ue_port_s: u16,
        ue_spi_c: u32,
        ue_spi_s: u32,
        pcscf_port_c: u16,
        pcscf_port_s: u16,
        pcscf_spi_c: u32,
        pcscf_spi_s: u32,
        auth_alg: IpsecIntegrityAlg,
        ik: &[u8],
        enc_alg: IpsecEncAlg,
        ck: &[u8],
        reqid_base: u32,
    ) -> Self {
        let _ = pcscf_port_c;
        let auth_key = auth_alg.derive_esp_key(ik);
        let enc_key = enc_alg.derive_esp_key(ck);

        let make_sa = |saddr, daddr, sport, sport_mask, dport, dport_mask, spi, reqid| IpsecSaSpec {
            saddr,
            daddr,
            sport,
            sport_mask,
            dport,
            dport_mask,
            spi,
            reqid,
            auth_alg,
            auth_key: auth_key.clone(),
            enc_alg,
            enc_key: enc_key.clone(),
            replay_window: 32,
        };
        let make_pol = |saddr, daddr, sport, sport_mask, dport, dport_mask, dir, spi, reqid| IpsecPolicySpec {
            saddr,
            daddr,
            sport,
            sport_mask,
            dport,
            dport_mask,
            dir,
            spi,
            reqid,
            priority: 0,
        };

        // TS 33.203 Section 7.1 Table 1 — 4 unidirectional SAs:
        // Inbound SA1/SA2 use sport_any (sport=0, sport_mask=0).
        // Outbound SA3 uses dport_any (dport=0, dport_mask=0) so TCP SYN-ACKs from UE:port_s
        // to ephemeral P-CSCF ports are encrypted by SA3 instead of leaking/dropping.
        // 0. OUT: UE port_c -> P-CSCF port_s (SPI = pcscf_spi_s)
        // 1. IN:  P-CSCF any -> UE port_c (SPI = ue_spi_c)
        // 2. IN:  P-CSCF any -> UE port_s (SPI = ue_spi_s)
        // 3. OUT: UE port_s -> P-CSCF any (SPI = pcscf_spi_c)
        let sas = [
            make_sa(ue_ip, pcscf_ip, ue_port_c, 0xffff, pcscf_port_s, 0xffff, pcscf_spi_s, reqid_base),
            make_sa(pcscf_ip, ue_ip, 0, 0, ue_port_c, 0xffff, ue_spi_c, reqid_base + 1),
            make_sa(pcscf_ip, ue_ip, 0, 0, ue_port_s, 0xffff, ue_spi_s, reqid_base + 2),
            make_sa(ue_ip, pcscf_ip, ue_port_s, 0xffff, 0, 0, pcscf_spi_c, reqid_base + 3),
        ];
        let policies = [
            make_pol(
                ue_ip,
                pcscf_ip,
                ue_port_c,
                0xffff,
                pcscf_port_s,
                0xffff,
                XFRM_POLICY_OUT,
                pcscf_spi_s,
                reqid_base,
            ),
            make_pol(pcscf_ip, ue_ip, 0, 0, ue_port_c, 0xffff, XFRM_POLICY_IN, ue_spi_c, reqid_base + 1),
            make_pol(pcscf_ip, ue_ip, 0, 0, ue_port_s, 0xffff, XFRM_POLICY_IN, ue_spi_s, reqid_base + 2),
            make_pol(ue_ip, pcscf_ip, ue_port_s, 0xffff, 0, 0, XFRM_POLICY_OUT, pcscf_spi_c, reqid_base + 3),
        ];
        Self { sas, policies }
    }
}

// ---- Exact Netlink XFRM Message Builders -------------------------------------------------------------------------

fn append_nlmsghdr(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = NLMSG_HDR_LEN + payload.len();
    let mut out = Vec::with_capacity(nla_align(total_len));
    out.extend_from_slice(&(total_len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn append_nlattr(dst: &mut Vec<u8>, attr_type: u16, body: &[u8]) {
    let len = 4 + body.len();
    dst.extend_from_slice(&(len as u16).to_ne_bytes());
    dst.extend_from_slice(&attr_type.to_ne_bytes());
    dst.extend_from_slice(body);
    while dst.len() % 4 != 0 {
        dst.push(0);
    }
}

fn encode_algo_crypt(name: &str, key: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 68 + key.len()];
    let nb = name.as_bytes();
    let copy_n = nb.len().min(63);
    out[..copy_n].copy_from_slice(&nb[..copy_n]);
    let key_bits = (key.len() as u32) * 8;
    out[64..68].copy_from_slice(&key_bits.to_ne_bytes());
    out[68..].copy_from_slice(key);
    out
}

fn encode_algo_auth_trunc(name: &str, trunc_bits: u32, key: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 72 + key.len()];
    let nb = name.as_bytes();
    let copy_n = nb.len().min(63);
    out[..copy_n].copy_from_slice(&nb[..copy_n]);
    let key_bits = (key.len() as u32) * 8;
    out[64..68].copy_from_slice(&key_bits.to_ne_bytes());
    out[68..72].copy_from_slice(&trunc_bits.to_ne_bytes());
    out[72..].copy_from_slice(key);
    out
}

fn build_sa_msg_with(msg_type: u16, flags: u16, seq: u32, sa: &IpsecSaSpec) -> Vec<u8> {
    let mut body = vec![0u8; XFRM_USERSA_INFO_SIZE];
    // xfrm_id (24 bytes at 56..80): daddr (16), spi (be32), proto (u8)
    let (daddr_b, family, _) = encode_xfrm_addr(sa.daddr);
    let (saddr_b, _, _) = encode_xfrm_addr(sa.saddr);

    // Wildcard xfrm_selector (56 bytes at 0..56): sel src ::/0 dst ::/0 (or 0.0.0.0/0),
    // all addresses/ports/masks/prefixlens/proto zeroed, family matching sa.daddr.
    body[40..42].copy_from_slice(&family.to_ne_bytes());

    body[56..72].copy_from_slice(&daddr_b);
    body[72..76].copy_from_slice(&sa.spi.to_be_bytes());
    body[76] = IPPROTO_ESP;

    // saddr (16 bytes at 80..96)
    body[80..96].copy_from_slice(&saddr_b);
    // lft (64 bytes at 96..160)
    write_infinite_lifetime(&mut body[96..160]);
    // curlft (32 bytes at 160..192) = 0, stats (12 bytes at 192..204) = 0
    body[204..208].copy_from_slice(&seq.to_ne_bytes());
    body[208..212].copy_from_slice(&sa.reqid.to_ne_bytes());
    body[212..214].copy_from_slice(&family.to_ne_bytes());
    body[214] = XFRM_MODE_TRANSPORT;
    body[215] = sa.replay_window;
    body[216] = 0; // flags

    let mut auth_buf = encode_algo_auth_trunc(sa.auth_alg.xfrm_name(), sa.auth_alg.trunc_bits(), &sa.auth_key);
    append_nlattr(&mut body, XFRMA_ALG_AUTH_TRUNC, &auth_buf);
    zeroize_bytes(&mut auth_buf);

    let mut crypt_buf = encode_algo_crypt(sa.enc_alg.xfrm_name(), &sa.enc_key);
    append_nlattr(&mut body, XFRMA_ALG_CRYPT, &crypt_buf);
    zeroize_bytes(&mut crypt_buf);

    let msg = append_nlmsghdr(msg_type, flags, seq, &body);
    zeroize_bytes(&mut body);
    msg
}

/// Serializes `XFRM_MSG_NEWSA` (`nlmsghdr` + `xfrm_usersa_info` (224B) + `XFRMA_ALG_AUTH_TRUNC` + `XFRMA_ALG_CRYPT`).
pub fn build_newsa_msg(seq: u32, sa: &IpsecSaSpec) -> Vec<u8> {
    build_sa_msg_with(XFRM_MSG_NEWSA, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq, sa)
}

/// Serializes `XFRM_MSG_UPDSA` so restarting IMS sessions replace stale kernel SAs cleanly without `-EEXIST`.
pub fn build_updsa_msg(seq: u32, sa: &IpsecSaSpec) -> Vec<u8> {
    build_sa_msg_with(XFRM_MSG_UPDSA, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq, sa)
}

/// Serializes `XFRM_MSG_DELSA` (`nlmsghdr` + `xfrm_usersa_id` (24B)).
pub fn build_delsa_msg(seq: u32, saddr_ignored: IpAddr, daddr: IpAddr, spi: u32) -> Vec<u8> {
    let _ = saddr_ignored;
    let mut body = [0u8; XFRM_USERSA_ID_SIZE];
    let (daddr_b, family, _) = encode_xfrm_addr(daddr);
    body[0..16].copy_from_slice(&daddr_b);
    body[16..20].copy_from_slice(&spi.to_be_bytes());
    body[20..22].copy_from_slice(&family.to_ne_bytes());
    body[22] = IPPROTO_ESP;
    append_nlmsghdr(XFRM_MSG_DELSA, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

fn build_policy_msg_with(msg_type: u16, flags: u16, seq: u32, pol: &IpsecPolicySpec) -> Vec<u8> {
    let mut body = vec![0u8; XFRM_USERPOLICY_INFO_SIZE];
    let sel = XfrmSelectorSpec {
        saddr: pol.saddr,
        daddr: pol.daddr,
        sport: pol.sport,
        sport_mask: pol.sport_mask,
        dport: pol.dport,
        dport_mask: pol.dport_mask,
        proto: 0,
    }
    .to_bytes();
    body[0..56].copy_from_slice(&sel);
    write_infinite_lifetime(&mut body[56..120]);
    body[152..156].copy_from_slice(&pol.priority.to_ne_bytes());
    body[156..160].copy_from_slice(&0u32.to_ne_bytes()); // index = 0 (kernel assigns)
    body[160] = pol.dir;
    body[161] = XFRM_POLICY_ALLOW;
    body[162] = XFRM_POLICY_LOCALOK;
    body[163] = XFRM_SHARE_ANY;

    let mut tmpl = [0u8; XFRM_USER_TMPL_SIZE];
    let (daddr_b, family, _) = encode_xfrm_addr(pol.daddr);
    let (saddr_b, _, _) = encode_xfrm_addr(pol.saddr);
    tmpl[0..16].copy_from_slice(&daddr_b);
    tmpl[16..20].copy_from_slice(&0u32.to_be_bytes());
    tmpl[20] = IPPROTO_ESP;
    tmpl[24..26].copy_from_slice(&family.to_ne_bytes());
    tmpl[28..44].copy_from_slice(&saddr_b);
    tmpl[44..48].copy_from_slice(&pol.reqid.to_ne_bytes());
    tmpl[48] = XFRM_MODE_TRANSPORT;
    tmpl[49] = XFRM_SHARE_ANY;
    tmpl[50] = 0; // mandatory
    tmpl[52..56].copy_from_slice(&u32::MAX.to_ne_bytes());
    tmpl[56..60].copy_from_slice(&u32::MAX.to_ne_bytes());
    tmpl[60..64].copy_from_slice(&u32::MAX.to_ne_bytes());
    append_nlattr(&mut body, XFRMA_TMPL, &tmpl);

    append_nlmsghdr(msg_type, flags, seq, &body)
}

/// Serializes `XFRM_MSG_NEWPOLICY` (`nlmsghdr` + `xfrm_userpolicy_info` (168B) + `XFRMA_TMPL` (64B)).
pub fn build_newpolicy_msg(seq: u32, pol: &IpsecPolicySpec) -> Vec<u8> {
    build_policy_msg_with(XFRM_MSG_NEWPOLICY, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq, pol)
}

/// Serializes `XFRM_MSG_UPDPOLICY` so restarting IMS sessions replace stale policies cleanly without `-EEXIST`.
pub fn build_updpolicy_msg(seq: u32, pol: &IpsecPolicySpec) -> Vec<u8> {
    build_policy_msg_with(XFRM_MSG_UPDPOLICY, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq, pol)
}

/// Serializes `XFRM_MSG_DELPOLICY` (`nlmsghdr` + `xfrm_userpolicy_id` (64B)).
pub fn build_delpolicy_msg(seq: u32, pol: &IpsecPolicySpec) -> Vec<u8> {
    let mut body = [0u8; XFRM_USERPOLICY_ID_SIZE];
    let sel = XfrmSelectorSpec {
        saddr: pol.saddr,
        daddr: pol.daddr,
        sport: pol.sport,
        sport_mask: pol.sport_mask,
        dport: pol.dport,
        dport_mask: pol.dport_mask,
        proto: 0,
    }
    .to_bytes();
    body[0..56].copy_from_slice(&sel);
    body[56..60].copy_from_slice(&0u32.to_ne_bytes()); // index = 0 (match by selector+dir)
    body[60] = pol.dir;
    append_nlmsghdr(XFRM_MSG_DELPOLICY, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

// ---- Backend Trait, Live Linux Netlink Socket Client, & RAII Cleanup Guard -----------------------------------------

pub trait XfrmBackend: Send + Sync {
    fn add_sa(&self, sa: &IpsecSaSpec) -> Result<(), i32>;
    fn del_sa(&self, daddr: IpAddr, spi: u32) -> Result<(), i32>;
    fn add_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32>;
    fn del_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32>;
}

/// Live Linux `NETLINK_XFRM` client.
pub struct NetlinkXfrmClient {
    seq: std::sync::atomic::AtomicU32,
}

impl Default for NetlinkXfrmClient {
    fn default() -> Self {
        Self::new()
    }
}

impl NetlinkXfrmClient {
    pub fn new() -> Self {
        Self { seq: std::sync::atomic::AtomicU32::new(1) }
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn send_and_ack(&self, mut msg: Vec<u8>) -> Result<(), i32> {
        let last_errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        // SAFETY: opens a dedicated AF_NETLINK/NETLINK_XFRM socket, binds to local kernel pid,
        // sends a valid Netlink request, reads NLMSG_ERROR ack, and closes the fd unconditionally.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_XFRM);
            if fd < 0 {
                let err = last_errno();
                zeroize_bytes(&mut msg);
                return Err(-err);
            }
            let mut local: libc::sockaddr_nl = std::mem::zeroed();
            local.nl_family = libc::AF_NETLINK as _;
            if libc::bind(
                fd,
                (&local as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as _,
            ) < 0
            {
                let err = last_errno();
                libc::close(fd);
                zeroize_bytes(&mut msg);
                return Err(-err);
            }
            let mut peer: libc::sockaddr_nl = std::mem::zeroed();
            peer.nl_family = libc::AF_NETLINK as _;
            let sent = libc::sendto(
                fd,
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&peer as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as _,
            );
            zeroize_bytes(&mut msg);
            if sent < 0 {
                let err = last_errno();
                libc::close(fd);
                return Err(-err);
            }
            let mut ack_buf = [0u8; 512];
            let recvd = libc::recv(fd, ack_buf.as_mut_ptr().cast(), ack_buf.len(), 0);
            let recv_err = if recvd < 0 { last_errno() } else { 0 };
            libc::close(fd);
            if recvd < 0 {
                return Err(-recv_err);
            }
            let n = recvd as usize;
            if n < NLMSG_HDR_LEN + 4 {
                return Err(-libc::EPROTO);
            }
            let msg_type = u16::from_ne_bytes(ack_buf[4..6].try_into().expect("2 bytes"));
            if msg_type != NLMSG_ERROR {
                return Err(-libc::EPROTO);
            }
            let err_code = i32::from_ne_bytes(ack_buf[NLMSG_HDR_LEN..NLMSG_HDR_LEN + 4].try_into().expect("4 bytes"));
            if err_code == 0 {
                Ok(())
            } else {
                Err(err_code)
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn send_and_ack(&self, mut msg: Vec<u8>) -> Result<(), i32> {
        zeroize_bytes(&mut msg);
        Err(-libc::ENOSYS)
    }
}

impl NetlinkXfrmClient {
    fn add_sa_with<F>(&self, sa: &IpsecSaSpec, mut send: F) -> Result<(), i32>
    where
        F: FnMut(Vec<u8>) -> Result<(), i32>,
    {
        // Linux `XFRM_MSG_UPDSA` invokes `xfrm_state_update()`, which returns `-ESRCH` (-3) when
        // no SA exists yet. Always create via `XFRM_MSG_NEWSA`, and replace stale SAs on `-EEXIST`.
        let msg = build_newsa_msg(self.next_seq(), sa);
        match send(msg) {
            Err(e) if e == -libc::EEXIST => {
                let _ = send(build_delsa_msg(self.next_seq(), sa.saddr, sa.daddr, sa.spi));
                send(build_newsa_msg(self.next_seq(), sa))
            }
            res => res,
        }
    }

    fn add_policy_with<F>(&self, pol: &IpsecPolicySpec, mut send: F) -> Result<(), i32>
    where
        F: FnMut(Vec<u8>) -> Result<(), i32>,
    {
        let msg = build_newpolicy_msg(self.next_seq(), pol);
        match send(msg) {
            Err(e) if e == -libc::EEXIST => send(build_updpolicy_msg(self.next_seq(), pol)),
            res => res,
        }
    }
}

impl XfrmBackend for NetlinkXfrmClient {
    fn add_sa(&self, sa: &IpsecSaSpec) -> Result<(), i32> {
        self.add_sa_with(sa, |msg| self.send_and_ack(msg))
    }

    fn del_sa(&self, daddr: IpAddr, spi: u32) -> Result<(), i32> {
        let msg = build_delsa_msg(self.next_seq(), daddr, daddr, spi);
        self.send_and_ack(msg)
    }

    fn add_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
        self.add_policy_with(pol, |msg| self.send_and_ack(msg))
    }

    fn del_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
        let msg = build_delpolicy_msg(self.next_seq(), pol);
        self.send_and_ack(msg)
    }
}

/// RAII IPsec guard that installs all 4 SAs + 4 policies and deletes them cleanly on `Drop`.
pub struct ImsIpsecGuard {
    backend: Box<dyn XfrmBackend>,
    installed_sas: Vec<(IpAddr, u32)>,
    installed_policies: Vec<IpsecPolicySpec>,
    torn_down: bool,
}

impl fmt::Debug for ImsIpsecGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImsIpsecGuard")
            .field("sa_count", &self.installed_sas.len())
            .field("policy_count", &self.installed_policies.len())
            .field("torn_down", &self.torn_down)
            .finish()
    }
}

impl ImsIpsecGuard {
    pub fn install(backend: Box<dyn XfrmBackend>, bundle: &ImsIpsecBundle) -> Result<Self, i32> {
        let mut guard = Self {
            backend,
            installed_sas: Vec::with_capacity(4),
            installed_policies: Vec::with_capacity(4),
            torn_down: false,
        };
        for sa in &bundle.sas {
            if let Err(rc) = guard.backend.add_sa(sa) {
                guard.teardown();
                return Err(rc);
            }
            guard.installed_sas.push((sa.daddr, sa.spi));
        }
        for pol in &bundle.policies {
            if let Err(rc) = guard.backend.add_policy(pol) {
                guard.teardown();
                return Err(rc);
            }
            guard.installed_policies.push(*pol);
        }
        Ok(guard)
    }

    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        for pol in self.installed_policies.drain(..).rev() {
            let _ = self.backend.del_policy(&pol);
        }
        for (daddr, spi) in self.installed_sas.drain(..).rev() {
            let _ = self.backend.del_sa(daddr, spi);
        }
    }
}

impl Drop for ImsIpsecGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn netlink_xfrm_message_byte_layouts() {
        let ue: IpAddr = "2600:387:1:2::5".parse().unwrap();
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let bundle = ImsIpsecBundle::from_negotiation(
            ue,
            pcscf,
            6100,
            6101,
            0x1122_3344,
            0x5566_7788,
            31100,
            31101,
            0x99aa_bbcc,
            0xddee_ff00,
            IpsecIntegrityAlg::HmacSha196,
            &[0x12; 16],
            IpsecEncAlg::Null,
            &[],
            100,
        );

        let assert_wildcard_sa_sel = |msg: &[u8], expected_family: u16| {
            assert_eq!(&msg[16..56], &[0u8; 40]);
            let fam = u16::from_ne_bytes(msg[56..58].try_into().unwrap());
            assert_eq!(fam, expected_family);
            assert_ne!(fam, 0);
            assert_eq!(&msg[58..72], &[0u8; 14]);
        };

        let newsa = build_newsa_msg(7, &bundle.sas[0]);
        // nlmsghdr (16) + xfrm_usersa_info (224) + nla_auth (4 + 72 + 20 = 96) + nla_crypt (4 + 68 + 0 = 72) = 408
        assert_eq!(newsa.len(), 408);
        assert_eq!(u32::from_ne_bytes(newsa[0..4].try_into().unwrap()), 408);
        assert_eq!(u16::from_ne_bytes(newsa[4..6].try_into().unwrap()), XFRM_MSG_NEWSA);
        assert_wildcard_sa_sel(&newsa, libc::AF_INET6 as u16);
        assert_eq!(&newsa[16 + 96..16 + 128], &[0xff; 32]);
        assert_eq!(&newsa[16 + 128..16 + 160], &[0u8; 32]);
        // SPI in xfrm_id at payload offset 72 (msg offset 16 + 72 = 88) in big-endian
        assert_eq!(u32::from_be_bytes(newsa[88..92].try_into().unwrap()), 0xddee_ff00);
        assert_eq!(newsa[92], IPPROTO_ESP);
        // mode at payload offset 214 (msg offset 230) = XFRM_MODE_TRANSPORT (0)
        assert_eq!(newsa[230], XFRM_MODE_TRANSPORT);
        // XFRMA_ALG_AUTH_TRUNC header at msg offset 16 + 224 = 240
        assert_eq!(u16::from_ne_bytes(newsa[240..242].try_into().unwrap()), 96);
        assert_eq!(u16::from_ne_bytes(newsa[242..244].try_into().unwrap()), XFRMA_ALG_AUTH_TRUNC);
        assert_eq!(&newsa[244..254], b"hmac(sha1)");

        let delsa = build_delsa_msg(8, ue, pcscf, 0xddee_ff00);
        assert_eq!(delsa.len(), 16 + 24);
        assert_eq!(u16::from_ne_bytes(delsa[4..6].try_into().unwrap()), XFRM_MSG_DELSA);

        let newpol = build_newpolicy_msg(9, &bundle.policies[0]);
        // nlmsghdr (16) + xfrm_userpolicy_info (168) + nla_tmpl (4 + 64 = 68) = 252
        assert_eq!(newpol.len(), 252);
        assert_eq!(u16::from_ne_bytes(newpol[4..6].try_into().unwrap()), XFRM_MSG_NEWPOLICY);
        assert_eq!(&newpol[16 + 56..16 + 88], &[0xff; 32]);
        assert_eq!(&newpol[16 + 88..16 + 120], &[0u8; 32]);
        assert!(bundle.policies.iter().all(|p| p.priority == 0));
        assert_eq!(u32::from_ne_bytes(newpol[16 + 152..16 + 156].try_into().unwrap()), 0);
        assert_eq!(newpol[16 + 162], XFRM_POLICY_LOCALOK);
        assert_eq!(u32::from_be_bytes(newpol[16 + 168 + 4 + 16..16 + 168 + 4 + 20].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(newpol[16 + 168 + 4 + 44..16 + 168 + 4 + 48].try_into().unwrap()), 100);

        let delpol = build_delpolicy_msg(10, &bundle.policies[0]);
        assert_eq!(delpol.len(), 16 + 64);
        assert_eq!(u16::from_ne_bytes(delpol[4..6].try_into().unwrap()), XFRM_MSG_DELPOLICY);

        let updsa = build_updsa_msg(7, &bundle.sas[0]);
        assert_eq!(updsa.len(), 408);
        assert_eq!(u16::from_ne_bytes(updsa[4..6].try_into().unwrap()), XFRM_MSG_UPDSA);
        assert_eq!(
            u16::from_ne_bytes(updsa[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_wildcard_sa_sel(&updsa, libc::AF_INET6 as u16);

        let updpol = build_updpolicy_msg(9, &bundle.policies[0]);
        assert_eq!(updpol.len(), 252);
        assert_eq!(u16::from_ne_bytes(updpol[4..6].try_into().unwrap()), XFRM_MSG_UPDPOLICY);
        assert_eq!(
            u16::from_ne_bytes(updpol[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(updpol[16 + 162], XFRM_POLICY_LOCALOK);

        // Redacted Debug check on SA and bundle (no keys or raw carrier/P-CSCF IPs)
        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains("121212") && !dbg.contains("2600:387") && !dbg.contains("1890:1001"), "{dbg}");

        // TS 33.203 §7.1 Table 1:
        // - SA0/POL0: sport=6100/0xffff, dport=31101/0xffff
        // - inbound SA1/POL1 and SA2/POL2: sport=0/0 (sport_any), dport=port_c|port_s/0xffff
        // - outbound SA3/POL3: sport=6101/0xffff, dport=0/0 (dport_any so TCP SYN-ACKs to ephemeral P-CSCF ports match)
        // SAs use wildcard sel (::/0) while exact 4-policy selectors + tmpl.reqid enforce port matching.
        assert_eq!(bundle.sas[0].sport, 6100);
        assert_eq!(bundle.sas[0].sport_mask, 0xffff);
        assert_eq!(bundle.sas[0].dport, 31101);
        assert_eq!(bundle.sas[0].dport_mask, 0xffff);
        assert_eq!(bundle.policies[0].dport_mask, 0xffff);
        assert_eq!(bundle.sas[3].sport, 6101);
        assert_eq!(bundle.sas[3].sport_mask, 0xffff);
        assert_eq!(bundle.sas[3].dport, 0);
        assert_eq!(bundle.sas[3].dport_mask, 0);
        assert_eq!(bundle.policies[3].dport, 0);
        assert_eq!(bundle.policies[3].dport_mask, 0);
        let sa3_msg = build_newsa_msg(14, &bundle.sas[3]);
        assert_wildcard_sa_sel(&sa3_msg, libc::AF_INET6 as u16);
        let pol3_msg = build_newpolicy_msg(15, &bundle.policies[3]);
        assert_eq!(&pol3_msg[48..52], &[0, 0, 0, 0]);
        assert_eq!(&pol3_msg[52..54], &6101u16.to_be_bytes());
        assert_eq!(&pol3_msg[54..56], &[0xff, 0xff]);
        assert_eq!(u32::from_ne_bytes(pol3_msg[16 + 152..16 + 156].try_into().unwrap()), 0);
        assert_eq!(pol3_msg[16 + 162], XFRM_POLICY_LOCALOK);
        assert_eq!(u32::from_be_bytes(pol3_msg[16 + 168 + 4 + 16..16 + 168 + 4 + 20].try_into().unwrap()), 0);
        let delpol3_msg = build_delpolicy_msg(16, &bundle.policies[3]);
        assert_eq!(&delpol3_msg[48..52], &[0, 0, 0, 0]);
        assert_eq!(&delpol3_msg[52..54], &6101u16.to_be_bytes());
        assert_eq!(&delpol3_msg[54..56], &[0xff, 0xff]);
        for (idx, exp_dport, exp_spi, exp_reqid) in
            [(1usize, 6100u16, 0x1122_3344u32, 101u32), (2usize, 6101u16, 0x5566_7788u32, 102u32)]
        {
            let sa = &bundle.sas[idx];
            let pol = &bundle.policies[idx];
            assert_eq!(
                (sa.saddr, sa.daddr, sa.sport, sa.sport_mask, sa.dport, sa.dport_mask, sa.spi, sa.reqid),
                (pcscf, ue, 0, 0, exp_dport, 0xffff, exp_spi, exp_reqid)
            );
            assert_eq!(
                (
                    pol.saddr,
                    pol.daddr,
                    pol.sport,
                    pol.sport_mask,
                    pol.dport,
                    pol.dport_mask,
                    pol.dir,
                    pol.spi,
                    pol.reqid
                ),
                (pcscf, ue, 0, 0, exp_dport, 0xffff, XFRM_POLICY_IN, exp_spi, exp_reqid)
            );
            let in_sa_msg = build_newsa_msg(11, sa);
            assert_wildcard_sa_sel(&in_sa_msg, libc::AF_INET6 as u16);
            let in_pol_msg = build_newpolicy_msg(12, pol);
            assert_eq!(&in_pol_msg[48..50], &exp_dport.to_be_bytes());
            assert_eq!(&in_pol_msg[50..52], &[0xff, 0xff]);
            assert_eq!(&in_pol_msg[52..56], &[0, 0, 0, 0]);
            assert_eq!(u32::from_ne_bytes(in_pol_msg[16 + 152..16 + 156].try_into().unwrap()), 0);
            assert_eq!(in_pol_msg[16 + 162], XFRM_POLICY_LOCALOK);
            assert_eq!(u32::from_be_bytes(in_pol_msg[16 + 168 + 4 + 16..16 + 168 + 4 + 20].try_into().unwrap()), 0);
            assert_eq!(
                u32::from_ne_bytes(in_pol_msg[16 + 168 + 4 + 44..16 + 168 + 4 + 48].try_into().unwrap()),
                exp_reqid
            );
            let in_delpol_msg = build_delpolicy_msg(13, pol);
            assert_eq!(&in_delpol_msg[48..52], &[exp_dport.to_be_bytes()[0], exp_dport.to_be_bytes()[1], 0xff, 0xff]);
            assert_eq!(&in_delpol_msg[52..56], &[0, 0, 0, 0]);
        }

        // IPv4 SA also emits wildcard sel with AF_INET and zeroed addresses/ports/masks/prefixlens.
        let v4_bundle = ImsIpsecBundle::from_negotiation(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            6100,
            6101,
            0x11,
            0x22,
            31100,
            31101,
            0x33,
            0x44,
            IpsecIntegrityAlg::HmacSha196,
            &[0x12; 16],
            IpsecEncAlg::Null,
            &[],
            200,
        );
        let v4_sa_msg = build_newsa_msg(17, &v4_bundle.sas[0]);
        assert_wildcard_sa_sel(&v4_sa_msg, libc::AF_INET as u16);
    }

    #[derive(Default)]
    struct MockXfrm {
        ops: Mutex<Vec<String>>,
        fail_on_op: Option<usize>,
    }

    impl XfrmBackend for MockXfrm {
        fn add_sa(&self, sa: &IpsecSaSpec) -> Result<(), i32> {
            let mut g = self.ops.lock().unwrap();
            let idx = g.len();
            if self.fail_on_op == Some(idx) {
                return Err(-libc::EPERM);
            }
            g.push(format!("add_sa:{:08x}", sa.spi));
            Ok(())
        }
        fn del_sa(&self, _daddr: IpAddr, spi: u32) -> Result<(), i32> {
            self.ops.lock().unwrap().push(format!("del_sa:{spi:08x}"));
            Ok(())
        }
        fn add_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            let mut g = self.ops.lock().unwrap();
            let idx = g.len();
            if self.fail_on_op == Some(idx) {
                return Err(-libc::EPERM);
            }
            g.push(format!("add_pol:{}", pol.dir));
            Ok(())
        }
        fn del_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            self.ops.lock().unwrap().push(format!("del_pol:{}", pol.dir));
            Ok(())
        }
    }

    struct SharedMock(Arc<MockXfrm>);
    impl XfrmBackend for SharedMock {
        fn add_sa(&self, sa: &IpsecSaSpec) -> Result<(), i32> {
            self.0.add_sa(sa)
        }
        fn del_sa(&self, daddr: IpAddr, spi: u32) -> Result<(), i32> {
            self.0.del_sa(daddr, spi)
        }
        fn add_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            self.0.add_policy(pol)
        }
        fn del_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            self.0.del_policy(pol)
        }
    }

    #[test]
    fn raii_guard_cleans_up_on_drop_and_rollback() {
        let ue: IpAddr = "2600:387:1:2::5".parse().unwrap();
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let bundle = ImsIpsecBundle::from_negotiation(
            ue,
            pcscf,
            6100,
            6101,
            1,
            2,
            31100,
            31101,
            3,
            4,
            IpsecIntegrityAlg::HmacSha196,
            &[0x11; 16],
            IpsecEncAlg::Null,
            &[],
            1,
        );

        let mock = Arc::new(MockXfrm::default());
        {
            let _guard = ImsIpsecGuard::install(Box::new(SharedMock(Arc::clone(&mock))), &bundle).unwrap();
            assert_eq!(mock.ops.lock().unwrap().len(), 8);
        }
        let ops = mock.ops.lock().unwrap().clone();
        assert_eq!(ops.len(), 16);
        assert!(ops[8..12].iter().all(|s| s.starts_with("del_pol:")));
        assert!(ops[12..16].iter().all(|s| s.starts_with("del_sa:")));

        // Partial install failure rolls back all previously installed SAs cleanly.
        let mock_fail = Arc::new(MockXfrm { ops: Mutex::new(Vec::new()), fail_on_op: Some(2) });
        assert_eq!(
            ImsIpsecGuard::install(Box::new(SharedMock(Arc::clone(&mock_fail))), &bundle).unwrap_err(),
            -libc::EPERM
        );
        let rollback = mock_fail.ops.lock().unwrap().clone();
        assert_eq!(rollback.len(), 4); // 2 adds + 2 dels
        assert!(rollback[2].starts_with("del_sa:") && rollback[3].starts_with("del_sa:"));
    }

    #[test]
    fn client_uses_newsa_and_retries_via_delsa_on_eexist() {
        let ue: IpAddr = "2600:387:1:2::5".parse().unwrap();
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let bundle = ImsIpsecBundle::from_negotiation(
            ue,
            pcscf,
            6100,
            6101,
            10,
            20,
            31100,
            31101,
            30,
            40,
            IpsecIntegrityAlg::HmacSha196,
            &[0x11; 16],
            IpsecEncAlg::Null,
            &[],
            1,
        );
        let client = NetlinkXfrmClient::new();

        // Fresh install emits XFRM_MSG_NEWSA (16) and XFRM_MSG_NEWPOLICY (19), never UPDSA (-ESRCH).
        let mut fresh_types = Vec::new();
        client
            .add_sa_with(&bundle.sas[0], |m| {
                fresh_types.push(u16::from_ne_bytes(m[4..6].try_into().unwrap()));
                Ok(())
            })
            .unwrap();
        client
            .add_policy_with(&bundle.policies[0], |m| {
                fresh_types.push(u16::from_ne_bytes(m[4..6].try_into().unwrap()));
                Ok(())
            })
            .unwrap();
        assert_eq!(fresh_types, vec![XFRM_MSG_NEWSA, XFRM_MSG_NEWPOLICY]);

        // Stale SA/policy (-EEXIST) falls back to DELSA + NEWSA and UPDPOLICY with distinct seq numbers.
        let mut sa_msgs = Vec::new();
        client
            .add_sa_with(&bundle.sas[0], |m| {
                let kind = u16::from_ne_bytes(m[4..6].try_into().unwrap());
                let seq = u32::from_ne_bytes(m[8..12].try_into().unwrap());
                sa_msgs.push((kind, seq));
                if sa_msgs.len() == 1 {
                    Err(-libc::EEXIST)
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!(sa_msgs.len(), 3);
        assert_eq!(sa_msgs[0].0, XFRM_MSG_NEWSA);
        assert_eq!(sa_msgs[1].0, XFRM_MSG_DELSA);
        assert_eq!(sa_msgs[2].0, XFRM_MSG_NEWSA);
        assert!(sa_msgs[0].1 < sa_msgs[1].1 && sa_msgs[1].1 < sa_msgs[2].1);

        let mut pol_msgs = Vec::new();
        client
            .add_policy_with(&bundle.policies[0], |m| {
                let kind = u16::from_ne_bytes(m[4..6].try_into().unwrap());
                pol_msgs.push(kind);
                if pol_msgs.len() == 1 {
                    Err(-libc::EEXIST)
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!(pol_msgs, vec![XFRM_MSG_NEWPOLICY, XFRM_MSG_UPDPOLICY]);
    }
}
