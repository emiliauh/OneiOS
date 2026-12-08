// SPDX-License-Identifier: MIT
//! Pure-Rust VoLTE / VoNR IMS stack (`probe`, `aka`, `xfrm`, `sip`, `rtp`) and [`ImsEngine`] coordinator.

pub mod aka;
pub mod probe;
pub mod rtp;
pub mod sip;
pub mod xfrm;

use self::probe::ImsProbeResult;
use self::rtp::{RtpAudioHook, RtpMediaSession, PT_AMR_WB, PT_DTMF};
use self::sip::{
    encode_rp_data_mo, ImsCodec, ImsRegState, RegisterStep, SipCallAction, SipCallPhase, SipError, SipIncomingEvent,
    SipMessage, SipStartLine, SipTransportKind, SipUa, SipUaConfig,
};
use self::xfrm::{ImsIpsecGuard, NetlinkXfrmClient, XfrmBackend};
use crate::iradio_voice::{IsimIdentity, SimAkaBackend};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImsEngineError {
    NoPdnOrPcscf,
    NoIdentity,
    Sip(SipError),
    Io(String),
    Xfrm(i32),
    Timeout,
    NotRegistered,
}

impl fmt::Display for ImsEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPdnOrPcscf => write!(f, "ims PDN or P-CSCF unavailable"),
            Self::NoIdentity => write!(f, "ISIM/USIM IMS identity unavailable"),
            Self::Sip(e) => write!(f, "SIP error: {e:?}"),
            Self::Io(s) => write!(f, "IMS socket I/O error: {s}"),
            Self::Xfrm(rc) => write!(f, "XFRM netlink error {rc}"),
            Self::Timeout => write!(f, "IMS SIP transaction timed out"),
            Self::NotRegistered => write!(f, "IMS not registered"),
        }
    }
}

/// Binds `sock` to network interface `ifname` (`SO_BINDTODEVICE` on Linux/Android) with non-fatal warning on `EPERM`.
pub(crate) fn bind_socket_to_device(sock: &UdpSocket, ifname: &str) {
    if ifname.is_empty() {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let Ok(c_if) = std::ffi::CString::new(ifname) else {
            return;
        };
        // SAFETY: `sock` owns a valid UDP socket descriptor and `c_if` stays alive through `setsockopt`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_if.as_ptr().cast::<libc::c_void>(),
                c_if.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: SO_BINDTODEVICE({ifname}) non-fatal: {err}"),
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = sock;
}

fn generate_session_ports_and_spis() -> (u16, u16, u32, u32) {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut seed = [0u8; 16];
    let got_urandom = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).is_ok();
    if !got_urandom {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        let pid = u64::from(std::process::id());
        let a = nanos ^ (pid << 17) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let b = nanos.rotate_left(23) ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        seed[..8].copy_from_slice(&a.to_le_bytes());
        seed[8..16].copy_from_slice(&b.to_le_bytes());
    } else {
        // Mix in monotonic sequence so back-to-back calls even under mocked RNG stay distinct.
        let low = u64::from_le_bytes(seed[..8].try_into().expect("8 bytes")) ^ seq;
        seed[..8].copy_from_slice(&low.to_le_bytes());
    }
    let raw_port = u16::from_le_bytes([seed[0], seed[1]]);
    let raw_spi_c = u32::from_le_bytes(seed[4..8].try_into().expect("4 bytes"));
    let raw_spi_s = u32::from_le_bytes(seed[8..12].try_into().expect("4 bytes"));

    // Ephemeral even/odd SIP IPsec port pair in 42000..=59999 (away from RTP 40000..40200).
    let port_c = 42000 + ((raw_port % 9000) * 2);
    let port_s = port_c + 1;
    let spi_c = (raw_spi_c & 0x6fff_fffe) | 0x1000_0000;
    let mut spi_s = (raw_spi_s & 0x6fff_fffe) | 0x1000_0001;
    if spi_s == spi_c {
        spi_s ^= 0x0001_0002;
    }
    (port_c, port_s, spi_c, spi_s)
}

/// Abstract SIP packet transport (implemented over UDP sockets on Linux/Android and mockable in unit tests).
pub trait SipTransport: Send + Sync {
    fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String>;
    fn send_from_server(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.send_to(bytes, remote)
    }
    fn recv_from(&mut self, buf: &mut [u8], timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String>;
}

pub struct UdpSipTransport {
    sock_c: UdpSocket,
    sock_s: Option<UdpSocket>,
}

impl UdpSipTransport {
    pub fn bind(local: SocketAddr) -> std::io::Result<Self> {
        let sock_c = UdpSocket::bind(local)?;
        sock_c.set_nonblocking(true)?;
        Ok(Self { sock_c, sock_s: None })
    }

    /// Binds both UE IPsec SIP client (`port_c`) and server (`port_s`) sockets and attaches `ifname`.
    pub fn bind_dual(local_ip: IpAddr, port_c: u16, port_s: u16, ifname: Option<&str>) -> std::io::Result<Self> {
        let sock_c = UdpSocket::bind(SocketAddr::new(local_ip, port_c))?;
        sock_c.set_nonblocking(true)?;
        let sock_s = UdpSocket::bind(SocketAddr::new(local_ip, port_s))?;
        sock_s.set_nonblocking(true)?;
        if let Some(ifn) = ifname {
            bind_socket_to_device(&sock_c, ifn);
            bind_socket_to_device(&sock_s, ifn);
        }
        Ok(Self { sock_c, sock_s: Some(sock_s) })
    }

    pub fn ports(&self) -> std::io::Result<(u16, Option<u16>)> {
        let pc = self.sock_c.local_addr()?.port();
        let ps = match &self.sock_s {
            Some(s) => Some(s.local_addr()?.port()),
            None => None,
        };
        Ok((pc, ps))
    }
}

fn try_recv_nonblocking(sock: &UdpSocket, buf: &mut [u8]) -> Result<Option<(usize, SocketAddr)>, String> {
    match sock.recv_from(buf) {
        Ok((n, src)) => Ok(Some((n, src))),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

impl SipTransport for UdpSipTransport {
    fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.sock_c.send_to(bytes, remote).map(|_| ()).map_err(|e| e.to_string())
    }

    fn send_from_server(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.sock_s.as_ref().unwrap_or(&self.sock_c).send_to(bytes, remote).map(|_| ()).map_err(|e| e.to_string())
    }

    fn recv_from(&mut self, buf: &mut [u8], timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
        use std::os::fd::AsRawFd;
        // Drain any already-queued datagram before sleeping in poll().
        if let Some(s) = &self.sock_s {
            if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                return Ok(Some(pkt));
            }
        }
        if let Some(pkt) = try_recv_nonblocking(&self.sock_c, buf)? {
            return Ok(Some(pkt));
        }

        let deadline = Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let timeout_ms = rem.as_millis().min(i32::MAX as u128).max(1) as i32;
            let mut fds = [
                libc::pollfd { fd: self.sock_c.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd {
                    fd: self.sock_s.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds: libc::nfds_t = if self.sock_s.is_some() { 2 } else { 1 };
            // SAFETY: `fds[..nfds]` points to stack-allocated valid `pollfd` structs with open UDP fds.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.to_string());
            }
            if rc == 0 {
                return Ok(None);
            }
            if let Some(s) = &self.sock_s {
                if (fds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                    if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                        return Ok(Some(pkt));
                    }
                }
            }
            if (fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Some(pkt) = try_recv_nonblocking(&self.sock_c, buf)? {
                    return Ok(Some(pkt));
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImsSmsSendResult {
    pub sip_code: i32,
    pub rp_mr: u8,
}

/// Stateful VoLTE/VoNR IMS engine combining PDN probe, SIP UA, AKAv1, Netlink XFRM guard, and RTP sessions.
pub struct ImsEngine {
    pub probe: Option<ImsProbeResult>,
    pub ua: Option<SipUa>,
    pub ipsec_guard: Option<ImsIpsecGuard>,
    pub rtp_sessions: BTreeMap<u32, RtpMediaSession>,
    pub transport: Option<Box<dyn SipTransport>>,
    pub audio_hook: Option<Arc<dyn RtpAudioHook>>,
    pub silent_test_default: bool,
    pub port_c: u16,
    pub port_s: u16,
    pub spi_c: u32,
    pub spi_s: u32,
}

impl fmt::Debug for ImsEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImsEngine")
            .field("reg_state", &self.reg_state())
            .field("last_sip_code", &self.last_reg_code())
            .field("ipsec_ready", &self.ipsec_guard.is_some())
            .field("active_rtp_sessions", &self.rtp_sessions.len())
            .field("silent_test_default", &self.silent_test_default)
            .finish()
    }
}

impl Default for ImsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ImsEngine {
    pub fn new() -> Self {
        let (port_c, port_s, spi_c, spi_s) = generate_session_ports_and_spis();
        Self {
            probe: None,
            ua: None,
            ipsec_guard: None,
            rtp_sessions: BTreeMap::new(),
            transport: None,
            audio_hook: None,
            silent_test_default: false,
            port_c,
            port_s,
            spi_c,
            spi_s,
        }
    }

    pub fn reg_state(&self) -> ImsRegState {
        self.ua.as_ref().map_or(ImsRegState::Unregistered, |u| u.reg_state)
    }

    pub fn last_reg_code(&self) -> i32 {
        self.ua.as_ref().map_or(0, |u| u.last_reg_code)
    }

    pub fn pcscf_display(&self) -> Option<String> {
        self.probe.as_ref().and_then(|p| p.primary_pcscf()).map(|ip| ip.to_string())
    }

    pub fn status_flags(&self) -> u32 {
        self.probe.as_ref().map_or(0, |p| p.status_flags(self.ipsec_guard.is_some()))
    }

    pub fn active_codec(&self) -> ImsCodec {
        self.rtp_sessions.values().next().map_or(ImsCodec::None, |r| r.codec)
    }

    /// Configures the engine from a [`ImsProbeResult`] and resolved [`IsimIdentity`] (and optional custom transport).
    pub fn configure(
        &mut self,
        probe: ImsProbeResult,
        id: IsimIdentity,
        transport: Option<Box<dyn SipTransport>>,
    ) -> Result<(), ImsEngineError> {
        let pcscf_ip = probe.primary_pcscf().ok_or(ImsEngineError::NoPdnOrPcscf)?;
        let ue_ip = probe.primary_local_ip_for(pcscf_ip).ok_or(ImsEngineError::NoPdnOrPcscf)?;
        let impu = id.impu.first().cloned().unwrap_or_else(|| format!("sip:{}", id.impi));
        let cfg = SipUaConfig {
            ue_ip,
            pcscf_ip,
            pcscf_port: 5060,
            port_c: self.port_c,
            port_s: self.port_s,
            spi_c: self.spi_c,
            spi_s: self.spi_s,
            impi: id.impi.clone(),
            impu,
            domain: id.domain.clone(),
            transport: SipTransportKind::Udp,
        };
        let mut probe_saved = probe;
        probe_saved.isim_identity = Some(id);
        self.probe = Some(probe_saved);
        self.ua = Some(SipUa::new(cfg));
        self.transport = transport;
        Ok(())
    }

    /// Runs the full TS 24.229 `REGISTER` -> `401` (with optional `AUTS` resync) -> `NETLINK_XFRM` IPsec -> `200 OK` flow.
    pub fn register(
        &mut self,
        sim_aka: &dyn SimAkaBackend,
        xfrm_factory: &dyn Fn() -> Box<dyn XfrmBackend>,
        timeout: Duration,
    ) -> Result<i32, ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NoIdentity)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let mut current_remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.cfg.pcscf_port);

        let init_msg = ua.build_initial_register();
        tp.send_to(&init_msg.encode(), current_remote).map_err(ImsEngineError::Io)?;

        let mut buf = [0u8; 8192];
        for _step in 0..8 {
            let Some((n, _src)) = tp.recv_from(&mut buf, timeout).map_err(ImsEngineError::Io)? else {
                return Err(ImsEngineError::Timeout);
            };
            let Some(resp) = SipMessage::parse(&buf[..n]) else {
                continue;
            };
            match ua.handle_register_response(&resp, sim_aka, timeout).map_err(ImsEngineError::Sip)? {
                RegisterStep::Provisional { .. } => {}
                RegisterStep::SendAuthRetry { register_msg } => {
                    tp.send_to(&register_msg.encode(), current_remote).map_err(ImsEngineError::Io)?;
                }
                RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, register_msg } => {
                    self.ipsec_guard = None;
                    let guard = ImsIpsecGuard::install(xfrm_factory(), &bundle).map_err(ImsEngineError::Xfrm)?;
                    self.ipsec_guard = Some(guard);
                    current_remote = SocketAddr::new(ua.cfg.pcscf_ip, pcscf_port_s);
                    tp.send_to(&register_msg.encode(), current_remote).map_err(ImsEngineError::Io)?;
                }
                RegisterStep::Registered { sip_code } => return Ok(sip_code),
                RegisterStep::Failed { sip_code } => return Ok(sip_code),
            }
        }
        Err(ImsEngineError::Timeout)
    }

    pub fn register_live(&mut self, sim_aka: &dyn SimAkaBackend, timeout: Duration) -> Result<i32, ImsEngineError> {
        if self.transport.is_none() {
            let ue_ip = self.ua.as_ref().ok_or(ImsEngineError::NoPdnOrPcscf)?.cfg.ue_ip;
            let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
            let tp = UdpSipTransport::bind_dual(ue_ip, self.port_c, self.port_s, ifname)
                .map_err(|e| ImsEngineError::Io(e.to_string()))?;
            self.transport = Some(Box::new(tp));
        }
        self.register(sim_aka, &|| Box::new(NetlinkXfrmClient::new()), timeout)
    }

    /// Sends an outgoing VoLTE/VoNR `INVITE` for `call_id`.
    pub fn dial(&mut self, call_id: u32, callee: &str, rtp_port: u16, silent_test: bool) -> Result<(), ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        if ua.reg_state != ImsRegState::Registered {
            return Err(ImsEngineError::NotRegistered);
        }
        let ue_ip = ua.cfg.ue_ip;
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let msg = ua.start_outgoing_invite(call_id, callee, rtp_port);
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        tp.send_to(&msg.encode(), remote).map_err(ImsEngineError::Io)?;

        let mut sess = RtpMediaSession::new(
            ImsCodec::AmrWb,
            PT_AMR_WB,
            PT_DTMF,
            self.spi_c ^ call_id,
            silent_test || self.silent_test_default,
        );
        if let Err(err) = sess.bind_udp_on_ifname(ue_ip, rtp_port, None, ifname) {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: rtp bind_udp_on_ifname non-fatal: {err}"),
            );
        }
        sess.set_audio_hook(self.audio_hook.clone());
        self.rtp_sessions.insert(call_id, sess);
        Ok(())
    }

    /// Sends `200 OK` with SDP answer for an incoming IMS call and activates its RTP session.
    pub fn accept_call(&mut self, call_id: u32, rtp_port: u16, silent_test: bool) -> Result<(), ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let ue_ip = ua.cfg.ue_ip;
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port_c());
        let ok = ua.accept_incoming_call(call_id, rtp_port).map_err(ImsEngineError::Sip)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        tp.send_from_server(&ok.encode(), remote).map_err(ImsEngineError::Io)?;

        let remote_media = ua.dialog(call_id).and_then(|d| d.remote_media.clone());
        let (codec, pt, dtmf_pt) = remote_media
            .as_ref()
            .map(|m| (m.codec, m.codec_pt, m.dtmf_pt.unwrap_or(PT_DTMF)))
            .unwrap_or((ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF));
        let mut sess =
            RtpMediaSession::new(codec, pt, dtmf_pt, self.spi_c ^ call_id, silent_test || self.silent_test_default);
        let rtp_remote = remote_media.as_ref().map(|m| SocketAddr::new(m.remote_ip, m.rtp_port));
        if let Err(err) = sess.bind_udp_on_ifname(ue_ip, rtp_port, rtp_remote, ifname) {
            onebridges::log::log(onebridges::log::Level::Info, &format!("cell: ims: rtp accept bind non-fatal: {err}"));
        }
        sess.set_audio_hook(self.audio_hook.clone());
        self.rtp_sessions.insert(call_id, sess);
        Ok(())
    }

    pub fn hangup(&mut self, call_id: u32) -> Result<(), ImsEngineError> {
        if let Some(sess) = self.rtp_sessions.remove(&call_id) {
            sess.send_rtcp_bye();
        }
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let msg = ua.build_hangup_or_cancel(call_id).map_err(ImsEngineError::Sip)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        tp.send_to(&msg.encode(), remote).map_err(ImsEngineError::Io)
    }

    pub fn set_hold(&mut self, call_id: u32, hold: bool, rtp_port: u16) -> Result<(), ImsEngineError> {
        if let Some(sess) = self.rtp_sessions.get_mut(&call_id) {
            sess.hold = hold;
        }
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let msg = ua.build_hold_reinvite(call_id, hold, rtp_port).map_err(ImsEngineError::Sip)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        tp.send_to(&msg.encode(), remote).map_err(ImsEngineError::Io)
    }

    pub fn set_mute(&mut self, call_id: u32, muted: bool) {
        if let Some(sess) = self.rtp_sessions.get_mut(&call_id) {
            sess.muted = muted;
        }
    }

    pub fn send_dtmf(&mut self, call_id: u32, digit: char) {
        if let Some(sess) = self.rtp_sessions.get_mut(&call_id) {
            let _ = sess.send_dtmf_digit(digit);
        }
    }

    /// Processes a single incoming SIP datagram, updating dialog/RTP state and returning call/SMS events.
    pub fn handle_sip_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Vec<SipCallAction>, Option<SipIncomingEvent>), ImsEngineError> {
        let msg = SipMessage::parse(bytes).ok_or(ImsEngineError::Sip(SipError::InvalidState))?;
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());

        match &msg.start {
            SipStartLine::Response { .. } => {
                let sip_cid = msg.header("Call-ID").unwrap_or("").to_owned();
                let Some(call_id) = ua.find_call_by_sip_id(&sip_cid) else {
                    return Ok((Vec::new(), None));
                };
                let actions = ua.handle_call_response(call_id, &msg).map_err(ImsEngineError::Sip)?;
                for act in &actions {
                    match act {
                        SipCallAction::SendMessage(out_msg) => {
                            if let Some(tp) = self.transport.as_mut() {
                                tp.send_to(&out_msg.encode(), remote).map_err(ImsEngineError::Io)?;
                            }
                        }
                        SipCallAction::StateChanged { call_id, phase, media, .. } => {
                            if matches!(phase, SipCallPhase::Active | SipCallPhase::Holding) {
                                if let Some(m) = media {
                                    if let Some(sess) = self.rtp_sessions.get_mut(call_id) {
                                        sess.codec = m.codec;
                                        sess.payload_type = m.codec_pt;
                                        if let Some(dt) = m.dtmf_pt {
                                            sess.dtmf_pt = dt;
                                        }
                                        sess.remote_addr = Some(SocketAddr::new(m.remote_ip, m.rtp_port));
                                        sess.hold = *phase == SipCallPhase::Holding;
                                    }
                                }
                            } else if matches!(phase, SipCallPhase::Ended | SipCallPhase::Failed) {
                                self.rtp_sessions.remove(call_id);
                            }
                        }
                    }
                }
                Ok((actions, None))
            }
            SipStartLine::Request { .. } => {
                let reply_remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port_c());
                let (replies, ev) = ua.handle_incoming_request(&msg, 40000).map_err(ImsEngineError::Sip)?;
                if let Some(tp) = self.transport.as_mut() {
                    for r in &replies {
                        tp.send_from_server(&r.encode(), reply_remote).map_err(ImsEngineError::Io)?;
                    }
                }
                if let Some(SipIncomingEvent::RemoteEnded { call_id }) = &ev {
                    self.rtp_sessions.remove(call_id);
                }
                Ok((Vec::new(), ev))
            }
        }
    }

    /// Sends a GSM 03.40 SMS TPDU over VoLTE/IMS `SIP MESSAGE` (`application/vnd.3gpp.sms`) per 3GPP TS 24.341.
    ///
    /// Designed so Stage 3 can hook Worker 2C's `sms_bridge` directly into IMS SMS without duplicating SIP/AKA code.
    pub fn send_ims_sms_pdu(
        &mut self,
        smsc: &str,
        rp_mr: u8,
        dest_addr_or_psi: &str,
        tpdu: &[u8],
        timeout: Duration,
    ) -> Result<ImsSmsSendResult, ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        if ua.reg_state != ImsRegState::Registered {
            return Err(ImsEngineError::NotRegistered);
        }
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let rp = encode_rp_data_mo(rp_mr, smsc, tpdu);
        let msg = ua.build_sms_sip_message(dest_addr_or_psi, &rp);
        let expected_cid = msg.header("Call-ID").unwrap_or("").to_owned();
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        tp.send_to(&msg.encode(), remote).map_err(ImsEngineError::Io)?;

        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            let Some((n, _)) = tp.recv_from(&mut buf, timeout).map_err(ImsEngineError::Io)? else {
                return Err(ImsEngineError::Timeout);
            };
            let Some(resp) = SipMessage::parse(&buf[..n]) else {
                continue;
            };
            if let SipStartLine::Response { code, .. } = resp.start {
                if resp.header("Call-ID").unwrap_or("") == expected_cid && (200..700).contains(&code) {
                    return Ok(ImsSmsSendResult { sip_code: code, rp_mr });
                }
            }
        }
        Err(ImsEngineError::Timeout)
    }

    /// Tears down all active RTP sessions and IPsec SAs/policies cleanly.
    pub fn shutdown(&mut self) {
        for (_, sess) in std::mem::take(&mut self.rtp_sessions) {
            sess.send_rtcp_bye();
        }
        if let Some(mut guard) = self.ipsec_guard.take() {
            guard.teardown();
        }
    }
}

impl Drop for ImsEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::RadioClientError;
    use crate::ims::xfrm::{IpsecPolicySpec, IpsecSaSpec};
    use crate::iradio_voice::{base64_encode, SimAuthKeys, SimAuthResult};
    use std::collections::VecDeque;
    use std::net::IpAddr;
    use std::sync::Mutex;

    type SentLog = Arc<Mutex<Vec<(Vec<u8>, SocketAddr)>>>;

    struct MockTransport {
        sent: SentLog,
        rx: VecDeque<(Vec<u8>, SocketAddr)>,
    }

    impl SipTransport for MockTransport {
        fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
            self.sent.lock().unwrap().push((bytes.to_vec(), remote));
            Ok(())
        }
        fn recv_from(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
            let Some((msg, addr)) = self.rx.pop_front() else {
                return Ok(None);
            };
            let n = msg.len().min(buf.len());
            buf[..n].copy_from_slice(&msg[..n]);
            Ok(Some((n, addr)))
        }
    }

    struct MockXfrmBackend(Arc<Mutex<Vec<String>>>);
    impl XfrmBackend for MockXfrmBackend {
        fn add_sa(&self, sa: &IpsecSaSpec) -> Result<(), i32> {
            self.0.lock().unwrap().push(format!("add_sa:{:x}", sa.spi));
            Ok(())
        }
        fn del_sa(&self, _daddr: IpAddr, spi: u32) -> Result<(), i32> {
            self.0.lock().unwrap().push(format!("del_sa:{spi:x}"));
            Ok(())
        }
        fn add_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            self.0.lock().unwrap().push(format!("add_pol:{}", pol.dir));
            Ok(())
        }
        fn del_policy(&self, pol: &IpsecPolicySpec) -> Result<(), i32> {
            self.0.lock().unwrap().push(format!("del_pol:{}", pol.dir));
            Ok(())
        }
    }

    struct TestSim;
    impl SimAkaBackend for TestSim {
        fn resolve_ims_identity(&self, _timeout: Duration) -> Result<IsimIdentity, RadioClientError> {
            unreachable!()
        }
        fn authenticate_aka(
            &self,
            _r: &[u8; 16],
            _a: &[u8; 16],
            _t: Duration,
        ) -> Result<SimAuthResult, RadioClientError> {
            Ok(SimAuthResult::Success(SimAuthKeys {
                res: vec![0x01; 8],
                ck: vec![0x02; 16],
                ik: vec![0x03; 16],
                kc: None,
            }))
        }
    }

    #[test]
    fn full_engine_register_and_sms_over_ims_and_raii_cleanup() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let xfrm_log = Arc::new(Mutex::new(Vec::new()));

        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
        let mut r401 = SipMessage::response(401, "Unauthorized");
        r401.push_header("CSeq", "1 REGISTER");
        r401.push_header(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{}\", algorithm=AKAv1-MD5, qop=\"auth\"",
                base64_encode(&[9u8; 32])
            ),
        );
        r401.push_header(
            "Security-Server",
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=7001;spi-s=7002;port-c=6100;port-s=6101",
        );
        let mut r200 = SipMessage::response(200, "OK");
        r200.push_header("CSeq", "2 REGISTER");
        r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");

        let mut sms_ok = SipMessage::response(202, "Accepted");
        sms_ok.push_header("Call-ID", "oneios-sms-4@[2600:387:1:2::5]");

        let mut rx = VecDeque::new();
        rx.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
        rx.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        rx.push_back((sms_ok.encode(), SocketAddr::new(pcscf, 6101)));

        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv6: vec!["2600:387:1:2::5".parse().unwrap()],
            pcscf_addrs: vec![pcscf],
            ..Default::default()
        };
        let id = IsimIdentity {
            impi: "310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
            impu: vec!["sip:310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into()],
            from_isim: true,
        };

        {
            let mut eng = ImsEngine::new();
            eng.configure(probe, id, Some(Box::new(MockTransport { sent: Arc::clone(&sent), rx }))).unwrap();
            let code = eng
                .register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::clone(&xfrm_log))), Duration::from_secs(1))
                .unwrap();
            assert_eq!(code, 200);
            assert_eq!(eng.reg_state(), ImsRegState::Registered);
            assert_eq!(eng.status_flags(), 0x0f);

            let sms_res = eng.send_ims_sms_pdu("+15550001111", 5, "smsc", &[1, 2, 3], Duration::from_secs(1)).unwrap();
            assert_eq!(sms_res.sip_code, 202);
            assert_eq!(sms_res.rp_mr, 5);
        }

        // Verify XFRM guard removed all 4 policies and 4 SAs on Drop
        let log = xfrm_log.lock().unwrap();
        assert_eq!(log.len(), 16);
        assert!(log[8..].iter().all(|s| s.starts_with("del_")));
    }

    #[test]
    fn dual_udp_sip_transport_and_randomized_ports_spis() {
        let a = ImsEngine::new();
        let b = ImsEngine::new();
        assert!(a.port_c >= 42000 && a.port_s == a.port_c + 1);
        assert!(b.port_c >= 42000 && b.port_s == b.port_c + 1);
        assert!(a.spi_c >= 0x1000_0000 && a.spi_s >= 0x1000_0000 && a.spi_c != a.spi_s);
        assert!((a.port_c, a.spi_c, a.spi_s) != (b.port_c, b.spi_c, b.spi_s));

        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let mut tp = UdpSipTransport::bind_dual(lo, 0, 0, Some("nonexistent_if0")).unwrap();
        let (port_c, port_s) = tp.ports().unwrap();
        let port_s = port_s.expect("server port_s should be bound");
        assert_ne!(port_c, port_s);

        let peer = UdpSocket::bind(SocketAddr::new(lo, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        peer.send_to(b"INVITE sip:ue@ims SIP/2.0\r\n\r\n", SocketAddr::new(lo, port_s)).unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = tp.recv_from(&mut buf, Duration::from_millis(500)).unwrap().unwrap();
        assert_eq!(src, peer_addr);
        assert!(buf[..n].starts_with(b"INVITE "));

        tp.send_from_server(b"SIP/2.0 180 Ringing\r\n\r\n", peer_addr).unwrap();
        let (rn, reply_src) = peer.recv_from(&mut buf).unwrap();
        assert!(buf[..rn].starts_with(b"SIP/2.0 180"));
        assert_eq!(reply_src.port(), port_s);
    }
}
