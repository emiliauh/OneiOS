// SPDX-License-Identifier: MIT
//! Pure-Rust VoLTE / VoNR IMS stack (`probe`, `aka`, `xfrm`, `sip`, `rtp`) and [`ImsEngine`] coordinator.

pub mod aka;
pub mod codec;
pub mod probe;
pub mod rtp;
pub mod sip;
pub mod xfrm;

use self::aka::SecurityAgreement;
use self::probe::ImsProbeResult;
use self::rtp::{RtpAudioHook, RtpMediaSession, PT_AMR_WB, PT_DTMF};
use self::sip::{
    encode_rp_data_mo, ImsCodec, ImsRegState, RegisterStep, SipCallAction, SipCallPhase, SipError, SipIncomingEvent,
    SipMessage, SipStartLine, SipTransportKind, SipUa, SipUaConfig,
};
use self::xfrm::{ImsIpsecGuard, NetlinkXfrmClient, XfrmBackend};
use crate::iradio::RadioTech;
use crate::iradio_voice::{IsimIdentity, SimAkaBackend};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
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

/// Binds raw socket `fd` to network interface `ifname` (`SO_BINDTODEVICE` on Linux/Android) with non-fatal warning on `EPERM`.
pub(crate) fn bind_fd_to_device(fd: std::os::fd::RawFd, ifname: &str) {
    if ifname.is_empty() {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(c_if) = std::ffi::CString::new(ifname) else {
            return;
        };
        // SAFETY: `fd` is an open socket descriptor and `c_if` stays alive through `setsockopt`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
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
    let _ = fd;
}

/// Binds `sock` to network interface `ifname` (`SO_BINDTODEVICE` on Linux/Android) with non-fatal warning on `EPERM`.
pub(crate) fn bind_socket_to_device(sock: &UdpSocket, ifname: &str) {
    use std::os::fd::AsRawFd;
    bind_fd_to_device(sock.as_raw_fd(), ifname);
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

/// Abstract SIP packet transport (implemented over UDP/TCP sockets on Linux/Android and mockable in unit tests).
pub trait SipTransport: Send + Sync {
    fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String>;
    fn send_from_server(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.send_to(bytes, remote)
    }
    fn supports_tcp(&self) -> bool {
        false
    }
    fn send_tcp(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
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
        self.recv_from_nonblocking_or_poll(buf, timeout)
    }
}

impl UdpSipTransport {
    fn try_drain_nonblocking(&self, buf: &mut [u8]) -> Result<Option<(usize, SocketAddr)>, String> {
        if let Some(s) = &self.sock_s {
            if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                return Ok(Some(pkt));
            }
        }
        try_recv_nonblocking(&self.sock_c, buf)
    }

    fn recv_from_nonblocking_or_poll(
        &self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<Option<(usize, SocketAddr)>, String> {
        use std::os::fd::AsRawFd;
        if let Some(pkt) = self.try_drain_nonblocking(buf)? {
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

const TCP_SIP_BUF_CAP: usize = 32 * 1024;
const TCP_SIP_MAX_BODY: usize = 65536;

fn to_sockaddr_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: `sockaddr_storage` is plain zero-initializable C struct.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `ss` has sufficient size and alignment for `sockaddr_in`.
            let sin = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as _;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) };
            (ss, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            // SAFETY: `ss` has sufficient size and alignment for `sockaddr_in6`.
            let sin6 = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as _;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };
            sin6.sin6_scope_id = v6.scope_id();
            (ss, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

fn find_sip_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((p, 4));
    }
    if let Some(p) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((p, 2));
    }
    None
}

fn parse_sip_content_length(hdr_bytes: &[u8]) -> Option<usize> {
    let hdr_str = std::str::from_utf8(hdr_bytes).ok()?;
    for line in hdr_str.split('\n').map(|l| l.trim_end_matches('\r')) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("Content-Length") || kt.eq_ignore_ascii_case("l") {
                return v.trim().parse::<usize>().ok();
            }
        }
    }
    Some(0)
}

/// Non-blocking TCP SIP transport with `SO_BINDTODEVICE`, `Content-Length` stream framing, and >= 16 KiB rx buffer.
pub struct TcpSipTransport {
    stream: TcpStream,
    pub peer: SocketAddr,
    rx_buf: Vec<u8>,
}

impl TcpSipTransport {
    pub fn from_stream(stream: TcpStream, peer: SocketAddr) -> std::io::Result<Self> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        Ok(Self { stream, peer, rx_buf: Vec::with_capacity(TCP_SIP_BUF_CAP) })
    }

    /// Connects to `remote` bound to `local_ip:local_port` (falling back to ephemeral port on `EADDRINUSE`) and `ifname`.
    pub fn connect_bound(
        local_ip: IpAddr,
        local_port: u16,
        remote: SocketAddr,
        ifname: Option<&str>,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fam = if remote.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
        // SAFETY: opens an AF_INET/AF_INET6 stream socket, sets FD_CLOEXEC/SO_REUSEADDR, binds, and connects.
        let fd = unsafe { libc::socket(fam, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is an open socket owned here until wrapped in `OwnedFd`/`TcpStream`.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if let Some(ifn) = ifname {
            bind_fd_to_device(fd, ifn);
        }
        let (local_ss, local_len) = to_sockaddr_storage(SocketAddr::new(local_ip, local_port));
        // SAFETY: `local_ss` is a valid initialized sockaddr of length `local_len`.
        let bind_rc = unsafe { libc::bind(fd, (&local_ss as *const libc::sockaddr_storage).cast(), local_len) };
        if bind_rc != 0 && local_port != 0 {
            let (ephem_ss, ephem_len) = to_sockaddr_storage(SocketAddr::new(local_ip, 0));
            // SAFETY: fallback bind to ephemeral local port on the same interface IP.
            if unsafe { libc::bind(fd, (&ephem_ss as *const libc::sockaddr_storage).cast(), ephem_len) } != 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `fd` has not been wrapped in `TcpStream` yet.
                unsafe { libc::close(fd) };
                return Err(err);
            }
        }
        // SAFETY: `fd` is an open, valid TCP socket descriptor transferred to `TcpStream`.
        let stream = unsafe { TcpStream::from_raw_fd(fd) };
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);

        let (peer_ss, peer_len) = to_sockaddr_storage(remote);
        use std::os::fd::AsRawFd;
        // SAFETY: `peer_ss` is a valid sockaddr for `remote`.
        let conn_rc =
            unsafe { libc::connect(stream.as_raw_fd(), (&peer_ss as *const libc::sockaddr_storage).cast(), peer_len) };
        if conn_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(err);
            }
            let timeout_ms = timeout.as_millis().min(i32::MAX as u128).max(1) as i32;
            let mut pfd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: valid `pollfd` for open socket `stream`.
            let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if prc <= 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp connect timeout"));
            }
            let mut so_err: libc::c_int = 0;
            let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: reads `SO_ERROR` integer from `stream`.
            let grc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut so_err as *mut libc::c_int).cast(),
                    &mut so_len,
                )
            };
            if grc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if so_err != 0 {
                return Err(std::io::Error::from_raw_os_error(so_err));
            }
        }
        Ok(Self { stream, peer: remote, rx_buf: Vec::with_capacity(TCP_SIP_BUF_CAP) })
    }

    fn try_extract_buffered(&mut self, out_buf: &mut [u8]) -> Result<Option<(usize, SocketAddr)>, String> {
        while self.rx_buf.starts_with(b"\r\n") {
            self.rx_buf.drain(..2);
        }
        while self.rx_buf.starts_with(b"\n") {
            self.rx_buf.drain(..1);
        }
        let Some((hdr_end, sep_len)) = find_sip_header_end(&self.rx_buf) else {
            return Ok(None);
        };
        let Some(cl) = parse_sip_content_length(&self.rx_buf[..hdr_end]) else {
            self.rx_buf.clear();
            return Err("invalid SIP Content-Length".into());
        };
        if cl > TCP_SIP_MAX_BODY {
            self.rx_buf.clear();
            return Err("SIP Content-Length exceeds 64 KiB".into());
        }
        let total = hdr_end + sep_len + cl;
        if self.rx_buf.len() < total {
            return Ok(None);
        }
        let copy_n = total.min(out_buf.len());
        out_buf[..copy_n].copy_from_slice(&self.rx_buf[..copy_n]);
        self.rx_buf.drain(..total);
        Ok(Some((copy_n, self.peer)))
    }

    fn read_nonblocking_into_buf(&mut self) -> Result<bool, String> {
        let mut tmp = [0u8; 16384];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => return Err("tcp peer closed".into()),
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    if self.rx_buf.len() >= TCP_SIP_BUF_CAP * 2 {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(true)
    }
}

impl SipTransport for TcpSipTransport {
    fn send_to(&mut self, bytes: &[u8], _remote: SocketAddr) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        let mut off = 0usize;
        let deadline = Instant::now() + Duration::from_secs(2);
        while off < bytes.len() {
            match self.stream.write(&bytes[off..]) {
                Ok(0) => return Err("tcp write eof".into()),
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        return Err("tcp write timeout".into());
                    };
                    let mut pfd = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    // SAFETY: valid `pollfd` for open socket `self.stream`.
                    let rc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().clamp(1, 2000) as i32) };
                    if rc <= 0 {
                        return Err("tcp write poll timeout".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    fn supports_tcp(&self) -> bool {
        true
    }

    fn recv_from(&mut self, buf: &mut [u8], timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
        use std::os::fd::AsRawFd;
        if let Some(pkt) = self.try_extract_buffered(buf)? {
            return Ok(Some(pkt));
        }
        self.read_nonblocking_into_buf()?;
        if let Some(pkt) = self.try_extract_buffered(buf)? {
            return Ok(Some(pkt));
        }
        let deadline = Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let timeout_ms = rem.as_millis().min(i32::MAX as u128).max(1) as i32;
            let mut pfd = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid `pollfd` for open socket `self.stream`.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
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
            self.read_nonblocking_into_buf()?;
            if let Some(pkt) = self.try_extract_buffered(buf)? {
                return Ok(Some(pkt));
            }
        }
    }
}

/// Combined live SIP transport using `UdpSipTransport` (ports `c`/`s`) plus lazy `TcpSipTransport` for >1200 B messages.
pub struct LiveSipTransport {
    udp: UdpSipTransport,
    tcp: Option<TcpSipTransport>,
    local_ip: IpAddr,
    port_c: u16,
    ifname: Option<String>,
}

impl LiveSipTransport {
    pub fn bind(local_ip: IpAddr, port_c: u16, port_s: u16, ifname: Option<&str>) -> std::io::Result<Self> {
        let udp = UdpSipTransport::bind_dual(local_ip, port_c, port_s, ifname)?;
        Ok(Self { udp, tcp: None, local_ip, port_c, ifname: ifname.map(str::to_owned) })
    }
}

impl SipTransport for LiveSipTransport {
    fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.udp.send_to(bytes, remote)
    }

    fn send_from_server(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.udp.send_from_server(bytes, remote)
    }

    fn supports_tcp(&self) -> bool {
        true
    }

    fn send_tcp(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        let need_connect = self.tcp.as_ref().is_none_or(|t| t.peer != remote);
        if need_connect {
            let conn = TcpSipTransport::connect_bound(
                self.local_ip,
                self.port_c,
                remote,
                self.ifname.as_deref(),
                Duration::from_secs(2),
            )
            .map_err(|e| e.to_string())?;
            self.tcp = Some(conn);
        }
        let Some(tcp) = self.tcp.as_mut() else {
            return Err("missing tcp stream".into());
        };
        if let Err(e) = tcp.send_to(bytes, remote) {
            self.tcp = None;
            return Err(e);
        }
        Ok(())
    }

    fn recv_from(&mut self, buf: &mut [u8], timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
        use std::os::fd::AsRawFd;
        if let Some(tcp) = self.tcp.as_mut() {
            match tcp.try_extract_buffered(buf) {
                Ok(Some(pkt)) => return Ok(Some(pkt)),
                Ok(None) => match tcp.read_nonblocking_into_buf().and_then(|_| tcp.try_extract_buffered(buf)) {
                    Ok(Some(pkt)) => return Ok(Some(pkt)),
                    Ok(None) => {}
                    Err(_) => self.tcp = None,
                },
                Err(_) => self.tcp = None,
            }
        }
        if let Some(pkt) = self.udp.try_drain_nonblocking(buf)? {
            return Ok(Some(pkt));
        }

        let deadline = Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let timeout_ms = rem.as_millis().min(i32::MAX as u128).max(1) as i32;
            let mut fds = [
                libc::pollfd { fd: self.udp.sock_c.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd {
                    fd: self.udp.sock_s.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.tcp.as_ref().map_or(-1, |t| t.stream.as_raw_fd()),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds: libc::nfds_t = 3;
            // SAFETY: `fds` contains valid `pollfd` entries (unused entries have fd == -1 which poll ignores).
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
            if (fds[2].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Some(tcp) = self.tcp.as_mut() {
                    match tcp.read_nonblocking_into_buf().and_then(|_| tcp.try_extract_buffered(buf)) {
                        Ok(Some(pkt)) => return Ok(Some(pkt)),
                        Ok(None) => {}
                        Err(_) => self.tcp = None,
                    }
                }
            }
            if let Some(s) = &self.udp.sock_s {
                if (fds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                    if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                        return Ok(Some(pkt));
                    }
                }
            }
            if (fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Some(pkt) = try_recv_nonblocking(&self.udp.sock_c, buf)? {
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

#[derive(Clone, Debug)]
struct PendingInviteTx {
    msg: SipMessage,
    remote: SocketAddr,
    via_tcp: bool,
    started_at: Instant,
    next_retransmit_at: Instant,
    interval: Duration,
    got_provisional: bool,
}

fn log_sip_summary(dir: &str, msg: &SipMessage, local_call_id: Option<u32>, via: &str, bytes: usize) {
    let cseq = msg.header("CSeq").unwrap_or("-");
    let call_tag = match local_call_id {
        Some(id) => format!("{id}"),
        None => "-".to_owned(),
    };
    match &msg.start {
        SipStartLine::Request { method, .. } => {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: sip {dir} method={method} cseq=\"{cseq}\" call={call_tag} via={via} bytes={bytes}"
                ),
            );
        }
        SipStartLine::Response { code, .. } => {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: sip {dir} code={code} cseq=\"{cseq}\" call={call_tag} via={via} bytes={bytes}"),
            );
        }
    }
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
    pub active_rat: RadioTech,
    pub invite_timeout: Duration,
    pub port_c: u16,
    pub port_s: u16,
    pub spi_c: u32,
    pub spi_s: u32,
    pending_invites: BTreeMap<u32, PendingInviteTx>,
    pub last_registered_at: Option<Instant>,
    pub reg_status_dirty: bool,
    refresh_in_flight: bool,
    active_sec: Option<SecurityAgreement>,
    sim_aka: Option<Arc<dyn SimAkaBackend>>,
}

impl fmt::Debug for ImsEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImsEngine")
            .field("reg_state", &self.reg_state())
            .field("last_sip_code", &self.last_reg_code())
            .field("ipsec_ready", &self.ipsec_guard.is_some())
            .field("active_rtp_sessions", &self.rtp_sessions.len())
            .field("silent_test_default", &self.silent_test_default)
            .field("active_rat", &self.active_rat)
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
            active_rat: RadioTech::Lte,
            invite_timeout: Duration::from_secs(16),
            port_c,
            port_s,
            spi_c,
            spi_s,
            pending_invites: BTreeMap::new(),
            last_registered_at: None,
            reg_status_dirty: false,
            refresh_in_flight: false,
            active_sec: None,
            sim_aka: None,
        }
    }

    pub fn set_sim_aka(&mut self, sim_aka: Option<Arc<dyn SimAkaBackend>>) {
        self.sim_aka = sim_aka;
    }

    pub fn set_active_rat(&mut self, rat: RadioTech) {
        self.active_rat = rat;
        if let Some(ua) = &mut self.ua {
            ua.set_active_rat(rat);
        }
    }

    pub fn take_reg_status_dirty(&mut self) -> bool {
        let d = self.reg_status_dirty;
        self.reg_status_dirty = false;
        d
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
        let mut ua = SipUa::new(cfg);
        ua.set_active_rat(self.active_rat);
        self.ua = Some(ua);
        self.transport = transport;
        self.pending_invites.clear();
        self.last_registered_at = None;
        self.refresh_in_flight = false;
        self.active_sec = None;
        Ok(())
    }

    fn send_sip_msg(
        tp: &mut dyn SipTransport,
        msg: &mut SipMessage,
        remote: SocketAddr,
        local_call_id: Option<u32>,
        force_tcp: bool,
    ) -> Result<bool, ImsEngineError> {
        let udp_bytes = msg.encode();
        let is_register = matches!(&msg.start, SipStartLine::Request { method, .. } if method == "REGISTER");
        if (force_tcp || (!is_register && udp_bytes.len() > 1200)) && tp.supports_tcp() {
            msg.set_top_via_transport(SipTransportKind::Tcp);
            let tcp_bytes = msg.encode();
            match tp.send_tcp(&tcp_bytes, remote) {
                Ok(()) => {
                    log_sip_summary("tx", msg, local_call_id, "TCP", tcp_bytes.len());
                    return Ok(true);
                }
                Err(e) => {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: ims: tcp send failed ({e}), falling back to UDP"),
                    );
                    msg.set_top_via_transport(SipTransportKind::Udp);
                }
            }
        }
        tp.send_to(&udp_bytes, remote).map_err(ImsEngineError::Io)?;
        log_sip_summary("tx", msg, local_call_id, "UDP", udp_bytes.len());
        Ok(false)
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

        let mut init_msg = ua.build_initial_register();
        Self::send_sip_msg(&mut **tp, &mut init_msg, current_remote, None, false)?;

        let mut buf = [0u8; 16384];
        for _step in 0..8 {
            let Some((n, _src)) = tp.recv_from(&mut buf, timeout).map_err(ImsEngineError::Io)? else {
                return Err(ImsEngineError::Timeout);
            };
            let Some(resp) = SipMessage::parse(&buf[..n]) else {
                continue;
            };
            log_sip_summary("rx", &resp, None, "REG", n);
            match ua.handle_register_response(&resp, sim_aka, timeout).map_err(ImsEngineError::Sip)? {
                RegisterStep::Provisional { .. } => {}
                RegisterStep::SendAuthRetry { mut register_msg } => {
                    Self::send_sip_msg(&mut **tp, &mut register_msg, current_remote, None, false)?;
                }
                RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, mut register_msg } => {
                    self.ipsec_guard = None;
                    let guard = ImsIpsecGuard::install(xfrm_factory(), &bundle).map_err(ImsEngineError::Xfrm)?;
                    self.ipsec_guard = Some(guard);
                    self.active_sec = ua.negotiated_sec.clone();
                    current_remote = SocketAddr::new(ua.cfg.pcscf_ip, pcscf_port_s);
                    Self::send_sip_msg(&mut **tp, &mut register_msg, current_remote, None, false)?;
                }
                RegisterStep::Registered { sip_code } => {
                    self.last_registered_at = Some(Instant::now());
                    self.refresh_in_flight = false;
                    self.reg_status_dirty = true;
                    return Ok(sip_code);
                }
                RegisterStep::Failed { sip_code } => {
                    self.refresh_in_flight = false;
                    self.reg_status_dirty = true;
                    return Ok(sip_code);
                }
            }
        }
        Err(ImsEngineError::Timeout)
    }

    pub fn register_live(&mut self, sim_aka: &dyn SimAkaBackend, timeout: Duration) -> Result<i32, ImsEngineError> {
        if self.transport.is_none() {
            let ue_ip = self.ua.as_ref().ok_or(ImsEngineError::NoPdnOrPcscf)?.cfg.ue_ip;
            let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
            let tp = LiveSipTransport::bind(ue_ip, self.port_c, self.port_s, ifname)
                .map_err(|e| ImsEngineError::Io(e.to_string()))?;
            self.transport = Some(Box::new(tp));
        }
        self.register(sim_aka, &|| Box::new(NetlinkXfrmClient::new()), timeout)
    }

    /// Sends a periodic re-`REGISTER` at ~50% of the negotiated TTL when due.
    pub fn maybe_refresh_register(&mut self, now: Instant) -> Result<bool, ImsEngineError> {
        let Some(ua) = self.ua.as_mut() else {
            return Ok(false);
        };
        if ua.reg_state != ImsRegState::Registered || self.refresh_in_flight {
            return Ok(false);
        }
        let Some(last) = self.last_registered_at else {
            return Ok(false);
        };
        let half_ttl = Duration::from_secs((ua.reg_expires_secs / 2).max(30));
        if now.duration_since(last) < half_ttl {
            return Ok(false);
        }
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.build_refresh_register();
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, None, force_tcp)?;
        self.refresh_in_flight = true;
        Ok(true)
    }

    /// Sends an outgoing VoLTE/VoNR `INVITE` for `call_id` and arms RFC 3261 Timer A/B retransmission.
    pub fn dial(&mut self, call_id: u32, callee: &str, rtp_port: u16, silent_test: bool) -> Result<(), ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        if ua.reg_state != ImsRegState::Registered {
            return Err(ImsEngineError::NotRegistered);
        }
        let ue_ip = ua.cfg.ue_ip;
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.start_outgoing_invite(call_id, callee, rtp_port);
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let via_tcp = Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp)?;

        let now = Instant::now();
        let initial_t1 = Duration::from_millis(500);
        self.pending_invites.insert(
            call_id,
            PendingInviteTx {
                msg,
                remote,
                via_tcp,
                started_at: now,
                next_retransmit_at: now + initial_t1,
                interval: initial_t1,
                got_provisional: false,
            },
        );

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

    /// Drives RFC 3261 Timer A (`500ms -> 1s -> 2s -> 4s`) retransmits and Timer B timeout (`OB_CELL_CALL_FAILED`).
    pub fn tick_timers(&mut self, now: Instant) -> Vec<SipCallAction> {
        let mut actions = Vec::new();
        let mut expired = Vec::new();
        for (&call_id, tx) in &mut self.pending_invites {
            if tx.got_provisional {
                continue;
            }
            if now.duration_since(tx.started_at) >= self.invite_timeout {
                expired.push(call_id);
                continue;
            }
            if !tx.via_tcp && now >= tx.next_retransmit_at {
                if let Some(tp) = self.transport.as_mut() {
                    let bytes = tx.msg.encode();
                    match tp.send_to(&bytes, tx.remote) {
                        Ok(()) => log_sip_summary("tx-retrans", &tx.msg, Some(call_id), "UDP", bytes.len()),
                        Err(e) => onebridges::log::log(
                            onebridges::log::Level::Info,
                            &format!("cell: ims: sip retransmit error call={call_id}: {e}"),
                        ),
                    }
                }
                tx.interval = (tx.interval * 2).min(Duration::from_secs(4));
                tx.next_retransmit_at = now + tx.interval;
            }
        }
        for call_id in expired {
            self.pending_invites.remove(&call_id);
            self.rtp_sessions.remove(&call_id);
            if let Some(ua) = &mut self.ua {
                if let Some(act) = ua.mark_call_failed(call_id, 408) {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: ims: INVITE Timer B timeout call={call_id} sip=408"),
                    );
                    actions.push(act);
                }
            }
        }
        actions
    }

    /// Sends `200 OK` with SDP answer for an incoming IMS call and activates its RTP session.
    pub fn accept_call(&mut self, call_id: u32, rtp_port: u16, silent_test: bool) -> Result<(), ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let ue_ip = ua.cfg.ue_ip;
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port_c());
        let ok = ua.accept_incoming_call(call_id, rtp_port).map_err(ImsEngineError::Sip)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let raw = ok.encode();
        tp.send_from_server(&raw, remote).map_err(ImsEngineError::Io)?;
        log_sip_summary("tx", &ok, Some(call_id), "SRV", raw.len());

        let remote_media = ua.dialog(call_id).and_then(|d| d.remote_media.clone());
        let (codec, pt, dtmf_pt, octet_aligned) = remote_media
            .as_ref()
            .map(|m| (m.codec, m.codec_pt, m.dtmf_pt.unwrap_or(PT_DTMF), m.amr_octet_aligned))
            .unwrap_or((ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, false));
        let mut sess =
            RtpMediaSession::new(codec, pt, dtmf_pt, self.spi_c ^ call_id, silent_test || self.silent_test_default);
        sess.amr_octet_aligned = octet_aligned;
        let rtp_remote = remote_media.as_ref().map(|m| SocketAddr::new(m.remote_ip, m.rtp_port));
        if let Err(err) = sess.bind_udp_on_ifname(ue_ip, rtp_port, rtp_remote, ifname) {
            onebridges::log::log(onebridges::log::Level::Info, &format!("cell: ims: rtp accept bind non-fatal: {err}"));
        }
        sess.set_audio_hook(self.audio_hook.clone());
        self.rtp_sessions.insert(call_id, sess);
        Ok(())
    }

    pub fn hangup(&mut self, call_id: u32) -> Result<(), ImsEngineError> {
        self.pending_invites.remove(&call_id);
        if let Some(sess) = self.rtp_sessions.remove(&call_id) {
            sess.send_rtcp_bye();
        }
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.build_hangup_or_cancel(call_id).map_err(ImsEngineError::Sip)?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp).map(|_| ())
    }

    pub fn set_hold(&mut self, call_id: u32, hold: bool, rtp_port: u16) -> Result<(), ImsEngineError> {
        if let Some(sess) = self.rtp_sessions.get_mut(&call_id) {
            sess.hold = hold;
        }
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.build_hold_reinvite(call_id, hold, rtp_port).map_err(ImsEngineError::Sip)?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp).map(|_| ())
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

    /// Processes a single incoming SIP datagram/frame, updating dialog/RTP/registration state and returning call/SMS events.
    pub fn handle_sip_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Vec<SipCallAction>, Option<SipIncomingEvent>), ImsEngineError> {
        let Some(msg) = SipMessage::parse(bytes) else {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: sip rx parse failed bytes={}", bytes.len()),
            );
            return Err(ImsEngineError::Sip(SipError::InvalidState));
        };
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());

        match &msg.start {
            SipStartLine::Response { code, .. } => {
                let sip_cid = msg.header("Call-ID").unwrap_or("").to_owned();
                if sip_cid == ua.reg_call_id() || msg.cseq().is_some_and(|(_, m)| m == "REGISTER") {
                    log_sip_summary("rx", &msg, None, "REG", bytes.len());
                    let Some(sim_aka) = self.sim_aka.as_deref() else {
                        self.refresh_in_flight = false;
                        return Ok((Vec::new(), None));
                    };
                    match ua
                        .handle_register_response(&msg, sim_aka, Duration::from_secs(3))
                        .map_err(ImsEngineError::Sip)?
                    {
                        RegisterStep::Provisional { .. } => {}
                        RegisterStep::SendAuthRetry { mut register_msg } => {
                            if let Some(tp) = self.transport.as_mut() {
                                Self::send_sip_msg(&mut **tp, &mut register_msg, remote, None, false)?;
                            }
                        }
                        RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, mut register_msg } => {
                            let sec_changed = self.active_sec.as_ref() != ua.negotiated_sec.as_ref();
                            if sec_changed || self.ipsec_guard.is_none() {
                                self.ipsec_guard = None;
                                let guard = ImsIpsecGuard::install(Box::new(NetlinkXfrmClient::new()), &bundle)
                                    .map_err(ImsEngineError::Xfrm)?;
                                self.ipsec_guard = Some(guard);
                                self.active_sec = ua.negotiated_sec.clone();
                            }
                            let reg_remote = SocketAddr::new(ua.cfg.pcscf_ip, pcscf_port_s);
                            if let Some(tp) = self.transport.as_mut() {
                                Self::send_sip_msg(&mut **tp, &mut register_msg, reg_remote, None, false)?;
                            }
                        }
                        RegisterStep::Registered { .. } => {
                            self.last_registered_at = Some(Instant::now());
                            self.refresh_in_flight = false;
                            self.reg_status_dirty = true;
                        }
                        RegisterStep::Failed { .. } => {
                            self.refresh_in_flight = false;
                            self.reg_status_dirty = true;
                        }
                    }
                    return Ok((Vec::new(), None));
                }

                let Some(call_id) = ua.find_call_by_sip_id(&sip_cid) else {
                    log_sip_summary("rx", &msg, None, "UNK", bytes.len());
                    return Ok((Vec::new(), None));
                };
                log_sip_summary("rx", &msg, Some(call_id), "DLG", bytes.len());
                if msg.cseq().is_some_and(|(_, m)| m == "INVITE") {
                    if (100..200).contains(code) {
                        if let Some(tx) = self.pending_invites.get_mut(&call_id) {
                            tx.got_provisional = true;
                        }
                    } else if *code >= 200 {
                        self.pending_invites.remove(&call_id);
                    }
                }
                let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
                let actions = ua.handle_call_response(call_id, &msg).map_err(ImsEngineError::Sip)?;
                for act in &actions {
                    match act {
                        SipCallAction::SendMessage(out_msg) => {
                            if let Some(tp) = self.transport.as_mut() {
                                let mut cloned = out_msg.clone();
                                Self::send_sip_msg(&mut **tp, &mut cloned, remote, Some(call_id), force_tcp)?;
                            }
                        }
                        SipCallAction::StateChanged { call_id, phase, media, .. } => {
                            if matches!(phase, SipCallPhase::Alerting | SipCallPhase::Active | SipCallPhase::Holding) {
                                if let Some(m) = media {
                                    if let Some(sess) = self.rtp_sessions.get_mut(call_id) {
                                        sess.codec = m.codec;
                                        sess.payload_type = m.codec_pt;
                                        sess.amr_octet_aligned = m.amr_octet_aligned;
                                        if let Some(dt) = m.dtmf_pt {
                                            sess.dtmf_pt = dt;
                                        }
                                        sess.remote_addr = Some(SocketAddr::new(m.remote_ip, m.rtp_port));
                                        sess.hold = *phase == SipCallPhase::Holding;
                                    }
                                }
                            } else if matches!(phase, SipCallPhase::Ended | SipCallPhase::Failed) {
                                self.pending_invites.remove(call_id);
                                self.rtp_sessions.remove(call_id);
                            }
                        }
                    }
                }
                Ok((actions, None))
            }
            SipStartLine::Request { .. } => {
                log_sip_summary("rx", &msg, None, "REQ", bytes.len());
                let reply_remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port_c());
                let (replies, ev) = ua.handle_incoming_request(&msg, 40000).map_err(ImsEngineError::Sip)?;
                if let Some(tp) = self.transport.as_mut() {
                    for r in &replies {
                        let raw = r.encode();
                        tp.send_from_server(&raw, reply_remote).map_err(ImsEngineError::Io)?;
                        log_sip_summary("tx", r, None, "SRV", raw.len());
                    }
                }
                if let Some(SipIncomingEvent::RemoteEnded { call_id }) = &ev {
                    self.pending_invites.remove(call_id);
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
        let mut msg = ua.build_sms_sip_message(dest_addr_or_psi, &rp);
        let expected_cid = msg.header("Call-ID").unwrap_or("").to_owned();
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, None, force_tcp)?;

        let mut buf = [0u8; 16384];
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
        self.pending_invites.clear();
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

    #[test]
    fn tcp_sip_framing_handles_split_and_coalesced_messages() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();

        let mut tp = TcpSipTransport::from_stream(client_stream, addr).unwrap();

        let mut m1 = SipMessage::response(183, "Session Progress");
        m1.push_header("CSeq", "1 INVITE");
        m1.body = b"v=0\r\ns=One\r\n".to_vec();
        let mut m2 = SipMessage::response(200, "OK");
        m2.push_header("CSeq", "1 INVITE");
        m2.body = b"v=0\r\ns=Two\r\n".to_vec();
        let b1 = m1.encode();
        let b2 = m2.encode();

        // Send first half of m1, then rest of m1 coalesced with m2.
        let split = b1.len() / 2;
        server_stream.write_all(&b1[..split]).unwrap();
        server_stream.flush().unwrap();
        let mut buf = [0u8; 4096];
        assert!(tp.recv_from(&mut buf, Duration::from_millis(20)).unwrap().is_none());

        let mut tail = Vec::new();
        tail.extend_from_slice(&b1[split..]);
        tail.extend_from_slice(&b2);
        server_stream.write_all(&tail).unwrap();
        server_stream.flush().unwrap();

        let (n1, _) = tp.recv_from(&mut buf, Duration::from_millis(500)).unwrap().unwrap();
        let p1 = SipMessage::parse(&buf[..n1]).unwrap();
        assert!(matches!(p1.start, SipStartLine::Response { code: 183, .. }));
        assert_eq!(p1.body, b"v=0\r\ns=One\r\n");

        let (n2, _) = tp.recv_from(&mut buf, Duration::from_millis(500)).unwrap().unwrap();
        let p2 = SipMessage::parse(&buf[..n2]).unwrap();
        assert!(matches!(p2.start, SipStartLine::Response { code: 200, .. }));
        assert_eq!(p2.body, b"v=0\r\ns=Two\r\n");
    }

    struct HybridMockTransport {
        udp_sent: SentLog,
        tcp_sent: SentLog,
        fail_tcp: bool,
        rx: VecDeque<(Vec<u8>, SocketAddr)>,
    }

    impl SipTransport for HybridMockTransport {
        fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
            self.udp_sent.lock().unwrap().push((bytes.to_vec(), remote));
            Ok(())
        }
        fn supports_tcp(&self) -> bool {
            true
        }
        fn send_tcp(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
            if self.fail_tcp {
                return Err("tcp connect refused".into());
            }
            self.tcp_sent.lock().unwrap().push((bytes.to_vec(), remote));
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

    #[test]
    fn large_invite_uses_tcp_and_falls_back_to_udp_plus_timer_ab_and_refresh() {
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
        r200.push_header("Expires", "120");

        let mut rx = VecDeque::new();
        rx.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
        rx.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));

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

        // 1. Auto-TCP for >1200 B INVITE
        let udp_sent = Arc::new(Mutex::new(Vec::new()));
        let tcp_sent = Arc::new(Mutex::new(Vec::new()));
        let mut eng = ImsEngine::new();
        eng.configure(
            probe.clone(),
            id.clone(),
            Some(Box::new(HybridMockTransport {
                udp_sent: Arc::clone(&udp_sent),
                tcp_sent: Arc::clone(&tcp_sent),
                fail_tcp: false,
                rx,
            })),
        )
        .unwrap();
        eng.register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::default())), Duration::from_secs(1)).unwrap();
        eng.dial(1, "611", 40000, true).unwrap();
        assert_eq!(tcp_sent.lock().unwrap().len(), 1, "large INVITE (>1200 B) should use TCP");
        let inv_tcp = SipMessage::parse(&tcp_sent.lock().unwrap()[0].0).unwrap();
        assert!(inv_tcp.header("Via").unwrap().starts_with("SIP/2.0/TCP "));

        // Periodic re-REGISTER due at 50% TTL (60s for Expires: 120)
        let reg_at = eng.last_registered_at.unwrap();
        assert!(!eng.maybe_refresh_register(reg_at + Duration::from_secs(59)).unwrap());
        assert!(eng.maybe_refresh_register(reg_at + Duration::from_secs(60)).unwrap());

        // 2. TCP connect failure falls back to UDP and triggers Timer A/B retransmit + 408 timeout
        let mut rx2 = VecDeque::new();
        rx2.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
        rx2.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        let udp2 = Arc::new(Mutex::new(Vec::new()));
        let tcp2 = Arc::new(Mutex::new(Vec::new()));
        let mut eng2 = ImsEngine::new();
        eng2.invite_timeout = Duration::from_secs(8);
        eng2.configure(
            probe,
            id,
            Some(Box::new(HybridMockTransport {
                udp_sent: Arc::clone(&udp2),
                tcp_sent: Arc::clone(&tcp2),
                fail_tcp: true,
                rx: rx2,
            })),
        )
        .unwrap();
        eng2.register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::default())), Duration::from_secs(1)).unwrap();
        let pre_dial_udp = udp2.lock().unwrap().len();
        eng2.dial(9, "611", 40000, true).unwrap();
        assert_eq!(udp2.lock().unwrap().len(), pre_dial_udp + 1, "TCP failure must fall back to UDP");
        let inv_udp = SipMessage::parse(&udp2.lock().unwrap()[pre_dial_udp].0).unwrap();
        assert!(inv_udp.header("Via").unwrap().starts_with("SIP/2.0/UDP "));

        let t0 = Instant::now();
        assert!(eng2.tick_timers(t0 + Duration::from_millis(600)).is_empty());
        assert_eq!(udp2.lock().unwrap().len(), pre_dial_udp + 2, "Timer A at 500ms");
        assert!(eng2.tick_timers(t0 + Duration::from_millis(1600)).is_empty());
        assert_eq!(udp2.lock().unwrap().len(), pre_dial_udp + 3, "Timer A at +1s");
        let expired = eng2.tick_timers(t0 + Duration::from_secs(9));
        assert_eq!(
            expired,
            vec![SipCallAction::StateChanged { call_id: 9, phase: SipCallPhase::Failed, sip_code: 408, media: None }]
        );
    }
}
