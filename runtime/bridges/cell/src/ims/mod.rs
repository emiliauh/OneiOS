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
use crate::iradio::{zeroize_string, RadioTech};
use crate::iradio_voice::{IsimIdentity, SimAkaBackend};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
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
    fn send_keepalive(&mut self, remote: SocketAddr) -> Result<(), String> {
        self.send_to(b"\r\n\r\n", remote)
    }
    fn take_tcp_dropped(&mut self) -> bool {
        false
    }
    fn last_rx_transport_tag(&self) -> Option<&'static str> {
        None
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
    eof: bool,
}

fn configure_tcp_keepalive_and_timeout(fd: std::os::fd::RawFd) {
    let one: libc::c_int = 1;
    // SAFETY: `fd` is an open TCP socket descriptor and `one` stays valid for `setsockopt`.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let keep_idle: libc::c_int = 60;
        let keep_intvl: libc::c_int = 10;
        let keep_cnt: libc::c_int = 3;
        let user_timeout_ms: libc::c_int = 5000;
        // SAFETY: `fd` is an open Linux/Android TCP socket descriptor and each option pointer stays valid.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&keep_idle as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&keep_intvl as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&keep_cnt as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&user_timeout_ms as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

fn open_bound_tcp_fd(
    fam: libc::c_int,
    local_ip: IpAddr,
    local_port: u16,
    ifname: Option<&str>,
    role_tag: &str,
) -> std::io::Result<std::os::fd::RawFd> {
    // SAFETY: opens an AF_INET/AF_INET6 stream socket, sets FD_CLOEXEC/SO_REUSEADDR, and binds without port-0 fallback.
    let fd = unsafe { libc::socket(fam, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is an open socket owned here until transferred on success or closed on error.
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
    configure_tcp_keepalive_and_timeout(fd);
    if let Some(ifn) = ifname {
        bind_fd_to_device(fd, ifn);
    }
    let (local_ss, local_len) = to_sockaddr_storage(SocketAddr::new(local_ip, local_port));
    // SAFETY: `local_ss` is a valid initialized sockaddr of length `local_len`.
    let bind_rc = unsafe { libc::bind(fd, (&local_ss as *const libc::sockaddr_storage).cast(), local_len) };
    if bind_rc != 0 {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        onebridges::log::log(
            onebridges::log::Level::Info,
            &format!("cell: ims: tcp {role_tag} port={local_port} failed errno={errno}: {err}"),
        );
        // SAFETY: `fd` has not been wrapped in an owned type yet.
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

impl TcpSipTransport {
    pub fn from_stream(stream: TcpStream, peer: SocketAddr) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        configure_tcp_keepalive_and_timeout(stream.as_raw_fd());
        Ok(Self { stream, peer, rx_buf: Vec::with_capacity(TCP_SIP_BUF_CAP), eof: false })
    }

    /// Binds a non-blocking TCP listener strictly to `local_ip:local_port` and `ifname` (never falls back to port 0).
    pub fn bind_listener(local_ip: IpAddr, local_port: u16, ifname: Option<&str>) -> std::io::Result<TcpListener> {
        use std::os::fd::FromRawFd;
        let fam = if local_ip.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
        let fd = open_bound_tcp_fd(fam, local_ip, local_port, ifname, "listener bind")?;
        // SAFETY: `fd` is a bound stream socket ready for `listen()`.
        if unsafe { libc::listen(fd, 8) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `fd` has not been wrapped in `TcpListener` yet.
            unsafe { libc::close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is a valid listening socket transferred to `TcpListener`.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// Connects to `remote` strictly bound to `local_ip:local_port` and `ifname` (never falls back to ephemeral port).
    pub fn connect_bound(
        local_ip: IpAddr,
        local_port: u16,
        remote: SocketAddr,
        ifname: Option<&str>,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fam = if remote.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
        let fd = open_bound_tcp_fd(fam, local_ip, local_port, ifname, "bind")?;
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
        Ok(Self { stream, peer: remote, rx_buf: Vec::with_capacity(TCP_SIP_BUF_CAP), eof: false })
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
        if self.eof {
            return Ok(false);
        }
        let mut tmp = [0u8; 16384];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    if self.rx_buf.len() >= TCP_SIP_BUF_CAP * 2 {
                        if find_sip_header_end(&self.rx_buf).is_none() {
                            self.rx_buf.clear();
                            return Err("SIP header exceeds 64 KiB".into());
                        }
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
        let open = self.read_nonblocking_into_buf()?;
        if let Some(pkt) = self.try_extract_buffered(buf)? {
            return Ok(Some(pkt));
        }
        if !open {
            return Err("tcp peer closed".into());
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
            let open = self.read_nonblocking_into_buf()?;
            if let Some(pkt) = self.try_extract_buffered(buf)? {
                return Ok(Some(pkt));
            }
            if !open {
                return Err("tcp peer closed".into());
            }
        }
    }
}

enum TcpDrainResult {
    Packet(usize, SocketAddr),
    Pending,
    Closed,
}

fn log_tcp_closed(role: char, buffered: usize, reason: &str) {
    onebridges::log::log(
        onebridges::log::Level::Info,
        &format!("cell: ims: tcp stream closed/error role={role} buffered={buffered} reason={reason}"),
    );
}

fn drain_one_tcp(t: &mut TcpSipTransport, role: char, buf: &mut [u8], do_read: bool) -> TcpDrainResult {
    match t.try_extract_buffered(buf) {
        Ok(Some((n, peer))) => return TcpDrainResult::Packet(n, peer),
        Ok(None) => {}
        Err(reason) => {
            log_tcp_closed(role, t.rx_buf.len(), &reason);
            return TcpDrainResult::Closed;
        }
    }
    if t.eof {
        log_tcp_closed(role, t.rx_buf.len(), "eof");
        return TcpDrainResult::Closed;
    }
    if !do_read {
        return TcpDrainResult::Pending;
    }
    let read_res = t.read_nonblocking_into_buf();
    // Always extract any complete message from rx_buf before handling EOF or read errors.
    match t.try_extract_buffered(buf) {
        Ok(Some((n, peer))) => {
            if read_res.is_err() {
                t.eof = true;
            }
            return TcpDrainResult::Packet(n, peer);
        }
        Ok(None) => {}
        Err(parse_err) => {
            log_tcp_closed(role, t.rx_buf.len(), &parse_err);
            return TcpDrainResult::Closed;
        }
    }
    match read_res {
        Ok(true) => TcpDrainResult::Pending,
        Ok(false) => {
            log_tcp_closed(role, t.rx_buf.len(), "eof");
            TcpDrainResult::Closed
        }
        Err(reason) => {
            log_tcp_closed(role, t.rx_buf.len(), &reason);
            TcpDrainResult::Closed
        }
    }
}

const TCP_SERVER_CAP: usize = 4;

/// Combined live SIP transport using `UdpSipTransport` (ports `c`/`s`), lazy client `TcpSipTransport` (`port_c`),
/// and a non-blocking TCP server listener on `port_s` for incoming P-CSCF SIP requests.
pub struct LiveSipTransport {
    udp: UdpSipTransport,
    tcp: Option<TcpSipTransport>,
    tcp_dropped: bool,
    tcp_listener: TcpListener,
    tcp_servers: Vec<TcpSipTransport>,
    local_ip: IpAddr,
    port_c: u16,
    port_s: u16,
    ifname: Option<String>,
    last_rx_tag: Option<&'static str>,
    last_rx_peer: Option<SocketAddr>,
}

impl LiveSipTransport {
    pub fn bind(local_ip: IpAddr, port_c: u16, port_s: u16, ifname: Option<&str>) -> std::io::Result<Self> {
        let udp = UdpSipTransport::bind_dual(local_ip, port_c, port_s, ifname)?;
        let (actual_port_c, bound_ps) = udp.ports()?;
        let actual_port_s = bound_ps.unwrap_or(port_s);
        let tcp_listener = TcpSipTransport::bind_listener(local_ip, actual_port_s, ifname)?;
        Ok(Self {
            udp,
            tcp: None,
            tcp_dropped: false,
            tcp_listener,
            tcp_servers: Vec::new(),
            local_ip,
            port_c: actual_port_c,
            port_s: actual_port_s,
            ifname: ifname.map(str::to_owned),
            last_rx_tag: None,
            last_rx_peer: None,
        })
    }

    pub fn ports(&self) -> (u16, u16) {
        (self.port_c, self.port_s)
    }

    fn accept_pending_tcp_servers(&mut self) -> bool {
        let mut accepted_any = false;
        loop {
            match self.tcp_listener.accept() {
                Ok((stream, peer)) => {
                    onebridges::log::log(onebridges::log::Level::Info, "cell: ims: tcp accept on port_s");
                    match TcpSipTransport::from_stream(stream, peer) {
                        Ok(tp) => {
                            if self.tcp_servers.len() >= TCP_SERVER_CAP {
                                let evicted = self.tcp_servers.remove(0);
                                log_tcp_closed('S', evicted.rx_buf.len(), "evicted");
                            }
                            self.tcp_servers.push(tp);
                            accepted_any = true;
                        }
                        Err(e) => {
                            onebridges::log::log(
                                onebridges::log::Level::Info,
                                &format!("cell: ims: tcp accept setup error on port_s: {e}"),
                            );
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: ims: tcp accept error on port_s: {e}"),
                    );
                    break;
                }
            }
        }
        accepted_any
    }

    fn drain_tcp_client(&mut self, buf: &mut [u8], do_read: bool) -> Option<(usize, SocketAddr)> {
        let tcp = self.tcp.as_mut()?;
        match drain_one_tcp(tcp, 'C', buf, do_read) {
            TcpDrainResult::Packet(n, peer) => {
                self.last_rx_tag = Some("TCP-C");
                Some((n, peer))
            }
            TcpDrainResult::Pending => None,
            TcpDrainResult::Closed => {
                self.tcp = None;
                self.tcp_dropped = true;
                None
            }
        }
    }

    fn drain_tcp_servers(&mut self, buf: &mut [u8], ready_indices: Option<&[usize]>) -> Option<(usize, SocketAddr)> {
        let mut i = 0usize;
        let mut orig_idx = 0usize;
        while i < self.tcp_servers.len() {
            let do_read = ready_indices.is_none_or(|idxs| idxs.contains(&orig_idx));
            match drain_one_tcp(&mut self.tcp_servers[i], 'S', buf, do_read) {
                TcpDrainResult::Packet(n, peer) => {
                    self.last_rx_tag = Some("TCP-S");
                    self.last_rx_peer = Some(peer);
                    return Some((n, peer));
                }
                TcpDrainResult::Pending => {
                    i += 1;
                }
                TcpDrainResult::Closed => {
                    self.tcp_servers.remove(i);
                }
            }
            orig_idx += 1;
        }
        None
    }
}

impl SipTransport for LiveSipTransport {
    fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        self.udp.send_to(bytes, remote)
    }

    fn send_from_server(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        let idx = self
            .last_rx_peer
            .and_then(|peer| self.tcp_servers.iter().rposition(|s| !s.eof && s.peer == peer))
            .or_else(|| self.tcp_servers.iter().rposition(|s| !s.eof && s.peer == remote))
            .or_else(|| self.tcp_servers.iter().rposition(|s| !s.eof));
        if let Some(idx) = idx {
            match self.tcp_servers[idx].send_to(bytes, remote) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let evicted = self.tcp_servers.remove(idx);
                    log_tcp_closed('S', evicted.rx_buf.len(), &e);
                }
            }
        }
        self.udp.send_from_server(bytes, remote)
    }

    fn supports_tcp(&self) -> bool {
        true
    }

    fn send_tcp(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
        if let Some(tcp) = self.tcp.as_mut() {
            if tcp.peer == remote && !tcp.eof {
                match tcp.send_to(bytes, remote) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        log_tcp_closed('C', tcp.rx_buf.len(), &e);
                        self.tcp = None;
                        self.tcp_dropped = true;
                    }
                }
            } else {
                self.tcp = None;
            }
        }
        let mut conn = TcpSipTransport::connect_bound(
            self.local_ip,
            self.port_c,
            remote,
            self.ifname.as_deref(),
            Duration::from_secs(2),
        )
        .map_err(|e| e.to_string())?;
        if let Err(e) = conn.send_to(bytes, remote) {
            log_tcp_closed('C', conn.rx_buf.len(), &e);
            self.tcp_dropped = true;
            return Err(e);
        }
        self.tcp = Some(conn);
        self.tcp_dropped = false;
        Ok(())
    }

    fn send_keepalive(&mut self, remote: SocketAddr) -> Result<(), String> {
        if let Some(tcp) = self.tcp.as_mut() {
            if tcp.eof {
                log_tcp_closed('C', tcp.rx_buf.len(), "eof");
                self.tcp = None;
                self.tcp_dropped = true;
                return Err("tcp keepalive stream eof".into());
            }
            if tcp.peer == remote {
                return match tcp.send_to(b"\r\n\r\n", remote) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        log_tcp_closed('C', tcp.rx_buf.len(), &e);
                        self.tcp = None;
                        self.tcp_dropped = true;
                        Err(e)
                    }
                };
            }
        }
        self.udp.send_to(b"\r\n\r\n", remote)
    }

    fn take_tcp_dropped(&mut self) -> bool {
        std::mem::replace(&mut self.tcp_dropped, false)
    }

    fn last_rx_transport_tag(&self) -> Option<&'static str> {
        self.last_rx_tag
    }

    fn recv_from(&mut self, buf: &mut [u8], timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
        use std::os::fd::AsRawFd;
        self.accept_pending_tcp_servers();
        if let Some(pkt) = self.drain_tcp_client(buf, true) {
            return Ok(Some(pkt));
        }
        if let Some(pkt) = self.drain_tcp_servers(buf, None) {
            return Ok(Some(pkt));
        }
        if let Some(s) = &self.udp.sock_s {
            if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                self.last_rx_tag = Some("UDP-S");
                return Ok(Some(pkt));
            }
        }
        if let Some(pkt) = try_recv_nonblocking(&self.udp.sock_c, buf)? {
            self.last_rx_tag = Some("UDP-C");
            return Ok(Some(pkt));
        }

        let deadline = Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let timeout_ms = rem.as_millis().min(i32::MAX as u128).max(1) as i32;
            let mut fds = [libc::pollfd { fd: -1, events: libc::POLLIN, revents: 0 }; 4 + TCP_SERVER_CAP];
            fds[0] = libc::pollfd { fd: self.udp.sock_c.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            fds[1] = libc::pollfd {
                fd: self.udp.sock_s.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            };
            fds[2] = libc::pollfd {
                fd: self.tcp.as_ref().map_or(-1, |t| t.stream.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            };
            fds[3] = libc::pollfd { fd: self.tcp_listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let srv_count = self.tcp_servers.len().min(TCP_SERVER_CAP);
            for (idx, srv) in self.tcp_servers.iter().take(srv_count).enumerate() {
                fds[4 + idx] = libc::pollfd { fd: srv.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            }
            let nfds: libc::nfds_t = (4 + srv_count) as libc::nfds_t;
            // SAFETY: `fds[..nfds]` contains valid `pollfd` entries (unused slots have fd == -1).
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
            let ready_srvs: Vec<usize> = (0..srv_count)
                .filter(|&idx| (fds[4 + idx].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0)
                .collect();
            if !ready_srvs.is_empty() {
                if let Some(pkt) = self.drain_tcp_servers(buf, Some(&ready_srvs)) {
                    return Ok(Some(pkt));
                }
            }
            if (fds[3].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
                && self.accept_pending_tcp_servers()
            {
                if let Some(pkt) = self.drain_tcp_servers(buf, None) {
                    return Ok(Some(pkt));
                }
            }
            if (fds[2].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Some(pkt) = self.drain_tcp_client(buf, true) {
                    return Ok(Some(pkt));
                }
            }
            if let Some(s) = &self.udp.sock_s {
                if (fds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                    if let Some(pkt) = try_recv_nonblocking(s, buf)? {
                        self.last_rx_tag = Some("UDP-S");
                        return Ok(Some(pkt));
                    }
                }
            }
            if (fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Some(pkt) = try_recv_nonblocking(&self.udp.sock_c, buf)? {
                    self.last_rx_tag = Some("UDP-C");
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

#[derive(Clone)]
struct PendingInviteTx {
    msg: SipMessage,
    remote: SocketAddr,
    via_tcp: bool,
    started_at: Instant,
    next_retransmit_at: Instant,
    interval: Duration,
    got_provisional: bool,
    sa_retried: bool,
    callee: String,
    rtp_port: u16,
    silent_test: bool,
}

impl fmt::Debug for PendingInviteTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInviteTx")
            .field("via_tcp", &self.via_tcp)
            .field("got_provisional", &self.got_provisional)
            .field("sa_retried", &self.sa_retried)
            .field("callee_len", &self.callee.len())
            .field("rtp_port", &self.rtp_port)
            .finish()
    }
}

impl Drop for PendingInviteTx {
    fn drop(&mut self) {
        zeroize_string(&mut self.callee);
    }
}

#[cfg(test)]
fn parse_nonzero_xfrm_stats(contents: &str) -> Vec<(&str, u64)> {
    contents
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            let val = parts.next()?.parse::<u64>().ok()?;
            (val > 0).then_some((name, val))
        })
        .collect()
}

fn parse_xfrm_stats_map(contents: &str) -> BTreeMap<String, u64> {
    contents
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            let val = parts.next()?.parse::<u64>().ok()?;
            Some((name.to_owned(), val))
        })
        .collect()
}

fn read_xfrm_stats() -> BTreeMap<String, u64> {
    std::fs::read_to_string("/proc/net/xfrm_stat").map(|s| parse_xfrm_stats_map(&s)).unwrap_or_default()
}

fn format_xfrm_stats_with_deltas(current: &BTreeMap<String, u64>, baseline: &BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = current
        .iter()
        .filter(|&(_, &val)| val > 0)
        .map(|(name, &val)| {
            let base = baseline.get(name).copied().unwrap_or(0);
            let delta = val.saturating_sub(base);
            format!("{name}={val}(+{delta})")
        })
        .collect();
    if parts.is_empty() {
        "all zero".to_owned()
    } else {
        parts.join(" ")
    }
}

fn format_via_tag(base: &str, rx_tag: Option<&'static str>) -> String {
    match rx_tag {
        Some(tag) => format!("{base}/{tag}"),
        None => base.to_owned(),
    }
}

fn sanitize_sip_diag_token(tok: &str) -> &str {
    let lower = tok.to_ascii_lowercase();
    if lower.contains("sip:") || lower.contains("sips:") || lower.contains("tel:") || tok.contains('@') {
        return "<redacted>";
    }
    let stripped = tok.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\'' | ',' | ';' | '(' | ')'));
    let ip_candidate = if let Some(inner) = stripped.strip_prefix('[') {
        inner.split(']').next().unwrap_or(inner)
    } else if let Some((h, p)) = stripped.rsplit_once(':') {
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') {
            h
        } else {
            stripped
        }
    } else {
        stripped
    };
    if ip_candidate.parse::<IpAddr>().is_ok() {
        return "<ip>";
    }
    let mut digit_run = 0usize;
    for b in tok.bytes() {
        if b.is_ascii_digit() {
            digit_run += 1;
            if digit_run >= 7 {
                return "<num>";
            }
        } else {
            digit_run = 0;
        }
    }
    tok
}

fn sanitize_sip_diag_header(raw: &str, max_len: usize) -> String {
    let sanitized: Vec<String> = raw
        .split_whitespace()
        .map(|tok| {
            let cleaned = tok.replace('"', "'");
            sanitize_sip_diag_token(&cleaned).chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>()
        })
        .collect();
    let joined = sanitized.join(" ");
    if joined.len() <= max_len {
        joined
    } else {
        let mut end = max_len;
        while end > 0 && !joined.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &joined[..end])
    }
}

fn summarize_sdp_qos(sdp: &str) -> String {
    let qos: Vec<&str> = sdp
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            line.strip_prefix("a=").filter(|attr| {
                attr.starts_with("curr:qos") || attr.starts_with("des:qos") || attr.starts_with("conf:qos")
            })
        })
        .collect();
    if qos.is_empty() {
        "none".to_owned()
    } else {
        qos.join(",")
    }
}

fn format_sip_response_diag(msg: &SipMessage, code: i32) -> String {
    if !(code == 180 || code == 183 || code == 200 || (300..=699).contains(&code)) {
        return String::new();
    }
    let mut parts = Vec::new();
    if code >= 300 {
        if let SipStartLine::Response { reason, .. } = &msg.start {
            let clean = sanitize_sip_diag_header(reason, 64);
            if !clean.is_empty() {
                parts.push(format!("phrase=\"{clean}\""));
            }
        }
    }
    for (label, hdr) in [
        ("require", "Require"),
        ("supported", "Supported"),
        ("p_early_media", "P-Early-Media"),
        ("reason", "Reason"),
        ("warning", "Warning"),
        ("error_info", "Error-Info"),
        ("retry_after", "Retry-After"),
    ] {
        let vals = msg.headers_all(hdr);
        if !vals.is_empty() {
            let joined = vals.join(", ");
            let clean = sanitize_sip_diag_header(&joined, 128);
            if !clean.is_empty() {
                parts.push(format!("{label}=\"{clean}\""));
            }
        }
    }
    if !msg.body.is_empty() {
        let sdp_str = String::from_utf8_lossy(&msg.body);
        if let Some(m) = crate::ims::sip::parse_sdp(&sdp_str) {
            parts.push(format!(
                "sdp=(codec={:?} pt={} octet_align={} dir={} qos={})",
                m.codec,
                m.codec_pt,
                m.amr_octet_aligned,
                m.direction.attr(),
                summarize_sdp_qos(&sdp_str)
            ));
        }
    }
    parts.join(" ")
}

fn classify_pau_shape(uri: &str) -> &'static str {
    let lower = uri.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("tel:") {
        if rest.starts_with('+') {
            "tel:+e164"
        } else {
            "tel:other"
        }
    } else if let Some(rest) = lower.strip_prefix("sip:").or_else(|| lower.strip_prefix("sips:")) {
        let sips = lower.starts_with("sips:");
        let user = rest.split('@').next().unwrap_or("");
        if let Some(digits) = user.strip_prefix('+') {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return if sips { "sips:+e164" } else { "sip:+e164" };
            }
        }
        if (14..=16).contains(&user.len()) && user.bytes().all(|b| b.is_ascii_digit()) {
            return if sips { "sips:imsi" } else { "sip:imsi" };
        }
        if user.is_empty() {
            if sips {
                "sips:domain"
            } else {
                "sip:domain"
            }
        } else if sips {
            "sips:other"
        } else {
            "sip:other"
        }
    } else {
        "other"
    }
}

fn early_media_sendonly_from_headers(vals: &[&str]) -> Option<bool> {
    let mut saw_sendonly = false;
    for hdr in vals {
        for tok in hdr.split([',', ';', ' ', '\t']) {
            let t = tok.trim().to_ascii_lowercase();
            if matches!(t.as_str(), "sendrecv" | "recvonly") {
                return Some(false);
            }
            if matches!(t.as_str(), "sendonly" | "inactive") {
                saw_sendonly = true;
            }
        }
    }
    if saw_sendonly {
        Some(true)
    } else {
        None
    }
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
            let extra = format_sip_response_diag(msg, *code);
            let suffix = if extra.is_empty() { String::new() } else { format!(" {extra}") };
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: sip {dir} code={code} cseq=\"{cseq}\" call={call_tag} via={via} bytes={bytes}{suffix}"
                ),
            );
        }
    }
}

const FAILED_REG_BACKOFF_INITIAL: Duration = Duration::from_secs(10);
const FAILED_REG_BACKOFF_MAX: Duration = Duration::from_secs(30);

pub type XfrmFactory = Arc<dyn Fn() -> Box<dyn XfrmBackend> + Send + Sync>;
pub type TransportFactory =
    Arc<dyn Fn(IpAddr, u16, u16, Option<&str>) -> std::io::Result<Box<dyn SipTransport>> + Send + Sync>;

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
    pub tcp_invite_timeout: Duration,
    pub refresh_timeout: Duration,
    pub sa_max_age: Duration,
    pub keepalive_interval: Duration,
    pub auto_subscribe_reg: bool,
    pub port_c: u16,
    pub port_s: u16,
    pub spi_c: u32,
    pub spi_s: u32,
    pending_invites: BTreeMap<u32, PendingInviteTx>,
    pub last_registered_at: Option<Instant>,
    pub last_keepalive_at: Option<Instant>,
    pub reg_status_dirty: bool,
    refresh_in_flight: bool,
    refresh_started_at: Option<Instant>,
    failed_retry_at: Option<Instant>,
    failed_retry_backoff: Duration,
    tcp_needs_idle_recovery: bool,
    uses_live_transport: bool,
    configured_once: bool,
    pub sms_over_ims_active: bool,
    active_sec: Option<SecurityAgreement>,
    xfrm_stat_baseline: BTreeMap<String, u64>,
    sim_aka: Option<Arc<dyn SimAkaBackend>>,
    xfrm_factory: Option<XfrmFactory>,
    transport_factory: Option<TransportFactory>,
    cell_plmn: Option<String>,
    cell_tac: Option<u32>,
    cell_id: Option<u64>,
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
            tcp_invite_timeout: Duration::from_secs(5),
            refresh_timeout: Duration::from_secs(4),
            sa_max_age: Duration::from_secs(600),
            keepalive_interval: Duration::from_secs(60),
            auto_subscribe_reg: false,
            port_c,
            port_s,
            spi_c,
            spi_s,
            pending_invites: BTreeMap::new(),
            last_registered_at: None,
            last_keepalive_at: None,
            reg_status_dirty: false,
            refresh_in_flight: false,
            refresh_started_at: None,
            failed_retry_at: None,
            failed_retry_backoff: FAILED_REG_BACKOFF_INITIAL,
            tcp_needs_idle_recovery: false,
            uses_live_transport: false,
            configured_once: false,
            sms_over_ims_active: false,
            active_sec: None,
            xfrm_stat_baseline: read_xfrm_stats(),
            sim_aka: None,
            xfrm_factory: None,
            transport_factory: None,
            cell_plmn: None,
            cell_tac: None,
            cell_id: None,
        }
    }

    /// Stores non-logged serving cell identity in memory for `P-Access-Network-Info` and NANP inference.
    pub fn set_cell_identity(&mut self, plmn: Option<&str>, tac: Option<u32>, cell_id: Option<u64>) {
        if let Some(old) = &mut self.cell_plmn {
            zeroize_string(old);
        }
        self.cell_plmn = plmn.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        self.cell_tac = tac;
        self.cell_id = cell_id;
        if let Some(ua) = &mut self.ua {
            ua.set_cell_identity(self.cell_plmn.as_deref(), self.cell_tac, self.cell_id);
        }
    }

    pub fn set_sim_aka(&mut self, sim_aka: Option<Arc<dyn SimAkaBackend>>) {
        self.sim_aka = sim_aka;
    }

    pub fn set_xfrm_factory(&mut self, factory: Option<XfrmFactory>) {
        self.xfrm_factory = factory;
    }

    pub fn set_transport_factory(&mut self, factory: Option<TransportFactory>) {
        self.transport_factory = factory;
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
        self.probe.as_ref().map_or(0, |p| {
            p.status_flags_for(
                self.ipsec_guard.is_some(),
                self.reg_state() == ImsRegState::Registered,
                self.sms_over_ims_active,
            )
        })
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
        if let Some(mut guard) = self.ipsec_guard.take() {
            guard.teardown();
        }
        if self.configured_once {
            self.rotate_ports_and_spis();
        }
        self.configured_once = true;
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
        ua.set_cell_identity(self.cell_plmn.as_deref(), self.cell_tac, self.cell_id);
        self.ua = Some(ua);
        self.transport = transport;
        self.pending_invites.clear();
        self.last_registered_at = None;
        self.last_keepalive_at = None;
        self.refresh_in_flight = false;
        self.refresh_started_at = None;
        self.failed_retry_at = None;
        self.failed_retry_backoff = FAILED_REG_BACKOFF_INITIAL;
        self.tcp_needs_idle_recovery = false;
        self.uses_live_transport = false;
        self.sms_over_ims_active = false;
        if self.transport.is_some() {
            self.auto_subscribe_reg = false;
        }
        self.active_sec = None;
        Ok(())
    }

    fn log_xfrm_stats(&self, reason: &str) {
        let current = read_xfrm_stats();
        if current.is_empty() {
            return;
        }
        let summary = format_xfrm_stats_with_deltas(&current, &self.xfrm_stat_baseline);
        onebridges::log::log(onebridges::log::Level::Info, &format!("cell: ims: xfrm_stat ({reason}): {summary}"));
    }

    fn schedule_failed_recovery(&mut self, now: Instant) {
        let delay = self.failed_retry_backoff.clamp(FAILED_REG_BACKOFF_INITIAL, FAILED_REG_BACKOFF_MAX);
        self.failed_retry_at = Some(now + delay);
        self.failed_retry_backoff = delay.saturating_mul(2).min(FAILED_REG_BACKOFF_MAX);
    }

    fn is_idle(&self) -> bool {
        self.pending_invites.is_empty()
            && self.rtp_sessions.is_empty()
            && self.ua.as_ref().is_none_or(|u| !u.has_active_dialogs())
    }

    fn on_register_200_ok(&mut self, now: Instant, resp: &SipMessage) {
        self.last_registered_at = Some(now);
        self.last_keepalive_at = Some(now);
        self.refresh_in_flight = false;
        self.refresh_started_at = None;
        self.failed_retry_at = None;
        self.failed_retry_backoff = FAILED_REG_BACKOFF_INITIAL;
        self.tcp_needs_idle_recovery = false;
        self.reg_status_dirty = true;
        if let Some(ua) = &self.ua {
            let (alg, ealg, pcscf_port_s) = ua
                .negotiated_sec
                .as_ref()
                .map_or(("none", "none", ua.cfg.pcscf_port), |s| (s.alg.sip_name(), s.ealg.sip_name(), s.port_s));
            let hdr_names = resp.headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(",");
            let pau_shapes = ua.associated_uris.iter().map(|u| classify_pau_shape(u)).collect::<Vec<_>>().join(",");
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: REGISTER 200 OK expires={} service_route_count={} pau_count={} pau_shapes=[{pau_shapes}] alg={alg} ealg={ealg} port_s={} pcscf_port_s={pcscf_port_s} headers={hdr_names}",
                    ua.reg_expires_secs,
                    ua.service_routes.len(),
                    ua.associated_uris.len(),
                    ua.cfg.port_s,
                ),
            );
        }
    }

    fn send_reg_subscribe_if_enabled(&mut self) {
        if !self.auto_subscribe_reg {
            return;
        }
        let Some(ua) = self.ua.as_mut() else {
            return;
        };
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let mut sub = ua.build_reg_subscribe();
        let Some(tp) = self.transport.as_mut() else {
            return;
        };
        match Self::send_sip_msg(&mut **tp, &mut sub, remote, None, force_tcp, true) {
            Ok(true) => {
                if let Some(ua) = &mut self.ua {
                    ua.cfg.transport = SipTransportKind::Tcp;
                }
            }
            Ok(false) => {}
            Err(e) => {
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    &format!("cell: ims: SUBSCRIBE Event: reg send non-fatal: {e}"),
                );
            }
        }
    }

    fn rotate_ports_and_spis(&mut self) {
        let (old_pc, old_ps, old_sc, old_ss) = (self.port_c, self.port_s, self.spi_c, self.spi_s);
        let mut next = generate_session_ports_and_spis();
        for _ in 0..8 {
            if next.0 != old_pc && next.1 != old_ps && next.2 != old_sc && next.3 != old_ss {
                break;
            }
            next = generate_session_ports_and_spis();
        }
        (self.port_c, self.port_s, self.spi_c, self.spi_s) = next;
    }

    /// Tears down stale XFRM SAs, rotates `(port_c, port_s, spi_c, spi_s)`, rebinds transport if live/factory-backed,
    /// and runs a fresh unprotected `:5060` `REGISTER` flow.
    pub fn recover_sa_and_reregister(&mut self, timeout: Duration) -> Result<i32, ImsEngineError> {
        self.recover_sa_and_reregister_at(timeout, Instant::now())
    }

    fn recover_sa_and_reregister_at(&mut self, timeout: Duration, now: Instant) -> Result<i32, ImsEngineError> {
        let sim_aka = self.sim_aka.clone().ok_or(ImsEngineError::NoIdentity)?;
        let mut new_cfg = self.ua.as_ref().ok_or(ImsEngineError::NoIdentity)?.cfg.clone();
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.clone());

        if let Some(mut guard) = self.ipsec_guard.take() {
            guard.teardown();
        }
        self.active_sec = None;
        self.last_registered_at = None;
        self.last_keepalive_at = None;
        self.refresh_in_flight = false;
        self.refresh_started_at = None;
        self.tcp_needs_idle_recovery = false;

        if self.uses_live_transport || self.transport_factory.is_some() {
            self.transport = None;
        }

        self.rotate_ports_and_spis();
        new_cfg.port_c = self.port_c;
        new_cfg.port_s = self.port_s;
        new_cfg.spi_c = self.spi_c;
        new_cfg.spi_s = self.spi_s;
        new_cfg.pcscf_port = 5060;
        new_cfg.transport = SipTransportKind::Udp;

        let mut new_ua = SipUa::new(new_cfg.clone());
        new_ua.set_active_rat(self.active_rat);
        new_ua.set_cell_identity(self.cell_plmn.as_deref(), self.cell_tac, self.cell_id);
        self.ua = Some(new_ua);

        if let Some(factory) = &self.transport_factory {
            let tp = factory(new_cfg.ue_ip, self.port_c, self.port_s, ifname.as_deref())
                .map_err(|e| ImsEngineError::Io(e.to_string()))?;
            self.transport = Some(tp);
        } else if self.uses_live_transport || self.transport.is_none() {
            let tp = LiveSipTransport::bind(new_cfg.ue_ip, self.port_c, self.port_s, ifname.as_deref())
                .map_err(|e| ImsEngineError::Io(e.to_string()))?;
            self.transport = Some(Box::new(tp));
            self.uses_live_transport = true;
            self.auto_subscribe_reg = true;
        }

        onebridges::log::log(
            onebridges::log::Level::Info,
            &format!(
                "cell: ims: SA recovery rotated port_c={} port_s={} -> fresh :5060 REGISTER",
                self.port_c, self.port_s
            ),
        );

        let xfrm_fac = self.xfrm_factory.clone();
        let res = match xfrm_fac {
            Some(f) => self.register_internal(sim_aka.as_ref(), &|| f(), timeout, now),
            None => self.register_internal(sim_aka.as_ref(), &|| Box::new(NetlinkXfrmClient::new()), timeout, now),
        };
        if res.is_err() {
            if let Some(ua) = &mut self.ua {
                ua.reg_state = ImsRegState::Failed;
            }
            self.reg_status_dirty = true;
            self.schedule_failed_recovery(now);
        }
        res
    }

    fn send_sip_msg(
        tp: &mut dyn SipTransport,
        msg: &mut SipMessage,
        remote: SocketAddr,
        local_call_id: Option<u32>,
        force_tcp: bool,
        allow_auto_tcp: bool,
    ) -> Result<bool, ImsEngineError> {
        let initial_bytes = msg.encode();
        if (force_tcp || (allow_auto_tcp && initial_bytes.len() > 1200)) && tp.supports_tcp() {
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
        } else {
            msg.set_top_via_transport(SipTransportKind::Udp);
        }
        let udp_bytes = msg.encode();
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
        self.register_internal(sim_aka, xfrm_factory, timeout, Instant::now())
    }

    fn register_internal(
        &mut self,
        sim_aka: &dyn SimAkaBackend,
        xfrm_factory: &dyn Fn() -> Box<dyn XfrmBackend>,
        timeout: Duration,
        now: Instant,
    ) -> Result<i32, ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NoIdentity)?;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let mut current_remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.cfg.pcscf_port);

        let mut init_msg = ua.build_initial_register();
        Self::send_sip_msg(&mut **tp, &mut init_msg, current_remote, None, false, false)?;

        let mut buf = [0u8; 16384];
        for _step in 0..8 {
            let Some((n, _src)) = tp.recv_from(&mut buf, timeout).map_err(ImsEngineError::Io)? else {
                return Err(ImsEngineError::Timeout);
            };
            let Some(resp) = SipMessage::parse(&buf[..n]) else {
                continue;
            };
            let via_tag = format_via_tag("REG", tp.last_rx_transport_tag());
            log_sip_summary("rx", &resp, None, &via_tag, n);
            match ua.handle_register_response(&resp, sim_aka, timeout).map_err(ImsEngineError::Sip)? {
                RegisterStep::Provisional { .. } => {}
                RegisterStep::SendAuthRetry { mut register_msg } => {
                    Self::send_sip_msg(&mut **tp, &mut register_msg, current_remote, None, false, false)?;
                }
                RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, mut register_msg } => {
                    self.ipsec_guard = None;
                    let guard = ImsIpsecGuard::install(xfrm_factory(), &bundle).map_err(ImsEngineError::Xfrm)?;
                    self.ipsec_guard = Some(guard);
                    self.xfrm_stat_baseline = read_xfrm_stats();
                    self.active_sec = ua.negotiated_sec.clone();
                    current_remote = SocketAddr::new(ua.cfg.pcscf_ip, pcscf_port_s);
                    let via_tcp = Self::send_sip_msg(&mut **tp, &mut register_msg, current_remote, None, false, true)?;
                    if via_tcp {
                        ua.cfg.transport = SipTransportKind::Tcp;
                    }
                }
                RegisterStep::Registered { sip_code } => {
                    self.on_register_200_ok(now, &resp);
                    self.send_reg_subscribe_if_enabled();
                    return Ok(sip_code);
                }
                RegisterStep::Failed { sip_code } => {
                    self.refresh_in_flight = false;
                    self.refresh_started_at = None;
                    self.reg_status_dirty = true;
                    self.schedule_failed_recovery(now);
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
            self.uses_live_transport = true;
            self.auto_subscribe_reg = true;
        }
        let xfrm_fac = self.xfrm_factory.clone();
        match xfrm_fac {
            Some(f) => self.register(sim_aka, &|| f(), timeout),
            None => self.register(sim_aka, &|| Box::new(NetlinkXfrmClient::new()), timeout),
        }
    }

    /// Sends a lightweight 4-byte RFC 5626 §3.5.1 CRLF keepalive every `60 s` while idle and `Registered`.
    pub fn maybe_send_keepalive(&mut self, now: Instant) -> Result<bool, ImsEngineError> {
        if self.keepalive_interval.is_zero() || !self.is_idle() {
            return Ok(false);
        }
        let Some(ua) = &self.ua else {
            return Ok(false);
        };
        if ua.reg_state != ImsRegState::Registered {
            return Ok(false);
        }
        let Some(last_ka) = self.last_keepalive_at else {
            return Ok(false);
        };
        if now.saturating_duration_since(last_ka) < self.keepalive_interval {
            return Ok(false);
        }
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let Some(tp) = self.transport.as_mut() else {
            return Ok(false);
        };
        self.last_keepalive_at = Some(now);
        tp.send_keepalive(remote).map_err(ImsEngineError::Io)?;
        Ok(true)
    }

    /// Sends a periodic re-`REGISTER` at `min(reg_expires_secs / 2, 600)` seconds when due,
    /// recovers/rotates stale SAs if an in-flight refresh times out (`refresh_timeout`),
    /// and retries `ImsRegState::Failed` with bounded backoff (`10 s`, capped at `30 s`).
    pub fn maybe_refresh_register(&mut self, now: Instant) -> Result<bool, ImsEngineError> {
        let Some(reg_state) = self.ua.as_ref().map(|u| u.reg_state) else {
            return Ok(false);
        };
        if reg_state == ImsRegState::Failed {
            if self.sim_aka.is_none() {
                return Ok(false);
            }
            let Some(retry_at) = self.failed_retry_at else {
                self.schedule_failed_recovery(now);
                return Ok(false);
            };
            if now < retry_at {
                return Ok(false);
            }
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: recovering from Failed registration (next backoff={}s)",
                    self.failed_retry_backoff.as_secs()
                ),
            );
            let code = self.recover_sa_and_reregister_at(Duration::from_secs(3), now)?;
            return Ok((200..300).contains(&code));
        }
        if reg_state != ImsRegState::Registered {
            return Ok(false);
        }
        if self.refresh_in_flight {
            if let Some(started) = self.refresh_started_at {
                if now.saturating_duration_since(started) >= self.refresh_timeout {
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!(
                            "cell: ims: re-REGISTER timed out after {}s; rotating SA and running fresh :5060 REGISTER",
                            self.refresh_timeout.as_secs()
                        ),
                    );
                    self.refresh_in_flight = false;
                    self.refresh_started_at = None;
                    let code = self.recover_sa_and_reregister_at(Duration::from_secs(3), now)?;
                    return Ok((200..300).contains(&code));
                }
            }
            return Ok(false);
        }
        let Some(last) = self.last_registered_at else {
            return Ok(false);
        };
        let reg_expires = self.ua.as_ref().map_or(3600, |u| u.reg_expires_secs);
        let half_ttl = Duration::from_secs((reg_expires / 2).clamp(30, 600));
        if now.saturating_duration_since(last) < half_ttl {
            return Ok(false);
        }
        let ua = self.ua.as_mut().expect("checked above");
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.build_refresh_register();
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        if Self::send_sip_msg(&mut **tp, &mut msg, remote, None, force_tcp, true)? {
            ua.cfg.transport = SipTransportKind::Tcp;
        }
        self.refresh_in_flight = true;
        self.refresh_started_at = Some(now);
        Ok(true)
    }

    fn send_invite_attempt(
        &mut self,
        call_id: u32,
        callee: &str,
        rtp_port: u16,
        silent_test: bool,
        sa_retried: bool,
        now: Instant,
    ) -> Result<(), ImsEngineError> {
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        if ua.reg_state != ImsRegState::Registered {
            return Err(ImsEngineError::NotRegistered);
        }
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let mut msg = ua.start_outgoing_invite(call_id, callee, rtp_port);
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        let via_tcp = Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp, true)?;
        if let Some(ua) = &mut self.ua {
            ua.set_dialog_via_tcp(call_id, via_tcp);
        }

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
                sa_retried,
                callee: callee.to_owned(),
                rtp_port,
                silent_test,
            },
        );
        Ok(())
    }

    /// Sends an outgoing VoLTE/VoNR `INVITE` for `call_id` and arms RFC 3261 Timer A/B retransmission.
    pub fn dial(&mut self, call_id: u32, callee: &str, rtp_port: u16, silent_test: bool) -> Result<(), ImsEngineError> {
        let reg_state = self.ua.as_ref().ok_or(ImsEngineError::NotRegistered)?.reg_state;
        if reg_state != ImsRegState::Registered {
            return Err(ImsEngineError::NotRegistered);
        }
        let now = Instant::now();
        let sa_stale = self.last_registered_at.is_some_and(|t| now.saturating_duration_since(t) > self.sa_max_age);
        let mut sa_retried = false;
        if sa_stale {
            self.log_xfrm_stats("dial-stale-sa");
            if self.sim_aka.is_some() {
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    &format!(
                        "cell: ims: dial call={call_id} detected stale SA (>{}s); rotating SA and re-registering",
                        self.sa_max_age.as_secs()
                    ),
                );
                let code = self.recover_sa_and_reregister_at(Duration::from_secs(3), now)?;
                if !(200..300).contains(&code) {
                    return Err(ImsEngineError::NotRegistered);
                }
                sa_retried = true;
            }
        }

        self.send_invite_attempt(call_id, callee, rtp_port, silent_test, sa_retried, Instant::now())?;
        let ue_ip = self.ua.as_ref().ok_or(ImsEngineError::NotRegistered)?.cfg.ue_ip;
        let ifname = self.probe.as_ref().and_then(|p| p.ifname.as_deref());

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

    /// Drives RFC 3261 Timer A (`500ms -> 1s -> 2s -> 4s`) retransmits, Timer B timeout (`OB_CELL_CALL_FAILED`),
    /// fast 5 s TCP INVITE recovery, and periodic 60 s idle SIP CRLF keepalives.
    pub fn tick_timers(&mut self, now: Instant) -> Vec<SipCallAction> {
        let ka_err = self.maybe_send_keepalive(now).err();
        let tcp_dropped = self.transport.as_mut().is_some_and(|tp| tp.take_tcp_dropped());
        if tcp_dropped || ka_err.is_some() {
            if let Some(err) = ka_err {
                onebridges::log::log(onebridges::log::Level::Info, &format!("cell: ims: sip keepalive error: {err}"));
            }
            if self.is_idle() {
                self.tcp_needs_idle_recovery = false;
                if self.reg_state() == ImsRegState::Registered && self.sim_aka.is_some() {
                    self.log_xfrm_stats("keepalive-tcp-dead");
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        "cell: ims: TCP SIP flow dropped while idle; rotating SA and running fresh :5060 REGISTER",
                    );
                    let _ = self.recover_sa_and_reregister_at(Duration::from_secs(3), now);
                }
            } else {
                self.tcp_needs_idle_recovery = true;
            }
        } else if self.tcp_needs_idle_recovery && self.is_idle() {
            self.tcp_needs_idle_recovery = false;
            if self.reg_state() == ImsRegState::Registered && self.sim_aka.is_some() {
                self.log_xfrm_stats("post-call-tcp-recovery");
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    "cell: ims: recovering previously dropped TCP SIP flow after call ended",
                );
                let _ = self.recover_sa_and_reregister_at(Duration::from_secs(3), now);
            }
        }
        let mut actions = Vec::new();
        let mut expired = Vec::new();
        for (&call_id, tx) in &mut self.pending_invites {
            if tx.got_provisional {
                continue;
            }
            let timeout =
                if tx.via_tcp { self.tcp_invite_timeout.min(self.invite_timeout) } else { self.invite_timeout };
            if now.duration_since(tx.started_at) >= timeout {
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
            let Some(tx) = self.pending_invites.remove(&call_id) else {
                continue;
            };
            if !tx.sa_retried && self.sim_aka.is_some() {
                self.log_xfrm_stats("invite-408-no-provisional");
                onebridges::log::log(
                    onebridges::log::Level::Info,
                    &format!("cell: ims: INVITE call={call_id} 408 (no provisional); rotating SA and retrying once"),
                );
                match self.recover_sa_and_reregister_at(Duration::from_secs(3), now) {
                    Ok(code) if (200..300).contains(&code) => {
                        if let Err(e) =
                            self.send_invite_attempt(call_id, &tx.callee, tx.rtp_port, tx.silent_test, true, now)
                        {
                            onebridges::log::log(
                                onebridges::log::Level::Info,
                                &format!("cell: ims: INVITE retry failed call={call_id}: {e}"),
                            );
                        } else {
                            continue;
                        }
                    }
                    Ok(code) => {
                        onebridges::log::log(
                            onebridges::log::Level::Info,
                            &format!("cell: ims: SA recovery REGISTER returned SIP {code} for call={call_id}"),
                        );
                    }
                    Err(e) => {
                        onebridges::log::log(
                            onebridges::log::Level::Info,
                            &format!("cell: ims: SA recovery failed for call={call_id}: {e}"),
                        );
                    }
                }
            }
            if let Some(sess) = self.rtp_sessions.remove(&call_id) {
                sess.send_rtcp_bye();
            }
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
        let dlg_via_tcp = ua.dialog(call_id).is_some_and(|d| d.via_tcp);
        let mut msg = ua.build_hangup_or_cancel(call_id).map_err(ImsEngineError::Sip)?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp || dlg_via_tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp, true).map(|_| ())
    }

    pub fn set_hold(&mut self, call_id: u32, hold: bool, rtp_port: u16) -> Result<(), ImsEngineError> {
        if let Some(sess) = self.rtp_sessions.get_mut(&call_id) {
            sess.hold = hold;
        }
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());
        let dlg_via_tcp = ua.dialog(call_id).is_some_and(|d| d.via_tcp);
        let mut msg = ua.build_hold_reinvite(call_id, hold, rtp_port).map_err(ImsEngineError::Sip)?;
        let force_tcp = ua.cfg.transport == SipTransportKind::Tcp || dlg_via_tcp;
        let tp = self.transport.as_mut().ok_or_else(|| ImsEngineError::Io("missing SIP transport".into()))?;
        Self::send_sip_msg(&mut **tp, &mut msg, remote, Some(call_id), force_tcp, true).map(|_| ())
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
        let rx_tag = self.transport.as_deref().and_then(SipTransport::last_rx_transport_tag);
        let Some(msg) = SipMessage::parse(bytes) else {
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!("cell: ims: sip rx parse failed via={} bytes={}", rx_tag.unwrap_or("NONE"), bytes.len()),
            );
            return Err(ImsEngineError::Sip(SipError::InvalidState));
        };
        let ua = self.ua.as_mut().ok_or(ImsEngineError::NotRegistered)?;
        let remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port());

        match &msg.start {
            SipStartLine::Response { code, .. } => {
                let sip_cid = msg.header("Call-ID").unwrap_or("").to_owned();
                if sip_cid == ua.reg_call_id() || msg.cseq().is_some_and(|(_, m)| m == "REGISTER") {
                    let via_tag = format_via_tag("REG", rx_tag);
                    log_sip_summary("rx", &msg, None, &via_tag, bytes.len());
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
                            if self.refresh_in_flight {
                                self.refresh_started_at = Some(Instant::now());
                            }
                            if let Some(tp) = self.transport.as_mut() {
                                Self::send_sip_msg(&mut **tp, &mut register_msg, remote, None, false, false)?;
                            }
                        }
                        RegisterStep::NeedIpsecAndAuth { bundle, pcscf_port_s, mut register_msg } => {
                            let sec_changed = self.active_sec.as_ref() != ua.negotiated_sec.as_ref();
                            if sec_changed || self.ipsec_guard.is_none() {
                                self.ipsec_guard = None;
                                let xfrm_backend = match &self.xfrm_factory {
                                    Some(f) => f(),
                                    None => Box::new(NetlinkXfrmClient::new()),
                                };
                                let guard =
                                    ImsIpsecGuard::install(xfrm_backend, &bundle).map_err(ImsEngineError::Xfrm)?;
                                self.ipsec_guard = Some(guard);
                                self.xfrm_stat_baseline = read_xfrm_stats();
                                self.active_sec = ua.negotiated_sec.clone();
                            }
                            if self.refresh_in_flight {
                                self.refresh_started_at = Some(Instant::now());
                            }
                            let reg_remote = SocketAddr::new(ua.cfg.pcscf_ip, pcscf_port_s);
                            let force_tcp = ua.cfg.transport == SipTransportKind::Tcp;
                            if let Some(tp) = self.transport.as_mut() {
                                let via_tcp = Self::send_sip_msg(
                                    &mut **tp,
                                    &mut register_msg,
                                    reg_remote,
                                    None,
                                    force_tcp,
                                    true,
                                )?;
                                if via_tcp {
                                    ua.cfg.transport = SipTransportKind::Tcp;
                                }
                            }
                        }
                        RegisterStep::Registered { .. } => {
                            self.on_register_200_ok(Instant::now(), &msg);
                            self.send_reg_subscribe_if_enabled();
                        }
                        RegisterStep::Failed { .. } => {
                            self.refresh_in_flight = false;
                            self.refresh_started_at = None;
                            self.reg_status_dirty = true;
                            self.schedule_failed_recovery(Instant::now());
                        }
                    }
                    return Ok((Vec::new(), None));
                }

                if ua.reg_sub_call_id().is_some_and(|cid| cid == sip_cid)
                    || msg.cseq().is_some_and(|(_, m)| m == "SUBSCRIBE")
                {
                    let via_tag = format_via_tag("SUB", rx_tag);
                    log_sip_summary("rx", &msg, None, &via_tag, bytes.len());
                    let exp = msg.header("Expires").map_or_else(|| "-".to_owned(), |v| sanitize_sip_diag_header(v, 32));
                    let sub_state = msg
                        .header("Subscription-State")
                        .map_or_else(|| "-".to_owned(), |v| sanitize_sip_diag_header(v, 64));
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: ims: SUBSCRIBE response code={code} expires={exp} sub_state=\"{sub_state}\""),
                    );
                    return Ok((Vec::new(), None));
                }

                let Some(call_id) = ua.find_call_by_sip_id(&sip_cid) else {
                    let via_tag = format_via_tag("UNK", rx_tag);
                    log_sip_summary("rx", &msg, None, &via_tag, bytes.len());
                    return Ok((Vec::new(), None));
                };
                let via_tag = format_via_tag("DLG", rx_tag);
                log_sip_summary("rx", &msg, Some(call_id), &via_tag, bytes.len());
                let mut dead_sa_retry_tx: Option<PendingInviteTx> = None;
                let mut retry_invite_meta: Option<(String, u16, bool)> = None;
                if msg.cseq().is_some_and(|(_, m)| m == "INVITE") {
                    if (100..200).contains(code) {
                        if let Some(tx) = self.pending_invites.get_mut(&call_id) {
                            tx.got_provisional = true;
                        }
                    } else if *code >= 200 {
                        let removed = self.pending_invites.remove(&call_id);
                        if let Some(tx) = &removed {
                            retry_invite_meta = Some((tx.callee.clone(), tx.rtp_port, tx.silent_test));
                        }
                        if *code == 408 && self.sim_aka.is_some() {
                            if let Some(tx) = removed {
                                if !tx.got_provisional && !tx.sa_retried {
                                    dead_sa_retry_tx = Some(tx);
                                }
                            }
                        }
                    }
                }
                let pem_sendonly = if (180..=183).contains(code) {
                    early_media_sendonly_from_headers(&msg.headers_all("P-Early-Media"))
                } else {
                    None
                };
                let dlg_via_tcp = ua.dialog(call_id).is_some_and(|d| d.via_tcp);
                let force_tcp = ua.cfg.transport == SipTransportKind::Tcp || dlg_via_tcp;
                let actions = ua.handle_call_response(call_id, &msg).map_err(ImsEngineError::Sip)?;
                for act in &actions {
                    match act {
                        SipCallAction::SendMessage(out_msg) => {
                            if let Some(tp) = self.transport.as_mut() {
                                let mut cloned = out_msg.clone();
                                match Self::send_sip_msg(&mut **tp, &mut cloned, remote, Some(call_id), force_tcp, true)
                                {
                                    Ok(via_tcp) => {
                                        if matches!(&cloned.start, SipStartLine::Request { method, .. } if method == "INVITE")
                                        {
                                            if let Some((callee, rtp_port, silent_test)) = retry_invite_meta.take() {
                                                let now = Instant::now();
                                                self.pending_invites.insert(
                                                    call_id,
                                                    PendingInviteTx {
                                                        msg: cloned,
                                                        remote,
                                                        via_tcp,
                                                        started_at: now,
                                                        next_retransmit_at: now + Duration::from_millis(500),
                                                        interval: Duration::from_millis(500),
                                                        got_provisional: false,
                                                        sa_retried: false,
                                                        callee,
                                                        rtp_port,
                                                        silent_test,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        onebridges::log::log(
                                            onebridges::log::Level::Info,
                                            &format!("cell: ims: dialog reply send failed call={call_id}: {e}"),
                                        );
                                    }
                                }
                            }
                        }
                        SipCallAction::StateChanged { call_id, phase, media, .. } => {
                            if matches!(phase, SipCallPhase::Alerting | SipCallPhase::Active | SipCallPhase::Holding) {
                                if let Some(sess) = self.rtp_sessions.get_mut(call_id) {
                                    if let Some(m) = media {
                                        sess.codec = m.codec;
                                        sess.payload_type = m.codec_pt;
                                        sess.amr_octet_aligned = m.amr_octet_aligned;
                                        if let Some(dt) = m.dtmf_pt {
                                            sess.dtmf_pt = dt;
                                        }
                                        sess.remote_addr = Some(SocketAddr::new(m.remote_ip, m.rtp_port));
                                        sess.remote_from_sdp = true;
                                    }
                                    sess.hold = *phase == SipCallPhase::Holding;
                                    if *phase == SipCallPhase::Active {
                                        sess.early_media_sendonly = false;
                                    } else if let Some(sendonly) = pem_sendonly {
                                        sess.early_media_sendonly = sendonly;
                                    }
                                }
                            } else if matches!(phase, SipCallPhase::Ended | SipCallPhase::Failed) {
                                self.pending_invites.remove(call_id);
                                if dead_sa_retry_tx.is_none() {
                                    if let Some(sess) = self.rtp_sessions.remove(call_id) {
                                        sess.send_rtcp_bye();
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(tx) = dead_sa_retry_tx {
                    self.log_xfrm_stats("sip-408-no-provisional");
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!("cell: ims: SIP 408 (no provisional) call={call_id}; rotating SA and retrying once"),
                    );
                    if let Ok(200..=299) = self.recover_sa_and_reregister(Duration::from_secs(3)) {
                        if self
                            .send_invite_attempt(call_id, &tx.callee, tx.rtp_port, tx.silent_test, true, Instant::now())
                            .is_ok()
                        {
                            return Ok((Vec::new(), None));
                        }
                    }
                    self.rtp_sessions.remove(&call_id);
                }
                Ok((actions, None))
            }
            SipStartLine::Request { method, .. } => {
                let via_tag = format_via_tag("REQ", rx_tag);
                log_sip_summary("rx", &msg, None, &via_tag, bytes.len());
                if method == "NOTIFY" {
                    let ev_hdr =
                        msg.header("Event").map_or_else(|| "-".to_owned(), |v| sanitize_sip_diag_header(v, 64));
                    let sub_state = msg
                        .header("Subscription-State")
                        .map_or_else(|| "-".to_owned(), |v| sanitize_sip_diag_header(v, 64));
                    onebridges::log::log(
                        onebridges::log::Level::Info,
                        &format!(
                            "cell: ims: NOTIFY rx via={via_tag} event=\"{ev_hdr}\" sub_state=\"{sub_state}\" body_len={}",
                            msg.body.len()
                        ),
                    );
                }
                let reply_remote = SocketAddr::new(ua.cfg.pcscf_ip, ua.active_pcscf_port_c());
                let (replies, ev) = ua.handle_incoming_request(&msg, 40000).map_err(ImsEngineError::Sip)?;
                if let Some(tp) = self.transport.as_mut() {
                    for r in &replies {
                        let raw = r.encode();
                        tp.send_from_server(&raw, reply_remote).map_err(ImsEngineError::Io)?;
                        log_sip_summary("tx", r, None, "SRV", raw.len());
                    }
                }
                match &ev {
                    Some(SipIncomingEvent::RemoteEnded { call_id }) => {
                        self.pending_invites.remove(call_id);
                        if let Some(sess) = self.rtp_sessions.remove(call_id) {
                            sess.send_rtcp_bye();
                        }
                    }
                    Some(SipIncomingEvent::SmsReceived { .. }) => {
                        self.sms_over_ims_active = true;
                    }
                    _ => {}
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
        Self::send_sip_msg(&mut **tp, &mut msg, remote, None, force_tcp, true)?;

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
                    if (200..300).contains(&code) {
                        self.sms_over_ims_active = true;
                    }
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
        if let Some(plmn) = &mut self.cell_plmn {
            zeroize_string(plmn);
        }
        self.cell_tac = None;
        self.cell_id = None;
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
    use std::sync::atomic::AtomicBool;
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
            assert_eq!(eng.status_flags(), 0x07);

            let sms_res = eng.send_ims_sms_pdu("+15550001111", 5, "smsc", &[1, 2, 3], Duration::from_secs(1)).unwrap();
            assert_eq!(sms_res.sip_code, 202);
            assert_eq!(sms_res.rp_mr, 5);
            assert_eq!(eng.status_flags(), 0x0f);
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

        // 1. Unprotected 1 REGISTER uses UDP; protected 2 REGISTER (>1200 B) and INVITE (>1200 B) use TCP;
        //    small CANCEL/BYE inherits dlg.via_tcp == true and stays on TCP.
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
        assert_eq!(udp_sent.lock().unwrap().len(), 1, "unprotected 1 REGISTER must stay on UDP");
        assert_eq!(tcp_sent.lock().unwrap().len(), 1, "protected 2 REGISTER (>1200 B) should auto-select TCP");
        assert_eq!(eng.ua.as_ref().unwrap().cfg.transport, SipTransportKind::Tcp);
        let reg2_tcp = SipMessage::parse(&tcp_sent.lock().unwrap()[0].0).unwrap();
        assert!(reg2_tcp.header("Via").unwrap().starts_with("SIP/2.0/TCP "));

        eng.dial(1, "611", 40000, true).unwrap();
        assert_eq!(tcp_sent.lock().unwrap().len(), 2, "large INVITE (>1200 B) should use TCP");
        let inv_tcp = SipMessage::parse(&tcp_sent.lock().unwrap()[1].0).unwrap();
        assert!(inv_tcp.header("Via").unwrap().starts_with("SIP/2.0/TCP "));
        assert_eq!(inv_tcp.header("P-Early-Media"), Some("supported"));

        eng.hangup(1).unwrap();
        assert_eq!(tcp_sent.lock().unwrap().len(), 3, "CANCEL on a via_tcp dialog must reuse TCP");
        let cancel_tcp = SipMessage::parse(&tcp_sent.lock().unwrap()[2].0).unwrap();
        assert!(matches!(&cancel_tcp.start, SipStartLine::Request { method, .. } if method == "CANCEL"));

        // Periodic 3 REGISTER due at 50% TTL (60s for Expires: 120) must stick to TCP and Route :6101 (port_s).
        let reg_at = eng.last_registered_at.unwrap();
        assert!(!eng.maybe_refresh_register(reg_at + Duration::from_secs(59)).unwrap());
        assert!(eng.maybe_refresh_register(reg_at + Duration::from_secs(60)).unwrap());
        assert_eq!(udp_sent.lock().unwrap().len(), 1, "refresh 3 REGISTER must not flip back to UDP");
        assert_eq!(tcp_sent.lock().unwrap().len(), 4, "refresh 3 REGISTER must stick to TCP");
        let reg3_tcp = SipMessage::parse(&tcp_sent.lock().unwrap()[3].0).unwrap();
        assert!(reg3_tcp.header("Via").unwrap().starts_with("SIP/2.0/TCP "));
        assert!(reg3_tcp.header("Contact").unwrap().contains(";transport=tcp>"));
        assert_eq!(reg3_tcp.header("Route"), Some("<sip:[2001:1890:1001:2::1]:6101;lr>"));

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

    fn make_register_401_and_200(expires: &str, cseq_ok: &str) -> (SipMessage, SipMessage) {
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
        r200.push_header("CSeq", cseq_ok);
        r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");
        r200.push_header("Expires", expires);
        (r401, r200)
    }

    fn make_test_probe_and_id() -> (ImsProbeResult, IsimIdentity, IpAddr) {
        let pcscf: IpAddr = "2001:1890:1001:2::1".parse().unwrap();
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
        (probe, id, pcscf)
    }

    #[test]
    fn tcp_connect_bound_refuses_ephemeral_fallback_on_busy_port() {
        use std::net::TcpListener;
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = peer.local_addr().unwrap();
        let occupier = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = occupier.local_addr().unwrap().port();
        let err = TcpSipTransport::connect_bound(lo, busy_port, remote, None, Duration::from_millis(200))
            .err()
            .expect("binding to an already-bound local port must fail instead of falling back to port 0");
        assert!(
            err.kind() == std::io::ErrorKind::AddrInUse || err.raw_os_error().is_some(),
            "unexpected bind error: {err}"
        );

        let stats = parse_nonzero_xfrm_stats("XfrmInError 0\nXfrmInNoStates 4\nXfrmOutNoStates 2\n");
        assert_eq!(stats, vec![("XfrmInNoStates", 4), ("XfrmOutNoStates", 2)]);
    }

    type RxQueue = Arc<Mutex<VecDeque<(Vec<u8>, SocketAddr)>>>;

    struct SharedMockTransport {
        sent: SentLog,
        rx: RxQueue,
    }
    impl SipTransport for SharedMockTransport {
        fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
            self.sent.lock().unwrap().push((bytes.to_vec(), remote));
            Ok(())
        }
        fn recv_from(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
            let Some((msg, addr)) = self.rx.lock().unwrap().pop_front() else {
                return Ok(None);
            };
            let n = msg.len().min(buf.len());
            buf[..n].copy_from_slice(&msg[..n]);
            Ok(Some((n, addr)))
        }
    }

    #[test]
    fn capped_600s_refresh_and_4s_timeout_triggers_sa_rotation_and_5060_register() {
        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let xfrm_log = Arc::new(Mutex::new(Vec::new()));
        let rebinds = Arc::new(Mutex::new(Vec::<(u16, u16)>::new()));
        let rx: RxQueue = Arc::new(Mutex::new(VecDeque::from(vec![
            (r401.encode(), SocketAddr::new(pcscf, 5060)),
            (r200.encode(), SocketAddr::new(pcscf, 6101)),
        ])));

        let mut eng = ImsEngine::new();
        assert_eq!(eng.sa_max_age, Duration::from_secs(600));
        eng.set_sim_aka(Some(Arc::new(TestSim)));
        let xf = Arc::clone(&xfrm_log);
        eng.set_xfrm_factory(Some(Arc::new(move || Box::new(MockXfrmBackend(Arc::clone(&xf))))));
        let sent_fac = Arc::clone(&sent);
        let rx_fac = Arc::clone(&rx);
        let reb_fac = Arc::clone(&rebinds);
        eng.set_transport_factory(Some(Arc::new(move |_ip, pc, ps, _ifn| {
            reb_fac.lock().unwrap().push((pc, ps));
            Ok(Box::new(SharedMockTransport { sent: Arc::clone(&sent_fac), rx: Arc::clone(&rx_fac) }))
        })));

        eng.configure(probe, id, Some(Box::new(SharedMockTransport { sent: Arc::clone(&sent), rx: Arc::clone(&rx) })))
            .unwrap();
        let initial_ports_spis = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        assert_eq!(eng.register_live(&TestSim, Duration::from_secs(1)).unwrap(), 200);

        // Even with Expires: 3600 (half=1800s), periodic refresh is capped at 600s.
        let reg_at = eng.last_registered_at.unwrap();
        assert!(!eng.maybe_refresh_register(reg_at + Duration::from_secs(599)).unwrap());
        assert!(eng.maybe_refresh_register(reg_at + Duration::from_secs(600)).unwrap());
        assert!(eng.refresh_in_flight);

        // Before 4s timeout, refresh remains in flight without rotation.
        assert!(!eng.maybe_refresh_register(reg_at + Duration::from_secs(603)).unwrap());
        assert_eq!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), initial_ports_spis);

        // Enqueue fresh 401 + 200 for the recovery :5060 REGISTER, then cross the 4s refresh timeout.
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        assert!(eng.maybe_refresh_register(reg_at + Duration::from_secs(604)).unwrap());
        assert!(!eng.refresh_in_flight);
        assert_eq!(eng.reg_state(), ImsRegState::Registered);

        // Ports & SPIs rotated, transport rebound with new (port_c, port_s), old XFRM SAs torn down, fresh :5060 REGISTER sent.
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), initial_ports_spis);
        assert_eq!(*rebinds.lock().unwrap(), vec![(eng.port_c, eng.port_s)]);
        let xlog = xfrm_log.lock().unwrap();
        assert!(xlog.iter().any(|op| op.starts_with("del_sa:")), "stale XFRM SAs must be torn down: {xlog:?}");
        let sent_log = sent.lock().unwrap();
        let last_two_regs: Vec<_> = sent_log
            .iter()
            .filter_map(|(b, addr)| SipMessage::parse(b).map(|m| (m, *addr)))
            .filter(|(m, _)| matches!(&m.start, SipStartLine::Request { method, .. } if method == "REGISTER"))
            .collect();
        let fresh_init = &last_two_regs[last_two_regs.len() - 2];
        assert_eq!(fresh_init.1.port(), 5060, "recovery REGISTER must start unprotected on :5060");
        assert!(fresh_init.0.header("Via").unwrap().contains(&format!(":{}", eng.port_c)));
    }

    #[test]
    fn dead_sa_invite_408_and_stale_sa_dial_rotate_reregister_and_retry_invite_once() {
        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let xfrm_log = Arc::new(Mutex::new(Vec::new()));
        let rx: RxQueue = Arc::new(Mutex::new(VecDeque::from(vec![
            (r401.encode(), SocketAddr::new(pcscf, 5060)),
            (r200.encode(), SocketAddr::new(pcscf, 6101)),
        ])));

        let mut eng = ImsEngine::new();
        eng.invite_timeout = Duration::from_secs(4);
        eng.set_sim_aka(Some(Arc::new(TestSim)));
        let xf = Arc::clone(&xfrm_log);
        eng.set_xfrm_factory(Some(Arc::new(move || Box::new(MockXfrmBackend(Arc::clone(&xf))))));
        let sent_fac = Arc::clone(&sent);
        let rx_fac = Arc::clone(&rx);
        eng.set_transport_factory(Some(Arc::new(move |_ip, _pc, _ps, _ifn| {
            Ok(Box::new(SharedMockTransport { sent: Arc::clone(&sent_fac), rx: Arc::clone(&rx_fac) }))
        })));

        eng.configure(
            probe.clone(),
            id.clone(),
            Some(Box::new(SharedMockTransport { sent: Arc::clone(&sent), rx: Arc::clone(&rx) })),
        )
        .unwrap();
        assert_eq!(eng.register_live(&TestSim, Duration::from_secs(1)).unwrap(), 200);
        let orig_tuple = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);

        // Dial call 1; no 1xx arrives -> Timer B (408, got_provisional == false) triggers SA rotation + :5060 re-REGISTER + 1 INVITE retry.
        eng.dial(1, "611", 40000, true).unwrap();
        let t_dial = eng.pending_invites[&1].started_at;
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        let first_timeout_actions = eng.tick_timers(t_dial + Duration::from_secs(5));
        assert!(
            first_timeout_actions.is_empty(),
            "first 408 without provisional must auto-retry instead of failing call: {first_timeout_actions:?}"
        );
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), orig_tuple);
        assert_eq!(eng.reg_state(), ImsRegState::Registered);
        assert!(eng.pending_invites.get(&1).is_some_and(|tx| tx.sa_retried));

        // Verify fresh :5060 REGISTER and retried INVITE on the new port_s were both sent.
        let inv_count = sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(b, _)| SipMessage::parse(b))
            .filter(|m| matches!(&m.start, SipStartLine::Request { method, .. } if method == "INVITE"))
            .count();
        assert_eq!(inv_count, 2, "expected initial INVITE + 1 automatic retry after SA rotation");

        // If the retried INVITE also times out with 408, report Call Failed (no second recovery loop).
        let retry_started = eng.pending_invites[&1].started_at;
        let second_timeout_actions = eng.tick_timers(retry_started + Duration::from_secs(5));
        assert_eq!(
            second_timeout_actions,
            vec![SipCallAction::StateChanged { call_id: 1, phase: SipCallPhase::Failed, sip_code: 408, media: None }]
        );

        // Stale SA (> 600s) at dial() time triggers rotation + :5060 re-REGISTER proactively before INVITE.
        eng.sa_max_age = Duration::from_millis(1);
        eng.last_registered_at = Instant::now().checked_sub(Duration::from_secs(1));
        let pre_stale_tuple = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        eng.dial(2, "611", 40002, true).unwrap();
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), pre_stale_tuple);
        assert!(eng.pending_invites.get(&2).is_some_and(|tx| tx.sa_retried));
    }

    #[test]
    fn live_sip_transport_tcp_listener_accepts_drains_eof_and_replies_from_server() {
        use std::net::Shutdown;
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let mut tp = LiveSipTransport::bind(lo, 0, 0, None).unwrap();
        let (_port_c, port_s) = tp.ports();
        let srv_addr = SocketAddr::new(lo, port_s);

        // 1. Accept incoming TCP connection on port_s, read INVITE, and reply via send_from_server over TCP.
        let mut client1 = TcpStream::connect(srv_addr).unwrap();
        client1.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let peer1_addr = client1.local_addr().unwrap();
        let mut inv = SipMessage::request("INVITE", "sip:ue@[127.0.0.1]");
        inv.push_header("CSeq", "1 INVITE");
        client1.write_all(&inv.encode()).unwrap();
        client1.flush().unwrap();

        let mut buf = [0u8; 4096];
        let (n1, src1) = tp.recv_from(&mut buf, Duration::from_millis(500)).unwrap().unwrap();
        assert_eq!(src1, peer1_addr);
        assert_eq!(tp.last_rx_transport_tag(), Some("TCP-S"));
        assert!(SipMessage::parse(&buf[..n1]).is_some());

        let mut r180 = SipMessage::response(180, "Ringing");
        r180.push_header("CSeq", "1 INVITE");
        tp.send_from_server(&r180.encode(), peer1_addr).unwrap();
        let mut reply_buf = [0u8; 512];
        let rn = client1.read(&mut reply_buf).unwrap();
        assert!(reply_buf[..rn].starts_with(b"SIP/2.0 180 Ringing"));

        // 2. Peer writes complete message and immediately closes (FIN) -> non-discarding drain still extracts it!
        let mut client2 = TcpStream::connect(srv_addr).unwrap();
        let peer2_addr = client2.local_addr().unwrap();
        let mut msg2 = SipMessage::request("MESSAGE", "sip:ue@[127.0.0.1]");
        msg2.push_header("CSeq", "2 MESSAGE");
        msg2.body = b"hi".to_vec();
        client2.write_all(&msg2.encode()).unwrap();
        client2.flush().unwrap();
        client2.shutdown(Shutdown::Write).unwrap();

        let (n2, src2) = tp.recv_from(&mut buf, Duration::from_millis(500)).unwrap().unwrap();
        assert_eq!(src2, peer2_addr);
        assert_eq!(tp.last_rx_transport_tag(), Some("TCP-S"));
        let parsed2 = SipMessage::parse(&buf[..n2]).unwrap();
        assert_eq!(parsed2.body, b"hi");

        // Subsequent poll drains/drops EOF stream cleanly without error.
        assert!(tp.recv_from(&mut buf, Duration::from_millis(20)).unwrap().is_none());
        assert_eq!(tp.tcp_servers.len(), 1);
    }

    #[test]
    fn configure_tears_down_ipsec_rotates_tuple_and_sends_60s_keepalive() {
        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let xfrm_log = Arc::new(Mutex::new(Vec::new()));
        let rx: RxQueue = Arc::new(Mutex::new(VecDeque::from(vec![
            (r401.encode(), SocketAddr::new(pcscf, 5060)),
            (r200.encode(), SocketAddr::new(pcscf, 6101)),
        ])));

        let mut eng = ImsEngine::new();
        assert_eq!(eng.keepalive_interval, Duration::from_secs(60));
        assert_eq!(eng.sa_max_age, Duration::from_secs(600));
        assert_eq!(eng.tcp_invite_timeout, Duration::from_secs(5));
        eng.configure(
            probe.clone(),
            id.clone(),
            Some(Box::new(SharedMockTransport { sent: Arc::clone(&sent), rx: Arc::clone(&rx) })),
        )
        .unwrap();
        let xf1 = Arc::clone(&xfrm_log);
        eng.register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::clone(&xf1))), Duration::from_secs(1)).unwrap();

        let reg_at = eng.last_registered_at.unwrap();
        assert!(eng.tick_timers(reg_at + Duration::from_secs(59)).is_empty());
        assert!(!sent.lock().unwrap().iter().any(|(b, _)| b == b"\r\n\r\n"));

        assert!(eng.tick_timers(reg_at + Duration::from_secs(60)).is_empty());
        assert!(sent.lock().unwrap().iter().any(|(b, addr)| b == b"\r\n\r\n" && addr.port() == 6101));

        let prev_tuple = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        let prev_cid = eng.ua.as_ref().unwrap().reg_call_id().to_owned();

        // Re-configuring after a prior attempt tears down old XFRM guard and rotates ports/SPIs/Call-ID.
        eng.configure(probe, id, Some(Box::new(SharedMockTransport { sent: Arc::clone(&sent), rx }))).unwrap();
        assert!(eng.ipsec_guard.is_none());
        assert!(xfrm_log.lock().unwrap().iter().any(|op| op.starts_with("del_sa:")));
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), prev_tuple);
        assert_ne!(eng.ua.as_ref().unwrap().reg_call_id(), prev_cid);
    }

    #[test]
    fn idle_only_keepalive_dead_tcp_recovery_and_5s_tcp_invite_timeout() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct KaControlTransport {
            sent: SentLog,
            rx: RxQueue,
            fail_ka: Arc<AtomicBool>,
            tcp_dropped: Arc<AtomicBool>,
        }
        impl SipTransport for KaControlTransport {
            fn send_to(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
                self.sent.lock().unwrap().push((bytes.to_vec(), remote));
                Ok(())
            }
            fn supports_tcp(&self) -> bool {
                true
            }
            fn send_tcp(&mut self, bytes: &[u8], remote: SocketAddr) -> Result<(), String> {
                self.sent.lock().unwrap().push((bytes.to_vec(), remote));
                Ok(())
            }
            fn send_keepalive(&mut self, remote: SocketAddr) -> Result<(), String> {
                if self.fail_ka.load(Ordering::Relaxed) {
                    self.tcp_dropped.store(true, Ordering::Relaxed);
                    return Err("tcp keepalive failed".into());
                }
                self.sent.lock().unwrap().push((b"\r\n\r\n".to_vec(), remote));
                Ok(())
            }
            fn take_tcp_dropped(&mut self) -> bool {
                self.tcp_dropped.swap(false, Ordering::Relaxed)
            }
            fn recv_from(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<Option<(usize, SocketAddr)>, String> {
                let Some((msg, addr)) = self.rx.lock().unwrap().pop_front() else {
                    return Ok(None);
                };
                let n = msg.len().min(buf.len());
                buf[..n].copy_from_slice(&msg[..n]);
                Ok(Some((n, addr)))
            }
        }

        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let rx: RxQueue = Arc::new(Mutex::new(VecDeque::from(vec![
            (r401.encode(), SocketAddr::new(pcscf, 5060)),
            (r200.encode(), SocketAddr::new(pcscf, 6101)),
        ])));
        let fail_ka = Arc::new(AtomicBool::new(false));
        let tcp_dropped = Arc::new(AtomicBool::new(false));

        let mut eng = ImsEngine::new();
        eng.set_sim_aka(Some(Arc::new(TestSim)));
        eng.set_xfrm_factory(Some(Arc::new(|| Box::new(MockXfrmBackend(Arc::default())))));
        let sent_fac = Arc::clone(&sent);
        let rx_fac = Arc::clone(&rx);
        let fail_fac = Arc::clone(&fail_ka);
        let drop_fac = Arc::clone(&tcp_dropped);
        eng.set_transport_factory(Some(Arc::new(move |_ip, _pc, _ps, _ifn| {
            Ok(Box::new(KaControlTransport {
                sent: Arc::clone(&sent_fac),
                rx: Arc::clone(&rx_fac),
                fail_ka: Arc::clone(&fail_fac),
                tcp_dropped: Arc::clone(&drop_fac),
            }))
        })));
        eng.configure(
            probe,
            id,
            Some(Box::new(KaControlTransport {
                sent: Arc::clone(&sent),
                rx: Arc::clone(&rx),
                fail_ka: Arc::clone(&fail_ka),
                tcp_dropped: Arc::clone(&tcp_dropped),
            })),
        )
        .unwrap();
        assert_eq!(eng.register_live(&TestSim, Duration::from_secs(1)).unwrap(), 200);
        let t_reg = eng.last_registered_at.unwrap();

        // 1. TCP INVITE recovers at 5 s (not at 4 s, well before 16 s UDP invite_timeout).
        eng.dial(1, "611", 40000, true).unwrap();
        assert!(eng.pending_invites[&1].via_tcp);
        let t_dial = eng.pending_invites[&1].started_at;
        assert!(eng.tick_timers(t_dial + Duration::from_secs(4)).is_empty());
        assert!(!eng.pending_invites[&1].sa_retried);
        let tuple_before_5s = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        assert!(eng.tick_timers(t_dial + Duration::from_secs(5)).is_empty());
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), tuple_before_5s);
        assert!(eng.pending_invites[&1].sa_retried);

        // Mark provisional received so call stays active: mid-call CRLF keepalives must be skipped.
        eng.pending_invites.get_mut(&1).unwrap().got_provisional = true;
        let t_ka_base = eng.last_keepalive_at.unwrap();
        let before_ka_count = sent.lock().unwrap().iter().filter(|(b, _)| b == b"\r\n\r\n").count();
        assert!(eng.tick_timers(t_ka_base + Duration::from_secs(60)).is_empty());
        let after_ka_count = sent.lock().unwrap().iter().filter(|(b, _)| b == b"\r\n\r\n").count();
        assert_eq!(after_ka_count, before_ka_count, "active call must skip unsolicited CRLF keepalives");

        // Dead TCP detected during active call must NOT rotate SA mid-call; sets deferred recovery until idle.
        let tuple_during_call = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        tcp_dropped.store(true, Ordering::Relaxed);
        assert!(eng.tick_timers(t_ka_base + Duration::from_secs(61)).is_empty());
        assert_eq!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), tuple_during_call);
        assert!(eng.tcp_needs_idle_recovery);

        // Once call hangs up (idle), next tick proactively rotates SA and re-registers.
        eng.hangup(1).unwrap();
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        assert!(eng.tick_timers(t_ka_base + Duration::from_secs(62)).is_empty());
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), tuple_during_call);
        assert!(!eng.tcp_needs_idle_recovery);

        // Dead TCP keepalive while idle at +60s immediately triggers proactive rotation & re-REGISTER on next tick.
        let tuple_idle = (eng.port_c, eng.port_s, eng.spi_c, eng.spi_s);
        let t_idle_ka = eng.last_keepalive_at.unwrap();
        fail_ka.store(true, Ordering::Relaxed);
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        assert!(eng.tick_timers(t_idle_ka + Duration::from_secs(60)).is_empty());
        assert_ne!((eng.port_c, eng.port_s, eng.spi_c, eng.spi_s), tuple_idle);
        assert_eq!(eng.reg_state(), ImsRegState::Registered);

        // Zero keepalive_interval disables CRLF keepalives even when idle.
        fail_ka.store(false, Ordering::Relaxed);
        eng.keepalive_interval = Duration::ZERO;
        let t_zero_ka = eng.last_keepalive_at.unwrap();
        let before_zero_ka = sent.lock().unwrap().iter().filter(|(b, _)| b == b"\r\n\r\n").count();
        assert!(eng.tick_timers(t_zero_ka + Duration::from_secs(60)).is_empty());
        let after_zero_ka = sent.lock().unwrap().iter().filter(|(b, _)| b == b"\r\n\r\n").count();
        assert_eq!(after_zero_ka, before_zero_ka);
        let _ = t_reg;
    }

    #[test]
    fn failed_registration_recovers_with_bounded_10s_30s_backoff() {
        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");
        let mut r503 = SipMessage::response(503, "Service Unavailable");
        r503.push_header("CSeq", "1 REGISTER");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let rx: RxQueue = Arc::new(Mutex::new(VecDeque::from(vec![(r503.encode(), SocketAddr::new(pcscf, 5060))])));

        let mut eng = ImsEngine::new();
        eng.set_sim_aka(Some(Arc::new(TestSim)));
        eng.set_xfrm_factory(Some(Arc::new(|| Box::new(MockXfrmBackend(Arc::default())))));
        let sent_fac = Arc::clone(&sent);
        let rx_fac = Arc::clone(&rx);
        eng.set_transport_factory(Some(Arc::new(move |_ip, _pc, _ps, _ifn| {
            Ok(Box::new(SharedMockTransport { sent: Arc::clone(&sent_fac), rx: Arc::clone(&rx_fac) }))
        })));
        eng.configure(probe, id, Some(Box::new(SharedMockTransport { sent: Arc::clone(&sent), rx: Arc::clone(&rx) })))
            .unwrap();

        // Initial registration fails with 503 -> Failed state, first retry scheduled at +10s.
        assert_eq!(eng.register_live(&TestSim, Duration::from_secs(1)).unwrap(), 503);
        assert_eq!(eng.reg_state(), ImsRegState::Failed);
        let retry1 = eng.failed_retry_at.unwrap();
        assert!(!eng.maybe_refresh_register(retry1 - Duration::from_secs(1)).unwrap());

        // Retry 1 at +10s fails again with 503 -> next backoff doubles to 20s.
        rx.lock().unwrap().push_back((r503.encode(), SocketAddr::new(pcscf, 5060)));
        assert!(!eng.maybe_refresh_register(retry1).unwrap());
        assert_eq!(eng.reg_state(), ImsRegState::Failed);
        let retry2 = eng.failed_retry_at.unwrap();
        assert_eq!(retry2.duration_since(retry1), Duration::from_secs(20));
        assert!(!eng.maybe_refresh_register(retry2 - Duration::from_secs(1)).unwrap());

        // Retry 2 fails -> next backoff caps at 30s.
        rx.lock().unwrap().push_back((r503.encode(), SocketAddr::new(pcscf, 5060)));
        assert!(!eng.maybe_refresh_register(retry2).unwrap());
        let retry3 = eng.failed_retry_at.unwrap();
        assert_eq!(retry3.duration_since(retry2), Duration::from_secs(30));

        // Retry 3 succeeds -> Registered and backoff resets to 10s.
        {
            let mut q = rx.lock().unwrap();
            q.push_back((r401.encode(), SocketAddr::new(pcscf, 5060)));
            q.push_back((r200.encode(), SocketAddr::new(pcscf, 6101)));
        }
        assert!(eng.maybe_refresh_register(retry3).unwrap());
        assert_eq!(eng.reg_state(), ImsRegState::Registered);
        assert!(eng.failed_retry_at.is_none());
        assert_eq!(eng.failed_retry_backoff, Duration::from_secs(10));
    }

    #[test]
    fn xfrm_stat_deltas_and_privacy_safe_sip_response_diagnostics() {
        let base = parse_xfrm_stats_map("XfrmInError 2\nXfrmInNoStates 4\nXfrmOutNoStates 0\n");
        let cur = parse_xfrm_stats_map("XfrmInError 2\nXfrmInNoStates 7\nXfrmOutNoStates 3\n");
        let formatted = format_xfrm_stats_with_deltas(&cur, &base);
        assert_eq!(formatted, "XfrmInError=2(+0) XfrmInNoStates=7(+3) XfrmOutNoStates=3(+3)");

        let mut r183 = SipMessage::response(183, "Session Progress");
        r183.push_header("Require", "100rel, precondition");
        r183.push_header("Supported", "timer");
        r183.push_header("P-Early-Media", "sendonly");
        r183.push_header("Reason", "SIP ;cause=183 ;text=\"Session Progress\"");
        r183.push_header("Warning", "399 [2001:1890:1001:2::1]:6001 \"sip:+15551234567@ims.att.net\"");
        r183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104 101\r\na=rtpmap:104 AMR-WB/16000\r\na=curr:qos local sendrecv\r\na=des:qos mandatory local sendrecv\r\na=sendrecv\r\n".to_vec();

        let diag = format_sip_response_diag(&r183, 183);
        assert!(diag.contains("require=\"100rel, precondition\""), "{diag}");
        assert!(diag.contains("supported=\"timer\""), "{diag}");
        assert!(diag.contains("p_early_media=\"sendonly\""), "{diag}");
        assert!(diag.contains("reason=\"SIP ;cause=183 ;text='Session Progress'\""), "{diag}");
        assert!(diag.contains("sdp=(codec=AmrWb pt=104 octet_align=false dir=sendrecv"), "{diag}");
        assert!(diag.contains("qos=curr:qos local sendrecv,des:qos mandatory local sendrecv"), "{diag}");
        assert!(!diag.contains("2001:1890"), "{diag}");
        assert!(!diag.contains("5551234567"), "{diag}");
        assert!(!diag.contains("50010"), "{diag}");

        // >= 300 responses log reason phrase, Error-Info, and Retry-After privacy-safely.
        let mut r480 = SipMessage::response(480, "Temporarily Unavailable");
        r480.push_header("Reason", "Q.850;cause=31;text=\"Normal, unspecified\"");
        r480.push_header("Error-Info", "<sip:err@2001:1890:1001:2::1>;param=1");
        r480.push_header("Retry-After", "30");
        let diag480 = format_sip_response_diag(&r480, 480);
        assert!(diag480.contains("phrase=\"Temporarily Unavailable\""), "{diag480}");
        assert!(diag480.contains("reason=\"Q.850;cause=31;text='Normal, unspecified'\""), "{diag480}");
        assert!(diag480.contains("retry_after=\"30\""), "{diag480}");
        assert!(diag480.contains("error_info="), "{diag480}");
        assert!(!diag480.contains("2001:1890"), "{diag480}");

        // PAU shape classifier never exposes phone numbers or IMSIs.
        assert_eq!(classify_pau_shape("sip:310410123456789@ims.mnc410.mcc310.3gppnetwork.org"), "sip:imsi");
        assert_eq!(classify_pau_shape("sip:+15125551234@ims.mnc410.mcc310.3gppnetwork.org"), "sip:+e164");
        assert_eq!(classify_pau_shape("tel:+15125551234"), "tel:+e164");

        assert_eq!(early_media_sendonly_from_headers(&["sendonly"]), Some(true));
        assert_eq!(early_media_sendonly_from_headers(&["sendrecv"]), Some(false));
        assert_eq!(early_media_sendonly_from_headers(&[]), None);
    }

    #[test]
    fn handle_sip_480_cleans_rtp_and_call_even_if_ack_send_fails() {
        #[derive(Clone)]
        struct FailAfterDialTransport {
            fail_send: Arc<AtomicBool>,
        }
        impl SipTransport for FailAfterDialTransport {
            fn send_to(&mut self, _bytes: &[u8], _dst: SocketAddr) -> Result<(), String> {
                if self.fail_send.load(Ordering::Relaxed) {
                    Err("broken tcp".into())
                } else {
                    Ok(())
                }
            }
            fn recv_from(
                &mut self,
                _buf: &mut [u8],
                _timeout: Duration,
            ) -> Result<Option<(usize, SocketAddr)>, String> {
                Ok(None)
            }
        }

        let (probe, id, pcscf) = make_test_probe_and_id();
        let (r401, r200) = make_register_401_and_200("3600", "2 REGISTER");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let rx = VecDeque::from(vec![
            (r401.encode(), SocketAddr::new(pcscf, 5060)),
            (r200.encode(), SocketAddr::new(pcscf, 6101)),
        ]);
        let mut eng = ImsEngine::new();
        eng.configure(probe, id, Some(Box::new(MockTransport { sent, rx }))).unwrap();
        eng.register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::default())), Duration::from_secs(1)).unwrap();

        eng.dial(2, "611", 40000, false).unwrap();
        assert!(eng.rtp_sessions.contains_key(&2));
        let inv_hdrs = eng.ua.as_ref().unwrap().dialog(2).unwrap().sip_call_id.clone();

        // 183 with P-Early-Media: sendonly enables early_media_sendonly, 200/480 cleans up cleanly.
        let mut r183 = SipMessage::response(183, "Session Progress");
        r183.push_header("Call-ID", inv_hdrs.clone());
        r183.push_header("CSeq", "1 INVITE");
        r183.push_header("To", "<sip:611@ims>;tag=srv1");
        r183.push_header("P-Early-Media", "sendonly");
        r183.push_header("Content-Type", "application/sdp");
        r183.body = b"v=0\r\no=- 1 1 IN IP6 2001:1890:1001:2::9\r\ns=-\r\nc=IN IP6 2001:1890:1001:2::9\r\nt=0 0\r\nm=audio 50010 RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\na=sendrecv\r\n".to_vec();
        let _ = eng.handle_sip_bytes(&r183.encode()).unwrap();
        assert!(eng.rtp_sessions[&2].early_media_sendonly);

        // Now force transport send failures during 480 ACK so we verify cleanup still runs!
        let fail_flag = Arc::new(AtomicBool::new(true));
        eng.transport = Some(Box::new(FailAfterDialTransport { fail_send: Arc::clone(&fail_flag) }));

        let mut r480 = SipMessage::response(480, "Temporarily Unavailable");
        r480.push_header("Call-ID", inv_hdrs);
        r480.push_header("CSeq", "1 INVITE");
        r480.push_header("To", "<sip:611@ims>;tag=srv1");
        let (acts, _) = eng.handle_sip_bytes(&r480.encode()).unwrap();
        assert!(acts
            .iter()
            .any(|a| matches!(a, SipCallAction::StateChanged { call_id: 2, phase: SipCallPhase::Failed, .. })));
        assert!(!eng.rtp_sessions.contains_key(&2), "RTP session must be removed on 480 even if ACK send fails");
        assert!(!eng.ua.as_ref().unwrap().has_active_dialogs(), "dialog must be closed on 480");
    }

    #[test]
    fn auto_subscribe_reg_tcp_and_inbound_notify_replies_on_same_tcp_s_stream() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let pcscf_udp = UdpSocket::bind(SocketAddr::new(lo, 0)).unwrap();
        pcscf_udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let pcscf_udp_port = pcscf_udp.local_addr().unwrap().port();
        let pcscf_tcp = TcpListener::bind(SocketAddr::new(lo, 0)).unwrap();
        let pcscf_tcp_port = pcscf_tcp.local_addr().unwrap().port();

        let tp = LiveSipTransport::bind(lo, 0, 0, None).unwrap();
        let (ue_port_c, ue_port_s) = tp.ports();

        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let responder = std::thread::spawn(move || {
            let mut ubuf = [0u8; 4096];
            let (n1, ue_udp_src) = pcscf_udp.recv_from(&mut ubuf).unwrap();
            let reg1 = SipMessage::parse(&ubuf[..n1]).unwrap();
            assert_eq!(reg1.cseq(), Some((1, "REGISTER")));

            let mut r401 = SipMessage::response(401, "Unauthorized");
            for v in reg1.headers_all("Via") {
                r401.push_header("Via", v);
            }
            r401.push_header("From", reg1.header("From").unwrap());
            r401.push_header("To", format!("{};tag=pcscf1", reg1.header("To").unwrap()));
            r401.push_header("Call-ID", reg1.header("Call-ID").unwrap());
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
                format!(
                    "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=7001;spi-s=7002;port-c={pcscf_udp_port};port-s={pcscf_tcp_port}"
                ),
            );
            pcscf_udp.send_to(&r401.encode(), ue_udp_src).unwrap();

            let (stream, peer) = pcscf_tcp.accept().unwrap();
            let mut pcscf_conn = TcpSipTransport::from_stream(stream, peer).unwrap();
            let mut tbuf = [0u8; 4096];
            let (n2, _) = pcscf_conn.recv_from(&mut tbuf, Duration::from_secs(5)).unwrap().unwrap();
            let reg2 = SipMessage::parse(&tbuf[..n2]).unwrap();
            assert_eq!(reg2.cseq(), Some((2, "REGISTER")));
            assert!(reg2.header("Via").unwrap().starts_with("SIP/2.0/TCP "));
            assert_eq!(reg2.header("Route"), Some(format!("<sip:127.0.0.1:{pcscf_tcp_port};lr>").as_str()));
            assert!(reg2.header("Contact").unwrap().contains(";+sip.instance=\"<urn:uuid:"));
            assert_eq!(reg2.header("P-Access-Network-Info"), Some("3GPP-E-UTRAN-FDD"));

            let mut r200 = SipMessage::response(200, "OK");
            for v in reg2.headers_all("Via") {
                r200.push_header("Via", v);
            }
            r200.push_header("From", reg2.header("From").unwrap());
            r200.push_header("To", format!("{};tag=scscf1", reg2.header("To").unwrap()));
            r200.push_header("Call-ID", reg2.header("Call-ID").unwrap());
            r200.push_header("CSeq", "2 REGISTER");
            r200.push_header("Service-Route", "<sip:orig@scscf.att.net;lr>");
            r200.push_header(
                "P-Associated-URI",
                "<tel:+15551234567>, <sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org>",
            );
            pcscf_conn.send_to(&r200.encode(), peer).unwrap();

            let (ns, _) = pcscf_conn.recv_from(&mut tbuf, Duration::from_secs(5)).unwrap().unwrap();
            let sub = SipMessage::parse(&tbuf[..ns]).unwrap();
            assert!(matches!(
                &sub.start,
                SipStartLine::Request { method, uri }
                    if method == "SUBSCRIBE" && uri == "sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org"
            ));
            assert_eq!(sub.header("Event"), Some("reg"));
            assert_eq!(sub.header("Accept"), Some("application/reginfo+xml"));
            assert_eq!(sub.header("Proxy-Require"), Some("sec-agree"));
            assert!(sub.header("Via").unwrap().starts_with("SIP/2.0/TCP "));

            let mut sub_ok = SipMessage::response(200, "OK");
            for v in sub.headers_all("Via") {
                sub_ok.push_header("Via", v);
            }
            sub_ok.push_header("From", sub.header("From").unwrap());
            sub_ok.push_header("To", format!("{};tag=sub200", sub.header("To").unwrap()));
            sub_ok.push_header("Call-ID", sub.header("Call-ID").unwrap());
            sub_ok.push_header("CSeq", sub.header("CSeq").unwrap());
            sub_ok.push_header("Expires", "600000");
            sub_ok.push_header("Subscription-State", "active;expires=600000");
            pcscf_conn.send_to(&sub_ok.encode(), peer).unwrap();

            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });

        let probe = ImsProbeResult {
            ims_pdn_up: true,
            local_ipv4: vec!["127.0.0.1".parse().unwrap()],
            pcscf_addrs: vec![lo],
            ..Default::default()
        };
        let id = IsimIdentity {
            impi: "310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into(),
            domain: "ims.mnc280.mcc310.3gppnetwork.org".into(),
            impu: vec!["sip:310280123456789@ims.mnc280.mcc310.3gppnetwork.org".into()],
            from_isim: true,
        };

        let mut eng = ImsEngine::new();
        eng.configure(probe, id, Some(Box::new(tp))).unwrap();
        eng.port_c = ue_port_c;
        eng.port_s = ue_port_s;
        eng.auto_subscribe_reg = true;
        {
            let ua = eng.ua.as_mut().unwrap();
            ua.cfg.port_c = ue_port_c;
            ua.cfg.port_s = ue_port_s;
            ua.cfg.pcscf_port = pcscf_udp_port;
        }

        let code =
            eng.register(&TestSim, &|| Box::new(MockXfrmBackend(Arc::default())), Duration::from_secs(5)).unwrap();
        assert_eq!(code, 200);
        assert_eq!(eng.ua.as_ref().unwrap().cfg.transport, SipTransportKind::Tcp);
        let sub_cid = eng.ua.as_ref().unwrap().reg_sub_call_id().expect("SUBSCRIBE Call-ID recorded").to_owned();

        let mut buf = [0u8; 4096];
        let (n_sub_ok, _) =
            eng.transport.as_mut().unwrap().recv_from(&mut buf, Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(eng.transport.as_deref().unwrap().last_rx_transport_tag(), Some("TCP-C"));
        let (sub_acts, sub_ev) = eng.handle_sip_bytes(&buf[..n_sub_ok]).unwrap();
        assert!(sub_acts.is_empty() && sub_ev.is_none());

        // Connect two TCP-S streams to port_s (notify_stream first, decoy_stream second) and prove NOTIFY 200 OK
        // routes back over notify_stream via last_rx_peer rather than decoy_stream or UDP.
        let ue_srv_addr = SocketAddr::new(lo, ue_port_s);
        let mut notify_stream = TcpStream::connect(ue_srv_addr).unwrap();
        notify_stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let notify_peer = notify_stream.local_addr().unwrap();
        let mut decoy_stream = TcpStream::connect(ue_srv_addr).unwrap();
        decoy_stream.set_nonblocking(true).unwrap();

        let mut notify =
            SipMessage::request("NOTIFY", &format!("sip:+15551234567@127.0.0.1:{ue_port_s};transport=tcp"));
        notify.push_header("Via", format!("SIP/2.0/TCP 127.0.0.1:{pcscf_tcp_port};branch=z9hG4bK-ntf1"));
        notify.push_header("From", "<sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org>;tag=scscf-ntf");
        notify.push_header("To", "<sip:+15551234567@ims.mnc280.mcc310.3gppnetwork.org>;tag=sub1");
        notify.push_header("Call-ID", sub_cid.clone());
        notify.push_header("CSeq", "1 NOTIFY");
        notify.push_header("Event", "reg");
        notify.push_header("Subscription-State", "active;expires=600000");
        notify.push_header("Content-Type", "application/reginfo+xml");
        notify.body = b"<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\"/>".to_vec();
        notify_stream.write_all(&notify.encode()).unwrap();
        notify_stream.flush().unwrap();

        let (n_ntf, src_ntf) =
            eng.transport.as_mut().unwrap().recv_from(&mut buf, Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(src_ntf, notify_peer);
        assert_eq!(eng.transport.as_deref().unwrap().last_rx_transport_tag(), Some("TCP-S"));
        let (ntf_acts, ntf_ev) = eng.handle_sip_bytes(&buf[..n_ntf]).unwrap();
        assert!(ntf_acts.is_empty() && ntf_ev.is_none());

        let mut notify_rx = TcpSipTransport::from_stream(notify_stream, ue_srv_addr).unwrap();
        let mut reply_buf = [0u8; 4096];
        let (rn, _) = notify_rx.recv_from(&mut reply_buf, Duration::from_secs(5)).unwrap().unwrap();
        let ok = SipMessage::parse(&reply_buf[..rn]).unwrap();
        assert!(matches!(&ok.start, SipStartLine::Response { code: 200, reason } if reason == "OK"));
        assert_eq!(ok.header("CSeq"), Some("1 NOTIFY"));
        assert_eq!(ok.header("Call-ID"), Some(sub_cid.as_str()));
        assert!(ok.header("Contact").is_some());
        assert_eq!(ok.header("P-Access-Network-Info"), Some("3GPP-E-UTRAN-FDD"));

        let mut decoy_buf = [0u8; 64];
        assert!(matches!(decoy_stream.read(&mut decoy_buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        let _ = done_tx.send(());
        responder.join().unwrap();
    }

    #[test]
    fn set_cell_identity_propagates_across_configure_and_stays_redacted() {
        let (probe, id, _pcscf) = make_test_probe_and_id();
        let mut eng = ImsEngine::new();
        eng.set_active_rat(RadioTech::Nr);
        eng.set_cell_identity(Some("310410"), Some(0x001a_2b3c), Some(0x0001_2345_6789));
        eng.configure(probe, id, None).unwrap();

        let pani = eng.ua.as_ref().unwrap().p_access_network_info();
        assert_eq!(pani, "3GPP-NR-FDD;utran-cell-id-3gpp=3104101a2b3c123456789");

        eng.set_active_rat(RadioTech::Lte);
        assert_eq!(
            eng.ua.as_ref().unwrap().p_access_network_info(),
            "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=3104102b3c3456789"
        );

        let eng_dbg = format!("{eng:?}");
        assert!(!eng_dbg.contains("310410") && !eng_dbg.contains("2b3c") && !eng_dbg.contains("3456789"), "{eng_dbg}");

        eng.set_cell_identity(None, None, None);
        assert_eq!(eng.ua.as_ref().unwrap().p_access_network_info(), "3GPP-E-UTRAN-FDD");
    }
}
