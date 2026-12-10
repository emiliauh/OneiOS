// SPDX-License-Identifier: MIT
//! The network bridge (C: net/net.c): the frames of the guest's en0 (virtio-net, UniXNU-droidvm's DroidVMVirtioNet.c
//! and DroidVMVirtioEthernet.cpp in the kernel) to a tap device on One UI's kernel. One UI's Wi-Fi stays associated
//! (wpa_supplicant and the vendor Wi-Fi HAL are init services and keep running in a session); the tap is routed and
//! NATed through the phone's active network by net/oneios-net.sh.
//!
//! iOS configures en0 with DHCP. No DHCP server runs in a session (Android's is in the network stack app, which is
//! gone with zygote), so the bridge answers the guest's DHCP itself: one lease, the tap's host address as router, the
//! configured DNS servers.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use xh_core::bytes::be;
use xh_core::sys::{errno, strerror};

/// Called by the tap's receive thread once a minute, after its `net:` line (xnuhost: `oneios-net.sh follow`, which
/// routes the tap again when the phone's default network changed, Wi-Fi to mobile data or back). The first one set
/// stays. It must not block: the receive thread hands the guest its frames.
static MINUTE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Sets the receive thread's minute call (MINUTE). False: one was set already.
pub fn on_minute(f: Box<dyn Fn() + Send + Sync>) -> bool {
    MINUTE.set(f).is_ok()
}

/// The longest frame (Ethernet, no FCS).
pub const FRAME_MAX: usize = 1514;

/// The guest's en0 as the bridge sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetConfig {
    /// tap name, default "oneios0" (at most 15 bytes)
    pub ifname: String,
    /// en0's address
    pub guest_mac: [u8; 6],
    /// host byte order; defaults 192.168.77.1 / .2 / 255.255.255.0
    pub host_ip: u32,
    pub guest_ip: u32,
    pub netmask: u32,
    /// handed to iOS by the built-in DHCP answer (0: none)
    pub dns: [u32; 2],
    pub lease_s: u32,
    /// answer DHCP in the bridge (default true)
    pub dhcp: bool,
    /// answer the guest's DNS queries through the bridge's own socket (DnsRelay; xnuhost sets it for wifi=tap and
    /// wifi=cell): default false
    pub dns_relay: bool,
    /// interface MTU advertised to the guest in DHCP Option 26 when < 1500 (0: follow tap MTU)
    pub mtu: u16,
    /// strip/prepend 14-byte Ethernet headers around raw IPv4/IPv6 packets for point-to-point `pdp_ip0` links
    /// (`IFF_NOARP | IFF_POINTOPOINT`): default false (`en0`/`en1` remain Ethernet II)
    pub pdp_raw_ip: bool,
}

impl Default for NetConfig {
    fn default() -> NetConfig {
        NetConfig {
            ifname: "oneios0".to_owned(),
            guest_mac: [0; 6],
            host_ip: 0xc0a84d01,  // 192.168.77.1
            guest_ip: 0xc0a84d02, // 192.168.77.2
            netmask: 0xffffff00,
            dns: [0x08080808, 0x01010101], // public DNS: the phone's own resolver is netd's and is not read
            lease_s: 86400,
            dhcp: true,
            dns_relay: false,
            mtu: 0,
            pdp_raw_ip: false,
        }
    }
}

/// Active tap MTU (576..=1500), updated by `oneios-net.sh` / `SetupDataCallResult` so DHCP Option 26 and
/// `DnsRelay` truncation track 464XLAT (e.g. 1436) vs Wi-Fi (1500).
static TAP_MTU: AtomicU16 = AtomicU16::new(1500);

/// Sets the tap MTU used for DHCP Option 26 (`< 1500`) and DNS UDP payload truncation (`0` restores `1500`).
pub fn set_tap_mtu(mtu: u16) {
    let v = if mtu == 0 { 1500 } else { mtu.clamp(576, 1500) };
    TAP_MTU.store(v, Ordering::Relaxed);
}

fn effective_mtu(c: &NetConfig) -> u16 {
    let raw = if c.mtu != 0 { c.mtu } else { TAP_MTU.load(Ordering::Relaxed) };
    raw.clamp(576, 1500)
}

/// Maximum DNS over UDP payload size that fits in one Ethernet frame for `mtu` without IP fragmentation.
pub fn relay_payload_max_for(mtu: u16) -> usize {
    usize::from(mtu.clamp(576, 1500)).saturating_sub(20 + 8).min(FRAME_MAX - 14 - 20 - 8)
}

/// Gets each frame for the guest (from the bridge's receive thread, or from send for a DHCP answer): true when the
/// guest took it, false when it was dropped (its receive ring stayed full: devices::virtio_net).
pub type RxFn = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// A frame sink for the guest's en0: net's tap or fd backend, the phone's Wi-Fi (wifi::wlan), the stand-in radio.
/// Errors are positive errnos.
pub trait NetBackend: Send + Sync {
    /// A frame from the guest.
    fn send(&self, frame: &[u8]) -> Result<(), i32>;
}

/// Makes a backend with the device's receive function (`Net::open_tap` on the phone). None: no network.
pub type NetOpen = Box<dyn FnOnce(&NetConfig, RxFn) -> Option<Box<dyn NetBackend>> + Send>;

// ---- DHCP ---------------------------------------------------------------------------------------

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data.chunks(2).map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0))).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
/// The bridge's own Ethernet address in its answers.
const HOST_MAC: [u8; 6] = [0x02, 0x4f, 0x69, 0x4f, 0x53, 0x01];

/// The DHCP reply to `frame` if it is a DHCPDISCOVER/REQUEST from the guest; None when the frame is not one.
pub fn dhcp_reply(c: &NetConfig, frame: &[u8]) -> Option<Vec<u8>> {
    // Ethernet 14, IPv4 (IHL from the header), UDP 8, BOOTP 236, magic cookie 4, options.
    if frame.len() < 14 + 20 + 8 + 240 || be::u16(frame, 12) != 0x0800 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = usize::from(ip[0] & 15) * 4;
    if ip[0] >> 4 != 4 || ihl < 20 || ip[9] != 17 || frame.len() < 14 + ihl + 8 + 240 {
        return None;
    }
    let udp = &ip[ihl..];
    if be::u16(udp, 0) != 68 || be::u16(udp, 2) != 67 {
        return None;
    }
    let bootp = &udp[8..];
    if bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6 || bootp[236..240] != MAGIC {
        return None;
    }
    let mut kind = 0;
    let mut i = 240;
    while i < bootp.len() {
        match bootp[i] {
            255 => break,
            0 => i += 1,
            option => {
                if i + 2 > bootp.len() || i + 2 + usize::from(bootp[i + 1]) > bootp.len() {
                    return None;
                }
                if option == 53 && bootp[i + 1] == 1 {
                    kind = bootp[i + 2];
                }
                i += 2 + usize::from(bootp[i + 1]);
            }
        }
    }
    let answer = match kind {
        1 => 2,           // DISCOVER -> OFFER
        3 => 5,           // REQUEST -> ACK
        _ => return None, // RELEASE, INFORM, DECLINE: nothing to say
    };

    let mut options = vec![53, 1, answer];
    let mut put = |code: u8, value: u32| {
        options.extend([code, 4]);
        options.extend(value.to_be_bytes());
    };
    put(54, c.host_ip);
    put(51, c.lease_s);
    put(1, c.netmask);
    put(3, c.host_ip);
    let dns: Vec<u32> = c.dns.iter().copied().filter(|&d| d != 0).collect();
    if !dns.is_empty() {
        options.extend([6, 4 * dns.len() as u8]);
        dns.iter().for_each(|d| options.extend(d.to_be_bytes()));
    }
    let mtu = effective_mtu(c);
    if mtu < 1500 {
        options.extend([26, 2]);
        options.extend(mtu.to_be_bytes());
    }
    options.push(255);
    let bootp_out = (240 + options.len()).max(300); // BOOTP's minimum, which some clients insist on
    let mut out = vec![0u8; 14 + 20 + 8 + bootp_out];
    // The client has no address yet: answer to broadcast, as a server does when the flag asks or always may.
    out[..6].fill(0xff);
    out[6..12].copy_from_slice(&HOST_MAC);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    {
        let oip = &mut out[14..34];
        oip[0] = 0x45;
        oip[2..4].copy_from_slice(&((20 + 8 + bootp_out) as u16).to_be_bytes());
        oip[8] = 64;
        oip[9] = 17;
        oip[12..16].copy_from_slice(&c.host_ip.to_be_bytes());
        oip[16..20].copy_from_slice(&[0xff; 4]);
        let sum = checksum(oip);
        oip[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let oudp = &mut out[34..42];
    oudp[0..2].copy_from_slice(&67u16.to_be_bytes());
    oudp[2..4].copy_from_slice(&68u16.to_be_bytes());
    oudp[4..6].copy_from_slice(&((8 + bootp_out) as u16).to_be_bytes()); // checksum 0: none (IPv4)
    let ob = &mut out[42..];
    ob[..3].copy_from_slice(&[2, 1, 6]);
    ob[4..8].copy_from_slice(&bootp[4..8]); // xid
    ob[10..12].copy_from_slice(&bootp[10..12]); // flags
    ob[16..20].copy_from_slice(&c.guest_ip.to_be_bytes()); // yiaddr
    ob[20..24].copy_from_slice(&c.host_ip.to_be_bytes()); // siaddr
    ob[28..44].copy_from_slice(&bootp[28..44]); // chaddr
    ob[236..240].copy_from_slice(&MAGIC);
    ob[240..240 + options.len()].copy_from_slice(&options);
    Some(out)
}

// ---- back ends ----------------------------------------------------------------------------------
/// The tap (or a descriptor that carries one frame per read/write) and its receive thread.
pub struct Net {
    config: NetConfig,
    fd: Arc<OwnedFd>,
    rx: RxFn,
    tap_mac: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
    wake: OwnedFd,
    thread: Option<JoinHandle<()>>,
    counts: Arc<Counts>,
    /// The guest's DNS through the bridge's own UDP socket (`config.dns_relay`), or None.
    relay: Option<DnsRelay>,
}

#[cfg(test)]
impl Net {
    pub(crate) fn relay_servers(&self, asked: [u8; 4]) -> Vec<[u8; 4]> {
        self.relay.as_ref().map_or_else(Vec::new, |r| r.servers(asked))
    }
}

/// How far the guest's frames go, for the `net: 60 s:` line (the receive thread writes it; kind.rs says why). Every
/// field counts since the last line.
#[derive(Default)]
pub struct Counts {
    /// From the guest, by kind (kind::Kind's order): ARP, DHCP, DNS, TCP SYN, other IPv4, IPv6, other.
    from_guest: [AtomicU64; 7],
    /// DHCP requests the bridge answered, and the answers the guest took (its receive function said true).
    dhcp_answered: AtomicU64,
    dhcp_taken: AtomicU64,
    /// Frames written to the tap, writes that failed, the last failure's errno, and outbound IPv4/IPv6 frames
    /// whose TTL/Hop Limit was incremented by 1 before tap write.
    to_tap: AtomicU64,
    tap_errors: AtomicU64,
    tap_last_errno: AtomicU64,
    ttl_compensated: AtomicU64,
    /// Frames read from the tap, and of them handed to the guest, dropped (its receive ring full), and oversize (> 1514 B).
    from_tap: AtomicU64,
    to_guest: AtomicU64,
    guest_dropped: AtomicU64,
    tap_oversize: AtomicU64,
    /// The frames from the tap by kind (BACK_NAMES), the last DNS error's RCODE, where they were addressed (en0's
    /// address as the guest's last frame gave it; broadcast or multicast; another address), and the checksums
    /// repair_checksums set right (IPv4 header, UDP or TCP).
    back: [AtomicU64; BACK_NAMES.len()],
    dns_last_rcode: AtomicU64,
    back_to: [AtomicU64; 3],
    repaired_ip: AtomicU64,
    repaired_l4: AtomicU64,
    /// en0's address: the source of the guest's last frame (48 bits, 0: none yet), and how often it changed.
    guest_mac: AtomicU64,
    guest_mac_changes: AtomicU64,
    /// The last ICMP unreachable from the tap, as text: who sent it, its code, the packet it quotes (kind.rs
    /// `unreachable`). Kept across lines (the last one seen), so a line says what the errors are about.
    last_unreachable: std::sync::Mutex<String>,
    /// DNS queries the relay took (DnsRelay), the answers it handed the guest, the answers dropped by a full ring,
    /// the sends that failed, and the servers it asks (text, kept across lines).
    dns_relayed: AtomicU64,
    dns_relay_answers: AtomicU64,
    relay_dropped: AtomicU64,
    dns_relay_failed: AtomicU64,
    dns_relay_servers: std::sync::Mutex<String>,
}

/// The `back:` part's kinds, in Counts::back's order.
const BACK_NAMES: [&str; 11] = [
    "arp",
    "dns answers",
    "dns empty",
    "dns errors",
    "icmp unreachable",
    "icmp other",
    "tcp",
    "udp",
    "ipv4 other",
    "ipv6",
    "other",
];

fn mac_value(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |m, &b| m << 8 | u64::from(b))
}

fn mac_bytes(mac: u64) -> [u8; 6] {
    let b = mac.to_be_bytes();
    [b[2], b[3], b[4], b[5], b[6], b[7]]
}

fn mac_text(mac: u64) -> String {
    let b = mac_bytes(mac);
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
}

impl Counts {
    fn take(a: &AtomicU64) -> u64 {
        a.swap(0, Ordering::Relaxed)
    }

    /// The line's text, and the counters back to zero. None: nothing happened since the last line.
    pub fn line(&self, seconds: u64) -> Option<String> {
        let g: Vec<u64> = self.from_guest.iter().map(Counts::take).collect();
        let (answered, taken) = (Counts::take(&self.dhcp_answered), Counts::take(&self.dhcp_taken));
        let (to_tap, errors, ttl_comp) =
            (Counts::take(&self.to_tap), Counts::take(&self.tap_errors), Counts::take(&self.ttl_compensated));
        let last = self.tap_last_errno.load(Ordering::Relaxed);
        let (from_tap, to_guest, dropped, oversize) = (
            Counts::take(&self.from_tap),
            Counts::take(&self.to_guest),
            Counts::take(&self.guest_dropped),
            Counts::take(&self.tap_oversize),
        );
        let total: u64 = g.iter().sum();
        let (relayed, relay_answers, relay_dropped, relay_failed) = (
            Counts::take(&self.dns_relayed),
            Counts::take(&self.dns_relay_answers),
            Counts::take(&self.relay_dropped),
            Counts::take(&self.dns_relay_failed),
        );
        if total == 0 && from_tap == 0 && answered == 0 && relay_answers == 0 && relay_dropped == 0 && ttl_comp == 0 {
            return None;
        }
        let back: Vec<u64> = self.back.iter().map(Counts::take).collect();
        let to: Vec<u64> = self.back_to.iter().map(Counts::take).collect();
        let (ip, l4) = (Counts::take(&self.repaired_ip), Counts::take(&self.repaired_l4));
        let mut tail = String::new();
        if from_tap > 0 {
            let kinds: Vec<String> =
                BACK_NAMES.iter().zip(&back).filter(|(_, n)| **n > 0).map(|(k, n)| format!("{k} {n}")).collect();
            let rcode = if back[3] > 0 {
                format!(" (last rcode {})", self.dns_last_rcode.load(Ordering::Relaxed))
            } else {
                String::new()
            };
            tail = format!(
                "; back: {}{rcode}; to en0's address {}, broadcast or multicast {}, elsewhere {}; checksums set right: \
                 ip {ip}, udp or tcp {l4}",
                kinds.join(", "),
                to[0],
                to[1],
                to[2]
            );
        }
        if back[4] > 0 {
            if let Ok(u) = self.last_unreachable.lock() {
                tail += &format!("; last unreachable: {u}");
            }
        }
        if relayed + relay_answers + relay_dropped + relay_failed > 0 {
            let servers = self.dns_relay_servers.lock().map(|s| s.clone()).unwrap_or_default();
            let drop_part = if relay_dropped > 0 { format!(", {relay_dropped} dropped") } else { String::new() };
            tail += &format!(
                "; dns relay: {relayed} asked, {relay_answers} answered{drop_part}, {relay_failed} sends failed (servers {servers})"
            );
        }
        let mac = self.guest_mac.load(Ordering::Relaxed);
        if mac != 0 {
            tail += &format!("; en0 {} ({} changes)", mac_text(mac), self.guest_mac_changes.load(Ordering::Relaxed));
        }
        let oversize_part = if oversize > 0 { format!(", oversize {oversize}") } else { String::new() };
        Some(
            format!(
                "net: {seconds} s: from the guest {total} (arp {}, dhcp {}, dns {}, tcp syn {}, ipv4 other {}, ipv6 {}, other \
                 {}); dhcp answered {answered}, taken {taken}; to the tap {to_tap} ({errors} failed{}); ttl_comp {ttl_comp}; from the tap \
                 {from_tap}: to the guest {to_guest}, dropped {dropped}{oversize_part}",
                g[0],
                g[1],
                g[2],
                g[3],
                g[4],
                g[5],
                g[6],
                if errors > 0 { format!(", last {}", strerror(last as i32)) } else { String::new() }
            ) + &tail,
        )
    }

    fn guest_frame(&self, frame: &[u8]) {
        if let Some(src) = frame.get(6..12).filter(|s| s[0] & 1 == 0) {
            let mac = mac_value(src);
            let was = self.guest_mac.swap(mac, Ordering::Relaxed);
            if was != 0 && was != mac {
                self.guest_mac_changes.fetch_add(1, Ordering::Relaxed);
            }
        }
        let i = match super::kind::classify(frame) {
            super::kind::Kind::Arp => 0,
            super::kind::Kind::Dhcp => 1,
            super::kind::Kind::Dns => 2,
            super::kind::Kind::TcpSyn => 3,
            super::kind::Kind::Ipv4 => 4,
            super::kind::Kind::Ipv6 => 5,
            super::kind::Kind::Other => 6,
        };
        self.from_guest[i].fetch_add(1, Ordering::Relaxed);
    }

    /// A frame from the tap: its kind and address counted, its checksums set right where they are wrong.
    fn back_frame(&self, frame: &mut [u8]) {
        use super::kind::Back;
        let i = match super::kind::classify_back(frame) {
            Back::Arp => 0,
            Back::Dns { rcode: 0, answers } if answers > 0 => 1,
            Back::Dns { rcode: 0, .. } => 2,
            Back::Dns { rcode, .. } => {
                self.dns_last_rcode.store(u64::from(rcode), Ordering::Relaxed);
                3
            }
            Back::Icmp { kind: 3 } => {
                if let (Some(u), Ok(mut last)) = (super::kind::unreachable(frame), self.last_unreachable.lock()) {
                    let what = match u.code {
                        0 => "net",
                        1 => "host",
                        3 => "port",
                        4 => "fragmentation needed",
                        9 | 10 | 13 => "prohibited",
                        _ => "other",
                    };
                    let protocol = match u.protocol {
                        6 => "tcp",
                        17 => "udp",
                        1 => "icmp",
                        _ => "ip",
                    };
                    *last = format!(
                        "from {}, code {} ({what}), about {protocol} to {}:{}",
                        super::kind::ip_text(u.from),
                        u.code,
                        super::kind::ip_text(u.to),
                        u.port
                    );
                }
                4
            }
            Back::Icmp { .. } => 5,
            Back::Tcp => 6,
            Back::Udp => 7,
            Back::Ipv4 => 8,
            Back::Ipv6 => 9,
            Back::Other => 10,
        };
        self.back[i].fetch_add(1, Ordering::Relaxed);
        let to = match frame.get(..6) {
            Some(d) if d[0] & 1 == 1 => 1,
            Some(d) if mac_value(d) == self.guest_mac.load(Ordering::Relaxed) => 0,
            _ => 2,
        };
        self.back_to[to].fetch_add(1, Ordering::Relaxed);
        let r = super::kind::repair_checksums(frame);
        if r.ip {
            self.repaired_ip.fetch_add(1, Ordering::Relaxed);
        }
        if r.l4 {
            self.repaired_l4.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net").field("config", &self.config).finish_non_exhaustive()
    }
}

/// Seconds between two `net:` lines (a line only when something moved).
const COUNTS_PERIOD_S: u64 = 60;

fn encapsulate_raw_ip_into(
    dst_mac: [u8; 6],
    guest_mac: [u8; 6],
    pkt: &[u8],
    out: &mut [u8; FRAME_MAX],
) -> Result<usize, i32> {
    if pkt.len() > FRAME_MAX - 14 {
        return Err(libc::EINVAL);
    }
    let ethertype: u16 = if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        0x0800
    } else if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        0x86dd
    } else {
        return Err(libc::EINVAL);
    };
    out[..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&guest_mac);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
    let total = 14 + pkt.len();
    out[14..total].copy_from_slice(pkt);
    Ok(total)
}

/// Compensates for the Linux forwarding hop (`TTL`/`Hop Limit` decrement by 1) on guest egress packets so carrier
/// networks do not detect `TTL=63` as tethered hotspot traffic.
pub fn compensate_forwarded_hop_limit(frame: &mut [u8], host_ip: Option<[u8; 4]>) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    match ethertype {
        0x0800 => {
            if frame.len() < 34 {
                return false;
            }
            let ip = &mut frame[14..];
            if (ip[0] >> 4) != 4 {
                return false;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ip.len() < ihl {
                return false;
            }
            let dst = [ip[16], ip[17], ip[18], ip[19]];
            if Some(dst) == host_ip
                || dst[0] >= 224
                || dst == [255, 255, 255, 255]
                || dst == [0, 0, 0, 0]
                || dst[0] == 127
            {
                return false;
            }
            let ttl = ip[8];
            if !(2..255).contains(&ttl) {
                return false;
            }
            ip[8] = ttl + 1;
            let old = u16::from_be_bytes([ip[10], ip[11]]);
            let sum = u32::from(!old) + 0x0100u32;
            let folded = (sum & 0xffff) + (sum >> 16);
            let mut new = !(folded as u16);
            if new == 0xffff {
                new = 0;
            }
            ip[10..12].copy_from_slice(&new.to_be_bytes());
            true
        }
        0x86dd => {
            if frame.len() < 54 {
                return false;
            }
            let ip = &mut frame[14..];
            if (ip[0] >> 4) != 6 {
                return false;
            }
            let dst = &ip[24..40];
            let is_loopback = dst[..15] == [0u8; 15] && (dst[15] == 0 || dst[15] == 1);
            if dst[0] == 0xff || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80) || is_loopback {
                return false;
            }
            if !(2..255).contains(&ip[7]) {
                return false;
            }
            ip[7] += 1;
            true
        }
        _ => false,
    }
}

fn set_nonblocking(fd: std::os::fd::RawFd) {
    // SAFETY: `fd` is an open file descriptor owned by `Net`/`DnsRelay`.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 && (flags & libc::O_NONBLOCK) == 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

const DEFAULT_PDP_GUEST_MAC: [u8; 6] = [0x02, 0x4f, 0x69, 0x4f, 0x53, 0x02];

/// Answers an Ethernet IPv4 ARP request from the TAP interface for `c.guest_ip` when `pdp_raw_ip` is active
/// (`pdp_ip0` is `IFF_NOARP | IFF_POINTOPOINT`, so Linux would otherwise fail neighbor resolution for return traffic).
/// Returns `(requester_mac, reply_frame)`.
fn pdp_arp_reply(c: &NetConfig, frame: &[u8]) -> Option<([u8; 6], Vec<u8>)> {
    if frame.len() < 42 || be::u16(frame, 12) != 0x0806 {
        return None;
    }
    let arp = &frame[14..42];
    if be::u16(arp, 0) != 1 || be::u16(arp, 2) != 0x0800 || arp[4] != 6 || arp[5] != 4 || be::u16(arp, 6) != 1 {
        return None;
    }
    if arp[24..28] != c.guest_ip.to_be_bytes() {
        return None;
    }
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&arp[8..14]);
    let guest_mac =
        if c.guest_mac == [0; 6] || (c.guest_mac[0] & 1) != 0 { DEFAULT_PDP_GUEST_MAC } else { c.guest_mac };
    let mut out = Vec::with_capacity(42);
    out.extend_from_slice(&sha);
    out.extend_from_slice(&guest_mac);
    out.extend_from_slice(&0x0806u16.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
    out.extend_from_slice(&guest_mac);
    out.extend_from_slice(&c.guest_ip.to_be_bytes());
    out.extend_from_slice(&sha);
    out.extend_from_slice(&arp[14..18]);
    Some((sha, out))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn query_tap_mac(ifname: &str) -> Option<[u8; 6]> {
    const SIOCGIFHWADDR: u32 = 0x8927;
    // SAFETY: socket(2) with constant arguments; wrapped in `OwnedFd` below.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a newly created AF_INET socket descriptor.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut r = [0u8; 40];
    let name = crate::log::truncate(ifname, 15).as_bytes();
    r[..name.len()].copy_from_slice(name);
    // SAFETY: `r` is a 40-byte `struct ifreq` buffer for `SIOCGIFHWADDR`.
    if unsafe { xh_core::ioctl::ioctl(sock.as_raw_fd(), SIOCGIFHWADDR, r.as_mut_ptr()) }.is_err() {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&r[18..24]);
    (mac != [0; 6] && (mac[0] & 1) == 0).then_some(mac)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn query_tap_mac(_ifname: &str) -> Option<[u8; 6]> {
    None
}

fn deliver_rx_frame(pdp_raw_ip: bool, rx: &RxFn, frame: &[u8]) -> Option<bool> {
    if !pdp_raw_ip {
        return Some(rx(frame));
    }
    if frame.len() < 14 {
        return None;
    }
    let ethertype = be::u16(frame, 12);
    if ethertype == 0x0800 || ethertype == 0x86dd {
        Some(rx(&frame[14..]))
    } else {
        // Drop ARP (0x0806) and non-IP Ethernet chatter cleanly on IFF_NOARP | IFF_POINTOPOINT links.
        None
    }
}

fn receiver(
    fd: Arc<OwnedFd>,
    wake: OwnedFd,
    running: Arc<AtomicBool>,
    rx: RxFn,
    counts: Arc<Counts>,
    config: NetConfig,
    tap_mac: Arc<AtomicU64>,
) {
    const RX_BATCH_MAX: usize = 64;
    set_nonblocking(fd.as_raw_fd());
    let mut frame = [0u8; FRAME_MAX + 64];
    let mut fds = [
        libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];
    let mut since = std::time::Instant::now();
    while running.load(Ordering::Acquire) {
        if since.elapsed().as_secs() >= COUNTS_PERIOD_S {
            if let Some(line) = counts.line(since.elapsed().as_secs()) {
                crate::br_info!("{line}");
            }
            if let Some(minute) = MINUTE.get() {
                minute();
            }
            since = std::time::Instant::now();
        }
        if xh_core::fd::poll_slice(&mut fds, (COUNTS_PERIOD_S * 1000) as i32, true).is_err() {
            break;
        }
        if fds[1].revents != 0 {
            break; // the bridge closes
        }
        if fds[0].revents & libc::POLLIN == 0 {
            if fds[0].revents != 0 {
                break;
            }
            continue;
        }
        let mut eof_or_fatal = false;
        for _ in 0..RX_BATCH_MAX {
            // SAFETY: `frame` is a writable buffer of its length.
            let got = unsafe { libc::read(fd.as_raw_fd(), frame.as_mut_ptr().cast(), frame.len()) };
            if got > 0 {
                let n = got as usize;
                counts.from_tap.fetch_add(1, Ordering::Relaxed);
                if n > FRAME_MAX {
                    counts.tap_oversize.fetch_add(1, Ordering::Relaxed);
                }
                counts.back_frame(&mut frame[..n]);
                if config.pdp_raw_ip {
                    if let Some((req_mac, reply)) = pdp_arp_reply(&config, &frame[..n]) {
                        if req_mac != [0; 6] && (req_mac[0] & 1) == 0 {
                            tap_mac.store(mac_value(&req_mac), Ordering::Relaxed);
                        }
                        // SAFETY: `reply` is a valid buffer of its length.
                        if unsafe { libc::write(fd.as_raw_fd(), reply.as_ptr().cast(), reply.len()) } < 0 {
                            let e = errno();
                            counts.tap_errors.fetch_add(1, Ordering::Relaxed);
                            counts.tap_last_errno.store(e as u64, Ordering::Relaxed);
                        } else {
                            counts.to_tap.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                match deliver_rx_frame(config.pdp_raw_ip, &rx, &frame[..n]) {
                    Some(true) => {
                        counts.to_guest.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(false) => {
                        counts.guest_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    None => {}
                }
            } else if got < 0 && errno() == libc::EINTR {
                continue;
            } else if got < 0 && {
                let e = errno();
                e == libc::EAGAIN || e == libc::EWOULDBLOCK
            } {
                break;
            } else {
                eof_or_fatal = true;
                break;
            }
        }
        if eof_or_fatal {
            break;
        }
    }
}

// ---- DNS relay ----------------------------------------------------------------------------------

/// The uplink's gateway, the relay's first server (xnuhost sets it from `oneios-net.sh`'s `gateway:` line at each `up`;
/// 0: none, as on mobile data's point-to-point links). A home router answers DNS for its network, also where it refuses
/// public servers.
static RELAY_GATEWAY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static RELAY_UPLINK: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static RELAY_UPLINK_GEN: AtomicU64 = AtomicU64::new(0);
static RELAY_SERVERS: std::sync::Mutex<Vec<[u8; 4]>> = std::sync::Mutex::new(Vec::new());

/// Sets the relay's gateway (None: there is none).
pub fn set_dns_gateway(ip: Option<[u8; 4]>) {
    RELAY_GATEWAY.store(ip.map_or(0, u32::from_be_bytes), Ordering::Relaxed);
}

/// Binds the DNS relay socket to `iface` (None: default host routing) so cellular `wifi=cell` queries hit the
/// active uplink even when `wlan0` still owns Android's default policy rule `31000`.
pub fn set_dns_uplink(iface: Option<&str>) {
    let next = iface.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let mut guard = RELAY_UPLINK.lock().unwrap_or_else(|e| e.into_inner());
    if *guard != next {
        *guard = next;
        RELAY_UPLINK_GEN.fetch_add(1, Ordering::Release);
    }
}

/// Sets carrier/uplink DNS IPv4 servers (from `IRadioData` `SetupDataCallResult.dnses`) preferred before public DNS.
pub fn set_dns_servers(servers: &[[u8; 4]]) {
    let mut clean = Vec::new();
    for &ip in servers {
        let addr = std::net::Ipv4Addr::from(ip);
        if !addr.is_unspecified() && !addr.is_loopback() && !addr.is_multicast() && !clean.contains(&ip) {
            clean.push(ip);
        }
    }
    *RELAY_SERVERS.lock().unwrap_or_else(|e| e.into_inner()) = clean;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_socket_device(fd: std::os::fd::RawFd, iface: Option<&str>) -> bool {
    let bytes = iface.unwrap_or("").as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        return false;
    }
    let mut name = [0u8; libc::IFNAMSIZ];
    name[..bytes.len()].copy_from_slice(bytes);
    let len = if bytes.is_empty() { 0 } else { (bytes.len() + 1) as libc::socklen_t };
    // SAFETY: `name` is a NUL-terminated buffer within `IFNAMSIZ` bytes.
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_ptr().cast(), len) == 0 }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_socket_device(_fd: std::os::fd::RawFd, _iface: Option<&str>) -> bool {
    false
}

/// A query the relay sent on: whom to answer, which ID, and any untried fallback servers after `RELAY_FALLBACK_DELAY`.
struct Pending {
    guest_mac: [u8; 6],
    router_mac: [u8; 6],
    guest_ip: [u8; 4],
    server: [u8; 4],
    port: u16,
    id: u16,
    at: Instant,
    message: Vec<u8>,
    fallbacks: Vec<[u8; 4]>,
    fallback_sent: bool,
}

/// The guest's DNS over the bridge's own UDP socket (why: kind.rs `DnsQuery`). Each query goes first to the top
/// server in the prioritized list; if no answer arrives within `RELAY_FALLBACK_DELAY` (180 ms), any remaining fallback
/// servers are queried then, preventing an initial packet burst on cellular uplinks.
struct DnsRelay {
    sock: Arc<OwnedFd>,
    pending: Arc<std::sync::Mutex<std::collections::HashMap<u16, Pending>>>,
    next: std::sync::atomic::AtomicU32,
    public: Vec<[u8; 4]>,
    net: (u32, u32),
    bound_gen: Arc<AtomicU64>,
    bound_iface: Arc<std::sync::Mutex<Option<String>>>,
    running: Arc<AtomicBool>,
    wake: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

/// Delay before fanning a DNS query out to secondary servers when the primary server has not answered yet.
const RELAY_FALLBACK_DELAY: Duration = Duration::from_millis(180);

/// Queries older than this are forgotten (the guest asked again long before).
const RELAY_PENDING_S: u64 = 10;

fn send_dns_udp(
    sock: &OwnedFd,
    bound_iface: &std::sync::Mutex<Option<String>>,
    bound_gen: &AtomicU64,
    server: [u8; 4],
    message: &[u8],
    counts: &Counts,
) -> bool {
    let to = sockaddr(server, 53);
    let send_once = || {
        // SAFETY: a valid buffer of its length and a sockaddr_in of its size.
        unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                libc::MSG_DONTWAIT,
                std::ptr::addr_of!(to).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    };
    let mut n = send_once();
    if n < 0 {
        let err = errno();
        if matches!(err, libc::ENETUNREACH | libc::ENODEV | libc::EINVAL | libc::EPERM) {
            let mut bound = bound_iface.lock().unwrap_or_else(|e| e.into_inner());
            if bound.take().is_some() {
                let _ = bind_socket_device(sock.as_raw_fd(), None);
                // Force future queries to re-attempt SO_BINDTODEVICE once the interface settles.
                bound_gen.store(u64::MAX, Ordering::Release);
                n = send_once();
            }
        }
    }
    if n < 0 {
        counts.dns_relay_failed.fetch_add(1, Ordering::Relaxed);
        false
    } else {
        true
    }
}

fn sockaddr(ip: [u8; 4], port: u16) -> libc::sockaddr_in {
    // SAFETY: sockaddr_in is plain data; all zeroes is a valid value, its fields set below.
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_port = port.to_be();
    a.sin_addr.s_addr = u32::from_ne_bytes(ip);
    a
}

impl DnsRelay {
    fn open(c: &NetConfig, rx: RxFn, counts: Arc<Counts>) -> Option<DnsRelay> {
        // SAFETY: socket(2) with constant arguments; the descriptor is owned right after.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            crate::br_error!("net: dns relay off: socket: {}", strerror(errno()));
            return None;
        }
        // SAFETY: a descriptor socket(2) just gave and nothing else owns.
        let sock = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        let (wake_rx, wake_tx) = xh_core::fd::pipe(libc::O_CLOEXEC).ok()?;
        set_nonblocking(wake_rx.as_raw_fd());
        set_nonblocking(wake_tx.as_raw_fd());
        let pending = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let running = Arc::new(AtomicBool::new(true));
        let bound_gen = Arc::new(AtomicU64::new(u64::MAX));
        let bound_iface = Arc::new(std::sync::Mutex::new(None));
        let thread = {
            let (sock, pending, running, bound_gen, bound_iface) = (
                Arc::clone(&sock),
                Arc::clone(&pending),
                Arc::clone(&running),
                Arc::clone(&bound_gen),
                Arc::clone(&bound_iface),
            );
            std::thread::Builder::new()
                .name("net-dns".into())
                .spawn(move || relay_receiver(sock, wake_rx, running, pending, rx, counts, bound_iface, bound_gen))
                .ok()?
        };
        // The first ID from the clock, so the relay's IDs are not 0, 1, 2 after every boot.
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let relay = DnsRelay {
            sock,
            pending,
            next: std::sync::atomic::AtomicU32::new(seed),
            public: c.dns.iter().filter(|&&d| d != 0).map(|d| d.to_be_bytes()).collect(),
            net: (c.host_ip, c.netmask),
            bound_gen,
            bound_iface,
            running,
            wake: wake_tx,
            thread: Some(thread),
        };
        relay.sync_uplink();
        Some(relay)
    }

    /// The servers for a query to `asked`: the gateway, `asked` (a unicast address off the tap's network), any active
    /// carrier DNS servers, and the configured public ones; each once.
    fn servers(&self, asked: [u8; 4]) -> Vec<[u8; 4]> {
        let mut v: Vec<[u8; 4]> = Vec::with_capacity(6);
        let gateway = RELAY_GATEWAY.load(Ordering::Relaxed);
        if gateway != 0 {
            v.push(gateway.to_be_bytes());
        }
        let a = u32::from_be_bytes(asked);
        if a != 0 && asked[0] < 224 && a & self.net.1 != self.net.0 & self.net.1 {
            v.push(asked);
        }
        for d in RELAY_SERVERS.lock().unwrap_or_else(|e| e.into_inner()).iter().copied() {
            let da = u32::from_be_bytes(d);
            if da & self.net.1 != self.net.0 & self.net.1 && !v.contains(&d) {
                v.push(d);
            }
        }
        for d in &self.public {
            if !v.contains(d) {
                v.push(*d);
            }
        }
        v
    }

    fn sync_uplink(&self) {
        let gen = RELAY_UPLINK_GEN.load(Ordering::Acquire);
        if self.bound_gen.load(Ordering::Acquire) == gen {
            return;
        }
        let target = RELAY_UPLINK.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match target.as_deref() {
            Some(iface) => {
                if bind_socket_device(self.sock.as_raw_fd(), Some(iface)) {
                    let mut bound = self.bound_iface.lock().unwrap_or_else(|e| e.into_inner());
                    if bound.as_deref() != Some(iface) {
                        crate::br_info!("net: dns relay bound to {iface}");
                        *bound = Some(iface.to_owned());
                    }
                    self.bound_gen.store(gen, Ordering::Release);
                } else {
                    *self.bound_iface.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    crate::br_info!("net: dns relay SO_BINDTODEVICE({iface}) failed: {}", strerror(errno()));
                }
            }
            None => {
                let _ = bind_socket_device(self.sock.as_raw_fd(), None);
                *self.bound_iface.lock().unwrap_or_else(|e| e.into_inner()) = None;
                self.bound_gen.store(gen, Ordering::Release);
            }
        }
    }

    /// Sends `q` on to the primary server, keeping fallback servers queued for `RELAY_FALLBACK_DELAY`.
    /// False: not taken (the frame goes to the tap as it is).
    fn ask(&self, q: &super::kind::DnsQuery<'_>, counts: &Counts) -> bool {
        if q.guest_ip == [0; 4] || q.server[0] >= 224 {
            return false;
        }
        let servers = self.servers(q.server);
        if servers.is_empty() {
            return false;
        }
        self.sync_uplink();
        let mut message = q.message.to_vec();
        let guest_id = u16::from_be_bytes([message[0], message[1]]);
        let now = Instant::now();
        let id = {
            let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if p.len() >= 256 {
                p.retain(|_, v| now.duration_since(v.at).as_secs() < RELAY_PENDING_S);
            }
            let free = (0..64).map(|_| self.next.fetch_add(1, Ordering::Relaxed) as u16).find(|n| !p.contains_key(n));
            let Some(id) = free else { return false };
            message[..2].copy_from_slice(&id.to_be_bytes());
            p.insert(
                id,
                Pending {
                    guest_mac: q.guest_mac,
                    router_mac: q.router_mac,
                    guest_ip: q.guest_ip,
                    server: q.server,
                    port: q.port,
                    id: guest_id,
                    at: now,
                    message: message.clone(),
                    fallbacks: Vec::new(),
                    fallback_sent: true,
                },
            );
            id
        };
        let mut sent_primary = false;
        let mut remaining: Vec<[u8; 4]> = Vec::new();
        for (idx, &s) in servers.iter().enumerate() {
            if !sent_primary && send_dns_udp(&self.sock, &self.bound_iface, &self.bound_gen, s, &message, counts) {
                sent_primary = true;
                remaining = servers[idx + 1..].to_vec();
                break;
            }
        }
        if !sent_primary {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            return false;
        }
        let has_fallbacks = !remaining.is_empty();
        if has_fallbacks {
            if let Some(entry) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id) {
                entry.fallbacks = remaining;
                entry.fallback_sent = false;
            }
            // SAFETY: non-blocking write of 1 byte to wake `relay_receiver` to arm the 180 ms fallback timer.
            let _ = unsafe { libc::write(self.wake.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
        }
        counts.dns_relayed.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut text) = counts.dns_relay_servers.lock() {
            let text_now = servers.iter().map(|s| super::kind::ip_text(*s)).collect::<Vec<_>>().join(", ");
            if *text != text_now {
                *text = text_now;
            }
        }
        true
    }
}

impl Drop for DnsRelay {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        // SAFETY: one byte from a valid buffer: the thread sits in poll().
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), [0u8].as_ptr().cast(), 1) };
        if let Some(t) = self.thread.take() {
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

/// The relay's answers and deferred fallback retries: each answer whose ID is pending goes to the guest under the
/// guest's ID, from the server it asked; unanswered queries trigger fallback servers after `RELAY_FALLBACK_DELAY`.
#[allow(clippy::too_many_arguments)]
fn relay_receiver(
    sock: Arc<OwnedFd>,
    wake: OwnedFd,
    running: Arc<AtomicBool>,
    pending: Arc<std::sync::Mutex<std::collections::HashMap<u16, Pending>>>,
    rx: RxFn,
    counts: Arc<Counts>,
    bound_iface: Arc<std::sync::Mutex<Option<String>>>,
    bound_gen: Arc<AtomicU64>,
) {
    let mut buf = [0u8; 4096];
    let mut fds = [
        libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];
    while running.load(Ordering::Acquire) {
        let mut due_fallbacks: Vec<(Vec<u8>, Vec<[u8; 4]>)> = Vec::new();
        let mut timeout_ms: i32 = -1;
        {
            let now = Instant::now();
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| now.duration_since(v.at).as_secs() < RELAY_PENDING_S);
            for p in map.values_mut() {
                if p.fallback_sent || p.fallbacks.is_empty() {
                    continue;
                }
                let elapsed = now.saturating_duration_since(p.at);
                if elapsed >= RELAY_FALLBACK_DELAY {
                    p.fallback_sent = true;
                    due_fallbacks.push((std::mem::take(&mut p.message), std::mem::take(&mut p.fallbacks)));
                } else {
                    let rem_ms = RELAY_FALLBACK_DELAY.saturating_sub(elapsed).as_millis().clamp(1, 200) as i32;
                    timeout_ms = if timeout_ms < 0 { rem_ms } else { timeout_ms.min(rem_ms) };
                }
            }
        }
        for (msg, srvs) in due_fallbacks {
            for s in srvs {
                let _ = send_dns_udp(&sock, &bound_iface, &bound_gen, s, &msg, &counts);
            }
        }

        // SAFETY: a valid array of two pollfds; sleeps until socket RX, timer wakeup, or shutdown.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) } < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if fds[1].revents != 0 {
            let mut drain = [0u8; 64];
            // SAFETY: draining non-blocking wake pipe.
            while unsafe { libc::read(wake.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            if !running.load(Ordering::Acquire) {
                break;
            }
        }
        if fds[0].revents & libc::POLLIN == 0 {
            if fds[0].revents != 0 {
                break;
            }
            continue;
        }
        loop {
            // SAFETY: sockaddr_in is plain data; recvfrom fills it.
            let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            // SAFETY: a writable buffer of its length and a sockaddr_in with its size.
            let got = unsafe {
                libc::recvfrom(
                    sock.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    std::ptr::addr_of_mut!(from).cast(),
                    &mut from_len,
                )
            };
            if got < 0 {
                let e = errno();
                if e == libc::EINTR {
                    continue;
                }
                break;
            }
            if got < 12 || u16::from_be(from.sin_port) != 53 {
                continue;
            }
            let mut n = got as usize;
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let Some(p) = pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) else {
                continue; // a later server's answer to a query already answered
            };
            buf[..2].copy_from_slice(&p.id.to_be_bytes());
            if n > relay_payload_max_for(TAP_MTU.load(Ordering::Relaxed)) {
                buf[2] |= 0x02; // TC
                buf[4..12].fill(0); // no question or records: the guest asks again over TCP
                n = 12;
            }
            let frame =
                super::kind::udp_frame(p.guest_mac, p.router_mac, (p.server, 53), (p.guest_ip, p.port), &buf[..n]);
            if rx(&frame) {
                counts.dns_relay_answers.fetch_add(1, Ordering::Relaxed);
            } else {
                counts.relay_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl Net {
    fn open_fd_inner(c: &NetConfig, fd: OwnedFd, rx: RxFn, initial_tap_mac: [u8; 6]) -> io::Result<Net> {
        let (wake_rx, wake_tx) = xh_core::fd::pipe(libc::O_CLOEXEC)?;
        let fd = Arc::new(fd);
        let tap_mac = Arc::new(AtomicU64::new(mac_value(&initial_tap_mac)));
        let running = Arc::new(AtomicBool::new(true));
        let counts = Arc::new(Counts::default());
        let pdp_raw_ip = c.pdp_raw_ip;
        let thread = {
            let (fd, running, rx, counts, cfg, tap_mac) = (
                Arc::clone(&fd),
                Arc::clone(&running),
                Arc::clone(&rx),
                Arc::clone(&counts),
                c.clone(),
                Arc::clone(&tap_mac),
            );
            std::thread::Builder::new()
                .name("net-rx".into())
                .spawn(move || receiver(fd, wake_rx, running, rx, counts, cfg, tap_mac))?
        };
        let relay = if c.dns_relay {
            let relay_rx: RxFn = if pdp_raw_ip {
                let inner = Arc::clone(&rx);
                Arc::new(move |eth: &[u8]| deliver_rx_frame(true, &inner, eth).unwrap_or(false))
            } else {
                Arc::clone(&rx)
            };
            DnsRelay::open(c, relay_rx, Arc::clone(&counts))
        } else {
            None
        };
        Ok(Net { config: c.clone(), fd, rx, tap_mac, running, wake: wake_tx, thread: Some(thread), counts, relay })
    }

    /// A backend over a descriptor that carries one frame per read/write (tests: a socketpair).
    pub fn open_fd(c: &NetConfig, fd: OwnedFd, rx: RxFn) -> io::Result<Net> {
        Net::open_fd_inner(c, fd, rx, HOST_MAC)
    }

    /// Opens the tap (does not configure addresses or routes: net/oneios-net.sh does) and starts the receive thread,
    /// which calls rx for each frame for the guest. Needs root. None: the reason is logged.
    pub fn open_tap(c: &NetConfig, rx: RxFn) -> Option<Net> {
        let open = |path: &str| std::fs::OpenOptions::new().read(true).write(true).open(path).map(OwnedFd::from);
        let fd = match open("/dev/net/tun").or_else(|_| open("/dev/tun")) {
            // Android's node is /dev/tun
            Ok(fd) => fd,
            Err(e) => {
                crate::br_error!("net: off: /dev/tun: {}", xh_core::sys::error_text(&e));
                return None;
            }
        };
        const TUNSETIFF: u32 = xh_core::ioctl::iow(b'T', 202, 4); // _IOW('T', 202, int)
        const IFF_TAP: i16 = 0x0002;
        const IFF_NO_PI: i16 = 0x1000;
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            flags: i16,
            _pad: [u8; 22],
        }
        let mut request = IfReq { name: [0; 16], flags: IFF_TAP | IFF_NO_PI, _pad: [0; 22] };
        let name = crate::log::truncate(&c.ifname, 15).as_bytes();
        request.name[..name.len()].copy_from_slice(name);
        // SAFETY: TUNSETIFF reads and writes a struct ifreq (40 bytes), which IfReq is.
        if unsafe { xh_core::ioctl::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut request) }.is_err() {
            crate::br_error!("net: off: TUNSETIFF {}: {}", c.ifname, strerror(errno()));
            return None;
        }
        let ifname = xh_core::text::nul_text(&request.name).to_owned();
        let tap_mac = query_tap_mac(&ifname).unwrap_or(HOST_MAC);
        let n = Net::open_fd_inner(c, fd, rx, tap_mac).ok()?;
        crate::br_info!(
            "net: on: tap {} (run net/oneios-net.sh up to route it){}",
            ifname,
            if n.relay.is_some() { "; dns relay on (the gateway, then the configured servers)" } else { "" }
        );
        Some(n)
    }

    /// `open_tap` as a [`NetOpen`] for the virtio-net device.
    pub fn tap_opener() -> NetOpen {
        Box::new(|c, rx| Net::open_tap(c, rx).map(|n| Box::new(n) as Box<dyn NetBackend>))
    }
}

impl Net {
    fn send_eth(&self, frame: &mut [u8]) -> Result<(), i32> {
        self.counts.guest_frame(frame);
        if self.config.dhcp && !self.config.pdp_raw_ip {
            if let Some(reply) = dhcp_reply(&self.config, frame) {
                self.counts.dhcp_answered.fetch_add(1, Ordering::Relaxed);
                if (self.rx)(&reply) {
                    self.counts.dhcp_taken.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(());
            }
        }
        if let (Some(relay), Some(q)) = (self.relay.as_ref(), super::kind::dns_query(frame)) {
            if relay.ask(&q, &self.counts) {
                return Ok(());
            }
        }
        if compensate_forwarded_hop_limit(frame, Some(self.config.host_ip.to_be_bytes())) {
            self.counts.ttl_compensated.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: `frame` is a readable buffer of its length.
        if unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) } < 0 {
            let e = errno();
            self.counts.tap_errors.fetch_add(1, Ordering::Relaxed);
            self.counts.tap_last_errno.store(e as u64, Ordering::Relaxed);
            return Err(e);
        }
        self.counts.to_tap.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl NetBackend for Net {
    /// A frame from the guest. DHCP requests are answered here when the config says dhcp.
    /// When `pdp_raw_ip` is enabled, raw IPv4/IPv6 packets from `pdp_ip0` are wrapped in an Ethernet header.
    fn send(&self, frame: &[u8]) -> Result<(), i32> {
        if self.config.pdp_raw_ip {
            let tap_mac = mac_bytes(self.tap_mac.load(Ordering::Relaxed));
            let mut eth = [0u8; FRAME_MAX];
            let len = encapsulate_raw_ip_into(tap_mac, self.config.guest_mac, frame, &mut eth)?;
            return self.send_eth(&mut eth[..len]);
        }
        if frame.len() < 14 || frame.len() > FRAME_MAX {
            return Err(libc::EINVAL);
        }
        let mut buf = [0u8; FRAME_MAX];
        buf[..frame.len()].copy_from_slice(frame);
        self.send_eth(&mut buf[..frame.len()])
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        // SAFETY: one byte from a valid buffer: the thread sits in poll().
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), [0u8].as_ptr().cast(), 1) };
        if let Some(t) = self.thread.take() {
            // The last owner may be a frame handed up by the receive thread itself: it ends by itself then.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(test)]
mod counts_tests {
    use super::*;

    fn frame(dst: [u8; 6], src: [u8; 6], ethertype: u16) -> Vec<u8> {
        let mut f = dst.to_vec();
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(&[0; 28]);
        f
    }

    // The `net:` line says what came back from the tap, where it was addressed, and en0's address.
    #[test]
    fn back_line() {
        const EN0: [u8; 6] = [2, 0xd7, 0x37, 0x8a, 0x92, 0x20];
        const TAP: [u8; 6] = [0x5e, 1, 2, 3, 4, 5];
        let c = Counts::default();
        c.guest_frame(&frame([0xff; 6], EN0, 0x0806));
        let mut arp_reply = frame(EN0, TAP, 0x0806);
        c.back_frame(&mut arp_reply);
        let mut broadcast = frame([0xff; 6], TAP, 0x0806);
        c.back_frame(&mut broadcast);
        let mut elsewhere = frame([2, 0, 0, 0, 0, 9], TAP, 0x86dd);
        c.back_frame(&mut elsewhere);
        c.from_tap.fetch_add(3, Ordering::Relaxed);
        let line = c.line(60).unwrap();
        assert!(line.contains("from the guest 1 (arp 1,"), "{line}");
        let back = "; back: arp 2, ipv6 1; to en0's address 1, broadcast or multicast 1, elsewhere 1;";
        assert!(line.contains(back), "{line}");
        assert!(line.contains("checksums set right: ip 0, udp or tcp 0; en0 02:d7:37:8a:92:20 (0 changes)"), "{line}");
        // The counters start again; en0's address stays, and a new one counts as a change.
        c.guest_frame(&frame([0xff; 6], [2, 1, 1, 1, 1, 1], 0x0806));
        let line = c.line(60).unwrap();
        assert!(!line.contains("back:"), "{line}");
        assert!(line.ends_with("; en0 02:01:01:01:01:01 (1 changes)"), "{line}");
    }

    // An ICMP unreachable says who sent it and about what; the relay's counts and servers.
    #[test]
    fn unreachable_and_relay_line() {
        use crate::net::kind::udp_frame;
        let c = Counts::default();
        let quoted = udp_frame([0; 6], [0; 6], ([192, 168, 77, 2], 50000), ([8, 8, 8, 8], 53), &[0; 12]);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 1, 0, 0, 8, 8, 8, 8, 192, 168, 77, 2];
        ip.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
        ip.extend_from_slice(&quoted[14..14 + 28]);
        let total = ip.len() as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let mut f = frame([2, 0xd7, 0, 0, 0, 1], [0x5e, 1, 2, 3, 4, 5], 0x0800);
        f.truncate(14);
        f.extend_from_slice(&ip);
        c.back_frame(&mut f);
        c.from_tap.fetch_add(1, Ordering::Relaxed);
        c.dns_relayed.fetch_add(3, Ordering::Relaxed);
        c.dns_relay_answers.fetch_add(2, Ordering::Relaxed);
        *c.dns_relay_servers.lock().unwrap() = "192.168.1.254, 8.8.8.8".to_owned();
        let line = c.line(60).unwrap();
        assert!(line.contains("; last unreachable: from 8.8.8.8, code 3 (port), about udp to 8.8.8.8:53"), "{line}");
        assert!(
            line.contains("; dns relay: 3 asked, 2 answered, 0 sends failed (servers 192.168.1.254, 8.8.8.8)"),
            "{line}"
        );
        c.from_tap.fetch_add(1, Ordering::Relaxed);
        c.tap_oversize.fetch_add(2, Ordering::Relaxed);
        c.relay_dropped.fetch_add(1, Ordering::Relaxed);
        let line_extra = c.line(60).unwrap();
        assert!(line_extra.contains("dropped 0, oversize 2"), "{line_extra}");
        assert!(line_extra.contains("; dns relay: 0 asked, 0 answered, 1 dropped, 0 sends failed"), "{line_extra}");
    }

    #[test]
    fn relay_uplink_gen_advances_and_servers_respect_carrier_and_gateway() {
        set_dns_gateway(None);
        set_dns_servers(&[[10, 177, 0, 34], [10, 177, 0, 34], [127, 0, 0, 53], [192, 168, 77, 1]]);
        let g0 = RELAY_UPLINK_GEN.load(Ordering::Acquire);
        set_dns_uplink(Some("rmnet_data0"));
        let g1 = RELAY_UPLINK_GEN.load(Ordering::Acquire);
        assert!(g1 > g0);
        // Setting identical uplink is a no-op on generation.
        set_dns_uplink(Some(" rmnet_data0 "));
        assert_eq!(RELAY_UPLINK_GEN.load(Ordering::Acquire), g1);

        let relay = DnsRelay::open(&NetConfig::default(), Arc::new(|_| true), Arc::new(Counts::default())).unwrap();
        let srvs = relay.servers([8, 8, 4, 4]);
        assert_eq!(srvs[0], [8, 8, 4, 4]); // gateway is None so not probed before asked
        assert!(srvs.contains(&[10, 177, 0, 34]));
        assert!(!srvs.contains(&[127, 0, 0, 53]));
        assert!(!srvs.contains(&[192, 168, 77, 1]));
        set_dns_uplink(None);
        set_dns_servers(&[]);
    }

    #[test]
    fn pdp_raw_ip_encapsulates_tx_and_decapsulates_rx_and_drops_arp() {
        let def = NetConfig::default();
        assert!(!def.pdp_raw_ip);

        let guest_mac = [0x02, 0xd7, 0x00, 0x00, 0x00, 0x02];
        let (mine, wire) = xh_core::fd::socket_pair(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC).unwrap();
        let (tx, got) = std::sync::mpsc::channel::<Vec<u8>>();
        let tx = std::sync::Mutex::new(tx);
        let cfg = NetConfig { guest_mac, pdp_raw_ip: true, ..NetConfig::default() };
        let net = Net::open_fd(&cfg, mine, Arc::new(move |pkt: &[u8]| tx.lock().unwrap().send(pkt.to_vec()).is_ok()))
            .unwrap();

        // 1. Raw IPv4 TX -> encapsulated with 14-byte Ethernet header (ethertype 0x0800).
        let mut ip4 = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x60, 0xc0, 10, 0, 0, 2, 8, 8, 8, 8];
        ip4.extend_from_slice(&[0u8; 8]);
        assert_eq!(net.send(&ip4), Ok(()));
        let mut wire_buf = [0u8; 2048];
        // SAFETY: `wire_buf` is valid for its full length.
        let n = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        assert_eq!(n as usize, 14 + ip4.len());
        assert_eq!(&wire_buf[..6], &HOST_MAC);
        assert_eq!(&wire_buf[6..12], &guest_mac);
        assert_eq!(&wire_buf[12..14], &0x0800u16.to_be_bytes());
        let mut expected_ip4 = ip4.clone();
        expected_ip4[8] = 65;
        expected_ip4[10..12].copy_from_slice(&[0x5f, 0xc0]);
        assert_eq!(&wire_buf[14..14 + ip4.len()], expected_ip4.as_slice());

        // 2. Raw IPv6 TX -> encapsulated with 14-byte Ethernet header (ethertype 0x86dd).
        let mut ip6 = vec![0u8; 48];
        ip6[0] = 0x60;
        ip6[6] = 17;
        assert_eq!(net.send(&ip6), Ok(()));
        // SAFETY: `wire_buf` is valid for its full length.
        let n = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        assert_eq!(n as usize, 14 + ip6.len());
        assert_eq!(&wire_buf[12..14], &0x86ddu16.to_be_bytes());
        assert_eq!(&wire_buf[14..14 + ip6.len()], ip6.as_slice());

        // Invalid / truncated / oversized raw packets rejected with EINVAL.
        assert_eq!(net.send(&[0x45u8; 19]), Err(libc::EINVAL));
        assert_eq!(net.send(&[0x60u8; 39]), Err(libc::EINVAL));
        assert_eq!(net.send(&[0x45u8; FRAME_MAX]), Err(libc::EINVAL));

        // 3. Host -> guest RX: ARP dropped cleanly; IPv4 & IPv6 forwarded without 14-byte Ethernet header.
        let arp = frame(guest_mac, HOST_MAC, 0x0806);
        // SAFETY: `arp` is valid for its length.
        assert_eq!(unsafe { libc::send(wire.as_raw_fd(), arp.as_ptr().cast(), arp.len(), 0) }, arp.len() as isize);

        let mut rx_ip4_eth = Vec::with_capacity(14 + ip4.len());
        rx_ip4_eth.extend_from_slice(&guest_mac);
        rx_ip4_eth.extend_from_slice(&HOST_MAC);
        rx_ip4_eth.extend_from_slice(&0x0800u16.to_be_bytes());
        rx_ip4_eth.extend_from_slice(&ip4);
        // SAFETY: `rx_ip4_eth` is valid for its length.
        let sent4 = unsafe { libc::send(wire.as_raw_fd(), rx_ip4_eth.as_ptr().cast(), rx_ip4_eth.len(), 0) };
        assert_eq!(sent4, rx_ip4_eth.len() as isize);

        let mut rx_ip6_eth = Vec::with_capacity(14 + ip6.len());
        rx_ip6_eth.extend_from_slice(&guest_mac);
        rx_ip6_eth.extend_from_slice(&HOST_MAC);
        rx_ip6_eth.extend_from_slice(&0x86ddu16.to_be_bytes());
        rx_ip6_eth.extend_from_slice(&ip6);
        // SAFETY: `rx_ip6_eth` is valid for its length.
        let sent6 = unsafe { libc::send(wire.as_raw_fd(), rx_ip6_eth.as_ptr().cast(), rx_ip6_eth.len(), 0) };
        assert_eq!(sent6, rx_ip6_eth.len() as isize);

        let got1 = got.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(got1, ip4);
        let got2 = got.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(got2, ip6);
        assert!(got.try_recv().is_err());

        drop(net);
    }

    fn arp_request(sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&sha);
        f.extend_from_slice(&0x0806u16.to_be_bytes());
        f.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
        f.extend_from_slice(&sha);
        f.extend_from_slice(&spa);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&tpa);
        f
    }

    #[test]
    fn pdp_raw_ip_answers_tap_arp_and_learns_tap_mac() {
        let guest_mac = [0x02, 0xd7, 0xf5, 0x7c, 0xb2, 0xe8];
        let tap_mac = [0x5e, 0x11, 0x22, 0x33, 0x44, 0x55];
        let cfg = NetConfig { guest_mac, pdp_raw_ip: true, ..NetConfig::default() };

        // Pure helper checks: wrong target IP, reply opcode, and short frames return None.
        assert!(pdp_arp_reply(&cfg, &arp_request(tap_mac, [192, 168, 77, 1], [192, 168, 77, 99])).is_none());
        let mut not_req = arp_request(tap_mac, [192, 168, 77, 1], [192, 168, 77, 2]);
        not_req[21] = 2;
        assert!(pdp_arp_reply(&cfg, &not_req).is_none());
        assert!(pdp_arp_reply(&cfg, &not_req[..41]).is_none());

        // Fallback guest MAC when cfg.guest_mac is zero.
        let zero_cfg = NetConfig { guest_mac: [0; 6], pdp_raw_ip: true, ..NetConfig::default() };
        let (_, zero_reply) =
            pdp_arp_reply(&zero_cfg, &arp_request(tap_mac, [192, 168, 77, 1], [192, 168, 77, 2])).unwrap();
        assert_eq!(&zero_reply[6..12], &DEFAULT_PDP_GUEST_MAC);
        assert_eq!(&zero_reply[22..28], &DEFAULT_PDP_GUEST_MAC);

        // Live fd loop: ARP request from tap -> ARP reply sent back on wire, dropped from guest RX, and tap_mac learned for TX.
        let (mine, wire) = xh_core::fd::socket_pair(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC).unwrap();
        let (tx, got) = std::sync::mpsc::channel::<Vec<u8>>();
        let tx = std::sync::Mutex::new(tx);
        let net = Net::open_fd(&cfg, mine, Arc::new(move |pkt: &[u8]| tx.lock().unwrap().send(pkt.to_vec()).is_ok()))
            .unwrap();

        let req = arp_request(tap_mac, [192, 168, 77, 1], [192, 168, 77, 2]);
        // SAFETY: `req` is valid for its length.
        assert_eq!(unsafe { libc::send(wire.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) }, req.len() as isize);

        let mut wire_buf = [0u8; 2048];
        // SAFETY: `wire_buf` is valid for its full length.
        let n = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        assert_eq!(n as usize, 42);
        assert_eq!(&wire_buf[..6], &tap_mac);
        assert_eq!(&wire_buf[6..12], &guest_mac);
        assert_eq!(&wire_buf[12..14], &0x0806u16.to_be_bytes());
        assert_eq!(&wire_buf[14..22], &[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
        assert_eq!(&wire_buf[22..28], &guest_mac);
        assert_eq!(&wire_buf[28..32], &[192, 168, 77, 2]);
        assert_eq!(&wire_buf[32..38], &tap_mac);
        assert_eq!(&wire_buf[38..42], &[192, 168, 77, 1]);
        assert!(got.try_recv().is_err());

        // Subsequent raw IPv4 TX uses the learned tap_mac as Ethernet dst (never PACKET_OTHERHOST).
        let mut ip4 = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x60, 0xc0, 192, 168, 77, 2, 1, 1, 1, 1];
        ip4.extend_from_slice(&[0u8; 8]);
        assert_eq!(net.send(&ip4), Ok(()));
        // SAFETY: `wire_buf` is valid for its full length.
        let n = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        assert_eq!(n as usize, 14 + ip4.len());
        assert_eq!(&wire_buf[..6], &tap_mac);
        assert_eq!(&wire_buf[6..12], &guest_mac);
        assert_eq!(&wire_buf[12..14], &0x0800u16.to_be_bytes());

        drop(net);
    }

    fn full_ipv4_checksum(hdr: &[u8]) -> u16 {
        let mut sum = 0u32;
        for (i, w) in hdr.chunks_exact(2).enumerate() {
            if i == 5 {
                continue;
            }
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn make_eth_ipv4(dst: [u8; 4], ttl: u8, id: u16) -> Vec<u8> {
        let mut f = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00];
        let mut ip = vec![0x45u8, 0, 0, 28, 0, 0, 0x40, 0, ttl, 17, 0, 0, 192, 168, 77, 2];
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        ip.extend_from_slice(&dst);
        let csum = full_ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(&[0u8; 8]);
        f.extend_from_slice(&ip);
        f
    }

    #[test]
    fn compensate_forwarded_hop_limit_ipv4_and_checksum_edge_cases() {
        let host = Some([192, 168, 77, 1]);

        let mut f = make_eth_ipv4([8, 8, 8, 8], 64, 0x1234);
        assert!(compensate_forwarded_hop_limit(&mut f, host));
        assert_eq!(f[14 + 8], 65);
        assert_eq!(u16::from_be_bytes([f[14 + 10], f[14 + 11]]), full_ipv4_checksum(&f[14..34]));

        // Construct headers whose initial checksums hit carry-wrap edge values (0xfeff, 0xff00, 0x0000) and 0xffff.
        let base = make_eth_ipv4([1, 1, 1, 1], 64, 0);
        let base_sum_without_csum_and_id = {
            let mut sum = 0u32;
            for (i, w) in base[14..34].chunks_exact(2).enumerate() {
                if i == 2 || i == 5 {
                    continue;
                }
                sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            sum as u16
        };
        for target_csum in [0xfeffu16, 0xff00u16, 0x0000u16] {
            let want_sum = !target_csum;
            let mut id = want_sum.wrapping_sub(base_sum_without_csum_and_id);
            if want_sum < base_sum_without_csum_and_id {
                id = id.wrapping_sub(1);
            }
            let mut edge = make_eth_ipv4([1, 1, 1, 1], 64, id);
            assert_eq!(u16::from_be_bytes([edge[14 + 10], edge[14 + 11]]), target_csum);
            assert!(compensate_forwarded_hop_limit(&mut edge, host));
            assert_eq!(edge[14 + 8], 65);
            assert_eq!(u16::from_be_bytes([edge[14 + 10], edge[14 + 11]]), full_ipv4_checksum(&edge[14..34]));
        }

        // Old checksum encoded as -0 (0xffff) when header sum is 0xffff.
        let mut neg_zero = make_eth_ipv4([1, 1, 1, 1], 64, {
            let want_sum = 0xffffu16;
            let mut id = want_sum.wrapping_sub(base_sum_without_csum_and_id);
            if want_sum < base_sum_without_csum_and_id {
                id = id.wrapping_sub(1);
            }
            id
        });
        assert_eq!(u16::from_be_bytes([neg_zero[14 + 10], neg_zero[14 + 11]]), 0x0000);
        neg_zero[14 + 10..14 + 12].copy_from_slice(&0xffffu16.to_be_bytes());
        assert!(compensate_forwarded_hop_limit(&mut neg_zero, host));
        assert_eq!(neg_zero[14 + 8], 65);
        assert_eq!(u16::from_be_bytes([neg_zero[14 + 10], neg_zero[14 + 11]]), full_ipv4_checksum(&neg_zero[14..34]));

        // Skip conditions: ttl <= 1, ttl == 255, host_ip, multicast, broadcast, unspecified, loopback.
        for (dst, ttl) in [
            ([8, 8, 8, 8], 0),
            ([8, 8, 8, 8], 1),
            ([8, 8, 8, 8], 255),
            ([192, 168, 77, 1], 64),
            ([224, 0, 0, 1], 64),
            ([255, 255, 255, 255], 64),
            ([0, 0, 0, 0], 64),
            ([127, 0, 0, 1], 64),
        ] {
            let mut skip = make_eth_ipv4(dst, ttl, 1);
            let orig = skip.clone();
            assert!(!compensate_forwarded_hop_limit(&mut skip, host));
            assert_eq!(skip, orig);
        }
    }

    #[test]
    fn compensate_forwarded_hop_limit_ipv6() {
        let mut f = vec![0u8; 54];
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        f[14] = 0x60;
        f[14 + 7] = 64;
        f[14 + 24..14 + 40].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
        assert!(compensate_forwarded_hop_limit(&mut f, None));
        assert_eq!(f[14 + 7], 65);

        // Skip link-local fe80::, multicast ff02::, loopback ::1, unspecified ::, and boundary HL.
        let mut ll = f.clone();
        ll[14 + 7] = 64;
        ll[14 + 24..14 + 40].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(!compensate_forwarded_hop_limit(&mut ll, None));
        assert_eq!(ll[14 + 7], 64);

        let mut mc = f.clone();
        mc[14 + 7] = 64;
        mc[14 + 24..14 + 40].copy_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(!compensate_forwarded_hop_limit(&mut mc, None));
        assert_eq!(mc[14 + 7], 64);

        let mut lo = f.clone();
        lo[14 + 7] = 64;
        lo[14 + 24..14 + 40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(!compensate_forwarded_hop_limit(&mut lo, None));
        assert_eq!(lo[14 + 7], 64);

        let mut boundary = f.clone();
        boundary[14 + 7] = 1;
        assert!(!compensate_forwarded_hop_limit(&mut boundary, None));
        boundary[14 + 7] = 255;
        assert!(!compensate_forwarded_hop_limit(&mut boundary, None));
    }

    #[test]
    fn ttl_compensated_counter_tracks_send_eth_and_resets_in_line() {
        let (mine, wire) = xh_core::fd::socket_pair(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC).unwrap();
        let cfg = NetConfig::default();
        let net = Net::open_fd(&cfg, mine, Arc::new(|_| true)).unwrap();

        // Forwarded IPv4 frame (dst 8.8.8.8, TTL 64) increments ttl_compensated.
        let fwd = make_eth_ipv4([8, 8, 8, 8], 64, 1);
        assert_eq!(net.send(&fwd), Ok(()));
        // Host-local IPv4 frame (dst host_ip, TTL 64) is NOT compensated.
        let local = make_eth_ipv4(cfg.host_ip.to_be_bytes(), 64, 2);
        assert_eq!(net.send(&local), Ok(()));

        let mut wire_buf = [0u8; 2048];
        // SAFETY: `wire_buf` is valid for its full length.
        let _ = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        // SAFETY: `wire_buf` is valid for its full length.
        let _ = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };

        let line = net.counts.line(60).unwrap();
        assert!(line.contains("; ttl_comp 1;"), "{line}");

        // Next reporting interval resets ttl_comp back to 0.
        assert_eq!(net.send(&local), Ok(()));
        // SAFETY: `wire_buf` is valid for its full length.
        let _ = unsafe { libc::recv(wire.as_raw_fd(), wire_buf.as_mut_ptr().cast(), wire_buf.len(), 0) };
        let next = net.counts.line(60).unwrap();
        assert!(next.contains("; ttl_comp 0;"), "{next}");
        drop(net);
    }
}
