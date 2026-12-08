// SPDX-License-Identifier: MIT
//! The phone's default network, from `ip -4 route get 1.1.1.1` (and optionally `ip -6 route get 2606:4700:4700::1111`)
//! run as root: the route a root socket without a mark takes, which is the uplink `runtime/bridges/net/oneios-net.sh`
//! NATs the guest's tap to (its `uplink()`).
//!
//! Examples seen on live phones (docs/cellular.md):
//! - S24 Ultra Wi-Fi: `1.1.1.1 via 192.168.1.1 dev wlan0 table wlan0 src 192.168.1.41 uid 0`
//! - S25 Ultra 464XLAT/dual-stack cellular (`rmnet_data7`):
//!   `1.1.1.1 via 192.0.0.7 dev rmnet_data7 table rmnet_data7 src 192.0.0.8 uid 0\n    cache mtu 1436`
//!   `2606:4700:4700::1111 via fe80::... dev rmnet_data7 table rmnet_data7 proto ra src 2607:... metric 1024 ...`
//!
//! Privacy invariant: source/gateway IP addresses are inspected only to classify 464XLAT (`192.0.0.0/24`) and IP
//! family (`V4` / `V6` / `DualStack`), and are never stored in [`Uplink`].

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One UI's Wi-Fi (`wlan*`)
    Wifi,
    /// a modem data interface (`rmnet_data*`, or `ril.data.intfprefix`)
    Cellular,
    /// anything else (a VPN's tun, USB tethering's rndis, Ethernet)
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpFamily {
    #[default]
    V4,
    V6,
    DualStack,
}

impl IpFamily {
    pub fn label(self) -> &'static str {
        match self {
            IpFamily::V4 => "ipv4",
            IpFamily::V6 => "ipv6-only",
            IpFamily::DualStack => "dual-stack",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uplink {
    pub dev: String,
    /// `table NAME` when the route names one
    pub table: Option<String>,
    pub kind: Kind,
    /// `mtu N` from the route line or its `cache mtu N` continuation line, when reported.
    pub mtu: Option<u32>,
    /// True when the cellular uplink uses 464XLAT / CLAT (`v4-*` interface or `192.0.0.0/24` RFC 7335 / carrier XLAT).
    pub xlat464: bool,
    /// Address family availability detected across IPv4 / IPv6 route probes.
    pub family: IpFamily,
}

/// The value after the word `key` in a route line (`dev wlan0` -> `wlan0`).
fn after<'a>(words: &[&'a str], key: &str) -> Option<&'a str> {
    words.iter().position(|w| *w == key).and_then(|i| words.get(i + 1)).copied()
}

/// True when `addr` (optional `/prefix`) lies in `192.0.0.0/24` (IANA special-purpose / RFC 7335 464XLAT / DS-Lite,
/// including `192.0.0.7` / `192.0.0.8` observed on SM-S938U `rmnet_data7`).
pub fn is_464xlat_ipv4(addr: &str) -> bool {
    let ip = addr.split('/').next().unwrap_or(addr).trim();
    let mut octets = ip.split('.');
    let (Some(a), Some(b), Some(c), Some(d), None) =
        (octets.next(), octets.next(), octets.next(), octets.next(), octets.next())
    else {
        return false;
    };
    let Ok(a) = a.parse::<u8>() else { return false };
    let Ok(b) = b.parse::<u8>() else { return false };
    let Ok(c) = c.parse::<u8>() else { return false };
    let Ok(_) = d.parse::<u8>() else { return false };
    a == 192 && b == 0 && c == 0
}

fn is_xlat_dev(dev: &str) -> bool {
    dev.starts_with("v4-rmnet") || dev.starts_with("v4-ccmni") || dev.starts_with("v4-")
}

/// The kind of interface `dev`; `data_prefix` is `ril.data.intfprefix` when known.
pub fn kind_of(dev: &str, data_prefix: Option<&str>) -> Kind {
    let cellular = match data_prefix {
        Some(p) if !p.is_empty() => dev.starts_with(p),
        _ => false,
    } || dev.starts_with("rmnet")
        || dev.starts_with("ccmni")
        || dev.starts_with("seth_")
        || dev.starts_with("v4-rmnet")
        || dev.starts_with("v4-ccmni");
    if cellular {
        Kind::Cellular
    } else if dev.starts_with("wlan") {
        Kind::Wifi
    } else {
        Kind::Other
    }
}

/// The uplink of `ip -4 route get` or `ip -6 route get` output (including indented `cache mtu N` continuation lines);
/// None for `unreachable`, an error, or no `dev`.
pub fn parse_route_get(text: &str, data_prefix: Option<&str>) -> Option<Uplink> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let first_raw = lines.next()?;
    let first = first_raw.trim();
    let mut words: Vec<&str> = first.split_whitespace().collect();
    if words.first().is_some_and(|w| matches!(*w, "unreachable" | "prohibit" | "blackhole" | "RTNETLINK" | "Error:")) {
        return None;
    }
    for cont in lines {
        let trimmed = cont.trim();
        let is_continuation = cont.starts_with(' ') || cont.starts_with('\t') || trimmed.starts_with("cache ");
        if !is_continuation {
            break;
        }
        words.extend(trimmed.split_whitespace());
    }
    let dev = after(&words, "dev")?;
    let via = after(&words, "via");
    let src = after(&words, "src");
    let dest = words.first().copied();
    let is_v6 = dest.is_some_and(|d| d.contains(':'))
        || src.is_some_and(|s| s.contains(':'))
        || via.is_some_and(|v| v.contains(':'));
    let kind = kind_of(dev, data_prefix);
    let mtu = after(&words, "mtu").and_then(|s| s.parse::<u32>().ok()).filter(|&m| m > 0);
    let xlat464 = !is_v6
        && (is_xlat_dev(dev)
            || (kind == Kind::Cellular && (src.is_some_and(is_464xlat_ipv4) || via.is_some_and(is_464xlat_ipv4))));
    Some(Uplink {
        dev: dev.to_owned(),
        table: after(&words, "table").map(str::to_owned),
        kind,
        mtu,
        xlat464,
        family: if is_v6 { IpFamily::V6 } else { IpFamily::V4 },
    })
}

/// Combines `ip -4 route get` and `ip -6 route get` into one dual-stack / 464XLAT / IPv6-only [`Uplink`].
pub fn parse_dual_stack_route_get(v4_text: &str, v6_text: &str, data_prefix: Option<&str>) -> Option<Uplink> {
    let v4 = parse_route_get(v4_text, data_prefix);
    let v6 = parse_route_get(v6_text, data_prefix);
    match (v4, v6) {
        (Some(mut u4), Some(u6)) => {
            let same_logical_dev = u4.dev == u6.dev || u4.dev.strip_prefix("v4-") == Some(u6.dev.as_str());
            if same_logical_dev {
                u4.family = IpFamily::DualStack;
                if u4.table.is_none() {
                    u4.table = u6.table;
                }
                if u4.mtu.is_none() {
                    u4.mtu = u6.mtu;
                }
                if u4.dev.starts_with("v4-") {
                    u4.xlat464 = true;
                }
            }
            Some(u4)
        }
        (Some(u4), None) => Some(u4),
        (None, Some(u6)) => Some(u6),
        (None, None) => None,
    }
}
