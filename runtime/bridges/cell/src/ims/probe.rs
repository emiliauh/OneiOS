// SPDX-License-Identifier: MIT
//! IMS PDN activation, P-CSCF address extraction, `/dev/socket/imsd` inspection, and ISIM identity probing.
//!
//! Privacy invariant: `IsimIdentity` redacts IMPI/IMPU in `Debug` and zeroizes on `Drop`; no subscriber phone
//! numbers, IMSI, IMEI, or ICCID are logged.

use crate::apn;
use crate::client::{RadioClient, RadioClientError};
use crate::iradio::{
    is_usable_pcscf_ip, AccessNetwork, DataProfileInfo, DataRequestReason, PdpProtocolType, RadioTech,
    SetupDataCallResult, INFRASTRUCTURE_CELLULAR, INFRASTRUCTURE_SATELLITE,
};
use crate::iradio_voice::{IsimIdentity, SimAkaBackend};
use onecell_parse::props::parse_getprop;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const IMS_APN_TYPE_BIT: i32 = 64; // Telephony.Carriers.ApnTypes.IMS
pub const IMSD_SOCKET_PATH: &str = "/dev/socket/imsd";
pub const PROC_IF_INET6_PATH: &str = "/proc/net/if_inet6";
pub const PRESTOP_PCSCF_MAX_AGE_SECS: u64 = 300;

pub const IMS_STATUS_FLAG_PDN_UP: u32 = 1 << 0;
pub const IMS_STATUS_FLAG_IPSEC_READY: u32 = 1 << 1;
pub const IMS_STATUS_FLAG_VOLTE_CAPABLE: u32 = 1 << 2;
pub const IMS_STATUS_FLAG_SMS_OVER_IMS_CAPABLE: u32 = 1 << 3;

/// Result of probing IMS PDN connectivity, P-CSCF endpoints, and ISIM/USIM identity.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ImsProbeResult {
    pub ims_pdn_up: bool,
    pub cid: Option<i32>,
    pub owned_cid: bool,
    pub ifname: Option<String>,
    pub local_ipv6: Vec<Ipv6Addr>,
    pub local_ipv4: Vec<Ipv4Addr>,
    pub pcscf_addrs: Vec<IpAddr>,
    pub pcscf_source: Option<&'static str>,
    pub imsd_socket_present: bool,
    pub isim_identity: Option<IsimIdentity>,
    pub vonr_enabled: Option<bool>,
    pub mmtel_supported: Option<bool>,
    pub lte_voice_supported: Option<bool>,
}

impl fmt::Debug for ImsProbeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImsProbeResult")
            .field("ims_pdn_up", &self.ims_pdn_up)
            .field("cid", &self.cid)
            .field("owned_cid", &self.owned_cid)
            .field("ifname", &self.ifname)
            .field("local_ipv6_count", &self.local_ipv6.len())
            .field("local_ipv4_count", &self.local_ipv4.len())
            .field("pcscf_count", &self.pcscf_addrs.len())
            .field("pcscf_source", &self.pcscf_source)
            .field("imsd_socket_present", &self.imsd_socket_present)
            .field("isim_identity", &self.isim_identity)
            .field("vonr_enabled", &self.vonr_enabled)
            .field("mmtel_supported", &self.mmtel_supported)
            .field("lte_voice_supported", &self.lte_voice_supported)
            .finish()
    }
}

impl ImsProbeResult {
    pub fn has_usable_ip(&self) -> bool {
        !self.local_ipv6.is_empty() || !self.local_ipv4.is_empty()
    }

    pub fn is_volte_capable(&self) -> bool {
        self.ims_pdn_up && self.has_usable_ip() && !self.pcscf_addrs.is_empty()
    }

    pub fn status_flags(&self, ipsec_ready: bool) -> u32 {
        self.status_flags_for(ipsec_ready, ipsec_ready, false)
    }

    pub fn status_flags_for(&self, ipsec_ready: bool, sip_registered: bool, sms_over_ims_active: bool) -> u32 {
        let mut f = 0u32;
        if self.ims_pdn_up {
            f |= IMS_STATUS_FLAG_PDN_UP;
        }
        if ipsec_ready {
            f |= IMS_STATUS_FLAG_IPSEC_READY;
        }
        if self.is_volte_capable() && sip_registered {
            f |= IMS_STATUS_FLAG_VOLTE_CAPABLE;
            if sms_over_ims_active {
                f |= IMS_STATUS_FLAG_SMS_OVER_IMS_CAPABLE;
            }
        }
        f
    }

    pub fn primary_pcscf(&self) -> Option<IpAddr> {
        // Prefer IPv6 P-CSCF when we hold an IPv6 address on the IMS PDN (live S25U rmnet_data1 behavior).
        if !self.local_ipv6.is_empty() {
            if let Some(v6) = self.pcscf_addrs.iter().find(|ip| ip.is_ipv6()).copied() {
                return Some(v6);
            }
        }
        self.pcscf_addrs.first().copied()
    }

    pub fn primary_local_ip_for(&self, peer: IpAddr) -> Option<IpAddr> {
        match peer {
            IpAddr::V6(_) => self.local_ipv6.first().copied().map(IpAddr::V6),
            IpAddr::V4(_) => self.local_ipv4.first().copied().map(IpAddr::V4),
        }
    }
}

/// Builds a fallback IMS [`DataProfileInfo`] (`ID_IMS = 2`, `ApnTypes.IMS = 64`, `IPV4V6`, `CELLULAR | IWLAN`).
pub fn ims_default_profile(apn_name: &str) -> DataProfileInfo {
    DataProfileInfo {
        profile_id: 2,
        apn: apn_name.to_owned(),
        protocol: PdpProtocolType::Ipv4v6,
        roaming_protocol: PdpProtocolType::Ipv4v6,
        auth_type: crate::iradio::ApnAuthType::NoPapNoChap,
        user: String::new(),
        password: String::new(),
        profile_type: 1,
        max_conns_time: 0,
        max_conns: 0,
        wait_time: 0,
        enabled: true,
        supported_apn_types_bitmap: IMS_APN_TYPE_BIT,
        bearer_bitmap: 0,
        mtu_v4: 0,
        mtu_v6: 0,
        preferred: true,
        persistent: false,
        always_on: false,
        infrastructure_bitmap: INFRASTRUCTURE_CELLULAR | INFRASTRUCTURE_SATELLITE,
    }
}

/// Parses a P-CSCF address string from `SetupDataCallResult.pcscf` or `dumpsys connectivity` (`addr`, `/addr`,
/// `addr/prefix`, `[v6]:port`, or `v4:port`).
pub fn parse_pcscf_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_start_matches('/').trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_cidr = trimmed.split('/').next().unwrap_or(trimmed).trim();
    let host = if let Some(rest) = no_cidr.strip_prefix('[') {
        rest.split(']').next()?.trim()
    } else if no_cidr.matches(':').count() == 1 {
        no_cidr.split(':').next()?.trim()
    } else {
        no_cidr
    };
    let ip: IpAddr = host.parse().ok()?;
    is_usable_pcscf_ip(ip).then_some(ip)
}

fn line_has_interface(line: &str, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let mut rest = line;
    while let Some(pos) = rest.find("InterfaceName:") {
        let after = rest[pos + "InterfaceName:".len()..].trim_start();
        if let Some(tail) = after.strip_prefix(ifname) {
            if tail.is_empty() || tail.starts_with(|c: char| c.is_whitespace() || matches!(c, '}' | ']' | ',' | ';')) {
                return true;
            }
        }
        rest = &rest[pos + "InterfaceName:".len()..];
    }
    false
}

fn merge_pcscf_ips(dst: &mut Vec<IpAddr>, ips: impl IntoIterator<Item = IpAddr>) {
    for ip in ips {
        if !dst.contains(&ip) {
            dst.push(ip);
        }
    }
}

fn merge_pcscf_raw(dst: &mut Vec<IpAddr>, raw_items: &[String]) {
    merge_pcscf_ips(dst, raw_items.iter().filter_map(|raw| parse_pcscf_ip(raw)));
}

/// Parses `PcscfAddresses: [ ... ]` from Android `dumpsys connectivity` lines matching `InterfaceName: <ifname>`.
pub fn parse_connectivity_pcscf(dumpsys_text: &str, ifname: &str) -> Vec<IpAddr> {
    if ifname.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in dumpsys_text.lines() {
        if !line_has_interface(line, ifname) {
            continue;
        }
        let mut scan = line;
        while let Some(pos) = scan.find("PcscfAddresses:") {
            let after_key = scan[pos + "PcscfAddresses:".len()..].trim_start();
            let Some(inner_start) = after_key.strip_prefix('[') else {
                scan = &scan[pos + "PcscfAddresses:".len()..];
                continue;
            };
            let mut depth = 1usize;
            let mut end_idx = None;
            for (i, ch) in inner_start.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = end_idx {
                let list_body = &inner_start[..end];
                merge_pcscf_ips(
                    &mut out,
                    list_body.split(|c: char| c == ',' || c.is_whitespace()).filter_map(parse_pcscf_ip),
                );
                scan = &inner_start[end + 1..];
            } else {
                break;
            }
        }
    }
    out
}

fn parse_link_ipv6(raw: &str) -> Option<Ipv6Addr> {
    let host = raw.trim().split('/').next()?.trim();
    let ip: Ipv6Addr = host.parse().ok()?;
    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !is_link_local).then_some(ip)
}

fn parse_link_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let host = raw.trim().split('/').next()?.trim();
    let ip: Ipv4Addr = host.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()).then_some(ip)
}

/// Parses Linux `/proc/net/if_inet6` for global-scope IPv6 addresses on `ifname`.
pub fn parse_proc_net_if_inet6(content: &str, ifname: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[5] != ifname || cols[0].len() != 32 {
            continue;
        }
        let Ok(scope) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        if scope != 0 {
            continue;
        }
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (i, slot) in octets.iter_mut().enumerate() {
            match u8::from_str_radix(&cols[0][2 * i..2 * i + 2], 16) {
                Ok(b) => *slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            let ip = Ipv6Addr::from(octets);
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Parses Samsung/Android VoNR/VoLTE capability properties from `getprop` output for `slot_idx` (`0` or `1`).
pub fn parse_ims_props(getprop_text: &str, slot_idx: usize) -> (Option<bool>, Option<bool>, Option<bool>) {
    let map = parse_getprop(getprop_text);
    let parse_bool = |v: &str| -> Option<bool> {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        }
    };
    let vonr = map
        .get(&format!("persist.radio.is_vonr_enabled_{slot_idx}"))
        .or_else(|| map.get("persist.radio.is_vonr_enabled_0"))
        .and_then(|v| parse_bool(v));
    let mmtel = map
        .get(&format!("persist.sys.ims.supportmmtel{}", slot_idx + 1))
        .or_else(|| map.get("persist.sys.ims.supportmmtel1"))
        .and_then(|v| parse_bool(v));
    let lte_voice = map.get("ril.ims.ltevoicesupport").and_then(|csv| {
        let parts: Vec<&str> = csv.split(',').collect();
        parts.get(slot_idx).copied().and_then(parse_bool)
    });
    (vonr, mmtel, lte_voice)
}

/// Selects an already-up IMS data call from `IRadioData.getDataCallList` (matching active/dormant calls with
/// P-CSCF entries or IPv6-only interface lacking IPv4 gateway).
pub fn find_existing_ims_call(calls: &[SetupDataCallResult]) -> Option<&SetupDataCallResult> {
    calls.iter().find(|dc| dc.active.is_up() && !dc.pcscf.is_empty()).or_else(|| {
        calls.iter().find(|dc| {
            dc.active.is_up() && !dc.ifname.is_empty() && dc.ipv4_addr_cidr().is_none() && dc.ipv6_addr_cidr().is_some()
        })
    })
}

/// Extracts [`ImsProbeResult`] fields from a `SetupDataCallResult` plus optional `/proc/net/if_inet6` text.
pub fn probe_result_from_data_call(
    dc: &SetupDataCallResult,
    owned_cid: bool,
    proc_if_inet6: Option<&str>,
    imsd_exists: bool,
) -> ImsProbeResult {
    let mut local_ipv6 = Vec::new();
    let mut local_ipv4 = Vec::new();
    for addr in &dc.addresses {
        if let Some(v6) = parse_link_ipv6(&addr.address) {
            if !local_ipv6.contains(&v6) {
                local_ipv6.push(v6);
            }
        }
        if let Some(v4) = parse_link_ipv4(&addr.address) {
            if !local_ipv4.contains(&v4) {
                local_ipv4.push(v4);
            }
        }
    }
    if local_ipv6.is_empty() && !dc.ifname.is_empty() {
        if let Some(text) = proc_if_inet6 {
            local_ipv6 = parse_proc_net_if_inet6(text, &dc.ifname);
        }
    }
    let mut pcscf_addrs = Vec::new();
    merge_pcscf_raw(&mut pcscf_addrs, &dc.pcscf);
    let pcscf_source = (!pcscf_addrs.is_empty()).then_some("iradio");
    ImsProbeResult {
        ims_pdn_up: dc.active.is_up() && dc.cause == 0,
        cid: Some(dc.cid),
        owned_cid,
        ifname: (!dc.ifname.is_empty()).then(|| dc.ifname.clone()),
        local_ipv6,
        local_ipv4,
        pcscf_addrs,
        pcscf_source,
        imsd_socket_present: imsd_exists,
        isim_identity: None,
        vonr_enabled: None,
        mmtel_supported: None,
        lte_voice_supported: None,
    }
}

/// Parses a pre-stop P-CSCF snapshot (`epoch=<ts>\n<ifname> <ip1>,<ip2>\n`) captured before Android services stopped.
///
/// Rejects snapshots older than [`PRESTOP_PCSCF_MAX_AGE_SECS`] (300 s). Matches `target_ifname` first, otherwise falls
/// back to the first valid `rmnet_data*` entry.
pub fn parse_prestop_pcscf_cache(content: &str, target_ifname: Option<&str>, now_epoch: u64) -> Vec<IpAddr> {
    let mut ts: Option<u64> = None;
    let mut entries: Vec<(&str, Vec<IpAddr>)> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(raw_ts) = trimmed.strip_prefix("epoch=") {
            ts = raw_ts.trim().parse::<u64>().ok();
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(iface) = parts.next() else {
            continue;
        };
        let Some(ip_list) = parts.next() else {
            continue;
        };
        let mut ips = Vec::new();
        merge_pcscf_ips(&mut ips, ip_list.split(',').filter_map(parse_pcscf_ip));
        if !ips.is_empty() {
            entries.push((iface, ips));
        }
    }
    let Some(epoch) = ts else {
        return Vec::new();
    };
    if epoch == 0 || now_epoch.saturating_sub(epoch) > PRESTOP_PCSCF_MAX_AGE_SECS {
        return Vec::new();
    }
    if let Some(target) = target_ifname.filter(|s| !s.is_empty()) {
        if let Some((_, ips)) = entries.iter().find(|(iface, _)| *iface == target) {
            return ips.clone();
        }
    }
    entries.into_iter().find(|(iface, _)| iface.starts_with("rmnet_data")).map(|(_, ips)| ips).unwrap_or_default()
}

/// Reads a pre-stop P-CSCF cache file without unlinking it so IMS `REGISTER` retries within the same session
/// can still read it; staleness is enforced via `PRESTOP_PCSCF_MAX_AGE_SECS` and session teardown cleans it up.
pub fn read_prestop_pcscf_cache(path: &Path, target_ifname: Option<&str>) -> Vec<IpAddr> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let now_epoch = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    parse_prestop_pcscf_cache(&content, target_ifname, now_epoch)
}

fn ims_setup_params(
    client: &RadioClient,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> (AccessNetwork, DataProfileInfo) {
    let (profile, _src) = apn::resolve_ims_profile(sim_imsi_prefix, registered_plmn)
        .unwrap_or_else(|| (ims_default_profile("ims"), "default (ims)".to_owned()));
    let rat = client.state().data_reg.map_or(RadioTech::Lte, |r| r.rat);
    let an = match AccessNetwork::from_radio_tech(rat) {
        AccessNetwork::Unknown => AccessNetwork::Eutran,
        other => other,
    };
    (an, profile)
}

/// Probes or establishes the `ims` PDN on a live [`RadioClient`], extracts `rmnet_data*` IPv6 + P-CSCF addresses
/// (across `iradio`, `pcoData`, optional `prestop_cache`, `dumpsys connectivity`, and existing-CID `setup_fallback`),
/// checks `/dev/socket/imsd`, reads carrier VoNR/VoLTE props, and optionally resolves ISIM/USIM identity.
pub fn probe_ims_pdn_with_cache(
    client: &RadioClient,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
    sim_aka: Option<&dyn SimAkaBackend>,
    prestop_cache: Option<&Path>,
    timeout: Duration,
) -> Result<ImsProbeResult, RadioClientError> {
    let imsd_exists = Path::new(IMSD_SOCKET_PATH).exists();
    let existing = client.get_data_call_list(timeout).unwrap_or_default();
    let existing_cids: Vec<i32> = existing.iter().map(|c| c.cid).collect();
    let (dc, owned_cid, found_existing) = if let Some(hit) = find_existing_ims_call(&existing) {
        (hit.clone(), client.owns_cid(hit.cid), true)
    } else {
        let (an, profile) = ims_setup_params(client, sim_imsi_prefix, registered_plmn);
        let created = client.setup_data_call(an, &profile, true, DataRequestReason::Normal, timeout)?;
        (created, true, false)
    };

    let proc_v6 = std::fs::read_to_string(PROC_IF_INET6_PATH).ok();
    let mut res = probe_result_from_data_call(&dc, owned_cid, proc_v6.as_deref(), imsd_exists);

    if res.ims_pdn_up && res.pcscf_addrs.is_empty() {
        // 2. Unsolicited IRadioDataIndication.pcoData for this CID
        if let Some(cid) = res.cid {
            merge_pcscf_ips(&mut res.pcscf_addrs, client.pco_pcscf(cid));
            if !res.pcscf_addrs.is_empty() {
                res.pcscf_source = Some("pco");
            }
        }
    }
    if res.ims_pdn_up && res.pcscf_addrs.is_empty() {
        // 3. Pre-stop snapshot captured before Android framework services stopped
        if let Some(cache_path) = prestop_cache {
            merge_pcscf_ips(&mut res.pcscf_addrs, read_prestop_pcscf_cache(cache_path, res.ifname.as_deref()));
            if !res.pcscf_addrs.is_empty() {
                res.pcscf_source = Some("prestop");
            }
        }
    }
    if res.ims_pdn_up && res.pcscf_addrs.is_empty() {
        // 4. Live dumpsys connectivity (e.g., before framework clears LinkProperties)
        if let Some(ifname) = res.ifname.as_deref() {
            if let Ok(out) = std::process::Command::new("dumpsys").args(["-t", "2", "connectivity"]).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    merge_pcscf_ips(&mut res.pcscf_addrs, parse_connectivity_pcscf(&text, ifname));
                    if !res.pcscf_addrs.is_empty() {
                        res.pcscf_source = Some("dumpsys");
                    }
                }
            }
        }
    }
    if found_existing && res.ims_pdn_up && res.pcscf_addrs.is_empty() {
        // 5. Secondary setupDataCall only when reusing an existing PDN whose getDataCallList omitted P-CSCF
        let (an, ims_profile) = ims_setup_params(client, sim_imsi_prefix, registered_plmn);
        let was_owned = client.owns_cid(dc.cid);
        if let Ok(created) = client.setup_data_call(an, &ims_profile, true, DataRequestReason::Normal, timeout) {
            if created.cause == 0 && created.cid >= 0 {
                if existing_cids.contains(&created.cid) {
                    if !was_owned {
                        client.disown_cid(created.cid);
                    }
                } else {
                    res.owned_cid = true;
                }
            }
            merge_pcscf_raw(&mut res.pcscf_addrs, &created.pcscf);
            if res.pcscf_addrs.is_empty() && created.cid >= 0 {
                merge_pcscf_ips(&mut res.pcscf_addrs, client.pco_pcscf(created.cid));
            }
            if !res.pcscf_addrs.is_empty() {
                res.pcscf_source = Some("setup_fallback");
            }
        }
    }

    onebridges::log::log(
        onebridges::log::Level::Info,
        &format!(
            "cell: ims probe: pdn_up={} cid={:?} ifname={} pcscf_count={} source={}",
            res.ims_pdn_up,
            res.cid,
            res.ifname.as_deref().unwrap_or("-"),
            res.pcscf_addrs.len(),
            res.pcscf_source.unwrap_or("none"),
        ),
    );

    if let Ok(out) = std::process::Command::new("getprop").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let slot_idx = usize::try_from(client.slot().index()).unwrap_or(0);
            let (vonr, mmtel, lte_voice) = parse_ims_props(&text, slot_idx);
            res.vonr_enabled = vonr;
            res.mmtel_supported = mmtel;
            res.lte_voice_supported = lte_voice;
        }
    }

    if let Some(sim) = sim_aka {
        res.isim_identity = sim.resolve_ims_identity(timeout).ok();
    }

    Ok(res)
}

/// Probes or establishes the `ims` PDN without a pre-stop snapshot cache (see [`probe_ims_pdn_with_cache`]).
pub fn probe_ims_pdn(
    client: &RadioClient,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
    sim_aka: Option<&dyn SimAkaBackend>,
    timeout: Duration,
) -> Result<ImsProbeResult, RadioClientError> {
    probe_ims_pdn_with_cache(client, sim_imsi_prefix, registered_plmn, sim_aka, None, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iradio::{DataCallActive, LinkAddress};

    #[test]
    fn extracts_rmnet_data1_ipv6_and_pcscf_from_s25u_ims_call() {
        let calls = vec![
            SetupDataCallResult {
                cause: 0,
                cid: 0,
                active: DataCallActive::Active,
                protocol: PdpProtocolType::Ipv4v6,
                ifname: "rmnet_data0".into(),
                addresses: vec![LinkAddress { address: "100.64.10.2/30".into(), ..Default::default() }],
                gateways: vec!["100.64.10.1".into()],
                ..Default::default()
            },
            SetupDataCallResult {
                cause: 0,
                cid: 1,
                active: DataCallActive::Active,
                protocol: PdpProtocolType::Ipv6,
                ifname: "rmnet_data1".into(),
                addresses: vec![LinkAddress { address: "fe80::1/64".into(), ..Default::default() }],
                pcscf: vec!["[2001:1890:1001:2::1]:5060".into(), "2001:1890:1001:2::2/128".into()],
                ..Default::default()
            },
        ];

        let ims_call = find_existing_ims_call(&calls).expect("should find rmnet_data1 IMS call");
        assert_eq!(ims_call.ifname, "rmnet_data1");

        let proc_inet6 = "26000387000100020000000000000005 22 40 00 80 rmnet_data1\n\
                          fe800000000000000000000000000001 22 40 20 80 rmnet_data1\n";
        let res = probe_result_from_data_call(ims_call, false, Some(proc_inet6), true);
        assert!(res.ims_pdn_up);
        assert_eq!(res.ifname.as_deref(), Some("rmnet_data1"));
        assert_eq!(res.local_ipv6, vec!["2600:387:1:2::5".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(
            res.pcscf_addrs,
            vec!["2001:1890:1001:2::1".parse::<IpAddr>().unwrap(), "2001:1890:1001:2::2".parse::<IpAddr>().unwrap(),]
        );
        assert!(res.is_volte_capable());
        assert_eq!(res.status_flags(false), IMS_STATUS_FLAG_PDN_UP);
        assert_eq!(
            res.status_flags(true),
            IMS_STATUS_FLAG_PDN_UP | IMS_STATUS_FLAG_IPSEC_READY | IMS_STATUS_FLAG_VOLTE_CAPABLE
        );
        assert_eq!(res.status_flags_for(true, false, false), IMS_STATUS_FLAG_PDN_UP | IMS_STATUS_FLAG_IPSEC_READY);
        assert_eq!(res.status_flags_for(true, true, true), 0x0f);
    }

    #[test]
    fn parses_live_s25u_att_ims_props() {
        let gp = "\
[persist.radio.is_vonr_enabled_0]: [true]\n\
[persist.sys.ims.supportmmtel1]: [1]\n\
[ril.ims.ltevoicesupport]: [1,0]\n\
[gsm.sim.operator.numeric]: [310280,]\n";
        assert_eq!(parse_ims_props(gp, 0), (Some(true), Some(true), Some(true)));
        assert_eq!(parse_ims_props(gp, 1), (Some(true), Some(true), Some(false)));
    }

    #[test]
    fn parses_pcscf_with_leading_slash_and_port() {
        assert_eq!(parse_pcscf_ip("/2001:1890:1f8:3015::b"), Some("2001:1890:1f8:3015::b".parse::<IpAddr>().unwrap()));
        assert_eq!(parse_pcscf_ip("/10.0.0.1:5060"), Some("10.0.0.1".parse::<IpAddr>().unwrap()));
        assert_eq!(
            parse_pcscf_ip("/[2001:1890:1001:2::1]:5060"),
            Some("2001:1890:1001:2::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            parse_pcscf_ip("/2001:1890:1f8:3015::b/128"),
            Some("2001:1890:1f8:3015::b".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parse_pcscf_ip("/0.0.0.0"), None);
        assert_eq!(parse_pcscf_ip("/::1"), None);
        assert_eq!(parse_pcscf_ip("ff02::1"), None);
        assert_eq!(parse_pcscf_ip("/"), None);
        assert_eq!(parse_pcscf_ip(""), None);
    }

    #[test]
    fn parses_connectivity_pcscf_from_s25u_network_agent_info() {
        let dumpsys = "\
NetworkAgentInfo{network{100} ni{MOBILE[LTE], CONNECTED/CONNECTED, reason: (unspecified), extra: nrphone} lp{{InterfaceName: rmnet_data0 LinkAddresses: [ 100.64.10.2/30 ] DnsAddresses: [ /10.0.0.2 ] PcscfAddresses: [ /10.99.99.1 ] Domains: null MTU: 1430}}}\n\
NetworkAgentInfo{network{101} ni{MOBILE[IMS], CONNECTED/CONNECTED} lp{{InterfaceName: rmnet_data10 LinkAddresses: [ 2600:387::9/64 ] PcscfAddresses: [ /2001:1890:dead::1 ]}}}\n\
NetworkAgentInfo{network{102} ni{MOBILE[IMS], CONNECTED/CONNECTED, reason: (unspecified), extra: ims} lp{{InterfaceName: rmnet_data1 LinkAddresses: [ 2600:387:1:2::5/64 ] DnsAddresses: [ ] PcscfAddresses: [ /2001:1890:1f8:3015::b,/2001:1890:1f8:3215::c ] Domains: null MTU: 1500}}}\n\
NetworkAgentInfo{network{102} lp{{InterfaceName: rmnet_data1 PcscfAddresses: [ /2001:1890:1f8:3215::c, /2001:1890:1f8:2a02::c ]}}}\n";

        let addrs = parse_connectivity_pcscf(dumpsys, "rmnet_data1");
        assert_eq!(
            addrs,
            vec![
                "2001:1890:1f8:3015::b".parse::<IpAddr>().unwrap(),
                "2001:1890:1f8:3215::c".parse::<IpAddr>().unwrap(),
                "2001:1890:1f8:2a02::c".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(parse_connectivity_pcscf(dumpsys, "rmnet_data2").is_empty());
        assert!(parse_connectivity_pcscf(dumpsys, "").is_empty());
    }

    #[test]
    fn recovers_volte_capability_from_connectivity_dump_without_owning_existing_cid() {
        let ims_call = SetupDataCallResult {
            cause: 0,
            cid: 1,
            active: DataCallActive::Active,
            protocol: PdpProtocolType::Ipv6,
            ifname: "rmnet_data1".into(),
            addresses: vec![LinkAddress { address: "fe80::1/64".into(), ..Default::default() }],
            pcscf: Vec::new(),
            ..Default::default()
        };
        let proc_inet6 = "26000387000100020000000000000005 22 40 00 80 rmnet_data1\n";
        let mut res = probe_result_from_data_call(&ims_call, false, Some(proc_inet6), true);
        assert!(res.ims_pdn_up);
        assert!(!res.owned_cid);
        assert!(res.pcscf_addrs.is_empty());
        assert!(!res.is_volte_capable());

        let dumpsys = "NetworkAgentInfo{network{102} lp{{InterfaceName: rmnet_data1 PcscfAddresses: [ /2001:1890:1f8:3015::b,/2001:1890:1f8:3215::c ]}}}\n";
        merge_pcscf_ips(&mut res.pcscf_addrs, parse_connectivity_pcscf(dumpsys, "rmnet_data1"));
        merge_pcscf_raw(&mut res.pcscf_addrs, &["/2001:1890:1f8:3015::b".into(), "/2001:1890:1f8:2a02::c".into()]);

        assert!(!res.owned_cid);
        assert!(res.is_volte_capable());
        assert_eq!(res.primary_pcscf(), Some("2001:1890:1f8:3015::b".parse::<IpAddr>().unwrap()));
        assert_eq!(res.pcscf_addrs.len(), 3);
        let dbg = format!("{res:?}");
        assert!(!dbg.contains("1890:1f8:3015"), "raw P-CSCF must stay redacted: {dbg}");
        assert!(dbg.contains("pcscf_count: 3"), "{dbg}");
    }

    #[test]
    fn default_profile_and_prestop_pcscf_cache_matching_expiry_and_retry_retention() {
        let def = ims_default_profile("ims");
        assert_eq!(def.profile_id, 2);
        assert_eq!(def.infrastructure_bitmap, 3);

        let now = 1_760_000_000u64;
        let fresh =
            format!("epoch={}\nrmnet_data0 10.1.2.3\nrmnet_data1 2001:1890:1f8:3015::b,10.20.30.40\n", now - 120);
        // Exact ifname match wins over earlier rmnet_data0 entry
        assert_eq!(
            parse_prestop_pcscf_cache(&fresh, Some("rmnet_data1"), now),
            vec!["2001:1890:1f8:3015::b".parse::<IpAddr>().unwrap(), "10.20.30.40".parse::<IpAddr>().unwrap(),]
        );
        // Unknown/absent ifname falls back to first rmnet_data* entry
        assert_eq!(
            parse_prestop_pcscf_cache(&fresh, Some("rmnet_data9"), now),
            vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
        );
        // >300s stale cache is rejected
        let stale = format!("epoch={}\nrmnet_data1 2001:1890:1f8:3015::b\n", now - 301);
        assert!(parse_prestop_pcscf_cache(&stale, Some("rmnet_data1"), now).is_empty());

        // File read preserves pre-stop snapshot so IMS REGISTER retries can still read it.
        let tmp = std::env::temp_dir().join(format!("oneios-prestop-test-{}.cache", std::process::id()));
        let cur_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        std::fs::write(&tmp, format!("epoch={cur_now}\nrmnet_data1 10.99.88.77\n")).unwrap();
        let read_back = read_prestop_pcscf_cache(&tmp, Some("rmnet_data1"));
        assert_eq!(read_back, vec!["10.99.88.77".parse::<IpAddr>().unwrap()]);
        assert!(tmp.exists(), "pre-stop cache file must be retained for REGISTER retries");
        let retry_read = read_prestop_pcscf_cache(&tmp, Some("rmnet_data1"));
        assert_eq!(retry_read, read_back);
        let _ = std::fs::remove_file(&tmp);
    }
}
