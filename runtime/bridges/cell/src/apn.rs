// SPDX-License-Identifier: MIT
//! Carrier-agnostic APN discovery from Android's `com.android.providers.telephony` `shared_prefs` XML files and
//! `ril.attach.apn{slot}` fallback.
//!
//! Probes `/data/user_de/0/com.android.providers.telephony/shared_prefs/` first, then
//! `/data_mirror/data_de/null/0/com.android.providers.telephony/shared_prefs/` (mounted outside `/data`, so visible
//! inside `xnuhost`'s `/data` bind-mount namespace), and finally `getprop ril.attach.apn{slot}`, using a
//! zero-dependency pure-Rust XML scanner.
//!
//! Privacy invariant: `user`, `password`, IMSI prefixes, and MCC/MNC numerics are never logged or included in source
//! descriptions; `DataProfileInfo`'s `Debug` implementation redacts credentials to lengths.

use crate::iradio::{ApnAuthType, DataProfileInfo, PdpProtocolType, INFRASTRUCTURE_CELLULAR};
use onecell_parse::props::parse_getprop;
use std::collections::BTreeMap;
use std::path::Path;

/// Standard Android DE storage directory for telephony APN preferences (accessible to root while zygote is stopped).
pub const TELEPHONY_SHARED_PREFS_DIR: &str = "/data/user_de/0/com.android.providers.telephony/shared_prefs";
/// Mirror DE storage directory outside `/data` (remains visible inside `xnuhost`'s `/data` bind-mount).
pub const TELEPHONY_SHARED_PREFS_MIRROR_DIR: &str =
    "/data_mirror/data_de/null/0/com.android.providers.telephony/shared_prefs";
pub const PREFERRED_APN_XML: &str = "preferred-apn.xml";
pub const PREFERRED_FULL_APN_XML: &str = "preferred-full-apn.xml";

/// Maps an AOSP `Telephony.Carriers.TYPE` comma-separated string (`default,mms,supl,fota`, etc.) to the
/// `DataProfileInfo.supportedApnTypesBitmap` bitmask (defaults to `17` = `ApnTypes.DEFAULT` when empty or unmatched).
pub fn apn_types_bitmap(csv: &str) -> i32 {
    let mut bitmap = 0i32;
    for raw in csv.split(',') {
        let token = raw.trim().to_ascii_lowercase();
        let bit = match token.as_str() {
            "default" | "*" => 17,
            "mms" => 2,
            "supl" => 4,
            "dun" => 8,
            "hipri" => 16,
            "fota" => 32,
            "ims" => 64,
            "cbs" => 128,
            "ia" => 256,
            "emergency" => 512,
            "xcap" => 2048,
            _ => 0,
        };
        bitmap |= bit;
    }
    if bitmap == 0 {
        17
    } else {
        bitmap
    }
}

/// Extracts the active slot's SIM operator numeric (`gsm.sim.operator.numeric`, e.g. `"310280"`) transiently from
/// `getprop` output without storing it in `Snapshot` or `ObCellState`.
pub fn sim_numeric_from_getprop(getprop: &str, slot_idx: Option<usize>) -> Option<String> {
    let map = parse_getprop(getprop);
    let raw = map.get("gsm.sim.operator.numeric")?;
    let slots: Vec<&str> = raw.split(',').map(str::trim).collect();
    let picked = match slot_idx {
        Some(idx) => slots.get(idx).copied().unwrap_or(""),
        None => slots.into_iter().find(|s| !s.is_empty()).unwrap_or(""),
    };
    (!picked.is_empty() && picked.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| picked.to_owned())
}

/// Extracts `ril.attach.apn{slot}` (`ril.attach.apn0` / `ril.attach.apn1`) transiently from `getprop` output.
pub fn attach_apn_from_getprop(getprop: &str, slot_idx: Option<usize>) -> Option<(String, usize)> {
    let map = parse_getprop(getprop);
    let slots: &[usize] = match slot_idx {
        Some(idx) => {
            return map
                .get(&format!("ril.attach.apn{idx}"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| (s.to_owned(), idx))
        }
        None => &[0, 1],
    };
    for &idx in slots {
        if let Some(apn) = map.get(&format!("ril.attach.apn{idx}")).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return Some((apn.to_owned(), idx));
        }
    }
    None
}

fn read_attach_apn_from_system(slot_idx: Option<usize>) -> Option<(String, usize)> {
    let candidates: &[usize] = match slot_idx {
        Some(0) => &[0],
        Some(1) => &[1],
        Some(_) => return None,
        None => &[0, 1],
    };
    for &idx in candidates {
        let key = format!("ril.attach.apn{idx}");
        if let Ok(out) = std::process::Command::new("getprop").arg(&key).output() {
            if out.status.success() {
                let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !val.is_empty() {
                    return Some((val, idx));
                }
            }
        }
    }
    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16).ok().filter(|&cp| cp != 0).and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().filter(|&cp| cp != 0).and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Finds the end byte index of `<...>` outside quoted attributes.
fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

fn parse_attributes(attr_str: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut value = None;
    let bytes = attr_str.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = &attr_str[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let raw_val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let v = &attr_str[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            v
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &attr_str[val_start..i]
        };
        if key == "name" {
            name = Some(unescape_xml(raw_val));
        } else if key == "value" {
            value = Some(unescape_xml(raw_val));
        }
    }
    (name, value)
}

/// Parses an Android `shared_prefs/*.xml` `<map>` file into a key-value map.
pub fn parse_shared_prefs_xml(xml: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut pos = 0;
    let len = xml.len();

    while pos < len {
        let Some(rel_lt) = xml[pos..].find('<') else {
            break;
        };
        let lt = pos + rel_lt;
        let rest = &xml[lt..];

        if let Some(after) = rest.strip_prefix("<!--") {
            if let Some(end) = after.find("-->") {
                pos = lt + 4 + end + 3;
            } else {
                break;
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            if let Some(end) = after.find("?>") {
                pos = lt + 2 + end + 2;
            } else {
                break;
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            if let Some(end) = after.find("]]>") {
                pos = lt + 9 + end + 3;
            } else {
                break;
            }
            continue;
        }

        let Some(rel_gt) = find_tag_end(&rest[1..]) else {
            break;
        };
        let tag_inner = &rest[1..1 + rel_gt];
        pos = lt + 1 + rel_gt + 1;

        let trimmed = tag_inner.trim();
        if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('!') {
            continue;
        }

        let (self_closing, content) = match trimmed.strip_suffix('/') {
            Some(c) => (true, c.trim_end()),
            None => (false, trimmed),
        };
        let (tag_name, attr_str) = match content.find(char::is_whitespace) {
            Some(idx) => (&content[..idx], &content[idx..]),
            None => (content, ""),
        };

        let is_value_tag = matches!(tag_name, "string" | "long" | "int" | "boolean" | "float" | "double");
        if !is_value_tag {
            continue;
        }

        let (name_attr, value_attr) = parse_attributes(attr_str);
        if self_closing {
            if let Some(name) = name_attr {
                map.insert(name, value_attr.unwrap_or_default());
            }
            continue;
        }

        // Read element text up to `</tag_name>` (handling CDATA or nested content cleanly).
        let close_needle = format!("</{tag_name}");
        let mut body = String::new();
        let mut cur = pos;
        while cur < len {
            let chunk = &xml[cur..];
            if let Some(after) = chunk.strip_prefix("<![CDATA[") {
                if let Some(end) = after.find("]]>") {
                    body.push_str(&after[..end]);
                    cur += 9 + end + 3;
                    continue;
                }
            }
            if let Some(next_lt) = chunk.find('<') {
                body.push_str(&unescape_xml(&chunk[..next_lt]));
                cur += next_lt;
                if xml[cur..].starts_with(&close_needle)
                    && xml[cur + close_needle.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
                {
                    if let Some(close_gt) = xml[cur + close_needle.len()..].find('>') {
                        pos = cur + close_needle.len() + close_gt + 1;
                    } else {
                        pos = len;
                    }
                    break;
                }
                // Unexpected child/other tag inside body: skip past `>` without infinite loop.
                if let Some(skip_gt) = find_tag_end(&xml[cur + 1..]) {
                    cur += 1 + skip_gt + 1;
                } else {
                    pos = len;
                    break;
                }
            } else {
                body.push_str(&unescape_xml(chunk));
                pos = len;
                break;
            }
        }

        if let Some(name) = name_attr {
            map.insert(name, value_attr.unwrap_or(body));
        }
    }

    map
}

fn parse_sub_id_suffix(suffix: &str) -> Option<Option<i64>> {
    if suffix.is_empty() {
        return Some(None);
    }
    let digits = suffix.strip_prefix('_').unwrap_or(suffix);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse::<i64>().ok().map(Some)
    } else {
        None
    }
}

/// Parses `preferred-apn.xml` entries (`apn_id<subId>` or `apn_id`) into `subId -> apn_id`.
fn parse_preferred_apn_ids(xml: &str) -> BTreeMap<Option<i64>, i64> {
    let mut out = BTreeMap::new();
    for (k, v) in parse_shared_prefs_xml(xml) {
        if let Some(suffix) = k.strip_prefix("apn_id") {
            if let Some(sub_id) = parse_sub_id_suffix(suffix) {
                if let Ok(apn_id) = v.trim().parse::<i64>() {
                    out.insert(sub_id, apn_id);
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
struct RawApnRecord {
    sub_id: Option<i64>,
    apn_id: Option<i64>,
    apn: Option<String>,
    protocol: Option<String>,
    roaming_protocol: Option<String>,
    apn_type: Option<String>,
    numeric: Option<String>,
    mcc: Option<String>,
    mnc: Option<String>,
    carrier_enabled: Option<String>,
    infrastructure_bitmask: Option<String>,
    profile_id: Option<String>,
    authtype: Option<String>,
    user: Option<String>,
    password: Option<String>,
    mtu: Option<String>,
    mtu_v4: Option<String>,
    mtu_v6: Option<String>,
}

impl RawApnRecord {
    fn effective_numeric(&self) -> Option<String> {
        if let Some(n) = self.numeric.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(n.to_owned());
        }
        match (
            self.mcc.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            self.mnc.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(mcc), Some(mnc)) => Some(format!("{mcc}{mnc}")),
            _ => None,
        }
    }

    fn is_enabled(&self) -> bool {
        match self.carrier_enabled.as_deref().map(str::trim) {
            None | Some("") => true,
            Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        }
    }

    fn has_type(&self, want: &str) -> bool {
        self.apn_type.as_deref().is_some_and(|csv| csv.split(',').any(|t| t.trim().eq_ignore_ascii_case(want)))
    }

    fn has_default_type(&self) -> bool {
        self.apn_type.as_deref().is_some_and(|csv| {
            csv.split(',').any(|t| matches!(t.trim().to_ascii_lowercase().as_str(), "default" | "*"))
        })
    }

    fn has_ims_type(&self) -> bool {
        self.has_type("ims")
    }

    fn to_data_profile(&self) -> Option<DataProfileInfo> {
        let apn = self.apn.as_deref()?.trim();
        if apn.is_empty() {
            return None;
        }
        let protocol = parse_pdp_protocol(self.protocol.as_deref());
        let roaming_protocol = match self.roaming_protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => parse_pdp_protocol(Some(r)),
            None => protocol,
        };
        let user = self.user.clone().unwrap_or_default();
        let password = self.password.clone().unwrap_or_default();
        let auth_type = parse_auth_type(self.authtype.as_deref(), !user.is_empty());
        let profile_id =
            self.profile_id.as_deref().and_then(|s| s.trim().parse::<i32>().ok()).filter(|&v| v >= 0).unwrap_or(0);
        let supported_apn_types_bitmap = apn_types_bitmap(self.apn_type.as_deref().unwrap_or("default"));
        let mtu_base = self.mtu.as_deref().and_then(|s| s.trim().parse::<i32>().ok()).filter(|&v| v > 0).unwrap_or(0);
        let mtu_v4 =
            self.mtu_v4.as_deref().and_then(|s| s.trim().parse::<i32>().ok()).filter(|&v| v > 0).unwrap_or(mtu_base);
        let mtu_v6 =
            self.mtu_v6.as_deref().and_then(|s| s.trim().parse::<i32>().ok()).filter(|&v| v > 0).unwrap_or(mtu_base);
        let infrastructure_bitmap = self
            .infrastructure_bitmask
            .as_deref()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(INFRASTRUCTURE_CELLULAR);

        Some(DataProfileInfo {
            profile_id,
            apn: apn.to_owned(),
            protocol,
            roaming_protocol,
            auth_type,
            user,
            password,
            profile_type: 1, // TYPE_3GPP
            max_conns_time: 0,
            max_conns: 0,
            wait_time: 0,
            enabled: true,
            supported_apn_types_bitmap,
            bearer_bitmap: 0,
            mtu_v4,
            mtu_v6,
            preferred: true,
            persistent: false,
            always_on: false,
            infrastructure_bitmap,
        })
    }
}

fn parse_pdp_protocol(raw: Option<&str>) -> PdpProtocolType {
    match raw.map(str::trim).unwrap_or("").to_ascii_uppercase().as_str() {
        "IP" | "IPV4" => PdpProtocolType::Ip,
        "IPV6" => PdpProtocolType::Ipv6,
        "IPV4V6" | "" => PdpProtocolType::Ipv4v6,
        "PPP" => PdpProtocolType::Ppp,
        "NON-IP" | "NON_IP" => PdpProtocolType::NonIp,
        "UNSTRUCTURED" => PdpProtocolType::Unstructured,
        _ => PdpProtocolType::Ipv4v6,
    }
}

fn parse_auth_type(raw: Option<&str>, has_user: bool) -> ApnAuthType {
    match raw.and_then(|s| s.trim().parse::<i32>().ok()) {
        Some(1) => ApnAuthType::PapNoChap,
        Some(2) => ApnAuthType::NoPapChap,
        Some(3) => ApnAuthType::PapChap,
        Some(0) => ApnAuthType::NoPapNoChap,
        _ if has_user => ApnAuthType::PapChap,
        _ => ApnAuthType::NoPapNoChap,
    }
}

/// Ordered longest-first so `mtu_v4`/`mtu_v6` match before `mtu` and `apn_id` matches before `apn`.
const APN_KEY_PREFIXES: &[&str] = &[
    "infrastructure_bitmask",
    "infrastructure_bitmap",
    "roaming_protocol",
    "carrier_enabled",
    "profile_id",
    "authtype",
    "protocol",
    "numeric",
    "password",
    "apn_id",
    "mtu_v4",
    "mtu_v6",
    "user",
    "type",
    "mtu",
    "mcc",
    "mnc",
    "apn",
];

fn split_apn_field_key(key: &str) -> Option<(&'static str, Option<i64>)> {
    for &prefix in APN_KEY_PREFIXES {
        if let Some(rest) = key.strip_prefix(prefix) {
            if let Some(sub_id) = parse_sub_id_suffix(rest) {
                return Some((prefix, sub_id));
            }
        }
    }
    None
}

fn parse_full_apn_records(xml: &str) -> Vec<RawApnRecord> {
    let mut by_sub: BTreeMap<Option<i64>, RawApnRecord> = BTreeMap::new();
    for (k, v) in parse_shared_prefs_xml(xml) {
        let Some((field, sub_id)) = split_apn_field_key(&k) else {
            continue;
        };
        let rec = by_sub.entry(sub_id).or_insert_with(|| RawApnRecord { sub_id, ..Default::default() });
        match field {
            "apn_id" => rec.apn_id = v.trim().parse::<i64>().ok(),
            "apn" => rec.apn = Some(v),
            "protocol" => rec.protocol = Some(v),
            "roaming_protocol" => rec.roaming_protocol = Some(v),
            "type" => rec.apn_type = Some(v),
            "numeric" => rec.numeric = Some(v),
            "mcc" => rec.mcc = Some(v),
            "mnc" => rec.mnc = Some(v),
            "carrier_enabled" => rec.carrier_enabled = Some(v),
            "infrastructure_bitmask" | "infrastructure_bitmap" => rec.infrastructure_bitmask = Some(v),
            "profile_id" => rec.profile_id = Some(v),
            "authtype" => rec.authtype = Some(v),
            "user" => rec.user = Some(v),
            "password" => rec.password = Some(v),
            "mtu" => rec.mtu = Some(v),
            "mtu_v4" => rec.mtu_v4 = Some(v),
            "mtu_v6" => rec.mtu_v6 = Some(v),
            _ => {}
        }
    }
    by_sub.into_values().collect()
}

fn numeric_match_tier(sim_imsi_prefix: Option<&str>, rec_numeric: Option<&str>) -> Option<u8> {
    match (sim_imsi_prefix, rec_numeric) {
        (Some(want), Some(have)) if want == have => Some(3u8),
        (Some(want), Some(have)) if have.len() >= 5 && want.starts_with(have) => Some(2u8),
        (Some(_), Some(_)) => None, // never cross-apply a different carrier's APN
        (Some(_), None) => Some(1u8),
        (None, _) => Some(1u8),
    }
}

fn registered_plmn_tie(registered_plmn: Option<&str>, rec_numeric: Option<&str>) -> u8 {
    match (registered_plmn, rec_numeric) {
        (Some(reg), Some(have)) if !have.is_empty() && reg.starts_with(have) => 1u8,
        _ => 0u8,
    }
}

/// Resolves the active internet [`DataProfileInfo`] and a zero-PII source description from in-memory XML texts.
///
/// Carrier matching uses `sim_imsi_prefix` (`imsi_prefix.starts_with(rec_numeric)` / exact SIM home numeric match)
/// rather than rejecting when `registered_plmn` differs (e.g., AT&T SIM `310280` registered on `310410`).
/// `registered_plmn` is only consulted as a soft tie-breaker among otherwise compatible candidates.
pub fn resolve_data_profile_from_xml_with_plmn(
    preferred_apn_xml: Option<&str>,
    preferred_full_apn_xml: Option<&str>,
    apn_override: Option<&str>,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> (DataProfileInfo, String) {
    if let Some(override_apn) = apn_override.map(str::trim).filter(|s| !s.is_empty()) {
        return (DataProfileInfo::internet(override_apn), "override (cell-apn)".to_owned());
    }

    let Some(full_xml) = preferred_full_apn_xml else {
        return (DataProfileInfo::internet(""), "fallback (shared_prefs missing)".to_owned());
    };

    let pref_ids = preferred_apn_xml.map(parse_preferred_apn_ids).unwrap_or_default();
    let records = parse_full_apn_records(full_xml);
    let sim_num = sim_imsi_prefix.map(str::trim).filter(|s| !s.is_empty());
    let reg_num = registered_plmn.map(str::trim).filter(|s| !s.is_empty());

    let mut candidates: Vec<(u8, u8, u8, i64, DataProfileInfo, Option<i64>)> = Vec::new();
    for rec in records {
        if !rec.is_enabled() || !rec.has_default_type() {
            continue;
        }
        let Some(numeric_tier) = numeric_match_tier(sim_num, rec.effective_numeric().as_deref()) else {
            continue;
        };
        let reg_tie = registered_plmn_tie(reg_num, rec.effective_numeric().as_deref());
        let Some(profile) = rec.to_data_profile() else {
            continue;
        };
        let pref_tier = match pref_ids.get(&rec.sub_id) {
            Some(&pref_apn_id) if rec.apn_id.is_none_or(|id| id == pref_apn_id) => 2u8,
            Some(_) => 1u8,
            None => 0u8,
        };
        let sub_sort = rec.sub_id.unwrap_or(-1);
        candidates.push((pref_tier, numeric_tier, reg_tie, sub_sort, profile, rec.sub_id));
    }

    // Highest preferred tier, SIM home numeric match, optional registered PLMN tie-breaker, highest subId first.
    candidates.sort_by_key(|a| std::cmp::Reverse((a.0, a.1, a.2, a.3)));

    if let Some((pref_tier, _, _, _, profile, sub_id)) = candidates.into_iter().next() {
        let source = match (sub_id, pref_tier == 2) {
            (Some(id), true) => format!("preferred-full-apn.xml (subId {id}, preferred-apn.xml match)"),
            (Some(id), false) => format!("preferred-full-apn.xml (subId {id})"),
            (None, true) => "preferred-full-apn.xml (default, preferred-apn.xml match)".to_owned(),
            (None, false) => "preferred-full-apn.xml (default)".to_owned(),
        };
        return (profile, source);
    }

    (DataProfileInfo::internet(""), "fallback (no matching XML APN)".to_owned())
}

/// Resolves the active internet [`DataProfileInfo`] and a zero-PII source description from in-memory XML texts.
pub fn resolve_data_profile_from_xml(
    preferred_apn_xml: Option<&str>,
    preferred_full_apn_xml: Option<&str>,
    apn_override: Option<&str>,
    sim_numeric: Option<&str>,
) -> (DataProfileInfo, String) {
    resolve_data_profile_from_xml_with_plmn(preferred_apn_xml, preferred_full_apn_xml, apn_override, sim_numeric, None)
}

/// Resolves the active internet [`DataProfileInfo`] from a specific `shared_prefs` directory (test-injectable).
pub fn resolve_data_profile_from_dir_with_plmn(
    dir: &Path,
    apn_override: Option<&str>,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> (DataProfileInfo, String) {
    if let Some(override_apn) = apn_override.map(str::trim).filter(|s| !s.is_empty()) {
        return (DataProfileInfo::internet(override_apn), "override (cell-apn)".to_owned());
    }
    let pref_xml = std::fs::read_to_string(dir.join(PREFERRED_APN_XML)).ok();
    let full_xml = std::fs::read_to_string(dir.join(PREFERRED_FULL_APN_XML)).ok();
    resolve_data_profile_from_xml_with_plmn(
        pref_xml.as_deref(),
        full_xml.as_deref(),
        apn_override,
        sim_imsi_prefix,
        registered_plmn,
    )
}

/// Resolves the active internet [`DataProfileInfo`] from a specific `shared_prefs` directory (test-injectable).
pub fn resolve_data_profile_from_dir(
    dir: &Path,
    apn_override: Option<&str>,
    sim_numeric: Option<&str>,
) -> (DataProfileInfo, String) {
    resolve_data_profile_from_dir_with_plmn(dir, apn_override, sim_numeric, None)
}

fn resolve_from_ordered_dirs(
    dirs: &[&Path],
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> Result<(DataProfileInfo, String), bool> {
    let mut saw_xml = false;
    for &dir in dirs {
        let full_xml = match std::fs::read_to_string(dir.join(PREFERRED_FULL_APN_XML)) {
            Ok(xml) => xml,
            Err(_) => continue,
        };
        saw_xml = true;
        let pref_xml = std::fs::read_to_string(dir.join(PREFERRED_APN_XML)).ok();
        let (profile, source) = resolve_data_profile_from_xml_with_plmn(
            pref_xml.as_deref(),
            Some(&full_xml),
            None,
            sim_imsi_prefix,
            registered_plmn,
        );
        if !profile.apn.is_empty() {
            let source = if dir == Path::new(TELEPHONY_SHARED_PREFS_MIRROR_DIR) {
                format!("{source} via /data_mirror")
            } else {
                source
            };
            return Ok((profile, source));
        }
    }
    Err(saw_xml)
}

/// Resolves the active internet [`DataProfileInfo`] across ordered `shared_prefs` directories, optional
/// `ril.attach.apn{slot}` fallback, and explicit override (pure/test-injectable).
pub fn resolve_data_profile_from_sources(
    dirs: &[&Path],
    apn_override: Option<&str>,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
    attach_apn: Option<(&str, usize)>,
) -> (DataProfileInfo, String) {
    if let Some(override_apn) = apn_override.map(str::trim).filter(|s| !s.is_empty()) {
        return (DataProfileInfo::internet(override_apn), "override (cell-apn)".to_owned());
    }
    let saw_xml = match resolve_from_ordered_dirs(dirs, sim_imsi_prefix, registered_plmn) {
        Ok(hit) => return hit,
        Err(saw) => saw,
    };
    if let Some((raw, slot)) = attach_apn {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (DataProfileInfo::internet(trimmed), format!("getprop (ril.attach.apn{slot})"));
        }
    }
    let reason = if saw_xml { "fallback (no matching XML APN)" } else { "fallback (shared_prefs missing)" };
    (DataProfileInfo::internet(""), reason.to_owned())
}

/// Resolves the active internet [`DataProfileInfo`] with full mount-namespace fallback:
/// 1. Explicit override (`cell-apn` / `ONEIOS_CELL_APN`)
/// 2. `/data/user_de/0/com.android.providers.telephony/shared_prefs`
/// 3. `/data_mirror/data_de/null/0/com.android.providers.telephony/shared_prefs`
/// 4. `getprop ril.attach.apn{slot}` (`ril.attach.apn0` / `ril.attach.apn1`)
/// 5. Empty fallback
pub fn resolve_data_profile_with_context(
    apn_override: Option<&str>,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
    slot_idx: Option<usize>,
) -> (DataProfileInfo, String) {
    if let Some(override_apn) = apn_override.map(str::trim).filter(|s| !s.is_empty()) {
        return (DataProfileInfo::internet(override_apn), "override (cell-apn)".to_owned());
    }
    let dirs = [Path::new(TELEPHONY_SHARED_PREFS_DIR), Path::new(TELEPHONY_SHARED_PREFS_MIRROR_DIR)];
    let saw_xml = match resolve_from_ordered_dirs(&dirs, sim_imsi_prefix, registered_plmn) {
        Ok(hit) => return hit,
        Err(saw) => saw,
    };
    if let Some((attach, slot)) = read_attach_apn_from_system(slot_idx) {
        return (DataProfileInfo::internet(&attach), format!("getprop (ril.attach.apn{slot})"));
    }
    let reason = if saw_xml { "fallback (no matching XML APN)" } else { "fallback (shared_prefs missing)" };
    (DataProfileInfo::internet(""), reason.to_owned())
}

/// Resolves the active internet [`DataProfileInfo`] and source description from Android's telephony `shared_prefs`
/// (`/data/user_de/...` then `/data_mirror/data_de/...`) and `getprop ril.attach.apn{slot}`.
pub fn resolve_data_profile(apn_override: Option<&str>, sim_numeric: Option<&str>) -> (DataProfileInfo, String) {
    resolve_data_profile_with_context(apn_override, sim_numeric, None, None)
}

/// Resolves the active carrier IMS [`DataProfileInfo`] (`type` contains `"ims"`) from `preferred-full-apn.xml` text.
pub fn resolve_ims_profile_from_xml(
    preferred_full_apn_xml: Option<&str>,
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> Option<(DataProfileInfo, String)> {
    let full_xml = preferred_full_apn_xml?;
    let records = parse_full_apn_records(full_xml);
    let sim_num = sim_imsi_prefix.map(str::trim).filter(|s| !s.is_empty());
    let reg_num = registered_plmn.map(str::trim).filter(|s| !s.is_empty());

    let mut candidates: Vec<(u8, u8, i64, DataProfileInfo, Option<i64>)> = Vec::new();
    for rec in records {
        if !rec.is_enabled() || !rec.has_ims_type() {
            continue;
        }
        let Some(numeric_tier) = numeric_match_tier(sim_num, rec.effective_numeric().as_deref()) else {
            continue;
        };
        let reg_tie = registered_plmn_tie(reg_num, rec.effective_numeric().as_deref());
        let Some(profile) = rec.to_data_profile() else {
            continue;
        };
        let sub_sort = rec.sub_id.unwrap_or(-1);
        candidates.push((numeric_tier, reg_tie, sub_sort, profile, rec.sub_id));
    }

    candidates.sort_by_key(|a| std::cmp::Reverse((a.0, a.1, a.2)));
    let (_, _, _, profile, sub_id) = candidates.into_iter().next()?;
    let source = match sub_id {
        Some(id) => format!("preferred-full-apn.xml (ims, subId {id})"),
        None => "preferred-full-apn.xml (ims, default)".to_owned(),
    };
    Some((profile, source))
}

/// Resolves the carrier IMS [`DataProfileInfo`] (`type` contains `"ims"`) from a `shared_prefs` directory.
pub fn resolve_ims_profile_from_dir(dir: &Path, sim_imsi_prefix: Option<&str>) -> Option<(DataProfileInfo, String)> {
    let full_xml = std::fs::read_to_string(dir.join(PREFERRED_FULL_APN_XML)).ok()?;
    resolve_ims_profile_from_xml(Some(&full_xml), sim_imsi_prefix, None)
}

/// Resolves the carrier IMS [`DataProfileInfo`] from `/data/user_de/...` or `/data_mirror/data_de/...`.
pub fn resolve_ims_profile(
    sim_imsi_prefix: Option<&str>,
    registered_plmn: Option<&str>,
) -> Option<(DataProfileInfo, String)> {
    for path in [TELEPHONY_SHARED_PREFS_DIR, TELEPHONY_SHARED_PREFS_MIRROR_DIR] {
        let dir = Path::new(path);
        if let Ok(full_xml) = std::fs::read_to_string(dir.join(PREFERRED_FULL_APN_XML)) {
            if let Some((profile, source)) =
                resolve_ims_profile_from_xml(Some(&full_xml), sim_imsi_prefix, registered_plmn)
            {
                let source = if path == TELEPHONY_SHARED_PREFS_MIRROR_DIR {
                    format!("{source} via /data_mirror")
                } else {
                    source
                };
                return Some((profile, source));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATT_PREF_XML: &str = r#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <long name="apn_id20" value="9326" />
</map>
"#;

    const ATT_FULL_XML: &str = r#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <long name="apn_id20" value="9326" />
    <string name="apn20">nrphone</string>
    <string name="protocol20">IPV4V6</string>
    <string name="roaming_protocol20">IPV4V6</string>
    <string name="type20">default,mms,supl,fota</string>
    <string name="numeric20">310280</string>
    <string name="carrier_enabled20">1</string>
    <string name="infrastructure_bitmask20">3</string>
    <string name="profile_id20">0</string>
    <string name="authtype20">-1</string>
    <string name="user20"></string>
    <string name="password20"></string>
</map>
"#;

    const MULTI_CARRIER_FULL_XML: &str = r#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <!-- Older T-Mobile eSIM subId 14 -->
    <long name="apn_id14" value="4101" />
    <string name="apn14">fast.t-mobile.com</string>
    <string name="protocol14">IPV6</string>
    <string name="roaming_protocol14">IP</string>
    <string name="type14">default,mms,supl</string>
    <string name="numeric14">310260</string>
    <string name="carrier_enabled14">1</string>
    <string name="infrastructure_bitmask14">1</string>
    <int name="mtu_v414" value="1440" />
    <int name="mtu_v614" value="1440" />
    <string name="authtype14">0</string>
    <string name="user14"></string>
    <string name="password14"></string>

    <!-- Newer T-Mobile subId 19 -->
    <long name="apn_id19" value="4102" />
    <string name="apn19">fast.t-mobile.com</string>
    <string name="protocol19">IPV4V6</string>
    <string name="roaming_protocol19">IPV4V6</string>
    <string name="type19">default,supl,hipri,xcap</string>
    <string name="numeric19">310260</string>
    <string name="carrier_enabled19">1</string>
    <string name="infrastructure_bitmask19">1</string>
    <int name="mtu19" value="1436" />
    <string name="authtype19">-1</string>

    <!-- Verizon subId 22 -->
    <long name="apn_id22" value="8800" />
    <string name="apn22">VZWINTERNET</string>
    <string name="protocol22">IPV4V6</string>
    <string name="roaming_protocol22">IPV4V6</string>
    <string name="type22">default,dun,supl</string>
    <string name="numeric22">311480</string>
    <string name="carrier_enabled22">1</string>
    <string name="infrastructure_bitmask22">1</string>
    <int name="mtu_v422" value="1428" />
    <int name="mtu_v622" value="1428" />
    <string name="authtype22">1</string>
    <string name="user22">secret_user</string>
    <string name="password22">secret_pass</string>

    <!-- Disabled Verizon subId 25 must be ignored -->
    <long name="apn_id25" value="8801" />
    <string name="apn25">VZWADMIN</string>
    <string name="type25">default</string>
    <string name="numeric25">311480</string>
    <string name="carrier_enabled25">0</string>

    <!-- Non-default IMS subId 26 must be ignored -->
    <long name="apn_id26" value="8802" />
    <string name="apn26">VZWIMS</string>
    <string name="type26">ims,emergency</string>
    <string name="numeric26">311480</string>
    <string name="carrier_enabled26">1</string>
</map>
"#;

    #[test]
    fn apn_types_bitmap_flags_and_default() {
        assert_eq!(apn_types_bitmap(""), 17);
        assert_eq!(apn_types_bitmap("unknown"), 17);
        assert_eq!(apn_types_bitmap("default"), 17);
        assert_eq!(apn_types_bitmap("default,mms,supl,fota"), 17 | 2 | 4 | 32);
        assert_eq!(
            apn_types_bitmap("default, mms, supl, dun, hipri, fota, ims, cbs, ia, emergency, xcap"),
            17 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256 | 512 | 2048
        );
    }

    #[test]
    fn xml_parser_handles_entities_comments_and_nested_sets() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<map>
    <!-- comment -->
    <long name="apn_id20" value="9326" />
    <string name="apn20">corp&amp;net&#x2d;1</string>
    <string name="user20"></string>
    <boolean name="flag20" value="true" />
    <int name="mtu_v420" value="1400" />
    <set name="ignored_set"><string>inner_without_name</string></set>
    <string name="cdata20"><![CDATA[a&b]]></string>
</map>"#;
        let parsed = parse_shared_prefs_xml(xml);
        assert_eq!(parsed.get("apn_id20").map(String::as_str), Some("9326"));
        assert_eq!(parsed.get("apn20").map(String::as_str), Some("corp&net-1"));
        assert_eq!(parsed.get("user20").map(String::as_str), Some(""));
        assert_eq!(parsed.get("flag20").map(String::as_str), Some("true"));
        assert_eq!(parsed.get("mtu_v420").map(String::as_str), Some("1400"));
        assert_eq!(parsed.get("cdata20").map(String::as_str), Some("a&b"));
        assert!(!parsed.values().any(|v| v == "inner_without_name"));
    }

    #[test]
    fn resolves_att_nrphone_from_real_s25u_xml_layout() {
        let (prof, src) = resolve_data_profile_from_xml(Some(ATT_PREF_XML), Some(ATT_FULL_XML), None, Some("310280"));
        assert_eq!(prof.apn, "nrphone");
        assert_eq!(prof.protocol, PdpProtocolType::Ipv4v6);
        assert_eq!(prof.roaming_protocol, PdpProtocolType::Ipv4v6);
        assert_eq!(prof.supported_apn_types_bitmap, 17 | 2 | 4 | 32);
        assert_eq!(prof.infrastructure_bitmap, 3);
        assert_eq!(prof.auth_type, ApnAuthType::NoPapNoChap);
        assert_eq!(prof.mtu_v4, 0);
        assert_eq!(prof.mtu_v6, 0);
        assert!(src.contains("subId 20") && src.contains("preferred-apn.xml match"), "{src}");
        // Zero PII in source or Debug representation.
        assert!(!src.contains("310280"));
        let dbg = format!("{prof:?} {src}");
        assert!(!dbg.contains("310280"));
    }

    #[test]
    fn resolves_tmobile_and_verizon_and_prefers_preferred_or_highest_subid() {
        // Without preferred-apn.xml, T-Mobile picks highest subId (19 over 14) with mtu=1436.
        let (tmo, src) = resolve_data_profile_from_xml(None, Some(MULTI_CARRIER_FULL_XML), None, Some("310260"));
        assert_eq!(tmo.apn, "fast.t-mobile.com");
        assert_eq!(tmo.protocol, PdpProtocolType::Ipv4v6);
        assert_eq!(tmo.mtu_v4, 1436);
        assert_eq!(tmo.mtu_v6, 1436);
        assert_eq!(tmo.supported_apn_types_bitmap, 17 | 4 | 16 | 2048);
        assert_eq!(tmo.infrastructure_bitmap, 1);
        assert_eq!(src, "preferred-full-apn.xml (subId 19)");

        // When preferred-apn.xml points to subId 14, subId 14 wins for T-Mobile.
        let pref_14 = r#"<map><long name="apn_id14" value="4101" /></map>"#;
        let (tmo14, src14) =
            resolve_data_profile_from_xml(Some(pref_14), Some(MULTI_CARRIER_FULL_XML), None, Some("310260"));
        assert_eq!(tmo14.protocol, PdpProtocolType::Ipv6);
        assert_eq!(tmo14.roaming_protocol, PdpProtocolType::Ip);
        assert_eq!(tmo14.mtu_v4, 1440);
        assert!(src14.contains("subId 14") && src14.contains("preferred-apn.xml match"));

        // Verizon skips disabled subId 25 and IMS-only subId 26, picks subId 22, and redacts user/password in Debug.
        let (vzw, src_vzw) = resolve_data_profile_from_xml(None, Some(MULTI_CARRIER_FULL_XML), None, Some("311480"));
        assert_eq!(vzw.apn, "VZWINTERNET");
        assert_eq!(vzw.auth_type, ApnAuthType::PapNoChap);
        assert_eq!(vzw.mtu_v4, 1428);
        assert_eq!(vzw.mtu_v6, 1428);
        assert_eq!(src_vzw, "preferred-full-apn.xml (subId 22)");
        let dbg = format!("{vzw:?}");
        assert!(!dbg.contains("secret_user") && !dbg.contains("secret_pass"), "{dbg}");

        // Unknown SIM numeric never picks a mismatched carrier APN.
        let (none_match, src_none) =
            resolve_data_profile_from_xml(Some(ATT_PREF_XML), Some(ATT_FULL_XML), None, Some("999999"));
        assert_eq!(none_match.apn, "");
        assert_eq!(none_match.infrastructure_bitmap, INFRASTRUCTURE_CELLULAR);
        assert!(src_none.contains("fallback"), "{src_none}");
    }

    #[test]
    fn resolves_from_directory_handles_overrides_and_missing_files() {
        let dir = std::env::temp_dir().join(format!("onecell-apn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Missing directory falls back cleanly with INFRASTRUCTURE_CELLULAR = 1.
        let (missing, missing_src) = resolve_data_profile_from_dir(&dir, None, Some("310280"));
        assert_eq!(missing, DataProfileInfo::internet(""));
        assert_eq!(missing.infrastructure_bitmap, INFRASTRUCTURE_CELLULAR);
        assert!(missing_src.contains("missing"), "{missing_src}");

        // Write fixtures to disk and verify directory loading + explicit override.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(PREFERRED_APN_XML), ATT_PREF_XML).unwrap();
        std::fs::write(dir.join(PREFERRED_FULL_APN_XML), ATT_FULL_XML).unwrap();

        let (att, att_src) = resolve_data_profile_from_dir(&dir, None, Some("310280"));
        assert_eq!(att.apn, "nrphone");
        assert_eq!(att.infrastructure_bitmap, 3);
        assert!(att_src.contains("subId 20"));

        let (ov, ov_src) = resolve_data_profile_from_dir(&dir, Some("custom.apn"), Some("310280"));
        assert_eq!(ov.apn, "custom.apn");
        assert_eq!(ov.infrastructure_bitmap, INFRASTRUCTURE_CELLULAR);
        assert!(ov_src.contains("override"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_numeric_extracts_active_slot_transiently() {
        let gp = "[gsm.sim.operator.numeric]: [,310280]\n[gsm.sim.state]: [ABSENT,READY]\n";
        assert_eq!(sim_numeric_from_getprop(gp, Some(0)), None);
        assert_eq!(sim_numeric_from_getprop(gp, Some(1)).as_deref(), Some("310280"));
        assert_eq!(sim_numeric_from_getprop(gp, None).as_deref(), Some("310280"));
    }

    #[test]
    fn resolves_att_310280_imsi_prefix_even_when_registered_plmn_is_310410() {
        let (prof, src) = resolve_data_profile_from_xml_with_plmn(
            Some(ATT_PREF_XML),
            Some(ATT_FULL_XML),
            None,
            Some("310280"),
            Some("310410"),
        );
        assert_eq!(prof.apn, "nrphone");
        assert!(src.contains("subId 20"), "{src}");
        let dbg = format!("{prof:?} {src}");
        assert!(!dbg.contains("310280") && !dbg.contains("310410"), "{dbg}");

        // 5-digit XML numeric matches 6-digit IMSI prefix (`imsi_prefix.starts_with(rec_numeric)`).
        let five_digit_xml = r#"<map>
            <long name="apn_id7" value="700" />
            <string name="apn7">pp.vodafone.co.uk</string>
            <string name="type7">default</string>
            <string name="numeric7">23415</string>
            <string name="carrier_enabled7">1</string>
        </map>"#;
        let (vf, vf_src) =
            resolve_data_profile_from_xml_with_plmn(None, Some(five_digit_xml), None, Some("234159"), Some("23410"));
        assert_eq!(vf.apn, "pp.vodafone.co.uk");
        assert!(vf_src.contains("subId 7"), "{vf_src}");

        // Registered PLMN acts only as a soft tie-breaker among equally SIM-matching entries.
        let tie_xml = r#"<map>
            <string name="apn1">mvno.a</string>
            <string name="type1">default</string>
            <string name="numeric1">31028</string>
            <string name="carrier_enabled1">1</string>
            <string name="apn2">att.match</string>
            <string name="type2">default</string>
            <string name="numeric2">310280</string>
            <string name="carrier_enabled2">1</string>
        </map>"#;
        let (picked, _) =
            resolve_data_profile_from_xml_with_plmn(None, Some(tie_xml), None, Some("310280"), Some("310410"));
        assert_eq!(picked.apn, "att.match");
    }

    #[test]
    fn resolves_across_ordered_dirs_and_ril_attach_apn_fallback() {
        let base = std::env::temp_dir().join(format!("onecell-apn-multi-{}", std::process::id()));
        let missing_primary = base.join("primary_missing");
        let empty_primary = base.join("primary_empty");
        let mirror_dir = base.join("mirror");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&empty_primary).unwrap();
        std::fs::create_dir_all(&mirror_dir).unwrap();
        std::fs::write(mirror_dir.join(PREFERRED_APN_XML), ATT_PREF_XML).unwrap();
        std::fs::write(mirror_dir.join(PREFERRED_FULL_APN_XML), ATT_FULL_XML).unwrap();

        // Missing/empty primary falls through to mirror directory.
        let dirs = [missing_primary.as_path(), empty_primary.as_path(), mirror_dir.as_path()];
        let (prof, src) = resolve_data_profile_from_sources(&dirs, None, Some("310280"), Some("310410"), None);
        assert_eq!(prof.apn, "nrphone");
        assert!(src.contains("subId 20"), "{src}");

        // When all dirs lack XML, falls back to trimmed ril.attach.apn{slot}.
        let no_dirs = [missing_primary.as_path(), empty_primary.as_path()];
        let (attach, attach_src) = resolve_data_profile_from_sources(
            &no_dirs,
            None,
            Some("310280"),
            Some("310410"),
            Some(("  nrphone \n", 0)),
        );
        assert_eq!(attach, DataProfileInfo::internet("nrphone"));
        assert_eq!(attach_src, "getprop (ril.attach.apn0)");

        // Whitespace-only ril.attach.apn falls through to empty fallback.
        let (empty, empty_src) =
            resolve_data_profile_from_sources(&no_dirs, None, Some("310280"), None, Some(("   ", 1)));
        assert_eq!(empty, DataProfileInfo::internet(""));
        assert!(empty_src.contains("missing"), "{empty_src}");

        // attach_apn_from_getprop parses per-slot ril.attach.apn{0,1}.
        let gp = "[ril.attach.apn0]: []\n[ril.attach.apn1]: [  fast.t-mobile.com ]\n";
        assert_eq!(attach_apn_from_getprop(gp, Some(0)), None);
        assert_eq!(attach_apn_from_getprop(gp, Some(1)), Some(("fast.t-mobile.com".to_owned(), 1)));
        assert_eq!(attach_apn_from_getprop(gp, None), Some(("fast.t-mobile.com".to_owned(), 1)));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolves_ims_profile_from_directory() {
        let dir = std::env::temp_dir().join(format!("onecell-ims-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let att_plus_ims = format!(
            "{}\n{}",
            ATT_FULL_XML.trim_end_matches("</map>\n"),
            r#"    <long name="apn_id21" value="9400" />
    <string name="apn21">ims</string>
    <string name="protocol21">IPV4V6</string>
    <string name="roaming_protocol21">IPV4V6</string>
    <string name="type21">ims</string>
    <string name="numeric21">310280</string>
    <string name="carrier_enabled21">1</string>
</map>
"#
        );
        std::fs::write(dir.join(PREFERRED_FULL_APN_XML), &att_plus_ims).unwrap();
        let (ims, src) = resolve_ims_profile_from_dir(&dir, Some("310280")).expect("ims profile");
        assert_eq!(ims.apn, "ims");
        assert_eq!(ims.supported_apn_types_bitmap, 64);
        assert!(src.contains("ims") && src.contains("subId 21"), "{src}");
        assert!(!src.contains("310280"), "{src}");

        // Multi-carrier fixture returns Verizon VZWIMS (ims,emergency) and never AT&T.
        std::fs::write(dir.join(PREFERRED_FULL_APN_XML), MULTI_CARRIER_FULL_XML).unwrap();
        let (vzw_ims, _) = resolve_ims_profile_from_dir(&dir, Some("311480")).expect("vzw ims");
        assert_eq!(vzw_ims.apn, "VZWIMS");
        assert_eq!(vzw_ims.supported_apn_types_bitmap, 64 | 512);
        assert!(resolve_ims_profile_from_dir(&dir, Some("310260")).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
