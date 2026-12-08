// SPDX-License-Identifier: MIT
//! The device-identity profile (docs/userland.md, "The device identity"): the values a session may give the guest the
//! way a Hackintosh's SMBIOS gives a Mac its serial and board, so ADI (adid, akd's Anisette provisioning) and
//! MobileGestalt find a serial number, a main logic board serial, a UDID of the iPhone's own format and an IMEI where
//! an iPhone has them. xnuhost's keys `identity-serial`, `identity-mlb`, `identity-imei`, `identity-model`,
//! `identity-regulatory-model`, `identity-ecid` and `identity-udid-version` (config.rs) are checked here, and
//! `oneios-tool phone identity` makes and checks the same values: one rule for both sides.
//!
//! **Never an Apple device's identifier in the repo.** Nothing here names a real serial, MLB, IMEI or ECID: a serial
//! and an MLB are made at random on the owner's own machine ([`random_serial`], [`random_mlb`]), an IMEI is the
//! owner's phone's own (read on the phone) or the owner's, and the values live only in the phone's session config.
//! Whether Apple's servers accept a made-up serial is Apple's decision, not ours.

/// The characters of a made-up serial and MLB: digits and capitals without the vowels, so no word is spelled and no
/// O/0 or I/1 is confused.
pub const SERIAL_ALPHABET: &[u8] = b"0123456789BCDFGHJKLMNPQRSTVWXYZ";
/// The length of a made-up serial: the iPhone's since 2021 (a random 10-character serial).
pub const SERIAL_LEN: usize = 10;
/// The length of a made-up MLB (the iPhone's main logic board serial, `mlb-serial-number`).
pub const MLB_LEN: usize = 17;
/// The device tree's room for the root's serial-number and mlb-serial-number (32 bytes, NUL-padded: Apple's
/// `syscfg/SrNm/0x20`), so at most 31 characters and a NUL.
pub const FIELD_LEN: usize = 32;

fn upper_alnum(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// identity-serial=: 8 to 20 capitals and digits (an iPhone's is 10 since 2021, 12 before, OneiOS's iOS 16 one 11).
/// The root's serial-number holds it as text (XNU's IOPlatformExpertDevice::configureDefaults reads it so on ARM).
pub fn serial_ok(value: &str) -> bool {
    (8..=20).contains(&value.len()) && upper_alnum(value)
}

/// identity-mlb=: 12 to 20 capitals and digits (an iPhone's main logic board serial is 17).
pub fn mlb_ok(value: &str) -> bool {
    (12..=20).contains(&value.len()) && upper_alnum(value)
}

/// The Luhn check digit of the first 14 digits of an IMEI (3GPP TS 23.003 B.2).
pub fn luhn_digit(digits: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (i, d) in digits.iter().enumerate() {
        let mut v = u32::from(*d);
        // Counting from the left of the 14 digits, every second digit is doubled.
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    ((10 - sum % 10) % 10) as u8
}

/// identity-imei=: 15 digits whose last is the Luhn check digit of the other 14.
pub fn imei_ok(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 15 || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let digits: Vec<u8> = b.iter().map(|c| c - b'0').collect();
    luhn_digit(&digits[..14]) == digits[14]
}

/// Apple region suffixes (the two letters before `/A` of a model number: the "Part Number" region in Settings >
/// General > About). Kept for backward compatibility; default [`random_model`] generates `"LL"` so unconfigured boots
/// do not randomly pick region-gated regulatory rules (`CH`, `CN`, `J`, `JP`, `KH`).
pub const MODEL_REGIONS: &[&str] =
    &["LL", "HN", "ZA", "ZP", "ZD", "CH", "TA", "KH", "J", "B", "X", "AE", "RU", "TU", "BR", "CN", "JP", "KS", "LZ"];

/// identity-model=: a model/part number for the root's `model-number` (MobileGestalt's ModelNumber, and the region of
/// its RegionInfo; the "Model Number" line of Settings > General > About). 6 to 15 of A-Z, 0-9 and `/`, starting with
/// `M` and ending `/A` (e.g. `MXYZ3HN/A`): the shape Apple prints there.
pub fn model_ok(value: &str) -> bool {
    (6..=15).contains(&value.len())
        && value.starts_with('M')
        && value.ends_with("/A")
        && value.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'/')
        && value.bytes().filter(|b| *b == b'/').count() == 1
}

/// Splits a validated `identity-model` (`M<4 chars><1–2 letter region>/A`) into `(model_number, region_info)`, e.g.
/// `MX9K4LL/A` -> `("MX9K4", "LL/A")`, `MQ6L3B/A` -> `("MQ6L3", "B/A")`. Returns `None` if invalid.
pub fn split_model_region(value: &str) -> Option<(&str, &str)> {
    if !model_ok(value) {
        return None;
    }
    let stem = value.strip_suffix("/A")?;
    // M + 4 characters + 1..=2 uppercase ASCII region letters before `/A`.
    if !(6..=7).contains(&stem.len()) {
        return None;
    }
    let region = &stem[5..];
    if !region.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some((&value[..5], &value[5..]))
}

/// identity-regulatory-model=: `A` followed by 4 ASCII digits (e.g. `A3900`..`A3999`).
pub fn regulatory_model_ok(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 5 && b[0] == b'A' && b[1..].iter().all(u8::is_ascii_digit)
}

/// Generates a synthetic regulatory model number in `A3900..=A3999` from `rand`, outside Apple's real iPhone 17 Pro
/// Max A-numbers.
pub fn random_regulatory_model(rand: &[u8]) -> String {
    // Reject bytes >= 200 (2 x 100) when available so 00..=99 is uniform over OS random bytes.
    let n = rand
        .iter()
        .copied()
        .find(|&b| b < 200)
        .map(|b| b % 100)
        .unwrap_or_else(|| rand.first().copied().unwrap_or(0) % 100);
    format!("A39{n:02}")
}

/// A made-up model number for a specific 1–2 uppercase letter `region` (`M` + four [`SERIAL_ALPHABET`] characters +
/// `region` + `/A`) from `random` (at least 64 bytes). Returns `None` when usable random bytes run out or `region`
/// is invalid.
pub fn random_model_for_region(random: &[u8], region: &str) -> Option<String> {
    if !(1..=2).contains(&region.len()) || !region.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let body = pick(random, 4);
    if body.len() != 4 {
        return None;
    }
    Some(format!("M{body}{region}/A"))
}

/// A made-up US-region model number of the form `M` + four characters + `LL/A` (e.g. `MX9K4LL/A`) from `random` (at
/// least 64 bytes). None when the bytes ran out. Defaults to `"LL"` so unconfigured boots do not randomly hit
/// region-gated behaviors (`CH`, `CN`, `J`, `JP`, `KH`). Never a real Apple SKU — it only has to look right in About.
pub fn random_model(random: &[u8]) -> Option<String> {
    random_model_for_region(random, "LL")
}

/// identity-ecid=: the unique chip ID (/chosen unique-chip-id, MobileGestalt's UniqueChipID) in hex, with or without
/// 0x, not 0. None for anything else.
pub fn parse_ecid(value: &str) -> Option<u64> {
    let hex = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok().filter(|v| *v != 0)
}

/// identity-udid-version=: /product udid-version. 2 is the iPhone 18,2's (24A446 DeviceTree.v54ap): MobileGestalt's
/// UniqueDeviceID is then the chip ID and the ECID (`CCCCCCCC-EEEEEEEEEEEEEEEE`). None for anything else.
pub fn parse_udid_version(value: &str) -> Option<u32> {
    (value == "2").then_some(2)
}

/// The UDID MobileGestalt makes for udid-version 2 (chip ID, a hyphen, the ECID in 16 hex digits), for
/// `phone identity show`.
pub fn udid_v2(chip: u32, ecid: u64) -> String {
    format!("{chip:08X}-{ecid:016X}")
}

fn pick(random: &[u8], len: usize) -> String {
    // A byte below 248 (8 x 31) is uniform over the alphabet; the caller gives more bytes than characters.
    let n = SERIAL_ALPHABET.len() as u8;
    let limit = 256 - 256 % u16::from(n);
    random
        .iter()
        .filter(|b| u16::from(**b) < limit)
        .take(len)
        .map(|b| SERIAL_ALPHABET[usize::from(*b % n)] as char)
        .collect()
}

/// A made-up serial of [`SERIAL_LEN`] characters from `random` (bytes from the OS's random source; at least 64).
/// None when the bytes ran out before the serial was whole (then ask for more bytes).
pub fn random_serial(random: &[u8]) -> Option<String> {
    let s = pick(random, SERIAL_LEN);
    (s.len() == SERIAL_LEN).then_some(s)
}

/// A made-up MLB of [`MLB_LEN`] characters from `random` (at least 64 bytes).
pub fn random_mlb(random: &[u8]) -> Option<String> {
    let s = pick(random, MLB_LEN);
    (s.len() == MLB_LEN).then_some(s)
}

/// A value for a log line or a report: its last four characters only (an IMEI is the owner's phone's).
pub fn masked(value: &str) -> String {
    let keep = value.len().min(4);
    format!("{}{}", "*".repeat(value.len() - keep), &value[value.len() - keep..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_rules() {
        assert!(serial_ok("ONEIOS16A56"));
        assert!(serial_ok("BCDFGH2345"));
        assert!(serial_ok("C02ABCDEFGHJ"));
        assert!(!serial_ok("short"));
        assert!(!serial_ok("lowercase12"));
        assert!(!serial_ok("ABC-DEF-GHI"));
        assert!(!serial_ok(&"A".repeat(21)));
        assert!(mlb_ok("BCDFGHJKLMNPQRSTV"));
        assert!(!mlb_ok("BCDFGHJKLMN"));
    }

    #[test]
    fn imei_luhn() {
        // The 3GPP TS 23.003 example: 35-209900-176148-1.
        assert!(imei_ok("352099001761481"));
        assert!(!imei_ok("352099001761482"));
        assert!(!imei_ok("35209900176148"));
        assert!(!imei_ok("35209900176148a"));
        assert_eq!(luhn_digit(&[4, 9, 0, 1, 5, 4, 2, 0, 3, 2, 3, 7, 5, 1]), 8); // 490154203237518
        assert!(imei_ok("490154203237518"));
    }

    #[test]
    fn ecid_and_udid() {
        assert_eq!(parse_ecid("0x1a2b"), Some(0x1a2b));
        assert_eq!(parse_ecid("001A2B3C4D5E6F70"), Some(0x001a_2b3c_4d5e_6f70));
        assert_eq!(parse_ecid("0"), None);
        assert_eq!(parse_ecid("12345678901234567"), None);
        assert_eq!(parse_ecid("xyz"), None);
        assert_eq!(parse_udid_version("2"), Some(2));
        assert_eq!(parse_udid_version("1"), None);
        assert_eq!(udid_v2(0x8150, 0x1a2b), "00008150-0000000000001A2B");
    }

    #[test]
    fn model_rules() {
        assert!(model_ok("MXYZ3HN/A"));
        assert!(model_ok("MN9X2LL/A"));
        assert!(model_ok("MQ6L3B/A"));
        assert!(!model_ok("XYZ3HN/A")); // must start with M
        assert!(!model_ok("MXYZ3HN")); // must end /A
        assert!(!model_ok("MXYZ3hn/A")); // uppercase only
        assert!(!model_ok("M/A")); // too short
        assert!(!model_ok("MXYZ3/HN/A")); // one slash only
    }

    #[test]
    fn made_up_values() {
        let bytes: Vec<u8> = (0..=255u8).cycle().skip(7).take(64).collect();
        let s = random_serial(&bytes).unwrap();
        assert!(serial_ok(&s) && s.len() == SERIAL_LEN, "{s}");
        let m = random_mlb(&bytes).unwrap();
        assert!(mlb_ok(&m) && m.len() == MLB_LEN, "{m}");
        let model = random_model(&bytes).unwrap();
        assert!(model_ok(&model), "{model}");
        assert!(model.ends_with("LL/A"), "{model}");
        assert!(s.bytes().all(|b| SERIAL_ALPHABET.contains(&b)));
        // Bytes at or above 248 are skipped (uniform), so too few usable bytes give None.
        assert_eq!(random_serial(&[255; 64]), None);
        assert_eq!(random_model(&[255; 64]), None);
        assert_eq!(masked("352099001761481"), "***********1481");
        assert_eq!(masked("AB"), "AB");
    }

    #[test]
    fn split_model_region_splits_valid_and_rejects_invalid() {
        assert_eq!(split_model_region("MX9K4LL/A"), Some(("MX9K4", "LL/A")));
        assert_eq!(split_model_region("MQ6L3B/A"), Some(("MQ6L3", "B/A")));
        assert_eq!(split_model_region("MXYZ3HN/A"), Some(("MXYZ3", "HN/A")));
        assert_eq!(split_model_region("M1234J/A"), Some(("M1234", "J/A")));
        for &r in MODEL_REGIONS {
            let full = format!("MX9K4{r}/A");
            assert!(model_ok(&full), "{full}");
            let expected_region = format!("{r}/A");
            assert_eq!(split_model_region(&full), Some(("MX9K4", expected_region.as_str())), "{full}");
        }
        for bad in
            ["", "XYZ3HN/A", "MXYZ3HN", "MXYZ3hn/A", "M/A", "M123/A", "M1234/A", "M1234ABC/A", "M12341/A", "MXYZ3/HN/A"]
        {
            assert_eq!(split_model_region(bad), None, "{bad}");
        }
    }

    #[test]
    fn regulatory_model_rules_and_random() {
        assert!(regulatory_model_ok("A3900"));
        assert!(regulatory_model_ok("A3999"));
        assert!(regulatory_model_ok("A3256"));
        assert!(regulatory_model_ok("A0000"));
        for bad in ["", "A390", "A39000", "a3900", "B3900", "A390X", "A39 0"] {
            assert!(!regulatory_model_ok(bad), "{bad}");
        }

        let bytes: Vec<u8> = (0..=255u8).cycle().skip(17).take(64).collect();
        let reg = random_regulatory_model(&bytes);
        assert!(regulatory_model_ok(&reg), "{reg}");
        assert!(reg.starts_with("A39"), "{reg}");
        assert!(("A3900"..="A3999").contains(&reg.as_str()), "{reg}");
        // Skips >= 200 bytes when < 200 is available.
        assert_eq!(random_regulatory_model(&[205, 250, 42]), "A3942");
        assert_eq!(random_regulatory_model(&[255; 64]), "A3955");
        assert_eq!(random_regulatory_model(&[]), "A3900");
    }

    #[test]
    fn random_model_defaults_to_ll_and_respects_region() {
        for start in [0u8, 7, 42, 133, 219] {
            let bytes: Vec<u8> = (0..=255u8).cycle().skip(usize::from(start)).take(64).collect();
            let model = random_model(&bytes).unwrap();
            assert!(model_ok(&model), "{model}");
            assert_eq!(split_model_region(&model).map(|(_, r)| r), Some("LL/A"), "{model}");
        }
        let bytes: Vec<u8> = (0..=255u8).cycle().skip(7).take(64).collect();
        let uk = random_model_for_region(&bytes, "B").unwrap();
        assert!(model_ok(&uk), "{uk}");
        assert_eq!(split_model_region(&uk).map(|(_, r)| r), Some("B/A"), "{uk}");
        assert_eq!(random_model_for_region(&bytes, ""), None);
        assert_eq!(random_model_for_region(&bytes, "USA"), None);
        assert_eq!(random_model_for_region(&bytes, "12"), None);
    }
}
