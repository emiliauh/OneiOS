//! `oneios-tool phone identity`: the device-identity profile of the session config, like a Hackintosh's SMBIOS
//! (docs/userland.md "The device identity"). xnuhost puts the values in the guest's device tree (the root's
//! serial-number, mlb-serial-number and model-number, /product regulatory-model-number and udid-version, /baseband
//! device-imei, /chosen unique-chip-id), where ADI (adid, akd's Anisette provisioning) and MobileGestalt read an
//! iPhone's.
//!
//! - `show`: the profile in STAGE/config/xnuhost.conf, the Data store's unique chip ID and the UDID it gives, and
//!   whether the phone's own IMEI can be read (values masked to their last four characters unless `--reveal`).
//! - `generate`: a made-up serial, MLB, model (`LL/A`), regulatory model (`A39XX`) from this machine's random source
//!   (never a list of real ones) and identity-udid-version=2, written to the session config.
//! - `imei --from-phone` (or `imei VALUE`): the S24 Ultra's own IMEI, read as root from Android's phone service
//!   (`service call iphonesubinfo`, getDeviceId), Luhn-checked, written to the session config.
//! - `clear`: every identity-* key removed (the tree as before).
//!
//! The values stay on the phone (the session config) and in the owner's terminal; none is sent anywhere.

use crate::adb::{Adb, STAGE};
use crate::phone;
use anyhow::{anyhow, bail, Context, Result};
use oneios_switches::identity;
use std::io::Read;

/// The session config's identity keys, in the order `show` prints them.
pub const KEYS: [&str; 7] = [
    "identity-serial",
    "identity-mlb",
    "identity-imei",
    "identity-model",
    "identity-regulatory-model",
    "identity-ecid",
    "identity-udid-version",
];

/// The chip ID xnuhost gives /chosen chip-id (session/board.rs).
const CHIP: u32 = 0x8150;

/// The identity-* lines of a session config's text (the last of a key wins, as in xnuhost's parser).
pub fn profile(conf: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for line in conf.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        if let Some(key) = KEYS.iter().find(|n| **n == k.trim()) {
            out.retain(|(n, _)| n != key);
            out.push((key, v.trim().to_owned()));
        }
    }
    out.sort_by_key(|(k, _)| KEYS.iter().position(|n| n == k));
    out
}

/// The string a `service call` Parcel carries after its status word: the words' UTF-16 characters (low half first),
/// as many as the length word says. None for an exception, a null string or a reply that is not a Parcel dump.
pub fn parcel_string(reply: &str) -> Option<String> {
    let mut words: Vec<u32> = Vec::new();
    for line in reply.lines() {
        // "0x00000010: w w w w 'text'" lines, or the one-line "Result: Parcel(w w   'text')" of a short reply
        let line = line.trim();
        let rest = if let Some((_, r)) = line.split_once("Parcel(") {
            r
        } else if line.starts_with("0x") {
            line.split_once(": ").map_or("", |(_, r)| r)
        } else {
            continue;
        };
        let hex = rest.split('\'').next().unwrap_or("");
        for w in hex.split_whitespace() {
            if w.len() != 8 {
                return None;
            }
            words.push(u32::from_str_radix(w, 16).ok()?);
        }
    }
    let (&status, rest) = words.split_first()?;
    let (&len, chars) = rest.split_first()?;
    if status != 0 || len == u32::MAX || len as usize > chars.len() * 2 {
        return None;
    }
    let units: Vec<u16> = chars
        .iter()
        .flat_map(|w| [(*w & 0xffff) as u16, (*w >> 16) as u16])
        .take(len as usize)
        .collect();
    String::from_utf16(&units).ok()
}

/// The phone's own IMEI (its default slot), read as root: Android's phone service, getDeviceId (iphonesubinfo
/// Extracts a Luhn-valid 15-digit IMEI from `dumpsys iphonesubinfo` output (`Device ID = ...`).
pub fn dumpsys_imei(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if (key.eq_ignore_ascii_case("Device ID") || key.eq_ignore_ascii_case("IMEI"))
            && identity::imei_ok(v.trim())
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

/// The phone's own IMEI (its default slot), read as root: Android's phone service, getDeviceId / getImeiForSlot
/// (trying `iphonesubinfo` transaction signatures across Android 14-17, then `dumpsys iphonesubinfo`). Only a
/// 15-digit value with a valid Luhn check digit is taken.
pub fn phone_imei(adb: &Adb) -> Result<String> {
    for args in [
        "1 s16 com.android.shell",
        "2 s16 com.android.shell",
        "1 s16 com.android.shell s16 \"\"",
        "3 i32 0 s16 com.android.shell s16 \"\"",
        "4 i32 0 s16 com.android.shell s16 \"\"",
    ] {
        let r = adb.root(&format!("service call iphonesubinfo {args}\n"))?;
        if let Some(s) = parcel_string(&r.out) {
            if identity::imei_ok(&s) {
                return Ok(s);
            }
        }
    }
    let dump = adb.root("dumpsys iphonesubinfo 2>/dev/null\n")?;
    if let Some(s) = dumpsys_imei(&dump.out) {
        return Ok(s);
    }
    bail!("the phone service gave no IMEI with a valid check digit (service call iphonesubinfo / dumpsys iphonesubinfo): give it as `phone identity imei VALUE`")
}

fn shown(value: &str, reveal: bool) -> String {
    if reveal {
        value.to_owned()
    } else {
        identity::masked(value)
    }
}

/// The Data store's unique chip ID (STAGE/data/unique-chip-id, 8 bytes little-endian, made by xnuhost once).
fn kept_ecid(adb: &Adb) -> Result<Option<u64>> {
    let r = adb.root(&format!(
        "f={STAGE}/data/unique-chip-id; [ -f $f ] || exit 42; xxd -p $f\n"
    ))?;
    if r.status == 42 {
        return Ok(None);
    }
    let hex: String = r.out.split_whitespace().collect();
    if !r.ok() || hex.len() != 16 {
        bail!("reading {STAGE}/data/unique-chip-id: {}", r.err.trim());
    }
    let bytes: Vec<u8> = (0..8)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16))
        .collect::<Result<_, _>>()?;
    Ok(Some(u64::from_le_bytes(bytes.try_into().expect("8 bytes"))))
}

fn format_profile_lines(set: &[(&str, String)], reveal: bool) -> Vec<String> {
    KEYS.iter()
        .map(|&key| match set.iter().find(|(k, _)| *k == key) {
            Some((_, v)) if matches!(key, "identity-serial" | "identity-mlb" | "identity-imei") => {
                format!("{key}={}", shown(v, reveal))
            }
            Some((_, v)) => format!("{key}={v}"),
            None => format!("{key}: unset"),
        })
        .collect()
}

/// `phone identity show [--reveal]`
pub fn show(adb: &Adb, reveal: bool) -> Result<()> {
    adb.need_root()?;
    let conf = phone::read_user_conf(adb)?.unwrap_or_default();
    let set = profile(&conf);
    println!(
        "# the device-identity profile in {STAGE}/{} (xnuhost's identity-* keys)",
        phone::USER_CONF
    );
    for line in format_profile_lines(&set, reveal) {
        println!("{line}");
    }
    let given = set
        .iter()
        .find(|(k, _)| *k == "identity-ecid")
        .and_then(|(_, v)| identity::parse_ecid(v));
    let kept = kept_ecid(adb)?;
    match (given, kept) {
        (Some(e), _) => println!(
            "ecid: identity-ecid {}",
            shown(&format!("{e:016X}"), reveal)
        ),
        (None, Some(e)) => println!(
            "ecid: kept with the Data store ({STAGE}/data/unique-chip-id) {}",
            shown(&format!("{e:016X}"), reveal)
        ),
        (None, None) => {
            println!("ecid: none yet (xnuhost makes one at the first boot with a Data store)")
        }
    }
    if let Some(e) = given.or(kept) {
        let udid = identity::udid_v2(CHIP, e);
        let v2 = set
            .iter()
            .any(|(k, v)| *k == "identity-udid-version" && v == "2");
        println!(
            "udid: {} {}",
            shown(&udid, reveal),
            if v2 {
                "(udid-version 2: MobileGestalt's UniqueDeviceID)"
            } else {
                "(what udid-version 2 would give; unset now)"
            }
        );
    }
    match phone_imei(adb) {
        Ok(imei) => println!(
            "phone IMEI: {} (`phone identity imei --from-phone` copies it)",
            shown(&imei, reveal)
        ),
        Err(e) => println!("phone IMEI: not read ({e:#})"),
    }
    Ok(())
}

fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .context("reading /dev/urandom")?;
    Ok(b)
}

#[derive(Debug, PartialEq, Eq)]
struct GeneratedIdentity {
    serial: String,
    mlb: String,
    model: String,
    regulatory_model: String,
    kept_regulatory_model: bool,
    changes: Vec<(String, Option<String>)>,
}

fn build_generate_plan(
    set: &[(&str, String)],
    force: bool,
    udid: bool,
    rand_serial: &[u8],
    rand_mlb: &[u8],
    rand_model: &[u8],
    rand_reg: &[u8],
) -> Result<GeneratedIdentity> {
    if !force
        && set
            .iter()
            .any(|(k, _)| *k == "identity-serial" || *k == "identity-mlb")
    {
        bail!("the session config has a serial or MLB already (`phone identity show`): --force makes new ones (iOS then sees another device)");
    }
    let serial =
        identity::random_serial(rand_serial).ok_or_else(|| anyhow!("too few random bytes"))?;
    let mlb = identity::random_mlb(rand_mlb).ok_or_else(|| anyhow!("too few random bytes"))?;
    let model =
        identity::random_model(rand_model).ok_or_else(|| anyhow!("too few random bytes"))?;
    let existing_reg = (!force)
        .then(|| {
            set.iter()
                .find(|(k, _)| *k == "identity-regulatory-model")
                .map(|(_, v)| v.clone())
        })
        .flatten();
    let (regulatory_model, kept_regulatory_model) = match existing_reg {
        Some(existing) => (existing, true),
        None => (identity::random_regulatory_model(rand_reg), false),
    };
    let mut changes = vec![
        ("identity-serial".to_owned(), Some(serial.clone())),
        ("identity-mlb".to_owned(), Some(mlb.clone())),
        ("identity-model".to_owned(), Some(model.clone())),
    ];
    if !kept_regulatory_model {
        changes.push((
            "identity-regulatory-model".to_owned(),
            Some(regulatory_model.clone()),
        ));
    }
    if udid {
        changes.push(("identity-udid-version".to_owned(), Some("2".to_owned())));
    }
    Ok(GeneratedIdentity {
        serial,
        mlb,
        model,
        regulatory_model,
        kept_regulatory_model,
        changes,
    })
}

fn clear_changes(conf: &str) -> Vec<(String, Option<String>)> {
    profile(conf)
        .into_iter()
        .map(|(k, _)| (k.to_owned(), None))
        .collect()
}

/// `phone identity generate [--force] [--no-udid]`: a made-up serial, MLB, model, regulatory model, and identity-udid-version=2.
pub fn generate(adb: &Adb, force: bool, udid: bool) -> Result<()> {
    adb.need_root()?;
    let conf = phone::read_user_conf(adb)?.unwrap_or_default();
    let set = profile(&conf);
    let plan = build_generate_plan(
        &set,
        force,
        udid,
        &random_bytes(64)?,
        &random_bytes(64)?,
        &random_bytes(64)?,
        &random_bytes(64)?,
    )?;
    phone::conf_edit(adb, &plan.changes)?;
    println!(
        "identity: serial {}, mlb {}, model {}, regulatory-model {}{}{} (made up here at random; at the next switch xnuhost logs `identity: profile ...`)",
        plan.serial,
        plan.mlb,
        plan.model,
        plan.regulatory_model,
        if plan.kept_regulatory_model { " (kept)" } else { "" },
        if udid { ", udid-version 2" } else { "" }
    );
    Ok(())
}

/// `phone identity imei --from-phone | VALUE`
pub fn imei(adb: &Adb, value: Option<&str>, from_phone: bool) -> Result<()> {
    adb.need_root()?;
    let imei = match (value, from_phone) {
        (Some(v), false) => v.to_owned(),
        (None, true) => phone_imei(adb)?,
        _ => bail!("phone identity imei --from-phone, or phone identity imei VALUE"),
    };
    if !identity::imei_ok(&imei) {
        bail!(
            "{} is not an IMEI: 15 digits whose last is the Luhn check digit",
            identity::masked(&imei)
        );
    }
    phone::conf_edit(adb, &[("identity-imei".to_owned(), Some(imei.clone()))])?;
    println!("identity: imei {} written to the session config (/baseband device-imei at the next switch)", identity::masked(&imei));
    Ok(())
}

/// `phone identity clear`: every identity-* key out of the session config.
pub fn clear(adb: &Adb) -> Result<()> {
    adb.need_root()?;
    let conf = phone::read_user_conf(adb)?.unwrap_or_default();
    let present = clear_changes(&conf);
    if present.is_empty() {
        println!("identity: no identity-* key in the session config");
        return Ok(());
    }
    phone::conf_edit(adb, &present)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_lines() {
        let conf = "scale=3\n# identity-serial=NOPE\nidentity-imei=352099001761481\nidentity-serial=AAAA\n identity-serial = BCDFGH2345\n";
        let p = profile(conf);
        assert_eq!(
            p,
            vec![
                ("identity-serial", "BCDFGH2345".to_owned()),
                ("identity-imei", "352099001761481".to_owned())
            ]
        );
    }

    #[test]
    fn parcel() {
        // getDeviceId's reply for "352099001761481" (the 3GPP example IMEI), as `service call` prints it
        let reply = "Result: Parcel(\n\
            0x00000000: 00000000 0000000f 00350033 00300032 '........3.5.2.0.'\n\
            0x00000010: 00390039 00300030 00370031 00310036 '9.9.0.0.1.7.6.1.'\n\
            0x00000020: 00380034 00000031                   '4.8.1...        ')\n";
        assert_eq!(parcel_string(reply).as_deref(), Some("352099001761481"));
        // an exception (fffffffe...) or a null string is no IMEI
        assert_eq!(
            parcel_string("Result: Parcel(\n0x00000000: fffffffe 0000001f 00610050 '....P.a.'\n"),
            None
        );
        assert_eq!(
            parcel_string("Result: Parcel(00000000 ffffffff   '........')\n"),
            None
        );
        assert_eq!(parcel_string("service: not found"), None);
    }

    #[test]
    fn dumpsys_imei_parses_valid_luhn_only() {
        let sample = "Phone Type = GSM\n  Device ID = 352099001761481\n";
        assert_eq!(dumpsys_imei(sample).as_deref(), Some("352099001761481"));
        let bad_luhn = "Phone Type = GSM\n  Device ID = 352099001761482\n";
        assert_eq!(dumpsys_imei(bad_luhn), None);
        let imei_key = "Slot 0:\n  IMEI = 490154203237518\n";
        assert_eq!(dumpsys_imei(imei_key).as_deref(), Some("490154203237518"));
    }

    #[test]
    fn show_and_clear_include_regulatory_model() {
        assert!(KEYS.contains(&"identity-regulatory-model"));
        let conf = "identity-serial=BCDFGH2345\nidentity-model=MX9K4LL/A\nidentity-regulatory-model=A3942\n";
        let set = profile(conf);
        assert_eq!(
            set,
            vec![
                ("identity-serial", "BCDFGH2345".to_owned()),
                ("identity-model", "MX9K4LL/A".to_owned()),
                ("identity-regulatory-model", "A3942".to_owned()),
            ]
        );
        let masked_lines = format_profile_lines(&set, false);
        assert!(masked_lines.contains(&"identity-serial=******2345".to_owned()));
        assert!(masked_lines.contains(&"identity-model=MX9K4LL/A".to_owned()));
        assert!(masked_lines.contains(&"identity-regulatory-model=A3942".to_owned()));
        assert!(masked_lines.contains(&"identity-mlb: unset".to_owned()));

        let unset_lines = format_profile_lines(&[], false);
        assert!(unset_lines.contains(&"identity-regulatory-model: unset".to_owned()));

        let cleared = clear_changes(conf);
        assert_eq!(
            cleared,
            vec![
                ("identity-serial".to_owned(), None),
                ("identity-model".to_owned(), None),
                ("identity-regulatory-model".to_owned(), None),
            ]
        );
    }

    #[test]
    fn generate_plan_includes_regulatory_model_and_respects_force() {
        let r1: Vec<u8> = (0..=255u8).cycle().skip(7).take(64).collect();
        let r2: Vec<u8> = (0..=255u8).cycle().skip(23).take(64).collect();
        let r3: Vec<u8> = (0..=255u8).cycle().skip(51).take(64).collect();
        let r4: Vec<u8> = vec![205, 42, 99];

        let fresh = build_generate_plan(&[], false, true, &r1, &r2, &r3, &r4).unwrap();
        assert!(identity::serial_ok(&fresh.serial));
        assert!(identity::mlb_ok(&fresh.mlb));
        assert!(identity::model_ok(&fresh.model));
        assert!(fresh.model.ends_with("LL/A"), "{}", fresh.model);
        assert_eq!(fresh.regulatory_model, "A3942");
        assert!(!fresh.kept_regulatory_model);
        assert!(fresh.changes.contains(&(
            "identity-regulatory-model".to_owned(),
            Some("A3942".to_owned())
        )));
        assert!(fresh
            .changes
            .contains(&("identity-udid-version".to_owned(), Some("2".to_owned()))));

        // Refuses without --force when serial or MLB already exists.
        let existing_serial = [("identity-serial", "BCDFGH2345".to_owned())];
        assert!(build_generate_plan(&existing_serial, false, true, &r1, &r2, &r3, &r4).is_err());

        // Keeps pre-existing identity-regulatory-model cleanly when !force and no serial/MLB is set.
        let existing_reg = [("identity-regulatory-model", "A3256".to_owned())];
        let kept = build_generate_plan(&existing_reg, false, false, &r1, &r2, &r3, &r4).unwrap();
        assert_eq!(kept.regulatory_model, "A3256");
        assert!(kept.kept_regulatory_model);
        assert!(!kept
            .changes
            .iter()
            .any(|(k, _)| k == "identity-regulatory-model"));
        assert!(!kept
            .changes
            .iter()
            .any(|(k, _)| k == "identity-udid-version"));

        // Overwrites all identity fields including regulatory-model when --force is set.
        let forced = build_generate_plan(&existing_serial, true, true, &r1, &r2, &r3, &r4).unwrap();
        assert_eq!(forced.regulatory_model, "A3942");
        assert!(!forced.kept_regulatory_model);
        assert!(forced.changes.contains(&(
            "identity-regulatory-model".to_owned(),
            Some("A3942".to_owned())
        )));
    }
}
