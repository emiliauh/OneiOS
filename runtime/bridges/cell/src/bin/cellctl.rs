// SPDX-License-Identifier: MIT
//! cellctl: static diagnostic and probe tool for Samsung `rild` AIDL `IRadio*` v2 (S24 Ultra) & v3 (S25 Ultra) HALs
//! and `wifi=cell` uplink readiness (`docs/cellular.md`). Run as root on the phone:
//!
//!   cellctl probe [--slot 1|2]         read only, safe beside One UI: checks /dev/binder lookup,
//!                                      descriptor, version, and S24U v2 / S25U v3 hash for IRadio* HALs
//!                                      (never calls setResponseFunctions).
//!   cellctl snapshot [--dumpsys]       reads getprop + ip -4/-6 route get (and dumpsys with
//!                                      --dumpsys beside One UI) and prints privacy-safe `cell:` summary.
//!   cellctl apn [--slot 1|2] [--apn NAME]
//!                                      resolves and prints the carrier APN profile (zero PII) from
//!                                      Android telephony `shared_prefs` XMLs (`/data` + `/data_mirror`),
//!                                      `ril.attach.apn{slot}`, or `ONEIOS_CELL_APN`.
//!   cellctl imsi-check [--slot 1|2] [--timeout-ms N] [--force] [--apn NAME]
//!                                      session-only verification of `/data_mirror/...` XML visibility,
//!                                      `IRadioSim.getImsiForApp` prefix lookup (prints digit count only,
//!                                      never digits), and resolved APN/IMS sources.
//!   cellctl status [--slot 1|2] [--timeout-ms N] [--force]
//!                                      session-only live AIDL query (refuses while com.android.phone
//!                                      is running unless --force): binds callbacks, reads baseband,
//!                                      SIM/eUICC CardStatus, operator, data reg, signal strength and
//!                                      active data calls, then detaches with setResponseFunctions(null, null).
//!   cellctl sms-send <to> <text> [--slot 1|2] [--timeout-ms N] [--force]
//!                                      session-only GSM 03.40 SMS-SUBMIT test via IRadioMessaging.sendSms
//!                                      (with getSmscAddress retry if empty SMSC fails); prints redacted
//!                                      telemetry only (never phone numbers or bodies).
//!   cellctl sms-watch [--slot 1|2] [--timeout-ms N] [--count N] [--ack] [--force]
//!                                      session-only listener on IRadioMessaging.newSms (off Binder thread);
//!                                      decodes & reassembles incoming PDUs (prints lengths/timestamps only;
//!                                      NACKs MemoryCapacityExceeded unless --ack is passed).
//!   cellctl rat [get|lte|5g] [--slot 1|2] [--timeout-ms N] [--force]
//!                                      session-only inspection or switching of modem RAT allowed-network-types
//!                                      bitmap and NR dual-connectivity state (zero PII).
//!
//! Each command ends with `ok` or `failed`. Never prints ICCID, IMSI, EID, phone numbers, SMS bodies, or cell IDs.

use onecell::apn::{PREFERRED_FULL_APN_XML, TELEPHONY_SHARED_PREFS_DIR, TELEPHONY_SHARED_PREFS_MIRROR_DIR};
use onecell::client::{probe_config, probe_slot, RadioClient};
use onecell::iradio::{RadioSlot, SmsAcknowledgeFailCause, RAF_LTE, RAF_LTE_CA, RAF_NR};
use onecell::sim_manager::{OB_CELL_NR_SA_UNCHANGED, OB_CELL_RAT_PREF_5G_AUTO, OB_CELL_RAT_PREF_LTE};
use onecell::sms_bridge::send_sms_with_fallback;
use onecell::sms_pdu::{decode_deliver_pdu, ConcatReassembler};
use onecell::Snapshot;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

fn run_cmd(prog: &str, args: &[&str]) -> String {
    Command::new(prog).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

fn phone_process_running() -> bool {
    let out = run_cmd("pidof", &["com.android.phone"]);
    !out.trim().is_empty()
}

fn parse_slots(args: &[String]) -> Result<Vec<RadioSlot>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--slot" {
            let val = args.get(i + 1).ok_or("--slot needs 1 or 2")?;
            let n: u8 = val.parse().map_err(|_| format!("invalid --slot {val} (want 1 or 2)"))?;
            let slot = RadioSlot::from_number(n).ok_or_else(|| format!("invalid --slot {val} (want 1 or 2)"))?;
            return Ok(vec![slot]);
        }
        i += 1;
    }
    Ok(RadioSlot::ALL.to_vec())
}

fn cmd_probe(args: &[String]) -> bool {
    let slots = match parse_slots(args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cellctl: {e}");
            return false;
        }
    };
    let mut any_ok = false;
    match probe_config(None) {
        Ok(c) => {
            println!("cellctl: {} v{} hash={} ({})", c.instance, c.version, c.hash, c.version_match().label());
            any_ok = true;
        }
        Err(e) => println!("cellctl: config: {e}"),
    }
    for slot in slots {
        match probe_slot(None, slot) {
            Ok(p) => {
                for s in &p.services {
                    println!("cellctl: {} v{} hash={} ({})", s.instance, s.version, s.hash, s.version_match().label());
                    any_ok = true;
                }
                for (inst, err) in &p.missing {
                    println!("cellctl: missing {inst}: {err}");
                }
            }
            Err(e) => {
                eprintln!("cellctl: slot{}: {e}", slot.number());
                return false;
            }
        }
    }
    any_ok
}

fn cmd_snapshot(args: &[String]) -> bool {
    let with_dumpsys = args.iter().any(|a| a == "--dumpsys");
    let getprop = run_cmd("getprop", &[]);
    let route_v4 = run_cmd("ip", &["-4", "route", "get", "1.1.1.1"]);
    let route_v6 = run_cmd("ip", &["-6", "route", "get", "2606:4700:4700::1111"]);
    let (reg, isub) = if with_dumpsys {
        (run_cmd("dumpsys", &["telephony.registry"]), run_cmd("dumpsys", &["isub"]))
    } else {
        (String::new(), String::new())
    };
    let snap = Snapshot::parse_with_v6(&getprop, &reg, &isub, &route_v4, &route_v6);
    for line in snap.detail_lines() {
        println!("{line}");
    }
    true
}

fn cmd_status(args: &[String]) -> bool {
    let force = args.iter().any(|a| a == "--force");
    let mut timeout_ms: u64 = 2500;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--timeout-ms" {
            if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                timeout_ms = v.clamp(200, 15_000);
            }
        }
        i += 1;
    }
    if !force && phone_process_running() {
        eprintln!(
            "cellctl: refused: com.android.phone is running (One UI active). \
             Use `cellctl probe` beside One UI, or run `cellctl status` inside a session \
             (or pass --force only if you accept re-registering rild callbacks)."
        );
        return false;
    }
    let slots = match parse_slots(args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cellctl: {e}");
            return false;
        }
    };
    let timeout = Duration::from_millis(timeout_ms);
    let mut any_ok = false;
    for slot in slots {
        match RadioClient::open(None, slot) {
            Ok(client) => {
                let state = client.refresh_all(timeout);
                println!("{}", state.summary_line());
                client.close();
                any_ok = true;
            }
            Err(e) => {
                eprintln!("cellctl: slot{}: {e}", slot.number());
            }
        }
    }
    any_ok
}

fn cmd_apn(args: &[String]) -> bool {
    let mut slot_arg: Option<usize> = None;
    let mut apn_override: Option<String> = std::env::var("ONEIOS_CELL_APN").ok().filter(|s| !s.is_empty());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--slot" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("cellctl: --slot needs 1 or 2");
                return false;
            };
            match val.parse::<u8>().ok().and_then(RadioSlot::from_number) {
                Some(s) => slot_arg = Some(s.index() as usize),
                None => {
                    eprintln!("cellctl: invalid --slot {val} (want 1 or 2)");
                    return false;
                }
            }
            i += 2;
        } else if args[i] == "--apn" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("cellctl: --apn needs NAME");
                return false;
            };
            apn_override = Some(val.clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    let getprop = run_cmd("getprop", &[]);
    let slot = slot_arg.or_else(|| Snapshot::parse_session(&getprop, "").data_slot());
    let primary_xml = Path::new(TELEPHONY_SHARED_PREFS_DIR).join(PREFERRED_FULL_APN_XML).is_file();
    let mirror_xml = Path::new(TELEPHONY_SHARED_PREFS_MIRROR_DIR).join(PREFERRED_FULL_APN_XML).is_file();
    println!("cellctl: shared_prefs primary={primary_xml} mirror={mirror_xml}");
    let sim_numeric = onecell::apn::sim_numeric_from_getprop(&getprop, slot);
    let (profile, source) =
        onecell::apn::resolve_data_profile_with_context(apn_override.as_deref(), sim_numeric.as_deref(), None, slot);
    let apn_display = if profile.apn.is_empty() { "<empty>" } else { profile.apn.as_str() };
    println!(
        "cellctl: resolved data profile apn={apn_display} proto={} roaming={} types=0x{:x} mtu_v4={} mtu_v6={} infra={} (source: {source})",
        profile.protocol.name(),
        profile.roaming_protocol.name(),
        profile.supported_apn_types_bitmap,
        profile.mtu_v4,
        profile.mtu_v6,
        profile.infrastructure_bitmap
    );
    if let Some((ims, ims_src)) = onecell::apn::resolve_ims_profile(sim_numeric.as_deref(), None) {
        println!(
            "cellctl: resolved ims profile apn={} proto={} types=0x{:x} (source: {ims_src})",
            ims.apn,
            ims.protocol.name(),
            ims.supported_apn_types_bitmap
        );
    }
    true
}

fn cmd_imsi_check(args: &[String]) -> bool {
    let force = args.iter().any(|a| a == "--force");
    let mut timeout_ms: u64 = 2500;
    let mut slot_arg: Option<RadioSlot> = None;
    let mut apn_override: Option<String> = std::env::var("ONEIOS_CELL_APN").ok().filter(|s| !s.is_empty());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--timeout-ms" {
            if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                timeout_ms = v.clamp(200, 15_000);
            }
            i += 2;
        } else if args[i] == "--slot" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("cellctl: --slot needs 1 or 2");
                return false;
            };
            match val.parse::<u8>().ok().and_then(RadioSlot::from_number) {
                Some(s) => slot_arg = Some(s),
                None => {
                    eprintln!("cellctl: invalid --slot {val} (want 1 or 2)");
                    return false;
                }
            }
            i += 2;
        } else if args[i] == "--apn" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("cellctl: --apn needs NAME");
                return false;
            };
            apn_override = Some(val.clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    if !force && phone_process_running() {
        eprintln!(
            "cellctl: refused: com.android.phone is running (One UI active). \
             Run inside a session or pass --force only if you accept re-registering rild callbacks."
        );
        return false;
    }

    let getprop = run_cmd("getprop", &[]);
    let slot = slot_arg.unwrap_or_else(|| {
        Snapshot::parse_session(&getprop, "").data_slot().map_or(RadioSlot::Slot1, |idx| {
            if idx == 1 {
                RadioSlot::Slot2
            } else {
                RadioSlot::Slot1
            }
        })
    });
    let primary_xml = Path::new(TELEPHONY_SHARED_PREFS_DIR).join(PREFERRED_FULL_APN_XML).is_file();
    let mirror_xml = Path::new(TELEPHONY_SHARED_PREFS_MIRROR_DIR).join(PREFERRED_FULL_APN_XML).is_file();
    println!("cellctl: imsi-check slot{}: shared_prefs primary={primary_xml} mirror={mirror_xml}", slot.number());

    let client = match RadioClient::open(None, slot) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cellctl: slot{}: {e}", slot.number());
            return false;
        }
    };
    let timeout = Duration::from_millis(timeout_ms);
    let card = client.get_icc_card_status(timeout).ok();
    let aid_len = card.as_ref().and_then(|c| c.primary_app()).map_or(0, |a| a.aid.len());
    let prefix = match client.get_imsi_prefix_for_slot(timeout) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cellctl: slot{}: getImsiForApp failed: {e}", slot.number());
            None
        }
    };
    client.close();

    let digits = prefix.as_deref().map_or(0, str::len);
    println!("cellctl: imsi-check slot{}: primary_aid_len={aid_len} imsi_prefix_digits={digits}", slot.number());

    let effective_numeric =
        prefix.or_else(|| onecell::apn::sim_numeric_from_getprop(&getprop, Some(slot.index() as usize)));
    let (profile, source) = onecell::apn::resolve_data_profile_with_context(
        apn_override.as_deref(),
        effective_numeric.as_deref(),
        None,
        Some(slot.index() as usize),
    );
    let apn_display = if profile.apn.is_empty() { "<empty>" } else { profile.apn.as_str() };
    println!("cellctl: imsi-check data apn={apn_display} (source: {source})");
    if let Some((ims, ims_src)) = onecell::apn::resolve_ims_profile(effective_numeric.as_deref(), None) {
        println!("cellctl: imsi-check ims apn={} (source: {ims_src})", ims.apn);
    }
    !profile.apn.is_empty() || digits > 0
}

fn default_session_slot() -> RadioSlot {
    let getprop = run_cmd("getprop", &[]);
    Snapshot::parse_session(&getprop, "").data_slot().map_or(RadioSlot::Slot1, |idx| {
        if idx == 1 {
            RadioSlot::Slot2
        } else {
            RadioSlot::Slot1
        }
    })
}

fn cmd_sms_send(args: &[String]) -> bool {
    let mut force = false;
    let mut timeout_ms: u64 = 10_000;
    let mut slot_arg: Option<RadioSlot> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => {
                force = true;
                i += 1;
            }
            "--timeout-ms" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("cellctl: --timeout-ms needs N");
                    return false;
                };
                timeout_ms = val.parse::<u64>().unwrap_or(10_000).clamp(500, 60_000);
                i += 2;
            }
            "--slot" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("cellctl: --slot needs 1 or 2");
                    return false;
                };
                match val.parse::<u8>().ok().and_then(RadioSlot::from_number) {
                    Some(s) => slot_arg = Some(s),
                    None => {
                        eprintln!("cellctl: invalid --slot {val} (want 1 or 2)");
                        return false;
                    }
                }
                i += 2;
            }
            other => {
                pos.push(other.to_owned());
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        eprintln!("cellctl: sms-send requires <to> <text>");
        return false;
    }
    if !force && phone_process_running() {
        eprintln!(
            "cellctl: refused: com.android.phone is running (One UI active). \
             Run inside a session or pass --force only if you accept re-registering rild callbacks."
        );
        return false;
    }
    let to = &pos[0];
    let text = pos[1..].join(" ");
    let slot = slot_arg.unwrap_or_else(default_session_slot);
    let client = match RadioClient::open(None, slot) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cellctl: slot{}: {e}", slot.number());
            return false;
        }
    };
    let timeout = Duration::from_millis(timeout_ms);
    let outcome = send_sms_with_fallback(&client, None, slot.number(), to, &text, false, 1, timeout);
    client.close();

    println!(
        "cellctl: sms-send slot={} ok={} parts={} message_ref={} error_code={} addr_len={} body_len={}",
        slot.number(),
        outcome.ok,
        outcome.parts,
        outcome.message_ref,
        outcome.error_code,
        to.len(),
        text.len()
    );
    outcome.ok
}

fn cmd_sms_watch(args: &[String]) -> bool {
    let mut force = false;
    let mut ack_pos = false;
    let mut timeout_ms: u64 = 30_000;
    let mut count_limit: usize = 1;
    let mut slot_arg: Option<RadioSlot> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => {
                force = true;
                i += 1;
            }
            "--ack" => {
                ack_pos = true;
                i += 1;
            }
            "--timeout-ms" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("cellctl: --timeout-ms needs N");
                    return false;
                };
                timeout_ms = val.parse::<u64>().unwrap_or(30_000).clamp(500, 300_000);
                i += 2;
            }
            "--count" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("cellctl: --count needs N");
                    return false;
                };
                count_limit = val.parse::<usize>().unwrap_or(1);
                i += 2;
            }
            "--slot" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("cellctl: --slot needs 1 or 2");
                    return false;
                };
                match val.parse::<u8>().ok().and_then(RadioSlot::from_number) {
                    Some(s) => slot_arg = Some(s),
                    None => {
                        eprintln!("cellctl: invalid --slot {val} (want 1 or 2)");
                        return false;
                    }
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    if !force && phone_process_running() {
        eprintln!(
            "cellctl: refused: com.android.phone is running (One UI active). \
             Run inside a session or pass --force only if you accept re-registering rild callbacks."
        );
        return false;
    }

    let slot = slot_arg.unwrap_or_else(default_session_slot);
    let client = match RadioClient::open(None, slot) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cellctl: slot{}: {e}", slot.number());
            return false;
        }
    };
    let rx = client.subscribe_sms_rx(32);
    let mut reasm = ConcatReassembler::default();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut received_msgs = 0usize;

    println!(
        "cellctl: sms-watch slot={} waiting timeout_ms={} count={} ack_mode={}",
        slot.number(),
        timeout_ms,
        count_limit,
        if ack_pos { "ack" } else { "nack-hold" }
    );

    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(rem) {
            Ok(raw_pdu) => match decode_deliver_pdu(&raw_pdu) {
                Ok(part) => {
                    println!(
                        "cellctl: sms-watch part slot={} pdu_len={} sender_len={} body_len={} ts_ms={} concat={:?}",
                        slot.number(),
                        raw_pdu.len(),
                        part.sender.len(),
                        part.body.len(),
                        part.timestamp_ms,
                        part.concat
                    );
                    let is_intermediate = part.concat.is_some_and(|c| c.total > 1);
                    if let Some(full) = reasm.push(part) {
                        received_msgs += 1;
                        println!(
                            "cellctl: sms-watch msg#{} slot={} parts={} sender_len={} body_len={} ts_ms={}",
                            received_msgs,
                            slot.number(),
                            full.parts,
                            full.sender.len(),
                            full.body.len(),
                            full.timestamp_ms
                        );
                        let _ = client.acknowledge_last_incoming_gsm_sms(
                            ack_pos,
                            if ack_pos {
                                SmsAcknowledgeFailCause::UnspecifiedError
                            } else {
                                SmsAcknowledgeFailCause::MemoryCapacityExceeded
                            },
                            Duration::from_secs(5),
                        );
                        if count_limit > 0 && received_msgs >= count_limit {
                            break;
                        }
                    } else if is_intermediate {
                        // Acknowledge intermediate segment so rild delivers subsequent concatenated parts.
                        let _ = client.acknowledge_last_incoming_gsm_sms(
                            true,
                            SmsAcknowledgeFailCause::UnspecifiedError,
                            Duration::from_secs(5),
                        );
                    }
                }
                Err(e) => {
                    println!("cellctl: sms-watch decode failed pdu_len={} err={e}", raw_pdu.len());
                    let _ = client.acknowledge_last_incoming_gsm_sms(
                        false,
                        SmsAcknowledgeFailCause::UnspecifiedError,
                        Duration::from_secs(5),
                    );
                }
            },
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    client.close();
    received_msgs > 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RatAction {
    Get,
    Lte,
    FiveG,
}

impl RatAction {
    fn label(self) -> &'static str {
        match self {
            RatAction::Get => "get",
            RatAction::Lte => "lte",
            RatAction::FiveG => "5g",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RatArgs {
    action: RatAction,
    slot: Option<RadioSlot>,
    timeout_ms: u64,
    force: bool,
}

fn parse_rat_args(args: &[String]) -> Result<RatArgs, String> {
    let mut action: Option<RatAction> = None;
    let mut slot: Option<RadioSlot> = None;
    let mut timeout_ms: u64 = 2500;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => {
                force = true;
                i += 1;
            }
            "--timeout-ms" => {
                let val = args.get(i + 1).ok_or("--timeout-ms needs N")?;
                let parsed = val.parse::<u64>().map_err(|_| format!("invalid --timeout-ms {val}"))?;
                timeout_ms = parsed.clamp(200, 15_000);
                i += 2;
            }
            "--slot" => {
                let val = args.get(i + 1).ok_or("--slot needs 1 or 2")?;
                let n: u8 = val.parse().map_err(|_| format!("invalid --slot {val} (want 1 or 2)"))?;
                slot = Some(RadioSlot::from_number(n).ok_or_else(|| format!("invalid --slot {val} (want 1 or 2)"))?);
                i += 2;
            }
            "get" | "lte" | "5g" if action.is_none() => {
                action = Some(match args[i].as_str() {
                    "get" => RatAction::Get,
                    "lte" => RatAction::Lte,
                    "5g" => RatAction::FiveG,
                    _ => unreachable!(),
                });
                i += 1;
            }
            other => return Err(format!("unexpected rat argument '{other}' (expected get|lte|5g)")),
        }
    }
    Ok(RatArgs { action: action.unwrap_or(RatAction::Get), slot, timeout_ms, force })
}

fn fmt_bitmap(bmp: Option<i32>) -> String {
    bmp.map_or_else(|| "?".to_owned(), |b| format!("0x{:08x}", b as u32))
}

fn cmd_rat(args: &[String]) -> bool {
    let opts = match parse_rat_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cellctl: {e}");
            return false;
        }
    };
    if !opts.force && phone_process_running() {
        eprintln!(
            "cellctl: refused: com.android.phone is running (One UI active). \
             Run inside a session or pass --force only if you accept re-registering rild callbacks."
        );
        return false;
    }
    let slot = opts.slot.unwrap_or_else(default_session_slot);
    let client = match RadioClient::open(None, slot) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cellctl: slot{}: {e}", slot.number());
            return false;
        }
    };
    let timeout = Duration::from_millis(opts.timeout_ms);
    let ok = match opts.action {
        RatAction::Get => {
            let bmp = client.get_allowed_network_types_bitmap(timeout);
            let nr_dc = client.is_nr_dual_connectivity_enabled(timeout);
            let reg = client.get_data_registration_state(timeout);
            let nr = bmp.as_ref().map_or_else(|_| "?".to_owned(), |b| ((b & RAF_NR) != 0).to_string());
            let lte = bmp.as_ref().map_or_else(|_| "?".to_owned(), |b| ((b & RAF_LTE) != 0).to_string());
            let lte_ca = bmp.as_ref().map_or_else(|_| "?".to_owned(), |b| ((b & RAF_LTE_CA) != 0).to_string());
            let dc = nr_dc.map_or_else(|_| "?".to_owned(), |v| v.to_string());
            let reg_str = reg
                .as_ref()
                .map_or_else(|_| "unread".to_owned(), |r| format!("{}/{}", r.reg_state.word(), r.rat.name()));
            if let Err(ref e) = bmp {
                eprintln!("cellctl: rat slot{} getAllowedNetworkTypesBitmap failed: {e}", slot.number());
            }
            let bmp_ok = bmp.is_ok();
            println!(
                "cellctl: rat slot={} mode=get bitmap={} nr={nr} lte={lte} lte_ca={lte_ca} nr_dc={dc} reg={reg_str}",
                slot.number(),
                fmt_bitmap(bmp.ok()),
            );
            bmp_ok
        }
        RatAction::Lte | RatAction::FiveG => {
            let before = client.get_allowed_network_types_bitmap(timeout).ok();
            let pref = match opts.action {
                RatAction::Lte => OB_CELL_RAT_PREF_LTE,
                RatAction::FiveG => OB_CELL_RAT_PREF_5G_AUTO,
                RatAction::Get => unreachable!(),
            };
            match client.apply_rat_preference(pref, OB_CELL_NR_SA_UNCHANGED, timeout) {
                Ok(target) => {
                    let after = client.get_allowed_network_types_bitmap(timeout).ok();
                    let nr_dc = client.is_nr_dual_connectivity_enabled(timeout).ok();
                    let st = client.state();
                    let reg_str = st
                        .data_reg
                        .as_ref()
                        .map_or_else(|| "unread".to_owned(), |r| format!("{}/{}", r.reg_state.word(), r.rat.name()));
                    println!(
                        "cellctl: rat slot={} mode={} before={} target=0x{:08x} after={} nr_dc={} reg={reg_str}",
                        slot.number(),
                        opts.action.label(),
                        fmt_bitmap(before),
                        target as u32,
                        fmt_bitmap(after),
                        nr_dc.map_or_else(|| "?".to_owned(), |v| v.to_string()),
                    );
                    true
                }
                Err(e) => {
                    eprintln!("cellctl: rat slot{} mode={} failed: {e}", slot.number(), opts.action.label());
                    false
                }
            }
        }
    };
    client.close();
    ok
}

fn usage() {
    eprintln!(
        "usage: cellctl probe [--slot 1|2] | snapshot [--dumpsys] | apn [--slot 1|2] [--apn NAME] | imsi-check [--slot 1|2] [--timeout-ms N] [--force] [--apn NAME] | status [--slot 1|2] [--timeout-ms N] [--force] | sms-send <to> <text> [--slot 1|2] [--timeout-ms N] [--force] | sms-watch [--slot 1|2] [--timeout-ms N] [--count N] [--ack] [--force] | rat [get|lte|5g] [--slot 1|2] [--timeout-ms N] [--force]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let ok = match args.get(1).map(String::as_str) {
        Some("probe") => cmd_probe(&args[2..]),
        Some("snapshot") => cmd_snapshot(&args[2..]),
        Some("apn") => cmd_apn(&args[2..]),
        Some("imsi-check") => cmd_imsi_check(&args[2..]),
        Some("status") => cmd_status(&args[2..]),
        Some("sms-send") => cmd_sms_send(&args[2..]),
        Some("sms-watch") => cmd_sms_watch(&args[2..]),
        Some("rat") => cmd_rat(&args[2..]),
        _ => {
            usage();
            return ExitCode::from(2);
        }
    };
    println!("{}", if ok { "ok" } else { "failed" });
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parse_rat_args_handles_modes_and_flags() {
        assert_eq!(
            parse_rat_args(&s(&[])).unwrap(),
            RatArgs { action: RatAction::Get, slot: None, timeout_ms: 2500, force: false }
        );
        assert_eq!(
            parse_rat_args(&s(&["lte", "--slot", "2", "--timeout-ms", "5000", "--force"])).unwrap(),
            RatArgs { action: RatAction::Lte, slot: Some(RadioSlot::Slot2), timeout_ms: 5000, force: true }
        );
        assert_eq!(
            parse_rat_args(&s(&["5g", "--slot", "1"])).unwrap(),
            RatArgs { action: RatAction::FiveG, slot: Some(RadioSlot::Slot1), timeout_ms: 2500, force: false }
        );
        assert_eq!(parse_rat_args(&s(&["get", "--timeout-ms", "50"])).unwrap().timeout_ms, 200);
        assert!(parse_rat_args(&s(&["bogus"])).is_err());
        assert!(parse_rat_args(&s(&["lte", "5g"])).is_err());
        assert!(parse_rat_args(&s(&["--slot", "3"])).is_err());
        assert_eq!(fmt_bitmap(None), "?");
        assert_eq!(fmt_bitmap(Some(RAF_LTE | RAF_NR)), "0x00104000");
    }
}
