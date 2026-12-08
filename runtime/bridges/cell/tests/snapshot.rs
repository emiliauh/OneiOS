// SPDX-License-Identifier: MIT
//! onecell on the owner's phone's own text (fixtures/s24u-*: getprop's radio lines, `dumpsys telephony.registry`'s
//! state block with the cell-identity and emergency-number lines cut, and `ip -4 route get 1.1.1.1`, all read
//! 2026-12-05 on SM-S928B S928BXXS6EZJ1; the isub dump is a made-up one of the same shape, because the real one holds
//! ICCIDs and numbers) and on made-up text of a phone with an active eSIM on mobile data (fixtures/esim-data.*).

use onecell::props::SimState;
use onecell::registry::{DataState, Reg};
use onecell::uplink::{self, IpFamily, Kind};
use onecell::{CellUplink, Snapshot};

fn fixture(name: &str) -> String {
    match name {
        "esim-data.getprop" => include_str!("fixtures/esim-data.getprop").to_owned(),
        "esim-data.isub" => include_str!("fixtures/esim-data.isub").to_owned(),
        "esim-data.registry" => include_str!("fixtures/esim-data.registry").to_owned(),
        "esim-data.route" => include_str!("fixtures/esim-data.route").to_owned(),
        "s24u-nosim.getprop" => include_str!("fixtures/s24u-nosim.getprop").to_owned(),
        "s24u-nosim.isub" => include_str!("fixtures/s24u-nosim.isub").to_owned(),
        "s24u-nosim.registry" => include_str!("fixtures/s24u-nosim.registry").to_owned(),
        "s24u-wifi.route" => include_str!("fixtures/s24u-wifi.route").to_owned(),
        other => {
            let path = format!("{}/tests/fixtures/{other}", env!("CARGO_MANIFEST_DIR"));
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
        }
    }
}

fn snap(prefix: &str, route: &str) -> Snapshot {
    Snapshot::parse(
        &fixture(&format!("{prefix}.getprop")),
        &fixture(&format!("{prefix}.registry")),
        &fixture(&format!("{prefix}.isub")),
        &fixture(route),
    )
}

#[test]
fn owner_phone_no_sim_on_wifi() {
    let s = snap("s24u-nosim", "s24u-wifi.route");
    assert_eq!(s.props.sim, vec![SimState::Absent, SimState::Absent]);
    assert_eq!(s.props.baseband.as_deref(), Some("S928BXXS6EZJ1"));
    assert_eq!(s.props.multisim.as_deref(), Some("dsds"));
    assert_eq!(s.props.data_prefix.as_deref(), Some("rmnet_data"));
    assert_eq!(s.registry.slots.len(), 2);
    for (i, slot) in s.registry.slots.iter().enumerate() {
        assert_eq!(slot.phone_id, i as u32);
        assert_eq!(slot.voice, Reg::OutOfService);
        assert_eq!(slot.data, Reg::OutOfService);
        assert_eq!(slot.data_state, DataState::Disconnected);
        assert_eq!(slot.data_rat.as_deref(), Some("Unknown"));
        assert_eq!(slot.operator, None);
        assert!(!slot.user_data_on && !slot.in_call);
    }
    assert_eq!(s.registry.active_data_sub, Some(-1));
    assert_eq!(s.registry.radio_power, Some(1));
    assert_eq!(s.subs.modems, Some(2));
    assert!(s.subs.active.is_empty());
    assert_eq!((s.subs.stored, s.subs.stored_embedded), (6, 3));
    assert_eq!(s.subs.default_data_sub, Some(-1));
    assert_eq!(s.subs.euicc_enabled, Some(true));
    let up = s.uplink.as_ref().expect("a default network");
    assert_eq!((up.dev.as_str(), up.table.as_deref(), &up.kind), ("wlan0", Some("wlan0"), &Kind::Wifi));
    assert_eq!(s.cell_uplink(), CellUplink::Wifi { dev: "wlan0".into() });
    assert_eq!(
        s.summary(),
        "cell: SIM1 absent; SIM2 absent (dsds); radio on; subscriptions 0 active (0 eSIM), 6 stored (3 eSIM profiles); \
         default network wlan0; wifi=cell: over One UI's Wi-Fi (wlan0), not mobile data; baseband S928BXXS6EZJ1"
    );
}

#[test]
fn owner_phone_no_sim_no_wifi() {
    // Wi-Fi off too: `ip route get` fails; the reason names the SIM, not the data switch.
    let s = Snapshot::parse(
        &fixture("s24u-nosim.getprop"),
        &fixture("s24u-nosim.registry"),
        &fixture("s24u-nosim.isub"),
        "RTNETLINK answers: Network is unreachable\n",
    );
    assert_eq!(s.uplink, None);
    assert_eq!(s.cell_uplink(), CellUplink::None { reason: "no SIM (no card and no enabled eSIM profile)".into() });
}

#[test]
fn esim_on_mobile_data() {
    let s = snap("esim-data", "esim-data.route");
    assert_eq!(s.props.sim, vec![SimState::Ready, SimState::Absent]);
    let s0 = &s.registry.slots[0];
    assert_eq!((s0.data, s0.data_state, s0.data_rat.as_deref()), (Reg::InService, DataState::Connected, Some("LTE")));
    assert_eq!(s0.operator.as_deref(), Some("ExMo"));
    assert_eq!(s.subs.active.len(), 1);
    assert_eq!((s.subs.active[0].slot, s.subs.active[0].embedded), (0, true));
    assert_eq!((s.subs.stored, s.subs.stored_embedded, s.subs.active_embedded()), (3, 2, 1));
    assert_eq!(s.cell_uplink(), CellUplink::MobileData { dev: "rmnet_data2".into(), slot: 0, rat: Some("LTE".into()) });
    assert_eq!(
        s.summary(),
        "cell: SIM1 ready, LTE in service (ExMo), data connected; SIM2 absent (dsds); radio on; \
         subscriptions 1 active (1 eSIM), 3 stored (2 eSIM profiles); default network rmnet_data2; \
         wifi=cell: over mobile data (rmnet_data2, SIM1 LTE); baseband S928BXXS6EZJ1"
    );
}

#[test]
fn reasons_most_basic_first() {
    let base = |getprop: &str, registry: &str| Snapshot::parse(getprop, registry, "", "");
    let reg_on = |data_on: bool| {
        format!(
            "  Phone Id=0\n    mServiceState={{mVoiceRegState=0(IN_SERVICE), mDataRegState=0(IN_SERVICE), \
             getRilDataRadioTechnology=20(NR)}}\n    mUserMobileDataState= {data_on}\n    mDataConnectionState=0\n  \
             mRadioPowerState=1\n"
        )
    };
    let why = |s: Snapshot| match s.cell_uplink() {
        CellUplink::None { reason } => reason,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        why(base("[persist.radio.airplane_mode_on]: [1]\n[gsm.sim.state]: [READY]\n", &reg_on(true))),
        "airplane mode is on"
    );
    assert_eq!(why(base("[gsm.sim.state]: [PIN_REQUIRED,ABSENT]\n", &reg_on(true))), "SIM1 is pin required");
    assert_eq!(why(base("[gsm.sim.state]: [READY]\n", &reg_on(false))), "mobile data is switched off in One UI");
    assert_eq!(
        why(base("[gsm.sim.state]: [READY]\n", &reg_on(true))),
        "mobile data is on but not connected, and there is no Wi-Fi"
    );
    let off = "  Phone Id=0\n    mServiceState={mVoiceRegState=3(POWER_OFF), mDataRegState=3(POWER_OFF)}\n  mRadioPowerState=0\n";
    assert_eq!(why(base("[gsm.sim.state]: [READY]\n", off)), "the radio is off");
}

#[test]
fn route_kinds() {
    let k = |line: &str| uplink::parse_route_get(line, Some("rmnet_data")).map(|u| u.kind);
    assert_eq!(k("1.1.1.1 dev rmnet_data0 table rmnet_data0 src 10.0.0.2 uid 0"), Some(Kind::Cellular));
    assert_eq!(k("1.1.1.1 dev tun0 table tun0 src 10.8.0.2 uid 0"), Some(Kind::Other));
    assert_eq!(k("1.1.1.1 via 192.168.1.1 dev wlan1 src 192.168.1.4 uid 0"), Some(Kind::Wifi));
    assert_eq!(k("unreachable 1.1.1.1 uid 0"), None);
    assert_eq!(k(""), None);
    // MediaTek and Unisoc names, without a prefix property
    assert_eq!(uplink::kind_of("ccmni1", None), Kind::Cellular);
    assert_eq!(uplink::kind_of("seth_lte0", None), Kind::Cellular);
}

#[test]
fn no_identifier_is_kept() {
    // The isub fixtures carry made-up ICCIDs, IMSIs and numbers in the dump's own layout: none reaches the result.
    for prefix in ["s24u-nosim", "esim-data"] {
        let s = snap(prefix, "esim-data.route");
        let all = format!("{s:?} {} {}", s.summary(), s.detail_lines().join("\n"));
        for secret in ["8900000000", "001010000", "+1000", "Carrier", "iccId", "imsi"] {
            assert!(!all.contains(secret), "{prefix}: {secret} in {all}");
        }
    }
}

#[test]
fn session_snapshot_without_dumpsys_reports_mobile_data_uplink() {
    // Inside a session (zygote stopped), xnuhost reads only getprop + `ip -4 route get 1.1.1.1`.
    let s = Snapshot::parse_session(&fixture("esim-data.getprop"), &fixture("esim-data.route"));
    assert_eq!(s.cell_uplink(), CellUplink::MobileData { dev: "rmnet_data2".into(), slot: 0, rat: Some("LTE".into()) });
    assert_eq!(
        s.summary(),
        "cell: SIM1 ready, LTE; SIM2 absent (dsds); default network rmnet_data2; \
         wifi=cell: over mobile data (rmnet_data2, SIM1 LTE); baseband S928BXXS6EZJ1"
    );
}

#[test]
fn detail_lines_include_esim_and_slotswitch() {
    let s = snap("s24u-nosim", "s24u-wifi.route");
    assert_eq!(s.props.esim_slotswitch.as_deref(), Some("tsds2"));
    assert_eq!(s.props.ril_impl.as_deref(), Some("Samsung RIL Preload"));
    let joined = s.detail_lines().join("\n");
    assert!(joined.contains("eSIM/eUICC: enabled; slot-switch tsds2; 0 active eSIM / 3 stored eSIM profiles"));
    assert!(joined.contains("RIL: Samsung RIL Preload"));
}

// In a session (no dumpsys isub) the eSIM counts are unknown, not "0 active / 0 stored" (phone sim, 2026-12-06).
#[test]
fn session_detail_says_esim_counts_unknown() {
    let s = Snapshot::parse_session(&fixture("s24u-nosim.getprop"), "");
    assert!(!s.subs.known());
    let joined = s.detail_lines().join("\n");
    assert!(joined.contains("eSIM profile counts unknown"), "{joined}");
    assert!(!joined.contains("0 active eSIM"), "{joined}");
    assert!(snap("s24u-nosim", "s24u-wifi.route").subs.known());
}

#[test]
fn s25u_464xlat_and_dual_stack_ipv6_uplink() {
    // Live SM-S938U observed 2026-12-06: SIM2 LOADED (`ABSENT,LOADED`), rmnet_data7 with 464XLAT 192.0.0.8 via
    // 192.0.0.7 (`table rmnet_data7`, `cache mtu 1436`) + native IPv6 on rmnet_data7.
    let gp = "[gsm.sim.state]: [ABSENT,LOADED]\n\
              [gsm.network.type]: [Unknown,NR]\n\
              [gsm.operator.alpha]: [,ExMo]\n\
              [persist.radio.multisim.config]: [dsds]\n\
              [ril.data.intfprefix]: [rmnet_data]\n\
              [gsm.version.baseband]: [S938USQU1AYB1,S938USQU1AYB1]\n";
    let v4 = "1.1.1.1 via 192.0.0.7 dev rmnet_data7 table rmnet_data7 src 192.0.0.8 uid 0 \n    cache mtu 1436 \n";
    let v6 = "2606:4700:4700::1111 via fe80::1 dev rmnet_data7 table rmnet_data7 proto ra src 2607:fb91:1234::1 metric 1024 hoplimit 255 pref medium\n";

    let s = Snapshot::parse_session_with_v6(gp, v4, v6);
    assert_eq!(s.data_slot(), Some(1));
    let up = s.uplink.as_ref().expect("dual-stack 464XLAT uplink");
    assert_eq!(up.dev, "rmnet_data7");
    assert_eq!(up.table.as_deref(), Some("rmnet_data7"));
    assert_eq!(up.kind, Kind::Cellular);
    assert_eq!(up.mtu, Some(1436));
    assert!(up.xlat464);
    assert_eq!(up.family, IpFamily::DualStack);
    assert_eq!(s.cell_uplink(), CellUplink::MobileData { dev: "rmnet_data7".into(), slot: 1, rat: Some("NR".into()) });
    let summary = s.summary();
    assert!(summary.contains("464XLAT, mtu 1436, dual-stack"), "{summary}");
    assert!(summary.contains("wifi=cell: over mobile data (rmnet_data7, SIM2 NR)"), "{summary}");
    let details = s.detail_lines().join("\n");
    assert!(
        details.contains("uplink: dev rmnet_data7 (table rmnet_data7, kind Cellular, mtu 1436, 464XLAT, dual-stack)"),
        "{details}"
    );
    // Privacy check: source/gateway IPs must never be stored or printed.
    assert!(!details.contains("192.0.0.8") && !details.contains("192.0.0.7") && !details.contains("2607:fb91"));

    // Standard Android clatd `v4-rmnet_data2` + IPv6 `rmnet_data2` dual-stack pairing.
    let v4_clat = "1.1.1.1 dev v4-rmnet_data2 table 1020 src 192.0.0.4 uid 0\n    cache mtu 1280\n";
    let v6_clat = "2606:4700:4700::1111 via fe80::1 dev rmnet_data2 table rmnet_data2 src 2001:db8::1\n";
    let up_clat = uplink::parse_dual_stack_route_get(v4_clat, v6_clat, Some("rmnet_data")).unwrap();
    assert_eq!(up_clat.dev, "v4-rmnet_data2");
    assert_eq!(up_clat.kind, Kind::Cellular);
    assert!(up_clat.xlat464);
    assert_eq!(up_clat.mtu, Some(1280));
    assert_eq!(up_clat.family, IpFamily::DualStack);

    // IPv6-only cellular without IPv4/464XLAT: cannot carry IPv4 NAT yet.
    let s_v6_only = Snapshot::parse_session_with_v6(gp, "RTNETLINK answers: Network is unreachable\n", v6);
    assert_eq!(
        s_v6_only.cell_uplink(),
        CellUplink::None { reason: "rmnet_data7 has IPv6 only (no IPv4/464XLAT uplink for NAT)".into() }
    );

    // Helper boundary checks for RFC 7335 / carrier 192.0.0.0/24 XLAT range.
    assert!(uplink::is_464xlat_ipv4("192.0.0.8"));
    assert!(uplink::is_464xlat_ipv4("192.0.0.7/27"));
    assert!(!uplink::is_464xlat_ipv4("192.0.1.1"));
    assert!(!uplink::is_464xlat_ipv4("192.168.1.41"));
}
