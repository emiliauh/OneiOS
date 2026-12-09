// SPDX-License-Identifier: MIT
//! The mirrors against their C headers: every constant of the header (by its prefix) and every struct's size and
//! fields' offsets.

use super::actuator::*;
use super::bridge::*;
use super::cheader::{check_struct, check_values, repo_file, Header};
use super::wire::Wire;

#[test]
fn bridge_proto_matches_the_c_header() {
    let h = Header::read(&repo_file("drivers/bridge/oneios_bridge_proto.h"));
    #[rustfmt::skip]
    let values: &[(&str, i64)] = &[
        ("OB_VIRTIO_DEVICE_ID", OB_VIRTIO_DEVICE_ID.into()), ("OB_PROTO_VERSION", OB_PROTO_VERSION.into()),
        ("OB_MAX_MESSAGE", OB_MAX_MESSAGE.into()), ("OB_MAX_PAYLOAD", OB_MAX_PAYLOAD.into()),
        ("OB_QUEUE_TX", OB_QUEUE_TX.into()), ("OB_QUEUE_RX", OB_QUEUE_RX.into()),
        ("OB_CH_CONTROL", OB_CH_CONTROL.into()), ("OB_CH_HAPTIC", OB_CH_HAPTIC.into()), ("OB_CH_HCI", OB_CH_HCI.into()),
        ("OB_CH_CAMERA", OB_CH_CAMERA.into()), ("OB_CH_BRIGHTNESS", OB_CH_BRIGHTNESS.into()),
        ("OB_CH_BATTERY", OB_CH_BATTERY.into()), ("OB_CH_THERMAL", OB_CH_THERMAL.into()),
        ("OB_CH_CELL", OB_CH_CELL.into()), ("OB_CH_GNSS", OB_CH_GNSS.into()),
        ("OB_CH_BIOMETRIC", OB_CH_BIOMETRIC.into()), ("OB_CH_COUNT", OB_CH_COUNT.into()),
        ("OB_CTL_HELLO", OB_CTL_HELLO.into()), ("OB_CTL_SHUTDOWN", OB_CTL_SHUTDOWN.into()),
        ("OB_FEAT_HAPTIC_IMPACT", OB_FEAT_HAPTIC_IMPACT.into()),
        ("OB_HAPTIC_VIB", OB_HAPTIC_VIB.into()), ("OB_HAPTIC_STOP", OB_HAPTIC_STOP.into()),
        ("OB_HAPTIC_IMPACT", OB_HAPTIC_IMPACT.into()), ("OB_IMPACT_LIGHT", OB_IMPACT_LIGHT.into()),
        ("OB_IMPACT_MEDIUM", OB_IMPACT_MEDIUM.into()), ("OB_IMPACT_HEAVY", OB_IMPACT_HEAVY.into()),
        ("OB_HCI_COMMAND", OB_HCI_COMMAND.into()), ("OB_HCI_ACL", OB_HCI_ACL.into()), ("OB_HCI_SCO", OB_HCI_SCO.into()),
        ("OB_HCI_EVENT", OB_HCI_EVENT.into()), ("OB_HCI_ISO", OB_HCI_ISO.into()), ("OB_HCI_OPEN", OB_HCI_OPEN.into()),
        ("OB_HCI_CLOSE", OB_HCI_CLOSE.into()), ("OB_HCI_STATE", OB_HCI_STATE.into()),
        ("OB_HCI_STATE_OFF", OB_HCI_STATE_OFF.into()), ("OB_HCI_STATE_READY", OB_HCI_STATE_READY.into()),
        ("OB_HCI_STATE_FAILED", OB_HCI_STATE_FAILED.into()),
        ("OB_BRIGHT_SET", OB_BRIGHT_SET.into()), ("OB_BRIGHT_QUERY", OB_BRIGHT_QUERY.into()),
        ("OB_BRIGHT_STATE", OB_BRIGHT_STATE.into()), ("OB_BRIGHT_ALS", OB_BRIGHT_ALS.into()),
        ("OB_BRIGHT_POWER", OB_BRIGHT_POWER.into()), ("OB_BRIGHT_LINEAR", OB_BRIGHT_LINEAR.into()),
        ("OB_BRIGHT_HAS_PANEL", OB_BRIGHT_HAS_PANEL.into()), ("OB_BRIGHT_HAS_ALS", OB_BRIGHT_HAS_ALS.into()),
        ("OB_POWER_FRAMEBUFFER", OB_POWER_FRAMEBUFFER.into()),
        ("OB_BATTERY_QUERY", OB_BATTERY_QUERY.into()), ("OB_BATTERY_STATE", OB_BATTERY_STATE.into()),
        ("OB_BATTERY_PRESENT", OB_BATTERY_PRESENT.into()), ("OB_BATTERY_PLUGGED", OB_BATTERY_PLUGGED.into()),
        ("OB_BATTERY_CHARGING", OB_BATTERY_CHARGING.into()), ("OB_BATTERY_FULL", OB_BATTERY_FULL.into()),
        ("OB_BATTERY_UNKNOWN", OB_BATTERY_UNKNOWN.into()),
        ("OB_THERMAL_QUERY", OB_THERMAL_QUERY.into()), ("OB_THERMAL_STATE", OB_THERMAL_STATE.into()),
        ("OB_THERMAL_UNKNOWN", OB_THERMAL_UNKNOWN.into()), ("OB_THERMAL_BY_CASE", OB_THERMAL_BY_CASE.into()),
        ("OB_THERMAL_BY_SOC", OB_THERMAL_BY_SOC.into()), ("OB_THERMAL_BY_BATTERY", OB_THERMAL_BY_BATTERY.into()),
        ("OB_CH_KEYSTORE", OB_CH_KEYSTORE.into()),
        ("OB_CH_OSLOG", OB_CH_OSLOG.into()),
        ("OB_OSLOG_DATA", OB_OSLOG_DATA.into()), ("OB_OSLOG_MAX_CHUNK", OB_OSLOG_MAX_CHUNK as i64),
        ("OB_KEYSTORE_REQUEST", OB_KEYSTORE_REQUEST.into()), ("OB_KEYSTORE_REPLY", OB_KEYSTORE_REPLY.into()),
        ("OB_KS_WRAP", KEYSTORE_WRAP.into()), ("OB_KS_UNWRAP", KEYSTORE_UNWRAP.into()),
        ("OB_KS_SEAL_MASTER", KEYSTORE_SEAL_MASTER.into()), ("OB_KS_OPEN_MASTER", KEYSTORE_OPEN_MASTER.into()),
        ("OB_KS_OK", KEYSTORE_OK.into()), ("OB_KS_INVALID", KEYSTORE_INVALID.into()), ("OB_KS_FAILED", KEYSTORE_FAILED.into()),
        ("OB_KS_OVERHEAD", KEYSTORE_OVERHEAD as i64), ("OB_KS_MAX_PAYLOAD", KEYSTORE_MAX_BODY as i64),
        ("OB_KS_MASTER_SCOPE", KEYSTORE_MASTER_SCOPE.into()),
    ];
    check_values(&h, &["OB_"], values);
    check_struct::<ObHeader>(&h, "ob_header", &["channel", "type", "length"]);
    check_struct::<ObCtlHello>(&h, "ob_ctl_hello", &["version", "channels"]);
    check_struct::<ObCtlHelloExt>(&h, "ob_ctl_hello_ext", &["version", "channels", "features"]);
    check_struct::<ObHapticImpact>(&h, "ob_haptic_impact", &["kind"]);
    check_struct::<ObHapticVib>(&h, "ob_haptic_vib", &["on_ms", "intensity", "frequency_hz"]);
    check_struct::<ObHciState>(&h, "ob_hci_state", &["state", "bd_addr", "reserved"]);
    check_struct::<ObBrightSet>(&h, "ob_bright_set", &["level", "fade_ms", "flags"]);
    check_struct::<ObBrightState>(&h, "ob_bright_state", &["flags", "max_nits", "min_millinits", "level"]);
    check_struct::<ObBrightPower>(&h, "ob_bright_power", &["on", "source"]);
    check_struct::<ObBrightAls>(&h, "ob_bright_als", &["millilux", "clear", "ir", "uv"]);
    #[rustfmt::skip]
    check_struct::<ObBatteryState>(&h, "ob_battery_state", &["flags", "percent", "temp_deci_c", "voltage_mv", "current_ma",
                                                              "full_mah", "design_mah", "cycles", "minutes"]);
    #[rustfmt::skip]
    check_struct::<ObThermalState>(&h, "ob_thermal_state", &["level", "reason", "host_step", "case_temp", "soc", "cpu",
                                                              "gpu", "ddr", "xo", "board", "battery"]);
    let m =
        message(OB_CH_HAPTIC, OB_HAPTIC_VIB, &ObHapticVib { on_ms: 30, intensity: 500, frequency_hz: 0 }.to_bytes());
    assert_eq!(m, [1, 0, 1, 0, 8, 0, 0, 0, 30, 0, 0, 0, 0xf4, 1, 0, 0]);
    assert_eq!(ObHeader::parse(&m), Some(ObHeader { channel: 1, kind: 1, length: 8 }));
    assert_eq!(ObHapticVib::parse_short(&[5, 0]), ObHapticVib { on_ms: 5, ..Default::default() });
}

#[test]
fn actuator_matches_the_c_header() {
    let h = Header::read(&repo_file("drivers/haptics/oneios_actuator.h"));
    #[rustfmt::skip]
    check_values(&h, &["OA_"], &[
        ("OA_RATE", OA_RATE.into()), ("OA_SILENT", OA_SILENT.into()), ("OA_TAP_MS", OA_TAP_MS.into()),
        ("OA_SEGMENT_MS", OA_SEGMENT_MS.into()), ("OA_RENEW_MS", OA_RENEW_MS.into()), ("OA_LONG_MS", OA_LONG_MS.into()),
        ("OA_QUIET_MS", OA_QUIET_MS.into()), ("OA_LEVEL_STEP", OA_LEVEL_STEP.into()),
        ("OA_NONE", OA_NONE.into()), ("OA_VIB", OA_VIB.into()), ("OA_STOP", OA_STOP.into()), ("OA_IMPACT", OA_IMPACT.into()),
    ]);
    // The state's fields, in the header's order (the Rust struct is the caller's state, not a wire layout).
    let names: Vec<&str> = h.layout("oa_state").fields.iter().map(|f| f.name.as_str()).collect();
    #[rustfmt::skip]
    assert_eq!(names, ["on", "native_taps", "short_peak", "now_us", "until_us", "level", "hz", "run_us", "run_crossings",
                       "quiet_us", "sign"]);
    let names: Vec<&str> = h.layout("oa_request").fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["action", "ms", "intensity", "hz"]);

    // A tap: 5 ms of a loud 200 Hz sine asks for one 20 ms vibration; silence lets it run out; a long buzz is renewed
    // in 50 ms segments and stopped after 10 ms of silence.
    let mut s = OaState::default();
    let loud: Vec<i16> = (0..240).map(|i| if (i / 120) % 2 == 0 { 16000 } else { -16000 }).collect();
    let quiet = vec![0i16; 240];
    let r = oa_period(&mut s, &loud, 240, 1);
    assert!(r.action == OA_VIB && r.ms == OA_TAP_MS && r.intensity == 488 && r.hz == 0);
    assert_eq!(oa_period(&mut s, &quiet, 240, 1).action, OA_NONE);
    let mut actions = Vec::new();
    for _ in 0..40 {
        actions.push(oa_period(&mut s, &loud, 240, 1).action);
    }
    assert!(actions.iter().filter(|&&a| a == OA_VIB).count() >= 3);
    assert_eq!((0..2).map(|_| oa_period(&mut s, &quiet, 240, 1).action).collect::<Vec<_>>(), [OA_NONE, OA_STOP]);
    // Native taps: a short run confirmed by silence is one impact.
    let mut s = OaState { native_taps: true, ..OaState::default() };
    assert_eq!(oa_period(&mut s, &loud, 240, 1).action, OA_NONE);
    assert_eq!(oa_period(&mut s, &quiet, 240, 1).action, OA_NONE);
    let r = oa_period(&mut s, &quiet, 240, 1);
    assert!(r.action == OA_IMPACT && r.intensity == 488);
}

#[test]
fn cell_proto_matches_the_c_header() {
    let h = Header::read(&repo_file("drivers/cell/oneios_cell_proto.h"));
    #[rustfmt::skip]
    let values: &[(&str, i64)] = &[
        ("OB_CELL_PROTO_VERSION_V1", OB_CELL_PROTO_VERSION_V1.into()),
        ("OB_CELL_PROTO_VERSION", OB_CELL_PROTO_VERSION.into()),
        ("OB_CELL_OPERATOR_MAX", OB_CELL_OPERATOR_MAX as i64),
        ("OB_CELL_BASEBAND_MAX", OB_CELL_BASEBAND_MAX as i64),
        ("OB_CELL_STATE_V1_SIZE", OB_CELL_STATE_V1_SIZE as i64),
        ("OB_CELL_QUERY", OB_CELL_QUERY.into()),
        ("OB_CELL_STATE", OB_CELL_STATE.into()),
        ("OB_CELL_SET_DATA", OB_CELL_SET_DATA.into()),
        ("OB_CELL_SMS_TX", OB_CELL_SMS_TX.into()),
        ("OB_CELL_SMS_TX_RESULT", OB_CELL_SMS_TX_RESULT.into()),
        ("OB_CELL_SMS_RX", OB_CELL_SMS_RX.into()),
        ("OB_CELL_SMS_RX_ACK", OB_CELL_SMS_RX_ACK.into()),
        ("OB_CELL_VOICE_CMD", OB_CELL_VOICE_CMD.into()),
        ("OB_CELL_VOICE_EVENT", OB_CELL_VOICE_EVENT.into()),
        ("OB_CELL_VOICE_IMS_STATUS", OB_CELL_VOICE_IMS_STATUS.into()),
        ("OB_CELL_MANAGER_STATE", OB_CELL_MANAGER_STATE.into()),
        ("OB_CELL_SET_APN", OB_CELL_SET_APN.into()),
        ("OB_CELL_SET_DATA_SLOT", OB_CELL_SET_DATA_SLOT.into()),
        ("OB_CELL_SET_ROAMING", OB_CELL_SET_ROAMING.into()),
        ("OB_CELL_RF_STATE", OB_CELL_RF_STATE.into()),
        ("OB_CELL_PDP_CONFIG", OB_CELL_PDP_CONFIG.into()),
        ("OB_CELL_QMUX_TX", OB_CELL_QMUX_TX.into()),
        ("OB_CELL_QMUX_RX", OB_CELL_QMUX_RX.into()),
        ("OB_CELL_LOCAL_INFO", OB_CELL_LOCAL_INFO.into()),
        ("OB_CELL_SET_RAT", OB_CELL_SET_RAT.into()),
        ("OB_CELL_LOCAL_INFO_VERSION", OB_CELL_LOCAL_INFO_VERSION.into()),
        ("OB_CELL_LOCAL_MSISDN_MAX", OB_CELL_LOCAL_MSISDN_MAX as i64),
        ("OB_CELL_LOCAL_FLAG_MSISDN", OB_CELL_LOCAL_FLAG_MSISDN.into()),
        ("OB_CELL_LOCAL_FLAG_TAC", OB_CELL_LOCAL_FLAG_TAC.into()),
        ("OB_CELL_LOCAL_FLAG_CELL_ID", OB_CELL_LOCAL_FLAG_CELL_ID.into()),
        ("OB_CELL_LOCAL_FLAG_PCI", OB_CELL_LOCAL_FLAG_PCI.into()),
        ("OB_CELL_RAT_PREF_5G_AUTO", OB_CELL_RAT_PREF_5G_AUTO.into()),
        ("OB_CELL_RAT_PREF_5G_ON", OB_CELL_RAT_PREF_5G_ON.into()),
        ("OB_CELL_RAT_PREF_LTE", OB_CELL_RAT_PREF_LTE.into()),
        ("OB_CELL_NR_SA_UNCHANGED", OB_CELL_NR_SA_UNCHANGED.into()),
        ("OB_CELL_PDP_CFG_VERSION", OB_CELL_PDP_CFG_VERSION.into()),
        ("OB_CELL_PDP_FLAG_LINK_UP", OB_CELL_PDP_FLAG_LINK_UP.into()),
        ("OB_CELL_PDP_FLAG_IPV4", OB_CELL_PDP_FLAG_IPV4.into()),
        ("OB_CELL_PDP_FLAG_IPV6", OB_CELL_PDP_FLAG_IPV6.into()),
        ("OB_CELL_QMUX_CH_QMUX1", OB_CELL_QMUX_CH_QMUX1.into()),
        ("OB_CELL_QMUX_CH_QMUX2", OB_CELL_QMUX_CH_QMUX2.into()),
        ("OB_CELL_QMUX_CH_AT", OB_CELL_QMUX_CH_AT.into()),
        ("OB_CELL_QMUX_HDR_SIZE", OB_CELL_QMUX_HDR_SIZE as i64),
        ("OB_CELL_QMUX_MAX_PAYLOAD", OB_CELL_QMUX_MAX_PAYLOAD as i64),
        ("OB_CELL_RF_PROTO_VERSION", OB_CELL_RF_PROTO_VERSION.into()),
        ("OB_CELL_RF_PDP_NONE", OB_CELL_RF_PDP_NONE.into()),
        ("OB_CELL_RF_PDP_IPV4", OB_CELL_RF_PDP_IPV4.into()),
        ("OB_CELL_RF_PDP_IPV6", OB_CELL_RF_PDP_IPV6.into()),
        ("OB_CELL_RF_PDP_IPV4V6", OB_CELL_RF_PDP_IPV4V6.into()),
        ("OB_CELL_RF_FLAG_NR_SA", OB_CELL_RF_FLAG_NR_SA.into()),
        ("OB_CELL_RF_FLAG_NR_NSA", OB_CELL_RF_FLAG_NR_NSA.into()),
        ("OB_CELL_RF_FLAG_IMS_REGISTERED", OB_CELL_RF_FLAG_IMS_REGISTERED.into()),
        ("OB_CELL_RF_FLAG_CA_ACTIVE", OB_CELL_RF_FLAG_CA_ACTIVE.into()),
        ("OB_CELL_RF_FLAG_ROAMING", OB_CELL_RF_FLAG_ROAMING.into()),
        ("OB_CELL_APN_MAX", OB_CELL_APN_MAX as i64),
        ("OB_CELL_RAT_LABEL_MAX", OB_CELL_RAT_LABEL_MAX as i64),
        ("OB_CELL_MAX_SLOTS", OB_CELL_MAX_SLOTS as i64),
        ("OB_CELL_MGR_PROTO_VERSION", OB_CELL_MGR_PROTO_VERSION.into()),
        ("OB_CELL_PDP_IP", OB_CELL_PDP_IP.into()),
        ("OB_CELL_PDP_IPV6", OB_CELL_PDP_IPV6.into()),
        ("OB_CELL_PDP_IPV4V6", OB_CELL_PDP_IPV4V6.into()),
        ("OB_CELL_SLOT_FLAG_PRESENT", OB_CELL_SLOT_FLAG_PRESENT.into()),
        ("OB_CELL_SLOT_FLAG_READY", OB_CELL_SLOT_FLAG_READY.into()),
        ("OB_CELL_SLOT_FLAG_ESIM", OB_CELL_SLOT_FLAG_ESIM.into()),
        ("OB_CELL_SLOT_FLAG_ACTIVE_DATA", OB_CELL_SLOT_FLAG_ACTIVE_DATA.into()),
        ("OB_CELL_SLOT_FLAG_ACTIVE_VOICE", OB_CELL_SLOT_FLAG_ACTIVE_VOICE.into()),
        ("OB_CELL_SLOT_FLAG_ROAMING", OB_CELL_SLOT_FLAG_ROAMING.into()),
        ("OB_CELL_SLOT_FLAG_IMS_REG", OB_CELL_SLOT_FLAG_IMS_REG.into()),
        ("OB_CELL_SLOT_FLAG_DISABLED", OB_CELL_SLOT_FLAG_DISABLED.into()),
        ("OB_CELL_MGR_FLAG_DATA_ROAMING", OB_CELL_MGR_FLAG_DATA_ROAMING.into()),
        ("OB_CELL_MGR_FLAG_CUSTOM_APN", OB_CELL_MGR_FLAG_CUSTOM_APN.into()),
        ("OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG", OB_CELL_MGR_FLAG_DUAL_SIM_CONFIG.into()),
        ("OB_CELL_MGR_FLAG_VOLTE_ENABLED", OB_CELL_MGR_FLAG_VOLTE_ENABLED.into()),
        ("OB_CELL_ADDR_MAX", OB_CELL_ADDR_MAX as i64),
        ("OB_CELL_SMS_BODY_MAX", OB_CELL_SMS_BODY_MAX as i64),
        ("OB_CELL_SMS_FLAG_PREFER_IMS", OB_CELL_SMS_FLAG_PREFER_IMS.into()),
        ("OB_CELL_SMS_TRANSPORT_NONE", OB_CELL_SMS_TRANSPORT_NONE.into()),
        ("OB_CELL_SMS_TRANSPORT_NAS", OB_CELL_SMS_TRANSPORT_NAS.into()),
        ("OB_CELL_SMS_TRANSPORT_IMS", OB_CELL_SMS_TRANSPORT_IMS.into()),
        ("OB_CELL_SMS_ACK_CAUSE_OK", OB_CELL_SMS_ACK_CAUSE_OK.into()),
        ("OB_CELL_SMS_ACK_CAUSE_MEM_FULL", OB_CELL_SMS_ACK_CAUSE_MEM_FULL.into()),
        ("OB_CELL_SMS_ACK_CAUSE_UNSPEC", OB_CELL_SMS_ACK_CAUSE_UNSPEC.into()),
        ("OB_CELL_IPC_MAX_PAYLOAD", OB_CELL_IPC_MAX_PAYLOAD as i64),
        ("OB_CELL_FLAG_SIM_PRESENT", OB_CELL_FLAG_SIM_PRESENT.into()),
        ("OB_CELL_FLAG_SIM_READY", OB_CELL_FLAG_SIM_READY.into()),
        ("OB_CELL_FLAG_ESIM", OB_CELL_FLAG_ESIM.into()),
        ("OB_CELL_FLAG_ROAMING", OB_CELL_FLAG_ROAMING.into()),
        ("OB_CELL_FLAG_DATA_CONNECTED", OB_CELL_FLAG_DATA_CONNECTED.into()),
        ("OB_CELL_FLAG_RADIO_ON", OB_CELL_FLAG_RADIO_ON.into()),
        ("OB_CELL_FLAG_DUAL_SIM", OB_CELL_FLAG_DUAL_SIM.into()),
        ("OB_CELL_FLAG_XLAT464", OB_CELL_FLAG_XLAT464.into()),
        ("OB_CELL_FLAG_DATA_ENABLED", OB_CELL_FLAG_DATA_ENABLED.into()),
        ("OB_CELL_SIM_ABSENT", OB_CELL_SIM_ABSENT.into()), ("OB_CELL_SIM_NOT_READY", OB_CELL_SIM_NOT_READY.into()),
        ("OB_CELL_SIM_PIN_LOCKED", OB_CELL_SIM_PIN_LOCKED.into()), ("OB_CELL_SIM_PUK_LOCKED", OB_CELL_SIM_PUK_LOCKED.into()),
        ("OB_CELL_SIM_READY", OB_CELL_SIM_READY.into()), ("OB_CELL_SIM_ERROR", OB_CELL_SIM_ERROR.into()),
        ("OB_CELL_REG_NOT_REG", OB_CELL_REG_NOT_REG.into()), ("OB_CELL_REG_HOME", OB_CELL_REG_HOME.into()),
        ("OB_CELL_REG_SEARCHING", OB_CELL_REG_SEARCHING.into()), ("OB_CELL_REG_DENIED", OB_CELL_REG_DENIED.into()),
        ("OB_CELL_REG_ROAMING", OB_CELL_REG_ROAMING.into()), ("OB_CELL_REG_EMERGENCY", OB_CELL_REG_EMERGENCY.into()),
        ("OB_CELL_RAT_NONE", OB_CELL_RAT_NONE.into()), ("OB_CELL_RAT_GSM", OB_CELL_RAT_GSM.into()),
        ("OB_CELL_RAT_EDGE", OB_CELL_RAT_EDGE.into()), ("OB_CELL_RAT_3G", OB_CELL_RAT_3G.into()),
        ("OB_CELL_RAT_LTE", OB_CELL_RAT_LTE.into()), ("OB_CELL_RAT_LTE_CA", OB_CELL_RAT_LTE_CA.into()),
        ("OB_CELL_RAT_5G_NR", OB_CELL_RAT_5G_NR.into()), ("OB_CELL_RAT_IWLAN", OB_CELL_RAT_IWLAN.into()),
    ];
    check_values(&h, &["OB_CELL_"], values);
    assert_eq!(h.value("ONEIOS_CH_CELL"), i64::from(ONEIOS_CH_CELL));
    assert_eq!(OB_CELL_SIGNAL_UNKNOWN, -32768);
    assert_eq!(ObCellStateV1::SIZE, 52);
    assert_eq!(ObCellState::SIZE, 84);
    assert_eq!(ObCellSetData::SIZE, 8);
    assert_eq!(ObCellSmsTx::SIZE, 1676);
    assert_eq!(ObCellSmsTxResult::SIZE, 16);
    assert_eq!(ObCellSmsRx::SIZE, 1688);
    assert_eq!(ObCellSmsRxAck::SIZE, 8);
    assert_eq!(ObCellVoiceCmd::SIZE, 76);
    assert_eq!(ObCellVoiceEvent::SIZE, 80);
    assert_eq!(ObCellVoiceImsStatus::SIZE, 80);
    assert_eq!(ObCellIpcFrame::SIZE, 2056);
    assert_eq!(ObCellPdpConfig::SIZE, 56);
    assert_eq!(ObCellQmuxHdr::SIZE, 4);
    assert_eq!(OB_CELL_QMUX_MAX_PAYLOAD, 2044);
    assert_eq!(ObCellLocalInfo::SIZE, 80);
    assert_eq!(ObCellSetRat::SIZE, 8);
    assert_eq!(OB_CELL_IOC_SET_RAT, 0x8008_4305);
    #[rustfmt::skip]
    check_struct::<ObCellStateV1>(&h, "ob_cell_state_v1", &[
        "version", "flags", "active_slot", "slot_count", "sim_state", "reg_state",
        "rat", "bars", "signal_dbm", "seq", "operator_name",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellState>(&h, "ob_cell_state", &[
        "version", "flags", "active_slot", "slot_count", "sim_state", "reg_state",
        "rat", "bars", "signal_dbm", "seq", "operator_name", "baseband_version",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSetData>(&h, "ob_cell_set_data", &[
        "version", "enabled", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSmsTx>(&h, "ob_cell_sms_tx", &[
        "seq", "addr_len", "body_len", "slot", "flags", "reserved", "addr", "body",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSmsTxResult>(&h, "ob_cell_sms_tx_result", &[
        "seq", "error_code", "message_ref", "ok", "transport", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSmsRx>(&h, "ob_cell_sms_rx", &[
        "msg_id", "pad", "timestamp_ms", "addr_len", "body_len", "slot", "flags", "reserved", "addr", "body",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSmsRxAck>(&h, "ob_cell_sms_rx_ack", &[
        "msg_id", "ok", "cause", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellVoiceCmd>(&h, "ob_cell_voice_cmd", &[
        "seq", "call_id", "op", "slot", "flags", "dtmf", "addr",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellVoiceEvent>(&h, "ob_cell_voice_event", &[
        "seq", "call_id", "state", "direction", "transport", "cause", "sip_code", "addr",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellVoiceImsStatus>(&h, "ob_cell_voice_ims_status", &[
        "version", "flags", "reg_sip_code", "reg_state", "slot", "codec", "reserved", "pcscf",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellIpcFrame>(&h, "ob_cell_ipc_frame", &[
        "msg_type", "payload_len", "payload",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellPdpConfig>(&h, "ob_cell_pdp_config", &[
        "version", "seq", "flags", "mtu", "prefix_len", "ipv6_prefix_len",
        "ipv4_be", "gw_ipv4_be", "dns_be", "ipv6", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellQmuxHdr>(&h, "ob_cell_qmux_hdr", &[
        "channel", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellLocalInfo>(&h, "ob_cell_local_info", &[
        "version", "seq", "flags", "tac", "pci", "reserved0",
        "cell_id", "msisdn", "slot_id", "rat_pref", "nr_sa_enabled", "reserved",
    ]);
    #[rustfmt::skip]
    check_struct::<ObCellSetRat>(&h, "ob_cell_set_rat", &[
        "slot_id", "rat_pref", "nr_sa_enabled", "reserved",
    ]);
    let pdp = ObCellPdpConfig {
        version: OB_CELL_PDP_CFG_VERSION,
        seq: 7,
        flags: OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4 | OB_CELL_PDP_FLAG_IPV6,
        mtu: 1430,
        prefix_len: 24,
        ipv6_prefix_len: 64,
        ipv4_be: u32::from_le_bytes([10, 0, 0, 2]),
        gw_ipv4_be: u32::from_le_bytes([10, 0, 0, 1]),
        dns_be: [u32::from_le_bytes([8, 8, 8, 8]), u32::from_le_bytes([1, 1, 1, 1])],
        ipv6: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        reserved: [0, 0],
    };
    let pdp_bytes = pdp.to_bytes();
    assert_eq!(pdp_bytes.len(), OB_CELL_PDP_CONFIG_SIZE);
    assert_eq!(ObCellPdpConfig::parse(&pdp_bytes), Some(pdp));
    let qmux = ObCellQmuxHdr { channel: OB_CELL_QMUX_CH_QMUX1, reserved: [0; 3] };
    assert_eq!(ObCellQmuxHdr::parse(&qmux.to_bytes()), Some(qmux));
    let mut msisdn = [0u8; OB_CELL_LOCAL_MSISDN_MAX];
    msisdn[..12].copy_from_slice(b"+15551234567");
    let local = ObCellLocalInfo {
        version: OB_CELL_LOCAL_INFO_VERSION,
        seq: 3,
        flags: OB_CELL_LOCAL_FLAG_MSISDN | OB_CELL_LOCAL_FLAG_TAC | OB_CELL_LOCAL_FLAG_CELL_ID | OB_CELL_LOCAL_FLAG_PCI,
        tac: 54321,
        pci: 317,
        reserved0: 0,
        cell_id: 987_654_321,
        msisdn,
        slot_id: 1,
        rat_pref: OB_CELL_RAT_PREF_5G_ON,
        nr_sa_enabled: 1,
        reserved: [0; 13],
    };
    let local_bytes = local.to_bytes();
    assert_eq!(local_bytes.len(), OB_CELL_LOCAL_INFO_SIZE);
    assert_eq!(ObCellLocalInfo::parse(&local_bytes), Some(local));
    let local_dbg = format!("{local:?}");
    assert!(local_dbg.contains("has_msisdn: true"), "{local_dbg}");
    assert!(
        !local_dbg.contains("15551234567")
            && !local_dbg.contains("54321")
            && !local_dbg.contains("317")
            && !local_dbg.contains("987654321"),
        "{local_dbg}"
    );
    let rat = ObCellSetRat {
        slot_id: 1,
        rat_pref: OB_CELL_RAT_PREF_LTE,
        nr_sa_enabled: OB_CELL_NR_SA_UNCHANGED,
        reserved: [0; 5],
    };
    assert_eq!(ObCellSetRat::parse(&rat.to_bytes()), Some(rat));
    assert!(is_cell_guest_ipc_kind(OB_CELL_QMUX_TX));
    assert!(is_cell_guest_ipc_kind(OB_CELL_SET_RAT));
    assert!(is_cell_host_ipc_kind(OB_CELL_PDP_CONFIG));
    assert!(is_cell_host_ipc_kind(OB_CELL_QMUX_RX));
    assert!(is_cell_host_ipc_kind(OB_CELL_LOCAL_INFO));
}
