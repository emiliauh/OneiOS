// SPDX-License-Identifier: MIT
//! Comprehensive host tests for Samsung S24 Ultra Android Stable AIDL `IRadio*` v2 wire format,
//! privacy guarantees, callback dispatcher, and state transitions.

use onebridges::hal::aidl::{self, Object, Parcel, Reader};
use onecell::client::{
    RadioClientError, RadioDispatcher, RadioDomain, ResponsePayload, OBJ_CONFIG_IND, OBJ_CONFIG_RESP, OBJ_DATA_IND,
    OBJ_DATA_RESP, OBJ_MODEM_IND, OBJ_MODEM_RESP, OBJ_MSG_IND, OBJ_MSG_RESP, OBJ_NET_IND, OBJ_NET_RESP, OBJ_SIM_IND,
    OBJ_SIM_RESP,
};
use onecell::iradio::*;
use std::sync::Arc;
use std::time::Duration;

fn slot_obj(slot: RadioSlot, base: u64) -> u64 {
    base | ((slot.number() as u64) << 8)
}

#[test]
fn verified_s24u_v2_descriptors_hashes_and_codes() {
    assert_eq!(RADIO_AIDL_VERSION, 2);
    assert_eq!(RADIO_MODEM_HASH, "09927560afccc75a063944fbbab3af48099261ca");
    assert_eq!(RADIO_SIM_HASH, "4f348cc7aca716cc41c09ea95895c4b261231035");
    assert_eq!(RADIO_NETWORK_HASH, "1b6608f238bd0b1c642df315621a7b605eafc883");
    assert_eq!(RADIO_DATA_HASH, "cb458326b02e0e87143f24118543e8cc7d6a9e8e");
    assert_eq!(RADIO_CONFIG_HASH, "0be135cf3de9586d6aab5b8cb6af0ba425431743");
    assert_eq!(RadioSlot::Slot1.instance(RADIO_SIM), "android.hardware.radio.sim.IRadioSim/slot1");
    assert_eq!(RadioSlot::Slot2.instance(RADIO_DATA), "android.hardware.radio.data.IRadioData/slot2");
    assert_eq!(RadioSlot::from_number(1), Some(RadioSlot::Slot1));
    assert_eq!(RadioSlot::from_number(2), Some(RadioSlot::Slot2));
    assert_eq!(RadioSlot::from_number(0), None);
    assert_eq!(RadioSlot::from_number(3), None);
}

#[test]
fn card_status_round_trip_and_privacy_stripping() {
    let fake_iccid = "89012600001234567890";
    let fake_eid = "89049032000001000000000123456789";
    let input = CardStatus {
        card_state: CardState::Present,
        universal_pin_state: PinState::Disabled,
        gsm_umts_app_index: 0,
        cdma_app_index: -1,
        ims_app_index: 1,
        applications: vec![
            AppStatus {
                app_type: AppType::Usim,
                app_state: AppState::Ready,
                perso_substate: 0,
                aid: "A0000000871002".into(),
                pin1_replaced: false,
                pin1: PinState::Disabled,
                pin2: PinState::EnabledNotVerified,
            },
            AppStatus {
                app_type: AppType::Isim,
                app_state: AppState::Ready,
                perso_substate: 0,
                aid: String::new(),
                pin1_replaced: true,
                pin1: PinState::Disabled,
                pin2: PinState::Disabled,
            },
        ],
        has_iccid: true,
        has_eid: true,
        slot_map: SlotPortMapping { physical_slot_id: 1, port_id: 0 },
        supported_mep_mode: 2,
    };
    let mut p = Parcel::new();
    input.encode_for_test(&mut p, fake_iccid, fake_eid);
    p.put_i32(0x1357_2468);
    let mut r = p.reader();
    let decoded = CardStatus::decode(&mut r).unwrap();
    assert_eq!(decoded, input);
    assert_eq!(r.i32(), 0x1357_2468);
    assert!(decoded.has_iccid);
    assert!(decoded.has_eid);
    assert_eq!(decoded.primary_app().unwrap().app_state, AppState::Ready);

    // Privacy check: neither fake ICCID, fake EID, nor SIM AID may exist in debug representation.
    let dbg = format!("{decoded:?}");
    assert!(!dbg.contains(fake_iccid));
    assert!(!dbg.contains(fake_eid));
    assert!(!dbg.contains("A0000000871002"), "{dbg}");
    assert!(dbg.contains("aid_len: 14"), "{dbg}");
    assert!(!dbg.contains(fake_eid));
    assert!(!dbg.contains("890126"));
    assert!(!dbg.contains("890490"));
}

#[test]
fn reg_state_skips_cell_identity_union_variants() {
    // Manually build a RegStateResult parcel with tag=5 (CellIdentityLte) containing sensitive tower IDs.
    let mut p = Parcel::new();
    p.put_parcelable(|p| {
        p.put_i32(RegState::RegHome.to_i32());
        p.put_i32(RadioTech::Nr.to_i32());
        p.put_i32(0); // reasonForDenial
                      // CellIdentity union: non-null (1), tag=5 (CellIdentityLte parcelable)
        p.put_i32(1);
        p.put_i32(5);
        p.put_parcelable(|lte| {
            lte.put_str("310");
            lte.put_str("260");
            lte.put_i32(98765432); // ci (must be skipped!)
            lte.put_i32(421); // pci
            lte.put_i32(55123); // tac
            lte.put_i32(66786); // earfcn
        });
        p.put_str("310260"); // registeredPlmn
                             // AccessTechnologySpecificInfo union: non-null (1), tag=0 (noinit)
        p.put_i32(1);
        p.put_i32(0);
        p.put_i32(1);
    });
    let decoded = RegStateResult::decode(&mut p.reader()).unwrap();
    assert_eq!(decoded.reg_state, RegState::RegHome);
    assert_eq!(decoded.rat, RadioTech::Nr);
    assert_eq!(decoded.registered_plmn, "310260");
    let dbg = format!("{decoded:?}");
    assert!(!dbg.contains("98765432"));
    assert!(!dbg.contains("55123"));

    // Round-trip standard RegStateResult::encode (tag=0 noinit).
    let mut p2 = Parcel::new();
    decoded.encode(&mut p2);
    assert_eq!(RegStateResult::decode(&mut p2.reader()).unwrap(), decoded);
}

#[test]
fn signal_strength_round_trip_and_bars() {
    // 5G NR strong signal (-82 dBm -> 4 bars), LTE secondary (-98 dBm).
    let sig = SignalStrength {
        gsm_rssi: None,
        wcdma_rscp: None,
        lte: LteSignalStrength { rsrp: 98, rsrq: 10, rssnr: 150, ..Default::default() },
        nr: NrSignalStrength { ss_rsrp: 82, ss_rsrq: 8, ss_sinr: 22, ..Default::default() },
    };
    let mut p = Parcel::new();
    sig.encode(&mut p);
    let out = SignalStrength::decode(&mut p.reader()).unwrap();
    assert_eq!(out, sig);
    assert_eq!(out.best_dbm(), Some(-82));
    assert_eq!(out.bars(), 4);

    // LTE-only medium signal (-100 dBm -> 2 bars).
    let lte_only = SignalStrength { lte: LteSignalStrength { rsrp: 100, ..Default::default() }, ..Default::default() };
    assert_eq!(lte_only.best_dbm(), Some(-100));
    assert_eq!(lte_only.bars(), 2);

    // NR CSI-RSRP fallback (-92 dBm -> 3 bars) when SS-RSRP is unavailable, and extended -156..=-30 dBm range.
    let nr_csi = SignalStrength {
        nr: NrSignalStrength { csi_rsrp: -92, ..Default::default() },
        lte: LteSignalStrength { rsrp: 110, ..Default::default() },
        ..Default::default()
    };
    assert_eq!(nr_csi.best_dbm(), Some(-92));
    assert_eq!(nr_csi.bars(), 3);

    let nr_strong =
        SignalStrength { nr: NrSignalStrength { ss_rsrp: -35, ..Default::default() }, ..Default::default() };
    assert_eq!(nr_strong.best_dbm(), Some(-35));
    assert_eq!(nr_strong.bars(), 4);

    // No signal -> 0 bars.
    let none = SignalStrength::default();
    assert_eq!(none.best_dbm(), None);
    assert_eq!(none.bars(), 0);
}

#[test]
fn data_call_setup_result_and_request_parcels() {
    let profile = DataProfileInfo::internet("fast.t-mobile.com");
    let req =
        encode_setup_data_call(42, AccessNetwork::Ngran, &profile, true, DataRequestReason::Normal, &[], &[], 0, true);
    let mut r = req.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!(r.i32(), 42);
    assert_eq!(r.i32(), AccessNetwork::Ngran as i32);
    let parsed_profile = DataProfileInfo::decode(&mut r).unwrap();
    assert_eq!(parsed_profile, profile);
    assert_eq!(r.i32(), 1); // roamingAllowed
    assert_eq!(r.i32(), DataRequestReason::Normal as i32);
    assert_eq!(r.i32(), 0); // addresses[]
    assert_eq!(r.i32(), 0); // dnses[]
    assert_eq!(r.i32(), 0); // pduSessionId
    assert_eq!(r.i32(), 0); // sliceInfo null
    assert_eq!(r.i32(), 1); // matchAllRuleAllowed
    assert!(!r.is_bad());

    let deact = encode_deactivate_data_call(43, 7, DataRequestReason::Shutdown);
    let mut r = deact.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!((r.i32(), r.i32(), r.i32()), (43, 7, DataRequestReason::Shutdown as i32));

    let dc = SetupDataCallResult {
        cause: 0,
        suggested_retry_time: -1,
        cid: 7,
        active: DataCallActive::Active,
        protocol: PdpProtocolType::Ipv4v6,
        ifname: "rmnet_data2".into(),
        addresses: vec![LinkAddress {
            address: "10.120.7.33/30".into(),
            properties: 0,
            deprecation_time: -1,
            expiration_time: -1,
        }],
        dnses: vec!["8.8.8.8".into(), "8.8.4.4".into()],
        gateways: vec!["10.120.7.34".into()],
        pcscf: vec![],
        mtu_v4: 1420,
        mtu_v6: 1420,
    };
    let mut p = Parcel::new();
    SetupDataCallResult::encode_list(&mut p, std::slice::from_ref(&dc));
    let decoded = SetupDataCallResult::decode_list(&mut p.reader()).unwrap();
    assert_eq!(decoded, vec![dc]);
}

#[test]
fn set_response_functions_binds_non_null_callbacks_only() {
    // Clients bind non-null response/indication callbacks on open; on close() they release binder
    // handles directly so Samsung rild cleans up via AIBinder_linkToDeath without null-dereferencing
    // setResponseFunctions(null, null).
    let bind = encode_set_response_functions(RADIO_SIM, Some(OBJ_SIM_RESP), Some(OBJ_SIM_IND));
    assert_eq!(bind.object_offsets().len(), 2);
    let mut r = bind.reader();
    assert!(r.token(RADIO_SIM));
    assert_eq!(r.binder(), Object::Local(OBJ_SIM_RESP));
    assert_eq!(r.binder(), Object::Local(OBJ_SIM_IND));
    assert!(!r.is_bad());
}

#[test]
fn dispatcher_full_lifecycle_state_transitions_and_acks() {
    let slot = RadioSlot::Slot1;
    let disp = RadioDispatcher::new(slot);

    // 1. Standard AIDL meta-calls on callback object (`_NTF`, `GET_VERSION`, `GET_HASH`).
    let (reply, ack) =
        disp.dispatch(slot_obj(slot, OBJ_SIM_RESP), aidl::INTERFACE, &mut Parcel::new().reader()).unwrap();
    assert_eq!(ack, None);
    assert_eq!(reply.reader().string(128).as_deref(), Some(RADIO_SIM_RESPONSE));

    let (reply, _) = disp
        .dispatch(slot_obj(slot, OBJ_SIM_RESP), aidl::GET_VERSION, &mut Parcel::with_token(RADIO_SIM_RESPONSE).reader())
        .unwrap();
    let mut r = reply.reader();
    assert_eq!(r.status(), Ok(()));
    assert_eq!(r.i32(), RADIO_AIDL_VERSION);

    let (reply, _) = disp
        .dispatch(slot_obj(slot, OBJ_DATA_IND), aidl::GET_HASH, &mut Parcel::with_token(RADIO_DATA_INDICATION).reader())
        .unwrap();
    let mut r = reply.reader();
    assert_eq!(r.status(), Ok(()));
    assert_eq!(r.string(64).as_deref(), Some(RADIO_DATA_HASH));

    // 2. Unsolicited modem indications: rilConnected + radioStateChanged(ON) with ACK_EXP.
    let mut p = Parcel::with_token(RADIO_MODEM_INDICATION);
    p.put_i32(RadioIndicationType::UnsolicitedAckExp as i32);
    let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_MODEM_IND), MODEM_IND_RIL_CONNECTED, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Modem));

    let mut p = Parcel::with_token(RADIO_MODEM_INDICATION);
    p.put_i32(RadioIndicationType::Unsolicited as i32);
    p.put_i32(RadioState::On.to_i32());
    let (_, ack) =
        disp.dispatch(slot_obj(slot, OBJ_MODEM_IND), MODEM_IND_RADIO_STATE_CHANGED, &mut p.reader()).unwrap();
    assert_eq!(ack, None);

    // 3. Solicited baseband, card status (eUICC), operator, data reg, signal strength, setupDataCall.
    let mut p = Parcel::with_token(RADIO_MODEM_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 1, error: 0 }.encode(&mut p);
    p.put_str("S928BXXS6EZJ1");
    disp.dispatch(slot_obj(slot, OBJ_MODEM_RESP), MODEM_RESP_GET_BASEBAND_VERSION, &mut p.reader()).unwrap();
    assert_eq!(
        disp.wait_reply(1, Duration::from_millis(50)).unwrap().payload,
        ResponsePayload::BasebandVersion("S928BXXS6EZJ1".into())
    );

    let card = CardStatus {
        card_state: CardState::Present,
        gsm_umts_app_index: 0,
        applications: vec![AppStatus { app_type: AppType::Usim, app_state: AppState::Ready, ..Default::default() }],
        has_iccid: true,
        has_eid: true,
        ..Default::default()
    };
    let mut p = Parcel::with_token(RADIO_SIM_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial: 2, error: 0 }.encode(&mut p);
    card.encode_for_test(&mut p, "8901260000999999999", "89049032000000000000000011111111");
    let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_SIM_RESP), SIM_RESP_GET_ICC_CARD_STATUS, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Sim));
    assert_eq!(disp.wait_reply(2, Duration::from_millis(50)).unwrap().payload, ResponsePayload::CardStatus(card));

    let mut p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 3, error: 0 }.encode(&mut p);
    p.put_str("Example Mobile");
    p.put_str("ExMo");
    p.put_str("310260");
    disp.dispatch(slot_obj(slot, OBJ_NET_RESP), NET_RESP_GET_OPERATOR, &mut p.reader()).unwrap();
    let _ = disp.wait_reply(3, Duration::from_millis(50)).unwrap();

    let reg = RegStateResult {
        reg_state: RegState::RegHome,
        rat: RadioTech::Nr,
        reason_for_denial: 0,
        registered_plmn: "310260".into(),
    };
    let mut p = Parcel::with_token(RADIO_NETWORK_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 4, error: 0 }.encode(&mut p);
    reg.encode(&mut p);
    disp.dispatch(slot_obj(slot, OBJ_NET_RESP), NET_RESP_GET_DATA_REG_STATE, &mut p.reader()).unwrap();
    let _ = disp.wait_reply(4, Duration::from_millis(50)).unwrap();

    let sig = SignalStrength { nr: NrSignalStrength { ss_rsrp: 90, ..Default::default() }, ..Default::default() };
    let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
    p.put_i32(RadioIndicationType::Unsolicited as i32);
    sig.encode(&mut p);
    disp.dispatch(slot_obj(slot, OBJ_NET_IND), NET_IND_CURRENT_SIGNAL_STRENGTH, &mut p.reader()).unwrap();

    let dc = SetupDataCallResult {
        cause: 0,
        suggested_retry_time: -1,
        cid: 1,
        active: DataCallActive::Active,
        protocol: PdpProtocolType::Ipv4v6,
        ifname: "rmnet_data2".into(),
        addresses: vec![LinkAddress { address: "10.120.7.33/30".into(), ..Default::default() }],
        dnses: vec!["8.8.8.8".into()],
        gateways: vec!["10.120.7.34".into()],
        pcscf: vec![],
        mtu_v4: 1420,
        mtu_v6: 1420,
    };
    let mut p = Parcel::with_token(RADIO_DATA_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 5, error: 0 }.encode(&mut p);
    dc.encode(&mut p);
    disp.dispatch(slot_obj(slot, OBJ_DATA_RESP), DATA_RESP_SETUP_DATA_CALL, &mut p.reader()).unwrap();
    let _ = disp.wait_reply(5, Duration::from_millis(50)).unwrap();

    let st = disp.snapshot();
    assert!(st.ril_connected);
    assert_eq!(st.radio_state, RadioState::On);
    let line = st.summary_line();
    assert_eq!(
        line,
        "cell: iradio SIM1: radio on; card present (eUICC), ready; data home, 5G NR (ExMo); \
         signal -90 dBm (3/4 bars); data active cid=1 rmnet_data2 (IPV4V6, 10.120.7.33/30); baseband S928BXXS6EZJ1"
    );
    assert!(!line.contains("890126"));
    assert!(!line.contains("890490"));

    // 4. Unsolicited dataCallListChanged clears calls on deactivation.
    let mut p = Parcel::with_token(RADIO_DATA_INDICATION);
    p.put_i32(RadioIndicationType::Unsolicited as i32);
    SetupDataCallResult::encode_list(&mut p, &[]);
    disp.dispatch(slot_obj(slot, OBJ_DATA_IND), DATA_IND_DATA_CALL_LIST_CHANGED, &mut p.reader()).unwrap();
    assert!(disp.snapshot().data_calls.is_empty());

    // 5. Wrong descriptor token -> BAD_TYPE, unknown object -> UNKNOWN_TRANSACTION.
    assert_eq!(
        disp.dispatch(
            slot_obj(slot, OBJ_SIM_RESP),
            SIM_RESP_GET_ICC_CARD_STATUS,
            &mut Parcel::with_token("wrong.Iface").reader()
        )
        .unwrap_err(),
        aidl::BAD_TYPE
    );
    assert_eq!(disp.dispatch(0xdead_beef, 1, &mut Parcel::new().reader()).unwrap_err(), aidl::UNKNOWN_TRANSACTION);
}

#[test]
fn dispatcher_condvar_wakeup_and_hal_death() {
    let slot = RadioSlot::Slot2;
    let disp = RadioDispatcher::new(slot);
    let bg = Arc::clone(&disp);
    let handle = std::thread::spawn(move || {
        let mut p = Parcel::with_token(RADIO_DATA_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 99, error: 0 }.encode(&mut p);
        bg.dispatch(slot_obj(slot, OBJ_DATA_RESP), DATA_RESP_DEACTIVATE_DATA_CALL, &mut p.reader()).unwrap();
    });
    let reply = disp.wait_reply(99, Duration::from_secs(2)).unwrap();
    assert_eq!(reply.payload, ResponsePayload::Void);
    handle.join().unwrap();

    // Death notification wakes waiters with HalDied.
    disp.on_hal_death();
    assert_eq!(disp.wait_reply(100, Duration::from_secs(1)), Err(RadioClientError::HalDied));
}

#[test]
fn malformed_and_truncated_parcels_are_rejected_safely() {
    let empty: &[u8] = &[];
    assert_eq!(RadioResponseInfo::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
    assert_eq!(CardStatus::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
    assert_eq!(RegStateResult::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
    assert_eq!(SignalStrength::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
    assert_eq!(SetupDataCallResult::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));

    // Huge negative / oversized array count rejected.
    let mut bad = Parcel::new();
    bad.put_i32(10_000);
    assert_eq!(SetupDataCallResult::decode_list(&mut bad.reader()), Err(-libc::EPROTO));
    assert_eq!(GsmSmsMessage::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
    assert_eq!(SendSmsResult::decode(&mut Reader::new(empty, &[])), Err(-libc::EPROTO));
}

#[test]
fn verified_s25u_v3_hashes_and_version_classification() {
    assert_eq!(RADIO_AIDL_VERSION_V3, 3);
    assert_eq!(RADIO_MODEM_V3_HASH, "8586a5528f0085c15cff4b6628f1b8153aca29ad");
    assert_eq!(RADIO_SIM_V3_HASH, "ea7be3035be8d4869237a6478d2e0bb0efcc1e87");
    assert_eq!(RADIO_NETWORK_V3_HASH, "c45c122528c07c449ea08f6eacaace17bb7abc38");
    assert_eq!(RADIO_DATA_V3_HASH, "cd8913a3f9d39f1cc0a5fcf9e90257be94ec38df");
    assert_eq!(RADIO_MESSAGING_HASH, "50aefda34c9dd40090c8d5925e71d5b84530c3d0");
    assert_eq!(RADIO_MESSAGING_V3_HASH, "30b0bc0e84679bc3b5ccb3a52da34c47cda6b7eb");
    assert_eq!(RADIO_CONFIG_V3_HASH, "1e3dcfffc1e90fc886cf5a22ecaa94601b115710");

    for (desc, v2_hash, v3_hash) in [
        (RADIO_MODEM, RADIO_MODEM_HASH, RADIO_MODEM_V3_HASH),
        (RADIO_SIM, RADIO_SIM_HASH, RADIO_SIM_V3_HASH),
        (RADIO_NETWORK, RADIO_NETWORK_HASH, RADIO_NETWORK_V3_HASH),
        (RADIO_DATA, RADIO_DATA_HASH, RADIO_DATA_V3_HASH),
        (RADIO_MESSAGING, RADIO_MESSAGING_HASH, RADIO_MESSAGING_V3_HASH),
        (RADIO_CONFIG, RADIO_CONFIG_HASH, RADIO_CONFIG_V3_HASH),
    ] {
        assert_eq!(classify_service_version(desc, 2, v2_hash), RadioVersionMatch::V2S24U);
        assert_eq!(classify_service_version(desc, 3, v3_hash), RadioVersionMatch::V3S25U);
        assert_eq!(classify_service_version(desc, 3, v2_hash), RadioVersionMatch::Other);
    }
    assert_eq!(RadioVersionMatch::V2S24U.label(), "S24U v2 match");
    assert_eq!(RadioVersionMatch::V3S25U.label(), "S25U v3 match");
    assert_eq!(callback_version_and_hash(RADIO_MESSAGING_RESPONSE, 3), (3, RADIO_MESSAGING_V3_HASH));
    assert_eq!(callback_version_and_hash(RADIO_MESSAGING_RESPONSE, 2), (2, RADIO_MESSAGING_HASH));

    // DataProfileInfo::internet defaults infrastructure_bitmap to INFRASTRUCTURE_CELLULAR (1),
    // v3 preserves custom infrastructure_bitmap (e.g. 3), and decode skips TrafficDescriptor cleanly.
    let mut profile = DataProfileInfo::internet("fast.t-mobile.com");
    assert_eq!(profile.infrastructure_bitmap, INFRASTRUCTURE_CELLULAR);
    let mut p3 = Parcel::new();
    profile.encode_for_version(&mut p3, 3);
    assert_eq!(DataProfileInfo::decode(&mut p3.reader()).unwrap(), profile);

    profile.infrastructure_bitmap = INFRASTRUCTURE_CELLULAR | INFRASTRUCTURE_SATELLITE;
    let mut p3_sat = Parcel::new();
    profile.encode_for_version(&mut p3_sat, 3);
    let decoded_sat = DataProfileInfo::decode(&mut p3_sat.reader()).unwrap();
    assert_eq!(decoded_sat.infrastructure_bitmap, 3);
}

#[test]
fn iradio_data_prep_and_config_parcels_and_responses() {
    assert_eq!(DATA_SET_DATA_ALLOWED, 8);
    assert_eq!(DATA_SET_DATA_PROFILE, 9);
    assert_eq!(DATA_SET_INITIAL_ATTACH_APN, 11);
    assert_eq!(DATA_RESP_SET_DATA_ALLOWED, 8);
    assert_eq!(DATA_RESP_SET_DATA_PROFILE, 9);
    assert_eq!(DATA_RESP_SET_INITIAL_ATTACH_APN, 11);
    assert_eq!(CONFIG_SET_PREFERRED_DATA_MODEM, 6);
    assert_eq!((RadioSlot::Slot1.index(), RadioSlot::Slot2.index()), (0, 1));

    // setDataAllowed(serial, allow)
    let p_allow = encode_set_data_allowed(10, true);
    let mut r = p_allow.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!((r.i32(), r.i32()), (10, 1));
    assert!(!r.is_bad());

    // setDataProfile(serial, DataProfileInfo[]) at v3
    let mut prof = DataProfileInfo::internet("nrphone");
    prof.infrastructure_bitmap = 3;
    let p_prof = encode_set_data_profile_for_version(11, std::slice::from_ref(&prof), RADIO_AIDL_VERSION_V3);
    let mut r = p_prof.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!(r.i32(), 11);
    assert_eq!(r.i32(), 1);
    assert_eq!(DataProfileInfo::decode(&mut r).unwrap(), prof);

    // setInitialAttachApn(serial, Some(profile)) & None (null parcelable)
    let p_ia = encode_set_initial_attach_apn_for_version(12, Some(&prof), RADIO_AIDL_VERSION_V3);
    let mut r = p_ia.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!(r.i32(), 12);
    assert_eq!(DataProfileInfo::decode(&mut r).unwrap(), prof);

    let p_ia_null = encode_set_initial_attach_apn_for_version(13, None, RADIO_AIDL_VERSION_V3);
    let mut r = p_ia_null.reader();
    assert!(r.token(RADIO_DATA));
    assert_eq!((r.i32(), r.i32()), (13, 0));

    // IRadioConfig.setPreferredDataModem(serial, byte modemId)
    let p_cfg = encode_set_preferred_data_modem(14, RadioSlot::Slot2.index());
    let mut r = p_cfg.reader();
    assert!(r.token(RADIO_CONFIG));
    assert_eq!((r.i32(), r.i32()), (14, 1));

    // Dispatcher handles setDataAllowedResponse, setDataProfileResponse, setInitialAttachApnResponse.
    let slot = RadioSlot::Slot2;
    let disp = RadioDispatcher::new_with_version(slot, 3);
    for (serial, code) in
        [(201, DATA_RESP_SET_DATA_ALLOWED), (202, DATA_RESP_SET_DATA_PROFILE), (203, DATA_RESP_SET_INITIAL_ATTACH_APN)]
    {
        let mut resp = Parcel::with_token(RADIO_DATA_RESPONSE);
        RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial, error: 0 }.encode(&mut resp);
        let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_DATA_RESP), code, &mut resp.reader()).unwrap();
        assert_eq!(ack, Some(RadioDomain::Data));
        assert_eq!(disp.wait_reply(serial, Duration::from_millis(50)).unwrap().payload, ResponsePayload::Void);
    }
}

#[test]
fn dispatcher_v3_callbacks_and_ignored_v3_indications() {
    let slot = RadioSlot::Slot2;
    let disp = RadioDispatcher::new_with_version(slot, 3);

    let (reply, _) = disp
        .dispatch(
            slot_obj(slot, OBJ_DATA_RESP),
            aidl::GET_VERSION,
            &mut Parcel::with_token(RADIO_DATA_RESPONSE).reader(),
        )
        .unwrap();
    let mut r = reply.reader();
    assert_eq!(r.status(), Ok(()));
    assert_eq!(r.i32(), 3);

    let (reply, _) = disp
        .dispatch(
            slot_obj(slot, OBJ_MSG_IND),
            aidl::GET_HASH,
            &mut Parcel::with_token(RADIO_MESSAGING_INDICATION).reader(),
        )
        .unwrap();
    let mut r = reply.reader();
    assert_eq!(r.status(), Ok(()));
    assert_eq!(r.string(64).as_deref(), Some(RADIO_MESSAGING_V3_HASH));

    // v3-only indications with sensitive IMEI/cell data are ignored safely while still honouring ACK_EXP.
    let mut p = Parcel::with_token(RADIO_MODEM_INDICATION);
    p.put_i32(RadioIndicationType::UnsolicitedAckExp as i32);
    p.put_str("359999000012345"); // fake IMEI payload
    let (_, ack) =
        disp.dispatch(slot_obj(slot, OBJ_MODEM_IND), MODEM_IND_ON_IMEI_MAPPING_CHANGED, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Modem));

    let mut p = Parcel::with_token(RADIO_NETWORK_INDICATION);
    p.put_i32(RadioIndicationType::UnsolicitedAckExp as i32);
    let (_, ack) =
        disp.dispatch(slot_obj(slot, OBJ_NET_IND), NET_IND_CELLULAR_IDENTIFIER_DISCLOSED, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Network));

    let dbg = format!("{:?}", disp.snapshot());
    assert!(!dbg.contains("359999000012345"));
}

#[test]
fn messaging_wire_parcels_privacy_and_dispatcher() {
    assert_eq!(MSG_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS, 3);
    assert_eq!(MSG_RESPONSE_ACK, 10);
    assert_eq!(MSG_SEND_SMS, 14);
    assert_eq!(MSG_SET_RESPONSE_FUNCTIONS, 20);
    assert_eq!(MSG_RESP_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS, 3);
    assert_eq!(MSG_RESP_ACK_REQUEST, 4);
    assert_eq!(MSG_RESP_SEND_SMS, 15);
    assert_eq!(MSG_IND_NEW_SMS, 4);

    // setResponseFunctions binds non-null callbacks on IRadioMessaging (close releases handle directly).
    let bind = encode_set_response_functions(RADIO_MESSAGING, Some(OBJ_MSG_RESP), Some(OBJ_MSG_IND));
    assert_eq!(bind.object_offsets().len(), 2);
    let mut r = bind.reader();
    assert!(r.token(RADIO_MESSAGING));
    assert_eq!(r.binder(), Object::Local(OBJ_MSG_RESP));
    assert_eq!(r.binder(), Object::Local(OBJ_MSG_IND));

    // sendSms parcel encoding + redacted Debug.
    let msg = GsmSmsMessage { smsc_pdu: "07915155551234F0".into(), pdu: "01000B915155559876F0000005C8329BFD06".into() };
    let msg_dbg = format!("{msg:?}");
    assert!(!msg_dbg.contains("515555"));
    assert!(!msg_dbg.contains("C8329BFD06"));
    let send_p = encode_send_sms(77, &msg);
    let mut r = send_p.reader();
    assert!(r.token(RADIO_MESSAGING));
    assert_eq!(r.i32(), 77);
    assert_eq!(GsmSmsMessage::decode(&mut r).unwrap(), msg);

    // acknowledgeLastIncomingGsmSms parcel encoding.
    let ack_p = encode_acknowledge_last_incoming_gsm_sms(78, false, SmsAcknowledgeFailCause::MemoryCapacityExceeded);
    let mut r = ack_p.reader();
    assert!(r.token(RADIO_MESSAGING));
    assert_eq!(r.i32(), 78);
    assert_eq!(r.i32(), 0);
    assert_eq!(r.i32(), SmsAcknowledgeFailCause::MemoryCapacityExceeded as i32);

    // SendSmsResult strips raw ackPDU into has_ack_pdu.
    let expected = SendSmsResult { message_ref: 42, has_ack_pdu: true, error_code: 0 };
    let mut res_p = Parcel::new();
    expected.encode_for_test(&mut res_p, "000102SECRET_ACK");
    let decoded = SendSmsResult::decode(&mut res_p.reader()).unwrap();
    assert_eq!(decoded, expected);
    assert!(!format!("{decoded:?}").contains("SECRET_ACK"));

    // Dispatcher handles newSms (GSM 03.40 SMS-DELIVER) without retaining SMSC or sender digits, plus ACK_EXP.
    let slot = RadioSlot::Slot2;
    let disp = RadioDispatcher::new_with_version(slot, 3);
    // SMSC (7 bytes: 07 91 51 55 55 12 34 F0), SMS-DELIVER (0x04), TP-OA len 11 digits (0x0B, TOA 0x91, 6 bytes),
    // TP-PID (0x00), TP-DCS (0x00 -> GSM 7-bit), TP-SCTS (7 bytes), TP-UDL (5 septets), 5 bytes payload.
    let deliver_pdu: Vec<u8> = vec![
        0x07, 0x91, 0x51, 0x55, 0x55, 0x12, 0x34, 0xf0, // SMSC
        0x04, // TP-MTI=0 (SMS-DELIVER)
        0x0b, 0x91, 0x51, 0x55, 0x55, 0x98, 0x76, 0xf0, // TP-OA (+15555589670)
        0x00, // TP-PID
        0x00, // TP-DCS (7-bit)
        0x62, 0x21, 0x60, 0x12, 0x00, 0x00, 0x00, // TP-SCTS
        0x05, // TP-UDL = 5
        0xc8, 0x32, 0x9b, 0xfd, 0x06, // "Hello"
    ];
    let mut p = Parcel::with_token(RADIO_MESSAGING_INDICATION);
    p.put_i32(RadioIndicationType::UnsolicitedAckExp as i32);
    p.put_bytes(&deliver_pdu);
    let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_MSG_IND), MSG_IND_NEW_SMS, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Messaging));

    let st = disp.snapshot();
    assert_eq!(st.incoming_sms_count, 1);
    assert_eq!(
        st.last_sms,
        Some(NewSmsSummary { pdu_len: deliver_pdu.len(), valid_tpdu: true, mti: 0, dcs_alphabet: 0, user_data_len: 5 })
    );
    let st_dbg = format!("{st:?} {}", st.summary_line());
    assert!(!st_dbg.contains("515555"));
    assert!(!st_dbg.contains("c832"));
    assert!(st.summary_line().contains("; sms 1 received"));

    // Solicited sendSmsResponse + acknowledgeLastIncomingGsmSmsResponse wake wait_reply cleanly.
    let mut p = Parcel::with_token(RADIO_MESSAGING_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial: 81, error: 0 }.encode(&mut p);
    expected.encode_for_test(&mut p, "00AA");
    let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_MSG_RESP), MSG_RESP_SEND_SMS, &mut p.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Messaging));
    assert_eq!(disp.wait_reply(81, Duration::from_millis(50)).unwrap().payload, ResponsePayload::SendSms(expected));

    let mut p = Parcel::with_token(RADIO_MESSAGING_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 82, error: 0 }.encode(&mut p);
    disp.dispatch(slot_obj(slot, OBJ_MSG_RESP), MSG_RESP_ACKNOWLEDGE_LAST_INCOMING_GSM_SMS, &mut p.reader()).unwrap();
    assert_eq!(disp.wait_reply(82, Duration::from_millis(50)).unwrap().payload, ResponsePayload::Void);
}

#[test]
fn setup_data_call_ipv4_mtu_dns_and_access_network_helpers() {
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Nr), AccessNetwork::Ngran);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::LteCa), AccessNetwork::Eutran);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Lte), AccessNetwork::Eutran);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Umts), AccessNetwork::Utran);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Edge), AccessNetwork::Geran);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Iwlan), AccessNetwork::Iwlan);
    assert_eq!(AccessNetwork::from_radio_tech(RadioTech::Unknown), AccessNetwork::Unknown);

    let dc = SetupDataCallResult {
        cause: 0,
        cid: 1,
        active: DataCallActive::Active,
        protocol: PdpProtocolType::Ipv4v6,
        ifname: "rmnet_data7".into(),
        addresses: vec![
            LinkAddress { address: "2607:fc20:f22d:421::1/64".into(), ..Default::default() },
            LinkAddress { address: "127.0.0.1/8".into(), ..Default::default() },
            LinkAddress { address: "192.0.0.8".into(), ..Default::default() },
        ],
        dnses: vec![
            "fd00:976a::9".into(),
            "127.0.0.53".into(),
            "10.177.0.34".into(),
            "10.177.0.34".into(),
            "10.177.0.210/32".into(),
        ],
        gateways: vec!["fe80::a".into(), "192.0.0.7".into()],
        mtu_v4: 1436,
        mtu_v6: 1436,
        ..Default::default()
    };
    assert_eq!(dc.ipv4_addr_cidr().as_deref(), Some("192.0.0.8/32"));
    assert_eq!(dc.ipv4_gateway(), Some(std::net::Ipv4Addr::new(192, 0, 0, 7)));
    assert_eq!(dc.ipv4_dns(), vec![[10, 177, 0, 34], [10, 177, 0, 210]]);
    assert_eq!(dc.effective_mtu_v4(), Some(1436));

    let v6_only = SetupDataCallResult {
        addresses: vec![LinkAddress { address: "2607:fc20:f22d:421::1/64".into(), ..Default::default() }],
        gateways: vec!["fe80::a".into()],
        mtu_v4: 0,
        ..Default::default()
    };
    assert_eq!(v6_only.ipv4_addr_cidr(), None);
    assert_eq!(v6_only.ipv4_gateway(), None);
    assert!(v6_only.ipv4_dns().is_empty());
    assert_eq!(v6_only.effective_mtu_v4(), None);
    assert_eq!(v6_only.ipv6_addr_cidr().as_deref(), Some("2607:fc20:f22d:421::1/64"));
    assert_eq!(v6_only.ipv6_gateway(), Some("fe80::a".parse().unwrap()));
    assert!(v6_only.has_any_ip());
    assert!(DataCallActive::Dormant.is_up());
    assert!(DataCallActive::Active.is_up());
    assert!(!DataCallActive::Inactive.is_up());
}

#[test]
fn get_imsi_for_app_prefix_zeroizes_and_iradio_config_dispatches() {
    // 1. Parcel encoding for getImsiForApp(serial, aid).
    let req = encode_get_imsi_for_app(55, "A0000000871002");
    let mut r = req.reader();
    assert!(r.token(RADIO_SIM));
    assert_eq!(r.i32(), 55);
    assert_eq!(r.string(64).as_deref(), Some("A0000000871002"));

    // 2. extract_imsi_prefix_and_zeroize wipes full raw IMSI immediately.
    let mut raw = String::from("310280987654321");
    let prefix = extract_imsi_prefix_and_zeroize(&mut raw);
    assert_eq!(prefix.as_deref(), Some("310280"));
    assert!(raw.is_empty());

    // 3. Dispatcher decodes getImsiForAppResponse, redacts Debug, and handles ACK_EXP.
    let slot = RadioSlot::Slot1;
    let disp = RadioDispatcher::new_with_version(slot, 3);
    let mut resp = Parcel::with_token(RADIO_SIM_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::SolicitedAckExp, serial: 56, error: 0 }.encode(&mut resp);
    resp.put_str("310280112233445");
    let (_, ack) = disp.dispatch(slot_obj(slot, OBJ_SIM_RESP), SIM_RESP_GET_IMSI_FOR_APP, &mut resp.reader()).unwrap();
    assert_eq!(ack, Some(RadioDomain::Sim));
    let reply = disp.wait_reply(56, Duration::from_millis(50)).unwrap();
    assert_eq!(reply.payload, ResponsePayload::ImsiPrefix(Some("310280".to_owned())));
    let dbg = format!("{reply:?}");
    assert!(!dbg.contains("310280") && !dbg.contains("112233445"), "{dbg}");

    // 4. IRadioConfigResponse & IRadioConfigIndication dispatch without ack domain.
    let mut cfg_resp = Parcel::with_token(RADIO_CONFIG_RESPONSE);
    RadioResponseInfo { response_type: RadioResponseType::Solicited, serial: 57, error: 0 }.encode(&mut cfg_resp);
    let (_, cfg_ack) = disp
        .dispatch(slot_obj(slot, OBJ_CONFIG_RESP), CONFIG_RESP_SET_PREFERRED_DATA_MODEM, &mut cfg_resp.reader())
        .unwrap();
    assert_eq!(cfg_ack, None);
    assert_eq!(disp.wait_reply(57, Duration::from_millis(50)).unwrap().payload, ResponsePayload::Void);

    let mut cfg_ind = Parcel::with_token(RADIO_CONFIG_INDICATION);
    cfg_ind.put_i32(RadioIndicationType::Unsolicited as i32);
    let (_, ind_ack) = disp
        .dispatch(slot_obj(slot, OBJ_CONFIG_IND), CONFIG_IND_SIM_SLOTS_STATUS_CHANGED, &mut cfg_ind.reader())
        .unwrap();
    assert_eq!(ind_ack, None);
}
