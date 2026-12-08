// SPDX-License-Identifier: MIT
use crate::ignss::{
    channel_listener, classify_version, dispatch_death_event, handle_callback, handle_callback_with_listener,
    summarize_nmea, CallbackState, ElapsedRealtime, EventListenerSlot, ExtensionProbe, GnssEvent, GnssLocation,
    GnssSession, GnssTransport, PositionModeOptions, VersionCompat, CALLBACK_COOKIE, CALLBACK_DESCRIPTOR, CB_LOCATION,
    CB_NMEA, CB_SET_CAPABILITIES, CB_SET_SIGNAL_TYPE_CAPABILITIES, CB_SET_SYSTEM_INFO, CB_STATUS, CB_SV_STATUS,
    DESCRIPTOR, ELAPSED_HAS_TIMESTAMP_NS, ELAPSED_HAS_TIME_UNCERTAINTY_NS, GNSS_DEATH_COOKIE, HASH_V1, HASH_V2,
    HASH_V3, HASH_V4, HAS_ALTITUDE, HAS_BEARING, HAS_BEARING_ACCURACY, HAS_HORIZONTAL_ACCURACY, HAS_LAT_LONG,
    HAS_SPEED, HAS_SPEED_ACCURACY, HAS_VERTICAL_ACCURACY, POS_MODE_MS_BASED, RECURRENCE_PERIODIC, TX_CLOSE,
    TX_GET_EXTENSION_GNSS_CONFIGURATION, TX_GET_EXTENSION_PSDS, TX_SET_POSITION_MODE, TX_START, TX_STOP,
};
use crate::wire::{self, WireParcel, WireReader};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

struct MockGnss {
    version: i32,
    hash: String,
    calls: Mutex<Vec<(u32, Vec<u8>)>>,
    cb: Arc<Mutex<CallbackState>>,
}

impl MockGnss {
    fn new(version: i32, hash: &str) -> Self {
        Self {
            version,
            hash: hash.to_owned(),
            calls: Mutex::new(Vec::new()),
            cb: Arc::new(Mutex::new(CallbackState::default())),
        }
    }
}

impl GnssTransport for MockGnss {
    fn descriptor(&self) -> &str {
        DESCRIPTOR
    }
    fn version(&self) -> i32 {
        self.version
    }
    fn hash(&self) -> &str {
        &self.hash
    }
    fn call_void_wire(&self, code: u32, payload: &WireParcel) -> Result<(), i32> {
        self.calls.lock().unwrap().push((code, payload.bytes().to_vec()));
        Ok(())
    }
    fn set_callback(&self) -> Result<(), i32> {
        self.calls.lock().unwrap().push((crate::ignss::TX_SET_CALLBACK, Vec::new()));
        Ok(())
    }
    fn probe_extension(&self, ordinal: u32, name: &str) -> Result<Option<ExtensionProbe>, i32> {
        if ordinal == TX_GET_EXTENSION_PSDS || ordinal == TX_GET_EXTENSION_GNSS_CONFIGURATION {
            Ok(Some(ExtensionProbe {
                ordinal,
                name: name.to_owned(),
                descriptor: format!("android.hardware.gnss.{name}"),
                version: 2,
                hash: "deadbeef".to_owned(),
            }))
        } else {
            Ok(None)
        }
    }
    fn callback_state(&self) -> Arc<Mutex<CallbackState>> {
        Arc::clone(&self.cb)
    }
}

#[test]
fn version_and_hash_classification_covers_v1_to_v4() {
    assert_eq!(classify_version(1, HASH_V1), VersionCompat::V1Subset);
    assert_eq!(classify_version(2, HASH_V2), VersionCompat::V2To4Exact { version: 2, hash_matched: true });
    assert_eq!(classify_version(3, HASH_V3), VersionCompat::V2To4Exact { version: 3, hash_matched: true });
    assert_eq!(classify_version(4, HASH_V4), VersionCompat::V2To4Exact { version: 4, hash_matched: true });
    assert_eq!(classify_version(4, "badhash"), VersionCompat::V2To4Exact { version: 4, hash_matched: false });
    assert_eq!(classify_version(5, "future"), VersionCompat::NewerCompatible { version: 5 });
}

#[test]
fn gnss_location_roundtrip_and_privacy_redaction() {
    let sample = GnssLocation {
        flags: HAS_LAT_LONG
            | HAS_ALTITUDE
            | HAS_SPEED
            | HAS_BEARING
            | HAS_HORIZONTAL_ACCURACY
            | HAS_VERTICAL_ACCURACY
            | HAS_SPEED_ACCURACY
            | HAS_BEARING_ACCURACY,
        latitude_deg: 37.334_606,
        longitude_deg: -122.009_102,
        altitude_m: 18.5,
        speed_mps: 1.25,
        bearing_deg: 90.0,
        h_accuracy_m: 4.5,
        v_accuracy_m: 6.0,
        speed_accuracy_mps: 0.4,
        bearing_accuracy_deg: 5.0,
        timestamp_ms: 1_765_000_000_000,
        elapsed_realtime: ElapsedRealtime {
            flags: ELAPSED_HAS_TIMESTAMP_NS | ELAPSED_HAS_TIME_UNCERTAINTY_NS,
            timestamp_ns: 99_887_766_554,
            time_uncertainty_ns: 1200.0,
        },
    };

    let dbg_str = format!("{sample:?}");
    let sum_str = sample.masked_summary();
    assert!(!dbg_str.contains("37.334") && !dbg_str.contains("-122.009"), "Debug leaked coordinates: {dbg_str}");
    assert!(!sum_str.contains("37.334") && !sum_str.contains("-122.009"), "Summary leaked coordinates: {sum_str}");
    assert!(sum_str.contains("valid_lat_lon=true"));

    let mut p = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    sample.encode(&mut p);

    let mut r = WireReader::new(p.bytes());
    assert!(r.token(CALLBACK_DESCRIPTOR));
    let decoded = GnssLocation::decode(&mut r).expect("decode GnssLocation");
    assert_eq!(decoded, sample);
    assert!(!r.is_bad());
}

#[test]
fn callback_dispatch_and_session_teardown() {
    let state = Arc::new(Mutex::new(CallbackState::default()));

    let mut p_caps = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_caps.put_i32(0x1f);
    let reply =
        handle_callback(&state, CALLBACK_COOKIE, CB_SET_CAPABILITIES, &mut WireReader::new(p_caps.bytes())).unwrap();
    assert!(!reply.is_overflow());

    let mut p_status = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_status.put_i32(3); // ENGINE_ON
    let _ = handle_callback(&state, CALLBACK_COOKIE, CB_STATUS, &mut WireReader::new(p_status.bytes())).unwrap();

    let mut p_sv = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_sv.put_i32(2);
    for (svid, flags) in [(12, 0x05), (24, 0x01)] {
        p_sv.put_parcelable(|p| {
            p.put_i32(svid);
            p.put_i32(1); // GPS
            p.put_f32(35.0);
            p.put_f32(34.0);
            p.put_f32(45.0);
            p.put_f32(180.0);
            p.put_i64(1_575_420_000);
            p.put_i32(flags);
        });
    }
    let _ = handle_callback(&state, CALLBACK_COOKIE, CB_SV_STATUS, &mut WireReader::new(p_sv.bytes())).unwrap();

    let nmea_line = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
    let mut p_nmea = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_nmea.put_i64(1_765_000_001_000);
    p_nmea.put_str(nmea_line);
    let _ = handle_callback(&state, CALLBACK_COOKIE, CB_NMEA, &mut WireReader::new(p_nmea.bytes())).unwrap();

    let mut p_sig = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_sig.put_i32(1);
    p_sig.put_parcelable(|p| {
        p.put_i32(1);
        p.put_f64(1_575_420_000.0);
        p.put_str("C");
    });
    let _ =
        handle_callback(&state, CALLBACK_COOKIE, CB_SET_SIGNAL_TYPE_CAPABILITIES, &mut WireReader::new(p_sig.bytes()))
            .unwrap();

    let mut p_sys = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_sys.put_parcelable(|p| {
        p.put_i32(2025);
        p.put_str("SM8750 GNSS");
    });
    let _ = handle_callback(&state, CALLBACK_COOKIE, CB_SET_SYSTEM_INFO, &mut WireReader::new(p_sys.bytes())).unwrap();

    let mut p_loc = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    let synthetic_loc = GnssLocation {
        flags: HAS_LAT_LONG,
        latitude_deg: 0.0,
        longitude_deg: 0.0,
        timestamp_ms: 42,
        ..Default::default()
    };
    synthetic_loc.encode(&mut p_loc);
    let _ = handle_callback(&state, CALLBACK_COOKIE, CB_LOCATION, &mut WireReader::new(p_loc.bytes())).unwrap();

    let guard = state.lock().unwrap();
    assert_eq!(guard.capabilities, 0x1f);
    assert_eq!(guard.status, 3);
    assert_eq!(guard.sv_count, 2);
    assert_eq!(guard.sv_used_in_fix, 1);
    assert_eq!(guard.signal_types.len(), 1);
    assert_eq!(guard.system_info.as_ref().unwrap().year_of_hw, 2025);
    let nmea_sum = guard.last_nmea.as_ref().unwrap();
    assert_eq!(nmea_sum.sentence_type, "$GPGGA");
    assert!(nmea_sum.checksum_valid);
    assert!(!format!("{nmea_sum:?}").contains("4807.038"));

    let bad_nmea = summarize_nmea(0, "$GPRMC,invalid*00");
    assert!(!bad_nmea.checksum_valid);
    assert_eq!(bad_nmea.sentence_type, "$GPRMC");

    // Verify GET_VERSION standard reply.
    let v_reply = handle_callback(&state, CALLBACK_COOKIE, wire::GET_VERSION, &mut WireReader::new(&[])).unwrap();
    let mut vr = WireReader::new(v_reply.bytes());
    assert!(vr.status().is_ok());
    assert_eq!(vr.i32(), 4);

    // Verify lifecycle + Drop stops & closes cleanly.
    let log = Arc::new(Mutex::new(Vec::new()));
    struct DropSpy(Arc<Mutex<Vec<u32>>>);
    impl GnssTransport for DropSpy {
        fn descriptor(&self) -> &str {
            DESCRIPTOR
        }
        fn version(&self) -> i32 {
            4
        }
        fn hash(&self) -> &str {
            HASH_V4
        }
        fn call_void_wire(&self, code: u32, _payload: &WireParcel) -> Result<(), i32> {
            self.0.lock().unwrap().push(code);
            Ok(())
        }
        fn set_callback(&self) -> Result<(), i32> {
            self.0.lock().unwrap().push(crate::ignss::TX_SET_CALLBACK);
            Ok(())
        }
        fn probe_extension(&self, _o: u32, _n: &str) -> Result<Option<ExtensionProbe>, i32> {
            Ok(None)
        }
        fn callback_state(&self) -> Arc<Mutex<CallbackState>> {
            Arc::new(Mutex::new(CallbackState::default()))
        }
    }
    {
        let mut s = GnssSession::from_transport(DropSpy(Arc::clone(&log)));
        s.set_callback().unwrap();
        s.set_position_mode(&PositionModeOptions {
            mode: POS_MODE_MS_BASED,
            recurrence: RECURRENCE_PERIODIC,
            ..Default::default()
        })
        .unwrap();
        s.start().unwrap();
    }
    assert_eq!(
        *log.lock().unwrap(),
        vec![crate::ignss::TX_SET_CALLBACK, TX_SET_POSITION_MODE, TX_START, TX_STOP, TX_CLOSE]
    );

    // Probe report checks v1 extension filtering vs v4.
    let s1 = GnssSession::from_transport(MockGnss::new(1, HASH_V1));
    assert!(s1.probe_report().extensions.len() == 2);
    let mut s1_mut = s1;
    assert_eq!(s1_mut.start(), Err(-38));
}

#[test]
fn push_listener_fires_outside_locks_with_privacy_and_death_watch() {
    let state = Arc::new(Mutex::new(CallbackState::default()));
    let state_in_cb = Arc::clone(&state);
    let slot: EventListenerSlot = Arc::new(Mutex::new(None));
    let slot_in_cb = Arc::clone(&slot);
    let events: Arc<Mutex<Vec<GnssEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_in_cb = Arc::clone(&events);

    *slot.lock().unwrap() = Some(Arc::new(move |ev: GnssEvent| {
        assert!(state_in_cb.try_lock().is_ok(), "CallbackState mutex must be released before listener fires");
        assert!(slot_in_cb.try_lock().is_ok(), "EventListenerSlot mutex must be released before listener fires");
        let dbg = format!("{ev:?}");
        assert!(!dbg.contains("12.3456"), "GnssEvent Debug leaked latitude: {dbg}");
        assert!(!dbg.contains("-98.7654"), "GnssEvent Debug leaked longitude: {dbg}");
        assert!(!dbg.contains("4807.038"), "GnssEvent Debug leaked raw NMEA: {dbg}");
        events_in_cb.lock().unwrap().push(ev);
    }));

    let mut p_caps = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_caps.put_i32(0x1f);
    let _ = handle_callback_with_listener(
        &state,
        Some(&slot),
        CALLBACK_COOKIE,
        CB_SET_CAPABILITIES,
        &mut WireReader::new(p_caps.bytes()),
    )
    .unwrap();

    let mut p_status = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_status.put_i32(3);
    let _ = handle_callback_with_listener(
        &state,
        Some(&slot),
        CALLBACK_COOKIE,
        CB_STATUS,
        &mut WireReader::new(p_status.bytes()),
    )
    .unwrap();

    let mut p_sv = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_sv.put_i32(2);
    for (svid, flag) in [(11, 1 << 2), (17, 0)] {
        p_sv.put_parcelable(|p| {
            p.put_i32(svid);
            p.put_i32(1);
            p.put_f32(31.0);
            p.put_f32(30.0);
            p.put_f32(45.0);
            p.put_f32(120.0);
            p.put_i64(1_575_420_000);
            p.put_i32(flag);
        });
    }
    let _ = handle_callback_with_listener(
        &state,
        Some(&slot),
        CALLBACK_COOKIE,
        CB_SV_STATUS,
        &mut WireReader::new(p_sv.bytes()),
    )
    .unwrap();

    let mut p_nmea = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    p_nmea.put_i64(1_700_000_000_000);
    p_nmea.put_str("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47");
    let _ = handle_callback_with_listener(
        &state,
        Some(&slot),
        CALLBACK_COOKIE,
        CB_NMEA,
        &mut WireReader::new(p_nmea.bytes()),
    )
    .unwrap();

    let mut p_loc = WireParcel::with_token(CALLBACK_DESCRIPTOR);
    let loc = GnssLocation {
        flags: HAS_LAT_LONG | HAS_ALTITUDE | HAS_HORIZONTAL_ACCURACY,
        latitude_deg: 12.345678,
        longitude_deg: -98.765432,
        altitude_m: 105.0,
        h_accuracy_m: 4.5,
        timestamp_ms: 1_700_000_001_000,
        ..Default::default()
    };
    loc.encode(&mut p_loc);
    let _ = handle_callback_with_listener(
        &state,
        Some(&slot),
        CALLBACK_COOKIE,
        CB_LOCATION,
        &mut WireReader::new(p_loc.bytes()),
    )
    .unwrap();

    let dead = AtomicBool::new(false);
    dispatch_death_event(&slot, Some(&dead), GNSS_DEATH_COOKIE);
    assert!(dead.load(Ordering::Acquire));

    let got = events.lock().unwrap();
    assert_eq!(
        *got,
        vec![
            GnssEvent::Capabilities(0x1f),
            GnssEvent::Status(3),
            GnssEvent::SvStatus { used: 1, total: 2 },
            GnssEvent::Nmea,
            GnssEvent::Location(loc),
            GnssEvent::BinderDied(GNSS_DEATH_COOKIE),
        ]
    );
    assert!(format!("{:?}", got[4]).contains("[REDACTED]"));

    let (ch_cb, ch_rx) = channel_listener();
    let ch_slot: EventListenerSlot = Arc::new(Mutex::new(Some(ch_cb)));
    let _ = handle_callback_with_listener(
        &state,
        Some(&ch_slot),
        CALLBACK_COOKIE,
        CB_STATUS,
        &mut WireReader::new(p_status.bytes()),
    )
    .unwrap();
    assert_eq!(ch_rx.try_recv().unwrap(), GnssEvent::Status(3));
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
fn wire_parcel_matches_hal_aidl_bytes() {
    use onebridges::hal::aidl;

    let mut wp = WireParcel::with_token(DESCRIPTOR);
    wp.put_i32(42);
    wp.put_i64(-99_000_111_222i64);
    wp.put_str("gnss_test");

    let mut ap = aidl::Parcel::with_token(DESCRIPTOR);
    ap.put_i32(42);
    ap.put_i64(-99_000_111_222i64);
    ap.put_str("gnss_test");

    assert_eq!(wp.bytes(), ap.bytes());
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
#[ignore = "runs read-only IGnss probe directly on rooted Android device"]
fn live_phone_ignss_readonly_probe() {
    let report = crate::ignss::probe_readonly(None).expect("IGnss read-only probe");
    println!("{}", crate::ignss::format_probe_report(&report));
    assert_eq!(report.descriptor, DESCRIPTOR);
    assert!(report.version >= 1);
}
