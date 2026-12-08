# Sensors, Brightness & GNSS Bridge (SM8750 / SM-S938U + S24 Ultra)

This document records the host/guest design, Stable AIDL wire formats, live SM-S938U (`pa3q`, Android 17 / One UI 9.0) verification results, and pending `locationd` guest-side bridge architecture for OneiOS's sensors, display auto-brightness, and GNSS/GPS work.

Markers: `[F]` observed directly from live SM-S938U (`R5CXC3LHCEZ`) or verified AOSP source (`platform/hardware/interfaces`, `platform/system/libfmq`, `platform/frameworks/native`); `[D]` implemented in host/kernel modules, host-tested and ready for session integration/boot; `[I]` design inference / external OSS reference pending guest boot.

---

## 1. SM-S938U Live Hardware Survey (`R5CXC3LHCEZ`, 2026-12-06)

### 1.1 Sensor Hub via QRTR (`sensorctl`) `[F]`

Direct `AF_QIPCRTR` access from KernelSU root (`u:r:ksu:s0`, SELinux Enforcing) succeeds on SM-S938U alongside One UI:

- `sensorctl qrtr --sensors`:
  - `qrtr: socket(AF_QIPCRTR) open: local node 1, our port 0x0`
  - `156` QRTR services across `6` nodes (`[0, 1, 5, 7, 10, 20]`)
  - SSC SEE client service `400` version `1` at node `5`, port `0x12` answers lookups cleanly:
    - `accel 0`: `b63ac47c6205c89662423255df21eb32` `"lsm6dsv_0 "` (`STMicro`), `30..960 Hz`, range `-19.6133..19.6133`
    - `gyro 0`: `1eea5660e722dbb59d4085f91db47d1a` `"lsm6dsv_0 "` (`STMicro`), `30..960 Hz`, range `-2.18166..2.18166`
    - `mag 0`: `ebd5604d09d379bca54dcf30ec041e0f` `"ak0991x_0 "` (`akm`), `10..100 Hz`, range `-4912..4912`
    - `ambient_light 0`: `4790ecea145f6a962a462eac2a9a1071` `"STK33F11 Light "` (`Sensortek`), `5..15 Hz`, range `0..9999999`
    - `proximity 0`: `4790ecea145f6a962a462eac2a9a1477` `"STK33F11 Proximity "` (`Sensortek`), range `0..9`
    - `pressure 0`: `00572995bbba64a35c4ee40de4d50cb1` `"bmp5 "` (`BOSCH`), `1..12.5 Hz`, range `300..1250`
    - `gravity 0` & `rotv 0` (`QTI`, `5..200 Hz`); `rgb`: none.
- `sensorctl stream --seconds 3 --hz 20`: streamed `233 frames/s` accel (`[1, 1, -256]` 256/g), gyro (`[-6, 0, 0]` 16 per deg/s), mag (`[-397, -1675, 1282]` 16/uT), `light` (`3.000 lux`), `baro` (`990.69 hPa`), and `prox` (`near, raw 0`), then deactivated every stream cleanly without disturbing Android's `sensorservice`.

### 1.2 Treble AIDL Sensors (`ISensors/default`) `[F]`

Read-only probe via `onebridges::sensors::hal::probe(None)` (NEVER calls `initialize()` while Android's `sensorservice` runs):

- Service: `android.hardware.sensors.ISensors` v2, hash `8cdc9f2ea08fd57e6c60a600fea28a51a2ff12f9` (`40` sensors reported).
- Primary non-wakeup physical sensors match `dumpsys sensorservice`:
  - Accelerometer: handle `0xb`, `"lsm6dsv_0 Accelerometer Non-wakeup"` (`STMicro`), continuous, `minDelay = 2084 us`, `maxRange = 156.906`
  - Gyroscope: handle `0x29`, `"lsm6dsv_0 Gyroscope Non-wakeup"` (`STMicro`), continuous, `minDelay = 2084 us`, `maxRange = 34.907`
  - Magnetometer: handle `0x15`, `"ak0991x_0 Magnetometer Non-wakeup"` (`akm`), continuous, `minDelay = 10000 us`, `maxRange = 4912.000`
  - Light: handle `0x33`, `"STK33F11 Light Ambient Light Sensor Non-wakeup"` (`Sensortek`), on-change, `maxRange = 9999999.000`
  - Barometer: handle `0x3d`, `"bmp5 Pressure Sensor Non-wakeup"` (`BOSCH`), continuous, `minDelay = 80000 us`, `maxRange = 1250.000`

### 1.3 Treble AIDL GNSS (`IGnss/default`) `[F]`

Read-only `gnssctl probe` on `R5CXC3LHCEZ`:

- `android.hardware.gnss.IGnss/default` (`android.hardware.gnss.IGnss`): **version 4**, hash `3552d3a7d21e743a59aa62eb395be44dddc0797e` (`V2To4Exact { version: 4, hash_matched: true }`).
- `getExtension*` sub-interfaces active (all reporting v4, hash `3552d3a7d21e743a59aa62eb395be44dddc0797e`):
  `IGnssConfiguration` (4), `IGnssMeasurementInterface` (5), `IGnssPowerIndication` (6), `IGnssBatching` (7), `IGnssGeofence` (8), `IAGnss` (10), `IAGnssRil` (11), `IGnssDebug` (12), `IGnssVisibilityControl` (13), `IGnssAntennaInfo` (21), `IMeasurementCorrectionsInterface` (22). Nullable `IGnssPsds` (3) and `IGnssNavigationMessageInterface` (9) return null.

---

## 2. AIDL FMQ & `ISensors` v2 Fallback (`hal/fmq.rs`, `sensors/hal.rs`) `[D]`

When `AF_QIPCRTR` is unavailable or a session opts into the Android HAL fallback, `onebridges` implements Project Treble Stable AIDL `ISensors` v1/v2 over `/dev/binder`:

1. **`runtime/bridges/hal/fmq.rs`** (shared AIDL FMQ + `BINDER_TYPE_FD` parcel support):
   - **`FdParcel` (`binder::Outgoing`)**: encodes `BINDER_TYPE_FD` (`0x6664_2a85`) with `flags = 0`, `cookie = 1`, and **no trailing stability word** (`Parcel::writeFileDescriptor` in AOSP `Parcel.cpp`), wrapped in `AParcel_writeParcelFileDescriptor`'s `[1, 0, TYPE_FD]` header for `android.hardware.common.NativeHandle.fds`.
   - **`MessageQueue` (`kSynchronizedReadWrite`)**: creates ashmem (`/dev/ashmem` ioctls `ASHMEM_SET_NAME` / `ASHMEM_SET_SIZE`) with `memfd_create` fallback, configures 4 `GrantorDescriptor`s (`READ_PTR_POS = 0` u64, `WRITE_PTR_POS = 1` u64, `DATA_PTR_POS = 2` ring bytes, `EV_FLAG_WORD_POS = 3` u32) at 8-byte aligned offsets, and uses Acquire/Release ring cursors with wrap-around slicing.
   - **`EventFlag`**: `SYS_futex` `FUTEX_WAIT_BITSET` / `FUTEX_WAKE_BITSET` with `CLOCK_MONOTONIC` deadline matching AOSP `libfmq/EventFlag.cpp` (and atomic polling fallback for non-Linux host tests), plus an internal stop bit (`1 << 16`) for instant clean reader exit.

2. **`runtime/bridges/sensors/hal.rs`** (`ISensors` v1/v2 client):
   - Verified 1-based ordinals (`aidl_api/.../2/ISensors.aidl`): `1: activate`, `2: batch`, `3: configDirectReport`, `4: flush`, `5: getSensorsList`, `6: initialize`, `7: injectSensorData`, `8: registerDirectChannel`, `9: setOperationMode`, `10: unregisterDirectChannel`.
   - `@FixedSize parcelable Event`: exact **96-byte** NDK arm64 ABI (`timestamp: i64` @0, `sensorHandle: i32` @8, `sensorType: i32` @12, union `EventPayload` tag `u8` @16 + 7 B pad + 72 B union value @24).
   - `InitializedQueues::drain_events()`: waits on `EVENT_QUEUE_FLAG_READ_AND_PROCESS` (bit `0`), wakes `EVENT_QUEUE_FLAG_EVENTS_READ` (bit `1`), and writes wake-up event counts to `wakeLockDescriptor` waking `WAKE_LOCK_QUEUE_FLAG_DATA_WRITTEN` (bit `0`).
   - `SensorsHal::drop()`: sends `activate(handle, false)` for every sensor still active.
   - **Rule:** `ISensors.initialize()` is single-owner in the HAL; only `getSensorsList()` may run while Android's `sensorservice` owns the HAL.

---

## 3. Demand-Driven `ReportInterval` Motion HID (`staged/hid_motion.rs`) `[D]`

Idle 50 Hz accel/gyro/compass virtio frames previously caused continuous XNU workloop and `backboardd` wakeups (~150 reports/s even with zero CoreMotion clients).

- **Boot-arg opt-in:** `oneios-motion-demand=1` (**default `0`**, preserving S24 Ultra behavior and all existing golden invariants until phone A/B booted).
- When `oneios-motion-demand != 0` on vector devices (`accelerometer`, `gyroscope`, `compass`):
  - `newReportDescriptor()` switches to `DROIDVM_MOTION_VECTOR_DEMAND`: Input **Report ID 1** (`13` bytes: `u8 id + 3 * int32`) + Feature **Report ID 2** (`5` bytes: `u8 id + uint32 ReportInterval` in microseconds, Sensor Page `0x20` Usage `0x030e`), still omitting Apple's `{0xff0c, 3}` Wake Gesture collection.
  - `AppleSPUHIDDevice::start()` sets `ReportInterval = 0` (`oneios_motion_demand_active[kind] = 0`).
  - `oneios_motion_kick()` skips arming timers for inactive vector kinds when `oneios_motion_demand != 0`, and `tick()` drops delivery if `reportIntervalUs == 0` or throttles reports exceeding `reportIntervalUs` (> 20 ms).
  - `setReport(kIOHIDReportTypeFeature)` / `getReport(...)` parse Report ID 2; transitions `0 -> >0` reset `lastSeq` / `lastReportNs` and trigger an immediate timer wake so CoreMotion receives the latest sample without delay. Orientation (`{0x20, 0x8a}`) stays active for UI autorotation.

---

## 4. Scaled AAB Auto-Brightness Properties (`drivers/brightness/`) `[D]`

Without V54 EDT `/backlight` AAB limits, iOS `CoreBrightness` logs `No AAB curve present in EDT` and `AAB Capping Curve loading failed due to size mismatch (4 != 0 != 0)`, clamping automatic ramps near `150` nits (`docs/hardware.md` section 7i).

- **`oneios_bl_request.h` (`obl_aab_curve_for`)**: scales V54's `1060`-nit reference EDT limits (`aab-constraint-l0b = 135`, `-l2 = 220`, `-lmax = 1060`) to the host panel's `max_nits` in 16.16 fixed point (preserving ambient lux knees `aab-constraint-e2 = 600`, `-emax = 5000`, and enforcing `min_nits16 <= l0b <= l2 <= lmax`), plus a monotonic 4-point capping curve (`aab-cap-e = [0, 150, 600, 5000]` lux, `aab-cap-l = [l2_scaled, 400_scaled, 650_scaled, lmax_scaled]`).
  - Example for a `500`-nit host panel (`min = 1` nit): `l0b ≈ 63.7` nits, `l2 ≈ 103.8` nits, `lmax = 500` nits, `cap_l ≈ [103.8, 188.7, 306.6, 500.0]` nits.
- **`OneiOSBacklight.cpp` (`aabCalibration`, boot-arg `oneios_bl_aab=1`, default `0`)**: opt-in gate keeps S24 Ultra defaults unchanged until an A/B phone boot (`oneios-tool phone conf set boot-args-add="oneios_bl_aab=1"`). When enabled, publishes Q16.16 `OSData` properties (`user-accessible-max-nits`, `aab-constraint-*`, 16-byte `aab-cap-e` / `aab-cap-l`) onto both `OneiOSBacklight` and a pure metadata `IORegistryEntry` at `IODeviceTree:/backlight` (never `IOPlatformDevice`, so `AppleARMPlatform` never attaches).

---

## 5. Host GNSS Bridge (`runtime/bridges/gnss/`) `[D]`

`onegnss` implements Stable AIDL `android.hardware.gnss.IGnss/default` across versions 1..4 without external binder libraries:

- **Version matrix (`src/ignss.rs`, verified against AOSP `aidl_api/.../{1,2,3,4}`):**
  - **v1** (`10839720b90aaec329521e810d9e0501cfcef0d3`): methods `1..=6` (`setCallback`, `close`, `getExtensionPsds`, `getExtensionGnssConfiguration`, `getExtensionGnssMeasurement`, `getExtensionGnssPowerIndication`). Direct `start()`/`stop()` returns `-ENOSYS`.
  - **v2** (`fc957f1d3d261d065ff5e5415f2d21caa79c310f`), **v3** (`747fa8b8b4bb55d21f2c42446dd1b31de1dfbeaa`), **v4** (`3552d3a7d21e743a59aa62eb395be44dddc0797e`): share **identical 26-method ordinals `1..=26`**:
    `1: setCallback`, `2: close`, `3..13: getExtension{Psds, GnssConfiguration, GnssMeasurement, GnssPowerIndication, GnssBatching, GnssGeofence, GnssNavigationMessage, AGnss, AGnssRil, GnssDebug, GnssVisibilityControl}`, `14: start`, `15: stop`, `16..20: injectTime / injectLocation / injectBestLocation / deleteAidingData / setPositionMode`, `21..22: getExtension{GnssAntennaInfo, MeasurementCorrections}`, `23..24: startSvStatus / stopSvStatus`, `25..26: startNmea / stopNmea`.
- **`IGnssCallback` v1..v4 (`1..=11`)**: handles capabilities (`1`), engine status (`2`), SV status (`3`), `GnssLocation` (`4`, including nested `ElapsedRealtime`), NMEA (`5`), wakelocks (`6..7`), system info (`8`), time/location requests (`9..10`), and signal-type capabilities (`11`).
- **`GnssSession` lifecycle**: tracks `callback_active` and `started` so `Drop` guarantees `stop()` and `close()` on host teardown.
- **Privacy invariant**: `GnssLocation::fmt::Debug` prints `[REDACTED]`; `masked_summary()` omits latitude/longitude; `summarize_nmea()` keeps only talker/sentence ID (`$GPGGA`, etc.) and XOR checksum validity. Live phone runs (`gnssctl probe`) only call `_NTF` / `GET_VERSION` / `GET_HASH` and read-only `getExtension*` handles.

---

## 6. Guest-Side `locationd` Bridge Design `[I]`

This section documents how host `onegnss` fixes should feed iOS 27 `locationd` once GNSS runtime forwarding is wired into `xnuhost` (not yet implemented in guest/runtime).

### 6.1 Host-to-Guest Transport (`xnuhost` <-> `/arm-io/bridge` or virtio-serial)

- **Demand-activated host engine**: xnuhost starts `IGnss` (`setCallback`, `setPositionMode(MS_BASED, PERIODIC, min_interval_ms)`, `start()`, optionally `startSvStatus()`/`startNmea()`) **only while the guest holds an open location session**, and calls `stop()` + `close()` immediately when iOS has no active subscribers (`0` idle GNSS power draw).
- **Fixed binary message over the bridge** (`OB_CH_GNSS` or dedicated virtual serial/bridge sub-channel):
  - Guest -> Host: `START(min_interval_ms, mode)`, `STOP`, `SET_SINGLE_SHOT` (only control flags — never forward PII).
  - Host -> Guest: sanitized binary `Fix { flags, timestamp_ms, elapsed_ns, lat_deg, lon_deg, alt_m, speed_mps, bearing_deg, h_acc_m, v_acc_m, speed_acc_mps, bearing_acc_deg, sv_used }` plus optional NMEA sentence frames (`$G*GGA`, `$G*RMC`) for daemons that consume raw NMEA. Never write raw coordinates to host or kernel logs.

### 6.2 Guest Injection Options & Tradeoffs `[I]`

| Option | Mechanism in iOS 27 guest | Pros | Cons / Blockers |
|---|---|---|---|
| **A. `CLSimulationManager` daemon** *(recommended initial Bringup)* | Privileged guest daemon (`com.apple.locationd.simulation=true`, `com.apple.locationd.authorizeapplications=true`) polls/reads guest fix device and drives `CoreLocation`'s `CLSimulationManager` (`stopLocationSimulation` -> `clearSimulatedLocations` -> `appendSimulatedLocation:` -> `flush` -> `startLocationSimulation` -> `flush`, clearing after ~3 s staleness so `locationd` stops repeating stale fixes). | Minimal kernel/dyld surface; works regardless of `gpsd` / Apple baseband layout; easy to gate on/off per session. | Requires `locationd` to finish startup without hanging on absent hardware (`CoreGPS.isAvailable()` -> `true`, `CLMescalSigner::initInSilo:` -> `nil` if `fairplayd` is disabled, matching board report `#13`); apps checking simulation flags may see simulated state unless cleared/hidden. |
| **B. `gpsd` / `libolaf` HAL interpose (`ForceGnssDeviceLibraryName`)** | Custom dylib loaded by iOS `gpsd` (`gnss::Device` interface) consuming binary `Fix` + SV/NMEA records from the host bridge and delivering hardware-typed fixes + satellite counts to `locationd`. | Native `CLLocation` telemetry (`altitude`, `course`, `speed`, `floor`/GNSS accuracy) without simulation flags; cleanly exposes satellite health/SNR. | Couples to `gpsd` / `libolaf` C++ ABI offsets across iOS 27 minor builds (`24A446` vs `24B156`). |
| **C. Kernel QMI PDS/LOC emulation** | Guest/host daemon emulating Apple `CLEurekaController` QMI PDS (`0x06`) / LOC (`0x10`) messages over QMUX/SPU. | Closest to stock iPhone hardware controller expectations in `locationd`. | Heavy protocol surface; unnecessary on a host where Android's `IGnss` HAL already owns Qualcomm QMI LOC / vendor fusion. |

### 6.3 Coordination with Motion & Barometer Bridges

- Keep `ISensors` / QRTR `compass`, `accelerometer`, `gyroscope` (`oneios-motion=15`), and `barometer` (`oneios-baro=1`) enabled alongside GNSS fixes so CoreLocation / Maps receives consistent magnetic heading (`CMHeading`), dead-reckoning motion (`CMMotionActivity`), and barometric altitude calibration (`CMAltimeter`).
- Ensure `AppleSPUHIDDeviceUserClient` (`DroidVMSensorProcessor.cpp`, SPU channel `'ashd'`) stays registered so `locationd` restarts do not stall or fault on missing SPU HID properties.
