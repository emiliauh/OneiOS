# Qualcomm & iOS-on-Android OSS Research Synthesis (2026-12-06)

Survey compiled on 2026-12-06 for OneiOS active workstreams on Galaxy S25 Ultra (`SM-S938`, `pa3q`, SM8750, Android 17 / One UI 9.0) and open Galaxy S24 Ultra (`SM-S928`, SM8650, iOS 27.0.1 `24A446` / `24B156`) hardware areas. Complements [references.md](references.md), [forks.md](forks.md), and [ports-2026-11-25-hw.md](ports-2026-11-25-hw.md).

Marks used throughout:
- **`[F]`** Verified directly in cloned upstream source, AOSP git (`platform/hardware/interfaces`, `platform/system/hardware/interfaces`), the live iOSOnAnd tracker JSON, or verified session outputs/OneiOS files read on 2026-12-06.
- **`[I]`** Engineering inference or architectural mapping from bare-metal ports to OneiOS's hosted `xnuhost` architecture.
- **`[U]`** Unverified claim (e.g., Reddit-only tracker claim without public reproducible source/logs, or not yet phone-booted).

**Architectural boundary `[F]`/`[I]`:** Most ports surveyed below boot XNU bare-metal and take direct ownership of Qualcomm QMI/QRTR/IPA/SPI/SPMI/UART links and replace Apple's `Sandbox.kext` with an open-source MAC stand-in. In OneiOS, XNU runs inside `xnuhost` beside One UI under Android's kernel, SELinux Enforcing, `rild`, `sensorservice`, `cameraserver`, `keystore2`, and KGSL, and loads Apple's real `Sandbox.kext` in `kernel.kc`. Bare-metal kernel hardware drivers do **not** transfer directly; what **does** transfer are: (1) AOSP Stable AIDL v1–v6 contracts and FMQ layouts, (2) IOKit classes, selectors, HID descriptors, and daemon-level hooks/quirks (`CommCenter`, `locationd`, `SystemStatus`, `cameracaptured`, `keybagd`, `fairplayd.H2`, `adid`), and (3) host-userspace QMI/SEE wire knowledge where Android exposes an unprivileged/root socket. **Do not flip any S24 Ultra defaults** from host-only research without an A/B phone boot.

---

## 1. iOSOnAnd Tracker Snapshot (`https://hackios.appaiproxy.com`)

Fetched from live tracker JSON API on 2026-12-06 (`[F]`): **28 areas**, **309 devices** (`devices.json`), **`0` records** in `porting.json` (status entries are stored inside `devices[].statuses[]`).

### 1.1 Area Breakdown (`works` vs `broken` & Source Quality)

`gh` counts `works` statuses citing `github.com`; `reddit` counts `works` statuses citing `reddit.com` (marked `[U]` unless backed by code).

| Area | `works` | `broken` | GitHub `[F]`/`[I]` | Reddit `[U]` | Notes |
|---|---|---|---|---|---|
| `boot` | 135 | 0 | 26 | 75 | — |
| `touch` | 120 | 6 | 24 | 53 | — |
| `wifi` | 70 | 19 | 17 | 28 | — |
| `gpu` | 69 | 15 | 15 | 30 | — |
| `audio` | 52 | 32 | 16 | 16 | — |
| `battery` | 52 | 13 | 12 | 15 | — |
| `bluetooth` | 38 | 30 | 7 | 17 | Includes `ios-redfin`, `pixel3-ios`, `hakios_device_google_sunfish`, `ios-apollo`, `ios-mondrian`, `s24-ultra` |
| `metal` | 25 | 6 | 20 | 2 | — |
| `gles` | 21 | 3 | 17 | 0 | — |
| `brightness` | 17 | 4 | 7 | 10 | Manual + auto-brightness (`ios-redfin` `[F]`, `sunfish`, `switch`) |
| `keyboard` | 16 | 1 | 9 | 2 | — |
| `haptics` | 16 | 5 | 8 | 8 | — |
| `modem` | 14 | 44 | 1 | 6 | Only 1 OSS `works` entry (`pixel-5` `ios-redfin` `[F]`) |
| `stability` | 14 | 2 | 6 | 1 | — |
| `sensors` | 11 | 12 | 4 | 6 | `pixel-5` (`ios-redfin`), `pixel-4a` (`sunfish`), `switch-oled` |
| `thermal` | 9 | 4 | 5 | 2 | — |
| `camera` | 8 | 14 | 1 | 6 | Only 1 OSS `works` entry (`pixel-5` `ios-redfin` `[F]`, partial/WIP elsewhere) |
| `passcode` | 8 | 1 | 3 | 3 | OSS `works`: `pixel-5` (`ios-redfin`), `oneplus-7-pro` (`ios-guacamole` `a228b5a1`), `pixel-3` (`pixel3-ios`); `s24-ultra` (`README#known-issues`) |
| `mobile-data` | 6 | 6 | 1 | 4 | **Only 1 OSS `works`**: `pixel-5` (`ios-redfin` `[F]`); `oneplus-6t`, `oneplus-8-pro`, `realme-8i`, `s20`, `s25-ultra` are Reddit-only `[U]` |
| `calls` | 5 | 6 | 1 | 4 | **Only 1 OSS `works`**: `pixel-5` (`ios-redfin` `[F]`); `realme-8i`, `redmi-note-10-pro`, `s20`, `s25-ultra` are Reddit-only `[U]` |
| `sms` | 5 | 6 | 1 | 4 | **Only 1 OSS `works`**: `pixel-5` (`ios-redfin` `[F]`); `realme-8i`, `s20`, `s25-ultra`, `xiaomi-17-pro-max` are Reddit-only `[U]` |
| `return-to-oneui` | 3 | 0 | 1 | 0 | OneiOS-specific hosted switch |
| `video-encode` | 3 | 6 | 2 | 0 | — |
| `hotspot` | 2 | 4 | 0 | 1 | Reddit-only `[U]` (`oneplus-6t`, `s20`) |
| `face-id` | 1 | 9 | 1 | 0 | — |
| `ipc` | 1 | 0 | 0 | 0 | — |
| `kernel-mem` | 1 | 0 | 1 | 0 | `s24-ultra` |
| `wallet` | 0 | — | 0 | 0 | No port reports working Wallet/Apple Pay |

### 1.2 Target SM8650 / SM8750 & Key Reference Devices (`devices.json` `[F]`)

- **`s24-ultra` (SM8650):** `audio`, `battery`, `bluetooth`, `boot`, `brightness`, `gles`, `gpu`, `haptics`, `ipc`, `kernel-mem`, `keyboard`, `metal`, `passcode` (ref `README#known-issues`), `return-to-oneui`, `stability`, `thermal`, `touch`, `video-encode`, `wifi` marked `works` in tracker.
- **`s25-ultra` (SM8750):** OSS entries marked `works` for `keyboard`, `metal`, `wifi`; `battery`/`boot`/`gles`/`gpu`/`return-to-oneui`/`stability`/`touch` under other sources; `audio`, `calls`, `haptics`, `mobile-data`, `modem`, `sms` cite Reddit post `1y0huvn` (`2026-11-19`, "asoft rooted mode, unreleased", speaker-only calls) — **strictly `[U]`** (no public MIT/AIDL cellular code).
- **`s25` / `s25-plus` (SM8750):** Empty status lists in tracker (`devices.json`).
- **`oneplus-13` (SM8750):** Tracker links `atharva01c/ios-dodge` (`validation/screen-brightness/STATUS.json`, manual brightness `0–1000`, `automatic_ambient_brightness_verified: false`), `battery`, `bluetooth`, `boot`, `gles`, `touch`, `wifi`; **NOTE `[F]`:** `https://github.com/atharva01c/ios-dodge` returned HTTP 404 when queried on 2026-12-06 (repo deleted or private).
- **`xiaomi-15` (SM8750):** OSS entries for `metal`, `touch`; Reddit claims `[U]` for `audio`, `battery`, `bluetooth`, `boot`, `gpu`, `haptics`, `wifi`.
- **`pixel-5` (SM7250, `DenialOfGravity/ios-redfin`):** Highest-coverage public OSS reference: 19 `works` areas (`audio`, `battery`, `boot`, `brightness`, `calls`, `camera`, `gpu`, `haptics`, `keyboard`, `metal`, `mobile-data`, `modem`, `passcode`, `sensors`, `sms`, `stability`, `touch`, `video-encode`, `wifi`).

---

## 2. Master OSS Project Inventory & License Audit

All 19 cloned repos in `/tmp/oneios-research/` plus verified GitHub API metadata for `open-mapple`, `NoNameBuilder/OneiOS`, and `hakios_device_google_sunfish` (`[F]`):

| Repository | Verified HEAD SHA (40-hex) / Branch | Target | License (Verified in Repo) | Key Capabilities Relevant to OneiOS | OneiOS Reuse Verdict |
|---|---|---|---|---|---|
| [`DenialOfGravity/ios-redfin`](https://github.com/DenialOfGravity/ios-redfin) | `0006272c7fc5f49fadc68a568406abe4916cd582` (`main`) | Pixel 5 (SM7250), iOS 16 | **MIT** (`Copyright (c) 2026 dipa-studio`) | QMI/CommCenter (`abpbridge`, `sweet_qmux`, BlastDoor `1292`), QMI SEE sensors (`sns.c`, `1031`, `1520` `brightness-nits`), QMI LOC/PDS (`sweetlocd`, `pdsemu`), passcode (`1195`–`1197`, `1214`), Sandbox ops `2/4/5/6` (`0924`/`1011`/`1292`) | **Direct MIT** (`runtime/` & `userland/`); XNU patches need iOS 27 & hosted rewrite `[I]` |
| [`coreycusick/ios-guacamole`](https://github.com/coreycusick/ios-guacamole) | `95b9a3449360fb51555919775ae67bb1976cc7ee` (`ios27`); passcode `a228b5a17e4a77107da8f9ee9d039b6013dd8d72` | OnePlus 7 Pro (SM8150), **iOS 27.2** `24B119` | **MIT** (`Copyright (c) 2026 Corey Cusick`) | Working iOS 27.2 passcode (`xnu12377-passcode.diff`), `STStatusBarOverridesStatusDomainPublisher` (`sweet-bars.m`), `CLSimulationManager` (`simloc.m`), NRF 5-frame still capture & `CMMTLDevice`/`STFLinearAlgebra` hooks (`camera_device.c`, `capture_hooks.c`), `MNT_CPROTECT` emul (`xnu12377-cpemul-vfs.diff`), `SweetABP` `xnu-12377` (`xnu12377-cell1.diff`) | **Direct MIT** (`userland/`); XNU C++ diffs inform hosted `kernel/patches/oneios-hosted/` (`APSL-2.0`) `[I]` |
| [`rafsanbasunia/ios-garnet`](https://github.com/rafsanbasunia/ios-garnet) | `f6276db3aaf07c62647c37dfbc32e932c80c0e53` (`main`) | Redmi Note 13 Pro (SM7435), iOS 16.5 | **Dual:** `xnu/` & `drivers/` = **APSL-2.0**; `xnuloader/`, `userland/src/`, `tools/`, `devices/` = **MIT** | `userland/src/` snapshot format (`inject_sb.c`, already in OneiOS per [references.md](references.md)), HakiOS dual-license baseline | `userland/src/` **MIT**; `xnu/`/`drivers/` **APSL-2.0** only |
| [`akshaynexus/iOSPlus10`](https://github.com/akshaynexus/iOSPlus10) | `146e889430bab755329dde7104cc0fa002f44bfb` (`main`) | OnePlus 10 Pro (SM8450), iOS 26/27 | **MIT** top-level; `THIRD_PARTY_NOTICES.md` mixes `BSD-2-Clause-Patent`, `APSL-2.0`, **`GPL-2.0-only`** (`cpuperf`/`adreno`), **`GPL-3.0-or-later`** (`seemoo-lab/owl` in `0347`) | `userland/location/negroni-locd.m` (`CLSimulationManager` 3s staleness daemon), audio/brightness docs, AirDrop/sensor plans | **MIT parts only** (`negroni-locd.m`); **never** pull `0347`/`0389`/`0395` GPL code into OneiOS |
| [`Droid-VM/UniXNU-droidvm`](https://github.com/Droid-VM/UniXNU-droidvm) | `283f251a9d14227f4e773e7b7396e81b1ee91df2` (`wip/hackintosh`) | Droid-VM guest, iPadOS 27 `24A446` | **BSD-2-Clause-Patent** | `DroidVMMotionHid.inc` (SPU HID services), `DroidVMSensorProcessor.cpp` (`AppleSPUHIDDeviceUserClient`), `DroidVMVirtioGpu3D.cpp`, `DroidVMVirtioInput.c` | **Direct** for `kernel/patches/oneios-hosted/` (`BSD-2-Clause-Patent`) |
| [`Droid-VM/droidvm-meta-repo`](https://github.com/Droid-VM/droidvm-meta-repo) | `d22765f5bc0f3e0ada9aad638802228fe8ae55de` (`droidvm`) | Droid-VM meta | **GPL-2.0** (`LICENSE.GPL-2.0`) | `DISPLAY_PIPELINE_DECOUPLING.md` (§4.7 "gralloc is the sole minter"), `SCANOUT_INPUT_REWIRE.md` | **Design/architecture reference ONLY** — do NOT copy GPL text/code into MIT crates |
| [`UniXNU/UniXNU-sheng`](https://github.com/UniXNU/UniXNU-sheng) | `1dea4c6533b7d178e31292dac2dd1970ceebf487` (`main`) | Xiaomi Pad 6S Pro (SM8550), iPadOS 27 | **BSD-2-Clause-Patent** (`package/BootWatchdogPolicy.c` is **MIT**) | `BootWatchdogPolicy.c` (`vmm-hide=adid,fairplayd,fairplaydeviceidentityd,akd`, `fairplay_0x899_uses`), `ShengAudioPlugIn.c` volume curve | `BootWatchdogPolicy.c` **MIT**; rest **BSD-2-Clause-Patent** |
| [`qiumochen/UniXNU-zizhan`](https://github.com/qiumochen/UniXNU-zizhan) | `c52aa60b7cee268ddaee64e9d7bb05d924505736` (`main`) | Xiaomi Mix Fold 2 (SM8475) | **BSD-2-Clause-Patent** (`ui_compat18.c` SPDX MIT) | DisplayLink rate hooks, ASTC ideas | **BSD-2-Clause-Patent** (and SPDX MIT files) |
| [`superboyyy/hakios-arm64e-dada`](https://github.com/superboyyy/hakios-arm64e-dada) | `f1ae906fcc43ba8f763663257724ba938fb820ab` (`main`) | Xiaomi 15 (`dada`, **SM8750**), iOS 27 | **Mixed (`NOTICE.md`):** `kernel/`/`base/`/`userland/` = **APSL-2.0**; `uefi-dada/`/`MHI` = **BSD-2-Clause-Patent**; `tools/`/NativeMetal/Mesa = **MIT**; `metal2vulkan` = **GPL-2.0+ OR LGPL-3.0+** | SM8750 Adreno 830 (`0x44050000`, `gpu_id 6850`, `192 GiB` VA, `12288 KiB` GMEM, Turnip `a8xx`), CS35L43 speaker bringup (mic WIP), `nt` panel quirks | **Facts/MIT GPU fixes only**; never import APSL/GPL into MIT crates or proprietary FW |
| [`7Night-kqx/UniXNU-dada`](https://github.com/7Night-kqx/UniXNU-dada) | `81981cdf679620bcd30457d1d518d3b93d753434` (`main`) | Xiaomi 15 (**SM8750**) | **BSD-2-Clause-Patent** | `docs/known-values.md` SM8750 hardware register/memory facts | **Direct BSD-2-Clause-Patent** |
| [`oosexgang/hakios-xnu-kernel`](https://github.com/oosexgang/hakios-xnu-kernel) | `e72c3edd61e1fde30a1588fabdfb6c00b97b861e` (`common`) | Multi-device HakiOS XNU 26/27 | **Mixed (`NOTICE.md`):** kernel/`userland/`/userland-derived `components/` = **APSL-2.0**; `tools/`/`workbench/`/`docs/` & `SPDX: MIT` files (`components/metal/tools/mesa/air/`) = **MIT** | `components/apple-id/first-generation/inject_fairplay.c` (`fairplayd.H2` syscall census / exit(0) finding), `inject_kc.c` (`akpu`->`cku`), `components/location/inject_locationd.c` (`CLMescalSigner::initInSilo:` nil / `fairplayd.versioned` hang fix, `libolaf`) | **Caution (`APSL-2.0` on `components/{apple-id,location}` per `NOTICE.md`)** — use documented findings/patterns to write clean MIT/APSL patches |
| [`brunostjohn/ios-on-switch-lmao`](https://github.com/brunostjohn/ios-on-switch-lmao) | `fdf962b83277981e396fad572423a623714017f6` (`main`) | Switch OLED (Tegra), iOS | **GPL-2.0-only** repo (`LICENSE`); `drivers/SwitchWLAN/awdl/*` & `SwitchWLANAwdl*.cpp` carry **`SPDX-License-Identifier: BSD-2-Clause-Patent`** | `A80211_IOC_COMPANION_SKYWALK_IF_CREATE = 293` (`llw0`/`llw1` `EOPNOTSUPP`), `awdl_core.c` TSF timing formula | **`drivers/SwitchWLAN/awdl/*` usable under `BSD-2-Clause-Patent`** (`README`/kernel only, never GPL parts) |
| [`jesvi-eulah/Jesvi-iOS`](https://github.com/jesvi-eulah/Jesvi-iOS) | `1b184e5bf3d60505d1907e6a11f292b23b1b433c` (`main`) | Multi-device iOS 16.5/26 | **Dual:** `xnu/` = **APSL-2.0**; `xnuloader/`, `userland/src/`, `tools/`, `devices/`, docs = **MIT** | `tools/camera/REAR-CAMERA.md` (`ForceFlashOn` rear-LED still trigger), `camera_device.c` stream notifications (already cited in [references.md](references.md)) | `userland/src/` & `tools/` **MIT** |
| [`open-mapple`](https://github.com/open-mapple) org (`17` code repos) | `gh api` snapshot (`2026-11-15..22`) | Pixel 4a (`sunfish`), Redmi Note 9 Pro (`sweet`), Realme (`spaced`), MediaTek | **MIT** (`manifest`, `mapple_{build,vendor,loader,userland,releases,device_setup_scripts,gpu_adreno}`, `xnu_device_*`, `xnu_kernel_*_{sm7150,mt6781}`); **GPL-3.0** (`mapple_gpu_mali`, `mapple_splitboot`); **NOASSERTION** (`xnu_kernel_{qcom,mediatek}_common`) | Modular QCOM SM7150 (`sunfish`, `sweet`) userland/loader/adreno split; skip `GPL-3.0`/`NOASSERTION` kernel repos | `MIT` repos safe reference; exclude `GPL-3.0`/`NOASSERTION` repos |
| [`Lakr233/vphone-cli`](https://github.com/Lakr233/vphone-cli) | `7b60519bad9ba98d9ff57b6aac95142a9f9a2992` (`main`) | macOS Virtualization iOS 26/27 VM | **MIT** (`Copyright (c) 2026 @Lakr233`) | Documents iOS 27 deletion of `HOST_CONTAINERD_PORT` kernel upcall (`KernelCustomFirmwarePatchContainerUpcall.swift`), Sandbox extended hooks (`KernelCustomFirmwarePatchSandboxExtended.swift`) | **Direct MIT** (diagnostic/research concepts for Apple binary behavior) |
| [`GiordanoSconti/vphone-icloud`](https://github.com/GiordanoSconti/vphone-icloud) | `2164cde59b87fd04aaeb1d6d80027f9cf7ac77b0` (`main`) | iOS 27.2 VM research | **MIT** (`Copyright (c) 2026 Giordano Sconti`) | `docs/FAIRPLAY-DEVICE.md` (`AvpFairPlayDriver` server HTTP 440 / `-3000076`), `docs/STATUS.md` (`AMSMescalFairPlay` vs `AMSAnisette` type 2 `-45017`/`-45061`/`-43004`), `docs/PASSCODE.md` (KDF type 8), `host/vphone-cli-mig-filter.patch` | **Direct MIT** research notes |
| [`lopro104/hakios_device_google_sunfish`](https://github.com/lopro104/hakios_device_google_sunfish) | `sunfish-27` (`2026-12-04`) | Pixel 4a (SM7150), **iOS 27.2** `24B119` | **GitHub API license: `null`** | Native XNU 12377 speaker, BT WCN3990 audio, FastRPC sensors (`accel`, `gyro`, `light`), auto-brightness | Tracker / design reference only until per-file license confirmed |

### 2.1 Active OneiOS Forks Snapshot (checked 2026-12-06 against HEAD SHAs)

Detailed port triage lives in [forks.md](forks.md); newly verified HEAD SHAs and root license state:

| Fork | Branch @ Verified SHA | License State | Delta Focus |
|---|---|---|---|
| `DriftCore647/OneiOS-S25-Ultra` | `s25-ultra` @ `30364869db8e3837750500bd3b8d487b3825efa3` | `MIT` (`LICENSE`) | S25U (`SM-S938B`) `ahb` child `SurfaceControl`, `double_pvtmem`, Oryon placement, Wi-Fi/DNS tap relay (mostly backported to `port/s25-ultra-driftcore`; see [forks.md](forks.md)) |
| `YumikoHayamato/OneiOS` | `main` @ `0d69b4ec7015c1dc0e209bf4a451ae3695c3ad58` | No root `LICENSE*` file | S25U (`SM-S938B`) `docs/SM8750_PORT.md`, Gunyah/crosvm experiments, prewarm/ScreenRecord |
| `YMGPwcca/OneiOS` | `feat/oneios-sm8850-m3q` @ `07c9b94932908d254e680149a3fb7f9d85b5e76c` | No root `LICENSE*` file | S26U (`SM8850`) hotpath/PerfLock/stock-takeover |
| `Clysmic590/OneIOS-s25plus` | `main` @ `93149e516e8a43c151298d0fb956fae98dd18cae` | No root `LICENSE*` file | Galaxy S25+ (`SM-S936`, `pa2q`) touch coalescing, `drm2kgsl` `0013` A830 fence removal |
| `NoNameBuilder/OneiOS` | `main` @ `15f2df18dabcecb1f58e31c4177dc554cfe8d002` | GitHub API license `null` | Base S25 (`SM-S931B`), AAudio speaker fallback, `ISupplicant`/`IWifi` fixes |

---

## 3. Actionable Wire Specs, AOSP Diffs & Guest Hooks by Workstream

### 3.0 AOSP Baseline Verified Against Live SM-S938U (`Apache-2.0`) `[F]`

Cloned directly from AOSP `platform/hardware/interfaces` (`main` @ `1a56e38edc2f2f6189ef405ee1edce554e15cbc0`) and `platform/system/hardware/interfaces` (tag `android-vts-17.2_r1` @ `4cbbc9d2b532ff00243761c0a5464acc1d095fca`):

| Interface Package | Frozen Ver | Verified `.hash` (Matches SM-S938U) | Version Delta vs Prior |
|---|---|---|---|
| `android.hardware.radio.modem` | v3 | `8586a5528f0085c15cff4b6628f1b8153aca29ad` | `+1` Indication (`onImeiMappingChanged`); `IRadioModem` requests unchanged vs v2 |
| `android.hardware.radio.sim` | v3 | `ea7be3035be8d4869237a6478d2e0bb0efcc1e87` | `CarrierInfo`, `Plmn`, `CarrierRestrictions.allowed/excludedCarrierInfoList`, expanded `SimLockMultiSimPolicy`; methods unchanged |
| `android.hardware.radio.network` | v3 | `c45c122528c07c449ea08f6eacaaec17bb7abc38` | `+4` requests (`is/setCellularIdentifierTransparencyEnabled`, `is/setSecurityAlgorithmsUpdatedEnabled`), `+4` responses, `+2` indications (`cellularIdentifierDisclosed`, `securityAlgorithmsUpdated`) |
| `android.hardware.radio.data` | v3 | `cd8913a3f9d39f1cc0a5fcf9e90257be94ec38df` | `ApnTypes.RCS = 1<<15`, `DataProfileInfo.infrastructureBitmap` (`UNKNOWN=0`, `CELLULAR=1`, `SATELLITE=2`); methods unchanged |
| `android.hardware.radio.messaging` | v3 | `30b0bc0e84679bc3b5ccb3a52da34c47cda6b7eb` | **0 functional diffs vs v2** (`IRadioMessaging` / `Response` / `Indication` identical) |
| `android.hardware.radio.config` | v3 | `1e3dcfffc1e90fc886cf5a22ecaa94601b115710` | `+1` request/response/indication (`getSimultaneousCallingSupport*` #9 / `onSimultaneousCallingSupportChanged`), `PhoneCapability.maxActiveVoice = -1` |
| `android.hardware.gnss` | v4 | `3552d3a7d21e743a59aa62eb395be44dddc0797e` | **0 method changes vs v3** (`IGnss` has **26** methods `1..26`; `IGnssCallback` has `1..11`) |
| `android.hardware.sensors` | v2 | `8cdc9f2ea08fd57e6c60a600fea28a51a2ff12f9` | `ISensors` `1..10`, FMQ `Event` + `int` wake-lock queue |
| `android.hardware.camera.provider` | v3 | `261437c3d7d6ad09d5560eee5196a28c0b27106e` | **0 method/ordinal diffs vs v2** (`1..7`) |
| `android.hardware.camera.device` | v3 | `ac7c7f74993871015f73daff1ea0c7f4d4f85ca7` | `ICameraDevice` `1..9` unchanged (`10..12` appended); `ICameraDeviceSession` `1..11` unchanged (`12: configureStreamsV2`); `HalStream.enableHalBufferManager` added |
| `android.hardware.bluetooth` | v1 | `f0eb2eb6d3b970cef8fb1b6e22c4ec39a4da5119` | `IBluetoothHci` `1..6` (`close`, `initialize`, `sendAclData`, `sendHciCommand`, `sendIsoData`, `sendScoData`) |
| `android.system.keystore2` | v6 | `b115fcb5d111eb616a65f0f32e0c2cef131575ec` | `IKeystoreService` (`1..10`), `IKeystoreSecurityLevel` (`1..6`), and all parcelables identical v5->v6; `ResponseCode` adds `TOO_MANY_APP_KEYS = 29`, `TOO_MANY_APP_KEYS_SDK37 = 30` |

---

### 3.1 Cellular & Status Bar (`@cell-radio`)

1. **AOSP `IRadio*` v2 -> v3 Summary (`[F]`):**
   - **`IRadioConfig` v3 (`1..9`):** `getSimultaneousCallingSupport(int serial)` is appended at 1-based ordinal `9` (`+getSimultaneousCallingSupportResponse` / `onSimultaneousCallingSupportChanged`), plus `PhoneCapability.aidl` appends `byte maxActiveVoice = UNKNOWN (-1)`.
   - **`IRadioNetwork` v3 (`..48`):** Appends 1-based ordinals `45..48` (`isCellularIdentifierTransparencyEnabled`, `setCellularIdentifierTransparencyEnabled`, `setSecurityAlgorithmsUpdatedEnabled`, `isSecurityAlgorithmsUpdatedEnabled`) plus matching response methods and 2 new indications; all `1..44` registration/signal methods match v2.
   - **`IRadioData` v3:** When serializing `DataProfileInfo`, append `int infrastructureBitmap = 0` (`INFRASTRUCTURE_CELLULAR = 1`, `INFRASTRUCTURE_SATELLITE = 2`); `ApnTypes` adds `RCS = 1 << 15`.
   - **`IRadioSim` v3:** `CarrierRestrictions` appends `CarrierInfo[] allowedCarrierInfoList = {}` and `CarrierInfo[] excludedCarrierInfoList = {}`; `SimLockMultiSimPolicy` adds 7 slot-policy enum values. Methods unchanged.
   - **`IRadioModem` v3 & `IRadioMessaging` v3:** Requests unchanged (`IRadioModemIndication` appends `onImeiMappingChanged`; `IRadioMessaging*` has **zero** functional diffs v2->v3).
2. **Hosted Architecture Fit (`[I]`):** Because One UI `rild` + `vendor.qti` exclusively hold modem QMUX channels under SELinux Enforcing, OneiOS's AOSP `IRadio*` binder bridge -> `OB_CH_CELL` -> guest `STTelephonyStateProvider` + `en1`/464XLAT path (`docs/cellular.md`) fits the hosted model cleanly without colliding with One UI telephony.
3. **iOS 27.2 Status Bar Working Reference (`ios-guacamole`, `MIT`, `[F]`):**
   - `userland/jb/sweet-bars.m` (`sweet-bars-ents.plist`) proves iOS 27.2 status bar updates cleanly via `SystemStatus.framework`: `STStatusBarOverridesStatusDomainPublisher` (`"status-bar-overrides"`, keeping XPC connection open) and `STStatusBarDataCellularEntry`'s `+entryWithType:stringValue:suffixStringValue:crossfadeStringValue:badgeStringValue:wifiCalling:callForwarding:showsSOSWhenDisabled:sosAvailable:isBootstrapCellular:status:numberSharingState:lowDataMode:rawValue:displayValue:displayRawValue:` (`status = 5` `NET_CONNECTED`, `displayValue = bars 0..4`, `rawValue = -70 - 10*(4-bars)`, `type` e.g. `0` none, `4` UMTS, `5` 4G, `6` LTE, `7` 5GE, `10` 5G, `11` 5GPlus, `12` 5GUWB, `13` 5GUC), installed via `updateDataWithBlock:` (`[data setEntry:entry forKey:@"cellularEntry"]`).
   - **Bootstrap namespace trap (`sweet-bars.m:8-12`):** `com.apple.systemstatus.publisher` is vended by **SpringBoard in the user-session bootstrap namespace** (a root system-domain lookup hits `systemstatusd` and fails `"Server connection rejected due to missing entitlement"`). Must run in-process inside SpringBoard OR re-exec with SpringBoard's `TASK_BOOTSTRAP_PORT` + entitlements `com.apple.systemstatus.publisher` / `com.apple.systemstatus.publisher.domains = ["status-bar-overrides"]`. Also install updated signed binaries via `NAME.new` + `mv` (`rename`) to avoid stale cached signature rejections (`sweet-bars.m:20-22`).
4. **Bare-metal `CommCenter` / QMI lessons if ever adding virtual QMUX (`ios-redfin` & `ios-guacamole`, `MIT`, `[F]`):**
   - `ios-redfin` (`abpbridge.c:65-70`): if NAS SysInfo precedes BSP activation `0xe2 0xb00c` (`kProvisioned`), CommCenter latches `kEmergencyOnly` ("No Service / SOS"); hold NAS ind >=500ms after activation or trigger MNC=999 blip.
   - `ios-redfin`: sanitize raw 1-byte modem TLV `0x26` in NAS SysInfo (`boost::optional::get` crash), and return `*out_ptr = 1` on Sandbox op `2` for `seatbelt-profiles` so `MessagesBlastDoorService` unpacks incoming SMS (`1292`).
   - `ios-guacamole` `xnu/ios27/xnu12377-cell1.diff`: on `xnu-12377`/iOS 27.2, `SweetABP` returns `capabilities::abs::shouldBoot() -> 0` and fires `0xe3ff8000` reset notification 10ms after `AppleBaseband` sel 0/1 to prevent CommCenter 400% CPU spin.

---

### 3.2 Sensors, Auto-Brightness & GNSS / `locationd` (`@sensors-gps`)

1. **AOSP `ISensors` v2 (`8cdc9f2e...`, `Apache-2.0`, `[F]`):**
   - **1-based ordinals:** `1: activate`, `2: batch`, `3: configDirectReport`, `4: flush`, `5: getSensorsList`, `6: initialize(MQDescriptor<Event,SynchronizedReadWrite>, MQDescriptor<int,SynchronizedReadWrite>, ISensorsCallback)`, `7: injectSensorData`, `8: registerDirectChannel`, `9: setOperationMode`, `10: unregisterDirectChannel`.
   - **`EventQueueFlagBits`:** `EVENT_QUEUE_FLAG_BITS_READ_AND_PROCESS = 1 << 0`, `EVENT_QUEUE_FLAG_BITS_EVENTS_READ = 1 << 1`, `WAKE_LOCK_QUEUE_FLAG_BITS_DATA_WRITTEN = 1 << 0`, `WAKE_LOCK_TIMEOUT_SECONDS = 1`.
   - **`Event` (`@FixedSize`):** `{ long timestamp; int sensorHandle; SensorType sensorType; EventPayload payload }` (union containing `Vec3 { float x,y,z; SensorStatus status }`, `Vec4`, `Uncal`, `float scalar`, `long stepCount`, etc.).
2. **AOSP `IGnss` v4 (`3552d3a7...`, `Apache-2.0`, `[F]`):**
   - **Verified 1-based ordinals (26 methods total, unchanged vs v3):** `1: setCallback`, `2: close`, `3..13: getExtension*` (`Psds`, `GnssConfiguration`, `GnssMeasurement`, `GnssPowerIndication`, `GnssBatching`, `GnssGeofence`, `GnssNavigationMessage`, `AGnss`, `AGnssRil`, `GnssDebug`, `GnssVisibilityControl`), **`14: start`**, **`15: stop`**, `16: injectTime`, `17: injectLocation`, `18: injectBestLocation`, `19: deleteAidingData`, `20: setPositionMode`, `21: getExtensionGnssAntennaInfo`, `22: getExtensionMeasurementCorrections`, `23: startSvStatus`, `24: stopSvStatus`, `25: startNmea`, `26: stopNmea`.
   - **`IGnssCallback` v4 (`1..11`):** `1: gnssSetCapabilitiesCb`, `2: gnssStatusCb`, `3: gnssSvStatusCb`, `4: gnssLocationCb(GnssLocation)`, `5: gnssNmeaCb(long timestamp, String nmea)`, `6: gnssAcquireWakelockCb`, `7: gnssReleaseWakelockCb`, `8: gnssSetSystemInfoCb`, `9: gnssRequestTimeCb`, `10: gnssRequestLocationCb`, `11: gnssSetSignalTypeCapabilitiesCb`.
   - **`GnssLocation` fields:** `int gnssLocationFlags` (`HAS_LAT_LONG=1`, `HAS_ALTITUDE=2`, `HAS_SPEED=4`, `HAS_BEARING=8`, `HAS_HORIZONTAL_ACCURACY=16`, `HAS_VERTICAL_ACCURACY=32`, `HAS_SPEED_ACCURACY=64`, `HAS_BEARING_ACCURACY=128`), 9 `double`s (`latitudeDegrees`, `longitudeDegrees`, `altitudeMeters`, `speedMetersPerSec`, `bearingDegrees`, `horizontalAccuracyMeters`, `verticalAccuracyMeters`, `speedAccuracyMetersPerSecond`, `bearingAccuracyDegrees`), `long timestampMillis`, `ElapsedRealtime { int flags (HAS_TIMESTAMP_NS=1, HAS_TIME_UNCERTAINTY_NS=2); long timestampNs; double timeUncertaintyNs }`.
3. **Qualcomm SEE (`QMI 400`) & QMI LOC (`0x10`) vs Hosted Bridges (`[F]`/`[I]`):**
   - **`ios-redfin` (`MIT`, `phone/sensors/sns.h`, `sensor.c`):** `libssc`/QSH speaks QMI service `400` (`SNS_CLIENT_REQ 0x20`, `SNS_CLIENT_REPORT_IND 0x21`, `SNS_CLIENT_JUMBO_IND 0x22`) over `AF_QIPCRTR` carrying protobuf `sns_client_request_msg` (`suid {abababab...}` lookup `msg_id 512/768`, `513` streaming sample rate, `514` on-change for `"ambient_light"` / `"proximity"`, `10` disable; `"accel"`, `"gyro"`, `"mag"`, `"pressure"`). On One UI, `sensorservice` + Android `ISensors` v2 (`hal/fmq.rs`) avoids contending with QSH directly while reading the same underlying SM8650/SM8750 SEE hardware (`[I]`).
   - **`ios-redfin` (`MIT`, `phone/locd/pdsemu.h`, `loc.c`):** QMI LOC service `0x10` (`LOC_REG_EVENTS 0x0021` `evmask=0x183`, `LOC_START 0x0022`, `LOC_STOP 0x0023`, `LOC_IND_POSITION 0x0024`, `LOC_GET_ENGINE_LOCK 0x003b`). Matches `libqmi` `qmi-service-loc.json` (`0x0024` = `Position Report` indication) `[F]`. Note: Android owns SELinux/QRTR modem lock arbitration on hosted phones, making **`IGnss` v4 (`IGnssCallback` `gnssLocationCb`)** the right host GPS source (`[I]`).
4. **Three OSS Patterns to Inject GPS into iOS `locationd` (`[F]`):**
   - **Option A (`akshaynexus/iOSPlus10` `negroni-locd.m`, `coreycusick/ios-guacamole` `simloc.m`, `MIT`):** Guest daemon uses `CoreLocation` private `CLSimulationManager` (entitlement `com.apple.locationd.simulation = true`; enable switch `com.apple.locationd.authorizeapplications = true`). Call order: `stopLocationSimulation` -> `clearSimulatedLocations` -> `appendSimulatedLocation:loc` -> `flush` -> `startLocationSimulation` -> `flush`; use a 3s staleness window (`stopLocationSimulation` on idle so `locationd` stops repeating the last simulated coordinate). Cleanest fit for OneiOS hosted `IGnss` fixes (`[I]`).
   - **Option B (`DenialOfGravity/ios-redfin` `pdsemu.c`, `MIT`):** QMI PDS (`0x06`) emulation (`SET_EVENT_REPORT 0x0001`, `SET_DEFAULT_TRACKING_SESSION 0x002a`, `SET_AUTO_TRACKING_STATE 0x0031`, `CANCEL_ONGOING_SESSION 0x0084` -> `EVENT_REPORT_IND 0x0001` with TLV `0x12`=0 and exact **105-byte (`0x69`)** LE TLV `0x13` `parsedPositionData` where offset `0x68` operating mode must be `0`, `1`, or `2`). Requires QMUX transport in guest.
   - **Option C (`hakios-xnu-kernel/components/location/`, `APSL-2.0`):** `libolaf.dylib` (`gpsd` `ForceGnssDeviceLibraryName` 62-slot `gnss::Device` C++ vtable, `0xd0`-byte `gnss::Fix`). **Vital iOS 26/27 `locationd` hang fix:** `CLMescalSigner::initInSilo:` blocks forever waiting on `com.apple.fairplayd.versioned` unless `fairplayd.versioned` replies cleanly (`KERN_FAILURE`/`1102`) or `initInSilo:` is stubbed (`nil`), plus `CoreGPS.isAvailable()` -> `true`.
5. **Motion / Auto-Brightness HID & Demand-Gating Fixes (`[F]`):**
   - `ios-redfin` `1031-redfin-orientation-sensor-time-child.patch`: Orientation HID events MUST carry vendor child `{0xff15, 2}` 8-byte timestamp (`CLOrientationNotifier::sensorTimeFromHidChildEvent`), else `locationd` drops events as stale.
   - `UniXNU-droidvm` (`BSD-2-Clause-Patent`) `DroidVMMotionHid.inc` & `DroidVMSensorProcessor.cpp`: Staged motion HID services + `AppleSPUHIDDeviceUserClient` (`7ACF5332-1A35-4893-87CB-BA64E1887FAE`, `open` type `'ashd'`, sel `0..6` stub) prevents `backboardd`/`SpringBoard` crashes on `locationd` restart; `ReportInterval` demand-gates host polling.
   - `ios-redfin` `1520-redfin-auto-brightness-nits-and-als-rate.patch`: Publishes `"new-backlight-architecture"=true` + 101-entry Q16.16 `backlight-marketing-table` (2..500 nits), handles `"brightness-nits"`, and rate-limits ALS events (`SweetHIDALS::post`) to client `ReportInterval` us (`1298` adds 15ms cached wake repost for `CoreBrightness` 250ms first-sample timeout).

---

### 3.3 Camera, Torch & SM8750 Audio (`@cam-torch-mic`)

1. **AOSP Camera AIDL v2 -> v3 Diff (`[F]`):**
   - `ICameraProvider` v3 (`261437c3...`): `1..7` **0 changes vs v2**.
   - `ICameraDevice` v3 (`ac7c7f74...`): `1..9` unchanged (`2: getPhysicalCameraCharacteristics`, `7: setTorchMode`, `8: turnOnTorchWithStrengthLevel`, `9: getTorchStrengthLevel`); appends `10: constructDefaultRequestSettings`, `11: isStreamCombinationWithSettingsSupported`, `12: getSessionCharacteristics`.
   - `ICameraDeviceSession` v3: `1..11` unchanged (`2: configureStreams`, `8: processCaptureRequest`); appends `12: configureStreamsV2`. `HalStream` v3 appends `boolean enableHalBufferManager`.
   - Exact `CameraMetadataTag` IDs (`CameraMetadataSection.aidl`): `ANDROID_FLASH_START = 0x40000` (`ANDROID_FLASH_MODE = 0x40002`, `STATE = 0x40005`, `STRENGTH_LEVEL = 0x40006`, `SINGLE_STRENGTH_MAX_LEVEL = 0x40007`, `SINGLE_STRENGTH_DEFAULT_LEVEL = 0x40008`, `TORCH_STRENGTH_MAX_LEVEL = 0x40009`, `TORCH_STRENGTH_DEFAULT_LEVEL = 0x4000a`); `ANDROID_FLASH_INFO_START = 0x50000` (`AVAILABLE = 0x50000`, `CHARGE_DURATION = 0x50001`, `STRENGTH_MAXIMUM_LEVEL = 0x50002`, `STRENGTH_DEFAULT_LEVEL = 0x50003`).
2. **iOS 27 Capture Stills, Torch & Metal/Kryo Hooks (`[F]`):**
   - `coreycusick/ios-guacamole` (`MIT`, `userland/camera/camera_device.c:1107-1162`): iOS 27 NRF still capture (capture type 10) requests **5 frames** (`UnifiedBracketedCaptureParams` [4 frames] + `PreBracketFrameCaptureParams` [+1], plus `BracketedCaptureOverrides` array length capped `<= 16`). Returning 1 frame hangs capture. *(Already implemented in `OneiOSCaptureDevice.c` by `@cam-torch-mic`, board `#23` `[F]`.)*
   - `capture_hooks.c` (`ios-guacamole`, `MIT`): Two additional iOS 27 `cameracaptured` traps to watch: (a) `-[CMMTLDevice newBufferWithIOSurface:]` in `BWNRFProcessorController` if `OneiOSMetal` lacks that SPI (`capture_hooks.c:535-541`), and (b) `STFLinearAlgebra` `_allocateMemory:commandBuffer:` + `prewarm:nWeights:nPoly:` returning `sgetrfWorkSpaceLength == 0.0` (`-73465`) when neither AMX nor SME2 commpage bit is set (`capture_hooks.c:597-619`, relevant to Kryo/Oryon CPUs if NRF ToneMapping/STF runs on CPU).
   - `Jesvi-iOS` (`MIT`, `tools/camera/REAR-CAMERA.md`): Rear LED flash on `StillImageCaptureNow` when `FlashMode == ForceFlashOn` (front uses screen flash).
3. **SM8750 Audio Notes (`[F]`):**
   - `hakios-arm64e-dada` (`SM8750`): ADSP AudioReach + CS35L43 speaker output works bare-metal; mic WIP.
   - OneiOS hosted SM-S938U read-only check (`@cam-torch-mic` `#23`): `Built-In Mic`, `Built-In Back Mic`, `Built-In 2 Mic` present on `primary input` / `mmap_no_irq_in` (`8k..48k Hz`, `PCM_16`), and Android 17 moved `AudioSystem::*VolumeIndexForAttributes` symbols from `libaudioclient.so` to `libaudiobase.so`.

---

### 3.4 Keystore2 & iOS 27 Passcode / ACM (`@keystore-passcode`)

1. **AOSP `android.system.keystore2` v5 -> v6 (`b115fcb5...`, `Apache-2.0`, `[F]`):**
   - `IKeystoreService` (`1..10`), `IKeystoreSecurityLevel` (`1..6`), `IKeystoreOperation`, and every parcelable (`KeyDescriptor`, `KeyMetadata`, `KeyEntryResponse`, etc.) are **100% unchanged**.
   - `ResponseCode.aidl` only appends `TOO_MANY_APP_KEYS = 29` and `TOO_MANY_APP_KEYS_SDK37 = 30` (note `runtime/keystore-tee/src/keymint.rs` currently handles `KEY_NOT_FOUND = 7`).
2. **iOS 27.2 Working Passcode Protocol (`ios-guacamole` `a228b5a1`, `MIT`, `[F]`):**
   - `xnu/ios27/xnu12377-passcode.diff` proves 4 critical iOS 27 differences vs iOS 16 (`ios-redfin` `1195`–`1197`, `1214`):
     1. **`ACMEncryptDataEx` mode 2 wrapping (`SweetACM.cpp` + `sweet_passcode.c:319`):** Settings/`profiled` wraps passcode `key 7` inside a **16-byte ACM context** as `0x02 | IV(16B) | ciphertext | tag(16B)` using **AES-256-GCM** with `HKDF-SHA256(ikm = key-13 seed [32B], salt = 16B ACM context, info = "acm_transport")`. Storing raw 16-byte context ID breaks SpringBoard unlock.
     2. **`aks_change_secret(_se)` (sel `15`, 11 scalars):** iOS 27 `keybagd` (`KBChangeSystemNonSeSecret`) checks **`scalarOutput[0] != 0`** (e.g. temp bag handle `0x51`); returning `0` causes `"temp handle is invalid: 0"` -> `"Failed to set new passcode"`.
     3. **`aks_verify_password(_with_acm)` (sel `42`, 5 scalars):** iOS 27 sends packed `{ u32 count, u32 ilen, bytes[ilen] }` by **user address** (`scalarInput[2..3]`, empty struct `[handle, memento, ua, len, with_acm]`) during "Change Passcode".
     4. **`IOMemoryDescriptor::prepare()` / `complete()`:** XNU 12377 panics `keybagd` if `structureInputDescriptor`/`structureOutputDescriptor` or ACM descriptors are read/written without `md->prepare()` and `md->complete()`. Also `SweetACM` returns 512 zero bytes for type-1 `VerifyPolicyAndCopyRequirementEx` or fails `-16`.
   - From `ios-redfin` (`1195`–`1197`, `1214`): `SpringBoard` (`SBFMobileKeyBag`) requires `messageClients(0xe3ffd00d)` on lock/unlock/passcode changes (`0xe3ffd00f` first unlock), and **`aks_assert_hold` (sel `26`, type `2`) MUST return `kIOReturnNotPermitted` when locked** so `MKBDeviceLockAssertion` cannot bypass lock-screen passcode UI!
   - `vphone-icloud` (`PASSCODE.md`, `MIT`) documents SEP `sks` setting KDF type `8` (`change-secret failed e00002ce`) on Settings passcode creation if SEP expects hardware KDF wrapping; hosted `OneiOSKeyStore` avoids SEP by running in-kernel (`[I]`).

---

### 3.5 App Store, FairPlay, Anisette & Sandbox (`@store-anisette`)

1. **`containermanagerd_system` (`bsd 381 ENOTSUP`, `bsd 170 ERANGE`) & Sandbox (`[F]`/`[I]`):**
   - `Lakr233/vphone-cli` (`KernelCustomFirmwarePatchContainerUpcall.swift`, `MIT`): iOS 27 **deleted the kernel `HOST_CONTAINERD_PORT` MIG upcall** at exec (`_hook_cred_label_update_execve`).
   - **Critical architectural contrast:** `ios-redfin` (`0924`/`1011`/`1292`), `ios-guacamole`, `iOSPlus10`, and `hakios` replace Apple's `Sandbox.kext` with an open-source stand-in policy (`sweet_amfi`/`minisandbox`), answering op `2` (`*out_ptr = 1` for `seatbelt-profiles`), op `4` (`CFFIXED_USER_HOME=`), op `5` (issue), op `6` (consume). OneiOS loads Apple's **real `Sandbox.kext`**, so `bsd 381 errno 45` (`SYS___mac_syscall("Sandbox", ...)`) is real `Sandbox.kext` returning `ENOTSUP` (e.g. `syscall_container_map` against Data volume lacking `MNT_CPROTECT` / missing MAC entitlement; meanwhile `bsd 170 errno 34` is `SYS_csops_audittoken` short-buffer `ERANGE` probe, see `0034-syscall-failures.patch` & [userland.md](userland.md)).
   - `ios-guacamole` `xnu/ios27/xnu12377-cpemul-vfs.diff` (`MIT`): Emulates `MNT_CPROTECT` in `statfs`/`vfs_attrlist` + `com.apple.sweet.cpclass` xattr in `VNOP_GETATTR`/`SETATTR` — directly addresses why Apple subsystems checking Data volume content protection hit `ENOTSUP` (`[I]`).
2. **`fairplayd.H2`, `adid` (`-43004` / `-45061`), and `AvpFairPlayDriver` (`[F]`/`[I]`):**
   - `hakios-xnu-kernel/components/apple-id/first-generation/inject_fairplay.c` (`APSL-2.0` per `NOTICE.md`): `fairplayd.H2` inline-syscalls (`open` feature flags, `sysctl` by number x33, `__mac_syscall` AMFI `0x5a`/`0x60` & Sandbox x12) and returns `exit(0)` cleanly before ever calling `IOServiceMatching` when its hidden environment/kobject gates fail. Also `inject_kc.c` notes rewriting `akpu` (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`) -> `cku` prevents `-25293` keychain rejection for `com.apple.gs.icloud.storage.buy` when no passcode is set.
   - `UniXNU-sheng/package/BootWatchdogPolicy.c` (`MIT`): Boot-arg `vmm-hide=adid,fairplayd,fairplaydeviceidentityd,akd` hides `kern.hv_vmm_present` from those 4 daemons specifically while keeping normal VM flags for AMFI.
   - `vphone-icloud` (`FAIRPLAY-DEVICE.md`, `STATUS.md`, `vphone-cli-mig-filter.patch`, `MIT`): Even with Apple's own macOS `VZMacPlatformConfiguration._setFairPlayEnabled:` -> guest `AvpFairPlayDriver` (`adid` stays running, generates Anisette headers), Apple's server rejects the VM device identity with **HTTP 440 / `-3000076`**; additionally `accountsd` App Store sign-in needs both `AMSMescalFairPlay` (`fairplayd.H2`) AND `AMSAnisette` type 2 (`com.apple.adid`, failing `-45017`/`-45061`/`-43004`), and Sandbox MIG kobject filtering (`syscall-mig`) blocks `mach_vm_remap` (`317`) on `adid` and `thread_resume` (`247`) on `accountsd`.
   - **Cross-ref OneiOS 2026-12-06 root-cause note:** See `kernel/patches/oneios-hosted/fairplay/README.md` (`com_apple_driver_FairPlayIOKit` vs `AvpFairPlayDriver`, sel `21/22/23/26/40`, `atexit()`/`destructor` guard).

---

### 3.6 SM8750 Bringup, Bluetooth AIDL v1, AWDL / Wonder 1.6+ & Zero-Copy Display (`@s25u-bt-awdl-disp`)

1. **AWDL ioctl `293` & Wonder 1.6+ Timing (`ios-on-switch-lmao`, `SPDX: BSD-2-Clause-Patent`, `[F]`):**
   - `awdl_apple80211.h:54` defines `293` = **`A80211_IOC_COMPANION_SKYWALK_IF_CREATE`** (used by `wifip2pd` to create Skywalk companion `llw0`/`llw1` interfaces, also documented in `iOSPlus10/docs/airdrop-plan.md`). Returning `EOPNOTSUPP` (without log spam, matching `OneiOSAwdl.cpp:701` & `awdl_apple80211.c:581`) is confirmed correct.
   - `awdl_core.c:5-10` provides parent sync TSF math `rx_tsf - (phy_tx_time - target_tx_time) + counter_TU` for Wonder 1.6+ `GET_MAC_TSF` / `SET_CHANNEL_SCHEDULE_REQ`.
2. **Zero-Copy Display (`droidvm-meta-repo/plans/DISPLAY_PIPELINE_DECOUPLING.md` §4.7, `GPL-2.0` design reference only `[F]`/`[I]`):**
   - **"Gralloc is the sole minter":** On Qualcomm SM8650/SM8750, QTI mapper validates its proprietary `private_handle_t` inside `AHardwareBuffer_createFromHandle` — wrapping guest/udmabuf memory into a synthetic `native_handle` causes `Skia` abort / `surfaceflinger` crash. Zero-copy requires **host-minted AHB/dmabuf** exported into the guest (`XHDB` `SCM_RIGHTS`) and paired `acquire_fence` (`ASurfaceTransaction_setBuffer`) + `take_flip_completion_fence` release fence before guest buffer reuse.
3. **SM8750 (`Adreno 830` / `nt37801` / BT AIDL v1) Hardware Facts (`[F]`):**
   - `hakios-arm64e-dada` / `UniXNU-dada` / SM8750 OneiOS forks ([s25.md](s25.md), [gpu.md](gpu.md)): **Adreno 830 (`Adreno830v2`, `0x44050000`, `gpu_id 6850`)** uses `192 GiB` VA, `12288 KiB` GMEM; Turnip a8xx uses `has_double_pvtmem_size_quirk = True` (`QCTDD10982019`, `a8xx_gen1` only) and `has_fs_tex_prefetch = False` (`a8xx_base`), large indexed constants -> blob (`hakios-arm64e-dada` `M2V-NEXT.md` `0101`), `NCTX_NO_WAITTS=1` (`TIMESTAMP_EVENT(FENCE)`) paired with `drm2kgsl` `0013` (sync-file fence fix removing `virgl_fence_set_fd`), and `udmabuf` `ENOMEM` chunk splitting (`gpu3d.rs`).
   - **Panel (`nt37801`):** DSI command mode with DSC (`1440x3120` 120/80/60/48/30/24/10 Hz) requires DPU kick/autorefresh and WQHD+ active on One UI before switching (HD+ breaks 1:1 scaling).
   - **BT AIDL v1:** Verified SM-S938U `IBluetoothHci/default` v1 `.hash` `f0eb2eb6d3b970cef8fb1b6e22c4ec39a4da5119` (`1..6`, already implemented in `runtime/bridges/bt/hci_hidl.rs` & `aidl_parcel.rs` by `@s25u-bt-awdl-disp`).

---

## 4. License Hygiene & Repo Guardrails

1. **Zero GPL/APSL leakage into MIT Rust crates (`[F]`):** `droidvm-meta-repo` (`GPL-2.0`), `iOSPlus10` `0347/0389/0395` (`GPL-2.0`/`GPL-3.0`), `mapple_{gpu_mali,splitboot}` (`GPL-3.0`), `ios-on-switch-lmao` non-`BSD-2-Clause-Patent` parts (`GPL-2.0`), and `hakios-xnu-kernel` `components/{apple-id,location}` (`APSL-2.0` per `NOTICE.md`) must never be copied into MIT `runtime/` crates. Read for protocol facts and implement cleanly from specs.
2. **Fork repos without root `LICENSE*`:** Treat `YumikoHayamato/OneiOS`, `YMGPwcca/OneiOS`, `Clysmic590/OneIOS-s25plus`, `NoNameBuilder/OneiOS`, and `lopro104/hakios_device_google_sunfish` as unverified for license outside OneiOS-derived MIT files unless individual files carry `SPDX-License-Identifier`.
3. **Zero Apple binaries / firmware in git:** Never commit IPSWs, cryptexes, `kernel.kc`, device trees, or Qualcomm firmware dumps (`redfin`/`dada`/`vphone-icloud` exclusion rules align with OneiOS).
4. **Preserve S24 Ultra defaults:** All SM8750 / AIDL v3+ adaptations stay behind `host_device.rs` device gating or negotiated version checks until A/B phone-boot verified.
