# Cellular: mobile data, SIM, SMS, calls and eSIM for iOS (feasibility and plan, 2026-12-05)

The owner, 2026-12: "see if we can enable SIM control and eSIMs and SIM data and whatnot". This file holds what the
phone and iOS 27 have, what of it is feasible on the hosted design, in what order, and what was built. Marks: **[F]**
read on the phone or in a file with the command given; **[I]** inference; **[U]** unknown until a phone session;
**[E]** an effort estimate (a guess, in working days of one agent with phone access).

**Status (2026-12-09).** By default iOS still has no Apple baseband node in the device tree, so CommCenter runs as
`CommCenter-noncellular` ([userland.md](userland.md) section 4), with opt-in Phase 2 `cell-baseband=1` (`oneios-baseband=1`) virtual `AppleBaseband` + `qmux1` remaining host-tested only (off by default). Phase 1 `pdp_ip0` (`oneios-pdp=1`), `qrtr_rf`, live 5G cellular browsing, native Apple `Settings -> Cellular` (`PSUICellularController`), native `FTMInternal-4`, and `6/6` Attempt-1 `611` VoLTE/VoNR calls across both 5G NR SA and LTE-only (`SUBSCRIBE`/`NOTIFY`, persistent XFRM IPsec SAs, bidirectional AMR-WB RTP + `oneios-audio --voice`, `0` `callservicesd` crashes, clean `CANCEL` + pill dismissal) are now live-verified through **Boot 21 (`v0.1.68-s25u.21`, `92ea4f32`, kernel `s25u14` `3e549d955e014c9d`)** across S24 Ultra (`SM-S928B`, AIDL v2, unchanged) and S25 Ultra (`SM-S938U`, `pa3q`, Android 17 / One UI 9.0, AIDL v3):
1. **Stage 1 (`phone sim` + `xnuhost` `cell:` line + 464XLAT/CLAT NAT + Option 26 MTU + bound `DnsRelay`):** `onecell-parse` (`runtime/bridges/cell/parse/`)
   is wired into `oneios-tool phone sim [status|esim|probe]` (privacy-safe SIM1/SIM2 + active/stored eSIM counts +
   `wifi=cell` verdict; strips all ICCID/IMSI/EID/phone numbers/cell IDs) and into `xnuhost`
   (`runtime/xnuhost/src/session/bridges.rs`) so `wifi=cell` (and `cell-iradio=1` on `galaxy-s25-ultra`) runs both
   `ip -4 route get 1.1.1.1` and `ip -6 route get 2606:4700:4700::1111`, parses `Snapshot::parse_session_with_v6`, and
   logs a lasting `cell:` summary & uplink verdict at session start (safe with zygote stopped). On `galaxy-s25-ultra`,
   `wifi-cell-if-no-wifi` and `cell-iradio` default ON in `bridges.rs` (overridable via `xnuhost.conf` `=0`, leaving
   `galaxy-s24-ultra` defaults 100% unchanged). `runtime/bridges/net/oneios-net.sh` handles both direct 464XLAT
   (`rmnet_data7`, MTU 1436, `TCPMSS --clamp-mss-to-pmtu`, `/data/misc/net/rt_tables` lookup) and `v4-<base>` CLAT
   overrides (even when `wlan0` is still present, resolving `<base>`'s table without pinning `follow()`), while
   `onebridges::net` advertises DHCP Option 26 (`Interface MTU`), caps UDP DNS responses to the tap MTU (`1408` bytes
   at MTU `1436`), binds `DnsRelay` via `SO_BINDTODEVICE` (`ip rule 11000` `oif`) with unbound fallback, and prefers
   carrier IPv4 DNS from `SetupDataCallResult`.
2. **Stage 2 (Direct Android Stable AIDL `IRadio*` v2 + v3 host client, `IRadioMessaging`, APN discovery, & data-call recovery):** `runtime/bridges/cell/`
   (`onecell` + `cellctl`) implements a static AIDL client over `onebridges::hal::{aidl, binder}` for Samsung
   `rild`'s `android.hardware.radio.{modem,sim,network,data,messaging}.IRadio*/slot1` & `/slot2` plus
   `IRadioConfig/default` — accepting **both version 2** (verified read-only against live `SM-S928B` `rild`, 2026-12-06)
   **and version 3** (verified read-only against live `SM-S938U` `rild`, 2026-12-06), keeping S24 Ultra v2 defaults 100%
   intact. Covers `setResponseFunctions`, `getBasebandVersion`, `getIccCardStatus`, `getOperator`,
   `getDataRegistrationState`, `getSignalStrength`, `getDataCallList`, `setPreferredDataModem`, `setDataAllowed`,
   `setDataProfile`, `setInitialAttachApn`, `setupDataCall`, `deactivateDataCall`,
   `IRadioMessaging`, `AccessNetwork::from_radio_tech`, and `SetupDataCallResult` IPv4/gateway/DNS/MTU extraction.
   Before `setupDataCall`, `onecell::apn` probes explicit override -> `/data/user_de/0/com.android.providers.telephony/shared_prefs/`
   -> `/data_mirror/data_de/null/0/com.android.providers.telephony/shared_prefs/` (visible inside `xnuhost`'s `/data`
   bind-mount namespace) -> `getprop ril.attach.apn{slot}` -> empty fallback, matching on SIM home numeric
   (`imsi_prefix.starts_with(rec_numeric)` so e.g. AT&T SIM `310280` registered on PLMN `310410` matches `nrphone`, using
   registered PLMN only as a soft tie-breaker and never logging MCC/MNC), plus `resolve_ims_profile_from_dir()` for IMS
   records. `RadioClient` also implements `IRadioSim.getImsiForApp(serial, aid)` (redacting `AppStatus.aid` in `Debug`
   and volatile-zeroizing the raw IMSI immediately after extracting `<=6` prefix digits) to populate Samsung `rild`'s
   internal `GetImsi()` cache, registers `IRadioConfigResponse`/`IRadioConfigIndication` when calling
   `setPreferredDataModem` (waiting bounded for its response instead of racing `setDataAllowed`), and `bridges.rs`
   resolves APN *after* `RadioClient::open()` + `refresh_all()` + `get_imsi_prefix_for_slot()` (restoring volatile
   `gsm.sim.operator.numeric` on that slot only if empty, never touching `persist.*`).
   When `wifi=cell` starts (or when `rild` kept an `Active` or `Dormant` data call whose Linux route disappeared, or when
   `ArbitratorCtx` promotes `en1` on registration), `bridges.rs` brings up both IPv4 and IPv6-only active/dormant links
   without re-calling `setupDataCall` every 15s (filtering out pre-existing IMS calls, writing `0` to
   `/proc/sys/net/ipv4/conf/<ifname>/rp_filter`, falling back to `default dev <ifname>` when `via <gw> onlink` fails,
   matching `uidrange 0-0` identically in `ip rule del`/`add` for both `11000` and `uid 0` DNS `11050` rules, keeping
   Stage 3 `en1` arbitration free of 60s `net_follow` interference, and logging clearly when an IPv6-only call lacks `v4-*`
   464XLAT), then tears owned data calls down cleanly before `RadioClient::close()`.
3. **Stage 3 (Host `en1` arbitration + DT plumbing implemented & unit-tested; guest `OneiOSEthernet` driver pending):**
   - `runtime/bridges/devices/virtio_net.rs`: adds `create_with_link` advertising `VIRTIO_NET_F_STATUS` (bit 16) with
     `NetHandle::set_link_up(bool)` raising `ISR_CONFIG` on carrier transitions without altering `en0`'s `NET_F_MAC`-only
     features or `take_ring_waits()` tracker.
   - `runtime/xnuhost/src/session/bridges.rs`: under `Wifi::Auto`, wires `DeviceKind::Ethernet` (`/arm-io/ethernet`,
     `en1`, `oneios0` tap + NAT) beside real `wlan0` (`en0`) when `cell-iradio=1`, driven by `CellUplinkArbitrator`
     (`arbitrate_en1` + `wlan::set_link_watch` + `RadioClient` + `setupDataCall` recovery + `CellLinkGuard` +
     `UserDataEnabled` toggle handling) so `en1` holds carrier down while `en0` is Wi-Fi-associated (or user toggled
     cellular data off) and comes up automatically when Wi-Fi disconnects and cellular data is allowed. Guest
     `OneiOSEthernet` driver on `/arm-io/ethernet` is pending (`@os-stability`).
4. **Stage 4 (Guest + host `OB_CH_CELL` + bidirectional toggle + `userland/cellui/`, proved live on SM-S938U Boots 4–7):**
   - `drivers/cell/` (`oneios_cell_proto.h`, `OneiOSCell.c`, `tests/host.sh`): `OB_CH_CELL` (`9`) v2 protocol
     (`84`-byte `struct ob_cell_state`, adding sanitized zero-PII `baseband_version[32]` and `OB_CELL_FLAG_DATA_ENABLED =
     1u << 8` enabled by default, backward-compatible with v1 `52`-byte decode, plus `OB_CELL_SET_DATA = 3` /
     `struct ob_cell_set_data` 8 bytes and portable `OB_CELL_IOC_SET_DATA`), boot-arg gate `oneios-cell=0`, read-only
     `sysctl kern.oneios_cell_state`, writable `sysctl kern.oneios_cell_data_enabled`, and `/dev/oneios-cell` (`0444`,
     supporting `OB_CELL_IOC_SET_DATA` on read-only fds).
   - `runtime/bridges/proto/bridge.rs`, `bridge_dev.rs` (`CellStatus`), and `xnuhost` (`bridges.rs`): always start
     `OB_CH_CELL` + `RadioClient` when `cell-iradio=1` (`galaxy-s25-ultra` default) even while `wifi=auto` owns `en0`,
     pushing sanitized `ObCellState` v2 (strictly zero PII; `>=10`-digit tokens scrubbed from `baseband_version`) and
     forwarding guest `OB_CELL_SET_DATA` toggles to `CellUplinkArbitrator` (`en1` down + `deactivateDataCall` / re-allow).
   - `userland/cellui/` (`OneiOSCellUI.m`, `cellui_map.h`, `build.sh`, `tests/host.sh`): compiled & ad-hoc signed
     `arm64e` Mach-O `/System/Library/Extensions/liboneios-cellui.dylib` (`com.oneios.cellui`) for `SpringBoard`
     (`STStatusBarOverridesStatusDomainPublisher` + `STTelephony*`) and `Preferences` (About `Carrier`/`Modem Firmware`
     + read-only `Cellular` summary), injected via `0128-hosted-dyld-inject-multi.patch` (`/chosen/xnuhost cell-ui=1` or
     `(/private/var/oneios/enabled/cellui` or `oneios-cell-ui=1`, kill-switched by `oneios-cell=0`/`oneios-cell-ui=0`).
     Boot 4 (`R5CXC3LHCEZ`) proved status bar 5G NR / bars / operator + Settings Cellular live; Boot 5 proved
     `Preferences -> General -> About` opened without crashing (`Modem Firmware: S938USQUDDZJB`); **Boot 7 (`df44575f`)
     proved identity-preserving `CELLUI_CARRIER_ACTION_OVERRIDE_VALUE` live with `0` `Preferences` crashes, displaying
     `Carrier: AT&T` (`PSGAboutDataSource -_carrierVersion: overrode Carrier -> AT&T`) alongside `Modem Firmware:
     S938USQUDDZJB`**.
5. **Stage 5 (Opt-in SMS + VoLTE/IMS + CallKit voice over `OB_CH_CELL` — live-verified in SM-S938U Boots 5–7):**
   - `drivers/cell/` (`oneios_cell_proto.h`, `OneiOSCell.c`, `tests/host.sh`): extends `OB_CH_CELL` with `2056`-byte
     `struct ob_cell_ipc_frame` multiplexing `/dev/oneios-cell-sms` (minor `1`, `0666`) and `/dev/oneios-cell-voice`
     (minor `2`, `0666`) for `OB_CELL_SMS_{TX,TX_RESULT,RX,RX_ACK}` (`4..7`) and `OB_CELL_VOICE_{CMD,EVENT,IMS_STATUS}`
     (`8..10`), gated by `oneios-cell=0`.
   - `runtime/bridges/cell/src/` (`sms_pdu.rs`, `sms_bridge.rs`, `iradio_voice.rs`, `ims/*`, `voice_bridge.rs`): adds
     GSM 03.40/03.38/UCS-2 SMS codec + `IRadioMessaging` (`getSmscAddress` `8`/`9`) + optional `ImsSmsSender` fallback,
     `IRadioVoice` v2/v3 + ISIM AKA + `ims` PDN / `NETLINK_XFRM` IPsec ESP / TS 24.229 SIP UA / RTP (including `flags & 1`
     silent comfort-noise mode).
   - `runtime/switches/src/lib.rs`, `runtime/loader/src/machine.rs`, `runtime/xnuhost/src/{config.rs,session/bridges.rs}`,
     and `0128-hosted-dyld-inject-multi.patch`: opt-in `cell-sms=0|1` & `cell-voice=0|1` switches (`default: false`),
     injecting `/System/Library/Extensions/liboneios-cellsms.dylib` (`imagent`, `MobileSMS`) and
     `/System/Library/Extensions/liboneios-cellvoice.dylib` (`callservicesd`, `MobilePhone`).
   - **Boots 5–7 findings (`R5CXC3LHCEZ`):** Boot 5 proved `IRadioVoice` + `SimAkaClient` + `SmsBridge` active on
     `slot1`, `rmnet_data1` IMS PDN up (`ims: pdn_up=true ifname=rmnet_data1`), `liboneios-cellsms.dylib` in `imagent`,
     and `liboneios-cellvoice.dylib` in `callservicesd`. Boot 6 (`1acd68d5`, `2652bd8e`, `46a24447`) proved
     `0131-hosted-cell-ipc-sandbox.patch` (zero `Sandbox` path/sysctl denials) and `imagent` `CTXPCContexts` (**0**
     `imagent` crashes, **Messages** rendered cleanly). **Boot 7 (`df44575f`, blocking `read()` replacing `poll()`)
     proved all remaining Seatbelt kills resolved**: **0** `syscall-unix 230` (`SYS_poll`) denials, **0**
     `Sandbox.*oneios-cell` denials, **0** `callservicesd` crashes (down from 62), and **0** `imagent` crashes;
     `MobilePhone` rendered the full iOS 27 Keypad (`callservicesd[133]` & `MobilePhone[483]` `CallKit CXProvider ready` /
     `did begin`) and `MobileSMS[468]` rendered cleanly (`No Messages`). `ims: pdn_up=true ifname=rmnet_data1
     pcscf_count=0 volte_capable=false` remains an open follow-up because Android `connectivity` stops before takeover
     (capturing `rmnet_data1` P-CSCF addresses pre-stop is future work).
   - **Boot 10 findings (`v0.1.61-s25u.10`, `0fb0e529`, `1154.5 s`):** `Settings -> Cellular` UI + `Preferences` About
     (`0` crashes), Stage 3 `en1` arbitration active beside `en0`, and `FTMInternal` `liboneios-cellui.dylib` injection
     all ran live, while exposing a `rild` `SIGSEGV` tombstone at `SemRadioNetwork::setResponseFunctions+476`
     (`libril_sem.so` null dereference triggered by `setResponseFunctions(null, null)` on session close), which left
     `android.hardware.radio.*/slot1` unregistered at Boot 10 startup.
6. **Boots 11–15 cellular, `pdp_ip0` & `FTMInternal` work (live-verified in Boot 15, except opt-in `cell-baseband=1` host-tested only):**
   - **`rild` `SIGSEGV` fix (`runtime/bridges/cell/src/{client,iradio_voice}.rs`):** `RadioClient::close`,
     `VoiceClient::close`, and `SimAkaClient::close` release binder handles directly without calling
     `setResponseFunctions(null, null)`, letting Samsung `rild` clean up callbacks safely via `AIBinder_linkToDeath`
     (live-verified in Boot 15: `0` new tombstones, `64 -> 64`).
   - **Phase 1 `pdp_ip0` (`IFT_CELLULAR`, `oneios-pdp=1`, live-verified in Boot 15):** `drivers/net/oneios_pdp.{c,h}` registers
     `proto_register_plumber(PF_INET/PF_INET6, IFNET_FAMILY_CELLULAR, ...)` + `pdp_framer`, sets `mbuf_pkthdr_setrcvif(m, ifp)`
     before `ifnet_input()` (fixing Boot 13's `ip_input.c:1000` `inifp != NULL` panic in `d6827e2a` `kernel-s25u14`), and
     attaches `pdp_ip0` (`IFEF_EXPENSIVE | IFEF_NOAUTOIPV6LL | IFEF_NOACKPRI`, `IFNET_INIT_LEGACY`) while `OneiOSEthernet.cpp`
     defers `en1` when `oneios-pdp=1`; `drivers/net/oneios_eth_virtio.{c,h}` and `runtime/bridges/net/net.rs` (`pdp_raw_ip`,
     querying `oneios0`'s TAP MAC via `SIOCGIFHWADDR` + answering Linux ARP for `192.168.77.2`) frame raw IPv4/IPv6 packets;
     `runtime/xnuhost/src/session/bridges.rs` adds `iif lo` to `ip rule 11050` so `rmnet_data0` return traffic routes back to
     `oneios0`; `OB_CELL_PDP_CONFIG` (`16`, `56` B) / `kern.oneios_cell_pdp` (`drivers/cell/OneiOSCell.c`, `0134` Sandbox
     allowlist) feeds guest root daemon `userland/helpers/oneios-pdpd.m` (staged alongside mandatory signed `arm64e`
     `oneios-init` in `.gpuaddon` via `0121`, retrying `SCDynamicStore` publishing, healing `ServiceOrder` drift, and
     installing the fallback default route while keeping `en0` ranked above `pdp_ip0`). Boot 15 live-verified `https://example.com`
     and `https://1.1.1.1` in Safari over 5G with Wi-Fi OFF (`2671 pkts / 698K` TX, `2529 pkts / 4212K` RX on
     `oneios0 <-> rmnet_data0`).
   - **Read-only Snapdragon X80 `AF_QIPCRTR` RF sidecar (`runtime/bridges/cell/src/qrtr_rf.rs`, live-verified in Boot 15):** strictly read-only
     `QMI_NAS` (`service 3`) queries (`GET_SIG_INFO` `0x004f`, `GET_RF_BAND_INFO` `0x0031`, `GET_LTE_CPHY_CA_INFO` `0x00ac`)
     populating non-identifying `CellRfSnapshot` / `OB_CELL_RF_STATE` (`15`, zero tower IDs/PII), displaying `5G SA n77` /
     `NR-ARFCN 43200` / `-97 dBm` live in `FTMInternal`.
   - **Opt-in Phase 2 `cell-baseband=1` (`oneios-baseband=1` + `/baseband`, host-tested only):** `drivers/baseband/OneiOSBaseband.cpp`
     exposes virtual `AppleBaseband` (`mav25`), `AppleBasebandPCIMAVControl` (`shouldBoot=0`), and MHI channels
     (`qmux1`, `qmux2`, `at`), bridged over `OB_CELL_QMUX_TX`/`OB_CELL_QMUX_RX` (`17`/`18`) to stateful Rust responder
     `runtime/bridges/cell/src/qmi_emu.rs` (`CTL`, `WDS`, `DMS`, `NAS`, `WMS`, `VOICE`, `UIM`, `IMSA`, Apple BSP `0xe2`,
     holding registered `NAS` `GET_SYS_INFO` >= 500 ms post-BSP `0xb00c` and omitting invalid TLV `0x26`). Kept `UNSET` / off by default.
   - **VoLTE `Via: port_s` & SLAAC IPv6 / signal fixes (`live-verified in Boot 15`):** TS 24.229 §5.1.1.2.2 protected 2nd `REGISTER` uses `Via: ...:{port_s}`
     (`runtime/bridges/cell/src/ims/sip.rs`), `read_prestop_pcscf_cache` preserves the snapshot across `REGISTER` retries
     (`ims/probe.rs`), and `iradio.rs` / `client.rs` add SLAAC/global-unicast IPv6 parsing, NR CSI-RSRP fallback
     (`-156..-30` dBm), and an all-invalid signal indication guard while registered (Boot 15 showed `VoLTE / IMS Registered`
     and `611` dial/Dynamic Island pill stability).
   - **`FTMInternal` `UIWindowScene` dashboard (`userland/cellui/`, live-verified in Boot 15):** `OneiOSCellUI.m` +
     `cellui_map.h` present a `UIWindowScene`-bound Snapdragon X80 8-card dashboard (`cellui_ftm_format_sections`,
     `pdp_ip0`/`en1` uplink label, `5G SA n77`), dynamically neutralize `ABMWrapper` methods (`class_copyMethodList` +
     `cellui_ftm_abm_method_action`), fast-fail baseband/ABM XPC (`xpc_connection_create_mach_service`, `dispatch_activate`,
     `xpc_connection_send_message_with_reply`), and fix CoreTelephony setters (`setLegacyInfo:`, `CTIMSRegistrationStatus`,
     `initWithUUID:andSlot:`) with `0` `SIGSEGV`, `0` KVC errors, and `0` `FTMInternal` watchdogs.
7. **Boots 16–21 VoLTE/VoNR (`611`), native `Settings -> Cellular`, & native `FTMInternal-4` (live-verified in Boot 21, `v0.1.68-s25u.21`, `92ea4f32`):**
   - **Linux `struct xfrm_lifetime_cfg` fix (`runtime/bridges/cell/src/ims/xfrm.rs`, `92ea4f32`):** `write_infinite_lifetime`
     writes `XFRM_INF` (`u64::MAX`) to bytes `0..32` (byte/packet limits) and zeros bytes `32..64`
     (`soft/hard_add_expires_seconds`, `soft/hard_use_expires_seconds`) so `xfrm_timer_handler()` does not treat
     `-1` signed `time64_t` as already expired and delete `reqid 1000..1003` SAs/policies right after install, alongside
     Samsung-aligned wildcard `sel ::/0`, `XFRM_POLICY_LOCALOK = 1`, `priority = 0`, and `tmpl.spi = 0`.
   - **3GPP TS 24.229 §5.1.1.3 `SUBSCRIBE`/`NOTIFY` & IMS deadlock/RTP fixes (`ims/sip.rs`, `ims/mod.rs`, `voice_bridge.rs`, `bridges.rs`):**
     adds post-`REGISTER 200 OK` `SUBSCRIBE Event: reg` (`200 OK`), a `port_s` TCP listener accepting inbound `NOTIFY
     Event: reg` (`TCP-S` -> `200 OK`), `Via: port_s`, `:6001` `Route`, `P-Access-Network-Info`, `CellIpcWorker` +
     `CoalescingRadioPublisher` removing the `Virtio<BridgeDevice>::lock` <-> binder AB-BA deadlock, 32-bit `NR-ARFCN`,
     and symmetric AMR-WB RTP (BE silence + strict RFC 4867 validation) + `oneios-audio --voice` (`AAudio` duplex).
   - **Guest `userland/cellvoice/` & `userland/cellui/` updates (`a6c60848`, `2e9613dc`..`0d357e12`):**
     `csd_broadcast_to_manager_on_queue` filters strictly to remote XPC clients (`!csd_client_is_remote(client)`,
     `local=0 remote=16..18`) so `InCallService`/`SpringBoard`/`MobilePhone` receive synthesized `TUProxyCall` snapshots
     while in-process `callservicesd` `CSDCall` listeners never hit `-[TUProxyCall liveVoicemailStatus]` `SIGABRT`;
     `OneiOSCellUI.m` enables native Apple `PSUICellularController` (`CTCellularPlanManager` hooks, `0` overlap) and
     native Apple `FTMInternal-4` (`PLMN: 310 410` `NSNumber` in `legacyInfo`, 32-bit `NRARFCN`, `CTBandInfo`, zero PII,
     `0` `SIGSEGV`) by default (`oneios-cell-custom-ui=1` and `oneios-ftm-overlay=1` retain legacy fallbacks).
   - **Live Boot 21 proof (`SM-S938U`, `R5CXC3LHCEZ`):** `6/6` Attempt-1 `611` calls (`3` 5G NR SA over `726.5 s`, `3`
     LTE-only over `456.7 s`), `reqid 1000..1003` XFRM SAs/policies persisting across both sessions (`0` `os error 110`,
     `0` `keepalive-tcp-dead`, `0` `invite-408`), `REGISTER 200` -> `SUBSCRIBE 200` -> `NOTIFY 200`, bidirectional AMR-WB
     RTP (`tx=747 rx=750` NR SA / `tx=740 rx=751` LTE), clean user hangup (`CANCEL` -> `200 OK` -> `487`), and `0`
     `callservicesd` crashes with complete Dynamic Island call pill dismissal (plus clean `+599.7 s` `3 REGISTER` `400`
     recovery via SA rotation -> `REGISTER 200` -> `SUBSCRIBE 200` -> `NOTIFY 200`).

**Why cellular and eSIM do not work in iOS on the owner's phone (traced 2026-12-06, read-only, beside a running
session) [F]:**
1. **No line to carry data.** `oneios-tool phone sim` in the session: `SIM1 absent; SIM2 absent (dsds)` from
   `gsm.sim.state`, the same as beside One UI on 2026-12-05 (section 1: 6 eSIM profiles stored, **none enabled**).
   With no SIM and no enabled eSIM profile the modem has nothing to register, so no path (ours or Android's) has mobile
   data. Fix on the phone, not in code: enable a SIM or an eSIM profile and Mobile data in One UI before the switch.
2. **The S24 Ultra never took the mobile-data uplink.** The session runs `wifi=auto` (the Wi-Fi chip). The fallback to
   `wifi=cell` when One UI has mobile data and no Wi-Fi existed only behind `ONEIOS_WIFI_CELL_IF_NO_WIFI=1`, an
   environment variable set by the S25 Ultra's host row: no `xnuhost.conf` key, so on this phone a switch made on mobile
   data left iOS with no network and no line saying why. **Fixed:** `wifi-cell-if-no-wifi=0|1` and `cell-iradio=0|1`
   are `xnuhost.conf` keys (`phone conf set`, no image staging; over the environment), and `wifi=auto` with a mobile
   address and no Wi-Fi one now logs `wifi: One UI had no Wi-Fi connection but mobile data on rmnet_dataN: iOS gets the
   Wi-Fi chip ...` when the key is off. The default stays off (no unbooted S24 Ultra default flip).
3. **The IRadio client asked the wrong slot.** `ONEIOS_CELL_IRADIO=1` opened slot 1 unless `ONEIOS_CELL_SLOT=2`; on this
   dual-SIM phone the active line (an eSIM, `persist.radio.esim.slotswitch=tsds2`) can be slot 2. **Fixed:** xnuhost
   opens the slot whose SIM is READY in `gsm.sim.state` (`Snapshot::data_slot`), `ONEIOS_CELL_SLOT` over it.
4. **`phone sim` claimed `0 active eSIM / 0 stored` in a session**, where `dumpsys isub` is gone with zygote and the
   counts are unknown. **Fixed:** it says `eSIM profile counts unknown (no dumpsys isub ...)` (`Subs::known`), and its
   hint names `wifi-cell-if-no-wifi=1`.
5. **SIM/eSIM state in iOS: by design not yet.** iOS's log (`out/boot15f/ioslog.txt`, 24B156) shows the
   `CommCenter-noncellular` of section 2 as expected: `Could not find SubscriberSimInterface for getSIMStatus`,
   `Baseband not booted in correct state for kOnline; waiting`, `ddb.mgr no active personality!`. Without an Apple
   baseband CommCenter has no SIM to show, and the eSIM pane (`CellularPlanDaemon.xpc`) is not loaded: on-iOS eSIM is
   not feasible (section 6); a status-bar SIM/operator/bars display is stage 4 (not built).

**Phone vs host status:** Samsung `rild`'s live AIDL v2 versions and interface hashes were read-only verified on the
owner's `SM-S928B` (2026-12-06), and live AIDL v3 versions/hashes plus live `rmnet_data7` 464XLAT/dual-stack snapshot
and `onecell`/`onecell-parse` Rust unit tests were verified on-device on `SM-S938U` (2026-12-06). `wifi=cell`, active
`RadioClient` sessions (`cellctl status`), `oneios-net.sh` NAT, `drivers/cell/`, and Stage 3/4 guest integration are
host-tested only (**not booted** in a cellular `wifi=cell` iOS session yet).

## 1. The phone's telephony (SM-S928B, S928BXXS6EZJ1, Android 17 / SDK 37, vendor SDK 34) [F, 2026-12-05]

Read with adb beside One UI, nothing changed (`adb -s <serial> shell ...`; `su -c` where marked):

| Fact | Value | Command |
|---|---|---|
| SIMs | both slots `ABSENT`; radio on (`mRadioPowerState=1`), both slots out of service; mobile data off | `getprop gsm.sim.state`, `dumpsys telephony.registry`, `settings get global mobile_data` (0) |
| Multi-SIM | `dsds` (dual SIM, dual standby: one data SIM at a time; `mMaxActiveDataSubscriptions=2`) | `getprop persist.radio.multisim.config` |
| eSIM | an eUICC (`Euicc enabled=true`); 16 stored subscriptions of which 6 are eSIM profiles, **none active**; LPA `com.samsung.euicc.service.EuiccServiceImpl` (Samsung's), Google's `com.google.android.euicc` also runs; `persist.radio.esim.slotswitch=tsds2` | `dumpsys isub` (counts only: it prints ICCIDs and numbers), `dumpsys econtroller`, `ps -A` |
| Baseband | `S928BXXS6EZJ1`, `gsm.version.ril-impl` = `Samsung RIL Preload` | `getprop` |
| The RIL | **Samsung's own `rild`** (`/vendor/bin/hw/rild`, init service `ril-daemon`, user `radio`, domain `u:r:rild:s0`, caps NET_ADMIN NET_RAW). Qualcomm's `qcrild`, `netmgrd` and `dataqti` are replaced by dummies (`vendor.samsung.rilchip.qcom.rc`: "Avoid running ril-daemon services on qualcomm model") | `su -c 'cat /vendor/etc/init/vendor.samsung.rild.rc /vendor/etc/init/vendor.samsung.rilchip.qcom.rc'`, `ps -A -o PID,USER,LABEL,NAME` |
| Radio HALs (AIDL, served by rild) | `android.hardware.radio.{data,messaging,modem,network,sim,voice}.IRadio*/slot1` and `/slot2`, `radio.config.IRadioConfig/default`, `radio.sap.ISap/slot1,2`; all at **version 2** in the vendor manifest; live `GET_VERSION` (2) and `GET_HASH` verified read-only on SM-S928B (2026-12-06): `modem`=`09927560afccc75a063944fbbab3af48099261ca`, `sim`=`4f348cc7aca716cc41c09ea95895c4b261231035`, `network`=`1b6608f238bd0b1c642df315621a7b605eafc883`, `data`=`cb458326b02e0e87143f24118543e8cc7d6a9e8e`, `config`=`0be135cf3de9586d6aab5b8cb6af0ba425431743` (exact match to AOSP frozen `aidl_api/.../2/`). Samsung's extensions `vendor.samsung.hardware.radio.{bridge,data,messaging,network,sim}.ISehRadio*/slot1,2` and `ISehRadioChannel/{imsd,imsd2,epdgd,epdgd2}` | `service list`, `su -c 'service call <svc> 16777215'`, `su -c 'service call <svc> 16777214'` |
| Root can find them | `service check android.hardware.radio.data.IRadioData/slot1`: found (as `u:r:ksu:s0`, Enforcing) | `su -c 'id -Z; service check ...'` |
| Other modem daemons (init) | `imsd` (IMS), `multiclientd`, `cass`, `qms`, `tlpd`, `adpl`, `ipacm` (+`ipacm-diag`), `shsusrd`, `diag-router`, `rmt_storage`, `tftp_server`, `pd-mapper` | `ps -A` |
| Telephony in zygote's world | `com.android.phone` (the framework's RIL client, DataNetworkController), `com.samsung.android.app.telephonyui`, `com.sec.epdg`, `com.sec.imsservice`, `.qtidataservices`, both LPAs | `ps -A` |
| Data interfaces | `rmnet_ipa0` (up) with `rmnet_data0..13` on it, all down now; `ril.data.intfprefix=rmnet_data` | `su -c 'ip -br link'`, `getprop` |
| Routing | netd's per-network table is 1000 + ifindex, named after the interface (`1044 wlan0`; wlan0's ifindex 44): what `oneios-net.sh` assumes. Default now: `1.1.1.1 via 192.168.1.1 dev wlan0 table wlan0` | `su -c 'cat /data/misc/net/rt_tables; ip -4 route get 1.1.1.1'` |
| tun | `/dev/tun` and `/dev/net/tun` exist | `ls` |
| QRTR | the kernel has `AF_QIPCRTR` (`/proc/net/protocols`); the modem's QMI services are on it (`glink_modem`) [F for the socket family; I that rild is their client] | `cat /proc/net/protocols` |

## 1b. Second target phone: SM-S938U (Galaxy S25 Ultra, `pa3q`, SM8750, Android 17 / One UI 9.0, AIDL v3) [F, 2026-12-06]

Read-only verified via adb beside One UI on `R5CXC3LHCEZ` (`su -c` where marked):

| Fact | Value | Command |
|---|---|---|
| SIMs & baseband | `gsm.sim.state=ABSENT,LOADED` (SIM2 active), `persist.radio.multisim.config=dsds`, `gsm.version.ril-impl=Samsung RIL Preload`, `ril.data.intfprefix=rmnet_data`, baseband `S938USQUDDZJB`; `cellctl snapshot`: `SIM2 ready, NR_SA (T-Mobile)` | `getprop`, `cellctl snapshot` |
| Data uplink & 464XLAT | `rmnet_data7@rmnet_ipa0` UP (`ifindex=37`, `mtu=1436`), IPv4 `192.0.0.8/27` via `192.0.0.7` (RFC 7335 464XLAT directly on `rmnet_data7`) + global IPv6; `ip -4 route get 1.1.1.1` reports `via 192.0.0.7 dev rmnet_data7 table rmnet_data7 src 192.0.0.8 uid 0` + `\n cache mtu 1436`; `/data/misc/net/rt_tables` maps `1037 rmnet_data7` (no `/etc/iproute2/rt_tables`); `/proc/net/ip_tables_targets` includes `TCPMSS` | `su -c 'ip -4 route get 1.1.1.1; ip -6 route get 2606:4700:4700::1111; cat /data/misc/net/rt_tables; cat /proc/net/ip_tables_targets'` |
| Radio HALs (AIDL v3, served by `rild`) | `IRadioConfig/default` and `IRadio{Modem,Sim,Network,Data,Messaging}/slot1,2` all at **version 3**; live `GET_VERSION` (3) and `GET_HASH` verified read-only via `cellctl probe` matching AOSP frozen `aidl_api/.../3/`: `modem`=`8586a5528f0085c15cff4b6628f1b8153aca29ad`, `sim`=`ea7be3035be8d4869237a6478d2e0bb0efcc1e87`, `network`=`c45c122528c07c449ea08f6eacaace17bb7abc38`, `data`=`cd8913a3f9d39f1cc0a5fcf9e90257be94ec38df`, `messaging`=`30b0bc0e84679bc3b5ccb3a52da34c47cda6b7eb`, `config`=`1e3dcfffc1e90fc886cf5a22ecaa94601b115710` (note: AOSP v3 keeps all v2 method ordinals intact and only appends new methods at interface ends + `infrastructureBitmap` at end of `DataProfileInfo`) | `su -c 'cellctl probe'` |

| `rmnet_data8` while `wlan0` is on (2026-12-07) | With `wlan0` connected (`192.168.16.180/24`), Android tears down internet `rmnet_data7` (`192.0.0.8/27`) and leaves only `rmnet_data8` (global IPv6, `table rmnet_data8`, no IPv4/CLAT; IMS PDN — ICMPv6 to `2606:4700:4700::1111` drops 100%). Routing rules include `11000: from all iif lo oif <iface> uidrange 0-0 lookup <iface>` (`SO_BINDTODEVICE` for root) and `31000: from all fwmark 0x0/0xffff iif lo lookup wlan0`; `ip6tables -t nat` does not exist on SM8750 kernel | `su -c 'ip -4 addr; ip -6 addr scope global; ip -4 rule; ip6tables -t nat -L -n'` |

## 1c. S25 Ultra Boot 1 (`0.1.61` `8972632f`, 2026-12-07) findings (`IMG_7486.jpg`, `IMG_7487.jpg`, `ioslog.txt`, `xnuhost.log`) [F]

Boot 1 (`out/session-logs/2026-12-07-s25u-boot1/`) ran pre-branch `0.1.61` while `wlan0` was connected (`xnuhost.log:113`: `wlan0 192.168.16.180/24`):
1. **Why host cellular was unbridged:** `wifi=auto` gave `wlan0` exclusively to guest `en0` (`wifi::wlan`, 0 TX/RX frames), leaving host cellular unused; additionally on `feat/s25u-gaps-and-bridges` before 2026-12-07, `galaxy-s25-ultra` still defaulted `wifi-cell-if-no-wifi` and `cell-iradio` to off, `ONEIOS_NET_UPLINK` froze `follow()` across switches and bypassed `oif`/`v4-<base>` CLAT table lookup, `onebridges::net` lacked DHCP Option 26 (`mtu`) + `SO_BINDTODEVICE` on `DnsRelay`, and `bridges.rs` never invoked `setupDataCall`/Linux interface setup when switching from Wi-Fi (`wifi=cell`) or recovering a dropped PDP call.
2. **Why Settings had no "Cellular" row and Control Center's Cellular tile was disabled (`IMG_7486.jpg`, `IMG_7487.jpg`):**
   - `userland/config/device-iphone18,2.toml` `[adt.absent]` omits `/baseband` so `launchd` loads `com.apple.CommCenter-noncellular.plist` (because cellular `com.apple.CommCenter.plist` aborts without Apple baseband hardware).
   - `CommCenter[94]` logs `Found 0 personalities in cache` (`6690`), `Initializing NoBBRadioModule` (`7135`), `DarwinPDPConfig: bootstrap 1...` (`0/0 PDP Managers`), and `Personalities updated with 0 elems` (`7871`).
   - Control Center (`ConnectivityModule.bundle`: `[Cellular Data Module]`) logs `Visibility Preference: unsupported` (`18434-18438`), queries `com.apple.commcenter.xpc`, receives `_CTServerConnectionGetCellularDataSettings(): isCapable = 0 isEnabled = 1 isAirplaneMode = 0` (`130598`, `283644`) and `totalSubscriptions=0 visibleSubscriptions=0` (`283647`), and updates state to `off [ capable: 0 enabled: 1 airplaneMode: 0 ... ]`.
   - Settings (`Preferences[455]`) logs `Not including com.apple.settings.cellular due to being hidden.` (`269527`, `278287`, `295356`, `935266`) from MobileGestalt (`HasBaseband=0`, `cellular-data=0`) + 0 CoreTelephony subscriptions.
   - **Honest split:** actual internet routing over cellular (`wifi=cell`) **does not need Settings/Control Center UI** (iOS already reports `isEnabled = 1` and routes IPv4 over the tap NAT); conversely, making Cellular status/toggles visible in SpringBoard/Preferences without crash-looping `CommCenter` requires Stage 4 `OB_CH_CELL` + in-process ObjC hooks (`STTelephonyStateProvider`, `STTelephonyStatusDomainDataProvider`, CoreTelephony/MobileGestalt overrides), never enabling Apple's `/baseband` node.
3. **Why Boot 1 Wi-Fi (`en0` / `wlan0`) moved 0 frames (audited 2026-12-07 on `boot1` + `R5CXC3LHCEZ`):**
   - `xnuhost.log` + `ioslog.txt` show `en0` attached, received 99 `WCN785x` channels, scanned 29–45 APs within 3.65 s of opening `WiFiSettings` (`Preferences[455]` `06:45:01..05`), queried `GET KNOWN NETWORK MATCHING SCAN RESULT` against 0 saved iOS networks, and exited Settings without initiating a join (`kAssociate` / `sets 20` never sent).
   - Live AIDL inspection of `/vendor/lib64/android.hardware.wifi.supplicant-V3-ndk.so` and `android.hardware.wifi-V2-ndk.so` on `R5CXC3LHCEZ` verified all `supplicant.rs` & `chip.rs` ordinals/parcelables match `ISupplicant` V3 / `IWifi` V2; clearing 1 stale Passpoint network in `wpa_supplicant` left One UI's `WifiConfigStore.xml` untouched.
   - Bridge bugs fixed in `runtime/bridges/wifi/` & `xnuhost/src/session/bridges.rs`:
     (a) `wlan.rs` + `frames.rs`: refresh live `radio_mac` across `Supplicant::open`/`join`/`Event::Joined` with lock-free tracking and L2 + ARP + DHCPv4 + ICMPv6 NDP translation if Android/qcacld changes `wlan0`'s MAC relative to `en0`, plus syncing `/chosen/mac-address-wifi0` via opt-in `wifi-mac=host` (`machine.wifi_mac = Some(mac)`).
     (b) `frames::clip_ies_tlv` (`wlan.rs::bss_of` & `station.rs::scan_add`): TLV-safe clipping that prioritizes critical IEs (`SSID`, `Country`, `RSN`, `RSNX`, `WPA/WMM`) so large Wi-Fi 6E/7 beacons never drop security elements past `SENT_IES` (1024 B) or `OW_MAX_IES` (1200 B).

## 2. What iOS 27 needs (`24A446` & `24B156`) [F unless marked]

Read in the `24A446` image (`oneios-tool image apfs-ls|apfs-copy`) and verified in the `24B156` (iOS 27.2.1) dyld
shared cache index (`out/dsc-index/78b55cff20f43a3981afb6530b7e9789/names.bin`, 2026-12-06):

- `com.apple.CommCenter.plist` loads only with a device-tree `baseband` node (`_LimitLoadToDeviceTree`);
  `com.apple.CommCenter-noncellular.plist` (same label, same binary
  `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter`, 40 MB) only without one. Our device tree
  leaves `baseband` out (`userland/config/device-iphone18,2.toml` `[adt.absent]`), so the non-cellular one runs. The
  cellular plist adds the Mach services `com.apple.CellularPlanDaemon.xpc` (eSIM plans) and `commcenter.carrierspace`.
- The cellular CommCenter wants a real Apple baseband: IOKit `AppleBaseband*` and `IOAppleConvergedIPCBBUserClient`
  (Apple's PCIe IPC to the modem), `AppleIPAppender` (the data path), `libQMIParserDynamic.dylib` (QMI),
  `libARI.dylib` (Apple's ARI protocol), `libBBUpdaterDynamic.dylib` (boots and personalises the baseband firmware),
  and makes `pdp_ip0..pdp_ip9` itself.
- **24B156 SpringBoard & CoreTelephony symbol audit [F, 2026-12-06]:** concise selector summary from `24B156`:
  - `STTelephonyStateProvider` (SystemStatusServer / SpringBoard status bar): **still present and intact** in `24B156`
    with `subscriptionInfoForSlot:`, `isSIMPresentForSlot:`, `isDualSIMEnabled`, `isCellularRadioCapabilityActive`,
    `isRadioModuleDead`, `carrierBundleInfoForSlot:`, `mobileEquipmentInfoForSlot:`, `signalStrengthChanged:info:`,
    `operatorNameChanged:name:`, `simStatusDidChange:status:`, `dataStatus:dataStatusInfo:`, `servingNetworkChanged:`,
    `currentDataSimChanged:`, and `subscriptionInfoDidChange`.
  - `STTelephonyStatusDomainDataProvider` (`_updateDataForSlot:`), `STTelephonyStatusDomainData`,
    `STTelephonyStatusDomainSIMInfo`, and `STTelephonySubscriptionInfo` remain present in `24B156` — confirming that a
    SpringBoard/SystemStatus hook feeding live `IRadio*` slot state (bars, operator, RAT, SIM/No SIM) is viable on
    iOS 27.2.1 without emulating Apple's baseband stack.
  - `CoreTelephonyClient` (`getSubscriptionInfo:`, `getSubscriptionInfoWithError:`) and `CTCellularPlanManager`
    (`addNewPlanWithCardData:...`, `didSelectPlanItem:isEnable:`, `didSelectPlanForData:`,
    `activatePlanPendingTransfer:completion:`) all route over XPC to cellular `CommCenter` / `CellularPlanDaemon.xpc`
    and Apple's carrier/eSIM activation servers — confirming on-iOS eSIM LPA installation remains outside this design.

## 3. What a session does to Android's telephony [F: plan-ios-first-session.md 1, oneos/interface.md 4]

Every session (hosted and takeover) stops zygote: **`com.android.phone` and system_server die**, so nothing on the
Android side is a client of rild any more, nothing keeps a data call up, answers the modem's SIM or SMS
indications, or keeps IMS (VoLTE) registered (`com.sec.imsservice`, `com.sec.epdg` are zygote apps). rild, imsd and
the other modem daemons are init services and keep running; plan-ios-first-session.md classes them "not classified: do
not stop before a restart test beside One UI". At the return zygote starts `com.android.phone` again; it calls
`setResponseFunctions` on every IRadio HAL and reads the state anew [I: AOSP's RIL client does this on start].

[U] what Samsung's rild does with a data call when its client dies: keeps it (the rmnet route and netd's table stay,
since netd keeps running and nothing tells it otherwise), or deactivates it. This decides stage 1 below.

## 4. Item 1: mobile data for iOS

| Option | What | Verdict |
|---|---|---|
| (a) `pdp_ip0` (`oneios-pdp=1` Phase 1 / `cell-baseband=1` Phase 2) | an `IFT_CELLULAR` cellular interface (`oneios_pdp.c` + `oneios-pdpd`, or opt-in `AppleBaseband` + `qmux1` for CommCenter) | **Phase 1 `pdp_ip0` live-verified in SM-S938U Boot 15 (`example.com` + `1.1.1.1` loaded over 5G with Wi-Fi OFF; `S24U` default `0` unchanged):** `oneios-pdp=1` attaches `pdp_ip0` (`IFEF_EXPENSIVE`, `IFNET_FAMILY_CELLULAR` plumber, `mbuf_pkthdr_setrcvif`, `ip rule 11050 iif lo`, host TAP MAC + ARP); opt-in Phase 2 `oneios-baseband=1` + `/baseband` (`AppleBaseband` + `qmi_emu.rs`) remains host-tested only |
| (b) `wifi=cell` (exists) | iOS's en0 is a made-up joined open network "OneiOS uplink"; its frames go to a tap; `oneios-net.sh` NATs the tap to the phone's default network, rmnet included | **First.** Built, host-tested, never run on the phone. Cost: in that mode iOS has no real Wi-Fi (the Wi-Fi bridge does not run), and iOS believes it is on Wi-Fi (no cellular icon, no data-saving logic) |
| (c) a second plain Ethernet `en1` | a second virtio-net device without the 802.11 subclass (UniXNU's `DroidVMVirtioEthernet`), backed by the same tap + NAT, beside real Wi-Fi on `en0` | **Stage 3.** `configd` brings up an Ethernet service with DHCP from the bridge; because iOS prefers Ethernet over Wi-Fi [I], the host bridge must hold `en1`'s link down while `en0` is joined (section 9a) |

What (b) needs on the Android side, in order of risk:
1. A data call up at the switch: mobile data on in One UI and the SIM's network the default (no Wi-Fi joined), so
   `ip -4 route get 1.1.1.1` names `rmnet_dataN`. `onecell` says so in one line before the switch (section 9).
2. **The call surviving zygote's stop** [U]. If rild tears it down, the fix is our own IRadio client (stage 2/3): the
   same static AIDL client the Wi-Fi bridge uses for the supplicant (`runtime/bridges/hal/aidl.rs`, `binder.rs`;
   callbacks from a vendor HAL into our `ksu` process are proven by the Wi-Fi join of 2026-11-12,
   [hardware.md](hardware.md) 3) calling `IRadioData.setupDataCall` with the APN One UI used, then giving the
   interface the address and routes from `SetupDataCallResult` (the framework's job on Android).
3. `oneios-net.sh up` with the rmnet uplink: the rules use netd's table (`ip rule ... lookup <tbl>` resolving named tables
   such as `rmnet_data7` via `/data/misc/net/rt_tables` when Android lacks `/etc/iproute2/rt_tables`), `iptables`
   MASQUERADE, and MSS clamping (`-t mangle ... TCPMSS --clamp-mss-to-pmtu`). rmnet is raw IP (no Ethernet header)
   [F: `ip -br link` shows no address]; NAT does not care.
4. 464XLAT & dual-stack IPv6 carriers: on `SM-S938U` (`T-Mobile`), 464XLAT binds RFC 7335 IPv4 `192.0.0.8` via
   `192.0.0.7` directly on `rmnet_data7` (`mtu 1436`) alongside native IPv6 [F, 2026-12-06]; other carriers use a
   synthetic `v4-rmnet_data*` clat interface created by `netd`/`clatd`. `onecell-parse::uplink` handles both styles
   (`192.0.0.0/24` + `v4-rmnet*` + `cache mtu` + dual-stack `ip -6 route get`), rejects IPv6-only cellular links with
   no IPv4 route, and `runtime/bridges/net/oneios-net.sh` sets `oneios0` MTU + TCPMSS clamping while omitting `192.0.0.*`
   synthetic XLAT peers from `gateway:` DNS relay probes.

## 5. Item 2: SIM status, SIM control, SMS, calls

- **A QMI proxy to iOS's CommCenter: no.** CommCenter speaks Apple QMUX over its own PCIe IPC plus ARI and the
  BBUpdater boot (section 2); Samsung's rild already owns the modem's QMI clients, and a second raw QMI client would
  fight it. [E: months; not planned]
- **Android's IRadio AIDL as the source: yes, feasible.** In a session nobody else is rild's client, so a bridge in
  xnuhost (or a helper) can `setResponseFunctions` on `IRadioSim`, `IRadioNetwork`, `IRadioModem` slot1/2 and read:
  card status (`getIccCardStatus`), registration and operator (`getDataRegistrationState`, `getOperator`), signal
  (`getSignalStrength`), with unsolicited indications for changes. [I] Samsung's `ISehRadio*` are not needed for this.
- **iOS side for the status:** the SpringBoard hook route of section 2 (bars, operator, No SIM / Locked / No
  Service), fed by a small guest device or sysctl as iOSPlus10's `kern.laurel_cell_state`. Settings' Cellular pane
  reads CommCenter's XPC and stays empty [I]. [E 5-8 for status bar + host tests, after the 24A446 selector check]
- **SIM PIN unlock / SIM on-off:** `IRadioSim.supplyIccPinForApp`, `setUiccSubscription` exist; an iOS UI for them
  does not (CommCenter's). Feasible only as an `oneios-tool`/app action, not in iOS's Settings. [E 2 after status]
- **SMS:** `IRadioMessaging` (now implemented in `onecell` for both AIDL v2 & v3: `newSms`, `newSmsOnSim`,
  `newSmsStatusReport`, `simSmsStorageFull`, `acknowledgeLastIncomingGsmSms`, `sendSms`, `setResponseFunctions`) gives
  received PDUs (which must be acknowledged with `acknowledgeLastIncomingGsmSms` or the network re-sends) and `sendSms`.
  Showing them in iOS's Messages needs IMCore/CommCenter: not feasible. Realistic: the bridge acknowledges and stores
  SMS metadata/PDUs during a session (strictly zero PII in host logs) so none is lost, and One UI's Messages gets them
  at the return [I: needs writing to telephony's provider; E 3-5]. **Risk today:** an SMS that arrives during a session
  without `cell-iradio=1` / spooling is not acknowledged; whether the network re-delivers it after the return is [U].
- **Calls:** voice needs IMS (VoLTE/VoNR, `imsd` + `com.sec.imsservice`, gone in a session) or CS fallback,
  plus the modem's audio path (AudioReach voice graph) and CallKit-less iOS UI. **Not feasible** in this design.
  Incoming calls during a session are missed [I]; One UI shows them after the return only if the network leaves a
  missed-call notice.

## 6. Item 3: eSIM

- Android: `EuiccManager` (system_server) + the LPA (`com.samsung.euicc`) talk to the eUICC through the framework's
  `UiccController` over `IRadioSim` APDU channels. All of it is in zygote's world: in a session there is no LPA.
- iOS: eSIM plans live in the cellular CommCenter (`CellularPlanDaemon.xpc`) and Apple's carrier/entitlement
  servers (activation, carrier bundles). **Not feasible**: no baseband path to the eUICC, and Apple's activation and
  entitlements are Apple's and the carrier's.
- **Realistic:** manage eSIM profiles in One UI before the switch (enable the profile; it becomes `READY` in a
  slot), and let iOS see the active line through the status of section 5. `onecell` counts stored and active eSIM
  profiles (never their ICCIDs) so `phone sim` can say "6 eSIM profiles stored, none active" before a switch.

## 7. Item 4: the IMEI in iOS

Another helper adds the config keys and `oneios-tool phone identity imei --from-phone` (the device identity,
[userland.md](userland.md)). Nothing cellular depends on it; iOS shows it in About without a baseband [I].

## 8. The staged plan (smallest useful first)

| Stage | What | Status / Needs | [E] |
|---|---|---|---|
| 0 | `onecell-parse`: SIM / registration / data / 464XLAT & dual-stack IPv6 uplink line and `wifi=cell` verdict from Android's text | **done** (host & SM-S938U tested) | done |
| 1 | `oneios-tool phone sim [status\|esim\|probe]` + `xnuhost` `wifi=cell` `cell:` startup line (`Snapshot::parse_session`, safe with zygote stopped) + `oneios-net.sh` 464XLAT/MTU/`rt_tables` support | **live-verified (`SM-S938U` Boots 4–15)** | done |
| 2 | Direct static AIDL `IRadio{Modem,Sim,Network,Data,Messaging}` v2 (S24U) & v3 (S25U) host client (`runtime/bridges/cell/src/{iradio,client}.rs`) + `cellctl` binary + `cell-iradio=1` xnuhost hook (`setupDataCall`/`deactivateDataCall`, `rild` handle-drop fix, `ip rule 11050 iif lo`) | **live-verified (`SM-S938U` Boots 4–15, `0` `rild` tombstones in Boot 15; `SM-S928B` v2 probe)** | done |
| 3 | `en1` Ethernet (`OneiOSEthernet`) / `pdp_ip0` (`oneios_pdp.c` `IFT_CELLULAR` + `oneios-pdpd` + `oneios-init`) beside Wi-Fi on `en0` | **live-verified (`SM-S938U` Boot 15 `pdp_ip0` 5G browsing `example.com` + `1.1.1.1` with Wi-Fi OFF)** | done |
| 4 | Guest `drivers/cell/` (`OneiOSCell.c`, `oneios_cell_proto.h`, `OB_CH_CELL = 9..18`, `kern.oneios_cell_{state,rf_state,pdp}`) + `userland/cellui/` (`SpringBoard` status bar, `Preferences` About & native `PSUICellularController`, native `FTMInternal-4` UI) | **live-verified (`SM-S938U` Boots 4–21: native `Settings -> Cellular` & `FTMInternal-4`, `0` crashes)** | done |
| 5 | Opt-in SMS (`liboneios-cellsms.dylib`) & VoLTE/CallKit (`liboneios-cellvoice.dylib`) over `OB_CH_CELL` (`/dev/oneios-cell-{sms,voice}`, zero `poll()`) + IMS SIP/XFRM/AMR-WB RTP (`611` calls over NR SA & LTE-only) | **live-verified (`SM-S938U` Boots 7–21: `6/6` Attempt-1 `611` calls over 5G NR SA + LTE-only, `0` `callservicesd` crashes, clean hangup & pill dismissal)** | done |
| Architectural limits (not feasible in this design) | Apple's proprietary `AppleBaseband*` / `IOAppleConvergedIPCBBUserClient` / QMUX / ARI / `libBBUpdaterDynamic.dylib` stack, on-iOS eSIM LPA installation (`CellularPlanDaemon.xpc` + carrier/Apple activation), native iOS Messages SMS | Apple baseband + carrier eUICC stack (host SIP/XFRM/RTP + `oneios-audio` + CallKit bridges VoLTE/VoNR live) | - |

## 9. What is built: `runtime/bridges/cell` (`onecell`, `onecell-parse`, `cellctl`)

Split cleanly into two workspace members in `runtime/Cargo.toml`:
- **`runtime/bridges/cell/parse` (`onecell-parse`):** pure Rust, zero dependencies, no I/O — shared by both
  `onecell` (`runtime/`) and `oneios-phone` (`tools/oneios-tool/`). Inputs are Android's own text; ICCID, IMSI, EID,
  phone numbers, cell identities and emergency numbers are never kept (verified by privacy regression tests).
- **`runtime/bridges/cell` (`onecell` + `cellctl` binary):** re-exports `onecell-parse`, and adds the static Android
  Stable AIDL v2 (S24 Ultra) & v3 (S25 Ultra) client over `onebridges::hal::{aidl, binder}` (`src/iradio.rs`,
  `src/client.rs`, `src/bin/cellctl.rs`).

| Module / Command | What it covers | Keeps / Guarantees |
|---|---|---|
| `onecell-parse::props` | `getprop` | SIM state per slot, baseband, multi-SIM mode, `ril.data.intfprefix`, `gsm.network.type`, `gsm.operator.alpha`, `persist.radio.esim.slotswitch`, `gsm.version.ril-impl`, airplane mode |
| `onecell-parse::registry` | `dumpsys telephony.registry` (state block only) | per slot: voice/data registration, data connection, data RAT, operator short name, mobile data switch, in a call; `mActiveDataSubId`, `mRadioPowerState` |
| `onecell-parse::isub` | `dumpsys isub` | modem count, active subscriptions (slot, eSIM or not), stored and eSIM counts, data sub ids, `Euicc enabled` |
| `onecell-parse::uplink` | `ip -4 route get 1.1.1.1` & `ip -6 route get` | default network interface, table, `cache mtu`, 464XLAT detection (`192.0.0.0/24` / `v4-rmnet*`), IPv4 / IPv6 / dual-stack (`IpFamily`) classification; rejects IPv6-only cellular with no IPv4 route |
| `onecell-parse::Snapshot` | all four (or `parse_session` / `parse_session_with_v6` with `getprop` + route alone) | `summary()` (one `cell:` line with 464XLAT/MTU/dual-stack tags), `detail_lines()`, `cell_uplink()` verdict |
| `onecell::apn` | Pure-Rust carrier-agnostic APN & IMS loader | Probes `cell-apn` / `ONEIOS_CELL_APN` -> `/data/user_de/0/com.android.providers.telephony/shared_prefs/` -> `/data_mirror/data_de/null/0/com.android.providers.telephony/shared_prefs/` -> `getprop ril.attach.apn{slot}` -> empty fallback; matches `imsi_prefix.starts_with(rec_numeric)` (soft tie-breaker on registered PLMN, never rejects roaming/MVNO home numeric like AT&T `310280` on `310410`), adds `resolve_ims_profile_from_dir()`, redacts credentials, never logs MCC/MNC |
| `onecell::iradio` | Frozen AOSP v2 & v3 AIDL codecs for `IRadio{Modem,Sim,Network,Data,Messaging,Config}` | Verified S24U v2 & S25U v3 hashes (`classify_service_version`), `DataProfileInfo` v3 `infrastructureBitmap` (default `INFRASTRUCTURE_CELLULAR = 1`), `getImsiForApp` + immediate raw-IMSI volatile zeroize after extracting `<=6` digits (`AppStatus.aid` redacted in `Debug`), `IRadioConfig{Response,Indication}`, `setDataAllowed`, `setDataProfile`, `setInitialAttachApn`, `setPreferredDataModem`, `CardStatus` (`has_iccid`/`has_eid`), `RegStateResult` (skips `CellIdentity`), `SignalStrength`, `SetupDataCallResult` (IPv4 + IPv6 + Dormant/Active), `setupDataCall`, `deactivateDataCall`, `IRadioMessaging` |
| `onecell::client` | Static `/dev/binder` client (`probe_slot`, `probe_config`, `RadioClient`) | Read-only v2/v3 probe safe beside One UI; active session client registers domain handles + `IRadioConfigResponse` (`setResponseFunctions`) before calling `setPreferredDataModem` (bounded wait), populates `rild` `GetImsi()` via `getImsiForApp`, guards transient all-invalid signal indications while registered, runs `prepare_data_call`, waits on `Condvar`, and cleans up owned CIDs + releases binder handles on close (without `setResponseFunctions(null, null)`, avoiding Samsung `rild` `SemRadioNetwork::setResponseFunctions+476` `SIGSEGV`) |
| `onecell::qrtr_rf` | Strictly read-only `AF_QIPCRTR` (`QMI_NAS`) RF sidecar | Queries non-identifying `GET_SIG_INFO` (`0x004f`), `GET_RF_BAND_INFO` (`0x0031`), `GET_LTE_CPHY_CA_INFO` (`0x00ac`) for Snapdragon X80 `OB_CELL_RF_STATE` (`u32 nr_arfcn`, zero PII; **Boots 15–21 live-verified**: `5G SA n77` and `Band n5` `NRARFCN 174970`) |
| `onecell::qmi_emu` | Opt-in Phase 2 stateful QMUX/QMI responder | Translates host `QmiModemContext` into QMUX responses (`CTL`, `WDS`, `DMS`, `NAS`, `WMS`, `VOICE`, `UIM`, `IMSA`, Apple BSP `0xe2`) over `OB_CELL_QMUX_{TX,RX}` for virtual `AppleBaseband` `qmux1` (**host-tested only**, off by default) |
| `runtime/bridges/net/oneios-net.sh` | Host NAT & tap script | Resolves named netd tables (`rmnet_data0`/`rmnet_data7` / `v4-rmnet_data*` -> `<base>` table), configures `oneios0` MTU (`1430`/`1436`/`1280` on 464XLAT/CLAT, restored to `1500` on `wlan0`/`down`), adds `-t mangle` `TCPMSS --clamp-mss-to-pmtu`, emits `uplink:` / `mtu:` / `gateway:` (`gateway: none` on `192.0.0.*` and `rmnet*`/`ccmni*`/`v4-*`), clears `rp_filter` on `oneios0` |
| `onebridges::net` | Host tap backend, DHCP & `DnsRelay` | Advertises DHCP Option 26 (`Interface MTU`) when `< 1500`, scales UDP DNS truncation cap to tap MTU (`1408` bytes at MTU `1436`), queries `oneios0`'s TAP MAC via `SIOCGIFHWADDR` + replies to host ARP for `192.168.77.2` under `pdp_raw_ip`, retries/keeps `SO_BINDTODEVICE` on `DnsRelay` (paired with `ip rule` `uidrange 0-0` `11000`/`11050` with `iif lo` in `bridges.rs`) with transient unbound fallback that resets gen for rebind, prefers carrier IPv4 DNS from `SetupDataCallResult` (**Boot 15 live-verified**) |
| `cellctl` | `cellctl probe \| snapshot \| apn \| imsi-check \| status` | `probe` is read-only beside One UI (classifies v2 vs v3); `snapshot` prints privacy-safe dual-stack `cell:` details; `apn` checks `/data` + `/data_mirror` + `ril.attach.apn{slot}` + IMS profile; `imsi-check` verifies `/data_mirror/...` + `getImsiForApp` prefix lookup (digit count + APN source only, zero PII; refuses while `com.android.phone` runs unless `--force`); `status` same guard |
| `drivers/cell/` | Stage 4-5 guest cellular status & IPC BSD driver | `oneios_cell_proto.h` (`OB_CH_CELL = 9`, 84-byte v2 `struct ob_cell_state` with `OB_CELL_FLAG_DATA_ENABLED = 1u << 8` & `baseband_version`, 52-byte v1 decode, `OB_CELL_SET_DATA = 3` / `struct ob_cell_set_data` 8 bytes, `OB_CELL_IOC_SET_DATA`, `2056`-byte `struct ob_cell_ipc_frame` for `OB_CELL_SMS_*` `4..7` & `OB_CELL_VOICE_*` `8..10`, `kern.oneios_cell_rf_state`, `kern.oneios_cell_pdp`, zero PII) + `OneiOSCell.c` (`oneios-cell=0` gate, `sysctl kern.oneios_cell_state`, writable `sysctl kern.oneios_cell_data_enabled`, `/dev/oneios-cell` 0444 with ioctl, `/dev/oneios-cell-sms` 0666, `/dev/oneios-cell-voice` 0666) |
| `userland/cellui/` | Stage 4 guest cellular UI dylib | `liboneios-cellui.dylib` (`com.oneios.cellui`, `arm64e`): `SpringBoard` status bar (`STStatusBarOverridesStatusDomainPublisher` + `STTelephony*` hooks), `Preferences` (identity-preserving in-place `PSGAboutDataSource` `Carrier`/`Modem Firmware` + native Apple `PSUICellularController` with `CTCellularPlanManager`, `0` overlap), and `FTMInternal` (`*3001#12345#*`) native SwiftUI `FTMInternal-4` UI (`PLMN: 310 410` `NSNumber`, 32-bit `NRARFCN`, zero PII) with dynamic `ABMWrapper` + XPC fast-fail (**Boot 21 live-verified**) |
| `userland/cellsms/` | Stage 5 opt-in guest SMS dylib | `liboneios-cellsms.dylib` (`com.oneios.cellsms`, `arm64e`, gated by `cell-sms=1`): injected into `imagent` & `MobileSMS`, blocking `read()`/`write()` (no `poll()`) over `/dev/oneios-cell-sms` (`ob_cell_ipc_frame`, zero PII/content logged) |
| `userland/cellvoice/` | Stage 5 opt-in guest VoLTE/CallKit dylib | `liboneios-cellvoice.dylib` (`com.oneios.cellvoice`, `arm64e`, gated by `cell-voice=1`): injected into `callservicesd` & `MobilePhone`, blocking `read()`/`write()` (no `poll()`) over `/dev/oneios-cell-voice` (`ob_cell_ipc_frame` + `CXProvider`/`TUCallCenter` + remote-only `TUProxyCall` broadcast `local=0 remote=16..18`, `0` crashes in **Boot 21**) |
| `onecell` (`sms_*`, `voice_bridge`, `ims/`, `iradio_voice`) | Stage 5 opt-in SMS & VoLTE/IMS host bridges | GSM 03.40/03.38/UCS-2 SMS PDU codec + `IRadioMessaging` (`getSmscAddress` `8`/`9`) + `ImsSmsSender` fallback; `IRadioVoice` v2/v3 + ISIM AKA + `ims` PDN (`ims/probe.rs`: leading `'/'` P-CSCF parse, `dumpsys connectivity` `PcscfAddresses` fallback, `setup_data_call` fallback; `bridges.rs` `CellIpcWorker`/`CoalescingRadioPublisher`) / `NETLINK_XFRM` ESP SA guard (zeroed `*_expires_seconds` `32..64`, wildcard `::/0`, `LOCALOK`) / TS 24.229 `SUBSCRIBE Event: reg` + `port_s` `NOTIFY 200` + SIP UA / symmetric AMR-WB RTP + `oneios-audio --voice` (`6/6` NR SA + LTE `611` calls in **Boot 21**), `cellctl sms-send\|sms-watch` |
| `oneios-tool phone sim` | `phone sim [status\|esim\|probe]` | Batched read-only root collection over adb (skips `dumpsys` gracefully during an open session), privacy-safe summary + eSIM readiness + `cellctl` probe wrapper |

Host & device verification (2026-12-07):
- `runtime/bridges/net/test-oneios-net.sh` (464XLAT MTU 1436 + `v4-rmnet_data7` override resolving base table `1037` and MTU `1280` + TCPMSS + `/data/misc/net/rt_tables` + `gateway: none` + `1500` restore + IPv6-only uplink rejection).
- `drivers/cell/tests/host.sh` (52-byte v1 backward decode & 84-byte v2 layout with `baseband_version`, `>=10`-digit PII scrubbing, boot-arg gate, `sysctl kern.oneios_cell_state`, `/dev/oneios-cell` 0444).
- `userland/cellui/tests/host.sh` & `userland/cellui/build.sh` (process/boot-arg gating, `STStatusBarDataCellularEntry` RAT/bars/status mapping, `Carrier`/`Modem Firmware` strings, signed `arm64e` Mach-O dylib build).
- `cargo test --manifest-path runtime/Cargo.toml -p onecell-parse` (macOS) and Android cross `cargo clippy --target aarch64-linux-android -p onecell -p onebridges --tests -- -D warnings` + `cargo test --no-run --target aarch64-linux-android -p onecell -p onebridges`.

## 9a. Stage 4 (`STTelephonyStateProvider` ObjC hook) & Stage 3 (`en1`) integration

**Stage 4 (`STTelephonyStateProvider` ObjC hook over `OB_CH_CELL`):**
1. Shared bridge wiring (`OB_CH_CELL = 9`, **complete and host-tested**, not yet iOS-booted):
   - `drivers/bridge/oneios_bridge_proto.h` & `drivers/bridge/OneiOSBridge.c` / `drivers/sources.txt`: `OB_CH_CELL = 9` (`OB_CH_COUNT = 10`), `oneios_cell_start()` called from `OneiOSBridge.c`, and `bsd cell/OneiOSCell.c` compiled in `drivers/sources.txt`.
   - `runtime/bridges/proto/bridge.rs`, `runtime/bridges/devices/bridge_dev.rs` (`CellStatus`), `runtime/bridges/cell/src/client.rs` (`RadioClient::on_state_change`), and `runtime/xnuhost/src/session/bridges.rs`: always advertise `1 << OB_CH_CELL` in `HELLO` when `wifi=cell` or `cell-iradio=1` (`galaxy-s25-ultra` default, even while `wifi=auto` owns `en0`) is active, answer `OB_CELL_QUERY` with the sanitized 84-byte `ObCellState` (v2 with `baseband_version`), and push `OB_CELL_STATE` on change from startup snapshots and live `RadioClient` updates (zero PII).
2. In iOS 27.2.1 (`24B156`) userland (`userland/cellui/liboneios-cellui.dylib`, injected into `SpringBoard` & `Preferences` via `0128-hosted-dyld-inject-multi.patch`):
   - Poll `sysctlbyname("kern.oneios_cell_state", &st, &sz, NULL, 0)` on a `dispatch_source` / observer (or open `/dev/oneios-cell`, checking `st.version == OB_CELL_PROTO_VERSION && st.seq != 0`).
   - Hook `STTelephonyStateProvider`:
     - `isCellularRadioCapabilityActive` / `isRadioModuleDead` -> `YES` / `NO` when `OB_CELL_FLAG_RADIO_ON` is set.
     - `isSIMPresentForSlot:` -> `YES` when `(slot == st.active_slot)` and `(st.flags & OB_CELL_FLAG_SIM_PRESENT)` is set; `isDualSIMEnabled` -> `(st.flags & OB_CELL_FLAG_DUAL_SIM) != 0`.
     - Populate `STTelephonySubscriptionInfo` (`operatorName`, `SIMStatus`, `registrationStatus`, `dataConnectionType` from `st.rat`, `signalStrengthBars` from `st.bars`, `isNetworkRegistrationEnabled`) and call `signalStrengthChanged:info:`, `operatorNameChanged:name:`, `simStatusDidChange:status:`, and `STTelephonyStatusDomainDataProvider` `_updateDataForSlot:` whenever `st.seq` advances.
   - **Alternative / companion on iOS 27.2 (`SystemStatus.framework`, observed in `coreycusick/ios-guacamole` MIT `sweet-bars.m`):** publish `STStatusBarDataCellularEntry` under key `@"cellularEntry"` via `STStatusBarOverridesStatusDomainPublisher` (`"status-bar-overrides"`, keeping the publisher XPC connection alive, with `com.apple.systemstatus.publisher` + `com.apple.systemstatus.publisher.domains = ["status-bar-overrides"]` entitlements). Because `com.apple.systemstatus.publisher` is vended by SpringBoard in the **user-session bootstrap namespace** (connecting from root's system domain hits `systemstatusd` and fails entitlement validation), run either in-process inside SpringBoard or re-exec under SpringBoard's bootstrap port (`task_for_pid`).
   - Keep zero PII in logs (`st` contains no ICCID, IMSI, EID, IMEI, MSISDN, or cell ID).

**Stage 3 (`en1` plain Ethernet `OneiOSEthernet` beside `en0`):**
1. Guest kernel & ADT: `DeviceKind::Ethernet` (`/arm-io/ethernet`, `compatible = "oneios,ethernet"`, `chosen/mac-address-ethernet0`) is wired in `runtime/loader/src/machine.rs` and `runtime/xnuhost/src/session/bridges.rs` (`OneiOSEthernet` controller/interface driver in kernel pending `@os-stability`).
2. Host bridge (`runtime/bridges/devices/virtio_net.rs` + `runtime/xnuhost/src/session/bridges.rs`): `en1` is created with `virtio_net::create_with_link` (`VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS`) backed by `oneios0` tap + `DnsRelay` + `oneios-net.sh` NAT (`rmnet_data*` / `v4-rmnet_data*`) alongside `en0` (`wlan0`).
3. Service-order arbitration (`CellUplinkArbitrator`): iOS ranks wired Ethernet above Wi-Fi (`en0`), so `CellUplinkArbitrator` watches `wlan::set_link_watch` + `RadioClient` updates, holds `en1` carrier down (`VIRTIO_NET_S_LINK_UP = 0`) while `en0` is Wi-Fi-associated (unless `ONEIOS_CELL_PREFER=1`), and triggers `setupDataCall` recovery + `CellLinkGuard` + `oneios-net.sh up` + `en1.set_link_up(true)` automatically when `en0` has no Wi-Fi association.

Phone proof commands (when ready for a cellular session on `SM-S928B` or `SM-S938U`):
- Beside One UI (read-only): `oneios-tool phone sim` / `oneios-tool phone sim esim` / `oneios-tool phone sim probe --binary <path-to-cellctl>` (or `cellctl probe` / `cellctl snapshot` on device).
- The first mobile-data session (not booted yet): in One UI enable a SIM or eSIM profile and Mobile data, turn Wi-Fi
  off (`galaxy-s25-ultra` defaults `wifi-cell-if-no-wifi=1` & `cell-iradio=1`, or pass `wifi=cell` explicitly even with Wi-Fi on), then switch.
  Proof lines in `xnuhost.log`: `net: the phone's IPv4 interfaces at the start: ... rmnet_dataN ...`, `wifi: One UI had
  no Wi-Fi connection and mobile data on rmnet_dataN: iOS gets the made-up network over it (wifi=cell;
  galaxy-s25-ultra default)`, `cell: SIMn ready, ... wifi=cell: over mobile data (rmnet_dataN, ...)`, `oneios-net: uplink: rmnet_dataN`,
  `oneios-net: mtu: 1436`, `oneios-net: up: oneios0 192.168.77.1/24 -> rmnet_dataN (table ..., mtu 1436)`, on 464XLAT links `oneios-net: gateway: none` /
  `oneios-net: 464xlat: peer ...`, and with `cell-iradio=1` `cell: iradio SIMn: ...` on the READY slot. Take explicit conf keys out
  again with `phone conf unset` if the session shows a fault.

## 10. Risks and rules

- **The way back to One UI.** Nothing here stops, restarts or reconfigures rild, imsd or the modem; no raw QMI. A
  future IRadio client calls only what `com.android.phone` itself calls, deactivates its own data calls at SIGTERM,
  and after a SIGKILL `com.android.phone`'s restart takes the HALs back (`setResponseFunctions` replaces ours [I]).
  `oneios-net.sh down` removes only its own rules (by selector) and must run at the return as today.
- **A modem crash.** On this SoC a modem subsystem restart is the kernel's and rild's to handle; it does not take
  Wi-Fi down here (WCN785x is a separate chip) [I]. A wrong IRadio call could still drop service until rild recovers.
- **SELinux** stays Enforcing, no policy change: root's lookups of the radio HALs work [F]; rild's callbacks into
  `ksu` [I: proven for the supplicant's]. If they are refused the IRadio client logs a line naming SELinux, as the
  supplicant client does.
- **The side keys rule** is untouched: nothing here reads input. No realtime thread, no `/sys/power`, no reboot.
- **Private data.** `dumpsys isub` and `telephony.registry` hold ICCIDs, IMSIs, numbers and cell identities: tools
  print counts and states only; no such dump goes into the repo or a log.
- **Doc to correct:** [hardware.md](hardware.md) 3 "Mobile data (rmnet) as the uplink: not with this design (no NAT);
  not planned" predates `wifi=cell` (which does exactly that through NAT); it should point here.
