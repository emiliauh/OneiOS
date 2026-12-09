# Stage 4 Guest Cellular UI (`userland/cellui/`)

Guest-side arm64e dylib (`liboneios-cellui.dylib`, bundle ID `com.oneios.cellui`) for iOS 27 (`24B156`) that reads
sanitized cellular telemetry from `kern.oneios_cell_state` (`drivers/cell/OneiOSCell.c`) and drives:

1. **SpringBoard (`STStatusBarOverridesStatusDomainPublisher` + `STTelephony*`):** live status bar cellular signal
   bars, RAT indicator (`5G`, `LTE`, `3G`), SIM slot badge on dual-SIM devices, and carrier label (`Searching...`,
   `No Service`, `SIM Locked`, or operator short name).
2. **Preferences (`PSGAboutDataSource` + native `PSUICellularController` + `SettingsCellular` / `SettingsCellularUI`):**
   - **Settings -> General -> About:** keeps read-only `Carrier` and `Modem Firmware` (`baseband_version`, e.g.
     `S938USQUDDZJB`) rows intact via identity-preserving in-place `NSMutableArray` mutation and getter overrides:
     - `inject_about_specifiers` mutates `NSMutableArray` instances in place (preserving `PSGAboutDataSource` internal
       `_specifiers` identity across asynchronous `CoreRepair` `performUpdates:` refreshes without throwing
       `NSInternalInconsistencyException`) and copies/syncs `_specifiers` only for immutable `NSArray` callers when
       inserting missing rows.
     - Never replaces an existing stock `CARRIER` `PSSpecifier *` object or allocates a replacement specifier: when a
       stock `CARRIER` row is present (`CELLUI_CARRIER_ACTION_OVERRIDE_VALUE`), `inject_about_specifiers` keeps the
       exact `PSSpecifier *` pointer untouched, updating its `"value"` property in place only if
       `cellui_should_override_carrier_text(...)` matches a placeholder (`""`, `"—"`, `"-"`, `"Not Available"`,
       `"N/A"`, `"No SIM"`).
     - Dynamic Preferences getter hooks (`-[PSSpecifier performGetter]`, `-[PSGAboutDataSource valueForSpecifier:]` when
       present, and `-[PSGAboutDataSource _carrierVersion:]` when present) override `nil` or placeholder carrier strings
       with the live `carrier_value_from_state` string when `OB_CELL_FLAG_SIM_PRESENT` is set.
   - **Settings -> Cellular (native Apple `PSUICellularController` by default):**
     - Leaves `-[PSUICellularController specifiers]` intact by default so Apple's native Settings -> Cellular UI renders
       with `PSDataUsageStatisticsCache` (`CTDeviceDataUsage`), SIMs, Cellular Data Options, Network Selection, and APN
       Editor (`AllowEDGEEditing` / `ShowAPNEditor` / `Supports5G`). Opt-in `oneios-cell-custom-ui=1` in `kern.bootargs`
       restores the legacy `build_cellular_page_specifiers` (`OneiOSCellDetailController`) fallback.
     - Interposes `_CTServerConnectionGetRadioModuleIsDead` (`*isDead = false`), `_CTServerConnectionGetSIMStatus`
       (with immortal constant string fallbacks), `_CTServerConnectionGetSIMTrayStatus` (with immortal constant string
       fallbacks), `_CTServerConnectionCopyOperatorName`, `_CTServerConnectionCopyFirmwareVersion`, and
       `_CTServerConnection{Get,Set}CellularData*`, plus MobileGestalt bool & string overrides (`BasebandChipset` =
       `mav25`, `BasebandRegionSKU` = `LL/A`, `BasebandFirmwareVersion` = sanitized `baseband_version`).
     - Synchronously hooks (at launch, via mutex-guarded `_dyld_register_func_for_add_image` checking
       `objc_lookUpClass`, and on `NSBundleDidLoadNotification`) shared `CoreTelephonyClient` methods plus
       `PSSimStatusCache`, `CTCellularPlanManager` (`planItemsWithCompletion:`, `planItemsShouldUpdate:completion:`,
       `danglingPlanItemsShouldUpdate:completion:`, `didSelectPlanItem:isEnable:completion:`,
       `didSelectPlanForData:completion:`), `PSUICellularPlanManagerCache` (`shouldShowPlanSection[:]`,
       `isAnyLocalFlowTypeSupported`, `isWebUIFlowSupported`, `isActivationCodeFlowSupported`,
       `isCarrierItemFlowSupported` -> `NO`, and cached stable zero-PII `CTCellularPlanItem` / `CTUserLabel`
       instances with `label = "Primary"` / `"Secondary"`, `shouldDisplay` / `isSelectable` = `YES`,
       `isTransferred` / `isLocalTransfer` / `isCheckingCellularConnectivity` = `NO`, dummy UUID, `iccid = nil`,
       `phoneNumber = nil`), `PSUICarrierSpaceManager` (`capabilities` -> `nil`), `PSUICoreTelephonyDataCache` (wired to
       `kern.oneios_cell_data_enabled` and `kern.oneios_cell_roaming`), and `PSUICoreTelephonyRegistrationCache`.

3. **Field Test (`FTMInternal`, `*3001#12345#*`, native Apple `FTMInternal-4` UI by default):**
   - Lets Apple's native SwiftUI `FTMInternal-4` UI render unobstructed by default (`g_ftm_dashboard_window` is disabled
     unless `oneios-ftm-overlay=1` is explicitly set in `kern.bootargs`; `cellui_ftm_format_sections` remains intact for
     tests and opt-in fallback).
   - Feeds Apple's native `FTMInternal-4` via MobileGestalt (`BasebandChipset` = `mav25` -> `isMavDevice: 1`,
     `BasebandRegionSKU` = `LL/A`, `BasebandFirmwareVersion`, `HasBaseband`, `contains-cellular-radio`, `cellular-data`)
     and shared `CoreTelephonyClient` hooks (final-arg `^` vs `@?` signature-matched, with `ns_returns_retained` `+1`
     semantics and `CFBridgingRelease` original invocation on all `id`-returning `copy*` hooks: `getBandInfo:error:`,
     `getBandInfo:completion:`, `copyBandInfo:completion:` -> `CTBandInfo` via `initWithSupported:andActiveBands:` with
     `kCTRegistrationRadioAccessTechnology*` keys and `NSNumber` band values, `getSystemConfiguration:withError:`,
     `getSystemConfiguration:completion:` -> `CTLazuliSystemConfiguration` with `featureSupported = NO` /
     `featureEnabledByDefault = NO` and `nil` fallback, `copyCarrierBundleValue:...` including `NRSlicing = @NO` /
     `Supports5G = @YES`, `getCurrentCellInfo:`, `getSignalStrengthMeasurements:error:`,
     `getSignalStrengthMeasurements:completion:`, `getSignalStrengthInfo:`, `getSubscriptionInfo*` with `"Primary"` /
     `"Secondary"` zero-PII contexts including `labelID` / `NSNumber` `userDataPreferred` & `userDefaultVoice`,
     `getActiveContexts:`, `getActiveContextsWithCallback:`, `getActiveContextsWithError:` with
     `existingUserSubscriptions`, `getCurrentDataSubscriptionContext:`, `getCurrentDataSubscriptionContextSync:`,
     `getPreferredDataSubscriptionContext:`, `getPreferredDataSubscriptionContextSync:`,
     `getUserDefaultVoiceSubscriptionContext:`, `getSIMStatus:error:`, `getSIMStatus:completion:`, `getSIMTrayStatus:`,
     `getDualSimCapability:`, `getDataStatus:error:`, `getDataStatus:completion:`, `getDataStatusBasic:error:`,
     `getDataStatusBasic:completion:` using `CTDataStatus` / `CTDataStatusBasic` indicator/radio/bearer tech and
     `isInHomeCountry`, `getSupports5G*:error:`, `getInternationalDataAccessStatus:error:`,
     `getInternationalDataAccessStatusSync:`, `setInternationalDataAccessStatus:status:error:`, `getRatSelection:error:`,
     `getRatSelection:completion:`, `setRatSelection:selection:completion:`, `getOperatorName:error:`,
     `getLocalizedOperatorName:error:`, `copyOperatorName:*`, `copyRegistrationStatus:error:`,
     `copyRegistrationDisplayStatus:*`, `getIMSRegistrationStatus:*`, `getConnectionState:*`, `getRoamingStatus:*`).
   - Dynamically neutralizes all own `ABMWrapper` methods (`class_copyMethodList` + `cellui_ftm_abm_method_action`)
     and fast-fails baseband/ABM XPC (`xpc_connection_create_mach_service` redirect to `com.oneios.disabled.basebandd.xpc`,
     `dispatch_activate`, `xpc_connection_send_message_with_reply*`, `xpc_connection_activate` / `resume`) so
     `FTMInternal` stays responsive with `0` hangs or watchdogs.

## Safety & Zero-PII Guarantees

- **Zero PII:** uses only `struct ob_cell_state`, `struct ob_cell_rf_state` (MCC/MNC, band, ARFCN, bandwidth, RSRP/RSRQ/SINR,
  CA/NR flags; zero cell IDs), `struct ob_cell_manager_state`, and `struct ob_cell_pdp_config`. Never accesses ICCID,
  IMSI, EID, IMEI, MSISDN, or cell tower IDs.
- **Process & kill-switch gating:** immediately returns on any process other than `SpringBoard`, `Preferences`, or
  `FTMInternal`, when `kern.bootargs` contains `oneios-cell=0` or `oneios-cell-ui=0`, or when `kern.oneios_cell_state`
  returns `ENOENT` (leaving Galaxy S24 Ultra defaults untouched).
- **Defensive ObjC runtime usage:** all private UI/SystemStatus classes and selectors are resolved via
  `NSClassFromString`, `respondsToSelector:`, and `@try/@catch` guards.

## Verification Status

- **Boot 21 phone-booted on `SM-S938U` (`v0.1.68-s25u.21`, `92ea4f32`, `0` crashes):**
  - **Settings -> Cellular:** native Apple `PSUICellularController` rendered `Cellular Data` (ON), `Cellular Data Options: Roaming Off`, `AT&T` SIM line (`Turn On This Line` ON), `My Number`, `Current Period: Zero KB`, and `Call Time` with `0` text overlap and `0` PII.
  - **Field Test (`FTMInternal-4`, `*3001#12345#*`):** native Apple SwiftUI dashboard rendered `AT&T`, `Network Capabilities: SA`, `PLMN: 310 410` (`NSNumber`), `5G` `Band n5`, 32-bit `NRARFCN 174970`, `PCI 0`, `RSRP -100 dBm`, `RSRQ -12 dB`, `SNR 5.0`, and `TAC: Unknown` / `Cell Id: Unknown` (zero PII, `0` crashes).

## Build & Host Test

```sh
sh userland/cellui/build.sh
sh userland/cellui/tests/host.sh
```

`build.sh` compiles `out/userland/cellui/liboneios-cellui.dylib` (`arm64e`) with `scripts/ios/ios-clang` and signs it
with `oneios-tool ios sign --identifier com.oneios.cellui`. Kernel injection is handled by
`0128-hosted-dyld-inject-multi.patch` (`SpringBoard`, `Preferences`, colon-concatenated with `liboneios-s25u-ui.dylib`),
gated on `/chosen/xnuhost cell-ui=1`, `/private/var/oneios/enabled/cellui`, or `oneios-cell-ui=1` (and `oneios-cell=0` /
`oneios-cell-ui=0` kill switches), see `docs/cellular.md`.
