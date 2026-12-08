# Stage 4 Guest Cellular UI (`userland/cellui/`)

Guest-side arm64e dylib (`liboneios-cellui.dylib`, bundle ID `com.oneios.cellui`) for iOS 27 (`24B156`) that reads
sanitized cellular telemetry from `kern.oneios_cell_state` (`drivers/cell/OneiOSCell.c`) and drives:

1. **SpringBoard (`STStatusBarOverridesStatusDomainPublisher` + `STTelephony*`):** live status bar cellular signal
   bars, RAT indicator (`5G`, `LTE`, `3G`), SIM slot badge on dual-SIM devices, and carrier label (`Searching...`,
   `No Service`, `SIM Locked`, or operator short name).
2. **Preferences (`PSGAboutDataSource` + `PSSpecifier` + `PSListController` defensive hooks):** read-only `Carrier` and
   `Modem Firmware` (`baseband_version`, e.g. `S938USQUDDZJB`) rows in Settings -> General -> About, plus a Settings ->
   `Cellular` interactive toggle and status summary (`PSUICellularController` / `OneiOSCellDetailController`) when a
   SIM is present:
   - `inject_about_specifiers` mutates `NSMutableArray` instances in place (preserving `PSGAboutDataSource` internal
     `_specifiers` identity across asynchronous `CoreRepair` `performUpdates:` refreshes without throwing
     `NSInternalInconsistencyException`) and copies/syncs `_specifiers` only for immutable `NSArray` callers when
     inserting missing rows.
   - Never replaces an existing stock `CARRIER` `PSSpecifier *` object or allocates a replacement specifier: when a
     stock `CARRIER` row is present (`CELLUI_CARRIER_ACTION_OVERRIDE_VALUE`), `inject_about_specifiers` keeps the
     exact `PSSpecifier *` pointer untouched (without copying `specs` or writing `_specifiers` unless `needModem`),
     updating its `"value"` property in place only if `cellui_should_override_carrier_text(...)` matches a placeholder
     (`""`, `"—"`, `"-"`, `"Not Available"`, `"N/A"`, `"No SIM"`).
   - Dynamic Preferences getter hooks (`-[PSSpecifier performGetter]`, `-[PSGAboutDataSource valueForSpecifier:]` when
     present, and `-[PSGAboutDataSource _carrierVersion:]` when present) override `nil` or placeholder carrier strings
     with the live `carrier_value_from_state` string when `OB_CELL_FLAG_SIM_PRESENT` is set, while `CELLUI_CARRIER_ACTION_INSERT`
     inserts missing rows idempotently via `cellui_plan_about_injection()` after
     `WIFI_ADDRESS`/`BLUETOOTH_ADDRESS`/`SERIAL_NUMBER` (falling back to `NAME`/`MODEL_NUMBER`, or end only if none
     exist) ahead of late-loading bottom sections.

## Safety & Zero-PII Guarantees

- **Zero PII:** uses only `struct ob_cell_state` (`flags`, `active_slot`, `slot_count`, `sim_state`, `reg_state`, `rat`,
  `bars`, `signal_dbm`, `seq`, `operator_name`, `baseband_version`). Never accesses ICCID, IMSI, EID, IMEI, MSISDN,
  PLMN, or cell tower IDs.
- **Process & kill-switch gating:** immediately returns on any process other than `SpringBoard` or `Preferences`, when
  `kern.bootargs` contains `oneios-cell=0` or `oneios-cell-ui=0`, or when `kern.oneios_cell_state` returns `ENOENT`
  (leaving Galaxy S24 Ultra defaults untouched).
- **Defensive ObjC runtime usage:** all private UI/SystemStatus classes and selectors are resolved via
  `NSClassFromString`, `respondsToSelector:`, and `@try/@catch` guards.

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
