# Guest CallKit & Telephony Voice Bridge (`userland/cellvoice/`)

Guest-side `arm64e` dylib (`liboneios-cellvoice.dylib`, bundle ID `com.oneios.cellvoice`) for iOS 27 (`24B156`) that registers a `CallKit` `CXProvider` (`CXHandleTypePhoneNumber`) and hooks `TelephonyUtilities` (`TUCallCenter`) / `MobilePhone` `tel:` URL opens to bridge voice calls over `/dev/oneios-cell-voice` (`OB_CH_CELL` voice messages `8..=10`).

## Wire Transport (`/dev/oneios-cell-voice`)

- Uses the shared protocol structs and framing from [`drivers/cell/oneios_cell_proto.h`](../../drivers/cell/oneios_cell_proto.h):
  - `write()` sends `2056`-byte `struct ob_cell_ipc_frame` frames with `msg_type = OB_CELL_VOICE_CMD` (`8`) and `payload_len = 76` (`struct ob_cell_voice_cmd`).
  - A background blocking-`read()` reader thread on the `O_RDWR | O_CLOEXEC` (or `O_RDONLY | O_CLOEXEC` fallback) device descriptor sleeps in the kernel (`ocipcrd`) until a `2056`-byte `struct ob_cell_ipc_frame` arrives, then dispatches `OB_CELL_VOICE_EVENT` (`9`, `80`-byte `struct ob_cell_voice_event`) and `OB_CELL_VOICE_IMS_STATUS` (`10`, `80`-byte `struct ob_cell_voice_ims_status`) onto the serial bridge queue (avoiding `SYS_poll` / syscall 230, which `callservicesd`'s sandbox denies).

## Verified Framework Symbols & Selectors

Inspected directly against Xcode `iPhoneOS27.2.sdk/System/Library/Frameworks/CallKit.framework` and macOS `/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd`:

- **`CallKit.framework` (`CXProvider`, `CXProviderConfiguration`, `CXCallController`, `CXHandle`, `CXCallUpdate`, `CXTransaction`, `CXStartCallAction`, `CXAnswerCallAction`, `CXEndCallAction`, `CXSetHeldCallAction`, `CXSetMutedCallAction`, `CXPlayDTMFCallAction`):**
  - `initWithConfiguration:`, `setDelegate:queue:`, `reportNewIncomingCallWithUUID:update:completion:`, `reportNewOutgoingCallWithUUID:update:`, `reportOutgoingCallWithUUID:startedConnectingAtDate:`, `reportOutgoingCallWithUUID:connectedAtDate:`, `reportCallWithUUID:endedAtDate:reason:`, `requestTransaction:completion:`, `supportedHandleTypes`, `fulfillWithDateStarted:`, `fulfillWithDateConnected:`, `fulfillWithDateEnded:`
- **`TelephonyUtilities.framework` / `callservicesd` (`TUCallCenter`, `TUCallProviderManager`, `TUDialRequest`, `TUHandle`, `CSDCallController`, `TURouteController`, `CSDRouteController`, `CSDRouteManager`, `TURoute`):**
  - `dialWithRequest:completionWithError:`, `dialWithRequest:reply:`, `answerCallWithRequest:`, `disconnectCall:`, `holdCall:`, `unholdCall:`, `setUplinkMuted:`, `pickRoute:`, `pickRoute:error:`, `pickRoute:routeSelectionProvenance:`, `pickRouteWithUniqueIdentifier:`, `pickRouteWithUniqueIdentifier:routeSelectionProvenance:`, `pickRouteWithUniqueIdentifier:shouldWaitUntilAvailable:routeSelectionProvenance:`, `telephonyProvider`, `handle`, `uniqueProxyIdentifier`, `isSpeaker`, `isBluetooth`

## Gating, Silent Test Mode, & Privacy

- **Process split (`callservicesd` vs `MobilePhone`):**
  - `callservicesd` (`proc=1`) is the **sole** `CXProvider` owner and the **sole** `/dev/oneios-cell-voice` reader/writer (blocking `read()` + `write()`). Hooks both `TUCallCenter` and `CSDCallStateController`, suppressing `orig_*` forwarding once `OneiOSCallVoiceBridge` handles a dial/hangup/hold request.
  - `MobilePhone` (`proc=2`) never instantiates a duplicate `CXProvider` and never opens `/dev/oneios-cell-voice`; it forwards `openURL:tel:` / `TUCallCenter` dial requests to `callservicesd` over `TUCallCenter` XPC (`callServicesInterface`) while suppressing `orig_*` forwarding once handled.
- **Process scope:** activates **only** inside `callservicesd` and `MobilePhone`; immediately inert in every other process.
- **Opt-in gating:** activates only when `kern.bootargs` contains `oneios-cell-voice=1`, `/chosen/xnuhost/cell-voice == 1`, or `DYLD_INSERT_LIBRARIES` contains `liboneios-cellvoice.dylib` (injected by `0128-hosted-dyld-inject-multi.patch` on `oneios-cell-voice=1`, DT `/chosen/xnuhost/cell-voice == 1`, or `/private/var/oneios/enabled/cellvoice`). Always disabled by `oneios-cell-voice=0` or `oneios-cell=0` (leaving S24 Ultra defaults unchanged).
- **Silent test flag (`flags & 1`):** when `kern.bootargs` contains `oneios-cell-voice-silent=1`, all outgoing/incoming commands carry `OB_CELL_VOICE_FLAG_SILENT_TEST` so host `voice_bridge` + `ims::rtp` perform real SIP + RTP comfort-noise signaling with zero loudspeaker output.
- **Privacy invariant:** phone numbers, `tel:` addresses, and handles are scrubbed cleanly and redacted (`<redacted len=...>`) in all `os_log` output.

## Live Broadcast & Verification Status

- **Remote-only `TUProxyCall` broadcast (`a6c60848`):** `csd_broadcast_to_manager_on_queue` skips local in-process `callservicesd` `CSDClient` listeners (`!csd_client_is_remote(client)`) and delivers synthesized `TUProxyCall` snapshots exclusively to remote XPC clients (`InCallService`, `SpringBoard`, `MobilePhone`), preventing `-[TUProxyCall liveVoicemailStatus]` `SIGABRT` crashes while driving live call status and hangup dismissal (`disc=1`).
- **Boot 21 phone-booted on `SM-S938U` (`v0.1.68-s25u.21`, `92ea4f32`):** `0` `callservicesd` crashes across `6/6` Attempt-1 `611` calls (`3` 5G NR SA + `3` LTE-only), live `0:00` Dynamic Island call pill updates (`local=0 remote=17/18`), and clean `CANCEL` -> `200 OK` -> `487` -> `ACK` hangup with complete pill dismissal (`broadcast calls=0 disc=1`).

## Build & Host Test

```sh
sh userland/cellvoice/build.sh
bash userland/cellvoice/tests/host.sh
```
