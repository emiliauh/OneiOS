# `userland/cellsms` (`liboneios-cellsms.dylib`)

Opt-in iOS 27 guest SMS bridge dylib for `imagent` and `MobileSMS` over `/dev/oneios-cell-sms` (`OB_CH_CELL` = 9).

## Activation Gate

Strictly inert unless explicitly opted in AND `/dev/oneios-cell-sms` (or `kern.oneios_cell_state`) is available:

- Target processes (`getprogname()`): `imagent` (TX/RX + capability hooks) and `MobileSMS` (SMS capability hooks).
- Enabled when any of: `oneios-cell-sms=1` boot-arg, `/chosen/xnuhost/cell-sms == 1` DT property, `ONEIOS_CELL_SMS=1`, or `DYLD_INSERT_LIBRARIES` contains `liboneios-cellsms.dylib`.
- Always disabled by `oneios-cell=0` or `oneios-cell-sms=0`.

## Behaviour

1. **Capability / Active Context:** Hooks `CoreTelephonyClient` (`getActiveContexts:` / `getActiveContextsWithCallback:` synthesizing `CTXPCContexts` with `subscriptions`, `existingUserSubscriptions`, `voicePreferred`, and `dataPreferred` UUID; `getSubscriptionInfoWithError:` / `getSubscriptionInfo:` synthesizing `CTXPCServiceSubscriptionInfo`; default voice / preferred & current data contexts; and SMS readiness), `IMServiceImpl`, `IMAccountController`, `IMSharedMessageSendingUtilities`, `IMCTSMSUtilities`, `IMCTSubscriptionUtilities`, `IMDService`, `IMDAccount`, `IMDTelephonyServiceSession`, and `SMSServiceSession` so `Messages` and `imagent` treat SMS as active alongside `CommCenter-noncellular`.
2. **Outgoing SMS (`imagent`):** Hooks `CTMessageCenter` send selectors and `IMDTelephonyServiceSession`/`SMSServiceSession` `-sendMessage:toChat:style:account:`, writes `OB_CELL_SMS_TX` to `/dev/oneios-cell-sms`, waits asynchronously for `OB_CELL_SMS_TX_RESULT`, and posts `kCTMessageSentNotification` / `kCTMessageSendErrorNotification` plus `didSendMessage:` / `didReceiveError:`.
3. **Incoming SMS & IPC Reader (`imagent`):** Reads `/dev/oneios-cell-sms` via blocking `read()` on a background thread (sleeping in kernel `ocipcrd` without `SYS_poll` / syscall 230, which `imagent`'s sandbox denies), handles both `OB_CELL_SMS_TX_RESULT` completions and `OB_CELL_SMS_RX` incoming messages, injects `OB_CELL_SMS_RX` into `imagent` (`IMMessageItem` via `IMDServiceSession -didReceiveMessage:forChat:style:account:fromIDSID:` / `IMDMessageStore` + `IMDChatRegistry`), and writes `OB_CELL_SMS_RX_ACK` back to trigger `IRadioMessaging.acknowledgeLastIncomingGsmSms`.
4. **Privacy:** Never logs phone numbers, MSISDNs, SMS bodies, ICCID, or IMSI.

## Build & Host Tests

```sh
userland/cellsms/build.sh
cc -std=c11 -Wall -Wextra -Werror userland/cellsms/tests/test_cellsms.c -o /tmp/test_cellsms && /tmp/test_cellsms
```
