# kernel/patches/oneios-hosted/keystore: the AppleKeyStore service in software

Owner: q5-keystore (job Q5 of the board's queue of 2026-11-11). With `0022-keystore.patch`.

**The default software backend is not a security boundary.** Its class keys are derived from a constant in
`OneiOSKeyStore.cpp`. Whoever can read the Data store (`data/data.img`) can unwrap keys it wrapped, and no file on the Data volume
is encrypted by the guest. The store is protected by what One UI gives the file (the phone's own file-based
encryption of `/data`), nothing more. There is no passcode, no lock and no Secure Enclave. It exists so that iOS's
daemons find the service they expect and the keychain can store items.

`OneiOSKeyStoreTEE.inc` adds opt-in new writes through an Android KeyMint key (`oneios-keystore-tee=1`), still reads legacy software
wraps, and exposes `oneios_keystore_tee_seal_master` / `oneios_keystore_tee_open_master` (`OB_KS_SEAL_MASTER = 3` / `OB_KS_OPEN_MASTER = 4`,
`OP_SEAL_MASTER` / `OP_OPEN_MASTER` in `oneios-keystore-tee`, `scope = 255`). `OneiOSKeyStorePasscode.inc` and `OneiOSCredentialManager.inc`
add opt-in guest passcode, keybag lock/unlock state, and `AppleCredentialManager` (`oneios-aks-passcode=1` or DT `/chosen/xnuhost/aks-passcode == 1`,
default `0`; `oneios-aks-passcode=0` overrides DT).
The kernel validates the class and both buffer lengths before each call. An authenticated unwrap error is
returned to the caller. The guest's Data file protection still comes from One UI. See the
[KeyMint build and test notes](../../../../docs/keystore-tee.md) for the experimental prerequisites.

## Why

The S24 Ultra has no Secure Enclave, and the collection's `com.apple.driver.AppleSEPKeyStore` (the real
`AppleKeyStore` class, a SEP client) is left out of `kernel.kc` (`oneios-tool prelink roots`, `FORCE_OUT` in `tools/oneios-tool/crates/oneios-prelink/src/roots.rs`). Without a
service of that name, launchd logged `failed to find AppleKeyStore service` and its keybag boot task
`MKB_INIT: FATAL KEYBAG ERROR: failed to load system bag`.

**AppleSEPKeyStore must stay out of the roots.** This service registers a class named `AppleKeyStore`; with the
original in the collection the name is taken, `oneios_keystore_start` says so and starts nothing. Nothing in the
collection's closure links against the original kext (`kernel.kc.prelink.json` "closure"), so nothing else changes
in the prelink.

## What it is

| Piece | From | What |
|---|---|---|
| `AppleKeyStore` (IOService on IOResources) and `AppleKeyStoreUserClient` | UniXNU's **AppleKeyStoreState**, `NativeKeyStoreEvents.cpp`, BSD-2-Clause-Patent, at the kernel base's submodule commit (`external/Droid-VM-UniXNU/drivers/AppleKeyStoreState`, 42ff83e), compiled with hosted dispatch and logging edits | The matching class MobileKeyBag's event registration looks for, and the answers to libaks's state queries |
| `OneiOSKeyStore.cpp`, `OneiOSKeyStoreTEE.inc`, `OneiOSKeyStorePasscode.inc`, `OneiOSCredentialManager.inc` | here, after Droid-VM's `package/KeyStoreProbe.cpp` and `KeyStoreWrap.inc`, with iOS 27.2 ACM/passcode ABI derived from `coreycusick/ios-guacamole` (`MIT`) and `DenialOfGravity/ios-redfin` (`MIT`) | the start, class keys, wrap and unwrap, TEE bridge & master seal/open, opt-in passcode state machine, `AppleCredentialManager` (`'DRCS'` user client + HKDF-SHA256 / AES-256-GCM mode-2 transport unwrap), migration replies, and selector logging |
| `oneios-tool kernel gen keystore` | `tools/oneios-tool/crates/oneios-kernel/src/build_oneios_keystore.rs` (was `build-oneios-keystore.py` here), after `kernel gen aes` | `build/oneios-keystore/liboneioskeystore.a` in the kernel build tree |
| `0022-keystore.patch` | here | `oneios_keystore_start()` called from `oneios_board_late_start` (`osfmk/arm64/oneios_host.c`); `owner-dataprotect` on by default (`bsd/vfs/kpi_vfs.c`) |

Unlike the software AES, the two classes subclass `IOService` and `IOUserClient` of the kernel itself: no binding to
an original class of the collection is generated, and nothing depends on the kernelcache's addresses.

What the guest gets:

- **By default (`oneios-aks-passcode=0`), a system keybag that is always loaded, with no passcode.** `aks_get_system` (selector 14) answers handle 0;
  keybagd needs no `systembag.kb`, and `/private/var/keybags` stays empty (`docs/userland.md`, tweak `keybag`).
  The lock state (selector 7) is "unlocked since boot"; the device state (17, 35) is the DER set libaks parses,
  with `sls` = 3 (MobileKeyBag's "no passcode set", Droid-VM's iPadOS 27 value; boot argument `oneios-aks-sls=N`
  for another). Selectors 0, 4, 5, 8, 9, 12, 13, 26, 27, 32, 55, 100, 101 and 115 succeed with no output (with 8, 32, 100, 115 handled via `OneiOSKeyStoreSelectors.inc` when `oneios-aks-passcode=0`).
- **Additional iOS 27 selectors and async wake-port leak fix** (`OneiOSKeyStoreSelectors.inc`, ported from
  `brunostjohn/ios-on-switch-lmao` `AKSSelectors.h` / `NativeKeyStoreEvents.cpp`, `BSD-2-Clause-Patent`, commit
  `9f681c3358`): `aks_get_bag_uuid` (23) returns a stable 16-byte per-device RFC 9562 v8 UUID for handle 0
  (derived via SHA-256 from `/arm-io/data-store`'s `oneios,volume-uuid` + `oneios,sha256`, falling back to `kRoot`)
  and `0xe00002f0` (`kAksNotFound`) for other handles; `aks_get_configuration` (31) and `aks_memento_get_state`
  (139) answer `0xe00002f0`; `aks_generation` (40) returns `[0]` when a scalar output is requested;
  `aks_notify_state_set` (102) / `aks_notify_state_is_set` (103) latch and read the first-unlock notification flag;
  `aks_se_support_in_rm_is_set` (107) answers `[0]`. On any successful async call
  (`rc == kIOReturnSuccess && args->asyncWakePort != MACH_PORT_NULL`), the staged user client calls
  `releaseAsyncReference64(args->asyncReference)` so the transferred wake-port send right is not leaked. Host unit
  test: `keystore/tests/selectors.cpp` (run by `kernel/tests/host.sh`; host-tested only, not phone-booted).
- **Opt-in passcode, lock state, and `AppleCredentialManager` (`oneios-aks-passcode=1` or DT `/chosen/xnuhost/aks-passcode == 1`):** implemented in `OneiOSKeyStorePasscode.inc` (`oneios_keystore_passcode`) and `OneiOSCredentialManager.inc` (`oneios_acm_start`, `oneios_acm_resolve_secret`), wired into `OneiOSKeyStore.cpp` (`oneios_keystore_start()`, `native_aks_lock_state()`, `oneios_keystore_wrap()`). Every AKS and ACM hook checks `oneios_aks_passcode_enabled()` before evaluating or dereferencing caller pointers/descriptors so default `0` boots register zero `AppleCredentialManager` classes or services and preserve upstream selector routing bit-for-bit. `tools/oneios-tool/crates/oneios-kernel/src/build_oneios_keystore.rs` (`REQUIRED` + `EDITS`) routes selectors `7, 8, 9, 12, 13, 15, 17, 26, 31, 32, 35, 40, 42, 105` in `NativeKeyStoreEvents.cpp` when `oneios_aks_passcode == 1` before `switch (selector)` (while keeping `8, 23, 31, 32, 40, 100, 102, 103, 107, 115, 139` routed to `oneios_keystore_selector` and `34, 65, 93` to `oneios_keystore_migration`, avoiding duplicate case labels) and strips `__DATA,__mod_init_func` from `OneiOSKeyStore.o` (`__GLOBAL__sub_I_OneiOSKeyStore.cpp`) so `AppleCredentialManager` and `AppleCredentialManagerUserClient` metaclasses only register inside `oneios_acm_start()` when enabled.
  - *State, selectors, and notifications:* starts in no-passcode (`sls = 3`, `ss = 0x6`), transitions to unlocked (`sls = 0`, `ss = 0x4`) when `aks_change_secret(_se)` (15, including 11-scalar iOS 27.2 ABI) sets a non-empty passcode (returning temporary handle `0x51` for `keybagd`), locks (`sls = 1`, `ss = 0x5`) on `aks_lock_bag` (13) / `aks_lock_device` (8) / `aks_lock_device_now` (32), rejects `aks_assert_hold` (26) with `0xe00002e2` (`kIOReturnNotPermitted`) while locked, returns a stable 16-byte bag UUID for `aks_get_bag_uuid` / `aks_save_bag` (31), verifies packed passcodes or 16-byte ACM handles via `aks_verify_password(_with_acm)` (42, 5-scalar `[handle, memento, uaddr, len, with_acm]` packed `{u32 count, u32 ilen, bytes}` or struct/descriptor input without unlocking), and posts `messageClients(0xe3ffd00du)` on lock/unlock/change/failure plus `messageClients(0xe3ffd00fu)` on first unlock (BFU -> AFU). Setting, changing, and removing a passcode preserves `gClassKey` so existing Keychain/dataprotect wraps remain decryptable.
  - *Verification & retry backoff:* 16-byte random salt (`read_random`), PBKDF2-HMAC-SHA256 (`1000` iterations, constant-time compare, wiped scratch buffers, startup self-test in `passcodeStart()`), supporting `copyin` pointer ABIs (selectors 9/12 `in[1..2]`, selector 15 `in[3..6]`, selector 42 `in[2..3]`), structure-input ABIs (`ns == 1/2/3`), and automatic 16-byte externalized ACM context handle resolution via `oneios_acm_resolve_secret()`. Wrong passcodes return `0xe007c008`; 5 consecutive failures arm exponential backoff (`60` s doubling up to `900` s), returning `0xe00002d5` (`kAksBusy`) during cooldown and reporting `sb`/`sfa` in device-state DER.
  - *Class A/B gating & TEE master sealing:* when `oneios-aks-passcode=1` and locked, `oneios_keystore_wrap()` (`selector 11`) denies unwrap for protection classes `1, 2, 6, 9, 12` (`keyclass % 32`) with `0xe00002e2` before touching KeyMint or software class keys (Class C `3, 7, 10` remains available after first unlock, and Class D remains unlocked). When `oneios_keystore_tee_ready()` is true, setting a passcode seals a 32-byte random master key via `oneios_keystore_tee_seal_master()` (`OB_KS_SEAL_MASTER = 3`, `scope = 255`), locking wipes the in-memory `master_key`, and unlocking unseals it via `oneios_keystore_tee_open_master()` (`OB_KS_OPEN_MASTER = 4`, `scope = 255`) before clearing lock state. Master state is in-memory only (lost across guest reboots).
  - *`AppleCredentialManager` (`'DRCS'` channel):* `AppleCredentialManager` / `AppleCredentialManagerUserClient` exposes selector `0` (`'DRCS'` `0x53435244` command buffer via `IOMemoryDescriptor::prepare()` / `readBytes()` / `writeBytes()` / `complete()`) and selectors `1`/`2` (zeroed scalar outputs). Implements contexts (`1` `ContextCreate`, `36` `ContextCreate2` with optional flags, `2` `ContextDelete` retaining deleted IDs in `gAcmGone[16]`, `18`/`37` `ContextCreateWithExternalForm(2)`, `19` `ContextGetExternalForm`), `AddCredential` (`5`: verifies `kCredPassphraseEntered` plaintext or mode-2 wrapped against passcode/backoff; refuses forged `kCredPasscodeValidated` and unarmed `kCredBiometryMatched`), `RemoveCredentialsByValue`/`Type` (`6`/`9`), `VerifyPolicy` (`3`: checks credential freshness `600s` & backoff, accepts `BiometricRatchetAuthentication`, emits 512 zero bytes for type-1 `VerifyPolicyAndCopyRequirementEx`), `ContextSetData` (`40`) & `ContextGetData` (`41`: provisions 32B `key 13` seed, unwraps `key 7` AES-256-GCM mode-2 blob `0x02 | IV(16B) | ct | tag(16B)` using RFC 5869 `HKDF-SHA256(key13, ctx_id, "acm_transport")` across live/`gAcmGone`/zero/empty salts, returns plaintext on short reads and wrapped blob on long reads), `GetEnvironmentVariable` (`25`: `0x45` pool info, stored keys from `SetEnvironmentVariable`, `-7` when unset, `-3` on short requests), `SetEnvironmentVariable` (`44`: stores/clears keyed env values), `TRMLoadState` (`38`: unlocked/unrestricted zero TRM state), accepted no-ops (`26`, `28`), `SEPControl` (`51`: `{1, 2, 0}` ratchet query -> 512 zero bytes), and named unsupported queries (`27`, `31`, `33`, `45`, `46`, `48`, `49` -> `-3`). Self-tested at start against RFC 5869 HKDF-SHA256 and NIST SP 800-38D AES-256-GCM vectors.
- **Class keys.** One 256-bit key per protection class (a class is the low five bits of the number libaks passes:
  A to D are 1 to 4, the keychain's classes 6 to 12), made at start as AES-256 of a label and the class number under
  the constant root key. The same on every boot and every phone: keys wrapped on one start unwrap on the next.
- **Wrap and unwrap** (`aks_wrap_key` selector 10, `aks_unwrap_key` selector 11; scalars in: keybag handle and
  class; the key in and out as structures; for 10 the class as the scalar out). AES key wrap with padding
  (RFC 5649) under the class's key, in software through the kernel's `libkern/crypto/aes.h` (corecrypto). Keys of
  1 to 512 bytes; a wrapped key is the key rounded up to 8 bytes plus 8, the size a real one has (40 bytes for a
  32-byte key). Unwrapping with another class, or changed bytes, fails with `0xe00002bc`. The start runs a test
  (wrap, unwrap, wrong class, changed byte, three lengths) and starts nothing if it fails.
- **Data migration & volume/TRM queries** (24B156). `aks_stash_load` (34) takes two scalars (bag handle and flags) and
  returns one scalar, zero. Libaks converts that scalar to a boolean for whether a stash was loaded. The
  hosted system bag is already available and there is no stash. `aks_set_keybag_for_volume_with_cookie` (65)
  takes two scalars (bag handle and flags) and a 48-byte volume/cookie structure; with software `owner-dataprotect`
  there is no encrypted volume keybag to map, so it validates inputs and succeeds (`MKB_INIT` data volume mapping).
  `aks_get_internal_info_for_key` (93) takes one bag-handle scalar and an optional 18-byte key identifier. It
  returns zero bytes, including when the caller supplies an out-of-line output buffer. The software service has no
  SEP key metadata. `seshat_sep_rm_init` (107) takes zero inputs and returns one scalar (`0` unlocked/ready TRM
  status). Note `tools/oneios-tool/crates/oneios-kernel/src/build_oneios_keystore.rs` must route `34, 65, 93, 107`
  to `oneios_keystore_migration`.
- **The Data volume's protection classes** (UniXNU's `owner-dataprotect`, `ipados27-bringup.patch`, already in the
  board series): the Data volume is an unencrypted APFS volume, where APFS keeps no class. The class a caller sets
  on a file or folder is kept in the extended attribute `com.unixnu.dataprotect-class`, and a file without one reads
  as class D. `0022` turns this on without a boot argument (`owner-dataprotect=0` turns it off).
- Every other selector fails with `0xe00002c7`, as UniXNU's does. The log records each selector's first success, first error, and first unsupported reply with the
  calling process (`oneios-keystore: selector N from NAME: 0x...`). The first unsupported reply also logs
  scalar input count and values, structure input size, scalar output count and structure output size.
  Selectors 256 and higher share the existing rate limit.

Boot arguments: `oneios-keystore=0` (no service: the old failure), `oneios-aks-passcode=1` (opt-in passcode, keybag lock/unlock & `AppleCredentialManager`, default `0`; also enabled by DT `/chosen/xnuhost/aks-passcode == 1` unless `oneios-aks-passcode=0`), `oneios-aks-sls=N` (only when `oneios-aks-passcode=0`), `oneios-keystore-tee=1` (opt-in KeyMint wrap/master sealing), `owner-dataprotect=0`. None is needed; S24 Ultra defaults are unchanged (`aks-passcode` boolean switch in `runtime/switches/src/lib.rs`, default off).

Not provided: persistent `systembag.kb` / cross-reboot master-key storage, keybags other than the system one (backup, escrow, per-user), the reference-key
operations (`aks_ref_key_*`: selectors that reach the Secure Enclave's own keys, used for attestation and some
`SecKey` items), per-file keys in the kernel (the Data volume is unencrypted, APFS asks for none), any in-kernel
caller of the original kext's exported functions (none is in the collection's closure).

## Build

`kernel/build-hosted.sh` adds `oneios-tool kernel gen keystore` to the board's archives of the build's device
repository, before the GPU's, and adds `-Wl,-force_load,{tree}/build/oneios-keystore/liboneioskeystore.a` to the
hosted defconfig's `CONFIG_XNU_EXTRA_LD_ARCHIVES`. `kernel/lib/stage.sh` checks out the component's submodule. The
component's static initializer is taken out of `__mod_init_func` and run by `oneios_keystore_start` inside a module
load, as for NativeAES. `oneios_keystore_start` is weak in `oneios_host.c`: a kernel linked without the archive
starts none.

## Tested

The original bridge was tested on the PC on 2026-11-11. The 2026-12-04 phone baseline shows it starting and
refusing datamigrator selectors 93 and 34. The added replies pass `kernel/tests/host.sh` on the build laptop
(scalar and structure arguments, inline and out-of-line empty replies, malformed requests). The changed
archive and 24B156 kernel built with `HOSTED_OUT=airfix ONEIOS_CRYPTO=original kernel/build-hosted.sh`.
On the 2026-12-04 S24 Ultra upgrade boot, both replies returned success to datamigrator and iOS
reported `Keybag loaded successfully`. See the [migration timings and proof lines](../../../../docs/migration-24b156-2026-12-04.md).

- On 2026-12-06, host unit tests in `tests/migration.cpp`, `tests/tee.cpp`, and `tests/passcode.cpp` passed under `-std=c++11 -Wall -Wextra -Werror` (and `-fsanitize=address,undefined` via `kernel/tests/host.sh` covering off-gate equivalence, `OP_SEAL_MASTER`/`OP_OPEN_MASTER`, PBKDF2-HMAC-SHA256 RFC vectors, constant-time verify, `0x51` temp handle, `IOMemoryDescriptor::prepare()`/`complete()`, lock/unlock/`aks_assert_hold` transitions, Class A/B/C/D gating, and 5-failure 60s..900s exponential backoff).
- On 2026-12-08, expanded `tests/passcode.cpp` passed under both `-std=c++11` and `-std=c++17` with `-Wall -Wextra -Werror -fsanitize=address,undefined` (covering DT `/chosen/xnuhost/aks-passcode=1` & `oneios-aks-passcode=0` override, RFC 5869 HKDF-SHA256 Test Cases 1/2/3, NIST SP 800-38D AES-256-GCM Test Cases 13/14/16 + 16B IV mode-2 unwrap + `gAcmGone[16]` deleted-context salts, `'DRCS'` commands & descriptor wiring, 11-scalar `aks_change_secret_se`, selector `31` `aks_get_bag_uuid`, selector `42` `aks_verify_password(_with_acm)` + 16B ACM handle unwrapping, selector `26` `kIOReturnNotPermitted` when locked, BFU -> AFU `0xe3ffd00f` first-unlock notification, and `gClassKey` item preservation). Kernel build and `cargo test` in Stage 3 / phone boot remain pending.
- The key wrap, on the host once (not a committed test): `wrapKey` and `unwrapKey` as they are in
  `OneiOSKeyStore.cpp`, compiled against OpenSSL's AES, give the bytes of OpenSSL's `aes-256-wrap-pad` for every
  key length from 1 to 512, unwrap them, and refuse a changed byte.
- In the guest (`qemu-aarch64 -cpu cortex-a710`, 8 vCPUs, 4 GiB, `docs/building.md` section 5): the service
  starts, its start test passes, launchd finds it and the keybag boot task ends with `DONE MKB_INIT`. Called and
  answered: 0 and 14 (keybagd), 7 and 35 (powerd), 17 (backboardd), 10 and 11 (securityd wraps and unwraps).
  Called and **not answered**: 107 (keybagd). Not checked: a keychain item read back after a restart, the
  protection-class attribute on a file. The log lines and the boots: `kernel/patches/oneios-hosted/README.md`,
  "0022-keystore".
