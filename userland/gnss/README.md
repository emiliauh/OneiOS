# `userland/gnss`: Guest `locationd` GNSS Simulation Bridge

Builds `liboneios-gnss.dylib` (`com.oneios.gnss`, signed `arm64e` iOS 27), injected into `locationd` via `0128-hosted-dyld-inject-multi.patch` when opt-in `gnss=1` is enabled.

## Behaviour

- **Gate:** activates only inside `locationd` when enabled (`oneios-gnss=1`, `/chosen/xnuhost/gnss == 1`, `ONEIOS_GNSS=1`, or `DYLD_INSERT_LIBRARIES` naming `liboneios-gnss.dylib`), and is kill-switched by `oneios-gnss=0` or `ONEIOS_GNSS=0`.
- **Transport:** opens `/dev/oneios-gnss` (requires `0131-hosted-cell-ipc-sandbox.patch` `gnss=1` allowlist), sends `OB_GNSS_START` (`1000 ms`, `OB_GNSS_MODE_MS_BASED`), and performs pure blocking `read()` without `poll()` or `<poll.h>`.
- **CoreLocation injection:** swizzles `CLSimulationControllerAdapter` (`beginService`/`endService`) inside `locationd` and feeds validated `CLLocation` fixes on `CLSimulationControllerSilo`.
- **Staleness & privacy:** a one-shot GCD watchdog stops and clears simulated locations after `> 5 s` without fresh fixes so stale coordinates are never replayed; raw coordinates are never logged.

## Build & Test

- Unit tests: `bash userland/gnss/tests/host.sh`
- Build & sign `arm64e` dylib: `userland/gnss/build.sh` -> `out/userland/gnss/liboneios-gnss.dylib` + `cdhashes.txt`
