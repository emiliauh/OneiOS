#!/bin/bash
# Host test of drivers/gnss (oneios_gnss_proto.h + OneiOSGnss.c).
set -euo pipefail
GNSS=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRIVERS=$(cd "$GNSS/.." && pwd)

# Enforce privacy & Sandbox rules on kernel GNSS sources.
if grep -rn -E '<poll\.h>|sys/select\.h|\bpoll[[:space:]]*\(|SYSCTL_PROC|selrecord|selwakeup' \
  "$GNSS/OneiOSGnss.c" "$GNSS/oneios_gnss_proto.h"; then
  echo "FAIL: poll/select/sysctl forbidden in drivers/gnss" >&2
  exit 1
fi
if grep -rn -E '\.(lat_deg|lon_deg|alt_m|speed_mps|bearing_deg)' "$GNSS/OneiOSGnss.c"; then
  echo "FAIL: OneiOSGnss.c must never access raw float coordinate fields" >&2
  exit 1
fi

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM

werror=
"${CC:-cc}" --version 2>/dev/null | grep -q clang && werror=-Werror
flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$GNSS" -I"$GNSS/tests/test-include" -I"$DRIVERS/bridge"
  "$GNSS/tests/test_gnss.c" "$GNSS/OneiOSGnss.c" -o "$t/test_gnss")
"${CC:-cc}" -fsanitize=address,undefined "${flags[@]}" 2>/dev/null || "${CC:-cc}" "${flags[@]}"
"$t/test_gnss"

# Also verify OneiOSGnss.c compiles without floating-point instructions (-mgeneral-regs-only).
if [ "$(uname -s)" = Darwin ] && command -v xcrun >/dev/null 2>&1; then
  xcrun clang -arch arm64 -mgeneral-regs-only -std=c11 -Wall -Wextra -Werror \
    -I"$GNSS" -I"$GNSS/tests/test-include" -I"$DRIVERS/bridge" \
    -c "$GNSS/OneiOSGnss.c" -o "$t/OneiOSGnss.o"
fi

echo "ok: drivers/gnss wire layout, /dev/oneios-gnss blocking read, auto-STOP, and privacy invariants"
