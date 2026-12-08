#!/bin/bash
# Host test of drivers/biometric (oneios_bio_proto.h + OneiOSBio.c).
set -euo pipefail
BIO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRIVERS=$(cd "$BIO/.." && pwd)

# Enforce Sandbox rules on kernel biometric sources (no poll/select/kqueue).
if grep -rn -E '<poll\.h>|sys/select\.h|\bpoll[[:space:]]*\(|selrecord|selwakeup' \
  "$BIO/OneiOSBio.c" "$BIO/oneios_bio_proto.h"; then
  echo "FAIL: poll/select forbidden in drivers/biometric" >&2
  exit 1
fi

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM

werror=
"${CC:-cc}" --version 2>/dev/null | grep -q clang && werror=-Werror
flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$BIO" -I"$BIO/tests/test-include" -I"$DRIVERS/bridge"
  "$BIO/test_bio.c" "$BIO/OneiOSBio.c" -o "$t/test_bio")
"${CC:-cc}" -fsanitize=address,undefined "${flags[@]}" 2>/dev/null || "${CC:-cc}" "${flags[@]}"
"$t/test_bio"

# Also verify OneiOSBio.c compiles without floating-point instructions (-mgeneral-regs-only).
if [ "$(uname -s)" = Darwin ] && command -v xcrun >/dev/null 2>&1; then
  xcrun clang -arch arm64 -mgeneral-regs-only -std=c11 -Wall -Wextra -Werror \
    -I"$BIO" -I"$BIO/tests/test-include" -I"$DRIVERS/bridge" \
    -c "$BIO/OneiOSBio.c" -o "$t/OneiOSBio.o"
fi

echo "ok: drivers/biometric wire layout, /dev/oneios-bio blocking read, ACM arming, mode gating, and opt-in guard"
