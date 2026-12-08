#!/bin/bash
# Host unit tests and static invariants for userland/gnss.
set -euo pipefail
GNSS_USER=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Enforce no poll/select and no raw coordinate logging in userland/gnss.
if grep -rn -E '<poll\.h>|<sys/select\.h>|\bpoll[[:space:]]*\(' "$GNSS_USER/OneiOSGnss.m" "$GNSS_USER/gnss_bridge.h"; then
  echo "FAIL: poll()/select() forbidden in userland/gnss" >&2
  exit 1
fi
if grep -rn -E 'os_log.*(lat_deg|lon_deg|coord|latitude|longitude)' "$GNSS_USER/OneiOSGnss.m"; then
  echo "FAIL: OneiOSGnss.m must never log raw coordinates" >&2
  exit 1
fi

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM

werror=
"${CC:-cc}" --version 2>/dev/null | grep -q clang && werror=-Werror
flags=(-std=c11 -O1 -g -Wall -Wextra $werror "$GNSS_USER/tests/test_gnss_userland.c" -lm -o "$t/test_gnss_userland")
"${CC:-cc}" -fsanitize=address,undefined "${flags[@]}" 2>/dev/null || "${CC:-cc}" "${flags[@]}"
"$t/test_gnss_userland"

echo "ok: userland/gnss gates, coordinate validation, 5s staleness, and privacy invariants"
