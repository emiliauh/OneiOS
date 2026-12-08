#!/bin/bash
# Host test of drivers/cell (oneios_cell_proto.h + OneiOSCell.c). Run by CI and by hand:
#   drivers/cell/tests/host.sh
set -euo pipefail
CELL=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRIVERS=$(cd "$CELL/.." && pwd)

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM

werror=
"${CC:-cc}" --version 2>/dev/null | grep -q clang && werror=-Werror
flags=(-std=c11 -O1 -g -Wall -Wextra $werror -I"$CELL" -I"$CELL/test-include" -I"$DRIVERS/bridge"
  "$CELL/test_cell.c" "$CELL/OneiOSCell.c" -o "$t/test_cell")
"${CC:-cc}" -fsanitize=address,undefined "${flags[@]}" 2>/dev/null || "${CC:-cc}" "${flags[@]}"
"$t/test_cell"
