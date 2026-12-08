#!/bin/sh
# Host unit tests & Seatbelt invariants for userland/cellvoice (CI runs every executable */tests/host.sh).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=$(cd "$HERE/.." && pwd)
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "skip: no C compiler ($CC)"; exit 0; }

# Guard against Seatbelt-banned SYS_poll (syscall 230) in callservicesd/MobilePhone.
if grep -rnE "poll\.h|\bpoll\(" "$DIR/OneiOSCellVoice.m" "$DIR/cellvoice_map.h" >/dev/null 2>&1; then
    echo "FAIL: poll() or <poll.h> found in userland/cellvoice (blocked by Seatbelt in callservicesd)" >&2
    exit 1
fi

TMP=$(mktemp "${TMPDIR:-/tmp}/test_cellvoice.XXXXXX")
trap 'rm -f "$TMP"' EXIT
if "$CC" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$DIR" "$HERE/test_cellvoice.c" -o "$TMP" 2>/dev/null; then
    :
else
    "$CC" -std=c11 -Wall -Wextra -Werror -I"$DIR" "$HERE/test_cellvoice.c" -o "$TMP"
fi
"$TMP"
