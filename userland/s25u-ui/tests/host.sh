#!/bin/sh
# Host tests for userland/s25u-ui (CI runs every executable */tests/host.sh).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=$(cd "$HERE/.." && pwd)
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "skip: no C compiler ($CC)"; exit 0; }

OUT=$(mktemp "${TMPDIR:-/tmp}/s25u-ui-test.XXXXXX")
trap 'rm -f "$OUT"' EXIT

"$CC" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$DIR" \
    "$DIR/s25u_ui_geometry.c" "$DIR/tests/test_geometry.c" -lm -o "$OUT"
"$OUT"

if [ "$(uname -s)" = Darwin ] && [ -x "$DIR/tests/host-mac.sh" ]; then
    "$DIR/tests/host-mac.sh"
fi
