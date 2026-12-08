#!/bin/sh
# macOS host checks for userland/s25u-ui: compiles and signs the arm64e iOS dylib via Xcode SDK.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=$(cd "$HERE/.." && pwd)
REPO=$(cd "$DIR/../.." && pwd)

OUT=$(mktemp -d "${TMPDIR:-/tmp}/s25u-ui-mac.XXXXXX")
trap 'rm -rf "$OUT"' EXIT

"$DIR/build.sh" "$OUT" >/dev/null
DYLIB="$OUT/liboneios-s25u-ui.dylib"
test -s "$DYLIB"

# Verify Mach-O slice is arm64e and 4 KiB ad-hoc cdhash signature exists.
if command -v file >/dev/null 2>&1; then
    INFO=$(file "$DYLIB")
    case "$INFO" in
        *dynamically\ linked\ shared\ library*arm64e*|*arm64e*dynamically\ linked\ shared\ library*) ;;
        *) echo "FAIL   unexpected file output: $INFO" >&2; exit 1 ;;
    esac
fi
if command -v grep >/dev/null 2>&1; then
    grep -q "arm64e pages=4096 com.oneios.s25u-ui" "$OUT/cdhashes.txt"
fi
echo "s25u-ui mac dylib build+sign: ok ($(cat "$OUT/cdhashes.txt"))"
