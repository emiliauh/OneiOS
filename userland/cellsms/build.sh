#!/bin/sh
# Build and ad-hoc sign liboneios-cellsms.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage: userland/cellsms/build.sh [OUT_DIR]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${1:-$REPO/out/userland/cellsms}
DYLIB="$OUT/liboneios-cellsms.dylib"

mkdir -p "$OUT"
. "$REPO/scripts/lib/oneios-tool.sh"
oneios_tool "$REPO" >/dev/null

"$REPO/scripts/ios/ios-clang" \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -Wall -Wextra -Werror \
    -Wl,-no_warn_inits \
    -Wl,-not_for_dyld_shared_cache \
    -I"$HERE" \
    -install_name /System/Library/Extensions/liboneios-cellsms.dylib \
    "$HERE/OneiOSCellSMS.m" \
    -framework Foundation \
    -framework CoreFoundation \
    -framework CoreTelephony \
    -o "$DYLIB"

if [ -z "${IOS_CODESIGN_ALLOCATE:-}" ] && [ "$(uname -s)" = Darwin ]; then
    ALLOC=$(xcrun --sdk iphoneos --find codesign_allocate 2>/dev/null || true)
    if [ -n "$ALLOC" ]; then
        IOS_CODESIGN_ALLOCATE=$ALLOC
        export IOS_CODESIGN_ALLOCATE
    fi
fi

SIGN_LINE=$("$ONEIOS_TOOL" ios sign --identifier com.oneios.cellsms "$DYLIB")
printf '%s\n' "$SIGN_LINE"
printf '%s\n' "$SIGN_LINE" > "$OUT/cdhashes.txt"
