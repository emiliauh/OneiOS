#!/bin/sh
# Build and ad-hoc sign liboneios-s25u-ui.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage: userland/s25u-ui/build.sh [OUT_DIR]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${1:-$REPO/out/userland/s25u-ui}
DYLIB="$OUT/liboneios-s25u-ui.dylib"

mkdir -p "$OUT"
. "$REPO/scripts/lib/oneios-tool.sh"
oneios_tool "$REPO" >/dev/null

"$REPO/scripts/ios/ios-clang" \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -Wall -Wextra -Werror \
    -Wl,-no_warn_inits \
    -I"$HERE" \
    -install_name /System/Library/Extensions/liboneios-s25u-ui.dylib \
    "$HERE/s25u_ui_geometry.c" \
    "$HERE/oneios_s25u_ui.m" \
    -framework CoreGraphics \
    -framework Foundation \
    -framework QuartzCore \
    -framework UIKit \
    -o "$DYLIB"

if [ -z "${IOS_CODESIGN_ALLOCATE:-}" ] && [ "$(uname -s)" = Darwin ]; then
    ALLOC=$(xcrun --sdk iphoneos --find codesign_allocate 2>/dev/null || true)
    if [ -n "$ALLOC" ]; then
        IOS_CODESIGN_ALLOCATE=$ALLOC
        export IOS_CODESIGN_ALLOCATE
    fi
fi

SIGN_LINE=$("$ONEIOS_TOOL" ios sign --identifier com.oneios.s25u-ui "$DYLIB")
printf '%s\n' "$SIGN_LINE"
printf '%s\n' "$SIGN_LINE" > "$OUT/cdhashes.txt"
