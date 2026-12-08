#!/bin/sh
# Build and ad-hoc sign liboneios-cellvoice.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage: userland/cellvoice/build.sh [OUT_DIR]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${1:-$REPO/out/userland/cellvoice}
DYLIB="$OUT/liboneios-cellvoice.dylib"

mkdir -p "$OUT"
. "$REPO/scripts/lib/oneios-tool.sh"
oneios_tool "$REPO" >/dev/null

IOS_DIR="$REPO/scripts/ios"
. "$IOS_DIR/env.sh"

"$REPO/scripts/ios/ios-clang" \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -Wall -Wextra -Werror \
    -Wl,-no_warn_inits \
    -Wl,-not_for_dyld_shared_cache \
    -I"$HERE" \
    -install_name /System/Library/Extensions/liboneios-cellvoice.dylib \
    "$HERE/OneiOSCellVoice.m" \
    -framework Foundation \
    -framework CoreFoundation \
    -framework CallKit \
    -o "$DYLIB"

if [ -z "${IOS_CODESIGN_ALLOCATE:-}" ] && [ "$(uname -s)" = Darwin ]; then
    ALLOC=$(xcrun --sdk iphoneos --find codesign_allocate 2>/dev/null || true)
    if [ -n "$ALLOC" ]; then
        IOS_CODESIGN_ALLOCATE=$ALLOC
        export IOS_CODESIGN_ALLOCATE
    fi
fi

SIGN_LINE=$("$ONEIOS_TOOL" ios sign --identifier com.oneios.cellvoice "$DYLIB")
printf '%s\n' "$SIGN_LINE"
printf '%s\n' "$SIGN_LINE" > "$OUT/cdhashes.txt"
