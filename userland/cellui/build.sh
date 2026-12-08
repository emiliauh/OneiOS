#!/bin/sh
# Build and ad-hoc sign liboneios-cellui.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage: userland/cellui/build.sh [OUT_DIR]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${1:-$REPO/out/userland/cellui}
DYLIB="$OUT/liboneios-cellui.dylib"

mkdir -p "$OUT"
. "$REPO/scripts/lib/oneios-tool.sh"
oneios_tool "$REPO" >/dev/null

IOS_DIR="$REPO/scripts/ios"
. "$IOS_DIR/env.sh"

MG_TBD="$IOS_TBD/usr/lib/libMobileGestalt.tbd"
if [ ! -f "$MG_TBD" ]; then
    MG_TBD="$IOS_SDK/usr/lib/libMobileGestalt.tbd"
fi
HAVE_MG_TYPED=0
if [ -f "$MG_TBD" ] && grep -q "_MobileGestalt_get_cellularDataCapability" "$MG_TBD"; then
    HAVE_MG_TYPED=1
fi

"$REPO/scripts/ios/ios-clang" \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -Wall -Wextra -Werror \
    -Wl,-no_warn_inits \
    -Wl,-not_for_dyld_shared_cache \
    -DONEIOS_HAVE_MG_TYPED_GETTERS="$HAVE_MG_TYPED" \
    -I"$HERE" \
    -install_name /System/Library/Extensions/liboneios-cellui.dylib \
    "$HERE/OneiOSCellUI.m" \
    -framework Foundation \
    -framework CoreFoundation \
    -framework CoreTelephony \
    -lMobileGestalt \
    -o "$DYLIB"

if [ -z "${IOS_CODESIGN_ALLOCATE:-}" ] && [ "$(uname -s)" = Darwin ]; then
    ALLOC=$(xcrun --sdk iphoneos --find codesign_allocate 2>/dev/null || true)
    if [ -n "$ALLOC" ]; then
        IOS_CODESIGN_ALLOCATE=$ALLOC
        export IOS_CODESIGN_ALLOCATE
    fi
fi

SIGN_LINE=$("$ONEIOS_TOOL" ios sign --identifier com.oneios.cellui "$DYLIB")
printf '%s\n' "$SIGN_LINE"
printf '%s\n' "$SIGN_LINE" > "$OUT/cdhashes.txt"
