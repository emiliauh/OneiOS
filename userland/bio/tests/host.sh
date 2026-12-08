#!/bin/sh
# Host unit tests, static invariants, and macOS arm64e build+sign checks for userland/bio.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=$(cd "$HERE/.." && pwd)
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "skip: no C compiler ($CC)"; exit 0; }

# Enforce Seatbelt / privacy invariants: NO poll(), select(), or raw photo persistence.
if grep -rnE '<poll\.h>|<sys/select\.h>|\bpoll[[:space:]]*\(|\bselect[[:space:]]*\(' \
    "$DIR/OneiOSBio.m" "$DIR/oneios_bio_map.h" >/dev/null 2>&1; then
    echo "FAIL: poll()/select() forbidden in userland/bio" >&2
    exit 1
fi
if grep -rnE 'UIImagePNGRepresentation|UIImageJPEGRepresentation|CGImageDestination' \
    "$DIR/OneiOSBio.m" "$DIR/oneios_bio_map.h" >/dev/null 2>&1; then
    echo "FAIL: raw image persistence forbidden in userland/bio" >&2
    exit 1
fi

TMP=$(mktemp "${TMPDIR:-/tmp}/test_bio_ui.XXXXXX")
MAC_OUT=""
cleanup() {
    rm -f "$TMP"
    if [ -n "$MAC_OUT" ]; then
        rm -rf "$MAC_OUT"
    fi
}
trap cleanup EXIT

if "$CC" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$DIR" \
    "$HERE/test_bio_ui.c" -lm -o "$TMP" 2>/dev/null; then
    :
else
    "$CC" -std=c11 -Wall -Wextra -Werror -I"$DIR" \
        "$HERE/test_bio_ui.c" -lm -o "$TMP"
fi
"$TMP"

if [ "$(uname -s)" = Darwin ]; then
    MAC_OUT=$(mktemp -d "${TMPDIR:-/tmp}/oneios-bio-mac.XXXXXX")
    make -C "$DIR" OUT="$MAC_OUT" >/dev/null
    DYLIB="$MAC_OUT/liboneios-bio.dylib"
    test -s "$DYLIB"
    if command -v file >/dev/null 2>&1; then
        INFO=$(file "$DYLIB")
        case "$INFO" in
            *dynamically\ linked\ shared\ library*arm64e*|*arm64e*dynamically\ linked\ shared\ library*) ;;
            *) echo "FAIL: unexpected file output: $INFO" >&2; exit 1 ;;
        esac
    fi
    test -s "$MAC_OUT/cdhashes.txt"
    grep -q "arm64e pages=4096 com.oneios.bio" "$MAC_OUT/cdhashes.txt"
    echo "ok: userland/bio arm64e dylib build+sign ($(cat "$MAC_OUT/cdhashes.txt"))"
fi
