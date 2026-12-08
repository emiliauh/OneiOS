#!/bin/sh
# Host unit tests (C11 + ASan/UBSan), static invariants, and macOS arm64e dylib build+sign checks for userland/anisette.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=$(cd "$HERE/.." && pwd)
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "skip: no C compiler ($CC)"; exit 0; }

# Enforce Seatbelt / privacy invariants: NO poll(), select(), or Python.
for f in "$DIR/oneios_anisette_proto.h" "$DIR/OneiOSAnisette.m" "$DIR/oneios_anisette_headers.h" "$DIR/OneiOSAnisetteHeaders.m"; do
    [ -f "$f" ] || continue
    if grep -nE '<poll\.h>|<sys/select\.h>|\bpoll[[:space:]]*\(|\bselect[[:space:]]*\(' "$f" >/dev/null 2>&1; then
        echo "FAIL: poll/select forbidden in $f" >&2
        exit 1
    fi
done

TMP=$(mktemp "${TMPDIR:-/tmp}/test_anisette.XXXXXX")
TMP_HDR=""
MAC_OUT=""
cleanup() {
    rm -f "$TMP"
    if [ -n "$TMP_HDR" ]; then
        rm -f "$TMP_HDR"
    fi
    if [ -n "$MAC_OUT" ]; then
        rm -rf "$MAC_OUT"
    fi
}
trap cleanup EXIT

run_c_test() {
    src=$1
    out=$2
    if "$CC" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$DIR" \
        "$src" -o "$out" 2>/dev/null; then
        :
    else
        "$CC" -std=c11 -Wall -Wextra -Werror -I"$DIR" \
            "$src" -o "$out"
    fi
    "$out"
}

run_c_test "$HERE/test_anisette.c" "$TMP"

if [ -f "$HERE/test_headers.c" ]; then
    TMP_HDR=$(mktemp "${TMPDIR:-/tmp}/test_headers.XXXXXX")
    run_c_test "$HERE/test_headers.c" "$TMP_HDR"
fi

if [ "$(uname -s)" = Darwin ]; then
    MAC_OUT=$(mktemp -d "${TMPDIR:-/tmp}/oneios-anisette-mac.XXXXXX")
    make -C "$DIR" OUT="$MAC_OUT" >/dev/null
    DYLIB="$MAC_OUT/liboneios-anisette.dylib"
    test -s "$DYLIB"
    if command -v file >/dev/null 2>&1; then
        INFO=$(file "$DYLIB")
        case "$INFO" in
            *dynamically\ linked\ shared\ library*arm64e*|*arm64e*dynamically\ linked\ shared\ library*) ;;
            *) echo "FAIL: unexpected file output: $INFO" >&2; exit 1 ;;
        esac
    fi
    test -s "$MAC_OUT/cdhashes.txt"
    grep -q "arm64e pages=4096 com.oneios.anisette" "$MAC_OUT/cdhashes.txt"
    echo "ok: userland/anisette arm64e dylib build+sign ($(cat "$MAC_OUT/cdhashes.txt"))"
fi
