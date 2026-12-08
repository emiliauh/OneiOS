#!/bin/sh
# Host unit tests for userland/cellui/cellui_map.h.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp "${TMPDIR:-/tmp}/test_cellui.XXXXXX")
trap 'rm -f "$TMP"' EXIT
cc -std=c11 -Wall -Wextra -Werror "$HERE/test_cellui.c" -o "$TMP"
"$TMP"
