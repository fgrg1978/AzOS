#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Sourced by every `zig cc` caller (busybox_cc.sh, relibc_cc.sh, relibc_build.sh): the one zig
# the third-party C is built with, and the flags that keep its output (and so its seccomp
# digest) the same on every host and checkout path.
ZIG_PIN=0.17.0
ZIG_SOURCE_DATE_EPOCH=1735689600
ZIG_REPRO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# zig_repro_setup ZIG: refuse any other zig, export SOURCE_DATE_EPOCH, fill ZIG_REPRO_FLAGS.
zig_repro_setup() {
    local have
    have="$("$1" version)" || exit 1
    [ "$have" = "$ZIG_PIN" ] || {
        echo "zig $have is not the pinned $ZIG_PIN: install that release or set LX_ZIG=<path>" >&2
        exit 1
    }
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$ZIG_SOURCE_DATE_EPOCH}"
    ZIG_REPRO_FLAGS=(-ffile-prefix-map="$ZIG_REPRO_ROOT=/azos-src" -ffile-prefix-map="$PWD=/azos-cwd")
    [ -z "${AZOS_OUT:-}" ] || ZIG_REPRO_FLAGS+=(-ffile-prefix-map="$AZOS_OUT=/azos-out")
}
