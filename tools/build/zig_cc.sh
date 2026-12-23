#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The C compiler of the static Linux test programs (`make lxthreads`):
# `zig cc -target $ZIG_CC_TARGET` (zig bundles musl and the Linux uapi headers).
set -u
. "$(dirname "$0")/zig_repro.sh"
zig_repro_setup "${ZIG_CC:-zig}"
exec "${ZIG_CC:-zig}" cc -target "$ZIG_CC_TARGET" "${ZIG_REPRO_FLAGS[@]}" "$@"
