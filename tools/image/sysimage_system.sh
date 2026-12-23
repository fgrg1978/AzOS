#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Build the QEMU development system of one ISA with Kconfig SHARED_SYSIMAGE on,
# into its own output tree, for tools/gate/sysimage_boot_row.sh.
#
#   tools/image/sysimage_system.sh <riscv64|aarch64|x86_64> [out dir]
#
# Prints two lines: the kernel image and the system volume. The configuration
# is the ISA's `generic-sbc-<isa>-dev+qemu+native+gui` defconfig with the
# option on; the out dir defaults to $AZOS_OUT/sysimg-system-<isa>.

set -eu
isa="${1:-}"
case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "usage: $0 <riscv64|aarch64|x86_64> [out dir]" >&2; exit 2 ;; esac
root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tools/lib/kconfiglib.sh"
out="${2:-${AZOS_OUT:?}/sysimg-system-$isa}"
mkdir -p "$out"
cfg="$out/sysimage.config"
{ cat "$root/config/defconfigs/generic-sbc-$isa-dev+qemu+native+gui.config"; echo "CONFIG_SHARED_SYSIMAGE=y"; } > "$cfg"
(cd "$root" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null)
(cd "$root" && AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" make --no-print-directory build >"$out/build.log" 2>&1) \
    || { echo "sysimage system ($isa): make build failed, log $out/build.log" >&2; exit 1; }
sed -n 's/^  kernel  //p; s/^  volume  //p' "$out/build.log"
