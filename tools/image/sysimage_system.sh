#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Build the QEMU development system of one ISA with Kconfig SHARED_SYSIMAGE on,
# into its own output tree, for tools/gate/sysimage_boot_row.sh.
#
#   tools/image/sysimage_system.sh <riscv64|aarch64|x86_64> [out dir] [desktop|server]
#
# Prints two lines: the kernel image and the system volume. The configuration
# is the ISA's `generic-sbc-<isa>-dev+qemu+native+gui` defconfig with the
# option on; the out dir defaults to $AZOS_OUT/sysimg-system-<isa>. With a preset it is that preset's QEMU
# defconfig, Hardened and with the option on by default, and the command line's canaries: they need secure boot off.

set -eu
isa="${1:-}"
case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "usage: $0 <riscv64|aarch64|x86_64> [out dir] [desktop|server]" >&2; exit 2 ;; esac
root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tools/lib/kconfiglib.sh"
out="${2:-${AZOS_OUT:?}/sysimg-system-$isa}"
mkdir -p "$out"
cfg="$out/sysimage.config"
case "${3:-}" in
    "") cell="generic-sbc-$isa-dev+qemu+native+gui"; lines=("CONFIG_SHARED_SYSIMAGE=y"); need=(SHARED_SYSIMAGE) ;;
    desktop) cell="desktop-desktop-$isa-dev+qemu+gui" ;;
    server) cell="server-server-$isa-dev+qemu" ;;
    *) echo "sysimage system: no preset $3" >&2; exit 2 ;;
esac
if [ -n "${3:-}" ]; then
    lines=("# CONFIG_SECURE_BOOT_ENFORCED is not set" "CONFIG_CANARY_RUNTIME=y")
    need=(SHARED_SYSIMAGE SYSIMAGE_PLACE_REQUIRE SECURITY_HARDENED CANARY_RUNTIME)
fi
{ cat "$root/config/defconfigs/$cell.config"; printf '%s\n' "${lines[@]}"; } > "$cfg"
(cd "$root" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null)
for s in "${need[@]}"; do
    grep -qx "CONFIG_$s=y" "$cfg" || { echo "sysimage system ($isa): CONFIG_$s=y did not stay in $cfg" >&2; exit 1; }
done
(cd "$root" && AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" make --no-print-directory build >"$out/build.log" 2>&1) \
    || { echo "sysimage system ($isa): make build failed, log $out/build.log" >&2; exit 1; }
sed -n 's/^  kernel  //p; s/^  volume  //p' "$out/build.log"
