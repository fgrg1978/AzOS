#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Build the QEMU development system of one ISA with Kconfig SHARED_SYSIMAGE on,
# into its own output tree, for tools/gate/sysimage_boot_row.sh.
#
#   tools/image/sysimage_system.sh <riscv64|aarch64|x86_64> [out dir] [desktop|server|server-unplaced|static]
#
# Prints two lines: the kernel image and the system volume. The configuration
# is the ISA's `generic-sbc-<isa>-dev+qemu+native+gui` defconfig with the
# option on, or off with `static`; the out dir defaults to $AZOS_OUT/sysimg-system-<isa>. With a preset it is that preset's QEMU
# defconfig, Hardened and with the option on by default, and the command line's canaries: they need secure boot off.
# `server-unplaced` is the server with SYSIMAGE_PLACE_REQUIRE off.

set -eu
isa="${1:-}"
case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "usage: $0 <riscv64|aarch64|x86_64> [out dir] [desktop|server|server-unplaced|static]" >&2; exit 2 ;; esac
root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tools/lib/kconfiglib.sh"
out="${2:-${AZOS_OUT:?}/sysimg-system-$isa}"
mkdir -p "$out"
cfg="$out/sysimage.config"
cell="generic-sbc-$isa-dev+qemu+native+gui"
case "${3:-}" in
    "") lines=("CONFIG_SHARED_SYSIMAGE=y"); need=("${lines[@]}") ;;
    static) lines=("# CONFIG_SHARED_SYSIMAGE is not set"); need=("${lines[@]}") ;;
    desktop|server|server-unplaced)
        cell="server-server-$isa-dev+qemu"
        [ "$3" != desktop ] || cell="desktop-desktop-$isa-dev+qemu+gui"
        lines=("# CONFIG_SECURE_BOOT_ENFORCED is not set" "CONFIG_CANARY_RUNTIME=y")
        need=(CONFIG_{SHARED_SYSIMAGE,SECURITY_HARDENED,CANARY_RUNTIME}=y)
        if [ "$3" = server-unplaced ]; then
            lines+=("# CONFIG_SYSIMAGE_PLACE_REQUIRE is not set"); need+=("# CONFIG_SYSIMAGE_PLACE_REQUIRE is not set")
        else
            need+=(CONFIG_SYSIMAGE_PLACE_REQUIRE=y)
        fi ;;
    *) echo "sysimage system: no preset $3" >&2; exit 2 ;;
esac
{ cat "$root/config/defconfigs/$cell.config"; printf '%s\n' "${lines[@]}"; } > "$cfg"
(cd "$root" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null)
for s in "${need[@]}"; do
    grep -qxF "$s" "$cfg" || { echo "sysimage system ($isa): \"$s\" did not stay in $cfg" >&2; exit 1; }
done
(cd "$root" && AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" make --no-print-directory build >"$out/build.log" 2>&1) \
    || { echo "sysimage system ($isa): make build failed, log $out/build.log" >&2; exit 1; }
sed -n 's/^  kernel  //p; s/^  volume  //p' "$out/build.log"
