#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# BOOTRISCV64.EFI from a riscv64 kernel: its flat Image inside the UEFI application (riscv64.rs), built as a
# static-pie ELF and turned into PE32+. One recipe for make and for the gate row.
#
#   build_riscv64.sh <kernel ELF> <the kernel's .config> <target dir> <out.efi>
set -euo pipefail
[ $# -eq 4 ] || { sed -n '4,8p' "$0" >&2; exit 2; }
elf="$1" cfg="$2" target="$3" out="$4"
root="$(cd "$(dirname "$0")/../../.." && pwd)"
isa=riscv64imac-unknown-none-elf

base="$(sed -n 's/^CONFIG_RISCV_DRAM_BASE=//p' "$cfg")"
[ -n "$base" ] || { echo "build_riscv64.sh: no CONFIG_RISCV_DRAM_BASE in $cfg" >&2; exit 1; }
objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
mkdir -p "$target"
image="$(cd "$target" && pwd)/Image"
"$objcopy" -O binary "$elf" "$image"
python3 "$root/arch/uefi/boot/payload_digest.py" "$image"

cd "$root"
# RUSTFLAGS replaces the target's own flags, which carry the kernel's link script.
env -u CARGO_BUILD_RUSTFLAGS \
    RUSTFLAGS="-C debuginfo=0 -C relocation-model=pie -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-T$root/arch/uefi/boot/riscv64.ld" \
    AZOS_EFI_PAYLOAD="$image" AZOS_EFI_DRAM_BASE="$base" CARGO_TARGET_DIR="$target" \
    "${CARGO:-cargo}" build --release -p azos_uefi --bin azos-efi-riscv64 --features riscv64-app --target "$isa"
python3 arch/uefi/boot/elf_to_pe.py "$target/$isa/release/azos-efi-riscv64" "$out"
