#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Build the resident monitor (crates/core/hyp-mon) into a flat image for the
# kernel's `.hyp` section, and prove the link invariant: the monitor resolves
# no kernel symbol (no undefined symbols, not a dynamic object), and the BHB
# invariant: no indirect branch anywhere in the image. Position-
# independent, its own linker script, `.bss` carried in the blob as zeros so
# the kernel's hole is one extent and the monitor needs no runtime bss clear.
#
# Usage: hyp_mon.sh <isa> <out.bin> [feature,feature,...]
# CONFIG_HYP_MON_DEVICE_GIBS (the board's Device gigabytes) is read from the
# KCONFIG_CONFIG file when it holds it, else it is the symbol's default in Kconfig.virt.
# Only aarch64 is implemented; riscv64 and x86_64 keep their layout and build
# nothing until their monitor lands (ARCH_HAS_HYP_MONITOR unset there).
set -euo pipefail
ISA="${1:?isa}"; OUT="${2:?out.bin}"; FEATS="${3:-}"
CRATE="crates/core/hyp-mon"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

if [ "$ISA" != aarch64 ]; then
    echo "hyp_mon.sh: $ISA has no monitor yet (ARCH_HAS_HYP_MONITOR unset)"; exit 2
fi

TARGET=aarch64-unknown-none-softfloat
TGTDIR="${HYP_MON_TARGET_DIR:-${AZOS_OUT:?AZOS_OUT}/hyp-mon}"
GIBS=""
if [ -n "${KCONFIG_CONFIG:-}" ] && [ -f "$KCONFIG_CONFIG" ]; then
    if grep -Eq '^CONFIG_KHEAP_MTE_(ASYNC|SYNC)=y$' "$KCONFIG_CONFIG"; then
        FEATS="${FEATS:+$FEATS,}host-heap-mte"
    fi
    GIBS="$(sed -n 's/^CONFIG_HYP_MON_DEVICE_GIBS=//p' "$KCONFIG_CONFIG")"
fi
# A config without the symbol has no monitor selected (a compile-only build): the symbol's own default.
[ -n "$GIBS" ] || GIBS="$(sed -n '/^config HYP_MON_DEVICE_GIBS$/,/^config /{s/^ *default \(0x[0-9a-fA-F]*\)$/\1/p;}' config/axes/Kconfig.virt)"
[ -n "$GIBS" ] || { echo "hyp_mon.sh: no HYP_MON_DEVICE_GIBS: Kconfig.virt has no plain default"; exit 1; }
export AZOS_HYP_MON_DEVICE_GIBS="$GIBS"
# Cargo snapshots its final ELF under the build lock. Lint and extract that private copy.
out_dir="$(dirname "$OUT")"
mkdir -p "$out_dir"
stage="$(mktemp -d "$out_dir/.hyp-mon.XXXXXX")"
stage="$(cd "$stage" && pwd)"
trap 'rm -rf "$stage"' EXIT
ELF="$stage/hyp-mon"
sel=()
[ -n "$FEATS" ] && sel=(--features "$FEATS")

( cd "$CRATE" && env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS \
    RUSTFLAGS="-C relocation-model=pic -C jump-tables=no -C link-arg=-Taarch64/hyp-mon.ld -C link-arg=--fix-cortex-a53-843419" \
    CARGO_TARGET_DIR="$TGTDIR" \
    cargo build --release --target "$TARGET" -Z unstable-options --artifact-dir "$stage" \
      -Z build-std=core -Z build-std-features=compiler-builtins-mem ${sel+"${sel[@]}"} )

SR="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
NM="$SR/llvm-nm"; OBJCOPY="$SR/llvm-objcopy"; OBJDUMP="$SR/llvm-objdump"

# Always on here: the monitor has no configuration of its own, and the veneers cost nothing where none is needed.
python3 "$ROOT/tools/lint/a53_843419.py" "$ELF" || exit 1

# Link invariant: no undefined symbol (a reference to a kernel symbol would be
# one) and no dynamic relocation (a fully resolved static image).
undef="$("$NM" -u "$ELF" || true)"
if [ -n "$undef" ]; then
    echo "hyp_mon link FAIL: the monitor has undefined symbols (a kernel reference?):"
    echo "$undef"; exit 1
fi
if "$SR/llvm-readobj" --dynamic-table "$ELF" 2>/dev/null | grep -q 'DynamicSection\|DT_'; then
    echo "hyp_mon link FAIL: the monitor is a dynamic object (unresolved at link)"; exit 1
fi

# Every monitor entry runs with the lower EL's branch history (Spectre-BHB), so
# no instruction of the image may be an indirect branch the history steers; RET
# is predicted by the return stack.
dis="$("$OBJDUMP" -d --no-show-raw-insn "$ELF")"
ind="$(grep -E '^ +[0-9a-f]+:[[:space:]]+(br|blr|bra[ab]z?|blra[ab]z?)[[:space:]]' <<<"$dis" || true)"
if ! grep -q '<_hyp_sync_lower>:' <<<"$dis"; then
    echo "hyp_mon BHB FAIL: the disassembly has no _hyp_sync_lower, the scan saw no entry"; exit 1
fi
if [ -n "$ind" ]; then
    echo "hyp_mon BHB FAIL: indirect branch in the monitor:"
    echo "$ind"; exit 1
fi

# The same bytes keep their mtime: the split kernel tracks the blob and would relink.
"$OBJCOPY" -O binary --set-section-flags .bss=alloc,load,contents "$ELF" "$stage/hyp-mon.bin"
if ! cmp -s "$stage/hyp-mon.bin" "$OUT"; then mv -f "$stage/hyp-mon.bin" "$OUT"; fi
echo "hyp-mon ($ISA${FEATS:+, $FEATS}): $(wc -c < "$OUT") bytes -> $OUT"
