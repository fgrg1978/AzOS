#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# `make check-fast`: the fronts' check. Per ISA (riscv64, aarch64, x86_64):
#
#   1. ktest   ONE boot of the ktest kernel: every in-kernel test.
#   2. canary  ONE boot of the SAME image with every composable runtime
#              canary armed (`canary=...`, tools/gate/check_fast.py SETS): each
#              must break exactly its own tests.
#   3. system  ONE userspace boot (the abitest volume): the ABI conformance
#              checks, the FAT mount and autorun, no crash.
#
# Each verdict is tools/gate/check_fast.py's, one line per property, with the full
# gate's plan counts and canary sets read from tools/gate/ci_check.sh.
#
# Kernels: two per ISA, built once, serially (cargo's lock serializes them
# anyway): the ktest kernel (`qemu,ktest,chaos,decisions`) for boots 1 and 2,
# the plain `qemu` kernel for boot 3 (a ktest kernel powers off after its
# tests). The ISAs' boot chains then run in parallel, CI_JOBS of them
# (default 3), never past 4 QEMUs host-wide.
#
#   CHECK_FAST_ISAS="rv arm x86"   which ISAs
#   CHECK_FAST_SYSTEM_APPEND=...   kernel command line of the system boot
#                                  (e.g. canary=x86-fork-fp-skip: abitest red)
#   CHECK_FAST_KTEST_APPEND=...    the same for the ktest boot (a canary there
#                                  must turn the ktest verdict red)
#   CHECK_FAST_NOBUILD=1           boot the kernels of the previous run
. "$(dirname "$0")/../lib/qemu_count.sh"
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
REPO="$PWD"
. tools/lib/kconfiglib.sh
# Outputs live under $AZOS_OUT (tools/lib/out_dir.py), never in the checkout.
AZOS_OUT="${AZOS_OUT:-$(python3 "$REPO/tools/lib/out_dir.py")}"; export AZOS_OUT
python3 tools/gate/gate_out.py hold $$ || exit 2
export AZOS_OUT_HELD="gate:$$:$AZOS_OUT"
export CARGO_TARGET_DIR="$AZOS_OUT/target"
export TOPOLOGY_PUBKEY_PATH="${TOPOLOGY_PUBKEY_PATH:-$REPO/tools/keys/test_pub.bin}"
ISAS="${CHECK_FAST_ISAS:-rv arm x86}"
JOBS="${GATE_JOBS:-${CI_JOBS:-3}}"
OUT="$AZOS_OUT/target/check-fast"
KTEST_FEATS="qemu,ktest,chaos,decisions"
BOOT_LIMIT_S="${CHECK_FAST_BOOT_LIMIT_S:-300}"
mkdir -p "$OUT"
t0=$SECONDS

# The robot cells of the gate's configurations (the ktest counts and the
# system boot are the robot kernel's), at the gate's primary paths so the
# kernels share its build cache, with Kconfig BOOT_SELFTESTS on, as the gate
# turns it on.
cfg() { # cfg <defconfig> <out>
    local tmp rc=0; tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-fast.XXXXXX")" || return 1
    mkdir -p "$(dirname "$2")"
    { cat "config/defconfigs/$1"; echo "CONFIG_BOOT_SELFTESTS=y"; echo "CONFIG_BOARD_IO=y"; python3 tools/build/gen_userspace_kconfig.py --all-on; } >"$tmp/c" \
        && KCONFIG_CONFIG="$tmp/c" python3 -m olddefconfig >/dev/null 2>&1 || rc=1
    [ "$rc" = 0 ] && { cmp -s "$tmp/c" "$2" || cp "$tmp/c" "$2"; } || rc=1
    rm -rf "$tmp"; return $rc
}
RV_CFG="$AZOS_OUT/target/primary/qemu.config"
ARM_CFG="$AZOS_OUT/target/primary-aarch64/qemu-aarch64.config"
X86_CFG="$AZOS_OUT/target/primary-x86_64/check-fast.config"
X86_CELL=("X86_64_DEFCONFIG=$X86_CFG" "X86_64_KCONFIG=$AZOS_OUT/build/x86_64-check-fast.config")
# kcfg <isa>: the expanded configuration its kernels build from, which
# check_fast.py cmdline reads KERNEL_CMDLINE_MAX from.
kcfg() {
    case $1 in rv) echo "$RV_CFG" ;; arm) echo "$ARM_CFG" ;;
        x86) echo "$X86_CFG" ;; esac
}
ktest_sel() { # the selection of the ISA's ktest kernel (x86 names no `qemu`)
    case $1 in x86) echo ktest,chaos,decisions ;; *) echo "$KTEST_FEATS" ;; esac
}
OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"

# The kernels build from their cell with a selection applied
# (tools/build/kconfig_to_cargo.py --select): Kconfig is the only source of features.
build_rv() { # build_rv <selection> <copy>
    local args
    args="$(python3 "$REPO/tools/build/kconfig_to_cargo.py" --select "$1" --out "$RV_CFG.sel" "$RV_CFG")" || return 1
    # shellcheck disable=SC2086
    KCONFIG_CONFIG="$RV_CFG.sel" cargo build --release -p azos_kernel $args >>"$OUT/build-rv.log" 2>&1 \
        && cp $AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel "$2"
}
build_arm() {
    local args
    args="$(python3 "$REPO/tools/build/kconfig_to_cargo.py" --select "$1" --out "$ARM_CFG.sel" "$ARM_CFG")" || return 1
    # shellcheck disable=SC2086
    env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$ARM_CFG.sel" cargo build --release -p azos_kernel $args \
        --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' >>"$OUT/build-arm.log" 2>&1 \
        && "$OBJCOPY" -O binary $AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel "$2"
}
build_x86() { # X86_64_SELECT is the selection on the x86_64 cell
    make x86_64 "${X86_CELL[@]}" X86_64_SELECT="$1" >>"$OUT/build-x86.log" 2>&1 && cp $AZOS_OUT/build/kernel-x86_64.elf "$2"
}
DISK_rv=$AZOS_OUT/build/disk-abitest.img
DISK_arm=$AZOS_OUT/build/disk-aarch64-abitest.img
DISK_x86=$AZOS_OUT/build/disk-x86_64-abitest.img

builds_ok=1
if [ "${CHECK_FAST_NOBUILD:-0}" != 1 ]; then
    cfg robot-sbc-riscv64-dev+qemu+linux+gui.config "$RV_CFG" \
        && cfg robot-sbc-aarch64-dev+qemu+linux+gui.config "$ARM_CFG" \
        && cfg generic-sbc-x86_64-dev+qemu.config "$X86_CFG" \
|| { echo "check-fast: olddefconfig failed"; exit 2; }
    # make reads the images to bind from the gate's cell, not from the workspace .config.
    export KCONFIG_CONFIG="$RV_CFG"
    make "$AZOS_OUT/build/image_hashes.rs" "$AZOS_OUT/build/image_hashes_aarch64.rs" >"$OUT/build-tables.log" 2>&1 \
        || { echo "check-fast: the image tables did not build (see $OUT/build-tables.log)"; exit 2; }
    # A canary list the kernel would cut fails here, before any build.
    for isa in $ISAS; do
        python3 tools/gate/check_fast.py cmdline "$isa" "$(kcfg "$isa")" >/dev/null || { echo "check-fast: $isa canary= list too long"; exit 2; }
    done
    for isa in $ISAS; do
        b0=$SECONDS; : >"$OUT/build-$isa.log"
        printf "  %-44s" "build $isa (ktest + qemu kernels, disk)"
        rm -f "$OUT/$isa-ktest.k" "$OUT/$isa-sys.k" "$OUT/$isa-sys.img"
        case $isa in
            rv) build_rv "$KTEST_FEATS" "$OUT/rv-ktest.k" && build_rv qemu "$OUT/rv-sys.k" ;;
            arm) build_arm "$KTEST_FEATS" "$OUT/arm-ktest.k" && build_arm qemu "$OUT/arm-sys.k" ;;
            x86) build_x86 ktest,chaos,decisions "$OUT/x86-ktest.k" && build_x86 "" "$OUT/x86-sys.k" ;;
        esac
        d="DISK_$isa"; cell=(); [ "$isa" != x86 ] || cell=("${X86_CELL[@]}")
        if [ -f "$OUT/$isa-sys.k" ] && rm -f "${!d}" && make "${!d}" ${cell[@]+"${cell[@]}"} >>"$OUT/build-$isa.log" 2>&1 \
           && cp "${!d}" "$OUT/$isa-sys.img"; then
            echo "ok ($((SECONDS - b0)) s)"
        else
            echo "FAIL (see $OUT/build-$isa.log)"; builds_ok=0
            grep -E '^(error|warning)' "$OUT/build-$isa.log" | sed -n 1,5p | sed 's/^/      /'
        fi
    done
    [ "$builds_ok" = 1 ] || { echo "check-fast: RED (build) after $((SECONDS - t0)) s"; exit 1; }
fi
tb=$SECONDS

qemu_slots() { echo $(qemu_count); }

# boot <isa> <kind: ktest|canary|system> <log> [append]; prints QEMU's status.
boot() {
    local isa="$1" kind="$2" log="$3" app="${4:-}" k disk="" stop="" i=0
    local -a ap=() dev=(); [ -n "$app" ] && ap=(-append "$app")
    if [ "$kind" = system ]; then
        k="$OUT/$isa-sys.k"; disk="$OUT/$isa-sys.run.img"; cp "$OUT/$isa-sys.img" "$disk"
        dev=(-drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
        stop='\[ABITEST\] [0-9]+ check\(s\) run|KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled'
    else
        k="$OUT/$isa-ktest.k"
    fi
    while [ "$(qemu_slots)" -ge 4 ]; do sleep 2; done
    : >"$log"
    case $isa in
        rv) tools/gate/qemu_rv.py -machine virt -nographic -bios default -kernel "$k" \
                -smp 4 ${dev[@]+-global virtio-mmio.force-legacy=false} ${ap[@]+"${ap[@]}"} ${dev[@]+"${dev[@]}"} </dev/null >"$log" 2>&1 & ;;
        arm) tools/gate/qemu_a64.py $([ "$kind" = system ] || echo --tcg) -M virt,gic-version=3 -cpu max,pauth=on -smp "$([ "$kind" = system ] && echo 2 || echo 4)" -nographic \
                -semihosting-config enable=on,target=native -kernel "$k" \
                ${dev[@]+-global virtio-mmio.force-legacy=false} ${ap[@]+"${ap[@]}"} ${dev[@]+"${dev[@]}"} </dev/null >"$log" 2>&1 & ;;
        x86) tools/gate/qemu_x86.py --tcg -M microvm -cpu max -m 256M -nographic -no-reboot \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -smp "$([ "$kind" = system ] && echo 2 || echo 4)" \
                ${ap[@]+"${ap[@]}"} ${dev[@]+"${dev[@]}"} -kernel "$k" </dev/null >"$log" 2>&1 & ;;
    esac
    local pid=$!
    while [ "$i" -lt $((BOOT_LIMIT_S * 2)) ] && kill -0 "$pid" 2>/dev/null; do
        # abitest's `FAILED: N` line follows its summary: one settle second.
        if [ -n "$stop" ] && tr -d '\r' <"$log" | grep -aqE "$stop"; then sleep 1; break; fi
        i=$((i + 1)); sleep 0.5
    done
    local rc=stopped
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null; sleep 1; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    else
        wait "$pid" 2>/dev/null; rc=$?
    fi
    rm -f ${disk:+"$disk"}
    echo "$rc"
}

# One ISA's chain: three boots, judged as they land; the verdict file holds
# the judge's lines.
chain() {
    local isa="$1" v="$OUT/$isa.verdict" c0=$SECONDS rc can fail=0
    : >"$v"
    rc="$(boot "$isa" ktest "$OUT/$isa-ktest.log" "${CHECK_FAST_KTEST_APPEND:-}")"
    { echo "[$isa] ktest ($(( SECONDS - c0 )) s)"; CHECK_FAST_CONFIG="$(kcfg "$isa")" CHECK_FAST_SELECT="$(ktest_sel "$isa")" python3 tools/gate/check_fast.py ktest "$isa" "$OUT/$isa-ktest.log" "$rc"; } >>"$v" || fail=1
    c0=$SECONDS
    if can="$(python3 tools/gate/check_fast.py cmdline "$isa" "$(kcfg "$isa")" 2>>"$v")"; then
        rc="$(boot "$isa" canary "$OUT/$isa-canary.log" "$can")"
        { echo "[$isa] runtime canaries, one boot ($(( SECONDS - c0 )) s)"; CHECK_FAST_CONFIG="$(kcfg "$isa")" CHECK_FAST_SELECT="$(ktest_sel "$isa")" python3 tools/gate/check_fast.py canary "$isa" "$OUT/$isa-canary.log" "$rc"; } >>"$v" || fail=1
    else
        echo "[$isa] runtime canaries: FAIL, the canary= list does not fit KERNEL_CMDLINE_MAX (line above)" >>"$v"; fail=1
    fi
    c0=$SECONDS
    rc="$(boot "$isa" system "$OUT/$isa-system.log" "${CHECK_FAST_SYSTEM_APPEND:-}")"
    { echo "[$isa] system ($(( SECONDS - c0 )) s)"; CHECK_FAST_CONFIG="$(kcfg "$isa")" python3 tools/gate/check_fast.py system "$isa" "$OUT/$isa-system.log"; } >>"$v" || fail=1
    echo "$fail" >"$OUT/$isa.rc"
}

running=0
for isa in $ISAS; do
    rm -f "$OUT/$isa.rc"
    chain "$isa" &
    running=$((running + 1))
    if [ "$running" -ge "$JOBS" ]; then wait -n 2>/dev/null || wait; running=$((running - 1)); fi
done
wait
red=0
for isa in $ISAS; do
    cat "$OUT/$isa.verdict"
    [ "$(cat "$OUT/$isa.rc" 2>/dev/null)" = 0 ] || red=1
done
echo "check-fast: $([ "$red" = 0 ] && echo green || echo RED), $((SECONDS - t0)) s (builds $((tb - t0)) s, boots $((SECONDS - tb)) s, CI_JOBS=$JOBS); logs in $OUT"
exit "$red"
