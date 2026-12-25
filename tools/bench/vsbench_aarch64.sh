#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# vsbench_aarch64: the SAME vsbench work `tools/bench/vsbench_compare.sh` runs on
# riscv64, booted on BOTH riscv64 and aarch64 AzOS under identical
# conditions, in the same script invocation — so the two ISA columns are
# directly comparable, not two numbers from two different sessions.
#
# ## Why this exists
#
# The aarch64 syscall-floor figure "268 instructions" that the parity program
# has been quoting came from one hand-run QEMU session. Nothing in the repo
# could reproduce it: `vsbench_compare.sh` hardcodes
# `riscv64imac-unknown-none-elf` (its target comes from `.cargo/config.toml`,
# and every path in it is riscv64-specific — the Linux comparison, the two
# AzOS columns, the seccomp column). A number nothing can re-measure cannot
# be defended, and this is the number the two ISAs get compared with.
#
# This script is deliberately NARROWER than `vsbench_compare.sh`: no Linux
# column (there is no aarch64 Linux reference image wired up here), no
# seccomp column, no azos-product column. It exists to answer exactly one
# question — "does the aarch64 AzOS number reproduce, and what is it
# relative to the SAME lane on riscv64 AzOS, under the SAME QEMU
# determinism knobs" — and to be re-run whenever that question needs
# re-asking.
#
# ## Determinism: -smp 1 -icount shift=0,sleep=off, on BOTH ISAs
#
# `vsbench_compare.sh`'s own header explains why (`VSBENCH_ICOUNT`/
# `VSBENCH_SMP` sections): `-icount shift=0` advances virtual time one unit
# per instruction, so a lane's "ns/op" becomes an instruction count —
# deterministic, identical across runs, blind to host load. `-smp 1` removes
# the cross-hart placement jitter `-smp 4` introduces (measured there: a
# 33x spread on an unchanged Linux binary at `-smp 4` vs bit-exact at
# `-smp 1`).
#
# **Verified empirically for aarch64 while writing this script:**
# the SAME aarch64 kernel+disk booted twice under `-smp 1 -icount
# shift=0,sleep=off` produced BYTE-IDENTICAL `[VSBENCH]` output both times.
# riscv64 was already known deterministic this way; aarch64 had not been
# checked. It is deterministic PER BINARY — rebuilding after an unrelated
# source change can still shift a handful of lanes by a few ns (~4 ns
# observed on `fork+exit`/`fork+exit+wait` between two aarch64 kernels that
# differ only in unrelated printed-string lengths, changing static layout by
# a few bytes). That is expected and is not the kind of noise this script
# exists to filter out; the kind it filters out is host-load jitter, which
# `-icount` removes entirely.
#
# ## The clock: CNTFRQ_EL0 must be read, not assumed
#
# `userspace/bench/vsbench/src/bench_core.rs`'s `scale_ticks` fixed a real bug: it used to assume RISC-V's 10 MHz `time` CSR frequency for
# aarch64's `cntvct_el0` too, which runs at 1 GHz under QEMU `-cpu max` —
# every aarch64 lane read 100x too high (a "41,300-instruction" syscall
# floor). It now reads `CNTFRQ_EL0` at runtime on aarch64 and does the
# division in u128. This script's own aarch64 runs came back with a 268
# syscall-floor, not 26,800 or 41,300 — the fix held.
#
# ## The TCP pass
#
# `tcp-bulk-tx` and `tcp-bulk-rx` run in a pass of their own, as in
# `vsbench_compare.sh` (see "The TCP bulk pass" below): the product kernel with a
# NIC, and Linux, against a host peer. `VSBENCH_TCP=0` skips it.
#
# ## What is asserted, and what is not
#
# Asserted: both sides reach their last lane (`switch-loaded` printed or
# refused), neither reports `FAIL rc=`, and — same principle as
# `vsbench_compare.sh` — the booted kernel actually carries the
# `bench-minimal` banner (a `--features vf2`-style stale-binary mistake would
# otherwise boot the full daemon set under the bench-minimal label).
#
# NOT asserted: any specific number, or any ratio between the two ISAs. This
# script reports; it does not gate. See "How to run this" below for why it
# is not wired into `tools/gate/ci_check.sh`'s default sequence.
#
# ## The Linux/aarch64 column
#
# The image is the `aarch64=` line of tools/bench/vsbench_linux.conf (default
# the Image `make fetch` builds from the pinned Linux tree), overridden by the env var
# `VSBENCH_AARCH64_LINUX_IMAGE`: an arm64 Linux
# `Image`, raw or gzip. Present, the Linux side of vsbench is
# built for aarch64 (`abi_linux.rs` has an `svc 0` twin of every `ecall`),
# packed as `/init` of an uncompressed initramfs, and booted on the SAME
# QEMU line as the aarch64 AzOS column (machine, `-smp`, `-icount`, the
# same disk device with its own copy of the image; the CPU is the same
# `max,pauth=on`, see `LINUX_A_CPU`). Its lanes print in a
# column of their own with the AzOS/Linux ratio. Absent, the column is
# skipped and says so. This script neither downloads nor builds a kernel.
#
# The column REPORTS: a Linux lane failure is printed and does not change
# the exit status (a distribution kernel may lack what a lane needs, e.g.
# `vfat` built as a module fails the `disk` lanes), and an aarch64 AzOS lane
# with no Linux number is listed by name. The default is the pinned Linux
# tree's release (EEVDF; arm64 defconfig with virtio/vfat/devtmpfs/initramfs/TCP built in,
# PREEMPT_NONE, HZ=250). The previous reference, Ubuntu 20.04.5's
# 5.4.0-125-generic (CFS), out of its installer ISO's `casper/vmlinuz`, stays
# selectable through the env var (it also needs `lpa2=off`, see `LINUX_A_CPU`).
#
# ## How to run this
#
#   bash tools/bench/vsbench_aarch64.sh
#
# Takes ~25-40 s: two full kernel builds (riscv64 + aarch64, `--features
# qemu,bench-minimal`, each into its own scratch `CARGO_TARGET_DIR` under
# `target/vsbench-aarch64-compare/` — never the repository's default
# `target/.../release`, which other builds and scenarios share and which a
# bench-minimal kernel must not leave behind) plus two ~10 s QEMU boots under
# `-icount`. NOT wired into `tools/gate/ci_check.sh`'s default run: two extra
# from-scratch kernel builds per gate is not "cheap" by this repo's own
# standard for what belongs in every run (see `tools/bench/vsbench_compare.sh`'s
# own row, which already costs a full riscv64+Linux double-boot and is opt-in
# in spirit even though it is wired in — this script adds a SECOND ISA's
# build+boot on top and stays a script you run by hand, matching this
# project's "no CI automation" standing order). Run it whenever the parity
# program needs a fresh aarch64-vs-riscv64 number, or after a change that
# could move either kernel's syscall path.
#
# Env overrides: QEMU_RISCV64 (default: qemu-system-riscv64),
# QEMU_AARCH64 (default: qemu-system-aarch64), CARGO (default: cargo),
# WAIT_SECS (default: 90, per boot), VSBENCH_SMP (default: 1 — see the
# determinism note above; only change this to deliberately reproduce the
# cross-hart jitter it exists to avoid, or for the `scale` lanes),
# VSBENCH_ICOUNT (default: 1; 0 drops -icount, see below).

set -u
# Outputs live under $AZOS_OUT (tools/lib/out_dir.py), never in the checkout.
AZOS_OUT="${AZOS_OUT:-$(python3 "$(dirname "$0")/../lib/out_dir.py")}"; export AZOS_OUT

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/lib/kconfiglib.sh"
CARGO="${CARGO:-cargo}"
QEMU_RISCV64="${QEMU_RISCV64:-qemu-system-riscv64}"
QEMU_AARCH64="${QEMU_AARCH64:-qemu-system-aarch64}"
WAIT_SECS="${WAIT_SECS:-90}"
VSBENCH_SMP="${VSBENCH_SMP:-1}"
# VSBENCH_ICOUNT=0 (front memobj-multihart): no -icount, so each vCPU runs on
# its own host thread. For the `scale` lanes at VSBENCH_SMP=4: under -icount
# QEMU runs every vCPU on one host thread in turn, so no two harts ever run at
# once (see `scale_lanes` in userspace/bench/vsbench/src/scale.rs).
VSBENCH_ICOUNT="${VSBENCH_ICOUNT:-1}"
# `-seed`: the guest's random bytes (KASLR, ASLR, the pool) are the same in every counted boot.
ICOUNT_ARGS="-icount shift=0,sleep=off -seed 1"
[ "$VSBENCH_ICOUNT" = "1" ] || ICOUNT_ARGS=""

# NOT under $REPO_ROOT root, not under the default `target/.../release` — a
# scratch directory per the task's own environment rule ("scratch builds
# outside the repo or under target/"). This sits under target/ but in its
# OWN subdirectory, exactly like `vsbench_compare.sh`'s `BENCH_TARGET`.
BENCH_TARGET="${VSBENCH_AARCH64_TARGET:-$AZOS_OUT/target/vsbench-aarch64-compare}"
WORK="${VSBENCH_AARCH64_WORK:-$AZOS_OUT/build/vsbench-aarch64-compare}"

die() { echo "vsbench_aarch64: $*" >&2; exit 1; }

rm -rf "$WORK"; mkdir -p "$WORK"
mkdir -p "$BENCH_TARGET"

BENCH_MINIMAL_BANNER='[BENCH] bench-minimal: only idle+autorun run; all other tasks parked'

# VSBENCH_ALL_USER_IMAGES (default 1): build every userspace image the hash tables
# list. Set empty (VSBENCH_ALL_USER_IMAGES=) to build the ones the configuration
# (KCONFIG_CONFIG) enables, which is all the bench-minimal kernel boots.
VSBENCH_ALL_USER_IMAGES="${VSBENCH_ALL_USER_IMAGES-1}"

# ── Build prerequisites: image hash tables + disk images, both ISAs ─────────
( cd "$REPO_ROOT" && make ALL_USER_IMAGES="$VSBENCH_ALL_USER_IMAGES" $AZOS_OUT/build/image_hashes.rs >/dev/null 2>&1 ) \
    || die "could not regenerate $AZOS_OUT/build/image_hashes.rs"
( cd "$REPO_ROOT" && make ALL_USER_IMAGES="$VSBENCH_ALL_USER_IMAGES" $AZOS_OUT/build/image_hashes_aarch64.rs >/dev/null 2>&1 ) \
    || die "could not regenerate $AZOS_OUT/build/image_hashes_aarch64.rs (needs the \
aarch64 userspace ELFs — 'make userspace-aarch64' first if this is a clean checkout)"
( cd "$REPO_ROOT" && make $AZOS_OUT/build/disk-vsbench.img >/dev/null 2>&1 ) \
    || die "could not build $AZOS_OUT/build/disk-vsbench.img"
( cd "$REPO_ROOT" && make $AZOS_OUT/build/disk-aarch64-vsbench.img >/dev/null 2>&1 ) \
    || die "could not build $AZOS_OUT/build/disk-aarch64-vsbench.img"

# ── Build both kernels, bench-minimal, into their own scratch target dirs ───
# Both kernels at VSBENCH_LOG_LEVEL (default warn), as tools/bench/vsbench_compare.sh
# builds its own: release kernels, not the gate's debug console.
VSBENCH_LOG_LEVEL="${VSBENCH_LOG_LEVEL:-warn}"
case "$VSBENCH_LOG_LEVEL" in
    err|warn|info|debug) ;;
    *) die "VSBENCH_LOG_LEVEL=$VSBENCH_LOG_LEVEL: want err, warn, info or debug" ;;
esac
AZ_LEVEL="CONFIG_LOG_LEVEL_$(printf '%s' "$VSBENCH_LOG_LEVEL" | tr '[:lower:]' '[:upper:]')=y"
# A `canary=` on the command line of the TCP boot does nothing in a kernel without the runtime canaries, and at this log level they are off.
AZ_CANARY=""
case "${VSBENCH_TCP_AZOS_APPEND:-}" in *canary=*) AZ_CANARY="CONFIG_CANARY_RUNTIME=y" ;; esac
# The same diagnostic knobs as tools/bench/vsbench_compare.sh.
# VSBENCH_AZOS_EXTRA_FEATURES: extra kernel features on both ISAs (e.g.
# `switch-census`, whose `[SW-CENSUS]` lines need VSBENCH_LOG_LEVEL=debug).
# VSBENCH_LANES: only the named vsbench sections (see vsbench_compare.sh).
# A selection on each ISA's configuration (tools/build/kconfig_to_cargo.py --select).
K_FEATURES="bench-minimal${VSBENCH_AZOS_EXTRA_FEATURES:+,$VSBENCH_AZOS_EXTRA_FEATURES}"
VSBENCH_LANES="${VSBENCH_LANES:-}"
# The idle lane's window (vdso.rs IDLE_WINDOW_NS) on top of the boot; aarch64 is judged against Linux/aarch64.
printf ',%s,' "$VSBENCH_LANES" | grep -q ',idle,' && WAIT_SECS=$((WAIT_SECS + 30))
R_CONFIG="$BENCH_TARGET/riscv64.config"
{ grep -v 'LOG_LEVEL' "${KCONFIG_CONFIG:-$REPO_ROOT/config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config}" \
    && echo "$AZ_LEVEL"; } >"$R_CONFIG.new" \
    && ( cd "$REPO_ROOT" && KCONFIG_CONFIG="$R_CONFIG.new" python3 -m olddefconfig >/dev/null 2>&1 ) \
    && grep -q "^$AZ_LEVEL\$" "$R_CONFIG.new" \
    || die "could not derive the riscv64 kernel configuration ($R_CONFIG.new)"
if cmp -s "$R_CONFIG.new" "$R_CONFIG"; then rm -f "$R_CONFIG.new"; else mv "$R_CONFIG.new" "$R_CONFIG"; fi
R_KERNEL="$BENCH_TARGET/azos-riscv64/riscv64imac-unknown-none-elf/release/kernel"
( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$K_FEATURES" --out "$R_CONFIG.sel" "$R_CONFIG")" \
    && KCONFIG_CONFIG="$R_CONFIG.sel" CARGO_TARGET_DIR="$BENCH_TARGET/azos-riscv64" \
    $CARGO build --release -p azos_kernel $args >"$WORK/build-riscv64.log" 2>&1 ) \
    || die "could not build the riscv64 AzOS kernel (selection $K_FEATURES) — see $WORK/build-riscv64.log"
[ -f "$R_KERNEL" ] || die "no kernel at $R_KERNEL"

# The aarch64 kernel is soft-float (FP-free, user FP saved lazily), so it is
# built for `aarch64-unknown-none-softfloat`; userspace stays hard-float.
A_TRIPLE=aarch64-unknown-none-softfloat
A_ELF="$BENCH_TARGET/azos-aarch64/$A_TRIPLE/release/kernel"
A_IMG="$BENCH_TARGET/azos-aarch64/kernel.img"
# The aarch64 kernel's Kconfig, expanded the way tools/gate/ci_check.sh's
# `aarch64_config` does it. Without KCONFIG_CONFIG this build read the root
# `.config` — an ARCH_RISCV64 config — so `azos_limits` gave the aarch64
# kernel riscv64 constants (TIMER_FREQ 10 MHz against the aarch64 config's
# value): every sleep/deadline lane in the aarch64 column fired early.
A_CONFIG="$WORK/qemu-aarch64.config"
{ grep -v 'LOG_LEVEL' "$REPO_ROOT/config/defconfigs/robot-sbc-aarch64-dev+qemu+native+gui.config" && echo "$AZ_LEVEL" && echo "$AZ_CANARY"; } >"$A_CONFIG" \
    && ( cd "$REPO_ROOT" && KCONFIG_CONFIG="$A_CONFIG" python3 -m olddefconfig >/dev/null 2>&1 ) \
    && grep -q '^CONFIG_ARCH_AARCH64=y$' "$A_CONFIG" && grep -q "^$AZ_LEVEL\$" "$A_CONFIG" \
    && { [ -z "$AZ_CANARY" ] || grep -q "^$AZ_CANARY\$" "$A_CONFIG"; } \
    || die "could not expand config/defconfigs/robot-sbc-aarch64-dev+qemu+native+gui.config"
( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$K_FEATURES" --out "$A_CONFIG.sel" "$A_CONFIG")" \
    && env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS \
    KCONFIG_CONFIG="$A_CONFIG.sel" \
    CARGO_TARGET_DIR="$BENCH_TARGET/azos-aarch64" \
    $CARGO build --release -p azos_kernel $args \
    --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' \
    >"$WORK/build-aarch64.log" 2>&1 ) \
    || die "could not build the aarch64 AzOS kernel (selection $K_FEATURES) — see $WORK/build-aarch64.log"
[ -f "$A_ELF" ] || die "no kernel at $A_ELF"
A64_OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
[ -x "$A64_OBJCOPY" ] || die "llvm-objcopy not found: $A64_OBJCOPY"
"$A64_OBJCOPY" -O binary "$A_ELF" "$A_IMG" 2>/dev/null
[ -f "$A_IMG" ] || die "ELF -> Image conversion failed: $A_IMG"

# ── Boot both, same completion rule vsbench_compare.sh uses ─────────────────
completion_lane() { # completion_lane <log>
    if [ -n "$VSBENCH_LANES" ] && ! printf ',%s,' "$VSBENCH_LANES" | grep -q ',switch,'; then
        tr -d '\r' <"$1" 2>/dev/null | grep -qF "[VSBENCH] side=azos done"
        return
    fi
    tr -d '\r' <"$1" 2>/dev/null \
        | grep -qE '\[VSBENCH\] azos ctxsw-loaded =|\[VSBENCH\] ctxsw-loaded: |\[VSBENCH\] switch-loaded: REFUSED'
}

R_LOG="$WORK/riscv64.log"
A_LOG="$WORK/aarch64.log"
R_DISK="$WORK/disk-riscv64.img"
A_DISK="$WORK/disk-aarch64.img"
cp "$AZOS_OUT/build/disk-vsbench.img" "$R_DISK"
cp "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$A_DISK"
if [ -n "$VSBENCH_LANES" ]; then
    printf '%s\n' "$VSBENCH_LANES" >"$WORK/lanes.txt"
    for d in "$R_DISK" "$A_DISK"; do
        mcopy -o -i "$d" "$WORK/lanes.txt" ::VSBLANES.TXT || die "could not add VSBLANES.TXT to $d"
    done
fi

# The gate's riscv64 hart (Zkr): on the stock one nothing seeds the pool and the entropy lanes are refused.
QEMU="$QEMU_RISCV64" python3 "$REPO_ROOT/tools/gate/qemu_rv.py" -machine virt -nographic -bios default -smp "$VSBENCH_SMP" $ICOUNT_ARGS \
    -kernel "$R_KERNEL" \
    -global virtio-mmio.force-legacy=false \
    -drive "file=$R_DISK,if=none,format=raw,id=hd0" \
    -device virtio-blk-device,drive=hd0 >"$R_LOG" 2>&1 &
R_PID=$!
i=0
while [ "$i" -lt "$WAIT_SECS" ]; do
    completion_lane "$R_LOG" && break
    kill -0 "$R_PID" 2>/dev/null || break
    i=$((i + 1)); sleep 1
done
kill -9 "$R_PID" 2>/dev/null; wait "$R_PID" 2>/dev/null

"$QEMU_AARCH64" -M virt,gic-version=3 -cpu max,pauth=on -smp "$VSBENCH_SMP" $ICOUNT_ARGS -nographic \
    -kernel "$A_IMG" \
    -global virtio-mmio.force-legacy=false \
    -drive "file=$A_DISK,if=none,format=raw,id=hd0" \
    -device virtio-blk-device,drive=hd0 >"$A_LOG" 2>&1 &
A_PID=$!
i=0
while [ "$i" -lt "$WAIT_SECS" ]; do
    completion_lane "$A_LOG" && break
    grep -aq 'AARCH64-TRAP\] unhandled' "$A_LOG" 2>/dev/null && break
    kill -0 "$A_PID" 2>/dev/null || break
    i=$((i + 1)); sleep 1
done
kill -9 "$A_PID" 2>/dev/null; wait "$A_PID" 2>/dev/null

# ── Verdict ──────────────────────────────────────────────────────────────
# ── Linux/aarch64 (see the header) ────────────────────────────────────────
# The image: VSBENCH_AARCH64_LINUX_IMAGE, else the `aarch64=` line of
# tools/bench/vsbench_linux.conf. A leading `~/` is $HOME.
LINUX_A_IMAGE="${VSBENCH_AARCH64_LINUX_IMAGE:-$("$REPO_ROOT/tools/bench/vsbench_linux_image.sh" aarch64)}"
case "$LINUX_A_IMAGE" in "~/"*) LINUX_A_IMAGE="$HOME/${LINUX_A_IMAGE#\~/}" ;; esac
echo "vsbench_aarch64: Linux/aarch64 column: ${LINUX_A_IMAGE:-(none configured)}" >&2
# The AzOS line's CPU, unchanged: the pinned Linux boots on this QEMU's `max` with
# FEAT_LPA2 offered (it detects and uses 52-bit VA). The old reference,
# Ubuntu 20.04's 5.4.0-125, predates FEAT_LPA2 and, offered it, prints
# nothing at all (measured: no `Linux version` line in 90 s); run it with
# VSBENCH_AARCH64_LINUX_CPU=max,pauth=on,lpa2=off (its io_uring
# timeout/msg-ring and `disk` lanes fail on 5.4 and are listed).
LINUX_A_CPU="${VSBENCH_AARCH64_LINUX_CPU:-max,pauth=on}"
L_LOG="$WORK/linux-aarch64.log"
L_RAN=0
linux_done() { # linux_done <log>
    tr -d '\r' <"$1" 2>/dev/null | grep -qE '\[VSBENCH\] side=linux done|Attempted to kill init'
}
if [ -f "$LINUX_A_IMAGE" ]; then
    # The aarch64 native target spec (the AzOS side's codegen and image base,
    # no linker script), as a static ET_EXEC entered at its own `_start`.
    L_A_ELF="$BENCH_TARGET/vsbench-linux/aarch64-unknown-azos/release/vsbench"
    ( cd "$REPO_ROOT/userspace/bench/vsbench" \
      && CARGO_TARGET_DIR="$BENCH_TARGET/vsbench-linux" \
         RUSTFLAGS="-C relocation-model=static -C link-arg=-e_start" \
         $CARGO +"$(sh "$REPO_ROOT/tools/lib/rust_channel.sh")" build --release -Zjson-target-spec --target "$REPO_ROOT/sdk/targets/aarch64-unknown-azos.json" --no-default-features \
             --features "linux${VSBENCH_BENCH_FEATURES:+,$VSBENCH_BENCH_FEATURES}" \
    ) >"$WORK/build-linux-aarch64.log" 2>&1 \
        || die "could not build the Linux/aarch64 vsbench ELF — see $WORK/build-linux-aarch64.log"
    mkdir -p "$WORK/root-linux"
    cp "$L_A_ELF" "$WORK/root-linux/init" && chmod +x "$WORK/root-linux/init"
    ( cd "$WORK/root-linux" && find . | cpio -o -H newc ) >"$WORK/initramfs-aarch64.cpio" 2>/dev/null \
        || die "could not pack the Linux/aarch64 initramfs"
    L_IMG="$LINUX_A_IMAGE"
    if gzip -t "$LINUX_A_IMAGE" 2>/dev/null; then
        L_IMG="$WORK/linux-Image"
        gzip -dc "$LINUX_A_IMAGE" >"$L_IMG" || die "could not gunzip $LINUX_A_IMAGE"
    fi
    L_DISK="$WORK/disk-linux-aarch64.img"
    cp "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$L_DISK"
    "$QEMU_AARCH64" -M virt,gic-version=3 -cpu "$LINUX_A_CPU" -smp "$VSBENCH_SMP" $ICOUNT_ARGS -nographic \
        -kernel "$L_IMG" -initrd "$WORK/initramfs-aarch64.cpio" \
        -global virtio-mmio.force-legacy=false \
        -drive "file=$L_DISK,if=none,format=raw,id=hd0" \
        -device virtio-blk-device,drive=hd0 \
        -append "rdinit=/init console=ttyAMA0${VSBENCH_LANES:+ VSBENCH_LANES=$VSBENCH_LANES}" >"$L_LOG" 2>&1 &
    L_PID=$!
    i=0
    while [ "$i" -lt "${VSBENCH_AARCH64_LINUX_WAIT:-180}" ]; do
        linux_done "$L_LOG" && break
        kill -0 "$L_PID" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill "$L_PID" 2>/dev/null; sleep 2
    kill -0 "$L_PID" 2>/dev/null && kill -9 "$L_PID" 2>/dev/null; wait "$L_PID" 2>/dev/null
    L_RAN=1
else
    echo "vsbench_aarch64: no arm64 Linux at $LINUX_A_IMAGE: the Linux/aarch64 column is SKIPPED \
(set VSBENCH_AARCH64_LINUX_IMAGE)" >&2
fi

# ── The TCP bulk pass: tcp-bulk-tx and tcp-bulk-rx, AzOS and Linux ──────
#
# The same pass vsbench_compare.sh runs on riscv64 (its header, "VSBENCH_TCP",
# says why): 4 MiB each way to tools/bench/vsbench_tcp_peer.py on the host over
# QEMU user networking, `-icount shift=0,sleep=off`, `-smp $VSBENCH_TCP_SMP`.
# It boots the PRODUCT aarch64 kernel (no `bench-minimal`: AzOS's TCP needs its
# `net-poll` task; and its `net` section too, whose `nic-egress` lane is the one that
# reaches a driver) with a virtio-net NIC and a `filter-dump` pcap for ACKs per
# segment, and the Linux initramfs with `ip=` on the same QEMU line. Skipped by
# `VSBENCH_TCP=0` and by a `VSBENCH_LANES` without `tcp`. The host side runs
# beside the guest, so these lanes are not bit-exact.
. "$REPO_ROOT/tools/bench/vsbench_nicq.sh"
VSBENCH_TCP="${VSBENCH_TCP:-1}"
VSBENCH_TCP_SMP="${VSBENCH_TCP_SMP:-1}"
TCP_ICOUNT_ARGS="-icount shift=0,sleep=off"
TCP_LINUX_IP="ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off"
KT_LOG="$WORK/azos-aarch64-product-tcp.log"
LT_LOG="$WORK/linux-aarch64-tcp.log"
TCP_RAN=0
TCP_PEER_PID=""
tcp_peer_start() { # tcp_peer_start <tag>
    rm -f "$WORK/tcp-$1.port"
    python3 "$REPO_ROOT/tools/bench/vsbench_tcp_peer.py" --port-file "$WORK/tcp-$1.port" \
        --log "$WORK/tcp-$1.peer.log" 2>"$WORK/tcp-$1.peer.err" &
    TCP_PEER_PID=$!
    for _ in $(seq 1 100); do [ -s "$WORK/tcp-$1.port" ] && break; sleep 0.1; done
    TCP_PORT="$(tr -dc '0-9' <"$WORK/tcp-$1.port" 2>/dev/null)"
}
tcp_peer_stop() {
    [ -n "$TCP_PEER_PID" ] && { kill "$TCP_PEER_PID" 2>/dev/null; wait "$TCP_PEER_PID" 2>/dev/null; }
    TCP_PEER_PID=""
}
trap 'tcp_peer_stop; nicq_source_stop' EXIT
tcp_net_args() { # tcp_net_args <pcap>
    printf '%s' "-netdev user,id=tn0 -device virtio-net-device,netdev=tn0 -object filter-dump,id=tf0,netdev=tn0,file=$1,maxlen=128"
}
tcp_wait() { # tcp_wait <pid> <log> <marker regexp> <secs>
    local i=0
    while [ "$i" -lt "$4" ]; do
        tr -d '\r' <"$2" 2>/dev/null | grep -qE "$3" && break
        grep -aq 'AARCH64-TRAP\] unhandled' "$2" 2>/dev/null && break
        kill -0 "$1" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
}
if [ "$VSBENCH_TCP" = "1" ] && { [ -z "$VSBENCH_LANES" ] || printf ',%s,' "$VSBENCH_LANES" | grep -q ',tcp,'; }; then
    KP_ELF="$BENCH_TARGET/azos-aarch64-product/$A_TRIPLE/release/kernel"
    KP_IMG="$BENCH_TARGET/azos-aarch64-product/kernel.img"
    ( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select vsbench-row --out "$A_CONFIG.product.sel" "$A_CONFIG")" \
        && env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS \
        KCONFIG_CONFIG="$A_CONFIG.product.sel" \
        CARGO_TARGET_DIR="$BENCH_TARGET/azos-aarch64-product" \
        $CARGO build --release -p azos_kernel $args \
        --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' \
        >"$WORK/build-aarch64-product.log" 2>&1 ) \
        || die "could not build the aarch64 product kernel — see $WORK/build-aarch64-product.log"
    "$A64_OBJCOPY" -O binary "$KP_ELF" "$KP_IMG" 2>/dev/null
    [ -f "$KP_IMG" ] || die "ELF -> Image conversion failed: $KP_IMG"
    tcp_peer_start azos
    if [ -n "$TCP_PORT" ]; then
        T_DISK="$WORK/disk-aarch64-tcp.img"
        cp "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$T_DISK"
        printf 'net,tcp\n' >"$WORK/lanes-tcp.txt"; printf '%s\n' "$TCP_PORT" >"$WORK/tcp-azos.txt"
        mcopy -o -i "$T_DISK" "$WORK/lanes-tcp.txt" ::VSBLANES.TXT \
            && mcopy -o -i "$T_DISK" "$WORK/tcp-azos.txt" ::VSBTCP.TXT || die "could not prepare $T_DISK"
        "$QEMU_AARCH64" -M virt,gic-version=3 -cpu max,pauth=on -smp "$VSBENCH_TCP_SMP" $TCP_ICOUNT_ARGS -nographic \
            $(tcp_net_args "$WORK/tcp-azos.pcap") \
            -kernel "$KP_IMG" ${VSBENCH_TCP_AZOS_APPEND:+-append "$VSBENCH_TCP_AZOS_APPEND"} -global virtio-mmio.force-legacy=false \
            -drive "file=$T_DISK,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 >"$KT_LOG" 2>&1 &
        T_PID=$!
        tcp_wait "$T_PID" "$KT_LOG" '\[VSBENCH\] side=azos done' "${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}"
        kill -9 "$T_PID" 2>/dev/null; wait "$T_PID" 2>/dev/null
    fi
    tcp_peer_stop
    if [ "$L_RAN" = 1 ]; then
        tcp_peer_start linux
        if [ -n "$TCP_PORT" ]; then
            LT_DISK="$WORK/disk-linux-aarch64-tcp.img"
            cp "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$LT_DISK"
            "$QEMU_AARCH64" -M virt,gic-version=3 -cpu "$LINUX_A_CPU" -smp "$VSBENCH_TCP_SMP" $TCP_ICOUNT_ARGS -nographic \
                $(tcp_net_args "$WORK/tcp-linux.pcap") \
                -kernel "$L_IMG" -initrd "$WORK/initramfs-aarch64.cpio" -global virtio-mmio.force-legacy=false \
                -drive "file=$LT_DISK,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 \
                -append "rdinit=/init console=ttyAMA0 $TCP_LINUX_IP VSBENCH_LANES=net,tcp VSBENCH_TCP_PORT=$TCP_PORT" >"$LT_LOG" 2>&1 &
            LT_PID=$!
            tcp_wait "$LT_PID" "$LT_LOG" '\[VSBENCH\] side=linux done|Attempted to kill init' "${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}"
            kill -9 "$LT_PID" 2>/dev/null; wait "$LT_PID" 2>/dev/null
        fi
        tcp_peer_stop
    fi
    TCP_RAN=1
fi

# ── The NIC queue pass (tools/bench/vsbench_nicq.sh): the two boots of vsbench_compare.sh's ──
NQ_LOG="$WORK/azos-aarch64-product-nicq.log"
NQL_LOG=""
if nicq_wanted; then
    NQ_CONFIG="$WORK/nicq-aarch64.config"
    NQ_IMG="$BENCH_TARGET/azos-aarch64-nicq/kernel.img"
    nicq_config "$A_CONFIG" "$NQ_CONFIG" || die "could not derive the nicq kernel configuration ($NQ_CONFIG)"
    ( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$NICQ_FEATURES" --out "$NQ_CONFIG.sel" "$NQ_CONFIG")" \
        && env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS \
        KCONFIG_CONFIG="$NQ_CONFIG.sel" \
        CARGO_TARGET_DIR="$BENCH_TARGET/azos-aarch64-nicq" \
        $CARGO build --release -p azos_kernel $args \
        --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' \
        >"$WORK/build-aarch64-nicq.log" 2>&1 ) \
        || die "could not build the aarch64 kernel of the nicq pass — see $WORK/build-aarch64-nicq.log"
    "$A64_OBJCOPY" -O binary "$BENCH_TARGET/azos-aarch64-nicq/$A_TRIPLE/release/kernel" "$NQ_IMG" 2>/dev/null
    [ -f "$NQ_IMG" ] || die "ELF -> Image conversion failed: $NQ_IMG"
    nicq_boot() { # nicq_boot <log> <done regexp> <cpu> <QEMU arguments>...
        local log="$1" mark="$2" cpu="$3" pid; shift 3
        cp "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$log.img"
        printf 'nicq\n' >"$WORK/lanes-nicq.txt"
        mcopy -o -i "$log.img" "$WORK/lanes-nicq.txt" ::VSBLANES.TXT || die "could not prepare $log.img"
        "$QEMU_AARCH64" -M virt,gic-version=3 -cpu "$cpu" -smp "$VSBENCH_TCP_SMP" $TCP_ICOUNT_ARGS -nographic $(nicq_net_args) \
            -global virtio-mmio.force-legacy=false "$@" \
            -drive "file=$log.img,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        pid=$!
        tcp_wait "$pid" "$log" "$mark" "${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}"
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    }
    nicq_source_start azos
    nicq_boot "$NQ_LOG" '\[VSBENCH\] side=azos done' max,pauth=on -kernel "$NQ_IMG" \
        ${VSBENCH_TCP_AZOS_APPEND:+-append "$VSBENCH_TCP_AZOS_APPEND"}
    nicq_source_stop
    if [ "$L_RAN" = 1 ]; then
        NQL_LOG="$WORK/linux-aarch64-nicq.log"
        nicq_source_start linux
        nicq_boot "$NQL_LOG" '\[VSBENCH\] side=linux done|Attempted to kill init' "$LINUX_A_CPU" -kernel "$L_IMG" \
            -initrd "$WORK/initramfs-aarch64.cpio" -append "rdinit=/init console=ttyAMA0 VSBENCH_LANES=nicq"
        nicq_source_stop
    fi
fi

rc=0
for pair in "riscv64:$R_LOG" "aarch64:$A_LOG"; do
    isa="${pair%%:*}" log="${pair#*:}"
    completion_lane "$log" || { echo "vsbench_aarch64: $isa did not reach its last lane ($log)" >&2; rc=1; }
    if grep -q "FAIL rc=" "$log" 2>/dev/null; then
        echo "vsbench_aarch64: a $isa lane failed:" >&2
        grep "FAIL rc=" "$log" >&2
        rc=1
    fi
    if ! tr -d '\r' <"$log" 2>/dev/null | grep -qF "$BENCH_MINIMAL_BANNER"; then
        echo "vsbench_aarch64: REFUSED the $isa column: its log lacks the \
bench-minimal banner ($log)" >&2
        rc=1
    fi
done
if grep -aq 'AARCH64-TRAP\] unhandled' "$A_LOG" 2>/dev/null; then
    echo "vsbench_aarch64: aarch64 took an unhandled exception during the run:" >&2
    grep -a 'AARCH64-TRAP' "$A_LOG" | tr -d '\r' | sed 's/^/           /' >&2
    rc=1
fi

# Name AND value in one pass — see vsbench_compare.sh's `lane_values` for why
# this is not two greps (a two-pass version silently printed `-` for both
# sides on 5 of 14 lanes while the check passed).
lane_values() { # lane_values <log> [side]  ->  "<lane>\t<ns>"
    local side="${2:-azos}"
    tr -d '\r' <"$1" 2>/dev/null \
        | grep "\[VSBENCH\] $side " \
        | grep ' ns/op' \
        | sed -E "s/.*\[VSBENCH\] $side +//; s/ +=/=/; s/= *([0-9]+) ns.*/\t\1/" \
        | sort -u
}
lane_values "$R_LOG" >"$WORK/riscv64.tsv"
lane_values "$A_LOG" >"$WORK/aarch64.tsv"
: >"$WORK/linux-aarch64.tsv"
if [ "$L_RAN" = 1 ]; then
    lane_values "$L_LOG" linux >"$WORK/linux-aarch64.tsv"
    linux_done "$L_LOG" || echo "vsbench_aarch64: (not counted) Linux/aarch64 did not finish ($L_LOG)" >&2
    if grep -q "FAIL rc=" "$L_LOG" 2>/dev/null; then
        echo "vsbench_aarch64: (not counted) Linux/aarch64 lanes that failed:" >&2
        grep "FAIL rc=" "$L_LOG" | tr -d '\r' | sed 's/^/           /' >&2
    fi
    if printf ',%s,' "$VSBENCH_LANES" | grep -q ',idle,'; then
        python3 "$REPO_ROOT/tools/bench/vsbench_idle_gate.py" "$A_LOG" "$L_LOG" || rc=1
    fi
fi
[ -s "$WORK/riscv64.tsv" ] || { echo "vsbench_aarch64: parsed NO lanes from riscv64 ($R_LOG)" >&2; rc=1; }
[ -s "$WORK/aarch64.tsv" ] || { echo "vsbench_aarch64: parsed NO lanes from aarch64 ($A_LOG)" >&2; rc=1; }

cell() { awk -F '\t' -v l="$2" '$1 == l { print $2; exit }' "$1" 2>/dev/null; }
sort -u "$WORK/riscv64.tsv" "$WORK/aarch64.tsv" | cut -f1 | sort -u >"$WORK/lanes"

echo ""
if [ "$VSBENCH_ICOUNT" = "1" ]; then
    echo "  vsbench, -smp $VSBENCH_SMP -icount shift=0,sleep=off (deterministic instruction counts)."
else
    echo "  vsbench, -smp $VSBENCH_SMP, no -icount (host-timed nanoseconds: read the ratios and their spread)."
fi
echo "  Same bench-minimal build+boot, both ISAs, this run. switch-loaded is a AzOS-only"
echo "  measure (see vsbench_compare.sh) and is not comparable across anything, ISA included,"
echo "  in the same way the other lanes are not."
printf "    %-18s %14s %14s %14s %8s\n" "lane" "aarch64" "riscv64" "linux-aarch64" "a64/lx"
L_MISSING=""
while read -r lane; do
    a="$(cell "$WORK/aarch64.tsv" "$lane")"
    r="$(cell "$WORK/riscv64.tsv" "$lane")"
    l="$(cell "$WORK/linux-aarch64.tsv" "$lane")"
    q="-"
    if [ -n "$a" ] && [ -n "$l" ] && [ "$l" -gt 0 ]; then
        q="$(awk -v a="$a" -v l="$l" 'BEGIN { printf "%.2f", a / l }')"
    elif [ -n "$a" ] && [ "$L_RAN" = 1 ]; then
        L_MISSING="$L_MISSING $lane"
    fi
    printf "    %-18s %14s %14s %14s %8s\n" "$lane" "${a:--}" "${r:--}" "${l:--}" "$q"
done <"$WORK/lanes"
[ -n "$L_MISSING" ] && echo "  (not counted) aarch64 AzOS lanes with no Linux/aarch64 number:$L_MISSING"
if [ "$TCP_RAN" = 1 ]; then
    # Per lane and side: instructions per KiB of the whole guest (-icount), the
    # guest and host bytes/s, and ACKs per data segment from the NIC's pcap
    # (tools/bench/vsbench_tcp_pcap.py, the same code for both kernels).
    tcp_field() {
        awk -v l="$2" -v k="$3" '$1 == l { for (i = 2; i <= NF; i++) { split($i, kv, "="); if (kv[1] == k) { print kv[2]; exit } } }' "$1" 2>/dev/null
    }
    tcp_guest_bps() {
        tr -d '\r' <"$1" 2>/dev/null | grep -oE "\[VSBENCH\] $2: [0-9]+ bytes, [0-9]+ bytes/s" \
            | sed -E 's/.* bytes, ([0-9]+) bytes\/s/\1/' | sed -n 1p
    }
    tcp_side() { # tcp_side <side> <log> <tag>
        local lane
        : >"$WORK/tcp-$3.rows"
        [ -f "$WORK/tcp-$3.pcap" ] && python3 "$REPO_ROOT/tools/bench/vsbench_tcp_pcap.py" "$WORK/tcp-$3.pcap" >"$WORK/tcp-$3.acks" 2>/dev/null
        rm -f "$WORK/tcp-$3.pcap"
        lane_values "$2" "$1" | grep -E '^tcp-bulk-' >"$WORK/tcp-$3.tsv"
        for lane in tcp-bulk-tx tcp-bulk-rx; do
            local dir="${lane#tcp-bulk-}"
            printf '%s side=%s instr_per_kib=%s guest_Bps=%s host_Bps=%s acks_per_seg=%s retx=%s\n' "$lane" "$1" \
                "$(awk -F '\t' -v l="$lane" '$1 == l { print $2; exit }' "$WORK/tcp-$3.tsv")" \
                "$(tcp_guest_bps "$2" "$lane")" \
                "$(sed -nE "s/^dir=$dir bytes=.* bytes_per_s=([0-9]+)\$/\1/p" "$WORK/tcp-$3.peer.log" 2>/dev/null | sed -n 1p)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" acks_per_seg)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" retx)" >>"$WORK/tcp-$3.rows"
        done
    }
    tr -d '\r' <"$KT_LOG" 2>/dev/null | grep -qE '\[VSBENCH\] side=azos done' \
        || { echo "vsbench_aarch64: the aarch64 TCP pass did not reach its end ($KT_LOG)" >&2; rc=1; }
    if grep -q "FAIL rc=" "$KT_LOG" 2>/dev/null; then
        echo "vsbench_aarch64: an aarch64 TCP lane failed:" >&2; grep "FAIL rc=" "$KT_LOG" >&2; rc=1
    fi
    tcp_side azos "$KT_LOG" azos
    [ -s "$WORK/tcp-azos.tsv" ] || { echo "vsbench_aarch64: parsed NO TCP lanes from $KT_LOG" >&2; rc=1; }
    : >"$WORK/tcp-linux.rows"
    if [ "$L_RAN" = 1 ]; then
        linux_done "$LT_LOG" || echo "vsbench_aarch64: (not counted) the Linux/aarch64 TCP pass did not finish ($LT_LOG)" >&2
        tcp_side linux "$LT_LOG" linux
        missing="$(cut -f1 "$WORK/tcp-azos.tsv" | sort -u | comm -23 - <(cut -f1 "$WORK/tcp-linux.tsv" | sort -u))"
        if [ -n "$missing" ]; then
            echo "vsbench_aarch64: aarch64 TCP lanes with no Linux counterpart:" >&2
            echo "$missing" | sed 's/^/           /' >&2
            rc=1
        fi
    fi
    echo "  vsbench TCP bulk, 4096 KiB each way to a host peer over -netdev user, the product kernel with vsbench-row,"
    echo "  under $TCP_ICOUNT_ARGS, -smp $VSBENCH_TCP_SMP. Not bit-exact (the host runs beside the guest)."
    cat "$WORK/tcp-azos.rows" "$WORK/tcp-linux.rows" | sort -s -k1,1 | sed 's/^/    /'
    sed 's/^/vsbench-tcp: /' "$WORK/tcp-azos.rows" "$WORK/tcp-linux.rows"
    echo ""
fi
if nicq_wanted; then nicq_report "$NQ_LOG" "$NQL_LOG" || rc=1; fi
echo ""
if [ "$L_RAN" = 1 ]; then echo "  Logs kept: $R_LOG , $A_LOG , $L_LOG"; else echo "  Logs kept: $R_LOG , $A_LOG"; fi

exit $rc
