# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh: function definitions only.

# ── Persisted entropy seed rows (ENTSEED) ──────────────────────────
#
# One boot of the volume under test, either ISA, with or without virtio-rng,
# with or without the disk. `$ENTSEED_RV_KERNEL` / `$ENTSEED_A64_IMG` name the
# kernel image the caller has already built and copied. The boot is stopped
# once `stop` appears, plus a second so the lines printed right after it (the
# stack canary) are in the log. Never waits by counting yields.
entseed_boot() { # entseed_boot <riscv64|aarch64> <disk|-> <log> <rng yes|no> <stop-regex> <half-seconds> [net] [dtb] [ram]
    local isa="$1" disk="$2" log="$3" rng="$4" stop="$5" secs="$6"
    local -a board_args=()
    [ -n "${8:-}" ] && board_args+=(-dtb "$8")
    [ -n "${9:-}" ] && board_args+=(-m "$9")
    local rngarg="" diskarg="" nocpu="" netarg=""
    [ "${7:-}" = net ] && netarg="-netdev user,id=n0 -device virtio-net-device,netdev=n0"
    [ "$rng" = yes ] && rngarg="-device virtio-rng-device"
    # A board with no entropy source at all: QEMU `-cpu max` has FEAT_RNG and
    # no switch to drop it, so the aarch64 boot without virtio-rng arms the
    # runtime canary that skips the CPU source (riscv64 boots with
    # `--no-zkr`: the stock hart has none). Without it the pool seeds from RNDRRS and these rows test
    # nothing about the persisted seed.
    [ "$rng" = no ] && [ "$isa" = aarch64 ] && nocpu="canary=entropy-cpu-skip"
    [ "$disk" != "-" ] && diskarg="-drive file=$disk,if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0"
    qemu_wait
    if [ "$isa" = riscv64 ]; then
        # shellcheck disable=SC2086
        "$QEMU_RV" --no-zkr -machine virt -nographic -bios default -kernel "${ENTSEED_RV_KERNEL}" -smp 2 \
            -global virtio-mmio.force-legacy=false ${board_args[@]+"${board_args[@]}"} $diskarg $rngarg $netarg </dev/null >"$log" 2>&1 &
    else
        # shellcheck disable=SC2086
        "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
            -kernel "${ENTSEED_A64_IMG}" -global virtio-mmio.force-legacy=false \
            ${nocpu:+-append "$nocpu"} ${board_args[@]+"${board_args[@]}"} $diskarg $rngarg $netarg </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt "$secs" ]; do
        grep -aqE "$stop" "$log" 2>/dev/null && break
        grep -aqE "KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
}

# What the seed sector of an image holds, from the host: `absent` or
# `valid <sha256 of the seed>` (tools/sign/seed_provision.py --show).
entseed_show() { python3 "$REPO_ROOT/tools/sign/seed_provision.py" --show "$1" 2>&1; }

# Fails the row (returns 1 after printing) when a boot log is not usable
# evidence: a panic/trap, or a persisted-seed failure line.
entseed_log_sane() { # entseed_log_sane <log> <what>
    if grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|\[FATAL\]" "$1" 2>/dev/null; then
        bad; echo "      $2: the kernel panicked or trapped:"
        grep -aE -m3 "PANIC|AARCH64-TRAP|FATAL" "$1" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $1"; return 1
    fi
    if grep -aqF "persisted seed: REWRITE FAILED" "$1" 2>/dev/null; then
        bad; echo "      $2: the kernel could not rewrite the seed:"
        grep -aF "persisted seed:" "$1" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $1"; return 1
    fi
    return 0
}
