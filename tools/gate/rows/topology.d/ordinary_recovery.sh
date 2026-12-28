# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: secure_boot_recovery_scenario 20
gate_rows_secure_boot_ordinary_recovery() {
# The recovery slot takes only a signature made for it. The fixture of `secure boot falls to R` with KERN_R.SIG made again
# by the same key for an ordinary slot: the first boot refuses slot A as there, judges R signed for the other role and halts
# instead of resetting into it. The canary signs R again for its slot (`--recovery`): the boot falls to R and the row's
# judgement must name exactly that.
ordinary_recovery_row() { # <rv|a64> <label> [--recovery]
    local isa="$1" label="$2" role="${3:-}" dir log disk kern src pid i=0 why=""
    local refused="recovery slot R unusable — signed for the other role (recovery, or an ordinary slot) — halting"
    printf "  %-26s" "${label}..."
    case "$isa" in
        rv) ci_kernel_check || return; kern="$KERNEL"; src="$AZOS_OUT/build/disk-recovery.img" ;;
        a64) a64_kernel_check || return; kern="$A64_IMG"; src="$AZOS_OUT/build/disk-aarch64-recovery.img" ;;
        *) bad; echo "      unknown isa: $isa"; return ;;
    esac
    [ -f "$src" ] || { bad; echo "      $src is missing"; return; }
    mkdir -p "$CI_LOG_DIR"
    dir="$(mktemp -d "$CI_LOG_DIR/ordinary-r-$isa.XXXXXX")"
    log="$dir/boot.log"; disk="$dir/disk.img"
    row_disk "$src" "$disk" || { bad; echo "      no copy of $src"; return; }
    if ! mcopy -o -i "$disk" ::KERN_R.BIN "$dir/KERN_R.BIN" \
        || ! python3 "$REPO_ROOT/tools/sign/sign_ota.py" "$dir/KERN_R.BIN" $role --fw-version 1 \
            --priv "$REPO_ROOT/tools/keys/test_priv.bin" --out "$dir/KERN_R.SIG" >"$dir/sign.log" 2>&1 \
        || ! mcopy -o -i "$disk" "$dir/KERN_R.SIG" ::KERN_R.SIG; then
        bad; echo "      KERN_R.SIG was not made again: log kept: $dir"; return
    fi
    cp "$kern" "$dir/kernel"
    par_ready
    case "$isa" in
        rv) "$QEMU_RV" -machine virt -nographic -bios default -kernel "$dir/kernel" -smp 4 -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
        a64) "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$dir/kernel" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
    esac
    pid=$!
    while [ "$i" -lt 360 ]; do
        grep -aqE "halting instead of resetting into it|SECURE-BOOT\] Slot R signature: verified" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if ! grep -aqF "FATAL: slot A rejected — signature file absent" "$log"; then
        why="the first boot did not refuse slot A as the fixture's control does"
    elif ! grep -aqF "$refused" "$log"; then
        why="R was not refused for its role"
    elif grep -aqE "steering the next boot to the recovery slot|SECURE-BOOT\] Slot R signature:" "$log"; then
        why="the boot fell to R although R was refused"
    fi
    if [ -z "$role" ] && [ -z "$why" ]; then ok; rm -rf "${dir:?}"; return; fi
    if [ -n "$role" ] && [ "$why" = "R was not refused for its role" ] && grep -aq "steering the next boot to the recovery slot" "$log"; then
        ok; rm -rf "${dir:?}"; return
    fi
    bad
    if [ -n "$role" ]; then echo "      canary did not bite as it should: ${why:-an R signed for its slot was refused}"; else echo "      $why"; fi
    grep -a "SECURE-BOOT\]" "$log" | tr -d '\r' | sed -n 1,6p | sed 's/^/      /'
    echo "      log kept: $log"
}
par "secure boot refuses an ordinary R" ordinary_recovery_row rv "secure boot refuses an ordinary R"
par "secure boot R role canary" ordinary_recovery_row rv "secure boot R role canary" --recovery
} # gate rows

# gate-slot: aarch64_secboot_falls_to_r 20
gate_rows_aarch64_secboot_ordinary_recovery() {
        par "aarch64 secboot refuses an ordinary R" ordinary_recovery_row a64 "aarch64 secboot refuses an ordinary R"
} # gate rows
