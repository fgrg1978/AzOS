# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# The canary of ipctest's phase L: the ipctest boot with `canary=shm-revoke-skip`, whose kernel leaves the mapping another
# process made of revoked memory (its verdict: tools/gate/ci/area/caps-syscall.sh). The ipctest rows of each ISA hold the
# phase itself: one FAIL line turns them red.

# gate-slot: aarch64_ipctest_row 20
gate_rows_aarch64_lent_revoke_canary() {
aarch64_ipctest_canary() { # aarch64_ipctest_canary <label> <runtime canary> <last line awaited> <verdict function>
    local label="$1" canary="$2" last="$3" verdict="$4" log="$ROW_DIR/boot.log" img="$ROW_DIR/kernel.img" disk="$ROW_DIR/disk.img"
    if ! a64_kbuild "qemu" || ! try_disk $AZOS_OUT/build/disk-aarch64-ipctest.img; then
        printf "  %-26s" "${label}..."; bad; echo "      the aarch64 kernel or the ipctest disk did not build"; return
    fi
    cp "$A64_IMG" "$img"; row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$img" \
        -append "canary=$canary" -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 200 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    "$verdict" "$label" "$log"
}
par "aarch64 lent memory revoke canary" aarch64_ipctest_canary "aarch64 lent memory revoke canary" shm-revoke-skip \
    "L/a load after the revoke ends the borrower" lent_revoke_verdict
# The canary of ipctest's phase W (userspace/tests/ipctest/src/write_notice.rs): with `canary=write-notice-skip` the revoke
# tells no borrower of the write mapping it takes, and waits for none.
write_notice_verdict() { # write_notice_verdict <row> <log>
    captest_canary_verdict "$1" "$2" \
        "[IPCTEST]   ok   W/the borrower that unmaps is told as the build says" "a revoke told the borrower with the notice skipped" \
        "[IPCTEST]  FAIL  W/the borrower that unmaps is told as the build says" \
        "[IPCTEST]  FAIL  W/the borrower that keeps its mapping is told as the build says" \
        "[IPCTEST]   ok   W/the revoke over the kept mapping is done"
}
par "aarch64 write revoke notice canary" aarch64_ipctest_canary "aarch64 write revoke notice canary" write-notice-skip \
    "W/the lender of the borrower that keeps ends on its own" write_notice_verdict
} # gate rows

# gate-slot: userspace_ipc 30
gate_rows_rv_lent_revoke_canary() {
rv_lent_revoke_canary() {
    local log="$ROW_DIR/boot.log" kimg="$ROW_DIR/kernel.elf" disk="$ROW_DIR/disk.img"
    if ! kbuild "qemu"; then
        printf "  %-26s" "riscv64 lent memory revoke canary..."; bad; echo "      the riscv64 kernel did not build"; return
    fi
    cp "$KERNEL" "$kimg"; row_disk "$AZOS_OUT/build/disk-ipctest.img" "$disk"
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -smp 4 -kernel "$kimg" \
        -append canary=shm-revoke-skip -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 200 ]; do
        grep -aqF "L/a load after the revoke ends the borrower" "$log" 2>/dev/null && break
        grep -aqiE 'panic|\[FATAL\]' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    lent_revoke_verdict "riscv64 lent memory revoke canary" "$log"
}
par "riscv64 lent memory revoke canary" rv_lent_revoke_canary
} # gate rows

# gate-slot: x86_user_shell_row 63
gate_rows_x86_64_lent_revoke_canary() {
x86_64_lent_revoke_canary() {
    local log="$ROW_DIR/boot.log" kimg="$ROW_DIR/kernel.elf" disk="$ROW_DIR/disk.img"
    printf "  %-26s" "x86_64 lent memory revoke canary boot..."
    x86_disk_prep "$AZOS_OUT/build/disk-x86_64-ipctest.img" "$kimg" "$disk" "" || return
    par_ready
    x86_qemu "$kimg" "$log" 300 'L/a load after the revoke ends the borrower|KERNEL PANIC' -smp 2 -append canary=shm-revoke-skip \
        -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 || return
    ok
    lent_revoke_verdict "x86_64 lent memory revoke canary" "$log"
}
par "x86_64 lent memory revoke canary" x86_64_lent_revoke_canary
} # gate rows
