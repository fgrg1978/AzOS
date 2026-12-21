# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: aarch64_captest_group 20
gate_rows_aarch64_file_map_canary() {
# The file mapping canary on aarch64: the captest boot with `canary=file-lease-revoke-skip`.
aarch64_file_map_canary_group() {
    local log="$CI_LOG_DIR/aarch64-file-map-canary.log" img="$CI_LOG_DIR/kernel-aarch64-file-map-canary.img" disk="$CI_LOG_DIR/disk-aarch64-file-map-canary.img"
    rm -f "$log"
    printf "  %-26s" "aarch64 file mapping canary boot..."
    if ! a64_kbuild "qemu,captest-row" || ! make $AZOS_OUT/build/disk-aarch64-captest.img >/dev/null 2>&1; then
        bad; echo "      the aarch64 captest kernel or disk did not build"; return
    fi
    cp "$A64_IMG" "$img"; cp $AZOS_OUT/build/disk-aarch64-captest.img "$disk"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$img" \
        -append canary=file-lease-revoke-skip -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 90 ]; do
        grep -aqF "CAPTEST]  FAIL  filemap: the revoked mapping is refused to the kernel" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$img" "$disk"
    ok
    captest_canary_verdict "aarch64 file mapping canary" "$log" "${CAPTEST_FILEMAP_CANARY[@]}"
    [ -n "$PAR_JOB" ] || a64_kbuild "qemu"
}
par "aarch64 file mapping canary" aarch64_file_map_canary_group
} # gate rows

# gate-slot: rv_captest_group 20
gate_rows_rv_file_map_canary() {
# The file mapping canary on riscv64: the captest boot again with `canary=file-lease-revoke-skip`, on the captest kernel.
rv_file_map_canary_group() {
    QEMU_KEEP_LOG=1 QEMU_FAIL_RE='\[FATAL\]' qemu_run "userspace: file mapping canary boot" "CAPTEST\]  FAIL  filemap: the revoked mapping is refused to the kernel" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false -append canary=file-lease-revoke-skip \
        -drive file=$AZOS_OUT/build/disk-captest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    captest_canary_verdict "file mapping canary" "$CI_LOG_DIR/userspace-file-mapping-canary-boot.log" "${CAPTEST_FILEMAP_CANARY[@]}"
}
par "userspace: file mapping canary" rv_file_map_canary_group
} # gate rows
