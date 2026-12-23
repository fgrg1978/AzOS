# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: fat_check_readonly_row 10
gate_rows_fat_check_readonly_row() {
# The mount-time check of the boot volume: a FAT32 image whose file chain was
# cut (tools/image/fat_damage_image.py: JUNK.BIN's second cluster free in the FAT)
# and whose clean bit is clear boots; the mount checks it, finds the broken
# chain, serves /fat read-only (Kconfig FS_CHECK_FAILED's default) and writes
# the decision record (device-admission, bus 4, why 5) with its receipt.
# Canary (by hand): `fat-check-never-fails-canary` gives no "check failed"
# line; skipping the image damage gives "broken=0".
fat_check_readonly_row() {
    local label="fs check: a damaged FAT32 boot volume is served read-only"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/fat-check-ro.log" img="$CI_LOG_DIR/fat-check-ro.img"
    local junk="$CI_LOG_DIR/fat-check-junk.bin" pid i
    rm -f "$log" "$img" "$junk"
    if ! kbuild "qemu"; then return; fi
    make_disk $AZOS_OUT/build/disk.img || return
    cp $AZOS_OUT/build/disk.img "$img"
    python3 -c 'import sys; sys.stdout.buffer.write(b"J" * 65536)' >"$junk"
    if ! mcopy -o -i "$img" "$junk" ::JUNK.BIN || ! python3 tools/image/fat_damage_image.py "$img" JUNK.BIN >/dev/null; then
        bad; echo "      could not build the damaged image"; return
    fi
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 2 \
        -drive "file=$img,if=none,format=raw,id=d0" \
        -device virtio-blk-device,drive=d0 >"$log" 2>&1 &
    pid=$!; i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[FS] FAT32 mounted at /fat" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.25
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if ! grep -aqE "\[FAT32\] check: unclean=true .*broken=[1-9]" "$log" 2>/dev/null; then
        bad; echo "      the mount did not check the unclean volume, or found no broken chain:"
        grep -a "\[FAT32\]" "$log" | tr -d '\r' | sed "s|^|        |"
        echo "      log kept: $log"; return
    fi
    if ! grep -aqE "\[FAT32\] check failed: the boot volume is READ-ONLY for this boot \(receipt #[0-9]+\)" "$log" 2>/dev/null; then
        bad; echo "      no read-only verdict with its decision record:"
        grep -a "\[FAT32\] check" "$log" | tr -d '\r' | sed "s|^|        |"
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[FS] FAT32 mounted at /fat" "$log" 2>/dev/null; then
        bad; echo "      the read-only volume was not served at /fat:"
        tail -5 "$log" | sed "s|^|      |"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$img" "$junk"
}
par "fs check: a damaged FAT32 boot volume is served read-only" fat_check_readonly_row
} # gate rows

