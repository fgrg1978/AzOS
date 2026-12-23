# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# blk_stall_qemu <riscv64|aarch64> <kernel image> <disk> <log>: boot the
# throttled disk in the background (the caller waits for `$!`).
blk_stall_qemu() {
    local isa="$1" kimg="$2" disk="$3" log="$4"
    while [ $(qemu_count) -ge 4 ]; do sleep 2; done
    if [ "$isa" = riscv64 ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0,throttling.iops-total=$BLK_STALL_IOPS -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0,throttling.iops-total=$BLK_STALL_IOPS -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    fi
}
