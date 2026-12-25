# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# ── aarch64 userspace (Phase 6) ──────────────────────────────────────────────
#
# Two boots, one image each (hermetic — the guest WRITES to its FAT32, so
# reusing an image across boots breaks the second run): `disk-aarch64.img`
# autoruns HELLO.ELF (the milestone: EL0 entry, `write`+`exit` through `svc`,
# the kernel prints the line and reaps the task); `disk-aarch64-systest.img`
# autoruns SYSCALL_TEST.ELF (getpid/write/map a page/write-to-new-page).
# `[SCHED] aarch64 reaped tid=N` (`scheduler.rs`, `#[cfg(target_arch =
# "aarch64")]` only — riscv64 prints nothing new here) is printed for EVERY
# reaped task, so the row reads HELLO's own TID from its autorun line
# (`[AUTORUN][MEM] tid=N HELLO.ELF`) and waits for that TID's reap; it used to
# stop at the first `reaped` of any task, which can come before HELLO prints.
# Canary (by hand, on synthetic logs through `a64_hello_reaped`):
# another task reaped before HELLO prints -> still waits, passes once HELLO's
# own reap appears; no HELLO autorun line -> never reaped, the row fails.
a64_hello_tid() { # <log>: HELLO.ELF's TID from its autorun line, or nothing
    grep -a "\] tid=[0-9]* HELLO\.ELF " "$1" 2>/dev/null \
        | sed -n 's/.*\] tid=\([0-9][0-9]*\) HELLO\.ELF .*/\1/p' | sed -n '1p'
}

a64_hello_reaped() { # <log>: HELLO's own task was reaped
    local t; t="$(a64_hello_tid "$1")"
    [ -n "$t" ] && grep -aqE "\[SCHED\] aarch64 reaped tid=${t} slot=" "$1" 2>/dev/null
}

# aarch64 captest: mirrors riscv64's "userspace: capabilities" row — the
# device-name and device-handle fixes from this task (ISA-neutral
# munmap-refused check: GICD/GICR/UART, not CLINT/PLIC/UART; the MMIO section
# maps the hardware-bus devices the topology grants by selector, the PL031 RTC
# and QEMU's fw_cfg, found by their identity in the introspection tree's `devices/`), plus
# `install_board_hw`'s GPIO/PWM/I2C + motor-binding boot step. Full parity:
# ALL PASSED, same as riscv64 — no known gap on this one.
aarch64_captest_row() {
    local label="${1:-aarch64 captest}"
    local AARCH64_CONFIG="$AARCH64_CONFIG"
    if [ "$label" != "aarch64 captest" ]; then
        cap_mask_cfg "$ROBOT_AARCH64_CONFIG" "$ROW_DIR/aarch64-cap-mask.config" || { bad; return; }
        AARCH64_CONFIG="$ROW_DIR/aarch64-cap-mask.config"
    fi
    printf "  %-26s" "${label}..."
    local log="$ROW_DIR/aarch64-captest.log"
    rm -f "$log"
    if ! a64_kbuild "qemu,captest-row"; then
        bad; echo "      aarch64 kernel (--features qemu,captest-row) did not build"; return
    fi
    if ! try_disk $AZOS_OUT/build/disk-aarch64-captest.img; then
        bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-captest.img"; return
    fi
    local img_copy="$ROW_DIR/kernel.img"
    local disk_copy="$ROW_DIR/disk.img"
    cp "$A64_IMG" "$img_copy" || { bad; echo "      could not copy the kernel image"; return; }
    row_disk "$AZOS_OUT/build/disk-aarch64-captest.img" "$disk_copy" || { bad; echo "      could not copy the disk image"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aqF "CAPTEST] ALL PASSED" "$log" 2>/dev/null && break
        grep -aqE "CAPTEST\]  FAIL" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception:"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if grep -aqE "CAPTEST\]  FAIL" "$log" 2>/dev/null; then
        bad; echo "      captest reported a failure:"
        grep -a "CAPTEST\]  FAIL" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[CAPTEST] ALL PASSED" "$log" 2>/dev/null; then
        bad; echo "      captest never printed ALL PASSED"
        echo "      log kept: $log"; return
    fi
    ok
}

# SENSORTS, both ISAs: read from the captest boot of the row above
# (riscv64: "userspace: capabilities"). captest reads each granted sensor
# through its `sensor` endpoint between two vDSO clock reads and prints
# its summary line only when every stamp held: on the reader's clock, inside
# the call for a value read during it (IMU, encoder, rangefinder, battery),
# under 1 s before it for odometry (cached by the 50 Hz `odom` task), never
# backwards; plus a too-short buffer that still reports the whole record. Invoked before the IRQ
# rows, which delete the shared log. Canary (hand-run): the `sensor-ts-freeze`
# kernel on the same disk -> `FAIL  sensor_read_ts(IMU): acquired inside the
# call` and no summary line.
sensor_ts_captest_row() { # sensor_ts_captest_row <label> <log>
    local label="$1" log="$2"
    printf "  %-26s" "${label}..."
    if [ ! -s "$log" ]; then
        bad; echo "      no captest log to read (the captest row did not keep one)"; return
    fi
    if grep -aqE "CAPTEST\]  FAIL  sensor_read_ts" "$log"; then
        bad; echo "      a stamped read failed:"
        grep -aE "CAPTEST\]  FAIL  sensor_read_ts|CAPTEST\] sensorts" "$log" | tr -d '\r' | sed 's|^|        |'
        return
    fi
    if ! grep -aqF "[CAPTEST] sensorts: IMU and RANGE stamped, ODOM and ENCODER stamped or not ready, samples within bound and monotonic" "$log" \
        || ! grep -aqF "[CAPTEST]   ok   sensor read(IMU, 23-byte buffer) reports the 24-byte record" "$log"; then
        bad; echo "      captest never printed the stamped-read summary and the short-buffer report:"
        grep -a "sensorts\|sensor_read_ts" "$log" | tr -d '\r' | sed 's|^|        |'
        return
    fi
    ok; grep -a "CAPTEST\] sensorts: IMU" "$log" | tr -d '\r' | sed 's|^|      |'
}

# What a captest boot's log must hold, every ISA: read from the boot of the row above, after it. `<fail regex>`
# matches no line, and every `<marker>` is in the log. The frame class: captest opens the camera's `frame.0`,
# copies a frame into a buffer it made, and prints its summary line only when every check held (a JPEG of the
# format the reply says, acquired before the call on the vDSO clock, the next one later, a buffer below the
# pool's refused, `close` answers). Canary: the runtime canary `frame-blank` (the capture task commits zeros)
# fails `frame is a JPEG` and prints no summary (rows `... frame canary`). The file mapping: captest maps a file
# shared and writable through its `Cap<File>`, has the kernel read the mapping and store into it, revokes the
# file capability, and the kernel's read of the range is refused where it was served before. Canary:
# `file-lease-revoke-skip` (the lease hook does nothing) fails that last check alone (row `... file mapping canary`).
captest_log_row() { # captest_log_row <label> <log> <fail regex> <marker>...
    local label="$1" log="$2" fail="$3" m; shift 3
    printf "  %-26s" "${label}..."
    [ -s "$log" ] || { bad; echo "      no captest log to read (the captest row did not keep one)"; return; }
    if grep -aqE "$fail" "$log"; then bad; echo "      a check failed:"; grep -aE "$fail" "$log" | tr -d '\r' | sed 's|^|        |'; return; fi
    for m in "$@"; do grep -aqF "$m" "$log" || { bad; echo "      captest never printed: $m"; return; }; done
    ok
}

# The rows that read the frame and the file mapping out of one captest boot's log. <prefix> starts their labels.
captest_log_rows() { # captest_log_rows <prefix> <log>
    captest_log_row "$1frame reaches ring 3" "$2" "${CAPTEST_FRAME[@]}"
    captest_log_row "$1file mapping: revoke ends it" "$2" "${CAPTEST_FILEMAP[@]}"
}

# aarch64 ring-3 IRQ: read from the SAME boot as
# the captest row above — captest's `irq_section` binds the PL031's line
# (INTID 34, `irq.34` + `mmio.dt:arm,pl031` in the qemu topology) to a port, raises the
# alarm, and must see: the interrupt delivered to the port; the line held
# MASKED while the device still asserts and nobody ACKed (no second event in
# 100 ms); after RTCICR + `DEVICE_IRQ_ACK`, a second alarm delivered. Then an
# alarm raised BEFORE the poll must be waiting on the port (a delivery is
# queued, never lost). Also the boot line of the DTB trigger map
# `Gic::route_user` programs ICFGR from: QEMU `virt` describes the PL031 as
# level (`<0 2 4>`) and the first virtio-mmio slot as edge (`<0 16 1>`).
# The kernel side: `handle_irq`'s ring-3 arm (mask via GICD_ICENABLER, EOI,
# `irq_dispatch`) and the ACK's unmask (GICD_ISENABLER).
#
# Canaries (hand-run): `--features qemu,irq-ack-canary` makes the ACK leave
# the line masked -> `[CAPTEST]  FAIL  irq: second interrupt delivered after
# ACK`; `irq-mask-canary` (no mask on delivery) -> `FAIL  irq: line held
# masked until ACK`.
aarch64_ring3_irq_row() {
    local label="aarch64 ring-3 irq"
    printf "  %-26s" "${label}..."
    local log="$ROW_DIR/aarch64-captest.log"
    if [ ! -s "$log" ]; then
        bad; echo "      no captest log to read (the captest row did not boot)"; return
    fi
    if grep -aqE "CAPTEST\]  FAIL  irq: " "$log"; then
        bad; echo "      captest's IRQ section failed:"
        grep -aE "CAPTEST\]  FAIL  irq: " "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[CAPTEST] irq: line 34 delivered twice, masked in between, re-armed by ACK" "$log" \
        || ! grep -aqF "[CAPTEST]   ok   irq: line held masked until ACK" "$log" \
        || ! grep -aqF "[CAPTEST] irq: line 34 delivered before the poll was kept on the port" "$log"; then
        bad; echo "      captest never reported the two deliveries, the mask and the delivery kept on the port"
        grep -a "CAPTEST\].*irq" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqE "\[IRQ\] DTB triggers \(GICv3\): [0-9]+ SPIs, [1-9][0-9]* edge; INTID 34 level, INTID 48 edge" "$log"; then
        bad; echo "      the DTB trigger map did not read PL031 level and virtio-mmio edge:"
        grep -a "DTB triggers" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local why
    if ! why="$(irq_refusal_evidence "$log" 1000)"; then
        bad; echo "$why"; echo "      log kept: $log"; return
    fi
    ok; echo "      $(grep -a "irq: line 34 delivered twice" "$log" | tr -d '\r')"
    rm -f "$log"
}
