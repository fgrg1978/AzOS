# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: safety_core_trace 10
gate_rows_safety_core_trace() {
# Safety core requirement trace (tools/lint/safety_core_trace.py): every requirement
# in tools/lint/safety_core.tsv has a tagged implementation and a tagged test, no tag
# names an unknown ID, the boundary files exist and the matrix is current; with its canaries.
if ci_row_begin "safety core trace"; then
printf "  %-26s" "safety core trace..."
if sct_out="$(python3 "${REPO_ROOT}/tools/lint/safety_core_trace.py" --self-test 2>&1)" \
   && sct_out="$(python3 "${REPO_ROOT}/tools/lint/safety_core_trace.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$sct_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: aarch64_flight_recorder_row 10
gate_rows_aarch64_flight_recorder_row() {
# ── aarch64: flight recorder + e-stop latch (aarch64 parity task S2) ────────
#
# `install_flight_recorder` (kernel/src/boot/robot.rs) is the shared function both
# `kernel_main`s call to arm the FAT32-backed flight recorder AND replay the
# durable e-stop latch — riscv64 had this inline in its own FAT32-mount arm;
# aarch64 called none of it, so "was the e-stop latched when we last shut
# down?" silently answered "not latched" on every boot there, regardless of
# what was on disk. riscv64 has a gate row for this property (`safety: latch
# survives reboot`, driven by a real companion-link peer + kill-switch GPIO); this
# is its aarch64 twin, using `estop-latch-smoke`'s direct durable-write call
# (`crates/domains/robot/behavior::logger::log_safety_violation_durable`) instead of that
# whole apparatus — same on-disk record, same replay code, same ISA-neutral
# `crates/domains/robot/behavior`/`crates/domains/robot/safety-core`, a smaller trigger.
#
# Two boots, ONE image (hermetic per boot — the SECOND boot reads what the
# FIRST wrote, so reusing the image across the pair is the point, not a bug;
# see feedback-hermetic-qemu-scenarios for why that rule is usually the
# opposite way round).
aarch64_flight_recorder_row() {
    local label="aarch64: flight recorder"
    printf "  %-26s" "${label}..."
    local log1="$CI_LOG_DIR/aarch64-flight-recorder-boot1.log"
    local log2="$CI_LOG_DIR/aarch64-flight-recorder-boot2.log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log1" "$log2"
    local fr_kernel="$AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel"
    local fr_img="$AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel-flight-recorder-smoke.img"
    rm -f "$fr_kernel" "$fr_img"
    local build_out
    if ! build_out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$ROBOT_AARCH64_CONFIG" "$CARGO" build --release \
            --target aarch64-unknown-none-softfloat -p azos_kernel \
            --select use-robot,estop-latch-smoke \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' 2>&1)" \
       || printf '%s\n' "$build_out" | grep -E "^(error|warning)" | qgrep -vqE "$A64_KNOWN_NOISE" \
       || [ ! -f "$fr_kernel" ]; then
        bad; echo "      estop-latch-smoke aarch64 kernel did NOT build:"
        printf '%s\n' "$build_out" | grep -E "^(error|warning)" | grep -vE "$A64_KNOWN_NOISE" | head -5
        return
    fi
    local a64_objcopy
    a64_objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    if [ ! -x "$a64_objcopy" ] || ! "$a64_objcopy" -O binary "$fr_kernel" "$fr_img" \
       || [ ! -f "$fr_img" ]; then
        bad; echo "      llvm-objcopy not found or ELF -> .img failed"
        return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-flight-recorder.img" disk="$ROW_DIR/volume.img"
    row_disk $AZOS_OUT/build/disk-aarch64.img "$disk" || { bad; return; }
    cp "$fr_img" "$img_copy"

    # Boot 1: fresh disk, writes the durable latching record.
    "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 \
        >"$log1" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aq "ESTOPLATCHSMOKE\]" "$log1" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log1" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log1" 2>/dev/null; then
        bad; echo "      boot 1: the kernel took an exception:"
        grep -a "AARCH64-TRAP" "$log1" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi
    if ! grep -aqF "ESTOPLATCHSMOKE] wrote durable SAFETY_ESTOP record" "$log1" 2>/dev/null; then
        bad; echo "      boot 1: never wrote the durable SAFETY_ESTOP record:"
        grep -a "ESTOPLATCHSMOKE\]\|LOG\]" "$log1" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi

    # Boot 2: SAME image. Replay must read boot 1's record back.
    "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 \
        >"$log2" 2>&1 &
    pid=$!; i=0
    while [ "$i" -lt 60 ]; do
        grep -aq "ESTOPLATCHSMOKE\]" "$log2" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log2" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log2" 2>/dev/null; then
        bad; echo "      boot 2: the kernel took an exception:"
        grep -a "AARCH64-TRAP" "$log2" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log2"; return
    fi
    # The actual proof: boot 2 replayed what boot 1 wrote. Exact text, same
    # line `boot_latch::apply` prints on riscv64's own gate row.
    if ! grep -aqF "SAFETY] ESTOP restored: the last session ended latched (action 2)" \
            "$log2" 2>/dev/null; then
        bad; echo "      boot 2 did NOT restore the latch boot 1 wrote:"
        grep -a "SAFETY\]\|LOG\]" "$log2" | tr -d '\r' | sed 's|^|        |'
        echo "      logs kept: $log1 $log2"; return
    fi
    ok; rm -f "$log1" "$log2" "$fr_kernel" "$fr_img"
}
par "aarch64: flight recorder" aarch64_flight_recorder_row
} # gate rows

# gate-slot: rt_watchdog_record_row 10
gate_rows_rt_watchdog_record_row() {
# ── The motor-command watchdog is on the flight recorder ──────────
#
# `rt_motor_task`'s watchdog (no motor command for 500 ms -> SAFE STOP) writes
# a `SAFETY_RT_WATCHDOG` (0x19) record on its transitions only: the first SAFE
# STOP (durable), the first clear, then one repeats record per window that saw
# more (`RtWatchdogReports`, crates/core/actuation/src/logger.rs).
# `rtwd-window-smoke` withholds the behavior task's motor command 0.8 s of
# every 2 s, so the watchdog flaps on a schedule (the
# companionless boot's 2 s dial stalls in the behavior loop did that), and
# closes a window every 5 s instead of 60. Once the console shows a window's
# count the boot stops and the recorder file is read off the volume with
# mtools, from the host:
#   - a STOP, a CLEAR and a REPEATS record, and the REPEATS count is the
#     console's;
#   - no more records of a kind than console lines of it (the console prints
#     transitions only, so the recorder does too: never one per flap).
# Canary: `rtwd-record-canary` prints and records nothing: red.
# The same boot says the robot image is not finished and holds nothing on QEMU; mutant: drop the
# `azos_actuation::unfinished::boot()` call (kernel/src/boot/devices.rs), or make `Start::Told` hold: red.
rt_watchdog_record_row() { # <label> <isa: rv|arm> <extra features, comma-led or empty> <expect: PASS|FAIL>
    local label="$1" isa="$2" extra="$3" expect="$4"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" rec="$CI_LOG_DIR/${tag}.bin"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img" "$rec"
    local disk kimg=""
    if [ "$isa" = "rv" ]; then
        if ! kbuild "qemu,rtwd-window-smoke$extra"; then
            bad; echo "      riscv64 kernel (qemu,rtwd-window-smoke$extra) did not build"; return
        fi
        disk=$AZOS_OUT/build/disk.img
    else
        if ! a64_kbuild "qemu,rtwd-window-smoke$extra"; then
            bad; echo "      aarch64 kernel (qemu,rtwd-window-smoke$extra) did not build"; return
        fi
        disk=$AZOS_OUT/build/disk-aarch64.img
        kimg="$CI_LOG_DIR/${tag}-kernel.img"
        cp "$A64_IMG" "$kimg"
    fi
    # From scratch: `make` calls an image a boot wrote to up to date (serial
    # rows boot the shared image in place), and its flight recorder session
    # is then the one this boot resumes past.
    row_disk "$disk" "$img"
    if [ "$isa" = "rv" ]; then
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aq "\[RT-MOTOR\] Watchdog: [0-9]* repeat" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled|\[RT-IO\]" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    # rt-motor is RT: its records (the SAFE STOP's too,)
    # reach the volume through the `log-flush` task, which sys-wdt's ~0.5 s
    # request wakes. The SAFE STOP and the clear are seconds old here; the
    # count was pushed with the line just seen. Host time, no -icount.
    sleep 2
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    [ -n "$kimg" ] && rm -f "$kimg"

    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled|\[RT-IO\]" "$log" 2>/dev/null; then
        bad; echo "      kernel panic, fatal exception or an RT task refused at the block layer:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP|\[RT-IO\]" "$log" | sed 's|^|        |'
        echo "      log kept: $log"; rm -f "$img"; return
    fi
    # A robot image says on every start that it is not finished; on QEMU that holds nothing (`unfinished::boot`).
    if ! grep -aqF "SAFETY] this kind of machine is not finished" "$log" || grep -aqF "SAFETY] ESTOP held for this boot" "$log"; then
        bad; echo "      no 'not finished' line, or QEMU held the latch for it:"
        grep -a "SAFETY\]" "$log" | tr -d '\r' | sed -n '1,6s|^|        |p'
        echo "      log kept: $log"; rm -f "$img"; return
    fi
    local stops clears sums first
    stops="$(grep -ac "\[RT-MOTOR\] Watchdog! No command" "$log")"
    clears="$(grep -ac "\[RT-MOTOR\] Watchdog cleared" "$log")"
    sums="$(grep -ac "\[RT-MOTOR\] Watchdog: [0-9]* repeat" "$log")"
    first="$(grep -a "\[RT-MOTOR\] Watchdog: [0-9]* repeat" "$log" | sed -n '1s/.*Watchdog: \([0-9]*\) repeat.*/\1/p')"
    if [ "$stops" = 0 ] || [ "$clears" = 0 ] || [ -z "$first" ]; then
        bad; echo "      the console never showed a stop, a clear and a window's count \
(stops=$stops clears=$clears count=${first:-none})"
        echo "      log kept: $log"; rm -f "$img"; return
    fi
    # The file THIS boot wrote: `logger_init` opens the serial the boot
    # printed (`boot_latch::apply`). A volume an earlier boot wrote holds that
    # session's LOG00000.BIN, and this boot resumes past it; reading 00000
    # then judged the other session's records (a false FAIL when it
    # had no watchdog records, a false PASS when it had).
    local serial lfile
    serial="$(grep -a "flight recorder resuming at serial [0-9]*" "$log" | sed -n '1s/.*resuming at serial \([0-9]*\).*/\1/p')"
    if [ -z "$serial" ]; then
        bad; echo "      the console never named the recorder's serial"; echo "      log kept: $log"; rm -f "$img"; return
    fi
    lfile="LOG$(printf '%05d' "$serial").BIN"
    if ! mcopy -n -i "$img" "::LOG/$lfile" "$rec" 2>/dev/null; then
        bad; echo "      no ::LOG/$lfile (this boot's serial $serial) on the volume"; echo "      log kept: $log"; rm -f "$img"; return
    fi
    rm -f "$img"
    # Header 16 B, then 32-byte records: kind at 8, payload at 12 (code,
    # action, _, _, detail u32 LE) — `LogRecord::encode`. 0x03 = safety
    # violation, 0x19 = SAFETY_RT_WATCHDOG.
    local counts
    counts="$(python3 - "$rec" <<'PY'
import struct, sys
b = open(sys.argv[1], 'rb').read()
n = {1: 0, 2: 0, 3: 0}; first = None
for off in range(16, len(b) - 31, 32):
    r = b[off:off + 32]
    if r[8] == 0x03 and r[12] == 0x19 and r[13] in n:
        n[r[13]] += 1
        if r[13] == 3 and first is None:
            first = struct.unpack_from('<I', r, 16)[0] & 0x7FFFFFFF
print(n[1], n[2], n[3], first if first is not None else -1)
PY
)"
    rm -f "$rec"
    local rs rc rr rfirst
    read -r rs rc rr rfirst <<<"$counts"
    local why=""
    [ "${rs:-0}" -ge 1 ] || why="$why [no SAFE STOP record]"
    [ "${rc:-0}" -ge 1 ] || why="$why [no clear record]"
    [ "${rr:-0}" -ge 1 ] || why="$why [no repeats record]"
    [ "${rr:-0}" -ge 1 ] && [ "$rfirst" != "$first" ] && why="$why [repeats record says $rfirst, console $first]"
    [ "${rs:-0}" -le "$stops" ] && [ "${rc:-0}" -le "$clears" ] && [ "${rr:-0}" -le "$sums" ] \
        || why="$why [more records than console transitions: $rs/$rc/$rr vs $stops/$clears/$sums]"
    if [ "$expect" = "FAIL" ]; then
        if [ -n "$why" ]; then ok; echo "      canary red as it must:$why"; rm -f "$log"
        else bad; echo "      the canary build recorded the watchdog: the row does not discriminate"
             echo "      log kept: $log"; fi
        return
    fi
    if [ -z "$why" ]; then
        ok; echo "      records stop/clear/repeats $rs/$rc/$rr (console $stops/$clears/$sums), count $first"
        rm -f "$log"
    else
        bad; echo "     $why"; echo "      log kept: $log"
    fi
}
par_row rt_watchdog_record_row "rt watchdog recorded"          rv  ""                     PASS
par_row rt_watchdog_record_row "rt watchdog recorded, canary"  rv  ",rtwd-record-canary"  FAIL
par_row rt_watchdog_record_row "aarch64 rt watchdog recorded"  arm ""                     PASS

# ── RL: an RT task never does block I/O ───────────────────────────
#
# Owner rule, every build: the block layer refuses a task whose own priority
# is in the RT band (BlockError::Refused), the kernel prints `[RT-IO] task ...
# refused` and records rt-block-io. rt-motor's records reach the disk through
# the `log-flush` task, so an `[RT-IO]` line fails the `rt watchdog recorded`
# rows. This canary (`rt-io-canary`: the flight recorder treats every caller
# as non-RT) puts rt-motor's durable SAFE STOP flush back in rt-motor: the
# block layer must refuse it naming rt-motor, and the kernel must not panic.
rt_io_canary_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img"
    if [ "$isa" = "rv" ]; then
        kbuild "qemu,use-robot,rt-io-canary" || { bad; echo "      riscv64 kernel (qemu,use-robot,rt-io-canary) did not build"; return; }
        row_disk $AZOS_OUT/build/disk.img "$img"
        kimg="$CI_LOG_DIR/${tag}-kernel.elf"; cp "$KERNEL" "$kimg"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        a64_kbuild "qemu,use-robot,rt-io-canary" || { bad; echo "      aarch64 kernel (qemu,use-robot,rt-io-canary) did not build"; return; }
        row_disk $AZOS_OUT/build/disk-aarch64.img "$img"
        kimg="$CI_LOG_DIR/${tag}-kernel.img"; cp "$A64_IMG" "$kimg"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    local refused="\[RT-IO\] task [0-9]+ 'rt-motor' \(base prio [0-9]+\) refused at the block layer: an RT task never does block I/O"
    while [ "$i" -lt 240 ]; do
        # The refused flush's error path still runs: a panic it causes fails the row too.
        grep -aqE "$refused" "$log" 2>/dev/null && { sleep 2; break; }
        grep -aq 'KERNEL PANIC' "$log" 2>/dev/null && { sleep 1; break; }
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img" "$kimg"
    if LC_ALL=C tr -d '\r' <"$log" | grep -aqE "$refused" && ! grep -aq 'KERNEL PANIC' "$log"; then
        ok; echo "      rt-motor's own flush was refused at the block layer, no panic (canary)"; rm -f "$log"
    else
        bad; echo "      no [RT-IO] refusal naming rt-motor, or the kernel panicked:"
        grep -a -m6 -A3 'RT-IO\|KERNEL PANIC\|SAFE STOP' "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"
    fi
}
par_row rt_io_canary_row "rt: RT block I/O refused, canary (rv)"  rv
par_row rt_io_canary_row "rt: RT block I/O refused, canary (arm)" arm
} # gate rows

# gate-slot: aarch64_watchdog_row 10
gate_rows_aarch64_watchdog_row() {
# ── aarch64: the safety watchdog is actually wired to the timer ISR ─────────
#
# aarch64's timer ISR called NOTHING in
# `crates/core/actuation/src/watchdog.rs`. Four consequences, one omission: the
# liveness counter was unfed, a panicked hart did not stop this hart's
# actuators, the hardware WDT was never fed, and `hw_init()` was riscv64-only.
#
# **Two POSITIVE markers, deliberately.** Asserting that the "INERT" line is
# absent would prove nothing — a kernel that never reached `sys-wdt`, or a
# marker someone renamed, is equally absent. So this reads the live state:
#   * `hw_init()` ran on this ISA at all (it prints exactly one of two lines;
#     under QEMU there is no hardware WDT, so it is the software one);
#   * the liveness counter is ADVANCING, and the row reads the number back
#     rather than matching the line, because a counter stuck at its initial
#     value would still print a line.
# Diskless: `sys-wdt` is created with the other tasks on this ISA, so none of
# this needs a volume.
aarch64_watchdog_row() {
    local label="aarch64: watchdog wired"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/aarch64-watchdog.log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if ! a64_kbuild "qemu,use-robot"; then
        bad; echo "      the qemu aarch64 kernel did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-watchdog.img"
    cp "$A64_IMG" "$img_copy"
    par_ready
    "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aq "WDT\] timer liveness ACTIVE" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception during boot:"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 1. hw_init() reached this ISA, and said that nothing is armed (QEMU virt has no watchdog).
    if ! grep -aq "WDT\] No hardware WDT armed.*nothing resets a hung machine" "$log" 2>/dev/null; then
        bad; echo "      watchdog::hw_init() did not run on aarch64 — no [WDT] line:"
        grep -a "\[WDT\]" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 2. The INERT half must NOT be what we got. Checked explicitly so the
    #    failure names the real state instead of timing out on the marker.
    if grep -aq "timer liveness INERT" "$log" 2>/dev/null; then
        bad; echo "      the liveness counter is still unfed on aarch64:"
        grep -a "timer liveness" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 3. Read the COUNT back. A counter stuck at its initial value would still
    #    print the ACTIVE line; only the number distinguishes fed from present.
    local wdt_ticks
    wdt_ticks="$(grep -a "timer liveness ACTIVE" "$log" | tr -d '\r' \
                 | sed -n '1s/.*TICK_COUNT=\([0-9][0-9]*\).*/\1/p')"
    if [ -z "$wdt_ticks" ] || [ "$wdt_ticks" -lt 1 ]; then
        bad; echo "      liveness counter not advancing (read: '\''${wdt_ticks:-none}'\'')"
        grep -a "timer liveness" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$img_copy"
}
} # gate rows

# gate-slot: aarch64_watchdog_wired 10
gate_rows_aarch64_watchdog_wired() {
par "aarch64: watchdog wired" aarch64_watchdog_row
} # gate rows

# gate-slot: safe_mode_row 10
gate_rows_safe_mode_row() {
# ── safe mode: boot attempts exhausted ─────────
#
# `crates/core/ota/src/pure.rs` has the sequence. On a single-image volume
# (`last_good == active`), boots 1-3 count 1, 2, 3 and boot 4 finds its
# attempts exhausted with nothing to roll back to: it must enter SAFE MODE —
# actuators held, no ring-3 program, console and OTA alive, the boot never
# confirmed. `safe-mode-smoke` crashes every boot that is not safe mode right
# after its mark is written, so one image walks the real sequence. Boot 4:
#   * the FSM and recovery lines (`nothing to roll back to`, `armed ... SAFE MODE`);
#   * autorun refused; the boot-good hook withheld;
#   * the probe: motor 0 forward refused with duty 0, the spray pump refused,
#     and BOOTMETA's count unchanged after OTA_BOOT_GOOD_DELAY_S + 5 s;
#   * OTA alive: a real transfer (`tools/dev/ota_send.py` through SLIRP, a host
#     port of this row's own) is installed (`[OTA] CRC OK`), and the host
#     readback of the plain BOOTMETA says `active_slot=b`, `boot_count=0` —
#     the install is what takes the device out of safe mode.
# Canary (by hand, reverted): the old FSM (rollback onto `last_good ==
# active`, count reset to 1) -> boot 4 is not safe mode and crashes like boots
# 1-3 ("boot 4 did not enter safe mode").
safe_mode_row() {
    local label="safe mode: attempts exhausted"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local disk="$CI_LOG_DIR/disk-safe-mode.img" ini="$CI_LOG_DIR/safe-mode-config.ini"
    local payload="$CI_LOG_DIR/safe-mode-ota.bin" port=18093 n log
    rm -f "$disk" "$ini" "$ini.in" "$ini.sig" "$payload" "$CI_LOG_DIR"/safe-mode-boot*.log
    if ! kbuild "qemu,safe-mode-smoke"; then
        bad; echo "      the safe-mode-smoke kernel did not build"; return
    fi
    row_disk $AZOS_OUT/build/disk.img "$disk"
    # This copy only: the OTA listener on, and no companion link (host port 9000
    # belongs to the network rows). `cfg_get` answers the FIRST line with a
    # key, so the port is rewritten, and the listener's key goes first.
    if ! mcopy -n -i "$disk" ::CONFIG.INI "$ini.in" 2>/dev/null \
       || ! { printf 'ota_auto_recv_port=8080\n'; sed -e 's/^behavior_server_port=.*/behavior_server_port=0/' "$ini.in"; } >"$ini" \
       || ! grep -q '^behavior_server_port=0' "$ini" \
       || ! mcopy -o -i "$disk" "$ini" ::CONFIG.INI 2>/dev/null \
       || ! python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$disk" --out "$ini.sig" >/dev/null 2>&1 \
       || ! mcopy -o -i "$disk" "$ini.sig" ::CONFIG.SIG 2>/dev/null; then
        bad; echo "      could not rewrite CONFIG.INI in $disk with mtools"; return
    fi
    rm -f "$ini" "$ini.in" "$ini.sig"

    safe_mode_boot() { # <log> <max-half-seconds> <stop-regex> [extra qemu args...]
        local out="$1" secs="$2" stop="$3"; shift 3
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -no-reboot \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 "$@" </dev/null >"$out" 2>&1 &
        SAFE_MODE_PID=$!
        local i=0
        while [ "$i" -lt "$secs" ]; do
            grep -aqE "$stop" "$out" 2>/dev/null && break
            kill -0 "$SAFE_MODE_PID" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
    }
    safe_mode_stop() { sleep 0.5; kill -9 "$SAFE_MODE_PID" 2>/dev/null; wait "$SAFE_MODE_PID" 2>/dev/null; }

    for n in 1 2 3; do
        log="$CI_LOG_DIR/safe-mode-boot$n.log"
        safe_mode_boot "$log" 240 'PANIC\] Rebooting|PANIC\] Crash log|SAFE-MODE\]|RECOVERY\] armed'
        safe_mode_stop
        if ! grep -aqF "[OTA] Boot: slot=A count=$n/3 last_good=A" "$log" \
           || ! grep -aqF "safe-mode-smoke: deliberate crash before the boot is confirmed" "$log" \
           || grep -aqF "[RECOVERY] armed" "$log"; then
            bad; echo "      boot $n did not count itself $n and crash:"
            grep -a "OTA\] Boot\|RECOVERY\]\|safe-mode-smoke" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
    done

    log="$CI_LOG_DIR/safe-mode-boot4.log"
    safe_mode_boot "$log" 480 'SAFE-MODE\] (PASS|FAIL)|!!! KERNEL PANIC !!!|\[CONSOLE\] dropped' \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${port}-:8080" -device virtio-net-device,netdev=net0
    local missing="" want
    for want in \
        "[OTA] Boot loop detected (max=3) with nothing to roll back to: slot A IS last_good. Count kept at 4" \
        "[RECOVERY] armed: BootLoop { crashes: 3 } (Exhausted, slot A boot_count=4) -- SAFE MODE" \
        "[SAFE-MODE] boot-good mark withheld" \
        "[AUTORUN] REFUSED: safe mode -- /fat/COMPCLI.ELF not started" \
        "[SAFE-MODE] probe: motor 0 forward 60% refused (rc=-2, applied 0%), spray refused" \
        "[SAFE-MODE] PASS probe: actuators held; 35 s up and BOOTMETA boot_count still 4"; do
        grep -aqF "$want" "$log" || missing="$missing
        $want"
    done
    if [ -n "$missing" ] || grep -aqE "!!! KERNEL PANIC !!!|\[CONSOLE\] dropped|OTA\] Boot marked good|SAFE-MODE\] FAIL" "$log"; then
        safe_mode_stop
        bad; echo "      boot 4 did not enter safe mode and hold it; missing:$missing"
        grep -a "OTA\] Boot\|RECOVERY\]\|SAFE-MODE\]\|AUTORUN\]\|PANIC\|CONSOLE\] dropped" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    # OTA alive: a 64 KiB image over TCP, installed into slot B.
    dd if=/dev/urandom of="$payload" bs=1024 count=64 2>/dev/null
    local sent i=0
    sent="$(python3 tools/dev/ota_send.py "$payload" 127.0.0.1 --port "$port" --version 2 2>&1)"
    while [ "$i" -lt 120 ]; do
        grep -aqF "[OTA] CRC OK" "$log" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    sleep 2
    safe_mode_stop
    local plain
    plain="$(mtype -i "$disk" ::BOOTMETA 2>/dev/null | tr -d '\r' | grep -aE '^(active_slot|boot_count)=' | tr '\n' ' ')"
    if ! grep -aqF "[OTA] CRC OK" "$log" || [ "$plain" != "active_slot=b boot_count=0 " ]; then
        bad; echo "      safe mode did not take an OTA image: plain BOOTMETA '$plain'"
        printf '%s\n' "$sent" | sed 's/^/        sender: /'
        grep -a "\[OTA\]" "$log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log (disk: $disk)"; return
    fi
    ok; rm -f "$disk" "$payload" "$CI_LOG_DIR"/safe-mode-boot*.log
}
par -s "safe mode: attempts exhausted" safe_mode_row   # OTA on host port 18093
} # gate rows

# gate-slot: proof_latch_row 10
gate_rows_proof_latch_row() {
# ── proof: the e-stop latch (Documentation/design/proofs.md) ───────────────
#
# Kani over the real estop.rs (tests/host/latch-proof/src/proofs.rs): every
# harness must be verified. Without Kani the row runs the same statements as a
# bounded enumeration (src/bounded.rs) and says so. The canary builds the
# suite with `estop-latch-store-canary` (the release drops the bit with a plain
# store): Kani must fail a harness, or, without Kani, the enumeration must.
# Kani runs from a directory outside the tree, as the cap-tests row does; the
# signature check and the clock are stubbed, hence `-Z stubbing`.
proof_latch_row() {
    local label="proof: e-stop latch" suite="${REPO_ROOT}/tests/host/latch-proof" out want kcwd
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if "$CI_REAL_CARGO" kani --version >/dev/null 2>&1; then
        want="$(grep -c '#\[kani::proof\]' "$suite/src/proofs.rs")"
        kcwd="$(mktemp -d)"
        CARGO_TARGET_DIR="$AZOS_OUT/target/kani-latch" \
            host_cargo out "$kcwd" kani -Z stubbing --manifest-path "$suite/Cargo.toml"
        rmdir "$kcwd" 2>/dev/null
        if [ "${want:-0}" -gt 0 ] \
           && echo "$out" | qgrep -qF "Complete - ${want} successfully verified harnesses, 0 failures, ${want} total." ; then
            ok; echo "      Kani: ${want} harnesses verified"
        else
            bad; echo "      expected ${want:-?} verified harnesses; Kani said:"
            echo "$out" | grep -E "^Checking harness|^VERIFICATION|^Complete|^error|Status: FAILURE" | sed -n 1,20p | sed 's/^/        /'
        fi
    else
        touch "$suite/src/lib.rs" 2>/dev/null || true
        CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/latch-proof-bounded" \
            host_cargo out "$suite" test --release bounded::
        if echo "$out" | qgrep -qE "test result: ok\. [0-9]+ passed; 0 failed" \
           && ! echo "$out" | qgrep -qE "^warning: "; then
            ok; echo "      Kani not installed: bounded host check only (cargo install --locked kani-verifier && cargo kani setup)"
        else
            bad; echo "$out" | grep -m6 -E "^error|^warning|test result|panicked at" | sed 's/^/      /'
        fi
    fi
}
host_job proof_latch_row "proof: e-stop latch"
proof_latch_canary_row() {
    local label="proof: e-stop latch canary" suite="${REPO_ROOT}/tests/host/latch-proof" out kcwd feat bad_one=""
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if "$CI_REAL_CARGO" kani --version >/dev/null 2>&1; then
        for feat in estop-latch-store-canary estop-warrant-arming-canary estop-release-past-held-canary \
                    estop-release-unwarranted-canary estop-dead-source-any-canary; do
            kcwd="$(mktemp -d)"
            CARGO_TARGET_DIR="$AZOS_OUT/target/kani-latch-canary" \
                host_cargo out "$kcwd" kani -Z stubbing --features "$feat" --manifest-path "$suite/Cargo.toml"
            rmdir "$kcwd" 2>/dev/null
            echo "$out" | qgrep -qE "^VERIFICATION:- FAILED" || bad_one="$bad_one $feat"
        done
        if [ -z "$bad_one" ]; then
            ok
        else
            bad; echo "      Kani did not fail a harness with:$bad_one"
        fi
    else
        skip_row; echo "SKIP (Kani not installed; the bounded canary rows below cover it)"
    fi
}
host_job proof_latch_canary_row "proof: e-stop latch canary"
} # gate rows

# gate-slot: host_feature_row 10
gate_rows_host_feature_row() {
# The kernel half's page-table pool and its funnel (mm-tests, feature hyp-monitor,
# which the default run of the suite does not build): words of the armed pool go
# to the monitor and nothing else does, the pool is sized from the RAM, and a pool
# page never reaches the allocator. host_feature_row is the pass row of
# host_canary_row: the named test passes alone with the features.
host_feature_row() { # <label> <suite> <features> <test fn>
    local label="$1" suite="$2" feats="$3" test="$4" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/$suite" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release --features "$feats" -- "$test"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      $suite --features $feats: $test did not pass alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: proof_e_stop_latch_bounded_canary 10
gate_rows_proof_e_stop_latch_bounded_canary() {
host_job host_canary_row "proof: e-stop latch bounded canary" latch-proof estop-latch-store-canary the_latch_holds_under_every_bounded_interleaving
host_job host_canary_row "proof: warrant arming bounded canary" latch-proof estop-warrant-arming-canary a_warrant_releases_only_the_arming_it_names_once
host_job host_canary_row "proof: release past a held source bounded canary" latch-proof estop-release-past-held-canary a_release_never_clears_past_a_held_source
host_job host_canary_row "proof: unwarranted release bounded canary" latch-proof estop-release-unwarranted-canary \
    a_release_by_warrant_clears_only_its_arming_past_no_held_source
host_job host_canary_row "proof: dead source bounded canary" latch-proof estop-dead-source-any-canary \
    a_release_goes_past_a_held_source_only_dead_and_named
} # gate rows

# gate-slot: host_cfg_row 40
gate_rows_host_generic_row() {
# The generic image (no `use-robot`, with the board's I/O: the battery is its
# sensor): syscall-tests builds without the robot
# shims' test controls, and `Sensor::bind_vdso` must refuse the four robot
# sensors there, as `read` does, instead of letting the timer interrupt publish
# a zero slot. The canary (`vdso-bind-canary`) skips the refusal.
host_generic_row() { # <label> <test fn> [features, default the board I/O's]
    local label="$1" test="$2" feats="${3:-virtio-snd,personality-linux,board-io}" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-generic" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release --no-default-features \
        --features "$feats" -- "$test"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      syscall-tests --no-default-features: $test did not pass alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: host_cfg_row 90
gate_rows_sensor_vdso_bind_board_io_image_without_the_robot_extension() {
host_job host_generic_row "sensor: vdso bind, board-io image without the robot extension" a_vdso_bind_of_a_robot_sensor_follows_the_robot_domain
host_job host_generic_row "sensor: vdso bind, image with neither robot nor board I/O" a_vdso_bind_of_a_robot_sensor_follows_the_robot_domain virtio-snd,personality-linux
} # gate rows

# gate-slot: host_cfg_row 120
gate_rows_payload_panic_stop_canary() {
# The behaviour engine's inference client and L1 (userspace/services/companion_client):
# a refusal passes as a class; the answering model is not compared; a timeout
# passes as a class; a grant the task does not hold counts as none; a missing
# distance turns the model off; a failed range read counts as a reading.
host_job host_canary_row "payload: panic stop canary" behavior-tests payload-panic-lock-canary the_panic_stop_cuts_the_pump_while_the_gpio_lock_is_held
host_job host_canary_row "payload: write-ahead canary" behavior-tests payload-ungated-canary a_payload_write_is_the_gates_op_and_runs_after_the_ask
host_job host_canary_row "payload: effect record canary" actuation-tests effect-issue-before-commit-canary a_served_payload_or_esc_write_runs_after_its_record
host_job host_canary_row "esc: wheel channel canary" behavior-tests esc-wheel-channel-canary a_throttle_on_a_wheels_channel_is_refused
host_job host_canary_row "esc: disarm print canary" behavior-tests esc-disarm-print-canary the_disarm_the_latch_runs_takes_no_console_lock
host_job host_canary_row "esc: refused throttle kept canary" behavior-tests esc-write-failure-kept-canary refused_throttle_keeps_last
host_job host_canary_row "esc: refused zero ignored canary" behavior-tests esc-zero-refusal-ignored-canary refused_zero_disarms_esc
host_job host_canary_row "esc: unconfirmed disarm canary" behavior-tests esc-disarm-unconfirmed-canary refused_disarm_is_retried
host_job host_canary_row "payload: refused write canary" behavior-tests payload-write-failure-ignored-canary refused_pump_off_keeps_on
host_job host_canary_row "payload: unconfirmed stop canary" behavior-tests payload-stop-unconfirmed-canary pump_stop_retries_on_hold
host_job host_canary_row "motor: refused setup canary" behavior-tests motor-init-ignores-setup-canary refused_channel_leaves_wheel_unwired
host_job host_canary_row "motor: refused pin canary" behavior-tests motor-write-failure-ignored-canary refused_direction_preserves_pins
host_job host_canary_row "ring-3 stop: unconfirmed canary" behavior-tests stop-unconfirmed-canary refused_zero_retries_then_latches
host_job host_canary_row "motor: unlanded stop half canary" syscall-tests drivetrain-unlanded-stop-canary refused_half_stop_is_fault
host_job host_canary_row "fence: breach stops providers canary" behavior-tests geofence-latch-only-canary a_breach_runs_the_providers_stops
host_job host_canary_row "estop: release race canary" behavior-tests estop-release-race-canary a_release_does_not_clear_a_latch_taken_after_it_was_checked
host_job host_canary_row "motor: stop under sticks canary" syscall-tests stop-under-sticks-landed-canary stop_under_sticks_unlanded
host_job host_canary_row "motor: stop over sticks canary" behavior-tests rc-stop-ignored-canary sticks_wait_for_neutral
host_job host_canary_row "estop: standing command canary" behavior-tests cleared-at-canary a_standing_command_from_before_the_clear_is_not_reapplied
host_job host_canary_row "estop: stack canary once canary" behavior-tests stack-latch-once-canary an_overwritten_stack_canary_latches_once_and_a_failsafe_record_latches
host_job host_canary_row "estop: unrecorded release canary" behavior-tests estop-unrecorded-canary a_release_build_with_no_recorder_refuses_and_keeps_the_latch
host_job host_canary_row "payload: stop under latch canary" behavior-tests payload-latch-blocks-safe-canary a_payload_command_toward_safe_runs_under_the_latch
host_job host_canary_row "esc: panic disarm enabled canary" behavior-tests esc-disarm-panic-enabled-canary panic_disarm_disables_outputs
# The key that releases the stop: every build takes the volume's unsigned one; it is taken and no record says so.
host_job host_canary_row "estop: unsigned key canary" behavior-tests operator-unsigned-key-canary release_build_never_asks_volume
host_job host_canary_row "estop: unsigned key record canary" behavior-tests operator-unsigned-key-silent-canary unsigned_key_leaves_a_record
# operator-volume-key-unbarred-canary: whoever spoils CAPS.SIG on the volume becomes the operator of a development build.
host_job host_canary_row "estop: spoiled topology key canary" behavior-tests operator-volume-key-unbarred-canary spoiled_topology_bars_volume_key
# The change of that key: a handover nobody signed; an old change played again; a new key in force without its record; a new key nobody showed to hold.
host_job host_canary_row "estop: unsigned key handover canary" behavior-tests operator-handover-unsigned-canary only_old_key_hands_over
host_job host_canary_row "estop: replayed key change canary" behavior-tests operator-handover-replay-canary older_change_is_a_replay
host_job host_canary_row "estop: unstored key change canary" behavior-tests operator-rotation-unstored-canary unstored_change_keeps_old_key
host_job host_canary_row "estop: unaccepted new key canary" behavior-tests operator-key-unaccepted-canary new_key_signs_too
host_job host_canary_row "estop: unsigned change number canary" behavior-tests operator-sequence-unsigned-canary unsigned_sequence_is_not_taken
} # gate rows

# gate-slot: host_cfg_row 140
gate_rows_esc_disarm_wheel_channel_canary() {
host_job host_canary_row "esc: disarm wheel channel canary" behavior-tests esc-disarm-wheel-canary a_disarm_leaves_a_wheels_pwm_channel_enabled
host_job host_canary_row "esc: refusal reported canary" behavior-tests esc-refusal-silent-canary a_refused_throttle_reports_the_refusal
host_job host_canary_row "estop: release stamp order canary" behavior-tests estop-stamp-after-canary a_release_is_stamped_before_the_latch_reads_clear
host_job host_canary_row "estop: raced release code canary" behavior-tests release-race-code-canary a_raced_release_has_its_own_latching_code
host_job host_canary_row "effect gate: unserved stop canary" actuation-tests unserved-safe-canary a_safe_payload_effect_runs_even_when_no_provider_serves_its_kind
# Effect leases (Kconfig EFFECT_LEASES, design: Documentation/design/effect-leases.md).
# lease-never-expires-canary: a lapsed lease is never fired.
host_job mutant_row "manager lost: give-up unheard canary" manager-lost-giveup-unheard
host_job mutant_row "manager lost: failed start unheard canary" manager-lost-start-unheard
host_job mutant_row "manager lost: nothing stopped canary" manager-lost-no-stop
host_job mutant_row "manager lost: uncounted boot taken as counted canary" manager-lost-count-assumed
host_job host_canary_row "manager lost: ignored canary" actuation-tests manager-lost-ignored-canary lost_manager_stops_actuators_first
host_job host_canary_row "effect lease: never expires canary" actuation-tests lease-never-expires-canary a_lease_lapses_one_tick_after_its_period
} # gate rows

# gate-slot: host_cfg_row 160
gate_rows_lease_off_row() {
# The build with EFFECT_LEASES off: the suite runs without the lease module (no
# lease test exists), and a row that names a lease key is refused, not ignored.
lease_off_row() { # <label>
    local label="$1" out out2
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/lease-off-actuation" \
        host_cargo out "${REPO_ROOT}/tests/host/actuation-tests" test --release --no-default-features
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/lease-off-topology" \
        host_cargo out2 "${REPO_ROOT}/tests/host/topology-tests" test --release --no-default-features --features dev-key \
        the_lease_keys_are_refused_when_leases_are_off
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed" \
       && ! echo "$out" | qgrep -q "lease_tests::" \
       && echo "$out2" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      the build with EFFECT_LEASES off is not the build without the lease code"
        echo "$out$out2" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job lease_off_row "effect lease: build with it off"
} # gate rows

# gate-slot: host_cfg_row 180
gate_rows_effect_gate_stop_fence_canary() {
host_job host_canary_row "effect gate: stop fence canary" actuation-tests effect-wmb-canary a_safe_op_runs_after_the_gate_fenced_its_record
host_job host_canary_row "esc: halt rule canary" behavior-tests esc-halt-canary a_halted_throttle_is_zero_and_the_envelope_caps_the_rest
host_job host_canary_row "esc: arm follows flight canary" behavior-tests esc-arm-unconditional-canary arm_under_latch_is_refused
host_job host_canary_row "esc: arm latch recheck canary" behavior-tests esc-arm-recheck-canary latch_during_arm_disarms
host_job host_canary_row "esc: arm order canary" behavior-tests esc-arm-order-canary mid_arm_tick_skips_failsafe
host_job host_canary_row "esc: record step canary" behavior-tests esc-record-canary a_move_past_the_record_step_is_recorded_and_a_flutter_is_not
} # gate rows

# gate-slot: host_cfg_row 200
gate_rows_engine_refusal_passes_as_a_class_canary() {
host_job host_canary_row "engine: refusal passes as a class canary" behavior-tests infer-refusal-canary a_refusal_is_never_a_class
host_job host_canary_row "engine: other model's reply canary" behavior-tests infer-model-canary a_reply_of_another_model_is_malformed
host_job host_canary_row "engine: a timeout passes canary" behavior-tests ml-timeout-canary a_reply_that_does_not_come_stops_the_robot
host_job host_canary_row "engine: unheld grant is off canary" behavior-tests ml-grant-canary a_grant_the_task_does_not_hold_is_not_off
host_job host_canary_row "engine: no distance, no stop canary" behavior-tests ml-unaskable-canary a_missing_distance_stops_the_robot
host_job host_canary_row "engine: stale range canary" behavior-tests range-stale-canary a_failed_range_read_is_no_reading
# L1 only limits, and a lost session arms each profile's own containment.
host_job host_canary_row "engine: L1 starts motion canary" behavior-tests l1-start-canary l1_never_starts_motion_from_standstill
host_job host_canary_row "engine: L1 raises a wheel canary" behavior-tests l1-raise-canary l1_never_exceeds_what_the_companion_asked
host_job host_canary_row "containment: drone cut canary" behavior-tests drone-cut-canary each_profile_arms_its_own_containment
host_job host_canary_row "containment: ground keeps driving canary" behavior-tests ground-drives-canary each_profile_arms_its_own_containment
host_job host_canary_row "containment: silent engine canary" behavior-tests link-silence-canary a_silent_engine_arms_containment
host_job host_canary_row "containment: drone handoff disarms canary" behavior-tests handoff-disarm-canary a_drones_lost_link_holds_then_lands_and_never_disarms
} # gate rows

# gate-slot: host_cfg_row 220
gate_rows_containment_any_beat_reconnects_canary() {
host_job host_canary_row "containment: any beat reconnects canary" behavior-tests reconnect-any-beat-canary only_a_new_session_is_a_reconnect
host_job host_canary_row "containment: mute companion canary" behavior-tests rx-silence-canary a_mute_companion_ends_the_session
host_job host_canary_row "containment: command seeds silence canary" behavior-tests link-silence-canary a_companion_command_seeds_the_silence_watch
} # gate rows

# gate-slot: host_cfg_row 840
gate_rows_frame_task_writes_canary() {
host_job mutant_row "frame: task writes canary" cam-ring-reader-writes-task
} # gate rows

# gate-slot: host_cfg_row 880
gate_rows_actuation_effect_permit_canary() {
host_job host_canary_row "actuation: effect permit canary" actuation-tests effect-permit-ignored-canary a_payload_permit_is_refused
} # gate rows

# gate-slot: host_cfg_row 930
gate_rows_telemetry_encoders_canary() {
host_job host_canary_row "telemetry: encoders canary" behavior-tests telemetry-ring-canary each_encoder_lands_its_fields_in_the_telemetry_ring
host_job host_canary_row "telemetry: flood canary" behavior-tests telemetry-ring-canary a_telemetry_flood_leaves_the_flight_recorders_ring_alone
} # gate rows

# gate-slot: pid_max_dt_row 260
gate_rows_sensor_robot_numbers_canary() {
host_job mutant_row "sensor: unticked wheels published canary" wheel-zero-published
host_job host_canary_row "sensor: robot numbers canary" behavior-tests robot-sensors-swap-canary the_robot_attaches_each_sensor_at_its_topology_number
} # gate rows

# gate-slot: pid_max_dt_row 300
gate_rows_extension_devices_phase_canary() {
host_job host_canary_row "extension: devices phase canary" actuation-tests devices-phase-canary each_boot_phase_runs_once_and_in_order
# The console hooks (ConfigChanged, SecurityReport, RecoveryCommand) are not
# walked: none runs and no extension command is found.
host_job host_canary_row "extension: console hooks canary" actuation-tests ext-console-hooks-canary mixed::check_console_hooks_run_at_their_event
} # gate rows

# gate-slot: pid_max_dt_row 410
gate_rows_estop_dead_uart_line_canary() {
host_job host_canary_row "estop: dead uart line canary" actuation-tests estop-line-dead-ready-canary \
    a_dead_uart_estop_line_latches_the_estop_and_an_absent_one_is_said
# The e-stop ingress's AZES parser (Kconfig ESTOP_INGRESS, estop_ingress.rs): the suite above runs it
# with the option (actuation-tests' default feature); this row runs the build without it, and each
# canary below puts one check back and must turn exactly its test red.
host_ingress_off_row() { # <label> <test fn> [features on]
    local label="$1" test="$2" feats="${3:-}" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/actuation-tests-ingress-off${feats:+-on}" \
        host_cargo out "${REPO_ROOT}/tests/host/actuation-tests" test --release --no-default-features \
        ${feats:+--features "$feats"} -- "$test"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      actuation-tests --no-default-features ${feats:+--features $feats}: $test did not pass alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job host_ingress_off_row "estop ingress: option off builds none of it" the_ingress_is_not_built_when_its_option_is_off
host_job host_canary_row "estop ingress: any tag canary" actuation-tests estop-ingress-no-mac-canary a_bad_tag_is_refused_and_a_stop_under_another_key_is_refused
host_job host_canary_row "estop ingress: stale arming canary" actuation-tests estop-ingress-no-arming-canary a_release_frame_with_a_stale_arming_gives_no_candidate
host_job host_canary_row "estop ingress: nonce floor canary" actuation-tests estop-ingress-nonce-floor-canary a_release_frame_at_or_below_the_nonce_floor_gives_no_candidate
host_job host_canary_row "estop ingress: replay canary" actuation-tests estop-ingress-replay-canary a_replayed_or_older_counter_is_refused
host_job host_canary_row "estop ingress: stale challenge canary" actuation-tests estop-ingress-stale-challenge-canary a_heartbeat_with_a_stale_challenge_is_refused_even_under_a_valid_tag
host_job host_canary_row "estop ingress: tag budget canary" actuation-tests estop-ingress-no-budget-canary a_flood_past_the_filters_costs_no_more_than_the_pass_budget
host_job host_canary_row "estop ingress: floor before tag canary" actuation-tests estop-ingress-floor-before-mac-canary a_frame_that_failed_its_tag_never_moves_the_counter_floor
host_job host_canary_row "estop ingress: other boot canary" actuation-tests estop-ingress-no-boot-canary a_frame_of_another_boot_is_refused_even_under_a_valid_tag
host_job host_canary_row "estop ingress: other device canary" actuation-tests estop-ingress-no-device-canary a_frame_for_another_device_is_refused_before_a_tag_is_computed
host_job host_canary_row "estop ingress: frame length canary" actuation-tests estop-ingress-length-canary a_truncated_or_extended_frame_is_refused_at_every_length
host_job host_canary_row "estop ingress: reserved field canary" actuation-tests estop-ingress-reserved-canary a_reserved_field_set_under_a_valid_tag_is_refused
host_job host_canary_row "estop ingress: dead-man off canary" actuation-tests estop-deadman-off-canary the_deadman_arms_on_a_heartbeat_and_fires_once_on_silence
host_job host_canary_row "estop ingress: release gap canary" actuation-tests estop-ingress-release-gap-canary a_second_release_verification_inside_the_gap_is_refused
host_job host_canary_row "estop ingress: status challenge canary" actuation-tests estop-status-challenge-canary a_heartbeat_formed_from_the_status_frame_is_taken
host_job host_canary_row "estop ingress: line resync canary" actuation-tests estop-line-skip-whole-canary a_frame_after_a_forged_one_that_holds_its_start_is_still_found
host_job host_canary_row "estop ingress: stop first canary" actuation-tests estop-ingress-arrival-order-canary a_stop_is_handed_out_first_and_kept_by_a_full_inbox
# Kconfig ESTOP_INGRESS_RELEASE: the suite above runs the release over AZES (its default
# feature); the row below runs the build with the ingress and without the release.
host_job host_ingress_off_row "estop ingress: release off refuses and records" \
    a_release_over_azes_is_refused_and_recorded_when_its_option_is_off estop-ingress
host_job host_canary_row "estop ingress: release off canary" actuation-tests estop-ingress,estop-ingress-release-off-canary \
    a_release_over_azes_is_refused_and_recorded_when_its_option_is_off --no-default-features
host_job host_group_row "estop ingress: release over AZES" actuation-tests release_over_azes
host_job host_canary_row "estop ingress: unwarranted release canary" actuation-tests estop-release-unwarranted-canary \
    a_release_whose_warrant_does_not_verify_is_denied_and_the_latch_holds
host_job host_canary_row "estop ingress: release after another source canary" actuation-tests estop-ingress-no-arming-canary \
    a_release_for_an_arming_another_source_moved_on_is_refused_before_its_warrant_is_checked
host_job host_canary_row "estop ingress: release refusals metered canary" actuation-tests estop-ingress-release-metered-canary \
    every_refusal_of_a_verified_release_frame_is_a_record
host_job host_canary_row "estop ingress: release displaced canary" actuation-tests estop-ingress-release-displaced-canary \
    the_verified_senders_release_is_not_displaced_by_its_next_heartbeat
host_job host_canary_row "estop ingress: push filter canary" actuation-tests estop-ingress-no-push-filter-canary a_stop_behind_a_flood_at_line_rate_latches_in_one_pass
host_job host_canary_row "estop ingress: station slot canary" actuation-tests estop-ingress-no-peer-slot-canary the_stations_stop_latches_behind_a_flood_that_passes_the_checks_before_the_tag
host_job host_canary_row "estop ingress: one lane canary" actuation-tests estop-ingress-one-lane-canary a_flood_on_udp_takes_no_slot_of_ethernet
host_job host_canary_row "estop ingress: two silences canary" actuation-tests link-silence-canary the_companions_silence_and_the_operators_each_fire_on_their_own
host_job host_canary_row "estop ingress: lost first record canary" actuation-tests estop-ingress-record-cap-canary every_codes_first_record_is_written_however_many_codes_one_pass_refuses
host_job host_canary_row "estop: stop on a held latch canary" actuation-tests estop-restop-no-bump-canary a_stop_on_a_held_latch_arms_it_again_and_records_its_source
host_job host_canary_row "estop: held condition per pass canary" actuation-tests estop-held-per-tick-canary a_condition_held_for_100_passes_arms_the_latch_once_per_assertion
host_job host_canary_row "estop: release past a held source canary" actuation-tests estop-release-past-held-canary a_release_while_a_held_source_asserts_arms_the_latch_again
host_job host_canary_row "estop: dead source canary" actuation-tests estop-dead-source-any-canary \
    a_warrant_naming_a_held_source_no_longer_evaluated_releases_past_it
host_job host_canary_row "estop: kill switch held canary" actuation-tests estop-kill-switch-not-held-canary \
    a_release_while_the_gpio_kill_switch_is_pressed_arms_the_latch_again
host_job host_canary_row "fence: held breach per tick canary" behavior-tests estop-held-per-tick-canary a_breach_held_for_100_ticks_arms_a_held_latch_once
host_job host_canary_row "fence: stale fix ends a breach canary" behavior-tests geofence-any-fix-canary \
    a_held_breach_ends_only_on_a_good_fresh_fix_of_a_trusted_source
host_job host_canary_row "trap: fatal stop order canary" actuation-tests fatal-stop-order-canary the_fatal_stop_sets_the_flag_then_runs_the_panic_stops
host_job host_canary_row "effect gate: op before record canary" actuation-tests effect-issue-before-commit-canary the_op_runs_only_after_its_record_is_committed
host_job host_canary_row "effect gate: device barrier canary" actuation-tests effect-wmb-canary a_reversible_op_runs_after_the_gate_fenced_its_record
host_job host_canary_row "effect gate: power cut canary" actuation-tests effect-issue-before-commit-canary a_power_cut_never_leaves_an_effect_without_its_record
# Kconfig EFFECT_IRREVERSIBLE_DURABLE: an unlink, a truncate and the OTA switch have a
# durable record before they run. Each behaviour with the option on (the feature) and
# off (the default build), and one canary per behaviour.
host_job host_feature_row "image: foreign refusal count" actuation-tests "" exec_loop_coalesces_by_digest
host_job host_feature_row "image: refusal without a recorder" actuation-tests "" inactive_recorder_owes_no_refusal
host_job host_feature_row "irreversible: classes (option on)" actuation-tests effect-irreversible-durable every_delete_op_and_the_ota_switch_are_irreversible_and_nothing_else_is
host_job host_feature_row "irreversible: durable on a full row (option on)" actuation-tests effect-irreversible-durable an_irreversible_record_is_durable_when_the_op_runs_on_a_full_row
host_job host_feature_row "irreversible: power cut after the op (option on)" actuation-tests effect-irreversible-durable a_power_cut_after_the_op_keeps_an_irreversible_record
host_job host_feature_row "irreversible: no durable record, no op (option on)" actuation-tests effect-irreversible-durable an_irreversible_op_does_not_run_when_its_record_cannot_be_made_durable
host_job host_feature_row "irreversible: replace and snapshot drop need a durable record (option on)" actuation-tests effect-irreversible-durable a_replace_and_a_snapshot_drop_do_not_run_when_their_record_cannot_be_made_durable
host_job host_feature_row "irreversible: full queue drained (option on)" actuation-tests effect-irreversible-durable a_full_queue_is_drained_by_an_irreversible_caller_before_it_is_refused
host_job host_feature_row "irreversible: contained row (option on)" actuation-tests effect-irreversible-durable a_contained_row_refuses_an_irreversible_effect_with_no_record
host_job host_feature_row "irreversible: dry run route (option on)" actuation-tests effect-irreversible-durable a_dry_run_names_the_durable_route
host_job host_feature_row "irreversible: classes (option off)" actuation-tests "" with_the_option_off_nothing_is_irreversible
host_job host_feature_row "irreversible: full row records nothing (option off)" actuation-tests "" with_the_option_off_an_unlink_on_a_full_row_leaves_no_record
host_job host_feature_row "irreversible: reversible record in RAM" actuation-tests "" a_reversible_record_is_in_ram_when_its_op_runs
host_job host_canary_row "irreversible: record not waited for canary" actuation-tests effect-irreversible-durable,irreversible-no-wait-canary a_power_cut_after_the_op_keeps_an_irreversible_record
host_job host_canary_row "irreversible: full row skips the record canary" actuation-tests effect-irreversible-durable,irreversible-full-row-canary an_irreversible_record_is_durable_when_the_op_runs_on_a_full_row
host_job host_canary_row "irreversible: op runs without a durable record canary" actuation-tests effect-irreversible-durable,irreversible-ignores-failure-canary an_irreversible_op_does_not_run_when_its_record_cannot_be_made_durable
host_job host_canary_row "irreversible: replace and snapshot drop run without a durable record canary" actuation-tests effect-irreversible-durable,irreversible-ignores-failure-canary a_replace_and_a_snapshot_drop_do_not_run_when_their_record_cannot_be_made_durable
host_job host_canary_row "irreversible: option off still irreversible canary" actuation-tests irreversible-off-canary with_the_option_off_nothing_is_irreversible
host_job host_canary_row "irreversible: option off records a full row canary" actuation-tests irreversible-off-canary with_the_option_off_an_unlink_on_a_full_row_leaves_no_record
# With no recorder (no log medium) an irreversible effect is refused, a reversible
# one still runs; with the option off an unlink still runs.
host_job host_feature_row "irreversible: no recorder refuses (option on)" actuation-tests effect-irreversible-durable no_recorder_refuses_an_unlink
host_job host_feature_row "irreversible: no recorder runs (option off)" actuation-tests "" no_recorder_still_runs_unlinks
host_job host_canary_row "irreversible: no recorder runs canary" actuation-tests effect-irreversible-durable,irreversible-inactive-canary no_recorder_refuses_an_unlink
host_job host_canary_row "irreversible: no recorder, option off canary" actuation-tests irreversible-off-canary no_recorder_still_runs_unlinks
# The boot reads the pstore region after the flight recorder starts: a
# CRASH.LOG rotation is an irreversible effect, refused with no recorder.
host_job host_feature_row "pstore: recovery after the recorder" actuation-tests "" pstore_recovery_follows_the_recorder
# The RC override takes its record at its ingress, on the stop's admission:
# recorded when there is room, never refused, never a flush.
host_job host_feature_row "rc override: recorded past the effect limit" actuation-tests "" override_recorded_past_effect_limit
host_job host_feature_row "rc override: lost past the stop limit" actuation-tests "" override_lost_past_stop_limit
host_job host_feature_row "rc override: no recorder" actuation-tests "" no_recorder_leaves_override_unrecorded
host_job host_feature_row "rc override: recorded at its ingress" actuation-tests "" rc_override_records_at_ingress
host_job host_canary_row "rc override: refusable record canary" actuation-tests unrefused-refusable-canary override_recorded_past_effect_limit
# An effect whose data an agent touched is recorded or refused on a `full` row,
# with the option on and off.
host_job host_feature_row "effect gate: agent never bare (option off)" actuation-tests "" agent_effects_are_never_bare
host_job host_feature_row "effect gate: agent never bare (option on)" actuation-tests effect-irreversible-durable agent_effects_are_never_bare
host_job host_feature_row "effect gate: agent full queue refused" actuation-tests "" full_queue_refuses_agent_egress
host_job host_canary_row "effect gate: agent bare canary" actuation-tests agent-bare-canary agent_effects_are_never_bare
host_job host_canary_row "effect gate: agent full queue canary" actuation-tests agent-bare-canary full_queue_refuses_agent_egress
host_job host_canary_row "envelope: delete row canary" actuation-tests envelope-row-canary a_contained_delete_row_refuses_every_delete_with_a_receipt
host_job host_canary_row "envelope: egress row canary" actuation-tests envelope-row-canary an_egress_row_holds_a_domain_to_the_classes_its_level_reaches
# The config, ota and rt_time kinds of the same gate (Documentation/effects.md,
# "Configuration, update and real-time-time envelopes"): the row canary ignores
# the Domain's rows, the apply canary makes the updater skip its question
# (`Store::may_apply`), and the named test, alone, must go red. The QEMU rows
# (a Domain held from `config set`, from `ota switch`, from a reservation) wait
# for the testing week.
host_job host_canary_row "envelope: config row canary" actuation-tests envelope-row-canary a_contained_config_row_refuses_every_key_with_a_receipt
host_job host_canary_row "envelope: companion key canary" actuation-tests config-companion-tune-canary the_companion_address_is_an_open_config_key
host_job host_canary_row "envelope: ota row canary" actuation-tests envelope-row-canary an_ota_row_stops_a_domain_at_the_step_its_level_reaches
host_job host_canary_row "envelope: rt_time row canary" actuation-tests envelope-row-canary an_rt_time_row_caps_what_one_reservation_may_take
# A task that has ended has no envelope for any kind (standing.rs, effect_gate.rs `Why::Ended`).
host_job mutant_row "envelope: ended task unlimited canary" ended-task-unlimited
host_job mutant_row "envelope: reissued slot unlimited canary" reissued-slot-unlimited
host_job mutant_row "envelope: exiting task unlimited canary" exiting-task-unlimited
host_job mutant_row "envelope: thread outlives its row canary" thread-outlives-row
host_job mutant_row "envelope: kernel work refused canary" kernel-work-refused
host_job mutant_row "envelope: own exit refused canary" own-exit-refused
host_job mutant_row "envelope: ended task keeps a clearance canary" ended-level-full
host_job mutant_row "envelope: ended task drives canary" ended-kind-row-only
# R6: the dry run and the speculative chain (crates/core/actuation effect_spec.rs;
# the Motor ops in crates/core/devhost/src/motor_host.rs). Each canary puts one
# bug back and the named test must be the one that goes red.
host_job host_canary_row "speculative: dry run skips admission canary" actuation-tests dry-run-skips-judge-canary a_dry_run_gives_the_receipt_the_real_call_gets_and_changes_nothing
host_job host_canary_row "speculative: dry run queues a record canary" actuation-tests dry-run-records-canary a_hundred_held_effects_leave_nothing_until_commit_then_issue_in_order
host_job host_canary_row "speculative: commit trusts the hold canary" actuation-tests spec-commit-trusts-hold-canary a_tightened_envelope_or_a_latched_stop_refuses_a_held_effect_at_commit
host_job host_canary_row "speculative: a stop is held canary" actuation-tests spec-hold-safe-canary a_stop_is_never_held_and_is_always_admitted
host_job host_canary_row "speculative: chain limit canary" actuation-tests spec-limit-canary the_limit_refuses_the_next_hold_and_keeps_the_chain
host_job host_canary_row "speculative: deadline abort canary" actuation-tests spec-no-abort-canary a_chain_past_its_deadline_is_dropped_with_a_record
host_job host_canary_row "speculative: late hold lost canary" actuation-tests spec-commit-drops-late-canary a_denied_step_has_a_receipt_and_a_hold_during_a_commit_is_not_lost
} # gate rows

# gate-slot: pid_max_dt_row 430
gate_rows_freshness_age_bound_canary() {
# Freshness at actuation (Documentation/design/actuation-freshness.md, Kconfig
# EFFECT_FRESHNESS): the check, the kernel's stamp on a published sample and the
# device row's bound. Each canary breaks one behaviour; the named test, alone,
# must go red. The build with the option off is the plain topology-tests row
# and the `off accepts` canary below: a bound the build does not hold is refused.
host_job host_canary_row "freshness: age bound canary" actuation-tests freshness-age-canary a_sample_older_than_the_bound_is_stale_and_one_exactly_at_it_is_not
host_job host_canary_row "freshness: refusal age canary" actuation-tests freshness-age-canary a_non_safe_effect_citing_a_stale_sample_is_refused_with_its_age
host_job host_canary_row "freshness: generation canary" actuation-tests freshness-gen-canary a_sample_of_an_older_generation_is_refused_however_young
host_job host_canary_row "freshness: reset sensor canary" actuation-tests freshness-gen-canary a_non_safe_effect_citing_a_reset_sensor_is_refused
} # gate rows

# gate-slot: pid_max_dt_row 480
gate_rows_logger_replay_snapshot_canary() {
# The flight recorder's boot replay is bounded by the newest file, not the
# history: a file opens with the latch, nonce floor and key pin as of its open,
# the walk ends there, and once the names have wrapped the newest file is found
# by the serial in its header. Each canary breaks one of the three; the named
# test, alone, must go red.
host_job host_canary_row "logger: replay snapshot canary" behavior-tests replay-snapshot-canary a_long_history_costs_one_file_and_a_few_lookups
host_job host_canary_row "logger: rotation latch canary" behavior-tests rotate-latch-canary a_rotation_carries_the_latch_and_the_nonce_into_the_new_file
host_job host_canary_row "logger: wrap tail canary" behavior-tests wrap-tail-canary after_the_wrap_the_newest_file_is_found_by_its_serial
# The flight recorder's durable records sit in one queue per CPU
# (crates/core/actuation/src/logger.rs): the flusher writes them in push
# order and waits for a number in flight, a full queue refuses rather than
# drops, a busy writer handle is waited for, a safety record or a stop spills
# to another queue, a push at the watermark wakes the flusher, a batch leaves
# RAM only once an fsync of a file that holds it succeeded (a rotation's
# included), a real-time caller does no block I/O, and the reserve keeps the
# latch's slots. Each canary breaks one; the named test, alone,
# must go red.
host_job host_canary_row "logger: merge order canary" behavior-tests durable-merge-canary records_of_every_cpu_reach_the_medium_in_push_order
host_job host_canary_row "logger: latch restart canary" behavior-tests durable-merge-canary a_latch_after_a_release_on_another_cpu_survives_the_restart
host_job host_canary_row "logger: full queue canary" actuation-tests durable-full-canary a_full_queue_refuses_its_cpus_effect_while_another_cpus_admits
host_job host_canary_row "logger: full queue count canary" behavior-tests durable-full-canary a_full_queue_refuses_the_newest_record_counted_and_keeps_the_rest
host_job host_canary_row "logger: staged batch canary" actuation-tests durable-staging-canary a_cut_flush_keeps_its_records_for_the_next_pass
host_job host_canary_row "logger: rt caller canary" behavior-tests rt-flush-canary an_rt_durable_record_is_written_by_the_flusher_not_the_caller
host_job host_canary_row "logger: reserve canary" actuation-tests ring-reserve-canary the_estop_is_recorded_when_the_ring_is_at_its_limit_and_no_effect_is_evicted
host_job host_canary_row "logger: busy handle canary" behavior-tests durable-busy-canary a_busy_writer_handle_is_waited_for_not_called_full
host_job host_canary_row "logger: rotation sync canary" behavior-tests durable-rotate-sync-canary a_rotation_whose_old_file_did_not_sync_keeps_its_records
host_job host_canary_row "logger: gap wait canary" behavior-tests durable-gap-skip-canary the_flusher_waits_for_a_number_in_flight
host_job host_canary_row "logger: spill canary" actuation-tests durable-spill-canary a_full_queue_hands_a_stop_and_a_latch_to_another_queue_in_order
host_job host_canary_row "logger: watermark wake canary" actuation-tests durable-nowake-canary a_push_that_reaches_the_watermark_asks_for_a_flush
host_job host_canary_row "logger: carried latch canary" behavior-tests durable-resnap-canary a_release_carried_across_a_rotation_does_not_outlive_a_later_latch
host_job host_canary_row "logger: rotation trust canary" behavior-tests durable-rotate-trust-canary a_rotation_does_not_trust_its_fsync_after_the_batchs_own_failed
host_job host_canary_row "logger: stall cap canary" behavior-tests durable-stall-cap-canary a_stepped_over_number_holds_the_durable_mark
host_job host_canary_row "logger: full mask canary" behavior-tests durable-full-mask-canary a_queue_seen_full_is_not_waited_for
host_job host_canary_row "logger: own queue canary" behavior-tests durable-full-mask-canary an_effect_whose_queue_has_room_waits_for_it
host_job host_canary_row "logger: ended file canary" actuation-tests log-gone-stays-canary an_ended_file_rotates
host_job mutant_row "logger: ended write stays canary" log-gone-no-rotate
host_job mutant_row "logger: ended sync stays canary" log-gone-sync-no-rotate
host_job mutant_row "logger: rotation drops the record canary" log-gone-no-retry
host_job mutant_row "logger: rotation unrecorded canary" log-gone-no-record
host_job mutant_row "logger: rotation names no file canary" log-gone-wrong-serial
host_job host_canary_row "logger: recorder names canary" actuation-tests recorder-names-open-canary a_recorder_name_is_refused
host_job mutant_row "logger: refusal unrecorded canary" names-refusal-silent
host_job mutant_row "logger: refusal flood canary" names-refusal-every
host_job mutant_row "logger: name gate unset canary" names-gate-not-installed
host_job mutant_row "logger: boot listing error canary" boot-list-error-ignored
host_job mutant_row "logger: boot list by lowest canary" boot-list-lowest
host_job mutant_row "logger: boot walk hole canary" boot-walk-no-hole
host_job mutant_row "logger: wrapped hole canary" boot-wrap-hole-unchecked
host_job mutant_row "logger: torn retry canary" log-gone-retry-tears
host_job mutant_row "logger: rotations unbounded canary" log-rotations-unbounded
host_job mutant_row "logger: open serial burned canary" log-open-serial-burned
host_job mutant_row "logger: open failure unrecorded canary" log-open-fail-silent
host_job mutant_row "logger: open no back-off canary" log-open-no-backoff
host_job mutant_row "logger: header leaks handle canary" log-header-leaks-handle
host_job mutant_row "logger: wrap notice repeats canary" log-wrap-notice-repeats
host_job mutant_row "logger: state oldest copy canary" boot-state-oldest
host_job mutant_row "logger: state ignored canary" boot-state-ignored
host_job mutant_row "logger: state torn serial canary" boot-state-torn-serial
host_job mutant_row "logger: state read error canary" boot-state-read-error-ok
host_job mutant_row "logger: state no retry canary" boot-state-no-retry
host_job mutant_row "logger: lost state released canary" boot-state-lost-released
host_job mutant_row "logger: empty copy torn canary" boot-state-empty-torn
host_job mutant_row "logger: walk lap jump canary" boot-walk-lap-jump
host_job mutant_row "logger: state latch kept canary" stop-state-latch-kept
host_job mutant_row "logger: state never written canary" stop-state-never
host_job mutant_row "logger: state error lost canary" stop-state-error-lost
host_job mutant_row "logger: state needs file canary" stop-state-needs-file
host_job mutant_row "logger: state pin after canary" stop-state-pin-after
host_job mutant_row "logger: state pin number lost canary" stop-state-pin-sequence-lost
host_job mutant_row "logger: state pin kept canary" stop-state-pin-kept
host_job mutant_row "logger: state one copy canary" stop-state-one-copy
host_job mutant_row "logger: state carry only canary" stop-state-carry-only
host_job mutant_row "logger: state seq restarts canary" stop-state-seq-restarts
host_job mutant_row "logger: state shutdown canary" stop-state-shutdown-writes
host_job mutant_row "logger: state crc canary" stop-state-crc-unchecked
host_job mutant_row "logger: state names ungated canary" names-state-ungated
host_job mutant_row "stop-state: pending early canary" stop-state-pending-early
host_job mutant_row "names-state: kernel write cuts canary" names-state-truncated
} # gate rows

# gate-slot: usb_limits_row 110
gate_rows_effect_chain_deadline_canary() {
host_job host_canary_row "effect: chain deadline canary" actuation-tests chain-deadline-canary \
    an_effect_that_no_longer_fits_the_chains_deadline_is_refused_with_a_receipt
} # gate rows

# gate-slot: suspend_host_row 40
gate_rows_subdir_host_row() {
# Each row has its own config file and target dir: the rows run in parallel.
subdir_host_row() { # <label> <y|n> <test filter>
    local label="$1" out cfg="$AZOS_OUT/build/subdir-host-row-$2.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    subdir_host_cfg "$cfg" "$2" || { bad; echo "      $cfg lost FS_SUBDIR_CAPS=$2"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-subdir-$2" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- "$3"
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
subdir_host_canary_row() { # <label> <y|n> <feature> <test fn>
    local cfg="$AZOS_OUT/build/subdir-host-$2-$3.config"
    ci_tier_skips "$1" && return 0
    subdir_host_cfg "$cfg" "$2" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost FS_SUBDIR_CAPS=$2"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$3" "$4"
}
host_job subdir_host_row "fs: subdirectory handles, option on" y subdir_caps
host_job subdir_host_row "fs: subdirectory handles, option off" n subdir_caps
host_job subdir_host_canary_row "fs: subdirectory call without the option canary" n subdir-option-ignored-canary subdir_needs_the_option
host_job subdir_host_canary_row "fs: subdirectory self name canary" y subdir-self-canary names_stay_strictly_beneath
host_job subdir_host_canary_row "fs: subdirectory name joined naively canary" y subdir-naive-join-canary names_stay_strictly_beneath
host_job subdir_host_canary_row "fs: subdirectory rights kept canary" y subdir-rights-kept-canary rights_never_widen
host_job subdir_host_canary_row "fs: subdirectory warrant root canary" y subtree-root-warrant-canary minted_follows_parent_revocation
host_job subdir_host_canary_row "fs: minted tree under /fat/PKG canary" y minted-pkg-write-canary minted_never_writes_installer
host_job subdir_host_canary_row "fs: seeded directory lent canary" y lend-seeded-dir-canary granted_dir_is_not_lent
host_job subdir_host_canary_row "fs: root minted to change canary" y root-mint-write-canary root_is_lent_once_to_look
host_job subdir_host_canary_row "fs: minted root mints the root canary" y root-mint-minted-canary root_is_lent_once_to_look
host_job subdir_host_canary_row "fs: root lent on canary" y root-lent-on-canary root_is_lent_once_to_look
host_job subdir_host_canary_row "fs: subdirectory asked beneath the root canary" y beneath-root-canary subdir_mints_and_opens_beneath
host_job subdir_host_canary_row "fs: minted tree never freed canary" y minted-tree-never-freed-canary last_close_frees_the_slot
host_job subdir_host_canary_row "fs: minted tree kept at exit canary" y minted-exit-kept-canary exit_frees_minted_trees
host_job subdir_host_canary_row "fs: minted trees past the share canary" y mint-share-ignored-canary one_domain_stops_at_share
host_job subdir_host_canary_row "fs: folder left at its name canary" y folder-stays-at-name-canary handle_follows_its_folder
host_job subdir_host_canary_row "fs: directory lent to any row canary" y lend-without-row-optin-canary lent_only_to_declaring_row
} # gate rows

# gate-slot: thp_host_row 10
gate_rows_thp_host_row() {
thp_host_row() { # <label>
    local out cfg="$AZOS_OUT/build/thp-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    thp_host_cfg "$cfg" || { bad; echo "      $cfg lost MM_THP_RESV"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-thp" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- thp_vmm
    if [ -n "$(host_skips "$out")" ]; then
        bad; echo "      MM_THP_RESV is set, yet tests returned early:"; host_skips "$out" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: thp_host_row 30
gate_rows_thp_host_suite_reservations_on() {
host_job thp_host_row "thp: host suite, reservations on"
host_job thp_host_canary_row "thp: ranged flush before a table free canary" promote-ranged-flush-canary a_promotion_flushes_the_whole_space_before_its_table_goes
} # gate rows

# gate-slot: zpool_host_row 10
gate_rows_zpool_host_row() {
zpool_host_row() { # <label> <test fn>...
    local out cfg="$AZOS_OUT/build/zpool-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    shift
    zpool_host_cfg "$cfg" || { bad; echo "      $cfg lost MM_RECLAIM_COMPRESS"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-zpool" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- "$@"
    if [ -n "$(host_skips "$out")" ]; then
        bad; echo "      MM_RECLAIM_COMPRESS is set, yet tests returned early:"; host_skips "$out" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. $# passed; 0 failed"; then ok
    else
        bad; echo "      syscall-tests (MM_RECLAIM_COMPRESS=y): not exactly these passed: $*"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: hv_host_row 10
gate_rows_hv_host_row() {
hv_host_row() { # <label> <test fn>
    local out cfg="$AZOS_OUT/build/hv-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    hv_host_cfg "$cfg" || { bad; echo "      $cfg lost MM_REGIONS_PER_SPACE=140"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-hv" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- "$2"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      syscall-tests (hv-host): $2 did not pass alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: hv_host_row 30
gate_rows_shm_monitor_worst_case_hv_host() {
host_job hv_host_row "shm: monitor worst case, hv-host" a_space_maps_as_many_objects_as_it_has_records_and_ends_without_freeing_them
} # gate rows

# gate-slot: hv_host_row 50
gate_rows_mmap_many_records_hv_host() {
host_job hv_host_row "mmap: many records, hv-host" a_munmap_over_more_records_than_one_pass_cuts_takes_them_all
} # gate rows

# gate-slot: hv_host_row 70
gate_rows_aspace_late_store_pool_on() {
host_job zpool_host_row "aspace: late store, pool on" a_store_that_outlives_its_space_leaves_the_next_space_page_alone
} # gate rows

# gate-slot: domain_host_row 20
gate_rows_domain_cap_child_handle_no_linux_personality() {
# DOMAIN_CHILD_CAP is for a caller that hosts a foreign program: a build with neither personality option refuses the op.
host_job host_generic_row "domain cap: child handle, no Linux personality" without_the_personality_a_domain_handle_comes_only_from_a_spawn virtio-snd,board-io
} # gate rows

# gate-slot: domain_host_row 40
gate_rows_domain_cap_child_handle_foreign_entry() {
host_job host_generic_row "domain cap: child handle, foreign entry" a_foreign_runtime_thread_is_given_its_childs_handle \
    virtio-snd,personality-linux,board-io,personality-foreign
host_job host_generic_row "domain cap: child handle, foreign entry, no Linux personality" a_foreign_runtime_thread_is_given_its_childs_handle \
    virtio-snd,board-io,personality-foreign
} # gate rows

# gate-slot: domain_host_row 190
gate_rows_anon_restore_from_the_slot_pool_on() {
host_job zpool_host_row "anon: restore from the slot, pool on" a_compressed_page_comes_back_from_its_slot
} # gate rows

# gate-slot: domain_host_row 230
gate_rows_anon_fork_hold_no_restore_pool_on() {
host_job zpool_host_row "anon: fork hold, no restore, pool on" a_page_compressed_at_the_fork_is_the_childs_though_a_sibling_restores_it
} # gate rows

# gate-slot: domain_host_row 250
gate_rows_anon_fork_hold_restore_begun_before() {
# A restore already supplying when the fork's hold began is refused at its
# install and waits (pager::fault_once). fork-install-recheck-canary: it
# installs during the hold and the child reads zeros.
host_job zpool_host_row "anon: fork hold, restore begun before" a_restore_begun_before_the_fork_does_not_install_during_it
} # gate rows

# gate-slot: domain_host_row 320
gate_rows_brk_heap_page_restored_pool_on() {
# The program break is an anonymous mapping (sys_brk over pager::reserve): a
# heap page the reclaimer stores comes back through its slot.
# mm-pte-truth-canary: the leaf is believed and the page comes back as zeros.
host_job zpool_host_row "brk: heap page restored, pool on" a_heap_page_the_reclaimer_stores_comes_back_through_its_slot
} # gate rows

# gate-slot: domain_host_row 350
gate_rows_swap_pi_step_on_a_page_out() {
host_job zpool_host_row "swap: PI step on a page out" a_pi_step_on_a_page_that_is_out_settles_by_faulting_it_in
} # gate rows

# gate-slot: domain_host_row 370
gate_rows_swap_shared_page_every_mapper() {
host_job zpool_host_row "swap: shared page, every mapper" a_shared_page_leaves_every_mapper_and_comes_back_for_either
} # gate rows

# gate-slot: domain_host_row 400
gate_rows_swap_take_shoots_after_the_table() {
# The take clears a page's leaves under the object table and shoots them down
# after it (take-shootdown-under-table-canary: in it).
host_job zpool_host_row "swap: take shoots after the table" a_take_shoots_its_page_down_after_the_table
} # gate rows

# gate-slot: domain_host_row 420
gate_rows_swap_take_splits_a_run_after_the_table() {
# A run member's take splits the run and shoots it down after the table, except
# with break-before-make (contig-split-shoots-at-once-canary: at once, in the
# hold); a leaf the clear may not touch keeps the frame with the object
# (take-refused-leaf-ignored-canary); a space that ended in the gap is not shot
# down (take-dead-space-shot-canary).
host_job zpool_host_row "swap: take splits a run after the table" run_member_take_splits_run
} # gate rows

# gate-slot: domain_host_row 440
gate_rows_swap_take_refuses_a_foreign_leaf() {
host_job zpool_host_row "swap: take refuses a foreign leaf" a_take_over_a_leaf_it_may_not_clear_leaves_the_frame_with_the_object
} # gate rows

# gate-slot: domain_host_row 460
gate_rows_swap_take_skips_an_ended_space() {
host_job zpool_host_row "swap: take skips an ended space" a_take_skips_the_shootdown_of_a_space_that_ended
} # gate rows

# gate-slot: domain_host_row 480
gate_rows_swap_opt_in_only() {
host_job zpool_host_row "swap: opt-in only" an_object_that_did_not_opt_in_is_not_offered_or_taken
} # gate rows

# gate-slot: domain_host_row 500
gate_rows_swap_pinned_mapper_keeps_the_object() {
host_job zpool_host_row "swap: pinned mapper keeps the object" an_object_a_pinned_process_maps_is_not_taken_whoever_owns_it
} # gate rows

# gate-slot: domain_host_row 520
gate_rows_swap_ended_object_pool_and_charge() {
host_job zpool_host_row "swap: ended object, pool and charge" an_ended_object_drops_its_pool_copies_and_discharges_only_what_was_resident
} # gate rows

# gate-slot: domain_host_row 540
gate_rows_swap_futex_word_of_a_page_out() {
host_job zpool_host_row "swap: futex word of a page out" the_futex_word_of_a_page_that_is_out_keeps_its_key_and_settles
} # gate rows

# gate-slot: domain_host_row 560
gate_rows_swap_move_and_clone_with_a_page_out() {
host_job zpool_host_row "swap: MOVE and clone with a page out" an_object_with_a_page_out_is_not_moved_or_cloned
} # gate rows

# gate-slot: domain_host_row 580
gate_rows_swap_map_with_a_page_out() {
host_job zpool_host_row "swap: map with a page out" a_map_over_a_page_that_is_out_leaves_it_to_the_fault
} # gate rows

# gate-slot: domain_host_row 600
gate_rows_swap_fork_with_a_page_out() {
host_job zpool_host_row "swap: fork with a page out" a_fork_inherits_a_mapping_whose_page_is_out
} # gate rows

# gate-slot: domain_host_row 620
gate_rows_age_slots_name_the_resident_pages() {
host_job zpool_host_row "age: slots name the resident pages" aging_tracks_the_pages_the_slots_name_resident
} # gate rows

# gate-slot: domain_host_row 640
gate_rows_swap_rt_thread_in_a_plain_group() {
# A real-time thread anywhere in a Domain pins what the Domain holds
# (memobj-pin-not-asked-canary: no Domain is asked); a storm that leaves
# a pinned mapper's object alone records it once per object
# (swap-skip-unrecorded-canary: no record; swap-skip-every-page-canary: one per
# page); a swappable object is refused as a kernel ring and the refusal is
# recorded (swappable-ring-allowed-canary); a memory kill is a decision record
# (decisions-tests, mem-kill-unrecorded-canary).
host_job zpool_host_row "swap: RT thread in a plain group" a_real_time_thread_in_a_plain_group_pins_the_groups_mappings
} # gate rows

# gate-slot: domain_host_row 660
gate_rows_swap_pinned_skip_recorded() {
host_job zpool_host_row "swap: pinned skip recorded" a_skipped_pinned_object_is_recorded_once_per_storm
} # gate rows

# gate-slot: domain_host_row 690
gate_rows_decisions_sink_drop_silent_canary() {
host_job host_canary_row "decisions: sink drop silent canary" actuation-tests decision-sink-drop-silent \
    a_refusal_the_recorder_cannot_take_is_counted_and_reported
host_job host_canary_row "decisions: safety receipt reserve canary" actuation-tests decision-refusal-ordinary-canary \
    a_safety_refusal_uses_the_reserve_with_the_queue_at_its_limit
host_job host_canary_row "decisions: refusal flood stop band canary" actuation-tests refusal-shares-stop-band-canary \
    a_refusal_flood_does_not_cost_a_stop_its_record
host_job host_canary_row "decisions: failed report accounting canary" actuation-tests decision-report-loss-miscount-canary \
    a_failed_report_is_neither_recounted_nor_lost
host_job host_canary_row "estop: refused clears are records canary" actuation-tests estop-refusal-metered-canary \
    every_refused_clear_is_a_decision_record
} # gate rows

# gate-slot: domain_host_row 840
gate_rows_swap_fork_keeps_shared_leaf_tables() {
# Review fixes: a fork keeps a shared mapping's blank leaf table (fork-prunes-shared-canary);
# a protect between a fault's look and its install leaves no writable leaf
# (swap-access-unchecked-canary); an unmap between them takes the leaf back
# (shm-leaf-unchecked-canary); a take waits for an install or a map in flight
# (swap-ready-ignored-canary); a failed restore gives its claim up
# (swap-abort-leaves-claim-canary); an object ending mid-store or mid-restore
# leaves nothing (swap-gone-entry-kept-canary, swap-forget-skipped-canary); a
# process that pins memory is refused a map of an object with a page out
# (pinned-map-pages-out-canary), and one that becomes real-time or whose Domain is
# locked has its pages brought back (swap-class-change-no-restore-canary,
# pin-late-canary).
host_job zpool_host_row "swap: fork keeps shared leaf tables" a_fork_keeps_the_blank_leaf_table_of_a_shared_mapping
} # gate rows

# gate-slot: domain_host_row 860
gate_rows_swap_protect_before_install() {
host_job zpool_host_row "swap: protect before install" a_protect_between_look_and_install_leaves_no_writable_leaf
} # gate rows

# gate-slot: domain_host_row 880
gate_rows_swap_unmap_before_install() {
host_job zpool_host_row "swap: unmap before install" an_unmap_between_look_and_install_takes_the_leaf_back
} # gate rows

# gate-slot: domain_host_row 900
gate_rows_swap_take_waits_for_installs() {
host_job zpool_host_row "swap: take waits for installs" a_take_waits_for_an_install_in_flight_and_for_a_map_being_built
} # gate rows

# gate-slot: domain_host_row 920
gate_rows_swap_restore_abort() {
host_job zpool_host_row "swap: restore abort" a_failed_restore_gives_its_claim_up
} # gate rows

# gate-slot: domain_host_row 940
gate_rows_swap_object_ends_mid_move() {
host_job zpool_host_row "swap: object ends mid-move" an_object_that_ends_mid_store_or_mid_restore_leaves_nothing
} # gate rows

# gate-slot: domain_host_row 960
gate_rows_swap_locked_map_waits_for_pages() {
# A pinning process's map of an object with a page out: a locked Domain with no
# real-time thread waits for the pages; a real-time process is refused (EBUSY,
# pin-restore 1) until MEMOBJ_RESTORE, its setup-phase op, brought them back
# (pinned-map-pages-out-canary: the map goes ahead with a page out;
# pinned-map-rt-restores-canary: the real-time map waits too;
# memobj-restore-op-skip-canary: the op brings nothing back).
host_job zpool_host_row "swap: locked map waits for pages" a_locked_process_with_no_real_time_thread_waits_for_the_pages_at_its_map
} # gate rows

# gate-slot: domain_host_row 980
gate_rows_swap_rt_map_refused_until_restore() {
host_job zpool_host_row "swap: RT map refused until restore" a_real_time_process_is_refused_a_map_with_a_page_out_until_it_restores_the_object
} # gate rows

# gate-slot: domain_host_row 1010
gate_rows_swap_restore_op_rights() {
# MEMOBJ_RESTORE needs READ and MAP and a caller that pins memory
# (memobj-restore-op-read-only-canary, memobj-restore-op-unpinned-canary).
host_job zpool_host_row "swap: restore op rights" a_restore_op_needs_the_map_right_and_a_caller_that_pins
} # gate rows

# gate-slot: domain_host_row 1030
gate_rows_swap_restore_op_refused() {
host_job zpool_host_row "swap: restore op refused" a_restore_op_that_cannot_bring_a_page_back_is_refused_and_recorded
} # gate rows

# gate-slot: domain_host_row 1050
gate_rows_swap_domain_lock_admission() {
# The Domain-lock admission: lock first, then restore; a refusal unlocks and is
# a pin-restore record of site 4 (domain-restore-before-lock-canary,
# domain-lock-kept-canary, domain-lock-unrecorded-canary); exec_admit and
# exec_abort carry it (source row, canary by hand).
host_job zpool_host_row "swap: Domain lock admission" a_domain_lock_is_admitted_lock_first_and_taken_back_when_its_pages_cannot_come_back
} # gate rows

# gate-slot: domain_host_row 1070
gate_rows_swap_exec_admits_the_domain_lock() {
host_job zpool_host_row "swap: exec admits the Domain lock" the_exec_admits_its_domain_lock_and_its_abort_gives_it_back
host_job zpool_host_row "swap: Domain lock restores" a_domain_locked_with_live_processes_has_their_pages_back
} # gate rows

# gate-slot: domain_host_row 1090
gate_rows_swap_class_change_restores() {
host_job zpool_host_row "swap: class change restores" a_change_to_a_real_time_class_brings_the_objects_pages_back
} # gate rows

# gate-slot: domain_host_row 1110
gate_rows_swap_class_change_rollback() {
host_job zpool_host_row "swap: class change rollback" a_class_change_whose_pages_cannot_come_back_is_undone_and_recorded
host_job zpool_host_row "swap: install per page" an_install_holds_off_only_its_page_and_every_installer_counts
} # gate rows

# gate-slot: domain_host_row 1130
gate_rows_swap_restore_charge() {
host_job zpool_host_row "swap: restore charge" a_restored_page_is_charged_once_when_it_is_installed
} # gate rows

# gate-slot: domain_host_row 1150
gate_rows_anon_kernel_copy_waits_out_a_fork() {
# A fault's wait for a fork's hold is no try (pager::resolve_fault): a kernel
# copy waits the fork out. fork-wait-counted-canary: it gives up (EFAULT).
host_job zpool_host_row "anon: kernel copy waits out a fork" a_kernel_copy_waits_out_a_fork_hold
} # gate rows

# gate-slot: domain_host_row 1210
gate_rows_fork_compressed_page_shared_pool_on() {
host_job zpool_host_row "fork: compressed page shared, pool on" a_compressed_page_is_shared_with_the_child_not_restored
# The tests of other files that need the pool.
host_job zpool_host_row "swap: every other test the pool turns on" \
    a_pressure_bind_stores_the_port_on_the_callers_domain observer_binds_by_domain_cap \
    stored_pages_follow_join storm_and_exit_share_bill \
    rt_entry_restores_private_pages rt_entry_refuses_lost_page begun_storm_spares_rt_pages \
    unrestorable_loan_reads_zeros dry_loan_restore_is_answered release_shoots_taken_page
} # gate rows

# gate-slot: noext_host_row 10
gate_rows_noext_host_row() {
noext_host_row() { # <label> <test fn>
    local out cfg="$AZOS_OUT/build/noext-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    noext_host_cfg "$cfg" || { bad; echo "      $cfg kept CAP_SLOT_EXT"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-noext" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- "$2"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: noext_host_row 30
gate_rows_cap_wheel_wired_again_no_cap_slot_ext() {
host_job noext_host_row "cap: wheel wired again, no CAP_SLOT_EXT" a_wheel_wired_again_without_slot_ext_keeps_its_capabilities
} # gate rows

# gate-slot: noext_host_row 380
gate_rows_host_dma_share_row() {
# A process's share of the DMA binding table (a quarter of DMA_MAP_ENTRIES) must fit the
# object table each binding pins an object in, so the share row builds the suite with a
# 16-entry table; a configuration where the share is out of reach fails the row.
host_dma_share_row() { # <label> [feature]
    local label="$1" feat="${2:-}" out cfg="$AZOS_OUT/dma-share.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    { grep -vE '^(# )?CONFIG_DMA_MAP_ENTRIES[= ]' "$ROBOT_PRIMARY_CONFIG"; echo CONFIG_DMA_MAP_ENTRIES=16; } >"$cfg" \
        && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null) \
        || { bad; echo "      no 16-entry DMA table configuration"; return; }
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-dma-share${feat:+-canary}" \
        AZOS_REQUIRE_DMA_SHARE=1 KCONFIG_CONFIG="$cfg" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release ${feat:+--features "$feat"} -- \
        a_process_cannot_hold_more_than_its_share_of_the_table
    if [ -z "$feat" ]; then
        if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
        else bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'; fi
    elif echo "$out" | qgrep -qE "test result: FAILED\. 0 passed; 1 failed"; then ok
    else bad; echo "      $feat: the share test did not fail alone"; fi
}
host_job host_dma_share_row "ring-3: dma share of the table"
host_job host_dma_share_row "ring-3: dma share refusal silent canary" dma-refusal-silent-canary
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 20
gate_rows_x86_64_machine_check_stop_canary() {
    par "x86_64: machine check, stop canary" x86_mce_row "x86_64: machine check, stop canary" ",mce-stop-canary" \
        "count=1 motor_stop=false; halting"
} # gate rows

# gate-slot: gate_fails_closed_scenario 10
gate_rows_gate_fails_closed_scenario() {
    # ── Row 1: the actuation gate fails closed ──────────────────────────
    #
    # Baseline build (gate installed) must show `ask=30 duty=30` (REFLEX.ELF's own
    # BACKUP_SPEED_PCT through the `motor.drive` op; the
    # daemon cannot reach `motor_direction_typed`'s kernel-fixed 50%, and
    # this row encoded that 50 — the envelope-clamped
    # reflex backup speed — see reflex_actuation_scenario's own comment for why
    # 50, not the raw ask, is what a working gate leaves on the channel).
    # `gate-skip-smoke` build (gate NOT installed): autorun refuses
    # to start REFLEX.ELF at all, so the half asserts the refusal + the
    # kernel-side writer clamped to 0 — it used to expect `duty=0` for the
    # SAME command — `gate_speed`'s `None` arm now clamps instead of passing the
    # request through. The SKIPPED line proves the skip build is the one that
    # ACTUALLY reached `install()` without arming the gate, not merely a build
    # that happens to also produce duty=0 for some unrelated reason.
    gate_fails_closed_scenario() {
        local label="safety: actuation gate fails closed"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"

        kbuild "qemu,reflex-smoke,actuation-smoke" || return
        make_disk $AZOS_OUT/build/disk-reflex.img
        # Both kernels and both volumes are taken before the first boot, so
        # the row's boots can run beside other rows' (see `par`).
        local k1="$CI_LOG_DIR/gate-baseline.kernel" d1="$CI_LOG_DIR/gate-baseline.img"
        local k2="$CI_LOG_DIR/gate-skip.kernel" d2="$CI_LOG_DIR/gate-skip.img"
        cp "$KERNEL" "$k1"; row_disk $AZOS_OUT/build/disk-reflex.img "$d1"
        kbuild "qemu,reflex-smoke,actuation-smoke,gate-skip-smoke" || return
        fresh_disk $AZOS_OUT/build/disk-reflex.img
        cp "$KERNEL" "$k2"; row_disk $AZOS_OUT/build/disk-reflex.img "$d2"
        par_ready

        local baseline_log="$CI_LOG_DIR/gate-baseline.log"
        rm -f "$baseline_log"
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$k1" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$d1",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$baseline_log" 2>&1 &
        local qpid=$!
        local i=0
        while [ "$i" -lt 360 ]; do
            grep -aq "reflex] Clear" "$baseline_log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$baseline_log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 2
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "$k1" "$d1"

        if grep -aqiE "panic|\[FATAL\]" "$baseline_log" 2>/dev/null; then
            bad; echo "      baseline: kernel panic or fatal exception:"
            grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$baseline_log" | sed "s|^|      |"
            echo "      log kept: $baseline_log"; return
        fi
        # Positive: the baseline (gate armed) must show the clamped 50, both
        # wheels, driven by reflex reacting to the obstacle.
        local baseline_ok=0
        for id in 0 1; do
            grep -aq "ACTSMOKE] ring3 motor id=$id dir=1 ask=30 duty=30" "$baseline_log" 2>/dev/null \
                && baseline_ok=$((baseline_ok + 1))
        done
        if [ "$baseline_ok" -ne 2 ]; then
            bad; echo "      baseline (gate armed) did not show ask=30 duty=30 on both wheels"
            echo "      ($baseline_ok/2 matched) — the scenario itself is broken,"
            echo "      not the property under test. What the markers say:"
            grep -a -m6 "ACTSMOKE" "$baseline_log" | sed "s|^|      |"
            echo "      log kept: $baseline_log"; return
        fi

        local skip_log="$CI_LOG_DIR/gate-skip.log"
        rm -f "$skip_log"
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$k2" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$d2",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$skip_log" 2>&1 &
        qpid=$!
        i=0
        while [ "$i" -lt 360 ]; do
            # REFLEX.ELF never starts on this build (see below), so its
            # "Clear" line cannot end the wait; the smoke script's own DONE can.
            grep -aq "reflex] Clear\|REFLEXSMOKE] DONE" "$skip_log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$skip_log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 2
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "$k2" "$d2"

        if grep -aqiE "panic|\[FATAL\]" "$skip_log" 2>/dev/null; then
            bad; echo "      gate-skip build: kernel panic or fatal exception"
            echo "      (a fail-closed motor write must not be able to crash the"
            echo "      boot — this itself would be a regression):"
            grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$skip_log" | sed "s|^|      |"
            echo "      log kept: $skip_log"; return
        fi
        # Positive: the skip build genuinely reached `install()` without arming
        # the gate — a string only that code path prints.
        if ! grep -aq "SAFETY] actuation gate SKIPPED" "$skip_log" 2>/dev/null; then
            bad; echo "      gate-skip-smoke build did not print the SKIPPED"
            echo "      line — the feature did not wire the way this row assumes."
            echo "      log kept: $skip_log"; return
        fi
        # With no actuation gate
        # installed, `autorun` REFUSES to start any ring-3 program at all —
        # REFLEX.ELF is never loaded, so the "same command now reads 0" line
        # this row used to look for cannot be printed on this build. The
        # fail-closed property is now enforced one layer earlier, and that is
        # what this half asserts. Anchors, all positive and all from lines
        # only these code paths print:
        #   1. the refusal itself (`[AUTORUN] REFUSED: actuation gate is not
        #      installed`);
        #   2. `[REFLEXSMOKE] DONE` — the smoke script ran to its end, so the
        #      boot did not merely die before a ring-3 line could appear;
        #   3. the kernel-side smoke writer still wrote (`kernel motor id=N
        #      duty=0` is its on-change print), which anchors the negation
        #      that no `duty=80` got through — the baseline above shows the
        #      same writer alternating 0/80 when the gate is armed.
        # With 1–3 in hand, the negation "no ring-3 motor line at all" is
        # tied to a refusal that only the fail-closed path prints, not to
        # a boot that simply printed nothing.
        if ! grep -aq "AUTORUN] REFUSED: actuation gate is not installed" "$skip_log" 2>/dev/null; then
            bad; echo "      gate-skip build: autorun did NOT refuse to start ring-3"
            echo "      programs with the gate absent (Q1.4 regressed):"
            grep -a -m3 "AUTORUN\]" "$skip_log" | sed "s|^|      |"
            echo "      log kept: $skip_log"; return
        fi
        if ! grep -aq "REFLEXSMOKE] DONE" "$skip_log" 2>/dev/null; then
            bad; echo "      gate-skip build: the smoke script did not run to DONE,"
            echo "      so an absent ring-3 line would prove nothing."
            echo "      log kept: $skip_log"; return
        fi
        local skip_ok=0
        for id in 0 1; do
            grep -aq "ACTSMOKE] kernel motor id=$id duty=0" "$skip_log" 2>/dev/null \
                && ! grep -aq "ACTSMOKE] kernel motor id=$id duty=80" "$skip_log" 2>/dev/null \
                && skip_ok=$((skip_ok + 1))
        done
        if [ "$skip_ok" -ne 2 ]; then
            bad; echo "      gate-skip build: the kernel-side smoke writer did not clamp"
            echo "      both wheels to duty=0 ($skip_ok/2). What the markers say:"
            grep -a -m6 "ACTSMOKE" "$skip_log" | sed "s|^|      |"
            echo "      log kept: $skip_log"; return
        fi
        if grep -aq "ACTSMOKE] ring3 motor" "$skip_log" 2>/dev/null; then
            bad; echo "      gate-skip build: a ring-3 motor write reached the kernel"
            echo "      although autorun announced the refusal above:"
            grep -a -m4 "ACTSMOKE] ring3" "$skip_log" | sed "s|^|      |"
            echo "      log kept: $skip_log"; return
        fi
        ok; rm -f "$baseline_log" "$skip_log"
    }
} # gate rows

# gate-slot: safety_actuation_gate_fails_closed 10
gate_rows_safety_actuation_gate_fails_closed() {
    # ── Canaries (run by hand, not part of the gate — proved once, recorded here) ─
    #
    # Three buckets per scenario: (a) discriminates, (b) does not discriminate,
    # (c) did not compile. All three were exercised for real during this task
    # (see the report), not merely asserted:
    #
    #   Fail-closed, host test `no_gate_installed_clamps_every_speed_to_
    #   zero_not_passthrough` (tests/host/behavior-tests/src/lib.rs):
    #     (a) discriminates — revert `crates/domains/robot/robot/src/motor.rs`'s
    #         `gate_speed`'s `None => 0` to `None => speed_pct`: RED,
    #         `left: Some(77) / right: Some(0)`.
    #     (c) did not compile — this row's OWN mechanism: `kbuild` fails loudly
    #         on any build error rather than reusing a stale binary (its own doc,
    #         citing gate 116's postmortem) — reproduced directly during this
    #         task by a one-identifier typo in `admit_motor_record`
    #         (crates/domains/robot/safety-core/src/actuation.rs): `cargo build` exited
    #         nonzero with `error[E0425]: cannot find value
    #         'MOTOR_RECORD_BUDGET_PER_WINDOOP' in this scope`.
    #     (b) does not discriminate — N/A for this property: there is no
    #         "records but ignores the gate" middle state for a return value.
    #
    #   Record-on-change, host test `a_change_is_recorded_but_a_repeat_is_
    #   not`:
    #     (a) discriminates — make `motor_set_reporting`'s
    #         `if changed { record_motor_change(...) }` unconditional: RED,
    #         `left: 2 / right: 1` (the repeat was recorded too).
    #     (b) does not discriminate — the ALREADY-REJECTED precedent this
    #         design deliberately avoided: a marker at the GATE hook itself
    #         (`actuation.rs`'s own comment) fired ~2300 times per
    #         boot whether or not any ring-3 program commanded anything (2328
    #         baseline vs 2308 with the handler stubbed to actuate nothing) —
    #         a check that always passes. This task's own QEMU row above
    #         confirms the RECORD hook does not repeat that mistake: 36
    #         `[ACTREC]` lines in a real boot that commands both wheels
    #         continuously via `rt_motor_task`, not thousands.
    #     (c) did not compile — same `kbuild` mechanism as above.
    par "safety: actuation gate fails closed" gate_fails_closed_scenario
} # gate rows

# gate-slot: companion_lies_scenario 10
gate_rows_companion_lies_scenario() {
    companion_lies_scenario() {
        companion_peer_required || return 0
        local label="userspace: the companion lies"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/companion-lies.log"
        local blog="$CI_LOG_DIR/companion-lies-peer.log"
        rm -f "$log" "$blog"

        # Build the PLAIN kernel. Without this the scenario inherits whatever
        # binary the previous block left in place — today `envelope-smoke`,
        # which spawns an extra task — and the thing this scenario is most
        # valuable for is a SCHEDULING property (that `net-poll` gets to run on
        # its hart). Proving that for a build nobody ships is proving the wrong
        # thing, and the inheritance is invisible: the scenario passes either
        # way, so nothing would ever tell you.
        kbuild "qemu,use-robot"   # the companion link is the robot's: the robot cell

        if ! python3 tools/gate/fake_companion.py --selftest >/dev/null 2>&1; then
            bad; echo "      tools/gate/fake_companion.py selftest failed — its framing no"
            echo "      longer matches companion_protocol.rs, so every frame it sends"
            echo "      would be dropped at the CRC check and this scenario would"
            echo "      fail for the wrong reason."
            return
        fi

        # A dedicated image: same REFLEX autorun as build/disk.img (a
        # long-lived autorun is what exposed the starvation), but with a link key. With no key the
        # kernel connects and closes at once (the link is always a Noise
        # session) — correct, and it would stop every frame here from reaching
        # the dispatch. The peer runs the companion side of that session with the
        # key it reads out of this image.
        make_disk $AZOS_OUT/build/disk-companionlies.img

        # The peer is done after frame 4 is WRITTEN; the kernel dispatches at
        # 10 Hz from its own loop and, on a loaded host, had handled only
        # frame 1 when a fixed 3 s settle killed it (gate 187: timer ISR
        # jitter 38 ms, the peer PASS, no DEGRADE line). The settle is now a
        # 20 s ceiling ending at the kernel's verdict on the DEGRADE frame,
        # armed OR cleared, so the negative check below still sees a clear.
        # The sixth frame is the operator's signed clear: the robot, contained by
        # the third, still has to receive it over the link.
        local keydir="$CI_LOG_DIR/companion-lies-keys"
        operator_key_provision $AZOS_OUT/build/disk-companionlies.img "$keydir"
        PEER_BOOT_DONE_RE='degraded mode cleared by verified operator authority' \
            run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-companionlies.img 20 \
            --wait 90 --operator-priv "$keydir/operator_priv.bin"

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the robot never connected — no SYN reached the peer."
            echo "      Check '[NET-POLL]' in the kernel log first: if it is"
            echo "      absent, a task on hart 3 starved the poller and the RX"
            echo "      ring was never drained."
            echo "      logs kept: $log $blog"; return
        fi

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        # Positive: a truncated 0x8B reached the dispatch and clamped closed.
        if ! grep -aq "semantic level set to 3" "$log" 2>/dev/null; then
            bad; echo "      no 'semantic level set to 3' — the malformed frame"
            echo "      never reached the dispatch, or did not fail closed."
            echo "      peer said: $(tail -2 "$blog" 2>/dev/null | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        # Negative: the empty 0x8A must ARM containment, never clear it.
        # It once read `unwrap_or(DEGRADE_CLEAR)` and a truncated frame
        # disarmed containment — resetting a CONTAINED level to FULL through
        # the same atomic the assertion above just proved was set. The only
        # clear is the operator's signed one, after the arming.
        if ! grep -aq "degraded mode armed — reason byte missing" "$log" 2>/dev/null; then
            bad; echo "      the empty DEGRADE frame did not arm containment"
            echo "      logs kept: $log $blog"; return
        fi
        local armed_line cleared_line
        armed_line=$(grep -an "degraded mode armed — reason byte missing" "$log" | sed -n 1p | cut -d: -f1)
        cleared_line=$(grep -an "degraded mode cleared" "$log" | sed -n 1p | cut -d: -f1)
        if [ -n "$cleared_line" ] && [ "$cleared_line" -lt "$armed_line" ]; then
            bad; echo "      containment was cleared before the empty DEGRADE frame armed it"
            echo "      logs kept: $log $blog"; return
        fi
        # The sixth frame: contained, the robot still takes the operator's signed
        # clear over the link and lifts containment.
        if ! grep -aq "degraded mode cleared by verified operator authority" "$log" 2>/dev/null; then
            bad; echo "      the operator's signed clear never lifted containment"
            echo "      peer said: $(tail -2 "$blog" 2>/dev/null | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        # A link-state frame (0x8C) is the engine's own report; one that arrives on
        # the wire must be dropped, not forwarded: a malformed one arms containment.
        if grep -aq "link lost (Malformed)" "$log" 2>/dev/null; then
            bad; echo "      a 0x8C frame from the companion reached the kernel's link state"
            echo "      logs kept: $log $blog"; return
        fi
        # And the reason the frames arrived at all: the network poller ran.
        # Checked last because the three assertions above cannot pass without
        # it — it is here to name the cause when they fail together.
        if ! grep -aq "NET-POLL" "$log" 2>/dev/null; then
            bad; echo "      net-poll never started — a task on hart 3 starved"
            echo "      it, so the RX ring was never drained (see the"
            echo "      AUTORUN_PRIORITY block in kernel/src/tasks/create.rs)"
            echo "      logs kept: $log $blog"; return
        fi
        ok; mv -f "$log" "$log.green"; mv -f "$blog" "$blog.green"   # the last green pair, to diff a red one against
    }
    par -s "userspace: the companion lies" companion_lies_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: latch_survives_reboot_scenario 10
gate_rows_latch_survives_reboot_scenario() {
    # The latch survives a reset. Boot reads the
    # last `SAFETY_ESTOP` in the flight recorder and starts latched if the last
    # session ended latched.
    #
    # DELIBERATELY NOT HERMETIC, and it is the one scenario that must not be:
    # the second boot reading what the first one wrote is the property. It boots
    # the image the kill-switch scenario just left — a durable `SAFETY_ESTOP`
    # with action 2 and nothing after it that clears it — on the plain
    # actuation kernel, with no kill switch configured and a peer that only ever
    # asks to drive. So whatever keeps the wheels still can only be the record.
    #
    # The assertion is on the kernel's own writes, as above: each wheel's loop
    # ran, no duty it applied was ever positive, the last one is 0, and the peer
    # kept asking the whole time.
    latch_survives_reboot_scenario() {
        companion_peer_required || return 0
        local label="safety: latch survives reboot"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/latch-reboot.log"
        local blog="$CI_LOG_DIR/latch-reboot-peer.log"
        # Boot 1 (the kill switch row) kept its log for this verdict.
        local klog="$CI_LOG_DIR/killswitch-gpio.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        if [ ! -f $AZOS_OUT/build/disk-estopgpio.img ]; then
            bad; echo "      $AZOS_OUT/build/disk-estopgpio.img is missing: this scenario boots"
            echo "      the image the kill-switch scenario leaves behind."; return
        fi
        # Boot 1 must have said the record is on the medium; otherwise a
        # released boot here is boot 1's failure, not this boot's.
        if ! grep -aq "SAFETY\] ESTOP record durable (action 2)" "$klog" 2>/dev/null; then
            bad; echo "      boot 1 (kill switch row) never acknowledged its latching"
            echo "      record durable, so this disk need not carry it:"
            grep -a "ESTOPGPIO\] recorder\|SAFETY\] ESTOP record" "$klog" 2>/dev/null | tr -d '\r' | sed "s|^|        |"
            echo "      log kept: $klog"; return
        fi

        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-estopgpio.img 4 \
            --kernel-drive --duration 40 --gap 0.25

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the kernel's companion link never connected, so nothing"
            echo "      asked the wheels to move. logs kept: $log $blog $klog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog $klog"; return
        fi
        if ! grep -aq "SAFETY] ESTOP restored: the last session ended latched (action 2)" "$log" 2>/dev/null; then
            bad; echo "      boot did not restore the latch the kill switch left on disk:"
            grep -a -m3 "SAFETY] .*booting released\|SAFETY] ESTOP restored" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog $klog"; return
        fi

        local asks
        asks=$(grep -ac "TCP-RX" "$log" 2>/dev/null)
        if [ "$asks" -lt 20 ]; then
            bad; echo "      only $asks frames from the peer reached the kernel, so a"
            echo "      still wheel proves nothing. logs kept: $log $blog $klog"; return
        fi

        local w line
        for w in 0 1; do
            line=$(grep -a "ACTSMOKE] kernel motor id=$w duty=" "$log" 2>/dev/null | sed -n '$p')
            if [ -z "$line" ] || [ "${line##*duty=}" != "0" ]; then
                bad; echo "      wheel $w: the control loop's last applied duty must be 0;"
                echo "      got: ${line:-<no write at all>}. logs kept: $log $blog $klog"; return
            fi
        done
        if grep -aqE "ACTSMOKE] kernel motor id=[01] duty=[1-9]" "$log" 2>/dev/null; then
            bad; echo "      THE LATCH DID NOT SURVIVE THE RESET — a wheel was driven:"
            grep -aE -m4 "ACTSMOKE] kernel motor id=[01] duty=[1-9]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog $klog"; return
        fi
        ok; rm -f "$log" "$blog" "$klog"
    }
    par -s "safety: latch survives reboot" latch_survives_reboot_scenario   # the companion peer on a host port of its own

    # The latch record reaches the MEDIUM, not only the device's write cache.
    #
    # `safety: latch survives reboot` cannot see a missing flush: a killed QEMU
    # leaves every write it accepted in the host file, flushed or not. This row
    # boots with the device's write cache ON (`write-cache=on`, which the
    # kernel's VIRTIO_BLK_F_FLUSH negotiation keeps on) behind QEMU's
    # `blklogwrites` filter, which logs every write and every flush in order.
    # `tools/image/blklog_crash_image.py` then rebuilds the disk a power cut would
    # leave -- the pre-boot copy plus every write up to the LAST flush -- and a
    # second boot on that image must restore the latch.
    #
    # `estop-latch-smoke` writes one durable latching SAFETY_ESTOP and then
    # parks the boot, so no write after the claim (a periodic logger flush,
    # BOOTMETA) can add a flush that hides a missing one. Canaries, run by
    # hand: `virtio::blk::flush` answering Ok without sending T_FLUSH gives
    # "0 flushes" and boot 2 "booting released"; dropping the flush after the
    # directory entry in `fat32_fsync` gives "1 dropped" and the same; the
    # tree before the flush existed fails "flush not negotiated" (QEMU then
    # runs writethrough and the kernel's flush is not what made it durable).
    latch_flush_scenario() { # [isa: rv (default) | arm]
        local isa="${1:-rv}" label="safety: latch record flushed" tag=latch-flush
        local disk="$AZOS_OUT/build/disk.img" kern="" fatal="panic|\[FATAL\]"
        local -a vm
        if [ "$isa" = arm ]; then
            label="aarch64: latch record flushed"; tag=latch-flush-a64
            disk="$AZOS_OUT/build/disk-aarch64.img"; fatal="panic|\[FATAL\]|AARCH64-TRAP\] unhandled"
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log1="$CI_LOG_DIR/${tag}-boot1.log"
        local log2="$CI_LOG_DIR/${tag}-boot2.log"
        local img="$CI_LOG_DIR/${tag}.img"
        local pristine="$CI_LOG_DIR/${tag}-pristine.img"
        local wlog="$CI_LOG_DIR/${tag}.wlog"
        local crash="$CI_LOG_DIR/${tag}-crash.img"
        rm -f "$log1" "$log2" "$img" "$pristine" "$wlog" "$crash"
        if [ "$isa" = arm ]; then
            if ! a64_kbuild "qemu,use-robot,estop-latch-smoke"; then
                bad; echo "      the estop-latch-smoke aarch64 kernel did not build"; return
            fi
            kern="$CI_LOG_DIR/kernel-${tag}.img"; cp "$A64_IMG" "$kern"
            vm=("$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic
                -kernel "$kern" -global virtio-mmio.force-legacy=false)
        else
            if ! kbuild "qemu,use-robot,estop-latch-smoke"; then return; fi
            vm=("$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 2)
        fi
        # A fresh image: earlier rows write to the shared disk image, and a
        # latching record they left would let boot 2 restore the latch with no
        # flush.
        row_disk "$disk" "$img"; row_disk "$disk" "$pristine"
        if ! qemu-img create -f raw "$wlog" 256M >/dev/null 2>&1; then
            bad; echo "      qemu-img could not create the write log"; return
        fi

        local pid i
        par_ready
        "${vm[@]}" \
            -blockdev "driver=blklogwrites,node-name=d0,file.driver=file,file.filename=$img,log.driver=file,log.filename=$wlog,log-sector-size=512,log-super-update-interval=1" \
            -device virtio-blk-device,drive=d0,write-cache=on >"$log1" 2>&1 &
        pid=$!; i=0
        while [ "$i" -lt 240 ]; do
            grep -aq "ESTOPLATCHSMOKE\] parked" "$log1" 2>/dev/null && break
            grep -aqiE "$fatal" "$log1" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.25
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if grep -aqiE "$fatal" "$log1" 2>/dev/null; then
            bad; echo "      boot 1: kernel panic or fatal exception:"
            grep -aiE -m3 "$fatal" "$log1" | sed "s|^|      |"
            echo "      log kept: $log1"; return
        fi
        if ! grep -aq "VIRTIO-BLK\] flush: negotiated" "$log1" 2>/dev/null; then
            bad; echo "      boot 1: VIRTIO_BLK_F_FLUSH was not negotiated, so the"
            echo "      kernel cannot flush and QEMU ran writethrough:"
            grep -a "VIRTIO-BLK\]" "$log1" | tr -d '\r' | sed "s|^|        |"
            echo "      log kept: $log1"; return
        fi
        # Boot 2 restoring the latch proves this boot's record only if the
        # image started released; otherwise the row cannot discriminate.
        # A fresh `make_disk` image has no recorder file at all, and the kernel
        # says so in its own words; both lines mean "no latch on this disk".
        # Gate 187 was this row's first gate, and it went red on exactly that.
        if ! grep -aqF "SAFETY] the last session ended released" "$log1" 2>/dev/null \
           && ! grep -aqF "SAFETY] no flight recorder on this disk — booting released" "$log1" 2>/dev/null; then
            bad; echo "      boot 1 did not start released, so the pristine image already"
            echo "      carries a latch and boot 2 could restore it with no flush:"
            grep -a "SAFETY\] .*boot\|SAFETY\] ESTOP" "$log1" | tr -d '\r' | sed "s|^|        |"
            echo "      log kept: $log1"; return
        fi
        if ! grep -aqF "ESTOPLATCHSMOKE] wrote durable SAFETY_ESTOP record" "$log1" 2>/dev/null \
           || ! grep -aq "ESTOPLATCHSMOKE\] parked" "$log1" 2>/dev/null; then
            bad; echo "      boot 1: no durable SAFETY_ESTOP claim, or the boot never parked:"
            grep -a "ESTOPLATCHSMOKE\]\|LOG\]" "$log1" | tr -d '\r' | sed "s|^|        |"
            echo "      log kept: $log1"; return
        fi

        local summary
        if ! summary="$(python3 tools/image/blklog_crash_image.py "$pristine" "$wlog" "$crash" 2>&1)"; then
            bad; echo "      could not rebuild the power-cut image: $summary"; return
        fi

        par_ready
        "${vm[@]}" \
            -drive "file=$crash,if=none,format=raw,id=d0" \
            -device virtio-blk-device,drive=d0 >"$log2" 2>&1 &
        pid=$!; i=0
        while [ "$i" -lt 240 ]; do
            grep -aq "ESTOPLATCHSMOKE\] parked" "$log2" 2>/dev/null && break
            grep -aqiE "$fatal" "$log2" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.25
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if ! grep -aqF "SAFETY] ESTOP restored: the last session ended latched (action 2)" \
                "$log2" 2>/dev/null; then
            bad; echo "      the power-cut image lost the latch boot 1 called durable"
            echo "      ($summary):"
            grep -a "SAFETY\] .*boot\|SAFETY\] ESTOP" "$log2" | tr -d '\r' | sed "s|^|        |"
            echo "      logs kept: $log1 $log2"; return
        fi
        ok; rm -f "$log1" "$log2" "$img" "$pristine" "$wlog" "$crash" ${kern:+"$kern"}
    }
    par "safety: latch record flushed" latch_flush_scenario
} # gate rows

# gate-slot: aarch64_latch_record_flushed 10
gate_rows_aarch64_latch_record_flushed() {
        par "aarch64: latch record flushed" latch_flush_scenario arm
} # gate rows

# gate-slot: estop_ingress_eth_scenario 10
gate_rows_estop_ingress_eth_scenario() {
    estop_ingress_eth_scenario() {
        local label="aarch64: e-stop ingress over raw Ethernet" tag=estop-in-eth
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local cfg="$CI_LOG_DIR/${tag}.config" kern="$CI_LOG_DIR/kernel-${tag}.img" seq estop_why
        rm -f "$kern"
        { cat "$ROBOT_AARCH64_CONFIG"
          printf '%s\n' CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_ETH=y; } >"$cfg.tmp" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg.tmp" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q '^CONFIG_ESTOP_INGRESS_ETH=y' "$cfg.tmp" && grep -q '^CONFIG_ESTOP_DEADMAN_LATCH=y' "$cfg.tmp" \
            && mv "$cfg.tmp" "$cfg" || { rm -f "$cfg.tmp"; bad; echo "      could not make a config with the ingress on"; return; }
        AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      the aarch64 kernel with the ingress did not build"; return; }
        cp "$A64_IMG" "$kern"
        local ESTOP_IN_IMG="$ROW_DIR/volume.img"
        row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$ESTOP_IN_IMG" || { bad; return; }
        par_ready
        for seq in deadman flood release; do
            estop_ingress_eth_boot "$seq" "$kern" "$CI_LOG_DIR/${tag}-$seq.log" "$CI_LOG_DIR/${tag}-$seq-station.log"
            if [ -n "$estop_why" ]; then
                bad; echo "      $estop_why:"
                grep -a "estop-inject" "$CI_LOG_DIR/${tag}-$seq-station.log" | sed "s|^|        |"
                grep -a "ESTOP-IN\]" "$CI_LOG_DIR/${tag}-$seq.log" | tr -d '\r' | sed "s|^|        |"
                echo "      logs kept: $CI_LOG_DIR/${tag}-$seq.log $CI_LOG_DIR/${tag}-$seq-station.log"; return
            fi
        done
        ok; grep -ah "estop-inject: the station's STOP latched\|estop-inject: the operator's warrant for arming" \
            "$CI_LOG_DIR/${tag}-flood-station.log" "$CI_LOG_DIR/${tag}-release-station.log" | sed 's/^/      /'
        rm -f "$kern" "$CI_LOG_DIR/${tag}"-*.log
    }
    par "aarch64: e-stop ingress over raw Ethernet" estop_ingress_eth_scenario

    # The key that releases the stop is the signed topology's. The volume's CAPS.TOM gets an `[operator]` section and is
    # signed again; /fat/OPERATOR.PUB, unsigned, holds another key. The robot is latched over the ingress and the operator's
    # warrant is sent (tools/gate/estop_inject.py `--sequence release`: stale, forged and repeated warrants are refused too).
    #   signed: the station signs with the topology's key: the latch is released. A boot that asks for the topology before it
    #           is installed takes the volume's key (a development build) or none (any other): red;
    #   loose:  the station signs with the volume's key: the right warrant leaves the robot latched. Such a boot releases it: red.
    #   changed: two boots of one image. The first pins the topology's key and obeys it. The second boots a topology that hands over to
    #           another key: once the boot is confirmed the new key releases the latch and the old key's warrant does not. The image
    #           was not kept, or the change is not stored: red.
    operator_key_row() { # operator_key_row <rv|arm|x86> <signed|loose|changed|silent>
        local isa="$1" mode="$2" name label tag cfg kern img work base topo disk seen estop_why topo_pub other
        local ESTOP_IN_ISA="$1" ESTOP_IN_IMG ESTOP_IN_PRIV ESTOP_IN_KEEP="" ESTOP_IN_STATION=()
        case "$isa" in rv) name=riscv64 ;; arm) name=aarch64 ;; *) name=x86_64 ;; esac
        label="$name: signed operator key releases the stop"
        [ "$mode" = loose ] && label="$name: unsigned operator key releases nothing"
        [ "$mode" = changed ] && label="$name: signed change of the operator key"
        [ "$mode" = silent ] && label="$name: a silent station latches the stop"
        printf "  %-26s" "${label}..."
        tag="opkey-$isa-$mode"; work="$ROW_DIR/$tag"; cfg="$work/kernel.config"; kern="$work/kernel"; img="$work/disk.img"
        mkdir -p "$work/keys"
        case "$isa" in
            rv)  base="$ROBOT_PRIMARY_CONFIG"; disk="$AZOS_OUT/build/disk-sh.img" ;;
            arm) base="$ROBOT_AARCH64_CONFIG"; disk="$AZOS_OUT/build/disk-aarch64-sh.img" ;;
            *)   base="$GATE_CELLS/${GATE_ROBOT_DEFC_X86}.config"; disk="$AZOS_OUT/build/disk-x86_64.img" ;;
        esac
        { cat "$base"; printf '%s\n' CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_ETH=y; } >"$cfg"
        if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || ! grep -q '^CONFIG_ESTOP_INGRESS_ETH=y' "$cfg" || ! grep -q '^CONFIG_ESTOP_INGRESS_RELEASE=y' "$cfg" \
            || ! grep -qE '^CONFIG_TOPOLOGY_SOURCE_SIGNED_(OR_BUILTIN|REQUIRED)=y' "$cfg"; then
            bad; echo "      $cfg: olddefconfig lost the ingress, its release or the signed topology"; return
        fi
        # One path for the configuration of every mode, so they build one kernel.
        cmp -s "$cfg" "$AZOS_OUT/build/opkey-$isa.config" || cp "$cfg" "$AZOS_OUT/build/opkey-$isa.config" || { bad; return; }
        cfg="$AZOS_OUT/build/opkey-$isa.config"
        case "$isa" in
            rv)  KCONFIG_CONFIG="$cfg" kbuild "qemu" && cp "$KERNEL" "$kern" ;;
            arm) AARCH64_CONFIG="$cfg" a64_kbuild "qemu" && cp "$A64_IMG" "$kern" ;;
            *)   X86_KBUILD_OUT="$AZOS_OUT/build/kernel-x86_64-opkey.elf" \
                 X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg X86_64_KCONFIG=$AZOS_OUT/build/x86_64-opkey.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-opkey X86_64_IMG=$AZOS_OUT/build/kernel-x86_64-opkey.elf" \
                 x86_kbuild "" "$kern" ;;
        esac || { bad; echo "      the $name kernel with the ingress did not build"; return; }
        row_disk "$disk" "$img" || { bad; return; }
        # The station's key pair, its public half as the volume's unsigned key; and one nobody signs with.
        if ! operator_key_provision "$img" "$work/keys" \
            || ! python3 - "$work/keys" <<'PYEOF'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
other = Ed25519PrivateKey.from_private_bytes(bytes([0x38] * 32)).public_key().public_bytes_raw()
open(f"{sys.argv[1]}/other_pub.bin", "wb").write(other)
PYEOF
        then bad; echo "      could not make the operator keys"; return; fi
        ESTOP_IN_PRIV="$work/keys/operator_priv.bin"
        topo_pub="$work/keys/operator_pub.bin"; other="$work/keys/other_pub.bin"
        if [ "$mode" = loose ]; then topo_pub="$work/keys/other_pub.bin"; other="$work/keys/operator_pub.bin"; fi
        par_shared "make topo-volume" || return 1
        if ! make topo-volume TOPO_IMAGE="$img" TOPO_ISA="$name" TOPO_KCONFIG_RISCV64="$cfg" TOPO_KCONFIG_AARCH64="$cfg" \
                TOPO_KCONFIG_X86_64="$cfg" >"$work/topo.log" 2>&1; then
            bad; echo "      make topo-volume failed; log kept: $work/topo.log"; return
        fi
        topo="$work/CAPS.TOM"
        if ! mcopy -n -i "$img" ::CAPS.TOM "$topo" \
           || ! printf '\n[operator]\npubkey = "%s"\n' "$(od -An -v -tx1 "$topo_pub" | tr -d ' \n')" >>"$topo" \
           || ! python3 tools/sign/gen_config_sig.py "$topo" --priv tools/keys/test_priv.bin --out "$work/CAPS.SIG" >/dev/null \
           || ! mcopy -o -i "$img" "$topo" ::CAPS.TOM || ! mcopy -o -i "$img" "$work/CAPS.SIG" ::CAPS.SIG \
           || ! mcopy -o -i "$img" "$other" ::OPERATOR.PUB; then
            bad; echo "      could not put the operator's key into the volume's signed topology"; return
        fi
        ESTOP_IN_IMG="$img"
        [ "$mode" = changed ] && ESTOP_IN_KEEP="$img"
        par_ready
        local seq=release; [ "$mode" = silent ] && seq=deadman
        estop_ingress_eth_boot "$seq" "$kern" "$work/$tag-boot.log" "$work/$tag-station.log"
        seen=""
        grep -aqF "[TOPO] source: signed /fat/CAPS.TOM" "$work/$tag-boot.log" || seen="the volume's topology was not the one installed"
        grep -aqF "[ESTOP] operator release authority provisioned from signed topology" "$work/$tag-boot.log" \
            || [ -n "$seen" ] || seen="the topology's key was not installed"
        grep -aqF "/fat/OPERATOR.PUB loaded" "$work/$tag-boot.log" && seen="the volume's unsigned key was installed"
        grep -aqF "read the topology before it was installed" "$work/$tag-boot.log" && seen="a boot step read the topology before its install"
        if [ -z "$seen" ] && [ "$mode" = changed ]; then
            seen="$estop_why"
            [ -n "$seen" ] || operator_key_changed_boot
        elif [ -z "$seen" ] && [ "$mode" != loose ]; then
            seen="$estop_why"
        elif [ -z "$seen" ]; then
            # The station's last word: a stop latched, and the warrant that is right in every other way did nothing.
            grep -aqE "estop-inject: FAIL the operator's warrant for arming [0-9]+ did not release the latch" "$work/$tag-station.log" \
                && grep -aqF "did not verify (BadOrReplayedProof)" "$work/$tag-boot.log" \
                && ! grep -aqF "[ESTOP-IN] RELEASE verified" "$work/$tag-boot.log" \
                || seen="the volume's key released the stop, or the boot never got that far"
        fi
        if [ -n "$seen" ]; then
            bad; echo "      $seen:"
            grep -a "estop-inject" "$work/$tag-station.log" | sed "s|^|        |"
            grep -aE "\[TOPO\] (source|REFUSED|WARNING)|\[ESTOP\]|ESTOP-IN\]|panic" "$work/$tag-boot.log" | tr -d '\r' | sed -n '1,14p' | sed "s|^|        |"
            echo "      logs kept: $work"; return
        fi
        ok; rm -rf "$work"
    }
    # The second boot of `operator_key_row <isa> changed`, in its variables: a reason in `seen` when it is not as it must be.
    operator_key_changed_boot() {
        local line="[ESTOP] operator key changed, recorded (the old key signed the handover)"
        local log="$work/$tag-boot2.log" slog="$work/$tag-station2.log"
        if ! python3 - "$work/keys" "$(python3 tools/sign/device_provision.py --show --id-only "$img")" >"$work/section" <<'PYEOF'
import subprocess
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
keys, device = sys.argv[1:]
second = bytes([0x39] * 32)
open(f"{keys}/second.key", "wb").write(second)
new = Ed25519PrivateKey.from_private_bytes(second).public_key().public_bytes_raw().hex()
old = open(f"{keys}/operator_pub.bin", "rb").read().hex()


def tool(what, *more):
    return subprocess.run([sys.executable, "tools/sign/operator_handover.py", what, "--previous", old, "--new", new, "--sequence", "1",
                           "--device-id", device, *more], check=True, capture_output=True, text=True).stdout


accepted = tool("sign", "--key", f"{keys}/second.key").strip()
handover = tool("sign", "--key", f"{keys}/operator_priv.bin").strip()
print(tool("section", "--accepted", accepted, "--handover", handover))
PYEOF
        then seen="could not make the change of key"; return; fi
        if ! { sed '/^\[operator\]$/,$d' "$topo"; cat "$work/section"; } >"$topo.2" \
            || ! python3 tools/sign/gen_config_sig.py "$topo.2" --priv tools/keys/test_priv.bin --out "$work/CAPS2.SIG" >/dev/null \
            || ! mcopy -o -i "$img" "$topo.2" ::CAPS.TOM || ! mcopy -o -i "$img" "$work/CAPS2.SIG" ::CAPS.SIG; then
            seen="could not put the change of key into the volume's signed topology"; return
        fi
        ESTOP_IN_PRIV="$work/keys/second.key"
        # The first boot's nonces are spent: the floor is on the image.
        ESTOP_IN_STATION=(--refused-priv "$work/keys/operator_priv.bin" --nonce-base 1000 --wait-line "$log" "$line")
        estop_ingress_eth_boot release "$kern" "$log" "$slog"
        if ! grep -aqF "[ESTOP] the topology changes the operator key: accepted" "$log"; then
            seen="boot 2: the change was not accepted: the pin of boot 1 is not on the image, or a signature is wrong"
        elif ! grep -aqF "$line" "$log"; then
            seen="boot 2: the change never took effect"
        elif ! grep -aqF "signed with the key no longer obeyed was refused" "$slog"; then
            seen="boot 2: the old key still releases the stop"
        else
            seen="$estop_why"
        fi
        # The caller prints the first boot's logs.
        [ -z "$seen" ] || { cp "$log" "$work/$tag-boot.log"; cp "$slog" "$work/$tag-station.log"; }
    }
    par "riscv64: signed operator key releases the stop" operator_key_row rv signed
    par "aarch64: signed operator key releases the stop" operator_key_row arm signed
    par "x86_64: signed operator key releases the stop" operator_key_row x86 signed
    # aarch64's is a boot of `aarch64: e-stop ingress over raw Ethernet`.
    par "riscv64: a silent station latches the stop" operator_key_row rv silent
    par "x86_64: a silent station latches the stop" operator_key_row x86 silent
    par "riscv64: unsigned operator key releases nothing" operator_key_row rv loose
    par "aarch64: unsigned operator key releases nothing" operator_key_row arm loose
    par "x86_64: unsigned operator key releases nothing" operator_key_row x86 loose
    par "riscv64: signed change of the operator key" operator_key_row rv changed
    par "aarch64: signed change of the operator key" operator_key_row arm changed
    par "x86_64: signed change of the operator key" operator_key_row x86 changed
} # gate rows

# gate-slot: rcfence_row 20
gate_rows_rcfence_row() {
# ── RC input and geofence wired into the safety path ─────────────
#
# The RC receiver and the geofence were inert (no byte source
# fed the SBUS decoder, nothing called `geofence_set` on a normal boot). Both
# are now Kconfig subsystems (crates/domains/robot/Kconfig.robot RC_INPUT / GEOFENCE, robot
# default y, kernel features `rc-input` / `geofence`), and these rows prove
# one property per boot (kernel/src/smokes/rc_fence.rs; a latched e-stop would
# mask the next one). The receiver and the GPS are board-blocked, so the test
# feeders push bytes through the functions a board's UART receive interrupts
# call: `rc_feed_byte` (SBUS frames) and `gps_feed_byte` (a GGA sentence).
#
#   failsafe  1 s of good frames, then frames with the receiver's failsafe
#             bit, on a drone armed on the ground (no other type arms): it is disarmed first. PASS = the kernel's `[RC] link lost (receiver failsafe) —
#             e-stop latched (SAFETY_ESTOP action 12 detail 0)` and the
#             probe's `[RCSMOKE] PASS failsafe` (latched, record read back off
#             the flight recorder);
#   stick     mode switch on, drive stick full forward: PASS = the probe saw
#             MotorCmd (100,100) from the sticks and rt_motor printed
#             `[ENVELOPE] refused: asked (100,100) applied (80,80)` (the
#             wheeled cap);
#   fence     the fence the BOOT armed at the home fix (`[GEOFENCE] armed at
#             home fix`; the probe never calls `geofence_set`), a motor write
#             admitted inside it, a fix ~1 km outside: PASS = `[SAFETY]
#             geofence breach`, the same write refused at the actuation gate
#             (MOTOR_REFUSED_HALTED, duty 0) and SAFETY_ESTOP action 8 on disk.
#
# Canaries (expect FAIL: the probe's `[RCSMOKE] FAIL <property>` line, which
# only the failure prints, and no PASS line): `rc-failsafe-canary` (link loss
# computed and ignored), `rc-stick-canary` (the sticks never reach the
# arbiter), `fence-arm-canary` (the boot never arms the fence). A canary that
# fails to build is its own FAIL line (compile-error bucket).
# `stall` is one flight with three losses (loop_stall_smoke_task): the receiver goes silent -> a landing the fresh link ends, the wheel loop
# stands still -> a landing with the ESCs up that no clock ends, the receiver's kill switch -> disarmed, cut and latched. Its canary is the same kernel with
# the image's stall bounds taken back (`canary=stall-bounds-unset`), as if nothing had set them.
# `fence-land` is the fence on a drone in flight (drone_fence_flight): a silent receiver, the breach landing the drone with its motors on, past
# a disarm asked for in the air, and no arm outside once it is disarmed.
# ESTOP_STALL_FLIGHT_MS is the widest: a late tick of a loaded emulator is not a dead loop.
rcfence_row() { # rcfence_row <label> <isa: rv|arm> <features> <property: failsafe|stick|fence|fence-land|stall> <expect: PASS|FAIL> [cmdline]
    local label="$1" isa="$2" feats="$3" prop="$4" expect="$5" kernel_line=""
    case "$prop" in
        fence)       kernel_line='[SAFETY] geofence breach' ;;
        fence-land)  prop=fence; kernel_line='[SAFETY] geofence breach — landing (' ;;
    esac
    if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log disk kimg
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
    disk="$CI_LOG_DIR/${slug}-disk.img"
    if [ "$isa" = rv ]; then
        row_disk $AZOS_OUT/build/disk-ipctest.img "$disk"
        kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -smp 4 -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then
            bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
        kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kimg" ${6:+-append "$6"} -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 360 ]; do
        grep -aqE '\[RCSMOKE\] (PASS|FAIL)' "$log" 2>/dev/null && { sleep 1; break; }
        grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; sleep 2; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rm -f "$disk" "$kimg"
    local clean="$log.txt"
    tr -d '\r' <"$log" >"$clean"
    if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
        bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
        echo "      log kept: $log"; return
    fi
    local verdict
    verdict="$(grep -a "^\[RCSMOKE\] \(\(PASS\|FAIL\) $prop\|FAIL setup\):" "$clean" | sed -n 1p)"
    case "$prop" in
        failsafe) kernel_line='[RC] link lost (receiver failsafe) — e-stop latched (SAFETY_ESTOP action 12 detail 0)' ;;
        stick)    kernel_line='[ENVELOPE] refused: asked (100,100) applied (80,80)' ;;
        stall)    kernel_line='[RC] kill switch — e-stop latched (SAFETY_ESTOP action 13' ;;
    esac
    if [ -z "$verdict" ]; then
        bad; echo "      no [RCSMOKE] $prop verdict within the timeout:"
        grep -a '^\[RCSMOKE\]\|^\[RC\]\|^\[GEOFENCE\]' "$clean" | sed 's/^/      /'
        echo "      log kept: $log"; return
    fi
    if [ "$expect" = PASS ]; then
        if [ "${verdict#\[RCSMOKE\] PASS }" != "$verdict" ] && grep -aqF "$kernel_line" "$clean" \
           && { [ "$prop" != fence ] || grep -aq '^\[GEOFENCE\] armed at home fix' "$clean"; }; then
            ok; echo "      ${verdict#\[RCSMOKE\] }"; rm -f "$log" "$clean"
        else
            bad; echo "      $verdict"
            grep -aqF "$kernel_line" "$clean" || echo "      missing kernel line: $kernel_line"
            echo "      log kept: $log"
        fi
        return
    fi
    # Canary: the probe's FAIL line for this property, and no PASS line.
    if [ "${verdict#\[RCSMOKE\] FAIL $prop:}" != "$verdict" ] \
       && ! grep -aq "^\[RCSMOKE\] PASS $prop:" "$clean"; then
        ok; echo "      canary red as it must be: ${verdict#\[RCSMOKE\] }"; rm -f "$log" "$clean"
    else
        bad; echo "      the canary did not fail its check: $verdict"; echo "      log kept: $log"
    fi
}
# A drone names both bounds; no other type arms for flight.
local drone="CONFIG_ROBOT_DRONE=y,CONFIG_ESTOP_STALL_FLIGHT_MS=1000"
par_row rcfence_row "rc: link loss latches the e-stop (rv)"     rv  "qemu,rc-failsafe-smoke,$drone,CONFIG_RC_FAILSAFE_ESTOP=y"  failsafe PASS
par_row rcfence_row "rc: link-loss canary (rv)"                 rv  "qemu,rc-failsafe-canary,$drone,CONFIG_RC_FAILSAFE_ESTOP=y" failsafe FAIL
par_row rcfence_row "rc: sticks bounded by the envelope (rv)"   rv  "qemu,rc-stick-smoke"     stick    PASS
par_row rcfence_row "rc: stick canary (rv)"                     rv  "qemu,rc-stick-canary"    stick    FAIL
par_row rcfence_row "geofence: outside refuses motors (rv)"     rv  "qemu,fence-refuse-smoke" fence    PASS
par_row rcfence_row "geofence: no-fence canary (rv)"                 rv  "qemu,fence-arm-canary"   fence    FAIL
par_row rcfence_row "rc: link loss latches the e-stop (arm)"    arm "qemu,rc-failsafe-smoke,$drone,CONFIG_RC_FAILSAFE_ESTOP=y"  failsafe PASS
par_row rcfence_row "rc: link-loss canary (arm)"                arm "qemu,rc-failsafe-canary,$drone,CONFIG_RC_FAILSAFE_ESTOP=y" failsafe FAIL
# ESTOP_STALL_FLIGHT_MS is the widest: a late tick of a loaded emulator is not a dead flight loop.
local stall="qemu,loop-stall-smoke,$drone,CONFIG_RC_FAILSAFE_ESTOP=n"
par_row rcfence_row "rc: silence, stalled wheels, kill switch (arm)"        arm "$stall" stall PASS
par_row rcfence_row "rc: silence, stalled wheels, kill switch canary (arm)" arm "$stall" stall FAIL "canary=stall-bounds-unset"
par_row rcfence_row "rc: sticks bounded by the envelope (arm)"  arm "qemu,rc-stick-smoke"     stick    PASS
par_row rcfence_row "rc: stick canary (arm)"                    arm "qemu,rc-stick-canary"    stick    FAIL
par_row rcfence_row "geofence: outside refuses motors (arm)"    arm "qemu,fence-refuse-smoke" fence    PASS
par_row rcfence_row "geofence: a drone outside lands, motors on (arm)" arm "qemu,fence-refuse-smoke,$drone" fence-land PASS
par_row rcfence_row "geofence: no-fence canary (arm)"                arm "qemu,fence-arm-canary"   fence    FAIL

# Off compiles out: the robot QEMU config with RC_INPUT=n and GEOFENCE=n,
# cargo arguments from tools/build/kconfig_to_cargo.py (which must drop exactly the
# two features), into target/generic/ so no row's kernel is touched. Zero
# warnings, and `llvm-nm` finds none of the subsystems' symbols
# (rc_safety / rc_link / geofence) in the ELF — after finding them in the
# default robot kernel of the same ISA, so a query gone blind cannot pass.
rcfence_off_row() { # rcfence_off_row <label> <rv|arm>
    local label="$1" isa="$2" defc cfg args tgt log out rc elf on_elf triple nmb n_on n_off
    # The Generic rows' target dir: same toolchain and dependencies, so cargo
    # reuses core/alloc and every crate and relinks only what the features
    # change, instead of a second build-std tree per ISA.
    local dir="$AZOS_OUT/target/generic"
    local re='rc_safety|rc_link|geofence'
    if [ "$isa" = rv ]; then
        defc="$GATE_ROBOT_DEFC_RV"; triple=riscv64imac-unknown-none-elf
        kbuild "qemu,use-robot" || return; on_elf="$KERNEL"
    else
        defc="$GATE_ROBOT_DEFC_A64"; triple=aarch64-unknown-none-softfloat
        a64_kbuild "qemu,use-robot" || { printf "  %-26s" "${label}..."; bad; echo "      aarch64 qemu kernel did not build"; return; }
        on_elf="$A64_KERNEL"
    fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR" "$dir"
    cfg="$dir/${defc}-off.config"; log="$CI_LOG_DIR/rcfence-off-${isa}.log"
    if ! sed -e 's/^CONFIG_RC_INPUT=y$/# CONFIG_RC_INPUT is not set/' \
             -e 's/^CONFIG_GEOFENCE=y$/# CONFIG_GEOFENCE is not set/' \
             "${REPO_ROOT}/config/defconfigs/${defc}.config" >"$cfg" \
       || ! printf '# CONFIG_RC_INPUT is not set\n# CONFIG_GEOFENCE is not set\n' >>"$cfg" \
       || ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
       || ! grep -q '^CONFIG_USE_ROBOT=y$' "$cfg" || grep -q '^CONFIG_RC_INPUT=y$\|^CONFIG_GEOFENCE=y$' "$cfg"; then
        bad; echo "      could not expand a ${defc} config with RC_INPUT=n GEOFENCE=n"; return
    fi
    args="$(python3 "${REPO_ROOT}/tools/build/kconfig_to_cargo.py" "$cfg")"
    tgt="${args%% --features*}"  # the build's target; its features come from KCONFIG_CONFIG (ci_cargo)
    if printf '%s' "$args" | qgrep -qE 'rc-input|geofence' \
       || ! printf '%s' "$args" | qgrep -q 'use-robot'; then
        bad; echo "      kconfig_to_cargo did not drop exactly rc-input and geofence: $args"; return
    fi
    if [ "$isa" = rv ]; then
        # shellcheck disable=SC2086
        out="$(KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$dir" "$CARGO" build --release \
            -p azos_kernel $tgt 2>&1)"; rc=$?
    else
        # shellcheck disable=SC2086
        out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" \
            CARGO_TARGET_DIR="$dir" "$CARGO" build --release -p azos_kernel $tgt \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' 2>&1)"; rc=$?
    fi
    printf '%s\n' "$out" >"$log"
    if [ "$rc" -ne 0 ]; then
        bad; grep -E "^error" "$log" | head -5 | sed 's/^/      /'; echo "      log kept: $log"; return
    fi
    if grep -E "^warning:" "$log" | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]|future version of Rust"; then
        bad; grep -E "^warning:" "$log" | head -5 | sed 's/^/      /'; echo "      log kept: $log"; return
    fi
    elf="$dir/${triple}/release/kernel"
    nmb="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
    n_on="$("$nmb" -C "$on_elf" 2>/dev/null | grep -cE "$re")"
    n_off="$("$nmb" -C "$elf" 2>/dev/null | grep -cE "$re")"
    if [ "${n_on:-0}" -eq 0 ]; then
        bad; echo "      the default robot kernel has no rc/geofence symbol: the query is blind"; return
    fi
    if [ "${n_off:-0}" -ne 0 ]; then
        bad; echo "      $n_off rc/geofence symbols in the RC_INPUT=n GEOFENCE=n kernel:"
        "$nmb" -C "$elf" | grep -E "$re" | head -5 | sed 's/^/      /'; return
    fi
    ok; echo "      default kernel: $n_on symbols; RC_INPUT=n GEOFENCE=n: 0"
    rm -f "$log"
}
par_row rcfence_off_row "rc/geofence: off compiles out (rv)"  rv
par_row rcfence_off_row "rc/geofence: off compiles out (arm)" arm
} # gate rows

# gate-slot: fuzz_canary_row 10
gate_rows_fuzz_canary_row() {
    # The ingress's checked-in inputs replay in the build with one check put back
    # (a fuzz target's own build, a target dir per feature): the replay must go red.
    fuzz_canary_row() { # <label> <spec> <feature>
        printf "  %-26s" "${1}..."
        local fuzz_out
        if fuzz_out="$(FUZZ_FEATURES="$3" bash "${REPO_ROOT}/tools/gate/fuzz.sh" check "$2" 2>&1)"; then
            bad; echo "      $3: the checked-in inputs of $2 stayed green"
        elif printf '%s\n' "$fuzz_out" | qgrep -q "replay of a checked-in input failed"; then
            ok
        else
            bad; printf '%s\n' "$fuzz_out" | sed -n 1,6p
        fi
    }
    host_job fuzz_canary_row "fuzz canary: estop any tag" estop-ingress:estop_ingress estop-ingress-no-mac-canary
    host_job fuzz_canary_row "fuzz canary: estop floor first" estop-ingress:estop_ingress estop-ingress-floor-before-mac-canary
    host_job fuzz_canary_row "fuzz canary: estop release gap" estop-ingress:estop_ingress estop-ingress-release-gap-canary
} # gate rows

# gate-slot: formal_kani_estop_ingress 10
gate_rows_formal_kani_estop_ingress() {
# Kani: the e-stop ingress's harnesses (crates/core/actuation/src/estop_ingress.rs, through
# tests/host/estop-ingress-tests): parse and step total over a 208-byte buffer, no Stop without
# a verified tag, the sequence floor moves only after one, and the step never releases. Same
# conditions as the row above: a directory outside the tree, every harness the file declares
# verified, Kani absent is a SKIP.
if ci_row_begin "formal: Kani estop ingress"; then
printf "  %-26s" "formal: Kani estop ingress..."
if ! "$CARGO" kani --version >/dev/null 2>&1; then
    skip_row; echo "SKIP (cargo kani not installed: nothing was verified)"
else
    kani_want="$(grep -c '#\[kani::proof\]' "${REPO_ROOT}/crates/core/actuation/src/estop_ingress.rs")"
    kani_cwd="$(mktemp -d)"
    kani_out="$(cd "$kani_cwd" && "$CARGO" kani -Z stubbing \
        --manifest-path "${REPO_ROOT}/tests/host/estop-ingress-tests/Cargo.toml" \
        --target-dir "$AZOS_OUT/target/kani-estop" 2>&1)"
    rmdir "$kani_cwd" 2>/dev/null
    if [ -n "$kani_want" ] && [ "$kani_want" -gt 0 ] \
       && printf '%s\n' "$kani_out" | qgrep -qF "Complete - ${kani_want} successfully verified harnesses, 0 failures, ${kani_want} total."; then
        ok
    else
        bad; echo "      expected ${kani_want:-?} verified harnesses; Kani said:"
        printf '%s\n' "$kani_out" | grep -E "^Checking harness|VERIFICATION|^Complete|^error|FAILURE" \
            | sed -n 1,20p | sed 's/^/        /'
    fi
fi
fi; ci_row_end

# Each canary puts one check of the ingress back and must turn exactly its harness red (the
# harness fails, and Kani names the failed check). A target dir per canary.
kani_estop_canary_row() { # <label> <feature> <harness>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    if ! "$CARGO" kani --version >/dev/null 2>&1; then
        skip_row; echo "SKIP (cargo kani not installed: nothing was verified)"
        return 0
    fi
    local cwd out
    cwd="$(mktemp -d)"
    out="$(cd "$cwd" && "$CARGO" kani -Z stubbing \
        --manifest-path "${REPO_ROOT}/tests/host/estop-ingress-tests/Cargo.toml" \
        --target-dir "$AZOS_OUT/target/kani-estop-$2" --features "$2" --harness "$3" 2>&1)"
    rmdir "$cwd" 2>/dev/null
    if printf '%s\n' "$out" | qgrep -qF "VERIFICATION:- FAILED" \
       && printf '%s\n' "$out" | qgrep -qF "Complete - 0 successfully verified harnesses, 1 failures, 1 total."; then
        ok; printf '%s\n' "$out" | grep -m1 "^Failed Checks" | cut -c1-200 | sed 's/^/      canary caught: /'
    else
        bad; echo "      $2: harness $3 did not fail alone"
        printf '%s\n' "$out" | grep -E "VERIFICATION|^Complete|^error" | sed -n 1,6p | sed 's/^/        /'
    fi
}
host_job kani_estop_canary_row "kani estop canary: any tag" estop-ingress-no-mac-canary no_stop_without_a_verified_tag
host_job kani_estop_canary_row "kani estop canary: floor first" estop-ingress-floor-before-mac-canary the_sequence_floor_moves_only_after_a_verified_tag
host_job kani_estop_canary_row "kani estop canary: arming" estop-ingress-no-arming-canary the_step_never_releases
host_job kani_estop_canary_row "kani estop canary: length" estop-ingress-length-canary parse_is_total_over_a_fixed_buffer
host_job kani_estop_canary_row "kani estop canary: release gap" estop-ingress-release-gap-canary \
    the_judge_hands_out_a_release_only_latched_with_the_option_and_once_per_gap
} # gate rows

# gate-slot: host_cfg_row 45
gate_rows_handles_decoder_mutants() {
host_job mutant_row "handles: a handler cuts the word canary" handle-handler-low-half
host_job mutant_row "handles: hosted admit cuts the word canary" handle-admit-low-half
host_job mutant_row "handles: a forged type is served canary" handle-forged-type-served
host_job mutant_row "handles: hosted admit ignores the kind canary" handle-admit-kind-ignored
} # gate rows

# gate-slot: host_cfg_row 362
gate_rows_handles_mask_host_rows() {
handle_mask_host_row() {
    local label="$1" feature="$2" filter="${3:-returned_handle_opens_in_domain}" out cfg="$ROW_DIR/handle-mask.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    cap_mask_cfg "$LX_ROBOT_PRIMARY_CONFIG" "$cfg" || { bad; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-mask-${feature:-plain}" \
        host_cargo out "$REPO_ROOT/tests/host/syscall-tests" test --release ${feature:+--features "$feature"} -- "$filter"
    if [ -n "$feature" ]; then
        if echo "$out" | qgrep -qE 'test result: FAILED\. 0 passed; 1 failed'; then ok; return; fi
    elif echo "$out" | qgrep -qE 'test result: ok\. 1 passed; 0 failed'; then ok; return
    fi
    bad; echo "$out" | grep -m6 -E '^error|test result|panicked at' | sed 's/^/      /'
}
host_job handle_mask_host_row "handles: masked syscall return" ""
host_job handle_mask_host_row "handles: skipped seal canary" cap-seal-skipped-canary
host_job handle_mask_host_row "handles: cross-Domain handler words" "" foreign_words_in_every_handler
host_job handle_mask_host_row "handles: receiver word" "" received_handle_matches_receiver
host_job handle_mask_host_row "handles: masked derive receipt" "" derive_returns_copy_identity
host_job handle_mask_host_row "handles: masked derive reply rollback" "" derive_reply_fault_releases_copy
host_job handle_mask_host_row "handles: masked startup roles" "" roles_are_sealed_per_child
host_job handle_mask_host_row "handles: masked IRQ binding" "" delegated_binding_acks
host_job handle_mask_host_row "handles: skipped IRQ seal canary" cap-seal-skipped-canary delegated_binding_acks
} # gate rows

# gate-slot: host_cfg_row 185
gate_rows_estop_races_canaries() {
host_job host_canary_row "payload: stop after check canary" behavior-tests payload-no-look-canary payload_stop_after_check
host_job host_canary_row "payload: stop and release canary" behavior-tests payload-no-look-canary payload_stop_and_release
host_job host_canary_row "estop: write look canary" behavior-tests stop-look-skipped-canary write_then_fence_then_look
host_job host_canary_row "motor: stop after check canary" behavior-tests stop-look-skipped-canary wheel_stop_after_check
host_job host_canary_row "motor: stop and release canary" behavior-tests stop-look-skipped-canary wheel_stop_and_release
host_job host_canary_row "motor: stale arming canary" behavior-tests stale-arming-canary old_arming_reads_as_stop
host_job host_canary_row "motor: loop read canary" behavior-tests stale-arming-canary loop_reads_every_stop
host_job host_canary_row "esc: stop after check canary" behavior-tests esc-no-look-canary esc_stop_after_check
host_job host_canary_row "esc: arm across stop canary" behavior-tests esc-arm-recheck-canary arm_across_stop_release
host_job host_canary_row "estop: stamp spend order canary" actuation-tests estop-spend-after-hooks-canary release_inside_stop_keeps_stamp
host_job host_canary_row "estop: stop device fence canary" actuation-tests estop-stop-unfenced-canary stop_fences_before_providers
host_job host_canary_row "speculative: chain across stop canary" actuation-tests spec-chain-survives-stop-canary chain_held_across_stop_dropped
host_job host_canary_row "speculative: sweep stopped chain canary" actuation-tests spec-chain-survives-stop-canary sweep_drops_stopped_chain
host_job host_canary_row "receipt: before the op canary" actuation-tests receipt-before-op-canary receipt_follows_the_op
host_job host_canary_row "receipt: unlanded op canary" actuation-tests receipt-before-op-canary unlanded_op_no_receipt
host_job host_canary_row "estop: interrupt latch canary" actuation-tests isr-latch-skipped-canary isr_latch_holds
host_job mutant_row "watchdog: stalled loop stops nothing canary" watchdog-act-lost
host_job mutant_row "watchdog: second CPU stops nothing canary" watchdog-peer-act-lost
host_job mutant_row "watchdog: stall bound not kept canary" watchdog-bounds-lost
host_job mutant_row "watchdog: fed over a stall canary" watchdog-fed-while-stalled
host_job mutant_row "watchdog: no landing asked canary" watchdog-land-lost
host_job mutant_row "watchdog: wheels kept under a dead flight loop canary" watchdog-ground-kept
host_job mutant_row "watchdog: robot sets no bounds canary" watchdog-robot-unwatched
host_job mutant_row "motor: exec leaves the wheel turning canary" exec-wheel-keeps-turning
host_job mutant_row "motor: ring drive after the exec's stop canary" exec-late-ring-drive
host_job mutant_row "motor: lost commander not reported canary" commander-loss-unsaid
host_job mutant_row "motor: drive past a taken capability stays canary" motor-late-drive-kept
host_job mutant_row "motor: drive of an ended task stays canary" motor-late-drive-of-ended-kept
host_job mutant_row "motor: commit past a taken capability stays canary" motor-late-commit-kept
host_job mutant_row "motor: ring drive after the exit's stop canary" exit-late-ring-drive
host_job mutant_row "fence: drone does not land canary" geofence-land-ignored
host_job mutant_row "fence: any robot lands canary" geofence-land-any-type
host_job mutant_row "fence: landing holds nothing canary" geofence-land-no-hold
host_job mutant_row "fence: no landing asked canary" geofence-land-no-request
host_job mutant_row "fence: holds stay after the landing canary" geofence-land-no-lift
host_job mutant_row "fence: holds lift too early canary" geofence-lift-early
host_job mutant_row "fence: landing recorded as a latch canary" geofence-land-record-latch
host_job mutant_row "fence: landing recorded each tick canary" geofence-land-repeats-record
host_job mutant_row "landing: a stall end lifts its holds canary" landing-hold-lifted-by-stall
host_job mutant_row "fence: longitude not scaled canary" fence-longitude-unscaled
host_job mutant_row "fence: long way round the antimeridian canary" fence-antimeridian-long-way
host_job mutant_row "safety: tilt limit ten times wide canary" tilt-tenfold
host_job mutant_row "drone: both sticks land it canary" lean-capped-per-axis
host_job mutant_row "drone: tilt read from thrust canary" drone-tilt-by-accelerometer
host_job mutant_row "drone: tilt read from roll alone canary" drone-tilt-roll-alone
host_job mutant_row "drone: doubt lands a stick flight canary" drone-doubt-takes-the-pilot
host_job mutant_row "drone: first level lands a stick flight canary" drone-first-level-lands
host_job mutant_row "drone: spun up on the ground canary" drone-spun-up-on-ground
host_job mutant_row "drone: overturned keeps its motors canary" drone-overturned-spins
host_job mutant_row "drone: cut while it tumbles canary" drone-overturned-moving
host_job mutant_row "drone: a battery sag lands it canary" drone-sag-lands
host_job mutant_row "drone: steep lean read as a fall canary" drone-descent-reads-as-fall
host_job mutant_row "drone: lost link spins it up canary" drone-link-loss-on-ground
host_job mutant_row "drone: contained panic lands nothing canary" drone-panic-unlanded
host_job mutant_row "esc: full recorder read as a dead ESC canary" esc-full-recorder-fails
host_job mutant_row "esc: raise with no record canary" esc-full-recorder-unrecorded
host_job mutant_row "esc: no descent on a full recorder canary" esc-full-recorder-no-descent
host_job mutant_row "drone: degrade cuts the motors canary" drone-motors-capped
host_job mutant_row "drone: e-stop does not cut canary" drone-estop-ignored
host_job mutant_row "drone: rule taken by every robot canary" drone-wheels-uncut
host_job mutant_row "drone: degrade order not landed canary" drone-degrade-unlanded
host_job mutant_row "drone: low confidence not landed canary" drone-doubt-unlanded
host_job mutant_row "drone: sensor verdict thrown away canary" drone-verdict-unread
host_job mutant_row "drone: one pass lands it canary" drone-verdict-first-pass
host_job mutant_row "drone: no landing asked canary" drone-landing-unasked
host_job mutant_row "drone: a cause recorded each pass canary" drone-landing-each-pass-recorded
host_job mutant_row "drone: arms outside its fence canary" drone-arms-outside
host_job mutant_row "drone: arms into a landing canary" drone-arms-degraded
host_job mutant_row "drone: arm refused in the air canary" drone-refusal-disarms
host_job mutant_row "drone: arm gate asks the latch alone canary" drone-arm-gate-latch-only
host_job mutant_row "drone: enforcer never lands it canary" drone-pass-uncalled
host_job mutant_row "flight: armed under a stop canary" flight-stays-armed-under-stop
host_job mutant_row "flight: a stop read as a failure canary" flight-stop-read-as-failure
host_job mutant_row "flight: ended failure bars the release canary" flight-failure-held-on-ground
host_job host_canary_row "estop: interrupt latch hooks canary" actuation-tests isr-hooks-lost-canary isr_latch_hooks_at_release
host_job host_canary_row "estop: write permit canary" behavior-tests stop-look-skipped-canary permit_older_than_arming
host_job host_canary_row "motor: permit before entry canary" behavior-tests stop-look-skipped-canary wheel_permit_before_entry
host_job host_canary_row "estop: write preempted canary" behavior-tests write-preemptible-canary write_and_look_not_preempted
host_job host_canary_row "payload: outputs claimed canary" behavior-tests payload-unclaimed-canary payload_outputs_claimed
host_job host_canary_row "esc: channels claimed canary" behavior-tests esc-unclaimed-canary esc_channels_claimed
host_job host_canary_row "speculative: stop between steps canary" actuation-tests spec-chain-survives-stop-canary stop_between_commit_steps
host_job host_canary_row "estop: release during stall canary" actuation-tests isr-latch-keeps-number-canary release_during_stall_refused
host_job host_canary_row "estop: stop holds lifted canary" actuation-tests stop-holds-kept-canary release_lifts_stop_holds
host_job host_canary_row "estop: stall holds canary" actuation-tests stop-holds-kept-canary stall_keeps_holds_until_beat
host_job host_canary_row "watchdog: flight stall canary" actuation-tests stall-cuts-flight-canary ground_stall_in_flight_lands
host_job host_canary_row "watchdog: unarmed flight canary" actuation-tests flight-unarmed-judged-canary disarmed_flight_not_judged
host_job host_canary_row "watchdog: ground stall unarmed canary" actuation-tests flight-unarmed-judged-canary ground_stall_unarmed_cuts
host_job host_canary_row "estop: taken land clock canary" actuation-tests land-taken-no-clock-canary taken_land_has_a_clock
host_job host_canary_row "watchdog: land cancel calm canary" actuation-tests land-cancel-uncalm-canary cancel_waits_for_calm
host_job host_canary_row "watchdog: land cancel hold canary" actuation-tests land-cancel-no-hold-canary cancel_gesture_must_be_held
host_job host_canary_row "watchdog: land cancel centre canary" actuation-tests land-cancel-uncentred-canary cancel_hands_over_centred
host_job host_canary_row "estop: landing holds canary" actuation-tests ground-hold-skipped-canary landing_holds_ground_outputs
host_job host_canary_row "estop: flusher stall record canary" actuation-tests stall-record-in-tick-canary flusher_pass_records_stall
host_job host_canary_row "motor: held wheel released canary" syscall-tests held-reheld-canary brake_after_release_unheld
host_job host_canary_row "motor: ground hold lifted canary" syscall-tests held-reheld-canary ground_hold_lift_unheld
host_job host_canary_row "motor: lift in containment canary" syscall-tests held-reheld-canary lift_in_containment_unheld
host_job host_canary_row "motor: stop after unhold canary" syscall-tests held-reheld-canary stop_after_unhold_reheld
host_job mutant_row "protection unread is absent canary" protection-unread-is-absent
host_job mutant_row "protection unread unsaid canary" protection-unread-unsaid
host_job mutant_row "protection head of word canary" protection-head-of-word
host_job mutant_row "protection saturates canary" protection-saturates
host_job mutant_row "stop pin any number canary" stop-pin-any-number
host_job mutant_row "watchdog without ceiling canary" watchdog-without-ceiling
host_job mutant_row "net mask any canary" net-mask-any
host_job mutant_row "protection set unchecked canary" protection-set-unchecked
host_job mutant_row "protection line dropped canary" protection-line-dropped
host_job mutant_row "protection line cut canary" protection-line-cut
host_job mutant_row "protection line without value canary" protection-line-without-value
host_job mutant_row "rejected file lost nothing canary" rejected-file-lost-nothing
host_job mutant_row "boot goes on unprotected canary" boot-goes-on-unprotected
host_job mutant_row "boot names no key canary" boot-names-no-key
host_job mutant_row "unwatched pin goes on canary" unwatched-pin-goes-on
host_job mutant_row "refused topology goes on canary" refused-topology-goes-on
host_job mutant_row "unread pin goes on canary" unread-pin-goes-on
host_job mutant_row "tick rate blank unread canary" tick-rate-blank-unread
host_job mutant_row "network keys latch every build canary" network-keys-latch-every-build
host_job mutant_row "network stop goes on canary" network-stop-goes-on
host_job mutant_row "protection later equals canary" protection-later-equals
host_job mutant_row "protection comment cuts canary" protection-comment-cuts
host_job mutant_row "byte order mark in key canary" byte-order-mark-in-key
host_job mutant_row "no release unsaid canary" no-release-unsaid
host_job host_canary_row "motor: held brake canary" syscall-tests held-brake-refused-canary held_wheel_takes_brake
host_job host_canary_row "receipt: move before op canary" actuation-tests move-receipt-after-op-canary move_receipt_before_op
host_job host_canary_row "estop: late write after the stop canary" actuation-tests stop-look-skipped-canary stop_before_the_write
host_job host_canary_row "estop: late write before its look canary" actuation-tests stop-look-skipped-canary stop_between_write_and_look
host_job mutant_row "estop: provider stop before the latch canary" stop-writes-before-latch
host_job mutant_row "hotplug: CPU 0 watcher taken canary" hotplug-takes-boot-cpu
host_job mutant_row "watchdog: CPU 0 waits for CPU 1 canary" watcher-zero-defers
} # gate rows

# gate-slot: ktest_row 60
gate_rows_ktest_stop_order() {
    # A writer and a stop on two CPUs (kernel/src/boot/stop_ktests.rs): with the writer's look compiled out, the write made after the stop stays.
    par "ktest stop order look canary (rv)" ktest_row "ktest stop order look canary (rv)" rv ",stop-look-skipped-canary" "effect_a_late_write_never_outlasts_the_stop"
    par "ktest stop order look canary (arm)" ktest_row "ktest stop order look canary (arm)" arm ",stop-look-skipped-canary" "effect_a_late_write_never_outlasts_the_stop"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 170
gate_rows_x86_ktest_stop_order() {
    par "ktest stop order look canary (x86)" x86_ktest_row "ktest stop order look canary (x86)" ",stop-look-skipped-canary" "effect_a_late_write_never_outlasts_the_stop"
} # gate rows
