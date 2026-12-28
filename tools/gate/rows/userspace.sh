# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: host_cfg_row 850
gate_rows_nicq_need_wakeup_mutants_userspace() {
host_job mutant_row "libsys: every push kicks canary" nicq-publish-always-kicks
host_job mutant_row "libsys: refused kick forgotten canary" libsys-kick-forgotten
} # gate rows

# gate-slot: entropy_process_row 10
gate_rows_entropy_process_row() {
# ABITEST reads the one-byte mode from its private disk. The two boots
# differ only in virtio-rng, so a permissive weak draw cannot pass as strong.
entropy_process_row() { # <label> <isa> <S|W>
    local isa="$2" mode="$3" base="$ROW_DIR/process-random-$2-$3" rng=no
    local sel="CONFIG_ENTROPY_CPU_SOURCE_OFF=y,CONFIG_ENTROPY_JITTER_SOURCE_OFF=y,CONFIG_ENTROPY_SEED_SOURCE_OFF=y"
    local ENTSEED_RV_KERNEL="$base.kernel" ENTSEED_A64_IMG="$base.kernel"
    local stop='\[ABITEST\] (ALL PASSED|FAILED:)'
    local src="$AZOS_OUT/build/disk-abitest.img" marker='strict unseeded draw refused intact'
    local -a devices=()
    [ "$isa" = x86_64 ] || sel="$sel,CONFIG_ENTROPY_DT_SEED_OFF=y"
    sel="$sel,CONFIG_ENTROPY_UNSEEDED_WAIT_MS=50"
    if [ "$mode" != W ]; then
        rng=yes; devices=(-device virtio-rng-device); marker='parent rekeys from its held Entropy handle'
    fi
    printf "  %-26s" "${1}..."
    case "$isa" in
        riscv64) kbuild "qemu,$sel" && cp "$KERNEL" "$base.kernel" ;;
        aarch64) src="$AZOS_OUT/build/disk-aarch64-abitest.img"
                 a64_kbuild "qemu,$sel" && cp "$A64_IMG" "$base.kernel" ;;
        x86_64) src="$AZOS_OUT/build/disk-x86_64-abitest.img"
                x86_kbuild "$sel" "$base.kernel" ;;
    esac || { bad; echo "      could not prepare $isa kernel"; return; }
    row_disk "$src" "$base.img" && printf '%s' "$mode" | mcopy -o -i "$base.img" - ::ENTROPY.TST ||
        { bad; echo "      could not prepare $isa ABITEST disk"; return; }
    par_ready
    if [ "$isa" = x86_64 ]; then
        x86_qemu "$base.kernel" "$base.log" 150 "$stop|KERNEL PANIC|\[X86-TRAP\]" -smp 2 \
            -global virtio-mmio.force-legacy=false -drive "file=$base.img,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            ${devices[@]+"${devices[@]}"} || return
    else
        entseed_boot "$isa" "$base.img" "$base.log" "$rng" "$stop" 300
    fi
    rm -f "$base.img" "$base.kernel" "$base.kernel.features"
    if grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled|\[X86-TRAP\]|\[ABITEST\]  FAIL' "$base.log"; then
        bad; echo "      guest fault: $base.log"; return
    fi
    if grep -aqF '[ABITEST]   ok   three distinct process streams' "$base.log" &&
         grep -aqF "[ABITEST]   ok   $marker" "$base.log" &&
         grep -aqF '[ABITEST] ALL PASSED' "$base.log"; then
        ok; rm -f "$base.log"
    else
        bad; echo "      $isa process random verdict missing or failed: $base.log"
    fi
}
} # gate rows

# gate-slot: shell_help_row 10
gate_rows_shell_help_row() {
# ── The console answers a command (shell input path) ─────────────────────────
#
# Every other row only reads what the kernel prints. This one TYPES: it boots,
# waits for the recovery console's prompt, writes `help\r` to QEMU's stdin (the
# `-nographic` serial), and requires a line only `cmd_help` prints.
#
# Why it exists: on riscv64 the shell never answered. `kernel_main`'s driver-
# registry smoke called `UartDriver::init` -> `uart::init()` a second time,
# after the boot hook had enabled the RX interrupt; the 16550 re-init wrote
# IER = 0 while `IRQ_MODE` stayed set, so `can_read()` polled a ring buffer the
# ISR never filled again and typed bytes sat in the FIFO. `uart::init()` now
# programs the device once. Canary: drop that guard in crates/drivers/console/src/
# uart.rs and the riscv64 row goes red with "echoed: no". The
# aarch64 kernel calls `uart::enable_irq()` too (PL011 RX interrupt, INTID from
# the DTB), so its shell reads the ring the RX ISR fills and that canary now
# applies to it as well (not re-run on aarch64). The aarch64 branch
# types PACED, one byte per 50 ms (see the AIA row's comment for why never a
# flood); the riscv64 branch is unchanged.
#
# stdin is a fifo whose write end this shell holds open on fd 9 for the whole
# boot: QEMU's stdio backend must not see EOF between the prompt and the
# write. `exec 9>` blocks until QEMU has opened the read end, so the order
# below (QEMU in the background first) is required. The kernel is copied per
# row, as the other QEMU rows do. Marker: the help table's own `help` entry —
# the boot banner's "type 'help' for commands" does not match it.
shell_help_row() { # shell_help_row <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log fifo kcopy src
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; fifo="$CI_LOG_DIR/${slug}.fifo"; kcopy="$CI_LOG_DIR/${slug}-kernel"
    rm -f "$log" "$fifo" "$kcopy"
    if [ "$isa" = rv ]; then src="$KERNEL"; else src="$A64_IMG"; fi
    if [ ! -f "$src" ]; then bad; echo "      not built: $src"; return; fi
    cp "$src" "$kcopy"
    if ! mkfifo "$fifo"; then bad; echo "      mkfifo failed: $fifo"; rm -f "$kcopy"; return; fi
    par_ready
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 <"$fifo" >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" <"$fifo" >"$log" 2>&1 &
    fi
    local pid=$! i=0 sent=0 last_send=0 verdict="" e
    exec 9>"$fifo"
    while [ "$i" -lt 120 ]; do
        if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then verdict=crash; break; fi
        if grep -aqF "help              - this message" "$log" 2>/dev/null; then verdict=pass; break; fi
        kill -0 "$pid" 2>/dev/null || { verdict=exited; break; }
        # Send once the prompt is up, then again every 5 s (at most 3 sends):
        # a line typed while the shell is between prompts is still read, so a
        # resend only covers a byte lost before the shell existed.
        if grep -aqE "$RECOVERY_PROMPT_RE" "$log" 2>/dev/null && [ "$sent" -lt 3 ]; then
            if [ "$sent" -eq 0 ] || [ "$((i - last_send))" -ge 10 ]; then
                if [ "$isa" = rv ]; then
                    ( printf 'help\r' >&9 ) 2>/dev/null
                else
                    ( for b in h e l p; do printf '%s' "$b"; sleep 0.05; done; printf '\r' ) >&9 2>/dev/null
                fi
                sent=$((sent + 1)); last_send=$i
            fi
        fi
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    exec 9>&-
    rm -f "$fifo" "$kcopy"
    case "$verdict" in
        pass) ok; rm -f "$log" ;;
        crash) bad; echo "      the kernel crashed:"
               grep -a -m3 -iE "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's/^/      /'
               echo "      full log kept: $log" ;;
        *) bad
           if ! grep -aqE "$RECOVERY_PROMPT_RE" "$log"; then
               echo "      no recovery prompt within 60 s (verdict: ${verdict:-timeout})"
           else
               # `readline` echoes each accepted byte, so an echoed `help`
               # separates "input never reached the shell" from "the command
               # ran and its output was lost".
               if tr -d '\r' <"$log" | qgrep -aqE "(^|$RECOVERY_PROMPT_RE)help$"; then e=yes; else e=no; fi
               echo "      prompt seen, sent 'help\\r' ${sent}x, no help table; echoed: $e"
           fi
           tail -3 "$log" | tr -d '\r' | sed 's/^/      /'
           echo "      full log kept: $log" ;;
    esac
}
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 20
gate_rows_hyp_r1_no_secondary_canary_arm() {
par "hyp: R1 no-secondary canary (arm)" hyp_monitor_row "hyp: R1 no-secondary canary (arm)" "hyp-no-secondary-init-canary" canary "[BOOT] EL2:        monitor up (abi 1, PEs 4)"
} # gate rows

# gate-slot: aarch64_kernel_boots_on_cortex_a53_8_0 20
gate_rows_aarch64_shell_answers_help() {
# covers: recovery:help good
par "aarch64 shell answers help" shell_help_row "aarch64 shell answers help" arm
} # gate rows

# gate-slot: aarch64_userspace_row 10
gate_rows_aarch64_userspace_row() {
aarch64_userspace_row() {
    local label="aarch64 userspace"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if [ -n "${A64_USERSPACE_TABLE_FAILED:-}" ]; then
        bad; echo "      $AZOS_OUT/build/image_hashes_aarch64.rs was not generated"; return
    fi
    if [ ! -f "$A64_IMG" ]; then bad; echo "      not built: $A64_IMG"; return; fi

    if ! try_disk $AZOS_OUT/build/disk-aarch64.img $AZOS_OUT/build/disk-aarch64-systest.img; then
        bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64.img \
$AZOS_OUT/build/disk-aarch64-systest.img"
        return
    fi

    # Boot a COPY of the kernel image and a COPY of each disk image — the
    # guest writes FAT32 (BOOTMETA/log files), so reusing an image across
    # runs, or across the two boots this row makes, breaks the second one.
    local img_copy="$CI_LOG_DIR/kernel-aarch64-userspace.img"
    cp "$A64_IMG" "$img_copy"

    # ── Boot 1: hello ────────────────────────────────────────────────────
    local hello_disk="$CI_LOG_DIR/disk-aarch64-hello.img"
    row_disk $AZOS_OUT/build/disk-aarch64.img "$hello_disk"
    local systest_disk="$CI_LOG_DIR/disk-aarch64-systest.img"
    row_disk $AZOS_OUT/build/disk-aarch64-systest.img "$systest_disk"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$hello_disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        a64_hello_reaped "$log" && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        grep -aq "FAILED:" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      hello: the kernel took an exception"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if grep -aq "FAILED:" "$log" 2>/dev/null; then
        bad; echo "      hello: the boot log reported a failure:"
        grep -a "FAILED:" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "Hello from user-space!" "$log" 2>/dev/null; then
        bad; echo "      hello: its write() output never appeared"
        echo "      log kept: $log"; return
    fi
    if ! a64_hello_reaped "$log"; then
        bad; echo "      hello (tid=$(a64_hello_tid "$log")): exited but was never \
reaped (do_schedule's Zombie arm never ran)"
        echo "      log kept: $log"; return
    fi
    rm -f "$log"

    # ── Boot 2: syscall_test ────────────────────────────────────────────
    local log2="$CI_LOG_DIR/aarch64-userspace-systest.log"
    rm -f "$log2"
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$systest_disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log2" 2>&1 &
    pid=$!; i=0
    while [ "$i" -lt 60 ]; do
        grep -aqF "[SYSCALL_TEST] ALL PASSED" "$log2" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log2" 2>/dev/null && break
        grep -aq "FAILED:" "$log2" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log2" 2>/dev/null; then
        bad; echo "      syscall_test: the kernel took an exception"
        grep -a "AARCH64-TRAP" "$log2" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log2"; return
    fi
    if ! grep -aqF "[SYSCALL_TEST] ALL PASSED" "$log2" 2>/dev/null; then
        bad; echo "      syscall_test: did not print ALL PASSED"
        grep -a "SYSCALL_TEST\]" "$log2" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log2"; return
    fi

    ok; rm -f "$log2"
}
par "aarch64 userspace" aarch64_userspace_row
} # gate rows

# gate-slot: aarch64_abitest_row 10
gate_rows_aarch64_abitest_row() {
# aarch64 abitest: every check the binary has, on two machines.
#   aarch64 abitest                  the gate's kernel on `-cpu max`: as many checks as `abitest_verdict` states, none failed
#   aarch64 abitest, cortex-a76      the same on the CPU of the Pi 5, which has no FEAT_BBM level 2, with MM_ANON_RUNS: a 64 KiB
#                                    run is split by break-before-make under a kernel copy from it (`check_parked_walk`), a
#                                    path no boot on `-cpu max` takes
#   ... parked walk canary           `parked-walk-waits-canary`: the copy waits for the parked word and the machine hangs in
#                                    that check, so its start line is the last thing abitest prints
aarch64_abitest_row() { # aarch64_abitest_row <label> <cpu> <smp> <features> <PASS|HANG>
    local label="$1" cpu="$2" smp="$3" feats="$4" expect="$5" log="$ROW_DIR/console.log"
    printf "  %-26s" "${label}..."
    if ! a64_kbuild "$feats"; then
        bad; echo "      aarch64 kernel (--features $feats) did not build"; return
    fi
    local img_copy="$ROW_DIR/kernel.img" disk_copy="$ROW_DIR/disk.img"
    cp "$A64_IMG" "$img_copy"
    row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$disk_copy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu "$cpu" -smp "$smp" -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false -device virtio-rng-device \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    # `[0-9]+ check(s) run` is NOT the last line abitest prints — `FAILED: N
    # check(s)` (when N>0) follows it. Killing on the FIRST match races that
    # second line: caught once, empty `fail_lines` on a run that genuinely
    # failed. Waited out with one extra settle poll below instead of trusted.
    while [ "$i" -lt 120 ]; do
        grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img_copy" "$disk_copy"
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception:"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if [ "$expect" = HANG ]; then
        local last; last="$(grep -a '\[ABITEST\]' "$log" | tr -d '\r' | sed -n '$p')"
        if [ "$last" = "[ABITEST] parked walk: start" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      the canary did not hang in the parked walk; abitest's last line: ${last:-none}"
        echo "      log kept: $log"; return
    fi
    # The page-table free check (riscv64's "mem quota lets real work through"
    # row carries it too): on this ISA it sees the freeing PE's own TTBR0_EL1.
    # Canary, run by hand: `qemu,exit-satp-canary` prints it at every exit.
    if grep -aq "\[MM\] page-table root" "$log" 2>/dev/null; then
        bad; echo "      a teardown found its root still live:"
        grep -a -m3 "\[MM\] page-table root" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local why; why="$(abitest_verdict "$log")"
    if [ -z "$why" ] && ! grep -aqF '[ABITEST]   ok   file move: after its sender is reaped, the moved file reads its bytes' "$log"; then
        why="abitest did not read the file moved by IPC after reaping its sender"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "aarch64 abitest" aarch64_abitest_row "aarch64 abitest" max,pauth=on 2 qemu PASS
par "aarch64 abitest, cortex-a76" aarch64_abitest_row "aarch64 abitest, cortex-a76" cortex-a76 4 qemu,CONFIG_MM_ANON_RUNS=y PASS
par "aarch64 abitest, cortex-a76 parked walk canary" aarch64_abitest_row "aarch64 abitest, cortex-a76 parked walk canary" \
    cortex-a76 4 qemu,CONFIG_MM_ANON_RUNS=y,azos_mm/parked-walk-waits-canary HANG
} # gate rows

# gate-slot: aarch64_captest_group 10
gate_rows_aarch64_captest_group() {
# The captest boot, and the two rows that read its log: one job.
aarch64_captest_group() {
    aarch64_captest_row
    sensor_ts_captest_row "aarch64 sensors: stamped read" "$ROW_DIR/aarch64-captest.log"
    captest_log_rows "aarch64 " "$ROW_DIR/aarch64-captest.log"
    aarch64_ring3_irq_row
    # The rows after this one boot the plain kernel, not the one with captest's
    # row (it needs four CPUs). A parallel job has its own copy of the kernel.
    [ -n "$PAR_JOB" ] || a64_kbuild "qemu"
}
par "aarch64 captest" aarch64_captest_group
par "aarch64 captest masked handles" aarch64_captest_row "aarch64 captest masked handles"

# The same canary on aarch64: the captest boot with `canary=frame-blank`.
aarch64_frame_canary_group() {
    local log="$CI_LOG_DIR/aarch64-frame-canary.log" img="$CI_LOG_DIR/kernel-aarch64-frame-canary.img" disk="$CI_LOG_DIR/disk-aarch64-frame-canary.img"
    rm -f "$log"
    printf "  %-26s" "aarch64 frame canary boot..."
    if ! a64_kbuild "qemu,captest-row" || ! try_disk $AZOS_OUT/build/disk-aarch64-captest.img; then
        bad; echo "      the aarch64 captest kernel or disk did not build"; return
    fi
    cp "$A64_IMG" "$img"; row_disk $AZOS_OUT/build/disk-aarch64-captest.img "$disk"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$img" \
        -append canary=frame-blank -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 90 ]; do
        grep -aqF "CAPTEST]  FAIL  frame is a JPEG" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$img" "$disk"
    ok
    captest_canary_verdict "aarch64 frame reaches ring 3 canary" "$log" "${CAPTEST_FRAME_CANARY[@]}"
    [ -n "$PAR_JOB" ] || a64_kbuild "qemu"
}
par "aarch64 frame canary" aarch64_frame_canary_group
} # gate rows

# gate-slot: exit_storm_row 10
gate_rows_exit_storm_row() {
# ── exit: the parent's wait returns after the child's teardown, BOTH ISAs ───
#
# EXIT2. `task_exit_with_code` publishes the exit notice AFTER the
# exit hook and the address-space teardown (Linux's `exit_mm` before
# `exit_notify`), so a parent that reaps and forks again never races a
# half-torn-down child. abitest's `check_exit_storm` starts 64 children one at
# a time (`SYS_SPAWN_EX`), reaps each with `waitpid` (sleeping between looks),
# and prints the free pages missing after it and the kernel's exit-path counters
# (`metrics/exits` of the admin introspection region) around the storm on one line:
#
#   exit storm: spawns=64 reaped=64 exit_teardowns=+N reuse=0 early=0 short=0
#
# Every number is read back: N >= 64 (each child freed its own address space
# on its exit path), `reuse` 0 (no slot claim found a previous tenant's
# address space: the fallback), `early` 0 (no notice published while
# its task still held its address space), `short` 0 (no free page missing after
# the storm).
#
# Canaries, run by hand on both ISAs: `note_exit` moved back
# above the exit hook -> `early=64`; an early
# `return` in `release_address_space_at_exit` -> `exit_teardowns=+0 reuse=64`.
exit_storm_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 180 ]; do
        grep -aqF "[ABITEST] exit storm: spawns=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if grep -aq "\[MM\] page-table root" "$log" 2>/dev/null; then
        bad; echo "      a teardown found its root still live:"
        grep -a -m3 "\[MM\] page-table root" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[ABITEST\] exit storm: spawns=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      abitest never printed its exit-storm line"
        echo "      log kept: $log"; return
    fi
    num() { printf '%s\n' "$line" | sed -n "s/.* $1=+\{0,1\}\([0-9][0-9]*\).*/\1/p"; }
    local spawns reaped exits reuse early short
    spawns="$(num spawns)"; reaped="$(num reaped)"; exits="$(num exit_teardowns)"
    reuse="$(num reuse)"; early="$(num early)"; short="$(num short)"
    if [ "${spawns:-x}" = 64 ] && [ "${reaped:-x}" = 64 ] && [ "${exits:-0}" -ge 64 ] 2>/dev/null \
        && [ "${reuse:-x}" = 0 ] && [ "${early:-x}" = 0 ] && [ "${short:-x}" = 0 ]; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want spawns=64 reaped=64 exit_teardowns>=+64 reuse=0 early=0 short=0, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par "exit: notice after teardown" exit_storm_row "exit: notice after teardown" rv
par "aarch64 exit notice order" exit_storm_row "aarch64 exit notice order"  arm

# An unreaped child's exit notice is kept until its parent
# reaps it or exits, as Linux keeps a zombie. The notice table has one entry
# per task slot and a child with a parent is created only while the queued
# notices leave a slot for it (`exit_note::admits`), so no notice is dropped:
# a parent that never waits gets its next child refused. abitest's
# `check_unreaped_children_are_kept` starts children that exit at once, reaps
# none until a spawn is refused, then reaps each by name:
#
#   zombies: spawned=N refused=yes reaped=N drops=0 refusals=+K
#
# Read back: refused, reaped = spawned > 0, drops (`metrics/exits/notice_drops`) 0,
# refusals (`metrics/exits/notice_refusals`) >= 1. Canary, by hand on both ISAs
# `exit_note::admits` answering true -> refused=no, spawned=512,
# reaped < 512, drops > 0.
zombie_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[ABITEST] zombies: spawned=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[ABITEST\] zombies: spawned=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      abitest never printed its zombies line"
        echo "      log kept: $log"; return
    fi
    znum() { printf '%s\n' "$line" | sed -n "s/.* $1=+\{0,1\}\([0-9][0-9]*\).*/\1/p"; }
    local spawned reaped drops refusals
    spawned="$(znum spawned)"; reaped="$(znum reaped)"; drops="$(znum drops)"; refusals="$(znum refusals)"
    if printf '%s\n' "$line" | qgrep -qF " refused=yes " \
        && [ "${spawned:-0}" -ge 1 ] 2>/dev/null && [ "${reaped:-x}" = "$spawned" ] \
        && [ "${drops:-x}" = 0 ] && [ "${refusals:-0}" -ge 1 ] 2>/dev/null; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want refused=yes reaped=spawned>0 drops=0 refusals>=+1, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par_row zombie_row "exit: unreaped notices kept" rv
par_row zombie_row "aarch64 unreaped notices"    arm

# ── plan item 7: a killed client reaches its exit path, BOTH ISAs ───────────
#
# Every per-client release (ports, shm, fast-IPC slots, sockets, fds)
# runs from the exit hook, so a forced kill that leaves its target blocked
# releases nothing. ipctest's phase K starts children that block where nothing
# will wake them (a futex wait with no deadline, a port wait, an idle
# fast-IPC accept, a 30 s sleep), force-stops each (reason TEST), and reads
# the status it is reaped with within 3 s:
#
#   [IPCTEST] killed waits: notify=402653191 port=402653191 accept=402653191 sleep=402653191
#
# (402653191 is the exit note `Stopped { forced: true, reason: TEST }`.)
# -1 is a child the kill never ended. The row reads the line, not the run's
# verdict: phase A after it has a stall detector of its own (`userspace: IPC`).
#
# Canaries, run by hand (plan item 7 report; on riscv64 the unfixed kernel
# read -1 for all four, the same children run from abitest):
# `--features qemu,kill-wake-timer-only-canary` -> port=-1 accept=-1 (rv);
# `kill-reblock-canary` -> all four -1 (rv, arm).
dead_client_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-ipctest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[IPCTEST] killed waits: notify=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[IPCTEST\] killed waits: notify=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      ipctest never printed its killed-waits line"
        echo "      log kept: $log"; return
    fi
    num() { printf '%s\n' "$line" | sed -n "s/.* $1=\(-\{0,1\}[0-9][0-9]*\).*/\1/p"; }
    local w=402653191
    if [ "$(num notify)" = $w ] && [ "$(num port)" = $w ] && [ "$(num accept)" = $w ] \
        && [ "$(num sleep)" = $w ]; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want notify=$w port=$w accept=$w sleep=$w, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par "kill: dead client released" dead_client_row "kill: dead client released" rv
par "aarch64 dead client"        dead_client_row "aarch64 dead client"        arm
} # gate rows

# gate-slot: sysabi_canary_row 10
gate_rows_sysabi_canary_row() {
# ── sysabi: the native syscall register contract (Chain E commit 8) ─────────
#
# Every native syscall preserves the callee-saved registers, sp/gp/tp and its
# outputs, and nothing else (crates/core/abi/src/syscall_nr.rs, "Register
# contract"); Kconfig SYSCALL_LEAN_ENTRY takes a native task's syscall on a
# trap path that stores only those and returns the clobbered registers zero.
# abitest's `sysabi:` checks fill the callee-saved file and the clobbered
# registers with patterns around getpid, yield and cap_info and read them
# back: the three `survive` checks and `clobbered registers come back zero or
# as passed` run in every abitest row (rv "userspace: ABI conformance",
# "aarch64 abitest", "x86_64 abitest"). The canary rows boot
# `syscall-abi-canary`: the native exit flips bit 0 of one callee-saved
# register (s3, x20, rbx) when the call's second argument register holds
# SYSCALL_ABI_CANARY_A1, which only the cap_info probe passes (the other two
# calls name no register). Its `survive` check must FAIL; the other two and
# the clobbered-register check must still pass. x86_64's twin is
# `x86_64 abitest sysabi canary` (x86_autorun_row).
sysabi_canary_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2" feats="qemu,syscall-abi-canary"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqF "sysabi: clobbered registers come back" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    sysabi_canary_judge "$log"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 40
gate_rows_sysabi_canary_callee_saved_bit_lost_rv() {
par_row sysabi_canary_row "sysabi: canary, callee-saved bit lost (rv)"  rv
par_row sysabi_canary_row "sysabi: canary, callee-saved bit lost (arm)" arm

# ── threads: native thread groups (THREADS) ──────────────────────
#
# abitest's `check_threads` prints seventeen `threads:` checks: two threads
# and the main thread contend on a futex lock over shared memory (the plain
# count exact), joins through the cleared clear-tid word, the futex answers
# (EAGAIN, ETIMEDOUT, a wake that wakes a parked waiter), a thread uses the
# creator's file handle and the creator the thread's (one capability table,
# one descriptor table), getpid is the process's, the kernel's task list
# shows the thread, a thread refused by a full capability table ends alone, and
# `exit` from one thread ends every thread. Canaries: `threads-private-table-canary` (a thread gets
# its own table: the handle checks fail), `futex-wake-noop-canary` (a wake
# wakes nobody: the wake check fails), `threads-no-cleartid-canary` (the word
# is never cleared: the joins fail). `threads-late-start-canary` starts every
# thread 100 ms late, as a loaded host does, and the row must stay green: no
# thread check may use a sleep as proof that a thread reached its wait. The
# wake check did (`sleep(50)`, then one wake) and failed 4 boots in 30 of the
# `vdso-write-window` row under gate load; with the old check this canary
# failed it 2/2.
#
# The thread storm (abitest's `check_thread_storm`, before these checks):
# child processes whose spinning threads their exit must
# stop, threads that exit at once, and children whose thread faults while
# they exit, 200 rounds. Before the fixes it faulted the kernel in about a
# second, 10/10 loaded boots on each ISA. `exit-stale-hart-canary` (the exit
# path's stale hart id) and `reap-window-canary` (a Zombie's stack freed
# before its hart left it) must fault or wedge the kernel (`kbroken`).
# (`cow-spurious-canary`, a COW fault on an entry another thread just broke
# kills the thread, needs a COW copy of a process: only a hosted fork makes
# one, and no gate row takes it over yet.)
threads_row() { # <label> <isa: rv|arm> <features> <ok|privtable|futexnoop|noclear|kbroken>
    local label="$1" isa="$2" feats="$3" want="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="threads: exit ends every thread"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    # A kernel canary must break the kernel inside the cap: fault
    # it, or wedge it short of the thread checks (the aarch64 stale-hart
    # canary strands exits instead of faulting).
    if [ "$want" = kbroken ]; then
        if grep -aqiE "$fault" "$log" 2>/dev/null || ! grep -aqF "$last" "$log" 2>/dev/null; then
            # What broke it: the first fault line, or the wedge.
            ok; { grep -aiE -m1 -A3 "$fault" "$log" | grep -a '[^[:space:]]' | sed -n '1,4p'; grep -aqiE "$fault" "$log" || echo "wedged short of '$last'"; } | tr -d '\r' | cut -c1-160 | sed 's|^|      |'
            rm -f "$log"; return
        fi
        bad; echo "      the canary ($feats) left the kernel working"
        echo "      log kept: $log"; return
    fi
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never finished its thread checks"
        echo "      log kept: $log"; return
    fi
    local oks fails need
    oks="$(grep -a "\[ABITEST\]   ok   threads: " "$log" | wc -l | tr -d ' ')"
    fails="$(grep -a "\[ABITEST\]  FAIL  thread" "$log" | tr -d '\r')"
    case "$want" in
    ok)
        if [ "$oks" = 17 ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      want 17 ok and no FAIL threads lines; read $oks ok:" ;;
    privtable|futexnoop|noclear)
        case "$want" in
        privtable) need="the thread read through the creator's handle" ;;
        futexnoop) need="futex_wake wakes the waiting thread" ;;
        noclear)   need="both joined through their cleared word" ;;
        esac
        if printf '%s\n' "$fails" | qgrep -qF "$need"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary ($want) still passed '$need'; read $oks ok:" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row threads_row "threads: native groups"                 rv  qemu ok
par_row threads_row "aarch64 threads: native groups"         arm qemu ok
par_row threads_row "threads: private table canary"          rv  qemu,threads-private-table-canary privtable
par_row threads_row "aarch64 threads: private table canary"  arm qemu,threads-private-table-canary privtable
par_row threads_row "threads: futex wake canary"             rv  qemu,futex-wake-noop-canary futexnoop
par_row threads_row "aarch64 threads: futex wake canary"     arm qemu,futex-wake-noop-canary futexnoop
par_row threads_row "threads: clear-tid canary"              rv  qemu,threads-no-cleartid-canary noclear
par_row threads_row "aarch64 threads: clear-tid canary"      arm qemu,threads-no-cleartid-canary noclear
par_row threads_row "threads: late start"                    rv  qemu,threads-late-start-canary ok
par_row threads_row "aarch64 threads: late start"            arm qemu,threads-late-start-canary ok
par_row threads_row "threads: stale exit hart canary"        rv  qemu,exit-stale-hart-canary kbroken
par_row threads_row "aarch64 threads: stale exit hart"       arm qemu,exit-stale-hart-canary kbroken
par_row threads_row "threads: reap window canary"            rv  qemu,reap-window-canary kbroken
par_row threads_row "aarch64 threads: reap window canary"    arm qemu,reap-window-canary kbroken

# ── what a thread creates (4a) ─────────────────────────────────────
#
# These rows count the port lifetime, four thread handle checks, two initial
# thread pointers, the thread pointer op, and the argument of a new thread. Canaries:
# `thread-objects-canary` (the port is booked to the thread), riscv64 only,
# `thread-tls-zero-canary` (tls = 0 keeps the creator's `tp`, the old riscv64
# rule; aarch64 and x86_64 always gave 0) and, aarch64 only,
# `thread-regs-canary` (a new thread starts with zeroed registers: its
# argument reads 0).
thread_objects_row() { # <label> <isa: rv|arm> <features> <ok|objects|regs|tls|bytid|closed|boot> [kernel command line]
    local label="$1" isa="$2" feats="$3" want="$4" app="${5:-}"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="args: a new thread receives its argument"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    local count fails need
    count="$(thread_object_verdict "$log" "$isa")"
    fails="$(grep -aE '\[ABITEST\]  FAIL  (proc objects|thread handle|tls|args): ' "$log" | tr -d '\r')"
    case "$want" in
    # The boot alone: the caller reads the log (`native_pi_row`).
    boot) return ;;
    ok)
        if grep -aqiE "$fault" "$log" 2>/dev/null; then
            bad; echo "      the kernel faulted:"
            grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        elif [ -z "$count" ] && [ -z "$fails" ]; then
            ok; rm -f "$log"; return
        else
            bad; echo "      ${count:-a thread object check failed}"
        fi ;;
    objects|regs|tls|bytid|closed)
        case "$want" in
        objects) need="proc objects: a port a thread made outlives the thread" ;;
        regs)    need="args: a new thread receives its argument" ;;
        tls)     need="tls: a thread made with tls = 0 starts with 0" ;;
        bytid)   need="thread handle: the process id is no thread handle" ;;
        closed)  need="thread handle: a closed handle is refused" ;;
        esac
        if printf '%s\n' "$fails" | qgrep -qF "$need"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary ($feats) still passed '$need' ${count}" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 70
gate_rows_thread_objects_canary() {
par_row thread_objects_row "thread objects canary"               rv  qemu,thread-objects-canary objects
par_row thread_objects_row "aarch64 thread objects canary"       arm qemu,thread-objects-canary objects
par_row thread_objects_row "aarch64 thread args: regs canary"    arm qemu,thread-regs-canary regs
par_row thread_objects_row "threads: tls zero canary"            rv  qemu,thread-tls-zero-canary tls
} # gate rows

# gate-slot: x86_64_user_images_enter_at_azos_entry 10
gate_rows_x86_64_user_images_enter_at_azos_entry() {
# A native x86_64 image enters through libsys's `_azos_entry`, which realigns
# the stack the kernel hands over (rsp 16-aligned; a Rust `_start` expects the
# one-word-off alignment of a called function). An image linked without the
# target spec's entry script (once: `logd` and `mcpd`, which had no link
# configuration of their own) enters at `_start` itself and dies with #GP on its
# first aligned SSE store, `x86_64: first user task` red with a trap report.
# tools/lint/user_entry_lint.py reads the sources (no per-crate linker script or cargo
# config, one shared entry script per ISA naming `_azos_entry`) and the built images;
# its self-test is the canary (each check finds its crafted failure). Not
# native images: lxhello (a Linux binary) and linux_rt.elf (the Linux runtime
# the kernel embeds and maps into a Linux process; its own `_start`).
if ci_row_begin "x86_64: user images enter at _azos_entry"; then
    printf "  %-26s" "x86_64: user images enter at _azos_entry..."
    if uel_out="$(python3 "${REPO_ROOT}/tools/lint/user_entry_lint.py" --self-test 2>&1)" \
       && uel_out="$(python3 "${REPO_ROOT}/tools/lint/user_entry_lint.py" 2>&1)" \
       && logged make userspace-x86_64 \
       && uel_out="$(python3 "${REPO_ROOT}/tools/lint/user_entry_lint.py" --image $(ls $AZOS_OUT/build/x86_64/*.elf | grep -vE '/(lxhello|linux_rt)\.elf$') 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$uel_out" | sed -n 1,8p | sed 's/^/      /'
    fi
    ci_row_end
fi
} # gate rows

# gate-slot: orphan_row 10
gate_rows_orphan_row() {
# ── Orphans: re-parented to a subreaper or init, BOTH ISAs ────────
#
# When a user task exits, its children go to the nearest live ancestor marked
# a child subreaper (Linux `PR_SET_CHILD_SUBREAPER`: a native program has no such
# mark, `lxhello` checks it), else to init (the autorun image's task), with the
# notices of its children that exited unreaped. abitest's `check_orphans` (abitest is this image's
# init): a child starts a grandchild and exits; the grandchild sees the
# kernel's task list name init as its parent, init lists and reaps it with
# its code. Read back: the `init=` line with children=1 and an orphan TID, the
# `ok   orphans:` names equal to the `orphans:` check names of its source (as a
# multiset) and no `FAIL   orphans:` line. The canary row boots
# `orphan-reparent-canary` (the purge without the re-link) and must see the
# adoption check fail.
orphan_row() { # <label> <isa: rv|arm> <features> <adopted|canary>
    local label="$1" isa="$2" feats="$3" want="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false -device virtio-rng-device \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 240 ]; do
        grep -aqF "[ABITEST] orphans: done" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line fails names names_rc
    line="$(grep -a "\[ABITEST\] orphans: init=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ] || ! grep -aqF "[ABITEST] orphans: done" "$log"; then
        bad; echo "      abitest never finished its orphan check"
        echo "      log kept: $log"; return
    fi
    fails="$(grep -a "\[ABITEST\]  FAIL  orphans: " "$log" | tr -d '\r')"
    if [ "$want" = adopted ]; then
        names="$(python3 "$REPO_ROOT/tools/gate/abitest_names.py" "$REPO_ROOT/userspace/tests/abitest/src/process.rs" 'orphans: ' "$log" 9 2>&1)"
        names_rc=$?
        if printf '%s\n' "$line" | qgrep -qE " children=1 orphan=[1-9][0-9]*$" \
            && [ "$names_rc" = 0 ] && [ -z "$fails" ]; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      want children=1, an orphan TID, one ok line per orphans: check and no FAIL orphan lines; read:"
        [ -n "$names" ] && printf '%s\n' "$names" | sed -n '1,8s|^|        |p'
    else
        if printf '%s\n' "$fails" | qgrep -qF "shows the orphan as init's child"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary (re-parenting compiled out) still adopted the orphans; read:"
    fi
    echo "        $line"
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
} # gate rows

# gate-slot: orphan_row 50
gate_rows_exit_orphans_adopted() {
par_row orphan_row "exit: orphans adopted"           rv  qemu adopted
par_row orphan_row "aarch64 orphans adopted"         arm qemu adopted
par_row orphan_row "exit: orphans canary"            rv  qemu,orphan-reparent-canary canary
par_row orphan_row "aarch64 orphans canary"          arm qemu,orphan-reparent-canary canary
# The adopter late: `orphan-late-adopter-canary` returns
# the reap of the exiting child 1.5 s late. The orphan waits for the
# adopter's byte on a pipe, not a second of sleep, so the row stays green;
# with the old sleep the init adoption fails every boot.
par_row orphan_row "exit: orphans late adopter"      rv  qemu,orphan-late-adopter-canary adopted
par_row orphan_row "aarch64 orphans late adopter"    arm qemu,orphan-late-adopter-canary adopted
} # gate rows

# gate-slot: aarch64_watchdog_wired 30
gate_rows_aarch64_process_random_rekey() {
par "aarch64: process random rekey" entropy_process_row "aarch64: process random rekey" aarch64 S
par "aarch64: process random strict refusal" entropy_process_row "aarch64: process random strict refusal" aarch64 W
} # gate rows

# gate-slot: power_off_durable_row 10
gate_rows_power_off_durable_row() {
# ── power-off: the kernel's own sync keeps a written file
#    ──────────────────────────────────────────────────────
#
# Whoever asks for an orderly power-off (here a kernel task, as the thermal
# critical trip does: no power service in front), the kernel syncs every
# volume, flushes the disk and shuts the devices down before the firmware
# call. `power-off-durability-smoke` waits past the boot-good mark (an
# unconfirmed boot's OTA void would sync by itself), writes /fat/DURSMOKE.TXT
# (a close only queues it: the line names the dirty cache lines, which must be
# more than 0) and powers off at once, microseconds later, far inside
# FS_WRITEBACK_MAX_AGE_MS. The host reads the volume back (mtype): what the
# next boot would read. Canary: `canary=power-off-sync-skip` (runtime), the
# file is lost with the RAM.
power_off_durable_row() { # power_off_durable_row <riscv64|aarch64> <pass|canary>
    local isa="$1" want="$2" label="$1: power-off keeps a written file" app=""
    [ "$want" = canary ] && { label="$label canary"; app="canary=power-off-sync-skip"; }
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/durable-$isa-$want.log" disk="$CI_LOG_DIR/durable-$isa-$want.img" dsrc kimg
    rm -f "$log" "$disk"
    if [ "$isa" = riscv64 ]; then
        kbuild "qemu,power-off-durability-smoke" || { bad; echo "      the riscv64 smoke kernel did not build"; return; }
        dsrc=$AZOS_OUT/build/disk-sh.img; kimg="$CI_LOG_DIR/durable-$isa-$want.kernel"; cp "$KERNEL" "$kimg"
    else
        a64_kbuild "qemu,power-off-durability-smoke" || { bad; echo "      the aarch64 smoke kernel did not build"; return; }
        dsrc=$AZOS_OUT/build/disk-aarch64-sh.img; kimg="$CI_LOG_DIR/durable-$isa-$want.kernel"; cp "$A64_IMG" "$kimg"
    fi
    row_disk "$dsrc" "$disk" || { bad; echo "      could not prepare $disk from $dsrc"; return; }
    par_ready
    qemu_wait
    if [ "$isa" = riscv64 ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -no-reboot -smp 2 \
            -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic -no-reboot \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0 exited=no body
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        grep -aqE "!!! KERNEL PANIC !!!|ORDERLY\] FAIL|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    kill -0 "$pid" 2>/dev/null || exited=yes
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    body="$(mtype -i "$disk" ::DURSMOKE.TXT 2>/dev/null | tr -d '\r')"
    if [ "$exited" != yes ] || ! grep -aqF "[OTA] Boot marked good" "$log" \
       || ! grep -aqE "\[ORDERLY\] smoke: /fat/DURSMOKE.TXT written \([1-9][0-9]* dirty" "$log" \
       || ! grep -aqF "[ORDERLY] disk: flush " "$log"; then
        bad; echo "      the guest did not reach the power-off with the file unwritten (exited: $exited):"
        grep -a "ORDERLY\]\|OTA\] Boot\|PANIC" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log (disk: $disk)"; return
    fi
    if [ "$want" = pass ] && [ "$body" = durable-ok ] \
       && grep -aqE "\[ORDERLY\] filesystems: [1-9][0-9]* volume\(s\) synced, 0 failed, 0 timed out" "$log"; then
        ok; rm -f "$log" "$disk"; return
    fi
    if [ "$want" = canary ] && [ -z "$body" ] && grep -aqF "[ORDERLY] filesystems: 0 volume(s) synced" "$log"; then
        ok; echo "      canary failed as it must: the file is not on the volume"; rm -f "$log" "$disk"; return
    fi
    bad; echo "      the volume holds '${body:-<no file>}' after the power-off (want: $want):"
    grep -a "ORDERLY\]" "$log" | tr -d '\r' | sed 's/^/        /'
    echo "      log kept: $log (disk: $disk)"
}
par "riscv64: power-off keeps a written file" power_off_durable_row riscv64 pass
par "riscv64: power-off keeps a written file canary" power_off_durable_row riscv64 canary
par "aarch64: power-off keeps a written file" power_off_durable_row aarch64 pass
par "aarch64: power-off keeps a written file canary" power_off_durable_row aarch64 canary
} # gate rows

# gate-slot: host_cfg_row 390
gate_rows_roles_libsys_streams_by_slot_canary() {
host_job host_canary_row "roles: libsys streams by slot canary" libsys-tests role-index-as-fd-canary the_streams_follow_the_roles_not_the_slots
} # gate rows

# gate-slot: host_cfg_row 410
gate_rows_version_ring_page_of_another_major_canary() {
host_job host_canary_row "version: ring page of another major canary" libsys-tests version-major-ignored-canary a_setup_checks_the_page_and_closes_what_it_refuses
host_job host_canary_row "version: clock page of another major canary" libsys-tests version-major-ignored-canary foreign_major_reads_by_call
host_job host_canary_row "version: page words of another major canary" libsys-tests version-major-ignored-canary foreign_major_takes_the_fallback
host_job host_canary_row "version: newer ring page refused canary" libsys-tests version-exact-canary a_newer_ring_page_is_read
} # gate rows

# gate-slot: host_cfg_row 430
gate_rows_trace_header_of_another_major_taken_canary() {
# The trace region header (azos_rings::region::trace): another major refused, any minor of its own major read.
host_job host_canary_row "trace: header of another major taken canary" libsys-tests trace-major-ignored-canary trace_header_refuses_other_major
host_job host_canary_row "trace: newer header minor refused canary" libsys-tests trace-minor-exact-canary trace_header_takes_newer_minor
} # gate rows

# gate-slot: host_cfg_row 480
gate_rows_libsys_a_placed_anonymous_map_is_exact_canary() {
host_job host_canary_row "libsys: a placed anonymous map is exact canary" libsys-tests anon-exact-dropped-canary a_placed_anonymous_map_is_exact
host_job host_canary_row "libsys: a place names / as its directory canary" libsys-tests place-root-unnamed-canary a_place_names_paths_beneath_its_directory
host_job host_canary_row "libsys: a kept region is never released canary" libsys-tests kept-region-releasable-canary a_kept_region_is_never_released
} # gate rows

# gate-slot: host_cfg_row 640
gate_rows_libsys_restore_requires_a_rekey() {
host_job mutant_row "libsys: restore requires a rekey" process-generation-stale
host_job mutant_row "libsys: startup slot wiped" process-startup-wipe
host_job mutant_row "stdrt: refused rekey follows posture" process-hash-policy
host_job host_feature_row "stdrt: held image matches path" stdrt-tests "" held_image_matches_path
host_job mutant_row "stdrt: stat by handle refused canary" sdk-held-stat-refused
host_job host_canary_row "stdrt: foreign stack is not main canary" stdrt-tests tls-foreign-main-canary foreign_stack_has_no_block
host_job host_canary_row "stdrt: thread pointer checked canary" stdrt-tests tls-tp-unchecked-canary thread_pointer_is_a_cell
host_job mutant_row "stdrt: weak seed taken canary" process-hash-weak-seed
host_job mutant_row "stdrt: seed wait without end canary" process-hash-wait-unbounded
host_job mutant_row "userspace: startup-state-per-copy canary" startup-state-per-copy
host_job mutant_row "userspace: startup-pipes-per-copy canary" startup-pipes-per-copy
host_job mutant_row "userspace: startup-state-unpublished canary" startup-state-unpublished
host_job mutant_row "userspace: startup-cursors-alias canary" startup-cursors-alias
host_job mutant_row "userspace: startup-pipe-geometry canary" startup-pipe-geometry
host_job mutant_row "userspace: unmap-anon-safe canary" unmap-anon-safe
host_job mutant_row "userspace: protect-none-safe canary" protect-none-safe
host_job mutant_row "userspace: std-unmap-safe canary" std-unmap-safe
host_job mutant_row "userspace: companion-mapping-bound canary" companion-mapping-bound
host_job mutant_row "userspace: termd-input-short canary" termd-input-short
host_job mutant_row "userspace: termd-drops-ignored canary" termd-drops-ignored
host_job mutant_row "userspace: random-hook-uninitialized canary" random-hook-uninitialized
host_job mutant_row "userspace: rpcquic-unsafe-allowed canary" rpcquic-unsafe-allowed
host_job mutant_row "userspace: termd-unsafe-allowed canary" termd-unsafe-allowed
host_job mutant_row "userspace: companion-unsafe-allowed canary" companion-unsafe-allowed
host_job mutant_row "userspace: rpcquic-random-unlinked canary" rpcquic-random-unlinked
} # gate rows

# gate-slot: host_cfg_row 890
gate_rows_logd_security_resume_canary() {
host_job host_canary_row "logd: security resume canary" libsys-tests canary-logd-resume-one-file a_security_line_in_an_older_file_is_found
host_job host_canary_row "logd: stalled record canary" libsys-tests canary-logd-stall-polls-only a_record_the_ring_left_behind_is_given_up_at_once
host_job host_canary_row "logd: quiet ring stall canary" libsys-tests canary-logd-stall-polls-only a_quiet_rings_stalled_record_does_not_hold_a_busy_ring_to_be_lapped
host_job host_canary_row "logd: resume walk-back canary" libsys-tests canary-logd-resume-one-file a_rare_source_resumes_by_the_last_file_that_has_a_line_of_it
host_job host_canary_row "logd: an unreadable log file emptied canary" libsys-tests canary-logd-unread-slot-emptied unread_log_is_never_emptied
host_job host_canary_row "logd: resume seam canary" libsys-tests canary-logd-resume-across-seam the_walk_back_stops_at_the_first_file_of_the_boot
host_job host_canary_row "logd: telemetry budget canary" libsys-tests canary-logd-telemetry-one-bucket a_chatty_motor_does_not_hold_back_another_motor_or_another_kind
host_job host_canary_row "logd: telemetry newest canary" libsys-tests canary-logd-telemetry-first-wins the_newest_held_value_of_a_budget_survives_the_period
# The typed spawn (libsys domain::spawn): the canary hands back the task id as
# the child's handle, which carries no Domain type tag.
host_job host_canary_row "libsys: spawned task is its tid canary" libsys-tests spawned-task-is-tid-canary a_spawn_holds_the_childs_domain_handle_not_its_task_id
# The page size of ring 3 (azos_rt_core::page): the canary takes 4 KiB on every kernel.
host_job host_canary_row "libsys: fixed page size canary" libsys-tests page-size-fixed-canary size_is_the_published_word
host_job host_canary_row "libsys: cqe tag mismatch canary" libsys-tests cqe-tag-mismatch-canary a_completion_carries_the_tag_its_entry_was_queued_with
host_job host_canary_row "libsys: dma unmapped twice canary" libsys-tests dma-unmapped-twice-canary a_dma_binding_is_unmapped_exactly_once
host_job host_canary_row "libsys: call slot window canary" libsys-tests call-slot-window-canary a_ring_stub_queues_on_its_slot_and_decodes_the_window
host_job host_canary_row "libsys: ring geometry constant canary" libsys-tests ring-geometry-constant-canary a_page_geometry_is_obeyed
host_job host_canary_row "libsys: pending revoke keeps stale handle canary" libsys-tests revoke-pending-keeps-stale-canary pending_revoke_installs_new_handle
} # gate rows

# gate-slot: opt_s_canary_row 480
gate_rows_libsys_older_kernel_serves_canary() {
host_job host_canary_row "libsys: older kernel serves canary" libsys-tests version-newer-served-canary kernel_serves_the_program
} # gate rows

# gate-slot: lazy_host_row 90
gate_rows_libsys_lent_directory_ignored_as_root_canary() {
host_job host_canary_row "libsys: lent directory ignored as root canary" libsys-tests startup-dir-ignored-canary lent_directory_is_the_root
host_job host_canary_row "libsys: own directory first of two canary" libsys-tests own-dir-first-canary own_dir_names_the_tree
} # gate rows

# gate-slot: thp_host_row 70
gate_rows_pi_lock_fast_path_canary() {
# The native PI lock writes its own name and traps only on contention
# (libsys-tests pi_lock_tests). pi-lock-no-fast-path-canary: every lock traps.
host_job host_canary_row "pi lock: fast path canary" libsys-tests pi-lock-no-fast-path-canary \
    the_pi_lock_writes_its_own_name_and_traps_only_on_contention
} # gate rows

# gate-slot: thp_host_row 75
gate_rows_pi_cell_dead_holder_canary() {
# A PiCell a thread ended holding is never used again (libsys-tests pi_cell_tests).
# pi-cell-dead-holder-canary: the next caller runs on the half-changed value.
host_job host_canary_row "pi cell: dead holder canary" libsys-tests pi-cell-dead-holder-canary \
    a_cell_a_dead_thread_held_is_closed_for_good
} # gate rows

# gate-slot: domain_host_row 510
gate_rows_swap_pinned_mapper_canary() {
host_job zpool_host_canary_row "swap: pinned mapper canary" object-mapper-pin-canary \
    an_object_a_pinned_process_maps_is_not_taken_whoever_owns_it
} # gate rows

# gate-slot: domain_host_row 550
gate_rows_swap_futex_word_canary() {
host_job zpool_host_canary_row "swap: futex word canary" swap-word-away-canary \
    the_futex_word_of_a_page_that_is_out_keeps_its_key_and_settles
} # gate rows

# gate-slot: domain_host_row 970
gate_rows_swap_locked_map_waits_canary() {
host_job zpool_host_canary_row "swap: locked map waits canary" pinned-map-pages-out-canary \
    a_locked_process_with_no_real_time_thread_waits_for_the_pages_at_its_map
} # gate rows

# gate-slot: domain_host_row 990
gate_rows_swap_rt_map_refused_canary() {
host_job zpool_host_canary_row "swap: RT map refused canary" pinned-map-pages-out-canary \
    a_real_time_process_is_refused_a_map_with_a_page_out_until_it_restores_the_object
host_job zpool_host_canary_row "swap: RT map waits canary" pinned-map-rt-restores-canary \
    a_real_time_process_is_refused_a_map_with_a_page_out_until_it_restores_the_object
} # gate rows

# gate-slot: domain_host_row 1080
gate_rows_swap_domain_lock_restores_canary() {
host_job zpool_host_canary_row "swap: Domain lock restores canary" pin-late-canary \
    a_domain_locked_with_live_processes_has_their_pages_back
} # gate rows

# gate-slot: noext_host_row 20
gate_rows_noext_host_canary_row() {
noext_host_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/noext-host-canary.config"
    ci_tier_skips "$1" && return 0
    noext_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg kept CAP_SLOT_EXT"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
} # gate rows

# gate-slot: noext_host_row 40
gate_rows_cap_device_generation_compared_without_cap_slot_ext_canary() {
host_job noext_host_canary_row "cap: device generation compared without CAP_SLOT_EXT canary" device-gen-without-ext-canary a_wheel_wired_again_without_slot_ext_keeps_its_capabilities
} # gate rows

# gate-slot: linux_seccomp_launch 60
gate_rows_gen_userspace_kconfig() {
# The generated "Userspace programs" menu (config/Kconfig.userspace): the
# board defaults are the topology's images, a program directory added or
# deleted under userspace/ enters or leaves the menu, a console program that
# is gone falls back with a warning.
if ci_row_begin "gen_userspace_kconfig"; then
printf "  %-26s" "gen_userspace_kconfig..."
if us_out="$(python3 "${REPO_ROOT}/tools/build/test_gen_userspace_kconfig.py" 2>&1)"; then ok
else bad; printf '%s\n' "$us_out" | grep -E "^FAIL|Error" | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: user_stacks_self_test 10
gate_rows_user_stacks_self_test() {
# The readers of tools/lint/user_stacks.py (the stack an ELF asks for) and of
# tools/lint/stack_frames.py and stack_chain.py (each ISA's frames, shrink-wrapped
# ones included, the unbounded ones, the call edges): a header read wrong, or a
# frame summed wrong, would pass every image against a figure that is not theirs.
if ci_row_begin "user_stacks self-test"; then
printf "  %-26s" "user_stacks self-test..."
if us_out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$us_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: user_stacks_row 20
gate_rows_user_stacks_canary_row() {
    user_stacks_canary_row() { # Force each budget and check the verdict for each named image.
        printf "  %-26s" "${1}..."
        par_shared "user_stacks canary" || return 1
        local imgs out
        if ! imgs="$(user_stack_images rv)"; then bad; echo "      the ring-3 images did not build"; return; fi
        out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$PRIMARY_CONFIG" --stack-kb 16 $imgs 2>&1)"
        if [ $? -ne 0 ] && grep -aq '^OVER mlsrv.elf' <<<"$out" \
           && grep -aq '^ok   toolbox\.elf: main thread:' <<<"$out" \
           && grep -aq '^ok   hid_drv\.elf: main thread:' <<<"$out" \
           && ! grep -aEq '^OVER (toolbox|hid_drv)\.elf:' <<<"$out"; then
            # A 1 KiB stack: some real function's frame must be named over half of it.
            out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$PRIMARY_CONFIG" --stack-kb 1 $imgs 2>&1)"
            if [ $? -ne 0 ] && grep -aq '^OVER [a-z0-9_]*\.elf: frame of .* over half of the 1024 B stack$' <<<"$out" \
               && grep -aq '^OVER toolbox\.elf: main thread:' <<<"$out" \
               && grep -aq '^OVER hid_drv\.elf: main thread:' <<<"$out"; then
                ok
            else
                bad; echo "      expected a frame over 512 B and overflowing toolbox and HID chains at 1 KiB:"
                echo "$out" | sed -n '1,6p' | sed 's/^/        /'
            fi
        else
            bad; echo "      expected MLSRV over 16 KiB and toolbox and HID within it:"
            echo "$out" | sed -n '1,6p' | sed 's/^/        /'
        fi
    }
} # gate rows

# gate-slot: user_stacks_row 10
gate_rows_user_stacks_row() {
    user_stacks_row() { # user_stacks_row <label> <rv|arm|x86>
        printf "  %-26s" "${1}..."
        par_shared "user_stacks $2" || return 1
        local imgs cfg out
        case "$2" in
            rv)  cfg="$PRIMARY_CONFIG" ;;
            arm) cfg="$AARCH64_CONFIG" ;;
            # The generic cell's x86_64 configuration, as `x86_kbuild` expands it.
            x86) cfg="$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config"
                 logged make -s X86_64_DEFCONFIG="$GATE_CELLS/$GATE_DEFC_X86.config" X86_64_KCONFIG="$cfg" "$cfg" \
                     || { bad; echo "      no x86_64 configuration ($cfg)"; return; } ;;
        esac
        if ! imgs="$(user_stack_images "$2")"; then bad; echo "      the ring-3 images did not build (make $2 images)"; return; fi
        if out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$cfg" $imgs 2>&1)"; then
            ok
        else
            bad; echo "$out" | grep -a "^OVER\|^UNMEASURED\|UNBOUNDED\|rror\|rac" | sed 's/^/      /'
        fi
    }
} # gate rows

# gate-slot: user_stacks_row 30
gate_rows_ring_3_stacks_riscv64() {
    ci_row "ring-3 stacks: riscv64" user_stacks_row "ring-3 stacks: riscv64" rv
    ci_row "ring-3 stacks: aarch64" user_stacks_row "ring-3 stacks: aarch64" arm
    ci_row "ring-3 stacks: x86_64" user_stacks_row "ring-3 stacks: x86_64" x86
} # gate rows

# gate-slot: user_stacks_row 40
gate_rows_ring_3_stacks_canary() {
    ci_row "ring-3 stacks: canary" user_stacks_canary_row "ring-3 stacks: canary"
} # gate rows

# gate-slot: user_stacks_row 45
gate_rows_ring_3_stacks_presets() {
    # The same reading over what each preset builds: a preset's options size frames and tables the gate's own
    # configuration never builds (a server's MLSRV died at every start). Each preset in an output root of its own.
    # [KB: canary, every image over it | journal: canary, MLSRV built with its journal back on the stack of init]
    user_stacks_preset_row() { # user_stacks_preset_row <label> <preset> <riscv64|aarch64|x86_64> [KB | journal]
        printf "  %-26s" "${1}..."
        local root="$AZOS_OUT/stacks-$2-$3" cfg var imgs kcfg out e feats=""
        cfg="$root/build/preset.config"
        [ "${4:-}" != journal ] || feats=journal-on-stack-canary
        MLSRV_FEATURES="$feats" AZOS_OUT="$root" preset_cell_build "$2" "$3" "$cfg" "$root/make.log" || { bad; echo "      $PRESET_WHY"; return; }
        case "$3" in
            riscv64) var=IMAGE_ELF_PATHS_ON ;;
            aarch64) var=IMAGE_ELF_PATHS_AARCH64_ON ;;
            x86_64)  var=IMAGE_ELF_PATHS_X86_64_ON ;;
        esac
        imgs="$(env AZOS_OUT="$root" KCONFIG_CONFIG="$cfg" make -s -C "$REPO_ROOT" "print-$var")"
        [ -n "${imgs// /}" ] || { bad; echo "      the $2 preset names no ring-3 image on $3"; return; }
        for e in $imgs; do
            [ -f "$e" ] || { bad; echo "      make build of the $2 preset left no $e"; return; }
        done
        kcfg="$(env AZOS_OUT="$root" KCONFIG_CONFIG="$cfg" make -s -C "$REPO_ROOT" print-SYSTEM_KCONFIG)"
        [ -f "$kcfg" ] || { bad; echo "      no expanded configuration of the $2 preset ($kcfg)"; return; }
        if [ -z "${4:-}" ]; then
            if out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$kcfg" $imgs 2>&1)"; then ok
            else bad; echo "$out" | grep -a "^OVER\|^UNMEASURED\|UNBOUNDED\|rror\|rac" | sed 's/^/      /'; fi
        elif [ "$4" = journal ]; then
            out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$kcfg" $imgs 2>&1)"
            if [ $? -eq 1 ] && grep -aq '^OVER mlsrv\.elf: ' <<<"$out" && ! grep -a '^OVER ' <<<"$out" | grep -avq '^OVER mlsrv\.elf: '; then ok
            else bad; echo "      expected MLSRV of the $2 preset, and it alone, over its own stack with the journal on it:"
                echo "$out" | grep -a 'mlsrv\.elf\|^OVER' | sed -n '1,6p' | sed 's/^/        /'; fi
        else
            out="$(python3 "${REPO_ROOT}/tools/lint/user_stacks.py" --config "$kcfg" --stack-kb "$4" $imgs 2>&1)"
            if [ $? -ne 0 ] && grep -aq '^OVER mlsrv\.elf: main thread:' <<<"$out"; then ok
            else bad; echo "      expected MLSRV of the $2 preset over a $4 KiB stack:"; echo "$out" | sed -n '1,6p' | sed 's/^/        /'; fi
        fi
        # A full build per preset: the canary leaves it to the row that follows on the same preset, the rows remove it.
        [ -n "${4:-}" ] || rm -rf "${root:?}"
    }
    ci_row "ring-3 stacks: desktop riscv64" user_stacks_preset_row "ring-3 stacks: desktop riscv64" desktop riscv64
    ci_row "ring-3 stacks: desktop aarch64" user_stacks_preset_row "ring-3 stacks: desktop aarch64" desktop aarch64
    ci_row "ring-3 stacks: desktop x86_64" user_stacks_preset_row "ring-3 stacks: desktop x86_64" desktop x86_64
    ci_row "ring-3 stacks: server canary" user_stacks_preset_row "ring-3 stacks: server canary" server riscv64 1
    ci_row "ring-3 stacks: server journal canary" user_stacks_preset_row "ring-3 stacks: server journal canary" server riscv64 journal
    ci_row "ring-3 stacks: server riscv64" user_stacks_preset_row "ring-3 stacks: server riscv64" server riscv64
    ci_row "ring-3 stacks: server aarch64" user_stacks_preset_row "ring-3 stacks: server aarch64" server aarch64
    ci_row "ring-3 stacks: server x86_64" user_stacks_preset_row "ring-3 stacks: server x86_64" server x86_64
    ci_row "ring-3 stacks: robot riscv64" user_stacks_preset_row "ring-3 stacks: robot riscv64" robot riscv64
    ci_row "ring-3 stacks: robot aarch64" user_stacks_preset_row "ring-3 stacks: robot aarch64" robot aarch64
    ci_row "ring-3 stacks: robot x86_64" user_stacks_preset_row "ring-3 stacks: robot x86_64" robot x86_64
} # gate rows

# gate-slot: user_stacks_row 70
gate_rows_shell_answers_help() {
    # covers: recovery:help good
    par_row shell_help_row "shell answers help" rv
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 40
gate_rows_riscv64_process_random_rekey() {
    par "riscv64: process random rekey" entropy_process_row "riscv64: process random rekey" riscv64 S
    par "riscv64: process random strict refusal" entropy_process_row "riscv64: process random strict refusal" riscv64 W
} # gate rows

# gate-slot: rv_captest_group 10
gate_rows_rv_captest_group() {
    # The captest boot, and the two rows that read its log: one job.
    rv_captest_group() {
    QEMU_KEEP_LOG=1 qemu_run "userspace: capabilities" "CAPTEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-captest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    sensor_ts_captest_row "sensors: stamped read" "$CI_LOG_DIR/userspace-capabilities.log"
    captest_log_rows "" "$CI_LOG_DIR/userspace-capabilities.log"
    riscv64_ring3_irq_row
    }
    par "userspace: capabilities" rv_captest_group
    rv_masked_captest() {
        local label="riscv64 captest masked handles" cfg="$ROW_DIR/rv-cap-mask.config"
        cap_mask_cfg "$ROBOT_PRIMARY_CONFIG" "$cfg" || { bad; return; }
        KCONFIG_CONFIG="$cfg" kbuild "qemu,captest-row" || { bad; return; }
        row_disk "$AZOS_OUT/build/disk-captest.img" "$ROW_DIR/disk.img" || { bad; echo "      could not copy the disk image"; return; }
        CI_LOG_DIR="$ROW_DIR" qemu_run "$label" "CAPTEST] ALL PASSED" 180 \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$ROW_DIR/disk.img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
    }
    par "riscv64 captest masked handles" rv_masked_captest


    # The frame canary, riscv64: the captest boot again with the runtime canary
    # armed (`canary=frame-blank`), on the same kernel and a disk of its own.
    rv_frame_canary_group() {
        QEMU_KEEP_LOG=1 QEMU_FAIL_RE='\[FATAL\]' qemu_run "userspace: frame canary boot" "CAPTEST\]  FAIL  frame is a JPEG" 180 \
            -smp 4 -global virtio-mmio.force-legacy=false -append canary=frame-blank \
            -drive file=$AZOS_OUT/build/disk-captest.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
        captest_canary_verdict "frame reaches ring 3 canary" "$CI_LOG_DIR/userspace-frame-canary-boot.log" "${CAPTEST_FRAME_CANARY[@]}"
    }
    par "userspace: frame canary" rv_frame_canary_group
} # gate rows

# gate-slot: rv_captest_aia_group 10
gate_rows_rv_captest_aia_group() {
    rv_captest_aia_group() {
    QEMU_KEEP_LOG=1 qemu_run "userspace: capabilities AIA" "CAPTEST] ALL PASSED" 180 \
        -machine aia=aplic-imsic -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-captest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    riscv64_ring3_irq_aia_row
    }
    par "userspace: capabilities AIA" rv_captest_aia_group

    # Red side of captest's retired-number check, dispatch half (the vDSO-only
    # half is vdso_only_row's): a kernel answering unknown numbers -1 fails it.
    rv_captest_retired_canary() {
        local label="userspace: capabilities, retired-number canary" log
        log="$CI_LOG_DIR/userspace-capabilities-retired-number-canary.log"
        kbuild "qemu,captest-row,syscall-unknown-number-canary" || return
        fresh_disk $AZOS_OUT/build/disk-captest.img || return
        local QEMU_FAIL_RE='\[FATAL\]|CAPTEST\]   ok   SYS_CAP_GRANT is refused|CAPTEST\] ALL PASSED'
        qemu_run "$label" "CAPTEST]  FAIL  SYS_CAP_GRANT is refused rc=-1[^0-9]*$" 180 \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file=$AZOS_OUT/build/disk-captest.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
        if grep -aqF "[CAPTEST]   ok   SYS_CAP_GRANT is refused" "$log" 2>/dev/null; then
            echo "      the retired-number check does not discriminate: it passed on a kernel answering -1"
        fi
    }
    par "userspace: capabilities, retired-number canary" rv_captest_retired_canary
} # gate rows

# gate-slot: cap_denial_record_scenario 10
gate_rows_cap_denial_record_scenario() {
    # The record half of a capability refusal. `captest` writes through a gpio
    # endpoint it holds read-only and asserts the outcome, which proves the
    # kernel REFUSED. That the refusal was RECORDED had never been observed:
    # `SAFETY_CAP_DENIED_TYPED` is wired and host-tested, and no scenario read it
    # back off the persistent log the way `safety: envelope RECORDS` does.
    #
    # Its own feature and its own boot, not folded into the scenario above, for
    # the reason the unknown-packet probe gives: a probe task added to that boot
    # would verify a build nobody ships. Fresh image, because the probe reads
    # LOG00000.BIN and a reused one could pass on an earlier boot's record.
    cap_denial_record_scenario() {
        local label="userspace: denial RECORDED"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/cap-denial-record.log"
        rm -f "$log"

        kbuild "qemu,cap-deny-smoke"
        make_disk $AZOS_OUT/build/disk-captest.img
        job_disk $AZOS_OUT/build/disk-captest.img
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$JDISK",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            # Both probes: the capability one and the seccomp audit one.
            if grep -aqE "CAPDENYSMOKE\] (NOT )?RECORDED" "$log" 2>/dev/null \
               && grep -aqE "SECCOMPAUDIT\] (NOT )?RECORDED" "$log" 2>/dev/null; then
                break
            fi
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "CAPTEST]" "$log" 2>/dev/null; then
            bad; echo "      captest never ran, so nothing was refused and there was"
            echo "      nothing to record. log kept: $log"; return
        fi
        if grep -aq "CAPDENYSMOKE] NOT RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the refusal happened and its record did not reach the disk:"
            grep -a -m1 "CAPDENYSMOKE] NOT RECORDED" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "CAPDENYSMOKE] RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the probe never reached a verdict — it ran out of time,"
            echo "      or the task never started. log kept: $log"; return
        fi
        # The seccomp half. CAPTEST.ELF runs under an image profile in audit
        # mode (crates/core/caps/src/seccomp.rs), so its one call outside the row,
        # the retired SYS_CAP_GRANT, goes through and is written as
        # SAFETY_SECCOMP_AUDIT; the probe reads it back off LOG00000.BIN. The
        # install line is asserted too: without audit mode the probe is never
        # spawned, and "no verdict" alone would not say why.
        if ! grep -aqF "[AUTORUN] seccomp: /fat/CAPTEST.ELF runs under the CAPTEST.ELF profile (audit mode)" "$log" 2>/dev/null; then
            bad; echo "      CAPTEST.ELF did not start under its audit-mode image profile."
            echo "      log kept: $log"; return
        fi
        if grep -aq "SECCOMPAUDIT] NOT RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the audited call went through and its record did not reach the disk:"
            grep -a -m1 "SECCOMPAUDIT] NOT RECORDED" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        # The probe counts only a record whose detail is 116, so this line
        # names the call, not only the kind of record.
        if ! grep -aq "SECCOMPAUDIT] RECORDED: syscall 116 " "$log" 2>/dev/null; then
            bad; echo "      the seccomp audit probe gave no verdict on syscall 116."
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "userspace: denial RECORDED" cap_denial_record_scenario
} # gate rows

# gate-slot: x86_user_shell_row 50
gate_rows_x86_64_process_random_rekey() {
    par "x86_64: process random rekey" entropy_process_row "x86_64: process random rekey" x86_64 S
    par "x86_64: process random strict refusal" entropy_process_row "x86_64: process random strict refusal" x86_64 W
} # gate rows

# gate-slot: x86_user_shell_row 70
gate_rows_x86_64_abitest_foreign_regs_canary() {
    par "x86_64 abitest foreign regs canary" x86_autorun_row foreigncanary
} # gate rows

# gate-slot: reflex_actuation_scenario 10
gate_rows_reflex_actuation_scenario() {
    # THE GAP ABOVE, CLOSED. The scenario proves reflex REACTED;
    # this one proves it COMMANDED the motors.
    #
    # `[ACTSMOKE]` prints the duty the actuation itself left on the PWM
    # channel, so a handler stubbed to return success without driving anything
    # cannot produce it — which is exactly what the comment above records as
    # having been measured and left uncovered. The value is reported out of the
    # write (`motor_set_reporting`) rather than read back afterwards; see the
    # ring-3 scenario below for why that distinction is the whole assertion.
    #
    # ASSERTED ON THE REVERSE, NOT THE STOP, and that took a measurement to
    # get right. Reflex's stops go through the typed call and every one of
    # them reads `ask=0 duty=0` — indistinguishable from a stub, because
    # nothing was driving the motors beforehand in this scenario. The backup
    # is the actuation with a number in it: `dir=1` (Backward) and the duty
    # the kernel fixes at 50. It goes through the `motor.direction` op,
    # the typed form of the retired `SYS_MOTOR_ENABLE`; the marker is
    # printed by `motor_direction_reporting`, shared by both, so `dir=1 ask=30 duty=30`
    # is unchanged.
    #
    # Both wheels, because a reflex that backs up one of them steers into the
    # obstacle.
    reflex_actuation_scenario() {
        local label="userspace: reflex COMMANDS"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/reflex-commands.log"
        rm -f "$log"

        kbuild "qemu,reflex-smoke,actuation-smoke"
        make_disk $AZOS_OUT/build/disk-reflex.img
        job_disk $AZOS_OUT/build/disk-reflex.img
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$JDISK",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$!
        local i=0
        while [ "$i" -lt 360 ]; do
            grep -aq "reflex] Clear" "$log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 2
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "reflex] CRITICAL OBSTACLE" "$log" 2>/dev/null; then
            bad; echo "      the reflex never tripped, so there was nothing to"
            echo "      command. This is the 'reacts' scenario's property."
            echo "      log kept: $log"; return
        fi
        local m=0
        for id in 0 1; do
            grep -aq "ACTSMOKE] ring3 motor id=$id dir=1 ask=30 duty=30" "$log" 2>/dev/null \
                && m=$((m + 1))
        done
        if [ "$m" -ne 2 ]; then
            bad; echo "      reflex logged but did not drive both wheels backwards"
            echo "      ($m/2 matched). What the markers say:"
            grep -a -m4 "ACTSMOKE" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "userspace: reflex COMMANDS" reflex_actuation_scenario
} # gate rows

# gate-slot: seccomp_renamed_scenario 10
gate_rows_seccomp_renamed_scenario() {
    # ── Seccomp image binding ───────────────────────────────────────────
    #
    # Each seccomp image profile is bound to the SHA-256 of the exact ELF the
    # build ships (crates/core/caps/src/seccomp.rs, build/image_hashes.rs), never to
    # the name it is opened under. Two images from
    # the Makefile, both after `bench: all 41 measurements` so no scenario above
    # inherits the cap-deny-smoke kernel the second one builds. The host half,
    # every binary renamed and replaced, is tests/host/seccomp-tests.
    #
    # RENAMED: uhello's bytes over ABITEST.ELF. Bound by name, uhello would run
    # under ABITEST.ELF's row, which allows its probe (the fast IPC call), and
    # print `FAILED:`. Bound by digest it runs under UHELLO.ELF's row and its
    # probe is refused. Asserted:
    # the kernel's install line naming both, the refusal line, and no abitest.
    seccomp_renamed_scenario() {
        local label="seccomp: renamed image keeps its profile"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/seccomp-renamed.log"
        rm -f "$log"

        kbuild "qemu"
        make_disk $AZOS_OUT/build/disk-seccomp-renamed.img
        job_disk $AZOS_OUT/build/disk-seccomp-renamed.img
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$JDISK",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            grep -aqE "SECCOMP\] tid=|uhello\] FAILED" "$log" 2>/dev/null && break
            grep -aqE "AUTORUN\] REFUSED" "$log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if grep -aq "ABITEST]" "$log" 2>/dev/null; then
            bad; echo "      abitest ran: the image did not carry uhello's bytes. log kept: $log"; return
        fi
        if ! grep -aqF "[AUTORUN] seccomp: /fat/ABITEST.ELF runs under the UHELLO.ELF profile" "$log" 2>/dev/null; then
            bad; echo "      /fat/ABITEST.ELF was not confined to the profile its bytes are bound to:"
            grep -a -m3 "AUTORUN\] \(REFUSED\|seccomp\)" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if grep -aq "uhello] FAILED" "$log" 2>/dev/null; then
            bad; echo "      uhello's probe was answered: the renamed binary ran under a wider profile."
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "SECCOMP] tid=" "$log" 2>/dev/null; then
            bad; echo "      uhello gave no verdict. log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "seccomp: renamed image keeps its profile" seccomp_renamed_scenario

    # REPLACED: UHELLO.ELF one byte longer, still a loadable ELF. Its digest
    # matches no shipped ELF, so autorun refuses it before granting anything,
    # writes SAFETY_EXEC_REFUSED durably, and (cap-deny-smoke) reads the record
    # back off LOG00000.BIN. Asserted: the refusal line, the record, and that
    # uhello never printed a line. The kernel is rebuilt without the smoke
    # feature right after QEMU stops, pass or fail.
    seccomp_replaced_scenario() {
        local label="seccomp: replaced image is refused"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/seccomp-replaced.log"
        rm -f "$log"

        kbuild "qemu,cap-deny-smoke"
        make_disk $AZOS_OUT/build/disk-seccomp-replaced.img
        job_disk $AZOS_OUT/build/disk-seccomp-replaced.img
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$JDISK",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            grep -aqE "AUTORUN\] exec refusal (NOT )?RECORDED" "$log" 2>/dev/null && break
            grep -aq "uhello]" "$log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if grep -aq "uhello]" "$log" 2>/dev/null; then
            bad; echo "      the replaced binary ran:"; grep -a -m2 "uhello]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        if ! grep -aqF "[AUTORUN] REFUSED: /fat/UHELLO.ELF (" "$log" 2>/dev/null; then
            bad; echo "      autorun did not refuse the replaced image. log kept: $log"; return
        fi
        if grep -aq "exec refusal NOT RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the exec was refused and its record did not reach the disk."
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "exec refusal RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the refusal readback gave no verdict. log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "seccomp: replaced image is refused" seccomp_replaced_scenario
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 10
gate_rows_sh_prompt_exclusive_reader_ush_isa() {
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: prompt + exclusive reader ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo sh-echo-ok
#sleep 12" 120 \
            "[CONSOLE] user shell pending" "has the console" "[sh] AzOS user shell" "sh-echo-ok"
        # The component manager starts the native shell session (the only
        # supervisor of the `start = true` rows; the kernel starts it alone):
        # its banner, then one `start` line per image of the session in the
        # order the endpoints require (the name server and the terminal
        # server before the shell that calls them). The canary of the
        # `[compmgr] start SH.ELF` line is `sh: safe mode canary`, which must
        # see it where the boot launcher ignores safe mode.
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "compmgr: starts the shell session ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo compmgr-ok
#sleep 12" 120 \
            "[compmgr] AzOS component manager" "[compmgr] start NAMESD.ELF tid=" "[compmgr] start TERMD.ELF tid=" \
            "[compmgr] start SH.ELF tid=" "compmgr-ok"
        # virtio-input: the shell reads a virtio keyboard with no UART input.
        # `args` prints `argv[1]=vk1` only if the command line reached the
        # shell's parser byte by byte from the keyboard and ran (the echo of
        # the typed line carries no `argv[`). The canary kernel drops every key
        # byte at the driver: the boot line is there, the command never runs.
        USH_VKBD=1 USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: virtio keyboard ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "cd /fat
args vk1 'vk 2'" 120 \
            "[VIRTIO-INPUT] keyboard events by interrupt" "argc=3" "argv[1]=vk1" "argv[2]=vk 2"
        USH_VKBD=1 USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: virtio keyboard canary ($ush_isa)" "$ush_isa" "$ush_feat,virtio-input-canary" FAIL \
            "cd /fat
args vk1 'vk 2'" 40 \
            "argc=3" "argv[1]=vk1"
        # virtio-sound (Kconfig DRV_VIRTIO_SND): `beep` opens a playback stream
        # on the kernel's `sound.0` endpoint (three memory objects: two queues
        # and a contiguous arena), posts the periods of a 250 ms tone, drains
        # and counts the periods that came back played: 12 of 12 at 48 kHz.
        # QEMU's `none` audio backend plays them in real time and discards
        # them, so the completions are the device's own, by interrupt. Once on
        # the virtio-mmio transport and once on the PCI one (one MSI-X vector).
        # The canary is the same command with no sound device: the tool says
        # so and the count never appears.
        # With Kconfig AUDIOD (this gate's QEMU configs set it) the tool plays
        # through the audio server (`AUDIOD.ELF`, `endpoint.audio`), which holds
        # `sound.0`: the same line comes back, the periods having been mixed by
        # the server and played by the device.
        USH_QEMU_EXTRA="-audiodev none,id=a -device virtio-sound-device,audiodev=a" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: beep on virtio-sound mmio ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "beep
#sleep 1" 150 \
            "[VIRTIO-SND] virtio-mmio" "beep: 12 of 12 periods played"
        USH_QEMU_EXTRA="-audiodev none,id=a -device virtio-sound-pci,audiodev=a" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: beep on virtio-sound pci ($ush_isa)" "$ush_isa" "$ush_feat,pci" PASS \
            "beep
#sleep 1" 150 \
            "[VIRTIO-SND] virtio-pci" "beep: 12 of 12 periods played"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: beep without a device canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "beep
#sleep 1" 60 \
            "[VIRTIO-SND] " "beep: 12 of 12 periods played"
} # gate rows

# What the next sections type on every ISA.
ush_daily="mkdir /fat/DAY
cd /fat/DAY
pwd > P.TXT
cat P.TXT | wc
pwd | tr a-z A-Z
touch T.TXT
stat T.TXT
seq 3 > N.TXT
seq 3 >> N.TXT
tail -n 2 N.TXT | wc
sort N.TXT | uniq | wc
mv N.TXT M.TXT
cat M.TXT | wc
du -b M.TXT | wc
df
mkdir SUB
ls
rmdir SUB
find . -type d | wc
echo xyz | tee A.TXT | wc
echo one:two | cut -d : -f 2 | tr a-z A-Z
basename /q/leaf.txt .txt | tr a-z A-Z
dirname /twig/leafy | tr a-z A-Z
printf '<%04d>\n' 42
type touch
args one two
uptime > U.TXT
cut -d ' ' -f 1,3 U.TXT | tr ' ' =
false
echo false=\$?
true
echo true=\$?
help"
ush_daily_says=("1 1 9" "/FAT/DAY" "Type: file" "2 2 4" "3 3 6" "6 6 12" "1 2 9" "USE%" "SUB/" "1 1 2" "1 1 4" "TWO" "LEAF" "/TWIG" "<0042>"
    "COREUTIL.ELF applet" "argv[2]=two" "up=s" "false=1" "true=0" "basic utilities (COREUTIL.ELF)")
ush_uutils_each="mkdir /fat/UU
cd /fat/UU
seq 3 > N.TXT
cat -n N.TXT | wc
basename -a /q/oak7 /q/elm7 | tr a-z A-Z
dirname /twig/leafy /bough/leaf | tr a-z A-Z
pwd -P | tr a-z A-Z
jail /fat/UU true | wc
cd /
cat fat/UU/N.TXT | wc
cd /fat/UU
type basename
cat NONE.TXT | wc
dirname
echo bad=\$?"
ush_uutils_each_says=("3 6 27" "OAK7" "ELM7" "/TWIG" "/BOUGH" "/FAT/UU" "0 0 0" "3 3 6" "BASENAME.ELF applet" "cat: NONE.TXT: No such file or directory"
    "dirname: missing operand" "bad=1")
ush_machine="fsck 0
ntp
log -n 3 | cut -c 1 | wc
clock step 1800000000
date
history > /fat/H.TXT
grep 'step 18' /fat/H.TXT | cut -d ' ' -f 2,3 | tr a-z A-Z
sleep 3 &
jobs
wait
echo waited=\$?
echo quince > /fat/S1.TXT
cp /fat/S1.TXT /fat/S2.TXT
head -n 1 /fat/S2.TXT | tr a-z A-Z
rm /fat/S2.TXT
cat /fat/S2.TXT
swapon NONE
swapoff NONE
vm x
host
ps
inspect metrics/wake
why
why woke 3
tracectl info
input status
beep
power sched_hz 200
config set log_level 2
config get log_level"
ush_machine_says=("volume 0: clean" "exchanges, " "3 3 6" "stepped to unix second 1800000000" "2027-01-15 08:0" "STEP 1800000000"
    "running, tids" "waited=0" "QUINCE" "/fat/S2.TXT: no such file" "  TID  PPID PRI S NAME"
    're:^ *[0-9]+ +[0-9]+ +[0-9]+ [A-Z] TERMD\.ELF' 're:^metrics/wake/total = [1-9]' "decisions since boot (why <id> for the chain)"
    "wakes since boot, " 're:cpus=[0-9]+ entries=[0-9]+ policy=' "sak 0 pending 0" "12 of 12 periods played" "sched_hz set 200" "log_level=2")
ush_sound="-audiodev none,id=a -device virtio-sound-device,audiodev=a"
ush_wrong="cp
mv
touch
stat
rmdir
mkdir
rm
basename
dirname
printf
seq
cut
tr
grep
uniq -z
sort -z
head -z
tail -f
tee -z
du -z
df -z
date -z
find -z
ps x
host
clock
hold
fsck -z
ntp x
sensors x
log -z
swapon
swapoff
sleep x
cd /fat/NONE
take %9
inspect -z
vm x
why x
config x
echo config=\$?
kill abc
cat /fat/NONE
echo cat=\$?
ls /fat/NONE
type zz
wc < /fat/NONE
args > /fat/NONE/A
echo x > /fat/NONE/E
false > /fat/NONE/F
true > /fat/NONE/T"

# gate-slot: input_focus_events_attention_key_ush_isa 10
gate_rows_input_focus_events_attention_key_ush_isa() {
        USH_VKBD=1 USH_FORBID="$RECOVERY_PROMPT_RE|qxinput" par_row ushell_row "input: focus, events, attention key ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "cd /fat
input status
input watch -n 10 &
#wait input: focus granted, generation 1
#key f5 q x f6
#wait key 64 up
#key f7
#sleep 1
input watch -n 100 &
#wait input: focus granted, generation 2
#key ctrl-alt-delete
#wait input: focus lost$ush_in_wait
input sak
input status" 240 \
            "[inputd] AzOS input server" "sak 0 pending 0" "key 63 down" "key 16 down" "key 45 down" "key 64 up" \
            "[inputd] focus 0 -> 2 (moved)" "[inputd] focus 2 -> 0 (trusted path)" "input: focus lost" "sak 1 last at" "sak 1 pending 0" "$ush_in_end"
        # The audio server mixes (Kconfig AUDIOD): two `beep`s of different
        # lengths started one after the other are two streams on the server's
        # endpoint, one stream on the device. Each prints its own count (235 and
        # 19 periods at 48 kHz: 5000 ms and 400 ms), so both completed; the
        # server says, when the device stream ends, that it carried two streams
        # at once; and the mixer that did it held its own deadline reservation
        # (a refused one prints `no deadline reservation` and plays nothing).
        # The first is the longest tone `beep` plays so the second
        # starts while it still plays however slowly the commands are typed (a
        # 600 ms one had ended before the second was typed on a loaded host).
        # The canary is the same script with no sound device.
        USH_QEMU_EXTRA="-audiodev none,id=a -device virtio-sound-device,audiodev=a" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: two beeps mixed by audiod ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "beep 5000 &
beep 400 &
#sleep 8" 150 \
            "[audiod] mixer: deadline reservation of " "[audiod] AzOS audio server" "beep: 235 of 235 periods played" "beep: 19 of 19 periods played" \
            "[audiod] playback ended: periods " ", most streams at once 2"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: two beeps without a device canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "beep 5000 &
beep 400 &
#sleep 2" 60 \
            "beep: 235 of 235 periods played" "beep: 19 of 19 periods played" ", most streams at once 2"
        USH_FORBID="$RECOVERY_PROMPT_RE|env FOO=bar|cwd=/fat" par_row ushell_row "sh: spawn argv/env/cwd ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "export FOO=bar
cd /fat
args one 'two words'" 120 \
            "argc=3" "argv[0]=args" "argv[2]=two words" "sh: export: command not found"
        # The directory selected by `cd` is lent as the child's root. Shell
        # redirections and child operands name files relative to that directory.
        # Without `cd`, the root's write trees cover neither relative name. Lent
        # read-only, the directory keeps the file a command tries to remove, which
        # is the one copied after.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: relative names beneath the place ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir -p /fat/RELD
cd /fat/RELD
echo abc > R.TXT
jail /fat/RELD rm R.TXT
cp R.TXT S.TXT
cat S.TXT | wc
cat S.TXT | tr a-z A-Z" 150 "1 1 4" "ABC" "denied: no write tree of this row covers it"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: relative names without a place canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "echo abc > R.TXT
cp R.TXT S.TXT
cat S.TXT | wc
cat S.TXT | tr a-z A-Z" 150 \
            "1 1 4" "ABC"
        # `take %JOB` while the job writes: the file it opened through the lent folder closes under it, `tee` says so and goes on
        # with its other output, and the folder is the person's as before. The canary never takes it back.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: folder taken back from a job ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir /fat/TK
yes | jail -w /fat/TK tee OUT.TXT | wc &
#sleep 1
take %1
#sleep 1
kill %1
echo kept > /fat/TK/K.TXT
jail /fat/TK cat K.TXT | tr a-z A-Z" 150 "tee: OUT.TXT: input/output error" "KEPT"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: taken folder keeps its files canary ($ush_isa)" "$ush_isa" "$ush_feat,opened-file-is-a-root-canary" FAIL \
            "mkdir /fat/TK
yes | jail -w /fat/TK tee OUT.TXT | wc &
#sleep 1
take %1
#sleep 1
kill %1" 60 "tee: OUT.TXT: input/output error"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: folder never taken back canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "mkdir /fat/TK
yes | jail -w /fat/TK tee OUT.TXT | wc &
#sleep 2
kill %1" 60 "tee: OUT.TXT: input/output error"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: pipeline ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo a b c | wc
echo one two | cat | wc
echo piped-ok | cat" 150 \
            "1 3 6" "1 2 8" "piped-ok"
        # The native basic utilities through the shell: mkdir -p, cp, grep, sort,
        # head, tr, wc, find and rm -r on the FAT volume, then a command with no
        # native meaning (refused with what to use instead). The typed lines carry
        # none of the markers: they are counts and bytes the tools wrote.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: basic utilities ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir -p /fat/Q1/A/B
find /fat/Q1 -type d | wc
echo pear > /fat/Q1/F.TXT
echo fig >> /fat/Q1/F.TXT
echo plum >> /fat/Q1/F.TXT
cp /fat/Q1/F.TXT /fat/Q1/A/G.TXT
grep -v fig /fat/Q1/A/G.TXT | sort -r | wc
sort -r /fat/Q1/A/G.TXT | head -n 1 | tr a-z A-Z
rm -r /fat/Q1/A
find /fat/Q1 | wc
chmod 644 /fat/Q1/F.TXT" 300 \
            "3 3 30" "2 2 10" "PLUM" "2 2 22" "chmod: files have no mode bits"
        # What a person types every day, each command with the answer it gives; then each one asked wrongly, which it says. The lines
        # carry none of the answers, and no kernel line does: the canary types the same words, what programs write to the console is
        # lost (runtime canary `console-answer-lost`), and not one answer may be there. The same rows run on x86_64 below.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: daily commands ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "$ush_daily" 300 "${ush_daily_says[@]}"
        USH_NONE=1 USH_QEMU_EXTRA="-append canary=console-answer-lost" USH_FORBID="$RECOVERY_PROMPT_RE" \
            par_row ushell_row "sh: daily commands, answers lost canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "$ush_daily" 300 "${ush_daily_says[@]}"
        # What the commands from uutils do that ours never did, and that each still gets its folder: `cat` reads in it, `pwd` names
        # it, `true` starts inside a jail it is not lent, and `type` names an image of the command's own. At `/`, `cat` holds no
        # folder and reads in the root the shell lends it.
        # covers: CONFIG_UUTILS_EACH boot test
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: commands from uutils ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "$ush_uutils_each" 240 "${ush_uutils_each_says[@]}"
        # covers: CONFIG_UUTILS_EACH red
        USH_NONE=1 USH_QEMU_EXTRA="-append canary=console-answer-lost" USH_FORBID="$RECOVERY_PROMPT_RE" \
            par_row ushell_row "sh: commands from uutils canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "$ush_uutils_each" 240 "${ush_uutils_each_says[@]}"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: daily commands canary ($ush_isa)" "$ush_isa" "$ush_feat,coreutil-write-canary" FAIL \
            "mkdir /fat/DAY
cd /fat/DAY
touch T.TXT
stat T.TXT
seq 3 > N.TXT
mv N.TXT M.TXT
rmdir /fat/DAY
echo xyz | tee A.TXT | wc" 200 "Type: file"
        # What the machine says of itself, and what a person sets on it. The clock is put on a date of its own, so that `date` is right
        # for one reason only. The sound card is QEMU's, played to nobody. This machine has no swap row, guest or named host to show:
        # `swapon`, `swapoff`, `vm` and `host` are here for their complaint, which the canary loses too.
        USH_QEMU_EXTRA="$ush_sound" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" \
            par_row ushell_row "sh: the machine's own commands ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "$ush_machine" 420 "${ush_machine_says[@]}" "swapon: " "swapoff: " "vm: usage" "host: usage"
        USH_NONE=1 USH_QEMU_EXTRA="$ush_sound -append canary=console-answer-lost" USH_FORBID="$RECOVERY_PROMPT_RE" \
            par_row ushell_row "sh: the machine's own commands, answers lost canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "$ush_machine" 420 "${ush_machine_says[@]}" "swapon: " "swapoff: " "vm: usage" "host: usage"
        # `args`, `echo`, `false` and `true` take any word: what can be wrong is where their answer goes.
        # covers: cmd:cd bad
        # covers: cmd:take bad
        # covers: cmd:config bad
        # covers: cmd:kill bad
        # covers: cmd:cat bad
        # covers: cmd:ls bad
        # covers: cmd:type bad
        # covers: cmd:wc bad
        # covers: cmd:args bad
        # covers: cmd:echo bad
        # covers: cmd:false bad
        # covers: cmd:true bad
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: wrong arguments are said ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "$ush_wrong" 300 \
            "cp: usage" "mv: usage" "touch: usage" "stat: usage" "rmdir: usage" "mkdir: usage" "rm: usage" "basename: usage" "dirname: usage" "printf: usage" "seq: usage" "cut: usage" "tr: usage" "grep: usage" "uniq: " "sort: " "head: " "tail: -f: files have no change notification here" "tee: " "du: " "df: " "date: " "find: " "ps: takes no arguments" "host: usage" "clock: usage" "hold: usage" "fsck: usage" "ntp: usage" "sensors: usage" "log: usage" "swapon: usage" "swapoff: usage" "sleep: usage" "/fat/NONE: not a directory" "%9: no such job" \
            "inspect: usage" "vm: usage" "why: unknown command" "usage: config get <key>" "config=2" "abc: not a TID or %job" "/fat/NONE: no such file" "cat=1" \
            "/fat/NONE: no such directory" "zz: command not found" "/fat/NONE: cannot open for reading" "/fat/NONE/A: cannot open for writing" \
            "/fat/NONE/E: cannot open for writing" "/fat/NONE/F: cannot open for writing" "/fat/NONE/T: cannot open for writing"
        # Without the write trees in COREUTIL.ELF's row the same lines make nothing.
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: basic utilities canary ($ush_isa)" "$ush_isa" "$ush_feat,coreutil-write-canary" FAIL \
            "mkdir -p /fat/Q1/A/B
find /fat/Q1 -type d | wc
echo pear > /fat/Q1/F.TXT
cp /fat/Q1/F.TXT /fat/Q1/A/G.TXT
sort -r /fat/Q1/A/G.TXT | head -n 1 | tr a-z A-Z" 200 \
            "3 3 30" "PLUM"
} # gate rows

# gate-slot: input_focus_events_attention_key_ush_isa 30
gate_rows_sh_fd_lists_a_directory_ush_isa() {
        # The path of ONE.TXT is fd's: no typed line holds it. The canary asks for an extension no file has, and the
        # exit status says fd ran.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|command not found" USH_PORT=FD par_row port_shell_row "sh: fd lists a directory ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir /fat/FDT
cd /fat/FDT
echo x > ONE.TXT
echo y > TWO.LOG
cd /
fd -e txt . /fat/FDT
echo fd-exit \$?" 150 \
            "/fat/FDT/ONE.TXT" "fd-exit 0"
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|command not found|/fat/FDT/ONE.TXT" USH_PORT=FD par_row port_shell_row "sh: fd lists a directory canary ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir /fat/FDT
cd /fat/FDT
echo x > ONE.TXT
echo y > TWO.LOG
cd /
fd -e zzz . /fat/FDT
echo fd-exit \$?" 150 \
            "fd-exit 0"
} # gate rows

# gate-slot: sh_kibi_edits_and_saves_a_file_ush_isa 10
gate_rows_sh_kibi_edits_and_saves_a_file_ush_isa() {
            USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: kibi edits and saves a file ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_USERSPACE_KIBI=y" PASS \
                "$kibi_script" 240 "KIBI-WROTE-THIS"
} # gate rows

# gate-slot: sh_kibi_mode_not_restored_canary_ush_isa 10
gate_rows_sh_kibi_mode_not_restored_canary_ush_isa() {
                USH_IMG="$kibi_canary_img" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: kibi mode not restored canary ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_USERSPACE_KIBI=y" FAIL \
                    "$kibi_script" 240 "KIBI-WROTE-THIS"
} # gate rows

# gate-slot: sh_ps_and_the_inference_service_ush_isa 10
gate_rows_sh_ps_and_the_inference_service_ush_isa() {
        # The images that ask for more stack than a task gets by default, run:
        # MLSRV.ELF (64 KiB for its main thread, started by its own row,
        # steady when it serves the Infer interface) and TOOLBOX.ELF's `ps`
        # beside it. Each died on a write fault below a 16 KiB stack: MLSRV at
        # every start (given up after three), `ps` on its first walk. The
        # canary kernel maps the default stack whatever the image asks
        # (`user-stack-request-canary`): MLSRV.ELF dies again, never serves,
        # and the row must not see its line. The static half is `ring-3 stacks`.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: ps and the inference service ($ush_isa)" "$ush_isa" "$ush_feat,use-robot" PASS \
            "#wait \[infsrv\] serving the Infer interface
ps
#sleep 2" 240 \
            "[infsrv] serving the Infer interface on endpoint.infer" \
            "  TID  PPID PRI S NAME" " S MLSRV.ELF" " TOOLBOX.ELF"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: ps and the inference service canary ($ush_isa)" "$ush_isa" "$ush_feat,use-robot,user-stack-request-canary" FAIL \
            "#wait \[infsrv\] serving the Infer interface
ps
#sleep 2" 120 \
            "[infsrv] serving the Infer interface on endpoint.infer" " S MLSRV.ELF"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: redirect ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo hello > /fat/T1.TXT
args x > /fat/T2.TXT 2>&1
cat /fat/T2.TXT
wc < /fat/T1.TXT
cat < /fat/T1.TXT | wc" 150 \
            "argv[1]=x" "1 1 6"
} # gate rows

# gate-slot: sh_ps_and_the_inference_service_ush_isa 30
gate_rows_sh_ctrl_c_stops_a_job_ush_isa() {
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: ctrl-c stops a job ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "!spin
#wait spin: computing
^C
echo after-spin \$?
!yes
#wait ^y$
^C
echo after-yes \$?" 180 \
            "stopped by an ancestor" "after-spin forced operator" "after-yes forced operator"
        # The same flood with no ^C typed: nothing else ends the job.
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: ctrl-c not typed, the job goes on canary ($ush_isa)" "$ush_isa" "$ush_feat" FAIL \
            "!yes
#wait ^y$
!echo after-yes \$?
#sleep 5" 60 \
            "after-yes forced operator"
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: kill reaches descendants only ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "kill 1
kill 2" 120 \
            "no such descendant"
        par_row ushell_row "sh: exit gives the console back ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "spin &
!exit 0
#wait $RECOVERY_PROMPT_RE" 150 \
            "die-with-parent" "[CONSOLE] console program /fat/TERMD.ELF gave up: recovery console (tid=" "re:$RECOVERY_PROMPT_RE"
        # USHELL2. ^C on ONE hart: the console's RX interrupt delivers ^C to
        # the foreground job itself (`console_signal`), whatever the
        # priorities. The `[SPAWN][PRIO]` line pins the number the tool
        # actually ran at (shell 26, tool 27).
        # The `[SPAWN][PRIO]` line of a spawn that applied its row's
        # priority as declared is debug output (`spawn-log`); both rows ask
        # for it, and so do the `linux:` rows below that wait for `row=<ELF>`
        # (static ELF, pthreads): without it they could never pass.
        USH_SMP=1 USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: ctrl-c on one hart ($ush_isa)" "$ush_isa" "$ush_feat,spawn-log" PASS \
            "!spin
#wait spin: computing
^C
echo after-spin \$?" 120 \
            "row=TOOLBOX.ELF class=best_effort declared=27 applied=27" "stopped by an ancestor" "after-spin forced operator"
        # The power family's ring-3 form: `POWER.ELF`, through the
        # `power` endpoint its row grants. Rate read, set, read back;
        # suspend, which this image refuses with reason 1 (not built in): the
        # gate's config is PRESET_ROBOT and Kconfig SYSTEM_SUSPEND is never
        # on a robot image (its safety loop must keep running), so the row
        # asserts that refusal, not a resume (a robot build never
        # suspends); an orderly reboot (the rebooted
        # shell's prompt answers the next line); an orderly power-off ends
        # QEMU.
        USH_FORBID="$RECOVERY_PROMPT_RE|\[AUTHORITY\]" par_row ushell_row "sh: power tool ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "power sched_hz 200
power sched_hz
power suspend
power reboot
echo after-reboot
!power shutdown
#wait POWER\] shutdown by" 240 \
            "sched_hz set 200" "[SCHED] Scheduler rate set to 200 Hz" "sched_hz 200" \
            "[PM] suspend REFUSED: reason 1" "power: suspend refused: reason 1" "[POWER] reboot by tid" "after-reboot" \
            "[POWER] shutdown by tid"
        # Without the right to act (`power-cap-canary` leaves POWER.ELF's endpoint READ only):
        # every operation is refused by the capability, recorded (the
        # `[AUTHORITY]` line prints only when the record was handed to the
        # recorder), and does not run.
        USH_FORBID="$RECOVERY_PROMPT_RE|Scheduler rate set|System suspended" par_row ushell_row "sh: power refused without the power right ($ush_isa)" "$ush_isa" "$ush_feat,power-cap-canary" PASS \
            "power sched_hz 200
power suspend" 150 \
            "[AUTHORITY] sched_hz set REFUSED" "[AUTHORITY] pm suspend REFUSED" "(recorded)" \
            "power: sched_hz refused" "power: suspend refused"
        # An orderly power-off or reboot makes
        # what was written durable on both layers. POWER.ELF asks `Power::sync`
        # first; the kernel's orderly path then syncs every volume again,
        # flushes the boot disk and shuts down its controller and the
        # kernel-held devices (`[ORDERLY]` lines, in that order). The file is
        # written, the machine powered off through the service, and boot 2 (a
        # second QEMU on the same volume) reads it back (`wc`: the counts are
        # not in the typed line). The reboot row is the same path through
        # `Power::reboot` on one QEMU. No canary here: the time the shell takes
        # to start POWER.ELF is longer than FS_WRITEBACK_MAX_AGE_MS on a loaded
        # host, so `fs-wb` may write the file first (measured: the
        # sync-skip canary kept the file). The deterministic canary is the
        # kernel smoke's (`power-off: the kernel's sync keeps a written file`).
        # QEMU's virtio-blk cannot tell the device half (its cache is the
        # host's page cache, which a power-off keeps): `[ORDERLY] disk:` is
        # asserted printed, not its effect.
        ush_poweroff_row() { # ush_poweroff_row <label (isa)> <rv|arm|x86> <features>; x86 with USH_KERNEL
            local label="$1" isa="$2" feats="$3"
            local img="$CI_LOG_DIR/ush-poweroff-$isa.img"
            mkdir -p "$CI_LOG_DIR"; rm -f "${img:?}"
            USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE|\[AUTHORITY\]" \
                ushell_row "$label, boot 1" "$isa" "$feats" PASS \
                "#wait \[OTA\] Boot marked good
!echo durable-ok > /fat/DUR.TXT
!power shutdown
#wait \[POWER\] shutdown by" 240 \
                "[POWER] sync by tid" "[ORDERLY] filesystems: " "[ORDERLY] disk: flush " "[POWER] shutdown by tid"
            # Boot 2 boots the kernel boot 1 was built and cloned for: after
            # its par_ready a parallel job may not build (`par_shared`).
            local k2="${USH_KERNEL:-$KERNEL}"; [ "$isa" != arm ] || k2="$A64_IMG"
            USH_KERNEL="$k2" USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE" ushell_row "$label" "$isa" "$feats" PASS \
                "wc < /fat/DUR.TXT" 120 \
                "1 1 11"
            rm -f "$img"
        }
        par_row ush_poweroff_row "sh: power-off keeps a written file ($ush_isa)" "$ush_isa" "$ush_feat"
        USH_FORBID="$RECOVERY_PROMPT_RE|\[AUTHORITY\]" par_row ushell_row "sh: reboot keeps a written file ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo durable-ok > /fat/DUR.TXT
power reboot
wc < /fat/DUR.TXT" 240 \
            "[POWER] sync by tid" "power: filesystems synced" "[ORDERLY] filesystems: " "[ORDERLY] disk: flush " \
            "[POWER] reboot by tid" "1 1 11"
        # The other privileged families' tools (`FLIGHT.ELF`,
        # `BEHAVIOR.ELF`, `CONFIG.ELF`, `OTA.ELF`), each through the
        # endpoint its row grants, running the console's
        # own command bodies; and `ps` (TOOLBOX.ELF) over the introspection
        # tree's admin task list. Only
        # reversible operations: an arm that is refused, a disarm, a layer off then on, a key
        # set then read back, the status and a rollback that a fresh volume
        # answers "already on the last good slot". `ps` holds the full task
        # view (`Cap<Task>` READ on "tasks"), so it lists a
        # task that is not its own descendant: an idle task (PPID 0, PRI 31,
        # running), whatever its TID: since the camera's capture task (B2)
        # is created first, the idle tasks no longer start at TID 1.
        # Without the grant its row is refused the admin region and `ps`
        # lists nothing.
        # `flight-tool-drivetrain`
        # gives the drivetrain to FLIGHT.ELF (the default topology gives it to
        # the autorun row: one writer per motor). A drone,
        # and its volume names no stop pin: the arm reaches the kernel and is refused for that.
        USH_FORBID="$RECOVERY_PROMPT_RE|REFUSED|command not found" par_row ushell_row "sh: family tools ($ush_isa)" "$ush_isa" "$ush_feat,use-robot,flight-tool-drivetrain,CONFIG_ROBOT_DRONE=y,CONFIG_ESTOP_STALL_FLIGHT_MS=1000" PASS \
            "flight arm
flight disarm
behavior disable 2
behavior status
behavior enable 2
config set log_level 2
config get log_level
ota status
ota rollback
ps" 240 \
            "[FLIGHT] flight arm by tid" "[FLIGHT] ARM refused — no stop pin is read" "flight: arm refused: no stop pin is read" "[FLIGHT] DISARMED" "flight: disarm ok" \
            "behavior: L2 disabled" "behavior: enabled layers L0 L1 L3" "behavior: L2 enabled" \
            "[CFG] set by tid" "log_level=2" "ota: active A last-good A" \
            "ota: already on the last good slot" "  TID  PPID PRI S NAME" " TOOLBOX.ELF" " R inspect" \
            "     0  31 R idle"
        # Canary half (`family-cap-canary` leaves each tool's endpoint READ only):
        # every operation refused by the missing right, recorded (the `[AUTHORITY]`
        # line prints only when the record reached the recorder), not run.
        USH_FORBID="$RECOVERY_PROMPT_RE|FLIGHT\] ARMED|CFG\] set by|behavior: L2|ota: active" par_row ushell_row "sh: family tools refused without their capability ($ush_isa)" "$ush_isa" "$ush_feat,use-robot,family-cap-canary" PASS \
            "flight arm
behavior disable 2
config set log_level 2
ota rollback" 150 \
            "[AUTHORITY] flight arm REFUSED" "[AUTHORITY] behavior disable REFUSED" \
            "[AUTHORITY] config set REFUSED" "[AUTHORITY] ota rollback REFUSED" "(recorded)" \
            "flight: arm refused" "ota: rollback refused"
        # `exit 1` ends the shell and, with its status, the terminal server (the
        # console program) with it; the component manager restarts both, the
        # server first (`exited: restarting` is the kernel's line for each
        # death, so the restart path is real: three restarts show it). The
        # fourth failure exhausts both bursts in one reap
        # (`SUP_RESTART_BURST` = 3 restarts): nothing takes the console within
        # `SH_START_TIMEOUT_S` of that death, and the recovery console does.
        # Either way the console says `console program /fat/TERMD.ELF gave up:
        # recovery console (` once; the boot's `pending (recovery console
        # after` line does not match it.
        par_row ushell_row "sh: supervisor gives up, recovery console ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "exit 1
exit 1
exit 1
!exit 1
#wait $RECOVERY_PROMPT_RE" 180 \
            "exited: restarting" "[compmgr] restart SH.ELF" "[compmgr] give-up TERMD.ELF" "[CONSOLE] console program /fat/TERMD.ELF gave up: recovery console (" "re:$RECOVERY_PROMPT_RE"
        # ── The Linux personality ──────────────────────
        # `LXHELLO.ELF` is a static Linux ELF (`userspace/tests/lxhello`, our
        # own C, no C library) run from the shell under its row's
        # `abi = "linux"` (`linux-abi-test`). It checks its initial stack
        # (argv, env, auxv), identity, time and sleep, brk and mmap, the tty
        # ioctls, signal state, a pipe through dup3, a file (fstat, read,
        # lseek), newfstatat, getdents64 over /fat, writev, wait4, fcntl,
        # and prints `lx: done failures=0`. The capability canary is inside
        # it: its row holds nothing, so `openat(O_CREAT)` under /fat must be
        # refused by the native tree gate AND recorded (`(recorded)` prints
        # only when the record reached the recorder). A call it does not
        # answer gets `-ENOSYS`, reported, never a native call.
        # Canaries: `linux-abi-caps-canary` grants the row `/fat` read-write,
        # so the create succeeds and the refusal lines are missing;
        # `linux-abi-tag-canary` never tags the task, so its Linux numbers hit
        # the native table and seccomp kills it at its first call.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|lx: .* FAIL|SECCOMP" par_row ushell_row "linux: static ELF under the personality ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log" PASS \
            "lxhello one 'two words'
echo after-lx \$?" 120 \
            "row=LXHELLO.ELF" "lx: hello from a static Linux ELF, argc=3 [lxhello] [one] [two words]" \
            "lx: auxv ok" "lx: getrandom ok" "lx: vdso getrandom ok" "lx: pipe ok" "lx: file ok" "lx: getdents64 ok" "lx: writev ok" \
            "[LINUX] tid=" "openat refused by the capability check: -EACCES (recorded)" \
            "lx: create outside caps refused ok" "not answered by the personality: -ENOSYS" \
            "lx: fork+wait4 ok" "lx: fp state kept across switches ok" "lx: thread pointer kept across switches ok" \
            "lx: fork child holds only its row ok" \
            "lx: inherited file reads [ab]" "lx: fork shares the file offset ok" \
            "lx: exec child argc=2 ok" "lx: execve ok" \
            "lx: execve: the new image starts with every register zero but sp ok" \
            "lx: signal handler ok" "lx: sigreturn restores fp ok" "lx: signal mask ok" "lx: sigchld ok" \
            "lx: default action ok" "lx: sigpipe ok" "lx: kill a child: eintr + handler ok" \
            "lx: kill the parent refused ok" "lx: signal delivered at an interrupt ok" \
            "lx: wait4 reports a signalled child WIFSIGNALED ok" \
            "lx: orphan adopted by its subreaper ok" \
            "lx: mprot: a store to PROT_READ memory faults ok" "lx: mprot: mprotect(PROT_READ) makes a store fault ok" \
            "lx: mprot: mprotect(PROT_EXEC) is refused ok" "lx: mprot: a PROT_NONE mapping made read-write ok" \
            "lx: done failures=0" "after-lx 0"
} # gate rows

# gate-slot: linux_runtime_canary_in_kernel_personality_ush_isa 10
gate_rows_linux_runtime_canary_in_kernel_personality_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: runtime canary, in-kernel personality ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log" FAIL \
            "$lx_rt_script" 150 "${lx_rt_markers[@]}"
} # gate rows

# gate-slot: linux_runtime_canary_in_kernel_personality_ush_isa 30
gate_rows_linux_tag_canary_native_table_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: tag canary, native table ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-tag-canary" FAIL \
            "lxhello
echo after-lx" 120 \
            "lx: hello from a static Linux ELF" "lx: done failures=0"
        # Shared open file descriptions: a descriptor inherited
        # across fork, or dup'ed, shares one offset with its original, as in
        # Linux. LXHELLO's child writes "a" to an inherited /tmp descriptor,
        # the parent then writes "b"; the file must read "ab" (the main row
        # above). Canary `fd-private-offset-canary`: every dup gets a private
        # copy of the offset, the parent overwrites the child's byte and the
        # file reads "b".
        # LXHELLO's `mprot:` checks (a store to PROT_READ
        # memory, and to memory `mprotect` made read-only, faults; PROT_EXEC is
        # refused; a PROT_NONE mapping is made usable). Canary
        # `mmap-prot-canary`: read-write mappings, `mprotect` a no-op.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: mmap prot canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,mmap-prot-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: mprot: a store to PROT_READ memory faults ok" "lx: mprot: mprotect(PROT_READ) makes a store fault ok"
        # The exec hand-off: LXHELLO's exec child execs with a pattern in
        # every register but sp, the arguments and the number (aarch64: in
        # TPIDR_EL0 too), and its exec'd image must find all of them zero at
        # `_start` (exits 8 otherwise). Canary `exec-regs-canary`: the hand-off
        # writes only pc/status/sp and keeps the thread pointer, as before.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: exec regs canary, old image's registers kept ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,exec-regs-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: execve: the new image starts with every register zero but sp ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: shared offset canary ($ush_isa)" "$ush_isa" "$ush_feat,fd-private-offset-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: inherited file reads [ab]" "lx: fork shares the file offset ok"
} # gate rows

# gate-slot: linux_fp_canary_file_not_switched_rv 10
gate_rows_linux_fp_canary_file_not_switched_rv() {
            USH_SMP=1 USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fp canary, file not switched (rv)" rv "$ush_feat,linux-abi-fp-canary" FAIL \
                "lxhello
echo after-lx" 150 \
                "lx: fp state kept across switches ok"
            # The F/D state (arch/riscv/src/user_fp.rs): the trap frame's FS
            # says whether a state was written (`riscv-fp-clean-canary` reads
            # every state as unwritten, so none is saved).
            USH_SMP=1 USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fp dirty canary, written state not saved (rv)" rv "$ush_feat,riscv-fp-clean-canary" FAIL \
                "lxhello
echo after-lx" 150 \
                "lx: fp state kept across switches ok"
} # gate rows

# gate-slot: linux_tls_canary_tpidr_el0_not_switched_arm 10
gate_rows_linux_tls_canary_tpidr_el0_not_switched_arm() {
            USH_SMP=1 USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: tls canary, TPIDR_EL0 not switched (arm)" arm "$ush_feat,linux-abi-fp-canary" FAIL \
                "lxhello
echo after-lx" 150 \
                "lx: thread pointer kept across switches ok"
} # gate rows

# gate-slot: linux_signal_canary_nothing_delivered_ush_isa 10
gate_rows_linux_signal_canary_nothing_delivered_ush_isa() {
        # The main row above runs LXHELLO's signal checks
        # (a handler at kill's return with siginfo, the FP file and every
        # register back after rt_sigreturn, a mask holding a signal pending,
        # SIGCHLD at a child's exit, a default action ending a task with
        # 128 + signo, SIGPIPE ignored then default, a parent's signal ending
        # a child's sleep with -EINTR and running its handler, a child refused
        # signalling its parent, and delivery at an interrupt to a task that
        # makes no syscall). Canaries, each compiling one property out:
        # nothing delivered; no SIGCHLD; no SIGPIPE.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: signal canary, nothing delivered ($ush_isa)" "$ush_isa" "$ush_feat,linux-signal-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: signal handler ok" "lx: signal delivered at an interrupt ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: sigchld canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-sigchld-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: sigchld ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: sigpipe canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-sigpipe-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: sigpipe ok"
        # LXHELLO's `stage_orphans` — a child marked with
        # `prctl(PR_SET_CHILD_SUBREAPER)` adopts the grandchild its own child
        # leaves behind (`getppid`, `wait4(-1)`; the main row above). Canary
        # `orphan-reparent-canary`: nothing is re-parented, the grandchild's
        # notice is dropped, and the adoption line is missing.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: orphan canary, no re-parent ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,orphan-reparent-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: orphan adopted by its subreaper ok"
        # The same line with the mark never set (`subreaper-mark-canary`): the
        # grandchild goes past the child that asked to adopt it.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: orphan canary, mark never set ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,subreaper-mark-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: orphan adopted by its subreaper ok"
        # The shell waits for its jobs by their handles and adopts nothing.
        # `lxhello orphan` (a job) forks a grandchild and exits at once: the job
        # ends with its own status, and the grandchild has no parent (a shell
        # volume has no autorun, so no init), so its end is kept for nobody.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: jobs waited by handle ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test" PASS \
            "lxhello orphan &
#wait lx: orphan ppid=
wait
echo job-status \$?
jobs
echo after-orphan" 120 \
            "lx: orphan forked, parent exits" "lx: orphan ppid=0 not adopted" "job-status 0" "after-orphan"
} # gate rows

# gate-slot: linux_pthreads_ush_isa 10
gate_rows_linux_pthreads_ush_isa() {
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE|lxthr: .* FAIL|SECCOMP|PAGE FAULT" par_row ushell_row "linux: pthreads ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,spawn-log" PASS \
                "lxthr
echo after-lxthr \$?" 150 \
                "row=LXTHR.ELF" "lxthr: pthread_create x4 ok" "lxthr: pthread_join x4 ok" \
                "lxthr: mutex contention keeps the count exact ok" "lxthr: tls distinct per thread ok" \
                "lxthr: gettid differs from getpid in a thread ok" "lxthr: shared file reads [ab]" \
                "lxthr: a second round of threads ok" \
                "lxthr: FUTEX_CMP_REQUEUE reads a word on an untouched page ok" \
                "lxthr: a process signal lands on an unblocked thread ok" \
                "lxthr: tgkill to a blocked thread stays pending on it ok" \
                "lxthr: a fatal signal ends every thread; wait sees WIFSIGNALED ok" \
                "lxthr: a leader's pthread_exit releases its clear-tid word ok" \
                "lxthr: execve from a thread: the parent reaps the new image under the forked PID ok" \
                "lxthr: execve from a thread: the new image runs under the forked PID ok" \
                "lxthr: execve from a thread: the exec'ing thread is the only one left (gettid == getpid) ok" \
                "lxthr: execve from a thread: the new image creates and joins a thread ok" \
                "ended 3 other thread(s) before replacing its image" \
                "lxthr: writev is one transfer: no other writer between its segments ok" \
                "lxthr: pthread_cond_broadcast wakes every waiter ok" \
                "lxthr: FUTEX_CMP_REQUEUE wakes one and moves the rest (herd counter 1) ok" \
                "lxthr: FUTEX_CMP_REQUEUE refuses a changed word with EAGAIN ok" \
                "lxthr: every requeued waiter runs after the target's wake ok" \
                "lxthr: done failures=0" "after-lxthr 0"
            # Canaries over the same run: a process-directed
            # signal always to the leader (which blocks it); a tgkill posted
            # as the process's (an unblocked thread takes it); wait4 reporting
            # a signalled child as exited 128 + n.
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: thread signal canary, leader only ($ush_isa)" "$ush_isa" "$ush_feat,linux-sig-thread-canary" FAIL \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: a process signal lands on an unblocked thread ok"
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: tgkill canary, posted to the process ($ush_isa)" "$ush_isa" "$ush_feat,linux-tkill-process-canary" FAIL \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: tgkill to a blocked thread stays pending on it ok"
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: wait4 canary, signalled child exited ($ush_isa)" "$ush_isa" "$ush_feat,linux-wait-exited-canary" FAIL \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: a fatal signal ends every thread; wait sees WIFSIGNALED ok"
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: pthreads tls canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,threads-tls-canary" FAIL \
                "lxthr
echo after-lxthr \$?" 120 \
                "lxthr: tls distinct per thread ok" "lxthr: done failures=0"
            # `leader-cleartid-canary` never clears
            # a thread-group leader's clear-tid word, so the thread left after
            # the leader's pthread_exit waits on musl's thread-list lock and
            # the child's backstop thread ends it after 3 s. A PASS row on the lines only that
            # failure prints (not a FAIL row, which a run that never reached
            # lxthr would also pass): the wedge, the check's FAIL, and that
            # check alone failing.
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: leader clear-tid canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,leader-cleartid-canary" PASS \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: leader-exit child wedged" \
                "lxthr: a leader's pthread_exit releases its clear-tid word FAIL" \
                "lxthr: done failures=1"
            # A Linux execve from a thread that is not the leader
            # (musl pthreads; the check is LXTHR's `exec_from_thread`): the
            # kernel ends the other three threads (the leader in a timed
            # sleep, one in a condition wait with no deadline, one in a timed
            # sleep), the leader runs the image under the forked PID, and the parent
            # reaps the new image under it. The main row reads the four
            # checks and the kernel's `[EXEC] ... ended 3` line. Canary
            # `exec-no-dethread-canary` (the other threads run on, the
            # exec'ing thread keeps its own TID): a PASS row on the check's
            # FAIL line, which only a run that reached it prints. Not on
            # `done failures=`: the canary leaves the old threads running in
            # the new image and the later checks of the same run wedge on it
            # (the writev writer's bytes land on the console), so the run
            # never gets that far; the new image reports before it creates a
            # thread of its own for the same reason.
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE|ended [0-9]+ other thread" par_row ushell_row "linux: exec from a thread: dethread canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,exec-no-dethread-canary" PASS \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: execve from a thread: the exec'ing thread is the only one left (gettid == getpid) FAIL"
            # A Linux writev is ONE transfer (LXTHR's
            # `writev_atomic`: a thread's 50 + 3000-byte writev waits whole
            # for pipe room; main's 40-byte write lands before it, never
            # between its segments). Canary `writev-per-segment-canary` (one
            # write per iovec again): a PASS row on the check's FAIL line,
            # which only a run that reached it prints.
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: writev one transfer canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,writev-per-segment-canary" PASS \
                "lxthr
echo after-lxthr \$?" 150 \
                "lxthr: writev is one transfer: no other writer between its segments FAIL" \
                "lxthr: done failures=1"
            # The races only a fork reaches: a page copied while its other holder stores to it or ends. The storm that needs no
            # personality is STRESS.ELF's. Canary `cow-shared-write-canary`: a shared page stays writable on both sides.
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE|lxthr: .* FAIL|SECCOMP|PAGE FAULT" par_row ushell_row "linux: fork storm ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test" PASS \
                "lxthr fork 20 1
echo after-storm \$?" 120 \
                "lxthr: fork storm: no store of a thread was lost ok" "lxthr: fork storm: every child kept its own copy ok" "after-storm 0"
            USH_DISK=lxthr USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fork storm canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-threads-test,cow-shared-write-canary" PASS \
                "lxthr fork 20 1
echo after-storm \$?" 120 \
                "lxthr: fork storm: every child kept its own copy FAIL" "after-storm 1"
} # gate rows

# gate-slot: linux_fork_child_mprotect_is_private_ush_isa 30
gate_rows_trace_producer_index_canary_ush_isa() {
        USH_SMP=4 USH_QEMU_EXTRA='-icount shift=0,sleep=off' USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "trace: producer-index canary ($ush_isa)" "$ush_isa" "$ush_feat,trace-producer-canary" FAIL \
            "spin &
spin &
tracectl stream -n 20000 -t 30000 -q" 180 \
            "tracectl: read 20000 records from 4 cpus" "drops=0 lost=0"
        USH_SMP=4 USH_FORBID="$RECOVERY_PROMPT_RE|tracectl: cpus=|tracectl: start mask=|tracectl: read " par_row ushell_row "trace: refused without Cap<Trace> ($ush_isa)" "$ush_isa" "$ush_feat,trace-cap-canary" PASS \
            "tracectl info
tracectl start
tracectl stream -n 10" 150 \
            "[TRACE] op 0x8003 REFUSED" "lacks Cap<Trace> READ (recorded)" \
            "[TRACE] op 0x8407 REFUSED" "lacks Cap<Trace> WRITE (recorded)" \
            "tracectl: info refused:  rc=-18" "tracectl: start refused:  rc=-18"
        # Static keys (`KTRACE_STATIC_KEYS`): a class switched on and off while
        # tracectl streams. Every masked site is a nop (boot readback: 0
        # refused, text RX at every site, the alias unmapped); `tracectl
        # start` rewrites the syscall class's sites to branches and back. The
        # stream dates each mask change by the kernel's clock (region header)
        # and counts per segment: syscalls absent before, present while on
        # (the controller's own calls at least), and no record of a masked
        # class past a 20 ms grace ("outside"), 0 drops. Not the irq class:
        # under -icount its rate (~20k records/s) made 0 drops a statement
        # about the reader's time slice, not the keys. Hand canary (enabling
        # never re-patches a site to its branch): red, sched=0 in every
        # segment.
        USH_SMP=4 USH_QEMU_EXTRA='-icount shift=0,sleep=off' USH_FORBID="$RECOVERY_PROMPT_RE|segment 0 mask=0x1 sched=[0-9]+ irq=[0-9]+ syscall=[1-9]|segment 1 mask=0x5 sched=[0-9]+ irq=[0-9]+ syscall=0 |outside=[1-9]|mask=0x[0-9a-f]+ sched=0 |ms, drops=[1-9]|drops=[0-9]+ lost=[1-9]|REFUSED|Killing user task|could not start" par_row ushell_row "trace: static keys toggled live ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "spin &
!tracectl stream -t 60000 -m 2 -p 10 -c sched -q &
#wait tracectl: stream mask=0x1 cpus=
#sleep 2
tracectl start sched,syscall
#sleep 4
tracectl start sched
#wait tracectl: segment 2" 300 \
            " 0 refused; now " "0 branch; text RX at" "mapped=false" "tracectl: start mask=0x5 was=0x1" "tracectl: start mask=0x1 was=0x5" \
            "tracectl: segment 0 mask=0x1 " "tracectl: segment 1 mask=0x5 " "tracectl: segment 2 mask=0x1 " "drops=0 lost=0"
} # gate rows

# gate-slot: sh_lockdown_ush_isa 10
gate_rows_sh_lockdown_ush_isa() {
        USH_KERNEL="$ush_lk" USH_FORBID="$RECOVERY_PROMPT_RE|user shell pending|Scheduler rate set|FLIGHT\] ARMED|PM\] Entering suspend|System suspended" \
            par_row ushell_row "sh: lockdown ($ush_isa)" "$ush_isa" qemu PASS \
            "echo locked-ok
#sleep 12
flight arm
pm suspend
power sched_hz 200
power suspend" 150 \
            "[CONSOLE] lockdown: no kernel console task" "locked-ok" \
            "sh: flight: not permitted" "sh: pm: command not found" \
            "sh: power: not permitted"
} # gate rows

# gate-slot: prof_pmu_overflow_samples_ush_isa 10
gate_rows_prof_pmu_overflow_samples_ush_isa() {
        USH_KERNEL="$ush_pk" USH_SMP=4 USH_QEMU_EXTRA="$ush_pmu_on" USH_FORBID="$RECOVERY_PROMPT_RE|sample=none|origins: tick=[0-9]+ pmu=0 |REFUSED" \
            par_row ushell_row "prof: PMU overflow samples ($ush_isa)" "$ush_isa" qemu PASS \
            "spin &
spin &
tracectl profile -t 4000" 240 \
            "$ush_pmu_mark" "tracectl: profile read " "tracectl: profile origins: tick="
} # gate rows

# gate-slot: compositor_window_damage_trusted_path_rv 10
gate_rows_compositor_window_damage_trusted_path_rv() {
            USH_VKBD=1 USH_QEMU_EXTRA="-device ramfb" USH_KERNEL="$ush_ck" \
            USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|input: focus granted, generation 2" \
                par_row ushell_row "compositor: window, damage, trusted path (rv)" rv qemu,ramfb PASS \
                "cd /fat
#wait \[compsrv\] display claimed
window show -n 3
window status
input watch -n 100 &
#wait input: focus granted, generation 1
#key ctrl-alt-delete
#wait input: focus lost
input watch -n 1
#wait \[compsrv\] trusted path handed on
input watch -n 100 &
#wait input: focus granted, generation 3" 240 \
                "[compsrv] AzOS compositor" "[compsrv] display claimed: 640x480" "[compsrv] window 1 attached 96x64" \
                "[compsrv] present 1: damage" "window: frame 3 drawn" "window: detached" "[compsrv] window 1 detached" "windows 0 chords 0" \
                "[compsrv] trusted path: banner up" "input: take_focus refused (outcome 1)" \
                "[inputd] focus 1 -> 0 (trusted path)" "[inputd] focus 0 -> 0 (refused: no grant)" \
                "[compsrv] trusted path handed on" "input: focus granted, generation 3"
    # On the gui configuration (INPUTD_FOCUS_HOLD_MS 2000 with a compositor) a second plain
    # take within the hold of the first grant is refused, and one made after it moves the
    # focus. Typing the second take takes under a second; with the hold at 0 it would be
    # granted at once (no refusal line), with a long hold the third take never is.
        USH_VKBD=1 USH_QEMU_EXTRA="-device ramfb" USH_KERNEL="$ush_ck" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" \
            par_row ushell_row "compositor: focus hold on the gui config (rv)" rv qemu,ramfb PASS \
            "cd /fat
#wait \[compsrv\] display claimed
input watch -n 100 &
#wait input: focus granted, generation 1
input watch -n 1
#sleep 3
input watch -n 100 &
#wait input: focus granted, generation 2" 240 \
            "input: take_focus refused (outcome 1)" "[inputd] focus 1 -> 1 (refused: no grant)" "[inputd] focus 1 -> 2 (moved)" "input: focus granted, generation 2"
    # `memory: programs at rest (arm)`, on riscv64's ramfb. Literal labels: the row tables are read from them.
    local rest_forbid="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|IMAGE-REST\] .* is not running"
    local rest_script="#wait \[IMAGE-REST\] done
echo rest-ok"
    USH_QEMU_EXTRA="-device ramfb -append canary=image-rest-run" USH_KERNEL="$ush_ck" USH_FORBID="$rest_forbid" \
        par_row ushell_row "memory: programs at rest (rv)" rv qemu,ramfb PASS "$rest_script" 300 \
        're:\[IMAGE-REST\] PKGD\.ELF holds [0-9]+ KiB, limit [0-9]+: ok' 're:\[IMAGE-REST\] COMPSRV\.ELF holds [0-9]+ KiB, limit [0-9]+: ok' \
        "[IMAGE-REST] done, at rest: yes"
    USH_QEMU_EXTRA="-device ramfb -append canary=image-rest-run,image-zeros-eager" USH_KERNEL="$ush_ck" USH_FORBID="$rest_forbid" \
        par_row ushell_row "memory: programs at rest canary (rv)" rv qemu,ramfb PASS "$rest_script" 300 \
        're:\[IMAGE-REST\] COMPSRV\.ELF holds [0-9]+ KiB, limit [0-9]+: OVER'
} # gate rows

# gate-slot: ush_safe_mode_row 10
gate_rows_ush_safe_mode_row() {
    # ── sh: safe mode (both ISAs) ──────────────────────────────────────────
    #
    # Safe mode hands the console to the recovery console at once: the
    # loader starts no ring-3 program, `SH.ELF` included. The shell volume is
    # walked into safe mode the way `safe mode: attempts exhausted` does it
    # (`safe-mode-smoke` crashes boots 1-3 after their unconfirmed mark), then
    # boot 4 must print the recovery reason and the recovery prompt, and must not start
    # the user shell: the component manager's `[compmgr] start SH.ELF` line
    # (printed in every build, debug or not) is forbidden. It replaces the
    # spawn's `SH.ELF profile` line, which a release build no longer prints.
    # Canary `safe-mode-launch-canary` (the boot launcher ignores safe mode):
    # boot 4 starts the shell and the row must be red on that line.
    #
    # `safe mode: signed minimal set`: the same walk on a kernel built with
    # SAFE_MODE_SET_SIGNED_MINIMAL and a volume whose signed topology marks
    # LOGD.ELF `safe` (make topo-volume). Boot 4 must start the component manager and
    # LOGD.ELF, and must start no other row (the shell, whose start line is
    # forbidden as above), and the boot launcher must not refuse. Canary
    # `safe-set-canary` (the set admits every row): the shell starts, red.
    ush_safe_mode_row() { # <rv|arm|x86> [ok|canary|set|set-canary|plan]
        local isa="$1" mode="${2:-ok}" disk log n i pid missing="" want tag cfg="" short settle=24 tisa
        local label="sh: safe mode ($1)" feats="qemu,safe-mode-smoke"
        local -a app=()
        case "$mode" in
        canary)     label="sh: safe mode canary ($1)"; feats="$feats,safe-mode-launch-canary" ;;
        set)        label="safe mode: signed minimal set ($1)" ;;
        plan)       label="safe mode: shell launch grant canary ($1)"; app=(-append canary=safe-plan-canary) ;;
        set-canary) label="safe mode: signed minimal set canary ($1)"; feats="$feats,safe-set-canary" ;;
        esac
        case "$mode" in set|set-canary|plan) settle=60 ;; esac
        # The ok row and its canary run as parallel jobs: their disk and logs
        # must not share a path, or one row overwrites the other mid-boot.
        tag="$isa-$mode"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        disk="$CI_LOG_DIR/ush-safe-mode-$tag.img"; rm -f "$disk" "$CI_LOG_DIR"/ush-safe-mode-"$tag"-boot*.log
        short=a64; tisa=aarch64
        [ "$isa" = rv ] && { short=rv; tisa=riscv64; }
        [ "$isa" = x86 ] && { short=x86; tisa=x86_64; }
        case "$mode" in
        set|set-canary|plan)
            cfg="$ROW_DIR/safe-set.config"
            cp "${REPO_ROOT}/config/defconfigs/$(gate_defc "$short" "$feats").config" "$cfg"
            printf 'CONFIG_SAFE_MODE_SET_SIGNED_MINIMAL=y\n' >>"$cfg"
            if [ "$mode" = plan ]; then printf 'CONFIG_CANARY_RUNTIME=y\n' >>"$cfg"; fi
            if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
                || ! grep -q '^CONFIG_SAFE_MODE_SET_SIGNED_MINIMAL=y$' "$cfg"; then
                bad; echo "      $cfg: olddefconfig lost SAFE_MODE_SET_SIGNED_MINIMAL"; return
            fi ;;
        esac
        if [ "$isa" = rv ]; then
            if [ -n "$cfg" ]; then KCONFIG_CONFIG="$cfg" kbuild "$feats"; else kbuild "$feats"; fi \
                || { bad; echo "      the safe-mode-smoke kernel did not build"; return; }
            row_disk $AZOS_OUT/build/disk-sh.img "$disk"
        elif [ "$isa" = x86 ]; then
            local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg X86_64_KCONFIG=$cfg.full"
            x86_kbuild "$feats" "$ROW_DIR/safe.kernel" && x86_kernel_check "$ROW_DIR/safe.kernel" \
                && row_disk "$AZOS_OUT/build/disk-x86_64.img" "$disk" $X86_KBUILD_ARGS || { bad; return; }
        else
            if [ -n "$cfg" ]; then AARCH64_CONFIG="$cfg" a64_kbuild "$feats"; else a64_kbuild "$feats"; fi \
                || { bad; echo "      the aarch64 safe-mode-smoke kernel did not build"; return; }
            row_disk $AZOS_OUT/build/disk-aarch64-sh.img "$disk"
        fi
        if [ -n "$cfg" ]; then
            par_shared "make topo-volume" || return 1
            if ! make topo-volume TOPO_IMAGE="$disk" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$cfg" TOPO_KCONFIG_AARCH64="$cfg" TOPO_KCONFIG_X86_64="$cfg" \
                    >"$ROW_DIR/topo.log" 2>&1; then
                bad; echo "      make topo-volume failed; log kept: $ROW_DIR/topo.log"; return
            fi
        fi
        for n in 1 2 3 4; do
            log="$CI_LOG_DIR/ush-safe-mode-$tag-boot$n.log"
            qemu_wait
            if [ "$isa" = rv ]; then
                par_ready
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -no-reboot -smp 4 \
                    -global virtio-mmio.force-legacy=false \
                    ${app[@]+"${app[@]}"} -drive file="$disk",if=none,format=raw,id=hd0 \
                    -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            elif [ "$isa" = x86 ]; then
                par_ready
                "$QEMU_X86" -M microvm -cpu max -m 256M -nographic -no-reboot -kernel "$ROW_DIR/safe.kernel" \
                    ${app[@]+"${app[@]}"} -drive file="$disk",if=none,format=raw,id=hd0 \
                    -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            else
                par_ready
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -no-reboot \
                    -kernel "$A64_IMG" -global virtio-mmio.force-legacy=false \
                    ${app[@]+"${app[@]}"} -drive file="$disk",if=none,format=raw,id=hd0 \
                    -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            fi
            pid=$!; i=0
            while [ "$i" -lt 240 ]; do
                if [ "$n" -lt 4 ]; then
                    grep -aqF "safe-mode-smoke: deliberate crash" "$log" 2>/dev/null && break
                else
                    # Past the start timeout, so a user shell that should not
                    # start has had the time to.
                    grep -aqE "$RECOVERY_PROMPT_RE" "$log" 2>/dev/null && [ "$i" -ge "$settle" ] && break
                fi
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            sleep 0.5; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            if [ "$n" -lt 4 ] && ! grep -aqF "safe-mode-smoke: deliberate crash" "$log"; then
                bad; echo "      boot $n did not crash before its boot was confirmed; log kept: $log"; return
            fi
        done
        for want in "[RECOVERY] armed" "[CONSOLE] recovery console: safe mode"; do
            grep -aqF "$want" "$log" || missing="$missing [$want]"
        done
        grep -aqE "$RECOVERY_PROMPT_RE" "$log" || missing="$missing [the recovery prompt]"
        for want in 'azos$ ' "has the console" "[compmgr] start SH.ELF"; do
            grep -aqF "$want" "$log" && missing="$missing [forbidden: $want]"
        done
        case "$mode" in
        set|set-canary|plan)
            grep -aqF "[compmgr] start LOGD.ELF" "$log" || missing="$missing [the set did not start LOGD.ELF]"
            grep -aqF "[DRVLAUNCH] REFUSED: safe mode" "$log" && missing="$missing [forbidden: the launcher refused]"
            for want in $(grep -aoE '\[compmgr\] start [A-Za-z0-9_]+\.ELF' "$log" | sed 's/.* start //' | sort -u); do
                case "$want" in LOGD.ELF|NAMESD.ELF) ;; *) missing="$missing [forbidden: start $want]" ;; esac
            done ;;
        esac
        if [ "$mode" = plan ]; then
            grep -aqF "[compmgr] SH.ELF: no launch grant" "$log" || missing="$missing [shell launch grant refusal]"
        fi
        if [ "$mode" = canary ] || [ "$mode" = set-canary ]; then
            case "$missing" in
            *"[forbidden: [compmgr] start SH.ELF]"*)
                ok; rm -f "$disk" "$CI_LOG_DIR"/ush-safe-mode-"$tag"-boot*.log ;;
            *)  bad; echo "      the canary did not start the shell in safe mode:$missing"; echo "      log kept: $log" ;;
            esac
            return
        fi
        if [ -z "$missing" ]; then
            ok; rm -f "$disk" "$CI_LOG_DIR"/ush-safe-mode-"$tag"-boot*.log
        else
            bad; echo "      boot 4:$missing"; echo "      log kept: $log"
        fi
    }
    par "sh: safe mode (rv)" ush_safe_mode_row rv
    par "sh: safe mode (arm)" ush_safe_mode_row arm
    par "sh: safe mode canary (rv)" ush_safe_mode_row rv canary
    par "sh: safe mode canary (arm)" ush_safe_mode_row arm canary
    par "safe mode: shell launch grant canary (rv)" ush_safe_mode_row rv plan
    par "safe mode: shell launch grant canary (arm)" ush_safe_mode_row arm plan
    par "safe mode: shell launch grant canary (x86)" ush_safe_mode_row x86 plan
    par "safe mode: signed minimal set (rv)" ush_safe_mode_row rv set
    par "safe mode: signed minimal set (arm)" ush_safe_mode_row arm set
    par "safe mode: signed minimal set canary (rv)" ush_safe_mode_row rv set-canary
    par "safe mode: signed minimal set canary (arm)" ush_safe_mode_row arm set-canary
} # gate rows

# gate-slot: generic_boot_row 10
gate_rows_generic_boot_row() {
    generic_boot_row() { # generic_boot_row <rv|arm>
        local isa="$1" label elf img disk log pid i fails a64_objcopy
        mkdir -p "$CI_LOG_DIR"
        log="$CI_LOG_DIR/generic-boot-${isa}.log"; rm -f "$log"
        if [ "$isa" = rv ]; then
            label="generic: riscv64 boots, abitest"
            elf="$GENERIC_DIR/riscv64imac-unknown-none-elf/release/kernel"
            img="$CI_LOG_DIR/kernel-generic-rv"; disk="$CI_LOG_DIR/disk-generic-rv.img"
            printf "  %-26s" "${label}..."
            [ -f "$elf" ] || { bad; echo "      no Generic kernel at $elf (build row failed?)"; return; }
            cp "$elf" "$img"; row_disk $AZOS_OUT/build/disk-abitest.img "$disk"
            par_ready   # the wait below happens in the job, not in the gate
            qemu_wait
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$img" -smp 4 \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            label="generic: aarch64 boots, abitest"
            elf="$GENERIC_DIR/aarch64-unknown-none-softfloat/release/kernel"
            img="$CI_LOG_DIR/kernel-generic-a64.img"; disk="$CI_LOG_DIR/disk-generic-a64.img"
            printf "  %-26s" "${label}..."
            [ -f "$elf" ] || { bad; echo "      no Generic kernel at $elf (build row failed?)"; return; }
            if ! try_disk $AZOS_OUT/build/disk-aarch64-abitest.img; then
                bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return
            fi
            a64_objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
            if ! "$a64_objcopy" -O binary "$elf" "$img" 2>/dev/null || [ ! -f "$img" ]; then
                bad; echo "      llvm-objcopy not found or ELF -> .img failed"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$disk"
            par_ready   # the wait below happens in the job, not in the gate
            qemu_wait
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                -kernel "$img" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 -device virtio-rng-device >"$log" 2>&1 &
        fi
        pid=$!; i=0
        # `N check(s) run` is followed by `FAILED: N` when N > 0: one settle
        # second after the match, as the aarch64 abitest row does.
        while [ "$i" -lt 180 ]; do
            grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        sleep 1
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log"; then
            bad; echo "      the Generic kernel faulted:"; grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        fails="$(abitest_verdict "$log" "$isa")"
        if [ -n "$fails" ]; then
            bad; echo "      abitest on the Generic kernel:"; printf '%s\n' "$fails" | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aqE "$RECOVERY_PROMPT_RE" "$log"; then
            bad; echo "      the shell prompt never printed"; echo "      log kept: $log"; return
        fi
        if ! grep -aqF "[SAFETY] ring-3 emergency stop armed" "$log"; then
            bad; echo "      the shared ring-3 e-stop was not armed"; echo "      log kept: $log"; return
        fi
        if grep -aE "\[SCHED\] Created (behavior|rt-motor|sensor-ahrs|flight-ctrl|telemetry) task|\[SCHED\] Sensor tasks:|\[SAFETY\] actuation gate armed" "$log" >"$log.robot"; then
            bad; echo "      a robot task or the robot motor gate started in the Generic kernel:"
            sed 's/^/        /' "$log.robot"; echo "      log kept: $log"; return
        fi
        ok; rm -f "$log" "$log.robot"
    }
} # gate rows

# gate-slot: generic_boot_row 30
gate_rows_generic_riscv64_boots_abitest() {
    par "generic: riscv64 boots, abitest" generic_boot_row rv
} # gate rows

# gate-slot: generic_aarch64_builds_no_robot_crate 20
gate_rows_generic_aarch64_boots_abitest() {
    par "generic: aarch64 boots, abitest" generic_boot_row arm
} # gate rows

# gate-slot: linux_signals_across_a_thread_s_exec_ush_isa 10
gate_rows_linux_signals_across_a_thread_s_exec_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|lx: .* FAIL" par_row ushell_row "linux: signals across a thread's exec ($ush_isa)" "$ush_isa" "qemu,linux-abi-test" PASS \
            "lxhello
echo after-lx" 150 \
            "lx: exec-sig: the process's pending signal is kept ok" "lx: exec-sig: the thread's own pending signal is kept ok" \
            "lx: exec-sig: the exec'ing thread's mask is kept ok" "lx: exec-sig: a caught signal is back to SIG_DFL ok" \
            "lx: exec-sig: an ignored signal stays SIG_IGN ok" \
            "lx: exec-sig: the parent's kill of the original PID reaches the new image ok" \
            "lx: exec-sig: a thread's exec keeps the PID, its pending signals and mask ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: exec-sig handover canary ($ush_isa)" "$ush_isa" "qemu,linux-abi-test,exec-sig-handover-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: exec-sig: the thread's own pending signal is kept ok"
} # gate rows

# gate-slot: linux_robust_list_and_signal_retarget_at_a_thread_s_exit_ush_isa 10
gate_rows_linux_robust_list_and_signal_retarget_at_a_thread_s_exit_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|lx: robust.* FAIL|lx: retarget.* FAIL|lx: udf.* FAIL|SECCOMP" par_row ushell_row "linux: robust list and signal retarget at a thread's exit ($ush_isa)" "$ush_isa" "qemu,linux-abi-test" PASS \
            "lxhello
echo after-lx" 150 \
            "lx: robust: set_robust_list takes only Linux's head length ok" \
            "lx: robust: a held contended lock becomes OWNER_DIED and its waiter wakes ok" \
            "lx: robust: a lock another thread holds is left alone ok" \
            "lx: robust: a cyclic list ends at the limit and the pending lock is handled ok" \
            "lx: robust: a thread's exit releases the robust locks it held ok" \
            "lx: robust: an exec releases the locks the old image held ok" \
            "lx: retarget: a process signal pending on a thread that ends stays the process's ok" \
            "lx: udf: an undefined instruction in a Linux task kills it with SIGILL ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: robust list canary ($ush_isa)" "$ush_isa" "qemu,linux-abi-test,robust-list-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: robust: a thread's exit releases the robust locks it held ok"
} # gate rows

# gate-slot: linux_udf_kills_the_task_canary_arm 10
gate_rows_linux_udf_kills_the_task_canary_arm() {
    # `stage_udf` canary: the aarch64 lean slot trusts the tag alone, so a
    # Linux task's `udf` runs as a syscall and the child never ends.
    USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: udf kills the task canary (arm)" arm "qemu,linux-abi-test,udf-lean-canary" FAIL \
        "lxhello
echo after-lx" 150 \
        "lx: udf: an undefined instruction in a Linux task kills it with SIGILL ok"
} # gate rows


# gate-slot: x86_user_shell_row 91
gate_rows_x86_64_captest_masked_handles() {
    par "x86_64 captest masked handles" x86_autorun_row captest masked
} # gate rows

# gate-slot: stress_judge 10
gate_rows_stress_judge() {
# ── Races on every CPU (config/fragments/overlays/stress.frag) ───────────────
#
# tools/gate/stress_row.py does `make defconfig-generic-sbc-<isa>-dev+qemu+stress`, `make build`, `make qemu`: STRESS.ELF
# races memory, lent regions, process life, rings, calls and futexes on four CPUs for 40 s from a printed seed, and checks
# after each phase that pages, exits and bytes add up. The hour with lockdep on is in rows/nightly/stress.tsv. Each canary
# puts one defect back; three of the seven boot the pass row's kernel. `few-asids` is the pass row with seven ASIDs, and
# `handed-root-canary` its canary, whose control is `lent-few-asids`.
stress_row() { # stress_row <riscv64|aarch64|x86_64> <scenario> <label>
    local isa="$1" scenario="$2" label="$3" out
    printf "  %-26s" "${label}..."
    if [[ "$scenario" = *few-asids || "$scenario" = handed-root-canary ]] && ! hvf_host; then skip_row; echo "skipped (this host has no HVF)"; return; fi
    mkdir -p "$CI_LOG_DIR"; out="$CI_LOG_DIR/stress-$isa-$scenario.out"
    par_ready
    if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
        python3 "$REPO_ROOT/tools/gate/stress_row.py" "$isa" "$scenario" >"$out" 2>&1; then
        ok; rm -f "${out:?}"
    else
        bad; sed 's/^/      /' "$out"
    fi
}
host_row_stress_judge() {
    local label="stress: the row's judge" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "$REPO_ROOT/tools/gate/stress_row.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
}
par "stress: the row's judge" host_row_stress_judge
host_job mutant_row "stress: argument phase canary" stress-unknown-phase-ignored
host_job mutant_row "stress: seed canary" stress-seed-ignored
} # gate rows

# gate-slot: stress_st_isa_four_cpus 10
gate_rows_stress_st_isa_four_cpus() {
    par -s "stress: $st_isa races on four CPUs" stress_row "$st_isa" pass "stress: $st_isa races on four CPUs"
} # gate rows

# gate-slot: stress_aarch64_st_case 10
gate_rows_stress_aarch64_st_case() {
    # covers: SYS_MO_UNMAP red (map-canary)
    # covers: SYS_CAP_REVOKE red (lent-canary)
    # covers: SYS_RING_ENTER red (ring-canary)
    # covers: SYS_IPC_CALL red (calls-canary)
    # covers: SYS_FUTEX_WAKE red (wake-canary)
    par -s "stress: aarch64 $st_case" stress_row aarch64 "$st_case" "stress: aarch64 $st_case"
} # gate rows

# gate-slot: aarch64_sdktest_row 10
gate_rows_aarch64_sdktest_starts_a_child() {
par "aarch64: sdktest starts a child" aarch64_sdktest_row "aarch64: sdktest starts a child" PROCESS
} # gate rows

# gate-slot: sup_row 20
gate_rows_shell_row_tools_test() {
host_job tools_test_row "gate: a shell row waits on console lines and boots the images it names" test_shell_rows.py
} # gate rows

# gate-slot: pid_max_dt_row 370
gate_rows_libsys_accept_count_canary() {
host_job mutant_row "libsys: accept keeps the last count canary" libsys-accept-stale-count
} # gate rows

# gate-slot: usb_mount_row 50
gate_rows_release_power_off_keeps_a_written_file_desktop_x86_64() {
# What a person does with the desktop and the server presets (tools/gate/preset_release.tsv), on the
# preset's own machine. Its console is locked: a person there writes only to /tmp, which is memory. The file
# they leave on the volume is their account: the first boot makes it and the machine is powered off from the
# shell; the next boot finds a volume that needs no check, asks for a login and the account logs in. The reboot
# row asks for a reboot instead (QEMU ends at the reset: the machine boots again on the same volume). Their
# canaries boot the second time from a fresh copy of the volume, which asks for a first user and not a login.
release_durable_rows() { # release_durable_rows <label> <preset> <power verb> <PASS|FAIL> <kept|fresh>
    USH_FORBID="$RECOVERY_PROMPT_RE|\[AUTHORITY\]|\[FAT32\] check:" release_two_boots "$1" "$2" x86 "$4" "$5" \
        "!power $3
#wait \[POWER\] $3 by
#wait \[ORDERLY\] boot volume:" "[POWER] $3 by tid" \
        "echo boot2-ok" "re:^login: " "re:^boot2-ok"
}
par -s "release: power-off keeps a written file (desktop x86_64)" release_durable_rows \
    "release: power-off keeps a written file (desktop x86_64)" desktop shutdown PASS kept
par -s "release: power-off keeps a written file (desktop x86_64) canary" release_durable_rows \
    "release: power-off keeps a written file (desktop x86_64) canary" desktop shutdown FAIL fresh
par -s "release: reboot keeps a written file (server x86_64)" release_durable_rows \
    "release: reboot keeps a written file (server x86_64)" server reboot PASS kept
par -s "release: reboot keeps a written file (server x86_64) canary" release_durable_rows \
    "release: reboot keeps a written file (server x86_64) canary" server reboot FAIL fresh
} # gate rows

# gate-slot: boot_x86_64_desktop_reaches_the_shell 20
gate_rows_sh_daily_commands_x86() {
    # The gate's x86_64 cell, whose shell is as open as the other two ISAs': the desktop preset locks its console, and there these
    # tools hold no right to write on the volume, set the clock or read the machine.
    local ush_x86_def="$GATE_CELLS/$GATE_DEFC_X86.config"
    USH_X86_DEFCONFIG="$ush_x86_def" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: daily commands (x86)" x86 "" PASS \
        "$ush_daily" 300 "${ush_daily_says[@]}"
    USH_X86_DEFCONFIG="$ush_x86_def" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: commands from uutils (x86)" x86 "" PASS \
        "$ush_uutils_each" 240 "${ush_uutils_each_says[@]}"
    USH_X86_DEFCONFIG="$ush_x86_def" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" USH_QEMU_EXTRA="-global virtio-mmio.force-legacy=false $ush_sound" \
        par_row ushell_row "sh: the machine's own commands (x86)" x86 "" PASS \
        "$ush_machine" 420 "${ush_machine_says[@]}" "swapon: " "swapoff: " "vm: usage" "host: usage"
    USH_X86_DEFCONFIG="$ush_x86_def" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: wrong arguments are said (x86)" x86 "" PASS \
        "$ush_wrong" 300 \
        "cp: usage" "mv: usage" "touch: usage" "stat: usage" "rmdir: usage" "mkdir: usage" "rm: usage" "basename: usage" "dirname: usage" "printf: usage" "seq: usage" "cut: usage" "tr: usage" "grep: usage" "uniq: " "sort: " "head: " "tail: -f: files have no change notification here" "tee: " "du: " "df: " "date: " "find: " "ps: takes no arguments" "host: usage" "clock: usage" "hold: usage" "fsck: usage" "ntp: usage" "sensors: usage" "log: usage" "swapon: usage" "swapoff: usage" "sleep: usage" "/fat/NONE: not a directory" "%9: no such job" \
        "inspect: usage" "vm: usage" "why: unknown command" "usage: config get <key>" "config=2" "abc: not a TID or %job" "/fat/NONE: no such file" "cat=1" \
        "/fat/NONE: no such directory" "zz: command not found" "/fat/NONE: cannot open for reading" "/fat/NONE/A: cannot open for writing" \
        "/fat/NONE/E: cannot open for writing" "/fat/NONE/F: cannot open for writing" "/fat/NONE/T: cannot open for writing"
    USH_X86_DEFCONFIG="$ush_x86_def" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" par_row ushell_row "sh: folder taken back from a job (x86)" x86 "" PASS \
        "mkdir /fat/TK
yes | jail -w /fat/TK tee OUT.TXT | wc &
#sleep 1
take %1
#sleep 1
kill %1
echo kept > /fat/TK/K.TXT
jail /fat/TK cat K.TXT | tr a-z A-Z" 150 "tee: OUT.TXT: input/output error" "KEPT"
    USH_X86_DEFCONFIG="$ush_x86_def" par_row ushell_row "sh: exit gives the console back (x86)" x86 "" PASS \
        "spin &
!exit 0
#wait $RECOVERY_PROMPT_RE" 150 \
        "die-with-parent" "[CONSOLE] console program /fat/TERMD.ELF gave up: recovery console (tid=" "re:$RECOVERY_PROMPT_RE"
} # gate rows
