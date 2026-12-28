# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lat_wake_row 10
gate_rows_lat_wake_row() {
    # ── Worst-case wake-up latency under load (LAT) ──────────────
    #
    # cyclictest/timerlat in the kernel (`kernel/src/lat_smoke.rs`): a
    # priority-1 task on hart 0 sleeps to an absolute 1 ms deadline 2000
    # times while a console spammer, a disk reader and a never-blocking CPU
    # hog share the hart, and prints how late it woke (`[LAT] isa=...
    # max_ns= p99_ns=`). `-smp 1 -icount shift=0,sleep=off`: one ns of
    # virtual time per guest instruction, so the numbers do not move with
    # host load (they are not bit-exact: a virtio-blk completion lands where
    # the host thread delivers it). The verdict line is the kernel's:
    # `[LAT] PASS` when max <= BOUND_NS (100 us, both ISAs,
    # ONESHOT; it was 12 ms, the 10 ms tick plus 20%, while a timer sleeper
    # on a busy hart waited for the next tick — `BOUND_NS`'s doc), `[LAT]
    # FAIL` (only that path prints it) otherwise. The row also requires every
    # load to have run.
    #
    # The canary row builds `lat-canary` (implies the masked-window tracer,
    # `lat-trace`): a task on the same hart masks interrupts for 20 ms three
    # times and prints its site. It must FAIL, and the tracer must name that
    # site as the worst interrupts-masked window both on the console
    # (`[LATTRACE] run irq top1`) and through the introspection tree's
    # `latency/irqsoff` (`[LATTRACE] inspect ...`). Measured by
    # hand when this landed: plain riscv64 max 7.5-8.0 ms, aarch64
    # 9.85 ms; canary 19.8 ms / 19.7 ms with the tracer at the canary line.
    # After ONESHOT (three runs each): riscv64 max 17.9-18.4 us (Sstc),
    # aarch64 11.5-12.8 us. Load paced by lat-rt (20 boots each):
    # riscv64 max 4.4-15.8 us, aarch64 3.6-7.3 us.
    #
    # The periodic-arm canary rows build `oneshot-canary`: the arming from
    # before ONESHOT (no reprogram at block time; aarch64's tick handler
    # programs `now + period` only). They must print `[LAT] FAIL`.
    # The riscv64 canary passed 9 of 20 boots while the smoke's load
    # slept on timers of its own (each such deadline made the tick handler
    # program the nearest sleeper, lat-rt's included); paced by lat-rt it
    # fails 18 of 20 (the 2: the boot's 1 ms rt-motor sleeper on hart 0) and
    # aarch64's 20 of 20. A single riscv64 canary PASS is therefore not yet
    # proof the block-time arm is gone — see kernel/src/lat_smoke.rs.
    # Compile-error bucket: a build failure is its own `FAIL` line below.
    lat_wake_row() { # lat_wake_row <label> <isa: rv|arm> <features> <expect: PASS|CANARY|PERIODIC>
        local label="$1" isa="$2" feats="$3" expect="$4"
        # `kbuild` reports its own failure (compile-error bucket) and counts it.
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
            # The riscv64 PERIODIC canary measures on hart 1 (kernel/src/lat_smoke.rs
            # HART), away from the boot's 1 kHz sleepers on hart 0.
            local smp=1; [ "$expect" = PERIODIC ] && smp=2
            "$QEMU_RV" -machine virt -nographic -bios default -smp "$smp" -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 480 ]; do
            grep -aqE '\[LAT\] (PASS|FAIL) ' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        # The console starts some lines with a bare CR: anchor on a copy
        # without them, never on the raw log.
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        local result load
        result="$(grep -a '^\[LAT\] isa=' "$clean" | sed -n 1p)"
        load="$(grep -a '^\[LAT\] load ' "$clean" | sed -n 1p)"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if [ -z "$result" ]; then
            bad; echo "      no [LAT] result within the timeout — log kept: $log"; return
        fi
        # Every load ran and the disk never failed: a run with an idle hart
        # measures a different thing (an idle hart re-arms its timer). The
        # PERIODIC canary runs the CPU hog alone (kernel/src/lat_smoke.rs: the
        # paced spam and disk interrupts reprogrammed the comparator and hid
        # the missing arm in 3 boots of 5), so it must show exactly that.
        local want_load='spam_lines=[1-9][0-9]* disk_reads=[1-9][0-9]* disk_errors=0 hog_rounds=[1-9]'
        [ "$expect" = PERIODIC ] && want_load='spam_lines=0 disk_reads=0 disk_errors=0 hog_rounds=[1-9]'
        if ! printf '%s\n' "$load" | qgrep -qE "$want_load"; then
            bad; echo "      the load did not all run: ${load:-no load line}"
            echo "      log kept: $log"; return
        fi
        # A `lat-fat` kernel counts FAT32 device
        # I/O the FAT writer issued while it held a Mutex (`[LAT] fat
        # pi_io=`; it takes none itself, so any is FAT32's own). It
        # must be 0; the PICANARY rows (a Mutex held across each FAT update,
        # the VF shape) must count some. Anchored on the whole value.
        # `pi_io_all` counts the same for EVERY task (the exec
        # bounce buffer and KERNEL_FD_TABLE were the last two, from
        # MLSRV.ELF's spawn and its file opens);
        # it must be 0 too. A PISITE:<lock> canary row puts that one lock back
        # as a Mutex held across its I/O: pi_io_all > 0 and a
        # `[LAT] fat pi_io_site` line naming <lock>.
        local pi_io="" pi_io_all=""
        case "$feats" in *lat-fat*|*fat-mutate-pi-canary*)
            pi_io="$(grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] fat pi_io=\([0-9][0-9]*\) pi_io_all=[0-9][0-9]*$/\1/p')"
            pi_io_all="$(grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] fat pi_io=[0-9][0-9]* pi_io_all=\([0-9][0-9]*\)$/\1/p')"
            if [ -z "$pi_io" ] || [ -z "$pi_io_all" ]; then
                bad; echo "      no '[LAT] fat pi_io=<n> pi_io_all=<n>' line"; echo "      log kept: $log"; return
            fi ;;
        esac
        # virtio-blk waits for a completion with
        # no driver Mutex held (`BLK_LOCK` only around submit/reap). A
        # `lat-fat` kernel prints `[LAT] blk waits=<n> waits_locked=<n>`;
        # the PASS rows need waits > 0 and waits_locked = 0, the BLKCANARY
        # rows (`BLK_LOCK` held across the wait again) waits_locked > 0.
        local blk_line="" blk_locked=""
        case "$feats" in *lat-fat*|*blk-lock-wait-canary*)
            blk_line="$(grep -a '^\[LAT\] blk waits=' "$clean" | sed -n 1p)"
            blk_locked="$(printf '%s\n' "$blk_line" | sed -n 's/^\[LAT\] blk waits=[1-9][0-9]* waits_locked=\([0-9][0-9]*\)$/\1/p')"
            if [ -z "$blk_locked" ]; then
                bad; echo "      no '[LAT] blk waits=<n> waits_locked=<n>' line: ${blk_line:-none}"; echo "      log kept: $log"; return
            fi ;;
        esac
        # FAT32 device I/O the FAT writer issued with
        # preemption off (`[LAT] fat preempt_off_io=`, a count: it does not
        # follow host load). Every `lat-fat` kernel these rows boot must
        # print 0; the `FAT spinlock canary` rows below must count some.
        case "$feats" in *lat-fat*|*fat-mutate-pi-canary*|*fat-mutate-spin-canary*|*blk-lock-wait-canary*)
            local np_io
            np_io="$(grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n '1s/^\[LAT\] fat preempt_off_io=\([0-9][0-9]*\) preempt_off_io_all=[0-9][0-9]*$/\1/p')"
            if [ "$np_io" != 0 ]; then
                bad; echo "      FAT device I/O with preemption off, or no '[LAT] fat preempt_off_io=<n> preempt_off_io_all=<n>' line: preempt_off_io=${np_io:-none}"
                echo "      log kept: $log"; return
            fi ;;
        esac
        if [ "$expect" = BLKCANARY ]; then
            if [ "$blk_locked" != 0 ]; then
                ok; echo "      completion waits with BLK_LOCK held: ${blk_line#\[LAT\] } (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the BLK_LOCK canary counted no locked wait: ${blk_line#\[LAT\] }"
                echo "      log kept: $log"
            fi
            return
        fi
        if [ -n "$blk_locked" ] && [ "$blk_locked" != 0 ]; then
            bad; echo "      virtio-blk waited for the device with BLK_LOCK held (F1): ${blk_line#\[LAT\] }"
            echo "      log kept: $log"; return
        fi
        case "$expect" in PISITE:*)
            local want_lock="${expect#PISITE:}"
            if [ "$pi_io_all" != 0 ] \
               && grep -aqE "^\[LAT\] fat pi_io_site tid=[0-9]+ outer=0x[0-9a-f]+\(${want_lock}\) " "$clean"; then
                ok; echo "      FAT device I/O under ${want_lock} held as a Mutex: pi_io_all=${pi_io_all} (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the ${want_lock} canary did not show: pi_io_all=${pi_io_all}"
                grep -a '^\[LAT\] fat pi_io_site' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return ;;
        esac
        if [ "$expect" = PICANARY ]; then
            if [ "$pi_io" != 0 ]; then
                ok; echo "      FAT device I/O under a held Mutex: pi_io=${pi_io} (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the Mutex canary counted no FAT I/O under it: pi_io=${pi_io}"
                echo "      log kept: $log"
            fi
            return
        fi
        if [ -n "$pi_io" ] && [ "$pi_io" != 0 ]; then
            bad; echo "      FAT device I/O under a held Mutex (F1): pi_io=${pi_io}"
            echo "      log kept: $log"; return
        fi
        if [ -n "$pi_io_all" ] && [ "$pi_io_all" != 0 ]; then
            bad; echo "      FAT device I/O under a held Mutex by some task (F1): pi_io_all=${pi_io_all}"
            grep -a '^\[LAT\] fat pi_io_site' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if [ "$expect" = PASS ]; then
            if grep -aq '^\[LAT\] PASS ' "$clean"; then
                ok; echo "      ${result#\[LAT\] }"
                [ -n "$pi_io" ] && grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] /      /p'
                grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n '1s/^\[LAT\] /      /p'
                [ -n "$blk_line" ] && printf '      %s\n' "${blk_line#\[LAT\] }"
                rm -f "$log" "$clean"
            else
                bad; echo "      ${result}"; grep -a '^\[LAT\] FAIL ' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return
        fi
        # PERIODIC (ONESHOT canary): the kernel built with the timer
        # arming from before the one-shot change must fail the bound. Anchored
        # on the line only the failure path prints.
        if [ "$expect" = PERIODIC ]; then
            if grep -aq '^\[LAT\] FAIL ' "$clean"; then
                ok; echo "      ${result#\[LAT\] }"; rm -f "$log" "$clean"
            else
                bad; echo "      the periodic arming did not fail the row: ${result}"
                echo "      log kept: $log"
            fi
            return
        fi
        # CANARY: the verdict is FAIL, and the tracer names the canary's own
        # site as the worst masked window, on the console and in the
        # introspection tree.
        local site
        site="$(grep -a '^\[LATCANARY\] masked ' "$clean" | sed -n 's/.* site=\([^ ]*\)$/\1/p' | sed -n 1p)"
        if [ -z "$site" ]; then
            bad; echo "      the canary task never masked (no [LATCANARY] line) — log kept: $log"; return
        fi
        if ! grep -aq '^\[LAT\] FAIL ' "$clean"; then
            bad; echo "      a ${site} masked window did not fail the row: ${result}"
            echo "      log kept: $log"; return
        fi
        if ! grep -a '^\[LATTRACE\] run irq top1 ' "$clean" | qgrep -qF " site=${site} "; then
            bad; echo "      the tracer's worst irq site is not the canary's (${site}):"
            grep -a '^\[LATTRACE\] run irq top1 ' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -a '^\[LATTRACE\] inspect latency/irqsoff/start = ' "$clean" | qgrep -qxF "[LATTRACE] inspect latency/irqsoff/start = ${site}"; then
            bad; echo "      the introspection tree's latency/irqsoff does not name the canary site (${site}):"
            grep -a '^\[LATTRACE\] inspect latency/irqsoff' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log" "$clean"
    }
} # gate rows

# gate-slot: fat_lat_canary_row 10
gate_rows_fat_lat_canary_row() {
    # ── Wake-up latency under FAT32 writes (VF) ──────────────────
    #
    # The lat smoke with `lat-fat`: its disk load rewrites /fat/LATFAT.BIN
    # (6 KiB: chain allocation, free, journal barriers) every 1.37 ms, not
    # paced by lat-rt, while lat-rt (priority 1, same hart) measures its
    # wake-ups against the same 100 us bound. The cause these rows pin:
    # `FAT_MUTATE` (crates/fs/src/fat32.rs) was a `SpinLock`, so the
    # allocator's FAT scan and entry writes, each a virtio-blk round trip,
    # ran with preemption off on the writer's hart — and under -icount the
    # length followed host load: one cause of the intermittent `rt7: panic
    # contain` row, whose contained panic appends CRASH.LOG on the control
    # hart. Then a `Mutex` (VF), measured (tracer on): preempt-off max riscv64
    # 9.93 ms -> 11.5 us, aarch64 1.70 ms -> 11.4 us; wake max riscv64
    # 9.79 ms -> 9.2 us, aarch64 1.25 ms -> 8.1 us. Now (FM) no lock at all
    # across the FAT update's I/O: per-FAT-sector claims (see below).
    #
    # The canary rows build `fat-mutate-spin-canary` (the `SpinLock` back,
    # with the tracer): the FAT writer issues device I/O with preemption off
    # (`[LAT] fat preempt_off_io=` > 0; the rows above require 0). Compile
    # errors: the build's own FAIL line.
    fat_lat_canary_row() { # fat_lat_canary_row <label> <isa: rv|arm> <features>
        local label="$1" isa="$2" feats="$3"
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
            "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 480 ]; do
            grep -aqE '\[LAT\] (PASS|FAIL) ' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        local clean="$log.txt" result top max
        tr -d '\r' <"$log" >"$clean"
        result="$(grep -a '^\[LAT\] isa=' "$clean" | sed -n 1p)"
        if [ -z "$result" ] || grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      no [LAT] result, or the kernel stopped — log kept: $log"; return
        fi
        if ! grep -a '^\[LAT\] load ' "$clean" | qgrep -qE 'disk_reads=[1-9][0-9]* disk_errors=0 hog_rounds=[1-9]'; then
            bad; echo "      the FAT writer or the hog did not run:"; grep -a '^\[LAT\] load ' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        # The verdict is a COUNT (BR): FAT device I/O the FAT writer
        # issued with preemption off. The window's LENGTH is not a verdict:
        # under -icount the virtual clock still runs while the host serves
        # the virtio-blk request (and jumps to the next timer when the hart
        # idles), so the same kernel measured 61 us to 3.5 ms against the
        # 100 us bound depending on host load. Length and `[LAT]` verdict
        # are printed for information only.
        local np_line np_io
        np_line="$(grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n 1p)"
        np_io="$(printf '%s\n' "$np_line" | sed -n 's/^\[LAT\] fat preempt_off_io=\([0-9][0-9]*\) preempt_off_io_all=[0-9][0-9]*$/\1/p')"
        if [ -z "$np_io" ] || [ "$np_io" = 0 ]; then
            bad; echo "      the FAT spinlock canary counted no FAT I/O with preemption off: ${np_line:-no '[LAT] fat preempt_off_io=' line}"
            echo "      log kept: $log"; return
        fi
        top="$(grep -a '^\[LATTRACE\] run preempt top1 ' "$clean" | sed -n 1p)"
        max="$(printf '%s\n' "$top" | sed -n 's/.* max_ns=\([0-9]*\) .*/\1/p')"
        ok; echo "      FAT device I/O with preemption off: preempt_off_io=${np_io} (canary)"
        echo "      info: ${result#\[LAT\] }"; echo "      info: preempt-off max ${max:-?} ns at ${top##* site=}"
        rm -f "$log" "$clean"
    }
    # lat-fat counts PI across I/O for every task: the exec bounce buffer and
    # KERNEL_FD_TABLE are taken by MLSRV.ELF's spawn and opens,
    # robot programs, so these rows boot the robot cell.
    par_row -s lat_wake_row "lat: riscv64 wake-up, FAT writes" rv "qemu,use-robot,lat-fat" PASS
    par_row -s fat_lat_canary_row "lat: riscv64 FAT spinlock canary" rv "qemu,fat-mutate-spin-canary"
    par_row -s lat_wake_row "lat: aarch64 wake-up, FAT writes" arm "qemu,use-robot,lat-fat" PASS
    par_row -s fat_lat_canary_row "lat: aarch64 FAT spinlock canary" arm "qemu,fat-mutate-spin-canary"
    # `FAT_MUTATE` (a Mutex held across the
    # FAT update's virtio-blk I/O) is gone; FAT-sector claims (fat32.rs
    # `fat_sector_claim`) hold nothing across I/O. The rows above require
    # `pi_io=0`; these canaries hold a Mutex across each FAT update again
    # and must count the I/O under it.
    par_row -s lat_wake_row "lat: riscv64 FAT PI-across-I/O canary" rv "qemu,fat-mutate-pi-canary" PICANARY
    par_row -s lat_wake_row "lat: aarch64 FAT PI-across-I/O canary" arm "qemu,fat-mutate-pi-canary" PICANARY
} # gate rows
