# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: sched_rt_row 10
gate_rows_sched_rt_row() {
    # ── SCHED-RT: RT band budget, EDF + CBS, run-time admission ──
    #
    # `kernel/src/rt_smoke.rs` (feature `sched-rt-smoke`) runs four checks on
    # hart 0 under `-smp 1 -icount shift=0,sleep=off` (instruction counts) and
    # prints one verdict line per check, `[SCHEDRT] <check> PASS|FAIL <isa>`,
    # FAIL only from the failure path:
    #   band  — a band task (prio 10) that never blocks runs 3 s (three 1 s
    #           windows); the runaway must get >= 99 % and the fair task <= 1 %.
    #   exempt — the stop-class probe below the runaway must beat at least
    #           750 times and have the exemption on every beat while alive.
    #   edf   — two reservations from the signed topology's rows `rt-edf-a`/
    #           `rt-edf-b` (boot admission placed them on CPU 0) share level 4
    #           under a CPU hog and a console spammer; B is released first and
    #           A (deadline 3 ms) must preempt it: no job may finish late (the
    #           LAT instrument's `now - deadline`).
    #   cbs   — a hard reservation that never stops (1 ms per 10 ms) beside
    #           two that must keep their deadlines; it must be throttled.
    #   admit — run-time admission refuses a band over-subscription (sized
    #           from what the hart already holds, rt::hart_load: the IRQ
    #           thread's reservation with IRQ_THREADED) with
    #           EBUSY and a `[SCHED-RT] admission REFUSED` line, a hart
    #           over-subscription likewise, and admits a non-band
    #           reservation whose 10 ms deadline sits beside the band's 6 ms
    #           (80 % in all): the dispatch is EDF across levels, so the
    #           cross-level rule (rt_core::levels_check) does not bind.
    #   ring3 — the row lookup SYS_SPAWN_EX/autorun apply keeps a profiled
    #           band row's priority with its reservation; a refused one
    #           goes to the ring-3 floor (12).
    # The PASS row also prints `[SCHEDRT] cost`: instructions per comparator
    # write through `arm_if_earlier`, and per call that does not write.
    # Canary rows: each breaks one property and the matching check must print
    # FAIL (`rt-band-throttle-canary` the band yields to a ready fair task,
    # `rt-exempt-canary` no exemption: the stop-class probe below the runaway
    # never runs, `rt-edf-canary` FIFO inside a level,
    # `rt-cbs-canary` no budget charging, `rt-admit-canary` no admission,
    # `dispatch-skip-class-canary` the class walk skips DL: reservations go FIFO
    # with the band).
    # Compile-error bucket: `kbuild`/`a64_kbuild` failures are their own FAIL.
    sched_rt_row() { # sched_rt_row <label> <isa: rv|arm> <features> <expect: PASS|band|edf|cbs|admit>
        local label="$1" isa="$2" feats="$3" expect="$4"
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"
        if [ "$isa" = rv ]; then
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -icount shift=0,sleep=off \
                -kernel "$kimg" >"$log" 2>&1 &
        elif [ "$isa" = arm ]; then
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" >"$log" 2>&1 &
        else
            kimg="$CI_LOG_DIR/${slug}-kernel.x86"
            x86_kbuild "$feats" "$kimg" || { bad; echo "      the x86_64 kernel (--features $feats) did not build"; return; }
            X86_CPU="max,-x2apic" x86_qemu "$kimg" "$log" 450 '\[SCHEDRT\] done ' -smp "${smp:-1}" -icount shift=0,sleep=off
            rm -f "$kimg.features"
        fi
        # 900 x 0.5 s: the CBS canary alone took 111 s of host time (a task
        # that never stops leaves no idle for -icount to skip).
        if [ "$isa" != x86 ]; then
            local pid=$! i=0
            while [ "$i" -lt 900 ]; do
                grep -aq '\[SCHEDRT\] done ' "$log" 2>/dev/null && { sleep 1; break; }
                grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        fi
        rm -f "$kimg"
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq '^\[SCHEDRT\] done ' "$clean"; then
            bad; echo "      no [SCHEDRT] done line within the timeout — log kept: $log"; return
        fi
        local c
        if [ "$expect" = PASS ]; then
            for c in band exempt edf cbs admit ring3; do
                if ! grep -aq "^\[SCHEDRT\] $c PASS " "$clean"; then
                    bad; grep -a "^\[SCHEDRT\] $c " "$clean" | sed 's/^/      /'
                    echo "      log kept: $log"; return
                fi
            done
            ok
            for c in band exempt edf cbs admit ring3; do
                grep -a "^\[SCHEDRT\] $c PASS " "$clean" | sed 's/^\[SCHEDRT\] /      /'
            done
            grep -a "^\[SCHEDRT\] cost " "$clean" | sed 's/^\[SCHEDRT\] /      /'
            rm -f "$log" "$clean"
            return
        fi
        # Canary: the check the canary breaks fails, on the line only its
        # failure path prints.
        if grep -aq "^\[SCHEDRT\] $expect FAIL " "$clean"; then
            ok; grep -a "^\[SCHEDRT\] $expect FAIL " "$clean" | sed 's/^\[SCHEDRT\] /      /'
            rm -f "$log" "$clean"
        else
            bad; echo "      the $expect canary did not fail its check:"
            grep -a "^\[SCHEDRT\] $expect " "$clean" | sed 's/^/      /'
            echo "      log kept: $log"
        fi
    }
    par_row sched_rt_row "sched-rt: riscv64 band/edf/cbs/admit" rv "qemu,sched-rt-smoke" PASS
    par_row sched_rt_row "sched-rt: riscv64 band throttle canary" rv "qemu,sched-rt-smoke,rt-band-throttle-canary" band
    par_row sched_rt_row "sched-rt: riscv64 EDF order canary" rv "qemu,rt-edf-canary" edf
    par_row sched_rt_row "sched-rt: riscv64 CBS canary" rv "qemu,rt-cbs-canary" cbs
    par_row sched_rt_row "sched-rt: riscv64 admission canary" rv "qemu,rt-admit-canary" admit
    par_row sched_rt_row "sched-rt: riscv64 exemption canary" rv "qemu,rt-exempt-canary" exempt
    par_row sched_rt_row "sched-rt: riscv64 class walk skips DL canary" rv "qemu,dispatch-skip-class-canary" edf
    par_row sched_rt_row "sched-rt: aarch64 band/edf/cbs/admit" arm "qemu,sched-rt-smoke" PASS
    par_row sched_rt_row "sched-rt: aarch64 band throttle canary" arm "qemu,sched-rt-smoke,rt-band-throttle-canary" band
    par_row sched_rt_row "sched-rt: aarch64 EDF order canary" arm "qemu,rt-edf-canary" edf
    par_row sched_rt_row "sched-rt: aarch64 CBS canary" arm "qemu,rt-cbs-canary" cbs
    par_row sched_rt_row "sched-rt: aarch64 admission canary" arm "qemu,rt-admit-canary" admit
    par_row sched_rt_row "sched-rt: aarch64 exemption canary" arm "qemu,rt-exempt-canary" exempt
    par_row sched_rt_row "sched-rt: aarch64 class walk skips DL canary" arm "qemu,dispatch-skip-class-canary" edf
    par_row sched_rt_row "sched-rt: x86_64 band/edf/cbs/admit" x86 "sched-rt-smoke" PASS
    par_row sched_rt_row "sched-rt: x86_64 band throttle canary" x86 "sched-rt-smoke,rt-band-throttle-canary" band
    par_row sched_rt_row "sched-rt: x86_64 EDF order canary" x86 "rt-edf-canary" edf
    par_row sched_rt_row "sched-rt: x86_64 CBS canary" x86 "rt-cbs-canary" cbs
    par_row sched_rt_row "sched-rt: x86_64 admission canary" x86 "rt-admit-canary" admit
    par_row sched_rt_row "sched-rt: x86_64 exemption canary" x86 "rt-exempt-canary" exempt
    par_row sched_rt_row "sched-rt: x86_64 class walk skips DL canary" x86 "dispatch-skip-class-canary" edf

    # ── SCHED-RT near the admission bound (VB) ──
    #
    # `kernel/src/rt_util_smoke.rs` (feature `sched-rt-util`) loads a hart up
    # to what run-time admission accepts and counts every late job, under
    # `-icount shift=0,sleep=off`. One verdict line per phase,
    # `[RTUTIL] <phase> PASS|FAIL <isa>`, FAIL only from the failure path.
    # The deadlines are in virtual instruction time. Host speed changes the
    # time needed to finish a row, not the deadline it judges.
    # `-smp 1`: `u70-h1`/`u93-h1` (four hard-CBS reservations at 70 % and
    # 93 % density, each job computing 95 % of its budget: zero misses; the
    # hart already holds the IRQ thread's band reservation with IRQ_THREADED,
    # so u93's last task and suspend's neighbour are sized from
    # rt::hart_load),
    # `overrun` (a 1/10 ms server computing 6 ms per job is throttled, the
    # others keep every deadline), `suspend` (a 50 %-density server with a
    # 2 ms deadline that computes 400 us and sleeps 20 us must not take more
    # than its density: its 40 % neighbour keeps every deadline), `mixed`
    # (two reservations at different levels, 75 % in all, the lower one's
    # 2 ms deadline beside the upper one's 5 ms: admitted, since the dispatch
    # is EDF across levels, and neither misses).
    # `-smp 2`: `u70-hart1`/`u93-hart1`, the sets on hart 1 alone: under
    # -icount both harts share one virtual clock, so two loaded harts each
    # see half of it and only one hart is loaded at a time. The riscv64
    # hart-1 row first missed 333/375 jobs at 70 % and 263/375 at 93 % with
    # the stolen-clock signature (CBS overruns on jobs that computed 95 % of
    # their budget): hart 0 was not idle but spinning, IRQs off, on the
    # global timer-sleeper lock held by hart 1, which -icount does not run
    # while hart 0 spins (up to 50 ms per tick). Every idle path halts (rv
    # and arm `wfi`, x86 `hlt`); the lock is per CPU since
    # SCHED_TIMER_HEAP_PER_CPU. Canary: that symbol off brings back 292/375
    # and 280/375 misses (riscv64); on, 0/375 at shift 0 and 1.
    # Canaries: `rt-util-cbs-canary` (no budget charging) fails `overrun`;
    # `rt-util-wake-canary` (the CBS wake rule tests q/t, the bandwidth,
    # instead of q/d, the density) fails `suspend`; the levels canary boots
    # the PASS row's kernel with `canary=sched-dl-in-level` (fixed priority
    # between levels: admission reads the same switch and refuses `mixed`'s
    # low reservation with `levels`) and fails `mixed`. Compile-error bucket:
    # a kernel that does not build is its own FAIL.
    sched_rt_util_row() { # <label> <isa: rv|arm> <smp: 1|2> <features> <expect: PASS|phase> [<cmdline>]
        local label="$1" isa="$2" smp="$3" feats="$4" expect="$5" bound=450
        local -a app=(); [ -n "${6:-}" ] && app=(-append "$6")
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"
        if [ "$isa" = rv ]; then
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp "$smp" -icount shift=0,sleep=off \
                -kernel "$kimg" ${app[@]+"${app[@]}"} >"$log" 2>&1 &
        elif [ "$isa" = arm ]; then
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp "$smp" \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" ${app[@]+"${app[@]}"} >"$log" 2>&1 &
        else
            kimg="$CI_LOG_DIR/${slug}-kernel.x86"
            x86_kbuild "$feats" "$kimg" || { bad; echo "      the x86_64 kernel (--features $feats) did not build"; return; }
            X86_CPU="max,-x2apic" x86_qemu "$kimg" "$log" "$bound" '\[RTUTIL\] done ' -smp "${smp:-1}" -icount shift=0,sleep=off ${app[@]+"${app[@]}"}
            rm -f "$kimg.features"
        fi
        # $bound s of host time; about 35 s when it passes (the phases
        # leave idle time for -icount to skip); a canary's overrunner leaves
        # none.
        if [ "$isa" != x86 ]; then
            local pid=$! i=0
            while [ "$i" -lt $((bound * 2)) ]; do
                grep -aq '\[RTUTIL\] done ' "$log" 2>/dev/null && { sleep 1; break; }
                grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill "$pid" 2>/dev/null; sleep 1; kill -0 "$pid" 2>/dev/null && kill -9 "$pid"; wait "$pid" 2>/dev/null
        fi
        rm -f "$kimg"
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq '^\[RTUTIL\] done ' "$clean"; then
            bad; echo "      no [RTUTIL] done line within $bound s — log kept: $log"; return
        fi
        local c phases="u70-h1 u93-h1 overrun suspend mixed fp10 fp-overrun"
        [ "$smp" = 1 ] || phases="u70-hart1 u93-hart1"
        if [ "$expect" = PASS ]; then
            for c in $phases; do
                if ! grep -aq "^\[RTUTIL\] $c PASS " "$clean"; then
                    bad; grep -a "^\[RTUTIL\] $c \|^\[RTUTIL\] event [a-z0-9_]* $c " "$clean" | sed 's/^/      /'
                    grep -a "^\[RTUTIL\] task [a-z0-9_]* $c .* misses=[1-9]\|^\[RTUTIL\] task [a-z0-9_]* $c .* demoted_us=[0-9]" "$clean" | sed -n 1,6p | sed 's/^/      /'
                    echo "      log kept: $log"; return
                fi
            done
            ok
            for c in $phases; do
                grep -a "^\[RTUTIL\] $c PASS " "$clean" | cut -d' ' -f2- | sed 's/ demotions=.*//; s/^/      /'
            done
            rm -f "$log" "$clean"
            return
        fi
        if grep -aq "^\[RTUTIL\] $expect FAIL " "$clean"; then
            ok; grep -a "^\[RTUTIL\] $expect FAIL " "$clean" | cut -d' ' -f2- | sed 's/^/      /'
            rm -f "$log" "$clean"
        else
            bad; echo "      the $expect canary did not fail its phase:"
            grep -a "^\[RTUTIL\] $expect " "$clean" | sed 's/^/      /'
            echo "      log kept: $log"
        fi
    }
    par_row sched_rt_util_row "sched-rt-util: riscv64 near the bound" rv 1 "qemu,sched-rt-util" PASS
    par_row sched_rt_util_row "sched-rt-util: riscv64 CBS canary" rv 1 "qemu,rt-util-cbs-canary" overrun
    par_row sched_rt_util_row "sched-rt-util: riscv64 wake rule canary" rv 1 "qemu,rt-util-wake-canary" suspend
    par_row sched_rt_util_row "sched-rt-util: riscv64 levels canary" rv 1 "qemu,sched-rt-util" mixed "canary=sched-dl-in-level"
    par_row sched_rt_util_row "sched-rt-util: riscv64 analysis canary" rv 1 "qemu,rt-fp-admit-canary" fp10
    par_row sched_rt_util_row "sched-rt-util: riscv64 demote-all canary" rv 1 "qemu,rt-demote-band-canary" fp-overrun
    par_row sched_rt_util_row "sched-rt-util: riscv64 band throttle canary" rv 1 "qemu,sched-rt-util,rt-band-throttle-canary" fp10
    par_row sched_rt_util_row "sched-rt-util: aarch64 near the bound" arm 1 "qemu,sched-rt-util" PASS
    par_row sched_rt_util_row "sched-rt-util: aarch64 hart 1" arm 2 "qemu,sched-rt-util" PASS
    par_row sched_rt_util_row "sched-rt-util: aarch64 CBS canary" arm 1 "qemu,rt-util-cbs-canary" overrun
    par_row sched_rt_util_row "sched-rt-util: aarch64 wake rule canary" arm 1 "qemu,rt-util-wake-canary" suspend
    par_row sched_rt_util_row "sched-rt-util: aarch64 levels canary" arm 1 "qemu,sched-rt-util" mixed "canary=sched-dl-in-level"
    par_row sched_rt_util_row "sched-rt-util: aarch64 analysis canary" arm 1 "qemu,rt-fp-admit-canary" fp10
    par_row sched_rt_util_row "sched-rt-util: aarch64 demote-all canary" arm 1 "qemu,rt-demote-band-canary" fp-overrun
    par_row sched_rt_util_row "sched-rt-util: aarch64 band throttle canary" arm 1 "qemu,sched-rt-util,rt-band-throttle-canary" fp10
    par_row sched_rt_util_row "sched-rt-util: riscv64 hart 1" rv 2 "qemu,sched-rt-util" PASS

    # ── Wake-up latency under load, x86_64 (LAT) ──
    #
    # `kernel/src/lat_smoke.rs` as the riscv64 and aarch64 rows boot it (`-smp 1 -icount shift=0,sleep=off`, a virtio-blk disk for
    # the load): `[LAT] PASS` when the worst wake is within the bound the other ISAs hold, `[LAT] FAIL` (only that path prints it)
    # otherwise. The canary row builds `lat-canary`, whose 20 ms masked windows must fail the verdict.
    lat_x86_row() { # <label> <expect: PASS|CANARY> <features>
        local label="$1" expect="$2" feats="$3" img="$AZOS_OUT/build/disk-x86_64-ipctest.img" log disk kimg
        printf "  %-26s" "${label}..."
        log="$ROW_DIR/console.log"; disk="$ROW_DIR/disk.img"; kimg="$ROW_DIR/kernel.x86"
        row_disk "$img" "$disk" || { bad; echo "      disk image $img did not build"; return; }
        x86_kbuild "$feats" "$kimg" || { bad; echo "      the x86_64 kernel (--features $feats) did not build"; return; }
        X86_CPU="max,-x2apic" x86_qemu "$kimg" "$log" 240 '\[LAT\] (PASS|FAIL) ' -smp 1 -icount shift=0,sleep=off \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        rm -f "$kimg" "$kimg.features" "$disk"
        local load want='spam_lines=[1-9][0-9]* disk_reads=[1-9][0-9]* disk_errors=0 hog_rounds=[1-9]'
        load="$(grep -a '^\[LAT\] load ' "$log" | sed -n 1p)"
        if grep -aqiE 'panic|\[FATAL\]' "$log"; then
            bad; echo "      the kernel stopped; log kept: $log"; return
        fi
        if ! printf '%s\n' "$load" | qgrep -qE "$want"; then
            bad; echo "      the load did not all run: ${load:-no load line}; log kept: $log"; return
        fi
        if [ "$expect" = PASS ] && grep -aq '^\[LAT\] PASS ' "$log"; then
            ok; grep -a '^\[LAT\] isa=' "$log" | sed -n 1p | sed 's/^\[LAT\] /      /'
        elif [ "$expect" = CANARY ] && grep -aq '^\[LAT\] FAIL ' "$log"; then
            ok
        else
            bad; grep -a '^\[LAT\] \(isa\|PASS\|FAIL\)' "$log" | sed 's/^/      /'; echo "      log kept: $log"
        fi
    }
    par_row lat_x86_row "lat: x86_64 wake-up under load" PASS "lat-smoke"
    par_row lat_x86_row "lat: x86_64 masked-window canary" CANARY "lat-canary"
    par_row sched_rt_util_row "sched-rt-util: x86_64 near the bound" x86 1 "sched-rt-util" PASS
    par_row sched_rt_util_row "sched-rt-util: x86_64 CBS canary" x86 1 "rt-util-cbs-canary" overrun
    par_row sched_rt_util_row "sched-rt-util: x86_64 wake rule canary" x86 1 "rt-util-wake-canary" suspend
    par_row sched_rt_util_row "sched-rt-util: x86_64 levels canary" x86 1 "sched-rt-util" mixed "canary=sched-dl-in-level"
    par_row sched_rt_util_row "sched-rt-util: x86_64 analysis canary" x86 1 "rt-fp-admit-canary" fp10
    par_row sched_rt_util_row "sched-rt-util: x86_64 demote-all canary" x86 1 "rt-demote-band-canary" fp-overrun
    par_row sched_rt_util_row "sched-rt-util: x86_64 band throttle canary" x86 1 "sched-rt-util,rt-band-throttle-canary" fp10

    # ── Priority inversion through fast IPC ──
    #
    # `kernel/src/smokes/pifast_smoke.rs`: a priority-13 kernel client calls a
    # priority-24 server through SYS_IPC_CALL (582, the real dispatch
    # arms) once per 1.3 ms while a priority-18 hog computes in 2 ms bursts on
    # the same hart, and times every call. `-smp 1 -icount shift=0,sleep=off`,
    # the LAT rows' setup, measures virtual instruction time. The kernel prints the verdict: `[PIFAST] PASS` when
    # the worst of 1000 loaded calls is <= 100 us AND the server was seen
    # serving at the client's 13 (the donation is why), `[PIFAST] FAIL`
    # otherwise — a line only that path prints.
    #
    # Measured before the donation existed (three runs per ISA): p99
    # 1.98 ms (one hog burst), 249-250 of 1000 calls over the bound, worst
    # 1.1-1.6 s (the boot's `behavior` task, priority 14, also sits between
    # client and server while it runs its bench sweep). With it (three runs
    # per ISA): riscv64 worst 19.3-24.7 us, aarch64 16.4-16.5 us, none over.
    #
    # Canary rows build `pifast-donation-canary` (the call never donates): the
    # row must print `[PIFAST] FAIL` with `server_prio_seen=24`. A build
    # failure is its own FAIL line (compile-error bucket).
    pifast_row() { # pifast_row <label> <isa: rv|arm|x86> <features> <expect: PASS|CANARY>
        local label="$1" isa="$2" feats="$3" expect="$4"
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log disk kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"
        disk="$CI_LOG_DIR/${slug}-disk.img"
        if [ "$isa" = rv ]; then
            row_disk $AZOS_OUT/build/disk-ipctest.img "$disk"
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        elif [ "$isa" = arm ]; then
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            kimg="$ROW_DIR/kernel.x86"
            x86_kbuild "$feats" "$kimg" || { bad; echo "      the x86_64 kernel (--features $feats) did not build"; return; }
            par_ready
            X86_CPU="max,-x2apic" x86_qemu "$kimg" "$log" 240 '\[PIFAST\] (PASS|FAIL)' -smp 1 -icount shift=0,sleep=off
            rm -f "$kimg.features"
        fi
        if [ "$isa" != x86 ]; then
            local pid=$! i=0
            while [ "$i" -lt 480 ]; do
                grep -aqE '\[PIFAST\] (PASS|FAIL)' "$log" 2>/dev/null && { sleep 1; break; }
                grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        fi
        rm -f "$disk" "$kimg"
        # Anchor on a copy without the console's bare CRs.
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        local loaded
        loaded="$(grep -a '^\[PIFAST\] isa=[a-z0-9_]* loaded calls=' "$clean" | sed -n 1p)"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if [ -z "$loaded" ]; then
            bad; echo "      no [PIFAST] loaded result within the timeout:"
            grep -a '^\[PIFAST\]' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        # Every loaded call ran against a running hog.
        if ! printf '%s\n' "$loaded" | qgrep -qE 'calls=1000 .* hog_bursts=[1-9][0-9]* '; then
            bad; echo "      the hog did not run: $loaded"; echo "      log kept: $log"; return
        fi
        if [ "$expect" = PASS ]; then
            if grep -aq '^\[PIFAST\] PASS ' "$clean"; then
                ok; echo "      ${loaded#\[PIFAST\] }"; rm -f "$log" "$clean"
            else
                bad; echo "      ${loaded}"; grep -a '^\[PIFAST\] FAIL ' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return
        fi
        # CANARY: the call without the donation fails the bound, and the
        # server was never seen above its own 24.
        if grep -aq '^\[PIFAST\] FAIL loaded .* server_prio_seen=24 ' "$clean"; then
            ok; echo "      ${loaded#\[PIFAST\] }"; rm -f "$log" "$clean"
        else
            bad; echo "      the call without a donation did not fail the row: ${loaded}"
            echo "      log kept: $log"
        fi
    }
    par_row pifast_row "pifast: riscv64 inversion" rv "qemu,pifast-smoke" PASS
    par_row pifast_row "pifast: riscv64 no-donation canary" rv "qemu,pifast-donation-canary" CANARY
    par_row pifast_row "pifast: aarch64 inversion" arm "qemu,pifast-smoke" PASS
    par_row pifast_row "pifast: aarch64 no-donation canary" arm "qemu,pifast-donation-canary" CANARY
    par_row pifast_row "pifast: riscv64 descriptor inversion" rv "qemu,pifast-desc-smoke" PASS
    par_row pifast_row "pifast: riscv64 descriptor canary" rv "qemu,ipc-desc-no-lend-canary" CANARY
    par_row pifast_row "pifast: aarch64 descriptor inversion" arm "qemu,pifast-desc-smoke" PASS
    par_row pifast_row "pifast: aarch64 descriptor canary" arm "qemu,ipc-desc-no-lend-canary" CANARY
    par_row pifast_row "pifast: x86_64 descriptor inversion" x86 "qemu,pifast-desc-smoke" PASS
    par_row pifast_row "pifast: x86_64 descriptor canary" x86 "qemu,ipc-desc-no-lend-canary" CANARY

    # Four simultaneously running CPUs, with the shared timer audit enabled.
    ring_claim_audit_row() {
        local label="$1" isa="$2" expect="$3" feats="qemu,bench-minimal,ring-claim-audit-probe"
        local log="$ROW_DIR/console.log" disk="$ROW_DIR/disk.img" kimg="$ROW_DIR/kernel"
        local stop='\[VSBENCH\] side=azos done|ring claim audit slot bound|\[FATAL\]|KERNEL PANIC'
        printf "  %-26s" "${label}..."
        if [ "$expect" = canary ]; then
            feats="$feats,ring-claim-audit-overflow-canary"
            stop='ring claim audit slot bound'
        fi
        case "$isa" in
            rv) row_disk "$AZOS_OUT/build/disk-vsbench.img" "$disk" ;;
            arm) row_disk "$AZOS_OUT/build/disk-aarch64-vsbench.img" "$disk" ;;
            x86) row_disk "$AZOS_OUT/build/disk-x86_64-vsbench.img" "$disk" ;;
        esac || { bad; return; }
        printf 'ipc\n' >"$ROW_DIR/lanes.txt"
        mcopy -o -i "$disk" "$ROW_DIR/lanes.txt" ::VSBLANES.TXT || { bad; return; }
        case "$isa" in
            rv) kbuild "$feats" && cp "$KERNEL" "$kimg" || { bad; return; } ;;
            arm) a64_kbuild "$feats" && cp "$A64_IMG" "$kimg" || { bad; return; } ;;
            x86) x86_kbuild "$feats" "$kimg" || { bad; return; } ;;
        esac
        par_ready
        local drive=(-drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
        if [ "$isa" = x86 ]; then
            X86_CPU="max,-x2apic" x86_qemu "$kimg" "$log" 180 "$stop" -smp 4 "${drive[@]}" || { bad; return; }
        else
            qemu_wait
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -bios default -smp 4 -accel tcg,thread=multi -nographic \
                    -kernel "$kimg" -global virtio-mmio.force-legacy=false "${drive[@]}" </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
                    -kernel "$kimg" -global virtio-mmio.force-legacy=false "${drive[@]}" </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i=0
            while [ "$i" -lt 360 ] && kill -0 "$pid" 2>/dev/null; do
                grep -aqE "$stop" "$log" && break
                i=$((i + 1)); sleep 0.5
            done
            kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        fi
        rm -f "$kimg" "$kimg.features" "$disk"
        local clean="$ROW_DIR/console.txt" passes
        tr -d '\r' <"$log" >"$clean"
        if [ "$expect" = canary ]; then
            if grep -aqF 'ring claim audit slot bound' "$clean" && grep -aqF 'KERNEL PANIC' "$clean"; then
                ok; return
            fi
        else
            passes=$(awk '
                /\[VSBENCH\] azos tail yield/ { load=1 }
                /\[VSBENCH\] side=azos done/ { exit }
                load && /\[RING-CLAIM-AUDIT\] pass cpus=4$/ { ++n }
                load && /\[VSBENCH\] azos (ipc-|ring-|frame-|notify-).* ns\/op/ { last=n }
                END { print last+0 }
            ' "$clean")
            if [ "$passes" -gt 0 ] && grep -aqE '\[VSBENCH\] azos ipc-roundtrip = [0-9]+ ns/op' "$clean" \
                && grep -aqF '[VSBENCH] side=azos done' "$clean" \
                && ! grep -aqE 'KERNEL PANIC|\[PANIC\]|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
                ok; echo "      audit passes during IPC lanes: $passes"; return
            fi
        fi
        bad; echo "      audit/IPC verdict failed; log kept: $log"
    }
    par_row ring_claim_audit_row "sched: ring claim audit under IPC load (rv)" rv pass
    par_row ring_claim_audit_row "sched: ring claim audit under IPC load (arm)" arm pass
    par_row ring_claim_audit_row "sched: ring claim audit under IPC load (x86)" x86 pass
    par_row ring_claim_audit_row "sched: ring claim audit overflow canary (rv)" rv canary
    par_row ring_claim_audit_row "sched: ring claim audit overflow canary (arm)" arm canary
} # gate rows
