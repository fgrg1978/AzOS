# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: hyp_f9_dma_hole_reported_arm 10
gate_rows_hyp_f9_dma_hole_reported_arm() {
# F9, the DMA the monitor cannot confine: the device tree's masters that name
# no IOMMU are counted by kind on the boot line (QEMU `virt` has virtio-mmio
# windows, none behind an SMMU). A confidential image refuses to boot with any
# unless HYP_ACCEPT_DMA_HOLE; the runtime canary `hyp-fake-confidential` makes
# the split image one, `hyp-fake-accept` stands for the Kconfig symbol, and
# `hyp-halt-skip` removes the halt.
par "hyp: F9 DMA hole reported (arm)" hyp_monitor_row "hyp: F9 DMA hole reported (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        DMA hole: virtio-mmio x"
} # gate rows

# gate-slot: sup_row 10
gate_rows_sup_row() {
# MANAGER-RESET and MANAGER-SAFE spend the component manager's restarts (`canary=sup-manager-spent`): with MANAGER_LOST_RESET
# the machine resets and its next boot counts one failed boot more, with MANAGER_LOST_SAFE_MODE it stays up, latched, in safe mode.
# Each is the other's canary: one kernel's reaction is a FAIL of the other row.
sup_row() { # sup_row <label> <isa: rv|arm> <features> <expect: PASS|NOT-RESTARTED|HOLD|WINDOW|MANAGER-RESET|MANAGER-SAFE> [cmdline]
    local label="$1" isa="$2" feats="$3" expect="$4" canary_arg="${5:-}"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img"
    if [ "$isa" = "rv" ]; then
        # The pristine disk first: its snapshot keeps the primary manager.
        row_disk $AZOS_OUT/build/disk-drv.img "$img"
        if [ -n "${SUP_ROW_CONFIG:-}" ] && { ! sup_table "$SUP_ROW_CONFIG" \
            || ! mcopy -o -i "$img" $AZOS_OUT/build/compmgr.elf ::COMPMGR.ELF; }; then
            rm -f "$img"
            bad; echo "      COMPMGR.ELF and its image table did not build under $SUP_ROW_CONFIG"; return
        fi
        if ! kbuild "$feats"; then
            rm -f "$img"
            bad; echo "      riscv64 kernel ($feats) did not build"; return
        fi
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp "${SUP_SMP:-4}" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 ${canary_arg:+-append "$canary_arg"} >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then
            bad; echo "      aarch64 kernel ($feats) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$img" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.img"
        cp "$A64_IMG" "$kimg"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp "${SUP_SMP:-4}" -nographic \
            -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 ${canary_arg:+-append "$canary_arg"} >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 600 ]; do
        grep -aqE "\[SUP\] (PASS|FAIL)" "$log" 2>/dev/null && break
        [ "$expect" = MANAGER-RESET ] && [ "$(grep -ac '\[OTA\] Boot: slot=' "$log" 2>/dev/null)" -ge 2 ] && break
        grep -aqiE "kernel panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img"; [ -n "$kimg" ] && rm -f "$kimg"
    tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"

    if grep -aqiE "kernel panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      kernel panic or fatal exception:"
        grep -aiE -m3 "kernel panic|\[FATAL\]|AARCH64-TRAP" "$log" | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local verdict why="" n k
    verdict="$(grep -a "\[SUP\] \(PASS\|FAIL\)" "$log" | sed -n '1p')"
    case "$expect" in
        NOT-RESTARTED)
            case "$verdict" in "[SUP] FAIL not restarted after kill 1"*) ;; *) why="the canary did not fail on the not-restarted line" ;; esac ;;
        HOLD)
            case "$verdict" in "[SUP] FAIL kill 1: the capability taken before the kills is refused"*) ;; *) why="the canary did not fail on the held capability" ;; esac ;;
        WINDOW)
            case "$verdict" in "[SUP] PASS window"*) ;; *) why="${verdict:-no [SUP] verdict}" ;; esac
            n="$(grep -ac '\[compmgr\] restart INADRV\.ELF .* attempt=1$' "$log")"
            [ -z "$why" ] && [ "$n" != 2 ] && why="$n restart(s) of INADRV.ELF counted as attempt 1, want 2 (a fresh window)"
            [ -z "$why" ] && grep -aq '\[compmgr\] restart INADRV\.ELF .* attempt=2$' "$log" \
                && why="the manager counted the restart past the interval as attempt 2" ;;
        MANAGER-RESET)
            n="$(grep -a '\[OTA\] Boot: slot=' "$log" | sed -n 's/.*count=\([0-9]*\)\/.*/\1/p' | tr '\n' ' ')"
            grep -aqF '[SUP] the component manager stays down: resetting, this boot counts as failed' "$log" \
                || why="the machine did not say it resets for its lost manager"
            [ -z "$why" ] && [ "$n" != "1 2 " ] && why="the boots counted [$n], want [1 2 ]: the lost manager's boot is a failed one" ;;
        MANAGER-SAFE)
            case "$verdict" in "[SUP] PASS manager spent: "*) ;; *) why="${verdict:-no [SUP] verdict}" ;; esac
            [ -z "$why" ] && ! grep -aqF '[SAFE-MODE] entered: the component manager stays down' "$log" \
                && why="no '[SAFE-MODE] entered: the component manager stays down' line" ;;
        PASS)
            case "$verdict" in "[SUP] PASS budget "*) ;; *) why="${verdict:-no [SUP] verdict}" ;; esac
            n="$(printf '%s' "$verdict" | sed -n 's/^\[SUP\] PASS budget \([0-9][0-9]*\):.*/\1/p')"
            k=1
            while [ -z "$why" ] && [ "$k" -le "${n:-0}" ]; do
                grep -aq "\[compmgr\] restart INADRV\.ELF .* attempt=$k\$" "$log" \
                    || why="no '[compmgr] restart INADRV.ELF ... attempt=$k' line"
                k=$((k + 1))
            done
            [ -z "$why" ] && ! grep -aq '\[compmgr\] give-up INADRV\.ELF ' "$log" \
                && why="no '[compmgr] give-up INADRV.ELF' line"
            [ -z "$why" ] && ! grep -aq '\[SUP\] restart 1/[0-9]* of /fat/COMPMGR\.ELF' "$log" \
                && why="the kernel did not restart the manager ('[SUP] restart 1/N of /fat/COMPMGR.ELF')" ;;
    esac
    if [ -n "$why" ]; then
        bad; echo "      $why: '${verdict:-no verdict}'"
        grep -a "\[SUP\]\|\[compmgr\].*INADRV\|DRVLAUNCH" "$log" | sed -n '1,16p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
# covers: svc:ina_drv death
par_row -s sup_row "userspace: a crashed ring-3 driver is restarted (arm)" arm "qemu,sup-smoke" PASS
par_row -s sup_row "userspace: a crashed ring-3 driver is restarted, hold canary (arm)" arm "qemu,sup-smoke" HOLD "canary=manager-hold-skip"
SUP_SMP=1 par_row -s sup_row "userspace: a crashed ring-3 driver is restarted, one hart (arm)" arm "qemu,sup-smoke" PASS
par_row -s sup_row "userspace: the manager stays down, the machine resets (arm)" arm "qemu,sup-smoke" MANAGER-RESET "canary=sup-manager-spent"
# covers: svc:compmgr death
par_row -s sup_row "userspace: the manager stays down, safe mode (arm)" arm "qemu,sup-smoke,CONFIG_MANAGER_LOST_SAFE_MODE=y" MANAGER-SAFE "canary=sup-manager-spent"
} # gate rows

# gate-slot: hyp_m_3_a_missing_lock_halts_the_boot_arm 20
gate_rows_hyp_m_3_an_allowed_degraded_boot_is_reported_arm() {
HYP_APPEND="canary=hyp-fake-ro-refused,hyp-fake-allow-degraded" HYP_WAIT='refused: |DEGRADED' \
par "hyp: M-3 an allowed degraded boot is reported (arm)" hyp_monitor_row "hyp: M-3 an allowed degraded boot is reported (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        invariant ro-data NOT in force" "[BOOT] EL2:        DEGRADED:" "AzOS Rust kernel booted! (aarch64)"
} # gate rows

# gate-slot: aarch64_ipctest_row 10
gate_rows_aarch64_ipctest_row() {
# aarch64 ipctest: mirrors riscv64's ipctest phase A (1600 of 1600 fast-IPC
# round trips). **No tolerated failure — a clean run or nothing.**
#
# This row used to tolerate exactly one failure named `B/client reported at
# all`, blamed on an aarch64 cross-hart WAKE defect. **That diagnosis was
# wrong and cost a week.** The real cause, found, was a per-board
# constant in shared userspace test code: `userspace/tests/ipctest` hardcoded
# `TICKS_PER_MS = 10_000`, right for riscv64's fixed 10 MHz CLINT and wrong
# for aarch64, whose `CNTVCT_EL0` ticks at the live `CNTFRQ_EL0` — 1 GHz in
# this QEMU. Every `WAIT_MS` deadline in the file was therefore enforced at
# 1/100th of its intended real time: a nominal 20,000 ms budget became ~200 ms,
# which phase B's own deliberate sleeps (650 ms) blow through. The waiter gave
# up before the waker could plausibly have run. No task ever failed to wake.
#
# Fixed by reading the kernel's own live `vdso_timebase_hz()`. Measured: 5/5
# failures before, 10/10 clean after, canary 2/2. Same CLASS the project had
# already named — a tick count is a per-board number — one instance nobody
# had converted.
#
# The row is host-load sensitive in a DIFFERENT, pre-existing way (phase A not
# finishing 1600 calls inside the 200 s ceiling when run right after another
# freshly rebuilt aarch64 row). That shows up as `PHASE_A_INCOMPLETE`, which
# the old tolerance never covered either, so removing it does not make this
# row more fragile.
#
# KNOWN FLAKE, measured, not guessed: eight forked children each hammer one
# server with real `sys::sleep`-paced calls and a 20 s wall-clock stall
# detector (`WAIT_MS`, `userspace/tests/ipctest`). Run alone, right after a cold
# build, this row completed 1600/1600 twice; run immediately after another
# freshly rebuilt-and-booted aarch64 row on this same host it read 1400 and
# then 1200 of 1600 on two more attempts — a real host-load sensitivity, not
# a logic bug in this row (it correctly reported FAIL both times, which is
# what a genuinely incomplete run must do). Same class of finding as "two
# concurrent QEMUs turn a passing phase A into 4/8 stalled children" above:
# a wall-clock deadline inside the guest is only as reliable as the host is
# idle. Give this row room — do not run it back-to-back with another
# freshly-building aarch64 row without a short settle, and do not run it
# beside a second concurrent QEMU.
aarch64_ipctest_row() {
    local label="${1:-aarch64 ipctest}"
    local AARCH64_CONFIG="$AARCH64_CONFIG"
    case "$label" in
        *groups)
            ipc_group_cfg "$AARCH64_CONFIG" "$ROW_DIR/aarch64-group.config" || { bad; return; }
            AARCH64_CONFIG="$ROW_DIR/aarch64-group.config" ;;
        *masked*)
            cap_mask_cfg "$AARCH64_CONFIG" "$ROW_DIR/aarch64-mask.config" || { bad; return; }
            AARCH64_CONFIG="$ROW_DIR/aarch64-mask.config" ;;
    esac
    printf "  %-26s" "${label}..."
    local log="$ROW_DIR/aarch64-ipctest.log"
    rm -f "$log"
    if ! a64_kbuild "qemu"; then
        bad; echo "      aarch64 kernel (--features qemu) did not build"; return
    fi
    if ! try_disk $AZOS_OUT/build/disk-aarch64-ipctest.img; then
        bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return
    fi
    local img_copy="$ROW_DIR/kernel.img"
    local disk_copy="$ROW_DIR/disk.img"
    cp "$A64_IMG" "$img_copy" || { bad; echo "      could not copy the kernel image"; return; }
    row_disk "$AZOS_OUT/build/disk-aarch64-ipctest.img" "$disk_copy" || { bad; echo "      could not copy the disk image"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    # 200, not 60: ipctest's own stall detector gives a client 20 s of guest
    # wall clock (userspace/tests/ipctest/src/main.rs, WAIT_MS) before it reports
    # `server stalled`, and phase A's 1600 calls take longer than 60 s under
    # TCG on a loaded host. The ceiling sits above the guest's own budget so
    # that the TEST decides the verdict, not this loop's patience.
    #
    # This row is STRICT on purpose (1600 of 1600). It went red once in three
    # hand runs with two cargo builds hammering the host, and the log says why:
    # `server stalled: no call served for 20000 ms`, one client of eight silent
    # for twenty seconds of GUEST time on `-smp 2`. That is a lost wake-up, not
    # a slow machine -- raising the budget to 45 s was tried and the same run
    # failed the same way. Under investigation; the row must keep failing until
    # it is fixed rather than be relaxed to accept 1400 of 1600.
    while [ "$i" -lt 200 ]; do
        grep -aqE "IPCTEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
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
    if ! grep -aqF "[IPCTEST] all=1600 of 1600 OK" "$log" 2>/dev/null; then
        bad; echo "      phase A did not complete all 1600 calls:"
        grep -a "IPCTEST\] all=" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local fail_lines
    fail_lines="$(grep -a '\[IPCTEST\]  FAIL  ' "$log" | sed 's/^\[IPCTEST\]  FAIL  //')"
    case "$label" in *groups) grep -aqF "$IPC_GROUP_LINE" "$log" || fail_lines="$fail_lines
no server group served: the log has no $IPC_GROUP_LINE" ;; esac
    local fails
    fails="$(printf '%s\n' "$fail_lines" | grep -c .)"
    if [ "$fails" -eq 0 ]; then
        ok; rm -f "$log"; return
    fi
    # TOLERANCE REMOVED. It used to pass a run whose only failure was
    # named `B/client reported at all`, on the belief that this was an aarch64
    # cross-hart WAKE defect. It was not a wake defect at all — see the comment
    # above the row. The row now demands a clean run, like riscv64's.
    bad; echo "      ipctest reported $fails failure(s):"
    printf '%s\n' "$fail_lines" | sed 's|^|        |'
    echo "      log kept: $log"
}
par "aarch64 ipctest" aarch64_ipctest_row
par "aarch64 ipctest masked handles" aarch64_ipctest_row "aarch64 ipctest masked handles"
par "aarch64 ipctest server groups" aarch64_ipctest_row "aarch64 ipctest server groups"
} # gate rows

# gate-slot: aarch64_ring3_drivers_row 10
gate_rows_aarch64_ring3_drivers_row() {
# aarch64 DRV1: the buzzer and INA219 ring-3 drivers on this ISA.
# The riscv64 rows `drivers: buzzer` / `drivers: INA219 power monitor` state
# the test; this is the same kernel smoke (`ring3-drv-smoke`) on the aarch64
# `build/disk-aarch64-drv.img` (the one aarch64 image carrying the two driver
# images; their rows say `start = true`), one boot, both verdicts read from
# its log. Rebuilds the plain `qemu` kernel after,
# so no later aarch64 row boots the smoke kernel.
aarch64_ring3_drivers_row() {
    local label="aarch64 ring-3 drivers"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/aarch64-ring3-drivers.log"
    rm -f "$log"
    if ! a64_kbuild "qemu,ring3-drv-smoke"; then
        bad; echo "      aarch64 kernel (--features qemu,ring3-drv-smoke) did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-drv.img"
    local disk_copy="$CI_LOG_DIR/disk-aarch64-drv-run.img"
    cp "$A64_IMG" "$img_copy"
    row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$disk_copy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqE "DRV1\] ina219 (PASS|FAIL)" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img_copy" "$disk_copy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel crashed — log kept: $log"; return
    fi
    if grep -aqE "DRV1\] (buzzer|ina219) FAIL" "$log"; then
        bad; grep -aE "DRV1\] (buzzer|ina219) FAIL" "$log" | tr -d '\r' | sed 's|^|      |'
        echo "      log kept: $log"; return
    fi
    if grep -aqF "[DRV1] buzzer PASS" "$log" && grep -aqF "[DRV1] ina219 PASS" "$log"; then
        ok; rm -f "$log"
    else
        bad; echo "      no verdict for both drivers — log kept: $log"
    fi
}
par "aarch64 ring-3 drivers" aarch64_ring3_drivers_row
} # gate rows

# gate-slot: aarch64_ring3_drivers_row 20
gate_rows_barrier_record_row() {
# ── The predictor barrier's record (aarch64) ──
#
# The ring-3 drivers' boot (buzzer, INA219, the component manager: several Domains on few CPUs) on the gate column
# with a predictor barrier policy and every decision record on the console. `all`: each Domain the barrier switched
# into has one `time-protection` record, and at least two Domains have one. `never`: no record (the control).
# `canary`: `all` with `tp-no-record-canary`, which writes none, so the `all` check fails.
barrier_record_row() { # barrier_record_row <label> <all|never|canary>
    local label="$1" mode="$2" policy=ALL feats="qemu,ring3-drv-smoke" why=""
    printf "  %-26s" "${label}..."
    [ "$mode" = never ] && policy=NEVER
    [ "$mode" = canary ] && feats="$feats,tp-no-record-canary"
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local cfg log="$ROW_DIR/${tag}.log" kimg="$ROW_DIR/kernel.img" img="$ROW_DIR/volume.img"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    cfg="$(gate_config_plus a64 "barrier-$mode" "CONFIG_PREDICTOR_BARRIER_$policy=y" CONFIG_DECISION_RECORDS_DEV=y \
        CONFIG_DECISION_RECORDS_CONSOLE=y)" || { bad; echo "      no aarch64 Kconfig with PREDICTOR_BARRIER_$policy and console records"; return; }
    AARCH64_CONFIG="$cfg" a64_kbuild "$feats" || { bad; echo "      aarch64 kernel ($feats, $cfg) did not build"; return; }
    cp "$A64_IMG" "$kimg"
    row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$img" || { bad; echo "      the drivers volume did not build"; rm -f "$kimg"; return; }
    par_ready
    qemu_wait
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" \
        -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqE 'DRV1\] ina219 (PASS|FAIL)' "$log" 2>/dev/null && break
        grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 2
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$img"
    local subjects distinct total
    subjects="$(sed -n 's/.*\[DECISION\] time-protection [a-z]* subject=\([0-9][0-9]*\) .*/\1/p' "$log" | tr -d '\r')"
    distinct="$(printf '%s\n' "$subjects" | sed '/^$/d' | sort -u | wc -l | tr -d ' ')"
    total="$(printf '%s\n' "$subjects" | sed '/^$/d' | wc -l | tr -d ' ')"
    grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" && why="kernel panic or fatal exception"
    [ -n "$why" ] || grep -aqF '[DRV1] ina219 PASS' "$log" || why="the boot of the drivers did not reach its reading"
    if [ -z "$why" ]; then
        case "$mode" in
            all)
                [ "$distinct" -ge 2 ] || why="$distinct Domain(s) with a time-protection record, wanted two or more"
                [ "$total" = "$distinct" ] || why="a Domain has its time-protection record twice"
                ;;
            never|canary) [ "$distinct" = 0 ] || why="$distinct Domain(s) with a time-protection record" ;;
        esac
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    grep -aE '\[DECISION\] time-protection' "$log" | tr -d '\r' | sed -n '1,6p' | sed 's|^|        |'
    echo "      log kept: $log"
}
par "aarch64: predictor barrier records each Domain" barrier_record_row "aarch64: predictor barrier records each Domain" all
par "aarch64: no predictor barrier, no record" barrier_record_row "aarch64: no predictor barrier, no record" never
par "aarch64: predictor barrier record canary" barrier_record_row "aarch64: predictor barrier record canary" canary
} # gate rows

# gate-slot: rng3_row 10
gate_rows_rng3_row() {
rng3_row() { # rng3_row rv|a64 <label> <extra kernel features or ""> fed|silent|refused|map-refused|killed|suspended|unasked|pci|pci-killed|pci-iommu
    local isa="$1" label="$2" feats="qemu${3:+,$3}" want="$4" why=""
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
    local cfg disk_target table drvfeat="" append="" smp=2 suspend="" pci=""
    local -a rng=(-device virtio-rng-device)
    # Behind a root port the function has a PCI Express capability and a Function Level Reset: what its stop needs.
    case "$want" in
        pci) want=fed; pci=pci ;;
        pci-killed) want=killed; pci=pci ;;
        pci-iommu) want=held; pci=pci-iommu ;;
    esac
    [ -n "$pci" ] && rng=(-device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0)
    local rv_machine=virt a64_machine=virt,gic-version=3
    if [ "$pci" = pci-iommu ]; then
        rv_machine=virt,aia=aplic-imsic a64_machine=virt,gic-version=3,iommu=smmuv3
        rng=(-device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0,disable-legacy=on,iommu_platform=on)
        [ "$isa" = rv ] && rng=(-device riscv-iommu-pci "${rng[@]}")
    fi
    [ "$want" = killed ] && drvfeat=exit-mid-request
    [ "$want" = refused ] && append="canary=dma-ring3-refusal"
    [ "$want" = map-refused ] && append="canary=dma-ring3-refusal,dma-ring3-window-anyway"
    # A system suspend wants the other CPUs off.
    case "$want" in suspended|unasked) smp=1; suspend=suspend; append="canary=suspend-notice-run" ;; esac
    [ "$want" = unasked ] && append="$append,suspend-notice-skip"
    rm -f "$log"
    # One configuration per row: a parallel row removes its own after its boot.
    case "$isa" in
        rv)  cfg="${PRIMARY_DIR}/${slug}.config"; disk_target=$AZOS_OUT/build/disk-drv.img; table=$AZOS_OUT/build/image_hashes.rs
             rng3_config "$PRIMARY_CONFIG" "$cfg" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $PRIMARY_CONFIG"; return; } ;;
        a64) cfg="${AARCH64_DIR}/${slug}.config"; disk_target=$AZOS_OUT/build/disk-aarch64-drv.img; table=$AZOS_OUT/build/image_hashes_aarch64.rs
             rng3_config "$AARCH64_CONFIG" "$cfg" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $AARCH64_CONFIG"; return; } ;;
    esac
    # The kernel includes the digests of the images this configuration enables
    # (RNGDRV.ELF as the disk carries it), so the table is made with the disk,
    # before the kernel; the gate's table is made again after it.
    if ! KCONFIG_CONFIG="$cfg" try_disk "$disk_target" "$table" RNG_DRV_FEATURES="$drvfeat"; then
        why="make $disk_target $table did not build"
    else
        KCONFIG_CONFIG="$cfg" row_disk "$disk_target" "$disk" RNG_DRV_FEATURES="$drvfeat" || why="no copy of $disk_target"
        case "$isa" in
            rv)  { KCONFIG_CONFIG="$cfg" kbuild "$feats" && cp "$KERNEL" "$kimg"; } \
                     || why="riscv64 kernel (--features $feats) did not build" ;;
            a64) { AARCH64_CONFIG="$cfg" a64_kbuild "$feats" && cp "$A64_IMG" "$kimg"; } \
                     || why="aarch64 kernel (--features $feats) did not build" ;;
        esac
    fi
    logged make "$table" || why="${why:-$table was not made again for the gate configuration}"
    if [ -n "$why" ]; then bad; echo "      $why"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return; fi
    par_ready
    qemu_wait
    case "$isa" in
        rv)  "$QEMU_RV" -machine "$rv_machine" -nographic -bios default -cpu "$QEMU_RV_ZKR_CPU" -smp "$smp" -kernel "$kimg" \
                 ${append:+-append "$append"} -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                 "${rng[@]}" >"$log" 2>&1 & ;;
        a64) "$QEMU_A64" --tcg -M "$a64_machine" -cpu max -smp "$smp" -nographic -kernel "$kimg" \
                 ${append:+-append "$append"} -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                 "${rng[@]}" >"$log" 2>&1 & ;;
    esac
    local pid=$! i=0 stop='\[rngdrv\] (fed the pool 3 times|FAIL)'
    [ -n "$suspend" ] && stop='\[NOTICE\] (PASS|FAIL)'
    [ "$want" = killed ] && stop='kept from the allocator|\[compmgr\] give-up RNGDRV'
    while [ "$i" -lt 180 ]; do
        grep -aqE "$stop" "$log" 2>/dev/null && break
        [ "$want" = killed ] && [ "$(grep -acF '[rngdrv] fed the pool from the device' "$log" 2>/dev/null)" -ge 2 ] && break
        grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$kimg.features" "$disk" "$cfg"
    if grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log"; then
        why="the kernel crashed"
    else
        why="$(rng3_verdict "$log" "$want" "$isa")"
        [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF '[rngdrv] virtio-rng-pci up: BAR named by the configuration space' "$log" \
            && why="the driver did not find its registers through the configuration space"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "aarch64 ring-3 virtio-rng" rng3_row a64 "aarch64 ring-3 virtio-rng" "" fed
par "aarch64 ring-3 virtio-rng, ACK canary" rng3_row a64 "aarch64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
par "aarch64 ring-3 virtio-rng, refused" rng3_row a64 "aarch64 ring-3 virtio-rng, refused" "" refused
# covers: svc:rng_drv death
par "aarch64 ring-3 virtio-rng, killed mid-request" rng3_row a64 "aarch64 ring-3 virtio-rng, killed mid-request" "" killed
par "riscv64 ring-3 virtio-rng" rng3_row rv "riscv64 ring-3 virtio-rng" "" fed
par "riscv64 ring-3 virtio-rng, ACK canary" rng3_row rv "riscv64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
par "riscv64 ring-3 virtio-rng, refused" rng3_row rv "riscv64 ring-3 virtio-rng, refused" "" refused
par "riscv64 ring-3 virtio-rng, refused, window canary" rng3_row rv "riscv64 ring-3 virtio-rng, refused, window canary" "" map-refused
par "riscv64 ring-3 virtio-rng, system suspend" rng3_row rv "riscv64 ring-3 virtio-rng, system suspend" "" suspended
par "riscv64 ring-3 virtio-rng, suspend notice canary" rng3_row rv "riscv64 ring-3 virtio-rng, suspend notice canary" "" unasked
par "aarch64 ring-3 virtio-rng, system suspend" rng3_row a64 "aarch64 ring-3 virtio-rng, system suspend" "" suspended
par "aarch64 ring-3 virtio-rng, suspend notice canary" rng3_row a64 "aarch64 ring-3 virtio-rng, suspend notice canary" "" unasked
par "riscv64 ring-3 virtio-rng-pci" rng3_row rv "riscv64 ring-3 virtio-rng-pci" "" pci
par "riscv64 ring-3 virtio-rng-pci, killed mid-request" rng3_row rv "riscv64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
par "aarch64 ring-3 virtio-rng-pci" rng3_row a64 "aarch64 ring-3 virtio-rng-pci" "" pci
par "riscv64 ring-3 virtio-rng-pci, IOMMU" rng3_row rv "riscv64 ring-3 virtio-rng-pci, IOMMU" "" pci-iommu
par "aarch64 ring-3 virtio-rng-pci, SMMU" rng3_row a64 "aarch64 ring-3 virtio-rng-pci, SMMU" "" pci-iommu
par "aarch64 ring-3 virtio-rng-pci, killed mid-request" rng3_row a64 "aarch64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
} # gate rows

# gate-slot: rtc3_row 10
gate_rows_rtc3_row() {
rtc3_row() { # rtc3_row rv|a64 <label> fed|absent
    local isa="$1" label="$2" want="$3" why="" wait=30
    [ "$want" = absent ] && wait=2
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
    local cfg disk_target kernel_src
    rm -f "$log"
    case "$isa" in
        rv)  cfg="${PRIMARY_DIR}/rtc3-${slug}.config"; disk_target=$AZOS_OUT/build/disk-drv.img
             rtc3_config "$PRIMARY_CONFIG" "$cfg" "$wait" || { bad; echo "      no ring-3 RTC configuration from $PRIMARY_CONFIG"; return; }
             KCONFIG_CONFIG="$cfg" kbuild "qemu" || { bad; echo "      riscv64 kernel (--features qemu) did not build"; return; }
             kernel_src="$KERNEL" ;;
        a64) cfg="${AARCH64_DIR}/rtc3-${slug}.config"; disk_target=$AZOS_OUT/build/disk-aarch64-drv.img
             rtc3_config "$AARCH64_CONFIG" "$cfg" "$wait" || { bad; echo "      no ring-3 RTC configuration from $AARCH64_CONFIG"; return; }
             AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 kernel (--features qemu) did not build"; return; }
             kernel_src="$A64_IMG" ;;
    esac
    if ! ci_clone "$kernel_src" "$kimg" || ! KCONFIG_CONFIG="$cfg" row_disk "$disk_target" "$disk"; then
        bad; echo "      could not copy the RTC kernel and disk"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return
    fi
    if [ "$want" = absent ] && ! rtc3_without_driver "$disk"; then
        bad; echo "      RTCDRV.ELF could not be taken off the row's disk"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return
    fi
    par_ready
    qemu_wait
    case "$isa" in
        rv)  "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kimg" \
                 -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
        # TCG's max CPU supplies RNDRRS even when the HVF host has no FEAT_RNG.
        a64) "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max -smp 2 -nographic -kernel "$kimg" \
                 -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
    esac
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        if grep -aqE '\[RTC\] ring 3: (.*the wall clock starts there|.*no answer from the driver|.*stays unset)' "$log" 2>/dev/null; then
            if [ "$want" != absent ] || rtc3_manager_saw_absence "$log"; then break; fi
        fi
        grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$kimg.features" "$disk" "$cfg"
    if grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log"; then
        why="the kernel crashed"
    else
        why="$(rtc3_verdict "$log" "$want" "$wait")"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "riscv64 ring-3 RTC" rtc3_row rv "riscv64 ring-3 RTC" fed
par "riscv64 ring-3 RTC, driver absent" rtc3_row rv "riscv64 ring-3 RTC, driver absent" absent
par "aarch64 ring-3 RTC" rtc3_row a64 "aarch64 ring-3 RTC" fed
par "aarch64 ring-3 RTC, driver absent" rtc3_row a64 "aarch64 ring-3 RTC, driver absent" absent
} # gate rows

# gate-slot: drvplace_row 10
gate_rows_drvplace_row() {
# ── DRVPLACE: driver placement and the `restart` row key ──────────
#
# `drvplace_row` boots the drivers disk (a copy of the `.pristine` image on
# riscv64; rebuilt on aarch64) on a kernel built with `<features>` and reads
# one verdict. Kinds:
#   ina-kernel   `ring3-drv-smoke` with `ina219-kernel` (Kconfig
#                DRV_INA219_PLACEMENT = kernel): `[DRV1] ina219 PASS` with
#                the same simulated readings (7400 mV, 1500 mA) as the ring-3
#                row, and `(kernel tid=`: the kernel host answered, the
#                topology declared no INADRV.ELF and no ring-3 task owned
#                `endpoint.powermon` (`placement_check`).
#   ina-wrong    the ring-3 placement with `canary=ina219-wrong-value`: the
#                reply of the ring-3 host carries a voltage one mV off
#                (`kernel/src/powermon.rs`). Must fail on `bus voltage is not
#                the simulated 7400 mV`: the readings of the two placements
#                are compared against the same constants.
#   ina-idle     the ring-3 placement with `canary=ina219-idle-busy`: the
#                smoke calls the host through the window it measures the
#                host's idle wakes over. Must fail on `idle, the ring-3 host
#                woke more than`: the wake bound sees calls in its window.
#                (The entry bound's canary, a driver loop that spins while
#                it still serves, is ina_drv's `serve-spin-canary`, built by hand with
#                `INA_DRV_FEATURES`; see ring3_drv_smoke.rs `ring3_idle`.)
#   restart      `restart-smoke`: BUZZDRV.ELF `restart = no` (CAPS.TOML format
#                2), read by the component manager (its reading of the key,
#                `always` included, is host-tested in
#                `tests/host/compmgr-tests`). The buzzer killed must stay
#                down.
#   restart-canary  `restart-canary` (the manager is shown every row as
#                `on-failure`): must print `FAIL buzzer restarted under
#                restart = no`.
#   swap-lost    `canary=swap-flip-kill` on a DRIVER_SWAP kernel: the
#                manager's successor is stopped inside the flip; both tasks
#                end, the manager is restarted and the buzzer answers
#                (`drv_supervisor/swap_lost.rs`).
#   buzz-kernel  `ring3-drv-smoke` with `buzzer-kernel` (Kconfig
#                DRV_BUZZER_PLACEMENT = kernel): `[DRV1] buzzer PASS` with the
#                same PWM checks as the ring-3 row, from `(kernel tid=` (the
#                row says `place = "kernel"` and the driver runs there:
#                `buzzer_placement_check`), and the kernel
#                ELF carries the tree's buzzer source marker
#                (tools/lint/chip_source_check.py; the ring-3 ELFs are checked by
#                the Makefile when built). Canaries by hand:
#                gpio_drv.elf -> "carries no marker"; the chip source edited
#                after the build -> "carries marker <old>"; buzz_drv without
#                its marker print -> `make build/buzz_drv.elf` fails.
drvplace_row() { # drvplace_row <label> <isa: rv|arm> <features> <kind>
    local label="$1" isa="$2" feats="$3" kind="$4"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img"
    local until="DRV1\] ina219 (PASS|FAIL)" canary_arg=""
    case "$kind" in
        ina-wrong) canary_arg="canary=ina219-wrong-value" ;;
        ina-idle) canary_arg="canary=ina219-idle-busy" ;;
        restart) until="\[RESTART\] (PASS|FAIL)" ;;
        restart-canary) until="\[RESTART\] (PASS|FAIL)" ;;
        swap-lost) until="\[SWAPLOST\] (PASS|FAIL)"; canary_arg="canary=swap-flip-kill" ;;
    esac
    local src_why=""
    if [ "$isa" = "rv" ]; then
        if ! kbuild "$feats"; then
            bad; echo "      riscv64 kernel ($feats) did not build"; return
        fi
        if [ "$kind" = buzz-kernel ]; then
            src_why="$(python3 tools/lint/chip_source_check.py buzzer "$KERNEL" 2>&1)"
        fi
        row_disk $AZOS_OUT/build/disk-drv.img "$img"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 ${canary_arg:+-append "$canary_arg"} >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then
            bad; echo "      aarch64 kernel ($feats) did not build"; return
        fi
        if [ "$kind" = buzz-kernel ]; then
            src_why="$(python3 tools/lint/chip_source_check.py buzzer "$A64_KERNEL" 2>&1)"
        fi
        row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$img" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.img"
        cp "$A64_IMG" "$kimg"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 ${canary_arg:+-append "$canary_arg"} >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 480 ]; do
        grep -aqE "$until" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img"; [ -n "$kimg" ] && rm -f "$kimg"

    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      kernel panic or fatal exception:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local why=""
    case "$kind" in
        ina-kernel)
            grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA [0-9]+ mAh \(kernel tid=" "$log" \
                || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA .. (kernel tid=' line"
            grep -aqF "[DRV1] ina219 FAIL" "$log" && why="an ina219 FAIL line"
            ;;
        ina-wrong)
            grep -aqF "[DRV1] ina219 FAIL: bus voltage is not the simulated 7400 mV" "$log" \
                || why="the canary did not fail on the wrong voltage"
            ;;
        ina-idle)
            grep -aqF "[DRV1] ina219 FAIL: idle, the ring-3 host woke more than" "$log" \
                || why="the canary did not fail on the idle wake-ups"
            ;;
        restart)
            grep -aqF "[RESTART] PASS" "$log" || why="no [RESTART] PASS"
            grep -aqF "[RESTART] FAIL" "$log" && why="a [RESTART] FAIL line"
            ;;
        restart-canary)
            grep -aqF "[RESTART] FAIL buzzer restarted under restart = no" "$log" \
                || why="the canary did not fail on the restarted buzzer"
            ;;
        swap-lost)
            grep -aqF "[SWAPLOST] PASS" "$log" || why="no [SWAPLOST] PASS"
            grep -aqF "[SWAPLOST] FAIL" "$log" && why="a [SWAPLOST] FAIL line"
            grep -aqF "died as it took over; a restart is due" "$log" || why="${why:-no lost flip with a restart due}"
            ;;
        buzz-kernel)
            grep -aqE "\[DRV1\] buzzer PASS .*\(kernel tid=" "$log" \
                || why="no '[DRV1] buzzer PASS ... (kernel tid=' line"
            grep -aqF "[DRV1] buzzer FAIL" "$log" && why="a buzzer FAIL line"
            grep -aqF "[DRV1] ina219 FAIL" "$log" && why="an ina219 FAIL line"
            [ -n "$src_why" ] && why="$src_why"
            ;;
    esac
    if [ -z "$why" ]; then
        ok
        # The read path's cost in this placement (wall clock under TCG;
        # informational, the instruction counts are an -icount boot's).
        grep -a "ina219 read path" "$log" | tr -d '\r' | sed -n '1s|^|      |p'
        rm -f "$log"
    else
        bad; echo "      $why"
        grep -aE "\[DRV1\] (ina219|buzzer)|\[RESTART\]|\[SWAPLOST\]|\[INA219\]|\[BUZZER\]|\[SUP\]" "$log" | tr -d '\r' \
            | sed -n '1,12p' | sed 's|^|        |'
        echo "      log kept: $log"
    fi
}
} # gate rows

# gate-slot: drvaz_row 10
gate_rows_drvaz_row() {
drvaz_row() { # drvaz_row <label> <kind: load|tamper|topokey|retext|wx|rollback>
    local label="$1" kind="$2"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local sub="$AZOS_OUT/drvaz-$kind" log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img"
    mkdir -p "$sub/build" "$CI_LOG_DIR"; rm -f "$log" "$img"
    local cfg="$sub/build/drvaz.config"
    cp "${KCONFIG_CONFIG:-$PRIMARY_CONFIG}" "$cfg"
    printf 'CONFIG_AZ_MODULES=y\nCONFIG_RV_ZICFILP_NEVER=y\nCONFIG_BOARD_IO=y\nCONFIG_DRV_INA219_PLACEMENT_MODULE=y\n' >>"$cfg"
    local append="" feats="qemu,ring3-drv-smoke,az-modules"
    [ "$kind" = wx ] && feats="$feats,module-wx-canary"
    [ "$kind" = retext ] && { printf 'CONFIG_CANARY_RUNTIME=y\n' >>"$cfg"; append="canary=module-text-tamper"; }
    [ "$kind" = rollback ] && printf 'CONFIG_BOOT_SLOTS=y\n' >>"$cfg"
    if ! (KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 \
          && grep -qs '^CONFIG_DRV_INA219_PLACEMENT_MODULE=y' "$cfg" \
          && AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" logged make "$sub/build/disk-drv.img" "$sub/build/image_hashes.rs" \
          && AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" logged "$CARGO" build --release --select "$feats"); then
        bad; echo "      the module placement did not build (config, disk, image table or kernel)"; return
    fi
    cp "$sub/build/disk-drv.img" "$img"
    if [ "$kind" = tamper ]; then
        mcopy -o -i "$img" ::INA219.AZ "$sub/build/INA219.AZ.orig" \
            && python3 -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[-1]^=1; open(sys.argv[2],"wb").write(b)' \
                 "$sub/build/INA219.AZ.orig" "$sub/build/INA219.AZ.bad" \
            && mcopy -o -i "$img" "$sub/build/INA219.AZ.bad" ::INA219.AZ \
            || { bad; echo "      could not tamper INA219.AZ on the disk"; return; }
    fi
    if [ "$kind" = topokey ]; then
        drvaz_resign "$img" "$sub/build" "$REPO_ROOT/tools/keys/test_priv.bin" 0 \
            || { bad; echo "      could not re-sign INA219.AZ with the topology key"; return; }
    fi
    local kernel="$sub/target/riscv64imac-unknown-none-elf/release/kernel"
    par_ready
    if [ "$kind" = rollback ]; then
        # Boot 1 stops at the first reading, before boot-good; boots 2 and 3 are confirmed. The fourth is judged below.
        local step epoch want rose until raised='\[AZ\] 1 module floor\(s\) raised at boot-good'
        for step in 2:no 1:yes 2:yes 1:last; do
            epoch="${step%:*}"; want="${step#*:}"; until=""; rose=no
            drvaz_resign "$img" "$sub/build" "$REPO_ROOT/tools/keys/test_module_priv.bin" "$epoch" \
                || { bad; echo "      could not re-sign INA219.AZ at epoch $epoch"; rm -f "${img:?}"; return; }
            [ "$want" = last ] && break
            [ "$want" = yes ] && until="$raised|module verify REFUSED|\[DRV1\] ina219 FAIL"
            drvaz_boot "$kernel" "$img" "$log.first" "" "$until"
            grep -aqE "$raised" "$log.first" && rose=yes
            if ! grep -aqE "\[DRV1\] ina219 PASS" "$log.first" || [ "$rose" != "$want" ]; then
                bad; echo "      epoch $epoch: no reading, or its floor rose: $rose, wanted: $want (log $log.first)"
                rm -f "${img:?}"; return
            fi
        done
        rm -f "${log:?}.first"
    fi
    local why=""
    if [ "$kind" = retext ]; then
        drvaz_boot "$kernel" "$img" "$log.skip" "$append,module-text-skip" '\[AZ\] module text mapped RX|TERMINATED the server'
        grep -aqF "[AZ] module text mapped RX" "$log.skip" || why="with the compare skipped the changed text was not mapped (log $log.skip)"
        drvaz_boot "$kernel" "$img" "$log.first" "$append,module-text-commit-first"
        grep -aqF "module map_x TERMINATED the server" "$log.first" \
            && ! grep -aqF "module text frozen read-only, not executable" "$log.first" \
            || why="with the text executable first the frozen line was still said, or the host went on (log $log.first)"
        [ -n "$why" ] || rm -f "${log:?}.skip" "${log:?}.first"
    fi
    drvaz_boot "$kernel" "$img" "$log" "$append"
    rm -f "$img"
    grep -aqiE "panic|\[FATAL\]" "$log" && why="kernel panic or fatal exception"
    case "$kind" in
        load)
            grep -aqF "[AZ] module verified" "$log" || why="no '[AZ] module verified'"
            grep -aqF "[inadrv] INA219.AZ loaded" "$log" || why="no '[inadrv] INA219.AZ loaded'"
            grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA" "$log" || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA'"
            ;;
        tamper)
            grep -aqF "[AZ] module verify REFUSED" "$log" || why="the kernel did not refuse the tampered module"
            grep -aqF "[inadrv] FAILED: INA219.AZ refused" "$log" || why="the host did not end on the refusal"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with a tampered module"
            ;;
        retext)
            grep -aqF "module text frozen read-only, not executable" "$log" || why="the text was not frozen before its digest was taken"
            grep -aqF "module map_x TERMINATED the server" "$log" || why="MAP_X did not end the host over text that is not the bound one"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with text that is not the bound one"
            ;;
        wx)
            grep -aqF "module map_x W^X VIOLATED" "$log" || why="the read-back did not refuse writable text"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with writable text"
            ;;
        rollback)
            grep -aqE "\[AZ\] module verify REFUSED.*Rollback\(1, 2\)" "$log" || why="the kernel did not refuse the module below its floor"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with a rolled-back module"
            ;;
        topokey)
            grep -aqE "\[AZ\] module verify REFUSED.*KeyRole" "$log" || why="the kernel did not refuse a module signed with the topology key"
            grep -aqF "[inadrv] FAILED: INA219.AZ refused" "$log" || why="the host did not end on the refusal"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with a topology-signed module"
            ;;
    esac
    if [ -z "$why" ]; then ok; rm -f "$log"
    else
        bad; echo "      $why"
        grep -aE "\[AZ\]|\[inadrv\]|\[DRV1\] ina219" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's|^|        |'
        echo "      log kept: $log"
    fi
}

# ── The same INA219.AZ loaded into ring 0 (DRV_INA219_PLACEMENT_KMODULE) ──
#
# `drvkaz_row` builds, as `drvaz_row` does, the gate's configuration plus
# AZ_MODULES_KERNEL, BOARD_IO and the kmodule placement: no chip logic in the
# kernel, INA219.AZ on the disk, a kernel task that loads it into its pool.
# Kinds:
#   load     `[AZ] module verified for ring 0`, the text sealed read-execute
#            (`[AZ] ring-0 module text sealed RX`), `[INA219] ring-0 module
#            loaded` and the readings (`[DRV1] ina219 PASS 7400 mV 1500 mA`);
#            then the drivers smoke's replace while the module runs (into slot
#            1), unload (grant revoked, text and data freed) and load into the
#            idle host, and no panic.
#   tamper   the last byte of INA219.AZ flipped: the kernel refuses it before
#            parsing it (`[AZ] module verify REFUSED`), nothing is sealed and
#            no reading passes.
drvkaz_row() { # drvkaz_row <label> <kind: load|tamper>
    local label="$1" kind="$2"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local sub="$AZOS_OUT/drvkaz-$kind" log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img"
    mkdir -p "$sub/build" "$CI_LOG_DIR"; rm -f "$log" "$img"
    local cfg="$sub/build/drvkaz.config"
    cp "${KCONFIG_CONFIG:-$PRIMARY_CONFIG}" "$cfg"
    printf 'CONFIG_AZ_MODULES=y\nCONFIG_AZ_MODULES_KERNEL=y\nCONFIG_RV_ZICFILP_NEVER=y\nCONFIG_BOARD_IO=y\nCONFIG_DRV_INA219_PLACEMENT_KMODULE=y\n' >>"$cfg"
    local until=""
    [ "$kind" = load ] && until="ring-0 replace smoke done|panic"
    if ! (KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 \
          && grep -qs '^CONFIG_DRV_INA219_PLACEMENT_KMODULE=y' "$cfg" \
          && grep -qs '^CONFIG_AZ_MODULES_KERNEL=y' "$cfg" && grep -qs '^CONFIG_RV_ZICFILP_NEVER=y' "$cfg" \
          && AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" logged make "$sub/build/disk-drv.img" "$sub/build/image_hashes.rs" \
          && AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" logged "$CARGO" build --release --select "qemu,ring3-drv-smoke,az-modules,az-kernel,ina219-kmodule"); then
        bad; echo "      the kmodule placement did not build (config, disk, image table or kernel)"; return
    fi
    cp "$sub/build/disk-drv.img" "$img"
    if [ "$kind" = tamper ]; then
        mcopy -o -i "$img" ::INA219.AZ "$sub/build/INA219.AZ.orig" \
            && python3 -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[-1]^=1; open(sys.argv[2],"wb").write(b)' \
                 "$sub/build/INA219.AZ.orig" "$sub/build/INA219.AZ.bad" \
            && mcopy -o -i "$img" "$sub/build/INA219.AZ.bad" ::INA219.AZ \
            || { bad; echo "      could not tamper INA219.AZ on the disk"; return; }
    fi
    local kernel="$sub/target/riscv64imac-unknown-none-elf/release/kernel"
    par_ready
    drvaz_boot "$kernel" "$img" "$log" "" "$until"
    rm -f "$img"
    local why=""
    grep -aqiE "panic|\[FATAL\]" "$log" && why="kernel panic or fatal exception"
    case "$kind" in
        load)
            grep -aqF "[AZ] module verified for ring 0" "$log" || why="no '[AZ] module verified for ring 0'"
            grep -aqF "[AZ] ring-0 module text sealed RX" "$log" || why="the text was not sealed read-execute"
            grep -aqF "[INA219] ring-0 module loaded" "$log" || why="no '[INA219] ring-0 module loaded'"
            grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA" "$log" || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA'"
            grep -aqF "[INA219] ring-0 module loaded: slot 1" "$log" || why="the replace did not load into the other slot"
            grep -aqF "[INA219] ring-0 module unloaded" "$log" || why="no unload"
            [ "$(grep -acF "[INA219] ring-0 module loaded" "$log")" -ge 3 ] || why="the idle host did not load again"
            grep -aqF "ring-0 replace smoke done" "$log" || why="the smoke did not finish"
            ;;
        tamper)
            grep -aqF "[AZ] module verify REFUSED" "$log" || why="the kernel did not refuse the tampered module"
            grep -aqF "[AZ] ring-0 module text sealed RX" "$log" && why="text of a tampered module was sealed"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with a tampered module"
            ;;
    esac
    if [ -z "$why" ]; then ok; rm -f "$log"
    else
        bad; echo "      $why"
        grep -aE "\[AZ\]|\[INA219\]|\[DRV1\] ina219" "$log" | tr -d '\r' | sed -n '1,10p' | sed 's|^|        |'
        echo "      log kept: $log"
    fi
}

par "aarch64 INA219 placed in kernel" drvplace_row "aarch64 INA219 placed in kernel" arm "qemu,ring3-drv-smoke,ina219-kernel" ina-kernel
} # gate rows

# gate-slot: aarch64_ina219_wrong_value_canary 10
gate_rows_aarch64_ina219_wrong_value_canary() {
par "aarch64 INA219 wrong-value canary" drvplace_row "aarch64 INA219 wrong-value canary" arm "qemu,ring3-drv-smoke" ina-wrong
} # gate rows

# gate-slot: aarch64_buzzer_placed_in_kernel 10
gate_rows_aarch64_buzzer_placed_in_kernel() {
par "aarch64 buzzer placed in kernel" drvplace_row "aarch64 buzzer placed in kernel" arm "qemu,ring3-drv-smoke,buzzer-kernel" buzz-kernel
} # gate rows

# gate-slot: mm_quota_refused_row 10
gate_rows_mm_quota_refused_row() {
# ── Guard-page fault proof (aarch64 parity program, task 1) ─────────────────
#
# `aarch64_kernel_row` above proves the guard PTEs are gone (readback) — it
# does NOT prove a real access actually traps there instead of, say, reading
# stale data from a TLB entry `unmap()` forgot to flush. These two rows each
# rebuild the kernel with ONE opt-in feature (`kernel/Cargo.toml`) that makes
# `kernel_main` deliberately write to the guard it just installed and never
# return — the boot is expected to die in the SAME "[FATAL] aarch64 kernel
# page fault" path an accidental kernel-mode overflow/null-deref would hit
# (`entry::aarch64::handle_page_fault`); this is not new fault-handling
# policy, just a scripted trigger for the policy already there. The address
# is read back from THIS boot's own log twice — once from the probe's own
# announcement, once from the FATAL line — and compared, rather than pinned
# to a literal: the guard address depends on where `TASK_STACKS` lands in
# .bss, which can shift with unrelated code changes.
# ── mem quota: the KERNEL's own refusal counter, read as a number ──────────
#
# The existing `mem-quota-canary` row infers the refusal from abitest's own
# report (`map granted N of 256`, 0 < N < 256). This one reads `mm_quota_refusals()` —
# printed by the ipc-census dump as `mem quota refused=N` — and requires
# N >= 1. A counter stuck at its initial value still prints a line matching
# the text, so only the NUMBER distinguishes a wired quota from a dead one.
#
# It also builds `mem-quota-canary` + `ipc-census` in one boot, a combination
# the suite had never run. Relevant now because a change moved this exact
# arithmetic out of `scheduler.rs`'s inline fields into
# `crates/core/mm::budget::PageBudget` — the host tests cover the struct, this row
# covers the kernel that ships it.
#
# Hand-rolled, not `qemu_run`: that helper deletes its log on success and this
# row must read the log AFTER the marker to parse the count out of it.
#
# Helpers: `kbuild`, `make_disk`, `ok`, `bad`, `$QEMU`, `$KERNEL`,
# `$CI_LOG_DIR` — all defined near the top of this file.
mm_quota_refused_row() {
    if ! kbuild "qemu,mem-quota-canary,ipc-census"; then return; fi

    printf "  %-26s" "mem quota: refusals>0 (N)..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/mm-quota-refusals-numeric.log"
    rm -f "$log"

    make_disk $AZOS_OUT/build/disk-abitest.img
    job_disk $AZOS_OUT/build/disk-abitest.img

    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file="$JDISK",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    # Two positive waits, each anchored on its own cause, no count:
    #   1. the refusal must have actually happened (abitest's own report).
    #   2. AFTER that, a census dump must have printed the counter non-zero
    #      (the counter only counts up, so once non-zero it stays non-zero —
    #      this is not a race, it is "wait for the next dump to have fired").
    # Kept as two loops rather than one combined regex so a boot that never
    # reaches step 1 reports THAT, not a generic timeout.
    while [ "$i" -lt 360 ]; do
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            bad; echo "      kernel panic or fatal exception:"
            grep -aiE -m3 "panic|\[FATAL\]" "$log" | sed 's/^/      /'
            return
        fi
        if grep -aqE "map granted (0|256) of 256 pages" "$log" 2>/dev/null; then
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            bad; echo "      canary build did not bind as intended: map granted 0 or 256 of 256"
            return
        fi
        grep -aqE "map granted [1-9][0-9]* of 256 pages" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    while [ "$i" -lt 360 ]; do
        grep -aqE 'mem quota refused=[1-9]' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

    # Read the NUMBER back rather than matching a line: a counter stuck at
    # its initial value (0) still prints a line matching
    # "mem quota refused=[0-9]+", so a text match alone cannot tell a wired
    # quota from a dead one. Last occurrence via `sed -n '$p'`
    # (no `tail` — SHELL RULES), since the counter is monotonically
    # non-decreasing across the boot.
    local n
    n="$(grep -aoE 'mem quota refused=[0-9]+' "$log" 2>/dev/null | sed -n '$p' | grep -oE '[0-9]+$')"

    if [ -n "$n" ] && [ "$n" -ge 1 ] 2>/dev/null; then
        ok; rm -f "$log"
    else
        bad
        echo "      mm_quota_refusals() never read back non-zero (got: '${n:-<no line found>}')"
        echo "      a quota that never refuses is indistinguishable from one that is not wired"
        echo "      full log kept: $log"
    fi
}
par "mem quota: refusals>0 (N)" mm_quota_refused_row
} # gate rows

# gate-slot: console_tx_row 10
gate_rows_console_tx_row() {
# ── Console: no writer waits for the UART with interrupts masked ──
#
# Kernel and ring-3 output goes into a TX ring under the UART lock, and the
# UART's own TX interrupt moves it to the FIFO (`uart.rs`, "TX ring"). The
# `[SPLICE] DONE` line of the same smoke as above reports, over every UART
# lock hold of the window (interrupts masked on that hart for exactly the
# hold): `max_masked_wire_bytes`, the most bytes one hold pushed through the
# BLOCKING FIFO writer (spins on THRE/TXFE: on a real board ≈ 1.4 ms per
# 16 B past the first FIFO load at 115200 baud), and `max_masked_fill_bytes`,
# the most one hold moved with the NON-blocking fill (only into free FIFO
# slots; under QEMU, which transmits instantly, bounded by TX_IRQ_BUDGET and
# TX_KICK_BUDGET, one 16-byte FIFO each).
# The row wants tx_async=1, no blocking byte in any hold, the fill bound, and
# the splice count clean. The canary row builds `console-tx-sync` (the old
# synchronous path) and wants the blocking bytes back above one FIFO load.
# Measured: base e8d673e max_masked_wire_bytes 86..128 on both
# ISAs; TX ring 0; console-tx-sync 86+.
console_tx_row() { # <label> <isa: rv|arm> <smp> <async|sync>
    local label="$1" isa="$2" smp="$3" mode="$4"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    local kcopy="$log.kernel" feats="qemu,console-splice-smoke"
    [ "$mode" = "sync" ] && feats="$feats,console-tx-sync"
    if [ "$isa" = "rv" ]; then
        if ! kbuild "$feats"; then
            bad; echo "      riscv64 kernel ($feats) did not build"; return
        fi
        cp "$KERNEL" "$kcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp "$smp" \
            >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then
            bad; echo "      aarch64 kernel ($feats) did not build"; return
        fi
        cp "$A64_IMG" "$kcopy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp "$smp" -nographic \
            -kernel "$kcopy" >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[SPLICE] DONE" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy"
    local done_line
    done_line="$(grep -a '\[SPLICE\] DONE ' "$log" | tr -d '\r' | sed -n 1p)"
    tx_field() { printf '%s' "$done_line" | sed -n "s/.* $1=\([0-9]*\).*/\1/p"; }
    local tx_async wire fill
    tx_async="$(tx_field tx_async)"; wire="$(tx_field max_masked_wire_bytes)"
    fill="$(tx_field max_masked_fill_bytes)"
    if [ -z "$tx_async" ] || [ -z "$wire" ] || [ -z "$fill" ]; then
        bad; echo "      no complete '[SPLICE] DONE' line with the TX fields — log kept: $log"; return
    fi
    if [ "$mode" = "async" ]; then
        local verdict
        if ! verdict="$(bash tools/gate/console_splice_count.sh "$log")"; then
            bad; echo "      $verdict"; echo "      log kept: $log"; return
        fi
        if [ "$tx_async" = "1" ] && [ "$wire" -eq 0 ] && [ "$fill" -le 16 ]; then
            ok; echo "      tx_async=1 max_masked_wire_bytes=0 max_masked_fill_bytes=$fill"; rm -f "$log"; return 0
        fi
        bad; echo "      want tx_async=1 max_masked_wire_bytes=0 fill<=16, got tx_async=$tx_async wire=$wire fill=$fill"
    else
        if [ "$tx_async" = "0" ] && [ "$wire" -gt 16 ]; then
            ok; echo "      canary: tx_async=0 max_masked_wire_bytes=$wire (> one 16-byte FIFO load)"; rm -f "$log"; return 0
        fi
        bad; echo "      canary did not regress: tx_async=$tx_async max_masked_wire_bytes=$wire"
    fi
    echo "      log kept: $log"
}
par "console: tx ring, no wait" console_tx_row "console: tx ring, no wait"     rv  2 async
par "aarch64 console: tx ring" console_tx_row "aarch64 console: tx ring"      arm 2 async
} # gate rows

# gate-slot: aarch64_guard_fault_row 20
gate_rows_kstack_overflow_row() {
# A real overflow (feature `kstack-overflow-probe`): a task recurses into the
# guard below its stack; the trap must report it from a stack of its own
# ("kernel stack overflow") instead of faulting again forever. x86_64's row,
# #DF on its IST stack, is with the x86_64 rows. Every ISA prints the same line first
# (`entry::say_stack_overflow`): the task that ran out and its stack slot.
KSTACK_OVERFLOW_LINE="kernel stack overflow: task [1-9][0-9]* 'kstack-probe', stack slot [0-9]+, pc 0x[0-9a-f]+, sp 0x[0-9a-f]+"
kstack_overflow_row() { # kstack_overflow_row <label> <rv|arm> <ERE of the report>
    local label="$1" isa="$2" want="$3"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}-kernel.img"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    case "$isa" in
        rv)  kbuild "qemu,kstack-overflow-probe" || { bad; echo "      riscv64 kernel did not build"; return; }
             cp "$KERNEL" "$img" ;;
        arm) a64_kbuild "kstack-overflow-probe" || { bad; echo "      aarch64 kernel did not build"; return; }
             cp "$A64_IMG" "$img" ;;
    esac
    par_ready
    qemu_wait
    case "$isa" in
        rv)  "$QEMU_RV" -machine virt -nographic -bios default -kernel "$img" -smp 2 -global virtio-mmio.force-legacy=false -device virtio-rng-device >"$log" 2>&1 & ;;
        arm) "$QEMU_A64" -M virt,gic-version=3 -cpu max -smp 2 -nographic -kernel "$img" >"$log" 2>&1 & ;;
    esac
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aqE "$want" "$log" 2>/dev/null && break
        grep -aqF "PROBE FAILED" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if ! grep -aqF "[KSTACK] PROBE: recursing" "$log" 2>/dev/null; then
        bad; echo "      the probe task never ran"; echo "      log kept: $log"; return
    fi
    if ! grep -aqE "$want" "$log" 2>/dev/null; then
        bad; echo "      no overflow report ($want) after the probe ran"; echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$img"
}
par_row kstack_overflow_row "riscv64 kstack: overflow is reported" rv "$KSTACK_OVERFLOW_LINE"
par_row kstack_overflow_row "aarch64 kstack: overflow is reported" arm "$KSTACK_OVERFLOW_LINE"
} # gate rows

# gate-slot: host_cfg_row 540
gate_rows_io_ring_accept_cqe_carries_no_handle_canary() {
host_job mutant_row "io_ring: parked refusal unsaid canary" ring-parked-refusal-unsaid
host_job mutant_row "io_ring: parked accept outlives a revoke canary" ring-accept-revoke-unseen
host_job mutant_row "io_ring: parked connect outlives a revoke canary" ring-connect-revoke-unseen
host_job host_canary_row "io_ring: accept CQE carries no handle canary" ipc-tests accept-cqe-no-handle-canary an_accept_completes_with_the_handle_it_minted
# An entry names only the flag bits and the fields its opcode reads.
host_job host_canary_row "io_ring: unknown SQE flag canary" ipc-tests ioring-sqe-flags-unchecked-canary an_entry_with_an_unknown_flag_bit_is_refused_unread
host_job host_canary_row "io_ring: unread SQE field canary" ipc-tests ioring-sqe-params-unchecked-canary an_entry_with_a_field_its_opcode_does_not_read_is_refused
host_job host_canary_row "io_ring: SQE param3 unchecked canary" ipc-tests ioring-sqe-params-unchecked-canary param3_is_refused_unread
host_job host_canary_row "io_ring: admission skipped canary" ipc-tests ioring-admit-skipped-canary one_admission_per_opcode
# A real-time ring owner's block entries are refused and recorded at the submit, never queued or handed to the fair worker.
host_job host_canary_row "io_ring: rt block gate skipped canary" ipc-tests ioring-block-gate-skipped-canary rt_owner_block_entries_refused
# The bytes of an entry are ring 3's to rewrite while the pass runs: each is read once, by whole words, and a head past the tail makes no room.
host_job host_canary_row "io_ring: window read twice canary" ipc-tests ioring-window-double-copy-canary entry_bytes_load_once
host_job mutant_row "io_ring: torn window word canary" ring-window-byte-loads
host_job mutant_row "io_ring: signed CQ occupancy canary" ring-cq-head-signed
# The ring worker and the SQ poller follow the urgency of the ring's owner.
host_job host_canary_row "io_ring: sweep by slot canary" ipc-tests ioring-sweep-by-index-canary urgent_ring_served_first
host_job host_canary_row "io_ring: worker lent nothing canary" ipc-tests ioring-worker-unlent-canary worker_lent_owner_urgency
host_job mutant_row "io_ring: block deadline dropped canary" ring-block-deadline-dropped
host_job mutant_row "io_ring: mask unasked canary" ring-mask-unasked
host_job mutant_row "io_ring: mask bit wraps canary" ring-mask-wraps
host_job mutant_row "io_ring: mask widens canary" ring-mask-widens
host_job mutant_row "io_ring: any holder restricts canary" ring-restrict-any-holder
host_job mutant_row "io_ring: poller past the restriction canary" ring-restrict-poller-exempt
host_job mutant_row "io_ring: worker past the restriction canary" ring-restrict-worker-exempt
host_job mutant_row "io_ring: masked entry handed off canary" ring-masked-handed-off
host_job mutant_row "io_ring: restricted mid pass canary" ring-restrict-mid-pass
host_job mutant_row "io_ring: restricted over a parked entry canary" ring-restrict-over-parked
host_job mutant_row "io_ring: listed handle by its word canary" ring-list-by-word
host_job mutant_row "io_ring: list replaced canary" ring-list-replaced
host_job mutant_row "io_ring: list unenforced canary" ring-list-unenforced
host_job mutant_row "io_ring: empty slot served canary" ring-empty-slot-served
host_job mutant_row "io_ring: block slot of any interface canary" ring-block-slot-any-key
host_job mutant_row "io_ring: restriction outlives its ring canary" ring-restriction-outlives
host_job mutant_row "io_ring: child end unheard canary" ring-child-end-unheard
host_job mutant_row "io_ring: child of any parent canary" ring-child-any-parent
host_job mutant_row "io_ring: child ends while parking canary" ring-child-no-second-look
host_job mutant_row "io_ring: child waiter outlives its ring canary" ring-child-waiter-outlives
host_job mutant_row "io_ring: child wait of any class canary" ring-child-any-class
host_job mutant_row "io_ring: close refuses pass canary" ring-close-refuses-pass
host_job mutant_row "io_ring: close skips unmap hold canary" ring-close-skips-unmap-hold
host_job mutant_row "io_ring: closing ring escapes quota canary" ring-close-escapes-quota
host_job mutant_row "io_ring: exec forgets closing ring canary" ring-close-forgets-charge
host_job mutant_row "io_ring: exit skips closing ring canary" ring-close-skips-exit-charge
host_job mutant_row "io_ring: spawn omits poller canary" spawn-omits-poller-permit
host_job mutant_row "io_ring: server omits buffers canary" server-omits-registered-buffers
host_job mutant_row "io_ring: submit lost to a pass canary" ring-submit-lost-to-a-pass
host_job mutant_row "io_ring: owed pass unkicked canary" ring-owed-pass-unkicked
host_job mutant_row "io_ring: pass owed with no worker canary" ring-owed-without-worker
host_job mutant_row "io_ring: paid debt kept canary" ring-paid-debt-kept
host_job mutant_row "io_ring: debt shortened canary" ring-debt-shortened
host_job mutant_row "io_ring: overtaken debt kept canary" ring-overtaken-debt-kept
host_job mutant_row "io_ring: debt behind the head runs all canary" ring-debt-behind-runs-all
host_job mutant_row "io_ring: debt compared unwrapped canary" ring-debt-compared-unwrapped
host_job mutant_row "io_ring: far tail unbounded canary" ring-far-tail-unbounded
host_job mutant_row "io_ring: full queue owed canary" ring-full-queue-owed
host_job mutant_row "io_ring: paid debt lent canary" ring-worker-keeps-lends
host_job mutant_row "io_ring: lend made at the end ended canary" ring-late-lend-ended
host_job mutant_row "io_ring: lend made in the pass ended canary" ring-pass-ends-late-lend
host_job mutant_row "io_ring: lent worker left asleep canary" ring-lent-worker-asleep
host_job mutant_row "io_ring: paid debt ended by its release canary" ring-lend-ended-by-release
host_job mutant_row "io_ring: list over a registered buffer canary" ring-list-over-buffer
host_job mutant_row "io_ring: poller sleeps over a child wait canary" ring-child-poller-sleeps
host_job mutant_row "io_ring: child end unlent canary" ring-child-unlent
host_job mutant_row "io_ring: child waiter uncounted canary" ring-child-uncounted
host_job mutant_row "io_ring: child waiter count leaks canary" ring-child-count-leaks
host_job mutant_row "io_ring: list takes a null handle canary" ring-list-takes-null
host_job mutant_row "io_ring: library queues the word canary" ring-lib-word-for-place
# Block entries in a registered buffer: SQE_F_FIXED gives `reg` to the slot.
host_job opt_host_row "io_ring: block entries in registered buffers" ipc-tests CONFIG_IORING_REGBUFS=y+CONFIG_IORING_ASYNC=y fixed_block_tests::
host_job mutant_row "io_ring: fixed block bounded by data canary" ring-fixed-block-data-only
host_job mutant_row "io_ring: fixed block pin unchecked canary" ring-fixed-block-pin-unchecked
host_job mutant_row "io_ring: fixed block never orphaned canary" ring-fixed-block-never-orphaned
host_job mutant_row "io_ring: fixed block write relooked canary" ring-fixed-block-write-relooked
host_job mutant_row "io_ring: fixed block read not sink canary" ring-fixed-block-read-not-sink
host_job mutant_row "io_ring: fixed block sector wide canary" abi-fixed-block-sector-wide
host_job mutant_row "io_ring: library cuts fixed sector canary" ring-lib-fixed-block-sector-cut
host_job mutant_row "io_ring: library fixed sector unbounded canary" ring-lib-fixed-block-sector-unbounded
# The SQ poller and the registered buffers are off by default: their tests run with both on, and one checks that off is off.
host_job opt_host_row "io_ring: poller and buffers on" ipc-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y io_ring::
host_job opt_canary_row "io_ring: retired poller leaves entry canary" ipc-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y \
    ioring-retire-leaves-entry-canary retired_poller_leaves_nothing
# The same tests with the ring's own assertions compiled in: a release build has none.
host_job opt_host_row "io_ring: debug assertions on" ipc-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y io_ring:: \
    --config=profile.release.debug-assertions=true
host_job host_canary_row "io_ring: options ignored canary" ipc-tests ioring-options-ignored-canary opcodes_off_are_unknown
# A ring of the size it was asked for: twice the completions, room kept for what is parked, every page charged and mapped.
host_job mutant_row "io_ring: CQ no larger than SQ canary" ring-cq-as-sq
host_job mutant_row "io_ring: parked slot given away canary" ring-parked-slots-unkept
host_job mutant_row "io_ring: one page charged canary" ring-pages-charged-once
host_job mutant_row "io_ring: odd size served canary" ring-odd-size-served
host_job mutant_row "io_ring: one page mapped canary" ring-one-page-mapped
host_job host_canary_row "io_ring: vacate keeps handoff canary" ipc-tests ioring-vacate-keeps-handoff-canary reused_ring_has_no_handoff
host_job host_canary_row "io_ring: vacate keeps flush canary" ipc-tests ioring-vacate-keeps-handoff-canary reused_ring_has_no_flush
} # gate rows

# gate-slot: host_cfg_row 810
gate_rows_memobj_write_hold_first_frame_canary() {
host_job host_canary_row "memobj: write hold first frame canary" ipc-tests memobj-write-first-frame-canary a_write_hold_addresses_scattered_frames_and_outlives_its_owner
} # gate rows

# gate-slot: pid_max_dt_row 120
gate_rows_port_call_link_canary() {
# The port sources of the server runtime (crates/core/ipc/src/{ep_queue,port,endpoint}.rs,
# crates/core/syscall/src/ipc_handlers.rs, userspace/lib/srv): each canary puts one hole
# back and the named test, alone, must go red.
host_job host_canary_row "port: call link canary" ipc-fast-tests port-calls-canary a_call_on_an_empty_queue_hands_back_its_call_link
host_job host_canary_row "port: call link drop canary" ipc-fast-tests call-link-drop-canary a_successor_binds_its_calls_before_the_rebind_and_keeps_them
host_job host_canary_row "ipc: accepted calls kept across an exec canary" ipc-fast-tests exec-accepted-kept-canary exec_answers_accepted_calls
host_job mutant_row "ipc: exec keeps a withdrawn call's ceiling canary" exec-retained-ceiling-kept
host_job host_canary_row "ipc: principal lost by a thread's exec canary" ipc-tests exec-principal-lost-canary principal_survives_thread_exec
host_job mutant_row "ipc: reply word as the status canary" ipc-reply-word-as-status
host_job mutant_row "descriptor: later field dropped canary" msg-later-field-dropped
host_job mutant_row "ipc: accept names no endpoint canary" accept-endpoint-unnamed
host_job mutant_row "ipc: endpoint word to a caller canary" query-endpoint-to-callers
host_job mutant_row "errors: contained reads as again canary" contained-reads-as-again
# A reply delegate to a thread that exited completes the call PeerDied.
host_job host_canary_row "ipc: delegate to a dead thread canary" ipc-fast-tests ipc-delegate-dead-canary \
    a_delegate_to_a_thread_that_is_gone_completes_the_call_peer_died
host_job host_canary_row "ipc: delegate to an exiting thread canary" ipc-fast-tests ipc-delegate-dead-canary \
    a_delegate_to_an_exiting_but_still_indexed_thread_completes_the_call
host_job host_canary_row "port: lost page canary" ipc-tests port-object-silent-canary lost_page_told_to_watchers
host_job mutant_row "port: source count untold canary" port-source-count-untold
host_job host_canary_row "port: doorbell canary" ipc-tests port-doorbell-canary a_doorbell_reaches_the_ports_bound_to_its_word
host_job host_canary_row "port: doorbell leak canary" ipc-tests port-bell-leak-canary a_freed_doorbell_leaves_the_filter_with_nothing_to_look_up
host_job host_canary_row "port: shared doorbells canary" ipc-tests port-bells-shared-canary a_full_port_does_not_take_another_tasks_doorbell
host_job host_canary_row "port: one lock per port canary" ipc-tests port-global-lock-canary ports_share_no_lock
host_job host_canary_row "port: slot alignment canary" ipc-tests port-slot-unaligned-canary slots_own_their_cache_lines
host_job host_canary_row "port: scan hints canary" ipc-tests port-hints-stale-canary scan_hints_name_the_port
host_job host_canary_row "port: bound post queue canary" ipc-tests port-bound-post-fifo-canary reserved_post_survives_full_queue
host_job host_canary_row "irq: bound post queue canary" ipc-tests port-bound-post-fifo-canary full_queue_keeps_irq
host_job host_canary_row "port: ready scan canary" ipc-tests port-ready-scan-canary take_visits_one_entry
host_job host_canary_row "port: timer drift canary" ipc-tests port-timer-drift-canary periodic_timer_keeps_its_grid
host_job host_canary_row "io_ring: periodic timer canary" ipc-tests ioring-timer-once-canary periodic_ring_timer_counts_periods
host_job host_canary_row "io_ring: timer step canary" ipc-tests ioring-timer-gen-canary ring_timer_cancels_on_step
host_job host_canary_row "port: timer cancel canary" ipc-tests port-timer-cancel-skip-canary step_cancels_real_timer
host_job host_canary_row "port: lend forever canary" ipc-tests port-lend-forever-canary lend_ends_at_next_wait
host_job host_canary_row "port: lend unbounded canary" ipc-tests port-lend-unbounded-canary lend_ends_by_time_bound
host_job host_canary_row "port: lend ring worker canary" ipc-tests port-lend-ring-worker-canary signal_lends_the_handed_urgency
host_job host_canary_row "port: lend queue shared canary" ipc-tests port-lend-queue-shared-canary notice_urgency_is_its_own
} # gate rows

# gate-slot: pid_max_dt_row 210
gate_rows_call_task_a_timed_out_wait_loses_an_answer_that_published_first_canary() {
host_job host_canary_row "call task: a timed-out wait loses an answer that published first canary" ipc-fast-tests call-abandon-answered-canary a_first_answer_beats_timeout
host_job host_canary_row "call task: a withdrawn call a server holds keeps its record canary" ipc-fast-tests call-abandon-keeps-served-canary a_late_reply_is_dropped
host_job host_canary_row "call task: a withdrawn call leaves its server no ceiling canary" ipc-fast-tests ipc-withdraw-drops-ceiling-canary withdrawn_call_keeps_ceiling
host_job host_canary_row "call task: a caller that exits leaves its server no ceiling canary" ipc-fast-tests ipc-withdraw-drops-ceiling-canary caller_exit_keeps_ceiling
host_job host_canary_row "call task: a server keeps one withdrawn ceiling canary" ipc-fast-tests ipc-retain-single-canary two_withdrawn_calls_both_kept
host_job host_canary_row "call task: a refused reply keeps the ceiling canary" ipc-fast-tests ipc-refused-reply-keeps-canary refused_reply_ends_ceiling
host_job host_canary_row "call task: an exited server keeps a ceiling canary" ipc-fast-tests ipc-retain-after-exit-canary exited_server_keeps_nothing
} # gate rows

# gate-slot: pid_max_dt_row 370
gate_rows_endpoint_find_then_create_canary() {
host_job mutant_row "endpoint: a thread brings its own quota canary" endpoint-quota-per-thread
host_job mutant_row "endpoint: create refuses a returning slot canary" endpoint-create-no-grace-wait
host_job mutant_row "ipc: undeclared capability taken canary" accept-undeclared-caps-taken
host_job mutant_row "srv: accept declares nothing canary" srv-accept-declares-none
host_job mutant_row "port: event source cut to 32 bits canary" port-source-narrow
host_job mutant_row "port: call notice with half a handle canary" call-notice-half-handle
host_job mutant_row "ipc: reply capabilities of another call canary" reply-caps-of-another-call
host_job host_canary_row "endpoint: rollback after a wrap canary" ipc-tests create-rollback-epochless-canary \
    grant_rollback_spares_wrapped_endpoint
host_job host_canary_row "port: rollback after a wrap canary" ipc-tests create-rollback-epochless-canary \
    grant_rollback_spares_wrapped_port
host_job host_canary_row "endpoint: device generation after the grant canary" ipc-tests endpoint-device-gen-after-grant-canary \
    device_bump_leaves_grant_stale
host_job mutant_row "thread pointer: past the user half canary" thread-pointer-unchecked
host_job mutant_row "thread pointer: op served on every ISA canary" thread-pointer-any-isa
host_job mutant_row "expired record: message keeps the user word canary" late-message-user-word
host_job mutant_row "expired record: invoke handle unmarked canary" late-invoke-unmarked
host_job mutant_row "mmio: mapped device not claimed canary" mmio-map-unclaimed
host_job host_canary_row "io_ring: vacated slot keeps its worker flags canary" ipc-tests ioring-vacate-keeps-handoff-canary \
    vacated_ring_clears_worker_flag
host_job host_canary_row "port: dropped events untold canary" ipc-tests port-overflow-silent-canary \
    reader_told_of_dropped_events
host_job host_canary_row "endpoint find then create canary" ipc-tests endpoint-find-then-create-canary racing_grants_make_one_endpoint
host_job host_canary_row "port: rollback epochless canary" ipc-tests create-rollback-epochless-canary grant_rollback_spares_wrapped_port
host_job host_canary_row "endpoint: rollback epochless canary" ipc-tests create-rollback-epochless-canary grant_rollback_spares_wrapped_endpoint
host_job host_canary_row "io_ring: rollback epochless canary" ipc-tests create-rollback-epochless-canary grant_rollback_spares_wrapped_ring
host_job host_canary_row "io_ring: create rollback epochless canary" ipc-tests create-rollback-epochless-canary create_rollback_spares_wrapped_ring
host_job host_canary_row "endpoint: device generation after grant canary" ipc-tests endpoint-device-gen-after-grant-canary device_bump_leaves_grant_stale
host_job host_canary_row "endpoint: named grant unguarded canary" ipc-tests named-grant-unguarded-canary named_grant_across_wrap_refused
host_job host_canary_row "endpoint: serves rollback epochless canary" ipc-tests serves-rollback-epochless-canary server_rollback_spares_wrapped_endpoint
host_job host_canary_row "inspect: admin check apart canary" ipc-tests inspect-admin-check-apart-canary admin_grant_after_drop_refused
host_job host_canary_row "cap seed: refusal for want of room canary" topology-tests seed-room-ignored-canary room_refusal_differs_from_decline
host_job host_canary_row "cap seed: row walk without room canary" topology-tests seed-room-ignored-canary full_table_row_is_listed
host_job host_canary_row "cap seed: absent part refused canary" topology-tests seed-absent-refused-canary absent_part_is_no_refusal
host_job host_canary_row "cap seed: class mask dropped canary" topology-tests seed-class-mask-dropped-canary seed_mints_the_named_classes
} # gate rows

# gate-slot: opt_s_canary_row 460
gate_rows_io_ring_unknown_opcode_invalid_canary() {
host_job host_canary_row "io_ring: unknown opcode invalid canary" ipc-tests ioring-unknown-op-invalid-canary an_unimplemented_opcode_refuses_instead_of_reporting_success
host_job host_canary_row "io_ring: reserved opcode canary" ipc-tests ring-reserved-op-honoured-canary a_reserved_opcode_completes_invalid
} # gate rows

# gate-slot: usb_limits_row 60
gate_rows_ipc_ceiling_stale_canary() {
host_job host_canary_row "ipc: ceiling stale canary" ipc-fast-tests ipc-ceiling-stale-canary \
    a_ceiling_is_the_ceiling_of_its_call_only
host_job host_canary_row "ipc: hold count canary" ipc-fast-tests ipc-hold-count-canary \
    two_live_deadline_warrants_bind_the_server_to_the_earliest_ceiling
host_job host_canary_row "ipc: held store canary" ipc-fast-tests ipc-held-store-canary \
    held_survives_a_stale_rescan
host_job host_canary_row "ipc: hold recount canary" ipc-fast-tests ipc-hold-recount-canary \
    moved_hold_outlives_late_unhold
host_job host_canary_row "ipc: hold owed canary" ipc-fast-tests ipc-hold-owed-canary \
    rescan_before_unhold_keeps_hold
host_job host_canary_row "ipc: hold gen canary" ipc-fast-tests ipc-hold-gen-canary \
    reused_record_survives_a_rescan
} # gate rows

# gate-slot: usb_limits_row 80
gate_rows_ipc_answer_flag_canary() {
host_job host_canary_row "ipc: answer flag canary" ipc-fast-tests ipc-flag-drop-canary \
    a_flag_on_the_answer_reaches_the_caller_and_not_the_next_request
} # gate rows

# gate-slot: usb_limits_row 100
gate_rows_ring_batch_deadline_canary() {
# The ring's deadline word and the gate's view of the chain's deadline
# (crates/core/ipc/src/io_ring.rs `IoRing::deadline`, `azos_abi::ipc_msg::
# effect_deadline_ns`): `ring-deadline-canary` makes the pass read no deadline, so
# no entry is refused and the linked chain runs to its end; `chain-deadline-canary`
# makes an effect ignore the call's deadline, so the gate does not refuse it.
host_job host_canary_row "ring: batch deadline canary" ipc-tests ring-deadline-canary \
    a_header_deadline_refuses_the_entries_that_find_it_expired_with_a_receipt
host_job host_canary_row "ring: batch link canary" ipc-tests ring-deadline-canary \
    a_linked_batch_stops_at_the_first_entry_that_finds_the_deadline_expired
host_job host_canary_row "ring: block deadline canary" ipc-tests ring-deadline-canary \
    a_block_entry_past_the_pass_deadline_never_starts
} # gate rows

# gate-slot: usb_limits_row 130
gate_rows_memobj_no_kernel_map_canary() {
# D4/L6 (MemObj): each canary puts one hole of the MemObj operations back and
# requires exactly its test to fail. The tests are in crates/core/mm/src/memobj.rs
# (ipc-tests) and carry the property in their doc. memobj-no-kernel-map-canary:
# the kernel reads a NO_KERNEL_MAP object. memobj-cow-no-break-canary: a clone's
# write reaches its source. memobj-protect-max-canary: a mapping is made writable
# past the rights of its map. memobj-move-keeps-map-canary: MOVE leaves the
# sender's mapping. memobj-charge-stays-canary: MOVE leaves the charge with the
# sender. memobj-share-no-narrow-canary: a READ share maps writable.
host_job host_canary_row "memobj: no-kernel-map canary" ipc-tests memobj-no-kernel-map-canary \
    no_kernel_map_hides_the_object_from_the_kernels_own_reads
# A kernel view (`klog.sec` over the record region's last pages) is made only
# of a kernel object, whose frames nobody releases.
host_job host_canary_row "memobj: kernel view owner canary" ipc-tests memobj-kernel-view-any-owner-canary \
    a_kernel_view_is_some_of_a_kernel_objects_frames
host_job host_canary_row "memobj: cow break canary" ipc-tests memobj-cow-no-break-canary \
    a_clone_shares_frames_until_it_is_written
host_job host_canary_row "memobj: protect past the map canary" ipc-tests memobj-protect-max-canary \
    protect_never_goes_past_what_the_map_was_allowed
host_job host_canary_row "memobj: short downgrade canary" ipc-tests protect-short-count-canary short_downgrade_keeps_record
host_job host_canary_row "memobj: opaque swap admission canary" ipc-tests swap-opaque-canary opaque_swap_admission_fails
host_job host_canary_row "memobj: opaque swap take canary" ipc-tests swap-opaque-canary opaque_frames_stay_resident
host_job host_canary_row "memobj: MOVE keeps the mapping canary" ipc-tests memobj-move-keeps-map-canary \
    a_move_drops_the_senders_mapping_and_the_charge_follows_the_holder
host_job host_canary_row "memobj: MOVE keeps the charge canary" ipc-tests memobj-charge-stays-canary \
    a_move_drops_the_senders_mapping_and_the_charge_follows_the_holder
host_job host_canary_row "memobj: refused MOVE ignored canary" ipc-tests memobj-move-refusal-ignored-canary \
    a_refused_move_goes_nowhere
host_job host_canary_row "memobj: MOVE past a quota reads as a full table canary" ipc-tests memobj-refusals-alike-canary \
    a_refused_move_goes_nowhere
host_job host_canary_row "memobj: SHARE without narrowing canary" ipc-tests memobj-share-no-narrow-canary \
    a_share_is_attenuated_and_charges_nobody_twice
host_job host_canary_row "memobj: refcount wrap canary" ipc-tests memobj-refcount-wrap-canary \
    a_sum_past_u32_max_frees_nothing
# Holders are Domains: two threads of one Domain are one row, a MOVE's receiver
# and the object quota are the Domain's. memobj-holder-per-thread-canary keys
# them by the thread again.
host_job host_canary_row "memobj: holder per thread canary" ipc-tests memobj-holder-per-thread-canary \
    two_threads_of_one_domain_hold_one_row
host_job host_canary_row "memobj: MOVE to a thread canary" ipc-tests memobj-holder-per-thread-canary \
    the_move_receiver_is_the_domain
host_job host_canary_row "memobj: thread quota canary" ipc-tests memobj-holder-per-thread-canary \
    the_object_quota_is_the_domains
host_job host_canary_row "memobj: dead TID fallback canary" ipc-tests memobj-holder-tid-fallback-canary \
    a_tid_that_names_no_task_books_nothing
# A Domain over two address spaces (a live-update swap): each mapping record is
# its own space's, and the exit that ends a space takes its records.
host_job host_canary_row "memobj: record by Domain canary" ipc-tests memobj-mapping-by-domain-canary \
    one_process_of_a_domain_never_takes_another_spaces_record
host_job host_canary_row "memobj: exec by Domain canary" ipc-tests memobj-mapping-by-domain-canary \
    an_exec_forgets_the_records_of_the_space_it_leaves_and_no_other
host_job host_canary_row "memobj: space kept at exit canary" ipc-tests memobj-space-kept-at-exit-canary \
    a_members_exit_takes_its_spaces_records_and_the_successor_maps
host_job host_canary_row "memobj: last release no unmap canary" ipc-tests memobj-last-release-no-unmap-canary \
    the_last_member_unmaps_a_live_members_mapping_before_the_frames_go
host_job host_canary_row "memobj: pin not asked canary" ipc-tests memobj-pin-not-asked-canary \
    a_pin_is_the_domains_and_outlives_the_thread_that_took_the_reference
host_job host_canary_row "memobj: swap rekey skipped canary" ipc-tests memobj-rekey-skipped-canary \
    swap_rekeys_successor_objects
# DRIVER_SWAP (the live update and the console's `swap`) is off by default, as
# the suites' default features are: these rows build it on, and the console's
# answer is checked both ways (unbuilt-swap-flipped-canary turns each red).
host_job host_feature_row "driver swap: rekey (on)" ipc-tests driver-swap \
    swap_rekeys_successor_objects
host_job host_feature_row "driver swap: rekey meta charge (on)" ipc-tests driver-swap \
    rekey_gives_back_meta_charge
host_job host_feature_row "driver swap: resident page bill" ipc-tests driver-swap swap_pages_billed_once
host_job host_feature_row "driver swap: reserve refusal" ipc-tests driver-swap rekey_reserve_refuses_cleanly
host_job host_feature_row "driver swap: metadata settlement" ipc-tests driver-swap rekey_settles_meta
# The Domain a successor leaves by its join ends as an exit ends it, told once, after the rows moved.
host_job host_feature_row "driver swap: left Domain told" ipc-tests driver-swap adoption_tells_left_domain
host_job mutant_row "driver swap: left Domain untold canary" adoption-ends-untold
host_job host_feature_row "driver swap: unused metadata" ipc-tests driver-swap rekey_returns_unused_meta
host_job host_feature_row "driver swap: late metadata refusal" ipc-tests driver-swap late_rekey_refusal_preserves_objects
host_job host_feature_row "driver swap: bounded top-ups" ipc-tests driver-swap rekey_topups_are_bounded
host_job host_feature_row "driver swap: late shared object" ipc-tests driver-swap late_shared_object_refuses_swap
host_job host_feature_row "driver swap: adoption refusal" ipc-tests driver-swap adoption_refusal_releases_meta
host_job host_feature_row "driver swap: shared source refused" ipc-tests driver-swap shared_source_adoption_refused
# The server that leaves gives its address space's part of the ledgers back; the Domain lives on.
host_job host_feature_row "driver swap: bill after 100 swaps" ipc-tests driver-swap hundred_swaps_keep_used
host_job host_feature_row "driver swap: bill after a failure" ipc-tests driver-swap failed_swap_keeps_used
host_job host_feature_row "driver swap: bill of a killed pair" ipc-tests driver-swap killed_pair_gives_bill_once
host_job host_feature_row "driver swap: late charges carried" ipc-tests driver-swap move_carries_late_charges
host_job host_feature_row "driver swap: charge after the move" ipc-tests driver-swap late_charge_never_overpays
host_job host_feature_row "driver swap: exec beside a peer" ipc-tests driver-swap exec_keeps_peer_pages
host_job host_feature_row "driver swap: left slot waits" ipc-tests driver-swap left_slot_waits_for_pages
host_job host_feature_row "driver swap: ring made while joining" ipc-tests driver-swap joining_ring_pays_there
host_job host_feature_row "driver swap: refused teardown stays charged" ipc-tests driver-swap refused_teardown_keeps_bill
host_job host_feature_row "driver swap: exiting successor stays" ipc-tests driver-swap exiting_successor_stays
host_job host_feature_row "driver swap: left Domain is closed" ipc-tests driver-swap left_domain_takes_nobody
host_job host_feature_row "driver swap: exit during the move" ipc-tests driver-swap exit_waits_for_move
host_job mutant_row "driver swap: exit keeps bill mutant" bill-frames-kept
host_job host_feature_row "driver swap: handles after 100 swaps" ipc-tests driver-swap hundred_swaps_keep_handles
host_job host_feature_row "driver swap: a name both have" ipc-tests driver-swap shared_name_ends_last
host_job host_feature_row "driver swap: handles after a failure" ipc-tests driver-swap failed_swap_keeps_old_handles
host_job host_feature_row "driver swap: served endpoint stays" ipc-tests driver-swap served_endpoint_stays
host_job host_feature_row "driver swap: one handle, two objects" ipc-tests driver-swap other_object_is_not_shared
host_job host_feature_row "driver swap: a handle found late" ipc-tests driver-swap found_handle_outlives_old
host_job host_feature_row "driver swap: close asks under the lock" ipc-tests driver-swap close_asks_under_the_lock
host_job host_feature_row "driver swap: a lost find" ipc-tests driver-swap lost_find_looks_again
host_job host_feature_row "driver swap: unreached endpoint ends" ipc-tests driver-swap unreached_endpoint_ends
host_job host_feature_row "driver swap: exit asks for unreached" ipc-tests driver-swap exit_asks_for_unreached
host_job host_canary_row "memobj: rekey meta charge skipped canary" ipc-tests memobj-rekey-skipped-canary \
    rekey_gives_back_meta_charge
} # gate rows

# gate-slot: usb_limits_row 160
gate_rows_memobj_release_at_thread_exit_canary() {
# The exit hook runs for every thread; a Domain's references and charge go with
# its last member. memobj-release-at-thread-exit-canary: every exit releases them.
host_job host_canary_row "memobj: release at thread exit canary" ipc-tests memobj-release-at-thread-exit-canary \
    a_threads_exit_keeps_the_domains_reference
host_job host_canary_row "memobj: charge at thread exit canary" ipc-tests memobj-release-at-thread-exit-canary \
    the_domains_charge_comes_back_once_at_the_last_member
# The revoke of a MemObj share (cap_store SweptHook -> memobj_warrant_swept).
# memobj-sweep-no-hook-canary: the sweep does not call the hook, as if boot had not
# registered it. memobj-sweep-every-domain-canary: the hook takes the holders of
# every Domain, not the swept one's. memobj-sweep-no-retain-canary: the sweep skips
# note_held, so a Domain that names the object by another capability loses it.
# memobj-sweep-rights-ignored-canary: any capability left keeps the holder, whatever it grants.
# memobj-sweep-max-write-kept-canary: a read-only mapping the kept rights cover keeps the write access a protect could raise it to.
host_job host_canary_row "memobj: revoke without the hook canary" ipc-tests memobj-sweep-no-hook-canary \
    a_revoked_share_loses_its_mapping_and_its_references
host_job host_canary_row "memobj: revoke of every Domain canary" ipc-tests memobj-sweep-every-domain-canary \
    the_sweep_reaches_a_share_of_a_share_and_spares_other_objects_and_domains
host_job host_canary_row "memobj: revoke without retain canary" ipc-tests memobj-sweep-no-retain-canary \
    a_domain_that_still_holds_the_object_by_another_capability_keeps_its_mapping
host_job host_canary_row "memobj: revoke ignores kept rights canary (writable)" ipc-tests memobj-sweep-rights-ignored-canary \
    weaker_cap_loses_writable_mapping
host_job host_canary_row "memobj: revoke ignores kept rights canary (no map)" ipc-tests memobj-sweep-rights-ignored-canary \
    cap_without_map_loses_mapping
host_job host_canary_row "memobj: revoke ignores kept rights canary (share of share)" ipc-tests memobj-sweep-rights-ignored-canary \
    share_of_share_checks_rights
host_job host_canary_row "memobj: revoke keeps max write canary" ipc-tests memobj-sweep-max-write-kept-canary \
    read_mapping_cannot_be_raised
# A writable shared file mapping ends with its holder record: the pages it could store to are marked dirty in the section that drops the record, so a store after a flush in flight copied the page is flushed.
host_job host_canary_row "file holder: end without dirty marks canary (munmap)" ipc-tests file-holder-end-no-dirty-canary \
    flush_store_survives_munmap
host_job host_canary_row "file holder: end without dirty marks canary (revoke)" ipc-tests file-holder-end-no-dirty-canary \
    flush_store_survives_revoke
host_job host_canary_row "file holder: end without dirty marks canary (exec)" ipc-tests file-holder-end-no-dirty-canary \
    flush_store_survives_exec
host_job host_canary_row "file holder: end without dirty marks canary (exit)" ipc-tests file-holder-end-no-dirty-canary \
    flush_store_survives_last_exit
host_job host_canary_row "file holder: space end without dirty marks canary" ipc-tests file-forget-space-no-dirty-canary \
    flush_store_survives_space_exit
# A leaf is published only by a holder that maps the page, in the section that checks the holder, and a page is read in only for one.
host_job host_canary_row "file leaf: published unlocked canary" ipc-tests file-leaf-unlocked-canary \
    leaf_published_under_table_lock
host_job host_canary_row "file leaf: published without a holder canary" ipc-tests file-leaf-holder-ignored-canary \
    leaf_published_under_table_lock
host_job host_canary_row "file leaf: page read in for no holder canary" ipc-tests file-fill-unmapped-canary \
    leaf_published_under_table_lock
host_job host_canary_row "file leaf: write without a writable record canary" ipc-tests swap-access-unchecked-canary \
    write_leaf_needs_writable_record
host_job host_canary_row "file mapping: protect reaches a file canary" ipc-tests file-protect-reaches-canary \
    protect_not_reaching_file_map
# Containment of writable shared file mappings: the pass, its dirty marks after the shootdown, the grant while contained, the booking, and the worker that reads the level again.
host_job host_canary_row "contain: dirty marks before the shootdown canary" ipc-tests contain-dirty-before-shootdown-canary \
    contain_dirty_after_shootdown
host_job host_canary_row "contain: shootdown skipped canary" ipc-tests contain-shootdown-skipped-canary \
    contain_dirty_after_shootdown
host_job host_canary_row "contain: store allowed while contained canary" ipc-tests contain-store-allowed-canary \
    no_write_leaf_during_shootdown
host_job host_canary_row "contain: pass skips the holder canary" ipc-tests contain-holder-skipped-canary \
    contain_refuses_writes_leave_restores
host_job host_canary_row "contain: booked as given canary" ipc-tests contain-booked-as-given-canary \
    booking_while_contained_is_capped
host_job host_canary_row "contain: read grant kept after the leave canary" ipc-tests contain-asked-ignored-canary \
    read_leaf_retried_after_contain
# Volatile objects (memobj_purge_volatile). memobj-purge-held-canary: an object in
# use is purged. memobj-purge-kernel-held-canary: the kernel's own reference does not
# stop a purge. memobj-purge-locked-canary: a mem=locked Domain's object is purged.
host_job host_canary_row "memobj: purge of an object in use canary" ipc-tests memobj-purge-held-canary \
    reclaim_never_takes_an_object_in_use_pinned_shared_or_locked
host_job host_canary_row "memobj: purge under a kernel pin canary" ipc-tests memobj-purge-kernel-held-canary \
    reclaim_never_takes_an_object_in_use_pinned_shared_or_locked
host_job host_canary_row "memobj: purge of a locked Domain canary" ipc-tests memobj-purge-locked-canary \
    reclaim_never_takes_an_object_in_use_pinned_shared_or_locked
} # gate rows

# gate-slot: usb_limits_row 180
gate_rows_memobj_stale_resolve_cache_canary() {
host_job host_canary_row "memobj: stale resolve cache canary" ipc-tests memobj-resolve-stale-canary \
    the_resolve_cache_answers_what_the_scan_answers
# revoke-chain-canary: the revocation window never opens, so the IPC resolve cache
# answers for a capability whose ancestor was revoked until the sweep frees it.
host_job host_canary_row "ipc: resolve cache in a revocation canary" ipc-tests revoke-chain-canary \
    a_descendant_of_a_revoked_capability_misses_before_the_sweep
} # gate rows

# gate-slot: lazy_host_row 20
gate_rows_lazy_start_wake_and_wait_option_on() {
host_job lazy_host_row "lazy start: wake and wait, option on" y lazy_wake ipc-tests
host_job lazy_host_row "lazy start: wake and wait, option off" n lazy_wake ipc-tests
host_job lazy_host_canary_row "lazy start: claim keeps period canary" y lazy-claim-keeps-posted-canary first_call_posts_one_wake ipc-tests
host_job lazy_host_canary_row "lazy start: post queue canary" y port-bound-post-fifo-canary lazy_rows_survive_full_queue ipc-tests
} # gate rows

# gate-slot: lazy_host_row 220
gate_rows_memobj_one_resolve_answer_a_process_canary() {
# memobj-resolve-one-answer-canary: the cache keeps one answer a process, so a shm
# word and a private word in turn evict each other's.
host_job host_canary_row "memobj: one resolve answer a process canary" ipc-tests memobj-resolve-one-answer-canary \
    a_process_alternating_a_shm_word_and_a_private_word_keeps_both_answers
# The futex wait's check and filing are one table hold (front futex-single-section).
# futex-look-unlocked-canary: the wait looks at its word before it locks the table,
# so a waker's store and wake land between the check and the row (futex_table.rs).
host_job host_canary_row "futex: look before the lock canary" ipc-tests futex-look-unlocked-canary \
    a_wake_between_the_check_and_the_filing_still_finds_the_row
} # gate rows

# gate-slot: domain_host_row 120
gate_rows_domain_death_port_slot_domain_death_notice_on() {
host_job domain_host_row "domain death: port slot, DOMAIN_DEATH_NOTICE on" ipc-tests on port::tests::a_domain
host_job domain_host_row "domain death: port slot, DOMAIN_DEATH_NOTICE off" ipc-tests death-off port::tests::a_domain
# A port of the suites' cell holds 64 sources: a link slot past the first byte needs a wider one.
host_job opt_host_row "port: link names a slot past 256" ipc-tests CONFIG_PORT_SOURCES_MAX=512+CONFIG_PORT_DOMAIN_CHUNKS=32 link_names_slot_300
host_job domain_host_canary_row "domain death: queued notice canary" ipc-tests domain-gone-queued-canary \
    a_domains_end_is_one_event_in_the_bindings_slot_that_a_full_queue_cannot_drop
host_job domain_host_canary_row "domain death: binding survives revoke canary" ipc-tests port-revoke-canary \
    a_domain_binding_dies_with_the_handle_that_bound_it
} # gate rows

# gate-slot: domain_host_row 140
gate_rows_domain_death_binding_survives_close_canary() {
host_job domain_host_canary_row "domain death: binding survives close canary" ipc-tests cap-close-no-event-canary \
    last_read_close_drops_binding
} # gate rows

# gate-slot: domain_host_row 260
gate_rows_anon_fork_hold_restore_begun_before_canary() {
host_job zpool_host_canary_row "anon: fork hold, restore begun before canary" fork-install-recheck-canary \
    a_restore_begun_before_the_fork_does_not_install_during_it
} # gate rows

# gate-slot: domain_host_row 1040
gate_rows_swap_restore_op_refused_canary() {
host_job zpool_host_canary_row "swap: restore op refused canary" memobj-restore-op-skip-canary \
    a_restore_op_that_cannot_bring_a_page_back_is_refused_and_recorded
} # gate rows

# gate-slot: domain_host_row 1100
gate_rows_swap_class_change_canary() {
host_job zpool_host_canary_row "swap: class change canary" swap-class-change-no-restore-canary \
    a_change_to_a_real_time_class_brings_the_objects_pages_back
# A class change through SYS_SCHEDCTL is in force while the pages come back, and
# is undone, with a pin-restore record, when they cannot (swap-class-change-order-canary:
# they come back first); a page installing holds off only itself and
# every installer counts (swap-ready-ignored-canary, swap-install-count-narrow-canary:
# a byte); a restored page is charged once; a swappable call buffer is a record
# (swappable-ring-allowed-canary).
host_job zpool_host_canary_row "swap: class change order canary" swap-class-change-order-canary \
    a_change_to_a_real_time_class_brings_the_objects_pages_back
} # gate rows

# gate-slot: domain_host_row 1260
gate_rows_ipc_quota_charged_at_the_resolve_canary() {
host_job host_canary_row "ipc: quota charged at the resolve canary" ipc-tests quota-charge-at-resolve-canary \
    a_calls_quota_is_taken_by_the_caller_after_the_resolve
} # gate rows

# gate-slot: noext_host_row 60
gate_rows_memobj_delete_revokes_canary() {
host_job host_canary_row "memobj: delete revokes canary" ipc-tests delete-revokes-canary \
    a_sharers_exit_leaves_the_share_and_its_mapping
} # gate rows

# gate-slot: noext_host_row 170
gate_rows_budget_the_pages_an_exec_keeps_are_the_objects_ipc() {
host_job host_feature_row "budget: the pages an exec keeps are the objects' (ipc)" ipc-tests "" the_pages_an_exec_keeps_are_the_pages_the_objects_were_charged
} # gate rows

# gate-slot: noext_host_row 190
gate_rows_budget_an_in_flight_ring_is_uncharged_at_exit_ipc() {
host_job host_feature_row "budget: an in-flight ring is uncharged at exit (ipc)" ipc-tests "" owner_death_mid_pass_defers_the_page_free_to_release_ring
} # gate rows

# gate-slot: noext_host_row 210
gate_rows_budget_an_exec_counts_a_page_in_transit_canary() {
host_job host_canary_row "budget: an exec counts a page in transit canary" ipc-tests exec-count-transit-canary \
    the_pages_an_exec_keeps_are_the_pages_the_objects_were_charged
host_job host_canary_row "kmem: an in-flight ring keeps its charge canary" ipc-tests io-ring-exit-keeps-charge-canary \
    owner_death_mid_pass_defers_the_page_free_to_release_ring
} # gate rows

# gate-slot: noext_host_row 260
gate_rows_kmem_a_port_is_charged_and_given_back_ipc() {
# io_rings, ports and block bounce buffers are kernel memory charged to the
# Domain (KmemClass IoRing, Port, Bounce): charged at create or call, given back
# by every way they end. io-ring-exit-keeps-charge-canary: the owner's exit keeps
# the ring's page and entry on the Domain; block-bounce-unbilled-canary: the
# buffer is not billed.
host_job host_feature_row "kmem: a port is charged and given back (ipc)" ipc-tests "" a_port_is_charged_to_its_creators_kmem_ledger_and_given_back
host_job host_feature_row "kmem: a ring is charged and given back (ipc)" ipc-tests "" a_ring_is_charged_a_frame_and_its_entry_and_both_are_given_back
} # gate rows

# gate-slot: noext_host_row 280
gate_rows_kmem_a_ring_s_exit_keeps_the_charge_canary() {
host_job host_canary_row "kmem: a ring's exit keeps the charge canary" ipc-tests io-ring-exit-keeps-charge-canary \
    a_ring_is_charged_a_frame_and_its_entry_and_both_are_given_back
} # gate rows

# gate-slot: noext_host_row 320
gate_rows_memobj_clone_inside_a_fork_inherit_canary_ipc() {
host_job host_canary_row "memobj: clone inside a fork inherit canary (ipc)" ipc-tests memobj-inherit-unmarked-canary \
    an_inherited_mapping_counts_from_before_its_copy_and_takes_the_parents_access
} # gate rows

# gate-slot: noext_host_row 480
gate_rows_ring_3_msi_vector_reissue_canary() {
host_job host_canary_row "ring-3: msi vector reissue canary" ipc-tests msi-reissue-canary \
    a_given_back_msi_vector_is_reissued_only_to_its_own_slot
host_job host_canary_row "ring-3: message with no requester canary" ipc-tests msi-no-requester-canary \
    function_vector_is_written
host_job host_canary_row "ring-3: vectors past the row canary" ipc-tests msi-no-ceiling-canary \
    function_vector_is_written
host_job host_canary_row "ring-3: vector of two tasks canary" ipc-tests msi-vector-shared-canary \
    function_vector_is_written
host_job host_canary_row "ring-3: vector bound across a departure canary" ipc-tests msi-bind-across-departure-canary \
    bind_across_a_departure
host_job host_canary_row "ring-3: msi slot bound canary" ipc-tests msi-slot-unbounded-canary \
    a_slot_cannot_take_more_vectors_than_its_bound
host_job host_canary_row "ring-3: msi table entry leak canary" ipc-tests msi-out-leak-canary \
    a_slot_without_vectors_takes_no_table_entry_and_a_full_table_says_so
host_job host_canary_row "ring-3: ack on wait skipped canary" ipc-tests irq-ack-on-wait-skip-canary \
    wait_acks_what_it_took
host_job host_canary_row "ring-3: ack on wait of a rebound line canary" ipc-tests irq-ack-on-wait-stale-binding-canary \
    old_wait_spares_rebound_line
host_job host_canary_row "ring-3: ack on wait of another thread's line canary" ipc-tests irq-ack-on-wait-stale-binding-canary \
    wait_leaves_other_threads_lines
host_job host_canary_row "ring-3: msi stray delivery silent canary" ipc-tests msi-stray-silent-canary \
    a_delivery_of_a_kept_vector_with_no_binding_is_counted
host_job host_canary_row "ring-3: device capability beside msi slot canary" ipc-tests msi-arrival-canary \
    a_device_capability_does_not_arrive_in_a_task_that_holds_an_msi_slot
host_job host_canary_row "ring-3: msi binding without capability canary" ipc-tests msi-bound-canary \
    a_domain_that_still_drives_a_slot_takes_no_device_capability
host_job host_canary_row "ring-3: exec keeps msi binding canary" ipc-tests exec-keeps-binding-canary \
    a_domain_that_still_drives_a_slot_takes_no_device_capability
host_job host_canary_row "ring-3: binding uncharged canary" ipc-tests irq-binding-uncharged-canary \
    binding_charges_its_domain
host_job host_canary_row "ring-3: refused rebind rekeys the port canary" ipc-tests irq-rebind-rekeys-early-canary \
    refused_rebind_keeps_port_key
} # gate rows

# gate-slot: noext_host_row 550
gate_rows_ring_3_line_grant_record_silent_canary_ipc() {
host_job host_canary_row "ring-3: line grant record silent canary (ipc)" ipc-tests line-grant-silent-canary \
    a_line_past_the_controller_is_refused_and_recorded
host_job host_canary_row "ring-3: msi grant record silent canary (ipc)" ipc-tests line-grant-silent-canary \
    an_msi_slot_is_minted_only_where_the_platform_has_msi
# A ring-3 bind that sys_irq_bind refuses (no hard reservation, another CPU, a taken line, a full table) is a `line-grant` record with its cause.
host_job host_canary_row "ring-3: refused bind unrecorded canary (ipc)" ipc-tests line-grant-silent-canary \
    a_refused_bind_is_recorded
} # gate rows

# gate-slot: ktest_heap_guard_rv 30
gate_rows_ktest_row_leaksoff() {
    ktest_row_leaksoff() { KCFG_TAG=leaksoff KCFG_LINE="# CONFIG_KHEAP_LEAKS is not set" KCFG_GREP="# CONFIG_KHEAP_LEAKS is not set" ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: ktest_row_coreoff 60
gate_rows_ktest_heap_leaks_off_canary_rv() {
    par "ktest heap leaks off canary (rv)" ktest_row_leaksoff "ktest heap leaks off canary (rv)" rv "" "kheap_leaks_reports_a_block_nobody_freed"
    par "ktest heap leaks off canary (arm)" ktest_row_leaksoff "ktest heap leaks off canary (arm)" arm "" "kheap_leaks_reports_a_block_nobody_freed"
} # gate rows

# gate-slot: ktest_row_coreoff 170
gate_rows_ktest_ring_poller() {
    # IORING_SQPOLL is off by default. A drive ordered on a polled ring for an agent's request is refused by the kernel's own
    # effect gate, with a record that names the agent, and the stop behind it lands (kernel/src/smokes/ring_call_label.rs).
    # The canary's poller judges the drive as the owner's own. The pattern wants an `ok` that is not a skip.
    KTEST_RING_POLLER_RE='^ok [0-9]+ - ioring_drive_keeps_agent_label$'
    ktest_row_ring_poller() { KCFG_TAG=ring-poller KCFG_LINE="CONFIG_IORING_SQPOLL=y" KCFG_GREP="CONFIG_IORING_SQPOLL=y" ktest_row_cfgline "$@"; }
    par "ktest ring poller (rv)" ktest_row_ring_poller "ktest ring poller (rv)" rv "" "" "" "$KTEST_RING_POLLER_RE"
    par "ktest ring poller (arm)" ktest_row_ring_poller "ktest ring poller (arm)" arm "" "" "" "$KTEST_RING_POLLER_RE"
    par "ktest ring call unlabelled canary (rv)" ktest_row_ring_poller "ktest ring call unlabelled canary (rv)" rv ",ring-call-unlabelled-canary" "ioring_drive_keeps_agent_label"
    par "ktest ring call unlabelled canary (arm)" ktest_row_ring_poller "ktest ring call unlabelled canary (arm)" arm ",ring-call-unlabelled-canary" "ioring_drive_keeps_agent_label"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 180
gate_rows_x86_ktest_ring_poller() {
    x86_ktest_row_ring_poller() { KCFG_TAG=ring-poller KCFG_LINE="CONFIG_IORING_SQPOLL=y" x86_ktest_row_cfgline "$@"; }
    par "ktest ring poller (x86)" x86_ktest_row_ring_poller "ktest ring poller (x86)" "" "" "" "" '^ok [0-9]+ - ioring_drive_keeps_agent_label$'
    par "ktest ring call unlabelled canary (x86)" x86_ktest_row_ring_poller "ktest ring call unlabelled canary (x86)" ",ring-call-unlabelled-canary" "ioring_drive_keeps_agent_label"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 20
gate_rows_ktest_resume_row() {
    ktest_resume_row() { # <label> <isa>: the generic cell, whose fast path leaves resume points
        local KTEST_FEATS="qemu,ktest"
        ktest_row "$1" "$2" "" "$KTEST_IPC_RESUME_CANARIED" "$KTEST_IPC_RESUME_CANARIES"
    }
    par "ktest ipc resume canary (rv)" ktest_resume_row "ktest ipc resume canary (rv)" rv
    par "ktest ipc resume canary (arm)" ktest_resume_row "ktest ipc resume canary (arm)" arm
} # gate rows

# gate-slot: ktest_x86 40
gate_rows_x86_kstack_overflow_row() {
    # The overflow probe (see `kstack_overflow_row`): #DF on its IST stack.
    x86_kstack_overflow_row() {
        local label="x86_64 kstack: overflow is reported"
        printf "  %-26s" "${label}..."
        local log="$CI_LOG_DIR/x86-kstack-overflow.log" kimg="$CI_LOG_DIR/kernel-x86-kstack-overflow"
        x86_kbuild "kstack-overflow-probe" "$kimg" || { bad; echo "      x86_64 kernel did not build"; return; }
        x86_qemu "$kimg" "$log" 60 "${KSTACK_OVERFLOW_LINE:?set by gate_rows_kstack_overflow_row}|PROBE FAILED" -smp 2 || true
        rm -f "$kimg" "$kimg.features"
        if ! grep -aqF "[KSTACK] PROBE: recursing" "$log" 2>/dev/null; then
            bad; echo "      the probe task never ran"; echo "      log kept: $log"; return
        fi
        if ! grep -aqE "$KSTACK_OVERFLOW_LINE" "$log" 2>/dev/null; then
            bad; echo "      no overflow line naming the probe task after it ran"; echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "x86_64 kstack: overflow is reported" x86_kstack_overflow_row
} # gate rows

# gate-slot: x86_ktest_row_guardoff 20
gate_rows_x86_ktest_row_leaksoff() {
    x86_ktest_row_leaksoff() { KCFG_TAG=leaksoff KCFG_LINE="# CONFIG_KHEAP_LEAKS is not set" x86_ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: ktest_leak_note_rv 20
gate_rows_ktest_heap_leaks_off_canary_x86() {
    par "ktest heap leaks off canary (x86)" x86_ktest_row_leaksoff "ktest heap leaks off canary (x86)" "" "kheap_leaks_reports_a_block_nobody_freed"
} # gate rows

# gate-slot: x86_user_shell_row 20
gate_rows_x86_rng3_row() {
    # The ring-3 virtio-rng driver on x86_64 (`rng3_row`, beside the aarch64
    # ring-3 drivers row, says what it checks): `-M microvm`'s virtio-mmio
    # slot, the disk that carries every image, a configuration derived from
    # the gate's x86_64 cell.
    x86_rng3_row() { # x86_rng3_row <label> <extra kernel features or ""> fed|silent|refused|suspended|unasked|pci|pci-silent|pci-killed
        local label="$1" feats="$2" want="$3" why="" append="" smp=2 suspend="" pci="" drvfeat="" stop='\[rngdrv\] (fed the pool 3 times|FAIL)'
        local -a machine=(-M microvm -device virtio-blk-device,drive=d0 -device virtio-rng-device)
        case "$want" in
            pci) want=fed; pci=pci ;;
            pci-silent) want=silent; pci=pci ;;
            pci-killed) want=killed; pci=pci; drvfeat=exit-mid-request; stop='kept from the allocator|\[compmgr\] give-up RNGDRV' ;;
        esac
        [ -n "$pci" ] && machine=(-M q35 -nic none -device nvme,serial=d0,drive=d0 -device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0)
        [ "$want" = refused ] && append="canary=dma-ring3-refusal"
        case "$want" in suspended|unasked) smp=1; suspend=suspend; append="canary=suspend-notice-run"; stop='\[NOTICE\] (PASS|FAIL)' ;; esac
        [ "$want" = unasked ] && append="$append,suspend-notice-skip"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
        local def; def="$(gate_defc x86 "$feats")"
        # The row's configuration is the defconfig its expansion is made from
        # (make re-expands an X86_64_KCONFIG whose defconfig changed), one
        # pair per row: a parallel row removes its own after its boot.
        local base="$AZOS_OUT/build/x86_64-$def.config" src="$AZOS_OUT/build/${slug}-src.config" cfg="$AZOS_OUT/build/${slug}.config"
        rng3_config "$base" "$src" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $base"; return; }
        # `make x86_64` makes the digest table under KCONFIG_CONFIG: this
        # configuration's, with RNGDRV.ELF; the gate's is made again after.
        local table="$AZOS_OUT/build/image_hashes_x86_64.rs" kargs="X86_64_DEFCONFIG=$src X86_64_KCONFIG=$cfg RNG_DRV_FEATURES=$drvfeat"
        if ! KCONFIG_CONFIG="$src" X86_KBUILD_ARGS="$kargs" x86_kbuild "$feats" "$kimg"; then
            why="x86_64 kernel (${feats:-plain}) did not build"
        elif ! try_disk $AZOS_OUT/build/disk-x86_64.img $kargs; then
            why="make $AZOS_OUT/build/disk-x86_64.img did not build"
        else
            row_disk $AZOS_OUT/build/disk-x86_64.img "$disk" $kargs
        fi
        logged make $(x86_cell "$feats") "$table" || why="${why:-$table was not made again for the gate configuration}"
        if [ -n "$why" ]; then bad; echo "      $why"; rm -f "${kimg:?}" "${disk:?}" "${src:?}" "${cfg:?}"; return; fi
        par_ready
        qemu_wait
        qemu-system-x86_64 "${machine[@]}" -cpu max -m 256M -nographic -no-reboot -smp "$smp" \
            -drive "file=$disk,if=none,format=raw,id=d0" -kernel "$kimg" ${append:+-append "$append"} >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 180 ]; do
            grep -aqE "$stop" "$log" 2>/dev/null && break
            [ "$want" = killed ] && [ "$(grep -acF '[rngdrv] fed the pool from the device' "$log" 2>/dev/null)" -ge 2 ] && break
            grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg" "$kimg.features" "$disk" "${src:?}" "$cfg"
        if grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log"; then
            why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        else
            why="$(rng3_verdict "$log" "$want" x86)"
            # The local APIC takes a message, so the driver never looks at the queue unasked.
            [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF 'queue in a DMA object, message on a port' "$log" \
                && why="the driver got no message-signalled interrupt"
            [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF '[rngdrv] virtio-rng-pci up: BAR named by the configuration space' "$log" \
                && why="the driver did not find its registers through the configuration space"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64 ring-3 virtio-rng" x86_rng3_row "x86_64 ring-3 virtio-rng" "" fed
    par "x86_64 ring-3 virtio-rng, ACK canary" x86_rng3_row "x86_64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
    par "x86_64 ring-3 virtio-rng, refused" x86_rng3_row "x86_64 ring-3 virtio-rng, refused" "" refused
    par "x86_64 ring-3 virtio-rng, system suspend" x86_rng3_row "x86_64 ring-3 virtio-rng, system suspend" "" suspended
    par "x86_64 ring-3 virtio-rng, suspend notice canary" x86_rng3_row "x86_64 ring-3 virtio-rng, suspend notice canary" "" unasked
    par "x86_64 ring-3 virtio-rng-pci" x86_rng3_row "x86_64 ring-3 virtio-rng-pci" "" pci
    par "x86_64 ring-3 virtio-rng-pci, masked message canary" x86_rng3_row "x86_64 ring-3 virtio-rng-pci, masked message canary" pci,azos_pci/msix-armed-masked-canary pci-silent
    par "x86_64 ring-3 virtio-rng-pci, killed mid-request" x86_rng3_row "x86_64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
    # The INA219 placement rows of riscv64 (`drivers: INA219 placed in kernel`,
    # `... wrong-value canary`) and aarch64, on x86_64. x86_64, like them, reads the QEMU simulation of
    # the INA219 (crates/drivers/bus/src/i2c.rs: no controller driver is
    # compiled for QEMU). `ring3-drv-smoke` boots build/disk-x86_64.img, which
    # carries INADRV.ELF and the component manager; the kinds and their
    # verdicts are `drvplace_row`'s:
    #   ina-kernel  `[DRV1] ina219 PASS 7400 mV 1500 mA .. (kernel tid=`: the
    #               kernel host answered, no ring-3 owner of the power monitor
    #   ina-wrong   `canary=ina219-wrong-value` on the ring-3 placement: must
    #               fail on `bus voltage is not the simulated 7400 mV`
    #   ina-idle    `canary=ina219-idle-busy` on the ring-3 placement: must
    #               fail on `idle, the ring-3 host woke more than`
    x86_drvplace_row() { # x86_drvplace_row <label> <features> <ina-kernel|ina-wrong|ina-idle>
        local label="$1" feats="$2" kind="$3" why="" canary=""
        [ "$kind" = ina-wrong ] && canary="canary=ina219-wrong-value"
        [ "$kind" = ina-idle ] && canary="canary=ina219-idle-busy"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" disk="$CI_LOG_DIR/disk-x86-${tag}.img"
        x86_disk_prep $AZOS_OUT/build/disk-x86_64.img "$kimg" "$disk" "$feats" || return
        par_ready
        x86_qemu "$kimg" "$log" 240 "DRV1\] ina219 (PASS|FAIL)|KERNEL PANIC|\[X86-TRAP\]" -smp 4 \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            ${canary:+-append "$canary"} \
            || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        rm -f "$kimg" "$kimg.features" "$disk"
        case "$kind" in
            ina-kernel)
                grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA [0-9]+ mAh \(kernel tid=" "$log" \
                    || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA .. (kernel tid=' line"
                grep -aqF "[DRV1] ina219 FAIL" "$log" && why="an ina219 FAIL line"
                ;;
            ina-wrong)
                grep -aqF "[DRV1] ina219 FAIL: bus voltage is not the simulated 7400 mV" "$log" \
                    || why="the canary did not fail on the wrong voltage"
                ;;
            ina-idle)
                grep -aqF "[DRV1] ina219 FAIL: idle, the ring-3 host woke more than" "$log" \
                    || why="the canary did not fail on the idle wake-ups"
                ;;
        esac
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then
            ok
            grep -a "ina219 read path" "$log" | sed -n '1s|^|      |p'
            rm -f "$log"; return
        fi
        bad; echo "      $why"
        grep -aE "\[DRV1\] (ina219|buzzer)|\[INA219\]|\[SUP\]" "$log" | sed -n '1,12p' | sed 's|^|        |'
        echo "      log kept: $log"
    }
    par "x86_64 INA219 placed in kernel" x86_drvplace_row "x86_64 INA219 placed in kernel" "ring3-drv-smoke,ina219-kernel" ina-kernel
    par "x86_64 INA219 wrong-value canary" x86_drvplace_row "x86_64 INA219 wrong-value canary" "ring3-drv-smoke" ina-wrong
} # gate rows

# gate-slot: behave_engine_row 10
gate_rows_behave_engine_row() {
    # L1 must choose the turn and stop limits from the live ranges. Without an
    # upstream command these limits must never start motion. The switch canary
    # disables L1 and must observe no avoidance decision.
    behave_engine_verdict() { # <log> <PASS|FAIL>
        local log="$1" want="$2" state=enabled
        [ "$want" = FAIL ] && state=disabled
        if grep -aqE 'KERNEL PANIC|\[FATAL\]|companion_client\] (FATAL|PANIC)|\[SECCOMP\]|Killing user task' "$log"; then
            echo "kernel or engine fault"; return 1
        fi
        if ! grep -aqF '[BEHAVESMOKE] PASS: no motion without upstream command' "$log"; then
            echo "the stationary-drive check did not pass"; return 1
        fi
        if ! grep -aqF "[behave] L1 switch read: $state" "$log"; then
            echo "the behaviour engine did not read the L1 switch as $state"; return 1
        fi
        if [ "$want" = PASS ]; then
            if ! awk '/\[behave\] L1 chose limit \(60,20\) at front mm=300 ml=(turn|go)/ { turned=1 }
                      turned && /\[behave\] L1 chose limit \(0,0\) at front mm=100 ml=/ { stopped=1 }
                      END { exit !stopped }' "$log"; then
                echo "L1 did not choose the turn at 300 mm and the stop at 100 mm"; return 1
            fi
        elif grep -aqF '[behave] L1 chose limit' "$log"; then
            echo "L1 chose an avoidance limit while disabled"; return 1
        fi
        local other=disabled
        [ "$state" = disabled ] && other=enabled
        if grep -aqF "[behave] L1 switch read: $other" "$log"; then
            echo "the behaviour engine also observed L1 $other"; return 1
        fi
        return 0
    }
    behave_engine_row() { # behave_engine_row <label> <rv|arm> <canaries> <PASS|FAIL>
        local label="$1" isa="$2" can="$3" want="$4" feats="qemu,actuation-smoke"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log disk kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
        local cfg table source
        if [ "$isa" = arm ]; then
            cfg="$ROBOT_AARCH64_CONFIG"; table="$AZOS_OUT/build/image_hashes_aarch64.rs"
            source="$AZOS_OUT/build/disk-aarch64-compcli.img"
        else
            cfg="$ROBOT_PRIMARY_CONFIG"; table="$AZOS_OUT/build/image_hashes.rs"
            source="$AZOS_OUT/build/disk.img"
        fi
        disk="$CI_LOG_DIR/${slug}-disk.img"; kimg="$CI_LOG_DIR/${slug}-kernel"
        # The volume and the table come from the robot's configuration before the
        # kernel that will authorize COMPCLI.ELF's exec is built.
        KCONFIG_CONFIG="$cfg" make_disk "$source" "$table" || return
        local built=0
        if [ "$isa" = arm ]; then
            AARCH64_CONFIG="$cfg" a64_kbuild "$feats" && cp "$A64_IMG" "$kimg" && built=1
        else
            KCONFIG_CONFIG="$cfg" kbuild "$feats" && cp "$KERNEL" "$kimg" && built=1
        fi
        KCONFIG_CONFIG="$cfg" row_disk "$source" "$disk" || built=0
        make_disk "$table" || return
        [ "$built" = 1 ] || { bad; echo "      robot kernel build with $feats failed"; return; }
        if [ "$isa" = arm ]; then
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                -kernel "$kimg" -append "canary=$can" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                >"$log" 2>&1 &
        else
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -append "canary=$can" -smp 4 \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                >"$log" 2>&1 &
        fi
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            grep -aq "\[BEHAVESMOKE\] \(PASS\|FAIL\)" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        local why
        if why="$(behave_engine_verdict "$log" "$want")"; then
            ok
            grep -a -m1 "\[BEHAVESMOKE\]" "$log" | sed "s|^|      |"
            [ "$want" = PASS ] || echo "      canary failed as it must: L1 switch read disabled"
            rm -f "$log" "$disk" "$kimg"
        else
            bad; echo "      $why"
            grep -aE '\[AUTORUN\](\[MEM\]| REFUSED| Loading ELF| Read | exec_user)|\[infsrv\].*(bundle|serving)|\[companion_client\]|\[behave\]|\[BEHAVESMOKE\]|\[SECCOMP\]|PAGE FAULT' "$log" \
                | sed -n '1,24p' | sed "s|^|      |"
            echo "      log kept: $log"
        fi
    }
    par_row -s behave_engine_row "robot: ring-3 engine chooses (arm)" arm behave-smoke PASS
} # gate rows

# gate-slot: behave_engine_row 30
gate_rows_robot_ring_3_engine_chooses_rv() {
    par_row -s behave_engine_row "robot: ring-3 engine chooses (rv)" rv behave-smoke PASS
} # gate rows

# gate-slot: record_reaches_the_ring_scenario 10
gate_rows_record_reaches_the_ring_scenario() {
    # ── Row 2: an admitted actuation command reaches the telemetry ring ─
    #
    # Same baseline boot (gate armed, `actuation-smoke` on) already commands both
    # wheels via reflex. `[ACTREC]` (crates/domains/robot/safety-core/src/actuation.rs,
    # `record_motor_change`) is the record hook itself printing its own
    # admission, `duty=` the value it just wrote to `log_actuator_cmd`, and
    # `telemetry=` the telemetry ring's head (the record region's, which logd
    # writes to its files) read back immediately after — a NUMBER through the
    # real `telemetry_recorded()`, not merely a line's
    # presence. Failure mode this discriminates against: a build where the
    # record hook is never installed, or is installed but never called
    # (canary below).
    record_reaches_the_ring_scenario() {
        local label="safety: actuation record reaches the ring"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"

        kbuild "qemu,reflex-smoke,actuation-smoke" || return
        make_disk $AZOS_OUT/build/disk-reflex.img
        job_disk $AZOS_OUT/build/disk-reflex.img
        par_ready

        local log="$CI_LOG_DIR/actrec.log"
        rm -f "$log"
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
            bad; echo "      kernel panic or fatal exception:"
            grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        # Positive, with a number: the same admitted command (dir=1 duty=30,
        # matching row 1's baseline) reached the recorder, for BOTH wheels, and
        # the ring depth it reports is > 0 (it went somewhere, not just printed).
        local seen=0
        for id in 0 1; do
            if grep -aq "ACTREC] motor id=$id dir=1 duty=30 telemetry=" "$log" 2>/dev/null; then
                local telemetry
                telemetry=$(grep -a "ACTREC] motor id=$id dir=1 duty=30 telemetry=" "$log" \
                    | sed -n '1{s/.*telemetry=\([0-9]*\).*/\1/p;}')
                if [ -n "$telemetry" ] && [ "$telemetry" -gt 0 ]; then
                    seen=$((seen + 1))
                fi
            fi
        done
        if [ "$seen" -ne 2 ]; then
            bad; echo "      the admitted 30% command was not recorded for both"
            echo "      wheels with a positive ring length ($seen/2). What the"
            echo "      markers say:"
            grep -a -m8 "ACTREC" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        # Positive: the record hook does not flood — the tree already learned
        # this the hard way for a marker at the GATE hook (see
        # actuation.rs's own note: ~2300 prints/boot with no discrimination).
        # A held command must be at most MOTOR_RECORD_BUDGET_PER_WINDOW (4) per
        # motor per ~1s window, not one per control tick — so over a boot that
        # settles within a few seconds, dozens, not thousands.
        local actrec_count
        actrec_count=$(grep -ac "ACTREC" "$log")
        if [ "$actrec_count" -gt 200 ]; then
            bad; echo "      $actrec_count ACTREC lines — the rate limiter is not"
            echo "      bounding this the way it is supposed to (expected order"
            echo "      of magnitude: tens, not hundreds)."
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
} # gate rows

# gate-slot: safety_actuation_gate_fails_closed 20
gate_rows_safety_actuation_record_reaches_the_ring() {
    par "safety: actuation record reaches the ring" record_reaches_the_ring_scenario
} # gate rows

# gate-slot: ring3_actuation_scenario 10
gate_rows_ring3_actuation_scenario() {
    # THE RING-3 PRODUCT PATH, END TO END. Sensors up, ActuatorCmd down,
    # motors driven — from a userspace ELF, through typed capabilities.
    #
    # `userspace/services/companion_client` is the only program in the tree that does the
    # whole loop, and before this scenario NOTHING booted its image: it was built
    # on every run and started by no scenario. Booting it by hand
    # immediately found a live defect (the ARP microbenchmarks were writing the
    # gateway's MAC into the live cache), which is the argument for this
    # scenario existing at all.
    #
    # THE ASSERTION IS THE PAIR `ask=60 duty=60`, NOT THE MARKER'S PRESENCE.
    # The ring-3 behaviour engine drives through the gate: the companion's 60 %
    # (`fake_companion.py --serve`'s first command) is chosen by the engine's
    # remote layer (`[behave] remote drives (60,60)`) and published with
    # `Motor::command`, and the kernel's drivetrain loop writes both wheels
    # (`[ACTSMOKE] kernel motor id=N duty=60`, printed by rt-motor on each
    # transition, out of the write itself). The kernel marker is the stronger
    # one: it proves the effect loop applied the command, not that a handler ran.
    # Rewritten for the ring-3 engine, with the model's verdict ahead of the
    # companion's command.
    ring3_actuation_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 drives motors"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-actuation.log"
        local blog="$CI_LOG_DIR/ring3-actuation-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img

        # Companion_client runs the encrypted link, whose
        # ephemeral keys come from the entropy pool — so virtio-rng — and the
        # peer runs the companion side of it (`--robot-pin`, AzOSRobotBrain's
        # secure_channel; AZOS_COMPANION_DIR as for `tools/gate/link_peer.py`). The
        # kernel's own companion link dials the same port with the same key; the
        # peer tells it from companion_client by its first message and never
        # answers it.
        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 8 \
            --serve --duration 40 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the robot never connected, so no command was ever"
            echo "      sent. Check '[NET-POLL]' in the kernel log first."
            echo "      logs kept: $log $blog"; return
        fi

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[behave\] remote drives (60,60)" "$log" 2>/dev/null; then
            bad; echo "      the behaviour engine never let the companion's 60 % drive: the"
            echo "      ActuatorCmd did not arrive, or no layer chose it."
            grep -a -m4 "\[behave\]" "$log" | sed "s|^|      |"
            echo "      peer said: $(tail -2 "$blog" 2>/dev/null | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        # L1 asks the inference service (MLSRV.ELF, started by its row) and holds
        # a stop until it answers: the companion's 60 % drives only after the first
        # verdict, and the verdict is a class (go forward on the clear road).
        local v_line d_line
        v_line=$(grep -an "\[companion_client\] ML: verdict, class 0" "$log" 2>/dev/null | sed -n 1p | cut -d: -f1)
        d_line=$(grep -an "\[behave\] remote drives (60,60)" "$log" 2>/dev/null | sed -n 1p | cut -d: -f1)
        if [ -z "$v_line" ] || [ -z "$d_line" ] || [ "$v_line" -gt "$d_line" ]; then
            bad; echo "      the companion's command drove before the inference service gave L1 a"
            echo "      verdict (or it never did): ML must be asked every cycle and a missing"
            echo "      verdict holds a stop."
            grep -a -m4 "companion_client\] ML\|\[infsrv\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        # Both wheels carry a non-zero duty the kernel recorded after the engine chose
        # the companion's command (the command goes through `Motor::command` to the effect
        # loop, which writes them). The duty's value is the loop's (the PID output),
        # not the command's percent, so the record is read for "moving", not for 60.
        local m=0
        for id in 0 1; do
            awk -v n="$d_line" -v id="$id" 'NR > n && $0 ~ "\\[ACTREC\\] motor id=" id " " && $0 !~ "duty=0 " { f = 1 } END { exit !f }' "$log" 2>/dev/null \
                && m=$((m + 1))
        done
        if [ "$m" -ne 2 ]; then
            bad; echo "      the engine chose the command but the kernel recorded no moving"
            echo "      wheel after it ($m/2 matched):"
            grep -a -m4 "ACTREC\|ACTSMOKE" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 drives motors" ring3_actuation_scenario   # the companion peer on a host port of its own

    # THE ENGINE NEVER DRIVES ON A MISSING VERDICT (
    # fail closed). The same boot as above with BEHAVIOR.MBL's bytes changed on
    # the disk: the service refuses the bundle (bad signature), has no model to
    # run, and every Infer call is NO_RESOURCE. L1 then holds a stop, so the
    # companion's 60 % command is never chosen and the wheels never move.
    ring3_ml_fail_closed_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 holds stop w/o ML"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-ml-closed.log"
        local blog="$CI_LOG_DIR/ring3-ml-closed-peer.log"
        local img=$AZOS_OUT/build/disk-compcli-linkkey.img tmp
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        make_disk $img
        tmp=$(mktemp)
        if ! mcopy -n -i "$img" "::BEHAVIOR.MBL" "$tmp" 2>/dev/null \
           || ! python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[40]^=1; open(p,"wb").write(b)' "$tmp" \
           || ! mcopy -o -i "$img" "$tmp" "::BEHAVIOR.MBL" 2>/dev/null; then
            rm -f "$tmp"; bad; echo "      could not flip a byte of BEHAVIOR.MBL in $img"; return
        fi
        rm -f "$tmp"
        run_companion_peer_boot "$log" "$blog" $img 8 \
            --serve --duration 40 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aqE "\[infsrv\] BEHAVIOR.MBL REFUSED: bad signature" "$log" 2>/dev/null \
           || ! grep -aq "\[companion_client\] ML: no verdict" "$log" 2>/dev/null \
           || ! grep -aq "\[behave\] avoid drives (0,0)" "$log" 2>/dev/null; then
            bad; echo "      with an unsigned model the engine did not hold a stop through L1:"
            grep -a -m5 "infsrv\] BEHAVIOR\|companion_client\] ML\|\[behave\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aq "\[behave\] remote drives\|\[behave\] explore drives" "$log" 2>/dev/null \
           || grep -aq "ACTSMOKE] kernel motor id=[01] duty=[1-9]" "$log" 2>/dev/null; then
            bad; echo "      THE ENGINE DROVE ON A MISSING VERDICT: a layer below L1 won, or a wheel"
            echo "      moved, with no model verdict."
            grep -a -m4 "\[behave\]\|ACTSMOKE" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 holds stop w/o ML" ring3_ml_fail_closed_scenario   # the companion peer on a host port of its own

    # A LOST SESSION ARMS THE WHEELED PROFILE'S STOP. The drive scenario's boot,
    # with a peer that serves for a short while and then goes away: the engine's
    # session ends, the kernel arms containment (`[COMPANION] link lost
    # (Session)`), and no wheel is driven after that line.
    ring3_session_loss_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 session loss stops"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-session-loss.log"
        local blog="$CI_LOG_DIR/ring3-session-loss-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img
        PEER_BOOT_DONE_RE='\[COMPANION\] link lost' \
            run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 60 \
            --serve --duration 25 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local d_line l_line
        d_line=$(grep -an "\[behave\] remote drives (60,60)" "$log" 2>/dev/null | sed -n 1p | cut -d: -f1)
        l_line=$(grep -an "\[COMPANION\] link lost (Session)" "$log" 2>/dev/null | sed -n 1p | cut -d: -f1)
        if [ -z "$d_line" ] || [ -z "$l_line" ] || [ "$d_line" -gt "$l_line" ]; then
            bad; echo "      the robot did not drive and then lose its session (drive line ${d_line:-none}, loss line ${l_line:-none})"
            grep -a -m4 "\[behave\]\|COMPANION\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if awk -v n="$l_line" 'NR > n && /ACTSMOKE\] kernel motor id=[01] duty=[1-9]/ { f = 1 } END { exit !f }' "$log" 2>/dev/null; then
            bad; echo "      a wheel was driven after the session was lost"
            grep -a "ACTSMOKE" "$log" | sed -n '1,4p' | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 session loss stops" ring3_session_loss_scenario   # the companion peer on a host port of its own

    # A RING-3 CLIENT THAT RECONNECTS MUST GIVE ITS SOCKET BACK EVERY TIME.
    #
    # `companion_client` reconnects forever by design. A client that ends a
    # connection without releasing its socket keeps working for exactly
    # `MAX_SOCKETS_PER_TASK` dials (8 with the tree's `.config`, MAX_SOCKETS=16)
    # and then can never create another — "Connection failed, retrying..." for
    # the rest of its life — while every other scenario, each one connection
    # long, stays green. So the peer here resets every connection after its
    # first bytes, and the client has to dial again about every two seconds.
    #
    # The count comes from the kernel log, not from the peer: the kernel's own
    # companion link dials the same port and SLIRP hides which dialer is which. Ten
    # is past the quota with room for a slow first connect.
    ring3_reconnect_scenario() {
        local label="userspace: ring-3 reconnects"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-reconnect.log"
        local blog="$CI_LOG_DIR/ring3-reconnect-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        rm -f $AZOS_OUT/build/companion_client.elf
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img
        # The rebuilt ELF must be the bytes the kernel's seccomp table lists, or
        # autorun refuses it and the scenario reads like a kernel fault. Userspace
        # builds do not depend on the checkout path (Makefile, USPACE_BUILD), so a
        # mismatch here is a source change since `make build/image_hashes.rs`.
        if ! python3 userspace/image_hashes.py --check $AZOS_OUT/build/image_hashes.rs \
                COMPCLI.ELF=$AZOS_OUT/build/companion_client.elf; then
            bad; echo "      the rebuilt COMPCLI.ELF is not the image this kernel was built for:"
            echo "      run make $AZOS_OUT/build/image_hashes.rs, then rebuild the kernel."; return
        fi

        # The peer opens every connection with the encrypted-link HELLO (the
        # client sends nothing before one) and resets it after the reply.
        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 1 \
            --reconnect --duration 80 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      nothing ever connected, so nothing was reset."
            echo "      Check '[NET-POLL]' in the kernel log first."
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local dials
        dials=$(grep -ac "\[companion_client\] Connected!" "$log" 2>/dev/null)
        if [ "${dials:-0}" -lt 10 ]; then
            bad; echo "      companion_client connected ${dials:-0} time(s) in 80 s; a client"
            echo "      that stops at 8 is not releasing its socket."
            grep -a -m3 "companion_client\] Connection failed" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 reconnects" ring3_reconnect_scenario   # the companion peer on a host port of its own

    # THE EMERGENCY STOP, FROM RING 3, END TO END — and it is asserted on the
    # LATCH, not on the stop.
    #
    # the `motor.estop` op was declared in the ABI, exposed by `libsys` and
    # swallowed by `dispatch`'s stub range, so `companion_client` mapped the
    # companion's `FLAG_EMERGENCY` onto two ordinary `motor_speed_typed(cap, 0)`
    # calls. Measured before the fix, with the peer driving again afterwards:
    # the robot kept going at 60% for 101 more commands, and the boot log held
    # no e-stop record of any kind.
    #
    # WHY THE ASSERTION IS ON THE WRITES AFTER, NOT ON A STOP AT THE
    # EMERGENCY. A stop command and a stubbed handler both end at duty 0; that
    # pair has never been able to discriminate. What only a real e-stop
    # produces is a REFUSAL of the next drive: the peer's script ends with a
    # plain 60% command that repeats for the rest of the run, and no wheel may
    # be written above duty 0 after the latch.
    #
    # AND NOT ON THE `[SAFETY]` LINE EITHER. Measured: a handler that stops the
    # wheels but skips `estop_activate()` still prints
    # "motors stopped, envelope latched" — and the robot drove 20 more times.
    # Grepping the console line would have been a false green.
    #
    # What this does NOT cover: that the `SAFETY_ESTOP` record reaches DISK.
    # The durability of that mechanism is pinned by the `[ENVSMOKE] ESTOP
    # DURABLE` self-check; this scenario pins the wiring to it.
    ring3_estop_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 e-stop"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-estop.log"
        local blog="$CI_LOG_DIR/ring3-estop-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        # The ring-3 ELF carries half of this path, so it must be rebuilt too —
        # a stale `companion_client.elf` would test yesterday's userspace against
        # today's kernel and pass either way.
        rm -f $AZOS_OUT/build/companion_client.elf
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img
        # As in `userspace: ring-3 reconnects`: the rebuilt ELF must be the bytes
        # the kernel's seccomp table lists, or autorun refuses it.
        if ! python3 userspace/image_hashes.py --check $AZOS_OUT/build/image_hashes.rs \
                COMPCLI.ELF=$AZOS_OUT/build/companion_client.elf; then
            bad; echo "      the rebuilt COMPCLI.ELF is not the image this kernel was built for:"
            echo "      run make $AZOS_OUT/build/image_hashes.rs, then rebuild the kernel."; return
        fi

        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 20 \
            --serve --emergency --duration 40 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the robot never connected, so no emergency was"
            echo "      ever sent. logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        local estop_line
        estop_line=$(grep -an "\[SAFETY\] ESTOP from ring 3" "$log" 2>/dev/null \
                     | sed -n "1p" | cut -d: -f1)
        if [ -z "$estop_line" ]; then
            bad; echo "      motor.estop never reached the kernel handler —"
            echo "      the emergency was not declared as one."
            grep -a -m4 "ACTSMOKE] ring3" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        # It has to have been DRIVING first, or "stopped" means nothing: the
        # drivetrain loop applied the companion's 60 % on both wheels.
        local drove_before drove_after
        drove_before=$(grep -an "ACTSMOKE] kernel motor id=[01] duty=60" "$log" 2>/dev/null \
                       | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        if [ "$drove_before" -lt 2 ]; then
            bad; echo "      the wheels were never driven before the e-stop"
            echo "      ($drove_before/2 wheels at 60%), so a later stop proves"
            echo "      nothing. logs kept: $log $blog"; return
        fi
        # After it no wheel is written above duty 0, though the peer keeps
        # asking for 60 %: the latch refuses the motion.
        drove_after=$(grep -an "ACTSMOKE] kernel motor id=[01] duty=" "$log" 2>/dev/null \
                      | grep -v "duty=0$" | awk -F: -v n="$estop_line" '$1 > n' | grep -c .)
        if [ "$drove_after" -ne 0 ]; then
            bad; echo "      THE E-STOP DID NOT HOLD: $drove_after wheel writes above duty 0"
            echo "      after it latched."
            echo "      logs kept: $log $blog"; return
        fi

        # THE SAME LATCH THROUGH THE io_ring: the engine
        # submits the companion's command as one `Motor::command` OP_CALL entry and
        # prints each completion as `ioring command status=<s> outcome=<o>
        # flags=<f>`. Served OK before the e-stop, never OK after it, and
        # answered REFUSED (outcome 8) after it.
        if grep -aq "\[companion_client\] FAILED: io_ring" "$log" 2>/dev/null; then
            bad; echo "      companion_client could not create its motor ring:"
            grep -a -m2 "\[companion_client\] FAILED: io_ring" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local ring_before ring_after ring_refused ring_sensors
        ring_before=$(grep -an "\[companion_client\] ioring command status=0 outcome=0 flags=0" "$log" 2>/dev/null \
                      | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        ring_after=$(grep -an "\[companion_client\] ioring command status=0 outcome=0 " "$log" 2>/dev/null \
                     | awk -F: -v n="$estop_line" '$1 > n' | grep -c .)
        ring_refused=$(grep -an "\[companion_client\] ioring command status=0 outcome=8 flags=0" "$log" 2>/dev/null \
                       | awk -F: -v n="$estop_line" '$1 > n' | grep -c .)
        ring_sensors=$(grep -a "\[companion_client\] ioring sensors asked=" "$log" 2>/dev/null \
                       | awk '{ for (i = 1; i <= NF; i++) { if ($i ~ /^asked=/) a = substr($i, 7) + 0; if ($i ~ /^served=/) s = substr($i, 8) + 0 }
                                if (a > 0 && a == s) n++ } END { print n + 0 }')
        if [ "$ring_before" -lt 1 ]; then
            bad; echo "      the io_ring never carried a served command before the e-stop,"
            echo "      so its refusals after it prove nothing. First ring lines:"
            grep -a -m4 "ioring command" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if [ "$ring_after" -ne 0 ]; then
            bad; echo "      THE E-STOP DID NOT HOLD ON THE io_ring: $ring_after commands"
            echo "      were served OK after it latched."
            echo "      logs kept: $log $blog"; return
        fi
        if [ "$ring_refused" -lt 2 ]; then
            bad; echo "      the io_ring commands after the e-stop were not answered REFUSED"
            echo "      ($ring_refused, want >= 2)."
            echo "      logs kept: $log $blog"; return
        fi
        if [ "$ring_sensors" -lt 1 ]; then
            bad; echo "      companion_client's sensor reads through the io_ring were not all served:"
            grep -a -m2 "ioring sensors" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 e-stop" ring3_estop_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: ring3_entropy_refused_scenario 10
gate_rows_ring3_entropy_refused_scenario() {
    # NO FRESH KEYS, NO LINK.
    #
    # The same image booted WITHOUT virtio-rng: the pool stays unseeded, so
    # the kernel-hosted `entropy` endpoint answers NOT_READY (outcome 3) and companion_client, which
    # draws every handshake's ephemeral key from it, refuses to run the link.
    # Anchored on the two lines only the refusal prints — the kernel's
    # one-per-boot `[ENTROPY] REFUSED: ring-3 read` (it also writes the
    # durable SAFETY_ENTROPY_UNSEEDED_REFUSED record) and companion_client's own
    # refusal with the kernel's answer in it — then on the session line's absence.
    #
    # Canary: the handler's `!got` branch disabled, so an
    # unseeded pool hands out its zero buffer as "entropy". See the ENT report.
    ring3_entropy_refused_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 entropy refused"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-noent.log"
        local blog="$CI_LOG_DIR/ring3-noent-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        rm -f $AZOS_OUT/build/companion_client.elf
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img
        if ! python3 userspace/image_hashes.py --check $AZOS_OUT/build/image_hashes.rs \
                COMPCLI.ELF=$AZOS_OUT/build/companion_client.elf; then
            bad; echo "      the rebuilt COMPCLI.ELF is not the image this kernel was built for:"
            echo "      run make $AZOS_OUT/build/image_hashes.rs, then rebuild the kernel."; return
        fi

        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 2 \
            --serve --duration 30 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[ENTROPY\] pool unseeded" "$log" 2>/dev/null; then
            bad; echo "      the pool was not unseeded on this boot, so nothing was tested"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[ENTROPY\] REFUSED: ring-3 read tid=" "$log" 2>/dev/null; then
            bad; echo "      the kernel never refused a ring-3 entropy read on an unseeded pool"
            grep -a -m3 "companion_client\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[companion_client\] entropy refused outcome=3 " "$log" 2>/dev/null; then
            bad; echo "      companion_client did not refuse to run the link on NOT_READY (outcome 3):"
            grep -a -m4 "companion_client\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aq "\[companion_client\] link: Noise_.* session established" "$log" 2>/dev/null; then
            bad; echo "      a session was established with no entropy behind it"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 entropy refused" ring3_entropy_refused_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: net_reset_row 30
gate_rows_usb_hid3_row() {
    # The USB HID class driver placed in ring 3 (Kconfig DRV_USB_HID_PLACEMENT =
    # ring3): HIDDRV.ELF is started from its row, says hello, is offered the
    # keyboard's interface after the kernel's admission (`usb-authorize`), and
    # the keyboard's interface is reported as offered. Written for the test
    # phase; not run yet.
    usb_hid3_row() { # usb_hid3_row <riscv64|aarch64>
        local isa="$1" cfg dsrc table base disk
        printf "  %-26s" "usb: HID driver in ring 3 (${isa})..."
        local log="$ROW_DIR/usb-hid3-$isa.log" kcopy="$ROW_DIR/kernel-usb-hid3-$isa"
        cfg="$ROW_DIR/usb-hid3-$isa.config"
        disk="$ROW_DIR/disk-usb-hid3-$isa.img"
        if [ "$isa" = riscv64 ]; then
            base="$PRIMARY_CONFIG"; dsrc="$AZOS_OUT/build/disk-drv.img"; table="$AZOS_OUT/build/image_hashes.rs"
        else
            base="$AARCH64_CONFIG"; dsrc="$AZOS_OUT/build/disk-aarch64-drv.img"; table="$AZOS_OUT/build/image_hashes_aarch64.rs"
        fi
        python3 tools/build/kconfig_to_cargo.py --select qemu,pci,usb-xhci,CONFIG_DRV_USB_HID_PLACEMENT_RING3=y --out "$cfg" "$base" >/dev/null \
            && grep -qxF CONFIG_USERSPACE_HIDDRV=y "$cfg" \
            && grep -qxF CONFIG_DRV_USB_HID_PLACEMENT_RING3=y "$cfg" || { bad; echo "      the ring-3 HID configuration did not expand"; return; }
        KCONFIG_CONFIG="$cfg" make_disk "$dsrc" "$table" || return
        KCONFIG_CONFIG="$cfg" row_disk "$dsrc" "$disk" || { bad; return; }
        if [ "$isa" = riscv64 ]; then
            KCONFIG_CONFIG="$cfg" kbuild "qemu,pci,usb-xhci" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
        else
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu,pci,usb-xhci" || return; a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
        fi
        KCONFIG_CONFIG="$base" make_disk "$table" || return
        rm -f "$log"
        par_ready
        local dev=(-m 256M -global virtio-mmio.force-legacy=false -drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0)
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        fi
        dev_boot_wait $! "$log" 90 "interface\\(s\\) offered to the ring-3 driver"
        rm -f "$kcopy" "$disk" "$cfg"
        if grep -q 'HIDDRV\] serving' "$log" && grep -q 'USB-HID\] 1 interface(s) offered to the ring-3 driver' "$log"; then ok
        else bad; grep -m3 -E 'HIDDRV|USB-HID|panic' "$log" | sed 's/^/      /'; fi
    }
    par "usb: HID driver in ring 3 (riscv64)" usb_hid3_row riscv64
} # gate rows

# gate-slot: bench_all_41_measurements 20
gate_rows_userspace_a_crashed_ring_3_driver_is_restarted_not_restarted_canary() {
    par_row -s sup_row "userspace: a crashed ring-3 driver is restarted, not-restarted canary" rv \
        "qemu,sup-smoke,supall-canary" NOT-RESTARTED
    par_row -s sup_row "userspace: a crashed ring-3 driver is restarted, hold canary" rv "qemu,sup-smoke" \
        HOLD "canary=manager-hold-skip"
    SUP_SMP=1 par_row -s sup_row "userspace: a crashed ring-3 driver is restarted, one hart" rv "qemu,sup-smoke" PASS
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 40
gate_rows_drivers_ina219_placed_in_kernel() {
    # The INA219 in the kernel placement (same readings
    # as `drivers: INA219 power monitor`), its two canaries, and the topology
    # row key `restart` as the component manager reads it (`drvplace_row`,
    # defined beside the aarch64 rows).
    par_row drvplace_row "drivers: INA219 placed in kernel" rv "qemu,ring3-drv-smoke,ina219-kernel" ina-kernel
    par_row drvplace_row "drivers: INA219 wrong-value canary" rv "qemu,ring3-drv-smoke" ina-wrong
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 70
gate_rows_drivers_buzzer_placed_in_kernel() {
    par_row drvplace_row "drivers: buzzer placed in kernel" rv "qemu,ring3-drv-smoke,buzzer-kernel" buzz-kernel
    # The INA219 as the signed module INA219.AZ in its ring-3 host, and the
    # kernel's refusal of a tampered one (`drvaz_row`, beside the aarch64 rows).
    par_row drvaz_row "drivers: INA219 as a .az module" load
    par_row drvaz_row "drivers: tampered INA219.AZ refused" tamper
    par_row drvaz_row "drivers: topology-signed .az refused" topokey
    par_row drvaz_row "drivers: .az text changed refused" retext
    par_row drvaz_row "drivers: .az writable text refused" wx
    par_row drvaz_row "drivers: .az below its floor refused" rollback
    # The same INA219.AZ loaded into ring 0 (`drvkaz_row`).
    par_row drvkaz_row "drivers: INA219.AZ in ring 0" load
    par_row drvkaz_row "drivers: tampered .az refused in ring 0" tamper
} # gate rows

# gate-slot: input_focus_events_attention_key_ush_isa 20
gate_rows_sh_rg_finds_a_string_in_a_file_ush_isa() {
        # A row of a ported program (third_party/ports), USH_PORT its name: the program's own volume, digest table and
        # kernel, from a configuration with USERSPACE_<name>. The gate's shared volume carries no ported program.
        port_shell_row() { # port_shell_row <ushell_row args>
            local label="$1" isa="$2" feats="$3" port="CONFIG_USERSPACE_${USH_PORT:?}=y" cfg source table base img kern slug
            slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
            cfg="$ROW_DIR/$slug.config"
            img="$ROW_DIR/$slug.img"; kern="$ROW_DIR/$slug.kernel"
            if [ "$isa" = rv ]; then
                base="$PRIMARY_CONFIG"; source="$AZOS_OUT/build/disk-sh.img"; table="$AZOS_OUT/build/image_hashes.rs"
            else
                base="$AARCH64_CONFIG"; source="$AZOS_OUT/build/disk-aarch64-sh.img"; table="$AZOS_OUT/build/image_hashes_aarch64.rs"
            fi
            python3 tools/build/kconfig_to_cargo.py --select "$feats,$port" --out "$cfg" "$base" >/dev/null \
                && grep -qxF "$port" "$cfg" || { bad; echo "      the configuration with $port did not expand"; return; }
            KCONFIG_CONFIG="$cfg" make_disk "$source" "$table" || return
            if [ "$isa" = rv ]; then
                KCONFIG_CONFIG="$cfg" kbuild "$feats" && cp "$KERNEL" "$kern" || return
            else
                AARCH64_CONFIG="$cfg" a64_kbuild "$feats" && cp "$A64_IMG" "$kern" || return
            fi
            KCONFIG_CONFIG="$cfg" row_disk "$source" "$img" || { bad; return; }
            KCONFIG_CONFIG="$base" make_disk "$table" || return
            USH_IMG="$img" USH_KERNEL="$kern" ushell_row "$@"
            rm -f "$img" "$kern" "$cfg"
        }
        # `rg` reads beneath its read-only root. The replacement text can only
        # come from the tool; its no-match exit status also proves the canary ran.
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|command not found" USH_PORT=RG par_row port_shell_row "sh: rg finds a string in a file ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo alpha-ONE > /fat/RGT.TXT
rg -r 'FOUND:\$1' 'alpha-(\w+)' /fat/RGT.TXT
echo rg-exit \$?" 150 \
            "FOUND:ONE" "rg-exit 0"
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|command not found|FOUND:ONE" USH_PORT=RG par_row port_shell_row "sh: rg finds a string in a file canary ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "echo alpha-ONE > /fat/RGT.TXT
rg -r 'FOUND:\$1' 'zeta-(\w+)' /fat/RGT.TXT
echo rg-exit \$?" 150 \
            "rg-exit 1"
} # gate rows

# gate-slot: ext4_a_server_s_short_read_canary_ush_isa 10
gate_rows_ext4_a_server_s_short_read_canary_ush_isa() {
                USH_IMG="$ext4_canary_img" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT" par_row ushell_row "ext4: a server's short read canary ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_FS_EXT4_RING3=y" FAIL \
                    "$ext4_script" 200 "1000 3000 15000"
} # gate rows

# gate-slot: linux_hosted_by_the_ring_3_runtime_ush_isa 10
gate_rows_linux_hosted_by_the_ring_3_runtime_ush_isa() {
            USH_KERNEL="$lx_rt_k" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|lx: .* FAIL|SECCOMP" par_row ushell_row "linux: hosted by the ring-3 runtime ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log" PASS \
                "$lx_rt_script" 150 "${lx_rt_markers[@]}"
            USH_KERNEL="$lx_rt_kc" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: hosted spawn canary, no startup block ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log,hosted-startup-canary" FAIL \
                "$lx_rt_script" 150 "${lx_rt_markers[@]}"
} # gate rows

# gate-slot: linux_runtime_gap_canary_gap_answers_enosys_ush_isa 10
gate_rows_linux_runtime_gap_canary_gap_answers_enosys_ush_isa() {
                    USH_KERNEL="$lx_rt_kg" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|SECCOMP" par_row ushell_row "linux: runtime gap canary $gap answers ENOSYS ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log" PASS \
                        "$lx_rt_script" 150 "hosted by the ring-3 runtime" "lx: rt: getpid ok" "lx: rt: ${gap} FAIL" "lx: rt: unanswered call ok"
} # gate rows

# gate-slot: userspace_ipc 20
gate_rows_rv_masked_ipctest() {
    rv_masked_ipctest() {
        local label="riscv64 ipctest masked handles" cfg="$ROW_DIR/rv-mask.config"
        cap_mask_cfg "$KCONFIG_CONFIG" "$cfg" || { bad; return; }
        KCONFIG_CONFIG="$cfg" kbuild qemu || { bad; return; }
        row_disk "$AZOS_OUT/build/disk-ipctest.img" "$ROW_DIR/disk.img" || { bad; echo "      could not copy the disk image"; return; }
        CI_LOG_DIR="$ROW_DIR" qemu_run "$label" "IPCTEST] ALL PASSED" 180 \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$ROW_DIR/disk.img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
    }
    par "riscv64 ipctest masked handles" rv_masked_ipctest
    rv_group_ipctest() {
        local label="riscv64 ipctest server groups" cfg="$ROW_DIR/rv-group.config"
        ipc_group_cfg "$KCONFIG_CONFIG" "$cfg" || { bad; return; }
        KCONFIG_CONFIG="$cfg" kbuild qemu || { bad; return; }
        row_disk "$AZOS_OUT/build/disk-ipctest.img" "$ROW_DIR/disk.img" || { bad; echo "      could not copy the disk image"; return; }
        CI_LOG_DIR="$ROW_DIR" qemu_run "$label" "$IPC_GROUP_LINE" 180 \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$ROW_DIR/disk.img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
    }
    par "riscv64 ipctest server groups" rv_group_ipctest
} # gate rows

# gate-slot: x86_user_shell_row 61
gate_rows_x86_64_ipctest_masked_handles() {
    par "x86_64 ipctest masked handles" x86_autorun_row ipctest masked
    par "x86_64 ipctest server groups" x86_autorun_row ipctest groups
} # gate rows

# gate-slot: domain_host_row 830
gate_rows_irq_shared_bindings() {
# The ipc suite's own cell has IRQ_INTX_SHARE off: its sharer tests run, and break, only with the option on.
host_job opt_host_row "irq: shared bindings with the option on" ipc-tests CONFIG_IRQ_INTX_SHARE=y irq_shared::tests
host_job opt_canary_row "irq: shared binding delivered to all canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-mediator-deliver-all-canary only_the_raiser_is_queued
host_job opt_canary_row "irq: false claim keeps the binding canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-false-claim-keeps-line-canary false_claim_costs_the_binding
host_job opt_canary_row "irq: late answer of a left owner canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-ack-ignores-owner-canary late_answer_spares_new_owner
host_job opt_canary_row "irq: tick between join and store canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-ack-ignores-owner-canary tick_between_join_and_store
host_job opt_canary_row "irq: failed bind frees a held place canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-failed-bind-frees-place-canary failed_bind_keeps_other_place
host_job opt_canary_row "irq: old event to the new owner canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-serve-by-function-canary new_owner_spared_old_event
host_job opt_canary_row "irq: shared line left behind at offline canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-move-skips-line-canary offline_moves_the_shared_line
host_job opt_canary_row "irq: eject by owner canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-eject-by-owner-canary rebind_survives_the_eject
host_job opt_canary_row "irq: one eject per tick canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-eject-one-per-tick-canary false_claim_burst_all_go
host_job opt_canary_row "irq: vector id taken for a line canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y msi-dispatch-takes-sharer-canary vector_is_not_a_line
host_job opt_canary_row "irq: sharer of a gone device untold canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-gone-untold-canary gone_device_tells_its_sharer
host_job opt_canary_row "irq: slot of a gone device joined canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-gone-slot-joins-canary bind_meets_a_leaving_device
host_job opt_canary_row "irq: slot of a gone device reused early canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-gone-slot-early-canary bind_meets_a_leaving_device
host_job opt_canary_row "irq: shared bind without its seed canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-open-without-seed-canary open_needs_the_seed
host_job opt_canary_row "irq: shared line routed before its seed canary" ipc-tests CONFIG_IRQ_INTX_SHARE=y intx-route-before-seed-canary open_needs_the_seed
host_job mutant_row "irq: bind gone cpu stays attached canary" bind-gone-cpu-stays-attached
host_job mutant_row "irq: line routed before its seed canary" line-routed-before-seed
host_job mutant_row "irq: slot capability outlives its device canary" cap-slot-no-line
host_job mutant_row "irq: slot capability moves past the walk canary" cap-slot-moves-in-walk
} # gate rows

# gate-slot: userspace_abi_conformance 30
gate_rows_ntest_rv() {
# ntest: the native system from ring 3 (NTEST.ELF autorun, four CPUs). Each ISA's row is judged by the program's last
# line, which states how many checks passed: a check added, gone or no longer reached changes the count, and the count
# changes in the rv, arm and x86 rows in the same commit as the check.
make_disk "$AZOS_OUT/build/disk-ntest.img"
par_row qemu_run "ntest: native system from ring 3 (rv)" "NTEST] done: 162 ok, 0 failed" 420 \
    -smp 4 -global virtio-mmio.force-legacy=false \
    -drive file=$AZOS_OUT/build/disk-ntest.img,if=none,format=raw,id=hd0 \
    -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: aarch64_ipctest_row 20
gate_rows_aarch64_ntest_row() {
# ntest on aarch64, and its canaries:
#   ntest: native system from ring 3 (arm)            every check, none failed
#   ntest: native system from ring 3 canary (arm)     `canary=call-timeout-strands-caps`: a call that times out in the
#                                                     queue keeps the capability it moved; that check alone fails
#   ntest: cow break canary (arm)                     feature `memobj-cow-no-break-canary`: a clone's write mapping keeps
#                                                     the frame it shares; the clone checks fail
#   ntest: rt own cpu canary (arm)                    feature `rt-admit-own-cpu-canary`: a real-time thread is asked for on
#                                                     its own CPU alone, so some are refused with others free
#   ntest: schedctl move canary (arm)                 feature `schedctl-no-move-canary`: SYS_SCHEDCTL answers 0 and moves
#                                                     nothing; the real-time checks fail
#   ntest: ended rt thread owes nothing canary (arm)  `canary=rt-ended-owes-nothing`: the share of a thread that ended is
#                                                     free at once, so the next one runs beside what is left of it
# A canary that turns several checks red states the count and that at least one failed, with the one named.
aarch64_ntest_row() { # aarch64_ntest_row <label> <features> <checks> <failed, or + for at least one> [runtime canary] [failing check]
    local label="$1" feats="$2" checks="$3" want_fail="$4" canary="${5:-}" failing="${6:-}"
    local log="$ROW_DIR/console.log" img_copy="$ROW_DIR/kernel.img" disk_copy="$ROW_DIR/disk.img"
    printf "  %-26s" "${label}..."
    if ! a64_kbuild "$feats"; then
        bad; echo "      aarch64 kernel (--features $feats) did not build"; return
    fi
    if ! try_disk "$AZOS_OUT/build/disk-aarch64-ntest.img"; then
        bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ntest.img"; return
    fi
    cp "$A64_IMG" "$img_copy" || { bad; echo "      could not copy the kernel image"; return; }
    row_disk "$AZOS_OUT/build/disk-aarch64-ntest.img" "$disk_copy" || { bad; echo "      could not copy the disk image"; return; }
    local -a app=()
    [ -n "$canary" ] && app=(-append "canary=$canary")
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
        -kernel "$img_copy" ${app[@]+"${app[@]}"} \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 420 ]; do
        grep -aq "NTEST\] done: " "$log" 2>/dev/null && break
        grep -aqE "AARCH64-TRAP\] unhandled|KERNEL PANIC" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "${img_copy:?}" "${disk_copy:?}"
    local last got_ok got_fail
    last="$(grep -a '\[NTEST\]' "$log" | tr -d '\r' | sed -n '$p')"
    got_ok="$(printf '%s\n' "$last" | sed -n 's/^\[NTEST\] done: \([0-9]*\) ok, \([0-9]*\) failed$/\1/p')"
    got_fail="$(printf '%s\n' "$last" | sed -n 's/^\[NTEST\] done: \([0-9]*\) ok, \([0-9]*\) failed$/\2/p')"
    local counted=0
    if [ -n "$got_ok" ] && [ $((got_ok + got_fail)) -eq "$checks" ]; then
        if [ "$want_fail" = "+" ]; then
            [ "$got_fail" -ge 1 ] && counted=1
        elif [ "$got_fail" -eq "$want_fail" ]; then
            counted=1
        fi
    fi
    if [ "$counted" != 1 ]; then
        bad; echo "      last line '${last:-none}', want $checks checks, failed: $want_fail"
        grep -a '\[NTEST\]  FAIL  ' "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if [ -n "$failing" ] && ! grep -aqF "[NTEST]  FAIL  $failing rc=" "$log"; then
        bad; echo "      the canary did not fail '$failing'"; echo "      log kept: $log"; return
    fi
    ok; rm -f "${log:?}"
}
par "ntest: native system from ring 3 (arm)" aarch64_ntest_row "ntest: native system from ring 3 (arm)" qemu 162 0
par "ntest: native system from ring 3 canary (arm)" aarch64_ntest_row "ntest: native system from ring 3 canary (arm)" qemu 162 1 \
    call-timeout-strands-caps "ipc: the capability it moved is back in the caller"
par "ntest: cow break canary (arm)" aarch64_ntest_row "ntest: cow break canary (arm)" qemu,memobj-cow-no-break-canary 162 + \
    "" "memory: a clone and its source never see each other's stores"
par "ntest: schedctl move canary (arm)" aarch64_ntest_row "ntest: schedctl move canary (arm)" qemu,schedctl-no-move-canary 162 + \
    "" "sched: an admitted rt thread reads back as rt (fair is Busy)"
par "ntest: rt own cpu canary (arm)" aarch64_ntest_row "ntest: rt own cpu canary (arm)" qemu,rt-admit-own-cpu-canary 162 + \
    "" "sched: rt threads fill every cpu at the first call"
par "ntest: ended rt thread owes nothing canary (arm)" aarch64_ntest_row "ntest: ended rt thread owes nothing canary (arm)" qemu 162 + \
    rt-ended-owes-nothing "sched: the share of an rt thread that spent its budget and ended is Busy, and free within a period"
} # gate rows

# gate-slot: x86_user_shell_row 64
gate_rows_x86_ntest_row() {
# ntest on x86_64: the verdict of the arm row.
x86_ntest_row() {
    local label="ntest: native system from ring 3 (x86)" want="[NTEST] done: 162 ok, 0 failed"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/x86-ntest.log" kimg="$CI_LOG_DIR/kernel-x86-ntest" disk="$CI_LOG_DIR/disk-x86-ntest.img"
    x86_disk_prep "$AZOS_OUT/build/disk-x86_64-ntest.img" "$kimg" "$disk" "" || return
    par_ready
    x86_qemu "$kimg" "$log" 420 'NTEST\] done: |KERNEL PANIC' -smp 4 \
        -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
        || { rm -f "${kimg:?}" "$kimg.features" "${disk:?}"; return; }
    rm -f "${kimg:?}" "$kimg.features" "${disk:?}"
    local last
    last="$(grep -a '\[NTEST\]' "$log" | tr -d '\r' | sed -n '$p')"
    if [ "$last" != "$want" ]; then
        bad; echo "      last line '${last:-none}', want '$want'"
        grep -a '\[NTEST\]  FAIL  ' "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "${log:?}"
}
par "ntest: native system from ring 3 (x86)" x86_ntest_row
} # gate rows

# gate-slot: entropy_process_row 20
gate_rows_ring_abitest() {
ring_abitest() { # <label> <ISA>
    local isa="$2" base="$ROW_DIR/ring-$2" cfg="$ROW_DIR/server.config" src sel ram
    local ENTSEED_RV_KERNEL="$base.kernel" ENTSEED_A64_IMG="$base.kernel"
    local stop='\[ABITEST\] (ALL PASSED|FAILED:)'
    printf "  %-26s" "${1}..."
    gate_config "server-server-${isa}-dev+qemu" "$cfg" CONFIG_IORING_REGBUFS=y || { bad; return; }
    ram="$(kconf_val "$cfg" RAM_SIZE)M"
    sel="sqpoll-bench,ipc-endpoint-canary,CONFIG_IORING_SQPOLL=y"
    case "$isa" in
        riscv64) src="$AZOS_OUT/build/disk-abitest.img"
            KCONFIG_CONFIG="$cfg" kbuild "qemu,$sel" && cp "$KERNEL" "$base.kernel" ;;
        aarch64) src="$AZOS_OUT/build/disk-aarch64-abitest.img"
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu,$sel" && cp "$A64_IMG" "$base.kernel" ;;
        x86_64) src="$AZOS_OUT/build/disk-x86_64-abitest.img"
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg X86_64_KCONFIG=$base.expanded" x86_kbuild "$sel" "$base.kernel" ;;
    esac || { bad; return; }
    make_disk "$src" && cp "$src" "$base.img" && printf B | mcopy -o -i "$base.img" - ::RING.TST || { bad; return; }
    par_ready
    if [ "$isa" = x86_64 ]; then
        x86_qemu "$base.kernel" "$base.log" 150 "$stop|KERNEL PANIC" -smp 2 -m "$ram" \
            -global virtio-mmio.force-legacy=false -drive "file=$base.img,if=none,format=raw,id=d0" \
            -device virtio-blk-device,drive=d0 -device virtio-rng-device || return
    else
        entseed_boot "$isa" "$base.img" "$base.log" yes "$stop" 300 "" "" "$ram"
    fi
    rm -f "$base.img" "$base.kernel" "$base.kernel.features"
    local check
    for check in "worker releases closed ring" "spawned row starts poller" "registered buffer reads marker"; do
        grep -aqF "[ABITEST]   ok   $check" "$base.log" || { bad; echo "      missing '$check' in $base.log"; return; }
    done
    if grep -aqF '[ABITEST] ALL PASSED' "$base.log" && ! grep -aqE 'KERNEL PANIC|\[FATAL\]|\[ABITEST\]  FAIL' "$base.log"; then
        ok; rm -f "$base.log"
    else
        bad; echo "      ring checks failed: $base.log"
    fi
}
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 41
gate_rows_rv_server_ring() {
    par_row ring_abitest "riscv64: server ring ABI" riscv64
} # gate rows

# gate-slot: aarch64_watchdog_wired 31
gate_rows_arm_server_ring() {
    par_row ring_abitest "aarch64: server ring ABI" aarch64
} # gate rows

# gate-slot: x86_user_shell_row 66
gate_rows_x86_server_ring() {
    par_row ring_abitest "x86_64: server ring ABI" x86_64
} # gate rows

# gate-slot: aarch64_abitest_row 20
gate_rows_file_moved_by_ipc_canary() {
# abitest `check_file_moved_by_ipc_outlives_its_sender`: a child (ABICHILD.ELF `file-back`) opens a file, moves it to
# abitest by a call and is reaped; the file must still read its bytes. The plain check runs in every abitest boot and is
# counted by `abitest_verdict`. Canary `file-move-no-restamp-canary`: the label stays the sender's, so the file closes
# with it and that check fails. One boot.
file_moved_canary_row() { # file_moved_canary_row <label>
    local label="$1" log="$ROW_DIR/console.log" check="file move: after its sender is reaped, the moved file reads its bytes"
    printf "  %-26s" "${label}..."
    if ! a64_kbuild "qemu,azos_syscall/file-move-no-restamp-canary"; then
        bad; echo "      aarch64 kernel with file-move-no-restamp-canary did not build"; return
    fi
    local img_copy="$ROW_DIR/kernel.img" disk_copy="$ROW_DIR/disk.img"
    cp "$A64_IMG" "$img_copy"
    row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$disk_copy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        grep -aqE 'ABITEST\] (ALL PASSED|FAILED: [0-9]+ check)|AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "${img_copy:?}" "${disk_copy:?}"
    tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
    local why="" fails
    fails="$(grep -a '\[ABITEST\]  FAIL  ' "$log" | sed 's/^\[ABITEST\]  FAIL  //; s/ rc=.*//')"
    if grep -aqE 'AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log"; then why="$(grep -aE 'AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log" | sed -n 1p)"
    elif grep -aqF '[ABITEST] ALL PASSED' "$log"; then why="abitest passed every check: the moved file outlived its sender with its label left behind"
    elif ! grep -aqE 'ABITEST\] FAILED: [0-9]+ check' "$log"; then why="abitest never printed its closing line (ALL PASSED or FAILED: N)"
    elif ! printf '%s\n' "$fails" | grep -qxF "$check"; then why="the moved file still read after its sender was reaped; failed instead: $(printf '%s\n' "$fails" | sed -n 1,4p | tr '\n' ';')"
    fi
    if [ -z "$why" ]; then ok; echo "      canary failed as it must: [$check]"; rm -f "${log:?}"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "ipc: file moved by a call outlives its sender canary (arm)" file_moved_canary_row "ipc: file moved by a call outlives its sender canary (arm)"
} # gate rows
