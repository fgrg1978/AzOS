# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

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
#   swap-kept    swap-lost's canary: `swap-flip-old-kept` too, so the lost
#                flip stops only the successor. Must fail on `the old server
#                tid=.. still runs`, after the lost flip's line.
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
        # The kept server fills its row's one place, so the restart is what names it, at the latest.
        swap-kept) until="\[SWAPLOST\] (PASS|FAIL)|\[SUP\] gave up on /fat/COMPMGR"; canary_arg="canary=swap-flip-kill,swap-flip-old-kept" ;;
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
        swap-kept)
            grep -aqE "\[SWAPLOST\] FAIL the old server tid=[0-9]+ still runs after its successor tid=[0-9]+ died in the flip|spawn REFUSED: COMPMGR.ELF -- its row already has 1 of 1 live instance" "$log" \
                || why="the canary did not fail on the old server left running"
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
