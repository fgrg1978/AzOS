# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: noext_host_row 570
gate_rows_nvme_a_flush_with_a_declared_cache_is_not_nothing_canary_devhost() {
host_job host_canary_row "devices: resets counted for the boot canary" drv-api-tests recovery-per-boot-canary \
    far_faults_never_add_up
} # gate rows

# gate-slot: sysimage_row 20
gate_rows_ramfb_slid_row() {
# ── ramfb on a slid kernel (riscv64, DRV_DISPLAY_RAMFB) ──────────────────
#
# QEMU's ramfb reads guest physical memory: the framebuffer address and the
# fw_cfg DMA descriptor and payload it is handed must be physical addresses,
# and a `.bss` symbol's address is not one once KASLR slid the image into the
# upper half. The row builds the slid riscv64 image (tools/image/kaslr_image.sh)
# with `ramfb`, boots it once (the riscv64 launcher gives it the slide's seed) with
# `-device ramfb` and wants: the image slid,
# `[RAMFB] configured` (the device cleared the descriptor's control word: it
# read the descriptor), and the configured address below the image base (a
# physical address, not an image one), the same address on the `[FB] ramfb`
# line. Canary (`ramfb-va-canary`, built apart): the framebuffer's virtual
# address again; the address check must then fail.
ramfb_slid_row() { # ramfb_slid_row <pass|canary>
    local want="$1" feats=ramfb label="display: ramfb on a slid kernel (rv)" img out log pid i=0 base addr fb why=""
    [ "$want" = canary ] && { feats=ramfb-va-canary; label="display: ramfb slid canary (rv)"; }
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/ramfb-slid-$want.out"; log="$CI_LOG_DIR/ramfb-slid-$want.log"
    if ! img="$(KASLR_EXTRA_FEATURES="$feats" "$REPO_ROOT/tools/image/kaslr_image.sh" riscv64 slid "$AZOS_OUT/build/kaslr-riscv64-$feats" 2>"$out.build")"; then
        bad; echo "      the slid $feats image did not build — log kept: $out.build"; return
    fi
    par_ready
    rm -f "$log"
    "$QEMU_RV" -machine virt -nographic -bios default -m 256M -smp 2 -kernel "$img" -device ramfb </dev/null >"$log" 2>&1 &
    pid=$!
    while [ "$i" -lt 180 ] && kill -0 "$pid" 2>/dev/null; do
        tr -d '\r' <"$log" | grep -aqE '^\[FB\] (ramfb|no framebuffer)|^\[RAMFB\] .*(failed|no DMA|not found)|KERNEL PANIC|\[FATAL\]' && break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; sleep 0.2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    base="$(tr -d '\r' <"$log" | sed -n -E 's/^\[KASLR\] image slid to (0x[0-9a-f]+),.*/\1/p' | sed -n 1p)"
    addr="$(tr -d '\r' <"$log" | sed -n -E 's/^\[RAMFB\] configured: [0-9]+x[0-9]+ @ (0x[0-9a-f]+),.*/\1/p' | sed -n 1p)"
    fb="$(tr -d '\r' <"$log" | sed -n -E 's/^\[FB\] ramfb .* at (0x[0-9a-f]+), .*/\1/p' | sed -n 1p)"
    if [ -z "$base" ]; then why="the image did not slide (no \"[KASLR] image slid to\" line)"
    elif [ -z "$addr" ]; then why="ramfb was not configured: $(tr -d '\r' <"$log" | grep -a '^\[RAMFB\]' | sed -n 1p)"
    elif ! python3 -c 'import sys; sys.exit(0 if int(sys.argv[1], 16) < int(sys.argv[2], 16) else 1)' "$addr" "$base"; then
        why="the device was handed $addr, an image address (image at $base), not a physical one"
    elif [ "$fb" != "$addr" ]; then why="the [FB] line names ${fb:-no address}, ramfb was handed $addr"
    fi
    if [ "$want" = canary ]; then
        if [ -n "$why" ] && [ -n "$base" ]; then ok; rm -f "$log" "$out.build"
        else bad; echo "      canary did not bite: the virtual address passed the row${why:+ ($why)} — log kept: $log"; fi
        return
    fi
    if [ -n "$why" ]; then bad; echo "      $why — log kept: $log"; return; fi
    ok; rm -f "$log" "$out.build"
}
par "display: ramfb on a slid kernel (rv)" ramfb_slid_row pass
par "display: ramfb slid canary (rv)" ramfb_slid_row canary
} # gate rows

# gate-slot: hyp_r10_msi_through_the_monitor_s_its_arm 10
gate_rows_hyp_r10_msi_through_the_monitor_s_its_arm() {
HYP_QEMU="$R10_NET" HYP_WAIT='ITS\] LPI vector 1 delivered|AARCH64-TRAP\] unhandled' \
par "hyp: R10 msi through the monitor's its (arm)" hyp_monitor_row "hyp: R10 msi through the monitor's its (arm)" "hyp-monitor-row,pci" pass \
    "[ITS] enabled: base=0x8080000" "[ITS] LPI vector 1 delivered"
HYP_QEMU="$R10_NET" HYP_WAIT='ITS\] LPI vector 1 delivered|AARCH64-TRAP\] unhandled|delivery FAILED' \
par "hyp: R10 its skip-mapti canary (arm)" hyp_monitor_row "hyp: R10 its skip-mapti canary (arm)" "hyp-its-skip-mapti-canary,pci" canary \
    "[ITS] LPI vector 1 delivered"
} # gate rows

# gate-slot: pl011_rx_irq_row 10
gate_rows_pl011_rx_irq_row() {
# ── aarch64: PL011 console RX on interrupts ─────────────────────────
#
# riscv64's UART RX has been interrupt-driven (PLIC/APLIC -> `uart::irq_handler`
# -> ring) for a long time; the aarch64 PL011 was polled. `boot_hooks::console_irq`
# now reads the PL011's `interrupts` from the DTB (QEMU virt: SPI 1 -> INTID
# 33), routes that SPI to the boot hart (GICD_IROUTER from MPIDR_EL1), enables
# it, and unmasks RX/RX-timeout in the PL011; `handle_irq` drains the FIFO into
# the ring and wakes the parked shell. Input is PACED, one byte per 50 ms, as
# in the AIA row (never a flood: one IRQ per byte with no line rate made that
# row's boot bimodal). The number is read back and must be > 0.
#
# Canary (hand-run): `--features qemu,pl011-rx-irq-canary` leaves the
# PL011's RX interrupt masked (GIC side still routed and enabled). The shell
# still answers by polling, and this row goes red on the count, "delivered 0
# time(s)".
pl011_rx_irq_row() {
    local label="aarch64 pl011 rx irq count"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/pl011-rx-irq.log" kcopy="$CI_LOG_DIR/pl011-rx-irq-kernel"
    rm -f "$log" "$kcopy"
    if [ ! -f "$A64_IMG" ]; then bad; echo "      not built: $A64_IMG"; return; fi
    cp "$A64_IMG" "$kcopy"
    par_ready
    pl011_paced_input() { while :; do printf x || break; sleep 0.05; done; }
    pl011_paced_input 2>/dev/null | "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 \
        -nographic -kernel "$kcopy" >"$log" 2>&1 &
    local qpid=$! i=0
    while [ "$i" -lt 90 ]; do
        grep -aqE "\[IRQ\] PL011 (INTID [0-9]+ \(uart\) delivered|RX interrupt not wired)" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$qpid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
    rm -f "$kcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel crashed — log kept: $log"; return
    fi
    if ! grep -aqE "\[IRQ\] PL011 0x9000000: DTB INTID 33 \(level\) .* enabled=true" "$log"; then
        bad; echo "      the PL011 SPI was not derived/routed/enabled (want DTB INTID 33, level, enabled=true):"
        grep -a "\[IRQ\] PL011\|\[IRQ\] no PL011" "$log" | tr -d '\r' | sed 's/^/      /'
        echo "      log kept: $log"; return
    fi
    if grep -aqE "\[IRQ\] PL011 INTID 33 \(uart\) delivered [1-9][0-9]* time" "$log"; then
        ok; echo "      $(grep -a "\[IRQ\] PL011 INTID" "$log" | tr -d '\r')"; rm -f "$log"
    else
        bad; echo "      paced input, but no PL011 RX interrupt was counted:"
        grep -a "\[IRQ\] PL011" "$log" | tr -d '\r' | sed 's/^/      /'
        echo "      log kept: $log"
    fi
}
par "aarch64 pl011 rx irq count" pl011_rx_irq_row
} # gate rows

# gate-slot: supall_row 10
gate_rows_supall_row() {
# ── what the kernel itself starts is supervised (both ISAs) ────────
#
# Only the autorun image used to be supervised; the images the kernel
# spawns because the system declares them died once, unsupervised and
# unrecorded. They go through `drv_supervisor::spawn_supervised` and are
# supervised from their start, under the same policy (SUP_RESTART_BURST
# restarts within SUP_RESTART_INTERVAL_S, on failure only). The `start = true`
# rows are the component manager's now (`userspace/services/compmgr`, its
# policy host-tested in `tests/host/compmgr-tests`), the ring-3 host of the
# buzzer included; the kernel keeps the manager itself and the ML service.
# `supall-smoke` (`drv_supervisor::supall`): the buzzer is stopped (137) and
# the component manager must restart it: a new task must own
# `endpoint.buzzer` and answer `buzzer_off`. `[SUPALL] FAIL` is a verdict.
# Canary: `supall-canary` (the manager is shown every row as `restart = no`)
# fails on `[SUPALL] FAIL buzzer not restarted`, which only a driver that
# never came back prints. Boots a copy of
# the drv disk as built (`.pristine` on riscv64; rebuilt on aarch64), so
# earlier boots of that disk cannot push this one into safe mode.
supall_row() { # <label> <isa: rv|arm> <extra features, comma-led or empty> <expect: PASS|FAIL>
    local label="$1" isa="$2" extra="$3" expect="$4"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img"
    if [ "$isa" = "rv" ]; then
        if ! kbuild "qemu,supall-smoke$extra"; then
            bad; echo "      riscv64 kernel (qemu,supall-smoke$extra) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-drv.img "$img"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu,supall-smoke$extra"; then
            bad; echo "      aarch64 kernel (qemu,supall-smoke$extra) did not build"; return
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
        grep -aqE "\[SUPALL\] (PASS|FAIL)" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img"; [ -n "$kimg" ] && rm -f "$kimg"

    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      kernel panic or fatal exception:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local verdict
    verdict="$(grep -a "\[SUPALL\] \(PASS\|FAIL\)" "$log" | tr -d '\r' | sed -n '1p')"
    if [ "$expect" = "FAIL" ]; then
        case "$verdict" in
            "[SUPALL] FAIL buzzer not restarted"*) ok; rm -f "$log" ;;
            *) bad; echo "      the canary did not fail on the not-restarted line: '${verdict:-no verdict}'"
               echo "      log kept: $log" ;;
        esac
        return
    fi
    case "$verdict" in
        "[SUPALL] PASS"*) ok; rm -f "$log" ;;
        *) bad; echo "      ${verdict:-no [SUPALL] verdict within 240 s}"
           grep -a "\[SUPALL\]\|\[SUP\]\|DRVLAUNCH" "$log" | tr -d '\r' | sed -n '1,14p' \
               | sed 's|^|        |'
           echo "      log kept: $log" ;;
    esac
}
# `hung_row` (Kconfig HUNG_DETECT, `drv_supervisor::hung_act`): the hung-task
# detector's action end to end, through the watchdog's own pass. The ring-3 buzzer
# driver is hung and a client's call waits for it; after HUNG_TASK_TIMEOUT_MS
# (1 s here) the pass reports the call and the build's HUNG_ACTION must follow:
# `restart` stops the driver and the component manager brings a new one up,
# `safe stop` latches the e-stop (and, in a second boot of the same disk, the
# latch is restored from the durable record, action 15). The canary
# (`canary=hung-action-skip`) reports and does not act: the row must fail on
# `[HUNGACT] FAIL`. The kernel is built from a copy of the defconfig that sets
# the action; the drv disk is a fresh copy, as `supall_row`'s. A boot has HUNG_ROW_S seconds
# (default 240; a slow host sets more), and the guest gets all but the last 80, which the
# report and the action need, to bring its driver up (`hung_setup_s=`).
hung_row() { # <label> <isa: rv|arm> <action: RESTART|SAFE_STOP> <canary: yes|no>
    local label="$1" isa="$2" action="$3" canary="$4"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" log2="$CI_LOG_DIR/${tag}-2.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    local cfg defc="" feats="qemu,hung-smoke"
    local secs="${HUNG_ROW_S:-240}"
    local append="hung_setup_s=$((secs - 80))"
    [ "$canary" = yes ] && append="$append canary=hung-action-skip"
    local -a app=(-append "$append")
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$log2" "$img"
    defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$feats")"
    cfg="$(cd "$CI_LOG_DIR" && pwd)/${tag}.config"
    cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
    printf 'CONFIG_HUNG_ACTION_%s=y\nCONFIG_HUNG_TASK_TIMEOUT_MS=1000\n' "$action" >>"$cfg"
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
        || ! grep -q "^CONFIG_HUNG_ACTION_${action}=y\$" "$cfg" || ! grep -q '^CONFIG_HUNG_TASK_TIMEOUT_MS=1000$' "$cfg"; then
        bad; echo "      $cfg: olddefconfig lost HUNG_ACTION_$action or the 1 s timeout"; return
    fi
    if [ "$isa" = rv ]; then
        if ! KCONFIG_CONFIG="$cfg" kbuild "$feats"; then
            bad; echo "      riscv64 kernel ($feats, HUNG_ACTION_$action) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-drv.img "$img"
    else
        if ! AARCH64_CONFIG="$cfg" a64_kbuild "$feats"; then
            bad; echo "      aarch64 kernel ($feats, HUNG_ACTION_$action) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$img" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.img"
        cp "$A64_IMG" "$kimg"
    fi
    hung_boot() { # <log> <stop pattern>: one boot of $img until the pattern, a panic, or $secs s
        local out="$1" pat="$2" pid i=0
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 ${app[@]+"${app[@]}"} \
                -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$out" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
                -kernel "$kimg" ${app[@]+"${app[@]}"} \
                -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$out" 2>&1 &
        fi
        pid=$!
        while [ "$i" -lt $((secs * 2)) ]; do
            grep -aqE "$pat" "$out" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$out" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    }
    par_ready
    hung_boot "$log" '\[HUNGACT\] (PASS|FAIL)'
    local verdict why=""
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        why="kernel panic or fatal exception: $(grep -aiE -m1 'panic|\[FATAL\]|AARCH64-TRAP' "$log")"
    fi
    verdict="$(grep -a "\[HUNGACT\] \(PASS\|FAIL\)" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$why" ] && ! grep -aq "\[HUNG\] task blocked on a call" "$log" 2>/dev/null; then
        why="the pass never reported the waiting call ([HUNG] line missing)"
    fi
    if [ -z "$why" ] && [ "$canary" = yes ]; then
        case "$verdict" in
            "[HUNGACT] FAIL: action "*) ;;
            *) why="the canary did not fail the row: '${verdict:-no verdict}'" ;;
        esac
    elif [ -z "$why" ]; then
        case "$verdict" in
            "[HUNGACT] PASS"*) ;;
            *) why="${verdict:-no [HUNGACT] verdict within $secs s}" ;;
        esac
    fi
    if [ -z "$why" ] && [ "$canary" = no ] && [ "$action" = SAFE_STOP ]; then
        # The record reached the medium, and a second boot of the same disk
        # starts latched from it.
        if ! grep -aq "SAFETY\] ESTOP record durable (action 15)" "$log" 2>/dev/null; then
            why="the latching record (action 15) was never acknowledged durable"
        else
            hung_boot "$log2" 'SAFETY\] ESTOP restored|booting released'
            grep -aq "SAFETY\] ESTOP restored: the last session ended latched (action 15)" "$log2" 2>/dev/null \
                || why="boot 2 did not restore the latch from the action-15 record: $(grep -a -m2 'SAFETY\] ESTOP' "$log2" | tr -d '\r')"
        fi
    fi
    rm -f "$img"; [ -n "$kimg" ] && rm -f "$kimg"
    if [ -n "$why" ]; then
        bad; echo "      $why"
        grep -a "\[HUNG\]\|\[HUNGACT\]\|\[SUP\]\|\[SAFETY\]" "$log" | tr -d '\r' | sed -n '1,10p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$log2"
}
par "aarch64 moving driver supervised" supall_row "aarch64 moving driver supervised" arm "" PASS
par "hung: restart action (arm)" hung_row "hung: restart action (arm)" arm RESTART no
par "hung: restart action, canary (arm)" hung_row "hung: restart action, canary (arm)" arm RESTART yes
} # gate rows

# gate-slot: aarch64_restart_no 10
gate_rows_aarch64_restart_no() {
par "aarch64 restart = no" drvplace_row "aarch64 restart = no" arm "qemu,restart-smoke" restart
} # gate rows

# gate-slot: aarch64_restart_key_canary 10
gate_rows_aarch64_restart_key_canary() {
par "aarch64 restart key canary" drvplace_row "aarch64 restart key canary" arm "qemu,restart-canary" restart-canary
} # gate rows

# gate-slot: console_splice_row 20
gate_rows_aarch64_console_no_splice() {
par "aarch64 console: no splice" console_splice_row "aarch64 console: no splice"   arm 2
} # gate rows

# gate-slot: console_tx_row 20
gate_rows_console_tx_sync_canary() {
par "console: tx-sync canary" console_tx_row "console: tx-sync canary"       rv  2 sync
par "aarch64 console: tx-sync can." console_tx_row "aarch64 console: tx-sync can." arm 2 sync
} # gate rows

# gate-slot: aarch64_guard_fault_row 30
gate_rows_aarch64_console_route_row() {
# ── aarch64: ring-3 writes really go through the Console abstraction ───────
#
# **This row exists because the property is otherwise UNTESTABLE.**
# `uart::console_write` falls back to the direct path when nothing is
# registered — a correctness property, since an early-boot ring-3 write must
# still reach the wire — which means a build with the registration DELETED
# produces byte-identical output. "The console still works" proves nothing
# about whether the abstraction is load-bearing.
#
# So the canary build registers a console that PREFIXES every write, and the
# row checks two things at once:
#   1. a ring-3 `write(1, ...)` comes out prefixed — the registration is live;
#   2. the kernel's own `kprintln!` lines do NOT — the panic path is still on
#      the direct route, which is the half that matters when a panic handler
#      has to print. Checked positively (kernel lines must EXIST and must be
#      unprefixed), not as an absence.
aarch64_console_route_row() {
    local label="aarch64: console routed"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/aarch64-console-route.log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if ! a64_kbuild "console-route-canary"; then
        bad; echo "      the console-route-canary aarch64 kernel did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-console-route.img"
    local disk_copy="$CI_LOG_DIR/disk-aarch64-console-route.img"
    cp "$A64_IMG" "$img_copy"
    # Own copy: the guest writes this volume, so a shared image breaks the
    # next run that reads it.
    row_disk $AZOS_OUT/build/disk-aarch64.img "$disk_copy" || { bad; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    # Until HELLO.ELF's line is out, prefixed or not (so a direct write still
    # ends the wait and fails check 1 below). Not the first `reaped`: that is
    # any task's exit, and on the generic image a boot task exits before the
    # autorun loader has even read HELLO.ELF, so QEMU was killed before the
    # ring-3 write this row is about.
    while [ "$i" -lt 90 ]; do
        grep -aq "Hello from user-space!" "$log" 2>/dev/null && { sleep 1; break; }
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
    # 1. The ring-3 write went through the registered console.
    if ! grep -aq "CANARY>Hello from user-space!" "$log" 2>/dev/null; then
        bad; echo "      ring-3 write did NOT go through the registered console."
        echo "      Either console_register() is not called, or sys_write no"
        echo "      longer dispatches through it — both are silent regressions,"
        echo "      because the fallback path produces identical output."
        grep -a "user-space" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 2a. Kernel log lines exist at all — otherwise 2b passes vacuously.
    # No `^` anchor: QEMU's -nographic console emits a CR before every line,
    # so every log line starts with \r and an anchored pattern matches nothing.
    # This check caught exactly that, which is what it is for — without it,
    # 2b below would have passed vacuously.
    #
    # `grep -q`, NOT `grep -c` into an integer test. `grep -c` prints `0` AND
    # exits 1 when it matches nothing, so the idiomatic-looking
    # `"$(grep -c ... || echo 0)"` yields the two-line string "0\n0" and the
    # `[ ... -ne 0 ]` below dies with "integer expression expected". Gate 171
    # showed exactly that: the row printed the bash error and then `ok`,
    # because a failed `[` is just a false branch — **the check did not run,
    # and the row passed anyway.** A silently skipped assertion is worse than
    # a missing one.
    if ! grep -aq "\[BOOT\]" "$log" 2>/dev/null; then
        bad; echo "      no [BOOT] lines in the log — cannot judge the kprintln path"
        echo "      log kept: $log"; return
    fi
    # 2b. ...and none of them was routed through the canary console.
    if grep -a "CANARY>" "$log" 2>/dev/null \
       | qgrep -q "\[BOOT\]\|\[SCHED\]\|\[MM\]"; then
        bad; echo "      kernel kprintln! output was routed through the console"
        echo "      abstraction — the panic path must stay direct:"
        grep -a "CANARY>" "$log" | grep "\[BOOT\]\|\[SCHED\]\|\[MM\]" \
            | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$img_copy" "$disk_copy"
}
} # gate rows

# gate-slot: aarch64_watchdog_wired 20
gate_rows_aarch64_console_routed() {
par "aarch64: console routed" aarch64_console_route_row
} # gate rows

# gate-slot: host_cfg_row 20
gate_rows_host_features_row() {
# A host suite built with a feature on (a Kconfig option's cell) that must pass whole.
host_features_row() { # <label> <suite: tests/host/<suite>> <features>
    local label="$1" suite="$2" feats="$3" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-features" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release --features "$feats"
    if echo "$out" | qgrep -qE "^test result: ok\. [1-9][0-9]* passed" && ! echo "$out" | qgrep -qE "^test result: FAILED"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|^warning|panicked at|FAILED" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: host_cfg_row 130
gate_rows_pwm_panic_disable_lock_canary() {
host_job host_canary_row "pwm: panic disable lock canary" drivers-tests pwm-disable-panic-lock-canary panic_disable_takes_no_lock
} # gate rows

# gate-slot: host_cfg_row 920
gate_rows_beep_stream_badge_not_a_task_id_canary() {
host_job host_canary_row "beep: stream badge not a task id canary" drivers-tests badge-from-pid-canary two_streams_never_share_a_badge
# The driver kit's interrupt and DMA traits (crates/drivers/kit): one contract
# per trait, held by the kernel host (kit_irq.rs, virtio/kit_dma.rs) and the
# ring-3 host (kit ring3.rs) alike (drivers-tests kit_tests.rs); each canary
# turns its host's test red.
host_job host_canary_row "kit: masked vector not claimed canary" drivers-tests kit-irq-claims-masked-canary kernel_msi_holds_the_contract
host_job host_canary_row "kit: notify wakes the sleeper canary" drivers-tests kit-irq-notify-no-wake-canary kernel_msi_wait_is_woken
host_job host_canary_row "kit: kernel buffer zeroed canary" drivers-tests kit-dma-no-zero-canary kernel_dma_holds_the_contract
host_job host_canary_row "kit: ring-3 masked delivery canary" drivers-tests ring3-masked-reported-canary ring3_irq_holds_the_contract
host_job host_canary_row "kit: ring-3 non-coherent refused canary" drivers-tests ring3-noncoherent-canary ring3_dma_refuses_noncoherent
} # gate rows

# gate-slot: host_cfg_row 980
gate_rows_motor_pid_gap_integrated_canary() {
# The NIC queue pair (crates/drivers/api/src/net.rs, crates/drivers/net/src/net_queue.rs):
# every NIC posts, rings and reaps through one table with one doorbell rule. The
# loss row sends a thousand frames through a queue pair that delivers only what
# was announced; its canary has the NIC lose every 100th frame and the row must
# fail. The kick of a taken queue shares one doorbell and announces a stamped
# frame at once; each canary takes one of the two away and the test, alone,
# must go red.
# The motor PID re-baselines after a gap longer than PID_MAX_DT_MS instead of
# integrating it (motor_pid.rs, drivers-tests motor_pid_tick_bounds).
host_job host_canary_row "motor pid: gap integrated canary" drivers-tests pid-no-rebaseline-canary \
    a_gap_past_the_maximum_does_not_jump_the_motor
host_job host_canary_row "motor pid: gap baseline canary" drivers-tests pid-no-rebaseline-canary \
    a_gap_past_the_maximum_takes_its_reading_as_the_new_baseline
host_job host_canary_row "motor pid: regular interval canary" drivers-tests pid-no-rebaseline-canary \
    an_interval_up_to_the_maximum_is_regulated_as_before
} # gate rows

# gate-slot: pid_max_dt_row 20
gate_rows_can_loopback_on() {
host_job host_feature_row "can: loopback on" drivers-tests can-loopback lifecycle_send_filter_and_overflow_are_consistent
host_job host_canary_row "mcp2515: reset first canary" drivers-tests mcp2515-no-reset-canary probe_resets_the_chip_and_programs_the_bit_timing_in_config_mode
host_job host_canary_row "mcp2515: bit timing canary" drivers-tests mcp2515-timing-canary the_bit_timing_makes_the_bitrate_from_common_oscillators
host_job host_canary_row "mcp2515: identity canary" drivers-tests mcp2515-identity-canary what_is_not_an_mcp2515_is_not_started
host_job host_canary_row "mcp2515: no oscillator canary" drivers-tests mcp2515-osc-default-canary the_binding_reads_the_linux_properties_and_wants_an_oscillator
host_job host_canary_row "mcp2515: TX priority canary" drivers-tests mcp2515-tx-priority-canary send_orders_the_transmit_buffers_by_identifier
host_job host_canary_row "mcp2515: TX order canary" drivers-tests mcp2515-tx-order-canary frames_of_one_identifier_keep_their_order
host_job host_canary_row "mcp2515: std data filter canary" drivers-tests mcp2515-std-data-canary receive_passes_what_the_filters_accept_and_the_chip_drops_most_of_the_rest
host_job host_canary_row "can: exact filter match canary" drivers-tests can-hw-filter-only-canary receive_passes_what_the_filters_accept_and_the_chip_drops_most_of_the_rest
host_job host_canary_row "can: FD kind refused canary (devif)" devif-tests can-fd-kind-canary fd_frame_is_refused
host_job host_canary_row "can: RX timestamp canary" drivers-tests can-rx-unstamped-canary lifecycle_send_filter_and_overflow_are_consistent
host_job host_canary_row "mcp2515: overflow canary" drivers-tests mcp2515-overflow-canary a_full_chip_counts_its_overflow_and_clears_the_flag
host_job host_canary_row "mcp2515: error counters canary" drivers-tests mcp2515-error-count-canary error_counters_follow_the_chip_and_error_passive_is_seen
host_job host_canary_row "mcp2515: bus-off held canary" drivers-tests mcp2515-bus-off-canary bus_off_holds_the_chip_off_the_bus_until_recover
host_job host_canary_row "mcp2515: INT polarity canary" drivers-tests mcp2515-int-polarity-canary the_int_line_is_active_low_through_the_gpio_interface
host_job host_canary_row "mcp2515: RX order canary" drivers-tests mcp2515-rx-order-canary a_frame_rolled_over_during_a_service_is_read_in_that_pass
host_job host_canary_row "mcp2515: mode revert canary" drivers-tests mcp2515-mode-revert-canary a_mode_change_that_cannot_land_is_taken_back
host_job host_canary_row "mcp2515: listen first canary" drivers-tests mcp2515-join-blind-canary the_chip_listens_until_a_frame_proves_the_bitrate
# SPI masters (crates/drivers/bus/src/spi_ctl.rs, spi_pl022.rs, spi_dw.rs;
# Kconfig SPI_PL022, SPI_DESIGNWARE): the bus rules and each driver against a
# register-level model of its block (drivers-tests spi_*_tests.rs, run by the
# suite with `spi-masters` on), and without them (`--no-default-features`):
# the `Spi` interface over the simulation alone.
host_job host_group_row "spi: masters against their models" drivers-tests spi_
} # gate rows

# gate-slot: pid_max_dt_row 40
gate_rows_spi_cs_polarity_canary() {
host_job host_canary_row "spi: cs polarity canary" drivers-tests spi-cs-polarity-canary pl022_a_gpio_chip_select_frames_the_transfer_and_is_held_on_request
host_job host_canary_row "spi: held bus canary" drivers-tests spi-hold-canary a_held_chip_select_owns_the_bus_until_it_is_given_back
host_job host_canary_row "spi: native frame canary" drivers-tests spi-native-frame-canary spi_ctl_tests::a_native_chip_select_frames_one_fifo
host_job host_canary_row "pl022: divider canary" drivers-tests spi-pl022-divider-canary pl022_divider_is_the_fastest_rate_not_above_the_request
host_job host_canary_row "pl022: identity canary" drivers-tests spi-pl022-identity-canary pl022_probe_checks_the_identity_and_wants_a_clock
host_job host_canary_row "pl022: in flight canary" drivers-tests spi-pl022-inflight-canary pl022_a_long_transfer_on_a_gpio_chip_select_keeps_a_fifo_in_flight
host_job host_canary_row "pl022: overrun canary" drivers-tests spi-pl022-overrun-canary pl022_an_overrun_fails_the_transfer
host_job host_canary_row "pl022: timeout canary" drivers-tests spi-pl022-timeout-canary pl022_a_stuck_controller_times_out_within_the_wire_budget
host_job host_canary_row "dw ssi: even divider canary" drivers-tests spi-dw-odd-divider-canary dw_divider_is_even_and_the_fastest_rate_not_above_the_request
host_job host_canary_row "dw ssi: native cs canary" drivers-tests spi-dw-native-cs-canary dw_a_native_chip_select_is_one_assertion_per_transfer
host_job host_canary_row "dw ssi: overrun canary" drivers-tests spi-dw-overrun-canary dw_an_overrun_fails_the_transfer
host_job host_canary_row "dw ssi: timeout canary" drivers-tests spi-dw-timeout-canary dw_a_stuck_controller_times_out_within_the_wire_budget
# SPI clock floor and bounded holds (Kconfig SPI_CLOCK_FLOOR, SPI_MIN_SCLK_HZ,
# SPI_MAX_HOLD_US): the same models behind a bus whose policy is the floor and
# the hold bound. The suite passes with the option on (the build's policy is the
# Kconfig limits) as it does off (the rows above: no floor, one hold).
host_job host_features_row "spi: clock floor on" drivers-tests spi-clock-floor
host_job host_canary_row "spi: floor policy canary" drivers-tests spi-clock-floor,spi-floor-policy-canary policy_follows_the_option
host_job host_canary_row "spi: floor canary" drivers-tests spi-floor-canary below_the_floor_is_refused
host_job host_canary_row "pl022: floor canary" drivers-tests spi-floor-canary pl022_below_floor_refused
host_job host_canary_row "dw ssi: floor canary" drivers-tests spi-floor-canary dw_below_floor_refused
host_job host_canary_row "spi: achieved rate canary" drivers-tests spi-floor-achieved-canary floor_judges_the_achieved_rate
host_job host_canary_row "spi: session canary" drivers-tests spi-session-canary a_session_owns_the_bus
# SPI_BUS_WAIT (spi_ctl.rs `owned`, `Policy::wait_us`; the ownership a waiter
# sleeps on, with its priority inheritance, is pi_owner.rs, tested in sync-tests):
# a bus another transfer owns is waited for, bounded, in place of BUSY. The suite
# passes with the option on (the build's policy is the Kconfig bound) as it does
# off (the rows above: no wait, BUSY). spi-wait-policy-canary: the build's policy
# ignores the option. spi-wait-release-canary: the ownership is kept when the
# transfer fails. spi-wait-error-canary: a wait that ran out is answered BUSY.
# spi-wait-caller-bound-canary: a caller's shorter bound is ignored.
# spi-wait-gate-canary: a policy that does not wait still goes through the gate.
host_job host_features_row "spi: bus wait on" drivers-tests spi-clock-floor,spi-bus-wait
host_job host_canary_row "spi: wait policy canary" drivers-tests spi-clock-floor,spi-bus-wait,spi-wait-policy-canary build_waits_with_option
host_job host_canary_row "spi: wait release canary" drivers-tests spi-clock-floor,spi-bus-wait,spi-wait-release-canary waiter_owns_after_session
host_job host_canary_row "spi: wait timeout canary" drivers-tests spi-clock-floor,spi-bus-wait,spi-wait-error-canary waiter_past_bound_times_out
host_job host_canary_row "spi: wait caller bound canary" drivers-tests spi-clock-floor,spi-bus-wait,spi-wait-caller-bound-canary caller_bound_only_shortens
host_job host_canary_row "spi: wait off gate canary" drivers-tests spi-clock-floor,spi-wait-gate-canary option_off_is_busy
host_job host_canary_row "spi: lock release canary" drivers-tests spi-step-single-hold-canary steps_release_the_lock_between
host_job host_canary_row "pl022: step hold canary" drivers-tests spi-step-hold-canary pl022_step_hold_is_bounded
host_job host_canary_row "dw ssi: step hold canary" drivers-tests spi-step-hold-canary dw_step_hold_is_bounded
host_job host_canary_row "pl022: stall canary" drivers-tests spi-stall-wall-clock-canary pl022_descheduled_is_no_stall
host_job host_canary_row "dw ssi: stall canary" drivers-tests spi-stall-wall-clock-canary dw_descheduled_is_no_stall
host_job host_canary_row "spi: floor refusal canary" drivers-tests spi-floor-fallback-canary floor_refusal_is_final
} # gate rows

# gate-slot: pid_max_dt_row 60
gate_rows_net_queue_unplugged_nic_batch_canary() {
host_job host_canary_row "net queue: unplugged NIC batch canary" drivers-tests net-queue-gated-end,net-queue-no-slot-reset a_pass_closes_the_batches_it_opened_on_a_nic_that_was_unplugged_meanwhile
host_job host_canary_row "net queue: replugged NIC canary" drivers-tests net-queue-no-slot-reset a_replugged_usb_nic_does_not_inherit_the_batch_of_the_one_before
host_job host_canary_row "net queue: batch end canary" drivers-tests net-queue-no-end-ring a_lone_frame_rings_at_once_a_batched_one_at_the_end_and_flush_does_not_wait
host_job host_canary_row "net queue: full ring canary" drivers-tests net-queue-no-full-ring a_full_ring_is_announced_and_the_refused_frame_goes_in_afterwards
} # gate rows

# gate-slot: pid_max_dt_row 90
gate_rows_net_queue_nic_loss_canary() {
# A transmit completion on a frame the dwmac device was never told about (posted, doorbell not
# rung) stops both engines and latches the NIC.
host_job host_canary_row "dwmac: foreign tx completion canary" drivers-tests dwmac-tx-announced-canary foreign_tx_done_latches_nic
host_job host_canary_row "dwmac: link wait at bring-up canary" drivers-tests dwmac-link-wait-canary dwmac_bring_up_without_link
host_job host_canary_row "net queue: NIC loss canary" drivers-tests net-queue-drop-canary every_frame_posted_through_the_table_arrives_in_order_with_few_doorbells
host_job host_canary_row "net queue: one NIC a driver canary" drivers-tests net-queue-one-a-driver-canary two_e1000e_get_two_numbers
host_job host_canary_row "net queue: global poll canary" drivers-tests net-queue-global-poll-canary poll_period_follows_the_nics
host_job host_canary_row "e1000e: any device id canary" drivers-tests e1000e-any-id-canary only_the_82574l_is_bound
# A transmit completion on a descriptor the controller was never handed (posted, doorbell not
# rung) latches the NIC, for both Intel wires and both reclaim paths.
host_job host_canary_row "e1000e: foreign tx completion canary" drivers-tests nic-tx-announced-canary e1000e_foreign_done_stops_post
host_job host_canary_row "e1000e: foreign tx completion, poller canary" drivers-tests nic-tx-announced-canary e1000e_foreign_done_stops_poller
host_job host_canary_row "igc: foreign tx completion canary" drivers-tests nic-tx-announced-canary igc_foreign_done_stops_post
host_job host_canary_row "igc: foreign tx completion, poller canary" drivers-tests nic-tx-announced-canary igc_foreign_done_stops_poller
host_job host_canary_row "nic: tx cursor announced edge canary" drivers-tests nic-tx-announced-canary foreign_tx_done_is_refused
host_job host_canary_row "nic: tx cursor wrap canary" drivers-tests nic-tx-announced-canary foreign_done_across_the_wrap
# A send that finds the transmit ring wedged answers at once and leaves the reset to the poller, for both Intel wires.
host_job host_canary_row "e1000e: reset left to the poller canary" drivers-tests nic-tx-reset-inline-canary e1000e_reset_left_to_worker
host_job host_canary_row "igc: reset left to the poller canary" drivers-tests nic-tx-reset-inline-canary igc_reset_left_to_worker
# Bring-up does not wait for the link, for both Intel wires.
host_job host_canary_row "e1000e: link wait at bring-up canary" drivers-tests nic-link-wait-canary e1000e_bring_up_without_link
host_job host_canary_row "igc: link wait at bring-up canary" drivers-tests nic-link-wait-canary igc_bring_up_without_link
# Receive interrupts stay masked while the poller drains, and are spaced by Kconfig, for both Intel wires.
host_job host_canary_row "e1000e: receive mask canary" drivers-tests nic-no-rx-mask-canary e1000e_masks_until_drained
host_job host_canary_row "igc: receive mask canary" drivers-tests nic-no-rx-mask-canary igc_masks_until_drained
host_job host_canary_row "e1000e: interrupt throttle canary" drivers-tests nic-no-throttle-canary e1000e_throttle_from_kconfig
host_job host_canary_row "igc: interrupt throttle canary" drivers-tests nic-no-throttle-canary igc_throttle_from_kconfig
host_job host_canary_row "nic: PCIe master stop canary" drivers-tests nic-no-master-stop-canary reset_stops_the_master
host_job host_canary_row "nic: filter after reset canary" drivers-tests nic-filter-lost-canary e1000e_filter_survives_a_reset
host_job host_canary_row "nic: receive copy canary" drivers-tests nic-rx-copy-canary rx_lends_the_dma_buffer
host_job host_canary_row "nic: stamp unread canary" drivers-tests nic-stamp-unread-canary igb_stamps_reach_our_clock
host_job host_canary_row "nic: stamp of another frame canary" drivers-tests nic-stamp-unmatched-canary rx_stamp_goes_by_sequence
host_job host_canary_row "nic: departure latch shared canary" drivers-tests nic-stamp-latch-shared-canary late_departure_stamp_is_nobodys
# Receive queues of one controller: the hash is back after a reset, and a reset waits for the consumers of the others.
host_job host_canary_row "nic: hash after reset canary" drivers-tests nic-spread-lost-canary flows_go_to_joined_queues
host_job host_canary_row "nic: reset under a reader canary" drivers-tests nic-reset-under-reader-canary reset_waits_for_other_readers
host_job host_canary_row "nic: interrupt before lending canary" drivers-tests nic-lending-late-canary frame_right_after_a_reset
host_job host_canary_row "nic: stamp latch of one queue canary" drivers-tests nic-stamp-any-queue-canary only_queue_zero_reads_stamps
host_job mutant_row "nic: live before its stores canary" nic-live-unordered
host_job mutant_row "nic: joined before its stores canary" nic-join-unordered
host_job mutant_row "nic: armed before its stores canary" nic-arm-unordered
} # gate rows

# gate-slot: pid_max_dt_row 140
gate_rows_gpio_badge_controller_canary_devif() {
# A gpio badge stamped without its controller: the spelling test and the
# Gpio server's cross-controller refusal go red.
host_job host_canary_row "gpio: badge controller canary (devif)" devif-tests badge-without-controller-canary a_gpio_badge_names_its_controller
host_job host_canary_row "call task: an idle park on a value of its own time canary (devif)" devif-tests call-slot-park-canary every_park_names_one_reason
host_job host_canary_row "call task: a joiner of a posted call does not wake the task canary" devif-tests call-slot-joiner-canary joining_posted_call_wakes_task
host_job host_canary_row "call task: a joiner answered at the first client's deadline canary (devif)" devif-tests call-slot-joiner-cut-canary joiner_waits_own_deadline
# The IDL op table (crates/core/idl): an #[unstable] op is BadOp unless the
# build serves it (off and on), and the effect word in flags bits 3-5 leaves
# the delivery flag and refuses two classes on one op.
host_job host_canary_row "idl: unstable op served by default canary (devif)" devif-tests unstable-served-canary unstable_ops_are_not_served
host_job host_features_row "idl: unstable ops served (devif)" devif-tests idl-unstable
host_job host_canary_row "idl: delivery reads the effect word canary (devif)" devif-tests delivery-unmasked-canary effect_word_keeps_delivery
} # gate rows

# gate-slot: pid_max_dt_row 180
gate_rows_devhost_quiesce_keeps_the_sound_canary() {
# The DeviceHost contract (tests/host/devhost-tests): the buzzer's host under a
# kernel-shaped and a ring-3-shaped harness; each lifecycle step has its canary.
host_job host_canary_row "devhost: quiesce keeps the sound canary" devhost-tests quiesce-keeps-sound-canary quiesce_drops_the_pending_steps_under_both_harnesses
host_job host_canary_row "devhost: bind keeps the channel canary" devhost-tests bind-keeps-channel-canary bind_silences_the_channel_under_both_harnesses
host_job host_canary_row "devhost: reset hides a refusal canary" devhost-tests reset-refusal-hidden-canary a_refused_write_fails_the_step_under_both_harnesses
host_job host_canary_row "devhost: RTC lost time canary" devhost-tests rtc-lost-as-zero-canary a_lost_time_is_refused
} # gate rows

# gate-slot: pid_max_dt_row 200
gate_rows_call_task_a_wait_that_never_ends_at_the_deadline_canary_devif() {
# A kernel call task's wait for a ring-3 server ends at the call's deadline: the
# wait that never ends keeps the slot busy; a reply that lands as the timer fires
# is collected, not lost; the withdrawn call's late reply is dropped; a reply
# wakes a caller that sleeps on its deadline.
host_job host_canary_row "call task: a wait that never ends at the deadline canary (devif)" devif-tests call-wait-untimed-canary a_hung_server_frees_slot
host_job host_canary_row "call task: a wait that never ends at the deadline canary (step)" devif-tests call-wait-untimed-canary a_wait_ends_at_deadline
} # gate rows

# gate-slot: pid_max_dt_row 230
gate_rows_call_wait_a_call_with_a_deadline_takes_the_hand_off_canary_devif() {
# A ring-3 caller's call with a deadline sleeps on the timer, one without it takes
# the direct hand-off: the wait's choice is one rule for the kernel's own caller
# and the syscall (`azos_devif::call_slot::call_wait_for`).
host_job host_canary_row "call wait: a call with a deadline takes the hand-off canary (devif)" devif-tests call-deadline-handoff-canary a_deadline_waits_on_timer
host_job host_canary_row "call wait: a call without a deadline sleeps on a timer canary (devif)" devif-tests call-wait-always-timed-canary no_deadline_takes_handoff
} # gate rows

# gate-slot: pid_max_dt_row 250
gate_rows_gpio_freed_number_reuse_canary() {
# The GPIO controller registry: a freed number goes to another device; an
# unbind does not wait for the op inside the controller; a controller that is
# not registered is answered by the board's; the kill switch's line is not
# kept from an acting op.
host_job host_canary_row "gpio: freed number reuse canary" drivers-tests instances-reuse-canary a_freed_number_is_never_another_devices
host_job host_canary_row "gpio: unbind drain canary" drivers-tests instances-no-drain-canary an_unbind_waits_for_the_op_inside_the_controller
host_job host_canary_row "drivers: device place drain canary" drivers-tests arena-free-before-drain-canary a_place_waits_for_the_drain
host_job host_canary_row "sensor: board block reservation canary" drivers-tests sensor-reserve-canary the_board_block_is_reserved_and_the_thermal_sensors_follow_it
} # gate rows

# gate-slot: pid_max_dt_row 290
gate_rows_gpio_edge_count_canary() {
host_job host_canary_row "gpio: edge count canary" drivers-tests gpio-count-canary a_counted_pin_answers_pulses_and_keeps_an_odd_edge
} # gate rows

# gate-slot: pid_max_dt_row 310
gate_rows_sensors_stream_drop_canary() {
host_job host_canary_row "sensors: stream drop canary" drivers-tests sensor-drop-canary a_stream_loses_no_sample_at_the_rate_it_is_read
# The AHCI host driver (crates/drivers/block/src/ahci.rs), over the model of an
# HBA and a disk whose queue outlives the HBA's engine (ahci_tests.rs): each
# canary puts back what one finding of the block audit removed, and the named
# test, alone, must go red. A port restart resets the disk through the link
# (an interface error with commands queued, the timeout reset on an HBA whose
# reset leaves the disk alone), an error that halted an idle engine is cleared
# before the next command, and the restart holds no lock the other callers take.
host_job host_canary_row "ahci: link reset after an interface error canary" drivers-tests ahci-no-link-reset-canary an_interface_error_with_commands_queued_resets_the_disk_before_tags_are_reused
host_job host_canary_row "ahci: link reset after the HBA reset canary" drivers-tests ahci-no-hr-comreset-canary a_timeout_reset_resets_the_disk_where_the_hba_reset_does_not
host_job host_canary_row "ahci: idle engine error canary" drivers-tests ahci-idle-error-canary an_error_that_halted_the_engine_while_idle_is_cleared_before_the_next_command
host_job host_canary_row "ahci: restart under the slot lock canary" drivers-tests ahci-restart-locked-canary a_port_restart_does_not_hold_the_lock_of_the_other_callers
# A flush the disk aborts, and a disk with a write cache and no flush command,
# fail the sync (the stack takes `Unsupported` for "nothing to flush"); a disk
# with only FLUSH CACHE (E7h) is flushed with it.
host_job host_canary_row "ahci: aborted flush canary" drivers-tests ahci-flush-lie-canary an_aborted_flush_is_an_io_error_and_the_port_carries_on
host_job host_canary_row "ahci: 28-bit flush canary" drivers-tests ahci-flush-lie-canary a_disk_with_only_the_28_bit_flush_is_flushed_with_it
host_job host_canary_row "ahci: cached disk without a flush canary" drivers-tests ahci-flush-lie-canary a_disk_with_a_write_cache_and_no_flush_command_fails_the_flush
# A failed bring-up frees its pages only after a confirmed stop and reset; a
# command that fails between the two looks at the port is not Ok (`PxCI` is
# read before `PxTFD`); the interrupt handler leaves `PxIS` to the reset.
host_job host_canary_row "ahci: pages of an unstopped HBA canary" drivers-tests ahci-free-unstopped-canary a_failed_bring_up_keeps_its_pages_when_the_hba_did_not_stop
host_job host_canary_row "ahci: task file read order canary" drivers-tests ahci-tfd-first-canary a_command_that_fails_as_it_is_looked_at_is_not_ok
host_job host_canary_row "ahci: interrupt during reset canary" drivers-tests ahci-irq-in-reset-canary the_interrupt_handler_does_not_read_the_port_while_it_is_reset
# A controller whose DMA domain is not coherent: the command list, tables and
# staging pages are written back before PxCI and dropped after the HBA wrote.
host_job host_canary_row "ahci: cache maintenance canary" drivers-tests ahci-no-sync-canary a_non_coherent_controller_gets_cache_maintenance_around_each_command
# The driver's boundary: what the request layer should never send (a PRD length
# of 0, FUA on a flush or a discard, a tag or an offset past the staging) and a
# capacity past what a 48-bit LBA names.
host_job host_canary_row "ahci: PRD length canary" drivers-tests ahci-no-guards-canary a_prd_entry_refuses_a_length_it_cannot_hold
host_job host_canary_row "ahci: FUA outside a write canary" drivers-tests ahci-no-guards-canary fua_on_a_flush_or_a_discard_is_refused
host_job host_canary_row "ahci: tag and offset guard canary" drivers-tests ahci-no-guards-canary a_tag_or_an_offset_past_the_staging_is_ignored
host_job host_canary_row "ahci: 48-bit capacity canary" drivers-tests ahci-no-guards-canary a_capacity_past_the_48_bit_lba_is_clamped
# The HBA reaches only what its function's domain maps: it is told bus addresses,
# the domain is on before its first DMA, a page is unmapped before it goes back,
# and an HBA without 64-bit addressing gets bus addresses below 4 GiB.
host_job host_canary_row "ahci: HBA told only mapped addresses canary" drivers-tests ahci-raw-addr-canary hba_sees_only_mapped_addresses
host_job host_canary_row "ahci: domain on before the first DMA canary" drivers-tests ahci-late-enable-canary enable_precedes_first_hba_dma
host_job host_canary_row "ahci: failed attach unmaps before free canary" drivers-tests ahci-free-mapped-canary failed_attach_unmaps_before_free
host_job host_canary_row "ahci: 32-bit HBA bus limit canary" drivers-tests ahci-bus-limit-canary hba32_bus_stays_below_4gib
# DMA pages are counted in kernel frames: only a 16 KiB granule tells them from 4 KiB pages.
host_job host_feature_row "dma pages: 16K frames counted" drivers-tests page-16k dma_frames_follow_the_granule
host_job host_canary_row "dma pages: 4K unit canary" drivers-tests page-16k,dma-pages-4k-unit-canary dma_frames_follow_the_granule
host_job host_feature_row "dma pages: structures share 16K frames" drivers-tests page-16k structures_share_frames
host_job host_canary_row "dma pages: a frame per structure canary" drivers-tests page-16k,dma-frame-per-structure-canary structures_share_frames
# The SDHCI host driver (crates/drivers/block/src/mmc.rs), over the model of a
# controller and a card that stays in its data phase after a failed multi-block
# transfer (mmc_tests.rs): the failed transfer is stopped with CMD12 as an Abort
# command (the former false green, the next request after an ADMA error, fails
# on the canary too); a line reset the controller never completes disables the
# slot.
host_job host_canary_row "mmc: abort of a failed transfer canary" drivers-tests mmc-no-abort-canary a_failed_multi_block_transfer_is_stopped_with_cmd12_and_the_card_works_again
host_job host_canary_row "mmc: request after an ADMA error canary" drivers-tests mmc-no-abort-canary an_adma_error_fails_the_request_resets_the_lines_and_the_next_request_works
host_job host_canary_row "mmc: stuck line reset canary" drivers-tests mmc-reset-unchecked-canary a_line_reset_that_never_completes_disables_the_slot_until_it_is_initialised_again
# The card's size is its CSD (CMD9) and a request is checked against it; the
# ACMD41 loop is bounded by time and stops at the first command the controller
# does not complete; CMD2, CMD16, ACMD6 and the data clock are checked; a
# controller with no base clock needs the platform's.
host_job host_canary_row "mmc: capacity from the CSD canary" drivers-tests mmc-hardcoded-capacity-canary the_capacity_is_the_cards_csd_and_a_request_past_it_is_refused
host_job host_canary_row "mmc: late power-up canary" drivers-tests mmc-init-unchecked-canary a_card_that_powers_up_late_is_initialised_and_the_loop_is_bounded_by_time
host_job host_canary_row "mmc: silent controller canary" drivers-tests mmc-init-unchecked-canary init_gives_up_at_the_first_command_the_controller_does_not_complete
host_job host_canary_row "mmc: init results canary" drivers-tests mmc-init-unchecked-canary init_fails_where_the_card_does_not_answer_cmd2_cmd16_or_acmd6
host_job host_canary_row "mmc: base clock canary" drivers-tests mmc-base-clock-default-canary a_controller_with_no_base_clock_needs_the_platforms
# The card's status after a read (its own R1, the Auto CMD12's response) is read,
# and a refused command fails at its R1; the polled flush spaces its CMD13s.
host_job host_canary_row "mmc: read status canary" drivers-tests mmc-status-unchecked-canary a_read_the_card_could_not_correct_is_an_error_and_a_refused_one_does_not_wait
host_job host_canary_row "mmc: status poll pause canary" drivers-tests mmc-no-poll-pause-canary flush_polls_the_card_status_with_a_pause_between_the_polls
} # gate rows

# gate-slot: pid_max_dt_row 330
gate_rows_srv_call_signal_canary() {
host_job host_canary_row "srv: call signal canary" srv-tests port-calls-canary a_call_and_an_irq_on_one_port_are_served_by_one_thread
host_job host_canary_row "srv: batch canary" srv-tests batch-canary neither_calls_nor_interrupts_starve_the_other
host_job host_canary_row "srv: owed calls canary" srv-tests owed-drop-canary a_refused_accept_keeps_the_calls_owed
host_job host_canary_row "srv: reply version canary" srv-tests reply-version-canary a_handler_that_sets_no_version_is_still_answered
host_job host_canary_row "srv: refused reply canary" srv-tests reply-error-ignored-canary a_refused_reply_is_reported
} # gate rows

# gate-slot: opt_s_canary_row 550
gate_rows_virtio_snd_stuck_device_not_reset_canary() {
host_job host_canary_row "virtio-snd: stuck device not reset canary" drivers-tests snd-no-reset-canary \
    a_close_the_device_did_not_answer_resets_it_before_the_arena_goes_back
} # gate rows

# gate-slot: noext_host_row 330
gate_rows_hwbus_topology_only_policy_canary() {
# Hardware bus (crates/drivers/hwbus): `policy-canary` makes the topology-only
# policy admit like auto; the four rows that pin the policy must fail, and
# only they.
host_job host_canary_row "hwbus: topology-only policy canary" hwbus-tests policy-canary \
    topology_only_detects_everything_and_binds_nothing_unlisted
# `unbind-canary`: the bus takes an unbind on the driver's word, so the row
# that pins the post-unbind check fails; `leak-canary`: the fake disk's unbind
# leaves its interrupt line bound, so the unbind/rebind row fails.
host_job host_canary_row "hwbus: unbind taken on the driver's word canary" hwbus-tests unbind-canary \
    a_record_whose_unbind_leaves_the_irq_bound_keeps_its_device_and_the_rebind_fails
host_job host_canary_row "hwbus: unbind leaves the line bound canary" hwbus-tests leak-canary \
    unbind_and_rebind_each_bound_driver_once_and_the_device_is_driven_after
# `module-set-canary`: the set of modules a Linux class may load is every bound
# Linux module of the bus, so the per-class row sees another class's leaf.
host_job host_canary_row "hwbus: module set per class canary" hwbus-tests module-set-canary \
    a_class_wants_the_leaves_of_its_admitted_devices_once_each
# No Linux driver is given a device that may master the bus (Documentation/lx-limits.md):
# `linux-dma-master-canary` binds the PCI, virtio and unclassified device-tree
# masters to their Linux leaves, and the row that pins the refusal must fail.
host_job host_canary_row "hwbus: Linux bus-master canary" hwbus-tests linux-dma-master-canary \
    a_linux_driver_is_never_given_a_bus_master
# One Linux server per device (Kconfig LX_SERVER_PER_DEVICE): the second device of
# a class is refused at bind and recorded; the canary binds it to nothing.
host_job host_canary_row "hwbus: one device per Linux class canary" hwbus-tests linux-class-served-canary \
    with_one_server_per_device_a_second_device_of_a_class_is_refused_and_recorded
# A Linux class whose module list the kernel refused whole has its devices taken
# back and each refusal recorded (DeviceAdmission why 5); the canary leaves them
# shown bound with nothing said.
host_job host_canary_row "hwbus: refused module list canary" hwbus-tests module-list-refusal-canary \
    a_class_whose_module_list_is_refused_has_its_devices_taken_back_and_recorded
} # gate rows

# gate-slot: noext_host_row 360
gate_rows_virtio_snd_unconfirmed_arena_map_canary() {
host_job host_canary_row "virtio-snd: unconfirmed arena map canary" drivers-tests virtio-map-fault-canary \
    an_arena_the_domain_may_still_map_is_held_not_faulted
# virtio-net TX reclaim frees the chain the driver recorded at post, never one the
# device-writable `flags`/`next` name; a completion naming no chain in flight latches
# the queue. The canary walks the descriptors again: each test fails alone.
host_job host_canary_row "virtio-net: tx chain from driver record canary" drivers-tests virtio-net-desc-walk-canary \
    next_rewrite_spares_other_chain
host_job host_canary_row "virtio-net: foreign tx completion latches canary" drivers-tests virtio-net-desc-walk-canary \
    foreign_completion_latches_queue
# A virtio-net send that finds the transmit ring wedged answers at once and leaves the reset to the poller.
host_job host_canary_row "virtio-net: reset left to the poller canary" drivers-tests virtio-net-reset-inline-canary \
    reset_left_to_poller
# A completed virtio chain is freed from the driver's own record, never by following the
# device-writable table, and an id naming no chain in flight frees nothing.
host_job host_canary_row "virtio: reclaim from the driver record canary" drivers-tests virtio-chain-table-walk-canary \
    reclaim_follows_private_links
host_job host_canary_row "virtio: reclaim refuses a head not in flight canary" drivers-tests virtio-chain-table-walk-canary \
    reclaim_requires_posted_head
host_job host_canary_row "virtio-gpu: rewritten next frees one request canary" drivers-tests virtio-chain-table-walk-canary \
    reclaim_spares_other_request
host_job host_canary_row "virtio-gpu: foreign completion frees nothing canary" drivers-tests virtio-chain-table-walk-canary \
    foreign_completion_stops_display
# The ring the device may write, and a display that is timed, watched, lost and brought back.
host_job mutant_row "virtio: shared index read back canary" virtq-reads-shared-index
host_job mutant_row "virtio: rings the device may write canary" virtq-rings-writable
host_job mutant_row "virtio-gpu: flush without a fence canary" gpu-flush-unfenced
host_job mutant_row "virtio-gpu: shown by the newest answer canary" gpu-done-by-newest
host_job mutant_row "virtio-gpu: room untold canary" gpu-room-untold
host_job mutant_row "virtio-gpu: still display not asked canary" gpu-still-not-asked
host_job mutant_row "virtio-gpu: silence believed canary" gpu-silence-believed
host_job mutant_row "virtio-gpu: reset not confirmed canary" gpu-reset-unconfirmed
host_job mutant_row "virtio-gpu: back too soon canary" gpu-back-too-soon
host_job mutant_row "virtio-gpu: held lock untold canary" gpu-held-lock-untold
host_job mutant_row "virtio-gpu: no back-off canary" gpu-no-back-off
host_job mutant_row "display: nobody watches canary" display-never-watched
host_job host_canary_row "virtio-snd: rewritten next frees one period canary" drivers-tests virtio-chain-table-walk-canary \
    reclaim_spares_other_period
host_job host_canary_row "virtio-snd: foreign control answer stops the device canary" drivers-tests virtio-chain-table-walk-canary \
    foreign_answer_stops_control_queue
} # gate rows

# gate-slot: noext_host_row 400
gate_rows_ring_3_dt_unclassified_master_canary() {
host_job host_canary_row "ring-3: dt unclassified master canary" hwbus-tests dt-unknown-peripheral-canary \
    a_dt_node_masters_the_bus_unless_it_is_a_known_peripheral
} # gate rows

# gate-slot: noext_host_row 420
gate_rows_ring_3_dt_bare_token_canary() {
host_job host_canary_row "ring-3: dt bare token canary" hwbus-tests dt-bare-token-canary \
    a_bare_peripheral_token_in_a_compatible_does_not_make_a_peripheral
} # gate rows

# gate-slot: noext_host_row 440
gate_rows_ring_3_io_port_booking_canary() {
host_job host_canary_row "ring-3: io port booking canary" hwbus-tests ports-claim-canary \
    a_master_whose_ports_are_open_is_never_given_to_a_kernel_driver
} # gate rows

# gate-slot: noext_host_row 510
gate_rows_ring_3_dt_generic_fallback_canary() {
host_job host_canary_row "ring-3: dt generic fallback canary" hwbus-tests dt-fallback-canary \
    a_generic_fallback_after_an_unknown_specific_compatible_is_not_decisive
host_job host_canary_row "ring-3: dt lossy compatible canary" hwbus-tests dt-lossy-compatible-canary \
    a_truncated_or_non_utf8_compatible_is_never_a_listed_peripheral
host_job host_canary_row "ring-3: window overlap canary" hwbus-tests window-overlap-canary \
    a_window_over_ram_the_kernel_or_a_core_block_is_refused
host_job host_canary_row "hwbus: handle without generation canary" hwbus-tests handle-no-generation-canary \
    handle_carries_its_generation
host_job host_canary_row "hwbus: claims outlive the process canary" hwbus-tests claims-outlive-canary \
    claims_end_with_the_process
host_job host_canary_row "hwbus: slot reused while held canary" hwbus-tests slot-reused-while-held-canary \
    slot_waits_for_its_holder
host_job host_canary_row "hwbus: device taken under a map canary" hwbus-tests add-under-map-canary \
    no_device_under_a_map
host_job host_canary_row "hwbus: port grant behind an arrival canary" topology-tests grant-behind-arrival-canary \
    arrival_takes_ports_and_line
host_job host_canary_row "hwbus: links ignored canary" hwbus-tests links-ignored-canary \
    supplier_binds_first_suspends_last
host_job host_canary_row "pci: nearest bridge only canary" pci-tests bridge-nearest-canary \
    bridge_that_lies_is_told
host_job host_canary_row "ring-3: BAR over a device canary" hwbus-tests window-other-canary \
    lying_function_gets_no_window
host_job host_canary_row "ring-3: BAR over RAM canary" hwbus-tests window-bus-canary \
    every_bus_refuses_ram
host_job host_canary_row "ring-3: window unchecked canary" hwbus-tests window-unchecked-canary \
    full_table_refuses_every_window
host_job host_canary_row "ring-3: MSI-X table window canary" hwbus-tests window-messages-canary \
    windows_end_before_the_messages
host_job host_canary_row "ring-3: PCI host window canary" hwbus-tests window-messages-canary \
    a_pci_host_is_refused
host_job host_canary_row "ring-3: core block frames canary" hwbus-tests window-frames-canary \
    every_core_frame_is_refused
host_job host_canary_row "power: suspend notice rights canary" syscall-tests notice-no-exec-canary \
    round_reaches_every_served_device
host_job host_canary_row "ring-3: core block canary" hwbus-tests window-blocks-canary \
    unlisted_core_blocks_are_refused
host_job host_canary_row "ring-3: cut core block canary" hwbus-tests window-blocks-canary \
    cut_core_block_refuses_all
# The `dma` option of hwbus.ids (crates/drivers/hwbus/native_ids.rs): read, held to
# its Kconfig symbol, and the same on every line of a driver.
host_job host_canary_row "hwbus: ids dma option read canary" hwbus-tests ids-dma-ignored-canary dma_option_is_parsed
host_job host_canary_row "hwbus: ids dma lines agree canary" hwbus-tests ids-dma-disagree-canary dma_lines_must_agree
host_job host_canary_row "hwbus: ids dma symbol canary" hwbus-tests ids-dma-unconditional-canary dma_symbol_follows_the_config
host_job host_canary_row "virtio-blk: a short used length canary" drivers-tests blk-short-len-canary \
    a_read_the_device_finished_short_is_an_io_error_not_the_old_staging_bytes
host_job host_canary_row "virtio-blk: refused irq line reported taken canary" drivers-tests blk-irq-open-canary \
    failed_irq_install_line_unknown
host_job host_canary_row "block queue: a tag nobody holds canary" drivers-tests queue-foreign-tag-canary \
    a_completion_for_a_tag_nobody_holds_cuts_the_device_off
host_job host_canary_row "block queue: a second bind replaces the disk canary" drivers-tests queue-bind-overwrite-canary \
    second_bind_is_refused
host_job host_canary_row "block queue: a run inside a logical block canary" drivers-tests blk-ignore-logical-size-canary \
    a_run_inside_a_logical_block_is_refused
host_job mutant_row "block queue: cut block copy kept canary" blk-cut-block-kept
host_job host_canary_row "block queue: two small writes in one block canary" drivers-tests blk-rmw-unclaimed-canary \
    small_writes_in_one_block_do_not_lose_each_other
host_job host_canary_row "block: a disk without the boot partition is taken canary" drivers-tests boot-part-any-disk-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: the first of two copies of the boot partition is taken canary" drivers-tests boot-part-first-copy-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
} # gate rows

# gate-slot: noext_host_row 540
gate_rows_call_task_no_deadline_to_the_server_canary_devif() {
host_job host_canary_row "call task: no deadline to the server canary (devif)" devif-tests call-deadline-canary \
    task_call_carries_client_deadline
host_job host_canary_row "call task: a sharing slot that lends capabilities canary (devif)" devif-tests call-slot-share-lends-canary \
    sharing_slot_cannot_lend_caps
host_job host_canary_row "call task: a sharing slot hands capabilities to every joiner canary (devif)" devif-tests call-slot-share-caps-canary \
    sharing_slot_hands_joiner_nothing
host_job host_canary_row "call task: closes held back by a stuck server canary (devif)" devif-tests call-close-held-canary \
    stuck_task_still_lets_closes
host_job host_canary_row "ring-3: dt inherited coherence canary" hwbus-tests dt-inherited-coherent-canary \
    a_dma_coherent_inherited_from_a_bus_makes_no_master
} # gate rows

# gate-slot: noext_host_row 600
gate_rows_rangefinder_refusal_record_canary_host() {
# A real board has no rangefinder driver: the refusal must leave a record
# (`drivers-tests` stands in for `azos_drv_base` with `ON_QEMU` false; a QEMU
# kernel never refuses).
host_job host_canary_row "rangefinder: refusal record canary (host)" drivers-tests rangefinder-record-canary \
    a_board_with_no_driver_records_the_refusal
host_job mutant_row "block: request handle cut canary" block-request-handle-cut
} # gate rows

# gate-slot: azmod_tests 10
gate_rows_azmod_tests() {
    test_host "azmod-tests" "${REPO_ROOT}/tests/host/azmod-tests"
} # gate rows

# gate-slot: pci_enum_row_aarch64 10
gate_rows_pci_enum_row_aarch64() {
    # Runs AFTER the secure-boot block on purpose: `a64_kbuild "qemu,pci"` deletes
    # and rebuilds $A64_KERNEL/$A64_IMG. Gate 182e had this row
    # spliced between `secboot signed` and `secboot bad sig`, so `bad sig`
    # booted a kernel WITHOUT secure-boot-enforced and with the prod pubkey:
    # "key does not match trusted key ... booting anyway" instead of FATAL.
    # ── Native PCI enumeration (aarch64) ───────
    # ECAM at 0x40_1000_0000 (highmem-ecam) and the 32-bit BAR window, both
    # read from the DTB's `pcie@10000000` node (`[PCI] host bridge: ...
    # (dtb)`). `iommu=smmuv3` puts an SMMU on the bus, which the kernel now
    # drives (IOMMU_SMMUV3): virtio-net-pci translates, virtio-blk-pci (no
    # driver over PCI) is blocked, NVMe translates with IOMMU_STORAGE_TRANSLATE
    # and passes through without it; enumeration is unaffected.
    pci_enum_row_aarch64() {
        local label="pci: bus 0 enumerates (aarch64)"
        printf "  %-26s" "${label}..."
        a64_kbuild "qemu,pci" || return
        a64_kernel_check || return
        dd if=/dev/zero of="$CI_LOG_DIR/pci-blk-a64.img" bs=1M count=8 2>/dev/null
        dd if=/dev/zero of="$CI_LOG_DIR/pci-nvme-a64.img" bs=1M count=8 2>/dev/null
        local log="$CI_LOG_DIR/pci-enum-aarch64.log"
        rm -f "$log"
        # The Image, not the ELF: QEMU hands the DTB in x0 only to an
        # Image-format load, and this row asserts the host bridge came from it.
        local img_copy="$CI_LOG_DIR/kernel-aarch64-pci.img"
        cp "$A64_IMG" "$img_copy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on -smp 2 -nographic \
            -drive file="$CI_LOG_DIR/pci-blk-a64.img",if=none,format=raw,id=hd0 \
            -device virtio-blk-pci,drive=hd0,disable-legacy=on \
            -drive file="$CI_LOG_DIR/pci-nvme-a64.img",if=none,format=raw,id=hd1 \
            -device nvme,serial=deadbeef,drive=hd1 \
            -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on \
            -kernel "$img_copy" >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 60 ]; do
            grep -aq "PCI\] pci 00:03.0 1af4:1041" "$log" 2>/dev/null && break
            grep -aqiE "\[FATAL\]|panic" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        if grep -aqiE "\[FATAL\]|panic" "$log" 2>/dev/null; then
            bad; echo "      kernel fault during PCI enumeration — log kept: $log"; return
        fi
        if grep -aq "PCI\] pci 00:01.0 1af4:1042" "$log" \
            && grep -aq "PCI\] pci 00:02.0 1b36:0010" "$log" \
            && grep -aq "PCI\] pci 00:03.0 1af4:1041" "$log" \
            && grep -aq "msix=y" "$log" \
            && grep -aqF "[PCI] host bridge: ECAM 0x4010000000 (dtb), mem32 0x10000000+0x2eff0000 (dtb)" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected DTB-sourced ECAM/mem32, and virtio-blk 1af4:1042, nvme 1b36:0010, virtio-net 1af4:1041 with msix=y — log kept: $log"
        fi
    }
    par "pci: bus 0 enumerates (aarch64)" pci_enum_row_aarch64
} # gate rows

# gate-slot: pci_its_msix_row_aarch64 10
gate_rows_pci_its_msix_row_aarch64() {
    pci_its_msix_row_aarch64() {
        local label="its: msix -> lpi (aarch64)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        a64_kbuild "qemu,pci" || { bad; echo "      qemu,pci aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/pci-its-aarch64.log"
        pci_its_boot_aarch64 "$log"
        if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
            bad; echo "      the kernel took an exception — log kept: $log"; return
        fi
        # The Image (not the ELF) gets the DTB in x0: the host bridge must
        # come from it, not from the built-in constants.
        if grep -aq "ITS\] enabled: base=0x8080000" "$log" \
            && grep -aqF "[PCI] host bridge: ECAM 0x4010000000 (dtb), mem32 0x10000000+0x2eff0000 (dtb)" "$log" \
            && grep -aqE "PCI\] msix 00:01.0 enabled=y .* target=0x8090040 tx used=1" "$log" \
            && grep -aqE "PCI\] msix 00:01.0 vec0 event=0 lpis=[0-9]+ vec1 event=1 lpis=[1-9]" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected ITS enabled, DTB-sourced host bridge, MSI-X to GITS_TRANSLATER with used=1, vec1 lpis>0 — log kept: $log"
        fi
    }
    par "its: msix -> lpi (aarch64)" pci_its_msix_row_aarch64
    pci_its_msix_canary_aarch64() {
        local label="its: msix canary (no MAPTI)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        a64_kbuild "qemu,pci,its-skip-mapti" || { bad; echo "      qemu,pci,its-skip-mapti aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/pci-its-canary-aarch64.log"
        pci_its_boot_aarch64 "$log"
        # Printed only when the device completed (used=1) and vector 1's
        # LPI count stayed 0 — the property broken, not a dead boot.
        if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
            bad; echo "      the kernel took an exception — log kept: $log"
        elif grep -aq "PCI\] msix 00:01.0 delivery FAILED: used=1 but vec1 lpis=0" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      canary did not bite: expected 'delivery FAILED: used=1 but vec1 lpis=0' — log kept: $log"
        fi
    }
    par "its: msix canary (no MAPTI)" pci_its_msix_canary_aarch64
    pci_its_bus3_aarch64() {
        local label="irq: ITS device on bus 3"
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"
        a64_kbuild "qemu,pci" || { bad; return; }
        a64_kernel_check || return
        local its doorbell log="$ROW_DIR/pci-its-bus3.log" img_copy="$ROW_DIR/pci-its-bus3.img"
        rm -f "$log"; cp "$A64_IMG" "$img_copy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$img_copy" \
            -device pcie-root-port,id=p1,addr=1,chassis=1 \
            -device pcie-root-port,id=p2,addr=2,chassis=2 \
            -device pcie-root-port,id=p3,addr=3,chassis=3 \
            -netdev user,id=net0 -device virtio-net-pci,bus=p3,addr=0,netdev=net0,disable-legacy=on \
            >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 60 ]; do
            grep -aqE 'PCI\] msix 03:00.0 vec0 event=0 lpis=[0-9]+ vec1 event=1 lpis=[1-9]' "$log" && break
            grep -aq 'AARCH64-TRAP\] unhandled' "$log" && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "$img_copy"
        # The doorbell is GITS_TRANSLATER, 64 KiB + 0x40 above the ITS the device tree names.
        its="$(sed -n 's/.*\[ITS\] enabled: base=\(0x[0-9a-fA-F]*\).*/\1/p' "$log" | sed -n 1p)"
        doorbell="$(builtin printf '0x%x' $((${its:-0} + 0x10040)))"
        if grep -aqE "PCI\] msix 03:00.0 enabled=y .* target=$doorbell tx used=1" "$log" \
            && grep -aqE 'PCI\] msix 03:00.0 vec0 event=0 lpis=[0-9]+ vec1 event=1 lpis=[1-9]' "$log" \
            && ! grep -aq 'AARCH64-TRAP\] unhandled' "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      MSI-X on bus 3 did not deliver (log: $log)"
        fi
    }
    par "irq: ITS device on bus 3" pci_its_bus3_aarch64
    pci_its_six_aarch64() {
        local label="irq: six MSI devices on aarch64"
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"
        a64_kbuild "qemu,pci,its-six-device-probe" || { bad; return; }
        a64_kernel_check || return
        local log="$ROW_DIR/pci-its-six.log" img_copy="$ROW_DIR/pci-its-six.img"
        local -a devices=()
        local i
        for i in 1 2 3 4 5 6; do
            devices+=(-netdev "user,id=net$i" -device "virtio-net-pci,netdev=net$i,disable-legacy=on")
        done
        rm -f "$log"; cp "$A64_IMG" "$img_copy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$img_copy" "${devices[@]}" >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 60 ]; do
            grep -aq 'ITS\] simultaneous PCI mappings=6 unmapped=6' "$log" && break
            grep -aq 'AARCH64-TRAP\] unhandled' "$log" && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "$img_copy"
        if grep -aq 'ITS\] simultaneous PCI mappings=6 unmapped=6' "$log" \
            && ! grep -aq 'AARCH64-TRAP\] unhandled' "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      six simultaneous MSI-X mappings were not completed (log: $log)"
        fi
    }
    par "irq: six MSI devices on aarch64" pci_its_six_aarch64


} # gate rows

# gate-slot: iommu_net_row_aarch64 20
gate_rows_iommu_bail_row_aarch64() {
    iommu_bail_row_aarch64() { # iommu_bail_row_aarch64 <label> <PASS|CANARY>
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke" armed=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        [ "$expect" = CANARY ] && armed=iommu-fail-open
        a64_kbuild "$feats" || { bad; echo "      $feats aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/iommu-bail-aarch64-$expect.log"
        SECOND_NIC=1 BOOT_CANARY="$armed" pci_net_dhcp_boot_aarch64 "$log" iommu=smmuv3
        iommu_bail_verdict "$log" smmuv3 "$expect" "AARCH64-TRAP\] unhandled"
    }
    par "aarch64 iommu: a function whose driver gave up is blocked" iommu_bail_row_aarch64 "aarch64 iommu: a function whose driver gave up is blocked" PASS
} # gate rows

# gate-slot: ktest_row_coreoff 90
gate_rows_ktest_hotplug_stale_placement_canary_rv() {
    par "ktest hotplug stale placement canary (rv)" ktest_row_hotplug "ktest hotplug stale placement canary (rv)" rv "" "hotplug_wake_placed_on_the_stopped_cpu_runs" "canary=hotplug-stale-wake-stays"
    par "ktest hotplug irq move canary (rv)" ktest_row_hotplug "ktest hotplug irq move canary (rv)" rv "" "hotplug_irq_line_moves_off_the_stopped_cpu" "canary=irq-move-skip"
} # gate rows

# gate-slot: ktest_row_coreoff 110
gate_rows_ktest_hotplug_stale_placement_canary_arm() {
    par "ktest hotplug stale placement canary (arm)" ktest_row_hotplug "ktest hotplug stale placement canary (arm)" arm "" "hotplug_wake_placed_on_the_stopped_cpu_runs" "canary=hotplug-stale-wake-stays"
    par "ktest hotplug irq move canary (arm)" ktest_row_hotplug "ktest hotplug irq move canary (arm)" arm "" "hotplug_irq_line_moves_off_the_stopped_cpu" "canary=irq-move-skip"
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 100
gate_rows_x86_vkbd_row() {
    # virtio-input on x86_64 (Kconfig DRV_VIRTIO_INPUT): the kernel shell reads a
    # `-device virtio-keyboard-device` (a virtio-mmio v1 transport on microvm)
    # with the serial stdin silent. A typist in the background waits for the
    # recovery prompt and types `help` through the QEMU monitor
    # (tools/gate/qemu_sendkeys.py); the row needs the help text itself, which the
    # typed echo does not contain. The canary kernel drops every key byte at the
    # driver: the boot line is there, the shell never sees the command.
    x86_vkbd_row() { # x86_vkbd_row <label> <extra features or ""> <PASS|FAIL>
        local label="$1" extra="$2" expect="$3" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" sock="$CI_LOG_DIR/x86-${tag}.mon"
        x86_kbuild "$extra" "$kimg" || { bad; echo "      make x86_64 X86_64_SELECT=$extra did not build"; return; }
        rm -f "$sock"; : >"$log"
        par_ready
        ( local t=0
          while [ "$t" -lt 120 ] && ! grep -aqE "$RECOVERY_PROMPT_RE" "$log" 2>/dev/null; do t=$((t + 1)); sleep 0.5; done
          sleep 1
          python3 tools/gate/qemu_sendkeys.py "$sock" "help" ) >/dev/null 2>&1 &
        local typist=$!
        local stop="help +- this message" secs=60
        [ "$expect" = FAIL ] && { stop=""; secs=30; }
        x86_qemu "$kimg" "$log" "$secs" "$stop" -smp 1 -device virtio-keyboard-device \
            -chardev "socket,id=mon0,path=$sock,server=on,wait=off" -mon chardev=mon0,mode=readline \
            || { kill "$typist" 2>/dev/null; rm -f "$kimg" "$kimg.features" "$sock"; return; }
        wait "$typist" 2>/dev/null
        rm -f "$kimg" "$kimg.features" "$sock"
        grep -aqF '[VIRTIO-INPUT] keyboard events by interrupt' "$log" || why="no virtio-input boot line"
        if [ "$expect" = FAIL ]; then
            if grep -aqF -- 'help              - this message' "$log"; then
                bad; echo "      the canary build passed: the row does not discriminate"; echo "      log kept: $log"
            elif [ -n "$why" ]; then
                bad; echo "      $why: the canary never wired the device, so it proves nothing"; echo "      log kept: $log"
            else
                ok; echo "      canary failed as it must: the keyboard was wired, the command never reached the shell"; rm -f "$log"
            fi
            return
        fi
        [ -z "$why" ] && ! grep -aqF -- 'help              - this message' "$log" && why="the typed command never ran"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: virtio keyboard" x86_vkbd_row "x86_64: virtio keyboard" "" PASS
    par "x86_64: virtio keyboard canary" x86_vkbd_row "x86_64: virtio keyboard canary" "virtio-input-canary" FAIL
    # virtio-sound on x86_64 (Kconfig DRV_VIRTIO_SND): the device on the
    # microvm's virtio-mmio bus (version 2: the sound device has no legacy
    # interface) is found by the hardware bus, bring-up reads its streams and
    # picks a run point, and its interrupt line is wired. The playback itself
    # is `sh: beep on virtio-sound`; this machine boots the kernel shell and no
    # ring-3 one. The canary is the same boot with no sound device: no line.
    x86_snd_row() { # x86_snd_row <label> <with|without> <PASS|FAIL>
        local label="$1" dev="$2" expect="$3" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" extra=()
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
        [ "$dev" = with ] && extra=(-audiodev none,id=a -device virtio-sound-device,audiodev=a)
        x86_qemu "$kimg" "$log" 40 "$X86_SHELL" -smp 1 -global virtio-mmio.force-legacy=false ${extra[@]+"${extra[@]}"} \
            || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        grep -aqE '\[VIRTIO-SND\] virtio-mmio .* streams' "$log" || why="no virtio-sound bring-up line"
        grep -aqF '[VIRTIO-SND] completions by interrupt on line' "$log" || why="${why:+$why; }the line was not wired"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ "$expect" = FAIL ]; then
            if [ -n "$why" ]; then ok; echo "      canary failed as it must: no device, no line"; rm -f "$log"
            else bad; echo "      the canary build passed: the row does not discriminate"; echo "      log kept: $log"; fi
            return
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: virtio sound" x86_snd_row "x86_64: virtio sound" with PASS
    par "x86_64: virtio sound canary" x86_snd_row "x86_64: virtio sound canary" without FAIL
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 120
gate_rows_x86_64_pci_ahci_canary_ncq_off() {
    par "x86_64: PCI AHCI canary (NCQ off)" x86_ahci_row "x86_64: PCI AHCI canary (NCQ off)" NONCQ
} # gate rows

# gate-slot: x86_blk_idle_row 30
gate_rows_x86_pcspk_row() {
    # Ring-3 port I/O (Kconfig X86_IOPORT_*, `ty::IOPORT`, DEVICE_IOPORT_ENABLE):
    # BUZZDRV.ELF opens PIT channel 2 (0x42-0x43) and the speaker gate (0x61)
    # through its topology grants and checks, silently, that channel 2 counts
    # before it drives the PC speaker (`drivers/pcspk`); a speaker that does
    # not tick falls back to the pwm endpoint. q35 (its PIT and speaker), the
    # system volume on an `ich9-ahci` as in the AHCI rows above. The negative
    # half (a port outside the grant kills the task) is abitest's.
    x86_pcspk_row() {
        local label="x86_64: buzzer drives the PC speaker (q35)" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local def=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config
        rm -f "$kimg" "$kimg.features"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-pcspk.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-pcspk" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 ($def) did not build"; return; }
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" 90 'buzzdrv\] (PC speaker|FAILED)|KERNEL PANIC' -smp 1 \
            -drive "file=$dimg,if=none,format=raw,id=sata0" -device ich9-ahci,id=ahci -device ide-hd,drive=sata0,bus=ahci.0 \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        rm -f "$kimg" "$kimg.features" "$dimg"
        if ! grep -aqF '[buzzdrv] PC speaker: PIT channel 2 ticks, ports 0x42-0x43 and 0x61 open in ring 3' "$log"; then
            why="$(grep -a 'buzzdrv\]\|KERNEL PANIC' "$log" | sed -n 1p)"
            bad; echo "      ${why:-no [buzzdrv] line}"; echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "x86_64: buzzer drives the PC speaker (q35)" x86_pcspk_row
    # Kconfig HUNG_DETECT: the hung-task detector's action end to end on x86_64
    # (`hung_row`'s scenario: the ring-3 buzzer driver of the PC-speaker row's
    # q35 machine and AHCI disk, a kernel built with the action under test).
    x86_hung_row() { # <label> <RESTART|SAFE_STOP> <canary: yes|no>
        local label="$1" action="$2" canary="$3" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" log2="$CI_LOG_DIR/x86-${tag}-2.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local def="$CI_LOG_DIR/x86-${tag}.defconfig"
        local -a app=() dev=(-drive "file=$dimg,if=none,format=raw,id=sata0" -device ich9-ahci,id=ahci -device ide-hd,drive=sata0,bus=ahci.0)
        local secs="${HUNG_ROW_S:-240}"
        local append="hung_setup_s=$((secs - 80))"
        [ "$canary" = yes ] && append="$append canary=hung-action-skip"
        app=(-append "$append")
        cp "${REPO_ROOT}/config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config" "$def"
        printf 'CONFIG_HUNG_ACTION_%s=y\nCONFIG_HUNG_TASK_TIMEOUT_MS=1000\n' "$action" >>"$def"
        rm -f "$kimg" "$kimg.features"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_SELECT=hung-smoke X86_64_KCONFIG="$AZOS_OUT/build/x86_64-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-${tag}" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (HUNG_ACTION_$action, hung-smoke) did not build"; return; }
        if ! grep -q "^CONFIG_HUNG_ACTION_${action}=y\$" "$AZOS_OUT/build/x86_64-${tag}.config" \
            || ! grep -q '^CONFIG_HUNG_TASK_TIMEOUT_MS=1000$' "$AZOS_OUT/build/x86_64-${tag}.config"; then
            bad; echo "      the expanded configuration lost HUNG_ACTION_$action or the 1 s timeout"; return
        fi
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" "$secs" '\[HUNGACT\] (PASS|FAIL)|KERNEL PANIC' -smp 2 ${app[@]+"${app[@]}"} "${dev[@]}" \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        local verdict
        verdict="$(grep -a "\[HUNGACT\] \(PASS\|FAIL\)" "$log" | sed -n '1p')"
        grep -aq 'KERNEL PANIC' "$log" && why="$(grep -a 'KERNEL PANIC' "$log" | sed -n 1p)"
        [ -z "$why" ] && ! grep -aq "\[HUNG\] task blocked on a call" "$log" && why="the pass never reported the waiting call ([HUNG] line missing)"
        if [ -z "$why" ] && [ "$canary" = yes ]; then
            case "$verdict" in "[HUNGACT] FAIL: action "*) ;; *) why="the canary did not fail the row: '${verdict:-no verdict}'" ;; esac
        elif [ -z "$why" ]; then
            case "$verdict" in "[HUNGACT] PASS"*) ;; *) why="${verdict:-no [HUNGACT] verdict within $secs s}" ;; esac
        fi
        if [ -z "$why" ] && [ "$canary" = no ] && [ "$action" = SAFE_STOP ]; then
            if ! grep -aq "SAFETY\] ESTOP record durable (action 15)" "$log"; then
                why="the latching record (action 15) was never acknowledged durable"
            else
                X86_MACHINE=q35 x86_qemu "$kimg" "$log2" $((secs / 2)) 'SAFETY\] ESTOP restored|booting released|KERNEL PANIC' -smp 2 "${dev[@]}" || true
                grep -aq "SAFETY\] ESTOP restored: the last session ended latched (action 15)" "$log2" \
                    || why="boot 2 did not restore the latch from the action-15 record: $(grep -a -m2 'SAFETY\] ESTOP' "$log2")"
            fi
        fi
        rm -f "$kimg" "$kimg.features" "$dimg"
        if [ -n "$why" ]; then
            bad; echo "      $why"
            grep -a "\[HUNG\]\|\[HUNGACT\]\|\[SUP\]\|\[SAFETY\]" "$log" | sed -n '1,10p' | sed 's|^|        |'
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log" "$log2"
    }
    par "x86_64: hung: restart action" x86_hung_row "x86_64: hung: restart action" RESTART no
    par "x86_64: hung: restart action, canary" x86_hung_row "x86_64: hung: restart action, canary" RESTART yes
} # gate rows

# gate-slot: x86_blk_idle_row 60
gate_rows_x86_64_iommu_a_function_whose_driver_gave_up_is_blocked() {
    par "x86_64 iommu: a function whose driver gave up is blocked" x86_iommu_row "x86_64 iommu: a function whose driver gave up is blocked" \
        amd-iommu,dma-remap=on amd-vi PASS bail
} # gate rows

# gate-slot: asym_y_without_energy_x86 40
gate_rows_asym_placement_canary_x86() {
    par "asym placement canary (x86)" asym_x86_row "asym placement canary (x86)" y "asym_rt_task_placed_on_a_big_cpu" "asym-rt-place-flat"
} # gate rows

# gate-slot: asym_y_without_energy_x86 60
gate_rows_asym_capacity_canary_x86() {
    par "asym capacity canary (x86)" asym_x86_row "asym capacity canary (x86)" y "asym_classes_installed asym_misfit_leaves_the_small_cpu asym_rt_task_placed_on_a_big_cpu" "asym-capacity-flat"
} # gate rows

# gate-slot: asym_y_without_energy_x86 80
gate_rows_asym_bounce_canary_x86() {
    par "asym bounce canary (x86)" asym_x86_row "asym bounce canary (x86)" y "asym_periodic_hog_does_not_bounce asym_rt_task_placed_on_a_big_cpu" "asym-place-small"
} # gate rows

# gate-slot: ktest_leak_note_rv 40
gate_rows_ktest_hotplug_stale_placement_canary_x86() {
    par "ktest hotplug stale placement canary (x86)" x86_ktest_row_hotplug "ktest hotplug stale placement canary (x86)" "" "hotplug_wake_placed_on_the_stopped_cpu_runs" "canary=hotplug-stale-wake-stays"
    par "ktest hotplug irq move canary (x86)" x86_ktest_row_hotplug "ktest hotplug irq move canary (x86)" "" "hotplug_irq_line_moves_off_the_stopped_cpu" "canary=irq-move-skip"
} # gate rows

# gate-slot: irq_order_row 10
gate_rows_irq_order_row() {
    # ── DAIF: the interrupt-mask primitives are compiler barriers ──
    #
    # aarch64's `read_daif`/`write_daif`/`enable_irq` were `nomem`, so LLVM
    # could move plain loads and stores across `ARCH.disable_all()` /
    # `restore()`, out of the window the caller masked. They are barriers now
    # (riscv64's `sstatus` accessors always were). `irq-order-probe` builds
    # `azos_irq_order_probe` (kernel/src/smokes/irq_order_probe.rs): store 1,
    # mask, store 2, restore. Read in the disassembly: two stores, the first
    # before the masking write (`csrw sstatus` / `msr DAIF`).
    #
    # Canary (both ISAs, in the gate): `irq-nomem-canary` gives the mask asm
    # `nomem` back; the first store is then dead and LLVM drops it, so the
    # row must find one store, or the first store after the mask.
    irq_order_row() { # irq_order_row <isa: rv|arm|x86> <features> <pass|canary>
        local isa="$1" feats="$2" want="$3" elf objdump dis mask
        local label="irq order: store before mask ($isa)"
        [ "$want" = canary ] && label="irq order: canary refused ($isa)"
        printf "  %-26s" "${label}..."
        if [ "$isa" = rv ]; then
            kbuild "$feats" || { bad; echo "      riscv64 --features $feats did not build"; return; }
            elf="$KERNEL"; mask='csrw[[:space:]]+sstatus'
        elif [ "$isa" = x86 ]; then
            local kimg="$CI_LOG_DIR/kernel-irq-order-$want-x86"
            x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 X86_64_SELECT=$feats did not build"; return; }
            elf="$kimg"; mask='[[:space:]]cli$'
        else
            a64_kbuild "$feats" || { bad; echo "      aarch64 --features $feats did not build"; return; }
            elf="$A64_KERNEL"; mask='msr[[:space:]]+DAIF,'
        fi
        objdump="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump"
        dis="$("$objdump" -d --no-show-raw-insn --disassemble-symbols=azos_irq_order_probe "$elf" 2>/dev/null \
               | grep -E '^[[:space:]]*[0-9a-f]+:[[:space:]]')"
        local stores first_store first_mask
        local st='[[:space:]](sd|str)[[:space:]]'
        [ "$isa" = x86 ] && st='[[:space:]]movq[[:space:]]+\$0x[12], \(%rdi\)'
        stores="$(printf '%s\n' "$dis" | grep -cE "$st")"
        first_store="$(printf '%s\n' "$dis" | grep -nE "$st" | sed -n '1s/:.*//p')"
        first_mask="$(printf '%s\n' "$dis" | grep -nE "$mask" | sed -n '1s/:.*//p')"
        if [ -z "$dis" ] || [ -z "$first_mask" ]; then
            bad; echo "      azos_irq_order_probe not found or has no mask instruction in $elf"; return
        fi
        local ordered=0
        [ "$stores" -eq 2 ] && [ -n "$first_store" ] && [ "$first_store" -lt "$first_mask" ] && ordered=1
        if { [ "$want" = pass ] && [ "$ordered" = 1 ]; } || { [ "$want" = canary ] && [ "$ordered" = 0 ]; }; then
            ok; return
        fi
        bad; echo "      stores=$stores first store at line ${first_store:-none}, first mask at line $first_mask:"
        printf '%s\n' "$dis" | sed 's/^/        /'
    }
    par -s "irq order: store before mask (rv)" irq_order_row rv qemu,irq-order-probe pass
    par -s "irq order: store before mask (arm)" irq_order_row arm qemu,irq-order-probe pass
} # gate rows

# gate-slot: irq_order_row 30
gate_rows_irq_order_store_before_mask_x86() {
    par -s "irq order: store before mask (x86)" irq_order_row x86 irq-order-probe pass
} # gate rows

# gate-slot: estop_release_authority_binary_canary 20
gate_rows_killswitch_gpio_scenario() {
    # THE PHYSICAL KILL SWITCH — the third of the four e-stop sources, and the
    # one QEMU cannot present by itself.
    #
    # Two things had to be built before this could be asserted at all, and both
    # were defects rather than missing test scaffolding:
    #
    #  1. `sys-wdt`, which owned this poll until the edge interrupt and the
    #     `kill-switch` task replaced it, NEVER RAN UNDER LOAD. Priority 20 —
    #     the lowest in the system bar idle — under strict priority with no
    #     aging. Measured with a probe verified present in the binary: it
    #     entered and iterated on an idle boot and did not execute one
    #     instruction in 50 s with the companion link, a disk and a NIC attached.
    #     Six mechanisms died with it: stack canaries, timer liveness, this
    #     poll, the flight-recorder flush, driver health and the OTA boot-good
    #     mark. It is now priority 11, pinned to hart 2, and sleeps on a timer
    #     instead of spinning.
    #  2. The branch was not EDGE-TRIGGERED, because it had never run twice.
    #     One press wrote 14 durable `SAFETY_ESTOP` records at 500 ms apart.
    #
    # `estop_gpio_pin` is set by the smoke task, not by CONFIG.INI, and the
    # ORDER is the reason: every simulated GPIO pin powers up reading 0 and the
    # switch is active-low, so a configured pin would latch the e-stop at the
    # arm before anything could move. The task drives the pin high —
    # the released switch, which on a board is a pull-up — and only then arms
    # the config. See `estop_gpio_smoke_task`.
    killswitch_gpio_scenario() {
        companion_peer_required || return 0
        local label="safety: kill switch (gpio)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/killswitch-gpio.log"
        local blog="$CI_LOG_DIR/killswitch-gpio-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,estop-gpio-smoke"
        make_disk $AZOS_OUT/build/disk-estopgpio.img

        # `--kernel-drive` is the TCP script with the PKT_ESTOP withheld: the
        # peer only ever asks the robot to MOVE, so whatever stops it can only
        # have been the switch.
        # QEMU is killed on the recorder's own word, not on a timer (FX11):
        # the settle ends when the kernel says the latching record's fsync
        # returned (`[SAFETY] ESTOP record durable`, printed by the task that
        # wrote it, after the device flush), with 30 s as a ceiling only. Gate
        # 792e33af killed this boot 4 s after DONE with the record still in
        # RAM, and the latch row after it booted released.
        PEER_BOOT_DONE_RE='SAFETY\] ESTOP record durable' \
        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-estopgpio.img 30 \
            --kernel-drive --duration 50 --gap 0.25

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the kernel's companion link never connected, so the"
            echo "      wheels were never turning. logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "ESTOPGPIO] kill switch armed" "$log" 2>/dev/null; then
            bad; echo "      the smoke task never armed the pin — nothing was"
            echo "      testable. logs kept: $log $blog"; return
        fi

        # Two anchors, and they are not interchangeable.
        #
        # `wdt_line` is where the watchdog RECORDED the event; `press_line` is
        # where the switch was pressed. The stop is applied by the actuation
        # gate, which can zero a wheel BEFORE the watchdog task gets to print,
        # so "the wheel stopped because of the press" must be measured against
        # the press. Gate 78 failed on exactly that: press at 532,
        # right wheel zeroed at 537, watchdog record at 538, left wheel at 540 —
        # both wheels stopped after the press, and the row still called it
        # "THE KILL SWITCH DID NOT HOLD".
        #
        # The record is still required to exist, and exactly once: that is the
        # `hits` check below, and it is a different property from the ordering.
        local wdt_line hits press_line
        wdt_line=$(grep -an "KILLSW] GPIO ESTOP" "$log" 2>/dev/null | sed -n "1p" | cut -d: -f1)
        press_line=$(grep -an "ESTOPGPIO] pressing the kill switch" "$log" 2>/dev/null | sed -n "1p" | cut -d: -f1)
        if [ -z "$press_line" ]; then
            bad; echo "      the smoke task never pressed the switch — nothing was"
            echo "      testable. logs kept: $log $blog"; return
        fi
        if [ -z "$wdt_line" ]; then
            bad; echo "      the kill-switch task never saw the switch. If this went"
            echo "      red after a scheduling change, check FIRST that kill-switch"
            echo "      runs at all under load (sys-wdt, which polled it before"
            echo "      2026-10-23, did not until 2026-09-10)."
            echo "      logs kept: $log $blog"; return
        fi
        # The press reached the task by its EDGE, not by the slow re-check: the
        # task prints the edge-to-latch time only for a press an edge woke it
        # for. The number is TCG time and is not asserted (the 1 ms target is
        # the board's); a press the re-check found has no such line.
        local edge_us
        edge_us=$(grep -a "KILLSW] edge to latch" "$log" 2>/dev/null | sed -n "1p" | tr -d '\r' | sed 's/.*latch \([0-9]*\) us.*/\1/')
        if [ -z "$edge_us" ]; then
            bad; echo "      the press was not taken by its edge (no 'edge to latch'"
            echo "      line): the stop came from the re-check, up to"
            echo "      KILL_SWITCH_RECHECK_MS late. logs kept: $log $blog"; return
        fi
        # The latching record reached the medium before QEMU was killed: the
        # marker follows the fsync, and it must follow the press. Canary,
        # run by hand: `PEER_BOOT_QEMU_EXTRA="-append canary=log-latch-defer"`
        # holds every flush back while the record is pending, and this row
        # goes red here (the latch row after it boots released).
        local durable_line
        durable_line=$(grep -an "SAFETY\] ESTOP record durable (action 2)" "$log" 2>/dev/null | sed -n "1p" | cut -d: -f1)
        if [ -z "$durable_line" ] || [ "$durable_line" -lt "$press_line" ]; then
            bad; echo "      the latching SAFETY_ESTOP was never acknowledged durable"
            echo "      before QEMU was killed (no fsync covered it):"
            grep -a "ESTOPGPIO\] recorder\|SAFETY\] ESTOP record" "$log" | tr -d '\r' | sed "s|^|        |"
            echo "      logs kept: $log $blog"; return
        fi
        # Exactly one record for one press: the edge trigger.
        hits=$(grep -ac "KILLSW] GPIO ESTOP" "$log" 2>/dev/null)
        if [ "$hits" -ne 1 ]; then
            bad; echo "      one press produced $hits e-stop records. A held switch"
            echo "      is one event; repeating it writes a durable record every"
            echo "      500 ms and buries the incident it is meant to explain."
            echo "      logs kept: $log $blog"; return
        fi

        local drove_l drove_r
        drove_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$wdt_line" '$1 < n' | grep -c .)
        drove_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$wdt_line" '$1 < n' | grep -c .)
        if [ "$drove_l" -lt 1 ] || [ "$drove_r" -lt 1 ]; then
            bad; echo "      the wheels were never turning before the switch was"
            echo "      pressed (left=$drove_l right=$drove_r), so stopping proves nothing."
            grep -a -m6 "ACTSMOKE] kernel motor" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        # The peer must still have been ASKING after the press, or a stopped
        # wheel proves only that nobody wanted it to move.
        local asks_after
        asks_after=$(grep -an "TCP-RX" "$log" 2>/dev/null \
                     | awk -F: -v n="$wdt_line" '$1 > n' | grep -c .)
        if [ "$asks_after" -lt 5 ]; then
            bad; echo "      the companion stopped talking after the switch was pressed"
            echo "      ($asks_after frames), so the latch was never tested."
            echo "      logs kept: $log $blog"; return
        fi

        # FINAL STATE, not absence of transitions — see the TCP scenario above
        # for why. This is where that false green was measured: without the
        # latch the wheel stayed at 80 and the change-only marker said nothing,
        # so counting non-zero lines after the press returned 0 and passed.
        #
        # Three facts per wheel: its last applied duty is 0, no non-zero duty
        # was applied after the press, and the stop wrote it (`ACTREC`, every
        # write, not change-only) after the press. The last `ACTSMOKE` line
        # itself may come BEFORE the press: the wheels here toggle 80/0 with
        # the peer's command age, and since the edge interrupt
        # the latch lands within a millisecond of the press, often while the
        # wheel already reads 0, so the change-only marker has nothing new to
        # print. It came after the press under the 500 ms poll by accident.
        local wheel
        for wheel in 0 1; do
            local last ln val after_nz stop_rec
            last=$(grep -an "ACTSMOKE] kernel motor id=$wheel duty=" "$log" 2>/dev/null | tr -d '\r' | sed -n '$p')
            ln=${last%%:*}; val=${last##*duty=}
            after_nz=$(grep -an "ACTSMOKE] kernel motor id=$wheel duty=" "$log" 2>/dev/null | tr -d '\r' \
                       | grep -v "duty=0$" | awk -F: -v n="$press_line" '$1 > n' | grep -c .)
            stop_rec=$(grep -an "ACTREC] motor id=$wheel .*duty=0 " "$log" 2>/dev/null \
                       | awk -F: -v n="$press_line" '$1 > n' | grep -c .)
            if [ -z "$last" ] || [ "$val" != "0" ] || [ "$after_nz" -ne 0 ] || [ "$stop_rec" -lt 1 ]; then
                bad; echo "      THE KILL SWITCH DID NOT HOLD (wheel $wheel). Its last applied"
                echo "      duty must be 0, nothing non-zero may follow the press, and the"
                echo "      stop must write it after the press; got last=${last:-<none>},"
                echo "      non-zero after=$after_nz, stop writes after=$stop_rec"
                echo "      (press at line $press_line, record at $wdt_line)"
                echo "      logs kept: $log $blog"; return
            fi
        done
        # Boot 1's log outlives this verdict: `safety: latch survives reboot`
        # boots the disk this boot left, and when it goes red the question is
        # what THIS boot did with the record. That row removes it on ok.
        ok; rm -f "$blog"
    }
    par -s "safety: kill switch (gpio)" killswitch_gpio_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 20
gate_rows_drivers_moving_driver_supervised() {
    # The buzzer's ring-3 host killed under the component manager's
    # supervision (`supall_row`, defined beside the aarch64 drivers row), and its canary.
    par_row supall_row "drivers: moving driver supervised" rv "" PASS
    par_row supall_row "drivers: moving driver supervised, canary" rv ",supall-canary" FAIL
    # Kconfig HUNG_DETECT: the hung-task detector's action end to end (`hung_row`).
    par_row hung_row "hung: restart action (rv)" rv RESTART no
    par_row hung_row "hung: restart action, canary (rv)" rv RESTART yes
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 60
gate_rows_drivers_restart_no() {
    par_row drvplace_row "drivers: restart = no" rv "qemu,restart-smoke" restart
    par_row drvplace_row "drivers: restart key canary" rv "qemu,restart-canary" restart-canary
} # gate rows

# gate-slot: pci_enum_row_riscv64 10
gate_rows_pci_enum_row_riscv64() {
    # ── Native PCI enumeration (riscv64) ───────────
    # ECAM and the 32-bit BAR window from the DTB's `pci-host-ecam-generic`
    # node (`[PCI] host bridge: ... (dtb)`; `(built-in)` would mean the
    # kernel fell back to its constants), the PLIC from its own
    # `riscv,plic0` node; one `[PCI]` line per function,
    # keyed on the vendor:device pair QEMU itself assigns (1af4:1042 virtio-
    # blk, 1b36:0010 nvme, 1af4:1041 virtio-net). BAR addresses are 0x0 here —
    # no firmware assigns them. Plain `virt` (PLIC); the AIA machine has its
    # own rows below.
    pci_enum_row_riscv64() {
        local label="pci: bus 0 enumerates (riscv64)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "qemu,pci" || return
        dd if=/dev/zero of="$CI_LOG_DIR/pci-blk.img" bs=1M count=8 2>/dev/null
        dd if=/dev/zero of="$CI_LOG_DIR/pci-nvme.img" bs=1M count=8 2>/dev/null
        local log="$CI_LOG_DIR/pci-enum-riscv64.log"
        rm -f "$log"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -drive file="$CI_LOG_DIR/pci-blk.img",if=none,format=raw,id=hd0 \
            -device virtio-blk-pci,drive=hd0,disable-legacy=on \
            -drive file="$CI_LOG_DIR/pci-nvme.img",if=none,format=raw,id=hd1 \
            -device nvme,serial=deadbeef,drive=hd1 \
            -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on \
            >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 60 ]; do
            grep -aq "PCI\] pci 00:03.0 1af4:1041" "$log" 2>/dev/null && break
            grep -aqE "$QEMU_FAIL_RE" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        if grep -aqE "$QEMU_FAIL_RE" "$log" 2>/dev/null; then
            bad; echo "      kernel fault during PCI enumeration — log kept: $log"; return
        fi
        if grep -aq "PCI\] pci 00:01.0 1af4:1042" "$log" \
            && grep -aq "PCI\] pci 00:02.0 1b36:0010" "$log" \
            && grep -aq "PCI\] pci 00:03.0 1af4:1041" "$log" \
            && grep -aq "msix=y" "$log" \
            && grep -aqF "[PCI] host bridge: ECAM 0x30000000 (dtb), mem32 0x40000000+0x40000000 (dtb)" "$log" \
            && grep -aqF "[DTB] UART=0x10000000, PLIC=0xc000000" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected DTB-sourced ECAM/mem32 and PLIC, and virtio-blk 1af4:1042, nvme 1b36:0010, virtio-net 1af4:1041 with msix=y — log kept: $log"
        fi
    }
    par "pci: bus 0 enumerates (riscv64)" pci_enum_row_riscv64
} # gate rows

# gate-slot: pci_aia_msix_row_riscv64 10
gate_rows_pci_aia_msix_row_riscv64() {
    pci_aia_msix_row_riscv64() {
        local label="aia: msix + uart via imsic"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "qemu,pci" || return
        local log="$CI_LOG_DIR/pci-aia-riscv64.log"
        pci_aia_boot_riscv64 "$log"
        if grep -aqE "EXCEPTION\]|$QEMU_FAIL_RE" "$log" 2>/dev/null; then
            bad; echo "      fault or FAILED line on the AIA machine — log kept: $log"; return
        fi
        # The AIA machine has no PLIC: the DTB line says so and the bus lists
        # none (a PLIC node would be `[HWBUS] plic@...`).
        if grep -aq "HWBUS\] plic@" "$log" 2>/dev/null; then
            bad; echo "      the bus listed a PLIC on the AIA machine — log kept: $log"; return
        fi
        if grep -aq "DTB\] AIA: APLIC=" "$log" \
            && grep -aqF "[DTB] UART=0x10000000, PLIC=none" "$log" \
            && grep -aqE "PCI\] msix 00:03.0 enabled=y .* tx used=1$" "$log" \
            && grep -aqE "PCI\] msix 00:03.0 vec0 id=[0-9]+ count=[0-9]+ vec1 id=[0-9]+ count=[1-9]" "$log" \
            && grep -aqE "IRQ\] AIA identity 10 \(uart\) delivered [1-9]" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected AIA selected, PLIC=none, MSI-X vec1 count>0 with used=1, uart identity 10 count>0 — log kept: $log"
        fi
    }
    par "aia: msix + uart via imsic" pci_aia_msix_row_riscv64
    pci_aia_msix_canary_riscv64() {
        local label="aia: msix canary (enable off)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "qemu,pci,azos_pci/msix-enable-canary" || return
        local log="$CI_LOG_DIR/pci-aia-canary-riscv64.log"
        pci_aia_boot_riscv64 "$log"
        # `delivery FAILED` is printed only when the completion happened
        # (used=1) and its vector count stayed 0 — the property broken.
        if grep -aq "EXCEPTION\]" "$log" 2>/dev/null; then
            bad; echo "      fault on the AIA machine — log kept: $log"
        elif grep -aqE "PCI\] msix 00:03.0 delivery FAILED: used=1 but vec1 count=0" "$log" \
            && grep -aqE "PCI\] msix 00:03.0 enabled=n " "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      canary did not bite: expected enabled=n and 'delivery FAILED: used=1' — log kept: $log"
        fi
    }
    par "aia: msix canary (enable off)" pci_aia_msix_canary_riscv64
} # gate rows

# gate-slot: iommu_net_row_riscv64 20
gate_rows_iommu_bail_row_riscv64() {
    iommu_bail_row_riscv64() { # iommu_bail_row_riscv64 <label> <PASS|CANARY>
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "$feats" || return
        local log="$CI_LOG_DIR/iommu-bail-riscv64-$expect.log"
        local -a armed=(); [ "$expect" = CANARY ] && armed=(-append canary=iommu-fail-open)
        pci_net_dhcp_boot_riscv64 "$log" "" -device riscv-iommu-pci -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on ${armed[@]+"${armed[@]}"}
        iommu_bail_verdict "$log" riscv-iommu "$expect" "EXCEPTION\]|panic"
    }
    par "iommu: a function whose driver gave up is blocked" iommu_bail_row_riscv64 "iommu: a function whose driver gave up is blocked" PASS
} # gate rows

# gate-slot: masked_window_row 10
gate_rows_masked_window_row() {
    # The console's interrupts-masked window: the lat smoke's
    # load prints a ~100-byte line every other period, and with `lat-trace`
    # the tracer names the worst masked windows by site. Every window at a
    # console site (`crates/drivers/console/src/uart.rs`) must be at most
    # 2,000 ns of -icount time. Kernel lines are formatted before the UART
    # lock (`kernel_print`) and copied into the TX ring in blocks
    # (`TxRing::put`): measured 1,800 ns riscv64, 1,935 ns aarch64, the same
    # in 5 runs each. Before, one line's hold was 9.7 us (formatting under
    # the lock), longer than the timer-ISR entry. Canary (by hand):
    # `console-format-in-lock` -> 14,800 ns riscv64, 8,774 ns
    # aarch64, red. Compile errors: the build's own FAIL line. The smoke
    # prints every site the run's tracks kept (the 64 longest), not the
    # worst five: since other sites passed 7 us (2026-10) a 2 us console
    # window ranks below the fifth and a top-5 read could not see it, so the
    # row waits for the smoke's verdict line, which follows the summary.
    #
    # The run's interrupts-masked windows against the RT contract (front
    # irq-windows): every window the tracer closed while the smoke
    # measured, on every site, is at most Kconfig LOCK_MAX_HOLD_US (100 us on
    # the gate's cells, 50 us HWCLASS_EMBEDDED: the bound the lockdep hold
    # rows enforce, read by the kernel from its own .config). The kernel
    # prints the verdict, `[LATTRACE] run irqsoff PASS|FAIL max_ns= hart=
    # site= end= bound_ns=` (kernel/src/lat_trace.rs); the row requires PASS
    # and prints the three longest sites. Measured after the front, -icount
    # (3 boots each, longest window): riscv64 9,100-10,900 ns, aarch64
    # 6,933-7,707, both the interrupt path to the next task (the trap entry,
    # the timer ISR, do_schedule's EEVDF pick and the switch); before it
    # memobj.rs's release, 14,100 / 13,058 (64 frames freed under MEMOBJS,
    # irqsave), and task creation, 9,700 / 8,564 (masked whole). Canary
    # `lat-irqsoff-canary`: task creation's POOL_LOCK step, masked, spins
    # twice the bound; the verdict must be FAIL with a window of at least
    # that at that step (scheduler/mod.rs, PoolGuard): 202,500 ns riscv64.
    masked_window_row() { # masked_window_row <label> <isa: rv|arm> <features> <check: console|irqsoff|irqsoff-canary>
        local label="$1" isa="$2" feats="$3" check="$4"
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
            grep -aqE '^\[LAT\] (PASS|FAIL) ' "$log" 2>/dev/null && break
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        local clean="$log.txt" sites worst verdict bound
        tr -d '\r' <"$log" >"$clean"
        sites="$(grep -a '^\[LATTRACE\] run irq top' "$clean")"
        if [ -z "$sites" ]; then
            bad; echo "      no [LATTRACE] run irq lines — log kept: $log"; return
        fi
        if [ "$check" != console ]; then
            verdict="$(grep -a '^\[LATTRACE\] run irqsoff ' "$clean" | sed -n 1p)"
            worst="$(printf '%s\n' "$verdict" | sed -n 's/^\[LATTRACE\] run irqsoff [A-Z]* max_ns=\([0-9][0-9]*\) hart=[0-9][0-9]* site=[^ ][^ ]* end=[^ ][^ ]* bound_ns=[1-9][0-9]*$/\1/p')"
            bound="$(printf '%s\n' "$verdict" | sed -n 's/^.* bound_ns=\([1-9][0-9]*\)$/\1/p')"
            if [ -z "$worst" ] || [ -z "$bound" ]; then
                bad; echo "      no well-formed [LATTRACE] run irqsoff line: ${verdict:-none}"; echo "      log kept: $log"; return
            fi
            if [ "$check" = irqsoff ]; then
                if printf '%s\n' "$verdict" | qgrep -q '^\[LATTRACE\] run irqsoff PASS ' && [ "$worst" -le "$bound" ]; then
                    ok; echo "      ${verdict#\[LATTRACE\] run irqsoff }"
                    printf '%s\n' "$sites" | sed -n 1,3p | sed 's/^\[LATTRACE\] run irq /      /'
                    rm -f "$log" "$clean"
                else
                    bad; echo "      a masked window past the contract's bound: ${verdict#\[LATTRACE\] run irqsoff }"
                    printf '%s\n' "$sites" | sed -n 1,5p | sed 's/^/      /'; echo "      log kept: $log"
                fi
                return
            fi
            # irqsoff-canary: FAIL, at the canary's step, at least as long as its spin.
            if printf '%s\n' "$verdict" | qgrep -qE '^\[LATTRACE\] run irqsoff FAIL .* site=crates/core/sched/src/scheduler/mod\.rs:[0-9]+ ' \
               && [ "$worst" -ge $((2 * bound)) ]; then
                ok; echo "      canary: ${verdict#\[LATTRACE\] run irqsoff }"; rm -f "$log" "$clean"
            else
                bad; echo "      the POOL_LOCK spin did not fail the verdict at its step: ${verdict#\[LATTRACE\] run irqsoff }"
                echo "      log kept: $log"
            fi
            return
        fi
        if ! printf '%s\n' "$sites" | qgrep -q 'site=crates/drivers/console/src/uart.rs:'; then
            bad; echo "      no console window among the $(printf '%s\n' "$sites" | wc -l | tr -d ' ') traced sites (did the load print?); the worst five:"
            printf '%s\n' "$sites" | sed -n 1,5p | sed 's/^/      /'; echo "      log kept: $log"; return
        fi
        worst="$(printf '%s\n' "$sites" | grep 'site=crates/drivers/console/src/uart.rs:' \
            | sed -n 's/.* max_ns=\([0-9]*\) .*/\1/p' | sort -n | sed -n '$p')"
        if [ -z "$worst" ] || [ "$worst" -gt 2000 ]; then
            bad; echo "      console masked window ${worst:-?} ns > 2000 ns:"
            printf '%s\n' "$sites" | grep uart.rs | sed 's/^/      /'; echo "      log kept: $log"; return
        fi
        ok; echo "      console masked window max ${worst} ns"; rm -f "$log" "$clean"
    }
    par_row -s masked_window_row "console: masked window rv" rv "qemu,lat-smoke,lat-trace" console
    par_row -s masked_window_row "console: masked window arm" arm "qemu,lat-smoke,lat-trace" console
    par_row -s masked_window_row "lat: riscv64 irq-off windows" rv "qemu,lat-smoke,lat-trace" irqsoff
    par_row -s masked_window_row "lat: aarch64 irq-off windows" arm "qemu,lat-smoke,lat-trace" irqsoff
    par_row -s masked_window_row "lat: riscv64 irq-off canary" rv "qemu,lat-irqsoff-canary" irqsoff-canary
    par_row -s masked_window_row "lat: aarch64 irq-off canary" arm "qemu,lat-irqsoff-canary" irqsoff-canary
} # gate rows

# gate-slot: fat_lat_canary_row 20
gate_rows_lat_riscv64_virtio_blk_lock_across_wait_canary() {
    # virtio-blk's `BLK_LOCK` is not held
    # across the device request (submit under it, wait without it). The
    # rows above require `waits_locked=0`; these canaries hold it across
    # each wait again and must count the waits under it.
    par_row -s lat_wake_row "lat: riscv64 virtio-blk lock-across-wait canary" rv "qemu,blk-lock-wait-canary" BLKCANARY
    par_row -s lat_wake_row "lat: aarch64 virtio-blk lock-across-wait canary" arm "qemu,blk-lock-wait-canary" BLKCANARY
} # gate rows

# gate-slot: lx_module_row 10
gate_rows_lx_module_row() {
# ── The module loader end to end (both ISAs) ────
#
# `lx-server` kernels (Kconfig FOREIGN_DRIVERS_LX + LX_SERVER_SKELETON) start the
# empty Linux driver server LXSRV.ELF from its topology row; only
# `build/disk-lx.img` / `build/disk-aarch64-lx.img` carry it and the test
# module LXTEST.KO (our own C, compiled to an ET_REL `.ko` by `make
# lx-modules`; no Linux object exists in any image before stage L1). The
# server reads the module, has the kernel verify its SHA-256 against the
# table built into the kernel (`DOMAIN_MODULE_VERIFY`), relocates it into its
# own memory, has the kernel flip the text read-write -> read-execute
# (`DOMAIN_MODULE_MAP_X`, token-gated, the result read back by the kernel) and
# calls its init, whose value it recomputes. It also probes a forged token, an
# oversized range and a reused token, each of which must be refused.
#
#   load    PASS = the server's `init=... PASS` line (value equal, all three
#           probes refused) and the kernel's `mapped RX ... W^X read back`;
#   tamper  one byte inside LXTEST.KO's .text flipped on the volume copy:
#           PASS = the kernel's `verify REFUSED ... RECORDED` line, the
#           server's refusal line, and NO executable mapping or init;
#   reloc-tamper  Kconfig LX_MODULE_POSTRELOC_DIGEST: the kernel flips one bit of
#           the module text after the flip to read-execute (kernel feature
#           runtime canary `lx-postreloc-tamper`, what a server writing after relocation
#           leaves): PASS = `map_x REFUSED ... RECORDED` for LXTEST.KO, the
#           kernel's `map_x TERMINATED the server` line (the server task ends,
#           the supervisor decides), and no executable mapping or init;
#   off     the default `qemu` kernel on the same volume: PASS = the boot
#           reaches the topology launcher and no `[LXSRV]`/`[LX] module`
#           line ever appears (no row, 630/631 unassigned).
#
# The Kbuild modules (`lx: Kbuild modules` row) on the
# same volume. SKIP, with the reason, when they were not built.
#   linux        PASS = LXBASE.KO (license=GPL) and XZ_DEC.KO (license=Dual
#                BSD/GPL) admitted with the pin's vermagic, kernel-verified and
#                mapped RX, and xz_dec.ko's decompression of XZTEST.XZ equal
#                to the server's own regeneration of the plaintext, a
#                corrupted copy refused, every kmalloc freed;
#   linux-tamper one bit of XZ_DEC.KO's .text flipped on the volume: PASS =
#                the kernel refuses and records XZ_DEC.KO, and xz_dec never
#                runs (the digest table covers the Linux modules too);
#   linux-other  canary: XZTEST.XZ replaced by XZOTHER.XZ (a valid stream of
#                another plaintext) and judged as `linux`: it must go red.
#
# The cooperative loop (crates/drivers/lx/emul on the server's guard-paged
# stacks and the vDSO clock, userspace/services/lxsrv/src/tasks.rs), which the
# server runs before the module path:
#   tasks        PASS = the `[LXSRV] tasks:` line has the order abcdefg (a
#                contended mutex handed over, a delayed work item waking a wait
#                queue, a completion, kthread_stop returning the thread's 7),
#                msleep(20) at least 20000 us on the vDSO clock (read off the
#                line here, not only the server's verdict), no error, PASS;
#   tasks-canary the same judgement on an LXSRV.ELF built with
#                `tasks-clock-canary` (a clock that jumps a second per pass,
#                no sleep): it must go red on the msleep time.
#
# Canaries, each its own row with expect FAIL: `lx-verify-canary` (the kernel
# skips the digest compare: the tamper row must go red), `lx-wx-canary` (the
# text is mapped writable AND executable: the kernel's readback must refuse,
# so the load row goes red) and `lx-server` under `off` (the server starts).
# A canary that "passes" means the property it guards is not what the row
# measures. Boots copies of the kernel and the disk (one image per QEMU).
lx_module_row() { # <label> <isa: rv|arm> <features> <mode: load|tamper|reloc-tamper|off|linux|linux-tamper|linux-other|tasks|tasks-canary|unlisted|per-device|whole-class> <expect: PASS|FAIL> [runtime canaries, comma-separated]
    local label="$1" isa="$2" feats="$3" mode="$4" expect="$5" rtc="${6:-}"
    local append=""; [ -n "$rtc" ] && append="canary=$rtc"
    local kdir="$AZOS_OUT/build/lx/kbuild/riscv64"; [ "$isa" = arm ] && kdir="$AZOS_OUT/build/lx/kbuild/aarch64"
    case "$mode" in linux*|hwcap*|zknh|unlisted|whole-class)
        if [ ! -f "$kdir/xz_dec.ko" ]; then
            skip_row "$label"
            printf "  %-26s%s\n" "${label}..." "SKIP (no Kbuild modules: see the 'lx: Kbuild modules' row)"; return 0
        fi ;;
    esac
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local tag; tag="lx-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/$tag.log" disk="$CI_LOG_DIR/$tag.img" kimg="$CI_LOG_DIR/$tag.kernel" diskname
    local tko=LXTEST.KO; [ "$mode" = linux-tamper ] && tko=XZ_DEC.KO
    rm -f "$log" "$disk" "$kimg"
    if ! logged make lx-modules; then bad; echo "      make lx-modules failed"; return; fi
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel (--features $feats) did not build"; return; fi
        cp "$KERNEL" "$kimg"; diskname=$AZOS_OUT/build/disk-lx.img
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel (--features $feats) did not build"; return; fi
        cp "$A64_IMG" "$kimg"; diskname=$AZOS_OUT/build/disk-aarch64-lx.img
    fi
    local lxf=""; [ "$mode" = tasks-canary ] && lxf=tasks-clock-canary
    row_disk "$diskname" "$disk" LXSRV_FEATURES="$lxf" || { bad; echo "      make $diskname failed"; return; }
    if [ "$mode" = linux-other ]; then
        if ! mcopy -o -i "$disk" "$AZOS_OUT/build/lx/kbuild/XZOTHER.XZ" ::XZTEST.XZ 2>/dev/null; then
            bad; echo "      could not put XZOTHER.XZ on the volume"; return
        fi
    fi
    if [ "$mode" = tamper ] || [ "$mode" = linux-tamper ]; then
        local ko="$CI_LOG_DIR/$tag.ko"
        rm -f "$ko"
        if ! mcopy -i "$disk" "::$tko" "$ko" 2>/dev/null \
           || ! python3 - "$ko" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
shoff = int.from_bytes(b[40:48], "little"); shnum = int.from_bytes(b[60:62], "little")
shstr = int.from_bytes(b[62:64], "little")
def sh(i, o, n): return int.from_bytes(b[shoff + i * 64 + o:shoff + i * 64 + o + n], "little")
names = sh(shstr, 24, 8)
for i in range(shnum):
    n = b[names + sh(i, 0, 4):].split(b"\0", 1)[0]
    if n == b".text" and sh(i, 32, 8) > 8:
        b[sh(i, 24, 8) + 4] ^= 0x01   # one bit of one instruction
        open(p, "wb").write(b)
        sys.exit(0)
sys.exit(1)
PY
        then bad; echo "      could not flip a byte of $tko's .text"; return; fi
        mcopy -o -i "$disk" "$ko" "::$tko"
        rm -f "$ko"
    fi
    par_ready   # the wait below happens in the job, not in the gate
    while [ $(qemu_count) -ge 4 ]; do sleep 2; done
    if [ "$isa" = rv ]; then
        par_ready
        # `zknh`: the same board with the SHA-2 scalar extension declared.
        local rvcpu=""; [ "$mode" = zknh ] && rvcpu="-cpu rv64,zknh=true"
        "$QEMU_RV" -machine virt $rvcpu -nographic -bios default -kernel "$kimg" -smp 4 \
            -global virtio-mmio.force-legacy=false ${append:+-append "$append"} \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kimg" ${append:+-append "$append"} -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 seen=0
    # Clock deadline, not a yield count: 120 s of wall time at most.
    local deadline=$(( $(date +%s) + 120 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        case "$mode" in
            load|tamper|reloc-tamper|linux*|hwcap*|zknh|unlisted|per-device|whole-class) grep -aqE "\[LXSRV\] (idle|.*FAIL)|\[LX\] module map_x TERMINATED" "$log" 2>/dev/null && break ;;
            tasks*) grep -aqE "\[LXSRV\] (tasks: |idle|.*FAIL)" "$log" 2>/dev/null && break ;;
            off) if grep -aqF "[compmgr] AzOS component manager" "$log" 2>/dev/null; then
                     # The launcher walks every row in one pass; give a started
                     # server 5 s to print before judging it absent.
                     [ "$seen" -eq 0 ] && seen=$(( $(date +%s) + 5 ))
                     [ "$(date +%s)" -ge "$seen" ] && break
                 fi ;;
        esac
        sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$disk"
    local v=FAIL why=""
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log"; then
        why="the kernel crashed"
    else
        case "$mode" in
        # The server's start is the placement record of its class's binding.
        load)
            if grep -aqE "\[LXSRV\] module lxtest init=.* refused: PASS" "$log" \
               && grep -aqE "\[LX\] module text mapped RX: .* W\^X read back" "$log" \
               && grep -aqE "\[HWBUS\] lx-test dt:azos,lx-test placed: linux/lxskel serves it from row [0-9]+ \(decision [1-9][0-9]*\)" "$log" \
               && ! grep -aqE "\[LXSRV\] .*FAIL|W\^X VIOLATED" "$log"; then v=PASS
            else why="no init PASS with a W^X read-back and the class's placement record (or a FAIL/VIOLATED line)"; fi ;;
        # The kernel lists the modules the bus's admitted devices justify, and a
        # module outside the list is refused (Kconfig LX_MODULE_MAP_PER_ID). The
        # skeleton's second test node is absent (canary `lx-skel-xz-absent`) or the
        # server serves one device (`LX_SERVER_PER_DEVICE`), so the list is
        # LXTEST.KO alone: the base and XZ_DEC.KO are neither handed over nor
        # loaded, and the server's own probe for XZ_DEC.KO, which a compromised
        # server could make, is refused and recorded. A kernel that admits what
        # the map lists (canary `lx-unjustified`) answers the probe with a token.
        unlisted)
            if grep -aqE "\[LXSRV\] module lxtest init=.* refused: PASS" "$log" \
               && ! grep -aqE "\[LX\] module (LXBASE|XZ_DEC)\.KO license=" "$log" \
               && grep -aqE "\[LXSRV\] probe unlisted module XZ_DEC\.KO: rc -1" "$log" \
               && grep -aqE "\[LX\] module verify REFUSED: tid [0-9]+ XZ_DEC\.KO no admitted device .* RECORDED" "$log" \
               && ! grep -aqE "\[LXSRV\] .*FAIL|W\^X VIOLATED" "$log"; then v=PASS
            else why="the list was not LXTEST.KO alone, or the probe for an unlisted module was not refused and recorded"; fi ;;
        # One server per device (LX_SERVER_PER_DEVICE): the class's second test
        # node is refused at bind, said and recorded, instead of shown bound to
        # a server that never drives it; the first is served, and the server
        # reaches idle in its first run. Needs no Kbuild module.
        per-device)
            if ! grep -aqE "\[HWBUS\] lx-xz dt:azos,lx-xz detected, not admitted \(linux lxskel\): another device of its class has the class's one server" "$log"; then
                why="the second device of the class was not refused at bind"
            elif grep -aqE "\[HWBUS\] lx-xz .* bound linux/" "$log"; then
                why="the second device of the class was shown bound"
            elif ! grep -aqE "\[LXSRV\] module lxtest init=.* refused: PASS" "$log" || grep -aqE "\[LXSRV\] .*FAIL|W\^X VIOLATED" "$log"; then
                why="the first device's leaf was not loaded and run (or a FAIL/VIOLATED line)"
            elif grep -aqE "\[compmgr\] (restart|give-up) LXSRV\.ELF" "$log" || ! grep -aqF "[LXSRV] idle" "$log"; then
                why="the server did not reach idle in its first run (it ended and was restarted)"
            else v=PASS; fi ;;
        # Without the option the kernel lists the whole class, whichever nodes are
        # there: the base and the decompression test load and pass.
        whole-class)
            if grep -aqE "\[LX\] module XZ_DEC\.KO license=.*kernel-verified, mapped RX" "$log" \
               && grep -aqE "\[LX\] xz_dec\.ko decompressed XZTEST\.XZ: .*: PASS" "$log" \
               && ! grep -aqE "\[LXSRV\] probe unlisted|\[LX\] module verify REFUSED|\[LXSRV\] .*FAIL" "$log"; then v=PASS
            else why="the whole class list was not loaded with the option off"; fi ;;
        reloc-tamper)
            if grep -aqE "\[LX\] module text frozen read-only, not executable: tid [0-9]+ LXTEST\.KO" "$log" \
               && grep -aqE "\[LX\] module map_x REFUSED: tid [0-9]+ LXTEST\.KO: .*relocated text.* RECORDED" "$log" \
               && grep -aqE "\[LX\] module map_x TERMINATED the server: tid [0-9]+ LXTEST\.KO" "$log" \
               && ! grep -aqE "\[LX\] module text mapped RX|\[LXSRV\] module lxtest init=" "$log"; then v=PASS
            else why="the text was not frozen before its digest, or the flipped text was mapped or run, or its refusal was not recorded, or the server was not ended"; fi ;;
        tamper)
            # Since L1 the server goes on to the Kbuild modules (when the
            # volume has them), each mapped once: every `text mapped RX` must
            # be one of theirs, none LXTEST.KO's.
            # A refused LXTEST.KO still takes its slot of the module window, so
            # the Kbuild set (two modules, when built) must still map at the
            # addresses the build hashed them at.
            local maps lxm want=0
            [ -f "$kdir/xz_dec.ko" ] && want=2
            maps="$(grep -acF "[LX] module text mapped RX" "$log")"
            lxm="$(grep -acE "\[LX\] module (LXBASE|XZ_DEC)\.KO license=" "$log")"
            if grep -aqE "\[LX\] module verify REFUSED: tid [0-9]+ LXTEST\.KO .*RECORDED" "$log" \
               && grep -aqF "[LXSRV] module LXTEST.KO verify REFUSED by the kernel" "$log" \
               && [ "${maps:-x}" = "${lxm:-y}" ] && [ "$maps" = "$want" ] \
               && ! grep -aqE "\[LXSRV\] module lxtest init=" "$log"; then v=PASS
            else why="the tampered module was not refused and recorded (or it was mapped/run)"; fi ;;
        off)
            if grep -aqF "[compmgr] AzOS component manager" "$log" \
               && ! grep -aqE "\[LXSRV\]|\[LX\] module" "$log"; then v=PASS
            else why="the boot did not reach the launcher, or a Linux server ran"; fi ;;
        linux|linux-other)
            local arch=riscv; [ "$isa" = arm ] && arch=aarch64
            local vm; vm="$(git -C "$REPO_ROOT" config -f .gitmodules --get-regexp '^submodule\..*/linux\.tag$' | awk '{ sub(/^v/, "", $2); print $2 }') SMP preempt $arch"
            # The first unmet condition is the reason, so a canary row shows
            # WHICH property caught it. (`[LX] module map_x REFUSED` is the
            # L0b oversized-range probe on LXTEST.KO: expected, not a fault.)
            # lxbase: lxh_alloc, lxh_free, lxh_hwcap, memset.
            local bimp=4
            if ! grep -aqF "[LX] module LXBASE.KO license=GPL vermagic='$vm' imports $bimp exports 9: kernel-verified, mapped RX" "$log"; then
                why="LXBASE.KO not admitted (GPL, vermagic '$vm'), verified and mapped"
            elif ! grep -aqF "[LX] module XZ_DEC.KO license=Dual BSD/GPL vermagic='$vm' imports 11 exports 4: kernel-verified, mapped RX" "$log"; then
                why="XZ_DEC.KO not admitted (Dual BSD/GPL, vermagic '$vm'), verified and mapped"
            elif ! grep -aqE "\[LX\] xz_dec\.ko decompressed XZTEST\.XZ: [0-9]+ -> 49152 bytes, ret 1, equal to the pattern; corrupted copy ret [2-8]; kmalloc/kfree ([1-9][0-9]*)/\1: PASS" "$log"; then
                why="xz_dec.ko's output is not the pattern, a corrupted copy decoded, or an allocation leaked"
            elif grep -aqE "\[LX\] (module (LXBASE|XZ_DEC)\.KO|XZ_DEC\.KO) .*(FAIL|REFUSED)|\[LX\] module verify REFUSED|\[LXSRV\] .*FAIL|W\^X VIOLATED" "$log"; then
                why="a FAIL/REFUSED line for a Linux module"
            else v=PASS; fi ;;
        hwcap|hwcap-canary|zknh)
            # The vDSO hwcap word this QEMU model must produce (
            # each ISA numbers its bits from 0): aarch64 `-cpu max`: crc32
            # aes pmull sha2 atomics (bits 0-4); riscv64 default `rv64`: zbb
            # zbc (bits 0-1); `-cpu rv64,zknh=true`: + zknh (bit 3).
            local want="0x1f" sha="armv8-ce" crc="arm64 CRC32 instructions" hz
            if [ "$isa" = rv ]; then
                want="0x3"; sha="zbb"; crc="riscv64 Zbc carry-less multiply"
                [ "$mode" = zknh ] && { want="0xb"; sha="zknh"; }
                hz=10000000
            else
                hz="$(grep -aoE "\[TIMER\] CNTFRQ_EL0: [0-9]+ Hz" "$log" | sed -n '1s/.*: \([0-9][0-9]*\) Hz/\1/p')"
            fi
            # The canary kernel publishes the word minus CRC32 (0x1e) / Zbc
            # (0x1), so the row reaches the check that matters: which CRC path
            # lxbase took.
            [ "$mode" = hwcap-canary ] && { [ "$isa" = rv ] && want="0x1" || want="0x1e"; }
            # The bits above are judged, the rest of the word is what the
            # model and the build add (the PMU counters ring 3 may read,
            # PMU_USER; aarch64 PAUTH): lxsrv must read the whole word.
            local mask=0x1f got hex; [ "$isa" = rv ] && mask=0xf
            got="$(grep -aoE '\[VDSO\] hwcap=0x[0-9a-f]+' "$log" | sed -n '1s/.*=//p')"
            hex="$(printf '0x%016x' "${got:-0}")"
            if [ -z "$got" ] || [ "$(( got & mask ))" -ne "$(( want ))" ]; then
                why="the kernel's hwcap word does not carry $want under $mask ($(grep -aoE '\[VDSO\] hwcap=[^ ]*' "$log" | sed -n 1p))"
            elif ! grep -aqF "[LX] vdso hwcap $hex; lxbase crc32_le: $crc" "$log"; then
                why="lxsrv did not read $hex from the vDSO, or lxbase did not pick '$crc' ($(grep -aoE 'lxbase crc32_le: .*' "$log" | sed -n 1p | tr -d '\r'))"
            elif ! grep -aqF "[CRYPTO] sha256 blocks: $sha" "$log"; then
                why="the kernel SHA-256 is not on '$sha'"
            elif [ -z "$hz" ] || ! tr -d '\r' < "$log" | qgrep -aqE "; counter hz $hz\$"; then
                why="lxsrv's counter frequency is not the kernel's ($hz Hz)"
            elif ! grep -aqE "\[LX\] xz_dec\.ko decompressed XZTEST\.XZ: .* equal to the pattern; .*: PASS" "$log"; then
                why="xz_dec.ko did not decompress XZTEST.XZ correctly on this path"
            else v=PASS; fi ;;
        tasks|tasks-canary)
            local tl us
            tl="$(grep -aE '\[LXSRV\] tasks: ' "$log" | sed -n 1p | tr -d '\r')"
            us="$(printf '%s' "$tl" | sed -n 's/.*msleep(20) \([0-9][0-9]*\) us.*/\1/p')"
            if [ -z "$tl" ]; then
                why="no [LXSRV] tasks: line (the loop hung or the server died)"
            elif [ -z "$us" ] || [ "$us" -lt 20000 ]; then
                why="msleep(20) took ${us:-?} us on the vDSO clock, under 20 ms"
            elif ! printf '%s' "$tl" | grep -qE 'order abcdefg, .* kthread_stop 7, .* errors 0, stacks [0-9]+x[0-9]+ KiB guarded: PASS$'; then
                why="the scene's verdict is not PASS: ${tl#*tasks: }"
            else v=PASS; fi ;;
        linux-tamper)
            if grep -aqE "\[LX\] module verify REFUSED: tid [0-9]+ XZ_DEC\.KO .*RECORDED" "$log" \
               && grep -aqF "[LX] module XZ_DEC.KO verify REFUSED by the kernel" "$log" \
               && grep -aqF "[LX] module LXBASE.KO license=GPL" "$log" \
               && ! grep -aqE "\[LX\] (module XZ_DEC\.KO license|xz_dec\.ko decompressed)" "$log"; then v=PASS
            else why="the tampered XZ_DEC.KO was not refused and recorded (or it was mapped/run)"; fi ;;
        esac
    fi
    if [ "$v" = "$expect" ]; then
        ok
        # A canary row says what it caught, so "red for the right reason" is
        # read off the gate output, not assumed.
        if [ "$expect" = FAIL ]; then
            echo "      canary caught: ${why}"
            grep -aE "W\^X VIOLATED|text mapped RX|init=|verify REFUSED|map_x REFUSED|\[LXSRV\] (up|.*FAIL)|xz_dec\.ko decompressed" "$log" \
                | grep -avE "asked for [0-9]+ pages" | tr -d '\r' | sed -n '1,3p' | sed 's/^/        /'
        fi
        rm -f "$log"
    else
        bad; echo "      expected $expect, got $v${why:+ ($why)}"; echo "      log kept: $log"
        grep -aE "\[LXSRV\]|\[LX\]" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'
    fi
}
} # gate rows

# gate-slot: lx_module_row 60
gate_rows_lx_post_relocation_tamper_refused() {
par_row lx_module_row "lx: post-relocation tamper refused"     rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper PASS lx-postreloc-tamper
par_row lx_module_row "lx: post-relocation canary (no digest)" rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper FAIL lx-postreloc-tamper,lx-postreloc-skip
par_row lx_module_row "lx: post-relocation commit-first canary"  rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper FAIL lx-postreloc-tamper,lx-postreloc-commit-first
par_row lx_module_row "lx: post-relocation option off loads"   rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_POSTRELOC_DIGEST=n,lx-server" load PASS
par_row lx_module_row "lx: post-relocation option-off canary"  rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_POSTRELOC_DIGEST=n,lx-server,lx-postreloc" load FAIL lx-postreloc-tamper
# Device-justified loading (Kconfig LX_MODULE_MAP_PER_ID, on by default with
# FOREIGN_DRIVERS_LX): with the second test node absent only the test leaf is listed,
# loaded and admitted; the option off lists the whole class; one server per
# device (LX_SERVER_PER_DEVICE) lists the first device's leaf. The canary admits
# what the map lists, so the probe gets a token. Rows that need the Kbuild
# modules skip without them.
par_row lx_module_row "lx: unlisted module refused (rv)"          rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" unlisted PASS lx-skel-xz-absent
par_row lx_module_row "lx: unlisted module canary (rv)"           rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" unlisted FAIL lx-skel-xz-absent,lx-unjustified
par_row lx_module_row "lx: option off lists the whole class (rv)" rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_MAP_PER_ID=n,lx-server" whole-class PASS lx-skel-xz-absent
par_row lx_module_row "lx: option-off canary (rv)"                rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_MAP_PER_ID=n,lx-server,lx-map-per-id" whole-class FAIL lx-skel-xz-absent
par_row lx_module_row "lx: one server per device (rv)"            rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_SERVER_PER_DEVICE=y,lx-server" per-device PASS
par_row lx_module_row "lx: per-id off loads (rv)"                 rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_MAP_PER_ID=n,lx-server" load PASS
par_row lx_module_row "aarch64 lx: unlisted module refused"       arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" unlisted PASS lx-skel-xz-absent
par_row lx_module_row "aarch64 lx: unlisted module canary"        arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" unlisted FAIL lx-skel-xz-absent,lx-unjustified
par_row lx_module_row "aarch64 lx: one server per device"         arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_SERVER_PER_DEVICE=y,lx-server" per-device PASS
par_row lx_module_row "aarch64 lx: option off lists the whole class" arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_MAP_PER_ID=n,lx-server" whole-class PASS lx-skel-xz-absent
} # gate rows

# gate-slot: lx_module_row 100
gate_rows_aarch64_lx_post_relocation_tamper_refused() {
par_row lx_module_row "aarch64 lx: post-relocation tamper refused"     arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper PASS lx-postreloc-tamper
par_row lx_module_row "aarch64 lx: post-relocation canary (no digest)" arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper FAIL lx-postreloc-tamper,lx-postreloc-skip
par_row lx_module_row "aarch64 lx: post-relocation commit-first canary"  arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server" reloc-tamper FAIL lx-postreloc-tamper,lx-postreloc-commit-first
par_row lx_module_row "aarch64 lx: post-relocation option off loads"   arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_POSTRELOC_DIGEST=n,lx-server" load PASS
par_row lx_module_row "aarch64 lx: post-relocation option-off canary"  arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,CONFIG_LX_MODULE_POSTRELOC_DIGEST=n,lx-server,lx-postreloc" load FAIL lx-postreloc-tamper
par_row lx_module_row "aarch64 lx: cooperative tasks"         arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        tasks        PASS
par_row lx_module_row "aarch64 lx: tasks clock canary"        arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        tasks-canary FAIL
} # gate rows

# gate-slot: iommu_net_row_riscv64 34
gate_rows_pci_bus_master_off_before_the_drivers() {
    par "pci: bus master off before the drivers" iommu_boot_row_riscv64 "pci: bus master off before the drivers" PASS master
    par "pci: bus master fail open canary" iommu_boot_row_riscv64 "pci: bus master fail open canary" CANARY master
} # gate rows

# gate-slot: iommu_net_row_aarch64 34
gate_rows_aarch64_pci_bus_master_off_before_the_drivers() {
    par "aarch64 pci: bus master off before the drivers" iommu_boot_row_aarch64 "aarch64 pci: bus master off before the drivers" PASS master
    par "aarch64 pci: bus master fail open canary" iommu_boot_row_aarch64 "aarch64 pci: bus master fail open canary" CANARY master
} # gate rows

# gate-slot: x86_blk_idle_row 71
gate_rows_x86_master_row() {
    # Bus mastering on a kernel that fails closed (`master_verdict`), behind
    # AMD-Vi and with no IOMMU at all: SeaBIOS drives the lsi53c895a, which no
    # kernel driver binds, and leaves it mastering. Under IOMMU_BYPASS the cut
    # stays and judges as with no unit.
    x86_master_row() { # x86_master_row <label> <qemu IOMMU device or ""> <PASS|CANARY> [CONFIG_ line]
        local label="$1" unit="$2" expect="$3" extra="$4" armed="" reason="no driver enabled it" bdf
        amd_vi_missing "$label" "$unit" && return
        [ "$expect" = CANARY ] && armed=iommu-fail-open
        [ -n "$unit" ] && [ -z "$extra" ] && reason="held by the IOMMU"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" kcfg="$AZOS_OUT/build/x86_64-${tag}.config" def
        def="$(x86_fc_defconfig "$extra")"
        rm -f "$kimg" "$kimg.features"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$kcfg" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-iommu-fc${extra:+-extra}" X86_64_IMG="$kimg" X86_64_SELECT=dhcp-smoke \
            && builtin printf '%s\n' dhcp-smoke >"$kimg.features" \
            || { bad; echo "      make x86_64 ($def, dhcp-smoke) did not build"; return; }
        for l in CONFIG_DEVICE_FAIL_CLOSED=y $extra; do
            grep -qx "$l" "$kcfg" || { bad; echo "      $kcfg lost $l"; return; }
        done
        par_ready
        local X86_MACHINE=q35
        x86_qemu "$kimg" "$log" 90 'DHCPSMOKE\]|KERNEL PANIC|\[X86-TRAP\]' -smp 1 -nic none ${unit:+-device "$unit"} \
            -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on -device lsi53c895a \
            ${armed:+-append canary=$armed} \
            || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        bdf="$(grep -aE 'PCI\] pci [0-9a-f:.]+ 1000:0012 ' "$log" | sed -n 's/.*pci \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        master_verdict "$log" "$bdf" "$reason" "$expect" 'KERNEL PANIC|\[X86-TRAP\]'
    }
    par "x86_64 pci: bus master off before the drivers (amd-vi)" x86_master_row "x86_64 pci: bus master off before the drivers (amd-vi)" \
        amd-iommu,dma-remap=on PASS
    par "x86_64 pci: bus master fail open canary (amd-vi)" x86_master_row "x86_64 pci: bus master fail open canary (amd-vi)" \
        amd-iommu,dma-remap=on CANARY
    par "x86_64 pci: bus master off before the drivers (no IOMMU)" x86_master_row "x86_64 pci: bus master off before the drivers (no IOMMU)" \
        "" PASS
    par "x86_64 pci: bus master off under IOMMU_BYPASS" x86_master_row "x86_64 pci: bus master off under IOMMU_BYPASS" \
        amd-iommu,dma-remap=on PASS CONFIG_IOMMU_BYPASS=y
    par "x86_64 pci: bus master fail open canary (no IOMMU)" x86_master_row "x86_64 pci: bus master fail open canary (no IOMMU)" \
        "" CANARY
} # gate rows

# gate-slot: pid_max_dt_row 120
gate_rows_inadrv_interface_by_any_endpoint_canary() {
host_job mutant_row "inadrv: interface by any endpoint canary" ina-iface-by-any-endpoint
} # gate rows

# gate-slot: host_cfg_row 950
gate_rows_console_unreadable_shell_canary() {
# Who gets the console when the console program cannot be read (tests/host/drivers-tests).
host_job host_canary_row "console: unreadable shell canary" drivers-tests console-unread-image-canary unread_shell_opens_no_recovery
} # gate rows

# gate-slot: host_cfg_row 823
gate_rows_sensors_ina219_unsigned_canary_devhost() {
host_job mutant_row "sensors: power epoch ignored canary" power-epoch-ignored
} # gate rows

# gate-slot: host_cfg_row 828
gate_rows_sensors_power_stale_accepted_canary_devhost() {
host_job mutant_row "sensors: blind power service canary" power-blind-holds-level
host_job mutant_row "sensors: over-range forgotten canary" power-overrange-forgotten
} # gate rows

# gate-slot: aead_link_enforced 11
gate_rows_drivers_install_target() {
# The installer's disk, in a build that has it (the plain run leaves the test out).
test_host_features "drivers(install-target)" "${REPO_ROOT}/tests/host/drivers-tests" "install-target"
} # gate rows

# gate-slot: drvaz_row 20
gate_rows_drvaz_a64_row() {
# ── INA219.AZ in its ring-3 host on aarch64, and the floor posture ──
#
# `drvaz_a64_row` builds, in a directory of its own, the aarch64 gate column plus the module placement and
# BOOT_SLOTS, its drivers volume and image table, and one kernel. Kinds:
#   load     AZ_MODULE_FLOOR_STRICT=y: verified, loaded, read, and no floor line.
#   strict   the same kernel, its floor store failing (`canary=az-floor-unkept`): the unkept floor is said, the host ends
#            on the refusal and no reading passes.
#   lenient  AZ_MODULE_FLOOR_STRICT=n, the same failure: said, and the module reads on. The strict row's control.
drvaz_a64_row() { # drvaz_a64_row <label> <kind: load|strict|lenient>
    local label="$1" kind="$2" strict=y append=""
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    # The compilers' cache of each kind outlives the row; what the row boots is made in its own directory.
    local cache="$AZOS_OUT/drvaz-a64-$kind/target"
    local sub="$ROW_DIR/out" log="$ROW_DIR/${tag}.log" img="$ROW_DIR/volume.img" kimg="$ROW_DIR/kernel.img"
    [ "$kind" = lenient ] && strict=n
    [ "$kind" = load ] || append="canary=az-floor-unkept"
    mkdir -p "$sub/build" "$CI_LOG_DIR"; rm -f "$log" "$img" "$kimg"
    mkdir -p "$cache" && ln -s "$cache" "$sub/target"
    local cfg="$sub/build/drvaz-a64.config"
    { cat "$GATE_AARCH64_CONFIG"; printf '%s\n' CONFIG_AZ_MODULES=y CONFIG_BOARD_IO=y CONFIG_DRV_INA219_PLACEMENT_MODULE=y \
        CONFIG_BOOT_SLOTS=y CONFIG_CANARY_RUNTIME=y; } >"$cfg"
    if [ "$strict" = y ]; then echo CONFIG_AZ_MODULE_FLOOR_STRICT=y >>"$cfg"; else echo '# CONFIG_AZ_MODULE_FLOOR_STRICT is not set' >>"$cfg"; fi
    local want='^CONFIG_AZ_MODULE_FLOOR_STRICT=y$'
    [ "$strict" = y ] || want='^# CONFIG_AZ_MODULE_FLOOR_STRICT is not set$'
    if ! (KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 \
          && grep -qs '^CONFIG_DRV_INA219_PLACEMENT_MODULE=y' "$cfg" && grep -qs '^CONFIG_CANARY_RUNTIME=y' "$cfg" \
          && grep -qsE "$want" "$cfg" \
          && AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" AARCH64_DEFCONFIG="$cfg" \
               logged make "$sub/build/disk-aarch64-drv.img" "$sub/build/image_hashes_aarch64.rs" \
          && AZOS_OUT="$sub" CARGO_TARGET_DIR="$sub/target" AARCH64_CONFIG="$cfg" \
               A64_KERNEL_OUT="$sub/target/aarch64-unknown-none-softfloat/release/kernel" \
               A64_IMG_OUT="$kimg" \
               a64_kbuild_out "qemu,ring3-drv-smoke,az-modules"); then
        bad; echo "      the aarch64 module placement did not build (config, volume, image table or kernel)"; return
    fi
    mv "$sub/build/disk-aarch64-drv.img" "$img" || { bad; echo "      no volume in $sub"; return; }
    mdir -i "$img" ::INA219.AZ >/dev/null 2>&1 || { bad; echo "      the volume carries no INA219.AZ"; rm -f "$img" "$kimg"; return; }
    par_ready
    while [ "$(qemu_count)" -ge 4 ]; do sleep 2; done
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$kimg" ${append:+-append "$append"} \
        -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 480 ]; do
        grep -aqE 'DRV1\] ina219 (PASS|FAIL)|\[inadrv\] FAILED' "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img" "$kimg"
    local why="" unkept='\[AZ\] module .* epoch [0-9]+: its rollback floor was not kept'
    grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" && why="kernel panic or fatal exception"
    grep -aqF "[AZ] module verified" "$log" || why="no '[AZ] module verified'"
    case "$kind" in
        load)
            grep -aqF "[inadrv] INA219.AZ loaded" "$log" || why="no '[inadrv] INA219.AZ loaded'"
            grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA" "$log" || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA'"
            grep -aqE "$unkept" "$log" && why="a floor was said unkept with nothing failing"
            ;;
        strict)
            grep -aqE "$unkept" "$log" || why="the unkept floor was not said"
            grep -aqF "[inadrv] FAILED: INA219.AZ refused" "$log" || why="the host did not end on the refusal"
            grep -aqF "[DRV1] ina219 PASS" "$log" && why="a reading passed with its floor unkept on a strict image"
            ;;
        lenient)
            grep -aqE "$unkept" "$log" || why="the unkept floor was not said"
            grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA" "$log" || why="the module did not read on with its floor unkept"
            grep -aqF "[inadrv] FAILED" "$log" && why="the host ended on a lenient image"
            ;;
    esac
    rm -rf "${sub:?}"
    if [ -z "$why" ]; then ok; rm -f "$log"
    else
        bad; echo "      $why"
        grep -aE "\[AZ\]|\[inadrv\]|\[DRV1\] ina219" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's|^|        |'
        echo "      log kept: $log"
    fi
}
par "aarch64: INA219 as a .az module" drvaz_a64_row "aarch64: INA219 as a .az module" load
par "aarch64: .az strict floor stops the module" drvaz_a64_row "aarch64: .az strict floor stops the module" strict
par "aarch64: .az lenient floor runs on" drvaz_a64_row "aarch64: .az lenient floor runs on" lenient
} # gate rows
