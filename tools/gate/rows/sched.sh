# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: host_cfg_row 687
gate_rows_energy_policy_words_sched() {
host_job mutant_row "seccomp: one word of interfaces canary" filter-iface-one-word
} # gate rows

# gate-slot: task_place_lint_ratchet 10
gate_rows_task_place_lint_ratchet() {
# Kernel task placement (tools/lint/task_place_lint.py): a `task_create_affinity`
# whose CPU is a literal (or a name bound to one) fixes a board fact in the
# code; kernel tasks take a placement class (kernel/src/tasks/Kconfig.tasks). Ratchet in
# tools/lint/task_place_lint.baseline (test code that pins on purpose). The row
# also runs the lint's own canaries (`--self-test`).
if ci_row_begin "task place lint (ratchet)"; then
printf "  %-26s" "task place lint (ratchet)..."
if tpl_out="$(python3 "${REPO_ROOT}/tools/lint/task_place_lint.py" --self-test 2>&1)" \
   && tpl_out="$(python3 "${REPO_ROOT}/tools/lint/task_place_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$tpl_out" | sed -n 1,10p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: aarch64_kernel_row 20
gate_rows_aarch64_kernel_boots_el1_smp_4() {
par "aarch64 kernel boots (EL1, -smp 4)" aarch64_kernel_row "aarch64 kernel boots (EL1, -smp 4)" ""                    1 4 "max,pauth=on" "[PAN] boot patch (pan=probed-present): every site msr"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 40
gate_rows_hyp_psci_through_monitor_arm() {
# R3: PSCI/SMC trapped and filtered. Canary: TSC off (SMCs pass through).
par "hyp: PSCI through monitor (arm)" hyp_monitor_row "hyp: PSCI through monitor (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        invariant psci in force" "[SMP] hart 1 online"
} # gate rows

# gate-slot: hyp_r10_smmu_owned_by_the_monitor_arm 20
gate_rows_hyp_r10_split_boot_behind_the_smmu_arm() {
HYP_MACHINE="$R10_MACHINE" HYP_QEMU='-global arm-smmuv3.stage=nested' HYP_WAIT='\[SCHED\] Starting scheduler on boot CPU|\[IOMMU\] fault' \
par "hyp: R10 split boot behind the smmu (arm)" hyp_monitor_row "hyp: R10 split boot behind the smmu (arm)" "hyp-monitor-row,pci" pass \
    "[IOMMU] smmuv3 at" "[SCHED] Starting scheduler on boot CPU"
} # gate rows

# gate-slot: hyp_f11_lanes_split_fgt_arm 40
gate_rows_hyp_split_boot_regression_arm() {
# R14: the split image is a regression guard — the ordinary boot subset still
# passes under the monitor (same verdicts as the EL2 rows).
par "hyp: split boot regression (arm)" hyp_monitor_row "hyp: split boot regression (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        keystore roots held by the kernel: 0" "AzOS Rust kernel booted! (aarch64)" "[SCHED] Starting scheduler on boot CPU" "[SMP] hart 1 online"
} # gate rows

# gate-slot: hyp_m_2_refused_cpu_ons_leave_no_slot_behind_arm 10
gate_rows_hyp_m_2_refused_cpu_ons_leave_no_slot_behind_arm() {
# A CPU_ON firmware refuses leaves no slot behind: eight bogus targets, then
# the real PEs still come up. Canary: the monitor keeps the slots.
local smp_wait='\[SMP\] hart 3 online|PROBE FAILED|\[SMP\] FAILED'
local warning='WARNING: only 1/4 harts started'
HYP_WAIT="$smp_wait" \
par "hyp: M-2 refused CPU_ONs leave no slot behind (arm)" hyp_monitor_row "hyp: M-2 refused CPU_ONs leave no slot behind (arm)" "hyp-cpu-on-probe" pass \
    "[HYP] cpu_on: 8 bogus targets refused" "[SMP] hart 3 online"
# The warning counts the online prefix. Check CPU_ON failed for every secondary.
HYP_WAIT="$smp_wait|\[SMP\] $warning" \
par "hyp: M-2 leaked slot canary (arm)" hyp_monitor_row "hyp: M-2 leaked slot canary (arm)" "hyp-cpu-on-leak-canary,hyp-cpu-on-probe" canary \
    "![HYP] cpu_on: 8 bogus targets refused" "![SMP] hart "{1..3}" PSCI CPU_ON failed:" \
    "![SMP] $warning" "[SMP] hart 3 online"
} # gate rows

# gate-slot: aarch64_phase3_qemu_row 10
gate_rows_aarch64_phase3_qemu_row() {
# aarch64 phase 3 under `--features qemu`: two equal-priority kernel tasks on
# ONE hart must take turns because the tick preempts them. The boot rows above
# assert the same "interleaved" line, but they build without `qemu`, and that
# is the only reason they passed: unpinned, the two tasks landed on different
# harts and never shared one. Every `--features qemu` boot printed "[SCHED]
# FAILED: task A and B did not interleave" (8/8 with the ipctest disk, 2/2
# without), and no row read that line. Now both pinned to hart 0
# (`PHASE3_HART` in kernel/src/smokes/aarch64_sched.rs): 9/9 interleaved (5 without a disk,
# 4 with), and the build without `qemu` still interleaves at -smp 1/2/4. No disk here: phase 3
# runs before anything reads one. Canary, by hand: pin phase3-b to hart 1 and
# this row prints the FAILED line (2/2).
aarch64_phase3_qemu_row() {
    local label="aarch64 preemption (qemu)"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/aarch64-phase3-qemu.log"
    rm -f "$log"
    if ! a64_kbuild "qemu"; then
        bad; echo "      aarch64 kernel (--features qemu) did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-phase3-qemu.img"
    cp "$A64_IMG" "$img_copy"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        grep -aqE "\[SCHED\] (FAILED: task A|task A ran [0-9]+ times, task B ran [0-9]+ times, interleaved)" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aqE "\[SCHED\] task A ran [0-9]+ times, task B ran [0-9]+ times, interleaved" "$log" 2>/dev/null \
       && ! grep -aq "\[SCHED\] FAILED:" "$log" 2>/dev/null; then
        ok; rm -f "$log" "$img_copy"; return
    fi
    bad; echo "      phase 3 did not interleave on --features qemu:"
    grep -a "\[SCHED\] FAILED:\|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
    echo "      log kept: $log"
}
par "aarch64 preemption (qemu)" aarch64_phase3_qemu_row
} # gate rows

# gate-slot: aarch64_ina219_idle_wake_up_canary 10
gate_rows_aarch64_ina219_idle_wake_up_canary() {
par "aarch64 INA219 idle wake-up canary" drvplace_row "aarch64 INA219 idle wake-up canary" arm "qemu,ring3-drv-smoke" ina-idle
} # gate rows

# gate-slot: tcp_accept_ring_row 100
gate_rows_native_pi_row() {
# Native PI names (abitest `pi lock:` lines, `check_pi_names`): a thread learns
# its name, an uncontended lock writes it, another thread's trylock and unlock are
# refused, a stale and a forged name boost nobody, a dead owner's lock opens again only
# when repaired, a foreign name is the caller's.
# Canary pi-name-no-generation-canary: the stale name gives the slot's next thread.
# The PI condition variable and the requeue (abitest `pi condvar:` lines, `check_pi_condvar`): a
# signal hands the lock to its waiter over the real calls, PiCondvar loses no waiter and
# FUTEX_OP_REQUEUE answers its woken and moved counts. Runtime canary futex-requeue-pi-plain:
# the requeue wakes plain, so the waiter returns Again owning nothing.
native_pi_row() { # <label> <isa: rv|arm> <features> <ok|stale|cv|cv-plain>
    local label="$1" isa="$2" feats="$3" want="$4" log oks fails pfx="pi lock: " n=8 app=""
    case "$want" in cv|cv-plain) pfx="pi condvar: " n=4 ;; esac
    [ "$want" = cv-plain ] && app="canary=futex-requeue-pi-plain"
    log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//').log"
    # A build that failed is counted by thread_objects_row, which leaves no log.
    thread_objects_row "$label" "$isa" "$feats" boot "$app" >/dev/null
    [ -s "$log" ] || return
    oks="$(grep -aE "\[ABITEST\]   ok   $pfx" "$log" 2>/dev/null | wc -l | tr -d ' ')"
    fails="$(grep -aE "\[ABITEST\]  FAIL  $pfx" "$log" 2>/dev/null | tr -d '\r')"
    printf "  %-26s" "${label}..."
    case "$want" in
    ok|cv) if [ "$oks" = "$n" ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      want $n ok and no FAIL; read $oks ok" ;;
    stale) if printf '%s\n' "$fails" | qgrep -qF "pi lock: a stale name boosts nobody"; then ok; rm -f "$log"; return; fi
        bad; echo "      the canary ($feats) still passed the stale line; read $oks ok" ;;
    cv-plain) if printf '%s\n' "$fails" | qgrep -qF "pi condvar: a signal hands the lock to its waiter"; then ok; rm -f "$log"; return; fi
        bad; echo "      the canary ($app) still passed the signal line; read $oks ok" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row native_pi_row "native pi names"                     rv  qemu ok
par_row native_pi_row "aarch64 native pi names"             arm qemu ok
par_row native_pi_row "native pi names: stale slot canary"  rv  qemu,pi-name-no-generation-canary stale
par_row native_pi_row "native pi condvar"                   rv  qemu cv
par_row native_pi_row "aarch64 native pi condvar"           arm qemu cv
par_row native_pi_row "native pi condvar: plain requeue canary" rv qemu cv-plain
} # gate rows

# gate-slot: elfperm_row 10
gate_rows_elfperm_row() {
# ── VI: each user page gets its own segment's permissions ─────────
#
# Two PT_LOAD segments sharing a page took the union of their permissions,
# so the `.rodata` on the last `.text` page was executable. The loader maps
# each page with its own segment's permissions only and refuses an image
# whose segments mapped differently share a page
# (`elf_bounds::check_page_sharing`, host tests in sched-wake-tests); every
# `userspace/*/user*.ld` starts `.rodata` on a page of its own. abitest's
# `check_rodata_not_executable`: a child process calls a `ret` held in `.rodata`
# and dies with `Faulted(Access)` (`elfperm:`). Canary `rodata-exec-canary` (read-only
# segments mapped read-execute, the old split): the child returns, exits 0x66.
# The lint reads every built user ELF's program headers: no page is touched
# by two segments mapped differently (cargo does not relink on a `.ld` edit);
# no executable segment maps the ELF headers (the loader refuses that too,
# Kconfig ELF_REFUSE_EXEC_HEADERS); and, from the section headers, no
# `.rodata` or other non-code section lies in an executable segment (GR3:
# the riscv64 assembly tests' GNU ld script put `.rodata` in RX). The
# granule rows run it on the 16/64 KiB images at their page size.
# The same boots carry abitest's `check_landing_pads` (`cfi:`, before `elfperm:`): on `-cpu max` a marked program's text is
# guarded and the child that branches beside a pad dies; <cfi> is the line that says so, or the canary's.
elfperm_row() { # <label> <isa: rv|arm> <features> <ok|canary> <cfi> [last [ok line [canary line]]]
    local label="$1" isa="$2" feats="$3" want="$4" cfi="$5"
    local last="${6:-elfperm: a call into .rodata faults}"
    local okline="${7:-[ABITEST]   ok   elfperm: a call into .rodata faults (fault segv)}"
    local canline="${8:-[ABITEST] elfperm: the .rodata call child status=102}"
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
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled|AUTORUN\] REFUSED'
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted or refused abitest:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never reached its elfperm check"; echo "      log kept: $log"; return
    fi
    if ! grep -aqF "$cfi" "$log"; then
        bad; echo "      no '$cfi':"; grep -a "cfi:" "$log" | tr -d '\r' | sed -n '1,4s|^|        |p'; echo "      log kept: $log"; return
    fi
    case "$want" in
    ok)
        if grep -aqF "$okline" "$log"; then
            ok; rm -f "${log:?}"; return
        fi
        bad; echo "      the check did not pass: $okline" ;;
    canary)
        if grep -aqF "$canline" "$log"; then
            ok; rm -f "${log:?}"; return
        fi
        bad; echo "      the canary did not show: $canline" ;;
    esac
    grep -a "${last%%:*}:" "$log" | tr -d '\r' | sed -n '1,4s|^|        |p'
    echo "      log kept: $log"
}
par_row elfperm_row "elf: .rodata not executable"         rv  qemu ok "[ABITEST]   ok   cfi:"
par_row elfperm_row "aarch64 elf: .rodata not executable" arm qemu ok "[ABITEST] cfi: guarded text, child status=541065216"
par_row elfperm_row "elf: rodata-exec canary"             rv  qemu,rodata-exec-canary canary "[ABITEST]   ok   cfi:"
par_row elfperm_row "aarch64 elf: rodata-exec canary"     arm qemu,rodata-exec-canary,user-bti-unguarded-canary canary "[ABITEST] cfi: guarded text, child status=102"
# A native image's RELRO is sealed by the loader (`pager::seal_range`): abitest's `check_relro_sealed` finds
# mprotect, PROT_NONE and munmap of its RELRO page refused and a child's store to its own faulting.
# Canary `relro-writable-canary`: the loader seals nothing and the child's store goes through (status 0x77).
par_row elfperm_row "loader: RELRO is read-only"            rv  qemu ok "[ABITEST]   ok   cfi:" "relro: a store to the RELRO page faults" \
    "[ABITEST]   ok   relro: a store to the RELRO page faults (fault segv)" "[ABITEST] relro: the store child status=119"
par_row elfperm_row "aarch64 loader: RELRO is read-only"    arm qemu ok "[ABITEST] cfi: guarded text, child status=541065216" "relro: a store to the RELRO page faults" \
    "[ABITEST]   ok   relro: a store to the RELRO page faults (fault segv)" "[ABITEST] relro: the store child status=119"
par_row elfperm_row "loader: RELRO writable canary"         rv  qemu,relro-writable-canary canary "[ABITEST]   ok   cfi:" "relro: a store to the RELRO page faults" \
    "[ABITEST]   ok   relro: a store to the RELRO page faults (fault segv)" "[ABITEST] relro: the store child status=119"
par_row elfperm_row "aarch64 loader: RELRO writable canary" arm qemu,relro-writable-canary canary "[ABITEST] cfi: guarded text, child status=541065216" "relro: a store to the RELRO page faults" \
    "[ABITEST]   ok   relro: a store to the RELRO page faults (fault segv)" "[ABITEST] relro: the store child status=119"
} # gate rows

# gate-slot: console_splice_row 10
gate_rows_console_splice_row() {
# ── Console: a ring-3 line is never spliced by a kernel line ────────────────
#
# Fourth instance of the class that turns a working property into a red row:
# gate 192b's `ipc: census counters zero` read `[IPCTEST] ALL PA[SCHED-DBG]
# ASKS-SCHED ...` — a timer-ISR `kprintln!` landed between two 16-byte pieces
# of a ring-3 write. The ring-3 writer OWNS the console with
# interrupts on, and kernel lines from any hart or interrupt handler wait in a
# buffer it drains (`crates/drivers/console/src/console_defer.rs`).
#
# The `console-splice-smoke` kernel pushes 2000 known 84-byte lines through
# `console_write_ring3` (the `sys_write` fd 1/2 function) while a task on
# another hart `kprintln!`s one line a millisecond and the timer ISR prints
# every tick. `tools/gate/console_splice_count.sh` requires all 2000 byte-exact,
# every kernel smoke line on the wire whole, every missing one covered by a
# `[CONSOLE] dropped` report, and at least one kernel line in the window.
# `-smp 4` covers other-hart task and ISR lines; `-smp 1` covers same-hart
# preemption and the same-hart ISR.
#
# Canaries: kernel output ignoring ownership -> 640/2000 ring-3
# lines spliced at -smp 4, kernel lines torn; base commit 08647ce: 795 and 54
# (riscv64), 52 at aarch64 -smp 2. The host protocol tests are in
# tests/host/drivers-tests (`console_ownership`).
console_splice_row() { # <label> <isa: rv|arm> <smp>
    local label="$1" isa="$2" smp="$3"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"
    local kcopy="$log.kernel"
    if [ "$isa" = "rv" ]; then
        if ! kbuild "qemu,console-splice-smoke"; then
            bad; echo "      riscv64 kernel (qemu,console-splice-smoke) did not build"; return
        fi
        cp "$KERNEL" "$kcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp "$smp" \
            >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu,console-splice-smoke"; then
            bad; echo "      aarch64 kernel (qemu,console-splice-smoke) did not build"; return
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
    local verdict
    if verdict="$(bash tools/gate/console_splice_count.sh "$log")"; then
        ok; rm -f "$log"; return 0
    fi
    bad; echo "      $verdict"
    echo "      log kept: $log"
}
par "console: no splice smp4" console_splice_row "console: no splice smp4"      rv 4
par "console: no splice smp1" console_splice_row "console: no splice smp1"      rv 1
} # gate rows

# gate-slot: rt7_row 40
gate_rows_drvcontain_row() {
# Canaries (by hand, both ISAs), reverted:
#   (A) `panic_policy::decide` without the `preempt_depth` check: both spin
#       rows FAIL ("want one banner and 'policy=contain verdict=reset
#       reason=spinlock-held' (0 banners)": the handler printed
#       `verdict=contain` and parked the task with the lock leaked);
#       panic-policy-tests fails 4 tests.
#   (B) `kmutex::Mutex::guard` without its held-count increment:
#       sync-tests fails the 3 `held_count_*` tests.
#   (C) did not compile (an undefined identifier in rt_panic_smoke.rs): the
#       row prints `build --features qemu,rt-panic-canary...FAIL` and
#       "did not build", and boots nothing.
# The `reset` rows are the canary for the contain rows (same panic,
# containment off).
# Contain rows under -icount (by hand, both ISAs), reverted:
#   (D) the contain path spins 300 ms with interrupts off before the
#       culprit's exit: FAIL "heartbeat stood still too long" (arm 267 ms,
#       rv 300 ms). Before the smoke anchored its watch on the culprit's
#       exit, rv PASSed it ("still max 0 us": the watch had closed).
#   (E) rt-motor's period tripled once a panic is contained: FAIL
#       "rt-motor lost its period" (arm +167, rv +150 vs +497).
# Safety rows, canaries by hand, reverted:
#   (A) rt-motor not registered as a safety task (rv): FAIL, "want one banner
#       ... reason=safety-task (0 banners)" — the handler contained rt-motor.
#   (B) `motor_set_reporting` without its `is_panicked()` refusal (arm): FAIL,
#       "latch: panicked=true motor_set rc=0 applied=50" — the wheel moved.
#   (C) did not compile (an undefined function in rt_panic_smoke.rs): the
#       build FAIL line and "did not build", nothing booted.
# The buzzer's placement through a fault (Phase 4 elasticity):
# `drv-contain-smoke` (buzzer-kernel), Kconfig PANIC_POLICY_CONTAIN, on the
# drivers disk. The buzzer's kernel host is supervised (`SupOrigin::KernelHost`,
# kernel/src/drv_supervisor.rs `start_kernel_host`); the smoke checks the
# host ends a 50 ms tone on its own (no call made in between), makes it panic
# holding no lock, and wants exactly one isolation, the driver restarted in
# RING 3 behind the same endpoint (the row is `stateless`: a fault in the
# kernel host demotes it) as a different task that ends a tone too, and one
# `Rule::Placement` decision for the move
# (kernel/src/smokes/drv_contain_smoke.rs). The row also wants the panic
# handler's `verdict=contain task=buzzer`, the placement line, and no reset
# banner. With DRV_BUZZER_CALL_BUDGET_US set (the `deadline` variant, a few
# microseconds: between a call in the kernel and one in ring 3) the smoke also
# wants the driver, started in ring 3, promoted into the kernel by its own
# slow calls, and the move back refused after the fault with a refusal record.
# Canary `placement-norecord-canary`: the moves are made and not recorded:
# `[DRVCONTAIN] FAIL the placement decisions are not the moves that happened`.
drvcontain_row() { # drvcontain_row <label> <isa: rv|arm> [features] [PASS|FAIL-record|deadline]
    local label="$1" isa="$2" feats="${3:-qemu,drv-contain-smoke,buzzer-kernel}" expect="${4:-PASS}"
    printf "  %-26s" "${label}..."
    if [ "$isa" = rv ] && [ "$expect" = deadline ]; then
        # This launcher runs RV under TCG wall time. The 30 us budget must
        # separate kernel and ring-3 call costs, which depend on host load.
        skip_row; echo "skipped (RV TCG wall time cannot establish the 30 us placement budget)"; return
    fi
    mkdir -p "$CI_LOG_DIR"
    local defc src_disk="$AZOS_OUT/build/disk-drv.img"
    [ "$isa" = arm ] && src_disk="$AZOS_OUT/build/disk-aarch64-drv.img"
    defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$feats")"
    local cfg log disk kimg
    cfg="$(cd "$CI_LOG_DIR" && pwd)/drvcontain-${isa}.config"
    log="$CI_LOG_DIR/drvcontain-${isa}.log"
    disk="$CI_LOG_DIR/disk-drvcontain-${isa}.img"
    kimg="$CI_LOG_DIR/kernel-drvcontain-${isa}"
    rm -f "$log" "$disk" "$kimg"
    cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
    printf '# CONFIG_PANIC_POLICY_RESET is not set\nCONFIG_PANIC_POLICY_CONTAIN=y\n' >>"$cfg"
    if [ "$expect" = deadline ]; then
        # The driver starts in ring 3 with a call budget between a call in the
        # kernel (a few register writes) and a ring-3 round trip (an IPC and
        # three PWM calls), in microseconds on the guest's clock.
        printf 'CONFIG_DRV_BUZZER_CALL_BUDGET_US=30\n' >>"$cfg"
    else
        printf 'CONFIG_BOARD_IO=y\n# CONFIG_DRV_BUZZER_PLACEMENT_RING3 is not set\nCONFIG_DRV_BUZZER_PLACEMENT_KERNEL=y\n' >>"$cfg"
    fi
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
        || { bad; echo "      olddefconfig failed on $cfg"; return; }
    if [ "$isa" = rv ]; then
        if ! KCONFIG_CONFIG="$cfg" kbuild "$feats"; then
            echo "      riscv64 --features $feats did not build"; return
        fi
        cp "$KERNEL" "$kimg"
    else
        if ! AARCH64_CONFIG="$cfg" a64_kbuild "$feats"; then
            bad; echo "      aarch64 --features $feats did not build"; return
        fi
        cp "$A64_IMG" "$kimg"
    fi
    row_disk "$src_disk" "$disk" || { bad; echo "      make $src_disk failed"; return; }
    par_ready
    qemu_wait
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 160 ]; do
        grep -aq "^.*\[DRVCONTAIN\] \(PASS\|FAIL\)" "$log" 2>/dev/null && break
        grep -aqF '!!! KERNEL PANIC !!!' "$log" 2>/dev/null && { sleep 2; break; }
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$disk"
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
    local want pass_line="[DRVCONTAIN] PASS kernel tid=" promoted="[SUP] kernel host buzzer tid="
    [ "$expect" = FAIL-record ] && pass_line="[DRVCONTAIN] FAIL the placement decisions are not the moves that happened"
    # The deadline variant starts in ring 3: the kernel host exists only after
    # the promotion, and the hold-off refusal is a record.
    [ "$expect" = deadline ] && promoted="[BUZZER] placement: ring 3 -> kernel"
    for want in "[DRVCONTAIN] observer created; policy=contain" \
                "$promoted" \
                "[PANIC] policy=contain verdict=contain task=buzzer tid=" \
                "[PANIC]   drv-contain-smoke: deliberate panic in the buzzer's kernel host" \
                "[BUZZER] placement: kernel -> ring 3 (fault)" \
                "$pass_line"; do
        if ! grep -aqF "$want" "$log"; then
            bad; echo "      did not print: $want"
            grep -a "DRVCONTAIN\|PANIC\|\[SUP\]\|BUZZER" "$log" | sed -n '1,12p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
    done
    if grep -aqF '!!! KERNEL PANIC !!!' "$log"; then
        bad; echo "      a reset banner:"
        grep -a "KERNEL PANIC" "$log" | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    ok; grep -a "^\[DRVCONTAIN\] \(kernel host\|isolations\|decision\)" "$log" | sed 's/^/      /'
}
# Canary: `sup-canary` (the supervisor ignores every death) -> "[DRVCONTAIN]
# FAIL the driver was not restarted in ring 3" (isolations=1, successor=None).
# Compile errors: `kbuild`/`a64_kbuild`'s own FAIL line.
par_row -s drvcontain_row "rt7: driver contained, demoted (rv)" rv
par_row -s drvcontain_row "rt7: driver contained, demoted (arm)" arm
par_row -s drvcontain_row "rt7: a move without its record (rv)" rv "qemu,drv-contain-smoke,buzzer-kernel,placement-norecord-canary" FAIL-record
par_row -s drvcontain_row "rt7: promoted on its deadline, demoted on a fault (rv)" rv "qemu,drv-contain-smoke" deadline
# The timer-sleeper heap under the interleavings that lost rt-motor's wake
# with it (gate 185; fixed by the retry re-arm, now in
# `timer_heap::wake_due`, and `peek_live`): `timer-heap-smoke` +
# `ipc-census`, -smp 4, no disk.
# Three sleepers per hart (1-7 ms periods) raced by one early-waking racer per
# hart that never wakes a sleeper whose deadline is due, so a lost timer wake
# is never rescued (kernel/src/smokes/timer_heap_smoke.rs). `[THEAP] PASS`:
# no sleeper stuck (each woke on its timer in the run's second half, none
# blocked 2 s past its deadline) and the census counted no lost sleeper.
# Lateness is printed, not judged: the guest clock follows the host's, and
# host load made it 0.1-1 s with the heap on and off alike.
theap_row() { # theap_row <isa: rv|arm> [features]
    local isa="$1" feats="${2:-qemu,ipc-census,timer-heap-smoke}"
    printf "  %-26s" "sched: timer heap raced (${isa})..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/theap-${isa}.log" kimg="$CI_LOG_DIR/kernel-theap-${isa}"
    rm -f "$log" "$kimg"
    if [ "$isa" = rv ]; then
        kbuild "$feats" || { echo "      riscv64 --features $feats did not build"; return; }
        cp "$KERNEL" "$kimg"
    else
        a64_kbuild "$feats" || { bad; echo "      aarch64 --features $feats did not build"; return; }
        cp "$A64_IMG" "$kimg"
    fi
    par_ready
    qemu_wait
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kimg" </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aq "THEAP\] \(PASS\|FAIL\)" "$log" 2>/dev/null && break
        grep -aqE '\[FATAL\]|KERNEL PANIC|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
    if ! grep -aq "^\[THEAP\] 12 sleepers, 4 racers on 4 harts; census=true$" "$log" \
       || ! grep -aqx "\[THEAP\] PASS" "$log"; then
        bad; grep -a "THEAP\|FATAL\|PANIC" "$log" | sed -n '1,10p' | sed 's/^/      /'
        echo "      log kept: $log"; return
    fi
    ok; grep -a "^\[THEAP\] timer wakes" "$log" | sed 's/^/      /'
}
par -s "sched: timer heap raced (rv)" theap_row rv
par -s "sched: timer heap raced (arm)" theap_row arm
# NR_CPUS (NRCPUS): the CPU ceiling is Kconfig, the DTB's count is
# cut to it with a kwarn, and per-CPU state lives in per-CPU areas allocated
# at boot for the possible CPUs only. Each row builds its own kernel into a
# private target directory (NR_CPUS changes every per-CPU table, so it must
# not rebuild the shared gate kernel) and boots it at -smp N:
#   * NR_CPUS 64 at -smp 16: 16 CPUs possible, 16 areas, SMP stress done;
#   * NR_CPUS 4 at -smp 8: QEMU's DTB names 8 CPUs, the boot cuts to 4 with
#     the kwarn and runs on 4;
#   * canary `nr-cpus-clamp-canary` (the cut removed): "booting 8" past
#     NR_CPUS 4, bound to that line;
#   * canary `percpu-oor-canary` (an area attached past nr_cpu_ids): the
#     `[PERCPU] self-check FAILED` line.
nrcpus_row() { # nrcpus_row <isa: rv|arm> <NR_CPUS> <smp> <features> <expect: PASS|FAIL> <fail-line-regex>
    local isa="$1" nr="$2" smp="$3" feats="$4" expect="$5" failre="$6"
    local tag="nrcpus-${isa}-${nr}-${smp}-$(printf '%s' "$feats" | tr -c 'A-Za-z0-9' '-')"
    printf "  %-26s" "smp: NR_CPUS ${nr} at -smp ${smp} ${feats} (${isa})..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/${tag}.log" kimg="$CI_LOG_DIR/${tag}.kimg" tdir="$AZOS_OUT/target/gate-${tag}"
    local cfg="$tdir.config" src elf
    rm -f "$log" "$kimg"
    if [ "$isa" = rv ]; then src="$PRIMARY_CONFIG"; else src="$AARCH64_CONFIG"; fi
    { grep -v '^CONFIG_NR_CPUS=' "$src"; echo "CONFIG_NR_CPUS=$nr"; } >"$cfg.new" \
        && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg.new" python3 -m olddefconfig >/dev/null 2>&1) \
        && grep -q "^CONFIG_NR_CPUS=$nr\$" "$cfg.new" \
        || { bad; echo "      could not derive a configuration with NR_CPUS=$nr"; return; }
    cmp -s "$cfg.new" "$cfg" && rm -f "$cfg.new" || mv "$cfg.new" "$cfg"
    if [ "$isa" = rv ]; then
        KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" build --release --select "$feats" >"$log.build" 2>&1 \
            || { bad; echo "      riscv64 --features $feats (NR_CPUS $nr) did not build: $log.build"; return; }
        elf="$tdir/riscv64imac-unknown-none-elf/release/kernel"
        cp "$elf" "$kimg"
    else
        env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" build --release \
            --target aarch64-unknown-none-softfloat -p azos_kernel --select "$feats" \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' >"$log.build" 2>&1 \
            || { bad; echo "      aarch64 --features $feats (NR_CPUS $nr) did not build: $log.build"; return; }
        elf="$tdir/aarch64-unknown-none-softfloat/release/kernel"
        "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy" -O binary "$elf" "$kimg" \
            || { bad; echo "      llvm-objcopy failed on $elf"; return; }
    fi
    if grep -E "^(warning|error)" "$log.build" | qgrep -vqE "${A64_KNOWN_NOISE:-^$}"; then
        bad; grep -E "^(warning|error)" "$log.build" | sed -n '1,4p' | sed 's/^/      /'; return
    fi
    rm -f "$log.build"
    par_ready
    qemu_wait
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp "$smp" </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp "$smp" -nographic \
            -kernel "$kimg" </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 360 ]; do
        grep -aq "Completed 2000 iterations\|self-check FAILED\|\[FATAL\]\|panic" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; sleep 2; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
    local want=$(( smp < nr ? smp : nr ))
    local good=1
    grep -aq "^\[SMP\] CPUs from DTB: $smp, booting $want (possible $want, nr_cpu_ids $want, NR_CPUS $nr)\$" "$log" || good=0
    grep -aq "^\[PERCPU\] self-check: CPUs 0\.\.$want attached, .*: PASS\$" "$log" || good=0
    grep -aq "Completed 2000 iterations" "$log" || good=0
    if [ "$smp" -gt "$nr" ]; then
        grep -aq "DTB names $smp CPUs, NR_CPUS is $nr: the rest are never started" "$log" || good=0
    fi
    grep -aqE "\[FATAL\]|panic|FAILED:" "$log" && good=0
    if [ "$expect" = PASS ] && [ "$good" = 1 ]; then
        ok; grep -a "^\[SMP\] CPUs from\|^\[PERCPU\]" "$log" | sed 's/^/      /'
    elif [ "$expect" = FAIL ] && [ "$good" = 0 ] && grep -aqE "$failre" "$log"; then
        ok; grep -aE "$failre" "$log" | sed -n '1,2p' | sed 's/^/      canary caught: /'
    else
        bad; grep -a "SMP\] CPUs from\|PERCPU\|FATAL\|panic" "$log" | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    fi
}
par -s "smp: 16 CPUs, NR_CPUS 64 (rv)" nrcpus_row rv 64 16 qemu PASS ""
par -s "smp: 16 CPUs, NR_CPUS 64 (arm)" nrcpus_row arm 64 16 qemu PASS ""
par -s "smp: DTB above NR_CPUS clamps (rv)" nrcpus_row rv 4 8 qemu PASS ""
par -s "smp: DTB above NR_CPUS clamps (arm)" nrcpus_row arm 4 8 qemu PASS ""
par -s "smp: canary, no clamp (rv)" nrcpus_row rv 4 8 qemu,nr-cpus-clamp-canary FAIL "booting 8 \(possible 4, nr_cpu_ids 4, NR_CPUS 4\)"
par -s "smp: canary, no clamp (arm)" nrcpus_row arm 4 8 qemu,nr-cpus-clamp-canary FAIL "booting 8 \(possible 4, nr_cpu_ids 4, NR_CPUS 4\)"
} # gate rows

# gate-slot: topology_key_row 40
gate_rows_cpuid_probe_row() {
# ── current_cpu_id() against the hardware id, BOTH ISAs ─────────────────────
#
# Closes the "current_cpu_id() may have lied" finding. The probe
# (`--features cpuid-probe`: `crates/core/sched/src/cpuid_probe.rs`,
# `kernel/src/smokes/cpuid_probe.rs`) checks EVERY `current_cpu_id()` call
# against an id the register cannot reach — riscv64: the `stvec` slot's id
# word (the logical CPU id); aarch64:
# MPIDR_EL1 Aff2:Aff1:Aff0 — and counts `current_user_pt()` calls that loaded
# another hart's slot. The boot hart also hammers both at the position the
# fork-refusal probe first sat at (after `arch_wake_secondaries`). ipctest
# runs meanwhile, so user code that writes `tp`, migrations and cross-hart
# IPC all happen under the check.
#
# Read back: the hammer line says `wrong id 0, user_pt!=0 0`; EVERY `[CPUID]`
# totals line says `mismatches=0 first=none foreign=0`; the last totals line
# comes after `[IPCTEST] ALL PASSED` and has more reads than the boot line
# (the hook saw the scheduled system, not only the hammer).
#
# Canary, run by hand on both ISAs (`--features cpuid-probe-canary`): the id
# register is made to lie with interrupts off and fork is called as the old
# probe did; the counters go non-zero (first=reg:1/hw:0) and fork returns the
# CHILD'S TID (riscv64 rc=28, aarch64 rc=29), which then faults at sepc 0x4.
#
# Helpers: `kbuild` / `a64_kbuild`, `ok`, `bad`, `par_ready`, `$QEMU`,
# `$KERNEL`, `$A64_IMG`, `$CI_LOG_DIR`.
cpuid_probe_row() { # <label> <isa: rv|arm> <smp>
    local label="$1" isa="$2" smp="$3"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/$tag.log" disk="$CI_LOG_DIR/$tag-disk.img" img_copy=""
    mkdir -p "$CI_LOG_DIR"
    if [ "$isa" = "rv" ]; then
        if ! kbuild "qemu,cpuid-probe"; then
            bad; echo "      riscv64 kernel (qemu,cpuid-probe) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-ipctest.img"; return; }
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp "$smp" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu,cpuid-probe"; then
            bad; echo "      aarch64 kernel (qemu,cpuid-probe) did not build"; return
        fi
        row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
        img_copy="$CI_LOG_DIR/$tag-kernel.img"
        cp "$A64_IMG" "$img_copy"
        par_ready
        "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max,pauth=on -smp "$smp" -nographic \
            -kernel "$img_copy" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    # 180 s, ipctest's own row's budget; then one more totals line (1 s apart).
    while [ "$i" -lt 360 ]; do
        grep -aqE "IPCTEST\] (ALL PASSED|.*FAIL)|PANIC|panicked|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    local seen; seen="$(grep -ac '\[CPUID\] totals' "$log" 2>/dev/null)"; i=0
    while [ "$i" -lt 20 ] && [ "$(grep -ac '\[CPUID\] totals' "$log" 2>/dev/null)" -le "${seen:-0}" ]; do
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

    local cpuid; cpuid="$(grep -a '\[CPUID\]' "$log" | tr -d '\r')"
    # 1. The hammer at the old fork-probe position ran and saw nothing.
    if ! printf '%s\n' "$cpuid" | qgrep -qE 'old fork-probe position: [0-9]+ reads, wrong id 0, user_pt!=0 0$'; then
        bad; echo "      the boot-hart hammer is missing or saw a wrong id / a user page table:"
        printf '%s\n' "$cpuid" | sed -n '1,3p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 2. The workload ran to its verdict, and a totals line followed it.
    if ! grep -aqF "[IPCTEST] ALL PASSED" "$log"; then
        bad; echo "      ipctest did not pass, so the check did not run under load:"
        grep -aE "IPCTEST\].*FAIL|PANIC|panicked|unhandled" "$log" | tr -d '\r' | sed -n '1,3p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local pass_at last_at
    pass_at="$(grep -anF "[IPCTEST] ALL PASSED" "$log" | sed -n '1s/:.*//p')"
    last_at="$(grep -an '\[CPUID\] totals' "$log" | sed -n '$s/:.*//p')"
    if [ -z "$last_at" ] || [ "$last_at" -le "$pass_at" ]; then
        bad; echo "      no [CPUID] totals line after ipctest passed"
        echo "      log kept: $log"; return
    fi
    # 3. Every counter line is clean: no lie, no foreign slot, anywhere.
    local dirty; dirty="$(printf '%s\n' "$cpuid" | grep 'reads=' | grep -v 'mismatches=0 first=none foreign=0$')"
    if [ -n "$dirty" ]; then
        bad; echo "      current_cpu_id() disagreed with the hardware id:"
        printf '%s\n' "$dirty" | sed -n '1,3p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 4. The hook saw the scheduled system, not only the boot-hart hammer.
    local r0 r1
    r0="$(printf '%s\n' "$cpuid" | sed -n 's/.*\] boot: reads=\([0-9]*\) .*/\1/p' | sed -n 1p)"
    r1="$(printf '%s\n' "$cpuid" | grep '\] totals:' | sed -n '$s/.*reads=\([0-9]*\) .*/\1/p')"
    if [ -z "$r0" ] || [ -z "$r1" ] || [ "$r1" -le "$r0" ]; then
        bad; echo "      the check saw no reads after the boot hammer (boot=${r0:-?} last=${r1:-?})"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$disk"; [ -n "$img_copy" ] && rm -f "$img_copy"
    return 0
}
par "cpuid matches hardware" cpuid_probe_row "cpuid matches hardware" rv 4
par "aarch64 cpuid matches hw" cpuid_probe_row "aarch64 cpuid matches hw" arm 4
} # gate rows

# gate-slot: host_value_row 20
gate_rows_driver_restart_window() {
host_job host_value_row "driver registry: per boot canary" syscall-tests DRIVER_RESTART_PER_BOOT=n driver-restart-per-boot-canary driver_spaced_crashes_follow_policy
} # gate rows

# gate-slot: host_cfg_row 60
gate_rows_qos_unplanned_id_tagged_canary() {
host_job host_canary_row "qos: unplanned id tagged canary" sched-wake-tests qos-unplanned-tag-canary effective_tag_refuses_unfit_ids
} # gate rows

# gate-slot: host_cfg_row 80
gate_rows_tp_group_not_inherited_canary() {
host_job host_canary_row "tp: group not inherited canary" sched-wake-tests tp-group-not-inherited-canary child_inherits_protection_group
host_job host_canary_row "tp: no flush canary" sched-wake-tests tp-no-flush-canary protect_runs_flush_and_pad
host_job host_canary_row "tp: no record canary" sched-wake-tests tp-no-record-canary record_once_per_mechanism_set
host_job host_canary_row "tp: armed without Kconfig canary" sched-wake-tests tp-armed-without-kconfig-canary armed_needs_kconfig_opt_in
host_job host_canary_row "barrier: next only canary" sched-wake-tests barrier-next-only-canary barrier_decision_table
host_job host_canary_row "barrier: no Domain free canary" sched-wake-tests barrier-none-free-canary barrier_decision_table
host_job host_canary_row "barrier: kernel task holds canary" sched-wake-tests barrier-kthread-updates-canary kernel_task_keeps_last_user
host_job host_canary_row "barrier: opt-out holds canary" sched-wake-tests barrier-opt-out-holds-canary opt_out_keeps_held
host_job host_value_row "tp: armed with TIME_PROTECTION" sched-wake-tests TIME_PROTECTION=y
} # gate rows

# gate-slot: host_cfg_row 440
gate_rows_micro_canary_row() {
# The launch authority is a Cap<Launch> handle (SYS_SPAWN_EX a0): only a launch grant with EXEC
# resolves, and the grant a spawn names admits its own image or package only, whatever else the
# caller holds; AzOS-micro starts the row its handle names. micro-tests read the micro kernel's
# Kconfig, set in a subshell so no row after it inherits it.
micro_canary_row() { (export KCONFIG_CONFIG="$AZOS_OUT/build/micro.config"; host_canary_row "$@"); }
} # gate rows

# gate-slot: host_cfg_row 460
gate_rows_micro_spawn_by_any_held_grant_canary() {
host_job micro_canary_row "micro: spawn by any held grant canary" micro-tests spawn-launch-unchecked-canary spawn_names_its_launch_handle
host_job micro_canary_row "micro: handle word past 32 bits canary" micro-tests micro-handle-truncates-canary micro_wide_word_no_handle
host_job micro_canary_row "micro: write-only window canary" micro-tests pmp-cost-any-perm-canary write_only_window_refused
host_job micro_canary_row "micro: unnamed register ignored canary" micro-tests micro-unused-args-ignored-canary micro_refuses_set_unnamed_register
} # gate rows

# gate-slot: host_cfg_row 570
gate_rows_linux_exec_pin_canary_sched() {
host_job host_canary_row "linux: exec pin canary (sched)" sched-policy-tests exec-pin-kept-canary an_exec_pins_to_the_rows_hart_or_to_none
host_job host_canary_row "boot-good: failed run done canary" sched-policy-tests row-failure-done-canary failed_run_is_not_done
host_job host_canary_row "linux: fork past instances canary (sched)" sched-policy-tests fork-row-instance-canary a_fork_child_is_refused_past_its_rows_instances
} # gate rows

# gate-slot: host_cfg_row 740
gate_rows_personality_the_scheduler_stores_the_state_dispatches_on_the_abi() {
# A task's personality state (crates/core/sched/src/task.rs): the scheduler
# stores it and dispatches on the abi byte, never on the state; the slot holds
# one word with a stateful personality built (personality-state) and none
# without. A hosted task's program is refused in its personality's words, its
# runtime in the native one. The canaries read the state as the id, and word
# every hosted refusal natively.
host_job host_group_row "personality: the scheduler stores the state, dispatches on the abi" sched-wake-tests personality_state_tests::
host_job host_feature_row "personality: one state word with a stateful personality" sched-wake-tests personality-state \
    the_state_word_is_stored_as_given
host_job host_canary_row "personality: state read by the scheduler canary" sched-wake-tests personality-state-read-by-sched \
    the_personality_is_the_abi_byte_whatever_the_state
host_job host_canary_row "personality: hosted refusal in the native word canary" sched-wake-tests hosted-refusal-native-word-canary \
    a_hosted_program_is_refused_in_its_personality_words
host_job host_canary_row "signal: sender per slot canary" sched-wake-tests signal-sender-per-slot-canary later_post_keeps_other_senders
} # gate rows

# gate-slot: pid_max_dt_row 190
gate_rows_call_task_a_wake_after_the_commit_names_another_park_canary_sched_wake() {
host_job host_canary_row "call task: a wake after the commit names another park canary (sched-wake)" sched-wake-tests call-slot-park-canary a_wake_after_the_commit_finds_the_task_parked_on_the_reason_it_names
} # gate rows

# gate-slot: pid_max_dt_row 220
gate_rows_call_task_a_reply_does_not_wake_a_caller_bounded_by_a_timer_canary_sched_wake() {
host_job host_canary_row "call task: a reply does not wake a caller bounded by a timer canary (sched-wake)" sched-wake-tests call-timed-wake-canary a_reply_wakes_timed_caller
} # gate rows

# gate-slot: pid_max_dt_row 350
gate_rows_ready_site_narrow_canary() {
host_job host_canary_row "ready site narrow canary" sched-wake-tests ready-site-narrow-canary every_hart_survives_the_tag
} # gate rows

# gate-slot: pid_max_dt_row 460
gate_rows_envelope_reserve_canary() {
host_job host_canary_row "envelope: reserve canary" sched-policy-tests rt-envelope-canary a_reservation_the_row_holds_is_refused_and_leaves_one_record
host_job host_canary_row "rt: CPU mask 32-bit canary" sched-policy-tests rt-mask32-canary a_reservation_lands_on_cpu_40
host_job host_canary_row "slot pool: freed slot canary" sched-policy-tests slot-bitmap-stale-canary a_freed_slot_is_reused
host_job host_canary_row "idle: bound band drift canary" sched-wake-tests bound-band-drift-canary leaving_the_band_uncounts
host_job host_canary_row "idle: parked mask 32-bit canary" sched-wake-tests park-mask32-canary cpu_past_31_stays_parked
# Core classes, capacities and preferred-core ranks from the firmware's
# performance levels (AMD CPPC, Intel HWP): a gap splits classes, capacity is
# scaled to the machine's best, ranks order one class.
host_job host_canary_row "topo: levels class split canary" sched-policy-tests cppc-class-canary cppc_levels_split_into_classes
host_job host_canary_row "topo: levels capacity canary" sched-policy-tests cppc-scale-canary cppc_capacity_scales_to_best
host_job host_canary_row "topo: levels rank canary" sched-policy-tests cppc-rank-canary cppc_rank_orders_one_class
# A hard reservation that ran out is exhausted once, not at every accounting
# point before its switch-out; admission stops at RT_DL_CAP_PCT of a hart.
host_job host_canary_row "rt: CBS overrun recount canary" sched-policy-tests cbs-recount-canary cbs_overrun_is_counted_once
host_job host_canary_row "rt: interrupted task pays canary" sched-policy-tests irq-charge-interrupted-canary storm_spares_interrupted_budget
host_job host_canary_row "rt: DL admission cap canary" sched-policy-tests rt-dl-cap-canary admission_stops_at_the_dl_cap
# The server the kernel admits is hard.
host_job host_canary_row "rt: admitted CBS soft canary" sched-policy-tests rt-soft-canary an_admitted_overrun_throttles
# The response-time analysis refuses a declared set that misses a period.
host_job host_canary_row "rt: response-time analysis canary" sched-policy-tests rt-fp-admit-canary an_overloaded_set_is_refused
# A declared task leaves the ledger once: the slot is checked again under the admission lock.
host_job host_canary_row "rt: unbook unchecked canary" sched-policy-tests rt-unbook-unchecked-canary a_second_unbook_takes_nothing
# The six lifecycle hooks are installed as one TaskHooks: after the install
# every point reaches its function, before it none does.
host_job host_canary_row "sched: task hook unset canary" sched-policy-tests task-hook-unset-canary every_lifecycle_point_reaches_its_hook_after_the_install
# With INSPECT_ADMIN_PAGES=0 there is no task list, and no view hook to call.
host_job host_canary_row "sched: view hook always canary" sched-policy-tests view-hook-always-canary the_view_hook_follows_the_admin_pages
} # gate rows

# gate-slot: pid_max_dt_row 490
gate_rows_sched_proxy_execution_canary() {
# Proxy execution (`rt_core::proxy_chain`): a reservation whose holder is blocked
# in a call never finds the passive server that works on it.
host_job host_canary_row "sched: proxy execution canary" sched-policy-tests rt-proxy-canary \
    a_passive_server_runs_on_the_reservation_of_the_call_it_serves
} # gate rows

# gate-slot: usb_limits_row 90
gate_rows_sched_rt_call_budget_canary() {
# A passive server's budget per call (crates/core/sched/src/rt.rs, rt_core.rs
# `CallMeter`): `ipc-budget-canary` never finds a call over its budget. The ktest
# (a root with an 8 ms reservation, a server that works 10 ms for a 2 ms budget)
# is in the `ktest ipc canary` rows below.
host_job host_canary_row "sched-rt: call budget canary" sched-policy-tests ipc-budget-canary \
    proxy_runs_sum_to_budget
} # gate rows

# gate-slot: suspend_host_row 20
gate_rows_sched_freezer_widen_canary() {
host_job host_canary_row "sched: freezer widen canary" sched-policy-tests freeze-no-widen-canary a_call_widens_the_set
} # gate rows

# gate-slot: lazy_host_row 40
gate_rows_lazy_start_no_deadline_wake_canary() {
host_job lazy_host_canary_row "lazy start: no-deadline wake canary" y lazy-nodeadline-canary lazy_call_needs_a_deadline
} # gate rows

# gate-slot: lazy_host_row 240
gate_rows_wait_graph_heap_shape_canary() {
# PI futex against the kernel's wait graph (sync-tests tests/pi_futex_graph.rs).
# pi-exited-owner-canary: the graph records an exited task as an owner, and a
# locker sleeps behind it for good. pi-state-leak-canary: a call that made a state
# and did not block on it keeps it. pi-keep-edge-canary: a word that names its
# waiter returns 0 with the edge in place.
host_job host_canary_row "wait graph: heap shape canary" sync-tests pi-heap-no-swap-canary \
    heap_matches_a_sorted_model_and_keeps_its_spine_logarithmic --test=waitgraph_heaps
# A slot already in a heap is linked again: a task queued twice becomes its own
# ancestor, and the next repair climbs for ever with the graph lock held.
host_job host_canary_row "wait graph: linked twice canary" sync-tests pi-heap-twice-canary \
    member_is_not_linked_twice --test=waitgraph_heaps
# A call's wait edge is dropped after its answer is published: the caller has
# collected and called again, and it is the next call's edge that goes.
host_job host_canary_row "wait graph: late answer canary" sync-tests ipc-late-retire-canary \
    answer_spares_next_calls_edge --test=next_call_edge
host_job host_canary_row "wait graph: late completion canary" sync-tests ipc-late-retire-canary \
    completion_spares_next_calls_edge --test=next_call_edge
# An answer ends the boost its caller lent: the replier keeps the CPU until that caller is woken.
host_job host_canary_row "fast call: late wake canary" sync-tests ipc-reply-late-wake-canary \
    reply_keeps_cpu_until_wake --test=reply_wake
# A register call that was not made says why in its trace line: no record, deadlock and badged are three words.
host_job host_canary_row "fast call: one trace word for every refusal canary" sync-tests ipc-trace-one-word-canary \
    each_reason_has_its_own_word --test=no_call_told
host_job mutant_row "fast call: reply wake preemptible canary" ipc-reply-wake-preemptible
host_job mutant_row "fast call: reply-accept wake preemptible canary" ipc-reply-accept-wake-preemptible
# A declared caller lends the band to the server it waits on and pays for it (sched-policy-tests rt_lend).
host_job mutant_row "declared RT: least urgent payer canary" band-lender-least-urgent
host_job mutant_row "declared RT: lend with no call canary" band-lender-no-chain
host_job mutant_row "declared RT: no lend canary" rt-lend-never
host_job mutant_row "declared RT: switch charges nobody canary" rt-lend-switch-uncharged
host_job mutant_row "declared RT: wake leaves the payer canary" rt-lend-wakes-anywhere
host_job mutant_row "declared RT: lend kept on another CPU canary" rt-lend-stray-kept
host_job mutant_row "declared RT: running server uncharged canary" rt-lend-look-uncharged
host_job mutant_row "declared RT: running server lent nothing canary" rt-lend-running-never
host_job mutant_row "declared RT: lend outlives the wait canary" rt-lend-outlives-wait
host_job mutant_row "declared RT: look gives up on a new lend canary" rt-lend-look-gives-up
host_job mutant_row "declared RT: old look ends a new lend canary" rt-lend-turn-lost
host_job mutant_row "declared RT: late booking takes the run canary" rt-lend-late-booking-takes
host_job mutant_row "declared RT: switch not wired canary" rt-lend-switch-unwired
host_job mutant_row "declared RT: tick not wired canary" rt-lend-tick-unwired
host_job mutant_row "declared RT: wake not wired canary" rt-lend-wake-unwired
host_job mutant_row "declared RT: level not read canary" rt-lend-level-unread
host_job mutant_row "declared RT: woken caller waits canary" rt-lend-caller-queues
host_job mutant_row "declared RT: lend ends at a wake canary" rt-lend-ends-at-wake
host_job mutant_row "declared RT: switch keeps the caller waiting canary" rt-lend-switch-keeps-caller-waiting
host_job mutant_row "declared RT: any caller preempts canary" rt-lend-any-caller-preempts
host_job mutant_row "declared RT: server in the middle waits canary" rt-lend-middle-queues
host_job mutant_row "declared RT: woken caller not wired canary" rt-lend-woken-caller-unwired
host_job mutant_row "declared RT: slots read for nobody canary" rt-lend-slots-of-nobody
host_job mutant_row "declared RT: one CPU asked twice canary" rt-lend-cpu-asked-twice
host_job mutant_row "declared RT: second CPU walked in full canary" rt-lend-second-cpu-walks-all
host_job mutant_row "declared RT: losing callers walked canary" band-lender-walks-losers
host_job mutant_row "declared RT: walk writes over a clear canary" rt-lend-written-over
host_job mutant_row "declared RT: ended task lent to canary" rt-lend-made-for-the-dead
host_job mutant_row "declared RT: reused slot lent nothing canary" rt-lend-slot-stays-closed
host_job mutant_row "declared RT: count of writes closes a slot canary" rt-lend-count-closes-slot
host_job mutant_row "declared RT: payers not told canary" waitgraph-payers-untold
# A block refused after its first half: a boost another waiter's walk gave in between goes too (sync-tests tests/block_refused.rs).
host_job mutant_row "wait graph: refused cycle keeps its boost canary" waitgraph-refused-boost-stays
host_job mutant_row "wait graph: refused depth keeps its boost canary" waitgraph-refused-depth-stays
# A waiter that changes object under a scan (sync-tests tests/waiter_moves.rs).
host_job mutant_row "wait graph: moved waiter lends nothing canary" waitgraph-moved-waiter-unwalked
# The cells a static shares (sync-tests tests/set_once.rs, tests/shared_cells.rs): one writer, one maker, one holder.
host_job mutant_row "cells: second writer of a hook canary" set-once-two-writers
host_job mutant_row "cells: second maker of a lent value canary" set-once-ref-two-makers
host_job mutant_row "cells: two holders canary" try-cell-two-holders
host_job mutant_row "cells: kept cell lent again canary" try-cell-keep-gives-back
host_job mutant_row "cells: two makers of a table canary" once-obj-two-makers
host_job mutant_row "cells: refused table never asked again canary" once-obj-refusal-final
host_job mutant_row "cells: two owners of a table canary" once-obj-two-owners
# A server's exec and its live update (sync-tests tests/fastcall_exec.rs: the kernel's
# fast call over its queues and its wait graph): calls, lent priority and callers.
host_job mutant_row "fast call: rebind keeps the old edge canary" fastcall-rebind-old-edge-kept
host_job mutant_row "fast call: exec'd caller asleep canary" fastcall-exec-caller-asleep
host_job mutant_row "fast call: exec'd call keeps its edge canary" fastcall-exec-ended-edge-kept
host_job mutant_row "threads: refused exit ends process canary" refused-thread-ends-process
host_job mutant_row "threads: a refused thread is counted in its group canary" group-admit-counts-refused
host_job mutant_row "threads: a thread with no slot keeps its group's count canary" thread-refusal-keeps-count
host_job host_canary_row "fast call: deposited call kept across an exec canary" sync-tests exec-accepted-kept-canary \
    exec_ends_deposited_call --test=fastcall_exec
host_job mutant_row "fast call: missed claim keeps its edge canary" fastcall-miss-keeps-edge
host_job mutant_row "fast call: exec keeps the declared caps canary" fastcall-exec-takes-kept
host_job mutant_row "timer heap: offline CPU keeps its sleepers canary" timer-move-lost
host_job mutant_row "timer heap: woken sleeper moves canary" timer-move-stale
host_job mutant_row "hotplug: takeover CPU not rung canary" offline-timers-unrung
host_job mutant_row "sched: offline ignores refusal canary" offline-ignores-refusal
host_job mutant_row "sched: offline undo forgets lines canary" offline-undo-forgets-lines
host_job mutant_row "sched: offline samples rt once canary" offline-samples-rt-once
host_job mutant_row "sched: admission books a gone cpu canary" admission-books-a-gone-cpu
host_job mutant_row "sched: park looks unfenced canary" park-looks-unfenced
host_job mutant_row "sched: thaw looks unfenced canary" thaw-looks-unfenced
host_job mutant_row "sched: stamp comes back canary" stamp-comes-back
host_job mutant_row "sched: stamp of a queued task canary" stamp-of-a-queued-task
host_job mutant_row "sched: offline keeps frame cache canary" offline-keeps-frame-cache
host_job mutant_row "sched: online frame cache off canary" online-frame-cache-off
host_job mutant_row "sched: fair runner pays interrupt canary" fair-runner-pays-interrupt
host_job mutant_row "sched: fair remote pays interrupt canary" fair-remote-pays-interrupt
# A stop is counted before its mark: a racer that takes the mark back never lowers the count by another task's.
host_job mutant_row "stop: counted after it can be taken canary" forced-counted-late
host_job mutant_row "threads: created while the process ends canary" late-thread-runs
host_job mutant_row "freezer: freeze forgets a wake canary" full-wake-cleared-by-freeze
host_job mutant_row "freezer: wake told only once frozen canary" full-wake-only-frozen
host_job mutant_row "asid: root entered as of a later generation canary" asid-entered-as-of-later
host_job mutant_row "records: owned number given again canary" record-number-reused
host_job mutant_row "spawn: request buffer unbilled canary" spawn-buffer-unbilled
host_job mutant_row "stack: failed growth keeps its charge canary" stack-extension-keeps-charge
host_job host_canary_row "timer heap: rank canary" sched-wake-tests timer-rank-canary wake_due_pops_the_urgent_class_first
} # gate rows

# gate-slot: lazy_host_row 260
gate_rows_wait_seam_dropped_wake_canary() {
host_job host_canary_row "wait seam: dropped wake canary" sync-tests wait-seam-wake-canary one_installer_routes_every_call --test=wait_seam
# The sync-tests shim leases a hart of its own to every thread that names none:
# shared, threads a test spawns race on one hart's queued-lock node and hang.
host_job host_canary_row "sync tests: hart lease canary" sync-tests unnamed-hart-zero-canary \
    unnamed_threads_own_distinct_harts --lib
} # gate rows

# gate-slot: thp_host_row 50
gate_rows_pi_futex_exited_owner_set_canary() {
host_job host_canary_row "pi futex: exited owner set canary" sync-tests pi-exited-owner-canary \
    an_owner_exiting_after_the_look_is_refused_as_the_new_owner --test=pi_futex_graph
host_job host_canary_row "pi futex: exited owner block canary" sync-tests pi-exited-owner-canary \
    an_owner_exiting_after_set_owner_is_refused_at_the_block --test=pi_futex_graph
host_job host_canary_row "pi futex: exited heir canary" sync-tests pi-exited-owner-canary \
    a_heir_that_exited_is_not_waited_for --test=pi_futex_graph
host_job host_canary_row "pi futex: EDEADLK state leak canary" sync-tests pi-state-leak-canary \
    a_refused_block_gives_its_state_back --test=pi_futex_graph
host_job host_canary_row "pi futex: proxy state leak canary" sync-tests pi-state-leak-canary \
    a_refused_proxy_enqueue_gives_its_state_back --test=pi_futex_graph
host_job host_canary_row "pi futex: heir state leak canary" sync-tests pi-state-leak-canary \
    a_heir_with_no_waiter_behind_it_drops_the_state --test=pi_futex_graph
host_job host_canary_row "pi futex: stale edge canary" sync-tests pi-keep-edge-canary \
    a_word_naming_its_waiter_ends_the_edge --test=pi_futex_graph
host_job host_canary_row "pi futex: robust one try canary" sync-tests robust-pi-one-try-canary \
    owner_death_survives_page_out --test=futex_requeue_names
# A wait behind more than PI_MAX_DEPTH owners (sync-tests tests/wait_depth.rs): a PI
# futex or IPC call is refused with Deadlock, a wait at the bound is admitted, a
# kernel mutex waits on and records. pi-depth-admit-canary admits the user wait;
# pi-depth-short-canary refuses at the bound; pi-depth-no-record-canary drops the
# kernel mutex's record.
host_job host_canary_row "wait depth: user wait admitted canary" sync-tests pi-depth-admit-canary \
    deep_user_waits_are_refused --test=wait_depth
host_job host_canary_row "wait depth: bound one short canary" sync-tests pi-depth-short-canary \
    waits_at_the_bound_succeed --test=wait_depth
host_job host_canary_row "wait depth: kernel record canary" sync-tests pi-depth-no-record-canary \
    deep_kernel_mutex_wait_records --test=wait_depth
host_job host_canary_row "calltask: sticky lend canary" sync-tests lend-edge-sticky-canary \
    calltask_retains_other_boost --test=waitgraph
host_job host_canary_row "calltask: cycle record canary" sync-tests lend-edge-no-cycle-canary \
    calltask_cycle_records_kind --test=waitgraph
host_job host_canary_row "calltask: double edge canary" sync-tests calltask-double-edge-canary \
    calltask_rejects_second_edge --test=waitgraph
host_job host_canary_row "calltask: exited worker canary" sync-tests pi-exited-owner-canary \
    calltask_rejects_exited_owner --test=waitgraph
# A PI word's owner name is looked up in the caller's process only (sync-tests
# tests/pi_owner_names.rs, through pi_names.rs, the PI ops and the wait graph).
# pi-name-any-process-canary: a native name is looked up in every process, so a
# forged word boosts another process's thread. pi-name-no-generation-canary: a
# stale slot names the slot's next thread. pi-name-first-for-all-canary: every
# thread writes the first thread's name. pi-foreign-as-native-canary: the hosted
# Linux runtime's ids are read as native names. pi-tid-any-process-canary: an
# in-kernel Linux TID of another process is taken.
host_job host_canary_row "pi names: forged word canary" sync-tests pi-name-any-process-canary \
    a_forged_name_of_another_process_boosts_nothing --test=pi_owner_names
host_job host_canary_row "pi names: stale slot canary" sync-tests pi-name-no-generation-canary \
    a_stale_slot_boosts_nothing --test=pi_owner_names
host_job host_canary_row "pi names: owner boost canary" sync-tests pi-name-first-for-all-canary \
    a_real_owner_is_boosted_and_unboosted --test=pi_owner_names
host_job host_canary_row "pi names: hosted linux canary" sync-tests pi-foreign-as-native-canary \
    a_hosted_linux_lock_boosts_the_thread_its_id_names --test=pi_owner_names
host_job host_canary_row "pi names: linux tid canary" sync-tests pi-tid-any-process-canary \
    a_linux_tid_of_another_process_names_nobody --test=pi_owner_names
# FUTEX_PI n: the thread table is empty and no name gives a thread.
pi_names_off_row() { # <label>
    local out cfg="$AZOS_OUT/build/pi-off-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    { cat "$LX_PRIMARY_CONFIG" 2>/dev/null || cat "${REPO_ROOT}/config/defconfigs/${GATE_LX_DEFC_RV}.config"; echo 'CONFIG_FUTEX_PI=n'; } >"$cfg"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1)
    grep -q '^# CONFIG_FUTEX_PI is not set$' "$cfg" || { bad; echo "      $cfg kept FUTEX_PI"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/sync-tests-pi-off" \
        host_cargo out "${REPO_ROOT}/tests/host/sync-tests" test --release --test pi_owner_names -- with_futex_pi_off
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job pi_names_off_row "pi names: FUTEX_PI off"
} # gate rows

# gate-slot: thp_host_row 90
gate_rows_pi_owner_release_wakes_canary() {
# A bus (a claim kept across device waits) waited for with a bound, lending the
# owner the waiter's priority (sync-tests tests/pi_owner.rs, the whole suite is
# a row of its own). pi-owner-no-wake-canary: a release wakes nobody.
# pi-owner-no-lend-canary: the waiter lends nothing. pi-owner-no-leave-canary: a
# waiter that gave up stays behind the owner. pi-owner-timeout-as-busy-canary:
# past its bound a waiter is told Busy. pi-owner-zero-bound-waits-canary: a zero
# bound waits. pi-owner-atomic-sleeps-canary: a caller that cannot sleep sleeps.
# pi-owner-lost-wake-canary: the wake is sampled after the failed attempt.
host_job host_canary_row "pi owner: release wakes canary" sync-tests pi-owner-no-wake-canary \
    release_wakes_waiter --test=pi_owner
host_job host_canary_row "pi owner: lend canary" sync-tests pi-owner-no-lend-canary \
    owner_inherits_then_drops --test=pi_owner
host_job host_canary_row "pi owner: leave on timeout canary" sync-tests pi-owner-no-leave-canary \
    timeout_drops_boost --test=pi_owner
host_job host_canary_row "pi owner: typed timeout canary" sync-tests pi-owner-timeout-as-busy-canary \
    waiter_times_out_typed --test=pi_owner
host_job host_canary_row "pi owner: zero bound canary" sync-tests pi-owner-zero-bound-waits-canary \
    zero_bound_is_busy --test=pi_owner
host_job host_canary_row "pi owner: atomic caller canary" sync-tests pi-owner-atomic-sleeps-canary \
    atomic_caller_is_busy --test=pi_owner
host_job host_canary_row "pi owner: lost wake canary" sync-tests pi-owner-lost-wake-canary \
    release_before_sleep_kept --test=pi_owner
} # gate rows

# gate-slot: domain_host_row 60
gate_rows_domain_wait_notice_by_key_canary() {
host_job host_canary_row "domain wait: notice by key canary" sched-wake-tests exit-note-any-domain-canary \
    a_notice_is_taken_by_its_domain_and_only_by_its_parent
} # gate rows

# gate-slot: domain_host_row 90
gate_rows_domain_narrow_limits_domain_cap_on() {
# DOMAIN_NARROW: the Domain's own narrowing has no option (the same in both cells), the op is
# gated by DOMAIN_CAP (the syscall-tests rows above run it on and off).
host_job domain_host_row "domain narrow: limits, DOMAIN_CAP on" sched-wake-tests on domain_narrow::
host_job domain_host_row "domain narrow: limits, DOMAIN_CAP off" sched-wake-tests cap-off domain_narrow::
host_job domain_host_canary_row "domain narrow: widens canary" sched-wake-tests narrow-widens-canary \
    a_widening_is_refused_and_changes_nothing
host_job domain_host_canary_row "domain narrow: cap not inherited canary" sched-wake-tests narrow-cap-not-inherited-canary \
    the_page_limit_binds_each_domain_created_beneath
host_job domain_host_canary_row "domain slot: wrap without a sweep canary" sched-wake-tests domain-wrap-no-sweep-canary \
    the_wrap_sweeps_the_slot
host_job domain_host_canary_row "domain nest: past the walk bound canary" sched-wake-tests domain-nest-past-walk-canary \
    nesting_stops_at_walk_max
host_job domain_host_canary_row "domain parent: dead parent makes a root canary" sched-wake-tests domain-orphan-root-canary \
    dead_parents_have_no_children
host_job domain_host_canary_row "domain handle: stale claim canary" sched-wake-tests domain-claim-unlocked-canary \
    stale_claim_spares_new_domain
host_job domain_host_canary_row "domain handle: stale unclaim canary" sched-wake-tests domain-claim-unlocked-canary \
    stale_unclaim_spares_new_domain
} # gate rows

# gate-slot: domain_host_row 110
gate_rows_domain_death_hook_domain_death_notice_on() {
# The death notice: the hook, the slot, the handle's revoke and the bind, each with its option on and off.
host_job domain_host_row "domain death: hook, DOMAIN_DEATH_NOTICE on" sched-wake-tests on domain_death::
host_job domain_host_row "domain death: hook, DOMAIN_DEATH_NOTICE off" sched-wake-tests death-off domain_death::
host_job domain_host_canary_row "domain death: thread exit notice canary" sched-wake-tests death-notice-on-thread-exit-canary \
    a_domains_end_is_told_once_and_a_threads_exit_is_not
host_job domain_host_canary_row "domain death: last member snapshot canary" sched-wake-tests domain-last-member-snapshot-canary \
    two_members_exiting_at_once_are_one_last_member_and_one_notice
host_job domain_host_canary_row "domain death: exit code through get canary" sched-wake-tests domain-exit-code-through-get-canary \
    exit_code_outlives_last_leave
} # gate rows

# gate-slot: domain_host_row 115
gate_rows_domain_entry_fold() {
# A task counts its syscall entries on its own line; the Domain reads them folded.
host_job host_group_row "domain: entry fold" trap-tests entry_fold::
host_job host_canary_row "domain: entry fold lost canary" trap-tests entry-fold-lost-canary exit_keeps_the_entries
host_job host_canary_row "domain: calls kept canary" trap-tests calls-kept-canary calls_outlive_folds_not_exits
host_job host_canary_row "domain: entry fold unchecked canary" trap-tests entry-fold-no-seq-canary a_fold_makes_reads_retry
} # gate rows

# gate-slot: domain_host_row 360
gate_rows_swap_pi_step_canary() {
host_job zpool_host_canary_row "swap: PI step canary" swap-settle-canary \
    a_pi_step_on_a_page_that_is_out_settles_by_faulting_it_in
} # gate rows

# gate-slot: domain_host_row 720
gate_rows_pledge_refusals_past_the_first_durable_canary() {
host_job host_canary_row "pledge: refusals past the first durable canary" sched-policy-tests pledge-unpaced-canary \
    a_pledge_refusal_flood_is_durable_to_the_burst_and_reported
} # gate rows

# gate-slot: domain_host_row 770
gate_rows_sched_receipts_per_domain_canary() {
# A refusal's receipt is its Domain's own count, never the record's id, which
# counts every Domain (receipt-global-id-canary: the record's id is handed out).
host_job host_canary_row "sched: receipts per Domain canary" sched-wake-tests receipt-global-id-canary \
    receipts_count_one_domain_only
} # gate rows

# gate-slot: noext_host_row 120
gate_rows_budget_a_death_gives_the_growth_back_sched_wake() {
host_job host_feature_row "budget: a death gives the growth back (sched-wake)" sched-wake-tests "" a_domains_death_gives_its_growth_back_to_the_pool
} # gate rows

# gate-slot: noext_host_row 140
gate_rows_budget_death_keeps_the_growth_canary() {
host_job host_canary_row "budget: death keeps the growth canary" sched-wake-tests budget-death-keeps-growth-canary \
    a_domains_death_gives_its_growth_back_to_the_pool
} # gate rows

# gate-slot: noext_host_row 160
gate_rows_budget_an_exec_keeps_the_object_pages_sched_wake() {
# An exec keeps the frames the Domain's MemObjs and io_rings hold in the count
# (domain::reset_budget, RETAINED_HOOK), so their later release lands on them.
# budget-exec-zeroes-canary: the reset keeps nothing.
host_job host_feature_row "budget: an exec keeps the object pages (sched-wake)" sched-wake-tests "" an_exec_keeps_the_object_pages_and_the_release_then_leaves_the_new_image
} # gate rows

# gate-slot: noext_host_row 180
gate_rows_budget_an_exec_zeroes_the_ledger_canary() {
host_job host_canary_row "budget: an exec zeroes the ledger canary" sched-wake-tests budget-exec-zeroes-canary \
    an_exec_keeps_the_object_pages_and_the_release_then_leaves_the_new_image
# An exec is admitted beside the objects' pages (domain::exec_fits) and the image
# is installed without refusal; the keep is counted under the object table's lock
# with pages in transit away; a fresh task's reset is the plain one; a ring's
# charge goes back at the owner's exit from the key stored at create.
host_job host_feature_row "budget: an exec admits beside the objects (sched-wake)" sched-wake-tests "" an_image_that_does_not_fit_beside_the_objects_is_refused_at_admission
host_job host_feature_row "budget: a fresh reset is plain (sched-wake)" sched-wake-tests "" a_fresh_tasks_reset_is_the_plain_one_and_an_execs_keeps_the_objects
} # gate rows

# gate-slot: noext_host_row 200
gate_rows_budget_an_exec_admits_without_the_objects_canary() {
host_job host_canary_row "budget: an exec admits without the objects canary" sched-wake-tests exec-admit-ignores-objects-canary \
    an_image_that_does_not_fit_beside_the_objects_is_refused_at_admission
host_job host_canary_row "budget: a fresh reset walks the hook canary" sched-wake-tests fresh-reset-walks-hook-canary \
    a_fresh_tasks_reset_is_the_plain_one_and_an_execs_keeps_the_objects
} # gate rows

# gate-slot: noext_host_row 230
gate_rows_budget_a_promised_table_passes_the_kmem_limit_sched_wake() {
# A promised page table (the first touch of a reserved page) is charged to the
# kernel-memory ledger past its limit, as its frame is (table_hook, Promised).
# kmem-promised-refused-canary: past the limit it is dropped.
host_job host_feature_row "budget: a promised table passes the kmem limit (sched-wake)" sched-wake-tests "" a_promised_page_table_is_charged_to_the_kmem_ledger_past_its_limit
} # gate rows

# gate-slot: noext_host_row 250
gate_rows_budget_a_promised_table_refused_by_kmem_canary() {
host_job host_canary_row "budget: a promised table refused by kmem canary" sched-wake-tests kmem-promised-refused-canary \
    a_promised_page_table_is_charged_to_the_kmem_ledger_past_its_limit
} # gate rows

# gate-slot: noext_host_row 300
gate_rows_kmem_the_preset_default_sched_wake() {
# A row that declares no kmem_kib gets the preset's default (KMEM_DEFAULT_KIB
# plus mem_pages / KMEM_DEFAULT_PAGES_DIV), a declared one is kept.
# kmem-default-off-canary: a row that declares none is unbounded.
host_job host_feature_row "kmem: the preset default (sched-wake)" sched-wake-tests "" a_row_with_no_kmem_kib_gets_the_preset_default_and_a_declared_one_is_kept
host_job host_canary_row "kmem: the default off canary" sched-wake-tests kmem-default-off-canary \
    a_row_with_no_kmem_kib_gets_the_preset_default_and_a_declared_one_is_kept
} # gate rows

# gate-slot: noext_host_row 590
gate_rows_elf_mixed_page_canary_host() {
# `elf-mixed-page-canary` accepts a page shared by two
# segments mapped differently (their union, as before): the refusal test in
# sched-wake-tests (`elf_bounds_tests`) must fail.
host_job host_canary_row "elf: mixed-page canary (host)" sched-wake-tests elf-mixed-page-canary \
    elf_bounds_tests::a_page_shared_by_segments_mapped_differently_is_refused
# `elf-under-aligned-canary` loads an image linked for a smaller page than the kernel's.
host_job host_canary_row "elf: under-aligned canary (host)" sched-wake-tests elf-under-aligned-canary \
    elf_walk::smaller_page_link_refused
# The header walk the loader and the ELF fuzz target share (`elf_bounds`,
# tests in sched-wake-tests `elf_walk`, run for the three ISAs' machine types):
# `elf-machine-canary` takes an image of any machine, `elf-entry-align-canary`
# holds an x86_64 entry to the 2-byte alignment of the other ISAs,
# `elf-page-copy-canary` copies a segment that starts mid-page to the start of
# the page. The named test, alone, must go red.
host_job host_canary_row "elf: foreign machine canary (host)" sched-wake-tests elf-machine-canary \
    a_foreign_machine_is_refused
host_job host_canary_row "elf: x86 entry alignment canary (host)" sched-wake-tests elf-entry-align-canary \
    an_entry_off_the_instruction_alignment_is_accepted_on_x86_only
host_job host_canary_row "elf: mid-page copy canary (host)" sched-wake-tests elf-page-copy-canary \
    a_segment_that_starts_mid_page_is_copied_to_its_offset_in_the_page
# `elf-fill-canary`: the streamed fill walks every `PT_LOAD` header itself, so a
# segment with no memory (skipped by the walk, nothing mapped) still receives
# its file bytes.
host_job host_canary_row "elf: fill without memory canary (host)" sched-wake-tests elf-fill-canary \
    a_segment_without_memory_receives_no_file_bytes
# The relocation contract (`elf_bounds::check_native_layout`, `check_relocs`):
# `elf-etype-canary` loads a native image of any e_type,
# `elf-reloc-type-canary` takes a relocation of any type.
host_job host_canary_row "elf: native e_type canary (host)" sched-wake-tests elf-etype-canary \
    other_elf_types_are_refused
host_job host_canary_row "elf: relocation type canary (host)" sched-wake-tests elf-reloc-type-canary \
    absolute_relocation_is_refused
host_job host_feature_row "elf: foreign interpreter refused (host)" sched-wake-tests "" foreign_interpreter_is_refused
# `foreign-interp-canary`: a foreign image may ask for a dynamic linker.
host_job host_canary_row "elf: foreign interpreter canary (host)" sched-wake-tests foreign-interp-canary \
    foreign_interpreter_is_refused
# A foreign static PIE loads at the personality's fixed base (`elf_bounds::load_slide`):
# `lx-dyn-bias-canary` gives it no bias, `elf-span-mmap-canary` leaves the mmap
# area out of the ceiling its span is held to.
host_job host_feature_row "elf: static-PIE placed (host)" sched-wake-tests "" pie_loads_above_the_guard
host_job host_canary_row "elf: static-PIE bias canary (host)" sched-wake-tests lx-dyn-bias-canary \
    pie_loads_above_the_guard
host_job host_canary_row "elf: static-PIE span canary (host)" sched-wake-tests elf-span-mmap-canary \
    pie_span_over_mmap_refused
# The ABI note (`elf_bounds::abi_served`): an image built before the ABI froze
# (note type 1) is refused by name. `abi-pre-v1-loaded-canary` reads its note
# as one of this ABI's.
host_job host_canary_row "elf: pre-freeze image loaded canary (host)" sched-wake-tests abi-pre-v1-loaded-canary \
    pre_freeze_images_are_refused
# The system-image note (`elf_bounds::sysimage_served`, the walk; tests in
# sched-wake-tests `sysimage_walk`): a client runs only against the sealed
# image its note names. Each canary turns its named test red alone.
host_job host_canary_row "sysimage: note ignored canary (host)" sched-wake-tests sysimage-note-ignored-canary \
    no_image_refuses_the_client
host_job host_canary_row "sysimage: digest unchecked canary (host)" sched-wake-tests sysimage-digest-unchecked-canary \
    another_image_is_refused
host_job host_canary_row "sysimage: window overlap canary (host)" sched-wake-tests sysimage-overlap-canary \
    segment_on_window_is_refused
host_job host_canary_row "sysimage: program placed on image canary (host)" sched-wake-tests sysimage-place-taken-canary \
    client_slides_clear_of_image
host_job host_canary_row "sysimage: relocation unchecked canary (host)" sched-wake-tests sysimage-reloc-unchecked-canary \
    image_relocation_outside_is_refused
host_job host_canary_row "elf: unknown critical note canary (host)" sched-wake-tests note-unknown-ignored-canary \
    unknown_critical_note_is_refused
host_job host_canary_row "sysimage: boot unverified canary (host)" sched-wake-tests sysimage-boot-unverified-canary \
    boot_refuses_a_tampered_image
# QoS timer tolerance: `qos-rt-slack-canary` gives the stop, deadline and
# real-time classes the fair class's timer slack: the policy test in
# sched-policy-tests (`sc::timer_slack_us`) must fail. Its in-kernel twin is
# the `ktest QoS RT slack canary` rows.
host_job host_canary_row "qos: RT timer slack canary (host)" sched-policy-tests qos-rt-slack-canary \
    qos_timer_slack_is_fair_class_only
# The fair queue's tree: `eevdf-tree-canary` never recomputes a node's least `v`
# once it is linked, so the descent skips an eligible subtree and the tree's
# pick differs from the list's (`tests/host/sched-policy-tests/src/eevdf_tree_tests.rs`).
host_job host_canary_row "sched: fair weight canary (host)" sched-policy-tests eevdf-weight-canary \
    vdelta_scales_with_weight
host_job host_canary_row "sched: fair eligible canary (host)" sched-policy-tests eevdf-eligible-canary \
    a_runner_ahead_of_its_share_yields
host_job host_canary_row "sched: fair wake rule canary (host)" sched-policy-tests fair-wake-preempt-canary \
    fair_wake_truth_table
host_job host_canary_row "sched: fair wake asks canary (host)" sched-wake-tests fair-wake-preempt-canary \
    earlier_fair_wake_owes_resched
host_job host_canary_row "sched: cpu pressure canary (host)" sched-policy-tests psi-some-double-count-canary \
    two_ready_tasks_one_stall
host_job host_canary_row "sched: fair fifo canary (host)" sched-policy-tests eevdf-fifo-canary \
    an_earlier_deadline_wins_among_the_eligible
host_job host_canary_row "sched: fair lag clamp canary (host)" sched-policy-tests eevdf-noclamp-canary \
    lag_is_clamped_when_stored
host_job host_canary_row "sched: fair wake lag canary (host)" sched-policy-tests eevdf-nowake-canary \
    lag_survives_a_sleep
host_job host_canary_row "sched: fair mean rebase canary (host)" sched-policy-tests eevdf-norebase-canary \
    mean_survives_a_full_queue
host_job host_canary_row "sched: fair tree augmentation canary (host)" sched-policy-tests eevdf-tree-canary \
    the_tree_picks_what_the_list_picks_over_random_sequences
host_job host_canary_row "sched: tid lookup confirm canary (host)" sched-policy-tests tid-noconfirm-canary \
    a_reallocated_slot_never_matches
host_job mutant_row "sched: reused slot live canary" tid-live-without-second-look
# An exec by a thread: the leader runs the image (exec_turn.rs), with the thread's signals.
host_job mutant_row "cpu sets: CPUs past 63 dropped canary" cpumask-one-word
host_job mutant_row "cpu sets: complement keeps padding canary" cpumask-not-padding
host_job mutant_row "domain cap: budget not refilled canary" cap-no-refill
host_job mutant_row "domain cap: debt forgiven canary" cap-debt-forgiven
host_job mutant_row "domain cap: idle time buys a burst canary" cap-idle-burst
host_job mutant_row "domain cap: held group picked canary" cap-held-competes
host_job mutant_row "domain share: weight ignored canary" group-weight-ignored
host_job mutant_row "domain share: sleeping group saves time canary" group-lag-ignored
host_job mutant_row "domain share: waiting group left out canary" group-not-relinked
host_job mutant_row "domain share: slot keeps old numbers canary" share-holder-kept
host_job mutant_row "domain share: child without a share canary" share-not-inherited
host_job mutant_row "fair class: hint raises the weight canary" qos-slice-weight
host_job mutant_row "fair class: hint ignored canary" qos-slice-ignored
host_job mutant_row "fair class: lone task's slice armed canary" slice-end-lone-armed
host_job mutant_row "fair class: slice end ignores the weight canary" slice-left-unweighted
host_job mutant_row "fair class: dispatch arms twice canary" slice-end-armed-twice
host_job mutant_row "exec: thread's filter not asked for canary" exec-carry-skips-filter
host_job mutant_row "wake place: tie leaves the previous CPU canary" wake-place-tie-moves
host_job mutant_row "wake place: low CPUs first canary" wake-place-cpu0-first
host_job mutant_row "wake place: every CPU read canary" wake-place-reads-all
host_job mutant_row "wake place: parked behind real time canary" wake-place-behind-rt
host_job mutant_row "doorbell: cover left up canary" doorbell-cover-left-up
host_job mutant_row "idle word: kept while a task runs canary" idle-word-kept
host_job mutant_row "idle word: asked wake not drained canary" idle-word-ask-lost
host_job mutant_row "idle word: awake CPU not rung canary" idle-word-awake-asked
host_job mutant_row "idle word: wait that never sleeps kept canary" idle-word-spins
host_job mutant_row "doorbell: tickless hart not rung canary" doorbell-tickless-elided
host_job mutant_row "doorbell: every deferred push rings canary" doorbell-every-push
host_job mutant_row "doorbell: no deferred push rings canary" doorbell-defer-elided
host_job mutant_row "sched: empty task read allocates canary" sched-empty-read-allocates
host_job mutant_row "sched: slot bound removed canary" sched-slot-unbounded
host_job mutant_row "fork: one child past the limit canary" fork-children-overbook
host_job mutant_row "fork: declared child limit skipped canary" fork-child-no-reservation
host_job mutant_row "fork: published twice canary" sched-fork-stays-published
host_job mutant_row "exec: published twice canary" sched-exec-stays-published
host_job mutant_row "sched: fork entry symbol missing canary" sched-entry-symbol-missing
host_job mutant_row "exec: killed thread loses the image canary" exec-turn-image-kept
host_job mutant_row "exec: claimed image taken back canary" exec-turn-claimed-abandoned
host_job mutant_row "exec: image claimed too early canary" exec-turn-claim-early
host_job mutant_row "exec: second exec starts canary" exec-turn-steals
host_job mutant_row "exec: old image keeps its PI futexes canary" exec-keeps-pi-futex
host_job mutant_row "exec: new image keeps the old boost canary" exec-keeps-boost
host_job mutant_row "exec: other waits lose their owner canary" exec-releases-all
host_job mutant_row "exec: old image keeps its locks canary" exec-locks-kept
host_job mutant_row "exec: a stop does not reach the image canary" exec-stop-ignored
host_job mutant_row "exec: a thread's end wakes nobody canary" exec-waiter-unwoken
host_job mutant_row "exec: the thread wakes itself canary" exec-waiter-wakes-itself
host_job mutant_row "async lend: slot reused before the lend canary" async-lend-stale-slot
# A count goes up before its mark: a racer that takes the mark back never lowers it by another task's.
host_job mutant_row "idle: pinned task counted late canary" band-counted-late
host_job mutant_row "freezer: newest event lost canary" freezer-event-newest-lost
host_job mutant_row "freezer: caller's interrupt not kept canary" full-wake-late
host_job mutant_row "hotplug: sleeper moved for an old instant canary" timer-moved-for-old-instant
host_job host_canary_row "sched: thread's signals lost in its exec canary (host)" sched-wake-tests exec-sig-handover-canary \
    thread_signals_follow_exec
host_job host_canary_row "sched: stop across an exec canary (host)" sched-wake-tests exec-stop-dropped-canary \
    stop_follows_exec
host_job host_canary_row "sched: switch early release canary (host)" regression-tests switch-early-release-canary \
    release_follows_root_install
host_job host_canary_row "sched: group entry unchecked canary (host)" sched-wake-tests group-entry-unchecked-canary \
    stale_slot_finds_no_group
} # gate rows

# gate-slot: noext_host_row 610
gate_rows_sched_state_word_generation_canary_claim_host() {
host_job host_feature_row "sched: ring claim audit limits (host)" sched-policy-tests "" audit_full_bitmap_at_limit
host_job host_feature_row "sched: decision ring carries the count (host)" sched-policy-tests decision-dev the_ring_shows_the_count_on_the_record_that_carries_it
host_job host_canary_row "sched: ring claim audit limit canary (host)" sched-policy-tests ring-claim-audit-overflow-canary audit_full_bitmap_at_limit
host_job host_feature_row "sched: ring claim audit walk limits (host)" sched-wake-tests "" audit_walk_at_word_limits
# `state-gen-canary`: a commit to `Blocked` does not move the word's
# generation, so a word read before a wake, a run and a new block matches the
# new block (`task::sched_word`): the fast claim takes a task still being saved
# and the reaper a task still running. Both sched-wake-tests races must fail.
host_job host_canary_row "sched: state word generation canary, claim (host)" sched-wake-tests state-gen-canary \
    fast_claim_refuses_a_task_parked_again_after_its_check
host_job host_canary_row "sched: state word generation canary, reaper (host)" sched-wake-tests state-gen-canary \
    reaper_refuses_a_task_that_blocked_again_after_its_check
host_job host_canary_row "sched: state word generation canary, wake (host)" sched-wake-tests state-gen-canary \
    a_wake_refuses_a_task_that_blocked_again_after_its_saved_read
# Wake attribution (`scheduler/wake/attrib.rs`): `wake-attrib-canary` never
# recognises a bound line's delivery nor an interrupt handler's wake, so an
# interrupt's wake is attributed as the port event of a task: the
# sched-wake-tests row `an_irq_wake_names_its_line` must fail.
host_job host_canary_row "wake: IRQ attribution canary (host)" sched-wake-tests wake-attrib-canary \
    an_irq_wake_names_its_line
# `wake-ring-canary` takes a wake ring slot without the writers' exclusion, so
# a writer that arrives a lap late overwrites a newer entry (and, mid-copy, a
# reader gets a mixed one): the sched-wake-tests row must fail.
host_job host_canary_row "wake: ring exclusion canary (host)" sched-wake-tests wake-ring-canary \
    a_late_writer_does_not_clobber_a_newer_entry
} # gate rows

# gate-slot: decisions_own_ids 10
gate_rows_decisions_own_ids() {
# Receipts handed to ring 3 (Kconfig DECISION_OWN_IDS), on and off: on, a
# refusal's receipt is its Domain's own count and the kernel keeps it with its
# record (sched-wake-tests `domain_receipts::`, decisions-tests `owned::`); off,
# no receipt is handed out and the server still decodes what it is given.
if ci_row_begin "decisions(own-ids)"; then
printf "  %-26s" "decisions(own-ids)..."
oi_bad=""; mkdir -p "$CI_LOG_DIR"
for oi_mode in on off; do
    oi_cfg="$CI_LOG_DIR/own-ids-$oi_mode.config"
    cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$oi_cfg" 2>/dev/null
    printf 'CONFIG_DECISION_REFUSALS_DURABLE=y\n' >>"$oi_cfg"
    case "$oi_mode" in
        on) printf 'CONFIG_DECISION_OWN_IDS=y\n' >>"$oi_cfg" ;;
        off) printf '# CONFIG_DECISION_OWN_IDS is not set\n' >>"$oi_cfg" ;;
    esac
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$oi_cfg" python3 -m olddefconfig >/dev/null 2>&1)
    oi_want=0; [ "$oi_mode" = on ] && oi_want=1
    if [ "$(grep -c '^CONFIG_DECISION_OWN_IDS=y$' "$oi_cfg")" != "$oi_want" ]; then
        oi_bad="$oi_bad $oi_mode:DECISION_OWN_IDS is not as the mode says"; continue
    fi
    oi_t="$AZOS_OUT/target/host-canary/own-ids-$oi_mode"
    oi_s=$(cd "${REPO_ROOT}/tests/host/sched-wake-tests" && KCONFIG_CONFIG="$oi_cfg" CARGO_TARGET_DIR="$oi_t-sched" "$CARGO" test --release -- domain_receipts:: 2>&1)
    echo "$oi_s" | qgrep -qE "^test result: ok\. 1 passed" || oi_bad="$oi_bad $oi_mode:sched"
    oi_d=$(cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$oi_cfg" CARGO_TARGET_DIR="$oi_t-dec" "$CARGO" test --release -- owned:: 2>&1)
    echo "$oi_d" | qgrep -qE "^test result: ok\. 6 passed" || oi_bad="$oi_bad $oi_mode:decisions"
done
if [ -z "$oi_bad" ]; then
    ok
else
    bad; echo "      $oi_bad"; { echo "$oi_s"; echo "$oi_d"; } | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: user_stacks_row 60
gate_rows_boot_smp_scheduling() {
    par_row qemu_run "boot + SMP scheduling" "Completed 2000 iterations" 60 -smp 4
    # kernel_main's last line, printed just before the boot hart enters the
    # scheduler: everything above it ran, watchdog::hw_init() included. A timer
    # tick taken before that point discards kernel_main (it is no task), so the
    # line is the proof the boot hart finished its init.
    par_row qemu_run "boot: kernel_main completes" "Starting scheduler on boot CPU" 60 -smp 4
} # gate rows

# gate-slot: boot_no_ml 10
gate_rows_boot_no_ml() {
    par "boot: no-ml" kq "qemu,$NO_ML_SELECT" "boot: no-ml" "Starting scheduler on boot CPU" 60 -smp 4
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 10
gate_rows_irq_handlers_on_their_own_stack() {
    # `link-provisioning-enforced` is NOT re-added here: it already has a real boot
    # row with its own assertions (not just "did it boot"), added in the same
    # wave as the e-stop release-authority work —
    # `estop_release_authority_enforced_link_boot` ("safety: e-stop authority
    # under link-provisioning-enforced"), a few hundred lines below. That row
    # builds `qemu,link-provisioning-enforced`, boots it with a keyed image, and
    # checks the key gate passes, the link comes up and the release
    # authority holds — a stronger proof than a bare marker match, so it is
    # left as the feature's one QEMU row rather than duplicated here.
    #
    # All three named features can and do boot on QEMU `virt`; none needed
    # "built, not booted" in the header. (`vf2`/`k1` remain built-never-
    # booted for the reason `build_board`'s own comment above gives —
    # they are real hardware boards, not a QEMU gap — and are outside this
    # feature list.)
    # An interrupt handler runs on the hart's own stack, not on whichever
    # task was interrupted. The kernel asserts this from INSIDE
    # a live timer handler -- `sp` there belongs to the stack the handler is
    # actually on -- and prints the slot it found itself outside of when it
    # is not, which `FAILED:` in QEMU_FAIL_RE catches on every other row too.
    #
    # Reading the four instructions in trap_entry.S is not the same check:
    # the disassembly says what was assembled, this says what ran.
    par_row qemu_run "irq: handlers on their own stack" "IRQSTACK] hart" 60 -smp 4
    # The timer is programmed through `stimecmp` when cpu@0 declares
    # Sstc and S-mode can read the CSR, and through SBI `set_timer` otherwise.
    # Each row fails on the other mechanism's boot line and passes only once
    # scheduling ran, so a mode that is selected but never fires cannot pass.
    # `-cpu rv64,sstc=off` is also the only place the probe's trap path runs.
    QEMU_FAIL_RE="$QEMU_FAIL_RE|TIMER\] SBI set_timer|TIMER\] stimecmp probe: trapped" \
        par_row qemu_run "timer: stimecmp on Sstc" "Completed 2000 iterations" 60 -smp 4
    QEMU_FAIL_RE="$QEMU_FAIL_RE|TIMER\] stimecmp \(Sstc\)|TIMER\] stimecmp probe: readable" \
        par_row qemu_run "timer: SBI without Sstc" "Completed 2000 iterations" 60 -smp 4 -cpu rv64,sstc=off
    # The page allocator zeroes with `cbo.zero` when
    # cpu@0 declares Zicboz AND a trap-safe probe confirms the instruction
    # runs and actually zeroes; `write_bytes` otherwise. Each row fails on the
    # other mode's selection line, so a fast path that is selected but never
    # taken -- or a fallback that quietly keeps using cbo.zero -- cannot pass.
    #
    # `-cpu rv64,zicboz=off` is the only place the absent-extension path runs:
    # it removes both the `zicboz` token from `riscv,isa-extensions` and the
    # `riscv,cboz-block-size` property, so the DTB half says no and the probe
    # is never even attempted (verified with `-M virt,dumpdtb=`).
    #
    # The CONTENT half needs no row of its own: the kernel's bad-path line is
    # "[MM] Zicboz zero-fill self-check FAILED:", which `QEMU_FAIL_RE` already
    # matches, so a wrong stride or a partially-zeroed page turns EVERY
    # scenario red wherever it boots. Verified by mutation (stride doubled to
    # `off += block * 2`): the line reads FAILED while the selection line still
    # reads "enabled", i.e. it catches what the boot probe alone cannot.
    # The Zicboz-present half is now the `mm_zicboz_zero_fill` ktest
    # (`ktest (rv)`), with its canary `canary=zicboz-skip` (`ktest canaries
    # (rv)`): fast path on, a block size, and a poisoned page that comes back
    # all zero. The absent half needs its own `-cpu`, so it stays a row.
    QEMU_FAIL_RE="$QEMU_FAIL_RE|Zicboz cbo.zero fast path: enabled" \
        par_row qemu_run "mm: scalar zero without Zicboz" "Zicboz zero-fill self-check: PASS" 60 -smp 4 \
        -cpu rv64,zicboz=off
} # gate rows

# gate-slot: topology_infeasible_deadlines 10
gate_rows_topology_infeasible_deadlines() {
    # ── Deadline admission: an infeasible topology must not boot ────────
    #
    # `ClassSpec::admission_control` was parsed, declared `true` for the safety
    # classes, and read by nothing. `Topology::admission_check` now refuses a set
    # of real-time tasks no CPU can schedule, and `init_with` runs it, so the
    # kernel halts at "Topology install FAILED" instead of booting a robot that
    # will miss deadlines. The host tests prove the arithmetic; this row proves
    # the KERNEL CALLS IT: a kernel that stopped calling the check would boot the
    # canary topology, and every host test would stay green.
    #
    # The canary declares two 60% `hard_rt` tasks pinned to CPU 0 (120% of one
    # CPU). Marker: the refusal. `Topology installed` is added to the failure set
    # so a kernel that ADMITTED it fails at once with a verdict instead of waiting
    # out the timeout. The default `QEMU_FAIL_RE` is replaced: its `FAILED:` is
    # this row's own success marker.
    QEMU_FAIL_RE='\[FATAL\]|TOPO\] Topology installed' \
        par "topology: infeasible deadlines" kq "qemu,deadline-refusal-canary" "topology: infeasible deadlines" "Topology install FAILED: Admission(Deadline(" 60 -smp 1

    # The SECOND check, with the board's real hart count. A task pinned to CPU 3
    # is admissible in principle (a mask can name 32 CPUs), so `init_with` installs
    # it; `kernel_main` then knows this boot has ONE hart and must refuse. The
    # pair above is refused before this check is reached, so it could not notice
    # it being deleted. `Topology installed` is expected first here, and is not a
    # failure; the default `QEMU_FAIL_RE` (whose `FAILED:` this row never prints)
    # is replaced only to drop nothing else it guards.
    QEMU_FAIL_RE='\[FATAL\]|Deadline admission: [0-9]+ real-time' \
        par "topology: deadlines need real harts" kq "qemu,deadline-hart-canary" "topology: deadlines need real harts" "Deadline admission REFUSED on 1 CPU(s)" 60 -smp 1
} # gate rows

# gate-slot: topology_dry_boot_on_4_harts 20
gate_rows_topology_dry_boot_on_1_hart() {
    par "topology: dry boot on 1 hart" dry_boot_row "topology: dry boot on 1 hart" 1 "Deadline admission REFUSED on 1 CPU(s)"
} # gate rows

# gate-slot: topology_memory_overcommit_refused 10
gate_rows_topology_memory_overcommit_refused() {
    # ── Memory admission refuses an overcommitted topology ──
    #
    # `mem-admission-canary` adds a ring-3 row with a 4 GiB ceiling. The kernel
    # must halt at the admission line, before the first ring-3 task; a kernel
    # that no longer calls the check would print the admitted line instead,
    # which fails at once. The positive half — the default topology admitted,
    # with its arithmetic printed — is the row after it.
    QEMU_FAIL_RE='\[FATAL\]|TOPO\] Memory admission: [0-9]' \
        par "topology: memory overcommit refused" kq "qemu,mem-admission-canary" "topology: memory overcommit refused" "Memory admission REFUSED: Memory(Overcommit" 60 -smp 1
} # gate rows

# gate-slot: topology_memory_admitted_dma_pool 10
gate_rows_topology_memory_admitted_dma_pool() {
    # The line carries the forking-row and instance counts; the shape
    # is pinned, not the numbers.
    par_row qemu_run "topology: memory admitted, DMA pool" "TOPO\] Memory admission: [0-9]* ring-3 row(s) ([0-9]* locked, [0-9]* forking), [0-9]* instance(s): " 60 -smp 1
} # gate rows

# gate-slot: mem_huge_row_option_off 10
gate_rows_mem_huge_row_option_off() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|TOPO\] Memory admission: [0-9]" \
        par "mem: huge row, option off" kq "qemu,huge-leaves-smoke" "mem: huge row, option off" "Memory admission REFUSED: row [0-9]* (UHELLO.ELF) declares mem_huge_mib = 4 but this kernel was built without LOCKED_HUGE_LEAVES" 60 -smp 1
} # gate rows

# gate-slot: suspend_ktest_row 10
gate_rows_suspend_ktest_row() {
    # The sleep, and before it the suspend a program that does not stop refuses.
    suspend_ktest_row() { # <label> <rv|arm> <extra features> <expected not-ok> [ERE]
        local KTEST_FEATS="qemu,ktest" cfg
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-suspend-$2.config"
        suspend_host_cfg "$cfg" y "$([ "$2" = arm ] && echo aarch64 || echo riscv64)" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with SUSPEND_FREEZER on ($cfg)"; return; }
        if [ "$2" = rv ]; then KCONFIG_CONFIG="$cfg" ktest_row "$1" "$2" "$3" "$4" "" "${5:-}"
        else AARCH64_CONFIG="$cfg" ktest_row "$1" "$2" "$3" "$4" "" "${5:-}"; fi
    }
    par "ktest freezer timer row (rv)" suspend_ktest_row "ktest freezer timer row (rv)" rv "" "$SUSPEND_KTEST_KNOWN" '^\[KTEST\] freezer: timer row ran [1-9][0-9]* time\(s\) frozen'
    par "ktest suspend to idle on every CPU (rv)" suspend_ktest_row "ktest suspend to idle on every CPU (rv)" rv "" "$SUSPEND_KTEST_KNOWN" "$SUSPEND_KTEST_RE"
    par "ktest freezer park canary (rv)" suspend_ktest_row "ktest freezer park canary (rv)" rv ",freezer-no-park-canary" "+freezer_thaws_only_the_timer_row"
    par "ktest freezer interrupt canary (rv)" suspend_ktest_row "ktest freezer interrupt canary (rv)" rv ",freezer-irq-ignored-canary" "+freezer_thaws_only_the_timer_row"
} # gate rows

# gate-slot: suspend_ktest_row 30
gate_rows_ktest_freezer_timer_row_arm() {
    par "ktest freezer timer row (arm)" suspend_ktest_row "ktest freezer timer row (arm)" arm "" "$SUSPEND_KTEST_KNOWN" '^\[KTEST\] freezer: timer row ran [1-9][0-9]* time\(s\) frozen'
    par "ktest suspend to idle on every CPU (arm)" suspend_ktest_row "ktest suspend to idle on every CPU (arm)" arm "" "$SUSPEND_KTEST_KNOWN" "$SUSPEND_KTEST_RE"
    par "ktest freezer park canary (arm)" suspend_ktest_row "ktest freezer park canary (arm)" arm ",freezer-no-park-canary" "+freezer_thaws_only_the_timer_row"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 190
gate_rows_x86_ktest_row_suspend() {
    x86_ktest_row_suspend() { # the generic cell: a robot image has no system suspend
        local def X86_KTEST_FEATS="ktest,chaos,decisions" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-suspend.elf X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        def="$(cd "$CI_LOG_DIR" && pwd)/x86-ktest-suspend.defconfig"
        suspend_host_cfg "$def" y x86_64 \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with SUSPEND_FREEZER on ($def)"; return; }
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-suspend.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-suspend X86_64_IMG=$X86_KBUILD_OUT"
        x86_ktest_row "$@"
    }
    par "ktest suspend to idle on every CPU (x86)" x86_ktest_row_suspend "ktest suspend to idle on every CPU (x86)" "" "$SUSPEND_KTEST_KNOWN" "" "" "$SUSPEND_KTEST_RE"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 20
gate_rows_ktest_17cpu_row() {
    ktest_17cpu_row() { KTEST_SMP=17 ktest_row "$@"; }
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 40
gate_rows_ktest_17_cpus_canary_rv() {
    # The 17th CPU never ticks under the canary, so every test that runs on it (the ceiling, the shares) and the stuck-CPU detector fall too: at least.
    par "ktest 17 cpus canary (rv)" ktest_17cpu_row "ktest 17 cpus canary (rv)" rv "" "+timer_record_on_the_last_cpu" "canary=timer-record-16"
    par "ktest tick rate canary (rv)" ktest_row "ktest tick rate canary (rv)" rv "" "tick_follows_the_rate_that_is_set" "canary=tick-rate-fixed"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 60
gate_rows_ktest_17_cpus_canary_arm() {
    par "ktest 17 cpus canary (arm)" ktest_17cpu_row "ktest 17 cpus canary (arm)" arm "" "+timer_record_on_the_last_cpu" "canary=timer-record-16"
    par "ktest tick rate canary (arm)" ktest_row "ktest tick rate canary (arm)" arm "" "tick_follows_the_rate_that_is_set" "canary=tick-rate-fixed"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 60
gate_rows_ktest_asid_partner_canary() {
    # `canary=asid-partner-absent`: X never hands Y its root. Both give up at half the late-test limit and the test says so; a wait
    # with no limit leaves the run silent until the row's own timeout. x86_64 microvm probes no PCID: the test does not run there.
    local isa
    for isa in rv arm; do
        par "ktest asid partner canary ($isa)" ktest_row "ktest asid partner canary ($isa)" "$isa" "" "asid_rollover_no_stale_translation" \
            "canary=asid-partner-absent" '^not ok [0-9]+ - asid_rollover_no_stale_translation # X or Y waited for the other past half the limit of the test$'
    done
    # `canary=asid-rollover-noflush`: the rollover flush is skipped, so Y reads A's frame through the entry A's ASID left. aarch64
    # only: QEMU riscv64 drops its whole TLB on every `satp` write, so the same canary stays green there and a row would prove nothing.
    par "ktest asid rollover noflush canary (arm)" ktest_row "ktest asid rollover noflush canary (arm)" arm "" "asid_rollover_no_stale_translation" \
        "canary=asid-rollover-noflush" "^not ok [0-9]+ - asid_rollover_no_stale_translation # stale translation: B read A's frame after the ASID rollover$"
} # gate rows

# gate-slot: ktest_row_coreoff 150
gate_rows_ktest_wake_ipi_row() {
    # wake-no-ipi: a wake of an idle hart rings no doorbell, so its task does not
    # run. Judged under -icount (canary=wake-ipi-virtual-time), where the delay is
    # virtual time; the plain sweeps skip the test.
    ktest_wake_ipi_row() { KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" ktest_row "$@"; }
    local isa
    # A class compiled out refuses its calls and a task at a band level is a fair task (`class_cover.rs`): the ktests run on kernels
    # built with SCHED_CLASS_DL=n and with SCHED_CLASS_RT=n.
    ktest_row_dloff() { KCFG_TAG=dloff KCFG_LINE="CONFIG_SCHED_CLASS_DL=n" KCFG_GREP="# CONFIG_SCHED_CLASS_DL is not set" ktest_row_cfgline "$@"; }
    ktest_row_rtoff() { KCFG_TAG=rtoff KCFG_LINE="CONFIG_SCHED_CLASS_RT=n" KCFG_GREP="# CONFIG_SCHED_CLASS_RT is not set" ktest_row_cfgline "$@"; }
    ktest_row_fwoff() { KCFG_TAG=fwoff KCFG_LINE="CONFIG_SCHED_FAIR_WAKE_PREEMPT=n" KCFG_GREP="# CONFIG_SCHED_FAIR_WAKE_PREEMPT is not set" ktest_row_cfgline "$@"; }
    x86_ktest_row_fwoff() { KCFG_TAG=fwoff KCFG_LINE="CONFIG_SCHED_FAIR_WAKE_PREEMPT=n" x86_ktest_row_cfgline "$@"; }
    x86_ktest_row_dloff() { KCFG_TAG=dloff KCFG_LINE="CONFIG_SCHED_CLASS_DL=n" x86_ktest_row_cfgline "$@"; }
    x86_ktest_row_rtoff() { KCFG_TAG=rtoff KCFG_LINE="CONFIG_SCHED_CLASS_RT=n" x86_ktest_row_cfgline "$@"; }
    for isa in rv arm; do
        par "ktest DL class off ($isa)" ktest_row_dloff "ktest DL class off ($isa)" "$isa" "" ""
        par "ktest RT class off ($isa)" ktest_row_rtoff "ktest RT class off ($isa)" "$isa" "" ""
        par "ktest fair wake rule off ($isa)" ktest_row_fwoff "ktest fair wake rule off ($isa)" "$isa" "" "" "" "$KTEST_FWOFF_RE"
    done
} # gate rows

# gate-slot: ktest_cross_hart_wake_icount_isa 10
gate_rows_ktest_cross_hart_wake_icount_isa() {
        par "ktest cross-hart wake, -icount ($isa)" ktest_wake_ipi_row "ktest cross-hart wake, -icount ($isa)" "$isa" "" "" "canary=wake-ipi-virtual-time"
        par "ktest cross-hart wake canary, -icount ($isa)" ktest_wake_ipi_row "ktest cross-hart wake canary, -icount ($isa)" "$isa" "" "a_cross_hart_wake_reaches_an_idle_hart_at_once" "canary=wake-ipi-virtual-time,wake-no-ipi"
} # gate rows

# gate-slot: pi_heap_hold_row 10
gate_rows_pi_heap_hold_row() {
    pi_heap_hold_row() { KTEST_HOLD_FEAT=",pi-heap-no-swap-canary" ktest_hold_row "$1" "$2" "irqoff_wait_graph_user_sized" "" "$KTEST_HOLD_PI_RE"; }
    par "ktest hold bound, pi heap canary, -icount (rv)" pi_heap_hold_row "ktest hold bound, pi heap canary, -icount (rv)" rv
    par "ktest hold bound, pi heap canary, -icount (arm)" pi_heap_hold_row "ktest hold bound, pi heap canary, -icount (arm)" arm
} # gate rows

# gate-slot: pi_heap_hold_row 40
gate_rows_ktest_icount_row() {
    ktest_icount_row() { KTEST_SMP=1 KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" ktest_row "$@"; }
    # A storm of sleepers at staggered instants on one CPU (`irqoff_timer_storm`): one tick wakes
    # SCHED_TIMER_WAKES_PER_IRQ, each placed in O(1) against the fair tree's sums.
    par "ktest timer wake bound canary, -icount (rv)" ktest_icount_row "ktest timer wake bound canary, -icount (rv)" rv ",timer-wake-unbounded-canary" \
        "irqoff_timer_storm"
    par "ktest timer wake bound canary, -icount (arm)" ktest_icount_row "ktest timer wake bound canary, -icount (arm)" arm ",timer-wake-unbounded-canary" \
        "irqoff_timer_storm"
    par "ktest timer rank canary, -icount (rv)" ktest_icount_row "ktest timer rank canary, -icount (rv)" rv ",timer-rank-canary" \
        "irqoff_timer_storm"
    par "ktest timer rank canary, -icount (arm)" ktest_icount_row "ktest timer rank canary, -icount (arm)" arm ",timer-rank-canary" \
        "irqoff_timer_storm"
} # gate rows

# gate-slot: pi_heap_hold_row 60
gate_rows_ktest_chaos_storm_canary_icount_rv() {
    par "ktest chaos storm canary, -icount (rv)" ktest_icount_row "ktest chaos storm canary, -icount (rv)" rv ",chaos-storm-canary" \
        "chaos_timer_wake_late_is_not_a_storm"
    par "ktest chaos storm canary, -icount (arm)" ktest_icount_row "ktest chaos storm canary, -icount (arm)" arm ",chaos-storm-canary" \
        "chaos_timer_wake_late_is_not_a_storm"
} # gate rows

# gate-slot: ktest_rtc_row 10
gate_rows_ktest_rtc_row() {
    ktest_rtc_row() { # ktest_rtc_row <label> <isa: rv|arm> <expected not-ok names> [kernel command line] [ERE]
        local label="$1" isa="$2" defc cfg tag
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/${tag}.config"
        { grep -v '^CONFIG_TASK_RT_CLUSTER_CPUS=' "${REPO_ROOT}/config/defconfigs/${defc}.config"
          echo 'CONFIG_TASK_RT_CLUSTER_CPUS=1'; echo 'CONFIG_RCU_NOCBS_FROM_CLUSTER=y'; } >"$cfg"
        if ! { (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
                && grep -q '^CONFIG_TASK_RT_CLUSTER_CPUS=1$' "$cfg" && grep -q '^CONFIG_RCU_NOCBS_FROM_CLUSTER=y$' "$cfg"; }; then
            printf "  %-26s" "${label}..."; bad
            echo "      $cfg: olddefconfig failed or lost TASK_RT_CLUSTER_CPUS=1 or RCU_NOCBS_FROM_CLUSTER=y"
            return
        fi
        KCONFIG_CONFIG="$cfg" AARCH64_CONFIG="$cfg" KTEST_SMP=4 ktest_row "$label" "$isa" "" "$3" "${4:-}" "${5:-}"
    }
} # gate rows

# gate-slot: ktest_rtc_row 40
gate_rows_ktest_rcu_callbacks_off_the_rt_cpus_canary_rv() {
    par "ktest rcu callbacks off the RT cpus canary (rv)" ktest_rtc_row "ktest rcu callbacks off the RT cpus canary (rv)" rv \
        "$KTEST_RTC_CANARIED" "canary=rcu-nocbs-off" "$KTEST_RTC_CANARY_RE"
    par "ktest rcu callbacks off the RT cpus canary (arm)" ktest_rtc_row "ktest rcu callbacks off the RT cpus canary (arm)" arm \
        "$KTEST_RTC_CANARIED" "canary=rcu-nocbs-off" "$KTEST_RTC_CANARY_RE"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 10
gate_rows_ktest_ipc_timing_icount_rv() {
    par "ktest ipc timing, -icount (rv)" ktest_icount_row "ktest ipc timing, -icount (rv)" rv "" ""
    par "ktest ipc timing, -icount (arm)" ktest_icount_row "ktest ipc timing, -icount (arm)" arm "" ""
    par "ktest ipc timing canary, -icount (rv)" ktest_icount_row "ktest ipc timing canary, -icount (rv)" rv "" \
        "$KTEST_IPC_TIMING_CANARIED" "canary=ipc-chain-canary,ipc-late-canary,ipc-budget-canary"
    par "ktest ipc timing canary, -icount (arm)" ktest_icount_row "ktest ipc timing canary, -icount (arm)" arm "" \
        "$KTEST_IPC_TIMING_CANARIED" "canary=ipc-chain-canary,ipc-late-canary,ipc-budget-canary"
} # gate rows

# gate-slot: ktest_energy_generic_row 20
gate_rows_ktest_energy_on_canary_rv() {
    par "ktest energy on canary (rv)" ktest_energy_generic_row "ktest energy on canary (rv)" rv ",call-wait-always-timed-canary" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_without_a_deadline_takes_the_handoff ipc_typed_call_takes_the_fast_path"
    par "ktest energy on canary (arm)" ktest_energy_generic_row "ktest energy on canary (arm)" arm ",call-wait-always-timed-canary" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_without_a_deadline_takes_the_handoff ipc_typed_call_takes_the_fast_path"
} # gate rows

# gate-slot: asym_y_without_energy_x86 100
gate_rows_asym_late_row() {
    # The refusal of a row not on one class, once the core types are known: the
    # built-in rows take it, a signed volume being the only other way to reach it.
    asym_late_row() {
        local label="$1" log kimg
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        log="$CI_LOG_DIR/asym-late.log"; kimg="$log.kernel"
        x86_kbuild "energy,CONFIG_SCHED_ASYM_CPUS=y" "$kimg" || { bad; echo "      x86_64 did not build"; return; }
        par_ready
        x86_qemu "$kimg" "$log" 60 'REFUSED once the core types are known' -smp 4 -append "canary=x86-hybrid-synth,asym-late-check-rows"
        rm -f "$kimg" "$kimg.features"
        if grep -aq 'Deadline admission REFUSED once the core types are known: CoreClass' "$log"; then
            ok
        else
            bad; echo "      no late refusal; log kept: $log"
        fi
    }
    par "asym late row refusal (x86)" asym_late_row "asym late row refusal (x86)"
} # gate rows

# gate-slot: asym_y_without_energy_x86 140
gate_rows_ktest_17_cpus_canary_x86() {
    # The last CPU keeps only its periodic tick: the slice end and every sleeper's earlier instant are never armed there (the
    # x86 tick arms a sleeper only through the record), so the two hogs of fair_slice_ends_by_timer trade at the tick, and the
    # schedctl probe, woken by a tick, sleeps 2 ms into the next one, later than the 5 ms its class allows (the cell's 100 Hz).
    # The three rcu_* tests also fail here and pass in the row without the canary; no grace-period step needs an armed instant, so
    # they are not required: `# rcu: grace period held by CPU` names the CPU that held the grace period and its progress word.
    par "ktest 17 cpus canary (x86)" x86_ktest_17cpu_row "ktest 17 cpus canary (x86)" "" \
        "+timer_record_on_the_last_cpu fair_slice_ends_by_timer schedctl_moves_a_fair_caller_into_rt schedctl_moves_a_fair_caller_into_dl" "canary=timer-record-16"
    X86_TCG="unverified: the ticks are counted against a clock that the host can hold back" par "ktest tick rate canary (x86)" x86_ktest_row "ktest tick rate canary (x86)" "" "tick_follows_the_rate_that_is_set" "canary=tick-rate-fixed"
} # gate rows

# gate-slot: ktest_leak_note_rv 50
gate_rows_x86_ktest_hold_row() {
    # The SpinLock hold bound in instruction time on x86_64: see `ktest hold bound,
    # -icount (rv)`. The kernel is built from a configuration with
    # LOCKDEP_HOLD_ENFORCE=y and LOCK_MAX_HOLD_US=$KTEST_HOLD_US, into a target
    # directory and image of its own, and boots `-smp 1 -icount shift=0,sleep=off`.
    # `-cpu max,-x2apic` because QEMU 11.0.0 aborts "Bad icount read" on x86 under
    # -icount at `[IRQ] MSI address` when the guest has x2APIC; the kernel then
    # uses the xAPIC.
    x86_ktest_hold_row() { # x86_ktest_hold_row <label> <expected not-ok names> [kernel command line] [ERE]
        local label="$1" tag def X86_KBUILD_OUT X86_KBUILD_ARGS
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        mkdir -p "$CI_LOG_DIR"
        def="$CI_LOG_DIR/x86-ktest-hold.defconfig"
        { cat "config/defconfigs/${GATE_ROBOT_DEFC_X86}.config"
          printf 'CONFIG_LOCKDEP_HOLD_ENFORCE=y\nCONFIG_LOCK_MAX_HOLD_US=%s\n' "$KTEST_HOLD_US"; } >"$def"
        X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-hold.elf
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-hold.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-hold X86_64_IMG=$X86_KBUILD_OUT"
        X86_CPU="max,-x2apic" KTEST_SMP=1 KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" \
            x86_ktest_row "$label" "${KTEST_HOLD_FEAT:-}" "$2" "${3:-}" "" "${4:-}"
    }
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 10
gate_rows_ktest_hold_bound_icount_x86() {
    par "ktest hold bound, -icount (x86)" x86_ktest_hold_row "ktest hold bound, -icount (x86)" "" "" "$KTEST_HOLD_RE"
    par "ktest hold bound canary, -icount (x86)" x86_ktest_hold_row "ktest hold bound canary, -icount (x86)" \
        "lockdep_spinlock_hold_bounded" "canary=lockdep-hold" "$KTEST_HOLD_CANARY_RE"
    x86_pi_heap_hold_row() { KTEST_HOLD_FEAT=",pi-heap-no-swap-canary" x86_ktest_hold_row "$1" "irqoff_wait_graph_user_sized" "" "$KTEST_HOLD_PI_RE"; }
    par "ktest hold bound, pi heap canary, -icount (x86)" x86_pi_heap_hold_row "ktest hold bound, pi heap canary, -icount (x86)"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 30
gate_rows_x86_ktest_icount_row() {
    x86_ktest_icount_row() { X86_CPU="max,-x2apic" KTEST_SMP=1 KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" x86_ktest_row "$@"; }
    par "ktest timer wake bound canary, -icount (x86)" x86_ktest_icount_row "ktest timer wake bound canary, -icount (x86)" ",timer-wake-unbounded-canary" \
        "irqoff_timer_storm"
    par "ktest timer rank canary, -icount (x86)" x86_ktest_icount_row "ktest timer rank canary, -icount (x86)" ",timer-rank-canary" \
        "irqoff_timer_storm"
    par "ktest chaos storm canary, -icount (x86)" x86_ktest_icount_row "ktest chaos storm canary, -icount (x86)" ",chaos-storm-canary" \
        "chaos_timer_wake_late_is_not_a_storm"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 60
gate_rows_ktest_rcu_callbacks_off_the_rt_cpus_canary_x86() {
    par "ktest rcu callbacks off the RT cpus canary (x86)" x86_ktest_rtc_row "ktest rcu callbacks off the RT cpus canary (x86)" \
        "$KTEST_RTC_CANARIED" "canary=rcu-nocbs-off" "$KTEST_RTC_CANARY_RE"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 80
gate_rows_ktest_ipc_timing_icount_x86() {
    # the timing tests at one hart on a deterministic clock: see `ktest ipc timing, -icount (rv)`.
    par "ktest ipc timing, -icount (x86)" x86_ktest_icount_row "ktest ipc timing, -icount (x86)" "" ""
    par "ktest ipc timing canary, -icount (x86)" x86_ktest_icount_row "ktest ipc timing canary, -icount (x86)" "" \
        "$KTEST_IPC_TIMING_CANARIED" "canary=ipc-chain-canary,ipc-late-canary,ipc-budget-canary"
} # gate rows

# gate-slot: x86_user_shell_row 30
gate_rows_x86_64_ina219_idle_wake_up_canary() {
    par "x86_64 INA219 idle wake-up canary" x86_drvplace_row "x86_64 INA219 idle wake-up canary" "ring3-drv-smoke" ina-idle
    par "ktest DL class off (x86)" x86_ktest_row_dloff "ktest DL class off (x86)" "" ""
    par "ktest RT class off (x86)" x86_ktest_row_rtoff "ktest RT class off (x86)" "" ""
    par "ktest fair wake rule off (x86)" x86_ktest_row_fwoff "ktest fair wake rule off (x86)" "" "" "" "" "$KTEST_FWOFF_RE"
} # gate rows

# gate-slot: toposign_row 20
gate_rows_topology_swapped_sched_tom_refused() {
    par_row toposign_bind_row "topology: swapped SCHED.TOM refused"     rv  sched  ""                        PASS
    par_row toposign_bind_row "topology: SCHED hash skipped (canary)"   rv  sched  ",topo-sched-hash-canary" FAIL
} # gate rows

# gate-slot: toposign_row 40
gate_rows_aarch64_topology_swapped_sched_tom() {
    par_row toposign_bind_row "aarch64 topology: swapped SCHED.TOM"     arm sched  ""                        PASS
    par_row toposign_bind_row "aarch64 topology: SCHED hash (canary)"   arm sched  ",topo-sched-hash-canary" FAIL
} # gate rows

# gate-slot: estop_release_authority_scenario 10
gate_rows_estop_release_authority_scenario() {
    estop_release_authority_scenario() {
        estop_release_authority_run "safety: e-stop release requires operator authority" \
            "qemu,actuation-smoke" estop-authority
    }
    par -s "safety: e-stop release requires operator authority" estop_release_authority_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 50
gate_rows_drivers_ina219_idle_wake_up_canary() {
    par_row drvplace_row "drivers: INA219 idle wake-up canary" rv "qemu,ring3-drv-smoke" ina-idle
} # gate rows

# gate-slot: tickless_idle_wakeups_row 10
gate_rows_tickless_idle_wakeups_row() {
    # ── idle is truly tickless ───────────────
    #
    # `timebase::set_next_tick_smart` clamped every timer to `now + 1/sched_hz`,
    # so an idle hart woke at sched_hz forever while the scheduler's comments
    # said "tickless". Now `do_schedule()` arms the timer for the NEAREST real
    # deadline when the hart goes idle (hart 0 keeps a 100 ms keepalive for the
    # watchdog feed and the vDSO page; other harts wake by IPI).
    #
    # Measured, wall-clock, riscv64 -smp 1 bench-minimal, 30 s windows, host
    # QEMU census 0: BEFORE 81.9/80.8/81.2 wakeups/s; AFTER 43.5/45.4/41.8.
    # The dominant sleeper in both is the live shell's 20 ms UART poll, so this
    # is a conservative halving, not a zero-sleeper idle. THRESHOLD 70/s sat
    # between the two bands so a regression to the periodic clamp failed here
    # rather than sliding through on host-load noise.
    #
    # 9/9/9 wakeups/s on c1afd98 and 9/9/9 after the one-shot
    # change (the empty-queue re-arm fix is what took it from 74
    # to 9). THRESHOLD 20/s: twice the measured band. Canary, by hand: idle
    # harts armed with the busy cap (`set_next_tick_tickless` ignoring
    # `hart_idle`) read 73/s here and 68/s on the aarch64 row — FAIL on both.
    #
    # The number is read back, not inferred: `watchdog::TICK_COUNT` (one
    # increment per timer-ISR entry on every hart) via the ELF's symbol table
    # and a live GDB-stub attach (`-s`, never `-S`: the CPU is not halted, the
    # read is a snapshot of a running system). Wall-clock, so NOT `-icount`.
    # The 9.3-9.6/s floor measured on 9dc76dd9 was hart 0's
    # fixed 100 ms idle keepalive. Round 50 ties it to an armed
    # watchdog; the verdict and the measured bands are `idle_wakes_verdict`'s.
    tickless_idle_wakeups_row() { # [wdt]: the simulated-watchdog build
        local mode="${1:-}" feats="qemu,bench-minimal"
        local label="riscv64: idle wakeups/s (tickless)"
        if [ "$mode" = wdt ]; then
            feats="qemu,use-robot,bench-minimal,wdt-sim"; label="riscv64: idle keepalive (simulated WDT)"
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if ! command -v riscv64-elf-gdb >/dev/null 2>&1; then
            bad; echo "      riscv64-elf-gdb not installed — the row cannot read TICK_COUNT back"; return
        fi
        kbuild "$feats" || return
        local addr
        # Leading zeros stripped: nm prints 16 hex digits (000000008067d338),
        # gdb echoes the address back as 0x8067d338: — the grep in
        # read_ticks() below keys on gdb's spelling. With the zeros kept
        # both reads came back empty (hand run).
        addr=$(nm "$KERNEL" 2>/dev/null | grep "watchdog10TICK_COUNT" | sed -n '1{s/ .*//p;}' | sed 's/^0*//')
        if [ -z "$addr" ]; then
            bad; echo "      watchdog::TICK_COUNT symbol not found in $KERNEL"; return
        fi
        local log="$CI_LOG_DIR/tickless-idle${mode:+-$mode}.log"
        rm -f "$log"
        "$QEMU_RV" --no-zkr -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 1 -m 128M -s >"$log" 2>&1 </dev/null &
        local qpid=$!
        sleep 10
        if ! kill -0 "$qpid" 2>/dev/null; then
            bad; echo "      qemu exited during boot — log kept: $log"; return
        fi
        read_ticks() {
            riscv64-elf-gdb -q -batch -ex "target remote localhost:1234" \
                -ex "x/1xg 0x${addr}" -ex "detach" 2>/dev/null \
                | grep "0x${addr}:" | grep -o "0x[0-9a-f]*$"
        }
        local t0_hex t1_hex
        t0_hex=$(read_ticks)
        if [ -z "$t0_hex" ]; then
            kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
            bad; echo "      first GDB read of TICK_COUNT (0x$addr) came back empty — log kept: $log"; return
        fi
        sleep 30
        if ! kill -0 "$qpid" 2>/dev/null; then
            bad; echo "      qemu exited mid-window — log kept: $log"; return
        fi
        t1_hex=$(read_ticks)
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        if [ -z "$t1_hex" ]; then
            bad; echo "      second GDB read of TICK_COUNT (0x$addr) came back empty — log kept: $log"; return
        fi
        local delta rate
        delta=$(( t1_hex - t0_hex ))
        rate=$(( delta / 30 ))
        if [ "$delta" -lt 0 ]; then
            bad; echo "      TICK_COUNT went backwards ($t0_hex -> $t1_hex) — log kept: $log"; return
        fi
        idle_wakes_verdict "$mode" "$delta" "$log"
    }
    par -s "riscv64: idle wakeups/s (tickless)" tickless_idle_wakeups_row   # gdb on 1234, wall clock
    par -s "riscv64: idle keepalive (simulated WDT)" tickless_idle_wakeups_row wdt   # gdb on 1234
} # gate rows

# gate-slot: rvv_vector_path_runs 10
gate_rows_rvv_vector_path_runs() {
    # ── RVV: the build that was compiled and never run ─────────────────
    #
    # `rvv` was in the build matrix and in NO scenario, and it was not a
    # cosmetic difference: `--features rvv` used to forward
    # `azos_sched/rvv`, which took a **different wake path** -- `saved =
    # true` unconditionally, `clear_saving_on_no_switch` a no-op, and the
    # `context_saving` spin-gate compiled out entirely (12 divergent `cfg`
    # sites in the scheduler). A build that compiles is not a build that works,
    # and this one had never executed a single instruction.
    #
    # CLOSED. `context_switch_rvv.S` now clears `context_saving`
    # with the same `fence rw, w` + `sb` release tail as the scalar switch, so
    # all twelve `cfg` sites are deleted and `azos_sched/rvv` no longer
    # exists. An rvv build takes the identical scheduler path.
    #
    # **This paragraph used to claim the gap could not reach a board** --
    # "`--features k1` does NOT enable `azos_sched/rvv`, tested with a
    # temporary `compile_error!`". That was true when written and became FALSE
    # when `k1` was changed to compose `rvv` (`k1 = ["rvv", ...]`) instead of
    # hand-copying four of its five members. Cargo features are transitive, so
    # `k1` -> `rvv` -> `azos_sched/rvv`: the one board with real vector
    # hardware was selecting the undefended scheduler, for as long as this
    # comment said it was not. A negative claim about a feature's reach has to
    # be re-derived from the composition, never grepped for its name.
    #
    # Needs a V-capable CPU: QEMU's default `rv64` has the vector extension
    # off, so the kernel would take an illegal-instruction trap on its first
    # vector op. `-cpu rv64,v=true` is therefore part of the scenario, not an
    # optimisation.
    par "rvv: vector path runs" kq "qemu,CONFIG_RV_V_PROBE=y" "rvv: vector path runs" "Phase 11 complete" 120 \
        -smp 4 -cpu rv64,v=true,vlen=256,elen=64

    # ── rvv: vector state isolated across tasks ─────────────────
    # The switch keys each task's vector area by Task.stack_idx and tags it
    # with Task.tid; the area is sized by vlenb. The probe
    # (`rvv-isolation-probe`): two kernel tasks pinned to hart 0. Task 0 holds
    # its v0-v31 pattern across a thousand yields; task 1 first finds the
    # registers zero with no area of its own, then holds its own pattern.
    # Each probe task starts with VS Off (the switch keeps every task's own
    # VS/FS, Off outside a region) and holds one fp::VectorAccess across its
    # yields. The row fails with `[FATAL]` (illegal instruction) if a vector
    # instruction runs outside the guard, and with ISOLATION FAILED if the
    # switch does not save and restore a region's Dirty registers or leaves
    # them for a task with nothing to restore.
    QEMU_FAIL_RE="$QEMU_FAIL_RE|RVV\] ISOLATION FAILED" \
        par "rvv: vector state isolated" kq "qemu,CONFIG_RV_V_PROBE=y,rvv-isolation-probe" "rvv: vector state isolated" "RVV] ISOLATION OK" 60 \
            -smp 4 -cpu rv64,v=true,vlen=256,elen=64
} # gate rows

# gate-slot: tickless_idle_wakeups_row_aarch64 10
gate_rows_tickless_idle_wakeups_row_aarch64() {
    # ── aarch64: idle wakeups/s (tickless), ONESHOT ─────────────────
    #
    # The aarch64 half of `tickless_idle_wakeups_row` (riscv64 block): the same
    # bench-minimal boot, the same 30 s wall-clock window, the same counter
    # (`watchdog::TICK_COUNT`, which the aarch64 timer handler bumps through
    # `watchdog::tick()`), read the same way over the QEMU GDB stub — with
    # lldb's `gdb-remote`, because there is no aarch64 gdb on the host. Port
    # 1236, not the riscv64 row's 1234.
    #
    # Measured (three 30 s windows each): 9/9/9 wakeups/s on c1afd98
    # and 9/9/9 after the one-shot change — hart 0's 100 ms idle keepalive
    # plus the boot's own sleepers, the riscv64 band. THRESHOLD 20/s, as
    # there; the same canary (idle armed with the busy cap) read 68/s: FAIL.
    # Same verdict as the riscv64 row (`idle_wakes_verdict`).
    # No aarch64 Linux image on the host: the Linux figure there is riscv64's.
    tickless_idle_wakeups_row_aarch64() { # [wdt]: the simulated-watchdog build
        local mode="${1:-}" feats="qemu,bench-minimal"
        local label="aarch64: idle wakeups/s (tickless)"
        local tcg=()
        if [ "$mode" = wdt ]; then
            feats="qemu,use-robot,bench-minimal,wdt-sim"; label="aarch64: idle keepalive (simulated WDT)"
            # HVF stops the vtimer tick in idle wfi (cause under investigation).
            tcg=(--tcg)
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if ! command -v lldb >/dev/null 2>&1; then
            bad; echo "      lldb not installed — the row cannot read TICK_COUNT back"; return
        fi
        if ! a64_kbuild "$feats"; then
            bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
        fi
        local addr
        addr=$(nm "$A64_KERNEL" 2>/dev/null | grep "watchdog10TICK_COUNT" | sed -n '1{s/ .*//p;}' | sed 's/^0*//')
        if [ -z "$addr" ]; then
            bad; echo "      watchdog::TICK_COUNT symbol not found in $A64_KERNEL"; return
        fi
        local log="$CI_LOG_DIR/tickless-idle-aarch64${mode:+-$mode}.log" kimg="$CI_LOG_DIR/tickless-idle-aarch64.img"
        rm -f "$log"; cp "$A64_IMG" "$kimg"
        "$QEMU_A64" ${tcg[@]+"${tcg[@]}"} -M virt,gic-version=3 -cpu max,pauth=on -smp 1 -m 128M \
            -nographic -kernel "$kimg" -gdb tcp::1236 >"$log" 2>&1 </dev/null &
        local qpid=$!
        sleep 10
        if ! kill -0 "$qpid" 2>/dev/null; then
            bad; echo "      qemu exited during boot — log kept: $log"; rm -f "$kimg"; return
        fi
        read_ticks_a64() {
            lldb --batch -o "gdb-remote localhost:1236" \
                -o "memory read -s8 -fx -c1 0x${addr}" -o "process detach" 2>/dev/null \
                | grep -i "^0x0*${addr}:" | grep -o "0x[0-9a-f]*$"
        }
        local t0_hex t1_hex
        t0_hex=$(read_ticks_a64)
        if [ -z "$t0_hex" ]; then
            kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null; rm -f "$kimg"
            bad; echo "      first lldb read of TICK_COUNT (0x$addr) came back empty — log kept: $log"; return
        fi
        sleep 30
        if ! kill -0 "$qpid" 2>/dev/null; then
            rm -f "$kimg"
            bad; echo "      qemu exited mid-window — log kept: $log"; return
        fi
        t1_hex=$(read_ticks_a64)
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null; rm -f "$kimg"
        if [ -z "$t1_hex" ]; then
            bad; echo "      second lldb read of TICK_COUNT (0x$addr) came back empty — log kept: $log"; return
        fi
        local delta rate
        delta=$(( t1_hex - t0_hex ))
        rate=$(( delta / 30 ))
        if [ "$delta" -lt 0 ]; then
            bad; echo "      TICK_COUNT went backwards ($t0_hex -> $t1_hex) — log kept: $log"; return
        fi
        idle_wakes_verdict "$mode" "$delta" "$log"
    }
    par -s "aarch64: idle wakeups/s (tickless)" tickless_idle_wakeups_row_aarch64   # gdb on 1236, wall clock
    par -s "aarch64: idle keepalive (simulated WDT)" tickless_idle_wakeups_row_aarch64 wdt   # gdb on 1236
} # gate rows

# gate-slot: a64clk_tick_row 10
gate_rows_a64clk_tick_row() {
    a64clk_tick_row() {
        local label="aarch64: tick on the virtual timer"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if ! a64_kbuild "qemu"; then
            bad; echo "      the aarch64 kernel (--features qemu) did not build"; return
        fi
        local log="$CI_LOG_DIR/a64clk-tick.log"
        a64clk_boot "$log" "" "[TRAP] FP/SIMD survives interrupt" 30 "$CI_LOG_DIR/a64clk-tick.img"
        if ! grep -aqF "PPI 27 + SGI 0 enabled" "$log" \
            || ! grep -aqE "^\[TIMER\] ticks: 5 in [0-9]+ ms" <(tr -d '\r' <"$log") \
            || ! grep -aqF "[TRAP] FP/SIMD survives interrupt: PASS" "$log" \
            || grep -aqE "TIMER\] FAILED|AARCH64-TRAP\] unhandled" "$log"; then
            bad; echo "      no tick on PPI 27:"
            grep -aE "GIC\] dist|TIMER\]|TRAP\]" "$log" | tr -d '\r' | sed 's|^|        |'
            echo "      log kept: $log"; return
        fi
        ok
    }
    par "aarch64: tick on the virtual timer" a64clk_tick_row
    a64clk_ppi_canary_row() {
        local label="aarch64: PPI 30 canary (no tick)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        # Compile-error bucket: its own FAIL, not a pass of the canary.
        if ! a64_kbuild "qemu,a64clk-ppi-canary"; then
            bad; echo "      the aarch64 kernel (--features qemu,a64clk-ppi-canary) did not build"; return
        fi
        local log="$CI_LOG_DIR/a64clk-ppi-canary.log"
        a64clk_boot "$log" "" "[TIMER] FAILED: only 0 of" 12 "$CI_LOG_DIR/a64clk-ppi-canary.img"
        if ! grep -aqF "PPI 30 + SGI 0 enabled" "$log" \
            || ! grep -aqF "[TRAP] svc #0 self-test: PASS" "$log" \
            || grep -aqE "AARCH64-TRAP\] unhandled|panic|\[FATAL\]" "$log" \
            || sed '/\[TIMER\] FAILED: only 0 of 5 ticks arrived/q' "$log" | grep -a "FAILED" \
                | qgrep -vqF "[TIMER] FAILED: only 0 of 5 ticks arrived"; then
            bad; echo "      the canary kernel did not park silently at the tick check (a build, boot or trap problem, not a verdict):"
            tr -d '\r' <"$log" | sed -n '$p' | sed 's|^|        |'
            echo "      log kept: $log"; return
        fi
        if grep -aqF "[TIMER] ticks:" "$log"; then
            bad; echo "      PPI 30 enabled while CNTV is programmed, and the ticks still arrived"
            echo "      log kept: $log"; return
        fi
        ok
    }
    par "aarch64: PPI 30 canary (no tick)" a64clk_ppi_canary_row
} # gate rows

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

# gate-slot: portwait_row 10
gate_rows_portwait_row() {
    #
    # Canary (`portwait-timer-canary`): a timer bind answers 0 and arms
    # nothing. The row must then read `FAIL  P/the timer source fired`
    # (printed only by the failure path), after the 5 s outer deadline of the
    # timer wait, while the io_ring verdict, which follows that wait, stays
    # `ok` (the phase ran past it). Measured when this landed: the
    # timer 1.0 ms late, the timeout 0.9 ms late on riscv64, 1.1 / 1.9 ms on
    # aarch64; the canary's timer wait answered 0 after 5.00 s on both
    # (main ac10a4be: 1.95 / 1.29 ms and 1.29 / 1.10 ms, the
    # canary 5.002 s and 5.003 s). Compile-error bucket: a build failure is
    # its own FAIL.
    portwait_row() { # portwait_row <label> <isa: rv|arm> <features> <expect: PASS|CANARY>
        local label="$1" isa="$2" feats="$3" expect="$4" P_VERDICTS=7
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
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        fi
        local pid=$! i=0
        # ipctest's own budget is 20 s of guest time per child verdict; the
        # ceiling sits above it so the test decides, not this loop.
        while [ "$i" -lt 200 ]; do
            grep -aqE 'IPCTEST\] [0-9]+ check\(s\) run' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        local oks fails
        oks="$(grep -ac '^\[IPCTEST\]   ok   P/' "$clean")"
        fails="$(grep -a '^\[IPCTEST\]  FAIL  P/' "$clean")"
        if [ "$expect" = PASS ]; then
            if [ "$oks" = "$P_VERDICTS" ] && [ -z "$fails" ]; then
                ok; grep -a '^\[IPCTEST\] P: \(timer\|timeout\|periodic\)' "$clean" | sed 's/^\[IPCTEST\] /      /'
                rm -f "$log" "$clean"
            else
                bad; echo "      phase P: ${oks} of ${P_VERDICTS} verdicts ok"
                printf '%s\n' "$fails" | sed '/^$/d; s/^/      /'
                grep -a '^\[IPCTEST\] P: ' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return
        fi
        # CANARY: the timer verdict fails, and the phase ran past the timer
        # wait (the io_ring verdict, judged after it, is ok).
        if ! grep -aq '^\[IPCTEST\]   ok   P/an io_ring completion is an event' "$clean"; then
            bad; echo "      the canary run did not reach phase P's io_ring wait — log kept: $log"; return
        fi
        if grep -aq '^\[IPCTEST\]  FAIL  P/the timer source fired' "$clean"; then
            ok; grep -a '^\[IPCTEST\] P: timer wait' "$clean" | sed 's/^\[IPCTEST\] /      /'
            rm -f "$log" "$clean"
        else
            bad; echo "      an unarmed timer did not fail the timer verdict:"
            grep -a '^\[IPCTEST\] P: timer wait\|P/the timer' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"
        fi
    }
    par_row portwait_row "portwait: riscv64 ring-3 wait" rv "qemu" PASS
    par_row portwait_row "portwait: riscv64 timer canary" rv "qemu,portwait-timer-canary" CANARY
    par_row portwait_row "portwait: aarch64 ring-3 wait" arm "qemu" PASS
    par_row portwait_row "portwait: aarch64 timer canary" arm "qemu,portwait-timer-canary" CANARY
} # gate rows

# gate-slot: usb_mount_row 20
gate_rows_usb_pkg_row() {
    # A package on the stick reaches the installer: the package tool opens it
    # beneath its read-only root and hands it to PKGD.ELF, whose answer comes
    # back (these bytes are no package: refused). Without the stick the tool
    # cannot open it, which the row forbids.
    usb_pkg_row() { # usb_pkg_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-pkg-$2" stick
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        python3 -c "import random; random.seed(0x55534250); open('$dir/files/ACME.PKG', 'wb').write(random.randbytes(4096))"
        if ! usb_stick_image "$stick" "$dir/files/ACME.PKG"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_QEMU_EXTRA="$(usb_stick_args "$stick")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|cannot open the package file|volume not mounted" \
            ushell_row "$1" "$2" "$3" PASS \
            "#wait \[pkgd\] AzOS package installer
#wait \[USB\] volume (mounted|not mounted)
azpkg admit /usb/ACME.PKG" 200 \
            "[USB] volume mounted at /usb" "refused: "
        rm -rf "$dir"
    }
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 30
gate_rows_usb_a_package_on_the_stick_reaches_the_installer_ush_isa() {
        par_row usb_pkg_row "usb: a package on the stick reaches the installer ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume"
} # gate rows

# gate-slot: linux_fork_child_mprotect_is_private_ush_isa 20
gate_rows_trace_tracectl_reads_live_smp_4_ush_isa() {
        # The kernel tracer read live from ring 3. Per-CPU
        # lock-free SPSC rings in one Cap<Trace>-gated region
        # (crates/core/rings/src/region/trace.rs, crates/core/trace); TRACECTL.ELF
        # maps it (the tracer's ops), sets the class mask and drains
        # every CPU's ring. At -smp 4 with two CPU-bound jobs running, it must
        # read 20000 records with 0 drops and 0 lost, and the scheduler and
        # interrupt classes must both be present (their zero counts, as
        # tracectl's summary prints them, are the forbidden lines: a fixed
        # marker cannot say "non-zero"); then a short
        # decoded stream. Under `-icount` (virtual time, every vCPU in lock
        # step): without it a host that stalls the reader's vCPU for ~0.4 s
        # lets the other CPUs fill their 1024-record rings (seen once on
        # aarch64 under a loaded host, 3155 drops), a verdict about the host,
        # not the tracer. Canary `trace-producer-canary` (the producer never
        # advances its index): a reader sees one record per ring and the
        # 20000 never arrive, so the row's FAIL build passes. Negative row:
        # TRACECTL.ELF without its Cap<Trace> (`trace-cap-canary`) is refused
        # by the capability, recorded, and maps nothing: `info` and `stream`
        # ask LOG_TRACE_INFO (READ, op 0x8003), `start` LOG_TRACE_SET_MASK
        # (WRITE, op 0x8407), each answered `CapStale` (-18) by the table, not
        # `Invalid` by the call's shape (what tracectl's old null handle got,
        # with nothing recorded). Without the canary feature tracectl reads
        # the tracer and the forbidden `tracectl: cpus=` lines appear.
        USH_SMP=4 USH_QEMU_EXTRA='-icount shift=0,sleep=off' USH_FORBID="$RECOVERY_PROMPT_RE|ms, drops=[1-9]|drops=[0-9]+ lost=[1-9]|classes sched=0 | irq=0 syscall=|REFUSED|Killing user task" par_row ushell_row "trace: tracectl reads live, -smp 4 ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "spin &
spin &
tracectl stream -n 20000 -t 60000 -q
tracectl stream -n 40 -c sched,irq" 240 \
            "[TRACE] tracer on: 4 CPUs" "tracectl: read 20000 records from 4 cpus" "drops=0 lost=0" \
            "tracectl: classes sched=" " sched_switch prev=" " irq_entry irq=" "tracectl: read 40 records from 4 cpus"
} # gate rows

# gate-slot: prof_pmu_overflow_samples_ush_isa 20
gate_rows_prof_no_overflow_interrupt_tick_only_ush_isa() {
        USH_KERNEL="$ush_pk" USH_SMP=4 USH_QEMU_EXTRA="$ush_pmu_off" USH_FORBID="$RECOVERY_PROMPT_RE|sample=none|origins: tick=[0-9]+ pmu=0 |REFUSED" \
            par_row ushell_row "prof: no overflow interrupt, tick only ($ush_isa)" "$ush_isa" qemu FAIL \
            "spin &
spin &
tracectl profile -t 4000" 240 \
            "tracectl: profile origins: tick="
} # gate rows

# gate-slot: soak_row 10
gate_rows_soak_row() {
    soak_row() { # soak_row <label> <rv|arm|x86> [ktest canary command line] [shell canary features]
        local label="$1" isa="$2" kcan="${3:-}" scan="${4:-}" iters="${SOAK_ITERS:-1}" i r m rounds fails="" ks kt
        local n=0 rdk=0 rds=0 feats="qemu${scan:+,$scan}" disk
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/-$//')"
        local img="$CI_LOG_DIR/$slug.img" load0
        rm -f "$img"; ks="$CI_LOG_DIR/$slug-sh-kernel"; kt="$CI_LOG_DIR/$slug-ktest-kernel"
        [ -n "$kcan$scan" ] && iters=1
        rounds=$((5 * iters)); [ -n "$kcan$scan" ] && rounds=1
        # The kernels are built before the load, and once: the halves alternate.
        case "$isa" in
            rv)  disk="$AZOS_OUT/build/disk.img"
                 kbuild "$feats" && cp "$KERNEL" "$ks" && kbuild "$KTEST_FEATS" && cp "$KERNEL" "$kt" ;;
            arm) disk="$AZOS_OUT/build/disk-aarch64.img"
                 a64_kbuild "$feats" && cp "$A64_IMG" "$ks" && cp "$A64_KERNEL" "$ks.elf" \
                     && a64_kbuild "$KTEST_FEATS" && cp "$A64_IMG" "$kt" && cp "$A64_KERNEL" "$kt.elf" ;;
            x86) disk="$AZOS_OUT/build/disk-x86_64.img"; feats="$scan"; ks=""; kt="" ;;
        esac
        [ $? = 0 ] && fresh_disk "$disk" || { bad; echo "      the kernels did not build"; rm -f "$ks" "$kt"; return; }
        par_ready
        load0="$(uptime | sed 's/.*load/load/')"
        # Bound on the spinners: every boot's limit, a kept row's kill leaves none for longer.
        soak_load $(( iters * 900 + 300 + rounds * 60 ))
        ktest_half() {
            local l="$slug boot $1"
            if [ "$isa" = x86 ]; then STALL_WATCH='^# ktest: [0-9]+ tests' soak_half x86_ktest_row "$l" "" "" "$kcan" "$disk"
            else STALL_WATCH='^# ktest: [0-9]+ tests' KTEST_KERNEL="$kt" soak_half ktest_row "$l" "$isa" "" "" "$kcan" "" "$disk"; fi
        }
        for ((i = 1; i <= iters; i++)); do
            ktest_half "$i"; r=$?; n=$((n + 1))
            if [ "$r" != 0 ]; then rdk=$((rdk + 1)); fails="$fails$SOAK_OUT"$'\n'; fi
            STALL_WATCH='\[POWER\] shutdown by' USH_KERNEL="$ks" USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" \
                soak_half ushell_row "$slug power-off $i" "$isa" "$feats" PASS \
                "#wait \[OTA\] Boot marked good
!echo soak-boot >> /fat/BOOTS.LOG
!power shutdown
#wait \[POWER\] shutdown by" 300 "[POWER] sync by tid" "[ORDERLY] filesystems: " "[POWER] shutdown by tid"
            r=$?; n=$((n + 1))
            if [ "$r" != 0 ]; then rds=$((rds + 1)); fails="$fails$SOAK_OUT"$'\n'; fi
        done
        local -a want=("$rounds $rounds $((2 * rounds))" "$iters $iters $((10 * iters))")
        for ((i = 1; i <= rounds; i++)); do want+=("argv[1]=soak-$i" "after-spin-$i forced operator"); done
        STALL_WATCH="after-spin-$rounds forced operator" USH_KERNEL="$ks" USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" \
            soak_half ushell_row "$slug session" "$isa" "$feats" PASS "$(soak_session "$rounds")" \
            $((120 + rounds * 60)) "${want[@]}"
        r=$?; n=$((n + 1))
        if [ "$r" != 0 ]; then rds=$((rds + 1)); fails="$fails$SOAK_OUT"$'\n'; fi
        soak_load_stop
        rm -f "$ks" "$kt" "$ks.elf" "$kt.elf"
        local load1; load1="$(uptime | sed 's/.*load/load/')"
        if [ -n "$kcan$scan" ]; then
            if [ "$rdk" != 0 ] && [ "$rds" != 0 ]; then
                ok; echo "      canary failed as it must on both halves"; printf '%s' "$fails" | grep -aE 'not ok [0-9]+ - |missing:|forbidden|stalled:' | sed -n 1,6p | cut -c1-300
                rm -f "$CI_LOG_DIR/ktest-$slug-"*.log "$CI_LOG_DIR/ush-$slug-"*.log
            else
                bad; echo "      the canary did not turn both halves red (ktest $rdk, shell $rds): the row does not discriminate"
            fi
            rm -f "$img"; return
        fi
        if [ -z "$fails" ]; then
            ok; echo "      $n boots, $rounds session rounds: no failure ($load0; $load1)"; rm -f "$img"
        else
            bad; echo "      $((rdk + rds)) of $n boots failed ($rdk ktest, $rds shell; $load0; $load1)"
            printf '%s' "$fails" | sed 's/^/    /'
            echo "      volume kept: $img"
        fi
    }
    par_row -s soak_row "soak canary (rv)" rv canary=preempt-isr-leak power-cap-canary
    par_row -s soak_row "soak canary (arm)" arm canary=preempt-isr-leak power-cap-canary
} # gate rows

# gate-slot: secdef_development_banner 10
gate_rows_secdef_development_banner() {
    # ── Secure defaults ─────────────────────────────────────────────
    #
    # A development image says so at every boot (DEV_RELAXED_ACCESS).
    par_row qemu_run "secdef: development banner" "SECURITY] DEVELOPMENT ACCESS" 60 -smp 4
} # gate rows

# gate-slot: energy_en_name_model_refuse_util 20
gate_rows_energy_en_name_gov_idle_e3_e4() {
        # The balanced fake model opts in to the
        # DeadlineFloor governor and the TEO-like idle governor. Canaries: the
        # deadline floor ignores reservations (gov); the idle choice ignores
        # the RT slack (idle); the kernel's RT-slack input reads "none" (idle).
        par_row energy_row "energy: $en_name gov/idle (E3/E4)" "$en_isa" "qemu,energy-gov-smoke" PASS
} # gate rows

# gate-slot: energy_en_name_model_refuse_util 40
gate_rows_energy_en_name_i3_canary() {
        par_row energy_row "energy: $en_name I3 canary" "$en_isa" "qemu,energy-i3-canary" idle
        par_row energy_row "energy: $en_name rt-slack canary" "$en_isa" "qemu,energy-slack-canary" idle
} # gate rows

# gate-slot: thermal_th_name_throttle_degrade_recover 20
gate_rows_thermal_th_name_tick_canary() {
        par_row thermal_row "thermal: $th_name tick canary" "$th_isa" "qemu,thermal-tick-canary" throttle
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 50
gate_rows_ktest_resv_balance_rv() {
    # ENERGY off and IRQ_THREADED on: every hart holds the irq thread's reservation, and the density word the balancer reads
    # exists without the energy build. `canary=resv-out-of-balance`: an admission keeps its hart out of balancing.
    ktest_row_resv() {
        local isa="$2" defc cfg
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-resv-${isa}.config"
        { grep -v -E '^(# )?CONFIG_(ENERGY|IRQ_THREADED)[= ]' "${REPO_ROOT}/config/defconfigs/${defc}.config"; echo "# CONFIG_ENERGY is not set"; echo "CONFIG_IRQ_THREADED=y"; } >"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q "^CONFIG_IRQ_THREADED=y" "$cfg" && ! grep -q "^CONFIG_ENERGY=y" "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with ENERGY off and IRQ_THREADED on ($cfg)"; return; }
        if [ "$isa" = rv ]; then KCONFIG_CONFIG="$cfg" ktest_row "$@"; else AARCH64_CONFIG="$cfg" ktest_row "$@"; fi
    }
    par "ktest resv balance (rv)" ktest_row_resv "ktest resv balance (rv)" rv "" "" "" '^ok [0-9]+ - reservation_keeps_hart_in_balance$'
    par "ktest resv balance canary (rv)" ktest_row_resv "ktest resv balance canary (rv)" rv "" "reservation_keeps_hart_in_balance" "canary=resv-out-of-balance"
    par "ktest resv balance (arm)" ktest_row_resv "ktest resv balance (arm)" arm "" "" "" '^ok [0-9]+ - reservation_keeps_hart_in_balance$'
    par "ktest resv balance canary (arm)" ktest_row_resv "ktest resv balance canary (arm)" arm "" "reservation_keeps_hart_in_balance" "canary=resv-out-of-balance"
} # gate rows

# gate-slot: ktest_x86 50
gate_rows_ktest_resv_balance_canary_x86() {
    # The reservation is the test's own.
    par "ktest resv balance canary (x86)" x86_ktest_row "ktest resv balance canary (x86)" "" "reservation_keeps_hart_in_balance" "canary=resv-out-of-balance"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 60
gate_rows_ktest_fair_wake_rv() {
    # `canary=fair-wake-preempt`: a fair wake never asks the waking CPU to reschedule.
    par "ktest fair wake (rv)" ktest_row "ktest fair wake (rv)" rv "" "" "" '^ok [0-9]+ - fair_wake_takes_the_cpu$'
    par "ktest fair wake canary (rv)" ktest_row "ktest fair wake canary (rv)" rv "" "fair_wake_takes_the_cpu" "canary=fair-wake-preempt"
    par "ktest fair wake (arm)" ktest_row "ktest fair wake (arm)" arm "" "" "" '^ok [0-9]+ - fair_wake_takes_the_cpu$'
    par "ktest fair wake canary (arm)" ktest_row "ktest fair wake canary (arm)" arm "" "fair_wake_takes_the_cpu" "canary=fair-wake-preempt"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 66
gate_rows_ktest_domain_runnable_rv() {
    # `canary=runnable-lost-leave`: a task that stops competing stays in its Domain's count.
    par "ktest domain runnable (rv)" ktest_row "ktest domain runnable (rv)" rv "" "" "" '^ok [0-9]+ - domain_runnable_follows_the_pool$'
    par "ktest domain runnable canary (rv)" ktest_row "ktest domain runnable canary (rv)" rv "" "domain_runnable_follows_the_pool" "canary=runnable-lost-leave"
    par "ktest domain runnable (arm)" ktest_row "ktest domain runnable (arm)" arm "" "" "" '^ok [0-9]+ - domain_runnable_follows_the_pool$'
    par "ktest domain runnable canary (arm)" ktest_row "ktest domain runnable canary (arm)" arm "" "domain_runnable_follows_the_pool" "canary=runnable-lost-leave"
} # gate rows

# gate-slot: ktest_x86 66
gate_rows_ktest_domain_runnable_x86() {
    par "ktest domain runnable (x86)" x86_ktest_row "ktest domain runnable (x86)" "" "" "" "" '^ok [0-9]+ - domain_runnable_follows_the_pool$'
    par "ktest domain runnable canary (x86)" x86_ktest_row "ktest domain runnable canary (x86)" "" "domain_runnable_follows_the_pool" "canary=runnable-lost-leave"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 65
gate_rows_ktest_cpu_pressure_rv() {
    # CPU pressure (Kconfig SCHED_PSI) is a default of a desktop and a server alone: these rows build it into the gate's cell.
    ktest_row_psi() { KCFG_TAG=psi KCFG_LINE="CONFIG_SCHED_PSI=y" KCFG_GREP="CONFIG_SCHED_PSI=y" ktest_row_cfgline "$@"; }
    # `canary=psi-lost-unready`: a task off a ready queue stays in its Domain's ready count.
    par "ktest cpu pressure (rv)" ktest_row_psi "ktest cpu pressure (rv)" rv "" "" "" '^ok [0-9]+ - cpu_pressure_counts_a_stall_once$'
    par "ktest cpu pressure canary (rv)" ktest_row_psi "ktest cpu pressure canary (rv)" rv "" "cpu_pressure_counts_a_stall_once" "canary=psi-lost-unready"
    par "ktest cpu pressure (arm)" ktest_row_psi "ktest cpu pressure (arm)" arm "" "" "" '^ok [0-9]+ - cpu_pressure_counts_a_stall_once$'
    par "ktest cpu pressure canary (arm)" ktest_row_psi "ktest cpu pressure canary (arm)" arm "" "cpu_pressure_counts_a_stall_once" "canary=psi-lost-unready"
} # gate rows

# gate-slot: ktest_x86 65
gate_rows_ktest_cpu_pressure_x86() {
    x86_ktest_row_psi() { KCFG_TAG=psi KCFG_LINE="CONFIG_SCHED_PSI=y" x86_ktest_row_cfgline "$@"; }
    par "ktest cpu pressure (x86)" x86_ktest_row_psi "ktest cpu pressure (x86)" "" "" "" "" '^ok [0-9]+ - cpu_pressure_counts_a_stall_once$'
    par "ktest cpu pressure canary (x86)" x86_ktest_row_psi "ktest cpu pressure canary (x86)" "" "cpu_pressure_counts_a_stall_once" "canary=psi-lost-unready"
} # gate rows

# gate-slot: ktest_x86 60
gate_rows_ktest_fair_wake_x86() {
    par "ktest fair wake (x86)" x86_ktest_row "ktest fair wake (x86)" "" "" "" "" '^ok [0-9]+ - fair_wake_takes_the_cpu$'
    par "ktest fair wake canary (x86)" x86_ktest_row "ktest fair wake canary (x86)" "" "fair_wake_takes_the_cpu" "canary=fair-wake-preempt"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 70
gate_rows_ktest_async_lend_rv() {
    # The lend holds at the port's ceiling, outside the band, and ends with its source or its bound. One canary takes out each rule.
    local isa c
    for isa in rv arm; do
        par "ktest async lend ($isa)" ktest_row "ktest async lend ($isa)" "$isa" "" "" "" '^ok [0-9]+ - async_lend_holds_its_rules$'
        for c in async-lend-unbounded async-lend-above-ceiling async-lend-into-rt-band; do
            par "ktest async lend canary $c ($isa)" ktest_row "ktest async lend canary $c ($isa)" "$isa" "" "async_lend_holds_its_rules" "canary=$c"
        done
    done
} # gate rows

# gate-slot: ktest_x86 70
gate_rows_ktest_async_lend_x86() {
    local c
    par "ktest async lend (x86)" x86_ktest_row "ktest async lend (x86)" "" "" "" "" '^ok [0-9]+ - async_lend_holds_its_rules$'
    for c in async-lend-unbounded async-lend-above-ceiling async-lend-into-rt-band; do
        par "ktest async lend canary $c (x86)" x86_ktest_row "ktest async lend canary $c (x86)" "" "async_lend_holds_its_rules" "canary=$c"
    done
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_slice_timer_rv() {
    # `canary=slice-timer-off`: no dispatch arms the end of a fair slice, so two hogs trade at the tick, and nothing covers a wake: each one
    # sends the interrupt.
    par "ktest slice timer (rv)" ktest_row "ktest slice timer (rv)" rv "" "" "" '^ok [0-9]+ - fair_slice_ends_by_timer$'
    par "ktest slice timer canary (rv)" ktest_row "ktest slice timer canary (rv)" rv "" "covered_wake_sends_no_ipi fair_slice_ends_by_timer" "canary=slice-timer-off" '^not ok [0-9]+ - fair_slice_ends_by_timer # the hogs traded no faster than the tick$'
    par "ktest slice timer (arm)" ktest_row "ktest slice timer (arm)" arm "" "" "" '^ok [0-9]+ - fair_slice_ends_by_timer$'
    par "ktest slice timer canary (arm)" ktest_row "ktest slice timer canary (arm)" arm "" "covered_wake_sends_no_ipi fair_slice_ends_by_timer" "canary=slice-timer-off" '^not ok [0-9]+ - fair_slice_ends_by_timer # the hogs traded no faster than the tick$'
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_slice_timer_x86() {
    par "ktest slice timer (x86)" x86_ktest_row "ktest slice timer (x86)" "" "" "" "" '^ok [0-9]+ - fair_slice_ends_by_timer$'
    par "ktest slice timer canary (x86)" x86_ktest_row "ktest slice timer canary (x86)" "" "covered_wake_sends_no_ipi fair_slice_ends_by_timer" "canary=slice-timer-off" "" '^not ok [0-9]+ - fair_slice_ends_by_timer # the hogs traded no faster than the tick$'
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_doorbell_rv() {
    # `canary=doorbell-every-wake`: every wake on another CPU sends the interrupt, so none is skipped.
    par "ktest doorbell (rv)" ktest_row "ktest doorbell (rv)" rv "" "" "" '^ok [0-9]+ - covered_wake_sends_no_ipi$'
    par "ktest doorbell canary (rv)" ktest_row "ktest doorbell canary (rv)" rv "" "covered_wake_sends_no_ipi" "canary=doorbell-every-wake"
    par "ktest doorbell (arm)" ktest_row "ktest doorbell (arm)" arm "" "" "" '^ok [0-9]+ - covered_wake_sends_no_ipi$'
    par "ktest doorbell canary (arm)" ktest_row "ktest doorbell canary (arm)" arm "" "covered_wake_sends_no_ipi" "canary=doorbell-every-wake"
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_doorbell_x86() {
    par "ktest doorbell (x86)" x86_ktest_row "ktest doorbell (x86)" "" "" "" "" '^ok [0-9]+ - covered_wake_sends_no_ipi$'
    par "ktest doorbell canary (x86)" x86_ktest_row "ktest doorbell canary (x86)" "" "covered_wake_sends_no_ipi" "canary=doorbell-every-wake"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_idle_word_rv() {
    # `canary=idle-word-ignored`: a waker never uses the word an idle CPU watches, so it sends the interrupt.
    par "ktest idle word (rv)" ktest_row "ktest idle word (rv)" rv "" "" "" '^ok [0-9]+ - polling_idle_wakes_without_ipi$'
    par "ktest idle word canary (rv)" ktest_row "ktest idle word canary (rv)" rv "" "polling_idle_wakes_without_ipi" "canary=idle-word-ignored"
    par "ktest idle word (arm)" ktest_row "ktest idle word (arm)" arm "" "" "" '^ok [0-9]+ - polling_idle_wakes_without_ipi$'
    par "ktest idle word canary (arm)" ktest_row "ktest idle word canary (arm)" arm "" "polling_idle_wakes_without_ipi" "canary=idle-word-ignored"
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_idle_word_x86() {
    par "ktest idle word (x86)" x86_ktest_row "ktest idle word (x86)" "" "" "" "" '^ok [0-9]+ - polling_idle_wakes_without_ipi$'
    par "ktest idle word canary (x86)" x86_ktest_row "ktest idle word canary (x86)" "" "polling_idle_wakes_without_ipi" "canary=idle-word-ignored"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_wake_place_rv() {
    # `canary=wake-place-by-residents`: a fair wake goes where the fewest tasks live, asleep or not, so it leaves its idle CPU.
    par "ktest wake place (rv)" ktest_row "ktest wake place (rv)" rv "" "" "" '^ok [0-9]+ - idle_previous_cpu_keeps_the_task$'
    par "ktest wake place canary (rv)" ktest_row "ktest wake place canary (rv)" rv "" "idle_previous_cpu_keeps_the_task" "canary=wake-place-by-residents" '^not ok [0-9]+ - idle_previous_cpu_keeps_the_task # a task left the idle CPU it ran on$'
    par "ktest wake place (arm)" ktest_row "ktest wake place (arm)" arm "" "" "" '^ok [0-9]+ - idle_previous_cpu_keeps_the_task$'
    par "ktest wake place canary (arm)" ktest_row "ktest wake place canary (arm)" arm "" "idle_previous_cpu_keeps_the_task" "canary=wake-place-by-residents" '^not ok [0-9]+ - idle_previous_cpu_keeps_the_task # a task left the idle CPU it ran on$'
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_wake_place_x86() {
    par "ktest wake place (x86)" x86_ktest_row "ktest wake place (x86)" "" "" "" "" '^ok [0-9]+ - idle_previous_cpu_keeps_the_task$'
    par "ktest wake place canary (x86)" x86_ktest_row "ktest wake place canary (x86)" "" "idle_previous_cpu_keeps_the_task" "canary=wake-place-by-residents" "" '^not ok [0-9]+ - idle_previous_cpu_keeps_the_task # a task left the idle CPU it ran on$'
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_qos_slice_rv() {
    # `canary=qos-hint-weighs`: a latency hint also quadruples the weight, so the task takes more than its share.
    par "ktest qos slice (rv)" ktest_row "ktest qos slice (rv)" rv "" "" "" '^ok [0-9]+ - latency_hint_keeps_the_share$'
    par "ktest qos slice canary (rv)" ktest_row "ktest qos slice canary (rv)" rv "" "latency_hint_keeps_the_share" "canary=qos-hint-weighs"
    par "ktest qos slice (arm)" ktest_row "ktest qos slice (arm)" arm "" "" "" '^ok [0-9]+ - latency_hint_keeps_the_share$'
    par "ktest qos slice canary (arm)" ktest_row "ktest qos slice canary (arm)" arm "" "latency_hint_keeps_the_share" "canary=qos-hint-weighs"
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_qos_slice_x86() {
    par "ktest qos slice (x86)" x86_ktest_row "ktest qos slice (x86)" "" "" "" "" '^ok [0-9]+ - latency_hint_keeps_the_share$'
    par "ktest qos slice canary (x86)" x86_ktest_row "ktest qos slice canary (x86)" "" "latency_hint_keeps_the_share" "canary=qos-hint-weighs"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_domain_share_rv() {
    # `canary=domain-share-flat`: declared shares are ignored, so the Domain with more tasks gets more CPU; no task is in its share,
    # whose ceiling is then never charged, so capped_domain_keeps_to_its_ceiling falls too, and the fair hog beside a reservation
    # runs past its Domain's ceiling.
    par "ktest domain share (rv)" ktest_row "ktest domain share (rv)" rv "" "" "" '^ok [0-9]+ - domains_share_a_cpu_evenly$'
    par "ktest domain share canary (rv)" ktest_row "ktest domain share canary (rv)" rv "" "capped_domain_keeps_to_its_ceiling domains_share_a_cpu_evenly a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-share-flat"
    par "ktest domain share (arm)" ktest_row "ktest domain share (arm)" arm "" "" "" '^ok [0-9]+ - domains_share_a_cpu_evenly$'
    par "ktest domain share canary (arm)" ktest_row "ktest domain share canary (arm)" arm "" "capped_domain_keeps_to_its_ceiling domains_share_a_cpu_evenly a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-share-flat"
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_domain_share_x86() {
    par "ktest domain share (x86)" x86_ktest_row "ktest domain share (x86)" "" "" "" "" '^ok [0-9]+ - domains_share_a_cpu_evenly$'
    par "ktest domain share canary (x86)" x86_ktest_row "ktest domain share canary (x86)" "" "capped_domain_keeps_to_its_ceiling domains_share_a_cpu_evenly a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-share-flat"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 80
gate_rows_ktest_domain_cap_rv() {
    # `canary=domain-cap-off`: a Domain past its ceiling runs on, the fair hog beside a reservation too.
    # `canary=domain-cap-holds-owner`: no boost moves a held-back task out of its Domain's group, so a lock owner and a polling server
    # held back before their waiter came stay held back until the budget returns: held_back_server_wakes_its_caller falls with
    # held_back_owner_runs_for_its_waiter. `canary=kmutex-late-wake`: it runs, and is held back again after its unlock
    # ended the boost and before the wake. `canary=domain-cap-bills-reservation`: a reservation's run is billed to its Domain's ceiling,
    # and the fair hog of the Domain beside it is held back for good.
    par "ktest domain cap (rv)" ktest_row "ktest domain cap (rv)" rv "" "" "" '^ok [0-9]+ - capped_domain_keeps_to_its_ceiling$
^ok [0-9]+ - held_back_owner_runs_for_its_waiter$
^ok [0-9]+ - a_reservation_does_not_spend_its_domains_ceiling$'
    par "ktest domain cap canary off (rv)" ktest_row "ktest domain cap canary off (rv)" rv "" "capped_domain_keeps_to_its_ceiling a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-off"
    par "ktest domain cap canary reservation (rv)" ktest_row "ktest domain cap canary reservation (rv)" rv "" "a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-bills-reservation"
    par "ktest domain cap canary owner (rv)" ktest_row "ktest domain cap canary owner (rv)" rv "" "held_back_owner_runs_for_its_waiter held_back_server_wakes_its_caller" "canary=domain-cap-holds-owner"
    par "ktest domain cap canary late wake (rv)" ktest_row "ktest domain cap canary late wake (rv)" rv "" "held_back_owner_runs_for_its_waiter" "canary=kmutex-late-wake"
    par "ktest domain cap reply (rv)" ktest_row "ktest domain cap reply (rv)" rv "" "" "" '^ok [0-9]+ - held_back_server_wakes_its_caller$'
    par "ktest domain cap canary reply (rv)" ktest_row "ktest domain cap canary reply (rv)" rv ",ipc-reply-late-wake-canary" "held_back_server_wakes_its_caller" ""
    par "ktest domain cap (arm)" ktest_row "ktest domain cap (arm)" arm "" "" "" '^ok [0-9]+ - capped_domain_keeps_to_its_ceiling$
^ok [0-9]+ - held_back_owner_runs_for_its_waiter$
^ok [0-9]+ - a_reservation_does_not_spend_its_domains_ceiling$'
    par "ktest domain cap canary off (arm)" ktest_row "ktest domain cap canary off (arm)" arm "" "capped_domain_keeps_to_its_ceiling a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-off"
    par "ktest domain cap canary reservation (arm)" ktest_row "ktest domain cap canary reservation (arm)" arm "" "a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-bills-reservation"
    par "ktest domain cap canary owner (arm)" ktest_row "ktest domain cap canary owner (arm)" arm "" "held_back_owner_runs_for_its_waiter held_back_server_wakes_its_caller" "canary=domain-cap-holds-owner"
    par "ktest domain cap canary late wake (arm)" ktest_row "ktest domain cap canary late wake (arm)" arm "" "held_back_owner_runs_for_its_waiter" "canary=kmutex-late-wake"
    par "ktest domain cap reply (arm)" ktest_row "ktest domain cap reply (arm)" arm "" "" "" '^ok [0-9]+ - held_back_server_wakes_its_caller$'
    par "ktest domain cap canary reply (arm)" ktest_row "ktest domain cap canary reply (arm)" arm ",ipc-reply-late-wake-canary" "held_back_server_wakes_its_caller" ""
} # gate rows

# gate-slot: ktest_x86 80
gate_rows_ktest_domain_cap_x86() {
    par "ktest domain cap (x86)" x86_ktest_row "ktest domain cap (x86)" "" "" "" "" '^ok [0-9]+ - capped_domain_keeps_to_its_ceiling$
^ok [0-9]+ - held_back_owner_runs_for_its_waiter$
^ok [0-9]+ - a_reservation_does_not_spend_its_domains_ceiling$'
    par "ktest domain cap canary off (x86)" x86_ktest_row "ktest domain cap canary off (x86)" "" "capped_domain_keeps_to_its_ceiling a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-off"
    par "ktest domain cap canary reservation (x86)" x86_ktest_row "ktest domain cap canary reservation (x86)" "" "a_reservation_does_not_spend_its_domains_ceiling" "canary=domain-cap-bills-reservation"
    par "ktest domain cap canary owner (x86)" x86_ktest_row "ktest domain cap canary owner (x86)" "" "held_back_owner_runs_for_its_waiter held_back_server_wakes_its_caller" "canary=domain-cap-holds-owner"
    par "ktest domain cap canary late wake (x86)" x86_ktest_row "ktest domain cap canary late wake (x86)" "" "held_back_owner_runs_for_its_waiter" "canary=kmutex-late-wake"
    par "ktest domain cap reply (x86)" x86_ktest_row "ktest domain cap reply (x86)" "" "" "" "" '^ok [0-9]+ - held_back_server_wakes_its_caller$'
    par "ktest domain cap canary reply (x86)" x86_ktest_row "ktest domain cap canary reply (x86)" ",ipc-reply-late-wake-canary" "held_back_server_wakes_its_caller" ""
} # gate rows

# gate-slot: asym_y_asym_isa 50
gate_rows_asym_eas_asym_isa() {
    # The energy model of the asymmetric DTB's two clusters, on the energy build. QEMU's CPUs do not differ in speed or power:
    # the row proves the placement logic on the installed model, not the energy it saves. The built-in topology's mode is
    # `performance`, so wake-up placement does not consult the model here; the test asks `eas_place` itself.
    eas_row() { ASYM_EXTRA=",CONFIG_ENERGY=y" asym_row "$@"; }
    par "asym eas ($asym_isa)" eas_row "asym eas ($asym_isa)" "$asym_isa" y "" "" '^\[ENERGY\] dtb: 6 cpu node\(s\), 2 OPP table\(s\)
^\[ENERGY\] mode=.* model=dtb
^ok [0-9]+ - asym_eas_light_task_on_little$
^ok [0-9]+ - asym_eas_overutilised_falls_back$'
    par "asym eas canary ($asym_isa)" eas_row "asym eas canary ($asym_isa)" "$asym_isa" y "asym_eas_light_task_on_little asym_eas_overutilised_falls_back" "eas-place-ignores-model"
} # gate rows

# gate-slot: aslr_places_row 10
gate_rows_aslr_places_row() {
# Native image placement (Kconfig USER_ASLR, crates/core/sched/src/aslr_draw.rs): abitest starts abichild six times for
# each of the image (`aslr-where`: the page of a static, and whether it is below 4 MiB, the link address area), the stack
# (a local), the mmap area (the vDSO task page) and the vDSO, and prints `[ABITEST] aslr: places seen=<distinct images>
# near=<at the link address> spawns=<reaped> stack=<distinct> mmap=<distinct> vdso=<distinct>`. Measured in the guest,
# judged here: one boot knows which of three outcomes is right.
#   ok       the draws move all four: more than one place each, six reaped.
#   noseed   `aslr-no-seed-smoke` (the generator never seeds): one place each, all six images at the link address.
#   canary   `aslr-fixed-seed-canary` (image, stack and mmap draw the same word every time): one place each, no image at
#            the link address.
#   vdso     `vdso-fixed-canary` (every vDSO draw takes the fixed slot): the image moves, one vDSO base.
# A child of the vDSO probe counts only once it read a moving time from its own vDSO.
aslr_places_row() { # <label> <features> <ok|noseed|canary|vdso>
    local label="$1" feats="$2" want="$3"
    printf "  %-26s" "${label}..."
    local log kcopy dcopy
    log="$ROW_DIR/boot.log"; kcopy="$ROW_DIR/kernel"; dcopy="$ROW_DIR/disk.img"
    if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
    cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
        -drive file="$dcopy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 -device virtio-rng-device >"$log" 2>&1 &
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled|AUTORUN\] REFUSED' last='aslr: places seen=.* vdso=[0-9]'
    while [ "$i" -lt 240 ]; do
        grep -aqE "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted or refused abitest:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line got
    line="$(grep -a "\[ABITEST\] aslr: places seen=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then bad; echo "      abitest never reached its aslr check"; echo "      log kept: $log"; return; fi
    # "<seen> <near> <spawns> <stack> <mmap> <vdso>"
    got="$(printf '%s' "$line" | sed 's/.*places//; s/[a-z]*=//g; s/^ *//; s/ *$//')"
    case "$want:$got" in
    "noseed:1 6 6 1 1 1" | "canary:1 0 6 1 1 "[1-6] | "ok:"[2-6]" "[0-6]" 6 "[2-6]" "[2-6]" "[2-6] | "vdso:"[2-6]" "[0-6]" 6 "[2-6]" "[2-6]" 1") ok; rm -f "${log:?}"; return ;;
    esac
    bad; echo "      not the outcome of '$want': $line"; echo "      log kept: $log"
}
par_row aslr_places_row "aarch64 aslr: image moves per spawn"       qemu                        ok
par_row aslr_places_row "aarch64 aslr: no seed stays at the link"   qemu,aslr-no-seed-smoke     noseed
par_row aslr_places_row "aarch64 aslr: fixed seed canary"           qemu,aslr-fixed-seed-canary canary
par_row aslr_places_row "aarch64 aslr: fixed vDSO canary"           qemu,vdso-fixed-canary      vdso
} # gate rows

# gate-slot: host_cfg_row 45
gate_rows_rv_refused_stop_stale_canary() {
host_job mutant_row "rv: refused stop keeps a stale entry canary" rv-refused-stop-stale
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 59
gate_rows_ktest_rt_lend_rv() {
    # A less urgent real-time task spins while a declared caller waits on a ring-3 server that sleeps inside the call, and on one that
    # never stops. `canary=rt-lend-off`: no lend. `canary=rt-lend-unpaid`: a lend is charged to nobody.
    par "ktest rt lend (rv)" ktest_row "ktest rt lend (rv)" rv "" "" "" '^ok [0-9]+ - declared_caller_pays_for_its_server$'
    par "ktest rt lend off canary (rv)" ktest_row "ktest rt lend off canary (rv)" rv "" "declared_caller_pays_for_its_server" "canary=rt-lend-off"
    par "ktest rt lend unpaid canary (rv)" ktest_row "ktest rt lend unpaid canary (rv)" rv "" "declared_caller_pays_for_its_server" "canary=rt-lend-unpaid"
    # Its call ends at the deadline, or it is told to stop, while the server still runs. `canary=rt-lend-caller-queues`: it waits its turn.
    par "ktest rt lend caller wakes (rv)" ktest_row "ktest rt lend caller wakes (rv)" rv "" "" "" '^ok [0-9]+ - declared_caller_takes_the_cpu_from_its_server$'
    par "ktest rt lend caller wakes canary (rv)" ktest_row "ktest rt lend caller wakes canary (rv)" rv "" "declared_caller_takes_the_cpu_from_its_server" "canary=rt-lend-caller-queues"
    par "ktest rt lend caller wakes (arm)" ktest_row "ktest rt lend caller wakes (arm)" arm "" "" "" '^ok [0-9]+ - declared_caller_takes_the_cpu_from_its_server$'
    par "ktest rt lend caller wakes canary (arm)" ktest_row "ktest rt lend caller wakes canary (arm)" arm "" "declared_caller_takes_the_cpu_from_its_server" "canary=rt-lend-caller-queues"
    par "ktest rt lend (arm)" ktest_row "ktest rt lend (arm)" arm "" "" "" '^ok [0-9]+ - declared_caller_pays_for_its_server$'
    par "ktest rt lend off canary (arm)" ktest_row "ktest rt lend off canary (arm)" arm "" "declared_caller_pays_for_its_server" "canary=rt-lend-off"
    par "ktest rt lend unpaid canary (arm)" ktest_row "ktest rt lend unpaid canary (arm)" arm "" "declared_caller_pays_for_its_server" "canary=rt-lend-unpaid"
} # gate rows

# gate-slot: ktest_x86 59
gate_rows_ktest_rt_lend_x86() {
    par "ktest rt lend (x86)" x86_ktest_row "ktest rt lend (x86)" "" "" "" "" '^ok [0-9]+ - declared_caller_pays_for_its_server$'
    par "ktest rt lend off canary (x86)" x86_ktest_row "ktest rt lend off canary (x86)" "" "declared_caller_pays_for_its_server" "canary=rt-lend-off"
    par "ktest rt lend unpaid canary (x86)" x86_ktest_row "ktest rt lend unpaid canary (x86)" "" "declared_caller_pays_for_its_server" "canary=rt-lend-unpaid"
    par "ktest rt lend caller wakes (x86)" x86_ktest_row "ktest rt lend caller wakes (x86)" "" "" "" "" '^ok [0-9]+ - declared_caller_takes_the_cpu_from_its_server$'
    par "ktest rt lend caller wakes canary (x86)" x86_ktest_row "ktest rt lend caller wakes canary (x86)" "" "declared_caller_takes_the_cpu_from_its_server" "canary=rt-lend-caller-queues"
} # gate rows
