# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: entropy_boot_row 10
gate_rows_entropy_boot_row() {
entropy_boot_row() { # <label> <isa> <firmware|missing|jitter|mix|closed|open>
    local isa="$2" mode="$3" wait_ms=50 posture=HARDENED dt=OFF jitter=OFF closed=y
    local base="$CI_LOG_DIR/entropy-$2-$3" stop='Starting scheduler on boot CPU'
    local ENTSEED_RV_KERNEL="$base.kernel" ENTSEED_A64_IMG="$base.kernel" dtb=""
    local sel="net,CONFIG_ENTROPY_CPU_SOURCE_OFF=y,CONFIG_ENTROPY_SEED_SOURCE_OFF=y"
    case "$mode" in
        firmware|missing) dt=CREDIT; dtb="$base.dtb" ;;
        jitter|mix)
            # Exercise the assessed policy in the gate cell only.
            sel="$sel,CONFIG_ENTROPY_JITTER_ASSESSED=y"
            if [ "$mode" = jitter ]; then jitter=CREDIT; else jitter=MIX; fi ;;
        closed) posture=GENERAL ;;
        open) posture=GENERAL; closed=n ;;
    esac
    [ "$isa" = x86_64 ] || sel="$sel,CONFIG_ENTROPY_DT_SEED_$dt=y"
    sel="$sel,CONFIG_ENTROPY_UNSEEDED_FAIL_CLOSED=$closed"
    sel="$sel,CONFIG_ENTROPY_JITTER_SOURCE_$jitter=y,CONFIG_SECURITY_$posture=y,CONFIG_ENTROPY_UNSEEDED_WAIT_MS=$wait_ms"
    printf "  %-26s" "${1}..."
    mkdir -p "$CI_LOG_DIR"
    case "$isa" in
        riscv64) kbuild "qemu,$sel" && cp "$KERNEL" "$base.kernel" ;;
        aarch64) a64_kbuild "qemu,$sel" && cp "$A64_IMG" "$base.kernel" ;;
        x86_64) x86_kbuild "pci,$sel" "$base.kernel" ;;
    esac || { bad; echo "      could not prepare $isa $mode kernel"; return; }
    par_ready
    if [ -n "$dtb" ] && ! entropy_firmware_dtb "$isa" "$dtb" "$mode"; then
        bad; echo "      could not prepare $dtb"; return
    fi
    if [ "$isa" = x86_64 ]; then
        X86_MACHINE=q35 x86_qemu "$base.kernel" "$base.log" 120 "$stop|KERNEL PANIC|\[X86-TRAP\]" \
            -smp 2 -netdev user,id=n0 -device virtio-net-pci,netdev=n0,disable-legacy=on || return
    else
        entseed_boot "$isa" - "$base.log" no "$stop" 240 net "$dtb"
    fi
    rm -f "$base.kernel" "$base.kernel.features" "$base.dtb"
    local why
    if why="$(entropy_boot_verdict "$base.log" "$mode" "$wait_ms")"; then
        ok; rm -f "$base.log"
    else
        bad; echo "      $why: $base.log"
    fi
}
} # gate rows

# gate-slot: bti_pads_lint 10
gate_rows_bti_pads_lint() {
# BTI landing-pad lint (tools/lint/bti_pads_lint.py): every aarch64 assembly
# indirect-branch target carries a pad (Kconfig A64_BTI_ENFORCE); with its canaries.
if ci_row_begin "bti pads lint"; then
printf "  %-26s" "bti pads lint..."
if bti_out="$(python3 "${REPO_ROOT}/tools/lint/bti_pads_lint.py" --self-test 2>&1)" \
   && bti_out="$(python3 "${REPO_ROOT}/tools/lint/bti_pads_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$bti_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: aarch64_boots_image
gate_rows_aarch64_boots_image() {
# aarch64 boots the Image, never the ELF: QEMU `virt` hands the
# device tree, and with it the command line (`init=`, `canary=`), only to an
# arm64 `Image` (`kernel.img`, in x0). Booted as an ELF the kernel gets x0 = 0
# and no DTB (kernel/src/entry/aarch64/asm/boot.S says why), so a row that
# boots the ELF silently loses its boot arguments. This flags a
# `-kernel` within six lines after an aarch64 QEMU command that names the ELF
# (`$A64_KERNEL`, `$kelf`, `$elf`, `$(AARCH64_ELF)`, `.../release/kernel`).
# The row also runs the check on a planted line, which must be flagged.
a64_elf_boot_hits() { # <file>...: one line per aarch64 QEMU boot handed the ELF
    local q="qemu-system-""aarch64"
    awk -v q="$q" '
        index($0, q) || index($0, "QEMU_A64") { n = 6 }
        /qemu-system-riscv64|"\$QEMU_RV"/ { n = 0 }
        n > 0 {
            if ($0 ~ /-kernel[[:space:]]+"?\$\{?(A64_KERNEL|kelf|elf)\}?"?([[:space:]]|$)/ \
                || $0 ~ /-kernel[[:space:]]+\$\(AARCH64_ELF\)/ \
                || $0 ~ /-kernel[[:space:]]+"?[^[:space:]]*\/release\/kernel"?([[:space:]]|$)/)
                print FILENAME ":" FNR ": " $0
            n--
        }' "$@"
}
printf "  %-26s" "aarch64 boots the Image..."
a64_lint_tmp="$(mktemp)"
builtin printf '%s -M virt -nographic \\\n    -kernel "$%s" >log 2>&1 &\n' "qemu-system-""aarch64" A64_KERNEL >"$a64_lint_tmp"
a64_lint_planted="$(a64_elf_boot_hits "$a64_lint_tmp")"; rm -f "$a64_lint_tmp"
a64_lint_out="$(cd "$REPO_ROOT" && a64_elf_boot_hits tools/gate/ci_check.sh tools/gate/rows/*.sh Makefile mk/*.mk tools/bench/vsbench_aarch64.sh)"
if [ -z "$a64_lint_planted" ]; then
    bad; echo "      the check missed a planted ELF boot: it checks nothing"
elif [ -n "$a64_lint_out" ]; then
    bad; echo "      aarch64 QEMU boots handed the ELF (no DTB, no command line); boot kernel.img:"
    printf '%s\n' "$a64_lint_out" | sed -n 1,10p | sed 's/^/        /'
else
    ok
fi
} # gate rows

# gate-slot: aarch64_kernel_fp_free 10
gate_rows_aarch64_kernel_fp_free() {
# ── The aarch64 kernel names no FP/SIMD register outside the lazy-FP code ────
# The trap path no longer saves the interrupted task's V0-V31/FPSR/FPCR (user
# FP state is saved lazily, on context switch — kernel/src/entry/aarch64/
# fp_lazy.rs), so ANY kernel code that touches a V register corrupts whatever
# user task it interrupted. The soft-float target keeps rustc from emitting
# such code; this row proves the linked ELF, inline asm and `.S` included:
# every instruction naming an FP/SIMD register or FPCR/FPSR must sit in one of
# the symbols the script allows by name. Canaries: the gate-186 hard-float
# kernel fails it (144 functions); so does dropping one allowed name.
if ci_row_begin "aarch64 kernel FP-free"; then
printf "  %-26s" "aarch64 kernel FP-free..."
if [ ! -f "$A64_KERNEL" ]; then
    bad; echo "      not built: $A64_KERNEL"
elif fpfree_out="$(bash tools/lint/aarch64_fp_free_check.sh "$A64_KERNEL" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$fpfree_out" | head -12 | sed 's|^|      |'
fi
fi; ci_row_end
} # gate rows

# gate-slot: aarch64_kernel_row 10
gate_rows_aarch64_kernel_row() {
aarch64_kernel_row() { # aarch64_kernel_row <label> <machine-extra> <expected entry EL> <smp> [cpu] [extra marker] [gic version, 3]
    local label="$1" mach="$2" el="$3" smp="${4:-2}" cpu="${5:-max,pauth=on}" extra="${6:-}" gic="${7:-3}"
    # The interrupt-controller lines of the boot: the GICv3's own, or what a
    # GICv2 boot prints in their place (`irqchip_probe`/`irqchip_init`/
    # `irq_routing_init` in kernel/src/entry/aarch64/boot_hooks.rs).
    local gicm=("[GIC] MMIO mapped: GICD=0x8000000 GICR=0x80a0000")
    local gicd="${gicm[0]#*GICD=}"
    gicm+=("[GIC] device tree names a GICv3: GICD=${gicd%% *}")
    if [ "$gic" = 2 ]; then
        gicm=("[GIC] device tree names a GICv2: GICD=0x8000000 (+0x10000) GICC=0x8010000 (+0x10000)" \
              "[GIC] GICv2 MMIO mapped: GICD=0x8000000 GICC=0x8010000, GICD_PIDR2 architecture revision 2" \
              "[GIC] GICv2 distributor + CPU interface initialized, PPI 27 + SGI 0 enabled" \
              "[ITS] none: a GICv2 has no ITS")
    fi
    printf "  %-26s" "${label}..."
    a64_kernel_check || return
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if [ ! -f "$A64_IMG" ]; then bad; echo "      not built: $A64_IMG"; return; fi
    # Boots the `.img` (Image format), NOT the ELF — this is the row that
    # actually exercises task 1's whole point: x0 carries a real FDT only
    # for a recognised Image load.
    par_ready
    "$QEMU_A64" -M "virt,gic-version=$gic$mach" -cpu "$cpu" -smp "$smp" \
        -nographic -kernel "$A64_IMG" >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 40 ]; do
        # Two verdicts close the boot, in either order: the migration
        # probe's (`aarch64_migrate_probe_task` in
        # kernel/src/smokes/aarch64_sched.rs) and task A/B's (`phase3_task_done`,
        # its pass line or its `[SCHED] FAILED:`). On `-cpu max` the probe
        # usually prints first, so waiting on it alone killed the boot before
        # the A/B lines below were written (measured: 3 of 3 runs).
        grep -aq "smp-migrate-probe ran on" "$log" 2>/dev/null \
            && grep -aqE "x20 survived every context switch|\[SCHED\] FAILED:" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception during boot:"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # Any of mm's/SMP's own "FAILED:" lines (W^X, NX, heap range,
    # no-free-pages, a hart that never came online, a hart that never
    # ticked, TPIDR_EL1 not matching its own hart id, an SGI never
    # received) fails this row too — same free-failure-half trick riscv64's
    # QEMU scenarios already lean on (`QEMU_FAIL_RE`), applied here by hand
    # since this row greps its own log rather than going through that path.
    if grep -aq "FAILED:" "$log" 2>/dev/null; then
        bad; echo "      the boot log reported a failure:"
        grep -a "FAILED:" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local missing=""
    for m in "AzOS Rust kernel booted! (aarch64)" "[BOOT] Hart ID:    0" \
             "[BOOT] Entered at: EL$el" \
             "[MM] SCTLR_EL1.M before first spinlock: ON" \
             "[BOOT] FDT at x0: magic=0xd00dfeed" \
             "[BOOT] FP/SIMD at EL1: 1.5*1.5+0.25 = 2.5" \
             "[MM] PMM:" "[MM] W^X ok:" "[MM] NX outside the image:" \
             "[MM] Null pointer guard active (page 0 unmapped)" \
             "[MM] Stack guard pages active" \
             "[MM] Null guard readback: page 0 unmapped" \
             "[MM] Heap test: Vec = [1, 2, 3, 4, 5, 6]" \
             "[MM] Boot stack:" \
             "[TRAP] svc #0 self-test: PASS" \
             "[TRAP] FP/SIMD survives interrupt: PASS" \
             "[AARCH64-IRQSTACK] hart 0 handles interrupts on its own stack" \
             "[AARCH64-TTBR1] kernel runs in the upper half:" \
             "[AARCH64-TTBR1-POST] after a user task's own TTBR0_EL1" \
             "${gicm[@]}" \
             "[SMP] PSCI conduit:" \
             "[SMP] CPU map (logical=hardware): boot CPU 0=0" \
             "[SCHED] Created $smp idle tasks (one per hart)" \
             "[SCHED] task A and task B created" \
             "[SCHED] Created smp-migrate-probe task" \
             "[SMP] UART lock enabled" \
             "[SMP] Starting $((smp - 1)) secondary hart(s) via PSCI CPU_ON" \
             "[SGI] sent by hart 0, received by hart 1: count=" \
             "[SCHED] Starting scheduler on boot CPU" \
             "interleaved" \
             "preemptions observed:" \
             "x20 survived every context switch" \
             "smp-migrate-probe ran on" ${extra:+"$extra"}; do
        grep -aqF "$m" "$log" 2>/dev/null || missing="$missing\n        $m"
    done
    # The GICR frame count itself (item 1 of this task's brief: canary (a) —
    # mapping only one frame — must fail this row). A regex, not a fixed
    # string with today's `MAX_HARTS` (8) baked in: `kernel::MAX_HARTS`
    # changing would otherwise silently stop this check from meaning
    # anything, rather than failing loudly like the marker text itself would.
    if [ "$gic" != 2 ] \
       && ! grep -aqE '\[GIC\] MMIO mapped: GICD=0x8000000 GICR=0x80a0000 \(x[0-9]+ frames\)' "$log" 2>/dev/null; then
        missing="$missing\n        [GIC] MMIO mapped ... (xN frames)"
    fi
    # Stack guard readback (task 1, aarch64 parity program): a regex, not a
    # fixed "64/64" — `MAX_TASKS` changing would otherwise silently stop this
    # meaning anything. The two halves are printed by the SAME `if` branch in
    # `kernel_main` (kernel/src/main.rs, right after `setup_stack_guard_pages`),
    # so this success-shaped line can only appear when `unmapped == total`; a
    # mismatch prints "[MM] FAILED: stack guard readback" instead, which the
    # generic `FAILED:` check above already catches — this regex only needs
    # to confirm the success line was reached at all.
    if ! grep -aqE '\[MM\] Stack guard readback: [0-9]+/[0-9]+ stack bottoms unmapped' "$log" 2>/dev/null; then
        missing="$missing\n        [MM] Stack guard readback: N/N stack bottoms unmapped"
    fi
    # Per-secondary-hart markers, one pair per hart 1..smp-1 — every hart
    # `-smp $smp` gives this kernel must independently prove it took a real
    # PSCI CPU_ON, published its own MPIDR + hart id, and ticked at least
    # once, not just that HART 1 (the SGI target) did.
    local h=1
    while [ "$h" -lt "$smp" ]; do
        grep -aqE "\[SMP\] hart $h online: MPIDR_EL1=0x[0-9a-f]+ current_cpu_id\(\)=$h" "$log" 2>/dev/null \
            || missing="$missing\n        [SMP] hart $h online (current_cpu_id()=$h)"
        grep -aqF "[SMP] hart $h took" "$log" 2>/dev/null \
            || missing="$missing\n        [SMP] hart $h took N ticks"
        h=$((h + 1))
    done
    # Lazy FP resting state, every hart including 0: CPACR_EL1.FPEN read
    # back as 0b01 (EL0 traps) after its last boot-time writer. A hart left
    # at 0b11 runs user FP untrapped, so its state is never saved on a
    # switch. The failure prints `[FP] FAILED:`, caught by the generic check.
    h=0
    while [ "$h" -lt "$smp" ]; do
        grep -aqF "[FP] hart $h CPACR_EL1.FPEN=0b01: EL0 FP traps" "$log" 2>/dev/null \
            || missing="$missing\n        [FP] hart $h CPACR_EL1.FPEN=0b01"
        h=$((h + 1))
    done
    if [ -n "$missing" ]; then
        bad; echo "      the aarch64 kernel boot did not reach:"; printf "%b\n" "$missing"
        echo "      log kept: $log"; return
    fi
    # Timer ticks: the kernel prints `FAILED:` itself when 5 ticks do not land
    # near the time CNTFRQ_EL0 predicts (caught above); this only catches the
    # check not running at all.
    if ! grep -aqE "\[TIMER\] ticks: 5 in [0-9]+ ms" "$log" 2>/dev/null; then
        bad; echo "      no [TIMER] ticks line: the periodic tick never ran"
        echo "      log kept: $log"; return
    fi
    # PMM frame count > 0: read the actual number back rather than trust
    # the marker's mere presence — a `0 total pages` line would still match
    # the "[MM] PMM:" prefix above.
    local a64_total_pages
    a64_total_pages="$(grep -a "\[MM\] PMM:" "$log" | head -1 | sed -E 's/.* ([0-9]+) total.*/\1/')"
    if [ -z "$a64_total_pages" ] || [ "$a64_total_pages" -eq 0 ]; then
        bad; echo "      PMM reported 0 total pages"; echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par "aarch64 kernel boots (EL1)"        aarch64_kernel_row "aarch64 kernel boots (EL1)"        ""                     1 2 "max,pauth=on" "[PAN] boot patch (pan=probed-present): every site msr"
par "aarch64 kernel boots (EL2)"        aarch64_kernel_row "aarch64 kernel boots (EL2)"        ",virtualization=on"   2 2 "max,pauth=on" "[PAN] boot patch (pan=probed-present): every site msr"
} # gate rows

# gate-slot: aarch64_kernel_boots_gicv2 10
gate_rows_aarch64_kernel_boots_gicv2() {

# ── GICv2 (Cortex-A15 GIC): the same kernel on QEMU `virt,gic-version=2` ──
#
# The Raspberry Pi 5's controller is a GIC-400 (GICv2: MMIO distributor and CPU
# interface, no redistributor, no ITS), which QEMU's `gic-version=2` stands in
# for: the same `arm,cortex-a15-gic` binding, the same `arm,gic` interrupt
# cells, but the CPU interface at 0x08010000. The kernel image is the one the
# GICv3 rows boot; the tree alone selects the backend (`azos_irq::gic`,
# `irqchip_probe`), so the row wants the GICv2 lines in place of the GICv3's and
# the rest of the boot unchanged: the PSCI secondary, the timer ticks, the
# scheduler's preemption and, the discriminating one, `[SGI] sent by hart 0,
# received by hart 1`: the `GICD_SGIR` write, the `GICC_IAR` sender and the
# `GICC_EOIR` that returns it (a wrong target mask or an EOI without the sender
# never lands or never ends). EL1 entry only: the EL2 drop writes `ICC_SRE_EL2`,
# which a GICv2 machine does not have. Canaries for the testing week (none run
# when this was written): `gicv2::eoir_encode` returning the INTID alone (an
# SGI is never ended for its sender), and `init_distributor` leaving
# `GICD_CTLR` at 0 (nothing is delivered). Each must turn this row red.
# Needs booting (not run when written).
par "aarch64 kernel boots (GICv2)" aarch64_kernel_row "aarch64 kernel boots (GICv2)" "" 1 2 "max,pauth=on" "[PAN] boot patch (pan=probed-present): every site msr" 2
# ── aarch64: per-process PAC keys (Kconfig A64_PAUTH_PROC_KEYS, S6) ──────────
#
# Every process has APIA/APIB/APDA/APDB/APGA keys of its own, the kernel's key
# is back in APIAKey_EL1 on every entry from EL0 and the process's on the way
# out (kernel/src/entry/aarch64/asm/trap_entry.S, PAC_ENTER / PAC_EXIT;
# arch/aarch64/src/cpu/cfi.rs). The row boots the default image on
# `-cpu max,pauth=on -smp 4` (so processes migrate and switch across harts) to
# the end of the early boot and the user tasks, and wants the `[CFI]` line to
# say proc-keys=true. What breaks it, by hand (reverted): the user image is
# built with pac-ret, so a wrong key at the `eret` (PAC_EXIT writes the kernel
# key, or nothing) makes the first `autiasp` of a user function fail, and a
# kernel key left in place by a missing PAC_ENTER makes the first signed
# kernel return after a syscall fail; both stop the boot or the user rows long
# before this marker. `CONFIG_A64_PAUTH_PROC_KEYS=n` reads proc-keys=false and
# this row goes red on the marker. Needs booting (not run when written).
# The same machine with no ITS: its window is a hole of the map there, so a kernel that takes the ITS address as a
# constant faults on the first register instead of reading the tree.
par "aarch64: no ITS in the tree" aarch64_kernel_row "aarch64: no ITS in the tree" ",its=off" 1 2 "max,pauth=on" "[ITS] none: the device tree names no ITS"
par "aarch64 pac: per-process keys" aarch64_kernel_row "aarch64 pac: per-process keys" "" 1 4 "max,pauth=on" "[CFI] aarch64 pac-ret=true proc-keys=true"
# The same Image as BOOTAA64.EFI (Kconfig A64_EFI_ENTRY, arch/uefi), from an ESP under edk2. `tree`: acpi=off, so the
# firmware publishes its device tree. `acpi`: the firmware gives ACPI tables only and the application makes the tree.
# Either way the kernel must know that its loader came from a disk (the ESP is an MBR partition) and reach the scheduler; from ACPI, with both CPUs and the host bridge the tree describes.
# `tpm`: ACPI too, on a machine with a TPM: the kernel must say that the tables name one it does not use, and `acpi`, which has none, must not.
# `moves`: the application built with KASLR_PHYSICAL draws the frames; two of at most four boots must differ in where
# the kernel says its image lies.
A64_EFI_SMP=2
a64_efi_boot() { # a64_efi_boot <machine> <firmware> <log>
    local pid i=0
    "$QEMU_A64" -M "$1" -cpu max,pauth=on -smp "$A64_EFI_SMP" -m 1G -nographic -net none \
        -drive "if=pflash,format=raw,readonly=on,file=$2" -device virtio-rng-pci \
        -drive "if=none,id=esp,format=raw,file=fat:rw:$ROW_DIR/esp" -device virtio-blk-pci,drive=esp \
        ${A64_EFI_TPM[@]+"${A64_EFI_TPM[@]}"} </dev/null >"$3" 2>&1 &
    pid=$!
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        grep -aqE 'Starting scheduler on boot CPU|\[EFI\] refusing to boot|KERNEL PANIC|\[FATAL\]' "$3" && break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
}
a64_efi_started() { # a64_efi_started <EL> <log>
    grep -aqF '[EFI] AzOS: leaving the firmware' "$2" && grep -aqF "[BOOT] Entered at: EL$1" "$2" \
        && grep -aqF "[DISK] boot partition: the loader's has no GPT GUID" "$2" \
        && grep -aqF 'Starting scheduler on boot CPU' "$2" && ! grep -aqE 'FAILED:|KERNEL PANIC|\[FATAL\]' "$2"
}
a64_efi_row() { # a64_efi_row <label> <EL: 1|2> <tree|acpi|tpm|moves>
    local label="$1" el="$2" mode="$3" mach="virt,gic-version=3" out log i first="" at code feats=aarch64-app named tap="" tdir="$ROW_DIR/swtpm.state"
    local -a A64_EFI_TPM=()
    printf "  %-26s" "${label}..."
    if [ "$mode" = tpm ] && ! command -v swtpm >/dev/null 2>&1; then skip_row "$label"; echo "SKIP (no swtpm on this host: the row needs a TPM)"; return; fi
    a64_kernel_check || return
    code="$(make -s print-A64_EFI_CODE)"
    if [ ! -f "$code" ]; then skip_row; echo "skipped (no edk2-aarch64-code.fd beside QEMU: set A64_EFI_CODE)"; return; fi
    [ "$mode" = moves ] && feats="$feats,place-random,seed-required"
    log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"; mkdir -p "$CI_LOG_DIR" "$ROW_DIR/esp/EFI/BOOT"; rm -f "$log"
    cp "$A64_IMG" "$ROW_DIR/Image" && python3 "$REPO_ROOT/arch/uefi/boot/payload_digest.py" "$ROW_DIR/Image" || { bad; echo "      not built: $A64_IMG"; return; }
    if ! out="$(cd "$REPO_ROOT" && env -u CARGO_BUILD_RUSTFLAGS RUSTFLAGS='-C debuginfo=0 -C link-arg=/fixed:no' \
            AZOS_EFI_PAYLOAD="$ROW_DIR/Image" CARGO_TARGET_DIR="$ROW_DIR/target" \
            "$CARGO" build --release -p azos_uefi --bin azos-efi-aarch64 --features "$feats" --target aarch64-unknown-uefi 2>&1)" \
       || ! cp "$ROW_DIR/target/aarch64-unknown-uefi/release/azos-efi-aarch64.efi" "$ROW_DIR/esp/EFI/BOOT/BOOTAA64.EFI"; then
        bad; printf '%s\n' "$out" | tail -20 | sed 's/^/      /'; return
    fi
    case "$mode" in acpi|tpm) ;; *) mach="$mach,acpi=off" ;; esac
    [ "$el" = 2 ] && mach="$mach,virtualization=on"
    par_ready
    if [ "$mode" = moves ]; then
        for i in 1 2 3 4; do
            a64_efi_boot "$mach" "$code" "$log"
            if ! a64_efi_started "$el" "$log"; then
                bad; echo "      boot $i did not reach the scheduler from UEFI; log kept: $log"; return
            fi
            at="$(sed -n 's/.*\[MM\] Kernel image mapped at 0x[0-9a-f]* onto \(0x[0-9a-f]*\).*/\1/p' "$log" | sed -n 1p)"
            if [ -z "$at" ]; then bad; echo "      the kernel did not say where its image lies; log kept: $log"; return; fi
            if [ -n "$first" ] && [ "$at" != "$first" ]; then ok; echo "      image at $first, then $at"; rm -f "${log:?}"; return; fi
            first="${first:-$at}"
        done
        bad; echo "      four boots put the image at $first; log kept: $log"; return
    fi
    if [ "$mode" = tpm ]; then
        tpm_state_new "$tdir" || { bad; echo "      $TPM_WHY"; return; }
        tpm_swtpm_up "$tdir" "$ROW_DIR/swtpm.bus" || return
        A64_EFI_TPM=(-chardev "socket,id=chrtpm,path=$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis-device,tpmdev=tpm0)
    fi
    a64_efi_boot "$mach" "$code" "$log"
    # The kernel does not drive this TPM: only the firmware may have sent it commands.
    [ "$mode" != tpm ] || { tpm_swtpm_down; tap="$(tpm_bus_verdict "$ROW_DIR/swtpm.bus" idle)"; }
    named=no; grep -aqF "[TPM] the firmware's ACPI tables name a TPM" "$log" && named=yes
    if { [ "$mode" = tpm ] && [ "$named" = no ]; } || { [ "$mode" = acpi ] && [ "$named" = yes ]; }; then
        bad; echo "      the kernel says a TPM is named: $named; log kept: $log"
    elif [ -n "$tap" ]; then
        bad; echo "      $tap"
    elif [ "$mode" != tree ] && { ! grep -aqF '[EFI] no device tree: the kernel gets one made from the ACPI tables' "$log" \
            || ! grep -aqE "\[DTB\] Parsed FDT.*\($A64_EFI_SMP CPUs\)" "$log" || ! grep -aqE '\[PCI\] host bridge: ECAM 0x[0-9a-f]+ \(dtb\)' "$log"; }; then
        bad; echo "      the tree made from ACPI lacks the CPUs or the host bridge; log kept: $log"
    elif a64_efi_started "$el" "$log"; then
        ok; rm -f "$log"
    else bad; echo "      the kernel did not reach the scheduler from UEFI, or was not told that its loader came from a disk; log kept: $log"; fi
}
par "aarch64: UEFI boot (EL1)" a64_efi_row "aarch64: UEFI boot (EL1)" 1 tree
par "aarch64: UEFI boot (EL2)" a64_efi_row "aarch64: UEFI boot (EL2)" 2 tree
par "aarch64: UEFI random frames" a64_efi_row "aarch64: UEFI random frames" 1 moves
par "aarch64: UEFI boot (ACPI)" a64_efi_row "aarch64: UEFI boot (ACPI)" 1 acpi
par "aarch64: UEFI boot (ACPI, TPM)" a64_efi_row "aarch64: UEFI boot (ACPI, TPM)" 1 tpm
} # gate rows

# gate-slot: sysimage_row 30
gate_rows_aarch64_kernel_boots_el2_no_hypervisor() {
# ── hv (S6): the resident EL2 stub, and the guest entry behind it (aarch64) ───
#
# Two rows on QEMU `virtualization=on,gic-version=3`, which gives a boot an EL2
# to keep. The kernel without the hypervisor (`VIRT` none, the rows above) must
# NOT keep it: `_azos_drop_to_el1` installs the stub only for the cargo feature
# `hv` (Kconfig HV, derived from VIRT), so its boot line says `none (RoleNone)`
# and no vector table is left at EL2. Canary: take the `.if {hv}` guard out of
# the trampoline (mmu/boot.rs) and that line becomes `kept` on this kernel.
# The `hv` kernel (`--features qemu,hv`) keeps it, the probe `HVC` of the stub
# answers, and `Hypervisor::can_enter` is true: the GICv3 virtual CPU interface
# is there (`ID_AA64PFR0_EL1.GIC`), which is the whole of what the entry needs
# of the CPU. Canary: `HvImpl::can_enter` returning false (or the stub's
# `HVC_INFO` unanswered) leaves "no guest entry".
#
# What neither row does is run a guest: that is `tools/dev/run_guest.sh aarch64`
# (the monitor cannot map a whole guest kernel's RAM yet, see the note at
# `hv_guest_judge`), and the entry itself is exercised by it the day it can.
par "aarch64 kernel boots (EL2, no hypervisor)" aarch64_kernel_row "aarch64 kernel boots (EL2, no hypervisor)" ",virtualization=on" 2 2 "max,pauth=on" "[BOOT] EL2:        none (RoleNone)"

aarch64_hv_row() {
    local label="aarch64 hv: guest entry ready"
    printf "  %-26s" "${label}..."
    local log="$ROW_DIR/console.log"
    if ! a64_kbuild "qemu,CONFIG_VIRT_HOSTED=y"; then
        bad; echo "      aarch64 kernel (--features qemu,hv) did not build"; return
    fi
    local img_copy="$ROW_DIR/kernel.img"
    cp "$A64_IMG" "$img_copy" || { bad; echo "      could not copy the kernel image"; return; }
    par_ready
    "$QEMU_A64" -M virt,virtualization=on,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        grep -aqE "\[BOOT\] EL2: +(guest entry ready|no guest entry)|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img_copy"
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception at boot:"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local missing=""
    grep -aqF "[BOOT] EL2:        kept; resident stub answers HVC (abi 2)" "$log" 2>/dev/null \
        || missing="$missing\n        [BOOT] EL2: kept; resident stub answers HVC (abi 2)"
    grep -aqF "[BOOT] EL2:        guest entry ready (GICv3 virtual CPU interface)" "$log" 2>/dev/null \
        || missing="$missing\n        [BOOT] EL2: guest entry ready (GICv3 virtual CPU interface)"
    if grep -aqF "a PE is parked on an unhandled trap" "$log" 2>/dev/null; then
        missing="$missing\n        no PE parked on an unhandled EL2 trap"
    fi
    if [ -n "$missing" ]; then
        bad; echo "      the hv kernel's boot did not reach:"; printf "%b\n" "$missing"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par "aarch64 hv: guest entry ready" aarch64_hv_row
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 10
gate_rows_hyp_monitor_up_invariants_arm() {
# R1: monitor up, probe from the boot PE, the invariants listed. Canaries:
# el2-mmu left off, and a secondary that never finishes init (fewer PEs).
HYP_WAIT='\[BOOT\] EL2: +invariant psci in force' \
par "hyp: monitor up, invariants (arm)" hyp_monitor_row "hyp: monitor up, invariants (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        monitor up" "[BOOT] EL2:        invariant el2-mmu in force" \
    "[BOOT] EL2:        invariant host-s2 in force" "[BOOT] EL2:        invariant psci in force"
# The console line follows the complete invariant list, including omitted bits.
HYP_WAIT='\[BOOT\] Console:' \
par "hyp: R1 mmu-off canary (arm)" hyp_monitor_row "hyp: R1 mmu-off canary (arm)" "hyp-mmu-off-canary" canary \
    "[BOOT] EL2:        invariant el2-mmu in force" "![BOOT] Console:"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 30
gate_rows_hyp_host_s2_hole_arm() {
# R2: host stage-2 up with the monitor image a hole. Canary: the hole mapped
# (I1/I4 gone). The attack read of a monitor page is the pending hyp_attack smoke.
HYP_WAIT='\[BOOT\] EL2: +invariant host-s2 in force' \
par "hyp: host S2 hole (arm)" hyp_monitor_row "hyp: host S2 hole (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        invariant host-s2 in force"
HYP_WAIT='\[BOOT\] Console:' \
par "hyp: R2 hole-mapped canary (arm)" hyp_monitor_row "hyp: R2 hole-mapped canary (arm)" "hyp-hole-mapped-canary" canary \
    "[BOOT] EL2:        invariant host-s2 in force" "![BOOT] Console:"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 50
gate_rows_hyp_r3_tsc_off_canary_arm() {
HYP_WAIT='\[BOOT\] Console:' \
par "hyp: R3 tsc-off canary (arm)" hyp_monitor_row "hyp: R3 tsc-off canary (arm)" "hyp-tsc-off-canary" canary \
    "[BOOT] EL2:        invariant psci in force" "![BOOT] Console:"
# R4: the kernel image locked at stage 2 before the seal (text, rodata, then
# ro_after_init), and a write to text through a stage-1 RW alias faults.
# Canary: the monitor leaves text writable, so the write goes through.
HYP_WAIT='\[BOOT\] EL2: +invariant ro-data in force' \
par "hyp: R4 image locked (arm)" hyp_monitor_row "hyp: R4 image locked (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        kernel image locked (text, rodata;" "[BOOT] EL2:        ro_after_init locked" \
    "[BOOT] EL2:        invariant image-ro in force" "[BOOT] EL2:        invariant el1-exec-text-only in force" \
    "[BOOT] EL2:        invariant ro-data in force"
} # gate rows

# gate-slot: hyp_r9_pinned_fgt_arm 10
gate_rows_hyp_r9_pinned_fgt_arm() {
HYP_WAIT="$R9_WAIT" \
par "hyp: R9 pinned, FGT (arm)" hyp_monitor_row "hyp: R9 pinned, FGT (arm)" "hyp-pin-probe" pass \
    "[BOOT] EL2:        pinned (fgt), 1 PE" "[HYP] pin: PE 1 pinned (fgt)" "${R9_MARKS[@]}"
HYP_CPU=cortex-a76 HYP_WAIT="$R9_WAIT" \
par "hyp: R9 pinned, TVM (arm)" hyp_monitor_row "hyp: R9 pinned, TVM (arm)" "hyp-pin-probe" pass \
    "[BOOT] EL2:        pinned (tvm), 1 PE" "[HYP] pin: PE 1 pinned (tvm)" "${R9_MARKS[@]}"
HYP_WAIT="$R9_WAIT" \
HYP_APPEND="canary=hyp-fake-allow-degraded" \
par "hyp: R9 pin-off canary (arm)" hyp_monitor_row "hyp: R9 pin-off canary (arm)" "hyp-pin-off-canary,hyp-pin-probe" canary \
    "[HYP] pin: TCR_EL1 write refused"
HYP_QEMU="-icount shift=0,sleep=off" HYP_WAIT="$R9_WAIT" \
par "hyp: R9 TTBR0 cost, FGT (arm)" hyp_monitor_row "hyp: R9 TTBR0 cost, FGT (arm)" "hyp-pin-probe" pass \
    "[HYP] cost: 256 TTBR0 writes took"
HYP_CPU=cortex-a76 HYP_QEMU="-icount shift=0,sleep=off" HYP_WAIT="$R9_WAIT" \
par "hyp: R9 TTBR0 cost, TVM (arm)" hyp_monitor_row "hyp: R9 TTBR0 cost, TVM (arm)" "hyp-pin-probe" pass \
    "[HYP] cost: the TTBR0 trap is visible"
HYP_CPU=cortex-a76 HYP_QEMU="-icount shift=0,sleep=off" HYP_WAIT="$R9_WAIT" \
HYP_APPEND="canary=hyp-fake-allow-degraded" \
par "hyp: R9 TTBR0 cost canary (arm)" hyp_monitor_row "hyp: R9 TTBR0 cost canary (arm)" "hyp-pin-off-canary,hyp-pin-probe" canary \
    "[HYP] cost: the TTBR0 trap is visible"
# F11: the cost lanes (kernel feature hyp-cost-probe, judged by
# tools/bench/hyp_cost.py). A split image's lanes must separate before/after the
# lock by a structural minimum, a hosted image's must not (the control), and the
# TVM pin must show on the TTBR0 lane while FGT must not. The canaries: a hosted
# log judged as split, and the pin-off monitor (the trap removed). Like every
# split row they run under TCG and wait for HYP_MON_ROWS=1; the numbers
# themselves are read by tools/bench/vsbench_split.sh.
hyp_cost_row() { # hyp_cost_row <label> <features> <blob-feature|""> <judge: split|hosted> <want: pass|canary|ttbr0-canary> [pin]
    local label="$1" feats="$2" blobf="$3" as="$4" want="$5" pin="${6:-}"
    printf "  %-26s" "${label}..."
    if [ "${HYP_MON_ROWS:-0}" != 1 ]; then skip_row; echo "skip (HYP_MON_ROWS=0)"; return; fi
    local log="$ROW_DIR/console.log"
    # The cost probe reads the monitor's EL2 entry counter, so the split kernel links the entry-count blob.
    if [[ "$feats" != CONFIG_VIRT_HOSTED* ]] && ! hyp_mon_blob "$blobf" entry-count; then
        bad; echo "      the monitor blob ($blobf entry-count) did not build"; return
    fi
    if ! a64_kbuild "$feats"; then
        bad; echo "      the kernel ($feats) did not build"; return
    fi
    local img="$ROW_DIR/kernel.img"
    cp "$A64_IMG" "$img" || { bad; echo "      could not copy the kernel image"; return; }
    par_ready
    "$QEMU_A64" -M "virt,virtualization=on,gic-version=3" -cpu "${HYP_CPU:-max,pauth=on}" -smp 2 -nographic \
        -icount shift=0,sleep=off -kernel "$img" >"$log" 2>&1 &
    local pid=$! i=0 until='KERNEL PANIC|AARCH64-TRAP\] unhandled' qemu_rc=0
    # The pin-off boot powers off after printing its refusal over the byte-wise UART.
    [ "$want" = ttbr0-canary ] || until="$until|\[HYP\] cost: done"
    while [ "$i" -lt 120 ]; do
        grep -aqE "$until" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || qemu_rc=$?; rm -f "$img"
    local rc=0 judge=(check "$as" "$log" ${pin:+"$pin"})
    if [ "$want" = ttbr0-canary ]; then judge=(check-ttbr0-canary "$log"); fi
    python3 -I "$REPO_ROOT/tools/bench/hyp_cost.py" "${judge[@]}" >"$log.verdict" 2>&1 || rc=$?
    if [ "$want" = ttbr0-canary ] && [ "$rc" = 0 ] && [ "$qemu_rc" != 0 ]; then
        bad; echo "      QEMU exited with status $qemu_rc after the refusal; log kept: $log"; return
    fi
    if [ "$want" = canary ]; then
        # Red (1) is the canary biting; 2 is a log the tool cannot read, which proves nothing.
        if [ "$rc" = 1 ]; then ok; rm -f "$log" "$log.verdict"
        else bad; echo "      the canary did not bite (judge status $rc) — log kept: $log"; fi
    elif [ "$rc" = 0 ]; then ok; rm -f "$log" "$log.verdict"
    else bad; sed 's/^/      /' "$log.verdict"; echo "      log kept: $log"; fi
}
} # gate rows

# gate-slot: hyp_f11_lanes_split_fgt_arm 10
gate_rows_hyp_f11_lanes_split_fgt_arm() {
par "hyp: F11 lanes, split FGT (arm)" hyp_cost_row "hyp: F11 lanes, split FGT (arm)" "$HYP_COST_SPLIT" "" split pass fgt
HYP_CPU=cortex-a76 \
par "hyp: F11 lanes, split TVM (arm)" hyp_cost_row "hyp: F11 lanes, split TVM (arm)" "$HYP_COST_SPLIT" "" split pass tvm
par "hyp: F11 lanes, hosted control (arm)" hyp_cost_row "hyp: F11 lanes, hosted control (arm)" "$HYP_COST_HOSTED" "" hosted pass
par "hyp: F11 lane canary, hosted judged as split (arm)" hyp_cost_row "hyp: F11 lane canary, hosted judged as split (arm)" "$HYP_COST_HOSTED" "" split canary
HYP_CPU=cortex-a76 \
par "hyp: F11 TTBR0 trap canary (arm)" hyp_cost_row "hyp: F11 TTBR0 trap canary (arm)" "hyp-pin-off-canary,hyp-cost-probe" hyp-pin-off-canary split ttbr0-canary tvm
} # gate rows

# gate-slot: hyp_f11_lanes_split_fgt_arm 30
gate_rows_hyp_vsbench_split_row() {
# The numbers: hosted and split images of one tree, the monitor lanes and the
# system lanes, with the Linux pair; skipped, naming what is missing, when the
# Linux image or the initramfs is not in this out dir. One QEMU at a time.
hyp_vsbench_split_row() {
    printf "  %-26s" "hyp: F11 vsbench split vs hosted (arm)..."
    if [ "${HYP_MON_ROWS:-0}" != 1 ]; then skip_row; echo "skip (HYP_MON_ROWS=0)"; return; fi
    local log="$ROW_DIR/vsbench.log" rc=0
    QEMU_AARCH64="$QEMU_A64" WAIT_SECS=90 bash "${REPO_ROOT}/tools/bench/vsbench_split.sh" >"$log" 2>&1 || rc=$?
    if [ "$rc" = 0 ]; then
        ok; rm -f "$log"
    elif [ "$rc" = 3 ]; then
        skip_row; echo "skip ($(sed -n 's/^vsbench_split: //p' "$log"))"; rm -f "$log"
    else
        bad; sed 's/^/      /' "$log"; echo "      logs in $AZOS_OUT/build/vsbench-split/"
    fi
}
par -s "hyp: F11 vsbench split vs hosted (arm)" hyp_vsbench_split_row
} # gate rows

# gate-slot: hyp_f3_spin_table_halts_arm 10
gate_rows_hyp_f3_spin_table_halts_arm() {
par "hyp: F3 spin-table halts (arm)" hyp_halt_row "hyp: F3 spin-table halts (arm)" hyp-fake-spin-table pass \
    "[BOOT] EL2:        refused: spin-table"
par "hyp: F3 spin-table halt canary (arm)" hyp_halt_row "hyp: F3 spin-table halt canary (arm)" hyp-fake-spin-table canary \
    "[BOOT] EL2:        refused: spin-table"
par "hyp: F3 no-conduit halts (arm)" hyp_halt_row "hyp: F3 no-conduit halts (arm)" hyp-fake-no-conduit pass \
    "[BOOT] EL2:        refused: no PSCI conduit"
par "hyp: F3 no-conduit halt canary (arm)" hyp_halt_row "hyp: F3 no-conduit halt canary (arm)" hyp-fake-no-conduit canary \
    "[BOOT] EL2:        refused: no PSCI conduit"
} # gate rows

# gate-slot: hyp_r10_its_owned_by_the_monitor_arm 20
gate_rows_hyp_r10_rd_frame_canary_arm() {
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R10 rd frame canary (arm)" hyp_monitor_row "hyp: R10 rd frame canary (arm)" "hyp-rd-open-canary,hyp-its-probe" canary \
    "[HYP] its: a write to GICR_PROPBASER from EL1 is dropped and recorded"
} # gate rows

# gate-slot: hyp_r11_kernel_tables_owned_by_the_monitor_arm 20
gate_rows_hyp_r11_pt_check_canary_arm() {
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
HYP_APPEND="canary=hyp-fake-allow-degraded" \
par "hyp: R11 pt check canary (arm)" hyp_monitor_row "hyp: R11 pt check canary (arm)" "hyp-pt-check-skip-canary,hyp-pt-probe" canary \
    "[HYP] pt: words that break a rule are refused and recorded" "![HYP] PROBE FAILED: pt_set refused"
} # gate rows

# gate-slot: hyp_f9_dma_hole_reported_arm 20
gate_rows_hyp_f9_confidential_refuses_a_dma_hole_arm() {
par "hyp: F9 confidential refuses a DMA hole (arm)" hyp_halt_row "hyp: F9 confidential refuses a DMA hole (arm)" hyp-fake-confidential pass \
    "[BOOT] EL2:        refused: DMA masters outside any IOMMU"
par "hyp: F9 confidential halt canary (arm)" hyp_halt_row "hyp: F9 confidential halt canary (arm)" hyp-fake-confidential canary \
    "[BOOT] EL2:        refused: DMA masters outside any IOMMU"
HYP_APPEND="canary=hyp-fake-confidential,hyp-fake-accept" HYP_WAIT='refused: |AzOS Rust kernel booted' \
par "hyp: F9 accepted hole boots (arm)" hyp_monitor_row "hyp: F9 accepted hole boots (arm)" "hyp-monitor-row" pass \
    "[BOOT] EL2:        DMA hole accepted (HYP_ACCEPT_DMA_HOLE)" "AzOS Rust kernel booted! (aarch64)"
} # gate rows

# gate-slot: aarch64_kernel_boots_on_cortex_a53_8_0 10
gate_rows_aarch64_kernel_boots_on_cortex_a53_8_0() {
# ── VE: the kernel on an Armv8.0 core ─────────────────────────────
#
# Every row above boots `-cpu max`, which is how the kernel once stopped
# booting on every Armv8.0 core without a red row: boot.S set PSTATE.PAN with
# `MSR PAN, #1` (FEAT_PAN is Armv8.1), UNDEFINED on an A53/A72 before
# VBAR_EL1 was set, so the console stayed empty. Now boot.S, the EL2 drop and
# every UserAccess window key on ID_AA64MMFR1_EL1.PAN under Kconfig `A64_PAN`
# (probe at the 8.0 level). Same kernel image, same markers as the EL1/EL2
# rows, plus the [ISA] line naming PAN absent, so the row ties to the probe.
# EL2 too: `_azos_drop_to_el1` writes SCTLR_EL1.SPAN and SPSR_EL2.PAN.
# Canary: `--features a64-pan-unprobed-canary` (the unprobed `MSR PAN` back):
# an empty log, every marker missing.
# The extra marker is the boot-once PAN patch's census (kernel/src/entry/
# aarch64/pan_patch.rs): under A64_PAN=probe every UserAccess site, linked as
# a branch to the runtime test, is rewritten before the secondaries start to
# `msr PAN` (`-cpu max`, the rows above) or `nop` (here), so a window costs
# no load and no branch after boot. Canary: `canary=pan-patch-skip` leaves
# every site a branch; the line then reads "0 of N sites ..., N still branch"
# (and ktest `a64_pan_sites_patched` goes not ok).
par "aarch64 kernel boots on cortex-a53 (8.0)" aarch64_kernel_row "aarch64 kernel boots on cortex-a53 (8.0)" "" 1 2 cortex-a53 "[PAN] boot patch (pan=probed-absent): every site nop"
par "aarch64 kernel boots on cortex-a53 (8.0, EL2)" aarch64_kernel_row "aarch64 kernel boots on cortex-a53 (8.0, EL2)" ",virtualization=on" 2 2 cortex-a53 "[PAN] boot patch (pan=probed-absent): every site nop"

# The same kernel image on the two ends of the extension range, read from the
# `[ISA]` line (kernel/src/boot/isa.rs; every A64_* extension at `probe` in
# qemu-aarch64.config). `cortex-a72` is Armv8.0: the boot must reach the same
# last marker with the Armv8.1 features LSE and PAN reported absent, so no
# extension is a hard requirement. `max,pauth=on` with `mte=on` on the machine
# (tag storage; QEMU 11 reports the MTE ID field without it too, so the marker
# does not prove it) is past Armv8.5: PAuth (8.3), BTI and MTE (8.5) must be
# probed present, so a field decoder reading the wrong four bits, or QEMU
# dropping one, turns the row red. QEMU 11 names no plain 8.5 model
# (cortex-a710 and neoverse-n2 are Armv9.0). Canary (hand-run):
# each row's marker on the other row's CPU (8.0 marker on `max`, 8.5 marker on
# cortex-a72) goes red, the marker missing.
par "aarch64 boots (ARMv8.0)" aarch64_kernel_row "aarch64 boots (ARMv8.0)" "" 1 2 cortex-a72 "[ISA] baseline=armv8.0 lse=probed-absent pan=probed-absent"
par "aarch64 boots (ARMv8.5)" aarch64_kernel_row "aarch64 boots (ARMv8.5)" ",mte=on" 1 2 "max,pauth=on" "pauth=probed-present bti=probed-present mte=probed-present"
} # gate rows

# gate-slot: records_logd_row 10
gate_rows_records_logd_row() {
records_logd_row() { # records_logd_row <riscv64|aarch64> <pass|stale>
    local isa="$1" mode="$2" label="$1: records read back from logd"
    [ "$mode" = stale ] && label="$isa: records logd drops a stale sequence"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/records-$isa-$mode" kernel disk log
    rm -rf "$work"; mkdir -p "$work"
    kernel="$work/kernel"; disk="$work/disk.img"; log="$work/boot.log"
    if [ "$isa" = riscv64 ]; then
        if ! kbuild "qemu,captest-row"; then bad; echo "      riscv64 kernel (--features qemu,captest-row) did not build"; return; fi
        cp "$KERNEL" "$kernel"
        row_disk $AZOS_OUT/build/disk-captest.img "$disk"
    else
        if ! a64_kbuild "qemu,captest-row"; then bad; echo "      aarch64 kernel (--features qemu,captest-row) did not build"; return; fi
        cp "$A64_IMG" "$kernel"
        row_disk $AZOS_OUT/build/disk-aarch64-captest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-captest.img"; return; }
    fi
    par_ready
    OTAE2E_APPEND="canary=record-telemetry-event"; [ "$mode" = stale ] && OTAE2E_APPEND="canary=record-stale,record-telemetry-event"
    if ! otae2e_qemu "$isa" "$kernel" "$disk" "$log"; then OTAE2E_APPEND=""; bad; echo "      QEMU did not start (log: $log)"; return; fi
    OTAE2E_APPEND=""
    if ! otae2e_wait "$log" '\[logd\] two periods on the volume' 180; then
        otae2e_stop; bad; echo "      logd never wrote two periods to the volume:"
        grep -a "KLOG\]\|logd\|PANIC" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    otae2e_stop
    if otae2e_trap "$log"; then bad; echo "      the boot trapped"; echo "      log kept: $log"; return; fi
    local why; why="$(records_files_check "$disk" "$mode" "$log")" || { bad; echo "$why"; return; }
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: audref_row 10
gate_rows_audref_row() {
# ── The reference auditor's files, read back and verified ───────────────────
#
# The configured system (`make build` in the row's own output directory: the
# kernel, image table and system volume of a copy of the ISA's QEMU defconfig
# with SEC_LOG, a seal every second, AUDIT and USERSPACE_AUDREF). The row stops QEMU once logd and AUDREF.ELF have
# each written two periods, reads logd's KLOGn.TXT and AUDREF's
# AUDIT/SECn.TXT back with mtools and runs the forensic tool over each, the
# console as the witness. Pass: AUDREF's export reads as logd's does, the same
# verdict and the same record and seal counts, no EVIDENCE line; both
# advisory (forward-only, no TPM). `off` (AUDIT off): no AUDREF row starts,
# the volume holds no SECn.TXT, and logd's export still verifies.
audref_row() { # audref_row <riscv64|aarch64|x86_64> <pass|off>
    local isa="$1" mode="$2" label="$1: reference auditor's files verified"
    [ "$mode" = off ] && label="$isa: reference auditor off"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/audref-$isa-$mode" cfg disk log k s n ok_k ok_s vol kern
    rm -rf "$work"; mkdir -p "$work/klog" "$work/sec"
    disk="$work/disk.img"; log="$work/boot.log"; cfg="$(cd "$work" && pwd)/audref.config"
    cp "${REPO_ROOT}/config/defconfigs/generic-sbc-$isa-dev+qemu+native+gui.config" "$cfg"
    printf 'CONFIG_SEC_LOG=y\nCONFIG_SEC_LOG_SEAL_S=1\n' >>"$cfg"
    if [ "$mode" = pass ]; then printf 'CONFIG_AUDIT=y\nCONFIG_USERSPACE_AUDREF=y\n' >>"$cfg"; else printf '# CONFIG_AUDIT is not set\n' >>"$cfg"; fi
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) || ! grep -q '^CONFIG_SEC_LOG=y$' "$cfg" \
        || [ "$(grep -c '^CONFIG_USERSPACE_AUDREF=y$' "$cfg")" != "$( [ "$mode" = pass ] && echo 1 || echo 0)" ]; then
        bad; echo "      $cfg: olddefconfig lost SEC_LOG, or AUDREF is not as the mode says"; return
    fi
    # `make build` in an output directory of the row's own: the configured
    # system's kernel, image table and volume land where the gate's kernels
    # and tables are otherwise, and the image table must be this
    # configuration's (it binds AUDREF.ELF only with USERSPACE_AUDREF). Slow (the
    # images are built afresh), and touches nothing another row reads.
    local out="$work/out"
    if ! (cd "$REPO_ROOT" && AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" env -u CARGO_TARGET_DIR make -s build >"$work/build.log" 2>&1); then
        rm -rf "$out"; bad; echo "      make build failed (log: $work/build.log)"; return
    fi
    kern="$(sed -n 's/^  kernel  //p' "$work/build.log" | sed -n 1p)"; vol="$(sed -n 's/^  volume  //p' "$work/build.log" | sed -n 1p)"
    if ! cp "$kern" "$work/kernel" || ! cp "$vol" "$disk"; then
        rm -rf "$out"; bad; echo "      no kernel or volume named by make build (log: $work/build.log)"; return
    fi
    rm -rf "$out"
    kern="$work/kernel"
    par_ready
    if [ "$isa" = riscv64 ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kern" -no-reboot -smp 4 -m 512M \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    elif [ "$isa" = x86_64 ]; then
        "$QEMU_X86" -M microvm -cpu max -nographic -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04 -m 1024M \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 -kernel "$kern" </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -m 512M -nographic -kernel "$kern" -no-reboot \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    fi
    OTAE2E_PID=$!
    if ! otae2e_wait "$log" 'seclog: seal 2 through' 240 || ! otae2e_wait "$log" '\[logd\] two periods on the volume' 60 \
       || { [ "$mode" = pass ] && ! otae2e_wait "$log" '\[audref\] two periods on the volume' 60; }; then
        otae2e_stop; bad; echo "      no second seal, or a sink never wrote two periods:"
        grep -a "seclog: seal\|logd\|audref\|AUDREF\|PAGE FAULT\|PANIC" "$log" | tr -d '\r' | cut -c1-160 | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    # One more period of each sink after the second seal.
    sleep 3
    otae2e_stop
    if otae2e_trap "$log"; then bad; echo "      the boot trapped"; echo "      log kept: $log"; return; fi
    for n in 0 1 2 3 4 5 6 7 8 9 A B C D E F; do
        mtype -i "$disk" "::LOG/KLOG$n.TXT" 2>/dev/null | tr -d '\r' >"$work/klog/KLOG$n.TXT"; [ -s "$work/klog/KLOG$n.TXT" ] || rm -f "$work/klog/KLOG$n.TXT"
        mtype -i "$disk" "::AUDIT/SEC$n.TXT" 2>/dev/null | tr -d '\r' >"$work/sec/SEC$n.TXT"; [ -s "$work/sec/SEC$n.TXT" ] || rm -f "$work/sec/SEC$n.TXT"
    done
    k="$(cd "$REPO_ROOT" && make -s seclog-verify SECLOG_EXPORT="$work/klog" SECLOG_WITNESS="$log" 2>&1)"
    ok_k="$(echo "$k" | grep -E '^(boots|verdict)')"
    if ! echo "$k" | grep -q '^verdict: Incomplete$' || echo "$k" | grep -q '^EVIDENCE'; then
        bad; echo "      logd's export does not verify whole and advisory:"; echo "$k" | sed -n '1,6p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if [ "$mode" = off ]; then
        if ls "$work/sec"/SEC*.TXT >/dev/null 2>&1 || grep -aq '\[audref\]\|start AUDREF.ELF' "$log"; then
            bad; echo "      the reference auditor ran with AUDIT off (log kept: $log)"; return
        fi
        ok; rm -rf "$work"; return
    fi
    if ! ls "$work/sec"/SEC*.TXT >/dev/null 2>&1; then bad; echo "      AUDREF wrote no SECn.TXT (log kept: $log, volume: $disk)"; return; fi
    s="$(cd "$REPO_ROOT" && make -s seclog-verify SECLOG_EXPORT="$(ls "$work/sec"/SEC*.TXT | tr '\n' ' ')" SECLOG_WITNESS="$log" 2>&1)"
    ok_s="$(echo "$s" | grep -E '^(boots|verdict)')"
    if [ "$ok_s" != "$ok_k" ] || echo "$s" | grep -q '^EVIDENCE'; then
        bad; echo "      AUDREF's export does not read as logd's:"; { echo "$k"; echo "--"; echo "$s"; } | sed -n '1,10p' | sed 's/^/        /'
        echo "      log kept: $log (export: $work)"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: pkgup_row 10
gate_rows_pkgup_row() {
pkgup_tool() {
    local py
    py="$(sh tools/build/pick_python.sh "${AZOS_PYTHON:-}" "$AZOS_OUT/venv/build/bin/python")"
    "$py" "$@" || { echo "$1 ${2:-} failed ($py)" >&2; return 1; }
}
# remove: the package installed, `azpkg list` names it as its signed metadata says, `azpkg remove ID` unstages it, the
# list is empty, and the next boot applies nothing and starts no PKGHELLO.ELF. keep, its control: the same without the
# remove, so the package is applied and its program starts.
pkgup_row() { # pkgup_row <riscv64|aarch64|x86_64> <upgrade|floor|control|remove|keep>
    local isa="$1" mode="$2" label feats="qemu,CONFIG_PKG_VOLUME=y"
    case "$mode" in
        upgrade) label="$isa: azpkg outdated and upgrade" ;;
        floor)   label="$isa: package below its floor refused"; feats="$feats,CONFIG_PKG_SEC_FLOOR_ENFORCE=y" ;;
        remove)  label="$isa: package removed from the shell" ;;
        keep)    label="$isa: package removed from the shell, control" ;;
        *)       label="$isa: below-floor control" ;;
    esac
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/pkgup-$isa-$mode" kimg disk fifo log1 log2 id
    rm -rf "$work"; mkdir -p "$work/tftp"
    kimg="$work/kernel"; disk="$work/disk.img"; fifo="$work/in.fifo"; log1="$work/boot1.log"; log2="$work/boot2.log"
    if [ "$isa" = riscv64 ]; then
        kbuild "$feats" || { bad; echo "      riscv64 kernel ($feats) did not build"; return; }
        cp "$KERNEL" "$kimg"; row_disk $AZOS_OUT/build/disk-sh.img "$disk"
    elif [ "$isa" = x86_64 ]; then
        local xfeats="${feats#qemu}"
        x86_kbuild "${xfeats#,}" "$kimg" || { bad; echo "      x86_64 kernel ($feats) did not build"; return; }
        row_disk "$AZOS_OUT/build/disk-x86_64.img" "$disk"
    else
        a64_kbuild "$feats" || { bad; echo "      aarch64 kernel ($feats) did not build"; return; }
        cp "$A64_IMG" "$kimg"; row_disk $AZOS_OUT/build/disk-aarch64-sh.img "$disk"
    fi
    PKGUP_SELECT="${feats#qemu}"; PKGUP_SELECT="${PKGUP_SELECT#,}"
    if ! pkgup_volume "$isa" "$disk" "$work" >"$work/prepare.log" 2>&1; then
        bad; echo "      could not prepare the volume and the repository ($work/prepare.log)"; tail -5 "$work/prepare.log"; return
    fi
    mkfifo "$fifo" || { bad; echo "      mkfifo failed"; return; }
    par_ready
    OTABUN_LOG="$log1"
    # Boot 1: install the old build; `azpkg outdated`; upgrade it (upgrade mode).
    otabun_qemu "$isa" "$kimg" "$disk" "$log1" "$fifo" "$work/tftp" || { bad; echo "      QEMU did not start (log: $log1)"; return; }
    exec 9>"$fifo"
    if ! otae2e_wait "$log1" 'azos\$ ' 150 || ! otae2e_wait "$log1" '\[pkgd\] AzOS package installer' 90; then
        exec 9>&-; otae2e_stop; bad; echo "      boot 1: the shell or the installer never came up (log: $log1)"; return
    fi
    # Boot 2 applies a new package only if this one was confirmed.
    if ! otae2e_wait "$log1" '\[OTA\] Boot marked good' 300; then
        exec 9>&-; otae2e_stop; bad; echo "      boot 1 was not confirmed (log: $log1)"; return
    fi
    otabun_cmd "azpkg fetch" 'installed: package|refused: ' 60
    if ! grep -aq 'installed: package' "$log1"; then
        exec 9>&-; otae2e_stop; bad; echo "      the old build was not installed: $(grep -a 'refused: ' "$log1" | tr -d '\r' | sed -n '$p') (log: $log1)"; return
    fi
    if [ "$mode" = remove ] || [ "$mode" = keep ]; then
        pkgup_remove_row "$isa" "$mode" "$kimg" "$disk" "$fifo" "$work" "$log1" "$log2"
        return
    fi
    otabun_cmd "azpkg outdated" '[0-9]+ behind, [0-9]+ below' 60
    if ! grep -aqE 'pkg-hello +1\.0\.0 +2\.0\.0 +behind; below security floor 1\.5\.0' "$log1" \
       || ! grep -aqE '1 behind, 1 below their security floor' "$log1"; then
        exec 9>&-; otae2e_stop; bad; echo "      azpkg outdated did not report the package behind and below its floor:"
        grep -a 'pkg-hello\|behind\|refused' "$log1" | tr -d '\r' | sed -n '1,6p' | sed 's/^/        /'; echo "      log kept: $log1"; return
    fi
    if [ "$mode" = upgrade ]; then
        otabun_cmd "azpkg upgrade --all" 'upgraded pkg-hello|refused pkg-hello' 90
        if ! grep -aqE 'upgraded pkg-hello 1\.0\.0 -> 2\.0\.0' "$log1"; then
            exec 9>&-; otae2e_stop; bad; echo "      azpkg upgrade --all did not upgrade the package (log: $log1)"; return
        fi
    fi
    exec 9>&-; otae2e_stop
    # Boot 2: the kernel applies what is staged, the component manager starts the row.
    OTABUN_LOG="$log2"
    mkfifo "$fifo.2" 2>/dev/null
    otabun_qemu "$isa" "$kimg" "$disk" "$log2" "$fifo.2" "$work/tftp" || { bad; echo "      QEMU did not start (log: $log2)"; return; }
    exec 9>"$fifo.2"
    otae2e_wait "$log2" 'azos\$ ' 150
    if otae2e_trap "$log2" || ! grep -aq '\[PKG\] 1 package(s) applied' "$log2"; then
        exec 9>&-; otae2e_stop; bad; echo "      the boot did not apply the package:"; grep -a '\[PKG\]' "$log2" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'; echo "      logs kept: $log1 $log2"; return
    fi
    case "$mode" in
        upgrade)
            # The new build runs, is not below its floor, and the report says current.
            otabun_cmd "azpkg outdated" '[0-9]+ behind, [0-9]+ below' 60
            if grep -aq 'below its security floor' "$log2" || ! grep -aq '\[compmgr\] start PKGHELLO.ELF' "$log2" \
               || ! grep -aqE '0 behind, 0 below their security floor' "$log2"; then
                exec 9>&-; otae2e_stop; bad; echo "      the upgraded package did not start current (log: $log2)"; return
            fi ;;
        floor)
            if ! grep -aq '\[PKG\] pkg-hello 1\.0\.0 is below its security floor' "$log2" \
               || ! grep -aq 'spawn-refused PKGHELLO.ELF' "$log2" \
               || ! grep -aq 'REFUSED: .*PKGHELLO.ELF: its package is below its security floor' "$log2" \
               || grep -aq '\[compmgr\] start PKGHELLO.ELF' "$log2"; then
                exec 9>&-; otae2e_stop; bad; echo "      the below-floor program was not refused at its start (log: $log2)"; return
            fi ;;
        *)
            if grep -aq 'security floor' "$log2" || ! grep -aq '\[compmgr\] start PKGHELLO.ELF' "$log2"; then
                exec 9>&-; otae2e_stop; bad; echo "      with the option off the program did not start (log: $log2)"; return
            fi
            # The installer removes what it staged, and says so.
            otabun_cmd "azpkg list" '[0-9a-f]{64}' 60
            id="$(grep -aoE '[0-9a-f]{64}' "$log2" | sed -n '$p')"
            otabun_cmd "azpkg remove $id" 'removed: package|refused: |failed' 60
            if [ -z "$id" ] || ! grep -aqE "removed: package $(printf '%s' "$id" | cut -c1-16)" "$log2"; then
                exec 9>&-; otae2e_stop; bad; echo "      pkg remove did not remove the package (log: $log2)"; return
            fi ;;
    esac
    exec 9>&-; otae2e_stop
    ok; rm -rf "$work"
}
# The rest of `pkgup_row` for remove and keep, after boot 1 installed the old build. The id is the host's reading of the
# signed file QEMU's TFTP server gave (`azpkg.py inspect`).
pkgup_remove_row() { # <isa> <remove|keep> <kernel> <disk> <fifo> <work> <log1> <log2>
    local isa="$1" mode="$2" kimg="$3" disk="$4" fifo="$5" work="$6" log1="$7" log2="$8" id listed
    id="$(pkgup_tool tools/image/azpkg.py inspect "$work/tftp/ACMEV1.PKG" | sed -n 's/^id  *\([0-9a-f]\{64\}\)$/\1/p')"
    if [ -z "$id" ]; then
        exec 9>&-; otae2e_stop; bad; echo "      azpkg.py inspect gave no id for ACMEV1.PKG"; return
    fi
    listed="pkg-hello +1\.0\.0 +$id"
    if ! otabun_cmd "azpkg list" "$listed" 60; then
        exec 9>&-; otae2e_stop; bad; echo "      azpkg list did not name pkg-hello 1.0.0 by its signed metadata (log: $log1)"; return
    fi
    if [ "$mode" = remove ] && ! { otabun_cmd "azpkg remove $id" 'removed: package|refused: ' 60 && grep -aq 'removed: package' "$log1"; }; then
        exec 9>&-; otae2e_stop; bad; echo "      azpkg remove did not unstage it: $(grep -a 'refused: ' "$log1" | tr -d '\r' | sed -n '$p') (log: $log1)"; return
    fi
    otabun_type "azpkg list" 2>/dev/null
    otabun_cmd 'echo listed-$?' 'listed-[0-9]' 60
    local want=2; [ "$mode" = remove ] && want=1
    if [ "$(grep -acE "$listed" "$log1")" != "$want" ]; then
        exec 9>&-; otae2e_stop; bad; echo "      the second azpkg list does not show what the remove left (log: $log1)"; return
    fi
    exec 9>&-; otae2e_stop
    # Boot 2: what is staged is applied, and nothing is when the remove ran.
    OTABUN_LOG="$log2"
    mkfifo "$fifo.2" 2>/dev/null
    otabun_qemu "$isa" "$kimg" "$disk" "$log2" "$fifo.2" "$work/tftp" || { bad; echo "      QEMU did not start (log: $log2)"; return; }
    exec 9>"$fifo.2"
    otae2e_wait "$log2" 'azos\$ ' 150
    otabun_cmd 'echo booted-$?' 'booted-[0-9]' 30
    sleep 5
    local applied=0 started=0
    grep -aq '\[PKG\] 1 package(s) applied' "$log2" && applied=1
    grep -aq '\[compmgr\] start PKGHELLO.ELF' "$log2" && started=1
    exec 9>&-; otae2e_stop
    if otae2e_trap "$log2"; then
        bad; echo "      boot 2 trapped (log: $log2)"; return
    fi
    if [ "$mode" = remove ] && [ "$applied$started" != 00 ]; then
        bad; echo "      the removed package was applied ($applied) or its program started ($started) (logs: $log1 $log2)"; return
    fi
    if [ "$mode" = keep ] && [ "$applied$started" != 11 ]; then
        bad; echo "      without the remove the package was not applied ($applied) or did not start ($started) (log: $log2)"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: aarch64_sdktest_row 10
gate_rows_aarch64_sdktest_row() {
aarch64_sdktest_row() { # aarch64_sdktest_row <label> <PASS|CANARY|PROCESS>
    local label="$1" expect="$2" feats=qemu
    [ "$expect" = CANARY ] && feats="qemu,mem-quota-canary"
    [ "$expect" = PROCESS ] && feats="qemu,qemu-demo-grants"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}-kernel.img" dimg="$CI_LOG_DIR/${tag}-disk.img"
    rm -f "$log"
    a64_kbuild "$feats" || return
    a64_kernel_check || return
    cp "$A64_IMG" "$img"; row_disk $AZOS_OUT/build/disk-aarch64-sdktest.img "$dimg"
    par_ready
    qemu_wait
    # A std program draws on the entropy pool (`HashMap`'s keys); the device
    # makes the pool seeded whatever the CPU model offers (`-cpu max` has FEAT_RNG).
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img" -global virtio-mmio.force-legacy=false -device virtio-rng-device \
        -drive file="$dimg",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqE "^# [0-9]+ tests, [0-9]+ failed|AARCH64-TRAP\] unhandled|KERNEL PANIC" "$log" 2>/dev/null && break
        [ "$expect" = CANARY ] && grep -aqE "\[AUTORUN\].*REFUSED" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
    rm -f "$img" "$dimg"
    sdktest_judge "$log" "$expect" 'AARCH64-TRAP\] unhandled'
}
par "aarch64: sdktest boots" aarch64_sdktest_row "aarch64: sdktest boots" PASS
par "aarch64: sdktest canary (64-page budget)" aarch64_sdktest_row "aarch64: sdktest canary (64-page budget)" CANARY
} # gate rows

# gate-slot: hyp_m_3_a_missing_lock_halts_the_boot_arm 10
gate_rows_hyp_m_3_a_missing_lock_halts_the_boot_arm() {
# M-3, a lock the monitor refuses is not silent: the probe's mask is checked
# against what the boot locks (hyp_api::missing_invariants). A split image
# stops unless Kconfig HYP_ALLOW_DEGRADED, which prints the missing
# invariants and a DEGRADED line and tells the monitor. The runtime canary
# `hyp-fake-ro-refused` stands for a refused `lock_ro_data`, `hyp-fake-accept`
# keeps the DMA hole check (which would halt first on a confidential QEMU
# `virt`) out of the way, `hyp-fake-allow-degraded` stands for the Kconfig
# symbol, `hyp-halt-skip` is the halt's canary.
HYP_WAIT='refused: |DEGRADED|\[SMP\] hart 3 online' \
par "hyp: M-3 a missing lock halts the boot (arm)" hyp_halt_row "hyp: M-3 a missing lock halts the boot (arm)" hyp-fake-ro-refused pass \
    "[BOOT] EL2:        refused: a lock the split image needs is not in force"
HYP_WAIT='refused: |DEGRADED|\[SMP\] hart 3 online' \
par "hyp: M-3 halt canary (arm)" hyp_halt_row "hyp: M-3 halt canary (arm)" hyp-fake-ro-refused,hyp-halt-skip pass \
    "[BOOT] EL2:        DEGRADED: a lock the boot needs is not in force"
} # gate rows

# gate-slot: supall_row 20
gate_rows_hung_safe_stop_action_arm() {
par "hung: safe stop action (arm)" hung_row "hung: safe stop action (arm)" arm SAFE_STOP no
par "hung: safe stop action, canary (arm)" hung_row "hung: safe stop action, canary (arm)" arm SAFE_STOP yes
} # gate rows

# gate-slot: tcp_accept_ring_row 30
gate_rows_foreign_canary_resume_drops_the_frame_arm() {
par_row foreign_canary_row "foreign: canary, resume drops the frame (arm)" arm
} # gate rows

# gate-slot: tcp_accept_ring_row 60
gate_rows_aarch64_thread_objects() {
par_row thread_objects_row "aarch64 thread objects"              arm qemu ok
} # gate rows

# gate-slot: orphan_row 30
gate_rows_aarch64_wait_by_handle() {
par_row wait_handle_row "aarch64 wait: by handle"          arm qemu ok
} # gate rows

# gate-slot: aarch64_ota_bad_update_rolls_back 20
gate_rows_aarch64_records_read_back_from_logd() {
# ── A bus error under a ring-3 driver ends that driver ──────────────────────
#
# captest holds fw_cfg's window. The row boots it with QEMU's own device
# tree, fw_cfg moved to 0x0b000000, where the machine decodes nothing: the
# load takes a synchronous external abort (ESR FSC 0x10). captest alone ends,
# with `HardwareError`, and logd goes on writing. With fw_cfg in its place
# the same load reads its signature, in every captest boot. TCG: the abort
# is the emulator's. Mutation: name FSC 0x10 `Access` (arch/aarch64/src/trap.rs).
bus_error_row() {
    printf "  %-26s" "aarch64: a bus error ends its task..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/bus-error" log dtb node=/fw-cfg@9020000
    rm -rf "${work:?}"; mkdir -p "$work"; log="$work/boot.log"; dtb="$work/hole.dtb"
    if ! a64_kbuild "qemu,captest-row"; then bad; echo "      aarch64 kernel (--features qemu,captest-row) did not build"; return; fi
    cp "$A64_IMG" "$work/kernel"
    if ! row_disk $AZOS_OUT/build/disk-aarch64-captest.img "$work/disk.img"; then
        bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-captest.img"; return
    fi
    "$QEMU_A64" --tcg -M "virt,gic-version=3,dumpdtb=$dtb" -cpu max,pauth=on -smp 4 -nographic >/dev/null 2>&1
    if ! fdtget "$dtb" "$node" compatible 2>/dev/null | grep -q fw-cfg || ! fdtput -t x "$dtb" "$node" reg 0 b000000 0 18; then
        bad; echo "      QEMU's device tree has no $node"; return
    fi
    par_ready
    "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$work/kernel" -dtb "$dtb" -no-reboot \
        -global virtio-mmio.force-legacy=false \
        -drive file="$work/disk.img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    OTAE2E_PID=$!
    local why=""
    if ! otae2e_wait "$log" "\[TRAP\] Killing user task '[^']*' \(tid [0-9]+\): |the read-only device answers" 240; then
        why="captest never read the window"
    elif ! grep -aqE '\[TRAP\] Killing user task .*: HardwareError' "$log"; then
        why="the load did not end captest with HardwareError"
    elif ! otae2e_wait "$log" '\[logd\] two periods on the volume' 180; then
        why="logd stopped writing: the bus error was not captest's alone"
    fi
    otae2e_stop
    otae2e_trap "$log" && why="the bus error stopped the kernel"
    if [ -n "$why" ]; then
        bad; echo "      $why:"; grep -aE 'CAPTEST\] reading|answers|TRAP\]|FATAL|PANIC' "$log" | tr -d '\r' | sed -n '1,8s|^|        |p'
        echo "      log kept: $log"; return
    fi
    ok; rm -rf "${work:?}"
}
par "aarch64: a bus error ends its task" bus_error_row
par "aarch64: records read back from logd" records_logd_row aarch64 pass
par "aarch64: records logd drops a stale sequence" records_logd_row aarch64 stale
par "aarch64: sealed security log verified" seclog_row aarch64 pass
} # gate rows

# gate-slot: aarch64_ota_bad_update_rolls_back 40
gate_rows_aarch64_reference_auditor_s_files_verified() {
par "aarch64: reference auditor's files verified" audref_row aarch64 pass
par "aarch64: reference auditor off" audref_row aarch64 off
} # gate rows

# gate-slot: aarch64_pkg_outdated_and_upgrade 10
gate_rows_aarch64_pkg_outdated_and_upgrade() {
    # covers: cmd:azpkg good
    par "aarch64: azpkg outdated and upgrade" pkgup_row aarch64 upgrade
} # gate rows

# gate-slot: aarch64_package_below_its_floor_refused 10
gate_rows_aarch64_package_below_its_floor_refused() {
    par "aarch64: package below its floor refused" pkgup_row aarch64 floor
} # gate rows

# gate-slot: aarch64_below_floor_control 10
gate_rows_aarch64_below_floor_control() {
    par "aarch64: below-floor control" pkgup_row aarch64 control
} # gate rows

# gate-slot: aarch64_package_removed_from_the_shell 10
gate_rows_aarch64_package_removed_from_the_shell() {
    par "aarch64: package removed from the shell" pkgup_row aarch64 remove
    par "aarch64: package removed from the shell, control" pkgup_row aarch64 keep
} # gate rows

# gate-slot: aarch64_watchdog_wired 50
gate_rows_aarch64_entropy_firmware_alone_seeds_the_pool() {
par "aarch64: entropy firmware alone seeds the pool" entropy_boot_row "aarch64: entropy firmware alone seeds the pool" aarch64 firmware
par "aarch64: entropy firmware removed canary" entropy_boot_row "aarch64: entropy firmware removed canary" aarch64 missing
par "aarch64: entropy assessed jitter alone seeds the pool" entropy_boot_row "aarch64: entropy assessed jitter alone seeds the pool" aarch64 jitter
par "aarch64: entropy jitter credit removed canary" entropy_boot_row "aarch64: entropy jitter credit removed canary" aarch64 mix
par "aarch64: entropy source-less boot reaches its deadline" entropy_boot_row "aarch64: entropy source-less boot reaches its deadline" aarch64 closed
par "aarch64: entropy source-less network suppression control" entropy_boot_row "aarch64: entropy source-less network suppression control" aarch64 open
} # gate rows

# gate-slot: selftests_off_row 20
gate_rows_boot_no_self_tests_by_default_arm() {
par -s "boot: no self-tests by default (arm)" selftests_off_row arm
} # gate rows

# gate-slot: opt_s_canary_row 310
gate_rows_hyp_bhb_row() {
# Spectre-BHB at EL2: hyp_mon.sh refuses an image with an indirect branch. The
# plain monitor builds; hyp-bhb-br-canary (a `br x0` in _hyp_sync_lower) is refused on that line.
hyp_bhb_row() {
    local label="$1" d t out diagnostic
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    d="$AZOS_OUT/build/hyp-bhb"; t="$AZOS_OUT/target/hyp-bhb"; mkdir -p "$d"
    if ! out="$(KCONFIG_CONFIG='' HYP_MON_TARGET_DIR="$t" \
            bash "$REPO_ROOT/tools/build/hyp_mon.sh" aarch64 "$d/plain.bin" 2>&1)"; then
        bad; echo "      the plain monitor was refused:"
        grep -E 'FAIL|error|^ +[0-9a-f]+:' <<<"$out" | sed -n '1,8s/^/      /p'; return
    fi
    if out="$(KCONFIG_CONFIG='' HYP_MON_TARGET_DIR="$t" \
            bash "$REPO_ROOT/tools/build/hyp_mon.sh" aarch64 "$d/canary.bin" hyp-bhb-br-canary 2>&1)"; then
        bad; echo "      the monitor with a br x0 in _hyp_sync_lower was accepted"; return
    fi
    diagnostic="$(a64_first_diagnostic "$out")"
    if [ -n "$diagnostic" ]; then
        bad; printf '      %s\n' "$diagnostic"
    elif grep -q 'hyp_mon BHB FAIL: indirect branch' <<<"$out" \
            && grep -qE '^ +[0-9a-f]+:[[:space:]]+br[[:space:]]+x0([[:space:]]|$)' <<<"$out"; then ok
    else bad; echo "      the canary variant did not build:"
        grep -E 'FAIL|error' <<<"$out" | sed -n '1,8s/^/      /p'; fi
}
host_job hyp_bhb_row "hyp: BHB no indirect branch at EL2 (build)"
# A device window takes any leaf already at its address, RAM included.
host_job host_canary_row "mmio: window over other memory canary" syscall-tests mmio-any-leaf-canary \
    a_device_window_over_another_frame_is_refused_whole
host_job mutant_row "hv (arm): block address from the linear map canary" a64-hv-block-pa-linear
host_job mutant_row "hv (arm): MMU-off word read stale canary" a64-hv-mmuoff-stale-read
host_job mutant_row "hv (arm): MMU-off words share a line canary" a64-hv-mmuoff-shared-granule

hyp_canary_build_row() {
    local label="$1" manifest="$REPO_ROOT/crates/core/hyp-mon/Cargo.toml"
    local dir="$AZOS_OUT/build/hyp-canary-matrix" feats out diagnostic rc failed=0
    printf "  %-26s" "${label}..."
    local canaries
    canaries="$(sed -nE 's/^(hyp-[a-z0-9-]+-canary) *=.*/\1/p' "$manifest")"
    if [ -z "$canaries" ]; then
        bad; echo "      no monitor canaries found in $manifest"; return
    fi
    # BHB has its own row because the post-link check must reject it.
    for feats in $canaries hyp-pin-off-canary,entry-count; do
        [ "$feats" = hyp-bhb-br-canary ] && continue
        rc=0
        out="$(KCONFIG_CONFIG="$AARCH64_CONFIG" HYP_MON_TARGET_DIR="$AZOS_OUT/target/hyp-canary-matrix" \
            bash "$REPO_ROOT/tools/build/hyp_mon.sh" aarch64 "$dir/$feats.bin" "$feats" 2>&1)" || rc=$?
        diagnostic="$(a64_first_diagnostic "$out")"
        if [ "$rc" -ne 0 ] || [ -n "$diagnostic" ]; then
            [ "$failed" = 1 ] || bad
            failed=1
            printf '      %s: %s\n' "$feats" "${diagnostic:-$out}"
        fi
    done
    [ "$failed" = 1 ] || ok
}
par -h -n 0 "hyp: monitor canaries build clean (arm)" hyp_canary_build_row "hyp: monitor canaries build clean (arm)"

hyp_gate_selftest_check() {
    local want="$5" last="${!#}" wait="${HYP_WAIT:-\[BOOT\] EL2: +monitor up}"
    checked=$((checked + 1))
    if ! grep -Eq -- "$wait" <<<"${last#!}" \
        || grep -Eq -- "$wait" <<<'[BOOT] EL2:        monitor up (abi 2, PEs 1)' \
        || { [ "$want" = canary ] && [[ "$last" != '!'* ]]; }; then
        echo "      $1: the stop condition does not require the final marker"
        failed=1
    fi
}
hyp_gate_selftest() (
    local label="$1" checked=0 failed=0 out
    printf "  %-26s" "${label}..."
    par() { hyp_gate_selftest_check "$@"; }
    gate_rows_hyp_monitor_up_invariants_arm
    gate_rows_hyp_host_s2_hole_arm
    gate_rows_hyp_r3_tsc_off_canary_arm
    if [ "$checked" != 6 ]; then
        echo "      expected 6 hyp monitor rows, saw $checked"
        exit 1
    fi
    [ "$failed" = 0 ] || exit 1
    bash() {
        case "$4" in
            hyp-mmu-off-canary) printf '%s\n' 'warning: first planted lint' 'warning: second planted lint' ;;
            hyp-pin-off-canary,entry-count) printf '%s\n' 'warning: planted lint in the cost variant' ;;
        esac
    }
    bad() { echo 'FAIL'; }
    ok() { echo 'PASS'; }
    out="$(hyp_canary_build_row "$label")"
    if [[ "$out" != *FAIL* || "$out" != *'hyp-mmu-off-canary: warning: first planted lint'* \
        || "$out" = *'second planted lint'* || "$out" != *'hyp-pin-off-canary,entry-count: warning:'* ]]; then
        builtin printf '\n      the build matrix did not reject and report the planted warnings\n%s\n' "$out"
        exit 1
    fi
)
hyp_gate_selftest_row() {
    if hyp_gate_selftest "hyp: gate self-test (arm)"; then ok; else bad; fi
}
par -h -n 0 "hyp: gate self-test (arm)" hyp_gate_selftest_row
host_job mutant_row "irq: its route tells nobody canary" its-route-tells-nobody
} # gate rows

# gate-slot: iommu_net_row_aarch64 30
gate_rows_aarch64_iommu_fail_open_canary() {
    par "aarch64 iommu: fail open canary" iommu_bail_row_aarch64 "aarch64 iommu: fail open canary" CANARY
} # gate rows

# gate-slot: ktest_row 20
gate_rows_generic_ktest_row() {
    # The images without the robot extension: the sensor numbers are reserved
    # and vacant (`effect_the_robot_sensor_numbers_are_reserved_and_vacant`) with
    # the board's I/O (the power monitor attached, arm) and without it (rv); the
    # rest of the list is the generic image's. `ci_robot_feats` sees no
    # `use-robot` and builds the generic configuration.
    generic_ktest_row() { # <label> <isa> <board I/O features: "" or ",board-io">
        local KTEST_FEATS="qemu,ktest$3"
        ktest_row "$1" "$2" "" ""
    }
    par "ktest, no robot extension, board I/O (arm)" generic_ktest_row "ktest, no robot extension, board I/O (arm)" arm ",board-io"
} # gate rows

# gate-slot: ktest_row 40
gate_rows_a64_ktest_5g_row() {
    # RAM past the first gigabyte the boot alias in TTBR1 maps: `virt` at 5 GiB is
    # 0x4000_0000..0x1_8000_0000, and `vmm::init` writes its page-table pages
    # into the top frames; `pmm_floor` widens the alias over the rest. The
    # canary leaves it narrow: the boot must fault in the linear map above the
    # first gigabyte, with no ktest plan.
    # Both on the ktest cell with the RAM ceiling over those 5 GiB: the cell's own is the RAM `make qemu` gives.
    a64_ram_5g_config() { # echoes the configuration
        mkdir -p "$CI_LOG_DIR"
        GATE_AARCH64_CONFIG="$ROBOT_AARCH64_CONFIG" gate_config_plus a64 ram-5g-arm CONFIG_FW_MEM_CEILING_MIB=6144
    }
    a64_ktest_5g_row() {
        local cfg; cfg="$(a64_ram_5g_config)" || { printf "  %-26s" "${1}..."; bad; echo "      could not raise the RAM ceiling"; return; }
        KTEST_QEMU_EXTRA="-m 5G" AARCH64_CONFIG="$cfg" ktest_row "$@"
    }
    par "ktest above 4 GiB (arm)" a64_ktest_5g_row "ktest above 4 GiB (arm)" arm "" "" "" \
        '^\[MM\] RAM detected via DTB: 0x40000000 - 0x180000000 \(5120 MiB\)$
^\[MM\] Boot maps extended over RAM up to 0x180000000 \(8 table pages\)$'
    a64_above_4g_canary_row() { # a64_above_4g_canary_row <label>
        local label="$1" why="" tag log kimg pid i=0
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$CI_LOG_DIR/ktest-${tag}.log"; kimg="$CI_LOG_DIR/kernel-ktest-${tag}"
        rm -f "$log" "$kimg"
        local cfg; cfg="$(a64_ram_5g_config)" || { bad; echo "      could not raise the RAM ceiling"; return; }
        AARCH64_CONFIG="$cfg" a64_kbuild "$KTEST_FEATS" || { bad; echo "      the ktest kernel did not build"; return; }
        a64_kernel_check || return
        cp "$A64_IMG" "$kimg"
        par_ready
        qemu_wait
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 -m 5G -nographic \
            -semihosting-config enable=on,target=native -kernel "$kimg" -append "canary=a64-boot-alias-narrow" \
            </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE 'FATAL|KERNEL PANIC|^1\.\.[0-9]' "$log" && break
            i=$((i + 1)); sleep 0.5
        done
        sleep 1
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
        if grep -aq '^1\.\.[0-9]' "$log"; then why="the ktest plan ran: the narrow boot alias did not break the boot"
        elif ! grep -aqE '^\[MM\] RAM detected via DTB: 0x40000000 - 0x180000000 \(5120 MiB\)$' "$log"; then why="the guest did not see 5120 MiB of RAM"
        elif grep -aq '^\[MM\] Boot maps extended' "$log"; then why="the canary did not keep the boot alias narrow"
        elif ! grep -aqE 'FATAL.*write.*0xffffff81[0-9a-f]{8}' "$log"; then why="no kernel fault in the linear map above the first gigabyte"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"
        grep -aE 'FATAL|^\[MM\]|KERNEL PANIC' "$log" | sed -n '1,8p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par "ktest above 4 GiB canary (arm)" a64_above_4g_canary_row "ktest above 4 GiB canary (arm)"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 50
gate_rows_ktest_17_cpus_arm() {
    par "ktest 17 cpus (arm)" ktest_17cpu_row "ktest 17 cpus (arm)" arm "" ""
} # gate rows

# gate-slot: ktest_row_bti 10
gate_rows_ktest_row_bti() {
    ktest_row_bti() { KCFG_TAG=bti KCFG_LINE="CONFIG_A64_BTI_ENFORCE=y" KCFG_GREP="CONFIG_A64_BTI_ENFORCE=y" ktest_row_cfgline "$@"; }
    par "ktest bti enforced (arm phase) (arm)" ktest_row_bti "ktest bti enforced (arm phase) (arm)" arm "" "" "" "$KTEST_BTI_RE"
} # gate rows

# gate-slot: ktest_row_poe 10
gate_rows_ktest_row_poe() {
    ktest_row_poe() { KTEST_SKIP_ISA=poe=probed-absent KCFG_TAG=poe KCFG_LINE="CONFIG_A64_POE_PROBE=y" KCFG_GREP="CONFIG_A64_POE_PROBE=y" ktest_row_cfgline "$@"; }
    par "ktest pt-protection poe (arm phase) (arm)" ktest_row_poe "ktest pt-protection poe (arm phase) (arm)" arm "" "" "" "$KTEST_POE_RE"
    par "ktest pt-protection poe lock skipped canary (arm phase) (arm)" ktest_row_poe "ktest pt-protection poe lock skipped canary (arm phase) (arm)" arm "" "+mm_pt_pool_is_write_protected mm_pt_pool_refuses_a_store_outside_a_window mm_pt_protection_is_recorded" "canary=pt-lock-skip"
} # gate rows

# gate-slot: ktest_row_pie 10
gate_rows_ktest_row_pie() {
    ktest_row_pie() { KCFG_TAG=pie KCFG_LINE="CONFIG_A64_S1PIE_PROBE=y" KCFG_GREP="CONFIG_A64_S1PIE_PROBE=y" ktest_row_cfgline "$@"; }
    ktest_row_pie_poe() { KTEST_SKIP_ISA=poe=probed-absent KCFG_TAG=pie-poe KCFG_LINE=$'CONFIG_A64_S1PIE_PROBE=y\nCONFIG_A64_POE_PROBE=y' KCFG_GREP="CONFIG_A64_POE_PROBE=y" ktest_row_cfgline "$@"; }
    par "ktest s1pie (arm phase) (arm)" ktest_row_pie "ktest s1pie (arm phase) (arm)" arm "" "" "" "$KTEST_PIE_RE"
    par "ktest s1pie with poe (arm phase) (arm)" ktest_row_pie_poe "ktest s1pie with poe (arm phase) (arm)" arm "" "" "" "$KTEST_PIE_RE"$'\n'"$KTEST_POE_RE"
    par "ktest s1pie skipped canary (arm phase) (arm)" ktest_row_pie "ktest s1pie skipped canary (arm phase) (arm)" arm "" "cfi_gcs_page_refuses_a_plain_store" "canary=s1pie-skip"
    par "ktest s1pie gcs rw canary (arm phase) (arm)" ktest_row_pie "ktest s1pie gcs rw canary (arm phase) (arm)" arm "" "cfi_gcs_page_refuses_a_plain_store" "canary=s1pie-gcs-rw"
} # gate rows

# gate-slot: ktest_row_ptsoft 20
gate_rows_ktest_pt_protection_soft_arm() {
    par "ktest pt-protection soft (arm)" ktest_row_ptsoft "ktest pt-protection soft (arm)" arm "" "" "" "$KTEST_PTSOFT_RE"
} # gate rows

# gate-slot: ktest_row_ptsoft 40
gate_rows_ktest_pt_protection_soft_leak_canary_arm() {
    par "ktest pt-protection soft leak canary (arm)" ktest_row_ptsoft "ktest pt-protection soft leak canary (arm)" arm "" "+mm_pt_pool_stays_read_only_between_writes mm_pt_pool_refuses_a_store_outside_a_window" "canary=pt-soft-leak"
} # gate rows

# gate-slot: ktest_row_coreoff 40
gate_rows_ktest_core_file_off_canary_arm() {
    par "ktest core file off canary (arm)" ktest_row_coreoff "ktest core file off canary (arm)" arm "" "$KTEST_CORE_OFF"
} # gate rows

# gate-slot: ktest_row_coreoff 100
gate_rows_ktest_hotplug_arm() {
    # TCR_EL1.HD keeps the dirty state (no other cell builds it), and the predictor barrier runs on every switch between Domains.
    local dirty=",CONFIG_A64_S1PIE_NEVER=y,CONFIG_A64_HW_DIRTY=y,CONFIG_PREDICTOR_BARRIER_ALL=y"
    par "ktest hardware dirty state (arm)" ktest_row "ktest hardware dirty state (arm)" arm "$dirty" "" "" '^\[KTEST\] hardware dirty state: a kernel store marked the leaf'
    par "ktest hardware dirty state canary (arm)" ktest_row "ktest hardware dirty state canary (arm)" arm "$dirty,kernel-store-unmarked-canary" "kernel_store_marks_the_leaf_where_the_cpu_keeps_state"
    local by_fault=",CONFIG_A64_S1PIE_NEVER=y,CONFIG_MM_HW_DIRTY=y,CONFIG_A64_HW_DIRTY=n,CONFIG_A64_DIRTY_FAULT=y"
    par "ktest dirty state by fault (arm)" ktest_row "ktest dirty state by fault (arm)" arm "$by_fault" "" "" '^\[KTEST\] dirty state by fault: a cleaned leaf was resolved once'
    par "ktest dirty state by fault canary (arm)" ktest_row "ktest dirty state by fault canary (arm)" arm "$by_fault,dirty-fault-ignored-canary" "dirty_fault_sets_cleaned_leaf"
    par "ktest hotplug (arm)" ktest_row_hotplug "ktest hotplug (arm)" arm "" "" "" '\[HOTPLUG\] cpu [0-9]+ offline'
    par "ktest hotplug grace period canary (arm)" ktest_row_hotplug "ktest hotplug grace period canary (arm)" arm "" "hotplug_stop_ends_a_grace_period" "canary=rcu-stop-holds-gp"
    par "ktest hotplug coming back canary (arm)" ktest_row_hotplug "ktest hotplug coming back canary (arm)" arm "" "hotplug_cpu_coming_back_is_waited_for" "canary=rcu-back-unseen"
    par "ktest hotplug stop window wake canary (arm)" ktest_row_hotplug "ktest hotplug stop window wake canary (arm)" arm "" "hotplug_deferred_wake_in_the_stop_window_runs" "canary=hotplug-wake-list-skip"
    par "ktest hotplug timer canary (arm)" ktest_row_hotplug "ktest hotplug timer canary (arm)" arm "" "hotplug_deadline_outlives_its_cpu" "canary=hotplug-timers-stay"
    par "ktest hotplug second stop watcher canary (arm)" ktest_row_hotplug "ktest hotplug second stop watcher canary (arm)" arm "" "hotplug_second_stop_watcher_comes_back" "canary=stop-peer-blind"
} # gate rows

# gate-slot: pi_heap_hold_row 30
gate_rows_ktest_hold_bound_lazy_owner_scan_canary_icount_arm() {
    par "ktest hold bound, lazy owner scan canary, -icount (arm)" owner_scan_hold_row "ktest hold bound, lazy owner scan canary, -icount (arm)" arm
} # gate rows

# gate-slot: ktest_cpu_row 10
gate_rows_ktest_cpu_row() {
    ktest_cpu_row() { # ktest_cpu_row <QEMU -cpu> <ktest_row args...>
        local cpu="$1"; shift
        KTEST_QEMU_EXTRA="-cpu $cpu" ktest_row "$@"
    }
    par "ktest spin fallback (arm, cortex-a53)" ktest_cpu_row cortex-a53 \
        "ktest spin fallback (arm, cortex-a53)" arm "" "" "" "$KTEST_SPIN_A53_RE"
    # Spectre-BHB: cortex-a72 needs the k=8 loop. `-cpu max` has CSV2_3 (not
    # affected), where the vectors canary would not discriminate.
    par "ktest bhb loop (arm, cortex-a72)" ktest_cpu_row cortex-a72 \
        "ktest bhb loop (arm, cortex-a72)" arm "" "" "" \
        '\[MITIGATE\] spectre_v2=[a-z0-9-]+ ssb=[a-z0-9-]+ bhb=mitigated .*bhb_clear=loop k=8\)'
    par "ktest bhb vectors canary (arm, cortex-a72)" ktest_cpu_row cortex-a72 \
        "ktest bhb vectors canary (arm, cortex-a72)" arm ",a64-bhb-vectors-skip-canary" "a64_bhb_clear_is_installed_on_every_cpu"
    par "ktest bhb guest exit canary (arm, cortex-a72)" ktest_cpu_row cortex-a72 \
        "ktest bhb guest exit canary (arm, cortex-a72)" arm ",a64-bhb-guest-exit-skip-canary" "a64_bhb_guest_exit_clear_on_every_cpu"
} # gate rows

# gate-slot: ktest_ttas_row 20
gate_rows_ktest_spinlock_ttas_canary_arm() {
    par "ktest spinlock ttas canary (arm)" ktest_ttas_row "ktest spinlock ttas canary (arm)" arm
} # gate rows

# gate-slot: ktest_rtc_row 30
gate_rows_ktest_rcu_callbacks_off_the_rt_cpus_arm() {
    par "ktest rcu callbacks off the RT cpus (arm)" ktest_rtc_row "ktest rcu callbacks off the RT cpus (arm)" arm "" "" "$KTEST_RTC_RE"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 130
gate_rows_core_file_a_fault_arm() {
    par "core file: a fault (arm)" core_fault_row "core file: a fault (arm)" arm whole
    par "core file: a fault, cut at the budget (arm)" core_fault_row "core file: a fault, cut at the budget (arm)" arm cut
    par "core file: a fault, core off canary (arm)" core_fault_row "core file: a fault, core off canary (arm)" arm off
} # gate rows

# gate-slot: behave_engine_row 20
gate_rows_robot_engine_switch_canary_arm() {
    par_row -s behave_engine_row "robot: engine switch canary (arm)" arm behave-smoke,behave-switch FAIL
} # gate rows

# gate-slot: lat_wake_row 30
gate_rows_lat_aarch64_wake_up_under_load() {
    par_row -s lat_wake_row "lat: aarch64 wake-up under load" arm "qemu,lat-smoke" PASS
    par_row -s lat_wake_row "lat: aarch64 masked-window canary" arm "qemu,lat-canary" CANARY
    par_row -s lat_wake_row "lat: aarch64 periodic-arm canary" arm "qemu,oneshot-canary" PERIODIC
} # gate rows

# gate-slot: a64clk_tick_row 20
gate_rows_a64clk_cntvoff_row() {
    a64clk_cntvoff_row() {
        local label="aarch64: one clock under CNTVOFF"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if ! a64_kbuild "qemu,a64clk-cntvoff-canary,captest-row"; then
            bad; echo "      the aarch64 kernel (--features qemu,a64clk-cntvoff-canary) did not build"; return
        fi
        local log="$CI_LOG_DIR/a64clk-cntvoff.log"; rm -f "$log"
        local kimg="$CI_LOG_DIR/a64clk-cntvoff.img" disk="$CI_LOG_DIR/a64clk-cntvoff-disk.img"
        cp "$A64_IMG" "$kimg"; row_disk $AZOS_OUT/build/disk-aarch64-captest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-captest.img"; return; }
        # `virtualization=on`: the kernel enters at EL2 and `_azos_drop_to_el1`
        # is what leaves CNTVOFF_EL2 nonzero under the canary feature.
        par_ready
        "$QEMU_A64" -M virt,gic-version=3,virtualization=on -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 90 ]; do
            grep -aqF "CAPTEST] ALL PASSED" "$log" 2>/dev/null && break
            grep -aqE "CAPTEST\]  FAIL" "$log" 2>/dev/null && break
            grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$kimg" "$disk"
        if ! grep -aqF "Entered at: EL2" "$log"; then
            bad; echo "      the kernel did not enter at EL2, so the offset was never set — log kept: $log"; return
        fi
        if grep -aqE "CAPTEST\]  FAIL|AARCH64-TRAP\] unhandled" "$log" \
            || ! grep -aqF "[CAPTEST] sensorts: IMU and RANGE stamped, ODOM and ENCODER stamped or not ready, samples within bound and monotonic" "$log" \
            || ! grep -aqF "[CAPTEST] ALL PASSED" "$log"; then
            bad; echo "      kernel stamps and the vDSO clock disagree under CNTVOFF_EL2 != 0:"
            grep -aE "CAPTEST\]  FAIL|CAPTEST\] sensorts" "$log" | tr -d '\r' | sed -n 1,6p | sed 's|^|        |'
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "aarch64: one clock under CNTVOFF" a64clk_cntvoff_row
} # gate rows

# gate-slot: soak_row 40
gate_rows_soak_arm() {
    par_row -s soak_row "soak (arm)" arm
} # gate rows

# gate-slot: stall_row 20
gate_rows_stall_attach_arm() {
    par_row stall_row "stall attach (arm)" arm
} # gate rows

# gate-slot: stall_row 50
gate_rows_stall_attach_broken_canary_arm() {
    par_row stall_row "stall attach broken canary (arm)" arm broken
} # gate rows

# gate-slot: preset_boot_pb_preset_aarch64_hvf 10
gate_rows_preset_boot_pb_preset_aarch64_hvf() {
    par -s "preset boot: $pb_preset aarch64 (hvf)" preset_boot_row "$pb_preset" aarch64 hvf
} # gate rows

# gate-slot: preset_boot_generic_aarch64_hvf_canary 10
gate_rows_preset_boot_generic_aarch64_hvf_canary() {
par -s "preset boot: generic aarch64 (hvf) canary" preset_boot_row generic aarch64 hvf canary
} # gate rows

# gate-slot: clock_scale_row 10
gate_rows_clock_scale_row() {
# A timeout in TIMER_FREQ ticks against the raw counter (ktest
# clock_timeout_holds_against_counter), at a counter rate that is not TIMER_FREQ:
# the host's under HVF, a Pi 3's under TCG. canary=clock-scale-skip takes the
# counter for the clock, so the same test must read long there.
clock_scale_row() { # clock_scale_row <label> <hvf|tcg> <extra cpu options> <pass|fail>
    local label="$1" accel="$2" cpuopt="$3" verdict="$4" want="^ok [0-9]+ - clock_timeout_holds_against_counter$"
    printf "  %-26s" "${label}..."
    if [ "$accel" = hvf ] && ! hvf_host; then skip_row; echo "skipped (this host has no HVF)"; return; fi
    mkdir -p "$CI_LOG_DIR"
    a64_kbuild "$KTEST_FEATS" || { bad; echo "      aarch64 --features $KTEST_FEATS did not build"; return; }
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/clock-$tag.log" kimg="$CI_LOG_DIR/clock-$tag.img"
    local -a app=(); [ "$verdict" = fail ] && { app=(-append "canary=clock-scale-skip"); want="^not ok [0-9]+ - clock_timeout_holds_against_counter"; }
    rm -f "$log"; cp "$A64_IMG" "$kimg"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -accel "$accel" -cpu "max,pauth=on$cpuopt" -smp 2 -nographic \
        -semihosting-config enable=on,target=native -kernel "$kimg" ${app[@]+"${app[@]}"} </dev/null >"$log" 2>&1 &
    local pid=$! i=0
    {
        while [ "$i" -lt 240 ] && kill -0 "$pid"; do
            tr -d '\r' <"$log" | grep -aE "^(not )?ok [0-9]+ - clock_timeout_holds_against_counter" >/dev/null && break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid"; wait "$pid"
    } 2>/dev/null
    rm -f "$kimg"
    if tr -d '\r' <"$log" | grep -aE "$want" >/dev/null; then
        ok; tr -d '\r' <"$log" | grep -a '^# clock:' | sed 's/^/      /'; rm -f "$log"
    else
        bad; echo "      wanted: $want"; tr -d '\r' <"$log" | grep -aE '^# clock:|clock_timeout|KERNEL PANIC' | sed 's/^/        /'
        echo "      log kept: $log"
    fi
}
par "aarch64 clock: timeout holds (hvf)" clock_scale_row "aarch64 clock: timeout holds (hvf)" hvf "" pass
par "aarch64 clock: unscaled reads long (hvf)" clock_scale_row "aarch64 clock: unscaled reads long (hvf)" hvf "" fail
par "aarch64 clock: timeout holds (19.2 MHz)" clock_scale_row "aarch64 clock: timeout holds (19.2 MHz)" tcg ",cntfrq=19200000" pass
par "aarch64 clock: unscaled reads long (19.2 MHz)" clock_scale_row "aarch64 clock: unscaled reads long (19.2 MHz)" tcg ",cntfrq=19200000" fail
} # gate rows

# gate-slot: nvme_reset_row 12
gate_rows_iommu_a_second_nvme_is_blocked_aarch64() {
    par "iommu: a second NVMe is blocked (aarch64)" nvme_iommu2_row aarch64 PASS
    par "iommu: second NVMe fail open canary (aarch64)" nvme_iommu2_row aarch64 CANARY
} # gate rows

# gate-slot: iommu_net_row_aarch64 31
gate_rows_iommu_pool_row_aarch64() {
    iommu_pool_row_aarch64() { # iommu_pool_row_aarch64 <label> <PASS|CANARY> [virtio: a virtio-iommu, not the SMMU]
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke" cfg machine=iommu=smmuv3 flavour=smmuv3 UNIT_DEV=""
        [ "${3:-}" != virtio ] || { machine=highmem=on; flavour=virtio-iommu; UNIT_DEV=virtio-iommu-pci; feats="$feats,iommu-virtio"; }
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        cfg="$(gate_config_plus a64 iommu-pool-aarch64-$expect CONFIG_DEVICE_FAIL_CLOSED=y CONFIG_IOMMU_DOMAINS=1)" \
            || { bad; echo "      no aarch64 Kconfig with DEVICE_FAIL_CLOSED=y and IOMMU_DOMAINS=1 (row not run)"; return; }
        local AARCH64_CONFIG="$cfg"
        a64_kbuild "$feats" || { bad; echo "      $feats aarch64 kernel ($cfg) did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/iommu-pool-aarch64-$flavour-$expect.log" SECOND_NIC=1 BOOT_CANARY=""
        [ "$expect" = CANARY ] && BOOT_CANARY=iommu-fail-open
        pci_net_dhcp_boot_aarch64 "$log" "$machine"
        iommu_pool_verdict "$log" "$flavour" "$expect" "AARCH64-TRAP\] unhandled"
    }
    par "aarch64 iommu: virtio-iommu confines" iommu_pool_row_aarch64 "aarch64 iommu: virtio-iommu confines" PASS virtio
    par "aarch64 iommu: a function past the domain pool is blocked" iommu_pool_row_aarch64 "aarch64 iommu: a function past the domain pool is blocked" PASS
    par "aarch64 iommu: domain pool fail open canary" iommu_pool_row_aarch64 "aarch64 iommu: domain pool fail open canary" CANARY
} # gate rows

# gate-slot: iommu_net_row_aarch64 33
gate_rows_aarch64_iommu_smmuv3_starts_open_canary() {
    par "aarch64 iommu: smmuv3 starts open canary" iommu_boot_row_aarch64 "aarch64 iommu: smmuv3 starts open canary" CANARY
} # gate rows

# gate-slot: preset_boot_generic_aarch64_hvf_canary 40
gate_rows_ram_sweep_aarch64() {
    for ram_mib in min 128 512 1024 3072 4096 6144 16384 below-min; do
        par -s "ram sweep: aarch64 $ram_mib" preset_boot_row generic aarch64 tcg "" "$ram_mib"
    done
} # gate rows

# gate-slot: aarch64_kernel_build 10
gate_rows_aarch64_kernel_build() {
if ci_row_begin "aarch64 kernel (build)"; then
printf "  %-26s" "aarch64 kernel (build)..."
# `env -u RUSTFLAGS`, NOT `RUSTFLAGS=""` like the arch-crate row above: cargo
# gives an environment RUSTFLAGS — even an empty one — precedence over
# `build.rustflags`, so `RUSTFLAGS=""` silently drops the linker script and the
# link fails on `undefined symbol: _stack_end`. (Written that way first, 21 Sep.)
local a64k_out a64k_diagnostic a64k_rc=0
a64k_out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$AARCH64_CONFIG" "$CARGO" build --release --target aarch64-unknown-none-softfloat \
        -p azos_kernel \
        --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' 2>&1)" || a64k_rc=$?
a64k_diagnostic="$(a64_first_diagnostic "$a64k_out")"
if [ "$a64k_rc" -eq 0 ] && [ -z "$a64k_diagnostic" ] && [ -f "$A64_KERNEL" ]; then
    # ── ELF → arm64 Image (task 1) ──────────────────────────────────────────
    # `boot.S`'s `_start` opens with the 64-byte arm64 Linux boot-protocol
    # header (Documentation/arch/arm64/booting.rst); a flat `objcopy -O
    # binary` of the ELF reproduces that header at file offset 0, which is
    # what QEMU's `-kernel` loader and U-Boot `booti` both recognise as an
    # Image (as opposed to a bare ELF `-kernel` load, where x0 is always 0 —
    # established empirically this task, not assumed).
    A64_OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    if [ -x "$A64_OBJCOPY" ] && python3 tools/lint/a53_843419.py --quiet "$A64_KERNEL" \
       && "$A64_OBJCOPY" -O binary "$A64_KERNEL" "$A64_IMG" 2>/dev/null \
       && [ -f "$A64_IMG" ]; then
        # No --features: an empty `.features`, as `kbuild ""` writes.
        builtin printf '\n' >"${A64_IMG}.features"
        # Header sanity, independent of a QEMU boot: magic, code0, image_size
        # and text_offset against the ELF (tools/gate/image_header.py; riscv64's
        # twin is `image_header_row`).
        if a64_hdr="$(python3 tools/gate/image_header.py arm "$A64_KERNEL" "$A64_IMG" 2>&1)"; then
            ok
        else
            bad; printf '%s\n' "$a64_hdr" | sed 's|^|      |'
        fi
    else
        bad; echo "      llvm-objcopy not found or ELF -> .img failed: $A64_OBJCOPY"
    fi
else
    bad; echo "      the aarch64 kernel did NOT build"
    printf '%s\n' "${a64k_diagnostic:-$a64k_out}"
fi
else
    # Skipped (CI_TIER=rows): the rows below still boot this kernel, the
    # default feature set. A deferred build of the same set, made only if one
    # of them is kept (see ci_kb_defer).
    a64_kbuild "" || true
fi; ci_row_end
} # gate rows

# gate-slot: ktest_row_kasan 10
gate_rows_ktest_row_kasan_arch_aarch64() {
    # Kconfig A64_VA_48: the whole run on a kernel that walks four levels.
    ktest_row_va48() { KCFG_TAG=va48 KCFG_LINE="CONFIG_A64_VA_48=y" KCFG_GREP="CONFIG_A64_VA_48=y" ktest_row_cfgline "$@"; }
    par "ktest 48-bit addresses (arm)" ktest_row_va48 "ktest 48-bit addresses (arm)" arm "" "" "" ""
    # Kconfig RAS_USER_COPY: the kernel's read of a page no memory answers for fails, and the kernel goes on.
    ktest_row_ras_copy() { KCFG_TAG=rascopy KCFG_LINE="CONFIG_RAS_USER_COPY=y" KCFG_GREP="CONFIG_RAS_USER_COPY=y" ktest_row_cfgline "$@"; }
    par "ktest user copy given up (arm)" ktest_row_ras_copy "ktest user copy given up (arm)" arm "" "" "" '^ok [0-9]+ - ras_user_copy_is_given_up$'
} # gate rows
