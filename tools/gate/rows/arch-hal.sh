# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: host_cfg_row 45
gate_rows_aarch64_kernel_boots_gicv2_arch_hal() {
host_job mutant_row "uefi: PCI offset canary" pci-offset-ignored
host_job mutant_row "uefi: PCI window guessed canary" pci-window-guessed
host_job mutant_row "uefi: PSCI conduit canary" arm-conduit-swapped
host_job mutant_row "uefi: redistributor form canary" arm-gicr-form-dropped
host_job mutant_row "uefi: damaged table canary" acpi-damage-is-absence
host_job mutant_row "uefi: device over RAM canary" acpi-device-over-ram
host_job mutant_row "uefi: MADT length canary" madt-length-lie-ignored
host_job mutant_row "uefi: firmware seed kept canary" efi-seed-overwritten
host_job mutant_row "uefi: one seed for two uses canary" efi-seeds-shared
host_job mutant_row "uefi: drawn kaslr-seed replaces the firmware one canary" efi-kaslr-seed-kept
host_job mutant_row "uefi: ids past the SMMU canary" iort-smmu-skipped
host_job mutant_row "uefi: IORT count canary" iort-count-trusted
host_job mutant_row "uefi: IORT overlap canary" iort-overlap-accepted
host_job mutant_row "uefi: arm TPM named by ACPI untold canary" acpi-tpm-untold-arm
host_job mutant_row "uefi: riscv64 TPM named by ACPI untold canary" acpi-tpm-untold-riscv
host_job mutant_row "uefi: damaged TPM2 table untold canary" acpi-tpm-needs-a-sound-table
host_job mutant_row "uefi: one gap too many canary" acpi-gaps-too-few
host_job mutant_row "uefi: missing names unread canary" dtb-leaves-out-nothing
host_job host_canary_row "uefi: runtime memory given away canary" uefi-tests runtime-is-free-canary firmware_memory_kept
host_job host_canary_row "uefi: lowest place canary" uefi-tests place-lowest-canary every_place_drawn
} # gate rows

# gate-slot: arch_cfg_lint_ratchet 10
gate_rows_arch_cfg_lint_ratchet() {
# Arch contract lint (tools/lint/arch_cfg_lint.py): every `cfg(target_arch)` in
# shared code needs an else branch or a `compile_error!`, or a new ISA
# compiles with that code silently gone (a riscv64/aarch64 pair is not an
# else). Ratchet: per-file counts in tools/lint/arch_cfg_lint.baseline may only
# fall. The row also runs the lint's own canaries (`--self-test`): a new
# violation must fail, a fixed one pass, a malformed baseline error out.
if ci_row_begin "arch cfg lint (ratchet)"; then
printf "  %-26s" "arch cfg lint (ratchet)..."
if acl_out="$(python3 "${REPO_ROOT}/tools/lint/arch_cfg_lint.py" --self-test 2>&1)" \
   && acl_out="$(python3 "${REPO_ROOT}/tools/lint/arch_cfg_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$acl_out" | sed 's/^/      /'
fi
fi; ci_row_end

# MMIO accessor lint (tools/lint/mmio_accessors.py): on every ISA a raw volatile
# access, a register trait outside the driver kit and arch/, and a driver's direct
# azos_arch_api::mmio call are counted by hand or they fail, so a driver reaches
# its registers through azos_drvkit::Mmio. Also its canaries (`--self-test`).
if ci_row_begin "mmio accessors lint"; then
printf "  %-26s" "mmio accessors lint..."
if mal_out="$(python3 "${REPO_ROOT}/tools/lint/mmio_accessors.py" --self-test 2>&1)" \
   && mal_out="$(python3 "${REPO_ROOT}/tools/lint/mmio_accessors.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$mal_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: boot_seq_lint_ratchet 10
gate_rows_boot_seq_lint_ratchet() {
# Boot sequence lint (tools/lint/boot_seq_lint.py): the common early-boot steps
# (console, firmware table, memory map, page tables, W^X/NX, guards, heap, ...)
# run from boot::early_main, not from each ISA's boot_hooks.rs, unless a
# `// boot-seq:` comment says why that ISA runs one elsewhere; a step present
# in neither is lost. Ratchet in tools/lint/boot_seq_lint.baseline. The row also
# runs the lint's own canaries (`--self-test`).
if ci_row_begin "boot seq lint (ratchet)"; then
printf "  %-26s" "boot seq lint (ratchet)..."
if bsl_out="$(python3 "${REPO_ROOT}/tools/lint/boot_seq_lint.py" --self-test 2>&1)" \
   && bsl_out="$(python3 "${REPO_ROOT}/tools/lint/boot_seq_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$bsl_out" | sed -n 1,10p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: elfperm_row 20
gate_rows_elf_user_images_one_mapping_per_page() {
# User images only: a kernel ELF the x86_64 rows copy into build/
# (kernel-x86_64*.elf) is a PIE whose .dynamic sits in the .data.ro_after_init
# pages (arch/x86_64/boot/linker-x86_64.ld), which the boot seals read-only.
if ci_row_begin "elf: user images, one mapping per page"; then
    printf "  %-26s" "elf: user images, one mapping per page..."
    if epp_out="$(python3 "${REPO_ROOT}/tools/lint/elf_page_perms.py" --self-test 2>&1)" \
       && epp_out="$(python3 "${REPO_ROOT}/tools/lint/elf_page_perms.py" $(ls $AZOS_OUT/build/*.elf $AZOS_OUT/build/aarch64/*.elf | grep -v '/kernel-[^/]*\.elf$') 2>&1)" \
       && epp_out="$(python3 "${REPO_ROOT}/tools/lint/a53_843419.py" $AZOS_OUT/build/aarch64/*.elf 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$epp_out" | sed -n 1,8p | sed 's/^/      /'
    fi
    ci_row_end
fi

# The image contract: every user image the build makes is a static PIE whose
# only dynamic relocations are its ISA's R_*_RELATIVE into writable segments,
# so the loader may place it at another base (tools/lint/elf_relocs.py --pie;
# the loader's own refusal is `elf_bounds::check_relocs`, host rows below). The self-test is the
# canary: each rule finds its crafted image. Not held to it: the kernels and
# the Linux images (lxhello, linux_rt).
if ci_row_begin "elf: user images may be relocated"; then
    printf "  %-26s" "elf: user images may be relocated..."
    if erl_out="$(python3 "${REPO_ROOT}/tools/lint/elf_relocs.py" --self-test 2>&1)" \
       && erl_out="$(python3 "${REPO_ROOT}/tools/lint/elf_relocs.py" --pie $(ls $AZOS_OUT/build/*.elf $AZOS_OUT/build/aarch64/*.elf $AZOS_OUT/build/x86_64/*.elf 2>/dev/null | grep -vE '/(size-)?kernel-[^/]*\.elf$|/(lxhello|linux_rt)\.elf$') 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$erl_out" | sed -n 1,8p | sed 's/^/      /'
    fi
    ci_row_end
fi
} # gate rows

# gate-slot: host_cfg_row 50
gate_rows_lazy_fp_stale_slot_tag_canary() {
# A shootdown during an ASID rollover: every place it can fall between the reset's stores.
host_job host_canary_row "tlb: rollover table open canary" arch-api-tests tlb-reset-open-canary rollover_hides_no_hart
host_job host_canary_row "tlb: rollover unseen canary" arch-api-tests tlb-reset-unseen-canary rollover_hides_no_hart

# The user FP state machine every ISA shares (arch/api/src/lazy_fp.rs): each
# canary puts back the hole one test of arch-api-tests `lazy_fp` closes.
# `its-first-only-canary`: with two ITSes every function goes to the first (`its_layout::msi_map_device`).
host_job host_canary_row "its: first ITS only canary" arch-api-tests its-first-only-canary function_reaches_its_own_its
host_job host_canary_row "lazy fp: stale slot tag canary" arch-api-tests lazy-fp-stale-tag-canary a_reused_slot_starts_from_the_initial_state
host_job host_canary_row "lazy fp: snapshot registers canary" arch-api-tests lazy-fp-snapshot-regs-canary a_snapshot_reads_the_registers_only_where_the_state_is_live
host_job host_canary_row "lazy fp: exec discard canary" arch-api-tests lazy-fp-discard-canary an_exec_discards_the_state
host_job host_canary_row "lazy fp: kernel take drop canary" arch-api-tests lazy-fp-drop-canary the_kernel_takes_a_live_state_only_after_saving_it
host_job host_canary_row "lazy fp: adopt load canary" arch-api-tests lazy-fp-adopt-load-canary a_fork_child_adopts_without_loading
host_job host_canary_row "lazy fp: user enable canary" arch-api-tests lazy-fp-keep-enabled-canary the_switch_out_disables_the_frame_of_the_first_use
host_job host_canary_row "lazy fp: clean state save canary" arch-api-tests lazy-fp-clean-save-canary a_state_nobody_wrote_is_not_saved
host_job host_canary_row "lazy fp: exited task canary" arch-api-tests lazy-fp-freed-canary a_task_that_has_exited_is_not_written
host_job host_canary_row "lazy fp: acquire canary" arch-api-tests lazy-fp-acquire-canary the_next_task_s_state_is_loaded_before_it_runs
host_job host_canary_row "lazy fp: replace area canary" arch-api-tests lazy-fp-replace-area-canary a_replaced_state_reaches_the_area_and_the_live_registers
host_job host_canary_row "lazy fp: scrub canary" arch-api-tests lazy-fp-scrub-canary a_released_state_is_scrubbed
# Partitions and time protection (arch/api/src/qos.rs, arch/*/src/ext/qos.rs,
# crates/core/sched/src/timeprot.rs, boot_admission::partition_step): each
# canary puts back one hole its test closes. The pass rows are the suites in
# "host suites: all listed"; the hardware paths no machine here runs are
# tools/lint/hw_rows_pending.tsv.
host_job host_canary_row "qos: unfit tag masked canary" arch-api-tests qos-tag-masked-canary unfit_tag_is_refused
host_job host_canary_row "qos: rdt clos unchecked canary" arch-tests rdt-clos-unchecked-canary rdt_tag_refuses_past_max
host_job mutant_row "arch-hal: lpi tables pending unchecked canary" lpi-tables-pending-unchecked
host_job mutant_row "arch-hal: lpi tables whole register canary" lpi-tables-whole-register
host_job mutant_row "asid: first entry walks unordered canary" first-entry-unordered
host_job mutant_row "asid: riscv64 root walks unordered canary" rv-root-walks-unordered
host_job host_canary_row "qos: cbqri status ignored canary" arch-tests cbqri-status-ignored-canary cbqri_failed_request_refuses
host_job host_canary_row "qos: mpam trapped probe canary" arch-tests mpam-probe-trap-ignored-canary mpam_trapped_probe_is_absent
host_job host_canary_row "irq: ITS BASER readback canary" arch-api-tests its-baser-no-readback-canary readonly_page_refused
host_job host_canary_row "irq: ITS DeviceID range canary" arch-api-tests its-devid-skip-canary geometry_checks_device_id
host_job host_canary_row "irq: ITS free before sync canary" arch-api-tests its-free-before-sync-canary teardown_waits_before_release
host_job host_canary_row "irq: ITS stalled queue canary" arch-api-tests its-stalled-skip-canary stalled_queue_refused
# A ring-3 driver's vectors are events of its own function's table.
host_job host_feature_row "irq: ITS one event per vector" arch-api-tests "" one_event_per_vector
host_job mutant_row "irq: ITS event asked twice canary" its-event-asked-twice
host_job host_canary_row "irq: ITS pending LPI canary" arch-api-tests its-lpi-pending-skip-canary pending_lpi_blocks_release
host_job host_canary_row "irq: ITS LPI disable canary" arch-api-tests its-lpi-disable-skip-canary lpi_disabled_before_discard
} # gate rows

# gate-slot: host_cfg_row 700
gate_rows_trap_expected_kernel_fault_model() {
host_job host_feature_row "trap: expected kernel fault (model)" trap-tests ktest an_armed_kernel_fault_resumes_at_its_target_once
# The foreign-ABI family's return work, written once for every ISA
# (kernel/src/trap/foreign.rs): reflect and resume on a fake frame. The canary
# validates a resumed frame and never loads it.
host_job host_group_row "trap: foreign reflect and resume" trap-tests foreign_tests::
# Kconfig A64_VA_48: what each input range walks, and how far the boot tables reach in it.
host_job host_feature_row "aarch64 va: wide range adds a level" arch-tests "" wide_range_adds_a_level
host_job host_feature_row "aarch64 va: boot tables stop" arch-tests "" boot_tables_stop_three_levels
host_job mutant_row "aarch64 va: boot reach whole range canary" a64-boot-reach-whole-range
# RAM the firmware did not name: the boot stops, or takes Kconfig's and checks it.
host_job host_group_row "boot: RAM nobody named" arch-api-tests memory_source::
host_job mutant_row "boot: unnamed RAM assumed canary" ram-unnamed-assumed
host_job mutant_row "boot: assumed RAM unchecked canary" ram-assumed-unvetted
# Jitter on a slow clock is credited from the core's cycles; a sleep with user memory open is reported.
host_job host_feature_row "entropy: jitter counts core cycles" crypto-tests "" slow_clock_credits_core_cycles
host_job host_feature_row "lockdep: sleep in a user window" sync-tests "" sleep_in_user_window_reported
host_job mutant_row "lockdep: user window ignored canary" lockdep-window-ignored
host_job host_feature_row "lockdep: switch in a user window" sync-tests "" switch_in_user_window_reported
host_job mutant_row "lockdep: window switch ignored canary" lockdep-switch-window-ignored
host_job mutant_row "lockdep: planted window reported canary" lockdep-planted-window-reported
host_job host_feature_row "trap: integrity kill is recorded" trap-tests "" integrity_kill_is_recorded
host_job mutant_row "trap: integrity kill unrecorded canary" fault-integrity-unrecorded
# A memory error the kernel's copy out of a user's frame meets ends the copy, not the kernel.
host_job host_group_row "ras: a user copy given up" trap-tests hw_error_fails_user_copy
host_job mutant_row "ras: copy not given up canary" ras-copy-not-given-up
host_job mutant_row "ras: copy without address canary" ras-copy-without-address
host_job host_feature_row "uaccess: bad user byte fails reads" syscall-tests "" bad_user_byte_fails_reads
host_job mutant_row "uaccess: lost copy unseen canary" ras-copy-loss-unseen
host_job host_canary_row "trap: foreign resume skips the load canary" trap-tests foreign-resume-skips-load-canary \
    a_resume_loads_the_frame_it_names
host_job mutant_row "time: deadline early on a long uptime canary" scale-inverse-truncated
} # gate rows

# gate-slot: host_cfg_row 705
gate_rows_boot_checks_canaries() {
# The aarch64 boot checks (arch/aarch64/src/ext/boot_checks.rs), the stage-2 overlap
# refusal and the per-VM guest clock epoch (arch/aarch64/src/ext/hv): each canary puts back one
# hole its test closes.
host_job host_canary_row "boot checks: unparsed DMA walked canary" arch-tests boot-dma-parsed-canary unknown_dma_requires_override
host_job host_canary_row "boot checks: failed map cleaned up canary" arch-tests boot-map-cleanup-canary mapping_cleanup_requires_ownership
host_job host_canary_row "boot checks: TTBR0 restore unchecked canary" arch-tests boot-ttbr0-restore-canary ttbr0_requires_both_writes
host_job host_canary_row "boot checks: SIMD ticks unchecked canary" arch-tests boot-simd-ticks-canary simd_requires_local_ticks
host_job host_canary_row "kstack: no overflow stack refused canary" arch-tests kstack-ovf-open-canary cpu_without_stack_is_refused
host_job host_canary_row "hv: stage-2 overlap overwrites canary" arch-tests s2-overlap-overwrite-canary range_overlap_preserves_existing_leaf
host_job host_canary_row "hv: VM clock epoch per entrant canary" arch-tests vmclock-epoch-canary concurrent_entries_share_epoch
} # gate rows

# gate-slot: host_cfg_row 730
gate_rows_trap_a_refusal_in_the_personality_s_words() {
host_job host_group_row "trap: a refusal in the personality's words" trap-tests a_refused_personality_call_answers_in_its_words
host_job host_canary_row "trap: refusal in the native word canary" trap-tests personality-refusal-native-word-canary \
    a_refused_personality_call_answers_in_its_words
} # gate rows

# gate-slot: opt_s_canary_row 270
gate_rows_cfi_missing_landing_pad_canary() {
host_job host_canary_row "cfi: missing landing pad canary" cfi-tests pad-canary \
    entry_asm_has_a_pad_at_every_global_entry
host_job host_canary_row "cfi: key mix canary" cfi-tests key-canary \
    every_key_source_moves_both_words
host_job mutant_row "aarch64 bhb: unlisted core safe canary" a64-bhb-unlisted-core-safe
host_job mutant_row "aarch64 bhb: safe MIDR ignores the part canary" a64-bhb-safe-midr-any-part
host_job mutant_row "aarch64 bhb: firmware not-required counts canary" a64-bhb-fw-not-required-counts
host_job mutant_row "aarch64 bhb: firmware-only cores dropped canary" a64-bhb-firmware-only-dropped
} # gate rows

# gate-slot: lazy_host_row 190
gate_rows_x86_bhb_guest_loop_canary() {
# No QEMU row runs the BHB-clearing loop or the eIBRS RSB fill (TCG has no eIBRS):
# a guest takes the short loop; the lean syscall entry skips the loop; a PBRSB
# part loses its RSB fill.
host_job mutant_row "x86: bhb guest loop canary" x86-bhb-guest-short
} # gate rows

# gate-slot: lazy_host_row 210
gate_rows_x86_rsb_pbrsb_fill_canary() {
host_job mutant_row "x86: rsb pbrsb fill canary" x86-rsb-pbrsb-fill
} # gate rows

# gate-slot: lazy_host_row 270
gate_rows_tlbi_no_ceiling_canary() {
host_job host_canary_row "tlbi: no ceiling canary" arch-tests tlbi-no-ceiling-canary a_shootdown_past_the_ceiling_is_one_flush
# The PLIC's per-CPU S-mode context comes from the device tree's map: dropped,
# the VisionFive 2's U74 harts take QEMU virt's odd contexts.
host_job host_canary_row "plic: context map dropped canary" arch-tests plic-context-map-canary \
    the_vf2_map_gives_the_u74_harts_even_contexts
host_job host_canary_row "switch ctx: dead FP words canary" arch-tests switch-fp-words-canary the_switch_context_keeps_no_fp_words
} # gate rows

# gate-slot: domain_host_row 730
gate_rows_pledge_bucket_per_domain_canary() {
host_job host_canary_row "pledge: bucket per Domain canary" trap-tests pledge-per-tid-canary \
    threads_of_one_domain_share_the_pledge_refusal_burst
host_job host_canary_row "pledge: first refusal never paced canary" trap-tests pledge-refuse-paced-canary \
    the_first_refusal_of_a_new_bit_is_durable_after_a_flood
} # gate rows

# gate-slot: domain_host_row 1190
gate_rows_fault_demand_oom_canary() {
host_job host_feature_row "fault: user faults can sleep" trap-tests "" user_faults_can_sleep
host_job mutant_row "fault: reclaim waits with IRQs masked canary" fault-reclaim-irqs-off
# A first touch that finds no free frame is killed as a memory death, with its record, not as a bad pointer
# (trap/fault.rs). demand-oom-as-segv-canary: the death of a bad pointer.
host_job host_canary_row "fault: first touch without frames canary" trap-tests demand-oom-as-segv-canary \
    first_touch_without_frames_named
} # gate rows

# gate-slot: asym_row 20
gate_rows_asym_build_row() {
    # The option changes the build: the capacity paths are in y, out of n, and
    # a control symbol in both says the query can see. `expect=same` is its
    # canary: y against y must fail the comparison.
    asym_build_row() { # asym_build_row <label> <rv|arm|x86> <n-side y|n>
        local label="$1" isa="$2" other="$3" yn dir side bin nm y_elf n_elf why=""
        bin="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
        nm="$bin/llvm-nm"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        dir="$CI_LOG_DIR/asym-build-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"; mkdir -p "$dir"
        for side in y other; do
            yn=y; [ "$side" = other ] && yn="$other"
            local cf=""; [ "$yn" = y ] && cf=",CONFIG_SCHED_ASYM_CPUS=y"
            case "$isa" in
            rv) kbuild "qemu$cf" || { bad; echo "      riscv64 did not build"; return; }; cp "$KERNEL" "$dir/$side.elf" ;;
            arm) a64_kbuild "qemu$cf" || { bad; echo "      aarch64 did not build"; return; }; cp "$A64_KERNEL" "$dir/$side.elf" ;;
            x86) x86_kbuild "energy$cf" "$dir/$side.elf" || { bad; echo "      x86_64 did not build"; return; } ;;
            esac
        done
        y_elf="$dir/y.elf"; n_elf="$dir/other.elf"
        "$nm" "$y_elf" >"$dir/y.nm"; "$nm" "$n_elf" >"$dir/other.nm"
        grep -q 'balance_idle_pull' "$dir/y.nm" && grep -q 'balance_idle_pull' "$dir/other.nm" || why="the symbol query went blind"
        local sym
        for sym in misfit_look pick_cpu_biggest_of_free single_class; do
            [ -z "$why" ] && { grep -q "$sym" "$dir/y.nm" || why="y links no $sym"; }
            [ -z "$why" ] && grep -q "$sym" "$dir/other.nm" && why="n links $sym"
        done
        local ty tn
        ty="$("$bin/llvm-size" -A "$y_elf" | sed -n 's/^\.text  *\([0-9]*\).*/\1/p')"
        tn="$("$bin/llvm-size" -A "$n_elf" | sed -n 's/^\.text  *\([0-9]*\).*/\1/p')"
        [ -z "$why" ] && { [ "$ty" -gt "$tn" ] || why="y .text $ty not above n .text $tn"; }
        rm -rf "$dir"
        if [ "$other" = y ]; then
            if [ -n "$why" ]; then ok; echo "      canary caught: $why"; else bad; echo "      y against y passed the comparison"; fi
        elif [ -z "$why" ]; then ok; echo "      text y=$ty n=$tn"
        else bad; echo "      $why"; fi
    }
    canary_boot_4cpu() { # canary_boot_4cpu <rv|arm|x86> <log> <canaries> <ERE it waits for>: 1 when a build failed, said
        local isa="$1" log="$2" can="$3" stop="$4" kimg="$2.kernel" i=0 pid
        mkdir -p "$CI_LOG_DIR"; rm -f "${log:?}"
        case "$isa" in
        rv) kbuild "qemu" || { bad; echo "      riscv64 did not build"; return 1; }; cp "$KERNEL" "$kimg" ;;
        arm) a64_kbuild "qemu" || { bad; echo "      aarch64 did not build"; return 1; }; cp "$A64_IMG" "$kimg" ;;
        x86) x86_kbuild "" "$kimg" || { bad; echo "      x86_64 did not build"; return 1; } ;;
        esac
        par_ready
        qemu_wait
        case "$isa" in
        rv) "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -append "canary=$can" </dev/null >"$log" 2>&1 & ;;
        arm) "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$kimg" -append "canary=$can" </dev/null >"$log" 2>&1 & ;;
        x86) qemu-system-x86_64 -M microvm -cpu max -m 256M -nographic -no-reboot -smp 4 -kernel "$kimg" -append "canary=$can" </dev/null >"$log" 2>&1 & ;;
        esac
        pid=$!
        while [ "$i" -lt 360 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "$stop" "$log" 2>/dev/null && { sleep 3; break; }
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg" "$kimg.features"
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        return 0
    }
    # A CPU that differs from what the boot CPU committed to stays offline, on
    # record, and the machine goes on; the canary lets it up.
    asym_refuse_row() { # asym_refuse_row <label> <rv|arm|x86> <PASS|FAIL> <canaries> [fact, "ASID bits"]
        local label="$1" isa="$2" expect="$3" can="$4" fact="${5:-ASID bits}" log
        case "$can" in *asym-cpu-feature-last*) fact="a selected feature" ;; esac
        printf "  %-26s" "${label}..."
        log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
        canary_boot_4cpu "$isa" "$log" "$can" 'CPU\(s\) refused for differing' || return 0
        local refused=0 went_on=1
        grep -aq "\[SMP\] CPU 3 refused: $fact differs" "$log" && grep -aq "\[SMP\] 1 CPU(s) refused" "$log" && refused=1
        grep -aq "CPU(s) refused for differing" "$log" || went_on=0
        grep -aqE "\[FATAL\]|KERNEL PANIC|panicked" "$log" && went_on=0
        if [ "$expect" = PASS ] && [ "$refused" = 1 ] && [ "$went_on" = 1 ]; then
            ok; grep -a "CPU 3 refused" "$log" | sed 's/^/      /'; rm -f "$log"
        elif [ "$expect" = FAIL ] && [ "$refused" = 0 ] && [ "$went_on" = 1 ]; then
            ok; echo "      canary caught: no refusal line"; rm -f "$log"
        else
            bad; echo "      refused=$refused went_on=$went_on; log kept: $log"
        fi
    }
    # The last of four CPUs is not listed to the kernel, which boots on three with nothing to warn of: only the count of
    # QEMU's own CPUs shows it. The console judge must say so to a row that does not expect it.
    cpus_seen_row() { # cpus_seen_row <label> <rv|arm|x86>
        local label="$1" isa="$2" log out listed=3
        printf "  %-26s" "${label}..."
        log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
        canary_boot_4cpu "$isa" "$log" smp-last-cpu-unlisted 'Starting scheduler on boot CPU|KERNEL PANIC|\[FATAL\]' || return 0
        cp "$CI_QTAP_REG" "$log.reg"
        out="$(python3 tools/gate/console_judge.py judge --row "a boot on four CPUs" --reg "$log.reg")"
        rm -f "${log:?}.reg"
        case "$out" in *"[few-cpus] $listed of 4 CPUs online"*) out=seen ;; esac
        if [ "$out" = seen ] && grep -aq "^\[SMP\] $listed CPU(s) online" "$log" && ! grep -aqF '[SMP] WARNING: only' "$log"; then
            ok; rm -f "${log:?}"
        else
            bad; echo "      a boot on 3 of 4 CPUs was not seen: ${out:-the judge found nothing}"; echo "      log kept: $log"
        fi
    }
} # gate rows

# gate-slot: asym_y_asym_isa 20
gate_rows_asym_cpu_refused_asym_isa() {
        par "asym cpu refused ($asym_isa)" asym_refuse_row "asym cpu refused ($asym_isa)" "$asym_isa" PASS "asym-cpu-mismatch-last"
        par "smp: a missing CPU is seen ($asym_isa)" cpus_seen_row "smp: a missing CPU is seen ($asym_isa)" "$asym_isa"
        par "asym cpu refused canary ($asym_isa)" asym_refuse_row "asym cpu refused canary ($asym_isa)" "$asym_isa" FAIL "asym-cpu-mismatch-last,asym-cpu-refusal-off"
        # riscv64 commits to no extension word yet.
        if [ "$asym_isa" != rv ]; then
            par "cpu lacks a feature refused ($asym_isa)" asym_refuse_row "cpu lacks a feature refused ($asym_isa)" "$asym_isa" PASS "asym-cpu-feature-last"
            par "cpu lacks a feature canary ($asym_isa)" asym_refuse_row "cpu lacks a feature canary ($asym_isa)" "$asym_isa" FAIL "asym-cpu-feature-last,asym-cpu-refusal-off"
        fi
} # gate rows

# gate-slot: asym_y_asym_isa 30
gate_rows_asym_hart_lacks_ext_rv() {
        [ "$asym_isa" = rv ] || return 0
        par "asym hart lacks ext (rv)" asym_refuse_row "asym hart lacks ext (rv)" rv PASS "rv-last-hart-lacks-ext" "a selected feature"
        par "asym hart lacks ext canary (rv)" asym_refuse_row "asym hart lacks ext canary (rv)" rv FAIL "rv-last-hart-lacks-ext,asym-cpu-refusal-off" "a selected feature"
} # gate rows

# gate-slot: asym_y_asym_isa 40
gate_rows_asym_build_y_against_n_asym_isa() {
        par "asym build y against n ($asym_isa)" asym_build_row "asym build y against n ($asym_isa)" "$asym_isa" n
        par "asym build canary ($asym_isa)" asym_build_row "asym build canary ($asym_isa)" "$asym_isa" y
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 30
gate_rows_x86_selftests_off_row() {
    # `boot: no self-tests by default` on x86_64 (see the riscv64/aarch64 rows'
    # comment, beside the NR_CPUS rows): the plain kernel, booted to the shell.
    x86_selftests_off_row() {
        local label="boot: no self-tests by default (x86)" why
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/x86-selftests-off.log" kimg="$CI_LOG_DIR/kernel-x86-selftests-off"
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
        par_ready
        x86_qemu "$kimg" "$log" 60 "AzOS shell|KERNEL PANIC" -smp 2 -cpu max || { rm -f "$kimg" "$kimg.features"; return; }
        why="$(selftests_off_check "$log" "$kimg")"
        rm -f "$kimg" "$kimg.features"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; printf '%s\n' "$why" | sed 's/^/      /'; echo "      log kept: $log"
    }
    par "boot: no self-tests by default (x86)" x86_selftests_off_row
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 50
gate_rows_x86_stack_row() {
    # Stack frames and the deepest trap chain (`frame_row`, `chain_row`, beside
    # the riscv64 kernels' rows) on the gate's two x86_64 kernels, the generic
    # cell's and the robot cell's. Every indirect call goes through a retpoline
    # thunk on x86_64; tools/lint/stack_chain.py reads the thunk's target from the
    # instruction stream where it is static (`edges`).
    x86_stack_row() { # x86_stack_row <label> <frames|chain> <features or "">
        local kimg="$CI_LOG_DIR/kernel-x86-stack-$2-${3:-generic}"
        mkdir -p "$CI_LOG_DIR"
        if ! x86_kbuild "$3" "$kimg"; then
            printf "  %-26s" "${1}..."; bad; echo "      make x86_64 X86_64_SELECT=$3 did not build"; return
        fi
        par_ready
        if [ "$2" = frames ]; then frame_row "$1" "$kimg" 8192
        elif [ "$2" = scrub ]; then scrub_row "$1" "$kimg"
        else chain_row "$1" "$kimg" "$AZOS_OUT/build/x86_64-$(gate_defc x86 "$3").config" 192; fi
        rm -f "$kimg" "$kimg.features"
    }
    # No SIMD instruction and no library `cpuid` in the gate's two x86_64
    # kernels (tools/lint/x86_64_simd_free_check.sh): the kernel keeps no SIMD
    # state at CPL0, and the RustCrypto crates azos_crypto links carry
    # CPUID-selected SSE/AVX code their pinned portable backends must keep out.
    # Canary: the script's --self-test (one SSE instruction, a library cpuid).
    x86_simd_row() { # x86_simd_row <label> <features or "">
        local kimg="$CI_LOG_DIR/kernel-x86-simd-${2:-generic}" out
        mkdir -p "$CI_LOG_DIR"
        if ! x86_kbuild "$2" "$kimg"; then
            printf "  %-26s" "${1}..."; bad; echo "      make x86_64 X86_64_SELECT=$2 did not build"; return
        fi
        par_ready
        printf "  %-26s" "${1}..."
        if out="$(bash tools/lint/x86_64_simd_free_check.sh --self-test 2>&1 && bash tools/lint/x86_64_simd_free_check.sh "$kimg" 2>&1)"; then
            ok
        else
            bad; printf '%s\n' "$out" | sed -n 1,8p | sed 's|^|      |'
        fi
        rm -f "$kimg" "$kimg.features"
    }
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 70
gate_rows_x86_64_kernel_simd_free() {
    par "x86_64 kernel SIMD-free" x86_simd_row "x86_64 kernel SIMD-free" ""
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 90
gate_rows_x86_64_kernel_simd_free_robot() {
    par "x86_64 kernel SIMD-free robot" x86_simd_row "x86_64 kernel SIMD-free robot" use-robot
    par "stack frames: x86_64" x86_stack_row "stack frames: x86_64" frames ""
    par "stack chain: x86_64" x86_stack_row "stack chain: x86_64" chain ""
    par "stack scrub: x86_64" x86_stack_row "stack scrub: x86_64" scrub ""
    par "stack frames: x86_64 robot" x86_stack_row "stack frames: x86_64 robot" frames use-robot
    par "stack chain: x86_64 robot" x86_stack_row "stack chain: x86_64 robot" chain use-robot
    # The same two on the gate's aarch64 kernel (the generic cell's), with its
    # 304-byte trap frame (`TrapFrame`'s size assert, kernel/src/entry/aarch64/
    # mod.rs). Only riscv64 and x86_64 kernels have them.
    a64_stack_row() { # a64_stack_row <label> <frames|chain>
        if ! a64_kbuild ""; then
            printf "  %-26s" "${1}..."; bad; echo "      the aarch64 kernel did not build"; return
        fi
        par_ready
        if [ "$2" = frames ]; then frame_row "$1" "$A64_KERNEL" 8192
        elif [ "$2" = scrub ]; then scrub_row "$1" "$A64_KERNEL"
        else chain_row "$1" "$A64_KERNEL" "$AARCH64_CONFIG" 304; fi
    }
    par "stack frames: aarch64" a64_stack_row "stack frames: aarch64" frames
    par "stack chain: aarch64" a64_stack_row "stack chain: aarch64" chain
    par "stack scrub: aarch64" a64_stack_row "stack scrub: aarch64" scrub
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 95
gate_rows_preset_stack_rows() {
    # The same frame and chain rows on the desktop and server presets of each ISA, the kernels with the largest
    # Kconfig tables (256 mapping records a space, MM_REGIONS_PER_SPACE) and the most components starting at once. A
    # development preset is built with LOCKDEP_Y, as the gate's desktop boots are, so the lock checker's own frames are
    # in the chain; the chain keeps room for an interrupt's frame on top of the trap's. No row read these kernels when a
    # spawn on the x86_64 desktop ran 25 KiB deep and its task stack overflowed in the lock checker.
    preset_stack_row() { # preset_stack_row <label> <preset> <riscv64|aarch64|x86_64> <frames|chain>
        local label="$1" preset="$2" isa="$3" cfg="${ROW_DIR:?}/preset.config" mlog="${ROW_DIR:?}/make.log" elf tf
        local mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT")
        if ! preset_cell_config "$preset" "$isa" "$cfg" "$mlog"; then
            printf "  %-26s" "${label}..."; bad; echo "      $PRESET_WHY"; return
        fi
        if grep -qx 'CONFIG_BUILD_TYPE_DEV=y' "$cfg" && ! preset_cell_lines "$cfg" "$mlog" "CONFIG_LOCKDEP_Y=y"; then
            printf "  %-26s" "${label}..."; bad; echo "      $PRESET_WHY"; return
        fi
        if ! "${mk[@]}" build </dev/null >>"$mlog" 2>&1 || ! elf="$("${mk[@]}" -s print-KERNEL_ELF)" || [ ! -f "$elf" ]; then
            printf "  %-26s" "${label}..."; bad; echo "      make build of the $preset preset on $isa failed (log kept: $mlog)"; return
        fi
        par_ready
        case "$isa" in riscv64) tf=288 ;; aarch64) tf=304 ;; *) tf=192 ;; esac
        if [ "$4" = frames ]; then frame_row "$label" "$elf" 8192
        else chain_row "$label" "$elf" "$cfg" "$tf" "$tf"; fi
    }
    par -s "stack frames: desktop riscv64" preset_stack_row "stack frames: desktop riscv64" desktop riscv64 frames
    par -s "stack chain: desktop riscv64" preset_stack_row "stack chain: desktop riscv64" desktop riscv64 chain
    par -s "stack frames: desktop aarch64" preset_stack_row "stack frames: desktop aarch64" desktop aarch64 frames
    par -s "stack chain: desktop aarch64" preset_stack_row "stack chain: desktop aarch64" desktop aarch64 chain
    par -s "stack frames: desktop x86_64" preset_stack_row "stack frames: desktop x86_64" desktop x86_64 frames
    par -s "stack chain: desktop x86_64" preset_stack_row "stack chain: desktop x86_64" desktop x86_64 chain
    par -s "stack frames: server riscv64" preset_stack_row "stack frames: server riscv64" server riscv64 frames
    par -s "stack chain: server riscv64" preset_stack_row "stack chain: server riscv64" server riscv64 chain
    par -s "stack frames: server aarch64" preset_stack_row "stack frames: server aarch64" server aarch64 frames
    par -s "stack chain: server aarch64" preset_stack_row "stack chain: server aarch64" server aarch64 chain
    par -s "stack frames: server x86_64" preset_stack_row "stack frames: server x86_64" server x86_64 frames
    par -s "stack chain: server x86_64" preset_stack_row "stack chain: server x86_64" server x86_64 chain
} # gate rows

# gate-slot: x86_ktest_row_guardoff 150
gate_rows_vdso_only_row() {
    # Kconfig SYSCALL_VDSO_ONLY, end to end on the three ISAs: abitest reads the vDSO flag, issues
    # getpid through yield's vDSO entry (`check_vdso_call_site`) and the unclaimed number 999 raw from its
    # own text (`check_missing_dispatch_arms`). `on` (and the canaries) run the default configuration, which
    # must carry the option as `y`; only `off` forces it. `on`: both are refused (Denied) with a `[VDSO]` record
    # and the task goes on, and the code page survives an unmap (the libsys call after it still finds
    # its entry). `off`: both reach the dispatch. Canaries, each green only when red:
    # `entry` (vdso-entry-check-canary: every call site passes) must turn the refusal check FAIL;
    # `unmap` (vdso-code-unmap-canary: the page can be cleared) must lose the survival check.
    vdso_only_row() { # vdso_only_row <label> <isa: rv|arm|x86> <on|off|entry|unmap>
        local label="$1" isa="$2" mode="$3" line feats="" tag cfg log kimg disk why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$CI_LOG_DIR/$tag.log"; kimg="$CI_LOG_DIR/kernel-$tag"; disk="$CI_LOG_DIR/disk-$tag.img"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/vdso-$tag.config"
        line="CONFIG_SYSCALL_VDSO_ONLY=y"
        case "$mode" in
            off)   line="# CONFIG_SYSCALL_VDSO_ONLY is not set" ;;
            entry) feats="vdso-entry-check-canary" ;;
            unmap) feats="vdso-code-unmap-canary" ;;
        esac
        rm -f "$log" "$kimg" "$disk"
        case "$isa" in
        rv|arm)
            { grep -v -E '^(# )?CONFIG_SYSCALL_VDSO_ONLY[= ]' "$([ "$isa" = rv ] && echo "$PRIMARY_CONFIG" || echo "$GATE_AARCH64_CONFIG")"; [ "$mode" != off ] || printf '%s\n' "$line"; } >"$cfg" \
                && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
                && grep -qxF "$line" "$cfg" \
                || { bad; echo "      could not make the Kconfig ($cfg)"; return; }
            if [ "$isa" = rv ]; then
                KCONFIG_CONFIG="$cfg" kbuild "qemu${feats:+,$feats}" || { bad; echo "      riscv64 kernel did not build"; return; }
                cp "$KERNEL" "$kimg"
                row_disk $AZOS_OUT/build/disk-abitest.img "$disk"
            else
                AARCH64_CONFIG="$cfg" a64_kbuild "qemu${feats:+,$feats}" || { bad; echo "      aarch64 kernel did not build"; return; }
                cp "$A64_IMG" "$kimg"
                row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$disk" || { bad; return; }
            fi
            par_ready
            qemu_wait
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -global virtio-mmio.force-legacy=false \
                    -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                    -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i=0
            while [ "$i" -lt 300 ] && kill -0 "$pid" 2>/dev/null; do
                grep -aqE "ABITEST\] [0-9]+ check\(s\) run|Killing user|KERNEL PANIC" "$log" 2>/dev/null && break
                i=$((i + 1)); sleep 1
            done
            sleep 3; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null ;;
        x86)
            { cat "$GATE_CELLS/$(gate_defc x86 qemu).config"; [ "$mode" != off ] || printf '%s\n' "$line"; } >"$cfg.def"
            X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-vdso.elf \
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg.def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-vdso-$mode.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-vdso-$mode X86_64_IMG=$AZOS_OUT/build/kernel-x86_64-vdso.elf" \
                x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
            grep -qxF "$line" "$AZOS_OUT/build/x86_64-vdso-$mode.config" || { bad; echo "      the x86_64 config lost: $line"; return; }
            row_disk $AZOS_OUT/build/disk-x86_64-abitest.img "$disk" || { bad; return; }
            par_ready
            x86_qemu "$kimg" "$log" 300 'ABITEST\] [0-9]+ check\(s\) run|Killing user|KERNEL PANIC' -smp 2 \
                -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
                || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
            sleep 1 ;;
        esac
        rm -f "$kimg" "$kimg.features" "$disk"
        local refused="ok   vdso-only: another number's entry is refused" raw='ok   unknown syscall number, raw, vdso-only -> Denied' \
            survives='ok   vdso-only: the code page survives an unmap'
        case "$mode" in
            on)    grep -aqF "$refused" "$log" || why="a call through another number's entry was not refused"
                   grep -aqF "$raw" "$log" || why="${why:+$why; }the raw trap was not refused"
                   grep -aqF "$survives" "$log" || why="${why:+$why; }the code page did not survive an unmap"
                   grep -aqE '^\[VDSO\] tid=[0-9]+ syscall [0-9]+ refused: trap at 0x[0-9a-f]+ is not its vDSO entry' "$log" || why="${why:+$why; }no [VDSO] record" ;;
            off)   grep -aqF 'ok   vdso-off: a call through another entry runs' "$log" || why="the call through another entry did not run with the option off"
                   grep -aqF 'ok   unknown syscall number -> Unsupported' "$log" || why="${why:+$why; }the raw trap did not reach the dispatch" ;;
            entry) grep -aqF "FAIL  vdso-only: another number's entry is refused" "$log" || why="canary did not bite: the refusal check did not fail" ;;
            unmap) grep -aqF "$refused" "$log" || why="the canary build lost the refusal too"
                   grep -aqF "$survives" "$log" && why="canary did not bite: the code page survived" ;;
        esac
        if [ -z "$why" ]; then ok; rm -f "$log" "$cfg" "$cfg.def"; return; fi
        bad; echo "      $why"; grep -aE "ABITEST\].*(vdso-only|unknown syscall)|^\[VDSO\] tid=|Killing user" "$log" | sed -n 1,8p | sed 's/^/      /'; echo "      kept: $log"
    }
} # gate rows

# gate-slot: vdso_only_raw_trap_refused_vdso_isa 10
gate_rows_vdso_only_raw_trap_refused_vdso_isa() {
        par "vdso-only: raw trap refused ($vdso_isa)" vdso_only_row "vdso-only: raw trap refused ($vdso_isa)" "$vdso_isa" on
        par "vdso-only: off, raw trap runs ($vdso_isa)" vdso_only_row "vdso-only: off, raw trap runs ($vdso_isa)" "$vdso_isa" off
        par "vdso-only: entry check canary ($vdso_isa)" vdso_only_row "vdso-only: entry check canary ($vdso_isa)" "$vdso_isa" entry
        par "vdso-only: code unmap canary ($vdso_isa)" vdso_only_row "vdso-only: code unmap canary ($vdso_isa)" "$vdso_isa" unmap
} # gate rows

# gate-slot: vsbench_x86_row 10
gate_rows_vsbench_x86_row() {
    # vsbench on x86_64 (tools/bench/vsbench_x86_64.sh): the same ring-3 work on
    # AzOS and on the pinned Linux, both on `-M microvm` under -icount at one CPU, as
    # the riscv64 row above runs it with vsbench_compare.sh. It asserts the
    # AzOS half: the bench-minimal kernel reaches its last lane, no lane fails,
    # and its log shows the bench-minimal banner. Unlike the riscv64 row, an
    # absent Linux/x86_64 image (tools/bench/vsbench_linux.conf) skips that
    # column and says so instead of failing. `net` and `tcp` do not run: the
    # microvm line has no NIC.
    vsbench_x86_row() {
        printf "  %-26s" "bench: vsbench x86_64..."
        if QEMU_X86_64=qemu-system-x86_64 WAIT_SECS=90 bash "${REPO_ROOT}/tools/bench/vsbench_x86_64.sh"; then
            ok
        else
            bad; echo "      logs in $AZOS_OUT/build/vsbench-x86_64-compare/"
        fi
    }
    par -s "bench: vsbench x86_64" vsbench_x86_row   # one QEMU at a time, two kernels
} # gate rows

# gate-slot: foreign_off_linux_without_the_family_lo_isa 20
gate_rows_foreign_off_canary_the_default_kernel_is_flagged_lo_isa() {
        host_job foreign_off_row "foreign off: canary, the default kernel is flagged ($lo_isa)" "$lo_isa" FAIL
} # gate rows

# gate-slot: thermal_row 10
gate_rows_thermal_row() {
    # ── Thermal framework: the kernel's task over a fake board ─────────────
    #
    # `kernel/src/smokes/thermal_smoke.rs` (feature `thermal-smoke`: the real
    # runtime and the real `thermal` task over a board with a scripted
    # temperature and a clock that only remembers, on the balanced fake energy
    # model; QEMU has no thermal sensor) under `-smp 2 -icount
    # shift=0,sleep=off`. A busy task per CPU keeps both domains at the top
    # OPP the governor asks for; the controller walks 40 C -> 75 C (passive
    # trip) -> 95 C (hot trip) -> 40 C. One verdict line per check, FAIL only
    # from the failure path:
    #   governor — at 40 C the governor's request reaches the clock (top OPPs).
    #   throttle — at 75 C both clocks stand at the safety floors, level 1.
    #   degrade  — at 95 C the level reads 2 and the ring holds the decision.
    #   floor    — no sample of either phase found a clock under its floor.
    #   recover  — back at 40 C the clocks are at the top and the level is 0.
    # The row also needs the trips on the console as decision lines
    # (`[THERMAL] zone 0 trip-up 0`, `... level 2`, `... level 0`). Canaries:
    # `thermal-tick-canary` (the task never ticks) -> throttle FAIL;
    # `thermal-floor-canary` (the framework caps under the floors) -> floor FAIL;
    # runtime canary `thermal-class` (the runtime reads a constant, not the zone's
    # sensor instance of the sensor class, which is where the fake temperature is
    # read from) -> throttle FAIL.
    # With `fan-tach` (Kconfig FAN, FAN_TACH) the fixture also has a fan on a
    # simulated PWM channel and GPIO pins, claimed (kernel/src/boot/fan.rs):
    #   fan      — off and cut when cool, full duty past its active trip, a
    #              `fan-stall` with the level cautious when no tachometer pulse
    #              comes for FAN_STALL_MS, `fan-spin` once pulses come, cut
    #              again when cool. Runtime canary `fan-spin` (every tachometer
    #              reads as turning) -> fan FAIL.
    thermal_row() { # thermal_row <label> <isa: rv|arm> <features> <expect: PASS|throttle|floor> [kernel command line]
        local label="$1" isa="$2" feats="$3" expect="$4" app="${5:-}"
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
        if [ "$isa" = rv ]; then
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -icount shift=0,sleep=off \
                -kernel "$kimg" ${app:+-append "$app"} >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" ${app:+-append "$app"} >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 600 ]; do
            grep -aq '\[THERMAL\] done' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq '^\[THERMAL\] done' "$clean"; then
            bad; echo "      no [THERMAL] done line within the timeout — log kept: $log"; return
        fi
        local c checks="governor throttle degrade floor recover"
        case "$feats" in *thermal-watch-smoke*) checks="watch" ;; esac
        case "$feats" in *fan*) checks="$checks fan" ;; esac
        if [ "$expect" = PASS ]; then
            for c in $checks; do
                if ! grep -aq "^\[THERMAL\] $c PASS " "$clean"; then
                    bad; grep -a "^\[THERMAL\] $c " "$clean" | sed 's/^/      /'
                    echo "      log kept: $log"; return
                fi
            done
            # The decisions reached the console, not only the check's own view.
            for c in 'zone 0 trip-up 0 ' 'zone 0 level 2 ' 'zone 0 level 0 '; do
                if ! grep -aq "^\[THERMAL\] $c" "$clean"; then
                    bad; echo "      no '[THERMAL] $c' decision line"; echo "      log kept: $log"; return
                fi
            done
            ok
            for c in $checks; do
                grep -a "^\[THERMAL\] $c " "$clean" | sed 's/^\[THERMAL\] /      /'
            done
            rm -f "$log" "$clean"
            return
        fi
        if grep -aq "^\[THERMAL\] $expect FAIL " "$clean"; then
            ok; grep -a "^\[THERMAL\] $expect FAIL " "$clean" | sed 's/^\[THERMAL\] /      /'
            rm -f "$log" "$clean"
        else
            bad; echo "      the $expect canary did not fail its check:"
            grep -a "^\[THERMAL\] $expect " "$clean" | sed 's/^/      /'
            echo "      log kept: $log"
        fi
    }
} # gate rows

# gate-slot: thermal_th_name_throttle_degrade_recover 10
gate_rows_thermal_th_name_throttle_degrade_recover() {
        par_row thermal_row "thermal: $th_name throttle/degrade/recover" "$th_isa" "qemu,thermal-smoke" PASS
        par_row thermal_row "thermal: $th_name watch only" "$th_isa" "qemu,thermal-watch-smoke,CONFIG_ENERGY=n" PASS
        par_row thermal_row "thermal: $th_name watch canary" "$th_isa" "qemu,thermal-watch-smoke,CONFIG_ENERGY=n" watch "canary=thermal-class"
} # gate rows

# gate-slot: thermal_th_name_throttle_degrade_recover 30
gate_rows_thermal_th_name_class_canary() {
        par_row thermal_row "thermal: $th_name class canary" "$th_isa" "qemu,thermal-smoke" throttle "canary=thermal-class"
        par_row thermal_row "thermal: $th_name floor canary" "$th_isa" "qemu,thermal-floor-canary" floor
} # gate rows

# gate-slot: preset_boot_row 10
gate_rows_preset_boot_row() {

ram_sweep_log() { # <log> <firmware markers> <managed MiB> <page shift> <refusal or empty>
    local log="$1" markers="$2" mib="$3" refusal="$5" line pages=$(( ($3 << 20) >> $4 ))
    while IFS= read -r line; do
        if ! tr -d '\r\0' <"$log" | grep -axF -- "$line" >/dev/null; then
            echo "      missing: $line"; return 1
        fi
    done <<<"$markers"
    if grep -aiE 'KERNEL PANIC|\[FATAL\]|\[EARLY-TRAP\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled' "$log"; then return 1; fi
    if [ -n "$refusal" ]; then
        tr -d '\r\0' <"$log" | grep -axF -- "$refusal" >/dev/null &&
            ! grep -aqE 'azos\$ |\[MM\] PMM:' "$log"
    else
        local pmm="^\[MM\] PMM: $pages total pages, [0-9]+ free, [0-9]+ used, $mib MiB of RAM, [0-9]+ KiB of frame descriptors$"
        tr -d '\r\0' <"$log" | qgrep -aqE 'azos\$ ' || { echo "      missing native shell prompt"; return 1; }
        tr -d '\r\0' <"$log" | grep -aE "$pmm" | awk '$6 + $8 == $3 { found = 1 } END { exit !found }' || {
            echo "      expected $pages PMM pages ($mib MiB) with balanced accounting"; return 1; }
    fi
}
# The preset's cell with its system volume on a PCI disk behind the machine's IOMMU (make qemu QEMU_DISK): the driver binds,
# the unit translates it, and the shell answers. `off`: no unit on the machine, and DMA_MASTER_NEEDS_IOMMU must refuse the
# driver (the canary of the rule; the boot then has no volume and is not judged further). A preset with no green boot row runs
# too: a skip would leave its disks unproven for good.
preset_disk_row() { # preset_disk_row <preset> <isa> <nvme|sata> [off]
    local PRESET_BOOT_DISK="$3" PRESET_BOOT_IOMMU="${4:-on}" PRESET_BOOT_ALL=1 PRESET_BOOT_NEEDS=CONFIG_DMA_MASTER_NEEDS_IOMMU=y
    preset_boot_row "$1" "$2"
}
# The other side of the rule: the same machine with no unit, in a build that asks for none, runs its disk.
preset_master_free_row() { # preset_master_free_row <preset> <isa>
    local PRESET_BOOT_DISK=nvme PRESET_BOOT_IOMMU=off PRESET_BOOT_ALL=1 PRESET_BOOT_TAG="masters free canary"
    local PRESET_BOOT_LINES="CONFIG_DMA_MASTER_NEEDS_IOMMU=n" PRESET_BOOT_NEEDS="# CONFIG_DMA_MASTER_NEEDS_IOMMU is not set"
    preset_boot_row "$1" "$2"
}
preset_cell_kconfig_line() { # CONFIG_X=n is Kconfig's `# CONFIG_X is not set`
    case "$1" in *=n) printf '# %s is not set\n' "${1%=n}" ;; *) printf '%s\n' "$1" ;; esac
}
preset_cell_lines() { # preset_cell_lines <config> <make log> "<CONFIG_X=y|n>...": those lines on top of it; PRESET_WHY says why not
    local cfg="$1" mlog="$2" line
    [ -n "$3" ] || return 0
    for line in $3; do preset_cell_kconfig_line "$line" >>"$cfg"; done
    if ! env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" olddefconfig </dev/null >"$mlog" 2>&1; then
        PRESET_WHY="make olddefconfig after $3 failed (log kept: $mlog)"; return 1
    fi
    for line in $3; do
        grep -qxF -- "$(preset_cell_kconfig_line "$line")" "$cfg" || { PRESET_WHY="$line did not stay in $cfg"; return 1; }
    done
}
# The preset's cell with config lines on top (`make olddefconfig` after them), e.g. the release posture on a QEMU cell.
preset_lines_row() { # preset_lines_row <preset> <isa> <tag> <CONFIG_X=y>...
    local preset="$1" isa="$2" PRESET_BOOT_TAG="$3"; shift 3
    local PRESET_BOOT_LINES="$*"
    preset_boot_row "$preset" "$isa"
}
preset_boot_row() { # preset_boot_row <preset> <riscv64|aarch64|x86_64> [accelerator, default tcg] [canary] [RAM MiB|min|below-min]
    local preset="$1" isa="$2" accel="${3:-tcg}" label="preset boot: $1 $2" status run_accel="${3:-tcg}"
    local disk="${PRESET_BOOT_DISK:-}" unit="${PRESET_BOOT_IOMMU:-on}" tag="${PRESET_BOOT_TAG:-}" lines="${PRESET_BOOT_LINES:-}"
    [ "$accel" = tcg ] || label="$label ($accel)"
    if [ -n "$disk" ] && [ "$unit" = off ]; then label="$label ($disk, no IOMMU)"; elif [ -n "$disk" ]; then label="$label ($disk)"; fi
    [ -z "$tag" ] || label="$label ($tag)"
    if [ "${4:-}" = canary ]; then label="$label canary"; run_accel=tcg; fi
    local sweep="${5:-}" ram="" minimum="" cap="" expected_ram="" refusal="" markers="" page_shift="" source=DTB base span
    if [ -n "$sweep" ]; then label="ram sweep: $isa $sweep"; fi
    printf "  %-26s" "${label}..."
    if [ "$accel" = hvf ] && ! hvf_host; then
        skip_row; echo "skipped (this host has no HVF)"; return
    fi
    if [ -z "$sweep" ]; then
        preset_gated "$preset" "$isa" || return
    elif ! status="$(python3 "$REPO_ROOT/tools/build/defconfig_menu.py" --status "$preset" "$isa" 2>&1)"; then
        bad; echo "      $status"; return
    fi
    local slug="$1-$2${3:+-$3}${4:+-$4}${sweep:+-ram-$sweep}${disk:+-$disk-$unit}${tag:+-$tag}" cfg log fifo pid limit="${PRESET_BOOT_LIMIT:-240}"
    local prog="" prompt cmd want verdict=""
    cfg="$AZOS_OUT/build/preset-$slug.config"; log="$CI_LOG_DIR/preset-$slug.log"; fifo="$CI_LOG_DIR/preset-$slug.fifo"
    [ -z "$sweep" ] || cfg="$AZOS_OUT/build/preset-$preset-$isa-ram.config"
    mkdir -p "$AZOS_OUT/build" "$CI_LOG_DIR"; rm -f "$log" "$fifo" "$log.make"
    local mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT")
    preset_cell_config "$preset" "$isa" "$cfg" "$log.make" || { bad; echo "      $PRESET_WHY"; return; }
    preset_cell_lines "$cfg" "$log.make" "$lines" || { bad; echo "      $PRESET_WHY"; return; }
    if [ -n "$disk" ]; then
        local want_sym; want_sym="$( [ "$disk" = nvme ] && echo DRV_NVME || echo DRV_AHCI )"
        grep -qx "CONFIG_${want_sym}=y" "$cfg" && grep -qx "$PRESET_BOOT_NEEDS" "$cfg" \
            || { bad; echo "      $preset on $isa lacks CONFIG_${want_sym}=y or $PRESET_BOOT_NEEDS"; return; }
    fi
    if [ -n "$sweep" ]; then
        minimum="$(kconf_val "$cfg" BOOT_MIN_RAM_MIB)" && cap="$(kconf_val "$cfg" FW_MEM_CEILING_MIB)" &&
            page_shift="$(kconf_val "$cfg" PAGE_SHIFT)" &&
            [[ "$minimum" =~ ^[1-9][0-9]*$ && "$cap" =~ ^[0-9]+$ && "$page_shift" =~ ^(12|14|16)$ ]] || {
            bad; echo "      missing RAM minimum, ceiling or page shift in $cfg"; return; }
        case "$sweep" in
            min) ram="$minimum" ;;
            below-min) ram=$((minimum - 1)) ;;
            *) ram="$sweep" ;;
        esac
        span="$ram"
        case "$isa" in
            riscv64) base=0x80000000 ;;
            aarch64) base=0x40000000 ;;
            x86_64) base=0; source='the firmware memory map'
                # microvm remaps RAM above 3 GiB to 4 GiB; the PMM counts the hole as reserved frames.
                if [ "$ram" -gt 3072 ]; then span=$((ram + 1024)); fi ;;
        esac
        markers="$(fw_ram_markers "$cfg" "$base" "$span" "$source")" || { bad; return; }
        expected_ram="$span"
        if [ "$cap" -ne 0 ] && [ "$span" -gt "$cap" ]; then expected_ram="$cap"; fi
        if [ "$expected_ram" -lt "$minimum" ]; then
            refusal="[MM] boot refused: $expected_ram MiB RAM below minimum $minimum MiB (BOOT_MIN_RAM_MIB)"
        fi
        if [ -z "$refusal" ] && [ "$sweep" = below-min ]; then
            bad; echo "      below-min row does not exercise refusal"; return
        fi
    fi
    if ! "${mk[@]}" build </dev/null >"$log.make" 2>&1; then
        bad; echo "      make build failed:"; grep -a -m5 -E '^error|error\[|\*\*\*' "$log.make" | sed 's/^/        /'
        echo "      log kept: $log.make"; return
    fi
    # The console program the configuration selected decides the prompt and
    # the command that proves it answers.
    prog="$(sed -n 's/^CONFIG_CONSOLE_PROGRAM_\([A-Z_]*\)=y$/\1/p' "$cfg")"
    case "$prog" in
        SH)   prompt='azos\$ '; cmd='echo preset-boot-ok'; want='^preset-boot-ok$' ;;
        NONE) prompt="${preset}> "; cmd='help'; want='^ *help +- this message$' ;;
        *)    bad; echo "      console program ${prog:-?}: the row has no way to reach it"; return ;;
    esac
    if [ -n "$sweep" ] && [ "$prog" != SH ]; then
        bad; echo "      RAM sweep requires the native shell"; return
    fi
    local ram_override=()
    [ -z "$sweep" ] || ram_override=(QEMU_RAM="${ram}M")
    [ -z "$disk" ] || ram_override+=(QEMU_DISK="$disk" QEMU_IOMMU="$unit")
    mkfifo "$fifo" || { bad; echo "      mkfifo failed: $fifo"; return; }
    : >"$log"
    qemu_wait
    par_ready
    (exec python3 -c 'import os, sys; os.setpgid(0, 0); os.execvp(sys.argv[1], sys.argv[1:])' "${mk[@]}" qemu QEMU_SSH_PORT="$(free_tcp_port)" QEMU_ACCEL="$run_accel" ${ram_override[@]+"${ram_override[@]}"}) <"$fifo" >"$log" 2>&1 &
    pid=$!
    : >"$GATE_PGROUP_DIR/$pid"
    exec 8>"$fifo"
    preset_boot_wait() { # preset_boot_wait <regex> <seconds>: the console prints it, or the boot ends
        local n=0
        while [ "$n" -lt "$(($2 * 2))" ]; do
            tr -d '\r\0' <"$log" | qgrep -aqE -- "$1" && return 0
            kill -0 "$pid" 2>/dev/null || { verdict=exited; return 1; }
            grep -aqiE 'panic|FATAL|AARCH64-TRAP\] unhandled' "$log" && { verdict=crash; return 1; }
            n=$((n + 1)); sleep 0.5
        done
        verdict=timeout; return 1
    }
    preset_boot_type() { # preset_boot_type <line>: typed one byte at a time, with Enter
        local c; for ((c = 0; c < ${#1}; c++)); do printf '%s' "${1:c:1}" >&8; sleep 0.03; done; printf '\r' >&8
    }
    preset_boot_first_user() { # a console with no user is shut: its first one needs the code of the device's label
        local code
        preset_boot_wait 'press Ctrl\+Alt\+Del' "$limit" || return 1
        if tr -d '\r\0' <"$log" | qgrep -aqE -- "$prompt"; then verdict="the shell ran before there was a user"; return 1; fi
        code="$(sed -n "s/^\[QEMU\] this device's label, asked of its first user: //p" "$log" | tr -d '\r')"
        [ -n "$code" ] || { verdict="no label was printed"; return 1; }
        printf '\035' >&8
        first_user_answers preset_boot_wait preset_boot_type "$code"
    }
    local drv="" drv_said=""
    case "$disk" in nvme) drv=nvme drv_said="the boot disk's completions by" ;; sata) drv=ahci drv_said="[AHCI] completions by" ;; esac
    if [ -n "$refusal" ]; then
        if preset_boot_wait 'boot refused: .* RAM below minimum' "$limit"; then
            sleep 1
            verdict=pass
        fi
    elif [ "$unit" = off ] && [ -n "$disk" ] && [ "$PRESET_BOOT_NEEDS" != CONFIG_DMA_MASTER_NEEDS_IOMMU=y ]; then
        if preset_boot_wait "$drv_said" "$limit"; then
            verdict=pass
            ! grep -aqF 'no IOMMU unit confines its DMA' "$log" || verdict="a controller was left out in a build that asks for no unit"
        fi
    elif [ "$unit" = off ] && [ -n "$disk" ]; then
        if preset_boot_wait 'not probed: no IOMMU unit confines its DMA \(DMA_MASTER_NEEDS_IOMMU\)' "$limit"; then
            sleep 2
            if grep -aqF "$drv_said" "$log"; then verdict="the $drv driver ran with no IOMMU"
            elif ! preset_boot_wait '\[PCI\] left out, because no IOMMU confines them: [1-9][0-9]* disk controller' 10; then
                verdict="nobody was told that the disk was left out"
            elif [ "$isa" = x86_64 ] && ! preset_boot_wait 'Turn on the IOMMU in the firmware setup \(Intel: VT-d; AMD: IOMMU or AMD-Vi\)' 10; then
                verdict="nobody was told how to turn the IOMMU on"
            else verdict=pass; fi
        fi
    elif { ! grep -qx 'CONFIG_CONSOLE_FIRST_USER=y' "$cfg" || preset_boot_first_user; } && preset_boot_wait "$prompt" "$limit"; then
        sleep 2
        preset_boot_type "$cmd"
        preset_boot_wait "$want" 30 || true
        tr -d '\r\0' <"$log" | qgrep -aqE -- "$want" && verdict=pass
    fi
    # The shell answers whether or not the services came up. One the kernel refused is a warning of its own (`not-started`).
    if [ "$verdict" = pass ] && [ -z "$sweep" ] && [ "$unit" = on ] && [ "${4:-}" != canary ]; then
        local service services=""
        case "$preset" in desktop|ia|laptop|server) services="PKGD.ELF" ;; esac
        grep -qx 'CONFIG_SSHD=y' "$cfg" && services="$services SSHD.ELF"
        for service in $services; do
            preset_boot_wait "\[compmgr\] start $service tid=[1-9]" 60 || { verdict="$service did not start"; break; }
        done
        [ -z "$services" ] || [ "$verdict" != pass ] || preset_boot_wait '\[compmgr\] settled ' 60 ||
            verdict="the component manager did not settle"
        if [ "$verdict" = pass ] && ! grep -qx 'CONFIG_SSHD=y' "$cfg" && tr -d '\r\0' <"$log" | qgrep -aqE '\[compmgr\] start SSHD\.ELF '; then
            verdict="SSHD.ELF started with CONFIG_SSHD off"
        fi
    fi
    if [ "$verdict" = pass ] && [ -n "${PRESET_BOOT_AFTER:-}" ]; then
        verdict="$("$PRESET_BOOT_AFTER")" || verdict="${verdict:-the check at the prompt failed}"
    fi
    gate_pgroup_kill "$pid"; wait "$pid" 2>/dev/null
    rm -f "$GATE_PGROUP_DIR/$pid"
    exec 8>&-; rm -f "$fifo"
    if [ -n "$sweep" ] && [ "$verdict" = pass ]; then
        if ! ram_sweep_log "$log" "$markers" "$expected_ram" "$page_shift" "$refusal"; then verdict="RAM sweep assertions failed"; fi
    fi
    if [ -n "$disk" ] && [ "$unit" = on ] && [ "$verdict" = pass ]; then
        if ! grep -aqF "$drv_said" "$log"; then verdict="the shell answered but the volume is not on $disk"
        elif ! tr -d '\r\0' <"$log" | qgrep -aqE "^\[IOMMU\] [^ ]+ $drv: translating(,|$)"; then verdict="$drv is not translated by the IOMMU"; fi
    fi
    local wrong="booted under another accelerator than $accel"
    if [ "$verdict" = pass ] && [ "$isa" = aarch64 ] && ! grep -aq -- "-accel $accel " "$log"; then verdict="$wrong"; fi
    if [ "${4:-}" = canary ]; then
        if [ "$verdict" = "$wrong" ]; then ok; rm -f "${log:?}" "${log:?}.make"
        else bad; echo "      the accelerator check did not turn red on a TCG boot (${verdict:-no answer})"; echo "      log kept: $log"; fi
    elif [ "$verdict" = pass ]; then
        ok; rm -f "$log" "$log.make"
    else
        bad; echo "      ${verdict:-no answer}: the console (console program ${prog}) did not answer '$cmd' within ${limit}s"
        tr -d '\r\0' <"$log" | tail -4 | sed 's/^/        /'
        echo "      log kept: $log"
    fi
}
# What a freshly booted desktop or server holds at its prompt once the component manager settled, against
# tools/gate/prompt_memory.tsv (tools/gate/prompt_memory.py). The canary judges the same boot against a copy
# whose number is 4 % lower, past the 3 % line: it must turn red.
prompt_memory_after() { # the PRESET_BOOT_AFTER hook of preset_boot_row: prints pass, or why not
    local cell="$isa/$preset" out table="$REPO_ROOT/tools/gate/prompt_memory.tsv"
    preset_boot_wait '^\[MM\] Confirmed start: [0-9]+ of ' 180 || { echo "the start was not confirmed ($verdict)"; return 1; }
    if [ "${PROMPT_MEMORY_CANARY:-}" = 1 ]; then
        table="$log.tsv"; cp "$REPO_ROOT/tools/gate/prompt_memory.tsv" "$table"
        out="$(python3 "$REPO_ROOT/tools/gate/prompt_memory.py" "$cell" --lowered 4 --table "$table" 2>&1)" || { echo "$out"; return 1; }
        out="$(python3 "$REPO_ROOT/tools/gate/prompt_memory.py" "$cell" "$log" --table "$table" 2>&1)"
        rm -f "$table"
        if printf '%s\n' "$out" | grep -q "^FAIL (prompt memory): $cell: grew from "; then echo pass; return 0; fi
        echo "the judge did not turn red 4 % past the number: $out"; return 1
    fi
    if out="$(python3 "$REPO_ROOT/tools/gate/prompt_memory.py" "$cell" "$log" 2>&1)"; then echo pass; return 0; fi
    echo "$out (a lower number: python3 tools/gate/prompt_memory.py $cell <log> --update)"; return 1
}
prompt_memory_row() { # prompt_memory_row <desktop|server> <isa> [canary]
    local PRESET_BOOT_TAG="memory${3:+-$3}" PRESET_BOOT_AFTER=prompt_memory_after PROMPT_MEMORY_CANARY="${3:+1}" PRESET_BOOT_ALL=1
    preset_boot_row "$1" "$2"
}
par -s "preset boot: desktop riscv64 (memory)" prompt_memory_row desktop riscv64
par -s "preset boot: desktop aarch64 (memory)" prompt_memory_row desktop aarch64
par -s "preset boot: desktop x86_64 (memory)" prompt_memory_row desktop x86_64
par -s "preset boot: server riscv64 (memory)" prompt_memory_row server riscv64
par -s "preset boot: server aarch64 (memory)" prompt_memory_row server aarch64
par -s "preset boot: server x86_64 (memory)" prompt_memory_row server x86_64
par -s "preset boot: server riscv64 (memory-canary)" prompt_memory_row server riscv64 canary
} # gate rows

# gate-slot: preset_boot_pb_preset_pb_isa 10
gate_rows_preset_boot_pb_preset_pb_isa() {
        par -s "preset boot: $pb_preset $pb_isa" preset_boot_row "$pb_preset" "$pb_isa"
} # gate rows

# gate-slot: preset_boot_robot_pb_isa_hardened 10
gate_rows_preset_boot_robot_pb_isa_hardened() {
# The robot's release posture on its QEMU cell: a released robot is Hardened (config/axes/Kconfig.security).
        par -s "preset boot: robot $pb_isa (hardened)" preset_lines_row robot "$pb_isa" hardened CONFIG_SECURITY_HARDENED=y
} # gate rows

# gate-slot: preset_boot_server_pb_isa_nossh 10
gate_rows_preset_boot_server_pb_isa_nossh() {
# A server built without its SSH door: it builds and boots to the shell, and nothing starts SSHD.ELF.
        par -s "preset boot: server $pb_isa (nossh)" preset_lines_row server "$pb_isa" nossh CONFIG_SSHD=n
} # gate rows

# gate-slot: preset_disk_pd_preset_pd_isa 10
gate_rows_preset_disk_pd_preset_pd_isa() {
        par -s "preset boot: $pd_preset $pd_isa (nvme)" preset_disk_row "$pd_preset" "$pd_isa" nvme
        par -s "preset boot: $pd_preset $pd_isa (sata)" preset_disk_row "$pd_preset" "$pd_isa" sata
} # gate rows

# gate-slot: preset_disk_desktop_pd_isa_canary 10
gate_rows_preset_disk_desktop_pd_isa_canary() {
        # covers: CONFIG_DMA_MASTER_NEEDS_IOMMU boot
        par -s "preset boot: desktop $pd_isa (nvme, no IOMMU)" preset_disk_row desktop "$pd_isa" nvme off
        if [ "$pd_isa" = aarch64 ]; then
            # covers: CONFIG_DMA_MASTER_NEEDS_IOMMU red
            par -s "preset boot: desktop $pd_isa (nvme, no IOMMU) (masters free canary)" preset_master_free_row desktop "$pd_isa"
        fi
} # gate rows

# gate-slot: hvf_writeback_canary_row 10
gate_rows_hvf_writeback_canary_row() {
# The hazard behind azos_arch_api::mmio. One post-indexed store to a GIC register
# (canary=mmio-writeback), the semantics of a plain store: HVF ends the VM
# at the first one, after the banner and before the distributor is up, and TCG
# goes past it, so what stops the boot is the addressing form and nothing else.
hvf_writeback_canary_row() {
    local label="aarch64 hvf: a writeback store on a device aborts"
    printf "  %-26s" "${label}..."
    if ! hvf_host; then skip_row; echo "skipped (this host has no HVF)"; return; fi
    mkdir -p "$CI_LOG_DIR"
    if ! a64_kbuild "qemu"; then
        bad; echo "      the aarch64 kernel (--features qemu) did not build"; return
    fi
    local kimg="$CI_LOG_DIR/hvf-writeback.img" hlog="$CI_LOG_DIR/hvf-writeback-hvf.log" tlog="$CI_LOG_DIR/hvf-writeback-tcg.log"
    rm -f "$hlog" "$tlog"; cp "$A64_IMG" "$kimg"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -accel hvf -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$kimg" -append "canary=mmio-writeback" </dev/null >"$hlog" 2>&1 &
    local pid=$! i=0 alive=0
    # Redirected: bash reports the aborted job on its own stderr when it reaps it.
    {
        while [ "$i" -lt 120 ] && kill -0 "$pid"; do
            grep -aqF "[GIC] distributor" "$hlog" && break
            i=$((i + 1)); sleep 0.5
        done
        kill -0 "$pid" && alive=1
        kill -9 "$pid"; wait "$pid"
    } 2>/dev/null
    if [ "$alive" = 1 ] || ! grep -aqF "[GIC] MMIO mapped" "$hlog" || grep -aqF "[GIC] distributor" "$hlog"; then
        bad; echo "      under HVF the post-indexed GIC store did not end the VM at the GIC"
        tr -d '\r' <"$hlog" | tail -3 | sed 's/^/        /'; echo "      log kept: $hlog"; rm -f "$kimg"; return
    fi
    "$QEMU_A64" -M virt,gic-version=3 -accel tcg -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$kimg" -append "canary=mmio-writeback" </dev/null >"$tlog" 2>&1 &
    pid=$!; i=0
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        grep -aqF "[GIC] distributor" "$tlog" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$kimg"
    if ! grep -aqF "[GIC] distributor" "$tlog"; then
        bad; echo "      the same kernel did not get past the GIC under TCG either: not the addressing form"
        tr -d '\r' <"$tlog" | tail -3 | sed 's/^/        /'; echo "      log kept: $tlog"; return
    fi
    ok; rm -f "$hlog" "$tlog"
}
par "aarch64 hvf: a writeback store on a device aborts" hvf_writeback_canary_row
} # gate rows

# gate-slot: ktest_row 36
gate_rows_riscv64_uefi_boot_arch_hal() {
    efi_packer_row() {
        printf '  %-26s' "$1..."
        local out
        if out="$(python3 -BI "$REPO_ROOT/tests/host/uefi-tests/test_elf_to_pe.py" 2>&1)"; then ok
        else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
    }
    host_job mutant_row "uefi: PLIC context canary" riscv-context-shifted
    host_job mutant_row "uefi: IMSIC order canary" imsic-order-ignored
    host_job mutant_row "uefi: RHCT processor canary" rhct-uid-ignored
    ci_row "uefi: ELF to PE packer" efi_packer_row "uefi: ELF to PE packer"
    host_job mutant_row "uefi: kernel over firmware memory canary" efi-kernel-over-firmware
    host_job mutant_row "uefi: Image header canary" efi-image-header-unchecked
    host_job mutant_row "uefi: ACPI checksum canary" acpi-checksum-ignored
    host_job mutant_row "uefi: ACPI length canary" acpi-length-unbounded
    host_job mutant_row "uefi: RAM bank dropped canary" acpi-bank-dropped
    host_job mutant_row "boot table: second token canary" boot-token-shared
    host_job mutant_row "boot table: dropped token kept canary" boot-token-kept
    host_job mutant_row "boot table: one table twice canary" boot-pair-same
    host_job mutant_row "boot table: static mut back canary" boot-tables-static-mut
    host_job mutant_row "x86 msr: outside writes unlisted canary" x86-msr-list-open
    host_job mutant_row "x86 msr: bank control writable canary" x86-msr-bank-ctl
    host_job mutant_row "x86 msr: user GS base unchecked canary" x86-user-gs-unchecked
    host_job mutant_row "control writers: x86 wrmsr public canary" x86-wrmsr-public
    host_job mutant_row "control writers: a64 TCR public canary" a64-tcr-public
    host_job mutant_row "control writers: a64 SCTLR public canary" a64-sctlr-public
    host_job mutant_row "control writers: a64 TTBR0 install public canary" a64-ttbr0-flush-public
} # gate rows
