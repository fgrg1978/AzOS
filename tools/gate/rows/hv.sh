# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: opt_s_canary_row 280
gate_rows_aarch64_bhb_guest_exit_clear_dropped_canary() {
host_job mutant_row "aarch64 bhb: guest exit clear dropped canary" a64-bhb-guest-exit-dropped
# The virtual-machine monitor's device models (tests/host/vmmd-tests): each
# canary removes one check and requires exactly its test to fail.
host_job host_canary_row "vmmd: vq bounds canary" vmmd-tests canary-vq-no-bounds \
    a_descriptor_outside_ram_is_refused_before_it_is_touched
host_job host_canary_row "vmmd: blk capacity canary" vmmd-tests canary-blk-no-capacity-check \
    a_request_past_the_end_of_the_disk_never_reaches_the_store
host_job host_canary_row "vmmd: blk read-only canary" vmmd-tests canary-blk-ro-ignored \
    a_write_to_a_read_only_disk_is_refused_whatever_the_driver_negotiated
host_job host_canary_row "vmmd: DRIVER_OK canary" vmmd-tests canary-driver-ok-unchecked \
    driver_ok_written_first_serves_nothing
host_job host_canary_row "vmmd: store budget canary" vmmd-tests canary-store-unbounded \
    the_store_stops_at_its_budget_and_goes_on_from_there
host_job host_canary_row "vmmd: console filter canary" vmmd-tests canary-term-unfiltered \
    escape_sequences_and_control_bytes_cannot_reach_the_console
host_job host_canary_row "vmmd: console rate canary" vmmd-tests canary-term-unlimited \
    a_guest_that_prints_in_a_loop_loses_bytes_and_the_console_gets_one_notice
host_job host_canary_row "vmmd: egress ceiling canary" vmmd-tests canary-egress-open \
    a_store_the_envelope_refuses_never_reaches_vmmd_but_a_load_does
host_job host_canary_row "vmmd: kernel bounds canary" vmmd-tests canary-elf-no-bounds \
    a_segment_outside_guest_ram_is_refused_before_a_byte_is_written
host_job host_canary_row "vmmd: control ceiling canary" vmmd-tests canary-ctl-no-ceiling \
    a_guest_cannot_be_given_more_than_its_row_declares
host_job host_canary_row "vmmd: control image name canary" vmmd-tests canary-ctl-image-unchecked \
    an_image_name_that_climbs_or_is_absolute_is_refused_before_the_host_sees_it
# One pass of the device models is bounded, a request's length fits its used entry,
# the models see the guest's memory and a missing backend has no window.
host_job host_canary_row "vmmd: console pass bytes canary" vmmd-tests canary-vmmd-pass-unbounded \
    a_console_chain_aliasing_ram_is_sent_a_bounded_piece_per_pass
host_job host_canary_row "vmmd: console pass chains canary" vmmd-tests canary-vmmd-pass-unbounded \
    a_console_pass_ends_when_the_ring_has_been_served_once
host_job host_canary_row "vmmd: block pass chains canary" vmmd-tests canary-vmmd-pass-unbounded \
    a_block_pass_ends_when_the_ring_has_been_served_once
host_job host_canary_row "vmmd: flush pacing canary" vmmd-tests canary-flush-unmetered \
    a_flush_storm_is_paced_at_one_fsync_per_pass
host_job host_canary_row "vmmd: used length canary" vmmd-tests canary-blk-len-truncates \
    a_request_longer_than_the_used_length_can_say_is_refused
host_job host_canary_row "vmmd: limited view canary" vmmd-tests canary-vmmd-limited-unbounded \
    a_queue_past_the_guests_memory_is_not_ready_through_the_limited_view
host_job host_canary_row "vmmd: window without model canary" vmmd-tests canary-vmmd-window-without-model \
    a_row_backend_with_no_model_gets_no_window
} # gate rows

# gate-slot: opt_s_canary_row 300
gate_rows_hv_rt_hart_canary() {
# The hypervisor core (tests/host/hv-tests): a vCPU never runs on a real-time
# hart, a failed stage-2 map leaves nothing mapped, and the envelope's ceiling
# on a guest's reach holds.
host_job host_canary_row "hv: rt hart canary" hv-tests canary-rt-hart \
    a_vcpu_never_gets_a_hart_that_holds_a_deadline_reservation
host_job host_canary_row "hv: stage-2 rollback canary" hv-tests canary-no-rollback \
    a_map_that_runs_out_of_table_memory_leaves_no_page_behind
host_job host_canary_row "hv: egress ceiling canary" hv-tests canary-egress-open \
    a_store_past_the_envelope_is_refused_and_a_load_is_not
host_job host_canary_row "hv: vm clock canary" hv-tests canary-clock-per-vcpu \
    a_vcpu_started_after_a_pause_is_told_the_time_the_running_one_was_told
# The resident monitor's pure checks and tables (crates/core/hyp-api, hyp-mon's
# ptcheck.rs): a donated page may not be the locked table pool; a key request
# is read only from RAM; a one-shot lock call is latched after its request
# passes, not before; a confidential boot names the locks it lacks; an EL2
# stack slot belongs to a core by full affinity and a power cycle does not
# take a new one.
host_job host_canary_row "hyp: M-4 guard of the table pool canary" hv-tests canary-guard-pool \
    the_locked_table_pool_cannot_be_donated
host_job host_canary_row "hyp: M-4 key request outside RAM canary" hv-tests canary-derive-no-ram \
    a_request_is_read_only_from_aligned_kernel_memory
host_job host_canary_row "hyp: M-1 LPIs on an unprogrammed redistributor canary" hv-tests canary-rd-lpi-open \
    only_the_redistributor_the_monitor_programmed_may_have_lpis_enabled
host_job host_canary_row "hyp: pool alignment canary" hv-tests canary-pool-unaligned \
    every_run_of_tables_the_pool_hands_out_is_aligned_to_its_size
host_job host_canary_row "hyp: M-3 latch after validation canary" hv-tests canary-latch-first \
    a_one_shot_call_is_latched_only_by_a_request_that_passes
host_job host_canary_row "hyp: M-3 missing invariants canary" hv-tests canary-missing-inv \
    a_confidential_boot_needs_every_lock_in_force
host_job host_canary_row "hyp: M-2 power-cycle slots canary" hv-tests hyp-pe-seq-canary \
    a_core_that_cycles_power_keeps_its_slot
host_job host_canary_row "hyp: M-2 affinity key canary" hv-tests hyp-pe-aff0-canary \
    a_dynamiq_core_is_told_apart_by_its_whole_affinity
host_job host_canary_row "hyp: L-2 SCTLR whole-write canary" hv-tests hyp-sctlr-or-canary \
    the_el2_sctlr_is_written_whole_with_its_res1_bits_and_the_three_enables
host_job host_canary_row "hyp: L-2 HCRX on every HCX core canary" hv-tests hyp-hcrx-skip-canary \
    hcrx_is_written_on_every_core_that_has_it
host_job host_canary_row "hyp: L-1 reflection by aborted EL canary" hv-tests hyp-reflect-el1h-canary \
    a_stage2_abort_is_reflected_to_the_vector_of_the_aborted_el
# L-3: the board's Device gigabytes (CONFIG_HYP_MON_DEVICE_GIBS) reach the
# monitor's identity map. Two builds, mask 0x1 and 0x0: gigabyte 0's descriptor
# in the image (IDENTITY_L1[0]) is Device (0x401) and Normal (0x705).
hyp_device_mask_row() {
    local label="$1" d nm elf addr w1 w0
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    d="$AZOS_OUT/build/hyp-device-mask"; mkdir -p "$d"
    nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
    elf="$AZOS_OUT/target/hyp-device-mask/aarch64-unknown-none-softfloat/release/hyp-mon"
    for m in 1 0; do
        printf 'CONFIG_HYP_MON_DEVICE_GIBS=0x%s\n' "$m" >"$d/m$m.config"
        KCONFIG_CONFIG="$d/m$m.config" HYP_MON_TARGET_DIR="$AZOS_OUT/target/hyp-device-mask" \
            bash "$REPO_ROOT/tools/build/hyp_mon.sh" aarch64 "$d/m$m.bin" >/dev/null 2>&1 \
            || { bad; echo "      the monitor did not build with mask 0x$m"; return; }
        addr="$("$nm" "$elf" | awk '$3 == "IDENTITY_L1" { print $1 }')"
        eval "w$m=\$(python3 -I -c 'import sys; print(hex(int.from_bytes(open(sys.argv[1], \"rb\").read()[int(sys.argv[2], 16):][:8], \"little\")))' \"$d/m$m.bin\" \"$addr\")"
    done
    if [ "$w1" = 0x401 ] && [ "$w0" = 0x705 ]; then ok
    else bad; echo "      IDENTITY_L1[0] is $w1 with mask 0x1 (want 0x401) and $w0 with 0x0 (want 0x705)"; fi
}
host_job hyp_device_mask_row "hyp: L-3 device gigabytes reach the identity map (build)"
host_job host_canary_row "hyp: L-3 device map canary" hv-tests canary-device-map-open \
    the_device_gigabytes_come_from_the_boards_mask_not_from_the_monitor
} # gate rows

# gate-slot: opt_s_canary_row 320
gate_rows_hyp_l_4_vlpi_frame_pointers_canary() {
host_job host_canary_row "hyp: L-4 VLPI frame pointers canary" hv-tests canary-rd-vlpi-open \
    the_vlpi_frame_of_a_gicv4_redistributor_has_no_table_pointer_the_host_may_write
} # gate rows

# gate-slot: linux_seccomp_launch 20
gate_rows_hyp_refusal_row() {
# VIRT_SPLIT and SECURITY_CONFIDENTIAL are refused while no ISA has a resident
# monitor (R13 of the split design): `make config` does not offer them, a
# config that asks is reported, a hand-written .config stops the azos_limits
# build. The canary row judges a Kconfig copy without the dependency and must
# see the judge go red (tools/gate/hyp_refusal_row.py).
hyp_refusal_row() { # <label> <isa> [--canary]
    local label="$1" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if out="$(CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/hyp-refusal" python3 "${REPO_ROOT}/tools/gate/hyp_refusal_row.py" "${@:2}" 2>&1)"; then
        ok; printf '%s\n' "$out" | sed -n '1p'
    else bad; printf '%s\n' "$out" | sed -n '1,6p'; fi
}
host_job hyp_refusal_row "split: refused at config (rv)" riscv64
host_job hyp_refusal_row "split: refusal canary (rv)" riscv64 --canary
host_job hyp_refusal_row "split: refused at config (arm)" aarch64
host_job hyp_refusal_row "split: refusal canary (arm)" aarch64 --canary
host_job hyp_refusal_row "split: refused at config (x86)" x86_64
host_job hyp_refusal_row "split: refusal canary (x86)" x86_64 --canary
} # gate rows

