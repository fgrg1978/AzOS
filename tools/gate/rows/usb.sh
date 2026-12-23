# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: opt_s_canary_row 410
gate_rows_fuzz_usb_descriptor_replay_canary() {
# USB host (azos_usb): each canary puts one xHCI/core bug back (a 64-bit DMA
# address handed to a 32-bit controller, a ring cycle bit, an unplug that leaves
# the device, a DWC3 gadget port driven as a host, ...) and requires exactly its
# test to fail (tests/host/usb-tests, table in src/lib.rs).
# Corpus replay of the fuzz targets (tests/fuzz/<crate>-fuzz/corpus): each host
# suite replays its seeds without the fuzzer, and the seeds that stand for a
# refusal or a verdict go red under the parser's canary.
host_job host_canary_row "fuzz: usb descriptor replay canary" usb-tests canary-ep0-data-endpoint \
    the_checked_in_usb_descriptors_replay_clean
} # gate rows

# gate-slot: opt_s_canary_row 500
gate_rows_usb_ac64_canary() {
host_job host_canary_row "usb: ac64 canary" usb-tests canary-ac64 \
    controller_without_ac64_gets_low_memory
host_job host_canary_row "usb: 64-byte contexts canary" usb-tests canary-csz \
    controller_with_64_byte_contexts_enumerates
host_job host_canary_row "usb: scratchpad canary" usb-tests canary-scratchpad \
    scratchpad_count_is_the_split_field
host_job host_canary_row "usb: cycle bit canary" usb-tests canary-cycle \
    command_ring_wraps_over_the_link_trb
host_job host_canary_row "usb: ERDP EHB canary" usb-tests canary-erdp-ehb \
    event_handler_busy_is_cleared_after_each_drain
host_job host_canary_row "usb: 64 KiB boundary canary" usb-tests canary-64k \
    transfer_across_a_64k_boundary_is_split
host_job host_canary_row "usb: route string canary" usb-tests canary-route \
    route_string_names_the_hub_ports
host_job host_canary_row "usb: unplug canary" usb-tests canary-unplug \
    unplug_removes_the_device
host_job host_canary_row "usb: DWC3 dr_mode canary" usb-tests canary-dr-mode \
    a_dwc3_is_a_host_only_when_the_device_tree_says_so
# The device fault policy on xHCI (tests/host/usb-tests `reset`): the first
# timeout latches the controller (no reset), the core keeps the devices a
# reset controller forgot, a reset keeps the event ring's old cursor, a host
# system error latches the controller (no reset).
host_job host_canary_row "usb: no reset canary" usb-tests canary-xhci-no-reset \
    a_command_timeout_resets_the_controller_and_the_device_comes_back
host_job host_canary_row "usb: reset keeps devices canary" usb-tests canary-xhci-reset-keeps-devices \
    a_command_timeout_resets_the_controller_and_the_device_comes_back
host_job host_canary_row "usb: reset event ring canary" usb-tests canary-xhci-reset-event-ring \
    a_command_timeout_resets_the_controller_and_the_device_comes_back
host_job host_canary_row "usb: HSE latches canary" usb-tests canary-xhci-hse-latches \
    a_host_system_error_resets_the_controller_and_a_second_latches_it
# Registers the controller names stay inside its BAR, and a transfer event that names no queued
# descriptor completes nothing (tests/host/usb-tests `window`, `short`).
host_job host_canary_row "usb: window unbounded canary" usb-tests canary-xhci-window-unbounded \
    no_room_means_no_start
host_job host_canary_row "usb: xecp unbounded canary" usb-tests canary-xhci-window-unbounded \
    xecp_past_window_refused
host_job host_canary_row "usb: stray event canary" usb-tests canary-xhci-stray-completes \
    trailing_event_completes_nothing
# The DWC2 host driver under the same core (tests/host/usb-tests, `dwc2`, over a
# register-level DWC2 mock): HPRT0 written back as read, the data toggle never
# read back, an IN tail received in place, a split skipped.
host_job host_canary_row "usb: DWC2 HPRT0 W1C canary" usb-tests canary-dwc2-hprt-w1c \
    a_full_speed_device_on_the_root_port_is_addressed_and_configured
host_job host_canary_row "usb: DWC2 toggle canary" usb-tests canary-dwc2-toggle \
    consecutive_bulk_transfers_keep_the_data_toggle
host_job host_canary_row "usb: DWC2 IN bounce canary" usb-tests canary-dwc2-no-bounce \
    an_in_shorter_than_a_packet_is_bounced_and_never_overruns
host_job host_canary_row "usb: DWC2 split canary" usb-tests canary-dwc2-split \
    a_full_speed_device_behind_a_high_speed_hub_is_refused_without_a_split
} # gate rows

# gate-slot: opt_s_canary_row 520
gate_rows_usb_arena_clean_canary() {
host_job host_canary_row "usb: arena clean canary" usb-tests canary-arena-clean \
    a_noncoherent_controller_enumerates_through_a_hub_and_reuses_its_pages
# A class driver in ring 3 (azos_usb::ring3, tests/host/usb-tests `ring3`): the
# bridge hands the controller only buffers inside the driver's window, serves
# only claims it offered, and cleans the caches around a transfer.
host_job host_canary_row "usb: ring-3 window unchecked canary" usb-tests canary-window-unchecked \
    transfer_outside_window_refused
host_job host_canary_row "usb: ring-3 claim unchecked canary" usb-tests canary-claim-unchecked \
    unoffered_claim_is_denied
host_job host_canary_row "usb: ring-3 no cache sync canary" usb-tests canary-bridge-no-sync \
    noncoherent_sync_by_bridge
} # gate rows

# gate-slot: opt_s_canary_row 560
gate_rows_usb_closed_control_pipe_keeps_its_transfer_canary() {
host_job host_canary_row "usb: closed control pipe keeps its transfer canary" usb-tests canary-ep0-close-no-abort \
    closing_a_control_pipe_stops_what_it_has_queued
host_job host_canary_row "usb: timed-out core control stays queued canary" usb-tests canary-core-control-no-abort \
    a_core_control_that_times_out_is_taken_off_endpoint_0
host_job host_canary_row "usb: refused drop taken for done canary" usb-tests canary-xhci-refusal-ignored \
    a_refused_drop_resets_the_controller
host_job host_canary_row "usb: refused reset endpoint taken for done canary" usb-tests canary-xhci-refusal-ignored \
    a_refused_reset_endpoint_resets_the_controller
host_job host_canary_row "usb: dead controller frees its memory canary" usb-tests canary-dead-hc-frees \
    a_dead_controller_keeps_the_memory_it_was_given
host_job mutant_row "usb: mute device resets the controller canary" usb-xhci-mute-resets
host_job host_canary_row "usb: DWC2 stuck channel taken for halted canary" usb-tests canary-dwc2-halt-ignored \
    a_channel_that_will_not_halt_kills_the_controller
} # gate rows

# gate-slot: opt_s_canary_row 590
gate_rows_usb_msc_no_reset_recovery_canary() {
# USB mass storage (azos_usb::class::msc) and its volume (azos_fs::usbvol):
# without Reset Recovery a phase error fails the disk instead of being
# recovered (tests/host/usb-tests `msc`); with a pulled stick's inodes left on
# its backend, a descriptor opened on the first stick reads the next stick's
# file of the same name (tests/host/fs-tests `usb_volume`).
host_job host_canary_row "usb-msc: no reset recovery canary" usb-tests canary-msc-no-recovery \
    a_phase_error_is_recovered_and_the_command_runs_again
} # gate rows

# gate-slot: opt_s_canary_row 610
gate_rows_usb_msc_medium_change_retried_canary() {
# A card swapped under an enumerated reader (USB_MSC_MEDIUM_CHANGE): the
# attention is retried through under the old capacity, or a ready disk that
# fails or re-identifies retires nothing (tests/host/usb-tests `msc`); the
# dirty stick's check repairs although USB_VOLUME_REPAIR is off
# (fs-tests `usb_volume`).
host_job host_canary_row "usb-msc: medium change retried canary" usb-tests canary-msc-medium-retried \
    a_medium_change_under_an_io_re_identifies_the_unit
host_job host_canary_row "usb-msc: failed disk keeps its volume canary" usb-tests canary-msc-look-ignores-failure \
    a_disk_that_stops_being_ready_retires_its_volume
} # gate rows

# gate-slot: opt_s_canary_row 670
gate_rows_usb_isochronous_halt_canary() {
# USB video class (azos_usb::class::uvc) and the isochronous pipes under it:
# each canary puts one bug back (an isochronous endpoint halting on a bus error,
# the packets of a burst not counted, a payload's error flag ignored, the frame
# the stream starts in delivered, FID toggles not ending a frame, the 26-byte
# PROBE block for every camera, the first setting selected whatever it carries)
# and requires its test to fail (tests/host/usb-uvc-tests, table in src/lib.rs).
host_job host_canary_row "usb: isochronous halt canary" usb-uvc-tests canary-isoch-halt \
    a_lost_interval_completes_with_its_code_and_the_endpoint_keeps_running
host_job host_canary_row "usb: isochronous burst canary" usb-uvc-tests canary-isoch-burst \
    an_interval_is_one_isoch_trb_with_its_burst_fields
host_job host_canary_row "usb-uvc: error flag canary" usb-uvc-tests canary-uvc-err \
    a_payload_flagged_with_the_error_bit_drops_its_frame_and_the_next_one_is_fine
host_job host_canary_row "usb-uvc: stream start canary" usb-uvc-tests canary-uvc-sync \
    a_stream_that_starts_mid_frame_delivers_nothing_of_that_frame
host_job host_canary_row "usb-uvc: FID toggle canary" usb-uvc-tests canary-uvc-fid \
    a_camera_that_never_sets_eof_ends_its_frames_at_the_toggle
host_job host_canary_row "usb-uvc: probe block length canary" usb-uvc-tests canary-uvc-probe-len \
    a_camera_is_negotiated_and_left_idle_until_somebody_reads
host_job host_canary_row "usb-uvc: setting choice canary" usb-uvc-tests canary-uvc-alt \
    a_reader_starts_the_stream_with_commit_and_the_smallest_setting_that_carries_it
host_job host_canary_row "usb-uvc: bulk payload overflow canary" usb-uvc-tests canary-uvc-payload-overflow \
    a_bulk_camera_naming_an_absurd_payload_size_is_refused_not_a_kernel_abort
# USB admission (azos_usb::admit), the per-port failure budget and the descriptor
# guards: each canary puts the bug back and its test must go red.
host_job host_canary_row "usb: admission rows canary" usb-tests canary-admit-all \
    a_row_admits_the_interfaces_it_names_and_only_those
} # gate rows

# gate-slot: opt_s_canary_row 690
gate_rows_usb_endpoint_0_as_data_canary() {
host_job host_canary_row "usb: endpoint 0 as data canary" usb-tests canary-ep0-data-endpoint \
    an_endpoint_numbered_0_is_not_a_data_endpoint
host_job host_canary_row "usb: claim generation canary" usb-tests canary-gen-u16 \
    a_claim_whose_generation_differs_above_bit_16_names_nothing
host_job host_canary_row "usb: no strike canary" usb-tests canary-no-strike \
    a_device_its_driver_gave_up_on_is_not_admitted_again_at_once
host_job host_canary_row "usb: strikes cleared by a plug canary" usb-tests canary-strike-cleared-on-success \
    a_device_its_driver_gave_up_on_is_not_admitted_again_at_once
} # gate rows

# gate-slot: opt_s_canary_row 710
gate_rows_usb_mass_storage_give_up_uncharged_canary() {
# Every class driver that gives up on its device charges the device's port
# (UsbDevice::misbehaved); canary-give-up-uncharged is the shared canary and
# each driver's test is the one that goes red.
host_job host_canary_row "usb: mass storage give-up uncharged canary" usb-tests canary-give-up-uncharged \
    a_disk_given_up_on_is_charged_to_its_port
host_job host_canary_row "usb: reader without a medium charged canary" usb-tests canary-charge-not-ready \
    a_reader_without_a_medium_is_not_charged
} # gate rows

# gate-slot: opt_s_canary_row 730
gate_rows_usb_uvc_camera_negotiation_give_up_uncharged_canary() {
host_job host_canary_row "usb-uvc: camera negotiation give-up uncharged canary" usb-uvc-tests canary-give-up-uncharged \
    a_camera_that_stalls_probe_is_charged_to_its_port
host_job host_canary_row "usb-uvc: camera stream give-up uncharged canary" usb-uvc-tests canary-give-up-uncharged \
    a_stream_given_up_on_is_charged_to_its_port
} # gate rows

# gate-slot: usb_limits_row 10
gate_rows_usb_limits_row() {
usb_limits_row() { # <label>
    local out cfg="$AZOS_OUT/build/usb-limits-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    usb_limits_cfg "$cfg" || { bad; echo "      $cfg lost the USB_FAULT limits"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/usb-tests-limits" \
        host_cargo out "${REPO_ROOT}/tests/host/usb-tests" test --release -- configured a_device_its_driver_gave_up
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
usb_limits_canary_row() { # <label>
    local out cfg="$AZOS_OUT/build/usb-limits-host-canary.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    usb_limits_cfg "$cfg" || { bad; echo "      $cfg lost the USB_FAULT limits"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/usb-tests-limits-canary" \
        host_cargo out "${REPO_ROOT}/tests/host/usb-tests" test --release --features canary-limits-fixed -- configured a_device_its_driver_gave_up
    if echo "$out" | qgrep -qE "test result: FAILED\. [0-9]+ passed; [1-9][0-9]* failed"; then ok
    else
        bad; echo "      canary-limits-fixed: the limit tests did not fail with constants"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job usb_limits_row "usb: strike, window and ban limits from Kconfig"
host_job usb_limits_canary_row "usb: fixed limits canary"
host_job host_canary_row "usb: port failure budget canary" usb-tests canary-port-no-budget \
    a_port_that_keeps_failing_is_left_alone_for_a_while
host_job host_canary_row "usb: hub status length canary" usb-tests canary-hub-mps \
    a_hub_with_another_endpoint_listed_first_still_reports_all_its_ports
} # gate rows

# gate-slot: usb_limits_row 30
gate_rows_usb_hub_status_budget_canary() {
host_job host_canary_row "usb: hub status budget canary" usb-tests canary-hub-status-no-budget \
    a_hub_that_never_answers_for_its_ports_is_dropped
host_job host_canary_row "usb: failure table eviction canary" usb-tests canary-budget-round-robin \
    a_full_failure_table_keeps_the_ports_being_ignored
host_job host_canary_row "usb: removed hub budget canary" usb-tests canary-budget-keeps-children \
    a_replugged_hub_starts_its_ports_with_a_clean_budget
} # gate rows

# gate-slot: net_reset_row 20
gate_rows_usb_reset_row() {
    # The xHCI controller's reset after a timeout (`dev_reset_verdict`): a
    # command never answered (`xhci-command-drop`) in a Kconfig CHAOS kernel,
    # with a keyboard and a stick on a `qemu-xhci` (the first boot of a USB
    # device in the gate). The first command after boot init is the first
    # device's Enable Slot; after the reset both are enumerated again and the
    # mass-storage class driver reads the stick: sector 0, or the FAT32 mount
    # that USB_STORAGE_VOLUME (default y with USB_STORAGE) makes instead. The class
    # drivers' side of a reset (their devices go away and come back, the
    # transfers in flight end Disconnected) is tests/host/usb-tests (`reset`).
    usb_reset_row() { # usb_reset_row <riscv64|aarch64> <once|twice>
        local isa="$1" mode="$2" label rate dsrc
        if [ "$mode" = once ]; then label="usb: timeout resets once ($isa)"; rate=1:1; else label="usb: second timeout latches ($isa)"; rate=1; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/usb-reset-$mode-$isa.log" stick="$CI_LOG_DIR/usb-reset-$mode-$isa.img"
        local kcopy="$CI_LOG_DIR/kernel-usb-reset-$mode-$isa"
        if [ "$isa" = riscv64 ]; then
            dsrc=$AZOS_OUT/build/disk.img
            kbuild "qemu,pci,usb-xhci,usb-storage,chaos" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
        else
            dsrc=$AZOS_OUT/build/disk-aarch64.img
            a64_kbuild "qemu,pci,usb-xhci,usb-storage,chaos" || return; a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
        fi
        fresh_disk "$dsrc" || return
        cp "$dsrc.pristine" "$stick"
        rm -f "$log"
        par_ready
        local dev=(-m 256M -append "chaos=xhci-command-drop:$rate" -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0
            -drive "if=none,id=stick,format=raw,file=$stick" -device usb-storage,bus=xhci.0,drive=stick)
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        fi
        if [ "$mode" = once ]; then
            dev_boot_wait $! "$log" 90 "mass storage sector 0 read|volume mounted at /usb|xhci timed out again"
        else
            dev_boot_wait $! "$log" 90 "xhci timed out again"
        fi
        rm -f "$stick" "$kcopy"
        dev_reset_verdict "$mode" "$log" USB xhci '\[USB\] xhci timed out after [0-9]* ms: device reset' \
            'USB\] (mass storage sector 0 read: boot signature present|volume mounted at /usb: FAT32)'
    }
} # gate rows

# gate-slot: net_reset_row 40
gate_rows_usb_timeout_resets_once_riscv64() {
    par "usb: timeout resets once (riscv64)" usb_reset_row riscv64 once
    par "usb: second timeout latches (riscv64)" usb_reset_row riscv64 twice
} # gate rows

