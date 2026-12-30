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
host_job mutant_row "fuzz: usb class replay NTB canary" usb-fuzz-ntb-bounds
host_job mutant_row "fuzz: usb class replay SMSC canary" usb-fuzz-smsc-bounds
host_job mutant_row "fuzz: usb class replay window canary" usb-fuzz-window-pipe
host_job mutant_row "fuzz: usb class replay CSW canary" usb-fuzz-csw-signature
host_job mutant_row "fuzz: hid replay control limit canary" usb-fuzz-hid-controls
host_job mutant_row "fuzz: hid replay global stack canary" usb-fuzz-hid-stack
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
# The controller is taken from the firmware before its DMA is confined; one the firmware keeps is said.
host_job host_canary_row "usb: firmware keeps the controller canary" usb-tests canary-xhci-handoff-unheard \
    stuck_firmware_is_reported
host_job host_canary_row "usb: stream context type canary" usb-tests canary-xhci-stream-type \
    streams_complete_out_of_order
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
host_job host_canary_row "usb: ring-3 unplug drops transfers canary" usb-tests canary-unplug-drops-transfers \
    unplug_fails_queued_transfers
host_job host_canary_row "usb: ring-3 gone pipe pinned canary" usb-tests canary-gone-pins-slots \
    stuck_driver_frees_gone_pipe
host_job host_canary_row "usb: ring-3 stale submission runs canary" usb-tests canary-stale-sub-runs \
    stale_transfer_skips_reused_pipe
host_job host_canary_row "usb: ring-3 hello without a window unanswered canary" usb-tests canary-unarmed-silent \
    unarmed_hello_is_told_nothing_to_serve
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
host_job mutant_row "usb: the public tree names a device canary" usb-maker-in-public
host_job mutant_row "usb: the public tree tells a device's numbers canary" usb-numbers-in-public
host_job mutant_row "usb: the view loses the device's name canary" usb-view-unnamed
host_job mutant_row "usb: free before halt canary" usb-free-before-halt
host_job mutant_row "usb: running controller frees canary" usb-free-never-halted
host_job host_canary_row "usb: DWC2 stuck channel taken for halted canary" usb-tests canary-dwc2-halt-ignored \
    a_channel_that_will_not_halt_kills_the_controller
# Offsets are checked before the first write, and what a controller that never
# confirmed its stop was lent is neither freed nor used again.
host_job mutant_row "usb: hand-over before the list is checked canary" usb-xhci-handover-before-walk
host_job mutant_row "usb: unaligned operational registers canary" usb-xhci-odd-caplength
host_job mutant_row "usb: close hides an unconfirmed stop canary" usb-close-hides-failure
host_job mutant_row "usb: dead controller opens a pipe canary" usb-dead-opens
host_job mutant_row "usb: kept pages not counted canary" usb-quarantine-uncounted
host_job mutant_row "usb: DWC2 drop hides a running channel canary" usb-dwc2-drop-hides-failure
host_job mutant_row "usb: ring-3 window reused canary" usb-ring3-window-reused
host_job mutant_row "usb: ring-3 close gives up early canary" usb-ring3-close-gives-up
host_job mutant_row "usb: unanswered ring-3 close canary" usb-ring3-silence-is-no-pipe
host_job mutant_row "usb: rung but unanswered ring-3 hello canary" usb-ring3-hello-unbounded
host_job mutant_row "usb-msc: unstopped buffer reused canary" usb-msc-reuses-unstopped
host_job mutant_row "usb-uvc: unstopped stream restarted canary" usb-uvc-restarts-unstopped
host_job mutant_row "usb-msc: unstopped buffer freed canary" usb-msc-frees-unstopped
host_job mutant_row "usb-cdc: unstopped NIC buffer freed canary" usb-net-frees-unstopped
host_job mutant_row "usb-cdc: unstopped serial buffer freed canary" usb-acm-frees-unstopped
host_job mutant_row "usb-smsc: unstopped buffer freed canary" usb-smsc-frees-unstopped
host_job mutant_row "usb-uvc: unstopped buffers freed canary" usb-uvc-frees-unstopped
host_job mutant_row "usb-uvc: unplug keeps frame canary" usb-uvc-cleanup-keeps-frame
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
host_job mutant_row "usb: enumeration sleeps in the pass canary" usb-enum-debounce-sleeps
host_job mutant_row "usb: deaf device holds the enumeration canary" usb-enum-no-timeout
host_job mutant_row "usb: failed enumeration keeps its slot canary" usb-enum-slot-leak
host_job mutant_row "usb: flapping port starves the others canary" usb-enum-no-rotation
host_job mutant_row "usb: enumeration deadline canary" usb-enum-no-deadline
host_job mutant_row "usb: mute device resets the controller canary" usb-xhci-mute-resets
host_job mutant_row "usb: pipe waits for another's address canary" usb-xhci-no-grace
host_job mutant_row "usb: reset waited out in the pass canary" usb-xhci-reset-in-place
host_job mutant_row "usb: enumeration outlives its hub canary" usb-enum-hub-keeps-job
host_job mutant_row "usb: claim taken on another controller canary" usb-claim-any-controller
host_job mutant_row "usb-net: given-up function stays dead canary" usb-net-stays-dead
host_job mutant_row "usb: disk named by the head of its serial canary" usb-serial-keeps-head
host_job mutant_row "usb: root partition taken for a stick canary" topology-root-partition-free
host_job mutant_row "usb: ring-3 transfer in another controller's slice canary" usb-slice-of-first-controller
host_job mutant_row "usb-hid: keyboard forgotten in its own reset canary" usb-reset-forgets-device
host_job mutant_row "usb: given-up camera stays dead canary" usb-give-up-only-strikes
host_job mutant_row "usb: volume takes a used partition canary" usbvol-takes-used-partition
host_job mutant_row "usb: pulled card keeps its devices canary" usb-pulled-card-keeps-devices
host_job mutant_row "usb: row of another controller admits canary" usb-row-of-other-controller
host_job mutant_row "usb: hc key read in an older minor canary" usb-hc-key-in-old-minor
host_job mutant_row "pci: path to a function by bus number canary" pci-path-by-bus-number
host_job mutant_row "usb: controller generation wraps canary" usb-seat-generation-wraps
host_job mutant_row "usb: port row admits on every controller canary" usb-port-row-everywhere
host_job mutant_row "usb: listing mixes controllers canary" usb-listing-by-slot
host_job mutant_row "usb-hid: polled on the wrong controller canary" usb-hid-polls-any-controller
host_job mutant_row "usb: two controllers share pipe numbers canary" usb-pipe-numbers-meet
host_job mutant_row "usb-msc: buffer mapped for the first controller canary" usb-msc-first-controller-memory
host_job mutant_row "usb: failed enumeration never retried canary" usb-enum-one-attempt
host_job mutant_row "usb: given-up device reset for ever canary" usb-renew-without-end
host_job mutant_row "usb-msc: failed disk stays dead canary" usb-msc-stays-dead
host_job mutant_row "usb-msc: identification not recovered canary" usb-msc-probe-no-recovery
host_job mutant_row "usb-msc: stopped disk not started canary" usb-msc-never-started
host_job mutant_row "usb-msc: aborted command fails canary" usb-msc-abort-is-final
host_job mutant_row "usb-msc: failed FUA rewrite reported done canary" usb-msc-fua-assumed
host_job mutant_row "usb-msc: impossible residue taken canary" usb-msc-residue-unchecked
host_job mutant_row "usb-msc: changed capacity ignored canary" usb-msc-old-capacity
host_job mutant_row "usb-msc: flush on the command budget canary" usb-msc-flush-hurried
host_job mutant_row "usb-msc: mute disk holds power-off canary" usb-msc-power-off-waits
host_job mutant_row "usb-msc: only READ CAPACITY(10) canary" usb-msc-rc10-only
host_job mutant_row "usb-msc: LBA cut to 32 bits canary" usb-msc-read-10-always
host_job mutant_row "usb-msc: 4 KiB blocks taken for sectors canary" usb-msc-512-always
host_job mutant_row "scsi: capacity past 64 bits taken canary" scsi-capacity-overflow
host_job mutant_row "usb: 4 KiB disk's table read in sectors canary" usbvol-table-in-sectors
host_job mutant_row "usb-msc: only unit 0 addressed canary" usb-msc-first-unit-only
host_job mutant_row "usb-msc: last unit not bounded canary" usb-msc-max-lun-trusted
host_job mutant_row "usb-msc: request waits for a card canary" usb-msc-card-holds-requests
# Another card or another stick of the same name and size is another disk: it takes no command until it is taken into use.
host_job mutant_row "usb-msc: next stick is the same medium canary" usb-msc-detach-same-medium
host_job mutant_row "usb-msc: next medium takes commands canary" usb-msc-any-medium-claimed
host_job mutant_row "usb-msc: next medium is the disk asked about canary" usb-msc-any-medium-still
host_job mutant_row "usb-msc: old command starts on the next medium canary" usb-msc-any-medium-started
host_job mutant_row "usb-msc: medium in use before it was reported canary" usb-msc-accepts-unreported
host_job mutant_row "usb-uas: queued write on a changed card canary" usb-uas-card-queue
host_job mutant_row "usb-uas: one card waits for another canary" usb-uas-cards-wait
host_job mutant_row "usb-msc: disk nobody used flushed at power-off canary" usb-msc-unused-flushed
host_job mutant_row "usb-msc: writes lost on a disk nobody used canary" usb-msc-unused-unanswered
host_job mutant_row "usb: gone disk still holds the mount canary" usbvol-holder-kept
host_job mutant_row "usb: interrupt flags cleared after the dequeue pointer canary" usb-flags-cleared-after-erdp
host_job mutant_row "usb: interrupt moderation not programmed canary" usb-no-moderation
host_job mutant_row "usb: interrupts turned off come back canary" usb-irq-off-comes-back
host_job mutant_row "usb: interrupt storm uncut canary" usb-storm-uncut
host_job mutant_row "usb: interrupt on its way taken for lost canary" usb-suspect-is-lost
host_job mutant_row "usb: event found by a kick taken for a lost interrupt canary" usb-kick-is-suspect
host_job mutant_row "usb: dead interrupt never given up canary" usb-lost-never-ends
host_job mutant_row "usb: port held back forgotten in a long sleep canary" usb-held-back-port-rests
host_job mutant_row "usb: long sleep during an enumeration canary" usb-enumeration-rests
host_job mutant_row "usb: queued transfer waits out a long sleep canary" usb-queued-transfer-sleeps
host_job mutant_row "usb: one resting driver speaks for the others canary" usb-one-speaks-for-all
host_job mutant_row "usb: disk command times out late canary" usb-command-rests
host_job mutant_row "usb: empty card slot never looked at again canary" usb-empty-slot-forgotten
host_job mutant_row "usb: held key stops repeating in a long sleep canary" usb-held-key-rests
host_job mutant_row "usb: code question outlives its time in a long sleep canary" usb-question-rests
host_job mutant_row "usb: line setting waits out a long sleep canary" usb-line-setting-rests
host_job mutant_row "usb: long sleep after a lost interrupt canary" usb-missed-one-still-works
host_job mutant_row "usb: stream event completes another stream canary" usb-stream-wrong-ring
host_job mutant_row "usb: Link inside a transfer not chained canary" usb-link-unchained
host_job mutant_row "usb: stop ends a stream nobody cancelled canary" usb-stream-stop-completes
host_job mutant_row "usb: streams stay stopped after a cancel canary" usb-stream-no-restart
host_job mutant_row "usb: halted streams keep their old transfers canary" usb-stream-halt-keeps-rings
host_job mutant_row "usb: more streams than the device has canary" usb-stream-count-unchecked
host_job mutant_row "usb: empty transfer revives an old TRB canary" usb-empty-transfer-queued
host_job mutant_row "usb: attached command on another's stream canary" usb-uas-one-stream
host_job mutant_row "usb: attached drive given one command at a time canary" usb-uas-no-queue
host_job mutant_row "usb: failed attached command keeps its data transfer canary" usb-uas-data-left
host_job mutant_row "usb: attached drive that fails is lost canary" usb-uas-no-fallback
host_job mutant_row "usb: attached answer believed for any command canary" usb-uas-tag-unchecked
host_job mutant_row "usb: attached SCSI option ignored canary" usb-uas-option-ignored
host_job mutant_row "usb: full attached drive fails the command canary" usb-uas-full-fails
host_job mutant_row "usb: attached sense data read past the unit canary" usb-uas-sense-unbounded
host_job mutant_row "usb: debug line takes input unasked canary" usb-dbc-input-open
host_job mutant_row "usb: any capability taken for the debug one canary" usb-dbc-any-capability
host_job mutant_row "usb: debug line lost after a controller reset canary" usb-dbc-not-restarted
host_job mutant_row "usb: debug doorbell deaf after configuration canary" usb-dbc-run-change
host_job mutant_row "usb: halting kernel waits for the debug reader canary" usb-dbc-waits-for-ever
host_job mutant_row "usb: late debug reader misses the newest lines canary" usb-dbc-keeps-oldest
host_job mutant_row "usb: adapter address the same in every port canary" usb-nic-port-ignored
host_job mutant_row "usb: board address before the tree's canary" usb-nic-tree-ignored
host_job mutant_row "usb: adapter without an address used canary" usb-nic-made-up
host_job mutant_row "usb: port path not told canary" usb-nic-no-path
host_job mutant_row "usb: busy device suspended canary" usb-suspend-unasked
host_job mutant_row "usb: device that cannot wake its port suspended canary" usb-suspend-deaf
host_job mutant_row "usb: suspend ends the transfer that waits canary" usb-suspend-ends-transfer
host_job mutant_row "usb: port sleeps with its endpoints running canary" usb-suspend-no-stop
host_job mutant_row "usb: queued transfer does not wake its port canary" usb-suspend-deaf-queue
host_job mutant_row "usb: sleeping port polled for ever canary" usb-suspend-no-resume
host_job mutant_row "usb: keyboard with a key down suspended canary" usb-hid-suspend-held
host_job mutant_row "usb: keyboard asked for its code suspended canary" usb-hid-suspend-pending
host_job mutant_row "usb: signed Bulk-Only row ignored canary" usb-row-transport-ignored
host_job mutant_row "usb: Bulk-Only row for every disk canary" usb-row-transport-unnamed
host_job mutant_row "usb: Bulk-Only row lost when written canary" usb-row-transport-not-written
host_job mutant_row "usb: only the first unit is a disk canary" usb-units-first-only
host_job mutant_row "usb: command goes to another unit canary" usb-units-wrong-lun
host_job mutant_row "usb: disk collects another unit's answer canary" usb-units-reap-any
host_job mutant_row "usb: changed medium retires no unit canary" usb-units-change-kept
host_job mutant_row "usb: reserved disk takes a device canary" usb-units-reserve-ignored
host_job mutant_row "usb: two units of a device share a name canary" usb-units-one-name
host_job mutant_row "usb: unit list read past its end canary" usb-units-list-unbounded
host_job mutant_row "usb: endless events hold the usb task canary" usb-events-endless
host_job mutant_row "usb: endless events hold a halting CPU canary" usb-dbc-events-endless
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
        row_disk "$dsrc" "$stick"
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

# gate-slot: usb_mount_row 40
gate_rows_usb_uas_row() {
    # A USB Attached SCSI drive (Kconfig USB_STORAGE_UAS): QEMU's `usb-uas` on the
    # xHCI, a SCSI disk per unit behind it. QEMU's has no Bulk-Only setting, so what
    # a real bridge falls back to is tests/host/usb-tests (`uas`): here a drive that
    # loses an answer is reset and comes back.
    usb_uas_args() { # usb_uas_args <unit 0 image> [<unit 1 image>]
        printf '%s' "-device qemu-xhci,id=xhci -device usb-uas,bus=xhci.0,id=uas -drive if=none,id=u0,format=raw,file=$1 -device scsi-hd,bus=uas.0,scsi-id=0,lun=0,drive=u0"
        [ -z "${2:-}" ] || printf '%s' " -drive if=none,id=u1,format=raw,file=$2 -device scsi-hd,bus=uas.0,scsi-id=0,lun=1,drive=u1"
    }
    # The directory of a row, new, with the stick's image in it. 1: said and counted.
    usb_uas_dir() { # usb_uas_dir <label> <dir>
        local dir="$2"
        rm -rf "${dir:?}"
        mkdir -p "$dir/files"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        usb_stick_image "$dir/stick.img" "$dir/files/HELLO.TXT" && return 0
        printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return 1
    }
    # Read, written, ejected clean: the file is read back from the image on the host.
    usb_uas_row() { # usb_uas_row <label> <check label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-uas-$3" got
        usb_uas_dir "$1" "$dir" || return
        USH_QEMU_EXTRA="$(usb_uas_args "$dir/stick.img")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|eject FAILED|volume not mounted|goes on as Bulk-Only" \
            ushell_row "$1" "$3" "$4" PASS \
            "#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT
echo attached-row-73 > /usb/ROW.TXT
!power shutdown
#wait POWER\] shutdown by
#wait \[ORDERLY\] usb volume" 200 \
            "re:\[USB\] mass storage .* unit 0: 131072 sectors, blocks of 512, [2-8] at once" \
            "[USB] volume mounted at /usb: FAT32 at LBA 2048 (1 partition(s))" "stick says hello" \
            "[ORDERLY] usb volume: written back, marked clean, synchronize cache ok"
        printf "  %-26s" "$2..."
        got="$(mtype -i "$dir/stick.img@@1M" ::ROW.TXT 2>&1 | tr -d '\r')"
        if [ "$got" = attached-row-73 ]; then
            ok
            rm -rf "${dir:?}"
        else
            bad; echo "      on the drive: ${got:-nothing}"; echo "      image kept: $dir/stick.img"
        fi
    }
    # The kernel mounts nothing when its streams do not work.
    usb_uas_canary_row() { # usb_uas_canary_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-uas-canary-$2"
        usb_uas_dir "$1" "$dir" || return
        USH_QEMU_EXTRA="$(usb_uas_args "$dir/stick.img")" ushell_row "$1" "$2" "$3" FAIL \
            "#wait \[USB\] (volume (mounted|not mounted)|mass storage not used)
cat /usb/HELLO.TXT" 90 "[USB] volume mounted at /usb" "stick says hello"
        rm -rf "${dir:?}"
    }
    usb_uas_pull_row() { # usb_uas_pull_row <label> <rv|arm> <features> <PASS|FAIL>
        local dir="$CI_LOG_DIR/usb-uas-pull-$2-$4"
        usb_uas_dir "$1" "$dir" || return
        USH_MON=1 USH_QEMU_EXTRA="$(usb_uas_args "$dir/stick.img")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted" \
            ushell_row "$1" "$2" "$3" "$4" \
            "#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT
#mon device_del id=uas
#wait \[USB\] volume at /usb retired
cat /usb/HELLO.TXT
echo after-unplug-ok" 120 \
            "stick says hello" "[USB] volume at /usb retired: the stick is gone" "/usb/HELLO.TXT: no such file" \
            "after-unplug-ok"
        rm -rf "${dir:?}"
    }
    # One answer is thrown away (`uas-answer-drop`, Kconfig CHAOS). The command times out, the
    # drive is reset and enumerated again, and its volume mounts.
    usb_uas_lost_row() { # usb_uas_lost_row <label> <rv|arm> <features> <PASS|FAIL>
        local dir="$CI_LOG_DIR/usb-uas-lost-$2-$4"
        usb_uas_dir "$1" "$dir" || return
        USH_QEMU_EXTRA="-append chaos=uas-answer-drop:1:1 $(usb_uas_args "$dir/stick.img")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted" \
            ushell_row "$1" "$2" "$3" "$4" \
            "#wait \[USB\] mass storage not used
#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT" 120 \
            "[USB] mass storage not used: Timeout" "[USB] volume mounted at /usb" "stick says hello"
        rm -rf "${dir:?}"
    }
    # The second unit holds nothing and is another size: a disk of its own.
    usb_uas_units_row() { # usb_uas_units_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-uas-units-$2"
        usb_uas_dir "$1" "$dir" || return
        python3 -c 'import sys; open(sys.argv[1], "wb").truncate(16 << 20)' "$dir/second.img"
        USH_QEMU_EXTRA="$(usb_uas_args "$dir/stick.img" "$dir/second.img")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted|is left alone" \
            ushell_row "$1" "$2" "$3" PASS \
            "#wait \[USB\] volume (mounted|not mounted)
#wait \[USB\] mass storage .* unit 1:
cat /usb/HELLO.TXT" 120 \
            "re:\[USB\] mass storage .* unit 0: 131072 sectors" "re:\[USB\] mass storage .* unit 1: 32768 sectors" "stick says hello"
        rm -rf "${dir:?}"
    }
} # gate rows

# gate-slot: usb_mount_row 35
gate_rows_usb_check_beside_row() {
    # A stick left unclean (FAT[1] says it was not shut down cleanly) is checked at its mount. `usb-check-holds` keeps the
    # check at its first pause until another disk is served, so the second stick, plugged once the check waits, is served
    # between two of its requests; the check then ends and the first volume reads. The canary, `usb-check-deaf`, leaves
    # other disks' notes for the end of the check: the hold times out and says so.
    usb_check_beside_row() { # usb_check_beside_row <label> <rv|arm> <features> <PASS|FAIL>
        local dir="$ROW_DIR/sticks" stick second append="canary=usb-check-holds"
        [ "$4" = FAIL ] && append="$append,usb-check-deaf"
        mkdir -p "$dir/files"; stick="$dir/stick.img"; second="$dir/second.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        printf 'second says hello\n' >"$dir/files/OTHER.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT" || ! usb_stick_image "$second" "$dir/files/OTHER.TXT" \
                || ! python3 - "$stick" <<'PY'
import sys
p = 2048 * 512
with open(sys.argv[1], 'r+b') as f:
    f.seek(p + 14); rsvd = int.from_bytes(f.read(2), 'little')
    f.seek(p + rsvd * 512 + 4); e = int.from_bytes(f.read(4), 'little')
    f.seek(p + rsvd * 512 + 4); f.write((e & ~0x0800_0000).to_bytes(4, 'little'))
PY
        then printf "  %-26s" "$1..."; bad; echo "      the stick images did not build"; rm -rf "${dir:?}"; return; fi
        USH_MON=1 USH_QEMU_EXTRA="$(usb_stick_args "$stick") -drive if=none,id=second,format=raw,file=$second -append $append" \
            USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|KERNEL PANIC|volume not mounted|volume at /usb retired|no other disk was served" \
            ushell_row "$1" "$2" "$3" "$4" \
            "#wait the volume's check waits for another disk
#mon device_add driver=usb-storage bus=xhci.0 drive=second id=seconddev
#wait another disk was served|no other disk was served
#wait passed its check
cat /usb/HELLO.TXT" 300 \
            "[FAT32] the removable volume was not shut down cleanly: read-only until its check ends" \
            "[USB] another disk was served during the volume's check" \
            "[FAT32] the removable volume passed its check: writable" "stick says hello"
        rm -rf "${dir:?}"
    }
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 45
gate_rows_usb_second_disk_while_checking_ush_isa() {
        par_row usb_check_beside_row "usb: second disk plugged while a stick is checked ($ush_isa)" "$ush_isa" \
            "$ush_feat,pci,usb-xhci,usb-storage-volume" PASS
        par_row usb_check_beside_row "usb: second disk plugged while a stick is checked canary ($ush_isa)" "$ush_isa" \
            "$ush_feat,pci,usb-xhci,usb-storage-volume" FAIL
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 50
gate_rows_usb_attached_drive_ush_isa() {
        # NOT RUN YET (arm phase): written without a QEMU run; `CI_UAS=1` includes them.
        if [ "$ush_isa" = arm ] && ci_opt_in CI_UAS "usb: attached drive read, written and ejected (arm)" \
                "usb: attached drive holds what was written (arm)" "usb: attached drive with broken streams canary (arm)" \
                "usb: pulled attached drive retires its volume (arm)" "usb: pulled attached drive stays canary (arm)" \
                "usb: attached drive that loses an answer comes back (arm)" "usb: attached drive given up on is not reset canary (arm)" \
                "usb: two units of an attached drive are two disks (arm)"; then
            local uas_feat="$ush_feat,pci,usb-xhci,usb-storage-volume,CONFIG_USB_STORAGE_UAS=y"
            local lost_feat="$uas_feat,chaos,CONFIG_USB_MSC_TIMEOUT_MS=2000"
            par "usb: attached drive read, written and ejected ($ush_isa)" usb_uas_row \
                "usb: attached drive read, written and ejected ($ush_isa)" "usb: attached drive holds what was written ($ush_isa)" \
                "$ush_isa" "$uas_feat"
            par_row usb_uas_canary_row "usb: attached drive with broken streams canary ($ush_isa)" "$ush_isa" "$uas_feat,usb-stream-type-canary"
            par_row usb_uas_pull_row "usb: pulled attached drive retires its volume ($ush_isa)" "$ush_isa" "$uas_feat" PASS
            par_row usb_uas_pull_row "usb: pulled attached drive stays canary ($ush_isa)" "$ush_isa" "$uas_feat,usb-unplug-canary" FAIL
            par_row usb_uas_lost_row "usb: attached drive that loses an answer comes back ($ush_isa)" "$ush_isa" "$lost_feat" PASS
            par_row usb_uas_lost_row "usb: attached drive given up on is not reset canary ($ush_isa)" "$ush_isa" "$lost_feat,usb-give-up-canary" FAIL
            par_row usb_uas_units_row "usb: two units of an attached drive are two disks ($ush_isa)" "$ush_isa" "$uas_feat"
        fi
} # gate rows

# gate-slot: usb_mount_row 90
gate_rows_release_usb_stick_desktop_x86_64() {
# A person and a USB stick on the desktop preset (tools/gate/preset_release.tsv), on the preset's own build: the volume on
# NVMe (QEMU_DISK=nvme), which brings the machine's IOMMU (AMD-Vi on q35, SMMUv3 or a RISC-V IOMMU on virt), the stick on a
# qemu-xhci, so the xHCI masters the bus only through its IOMMU domain (DMA_MASTER_NEEDS_IOMMU). The desktop is Hardened
# and no [usb.*] row names the stick, so the prompt asks about it (USB_APPROVE). Allowed: its volume mounts and a file is
# read. Refused: nothing mounts and it is not asked about again. Not answered: nothing mounts and the next prompt asks
# again. Each canary types the other answer. Before the answer that counts, the other one with a wrong passphrase: it must
# change nothing, and the question must come back.
release_usb_row() { # release_usb_row <label> <x86|arm|rv> <read|refused|waiting> <what is typed: yes|no|(nothing)> <PASS|FAIL>
    # The console asks the login service with Login.allow_usb and Login.refuse_usb, which goes to the kernel with
    # Keys.device_answer.
    local dir="$ROW_DIR/release-usb-$2-$3-$5" stick want="$3" typed="$4" script forbid="volume mounted at|stick says hello"
    local asked=1 shells=1 nl=$'\n'   # the preset's first user typed one passphrase and got one shell
    local -a markers
    rm -rf "${dir:?}"; mkdir -p "$dir/files"; stick="$dir/stick.img"
    printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
    if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
    usb_passphrase() { asked=$((asked + 1)); script+="${nl}#count $asked passphrase: ${nl}!the gate row"; }
    usb_login() { # usb_login <which login prompt of the boot>
        script+="${nl}#count $1 ^login: ${nl}!gate"; usb_passphrase
        shells=$((shells + 1)); script+="${nl}#count $shells gate@azos"
    }
    script="#wait \[USB\] .* waits for an administrator${nl}#ctl ]${nl}#wait Allow it until it is unplugged${nl}!"
    local other=no
    [ "$want" != refused ] || other=yes
    if [ "$want" != waiting ]; then
        asked=$((asked + 1))
        script+="$other${nl}#wait administrator: ${nl}!gate${nl}#count $asked passphrase: ${nl}!not the passphrase"
        script+="${nl}#wait Wrong name or passphrase${nl}#count 2 Allow it until it is unplugged${nl}!$typed${nl}#count 2 administrator: ${nl}!gate"
        usb_passphrase
        typed=""
    fi
    script+="$typed"
    if [ -n "$typed" ]; then script+="${nl}#wait administrator: ${nl}!gate"; usb_passphrase; fi
    usb_login 1
    case "$want" in
        read) forbid="volume not mounted"
            markers=("Wrong name or passphrase. Nothing changed." "Your yes is taken." "[USB] mass storage" "[USB] volume mounted at /usb: FAT32 at LBA 2048 (1 partition(s))" "stick says hello")
            script+="${nl}#wait \[USB\] volume (mounted|not mounted)|Refused until${nl}cat /usb/HELLO.TXT" ;;
        refused)
            markers=("Wrong name or passphrase. Nothing changed." "Refused until it is unplugged" "re:^not-asked-again")
            script+="${nl}cat /usb/HELLO.TXT${nl}#ctl ]"; usb_login 2; script+="${nl}echo not-asked-again" ;;
        waiting)
            markers=("what it can do: storage" "re:^asked-again")
            script+="${nl}cat /usb/HELLO.TXT${nl}#ctl ]${nl}#count 2 Allow it until it is unplugged|volume mounted at${nl}!"
            usb_login 2; script+="${nl}echo asked-again" ;;
    esac
    USH_PRESET=desktop USH_PRESET_DISK=nvme USH_QEMU_EXTRA="$(usb_stick_args "$stick")" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|not probed|$forbid" \
        ushell_row "$1" "$2" - "$5" "$script" 300 "${markers[@]}"
    rm -rf "${dir:?}"
}
# covers: Login.allow_usb good
# covers: Login.refuse_usb refused
# covers: Keys.device_answer good
par -s "release: a USB stick read (desktop x86_64)" release_usb_row \
    "release: a USB stick read (desktop x86_64)" x86 read yes PASS
# covers: Login.allow_usb red
par -s "release: a USB stick read (desktop x86_64) canary" release_usb_row \
    "release: a USB stick read (desktop x86_64) canary" x86 read no FAIL
# covers: Login.allow_usb good
par -s "release: a USB stick read (desktop aarch64)" release_usb_row \
    "release: a USB stick read (desktop aarch64)" arm read yes PASS
par -s "release: a USB stick read (desktop aarch64) canary" release_usb_row \
    "release: a USB stick read (desktop aarch64) canary" arm read no FAIL
# covers: Login.refuse_usb good
par -s "release: a USB stick refused (desktop aarch64)" release_usb_row \
    "release: a USB stick refused (desktop aarch64)" arm refused no PASS
par -s "release: a USB stick refused (desktop aarch64) canary" release_usb_row \
    "release: a USB stick refused (desktop aarch64) canary" arm refused yes FAIL
# covers: Login.allow_usb good
par -s "release: a USB stick read (desktop riscv64)" release_usb_row \
    "release: a USB stick read (desktop riscv64)" rv read yes PASS
# covers: Login.refuse_usb good
par -s "release: a USB stick refused (desktop riscv64)" release_usb_row \
    "release: a USB stick refused (desktop riscv64)" rv refused no PASS
par -s "release: a USB stick not answered (desktop aarch64)" release_usb_row \
    "release: a USB stick not answered (desktop aarch64)" arm waiting "" PASS
par -s "release: a USB stick not answered (desktop aarch64) canary" release_usb_row \
    "release: a USB stick not answered (desktop aarch64) canary" arm waiting yes FAIL
} # gate rows
