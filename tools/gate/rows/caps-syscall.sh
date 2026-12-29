# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 100
gate_rows_dma_ring_3_unconfined_device_canary() {
host_job host_canary_row "spawn-args-ptr-trusted-canary" syscall-tests spawn-args-ptr-trusted-canary spawn_copy_stops_at_size
host_job host_canary_row "spawn: the start offset is dropped canary" syscall-tests role-offset-dropped-canary start_offset_moves_the_file
host_job host_canary_row "spawn: a start offset for anything canary" abi-tests role-offset-unchecked-canary only_files_start_elsewhere
host_job host_canary_row "dma: ring-3 unconfined device canary" syscall-tests dma-ring3-unconfined-canary an_unconfined_device_is_refused_without_the_acceptance
host_job host_canary_row "sensor: vdso bind canary" syscall-tests virtio-snd,personality-linux,board-io,vdso-bind-canary \
    a_vdso_bind_of_a_robot_sensor_follows_the_robot_domain --no-default-features
masked_syscall_suite() {
    local label="$1" cfg="$ROW_DIR/handle-mask.config"
    ci_tier_skips "$label" && return 0
    cap_mask_cfg "$LX_ROBOT_PRIMARY_CONFIG" "$cfg" || { bad; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-mask-plain" \
        test_host "$label" "$REPO_ROOT/tests/host/syscall-tests"
}
host_job masked_syscall_suite "handles: masked syscall suite"
} # gate rows

# gate-slot: host_cfg_row 190
gate_rows_motor_drivetrain_half_canary() {
host_job host_canary_row "motor: drivetrain half canary" syscall-tests drivetrain-half-canary a_stop_half_is_applied_when_its_partner_is_refused
host_job host_canary_row "motor: wheel stop command canary" syscall-tests wheel-stop-keeps-command-canary wheel_stop_zeroes_command
host_job host_canary_row "motor: halted drive landed canary" syscall-tests halted-drive-landed-canary halted_drive_unlanded
} # gate rows

# gate-slot: host_cfg_row 300
gate_rows_ext4_the_handlers_do_not_tell_the_root_canary_syscall() {
host_job host_canary_row "ext4: the handlers do not tell the root canary (syscall)" syscall-tests beneath-root-canary stat_listing_and_statfs_name_the_directory_they_are_rooted_at
} # gate rows

# gate-slot: host_cfg_row 320
gate_rows_fs_a_seam_without_the_root_serves_beneath_it_canary_syscall() {
host_job host_canary_row "fs: a seam without the root serves beneath it canary (syscall)" syscall-tests beneath-default-open-canary a_seam_without_the_root_serves_only_a_caller_rooted_at_slash
} # gate rows

# gate-slot: host_cfg_row 340
gate_rows_fs_the_tree_ops_do_not_tell_the_root_canary_syscall() {
host_job host_canary_row "fs: the tree ops do not tell the root canary (syscall)" syscall-tests beneath-root-canary the_ops_that_change_the_tree_name_the_directory_they_are_rooted_at
host_job host_canary_row "containment: the companion link exempt canary (syscall)" syscall-tests link-exempt-canary a_contained_engine_writes_only_its_companion_socket
host_job host_canary_row "linux: the personality's stat and listing ask no tree canary (syscall)" syscall-tests linux-path-unfloored-canary the_personality_stats_and_lists_beneath_the_covering_tree
# The native stat record: its rights are what the caller's trees allow on the name.
host_job host_canary_row "fs: a stat reports read-write everywhere canary (syscall)" syscall-tests rights-always-rw-canary a_stat_reports_what_the_trees_allow
# Every descriptor is a file, from 0: none is kept for a console (the console
# is a handle). `fd-skip-removed-canary` keeps 1 and 2 for it in `sys_write`;
# `fd-skip-stdio-canary` makes the descriptor table skip 0, 1 and 2 again.
host_job host_canary_row "fs: a typed write to descriptor 1 or 2 reaches the console canary" syscall-tests fd-skip-removed-canary typed_write_lands_in_the_file_its_handle_names
host_job host_canary_row "fs: descriptors 1 and 2 not contained canary" syscall-tests fd-skip-removed-canary descriptors_1_and_2_are_contained_as_files
# A long file read or write moves up to IO_CALL_MAX in 4 KiB steps and asks again between them: the destination is
# checked whole before the first step, the capability, containment and a stop are asked again, the count is capped.
host_job host_canary_row "io: a read checks only its first step canary (syscall)" syscall-tests io-run-first-step-canary bad_destination_leaves_offset
host_job host_canary_row "io: a long call is not asked again canary (syscall)" syscall-tests io-run-no-recheck-canary revoked_cap_ends_read
host_job host_canary_row "io: a count is not capped canary (syscall)" syscall-tests io-run-uncapped-canary count_is_capped
# A socket send is one call: a datagram goes whole or is refused with MessageTooLong, never cut; a stream takes up to
# IO_CALL_MAX in 4 KiB steps, asks again between them and yields when a higher-priority task is ready.
host_job host_canary_row "net: udp datagram cut canary (syscall)" syscall-tests udp-clamp-canary datagram_fits_whole
host_job host_canary_row "net: a long send is not asked again canary (syscall)" syscall-tests send-loop-no-recheck-canary revoked_cap_ends_send
host_job host_canary_row "io: a bounce page on no ledger canary (syscall)" syscall-tests io-bounce-unbilled-canary a_send_s_bytes_are_in_a_billed_page_not_on_the_stack
host_job host_canary_row "io: a ring owner in no Domain gets a bounce page canary (syscall)" syscall-tests io-bounce-ownerless-canary a_ring_owner_in_no_domain_gets_no_bounce_page
# A refusal names whose limit it is: the caller's own descriptor ceiling is Quota, a grant refused for a share, a window or a
# right is not a full table.
host_job host_canary_row "caps: a refused grant reads as a full table canary (syscall)" syscall-tests not-made-folds-canary a_refused_grant_names_whose_limit
host_job host_canary_row "fs: the descriptor ceiling reads as a full table canary (syscall)" syscall-tests fd-quota-as-full-canary a_claim_names_whose_limit
host_job host_canary_row "io: a short console write asks for a bounce page canary (syscall)" syscall-tests console-short-bounced-canary a_short_console_write_needs_no_kernel_memory
host_job host_canary_row "net: a long send never yields canary (syscall)" syscall-tests tcp-send-loop-no-preempt-canary send_yields_between_steps
host_job host_canary_row "linux: a new open keeps the old place canary" syscall-tests linux-place-stays-canary reopened_number_starts_at_zero
host_job host_canary_row "linux: a native program has the shared place canary" syscall-tests shared-place-native-canary native_has_no_shared_place
host_job host_canary_row "fs: a 255-byte name takes a unit canary" syscall-tests name-small-limit-canary no_lease_for_255
host_job host_canary_row "fs: an open keeps its unit canary" syscall-tests openat-keeps-unit-canary open_holds_no_unit
host_job mutant_row "fs: a path without memory loses its unit canary" path-copy-refused-is-lost
host_job mutant_row "fs: a path copy outside the ledger canary" path-copy-unbilled
host_job mutant_row "fs: a refused path copy leaves a record canary" path-copy-refusal-recorded
host_job mutant_row "mm: a kept bill paid by anyone canary" kept-bill-paid-always
host_job mutant_row "mm: a kept bill paid one page short canary" kept-bill-paid-one-short
host_job mutant_row "caps: a stranger holds a revoke past the confirm bound canary" confirm-wait-unbounded
host_job mutant_row "caps: a stranger in the common record holds a revoke canary" kept-record-skipped
host_job mutant_row "caps: a kept record nobody looks at canary" kept-record-unseen
host_job mutant_row "caps: an heir counted with its place's old Domain canary" kept-shared-by-heir
host_job mutant_row "caps: every crowded record answers for anyone canary" crowd-by-anyone
host_job mutant_row "caps: a name crowded out answers for nobody canary" crowd-forgets-who
host_job mutant_row "caps: a revoke spins while another ends canary" confirm-spins
host_job host_canary_row "fs: a call leases a unit less than its paths canary" syscall-tests path-lease-one-canary names_whole_to_the_ceiling
} # gate rows

# gate-slot: host_cfg_row 420
gate_rows_version_kernel_takes_another_major_canary() {
host_job host_canary_row "version: kernel takes another major canary" syscall-tests version-major-ignored-canary a_descriptor_must_be_readable_well_formed_and_carry_no_capability
host_job host_canary_row "version: kernel refuses a newer minor canary" syscall-tests version-exact-canary a_descriptor_must_be_readable_well_formed_and_carry_no_capability
} # gate rows

# gate-slot: host_cfg_row 450
gate_rows_spawn_launch_word_not_resolved_canary() {
host_job host_canary_row "spawn: launch word not resolved canary" syscall-tests spawn-launch-unchecked-canary a_spawn_names_its_grant
host_job host_canary_row "spawn: any grant any image canary" syscall-tests spawn-launch-any-grant-canary a_grant_names_one_image
host_job host_canary_row "exec: any principal canary" syscall-tests exec-any-principal-canary exec_keeps_its_principal
} # gate rows

# gate-slot: host_cfg_row 500
gate_rows_seccomp_scanner_shapes_narrow_canary() {
# The seccomp derivation sees every shape of a typed call and of a held Cap (turbofish, azos_abi paths, prelude).
host_job host_canary_row "seccomp: scanner shapes narrow canary" seccomp-tests scan-shapes-narrow-canary every_shape_of_a_held_cap_and_a_typed_call_is_seen
host_job host_canary_row "seccomp: scanner unknown module canary" seccomp-tests scanner-unknown-module-skip-canary unknown_crate_module_panics
host_job host_canary_row "seccomp: std port calls followed canary" seccomp-tests stdrt-calls-unfollowed-canary std_port_calls_are_followed_into_libsys
} # gate rows

# gate-slot: host_cfg_row 550
gate_rows_port_stop_source_open_canary() {
host_job host_canary_row "port: stop source open canary" syscall-tests stop-source-open-canary a_typed_bind_refuses_in_its_documented_order
# DOMAIN_WAIT answers TimedOut for a child that has not ended.
host_job host_canary_row "domain wait: timeout as -1 canary" syscall-tests domain-wait-timeout-refused-canary domain_wait_answers_timed_out_for_a_child_that_has_not_ended
} # gate rows

# gate-slot: host_cfg_row 620
gate_rows_mm_teardown_skips_unowned_frames_canary() {
host_job host_canary_row "mm: teardown skips unowned frames canary" syscall-tests teardown-owns-any-canary teardown_skips_unowned_frames
# A downgrade starts again on the word the entry holds when the MMU, a COW break or reclaim changed it (mmap_guards.rs).
# rewrite-leaf-store-canary: the word of the first load is stored whatever the entry holds by then.
host_job host_canary_row "mm: downgrade keeps hardware dirty canary" syscall-tests rewrite-leaf-store-canary \
    downgrade_keeps_mmu_dirty_bit
host_job host_canary_row "mm: downgrade follows a COW break canary" syscall-tests rewrite-leaf-store-canary \
    downgrade_follows_a_cow_break
host_job host_canary_row "mm: write respects fork mark canary" syscall-tests rewrite-leaf-store-canary write_respects_fork_mark
} # gate rows

# gate-slot: host_cfg_row 780
gate_rows_frame_copy_skip_canary() {
# The Frame interface the kernel hosts (syscall-tests, frame_guards).
host_job host_canary_row "frame: copy skip canary" syscall-tests frame-copy-skip-canary the_frame_a_producer_committed_is_the_frame_a_task_reads
host_job host_canary_row "frame: one lend per boot canary" syscall-tests frame-lend-once-canary a_failed_buffer_lend_is_tried_again_by_the_next_attach_within_a_bound
host_job host_canary_row "frame: late check canary" syscall-tests frame-check-late-canary a_buffer_that_cannot_take_the_frame_takes_no_frame
host_job host_canary_row "frame: slot per call canary" syscall-tests frame-slot-per-call-canary a_reader_slot_is_a_tasks_and_a_full_table_is_busy
host_job host_canary_row "frame: exit keeps canary" syscall-tests frame-exit-keeps-canary a_task_that_exits_reads_no_more
} # gate rows

# gate-slot: host_cfg_row 800
gate_rows_frame_copy_under_lock_canary() {
host_job host_canary_row "frame: copy under lock canary" syscall-tests frame-copy-under-lock-canary a_frame_goes_page_by_page_into_scattered_frames_with_the_table_free
host_job host_canary_row "frame: first frame base canary" syscall-tests memobj-write-first-frame-canary a_frame_goes_page_by_page_into_scattered_frames_with_the_table_free
} # gate rows

# gate-slot: host_cfg_row 830
gate_rows_frame_cam_default_allow_canary() {
host_job host_canary_row "frame: cam default-allow canary" syscall-tests effect-default-allow-canary a_task_nothing_grants_the_camera_is_refused_and_recorded
host_job host_canary_row "sound: mic default-allow canary" syscall-tests effect-default-allow-canary the_mic_effect_is_granted_only_by_a_row_that_does_not_contain_it
host_job host_canary_row "sound: mic indicator unchecked canary" syscall-tests mic-indicator-unchecked-canary no_indicator_refuses_capture
host_job host_canary_row "sound: mic no sink canary" syscall-tests mic-indicator-unchecked-canary no_sink_means_no_indicator
host_job host_canary_row "sound: mic indicator unshown canary" syscall-tests mic-indicator-unshown-canary the_sink_gets_both_lines
host_job host_canary_row "sound: mic admit before open canary" syscall-tests mic-admit-before-open-canary failed_open_leaves_no_admit
host_job mutant_row "sound: mic open skips the indicator canary" mic-open-skips-indicator
host_job mutant_row "frame: cam open skips the indicator canary" cam-open-skips-indicator
host_job mutant_row "frame: lend tries unspaced canary" frame-lend-unspaced
host_job mutant_row "frame: failed lend counted late canary" frame-lend-released-uncounted
host_job mutant_row "frame: refused lend keeps runs canary" frame-lend-keeps-runs
host_job mutant_row "frame: lend asks after refusal canary" frame-lend-asks-on
host_job host_canary_row "frame: cam effect ignored canary" syscall-tests frame-effect-ignored-canary a_class_without_the_cam_effect_is_refused_and_recorded
host_job host_canary_row "frame: unrecorded canary" syscall-tests frame-unrecorded-canary the_grant_the_first_frame_and_the_refusals_are_recorded
host_job host_canary_row "frame: first read always canary" syscall-tests frame-first-read-always-canary the_grant_the_first_frame_and_the_refusals_are_recorded
} # gate rows

# gate-slot: pid_max_dt_row 10
gate_rows_pid_max_dt_row() {
pid_max_dt_row() { # <label>
    local out cfg="$AZOS_OUT/build/pid-max-dt-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    pid_max_dt_cfg "$cfg" || { bad; echo "      $cfg lost PID_MAX_DT_MS"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/drivers-tests-pid" \
        host_cargo out "${REPO_ROOT}/tests/host/drivers-tests" test --release -- motor_pid_tick_bounds
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
pid_max_dt_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/pid-max-dt-host-canary.config"
    ci_tier_skips "$1" && return 0
    pid_max_dt_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost PID_MAX_DT_MS"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" tests/host/drivers-tests "$2" "$3"
}
host_job pid_max_dt_row "motor pid: PID_MAX_DT_MS from Kconfig"
host_job pid_max_dt_canary_row "motor pid: fixed limit canary" pid-max-dt-fixed-canary max_dt_is_the_configured_one
# CAN (crates/drivers/bus/src/can.rs, mcp2515.rs): the MCP2515 against a
# register-level model of the chip (drivers-tests mcp2515_tests.rs, run by the
# suite with both backends on), and the controller with Kconfig CAN_LOOPBACK
# and CAN_MCP2515 off (`--no-default-features`): not started, NOT_READY.
can_off_row() { # <label> <test fn>
    local label="$1" test="$2" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/drivers-tests-nocan" \
        host_cargo out "${REPO_ROOT}/tests/host/drivers-tests" test --release --no-default-features -- "$test"
    if echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed"; then ok
    else
        bad; echo "      drivers-tests --no-default-features: $test did not pass alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job can_off_row "can: no backend, not ready" without_a_controller_the_interface_is_not_ready
} # gate rows

# gate-slot: pid_max_dt_row 30
gate_rows_spi_no_masters_the_simulation() {
host_job can_off_row "spi: no masters, the simulation" the_spi_port_transfers_reads_and_configures_the_simulated_bus
} # gate rows

# gate-slot: pid_max_dt_row 70
gate_rows_nicq_kick_close_canary() {
host_job host_canary_row "nicq: kick close canary" syscall-tests nicq-gated-close-canary a_kick_closes_its_batch_when_the_queue_goes_back_to_the_stack_meanwhile
host_job host_canary_row "nicq: rt attach refused canary" syscall-tests rt-socket-open-canary rt_nic_queue_open
} # gate rows

# gate-slot: pid_max_dt_row 100
gate_rows_nicq_kick_batch_canary() {
host_job host_canary_row "nicq: kick batch canary" syscall-tests nicq-no-batch-canary a_kick_shares_a_doorbell_and_a_stamped_frame_leaves_at_once
host_job host_canary_row "nicq: stamp flush canary" syscall-tests nicq-no-stamp-flush-canary a_kick_shares_a_doorbell_and_a_stamped_frame_leaves_at_once
host_job host_canary_row "nicq: full nic drops canary" syscall-tests nicq-full-nic-drops-canary full_nic_keeps_the_frames
host_job host_canary_row "nicq: unknown field canary" syscall-tests nicq-unknown-field-canary unknown_field_is_refused
} # gate rows

# gate-slot: pid_max_dt_row 130
gate_rows_port_doorbell_offset_canary() {
host_job host_canary_row "port: doorbell offset canary" syscall-tests doorbell-wrap-canary a_doorbell_offset_outside_its_region_is_refused
host_job host_canary_row "port: calls binder canary" syscall-tests calls-any-binder-canary only_the_server_binds_an_endpoints_calls
} # gate rows

# gate-slot: pid_max_dt_row 240
gate_rows_gpio_badge_controller_canary_endpoint() {
host_job host_canary_row "gpio: badge controller canary (endpoint)" syscall-tests gpio-badge-canary a_capability_on_controller_1_never_reaches_controller_0
} # gate rows

# gate-slot: pid_max_dt_row 280
gate_rows_thermal_fan_claim_refused() {
# The fan's PWM channel and supply and tachometer pins, claimed by its board
# object (kernel/src/boot/fan.rs), are refused to every Pwm and Gpio endpoint;
# the tachometer's line is counted in the GPIO handler (pulses = edge pairs).
host_job host_feature_row "thermal: fan claim refused" syscall-tests fan a_claimed_fan_channel_and_pins_are_refused_to_a_holder
host_job host_canary_row "thermal: fan claim canary" syscall-tests fan-claim-canary a_claimed_fan_channel_and_pins_are_refused_to_a_holder
host_job host_canary_row "actuator: claimed output canary" syscall-tests fan-claim-canary claimed_output_refused
} # gate rows

# gate-slot: pid_max_dt_row 320
gate_rows_gpio_unbound_falls_to_board_canary() {
host_job host_canary_row "gpio: unbound falls to board canary" syscall-tests gpio-unbound-falls-to-board-canary a_controller_not_bound_is_no_resource_and_a_pin_past_its_last_is_bad_argument
host_job host_canary_row "gpio: safety line canary" syscall-tests gpio-safety-guard-canary the_kill_switch_line_is_refused_to_a_holder_of_its_endpoint
# The same line through the io_ring: the SQ poller's `OP_CALL Gpio::set_dir`.
host_job opt_canary_row "gpio: safety line canary (ring)" syscall-tests CONFIG_IORING_SQPOLL=y gpio-safety-guard-canary a_poller_set_dir_on_the_kill_switch_line_is_refused_and_recorded_for_the_owner
host_job host_canary_row "i2c: actuator gate canary" syscall-tests i2c-actuator-gate-off-canary actuator_write_needs_actuation_row
host_job host_canary_row "i2c: stale output canary" syscall-tests bus-stale-never-canary stale_row_is_driven_safe
} # gate rows

# gate-slot: pid_max_dt_row 390
gate_rows_envelope_refused_accept_errno_canary() {
host_job host_canary_row "envelope: refused accept errno canary" syscall-tests accept-refusal-canary refused_accept_is_eacces
} # gate rows

# gate-slot: pid_max_dt_row 420
gate_rows_speculative_commit_drives_an_unheld_wheel_canary() {
host_job host_canary_row "speculative: commit drives an unheld wheel canary" syscall-tests spec-end-any-wheel-canary a_commit_does_not_drive_a_wheel_its_caller_no_longer_holds
host_job host_canary_row "speculative: replay of a gone holder canary" syscall-tests spec-replay-holder-canary a_drive_held_by_a_task_that_is_gone_is_not_replayed
host_job host_canary_row "speculative: dry drive takes a quota use canary" syscall-tests quota-idempotent-charged-canary a_dry_drive_takes_no_quota_use_and_a_hold_takes_one
host_job host_canary_row "speculative: motor stop held canary" syscall-tests spec-hold-stop-canary a_stop_is_carried_out_at_once_and_never_held
host_job host_canary_row "speculative: commit ignores the halt rule canary" syscall-tests spec-replay-halted-canary an_estop_between_hold_and_commit_refuses_the_commit_and_so_does_a_tightened_envelope
} # gate rows

# gate-slot: opt_s_canary_row 100
gate_rows_linkkey_raw_key_canary() {
# No holder of `READ` gets a static private key or the board key: the link's own
# half is a Diffie-Hellman (`link_dh`) and a public key. The canary hands the
# keys out; the named test, alone, must go red.
host_job host_canary_row "linkkey: raw key canary" syscall-tests link-key-raw-canary read_gets_no_raw_static
} # gate rows

# gate-slot: opt_s_canary_row 110
gate_rows_linkkey_export_canary() {
# The node key stays in the kernel: `node_dh` answers only the DH. The canary
# hands the key out; the named test, alone, must go red.
host_job host_canary_row "linkkey: node key export canary" syscall-tests linkkey-export-canary node_dh_never_returns_key
# A spawned image's measurement is recorded, so `node_dh` answers it. The canary drops the record.
host_job host_canary_row "spawn: image measurement skip canary" syscall-tests spawn-measure-skip-canary measured_image_gets_node_key
# A new version of a service keeps its node key: the key is the service name's, not the image digest's. The canary keys by digest.
host_job host_canary_row "linkkey: node key by image canary" syscall-tests node-key-by-image-canary node_key_stable_across_versions
} # gate rows

# gate-slot: opt_s_canary_row 240
gate_rows_exec_below_security_floor_canary() {
host_job host_canary_row "exec: below security floor canary" syscall-tests exec-floor-canary \
    a_package_below_its_security_floor_is_refused_whatever_the_grants
host_job mutant_row "exec: digest bound twice canary" exec-digest-bound-twice
host_job mutant_row "exec: digest table unsorted canary" exec-table-unsorted
host_job mutant_row "exec: a set program sought by its file canary" exec-set-by-file-name
host_job mutant_row "exec: a set file over a shipped name canary" exec-set-file-over-shipped
host_job mutant_row "exec: a program of the set keeps calls canary" exec-set-keeps-calls
host_job mutant_row "exec: a program of the set gains calls canary" exec-set-gains-calls
host_job mutant_row "exec: a program of the set keeps ops canary" exec-set-ops-kept
} # gate rows

# gate-slot: opt_s_canary_row 330
gate_rows_perm_vdso_mprotect_canary_host() {
host_job host_canary_row "perm: vdso mprotect canary (host)" syscall-tests vdso-write-canary \
    mprotect_never_makes_the_vdso_writable
} # gate rows

# gate-slot: opt_s_canary_row 360
gate_rows_module_token_canaries() {
# A module token is held by a Domain in one address space (module_tokens.rs):
# not by the thread that verified, not by another Domain, not by a swapped-in
# successor; a full table evicts nobody, and a dead host keeps none.
host_job host_canary_row "module: token bound to a thread canary" syscall-tests module-receipt-by-tid-canary \
    another_thread_of_the_host_finishes_the_load
host_job host_canary_row "module: token of another Domain canary" syscall-tests module-receipt-cross-domain-canary \
    another_domain_is_refused_the_token
host_job host_canary_row "module: token of a swapped-out server canary" syscall-tests module-receipt-any-space-canary \
    a_swapped_in_server_is_refused_the_old_ones_token
host_job host_canary_row "module: full token table evicts canary" syscall-tests module-receipt-evict-canary \
    a_full_table_refuses_and_evicts_nobody
host_job host_canary_row "module: dead host keeps its token canary" syscall-tests module-token-leak-canary \
    a_dead_hosts_token_is_released_at_exit
# An exec frees the old image's token, and the holder is read under the table's
# lock, so a verify that meets a driver swap leaves nothing behind.
host_job host_canary_row "module: exec keeps the token canary" syscall-tests module-token-exec-canary \
    an_exec_frees_the_old_images_token
host_job host_canary_row "module: holder read before the lock canary" syscall-tests module-holder-early-canary \
    a_verify_that_meets_a_swap_leaves_nothing_behind
# MAP_X over text its signature does not bind ends the module's host: the canary returns an error instead.
host_job host_canary_row "module: changed text ends the host canary" syscall-tests module-tamper-eperm-canary \
    changed_text_ends_the_host
} # gate rows

# gate-slot: opt_s_canary_row 450
gate_rows_fuzz_invoke_replay_caps_canary() {
host_job host_canary_row "fuzz: invoke replay caps canary" syscall-tests invoke-desc-caps-canary \
    the_seeds_split_refused_descriptors_from_served_ones
host_job host_canary_row "fuzz: invoke replay unread fields canary" syscall-tests invoke-desc-unused-canary \
    the_seeds_split_refused_descriptors_from_served_ones
# An op the handle's kind does not have answers `Unsupported` (a newer minor's
# op on an older kernel); the canary answers `Invalid`.
host_job host_canary_row "invoke: unknown op invalid canary" syscall-tests invoke-unknown-op-invalid-canary unknown_ops_answer_unsupported
host_job host_canary_row "invoke: ring restrict op canary" syscall-tests ring-restrict-op-honoured-canary restrict_op_narrows_ring
host_job host_canary_row "invoke: handover op canary" syscall-tests handover-op-honoured-canary handover_op_is_not_served
host_job host_canary_row "ipc: handover flag canary" syscall-tests msg-handover-known-canary handover_send_flag_is_refused
host_job host_canary_row "memobj: retain attribute canary" syscall-tests memobj-retain-known-canary retain_attribute_is_refused
host_job host_canary_row "memobj: secret attribute canary" syscall-tests memobj-secret-known-canary secret_and_class_are_refused
host_job host_canary_row "memobj: block class canary" syscall-tests memobj-class-known-canary secret_and_class_are_refused
host_job host_canary_row "port: bind share flag canary" syscall-tests port-bind-share-known-canary reserved_bind_words_are_refused
# The reserved debug op class is refused with `Unsupported`; the canary serves it.
host_job host_canary_row "invoke: debug class live canary" syscall-tests debug-class-live-canary debug_ops_are_refused
host_job host_canary_row "invoke: serve class live canary" syscall-tests debug-class-live-canary serve_info_and_spares_refused
host_job mutant_row "endpoint derive: opens a class canary" endpoint-derive-opens-class
host_job mutant_row "cap derive: class mask dropped canary" cap-derive-classes-dropped
host_job mutant_row "ntest: read-only file copy writes canary" file-copy-grants-write
host_job mutant_row "ntest: closing source ends stream canary" closed-copy-ends-the-socket
host_job mutant_row "cap derive: copy of any kind canary" cap-derive-any-kind
host_job mutant_row "display: frame read as a timer canary" display-frame-is-a-timer
# The other selector spaces answer an unknown value `Unsupported` too: an unassigned
# syscall number, a SYS_CAP_INFO query, a futex operation, an io_ring opcode.
host_job host_canary_row "syscall: unknown number -1 canary" syscall-tests syscall-unknown-number-canary unknown_numbers_answer_unsupported
host_job host_canary_row "cap info: unknown query invalid canary" syscall-tests cap-info-unknown-invalid-canary unknown_queries_answer_unsupported
host_job host_canary_row "futex: unknown op invalid canary" syscall-tests futex-unknown-op-invalid-canary expected_is_the_low_32_bits_and_the_high_ones_are_the_operation
host_job host_canary_row "io_ring: ring args ignored canary" syscall-tests ring-args-ignored-canary ring_calls_refuse_unread_registers
} # gate rows

# gate-slot: opt_s_canary_row 490
gate_rows_invoke_descriptor_unread_fields_canary() {
host_job host_canary_row "invoke: descriptor unread fields canary" syscall-tests invoke-desc-unused-canary \
    a_descriptor_sets_none_of_the_fields_an_op_does_not_read
host_job host_canary_row "ipc: a sent badge canary" syscall-tests ipc-send-badge-canary \
    a_sent_descriptor_sets_no_word_the_kernel_writes
} # gate rows

# gate-slot: opt_s_canary_row 630
gate_rows_exec_removable_stamp_trusted_canary() {
host_job opt_host_row "exec: four digest slots" syscall-tests \
    CONFIG_EXEC_BOUNCE_KB=8+CONFIG_EXEC_STREAM_MAX_MB=1+CONFIG_EXEC_DIGEST_SLOTS=4+CONFIG_EXEC_FRAME_SLOTS=2+CONFIG_EXEC_IMAGE_CACHE_KB=128 exec_limits_
host_job opt_host_row "exec: sixteen digest slots" syscall-tests CONFIG_EXEC_DIGEST_SLOTS=16 exec_limits_
host_job host_value_row "exec: hardcoded digest slots canary" syscall-tests EXEC_DIGEST_SLOTS=4 \
    exec-limits-hardcoded-canary exec_limits_fifth_digest
host_job opt_host_row "irq: an absent line binds nothing" syscall-tests CONFIG_IRQ_DESC_MAX=256 absent_line_binds_nothing
host_job opt_host_row "exec: two bounce slots" syscall-tests CONFIG_EXEC_BOUNCE_SLOTS=2 exec_bounce_pool
host_job opt_host_row "exec: one bounce slot" syscall-tests CONFIG_EXEC_BOUNCE_SLOTS=1 exec_bounce_pool
host_job host_value_row "exec: single bounce slot canary" syscall-tests EXEC_BOUNCE_SLOTS=2 \
    exec-bounce-single-canary two_execs_overlap
host_job host_canary_row "exec: dirty bounce slot canary" syscall-tests exec-bounce-no-scrub-canary slot_returns_zeroed
host_job host_value_row "exec: starved slot ends search canary" syscall-tests EXEC_BOUNCE_SLOTS=2 exec-bounce-first-nomem-canary starved_slot_passed_over
host_job host_canary_row "exec: unfreed wait spins canary" syscall-tests exec-bounce-spin-canary unfreed_wait_yields
# The verified-image cache and a removable volume (EXEC_REMOVABLE_REHASH): its
# stamp is trusted although the option says it is not, and a retired volume
# keeps its digests (tests/host/syscall-tests `image_cache_tests`).
host_job host_canary_row "exec: removable stamp trusted canary" syscall-tests digest-removable-trusted-canary \
    a_silent_card_swap_on_a_removable_volume_is_hashed
host_job host_canary_row "exec: retired volume digests kept canary" syscall-tests image-forget-noop-canary \
    a_retired_volume_forgets_its_digests_and_leaves_the_boot_volumes
# The program lookup of a fast repeat (tools/gate/ci/fast.sh) in a build that must not have it.
host_job host_canary_row "exec: fast repeat lookup canary" syscall-tests image-digest-skip-canary \
    changed_bytes_are_bound_to_no_row
} # gate rows

# gate-slot: usb_limits_row 50
gate_rows_subtree_creation_gate_canary() {
# SUBTREE-POLICY: `creation_gate` allows every creation, so the endpoint, port
# and MemObj handlers ignore the limits of the Domain and of its ancestors.
host_job host_canary_row "subtree: creation gate canary" syscall-tests subtree-gate-canary \
    the_creation_handlers_refuse_what_the_policy_forbids
# Deadline admission (`ipc_deadline::admit_rule`): every call is admitted, so a
# two-hop call whose second server cannot finish in the time left is queued.
host_job host_canary_row "ipc: deadline admission canary" syscall-tests ipc-admit-canary \
    a_two_hop_call_is_refused_at_the_hop_that_cannot_finish
# The deadline chain (`ipc_deadline::effective`, crates/core/ipc/src/ep_queue.rs
# ceiling and holding): a nested call is held to the ceiling of the call its
# server works on. `ipc-chain-canary` ignores the ceiling: the inflated deadline
# passes (first row), a call with none takes none (second). The ep_queue canaries:
# a ceiling that outlives its call, and a server with two live warrants that is
# not ambiguous. The three-hop ktest is in the `ktest ipc canary` rows below.
host_job host_canary_row "ipc: chain ceiling canary" syscall-tests ipc-chain-canary \
    a_nested_call_past_the_ceiling_is_refused
host_job host_canary_row "ipc: hosted chain canary" syscall-tests ipc-hosted-chain-canary \
    a_hosted_or_kernel_call_is_never_refused_by_the_chain
host_job host_canary_row "ipc: chain inherit canary" syscall-tests ipc-chain-canary \
    a_nested_call_without_a_deadline_takes_the_ceiling
} # gate rows

# gate-slot: usb_limits_row 70
gate_rows_ipc_late_answer_canary() {
# The reply side: an answer after the ceiling of its call carries MSG_LATE and
# writes one record (`ipc-late-canary`: no answer is late), and the kernel's
# flag on an answer is stored with it (`ipc-flag-drop-canary`).
host_job host_canary_row "ipc: late answer canary" syscall-tests ipc-late-canary \
    an_answer_after_the_ceiling_is_late_and_recorded
} # gate rows

# gate-slot: usb_limits_row 120
gate_rows_block_partition_scope_canary() {
# The partition-scoped `block` endpoint (`block_host::scope`): the partition's
# start is added and its end is not checked, so a ring-3 holder reaches every
# sector past its partition, by the synchronous entry and by the queued one.
host_job host_canary_row "block: partition scope canary" syscall-tests block-scope-canary \
    a_partition_endpoint_writing_one_sector_outside_is_refused_and_recorded
host_job host_canary_row "block: queued scope canary" syscall-tests block-scope-canary \
    a_run_outside_the_partition_is_refused_and_an_unqueueable_one_falls_back
host_job host_canary_row "block: typed status canary" syscall-tests blk-status-collapse-canary \
    a_failed_run_answers_the_status_of_its_failure
host_job host_canary_row "block: queued typed status canary" syscall-tests blk-status-collapse-canary \
    a_failed_request_answers_its_status_and_a_write_still_notifies_the_cache
host_job host_canary_row "block: queued deadline dropped canary" syscall-tests ring-block-deadline-dropped-canary \
    a_queued_request_carries_the_deadline_of_its_pass
} # gate rows

# gate-slot: usb_limits_row 140
gate_rows_driver_swap_verb_on() {
host_job host_feature_row "driver swap: verb (on)" syscall-tests driver-swap \
    a_swap_replaces_the_task_and_spends_no_restart
host_job host_feature_row "driver swap: spawned only (on)" syscall-tests driver-swap \
    only_a_spawned_image_can_be_swapped
host_job host_feature_row "driver swap: abort (on)" syscall-tests driver-swap \
    an_aborted_swap_keeps_the_old_task_and_a_death_ends_the_swap
host_job host_feature_row "driver swap: one limit (on)" syscall-tests driver-swap \
    swap_waits_share_one_limit
host_job host_feature_row "driver swap: successor dies (on)" syscall-tests driver-swap \
    dead_successor_never_serves
host_job host_feature_row "driver swap: old server dies (on)" syscall-tests driver-swap \
    old_server_dead_restarts_too
host_job host_feature_row "driver swap: both die (on)" syscall-tests driver-swap \
    both_dead_keep_the_names
host_job host_feature_row "driver swap: dies at each swap (on)" syscall-tests driver-swap \
    dying_at_each_swap_ends
host_job host_feature_row "driver swap: supervisor dies before the flip (on)" syscall-tests driver-swap \
    broken_swap_is_given_up
host_job host_feature_row "driver swap: supervisor dies at the flip (on)" syscall-tests driver-swap \
    broken_flip_is_one_death
} # gate rows

# gate-slot: usb_limits_row 170
gate_rows_memobj_futex_wait_word_unlocked_canary() {
# Futex words of shm regions (front futex-shm-word). memobj-word-unlocked-canary:
# the word is used with the region table unlocked, as the futex paths did with the
# frame memobj_resolve_mapped returned, so a release on another thread frees it
# under the access (syscall-tests futex_shm_race.rs). memobj-resolve-stale-canary:
# a new mapping leaves the resolution cache's "no mapping here" answer standing.
host_job host_canary_row "memobj: futex wait word unlocked canary" syscall-tests memobj-word-unlocked-canary \
    a_futex_wait_keeps_its_shm_frame_until_its_look_ends
host_job host_canary_row "memobj: PI swap word unlocked canary" syscall-tests memobj-word-unlocked-canary \
    a_pi_swap_keeps_its_shm_frame_until_the_swap_ends
} # gate rows

# gate-slot: usb_limits_row 190
gate_rows_cap_stamped_badge_move_canary() {
# stamped-move-canary: a capability whose badge the kernel stamped moves by message.
host_job host_canary_row "cap: stamped badge move canary" cap-tests stamped-move-canary \
    a_stamped_badge_is_not_moved_by_a_message
} # gate rows

# gate-slot: usb_limits_row 210
gate_rows_cap_reserved_type_grant_canary() {
host_job host_canary_row "cap: reserved type grant canary" cap-tests reserved-domain-class-live-canary a_reserved_type_is_never_granted
host_job host_canary_row "cap: table claimed from a live process canary" cap-tests claim-from-live-canary \
    late_caller_spares_the_heir
host_job host_canary_row "cap: table owner shown before the wipe canary" cap-tests claim-owner-first-canary \
    owner_shows_after_the_wipe
host_job mutant_row "cap: late reader takes the heir's capability canary" late-read-of-the-heir
host_job mutant_row "cap: a closed table is claimed again canary" closed-table-claimed
host_job mutant_row "domain: a closed table is kept canary" closed-domain-keeps-table
host_job mutant_row "cap: a revoke gives a spent use back canary" revoke-gives-uses-back
host_job mutant_row "cap: an undone copy keeps the quota canary" undone-copy-keeps-quota
host_job mutant_row "spawn: an undone loan keeps the quota canary" undone-loan-keeps-quota
host_job mutant_row "net: a socket without a grant canary" domain-socket-ambient
host_job mutant_row "net: a failed make keeps its socket canary" net-failed-make-leaks
host_job mutant_row "net: an accept gives a role-less socket canary" net-accept-gives-socket
host_job mutant_row "net: a ring entry dials a stream canary" net-ring-dials-a-stream
host_job mutant_row "net: an op on another role canary" net-op-other-role
host_job mutant_row "net: raw in a default grant canary" net-raw-default
host_job mutant_row "net: a grant seeded transferable canary" net-grant-delegable
host_job mutant_row "net: a transferable grant admitted canary" net-grant-leaves
host_job mutant_row "trace: the machine's trace in any row canary" trace-any-row
host_job mutant_row "fs: mkdir in the class of unlink canary" mkdir-in-the-class-of-unlink
host_job mutant_row "net: a grant in an older file canary" net-old-file-grant
host_job mutant_row "net: a ring entry past its profile canary" net-ring-any-profile
host_job mutant_row "net: captest network canary" captest-demo-network
host_job mutant_row "net: a client row that listens canary" net-row-listens
host_job mutant_row "net: a profile lists the ambient socket canary" profile-lists-ambient-socket
host_job mutant_row "std: a connected port takes any sender canary" udp-peer-any
host_job mutant_row "net: an address nobody held to the scope canary" net-scope-unasked
host_job mutant_row "net: a datagram past its scope canary" net-caveat-sendto-skip
host_job mutant_row "net: an object loses its scope canary" net-scope-not-inherited
host_job mutant_row "net: a listener takes any peer canary" net-accept-any-peer
host_job mutant_row "net: a prefix cut to whole bytes canary" net-prefix-any
host_job mutant_row "net: bits past a prefix pass canary" net-prefix-loose-bits
host_job mutant_row "net: a scope nobody has holds canary" net-scope-unknown-holds
host_job mutant_row "net: an object outlives its maker canary" net-object-drops-deadline
host_job mutant_row "package: a declared list widens canary" package-calls-union
host_job mutant_row "package: a program that cannot end canary" package-calls-lose-exit
host_job mutant_row "caps: a chunk freed under a reader canary" cap-chunk-no-read-section
host_job mutant_row "caps: a chunk freed under a chain walk canary" cap-chunk-walk-no-section
host_job mutant_row "caps: a chunk freed with no grace period canary" cap-chunk-no-grace
host_job mutant_row "caps: a chunk nobody pays canary" cap-chunk-no-charge
host_job mutant_row "caps: a chunk given back and still charged canary" cap-chunk-no-uncharge
host_job mutant_row "caps: a refused chunk stays charged canary" cap-chunk-refusal-ignored
host_job mutant_row "caps: a chunk lost with its owner canary" cap-chunk-kept-past-owner
host_job mutant_row "caps: a table grows past its free slots canary" cap-chunk-grows-first
host_job mutant_row "caps: two of a transfer share a caveat block canary" cap-chunk-foreign-block
host_job mutant_row "caps: a lease refused by a full table canary" lease-in-own-slots
host_job mutant_row "caps: a lease finds no slot past the program's canary" lease-window-short
host_job mutant_row "caps: a revoke misses the leases past the program's slots canary" lease-slots-unswept
host_job mutant_row "caps: a lease takes a slot of the program's canary" lease-counted-as-own
host_job mutant_row "caps: a lease that ended keeps its room canary" lease-end-uncounted
host_job mutant_row "caps: leases without end canary" lease-past-room-free
host_job mutant_row "caps: a close with no row of its own canary" forward-no-own-rows
host_job mutant_row "docs: a handle width that is not the code's canary" layout-doc-slot-width
host_job mutant_row "caps: a call pays another task's sweep canary" sweep-inline
host_job mutant_row "caps: a parked slot waits for the sweeping task canary" sweep-park-left
host_job mutant_row "caps: a pass confirms a revoke it did not see canary" sweep-epoch-late
host_job mutant_row "caps: a sweep given up is forgotten canary" sweep-drop-forgotten
host_job mutant_row "caps: a revoked copy moves behind the sweep canary" sweep-move-escape
host_job mutant_row "caps: a revoke with no budget canary" revoke-no-budget
host_job mutant_row "caps: a Domain that never pays its last revoke canary" revoke-credit-off
host_job mutant_row "caps: a revoke returns with a mapping in force canary" revoke-mapped-bounded
host_job mutant_row "caps: a window nobody asks canary" window-ignored
host_job mutant_row "caps: a shut window ends the capability canary" window-spent-is-final
host_job mutant_row "caps: a window outlives its reservation canary" window-gone-holds
host_job mutant_row "caps: a window on a reservation the caller names canary" window-of-another
host_job host_canary_row "cap: swept hook hears no kept rights canary" cap-tests memobj-sweep-no-retain-canary \
    hook_hears_rights_still_held
host_job host_canary_row "cap: fork placeholder behind a sweep canary" cap-tests install-at-swept-canary fork_placeholder_survives_wrap_sweep
host_job host_canary_row "cap: fork reservation live canary" cap-tests reservation-is-live-canary reserved_slot_is_no_sender
host_job host_canary_row "cap: file lease not swept canary" cap-tests file-lease-not-swept-canary \
    revoke_runs_the_lease_hook
host_job host_canary_row "cap: file lease parent lost canary" cap-tests file-lease-parent-lost-canary \
    ancestor_revoke_ends_copy_lease
host_job mutant_row "Port wait drains one event canary" port-batch-single
host_job mutant_row "Port wait passes the requested count canary" port-batch-past-capacity
host_job mutant_row "Port wait checks only one record canary" port-batch-short-check
host_job mutant_row "Port wait counts a failed copy canary" port-batch-counts-fault
host_job mutant_row "Port wait drains a later incarnation canary" port-batch-crosses-epoch
host_job mutant_row "Port wrapper counts bytes as records canary" libsys-batch-byte-count
host_job mutant_row "File lease keeps the latest deadline canary" lease-last-deadline
host_job mutant_row "Expired mapping stays resident canary" lease-expiry-unmapped-late
host_job mutant_row "Sweeper skips file deadlines canary" lease-worker-skips-expiry
host_job mutant_row "File deadline leaves sweeper asleep canary" lease-expiry-no-wake
host_job mutant_row "File fault publishes past deadline canary" lease-publishes-after-deadline
host_job mutant_row "Expired mapping keeps its slot canary" lease-expiry-slot-kept
host_job mutant_row "Private mapping outlives deadline canary" lease-deadline-private
host_job host_canary_row "cap: file lease bounded cap canary" cap-tests file-lease-bounded-cap-canary \
    bounded_cap_gets_no_lease
host_job host_canary_row "cap: file lease no eager re-parent canary" cap-tests file-lease-reparent-eager-canary \
    close_keeps_lease_under_parent
host_job host_canary_row "cap: hooks in flight ignored canary" cap-tests hooks-inflight-ignored-canary \
    revoke_unconfirmed_while_sweeper_runs
host_job host_canary_row "cap: hooks in flight armed late canary" cap-tests hooks-inflight-armed-late-canary \
    skipping_sweeper_does_not_confirm
host_job host_canary_row "file lease: sweep without hook canary" syscall-tests file-lease-not-swept-canary \
    revoke_ends_shared_mappings
host_job host_canary_row "file lease: lost parent canary" syscall-tests file-lease-parent-lost-canary \
    ancestor_revoke_ends_after_close
host_job host_canary_row "file lease: bounded cap mapped canary" syscall-tests file-lease-bounded-cap-canary \
    bounded_cap_is_not_mapped
host_job host_canary_row "mmap: global object reserve canary" syscall-tests mmap-global-bound-canary \
    mmap_leaves_shm_room
host_job host_canary_row "memobj: split share canary" syscall-tests memobj-share-split-canary \
    one_domain_leaves_room
host_job host_canary_row "memobj: create without reap canary" syscall-tests memobj-create-no-reap-canary \
    one_domain_leaves_room
host_job host_canary_row "mmap: first mapper charge canary" syscall-tests mmap-charge-first-mapper-canary \
    shared_window_charges_each_domain
host_job host_canary_row "file lease: unmap keeps the group canary" syscall-tests file-lease-unmap-leaks-canary \
    unmap_exit_return_lease
host_job host_canary_row "file lease: no recheck after booking canary" syscall-tests file-lease-recheck-skipped-canary \
    revoke_before_booking_leaves_none
host_job host_canary_row "file lease: private fault ignores the lease canary" syscall-tests file-private-lease-ignored-canary \
    uncopied_page_cannot_read_cache
host_job host_canary_row "file lease: fork child without the group canary" syscall-tests file-lease-child-unshared-canary \
    child_loses_pages_on_revoke
host_job host_canary_row "file lease: owner exit frees the group canary" syscall-tests file-lease-owner-exit-frees-canary \
    child_keeps_group_after_unmap
host_job host_canary_row "file lease: fork child without a lease of its own canary" syscall-tests file-lease-child-lease-skipped-canary \
    revoke_after_exit_ends_child
host_job host_canary_row "file lease: swept group skips the owner canary" syscall-tests file-lease-swept-dead-skips-canary \
    child_sweep_ends_owner_mapping
host_job host_canary_row "file lease: revoke reaches every domain canary" syscall-tests memobj-sweep-every-domain-canary \
    copy_holder_ends_own_subtree
host_job host_canary_row "contain: worker pass skips the holder canary" syscall-tests contain-holder-skipped-canary \
    contain_stops_stores_leave_restores
host_job host_canary_row "contain: worker pass skips the dirty marks canary" syscall-tests contain-dirty-skipped-canary \
    edge_store_reaches_volume
host_job host_canary_row "contain: worker pass skips the shootdown canary" syscall-tests contain-shootdown-skipped-canary \
    edge_store_reaches_volume
host_job host_canary_row "contain: worker trusts the edge canary" syscall-tests contain-worker-trusts-edge-canary \
    enter_leave_before_worker_noop
host_job host_canary_row "contain: boot registers no edge hook canary" syscall-tests contain-edge-hook-unset-canary \
    enter_leave_before_worker_noop
host_job host_canary_row "contain: exit frees the cache's frame canary" syscall-tests mm-rmap-missing-canary \
    exit_leaves_frame_to_cache
# The lease table in use up to its last group: a map is refused and leaves nothing behind.
host_job host_canary_row "file lease: full table steals a group canary" syscall-tests file-lease-full-steals-canary \
    full_table_refuses_map_cleanly
# A revoked group that only private mappings hold stays until the last of them goes.
host_job host_canary_row "file lease: scrub frees a private-only group canary" syscall-tests file-lease-scrub-ignores-privates-canary \
    dead_private_group_survives_enter
# revoke-pending-drops-handle-canary: an unconfirmed revoke answers Busy and nobody learns the replacement handle.
host_job host_canary_row "cap: pending revoke drops the handle canary" syscall-tests revoke-pending-drops-handle-canary \
    pending_revoke_says_so
} # gate rows

# gate-slot: usb_limits_row 230
gate_rows_invoke_mobility_class_canary() {
host_job host_canary_row "invoke: mobility class canary" syscall-tests mobility-class-served-canary a_mobility_class_other_than_pinned_is_refused_everywhere
host_job host_canary_row "invoke: creation words canary" syscall-tests creation-words-ignored-canary port_and_endpoint_creation_refuse_reserved_words
} # gate rows

# gate-slot: usb_limits_row 250
gate_rows_ipc_descriptor_tail_canary() {
host_job host_canary_row "ipc: descriptor tail canary" syscall-tests msg-tail-ignored-canary a_descriptor_tail_is_refused_until_it_has_a_meaning
host_job mutant_row "ipc: accept ignores a field canary" accept-fields-ignored
host_job mutant_row "ipc: accept takes any count canary" accept-takes-unbounded
host_job mutant_row "ipc: accept keeps the last request canary" accept-keeps-last-request
host_job mutant_row "port: remove ignores its source canary" port-remove-source-ignored
host_job mutant_row "port: remove ignores a line's words canary" port-remove-line-words-ignored
host_job mutant_row "domain: free pages of the machine served canary" domain-serves-free-pages
host_job mutant_row "irq: ring-3 msi slot binds canary" irq-msi-slot-binds
host_job mutant_row "irq: bind answers the CPU canary" irq-bind-answers-cpu
host_job mutant_row "irq: binding handle dropped canary" irq-bind-handle-ignored
host_job host_canary_row "ipc: short descriptor canary" syscall-tests msg-read-whole-canary short_descriptor_reads_no_further
} # gate rows

# gate-slot: usb_limits_row 270
gate_rows_io_ring_reserved_tail_canary() {
host_job host_canary_row "io_ring: reserved tail canary" syscall-tests ring-tail-ignored-canary a_ring_page_with_its_reserved_tail_set_is_refused_whole
} # gate rows

# gate-slot: usb_limits_row 300
gate_rows_cap_confirm_caveat_unevaluated_canary() {
# confirm-evaluated-canary: the resolve passes a CONFIRM caveat nothing evaluates.
host_job host_canary_row "cap: confirm caveat unevaluated canary" cap-tests confirm-evaluated-canary a_reserved_kind_is_carried_but_never_discharged
# The caveat kinds have one table (azos_abi::cap::caveat): a kind declared again in the kernel's module.
host_job mutant_row "caveat: kind copied in caps canary" caveat-kind-copy-caps
# fork-revoke-canary: a fork copy made across a revoke of its ancestor is kept
# live (`fork_copy`, both forks: the parent is not looked at again).
host_job host_canary_row "cap: fork copy across a revoke canary" cap-tests fork-revoke-canary \
    a_fork_copy_made_across_a_revoke_is_not_kept
# A Domain's handle mask: a fork child keeps its parent's, a spawn and an exec draw one, an exit forgets it.
# The suite's own cell masks; the off rows hold the same words in the clear.
host_job host_canary_row "handles: fork child draws its own mask canary" cap-tests handle-mask-not-inherited-canary fork_keeps_words
host_job host_canary_row "handles: exec keeps the mask canary" cap-tests handle-mask-kept-canary exec_draws_again
host_job host_canary_row "handles: exit keeps the mask canary" cap-tests handle-mask-kept-canary exit_forgets_the_mask
host_job mutant_row "handles: exec hook keeps the mask canary" exec-hook-keeps-mask
host_job mutant_row "handles: fork hook drops the mask canary" fork-hook-drops-mask
host_job mutant_row "linux: a dead descriptor fails the fork canary" linux-fork-dead-fd-fails
host_job mutant_row "fork: an expired handle is a source canary" fork-source-takes-void
host_job opt_host_row "handles: fork words unmasked" cap-tests CONFIG_CAP_HANDLE_MASK=n fork_keeps_words
host_job opt_host_row "handles: spawn words unmasked" cap-tests CONFIG_CAP_HANDLE_MASK=n spawn_draws_its_own
host_job opt_host_row "handles: exec words unmasked" cap-tests CONFIG_CAP_HANDLE_MASK=n exec_draws_again
host_job opt_host_row "caps: tables of several chunks" cap-tests CONFIG_CAP_CHUNK_SLOTS=64 chunks::
host_job host_value_row "mmap: freed addresses wait out a full space (MM_VA_EARLY_REUSE=n)" syscall-tests MM_VA_EARLY_REUSE=n
} # gate rows

# gate-slot: usb_limits_row 370
gate_rows_fs_fat_pkg_not_reserved() {
# The installer's subtree (/fat/PKG) is changed only by a tree rooted there
# (FS_PKG_DIR_RESERVED): the suite's own cell has it on; off, a wide tree covers it.
host_job opt_host_row "fs: /fat/PKG not reserved" syscall-tests CONFIG_FS_PKG_DIR_RESERVED=n only_a_tree_rooted_at_the_installers_subtree_changes_it
host_job host_canary_row "fs: /fat/PKG reserved canary" syscall-tests reserved-subtree-canary \
    only_a_tree_rooted_at_the_installers_subtree_changes_it
host_job mutant_row "fs: repair mount writable canary" repair-mount-writable
} # gate rows

# gate-slot: lazy_host_row 140
gate_rows_keys_ssh_session_grant_canary() {
# login-session-canary: the grant to start a command as an SSH user is armed with no key
# session open for that user.
host_job host_canary_row "keys: ssh session grant canary" syscall-tests login-session-canary \
    a_key_login_arms_a_grant_for_its_own_user_once_per_command
# login-owner-by-row-canary: the account is the place of its row, so removing a row gives its keys to another user.
host_job host_canary_row "login: account id canary" syscall-tests login-owner-by-row-canary \
    removed_row_keeps_other_owners
# account-key-unbound-canary: a user's persistent key is the board root's alone, so erasing the account destroys nothing.
host_job host_canary_row "keys: account secret canary" syscall-tests account-key-unbound-canary \
    erased_account_key_is_gone
} # gate rows

# gate-slot: lazy_host_row 141
gate_rows_keys_ssh_login_proof_canary() {
# login-proof-skip-canary: the kernel admits a key login on the SSH server's word, with no
# signature of the client verified.
host_job host_canary_row "keys: ssh login proof canary" syscall-tests login-proof-skip-canary \
    unproved_key_login_is_refused
} # gate rows

# gate-slot: lazy_host_row 230
gate_rows_futex_key_before_the_look_canary() {
# A futex call's key and the word it checks or swaps are one word (syscall-tests
# futex_one_look.rs). futex-key-outside-canary: the wait takes its key from a
# lookup before its look, and a PI step's shm word is not checked against its key.
host_job host_canary_row "futex: key before the look canary" syscall-tests futex-key-outside-canary \
    a_wait_is_filed_under_the_key_of_the_word_it_checked
host_job host_canary_row "futex: PI word not its key canary" syscall-tests futex-key-outside-canary \
    a_pi_step_never_touches_a_word_mapped_since_its_key_was_taken
# Under the futex table a call faults no page in and does not spin on the region
# table (syscall-tests futex_under_table.rs). futex-look-faults-canary: the look
# commits the page. memobj-word-spin-canary: the look spins on the region table,
# whose holder takes an interrupt that spins on the futex table.
host_job host_canary_row "futex: look faults under the table canary" syscall-tests futex-look-faults-canary \
    a_look_under_the_table_commits_nothing_and_the_settle_does
host_job host_canary_row "futex: look spins on MEMOBJS canary" syscall-tests memobj-word-spin-canary \
    a_futex_look_never_spins_on_the_region_table
} # gate rows

# gate-slot: lazy_host_row 280
gate_rows_module_map_reclaim_held_off_canary() {
host_job host_canary_row "module map: reclaim held off canary" syscall-tests exec-reclaim-canary module_map_x_waits_out_a_store_in_flight
host_job host_canary_row "vdso: cpu time of the last CPU canary" syscall-tests vdso-8cpu-canary tick_interval_covers_every_cpu
host_job host_canary_row "munmap: stack batch canary" syscall-tests unmap-stack-batch-canary a_release_unmaps_a_region_with_one_shootdown_per_batch
} # gate rows

# gate-slot: thp_host_row 20
gate_rows_thp_host_canary_row() {
thp_host_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/thp-host-canary.config"
    ci_tier_skips "$1" && return 0
    thp_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost MM_THP_RESV"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
} # gate rows

# gate-slot: thp_host_row 40
gate_rows_thp_fault_over_a_promoted_block_canary() {
# A fault that loses the race to a block's promotion leaves the block's level-1
# leaf alone (pager::fault_once, the walk's level). fault-block-leaf-canary: the
# block's word is taken for the page's 4 KiB leaf and one is written into it.
host_job thp_host_canary_row "thp: fault over a promoted block canary" fault-block-leaf-canary a_fault_on_a_promoted_block_leaves_its_leaf_alone
# The install walks again under the space's lock and writes only into the
# entry it found (pager::fault_once). fault-entry-rewalk-canary: a table freed
# by a promotion and taken again gets the leaf.
host_job thp_host_canary_row "thp: install after a promotion canary" fault-entry-rewalk-canary an_install_whose_table_was_promoted_away_is_refused
# A promoted block's downgrade starts again when the MMU changed its word (thp_vmm.rs).
# protect-mega-single-cas-canary: the swap is tried once, its loss unreported.
host_job thp_host_canary_row "thp: downgrade of a block canary" protect-mega-single-cas-canary block_downgrade_survives_the_mmu
# A fork shares a promoted 2 MiB block as one leaf: a store splits the block of the space that stores.
host_job thp_host_canary_row "thp: fork demotes canary" fork-demotes-canary fork_keeps_the_parents_block
host_job thp_host_canary_row "thp: block COW without split canary" mega-cow-no-split-canary store_splits_only_the_writer
# The last holder takes a block back under the space's lock (pager::cow_reuse). cow-reuse-unlocked-canary: without it, and a
# fork counts the block between the look and the write.
host_job thp_host_canary_row "thp: block reuse against a fork canary" cow-reuse-unlocked-canary block_reuse_excludes_fork
host_job thp_host_canary_row "thp: undone page shot before free canary" compact-undo-no-shoot-canary undone_page_is_shot_first
} # gate rows

# gate-slot: thp_host_row 60
gate_rows_pi_futex_native_shm_word_canary() {
# The native PI calls (syscall-tests futex_calls.rs). pi-native-shared-canary: a
# word of a shm region, which another process may write, reaches the PI table.
# pi-name-unset-canary: FUTEX_OP_PI_NAME names nobody.
host_job host_canary_row "pi futex: native shm word canary" syscall-tests pi-native-shared-canary \
    a_native_pi_call_names_its_words_and_refuses_a_shared_word
host_job host_canary_row "pi futex: thread name canary" syscall-tests pi-name-unset-canary \
    pi_name_names_the_calling_thread
} # gate rows

# gate-slot: thp_host_row 100
gate_rows_aspace_reaped_object_records_canary() {
# An address space that ends takes its records with it, and a reference kept
# past the end reaches nothing of the next space made from the object
# (azos_mm::aspace, syscall-tests aspace_life.rs). as-stale-root-canary: the
# end leaves the records in the object; as-stale-ref-canary: a reference is not
# checked against the object's root.
host_job host_canary_row "aspace: reaped object records canary" syscall-tests as-stale-root-canary \
    a_space_made_from_a_reaped_object_starts_with_no_records
host_job host_canary_row "aspace: stale reference canary" syscall-tests as-stale-ref-canary \
    a_reference_kept_past_its_space_reaches_nothing
# The next space is usually the same object over the same root (both come back
# last-in first-out): the generation tells a stale reference from it.
# as-gen-unchecked-canary: only the root is compared, and the reclaimer takes a
# page of the next space through the dead one's reference.
host_job host_canary_row "aspace: same root generation canary" syscall-tests as-gen-unchecked-canary \
    a_reference_kept_past_its_space_takes_nothing_from_a_space_on_the_same_root
} # gate rows

# gate-slot: zpool_host_row 20
gate_rows_zpool_host_canary_row() {
zpool_host_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/zpool-host-canary.config"
    ci_tier_skips "$1" && return 0
    zpool_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost MM_RECLAIM_COMPRESS"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
} # gate rows

# gate-slot: domain_host_row 10
gate_rows_domain_host_row() {
domain_host_row() { # <label> <suite> <on|cap-off|death-off> <test filter>
    local out cfg="$AZOS_OUT/build/domain-host-$3.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    domain_host_cfg "$cfg" "$3" || { bad; echo "      $cfg lost its $3 line"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/$2-domain-$3" \
        host_cargo out "${REPO_ROOT}/tests/host/$2" test --release -- "$4"
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "      $2 (DOMAIN $3): $4 did not pass"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
domain_host_canary_row() { # <label> <suite> <feature> <test fn> [on|cap-off|death-off]
    local cfg="$AZOS_OUT/build/domain-host-canary-${5:-on}.config"
    ci_tier_skips "$1" && return 0
    domain_host_cfg "$cfg" "${5:-on}" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost its ${5:-on} line"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" "$2" "$3" "$4"
}
host_job domain_host_row "domain cap: handle, DOMAIN_CAP on" syscall-tests on domain_cap::
host_job domain_host_row "domain cap: handle, DOMAIN_CAP off" syscall-tests cap-off domain_cap::
} # gate rows

# gate-slot: domain_host_row 30
gate_rows_domain_cap_child_handle_served_without_the_personality_canary() {
host_job mutant_row "domain: child handle needs the Linux personality canary" child-cap-needs-linux
host_job mutant_row "domain: own info of the parent canary" own-info-of-parent
host_job mutant_row "domain: own info tells what is above canary" own-info-tells-above
host_job mutant_row "domain: a limit of 0 is a limit canary" own-limit-zero-is-a-limit
host_job host_canary_row "domain cap: child handle served without the personality canary" syscall-tests virtio-snd,board-io,domain-child-cap-canary \
    without_the_personality_a_domain_handle_comes_only_from_a_spawn --no-default-features
# With the personality, only a caller hosting a foreign program (a Linux task, a
# thread with a foreign entry) is given its child's handle, once, by its parent.
host_job host_canary_row "domain cap: child handle minted again canary" syscall-tests child-cap-remint-canary \
    a_linux_parent_is_given_its_childs_handle_once
host_job host_canary_row "domain cap: child handle for a native caller canary" syscall-tests child-cap-any-caller-canary \
    a_native_task_is_refused_a_childs_handle
host_job host_canary_row "domain cap: child handle for an ancestor canary" syscall-tests child-cap-ancestry-canary \
    a_grandparent_without_a_handle_is_refused_one
host_job host_canary_row "domain cap: spawn mint unmarked canary" syscall-tests spawn-mint-unclaimed-canary \
    a_read_watcher_is_refused_a_read_write_handle
host_job host_canary_row "domain cap: refused spawn mint keeps the claim canary" syscall-tests spawn-mint-claim-kept-canary \
    refused_mint_leaves_domain_claimable
} # gate rows

# gate-slot: domain_host_row 50
gate_rows_domain_cap_child_handle_foreign_entry_canary() {
host_job host_canary_row "domain cap: child handle, foreign entry canary" syscall-tests personality-foreign,child-cap-linux-only-canary \
    a_foreign_runtime_thread_is_given_its_childs_handle
host_job domain_host_canary_row "domain cap: no generation check canary" syscall-tests domain-cap-no-gen-check-canary \
    a_handle_does_not_outlive_its_domain_or_name_the_next
host_job domain_host_canary_row "domain cap: alert any domain canary" syscall-tests alert-any-domain-canary \
    an_alert_needs_write_on_the_domain_handle
# SYS_STOP's reason: checked against the native table, recorded in the stop (on and off).
host_job domain_host_row "stop: reason recorded, DOMAIN_CAP on" syscall-tests on stop_reason::
host_job domain_host_row "stop: reason recorded, DOMAIN_CAP off" syscall-tests cap-off stop_reason::
host_job domain_host_canary_row "stop: reason unrecorded canary" syscall-tests stop-reason-unrecorded-canary \
    stop_reason_goes_into_the_record
# Minting and SYS_STOP have no option: a supervisor stops what it started in both cells.
host_job domain_host_row "domain cap: alert, DOMAIN_CAP on" syscall-tests on an_alert_needs_write_on_the_domain_handle
host_job domain_host_row "domain cap: alert, DOMAIN_CAP off" syscall-tests cap-off an_alert_needs_write_on_the_domain_handle
host_job domain_host_canary_row "domain cap: alert needs the option canary" syscall-tests alert-needs-domain-cap-canary \
    an_alert_needs_write_on_the_domain_handle cap-off
# DOMAIN_WAIT on a child's Cap<Domain> and DOMAIN_SUP_GIVE_UP by it: no option (every build that spawns
# waits), so the DOMAIN_CAP cells both run them. A task id is no handle of either.
host_job domain_host_row "domain wait: by handle, DOMAIN_CAP on" syscall-tests on a_parent_waits_on_one_child_by_its_handle
host_job domain_host_row "domain wait: by handle, DOMAIN_CAP off" syscall-tests cap-off a_parent_waits_on_one_child_by_its_handle
host_job mutant_row "domain wait: READ is enough canary" domain-wait-reads-only
host_job mutant_row "domain wait: port bind without the class canary" domain-bind-wait-class
host_job mutant_row "domain wait: a spawn handle that cannot wait canary" spawn-handle-cannot-wait
# The vDSO words that replace a process id and a CPU query: a mask past 64 CPUs, a label never given twice.
host_job mutant_row "vdso: online mask fixed at 64 CPUs canary" vdso-online-mask-one-word
host_job mutant_row "vdso: domain label reused canary" vdso-domain-label-reused
host_job mutant_row "domain label: a live Domain's only canary" domain-label-live-only
host_job mutant_row "domain label: the slot's Domain canary" domain-label-by-slot
host_job mutant_row "pipe: a dead Domain's locks kept canary" pipe-locks-of-another-key
host_job host_canary_row "domain: a native process id canary" syscall-tests native-getpid-served-canary native_has_no_process_id
host_job host_canary_row "domain: a native subreaper mark canary" syscall-tests native-subreaper-served-canary native_has_no_subreaper_mark
host_job mutant_row "domain: a native image lists the process id call canary" native-row-asks-for-its-id
host_job mutant_row "vdso: label written to another task's page canary" vdso-label-any-owner
host_job mutant_row "vdso: online mask read torn canary" vdso-mask-read-torn
host_job mutant_row "vdso: online mask outside the page canary" vdso-mask-offset-trusted
host_job mutant_row "std: parallelism past the thread limit canary" std-parallelism-unbounded
# The per-thread vDSO page: its address never outlives the thread that mapped it.
host_job mutant_row "vdso: a thread's page crosses threads canary" task-page-crosses-threads
host_job mutant_row "vdso: a dropped counter keeps its scale canary" vdso-drop-keeps-scale
host_job mutant_row "vdso: a dropped counter keeps its flag canary" vdso-drop-keeps-flag
host_job mutant_row "vdso: a torn read of a thread's page canary" task-page-read-once
host_job mutant_row "caps-syscall: task page odd unfenced canary" task-page-odd-unfenced
host_job mutant_row "vdso: a thread's page of another major canary" task-page-any-major
host_job mutant_row "spawn: Domain handle lent by default canary" spawn-lends-by-default
host_job mutant_row "spawn: any child's Domain lent canary" spawn-lends-any-row
host_job mutant_row "launch grant: transfer not minted canary" launch-transfer-unminted
host_job mutant_row "launch grant: sent to another Domain canary" launch-grant-sendable
host_job domain_host_row "domain wait: no task id, DOMAIN_CAP off" syscall-tests cap-off a_task_id_or_a_closed_handle_reaches_no_child
host_job domain_host_row "domain give-up: by handle, DOMAIN_CAP off" syscall-tests cap-off a_give_up_names_the_dead_childs_domain_by_its_handle
host_job domain_host_canary_row "domain wait: any child canary" syscall-tests wait-any-domain-canary \
    a_parent_waits_on_one_child_by_its_handle
host_job domain_host_canary_row "domain wait: needs the option canary" syscall-tests wait-needs-domain-cap-canary \
    a_parent_waits_on_one_child_by_its_handle cap-off
host_job domain_host_canary_row "domain wait: by task id canary" syscall-tests wait-by-tid-canary \
    a_task_id_or_a_closed_handle_reaches_no_child
host_job domain_host_canary_row "domain give-up: by task id canary" syscall-tests give-up-by-tid-canary \
    a_give_up_names_the_dead_childs_domain_by_its_handle
host_job domain_host_canary_row "domain wait: ended child handle canary" syscall-tests child-cap-live-only-canary \
    an_ended_forked_child_is_waited_on_by_a_child_handle
host_job domain_host_canary_row "domain trim: read is enough canary" syscall-tests trim-needs-read-canary \
    trim_needs_write
host_job domain_host_canary_row "domain trim: no clamp canary" syscall-tests trim-no-clamp-canary \
    trim_posts_and_clamps
host_job domain_host_canary_row "domain trim: no listener answered canary" syscall-tests trim-no-listener-ok-canary \
    trim_without_listener
host_job domain_host_canary_row "domain trim: unused word canary" syscall-tests trim-unused-word-canary \
    trim_refuses_bad_words
host_job zpool_host_canary_row "domain pressure: second observer takes over canary" observer-takeover-canary \
    observer_binds_by_domain_cap
} # gate rows

# gate-slot: domain_host_row 70
gate_rows_schedctl_another_task_s_handle_canary() {
host_job host_canary_row "schedctl: another task's handle canary" syscall-tests schedctl-any-target-canary \
    schedctl_on_another_task_is_refused
# Cap<Thread> (`thread_cap.rs`): the only name of a thread, the only target of a delegate.
# No Kconfig option: the handle is the ABI word of the call (the suite's full row runs it).
host_job host_canary_row "thread cap: delegate by task id canary" syscall-tests delegate-by-tid-canary \
    a_task_id_is_no_thread_handle
host_job host_canary_row "thread cap: process id as authority canary" syscall-tests delegate-by-tid-canary \
    the_process_id_is_no_handle_of_any_call
host_job host_canary_row "thread cap: ended thread canary" syscall-tests thread-cap-ended-canary \
    a_handle_to_an_ended_thread_is_stale
host_job host_canary_row "thread cap: another process canary" syscall-tests thread-cap-ended-canary \
    a_thread_handle_names_no_thread_of_another_process
host_job host_canary_row "thread cap: close keeps canary" syscall-tests thread-cap-close-keeps-canary \
    a_closed_thread_handle_is_refused
host_job host_canary_row "thread cap: read-only mint canary" syscall-tests thread-cap-read-only-canary \
    a_delegate_moves_the_warrant_to_the_thread_the_handle_names
host_job host_canary_row "thread cap: transferable mint canary" syscall-tests thread-cap-transferable-canary \
    a_thread_handle_never_leaves_its_process
} # gate rows

# gate-slot: domain_host_row 100
gate_rows_domain_narrow_op_widens_canary() {
host_job domain_host_canary_row "domain narrow: op widens canary" syscall-tests narrow-widens-canary \
    a_parent_narrows_a_child_and_never_widens_it
} # gate rows

# gate-slot: domain_host_row 130
gate_rows_cap_late_close_canary() {
host_job host_canary_row "cap: late close canary" cap-tests cap-close-no-gen-canary \
    late_close_spares_reused_slot
} # gate rows

# gate-slot: domain_host_row 150
gate_rows_domain_death_port_bind_source_domain_death_notice_on() {
host_job domain_host_row "domain death: PORT_BIND source, DOMAIN_DEATH_NOTICE on" syscall-tests on a_domain_bind_reports
host_job domain_host_row "domain death: PORT_BIND source, DOMAIN_DEATH_NOTICE off" syscall-tests death-off a_domain_bind_reports
host_job domain_host_row "domain death: PORT_BIND source, DOMAIN_CAP off" syscall-tests cap-off a_domain_bind_reports
host_job domain_host_canary_row "domain death: bind ignores option canary" syscall-tests domain-bind-ignores-option-canary \
    a_domain_bind_reports_the_domains_end_once_and_follows_its_handle death-off
} # gate rows

# gate-slot: domain_host_row 170
gate_rows_anon_cleared_leaf_slot_reinstalls_canary() {
# A private anonymous page's state is its object's slot and its leaf a cache of
# it (azos_mm::slot, anon_obj; syscall-tests pte_truth.rs, mm-tests
# marker_pte.rs). mm-pte-truth-canary: the fault believes the leaf, so a page
# whose leaf was cleared and a compressed page come back as zeros (the restore row needs the pool, so it runs with MM_RECLAIM_COMPRESS).
host_job host_canary_row "anon: cleared leaf, slot reinstalls canary" syscall-tests mm-pte-truth-canary \
    a_resident_slot_whose_leaf_was_cleared_is_installed_again
} # gate rows

# gate-slot: domain_host_row 200
gate_rows_anon_failed_store_leaf_after_slot_canary() {
# A reclaimer store that fails puts its page back only into its own slot, and
# looks at the slot before it writes the leaf (slot::put_back_page).
# keep-leaf-first-canary: the leaf is written first, and a range unmapped and
# mapped again during the store gets a leaf on the frame that is then freed.
host_job host_canary_row "anon: failed store, leaf after slot canary" syscall-tests keep-leaf-first-canary \
    a_failed_store_after_the_range_was_mapped_again_puts_nothing_back
} # gate rows

# gate-slot: domain_host_row 220
gate_rows_anon_fork_hold_no_store_canary() {
# A fork holds its parent from its walk until the child's mappings are cloned
# (pager::ForkHold): no store, no restore meanwhile. clone-hold-canary: the hold
# ends with the walk, the reclaimer stores a page the child then has a marker
# for and no pool entry, and a sibling's restore leaves the child a zero page.
host_job host_canary_row "anon: fork hold, no store canary" syscall-tests clone-hold-canary \
    the_reclaimer_takes_no_page_of_a_parent_until_its_fork_is_cloned
} # gate rows

# gate-slot: domain_host_row 270
gate_rows_anon_install_after_release_canary() {
# A first touch whose page munmap releases while it supplies is refused at its
# install (pager::fault_once looks for the mapping again under the lock).
# mm-install-after-release-canary: the install believes the lookup's mapping
# and the released page gets a leaf.
host_job host_canary_row "anon: install after release canary" syscall-tests mm-install-after-release-canary \
    an_install_after_its_release_is_refused
# A kernel copy whose fault finds the page a sibling installed after its miss
# looks at the leaf again (vmm::translate_user_reserved).
# uaccess-mapped-refused-canary: AlreadyMapped is a refusal, the copy fails.
host_job host_canary_row "uaccess: sibling installed after the miss canary" syscall-tests uaccess-mapped-refused-canary \
    a_kernel_copy_reaches_a_page_a_sibling_installed_after_its_miss
# A refusing leaf the slot does not name is judged by the access at the first
# look (pager::fault_once). fault-foreign-retry-canary: it faults for ever.
host_job host_canary_row "fault: foreign refusing leaf canary" syscall-tests fault-foreign-retry-canary \
    a_refusing_leaf_the_slot_does_not_name_is_the_tasks_fault
# A request grows the Domain's budget past its base up to the row's
# mem_pages_max, never past it (PageBudget::charge_request, sys_brk).
# budget-ceiling-ignored-canary: the ceiling holds nothing.
host_job host_canary_row "budget: grow up to the ceiling canary" syscall-tests budget-ceiling-ignored-canary \
    a_heap_grows_past_its_base_up_to_the_ceiling
} # gate rows

# gate-slot: domain_host_row 290
gate_rows_budget_growth_pool_canary() {
host_job host_canary_row "budget: growth pool canary" syscall-tests budget-pool-ignored-canary \
    a_heap_grows_only_as_far_as_the_growth_pool
} # gate rows

# gate-slot: domain_host_row 310
gate_rows_demand_fault_entry_commits_canary() {
# The fault entry asks the pagers (vmm::demand_fault). demand-region-canary:
# they are never asked, so a first touch and a kernel copy into fresh memory
# are not resolved.
host_job host_canary_row "demand: fault entry commits canary" syscall-tests demand-region-canary \
    the_fault_entry_commits_a_region_page_with_its_permissions
host_job host_canary_row "demand: kernel copy commits canary" syscall-tests demand-region-canary \
    a_kernel_copy_into_fresh_mmap_memory_commits_it
} # gate rows

# gate-slot: domain_host_row 340
gate_rows_swap_exec_forgets_mappings_canary() {
# Reclaim of named objects (ATTR_SWAPPABLE; syscall-tests typed_ipc.rs, swap_rows):
# the storm takes a shared page out of every mapper, stores it once and any
# mapper's fault restores it; the object's slots feed the aging pass.
# swap-rmap-skip-canary: the mappers keep their leaves. restore-flip-canary: the
# restored page has a bit changed. swappable-ignored-canary: an object that did
# not opt in is offered and taken. object-mapper-pin-canary: only the owner is
# asked whether its memory is pinned, so a locked or real-time mapper does not
# keep the object. swap-forget-skipped-canary: an ended object leaves its pool
# copy. swap-discharge-all-canary: the pages that were out are discharged twice.
# swap-word-away-canary: a futex word on a page that is out names no key.
# swap-away-guards-canary: MOVE and clone go ahead with a page out.
# swap-map-needs-frames-canary: a map needs every frame. swap-inherit-dense-canary:
# a fork needs every leaf. age-slots-ignored-canary: aging counts every page of a
# window as resident. swap-exec-stale-canary: an exec leaves the mapping records
# of the image it left, and reclaim reaches through a root that is gone.
# swap-settle-canary: a PI step on a page that is out gives up instead of
# faulting it in.
host_job host_canary_row "swap: exec forgets mappings canary" syscall-tests swap-exec-stale-canary \
    an_exec_forgets_the_mapping_records_that_reclaim_reaches_through
} # gate rows

# gate-slot: domain_host_row 380
gate_rows_swap_shared_page_rmap_canary() {
host_job zpool_host_canary_row "swap: shared page, rmap canary" swap-rmap-skip-canary \
    a_shared_page_leaves_every_mapper_and_comes_back_for_either
} # gate rows

# gate-slot: domain_host_row 410
gate_rows_swap_take_shoots_after_the_table_canary() {
host_job zpool_host_canary_row "swap: take shoots after the table canary" take-shootdown-under-table-canary \
    a_take_shoots_its_page_down_after_the_table
} # gate rows

# gate-slot: domain_host_row 450
gate_rows_swap_take_refuses_a_foreign_leaf_canary() {
host_job zpool_host_canary_row "swap: take refuses a foreign leaf canary" take-refused-leaf-ignored-canary \
    a_take_over_a_leaf_it_may_not_clear_leaves_the_frame_with_the_object
} # gate rows

# gate-slot: domain_host_row 470
gate_rows_swap_take_skips_an_ended_space_canary() {
host_job zpool_host_canary_row "swap: take skips an ended space canary" take-dead-space-shot-canary \
    a_take_skips_the_shootdown_of_a_space_that_ended
} # gate rows

# gate-slot: domain_host_row 490
gate_rows_swap_opt_in_only_canary() {
host_job zpool_host_canary_row "swap: opt-in only canary" swappable-ignored-canary \
    an_object_that_did_not_opt_in_is_not_offered_or_taken
} # gate rows

# gate-slot: domain_host_row 530
gate_rows_swap_ended_object_pool_canary() {
host_job zpool_host_canary_row "swap: ended object pool canary" swap-forget-skipped-canary \
    an_ended_object_drops_its_pool_copies_and_discharges_only_what_was_resident
host_job zpool_host_canary_row "swap: ended object charge canary" swap-discharge-all-canary \
    an_ended_object_drops_its_pool_copies_and_discharges_only_what_was_resident
} # gate rows

# gate-slot: domain_host_row 590
gate_rows_swap_map_with_a_page_out_canary() {
host_job zpool_host_canary_row "swap: map with a page out canary" swap-map-needs-frames-canary \
    a_map_over_a_page_that_is_out_leaves_it_to_the_fault
} # gate rows

# gate-slot: domain_host_row 630
gate_rows_age_slots_canary() {
host_job zpool_host_canary_row "age: slots canary" age-slots-ignored-canary \
    aging_tracks_the_pages_the_slots_name_resident
} # gate rows

# gate-slot: domain_host_row 650
gate_rows_swap_rt_thread_in_a_group_canary() {
host_job zpool_host_canary_row "swap: RT thread in a group canary" memobj-pin-not-asked-canary \
    a_real_time_thread_in_a_plain_group_pins_the_groups_mappings
} # gate rows

# gate-slot: domain_host_row 670
gate_rows_swap_pinned_skip_record_canary() {
host_job zpool_host_canary_row "swap: pinned skip record canary" swap-skip-unrecorded-canary \
    a_skipped_pinned_object_is_recorded_once_per_storm
host_job zpool_host_canary_row "swap: pinned skip once canary" swap-skip-every-page-canary \
    a_skipped_pinned_object_is_recorded_once_per_storm
host_job host_canary_row "swap: kernel ring refused canary" syscall-tests swappable-ring-allowed-canary \
    a_swappable_object_is_refused_as_a_kernel_ring_and_recorded
} # gate rows

# gate-slot: domain_host_row 700
gate_rows_cap_denial_window_summary_decision_canary() {
# A task's per-window bound on denial records: what it holds back is a decision
# record, and a typed denial is a decision with no flight-record hook installed.
host_job host_canary_row "cap denial: window summary decision canary" syscall-tests cap-window-summary-unrecorded-canary \
    the_count_a_window_held_back_is_a_decision_record
host_job host_canary_row "cap denial: no hook still a decision canary" syscall-tests cap-denial-needs-recorder-canary \
    a_typed_denial_without_the_flight_recorder_is_still_a_decision
host_job host_canary_row "module: refusal decision canary" syscall-tests module-refusal-silent-canary \
    a_refused_module_is_a_decision_record
} # gate rows

# gate-slot: domain_host_row 780
gate_rows_mm_receipt_page_owner_canary() {
# The receipt lands in the refused task's own vDSO page and no other task's
# (vdso-receipt-any-owner-canary: the write ignores the page's owner).
host_job host_canary_row "mm: receipt page owner canary" syscall-tests vdso-receipt-any-owner-canary \
    page_holds_its_owners_receipt
host_job host_canary_row "mm: task page calls canary" syscall-tests vdso-syscalls-unpublished-canary calls_reach_the_task_page
} # gate rows

# gate-slot: domain_host_row 800
gate_rows_caps_sticky_badge_canary() {
# Every copy of a sticky-badged right keeps the kernel's badge
# (sticky-badge-dropped-canary: a gateway's copy sheds the export bit).
host_job host_canary_row "caps: sticky badge canary" cap-tests sticky-badge-dropped-canary \
    sticky_badge_survives_every_copy
} # gate rows

# gate-slot: domain_host_row 870
gate_rows_swap_protect_before_install_canary() {
host_job zpool_host_canary_row "swap: protect before install canary" swap-access-unchecked-canary \
    a_protect_between_look_and_install_leaves_no_writable_leaf
} # gate rows

# gate-slot: domain_host_row 890
gate_rows_swap_unmap_before_install_canary() {
host_job zpool_host_canary_row "swap: unmap before install canary" shm-leaf-unchecked-canary \
    an_unmap_between_look_and_install_takes_the_leaf_back
} # gate rows

# gate-slot: domain_host_row 910
gate_rows_swap_take_waits_canary() {
host_job zpool_host_canary_row "swap: take waits canary" swap-ready-ignored-canary \
    a_take_waits_for_an_install_in_flight_and_for_a_map_being_built
host_job host_canary_row "swap: touch before booking canary" syscall-tests swap-building-gone-canary \
    a_touch_of_a_mapping_being_booked_is_a_retry
# A clone is refused while a fault's install is in flight: the leaf may be
# writable after a protect (clone-install-ignored-canary: installs are not asked).
host_job host_canary_row "swap: clone under an install canary" syscall-tests clone-install-ignored-canary \
    a_clone_is_refused_while_an_install_is_in_flight
# The end of a booking (commit, abandon, inherit, unmap) wakes the touch that
# waits for it (booking-wake-skipped-canary: it sleeps a whole slice).
host_job host_canary_row "swap: booking end wakes canary" syscall-tests booking-wake-skipped-canary \
    the_end_of_a_booking_wakes_the_touch_that_waits_for_it
} # gate rows

# gate-slot: domain_host_row 930
gate_rows_swap_restore_abort_canary() {
host_job zpool_host_canary_row "swap: restore abort canary" swap-abort-leaves-claim-canary \
    a_failed_restore_gives_its_claim_up
} # gate rows

# gate-slot: domain_host_row 950
gate_rows_swap_mid_store_entry_canary() {
host_job zpool_host_canary_row "swap: mid-store entry canary" swap-gone-entry-kept-canary \
    an_object_that_ends_mid_store_or_mid_restore_leaves_nothing
host_job zpool_host_canary_row "swap: mid-restore entry canary" swap-forget-skipped-canary \
    an_object_that_ends_mid_store_or_mid_restore_leaves_nothing
} # gate rows

# gate-slot: domain_host_row 1060
gate_rows_swap_domain_lock_order_canary() {
host_job zpool_host_canary_row "swap: Domain lock order canary" domain-restore-before-lock-canary \
    a_domain_lock_is_admitted_lock_first_and_taken_back_when_its_pages_cannot_come_back
host_job zpool_host_canary_row "swap: Domain lock kept canary" domain-lock-kept-canary \
    a_domain_lock_is_admitted_lock_first_and_taken_back_when_its_pages_cannot_come_back
host_job zpool_host_canary_row "swap: Domain lock record canary" domain-lock-unrecorded-canary \
    a_domain_lock_is_admitted_lock_first_and_taken_back_when_its_pages_cannot_come_back
} # gate rows

# gate-slot: domain_host_row 1120
gate_rows_swap_install_per_page_canary() {
host_job zpool_host_canary_row "swap: install per page canary" swap-ready-ignored-canary \
    an_install_holds_off_only_its_page_and_every_installer_counts
host_job zpool_host_canary_row "swap: install count canary" swap-install-count-narrow-canary \
    an_install_holds_off_only_its_page_and_every_installer_counts
} # gate rows

# gate-slot: domain_host_row 1140
gate_rows_swap_call_buffer_refused_canary() {
host_job host_canary_row "swap: call buffer refused canary" syscall-tests swappable-ring-allowed-canary \
    a_swappable_object_is_refused_as_a_call_buffer_and_recorded
# A fault on a page the storm is storing waits and maps nothing; a store that
# fails gives the page back; the kernel does not address a swappable object; an
# object is swappable or volatile. swap-transit-ignored-canary: a page in transit
# looks like a page with no copy. swap-put-back-lost-canary: the frame is not
# given back. memobj-no-kernel-map-canary: the hidden attributes are not read.
# swappable-volatile-canary: both are accepted.
host_job host_canary_row "swap: fault in transit canary" syscall-tests swap-transit-ignored-canary \
    a_fault_on_a_page_in_transit_waits_for_the_store
host_job host_canary_row "swap: failed store canary" syscall-tests swap-put-back-lost-canary \
    a_store_that_fails_gives_the_page_back_unchanged
host_job host_canary_row "swap: kernel blind canary" syscall-tests memobj-no-kernel-map-canary \
    the_kernel_does_not_address_a_swappable_objects_frames
host_job host_canary_row "swap: exclusive with volatile canary" syscall-tests swappable-volatile-canary \
    an_object_is_swappable_or_volatile_not_both
host_job host_canary_row "memobj: every refused create reads as no memory canary" syscall-tests memobj-refusals-alike-canary \
    refused_create_names_the_limit
} # gate rows

# gate-slot: domain_host_row 1160
gate_rows_fault_spurious_after_another_install_canary() {
# A ring-3 fault another install already resolved (the page is mapped and
# allows the access) retries instead of killing (vmm::handle_user_fault).
# spurious-fault-canary: the late faulter dies, on a fresh page and on a block
# just promoted.
host_job host_canary_row "fault: spurious after another install canary" syscall-tests spurious-fault-canary \
    a_fault_another_install_resolved_is_spurious
host_job thp_host_canary_row "fault: spurious over a promoted block canary" spurious-fault-canary a_fault_on_a_promoted_block_leaves_its_leaf_alone
} # gate rows

# gate-slot: domain_host_row 1180
gate_rows_anon_slot_chunk_canaries() {
# The slot chunks of an anonymous object (anon_obj.rs) are the Domain's to pay and never refuse a touch, and a munmap
# that leaves none of their pages mapped frees them. slot-chunk-refused-canary: a touch past the limit is refused;
# slot-chunk-kept-canary: kept until the object ends.
host_job host_canary_row "anon: slot chunk refused at the limit canary" syscall-tests slot-chunk-refused-canary \
    a_touch_at_the_limit_gets_its_tables
host_job host_canary_row "anon: slot chunk freed by munmap canary" syscall-tests slot-chunk-kept-canary \
    a_munmap_frees_the_slot_chunks_of_the_pages_it_unmaps
} # gate rows

# gate-slot: domain_host_row 1200
gate_rows_anon_cow_break_moves_the_slot_canary() {
# A copy-on-write break moves the page's slot with its leaf (pager::cow_swap),
# found by root for another task's space too. cow-slot-canary: the slot stays
# on the shared frame and the page is never the reclaimer's again.
host_job host_canary_row "anon: COW break moves the slot canary" syscall-tests cow-slot-canary \
    a_copy_on_write_break_moves_the_slot_with_the_leaf
host_job host_canary_row "anon: COW break by root canary" syscall-tests cow-slot-canary \
    a_copy_on_write_break_through_another_tasks_root_moves_its_slot
# A fork clones the parent's anonymous objects (pager::fork_clone, syscall-tests
# fork_clone.rs): each resident frame shared once more and read-only on both
# sides, the heap with them, a sibling's commit before the clone shared and
# paid once. cow-shared-write-canary: the share keeps the write permission and
# a store by one side reaches the other. A child's exit gives every frame back
# and the parent's next store keeps its frame (cow-reuse-canary: it copies).
# A compressed page is the marker and a share of the pool's entry, restored
# by each side alone (fork-marker-canary: the child's slot stays empty).
host_job host_canary_row "fork: clone shares read-only canary" syscall-tests cow-shared-write-canary \
    a_fork_shares_each_anonymous_frame_read_only_on_both_sides
host_job host_canary_row "fork: large heap clone canary" syscall-tests cow-shared-write-canary \
    a_large_heap_fork_copies_no_frame
host_job host_canary_row "fork: sparse clone canary" syscall-tests cow-shared-write-canary \
    a_sparse_mapping_is_cloned_page_by_page_across_its_leaf_tables
host_job host_canary_row "fork: heap clone canary" syscall-tests cow-shared-write-canary \
    a_heap_page_is_the_childs_own_after_the_fork
host_job host_canary_row "fork: sibling commit shared canary" syscall-tests cow-shared-write-canary \
    a_page_committed_before_the_clone_is_shared_with_the_child
host_job host_canary_row "fork: exit gives the share back canary" syscall-tests cow-reuse-canary \
    a_child_that_exits_gives_its_share_back_and_the_parent_keeps_its_frames
# A refused clone gives back exactly the page-cache counts it took (pager::
# fork_clone takes every file count before anything can refuse).
# fork-file-count-late-canary: the counts are taken as the clone reaches each
# record, and the refusal's forget unpins the parent's file. A sibling's
# copy-on-write break waits while a fork holds the space (pager::cow_swap);
# cow-break-during-clone-canary: it breaks at once. A frame whose parent leaf is
# missing refuses the clone; fork-leafless-frame-canary: it is shared.
host_job host_canary_row "fork: refused clone file counts canary" syscall-tests fork-file-count-late-canary \
    a_refused_fork_leaves_the_parents_file_counts
host_job host_canary_row "fork: COW break waits for the fork canary" syscall-tests cow-break-during-clone-canary \
    a_copy_on_write_break_waits_for_the_fork_to_end
# The last holder of a page takes it back under the space's lock (pager::cow_reuse).
# cow-reuse-unlocked-canary: a fork counts the page between the look and the write,
# and a third thread's store reaches the child.
host_job host_canary_row "fork: page reuse against a fork canary" syscall-tests cow-reuse-unlocked-canary \
    page_reuse_excludes_fork
host_job host_canary_row "fork: leafless frame refused canary" syscall-tests fork-leafless-frame-canary \
    missing_parent_leaf_refuses_fork
# A parent that grew past its base still forks (handlers::fork_regions_to_child
# charges the clone's tables and chunks inside the reservation's request);
# clone-chunks-within-base-canary: they must fit the base. A clone refused on an
# invariant is reported; clone-invariant-silent-canary: it is not.
host_job host_canary_row "fork: grown parent forks canary" syscall-tests clone-chunks-within-base-canary \
    grown_parent_still_forks
host_job host_canary_row "fork: invariant refusal reported canary" syscall-tests clone-invariant-silent-canary \
    missing_parent_leaf_refuses_fork
# A shared mapping is a record of the address space (pager::Backing::Obj, and a
# shared file piece), placed like any other mapping. The space's end clears its
# leaves before the sweep can free a frame it does not own (pager::unmap_shared);
# mm-rmap-missing-canary: it does not, and the sweep frees the object's frames
# under the other mapper. shm-partial-map-kept-canary: a partial SYS_MO_MAP
# keeps its pages and pins the reference. shm-release-record-kept-canary: the
# release keeps the record and the leaves.
host_job host_canary_row "shm: space end spares the object canary" syscall-tests mm-rmap-missing-canary \
    a_space_that_ends_leaves_a_shared_object_to_its_other_mapper
host_job host_canary_row "shm: file mapping space end canary" syscall-tests mm-rmap-missing-canary \
    a_shared_file_mapping_ends_with_its_space
host_job host_canary_row "shm: mapping never executable canary" syscall-tests exec-shared-record-canary \
    a_shared_mapping_is_placed_in_the_mmap_area_and_never_made_executable
host_job host_canary_row "shm: file mapping never executable canary" syscall-tests exec-shared-record-canary \
    a_shared_file_mapping_is_never_made_executable
host_job host_canary_row "shm: moved record dropped canary" syscall-tests stale-record-kept-canary \
    every_record_of_a_moved_mapping_is_dropped_by_the_senders_next_look
host_job host_canary_row "shm: moved address returns canary" syscall-tests stale-va-kept-canary \
    a_moved_mappings_address_comes_back_to_its_sender
# A client that revokes, or lends one object twice, never ends the server that maps it.
host_job host_canary_row "shm: revoked loan canary" syscall-tests loan-lost-kills-canary \
    lost_loan_reads_zeros
host_job host_canary_row "shm: lost loan aliases canary" syscall-tests loan-lost-aliases-canary lost_loan_is_no_alias
host_job host_canary_row "shm: lost loan address canary" syscall-tests loan-record-reaped-canary \
    lost_loan_keeps_its_address
host_job zpool_host_canary_row "shm: unrestorable loan canary" loan-restore-kills-canary \
    unrestorable_loan_reads_zeros
host_job host_canary_row "shm: refused handle close canary" syscall-tests shm-close-unmaps-canary \
    closed_copy_keeps_the_map
# The access to an object ends with the last handle that names it, so a revoke, which finds handles, misses none.
host_job host_canary_row "shm: mapping outlives its handle canary" syscall-tests cap-close-mapping-kept-canary \
    closed_handle_leaves_no_access
host_job host_canary_row "shm: mapping of an expired handle canary" syscall-tests cap-close-mapping-kept-canary \
    expired_handle_hides_no_mapping
host_job host_canary_row "shm: revoke under a close canary" syscall-tests cap-close-mapping-kept-canary \
    revoke_waits_for_a_close
host_job host_canary_row "shm: leaf at another address canary" syscall-tests loan-publish-any-address-canary \
    late_leaf_reaches_no_object
host_job host_canary_row "shm: loan taken during a fault canary" syscall-tests loan-taken-at-install-kills-canary \
    late_leaf_reaches_no_object
host_job host_canary_row "shm: loan keeps a pipe end canary" syscall-tests loan-end-keeps-pipe-canary \
    ended_loan_returns_pipe_end
host_job host_canary_row "shm: closed handle keeps a pipe end canary" syscall-tests cap-close-mapping-kept-canary \
    ended_loan_returns_pipe_end
host_job host_canary_row "shm: exec flip atomic canary" syscall-tests exec-flip-unlocked-canary \
    the_flip_to_executable_holds_the_spaces_records_until_it_is_done
host_job host_canary_row "module: freeze-before-execute canary" syscall-tests exec-freeze-executable-canary \
    module_text_is_not_executable_between_the_freeze_and_the_commit
host_job host_canary_row "module: placement over a record canary" syscall-tests module-fixed-record-canary \
    a_placement_over_a_record_without_leaves_is_eexist
host_job host_canary_row "mmap: over budget unnamed canary" syscall-tests map-over-budget-unnamed-canary \
    mmap_refuses_a_request_that_would_exceed_the_frame_budget
host_job host_canary_row "shm: partial map leaves nothing canary" syscall-tests shm-partial-map-kept-canary \
    a_map_that_fails_part_way_leaves_nothing_behind
host_job host_canary_row "shm: map without recheck canary" syscall-tests shm-map-no-recheck-canary \
    revoke_between_resolve_and_acquire
host_job opt_host_row "io_ring: poller and buffers on, syscalls" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y ioring_ops_guards::
host_job opt_host_row "io_ring: every option a test needs, syscalls" syscall-tests \
    CONFIG_IORING_ASYNC=y+CONFIG_IPC_DEADLINE_CHAIN=y+CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y+CONFIG_IPC_LABELS=y+CONFIG_IPC_LABELS_PER_THREAD=n ioring_
host_job opt_host_row "socket: one label per endpoint, syscalls" syscall-tests CONFIG_IPC_LABELS_PER_THREAD=n socket_gate::
host_job opt_host_row "domain: handles and death notices, syscalls" syscall-tests \
    CONFIG_DOMAIN_CAP=y+CONFIG_IPC_PORT_NOTICES=y+CONFIG_DOMAIN_DEATH_NOTICE=y domain_
host_job opt_host_row "futex: shared doorbells, syscalls" syscall-tests CONFIG_FUTEX_SHARED=y a_doorbell_offset_outside_its_region_is_refused
host_job opt_host_row "handles: masked words, syscalls" syscall-tests CONFIG_CAP_HANDLE_MASK=y foreign_words_in_every_handler
host_job opt_host_row "caps: slot extension, syscalls" syscall-tests CONFIG_CAP_SLOT_EXT=y creator_derives_its_serve_cap
host_job opt_canary_row "io_ring: sink over a read mapping canary" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y buf-sink-rights-ignored-canary \
    read_remap_is_no_sink
host_job host_canary_row "shm: release gives the record back canary" syscall-tests shm-release-record-kept-canary \
    a_released_mapping_gives_its_record_and_its_address_back
# A physical range lent to a task (a device window, a ring page, the vDSO page)
# is a record of its address space (pager::Backing::Phys). phys-memtype-canary:
# every range is mapped write-back, device registers included.
# mm-rmap-missing-canary: the space's end leaves the leaves and the sweep frees
# the owner's frame. exec-shared-record-canary: the exec flip does not ask the
# records. phys-grant-ends-by-owner-canary: munmap and mprotect take the range.
# phys-inherit-ignored-canary: a fork inverts what a range says about being
# inherited. phys-leaves-unrecorded-canary: a map the space cannot record is
# made anyway.
host_job host_canary_row "phys: device window uncached canary" syscall-tests phys-memtype-canary \
    a_device_window_is_mapped_as_device_memory
host_job host_canary_row "phys: space end spares the owner canary" syscall-tests mm-rmap-missing-canary \
    a_space_that_ends_leaves_a_physical_range_to_its_owner
host_job host_canary_row "phys: never executable canary" syscall-tests exec-shared-record-canary \
    a_physical_range_is_never_made_executable
host_job host_canary_row "phys: munmap refused canary" syscall-tests phys-grant-ends-by-owner-canary \
    a_task_cannot_unmap_a_physical_range
host_job host_canary_row "phys: mprotect refused canary" syscall-tests phys-grant-ends-by-owner-canary \
    a_task_cannot_reprotect_a_physical_range
host_job host_canary_row "phys: fork inheritance canary" syscall-tests phys-inherit-ignored-canary \
    a_fork_gives_the_child_only_the_ranges_that_say_so
host_job host_canary_row "phys: record room canary" syscall-tests phys-leaves-unrecorded-canary \
    a_range_with_no_record_room_maps_nothing
# The same records hold the other owners' frames through munmap, fork and the
# space's end. fork-passes-nothing-canary: the fork's walk passes no mapping of
# the parent's, so a range's frame is shared copy-on-write with a count.
host_job host_canary_row "phys: munmap spares the owner's frame canary" syscall-tests phys-grant-ends-by-owner-canary \
    munmap_does_not_free_a_frame_the_task_does_not_own
host_job host_canary_row "phys: fork walk passes a range canary" syscall-tests fork-passes-nothing-canary \
    fork_leaves_a_physical_range_out_of_the_child
host_job host_canary_row "fork: held frame stays canary" syscall-tests fork-passes-nothing-canary \
    fork_keeps_held_frame
host_job host_canary_row "phys: locked region munmap canary" syscall-tests phys-grant-ends-by-owner-canary \
    huge_region_is_two_level1_leaves_that_munmap_cannot_take
host_job host_canary_row "phys: locked region record end canary" syscall-tests mm-rmap-missing-canary \
    huge_region_is_two_level1_leaves_that_munmap_cannot_take
host_job host_canary_row "phys: inherited range count canary" syscall-tests fork-passes-nothing-canary \
    a_fork_gives_the_child_only_the_ranges_that_say_so
# A ring keeps its address across an exec: its destroy releases only its own
# record (phys-unmap-any-canary). A pool slot's vDSO page leaves the group's
# space when the thread ends (vdso-page-kept-canary). The exec flip refuses a
# root with no space (exec-no-space-canary). A forked child's mappings never
# land on a range it was not given (mmap-hint-window-canary).
host_job host_canary_row "phys: ring destroy after exec canary" syscall-tests phys-unmap-any-canary \
    a_ring_destroyed_after_an_exec_leaves_the_new_images_mapping
host_job host_canary_row "phys: thread vDSO page canary" syscall-tests vdso-page-kept-canary \
    a_threads_vdso_page_leaves_the_group_space_when_the_thread_ends
host_job host_canary_row "phys: exec flip no space canary" syscall-tests exec-no-space-canary \
    the_exec_flip_refuses_a_root_with_no_address_space
host_job host_canary_row "phys: child stale range canary" syscall-tests mmap-hint-window-canary \
    a_childs_mappings_never_land_on_a_range_it_was_not_given
} # gate rows

# gate-slot: domain_host_row 1230
gate_rows_uaccess_munmap_under_a_copy_canary() {
# A kernel copy of user memory keeps its frame until it ends (azos_mm::uaccess,
# syscall-tests uaccess_race.rs). uaccess-race-canary: a user-leaf shootdown
# returns without waiting for the access sections, as before the module.
host_job host_canary_row "uaccess: munmap under a copy canary" syscall-tests uaccess-race-canary \
    a_write_keeps_its_frame
# The user walk refuses a user device window (syscall-tests uaccess_mmio.rs).
# uaccess-mmio-canary: the walk checks the leaf's USER and R/W bits only.
host_job host_canary_row "uaccess: device window buffer canary" syscall-tests uaccess-mmio-canary \
    a_device_window_outside_ram_is_refused
# The ring-3 instruction fetch reads execute-only text (syscall-tests uaccess_insn.rs).
# insn-fetch-read-canary: the fetch demands R as a data read does.
host_job host_canary_row "uaccess: execute-only fetch canary" syscall-tests insn-fetch-read-canary \
    an_execute_only_page_gives_its_instruction
# Delete is not revoke (20-10): delete-revokes-canary makes a close and an exit
# revoke the copies of the slot again, as they did before.
host_job host_canary_row "cap: delete revokes canary" cap-tests delete-revokes-canary \
    a_close_leaves_what_was_derived_and_an_explicit_revoke_still_reaches_it
host_job host_canary_row "cap: move lifts depth canary" cap-tests move-lifts-depth-canary \
    a_move_with_copies_keeps_their_depth_and_the_limit_binds
# A transfer the receiver refuses does not consume the sender's MOVE entries.
host_job host_canary_row "cap: receiver refusal consumes canary" cap-tests cap-refusal-consumes-always-canary \
    a_refusal_the_receiver_causes_leaves_the_senders_move_entries
# A delete under a full re-parent row table records why the copies went.
host_job host_canary_row "cap: forward-full cascade silent canary" cap-tests forward-full-silent-canary \
    a_delete_with_no_spare_row_revokes_the_copies_and_records_why
host_job host_canary_row "cap: forward-full per-slot canary" cap-tests forward-full-per-slot-canary \
    a_wipe_under_a_full_row_table_writes_one_record
# A message cannot carry a Cap<File> (the descriptor owner is not re-stamped).
host_job host_canary_row "cap: file message transfer canary" cap-tests file-message-transfer-canary \
    a_message_may_not_carry_a_file_descriptor_capability
# A Cap<Socket> moves in a message with its owner, in one step: not copied, never
# without TRANSFER, only the owner's socket, refused (nothing consumed) for a full
# or exiting receiver, the old owner's egress clearance dropped.
host_job host_canary_row "cap: socket message copy canary" cap-tests socket-dup-message-canary \
    a_socket_copy_is_refused
host_job host_canary_row "cap: move without transfer canary" cap-tests move-without-transfer-canary \
    a_socket_without_transfer_stays
} # gate rows

# gate-slot: domain_host_row 1250
gate_rows_sock_move_no_restamp_receiver_canary() {
host_job host_canary_row "sock: move no restamp (receiver) canary" syscall-tests socket-move-no-restamp-canary \
    moved_socket_serves_its_receiver
host_job host_canary_row "sock: move no restamp (sender) canary" syscall-tests socket-move-no-restamp-canary \
    moved_socket_leaves_its_sender
host_job host_canary_row "sock: move to exiting receiver canary" syscall-tests socket-move-dead-receiver-canary \
    exiting_receiver_refuses_the_move
host_job host_canary_row "sock: move exit recheck canary" syscall-tests socket-move-no-recheck-canary \
    receiver_exiting_midway_refuses
# Between the look at the handle and the act the socket closes and another task's takes its index (`GAP_SEAM`).
host_job host_canary_row "sock: closed socket unnamed canary" syscall-tests socket-closed-unnamed-canary closed_socket_is_stale_everywhere
host_job host_canary_row "sock: holder closes canary" syscall-tests socket-guest-closes-canary holder_uses_but_never_closes
host_job host_canary_row "sock: holder envelope canary" syscall-tests egress-guest-unasked-canary both_envelopes_hold
host_job host_canary_row "sock: thread envelope canary" syscall-tests egress-thread-unasked-canary calling_thread_is_asked
host_job mutant_row "sock: thread syscall canary" thread-syscall-unasked
host_job mutant_row "net: query thread canary" thread-query-unasked
host_job host_canary_row "sock: group join envelope canary" syscall-tests mcast-ungated-canary join_asks_both_envelopes
# A name query is a program's egress (net_host.rs, dns.rs `resolve_for`).
host_job mutant_row "net: refused query canary" query-ungated
host_job mutant_row "net: contained query canary" query-uncontained
host_job mutant_row "net: query caller canary" query-asks-thread
host_job mutant_row "net: query server canary" query-asks-server
host_job host_canary_row "sock: ring owner envelope canary" syscall-tests ring-caller-unasked-canary ring_entry_asks_ring_owner
host_job host_canary_row "sock: moved caller envelope canary" syscall-tests egress-guest-unasked-canary moved_socket_keeps_callers_envelope
host_job host_canary_row "sock: window bind canary" syscall-tests socket-gen-ignored-canary window_binds_nothing_else
host_job host_canary_row "sock: window send canary" syscall-tests socket-gen-ignored-canary window_sends_nothing
host_job host_canary_row "sock: window receive canary" syscall-tests socket-gen-ignored-canary window_reads_nothing
host_job host_canary_row "sock: window multicast canary" syscall-tests socket-gen-ignored-canary window_keeps_memberships
host_job host_canary_row "sock: window close canary" syscall-tests socket-gen-ignored-canary window_closes_nothing_else
host_job host_canary_row "sock: window ring canary" syscall-tests socket-gen-ignored-canary ring_window_reaches_nothing
host_job host_canary_row "rt: socket ops refused canary" syscall-tests rt-socket-open-canary rt_socket_ops_are_open
host_job host_canary_row "rt: socket wait unrecorded canary" syscall-tests rt-socket-wait-unrecorded-canary guaranteed_socket_wait_recorded_once
host_job mutant_row "ring: poller misses RT sibling" ring-rt-sibling-unseen
host_job mutant_row "ring: departed RT writer forgotten" ring-forgets-departed-writer
host_job host_canary_row "rt: ring net entries refused canary" syscall-tests rt-socket-open-canary rt_net_entries_open
host_job host_canary_row "sock: move to full receiver canary" syscall-tests socket-move-quota-lands-canary \
    full_receiver_refuses_the_move
# io_ring: a real-time owner's block entries are refused and recorded (ipc.sh holds the dispatch row), and it gets no SQ poller.
host_job host_canary_row "io_ring: rt block entry allowed canary" syscall-tests ioring-block-rt-allowed-canary \
    rt_block_entries_refused
host_job opt_canary_row "io_ring: rt sqpoll banded canary" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y sqpoll-rt-owner-banded-canary \
    sqpoll_never_in_the_band
host_job opt_canary_row "io_ring: poller spins canary" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y sqpoll-spins-behind-held-canary \
    poller_sleeps_behind_held_entry
host_job opt_canary_row "io_ring: linked timer late canary" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y sqpoll-linked-timer-late-canary \
    poller_wakes_for_linked_timer
host_job opt_canary_row "io_ring: due timer spins canary" syscall-tests CONFIG_IORING_SQPOLL=y+CONFIG_IORING_REGBUFS=y sqpoll-due-timer-spins-canary \
    due_timer_never_spins_poller
host_job host_canary_row "io_ring: poller unfollowed canary" syscall-tests sqpoll-owner-unfollowed-canary \
    poller_follows_its_owner
host_job host_canary_row "io_ring: own deadline orders canary" syscall-tests ioring-own-deadline-always-canary \
    block_due_is_the_warrants
host_job host_canary_row "cap: refused socket move consumes canary" cap-tests socket-refusal-consumes-canary \
    refused_socket_move_keeps_it
# SYS_CAP_REVOKE keeps the caller's capability when its slot would park.
host_job host_group_row "cap: slot reuse" cap-tests cap_store_tests::generation::
host_job host_canary_row "cap: revoke parks canary" cap-tests revoke-parks-loses-cap-canary \
    a_revoke_of_children_keeps_the_callers_capability_when_its_slot_would_park
# A capability's QUOTA is charged for real: one compare-and-swap, a stop never
# refused, a query not charged (cap-tests quota.rs; syscall-tests motor_guards.rs).
host_job host_canary_row "cap: quota take not atomic canary" cap-tests quota-racy-canary \
    a_use_that_loses_the_last_count_to_another_is_refused
host_job host_canary_row "cap: quota refuses a stop canary" cap-tests quota-stop-refused-canary \
    a_safe_effect_is_never_refused_by_a_spent_quota
host_job host_canary_row "cap: quota copy keeps the count canary" cap-tests quota-copy-no-debit-canary \
    a_copy_takes_the_sources_quota_and_n_copies_do_not_multiply_it
# A lock-free resolve or charge that races the free of its slot is refused, and a
# call's quota is taken under the table's lock (cap-tests b3.rs).
host_job host_canary_row "cap: caveat read no re-check canary" cap-tests caveat-read-no-recheck-canary \
    a_racing_free_is_refused
host_job host_canary_row "cap: charge race no re-check canary" cap-tests caveat-read-no-recheck-canary \
    a_racing_charge_spares_others
host_job host_canary_row "cap: call charge lock-free canary" cap-tests quota-charge-lockfree-canary \
    a_charge_takes_the_lock
# A caveat block is not filled again while a use takes from it with no lock, and a
# MOVE takes the source's count instead of copying it.
host_job host_canary_row "cap: busy caveat block canary" cap-tests caveat-block-reused-canary \
    busy_block_is_not_refilled
host_job host_canary_row "cap: moved quota copied canary" cap-tests quota-move-copies-canary \
    moved_quota_leaves_none_behind
host_job host_canary_row "cap: escape class open canary" cap-tests escape-class-open-canary \
    maskless_cap_misses_kind_class
host_job host_canary_row "cap: io resolve lock-free canary" cap-tests io-resolve-quota-lockfree-canary \
    io_gated_slot_locks
# A revoke of shared memory is not reported done while another hart still unmaps a share (cap-tests shm_revoke.rs).
host_job host_canary_row "cap: mapped revoke deferred canary" cap-tests sweep-mapped-deferred-canary \
    unconfirmed_while_unmap_runs
} # gate rows

# gate-slot: domain_host_row 1270
gate_rows_cap_quota_hosted_lookups_eager_canary() {
host_job host_canary_row "cap: quota hosted lookups eager canary" cap-tests quota-hosted-eager-canary \
    a_call_through_a_capability_with_no_gate_asks_nothing
host_job host_canary_row "cap: quota window no refill canary" cap-tests quota-window-no-refill-canary \
    a_window_refills_when_its_index_changes_and_a_count_never_does
host_job host_canary_row "cap: quota window index unmasked canary" cap-tests quota-window-index-unmasked-canary \
    a_window_index_past_its_25_bits_still_counts_and_a_count_cannot_be_a_window
host_job host_canary_row "cap: device generation wraps to zero canary" cap-tests devgen-wrap-zero-canary \
    a_bump_moves_one_device_and_the_generation_skips_zero
host_job host_canary_row "cap: quota fork copy canary" cap-tests quota-fork-copies-canary \
    a_fork_does_not_copy_a_quota
host_job host_canary_row "cap: quota charges a query canary" cap-tests quota-idempotent-charged-canary \
    an_idempotent_op_is_not_charged
host_job host_canary_row "cap: quota hosted query charged canary" syscall-tests quota-idempotent-charged-canary \
    a_hosted_call_takes_one_use_and_a_query_takes_none
host_job host_canary_row "cap: quota motor pid free canary" syscall-tests quota-motor-all-per-effect-canary \
    a_motor_pid_op_takes_a_use_and_the_effect_ops_do_not
host_job host_canary_row "cap: quota wheel stop refused canary" syscall-tests quota-stop-refused-canary \
    a_wheels_quota_counts_reversible_effects_and_never_refuses_a_stop
# A wheel initialised again stales the capabilities of the old one (devgen).
host_job host_canary_row "cap: device generation refuses a stop canary" syscall-tests device-gen-stop-refused-canary \
    a_stale_wheel_capability_still_stops_the_wheel_and_does_nothing_else
} # gate rows

# gate-slot: noext_host_row 50
gate_rows_cap_device_generation_partner_unchecked_canary() {
host_job host_canary_row "cap: device generation partner unchecked canary" syscall-tests device-gen-partner-unchecked-canary \
    a_stale_partner_wheel_capability_may_only_stop
host_job host_canary_row "cap: device generation unchecked canary" syscall-tests device-gen-unchecked-canary \
    a_wheel_initialised_again_makes_its_old_capabilities_stale
host_job host_canary_row "devhost: denial sink ignored canary" syscall-tests denial-sink-ignored-canary \
    the_sink_records_nothing_until_installed_then_hands_every_refusal_on
} # gate rows

# gate-slot: noext_host_row 70
gate_rows_memobj_delete_revokes_canary_syscall() {
host_job host_canary_row "memobj: delete revokes canary (syscall)" syscall-tests delete-revokes-canary \
    a_share_survives_the_sharers_close_and_dies_with_an_explicit_revoke
} # gate rows

# gate-slot: noext_host_row 90
gate_rows_mmap_native_mapping_stops_at_the_break_canary() {
host_job host_canary_row "mmap: native mapping stops at the break canary" syscall-tests mmap-break-only-canary \
    a_break_range_that_is_occupied_goes_in_the_mmap_area
} # gate rows

# gate-slot: noext_host_row 110
gate_rows_budget_charge_sites_have_their_discharge_syscall() {
host_job host_group_row "budget: charge sites have their discharge (syscall)" syscall-tests budget_sites::
} # gate rows

# gate-slot: noext_host_row 150
gate_rows_budget_munmap_keeps_the_charge_canary() {
host_job host_canary_row "budget: munmap keeps the charge canary" syscall-tests budget-munmap-keeps-charge-canary \
    every_charge_site_the_host_can_drive_has_its_discharge
} # gate rows

# gate-slot: noext_host_row 270
gate_rows_kmem_a_bounce_buffer_is_billed_syscall() {
host_job host_feature_row "kmem: a bounce buffer is billed (syscall)" syscall-tests "" a_bounce_buffer_is_billed_to_the_callers_kmem_ledger_while_it_lives
} # gate rows

# gate-slot: noext_host_row 290
gate_rows_kmem_a_bounce_buffer_unbilled_canary() {
host_job host_canary_row "kmem: a bounce buffer unbilled canary" syscall-tests block-bounce-unbilled-canary \
    a_bounce_buffer_is_billed_to_the_callers_kmem_ledger_while_it_lives
host_job host_canary_row "kmem: a submit's bounce charged plain canary" syscall-tests block-bounce-plain-on-rt-canary \
    a_bounce_buffer_is_billed_to_the_callers_kmem_ledger_while_it_lives
} # gate rows

# gate-slot: noext_host_row 310
gate_rows_memobj_protect_past_the_map_canary_syscall() {
# The same holes through the frozen syscalls (syscall-tests): mprotect in the shm
# window past the map's rights; a MOVE through the capability transfer.
host_job host_canary_row "memobj: protect past the map canary (syscall)" syscall-tests memobj-protect-max-canary \
    the_protect_form_of_574_stays_within_what_the_map_was_allowed
host_job host_canary_row "memobj: MOVE keeps the mapping canary (syscall)" syscall-tests memobj-move-keeps-map-canary \
    a_moved_capability_takes_the_senders_mapping_with_it
host_job host_canary_row "memobj: READ share maps writable canary (syscall)" syscall-tests memobj-share-no-narrow-canary \
    a_typed_map_asks_write_only_for_a_writable_region
# memobj-map-unrecorded-canary: a map or unmap in flight does not count, so a clone
# shares and a break moves frames under its leaves (typed_ipc.rs).
host_job host_canary_row "memobj: clone inside a write map canary" syscall-tests memobj-map-unrecorded-canary \
    a_clone_inside_a_write_map_does_not_share_the_frames
host_job host_canary_row "memobj: break inside a map canary" syscall-tests memobj-map-unrecorded-canary \
    a_cow_break_inside_a_map_does_not_move_the_frames_under_it
host_job host_canary_row "memobj: clone inside an unmap canary" syscall-tests memobj-map-unrecorded-canary \
    a_clone_inside_an_unmap_does_not_share_the_frames
host_job host_canary_row "memobj: move inside a map canary" syscall-tests memobj-map-unrecorded-canary \
    a_move_inside_a_map_leaves_no_leaf_and_frees_no_frame_under_it
# memobj-inherit-unmarked-canary: a fork child's copied leaves count as read-only
# until its booking, so a clone shares the frame under a writable leaf.
host_job host_canary_row "memobj: clone inside a fork inherit canary" syscall-tests memobj-inherit-unmarked-canary \
    a_fork_childs_inherited_record_and_leaves_agree_with_the_parent_at_the_booking
} # gate rows

# gate-slot: noext_host_row 370
gate_rows_ring_3_map_unconfirmed_unpinned_canary() {
host_job host_canary_row "ring-3: map unconfirmed unpinned canary" syscall-tests dma-map-unpin-canary \
    a_map_the_unit_did_not_confirm_keeps_its_frames_and_parks_the_device
host_job host_canary_row "ring-3: dma refusal silent canary" syscall-tests dma-refusal-silent-canary \
    every_refused_ring3_map_is_recorded
} # gate rows

# gate-slot: noext_host_row 460
gate_rows_ring_3_io_port_open_call_site_canary() {
host_job host_canary_row "ring-3: io port open call site canary" syscall-tests ioport-open-unrecorded-canary \
    the_open_of_ports_a_kernel_driver_took_since_the_grant_is_refused_and_recorded
} # gate rows

# gate-slot: seccomp_tests_az_modules 10
gate_rows_seccomp_tests_az_modules() {
host_job host_features_row "seccomp-tests (az-modules)" seccomp-tests az-modules
# A native build's profiles name no foreign call: the suite's default feature is the personality's.
host_job opt_host_row "seccomp: native profiles" seccomp-tests CONFIG_PERSONALITY_LINUX=n+CONFIG_PERSONALITY_FOREIGN=n \
    native_profiles_exclude_foreign_calls --no-default-features
host_job opt_host_row "seccomp: native profiles, no Linux image" seccomp-tests CONFIG_PERSONALITY_LINUX=n+CONFIG_PERSONALITY_FOREIGN=n \
    native_table_names_no_linux --no-default-features
host_job host_canary_row "seccomp: native foreign call canary" seccomp-tests native-profile-foreign-canary \
    native_profiles_exclude_foreign_calls --no-default-features
host_job host_canary_row "az: window moved canary (syscall)" syscall-tests az-window-moved-canary \
    az_window_is_format_const
} # gate rows

# gate-slot: formal_kani_harnesses 10
gate_rows_formal_kani_harnesses() {
# Kani: the bounded proofs in crates/core/caps/src/cap.rs and crates/core/caps/src/objref.rs
# through tests/host/cap-tests, which pulls cap.rs in by
# `#[path]` (objref.rs is its submodule). Run from a directory OUTSIDE the
# tree: inside it, the root .cargo/config.toml's `build-std` makes Kani's own
# pinned toolchain build std from source, and that toolchain has no rust-src.
# The row passes only if Kani reports every harness the two files declare as
# verified. Not installed: a SKIP line, counted neither way.
if ci_row_begin "formal: Kani harnesses"; then
printf "  %-26s" "formal: Kani harnesses..."
if ! "$CARGO" kani --version >/dev/null 2>&1; then
    skip_row; echo "SKIP (cargo kani not installed: nothing was verified)"
else
    kani_want="$(cat "${REPO_ROOT}/crates/core/caps/src/cap.rs" "${REPO_ROOT}/crates/core/caps/src/objref.rs" \
        | grep -c '#\[kani::proof\]')"
    kani_cwd="$(mktemp -d)"
    kani_out="$(cd "$kani_cwd" && "$CARGO" kani \
        --manifest-path "${REPO_ROOT}/tests/host/cap-tests/Cargo.toml" \
        --target-dir "$AZOS_OUT/target/kani" 2>&1)"
    rmdir "$kani_cwd" 2>/dev/null
    if [ -n "$kani_want" ] && [ "$kani_want" -gt 0 ] \
       && printf '%s\n' "$kani_out" | qgrep -qF "Complete - ${kani_want} successfully verified harnesses, 0 failures, ${kani_want} total."; then
        ok
    else
        bad; echo "      expected ${kani_want:-?} verified harnesses; Kani said:"
        printf '%s\n' "$kani_out" | grep -E "^Checking harness|VERIFICATION|^Complete|^error|FAILURE" \
            | sed -n 1,20p | sed 's/^/        /'
    fi
fi
fi; ci_row_end
} # gate rows

# gate-slot: host_cfg_row 330
gate_rows_handles_wide_word_canaries() {
host_job opt_host_row "irq: forged line is stale" syscall-tests CONFIG_CAP_HANDLE_MASK=y an_irq_bind_refuses_in_its_documented_order
host_job opt_host_row "ioport: no port space precedes lookup" syscall-tests CONFIG_CAP_HANDLE_MASK=y the_port_op_answers_enodev_without_a_port_space
host_job mutant_row "irq: forged line is invalid canary" irq-forged-invalid
host_job mutant_row "ioport: forged check before port space canary" ioport-absent-after-open
host_job host_canary_row "handles: a wide word in every handler canary" syscall-tests cap-open-truncates-canary stray_bit_in_every_handler
host_job host_canary_row "invoke: uptime in raw ticks canary" syscall-tests uptime-raw-ticks-canary uptime_counts_nanoseconds
host_job host_canary_row "syscall: unknown selector invalid canary" syscall-tests selector-unknown-invalid-canary reserved_bind_words_are_refused
host_job host_canary_row "schedctl: times in microseconds canary" syscall-tests schedctl-time-us-canary class_times_are_nanoseconds
host_job host_canary_row "munmap: rounds its start canary" syscall-tests munmap-rounds-start-canary unaligned_unmap_is_refused
host_job host_canary_row "futex: timeout 0 waits for ever canary" syscall-tests futex-zero-forever-canary zero_timeout_is_a_deadline
host_job host_canary_row "memobj: clone source cut to 32 bits canary" syscall-tests cap-open-truncates-canary \
    a_clone_through_533_shares_frames_until_it_is_mapped_for_write
host_job mutant_row "caps: caveat tag shares a slot canary" caveat-tag-narrow
host_job mutant_row "caps: a wide slot field passes canary" slot-fits-any
} # gate rows

# gate-slot: host_cfg_row 361
gate_rows_handles_identity_mask_canary() {
host_job mutant_row "handles: identity mask canary" cap-mask-identity
host_job mutant_row "caps: possession skips the gate canary" hosted-possession-skips-gate
host_job mutant_row "motor: partner of any method canary" motor-partner-any-method
host_job mutant_row "io_ring: block mask ignored canary" ring-block-mask-ignored
host_job mutant_row "caps: lookup answers an expired right canary" named-lookup-expired-answers
host_job mutant_row "io_ring: entry handle cut canary" ring-entry-low-half
host_job mutant_row "io_ring: accepted handle cut canary" ring-accept-low-half
host_job mutant_row "io_ring: wide handle resolved canary" ring-wide-handle-cut
host_job mutant_row "io_ring: accepted handle lost canary" ring-pop-handle-lost
host_job mutant_row "caps: kept rights are a union canary" held-rights-are-a-union
host_job mutant_row "caps: usable lookup takes an expired one canary" usable-lookup-takes-expired
host_job mutant_row "endpoint derive: missing Domain identity canary" endpoint-derive-no-identity
host_job mutant_row "endpoint derive: reply fault leaks canary" endpoint-derive-reply-leak
host_job host_group_row "swap: capability ops" syscall-tests swap_ctl_tests::
host_job host_canary_row "swap: read-only handle swaps canary" syscall-tests swap-write-not-needed-canary read_only_is_refused
host_job host_canary_row "swap: busy answers refused canary" syscall-tests swap-busy-as-refused-canary busy_answers_busy
host_job host_canary_row "swap: any row answers a handle canary" syscall-tests swap-any-row-canary cap_keeps_to_its_row
host_job host_canary_row "swap: minted handle lendable canary" syscall-tests swap-grant-lendable-canary grant_cannot_be_lent
host_job mutant_row "caps: spare extension bit minted canary" ext-spare-bit-minted
host_job mutant_row "topology: invalid folder counted as root canary" folder-build-swallows-invalid
host_job mutant_row "topology: last row folders unchecked canary" folder-build-skips-last
host_job mutant_row "topology: full tree table starts row canary" tree-shortage-runs
host_job mutant_row "topology: full tree table unrecorded canary" tree-shortage-unrecorded
host_job mutant_row "launch grant: full table unsaid canary" launch-table-full-unsaid
host_job mutant_row "launch grant: held row freed canary" launch-held-row-freed
host_job mutant_row "launch grant: row never given back canary" launch-row-kept
host_job mutant_row "launch grant: number of two packages canary" launch-number-reused
host_job mutant_row "launch grant: row freed while minting canary" launch-minting-ignored
host_job mutant_row "launch grant: row freed under a late grant canary" launch-late-grant-ignored
host_job mutant_row "expired record: derive keeps the user word canary" late-derive-user-word
host_job mutant_row "records: fallback written by number canary" fallback-written-by-number
host_job mutant_row "mmio: write window with a read right canary" mmio-map-any-access
} # gate rows

# gate-slot: host_cfg_row 463
gate_rows_return_work_word_one_load() {
# One word read on the syscall return: the counts of what tasks have pending. Each task takes only its own.
host_job host_group_row "syscall: return work word" trap-tests work_word_tests::
host_job mutant_row "syscall: thaw leaves the return slow canary" work-word-sticky
host_job mutant_row "syscall: one exec taken for all canary" work-word-taken-for-all
host_job mutant_row "signal: counted after it can be taken canary" signal-counted-late
host_job host_canary_row "syscall: return skips the exec hand-off canary" trap-tests syscall-work-skip-exec-canary an_exec_returns_the_new_address_space
host_job host_canary_row "syscall: return skips the freeze point canary" trap-tests syscall-work-skip-freeze-canary freeze_point_ends_the_return
# The entry's refusals in the order they are asked, and the return-time work a refused call still takes.
host_job host_group_row "syscall: refusal order" trap-tests refusal_order_tests::
} # gate rows

# gate-slot: host_cfg_row 362
gate_rows_file_move_canaries() {
# A Cap<File> moves with its descriptor's owner label: reserved before any table lock, given back when the move does not land,
# only to a receiver with room that is not exiting, only from the owner, never copied, only to a server that took files, and in a reply
# only inside the count its caller declared.
host_job host_canary_row "file: move no restamp canary" syscall-tests file-move-no-restamp-canary moved_file_outlives_its_sender
host_job host_canary_row "file: move to exiting receiver canary" syscall-tests file-move-claim-no-liveness-canary exiting_receiver_refuses_the_file
host_job host_canary_row "file: move exit recheck canary" syscall-tests file-move-claim-no-undo-canary exiting_receiver_returns_file
host_job host_canary_row "file: failed move keeps label canary" syscall-tests file-move-claim-no-undo-canary failed_move_returns_label
host_job mutant_row "file: back to a sender that ended canary" file-back-to-the-ended
host_job mutant_row "file: back within the quota canary" file-back-within-quota
host_job mutant_row "file: undelivered object stays open canary" lost-object-stays-open
host_job mutant_row "file: lost file stays open canary" lost-file-stays-open
host_job mutant_row "sock: lost socket stays open canary" lost-socket-stays-open
host_job host_canary_row "file: label claimed under locks canary" cap-tests file-move-no-reserve-canary file_label_reserved_first
host_job host_canary_row "file: refused move label canary" cap-tests file-move-no-release-canary refused_move_returns_the_label
host_job host_canary_row "file: unsolicited push canary" cap-tests file-push-unsolicited-canary file_push_requires_server_consent
host_job host_canary_row "file: server word widened canary" cap-tests files-right-widened-canary files_word_is_the_servers
host_job host_canary_row "file: reply count canary" cap-tests reply-count-unchecked-canary reply_file_fits_declared_count
# Mutants: kept frames give back their sealed range, the server group answers by status, exec carries the thread's filter.
host_job mutant_row "syscall: kept frames forget their sealed range canary" image-keep-forgets-relro
host_job opt_host_row "syscall: seals on cached starts" syscall-tests CONFIG_EXEC_IMAGE_CACHE_KB=512 kept_frames_keep_their_seal
host_job mutant_row "syscall: kept start drops RELRO ranges canary" kept-start-relro-dropped
host_job mutant_row "syscall: a streamed image runs unchecked canary" exec-stream-digest-unchecked
host_job mutant_row "syscall: kept start skips the seal canary" kept-start-seal-skipped
host_job mutant_row "syscall: serve group answer serve-status-members-swapped canary" serve-status-members-swapped
host_job mutant_row "syscall: serve group answer serve-count-dropped canary" serve-count-dropped
host_job mutant_row "endpoint: creator derives no serve class canary" serve-creator-cannot-derive
host_job mutant_row "syscall: serve group answer serve-domain-as-refused canary" serve-domain-as-refused
host_job mutant_row "syscall: serve group answer serve-leave-calls-join canary" serve-leave-calls-join
host_job mutant_row "seccomp: exec by a thread, filter-store-bits-merged canary" filter-store-bits-merged
host_job mutant_row "seccomp: exec by a thread, filter-store-ifaces-merged canary" filter-store-ifaces-merged
host_job mutant_row "seccomp: exec by a thread, filter-store-ops-merged canary" filter-store-ops-merged
host_job mutant_row "seccomp: exec by a thread, exec-filter-not-carried canary" exec-filter-not-carried
host_job mutant_row "seccomp: exec by a thread, exec-filter-from-leader canary" exec-filter-from-leader
host_job opt_host_row "ipc: phase W notifies the borrower" syscall-tests CONFIG_USERSPACE_IPCTEST=y+CONFIG_IPC_PORT_NOTICES=y+CONFIG_MM_WRITE_REVOKE_NOTICE_MS=20 phase_w_notifies_borrower --features=ipc-endpoint-canary
} # gate rows

# gate-slot: anon_run_host_row 20
gate_rows_compaction_run_canary() {
host_job anon_run_host_canary_row "anon runs: compaction split unshot canary" compact-split-unshot-canary compaction_splits_a_run
} # gate rows

# gate-slot: host_value_row 20
gate_rows_driver_restart_recovery_window() {
host_job host_value_row "driver registry: recovery window" syscall-tests DRIVER_RESTART_PER_BOOT=n
} # gate rows

# gate-slot: host_cfg_row 830
gate_rows_nicq_authority_mutants_caps_syscall() {
# A ring-3 NIC queue lives and dies with the capability it was attached with (syscall-tests nicq_tests, net-tests nic_queue_tests).
host_job mutant_row "nicq: revoked queue stops receiving canary" nicq-revoke-ignored
host_job mutant_row "nicq: idle revoked queue goes back canary" nicq-reap-skipped
host_job mutant_row "nicq: revoke stops a running kick canary" nicq-kick-past-revoke
host_job mutant_row "nicq: sibling thread refused canary" nicq-thread-owner
host_job mutant_row "nicq: another process's attachment canary" nicq-table-ignored
host_job mutant_row "nicq: expired holder sends canary" nicq-expiry-unseen-tx
host_job mutant_row "nicq: expired holder receives canary" nicq-expiry-unseen-rx
} # gate rows

# gate-slot: host_cfg_row 850
gate_rows_nicq_need_wakeup_mutants_caps_syscall() {
# The network poller drains a loaded ring-3 transmit ring, and the ring says when it does not (nic_queue::ATTACH_NEED_WAKEUP).
host_job mutant_row "nicq: loaded ring not handed over canary" nicq-load-not-handed
host_job mutant_row "nicq: poller sleeps silently canary" nicq-poller-sleeps-silent
host_job mutant_row "nicq: contained ring sends canary" nicq-contained-sends
host_job mutant_row "nicq: counted holder polled canary" nicq-quota-polled
host_job mutant_row "nicq: refused ring spins canary" nicq-refused-ring-spins
host_job mutant_row "nicq: late frame forgotten canary" nicq-late-frame-forgotten
host_job mutant_row "nicq: forged head canary" nicq-forged-head
} # gate rows
