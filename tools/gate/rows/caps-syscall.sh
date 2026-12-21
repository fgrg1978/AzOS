# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 100
gate_rows_dma_ring_3_unconfined_device_canary() {
host_job host_canary_row "dma: ring-3 unconfined device canary" syscall-tests dma-ring3-unconfined-canary an_unconfined_device_is_refused_without_the_acceptance
host_job host_canary_row "sensor: vdso bind canary" syscall-tests virtio-snd,personality-linux,board-io,vdso-bind-canary \
    a_vdso_bind_of_a_robot_sensor_follows_the_robot_domain --no-default-features
} # gate rows

# gate-slot: host_cfg_row 190
gate_rows_motor_drivetrain_half_canary() {
host_job host_canary_row "motor: drivetrain half canary" syscall-tests drivetrain-half-canary a_stop_half_is_applied_when_its_partner_is_refused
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
} # gate rows

# gate-slot: host_cfg_row 500
gate_rows_seccomp_scanner_shapes_narrow_canary() {
# The seccomp derivation sees every shape of a typed call and of a held Cap (turbofish, azos_abi paths, prelude).
host_job host_canary_row "seccomp: scanner shapes narrow canary" seccomp-tests scan-shapes-narrow-canary every_shape_of_a_held_cap_and_a_typed_call_is_seen
} # gate rows

# gate-slot: host_cfg_row 550
gate_rows_port_stop_source_open_canary() {
host_job host_canary_row "port: stop source open canary" syscall-tests stop-source-open-canary a_typed_bind_refuses_in_its_documented_order
# A handle word past 32 bits names no handle (the port wait, a bind's source).
host_job host_canary_row "handles: a word past 32 bits canary" syscall-tests handle-word-truncates-canary a_handle_word_past_32_bits_names_no_handle
# DOMAIN_WAIT answers TimedOut for a child that has not ended.
host_job host_canary_row "domain wait: timeout as -1 canary" syscall-tests domain-wait-timeout-refused-canary domain_wait_answers_timed_out_for_a_child_that_has_not_ended
} # gate rows

# gate-slot: host_cfg_row 620
gate_rows_mm_teardown_skips_unowned_frames_canary() {
host_job host_canary_row "mm: teardown skips unowned frames canary" syscall-tests teardown-owns-any-canary teardown_skips_unowned_frames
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
} # gate rows

# gate-slot: pid_max_dt_row 320
gate_rows_gpio_unbound_falls_to_board_canary() {
host_job host_canary_row "gpio: unbound falls to board canary" syscall-tests gpio-unbound-falls-to-board-canary a_controller_not_bound_is_no_resource_and_a_pin_past_its_last_is_bad_argument
host_job host_canary_row "gpio: safety line canary" syscall-tests gpio-safety-guard-canary the_kill_switch_line_is_refused_to_a_holder_of_its_endpoint
# The same line through the io_ring: the SQ poller's `OP_CALL Gpio::set_dir`.
host_job host_canary_row "gpio: safety line canary (ring)" syscall-tests gpio-safety-guard-canary a_poller_set_dir_on_the_kill_switch_line_is_refused_and_recorded_for_the_owner
} # gate rows

# gate-slot: pid_max_dt_row 390
gate_rows_envelope_refused_accept_errno_canary() {
host_job host_canary_row "envelope: refused accept errno canary" syscall-tests accept-refusal-canary a_refused_accept_is_eacces_not_eagain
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
} # gate rows

# gate-slot: opt_s_canary_row 330
gate_rows_perm_vdso_mprotect_canary_host() {
host_job host_canary_row "perm: vdso mprotect canary (host)" syscall-tests vdso-write-canary \
    mprotect_never_makes_the_vdso_writable
} # gate rows

# gate-slot: opt_s_canary_row 360
gate_rows_lx_unlisted_module_canary_host() {
host_job host_canary_row "lx: unlisted module canary (host)" syscall-tests module-unlisted-canary \
    a_ko_outside_the_table_is_refused
# VERIFY also asks what the hardware present justifies (Kconfig
# LX_MODULE_MAP_PER_ID): the canary admits a listed module whatever the admitted
# devices want, so the refusal of a leaf no device wants must fail alone.
host_job host_canary_row "lx: unjustified module canary (host)" syscall-tests module-unjustified-canary \
    a_module_no_admitted_device_justifies_is_refused
# One server per device (Kconfig LX_SERVER_PER_DEVICE): a task that verified a leaf
# may not verify another; the canary keeps no pin.
host_job host_canary_row "lx: one leaf per server canary (host)" syscall-tests module-pin-canary \
    a_server_serves_one_device_and_the_pin_goes_with_the_task
# The module list a class server is handed is refused whole when it does not fit
# (Kconfig LX_MODULES_PER_SERVER), never cut so that the leaf is dropped and its
# base kept: the canary cuts it where it is full.
host_job host_canary_row "lx: module list cut canary (host)" syscall-tests module-list-cut-canary \
    a_module_list_that_does_not_fit_is_refused_whole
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
# The reserved debug op class is refused with `Unsupported`; the canary serves it.
host_job host_canary_row "invoke: debug class live canary" syscall-tests debug-class-live-canary debug_ops_are_refused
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
# The verified-image cache and a removable volume (EXEC_REMOVABLE_REHASH): its
# stamp is trusted although the option says it is not, and a retired volume
# keeps its digests (tests/host/syscall-tests `image_cache_tests`).
host_job host_canary_row "exec: removable stamp trusted canary" syscall-tests digest-removable-trusted-canary \
    a_silent_card_swap_on_a_removable_volume_is_hashed
host_job host_canary_row "exec: retired volume digests kept canary" syscall-tests image-forget-noop-canary \
    a_retired_volume_forgets_its_digests_and_leaves_the_boot_volumes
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
} # gate rows

# gate-slot: usb_limits_row 140
gate_rows_driver_swap_verb_on() {
host_job host_feature_row "driver swap: verb (on)" syscall-tests driver-swap \
    a_swap_replaces_the_task_and_spends_no_restart
host_job host_feature_row "driver swap: spawned only (on)" syscall-tests driver-swap \
    only_a_spawned_image_can_be_swapped
host_job host_feature_row "driver swap: abort (on)" syscall-tests driver-swap \
    an_aborted_swap_keeps_the_old_task_and_a_death_ends_the_swap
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
host_job host_canary_row "cap: file lease not swept canary" cap-tests file-lease-not-swept-canary \
    revoke_runs_the_lease_hook
host_job host_canary_row "cap: file lease parent lost canary" cap-tests file-lease-parent-lost-canary \
    ancestor_revoke_ends_copy_lease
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
# The lease table in use up to its last group: a map is refused and leaves nothing behind.
host_job host_canary_row "file lease: full table steals a group canary" syscall-tests file-lease-full-steals-canary \
    full_table_refuses_map_cleanly
# A revoked group that only private mappings hold stays until the last of them goes.
host_job host_canary_row "file lease: scrub frees a private-only group canary" syscall-tests file-lease-scrub-ignores-privates-canary \
    dead_private_group_survives_enter
# revoke-pending-drops-handle-canary: an unconfirmed revoke answers Busy and nobody learns the replacement handle.
host_job host_canary_row "cap: pending revoke drops the handle canary" syscall-tests revoke-pending-drops-handle-canary \
    pending_revoke_sets_the_bit
} # gate rows

# gate-slot: usb_limits_row 230
gate_rows_invoke_mobility_class_canary() {
host_job host_canary_row "invoke: mobility class canary" syscall-tests mobility-class-served-canary a_mobility_class_other_than_pinned_is_refused_everywhere
host_job host_canary_row "invoke: creation words canary" syscall-tests creation-words-ignored-canary port_and_endpoint_creation_refuse_reserved_words
} # gate rows

# gate-slot: usb_limits_row 250
gate_rows_ipc_descriptor_tail_canary() {
host_job host_canary_row "ipc: descriptor tail canary" syscall-tests msg-tail-ignored-canary a_descriptor_tail_is_refused_until_it_has_a_meaning
} # gate rows

# gate-slot: usb_limits_row 270
gate_rows_io_ring_reserved_tail_canary() {
host_job host_canary_row "io_ring: reserved tail canary" syscall-tests ring-tail-ignored-canary a_ring_page_with_its_reserved_tail_set_is_refused_whole
} # gate rows

# gate-slot: usb_limits_row 300
gate_rows_cap_confirm_caveat_unevaluated_canary() {
# confirm-evaluated-canary: the resolve passes a CONFIRM caveat nothing evaluates.
host_job host_canary_row "cap: confirm caveat unevaluated canary" cap-tests confirm-evaluated-canary a_reserved_kind_is_carried_but_never_discharged
# fork-revoke-canary: a fork copy made across a revoke of its ancestor is kept
# live (the personality's grant_like does not look at the parent again).
host_job host_canary_row "cap: fork copy across a revoke canary" cap-tests fork-revoke-canary \
    a_fork_copy_made_across_a_revoke_is_not_kept
} # gate rows

# gate-slot: usb_limits_row 370
gate_rows_fs_fat_pkg_not_reserved() {
# The installer's subtree (/fat/PKG) is changed only by a tree rooted there
# (FS_PKG_DIR_RESERVED): the suite's own cell has it on; off, a wide tree covers it.
host_job opt_host_row "fs: /fat/PKG not reserved" syscall-tests CONFIG_FS_PKG_DIR_RESERVED=n only_a_tree_rooted_at_the_installers_subtree_changes_it
host_job host_canary_row "fs: /fat/PKG reserved canary" syscall-tests reserved-subtree-canary \
    only_a_tree_rooted_at_the_installers_subtree_changes_it
} # gate rows

# gate-slot: lazy_host_row 140
gate_rows_keys_ssh_session_grant_canary() {
# login-session-canary: the grant to start a command as an SSH user is armed with no key
# session open for that user.
host_job host_canary_row "keys: ssh session grant canary" syscall-tests login-session-canary \
    a_key_login_arms_a_grant_for_its_own_user_once_per_command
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
# (pager::ForkHold): no store, no restore meanwhile. fork-hold-canary: the hold
# ends with the walk, the reclaimer stores a page the child then has a marker
# for and no pool entry, and a sibling's restore leaves the child a zero page.
host_job host_canary_row "anon: fork hold, no store canary" syscall-tests fork-hold-canary \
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
host_job host_canary_row "linux module: refusal decision canary" syscall-tests module-refusal-silent-canary \
    a_refused_module_is_a_decision_record
} # gate rows

# gate-slot: domain_host_row 780
gate_rows_mm_receipt_page_owner_canary() {
# The receipt lands in the refused task's own vDSO page and no other task's
# (vdso-receipt-any-owner-canary: the write ignores the page's owner).
host_job host_canary_row "mm: receipt page owner canary" syscall-tests vdso-receipt-any-owner-canary \
    page_holds_its_owners_receipt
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
gate_rows_anon_slot_chunk_within_the_limit_canary() {
# The slot chunks of an anonymous object (anon_obj.rs) are charged within the
# Domain's limit and freed by a munmap that leaves none of their pages mapped.
# slot-chunk-promised-canary: charged past the limit; slot-chunk-kept-canary:
# kept until the object ends.
host_job host_canary_row "anon: slot chunk within the limit canary" syscall-tests slot-chunk-promised-canary \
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
# cow-break-during-fork-canary: it breaks at once. A frame whose parent leaf is
# missing refuses the clone; fork-leafless-frame-canary: it is shared.
host_job host_canary_row "fork: refused clone file counts canary" syscall-tests fork-file-count-late-canary \
    a_refused_fork_leaves_the_parents_file_counts
host_job host_canary_row "fork: COW break waits for the fork canary" syscall-tests cow-break-during-fork-canary \
    a_copy_on_write_break_waits_for_the_fork_to_end
host_job host_canary_row "fork: leafless frame refused canary" syscall-tests fork-leafless-frame-canary \
    missing_parent_leaf_refuses_fork
# A parent that grew past its base still forks (handlers::fork_regions_to_child
# charges the clone's tables and chunks inside the reservation's request);
# fork-chunks-within-base-canary: they must fit the base. A clone refused on an
# invariant is reported; clone-invariant-silent-canary: it is not.
host_job host_canary_row "fork: grown parent forks canary" syscall-tests fork-chunks-within-base-canary \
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
host_job host_canary_row "shm: exec flip atomic canary" syscall-tests exec-flip-unlocked-canary \
    the_flip_to_executable_holds_the_spaces_records_until_it_is_done
host_job host_canary_row "lx: freeze-before-execute canary (host)" syscall-tests exec-freeze-executable-canary \
    module_text_is_not_executable_between_the_freeze_and_the_commit
host_job host_canary_row "module: placement over a record canary" syscall-tests module-fixed-record-canary \
    a_placement_over_a_record_without_leaves_is_eexist
host_job host_canary_row "shm: partial map leaves nothing canary" syscall-tests shm-partial-map-kept-canary \
    a_map_that_fails_part_way_leaves_nothing_behind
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
    copy_to_user_keeps_its_frame_until_the_copy_ends
# The user walk refuses a user device window (syscall-tests uaccess_mmio.rs).
# uaccess-mmio-canary: the walk checks the leaf's USER and R/W bits only.
host_job host_canary_row "uaccess: device window buffer canary" syscall-tests uaccess-mmio-canary \
    a_device_window_outside_ram_is_refused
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
host_job host_canary_row "rt: socket ops refused canary" syscall-tests rt-socket-open-canary rt_socket_ops_are_open
host_job host_canary_row "rt: socket wait unrecorded canary" syscall-tests rt-socket-wait-unrecorded-canary guaranteed_socket_wait_recorded_once
host_job host_canary_row "rt: ring net entries refused canary" syscall-tests rt-socket-open-canary rt_net_entries_open
host_job host_canary_row "sock: move to full receiver canary" syscall-tests socket-move-quota-lands-canary \
    full_receiver_refuses_the_move
# io_ring: a real-time owner's block entries are refused and recorded (ipc.sh holds the dispatch row), and it gets no SQ poller.
host_job host_canary_row "io_ring: rt block entry allowed canary" syscall-tests ioring-block-rt-allowed-canary \
    rt_block_entries_refused
host_job host_canary_row "io_ring: rt sqpoll banded canary" syscall-tests sqpoll-rt-owner-banded-canary \
    sqpoll_never_in_the_band
host_job host_canary_row "cap: refused socket move consumes canary" cap-tests socket-refusal-consumes-canary \
    refused_socket_move_keeps_it
# SYS_CAP_REVOKE keeps the caller's capability when its slot would park.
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
