# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 250
gate_rows_ext4_a_name_past_name_max_canary() {
host_job host_canary_row "ext4: a name past NAME_MAX canary" ext4-tests dirent-bound-canary mangled_images_never_panic
host_job host_canary_row "ext4: inode checksum canary" ext4-tests csum-skip-canary a_flipped_inode_is_refused
host_job host_canary_row "ext4: a name that is not one component canary" ext4-tests dirent-name-canary a_name_that_is_not_one_component_is_refused
host_job host_canary_row "ext4: a short read as success canary" ext4-tests short-read-canary a_file_reads_whole_through_the_protocol
} # gate rows

# gate-slot: host_cfg_row 270
gate_rows_ext4_a_link_out_of_the_caller_s_directory_canary() {
host_job host_canary_row "ext4: a link out of the caller's directory canary" ext4-tests escape-canary link_escape_resolves_at_floor
host_job host_canary_row "ext4: stat, listing and statfs out of the caller's directory canary" ext4-tests escape-canary stat_statfs_resolve_at_floor
host_job host_canary_row "ext4: a link resolves at the floor in the library canary" ext4-tests escape-canary symlinks_resolve_at_the_floor --test=read
} # gate rows

# gate-slot: host_cfg_row 290
gate_rows_ext4_a_link_in_the_granted_directory_s_path_canary() {
host_job host_canary_row "ext4: a link in the granted directory's path canary" ext4-tests escape-canary a_link_in_the_granted_directorys_path_is_refused
} # gate rows

# gate-slot: host_cfg_row 580
gate_rows_ext4_an_open_s_badge_is_its_slot_canary() {
host_job host_canary_row "ext4: an open's badge is its slot canary" ext4-tests badge-slot-canary a_badge_from_an_earlier_server_reaches_nothing
host_job host_canary_row "ext4: a late block completion taken canary" ext4-tests stale-completion-canary a_late_completion_is_dropped
} # gate rows

# gate-slot: noext_host_row 520
gate_rows_ext4_one_allowance_per_directory_request_canary() {
host_job host_canary_row "ext4: one allowance per directory request canary" ext4-tests seen-budget-canary \
    one_directory_request_spends_one_step_allowance --test=protocol
host_job host_canary_row "ext4: a slow short symlink canary" ext4-tests symlink-blocks-canary \
    a_slow_symlink_under_sixty_bytes_is_not_read_as_a_fast_one --test=refuse
host_job host_canary_row "ext4: a hole in a directory is walked per block canary" ext4-tests hole-walk-canary \
    a_directory_that_claims_the_partition_but_maps_little_ends_in_a_few_steps
host_job host_canary_row "ext4: a listed entry is resolved by path canary" ext4-tests seen-resolve-canary \
    listing_a_directory_costs_steps_linear_in_its_entries
host_job host_canary_row "ext4: a block request answered late taken for the next canary" ext4-tests owed-lane-reused-canary \
    late_answer_is_not_next --test=gather
host_job host_canary_row "ext4: the last rings taken for a replay canary" ext4-tests ring-pool-greedy-canary \
    a_short_pool_is_left --test=gather
host_job host_canary_row "ext4: a revoked block replayed canary" ext4-tests jbd2-revoke-ignored-canary \
    revoked_copy_is_not_read --test=journal
host_job host_canary_row "ext4: a transaction without a commit replayed canary" ext4-tests jbd2-uncommitted-canary \
    log_cut_at_every_block --test=journal
host_job host_canary_row "ext4: a damaged journal copy replayed canary" ext4-tests jbd2-copy-csum-canary \
    a_damaged_copy_is_refused --test=journal
host_job host_canary_row "ext4: damage in the middle of the journal is its end canary" ext4-tests jbd2-damage-is-end-canary \
    damage_before_the_end_refuses --test=journal
host_job mutant_row "ext4: a name past its block canary" fuzz-ext4-dirent-past-block
} # gate rows

