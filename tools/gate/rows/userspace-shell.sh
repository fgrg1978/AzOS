# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 240
gate_rows_coreutils_argument_parser_bundled_flags_canary() {
host_job host_canary_row "coreutils: argument parser, bundled flags canary" coreutils-tests args-bundle-canary argp_bundles_flags
host_job host_canary_row "coreutils: path, .. takes a part off canary" coreutils-tests path-dotdot-canary path_dotdot_pops_a_part
host_job host_canary_row "coreutils: walks skip . and .. canary" coreutils-tests walk-dots-canary walks_skip_the_dot_entries_a_fat_directory_lists
host_job host_canary_row "coreutils: cp replaces a longer file canary" coreutils-tests cp-no-truncate-canary cp_replaces_a_longer_file
host_job host_canary_row "coreutils: rm refuses a directory without -r canary" coreutils-tests rm-dir-without-r-canary rm_refuses_a_directory_without_r
host_job host_canary_row "coreutils: mkdir -p makes the parents canary" coreutils-tests mkdir-p-parent-canary mkdir_p_makes_the_parents
host_job host_canary_row "coreutils: mkdir -p passes the write tree's root canary" coreutils-tests mkdir-p-existing-canary mkdir_p_passes_write_root
host_job host_canary_row "coreutils: grep -v canary" coreutils-tests grep-invert-canary grep_v_selects_the_other_lines
host_job host_canary_row "coreutils: sort -n canary" coreutils-tests sort-numeric-canary sort_n_orders_numbers_not_text
host_job host_canary_row "coreutils: head -n canary" coreutils-tests head-count-canary head_stops_after_n_lines
host_job host_canary_row "coreutils: tail -n canary" coreutils-tests tail-count-canary tail_prints_the_last_n_lines
host_job host_canary_row "coreutils: find -type canary" coreutils-tests find-type-canary find_type_f_lists_only_files
host_job host_canary_row "coreutils: du rounds to the block canary" coreutils-tests du-block-canary du_rounds_files_to_the_block
host_job host_canary_row "coreutils: cut ranges canary" coreutils-tests cut-range-canary cut_ranges_include_the_end
host_job host_canary_row "coreutils: tr ranges canary" coreutils-tests tr-range-canary tr_range_includes_the_last_letter
} # gate rows

# gate-slot: host_cfg_row 600
gate_rows_coreutils_uniq_c_canary() {
host_job host_canary_row "coreutils: uniq -c canary" coreutils-tests uniq-count-canary uniq_c_counts_the_run
} # gate rows

# gate-slot: usb_limits_row 350
gate_rows_console_authority_rows_canary() {
# `ota rollback` and `config set watchdog_ms` are checked on every build, not only under the lockdown.
host_job host_canary_row "console: authority rows canary" shell-tests console-authority-canary \
    console_rows_need_grant_always
# A console command with no row is refused, not allowed.
host_job host_canary_row "console: unlisted command refused canary" shell-tests console-unlisted-proceeds-canary \
    unlisted_command_is_refused
} # gate rows

# gate-slot: lazy_host_row 80
gate_rows_sh_jail_writable_by_default_canary() {
host_job host_canary_row "sh: jail writable by default canary" sh-tests jail-writable-canary jail_defaults_to_read_only
host_job host_canary_row "sh: an output redirection overwrites canary" sh-tests redirect-overwrites-canary output_redirects_only_add
} # gate rows

