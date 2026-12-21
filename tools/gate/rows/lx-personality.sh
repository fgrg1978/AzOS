# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 370
gate_rows_exit_note_wait4_codes_canary() {
host_job host_canary_row "exit note: wait4 codes canary" linux-abi-tests faulted-reads-as-exited-canary notes_read_as_the_linux_codes
} # gate rows

# gate-slot: host_cfg_row 470
gate_rows_linux_rt_children_table_of_2() {
# The children table is a Kconfig size (LINUX_RT_CHILD_HANDLES): fork past it is EAGAIN
# and every child in it is waited on, at the default and at a small table. The canary
# takes no slot first, so the fork past the table succeeds.
host_job host_value_row "linux-rt: children table of 2" linux-rt-tests LINUX_RT_CHILD_HANDLES=2
host_job host_value_row "linux-rt: children table of 2 canary" linux-rt-tests LINUX_RT_CHILD_HANDLES=2 canary-fork-unbounded fork_when_full_is_eagain
host_job host_canary_row "linux-rt: fork past the table canary" linux-rt-tests canary-fork-unbounded fork_when_full_is_eagain
host_job host_canary_row "linux-rt: a pipe call waits by its descriptor canary" linux-rt-tests canary-pipe-always-waits setfl_on_a_pipe_end_makes_its_calls_not_wait
} # gate rows

# gate-slot: host_cfg_row 490
gate_rows_linux_abi_an_mmap_hint_is_dropped_canary() {
host_job host_canary_row "linux-abi: an mmap hint is dropped canary" linux-abi-tests hint-kept-canary an_anonymous_mmap_drops_the_hint_and_places_noreplace_exactly
host_job host_canary_row "roles: linux numbering by slot canary" linux-abi-tests role-index-as-fd-canary the_roles_number_as_linux_reads_them
} # gate rows

# gate-slot: host_cfg_row 520
gate_rows_linux_socket_2_protocol_ignored_canary() {
host_job host_canary_row "linux: socket(2) protocol ignored canary" linux-abi-tests socket-proto-ignored-canary socket_kinds
host_job host_canary_row "linux: sockaddr_in6 flow info ignored canary" linux-abi-tests sockaddr-flowinfo-ignored-canary socket_kinds
} # gate rows

# gate-slot: host_cfg_row 560
gate_rows_linux_stat_of_a_huge_size_canary_linux_abi() {
host_job host_canary_row "linux: stat of a huge size canary (linux-abi)" linux-abi-tests stat-size-wrap-canary a_huge_size_does_not_overflow_stat
host_job host_canary_row "linux: sigreturn pc canary (linux-abi)" linux-abi-tests sigreturn-pc-unbounded-canary a_frame_with_a_kernel_pc_is_not_restored
host_job host_canary_row "linux: unanswered tally canary (linux-abi)" linux-abi-tests tally-unrecorded-canary the_tally_counts_each_number
host_job host_canary_row "linux: kill how canary (linux-rt)" linux-rt-tests canary-alert-how-both kill_signals_reach_the_alert_with_one_valid_how
# The native statuses reach a Linux program only through STATUS_ERRNO: a word
# that names no status is EIO. The canary passes such a word through again.
host_job host_canary_row "linux: unmapped native word canary (linux-abi)" linux-abi-tests errno-passthrough-canary an_unmapped_native_word_is_refused_not_passed_through
# The native open flags: Linux's `O_APPEND` must become `APPEND`, never `TRUNCATE`.
host_job host_canary_row "linux: append maps to truncate canary (linux-abi)" linux-abi-tests append-maps-to-truncate-canary append_maps_to_append
} # gate rows

# gate-slot: host_cfg_row 650
gate_rows_linux_strict_unseeded_draw_refused() {
host_job mutant_row "linux: strict unseeded draw refused" linux-strict-random
} # gate rows

# gate-slot: host_cfg_row 710
gate_rows_personality_native_arm_a_disabled_one_compiled_out() {
# The personality contract (crates/core/personality): the dispatch generated
# from the list takes each enabled personality's arm (`fake` on) and compiles a
# disabled one out (`fake` off: the type does not exist and the list still
# expands). The canary sends every id to the first arm. A refused call of a
# word-0 task answers in its personality's words; the canary answers the native one.
host_job host_group_row "personality: native arm, a disabled one compiled out" personality-tests dispatch::
host_job host_feature_row "personality: an enabled personality's arm" personality-tests fake each_id_takes_its_own_arm
host_job host_canary_row "personality: every id takes the first arm canary" personality-tests fake,personality-first-arm-canary \
    each_id_takes_its_own_arm
# The foreign-driver contract (crates/core/personality/src/driver_env.rs): a second
# environment's row is served with no other change; with no environment built the
# table is empty, with lx built it is the lx row and names real files. The canary
# reads only the first row.
host_job host_group_row "foreign drivers: a second row, no lx" personality-tests driver_env_tests::
host_job host_feature_row "foreign drivers: the lx row" personality-tests foreign-drivers-lx lx_row_names_real_files
host_job host_canary_row "foreign drivers: first row only canary" personality-tests driver-env-first-row-canary \
    a_second_row_is_served
} # gate rows

# gate-slot: host_cfg_row 750
gate_rows_linux_identity_calls_one_body_over_memory_only() {
# The identity calls are the Linux personality's one body
# (userspace/lib/linux_rt `Runtime::identity`), run over the program's memory
# only, as the kernel's instance runs them. The canary keeps no mask.
host_job host_group_row "linux: identity calls, one body over memory only" linux-rt-tests identity::
host_job host_canary_row "linux: identity mask unkept canary" linux-rt-tests canary-identity-mask-unkept \
    the_mask_is_the_runtime_state
# getppid is the kernel's parent (NativeIds, DOMAIN_TASKINFO's parent word),
# 1 for an orphan, in both forms; the canary answers 1 whatever the parent.
host_job host_canary_row "linux: getppid fixed at 1 canary" linux-rt-tests canary-ppid-fixed \
    getppid_is_the_kernels_parent
} # gate rows

# gate-slot: opt_s_canary_row 650
gate_rows_image_aux_unchecked_add_canary() {
host_job host_canary_row "image: aux unchecked add canary" linux-abi-tests image-aux-unchecked-canary \
    at_phdr_survives_a_p_vaddr_at_the_top_of_the_address_space --test=image_aux_top
} # gate rows

# gate-slot: thp_host_row 80
gate_rows_linux_rt_pi_thread_names_canary() {
# The hosted Linux runtime names every thread by its gettid for PI words
# (linux-rt-tests). canary-pi-unnamed: every thread is named 0.
host_job host_canary_row "linux rt: pi thread names canary" linux-rt-tests azos_linux_rt/canary-pi-unnamed \
    every_thread_is_named_for_pi_words_by_its_gettid
} # gate rows

# gate-slot: domain_host_row 80
gate_rows_linux_gettid_is_the_pid_canary_linux_abi() {
host_job host_canary_row "linux: gettid is the pid canary (linux-abi)" linux-abi-tests gettid-is-pid-canary \
    a_thread_is_named_by_the_stack_it_runs_on
host_job mutant_row "linux vdso: stale generation refused canary" vdso-rng-generation
host_job mutant_row "linux vdso: cached bytes kept across a generation change canary" vdso-rng-cache
host_job mutant_row "linux vdso: key not replaced canary" vdso-rng-key
host_job mutant_row "linux vdso: no recheck after the fill canary" vdso-rng-recheck
host_job mutant_row "linux vdso: chacha constant canary" vdso-rng-sigma
} # gate rows

# gate-slot: vsbench_row 10
gate_rows_vsbench_row() {
    # Two guests on one link: both ends are our stack, so this is the only
    # scenario that covers TCP handshake and RX checksum validation in both
    # directions. Has its own harness because it drives two QEMU processes.
    # vsbench: the same ring-3 work on both kernels, and the check that step 9
    # actually names. The parity claim rested on one manual
    # run recorded by hand; nothing re-ran it, and the Linux half
    # was not built by `make userspace` — long enough for that lane to grow a
    # comment saying the reap "should be taken back in" and dead code marked
    # "kept for when this lane measures the full life cycle again".
    #
    # It asserts what SURVIVES the instrument, not speed, on the gate column —
    # AzOS built `qemu,bench-minimal`, refused unless its log shows the
    # bench-minimal banner: it completes, reports no lane failure, and every
    # lane has a Linux counterpart. The AzOS product column (`qemu`, full
    # daemon set) and Linux+seccomp are printed beside it and do not decide
    # the result. The script builds both kernels into target/vsbench-compare/,
    # never into the default target/ release directory. No thresholds — see
    # the script's header for the measurement that settles why.
    #
    # The ring lanes (`ring-*`, `ioring-*`) are measured a second time on the
    # gate kernel and on Linux under `-accel tcg,thread=single -icount
    # shift=0,sleep=off`: under MTTCG a parked
    # gate column's ring exchange waits on a halted vCPU's host-thread wake,
    # which scales with host load. That pass prints its own table in
    # instructions per op and must pass assertions 1-3 as well; see
    # VSBENCH_RING_DET in the script.
    vsbench_row() {
        printf "  %-26s" "bench: vsbench vs Linux..."
        # The robot cell: the vdso section reads the encoder, which the generic
        # cell's kernel does not link.
        if KCONFIG_CONFIG="$ROBOT_PRIMARY_CONFIG" QEMU="$QEMU" WAIT_SECS=90 VSBENCH_SECCOMP=1 bash "${REPO_ROOT}/tools/bench/vsbench_compare.sh"; then
            ok
        else
            bad; echo "      logs in $AZOS_OUT/build/vsbench-compare/"
        fi
    }
    par -s "bench: vsbench vs Linux" vsbench_row   # wall-clock lanes, two kernels
} # gate rows

# gate-slot: linux_off_no_linux_code_no_busybox_lo_isa 20
gate_rows_linux_off_canary_the_linux_kernel_is_flagged_lo_isa() {
        host_job linux_off_row "linux off: canary, the Linux kernel is flagged ($lo_isa)" "$lo_isa" FAIL
} # gate rows

# gate-slot: foreign_off_row 10
gate_rows_foreign_off_row() {
    foreign_off_row() { # foreign_off_row <label> <rv|arm|x86> <foff|fonly|FAIL>
        local label="$1" isa="$2" mode="$3" on_elf elf nf nl
        printf "  %-26s" "${label}..."
        on_elf="$(lo_kernel "$isa" on)"
        [ -n "$on_elf" ] || { bad; echo "      the Linux-ON kernel did not build (log: $AZOS_OUT/target/linux-on-$isa/build.log)"; return; }
        nf="$("$lo_nm" -C "$on_elf" 2>/dev/null | grep -cE "$fo_re")"
        nl="$("$lo_nm" -C "$on_elf" 2>/dev/null | grep -cE "$lo_re")"
        if [ "${nf:-0}" -eq 0 ] || [ "${nl:-0}" -eq 0 ]; then
            bad; echo "      the Linux-ON kernel has $nf foreign and $nl Linux symbols: a query is blind"; return
        fi
        if [ "$mode" = FAIL ]; then ok; return; fi
        elf="$(lo_kernel "$isa" "$mode")"
        [ -n "$elf" ] || { bad; echo "      the $mode kernel did not build (log: $AZOS_OUT/target/linux-$mode-$isa/build.log)"; return; }
        nf="$("$lo_nm" -C "$elf" 2>/dev/null | grep -cE "$fo_re")"
        nl="$("$lo_nm" -C "$elf" 2>/dev/null | grep -cE "$lo_re")"
        case "$mode" in
        foff) [ "${nf:-0}" -eq 0 ] && [ "${nl:-0}" -ne 0 ] || { bad; echo "      foreign off, Linux on: $nf foreign and $nl Linux symbols ($elf)"; return; } ;;
        fonly) [ "${nf:-0}" -ne 0 ] && [ "${nl:-0}" -eq 0 ] || { bad; echo "      foreign on, Linux off: $nf foreign and $nl Linux symbols ($elf)"; return; } ;;
        esac
        ok
    }
} # gate rows

# gate-slot: foreign_off_linux_without_the_family_lo_isa 10
gate_rows_foreign_off_linux_without_the_family_lo_isa() {
        host_job foreign_off_row "foreign off: Linux without the family ($lo_isa)" "$lo_isa" foff
        host_job foreign_off_row "foreign on: the family without Linux ($lo_isa)" "$lo_isa" fonly
} # gate rows

