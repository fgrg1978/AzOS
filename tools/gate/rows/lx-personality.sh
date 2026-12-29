# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 370
gate_rows_exit_note_wait4_codes_canary() {
host_job host_canary_row "spawn-argc-unchecked-canary" linux-abi-tests spawn-argc-unchecked-canary three_hundred_args_and_an_overflowing_count::linux_stack_counts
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
host_job host_canary_row "linux-rt: a path past the stack buffer refused canary" linux-rt-tests canary-path-stack-only long_paths_reach_the_kernel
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

# gate-slot: linux_off_row 10
gate_rows_linux_off_proof_row() {
# With PERSONALITY_LINUX and PERSONALITY_FOREIGN off nothing of Linux is
# left (`make linux-off-proof-<isa>`, tools/lint/linux_off_proof.py): the native microvm kernel,
# its .config and its system volume against the same configuration with both on, by name and
# by ON's call graph; an exception is a row of tools/lint/linux_off_proof.tsv, never a count.
    linux_off_proof_row() { # linux_off_proof_row <riscv64|aarch64|x86_64>
        local log="$ROW_DIR/linux-off-proof.log"
        printf "  %-26s" "linux off proof ($1)..."
        if make "linux-off-proof-$1" >"$log" 2>&1; then
            ok
        else
            bad; echo "      make linux-off-proof-$1 (log: $log):"
            grep -E "^linux-off-proof|linux_off_proof|native_lx_free|^  |^error|\*\*\*" "$log" | sed -n 1,16p | sed 's/^/      /'
        fi
    }
    par -h "linux off proof (riscv64)" linux_off_proof_row riscv64
    par -h "linux off proof (aarch64)" linux_off_proof_row aarch64
    par -h "linux off proof (x86_64)" linux_off_proof_row x86_64
} # gate rows

# gate-slot: foreign_off_row 10
gate_rows_foreign_off_row() {
# PERSONALITY_FOREIGN is its own option, not a part of PERSONALITY_LINUX: Linux on with it off links
# no `foreign::` symbol of the kernel's (the family's calls, the per-thread entry, the trap return's
# reflect and resume) and keeps the Linux ones; Linux off with it on, the native preset, links no
# Linux symbol. Both queries first run on the Linux preset (both on), where each must find some, so a
# blind query cannot pass; the canary row asks both verdicts about that kernel, which must refuse it.
    lo_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
    lo_re='(^|[^[:alnum:]])(linux|lx)([^[:alnum:]]|_|$)|_(linux|lx)_|azos_(linux|lx)'
    fo_re='azos_sched::foreign::|azos_syscall::foreign::|::foreign_return'
    lo_symbols() { # lo_symbols <rv|arm|x86> <on|foff|fonly>: LO_NF and LO_NL, the kernel's foreign and Linux symbols
        # On failure LO_STEP is the step and LO_LOG its log.
        local isa="$1" mode="$2" dir cfg so elf sel
        dir="$AZOS_OUT/target/linux-$mode-$isa"; mkdir -p "$dir"
        case "$isa" in
        rv) cfg="$LX_PRIMARY_CONFIG" so=linux-vdso-riscv64.so elf="$dir/riscv64imac-unknown-none-elf/release/kernel" ;;
        arm) cfg="$LX_AARCH64_CONFIG" so=aarch64/linux-vdso-aarch64.so elf="$dir/aarch64-unknown-none-softfloat/release/kernel" ;;
        *) cfg="$GATE_CELLS/${GATE_LX_DEFC_X86}.config" so=x86_64/linux-vdso-x86_64.so elf="$dir/kernel-x86_64.elf" ;;
        esac
        # The selection names both options, so a preset that cannot hold one is refused by the option's name.
        case "$mode" in
        on) sel=qemu,CONFIG_PERSONALITY_LINUX=y,CONFIG_PERSONALITY_FOREIGN=y ;;
        foff) sel=qemu,CONFIG_PERSONALITY_LINUX=y,CONFIG_PERSONALITY_FOREIGN=n ;;
        *)
            sel=qemu,CONFIG_PERSONALITY_LINUX=n,CONFIG_PERSONALITY_FOREIGN=y so=""
            case "$isa" in
            rv) cfg="$PRIMARY_CONFIG" ;;
            arm) cfg="$GATE_AARCH64_CONFIG" ;;
            *) cfg="$GATE_CELLS/${GATE_DEFC_X86}.config" ;;
            esac ;;
        esac
        if [ -n "$so" ]; then
            # The kernel with the personality includes the vDSO object, which no disk of the gate asks for.
            LO_STEP="$mode kernel ($isa), the vDSO object $so" LO_LOG="$ROW_DIR/$mode-vdso.log"
            make "$AZOS_OUT/build/$so" >"$LO_LOG" 2>&1 || return 1
        fi
        LO_STEP="$mode kernel ($isa), the build with $sel" LO_LOG="$ROW_DIR/$mode-build.log"
        rm -f "$elf"
        case "$isa" in
        rv)
            KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$dir" "$CARGO" build --release --select "$sel" >"$LO_LOG" 2>&1 ;;
        arm)
            env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$dir" \
                "$CARGO" build --release --target aarch64-unknown-none-softfloat -p azos_kernel \
                --select "$sel" --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' >"$LO_LOG" 2>&1 ;;
        *)
            make x86_64 X86_64_DEFCONFIG="$cfg" X86_64_KCONFIG="$dir/x86_64.config" X86_64_TARGET_DIR="$dir" \
                X86_64_IMG="$elf" X86_64_SELECT="$sel" >"$LO_LOG" 2>&1 ;;
        esac || return 1
        LO_STEP="$mode kernel ($isa), llvm-nm on $elf" LO_LOG="$ROW_DIR/$mode-nm.log"
        "$lo_nm" -C "$elf" >"$ROW_DIR/$mode.symbols" 2>"$LO_LOG" && [ -s "$ROW_DIR/$mode.symbols" ] || return 1
        LO_NF="$(grep -cE "$fo_re" "$ROW_DIR/$mode.symbols")"
        LO_NL="$(grep -cE "$lo_re" "$ROW_DIR/$mode.symbols")"
        return 0
    }
    lo_verdict() { # lo_verdict <foff|fonly>: do LO_NF and LO_NL hold what the mode promises?
        case "$1" in
        foff) [ "$LO_NF" -eq 0 ] && [ "$LO_NL" -ne 0 ] ;;
        *) [ "$LO_NF" -ne 0 ] && [ "$LO_NL" -eq 0 ] ;;
        esac
    }
    lo_step_red() {
        bad; echo "      $LO_STEP failed (log: $LO_LOG):"
        grep -E "^error|\*\*\*|kconfig_to_cargo:|ci_cargo:|FAIL" "$LO_LOG" | sed -n 1,6p | sed 's/^/        /'
    }
    foreign_off_row() { # foreign_off_row <label> <rv|arm|x86> <foff|fonly|FAIL>
        local label="$1" isa="$2" mode="$3" LO_NF=0 LO_NL=0 LO_STEP="" LO_LOG="" re
        printf "  %-26s" "${label}..."
        lo_symbols "$isa" on || { lo_step_red; return; }
        if [ "$LO_NF" -eq 0 ] || [ "$LO_NL" -eq 0 ]; then
            bad; echo "      the Linux preset's kernel has $LO_NF foreign and $LO_NL Linux symbols: a query is blind"; return
        fi
        if [ "$mode" = FAIL ]; then
            if lo_verdict foff || lo_verdict fonly; then bad; echo "      a kernel with both options passed as one without"; else ok; fi
            return
        fi
        lo_symbols "$isa" "$mode" || { lo_step_red; return; }
        if lo_verdict "$mode"; then ok; return; fi
        re="$lo_re"; [ "$mode" = foff ] && re="$fo_re"
        bad; echo "      the $mode kernel has $LO_NF foreign and $LO_NL Linux symbols ($ROW_DIR/$mode.symbols):"
        grep -E "$re" "$ROW_DIR/$mode.symbols" | sed 's/^[0-9a-f]* . //' | sed -n 1,8p | sed 's/^/        /'
    }
} # gate rows

# gate-slot: foreign_off_linux_without_the_family_lo_isa 10
gate_rows_foreign_off_linux_without_the_family_lo_isa() {
        host_job foreign_off_row "foreign off: Linux without the family ($lo_isa)" "$lo_isa" foff
        host_job foreign_off_row "foreign on: the family without Linux ($lo_isa)" "$lo_isa" fonly
} # gate rows

# gate-slot: toposign_row 60
gate_rows_linux_at_the_static_level() {
    # The Linux personality is allowed in Separation static, and the boot says so: it is named, with RV_MISALIGNED_KILL, which it turns
    # off, on riscv64, and one record holds the number of policies. The canary writes no record, and its line is gone.
    linux_static_row() { # linux_static_row <label> <rv|arm|x86> <PASS|FAIL>
        local label="$1" isa="$2" expect="$3" defc cfg kimg="$ROW_DIR/kernel" img="$ROW_DIR/volume.img" log="$ROW_DIR/boot.log" why="" n rec floor installed crashed lastlog
        local -a topo_devices=()
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"; cfg="$(cd "$ROW_DIR" && pwd)/static.config"
        case "$isa" in rv) defc="$GATE_DEFC_RV" ;; arm) defc="$GATE_DEFC_A64" ;; x86) defc="$GATE_DEFC_X86" ;; esac
        gate_hardened_defconfig "$defc" "$cfg.hardened"
        { sed 's/^CONFIG_SECURITY_HARDENED=y$/CONFIG_SECURITY_SEPARATION_STATIC=y/' "$cfg.hardened"; echo CONFIG_PERSONALITY_LINUX=y; } >"$cfg"
        if [ "$isa" = x86 ]; then
            local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg X86_64_KCONFIG=$cfg.full X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-linux-static"
            x86_kbuild "" "$kimg" || { bad; echo "      the x86_64 kernel did not build"; return; }
            cfg="$cfg.full"
        else
            (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) || { bad; echo "      olddefconfig failed on $cfg"; return; }
            if [ "$isa" = rv ]; then KCONFIG_CONFIG="$cfg" logged kbuild "qemu" && cp "$KERNEL" "$kimg"
            else AARCH64_CONFIG="$cfg" a64_kbuild "qemu" && cp "$A64_IMG" "$kimg"; fi || { bad; echo "      the $isa kernel did not build"; return; }
        fi
        grep -qx 'CONFIG_SECURITY_SEPARATION_STATIC=y' "$cfg" && grep -qx 'CONFIG_PERSONALITY_LINUX=y' "$cfg" \
            || { bad; echo "      $cfg is not Separation static with the Linux personality"; return; }
        row_disk "$AZOS_OUT/build/disk.img" "$img"
        [ "$expect" = FAIL ] && topo_devices=(-append "canary=weaker-record-skip")
        topo_boot "$isa" "$kimg" "$img" "$log" "[TOPO]" 60
        n="$(grep -aoE 'WEAKER THAN ITS LEVEL: [A-Z0-9_]+' "$log" | sort -u | wc -l | tr -d ' ')"
        grep -aqF 'WEAKER THAN ITS LEVEL: PERSONALITY_LINUX ' "$log" || why="the boot does not name PERSONALITY_LINUX"
        [ -n "$why" ] || [ "$isa" != rv ] || grep -aqF 'WEAKER THAN ITS LEVEL: RV_MISALIGNED_KILL ' "$log" || why="the boot does not name RV_MISALIGNED_KILL"
        [ -n "$why" ] || grep -aqF '[TOPO]' "$log" || why="the boot stopped before the record is due"
        if [ -z "$why" ] && [ "$expect" = FAIL ]; then
            if ! grep -aqE '^\[CANARY\] armed: .*weaker-record-skip' "$log"; then why="the canary was not armed: it proves nothing"
            elif grep -aqF 'policies below their level recorded' "$log"; then why="the record was written with the canary armed"
            else ok; echo "      canary failed as it must: $n policies named and no record"; return; fi
        fi
        [ -n "$why" ] || grep -aqE "policies below their level recorded: $n([^0-9]|\$)" "$log" || why="no record of the $n policies the boot names"
        if [ -z "$why" ]; then ok; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    local isa
    for isa in rv arm x86; do
        par "security: Linux at the static level ($isa)" linux_static_row "security: Linux at the static level ($isa)" "$isa" PASS
        par "security: Linux at the static level canary ($isa)" linux_static_row "security: Linux at the static level canary ($isa)" "$isa" FAIL
    done
} # gate rows
