# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: foreign_canary_row 10
gate_rows_foreign_canary_row() {
# D6 (`crates/core/abi/src/foreign.rs`): abitest's foreign-ABI probe (a child
# process, `abichild`'s `foreign` mode, registers a trap entry and resumes into
# a foreign program that traps three times) must fail when a resume does not restore the registers of its
# frame: the kernel built with `foreign-regs-canary` zeroes all but the stack
# pointer, the program counter and the result, and the probe's kept register
# comes back 0. That check alone must be red.
foreign_canary_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2" feats="qemu,foreign-regs-canary"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        rm -f $AZOS_OUT/build/disk-abitest.img
        make_disk $AZOS_OUT/build/disk-abitest.img
        cp "$KERNEL" "$kcopy"; cp $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        make_disk $AZOS_OUT/build/disk-aarch64-abitest.img || return
        cp "$A64_IMG" "$kcopy"; cp $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    foreign_canary_judge "$log"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 20
gate_rows_foreign_canary_resume_drops_the_frame_rv() {
par_row foreign_canary_row "foreign: canary, resume drops the frame (rv)"  rv
} # gate rows

# gate-slot: tcp_accept_ring_row 50
gate_rows_thread_objects() {
par_row thread_objects_row "thread objects"                      rv  qemu ok
} # gate rows

# gate-slot: tcp_accept_ring_row 80
gate_rows_thread_handle_delegate_by_tid_canary() {
par_row thread_objects_row "thread handle: delegate by tid canary"  rv  qemu,delegate-by-tid-canary bytid
} # gate rows

# gate-slot: orphan_row 20
gate_rows_wait_handle_row() {
# DOMAIN_WAIT on a child's Cap<Domain> in a real boot: abitest's
# `check_waitpid_targets_one_child` spawns two children, refuses B's task id and
# a stranger's id as the handle, reaps B by its handle before A, then A by its
# own, answers NotChild on B's handle once reaped and CapStale once closed. The
# row reads its ten lines (no FAIL among them). `wait-by-tid-canary` boots a
# kernel that takes a child's task id as the handle: the refusal of B's id must
# FAIL. `wait-any-domain-canary`: the wait on a handle reaps whichever child
# ended, so "returns B, not A" must FAIL. Written for the test phase.
wait_handle_row() { # <label> <isa: rv|arm> <features> <ok|tid-canary|any-canary>
    local label="$1" isa="$2" feats="$3" want="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        rm -f $AZOS_OUT/build/disk-abitest.img
        make_disk $AZOS_OUT/build/disk-abitest.img
        cp "$KERNEL" "$kcopy"; cp $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        make_disk $AZOS_OUT/build/disk-aarch64-abitest.img || return
        cp "$A64_IMG" "$kcopy"; cp $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="wait(a closed handle) refused as a capability"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never reached the wait on a handle"; echo "      log kept: $log"; return
    fi
    local oks fails
    oks="$(grep -aE "\[ABITEST\]   ok   (wait\((A's|B's|a stranger|a closed)|each child's spawn gave|spawn two children for wait)" "$log" | wc -l | tr -d ' ')"
    fails="$(grep -aE "\[ABITEST\]  FAIL  (wait\((A's|B's|a stranger|a closed)|each child's spawn gave|spawn two children for wait)" "$log" | tr -d '\r')"
    case "$want" in
        ok) if [ "$oks" = 10 ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
            bad; echo "      want 10 ok and no FAIL wait lines; read ($oks ok):" ;;
        tid-canary) if printf '%s\n' "$fails" | qgrep -qF "wait(B's task id as the handle) refused"; then ok; rm -f "$log"; return; fi
            bad; echo "      the canary (a task id taken as the handle) was still refused; read ($oks ok):" ;;
        any-canary) if printf '%s\n' "$fails" | qgrep -qF "wait(B's handle) returns B, not A"; then ok; rm -f "$log"; return; fi
            bad; echo "      the canary (the wait reaps any child) still reaped B by its handle; read ($oks ok):" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row wait_handle_row "wait: by handle"                  rv  qemu ok
} # gate rows

# gate-slot: orphan_row 40
gate_rows_wait_by_task_id_canary() {
par_row wait_handle_row "wait: by task id canary"          rv  qemu,wait-by-tid-canary tid-canary
par_row wait_handle_row "wait: any child canary"           rv  qemu,wait-any-domain-canary any-canary
} # gate rows

# gate-slot: riscv64_ota_bad_update_rolls_back 20
gate_rows_riscv64_records_read_back_from_logd() {
par "riscv64: records read back from logd" records_logd_row riscv64 pass
par "riscv64: records logd drops a stale sequence" records_logd_row riscv64 stale
par "riscv64: sealed security log verified" seclog_row riscv64 pass
} # gate rows

# gate-slot: riscv64_ota_bad_update_rolls_back 40
gate_rows_riscv64_reference_auditor_s_files_verified() {
par "riscv64: reference auditor's files verified" audref_row riscv64 pass
} # gate rows

# gate-slot: riscv64_pkg_outdated_and_upgrade 10
gate_rows_riscv64_pkg_outdated_and_upgrade() {
    par "riscv64: pkg outdated and upgrade" pkgup_row riscv64 upgrade
} # gate rows

# gate-slot: riscv64_package_below_its_floor_refused 10
gate_rows_riscv64_package_below_its_floor_refused() {
    par "riscv64: package below its floor refused" pkgup_row riscv64 floor
} # gate rows

# gate-slot: riscv64_below_floor_control 10
gate_rows_riscv64_below_floor_control() {
    par "riscv64: below-floor control" pkgup_row riscv64 control
} # gate rows

# gate-slot: selftests_off_row 10
gate_rows_selftests_off_row() {
selftests_off_row() { # selftests_off_row <rv|arm>
    local isa="$1" label defc triple tdir cfg log kimg elf why i=0 pid
    if [ "$isa" = rv ]; then
        label="boot: no self-tests by default (rv)"; defc="$GATE_DEFC_RV"; triple=riscv64imac-unknown-none-elf
    else
        label="boot: no self-tests by default (arm)"; defc="$GATE_DEFC_A64"; triple=aarch64-unknown-none-softfloat
    fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    tdir="$AZOS_OUT/target/gate-selftests-off"; cfg="$tdir-${defc}.config"
    log="$CI_LOG_DIR/selftests-off-${isa}.log"; kimg="$CI_LOG_DIR/selftests-off-${isa}.kimg"
    rm -f "$log" "$kimg"
    cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg.new" \
        && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg.new" python3 -m olddefconfig >/dev/null 2>&1) \
        && ! grep -q '^CONFIG_BOOT_SELFTESTS=y$' "$cfg.new" \
        || { bad; echo "      could not expand ${defc}.config without BOOT_SELFTESTS"; rm -f "$cfg.new"; return; }
    cmp -s "$cfg.new" "$cfg" && rm -f "$cfg.new" || mv "$cfg.new" "$cfg"
    if [ "$isa" = rv ]; then
        KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" build --release >"$log.build" 2>&1 \
            || { bad; echo "      riscv64 ${defc}.config did not build: $log.build"; return; }
        elf="$tdir/${triple}/release/kernel"; cp "$elf" "$kimg"
    else
        env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" build --release \
            --target "$triple" -p azos_kernel \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' >"$log.build" 2>&1 \
            || { bad; echo "      aarch64 ${defc}.config did not build: $log.build"; return; }
        elf="$tdir/${triple}/release/kernel"
        "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy" -O binary "$elf" "$kimg" \
            || { bad; echo "      llvm-objcopy failed on $elf"; return; }
    fi
    if grep -E "^(warning|error)" "$log.build" | qgrep -vqE "${A64_KNOWN_NOISE:-^$}"; then
        bad; grep -E "^(warning|error)" "$log.build" | sed -n '1,4p' | sed 's/^/      /'; return
    fi
    rm -f "$log.build"
    par_ready
    while [ $(qemu_count) -ge 4 ]; do sleep 2; done
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" </dev/null >"$log" 2>&1 &
    fi
    pid=$!
    while [ "$i" -lt 120 ]; do
        grep -aqF "Starting scheduler on boot CPU" "$log" 2>/dev/null && break
        grep -aq "\[FATAL\]\|panic" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep "$SELFTESTS_OFF_SETTLE_S"
    kill "$pid" 2>/dev/null; sleep 2; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
    why="$(selftests_off_check "$log" "$elf")"
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; printf '%s\n' "$why" | sed 's/^/      /'; echo "      log kept: $log"
}
par -s "boot: no self-tests by default (rv)" selftests_off_row rv
} # gate rows

# gate-slot: board_dual_row 10
gate_rows_board_dual_row() {
# One riscv64 image with both SoC driver sets (Kconfig SOC_STARFIVE and
# SOC_SPACEMIT): the VF2's config with the SpacemiT drivers selected in. Each
# driver binds from its node's `compatible` and the shared entry points go to
# the controller the tree bound, so the two compile into one kernel; without
# this row nothing builds them together.
board_dual_row() { # board_dual_row <label>
    local label="$1" ld="arch/riscv/boot/linker.ld"
    ci_tier_skips "$label" && return 0
    if ! board_config vf2; then
        printf "  %-26s" "${label}..."; bad; echo "      could not expand config/defconfigs/robot-sbc-riscv64+vf2.config"
        return
    fi
    TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" \
        KCONFIG_CONFIG="$AZOS_OUT/target/board-vf2/vf2.config" CARGO_TARGET_DIR="$AZOS_OUT/target/board-dual" \
        RUSTFLAGS="-C link-arg=-T$ld" \
        build "$label" --release --config "build.rustflags=['-C','link-arg=-T$ld']" --select spacemit
}
board_dual_row "riscv64: StarFive + SpacemiT drivers in one image"
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 60
gate_rows_riscv64_entropy_firmware_alone_seeds_the_pool() {
    par "riscv64: entropy firmware alone seeds the pool" entropy_boot_row "riscv64: entropy firmware alone seeds the pool" riscv64 firmware
    par "riscv64: entropy firmware removed canary" entropy_boot_row "riscv64: entropy firmware removed canary" riscv64 missing
    par "riscv64: entropy assessed jitter alone seeds the pool" entropy_boot_row "riscv64: entropy assessed jitter alone seeds the pool" riscv64 jitter
    par "riscv64: entropy jitter credit removed canary" entropy_boot_row "riscv64: entropy jitter credit removed canary" riscv64 mix
} # gate rows

# gate-slot: fleet_boot_scenario 10
gate_rows_fleet_boot_scenario() {
    # The fleet image (config/defconfigs/robot-server-riscv64+board-generic.config, arch/riscv/boot/linker-fleet.ld), whose
    # tables are sized for 4096 tasks. Its first boots found three faults the
    # marker alone would not have caught:
    #   * RAM_SIZE 256 left no room for the 256 MiB heap after a ~134 MiB image
    #     ("[MM] Heap FAILED:");
    #   * the topology, megabytes at this sizing, was built on the boot stack
    #     and overwrote `.bss` (a kernel page fault in the driver registry);
    #   * `MAX_TASKS`-sized scratch arrays on 16 KiB kernel stacks
    #     (the exit teardown, `cpu_remove`) faulted in the guard page when
    #     the first tasks exited, seconds AFTER the marker.
    # So the row boots to the marker and then keeps watching: no page fault,
    # FATAL, panic or QEMU_FAIL_RE line for FLEET_WATCH_S seconds.
    fleet_boot_scenario() {
        local label="fleet: boots in 1 GiB" watch="${FLEET_WATCH_S:-30}"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/fleet-boot.log" pid n=0 bad_re
        bad_re="\[PAGE FAULT\]|\[FATAL\]|panic|${QEMU_FAIL_RE}"
        rm -f "$log"
        par_ready   # $FLEET_KERNEL is built once, in [1/4], into its own target dir
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$FLEET_KERNEL" -smp 4 -m 1G \
            -global virtio-mmio.force-legacy=false -drive file=$AZOS_OUT/build/disk-fleet-gatekey.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        pid=$!
        while [ "$n" -lt 240 ]; do
            grep -aq "Starting scheduler on boot CPU" "$log" 2>/dev/null && break
            grep -aqE "$bad_re" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            n=$((n + 1)); sleep 0.5
        done
        if grep -aq "Starting scheduler on boot CPU" "$log" && ! grep -aqE "$bad_re" "$log"; then
            n=0
            while [ "$n" -lt $((watch * 2)) ]; do
                grep -aqE "$bad_re" "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                n=$((n + 1)); sleep 0.5
            done
        fi
        # SIGTERM first, SIGKILL if QEMU is still there 2 s later: a plain
        # `kill; wait` held this row ~15 min after its 30 s watch.
        kill "$pid" 2>/dev/null; sleep 2; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        if grep -aqE "$bad_re" "$log"; then
            bad; echo "      fleet image reported a fault:"
            grep -aE -m6 "$bad_re" "$log" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "Starting scheduler on boot CPU" "$log"; then
            bad; echo "      kernel_main did not complete within 120 s; log kept: $log"; return
        fi
        if [ "$n" -lt $((watch * 2)) ]; then
            bad; echo "      QEMU exited ${n} half-seconds into the ${watch} s watch; log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
} # gate rows

# gate-slot: fleet_boots_in_1_gib 10
gate_rows_fleet_boots_in_1_gib() {
        # Alone: on a loaded host TCG stretches timer_isr past its WCET bound,
        # the `[WCET] VIOLATION` lines overflow the console buffer while ring 3
        # holds it, and `[CONSOLE] dropped` fails the row (seen with
        # four jobs and other fronts' QEMUs running).
        par -s "fleet: boots in 1 GiB" fleet_boot_scenario
} # gate rows

# gate-slot: riscv64_sdktest_row 10
gate_rows_riscv64_sdktest_row() {
    # The SDK's own test on riscv64 (see `sdktest_judge`).
    riscv64_sdktest_row() { # riscv64_sdktest_row <label> <PASS|CANARY|PROCESS>
        local label="$1" expect="$2" feats=qemu
        [ "$expect" = CANARY ] && feats="qemu,mem-quota-canary"
        [ "$expect" = PROCESS ] && feats="qemu,ipc-endpoint-canary"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/${tag}.log" kimg="$CI_LOG_DIR/kernel-${tag}" dimg="$CI_LOG_DIR/disk-${tag}.img"
        rm -f "$log"
        kbuild "$feats" || return
        ci_kernel_check || return
        rm -f $AZOS_OUT/build/disk-sdktest.img
        make_disk $AZOS_OUT/build/disk-sdktest.img
        cp "$KERNEL" "$kimg"; cp $AZOS_OUT/build/disk-sdktest.img "$dimg"
        par_ready
        while [ "$(qemu_count)" -ge 4 ]; do sleep 2; done
        # A std program draws on the pool (`HashMap`'s keys); virtio-rng is a source besides the
        # hart's Zkr.
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false -device virtio-rng-device \
            -drive file="$dimg",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 360 ]; do
            grep -aqE "^# [0-9]+ tests, [0-9]+ failed|KERNEL PANIC" "$log" 2>/dev/null && break
            [ "$expect" = CANARY ] && grep -aqE "\[AUTORUN\].*(REFUSED|exited|exit)" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 1
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        rm -f "$kimg" "$dimg"
        sdktest_judge "$log" "$expect" 'trap: unhandled|TRAP\] unhandled'
    }
    par "riscv64: sdktest boots" riscv64_sdktest_row "riscv64: sdktest boots" PASS
    par "riscv64: sdktest canary (64-page budget)" riscv64_sdktest_row "riscv64: sdktest canary (64-page budget)" CANARY
    par "riscv64: sdktest starts a child" riscv64_sdktest_row "riscv64: sdktest starts a child" PROCESS
} # gate rows

# gate-slot: ktest_row 30
gate_rows_ktest_no_robot_extension_no_board_i_o_rv() {
    par "ktest, no robot extension, no board I/O (rv)" generic_ktest_row "ktest, no robot extension, no board I/O (rv)" rv ""
} # gate rows

# gate-slot: ktest_row 35
gate_rows_riscv64_dtb_above_ram_ceiling() {
    rv_dtb_high_row() {
        mkdir -p "$CI_LOG_DIR"
        local cfg ceiling_mib ram_mib=6144
        cfg="$(gate_config_plus rv dtb-high CONFIG_FW_MEM_CEILING_MIB=256)" \
            || { bad; echo "      could not set the RAM ceiling to 256 MiB"; return; }
        local -x KCONFIG_CONFIG="$cfg"
        ceiling_mib="$(kconf_val "$cfg" FW_MEM_CEILING_MIB)" || { bad; return; }
        local -x KTEST_SMP=4 KTEST_QEMU_EXTRA="-m ${ram_mib}M"
        ktest_row "$1" rv "" "" "" \
            "\[MM\] firmware RAM .* \+ ${ram_mib} MiB cut to the ceiling of ${ceiling_mib} MiB
^\[MM\] DTB relocated into managed RAM"
    }
    par "riscv64: DTB above RAM ceiling" rv_dtb_high_row "riscv64: DTB above RAM ceiling"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 30
gate_rows_ktest_17_cpus_rv() {
    par "ktest 17 cpus (rv)" ktest_17cpu_row "ktest 17 cpus (rv)" rv "" ""
} # gate rows

# gate-slot: ktest_row_ptsoft 10
gate_rows_ktest_row_ptsoft() {
    ktest_row_ptsoft() { KCFG_TAG=ptsoft KCFG_LINE="CONFIG_PT_PROTECTION_SOFT=y" KCFG_GREP="CONFIG_PT_PROTECTION_SOFT=y" ktest_row_cfgline "$@"; }
    par "ktest pt-protection soft (rv)" ktest_row_ptsoft "ktest pt-protection soft (rv)" rv "" "" "" "$KTEST_PTSOFT_RE"
} # gate rows

# gate-slot: ktest_row_ptsoft 30
gate_rows_ktest_pt_protection_soft_leak_canary_rv() {
    par "ktest pt-protection soft leak canary (rv)" ktest_row_ptsoft "ktest pt-protection soft leak canary (rv)" rv "" "+mm_pt_pool_stays_read_only_between_writes mm_pt_pool_refuses_a_store_outside_a_window" "canary=pt-soft-leak"
} # gate rows

# gate-slot: ktest_row_kasan 20
gate_rows_ktest_kasan_rv() {
    par "ktest kasan (rv)" ktest_row_kasan "ktest kasan (rv)" rv "" "" "" "$KTEST_KASAN_RE"
} # gate rows

# gate-slot: ktest_row_coreoff 10
gate_rows_ktest_row_coreoff() {
    ktest_row_coreoff() { KCFG_TAG=coreoff KCFG_LINE="CONFIG_CRASHDUMP_CORE_N=y" KCFG_GREP="CONFIG_CRASHDUMP_CORE_N=y" ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: ktest_row_coreoff 30
gate_rows_ktest_core_file_off_canary_rv() {
    par "ktest core file off canary (rv)" ktest_row_coreoff "ktest core file off canary (rv)" rv "" "$KTEST_CORE_OFF"
} # gate rows

# gate-slot: ktest_row_coreoff 80
gate_rows_ktest_row_hotplug() {
    # A real CPU stop and start, on a kernel with CPU_HOTPLUG (off in the robot cell
    # `ktest_row` builds): the ERE proves the stops happened, the canaries that each
    # hotplug_* test sees its race (`hotplug_ktests`, kernel/src/boot/sched/ktests/hotplug.rs).
    ktest_row_hotplug() {
        local isa="$2" defc cfg
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-hotplug-${isa}.config"
        { grep -v -E '^(# )?CONFIG_CPU_HOTPLUG[= ]' "${REPO_ROOT}/config/defconfigs/${defc}.config"; echo "CONFIG_CPU_HOTPLUG=y"; } >"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q "^CONFIG_CPU_HOTPLUG=y" "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with CPU_HOTPLUG on ($cfg)"; return; }
        if [ "$isa" = rv ]; then KCONFIG_CONFIG="$cfg" ktest_row "$@"; else AARCH64_CONFIG="$cfg" ktest_row "$@"; fi
    }
    par "ktest hotplug (rv)" ktest_row_hotplug "ktest hotplug (rv)" rv "" "" "" '\[HOTPLUG\] cpu [0-9]+ offline'
    par "ktest hotplug grace period canary (rv)" ktest_row_hotplug "ktest hotplug grace period canary (rv)" rv "" "hotplug_stop_ends_a_grace_period" "canary=rcu-stop-holds-gp"
    par "ktest hotplug coming back canary (rv)" ktest_row_hotplug "ktest hotplug coming back canary (rv)" rv "" "hotplug_cpu_coming_back_is_waited_for" "canary=rcu-back-unseen"
    par "ktest hotplug stop window wake canary (rv)" ktest_row_hotplug "ktest hotplug stop window wake canary (rv)" rv "" "hotplug_deferred_wake_in_the_stop_window_runs" "canary=hotplug-wake-list-skip"
} # gate rows

# gate-slot: pi_heap_hold_row 20
gate_rows_owner_scan_hold_row() {
    # An owner change of an object with thousands of lazy waiters joins them in holds of 64 slots;
    # `owner-scan-one-hold-canary` joins them all in one and the hold goes past the bound.
    owner_scan_hold_row() { KTEST_HOLD_FEAT=",owner-scan-one-hold-canary" ktest_hold_row "$1" "$2" "irqoff_wait_graph_user_sized" "" "$KTEST_HOLD_PI_RE"; }
    par "ktest hold bound, lazy owner scan canary, -icount (rv)" owner_scan_hold_row "ktest hold bound, lazy owner scan canary, -icount (rv)" rv
} # gate rows

# gate-slot: ktest_cpu_row 20
gate_rows_ktest_spin_claim_canary_rv() {
    par "ktest spin claim canary (rv)" ktest_cpu_row rv64,zawrs=false \
        "ktest spin claim canary (rv)" rv "" "" "canary=spin-ext-claim" "$KTEST_SPIN_CLAIM_RE"
} # gate rows

# gate-slot: ktest_ttas_row 10
gate_rows_ktest_ttas_row() {
    ktest_ttas_row() { # ktest_ttas_row <label> <isa: rv|arm>
        local label="$1" isa="$2" defc cfg tag
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/${tag}.config"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
        printf 'CONFIG_SPINLOCK_IMPL_TTAS=y\n' >>"$cfg"
        if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || ! grep -q '^CONFIG_SPINLOCK_IMPL_TTAS=y$' "$cfg"; then
            printf "  %-26s" "${label}..."; bad
            echo "      $cfg: olddefconfig failed or lost SPINLOCK_IMPL_TTAS=y"
            return
        fi
        KCONFIG_CONFIG="$cfg" AARCH64_CONFIG="$cfg" ktest_row "$label" "$isa" "" "spin_lock_fifo_bounded" "" "$KTEST_TTAS_RE"
    }
    par "ktest spinlock ttas canary (rv)" ktest_ttas_row "ktest spinlock ttas canary (rv)" rv
} # gate rows

# gate-slot: ktest_rtc_row 20
gate_rows_ktest_rcu_callbacks_off_the_rt_cpus_rv() {
    par "ktest rcu callbacks off the RT cpus (rv)" ktest_rtc_row "ktest rcu callbacks off the RT cpus (rv)" rv "" "" "$KTEST_RTC_RE"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 120
gate_rows_core_fault_row() {
    # Kconfig CRASHDUMP_CORE_*, end to end: abitest's child `fault-regs` faults for real with known
    # callee-saved registers and a known stack array; the kernel (CRASHDUMP_CORE_Y) writes CORE<n>.ELF
    # into /fat, and the host reads it back off the volume copy (tools/gate/core_check.py: llvm-readobj
    # parses it, NT_PRSTATUS holds the known values in the ISA's slots, the stack PT_LOAD holds the array,
    # the image note is ABICHILD.ELF's SHA-256). `cut`: CRASHDUMP_CORE_KB=8, the file must be exactly
    # 8192 bytes and still carry all of that. `off` is the canary (CRASHDUMP_CORE_N): no core file, so the
    # same check is red, and the row is green only because it is.
    core_fault_row() { # core_fault_row <label> <isa: rv|arm|x86> <whole|cut|off>
        local label="$1" isa="$2" mode="$3" lines limit=262144 tag cfg log kimg disk why="" f k
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$CI_LOG_DIR/$tag.log"; kimg="$CI_LOG_DIR/kernel-$tag"; disk="$CI_LOG_DIR/disk-$tag.img"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/core-$tag.config"
        case "$mode" in
            whole) lines=$'CONFIG_CRASHDUMP_CORE_Y=y\nCONFIG_CRASHDUMP_FILES=16' ;;
            cut)   lines=$'CONFIG_CRASHDUMP_CORE_Y=y\nCONFIG_CRASHDUMP_FILES=16\nCONFIG_CRASHDUMP_CORE_KB=8'; limit=8192 ;;
            off)   lines=$'CONFIG_CRASHDUMP_CORE_N=y\nCONFIG_CRASHDUMP_FILES=16' ;;
        esac
        local keep='^(# )?CONFIG_CRASHDUMP_(CORE_(N|KTEST|Y|KB)|FILES)[= ]'
        rm -f "$log" "$kimg" "$disk"
        case "$isa" in
        rv|arm)
            { grep -v -E "$keep" "$([ "$isa" = rv ] && echo "$PRIMARY_CONFIG" || echo "$GATE_AARCH64_CONFIG")"; printf '%s\n' "$lines"; } >"$cfg" \
                && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
                && grep -q "^CONFIG_CRASHDUMP_CORE_$([ "$mode" = off ] && echo N || echo Y)=y" "$cfg" \
                || { bad; echo "      could not make the Kconfig ($cfg)"; return; }
            if [ "$isa" = rv ]; then
                KCONFIG_CONFIG="$cfg" kbuild "qemu,abichild-fat-row" || { bad; echo "      riscv64 kernel did not build"; return; }
                cp "$KERNEL" "$kimg"
                make_disk $AZOS_OUT/build/disk-abitest.img; cp $AZOS_OUT/build/disk-abitest.img "$disk"
            else
                AARCH64_CONFIG="$cfg" a64_kbuild "qemu,abichild-fat-row" || { bad; echo "      aarch64 kernel did not build"; return; }
                cp "$A64_IMG" "$kimg"
                make_disk $AZOS_OUT/build/disk-aarch64-abitest.img || return
                cp $AZOS_OUT/build/disk-aarch64-abitest.img "$disk"
            fi
            par_ready
            while [ $(qemu_count) -ge 4 ]; do sleep 2; done
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -global virtio-mmio.force-legacy=false \
                    -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                    -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i=0
            while [ "$i" -lt 300 ] && kill -0 "$pid" 2>/dev/null; do
                grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
                i=$((i + 1)); sleep 1
            done
            sleep 3; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null ;;
        x86)
            { cat "config/defconfigs/$(gate_defc x86 qemu).config"; echo "$GATE_KCONFIG_EXTRA"; printf '%s\n' "$lines"; } >"$cfg.def"
            X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-core.elf \
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$cfg.def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-core-$mode.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-core-$mode X86_64_IMG=$AZOS_OUT/build/kernel-x86_64-core.elf" \
                x86_kbuild "abichild-fat-row" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
            make_disk $AZOS_OUT/build/disk-x86_64-abitest.img || return
            cp $AZOS_OUT/build/disk-x86_64-abitest.img "$disk"
            par_ready
            x86_qemu "$kimg" "$log" 300 'ABITEST\] [0-9]+ check\(s\) run|KERNEL PANIC' -smp 2 \
                -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
                || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
            sleep 1 ;;
        esac
        local isan; case "$isa" in rv) isan=riscv64 ;; arm) isan=aarch64 ;; x86) isan=x86_64 ;; esac
        local -a cores=()
        mkdir -p "$CI_LOG_DIR/$tag.d"; rm -f "$CI_LOG_DIR/$tag.d"/*
        for k in 0 1 2 3 4 5 6 7 8 9 a b c d e f; do
            mcopy -n -i "$disk" ::CORE$k.ELF "$CI_LOG_DIR/$tag.d/CORE$k.ELF" 2>/dev/null && cores+=("$CI_LOG_DIR/$tag.d/CORE$k.ELF")
        done
        mcopy -n -i "$disk" ::ABICHILD.ELF "$CI_LOG_DIR/$tag.d/ABICHILD.ELF" 2>/dev/null || why="no ABICHILD.ELF on the volume"
        rm -f "$kimg" "$kimg.features"
        if [ -z "$why" ]; then
            if [ "${#cores[@]}" = 0 ]; then why="no CORE<n>.ELF on the volume after the fault"
            else why="$(python3 tools/gate/core_check.py "$isan" "$CI_LOG_DIR/$tag.d/ABICHILD.ELF" "$([ "$mode" = cut ] && echo cut || echo whole)" "$limit" "${cores[@]}" 2>&1)" \
                && { f="$why"; why=""; } || true
            fi
        fi
        rm -f "$disk"
        if [ "$mode" = off ]; then
            if [ -n "$why" ]; then ok; echo "      red as it must be with the core off: $why"; rm -rf "$CI_LOG_DIR/$tag.d" "$log"
            else bad; echo "      a core file was written with CRASHDUMP_CORE_N"; fi
            return
        fi
        if [ -z "$why" ]; then ok; echo "      $f"; rm -rf "$CI_LOG_DIR/$tag.d" "$log"; return; fi
        bad; echo "      $why"; grep -aE "CRASHDUMP|Killing user" "$log" | sed -n 1,6p | sed 's/^/      /'; echo "      kept: $CI_LOG_DIR/$tag.d $log"
    }
    par "core file: a fault (rv)" core_fault_row "core file: a fault (rv)" rv whole
    par "core file: a fault, cut at the budget (rv)" core_fault_row "core file: a fault, cut at the budget (rv)" rv cut
    par "core file: a fault, core off canary (rv)" core_fault_row "core file: a fault, core off canary (rv)" rv off
} # gate rows

# gate-slot: behave_engine_row 40
gate_rows_robot_engine_switch_canary_rv() {
    par_row -s behave_engine_row "robot: engine switch canary (rv)" rv behave-smoke,behave-switch FAIL
} # gate rows

# gate-slot: nvme_boot_row 20
gate_rows_nvme_canary_row() {
    nvme_canary_row() { # nvme_canary_row <riscv64|aarch64>
        local isa="$1" label="nvme: prp canary ($1)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/nvme-canary-$isa.log" disk="$CI_LOG_DIR/nvme-canary-$isa.img" dsrc kimg feats
        if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; feats=qemu,pci,nvme-prp-canary; else dsrc=$AZOS_OUT/build/disk-aarch64.img; feats=qemu,pci,nvme-prp-canary; fi
        kimg="$(nvme_boot_prepare "$isa" "$feats")" || return
        cp "$dsrc" "$disk"
        nvme_boot_boot "$isa" "$kimg" "$log" "$disk"
        if grep -aqE "NVME\] prp selftest FAIL" "$log" && ! grep -aqE "NVME\] prp selftest PASS" "$log"; then
            ok; rm -f "$log" "$disk"
        else
            bad; echo "      canary did not bite: a PRP2 that names a data page was not caught — log kept: $log"
        fi
    }
    par "nvme: prp canary (riscv64)" nvme_canary_row riscv64
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 30
gate_rows_hung_safe_stop_action_rv() {
    par_row hung_row "hung: safe stop action (rv)" rv SAFE_STOP no
    par_row hung_row "hung: safe stop action, canary (rv)" rv SAFE_STOP yes
} # gate rows

# gate-slot: iommu_net_row_riscv64 30
gate_rows_iommu_fail_open_canary() {
    par "iommu: fail open canary" iommu_bail_row_riscv64 "iommu: fail open canary" CANARY
} # gate rows

# gate-slot: lat_wake_row 20
gate_rows_lat_riscv64_wake_up_under_load() {
    par_row -s lat_wake_row "lat: riscv64 wake-up under load" rv "qemu,lat-smoke" PASS
    par_row -s lat_wake_row "lat: riscv64 masked-window canary" rv "qemu,lat-canary" CANARY
    par_row -s lat_wake_row "lat: riscv64 periodic-arm canary" rv "qemu,oneshot-canary" PERIODIC
} # gate rows

# gate-slot: scale_hold_canary_row 10
gate_rows_scale_hold_canary_row() {
    # The `scale` lanes' canary (memobj-hold-canary): the futex lookups hold the
    # object table a few thousand spins longer. Under -icount at four harts the
    # instruction cost of `scale futex h=1` must at least double against the same
    # lane without it, or the lanes cannot see a longer hold.
    scale_hold_canary_row() {
        printf "  %-26s" "bench: scale hold canary..."
        local w="$AZOS_OUT/build/vsbench-scale-hold" base held
        scale_h1() { # scale_h1 <work dir> [kernel features]
            QEMU="$QEMU" VSBENCH_GATE_ONLY=1 VSBENCH_ICOUNT=1 VSBENCH_SMP=4 VSBENCH_LANES=scale VSBENCH_WORK="$1" \
                VSBENCH_AZOS_EXTRA_FEATURES="${2:-}" bash "${REPO_ROOT}/tools/bench/vsbench_compare.sh" >"$1.out" 2>&1
            sed -n 's/.*azos scale futex h=1 rep=0:.*per-call=\([0-9]*\) ns.*/\1/p' "$1/azos-bench-minimal.log" | sed -n 1p
        }
        mkdir -p "$w"
        base="$(scale_h1 "$w/base")"; held="$(scale_h1 "$w/held" memobj-hold-canary)"
        if [ -n "$base" ] && [ -n "$held" ] && [ "$held" -ge $((base * 2)) ]; then
            ok; echo "      scale futex h=1: $base without, $held with the longer hold"
        else
            bad; echo "      CANARY: scale futex h=1 '$base' without, '$held' with the longer hold: the lanes did not see it"
        fi
    }
    par -s "bench: scale hold canary" scale_hold_canary_row
} # gate rows

# gate-slot: soak_row 30
gate_rows_soak_rv() {
    par_row -s soak_row "soak (rv)" rv
} # gate rows

# gate-slot: stall_row 10
gate_rows_stall_row() {
    stall_row() { # stall_row <label> <rv|arm|x86> [broken]
        local label="$1" isa="$2" broken="${3:-}" slug out why feats=qemu ks="" rc=0
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/-$//')"
        ks="$CI_LOG_DIR/$slug-kernel"
        case "$isa" in
            rv)  kbuild "$feats" && cp "$KERNEL" "$ks" ;;
            arm) a64_kbuild "$feats" && cp "$A64_IMG" "$ks" && cp "$A64_KERNEL" "$ks.elf" ;;
            x86) feats=""; ks="" ;;
        esac
        [ $? = 0 ] || { bad; echo "      the kernel did not build"; rm -f "$ks" "$ks.elf"; return; }
        [ "$isa" = x86 ] || par_ready   # the x86 kernel is built by ushell_row, which releases the gate itself
        out="$(STALL_WATCH='^no-such-console-line$' STALL_BREAK="$broken" USH_KERNEL="$ks" \
            ushell_row "$slug boot" "$isa" "$feats" FAIL "#wait no-such-console-line" 120 "no-such-console-line" 2>&1)"
        rm -f "$ks" "$ks.elf"
        why="$(stall_check "$out")"; rc=$?
        # The boot must have run to its end: a row that never started shows no dumps either.
        printf '%s\n' "$out" | grep -aq 'canary failed as it must' || { rc=2; why="the boot did not run as the canary expects: $(printf '%s\n' "$out" | sed -n '1,3p' | tr '\n' ' ' | cut -c1-200)"; }
        if [ -z "$broken" ]; then
            if [ "$rc" = 0 ]; then ok; echo "      silent boot stalled as it must; two dumps show the harts, the task table and the interrupt controller"
            else bad; echo "      $why"; printf '%s\n' "$out" | sed 's/^/      | /' | sed -n 1,6p; fi
        else
            if [ "$rc" = 1 ]; then ok; echo "      with the stall decision broken the row fails as it must: $why"
            elif [ "$rc" = 0 ]; then bad; echo "      the dumps were taken although the stall decision never fires: the row does not discriminate"
            else bad; echo "      $why"; fi
        fi
    }
    par_row stall_row "stall attach (rv)" rv
} # gate rows

# gate-slot: stall_row 40
gate_rows_stall_attach_broken_canary_rv() {
    par_row stall_row "stall attach broken canary (rv)" rv broken
} # gate rows

# gate-slot: thermal_th_name_throttle_degrade_recover 40
gate_rows_thermal_th_name_fan() {
        par_row thermal_row "thermal: $th_name fan" "$th_isa" "qemu,thermal-smoke,fan,fan-tach" PASS
        par_row thermal_row "thermal: $th_name fan canary" "$th_isa" "qemu,thermal-smoke,fan,fan-tach" fan "canary=fan-spin"
} # gate rows

# gate-slot: hv_guest_enter_rv 10
gate_rows_hv_guest_enter_rv() {
# ── hv: the riscv64 guest entry under H (QEMU `-cpu rv64,h=on`) ───────────
#
# `Hypervisor::enter` of riscv64 (arch/riscv/src/ext/hv/guest.rs)
# is the first code that runs a guest: the CSRs it loads, `hfence.gvma`, the
# `sret` into VS-mode, the exit vector. Host tests cover everything around it
# (tests/host/hv-tests/src/rv_enter.rs) and nothing can cover that part but
# a hart with H. This row boots the hypervisor kernel with H on and PASSES when
# the guest kernel's banner reaches the host console behind the `[vm0] ` prefix
# (tools/dev/run_guest.sh riscv64): a guest that prints through the monitor's console
# backend has entered, called the SBI and had its MMIO served.
#
# Written, NOT yet run: it cannot pass until the two limits the comment above
# names move (a task's 16 mappings against the guest's RAM; the spawn of
# VMMD.ELF), so it is off unless GATE_HV_GUEST_BOOT=1 (the testing week turns
# it on), where it SKIPs with the reason instead of failing a boot that cannot
# succeed.
hv_guest_enter_rv() {
    local label="hv: riscv64 guest enters (h=on)"
    if [ "${GATE_HV_GUEST_BOOT:-0}" != 1 ]; then
        skip_row "$label"
        printf "  %-26s%s\n" "${label}..." "SKIP (GATE_HV_GUEST_BOOT=1 turns it on: the guest's RAM does not fit VMMD's mappings yet)"
        return 0
    fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/hv-guest-rv.log"
    if bash "$REPO_ROOT/tools/dev/run_guest.sh" riscv64 --timeout 300 --log "$log" >"$CI_LOG_DIR/hv-guest-rv.out" 2>&1; then
        ok
    else
        bad; sed -n 1,12p "$CI_LOG_DIR/hv-guest-rv.out" | sed 's/^/      /'
    fi
}
par -h -s "hv: riscv64 guest enters (h=on)" hv_guest_enter_rv
} # gate rows

# gate-slot: sbom_row 10
gate_rows_sbom_row() {
# Supply chain (Documentation/design/supply-chain-tools.md), full gate only.
# The SBOM (tools/gate/sbom.sh, offline `cargo metadata`): a CycloneDX
# document that lists the kernel crate. The reproducible build
# (tools/gate/repro_check.sh): the kernel and the ring-3 ELFs built twice,
# from this checkout and from a copy of it, each in clean target directories
# under $AZOS_OUT/build, must be byte-identical. Last and alone (-s): its two
# full release builds compete for CPU and disk with anything beside them.
sbom_row() {
    printf "  %-26s" "supply chain: SBOM..."
    local out doc="$AZOS_OUT/build/sbom.cdx.json"
    if out="$(bash "${REPO_ROOT}/tools/gate/sbom.sh" "$doc" 2>&1)" \
       && out="$(python3 - "$doc" 2>&1 <<'SBOMPY'
import json, sys
bom = json.load(open(sys.argv[1]))
names = {c.get("name") for c in bom.get("components", [])}
assert bom.get("bomFormat") == "CycloneDX", "not a CycloneDX document"
assert "azos_kernel" in names, "the kernel crate is not listed"
print("%d components" % len(names))
SBOMPY
)"; then
        ok; echo "      $out"
    else
        bad; printf '%s\n' "$out" | grep -E 'ERROR|Error|error' | sed -n 1,5p | sed 's/^/      /'
    fi
}
par -s -h "supply chain: SBOM" sbom_row
repro_row() {
    printf "  %-26s" "supply chain: reproducible build..."
    local out
    if ! logged make -s "$AZOS_OUT/build/image_hashes.rs"; then
        bad; echo "      could not make $AZOS_OUT/build/image_hashes.rs"; return
    fi
    if out="$(TMPDIR="$AZOS_OUT/build" bash "${REPO_ROOT}/tools/gate/repro_check.sh" 2>&1)"; then
        ok; echo "      $(printf '%s\n' "$out" | grep -c ' MATCH ') artefacts byte-identical"
    else
        # The last lines, not a filter on them: they are the failing step's own
        # output (a tool's "Error:" included) and the script's FAILED line, or
        # the comparison table. Every line of the script's log matches
        # "repro_check", so a filter keeping the first ten showed only its start.
        local n; n="$(printf '%s\n' "$out" | wc -l)"
        bad; printf '%s\n' "$out" | sed -n "$((n > 25 ? n - 24 : 1)),\$p" | sed 's/^/      /'
    fi
}
par -s -h "supply chain: reproducible build" repro_row
} # gate rows

# gate-slot: nvme_reset_row 11
gate_rows_nvme_iommu2_row() {
    # Two controllers behind the IOMMU on the gate's kernel (`iommu_nvme2_verdict`;
    # General: DEVICE_FAIL_CLOSED=n, an unbound function is blocked anyway).
    nvme_iommu2_row() { # nvme_iommu2_row <riscv64|aarch64> <PASS|CANARY>
        local isa="$1" expect="$2" label dsrc kimg flavour=smmuv3 armed="" stop='FAT32 mounted at /fat' i=0
        label="iommu: a second NVMe is blocked ($isa)"
        [ "$expect" = CANARY ] && label="iommu: second NVMe fail open canary ($isa)" armed=canary=iommu-fail-open stop='function\(s\) translating'
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/nvme-iommu2-$expect-$isa.log" disk="$CI_LOG_DIR/nvme-iommu2-$expect-$isa.img"
        local disk2="$CI_LOG_DIR/nvme-iommu2-$expect-$isa-2.img" kcopy="$CI_LOG_DIR/kernel-nvme-iommu2-$expect-$isa"
        if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img flavour=riscv-iommu; else dsrc=$AZOS_OUT/build/disk-aarch64.img; fi
        kimg="$(nvme_boot_prepare "$isa" qemu,pci,nvme)" || { bad; echo "      $isa qemu,pci,nvme kernel did NOT build (row not run)"; return; }
        cp "$kimg" "$kcopy"
        fresh_disk "$dsrc" || return
        cp "$dsrc.pristine" "$disk"; dd if=/dev/zero of="$disk2" bs=1M count=8 2>/dev/null
        rm -f "$log"
        par_ready
        nvme_qemu "$isa" "$kcopy" "$log" "$disk" "$armed" /dev/null "$disk2"
        local qpid=$!
        while [ "$i" -lt 240 ]; do
            grep -aqE "$stop|EXCEPTION\]|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "$disk" "$disk2" "$kcopy"
        iommu_nvme2_verdict "$log" "$flavour" "$expect" 'EXCEPTION\]|\[FATAL\]|AARCH64-TRAP\] unhandled'
    }
    par "iommu: a second NVMe is blocked (riscv64)" nvme_iommu2_row riscv64 PASS
    par "iommu: second NVMe fail open canary (riscv64)" nvme_iommu2_row riscv64 CANARY
} # gate rows

# gate-slot: iommu_net_row_riscv64 31
gate_rows_iommu_pool_row_riscv64() {
    iommu_pool_row_riscv64() { # iommu_pool_row_riscv64 <label> <PASS|CANARY>
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke" cfg
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        cfg="$(gate_config_plus rv iommu-pool-riscv64-$expect CONFIG_DEVICE_FAIL_CLOSED=y CONFIG_IOMMU_DOMAINS=1)" \
            || { bad; echo "      no riscv64 Kconfig with DEVICE_FAIL_CLOSED=y and IOMMU_DOMAINS=1 (row not run)"; return; }
        local -x KCONFIG_CONFIG="$cfg"
        kbuild "$feats" || { bad; echo "      $feats riscv64 kernel ($cfg) did NOT build (row not run)"; return; }
        local log="$CI_LOG_DIR/iommu-pool-riscv64-$expect.log"
        local -a armed=(); [ "$expect" = CANARY ] && armed=(-append canary=iommu-fail-open)
        pci_net_dhcp_boot_riscv64 "$log" "" -device riscv-iommu-pci -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on ${armed[@]+"${armed[@]}"}
        iommu_pool_verdict "$log" riscv-iommu "$expect" "EXCEPTION\]|panic"
    }
    par "iommu: a function past the domain pool is blocked" iommu_pool_row_riscv64 "iommu: a function past the domain pool is blocked" PASS
    par "iommu: domain pool fail open canary" iommu_pool_row_riscv64 "iommu: domain pool fail open canary" CANARY
} # gate rows

# gate-slot: iommu_net_row_riscv64 33
gate_rows_iommu_riscv_iommu_starts_open_canary() {
    par "iommu: riscv-iommu starts open canary" iommu_boot_row_riscv64 "iommu: riscv-iommu starts open canary" CANARY
} # gate rows

# gate-slot: preset_boot_generic_aarch64_hvf_canary 40
gate_rows_ram_sweep_riscv64() {
    for ram_mib in min 128 512 1024 3072 4096 6144 16384 below-min; do
        par -s "ram sweep: riscv64 $ram_mib" preset_boot_row generic riscv64 tcg "" "$ram_mib"
    done
} # gate rows
