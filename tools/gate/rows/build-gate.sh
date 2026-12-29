# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_job_run 10
gate_rows_host_job_run() {
host_job_run() { par_ready; "$@"; }
} # gate rows

# gate-slot: tcb_crate_boundary 10
gate_rows_tcb_crate_boundary() {
# TCB crate-boundary check (tools/lint/tcb_check.sh). Pure
# Cargo.toml inspection, no build needed, so it runs before anything else.
# All three violations are now closed and the baseline is 0, so this fails if
# ANY core -> scaffolding edge appears. It was written to tolerate the three
# that existed — a check that starts red gets ignored, not fixed — and it
# ratcheted down as each closed. Run `tools/lint/tcb_check.sh` directly for detail.
if ci_row_begin "TCB crate boundary"; then
printf "  %-26s" "TCB crate boundary..."
if tcb_out="$(bash "${REPO_ROOT}/tools/lint/tcb_check.sh" 2>&1 && bash "${REPO_ROOT}/tools/lint/test_tcb_check.sh" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$tcb_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: board_vf2 10
gate_rows_board_vf2() {
# Serial (-s): the make rewrites build/board/*, the key stamps and the shared
# userspace ELFs with the TEST key, which the gate's own board-volume rows must
# not see change under them.
par -s -a -h "board:vf2" host_job_run farm_board_row "board:vf2" vf2-ktest
par -s -a -h "board:vf2 pstore boot counter" host_job_run farm_board_row "board:vf2 pstore boot counter" vf2-pstore
} # gate rows

# gate-slot: link_release_qemu 10
gate_rows_link_release_qemu() {
    # shellcheck disable=SC2046
    TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" MODULE_PUBKEY_PATH=none KCONFIG_CONFIG="$LINKREL_CONFIG" CARGO_TARGET_DIR="$LINKREL_DIR" \
        build "link release (qemu)" --release $(python3 "${REPO_ROOT}/tools/build/kconfig_to_cargo.py" "$LINKREL_CONFIG")
} # gate rows

# gate-slot: topology_key_row 20
gate_rows_release_testkey_row() {
# ── A release image refuses the TEST key, by content ──
#
# BUILD_TYPE_RELEASE: `crates/core/topology/build.rs` fails a bare-metal build
# whose KCONFIG_CONFIG selects it when the key it would embed is the TEST key,
# whether it comes from the `dev-key` fallback or from TOPOLOGY_PUBKEY_PATH
# (bytes compared with tools/keys/test_pub.bin, so a copy under another name
# is refused too). Observed on the topology crate itself, bare target, in a
# target dir of its own:
#   (a) the fleet (release) config + the TEST key named by path: refused, on a
#       line naming BUILD_TYPE_RELEASE and TOPOLOGY_PUBKEY_PATH;
#   (b) the same with a byte-for-byte copy of the TEST key: refused;
#   (c) the same with the gate's throwaway release key: builds (so (a)/(b)
#       cannot pass on an unrelated compile error);
#   (d) the dev (primary) config + the TEST key: builds, dev builds keep it.
# Canary (by hand): drop the `refuse_test_key(&arr)` call in
# build.rs's explicit-key arm — (a) and (b) go red ("the build did not refuse").
release_testkey_row() {
    printf "  %-26s" "topology key: release refuses test..."
    local tdir="$AZOS_OUT/target/releasekey" tgt=riscv64imac-unknown-none-elf out rc why="" copy
    copy="$(mktemp)"; cp "$REPO_ROOT/tools/keys/test_pub.bin" "$copy"
    if ! fleet_config; then why="could not expand the fleet config"; fi
    local k
    for k in "$REPO_ROOT/tools/keys/test_pub.bin" "$copy"; do
        [ -z "$why" ] || break
        out="$(TOPOLOGY_PUBKEY_PATH="$k" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_topology --target "$tgt" 2>&1)"; rc=$?
        if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "azos_topology: BUILD_TYPE_RELEASE .* refuses the TEST signing key: TOPOLOGY_PUBKEY_PATH"; then
            why="(a/b) the release build did not refuse the TEST key $k (rc=$rc)"
        fi
    done
    if [ -z "$why" ]; then
        out="$(TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_topology --target "$tgt" 2>&1)" \
            || why="(c) the release build with the gate's release key failed: $(printf '%s\n' "$out" | grep -m1 -E '^error|error:')"
    fi
    if [ -z "$why" ]; then
        out="$(TOPOLOGY_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_pub.bin" KCONFIG_CONFIG="$PRIMARY_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_topology --target "$tgt" 2>&1)" \
            || why="(d) the dev build with the TEST key failed: $(printf '%s\n' "$out" | grep -m1 -E '^error|error:')"
    fi
    rm -f "$copy"
    if [ -z "$why" ]; then ok; else bad; echo "      $why"; fi
}
ci_row "topology key: release refuses test" release_testkey_row
# ── A release image trusts the fleet's update key and nothing else ──
#
# `crates/core/ota/build.rs` (the policy is `crates/core/ota/release_key.rs`, run
# by the host suite of tests/host/ota-tests): a bare-metal build whose
# KCONFIG_CONFIG selects BUILD_TYPE_RELEASE refuses the key it would embed when
# it is missing or zero, or equals any tools/keys/*_pub.bin but prod_pub.bin.
# Observed on the crate itself, bare target, in a target dir of its own:
#   (a) the fleet config + the TEST key named by PROD_PUBKEY_PATH: refused;
#   (b) the same with a byte-for-byte copy of it: refused;
#   (c) the same with no key at all (skipped where tools/keys/prod_pub.bin
#       exists, which then is the key): refused, on the line that asks for one;
#   (d) the gate's throwaway release key: builds (so (a)-(c) cannot pass on an
#       unrelated compile error);
#   (e) the dev (primary) config + the TEST key: builds;
#   (f) the fleet config (KEY_ROTATION) with no rotation root: refused (skipped where
#       tools/keys/root_pub.bin exists).
# Canary (by hand): `update-canary-release-key` in the host suite (rows below);
# drop the `refuse_unfit_key_in_release` call in build.rs and (a)-(c) go red.
release_otakey_row() {
    printf "  %-26s" "ota key: release refuses unfit..."
    local tdir="$AZOS_OUT/target/releasekey-ota" tgt=riscv64imac-unknown-none-elf out rc why="" copy k
    copy="$(mktemp)"; cp "$REPO_ROOT/tools/keys/test_pub.bin" "$copy"
    if ! fleet_config; then why="could not expand the fleet config"; fi
    for k in "$REPO_ROOT/tools/keys/test_pub.bin" "$copy"; do
        [ -z "$why" ] || break
        out="$(PROD_PUBKEY_PATH="$k" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_ota --target "$tgt" 2>&1)"; rc=$?
        if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "azos_ota: BUILD_TYPE_RELEASE .* refuses this key"; then
            why="(a/b) the release build did not refuse the TEST key $k (rc=$rc)"
        fi
    done
    if [ -z "$why" ] && [ ! -f "$REPO_ROOT/tools/keys/prod_pub.bin" ]; then
        out="$(env -u PROD_PUBKEY_PATH KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_ota --target "$tgt" 2>&1)"; rc=$?
        if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "needs the fleet's public key"; then
            why="(c) the release build with no key did not refuse (rc=$rc)"
        fi
    fi
    if [ -z "$why" ]; then
        out="$(PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_ota --target "$tgt" 2>&1)" \
            || why="(d) the release build with the gate's release key failed: $(printf '%s\n' "$out" | grep -m1 -E '^error|error:')"
    fi
    if [ -z "$why" ] && [ ! -f "$REPO_ROOT/tools/keys/root_pub.bin" ]; then
        out="$(PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$AZOS_OUT/build/gate-keys/absent_root_pub.bin" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_ota --target "$tgt" 2>&1)"; rc=$?
        if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "needs the rotation root key"; then
            why="(f) the release build with key rotation and no root did not refuse (rc=$rc)"
        fi
    fi
    if [ -z "$why" ]; then
        out="$(PROD_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_pub.bin" KCONFIG_CONFIG="$PRIMARY_CONFIG" CARGO_TARGET_DIR="$tdir" \
               "$CARGO" build --release -p azos_ota --target "$tgt" 2>&1)" \
            || why="(e) the dev build with the TEST key failed: $(printf '%s\n' "$out" | grep -m1 -E '^error|error:')"
    fi
    rm -f "$copy"
    if [ -z "$why" ]; then ok; else bad; echo "      $why"; fi
}
ci_row "ota key: release refuses unfit" release_otakey_row
} # gate rows

# gate-slot: linux_seccomp_launch 30
gate_rows_kconfig_to_cargo_tests() {
if ci_row_begin "kconfig_to_cargo tests"; then
printf "  %-26s" "kconfig_to_cargo tests..."
if kc_out="$(python3 "${REPO_ROOT}/tools/build/test_kconfig_to_cargo.py" 2>&1)"; then ok
else bad; printf '%s\n' "$kc_out" | grep -E "FAIL|ERROR" | sed 's/^/      /'; fi
fi; ci_row_end
# Its canary: the build script reads the safety-read list as empty, and the
# refusal test must go red.
# A cargo `*-canary` feature is refused in a build that is not BUILD_TYPE_DEV:
# kernel/build.rs, run on its own the way cargo runs it.
if ci_row_begin "kernel: canary refused outside dev"; then
printf "  %-26s" "kernel: canary refused outside dev..."
if kc_out="$(python3 "${REPO_ROOT}/tools/build/test_kernel_canary_refusal.py" 2>&1)"; then ok
else bad; printf '%s\n' "$kc_out" | grep -E "FAIL|error" | sed 's/^/      /'; fi
fi; ci_row_end
if ci_row_begin "kconfig_to_cargo: safety-read canary"; then
printf "  %-26s" "kconfig_to_cargo safety-read canary..."
if kc_out="$(KCONFIG_TO_CARGO_CANARY=safety-read python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import test_kconfig_to_cargo as t; t.test_a_safety_read_driver_is_never_placed_in_ring3()' "${REPO_ROOT}/tools/build" 2>&1)"; then
    bad; echo "      the refusal test passed with the list read as empty"
elif printf '%s\n' "$kc_out" | grep -q "^AssertionError"; then ok
else bad; printf '%s\n' "$kc_out" | sed -n '1,6p' | sed 's/^/      /'; fi
fi; ci_row_end
# The board farm (tools/dev/farm/): the TAP parser, the relay backends, the
# dnsmasq configuration, the TFTP client, the ELF registry count and a whole
# run against a fake board on a pseudo-terminal. No board, no network beyond
# loopback.
if ci_row_begin "farm tests"; then
printf "  %-26s" "farm tests..."
if farm_out="$(python3 "${REPO_ROOT}/tools/dev/test_farm.py" 2>&1)"; then ok
else bad; printf '%s\n' "$farm_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
# `make debug`'s tools (tools/dev/debug_script.py, symbolize_bt.py): the
# debugger chosen per ISA, the scripts written, the slide arithmetic of the
# lldb module against a stub, and a backtrace symbolized against an ELF with
# DWARF that the test links, canaries included. No QEMU.
if ci_row_begin "debug tools tests"; then
printf "  %-26s" "debug tools tests..."
if dbgt_out="$(python3 "${REPO_ROOT}/tools/dev/test_debug.py" 2>&1)"; then ok
else bad; printf '%s\n' "$dbgt_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: linux_seccomp_launch 50
gate_rows_stall_attach_tests() {
# The stall attach tool (tools/dev/stall_attach.py): the stall decision, the watcher's
# verdicts, a dump of a small ELF against a fake monitor, canaries included. No QEMU.
if ci_row_begin "stall attach tests"; then
printf "  %-26s" "stall attach tests..."
if sat_out="$(python3 "${REPO_ROOT}/tools/dev/test_stall_attach.py" 2>&1)"; then ok
else bad; printf '%s\n' "$sat_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
# Record and replay of a gate row (tools/dev/rr_row.sh, rr_replay.sh, rr_qemu.py): the
# refusals, the record and replay command lines, the console comparison, the record
# wrapper against a stand-in QEMU and the scripts' argument checks. No QEMU.
if ci_row_begin "rr tools tests"; then
printf "  %-26s" "rr tools tests..."
if rrt_out="$(python3 "${REPO_ROOT}/tools/dev/test_rr.py" 2>&1)"; then ok
else bad; printf '%s\n' "$rrt_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
# The row-keyed merge drivers (tools/dev/merge_gate_rows.py) through real `git merge` runs in a
# scratch repo, and the gate-source list (azos_tools.gate_sources). The first test is the canary:
# the same merge without the driver conflicts. No QEMU.
if ci_row_begin "merge tools tests"; then
printf "  %-26s" "merge tools tests..."
if mgt_out="$(python3 "${REPO_ROOT}/tools/dev/merge_gate_rows.py" --selftest 2>&1 && python3 "${REPO_ROOT}/tools/dev/test_merge_tools.py" 2>&1)"; then ok
else bad; printf '%s\n' "$mgt_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
# tools/dev/wt_prepare.sh's test key pairs in a scratch git repo: created, reused, FAILED. No QEMU.
if ci_row_begin "wt_prepare tests"; then
printf "  %-26s" "wt_prepare tests..."
if wtp_out="$(python3 "${REPO_ROOT}/tools/dev/test_wt_prepare.py" 2>&1)"; then ok
else bad; printf '%s\n' "$wtp_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: seccomp_tests_az_modules 20
gate_rows_az_native_window_is_its_own_kconfig_name() {
if ci_row_begin "az: native window is its own Kconfig name"; then
printf "  %-26s" "az: native window is its own Kconfig name..."
if aw_out="$(python3 "${REPO_ROOT}/tools/build/test_az_module_window.py" 2>&1)"; then ok
else bad; printf '%s\n' "$aw_out" | grep FAIL | sed -n '1,6p' | sed 's/^/      /'; fi
fi; ci_row_end
# The system-image packer (tools/image/sysimage_pack.py): the window compare
# across clients, SYSIMG.ELF's segments, a packed client's note and relocations.
# The canary skips the compare and must turn the test red.
sysimage_pack_row() { # <label> <canary: 0|1>
    local out
    printf "  %-26s" "${1}..."
    out="$(SYSIMAGE_PACK_NOCOMPARE="$2" python3 "${REPO_ROOT}/tools/image/test_sysimage_pack.py" 2>&1)"
    if [ $? -eq 0 ] && [ "$2" = 0 ]; then ok
    elif [ "$2" = 1 ] && printf '%s\n' "$out" | grep -q "FAIL 1:"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "sysimage: pack compare" sysimage_pack_row "sysimage: pack compare" 0
ci_row "sysimage: pack nocompare canary" sysimage_pack_row "sysimage: pack nocompare canary" 1
# The linker's side (tools/build/sysimage_link.py): which image a program is a client of, what a
# program defines over the image, the two layouts, and one real link of two programs.
sysimage_link_row() { # <label>
    local out
    printf "  %-26s" "${1}..."
    if out="$(python3 "${REPO_ROOT}/tools/build/test_sysimage_link.py" 2>&1 \
        && python3 "${REPO_ROOT}/tests/host/gate-tools-tests/test_sysimage_main.py" 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | grep -E '^(FAIL|ERROR)' | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "sysimage: std client link" sysimage_link_row "sysimage: std client link"
} # gate rows

# gate-slot: seccomp_tests_az_modules 40
gate_rows_sysimage_component_manager_static() {
# Recovery runs without the image: COMPMGR.ELF is always on the static link.
if ci_row_begin "sysimage: component manager static"; then
printf "  %-26s" "sysimage: component manager static..."
if ss_out="$(python3 "${REPO_ROOT}/tools/build/test_sysimage_static.py" 2>&1)"; then ok
else bad; printf '%s\n' "$ss_out" | grep FAIL | sed -n '1,6p' | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: seccomp_tests_az_modules 65
gate_rows_kernel_lto() {
kernel_lto_row() { # <label> <python -c body>
    local label="$1" body="$2" out
    printf "  %-26s" "${label}..."
    if out="$(cd "$REPO_ROOT" && python3 -c "$body" 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
# Each KERNEL_LTO choice (off, thin, fat) reaches cargo's resolved profile of azos_kernel through
# tools/build/cargo_lto.sh; the symbol check refuses an image that lost an asm entry (the size
# budget rows run it on the thin kernels of the three ISAs).
ci_row "kernel LTO: choice reaches cargo" kernel_lto_row "kernel LTO: choice reaches cargo" \
    "import sys; sys.path.insert(0, 'tools/build'); import test_kconfig_to_cargo as t; t.test_kernel_lto_choice_reaches_cargo()"
ci_row "kernel symbols: canary" kernel_lto_row "kernel symbols: canary" \
    "import subprocess, sys; sys.exit(subprocess.call([sys.executable, 'tools/lint/kernel_symbols.py', '--self-test']))"
par -h "user LTO: classes reach cargo" kernel_lto_row "user LTO: classes reach cargo" \
    "import runpy, subprocess, sys; subprocess.check_call([sys.executable, 'tools/lint/user_lto_lint.py']); runpy.run_path('tests/host/gate-tools-tests/test_user_lto.py', run_name='__main__')"
# tools/gate/netboot/stage_x86.sh against a test double of Limine's host tool; the real loader's refusal
# of a changed configuration is the netboot QEMU rows'.
par -h "limine config enrolment: host test" kernel_lto_row "limine config enrolment: host test" \
    "import subprocess, sys; sys.exit(subprocess.call([sys.executable, 'tools/build/test_limine_enrol.py']))"
par -h "user LTO: bench row" kernel_lto_row "user LTO: bench row" \
    "import runpy, subprocess, sys; subprocess.check_call([sys.executable, 'tools/build/elf_load_bytes.py', '--self-test']); runpy.run_path('tests/host/gate-tools-tests/test_user_lto_bench_row.py', run_name='__main__')"

} # gate rows

# gate-slot: frame_row 10
gate_rows_frame_row() {
    # Stack frames against the stacks that run them. A local sized by a Kconfig
    # limit lands on a 32 KiB kernel task stack (16 KiB on embedded, 4 KiB of
    # either one being guard), and the limits differ by up to 256x between
    # profiles: the fleet image faulted on a topology on the boot stack,
    # MAX_TASKS scratch arrays and machine-sized FdTables before any of its
    # frames was measured. 8 KiB per frame everywhere -- a quarter of the task
    # stack, half of embedded's -- because the deep chains are built from
    # several frames, not one: the receive path alone stacks a syscall bounce
    # buffer, net_poll, a TCP ACK and an MTU-sized packet. kernel_main alone
    # runs on the 256 KiB boot stack.
    #
    # This row reads each frame as the deepest sp gets on any path through the
    # function (a dataflow over its control flow, tools/lint/stack_frames.py).
    # Taking only the largest single `addi sp` is wrong: LLVM reserves a big
    # frame in two or three steps: `ip::send_flags` measured 2032 of its 3136
    # bytes. Reading the prologue only is wrong too: LLVM shrink-wraps
    # (tests for an early return, then reserves): 1,482 of 5,048 x86_64 frames
    # were short, the trap dispatch's 2,784 B read as 56. A function whose sp
    # the dataflow cannot bound (an alloca, a stack switch) is UNBOUNDED and
    # fails the row unless stack_frames.UNBOUNDED_ALLOWED gives its reason.
    frame_row() { # frame_row <label> <elf> <limit-bytes>
        printf "  %-26s" "${1}..."
        local out
        # `parse_caps` runs only from `boot::topology::install_topology`,
        # i.e. under kernel_main on the boot stack (its one caller is
        # `signed::fill_signed`, called from kernel/src/boot/topology.rs). Its
        # caps buffer is MAX_CAPS_PER_TASK x 24 B, a 12,960 B frame on fleet
        # (512). A 12c69085-based fleet build inlined it into that boot chain;
        # LLVM then kept it out of line and this row went red. A call
        # from a task would need this name dropped and the buffer moved off
        # the stack.
        # `install_topology` and the azvol mount (`install_azvol` ->
        # `mount_rows` -> `Volume::mount_inner`) also run only from
        # kernel_main, before the scheduler: the kernel calls `Volume::mount`
        # nowhere else (kernel/src/boot/azvol.rs). `install_inspect` likewise:
        # its one call is kernel_main's, before the secondary harts and the
        # first task (kernel/src/boot/inspect.rs); the sp dataflow reads its
        # x86_64 generic frame at 9,000 B.
        # LLVM inlines `mount_rows` and the opens into `install_azvol` (27 KB on
        # riscv64), so that name carries the mount's frame when it does.
        # The energy model (`install_energy`, its DT reader `dt::from_dt`), the
        # thermal zones (`thermal::install`), both from `init_scheduler`, and
        # `wake_secondaries` (main.rs) run only under kernel_main too: no trap
        # root reaches them on the x86_64 server kernel (28.8, 16.7, 12.7 and
        # 8.3 KB frames there), nor the IOMMU bring-up `dma::hw::iommu_init`
        # (34 KB), nor `parse_caps_with`, the body `parse_caps` now calls.
        if out="$(python3 "${REPO_ROOT}/tools/lint/stack_frames.py" "$2" --limit "$3" \
                --boot-limit 65536 --boot kernel_main \
                --boot 'azos_topology::parser::parse_caps*' \
                --boot 'kernel::boot::dma::hw::iommu_init::<*' \
                --boot kernel::boot::topology::install_topology \
                --boot kernel::boot::inspect::install_inspect \
                --boot kernel::boot::azvol::install_azvol \
                --boot kernel::boot::energy::install_energy \
                --boot azos_energy::dt::from_dt \
                --boot kernel::boot::thermal::install \
                --boot '*::wake_secondaries' \
                --boot 'azos_fs::azvol_mount::mount_rows::<kernel::boot::azvol::PartDev*' \
                --boot '<azos_fs::azvol::volume::Volume<*kernel::boot::azvol::PartDev*>>::mount_inner*' 2>&1)"; then
            ok
        else
            bad; echo "$out" | grep -a "OVER\|UNBOUNDED\|no image\|rror" | sed 's/^/      /'
        fi
    }
    # The frame lint above asks whether any ONE function is too big. That is
    # not what overflows a stack: ten small and medium frames in
    # one chain did it, with nothing near the limit. This row asks how deep a
    # single trap can go, and it is the row that would have caught that night
    # before the kernel faulted.
    #
    # The budget, per image, from its own KERNEL_STACK_SIZE_KB:
    #   usable        = stack - 4096            (the guard page)
    #   minus   the trap frame the chain starts under: 288 bytes on riscv64,
    #           192 on x86_64 (`TrapFrame`'s size assert,
    #           kernel/src/entry/x86_64/mod.rs)
    #
    # The roots are every Rust function the ISA's trap entry calls on the
    # task's stack (tools/lint/stack_chain.py `ROOTS`): the trap dispatch, the lean
    # native-syscall entries that skip it, and the reschedule after an
    # interrupt. A recursive block too big to walk is charged its sum and
    # named (`WARNING:`, printed on a pass too); a chain over the limit
    # through one is UNDECIDED, and fails.
    #
    # An interrupt taken on top of the deepest syscall used to cost another
    # ~2.8 KiB here -- 288 for its frame, 240 for trap_handler and 2160 for
    # the deepest chain from the interrupt half. The handler
    # runs on the hart's own interrupt stack and only the frame lands on the
    # task's, so the reserve is gone. `irq: handlers on their own stack`
    # below is the row that keeps that true. That frame is still the task's:
    # the fifth argument keeps room for it.
    chain_row() { # chain_row <label> <elf> <config-with-CONFIG_KERNEL_STACK_SIZE_KB> <trap frame bytes> [interrupt frame bytes]
        printf "  %-26s" "${1}..."
        local kb limit out
        kb="$(sed -n 's/^CONFIG_KERNEL_STACK_SIZE_KB=//p' "$3" 2>/dev/null)"
        if [ -z "$kb" ]; then bad; echo "      no CONFIG_KERNEL_STACK_SIZE_KB in $3"; return 1; fi
        limit=$(( kb * 1024 - 4096 - $4 - ${5:-0} ))
        if out="$(python3 "${REPO_ROOT}/tools/lint/stack_chain.py" "$2" --limit "$limit" --frames 8 2>&1)"; then
            ok; printf '%s\n' "$out" | sed -n 's/^WARNING/      WARNING/p'
        else
            bad; echo "$out" | sed 's/^/      /'
        fi
    }
    # The stack scrub after HMAC/HKDF (azos_crypto ct::scrub_stack) reaches
    # deeper than every chain under the crate calls it follows
    # (tools/lint/stack_scrub_check.py). Canary: `--bytes 256` fails each image.
    scrub_row() { # scrub_row <label> <elf>
        printf "  %-26s" "${1}..."
        local out
        if out="$(python3 "${REPO_ROOT}/tools/lint/stack_scrub_check.py" "$2" 2>&1)"; then
            ok
        else
            bad; echo "$out" | grep -a "OVER\|no symbol\|no image" | sed 's/^/      /'
        fi
    }
    ci_row "stack scrub: qemu" scrub_row "stack scrub: qemu" "$KERNEL"
    ci_row "stack frames: qemu" frame_row "stack frames: qemu" "$KERNEL" 8192
} # gate rows

# gate-slot: stack_chain_qemu 10
gate_rows_stack_chain_qemu() {
    # $KERNEL here is built from $PRIMARY_CONFIG (see the primary-column
    # export above), not the workspace `.config` — reading CONFIG_KERNEL_STACK_
    # SIZE_KB from `.config` would be the exact config/binary split this whole
    # change exists to close, reintroduced in one row.
    ci_row "stack chain: qemu" chain_row "stack chain: qemu" "$KERNEL" "$PRIMARY_CONFIG" 288

# One build of the ring-3 images with the given classes thin and the others off (none: all off),
# then the vsbench net, disk and ipc lanes against Linux on that build. Each build appends
# name, build seconds, class, binaries, file bytes and mapped bytes to $AZOS_OUT/build/user-lto-results.tsv;
# the lanes' own output stays in user-lto-<name>/vsbench.out. The defaults of the USER_LTO_*
# choices (config/axes/Kconfig.build) are set from these numbers.
user_lto_bench_row() { # <name> [<DRIVERS_HOT|NET_STACK|HMI|OTHER>...]
    local name="$1" work config group mode t0 class elf n bytes loaded results
    shift
    work="$AZOS_OUT/build/user-lto-$name"
    config="$work/bench.config"
    results="$AZOS_OUT/build/user-lto-results.tsv"
    mkdir -p "$work" || { bad; return; }
    {
        grep -Ev 'CONFIG_USER_LTO_|CONFIG_SHARED_SYSIMAGE' "$ROBOT_PRIMARY_CONFIG"
        printf '# CONFIG_SHARED_SYSIMAGE is not set\n'
        for group in DRIVERS_HOT NET_STACK HMI OTHER; do
            mode=OFF
            case " $* " in *" $group "*) mode=THIN ;; esac
            printf 'CONFIG_USER_LTO_%s_%s=y\n' "$group" "$mode"
        done
    } > "$config"
    t0=$SECONDS
    if ! (cd "$REPO_ROOT" && export AZOS_OUT="$work" KCONFIG_CONFIG="$config" QEMU \
        && make ALL_USER_IMAGES=1 "$work/build/image_hashes.rs"); then
        bad; return
    fi
    if ! (cd "$REPO_ROOT" && export AZOS_OUT="$work" KCONFIG_CONFIG="$config" QEMU \
        && VSBENCH_LANES=net,disk,ipc WAIT_SECS=90 bash tools/bench/vsbench_compare.sh) > "$work/vsbench.out" 2>&1; then
        bad; awk '{l[NR]=$0} END {for (i = NR > 5 ? NR - 5 : 1; i <= NR; i++) print "      " l[i]}' "$work/vsbench.out"; return
    fi
    [ -f "$results" ] || printf 'name\tbuild_s\tclass\tbinaries\tfile_bytes\tmapped_bytes\n' > "$results"
    for class in $(awk -F'\t' '!/^#/ {print $2}' "$REPO_ROOT/tools/build/user_lto_class.tsv" | sort -u); do
        n=0; bytes=0; set --
        while read -r elf; do
            [ -f "$work/build/$elf" ] || continue
            n=$((n + 1)); bytes=$((bytes + $(wc -c < "$work/build/$elf"))); set -- "$@" "$work/build/$elf"
        done < <(awk -F'\t' -v c="$class" '!/^#/ && $2 == c {print $1}' "$REPO_ROOT/tools/build/user_lto_class.tsv")
        [ "$n" -gt 0 ] || continue
        loaded="$(python3 "$REPO_ROOT/tools/build/elf_load_bytes.py" "$@")" || { bad; return; }
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$((SECONDS - t0))" "$class" "$n" "$bytes" "$loaded" >> "$results"
    done
    ok
}
par -s "bench: ring-3 LTO off" user_lto_bench_row off
par -s "bench: ring-3 LTO drivers-hot thin" user_lto_bench_row drivers-hot DRIVERS_HOT
par -s "bench: ring-3 LTO net-stack thin" user_lto_bench_row net-stack NET_STACK
par -s "bench: ring-3 LTO hmi thin" user_lto_bench_row hmi HMI
par -s "bench: ring-3 LTO other thin" user_lto_bench_row other OTHER
par -s "bench: ring-3 LTO release defaults" user_lto_bench_row defaults DRIVERS_HOT NET_STACK
} # gate rows

# gate-slot: hv_guest_judge 10
gate_rows_hv_guest_judge() {
# ── hv: AzOS inside AzOS (the judge of tools/dev/run_guest.sh) ───────────────────
#
# `make ARCH=<isa> azos-guest` + `tools/dev/run_guest.sh <isa>` boot the hypervisor
# kernel (config/defconfigs/robot-sbc-*-dev+qemu+linux+hv-host+hv-example-guest.config: its built-in topology declares
# `[guest.azos]`) with a guest AzOS kernel on its volume, and PASS when a line the
# guest wrote reaches the host console: `[vm0] ` (the prefix VMMD.ELF puts on every
# guest line) and the banner of the guest kernel. The host kernel's own lines
# cannot pass for it.
#
# The gate has NO row that boots the guest yet. VMMD.ELF maps every MemObj of the
# guest's RAM into its own address space; a task now maps as many as it may own
# (USER_WINDOW_RANGES = MAX_MEMOBJS / 2 + its MMIO), so the 24 MiB guest
# (Kconfig HV_EXAMPLE_GUEST_MEM_MIB) fits the qemu-*-hv defconfigs' 256, but no
# boot has shown the banner. (A first riscv64 run did not reach the monitor: the
# host's spawn of VMMD.ELF answered rc=-1, as every other spawn of that boot did;
# the cause is open.) x86_64 has no guest entry (mk/images.mk). Add the boot rows
# (and the build row they need) once a boot passes. What the
# gate does run is the judge, on canned consoles: the one part of the tool that
# needs no QEMU, and the canary a boot row would rely on.
hv_guest_judge() {
    printf "  %-26s" "hv: guest banner judge..."
    mkdir -p "$CI_LOG_DIR"
    local isa sfx canned="$CI_LOG_DIR/hv-guest-canned.log"
    for isa in riscv64 aarch64; do
        sfx=""; [ "$isa" = aarch64 ] && sfx=" (aarch64)"
        # The host kernel's own banner, with no `[vm0] ` in front, must NOT pass
        # for the guest's...
        printf '  AzOS Rust kernel booted!%s\n[HV] guest azos\n' "$sfx" >"$canned"
        if bash "$REPO_ROOT/tools/dev/run_guest.sh" "$isa" --judge "$canned"; then
            bad; echo "      canary ($isa): the host's own banner passed for the guest's"; return
        fi
        # ...and the same line behind the prefix must.
        printf '  AzOS Rust kernel booted!%s\n[vm0]   AzOS Rust kernel booted!%s\n' "$sfx" "$sfx" >"$canned"
        if ! bash "$REPO_ROOT/tools/dev/run_guest.sh" "$isa" --judge "$canned"; then
            bad; echo "      the judge ($isa) does not see a guest banner behind the [vm0] prefix"; return
        fi
    done
    rm -f "$canned"
    ok
}
par -h "hv: guest banner judge" hv_guest_judge
} # gate rows

# gate-slot: size_microvm_row 20
gate_rows_size_programs_row() {
# What each ring-3 program takes at launch, against tools/lint/size_programs.tsv, and no static over
# 64 KiB without its reason. The canary is the self-test's program with a 1 MiB static. A preset's cell
# (desktop, server) holds its programs to the preset's own lines and the rest to the plain ones; its
# canary drops the preset's lines from a copy of the table, and the server's installer must then fail.
size_programs_row() { # size_programs_row <isa> [preset [canary]]
    local out cfg mk=(make -s) table="" hint="$KCONFIG_CONFIG"
    printf "  %-26s" "program memory: ${2:+$2 }$1${3:+ $3}..."
    if ! out="$(python3 "${REPO_ROOT}/tools/lint/size_budget.py" --self-test 2>&1)"; then
        bad; printf '%s\n' "$out" | sed -n 1,6p | sed 's/^/      /'; return
    fi
    if [ -n "${2:-}" ]; then
        cfg="$AZOS_OUT/build/size-programs-$2-$1.config"
        preset_cell_config "$2" "$1" "$cfg" "$cfg.make" || { bad; echo "      $PRESET_WHY"; return; }
        hint="$cfg"
        mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -s -C "$REPO_ROOT")
        [ "$1" != x86_64 ] || mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" X86_64_KCONFIG="$cfg" make -s -C "$REPO_ROOT")
        if [ "${3:-}" = canary ]; then
            table="$cfg.programs.tsv"
            grep -v "^$1/$2"$'\t' "$REPO_ROOT/tools/lint/size_programs.tsv" >"$table"
            if out="$("${mk[@]}" SIZE_PROGRAMS_TABLE="$table" "size-check-programs-$1" 2>&1)"; then
                bad; echo "      the $2 cell passed without its own lines"
            elif printf '%s\n' "$out" | grep -q "^FAIL (program memory): pkgd: grew from .* on $1/$2, which has no number of its own"; then
                ok; rm -f "$table" "$cfg.make"
            else
                bad; printf '%s\n' "$out" | grep -E "^FAIL|^size_budget|^error|\*\*\*" | sed -n 1,10p | sed 's/^/      /'
                echo "      want: pkgd over the plain $1 number on $1/$2"
            fi
            return
        fi
    elif [ "$1" = x86_64 ]; then
        # The generic cell's x86_64 configuration, as `x86_kbuild` expands it.
        cfg="$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config"
        logged make -s X86_64_DEFCONFIG="$GATE_CELLS/$GATE_DEFC_X86.config" X86_64_KCONFIG="$cfg" "$cfg" \
            || { bad; echo "      no x86_64 configuration ($cfg)"; return; }
    fi
    if out="$("${mk[@]}" "size-check-programs-$1" 2>&1)"; then
        ok; [ -z "${2:-}" ] || rm -f "$cfg.make"
    else
        bad; printf '%s\n' "$out" | grep -E "^FAIL|^size_budget|^error|\*\*\*" | sed -n 1,20p | sed 's/^/      /'
        echo "      a lower number: KCONFIG_CONFIG=$hint make size-update-programs-$1 (a raise also REASON=\"..\")"
    fi
}
ci_row "program memory: riscv64" size_programs_row riscv64
ci_row "program memory: aarch64" size_programs_row aarch64
ci_row "program memory: x86_64" size_programs_row x86_64
ci_row "program memory: server riscv64" size_programs_row riscv64 server
ci_row "program memory: server aarch64" size_programs_row aarch64 server
ci_row "program memory: server x86_64" size_programs_row x86_64 server
ci_row "program memory: desktop riscv64" size_programs_row riscv64 desktop
ci_row "program memory: desktop aarch64" size_programs_row aarch64 desktop
ci_row "program memory: desktop x86_64" size_programs_row x86_64 desktop
ci_row "program memory: server riscv64 canary" size_programs_row riscv64 server canary
} # gate rows

# gate-slot: fresh_tree_row 10
gate_rows_fresh_tree_row() {
# What a clone builds: the desktop and the server, each from a detached worktree of HEAD (no untracked file, no ignored
# one) into an output folder of its own that starts empty, with the test keys tools/dev/wt_prepare.sh makes and the
# third-party trees this checkout fetched (no download). The canary takes kernel/src/main.rs out of the new tree: the
# build must fail on that file, or the row built another tree.
fresh_tree_row() { # fresh_tree_row <isa> [canary]
    local isa="$1" mode="${2:-check}" label="presets: desktop and server from a clean tree ($1)" dir tree preset why="" m sub
    local presets="desktop server" keep="$CI_LOG_DIR/fresh-tree-$1-${2:-check}"
    [ "$mode" = check ] || { label="presets: clean tree canary ($isa)"; presets=desktop; }
    printf "  %-26s" "${label}..."
    mkdir -p "$AZOS_OUT" "$CI_LOG_DIR"
    dir="$(mktemp -d "$AZOS_OUT/fresh-tree-$isa.XXXXXX")" || { bad; echo "      no scratch folder under $AZOS_OUT"; return; }
    tree="$dir/fresh-$isa-$mode"
    git -C "$REPO_ROOT" worktree add -q --detach "$tree" HEAD >"$dir/worktree.log" 2>&1 ||
        why="git worktree add failed: $(sed -n 1p "$dir/worktree.log")"
    while [ -z "$why" ] && read -r m _ _ sub; do
        [ "$m" = 160000 ] && [ -n "$(ls -A "$REPO_ROOT/$sub" 2>/dev/null)" ] || continue
        rmdir "$tree/$sub" 2>/dev/null; ln -s "$REPO_ROOT/$sub" "$tree/$sub" || why="could not lend $sub to the tree"
    done < <(git -C "$REPO_ROOT" ls-files -s third_party)
    [ -n "$why" ] || AZOS_OUT="$dir/prepare" bash "$tree/tools/dev/wt_prepare.sh" "$tree" >"$dir/prepare.log" 2>&1 ||
        why="tools/dev/wt_prepare.sh failed: $(grep -m1 FAILED "$dir/prepare.log")"
    if [ -z "$why" ] && [ "$mode" = canary ]; then
        rm -f "${tree:?}/kernel/src/main.rs" || why="the canary could not take kernel/src/main.rs out"
    fi
    for preset in $presets; do
        [ -z "$why" ] || break
        [ ! -e "$dir/out-$preset" ] || { why="the output folder of $preset was there before its build"; break; }
        ( cd "$tree" && REPO_ROOT="$tree" AZOS_OUT="$dir/out-$preset" \
            preset_cell_build "$preset" "$isa" "$dir/$preset.config" "$dir/$preset.make.log" || { echo "$PRESET_WHY" >"$dir/why"; exit 1; } ) ||
            why="$preset: $(cat "$dir/why" 2>/dev/null)"
    done
    local missing=0
    [ "$mode" = check ] || grep -aq 'src/main\.rs' "$dir/desktop.make.log" 2>/dev/null || missing=1
    rm -rf "${keep:?}"; mkdir -p "$keep"; cp "$dir"/*.log "$keep/" 2>/dev/null
    git -C "$REPO_ROOT" worktree remove --force "$tree" >/dev/null 2>&1 || git -C "$REPO_ROOT" worktree prune
    rm -rf "${dir:?}"
    case "$mode:$missing:$why" in
        check:0:) ok; rm -rf "${keep:?}" ;;
        "canary:0:desktop: make build failed"*) ok; echo "      canary caught: the build reads the tree it made"; rm -rf "${keep:?}" ;;
        canary:0:) bad; echo "      the canary built without kernel/src/main.rs: the row does not build the tree it made" ;;
        canary:1:*) bad; echo "      the canary's build did not fail on kernel/src/main.rs: ${why:-it passed}"; echo "      logs kept: $keep" ;;
        *) bad; echo "      $why"; echo "      logs kept: $keep" ;;
    esac
}
        par -s "presets: clean tree canary (aarch64)" fresh_tree_row aarch64 canary
} # gate rows

# gate-slot: fresh_tree_pb_isa 10
gate_rows_fresh_tree_pb_isa() {
        par -s "presets: desktop and server from a clean tree ($pb_isa)" fresh_tree_row "$pb_isa"
} # gate rows

# gate-slot: host_cfg_row 990
gate_rows_preset_server_nossh_canaries() {
host_job mutant_row "SMT: default follows preset" smt-default-by-preset
host_job mutant_row "preset boot: SSH server awaited with SSHD off canary" preset-boot-sshd-always
host_job mutant_row "preset boot: SSH server started with SSHD off unseen canary" preset-boot-sshd-off-unseen
host_job mutant_row "preset boot: option off written raw canary" preset-cell-off-line-raw
host_job mutant_row "preset boot: server without SSH row dropped canary" preset-boot-nossh-row-dropped
host_job mutant_row "limits: build range check skipped canary" build-ignores-limit-range
} # gate rows
