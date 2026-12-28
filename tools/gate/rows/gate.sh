# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: ktest_row 46
gate_rows_riscv64_user_isa_gate() {
    host_job tools_test_row "userspace: ISA flags rebuild the images" test_user_isa_stamp.py
} # gate rows

# gate-slot: primary_config_applied 10
gate_rows_primary_config_applied() {
primary_config_applied() {
    printf "  %-26s" "primary config applied..."
    local rel="$AZOS_OUT/target/${TARGET:-riscv64imac-unknown-none-elf}/release" sha gen key val
    sha="$(shasum -a 256 "$PRIMARY_CONFIG" | cut -c1-12)"
    gen="$(grep -l "Config SHA-256 prefix: ${sha} " "$rel"/build/azos_limits-*/out/generated.rs 2>/dev/null | sed -n 1p)"
    if [ -z "$gen" ]; then
        bad; echo "      no generated.rs under $rel was built from $PRIMARY_CONFIG ($sha)"; return
    fi
    for key in BOARD_QEMU RAM_SIZE MAX_TASKS; do
        val="$(kconf_val "$PRIMARY_CONFIG" "$key")" || { bad; echo "      CONFIG_$key missing in $PRIMARY_CONFIG"; return; }
        [ "$val" = "y" ] && val="true"
        if ! grep -qE "^pub const ${key}: [a-z0-9]+ = ${val};$" "$gen"; then
            bad; echo "      $gen does not carry ${key} = ${val} from $PRIMARY_CONFIG"; return
        fi
    done
    ok
}
} # gate rows

# gate-slot: aarch64_config_applied 10
gate_rows_aarch64_config_applied() {
aarch64_config_applied() {
    printf "  %-26s" "aarch64 config applied..."
    local rel="$AZOS_OUT/target/aarch64-unknown-none-softfloat/release" sha gen key val
    sha="$(shasum -a 256 "$AARCH64_CONFIG" | cut -c1-12)"
    gen="$(grep -l "Config SHA-256 prefix: ${sha} " "$rel"/build/azos_limits-*/out/generated.rs 2>/dev/null | sed -n 1p)"
    if [ -z "$gen" ]; then
        bad; echo "      no generated.rs under $rel was built from $AARCH64_CONFIG ($sha)"; return
    fi
    for key in ARCH_AARCH64 USER_STACK_SIZE_KB; do
        val="$(kconf_val "$AARCH64_CONFIG" "$key")" || { bad; echo "      CONFIG_$key missing in $AARCH64_CONFIG"; return; }
        [ "$val" = "y" ] && val="true"
        if ! grep -qE "^pub const ${key}: [a-z0-9]+ = ${val};$" "$gen"; then
            bad; echo "      $gen does not carry ${key} = ${val} from $AARCH64_CONFIG"; return
        fi
    done
    ok
}
} # gate rows

# gate-slot: gate_rows_manifest 10
gate_rows_gate_rows_manifest() {
# Every row's key has a line in tools/gate/rows/*.tsv (its tier and the paths it
# depends on, for `make check1`), and no line names a row that is gone. A
# row's deps cover what it demonstrably reads (gate_rows.py --check-deps: its
# host suite and that suite's crates, the scripts and fixtures it names, the
# programs of the image it boots, the optional crates and test-hook files of
# its features, the files that print its markers): a row whose deps missed
# its source was never picked for a change to it (the bench row and
# crates/lib/bench). The row runs the tool's canaries first.
if ci_row_begin "gate rows manifest"; then
printf "  %-26s" "gate rows manifest..."
if grm_out="$(python3 "${REPO_ROOT}/tools/gate/gate_rows.py" --self-test 2>&1)" \
   && grm_out="$(python3 "${REPO_ROOT}/tools/gate/gate_rows.py" --check 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$grm_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: micro_libsys_typed_on_rv32 10
gate_rows_micro_libsys_typed_on_rv32() {
# AzOS-micro (strategic plan, phase 8): the riscv32 M-mode image builds from
# the micro defconfig with the topology signed by the test key, and a warning
# fails the row as it fails the kernel builds. It boots nowhere here (the QEMU
# rv32+PMP row is the testing week's); micro-tests, below, run the kernel's
# decisions on the host.
# The typed libsys modules build on riscv32 too (one API for every domain).
if ci_row_begin "micro: libsys typed on rv32"; then
printf "  %-26s" "micro: libsys typed on rv32..."
if rv32_out="$(make libsys-rv32-check 2>&1)"; then
    if printf '%s\n' "$rv32_out" | grep -E "^warning:" | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]"; then
        bad; printf '%s\n' "$rv32_out" | grep -E "^warning:" -A4 | sed -n 1,20p | sed 's/^/      /'
    else
        ok
    fi
else
    bad; printf '%s\n' "$rv32_out" | grep -A6 '^error' | sed -n 1,40p | sed 's/^/      /'
fi
fi; ci_row_end

if ci_row_begin "micro: make micro"; then
printf "  %-26s" "micro: make micro..."
if micro_out="$(make micro 2>&1)"; then
    if printf '%s\n' "$micro_out" | grep -E "^warning:" | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]"; then
        bad; printf '%s\n' "$micro_out" | grep -E "^warning:" -A4 | sed -n 1,20p | sed 's/^/      /'
    else
        ok
    fi
else
    bad; printf '%s\n' "$micro_out" | grep -A6 '^error' | sed -n 1,40p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: x86_64_make_check 10
gate_rows_x86_64_make_check() {
# The x86_64 skeleton type-checks the kernel through the arch contract only:
# there the facade exports arch-api's traits and `ARCH`, not the ISA modules.
# Shared code that names a module (`azos_arch::cpu::hart_id()`) still builds
# for riscv64 and aarch64, whose facades re-export those modules, and the arch
# cfg lint does not see it (it is not a cfg). The per-hart
# loopback guard did exactly that, and only `make ARCH=x86_64 check` failed.
if ci_row_begin "x86_64: make check"; then
printf "  %-26s" "x86_64: make check..."
# Warnings fail it as they fail every riscv64/aarch64 `build` row below (same
# filter: a build script's `warning: <pkg>@<version>:` line is information).
# It only checked for errors before, and four x86_64-only
# warnings had piled up unseen.
if x86_out="$(make ARCH=x86_64 check 2>&1)"; then
    if printf '%s\n' "$x86_out" | grep -E "^warning:" \
         | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]"; then
        bad; printf '%s\n' "$x86_out" | grep -E "^warning:" -A4 \
          | grep -vE "^warning: [A-Za-z0-9_-]+@[0-9]" | sed -n 1,20p | sed 's/^/      /'
    else
        ok
    fi
else
    bad; printf '%s\n' "$x86_out" | grep -A6 '^error' | sed -n 1,40p | sed 's/^/      /'
fi
fi; ci_row_end

# The microvm cell (config/defconfigs/microvm-sbc-<isa>-dev+qemu.config): a
# virtual machine's kernel, with no A/B slots, no Linux personality, no board
# I/O and no physical-hardware driver, type-checks on every ISA with zero
# warnings (what it leaves out: tools/lint/profile_cut_lint.py --cut microvm).
microvm_check_row() { # microvm_check_row <isa>
    local out
    printf "  %-26s" "microvm: make check ($1)..."
    if out="$(make ARCH="$1" CHECK_PRESET=microvm check 2>&1)"; then
        if printf '%s\n' "$out" | grep -E "^warning:" \
             | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]|prod pubkey|future version of Rust"; then
            bad; printf '%s\n' "$out" | grep -E "^warning:" -A4 | sed -n 1,20p | sed 's/^/      /'
        else
            ok
        fi
    else
        bad; printf '%s\n' "$out" | grep -A6 '^error' | sed -n 1,40p | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: microvm_make_check_mv_isa 10
gate_rows_microvm_make_check_mv_isa() {
    ci_row "microvm: make check ($mv_isa)" microvm_check_row "$mv_isa"
} # gate rows

# gate-slot: size_microvm_row 10
gate_rows_size_microvm_row() {
# Its size budget (`make size-check-microvm`: the x86_64 and aarch64 kernels
# against their lines in tools/lint/size_budget.tsv; a commit that moves them
# runs `make size-update-microvm REASON=..`).
size_microvm_row() {
    local out
    printf "  %-26s" "size budget: microvm..."
    if out="$(make size-check-microvm 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | grep -E "FAIL|stale|^error|\*\*\*" | sed -n 1,10p | sed 's/^/      /'
    fi
}
ci_row "size budget: microvm" size_microvm_row
# The sealed system image (`make size-check-sysimage`: SYSIMG.ELF of the
# riscv64 development system with SHARED_SYSIMAGE on, label riscv64-sysimage).
size_sysimage_row() {
    local out
    printf "  %-26s" "size budget: sysimage..."
    if out="$(make size-check-sysimage 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | grep -E "FAIL|stale|^error|\*\*\*|failed" | sed -n 1,10p | sed 's/^/      /'
    fi
}
ci_row "size budget: sysimage" size_sysimage_row
# The native kernels carry no personality (`make native-not-unix`: the microvm
# cells above and riscv64's, against tools/lint/native_not_unix.tsv): no signal
# tables, no fork copy, no foreign family, no devfs, by symbol and by data
# bytes; the robot dev cell (PERSONALITY_LINUX and PERSONALITY_FOREIGN on) shows every
# marker, so a 0 is the code's absence.
native_not_unix_row() {
    local out
    printf "  %-26s" "native: not unix..."
    if out="$(make native-not-unix 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | grep -E "native_not_unix|^  |^error|\*\*\*" | sed -n 1,12p | sed 's/^/      /'
    fi
}
ci_row "native: not unix" native_not_unix_row
} # gate rows

# gate-slot: default_qemu 10
gate_rows_default_qemu() {
build       "default (QEMU)"      --release
build       "qemu"                --release
} # gate rows

# gate-slot: no_ml 10
gate_rows_no_ml() {
build       "no-ml"               --release --select "$NO_ML_SELECT"
build       "rvv"                 --release --select CONFIG_RV_V_PROBE=y
build       "net-smoke"           --release --select net-smoke
build       "dhcp-smoke"          --release --select dhcp-smoke
# Secure-boot policy is fixed at compile time, so if this feature
# is not built in CI it can break with nobody noticing — exactly the way
# esp32c3 rotted.
build       "secure-boot-enforced" --release --select secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y
build       "link-provisioning-enforced" --release --select use-robot,link-provisioning-enforced
build       "reflex-smoke"        --release --select reflex-smoke
build       "envelope-smoke"      --release --select envelope-smoke
build       "geofence-smoke"      --release --select geofence-smoke
build       "console-splice-smoke" --release --select console-splice-smoke
# The refusal canary is its own feature (never part of `qemu`), so it has to be
# built here or it rots unseen: see the "topology: infeasible deadlines" row.
build       "deadline-refusal-canary" --release --select deadline-refusal-canary
# Same reason as the row above: a canary feature that is never BUILT here rots
# unseen, and this one is the only thing in the gate that observes the frame
# budget refusing anything.
build       "mem-quota-canary"  --release --select mem-quota-canary
build       "mem-locked-smoke"  --release --select mem-locked-smoke
build       "mem-locked-canary" --release --select mem-locked-canary
build       "user-stack-request-canary" --release --select user-stack-request-canary
build       "mem-locked-refusal-canary" --release --select mem-locked-refusal-canary
build       "mem-admission-canary" --release --select mem-admission-canary
build       "disk-part-row"     --release --select disk-part-row
build       "deadline-hart-canary" --release --select deadline-hart-canary
build       "dma-contig-canary"   --release --select dma-contig-canary
build       "companion-lies-smoke"    --release --select companion-lies-smoke
build       "actuation-smoke"     --release --select actuation-smoke
build       "reflex+actuation"    --release --select reflex-smoke,actuation-smoke
# Shootdown probe and its canary (see the "tlb: stale access" rows).
build       "tlb-smoke"           --release --select tlb-smoke
build       "tlb-local-only"      --release --select tlb-smoke,tlb-local-only
build       "tlb-bound-canary"    --release --select tlb-smoke,tlb-bound-canary
# The page-table free check's canary (see the "mm: canary" row).
build       "exit-satp-canary"    --release --select exit-satp-canary
build       "sup-smoke"           --release --select sup-smoke
# DRIVER_SWAP is off in every defconfig: its kernel path builds only here.
build       "driver-swap"         --release --select driver-swap
# The kernel supervisor's canary: built here so it cannot rot; booted by hand
# (the `rt7: driver contained` row must fail with it).
build       "sup-canary"          --release --select sup-canary

# ipc-census is load-bearing diagnostics: the userspace-IPC scenario's
# comment prescribes it as the wedge-reproduction recipe, so it must
# stay inside the cold-cache warnings gate or it rots silently.
build       "ipc-census"          --release --select ipc-census
# The motor-command watchdog record row (`rt_watchdog_record_row`)
# and its canary.
build       "rtwd-window-smoke"   --release --select rtwd-window-smoke
build       "rtwd-record-canary"  --release --select rtwd-window-smoke,rtwd-record-canary
# The supervisor over what the topology starts (`supall_row`) and its
# canary.
build       "supall-smoke"        --release --select supall-smoke
build       "supall-canary"       --release --select supall-smoke,supall-canary
# The "behavior ARP sleeps" rows boot `arp-timing` on both ISAs.
build       "arp-timing"          --release --select arp-timing
# The display features `make config` offers (DRV_DISPLAY_RAMFB,
# DRV_DISPLAY_HDMI in userspace/services/compositor/Kconfig.display). No row boots either; building
# them here is what keeps the options from rotting unseen.
build       "ramfb"               --release --select ramfb,fb-console,fb-panic-screen
build       "hdmi"                --release --select starfive,hdmi
# The acquisition-stamp smoke and its frozen-stamp canary
# (the ktest `sensors_imu_stamped_at_acquisition` boots both, on both ISAs:
# rows `ktest (rv|arm)` and `ktest IMU frozen-stamp canary (rv|arm)`).
build       "sensor-ts-smoke"     --release --select sensor-ts-smoke
build       "sensor-ts-freeze"    --release --select sensor-ts-freeze
} # gate rows

# gate-slot: aarch64_crate_armv8_5 10
gate_rows_aarch64_crate_armv8_5() {
# ── aarch64: the port stays alive only because these rows exist ─────────────
#
# The parked-architecture notes said it plainly before this crate moved into the
# workspace: "the CI gate entry is what decides whether the work is still alive
# in six months; without a gate, the esp32c3 history repeats" — an architecture
# that rotted parked for months. So: it builds for its real target, and its pure
# halves are tested on the host, on every run.
#
# This crate row builds `aarch64-unknown-none` (hard-float), the KERNEL
# `aarch64-unknown-none-softfloat` (see "The KERNEL on aarch64" below): the
# crate must build warning-free for both. No code of its own depends on NEON
# being in the target (`dot_f32` is the scalar loop).
if ci_row_begin "aarch64 crate (ARMv8.5)"; then
printf "  %-26s" "aarch64 crate (ARMv8.5)..."
if aarch_out="$(RUSTFLAGS="" KCONFIG_CONFIG="$AARCH64_CONFIG" "$CARGO" build --release --target aarch64-unknown-none \
        -p azos_arch_aarch64 --config "build.rustflags=[]" 2>&1)" \
   && ! printf '%s\n' "$aarch_out" | qgrep -qE "^(error|warning)"; then
    ok
else
    bad; printf '%s\n' "$aarch_out" | grep -E "^(error|warning)" | head -5
fi
fi; ci_row_end
} # gate rows

# gate-slot: trap_size_row 10
gate_rows_trap_size_row() {
trap_size_row() { # trap_size_row <label> <elf> <symbol-suffix>=<bytes>...
    local label="$1" elf="$2"; shift 2
    printf "  %-26s" "${label}..."
    if [ ! -f "$elf" ]; then bad; echo "      not built: $elf"; return; fi
    local nmtool syms pin sym want got fail=0 report=""
    nmtool="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
    if ! syms="$("$nmtool" -S --defined-only "$elf" 2>/dev/null | awk '$3 ~ /^[tT]$/ {print $4, $2}')" \
       || [ -z "$syms" ]; then
        bad; echo "      no symbols read from $elf ($nmtool)"; return
    fi
    for pin in "$@"; do
        sym="${pin%=*}"; want="${pin#*=}"
        got="$(awk -v s="$sym" \
            '{ n = length($1); m = length(s); if (n >= m && substr($1, n - m + 1) == s) { print $2; exit } }' <<<"$syms")"
        if [ -z "$got" ]; then
            fail=1; report="$report      $sym: no such text symbol\n"; continue
        fi
        got=$((16#$got))
        if [ "$got" -gt $((want + TRAP_SIZE_SLACK)) ] || [ "$got" -lt $((want - TRAP_SIZE_SLACK)) ]; then
            fail=1; report="$report      $sym: $got B, pinned at $want B +/- $TRAP_SIZE_SLACK\n"
        else
            report="$report      $sym: $got B (pinned $want)\n"
        fi
    done
    if [ "$fail" = 0 ]; then ok; else bad; fi
    printf '%b' "$report"
}
# Re-pinned: block A (c44e9b85) moved both trap
# paths and the row was already red on main (aarch64 1356 B; riscv64
# trap_handler 54 B, handle_ecall 568 B, then 582 with NRCPUS). vsbench
# -icount syscall-floor did not move: 180 riscv64, 152 aarch64.
# Re-pinned 1356 -> 1256 (FX4): 4319c92f (QSBR) moved the interrupt arm
# out of line (`irq_arm`, #[inline(never)], so the syscall path's frame does
# not carry the IRQ boundary guard) and added the exception boundary guard
# inline. Measured on 056b16a1: 1256 B as is, 1460 B with `irq_arm` forced
# inline; svc_dispatch unchanged at 488 and both guards still in the path.
# Re-pinned in the trap-generic front: the syscall flow is written once
# (crates/core/syscall/src/trap/syscall.rs) and `svc_dispatch` is gone; the second pin is
# now `aarch64_native_svc`, the extern wrapper that instantiates the flow for
# this ISA (the generic dispatch is a const-generic symbol with no stable
# suffix). Measured on the configured aarch64 kernel: aarch64_trap_entry 816 B,
# aarch64_native_svc 804 B (aarch64_fast_ipc_svc 740 B).
# Re-pinned in fx-arm (S6) 816 -> 1360 and 804 -> 1172 (aarch64_fast_ipc_svc
# 740 -> 1092, not pinned). Measured on the gate's own kernel (base features of
# qemu-aarch64.config). The syscall flow now counts every entry in the running
# Domain by case, inline (`Kernel::count_entry`: task slot, domain, atomic add):
# compiling it out gives 1200 and 1012, so it is 160 B of each symbol. The rest
# of the growth (208 B / 384 B) was not bisected (the repo is one commit); the
# entry holds the seccomp verdict, the guards and the exec/signal tail inline.
# `dispatch` is still out of line and the frame is 0x90 B.
# Re-pinned at the gate switch (kconfig-f3f4: the gate's kernel is the generic
# cell, generic-sbc-aarch64-dev+qemu+linux+gui) 1360 -> 1032 and 1172 -> 984.
# Measured on the gate's own kernel (base features of that qemu-aarch64.config,
# no --features). The robot cell's kernel (qemu-aarch64-robot.config) measures
# 1384 and 1204, inside the old pins: the difference is what `use-robot`
# compiles into the path (not bisected). This row watches the gate's kernel.
ci_row "aarch64: trap path size" trap_size_row "aarch64: trap path size" "$A64_KERNEL" aarch64_trap_entry=1032 aarch64_native_svc=984
} # gate rows

# gate-slot: kaslr_row 10
gate_rows_kaslr_row() {
# ── Virtual KASLR (Kconfig KASLR, every ISA) ────────────────────────────────
#
# KASLR defaults to probe on every build type, development included, and to
# require on SECURITY_HARDENED and certifiable builds. The rows still build
# their own images so each one states its policy: tools/image/kaslr_image.sh (the
# defconfig plus CONFIG_KASLR_PROBE=y for `slid`, or CONFIG_KASLR_NEVER=y for
# `plain`, a private config and target directory; the `plain` rows set n by
# hand, as no defconfig does) and boot each four times with
# tools/gate/kaslr_boot_row.sh, which wants a `[KASLR] image slid to 0x..` line, the
# image mapped at that base, the RAM-map alias of its text read-only and of
# its data unmapped, the early boot run to its end, and the bases of the boots
# not all equal. The `plain` row is the
# canary: an image built with KASLR n must read as unslid, AND the slid judge
# must REJECT it (a judge that passes an image that does nothing is a row that
# passes without looking). Canary by hand (reverted): `shared::relocate_image`
# in kaslr_boot returning before the walk makes every slid row FAIL (the boot
# stops at the first pointer it follows); a fixed `seed()` makes the
# "bases not all equal" check FAIL.
kaslr_row() { # kaslr_row <riscv64|aarch64|x86_64> <slid|plain>
    local isa="$1" mode="$2" label="kaslr: $2 ($1)" img out
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/kaslr-$isa-$mode.out"
    if ! img="$("$REPO_ROOT/tools/image/kaslr_image.sh" "$isa" "$mode" 2>"$out.build")"; then
        bad; echo "      the $isa $mode image did not build — log kept: $out.build"; return
    fi
    par_ready
    if ! KASLR_LOG_DIR="$CI_LOG_DIR" "$REPO_ROOT/tools/gate/kaslr_boot_row.sh" "$isa" "$img" "$mode" >"$out" 2>&1; then
        bad; sed 's/^/      /' "$out"; return
    fi
    if [ "$mode" = plain ] \
       && KASLR_LOG_DIR="$CI_LOG_DIR" "$REPO_ROOT/tools/gate/kaslr_boot_row.sh" "$isa" "$img" slid 2 >"$out.canary" 2>&1; then
        bad; echo "      canary did not bite: the slid judge accepted an image that does not slide"; return
    fi
    ok; rm -f "$out" "$out.build" "$out.canary"
}
} # gate rows

# gate-slot: kaslr_slid_kaslr_isa 10
gate_rows_kaslr_slid_kaslr_isa() {
    par "kaslr: slid ($kaslr_isa)"  kaslr_row "$kaslr_isa" slid
    par "kaslr: plain ($kaslr_isa)" kaslr_row "$kaslr_isa" plain
} # gate rows

# gate-slot: sysimage_row 10
gate_rows_sysimage_row() {
# ── The sealed system image (Kconfig SHARED_SYSIMAGE) ───────────────────
#
# tools/image/sysimage_system.sh builds the QEMU development system with the
# option on; tools/gate/sysimage_boot_row.sh boots it: `shared` wants the image
# sealed, two clients reading back the same frames at the window, no program
# fault and the user shell; `tampered` flips a byte of SYSIMG.ELF on a copy of
# the volume and wants it refused by its digest and a client refused by name.
# `std` wants two programs on std over one STDIMG.ELF and says how many pages each
# keeps of its own against its static build; `std-tampered` flips a byte of that file:
# its clients are refused and the programs of the other image run. `std-missing` deletes that file: the installer and a
# typed program are refused by name and the shell goes on; `missing-unrecorded`, its canary, records no refusal.
# `places` boots twice: the images have one place for every program of a boot and another in
# the next one; `fixed` is its canary, where the draw is the same word each time.
# `writable-calls` is the canary of what `shared` asks of the pages the image calls its clients through: the loader does not seal them.
# `late-desktop` and `late-server` are Hardened presets whose seed comes after the boot sources were asked; in `unseeded-server`,
# their canary, it never comes.
# `memory` reads the free pages of the machine with four programs on std alive, on this system and on the same one with every
# program static: over the image they must take fewer. `memory-static` is its canary, the static system in both places.
# The host rows (`sysimage:` canaries, sched-wake-tests) hold the checks the
# canaries break.
sysimage_row() { # sysimage_row <riscv64|aarch64|x86_64> <shared|tampered|unrecorded|std|std-tampered|std-missing|missing-unrecorded|places|fixed|writable-calls|memory|memory-static|late-desktop|late-server|unseeded-server>
    local isa="$1" mode="$2" label="sysimage: $2 boot ($1)" paths static="" out logs append="" want=0 preset="" system
    [ "$mode" = unrecorded ] && { mode=tampered; append="canary=sysimage-unrecorded"; want=1; label="sysimage: unrecorded refusal canary ($1)"; }
    [ "$mode" = missing-unrecorded ] && { mode=std-missing; append="canary=sysimage-unrecorded"; want=1; label="sysimage: unrecorded missing image canary ($1)"; }
    [ "$mode" = std-missing ] && label="sysimage: std image missing boot ($1)"
    [ "$mode" = places ] && label="sysimage: image moves each boot ($1)"
    [ "$mode" = fixed ] && { mode=places; append="canary=sysimage-place-fixed"; want=2; label="sysimage: fixed place canary ($1)"; }
    [ "$mode" = writable-calls ] && { mode=shared; append="canary=sysimage-calls-writable"; want=4; label="sysimage: writable calls canary ($1)"; }
    [ "$mode" = memory ] && label="sysimage: four programs take fewer pages ($1)"
    [ "$mode" = memory-static ] && { mode=memory; want=5; label="sysimage: no page saved canary ($1)"; }
    case "$mode" in
        late-*) preset="${mode#late-}"; mode=late-seed; label="sysimage: late seed, $preset ($isa)" ;;
        unseeded-*) preset="${mode#unseeded-}"; mode=late-seed; append="canary=entropy-cpu-skip"; want=3; label="sysimage: seed that never comes canary ($isa)" ;;
    esac
    system="$AZOS_OUT/sysimg-system-$isa${preset:+-$preset}"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/sysimage-$isa-$2.out"; logs="$CI_LOG_DIR/sysimage-$isa-$2"
    if ! paths="$("$REPO_ROOT/tools/image/sysimage_system.sh" "$isa" "$system" $preset 2>"$out.build")"; then
        bad; echo "      the $isa system did not build: log kept: $out.build"; return
    fi
    if [ "$mode" = memory ] && ! static="$("$REPO_ROOT/tools/image/sysimage_system.sh" "$isa" "$system-static" static 2>>"$out.build")"; then
        bad; echo "      the static $isa system did not build: log kept: $out.build"; return
    fi
    [ "$want" = 5 ] && paths="$static"
    par_ready
    # A preset has more memory than the row's default, and more to start.
    [ -z "$preset" ] || local -x SYSIMG_WAIT_S=480 SYSIMG_RAM="$(kconf_val "$system/sysimage.config" RAM_SIZE)M"
    SYSIMG_CLIENTS="$system/build/sysimg/$isa/clients.tsv" SYSIMG_STATIC="$static" \
        SYSIMG_APPEND="$append" SYSIMG_LOG_DIR="$logs" "$REPO_ROOT/tools/gate/sysimage_boot_row.sh" "$isa" $paths "$mode" >"$out" 2>&1
    local rc=$?
    if [ "$want" = 0 ] && [ "$rc" != 0 ]; then bad; sed 's/^/      /' "$out"; return; fi
    if [ "$want" = 1 ] && ! grep -q 'left no decision record' "$out"; then
        bad; echo "      canary did not bite: a refusal with no record passed"; return
    fi
    if [ "$want" = 2 ] && [ "$(grep -c 'is at the same place in every boot' "$out")" != 2 ]; then
        bad; echo "      canary did not bite:"; sed 's/^/      /' "$out"; return
    fi
    if [ "$want" = 3 ] && ! { [ "$rc" = 1 ] && grep -q 'a client or an image was refused' "$out"; }; then
        bad; echo "      canary did not bite: with no seed the images were not refused"; sed 's/^/      /' "$out"; return
    fi
    if [ "$want" = 4 ] && ! { [ "$(grep -c '^sysimage row' "$out")" = 1 ] && grep -q 'a client can write the addresses its image calls it at: .*WRITABLE' "$out"; }; then
        bad; echo "      canary did not bite: writable calls passed, or something else failed"; sed 's/^/      /' "$out"; return
    fi
    if [ "$want" = 5 ] && ! grep -q 'four programs do not save half of the' "$out"; then
        bad; echo "      canary did not bite: a system that saves no page passed"; sed 's/^/      /' "$out"; return
    fi
    ok; [ "$want" != 0 ] || grep -E '^[^:]*: [0-9]+ pages of its own|^pages free|^one cat takes' "$out" | sed 's/^/      /'
    rm -rf "${logs:?}"
    rm -f "$out" "$out.build"
}
par "sysimage: shared boot (riscv64)" sysimage_row riscv64 shared
par "sysimage: tampered boot (riscv64)" sysimage_row riscv64 tampered
par "sysimage: unrecorded refusal canary (riscv64)" sysimage_row riscv64 unrecorded
par "sysimage: shared boot (aarch64)" sysimage_row aarch64 shared
par "sysimage: tampered boot (aarch64)" sysimage_row aarch64 tampered
par "sysimage: std boot (aarch64)" sysimage_row aarch64 std
par "sysimage: std-tampered boot (aarch64)" sysimage_row aarch64 std-tampered
par "sysimage: std boot (riscv64)" sysimage_row riscv64 std
par "sysimage: std-tampered boot (riscv64)" sysimage_row riscv64 std-tampered
par "sysimage: std image missing boot (riscv64)" sysimage_row riscv64 std-missing
par "sysimage: std image missing boot (aarch64)" sysimage_row aarch64 std-missing
par "sysimage: std image missing boot (x86_64)" sysimage_row x86_64 std-missing
par "sysimage: unrecorded missing image canary (aarch64)" sysimage_row aarch64 missing-unrecorded
par "sysimage: shared boot (x86_64)" sysimage_row x86_64 shared
par "sysimage: std boot (x86_64)" sysimage_row x86_64 std
par "sysimage: std-tampered boot (x86_64)" sysimage_row x86_64 std-tampered
par "sysimage: tampered boot (x86_64)" sysimage_row x86_64 tampered
par "sysimage: image moves each boot (riscv64)" sysimage_row riscv64 places
par "sysimage: image moves each boot (aarch64)" sysimage_row aarch64 places
par "sysimage: image moves each boot (x86_64)" sysimage_row x86_64 places
par "sysimage: fixed place canary (aarch64)" sysimage_row aarch64 fixed
par "sysimage: writable calls canary (aarch64)" sysimage_row aarch64 writable-calls
par "sysimage: four programs take fewer pages (riscv64)" sysimage_row riscv64 memory
par "sysimage: four programs take fewer pages (aarch64)" sysimage_row aarch64 memory
par "sysimage: four programs take fewer pages (x86_64)" sysimage_row x86_64 memory
par "sysimage: no page saved canary (aarch64)" sysimage_row aarch64 memory-static
par "sysimage: late seed, desktop (riscv64)" sysimage_row riscv64 late-desktop
par "sysimage: late seed, desktop (aarch64)" sysimage_row aarch64 late-desktop
par "sysimage: late seed, desktop (x86_64)" sysimage_row x86_64 late-desktop
par "sysimage: late seed, server (riscv64)" sysimage_row riscv64 late-server
par "sysimage: late seed, server (aarch64)" sysimage_row aarch64 late-server
par "sysimage: late seed, server (x86_64)" sysimage_row x86_64 late-server
par "sysimage: seed that never comes canary (aarch64)" sysimage_row aarch64 unseeded-server
} # gate rows

# gate-slot: host_cfg_row 31
gate_rows_sysimage_pick_canaries() {
# After the slot that defines mutant_row.
host_job mutant_row "native: guest term canary" native-guest-word-returns
host_job mutant_row "native: child wait term canary" native-wait-word-returns
host_job mutant_row "native: Unix verb canary" native-unix-verb-returns
host_job mutant_row "gate: a TPM row without the bus tap canary" tpm-row-untapped
host_job mutant_row "gate: the saved TPM state's helper left out canary" tpm-state-helper-unplaced
host_job mutant_row "sysimage: first image served canary" sysimage-first-served
host_job mutant_row "sysimage: other image lent canary" sysimage-other-lent
host_job mutant_row "sysimage: straddling segment canary" sysimage-straddler-loads
host_job mutant_row "sysimage: word in the window canary" sysimage-linked-range-unasked
host_job mutant_row "sysimage: place not required canary" sysimage-require-ignored
host_job mutant_row "sysimage: client without calls canary" sysimage-calls-optional
host_job mutant_row "sysimage: calls not in the file canary" sysimage-calls-unfilled
host_job mutant_row "sysimage: calls at their linked place canary" sysimage-calls-unmoved
host_job mutant_row "sysimage: calls forgotten by the loader canary" sysimage-calls-dropped
host_job mutant_row "sysimage: calls in two segments canary" sysimage-calls-two-segments
host_job mutant_row "sysimage: word names program canary" sysimage-word-names-program
host_job mutant_row "sysimage: upcall not code canary" sysimage-upcall-anywhere
host_job mutant_row "sysimage: upcall into image canary" sysimage-upcall-into-image
host_job mutant_row "sysimage: upcall unmoved canary" sysimage-upcall-unmoved
host_job mutant_row "sysimage: upcall missing canary" sysimage-upcall-missing
host_job mutant_row "sysimage: upcall table short canary" sysimage-upcall-table-short
host_job mutant_row "sysimage: upcalls share page canary" sysimage-upcalls-share-page
host_job mutant_row "sysimage: upcall table length canary" sysimage-upcall-table-length
host_job mutant_row "sysimage: data behind upcalls canary" sysimage-data-behind-upcalls
host_job mutant_row "vdso: base in one range canary" vdso-base-first-range-only
host_job mutant_row "vdso: base into sealed page canary" vdso-base-into-sealed
host_job mutant_row "loader: no vDSO word canary" native-without-vdso-word
host_job mutant_row "loader: vDSO word unasked canary" vdso-word-not-asked
host_job mutant_row "loader: vDSO word elsewhere canary" vdso-word-of-another-place
host_job mutant_row "loader: old build as bad image canary" old-build-as-bad-image
host_job mutant_row "loader: old build refused plain canary" old-build-refused-plain
host_job mutant_row "loader: old build exec plain canary" old-build-exec-plain
host_job mutant_row "loader: old build unnamed canary" old-build-unnamed
host_job mutant_row "loader: old build autorun canary" old-build-autorun-unnamed
host_job mutant_row "vdso: word against itself canary" vdso-word-against-itself
host_job mutant_row "sysimage: vDSO word writable canary" sysimage-vdso-word-writable
host_job mutant_row "sysimage: only RELRO sealed canary" seal-first-range-only
host_job mutant_row "loader: missing page sealed canary" seal-missing-page-passes
host_job mutant_row "loader: zeroed pages over a seal canary" zero-run-over-seal
host_job mutant_row "loader: stack record dropped canary" stack-record-dropped
host_job mutant_row "loader: stack taken, record kept canary" stack-take-keeps-record
host_job mutant_row "loader: stack take stops at a page canary" stack-take-stops-at-a-page-there
host_job mutant_row "loader: real-time stack lazy canary" stack-lazy-for-realtime
host_job mutant_row "loader: real-time entry skips the stack canary" rt-entry-stack-skipped
host_job mutant_row "loader: exec stack unbacked canary" exec-stack-unbacked
host_job host_feature_row "sysimage: image without memory keeps nothing" syscall-tests sysimage short_image_keeps_nothing
host_job mutant_row "sysimage: refused image keeps frames canary" sealed-draft-leaked
host_job mutant_row "sysimage: slots taken one by one canary" sealed-slots-one-by-one
host_job mutant_row "sysimage: parts kept apart canary" sysimage-parts-kept-apart
host_job mutant_row "sysimage: staging shortage reported missing canary" sysimage-staging-missing
host_job mutant_row "sysimage: sealing shortage reported missing canary" sysimage-seal-missing
} # gate rows

# gate-slot: hyp_f11_lanes_split_fgt_arm 20
gate_rows_hyp_cost_selftest_row() {
# The tool's own canaries, on made-up logs (no QEMU).
hyp_cost_selftest_row() { # <label>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    local out
    if out="$(python3 -BI "${REPO_ROOT}/tools/bench/hyp_cost_selftest.py" 2>&1 && \
              python3 -BI "${REPO_ROOT}/tests/host/gate-tools-tests/test_hyp_cost_build.py" 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | sed 's/^/      /'
    fi
}
host_job hyp_cost_selftest_row "hyp: F11 cost tool self-test"
} # gate rows

# gate-slot: hyp_monitor_row_2 10
gate_rows_hyp_monitor_row_2() {
    HYP_APPEND="$app" HYP_WAIT="${HYP_WAIT:-refused: |AzOS Rust kernel booted}" \
        hyp_monitor_row "$label" "hyp-monitor-row" "$want" "$marker"
} # gate rows

# gate-slot: sup_row 20
gate_rows_tools_test_rows() {
# A python test of the gate's own shell, run on stubs (no QEMU), and the lint of the test image bindings.
tools_test_row() { # <label> <test file under tests/host/gate-tools-tests>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    local out
    if out="$(python3 -BI "${REPO_ROOT}/tests/host/gate-tools-tests/$2" 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | sed -n 1,12p | sed 's/^/      /'
    fi
}
test_image_bindings_row() { # <label>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    local out
    if out="$(python3 -BI "${REPO_ROOT}/tools/lint/test_image_lint.py" --self-test 2>&1 && python3 -BI "${REPO_ROOT}/tools/lint/test_image_lint.py" 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | sed -n 1,12p | sed 's/^/      /'
    fi
}
host_job tools_test_row "userspace: supervisor restart window, table order" test_sup_window_table.py
host_job tools_test_row "platform: raspi3b RAM line follows the ceiling" test_fw_ram_markers.py
host_job tools_test_row "reclaim: boot refusal stops polling" test_reclaim_row.py
host_job tools_test_row "mm: host group row refuses a red run" test_host_group_row.py
host_job tools_test_row "mm: granule ipctest verdicts" test_granule_ipctest.py
host_job tools_test_row "gate: server and desktop cells assemble and have their rows" test_skeleton_cells.py
host_job tools_test_row "gate: stack chain follows the syscall table" test_stack_chain_tables.py
host_job tools_test_row "gate: qemu launchers, accelerator tag" test_qemu_x86.py
host_job tools_test_row "gate: rows built in lanes, one verdict" test_gate_lanes.py
host_job tools_test_row "gate: a ktest row is no pass on skipped CPUs or an absent feature" test_ktest_prereq.py
host_job tools_test_row "gate: x86 watchdog and asym canary verdicts" test_x86_rows.py
host_job tools_test_row "gate: a rows run has the image table of every kernel its rows build" test_row_kernels.py
host_job tools_test_row "gate: an AMD-Vi row asks QEMU for DMA remapping" test_amd_vi_skip.py
host_job tools_test_row "gate: ARM boot inputs" test_arm_boot_inputs.py
host_job tools_test_row "gate: package and durability fixtures" test_boot_fixtures.py
host_job tools_test_row "gate: agent power fixture" test_agent_power.py
host_job tools_test_row "gate: an aarch64 abitest boot forgives no failure" test_abitest_verdict.py
host_job tools_test_row "gate: a closed layer skips its rows, an open one runs them" test_layer_skips.py
host_job tools_test_row "gate: a failed build shows its error and its log" test_build_log.py
host_job tools_test_row "gate: the tiers run the accepted python interpreter" test_gate_tier_python.py
host_job tools_test_row "gate: a missing host tool stops the gate before its first build" test_preflight.py
host_job tools_test_row "gate: what a person reads on the screen and answers" test_screen_row.py
host_job tools_test_row "gate: the package disk has its partition and its verdict" test_package_disk.py
host_job tools_test_row "gate: a package removed over SSH, its disk and its verdict" test_package_over_ssh.py
host_job tools_test_row "gate: whose stamps a PTP offset has" test_nicq_ptp_row.py
host_job tools_test_row "gate: TPM rows, one saved state and the bus tap" test_tpm_rows.py
host_job tools_test_row "gate: a failed disk recipe leaves no disk behind" test_half_made_disk.py
host_job tools_test_row "native: source vocabulary" test_native_words.py
host_job test_image_bindings_row "gate: test image bindings"
host_job tools_test_row "docs: public contract wording" test_public_contract_docs.py
} # gate rows

# gate-slot: spectre_v1_disasm_row 10
gate_rows_spectre_v1_disasm_row() {
# ── Spectre v1: the syscall-table index is masked in the built kernel ───────
#
# Kconfig MITIGATION_SPECTRE_V1_INDEX (`azos_limits::nospec`).
# The mask is a few ALU instructions the compiler is free to drop if the
# helper is ever "simplified", and nothing at run time would notice, so the
# canary is the disassembly of `dispatch_slow` (`#[inline(never)]`, so it is a
# symbol of its own) in the two `qemu` kernels just built: riscv64 must carry
# `sltu`+`neg`, aarch64 `csdb`, when the config the kernel was built from has
# the option on, and neither when it is off.
#
# Canary (by hand): the same kernels built with the option off
# (`# CONFIG_MITIGATION_SPECTRE_V1_INDEX is not set`) have neither: the table
# load indexes with the raw a7/x0 (`slli a7, a0, 3` / `ldr x8, [x8, x0, lsl #3]`).
spectre_v1_disasm_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    local objdump elf cfg want dis sym
    objdump="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump"
    if [ "$isa" = rv ]; then elf="$KERNEL"; cfg="$PRIMARY_CONFIG"
    else elf="$A64_KERNEL"; cfg="$AARCH64_CONFIG"; fi
    if [ ! -x "$objdump" ] || [ ! -f "$elf" ]; then bad; echo "      missing $objdump or $elf"; return; fi
    if grep -q '^CONFIG_MITIGATION_SPECTRE_V1_INDEX=y$' "$cfg"; then want=on; else want=off; fi
    # By address range, not `--disassemble-symbols`: on riscv64 a local
    # `.Lpcrel_hi` label inside the function ends that listing early.
    sym="$("$objdump" -t "$elf" | grep 'dispatch13dispatch_slow' | sed -n 1p)"
    if [ -z "$sym" ]; then bad; echo "      no dispatch_slow symbol in $elf"; return; fi
    local start size
    start="$(printf '%s\n' "$sym" | awk '{print $1}')"
    # Size is the field after the section: an LTO-promoted local carries an extra `.hidden` column.
    size="$(printf '%s\n' "$sym" | awk '{for (i = 1; i < NF; i++) if ($i ~ /^\./ && $(i+1) ~ /^[0-9a-f]+$/) { print $(i+1); exit }}')"
    dis="$("$objdump" -d --no-show-raw-insn --start-address="0x$start" \
           --stop-address="$(printf '0x%x' $((0x$start + 0x$size)))" "$elf")"
    local has=off
    if [ "$isa" = rv ]; then
        printf '%s\n' "$dis" | grep -A1 -E '[[:space:]]sltu[[:space:]]' | qgrep -qE '[[:space:]]neg[[:space:]]' && has=on
    else
        printf '%s\n' "$dis" | qgrep -qE '[[:space:]]csdb' && has=on
    fi
    if [ "$has" = "$want" ]; then ok; return; fi
    bad; echo "      config says $want, dispatch_slow says $has ($elf)"
    printf '%s\n' "$dis" | grep -E '^ +[0-9a-f]+:' | sed -n '1,24p' | sed 's|^|        |'
}
ci_row "spectre v1 mask (disasm)" spectre_v1_disasm_row "spectre v1 mask (disasm)"         rv
ci_row "aarch64 spectre v1 mask (disasm)" spectre_v1_disasm_row "aarch64 spectre v1 mask (disasm)" arm

# ── riscv64: the flat kernel is a Linux RISC-V Image ─────────────────────────
#
# U-Boot `booti` takes a flat (`objcopy -O binary`) kernel only with the Linux
# RISC-V Image header `_start` opens with (kernel/src/entry/riscv64/asm/boot.S);
# tools/image/boot.cmd and tools/dev/farm/boot.cmd boot a board's kernel that way. The
# header of the `qemu` kernel just built is checked against its ELF
# (tools/gate/image_header.py); the aarch64 kernel's is checked where it is built
# ("aarch64 kernel (build)").
#
# Canary (by hand): the same kernel built from the boot.S without
# the header fails all four checks (magic 93835310, code0 not a jump,
# image_size and text_offset are instruction bytes).
image_header_row() { # <label>
    local label="$1" img="$CI_LOG_DIR/kernel-rv-image.bin" objcopy out
    printf "  %-26s" "${label}..."
    objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    if [ ! -x "$objcopy" ] || [ ! -f "$KERNEL" ] || ! "$objcopy" -O binary "$KERNEL" "$img" 2>/dev/null; then
        bad; echo "      missing $objcopy or $KERNEL, or ELF -> .bin failed"; return
    fi
    if out="$(python3 tools/gate/image_header.py rv "$KERNEL" "$img" 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | sed 's|^|      |'
    fi
    rm -f "$img"
}
ci_row "riscv64 kernel: Image header" image_header_row "riscv64 kernel: Image header"

# ── io_ring: each SQ entry is copied out of the ring page exactly once ──────
#
# OVSwrap review F4. Ring 3 maps the whole ring page RW and may rewrite an SQ
# entry while a pass runs. The pass copies the entry into a local and checks
# and uses only that copy — but a plain struct copy is ordinary loads the
# compiler may split or re-materialise next to each use, which would read ring
# memory again AFTER the check. The copy is now `sqe_snapshot`
# (crates/core/ipc/src/io_ring/pass.rs): `#[inline(never)]`, four relaxed atomic loads.
# This row checks the property in the two kernels just built:
#   * the symbol exists (so the copy is a function of its own, not inlined
#     back into code that could re-read);
#   * its loads add up to exactly 32 bytes, one `SqEntry` (a field read twice
#     would add up to more);
#   * exactly one call site in the whole image (a second read of the same
#     entry anywhere would be a second call).
# Canary (by hand): a second `sqe_snapshot(ring, sq_idx)` in
# `run_pass` whose opcode is compared with the first: red, "2 call sites", both
# ISAs. Removing `#[inline(never)]`: red, "no sqe_snapshot symbol".
ioring_sqe_once_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    local objdump elf sym start size stop dis bytes calls
    objdump="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump"
    if [ "$isa" = rv ]; then elf="$KERNEL"; else elf="$A64_KERNEL"; fi
    if [ ! -x "$objdump" ] || [ ! -f "$elf" ]; then bad; echo "      missing $objdump or $elf"; return; fi
    sym="$("$objdump" -t "$elf" | grep '7io_ring4pass12sqe_snapshot' | sed -n 1p)"
    if [ -z "$sym" ]; then bad; echo "      no sqe_snapshot symbol in $elf (inlined?)"; return; fi
    start="$(printf '%s\n' "$sym" | awk '{print $1}')"
    size="$(printf '%s\n' "$sym" | awk '{for (i = 1; i < NF; i++) if ($i ~ /^\./ && $(i+1) ~ /^[0-9a-f]+$/) { print $(i+1); exit }}')"
    stop="$(python3 -c "print(hex(0x$start + 0x$size))")"
    dis="$("$objdump" -d --no-show-raw-insn --start-address="0x$start" --stop-address="$stop" "$elf" \
           | grep -E '^ *[0-9a-f]+:')"
    # Bytes loaded, by mnemonic (and register width for aarch64 ldr/ldp).
    bytes="$(printf '%s\n' "$dis" | awk -v isa="$isa" '
        { m = $2; r = $3 }
        isa == "rv"  && m == "ld"                  { n += 8 }
        isa == "rv"  && (m == "lw" || m == "lwu")  { n += 4 }
        isa == "rv"  && (m == "lh" || m == "lhu")  { n += 2 }
        isa == "rv"  && (m == "lb" || m == "lbu")  { n += 1 }
        isa == "arm" && m == "ldr"   { n += (r ~ /^x/) ? 8 : 4 }
        isa == "arm" && m == "ldp"   { n += (r ~ /^x/) ? 16 : 8 }
        isa == "arm" && m == "ldrh"  { n += 2 }
        isa == "arm" && m == "ldrb"  { n += 1 }
        END { print n + 0 }')"
    calls="$("$objdump" -d --no-show-raw-insn "$elf" | grep -E 'sqe_snapshot>' | grep -cvE '^[0-9a-f]+ <')"
    if [ "$bytes" -eq 32 ] && [ "$calls" -eq 1 ]; then ok; return; fi
    bad; echo "      sqe_snapshot loads $bytes bytes (want 32) and has $calls call sites (want 1) in $elf"
    printf '%s\n' "$dis" | sed -n '1,24p' | sed 's|^|        |'
}
ci_row "ioring: SQE copied once" ioring_sqe_once_row "ioring: SQE copied once"         rv
ci_row "aarch64 ioring: SQE copied once" ioring_sqe_once_row "aarch64 ioring: SQE copied once" arm
} # gate rows

# gate-slot: vmmd_withhold_row 10
gate_rows_vmmd_withhold_row() {
    # The desktop preset on QEMU `virt` at EL1: it asks for the hypervisor and
    # has a VMMD.ELF row, but no guest is declared. The row is left out of the
    # manager's plan as unneeded, and the plan is whole without it.
    # tools/gate/vmmd_withhold_row.sh builds the cell (its own output directory)
    # and judges the boot. Canary, by hand: `mark_unneeded` out of
    # `boot::hv::install_hv` -> `[compmgr] start VMMD.ELF`.
    vmmd_withhold_row() { # vmmd_withhold_row <defconfig>
        local label="aarch64: desktop boots clean, vmmd withheld" out
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        out="$CI_LOG_DIR/vmmd-withhold.out"
        par_ready
        if "$REPO_ROOT/tools/gate/vmmd_withhold_row.sh" "$1" >"$out" 2>&1; then
            ok; rm -f "$out"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    par "aarch64: desktop boots clean, vmmd withheld" vmmd_withhold_row desktop-desktop-aarch64-dev+qemu
} # gate rows

# gate-slot: primary_config_applied_2 10
gate_rows_primary_config_applied_2() {
ci_row "primary config applied" primary_config_applied
} # gate rows

# gate-slot: aarch64_config_applied_2 10
gate_rows_aarch64_config_applied_2() {
ci_row "aarch64 config applied" aarch64_config_applied
build_board "vf2 (+linker)"       vf2
} # gate rows

# gate-slot: aarch64_config_applied_2 20
gate_rows_gate_cells() {
# The cells the rows build from, expanded: the native cell hosts no Linux personality (its
# foreign family is on), the +linux cell has it, and the Hardened cell
# carries the fail-closed defaults the plain cell leaves off.
if ci_row_begin "config: gate cells"; then
printf "  %-26s" "config: gate cells..."
mkdir -p "$AZOS_OUT/build"
cells_ok=1
for cells_set in "$GATE_LX_DEFC_RV 1" "$GATE_LX_DEFC_A64 2" "$GATE_LX_DEFC_X86 3"; do
    set -- $cells_set; cells_lx="$1"; cells_nat="${1%+linux+gui}+native+gui"; cells_f="$AZOS_OUT/build/cells-$2"
    if ! gate_config "$cells_nat" "$cells_f-native.config" CONFIG_PERSONALITY_FOREIGN=y || grep -q '^CONFIG_PERSONALITY_LINUX=y$' "$cells_f-native.config"; then
        cells_ok=0; echo "      $cells_nat: Linux personality on, or foreign family off"
    fi
    gate_config "$cells_lx" "$cells_f-linux.config" CONFIG_PERSONALITY_LINUX=y || { cells_ok=0; echo "      $cells_lx: no Linux personality"; }
    gate_hardened_defconfig "$cells_nat" "$cells_f-hardened.config"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cells_f-hardened.config" python3 -m olddefconfig >/dev/null 2>&1) || { cells_ok=0; echo "      the Hardened cell of $cells_nat did not expand"; }
    for cells_key in SECURITY_HARDENED PMM_BAD_FREE_HALT OTA_SIG_MANDATORY KASLR_REQUIRE; do
        grep -q "^CONFIG_$cells_key=y\$" "$cells_f-hardened.config" || { cells_ok=0; echo "      the Hardened cell of $cells_nat lacks CONFIG_$cells_key"; }
        ! grep -q "^CONFIG_$cells_key=y\$" "$cells_f-native.config" || { cells_ok=0; echo "      $cells_nat holds CONFIG_$cells_key without the posture"; }
    done
done
if [ "$cells_ok" = 1 ]; then ok; else bad; fi
fi; ci_row_end
} # gate rows

# gate-slot: board_dual_row 20
gate_rows_k1_linker() {
# The K1 builds like the VF2: its GPIO and PWM are real drivers over the device
# tree's nodes (`gpio_k1.rs`, `pwm_k1.rs`), its I2C the K1 master, and the
# subsystems with no K1 driver answer "no controller" (SPI, the PDMA) instead of
# the `compile_error!` that used to refuse the build .
# The B extension guard is the reverse of the VF2's: the K1 has Zba/Zbb/
# Zbs and its flags must reach the compiler.
build_board "k1 (+linker)"        k1 "$K1_ISA"
} # gate rows

# gate-slot: rpi5_linker 10
gate_rows_rpi5_linker() {
# The Raspberry Pi 5 (aarch64, BCM2712): the release kernel `make rpi5` builds,
# from config/defconfigs/robot-sbc-aarch64+rpi5.config and the aarch64 linker script. Until the
# port it was a compile_error!; nothing boots it here (QEMU has no raspi5).
build_board "rpi5 (+linker)"      rpi5 "$RPI5_ISA" aarch64-unknown-none-softfloat aarch64
} # gate rows

# gate-slot: fleet_linker 10
gate_rows_fleet_linker() {
    TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="$FLEET_DIR" RUSTFLAGS="$FLEET_RUSTFLAGS" \
        build "fleet (+linker)" --release
} # gate rows

# gate-slot: embedded_linker 10
gate_rows_embedded_linker() {
    TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" KCONFIG_CONFIG="$EMBEDDED_CONFIG" CARGO_TARGET_DIR="$EMBEDDED_DIR" RUSTFLAGS="$EMBEDDED_RUSTFLAGS" \
        build "embedded (+linker)" --release
} # gate rows

# gate-slot: host_cfg_row 940
gate_rows_azos_sim() {
# The host dry boot (tools/gate/azos_sim, `make sim`): its suite, and its canary
# (`sim-cpu-canary`: it admits on one CPU more than it was given), under which
# the named test, alone, must go red. Its QEMU rows are "topology: dry boot on
# N hart(s)".
host_job test_host azos-sim "${REPO_ROOT}/tools/gate/azos_sim"
host_job host_canary_row "azos-sim: cpu count canary" tools/gate/azos_sim sim-cpu-canary two_cpus_place_both_rows_and_one_refuses
} # gate rows

# gate-slot: usb_limits_row 150
gate_rows_driver_swap_console_on() {
host_job host_feature_row "driver swap: console (on)" regression-tests driver-swap \
    with_driver_swap_the_console_runs_swap
host_job host_feature_row "driver swap: console (off)" regression-tests "" \
    without_driver_swap_the_console_says_swap_is_not_built
host_job host_canary_row "driver swap: console on canary" regression-tests driver-swap,unbuilt-swap-flipped-canary \
    with_driver_swap_the_console_runs_swap
host_job host_canary_row "driver swap: console off canary" regression-tests unbuilt-swap-flipped-canary \
    without_driver_swap_the_console_says_swap_is_not_built
} # gate rows

# gate-slot: linux_seccomp_launch 70
gate_rows_n0_lints() {
# The n0 tier's lints (tools/gate/gate_tier.sh lints: output dir, boot sequence,
# facade, trap layer, arch layout, docs, tools layout, OTA sender, requirement
# trace, config index, kernel consts export, Zbc CRC constants, claims
# scanner, gate rows manifest, board manifest, Kconfig, unsafe budget and
# location, presets, conflict markers, SPDX, feature matrix, `make help`, cargo
# deny), from the one list `make check0` runs, so the full gate cannot pass a tree n0 refuses.
if ci_row_begin "n0 lints"; then
printf "  %-26s" "n0 lints..."
if n0l_out="$(bash "${REPO_ROOT}/tools/gate/gate_tier.sh" lints 2>&1)"; then ok
else bad; printf '%s\n' "$n0l_out" | grep -E 'FAIL$|^      ' | sed 's/^/    /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: config_can_mcp2515_on_type_checks_riscv64 10
gate_rows_config_can_mcp2515_on_type_checks_riscv64() {
# The MCP2515 (Kconfig CAN_MCP2515) is on by default only with a driven SPI
# master, which no QEMU cell has: the robot cell type-checks it on by hand, on
# both device-tree ISAs, so its probe and service task stay compiled.
if ci_row_begin "config: CAN_MCP2515 on type-checks (riscv64)"; then
printf "  %-26s" "config: CAN_MCP2515 on type-checks (riscv64)..."
if can_out="$(make -s ARCH=riscv64 CHECK_PRESET=robot CHECK_APPEND='CONFIG_CAN_MCP2515=y' check 2>&1)" \
   && grep -q '^CONFIG_CAN_MCP2515=y' "$AZOS_OUT/build/check-riscv64-robot.config"; then ok
else bad; printf '%s\n' "${can_out:-CAN_MCP2515 did not stay on}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
fi; ci_row_end
if ci_row_begin "config: CAN_MCP2515 on type-checks (aarch64)"; then
printf "  %-26s" "config: CAN_MCP2515 on type-checks (aarch64)..."
if can_out="$(make -s ARCH=aarch64 CHECK_PRESET=robot CHECK_APPEND='CONFIG_CAN_MCP2515=y' check 2>&1)" \
   && grep -q '^CONFIG_CAN_MCP2515=y' "$AZOS_OUT/build/check-aarch64-robot.config"; then ok
else bad; printf '%s\n' "${can_out:-CAN_MCP2515 did not stay on}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
fi; ci_row_end
# The effect gate is common to every domain: a generic build with the gate on
# (no USE_ROBOT) expands to the effect-gate feature and type-checks.
if ci_row_begin "config: effect gate on in a generic build"; then
printf "  %-26s" "config: effect gate on in a generic build..."
if eg_out="$(make -s ARCH=riscv64 CHECK_APPEND='CONFIG_EFFECT_WRITE_AHEAD=y' check 2>&1)" \
   && grep -q '^CONFIG_EFFECT_WRITE_AHEAD=y' "$AZOS_OUT/build/check-riscv64-generic.config" \
   && ! grep -q '^CONFIG_USE_ROBOT=y' "$AZOS_OUT/build/check-riscv64-generic.config"; then ok
else bad; printf '%s\n' "${eg_out:-the cell did not expand to the gate on without USE_ROBOT}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: kconfig_sec_log_presets 10
gate_rows_kconfig_sec_log_presets() {
# The sealed security log follows the preset: the robot and industrial presets
# have SEC_LOG (and KLOG under HWCLASS_EMBEDDED, which it needs); another preset
# has neither, and a hand-set `n` wins over the preset. Canary: the generic
# preset and the hand-set `n` resolve to off, so a row that reads every config
# as on is red.
if ci_row_begin "kconfig(sec_log presets)"; then
printf "  %-26s" "kconfig(sec_log presets)..."
sl_dir="$CI_LOG_DIR/sec-log-presets"; mkdir -p "$sl_dir"; sl_bad=""
sl_resolve() { # sl_resolve <name> <preset> <extra line>; prints the resolved SEC_LOG and KLOG
    local c="$sl_dir/$1.config"
    printf 'CONFIG_%s=y\nCONFIG_HWCLASS_EMBEDDED=y\nCONFIG_RAM_SIZE=64\nCONFIG_ARCH_RISCV64=y\nCONFIG_BOARD_GENERIC=y\n%s\n' "$2" "$3" >"$c"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$c" python3 -m olddefconfig >/dev/null 2>&1) || { echo "unresolved"; return; }
    echo "SEC_LOG=$(grep -c '^CONFIG_SEC_LOG=y$' "$c") KLOG=$(grep -c '^CONFIG_KLOG=y$' "$c")"
}
[ "$(sl_resolve robot PRESET_ROBOT '')" = "SEC_LOG=1 KLOG=1" ] || sl_bad="$sl_bad robot"
[ "$(sl_resolve industrial PRESET_INDUSTRIAL '')" = "SEC_LOG=1 KLOG=1" ] || sl_bad="$sl_bad industrial"
[ "$(sl_resolve generic PRESET_GENERIC '')" = "SEC_LOG=0 KLOG=0" ] || sl_bad="$sl_bad generic-on"
[ "$(sl_resolve robot-off PRESET_ROBOT '# CONFIG_SEC_LOG is not set')" = "SEC_LOG=0 KLOG=1" ] || sl_bad="$sl_bad hand-set-off"
if [ -z "$sl_bad" ]; then ok; else bad; echo "      resolved wrongly:$sl_bad"; fi
fi; ci_row_end
} # gate rows

# gate-slot: energy_firmware_model_canary 10
gate_rows_energy_firmware_model_canary() {
# Raspberry Pi OPP table from the firmware's ARM clock range
# (`EnergyModel::from_clock_range`): the canary makes a table of a degenerate
# range and ends it on the step grid instead of at the firmware's maximum. In
# the energy suite exactly four tests must fail, in the thermal suite (the
# fake mailbox to table path) exactly one. Same three buckets.
if ci_row_begin "energy(firmware-model-canary)"; then
printf "  %-26s" "energy(firmware-model-canary)..."
fm_ok=1
for fm_c in "energy-tests:firmware::a_range_that_cannot_make_a_table_is_refused firmware::a_wide_range_takes_a_wider_step_and_keeps_both_ends firmware::power_is_a_declared_placeholder_that_is_nonzero_and_strictly_increasing firmware::the_last_opp_is_the_firmwares_maximum_even_off_the_step_grid " \
            "thermal-tests:rpi::the_table_ends_at_the_maximum_the_firmware_reported "; do
    fm_crate="${fm_c%%:*}"; fm_want="${fm_c#*:}"
    if fm_out=$( (cd "${REPO_ROOT}/tests/host/${fm_crate}" && CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${fm_crate}" "$CARGO" test --release --features firmware-model-canary 2>&1) ); then
        bad; echo "      ${fm_crate} passed with the firmware table's guards removed: no test pins them"; fm_ok=0; break
    elif echo "$fm_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
        bad; echo "      ${fm_crate} did not compile:"; echo "$fm_out" | grep -m3 -E "^error" | sed 's/^/        /'; fm_ok=0; break
    else
        fm_failed="$(echo "$fm_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
        if [ "$fm_failed" != "$fm_want" ]; then
            bad; echo "      ${fm_crate}: expected exactly: ${fm_want}- got: ${fm_failed:-none}"; fm_ok=0; break
        fi
    fi
done
if [ "$fm_ok" = 1 ]; then ok; fi
fi; ci_row_end
} # gate rows

# gate-slot: azmod_tests 20
gate_rows_host_canary_row_2() {
    # `encode::aarch64::adrp` of the module loader keeps an ADRP where Cortex-A53 erratum 843419 can bite.
    host_canary_row "modules: a53 843419 canary" azmod-tests adrp-843419-canary no_adrp_at_page_end
    host_canary_row "az: signature unchecked canary (host)" azmod-tests signature-unchecked-canary \
        a_tampered_module_is_refused
    host_canary_row "az: key role canary (host)" azmod-tests key-role-canary \
        topology_signed_module_refused
    host_canary_row "az: text unbound canary (host)" azmod-tests text-unbound-canary \
        unbound_text_is_refused
    host_canary_row "az: floor ignored canary (host)" azmod-tests floor-ignored-canary \
        rolled_back_module_is_refused
    host_canary_row "az: unload keeps data canary (host)" azmod-tests unload-keeps-data-canary \
        unload_frees_every_region
    host_canary_row "az: replace unloads first canary (host)" azmod-tests replace-unloads-first-canary \
        a_bad_replace_keeps_old
    host_canary_row "az: import outside the kit canary (host)" azmod-tests import-any-canary \
        an_unknown_import_is_refused
    host_canary_row "az: kit major ignored canary (host)" azmod-tests kit-major-ignored-canary \
        newer_kit_major_is_refused
    host_canary_row "az: placement ignored canary (host)" azmod-tests placement-ignored-canary \
        ring0_refuses_linked_only
    host_canary_row "az: ring-0 bound base canary (host)" azmod-tests ring0-bound-base-canary \
        ring0_runs_in_its_pool
    host_canary_row "az: ring-0 exec early canary (host)" azmod-tests ring0-exec-early-canary \
        ring0_text_never_wx
    host_canary_row "az: ring-0 unload keeps grant canary (host)" azmod-tests ring0-unload-keeps-grant-canary \
        ring0_unload_revokes_all
    host_canary_row "az: kit stubs all canary (host)" azmod-tests kit-stubs-all-canary \
        older_minor_keeps_its_text
    host_canary_row "az: hardening ignored canary (host)" azmod-tests hardening-ignored-canary \
        ring0_refuses_weaker_module
    host_canary_row "az: riscv64 pads canary (host)" azmod-tests hardening-ignored-canary \
        ring0_riscv64_has_no_pads
    host_canary_row "az: kconfig hardened canary (host)" azmod-tests kconfig-posture-ignored-canary \
        hardened_refuses_ring0_modules
    host_canary_row "az: kconfig separation canary (host)" azmod-tests kconfig-posture-ignored-canary \
        separation_refuses_ring0_modules
    host_canary_row "az: hardening bits unchecked canary (host)" azmod-tests hardening-bits-unchecked-canary \
        unknown_hardening_bit_is_refused
    host_canary_row "az: far stub bare canary (host)" azmod-tests far-stub-bare-canary \
        ring0_kit_calls_are_direct
    host_canary_row "az: import since ignored canary (host)" azmod-tests import-since-ignored-canary \
        minor_zero_imports_refused
    host_canary_row "az: floor before entry canary (host)" azmod-tests floor-before-entry-canary \
        floor_rises_after_the_entry
    host_canary_row "az: ring-0 floor before entry canary (host)" azmod-tests floor-before-entry-canary \
        ring0_floor_follows_the_entry
    host_canary_row "az: unkept floor ignored canary (host)" azmod-tests unkept-floor-ignored-canary \
        strict_posture_stops_unkept
    host_canary_row "az: ring-0 unkept floor canary (host)" azmod-tests unkept-floor-ignored-canary \
        ring0_unkept_floor_by_posture
    host_canary_row "az: ring-3 hardening canary (host)" azmod-tests hardening-ignored-canary \
        ring3_refuses_weaker_module
    host_canary_row "az: ring-3 riscv64 pads canary (host)" azmod-tests hardening-ignored-canary \
        riscv64_ring3_needs_the_option
    host_canary_row "az: starting keeps canary (host)" azmod-tests starting-keeps-canary \
        a_start_confirms_once
} # gate rows

# gate-slot: seccomp_tests_az_modules 120
gate_rows_gate_pgroup_row() {
# An interrupted gate kills its host commands' process groups, an
# orphan re-parented to launchd included (tools/gate/gate_pgroup.sh). The plain
# self-test must pass and its canary (group kill disabled) must fail on the
# orphan; a canary failing for another reason (the gate never exiting) is
# not this property.
gate_pgroup_row() {
    printf "  %-26s" "gate: host groups killed..."
    local out cout
    if ! out="$(bash "${REPO_ROOT}/tools/gate/gate_pgroup_selftest.sh" 2>&1)"; then
        bad; printf '%s\n' "$out" | sed -n 1,3p | sed 's/^/      /'; return
    fi
    if cout="$(CI_PGROUP_KILL_CANARY=1 bash "${REPO_ROOT}/tools/gate/gate_pgroup_selftest.sh" 2>&1)"; then
        bad; echo "      canary passed: the self-test does not see a surviving orphan"
    elif ! printf '%s\n' "$cout" | qgrep -q "^FAIL: orphan .* outlived"; then
        bad; printf '%s\n' "$cout" | sed -n 1,3p | sed 's/^/      canary: /'
    else
        ok
    fi
}
ci_row "gate: host groups killed" gate_pgroup_row
# A host-test step that outlives its limit ends RED and leaves nothing running
# (tools/gate/step_timeout.py); the canary (kill disabled) must fail on the survivors.
step_timeout_row() {
    printf "  %-26s" "gate: hung step ends RED..."
    local out cout
    if ! out="$(bash "${REPO_ROOT}/tools/gate/step_timeout_selftest.sh" 2>&1)"; then
        bad; printf '%s\n' "$out" | sed -n 1,3p | sed 's/^/      /'; return
    fi
    if cout="$(GATE_STEP_TIMEOUT_CANARY=1 bash "${REPO_ROOT}/tools/gate/step_timeout_selftest.sh" 2>&1)"; then
        bad; echo "      canary passed: the self-test does not see a surviving process"
    elif ! printf '%s\n' "$cout" | qgrep -q "^FAIL: .* survived"; then
        bad; printf '%s\n' "$cout" | sed -n 1,3p | sed 's/^/      canary: /'
    else
        ok
    fi
}
ci_row "gate: hung step ends RED" step_timeout_row
# The TLC runner (tools/gate/tlc_models.sh) rejects an accepted negative and, under --require (the
# nightly row), a missing checker; the canary (--require ignored) must fail on the latter.
tlc_models_row() {
    printf "  %-26s" "gate: TLC runner verdicts..."
    local out cout
    if ! out="$(bash "${REPO_ROOT}/tools/gate/tlc_models_selftest.sh" 2>&1)"; then
        bad; printf '%s\n' "$out" | sed -n 1,3p | sed 's/^/      /'; return
    fi
    if cout="$(TLC_MODELS_CANARY=1 bash "${REPO_ROOT}/tools/gate/tlc_models_selftest.sh" 2>&1)"; then
        bad; echo "      canary passed: the self-test does not see --require pass a missing checker"
    elif ! printf '%s\n' "$cout" | qgrep -q "^FAIL: --require passed a missing checker"; then
        bad; printf '%s\n' "$cout" | sed -n 1,3p | sed 's/^/      canary: /'
    else
        ok
    fi
}
ci_row "gate: TLC runner verdicts" tlc_models_row
# One gate per AZOS_OUT; the volumes rows share are made, put back and copied under one lock
# (tools/gate/gate_out.py): two rows that take one volume at once each get it whole, and a
# killed holder's lock is taken at once. The canary (lock off) must fail on the overlap.
disk_lock_row() {
    printf "  %-26s" "gate: disk image make locked..."
    local out cout
    if ! out="$(bash "${REPO_ROOT}/tools/gate/disk_lock_selftest.sh" 2>&1 \
              && python3 -BI "${REPO_ROOT}/tests/host/gate-tools-tests/test_gate_out.py" 2>&1)"; then
        bad; printf '%s\n' "$out" | sed -n 1,20p | sed 's/^/      /'; return
    fi
    if cout="$(CI_DISK_LOCK_CANARY=1 bash "${REPO_ROOT}/tools/gate/disk_lock_selftest.sh" 2>&1)"; then
        bad; echo "      canary passed: the self-test does not see two rows overlap"
    elif ! printf '%s\n' "$cout" | qgrep -q "^FAIL: the two rows overlapped"; then
        bad; printf '%s\n' "$cout" | sed -n 1,3p | sed 's/^/      canary: /'
    else
        ok
    fi
}
ci_row "gate: disk image make locked" disk_lock_row
} # gate rows

# gate-slot: user_stacks_row 50
gate_rows_riscv64_trap_path_size() {
    # The trap-path size pins (`trap_size_row`, defined beside the aarch64
    # kernel rows): the riscv64 qemu kernel just built.
    # Re-pinned in the trap-generic front (see the aarch64 row's note):
    # `handle_ecall` is now inlined into the extern `riscv64_native_syscall`
    # (754 B; riscv64_fast_ipc_syscall 674 B); riscv64_trap_handler 50 B.
    # Re-pinned 50 -> 274 and 754 -> 1116, as the aarch64 row was in fx-arm
    # (S6): the syscall flow counts every entry in the running Domain inline
    # (`Kernel::count_entry`, ~160 B of each symbol) and the entry holds the
    # seccomp verdict, the guards and the exec/signal tail. Measured on the
    # gate's own kernel (base features of qemu.config); the rest of the growth
    # was not bisected (the repo is one commit). The row was red at the base.
    # Re-pinned at the gate switch, as the aarch64 row: 274 -> 50 and 1116 ->
    # 932 on the gate's own kernel (`qemu`, base features of the generic cell's
    # qemu.config); the robot cell's `qemu,use-robot` kernel measures 274 and
    # 1154, so the difference is what `use-robot` compiles into the path.
    ci_row "riscv64: trap path size" trap_size_row "riscv64: trap path size" "$KERNEL" riscv64_trap_handler=50 riscv64_native_syscall=932
} # gate rows

# gate-slot: ktest_row 50
gate_rows_kaslr_gate_row() {
    # KASLR on the kernel the gate itself boots. The `kaslr:` rows judge images
    # tools/image/kaslr_image.sh builds with the Makefile's recipes; the rows here
    # boot kernels `kbuild` / `a64_kbuild` build with their own command lines.
    # Those once linked a `probe` kernel without `-pie` (the link flags lived
    # in kconfig_to_cargo.py --rustflags, which neither passes): an empty
    # relocation table, an image the boot slid anyway with its data still
    # pointing at the link address, and a hang at the first indirect call
    # after `[MM] W^X ok` (the NX sweep takes X off that address's alias),
    # with every `kaslr:` row green. This row takes the ktest row's own kernel
    # (`$KTEST_FEATS`, the gate's configuration) and wants (1) its ELF to be
    # a position-independent link with R_*_RELATIVE entries and no other
    # dynamic relocation, when that configuration's KASLR is not n, and (2)
    # two boots that slide it to different bases and reach the TAP plan
    # (`1..N`: the test runner started) with no failure on the way
    # (tools/gate/kaslr_boot_row.sh with KASLR_END_ERE). Canary (run by hand, on
    # the kernels of the gate that found the hang): both halves FAIL, (1) on
    # "not a dynamic object", (2) on "never reached ^1\.\.[0-9]+$ ... stopped
    # after: [MM] W^X ok". The boot now refuses an empty table outright
    # (`[KASLR] FATAL: the image has no relocation table`), which (2) reads
    # as a failure too.
    kaslr_gate_row() { # kaslr_gate_row <rv|arm>
        local isa="$1" label="kaslr: gate ktest kernel ($1)" cfg elf img qisa ty rels n other out
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        out="$CI_LOG_DIR/kaslr-gate-$isa.out"
        img="$CI_LOG_DIR/kernel-kaslr-gate-$isa"
        if [ "$isa" = rv ]; then
            kbuild "$KTEST_FEATS" || { bad; echo "      riscv64 --features $KTEST_FEATS did not build"; return; }
            cfg="${KCONFIG_CONFIG:-$REPO_ROOT/.config}"; elf="$KERNEL"; qisa=riscv64; ty=R_RISCV_RELATIVE
            cp "$KERNEL" "$img"
        else
            a64_kbuild "$KTEST_FEATS" || { bad; echo "      aarch64 --features $KTEST_FEATS did not build"; return; }
            a64_kernel_check || return
            cfg="$AARCH64_CONFIG"; elf="$A64_KERNEL"; qisa=aarch64; ty=R_AARCH64_RELATIVE
            cp "$A64_IMG" "$img"
        fi
        if ! grep -qx 'CONFIG_KASLR_AVAILABLE=y' "$cfg" || grep -qx 'CONFIG_KASLR_NEVER=y' "$cfg"; then
            rm -f "$img"; ok; echo "      KASLR is n in $cfg: nothing to slide"; return
        fi
        if ! rels="$("$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump" -R "$elf" 2>&1)"; then
            rm -f "$img"; bad; echo "      $elf is not a position-independent link: $(printf '%s' "$rels" | sed -n '$p')"; return
        fi
        n="$(printf '%s\n' "$rels" | awk -v t="$ty" '$2 == t' | wc -l | tr -d ' ')"
        other="$(printf '%s\n' "$rels" | awk -v t="$ty" 'NF >= 3 && $1 ~ /^[0-9a-f]+$/ && $2 != t' | wc -l | tr -d ' ')"
        if [ "$n" -lt 1000 ] || [ "$other" != 0 ]; then
            rm -f "$img"; bad; echo "      $elf: $n $ty and $other other dynamic relocations (want thousands of the first, none of the second)"; return
        fi
        par_ready
        if ! KASLR_LOG_DIR="$CI_LOG_DIR" KASLR_END_ERE='^1\.\.[0-9]+$' KASLR_WAIT_S=120 \
             "$REPO_ROOT/tools/gate/kaslr_boot_row.sh" "$qisa" "$img" slid 2 >"$out" 2>&1; then
            rm -f "$img"; bad; sed 's/^/      /' "$out"; return
        fi
        rm -f "$img"; ok; sed 's/^/      /' "$out"; rm -f "$out"
    }
    par "kaslr: gate ktest kernel (rv)" kaslr_gate_row rv
    par "kaslr: gate ktest kernel (arm)" kaslr_gate_row arm
} # gate rows

# gate-slot: ktest_row_coreoff 160
gate_rows_ktest_hardened_rv() {
    # The Hardened posture (SECURITY_HARDENED) arms every `default y if !SECURITY_GENERAL` halt; the whole ktest suite runs on
    # that cell. Of those halts only PMM_BAD_FREE_HALT has a stop a test can reach (crates/core/mm/src/pmm.rs `bad_free`): the
    # second row arms `canary=pmm-expect-halt` on the same kernel and wants `mm_refused_free_halts` to die in a panic at pmm.rs.
    # `ktest hardened bad free canary, posture off` (records.sh) arms it on the plain cell, where the halt is off and the test says so: the halts row is not vacuous.
    # The test runner has no signed slot, no link key and arms canary=: relaxed by hand, as gate_hardened_defconfig does.
    ktest_row_hardened() { KCFG_TAG=hardened-ktest KCFG_LINE="$KTEST_HARDENED" KCFG_GREP="CONFIG_SECURITY_HARDENED=y" ktest_row_cfgline "$@"; }
    # The kernel turns neither Zicfiss nor Zicfilp on, whatever the CPU has: the riscv64 boot names both.
    local isa told
    for isa in rv arm; do
        told=""
        [ "$isa" = arm ] || told=$'\\[SECURITY\\] NOT USED by the kernel: zicfiss \\(shadow stack\\)\n\\[SECURITY\\] NOT USED by the kernel: zicfilp \\(landing pads\\)'
        par "ktest hardened ($isa)" ktest_row_hardened "ktest hardened ($isa)" "$isa" "" "" "" "$told"
        par "ktest hardened bad free halts ($isa)" ktest_row_hardened "ktest hardened bad free halts ($isa)" "$isa" "" \
            "mm_refused_free_halts" "canary=pmm-expect-halt" "$KTEST_HALT_RE"
    done
    # QEMU's default riscv64 CPU has neither Zicfiss nor Zicfilp: the canary names them as lacking at Hardened, which they never are.
    par "ktest unused protection lacking canary (rv)" ktest_row_hardened "ktest unused protection lacking canary (rv)" rv "" \
        "security_unused_protection_never_lacking" "canary=unused-protection-lacking"
    par "ktest unused protection untold canary (rv)" ktest_row_hardened "ktest unused protection untold canary (rv)" rv "" \
        "security_unused_protections_are_told" "canary=unused-protection-untold"
    # A policy set by hand below what Hardened starts with: the boot names it beside the ones the
    # cell relaxes, and leaves one record with their number. FW_MEM_VET changes nothing else on QEMU's memory map. The other ktest rows are the
    # other half of the test: General with nothing set by hand, no record.
    ktest_row_weaker() {
        KCFG_TAG=weaker KCFG_LINE="$KTEST_HARDENED"$'\n# CONFIG_FW_MEM_VET is not set' \
            KCFG_GREP=CONFIG_SECURITY_WEAKER_FW_MEM_VET=y ktest_row_cfgline "$@"
    }
    for isa in rv arm; do
        par "ktest weaker than its level ($isa)" ktest_row_weaker "ktest weaker than its level ($isa)" "$isa" "" "" "" "$KTEST_WEAKER_RE"
        par "ktest weaker than its level canary ($isa)" ktest_row_weaker "ktest weaker than its level canary ($isa)" "$isa" "" \
            "security_weaker_is_recorded_once" "canary=weaker-record-skip"
    done
} # gate rows

# gate-slot: ktest_row_coreoff 165
gate_rows_linux_static_level_mutants() {
    host_job mutant_row "security: Linux at the static level untold canary" linux-static-level-untold
    host_job mutant_row "security: misaligned kill off by Linux untold canary" linux-static-misaligned-untold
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

# gate-slot: x86_ktest_row_guardoff 160
gate_rows_ktest_hardened_x86() {
    # See `ktest hardened (rv)`; x86_64 stops with exit status 3.
    x86_ktest_row_hardened() { KCFG_TAG=hardened-ktest KCFG_LINE="$KTEST_HARDENED" x86_ktest_row_cfgline "$@"; }
    par "ktest hardened (x86)" x86_ktest_row_hardened "ktest hardened (x86)" "" ""
    par "ktest hardened bad free halts (x86)" x86_ktest_row_hardened "ktest hardened bad free halts (x86)" "" \
        "mm_refused_free_halts" "canary=pmm-expect-halt" "" "$KTEST_HALT_RE"
    x86_ktest_row_weaker() { KCFG_TAG=weaker KCFG_LINE="$KTEST_HARDENED"$'\n# CONFIG_FW_MEM_VET is not set' x86_ktest_row_cfgline "$@"; }
    par "ktest weaker than its level (x86)" x86_ktest_row_weaker "ktest weaker than its level (x86)" "" "" "" "" "$KTEST_WEAKER_RE"
    par "ktest weaker than its level canary (x86)" x86_ktest_row_weaker "ktest weaker than its level canary (x86)" "" \
        "security_weaker_is_recorded_once" "canary=weaker-record-skip"
    par "ktest cpu gap record canary (x86)" x86_ktest_row_hardened "ktest cpu gap record canary (x86)" "" \
        "security_cpu_gaps_recorded_once" "canary=cpu-gap-record-skip"
    # The whole suite with ring 3 on roots without the kernel, on a CPU that does not need it. A page left in is the canary.
    x86_ktest_row_isolated() {
        KCFG_TAG=isolated KCFG_LINE='CONFIG_X86_ISOLATE_KERNEL_ALWAYS=y' x86_ktest_row_cfgline "$@"
    }
    # covers: CONFIG_X86_ISOLATE_KERNEL_ALWAYS test
    par "ktest isolated kernel (x86)" x86_ktest_row_isolated "ktest isolated kernel (x86)" "" ""
    # covers: CONFIG_X86_ISOLATE_KERNEL_ALWAYS red
    par "ktest isolated kernel leak canary (x86)" x86_ktest_row_isolated "ktest isolated kernel leak canary (x86)" "" \
        "x86_ring3_root_lacks_kernel" "canary=x86-isolate-leak"
    par "ktest NMI flood register canary (x86)" x86_ktest_row_isolated "ktest NMI flood register canary (x86)" "" \
        "x86_nmi_flood_spares_ring3" "canary=x86-nmi-spoils-rbx"
} # gate rows

# gate-slot: ktest_bench_row 10
gate_rows_ktest_bench_row() {
    # Kconfig KTEST_BENCH: the in-kernel microbenchmarks (kernel/src/smokes/kbench.rs)
    # run and print one `# kbench` line per scenario, in virtual time. The row asserts
    # that the lines exist and that every task ran on its CPU, not a time.
    # kbench-same-cpu: the second task of a cross-CPU scenario shares the first one's CPU.
    ktest_bench_row() {
        local KTEST_FEATS="qemu,use-robot,ktest,ktest-bench,chaos,decisions,decisions-durable"
        KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" ktest_row "$1" "$2" "" "$3" "$4" "$5"
    }
} # gate rows

# gate-slot: ktest_bench_icount_isa 10
gate_rows_ktest_bench_icount_isa() {
        par "ktest bench, -icount ($isa)" ktest_bench_row "ktest bench, -icount ($isa)" "$isa" "" "" "$kbench_lines"
        par "ktest bench canary, -icount ($isa)" ktest_bench_row "ktest bench canary, -icount ($isa)" "$isa" "kbench_ipc_cross_core kbench_ipc_n_endpoints kbench_wake_local_remote" "canary=kbench-same-cpu" ""
} # gate rows

# gate-slot: estop_release_authority_binary_canary 10
gate_rows_estop_release_authority_binary_canary() {
    # ── Row 3 (static, no QEMU): the test-only proof constructor never ships ───
    #
    # `safety::ReleaseAuthority::for_test` and `safety::test_reset_operator_
    # authority` are `#[cfg(test)]` — compiled into `tests/host/behavior-tests`
    # (which pulls `safety.rs` in with `#[path]`) and this crate's own `cargo
    # test`, never into a kernel binary. This is the grep the module comments on
    # `ReleaseAuthority`/`estop_release` promise: a real kernel ELF, built
    # normally, must not contain the symbol. `nm`'s Rust v0 mangling embeds the
    # literal path components, so a plain string match on the demangled-looking
    # substring is enough — no demangler required, and no `^` anchor (the symbol
    # is preceded by the mangling prefix, not by a line start).
    #
    # NEGATIVE check, failure-only string: absence of "for_test" is what PASSES
    # here, so this is really a presence check inverted — `grep -q` returning
    # nonzero is success. Paired with a POSITIVE check on the same binary (the
    # production symbols the mechanism actually needs) so a kernel that failed to
    # link `safety.rs` at all — which would ALSO pass the negative half — cannot
    # read green here.
    estop_release_authority_binary_canary() {
        local label="safety: no test-only e-stop proof in the kernel binary"
        printf "  %-26s" "${label}..."
        # The e-stop's release authority is the robot's (use-robot): the robot cell.
        kbuild "qemu,use-robot"
        local elf="$AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel"
        if [ ! -f "$elf" ]; then
            bad; echo "      $elf does not exist after a supposedly successful build."
            return
        fi
        # `nm | grep -q` is the wrong shape under `set -o pipefail`: grep -q
        # exits on the first MATCH, nm takes SIGPIPE, the pipeline reports
        # 141 — so the positive check below read "not linked" on a kernel
        # that DOES link it (gate 182e). Symbols go to a file first.
        local syms="$CI_LOG_DIR/estop-canary-syms.txt"
        mkdir -p "$CI_LOG_DIR"
        nm "$elf" > "$syms" 2>/dev/null
        if grep -q "for_test" "$syms"; then
            bad; echo "      the kernel binary links a #[cfg(test)]-only symbol"
            echo "      (for_test) — the test-only release-authority bypass is"
            echo "      reachable from a real kernel image."
            return
        fi
        # The latch and its release moved from
        # `azos_behavior::safety` to `azos_actuation::estop`
        # (behavior re-exports it), so that is the symbol's path now.
        if ! grep -q "14azos_actuation5estop13estop_release" "$syms"; then
            bad; echo "      estop::estop_release is not linked into the kernel"
            echo "      at all — the canary above would pass vacuously against a"
            echo "      kernel that dropped the whole mechanism, so this positive"
            echo "      half is required, not optional."
            return
        fi
        ok
    }
    ci_row "safety: no test-only e-stop proof in the kernel binary" estop_release_authority_binary_canary
} # gate rows

# gate-slot: nvme_boot_row 30
gate_rows_nvme_dma_row() {
    # The per-device DMA limit (hwbus Device::dma_mask -> azos_dma::alloc_below
    # -> the NVMe queue and staging pages). QEMU's tree has no `dma-ranges`, so
    # tools/gate/nvme_dma_mask_row.sh boots the same kernel on edited copies of it
    # (none / above RAM / under RAM / translated bus) and checks NVMe comes up
    # or is refused accordingly. Canary (by hand, reverted): `alloc_page` in
    # nvme.rs ignoring `dma_mask` -> the "under RAM" and "translated bus"
    # variants bring NVMe up and the row FAILs.
    nvme_dma_row() { # nvme_dma_row <riscv64>
        local isa="$1" label="nvme: dma limit ($1)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local disk="$CI_LOG_DIR/nvme-dma-$isa.img" out="$CI_LOG_DIR/nvme-dma-$isa.out" kimg feats=qemu,pci,nvme
        kimg="$(nvme_boot_prepare "$isa" "$feats")" || return
        cp "$kimg" "$CI_LOG_DIR/kernel-nvme-dma-$isa"; kimg="$CI_LOG_DIR/kernel-nvme-dma-$isa"
        rm -f "$disk"; row_disk "$AZOS_OUT/build/disk.img" "$disk"
        par_ready
        if "$REPO_ROOT/tools/gate/nvme_dma_mask_row.sh" "$isa" "$kimg" "$disk" >"$out" 2>&1; then
            ok; rm -f "$disk" "$out" "$kimg"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    par "nvme: dma limit (riscv64)" nvme_dma_row riscv64
} # gate rows

# gate-slot: console_kconfig_row 10
gate_rows_console_kconfig_row() {
    # CONSOLE_LOGIN needs the native shell as the console program: `azos_limits`
    # refuses the others (build.rs), instead of building a login nothing asks for.
    # Canary: the refusal compiled out, the two refused cases build.
    console_kconfig_row() {
        printf "  %-26s" "console: Kconfig gates..."
        local tdir="$AZOS_OUT/target/console-kconfig" cfg="$AZOS_OUT/target/console-kconfig/console.config" out kase lines want got l k
        mkdir -p "$tdir"
        for kase in "login, native shell|CONFIG_CONSOLE_LOGIN=y CONFIG_USERSPACE_LOGIND=y|build" \
                    "login, no console program|CONFIG_CONSOLE_LOGIN=y CONFIG_USERSPACE_LOGIND=y CONFIG_CONSOLE_PROGRAM_NONE=y|refuse" \
                    "login, another console program|CONFIG_CONSOLE_LOGIN=y CONFIG_USERSPACE_LOGIND=y CONFIG_USERSPACE_HELLO=y CONFIG_CONSOLE_PROGRAM_HELLO=y|refuse"; do
            lines="$(printf '%s' "$kase" | cut -d'|' -f2)"; want="$(printf '%s' "$kase" | cut -d'|' -f3)"
            cp "$PRIMARY_CONFIG" "$cfg"
            for l in $lines; do
                k="${l%%=*}"
                grep -v -e "^$k=" -e "^# $k is not set" "$cfg" >"$cfg.d"; mv "$cfg.d" "$cfg"
                printf '%s\n' "$l" >>"$cfg"
            done
            grep -v '^CONFIG_CONSOLE_PROGRAM_SH=y$' "$cfg" >"$cfg.d"; mv "$cfg.d" "$cfg"
            (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1)
            for l in $lines; do
                grep -qxF -- "$l" "$cfg" || { bad; echo "      $(printf '%s' "$kase" | cut -d'|' -f1): the config lost $l"; return; }
            done
            if out="$(KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" build --release -p azos_limits 2>&1)"; then
                got=build
            elif printf '%s\n' "$out" | qgrep -q "validation FAIL: CONSOLE_LOGIN"; then
                got=refuse
            else
                got=error
            fi
            if [ "$got" != "$want" ]; then
                bad; echo "      $(printf '%s' "$kase" | cut -d'|' -f1): wanted $want, got $got"
                printf '%s\n' "$out" | grep -m3 -E "^error|validation FAIL" | sed 's/^/        /'
                return
            fi
        done
        ok
    }
    ci_row "console: Kconfig gates" console_kconfig_row
    # Cargo feature `personality-linux` and Kconfig PERSONALITY_LINUX are two spellings of one
    # fact, and `azos_syscall` refuses a build in which they differ. The
    # feature is named by hand here, as a build outside the Kconfig flow would.
    # Canary: the assertion removed, the two disagreeing builds go through.
    linuxabi_kconfig_row() {
        printf "  %-26s" "personality-linux: feature and Kconfig agree..."
        local tdir="$AZOS_OUT/target/linuxabi-kconfig" cfg="$AZOS_OUT/target/linuxabi-kconfig/linuxabi.config" out kase on want got
        mkdir -p "$tdir"
        for kase in "feature on, Kconfig on|y|--features personality-linux|build" \
                    "feature on, Kconfig off|n|--features personality-linux|refuse" \
                    "feature off, Kconfig on|y||refuse"; do
            on="$(printf '%s' "$kase" | cut -d'|' -f2)"; want="$(printf '%s' "$kase" | cut -d'|' -f4)"
            cp "$PRIMARY_CONFIG" "$cfg"
            grep -v -e '^CONFIG_PERSONALITY_LINUX=' -e '^# CONFIG_PERSONALITY_LINUX is not set' "$cfg" >"$cfg.d"; mv "$cfg.d" "$cfg"
            if [ "$on" = y ]; then echo "CONFIG_PERSONALITY_LINUX=y" >>"$cfg"; else echo "# CONFIG_PERSONALITY_LINUX is not set" >>"$cfg"; fi
            (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1)
            if [ "$on" = y ]; then grep -qx "CONFIG_PERSONALITY_LINUX=y" "$cfg"; else grep -qx "# CONFIG_PERSONALITY_LINUX is not set" "$cfg"; fi \
                || { bad; echo "      $(printf '%s' "$kase" | cut -d'|' -f1): the config lost PERSONALITY_LINUX=$on"; return; }
            if out="$(KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" "$CARGO" check --release -p azos_syscall $(printf '%s' "$kase" | cut -d'|' -f3) 2>&1)"; then
                got=build
            elif printf '%s\n' "$out" | qgrep -q "cargo feature .linux-abi. and Kconfig PERSONALITY_LINUX disagree"; then
                got=refuse
            else
                got=error
            fi
            if [ "$got" != "$want" ]; then
                bad; echo "      $(printf '%s' "$kase" | cut -d'|' -f1): wanted $want, got $got"
                printf '%s\n' "$out" | grep -m3 -E "^error" | sed 's/^/        /'
                return
            fi
        done
        ok
    }
    ci_row "personality-linux: feature and Kconfig agree" linuxabi_kconfig_row
} # gate rows

# gate-slot: generic_boot_row 20
gate_rows_generic_riscv64_builds_no_robot_crate() {
    # Skipped (CI_TIER=rows), a build row deletes its image: the boot row
    # below finds none rather than a previous run's (tools/gate/gate_needs.tsv
    # names the build row for it).
    if ci_row_begin "generic: riscv64 builds, no robot crate"; then generic_build_row rv
    else rm -f "$GENERIC_DIR/riscv64imac-unknown-none-elf/release/kernel"; fi; ci_row_end
} # gate rows

# gate-slot: generic_aarch64_builds_no_robot_crate 10
gate_rows_generic_aarch64_builds_no_robot_crate() {
    if ci_row_begin "generic: aarch64 builds, no robot crate"; then generic_build_row arm
    else rm -f "$GENERIC_DIR/aarch64-unknown-none-softfloat/release/kernel"; fi; ci_row_end
} # gate rows

# gate-slot: fuzz_row 10
gate_rows_fuzz_row() {
    fuzz_row() { # fuzz_row <label> <spec>
        printf "  %-26s" "${1}..."
        local fuzz_out
        if fuzz_out="$(bash "${REPO_ROOT}/tools/gate/fuzz.sh" check "$2" 2>&1)"; then
            ok
        else
            bad; printf '%s\n' "$fuzz_out"
        fi
    }
} # gate rows

# gate-slot: fuzz_fuzz_spec 10
gate_rows_fuzz_fuzz_spec() {
        host_job fuzz_row "fuzz: ${fuzz_spec#*:}" "$fuzz_spec"
} # gate rows

# gate-slot: compmgr_up_row 10
gate_rows_compmgr_up_row() {
# ── The manager is up on a plain development image ───────────────────────────
#
# tools/gate/compmgr_up_row.py does `make defconfig-generic-sbc-<isa>-dev+qemu`
# (no overlay), `make build`, `make qemu` and holds the console to the manager
# accounting for its whole plan: no `cannot map the plan`, no spawn refused for
# its budget. The idle rows sample the manager's Domain for five guest seconds
# after that point; the one-page canary must reach the OTA refusal.
compmgr_up_row() { # compmgr_up_row <isa> <scenario> <label>
    local isa="$1" scenario="$2" label="$3" out args=("$1")
    [ "$scenario" = pass ] || args+=("$scenario")
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/compmgr-up-$isa-$scenario.out"
    par_ready
    if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
        python3 "$REPO_ROOT/tools/gate/compmgr_up_row.py" "${args[@]}" >"$out" 2>&1; then
        ok; rm -f "$out"
    else
        bad; sed 's/^/      /' "$out"
    fi
}
host_row_compmgr_up_judge() {
    local label="compmgr up: the row's judge" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "$REPO_ROOT/tools/gate/compmgr_up_row.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
}
par "compmgr up: the row's judge" host_row_compmgr_up_judge
} # gate rows

# gate-slot: compmgr_up_cu_isa_plain_dev_qemu 10
gate_rows_compmgr_up_cu_isa_plain_dev_qemu() {
    par -s "compmgr up: $cu_isa plain dev+qemu" compmgr_up_row "$cu_isa" pass "compmgr up: $cu_isa plain dev+qemu"
    par -s "compmgr: idle wakeups ($cu_isa)" compmgr_up_row "$cu_isa" idle "compmgr: idle wakeups ($cu_isa)"
} # gate rows

# gate-slot: compmgr_up_riscv64_budget_canary 10
gate_rows_compmgr_up_riscv64_budget_canary() {
par -s "compmgr up: riscv64 budget canary" compmgr_up_row riscv64 budget-canary "compmgr up: riscv64 budget canary"
par -s "compmgr up: riscv64 settled lie canary" compmgr_up_row riscv64 settled-lie-canary "compmgr up: riscv64 settled lie canary"
par -s "compmgr: idle wakeups (riscv64 poll canary)" compmgr_up_row riscv64 poll-canary "compmgr: idle wakeups (riscv64 poll canary)"
} # gate rows

# gate-slot: debug_row 10
gate_rows_debug_row() {
# ── `make debug` (Kconfig-independent: the generic preset of each ISA) ──────
#
# tools/gate/debug_row.py does what the owner types in the gate's own output
# directory (`make defconfig ARCH=<isa> PRESET=generic`, `make build`, `make
# debug`) and attaches the debugger `make debug` printed: gdb on riscv64, lldb
# on aarch64 and x86_64. It reads pc while QEMU is stopped at reset, lets the
# kernel boot to the shell prompt, then `azos-slide <the KASLR base>` and
# `kernel::kernel_main` must read at the address and with the bytes the ELF
# gives. The canary is in the row: `azos-slide` given a base one 2 MiB step
# off must NOT match, or the row fails.
debug_row() { # debug_row <riscv64|aarch64|x86_64>
    local isa="$1" label="debug: $1" out
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/debug-$isa.out"
    par_ready
    if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" python3 "$REPO_ROOT/tools/gate/debug_row.py" "$isa" >"$out" 2>&1; then
        ok; rm -f "$out" "$CI_LOG_DIR/debug-$isa.log"
    else
        bad; sed 's/^/      /' "$out"; echo "      logs kept: $CI_LOG_DIR/debug-$isa.*"
    fi
}
} # gate rows

# gate-slot: debug_dbg_isa 10
gate_rows_debug_dbg_isa() {
    par -s "debug: $dbg_isa" debug_row "$dbg_isa"
} # gate rows

# gate-slot: core_tier_rows_ran 10
gate_rows_core_tier_rows_ran() {
# The core tier is green only when every row it lists ran: a skip, whatever its reason, is a failure here.
if [ -n "$CI_CORE" ]; then
    printf "  %-26s" "core tier: every row ran..."
    if core_out="$(python3 "$REPO_ROOT/tools/gate/core_rows.py" ran "$CI_CORE" "$CI_LEDGER" "$CI_ROWS_TSV" 2>&1)"; then
        ok; printf '%s\n' "$core_out" | sed 's/^/      /'
    else
        bad; printf '%s\n' "$core_out" | sed 's/^/      /'
    fi
fi
} # gate rows

# gate-slot: executed_rows_ledger 10
gate_rows_executed_rows_ledger() {
# Every row the run expected (taken before its first row) ran once and printed its verdicts.
printf "  %-26s" "executed-rows ledger..."
if ledger_out="$(python3 "$CI_GATE_SRC/ledger_check.py" check "$CI_LEDGER" "$CI_LEDGER_EXPECT" "$CI_GATE_SRC/rows" "$CI_GATE_SRC/ledger_multi.tsv" 2>&1)"; then
    ok
else
    bad; { printf '%s\n' "$ledger_out"; cat "$CI_LEDGER_EXPECT.err" 2>/dev/null; } | sed 's/^/      /'
fi
} # gate rows

# gate-slot: syscall_number_literals 10
gate_rows_syscall_number_literals() {
# Syscall-number single-source-of-truth check (follow-on to 1195b1e).
#
# 1195b1e collapsed four independent tables of `SYS_*` literals into one
# (crates/core/abi/src/syscall_nr.rs) and made the other three re-export or derive
# it instead of restating it. Nothing stops a FIFTH from appearing — a new
# crate, a shim, or a userspace program hardcoding `const SYS_FOO: u64 = 123;`
# again — and a renumbered syscall silently disagreeing with a copy nobody is
# watching is exactly the seccomp hazard that commit closed (a filter built
# from the wrong table grants a DIFFERENT syscall than the one it names, with
# nothing red anywhere).
# The scan and what it cannot catch are in tools/gate/sysnr_scan.sh; a scan that dies or
# sees too few files is a FAIL, never a clean row.
if ci_row_begin "syscall-number literals"; then
printf "  %-26s" "syscall-number literals..."
if sys_nr_out="$(bash "$REPO_ROOT/tools/gate/sysnr_scan.sh" "$REPO_ROOT" 2>&1)"; then
    ok
else
    bad
    printf '%s\n' "$sys_nr_out" | sed 's/^/      /'
fi
fi; ci_row_end
if ci_row_begin "syscall-number scan canary"; then
printf "  %-26s" "syscall-number canary..."
# The self-test plants a duplicate literal and a killed grep in a scratch tree; with the
# scan replaced by one that always says clean it must fail on both.
sys_nr_out="$(bash "$REPO_ROOT/tools/gate/sysnr_scan_selftest.sh" 2>&1)"; sys_nr_rc=$?
sys_nr_cout="$(SYSNR_SELFTEST_CANARY=1 bash "$REPO_ROOT/tools/gate/sysnr_scan_selftest.sh" 2>&1)"; sys_nr_crc=$?
if [ "$sys_nr_rc" -eq 0 ] && [ "$sys_nr_crc" -eq 1 ] \
    && printf '%s\n' "$sys_nr_cout" | qgrep -q '^FAIL: a planted duplicate' \
    && printf '%s\n' "$sys_nr_cout" | qgrep -q '^FAIL: a killed scan'; then
    ok
else
    bad
    printf '%s\n%s\n' "$sys_nr_out" "$sys_nr_cout" | sed -n 1,8p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: executed_rows_ledger 20
gate_rows_pkg_base_admission_isas() {
pkg_base_row() { # <label> <isa>
    printf "  %-26s" "$1..."
    if logged make "test-pkg-base-$2"; then ok; else bad; fi
}
host_job pkg_base_row "azpkg: base admits package (riscv64)" riscv64
host_job pkg_base_row "azpkg: base admits package (aarch64)" aarch64
host_job pkg_base_row "azpkg: base admits package (x86_64)" x86_64
} # gate rows

# gate-slot: opt_s_canary_row 9990
gate_rows_tools_mutant_rows() {
# Mutants of the gate's own tools and of the public contract's text.
host_job mutant_row "gate: ARM ntest lacks entropy canary" arm-ntest-no-rng
host_job mutant_row "gate: ARM abitest lacks entropy canary" arm-abitest-no-rng
host_job mutant_row "gate: OTA listener lacks entropy canary" ota-listener-no-rng
host_job mutant_row "gate: sealed log lacks its launcher canary" seal-disk-no-manager
host_job mutant_row "gate: VMMD requires one unneeded row canary" vmmd-one-unneeded
host_job mutant_row "arm: Cortex-A53 load pair flagged canary" a53-load-pair-flagged
host_job mutant_row "docs: package volume canary" doc-package-volume
host_job mutant_row "docs: register deadline canary" doc-register-deadline
host_job mutant_row "docs: slotless verify canary" doc-slotless-verify
host_job mutant_row "docs: release login canary" doc-release-login
host_job mutant_row "docs: release lockdown canary" doc-release-lockdown
host_job mutant_row "docs: riscv cfi canary" doc-riscv-cfi
host_job mutant_row "docs: kernel bti canary" doc-kernel-bti
host_job mutant_row "docs: key probe canary" doc-key-probe
host_job mutant_row "docs: pool unconditional canary" doc-pool-unconditional
host_job mutant_row "docs: kaslr everywhere canary" doc-kaslr-everywhere
host_job mutant_row "docs: seal autoprobe canary" doc-seal-autoprobe
host_job mutant_row "docs: login default off canary" doc-login-default-off
host_job mutant_row "docs: empty login open canary" doc-empty-login-open
host_job mutant_row "docs: vdso always canary" doc-vdso-always
host_job mutant_row "docs: call transfer untyped canary" doc-call-transfer-untyped
host_job mutant_row "docs: reply transfer untyped canary" doc-reply-transfer-untyped
host_job mutant_row "docs: chain always canary" doc-chain-always
host_job mutant_row "docs: abi chain always canary" doc-abi-chain-always
host_job mutant_row "docs: submit never blocks canary" doc-submit-never-blocks
host_job mutant_row "docs: file quota nospace canary" doc-file-quota-nospace
host_job mutant_row "docs: kaslr print always canary" doc-kaslr-print-always
host_job mutant_row "docs: dev floor off canary" doc-dev-floor-off
host_job mutant_row "docs: memobj eight tasks canary" doc-memobj-eight-tasks
} # gate rows
