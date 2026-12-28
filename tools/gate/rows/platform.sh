# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: aarch64_kernel_boots_gicv2 5
gate_rows_aarch64_kernel_boots_gicv2_platform() {

# A kernel for a board with a Cortex-A53 (A64_ERRATUM_835769): it builds for the kernel's own target description and holds no
# pair of the erratum (`make` reads the ELF). The gate's plain kernel does hold some, or the check looks at nothing.
if ci_row_begin "aarch64 kernel for a cortex-a53 (build)"; then
    printf "  %-26s" "aarch64 kernel for a cortex-a53 (build)..."
    a53_dir="$AZOS_OUT/build/a53-kernel"; mkdir -p "$a53_dir"
    { cat config/defconfigs/generic-sbc-aarch64-dev+qemu.config; echo CONFIG_A64_ERRATUM_835769=y; } >"$a53_dir/a53.defconfig"
    if [ -f "$A64_KERNEL_OUT" ] && python3 tools/lint/a53_835769.py "$A64_KERNEL_OUT" >/dev/null 2>&1; then
        bad; echo "      the plain kernel holds no pair either: the check proves nothing"
    elif ! make kernel-aarch64 AARCH64_DEFCONFIG="$a53_dir/a53.defconfig" AARCH64_KCONFIG="$a53_dir/a53.config" \
            AARCH64_KTARGET_ENV="CARGO_TARGET_DIR=$a53_dir/target" AARCH64_IMG="$a53_dir/kernel.img" \
            AARCH64_ELF="$a53_dir/target/aarch64-unknown-none-softfloat/release/kernel" >"$a53_dir/build.log" 2>&1; then
        bad; grep -E 'error|FAIL|a53_' "$a53_dir/build.log" | sed -n '1,8s|^|      |p'; echo "      log kept: $a53_dir/build.log"
    elif ! grep -qx 'CONFIG_A64_ERRATUM_835769=y' "$a53_dir/a53.config" || ! grep -q '^a53_835769: ok' "$a53_dir/build.log"; then
        bad; echo "      the build did not check the kernel: A64_ERRATUM_835769 lost, or no a53_835769 line in $a53_dir/build.log"
    else
        ok; rm -rf "${a53_dir:?}"
    fi
    ci_row_end
fi
} # gate rows

# gate-slot: ktest_row 36
gate_rows_riscv64_uefi_boot_platform() {
    host_job mutant_row "uefi: short tree canary" fdt-write-short-tree
} # gate rows

# gate-slot: raspi3b_row 10
gate_rows_raspi3b_row() {
# ── aarch64 on QEMU raspi3b: the same kernel on a Raspberry Pi 3 B ───────────
#
# BCM2837 (four Cortex-A53, Armv8.0), RAM at 0, no GIC, no PSCI: the board the
# owner tests on. The image is the `virt` rows' kernel from the same profile
# plus the Pi's drivers the gate's base features leave out (the PM block, the
# VideoCore mailbox, the DWC2 host and the CDC class), and without
# `wdt-bcm2835-pm-arm` (Kconfig WDT_BCM2835_PM_ARM, y on a real Pi): QEMU's PM
# model resets the machine on the arming write itself (no countdown), so an
# armed PM watchdog would reboot it at the scheduler's start; the block stays
# the reset handler. Every board fact comes from the device tree the firmware
# would pass: tests/host/dtb-tests/fixtures/qemu-raspi3b.dtb, Linux's
# bcm2837-rpi-3-b.dts (U-Boot 2025.07's dts/upstream) compiled and dumped by
# QEMU (`dumpdtb=`; QEMU patches `/memory` to the same 0x3c000000 again).
# What each part proves, by its marker:
#   - the load address: the firmware's 0x80000 with RAM at 0, the image linked
#     for 0x4008_0000 (boot.S "Where RAM is", KASLR relocating from the link
#     PA): the banner at all;
#   - the console from /chosen/stdout-path (`serial1`, the mini UART): QEMU's
#     second serial is stdio (`-serial null -serial stdio`);
#   - the BCM2836 local controller + armctrl backend: the tick (CNTV through
#     the local block) and `[SGI] sent by hart 0, received by hart 1` (mailbox
#     0 of core 1);
#   - spin-table SMP: three CPUs released into the kernel's pen, all online;
#   - no PSCI: the conduit is None, so no SMC reaches an EL3 with nothing there.
# Mode `usb` adds a CDC-ECM `usb-net` on the DWC2 root port (QEMU has no
# smsc95xx): the firmware powers the USB domain (SET_POWER_STATE, the
# mailbox), the DMA domain moves every address by the VideoCore's 0xc0000000
# (`dma-ranges`), and the device enumerates. Mode `reboot` types `reboot`:
# with no /psci the PM block resets the SoC, so the banner comes twice.
# Canaries (by hand, each turns its row red): boot.S without the DRAM-base
# derivation (`mov x23, #0x40000000`: the bootstrap map covers no RAM, an
# empty log); `bcm2836::iar` returning 1023 for a mailbox (no SGI); the spin
# table release skipped (harts 1..3 never online); `MmioView::bus_of` without
# the offset (the DWC2 DMA lands in the wrong place: no `attached`).
fw_ram_markers() { # fw_ram_markers <resolved .config> <RAM base> <firmware span MiB> [source]
    local cap mib="$3" source="${4:-DTB}"
    cap="$(kconf_val "$1" FW_MEM_CEILING_MIB)" || return 1
    [[ "$cap" =~ ^[0-9]+$ ]] || return 1
    cap=$((10#$cap))
    if [ "$cap" -gt 0 ] && [ "$mib" -gt "$cap" ]; then
        printf '[MM] firmware RAM 0x%x + %d MiB cut to the ceiling of %d MiB (FW_MEM_CEILING_MIB)\n' "$2" "$mib" "$cap"
        mib="$cap"
    fi
    printf '[MM] RAM detected via %s: 0x%x - 0x%x (%d MiB)\n' "$source" "$2" $(( $2 + (mib << 20) )) "$mib"
}
raspi3b_row() { # raspi3b_row <label> <shell|usb|reboot>
    local label="$1" mode="$2"
    local ram_base ram_bytes extra cpus
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log fifo kimg dtb="$REPO_ROOT/tests/host/dtb-tests/fixtures/qemu-raspi3b.dtb"
    local feats="qemu,wdt-bcm2835-pm,rpi-firmware,usb-dwc2,usb-cdc,CONFIG_WDT_BCM2835_PM_ARM=n"
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; fifo="$CI_LOG_DIR/${slug}.fifo"; kimg="$CI_LOG_DIR/${slug}.img"
    rm -f "$log" "$fifo" "$kimg"
    if [ ! -f "$dtb" ]; then bad; echo "      no device tree: $dtb"; return; fi
    if ! read -r ram_base ram_bytes extra < <(fdtget -tu "$dtb" /memory@0 reg) ||
       [ -z "$ram_bytes" ] || [ -n "$extra" ] || (( ram_bytes % (1 << 20) != 0 )) ||
       ! cpus="$(fdtget -l "$dtb" /cpus | grep -c '^cpu@')"; then
        bad; echo "      could not read the raspi3b RAM and CPU layout from $dtb"; return
    fi
    if ! a64_kbuild "$feats"; then
        bad; echo "      aarch64 --features $feats did not build"; return
    fi
    cp "$A64_IMG" "$kimg"
    if ! mkfifo "$fifo"; then bad; echo "      mkfifo failed: $fifo"; rm -f "$kimg"; return; fi
    local usb=()
    [ "$mode" = usb ] && usb=(-device usb-net,netdev=n0 -netdev user,id=n0)
    par_ready
    qemu_wait
    "$QEMU_A64" -M raspi3b -dtb "$dtb" -kernel "$kimg" -nographic -monitor none \
        -serial null -serial stdio ${usb[@]+"${usb[@]}"} <"$fifo" >"$log" 2>&1 &
    local pid=$! i=0 sent=0 done=""
    exec 9>"$fifo"
    while [ "$i" -lt 240 ]; do
        grep -aqiE "KERNEL PANIC|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        case "$mode" in
            shell) grep -aqF "help              - this message" "$log" 2>/dev/null && { done=1; break; } ;;
            usb) grep -aqE '\[USB\] slot [0-9]+ on root port [0-9]+: 0525:a4a2 class 02:00:00 attached' "$log" 2>/dev/null \
                     && { done=1; break; } ;;
            reboot) [ "$(grep -acF 'AzOS Rust kernel booted! (aarch64)' "$log")" -ge 2 ] && { done=1; break; } ;;
        esac
        if [ "$sent" -eq 0 ] && grep -aqE "$RECOVERY_PROMPT_RE" "$log" 2>/dev/null; then
            local cmd=help
            [ "$mode" = reboot ] && cmd=reboot
            if [ "$mode" != usb ]; then
                ( printf '%s' "$cmd" | while IFS= read -r -n1 b; do printf '%s' "$b"; sleep 0.05; done; printf '\r' ) >&9 2>/dev/null
            fi
            sent=1
        fi
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    exec 9>&-
    rm -f "$fifo" "$kimg"
    if grep -aqiE "KERNEL PANIC|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel crashed:"
        grep -a -m3 -iE "KERNEL PANIC|AARCH64-TRAP|  at " "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if grep -aqF "FAILED:" "$log" 2>/dev/null; then
        bad; echo "      the boot log reported a failure:"
        grep -a "FAILED:" "$log" | tr -d '\r' | head -5 | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local missing="" m
    for m in "AzOS Rust kernel booted! (aarch64)" \
             "[BOOT] Entered at: EL2" \
             "[BOOT] Console:    BCM2835 mini UART at 0x3f215040 (device tree stdout-path)" \
             "[DTB] Parsed FDT — mem=$(printf '0x%x+0x%x' "$ram_base" "$ram_bytes") ($cpus CPUs)" \
             "[SMP] spin table: 3 CPU(s) released into the kernel's pen" \
             "[IRQ] device tree names no GIC but the BCM2836 pair: local=0x40000000" \
             "[IRQ] BCM2836 local=0x40000000 + armctrl=0x3f00b200 initialized" \
             "[SMP] PSCI conduit: None (from FDT: no /psci node)" \
             "[SMP] hart 1 online" "[SMP] hart 2 online" "[SMP] hart 3 online" \
             "[SMP] hart 3 took" \
             "[SGI] sent by hart 0, received by hart 1: count=" \
             "[HWBUS] watchdog@7e100000 dt:brcm,bcm2835-pm base=0x3f100000"; do
        grep -aqF "$m" "$log" 2>/dev/null || missing="$missing\n        $m"
    done
    local ram_lines
    if ram_lines="$(fw_ram_markers "$AARCH64_CONFIG" "$ram_base" "$((ram_bytes >> 20))")"; then
        while IFS= read -r m; do
            grep -aqF "$m" "$log" 2>/dev/null || missing="$missing\n        $m"
        done <<<"$ram_lines"
    else
        missing="$missing\n        invalid or missing FW_MEM_CEILING_MIB in $AARCH64_CONFIG"
    fi
    grep -aqE "$RECOVERY_PROMPT_RE" "$log" 2>/dev/null || missing="$missing\n        the recovery prompt"
    grep -aqE "\[TIMER\] ticks: 5 in [0-9]+ ms" "$log" 2>/dev/null || missing="$missing\n        [TIMER] ticks: 5 in N ms"
    case "$mode" in
        shell) grep -aqF "help              - this message" "$log" || missing="$missing\n        the help table (typed help)" ;;
        usb)
            for m in "[DMA] devices at 0x3f003000..=0x40000000: bus address = CPU address + 0xc0000000" \
                     "[USB] usb@7e980000: firmware power domain 6 (device 3) on" \
                     "[USB] DWC2 usb@7e980000: 1 port"; do
                grep -aqF "$m" "$log" || missing="$missing\n        $m"
            done
            grep -aqE '\[USB\] slot [0-9]+ on root port [0-9]+: 0525:a4a2 class 02:00:00 attached' "$log" \
                || missing="$missing\n        [USB] ... 0525:a4a2 class 02:00:00 attached (usb-net)" ;;
        reboot)
            grep -aqF "[RECOVERY] System reboot..." "$log" || missing="$missing\n        [RECOVERY] System reboot..."
            [ "$(grep -acF 'AzOS Rust kernel booted! (aarch64)' "$log")" -ge 2 ] \
                || missing="$missing\n        a second banner (the PM block's reset)" ;;
    esac
    if [ -n "$missing" ] || [ -z "$done" ]; then
        bad; echo "      the raspi3b boot did not reach:"; printf "%b\n" "${missing:-        (its end marker: timeout)}"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par "aarch64 raspi3b boots to the shell" raspi3b_row "aarch64 raspi3b boots to the shell" shell
par "aarch64 raspi3b USB via DWC2" raspi3b_row "aarch64 raspi3b USB via DWC2" usb
par "aarch64 raspi3b reboots via the PM block" raspi3b_row "aarch64 raspi3b reboots via the PM block" reboot
} # gate rows

# gate-slot: rt7_row 20
gate_rows_rt7_drone_default_row() {
# The drone profile's default, without a boot: Robot drone → Contain.
rt7_drone_default_row() {
    printf "  %-26s" "rt7: drone → contain..."
    mkdir -p "$CI_LOG_DIR"
    local cfg; cfg="$(cd "$CI_LOG_DIR" && pwd)/rt7-drone.config"
    cp "${REPO_ROOT}/config/defconfigs/${GATE_ROBOT_DEFC_RV}.config" "$cfg"
    echo "CONFIG_ROBOT_DRONE=y" >>"$cfg"
    if (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
       && grep -q '^CONFIG_ROBOT_DRONE=y$' "$cfg" && grep -q '^CONFIG_PANIC_POLICY_CONTAIN=y$' "$cfg" \
       && grep -q '^CONFIG_PANIC_POLICY_RESET=y$' "$ROBOT_PRIMARY_CONFIG"; then
        ok; rm -f "$cfg"
    else
        bad; echo "      drone .config: $(grep 'ROBOT_DRONE\|PANIC_POLICY' "$cfg" | tr '\n' ' ')"
        echo "      qemu .config:  $(grep 'PANIC_POLICY' "$ROBOT_PRIMARY_CONFIG" | tr '\n' ' ')"
    fi
}
ci_row "rt7: drone → contain" rt7_drone_default_row
} # gate rows

# gate-slot: host_cfg_row 670
gate_rows_dtb_rng_seed_wipe_canary() {
host_job mutant_row "dtb: rng-seed wipe canary" dt-seed-no-wipe
host_job mutant_row "dtb: dropped hart keeps the block size canary" dtb-dropped-hart-block
host_job mutant_row "dtb: tree past the map kept canary" dtb-keep-unmapped
host_job mutant_row "board: console address guessed canary" console-address-guessed
host_job mutant_row "dtb: tick line fixed canary" virt-timer-line-fixed
host_job mutant_row "dtb: tick line names canary" virt-timer-names-ignored
} # gate rows

# gate-slot: host_cfg_row 680
gate_rows_dtb_ram_map() {
# Every RAM bank and every reservation of a tree, and one mutant per way to lose one (tests/host/dtb-tests, `memory_map`).
host_job host_group_row "dtb: RAM map" dtb-tests memory_map::
host_job mutant_row "dtb: first RAM entry only canary" dt-mem-first-entry
host_job mutant_row "dtb: disabled RAM bank canary" dt-mem-disabled-bank
host_job mutant_row "dtb: reservation block canary" dt-reservation-block-skip
host_job mutant_row "dtb: no-map canary" dt-no-map-ignored
host_job mutant_row "dtb: reservation dropped canary" dt-reservation-dropped
host_job mutant_row "dtb: descriptors over the tree canary" dt-descriptors-over-tree
host_job mutant_row "dtb: damaged tree canary" dt-damaged-tree-accepted
host_job mutant_row "dtb: packed range dropped canary" dt-packed-range-dropped
host_job mutant_row "aarch64: boot window hole canary" a64-window-hole-kept
} # gate rows

# gate-slot: host_cfg_row 685
gate_rows_dtb_interrupt_parent() {
# A line belongs to the controller it goes to (tests/host/dtb-tests, `interrupt_parent`), and one mutant per way to take another's.
host_job host_group_row "dtb: interrupt parent" dtb-tests interrupt_parent::
host_job mutant_row "dtb: interrupt parent ignored canary" dt-irq-parent-ignored
host_job mutant_row "dtb: bus no interrupt parent canary" dt-irq-bus-not-parent
host_job mutant_row "dtb: interrupts-extended second canary" dt-irq-extended-second
host_job mutant_row "dtb: trigger of another parent canary" dt-irq-trigger-parent
host_job mutant_row "dtb: CPU line of another parent canary" dt-irq-cpu-line-parent
host_job mutant_row "dtb: Pi 3 bank as a line canary" dt-irq-bcm-bank-raw
host_job host_group_row "dtb: structure block bound" dtb-tests structure_block_ends_where_stated
host_job mutant_row "dtb: structure size ignored canary" dtb-struct-size-ignored
host_job mutant_row "dtb: name prefix taken canary" dtb-name-prefix-matches
host_job host_group_row "dtb: checked tree" dtb-tests checked_tree::
# dtb-check-skip-canary: the check does not read the structure block.
host_job host_canary_row "dtb: checked tree tokens canary" dtb-tests dtb-check-skip-canary hostile_tokens_are_refused
host_job mutant_row "dtb: checked tree overlap canary" dtb-check-overlap-ignored
host_job mutant_row "dtb: checked tree depth canary" dtb-check-depth-unbounded
host_job mutant_row "dtb: unchecked seed canary" dtb-seed-damage-ignored
host_job mutant_row "dtb: empty strings hide overlap canary" dtb-empty-strings-mask-overlap
host_job mutant_row "dtb: short relocated extent canary" dtb-relocated-size-short
host_job mutant_row "dtb: version 16 padding canary" dtb-v16-padding-as-size
host_job mutant_row "dtb: KASLR seed retained canary" dtb-kaslr-seed-retained
host_job mutant_row "dtb: firmware window ignored canary" dtb-window-ignored
host_job mutant_row "dtb: lost boot validation canary" dtb-handoff-lost
host_job mutant_row "dtb: trailing structure accepted canary" dtb-after-end-accepted
host_job mutant_row "dtb: absent PSCI selects conduit canary" dtb-psci-absence-ignored
host_job mutant_row "dtb: supplied damage ignored canary" dtb-damage-as-absent
} # gate rows

# gate-slot: ktest_row 45
gate_rows_ktest_two_ram_nodes() {
    # Two NUMA nodes give two `/memory` nodes that touch: the boot must use both. The ceiling is off, or it cuts the second.
    two_ram_nodes_row() { # two_ram_nodes_row <label> <rv|arm> <RAM base>
        mkdir -p "$CI_LOG_DIR"
        local cfg_isa="$2" cfg node_mib=2048 range
        [ "$2" = arm ] && cfg_isa=a64
        cfg="$(gate_config_plus "$cfg_isa" "two-ram-$2" CONFIG_FW_MEM_CEILING_MIB=0)" \
            || { printf "  %-26s" "${1}..."; bad; echo "      could not turn the RAM ceiling off"; return; }
        range="$(printf '0x%x - 0x%x \\(%d MiB\\)' "$3" $(( $3 + (2 * node_mib << 20) )) $(( 2 * node_mib )))"
        local -x KTEST_QEMU_EXTRA="-m $(( 2 * node_mib ))M -object memory-backend-ram,id=m0,size=${node_mib}M -object memory-backend-ram,id=m1,size=${node_mib}M -numa node,memdev=m0 -numa node,memdev=m1"
        if [ "$2" = arm ]; then local AARCH64_CONFIG="$cfg"; else local -x KCONFIG_CONFIG="$cfg"; fi
        ktest_row "$1" "$2" "" "" "" "^\[MM\] RAM detected via DTB: ${range}\$"
    }
    par "ktest two RAM nodes (rv)" two_ram_nodes_row "ktest two RAM nodes (rv)" rv 0x80000000
    par "ktest two RAM nodes (arm)" two_ram_nodes_row "ktest two RAM nodes (arm)" arm 0x40000000
    # Kconfig DTB_IMAGE_REQUIRED on a kernel that carries no tree: said, and nothing starts.
    fw_tree_refused_row() { # fw_tree_refused_row <label>
        local cfg log pid i=0 said='[DTB] FAILED: this security posture does not boot on the firmware'
        printf "  %-26s" "${1}..."
        mkdir -p "$CI_LOG_DIR"
        cfg="$(gate_config_plus rv dtb-required CONFIG_DTB_IMAGE_REQUIRED=y)" || { bad; echo "      could not ask for the image's tree"; return; }
        local -x KCONFIG_CONFIG="$cfg"
        kbuild qemu || { bad; echo "      riscv64 did not build"; return; }
        log="$CI_LOG_DIR/dtb-required.log"; rm -f "${log:?}"
        cp "$KERNEL" "$ROW_DIR/dtb-required.elf"
        par_ready
        qemu_wait
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$ROW_DIR/dtb-required.elf" </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt 120 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqF "$said" "$log" && { sleep 3; break; }
            grep -aqE 'Starting scheduler on boot CPU|KERNEL PANIC' "$log" && break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if grep -aqF "$said" "$log" && ! grep -aqE 'Starting scheduler on boot CPU|KERNEL PANIC' "$log"; then ok; rm -f "${log:?}"
        else bad; echo "      the boot went on, or stopped for something else; log kept: $log"; fi
    }
    par "riscv64: firmware tree refused" fw_tree_refused_row "riscv64: firmware tree refused"
    # OpenSBI marks its own RAM no-map; the canary leaves it mapped.
    par "ktest device tree RAM canary (rv)" ktest_row "ktest device tree RAM canary (rv)" rv "" "mm_fdt_ram_map" "canary=fdt-ram-map-skip"
} # gate rows

# gate-slot: host_cfg_row 686
gate_rows_dtb_image_tree() {
# The tree of a signed image with the firmware's bounded facts (Kconfig DTB_FROM_IMAGE), and one mutant per bound.
host_job host_group_row "dtb: image tree" dtb-tests image_tree::
host_job host_group_row "topology: device tree source" topology-tests tree_source_is_the_boots
host_job mutant_row "dtb: RAM window ignored canary" dt-image-window-ignored
host_job mutant_row "dtb: absent CPU kept canary" dt-image-cpu-kept
host_job mutant_row "dtb: any MAC taken canary" dt-image-mac-any
host_job mutant_row "dtb: no-map of the firmware lost canary" dt-image-no-map-lost
host_job mutant_row "dtb: name of an ACPI TPM lost canary" dt-image-tpm-name-lost
host_job mutant_row "dtb: boot facts in the digest canary" dt-identity-boot-facts
host_job mutant_row "topology: device tree source ignored canary" topo-dtb-source-ignored
host_job host_group_row "topology: required tree of the image" topology-tests required_image_tree_refuses_firmware
host_job mutant_row "topology: firmware tree boots anyway canary" firmware-tree-boots-anyway
} # gate rows

# gate-slot: host_cfg_row 687
gate_rows_energy_policy_words() {
# The words of the `power` and `energypolicy` endpoints: sets of CPUs, selectors, refusal numbers.
host_job host_group_row "energy: a CPU of the second word" energy-tests cpu_64_not_cpu_0
host_job host_group_row "energy: state selectors" energy-tests selectors_never_meet
host_job mutant_row "energy: park word ignored canary" energy-park-word-ignored
host_job mutant_row "energy: selector unit dropped canary" energy-sel-unit-dropped
} # gate rows

# gate-slot: host_cfg_row 688
gate_rows_energy_mode() {
# The energy mode an image runs in follows its preset: a suite on the cell of one defconfig. The other host suites run on a robot
# cell, where the mode is performance.
energy_cell_row() { # energy_cell_row <label> <defconfig> <test filter>
    local label="$1" cfg="$CI_LOG_DIR/energy-cell.config" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    cp "${REPO_ROOT}/config/defconfigs/$2.config" "$cfg"
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1); then
        bad; echo "      $2: olddefconfig failed"; return
    fi
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/energy-cell" \
        host_cargo out "${REPO_ROOT}/tests/host/energy-tests" test --release -- "$3"
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "      energy-tests on $2: $3 did not pass"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job energy_cell_row "energy: desktop runs balanced" "desktop-desktop-riscv64-dev+qemu+gui" unstated_mode_is_the_presets
host_job host_group_row "energy: robot runs performance" energy-tests unstated_mode_is_the_presets
host_job host_group_row "energy: topology emitted" energy-tests emitted_energy_reads_back
host_job mutant_row "energy: mode not emitted canary" energy-mode-not-emitted
host_job mutant_row "energy: WCET clock not emitted canary" energy-wcet-not-emitted
} # gate rows

# gate-slot: host_cfg_row 690
gate_rows_dtb_memory_windows() {
host_job host_group_row "dtb: memory windows" dtb-tests fw_mem_
host_job host_group_row "dtb: numa nodes" dtb-tests numa::
# dtb-numa-partial-canary: a tree where only some memory nodes name their NUMA node is taken as NUMA.
host_job host_canary_row "dtb: numa partial canary" dtb-tests dtb-numa-partial-canary memory_node_without_id
# dtb-numa-cpu-width-canary: a CPU's reg is read with the root's address cells, not /cpus's.
host_job host_canary_row "dtb: numa cpu width canary" dtb-tests dtb-numa-cpu-width-canary cpus_follow_their_reg_width
host_job host_group_row "energy: island topology example" energy-tests island_contract::
} # gate rows

# gate-slot: pid_max_dt_row 270
gate_rows_thermal_fan_curve() {
# Fans as cooling devices (Kconfig FAN, FAN_TACH; tests/host/thermal-tests
# src/fan.rs): the curve of the active trips, its hysteresis, the supply cut at
# duty 0 and its records, a refused command, the pwm-fan tree, FAN_TACH off
# (no stall can be seen), the tachometer's speed and the stall. FAN off is the
# suite's default run (`dt::without_fan_the_fan_entries_are_dropped_coolers`).
# One canary per behaviour.
host_job host_group_row "thermal: tree bounds" thermal-tests bounds::
host_job mutant_row "thermal: unbounded polling canary" thermal-poll-unclamped
host_job mutant_row "thermal: unbounded trip canary" thermal-trip-unclamped
host_job mutant_row "thermal: missing critical trip canary" thermal-no-critical-added
host_job mutant_row "thermal: low critical trip canary" thermal-low-critical-kept
host_job mutant_row "thermal: sticky hysteresis canary" thermal-sticky-hysteresis-kept
host_job host_feature_row "thermal: fan curve" thermal-tests fan the_fan_follows_the_curve_of_its_active_trips
host_job host_feature_row "thermal: fan hysteresis" thermal-tests fan the_fan_holds_its_duty_inside_the_hysteresis_band
host_job host_feature_row "thermal: fan supply cut" thermal-tests fan a_switched_fan_has_its_supply_cut_at_duty_zero
host_job host_feature_row "thermal: fan supply records" thermal-tests fan the_runtime_records_the_supply_cut_and_its_restore
host_job host_feature_row "thermal: fan refused" thermal-tests fan a_refused_fan_command_is_recorded_and_holds_the_level_cautious
host_job host_feature_row "thermal: fan cools a passive trip" thermal-tests fan a_working_fan_cools_a_passive_trip
host_job host_feature_row "thermal: fan tree" thermal-tests fan the_fixture_builds_its_fans_and_fan_maps
host_job host_feature_row "thermal: fan without tach" thermal-tests fan without_the_tachometer_no_stall_is_ever_recorded
host_job host_feature_row "thermal: fan tach rpm" thermal-tests fan-tach rpm_is_pulses_over_the_window_per_revolution
host_job host_feature_row "thermal: fan stall" thermal-tests fan-tach a_stalled_fan_is_recorded_and_holds_the_level_cautious_until_it_spins
host_job host_canary_row "thermal: fan curve canary" thermal-tests fan-curve-canary the_fan_follows_the_curve_of_its_active_trips
host_job host_canary_row "thermal: fan hysteresis canary" thermal-tests fan-hyst-canary the_fan_holds_its_duty_inside_the_hysteresis_band
host_job host_canary_row "thermal: fan supply cut canary" thermal-tests fan-powercut-canary a_switched_fan_has_its_supply_cut_at_duty_zero
host_job host_canary_row "thermal: fan tach rpm canary" thermal-tests fan-tach-canary rpm_is_pulses_over_the_window_per_revolution
host_job host_canary_row "thermal: fan stall canary" thermal-tests fan-stall-canary a_driven_fan_without_pulses_stalls_after_the_stall_time
host_job host_feature_row "thermal: fan stall cleared off" thermal-tests fan-tach a_stall_clears_when_the_fan_is_commanded_off_and_restarts_when_driven
} # gate rows

# gate-slot: opt_s_canary_row 260
gate_rows_soc_effect_after_write_canary() {
host_job host_canary_row "soc: effect-after-write canary" soc-tests effect-after-write-canary \
    effects_are_committed_before_the_register_write
# The Board takes each fact from its node: with the console's stride a
# literal, the VisionFive 2 tree's console reads as QEMU's.
host_job host_canary_row "board: field falls to a literal canary" board-tests board-field-falls-to-literal \
    the_vf2_console_takes_its_stride_from_the_node
host_job host_canary_row "soc: bind skips the pin state canary" soc-tests bind-skip-pinctrl-canary \
    bind_applies_the_default_pin_state_after_the_resets
# A provider owns its register window and reaches nothing past it: the model
# window panics on an access past the block's `reg` size. window-escape-canary
# addresses the system clock controller's registers past its window.
host_job host_canary_row "soc: provider leaves its window canary" soc-tests window-escape-canary \
    providers_stay_in_their_windows
} # gate rows

# gate-slot: opt_s_canary_row 510
gate_rows_power_pm_halt_partition_canary() {
# The Raspberry Pi PM block (crates/drivers/power/src/bcm2835_pm.rs): the boot
# partition written unspread, so a power-off boots again (tests/host/power-tests,
# `pm_wdt`).
host_job host_canary_row "power: PM halt partition canary" power-tests pm-partition-canary \
    a_power_off_resets_into_the_halt_partition
} # gate rows

# gate-slot: suspend_host_row 30
gate_rows_power_suspend_effect_gate_canary() {
host_job host_canary_row "power: suspend effect gate canary" power-tests suspend-effect-gate-canary live_effect_refuses_suspend
host_job host_canary_row "power: redark effect gate canary" power-tests suspend-effect-gate-canary live_effect_refuses_redark
host_job host_canary_row "power: device list canary" power-tests pw-devices-canary every_granted_device_is_found
host_job host_canary_row "power: suspend skips ring 3 canary" power-tests suspend-skips-notice-canary a_busy_driver_refuses_suspend
host_job mutant_row "power: masked wake line ignored canary" suspend-masked-line-ignored
host_job mutant_row "power: masked line of another task canary" unacked-any-owner
host_job mutant_row "power: armed line named as masked canary" unacked-idle-line
host_job mutant_row "platform: suspend counts cpus unheld canary" suspend-counts-cpus-unheld
host_job mutant_row "platform: suspend keeps the cpus canary" suspend-keeps-the-cpus
host_job mutant_row "power: suspend to idle on one CPU canary" s2idle-needs-one-cpu
host_job mutant_row "power: RTC rounding counted as sleep canary" rtc-rounding-slept
host_job mutant_row "power: resume record without the time canary" resume-record-without-time
host_job mutant_row "power: freeze waits for none canary" freeze-waits-for-none
host_job mutant_row "power: freeze not awaited canary" suspend-freeze-unawaited
host_job mutant_row "power: refused suspend stays frozen canary" suspend-refused-stays-frozen
host_job host_canary_row "power: suspend storage late canary" power-tests suspend-storage-late-canary storage_held_before_drivers_stop
} # gate rows

# gate-slot: hv_host_row 60
gate_rows_mmap_many_records_canary() {
host_job hv_host_canary_row "mmap: many records canary" release-one-pass-canary \
    a_munmap_over_more_records_than_one_pass_cuts_takes_them_all
} # gate rows

# gate-slot: config_robot_configs_keep_the_structured_log 10
gate_rows_config_robot_configs_keep_the_structured_log() {
# The robot extension records its motor commands and user faults in the record
# region, whose only sink is logd: every config with USE_ROBOT has KLOG
# (tools/lint/check_presets.py: all presets, all defconfigs, a canary).
if ci_row_begin "config: robot configs keep the structured log"; then
printf "  %-26s" "config: robot configs keep the structured log..."
if cp_out="$(python3 "${REPO_ROOT}/tools/lint/check_presets.py" 2>&1)"; then ok
else bad; printf '%s\n' "$cp_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end

# The structured log off with its sink built (USERSPACE_LOGD stays on at the
# class default): LOGD.ELF compiles, and so does the kernel; a Kconfig int that
# only exists with KLOG would be missing from azos_limits here.
if ci_row_begin "config: KLOG off with logd built"; then
printf "  %-26s" "config: KLOG off with logd built..."
mkdir -p "$AZOS_OUT/build"
kl_cfg="$AZOS_OUT/build/klog-off.config"
cp "${REPO_ROOT}/config/defconfigs/generic-sbc-aarch64-dev+qemu+native+gui.config" "$kl_cfg"
echo "# CONFIG_KLOG is not set" >>"$kl_cfg"
if KCONFIG_CONFIG="$kl_cfg" python3 -m olddefconfig >/dev/null 2>&1 \
   && grep -q '^CONFIG_USERSPACE_LOGD=y' "$kl_cfg" && ! grep -q '^CONFIG_KLOG=y' "$kl_cfg" \
   && kl_out="$(KCONFIG_CONFIG="$kl_cfg" make -s ARCH=aarch64 "$AZOS_OUT/build/aarch64/logd.elf" 2>&1 \
        && make -s ARCH=aarch64 CHECK_APPEND='# CONFIG_KLOG is not set' check 2>&1)"; then ok
else bad; printf '%s\n' "${kl_out:-the cell did not expand to KLOG off with logd on}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
fi; ci_row_end

# The small robot board: robot-embedded (a 64 MiB class, KLOG on by USE_ROBOT)
# type-checks as the dev QEMU image.
if ci_row_begin "config: robot-embedded type-checks"; then
printf "  %-26s" "config: robot-embedded type-checks..."
if re_out="$(make -s ARCH=riscv64 CHECK_DEFCONFIG_riscv64=config/defconfigs/robot-embedded-riscv64+board-generic.config CHECK_APPEND='CONFIG_BUILD_TYPE_DEV=y' CHECK_SELECT=qemu check 2>&1)" \
   && grep -q '^CONFIG_KLOG=y' "$AZOS_OUT/build/check-riscv64-generic.config"; then ok
else bad; printf '%s\n' "$re_out" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: spi_board_row 10
gate_rows_spi_board_row() {
# The SPI masters on their boards (BUILD_TYPE_DEV, the test key): the VisionFive
# 2 with its PL022 (SPI_CONTROLLER_DRIVEN, and with it the MCP2515, on) and
# without it (no controller: SPI_CONTROLLER_DRIVEN off), the Raspberry Pi 5
# with its DesignWare SSI and without it.
spi_board_row() { # <label> <arch> <defconfig> <tag> <want: y|n> [line]
    local label="$1" arch="$2" def="$3" tag="$4" want="$5" sb_out cfg cell
    ci_row_begin "$label" || return 0
    printf "  %-26s" "${label}..."
    cfg="$AZOS_OUT/build/check-${arch}-${tag}.config"
    cell="$AZOS_OUT/build/${tag}-def.config"
    mkdir -p "$AZOS_OUT/build"
    { cat "$def"; echo "CONFIG_BUILD_TYPE_DEV=y"; [ -n "${6:-}" ] && echo "$6"; } >"$cell"
    local got=n
    if sb_out="$(make -s ARCH="$arch" "CHECK_DEFCONFIG_${arch}=${cell}" CHECK_PRESET="$tag" check 2>&1)"; then
        grep -q '^CONFIG_SPI_CONTROLLER_DRIVEN=y' "$cfg" && got=y
    else got=build
    fi
    if [ "$got" = "$want" ]; then ok
    else bad; printf '%s\n' "${sb_out:-SPI_CONTROLLER_DRIVEN is not ${want}}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
    ci_row_end
}
spi_board_row "config: vf2 PL022 type-checks" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-vf2 y
spi_board_row "config: vf2 no PL022 type-checks" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-vf2-off n '# CONFIG_SPI_PL022 is not set'
spi_board_row "config: rpi5 DW SSI type-checks" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-rpi5 y
spi_board_row "config: rpi5 no DW SSI type-checks" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-rpi5-off n '# CONFIG_SPI_DESIGNWARE is not set'

# SPI_CLOCK_FLOOR on the same cells: on for the robot domain (the stepped
# transfer type-checks in the controller glue, the boot code that refuses a
# clock below the floor) and off with the option unset (one hold of the lock).
spi_floor_row() { # <label> <arch> <defconfig> <tag> <want: y|n> [line] [symbol, default SPI_CLOCK_FLOOR]
    local label="$1" arch="$2" def="$3" tag="$4" want="$5" sym="${7:-SPI_CLOCK_FLOOR}" sb_out cfg cell got=n
    ci_row_begin "$label" || return 0
    printf "  %-26s" "${label}..."
    cfg="$AZOS_OUT/build/check-${arch}-${tag}.config"
    cell="$AZOS_OUT/build/${tag}-def.config"
    mkdir -p "$AZOS_OUT/build"
    { cat "$def"; echo "CONFIG_BUILD_TYPE_DEV=y"; [ -n "${6:-}" ] && echo "$6"; } >"$cell"
    if sb_out="$(make -s ARCH="$arch" "CHECK_DEFCONFIG_${arch}=${cell}" CHECK_PRESET="$tag" check 2>&1)"; then
        grep -q "^CONFIG_${sym}=y" "$cfg" && got=y
    else got=build
    fi
    if [ "$got" = "$want" ]; then ok
    else bad; printf '%s\n' "${sb_out:-${sym} is not ${want}}" | grep -E "^error" -A4 | sed -n 1,8p | sed 's/^/      /'; fi
    ci_row_end
}
spi_floor_row "config: vf2 SPI floor on" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-floor-vf2 y
spi_floor_row "config: vf2 SPI floor off" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-floor-vf2-off n '# CONFIG_SPI_CLOCK_FLOOR is not set'
spi_floor_row "config: rpi5 SPI floor on" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-floor-rpi5 y
spi_floor_row "config: rpi5 SPI floor off" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-floor-rpi5-off n '# CONFIG_SPI_CLOCK_FLOOR is not set'
# SPI_BUS_WAIT (a bounded, priority-lending wait for a bus another transfer owns,
# in place of BUSY) on the same cells: on for the robot domain, which has the
# stepped transfers it needs, and off by its own line.
spi_floor_row "config: vf2 SPI bus wait on" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-wait-vf2 y '' SPI_BUS_WAIT
spi_floor_row "config: vf2 SPI bus wait off" riscv64 config/defconfigs/robot-sbc-riscv64+vf2.config spi-wait-vf2-off n '# CONFIG_SPI_BUS_WAIT is not set' SPI_BUS_WAIT
spi_floor_row "config: rpi5 SPI bus wait on" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-wait-rpi5 y '' SPI_BUS_WAIT
spi_floor_row "config: rpi5 SPI bus wait off" aarch64 config/defconfigs/robot-sbc-aarch64+rpi5.config spi-wait-rpi5-off n '# CONFIG_SPI_BUS_WAIT is not set' SPI_BUS_WAIT
} # gate rows

# gate-slot: topology_cap_canary 20
gate_rows_energy_validate_canary() {
# Canary: `EnergyModel::validate` accepts everything
# (`validate-canary`), so exactly the eight tests that expect a refusal (three
# in the model's own suites, five in cpuid.rs) must
# fail, and nothing else. A build error is its own FAIL (third bucket), not a
# passing canary.
if ci_row_begin "energy(validate-canary)"; then
printf "  %-26s" "energy(validate-canary)..."
if host_cargo en_out "${REPO_ROOT}/tests/host/energy-tests" test --release --features validate-canary; then
    bad; echo "      the suite passed with validation disabled: no test pins it"
# Only rustc/cargo-build print these; a failing test run ends in
# "error: test failed", which must NOT read as a build error.
elif echo "$en_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
    bad; echo "      did not compile:"; echo "$en_out" | grep -m3 -E "^error" | sed 's/^/        /'
else
    en_failed="$(echo "$en_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
    en_vwant="cpuid::a_cpuid_model_that_fails_is_refused_with_its_own_fault cpuid::a_dtb_model_that_was_refused_is_not_replaced_by_cpuid cpuid::a_topology_model_that_was_refused_is_not_replaced_by_cpuid cpuid::no_clock_reading_is_a_model_the_validation_refuses cpuid::the_model_covers_the_cpus_that_started_and_validates_for_exactly_them dt::no_power_in_the_dtb_is_refused model::every_fault_is_found model::resolution_order "
    if [ "$en_failed" = "$en_vwant" ]; then
        ok
    else
        bad; echo "      expected exactly the eight refusal tests to fail: ${en_vwant}- got: ${en_failed:-none}"; ci_debug_dump "energy-validate" "$en_out"
    fi
fi
fi; ci_row_end
# Invariant canaries: each removes one floor from
# `azos_energy` and exactly its invariant tests must fail — I1 (the
# deadline floor ignores reservations), I6 (the WCET floor is the slowest
# OPP), I3 (the idle choice ignores the RT slack). The policy canaries (owner
# plan Energy section 8) remove one limit of `azos_energy::policy` each: the
# OPP-range setter's floors (pl-floor), the evaluation-time clamp's floors
# (pl-clamp), the refusal record (pl-record), the ring-3 service's setter
# checks (pl-limit), its battery reserve (pl-reserve) and the report timeout
# (pl-stale). Same three buckets.
for en_c in "i1:governor::deadline_floor_covers_admitted_density_with_margin governor::i1_and_i6_hold_everywhere policy::a_cap_the_floors_override_is_counted policy::opp_cap_respects_the_deadline_floor power_ring3::limits_a_power_cap_below_the_deadline_floor_is_refused power_ring3::reserve_takes_every_domain_to_its_lowest_legal_opp_whatever_the_policy_asked power_ring3::the_power_cap_bounds_the_governor_and_the_floors_win_again " \
            "i6:governor::i1_and_i6_hold_everywhere governor::safety_floor_is_the_first_opp_at_the_wcet_reference policy::a_refusal_is_recorded policy::opp_cap_respects_the_safety_floor power_ring3::limits_a_power_cap_below_the_safety_floor_is_refused power_ring3::reserve_takes_every_domain_to_its_lowest_legal_opp_whatever_the_policy_asked power_ring3::stale_a_report_older_than_the_timeout_holds_the_reserve " \
            "i3:dt::teo_picks_the_deepest_dt_state_that_fits_the_timer idle::i3_holds_for_any_history idle::rt_slack_caps_the_exit_latency " \
            "pl-floor:policy::a_refusal_is_recorded policy::opp_cap_respects_the_deadline_floor policy::opp_cap_respects_the_safety_floor " \
            "pl-clamp:policy::a_cap_the_floors_override_is_counted policy::clamp_never_lowers_a_floor power_ring3::reserve_takes_every_domain_to_its_lowest_legal_opp_whatever_the_policy_asked power_ring3::stale_a_report_older_than_the_timeout_holds_the_reserve power_ring3::the_power_cap_bounds_the_governor_and_the_floors_win_again " \
            "pl-record:policy::a_refusal_is_recorded power_ring3::a_new_refusal_is_recorded " \
            "pl-limit:power_ring3::limits_a_level_lighter_than_the_rows_require_is_refused power_ring3::limits_a_power_cap_below_the_deadline_floor_is_refused power_ring3::limits_a_power_cap_below_the_safety_floor_is_refused power_ring3::limits_parking_a_cpu_with_admitted_real_time_work_is_refused power_ring3::limits_the_default_and_latency_classes_keep_the_fastest_domain " \
            "pl-reserve:power_ring3::reserve_a_service_that_died_in_it_does_not_leave_by_itself_but_can power_ring3::reserve_follows_the_configured_percent_not_a_constant power_ring3::reserve_is_held_at_and_below_the_floor_and_lifted_above_it power_ring3::reserve_takes_every_domain_to_its_lowest_legal_opp_whatever_the_policy_asked " \
            "pl-stale:power_ring3::reserve_a_service_that_died_in_it_does_not_leave_by_itself_but_can power_ring3::stale_a_refused_report_is_not_a_sign_of_life power_ring3::stale_a_report_older_than_the_timeout_holds_the_reserve power_ring3::stale_shows_in_the_state_and_stats_words power_ring3::stale_the_age_runs_from_boot_when_the_service_never_reports power_ring3::stale_the_next_accepted_report_ends_the_hold power_ring3::stale_the_timeout_is_the_configured_one "; do
    en_f="${en_c%%:*}"; en_want="${en_c#*:}"
    ci_row_begin "energy(${en_f}-canary)" || { ci_row_end; continue; }
    printf "  %-26s" "energy(${en_f}-canary)..."
    if en_out=$( (cd "${REPO_ROOT}/tests/host/energy-tests" && "$CARGO" test --release --features "${en_f}-canary" 2>&1) ); then
        bad; echo "      the suite passed with the ${en_f} floor removed: no test pins it"
    elif echo "$en_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
        bad; echo "      did not compile:"; echo "$en_out" | grep -m3 -E "^error" | sed 's/^/        /'
    else
        en_failed="$(echo "$en_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
        if [ "$en_failed" = "$en_want" ]; then
            ok
        else
            bad; echo "      expected exactly: ${en_want}— got: ${en_failed:-none}"; ci_debug_dump "energy-${en_f}" "$en_out"
        fi
    fi
    ci_row_end
done
} # gate rows

# gate-slot: thermal_floor_canary 10
gate_rows_thermal_floor_canary() {
# Thermal framework: heat never lowers a clock below the real-time deadline
# floor or the WCET safety floor (`Thermal::limit`). The canary removes the
# floor from the result and exactly the floor tests must fail. Same three
# buckets: discriminates / does not / did not compile.
if ci_row_begin "thermal(floor-canary)"; then
printf "  %-26s" "thermal(floor-canary)..."
th_want="rpi::heat_throttles_the_arm_clock_through_the_firmware_and_never_under_the_floor runtime::heat_pulls_the_clock_down_one_step_per_read_to_the_floor_and_no_further thermal::a_blind_zone_does_not_cap_below_the_floors thermal::a_floor_that_holds_the_clock_up_is_bound_and_cautious thermal::heat_never_undercuts_the_real_time_or_safety_floor thermal::the_clock_stays_at_the_floor_even_at_the_critical_trip x86_pc::heat_caps_the_clock_through_hwp_and_never_below_the_realtime_floor "
if th_out=$( (cd "${REPO_ROOT}/tests/host/thermal-tests" && CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/thermal-tests" "$CARGO" test --release --features thermal-floor-canary 2>&1) ); then
    bad; echo "      the suite passed with the floor removed: no test pins it"
elif echo "$th_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
    bad; echo "      did not compile:"; echo "$th_out" | grep -m3 -E "^error" | sed 's/^/        /'
else
    th_failed="$(echo "$th_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
    if [ "$th_failed" = "$th_want" ]; then ok; else bad; echo "      expected exactly: ${th_want}- got: ${th_failed:-none}"; fi
fi
fi; ci_row_end

# Raspberry Pi ARM clock actuator: it refuses a rate outside the firmware's
# range, a range that cannot move, and a clock the firmware left under (or did
# not lower to) the request. The canary drops those guards and exactly their
# tests must fail. Same three buckets.
if ci_row_begin "thermal(rpi-opp-canary)"; then
printf "  %-26s" "thermal(rpi-opp-canary)..."
rp_want="rpi::a_firmware_that_rounds_the_clock_under_the_request_is_put_back_and_refused rpi::a_range_that_cannot_move_is_not_an_actuator rpi::a_rate_outside_the_firmwares_range_is_refused_before_it_is_posted rpi::a_throttle_the_firmware_does_not_apply_is_refused "
if rp_out=$( (cd "${REPO_ROOT}/tests/host/thermal-tests" && CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/thermal-tests" "$CARGO" test --release --features rpi-opp-canary 2>&1) ); then
    bad; echo "      the suite passed with the actuator's guards removed: no test pins them"
elif echo "$rp_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
    bad; echo "      did not compile:"; echo "$rp_out" | grep -m3 -E "^error" | sed 's/^/        /'
else
    rp_failed="$(echo "$rp_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
    if [ "$rp_failed" = "$rp_want" ]; then ok; else bad; echo "      expected exactly: ${rp_want}- got: ${rp_failed:-none}"; fi
fi
fi; ci_row_end
} # gate rows

# gate-slot: power_pw_pw_f_canary 10
gate_rows_power_pw_pw_f_canary() {
# The power policy server's decisions (owner plan, Energy section 8): each
# canary removes one decision from userspace/services/power/src/policy.rs, and
# exactly its tests must fail. Same three buckets.
for pw_c in "fallback:decisions::a_cap_below_the_deadline_floor_is_answered_with_no_cap decisions::a_cap_below_the_safety_floor_is_answered_with_the_floor decisions::a_refused_fallback_is_not_retried decisions::the_fallback_table " \
            "stop:decisions::a_failed_call_stops_the_run " \
            "nomodel:decisions::a_machine_with_no_model_is_not_asked power_ring3::budgets::a_machine_with_no_model_is_not_asked_for_a_budget "; do
    pw_f="${pw_c%%:*}"; pw_want="${pw_c#*:}"
    ci_row_begin "power(pw-${pw_f}-canary)" || { ci_row_end; continue; }
    printf "  %-26s" "power(pw-${pw_f}-canary)..."
    if pw_out=$( (cd "${REPO_ROOT}/tests/host/power-tests" && "$CARGO" test --release --features "pw-${pw_f}-canary" 2>&1) ); then
        bad; echo "      the suite passed with the ${pw_f} decision removed: no test pins it"
    elif echo "$pw_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
        bad; echo "      did not compile:"; echo "$pw_out" | grep -m3 -E "^error" | sed 's/^/        /'
    else
        pw_failed="$(echo "$pw_out" | sed -n 's/^test \([a-z0-9_:]*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')"
        if [ "$pw_failed" = "$pw_want" ]; then
            ok
        else
            bad; echo "      expected exactly: ${pw_want}— got: ${pw_failed:-none}"; ci_debug_dump "power-${pw_f}" "$pw_out"
        fi
    fi
    ci_row_end
done
} # gate rows

# gate-slot: asym_row 10
gate_rows_asym_row() {
    asym_row() { # asym_row <label> <rv|arm> <y|n> <expected not-ok> <canaries> [patterns]
        local label="$1" isa="$2" yn="$3" want="$4" can="$5" pats="${6:-}" extra="" tag dtb weak=""
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        mkdir -p "$CI_LOG_DIR"
        dtb="$CI_LOG_DIR/asym-$tag.dtb"
        [ "$yn" = y ] && extra=",CONFIG_SCHED_ASYM_CPUS=y"
        extra="$extra${ASYM_EXTRA:-}"
        [ "$isa" = arm ] && case ",$can," in *,asym-weak-other-bit,*) ;; *) weak="asym-weak-last-cpu," ;; esac
        if ! bash tools/gate/asym_dtb.sh "$isa" 6 "$dtb"; then
            printf "  %-26s" "${label}..."; bad; echo "      no asymmetric DTB (qemu dumpdtb, fdtput)"; return
        fi
        can="$weak$can"; can="${can%,}"
        KTEST_SMP=6 KTEST_QEMU_EXTRA="-dtb $dtb" ktest_row "$label" "$isa" "$extra" "$want" "${can:+canary=$can}" "$pats"
        rm -f "$dtb"
    }
} # gate rows

# gate-slot: asym_y_asym_isa 10
gate_rows_asym_y_asym_isa() {
        par "asym y ($asym_isa)" asym_row "asym y ($asym_isa)" "$asym_isa" y "" "" "$ASYM_RUN_Y"
        par "asym n warns and records ($asym_isa)" asym_row "asym n warns and records ($asym_isa)" "$asym_isa" n "" "" "$ASYM_RUN_N"
        par "asym admission canary ($asym_isa)" asym_row "asym admission canary ($asym_isa)" "$asym_isa" y "asym_admission_within_one_class" "asym-admit-skip"
        par "asym placement canary ($asym_isa)" asym_row "asym placement canary ($asym_isa)" "$asym_isa" y "asym_rt_task_placed_on_a_big_cpu" "asym-rt-place-flat"
        par "asym misfit canary ($asym_isa)" asym_row "asym misfit canary ($asym_isa)" "$asym_isa" y "asym_misfit_leaves_the_small_cpu" "asym-misfit-off"
        par "asym hwcap canary ($asym_isa)" asym_row "asym hwcap canary ($asym_isa)" "$asym_isa" y "asym_hwcap_is_the_weakest_cpus" "asym-hwcap-boot-only"
        par "asym capacity canary ($asym_isa)" asym_row "asym capacity canary ($asym_isa)" "$asym_isa" y "asym_classes_installed asym_misfit_leaves_the_small_cpu asym_rt_task_placed_on_a_big_cpu" "asym-capacity-flat"
        par "asym misfit real-time canary ($asym_isa)" asym_row "asym misfit real-time canary ($asym_isa)" "$asym_isa" y "asym_misfit_leaves_real_time_and_pinned_alone" "asym-misfit-rt"
        par "asym misfit pinned canary ($asym_isa)" asym_row "asym misfit pinned canary ($asym_isa)" "$asym_isa" y "asym_misfit_leaves_real_time_and_pinned_alone" "asym-misfit-pinned"
        par "asym bounce canary ($asym_isa)" asym_row "asym bounce canary ($asym_isa)" "$asym_isa" y "asym_periodic_hog_does_not_bounce asym_rt_task_placed_on_a_big_cpu" "asym-place-small"
} # gate rows

# gate-slot: asym_y_asym_isa 30
gate_rows_asym_weak_other_bit_arm() {
        [ "$asym_isa" = arm ] && par "asym weak other bit (arm)" asym_row "asym weak other bit (arm)" arm y "" "asym-weak-other-bit" "^ok [0-9]+ - asym_hwcap_is_the_weakest_cpus$
CPU 5 lacks hwcap bits"
        par "asym n silent canary ($asym_isa)" asym_row "asym n silent canary ($asym_isa)" "$asym_isa" n "asym_off_warns_records_and_counts_cpus_equal" "asym-n-silent"
} # gate rows

# gate-slot: ktest_energy_generic_row 10
gate_rows_ktest_energy_generic_row() {
    ktest_energy_generic_row() { local KTEST_FEATS="qemu,ktest"; ktest_row_energy "$@"; }
    par "ktest energy on (rv)" ktest_energy_generic_row "ktest energy on (rv)" rv "" "" "" "$KTEST_ENERGY_DL_RE"
    par "ktest energy on (arm)" ktest_energy_generic_row "ktest energy on (arm)" arm "" "" "" "$KTEST_ENERGY_DL_RE"
} # gate rows

# gate-slot: asym_y_without_energy_x86 10
gate_rows_asym_y_without_energy_x86() {
    par "asym y without energy (x86)" asym_x86_row "asym y without energy (x86)" y "" "" "$ASYM_X86_NO_MODEL" ""
} # gate rows

# gate-slot: boot_x86_64_desktop_reaches_the_shell 20
gate_rows_ush_drain_row() {
    # An orderly power-off drains the logger's ring: the smoke queues a latching
    # record with the flusher held and powers off, and boot 2 of the volume must
    # come up latched. Under `orderly-drain-skip` nothing else can write it.
    ush_drain_row() { # ush_drain_row <label> <rv|arm|x86> <features> <PASS|FAIL> [canary name]
        local label="$1" isa="$2" feats="$3" want="$4" img k2
        img="$CI_LOG_DIR/ush-drain-$isa-$want.img"
        mkdir -p "$CI_LOG_DIR"; rm -f "$img"
        local USH_X86_DEFCONFIG="$CI_LOG_DIR/ush-x86-drain.defconfig"
        cp "$GATE_CELLS/$GATE_ROBOT_DEFC_X86.config" "$USH_X86_DEFCONFIG"
        USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE" USH_QEMU_EXTRA="${5:+-append canary=$5}" \
            ushell_row "$label, boot 1" "$isa" "$feats" PASS \
            "#wait \[ORDERLY\] (boot volume|FAIL)" 240 \
            "[ORDERLY] drain smoke: record queued" "[ORDERLY] boot volume: "
        case "$isa" in
            rv) k2="$KERNEL" ;;
            arm) k2="$A64_IMG" ;;
            x86) k2="$AZOS_OUT/build/kernel-x86_64-ush-x86-drain.elf" ;;
        esac
        USH_KERNEL="$k2" USH_IMG="$img" USH_FORBID="$RECOVERY_PROMPT_RE" ushell_row "$label" "$isa" "$feats" "$want" \
            "#wait \[LOG\] flight recorder" 120 \
            "SAFETY] ESTOP restored: the last session ended latched (action 2)"
        rm -f "$img"
    }
} # gate rows

# gate-slot: power_off_the_log_ring_is_drained_ush_isa 10
gate_rows_power_off_the_log_ring_is_drained_ush_isa() {
        par_row ush_drain_row "power-off: the log ring is drained ($ush_isa)" "$ush_isa" "$ush_feat,use-robot,orderly-drain-smoke" PASS
        par_row ush_drain_row "power-off: the log ring is drained ($ush_isa), canary" "$ush_isa" "$ush_feat,use-robot,orderly-drain-smoke" FAIL orderly-drain-skip
} # gate rows

# gate-slot: energy_row 10
gate_rows_energy_row() {
    # ── Energy-aware scheduling, stages E0-E2 ─────
    #
    # `kernel/src/smokes/energy_smoke.rs` (feature `energy-smoke`, which turns
    # on Kconfig ENERGY's `energy` feature and gives the built-in topology a
    # fake two-domain model) under `-smp 2 -icount shift=0,sleep=off`. One
    # verdict line per check, FAIL only from the failure path:
    #   model  — boot resolved the topology's model with exactly the declared
    #            shape (2 domains, 3 + 4 OPPs, 2 + 1 idle states), mode
    #            performance, and the seams are still Legacy/Fixed/ShallowOnly.
    #   refuse — the same model with one power figure wrong, through the
    #            SCHED.TOML parser and `resolve`: PowerNotIncreasing at domain 1
    #            OPP 2, no model.
    #   util   — a task computing 300 ms on CPU 1 reads >= 800/1024 and so does
    #            CPU 1; 200 ms after it stops it reads <= 50.
    # The PASS row also prints `[ENERGY] cost`: instructions per call of the
    # switch and tick hooks. Canary rows: `energy-model-canary` (boot ignores
    # the topology's model) -> model FAIL; `energy-validate-canary` (validation
    # accepts all) -> refuse FAIL; `energy-util-canary` (dispatch records the
    # task as not running) and `energy-switchout-canary` (switch-out leaves it
    # running) -> util FAIL. A build failure is its own FAIL line.
    #
    # What this block does not hold: invariant I4 for the default build (the
    # seams fold to the code they replaced, no ENERGY code linked). That was
    # measured once per ISA with `tools/gate/text_equiv.py` against the pre-ENERGY
    # kernel: every function's instruction stream identical. Re-run it by hand
    # when a seam's call site changes.
    energy_row() { # energy_row <label> <isa: rv|arm> <features> <expect: PASS|model|refuse|util|gov|idle>
        local label="$1" isa="$2" feats="$3" expect="$4"
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
        if [ "$isa" = rv ]; then
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -icount shift=0,sleep=off \
                -kernel "$kimg" ${app:+-append "$app"} >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" ${app:+-append "$app"} >"$log" 2>&1 &
        fi
        # Measured: about 60 s of host time per run.
        local pid=$! i=0
        while [ "$i" -lt 600 ]; do
            grep -aq '\[ENERGY\] done ' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq '^\[ENERGY\] done ' "$clean"; then
            bad; echo "      no [ENERGY] done line within the timeout — log kept: $log"; return
        fi
        local c
        # The balanced-model build adds `gov`, `idle`.
        local checks="model refuse util"
        case ",$feats," in *,energy-gov-smoke,*) checks="$checks gov idle" ;; esac
        if [ "$expect" = PASS ]; then
            for c in $checks; do
                if ! grep -aq "^\[ENERGY\] $c PASS " "$clean"; then
                    bad; grep -a "^\[ENERGY\] $c " "$clean" | sed 's/^/      /'
                    echo "      log kept: $log"; return
                fi
            done
            ok
            for c in $checks cost; do
                grep -a "^\[ENERGY\] $c " "$clean" | sed 's/^\[ENERGY\] /      /'
            done
            rm -f "$log" "$clean"
            return
        fi
        if grep -aq "^\[ENERGY\] $expect FAIL " "$clean"; then
            ok; grep -a "^\[ENERGY\] $expect FAIL " "$clean" | sed 's/^\[ENERGY\] /      /'
            rm -f "$log" "$clean"
        else
            bad; echo "      the $expect canary did not fail its check:"
            grep -a "^\[ENERGY\] $expect " "$clean" | sed 's/^/      /'
            echo "      log kept: $log"
        fi
    }
} # gate rows

# gate-slot: energy_en_name_model_refuse_util 10
gate_rows_energy_en_name_model_refuse_util() {
        par_row energy_row "energy: $en_name model/refuse/util" "$en_isa" "qemu,energy-smoke" PASS
        par_row energy_row "energy: $en_name model canary" "$en_isa" "qemu,energy-smoke,energy-model-canary" model
        par_row energy_row "energy: $en_name validate canary" "$en_isa" "qemu,energy-validate-canary" refuse
        par_row energy_row "energy: $en_name dispatch canary" "$en_isa" "qemu,energy-util-canary" util
        par_row energy_row "energy: $en_name switch-out canary" "$en_isa" "qemu,energy-switchout-canary" util
} # gate rows

# gate-slot: energy_en_name_model_refuse_util 30
gate_rows_energy_en_name_i1_canary() {
        par_row energy_row "energy: $en_name I1 canary" "$en_isa" "qemu,energy-i1-canary" gov
} # gate rows

