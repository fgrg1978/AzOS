# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_boots_to_the_shell 50
gate_rows_option_boots() {
    # What an option changes in a boot, read on the console. Each kernel has its canary: the same machine and the option
    # at another value, where the line must be gone (or be there).
    option_boot_row() { # option_boot_row <label> <rv|arm> <selection> <said, `|` between, `!` before what must be absent> <last line, ERE> [qemu args]
        local label="$1" isa="$2" feats="$3" said="$4" last="$5" log="$ROW_DIR/console.log" img="$ROW_DIR/kernel" pid i=0 why="" w
        shift 5
        printf "  %-26s" "${label}..."
        rm -f "${log:?}"
        if [ "$isa" = rv ]; then
            kbuild "$feats" && cp "$KERNEL" "$img" || { bad; echo "      riscv64 --select $feats did not build"; return; }
            par_ready
            qemu_wait
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$img" "$@" </dev/null >"$log" 2>&1 &
        else
            a64_kbuild "$feats" && cp "$A64_IMG" "$img" || { bad; echo "      aarch64 --select $feats did not build"; return; }
            par_ready
            qemu_wait
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -nographic -kernel "$img" "$@" </dev/null >"$log" 2>&1 &
        fi
        pid=$!
        while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "$last|KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" && break
            i=$((i + 1)); sleep 0.5
        done
        sleep "${OPTION_LINGER:-2}"
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "${img:?}"
        grep -aqE "$last" "$log" || why="the boot did not reach: $last"
        [ -z "$why" ] && grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" && why="the kernel stopped"
        local IFS='|'
        for w in $said; do
            [ -z "$why" ] || break
            case "$w" in
                '!'*) grep -aqF -- "${w#!}" "$log" && why="on the console: ${w#!}" ;;
                *) grep -aqF -- "$w" "$log" || why="not on the console: $w" ;;
            esac
        done
        unset IFS
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # QEMU's own device tree. `bare`: without the RAM and the console, as a firmware may leave them out. `image`: whole,
    # and carried by the kernel, at the path the selection leaves as ROW_DTB.
    tree_boot_row() { # tree_boot_row <label> <rv> <selection> <said> <last line> <bare|image>
        local dtb="$ROW_DIR/machine.dtb" feats="$3"
        local -a tree=(-dtb "$dtb")
        "$QEMU_RV" -machine virt,aia=aplic-imsic,dumpdtb="$dtb" -nographic -bios default -smp 2 -m 256M >/dev/null 2>&1
        if [ "$6" = image ]; then
            feats="${feats/ROW_DTB/$dtb}" tree=()
        fi
        if [ ! -s "$dtb" ] || { [ "$6" = bare ] && ! { fdtput -d "$dtb" /chosen stdout-path && fdtput -r "$dtb" /memory@80000000; }; }; then
            printf "  %-26s" "${1}..."; bad; echo "      no device tree of QEMU with /chosen stdout-path and /memory@80000000"; return
        fi
        option_boot_row "$1" "$2" "$feats" "$4" "$5" -machine aia=aplic-imsic -smp 2 -m 256M ${tree[@]+"${tree[@]}"}
    }
    # The same cores at two speeds and nobody who states the clock the safety path was measured at.
    two_speed_row() { # two_speed_row <label> <arm> <selection> <said>
        local dtb="$ROW_DIR/two-speeds.dtb"
        if ! bash tools/gate/asym_dtb.sh "$2" 4 "$dtb"; then
            printf "  %-26s" "${1}..."; bad; echo "      no device tree with two clocks (qemu dumpdtb, fdtput)"; return
        fi
        option_boot_row "$1" "$2" "$3" "$4" "$SCHED_STARTS" -smp 4 -dtb "$dtb"
    }
    SCHED_STARTS='Starting scheduler on boot CPU'

    # One firmware, four kernels: what each does with what the firmware leaves out or offers.
    local assumed='[MM] the firmware names no RAM; assumed from Kconfig RAM_SIZE' by_sbi="Console:  the firmware's (SBI DBCN)"
    local high; high="$(sed -n 's/^pub const UPPER_HALF: u64 = 0x\([0-9A-F_]*\);.*/\1/p' "$REPO_ROOT/arch/riscv/src/mmu/kaslr.rs" | tr -d _ | tr A-F a-f)"
    local by_imsic='[IRQ] IPIs and remote fences: IMSIC' ram_high="RAM in the direct map at 0x${high:-<no UPPER_HALF>}"
    par_row tree_boot_row "boot: a tree with no RAM and no console (rv)" rv \
        "qemu,CONFIG_BOOT_RAM_FALLBACK=y,CONFIG_RAM_SIZE=256,CONFIG_RV_DBCN_FALLBACK=y,CONFIG_DTB_FROM_FIRMWARE=y,CONFIG_RV_IPI_IMSIC_NEVER=y,CONFIG_RV_LINEAR_HIGH=y" \
        "$by_sbi|$assumed|$ram_high|[DTB] source firmware, hardware|[IRQ] Initializing AIA|!$by_imsic" "$SCHED_STARTS" bare
    # covers: CONFIG_BOOT_RAM_FALLBACK red
    par_row tree_boot_row "boot: no RAM named, not assumed canary (rv)" rv "qemu,CONFIG_BOOT_RAM_FALLBACK=n" \
        "!$assumed|!$SCHED_STARTS" '\[MM\] boot refused: the firmware names no RAM' bare
    # A kernel that never asks the firmware to print is silent here: only the firmware's banner comes out.
    # covers: CONFIG_RV_DBCN_FALLBACK red
    # covers: CONFIG_RV_DBCN_NEVER boot
    OPTION_LINGER=20 par_row tree_boot_row "boot: no console named, silent canary (rv)" rv "qemu,CONFIG_RV_DBCN_NEVER=y,CONFIG_RV_DBCN_FALLBACK=n" \
        "!AzOS booted|!$by_sbi" 'Boot HART ID' bare
    # covers: CONFIG_DTB_FROM_FIRMWARE red
    # covers: CONFIG_RV_DBCN_NEVER red
    # covers: CONFIG_RV_IPI_IMSIC_NEVER red
    # covers: CONFIG_RV_LINEAR_HIGH red
    par_row tree_boot_row "boot: the image's own tree canary (rv)" rv \
        "qemu,CONFIG_DTB_IMAGE_FILE=\"ROW_DTB\",CONFIG_DTB_FROM_IMAGE=y,CONFIG_DTB_FROM_FIRMWARE=n,CONFIG_RV_DBCN_NEVER=n,CONFIG_RV_DBCN_FALLBACK=y,CONFIG_RV_IPI_IMSIC_NEVER=n,CONFIG_RV_IPI_IMSIC_PROBE=y,CONFIG_RV_LINEAR_HIGH=n" \
        "AzOS booted|[DTB] the image's tree (|[DTB] source image, hardware|![DTB] source firmware|[IRQ] Initializing AIA|$by_imsic|!$ram_high" \
        "$SCHED_STARTS" image

    # Each kernel is the canary of the others: its mode, and what a domain that states no clock is held to.
    local balanced='[ENERGY] mode=balanced model=dtb' fast='[ENERGY] mode=performance model=dtb' held='their clock stays at the top (ENERGY_WCET_UNSTATED)'
    par_row two_speed_row "energy: no clock stated, held at the top (arm)" arm \
        "qemu,CONFIG_ENERGY=y,CONFIG_ENERGY_MODE_BALANCED=y,CONFIG_ENERGY_WCET_UNSTATED_TOP=y" "$balanced|$held"
    # covers: CONFIG_ENERGY_WCET_UNSTATED_NONE boot
    # covers: CONFIG_ENERGY_WCET_UNSTATED_TOP red
    # covers: CONFIG_ENERGY_MODE_PERFORMANCE red
    par_row two_speed_row "energy: no clock stated, no floor canary (arm)" arm \
        "qemu,CONFIG_ENERGY=y,CONFIG_ENERGY_MODE_PERFORMANCE=n,CONFIG_ENERGY_MODE_BALANCED=y,CONFIG_ENERGY_WCET_UNSTATED_TOP=n,CONFIG_ENERGY_WCET_UNSTATED_NONE=y" \
        "$balanced|!$held|!$fast"
    # covers: CONFIG_ENERGY_MODE_PERFORMANCE boot
    # covers: CONFIG_ENERGY_MODE_BALANCED red
    # covers: CONFIG_ENERGY_WCET_UNSTATED_NONE red
    par_row two_speed_row "energy: performance mode canary (arm)" arm \
        "qemu,CONFIG_ENERGY=y,CONFIG_ENERGY_MODE_PERFORMANCE=y,CONFIG_ENERGY_MODE_BALANCED=n,CONFIG_ENERGY_WCET_UNSTATED_NONE=n,CONFIG_ENERGY_WCET_UNSTATED_TOP=y" \
        "$fast|!$balanced"

    # One machine with an SMMU, a random source and no TPM, whose CPUs are all asked for real-time work. Two kernels with
    # each of these options at opposite values: a line one prints, the other must not.
    local -a full=(-M iommu=smmuv3 -smp 2 -global virtio-mmio.force-legacy=false -device virtio-rng-device)
    local kept='CPU 0 kept for the system (SCHED_ALL_RT_REFUSE)' pl061='[GPIO] pl061 ' iova="[IOMMU] a device is told bus addresses of its domain's own" \
        credited='bytes from virtio-rng' mixed='mixed, not credited (ENTROPY_OUTSIDE_CREDIT)' cpu_seed='bytes from rndrrs' \
        no_tpm='[TPM] none answers: the boot is not measured' latched='cannot be used (NoDevice): the machine starts latched' \
        both="qemu,pci,CONFIG_RCU_NOCBS_CPUS=0x3,CONFIG_TPM=y,CONFIG_KEYSTORE_TPM_CHAIN=y,CONFIG_DRV_VIRTIO_RNG_PLACEMENT_KERNEL=y" \
        sim=' buses) simulated'
    # covers: CONFIG_A64_VA_39 boot
    # covers: CONFIG_SCHED_ALL_RT_REFUSE boot
    # covers: CONFIG_GPIO_PL061 boot
    # covers: CONFIG_IOMMU_IOVA_ALLOC boot
    # covers: CONFIG_ENTROPY_OUTSIDE_CREDIT boot
    # covers: CONFIG_ENTROPY_CPU_TEST_LATE_NO boot
    # covers: CONFIG_TPM_ABSENT_GO_ON boot
    # covers: CONFIG_I2C_SIM boot
    # covers: CONFIG_STOP_STATE_TPM red
    par_row option_boot_row "boot: options one way canary (arm)" arm \
        "$both,CONFIG_A64_VA_39=y,CONFIG_SCHED_ALL_RT_REFUSE=y,CONFIG_GPIO_PL061=y,CONFIG_IOMMU_IOVA_ALLOC=y,CONFIG_ENTROPY_OUTSIDE_CREDIT=y,CONFIG_ENTROPY_CPU_TEST_LATE_NO=y,CONFIG_TPM_ABSENT_GO_ON=y,CONFIG_STOP_STATE_TPM=n,CONFIG_I2C_SIM=y" \
        "T0SZ=25 T1SZ=25|$kept|$pl061|$iova|$credited|!$mixed|$cpu_seed|$sim|!$no_tpm|!$latched" "$SCHED_STARTS" "${full[@]}"
    # covers: CONFIG_A64_VA_39 red
    # covers: CONFIG_SCHED_ALL_RT_REFUSE red
    # covers: CONFIG_GPIO_PL061 red
    # covers: CONFIG_IOMMU_IOVA_ALLOC red
    # covers: CONFIG_ENTROPY_OUTSIDE_CREDIT red
    # covers: CONFIG_ENTROPY_CPU_TEST_LATE_NO red
    # covers: CONFIG_TPM_ABSENT_GO_ON red
    # covers: CONFIG_I2C_SIM red
    # covers: CONFIG_STOP_STATE_TPM boot
    par_row option_boot_row "boot: options the other way canary (arm)" arm \
        "$both,CONFIG_A64_VA_39=n,CONFIG_A64_VA_48=y,CONFIG_SCHED_ALL_RT_REFUSE=n,CONFIG_SCHED_ALL_RT_WARN=y,CONFIG_GPIO_PL061=n,CONFIG_IOMMU_IOVA_ALLOC=n,CONFIG_ENTROPY_OUTSIDE_CREDIT=n,CONFIG_ENTROPY_CPU_TEST_LATE_NO=n,CONFIG_ENTROPY_CPU_TEST_LATE_FLOOR=y,CONFIG_TPM_ABSENT_GO_ON=n,CONFIG_TPM_ABSENT_RECORD=y,CONFIG_STOP_STATE_TPM=y,CONFIG_I2C_SIM=n" \
        "T0SZ=16 T1SZ=16|!$kept|!$pl061|[IOMMU] |!$iova|!$credited|$mixed|!$cpu_seed|!$sim|$no_tpm|$latched" "$SCHED_STARTS" "${full[@]}"

    # A card below a root port gets a malformed packet, put in by QEMU's monitor: the kernel says which function and what.
    # A kernel that reads no error reports says nothing of the same one.
    pcie_error_row() { # pcie_error_row <label> <CONFIG_PCIE_ERRORS=y|n> <said> <last line, ERE> <inject after, ERE>
        local QEMU_MON_DIR="" mon
        qemu_mon_open || { printf "  %-26s" "$1..."; bad; echo "      no directory for the monitor's socket"; return; }
        rm -f "${ROW_DIR:?}/console.log"
        qemu_mon --log "$ROW_DIR/console.log" --after "$5" --limit 1500 human-monitor-command \
            "command-line=pcie_aer_inject_error card0 MALF_TLP" >"$ROW_DIR/mon.log" 2>&1 &
        mon=$!
        OPTION_LINGER=10 option_boot_row "$1" arm "qemu,pci,$2" "$3" "$4" -smp 2 -nic none "${QEMU_MON_ARGS[@]}" \
            -device pcie-root-port,id=rp0 -device e1000e,bus=rp0,id=card0
        kill "$mon" 2>/dev/null
        if ! wait "$mon"; then printf "  %-26s" "$1, the packet..."; bad; echo "      the monitor put in no error: $(sed -n 1p "$ROW_DIR/mon.log")"; fi
        rm -rf "${QEMU_MON_DIR:?}"
    }
    # AER Uncorrectable Error Status bit 18, Malformed TLP.
    local malformed='uncorrectable status 0x40000' watched=' function(s) report their errors'
    local broken=": Fatal error, $malformed"
    # covers: CONFIG_PCIE_ERRORS boot
    par_row pcie_error_row "pci: a card's malformed packet is told (arm)" CONFIG_PCIE_ERRORS=y \
        "$watched|$broken" "$malformed" '\[PCI\] [0-9]+ function\(s\) report their errors'
    # covers: CONFIG_PCIE_ERRORS red
    par_row pcie_error_row "pci: nobody reads a card's errors canary (arm)" CONFIG_PCIE_ERRORS=n \
        "!$watched|!$broken" "$SCHED_STARTS" "$SCHED_STARTS"
} # gate rows
