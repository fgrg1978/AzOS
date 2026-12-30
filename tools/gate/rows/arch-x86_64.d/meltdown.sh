# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_boots_to_the_shell 40
gate_rows_x86_meltdown() {
    # TCG offers no ARCH_CAPABILITIES, so every Intel model is one without RDCL_NO. SMAP and UMIP are added by hand: the postures require them.
    local affected=Haswell-v1,+smap,+umip refuse='refusing to boot|REFUSED|KERNEL PANIC'
    x86_separation_row() { # x86_separation_row <label> <want> <stop ERE> [select]
        local def="$CI_LOG_DIR/x86-separation.defconfig" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-separation.elf X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        gate_hardened_defconfig "$GATE_DEFC_X86" "$def.hardened"
        sed 's/^CONFIG_SECURITY_HARDENED=y$/CONFIG_SECURITY_SEPARATION_STATIC=y/' "$def.hardened" >"$def"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-separation.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-separation X86_64_IMG=$X86_KBUILD_OUT"
        x86_boot_row "$1" 1 "$affected" "$2" "$3" "${4:-}" refuse
    }
    par "x86_64: Separation refuses a Meltdown CPU" x86_separation_row "x86_64: Separation refuses a Meltdown CPU" \
        '[MITIGATE] REFUSED: meltdown is vulnerable|Kconfig X86_MIT_MELTDOWN=require' "$refuse"
    # The canary: the same CPU under `probe` boots on, isolated.
    par "x86_64: Meltdown CPU probe canary" x86_separation_row "x86_64: Meltdown CPU probe canary" \
        'meltdown=isolate' "meltdown=isolate|$refuse" CONFIG_X86_MIT_MELTDOWN_PROBE=y
    # Above General each protection the CPU lacks is named, then recorded; what the kernel never uses is named at every level.
    par "x86_64: Hardened names what the CPU lacks" x86_hardened_row "x86_64: Hardened names what the CPU lacks" "$affected" \
        '[SECURITY] CPU LACKS cet-shstk|[SECURITY] NOT USED by the kernel: shadow stack in ring 0|[MITIGATE] mds is vulnerable|[SECURITY] CPU gaps recorded:' "CPU gaps recorded|$refuse"
    # The kernel out of ring 3's root, to the shell, on two CPUs. Emulation has no PCID and no INVPCID, so each named model runs without.
    local isolated='meltdown=isolate|[MITIGATE] ring 3 runs without the kernel mapped' off='PCID off: every entry and exit drops the TLB' smp=2 model
    for model in Haswell-v1 Nehalem-v1,+smep; do
        # covers: CONFIG_X86_ISOLATE_KERNEL_AUTO boot
        par "x86_64: isolated kernel boots (${model%%-*})" x86_boot_row "x86_64: isolated kernel boots (${model%%-*})" "$smp" "$model" \
            "$isolated|$off|[SMP] CPU 1 online: APIC ID 1|$X86_SHELL" "AzOS shell|KERNEL PANIC" CONFIG_X86_ISOLATE_KERNEL_AUTO=y 1
    done
    # With both PCIDs: a KVM host only. Green there, `isolate::PCID_PROVEN` may be true and the canary= word goes.
    x86_isolated_pcid_row() {
        kvm_missing "$1" && return
        x86_boot_row "$1" 4 max "[MITIGATE] ring 3 runs without the kernel mapped|CPU entry area(s) stay; PCID on|[SMP] CPU 3 online: APIC ID 3|$X86_SHELL" \
            "AzOS shell|KERNEL PANIC" CONFIG_X86_ISOLATE_KERNEL_ALWAYS=y "" x86-isolate-pcid
    }
    par "x86_64: isolated kernel boots (PCID)" x86_isolated_pcid_row "x86_64: isolated kernel boots (PCID)"
    # The canary: the same CPU with the isolation left out says it is open.
    # covers: CONFIG_X86_ISOLATE_KERNEL_AUTO red
    par "x86_64: isolation left out canary" x86_boot_row "x86_64: isolation left out canary" "$smp" Haswell-v1 \
        "meltdown=vulnerable|[MITIGATE] meltdown is vulnerable" "meltdown is vulnerable|KERNEL PANIC" CONFIG_X86_ISOLATE_KERNEL_NEVER=y,CONFIG_X86_ISOLATE_KERNEL_AUTO=n refuse
} # gate rows
