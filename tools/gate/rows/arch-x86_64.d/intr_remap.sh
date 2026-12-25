# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_boots_to_the_shell 30
gate_rows_x86_intr_remap_require() {
    # Hardened defaults X86_INTR_REMAP to `require`. An IOMMU that offers
    # interrupt remapping (intel-iommu intremap=on sets the DMAR flag, amd-iommu
    # adds an IVRS unit) makes a kernel that cannot take it (no IOMMU_VTD; an
    # amd-iommu without intremap=on, whose IVRS then names no IOAPIC) refuse to boot.
    # The canary selects probe: the same machine boots on with a warning.
    x86_ir_row() { # x86_ir_row <label> <qemu IOMMU device, empty for none> <want> <stop ERE> [select]
        local X86_MACHINE=q35 X86_QEMU_EXTRA=(-nic none)
        local -x X86_TCG="an IOMMU offers no interrupt remapping beside the interrupt chip of KVM"
        amd_vi_missing "$1" "$2" && return
        [ -z "$2" ] || X86_QEMU_EXTRA+=(-device "$2")
        x86_hardened_row "$1" max "$3" "$4" "${5:-}"
    }
    local refuse='refusing to boot|KERNEL PANIC'
    par "x86_64: Hardened refuses VT-d without remapping" x86_ir_row "x86_64: Hardened refuses VT-d without remapping" \
        intel-iommu,intremap=on '[IR] FATAL: interrupt remapping offered by the DMAR is `require`' "$refuse" CONFIG_IOMMU_VTD=n
    # The unit takes the offer: the IOAPIC pins and every MSI go through the table, then the compatibility format is refused.
    par "x86_64: interrupt remapping on" x86_ir_row "x86_64: interrupt remapping on" \
        intel-iommu,intremap=on '[IR] interrupt remapping on: compatibility-format interrupts refused' "interrupt remapping on|$refuse"
    par "x86_64: AMD-Vi interrupt remapping on" x86_ir_row "x86_64: AMD-Vi interrupt remapping on" \
        amd-iommu,intremap=on,dma-remap=on '[IR] interrupt remapping on: compatibility-format interrupts refused' "interrupt remapping on|$refuse"
    par "x86_64: Hardened refuses AMD-Vi without remapping" x86_ir_row "x86_64: Hardened refuses AMD-Vi without remapping" \
        amd-iommu,dma-remap=on '[IR] FATAL: interrupt remapping offered by the IVRS is `require`' "$refuse"
    # An IOMMU whose tables offer no remapping is an IOMMU without remapping: refused, as with DMA. No IOMMU boots and says so.
    par "x86_64: Hardened refuses IOMMU without remapping" x86_ir_row "x86_64: Hardened refuses IOMMU without remapping" \
        intel-iommu,intremap=off '[IR] FATAL: the Intel VT-d lists no interrupt remapping' "$refuse"
    par "x86_64: IOMMU without remapping probe canary" x86_ir_row "x86_64: IOMMU without remapping probe canary" \
        intel-iommu,intremap=off '[IR] the Intel VT-d lists no interrupt remapping' \
        "lists no interrupt remapping|$refuse" CONFIG_X86_INTR_REMAP_PROBE=y
    par "x86_64: Hardened boots with no IOMMU" x86_ir_row "x86_64: Hardened boots with no IOMMU" \
        '' '[IR] no IOMMU: interrupts are not remapped' "no IOMMU: interrupts are not remapped|$refuse"
    par "x86_64: IOMMU required refuses no IOMMU" x86_ir_row "x86_64: IOMMU required refuses no IOMMU" \
        '' '[IR] FATAL: the firmware tables list no IOMMU' "$refuse" CONFIG_X86_IOMMU_REQUIRED=y
    par "x86_64: remapping probe canary" x86_ir_row "x86_64: remapping probe canary" \
        intel-iommu,intremap=on '[IR] interrupt remapping offered by the DMAR is not enabled' \
        "is not enabled|$refuse" CONFIG_IOMMU_VTD=n,CONFIG_X86_INTR_REMAP_PROBE=y
} # gate rows
