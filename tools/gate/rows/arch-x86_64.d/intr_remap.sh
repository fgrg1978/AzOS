# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_boots_to_the_shell 30
gate_rows_x86_intr_remap_require() {
    # Hardened defaults X86_INTR_REMAP to `require`. An IOMMU that offers
    # interrupt remapping (intel-iommu intremap=on sets the DMAR flag, amd-iommu
    # adds an IVRS unit) makes the kernel, which enables none, refuse to boot.
    # The canary selects probe: the same machine boots on with a warning.
    x86_ir_row() { # x86_ir_row <label> <qemu IOMMU device> <want> <stop ERE> [select]
        local X86_MACHINE=q35 X86_QEMU_EXTRA=(-nic none -device "$2")
        x86_hardened_row "$1" max "$3" "$4" "${5:-}"
    }
    local refuse='refusing to boot|KERNEL PANIC'
    par "x86_64: Hardened refuses VT-d without remapping" x86_ir_row "x86_64: Hardened refuses VT-d without remapping" \
        intel-iommu,intremap=on '[IR] FATAL: interrupt remapping offered by the DMAR is `require`' "$refuse"
    # The unit takes the offer: the IOAPIC pins and every MSI go through the table, then the compatibility format is refused.
    par "x86_64: interrupt remapping on" x86_ir_row "x86_64: interrupt remapping on" \
        intel-iommu,intremap=on '[IR] interrupt remapping on: compatibility-format interrupts refused' "interrupt remapping on|$refuse"
    par "x86_64: Hardened refuses AMD-Vi without remapping" x86_ir_row "x86_64: Hardened refuses AMD-Vi without remapping" \
        amd-iommu,dma-remap=on '[IR] FATAL: interrupt remapping offered by the IVRS is `require`' "$refuse"
    par "x86_64: remapping probe canary" x86_ir_row "x86_64: remapping probe canary" \
        intel-iommu,intremap=on '[IR] interrupt remapping offered by the DMAR is not enabled' \
        "is not enabled|$refuse" CONFIG_X86_INTR_REMAP_PROBE=y
} # gate rows
