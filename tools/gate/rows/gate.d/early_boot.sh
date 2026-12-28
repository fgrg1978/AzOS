# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# The `qemu` kernels just built relocate themselves before they run any Rust, read from the ELF without a boot
# (tools/gate/early_boot.py <kernel ELF>, also by hand before a kernel is handed over). The tool's own test holds
# the entries that call, load or jump past the loop to a failure. x86_64's row builds its own kernel
# (arch-x86_64.d/early_boot.sh).

# gate-slot: spectre_v1_disasm_row 20
gate_rows_early_boot() {
early_boot_row() { # early_boot_row <label> <kernel ELF>
    local out
    printf "  %-26s" "${1}..."
    if out="$(python3 tools/gate/early_boot.py "$2" 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n 1,12p | sed 's/^/      /'; fi
}
rv_early_boot_row() { early_boot_row "$1" "$KERNEL"; }
a64_early_boot_row() { early_boot_row "$1" "$A64_KERNEL"; }
ci_row "riscv64 kernel: relocated before Rust" rv_early_boot_row "riscv64 kernel: relocated before Rust"
ci_row "aarch64 kernel: relocated before Rust" a64_early_boot_row "aarch64 kernel: relocated before Rust"
host_job tools_test_row "gate: early boot check" test_early_boot.py
} # gate rows
