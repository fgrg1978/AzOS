# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_machine_check_stops_records_halts 85
gate_rows_x86_early_boot() {
    # The gate's x86_64 kernel relocates itself before it runs any Rust (gate.d/early_boot.sh has the other two).
    x86_early_boot_row() { # x86_early_boot_row <label>
        local kimg="$CI_LOG_DIR/kernel-x86-early-boot"
        mkdir -p "$CI_LOG_DIR"
        if ! x86_kbuild "" "$kimg"; then
            printf "  %-26s" "${1}..."; bad; echo "      make x86_64 did not build"; return
        fi
        par_ready
        early_boot_row "$1" "$kimg"
        rm -f "${kimg:?}" "${kimg:?}.features"
    }
    par "x86_64 kernel: relocated before Rust" x86_early_boot_row "x86_64 kernel: relocated before Rust"
} # gate rows
