# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: boot_x86_64_desktop_reaches_the_shell 90
gate_rows_sh_power_off_keeps_a_written_file_x86() {
    # The rv/arm row (`ush_poweroff_row`) on the gate's x86_64 cell, with the kernel the other x86_64 rows build.
    ush_poweroff_x86_row() { # ush_poweroff_x86_row <label (isa)>
        local USH_X86_DEFCONFIG="$GATE_CELLS/$GATE_DEFC_X86.config" USH_KERNEL="$ROW_DIR/kernel"
        x86_kbuild "" "$USH_KERNEL" || { printf "  %-26s" "$1..."; bad; echo "      the x86_64 kernel did not build"; return; }
        ush_poweroff_row "$1" x86 ""
        rm -f "${USH_KERNEL:?}" "${USH_KERNEL:?}.features"
    }
    par_row ush_poweroff_x86_row "sh: power-off keeps a written file (x86)"
} # gate rows
