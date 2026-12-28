# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: boot_x86_64_desktop_reaches_the_shell 31
gate_rows_x86_acpi_service_row() {
    # The ACPI service (Kconfig X86_ACPI_SERVICE) on q35: the kernel hands over QEMU's tables and the event block, the
    # service runs their AML and binds the events' line, and the power button still answers the kernel. The ISA bridge of q35 is
    # function 1f.0: its configuration page is the one the row has; the AMD bridge the row also names is told absent, never refused.
    x86_acpi_service_row() { # x86_acpi_service_row <label>
        local def="$CI_LOG_DIR/ush-x86-acpi-service.defconfig"
        local -a want=("AML table(s), 0 left out" "general-purpose events at port" "[acpid] 1 AML table(s), 0 refused, 0 missing" "1 configuration page(s)" "absent target=mmio.acpi:pci143" "after-acpi 0")
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|the DSDT is refused|turned off: the method failed|looked at each second|CAP-SEED\\] REFUSED kind=Device target=[a-z]+\\.acpi:"
        mkdir -p "$CI_LOG_DIR"
        { python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci; printf '%s\n' CONFIG_X86_ACPI_SERVICE=y CONFIG_USERSPACE_ACPID=y; } >"$def"
        USH_X86_MACHINE=q35 USH_X86_DEFCONFIG="$def" USH_QEMU_EXTRA="-nic none" USH_FORBID="$forbid" \
            ushell_row "$1" x86 "" PASS "#wait \[acpid\] [0-9]+ AML
echo after-acpi \$?" 240 "${want[@]}"
    }
    # covers: CONFIG_X86_ACPI_SERVICE boot
    # covers: CONFIG_USERSPACE_ACPID boot
    # covers: CONFIG_X86_ACPI_SERVICE test
    par_row x86_acpi_service_row "x86_64: ACPI service runs the firmware's AML (q35)"
} # gate rows

# gate-slot: boot_x86_64_desktop_reaches_the_shell 32
gate_rows_x86_acpi_service_unneeded_row() {
    # The same build on a machine with no ACPI tables: the service is told unneeded once, never started, and its grant of the
    # tables is not refused. The canary starts it.
    x86_acpi_unneeded_row() { # x86_acpi_unneeded_row <label> <PASS|FAIL> [qemu extra]
        local def="$CI_LOG_DIR/ush-x86-acpi-unneeded.defconfig"
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|CAP-SEED\\] REFUSED kind=MemObj target=acpi\\.tables|\\[acpid\\]"
        mkdir -p "$CI_LOG_DIR"
        { python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci; echo CONFIG_X86_ACPI_SERVICE=y; } >"$def"
        USH_X86_DEFCONFIG="$def" USH_QEMU_EXTRA="-nic none -machine acpi=off ${3:-}" USH_FORBID="$forbid" \
            ushell_row "$1" x86 "" "$2" "echo no-dsdt-ok" 150 "[ACPI] ACPID.ELF not needed: the firmware gives no DSDT" "no-dsdt-ok"
    }
    par_row x86_acpi_unneeded_row "x86_64: no DSDT, the ACPI service is not needed" PASS
    # covers: svc:acpid red
    # covers: CONFIG_X86_ACPI_SERVICE red
    par_row x86_acpi_unneeded_row "x86_64: no DSDT, ACPI service started canary" FAIL "-append canary=acpi-absent-starts"
} # gate rows
