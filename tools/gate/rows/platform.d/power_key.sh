# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: trace_wx_row 20
gate_rows_a64_power_key_row() {
    # The power key of QEMU `virt` (Kconfig GPIO_POWER_KEY): the monitor presses the key the device tree puts
    # on the PL061. The power service started at boot syncs and turns the machine off through PSCI: QEMU names
    # the guest as the reason. The canary's kernel counts no press: the same one changes nothing.
    # The demo grants stay on, as in the image developers run.
    a64_power_key_row() { # a64_power_key_row <label> <PASS|CANARY>
        local feats="qemu,CONFIG_POWER_SERVICE_START=y" press='#mon --until SHUTDOWN:guest-shutdown system_powerdown'
        local -a want=("[POWER] power key on GPIO pin 3" "[power] power key: powering off" "[ORDERLY] filesystems: " "[POWER] shutdown by tid")
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|\\[AUTHORITY\\]|the power-off was refused"
        if [ "$2" = CANARY ]; then
            feats="$feats,CONFIG_GPIO_POWER_KEY=n"
            press='#mon --until POWERDOWN system_powerdown
#sleep 8
echo after-press $?'
            want=("[power] profile " "after-press 0")
            forbid="$forbid|power key on GPIO|power key: powering off|shutdown by tid"
        else
            feats="$feats,qemu-demo-grants,gpio-power-key,CONFIG_GPIO_POWER_KEY=y"
        fi
        USH_MON=1 USH_QEMU_EXTRA="-nic none" USH_FORBID="$forbid" \
            ushell_row "$1" arm "$feats" PASS "#wait \[power\] profile
#sleep 3
$press" 240 "${want[@]}"
    }
    host_job mutant_row "power key: release counted canary" power-key-release-counts
    host_job mutant_row "power key: any code canary" power-key-any-code
    host_job mutant_row "power key: wake press counted canary" power-key-wake-counted
    # covers: CONFIG_GPIO_POWER_KEY boot
    # covers: CONFIG_POWER_SERVICE_START boot
    par_row a64_power_key_row "aarch64: power key powers the machine off" PASS
    # covers: CONFIG_GPIO_POWER_KEY red
    par_row a64_power_key_row "aarch64: power key off canary" CANARY
} # gate rows
