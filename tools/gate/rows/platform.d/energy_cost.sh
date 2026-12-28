# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 689
gate_rows_energy_cost() {
# What one second of an interactive load costs in each energy mode, on the model of tests/host/power-tests/src/mode_cost.rs:
# the kernel's governor and the power service's profile choose the clocks. Limits in microjoules.
energy_cost_row() { # energy_cost_row <label>
    local label="$1" out name limit uj why=""
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    host_cargo out "${REPO_ROOT}/tests/host/power-tests" test --release -- --nocapture modes_cost_what_they_say
    echo "$out" | qgrep -qE "test result: ok\. 1 passed; 0 failed" || why="the test did not pass"
    while read -r name limit; do
        uj="$(echo "$out" | sed -n "s/^energy-cost $name \([0-9]*\) uJ.*/\1/p")"
        [ -n "$uj" ] || { why="${why:-no figure for $name}"; continue; }
        [ "$uj" -gt 0 ] && [ "$uj" -le "$limit" ] || why="${why:-$name costs $uj uJ, the limit is $limit}"
    done <<<"CONFIG_ENERGY_MODE_PERFORMANCE+CONFIG_ENERGY_WCET_UNSTATED_NONE 240000
CONFIG_ENERGY_MODE_BALANCED+CONFIG_ENERGY_WCET_UNSTATED_NONE 175000
CONFIG_ENERGY_MODE_ENDURANCE+CONFIG_ENERGY_WCET_UNSTATED_NONE 95000
CONFIG_ENERGY_MODE_BALANCED+CONFIG_ENERGY_WCET_UNSTATED_TOP 240000"
    if [ -z "$why" ]; then
        ok; echo "$out" | sed -n 's/^energy-cost /      /p'
    else
        bad; echo "      $why"; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
# covers: CONFIG_ENERGY_MODE_PERFORMANCE measure
# covers: CONFIG_ENERGY_MODE_PERFORMANCE limit
# covers: CONFIG_ENERGY_MODE_BALANCED measure
# covers: CONFIG_ENERGY_MODE_BALANCED limit
# covers: CONFIG_ENERGY_MODE_ENDURANCE measure
# covers: CONFIG_ENERGY_MODE_ENDURANCE limit
# covers: CONFIG_ENERGY_WCET_UNSTATED_NONE measure
# covers: CONFIG_ENERGY_WCET_UNSTATED_NONE limit
# covers: CONFIG_ENERGY_WCET_UNSTATED_TOP measure
# covers: CONFIG_ENERGY_WCET_UNSTATED_TOP limit
host_job energy_cost_row "energy: cost of each mode"
host_job mutant_row "energy: endurance runs balanced canary" endurance-mode-lost
host_job mutant_row "energy: endurance without its cap canary" endurance-cap-lost
host_job mutant_row "energy: unstated floor kept canary" wcet-unstated-none-lost
} # gate rows
