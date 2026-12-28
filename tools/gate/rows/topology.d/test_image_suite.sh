# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 721
gate_rows_topology_test_image_suite() {
# Every topology test on the topology a test image boots with (Kconfig QEMU_DEMO_GRANTS): its rows and grants on top of the product's.
test_image_suite_row() { # <label>
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/topology-tests" \
        test_host "$1" "$REPO_ROOT/tests/host/topology-tests" --features ipc-endpoint-canary
}
host_job test_image_suite_row "topology: whole suite with the test rows"
host_job mutant_row "topology: launch names past the table canary" launch-names-table-halved
host_job mutant_row "topology: test rows past the RAM bound canary" ipctest-window-past-ram
} # gate rows
