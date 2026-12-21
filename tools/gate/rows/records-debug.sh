# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: linux_seccomp_launch 40
gate_rows_az_debugger_tests() {
# The debugger commands of `make debug` (tools/dev/gdb): the task table, CPUs,
# capability tables and kernel log decoded from a memory image laid out with a
# captured DWARF layout, stale-stamp and reused-table canaries included. No debugger, no QEMU.
if ci_row_begin "az debugger tests"; then
printf "  %-26s" "az debugger tests..."
if azd_out="$(python3 "${REPO_ROOT}/tools/dev/gdb/test_azos.py" 2>&1)"; then ok
else bad; printf '%s\n' "$azd_out" | grep -E "^(FAIL|ERROR)" | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: perfetto_export 10
gate_rows_perfetto_export() {
# The Perfetto export of the recorder, decision and trace records: its tables
# against the kernel's sources (rules, verdicts, safety codes) and every
# decoder on records built in the test.
if ci_row_begin "perfetto_export"; then
printf "  %-26s" "perfetto_export..."
if pf_out="$(python3 "${REPO_ROOT}/tools/dev/perfetto_export.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$pf_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

