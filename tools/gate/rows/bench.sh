# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: linux_seccomp_launch 10
gate_rows_linux_seccomp_launch() {
# Not under crates/: the allow-list and BPF program of the Linux+seccomp
# column of vsbench, checked against userspace/bench/vsbench/src/abi_linux.rs.
test_host "linux-seccomp-launch" "${REPO_ROOT}/tools/bench/linux_seccomp_launch/host-tests"

vsbench_random_judge_row() {
    printf "  %-26s" "bench: random lane judge..."
    if python3 "$REPO_ROOT/tools/bench/vsbench_random_gate.py" --self-test; then ok; else bad; fi
}
par "bench: random lane judge" vsbench_random_judge_row
} # gate rows

