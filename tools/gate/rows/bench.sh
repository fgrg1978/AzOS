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

vsbench_domain_judge_row() {
    printf "  %-26s" "bench: domain lane judge..."
    if python3 "$REPO_ROOT/tools/bench/vsbench_domain_gate.py" --self-test; then ok; else bad; fi
}
par "bench: domain lane judge" vsbench_domain_judge_row

vsbench_idle_judge_row() {
    printf "  %-26s" "bench: idle wake-ups judge..."
    if python3 "$REPO_ROOT/tools/bench/vsbench_idle_gate.py" --self-test; then ok; else bad; fi
}
par "bench: idle wake-ups judge" vsbench_idle_judge_row

bench_alarm_judge_row() {
    printf "  %-26s" "bench: speed alarm judge..."
    if python3 -I "$REPO_ROOT/tools/bench/bench_alarm.py" --self-test; then ok; else bad; fi
}
par "bench: speed alarm judge" bench_alarm_judge_row
} # gate rows

# gate-slot: receipts_cost_row 20
gate_rows_bench_alarm_row() {
    # The gate kernel on vsbench under -icount at one hart: a lane that costs more instructions than its base in
    # tools/bench/base/ is red until it is repaired or recorded with a reason. The canary boots a kernel whose every
    # system call turns a loop first: the lanes that enter the kernel must be red and the vDSO ones must not.
    bench_alarm_row() { # bench_alarm_row <label> <check|canary> <isa>...
        local label="$1" mode="$2" work="$AZOS_OUT/build/bench-alarm-$2-$3" out rc=0
        shift 2
        printf "  %-26s" "$label..."
        out="$(QEMU_RISCV64="$QEMU" ALARM_WORK="$work" bash "$REPO_ROOT/tools/bench/vsbench_alarm.sh" "$mode" "$@" 2>&1)" || rc=$?
        if [ "$rc" -eq 0 ]; then ok; else bad; fi
        printf '%s\n' "$out" | sed 's/^/      /'
        [ "$rc" -eq 0 ] || echo "      logs in $work"
    }
    par -s "bench: speed alarm (rv, arm)" bench_alarm_row "bench: speed alarm (rv, arm)" check riscv64 aarch64
    par -s "bench: speed alarm (x86)" bench_alarm_row "bench: speed alarm (x86)" check x86_64
    par -s "bench: speed alarm canary (rv, arm)" bench_alarm_row "bench: speed alarm canary (rv, arm)" canary riscv64 aarch64
    par -s "bench: speed alarm canary (x86)" bench_alarm_row "bench: speed alarm canary (x86)" canary x86_64
    # Three boots without -icount: each lane's median time against tools/bench/base/<isa>-time.tsv, red past the larger
    # spread of the base and of the run.
    par -s "bench: time alarm (rv, arm)" bench_alarm_row "bench: time alarm (rv, arm)" time riscv64 aarch64
    par -s "bench: time alarm (x86)" bench_alarm_row "bench: time alarm (x86)" time x86_64
} # gate rows

