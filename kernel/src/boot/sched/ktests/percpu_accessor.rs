// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The accessors of "the task running here" (`current_task_slot`,
// `current_proc_tid`, `current_user_pt`, the syscall-filter verdicts, the
// writer `set_current_task_satp`, ...) read the hart id and then a per-hart
// table; a tick between the two moves the task and the second read returns
// another hart's task (found: a kernel page fault copying to a
// user VA). Late: the runner calls each, every one opens the masked window
// (`on_this_hart`) and returns what its own slot holds. Canary cargo feature
// `percpu-accessor-race-canary` (no mask): `not ok`.

azos_ktest::ktest_late! {
    fn percpu_accessors_read_masked() {
        azos_sched::scheduler::accessor_audit::ktest_accessor_contracts()
    }
}
