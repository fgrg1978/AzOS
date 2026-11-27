// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A tick between the hart id and the per-hart load returns another hart's task. Canary `percpu-accessor-race-canary` (no mask): `not ok`.

azos_ktest::ktest_late! {
    fn percpu_accessors_read_masked() {
        azos_sched::scheduler::accessor_audit::ktest_accessor_contracts()
    }
}
