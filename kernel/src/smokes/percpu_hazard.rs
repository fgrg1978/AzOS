// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The race cannot be won on demand, so the site reports whether interrupts were on between the two reads.
//! cargo feature `percpu-hazard-canary` takes the mask off, the test is `not ok`.

azos_ktest::ktest_late! {
    fn percpu_hazard_reads_are_masked() {
        azos_sched::percpu_audit::ktest_current_reads_masked()
    }
}
