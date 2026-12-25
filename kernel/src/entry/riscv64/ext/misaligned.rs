// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU32, Ordering};
use azos_arch::firmware::{fwft_get, FWFT_MISALIGNED_EXC_DELEG};

/// CPUs whose firmware still emulates the access.
static OFF: AtomicU32 = AtomicU32::new(0);

fn check(_: usize) {
    if fwft_get(FWFT_MISALIGNED_EXC_DELEG) == Ok(0) {
        OFF.fetch_add(1, Ordering::Relaxed);
    }
}

// Canary `canary=misaligned-boot-only`: the secondaries never ask, and this is `not ok` on firmware with FWFT.
azos_ktest::ktest_late! {
    fn rv_misaligned_reaches_kernel_everywhere() {
        if !azos_limits::RV_MISALIGNED_KILL {
            return azos_ktest::skip!("the firmware may emulate misaligned accesses (RV_MISALIGNED_KILL)");
        }
        OFF.store(0, Ordering::Relaxed);
        for cpu in 0..azos_percpu::nr_cpu_ids() {
            crate::ktest::probe("ktest-misaligned", check, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        }
        if OFF.load(Ordering::Relaxed) != 0 {
            return Err("a CPU's firmware emulates a misaligned access that must end the task");
        }
        Ok(())
    }
}
