// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A tick between `current_cpu_id()` and the per-hart load can move the task. An interrupt handler's window is masked by hardware and says nothing about the site.
//! Canary `percpu-hazard-canary` (cargo feature, gate only): the site takes no mask, as before the fix; the open count rises and the ktest is `not ok`.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::scheduler::MAX_CPUS;

static WINDOWS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static OPEN: AtomicU32 = AtomicU32::new(0);

pub(crate) fn note(cpu: usize) {
    use azos_arch::Interrupts;
    if cpu >= MAX_CPUS || azos_sync::isr_depth::in_isr(cpu) {
        return;
    }
    WINDOWS[cpu].fetch_add(1, Ordering::Relaxed);
    if azos_arch::ARCH.interrupts_enabled() {
        OPEN.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn ktest_current_reads_masked() -> Result<(), &'static str> {
    // The runner stays on this hart, so the per-hart window count is its own.
    let _stay = azos_sync::preempt::critical_section();
    let cpu = crate::smp::current_cpu_id();
    let Some(want) = crate::idx_for_tid(crate::current_task_tid()) else {
        return Err("the late runner is not a task");
    };
    OPEN.store(0, Ordering::Relaxed);
    let before = WINDOWS[cpu].load(Ordering::Relaxed);
    let got = crate::classes::current();
    if WINDOWS[cpu].load(Ordering::Relaxed) == before {
        return Err("classes::current no longer reaches the audited window");
    }
    if OPEN.load(Ordering::Relaxed) != 0 {
        return Err("classes::current reads the hart id and its slot with interrupts on");
    }
    if got != Some(want) {
        return Err("classes::current is not the caller's slot");
    }
    Ok(())
}
