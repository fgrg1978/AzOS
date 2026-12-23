// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A port lends the urgency of its publisher, and an interrupt handler is none: the hook answers 0 while this CPU's interrupt
// depth is raised, whatever class the interrupted task has.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const NOT_RUN: u32 = u32::MAX;
static OUTSIDE: AtomicU32 = AtomicU32::new(NOT_RUN);
static INSIDE: AtomicU32 = AtomicU32::new(NOT_RUN);
static DONE: AtomicBool = AtomicBool::new(false);

fn probe(_: usize) {
    OUTSIDE.store(u32::from(azos_sched::port_lend::publisher()), Ordering::Release);
    {
        let _irq = azos_sync::scope::IrqOff::new();
        let me = azos_sched::smp::current_cpu_id();
        azos_sync::isr_depth::enter(me);
        INSIDE.store(u32::from(azos_sched::port_lend::publisher()), Ordering::Release);
        azos_sync::isr_depth::exit(me);
    }
    DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn port_lend_is_silent_in_isr() {
        if !azos_limits::SCHED_CLASS_RT {
            return azos_ktest::skip!("no real-time class to publish from");
        }
        OUTSIDE.store(NOT_RUN, Ordering::Release);
        INSIDE.store(NOT_RUN, Ordering::Release);
        DONE.store(false, Ordering::Release);
        azos_sched::task_create_affinity("port-lend-rt", probe, 0, azos_sched::RT_PRIORITY_THRESHOLD - 1, -1);
        crate::ktest::wait("the probe never finished", || DONE.load(Ordering::Acquire))?;
        if OUTSIDE.load(Ordering::Acquire) == 0 {
            return Err("a real-time task published no urgency outside an interrupt");
        }
        if INSIDE.load(Ordering::Acquire) != 0 {
            return Err("an interrupt handler published the urgency of the task it interrupted");
        }
        Ok(())
    }
}
