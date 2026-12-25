// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A task leaves the CPU with user memory closed, and comes back to it closed.
// Canary `uaccess-window-switch`: the task yields inside its window. Lockdep reports the switch and the runner fails the test for it.
// A CPU with no gate on user memory (no FEAT_PAN, no SMAP) reads as never open.

use azos_arch::{ArchPlatform as _, ARCH};
use azos_ktest::skip;
use core::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);

/// Always ready on the runner's hart, so a yield there has a task to go to.
/// It closes the window the canary hands it, before a tick can save it open.
fn rival(_: usize) {
    while !STOP.load(Ordering::Acquire) {
        drop(ARCH.user_access());
        azos_sched::task_yield();
    }
    DONE.store(true, Ordering::Release);
}

/// Yields until one yield has switched. A tick's switch is not counted: the trap entry closed the window before it.
fn yield_switches() -> bool {
    let yielded = || azos_sched::scheduler::current_task_switches().0;
    let bound = azos_time::TIMER_FREQ / 1000 * azos_limits::KTEST_LATE_TIMEOUT_MS as u64;
    let (before, t0) = (yielded(), azos_time::now());
    while yielded() == before {
        if azos_time::now().wrapping_sub(t0) > bound {
            return false;
        }
        azos_sched::task_yield();
    }
    true
}

azos_ktest::ktest_late! {
    fn lockdep_no_switch_in_a_user_window() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        if !azos_limits::SCHED_SWITCH_COUNTERS {
            return skip!("no switch counters: a yield cannot be told from a switch");
        }
        if ARCH.user_access_open() {
            return Err("user memory is open outside any window");
        }
        STOP.store(false, Ordering::Release);
        DONE.store(false, Ordering::Release);
        // The runner is pinned: the rival shares its hart.
        azos_sched::task_create_affinity("window-rival", rival, 0,
            azos_limits::KTEST_LATE_PRIORITY as u32, azos_sched::smp::current_cpu_id() as i8);
        let window = ARCH.user_access();
        let inside = !canary!("uaccess-window-switch") || yield_switches();
        drop(window);
        let switched = inside && yield_switches();
        let open = ARCH.user_access_open();
        STOP.store(true, Ordering::Release);
        crate::ktest::wait("the rival never ended", || DONE.load(Ordering::Acquire))?;
        if !switched {
            return Err("no yield switched to the rival: no switch was checked");
        }
        if open {
            return Err("the end of a window leaves user memory open");
        }
        Ok(())
    }
}
