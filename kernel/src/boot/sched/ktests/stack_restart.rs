// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// `ArchPlatform::restart_stack`, which the leader enters another thread's image through: a task deep in its stack goes on at
// the top, where a new task starts. Canary `canary=stack-restart-deep`: it goes on where it was, `not ok`.

use azos_arch::ArchPlatform;
use azos_sched::current_task_stack_top;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const DEEP: usize = 2048;
/// The first frame of a function with no array.
const SHALLOW: usize = 1024;

static LEFT: AtomicUsize = AtomicUsize::new(0);
static LANDED: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicBool = AtomicBool::new(false);

fn below_top(local: &u8) -> usize {
    current_task_stack_top() - core::ptr::from_ref(local) as usize
}

extern "C" fn landed() -> ! {
    let here = core::hint::black_box(0u8);
    LANDED.store(below_top(&here), Ordering::Relaxed);
    DONE.store(true, Ordering::Release);
    azos_sched::task_exit()
}

#[inline(never)]
fn deep(_: usize) {
    let frame = core::hint::black_box([0u8; DEEP]);
    LEFT.store(below_top(&frame[0]), Ordering::Relaxed);
    if canary!("stack-restart-deep") {
        landed()
    }
    // SAFETY: this task's own stack, whose frames own nothing.
    unsafe { azos_arch::ARCH.restart_stack(current_task_stack_top(), landed) }
}

azos_ktest::ktest_late! {
    fn restarted_stack_starts_at_top() {
        const PRIO: u32 = 13;
        azos_sched::task_create_affinity("stack-restart", deep, 0, PRIO, -1);
        crate::ktest::wait("the task never landed", || DONE.load(Ordering::Acquire))?;
        if LEFT.load(Ordering::Relaxed) < DEEP {
            return Err("the task was not deep in its stack");
        }
        if LANDED.load(Ordering::Relaxed) >= SHALLOW {
            return Err("the frames the task left are still under it");
        }
        Ok(())
    }
}
