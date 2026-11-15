// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A wake that lands between a task being listed on a WaitQueue and its commit
// of `Blocked`. The wake must see "not blocked yet" and stamp, or see `Blocked`
// with the reason this block published; it must never see `Blocked` with the
// reason from before. That is one lost task and every waiter behind it (a
// kmutex's queued top waiter, whose lock nobody else may then take). The block
// holds the window open, so each round lands in it; canary `wake-reason-first`:
// the waker reads the reason first, `not ok` in the first round.

use azos_sync::waitqueue::WaitQueue;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const ROUNDS: u32 = 8;
const PRIO: u32 = 16;
static Q: WaitQueue = WaitQueue::new();
static ROUND: AtomicU32 = AtomicU32::new(0);
static ANSWERED: AtomicU32 = AtomicU32::new(0);
static TID: AtomicU32 = AtomicU32::new(0);
static WAKER_DONE: AtomicBool = AtomicBool::new(false);
static LOST: AtomicBool = AtomicBool::new(false);

fn waiter(_: usize) {
    TID.store(azos_sched::current_task_tid(), Ordering::Release);
    for r in 1..=ROUNDS {
        while ROUND.load(Ordering::Acquire) < r {
            Q.wait_if(|| ROUND.load(Ordering::Acquire) < r);
        }
        ANSWERED.store(r, Ordering::Release);
    }
}

fn waker(_: usize) {
    for r in 1..=ROUNDS {
        while Q.is_empty() {
            core::hint::spin_loop();
        }
        ROUND.store(r, Ordering::Release);
        Q.wake_all();
        // Spinning first: the next round's window opens as soon as this
        // one is answered, and it is shorter than the shortest sleep.
        let spin_until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 50;
        while ANSWERED.load(Ordering::Acquire) < r && azos_drv_sys::timebase::now() < spin_until {
            core::hint::spin_loop();
        }
        if !crate::ktest::until(|| ANSWERED.load(Ordering::Acquire) >= r) {
            LOST.store(true, Ordering::Release);
            ROUND.store(ROUNDS, Ordering::Release);
            azos_sched::wq_wake_by_tid(TID.load(Ordering::Acquire));
            break;
        }
    }
    WAKER_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn wq_wake_in_the_block_window_is_kept() {
        let harts = azos_percpu::nr_cpu_ids();
        if harts < 2 {
            return Ok(());
        }
        let (waiter_hart, waker_hart) = ((harts - 1) as i8, (harts - 2) as i8);
        azos_sched::task_create_affinity("wq-window", waiter, 0, PRIO, waiter_hart);
        crate::ktest::wait("the waiter never started", || TID.load(Ordering::Acquire) != 0)?;
        azos_sched::scheduler::set_wake_window(TID.load(Ordering::Acquire), canary!("wake-reason-first"));
        azos_sched::task_create_affinity("wq-waker", waker, 0, PRIO, waker_hart);
        // Past the waker's own bound on one round, so a lost wake is told as one.
        let done = || WAKER_DONE.load(Ordering::Acquire);
        let finished = crate::ktest::until(done) || crate::ktest::until(done);
        azos_sched::scheduler::set_wake_window(0, false);
        if !finished {
            return Err("the waker never finished");
        }
        if LOST.load(Ordering::Acquire) {
            return Err("a wake inside the block window was lost: the waiter slept on");
        }
        Ok(())
    }
}
