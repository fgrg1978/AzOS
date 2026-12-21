// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Separate from the `qemu` feature so its new log lines cannot perturb existing gate rows.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use crate::kprintln;

// With no callbacks registered, `wait()` returns immediately, so a broken hook reads the counter near zero.
// `&mut self` is what the type asks for. Both tasks share one hart and `inner` sits behind its spinlock, so one access is live.
static mut WQ: azos_sync::waitqueue::WaitQueue =
    azos_sync::waitqueue::WaitQueue::new();
static WQ_COUNTER: AtomicU32 = AtomicU32::new(0);
static WQ_WAITER_DONE: AtomicU32 = AtomicU32::new(0);
/// Large enough that a raced wait and a real block read nothing alike on QEMU-TCG.
const WQ_CEILING: u32 = 300_000;
const WQ_HART: i8 = 0;
const WQ_WAKE_FOR_MS: u64 = 5_000;

fn wq_producer_task(_arg: usize) {
    for _ in 0..WQ_CEILING {
        WQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    }
    let wq = unsafe { &mut *(&raw mut WQ) };
    // Repeat the wake. One `wake_one()` is lost if the waiter has not reached `wait()` yet, and the wake-stamp covers only a task caught mid-block.
    // A `wait()` that spins still returns early, with the counter far below the ceiling.
    let woken = azos_syscall::sleep::wait_until_ms(WQ_WAKE_FOR_MS, 1, || {
        if WQ_WAITER_DONE.load(Ordering::Acquire) == 1 {
            return true;
        }
        wq.wake_one();
        false
    });
    if !woken {
        FAILS.fetch_add(1, Ordering::SeqCst);
        kprintln!("[SCHEDHOOKS] waitqueue FAIL: the waiter did not report in {} ms of wakes",
            WQ_WAKE_FOR_MS);
    }
}

fn wq_waiter_task(_arg: usize) {
    let wq = unsafe { &mut *(&raw mut WQ) };
    wq.wait();
    let n = WQ_COUNTER.load(Ordering::Relaxed);
    WQ_AT_WAKE.store(n as u32, Ordering::Release);
    WQ_WAITER_DONE.store(1, Ordering::Release);
    kprintln!("[SCHEDHOOKS] waitqueue: counter at wake = {} (ceiling {})",
        n, WQ_CEILING);
}

static WQ_AT_WAKE: AtomicU32 = AtomicU32::new(u32::MAX);
static CAP_AFTER: AtomicUsize = AtomicUsize::new(usize::MAX);
static FAILS: AtomicU32 = AtomicU32::new(0);

// `scheduler::do_schedule` frees `TASK_VALID` for a Zombie's slot on the same context switch that leaves its stack, so `occupied(tid)` reads 0 even if `cap_store::reset` never ran. The exit hook calls `reset` before that.
// A canary that does not discriminate is worse than none, because it reads as coverage.
// This cluster creates no further task after the child, so nothing else can claim that slot before the read.
static CAP_CHILD_TID: AtomicU32 = AtomicU32::new(0);
static CAP_CHILD_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static CAP_BEFORE: AtomicUsize = AtomicUsize::new(usize::MAX);
const CAP_RESOURCE: u32 = 0xCA95;
const CAP_HART: i8 = 0;
const CAP_WAIT_MS: u64 = 5_000;

fn cap_child_task(_arg: usize) {
    let tid = azos_sched::current_task_tid();
    let _ = azos_caps::cap_store::grant::<azos_caps::cap::targets::Socket>(
        tid, azos_caps::cap::CapPerms::READ, CAP_RESOURCE);
    let idx = azos_caps::cap_store::table_slot(tid).unwrap_or(usize::MAX);
    let before = azos_caps::cap_store::occupied_at_slot(idx);
    CAP_BEFORE.store(before, Ordering::Release);
    CAP_CHILD_IDX.store(idx, Ordering::Release);
    // Tid last. The observer starts waiting once it is published, so the grant and the slot index must already be visible.
    CAP_CHILD_TID.store(tid, Ordering::Release);
}

fn cap_observer_task(_arg: usize) {
    use azos_syscall::sleep::wait_until_ms;
    if !wait_until_ms(CAP_WAIT_MS, 1, || CAP_CHILD_TID.load(Ordering::Acquire) != 0) {
        FAILS.fetch_add(1, Ordering::SeqCst);
        kprintln!("[SCHEDHOOKS] cap revocation FAIL: the child never published its tid \
                   in {} ms", CAP_WAIT_MS);
        return;
    }
    let tid = CAP_CHILD_TID.load(Ordering::Acquire);
    let idx = CAP_CHILD_IDX.load(Ordering::Acquire);
    // Wait out the exit. The tid stops resolving when the switch away frees the slot, and the exit hook has run before that (`task_exit_with_code`).
    if !wait_until_ms(CAP_WAIT_MS, 1, || azos_sched::idx_for_tid(tid).is_none()) {
        FAILS.fetch_add(1, Ordering::SeqCst);
        kprintln!("[SCHEDHOOKS] cap revocation FAIL: child tid={} still alive after {} ms",
            tid, CAP_WAIT_MS);
        return;
    }
    let before = CAP_BEFORE.load(Ordering::Acquire);
    let after = azos_caps::cap_store::occupied_at_slot(idx);
    CAP_AFTER.store(after, Ordering::Release);
    kprintln!("[SCHEDHOOKS] cap revocation: before={} after={} (tid={} slot={})",
        before, after, tid, idx);
}

pub fn spawn() {
    azos_sched::task_create_affinity(
        "schedhooks-wq-waiter", wq_waiter_task, 0,
        azos_sched::DEFAULT_PRIORITY, WQ_HART);
    azos_sched::task_create_affinity(
        "schedhooks-wq-producer", wq_producer_task, 0,
        azos_sched::DEFAULT_PRIORITY, WQ_HART);
    azos_sched::task_create_affinity(
        "schedhooks-cap-observer", cap_observer_task, 0,
        azos_sched::DEFAULT_PRIORITY, CAP_HART);
    azos_sched::task_create_affinity(
        "schedhooks-cap-child", cap_child_task, 0,
        azos_sched::DEFAULT_PRIORITY, CAP_HART);
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn sched_hooks_wired() {
        spawn();
        crate::ktest::wait("a scenario did not report", || {
            FAILS.load(Ordering::SeqCst) != 0
                || (WQ_AT_WAKE.load(Ordering::Acquire) != u32::MAX
                    && CAP_AFTER.load(Ordering::Acquire) != usize::MAX)
        })?;
        if FAILS.load(Ordering::SeqCst) != 0 {
            return Err("a scenario printed [SCHEDHOOKS] ... FAIL");
        }
        if WQ_AT_WAKE.load(Ordering::Acquire) < WQ_CEILING as u32 / 2 {
            return Err("waitqueue: wait() returned before the producer made real progress");
        }
        if CAP_BEFORE.load(Ordering::Acquire) != 1 || CAP_AFTER.load(Ordering::Acquire) != 0 {
            return Err("cap revocation: the exited task's capability slot was not cleared");
        }
        Ok(())
    }
}
