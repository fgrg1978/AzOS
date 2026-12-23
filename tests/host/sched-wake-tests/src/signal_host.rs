// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Eight slots for `signal_state`. Slot `i` starts at TID `FIRST_TID + i`. The signal words are the kernel's.

use crate::task::MAX_TASKS;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

pub const FIRST_TID: u32 = 10;

pub struct Slot {
    tid: u32,
}

impl Slot {
    pub fn tid(&self) -> u32 {
        self.tid
    }
}

/// The TID each slot holds now; 0 until the test moves it from `FIRST_TID + i`.
static TIDS: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

fn tid_of(idx: usize) -> u32 {
    match TIDS[idx].load(Ordering::SeqCst) {
        0 => FIRST_TID + idx as u32,
        t => t,
    }
}

/// Slot `idx` holds its own TID again.
pub fn reset_tid(idx: usize) {
    TIDS[idx].store(0, Ordering::SeqCst);
}

/// Slots by index, as `TASKS[idx].tid()` reads them.
pub struct Tasks;

impl core::ops::Index<usize> for Tasks {
    type Output = Slot;

    fn index(&self, idx: usize) -> &Slot {
        Box::leak(Box::new(Slot { tid: tid_of(idx) }))
    }
}

pub static TASKS: Tasks = Tasks;

static CURRENT: AtomicUsize = AtomicUsize::new(0);

/// Run as the task in slot `idx`.
pub fn set_current(idx: usize) {
    CURRENT.store(idx, Ordering::SeqCst);
}

pub fn idx_for_tid(tid: u32) -> Option<usize> {
    (0..MAX_TASKS).find(|&i| tid_of(i) == tid)
}

pub fn current_slot() -> Option<usize> {
    Some(CURRENT.load(Ordering::SeqCst))
}

pub fn current_task_tid() -> u32 {
    tid_of(CURRENT.load(Ordering::SeqCst))
}

pub fn wake_task_by_tid(_tid: u32, _pred: &dyn Fn(&crate::task::WaitReason) -> bool) -> bool {
    false
}

pub use azos_abi::ushell::StopReason;

pub fn task_stop(_tid: u32, _forced: bool, _reason: StopReason) -> bool {
    false
}

pub mod return_work {
    use core::sync::atomic::{AtomicI64, Ordering};

    /// The other tasks' work and this suite's.
    static WORK: AtomicI64 = AtomicI64::new(0);
    static LOWEST: AtomicI64 = AtomicI64::new(0);
    /// What another CPU does while this one is about to count.
    static RACE: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

    pub fn work_added() {
        let race = RACE.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(f) = race {
            f();
        }
        WORK.fetch_add(1, Ordering::AcqRel);
    }

    pub fn work_done() {
        LOWEST.fetch_min(WORK.fetch_sub(1, Ordering::AcqRel) - 1, Ordering::AcqRel);
    }

    /// `f`, with `race` in front of the next count: how far the count fell under what it was.
    pub fn fell_by(race: fn(), f: impl FnOnce()) -> i64 {
        let before = WORK.load(Ordering::Acquire);
        LOWEST.store(before, Ordering::Release);
        *RACE.lock().unwrap_or_else(|e| e.into_inner()) = Some(race);
        f();
        assert!(RACE.lock().unwrap_or_else(|e| e.into_inner()).is_none(), "nothing was counted");
        before - LOWEST.load(Ordering::Acquire)
    }
}

#[expect(dead_code, reason = "The signal host models delivery without every task lifecycle operation")]
#[path = "../../../../crates/core/sched/src/signal_state.rs"]
pub mod signal_state;
