// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! For the ktest `idle_previous_cpu_keeps_the_task`: where the wakes of one task were placed while the CPU it last ran on was idle.

use super::{fairq, Task};
use crate::wake_place::Look;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

static TID: AtomicU32 = AtomicU32::new(0);
static HOME: AtomicUsize = AtomicUsize::new(0);
static IDLE: AtomicU32 = AtomicU32::new(0);
static KEPT: AtomicU32 = AtomicU32::new(0);

/// Count the wakes of `tid` whose last CPU is `home`, from zero. 0: none.
pub fn start(tid: u32, home: usize) {
    TID.store(0, Relaxed);
    IDLE.store(0, Relaxed);
    KEPT.store(0, Relaxed);
    HOME.store(home, Relaxed);
    TID.store(tid, Relaxed);
}

/// Wakes that found the last CPU idle, and how many of them were placed there.
pub fn counts() -> (u32, u32) {
    (IDLE.load(Relaxed), KEPT.load(Relaxed))
}

/// Before the placement: is this a watched wake, with the CPU idle?
pub(super) fn home_idle(task: &Task) -> bool {
    let home = HOME.load(Relaxed);
    TID.load(Relaxed) == task.tid() && task.context.tp as usize == home && fairq::look_at(home) == Look::Idle
}

/// After it, the task not queued yet. The CPU has to be idle still: another task may have come while the placement looked.
pub(super) fn placed(was_idle: bool, cpu: usize) {
    let home = HOME.load(Relaxed);
    if was_idle && fairq::look_at(home) == Look::Idle {
        IDLE.fetch_add(1, Relaxed);
        KEPT.fetch_add(u32::from(cpu == home), Relaxed);
    }
}
