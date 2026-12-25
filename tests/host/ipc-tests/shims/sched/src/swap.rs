// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real adoption code over a host task table and the real Domain table.

use super::real_domain as domain;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[path = "../../../../../../crates/core/sched/src/scheduler/adopt.rs"]
mod adopt;
pub use adopt::{task_adopt_domain, Adopted};

struct Task {
    domain: AtomicU32,
}

static TASKS: [Task; azos_limits::MAX_TASKS] = [const { Task { domain: AtomicU32::new(0) } }; azos_limits::MAX_TASKS];
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(super) fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub(super) fn task_domain(idx: usize) -> u32 {
    TASKS.get(idx).map_or(0, |t| t.domain.load(Ordering::Relaxed))
}

fn idx_for_tid(tid: u32) -> Option<usize> {
    super::idx_for_tid(tid).filter(|&idx| task_domain(idx) != 0)
}

fn runnable_reaccount(_idx: usize) {} // No ready queue in the host task table.

/// Enable real Domain accounting for the swap fixture while the suite's serial lock is held.
pub struct Domains;

impl Domains {
    pub fn new(tids: &[u32]) -> Self {
        assert!(!ACTIVE.swap(true, Ordering::Relaxed));
        let guard = Self;
        for &tid in tids {
            let key = domain::create().expect("a Domain slot");
            TASKS[tid as usize].domain.store(key, Ordering::Relaxed);
        }
        guard
    }
}

impl Drop for Domains {
    fn drop(&mut self) {
        for task in &TASKS {
            let key = task.domain.swap(0, Ordering::Relaxed);
            if key != 0 {
                domain::leave(key);
            }
        }
        ACTIVE.store(false, Ordering::Relaxed);
    }
}
