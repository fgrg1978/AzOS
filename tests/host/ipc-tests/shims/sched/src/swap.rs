// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real adoption code over a host task table and the real Domain table.

use super::real_domain as domain;
use azos_mm::space_bill::SpaceBill;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

#[path = "../../../../../../crates/core/sched/src/scheduler/adopt.rs"]
mod adopt;
pub use adopt::{task_adopt_domain, Adopted};
#[path = "../../../../../../crates/core/sched/src/scheduler/space_bill.rs"]
mod space_bill;

/// A Domain left whose stored pages are not the joined one's yet.
pub fn pages_owed() -> bool {
    azos_mm::pager::OWED.load(Ordering::Relaxed)
}

struct Task {
    domain: AtomicU32,
    bill: SpaceBill,
}

static TASKS: [Task; azos_limits::MAX_TASKS] = [const { Task { domain: AtomicU32::new(0), bill: SpaceBill::new() } }; azos_limits::MAX_TASKS];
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

fn tid_domain(tid: u32) -> Option<u32> {
    let key = idx_for_tid(tid).map(task_domain);
    let f = AFTER_LOOK.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(f) = f {
        f();
    }
    key
}

/// What another CPU does once a TID's Domain was read. Runs once.
pub static AFTER_LOOK: Mutex<Option<fn()>> = Mutex::new(None);

fn runnable_reaccount(_idx: usize) {} // No ready queue in the host task table.

/// What another CPU does once the task's Domain word is the new one. Runs once.
pub static AT_MOVE: Mutex<Option<fn()>> = Mutex::new(None);

mod rt {
    /// No real-time booking here (`sched-policy-tests`).
    pub fn domain_changed(_idx: usize, _key: u32) {
        let f = super::AT_MOVE.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(f) = f {
            f();
        }
    }
}

const TABLE: u64 = 4096;

/// `tid` starts in a Domain of its own, in a space of `pages` pages and `tables` page tables.
pub fn spawn(tid: u32, pages: u32, tables: u32) {
    let (task, key) = (&TASKS[tid as usize], domain::create().expect("a Domain slot"));
    assert_eq!(task.domain.swap(key, Ordering::Relaxed), 0, "the slot is taken");
    task.bill.reset();
    grow(tid, pages, tables);
}

/// Its space grows, as `scheduler/budget.rs` charges it.
pub fn grow(tid: u32, pages: u32, tables: u32) {
    grow_from(tid, task_domain(tid as usize), pages, tables);
}

/// [`grow`] on a CPU that read `key` as the task's Domain, maybe before the task was moved.
pub fn grow_from(tid: u32, key: u32, pages: u32, tables: u32) {
    let (bill, bytes) = (&TASKS[tid as usize].bill, u64::from(tables) * TABLE);
    let _ = domain::charge_unrefused(key, pages + tables);
    domain::kmem_charge_unrefused(key, domain::KmemClass::PageTable, bytes);
    space_bill::add_pages(bill, key, || task_domain(tid as usize), pages + tables);
    space_bill::add_tables(bill, key, || task_domain(tid as usize), bytes);
}

/// `tid` execs an image: the count is without its old space, and the new one has no charge yet.
pub fn exec(tid: u32) {
    exec_from(tid, false);
}

/// [`exec`], and whether the teardown of the old space was `refused`.
pub fn exec_from(tid: u32, refused: bool) {
    let (task, now) = (&TASKS[tid as usize], || task_domain(tid as usize));
    space_bill::image_left(now(), Some(task.bill.take()));
    if refused {
        space_bill::charge_again(now, task.bill.held());
    }
    task.bill.reset();
}

/// The accounts' part of `task_exit_with_code`, in its order: counted out, the space gone, the slot reaped.
pub fn exit(tid: u32) {
    exit_from(tid, false);
}

/// [`exit`], and whether the teardown of the space was `refused`.
pub fn exit_from(tid: u32, refused: bool) {
    let task = &TASKS[tid as usize];
    domain::depart_from(|| task_domain(tid as usize));
    let key = task_domain(tid as usize);
    space_bill::torn_down(key, Some(task.bill.take()), refused);
    task.domain.store(0, Ordering::Relaxed);
    domain::leave_departed(key);
}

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
