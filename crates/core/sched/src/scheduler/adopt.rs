// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{fence, Ordering};
use super::{domain, idx_for_tid, runnable_reaccount, tid_domain, TASKS};

/// Transfer a private Domain's page bill and join another Domain. A refusal changes nothing (`None`): one is that the task shares
/// its Domain or is exiting. The Domain left ends with the join ([`domain::leave_adopted`]); the caller tells that end by
/// [`Adopted::tell`] once it holds no lock. The caller holds a spinlock: an exit of the task spins meanwhile
/// ([`domain::depart_from`]).
pub fn task_adopt_domain(tid: u32, of: u32) -> Option<Adopted> {
    let (Some(idx), Some(of_idx)) = (idx_for_tid(tid), idx_for_tid(of)) else { return None };
    // By TID: a task that ends here may leave its slot to a stranger, whose Domain is not to be moved.
    let (Some(old), Some(key)) = (tid_domain(tid), tid_domain(of)) else { return None };
    if idx == of_idx || old == key || !domain::close_alone(old) {
        return None;
    }
    // The one member may be another thread, which `tid` left alone there. While the Domain is closed its member stays.
    let adopted = if tid_domain(tid) == Some(old) { move_task(idx, old, key) } else { None };
    if adopted.is_none() {
        domain::reopen(old);
    }
    adopted
}

/// Task `idx`, alone in the closed Domain `old`, goes to `key`.
fn move_task(idx: usize, old: domain::Key, key: domain::Key) -> Option<Adopted> {
    if !domain::visit(key) {
        return None;
    }
    let (used, _) = domain::used_limit(old);
    if used != 0 && domain::charge(key, used).is_none() {
        domain::leave_departed(key);
        return None;
    }
    let tables = table_bytes(old);
    // Under the caller's spinlock: the refusal is not a durable record.
    if !domain::kmem_charge_atomic(key, domain::KmemClass::PageTable, tables) {
        domain::discharge(key, used);
        domain::leave_departed(key);
        return None;
    }
    // The old server began its exit meanwhile and takes its Domain down.
    if !domain::stay(key) {
        domain::discharge(key, used);
        domain::kmem_discharge(key, domain::KmemClass::PageTable, tables);
        domain::leave_departed(key);
        return None;
    }
    // SAFETY: `idx` names a live task (`idx_for_tid`); the key is an atomic.
    let old = azos_mm::pager::payer_joins(domain::index(old), domain::index(key), || TASKS[idx].domain.swap(key, Ordering::Relaxed));
    runnable_reaccount(idx);
    super::rt::domain_changed(idx, key);
    settle(old, key, used, tables);
    Some(Adopted { left: old, end: domain::leave_adopted(old) })
}

fn table_bytes(key: domain::Key) -> u64 {
    domain::kmem_used_limit(key, domain::KmemClass::PageTable).2
}

/// The task may run while it is moved: what it charged or gave back to `old` after `used` and `tables` were read is carried too.
/// A charge that comes later still finds the task moved (`space_bill::add_pages`).
fn settle(old: domain::Key, key: domain::Key, used: u32, tables: u64) {
    fence(Ordering::SeqCst);
    let (now, _) = domain::used_limit(old);
    let _ = domain::charge_unrefused(key, now.saturating_sub(used));
    domain::discharge(key, used.saturating_sub(now));
    let now = table_bytes(old);
    domain::kmem_charge_unrefused(key, domain::KmemClass::PageTable, now.saturating_sub(tables));
    domain::kmem_discharge(key, domain::KmemClass::PageTable, tables.saturating_sub(now));
}

/// A join made. The Domain left has ended, and its bindings are told by [`Adopted::tell`].
#[must_use = "the left Domain's end is told only by `tell`"]
pub struct Adopted {
    left: domain::Key,
    end: Option<domain::Ended>,
}

impl Adopted {
    pub fn tell(mut self) {
        let end = self.end.take();
        drop(self);
        if let Some(e) = end {
            e.tell();
        }
    }
}

impl Drop for Adopted {
    /// The pages the left Domain had stored become the joined one's, and only then may another Domain have its slot.
    fn drop(&mut self) {
        azos_mm::pager::take_over_pages();
        domain::slot_unpaid(self.left);
    }
}
