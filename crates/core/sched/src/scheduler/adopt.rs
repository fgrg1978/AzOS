// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::Ordering;
use super::{domain, idx_for_tid, runnable_reaccount, task_domain, TASKS};

/// Transfer a private Domain's page bill and join another Domain. A refusal changes nothing (`None`). The Domain left ends with
/// the join ([`domain::leave_adopted`]); the caller tells that end by [`Adopted::tell`] once it holds no lock.
pub fn task_adopt_domain(tid: u32, of: u32) -> Option<Adopted> {
    let (Some(idx), Some(of_idx)) = (idx_for_tid(tid), idx_for_tid(of)) else { return None };
    let key = task_domain(of_idx);
    let old = task_domain(idx);
    if idx == of_idx || old == key || domain::live(old) != 1 || !domain::join(key) {
        return None;
    }
    let (used, _) = domain::used_limit(old);
    if used != 0 && domain::charge(key, used).is_none() {
        domain::leave(key);
        return None;
    }
    // SAFETY: `idx` names a live task (`idx_for_tid`); the key is an atomic.
    let old = TASKS[idx].domain.swap(key, Ordering::Relaxed);
    runnable_reaccount(idx);
    super::rt::domain_changed(idx, key);
    Some(Adopted(domain::leave_adopted(old)))
}

/// A join made. The Domain left has ended, and its bindings are told by [`Adopted::tell`].
#[must_use = "the left Domain's end is told only by `tell`"]
pub struct Adopted(Option<domain::Ended>);

impl Adopted {
    pub fn tell(self) {
        if let Some(e) = self.0 {
            e.tell();
        }
    }
}
