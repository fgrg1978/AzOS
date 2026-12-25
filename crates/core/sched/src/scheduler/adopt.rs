// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::Ordering;
use super::{domain, idx_for_tid, runnable_reaccount, task_domain, TASKS};

/// Transfer a private Domain's page bill and join another Domain. A refusal changes nothing.
pub fn task_adopt_domain(tid: u32, of: u32) -> bool {
    let (Some(idx), Some(of_idx)) = (idx_for_tid(tid), idx_for_tid(of)) else { return false };
    let key = task_domain(of_idx);
    let old = task_domain(idx);
    if idx == of_idx || old == key || domain::live(old) != 1 || !domain::join(key) {
        return false;
    }
    let (used, _) = domain::used_limit(old);
    if used != 0 && domain::charge(key, used).is_none() {
        domain::leave(key);
        return false;
    }
    // SAFETY: `idx` names a live task (`idx_for_tid`); the key is an atomic.
    let old = TASKS[idx].domain.swap(key, Ordering::Relaxed);
    runnable_reaccount(idx);
    super::rt::domain_changed(idx, key);
    domain::leave(old);
    true
}
