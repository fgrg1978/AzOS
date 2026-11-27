// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wake preempts a worse class, a higher RT priority, or an earlier deadline. An unread deadline preempts: that number lives on the owner hart, so the target compares it. Fair never preempts here. EEVDF runs on that hart's tick.
//! The waking hart sets `need_resched`. Its enqueue does not doorbell itself. Another hart was already rung. An IPC hand-off that then blocks must not leave `need_resched`, or the woken task pays a spurious `Preempted`.

use crate::rt_core::{dl_rank, edf_before};
use crate::sc::Class;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub class: Class,
    pub prio: u32,
    /// `None` when the caller is not the owner hart and could not read it.
    pub deadline: Option<u64>,
}

#[inline]
pub fn must_preempt(cur: Option<Running>, cand: Running) -> bool {
    let Some(cur) = cur else {
        return cand.class != Class::Idle;
    };
    if cand.class != cur.class {
        return cand.class.preempts(cur.class);
    }
    match cand.class {
        Class::Rt => cand.prio < cur.prio,
        Class::Dl => match (cand.deadline, cur.deadline) {
            (Some(dn), Some(dc)) => edf_before(dl_rank(true, 0), dn, dl_rank(true, 0), dc),
            _ => true,
        },
        Class::Stop | Class::Fair | Class::Idle => false,
    }
}

/// Gate canary `wake-preempt-canary`: never asks, so a preempting wake waits for the tick (host row `a_preempting_wake_on_the_same_cpu_sets_need_resched` must fail).
#[inline]
pub fn local_resched(cur: Option<Running>, cand: Running) -> bool {
    !cfg!(feature = "wake-preempt-canary") && must_preempt(cur, cand)
}
