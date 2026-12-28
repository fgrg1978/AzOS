// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// A fork's `before_release` step: the child gets
/// the parent's mappings, its anonymous objects cloned (their resident pages
/// shared copy-on-write, their compressed ones a share of the pool), and is
/// charged for the part not committed yet, under the same reserve-time model
/// as `sys_mmap`, plus the page tables and slot chunks the clone built for it,
/// all as one request. `false` (the fork is refused) when the child's budget
/// cannot take it.
/// `mm` is the group's `mm_lock`, held before the child can run.
pub(crate) fn fork_regions_to_child(mm: &impl azos_mm::pager::MmLock, child: u32) -> bool {
    let (Some(parent), Some(child_space)) = (azos_sched::current_aspace(), azos_sched::task_aspace(child)) else {
        return true;
    };
    let cloned = azos_mm::pager::fork_clone(mm, parent, child_space);
    let built = azos_sched::take_current_pt_build();
    let owed = match cloned {
        Ok(n) => n.min(u32::MAX as usize) as u32,
        Err(e) => {
            // Not memory pressure: the parent's own records disagree.
            // Canary `clone-invariant-silent-canary`: it is not reported.
            if e == azos_mm::mapping::MapError::Invalid && !cfg!(feature = "clone-invariant-silent-canary") {
                azos_sched::note_clone_invariant();
            }
            return false;
        }
    };
    if !crate::file_map::share_leases(child, child_space) {
        return false;
    }
    // The reservation and the tables and slot chunks built for it are one
    // request: the child starts from the row's base limit, and a parent that
    // grew past it must still be able to fork. Canary
    // `clone-chunks-within-base-canary`: the tables and chunks must fit the base.
    let within_base = crate::handlers::chunks_within_base_canary();
    if within_base && !azos_sched::mm_charge_request_tid(child, built, false) {
        crate::file_map::forget_fork(child_space);
        return false;
    }
    let request = if within_base { owed } else { owed.saturating_add(built) };
    if !azos_sched::mm_charge_request_tid(child, request, crate::handlers::request_may_grow()) {
        if within_base {
            azos_sched::mm_discharge_tid(child, built);
        }
        crate::file_map::forget_fork(child_space);
        return false;
    }
    true
}
