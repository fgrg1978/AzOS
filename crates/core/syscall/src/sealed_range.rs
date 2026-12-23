// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A call that would change a range the loader sealed (a native image's RELRO) is refused and recorded.

use azos_decision::{Rule, Verdict};
use azos_mm::aspace::SpaceRef;

pub(crate) const OP_MPROTECT: u64 = 1;
pub(crate) const OP_MUNMAP: u64 = 2;

/// `true`, with a `sealed-range` record booked against the calling task, when `[start, end)` touches a sealed range of `space`.
pub(crate) fn refused(space: SpaceRef, op: u64, start: usize, end: usize) -> bool {
    if !azos_mm::pager::sealed_overlaps(space, start, end) {
        return false;
    }
    let pages = end.saturating_sub(start) / azos_arch::PAGE_SIZE;
    let tid = crate::denial_record::running_tid();
    azos_decision::record_keyed(Rule::SealedRange, Verdict::Deny, tid, crate::handlers::durable_bucket(tid), [op, start as u64, pages as u64]);
    true
}
