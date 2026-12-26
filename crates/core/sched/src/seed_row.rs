// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per pool slot, tagged with the TID so a reused slot cannot answer for the previous task.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::task::MAX_TASKS;

/// `tid << 32 | (row + 1)`. Zero means none.
static ROW: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

/// `tid` was seeded from `row`. Nothing for a task that is gone: the row its slot holds is the next one's.
pub fn record_row(tid: u32, row: usize) {
    let _ = crate::in_slot_of(tid, |idx| ROW[idx].store((tid as u64) << 32 | (row as u64 + 1), Ordering::Release));
}

#[inline]
pub fn row_of(tid: u32) -> Option<usize> {
    let idx = crate::idx_for_tid(tid)?;
    let v = ROW[idx].load(Ordering::Acquire);
    (v >> 32 == tid as u64 && v as u32 != 0).then(|| (v as u32 - 1) as usize)
}
