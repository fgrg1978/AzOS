// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per pool slot, tagged with the TID so a reused slot cannot answer for the previous task.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::task::MAX_TASKS;

/// `tid << 32 | (row + 1)`. Zero means none.
static ROW: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

#[inline]
pub fn record_row(tid: u32, row: usize) {
    if let Some(idx) = crate::idx_for_tid(tid) {
        ROW[idx].store((tid as u64) << 32 | (row as u64 + 1), Ordering::Release);
    }
}

/// Exec of a non-leader: the leader slot's row moves only if it still names `tid`.
#[inline]
pub fn hand_over(from: usize, to: usize, tid: u32) {
    if from >= MAX_TASKS || to >= MAX_TASKS {
        return;
    }
    let v = ROW[from].swap(0, Ordering::AcqRel);
    if v >> 32 == tid as u64 {
        ROW[to].store(v, Ordering::Release);
    }
}

#[inline]
pub fn row_of(tid: u32) -> Option<usize> {
    let idx = crate::idx_for_tid(tid)?;
    let v = ROW[idx].load(Ordering::Acquire);
    (v >> 32 == tid as u64 && v as u32 != 0).then(|| (v as u32 - 1) as usize)
}
