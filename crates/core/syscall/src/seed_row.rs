// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The topology row each task was seeded from: what a spawn, the autorun
//! loader and an exec record, and what the effect, lookup and class checks
//! ask ([`row_of`]).

use core::sync::atomic::{AtomicU64, Ordering};

use azos_sched::task::MAX_TASKS;

/// Per pool slot: `tid << 32 | (row index + 1)`, 0 for none. Tagged with the
/// TID so a reused slot never answers for its previous occupant.
static ROW: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

/// Remember that `tid` was seeded from topology row `row` (an index into
/// `Topology::tasks`).
pub fn record_row(tid: u32, row: usize) {
    if let Some(idx) = azos_sched::idx_for_tid(tid) {
        ROW[idx].store((tid as u64) << 32 | (row as u64 + 1), Ordering::Release);
    }
}

/// [`record_row`] by the row's name, for the autorun loader.
pub fn record_row_named(tid: u32, key: &[u8]) {
    if let Some(row) = row_index(key) {
        record_row(tid, row);
    }
}

/// The seed row recorded for the process on slot `from`
/// (its leader's) moves to slot `to`, which now holds the process's TID
/// `tid` (an exec from a thread that was not the leader).
pub fn hand_over(from: usize, to: usize, tid: u32) {
    if from >= MAX_TASKS || to >= MAX_TASKS {
        return;
    }
    let v = ROW[from].swap(0, Ordering::AcqRel);
    if v >> 32 == tid as u64 {
        ROW[to].store(v, Ordering::Release);
    }
}

/// The row `tid` was seeded from, if it was.
pub fn row_of(tid: u32) -> Option<usize> {
    let idx = azos_sched::idx_for_tid(tid)?;
    let v = ROW[idx].load(Ordering::Acquire);
    (v >> 32 == tid as u64 && v as u32 != 0).then(|| (v as u32 - 1) as usize)
}

/// The index of the installed topology's row named `key`.
pub fn row_index(key: &[u8]) -> Option<usize> {
    let topo = azos_topology::get()?;
    let name = azos_topology::MaybeStr::from_bytes(key);
    topo.tasks().iter().position(|t| t.name == name)
}
