// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whom a task number names at the moment an effect is judged. A task ends while work it asked for is on its way, and its slot goes to the next task.

use crate::effect_gate::Standing;

/// What the scheduler says of its task table. Every answer may be old by the time it is used.
pub trait Tasks {
    /// The slot that holds `tid`.
    fn slot(&self, tid: u32) -> Option<usize>;
    /// The leader of the process of the task in `slot`, `tid` when it is alone.
    fn leader(&self, slot: usize, tid: u32) -> u32;
    /// The topology row `leader` was seeded from.
    fn row(&self, leader: u32) -> Option<usize>;
    /// Has the task in `slot` begun to end?
    fn ending(&self, slot: usize) -> bool;
    /// The task that asks.
    fn caller(&self) -> u32;
    /// Does `slot` still hold `tid`? Read after every answer above.
    fn still(&self, slot: usize, tid: u32) -> bool;
}

/// `level` is the ceiling a row sets, `None` when it sets none.
/// A task in its own exit is judged by its row: what it does there is its own work. Asked about by another, it has ended, because its label is taken from it on the way out.
pub fn standing(t: &impl Tasks, tid: u32, level: impl FnOnce(usize) -> Option<u8>) -> Standing {
    // The kernel's own work names no task.
    if tid == 0 {
        return Standing::NoRow;
    }
    let Some(slot) = t.slot(tid) else { return Standing::Gone };
    let leader = t.leader(slot, tid);
    let row = t.row(leader);
    let ended = (t.ending(slot) && t.caller() != tid) || (row.is_none() && leader != tid && t.slot(leader).is_none());
    if !t.still(slot, tid) {
        return Standing::Reissued;
    }
    if ended {
        return Standing::Gone;
    }
    row.and_then(level).map_or(Standing::NoRow, Standing::Row)
}
