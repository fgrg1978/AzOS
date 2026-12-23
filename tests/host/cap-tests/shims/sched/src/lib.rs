// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real scheduler is riscv64-only. This binds a TID to a pool slot so a dead slot can sit under a live heir.

use std::sync::Mutex;

/// The generated `MAX_TASKS`, so the shim cannot drift from `.config`.
pub mod task {
    pub use azos_limits::MAX_TASKS;
}

#[derive(Default)]
struct FakePool {
    // A `Vec`: two TIDs may share one slot.
    live: Vec<(u32, usize)>,
    members: Vec<(u32, u32)>,
}

static POOL: Mutex<Option<FakePool>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut FakePool) -> R) -> R {
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(FakePool::default))
}

pub fn shim_reset() {
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(FakePool::default());
}

/// Two TIDs may share a slot.
pub fn shim_bind(tid: u32, slot: usize) {
    with(|p| {
        p.live.retain(|(t, _)| *t != tid);
        p.live.push((tid, slot));
    });
}

pub fn shim_kill(tid: u32) {
    with(|p| {
        p.live.retain(|(t, _)| *t != tid);
        p.members.retain(|(m, _)| *m != tid);
    });
}

/// `member`'s table is `leader`'s, as `thread_create` does.
pub fn shim_join(member: u32, leader: u32) {
    with(|p| p.members.push((member, leader)));
}

pub fn idx_for_tid(tid: u32) -> Option<usize> {
    with(|p| p.live.iter().find(|(t, _)| *t == tid).map(|(_, s)| *s))
}

/// No thread groups: every task is its own process.
pub mod group {
    pub fn lead_of_idx(_idx: usize) -> u32 { 0 }
    pub fn any_groups() -> bool { false }
    pub fn proc_of(_idx: usize, tid: u32) -> u32 { tid }
    pub fn proc_tid(tid: u32) -> u32 { tid }
    pub fn live_members(_leader: u32) -> u32 { 1 }
    pub fn current_group_ending() -> bool { false }
    pub fn set_current_clear_tid(_addr: u64) {}
    pub struct MmGuard;
    pub fn mm_lock() -> MmGuard { MmGuard }
}

/// The key's generation is the TID bound at the slot, so a reuse is a new domain.
pub fn task_domain(idx: usize) -> u32 {
    let tid = tid_at_slot(idx);
    let lead = with(|p| p.members.iter().find(|(m, _)| *m == tid).map(|(_, l)| *l));
    match lead {
        Some(l) => ((l & 0xFFFF).max(1) << 16) | idx_for_tid(l).unwrap_or(idx) as u32,
        None => ((tid & 0xFFFF).max(1) << 16) | idx as u32,
    }
}

/// Latest TID at `slot` (0 for none): the domain generation.
pub fn tid_at_slot(slot: usize) -> u32 {
    with(|p| p.live.iter().rev().find(|(_, s)| *s == slot).map(|(t, _)| *t)).unwrap_or(0)
}

pub fn domain_shared(tid: u32) -> bool {
    with(|p| {
        p.members.iter().any(|(m, l)| (*m == tid || *l == tid) && p.live.iter().any(|(t, _)| t == m))
    })
}

pub mod domain {
    pub const NONE: u32 = 0;
    pub const fn index(key: u32) -> usize {
        (key & 0xFFFF) as usize
    }
    /// Members of the domain `key`: 0 once another took its index.
    pub fn live(key: u32) -> u32 {
        u32::from(key != NONE && super::task_domain(index(key)) == key && super::tid_at_slot(index(key)) != 0)
    }
}

/// No task runs here, so there is no current slot.
pub fn current_task_slot() -> Option<(usize, u32)> {
    None
}
