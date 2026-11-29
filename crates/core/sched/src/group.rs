// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Named by the leader's TID. The leader's slot outlives every other member and is the only one that posts the group's exit notice. A member posts none.
//! `mm_lock` is outermost and waits by yielding, so it is never taken under a spinlock. Faults install entries by CAS and do not take it. `GROUPS` is a leaf: never under the pool lock, a capability table, or the futex table, and never from an interrupt.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_sync::pi_names::NAMES;
use azos_sync::kmutex::{Mutex, MutexGuard};
use azos_sync::spinlock::SpinLock;

use crate::task::MAX_TASKS;

/// A create past it is refused (`Again`), never dropped.
pub const GROUP_THREADS_MAX: u32 = azos_abi::syscall_nr::GROUP_THREADS_MAX as u32;
pub const GROUPS_MAX: usize = azos_abi::syscall_nr::GROUPS_MAX as usize;

/// 0: the task is its own process. The leader's entry holds its own TID while it has members.
static LEAD: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// The next exit ends only this task, not the process.
static THREAD_ONLY: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

pub(crate) fn mark_thread_only(idx: usize) {
    if idx < MAX_TASKS {
        THREAD_ONLY[idx].store(true, Ordering::Release);
    }
}

pub(crate) fn take_thread_only(idx: usize) -> bool {
    idx < MAX_TASKS && THREAD_ONLY[idx].swap(false, Ordering::AcqRel)
}

/// User word cleared and woken on exit. 0 is none. musl's `pthread_exit` retargets it at the thread-list lock.
static CLEAR_TID: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

/// Linux `set_robust_list` head, walked on exit. 0 is none. A clone starts without one.
static ROBUST_HEAD: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

#[derive(Clone, Copy)]
struct Group {
    leader: u32,
    live: u32,
    /// First code wins. Every member is being stopped.
    exiting: bool,
    code: i32,
    mm_owner: u32,
    mm_depth: u32,
    /// 0: nobody. Other members end only themselves and none may join.
    exec_by: u32,
    /// The hand-over has started. The exec can no longer be abandoned.
    handing: bool,
    /// Other members. 0 is free. Reclaim asks this list under the object table, which orders before `GROUPS`.
    members: [u32; GROUP_THREADS_MAX as usize],
}

const GROUP_FREE: Group = Group {
    leader: 0,
    live: 0,
    exiting: false,
    code: 0,
    mm_owner: 0,
    mm_depth: 0,
    exec_by: 0,
    handing: false,
    members: [0; GROUP_THREADS_MAX as usize],
};

static GROUPS: SpinLock<[Group; GROUPS_MAX]> = SpinLock::new([GROUP_FREE; GROUPS_MAX]);

pub(crate) fn slot_reset(idx: usize) {
    if idx < MAX_TASKS {
        LEAD[idx].store(0, Ordering::Relaxed);
        CLEAR_TID[idx].store(0, Ordering::Relaxed);
        ROBUST_HEAD[idx].store(0, Ordering::Relaxed);
        THREAD_ONLY[idx].store(false, Ordering::Relaxed);
        NAMES.reset(idx as u32);
    }
}

/// While 0, [`lead_of_idx`] does not touch the per-slot table.
static GROUPS_LIVE: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
pub fn any_groups() -> bool {
    GROUPS_LIVE.load(Ordering::Relaxed) != 0
}

/// 0: none. The slot is written before the task can run, and `GROUPS_LIVE` rises before any member entry.
#[inline(always)]
pub fn lead_of_idx(idx: usize) -> u32 {
    if GROUPS_LIVE.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    match LEAD.get(idx) {
        Some(l) => l.load(Ordering::Relaxed),
        None => 0,
    }
}

#[inline(always)]
pub fn proc_of(idx: usize, tid: u32) -> u32 {
    let l = lead_of_idx(idx);
    if l == 0 { tid } else { l }
}

pub fn proc_tid(tid: u32) -> u32 {
    match crate::scheduler::idx_for_tid(tid) {
        Some(idx) => proc_of(idx, tid),
        None => tid,
    }
}

pub fn set_clear_tid(idx: usize, addr: u64) {
    if idx < MAX_TASKS {
        CLEAR_TID[idx].store(addr, Ordering::Release);
    }
}

pub fn set_current_clear_tid(addr: u64) {
    if let Some(idx) = crate::scheduler::current_slot() {
        set_clear_tid(idx, addr);
    }
}

pub fn set_current_robust_list(head: u64) {
    if let Some(idx) = crate::scheduler::current_slot() {
        ROBUST_HEAD[idx].store(head, Ordering::Release);
    }
}

#[cfg(feature = "personality-linux")]
pub(crate) fn take_robust_list(idx: usize) -> u64 {
    if idx < MAX_TASKS { ROBUST_HEAD[idx].swap(0, Ordering::AcqRel) } else { 0 }
}

pub(crate) fn take_clear_tid(idx: usize) -> u64 {
    if idx < MAX_TASKS { CLEAR_TID[idx].swap(0, Ordering::AcqRel) } else { 0 }
}

/// On `true` the caller must [`join`] or [`unadmit`].
pub(crate) fn admit(leader: u32, leader_idx: usize) -> bool {
    let mut g = GROUPS.lock();
    if let Some(e) = g.iter_mut().find(|e| e.leader == leader) {
        if e.live >= GROUP_THREADS_MAX || e.exiting || e.exec_by != 0 {
            return false;
        }
        e.live += 1;
        return true;
    }
    let Some(i) = g.iter().position(|e| e.leader == 0) else { return false };
    g[i] = Group { leader, live: 2, ..GROUP_FREE };
    NAMES.form(i, leader_idx as u32);
    GROUPS_LIVE.fetch_add(1, Ordering::Relaxed);
    LEAD[leader_idx].store(leader, Ordering::Release);
    true
}

pub(crate) fn unadmit(leader: u32, leader_idx: usize) {
    let mut g = GROUPS.lock();
    if let Some((i, e)) = g.iter_mut().enumerate().find(|(_, e)| e.leader == leader) {
        e.live = e.live.saturating_sub(1);
        if e.live <= 1 {
            *e = GROUP_FREE;
            NAMES.dissolve(i);
            LEAD[leader_idx].store(0, Ordering::Release);
            GROUPS_LIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// `false`: not in the member list. The caller must not let it run.
#[must_use]
pub(crate) fn join(idx: usize, leader: u32) -> bool {
    if idx >= MAX_TASKS {
        return false;
    }
    LEAD[idx].store(leader, Ordering::Release);
    let Some(tid) = crate::scheduler::tid_for_idx(idx) else { return false };
    let mut g = GROUPS.lock();
    let Some(gi) = g.iter().position(|e| e.leader == leader) else { return false };
    let Some(mi) = g[gi].members.iter().position(|&m| m == 0) else { return false };
    g[gi].members[mi] = tid;
    let _ = NAMES.join(gi, mi, idx as u32);
    true
}

pub(crate) fn names_swap(a: usize, b: usize) {
    let _g = GROUPS.lock();
    NAMES.swap(a as u32, b as u32);
}

#[cfg(feature = "ktest")]
pub fn ktest_group(leader: u32, member: u32) -> bool {
    let (Some(li), Some(mi)) = (crate::scheduler::idx_for_tid(leader), crate::scheduler::idx_for_tid(member)) else {
        return false;
    };
    if !admit(leader, li) {
        return false;
    }
    if !join(mi, leader) {
        ktest_ungroup(leader, member);
        return false;
    }
    true
}

#[cfg(feature = "ktest")]
pub fn ktest_ungroup(leader: u32, member: u32) {
    if let Some(mi) = crate::scheduler::idx_for_tid(member) {
        LEAD[mi].store(0, Ordering::Release);
    }
    if let Some(li) = crate::scheduler::idx_for_tid(leader) {
        dissolve(leader, li);
    }
}

/// A task sleeps on the group's mm_lock.
#[cfg(feature = "ktest")]
pub fn ktest_mm_has_waiter(leader: u32) -> bool {
    let g = GROUPS.lock();
    g.iter().position(|e| e.leader == leader).is_some_and(|gi| MM[gi].wait_node().has_waiters())
}

pub fn live_members(leader: u32) -> u32 {
    GROUPS.lock().iter().find(|e| e.leader == leader).map_or(1, |e| e.live)
}

pub fn exiting(leader: u32) -> Option<i32> {
    GROUPS.lock().iter().find(|e| e.leader == leader && e.exiting).map(|e| e.code)
}

/// A forced stop then needs no console line.
pub fn current_group_ending() -> bool {
    crate::scheduler::current_slot().is_some_and(|i| {
        let l = lead_of_idx(i);
        l != 0 && GROUPS.lock().iter().any(|e| e.leader == l && (e.exiting || e.exec_by != 0))
    })
}

/// `false` when the group is ending or another thread is already exec'ing. `true` with nothing marked when there is no group.
pub(crate) fn begin_exec(leader: u32, by: u32) -> bool {
    let mut g = GROUPS.lock();
    match g.iter_mut().find(|e| e.leader == leader) {
        Some(e) if e.exiting || e.exec_by != 0 => false,
        Some(e) => {
            e.exec_by = by;
            true
        }
        None => true,
    }
}

/// The other thread, once it is the only other live member and no hand-over has begun.
pub(crate) fn claim_handover(leader: u32) -> Option<u32> {
    let mut g = GROUPS.lock();
    let e = g.iter_mut().find(|e| e.leader == leader)?;
    if e.exec_by == 0 || e.exec_by == leader || e.handing || e.live != 2 {
        return None;
    }
    e.handing = true;
    Some(e.exec_by)
}

/// `false` once the leader has begun the hand-over: the caller waits for it.
pub(crate) fn abandon_exec(leader: u32, by: u32) -> bool {
    let mut g = GROUPS.lock();
    match g.iter_mut().find(|e| e.leader == leader) {
        Some(e) if e.handing => false,
        Some(e) => {
            if e.exec_by == by {
                e.exec_by = 0;
            }
            true
        }
        None => true,
    }
}

/// Drops `mm_lock` if this member held it, so siblings are not left waiting.
pub(crate) fn member_gone(leader: u32, tid: u32) -> u32 {
    let mut g = GROUPS.lock();
    let Some((gi, e)) = g.iter_mut().enumerate().find(|(_, e)| e.leader == leader) else { return 1 };
    e.live = e.live.saturating_sub(1);
    if let Some(mi) = e.members.iter().position(|&m| m == tid) {
        e.members[mi] = 0;
        NAMES.leave(gi, mi);
    }
    if e.mm_owner == tid {
        e.mm_owner = 0;
        e.mm_depth = 0;
    }
    let live = e.live;
    // Alone and not ending: a plain process again. An ending group stays for the leader's exit, which reads the code. The last member has already left the shared root.
    if live <= 1 && !e.exiting {
        *e = GROUP_FREE;
        NAMES.dissolve(gi);
        drop(g);
        if let Some(i) = crate::scheduler::idx_for_tid(leader) {
            LEAD[i].store(0, Ordering::Release);
        }
        GROUPS_LIVE.fetch_sub(1, Ordering::Relaxed);
    }
    live
}

/// First code wins. Never while the leader is exec'ing: that member's exit ends only itself.
pub(crate) fn begin_exit(leader: u32, code: i32) -> bool {
    let mut g = GROUPS.lock();
    match g.iter_mut().find(|e| e.leader == leader) {
        Some(e) if !e.exiting && e.exec_by == 0 => {
            e.exiting = true;
            e.code = code;
            true
        }
        _ => false,
    }
}

pub(crate) fn dissolve(leader: u32, leader_idx: usize) {
    let mut g = GROUPS.lock();
    if let Some((i, e)) = g.iter_mut().enumerate().find(|(_, e)| e.leader == leader) {
        *e = GROUP_FREE;
        NAMES.dissolve(i);
        GROUPS_LIVE.fetch_sub(1, Ordering::Relaxed);
    }
    drop(g);
    if leader_idx < MAX_TASKS {
        LEAD[leader_idx].store(0, Ordering::Release);
    }
}

fn group_tids(leader: u32) -> [u32; GROUP_THREADS_MAX as usize + 1] {
    let mut tids = [0u32; GROUP_THREADS_MAX as usize + 1];
    if let Some(e) = GROUPS.lock().iter().find(|e| e.leader == leader) {
        tids[0] = leader;
        tids[1..].copy_from_slice(&e.members);
    }
    tids
}

/// No lock: a signal may be posted from an interrupt, where `GROUPS` cannot be taken.
pub fn members_of(leader: u32, except: u32, out: &mut [u32]) -> usize {
    let mut n = 0;
    for idx in 0..MAX_TASKS {
        if LEAD[idx].load(Ordering::Acquire) != leader {
            continue;
        }
        let Some(tid) = crate::scheduler::tid_for_idx(idx) else { continue };
        if tid == except || tid == 0 {
            continue;
        }
        if n < out.len() {
            out[n] = tid;
        }
        n += 1;
    }
    n
}

#[cfg(feature = "ktest")]
pub static KTEST_MEMBER_LOOKS: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
fn note_member_looks(_n: usize) {
    #[cfg(feature = "ktest")]
    KTEST_MEMBER_LOOKS.fetch_add(_n as u32, Ordering::Relaxed);
}

/// Canary `group-pin-leader-only-canary`: only the leader is asked. Canary
/// `group-member-scan-canary`: every task slot is looked at.
pub fn any_member(leader: u32, f: impl Fn(u32) -> bool) -> bool {
    if f(leader) {
        return true;
    }
    if !any_groups() || cfg!(feature = "group-pin-leader-only-canary") {
        return false;
    }
    if cfg!(feature = "group-member-scan-canary") {
        note_member_looks(MAX_TASKS);
        return (0..MAX_TASKS).any(|idx| {
            LEAD[idx].load(Ordering::Acquire) == leader
                && crate::scheduler::tid_for_idx(idx).is_some_and(|tid| tid != 0 && tid != leader && f(tid))
        });
    }
    let tids = group_tids(leader);
    note_member_looks(tids.len());
    tids[1..].iter().any(|&tid| tid != 0 && crate::scheduler::idx_for_tid(tid).is_some() && f(tid))
}

/// The group slot's address-space lock: a waiter sleeps and lends its priority to the holder.
static MM: [Mutex<()>; GROUPS_MAX] = [const { Mutex::new(()) }; GROUPS_MAX];

/// Re-entrant for its holder; the outermost guard holds the slot's mutex. A task in no group takes nothing.
pub struct MmGuard {
    leader: u32,
    held: Option<MutexGuard<'static, ()>>,
}

pub fn mm_lock() -> MmGuard {
    let alone = MmGuard { leader: 0, held: None };
    let Some(idx) = crate::scheduler::current_slot() else { return alone };
    let leader = lead_of_idx(idx);
    if leader == 0 {
        return alone;
    }
    let me = crate::scheduler::current_task_tid();
    loop {
        let gi = {
            let mut g = GROUPS.lock();
            // Dissolved meanwhile: this task is alone again.
            let Some(gi) = g.iter().position(|e| e.leader == leader) else { return alone };
            if g[gi].mm_owner == me {
                g[gi].mm_depth += 1;
                return MmGuard { leader, held: None };
            }
            gi
        };
        let Some(held) = take(&MM[gi]) else {
            crate::task_yield();
            continue;
        };
        let mut g = GROUPS.lock();
        let e = &mut g[gi];
        if e.leader != leader {
            continue;
        }
        // A holder that died left the mutex to its waiters; `member_gone` cleared or will clear its mark.
        e.mm_owner = me;
        e.mm_depth = 1;
        return MmGuard { leader, held: Some(held) };
    }
}

/// Canary `mm-lock-yield-canary`: a waiter only yields, the lock it replaced.
fn take(m: &'static Mutex<()>) -> Option<MutexGuard<'static, ()>> {
    if cfg!(feature = "mm-lock-yield-canary") { m.try_lock() } else { m.lock_checked().ok() }
}

impl Drop for MmGuard {
    fn drop(&mut self) {
        if self.leader != 0 {
            let mut g = GROUPS.lock();
            if let Some(e) = g.iter_mut().find(|e| e.leader == self.leader) {
                e.mm_depth = e.mm_depth.saturating_sub(1);
                if e.mm_depth == 0 {
                    e.mm_owner = 0;
                }
            }
        }
        let outermost = self.held.take().is_some();
        // A file's last unpin can sleep, so it runs once no mm lock is held.
        if self.leader == 0 || outermost {
            azos_mm::memobj::memobj_paged_unpins_due();
        }
    }
}
