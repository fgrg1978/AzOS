// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Named by the leader's TID. The leader's slot outlives every other member and is the only one that posts the group's exit notice. A member posts none.
//! `mm_lock` is outermost and waits by yielding, so it is never taken under a spinlock. Faults install entries by CAS and do not take it. A group's entry lock (`GROUPS`) is a leaf: never under the pool lock, a capability table, or the futex table, and never from an interrupt.

extern crate alloc;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_sync::pi_names::NAMES;
use azos_sync::kmutex::{Mutex, MutexGuard};

#[cfg(feature = "personality-linux")]
use crate::exec_turn::ExecTurn;
use crate::group_table::{Entry, GroupTable};
#[cfg(feature = "personality-linux")]
use crate::scheduler::Handed;
use crate::task::MAX_TASKS;

/// A create past it is refused (`Again`), never dropped.
pub const GROUP_THREADS_MAX: u32 = azos_limits::GROUP_THREADS_MAX as u32;
pub const GROUPS_MAX: usize = azos_limits::GROUPS_MAX;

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

struct Group {
    leader: u32,
    live: u32,
    /// First code wins. Every member is being stopped.
    exiting: bool,
    code: i32,
    mm_owner: u32,
    mm_depth: u32,
    /// Under way: other members end only themselves and none may join.
    #[cfg(feature = "personality-linux")]
    exec: ExecTurn<NewImage>,
    /// Other members. 0 is free. Reclaim asks this list under the object table, which orders before `GROUPS`.
    members: [u32; GROUP_THREADS_MAX as usize],
}

/// The new image, and how many threads its exec ends.
#[cfg(feature = "personality-linux")]
pub(crate) type NewImage = (alloc::boxed::Box<dyn Handed>, u32);

/// Without the Linux personality no thread execs: the turn is always idle.
impl Group {
    #[cfg(feature = "personality-linux")]
    fn exec_idle(&self) -> bool {
        self.exec.idle()
    }

    #[cfg(not(feature = "personality-linux"))]
    fn exec_idle(&self) -> bool {
        true
    }

    #[cfg(feature = "personality-linux")]
    fn exec_waiter(&self, gone: u32) -> Option<u32> {
        self.exec.waiter(gone)
    }

    #[cfg(not(feature = "personality-linux"))]
    fn exec_waiter(&self, _gone: u32) -> Option<u32> {
        None
    }

    #[cfg(feature = "personality-linux")]
    fn exec_holds_image(&self) -> bool {
        self.exec.holds_image()
    }

    #[cfg(not(feature = "personality-linux"))]
    fn exec_holds_image(&self) -> bool {
        false
    }
}

impl Entry for Group {
    const FREE: Group = Group {
        leader: 0,
        live: 0,
        exiting: false,
        code: 0,
        mm_owner: 0,
        mm_depth: 0,
        #[cfg(feature = "personality-linux")]
        exec: ExecTurn::NONE,
        members: [0; GROUP_THREADS_MAX as usize],
    };

    fn leader(&self) -> u32 {
        self.leader
    }
}

static GROUPS: GroupTable<Group, MAX_TASKS, GROUPS_MAX, { GROUPS_MAX.div_ceil(64) }> = GroupTable::new();

/// Under the lock of `leader`'s group, found through the slot that holds its TID.
fn with_group<R>(leader: u32, f: impl FnOnce(usize, &mut Group) -> R) -> Option<R> {
    if !any_groups() {
        return None;
    }
    GROUPS.with(crate::scheduler::idx_for_tid(leader)?, leader, f)
}

/// The leader in slot `leader_idx` is a plain process again. Under the entry's lock: a create that finds no group forms the next one, and nothing here may land on it.
fn dissolve_entry(gi: usize, e: &mut Group, leader_idx: usize) {
    NAMES.dissolve(gi);
    GROUPS.free(gi, e);
    LEAD[leader_idx].store(0, Ordering::Release);
    GROUPS_LIVE.fetch_sub(1, Ordering::Relaxed);
}

pub(crate) fn slot_reset(idx: usize) {
    if idx < MAX_TASKS {
        LEAD[idx].store(0, Ordering::Relaxed);
        CLEAR_TID[idx].store(0, Ordering::Relaxed);
        ROBUST_HEAD[idx].store(0, Ordering::Relaxed);
        THREAD_ONLY[idx].store(false, Ordering::Relaxed);
        GROUPS.reset(idx);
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

/// The words the current task's old image named are gone with it.
pub(crate) fn on_exec() {
    if let Some(idx) = crate::scheduler::current_slot() {
        CLEAR_TID[idx].store(0, Ordering::Release);
        ROBUST_HEAD[idx].store(0, Ordering::Release);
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

/// Reserve a place before taking a task slot. The caller must join a child that was created.
pub(crate) fn admit_child<T>(leader: u32, leader_idx: usize, create: impl FnOnce() -> Option<T>) -> Option<T> {
    if exiting(leader).is_some() || !admit(leader, leader_idx) {
        return None;
    }
    let child = create();
    if child.is_none() {
        unadmit(leader, leader_idx);
    }
    child
}

/// On `true` the caller must [`join`] or [`unadmit`].
pub(crate) fn admit(leader: u32, leader_idx: usize) -> bool {
    let joined = GROUPS.with(leader_idx, leader, |_, e| {
        let room = e.live < GROUP_THREADS_MAX && !e.exiting && e.exec_idle();
        e.live += room as u32;
        room
    });
    // No group: the caller is its process's only thread, so nobody else forms one.
    joined.unwrap_or_else(|| {
        GROUPS.form(leader_idx, Group { leader, live: 2, ..Group::FREE }, |gi| {
            NAMES.form(gi, leader_idx as u32);
            GROUPS_LIVE.fetch_add(1, Ordering::Relaxed);
            LEAD[leader_idx].store(leader, Ordering::Release);
        })
    })
}

pub(crate) fn unadmit(leader: u32, leader_idx: usize) {
    let by = GROUPS.with(leader_idx, leader, |gi, e| {
        let by = e.exec_waiter(0);
        e.live = e.live.saturating_sub(1);
        if e.live <= 1 {
            dissolve_entry(gi, e, leader_idx);
        }
        by
    });
    look_again(by.flatten());
}

/// The exec'ing thread sleeps with no deadline: whatever lowers `live` calls this, once it is lowered and the lock is dropped.
fn look_again(by: Option<u32>) {
    if let Some(tid) = by {
        crate::scheduler::wq_wake_by_tid(tid);
    }
}

/// `false`: the caller must stop it before it runs. It is not in the member list, or the process began to end or to exec after
/// it was admitted, and who ends the threads has already looked for them.
#[must_use]
pub(crate) fn join(idx: usize, leader: u32) -> bool {
    if idx >= MAX_TASKS {
        return false;
    }
    LEAD[idx].store(leader, Ordering::Release);
    let Some(tid) = crate::scheduler::tid_for_idx(idx) else { return false };
    with_group(leader, |gi, e| {
        let Some(mi) = e.members.iter().position(|&m| m == 0) else { return false };
        e.members[mi] = tid;
        GROUPS.enter(idx, gi);
        let _ = NAMES.join(gi, mi, idx as u32);
        !e.exiting && e.exec_idle()
    })
    .unwrap_or(false)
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
    with_group(leader, |gi, _| MM[gi].wait_node().has_waiters()).unwrap_or(false)
}

pub fn live_members(leader: u32) -> u32 {
    with_group(leader, |_, e| e.live).unwrap_or(1)
}

pub fn exiting(leader: u32) -> Option<i32> {
    with_group(leader, |_, e| e.exiting.then_some(e.code)).flatten()
}

/// A forced stop then needs no console line.
pub fn current_group_ending() -> bool {
    crate::scheduler::current_slot().is_some_and(|i| {
        GROUPS.with(i, lead_of_idx(i), |_, e| e.exiting || !e.exec_idle()).unwrap_or(false)
    })
}

/// `false` when the group is ending or another thread is already exec'ing. `true` with nothing marked when there is no group.
#[cfg(feature = "personality-linux")]
pub(crate) fn begin_exec(leader: u32, by: u32) -> bool {
    with_group(leader, |_, e| !e.exiting && e.exec.begin(by)).unwrap_or(true)
}

#[cfg(feature = "personality-linux")]
pub(crate) fn offer_image(leader: u32, by: u32, image: NewImage) -> Result<(), NewImage> {
    let mut image = Some(image);
    let _ = with_group(leader, |_, e| image = image.take().and_then(|i| e.exec.offer(by, i).err()));
    image.map_or(Ok(()), Err)
}

/// [`ExecTurn::abandon`].
#[cfg(feature = "personality-linux")]
pub(crate) fn abandon_exec(leader: u32, by: u32) -> Option<Option<NewImage>> {
    with_group(leader, |_, e| e.exec.abandon(by)).unwrap_or(Some(None))
}

/// [`ExecTurn::claim`].
#[cfg(feature = "personality-linux")]
pub(crate) fn claim_image(leader: u32) -> Option<u32> {
    with_group(leader, |_, e| e.exec.claim(e.live)).flatten()
}

#[cfg(feature = "personality-linux")]
pub(crate) fn release_thread(leader: u32) {
    let _ = with_group(leader, |_, e| e.exec.release());
}

#[cfg(feature = "personality-linux")]
pub(crate) fn thread_released(leader: u32, by: u32) -> bool {
    with_group(leader, |_, e| e.exec.released(by)).unwrap_or(false)
}

#[cfg(feature = "personality-linux")]
pub(crate) fn holds_image(leader: u32) -> bool {
    with_group(leader, |_, e| e.exec.holds_image()).unwrap_or(false)
}

/// The leader, alone, is a plain process again: the image it enters.
#[cfg(feature = "personality-linux")]
pub(crate) fn take_image(leader: u32, leader_idx: usize) -> Option<NewImage> {
    GROUPS
        .with(leader_idx, leader, |gi, e| {
            let image = e.exec.take();
            dissolve_entry(gi, e, leader_idx);
            image
        })
        .flatten()
}

/// Drops `mm_lock` if this member held it, so siblings are not left waiting.
pub(crate) fn member_gone(leader: u32, tid: u32) -> u32 {
    let Some(leader_idx) = crate::scheduler::idx_for_tid(leader) else { return 1 };
    let (live, by) = GROUPS
        .with(leader_idx, leader, |gi, e| {
            let by = e.exec_waiter(tid);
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
            // Alone and not ending: a plain process again. An ending group stays for the leader's exit, which reads the code, and one with a new image for the leader to enter it. The last member has already left the shared root.
            if live <= 1 && !e.exiting && !e.exec_holds_image() {
                dissolve_entry(gi, e, leader_idx);
            }
            (live, by)
        })
        .unwrap_or((1, None));
    look_again(by);
    live
}

/// First code wins. Never while the leader is exec'ing: that member's exit ends only itself.
pub(crate) fn begin_exit(leader: u32, code: i32) -> bool {
    with_group(leader, |_, e| {
        let first = !e.exiting && e.exec_idle();
        if first {
            e.exiting = true;
            e.code = code;
        }
        first
    })
    .unwrap_or(false)
}

pub(crate) fn dissolve(leader: u32, leader_idx: usize) {
    let _ = GROUPS.with(leader_idx, leader, |gi, e| dissolve_entry(gi, e, leader_idx));
}

/// The leader and the other members that have not ended. 0: a free entry.
pub(crate) fn group_tids(leader: u32) -> [u32; GROUP_THREADS_MAX as usize + 1] {
    let mut tids = [0u32; GROUP_THREADS_MAX as usize + 1];
    let _ = with_group(leader, |_, e| {
        tids[0] = leader;
        tids[1..].copy_from_slice(&e.members);
    });
    tids
}

/// No lock: a signal may be posted from an interrupt, where a group's lock cannot be taken.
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

/// Re-entrant for its holder; the outermost guard holds the slot's mutex, so it is the last to go: dropped before an inner one it
/// stops the machine, or that one would stand for a lock nobody holds. A task in no group takes nothing.
pub struct MmGuard {
    leader: u32,
    /// The holder's own slot.
    slot: usize,
    held: Option<MutexGuard<'static, ()>>,
}

// SAFETY: this guard holds the group's mutex, or one that outlives it does (`drop` checks). A task in no group shares its space
// with nobody.
unsafe impl azos_mm::pager::MmLock for MmGuard {}

pub fn mm_lock() -> MmGuard {
    let alone = MmGuard { leader: 0, slot: 0, held: None };
    let Some(slot) = crate::scheduler::current_slot() else { return alone };
    let leader = lead_of_idx(slot);
    if leader == 0 {
        return alone;
    }
    let me = crate::scheduler::current_task_tid();
    loop {
        let entry = GROUPS.with(slot, leader, |gi, e| {
            let mine = e.mm_owner == me;
            e.mm_depth += mine as u32;
            (gi, mine)
        });
        // Dissolved meanwhile: this task is alone again.
        let Some((gi, mine)) = entry else { return alone };
        if mine {
            return MmGuard { leader, slot, held: None };
        }
        let Some(held) = take(&MM[gi]) else {
            crate::task_yield();
            continue;
        };
        // A holder that died left the mutex to its waiters; `member_gone` cleared or will clear its mark.
        let marked = GROUPS.with(slot, leader, |now, e| {
            if now == gi {
                e.mm_owner = me;
                e.mm_depth = 1;
            }
            now == gi
        });
        if marked == Some(true) {
            return MmGuard { leader, slot, held: Some(held) };
        }
    }
}

/// Canary `mm-lock-yield-canary`: a waiter only yields, the lock it replaced.
fn take(m: &'static Mutex<()>) -> Option<MutexGuard<'static, ()>> {
    if cfg!(feature = "mm-lock-yield-canary") { m.try_lock() } else { m.lock_checked().ok() }
}

impl Drop for MmGuard {
    fn drop(&mut self) {
        let inner = GROUPS.with(self.slot, self.leader, |_, e| {
            e.mm_depth = e.mm_depth.saturating_sub(1);
            if e.mm_depth == 0 {
                e.mm_owner = 0;
            }
            e.mm_depth
        });
        assert!(self.held.is_none() || inner.unwrap_or(0) == 0, "mm_lock: the outer guard is dropped before an inner one");
        let outermost = self.held.take().is_some();
        // A file's last unpin can sleep, so it runs once no mm lock is held.
        if self.leader == 0 || outermost {
            azos_mm::memobj::memobj_paged_unpins_due();
        }
    }
}
