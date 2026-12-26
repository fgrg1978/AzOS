// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_sched`: the TID to pool-slot lookup `cap_store` calls. The real scheduler does not host-compile.

use std::sync::Mutex;

/// `cap_store.rs` uses `azos_sched::task::MAX_TASKS`: the `.config` value, or
/// more when the suites' never-reused TIDs (one slot each) need more.
pub mod task {
    const SUITE_TIDS: usize = 256;
    pub const MAX_TASKS: usize = if azos_limits::MAX_TASKS > SUITE_TIDS { azos_limits::MAX_TASKS } else { SUITE_TIDS };
}

/// `channel.rs` (mounted since the typed port calls: `cap_seed`'s Channel arm reads
/// the channel's generation) calls these from its `#[cfg(not(test))]`
/// `caller_ctx`. The suite runs the `#[cfg(test)]` variant, driven by
/// `channel::test_ctx`; these only let the plain lib target type-check. "No
/// current task, kernel context", as in `tests/host/ipc-tests`' shim.
pub fn current_task_tid() -> u32 {
    0
}

/// The calling process: a host task is its own process.
pub fn current_proc_tid() -> u32 {
    current_task_tid()
}

/// See [`current_task_tid`].
pub fn current_user_pt() -> usize {
    0
}

#[derive(Default)]
struct FakePool {
    live: Vec<(u32, usize)>,
    /// A TID, the slot it had, and how many lookups still answer it.
    stale: Option<(u32, usize, u32)>,
}

static POOL: Mutex<Option<FakePool>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut FakePool) -> R) -> R {
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(FakePool::default))
}

/// Forget every binding.
pub fn shim_reset() {
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(FakePool::default());
}

/// Make `tid` resolve to `slot`.
pub fn shim_bind(tid: u32, slot: usize) {
    with(|p| {
        p.live.retain(|(t, _)| *t != tid);
        p.live.push((tid, slot));
    });
}

/// Make `tid` resolve to nothing — a dead task.
pub fn shim_kill(tid: u32) {
    with(|p| p.live.retain(|(t, _)| *t != tid));
}

/// Answer the *next* lookup of `tid` with `slot`, then go back to the truth.
pub fn shim_stale_once(tid: u32, slot: usize) {
    shim_stale_for(tid, slot, 1);
}

/// Answer the next `lookups` of `tid` with `slot`.
pub fn shim_stale_for(tid: u32, slot: usize, lookups: u32) {
    with(|p| p.stale = Some((tid, slot, lookups)));
}

/// Drop an unconsumed [`shim_stale_once`].
pub fn shim_clear_stale() {
    with(|p| p.stale = None);
}

static SERVER_WAKES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// The wake of a server parked in its accept: recorded.
pub fn wake_fast_ipc_server(server_tid: u32) {
    SERVER_WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(server_tid);
}

/// The servers woken since the last call, in order.
pub fn shim_take_server_wakes() -> Vec<u32> {
    std::mem::take(&mut *SERVER_WAKES.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Translate a TID to a task-pool slot index.
pub fn idx_for_tid(tid: u32) -> Option<usize> {
    with(|p| {
        if let Some((t, slot, left)) = p.stale {
            if t == tid {
                p.stale = (left > 1).then_some((t, slot, left - 1));
                return Some(slot);
            }
        }
        p.live.iter().find(|(t, _)| *t == tid).map(|(_, s)| *s)
    })
}

#[path = "../../../../../../crates/core/sched/src/tid_scan.rs"]
pub mod tid_scan;
#[path = "../../../../../../crates/core/sched/src/seed_row.rs"]
pub mod seed_row;

// The classes a row may name (`row_start.rs`).
#[path = "../../../../../../crates/core/sched/src/class.rs"]
pub mod class;

/// As in `crates/core/sched/src/task.rs`.
pub const IDLE_PRIORITY: u32 = 31;
/// See [`IDLE_PRIORITY`].
pub const RT_PRIORITY_THRESHOLD: u32 = 12;

pub mod rt {
    /// As `azos_sched::rt::Reservation`. Nothing here admits one: a test answers for it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Reservation {
        pub runtime_us: u64,
        pub period_us: u64,
        pub deadline_us: u64,
        pub cpu_mask: u64,
        pub band: bool,
        pub level: u32,
    }
}

struct Slots;

impl tid_scan::Slots for Slots {
    fn live(&self, idx: usize) -> bool {
        self.tid(idx) != 0
    }
    fn tid(&self, idx: usize) -> u32 {
        with(|p| p.live.iter().rev().find(|(_, s)| *s == idx).map_or(0, |(t, _)| *t))
    }
}

/// As `azos_sched::in_slot_of`, on the real confirmation: a lookup that [`shim_stale_once`] made old names the next task's slot.
pub fn in_slot_of<T>(tid: u32, write: impl FnOnce(usize) -> T) -> Option<T> {
    tid_scan::write_held(&Slots, current_task_slot(), tid, idx_for_tid, || (), write)
}

/// As `azos_sched::read_slot_of`, on the real confirmation.
pub fn read_slot_of<T>(tid: u32, read: impl FnOnce(usize) -> T) -> Option<T> {
    tid_scan::read_of(&Slots, current_task_slot(), tid, idx_for_tid, read)
}

pub mod scheduler {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static EXITING: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// The task in `slot` has begun to exit; `None`: none has.
    pub fn shim_set_exiting(slot: Option<usize>) {
        EXITING.store(slot.unwrap_or(usize::MAX), Ordering::SeqCst);
    }

    pub fn slot_is_exiting(idx: usize) -> bool {
        EXITING.load(Ordering::SeqCst) == idx
    }
}

/// `azos_sched::group` as host tests see it: a world
/// with no thread groups, every task its own process.
pub mod group {
    pub fn lead_of_idx(_idx: usize) -> u32 { 0 }
    pub fn any_groups() -> bool { false }
    pub fn any_member(leader: u32, f: impl Fn(u32) -> bool) -> bool { f(leader) }
    pub fn proc_of(_idx: usize, tid: u32) -> u32 { tid }
    pub fn proc_tid(tid: u32) -> u32 { tid }
    pub fn live_members(_leader: u32) -> u32 { 1 }
    pub fn current_group_ending() -> bool { false }
    pub fn set_current_clear_tid(_addr: u64) {}
    pub struct MmGuard;
    pub fn mm_lock() -> MmGuard { MmGuard }
}

/// `(thread, leader)` of the Domains a test made of several tasks.
static JOINED: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

/// Make `tid` a thread of `leader`'s Domain; `leader == 0` takes it out.
pub fn shim_join_domain(tid: u32, leader: u32) {
    let mut joined = JOINED.lock().unwrap_or_else(|e| e.into_inner());
    joined.retain(|&(t, _)| t != tid);
    if leader != 0 {
        joined.push((tid, leader));
    }
}

fn leader_of(tid: u32) -> u32 {
    let joined = JOINED.lock().unwrap_or_else(|e| e.into_inner());
    joined.iter().find(|&&(t, _)| t == tid).map_or(tid, |&(_, l)| l)
}

/// D2 (domains): every task is its own domain unless [`shim_join_domain`] said so, and its capability table
/// is the one at its pool slot, so the table index a test sees is the slot.
/// The key's generation is the TID bound there, so a TID bound at a slot a
/// dead one held is a new domain, as the kernel's `domain::create` makes it.
pub fn task_domain(idx: usize) -> u32 {
    let tid = with(|p| p.live.iter().rev().find(|(_, s)| *s == idx).map(|(t, _)| *t)).unwrap_or(0);
    let lead = leader_of(tid);
    let slot = if lead == tid { idx } else { with(|p| p.live.iter().find(|(t, _)| *t == lead).map(|(_, s)| *s)).unwrap_or(lead as usize) };
    ((lead & 0xFFFF).max(1) << 16) | slot as u32
}

/// Mirrors `azos_sched::domain_of_tid`. No slot is reused under a read here.
pub fn domain_of_tid(tid: u32) -> u32 {
    idx_for_tid(tid).map_or(domain::NONE, task_domain)
}

/// D2: does the Domain of `tid` have another member?
pub fn domain_shared(tid: u32) -> bool {
    let lead = leader_of(tid);
    JOINED.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|&(_, l)| l == lead)
}

/// The slice of `azos_sched::domain` the capability store and the row seeding read.
pub mod domain {
    pub const NONE: u32 = 0;

    /// Of `azos_sched::domain::Info`: whose session it is.
    pub struct Info {
        pub owner_root: u64,
        pub console_login: bool,
    }

    /// Of `azos_sched::domain::LoginOrigin`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum LoginOrigin { Console, Ssh, Unproven }

    static OWNERS: std::sync::Mutex<Vec<(u32, u64, LoginOrigin)>> = std::sync::Mutex::new(Vec::new());

    pub fn info(key: u32) -> Option<Info> {
        let owners = OWNERS.lock().unwrap_or_else(|e| e.into_inner());
        let (_, owner_root, origin) = owners.iter().rev().find(|o| o.0 == key).copied().unwrap_or((key, 0, LoginOrigin::Unproven));
        (live(key) != 0).then_some(Info { owner_root, console_login: origin == LoginOrigin::Console })
    }

    pub fn begin_login(key: u32, owner_root: u64, origin: LoginOrigin) -> bool {
        OWNERS.lock().unwrap_or_else(|e| e.into_inner()).push((key, owner_root, origin));
        live(key) != 0
    }
    pub const fn index(key: u32) -> usize {
        (key & 0xFFFF) as usize
    }
    /// Members of the domain `key`: 0 once another took its index.
    pub fn live(key: u32) -> u32 {
        u32::from(key != NONE && super::task_domain(index(key)) == key)
    }

    /// How far an order to take back what was lent got, as `azos_sched::domain` says it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Withdrawal { Open, Ended, LoansLeft }

    static ORDERS: std::sync::Mutex<Vec<(u32, Withdrawal)>> = std::sync::Mutex::new(Vec::new());

    fn orders<R>(f: impl FnOnce(&mut Vec<(u32, Withdrawal)>) -> R) -> R {
        f(&mut ORDERS.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Each Domain has its own order here: none has children.
    pub fn order_withdrawal(top: u32, _subtree: bool, _meet: &mut dyn FnMut(u32, u32)) {
        orders(|o| if live(top) != 0 && !o.iter().any(|e| e.0 == top) { o.push((top, Withdrawal::Open)) });
    }

    pub fn close_out(key: u32) -> bool {
        orders(|o| o.iter_mut().find(|e| e.0 == key).map(|e| e.1 = Withdrawal::Ended).is_some())
    }

    /// No table closes for good here: a test grants to a task it reset.
    pub fn keeps_table(key: u32) -> bool {
        key != NONE
    }

    pub fn order_on(key: u32) -> Option<u32> {
        orders(|o| o.iter().find(|e| e.0 == key).map(|e| e.0))
    }

    pub fn left_loans(key: u32) {
        orders(|o| o.iter_mut().filter(|e| e.0 == key).for_each(|e| e.1 = Withdrawal::LoansLeft));
    }

    pub fn withdrawal(top: u32) -> Option<(Withdrawal, u32)> {
        orders(|o| o.iter().find(|e| e.0 == top).map(|e| (e.1, e.0)))
    }
}

/// N4 shim: the running task's pool slot and TID (`azos_sched::current_task_slot`).
pub fn current_task_slot() -> Option<(usize, u32)> {
    let tid = current_task_tid();
    idx_for_tid(tid).map(|i| (i, tid))
}
