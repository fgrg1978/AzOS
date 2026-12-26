// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real scheduler is riscv64-only. This binds a TID to a pool slot so a dead slot can sit under a live heir.

use std::sync::Mutex;

/// The generated `MAX_TASKS`, so the shim cannot drift from `.config`.
pub mod task {
    pub use azos_limits::MAX_TASKS;
}

#[path = "../../../../../../crates/core/sched/src/tid_scan.rs"]
pub mod tid_scan;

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
    domain::forget(((tid & 0xFFFF).max(1) << 16) | slot as u32);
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

/// What another CPU does as soon as the next lookup of a TID has its slot.
static AFTER_LOOKUP: Mutex<Option<(u32, Box<dyn FnOnce() + Send>)>> = Mutex::new(None);

/// `f` runs once, between the next lookup of `tid` and whatever its caller reads of the slot.
pub fn shim_after_lookup(tid: u32, f: impl FnOnce() + Send + 'static) {
    *AFTER_LOOKUP.lock().unwrap_or_else(|e| e.into_inner()) = Some((tid, Box::new(f)));
}

pub fn idx_for_tid(tid: u32) -> Option<usize> {
    let idx = with(|p| p.live.iter().find(|(t, _)| *t == tid).map(|(_, s)| *s))?;
    let next = AFTER_LOOKUP.lock().unwrap_or_else(|e| e.into_inner()).take_if(|(t, _)| *t == tid);
    if let Some((_, f)) = next {
        f();
    }
    Some(idx)
}

struct Slots;

impl tid_scan::Slots for Slots {
    fn live(&self, idx: usize) -> bool {
        tid_at_slot(idx) != 0
    }
    fn tid(&self, idx: usize) -> u32 {
        tid_at_slot(idx)
    }
}

/// As `azos_sched::domain_of_tid`, on the real read and confirmation.
pub fn domain_of_tid(tid: u32) -> u32 {
    read_slot_of(tid, task_domain).unwrap_or(domain::NONE)
}

/// As `azos_sched::read_slot_of`, on the real confirmation.
pub fn read_slot_of<T>(tid: u32, read: impl FnOnce(usize) -> T) -> Option<T> {
    tid_scan::read_of(&Slots, current_task_slot(), tid, idx_for_tid, read)
}

/// As `azos_sched::in_slot_of`, on the real confirmation. A test's slot changes hands only in [`shim_after_lookup`].
pub fn in_slot_of<T>(tid: u32, write: impl FnOnce(usize) -> T) -> Option<T> {
    tid_scan::write_held(&Slots, current_task_slot(), tid, idx_for_tid, || (), write)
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

    /// How far an order to take back what was lent got, as `azos_sched::domain` says it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Withdrawal { Open, Ended, LoansLeft }

    struct Order {
        on: u32,
        /// The Domain it was given on.
        top: u32,
        how: Withdrawal,
    }

    static ORDERS: std::sync::Mutex<Vec<Order>> = std::sync::Mutex::new(Vec::new());
    /// Child and parent. One without a row has none.
    static CHILDREN: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

    fn orders<R>(f: impl FnOnce(&mut Vec<Order>) -> R) -> R {
        f(&mut ORDERS.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `child` was started by `parent`.
    pub fn shim_child(child: u32, parent: u32) {
        CHILDREN.lock().unwrap_or_else(|e| e.into_inner()).push((child, parent));
    }

    /// With `subtree` the children of `top` too, and no further. Two orders never meet here.
    pub fn order_withdrawal(top: u32, subtree: bool, _meet: &mut dyn FnMut(u32, u32)) {
        let children = CHILDREN.lock().unwrap_or_else(|e| e.into_inner());
        let below = children.iter().filter(|&&(_, parent)| subtree && parent == top).map(|&(child, _)| child);
        orders(|o| {
            for on in core::iter::once(top).chain(below) {
                if live(on) != 0 && !o.iter().any(|e| e.on == on) {
                    o.push(Order { on, top, how: Withdrawal::Open });
                }
            }
        });
    }

    /// The Domains that closed their table, while a test asks for it ([`shim_closes`]): the others go on granting to a task they reset.
    static CLOSED: std::sync::Mutex<Option<Vec<u32>>> = std::sync::Mutex::new(None);

    fn closed() -> std::sync::MutexGuard<'static, Option<Vec<u32>>> {
        CLOSED.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// From now on, and until the value drops, a Domain that closed its table keeps none, as in the kernel.
    pub fn shim_closes() -> Closes {
        *closed() = Some(Vec::new());
        Closes
    }

    /// [`shim_closes`] holds.
    pub struct Closes;

    impl Drop for Closes {
        fn drop(&mut self) {
            *closed() = None;
        }
    }

    pub fn keeps_table(key: u32) -> bool {
        !closed().as_ref().is_some_and(|c| c.contains(&key))
    }

    /// A new Domain has the key: what was ordered on the one before is not on it.
    pub fn forget(key: u32) {
        if let Some(c) = closed().as_mut() {
            c.retain(|&k| k != key);
        }
        CHILDREN.lock().unwrap_or_else(|e| e.into_inner()).retain(|&(child, parent)| child != key && parent != key);
        orders(|o| o.retain(|e| e.on != key));
    }

    pub fn close_out(key: u32) -> bool {
        if let Some(c) = closed().as_mut() {
            c.push(key);
        }
        orders(|o| o.iter_mut().find(|e| e.on == key).map(|e| e.how = Withdrawal::Ended).is_some())
    }

    pub fn order_on(key: u32) -> Option<u32> {
        orders(|o| o.iter().find(|e| e.on == key).map(|e| e.top))
    }

    pub fn left_loans(key: u32) {
        orders(|o| o.iter_mut().filter(|e| e.on == key).for_each(|e| e.how = Withdrawal::LoansLeft));
    }

    /// The order on `top` as the last of those it reached has it.
    pub fn withdrawal(top: u32) -> Option<(Withdrawal, u32)> {
        orders(|o| {
            let order = o.iter().find(|e| e.on == top)?.top;
            let any = |how| o.iter().any(|e| e.top == order && e.how == how);
            let how = [Withdrawal::Open, Withdrawal::LoansLeft].into_iter().find(|&h| any(h)).unwrap_or(Withdrawal::Ended);
            Some((how, order))
        })
    }
}

static RUNNING: Mutex<Option<(usize, u32)>> = Mutex::new(None);

/// The task that runs from now on; none does before.
pub fn shim_run(task: Option<(usize, u32)>) {
    *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = task;
}

pub fn current_task_slot() -> Option<(usize, u32)> {
    *RUNNING.lock().unwrap_or_else(|e| e.into_inner())
}
