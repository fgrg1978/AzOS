// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The names a PI futex word gives its owner, and the per-process thread
//! table they are looked up in.
//!
//! A word is user memory, so what it holds is a claim, not a fact. Every name
//! is looked up in the CALLER's process only: whatever a word holds, it names
//! a thread of that process or nobody, never a task of another one.
//!
//! * A **native** name is a slot of the process's thread table and the
//!   generation it had when its thread took it: `generation << SLOT_BITS |
//!   slot`. Slot 0 is the process's first thread (generation 1, [`FIRST`]),
//!   slot `1 + i` member entry `i` of its thread group. The generation is
//!   one count for every join, so a name is not given again until it wraps
//!   (2^25 joins): a slot whose thread left, or that another thread took
//!   since, names nobody. Ring 3 never
//!   builds one: the kernel writes it when it takes a free word for a thread,
//!   and the thread keeps what it read.
//! * A **foreign** name is what a personality runtime calls its threads (the
//!   Linux thread ids the hosted runtime makes): each thread sets its own.
//!   A process's threads are looked through for it, so two threads naming
//!   themselves alike confuse only their own process.
//!
//! Written by the thread-group code under its table lock; read with no lock
//! (under the futex table lock), so every field is an atomic. A member entry
//! holds its thread and that thread's name in one word, so a lookup is one
//! load and a compare; a lookup racing a leave sees the thread as it was, as
//! the task lookup a TID word takes does. Kconfig `FUTEX_PI` n sizes every
//! table 0.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::waitgraph::TaskId;

const ENABLED: bool = azos_limits::FUTEX_PI;
const TASKS: usize = if ENABLED { azos_limits::MAX_TASKS } else { 0 };
const GROUPS: usize = if ENABLED { azos_abi::syscall_nr::GROUPS_MAX as usize } else { 0 };
/// Member entries of one group (`GROUP_THREADS_MAX`): slots 1..=MEMBERS.
const MEMBERS: usize = azos_abi::syscall_nr::GROUP_THREADS_MAX as usize;

/// Bits of a native name that hold the slot.
pub const SLOT_BITS: u32 = u32::BITS - (MEMBERS as u32).leading_zeros();
const SLOT_MASK: u32 = (1 << SLOT_BITS) - 1;
/// Generations stay below the owner field (`FUTEX_TID_MASK`).
const GEN_MAX: u32 = crate::pi_futex::FUTEX_TID_MASK >> SLOT_BITS;
/// The native name of a process's first thread.
pub const FIRST: u32 = 1 << SLOT_BITS;
/// A member that left its group: no name, so nothing is written for it.
const LEFT: u32 = u32::MAX;

/// A native name, `None` past the owner field or for slot 0 at a generation
/// other than 1.
pub const fn native_name(slot: u32, generation: u32) -> Option<u32> {
    if slot > MEMBERS as u32 || generation == 0 || generation > GEN_MAX || (slot == 0 && generation != 1) {
        return None;
    }
    Some(generation << SLOT_BITS | slot)
}

/// The task `t` a Linux TID gave, of process `its`, if that is the caller's
/// process `mine`: a TID word names a thread of the caller's process or
/// nobody, as a native one does.
#[inline]
pub fn of_process(t: TaskId, its: u32, mine: u32) -> Option<TaskId> {
    // Canary `pi-tid-any-process-canary`: a TID of any process.
    (cfg!(feature = "pi-tid-any-process-canary") || its == mine).then_some(t)
}

/// The per-process thread table. One instance, [`NAMES`]; host suites make
/// their own.
pub struct ThreadNames {
    /// Per task: its group's index + 1, 0 for a task in no group (its
    /// process's only thread).
    group: [AtomicU32; TASKS],
    /// Per task: its native name while a member, 0 for a first thread,
    /// [`LEFT`] for a member that left.
    native: [AtomicU32; TASKS],
    /// Per task: its foreign name, 0 for none.
    foreign: [AtomicU32; TASKS],
    /// Per group: its first thread + 1.
    leader: [AtomicU32; GROUPS],
    /// Per group and member entry: the member's name in the high half and the
    /// member + 1 in the low one; 0 free.
    row: [[AtomicU64; MEMBERS]; GROUPS],
    /// The generation the last join gave.
    generation: AtomicU32,
}

pub static NAMES: ThreadNames = ThreadNames::new();

#[inline]
fn load(a: Option<&AtomicU32>) -> u32 {
    a.map_or(0, |a| a.load(Ordering::Relaxed))
}

#[inline]
fn store(a: Option<&AtomicU32>, v: u32) {
    if let Some(a) = a {
        a.store(v, Ordering::Release);
    }
}

/// The thread a member entry holds.
#[inline]
fn entry_task(e: u64) -> Option<TaskId> {
    (e as u32).checked_sub(1)
}

#[inline]
fn entry(name: u32, t: TaskId) -> u64 {
    (name as u64) << 32 | (t as u64 + 1)
}

impl ThreadNames {
    pub const fn new() -> Self {
        ThreadNames {
            group: [const { AtomicU32::new(0) }; TASKS],
            native: [const { AtomicU32::new(0) }; TASKS],
            foreign: [const { AtomicU32::new(0) }; TASKS],
            leader: [const { AtomicU32::new(0) }; GROUPS],
            row: [const { [const { AtomicU64::new(0) }; MEMBERS] }; GROUPS],
            generation: AtomicU32::new(0),
        }
    }

    #[inline]
    fn row(&self, g: usize, i: usize) -> Option<&AtomicU64> {
        self.row.get(g).and_then(|r| r.get(i))
    }

    /// The members of group `g`, in entry order.
    fn members(&self, g: usize) -> impl Iterator<Item = TaskId> + '_ {
        self.row.get(g).into_iter().flatten().filter_map(|e| entry_task(e.load(Ordering::Relaxed)))
    }

    /// Task slot `t` is (re)used: it has no name yet.
    pub fn reset(&self, t: TaskId) {
        let t = t as usize;
        store(self.group.get(t), 0);
        store(self.native.get(t), 0);
        store(self.foreign.get(t), 0);
    }

    /// Group `g` formed with `leader` as its first thread.
    pub fn form(&self, g: usize, leader: TaskId) {
        store(self.leader.get(g), leader + 1);
        store(self.group.get(leader as usize), g as u32 + 1);
    }

    /// Task `t` took member entry `i` of group `g`: a new generation, its
    /// name. Under the group table's lock, as every writer.
    pub fn join(&self, g: usize, i: usize, t: TaskId) -> Option<u32> {
        let r = self.row(g, i)?;
        let next = match self.generation.load(Ordering::Relaxed) {
            n if n >= GEN_MAX => 1,
            n => n + 1,
        };
        self.generation.store(next, Ordering::Relaxed);
        let name = native_name(i as u32 + 1, next)?;
        store(self.native.get(t as usize), name);
        store(self.group.get(t as usize), g as u32 + 1);
        r.store(entry(name, t), Ordering::Release);
        Some(name)
    }

    /// The member in entry `i` of group `g` left it.
    pub fn leave(&self, g: usize, i: usize) {
        let Some(r) = self.row(g, i) else { return };
        if let Some(t) = entry_task(r.swap(0, Ordering::AcqRel)) {
            store(self.native.get(t as usize), LEFT);
            store(self.group.get(t as usize), 0);
        }
    }

    /// Group `g` is gone: its first thread is its process's only thread again.
    pub fn dissolve(&self, g: usize) {
        let Some(l) = self.leader.get(g) else { return };
        if let Some(t) = l.swap(0, Ordering::AcqRel).checked_sub(1) {
            store(self.group.get(t as usize), 0);
            store(self.native.get(t as usize), 0);
        }
        for i in 0..MEMBERS {
            self.leave(g, i);
        }
    }

    /// Tasks `a` and `b` swap identities (a thread that is not the first one
    /// execs: it becomes the first thread, the first thread ends as a member).
    pub fn swap(&self, a: TaskId, b: TaskId) {
        let (ai, bi) = (a as usize, b as usize);
        for v in [&self.group, &self.native, &self.foreign] {
            if let (Some(x), Some(y)) = (v.get(ai), v.get(bi)) {
                let t = x.swap(y.load(Ordering::Acquire), Ordering::AcqRel);
                y.store(t, Ordering::Release);
            }
        }
        let other = |t: u32| if t == a { Some(b) } else if t == b { Some(a) } else { None };
        let (ga, gb) = (load(self.group.get(ai)), load(self.group.get(bi)));
        // Once per group: a second pass over the same one swaps back.
        for g in [ga, if gb == ga { 0 } else { gb }] {
            let Some(g) = (g as usize).checked_sub(1) else { continue };
            if let Some(l) = self.leader.get(g) {
                if let Some(t) = l.load(Ordering::Acquire).checked_sub(1).and_then(other) {
                    l.store(t + 1, Ordering::Release);
                }
            }
            for e in self.row.get(g).into_iter().flatten() {
                let v = e.load(Ordering::Acquire);
                if let Some(t) = entry_task(v).and_then(other) {
                    e.store(entry((v >> 32) as u32, t), Ordering::Release);
                }
            }
        }
    }

    /// The native name task `t` writes as an owner; `None` for a member that
    /// left its group (and for every task while `FUTEX_PI` is n).
    #[inline]
    pub fn native_of(&self, t: TaskId) -> Option<u32> {
        // Canary `pi-name-first-for-all-canary`: every thread writes the
        // first thread's name.
        if cfg!(feature = "pi-name-first-for-all-canary") {
            return self.native.get(t as usize).map(|_| FIRST);
        }
        match self.native.get(t as usize)?.load(Ordering::Relaxed) {
            0 => Some(FIRST),
            LEFT => None,
            n => Some(n),
        }
    }

    /// The thread of `me`'s process the native `name` names, if one has it.
    /// One load of the caller's group and one of the entry.
    #[inline]
    pub fn resolve_native(&self, me: TaskId, name: u32) -> Option<TaskId> {
        // Canary `pi-name-any-process-canary`: the name is looked up in
        // every process, the reach the kernel task id gave a word.
        if cfg!(feature = "pi-name-any-process-canary") {
            let any = (0..GROUPS).flat_map(|g| self.row.get(g).into_iter().flatten());
            if let Some(t) = any.map(|e| e.load(Ordering::Relaxed)).find(|&e| (e >> 32) as u32 == name).and_then(entry_task) {
                return Some(t);
            }
        }
        let slot = name & SLOT_MASK;
        let g = (self.group.get(me as usize)?.load(Ordering::Relaxed) as usize).checked_sub(1);
        if slot == 0 {
            if name != FIRST {
                return None;
            }
            return match g {
                None => Some(me),
                Some(g) => load(self.leader.get(g)).checked_sub(1),
            };
        }
        let e = self.row(g?, slot as usize - 1)?.load(Ordering::Relaxed);
        // Canary `pi-name-no-generation-canary`: only the slot is compared.
        let mask = if cfg!(feature = "pi-name-no-generation-canary") { SLOT_MASK } else { u32::MAX };
        if e == 0 || (e >> 32) as u32 & mask != name & mask {
            return None;
        }
        entry_task(e)
    }

    /// Task `t` calls itself `name` in a personality's words (0: no name).
    pub fn set_foreign(&self, t: TaskId, name: u32) {
        store(self.foreign.get(t as usize), name);
    }

    /// The foreign name task `t` writes as an owner, if it set one.
    #[inline]
    pub fn foreign_of(&self, t: TaskId) -> Option<u32> {
        Some(self.foreign.get(t as usize)?.load(Ordering::Relaxed)).filter(|&n| n != 0)
    }

    /// The thread of `me`'s process that calls itself `name`: its first
    /// thread, then its members in entry order. At most `GROUP_THREADS_MAX`
    /// loads.
    pub fn resolve_foreign(&self, me: TaskId, name: u32) -> Option<TaskId> {
        // Canary `pi-foreign-as-native-canary`: the name is read as a native one.
        if cfg!(feature = "pi-foreign-as-native-canary") {
            return self.resolve_native(me, name);
        }
        if name == 0 {
            return None;
        }
        let named = |t: TaskId| load(self.foreign.get(t as usize)) == name;
        let Some(g) = (load(self.group.get(me as usize)) as usize).checked_sub(1) else {
            return named(me).then_some(me);
        };
        let first = load(self.leader.get(g)).checked_sub(1);
        first.into_iter().chain(self.members(g)).find(|&t| named(t))
    }
}
