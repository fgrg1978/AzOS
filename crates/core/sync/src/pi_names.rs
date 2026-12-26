// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A futex word is a claim. Every name is resolved in the caller's process only.
//! A native name is `generation << SLOT_BITS | slot`. Slot 0 is the first thread at generation 1 ([`FIRST`]). Slot `1 + i` is member entry `i`. A generation counts the joins of one slot of one process, so a process knows every name it issued and reads a name against its own history only. [`LEFT`] writes nothing.
//! A foreign name is whatever a personality calls the thread. Writers hold the lock of the thread's group. Readers do not, so every field is an atomic and a member entry packs name and thread in one word. `FUTEX_PI` n sizes every table 0.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use crate::pi_futex::PiName;
use crate::waitgraph::TaskId;

const ENABLED: bool = azos_limits::FUTEX_PI;
const TASKS: usize = if ENABLED { azos_limits::MAX_TASKS } else { 0 };
const GROUPS: usize = if ENABLED { azos_limits::GROUPS_MAX } else { 0 };
/// Member entries of one group (`GROUP_THREADS_MAX`): slots 1..=MEMBERS.
const MEMBERS: usize = azos_limits::GROUP_THREADS_MAX;

/// Bits of a native name that hold the slot.
pub const SLOT_BITS: u32 = u32::BITS - (MEMBERS as u32).leading_zeros();
const SLOT_MASK: u32 = (1 << SLOT_BITS) - 1;
/// Generations stay below the owner field (`FUTEX_TID_MASK`), whose last value is no thread's ([`crate::pi_futex::NOT_RECOVERABLE_WORD`]).
const GEN_MAX: u32 = (crate::pi_futex::FUTEX_TID_MASK >> SLOT_BITS) - 1;
/// The native name of a process's first thread.
pub const FIRST: PiName = match native_name(0, 1) {
    Some(n) => n,
    None => panic!("the first name fits the owner field"),
};
/// A member that left its group: no name, so nothing is written for it.
const LEFT: u32 = u32::MAX;

/// A native name, `None` past the owner field or for slot 0 at a generation
/// other than 1.
pub const fn native_name(slot: u32, generation: u32) -> Option<PiName> {
    if slot > MEMBERS as u32 || generation == 0 || generation > GEN_MAX || (slot == 0 && generation != 1) {
        return None;
    }
    PiName::new(generation << SLOT_BITS | slot)
}

#[inline]
pub fn of_process(t: TaskId, its: u32, mine: u32) -> Option<TaskId> {
    // Canary `pi-tid-any-process-canary`: a TID of any process.
    (cfg!(feature = "pi-tid-any-process-canary") || its == mine).then_some(t)
}

pub struct ThreadNames {
    /// Group index + 1. 0 means the task is its process's only thread.
    group: [AtomicU32; TASKS],
    /// 0 is a first thread. [`LEFT`] is a member that left.
    native: [AtomicU32; TASKS],
    /// 0 means none.
    foreign: [AtomicU32; TASKS],
    /// First thread + 1.
    leader: [AtomicU32; GROUPS],
    /// Name in the high half, member + 1 in the low half. 0 is free.
    row: [[AtomicU64; MEMBERS]; GROUPS],
    /// Last generation issued per member slot, by the process's first thread; outlives the group.
    issued: [[AtomicU32; MEMBERS]; TASKS],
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
            issued: [const { [const { AtomicU32::new(0) }; MEMBERS] }; TASKS],
        }
    }

    #[inline]
    fn row(&self, g: usize, i: usize) -> Option<&AtomicU64> {
        self.row.get(g).and_then(|r| r.get(i))
    }

    fn members(&self, g: usize) -> impl Iterator<Item = TaskId> + '_ {
        self.row.get(g).into_iter().flatten().filter_map(|e| entry_task(e.load(Ordering::Relaxed)))
    }

    pub fn reset(&self, t: TaskId) {
        let t = t as usize;
        store(self.group.get(t), 0);
        store(self.native.get(t), 0);
        store(self.foreign.get(t), 0);
        for g in self.issued.get(t).into_iter().flatten() {
            g.store(0, Ordering::Release);
        }
    }

    fn first_of(&self, t: TaskId) -> TaskId {
        match (load(self.group.get(t as usize)) as usize).checked_sub(1) {
            Some(g) => load(self.leader.get(g)).checked_sub(1).unwrap_or(t),
            None => t,
        }
    }

    pub fn form(&self, g: usize, leader: TaskId) {
        store(self.leader.get(g), leader + 1);
        store(self.group.get(leader as usize), g as u32 + 1);
    }

    /// Under the group's lock, as every writer.
    pub fn join(&self, g: usize, i: usize, t: TaskId) -> Option<PiName> {
        let r = self.row(g, i)?;
        let first = load(self.leader.get(g)).checked_sub(1)?;
        let issued = self.issued.get(first as usize)?.get(i)?;
        let next = match issued.load(Ordering::Relaxed) {
            n if n >= GEN_MAX => 1,
            n => n + 1,
        };
        let name = native_name(i as u32 + 1, next)?;
        issued.store(next, Ordering::Release);
        store(self.native.get(t as usize), name.raw());
        store(self.group.get(t as usize), g as u32 + 1);
        r.store(entry(name.raw(), t), Ordering::Release);
        Some(name)
    }

    pub fn leave(&self, g: usize, i: usize) {
        let Some(r) = self.row(g, i) else { return };
        if let Some(t) = entry_task(r.swap(0, Ordering::AcqRel)) {
            store(self.native.get(t as usize), LEFT);
            store(self.group.get(t as usize), 0);
        }
    }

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

    /// `None` for a member that left, and for every task while `FUTEX_PI` is n.
    #[inline]
    pub fn native_of(&self, t: TaskId) -> Option<PiName> {
        // Canary `pi-name-first-for-all-canary`: every thread writes the
        // first thread's name.
        if cfg!(feature = "pi-name-first-for-all-canary") {
            return self.native.get(t as usize).map(|_| FIRST);
        }
        match self.native.get(t as usize)?.load(Ordering::Relaxed) {
            0 => Some(FIRST),
            LEFT => None,
            n => PiName::new(n),
        }
    }

    #[inline]
    pub fn resolve_native(&self, me: TaskId, name: PiName) -> Option<TaskId> {
        let name = name.raw();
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
            if name != FIRST.raw() {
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

    /// `name` is one the caller's process issued and none of its threads holds now: its owner ended. Reads that process only. Past a wrap of a slot's generations an older name reads as never issued.
    pub fn ended(&self, me: TaskId, name: PiName) -> bool {
        let name = name.raw();
        // The word was read before this: order it against the entries read here.
        fence(Ordering::Acquire);
        let (slot, generation) = (name & SLOT_MASK, name >> SLOT_BITS);
        if native_name(slot, generation).is_none() {
            return false;
        }
        let Some(i) = (slot as usize).checked_sub(1) else { return true };
        let Some(issued) = self.issued.get(self.first_of(me) as usize).and_then(|r| r.get(i)) else { return false };
        let held = (load(self.group.get(me as usize)) as usize).checked_sub(1).and_then(|g| self.row(g, i));
        generation <= issued.load(Ordering::Acquire) && !held.is_some_and(|e| (e.load(Ordering::Acquire) >> 32) as u32 == name)
    }

    /// `None` drops the name.
    pub fn set_foreign(&self, t: TaskId, name: Option<PiName>) {
        store(self.foreign.get(t as usize), name.map_or(0, PiName::raw));
    }

    #[inline]
    pub fn foreign_of(&self, t: TaskId) -> Option<PiName> {
        PiName::new(self.foreign.get(t as usize)?.load(Ordering::Relaxed))
    }

    pub fn resolve_foreign(&self, me: TaskId, name: PiName) -> Option<TaskId> {
        // Canary `pi-foreign-as-native-canary`: the name is read as a native one.
        if cfg!(feature = "pi-foreign-as-native-canary") {
            return self.resolve_native(me, name);
        }
        let named = |t: TaskId| load(self.foreign.get(t as usize)) == name.raw();
        let Some(g) = (load(self.group.get(me as usize)) as usize).checked_sub(1) else {
            return named(me).then_some(me);
        };
        let first = load(self.leader.get(g)).checked_sub(1);
        first.into_iter().chain(self.members(g)).find(|&t| named(t))
    }
}
