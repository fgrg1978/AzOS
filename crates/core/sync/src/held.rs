// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sleeping locks each task holds, for the panic policy. Claims across a device wait use a second table of the same type.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[cfg(feature = "pi-held-trace")]
use core::sync::atomic::AtomicUsize;

/// What [`caller_tid`] answers before a task runs.
const NO_OWNER: u32 = u32::MAX;


const PI_HELD_SLOTS: usize = 64;

const PI_HELD_OVERFLOW_SLOTS: usize = 16;

/// A panic while holding a lock nobody else releases cannot be parked.
/// Each entry packs `tid << 32 | count`. Count 0 is free. One CAS, so a claim, a raise and a drop to zero cannot interleave. `count[tid % 64]` would share a word between tasks 64 TIDs apart, and a task that held nothing would read as holding its neighbour's lock.
/// Two entries can exist for one TID. [`HeldTable::held_by`] sums them. A full table spills, still keyed by TID. A full spill counts in `overflow`, added for every TID: an over-count, never an under-count. `forget` cannot attribute that residue.
pub(crate) struct HeldTable {
    slots:    [AtomicU64; PI_HELD_SLOTS],
    spill:    [AtomicU64; PI_HELD_OVERFLOW_SLOTS],
    overflow: AtomicU32,
}

#[inline(always)]
const fn held_tid(e: u64) -> u32 {
    (e >> 32) as u32
}

#[inline(always)]
const fn held_count(e: u64) -> u32 {
    e as u32
}

/// Entry index and new count. `None` when every entry belongs to another TID.
#[inline(always)]
fn slots_raise(slots: &[AtomicU64], tid: u32) -> Option<(usize, u32)> {
    let n = slots.len();
    let home = tid as usize % n;
    let mut k = 0;
    while k < n {
        let i = (home + k) % n;
        let slot = &slots[i];
        let mut e = slot.load(Ordering::Acquire);
        loop {
            let next = if held_count(e) == 0 {
                (tid as u64) << 32 | 1
            } else if held_tid(e) == tid {
                e + 1
            } else {
                break;
            };
            match slot.compare_exchange_weak(e, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some((i, held_count(next))),
                Err(now) => e = now,
            }
        }
        k += 1;
    }
    None
}

/// `false` when `tid` has no entry.
#[inline(always)]
fn slots_lower(slots: &[AtomicU64], tid: u32) -> bool {
    let n = slots.len();
    let home = tid as usize % n;
    let mut k = 0;
    while k < n {
        let slot = &slots[(home + k) % n];
        let mut e = slot.load(Ordering::Acquire);
        while held_count(e) != 0 && held_tid(e) == tid {
            match slot.compare_exchange_weak(e, e - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => e = now,
            }
        }
        k += 1;
    }
    false
}

impl HeldTable {
    pub(crate) const fn new() -> Self {
        Self {
            slots:    [const { AtomicU64::new(0) }; PI_HELD_SLOTS],
            spill:    [const { AtomicU64::new(0) }; PI_HELD_OVERFLOW_SLOTS],
            overflow: AtomicU32::new(0),
        }
    }

    /// `None` when the first level spilled (nothing there to trace).
    #[inline(always)]
    pub(crate) fn raise(&self, tid: u32) -> Option<(usize, u32)> {
        if let Some(r) = slots_raise(&self.slots, tid) {
            return Some(r);
        }
        if slots_raise(&self.spill, tid).is_none() {
            self.overflow.fetch_add(1, Ordering::AcqRel);
        }
        None
    }

    #[inline(always)]
    pub(crate) fn lower(&self, tid: u32) {
        if slots_lower(&self.slots, tid) || slots_lower(&self.spill, tid) {
            return;
        }
        // Not in either level: the raise overflowed.
        let _ = self.overflow.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |n| n.checked_sub(1));
    }

    /// Drop every entry `tid` still holds. `overflow` stays: it is nobody's, and an over-count is the safe direction.
    pub(crate) fn forget(&self, tid: u32) {
        for slot in self.slots.iter().chain(self.spill.iter()) {
            let mut e = slot.load(Ordering::Acquire);
            while held_count(e) != 0 && held_tid(e) == tid {
                match slot.compare_exchange_weak(e, 0, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(now) => e = now,
                }
            }
        }
    }

    /// Exact unless both levels are full. Then `overflow` over-counts, never under-counts.
    pub(crate) fn held_by(&self, tid: u32) -> u32 {
        let mut n = self.overflow.load(Ordering::Acquire);
        for slot in self.slots.iter().chain(self.spill.iter()) {
            let e = slot.load(Ordering::Acquire);
            if held_count(e) != 0 && held_tid(e) == tid {
                n = n.saturating_add(held_count(e));
            }
        }
        n
    }

    #[cfg(feature = "pi-held-trace")]
    fn entries_of(&self, tid: u32, mut f: impl FnMut(usize, u32)) {
        for (i, slot) in self.slots.iter().enumerate() {
            let e = slot.load(Ordering::Acquire);
            if held_count(e) != 0 && held_tid(e) == tid { f(i, held_count(e)); }
        }
    }
}

static PI_HELD: HeldTable = HeldTable::new();

/// Address of each held `Mutex`, by nesting depth, beside its [`PI_HELD`] entry. First `PI_TRACE_DEPTH` levels only.
#[cfg(feature = "pi-held-trace")]
const PI_TRACE_DEPTH: usize = azos_limits::PI_TRACE_DEPTH;
#[cfg(feature = "pi-held-trace")]
static PI_HELD_ADDR: [[AtomicUsize; PI_TRACE_DEPTH]; PI_HELD_SLOTS] =
    [const { [const { AtomicUsize::new(0) }; PI_TRACE_DEPTH] }; PI_HELD_SLOTS];

/// Outermost first. Writes at most `out.len()`. Returns how many.
#[cfg(feature = "pi-held-trace")]
pub fn held_addrs(tid: u32, out: &mut [usize]) -> usize {
    let mut n = 0;
    PI_HELD.entries_of(tid, |i, count| {
        for d in 0..(count as usize).min(PI_TRACE_DEPTH) {
            if n < out.len() {
                out[n] = PI_HELD_ADDR[i][d].load(Ordering::Relaxed);
                n += 1;
            }
        }
    });
    n
}

#[inline(always)]
pub(crate) fn held_raise(tid: u32, _addr: usize) {
    let _r = PI_HELD.raise(tid);
    #[cfg(feature = "pi-held-trace")]
    if let Some((i, count)) = _r {
        let d = count as usize - 1;
        if d < PI_TRACE_DEPTH {
            PI_HELD_ADDR[i][d].store(_addr, Ordering::Relaxed);
        }
    }
}

/// After the owner-died hand-over. The lock word stays held. Only the count is dropped. `canary=held-keeps-dead` skips it.
pub fn held_forget(tid: u32) {
    if CANARY_HELD_KEEPS_DEAD.load(Ordering::Relaxed) {
        return;
    }
    PI_HELD.forget(tid);
}

static CANARY_HELD_KEEPS_DEAD: AtomicBool = AtomicBool::new(false);

/// Arm the `held-keeps-dead` canary. A dead holder's entries stay.
pub fn canary_held_keeps_dead() {
    CANARY_HELD_KEEPS_DEAD.store(true, Ordering::Relaxed);
}

#[inline(always)]
pub(crate) fn held_lower(tid: u32) {
    PI_HELD.lower(tid);
}

/// Exact unless any acquisition overflowed. Then an over-count, never an under-count.
pub fn held_by(tid: u32) -> u32 {
    PI_HELD.held_by(tid)
}

/// Before the console waits for its line lock. A holder of a sleeping lock could wait on whoever needs the console.
pub fn caller_holds_any() -> bool {
    held_by(caller_tid()) != 0
}

/// `NO_OWNER` when no task is current. The per-CPU accessor answers 0 then.
pub fn caller_tid() -> u32 {
    match crate::waitqueue::caller_tid() {
        0 => NO_OWNER,
        tid => tid,
    }
}
