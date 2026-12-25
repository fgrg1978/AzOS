// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A Domain's reserve of 4 KiB spill units, for a path that does not fit the small object the syscall layer keeps on its stack.
//!
//! A task takes `k` units in one step or sleeps in line for all `k` (never one by one: two renames holding one unit each would wait
//! for each other). Units are made on the Domain's first spill and charged to its kernel memory when made, so a lease never fails
//! for memory once they exist. A released unit is zeroed up to what was written.
//!
//! A unit is for the copy and the checks, which end. While a file system works on a path the call keeps a [`PathCopy`] instead, so a
//! volume that does not answer holds no unit another path of the Domain waits for.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;
use azos_sync::SpinLock;

use crate::budget::KmemClass;

/// One unit. The size of the largest slab class.
pub const SPILL_BYTES: usize = 4096;
/// Units per Domain (Kconfig `MM_PATH_RESERVE_UNITS`).
pub const RESERVE_UNITS: usize = azos_limits::MM_PATH_RESERVE_UNITS as usize;

const _: () = assert!(RESERVE_UNITS >= 3, "a rename copies one name at a time and keeps two joined paths");
const _: () = assert!(SPILL_BYTES <= crate::slab::MAX_CLASS_BYTES, "a unit must be a slab object");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// A signal, a kill or the task's deadline ended the wait. Nothing was taken.
    Interrupted,
    /// More units than the reserve holds.
    TooMany,
    /// The reserve cannot reach the units asked for: its Domain is gone, or a unit could not be made
    /// (charge refused or no memory) and no holder is left to wait for.
    Unavailable,
}

azos_common::ro_hook! {
    /// Charge `bytes` of a class to Domain `key`; `false` when its kernel-memory limit refuses.
    static CHARGE_HOOK: fn(u32, KmemClass, u64) -> bool;
}
azos_common::ro_hook! {
    /// [`CHARGE_HOOK`] for a charge the call can do without: a refusal leaves no record.
    static TRY_CHARGE_HOOK: fn(u32, KmemClass, u64) -> bool;
}
azos_common::ro_hook! {
    /// Give back what [`CHARGE_HOOK`] charged.
    static DISCHARGE_HOOK: fn(u32, KmemClass, u64);
}
azos_common::ro_hook! {
    /// Whether the calling task must stop waiting: a signal, a kill or its deadline.
    static STOP_HOOK: fn() -> bool;
}

/// `mm` cannot name the scheduler. Boot, once. Without the charge hooks units are not billed; without the stop hook a wait is not
/// interruptible.
pub fn set_hooks(
    charge: fn(u32, KmemClass, u64) -> bool, try_charge: fn(u32, KmemClass, u64) -> bool,
    discharge: fn(u32, KmemClass, u64), stop: fn() -> bool,
) {
    CHARGE_HOOK.set(charge);
    TRY_CHARGE_HOOK.set(try_charge);
    DISCHARGE_HOOK.set(discharge);
    STOP_HOOK.set(stop);
}

fn try_charge_bytes(key: u32, bytes: usize) -> bool {
    TRY_CHARGE_HOOK.get().is_none_or(|f| f(key, KmemClass::PathSpill, bytes as u64))
}

fn discharge_bytes(key: u32, bytes: usize) {
    if let Some(f) = DISCHARGE_HOOK.get() {
        f(key, KmemClass::PathSpill, bytes as u64);
    }
}

fn charge(key: u32) -> bool {
    CHARGE_HOOK.get().is_none_or(|f| f(key, KmemClass::PathSpill, SPILL_BYTES as u64))
}

fn discharge(key: u32, units: usize) {
    discharge_bytes(key, units * SPILL_BYTES);
}

pub(crate) fn must_stop() -> bool {
    STOP_HOOK.get().is_some_and(|f| f())
}

struct Unit {
    buf: Box<[u8; SPILL_BYTES]>,
    /// Bytes from the start that may be non-zero.
    used: usize,
}

impl Unit {
    fn new() -> Option<Unit> {
        let mut v: Vec<u8> = Vec::new();
        v.try_reserve_exact(SPILL_BYTES).ok()?;
        v.resize(SPILL_BYTES, 0);
        Some(Unit { buf: v.into_boxed_slice().try_into().ok()?, used: 0 })
    }

    fn scrub(&mut self) {
        self.buf[..self.used].fill(0);
        self.used = 0;
    }
}

struct State {
    /// All zero.
    free: Vec<Unit>,
    /// Units that exist or are being made, free or out.
    made: usize,
    /// Tickets in line, the head first.
    waiting: VecDeque<u64>,
    next_ticket: u64,
    leases: u64,
    dead: bool,
}

struct Reserve {
    key: u32,
    cap: usize,
    state: SpinLock<State>,
    /// Bumped by every change a sleeper may be waiting for; the sleep tests it.
    changed: AtomicU32,
    wq: WaitQueue,
}

enum Step {
    /// The lease number, and whether the line was joined (the next in line must look again).
    Took(u64, bool),
    Make(usize),
    Wait,
}

impl Reserve {
    fn new(key: u32, cap: usize) -> Option<Arc<Reserve>> {
        let mut free = Vec::new();
        free.try_reserve_exact(cap).ok()?;
        let state = State { free, made: 0, waiting: VecDeque::new(), next_ticket: 0, leases: 0, dead: false };
        Some(Arc::new(Reserve { key, cap, state: SpinLock::new(state), changed: AtomicU32::new(0), wq: WaitQueue::new() }))
    }

    fn signal(&self) {
        self.changed.fetch_add(1, Ordering::AcqRel);
        self.wq.wake_all();
    }

    fn take(s: &mut State, units: usize, held: &mut Vec<Unit>) -> u64 {
        let at = s.free.len() - units;
        held.extend(s.free.drain(at..));
        s.leases += 1;
        s.leases
    }

    fn leave_line(&self, s: &mut State, ticket: &mut Option<u64>) -> bool {
        let Some(t) = ticket.take() else { return false };
        let at = s.waiting.iter().position(|&w| w == t);
        let was_head = at == Some(0);
        if let Some(i) = at {
            s.waiting.remove(i);
        }
        was_head
    }

    fn step(&self, units: usize, ticket: &mut Option<u64>, held: &mut Vec<Unit>) -> Result<Step, LeaseError> {
        let mut s = self.state.lock();
        if s.dead {
            let head = self.leave_line(&mut s, ticket);
            drop(s);
            if head {
                self.signal();
            }
            return Err(LeaseError::Unavailable);
        }
        let t = match *ticket {
            Some(t) => t,
            None => {
                if s.waiting.is_empty() && s.free.len() >= units {
                    return Ok(Step::Took(Self::take(&mut s, units, held), false));
                }
                s.waiting.try_reserve(1).map_err(|_| LeaseError::Unavailable)?;
                let t = s.next_ticket;
                s.next_ticket += 1;
                s.waiting.push_back(t);
                *ticket = Some(t);
                t
            }
        };
        if s.waiting.front() != Some(&t) {
            return Ok(Step::Wait);
        }
        if s.free.len() >= units {
            s.waiting.pop_front();
            *ticket = None;
            return Ok(Step::Took(Self::take(&mut s, units, held), true));
        }
        let n = (units - s.free.len()).min(self.cap - s.made);
        s.made += n;
        Ok(if n > 0 { Step::Make(n) } else { Step::Wait })
    }

    /// Make `n` units for the head of the line, outside the lock (a charge may flush a record). `true` when one could not be made.
    fn make(&self, n: usize) -> bool {
        for i in 0..n {
            let unit = if charge(self.key) {
                let u = Unit::new();
                if u.is_none() {
                    discharge(self.key, 1);
                }
                u
            } else {
                None
            };
            let mut s = self.state.lock();
            match unit {
                Some(u) if !s.dead => s.free.push(u),
                made => {
                    s.made -= n - i;
                    drop(s);
                    if made.is_some() {
                        discharge(self.key, 1);
                    }
                    return true;
                }
            }
        }
        false
    }

    /// After a unit could not be made: with nobody holding any, no wait can end in `units` units.
    fn hopeless(&self, units: usize, ticket: &mut Option<u64>) -> bool {
        let mut s = self.state.lock();
        if s.free.len() >= units || s.made > s.free.len() {
            return false;
        }
        self.leave_line(&mut s, ticket);
        true
    }

    fn abandon(&self, ticket: &mut Option<u64>) {
        let head = self.leave_line(&mut self.state.lock(), ticket);
        if head {
            self.signal();
        }
    }

    fn acquire(self: &Arc<Self>, units: usize, mut held: Vec<Unit>) -> Result<SpillLease, LeaseError> {
        let mut ticket = None;
        loop {
            let seen = self.changed.load(Ordering::Acquire);
            match self.step(units, &mut ticket, &mut held)? {
                Step::Took(epoch, queued) => {
                    if queued {
                        self.signal();
                    }
                    return Ok(SpillLease { reserve: Some(self.clone()), held, tid: azos_sync::waitqueue::caller_tid(), epoch });
                }
                Step::Make(n) => {
                    if !self.make(n) {
                        continue;
                    }
                    if self.hopeless(units, &mut ticket) {
                        self.signal();
                        return Err(LeaseError::Unavailable);
                    }
                }
                Step::Wait => {}
            }
            if must_stop() {
                self.abandon(&mut ticket);
                return Err(LeaseError::Interrupted);
            }
            self.wq.wait_if_for(Site::PathSpill, || self.changed.load(Ordering::Acquire) == seen);
        }
    }

    fn give_back(&self, held: &mut Vec<Unit>) {
        let n = held.len();
        let mut s = self.state.lock();
        if s.dead {
            s.made -= n;
            drop(s);
            held.clear();
            discharge(self.key, n);
        } else {
            s.free.extend(held.drain(..));
        }
        self.signal();
    }
}

struct Table(Vec<(u32, Arc<Reserve>)>);

static RESERVES: SpinLock<Table> = SpinLock::new(Table(Vec::new()));

fn reserve_of(key: u32, cap: usize) -> Result<Arc<Reserve>, LeaseError> {
    let find = || RESERVES.lock().0.iter().find(|e| e.0 == key).map(|e| e.1.clone());
    if let Some(r) = find() {
        return Ok(r);
    }
    let fresh = Reserve::new(key, cap).ok_or(LeaseError::Unavailable)?;
    let mut t = RESERVES.lock();
    if let Some(e) = t.0.iter().find(|e| e.0 == key) {
        return Ok(e.1.clone());
    }
    t.0.try_reserve(1).map_err(|_| LeaseError::Unavailable)?;
    t.0.push((key, fresh.clone()));
    Ok(fresh)
}

/// The units one task holds. Not clonable. Dropping it zeroes what was written and returns the units.
pub struct SpillLease {
    reserve: Option<Arc<Reserve>>,
    held: Vec<Unit>,
    tid: u32,
    epoch: u64,
}

impl SpillLease {
    pub fn units(&self) -> usize {
        self.held.len()
    }

    /// The task that took the lease and the reserve's count of leases at that moment.
    pub fn owner(&self) -> (u32, u64) {
        (self.tid, self.epoch)
    }

    pub fn unit(&self, i: usize) -> &[u8; SPILL_BYTES] {
        &self.held[i].buf
    }

    /// The first `len` bytes of unit `i`, to be written; only they are zeroed at release. `len` past a unit is cut to it.
    pub fn prefix_mut(&mut self, i: usize, len: usize) -> &mut [u8] {
        let u = &mut self.held[i];
        let len = len.min(SPILL_BYTES);
        u.used = u.used.max(len);
        &mut u.buf[..len]
    }

    /// Unit `from` to read, and the first `len` bytes of the later unit `to` to write as [`Self::prefix_mut`] does.
    pub fn unit_and_prefix_mut(&mut self, from: usize, to: usize, len: usize) -> (&[u8; SPILL_BYTES], &mut [u8]) {
        let (head, tail) = self.held.split_at_mut(to);
        let u = &mut tail[0];
        let len = len.min(SPILL_BYTES);
        u.used = u.used.max(len);
        (&head[from].buf, &mut u.buf[..len])
    }

    /// The first `len` bytes of the later unit `from` into the earlier unit `to`.
    pub fn copy_back(&mut self, from: usize, to: usize, len: usize) {
        let (head, tail) = self.held.split_at_mut(from);
        let (u, len) = (&mut head[to], len.min(SPILL_BYTES));
        u.used = u.used.max(len);
        u.buf[..len].copy_from_slice(&tail[0].buf[..len]);
    }
}

/// One path of one call, outside the reserve and charged to its Domain by its length. A task has the paths of the one call it is
/// in, so a Domain has no more of them than its threads can.
pub struct PathCopy {
    key: u32,
    buf: Vec<u8>,
}

impl PathCopy {
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PathCopy {
    fn drop(&mut self) {
        self.buf.fill(0);
        discharge_bytes(self.key, self.buf.len());
    }
}

impl SpillLease {
    /// The first `len` bytes of unit `i` in memory of the call's own; `None` when the Domain's ledger or the allocator refuses.
    pub fn copy_out(&self, i: usize, len: usize) -> Option<PathCopy> {
        let key = self.reserve.as_ref()?.key;
        let path = &self.unit(i)[..len.min(SPILL_BYTES)];
        if !try_charge_bytes(key, path.len()) {
            return None;
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(path.len()).is_err() {
            discharge_bytes(key, path.len());
            return None;
        }
        buf.extend_from_slice(path);
        Some(PathCopy { key, buf })
    }
}

impl Drop for SpillLease {
    fn drop(&mut self) {
        for u in &mut self.held {
            u.scrub();
        }
        if let Some(r) = self.reserve.take() {
            r.give_back(&mut self.held);
        }
    }
}

/// Take `units` units of Domain `key`'s reserve, all at once, in line behind earlier askers. Sleeps; never asks for memory when
/// the units exist. Never call it while holding a lease.
pub fn lease(key: u32, units: usize) -> Result<SpillLease, LeaseError> {
    lease_capped(key, units, RESERVE_UNITS)
}

pub(crate) fn lease_capped(key: u32, units: usize, cap: usize) -> Result<SpillLease, LeaseError> {
    if units > cap {
        return Err(LeaseError::TooMany);
    }
    if units == 0 {
        return Ok(SpillLease { reserve: None, held: Vec::new(), tid: 0, epoch: 0 });
    }
    let mut held = Vec::new();
    held.try_reserve_exact(units).map_err(|_| LeaseError::Unavailable)?;
    let r = reserve_of(key, cap)?;
    if units > r.cap {
        return Err(LeaseError::TooMany);
    }
    r.acquire(units, held)
}

/// Domain `key` is gone: free its idle units and give back their charge; units still out go back the same way when their leases
/// end. Waiters get `Unavailable`.
pub fn retire(key: u32) {
    let Some(r) = ({
        let mut t = RESERVES.lock();
        t.0.iter().position(|e| e.0 == key).map(|i| t.0.swap_remove(i).1)
    }) else {
        return;
    };
    let idle = {
        let mut s = r.state.lock();
        s.dead = true;
        let idle = core::mem::take(&mut s.free);
        s.made -= idle.len();
        idle
    };
    discharge(key, idle.len());
    drop(idle);
    r.signal();
}

/// Tasks in line for Domain `key`'s reserve.
#[cfg(test)]
pub(crate) fn waiting(key: u32) -> usize {
    let r = RESERVES.lock().0.iter().find(|e| e.0 == key).map(|e| e.1.clone());
    r.map_or(0, |r| r.state.lock().waiting.len())
}
