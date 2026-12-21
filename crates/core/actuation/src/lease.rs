// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! It holds at exactly `armed + period` and lapses one tick later. `None` expires nothing by time; a lease armed then is stamped by the first [`LeaseTable::expire_check`] with a clock. Sums saturate, so a deadline never wraps to a small one.
//! `state` is `generation << 2 | FREE / ARMED / BUSY`, taken by one compare-and-swap, so a lapse fires once. A [`Handle`] past the lease's end misses the slot's next lease. `next_due` is a hint and only ever too early.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const FREE: u64 = 0;
const ARMED: u64 = 1;
const BUSY: u64 = 2;

/// A renewal that finds the slot busy waits for the other change this many times before it gives up with [`RenewError::Contended`].
const SPIN: u32 = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Cause {
    /// No command within the renewal period.
    Period = 1,
    /// The deadline the last command carried passed first.
    Call = 2,
    Revoke = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fire {
    pub holder: u32,
    pub kind: u8,
    pub subject: u16,
    /// The Safe op to drive (the row's `fallback`, as the kind's driver numbers it).
    pub fallback: u8,
    pub last_seq: u32,
    /// The tick the lease expired at (0 for a revocation: it had none to miss).
    pub deadline: u64,
    /// The tick the lapse was found at; `None` for a revocation with no clock.
    pub found_at: Option<u64>,
    pub cause: Cause,
}

/// The slot and the generation it had when armed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handle {
    slot: u16,
    gen: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArmError {
    /// Every slot is live: an effect that cannot be leased is not issued.
    Full,
    /// A period of 0 ticks would lapse before it was armed.
    BadPeriod,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RenewError {
    /// The lease has ended (it fired, was revoked or released): the handle is not the slot's any more.
    Stale,
    /// Another change held the slot for longer than the caller waits. The holder is renewing in parallel with itself; the other call did it.
    Contended,
}

struct Slot {
    state: AtomicU64,
    holder: AtomicU32,
    /// `kind << 24 | fallback << 16 | subject`.
    who: AtomicU32,
    period: AtomicU64,
    /// Absolute tick after which the lease has lapsed; 0: not stamped yet.
    deadline: AtomicU64,
    /// `last_seq << 1 | the deadline came from the call, not the period`.
    last: AtomicU64,
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            state: AtomicU64::new(FREE),
            holder: AtomicU32::new(0),
            who: AtomicU32::new(0),
            period: AtomicU64::new(0),
            deadline: AtomicU64::new(0),
            last: AtomicU64::new(0),
        }
    }
}

fn pack_who(kind: u8, fallback: u8, subject: u16) -> u32 {
    (kind as u32) << 24 | (fallback as u32) << 16 | subject as u32
}

/// The key half of `who` (kind and subject), the fallback masked off.
fn key_of(who: u32) -> u32 {
    who & 0xff00_ffff
}

/// The period's deadline, or the call's when that is earlier. Never 0 (0 is "not stamped"). `None` with no clock.
fn stamp(now: Option<u64>, period: u64, call: Option<u64>) -> (u64, bool) {
    let Some(now) = now else { return (0, false) };
    let by_period = now.saturating_add(period);
    match call {
        Some(c) if c < by_period => (c.max(1), true),
        _ => (by_period.max(1), false),
    }
}

/// Microseconds as timer ticks at `freq` Hz, saturating, and at least one tick for a non-zero period (a lease must not lapse inside its own tick).
pub fn us_to_ticks(us: u64, freq: u64) -> u64 {
    if us == 0 {
        return 0;
    }
    let t = (us as u128 * freq as u128) / 1_000_000;
    (t.min(u64::MAX as u128) as u64).max(1)
}

pub struct LeaseTable<const N: usize> {
    slots: [Slot; N],
    next_due: AtomicU64,
}

pub type Leases = LeaseTable<{ azos_limits::EFFECT_LEASE_MAX as usize }>;

impl<const N: usize> Default for LeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LeaseTable<N> {
    pub const fn new() -> Self {
        LeaseTable { slots: [const { Slot::new() }; N], next_due: AtomicU64::new(u64::MAX) }
    }

    fn lower_hint(&self, d: u64) {
        if d < self.next_due.load(Ordering::Relaxed) {
            self.next_due.fetch_min(d, Ordering::AcqRel);
        }
    }

    /// Arm (`holder`, `kind`, `subject`) after command `seq` at `now`. `call` is the absolute deadline that command carried. `period` is ticks, `fallback` the Safe op to drive.
    /// The caller arms a key once (find it first, or use [`Self::touch`]).
    #[allow(clippy::too_many_arguments, reason = "one parameter per lease field")]
    pub fn arm(
        &self,
        holder: u32,
        kind: u8,
        subject: u16,
        period: u64,
        fallback: u8,
        seq: u32,
        now: Option<u64>,
        call: Option<u64>,
    ) -> Result<Handle, ArmError> {
        if period == 0 {
            return Err(ArmError::BadPeriod);
        }
        for (i, s) in self.slots.iter().enumerate() {
            let st = s.state.load(Ordering::Acquire);
            if st & 3 != FREE {
                continue;
            }
            let gen = st >> 2;
            if s.state.compare_exchange(st, gen << 2 | BUSY, Ordering::Acquire, Ordering::Relaxed).is_err() {
                continue;
            }
            let (d, by_call) = stamp(now, period, call);
            s.holder.store(holder, Ordering::Relaxed);
            s.who.store(pack_who(kind, fallback, subject), Ordering::Relaxed);
            s.period.store(period, Ordering::Relaxed);
            s.deadline.store(d, Ordering::Relaxed);
            s.last.store((seq as u64) << 1 | by_call as u64, Ordering::Relaxed);
            // The hint first: a sweep that reads the slot as busy counts it as due.
            self.lower_hint(d);
            s.state.store(gen << 2 | ARMED, Ordering::Release);
            return Ok(Handle { slot: i as u16, gen });
        }
        Err(ArmError::Full)
    }

    fn take(&self, h: Handle) -> Result<&Slot, RenewError> {
        let s = self.slots.get(h.slot as usize).ok_or(RenewError::Stale)?;
        let armed = h.gen << 2 | ARMED;
        for _ in 0..SPIN {
            match s.state.compare_exchange(armed, h.gen << 2 | BUSY, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return Ok(s),
                Err(now) if now == h.gen << 2 | BUSY => core::hint::spin_loop(),
                Err(_) => return Err(RenewError::Stale),
            }
        }
        Err(RenewError::Contended)
    }

    pub fn renew(&self, h: Handle, now: Option<u64>, seq: u32, call: Option<u64>) -> Result<(), RenewError> {
        let s = self.take(h)?;
        let (d, by_call) = stamp(now, s.period.load(Ordering::Relaxed), call);
        s.deadline.store(d, Ordering::Relaxed);
        s.last.store((seq as u64) << 1 | by_call as u64, Ordering::Relaxed);
        self.lower_hint(d);
        s.state.store(h.gen << 2 | ARMED, Ordering::Release);
        Ok(())
    }

    pub fn find(&self, holder: u32, kind: u8, subject: u16) -> Option<Handle> {
        let key = key_of(pack_who(kind, 0, subject));
        for (i, s) in self.slots.iter().enumerate() {
            let st = s.state.load(Ordering::Acquire);
            if st & 3 == FREE {
                continue;
            }
            if s.holder.load(Ordering::Relaxed) == holder && key_of(s.who.load(Ordering::Relaxed)) == key {
                return Some(Handle { slot: i as u16, gen: st >> 2 });
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments, reason = "one parameter per lease field")]
    pub fn touch(
        &self,
        holder: u32,
        kind: u8,
        subject: u16,
        period: u64,
        fallback: u8,
        seq: u32,
        now: Option<u64>,
        call: Option<u64>,
    ) -> Result<Handle, ArmError> {
        if let Some(h) = self.find(holder, kind, subject) {
            match self.renew(h, now, seq, call) {
                Ok(()) | Err(RenewError::Contended) => return Ok(h),
                Err(RenewError::Stale) => {}
            }
        }
        self.arm(holder, kind, subject, period, fallback, seq, now, call)
    }

    /// The holder ends the lease without a fallback (its last command left the device where it should be). A released lease never fires. `false` when the handle is stale.
    pub fn release(&self, h: Handle) -> bool {
        match self.take(h) {
            Ok(s) => {
                s.state.store((h.gen.wrapping_add(1)) << 2 | FREE, Ordering::Release);
                true
            }
            Err(_) => false,
        }
    }

    fn fire_slot(s: &Slot, gen: u64, now: Option<u64>, cause: Cause, deadline: u64, f: &mut impl FnMut(Fire)) {
        let who = s.who.load(Ordering::Relaxed);
        let last = s.last.load(Ordering::Relaxed);
        f(Fire {
            holder: s.holder.load(Ordering::Relaxed),
            kind: (who >> 24) as u8,
            subject: who as u16,
            fallback: (who >> 16) as u8,
            last_seq: (last >> 1) as u32,
            deadline,
            found_at: now,
            cause,
        });
        s.state.store(gen.wrapping_add(1) << 2 | FREE, Ordering::Release);
    }

    /// Every lease whose deadline has passed is handed to `f` once and freed. With no clock nothing fires by time.
    pub fn expire_check(&self, now: Option<u64>, mut f: impl FnMut(Fire)) -> u32 {
        let Some(now) = now else { return 0 };
        let hint = self.next_due.load(Ordering::Acquire);
        if now <= hint {
            return 0;
        }
        let mut fired = 0;
        let mut min = u64::MAX;
        for s in self.slots.iter() {
            let st = s.state.load(Ordering::Acquire);
            match st & 3 {
                FREE => continue,
                ARMED => {}
                // Being armed or changed: not seen whole, so due next tick.
                _ => {
                    min = 0;
                    continue;
                }
            }
            let mut d = s.deadline.load(Ordering::Relaxed);
            if d == 0 {
                // Armed with no clock: its period starts now.
                let (stamped, _) = stamp(Some(now), s.period.load(Ordering::Relaxed), None);
                d = match s.deadline.compare_exchange(0, stamped, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => stamped,
                    Err(other) => other,
                };
            }
            if now <= d {
                min = min.min(d);
                continue;
            }
            // Canary: a lapsed lease is never fired.
            #[cfg(feature = "lease-never-expires-canary")]
            {
                min = min.min(d);
                continue;
            }
            let gen = st >> 2;
            if s.state.compare_exchange(st, gen << 2 | BUSY, Ordering::AcqRel, Ordering::Relaxed).is_err() {
                min = 0;
                continue;
            }
            // A renewal may have completed between the load and the claim (the state word is the same): its deadline is visible now.
            let d = s.deadline.load(Ordering::Relaxed);
            if d == 0 || now <= d {
                s.state.store(gen << 2 | ARMED, Ordering::Release);
                min = min.min(d);
                continue;
            }
            let cause = if s.last.load(Ordering::Relaxed) & 1 != 0 { Cause::Call } else { Cause::Period };
            Self::fire_slot(s, gen, Some(now), cause, d, &mut f);
            fired += 1;
        }
        let _ = self.next_due.compare_exchange(hint, min, Ordering::AcqRel, Ordering::Relaxed);
        fired
    }

    /// Every lease this holder still has fires now, with or without a clock.
    pub fn revoke(&self, holder: u32, now: Option<u64>, mut f: impl FnMut(Fire)) -> u32 {
        let mut fired = 0;
        for s in self.slots.iter() {
            let st = s.state.load(Ordering::Acquire);
            if st & 3 != ARMED || s.holder.load(Ordering::Relaxed) != holder {
                continue;
            }
            let gen = st >> 2;
            if s.state.compare_exchange(st, gen << 2 | BUSY, Ordering::AcqRel, Ordering::Relaxed).is_err() {
                continue;
            }
            Self::fire_slot(s, gen, now, Cause::Revoke, 0, &mut f);
            fired += 1;
        }
        fired
    }

    pub fn live(&self) -> usize {
        self.slots.iter().filter(|s| s.state.load(Ordering::Relaxed) & 3 != FREE).count()
    }

    pub fn next_due(&self) -> u64 {
        self.next_due.load(Ordering::Relaxed)
    }
}
