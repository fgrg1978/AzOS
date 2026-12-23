// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Time protection between Domains that opt in (`TIME_PROTECTION`). Threads of a Domain share its group.
//! A hart remembers the last protected Domain whose state it still holds. The next protected Domain runs the CPU's time-protection operations (`Cpu::time_protect`), counts the cache partition when both hold distinct isolated ones, and pads to `TIME_PROTECTION_PAD_NS`. Idle or an unprotected Domain in between does not clear that memory, so A, idle, B still protects A from B.
//! The predictor barrier is separate: a hart remembers the last Domain that ran user code (kernel tasks do not update it), and `Policy` decides from it and the incoming Domain whether `Cpu::time_protect(BRANCH)` runs.
//! `Rule::TimeProtection` is written the first time each mechanism set runs: Admit with the set, Deny with 0 when nothing ran.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::qos::mech;

use crate::domain::{self, Key, NONE, TRUST_NONE};

/// Kconfig `TIME_PROTECTION`.
pub const ON: bool = azos_limits::TIME_PROTECTION;
/// Kconfig `TIME_PROTECTION_PAD_NS`.
pub const PAD_NS: u64 = azos_limits::TIME_PROTECTION_PAD_NS as u64;
const HARTS: usize = azos_limits::NR_CPUS;


pub static SWITCHES: AtomicU64 = AtomicU64::new(0);
pub static OVERRUNS: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn armed() -> bool {
    (ON || cfg!(feature = "tp-armed-without-kconfig-canary")) && domain::tp_any()
}

/// Group, partition, and whether that partition is isolated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Held {
    pub group: Key,
    pub partition: u16,
    pub isolated: bool,
}

impl Held {
    const fn pack(self) -> u64 {
        self.group as u64 | (self.partition as u64) << 32 | (self.isolated as u64) << 48
    }
    const fn unpack(v: u64) -> Self {
        Self { group: v as u32, partition: (v >> 32) as u16, isolated: (v >> 48) & 1 != 0 }
    }
}

/// One slot per hart, touched only by that hart with interrupts masked.
pub struct Last([AtomicU64; HARTS]);

impl Last {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(NONE as u64) }; HARTS])
    }

    /// What the hart held, when `next` is protected and the held group differs. An unprotected `next` leaves the slot.
    pub fn enter(&self, cpu: usize, next: Held) -> Option<Held> {
        if next.group == NONE {
            return None;
        }
        let prev = Held::unpack(self.0.get(cpu)?.swap(next.pack(), Ordering::Relaxed));
        (prev.group != NONE && prev.group != next.group).then_some(prev)
    }
}

impl Default for Last {
    fn default() -> Self {
        Self::new()
    }
}

pub static LAST: Last = Last::new();

/// Kconfig `PREDICTOR_BARRIER_*`: which switches between user Domains run the predictor barrier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Never,
    OptIn,
    Trust,
    All,
}

pub const POLICY: Policy = if azos_limits::PREDICTOR_BARRIER_ALL {
    Policy::All
} else if azos_limits::PREDICTOR_BARRIER_TRUST {
    Policy::Trust
} else if azos_limits::PREDICTOR_BARRIER_OPT_IN {
    Policy::OptIn
} else {
    Policy::Never
};

/// A user Domain as the barrier sees it: its key, its time-protection group ([`NONE`] outside the opt-in) and its trust class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ctx {
    pub domain: Key,
    pub group: Key,
    pub trust: u8,
}

impl Ctx {
    pub fn of(domain: Key) -> Self {
        Self { domain, group: domain::tp_group(domain), trust: domain::trust_of(domain) }
    }
}

/// Does the switch from `prev` to `next` run the barrier? A task with no Domain is a context of its own: it is never a free pass, and it carries no trust class.
pub const fn needs_barrier(policy: Policy, prev: Ctx, next: Ctx) -> bool {
    if prev.domain == next.domain {
        return false;
    }
    if cfg!(feature = "barrier-none-free-canary") && (prev.domain == NONE || next.domain == NONE) {
        return false;
    }
    match policy {
        Policy::Never => false,
        Policy::OptIn if cfg!(feature = "barrier-next-only-canary") => next.group != NONE,
        Policy::OptIn => prev.group != NONE && next.group != NONE,
        Policy::Trust if cfg!(feature = "barrier-next-only-canary") => next.trust != TRUST_NONE,
        Policy::Trust => prev.trust != next.trust,
        Policy::All => true,
    }
}

/// Does a task with this address-space word run user code? Kernel tasks run on `kernel` or on none.
pub const fn runs_user_code(word: u64, kernel: u64) -> bool {
    word != 0 && word != kernel
}

const VALID: u64 = 1 << 63;

/// Per hart, the last Domain that ran user code. Touched only by that hart with interrupts masked.
pub struct LastUser([AtomicU64; HARTS]);

impl LastUser {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; HARTS])
    }

    /// The Domain this hart held before `next`, and `next` is now the held one. `None` when the hart holds nothing yet or `cpu` is out of range.
    pub fn enter(&self, cpu: usize, next: Ctx) -> Option<Ctx> {
        let w = self.0.get(cpu)?.swap(pack(next), Ordering::Relaxed);
        (w & VALID != 0).then(|| unpack(w))
    }

    pub fn held_domain(&self, cpu: usize) -> Option<Key> {
        let w = self.0.get(cpu)?.load(Ordering::Relaxed);
        (w & VALID != 0).then_some(w as u32)
    }
}

impl Default for LastUser {
    fn default() -> Self {
        Self::new()
    }
}

const fn pack(c: Ctx) -> u64 {
    VALID | c.domain as u64 | ((c.group != NONE) as u64) << 32 | (c.trust as u64) << 40
}

const fn unpack(w: u64) -> Ctx {
    let domain = w as u32;
    Ctx { domain, group: if (w >> 32) & 1 != 0 { domain } else { NONE }, trust: (w >> 40) as u8 }
}

pub static LAST_USER: LastUser = LastUser::new();

/// The barrier switch into `next`, or `None` when nothing is owed: the hart held no Domain, the policy says no, or `next` is the Domain it held.
/// Under `OptIn` a Domain that did not opt in leaves the held one alone, as an unprotected Domain leaves [`Last`]: A, T, B still protects A from B.
pub fn barrier_from(last: &LastUser, policy: Policy, cpu: usize, next: Ctx) -> Option<Ctx> {
    if policy == Policy::OptIn && next.group == NONE && !cfg!(feature = "barrier-opt-out-holds-canary") {
        return None;
    }
    let prev = last.enter(cpu, next)?;
    needs_barrier(policy, prev, next).then_some(prev)
}

/// The barrier owed on the switch into a task of Domain `domain` that `runs_user` code: the Domain the hart held and the one it enters.
/// A task that runs on the kernel root does not touch the held Domain: A, kernel thread, B pays.
pub fn switch_in(last: &LastUser, policy: Policy, cpu: usize, runs_user: bool, domain: Key) -> Option<(Ctx, Ctx)> {
    if policy == Policy::Never || !(runs_user || cfg!(feature = "barrier-kthread-updates-canary")) {
        return None;
    }
    if last.held_domain(cpu) == Some(domain) {
        return None;
    }
    let next = Ctx::of(domain);
    barrier_from(last, policy, cpu, next).map(|prev| (prev, next))
}

pub static BARRIERS: AtomicU64 = AtomicU64::new(0);

/// Runs the barrier and writes the record the first time for `next`. Returns what the CPU ran: 0 when it has none, which the record says as a Deny.
pub fn barrier(prev: Ctx, next: Ctx, run: impl FnOnce(u8) -> u8) -> u8 {
    let ran = run(mech::BRANCH) & mech::BRANCH;
    BARRIERS.fetch_add(1, Ordering::Relaxed);
    let held = |c: Ctx| Held { group: c.domain, partition: 0, isolated: false };
    record_once(next.domain, held(prev), held(next), ran);
    ran
}

/// Flush bits, plus `LLC` when the two partitions are distinct and isolated, plus `PAD` when the switch waited.
pub const fn mechanisms(flushed: u8, from: Held, to: Held, padded: bool) -> u8 {
    let llc = from.isolated && to.isolated && from.partition != to.partition;
    (flushed & mech::FLUSH) | if llc { mech::LLC } else { 0 } | if padded { mech::PAD } else { 0 }
}

/// `true` when the switch waited. `false` with no pad, or when `now` was already past the pad.
pub fn pad(start: u64, pad: u64, mut now: impl FnMut() -> u64) -> bool {
    if pad == 0 {
        return false;
    }
    let end = start.saturating_add(pad);
    if now() > end {
        return false;
    }
    while now() < end {
        core::hint::spin_loop();
    }
    true
}

/// `ns` in ticks of an `hz` clock, rounded up.
pub const fn pad_ticks(ns: u64, hz: u64) -> u64 {
    ((ns as u128 * hz as u128).div_ceil(1_000_000_000)) as u64
}

/// L1D flush (the branch barrier is separate), then the pad. The mechanism set that ran.
pub fn protect(from: Held, to: Held, pad_ticks: u64, mut now: impl FnMut() -> u64, flush: impl FnOnce(u8) -> u8) -> u8 {
    let start = now();
    let flushed = if cfg!(feature = "tp-no-flush-canary") { 0 } else { flush(mech::L1D) };
    let padded = pad(start, pad_ticks, &mut now);
    if pad_ticks != 0 && !padded {
        OVERRUNS.fetch_add(1, Ordering::Relaxed);
    }
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    mechanisms(flushed, from, to, padded)
}

/// The first time set `ran` runs for Domain `to`. Admit, or Deny with 0 when nothing ran. `true` when written.
pub fn record_once(to: Key, from: Held, held: Held, ran: u8) -> bool {
    if !domain::note_time_protection(to, ran) || cfg!(feature = "tp-no-record-canary") {
        return false;
    }
    let v = if ran != 0 { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Deny };
    azos_decision::record(azos_decision::Rule::TimeProtection, v, to, [from.group as u64, held.group as u64, ran as u64]);
    true
}
