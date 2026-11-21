// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Time protection between opted-in Domains (Kconfig `TIME_PROTECTION`).
//!
//! A row with `time_protection = true` time-protects its Domain, and each
//! Domain created beneath it, from every other time-protected Domain
//! (`domain::set_time_protection`; a Domain is its own group, its threads
//! share it). Each hart remembers the last protected Domain whose state it
//! still holds: its group, its partition and whether that partition is
//! isolated ([`Last`]). Switching into another protected Domain runs the flushes the CPU has
//! (`Cpu::time_protect`: L1D, branch predictors), counts the cache partition
//! when both Domains hold distinct isolated ones, and pads the switch to
//! Kconfig `TIME_PROTECTION_PAD_NS`. Whatever ran between them (an
//! unprotected Domain, the idle task) does not reset the memory, so
//! A, idle, B still protects A from B. An unprotected Domain is not
//! protected from: both Domains of a pair opt in.
//!
//! The record (`Rule::TimeProtection`) is written the first time each
//! mechanism set runs for a Domain, not on every switch: Admit with the set,
//! Deny with 0 when nothing could run.
//!
//! This file is pure (no arch dependency, host-tested): the flush and the
//! clock are closures, filled by `asid::tp_switch_in`.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::qos::mech;

use crate::domain::{self, Key, NONE};

/// Kconfig `TIME_PROTECTION`.
pub const ON: bool = azos_limits::TIME_PROTECTION;
/// Kconfig `TIME_PROTECTION_PAD_NS`.
pub const PAD_NS: u64 = azos_limits::TIME_PROTECTION_PAD_NS as u64;
const HARTS: usize = azos_limits::NR_CPUS;


/// Protected switches, and those whose flushes outran the pad.
pub static SWITCHES: AtomicU64 = AtomicU64::new(0);
pub static OVERRUNS: AtomicU64 = AtomicU64::new(0);

/// Is time protection built in and has some Domain opted in
/// (`domain::tp_any`)?
#[inline(always)]
pub fn armed() -> bool {
    (ON || cfg!(feature = "tp-armed-without-kconfig-canary")) && domain::tp_any()
}

/// What a hart holds of the last protected Domain that ran on it.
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

/// [`Held`] per hart; a slot is touched only by its own hart with interrupts
/// masked.
pub struct Last([AtomicU64; HARTS]);

impl Last {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(NONE as u64) }; HARTS])
    }

    /// `next` comes in on `cpu`: what the hart held before, when the switch
    /// must be protected from it (`next` protected, the held one of another
    /// group). An unprotected `next` leaves the slot as it was.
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

/// The harts' memory of the last protected Domain (`asid::tp_switch_in`).
pub static LAST: Last = Last::new();

/// The mechanism set of a protected switch from `from` to `to`.
pub const fn mechanisms(flushed: u8, from: Held, to: Held, padded: bool) -> u8 {
    let llc = from.isolated && to.isolated && from.partition != to.partition;
    (flushed & mech::FLUSH) | if llc { mech::LLC } else { 0 } | if padded { mech::PAD } else { 0 }
}

/// Spin until `pad` ticks after `start`. `true` when the switch was padded;
/// `false` with no pad, or when the switch was already past it (an overrun).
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

/// Kconfig `TIME_PROTECTION_PAD_NS` in ticks of a `hz` clock, rounded up.
pub const fn pad_ticks(ns: u64, hz: u64) -> u64 {
    ((ns as u128 * hz as u128).div_ceil(1_000_000_000)) as u64
}

/// One protected switch's work, from `from` to `to`: the flushes `flush`
/// runs (`Cpu::time_protect`), then the pad of `pad_ticks` on the clock
/// `now`. The mechanism set that ran.
pub fn protect(from: Held, to: Held, pad_ticks: u64, mut now: impl FnMut() -> u64, flush: impl FnOnce(u8) -> u8) -> u8 {
    let start = now();
    let flushed = if cfg!(feature = "tp-no-flush-canary") { 0 } else { flush(mech::FLUSH) };
    let padded = pad(start, pad_ticks, &mut now);
    if pad_ticks != 0 && !padded {
        OVERRUNS.fetch_add(1, Ordering::Relaxed);
    }
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    mechanisms(flushed, from, to, padded)
}

/// Write the `time-protection` record of a switch into the Domain `to` the
/// first time the set `ran` runs for it: subject `to`, numbers the two
/// groups and the set; Admit, or Deny with 0 when nothing ran. `true` when
/// written.
pub fn record_once(to: Key, from: Held, held: Held, ran: u8) -> bool {
    if !domain::note_time_protection(to, ran) || cfg!(feature = "tp-no-record-canary") {
        return false;
    }
    let v = if ran != 0 { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Deny };
    azos_decision::record(azos_decision::Rule::TimeProtection, v, to, [from.group as u64, held.group as u64, ran as u64]);
    true
}
