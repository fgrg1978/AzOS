// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Time protection between Domains that opt in (`TIME_PROTECTION`). Threads of a Domain share its group.
//! A hart remembers the last protected Domain whose state it still holds. The next protected Domain runs the CPU's time-protection operations (`Cpu::time_protect`), counts the cache partition when both hold distinct isolated ones, and pads to `TIME_PROTECTION_PAD_NS`. Idle or an unprotected Domain in between does not clear that memory, so A, idle, B still protects A from B.
//! `Rule::TimeProtection` is written the first time each mechanism set runs: Admit with the set, Deny with 0 when nothing ran.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::qos::mech;

use crate::domain::{self, Key, NONE};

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

/// Flushes, then the pad. The mechanism set that ran.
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

/// The first time set `ran` runs for Domain `to`. Admit, or Deny with 0 when nothing ran. `true` when written.
pub fn record_once(to: Key, from: Held, held: Held, ran: u8) -> bool {
    if !domain::note_time_protection(to, ran) || cfg!(feature = "tp-no-record-canary") {
        return false;
    }
    let v = if ran != 0 { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Deny };
    azos_decision::record(azos_decision::Rule::TimeProtection, v, to, [from.group as u64, held.group as u64, ran as u64]);
    true
}
