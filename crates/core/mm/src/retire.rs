// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Taking a frame out of service for good: a memory error reported for it, a patrol that found one, or an immutable frame that no longer matches its hash.
//! A free frame leaves the lists at once. A held frame stays its holder's until the holder frees it, and that free parks it (`pmm`).
//! Retirements stop at `MM_RETIRE_MAX`: a storm of reports must not empty the RAM, so the next one is refused and an alarm is recorded once.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use azos_decision::{record, Rule, Verdict};
use azos_sync::SpinLock;

use crate::pmm::{self, Marked};

/// Why a frame is retired. The numbers are the record's `cause` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// An error source (an ISA's machine-check or RAS report) named it.
    Reported = 0,
    /// The patrol read it and the source reported an error.
    Patrol = 1,
    /// An immutable frame no longer matches its hash.
    Immutable = 2,
    /// The hardware corrected it too often (`MM_RETIRE_CORRECTED`).
    Worn = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retired {
    /// It was free and is out of the lists.
    Free,
    /// It is held. `domain` is the holder's Domain key (0 when `PMM_PAGE_OWNER` is off or the holder is not a Domain), which the record names.
    Held { domain: u32 },
    Already,
    /// The cap is reached: nothing changed and the alarm was recorded.
    Capped,
    /// In a cache or moving: it is remembered and asked again by [`retry_pending`], which the reclaim task runs.
    Busy,
    /// Not the allocator's frame: the kernel image, a boot reservation or outside the RAM.
    Refused,
}

static COUNT: AtomicUsize = AtomicUsize::new(0);
static REFUSED_AT_CAP: AtomicUsize = AtomicUsize::new(0);
static ALARMED: AtomicBool = AtomicBool::new(false);

/// Retirements that found the frame in a cache or moving. A full table forgets the newest: its caller sees `Busy` as before.
const PENDING_MAX: usize = 16;
/// A frame address with the occupancy mark and the cause: the address is page aligned, so the low bits are free.
const PENDING_MARK: usize = 1 << 11;
static PENDING: [AtomicUsize; PENDING_MAX] = [const { AtomicUsize::new(0) }; PENDING_MAX];

fn remember(phys: usize, cause: Cause) {
    if cfg!(feature = "retire-busy-forgotten-canary") {
        return;
    }
    let v = phys | PENDING_MARK | cause as usize;
    if PENDING.iter().any(|s| s.load(Ordering::Relaxed) == v) {
        return;
    }
    let _ = PENDING.iter().any(|s| s.compare_exchange(0, v, Ordering::AcqRel, Ordering::Relaxed).is_ok());
}

/// Ask again for every retirement that was `Busy`: one that reached the lists, or its holder, is done now. How many were. One look at an empty table when nothing is waiting.
/// Canary `retire-busy-forgotten-canary`: a `Busy` retirement is not remembered.
pub fn retry_pending() -> usize {
    let mut done = 0;
    for slot in &PENDING {
        let v = slot.swap(0, Ordering::AcqRel);
        if v == 0 {
            continue;
        }
        let cause = match v & 3 {
            0 => Cause::Reported,
            1 => Cause::Patrol,
            2 => Cause::Immutable,
            _ => Cause::Worn,
        };
        if retire(v & !(azos_arch::mmu::PAGE_SIZE - 1), cause) != Retired::Busy {
            done += 1;
        }
    }
    done
}

const fn cap() -> usize {
    azos_limits::MM_RETIRE_MAX as usize
}

/// Frames retired so far.
pub fn retired() -> usize {
    COUNT.load(Ordering::Relaxed)
}

/// Retirements refused because the cap was reached.
pub fn refused_at_cap() -> usize {
    REFUSED_AT_CAP.load(Ordering::Relaxed)
}

/// The decision record of a retirement: the holder's Domain as subject, the frame's offset from the managed RAM base (never its address), the total retired and the cause.
pub fn record_of(domain: u32, phys: usize, total: usize, cause: Cause) -> (u32, [u64; 3]) {
    let off = phys.checked_sub(pmm::managed_range().0).map_or(u64::MAX, |o| o as u64);
    (domain, [off, total as u64, cause as u64])
}

/// Take the frame at `phys` out of service.
///
/// Canary `retire-no-cap-canary`: the cap is not consulted.
pub fn retire(phys: usize, cause: Cause) -> Retired {
    let phys = phys & !(azos_arch::mmu::PAGE_SIZE - 1);
    let reserved = COUNT.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        (n < cap() || cfg!(feature = "retire-no-cap-canary")).then_some(n + 1)
    });
    if reserved.is_err() {
        REFUSED_AT_CAP.fetch_add(1, Ordering::Relaxed);
        if !ALARMED.swap(true, Ordering::Relaxed) {
            let (subject, n) = record_of(0, phys, retired(), cause);
            record(Rule::FrameRetired, Verdict::Deny, subject, n);
        }
        return Retired::Capped;
    }
    let (outcome, domain) = match pmm::mark_retired(phys) {
        Marked::Free => (Retired::Free, 0),
        Marked::Held { domain } => (Retired::Held { domain }, domain),
        other => {
            COUNT.fetch_sub(1, Ordering::AcqRel);
            return match other {
                Marked::Already => Retired::Already,
                Marked::Busy => {
                    remember(phys, cause);
                    Retired::Busy
                }
                _ => Retired::Refused,
            };
        }
    };
    let (subject, n) = record_of(domain, phys, retired(), cause);
    record(Rule::FrameRetired, Verdict::Admit, subject, n);
    outcome
}

const DEFERRED_MAX: usize = 32;
const VALID: u64 = 1;
const CORRECTED: u64 = 2;

/// Frames reported by code that may have interrupted the allocator.
static DEFERRED: [AtomicU64; DEFERRED_MAX] = [const { AtomicU64::new(0) }; DEFERRED_MAX];
static LOST_REPORTS: AtomicUsize = AtomicUsize::new(0);

/// [`retire`] the frame at `phys` later, from [`take_deferred`]; with `corrected`, only if it wears out. Takes no lock and does not
/// allocate: a machine check, an SError or an NMI may call it whatever it interrupted. `false`: 32 reports wait already, and this
/// one is only counted.
///
/// Canary `retire-defer-lost-canary`: the report is dropped.
pub fn defer(phys: usize, corrected: bool) -> bool {
    let word = (phys & !(azos_arch::mmu::PAGE_SIZE - 1)) as u64 | VALID | if corrected { CORRECTED } else { 0 };
    let taken = !cfg!(feature = "retire-defer-lost-canary")
        && DEFERRED.iter().any(|d| d.compare_exchange(0, word, Ordering::Release, Ordering::Relaxed).is_ok());
    if !taken {
        LOST_REPORTS.fetch_add(1, Ordering::Relaxed);
    }
    taken
}

/// Reports [`defer`] had no room for.
pub fn lost_reports() -> usize {
    LOST_REPORTS.load(Ordering::Relaxed)
}

/// Corrected errors of one frame since `since_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wear {
    pub frame: u64,
    pub count: u32,
    pub since_ms: u64,
}

impl Wear {
    pub const NONE: Self = Self { frame: 0, count: 0, since_ms: 0 };
}

/// Count one corrected error of `frame`: has it now had `limit` within `window_ms`? `limit` 0: never. A full table drops the frame
/// with the fewest, which a storm over many frames fills with ones and leaves the worn one in.
///
/// Mutation: never restart the window, and one error a month retires a good frame in a year.
pub fn note_corrected(table: &mut [Wear], frame: u64, now_ms: u64, limit: u32, window_ms: u64) -> bool {
    if limit == 0 {
        return false;
    }
    let at = table.iter().position(|w| w.count != 0 && w.frame == frame)
        .or_else(|| table.iter().enumerate().min_by_key(|(_, w)| w.count).map(|(i, _)| i));
    let Some(w) = at.map(|i| &mut table[i]) else { return false };
    if w.frame != frame || w.count == 0 || now_ms.wrapping_sub(w.since_ms) >= window_ms {
        *w = Wear { frame, count: 0, since_ms: now_ms };
    }
    w.count += 1;
    if w.count < limit {
        return false;
    }
    *w = Wear::NONE;
    true
}

static WEAR: SpinLock<[Wear; 16]> = SpinLock::new([Wear::NONE; 16]);

/// Act on what [`defer`] left, from a thread: `told` hears of each frame that went to [`retire`], and why.
pub fn take_deferred(now_ms: u64, mut told: impl FnMut(usize, Retired)) {
    for d in &DEFERRED {
        let word = d.swap(0, Ordering::Acquire);
        if word == 0 {
            continue;
        }
        let frame = word & !(VALID | CORRECTED);
        let cause = if word & CORRECTED == 0 {
            Cause::Reported
        } else if note_corrected(&mut *WEAR.lock_irqsave(), frame, now_ms, azos_limits::MM_RETIRE_CORRECTED as u32,
                                 azos_limits::MM_RETIRE_CORRECTED_HOURS as u64 * 3_600_000) {
            Cause::Worn
        } else {
            continue;
        };
        told(frame as usize, retire(frame as usize, cause));
    }
}

/// Forget every count. Host tests; the state is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __reset_for_tests() {
    COUNT.store(0, Ordering::Relaxed);
    REFUSED_AT_CAP.store(0, Ordering::Relaxed);
    ALARMED.store(false, Ordering::Relaxed);
    DEFERRED.iter().for_each(|d| d.store(0, Ordering::Relaxed));
    LOST_REPORTS.store(0, Ordering::Relaxed);
    *WEAR.lock_irqsave() = [Wear::NONE; 16];
    for s in &PENDING {
        s.store(0, Ordering::Relaxed);
    }
}
