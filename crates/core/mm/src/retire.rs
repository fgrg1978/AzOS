// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Taking a frame out of service for good: a memory error reported for it, a patrol that found one, or an immutable frame that no longer matches its hash.
//! A free frame leaves the lists at once. A held frame stays its holder's until the holder frees it, and that free parks it (`pmm`).
//! Retirements stop at `MM_RETIRE_MAX`: a storm of reports must not empty the RAM, so the next one is refused and an alarm is recorded once.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_decision::{record, Rule, Verdict};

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

fn defer(phys: usize, cause: Cause) {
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
            _ => Cause::Immutable,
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
                    defer(phys, cause);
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

/// Forget every count. Host tests; the state is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __reset_for_tests() {
    COUNT.store(0, Ordering::Relaxed);
    REFUSED_AT_CAP.store(0, Ordering::Relaxed);
    ALARMED.store(false, Ordering::Relaxed);
    for s in &PENDING {
        s.store(0, Ordering::Relaxed);
    }
}
