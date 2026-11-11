// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The comparisons of the rules whose record carries every number they read,
//! as pure functions: the kernel's decision site calls them and so does the
//! host replay tool (`tools/forensic/decision_replay`), so a record is
//! re-derived by the code that decided it, not by a copy of it.
//!
//! Nothing here reads a clock or any state: time is a parameter. The margins
//! (`*_by`, `*_room`) are what [`crate::slack`] stores.

/// A kernel-memory charge of `bytes` on a ledger holding `used` is refused
/// (`KmemBudget::charge`): the limit is not 0 (no limit) and the sum passes it.
/// A charge of 0 bytes is never refused.
pub const fn kmem_refuses(used: u64, bytes: u64, limit: u64) -> bool {
    bytes != 0 && limit != 0 && used.saturating_add(bytes) > limit
}

/// How far past the limit a refused charge would have taken the ledger.
pub const fn kmem_over_by(used: u64, bytes: u64, limit: u64) -> u64 {
    used.saturating_add(bytes).saturating_sub(limit)
}

/// What an admitted charge left under the limit; `u64::MAX` for no limit.
pub const fn kmem_room(used: u64, bytes: u64, limit: u64) -> u64 {
    if limit == 0 { u64::MAX } else { limit.saturating_sub(used.saturating_add(bytes)) }
}

/// A deadline other than 0 (none) at or before `now`, both in the same clock's
/// nanoseconds: the call or the derived capability is born expired.
pub const fn expired(deadline_ns: u64, now_ns: u64) -> bool {
    deadline_ns != 0 && deadline_ns <= now_ns
}

/// How long past its deadline a refused call was.
pub const fn expired_by_ns(deadline_ns: u64, now_ns: u64) -> u64 {
    now_ns.saturating_sub(deadline_ns)
}

/// What an admitted call had left; `u64::MAX` for a call with no deadline.
pub const fn deadline_room_ns(deadline_ns: u64, now_ns: u64) -> u64 {
    if deadline_ns == 0 { u64::MAX } else { deadline_ns.saturating_sub(now_ns) }
}

/// Boot memory admission refuses a topology that needs more pages than are
/// free (`Topology::memory_admission`).
pub const fn mem_overcommits(need_pages: u64, free_pages: u64) -> bool {
    need_pages > free_pages
}

/// How many pages short a refused boot memory admission was.
pub const fn mem_over_by(need_pages: u64, free_pages: u64) -> u64 {
    need_pages.saturating_sub(free_pages)
}

/// What an admitted boot memory admission left free.
pub const fn mem_room(need_pages: u64, free_pages: u64) -> u64 {
    free_pages.saturating_sub(need_pages)
}

/// Reason codes of a run-time reservation's refusal that the record's budget
/// number accounts for (`azos_sched::rt_core::Refusal::code`; a host test in
/// `tests/host/decision-replay-tests` holds them to it).
pub const RT_NO_ROOM: u8 = 2;
pub const RT_BAND_CAP: u8 = 3;

/// The budget the best hart could still give, as a run-time refusal's third
/// number carries it (`rt_core::refusal_numbers`: the low 32 bits).
pub const fn rt_available_us(n2: u64) -> u64 {
    n2 & 0xFFFF_FFFF
}

/// The reason code of a run-time refusal's third number.
pub const fn rt_reason(n2: u64) -> u8 {
    (n2 >> 32) as u8
}

/// For a refusal for density (no room, or the band's cap) the budget asked
/// minus the budget available: what would have had to be given back (or asked
/// less) for the reservation to fit. `None` for any other reason, which no
/// such margin describes.
pub const fn rt_short_by_us(n: [u64; 3]) -> Option<u64> {
    let reason = rt_reason(n[2]);
    if reason == RT_NO_ROOM || reason == RT_BAND_CAP {
        Some(n[0].saturating_sub(rt_available_us(n[2])))
    } else {
        None
    }
}
