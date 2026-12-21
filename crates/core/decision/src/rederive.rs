// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pure comparisons a record is re-derived from. Time is an argument. `*_by` and `*_room` are the margins [`crate::slack`] stores.

/// `limit` 0 is no limit. A charge of 0 bytes is never refused.
pub const fn kmem_refuses(used: u64, bytes: u64, limit: u64) -> bool {
    bytes != 0 && limit != 0 && used.saturating_add(bytes) > limit
}

pub const fn kmem_over_by(used: u64, bytes: u64, limit: u64) -> u64 {
    used.saturating_add(bytes).saturating_sub(limit)
}

/// `u64::MAX` when there is no limit.
pub const fn kmem_room(used: u64, bytes: u64, limit: u64) -> u64 {
    if limit == 0 { u64::MAX } else { limit.saturating_sub(used.saturating_add(bytes)) }
}

/// Deadline 0 means none. Both arguments are the same clock's nanoseconds.
pub const fn expired(deadline_ns: u64, now_ns: u64) -> bool {
    deadline_ns != 0 && deadline_ns <= now_ns
}

pub const fn expired_by_ns(deadline_ns: u64, now_ns: u64) -> u64 {
    now_ns.saturating_sub(deadline_ns)
}

/// `u64::MAX` when the call has no deadline.
pub const fn deadline_room_ns(deadline_ns: u64, now_ns: u64) -> u64 {
    if deadline_ns == 0 { u64::MAX } else { deadline_ns.saturating_sub(now_ns) }
}

pub const fn mem_overcommits(need_pages: u64, free_pages: u64) -> bool {
    need_pages > free_pages
}

pub const fn mem_over_by(need_pages: u64, free_pages: u64) -> u64 {
    need_pages.saturating_sub(free_pages)
}

pub const fn mem_room(need_pages: u64, free_pages: u64) -> u64 {
    free_pages.saturating_sub(need_pages)
}

/// Run-time refusal codes whose budget number has a margin (`azos_sched::rt_core::Refusal::code`).
pub const RT_NO_ROOM: u8 = 2;
pub const RT_BAND_CAP: u8 = 3;

/// Budget the best hart could still give: the low 32 bits of a refusal's third number.
pub const fn rt_available_us(n2: u64) -> u64 {
    n2 & 0xFFFF_FFFF
}

pub const fn rt_reason(n2: u64) -> u8 {
    (n2 >> 32) as u8
}

pub const fn rt_short_by_us(n: [u64; 3]) -> Option<u64> {
    let reason = rt_reason(n[2]);
    if reason == RT_NO_ROOM || reason == RT_BAND_CAP {
        Some(n[0].saturating_sub(rt_available_us(n[2])))
    } else {
        None
    }
}
