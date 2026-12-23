// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPU shares Domains declare (`cpu_weight`): a slot each, held by the Domain that declared it and by every Domain beneath it that
//! declares none, and free again with the last of them. The fair class has one group per slot on each CPU.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::spinlock::irqs_masked;

use super::domain_cbs::Pool;

pub const SLOTS: usize = if azos_limits::SCHED_DOMAIN_SHARE { azos_limits::SCHED_DOMAIN_SHARE_MAX as usize } else { 0 };
const _: () = assert!(SLOTS < u8::MAX as usize, "a Domain names its slot in a byte, 0 for none");

/// The fair weight of a task of the default priority.
pub const UNIT: u32 = 1024;
/// `cpu_weight` of a Domain that weighs as one task of the default priority.
pub const DEFAULT_WEIGHT: u32 = 100;
pub const MAX_WEIGHT: u32 = 10_000;

struct Share {
    refs: AtomicU32,
    weight: AtomicU32,
    /// Raised at each [`take`]: the numbers a CPU keeps for the slot are its last holder's until it sees the change.
    holder: AtomicU32,
    /// The ceiling of the Domains that hold it (`cpu_max_us`).
    pool: Pool,
}

static SHARES: [Share; SLOTS] =
    [const { Share { refs: AtomicU32::new(0), weight: AtomicU32::new(UNIT), holder: AtomicU32::new(0), pool: Pool::new() } }; SLOTS];

/// Slots held.
static HELD: AtomicU32 = AtomicU32::new(0);

/// No Domain declared a share: every fair task competes for itself.
#[inline(always)]
pub fn none_held() -> bool {
    HELD.load(Ordering::Relaxed) == 0
}

/// Slots with a ceiling.
static CAPPED: AtomicU32 = AtomicU32::new(0);

/// Some Domain has a CPU ceiling.
#[inline(always)]
pub fn any_capped() -> bool {
    SLOTS != 0 && CAPPED.load(Ordering::Relaxed) != 0
}

#[inline(always)]
pub fn pool(slot: usize) -> &'static Pool {
    &SHARES[slot].pool
}

fn counts(us: u32) -> u64 {
    azos_limits::TIMER_FREQ as u64 * us as u64 / 1_000_000
}

/// Is `max_us` in each `period_us` a ceiling (0: none), and a lower one than `slot` has? No slot has none.
pub fn is_lower(slot: Option<usize>, max_us: u32, period_us: u32) -> bool {
    let (budget, period) = slot.map_or((0, 1), |s| pool(s).rate());
    max_us != 0 && (budget == 0 || u128::from(counts(max_us)) * u128::from(period) < u128::from(budget) * u128::from(counts(period_us)))
}

/// `max_us` of CPU, over all CPUs, each `period_us`. 0: no ceiling. Under the Domain table's lock.
pub fn set_max(slot: usize, max_us: u32, period_us: u32) {
    let pool = pool(slot);
    let was = pool.capped();
    // The tick of this CPU draws from the pool, and the Domain that gets the ceiling may be the running one.
    irqs_masked(|| pool.set(if max_us == 0 { 0 } else { counts(max_us).max(1) }, counts(period_us)));
    if !was && max_us != 0 {
        CAPPED.fetch_add(1, Ordering::Relaxed);
    } else if was && max_us == 0 {
        CAPPED.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A slot for a Domain of `cpu_weight` `weight`. `None`: all are held.
pub fn take(weight: u32) -> Option<usize> {
    let slot = SHARES.iter().position(|s| s.refs.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_ok())?;
    SHARES[slot].holder.fetch_add(1, Ordering::Relaxed);
    set_weight(slot, weight);
    HELD.fetch_add(1, Ordering::Relaxed);
    Some(slot)
}

/// The caller's Domain holds `slot` already, or is the child of one that does.
pub fn hold(slot: usize) {
    SHARES[slot].refs.fetch_add(1, Ordering::Relaxed);
}

/// Under the Domain table's lock.
pub fn release(slot: usize) {
    if SHARES[slot].refs.load(Ordering::Acquire) == 1 {
        // The caller is the last: nobody takes the slot before the count falls.
        set_max(slot, 0, 0);
        HELD.fetch_sub(1, Ordering::Relaxed);
    }
    SHARES[slot].refs.fetch_sub(1, Ordering::AcqRel);
}

pub fn set_weight(slot: usize, weight: u32) {
    let w = weight.clamp(1, MAX_WEIGHT) * UNIT / DEFAULT_WEIGHT;
    SHARES[slot].weight.store(w.max(1), Ordering::Relaxed);
}

/// The `cpu_weight` last set.
pub fn weight_of(slot: usize) -> u32 {
    (SHARES[slot].weight.load(Ordering::Relaxed) * DEFAULT_WEIGHT).div_ceil(UNIT)
}

/// The slot's weight as the fair class reads it, and its holder.
#[inline]
pub fn weigh(slot: usize) -> (u32, u32) {
    let s = &SHARES[slot];
    (s.weight.load(Ordering::Relaxed), s.holder.load(Ordering::Relaxed))
}

/// Domains that hold `slot`.
pub fn holders(slot: usize) -> u32 {
    SHARES[slot].refs.load(Ordering::Relaxed)
}
