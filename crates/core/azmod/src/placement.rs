// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring for a module whose Kconfig placement is `auto`.

use azos_drvkit::az::{place, Note};

/// Ring 3, unless one budget period of events costs more than `threshold_pct` percent of the budget.
/// `ring3_event_ns` is the p99.9 of one such event: an interrupt woken into user space, or one round trip across the ring.
/// Over that line, pick the kernel (loaded if the note allows it, linked otherwise). `None` if the note allows neither that choice nor a fallback.
pub fn auto(note: &Note, ring3_event_ns: u64, threshold_pct: u32) -> Option<u8> {
    let budget_ns = note.latency_budget_us as u128 * 1_000;
    let irqs = note.irq_rate_hz as u128 * note.latency_budget_us as u128 / 1_000_000;
    let cost = (irqs + note.ops_per_period as u128) * ring3_event_ns as u128;
    let ring0 = budget_ns == 0 || cost * 100 > budget_ns * threshold_pct as u128;
    let order: [u8; 3] = if ring0 {
        [place::KERNEL, place::STATIC, place::RING3]
    } else {
        [place::RING3, place::KERNEL, place::STATIC]
    };
    // Ring 0 does not fall back to ring 3. The budget would be missed.
    let candidates = if ring0 { &order[..2] } else { &order[..] };
    candidates.iter().copied().find(|&p| note.allows(p))
}
