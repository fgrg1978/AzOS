// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The automatic choice between ring 0 and ring 3 for a module whose Kconfig
//! placement is `auto`.

use azos_drvkit::az::{place, Note};

/// The placement for `note` on a machine where one ring-3 event (an
/// interrupt woken to user space, or one ring round trip) costs
/// `ring3_event_ns` at its p99.9: ring 3 unless the events of one budget
/// period cost more than `threshold_pct` percent of the budget, then the
/// kernel (loaded if the note allows it, else linked). `None` when the note
/// allows neither the chosen ring nor a fallback.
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
    // A ring-0 need never falls back to ring 3: the budget would be missed.
    let candidates = if ring0 { &order[..2] } else { &order[..] };
    candidates.iter().copied().find(|&p| note.allows(p))
}
