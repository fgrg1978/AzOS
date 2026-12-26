// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Asked before `rt::reserve` masks or takes `ADMIT`: the answer probes topology, and a refusal queues the gate's own receipt. This file uses 64-bit atomics, which the 32-bit micro kernel's `rt_core.rs` does not.

use crate::rt_core::{self, refusal_numbers, Ask, HartLoad, Refusal};

/// Why the `rt_time` row of the task's Domain holds the request, if it does. `beside`: what the Domain has booked already; `owes`: what it
/// still has booked for threads that are gone, in ppm. The row holds the sum.
///
/// The gate is asked once, so it writes one record at most, and none when only `owes` is in the way ([`Refusal::RunAhead`]): that refusal
/// is admission's to write. A shape with no density is not asked. `full`, no row, or no gate holds nothing and writes nothing.
/// `rt-envelope-canary` (host suite only, never in a build) skips the question.
pub fn held_by_row(tid: u32, runtime_us: u64, period_us: u64, deadline_us: u64, beside: u32, owes: u32) -> Option<Refusal> {
    use azos_common::envelope::{asked, Ask::{RtTime, RtTimeDry}};
    if cfg!(feature = "rt-envelope-canary") {
        return None;
    }
    let alone = rt_core::density_ppm(runtime_us, period_us, deadline_us).ok()?.saturating_add(beside);
    let density_ppm = alone.saturating_add(owes);
    if owes != 0 && !asked(RtTimeDry { tid, density_ppm }) && asked(RtTimeDry { tid, density_ppm: alone }) {
        return Some(Refusal::RunAhead);
    }
    (!asked(RtTime { tid, density_ppm })).then_some(Refusal::Envelope)
}

/// [`Refusal::Envelope`] writes nothing: the gate already recorded `Rule::EnvelopeRtTime`.
pub fn record_refusal(tid: u32, why: Refusal, ask: Ask, loads: &[HartLoad], mask: u64, band_limit_ppm: u32) {
    if why == Refusal::Envelope {
        return;
    }
    let n = refusal_numbers(why, ask, loads, mask, band_limit_ppm);
    let slack = match azos_decision::rederive::rt_short_by_us(n) {
        Some(us) => azos_decision::Slack::of(azos_decision::slack::unit::US, us),
        None => azos_decision::Slack::NONE,
    };
    azos_decision::record_slack(azos_decision::Rule::DeadlineAdmission, azos_decision::Verdict::Refuse, tid, tid, n, slack);
}
