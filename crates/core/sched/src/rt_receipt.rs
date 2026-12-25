// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Asked before `rt::reserve` masks or takes `ADMIT`: the answer probes topology, and a refusal queues the gate's own receipt. This file uses 64-bit atomics, which the 32-bit micro kernel's `rt_core.rs` does not.

use crate::rt_core::{self, refusal_numbers, Ask, HartLoad, Refusal};

/// `beside_ppm` is what the task's Domain has booked already: the row holds the sum. A shape with no density is not asked. `full`, no row, or no gate answers "not held" without a record.
/// `rt-envelope-canary` (host suite only, never in a build) skips the question.
pub fn held_by_row(tid: u32, runtime_us: u64, period_us: u64, deadline_us: u64, beside_ppm: u32) -> bool {
    if cfg!(feature = "rt-envelope-canary") {
        return false;
    }
    match rt_core::density_ppm(runtime_us, period_us, deadline_us) {
        Ok(ppm) => {
            let density_ppm = ppm.saturating_add(beside_ppm);
            !azos_common::envelope::asked(azos_common::envelope::Ask::RtTime { tid, density_ppm })
        }
        Err(_) => false,
    }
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
