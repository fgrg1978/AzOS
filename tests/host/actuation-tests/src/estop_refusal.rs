// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::estop;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};

/// **Canary** `estop-refusal-metered-canary`: only the metered ones leave a decision record, so no ordinal is listed and this goes red.
#[test]
fn every_refused_clear_is_a_decision_record() {
    let _g = fresh();
    let before = azos_decision::total();
    let mut metered = 0;
    for _ in 0..12 {
        if estop::note_refused_estop_clear().is_some() {
            metered += 1;
        }
    }
    assert_eq!(metered, 2, "the flight record's metering is unchanged: 1 and 10");
    let mine: Vec<_> = (before + 1..=azos_decision::total())
        .filter_map(azos_decision::lookup)
        .filter(|r| r.rule == Rule::EstopRelease as u8)
        .collect();
    let ordinals: Vec<u64> = mine.iter().map(|r| r.n[1]).collect();
    assert_eq!(ordinals, (1..=12).collect::<Vec<u64>>(), "a refused clear left no record, or two: {mine:?}");
    assert!(mine.iter().all(|r| r.n[0] == estop::RELEASE_CAUSE_REFUSED_CLEAR));
    let durable: Vec<u64> = mine.iter().filter(|r| r.verdict == Verdict::Refuse as u8).map(|r| r.n[1]).collect();
    let burst = azos_decision::DENY_DURABLE_BURST;
    let mut want: Vec<u64> = (1..=burst).collect();
    want.push(10);
    want.retain(|n| *n <= 12);
    want.dedup();
    assert_eq!(durable, want, "the first refusals of an arming and the metered ones are durable receipts");
}
