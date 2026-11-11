// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A refused e-stop clear is a decision record, every time.

use crate::estop;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};

/// Twelve refused clears: each one is an `EstopRelease` record that `why` can
/// list, in order, carrying its ordinal; the first `DENY_DURABLE_BURST` and the
/// metered ones (10) are also durable receipts, so refusals #2-#9 of an incident
/// are on the medium; the flight record's own metering (1, 10) is unchanged.
///
/// **Canary** `estop-refusal-metered-canary`: only the metered ones leave a
/// decision record, so no ordinal is listed and this goes red.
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
    let ordinals: Vec<u64> = mine.iter().filter(|r| r.verdict == Verdict::Deny as u8).map(|r| r.n[1]).collect();
    assert_eq!(ordinals, (1..=12).collect::<Vec<u64>>(), "a refused clear left no record: {mine:?}");
    assert!(mine.iter().all(|r| r.n[0] == estop::RELEASE_CAUSE_REFUSED_CLEAR));
    let durable: Vec<u64> = mine.iter().filter(|r| r.verdict == Verdict::Refuse as u8).map(|r| r.n[1]).collect();
    let burst = azos_decision::DENY_DURABLE_BURST;
    let mut want: Vec<u64> = (1..=burst).collect();
    want.push(10);
    want.retain(|n| *n <= 12);
    want.dedup();
    assert_eq!(durable, want, "the first refusals of an arming and the metered ones are durable receipts");
}
