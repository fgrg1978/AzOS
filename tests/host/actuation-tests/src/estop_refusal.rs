// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A refused e-stop clear is a decision record, every time.

use crate::estop;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};

/// Twelve refused clears: each one is an `EstopRelease` record that `why` can
/// list, in order, carrying its ordinal; the flight-record metering (1, 10) is
/// the durable receipt of two of them, not the count of what was recorded.
///
/// **Canary** `estop-refusal-metered-canary`: only the metered ones leave a
/// decision record, so the count is 2 and this goes red.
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
    assert_eq!(mine.iter().filter(|r| r.verdict == Verdict::Refuse as u8).count(), 2, "the metered ones are durable receipts");
}
