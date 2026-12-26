// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A durable record made before the topology gives TAI its leap seconds. In a process of its own: the clock and the sink are the process's.

use azos_decision::{ProvenanceRecord, Rule, Verdict, PRESENT_CLOCK};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const TAI_OFFSET_NS: u64 = 1_700_000_037_000_000_000;
/// 0: not known.
static OFFSET: AtomicU64 = AtomicU64::new(0);
/// The clock of the last receipt, as its reader finds it.
static RECEIPT_CLOCK: AtomicU64 = AtomicU64::new(u64::MAX);

fn record(subject: u32) -> u64 {
    azos_decision::record(Rule::DeadlineAdmission, Verdict::Refuse, subject, [1, 2, 3]);
    azos_decision::total()
}

/// The receipt cannot be corrected once written, so it says that its clock is not known; the journal's record gets the leap seconds with the
/// table. Mutants `journal-freezes-early-tai`, `unknown-tai-stamped`.
#[test]
fn early_record_gains_its_leaps() {
    azos_decision::set_clock(|| 5_000, 1_000);
    azos_decision::set_tai_offset(|_| Some(OFFSET.load(Relaxed)).filter(|&o| o != 0));
    azos_decision::set_durable_sink(|p| {
        let compact = p.to_compact();
        let parts: Vec<&[u8]> = compact.as_slice().iter().map(|b| b.as_slice()).collect();
        RECEIPT_CLOCK.store(ProvenanceRecord::from_compact(&parts).unwrap().clock_ns, Relaxed);
    });
    let early = record(5151);
    let p = azos_decision::lookup(early).expect("a refusal is kept in the journal");
    assert_eq!((p.clock_ns, p.present & PRESENT_CLOCK), (0, 0), "the leap seconds are not known");
    assert_eq!(RECEIPT_CLOCK.load(Relaxed), 0);

    OFFSET.store(TAI_OFFSET_NS, Relaxed);
    let p = azos_decision::lookup(early).unwrap();
    assert_eq!((p.clock_ns, p.present & PRESENT_CLOCK), (5_000_000_000 + TAI_OFFSET_NS, PRESENT_CLOCK));
    let late = record(5152);
    assert_eq!(azos_decision::lookup(late).unwrap().clock_ns, 5_000_000_000 + TAI_OFFSET_NS);
    assert_eq!(RECEIPT_CLOCK.load(Relaxed), 5_000_000_000 + TAI_OFFSET_NS);
}
