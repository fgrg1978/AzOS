// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The receipt a refusal hands back (`domain::hand_out`): the refused task's
//! Domain's own count, which says nothing of what another Domain did, kept
//! with its record for a reader of the records.
use crate::domain::{self, NONE};
use crate::domain_tests::serial;
use azos_decision::{owned, record_receipt, Rule, Verdict};

fn refuse(key: domain::Key, tid: u32) -> (u64, u64) {
    let seq = record_receipt(Rule::CallAdmission, Verdict::Refuse, tid, [1, 2, 3]);
    (seq, domain::hand_out(key, tid, seq))
}

/// Domain A's receipts count A's refusals alone, however many B had in
/// between, and only a reader of the records gets from one to its record.
/// With Kconfig `DECISION_OWN_IDS` off no receipt is handed out at all.
/// **Canary** `receipt-global-id-canary`: the receipt is the record's id, and
/// A's second receipt shows B's refusals.
#[test]
fn receipts_count_one_domain_only() {
    let _s = serial();
    let (a, b) = (domain::create().unwrap(), domain::create().unwrap());
    if !azos_decision::OWN_IDS {
        let (s, r) = refuse(a, 70);
        assert!(s != 0, "the record is stored");
        assert_eq!(r, 0, "off: no receipt");
        assert!(domain::leave(a) && domain::leave(b));
        return;
    }
    let (s1, r1) = refuse(a, 70);
    for _ in 0..5 {
        refuse(b, 80);
    }
    let (s2, r2) = refuse(a, 71);
    assert!(s1 != 0 && s2 > s1 + 5, "the records are one sequence over both Domains");
    assert_eq!((r1, r2), (1, 2), "A's receipts are A's count");
    assert_eq!(refuse(b, 80).1, 6);
    assert_eq!(owned::resolve(70, 1), Some(s1));
    assert_eq!(owned::resolve(71, 2), Some(s2));
    let b1 = owned::resolve(80, 1).expect("B's first receipt");
    assert!(b1 > s1 && b1 < s2, "B's receipt 1 is B's record, not A's");
    assert_eq!(owned::resolve(72, 1), None, "a task that was handed nothing");
    assert_eq!(domain::hand_out(a, 70, 0), 0, "a record stored nowhere is no receipt");
    assert_eq!(domain::hand_out(NONE, 70, s1), 0);
    assert!(domain::leave(a) && domain::leave(b));
    assert_eq!(domain::hand_out(a, 70, s1), 0, "an ended Domain hands out nothing");
    let c = domain::create().unwrap();
    assert_eq!(refuse(c, 90).1, 1, "a reused slot starts again");
    assert!(domain::leave(c));
}
