// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The launch a record is about, on every way a record is kept and read.

use crate::tests::guard;
use azos_decision::owned::{subject_of, Subject};
use azos_decision::{ProvenanceRecord, Rule, Verdict, PRESENT_LAUNCH};
use azos_seclog::receipt::Receipt;

const TASK: u32 = 0x5A11;
const KEY: u32 = 0x0003_0007;
const LAUNCH: u64 = 0x00AB_CD01_0003_0007;

/// The kernel's source over one task and its Domain.
fn source(rule: u8, subject: u32) -> u64 {
    match subject_of(rule, subject) {
        Subject::Task(TASK) | Subject::Domain(KEY) => LAUNCH,
        _ => 0,
    }
}

/// **A record keeps the launch of its subject**, a task or a Domain, in the journal, on the ring and in the receipt; a subject of no
/// Domain has none.
///
/// **Canary (mutants `record-launch-dropped`, `receipt-launch-dropped`).** The record names only a number another task may have later.
#[test]
fn a_record_names_its_launch() {
    let _g = guard();
    azos_decision::set_launch_of(source);
    let write = |rule, subject| {
        let id = azos_decision::record_receipt(rule, Verdict::Refuse, subject, [1, 2, 3]);
        azos_decision::lookup(id).expect("kept")
    };
    for (rule, subject, launch) in
        [(Rule::EffectDeadline, TASK, LAUNCH), (Rule::KmemCharge, KEY, LAUNCH), (Rule::EffectDeadline, TASK + 1, 0), (Rule::DeviceAdmission, TASK, 0)]
    {
        let p = write(rule, subject);
        assert_eq!((p.launch, p.present & PRESENT_LAUNCH != 0), (launch, launch != 0), "{rule:?} {subject:#x}");
        let c = p.to_compact();
        let parts: Vec<&[u8]> = c.as_slice().iter().map(|b| &b[..]).collect();
        assert_eq!(ProvenanceRecord::from_compact(&parts).map(|q| q.launch), Ok(launch));
        assert!(Receipt::from_parts(&parts).is_some_and(|r| r.id == p.seq), "the seal's reader takes a receipt with the part");
        let (mut line, mut chain) = (String::new(), String::new());
        p.write_line(&mut line).unwrap();
        p.write_chain(&mut chain).unwrap();
        assert_eq!(line.contains(" launch=00abcd0100030007"), launch != 0, "{line}");
        assert!(chain.contains(if launch != 0 { "  launch    00abcd0100030007\n" } else { "  launch    -\n" }), "{chain}");
    }
}

/// The ring keeps it too, beside the numbers. **Canary.** Leave the fifth word unwritten in `write`: it reads 0.
#[cfg(feature = "ring")]
#[test]
fn ring_record_names_launch() {
    let _g = guard();
    azos_decision::set_launch_of(source);
    let id = azos_decision::record(Rule::EffectDeadline, Verdict::Refuse, TASK, [7, 8, 9]);
    let r = azos_decision::get(id).expect("the ring holds it");
    assert_eq!((r.subject, r.n, r.launch), (TASK, [7, 8, 9], LAUNCH));
}
