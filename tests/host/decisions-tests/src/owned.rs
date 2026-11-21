// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The receipts handed to ring 3 (`azos_decision::owned`) and their way back
//! to a record: the kernel's table, its bytes in the admin region, the
//! decision server's `resolve` and `why own`.
use crate::bin::MAX;
use crate::cli::{self, Cmd};
use crate::tests::{bytes, guard, rec, Bin, Loop};
use azos_decision::owned::{own, owned_at, resolve, OWNED_ROWS};
use azos_decision::{Owned, Rule, Verdict, OWNED_SIZE};
use azos_decisions::*;
use std::cell::RefCell;

fn served(owned: &[Owned]) -> RefCell<Service<Bin>> {
    let mut s = Bin::new();
    s.load(&bytes(&[rec(41, Rule::CallAdmission, Verdict::Refuse, 7, [9, 8, 1 << 32 | 3])]));
    let b: Vec<u8> = owned.iter().flat_map(|o| o.to_bytes()).collect();
    assert_eq!(s.load_owned(&b), owned.len());
    RefCell::new(Service(s))
}

fn why(cmd: Cmd, s: &RefCell<Service<Bin>>) -> (i32, String) {
    let c = DecisionsClient::new(Loop(s));
    let mut out = String::new();
    let r = cli::run(&cmd, &c, &mut out).unwrap();
    (r, out)
}

/// The kernel keeps a receipt with its record, its task and its Domain, and
/// resolves it for that task only; the admin region's bytes carry all four.
#[test]
fn receipt_resolves_for_its_task() {
    let _g = guard();
    let o = Owned { seq: 0x5_0000_0041, tid: 7, domain: 0x0003_0002, id: 1 };
    own(o);
    assert_eq!(resolve(7, 1), Some(o.seq));
    assert_eq!(resolve(8, 1), None, "another task's receipt 1");
    assert_eq!(resolve(7, 2), None);
    let at = (0..OWNED_ROWS).find(|&k| owned_at(k) == Some(o)).expect("kept in a slot");
    assert_eq!(Owned::from_bytes(&owned_at(at).unwrap().to_bytes()), Some(o));
    assert_eq!(o.to_bytes().len(), OWNED_SIZE);
    own(Owned { seq: 0, ..o });
    own(Owned { id: 0, ..o });
    assert_eq!(Owned::from_bytes(&[0; OWNED_SIZE]), None, "an empty slot is no receipt");
}

/// `why own TID RECEIPT` prints the chain of the record the receipt names,
/// and another task's number is not kept for it. **Canary**
/// `canary-resolve-any-task`: the server resolves the receipt for any task.
#[test]
fn why_own_resolves_per_task() {
    let s = served(&[Owned { seq: 41, tid: 7, domain: 3, id: 1 }]);
    let (r, out) = why(Cmd::Own(7, 1), &s);
    assert_eq!(r, 0, "{out}");
    assert!(out.starts_with("decision 41: call-admission refuse\n"), "{out}");
    let (r, out) = why(Cmd::Own(8, 1), &s);
    assert_eq!(r, 1, "{out}");
    assert!(out.contains("receipt 1 of task 8 is not kept"), "{out}");
    assert_eq!(why(Cmd::Own(7, 0), &s).0, 1, "0 is no receipt");
}

/// The decoder keeps at most the table's worth and skips empty slots and a
/// torn tail.
#[test]
fn the_receipts_decode_whole() {
    let mut s = Bin::new();
    let mut b: Vec<u8> = (1..=MAX as u64 + 3).flat_map(|k| Owned { seq: k, tid: 1, domain: 1, id: k }.to_bytes()).collect();
    assert_eq!(s.load_owned(&b), MAX);
    b.truncate(OWNED_SIZE * 2 + 5);
    b[..OWNED_SIZE].fill(0);
    assert_eq!(s.load_owned(&b), 1);
    assert_eq!(Source::resolve(&s, 1, 2), Some(2));
}

#[test]
fn why_parses_own() {
    let p = |a: &[&str]| cli::parse(&a.iter().map(|s| s.as_bytes()).collect::<Vec<_>>());
    assert_eq!(p(&["own", "7", "12"]), Ok(Cmd::Own(7, 12)));
    assert!(p(&["own", "7"]).is_err() && p(&["own", "x", "1"]).is_err() && p(&["own", "4294967296", "1"]).is_err());
}

fn call(badge: Option<u32>) -> MsgDesc {
    let mut m = MsgDesc::default();
    if let Some(b) = badge {
        m.flags |= azos_abi::ipc_msg::MSG_BADGED;
        m.badge = u64::from(b);
    }
    m
}

/// **A gateway never reads a non-exporting Domain's record.** A call through
/// the export-only right (the kernel's sticky badge, kept by every copy a
/// gateway derives, its own bits beside it) is answered from the export view
/// alone, so a record of another Domain is not held for it and its receipt
/// resolves to nothing; a reader on the machine (no badge, or another) reads
/// every record. **Canary** `canary-export-unfiltered`: the export call is
/// answered from every record and the other Domain's reaches the peer.
#[test]
fn export_call_sees_exported_only() {
    use azos_abi::cap::DECISIONS_EXPORT_BADGE as X;
    let (mine, theirs) = (rec(41, Rule::CallAdmission, Verdict::Refuse, 7, [1, 2, 3]), rec(42, Rule::Pledge, Verdict::Refuse, 9, [4, 5, 6]));
    for (badge, export) in [(Some(X), true), (Some(X | 17), true), (None, false), (Some(17), false)] {
        assert_eq!(crate::bin::export_only(&call(badge)), export, "badge {badge:?}");
    }
    let mut s = Bin::new();
    s.load(&bytes(&[mine]));
    s.set_export_only(crate::bin::export_only(&call(Some(X | 3))));
    let b: Vec<u8> = [Owned { seq: 41, tid: 7, domain: 1, id: 1 }, Owned { seq: 42, tid: 9, domain: 2, id: 1 }]
        .iter()
        .flat_map(|o| o.to_bytes())
        .collect();
    s.load_owned(&b);
    let s = RefCell::new(Service(s));
    assert_eq!(why(Cmd::Chain(42), &s).0, 1, "the other Domain's record is not held for the gateway");
    assert_eq!(why(Cmd::Own(9, 1), &s).0, 1, "nor does its receipt resolve");
    assert_eq!(why(Cmd::Own(7, 1), &s).0, 0, "the exporting Domain's does");
    let _ = theirs;
}

/// A record's subject names its Domain only when it is a task or a Domain;
/// a device's, a CPU's or a row's record is of no Domain and is never
/// exported. **Canary** `canary-export-any-subject`.
#[test]
fn export_subject_is_a_domain() {
    use azos_decision::owned::{subject_of, Subject};
    let rule = |name: &str| azos_decision::RULES.iter().position(|r| r.name == name).unwrap() as u8;
    assert_eq!(subject_of(rule("call-admission"), 7), Subject::Task(7));
    assert_eq!(subject_of(rule("kmem-charge"), 0x0002_0001), Subject::Domain(0x0002_0001));
    assert_eq!(subject_of(rule("device-admission"), 3), Subject::None);
    assert_eq!(subject_of(250, 3), Subject::None, "an unknown rule");
}
