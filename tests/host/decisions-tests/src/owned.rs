// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Receipts for ring 3: kept per task, carried in the admin region, resolved back to the record.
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

/// Kept for that task only; the admin-region bytes carry seq, task, Domain and id.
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

/// `why own` prints that task's chain only. **Canary** `canary-resolve-any-task`:
/// the server resolves the receipt for any task.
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

/// At most the table's worth; empty slots and a torn tail are skipped.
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

/// The kernel's two views and its receipts, by admin-region path, as decisd reads them again for every call.
struct Views {
    records: Vec<u8>,
    export: Vec<u8>,
    owned: Vec<u8>,
}

impl Views {
    fn read(&self, path: &str, size: usize, buf: &mut [u8]) -> usize {
        let (v, entry) = match path {
            "decisions/records" => (&self.records, PROVENANCE_SIZE),
            "decisions/export" => (&self.export, PROVENANCE_SIZE),
            "decisions/owned" => (&self.owned, OWNED_SIZE),
            _ => panic!("decisd reads no {path}"),
        };
        assert_eq!(size, entry, "{path}");
        buf[..v.len()].copy_from_slice(v);
        v.len()
    }
}

/// A call as the kernel delivers it to decisd, with the caller's badge, answered by decisd's own `serve`.
struct Badged<'a> {
    s: &'a RefCell<Service<Bin>>,
    views: &'a Views,
    badge: Option<u32>,
}

impl Transport for Badged<'_> {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        let mut req = *msg;
        let b = call(self.badge);
        (req.flags, req.badge) = (req.flags | b.flags, b.badge);
        let mut file = [0u8; MAX * PROVENANCE_SIZE];
        crate::bin::serve(&mut self.s.borrow_mut(), &req, msg, &mut file, |path, size, buf| self.views.read(path, size, buf));
        Ok(())
    }
}

/// A gateway never reads a non-exporting Domain's record: the export-only badge, sticky on every derived
/// copy, is answered from the export view alone. A reader with no badge, or another, reads every record.
/// **Canary** `canary-export-unfiltered`: the gateway reads the other Domain's record and receipt.
#[test]
fn export_call_sees_exported_only() {
    use azos_abi::cap::DECISIONS_EXPORT_BADGE as X;
    for (badge, export) in [(Some(X), true), (Some(X | 17), true), (None, false), (Some(17), false)] {
        assert_eq!(crate::bin::export_only(&call(badge)), export, "badge {badge:?}");
    }
    let (mine, theirs) = (rec(41, Rule::CallAdmission, Verdict::Refuse, 7, [1, 2, 3]), rec(42, Rule::Pledge, Verdict::Refuse, 9, [4, 5, 6]));
    let views = Views {
        records: bytes(&[mine, theirs]),
        export: bytes(&[mine]),
        owned: [Owned { seq: 41, tid: 7, domain: 1, id: 1 }, Owned { seq: 42, tid: 9, domain: 2, id: 1 }].iter().flat_map(|o| o.to_bytes()).collect(),
    };
    let s = RefCell::new(Service(Bin::new()));
    let ask = |badge: Option<u32>, cmd: Cmd| {
        let c = DecisionsClient::new(Badged { s: &s, views: &views, badge });
        let mut out = String::new();
        (cli::run(&cmd, &c, &mut out).unwrap(), out)
    };
    let resolve = |badge: Option<u32>, tid: u32| azos_decisions::resolve(&DecisionsClient::new(Badged { s: &s, views: &views, badge }), tid, 1).unwrap();
    for gateway in [Some(X), Some(X | 3)] {
        let (r, out) = ask(gateway, Cmd::Chain(42));
        assert_eq!(r, 1, "the other Domain's record is not held for the gateway {gateway:?}: {out}");
        assert_eq!(resolve(gateway, 9), None, "nor does its receipt resolve for {gateway:?}");
        let (r, out) = ask(gateway, Cmd::Chain(41));
        assert!(r == 0 && out.starts_with("decision 41: "), "the exporting Domain's record, for {gateway:?}: {out}");
        assert_eq!(resolve(gateway, 7), Some(41), "and its receipt, for {gateway:?}");
    }
    for local in [None, Some(17)] {
        let (r, out) = ask(local, Cmd::Chain(42));
        assert!(r == 0 && out.starts_with("decision 42: "), "a local reader {local:?} reads every record: {out}");
        assert_eq!(resolve(local, 9), Some(42), "and every receipt, for {local:?}");
        let (r, out) = ask(local, Cmd::Own(9, 1));
        assert!(r == 0 && out.starts_with("decision 42: "), "{local:?}: {out}");
    }
}

/// Domain only for a task or a Domain; a device, CPU or row is never exported. **Canary** `canary-export-any-subject`.
#[test]
fn export_subject_is_a_domain() {
    use azos_decision::owned::{subject_of, Subject};
    let rule = |name: &str| azos_decision::RULES.iter().position(|r| r.name == name).unwrap() as u8;
    assert_eq!(subject_of(rule("call-admission"), 7), Subject::Task(7));
    assert_eq!(subject_of(rule("kmem-charge"), 0x0002_0001), Subject::Domain(0x0002_0001));
    assert_eq!(subject_of(rule("device-admission"), 3), Subject::None);
    for other in ["wait-cycle", "wait-depth", "opp-apply"] {
        assert_eq!(subject_of(rule(other), 3), Subject::None, "{other}: a task slot or a clock domain, no task id and no Domain key");
    }
    assert_eq!(subject_of(250, 3), Subject::None, "an unknown rule");
}
