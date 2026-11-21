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
