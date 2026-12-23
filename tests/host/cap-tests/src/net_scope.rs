// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The scope table: a limit keeps its number, and a table with no room gives none.

use crate::cap_store::net_scope::{number_of, Under};
use crate::cap::{caveat, Caveat, Caveats, Warrant};
use azos_abi::net::{grant, SockAddr};
use azos_limits::NET_SCOPES_MAX;

fn warrant(caveats: impl Iterator<Item = Caveat>, expiry_ns: u64) -> Warrant {
    let caveats = caveats.fold(Caveats::NONE, |list, c| list.with(c).expect("room"));
    Warrant { caveats, expiry_ns, ..Warrant::ROOT }
}

fn scope(port: usize) -> grant::Scope {
    grant::parse(format!("listen:{port}").as_bytes()).expect("a target").1
}

/// Distinct limits take the numbers in order until the table is full; then a new one is refused and the known ones keep theirs. An
/// argument that names no scope, or has a bit past the number, holds for nothing. Mutant `net-scope-unknown-holds`.
#[test]
fn full_table_refuses_a_scope() {
    let numbers: Vec<_> = (1..=NET_SCOPES_MAX).map(|p| number_of(&scope(p)).expect("room")).collect();
    assert_eq!(numbers, (0..NET_SCOPES_MAX as u32).collect::<Vec<_>>());
    assert_eq!(number_of(&scope(NET_SCOPES_MAX + 1)), None, "no room");
    assert_eq!(number_of(&scope(1)), Some(0), "a known limit keeps its number");
    let under = |args: &[u64]| Under::of(&warrant(args.iter().map(|&a| Caveat::new(caveat::NET, a)), 0));
    assert!(under(&[0]).listens(1) && !under(&[0]).listens(2));
    if NET_SCOPES_MAX > 1 {
        assert!(!under(&[0, 1]).listens(1) && !under(&[0, 1]).listens(2), "every scope of a chain holds");
    }
    for unknown in [NET_SCOPES_MAX as u64, 1 << 32, u64::MAX] {
        assert!(!under(&[unknown]).listens(1) && !under(&[unknown]).dials(&SockAddr::v4([10, 0, 0, 1], 1)), "{unknown:#x}");
    }
}

/// An object keeps its maker's deadline and every caveat but the ones that speak of the call that made it; a stream drops the scope
/// too. Mutant `net-object-drops-deadline`.
#[test]
fn object_keeps_its_makers_limits() {
    let all = [caveat::EXPIRY, caveat::QUOTA, caveat::OP_MASK, caveat::RECEIPT, caveat::DECLASSIFY, caveat::NET];
    let w = warrant(all.iter().map(|&k| Caveat::new(k, 0)), 77);
    let kinds = |u: &Under| u.caveats.as_slice().iter().map(|c| c.kind).collect::<Vec<_>>();
    let object = Under::of(&w);
    assert_eq!((object.expiry_ns, kinds(&object)), (77, vec![caveat::EXPIRY, caveat::RECEIPT, caveat::NET]));
    let stream = object.of_stream();
    assert_eq!((stream.expiry_ns, kinds(&stream)), (77, vec![caveat::EXPIRY, caveat::RECEIPT]));
    assert!(!object.reaches_all() && stream.reaches_all());
}
