// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A capability that stands on a task's reservation is good while that reservation has budget.

use super::*;
use crate::cap::targets::Domain;
use crate::cap::{caveat, window_caveat, Caveat, Caveats, Warrant};
use azos_abi::cap::caveat as table;

/// The reservation of task 7: 0 none, 1 spent, 2 with budget.
static STATE: AtomicU32 = AtomicU32::new(0);

fn fake(tid: u32) -> Option<bool> {
    let state = STATE.load(Ordering::SeqCst);
    (tid == 7 && state != 0).then_some(state == 2)
}

/// Puts back a kernel where nobody has a reservation.
struct Reservations;

impl Reservations {
    fn new() -> Self {
        crate::cap::set_window_probe(fake);
        STATE.store(2, Ordering::SeqCst);
        Reservations
    }

    fn set(&self, state: u32) {
        STATE.store(state, Ordering::SeqCst);
    }
}

impl Drop for Reservations {
    fn drop(&mut self) {
        STATE.store(0, Ordering::SeqCst);
    }
}

fn windowed(more: &[(u8, u64)]) -> Warrant {
    let first = Caveats::NONE.with(window_caveat(7).expect("a reservation")).unwrap();
    let caveats = more.iter().fold(first, |c, &(k, a)| c.with(Caveat::new(k, a)).unwrap());
    Warrant { caveats, ..Warrant::ROOT }
}

/// The capability passes with budget, is refused without it and passes again after the replenishment: `Spent`, which the holder may
/// try again, never `Revoked`. The task or its reservation gone, it is refused for good. A refused use takes no count. Mutants
/// `window-ignored`, `window-spent-is-final`, `window-gone-holds`.
#[test]
fn window_follows_the_budget() {
    let _g = wguard();
    let r = Reservations::new();
    let t = wtask(44);
    let h = root_with(&t, CapPerms::RW_DELEGATE, 5, windowed(&[(caveat::QUOTA, 3)]));
    let ask = || cap_store::get(t.tid, ch(h), CapPerms::READ);
    let left = || warrant(&t, h).caveats.as_slice()[1].arg;
    assert_eq!((ask(), left()), (Ok(5), 2));
    r.set(1);
    assert_eq!((ask(), ask(), left()), (Err(CapError::Spent), Err(CapError::Spent), 2));
    assert!(cap_store::with_table(t.tid, |tb| tb.holds_kind_with(ty::PORT, CapPerms::READ)).unwrap(), "held, not usable now");
    r.set(2);
    assert_eq!((ask(), left()), (Ok(5), 1));
    r.set(0);
    assert_eq!((ask(), left()), (Err(CapError::MissingPerms), 1));
    assert!(window_caveat(7).is_none() && window_caveat(8).is_none(), "nothing to stand on");
    for bad in [8, 1 << 32 | 7, u64::MAX] {
        r.set(2);
        let caveats = Caveats::NONE.with(Caveat::new(table::WINDOW, bad)).unwrap();
        let h = root_with(&t, CapPerms::RW, 5, Warrant { caveats, ..Warrant::ROOT });
        assert_eq!(cap_store::get(t.tid, ch(h), CapPerms::READ), Err(CapError::MissingPerms), "{bad:#x}");
    }
}

/// Whoever the capability is handed to is held to the window of the task that made it, a copy of the copy too, and no derive sheds it.
#[test]
fn window_goes_with_every_copy() {
    let _g = wguard();
    let r = Reservations::new();
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    let h = cap_store::with_table(a.tid, |tb| {
        tb.grant_warranted(ty::DOMAIN, CapPerms::RW_DELEGATE, 5, CapExt::NONE, windowed(&[]))
    }).unwrap().unwrap();
    let b1 = dup(&a, &b, h).unwrap();
    let c1 = dup_x(&b, &c, CapXfer { rights: Some(CapPerms::READ), ..CapXfer::new(b1, true) }).unwrap();
    let own = cap_store::derive_copy(c.tid, dup(&b, &c, b1).unwrap(), CapPerms::RW, 0, &Caveats::NONE, None).unwrap();
    for (t, h) in [(&a, h), (&b, b1), (&c, c1), (&c, own)] {
        let domain = Cap::<Domain>::from_raw(h);
        r.set(2);
        assert_eq!(cap_store::get(t.tid, domain, CapPerms::READ), Ok(5));
        r.set(1);
        assert_eq!(cap_store::get(t.tid, domain, CapPerms::READ), Err(CapError::Spent));
        assert_eq!(warrant(t, h).caveats.as_slice()[0], Caveat::new(table::WINDOW, 7));
    }
}
